//! Windows authenticated uninstall reporting, caller actor capture, and Session 0 detached
//! self-removal (`P2.6f`, `PR-135`, `PR-138`, `PR-182` to `PR-186`, `TM-16`, `TM-39`, `TM-49`).
//!
//! - Captures who removed the agent locally from the invoking process token (`OpenProcessToken` +
//!   `GetTokenInformation(TokenUser)` + `ConvertSidToStringSidW` + `LookupAccountSidW`), falling back
//!   cleanly to `actor: { "kind": "unknown" }` when unavailable.
//! - Preserves `D-11` `LocalSystem`-only DPAPI key custody: when invoked by an Administrator (not
//!   `LocalSystem`), stages a custody-protected `uninstall-report.request` inside `%ProgramData%\OwnRMM`
//!   (`SDDL_STATE_DIR`, `SE_DACL_PROTECTED`, zero reparse points) so the `LocalSystem` service transmits
//!   `agent.uninstall_report` with the device's Ed25519 key before stopping — never weakening `keys\`
//!   ACLs and never opening a competing channel (`PR-51`).
//! - On confirmed remote `agent.uninstall`, deletes the SCM service, erases DPAPI keys immediately, and
//!   spawns a detached fixed-path PowerShell 5.1 cleanup worker (`GetSystemDirectoryW` +
//!   `AclPolicy::SystemBinary`, `CWD = System32`, zero command-line path interpolation, `bInheritHandles = FALSE`).

#![expect(
    unsafe_code,
    reason = "Win32 token SID lookup and detached CreateProcessW live under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::Arc;
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody, KeySlot, PolicyCacheCustody, Storage, StorageError};
use ownrmm_agent_core::store::{IDENTITY_CACHE_PATH, write_atomic};
use ownrmm_agent_core::transport::{TransportConfig, TransportTimeouts};
use ownrmm_agent_core::uninstall::{
    LocalUninstallAction, LocalUninstallRequest, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS, MIN_UNINSTALL_RECEIPT_TIMEOUT_MS,
    UninstallReportOutcome, generate_report_id,
};
use ownrmm_proto::encoding::Version;
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::uninstall::{UninstallActorReport, UninstallMechanism};
use windows_sys::Win32::Foundation::{ERROR_INSUFFICIENT_BUFFER, GetLastError};
use windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW;
use windows_sys::Win32::Security::{LookupAccountSidW, PSID, SID_NAME_USE};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STOPPED};
use windows_sys::Win32::System::Threading::{
    CREATE_NEW_PROCESS_GROUP, CREATE_NO_WINDOW, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, GetCurrentProcessId,
    PROCESS_INFORMATION, STARTUPINFOW,
};

use super::acl::{AclPolicy, SidBuf, is_current_process_local_system, verify_path_custody};
use super::dpapi::WindowsDpapiKeyCustody;
use super::driver::{ServiceSignal, WindowsAgentDriver};
use super::handle::{
    OwnedHandle, OwnedLocalAlloc, path_to_wide_null, secure_zero_u16, to_wide_null, wide_ptr_to_string,
};
use super::process::{resolve_trusted_interpreter, windows_system_directory};
use super::service::{
    DEFAULT_STATE_DIR, delete_service_only, query_service_config, query_service_current_state, start_service,
    stop_service, uninstall_service,
};
use super::storage::WindowsStorage;
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::msi_setup::REMOVAL_MARK;
use crate::os::process_env::{
    build_unicode_environment_block, build_windows_base_env, format_powershell_command_line,
    prepare_staged_script_bytes,
};
use crate::os::service_path::verify_quoted_service_command;
use crate::os::uninstall_actor::{
    DETACHED_CLEANUP_SCRIPT_PS1, DETACHED_CLEANUP_SCRIPT_REL_PATH, MAX_STAGED_UNINSTALL_REQUEST_BYTES,
    MAX_STAGED_UNINSTALL_STATUS_BYTES, STAGED_UNINSTALL_REQUEST_PATH, STAGED_UNINSTALL_STATUS_PATH,
    StagedUninstallRequest, StagedUninstallStatus, build_windows_uninstall_actor, is_safe_removable_install_dir,
};

/// Captures the Windows account identity of the current invoking process token (`PR-184`).
///
/// Falls back cleanly to [`UninstallActorReport::unknown`] whenever the process token, SID string, or
/// account lookup is unavailable.
#[must_use]
pub fn capture_current_windows_actor() -> UninstallActorReport {
    let Ok(user_sid) = SidBuf::current_process_user() else {
        return UninstallActorReport::unknown();
    };
    actor_of(&user_sid)
}

/// The account of a SID that another program gives as text, or [`UninstallActorReport::unknown`].
#[must_use]
pub fn windows_actor_from_sid(sid: &str) -> UninstallActorReport {
    SidBuf::from_string(sid).map_or_else(|_| UninstallActorReport::unknown(), |sid| actor_of(&sid))
}

fn actor_of(sid: &SidBuf) -> UninstallActorReport {
    let psid = sid.as_psid();
    let sid_str = psid_to_string(psid);
    let (domain, account) = lookup_psid_account(psid).unwrap_or((None, None));
    build_windows_uninstall_actor(sid_str.as_deref(), domain.as_deref(), account.as_deref())
}

fn psid_to_string(psid: PSID) -> Option<String> {
    if psid.is_null() {
        return None;
    }
    let mut raw_ptr: *mut u16 = ptr::null_mut();
    // SAFETY: `psid` is a valid Win32 SID; `ConvertSidToStringSidW` allocates a `LocalAlloc` UTF-16 buffer.
    if unsafe { ConvertSidToStringSidW(psid, &mut raw_ptr) } == 0 || raw_ptr.is_null() {
        return None;
    }
    let _guard = OwnedLocalAlloc::new(raw_ptr.cast::<c_void>());
    // SAFETY: `raw_ptr` is NUL-terminated UTF-16 allocated by `ConvertSidToStringSidW`.
    unsafe { wide_ptr_to_string(raw_ptr, 256) }
}

fn lookup_psid_account(psid: PSID) -> Option<(Option<String>, Option<String>)> {
    let mut name_len: u32 = 0;
    let mut dom_len: u32 = 0;
    let mut use_kind: SID_NAME_USE = 0;
    // SAFETY: first call probes required UTF-16 buffer sizes.
    let _ = unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            ptr::null_mut(),
            &mut name_len,
            ptr::null_mut(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    // SAFETY: thread-local error code.
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || name_len == 0 || name_len > 512 || dom_len > 512 {
        return None;
    }
    let mut name_buf = vec![0u16; name_len as usize];
    let mut dom_buf = vec![0u16; dom_len.max(1) as usize];
    // SAFETY: buffers match the probed UTF-16 lengths.
    let ok = unsafe {
        LookupAccountSidW(
            ptr::null(),
            psid,
            name_buf.as_mut_ptr(),
            &mut name_len,
            dom_buf.as_mut_ptr(),
            &mut dom_len,
            &mut use_kind,
        )
    };
    if ok == 0 {
        return None;
    }
    let account = String::from_utf16_lossy(&name_buf[..(name_len as usize).min(name_buf.len())]);
    let domain = String::from_utf16_lossy(&dom_buf[..(dom_len as usize).min(dom_buf.len())]);
    let opt_dom = if domain.trim().is_empty() { None } else { Some(domain) };
    let opt_acc = if account.trim().is_empty() { None } else { Some(account) };
    Some((opt_dom, opt_acc))
}

/// Builds bounded TLS/connect/handshake timeouts for a one-shot local uninstall report so an offline or
/// firewalled endpoint never hangs removal for minutes (`PR-185.7`).
#[must_use]
pub fn bounded_uninstall_transport_timeouts(receipt_timeout_ms: u64) -> TransportTimeouts {
    let clamped = receipt_timeout_ms.clamp(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS);
    let step = Duration::from_millis(clamped.clamp(1_000, 5_000));
    TransportTimeouts {
        connect: step,
        tls: step,
        headers: step,
        body_idle: step,
        handshake_frame: Duration::from_millis(clamped),
    }
}

/// Builds a [`LiveTransport`] from a parsed [`ServiceConfig`] with bounded uninstall timeouts.
pub fn build_uninstall_transport(service_cfg: ServiceConfig, receipt_timeout_ms: u64) -> Result<LiveTransport, String> {
    let mut transport_cfg = TransportConfig::new(service_cfg.origin);
    transport_cfg.pins = service_cfg.pins;
    transport_cfg.proxy = service_cfg.proxy;
    transport_cfg.timeouts = bounded_uninstall_transport_timeouts(receipt_timeout_ms);
    #[cfg(feature = "dev-ca")]
    if let Some(ca_path) = service_cfg.dev_ca_path {
        let der = crate::load_dev_ca_der(&ca_path)?;
        transport_cfg.trust = ownrmm_agent_core::tls::TlsTrust::from_dev_der(vec![der]);
    }
    #[cfg(feature = "dev-ca")]
    if let Some(addr) = service_cfg.connect_addr {
        transport_cfg.resolver = Arc::new(crate::FixedLoopbackResolver(addr));
    }
    Ok(LiveTransport::new(transport_cfg))
}

/// Reads and atomically removes a staged [`STAGED_UNINSTALL_REQUEST_PATH`] from `storage` if present and fresh.
///
/// Stale (> 5 min) or malformed request files are removed and ignored cleanly so a prior crash never causes
/// a false uninstall report on a normal service restart.
#[must_use]
pub fn take_staged_uninstall_request(storage: &dyn Storage, now_wall_ms: u64) -> Option<LocalUninstallRequest> {
    let raw = match storage.read_file(STAGED_UNINSTALL_REQUEST_PATH, MAX_STAGED_UNINSTALL_REQUEST_BYTES) {
        Ok(bytes) => bytes,
        Err(StorageError::NotFound) => return None,
        Err(_) => {
            let _ = storage.remove_file(STAGED_UNINSTALL_REQUEST_PATH);
            return None;
        }
    };
    let _ = storage.remove_file(STAGED_UNINSTALL_REQUEST_PATH);
    let parsed = StagedUninstallRequest::parse_bytes(&raw).ok()?;
    if !parsed.is_fresh(now_wall_ms) {
        return None;
    }
    Some(parsed.into_core_request())
}

/// Persists the secret-free [`StagedUninstallStatus`] inside `storage` (best-effort).
pub fn write_staged_uninstall_status(storage: &dyn Storage, outcome: &UninstallReportOutcome) {
    let status = StagedUninstallStatus::from_outcome(outcome);
    let bytes = status.to_canonical_bytes();
    let _ = write_atomic(storage, STAGED_UNINSTALL_STATUS_PATH, &bytes, &OsRandom);
}

/// Performs a standalone authenticated local uninstall report directly as `LocalSystem` (`PR-182` to `PR-185`).
///
/// Callers must ensure the `OwnRMMAgent` service is stopped first so only one connection holds the device
/// identity (`PR-51`, `PR-184`).
pub fn report_local_uninstall_as_system(
    state_dir: &Path,
    mechanism: UninstallMechanism,
    actor: UninstallActorReport,
    receipt_timeout_ms: u64,
    agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    if !is_current_process_local_system().unwrap_or(false) {
        return Err(
            "`report-uninstall` requires NT AUTHORITY\\SYSTEM on Windows (administrators should run `ownrmm-agent uninstall`)"
                .to_owned(),
        );
    }
    let storage =
        WindowsStorage::for_service(state_dir.to_path_buf()).map_err(|e| format!("state custody check failed: {e}"))?;
    let keys = WindowsDpapiKeyCustody::for_service(state_dir.join("keys"))
        .map_err(|e| format!("SYSTEM key custody check failed: {e}"))?;
    let raw_cfg =
        storage.read_file("config.json", MAX_CONFIG_BYTES).map_err(|e| format!("failed to read config.json: {e}"))?;
    let service_cfg = ServiceConfig::parse_bytes(&raw_cfg).map_err(|e| format!("failed to parse config.json: {e}"))?;

    let signal = Arc::new(ServiceSignal::new().map_err(|e| format!("failed to create ServiceSignal: {e}"))?);
    let loop_cfg = AgentLoopConfig::new(service_cfg.origin.host(), agent_version);
    let mut driver = WindowsAgentDriver::new(
        storage,
        keys,
        state_dir.join("logs").join("agent.log"),
        state_dir.join("enroll.token"),
        signal,
    );
    let mut agent = AgentLoop::open(loop_cfg, &driver).map_err(|e| format!("failed to open agent store: {e}"))?;
    let mut transport = build_uninstall_transport(service_cfg, receipt_timeout_ms)?;

    let report_id = generate_report_id(&OsRandom).map_err(|e| format!("failed to generate report_id: {e}"))?;
    let req = LocalUninstallRequest {
        report_id,
        mechanism,
        actor,
        collected_at_ms: Some(SystemWallClock.unix_ms()),
        receipt_timeout_ms: receipt_timeout_ms
            .clamp(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS),
    };
    let outcome = agent.report_local_uninstall(&mut driver, &mut transport, req);
    Ok(StagedUninstallStatus::from_outcome(&outcome))
}

/// Orchestrates local Windows uninstall (`ownrmm-agent uninstall` and `installer/windows/uninstall.ps1`):
/// 1. Captures the invoking Windows user account (`TokenUser` + `LookupAccountSidW`, fallback `unknown`).
/// 2. Unless `skip_report` is set, delivers an authenticated `agent.uninstall_report` with bounded wait
///    (either directly when already running as `LocalSystem`, or by staging a custody-protected
///    `uninstall-report.request` and having the `LocalSystem` service flush it cleanly before stopping).
/// 3. Stops and deletes the SCM service (`DeleteService`), never hanging forever if offline or receipt missing.
pub fn run_local_uninstall(
    service_name: &str,
    explicit_state_dir: Option<&Path>,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
    skip_report: bool,
    agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    if let Ok(info) = query_service_config(service_name)
        && let Ok(registered) = verify_quoted_service_command(&info.binary_path_name)
    {
        super::recovery::refuse_beside_update(service_name, Path::new(&registered.exe_path))?;
    }
    let clamped_timeout = receipt_timeout_ms.clamp(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS);
    let state_dir = resolve_state_dir(service_name, explicit_state_dir);

    let report_status = if skip_report {
        StagedUninstallStatus::skipped()
    } else {
        attempt_pre_removal_report(service_name, &state_dir, mechanism, clamped_timeout, agent_version)
    };

    // Always stop & delete the SCM service regardless of whether the server was reachable (`PR-185.7`).
    uninstall_service(service_name)?;
    // After the service, which could take it again (`WU-162`). What stays, the scheduled task removes.
    if service_name == crate::DEFAULT_SERVICE_NAME {
        let _ = super::hold::release_for_good();
    }
    Ok(report_status)
}

pub(super) fn resolve_state_dir(service_name: &str, explicit_state_dir: Option<&Path>) -> PathBuf {
    if let Some(dir) = explicit_state_dir {
        return dir.to_path_buf();
    }
    if let Ok(info) = query_service_config(service_name)
        && let Ok(parsed) = verify_quoted_service_command(&info.binary_path_name)
        && let Some(dir) = parsed.state_dir
    {
        return PathBuf::from(dir);
    }
    PathBuf::from(DEFAULT_STATE_DIR)
}

fn attempt_pre_removal_report(
    service_name: &str,
    state_dir: &Path,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
    agent_version: Version,
) -> StagedUninstallStatus {
    // Quick check: if state dir lacks `config.json` or `identity.cache`, device is not enrolled.
    if !state_dir.join("config.json").is_file() || !state_dir.join("identity.cache").is_file() {
        return StagedUninstallStatus {
            status: "not_enrolled".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: None,
        };
    }

    // If the caller is already `LocalSystem`, stop the service first (`PR-51`, `PR-184`) and report directly.
    if is_current_process_local_system().unwrap_or(false) {
        let _ = stop_service(service_name);
        return match report_local_uninstall_as_system(
            state_dir,
            mechanism,
            capture_current_windows_actor(),
            receipt_timeout_ms,
            agent_version,
        ) {
            Ok(status) => status,
            Err(_) => StagedUninstallStatus {
                status: "missing_receipt".to_owned(),
                ack_status: None,
                reject_reason: None,
                confirmed_at_ms: None,
                report_id: None,
            },
        };
    }

    // Administrator caller: stage a custody-protected `uninstall-report.request` in `state_dir` so the
    // `LocalSystem` service transmits the report using its `SYSTEM`-only DPAPI device key (`D-11`).
    let Ok(storage) = WindowsStorage::for_service(state_dir.to_path_buf()) else {
        return StagedUninstallStatus {
            status: "missing_receipt".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: None,
        };
    };

    let Ok(report_id) = generate_report_id(&OsRandom) else {
        return StagedUninstallStatus {
            status: "missing_receipt".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: None,
        };
    };

    let staged = StagedUninstallRequest {
        report_id: report_id.clone(),
        mechanism,
        actor: capture_current_windows_actor(),
        staged_at_ms: SystemWallClock.unix_ms(),
        receipt_timeout_ms,
    };
    let Ok(staged_bytes) = staged.to_canonical_bytes() else {
        return StagedUninstallStatus {
            status: "missing_receipt".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: Some(report_id),
        };
    };

    let _ = storage.remove_file(STAGED_UNINSTALL_STATUS_PATH);
    if write_atomic(&storage, STAGED_UNINSTALL_REQUEST_PATH, &staged_bytes, &OsRandom).is_err() {
        return StagedUninstallStatus {
            status: "missing_receipt".to_owned(),
            ack_status: None,
            reject_reason: None,
            confirmed_at_ms: None,
            report_id: Some(report_id),
        };
    }

    let svc_state = query_service_current_state(service_name).ok();
    match svc_state {
        Some(SERVICE_RUNNING | SERVICE_START_PENDING) => {
            // Stop the running service: its `SERVICE_CONTROL_STOP` handler wakes the loop, consumes
            // `uninstall-report.request`, sends `agent.uninstall_report` over the live channel (or opens one
            // bounded channel if currently offline), writes `uninstall-report.status`, and stops cleanly.
            let _ = stop_service(service_name);
        }
        Some(SERVICE_STOPPED) if start_service(service_name).is_ok() => {
            // Start the stopped service briefly: `run_service_body` sees `uninstall-report.request` right at
            // startup, performs one bounded `report_local_uninstall`, writes `uninstall-report.status`, and
            // exits cleanly with `NO_ERROR`.
            let wait_limit = Duration::from_millis(receipt_timeout_ms.saturating_add(15_000));
            let deadline = Instant::now() + wait_limit;
            while Instant::now() < deadline {
                if matches!(query_service_current_state(service_name), Ok(SERVICE_STOPPED)) {
                    break;
                }
                thread::sleep(Duration::from_millis(150));
            }
            if !matches!(query_service_current_state(service_name), Ok(SERVICE_STOPPED)) {
                let _ = stop_service(service_name);
            }
        }
        _ => {}
    }

    // Always clean up staged request & status files before returning.
    let _ = storage.remove_file(STAGED_UNINSTALL_REQUEST_PATH);
    let parsed_status = storage
        .read_file(STAGED_UNINSTALL_STATUS_PATH, MAX_STAGED_UNINSTALL_STATUS_BYTES)
        .ok()
        .and_then(|bytes| StagedUninstallStatus::parse_bytes(&bytes).ok());
    let _ = storage.remove_file(STAGED_UNINSTALL_STATUS_PATH);

    parsed_status.unwrap_or(StagedUninstallStatus {
        status: "missing_receipt".to_owned(),
        ack_status: None,
        reject_reason: None,
        confirmed_at_ms: None,
        report_id: Some(report_id),
    })
}

/// `CreateProcessW` flags for the detached Session 0 Windows PowerShell 5.1 cleanup worker (`PR-183`).
///
/// Uses `CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT` and deliberately omits
/// `DETACHED_PROCESS`: per Microsoft's Win32 process creation flags specification, `CREATE_NO_WINDOW` is
/// ignored when combined with `DETACHED_PROCESS`, causing Windows PowerShell 5.1's ConsoleHost to exit `0`
/// immediately without executing `-File cleanup.ps1`.
pub(super) const DETACHED_CLEANUP_CREATION_FLAGS: u32 =
    CREATE_NO_WINDOW | CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT;

/// Initiates detached Session 0 Windows self-removal after a confirmed remote `agent.uninstall` receipt
/// (`PR-183`, `PR-185`, `PR-135`, `PR-138`, `TM-16`, `TM-39`, `TM-49`).
///
/// Steps performed safely as `LocalSystem` right before the service exits cleanly (`NO_ERROR`):
/// 1. Marks the SCM service for deletion (`DeleteService`) so SCM never restarts it (`SC_ACTION_RESTART`).
/// 2. Immediately zeroes and unlinks `LocalSystem` DPAPI device keys and cached policy.
/// 3. Stages the compile-time constant PowerShell 5.1 cleanup script (`DETACHED_CLEANUP_SCRIPT_PS1`) inside
///    the protected state directory (`SDDL_STATE_DIR`).
/// 4. Resolves `%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe` via `GetSystemDirectoryW` +
///    `AclPolicy::SystemBinary` (never searching `PATH`), builds an explicit minimal Unicode environment
///    block carrying `OWNRMM_CLEANUP_*` paths (zero command-line path interpolation), sets `CWD = System32`
///    (so cleanup holds no handle on `install_dir` or `state_dir`), and spawns detached with
///    `bInheritHandles = FALSE` and [`DETACHED_CLEANUP_CREATION_FLAGS`].
pub fn begin_windows_remote_uninstall(
    service_name: Option<&str>,
    storage: &WindowsStorage,
    keys: &WindowsDpapiKeyCustody,
    exe_path: Option<&Path>,
) -> LocalUninstallAction {
    // 1. Say that this identity is finished before deleting the SCM service (`PK-22`, `Q-266`). If `removal.pending`
    //    cannot be written on disk (for example on a full disk), fall back to the non-volatile HKLM marker under
    //    `HKLM\SOFTWARE\OwnRMM Removal`. Roll back whichever marker was written if `DeleteService` fails.
    let marked = write_atomic(storage, REMOVAL_MARK, b"", &OsRandom).is_ok();
    let marked_in_hklm = if marked { false } else { super::removal_mark::write_fallback_mark(storage.root()).is_ok() };
    if let Some(svc) = service_name
        && let Err(err) = delete_service_only(svc)
    {
        if marked {
            let _ = storage.remove_file(REMOVAL_MARK);
        }
        if marked_in_hklm {
            let _ = super::removal_mark::clear_fallback_mark(storage.root());
        }
        return LocalUninstallAction::Failed(format!("DeleteService failed: {err}"));
    }

    // 2. Attempt Windows Update hold release BEFORE erasing keys (`Q-263`, `WU-162`, `PK-21`, `PK-22`).
    //    Bounded to 30 s and preserves the `WU-163` fallback on value-delete failure. This process ends right after
    //    and never takes the hold again.
    if service_name == Some(crate::DEFAULT_SERVICE_NAME) {
        let _ = super::hold::release_for_good();
    }

    // 3. Cryptographically zero and unlink device private keys and cached policy right now.
    let _ = keys.erase_seed(KeySlot::Active);
    let _ = keys.erase_seed(KeySlot::Pending);
    let _ = keys.erase_policy_record();

    // The disk may be full. Without `removal.pending` the detached worker cannot be staged, so erase `identity.cache`
    // here; any HKLM fallback removal marker stays so a later PK-19 removal or PK-13 install wipes leftovers before
    // clearing it (`PK-22`, `Q-266`).
    if !marked {
        let _ = storage.remove_file(IDENTITY_CACHE_PATH);
        return LocalUninstallAction::Failed("failed to write the removal mark".to_owned());
    }

    // SAFETY: `GetCurrentProcessId` takes no arguments and is always safe.
    let pid = unsafe { GetCurrentProcessId() };
    spawn_detached_cleanup_worker(storage, exe_path, pid)
}

/// Stages and spawns the detached PowerShell 5.1 cleanup worker (`PR-183`, `PR-135`, `PR-138`).
///
/// The worker's process handle is closed right away: the service exits and never waits for it.
fn spawn_detached_cleanup_worker(
    storage: &WindowsStorage,
    exe_path: Option<&Path>,
    wait_pid: u32,
) -> LocalUninstallAction {
    match launch_detached_cleanup_worker(storage, exe_path, wait_pid) {
        Ok(_process) => LocalUninstallAction::Initiated,
        Err(message) => LocalUninstallAction::Failed(message),
    }
}

/// Stages the cleanup script, starts the worker and returns its process handle, so that a test can tell a
/// worker that is still running from one that ended without removing its directories.
///
/// Passing `wait_pid = 0` skips waiting for a parent PID (used by Windows regression tests).
pub(super) fn launch_detached_cleanup_worker(
    storage: &WindowsStorage,
    exe_path: Option<&Path>,
    wait_pid: u32,
) -> Result<OwnedHandle, String> {
    // 3. Stage the built-in static cleanup script inside the protected state directory (`SDDL_STATE_DIR`).
    let script_bytes =
        match prepare_staged_script_bytes(Interpreter::Powershell, DETACHED_CLEANUP_SCRIPT_PS1.as_bytes()) {
            Ok(b) => b,
            Err(err) => return Err(format!("failed to prepare cleanup script: {err}")),
        };
    if let Err(err) = write_atomic(storage, DETACHED_CLEANUP_SCRIPT_REL_PATH, &script_bytes, &OsRandom) {
        return Err(format!("failed to stage cleanup script: {err}"));
    }

    // 4. Resolve and custody-verify fixed Windows PowerShell 5.1 executable (`PR-138`, `TM-49`).
    let ps_exe = match resolve_trusted_interpreter(Interpreter::Powershell) {
        Ok(p) => p,
        Err(err) => return Err(format!("trusted PowerShell unavailable: {err}")),
    };
    let sys_dir = match windows_system_directory() {
        Ok(d) => d,
        Err(err) => return Err(format!("GetSystemDirectoryW failed: {err}")),
    };

    let state_dir_path = storage.root().to_path_buf();
    let script_full_path = state_dir_path.join(DETACHED_CLEANUP_SCRIPT_REL_PATH);
    let (Some(ps_str), Some(script_str), Some(state_str)) =
        (ps_exe.to_str(), script_full_path.to_str(), state_dir_path.to_str())
    else {
        return Err("non-UTF-8 Windows cleanup path".to_owned());
    };
    let cmd_line = match format_powershell_command_line(ps_str, script_str) {
        Ok(c) => c,
        Err(err) => return Err(format!("invalid cleanup command line: {err}")),
    };

    // 5. Build minimal explicit Unicode environment carrying target PID and verified paths (`PR-135`).
    let mut extra_env: BTreeMap<String, String> = BTreeMap::new();
    extra_env.insert("OWNRMM_CLEANUP_PID".to_owned(), wait_pid.to_string());
    extra_env.insert("OWNRMM_CLEANUP_STATE_DIR".to_owned(), state_str.to_owned());

    if let Some(exe) = exe_path
        && verify_path_custody(exe, AclPolicy::ProgramBinary, true).is_ok()
        && let Some(exe_str) = exe.to_str()
    {
        extra_env.insert("OWNRMM_CLEANUP_EXE_PATH".to_owned(), exe_str.to_owned());
        if let Some(parent) = exe.parent()
            && let Some(parent_str) = parent.to_str()
            && is_safe_removable_install_dir(parent_str, exe_str)
        {
            extra_env.insert("OWNRMM_CLEANUP_INSTALL_DIR".to_owned(), parent_str.to_owned());
        }
    }

    let profile_dir = format!(r"{sys_dir}\config\systemprofile");
    let temp_dir = format!(r"{sys_dir}\config\systemprofile\AppData\Local\Temp");
    #[cfg(target_arch = "aarch64")]
    let arch = "ARM64";
    #[cfg(not(target_arch = "aarch64"))]
    let arch = "AMD64";
    let base_env = match build_windows_base_env(&sys_dir, "LOCAL", &temp_dir, &profile_dir, arch, 1) {
        Ok(b) => b,
        Err(err) => return Err(format!("failed to build cleanup base env: {err}")),
    };
    let mut env_block = match build_unicode_environment_block(&base_env, &extra_env) {
        Ok(b) => b,
        Err(err) => return Err(format!("failed to build cleanup env block: {err}")),
    };

    let Ok(app_w) = path_to_wide_null(&ps_exe) else {
        secure_zero_u16(&mut env_block);
        return Err("invalid PowerShell path".to_owned());
    };
    let Ok(mut cmd_w) = to_wide_null(&cmd_line) else {
        secure_zero_u16(&mut env_block);
        return Err("invalid cleanup command line".to_owned());
    };
    let Ok(cwd_w) = to_wide_null(&sys_dir) else {
        secure_zero_u16(&mut env_block);
        return Err("invalid System32 CWD".to_owned());
    };

    let mut si: STARTUPINFOW = unsafe { mem::zeroed() };
    si.cb = u32::try_from(size_of::<STARTUPINFOW>()).unwrap_or(0);
    let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };

    // SAFETY: fixed `lpApplicationName` (`ps_exe`), mutable NUL-terminated `cmd_w`, `bInheritHandles = 0`
    // (zero leaked handles), `DETACHED_CLEANUP_CREATION_FLAGS` (`CREATE_NO_WINDOW |
    // CREATE_NEW_PROCESS_GROUP | CREATE_UNICODE_ENVIRONMENT`, never `DETACHED_PROCESS`), and
    // `lpCurrentDirectory = System32` so the cleanup worker never locks `install_dir` or `state_dir`.
    let ok = unsafe {
        CreateProcessW(
            app_w.as_ptr(),
            cmd_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            DETACHED_CLEANUP_CREATION_FLAGS,
            env_block.as_ptr().cast::<c_void>(),
            cwd_w.as_ptr(),
            &si,
            &mut pi,
        )
    };
    secure_zero_u16(&mut env_block);

    if ok == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        return Err(format!("CreateProcessW(cleanup) failed: Win32 error {code}"));
    }

    // Closes the primary thread's handle now; the caller owns the process handle.
    drop(OwnedHandle::new(pi.hThread));
    OwnedHandle::new(pi.hProcess).ok_or_else(|| "CreateProcessW(cleanup) returned no process handle".to_owned())
}
