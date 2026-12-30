//! Windows Service Control Manager (SCM) lifecycle, failure-recovery policy, and service dispatcher (`P1.6c`,
//! `TM-9`, `TM-39`, `TM-40`, `PR-53`, `PR-146`).
//!
//! - Runs under `LocalSystem` (`lpServiceStartName = null`) with `SERVICE_WIN32_OWN_PROCESS` and
//!   `SERVICE_AUTO_START` (no hard network dependency so the service boots before the network is up and
//!   enforces its cached policy offline while backing off under `PR-104`).
//! - Always quotes the registered binary path (`TM-39`) and verifies it back via `QueryServiceConfigW`.
//! - Configures escalating SCM restart-on-failure actions (`5 s -> 30 s -> 120 s`, 24 h reset period,
//!   `fFailureActionsOnNonCrashFailures = TRUE`) paired with durable [`RestartThrottle`] protection.
//! - Handles `SERVICE_CONTROL_STOP`, `SHUTDOWN`, `PRESHUTDOWN`, `INTERROGATE`, and `POWEREVENT`
//!   (`PBT_APMRESUMEAUTOMATIC` / `PBT_APMRESUMESUSPEND`), pumping `SERVICE_STOP_PENDING` checkpoints while
//!   terminating running work cleanly so SCM never sees a hung shutdown.

#![expect(unsafe_code, reason = "Win32 SCM service registration and dispatcher live under crates/ownrmm-agent/src/os/")]

use std::ffi::c_void;
use std::mem::size_of;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, AtomicU32, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{AgentDriver, Storage, StorageError};
use ownrmm_agent_core::store::{read_identity_state, write_atomic};
use ownrmm_agent_core::terminal::Terminals;
use ownrmm_agent_core::transport::TransportConfig;
use ownrmm_agent_core::trust::TrustText;
use ownrmm_proto::encoding::Version;
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::update::Phase;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_CALL_NOT_IMPLEMENTED, ERROR_INSUFFICIENT_BUFFER, ERROR_SERVICE_ALREADY_RUNNING,
    ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_EXISTS, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SERVICE_NOT_ACTIVE,
    GENERIC_WRITE, GetLastError, NO_ERROR,
};
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegFlushKey, RegOpenKeyExW};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfig2W, QueryServiceConfigW, QueryServiceStatusEx,
    RegisterServiceCtrlHandlerExW, SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_ALL_ACCESS, SC_MANAGER_CONNECT,
    SC_STATUS_PROCESS_INFO, SERVICE_ACCEPT_POWEREVENT, SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN,
    SERVICE_ACCEPT_STOP, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG, SERVICE_CONFIG_DESCRIPTION,
    SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_POWEREVENT, SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP,
    SERVICE_DESCRIPTIONW, SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONS_FLAG,
    SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS, SERVICE_RUNNING,
    SERVICE_START, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STATUS_CURRENT_STATE, SERVICE_STATUS_HANDLE,
    SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED, SERVICE_TABLE_ENTRYW,
    SERVICE_USER_DEFINED_CONTROL, SERVICE_WIN32_OWN_PROCESS, SetServiceStatus, StartServiceCtrlDispatcherW,
    StartServiceW,
};

use super::acl::{
    AclPolicy, CustodyError, SDDL_STATE_DIR, ensure_own_protected_dir, ensure_protected_dir,
    ensure_system_only_dir_for_install, verify_path_custody,
};
use super::dpapi::WindowsDpapiKeyCustody;
use super::driver::{ServiceSignal, WindowsAgentDriver, WindowsMonotonicClock};
use super::handle::{OwnedScHandle, to_wide_null, wide_ptr_to_string};
use super::own_folder;
use super::registry::OwnedHkey;
use super::storage::WindowsStorage;
use super::terminal::ConPtyHost;
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::msi_setup::{Asked, classify_service_command, plan_trust};
use crate::os::service_path::{format_quoted_service_command, verify_quoted_service_command};
use crate::os::throttle::{RestartThrottle, ThrottleConfig};

/// Default Windows service display name.
pub const DEFAULT_SERVICE_DISPLAY_NAME: &str = "OwnRMM Agent";
/// Default Windows service description.
pub const DEFAULT_SERVICE_DESCRIPTION: &str = "OwnRMM remote monitoring and management agent";
/// Default protected state root directory on Windows.
pub const DEFAULT_STATE_DIR: &str = r"C:\ProgramData\OwnRMM";
/// Relative filename inside `state_dir` for the protected one-time enrollment token (`PR-133`, `TM-39`).
pub const ENROLL_TOKEN_FILE_NAME: &str = crate::os::msi_setup::ENROLL_TOKEN_FILE_NAME;
/// Relative filename inside `state_dir` signaling a deliberate local administrator identity reset (`PR-133`, `Q-55`).
pub const RESET_IDENTITY_REQUEST_PATH: &str = "reset-identity.request";

/// The control code that says "an administrator left a request in the state folder" (`SI-57`). Codes from 128 to 255 are a
/// service's own. Windows lets every signed-in user send one, so it carries nothing and only makes the agent look.
const LOCAL_REQUEST_CONTROL: u32 = 128;

/// Win32 `WM_POWERBROADCAST` resume event codes (Microsoft Docs: `WM_POWERBROADCAST`).
const PBT_APMSUSPEND: u32 = 0x0004;
const PBT_APMRESUMESUSPEND: u32 = 0x0007;
const PBT_APMRESUMEAUTOMATIC: u32 = 0x0012;

/// SCM failure-recovery delays (ms): 5 s, 30 s, 120 s with 24-hour reset period.
pub const FAILURE_RESET_PERIOD_S: u32 = 86_400;
/// Restart delays for SCM failure recovery actions (`SC_ACTION_RESTART`).
pub const FAILURE_RESTART_DELAYS_MS: [u32; 3] = [5_000, 30_000, 120_000];

/// Maximum time `start_service` / `stop_service` polls SCM for the target state.
const SCM_STATE_WAIT_TIMEOUT: Duration = Duration::from_secs(30);

/// Queried SCM configuration snapshot for verification and tests.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfigInfo {
    /// Registered `lpBinaryPathName`.
    pub binary_path_name: String,
    /// Registered `lpServiceStartName` (typically `LocalSystem`).
    pub service_start_name: String,
    /// `dwServiceType`.
    pub service_type: u32,
    /// `dwStartType`.
    pub start_type: u32,
    /// Failure action reset period (seconds).
    pub failure_reset_period_s: u32,
    /// Restart delays configured in `SERVICE_CONFIG_FAILURE_ACTIONS` (ms).
    pub failure_restart_delays_ms: Vec<u32>,
    /// Whether `fFailureActionsOnNonCrashFailures` is enabled.
    pub failure_actions_on_non_crash: bool,
}

/// Options for installing the OwnRMM Windows service.
#[derive(Debug, Clone)]
pub struct InstallOptions {
    /// Windows service short name (default: [`DEFAULT_SERVICE_NAME`]).
    pub service_name: String,
    /// Display name shown in Services console.
    pub display_name: String,
    /// Absolute path to the agent executable (`ownrmm-agent.exe`).
    pub exe_path: PathBuf,
    /// Protected state directory (default: [`DEFAULT_STATE_DIR`]).
    pub state_dir: PathBuf,
    /// Optional service configuration to write atomically to `<state_dir>\config.json`.
    pub config: Option<ServiceConfig>,
    /// Optional enrollment token read from protected input (never CLI argv) to stage atomically into
    /// `<state_dir>\enroll.token` with `SE_DACL_PROTECTED` (`PR-8`, `PR-133`, `TM-39`).
    pub enroll_token: Option<EnrollmentToken>,
    /// What was said about signed-script mode (`PK-24`, item 6).
    pub trust: Asked,
    /// Whether to enforce admin-only ancestors on `exe_path` and `state_dir` (`true` in production; `false`
    /// only in `%TEMP%`-rooted tests).
    pub check_ancestors_admin_only: bool,
}

/// Installs (or verifies and registers) the OwnRMM Windows service under `LocalSystem` with:
/// - Quoted binary path (`TM-39`),
/// - Protected state, logs, and `SYSTEM`-only `keys` directories (`TM-39`, `D-11`),
/// - `SERVICE_AUTO_START` with no network dependency (boot before network),
/// - Escalating SCM restart-on-failure actions + non-crash failure flag.
///
/// # Errors
///
/// Returns a descriptive error string if custody verification, directory setup, or SCM registration fails.
pub fn install_service(opts: &InstallOptions) -> Result<ServiceConfigInfo, String> {
    let exe_str = opts.exe_path.to_str().ok_or_else(|| "executable path must be valid UTF-8".to_owned())?;
    let state_str = opts.state_dir.to_str().ok_or_else(|| "state directory path must be valid UTF-8".to_owned())?;
    // Before the first write: a service that runs alone writes what the PC trusts (`SI-57`).
    let there =
        open_scm(SC_MANAGER_CONNECT).and_then(|scm| open_service(scm.raw(), &opts.service_name, SERVICE_QUERY_STATUS));
    if there.is_ok() {
        return Err(format!("service `{}` already exists; uninstall first before reinstalling", opts.service_name));
    }

    super::recovery::refuse_beside_update(&opts.service_name, &opts.exe_path)?;

    // Validate executable custody before registering it to run as LocalSystem (`TM-39`).
    verify_path_custody(&opts.exe_path, AclPolicy::ProgramBinary, opts.check_ancestors_admin_only)
        .map_err(|e| format!("executable custody check failed: {e}"))?;

    // Format and double-check the quoted SCM command line (`TM-39`).
    let custom_state = if state_str.eq_ignore_ascii_case(DEFAULT_STATE_DIR) { None } else { Some(state_str) };
    let quoted_cmd =
        format_quoted_service_command(exe_str, custom_state).map_err(|e| format!("invalid service path: {e}"))?;
    verify_quoted_service_command(&quoted_cmd)
        .map_err(|e| format!("quoted service command verification failed: {e}"))?;

    // Provision protected state, logs, and SYSTEM-only keys directories (`TM-39`, `D-11`).
    // A folder that somebody else made is refused and not taken over: what is inside it could be theirs too (`PK-9`).
    if opts.check_ancestors_admin_only {
        // What Windows Installer may have scheduled for a program that was held open would hit the new one (`PK-18`).
        opts.exe_path
            .parent()
            .map_or(Ok(()), |dir| super::msi::forget_scheduled(dir, &[]))
            .map_err(|e| e.to_string())?;
        own_folder::claim(&opts.state_dir)
    } else {
        ensure_protected_dir(&opts.state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, false)
    }
    .map_err(|e| format!("failed to secure state directory: {e}"))?;
    // Refuse while either `removal.pending` or the HKLM fallback removal marker exists, failing closed if either
    // check cannot be read (`PK-13`, `PK-22`, `Q-266`).
    let disk_marked = match std::fs::symlink_metadata(opts.state_dir.join(crate::os::msi_setup::REMOVAL_MARK)) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(err) => return Err(format!("failed to check unfinished removal mark on disk: {err}")),
    };
    let hklm_marked = super::removal_mark::has_fallback_mark(&opts.state_dir)
        .map_err(|err| format!("failed to check HKLM fallback removal marker: {err:?}"))?;
    if disk_marked || hklm_marked {
        return Err(
            "an earlier agent is still being removed from this PC. Wait a minute and try again. If it stays like \
                    this, install the agent's package (msiexec /i), which clears what is left."
                .to_owned(),
        );
    }
    ensure_protected_dir(
        &opts.state_dir.join("logs"),
        SDDL_STATE_DIR,
        AclPolicy::ProtectedState,
        opts.check_ancestors_admin_only,
    )
    .map_err(|e| format!("failed to secure logs directory: {e}"))?;
    ensure_system_only_dir_for_install(&opts.state_dir.join("keys"), opts.check_ancestors_admin_only)
        .map_err(|e| format!("failed to secure SYSTEM-only keys directory: {e}"))?;

    // Write `config.json` and optional `enroll.token` atomically inside the protected state directory.
    if opts.config.is_some() || opts.enroll_token.is_some() {
        let storage = open_install_storage(&opts.state_dir, opts.check_ancestors_admin_only)?;
        if let Some(cfg) = &opts.config {
            // Decided before anything is written, as the package does it.
            let text = match storage.read_file("config.json", MAX_CONFIG_BYTES) {
                Err(StorageError::NotFound) => TrustText::Absent,
                _ => super::trust::read_text(&storage),
            };
            let enrolled = read_identity_state(&storage).map_or(true, |identity| identity.device_id().is_some());
            let plan = plan_trust(&storage, &text, enrolled, &opts.trust, SystemWallClock.unix_ms())
                .map_err(|refusal| refusal.to_string())?;
            let cfg = ServiceConfig { trust: plan.text.clone(), ..cfg.clone() };
            let bytes = cfg.to_canonical_bytes().map_err(|e| format!("failed to encode config.json: {e}"))?;
            write_atomic(&storage, "config.json", &bytes, &OsRandom)
                .map_err(|e| format!("failed to write config.json atomically: {e}"))?;
            plan.carry_out(&storage, &OsRandom).map_err(|refusal| refusal.to_string())?;
        }
        if let Some(token) = &opts.enroll_token {
            write_atomic(&storage, ENROLL_TOKEN_FILE_NAME, token.expose().as_bytes(), &OsRandom)
                .map_err(|e| format!("failed to stage protected enrollment token: {e}"))?;
        }
    }

    let scm = open_scm(SC_MANAGER_ALL_ACCESS)?;
    let svc_name_w = to_wide_null(&opts.service_name).map_err(|e| e.to_owned())?;
    let disp_name_w = to_wide_null(&opts.display_name).map_err(|e| e.to_owned())?;
    let bin_cmd_w = to_wide_null(&quoted_cmd).map_err(|e| e.to_owned())?;

    // SAFETY: all wide pointers are NUL-terminated; `lpServiceStartName = null` runs as `LocalSystem`;
    // `lpDependencies = null` allows starting at boot before networking is up.
    let raw_svc = unsafe {
        CreateServiceW(
            scm.raw(),
            svc_name_w.as_ptr(),
            disp_name_w.as_ptr(),
            SERVICE_ALL_ACCESS,
            SERVICE_WIN32_OWN_PROCESS,
            SERVICE_AUTO_START,
            SERVICE_ERROR_NORMAL,
            bin_cmd_w.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    };
    let svc = match OwnedScHandle::new(raw_svc) {
        Some(h) => h,
        None => {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_SERVICE_EXISTS {
                return Err(format!(
                    "service `{}` already exists; uninstall first before reinstalling",
                    opts.service_name
                ));
            }
            if code == ERROR_SERVICE_MARKED_FOR_DELETE {
                return Err(format!(
                    "service `{}` is marked for deletion by SCM; close open service handles and retry",
                    opts.service_name
                ));
            }
            return Err(format!("CreateServiceW failed with Win32 error {code}"));
        }
    };

    configure_service_metadata_and_recovery(svc.raw())?;
    query_service_config_handle(svc.raw())
}

/// Flushes `HKLM\SYSTEM\CurrentControlSet\Services` to disk so a retargeted service path or fail-closed disable
/// survives an immediate power cut (`PK-18`, items 2–3).
fn flush_services_registry() {
    let Ok(key_w) = to_wide_null(r"SYSTEM\CurrentControlSet\Services") else { return };
    let mut raw = ptr::null_mut();
    // SAFETY: `key_w` is NUL-terminated; `OwnedHkey` closes `raw` on drop.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut raw) } == 0
        && !raw.is_null()
    {
        let handle = OwnedHkey::new(raw);
        // SAFETY: `handle` is a valid open registry key handle.
        unsafe {
            let _ = RegFlushKey(handle.raw());
        }
    }
}

/// Checks the service that Windows Installer registered, retargets it from `ownrmm-agent.rollback.exe` back to
/// `ownrmm-agent.exe` if needed, and sets its restart rules (`PK-12`).
///
/// The package's own tables register it, so that a rollback takes it back. They cannot set the restart rules reliably.
///
/// # Errors
///
/// What is wrong with the registration. Nothing is changed then.
pub fn tune_registered_service(service_name: &str, exe_path: &Path) -> Result<(), String> {
    retarget_and_tune_registered_service(service_name, exe_path, exe_path)
}

/// Verifies that `service_name` is registered for OwnRMM inside `canonical_exe`'s folder (`ownrmm-agent.exe` or
/// `ownrmm-agent.rollback.exe`, `LocalSystem`, `SERVICE_WIN32_OWN_PROCESS`, `SERVICE_AUTO_START`, no `--state-dir`),
/// updates `lpBinaryPathName` to the strictly quoted `target_exe` when needed (`TM-39`), verifies read-back, flushes
/// SCM, and configures description and restart rules (`PK-12`, `PK-17`, `PK-18` item 3).
///
/// # Errors
///
/// Returns an error without modifying SCM if custody, current registration, or read-back verification fails.
pub fn retarget_and_tune_registered_service(
    service_name: &str,
    canonical_exe: &Path,
    target_exe: &Path,
) -> Result<(), String> {
    verify_path_custody(target_exe, AclPolicy::ProgramBinary, true)
        .map_err(|e| format!("target service binary custody check failed: {e}"))?;
    let canonical_str = canonical_exe.to_str().ok_or_else(|| "canonical path must be valid UTF-8".to_owned())?;
    let target_str = target_exe.to_str().ok_or_else(|| "target path must be valid UTF-8".to_owned())?;
    let expected = format_quoted_service_command(target_str, None).map_err(|e| e.to_string())?;
    verify_quoted_service_command(&expected).map_err(|e| e.to_string())?;
    if classify_service_command(&expected, canonical_str, false).is_none() {
        return Err("target service path is not an allowed program in the agent folder".to_owned());
    }

    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_ALL_ACCESS)?;
    let info = query_service_config_handle(svc.raw())?;
    if classify_service_command(&info.binary_path_name, canonical_str, false).is_none()
        || !info.service_start_name.eq_ignore_ascii_case("LocalSystem")
        || info.service_type != SERVICE_WIN32_OWN_PROCESS
        || info.start_type != SERVICE_AUTO_START
    {
        return Err("the service is registered with another program, account or start type".to_owned());
    }
    if !info.binary_path_name.trim_end().eq_ignore_ascii_case(&expected) {
        let wide = to_wide_null(&expected).map_err(|e| e.to_owned())?;
        // SAFETY: `svc` has `SERVICE_ALL_ACCESS` and `wide` is NUL-terminated UTF-16.
        if unsafe {
            ChangeServiceConfigW(
                svc.raw(),
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                SERVICE_NO_CHANGE,
                wide.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        } == 0
        {
            // SAFETY: thread-local error code.
            return Err(format!("ChangeServiceConfigW(BinaryPathName) failed: Win32 error {}", unsafe {
                GetLastError()
            }));
        }
        flush_services_registry();
        let after = query_service_config_handle(svc.raw())?;
        if !after.binary_path_name.trim_end().eq_ignore_ascii_case(&expected) {
            return Err("service binary path did not match expected value after retargeting".to_owned());
        }
    }
    configure_service_metadata_and_recovery(svc.raw())
}

/// Retargets an OwnRMM service between `ownrmm-agent.rollback.exe` and `ownrmm-agent.exe` inside `canonical_exe`'s
/// folder, preserving any existing `--state-dir`, verifying read-back, and flushing SCM (`PK-18` item 3).
///
/// Returns `Ok(true)` if `lpBinaryPathName` was changed, or `Ok(false)` if it already matched `target_exe`.
///
/// # Errors
///
/// Returns an error if custody fails, the registered service is not an OwnRMM service in `canonical_exe`'s folder,
/// or SCM rejects/fails read-back of the update.
pub fn retarget_service_preserving_state_dir(
    service_name: &str,
    canonical_exe: &Path,
    target_exe: &Path,
) -> Result<bool, String> {
    verify_path_custody(target_exe, AclPolicy::ProgramBinary, true)
        .map_err(|e| format!("target service binary custody check failed: {e}"))?;
    let canonical_str = canonical_exe.to_str().ok_or_else(|| "canonical path must be valid UTF-8".to_owned())?;
    let target_str = target_exe.to_str().ok_or_else(|| "target path must be valid UTF-8".to_owned())?;

    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_QUERY_CONFIG | SERVICE_CHANGE_CONFIG)?;
    let info = query_service_config_handle(svc.raw())?;
    if !info.service_start_name.eq_ignore_ascii_case("LocalSystem") || info.service_type != SERVICE_WIN32_OWN_PROCESS {
        return Err("the service is registered with another account or service type".to_owned());
    }
    let Some(current) = classify_service_command(&info.binary_path_name, canonical_str, true) else {
        return Err("the service is registered with another program".to_owned());
    };
    let expected =
        format_quoted_service_command(target_str, current.state_dir.as_deref()).map_err(|e| e.to_string())?;
    verify_quoted_service_command(&expected).map_err(|e| e.to_string())?;
    if classify_service_command(&expected, canonical_str, true).is_none() {
        return Err("target service path is not an allowed program in the agent folder".to_owned());
    }
    if info.binary_path_name.trim_end().eq_ignore_ascii_case(&expected) {
        return Ok(false);
    }

    let wide = to_wide_null(&expected).map_err(|e| e.to_owned())?;
    // SAFETY: `svc` has `SERVICE_CHANGE_CONFIG` and `wide` is NUL-terminated UTF-16.
    if unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            SERVICE_NO_CHANGE,
            wide.as_ptr(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("ChangeServiceConfigW(BinaryPathName) failed: Win32 error {}", unsafe { GetLastError() }));
    }
    flush_services_registry();
    let after = query_service_config_handle(svc.raw())?;
    if !after.binary_path_name.trim_end().eq_ignore_ascii_case(&expected) {
        return Err("service binary path did not match expected value after retargeting".to_owned());
    }
    Ok(true)
}

/// Disables `service_name` in SCM (`SERVICE_DISABLED`) and flushes the services key so Windows Installer's
/// `StopServices` rollback cannot start the wrong pre-cutoff program when `KeptRestore::Unresolved` fails closed
/// (`PK-18`, item 6).
pub fn disable_service_for_fail_closed(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_CHANGE_CONFIG)?;
    // SAFETY: `svc` has `SERVICE_CHANGE_CONFIG`.
    if unsafe {
        ChangeServiceConfigW(
            svc.raw(),
            SERVICE_NO_CHANGE,
            SERVICE_DISABLED,
            SERVICE_NO_CHANGE,
            ptr::null(),
            ptr::null(),
            ptr::null_mut(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
            ptr::null(),
        )
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("ChangeServiceConfigW(DISABLED) failed: Win32 error {}", unsafe { GetLastError() }));
    }
    flush_services_registry();
    Ok(())
}

fn open_install_storage(state_dir: &Path, check_ancestors_admin_only: bool) -> Result<WindowsStorage, String> {
    if check_ancestors_admin_only {
        WindowsStorage::for_service(state_dir.to_path_buf())
    } else {
        WindowsStorage::for_dir_unchecked_ancestors(state_dir.to_path_buf())
    }
    .map_err(|e| format!("failed to open protected state storage: {e}"))
}

/// Atomically stages a one-time protected enrollment token inside `state_dir\enroll.token` using
/// [`WindowsStorage`] (`SDDL_STATE_DIR`, `SE_DACL_PROTECTED`, zero reparse-point traversal; `PR-8`,
/// `PR-133`, `TM-39`, `TM-40`).
///
/// # Errors
///
/// Returns a secret-free error string if custody verification or atomic write fails.
pub fn stage_enrollment_token(
    state_dir: &Path,
    token: &EnrollmentToken,
    check_ancestors_admin_only: bool,
) -> Result<(), String> {
    let storage = open_install_storage(state_dir, check_ancestors_admin_only)?;
    write_atomic(&storage, ENROLL_TOKEN_FILE_NAME, token.expose().as_bytes(), &OsRandom)
        .map_err(|e| format!("failed to stage protected enrollment token: {e}"))
}

/// Stages a protected local administrator identity-reset request (`PR-133`, `Q-55`, `TM-39`) and optional
/// replacement enrollment token inside `state_dir`.
///
/// On the next `OwnRMMAgent` service startup (running as `LocalSystem`), [`process_pending_identity_reset`]
/// verifies custody of `reset-identity.request`, erases the `SYSTEM`-only DPAPI keys and prior identity/cache
/// state, removes the request file, and enrolls fresh if a token was staged.
///
/// # Errors
///
/// Returns a secret-free error string if custody verification or atomic write fails.
pub fn request_identity_reset(
    state_dir: &Path,
    new_token: Option<&EnrollmentToken>,
    check_ancestors_admin_only: bool,
) -> Result<(), String> {
    let storage = open_install_storage(state_dir, check_ancestors_admin_only)?;
    write_atomic(&storage, RESET_IDENTITY_REQUEST_PATH, b"reset\n", &OsRandom)
        .map_err(|e| format!("failed to write protected identity reset request: {e}"))?;
    if let Some(token) = new_token {
        write_atomic(&storage, ENROLL_TOKEN_FILE_NAME, token.expose().as_bytes(), &OsRandom)
            .map_err(|e| format!("failed to stage replacement enrollment token: {e}"))?;
    }
    Ok(())
}

/// Executes any pending administrator identity-reset request (`PR-133`, `Q-55`) before entering the channel
/// loop, removing `reset-identity.request` after `local_reset_identity` succeeds.
///
/// Returns `Ok(true)` if an identity reset was performed, or `Ok(false)` if none was requested.
///
/// # Errors
///
/// Returns an error if reading a present request fails custody checks or if erasing identity/keys fails.
pub fn process_pending_identity_reset<D: AgentDriver>(agent: &mut AgentLoop, driver: &mut D) -> Result<bool, String> {
    match driver.storage().read_file(RESET_IDENTITY_REQUEST_PATH, 64) {
        Ok(_) => {
            agent.local_reset_identity(driver).map_err(|e| format!("failed to execute local identity reset: {e}"))?;
            let _ = driver.storage().remove_file(RESET_IDENTITY_REQUEST_PATH);
            Ok(true)
        }
        Err(StorageError::NotFound) => Ok(false),
        Err(err) => Err(format!("failed to read identity reset request: {err}")),
    }
}

fn configure_service_metadata_and_recovery(svc: windows_sys::Win32::System::Services::SC_HANDLE) -> Result<(), String> {
    let mut desc_w = to_wide_null(DEFAULT_SERVICE_DESCRIPTION).map_err(|e| e.to_owned())?;
    let desc = SERVICE_DESCRIPTIONW { lpDescription: desc_w.as_mut_ptr() };
    // SAFETY: `svc` is open with `SERVICE_ALL_ACCESS` and `desc` points to a NUL-terminated UTF-16 string.
    if unsafe {
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, (&desc as *const SERVICE_DESCRIPTIONW).cast::<c_void>())
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("ChangeServiceConfig2W(DESCRIPTION) failed: Win32 error {}", unsafe { GetLastError() }));
    }

    let mut actions = [
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: FAILURE_RESTART_DELAYS_MS[0] },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: FAILURE_RESTART_DELAYS_MS[1] },
        SC_ACTION { Type: SC_ACTION_RESTART, Delay: FAILURE_RESTART_DELAYS_MS[2] },
    ];
    let failure = SERVICE_FAILURE_ACTIONSW {
        dwResetPeriod: FAILURE_RESET_PERIOD_S,
        lpRebootMsg: ptr::null_mut(),
        lpCommand: ptr::null_mut(),
        cActions: u32::try_from(actions.len()).unwrap_or(3),
        lpsaActions: actions.as_mut_ptr(),
    };
    // SAFETY: `actions` outlives `ChangeServiceConfig2W`.
    if unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS,
            (&failure as *const SERVICE_FAILURE_ACTIONSW).cast::<c_void>(),
        )
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("ChangeServiceConfig2W(FAILURE_ACTIONS) failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    let flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 1 };
    // SAFETY: valid `SERVICE_FAILURE_ACTIONS_FLAG` pointer.
    if unsafe {
        ChangeServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            (&flag as *const SERVICE_FAILURE_ACTIONS_FLAG).cast::<c_void>(),
        )
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("ChangeServiceConfig2W(FAILURE_ACTIONS_FLAG) failed: Win32 error {}", unsafe {
            GetLastError()
        }));
    }

    Ok(())
}

/// Starts the installed Windows service and waits up to 30 seconds for `SERVICE_RUNNING`.
pub fn start_service(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_START | SERVICE_QUERY_STATUS)?;

    // SAFETY: `svc` is open with `SERVICE_START`; no service-start arguments are passed.
    if unsafe { StartServiceW(svc.raw(), 0, ptr::null()) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("StartServiceW failed with Win32 error {code}"));
        }
    }
    wait_for_service_state(svc.raw(), SERVICE_RUNNING, SCM_STATE_WAIT_TIMEOUT)
}

/// Starts the service and sees that it is still running a moment later (`PK-16`).
///
/// Windows Installer's own action goes on trying for minutes when the program ends at once, because the restart rules
/// keep bringing it back. This one gives up as soon as the service has stopped.
///
/// # Errors
///
/// What happened instead.
pub fn start_and_watch(service_name: &str) -> Result<(), String> {
    const KEEPS_RUNNING: Duration = Duration::from_secs(2);
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_START | SERVICE_QUERY_STATUS)?;
    // SAFETY: `svc` is open with `SERVICE_START`; no service-start arguments are passed.
    if unsafe { StartServiceW(svc.raw(), 0, ptr::null()) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_ALREADY_RUNNING {
            return Err(format!("StartServiceW failed with Win32 error {code}"));
        }
    }
    let begun = Instant::now();
    let mut running_since = None;
    while begun.elapsed() < SCM_STATE_WAIT_TIMEOUT {
        match query_service_current_state(service_name)? {
            SERVICE_RUNNING => {
                if running_since.get_or_insert_with(Instant::now).elapsed() >= KEEPS_RUNNING {
                    return Ok(());
                }
            }
            SERVICE_STOPPED => return Err("the service stopped again".to_owned()),
            _ => {}
        }
        thread::sleep(Duration::from_millis(100));
    }
    Err("the service did not start in time".to_owned())
}

/// Sends `SERVICE_CONTROL_STOP` and waits up to 30 seconds for `SERVICE_STOPPED`.
pub fn stop_service(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_STOP | SERVICE_QUERY_STATUS)?;
    stop_service_handle(svc.raw())
}

fn stop_service_handle(svc: windows_sys::Win32::System::Services::SC_HANDLE) -> Result<(), String> {
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: `svc` is open with `SERVICE_STOP` and `status` is valid.
    if unsafe { ControlService(svc, SERVICE_CONTROL_STOP, &mut status) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_SERVICE_NOT_ACTIVE {
            return Ok(());
        }
        return Err(format!("ControlService(STOP) failed with Win32 error {code}"));
    }
    wait_for_service_state(svc, SERVICE_STOPPED, SCM_STATE_WAIT_TIMEOUT)
}

/// Tells the running service that a request waits for it in the state folder (`SI-57`).
///
/// # Errors
///
/// A text when the service could not be told.
pub fn wake_service(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_USER_DEFINED_CONTROL)?;
    // SAFETY: a plain structure of integers, which zero is valid for.
    let mut status: SERVICE_STATUS = unsafe { std::mem::zeroed() };
    // SAFETY: `svc` is open with `SERVICE_USER_DEFINED_CONTROL` and `status` is valid.
    if unsafe { ControlService(svc.raw(), LOCAL_REQUEST_CONTROL, &mut status) } == 0 {
        // SAFETY: thread-local error code.
        return Err(format!("ControlService failed with Win32 error {}", unsafe { GetLastError() }));
    }
    Ok(())
}

/// Stops the service (if running) and removes it from SCM via `DeleteService`.
pub fn uninstall_service(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = match open_service(scm.raw(), service_name, SERVICE_STOP | SERVICE_QUERY_STATUS | 0x0001_0000) {
        Ok(h) => h,
        Err(msg) if msg.contains("1060") => return Ok(()),
        Err(msg) => return Err(msg),
    };
    let _ = stop_service_handle(svc.raw());
    // SAFETY: `svc` has `DELETE` (`0x0001_0000`) access.
    if unsafe { DeleteService(svc.raw()) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_MARKED_FOR_DELETE && code != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(format!("DeleteService failed with Win32 error {code}"));
        }
    }
    Ok(())
}

/// Marks the installed Windows service for deletion in SCM without sending `ControlService(STOP)`.
///
/// Used by the running service itself during a confirmed remote `agent.uninstall` (`PR-183`, `PR-185`) so
/// exiting `service_main` cleanly with `NO_ERROR` removes the service immediately and never triggers
/// `SC_ACTION_RESTART`.
pub fn delete_service_only(service_name: &str) -> Result<(), String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = match open_service(scm.raw(), service_name, 0x0001_0000) {
        Ok(h) => h,
        Err(msg) if msg.contains("1060") => return Ok(()),
        Err(msg) => return Err(msg),
    };
    // SAFETY: `svc` has `DELETE` (`0x0001_0000`) access.
    if unsafe { DeleteService(svc.raw()) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != ERROR_SERVICE_MARKED_FOR_DELETE && code != ERROR_SERVICE_DOES_NOT_EXIST {
            return Err(format!("DeleteService failed with Win32 error {code}"));
        }
    }
    Ok(())
}

/// Queries the current Win32 `SERVICE_STATUS_CURRENT_STATE` of `service_name`.
pub fn query_service_current_state(service_name: &str) -> Result<SERVICE_STATUS_CURRENT_STATE, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_QUERY_STATUS)?;
    let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
    let mut needed: u32 = 0;
    // SAFETY: `status` matches `SC_STATUS_PROCESS_INFO`.
    if unsafe {
        QueryServiceStatusEx(
            svc.raw(),
            SC_STATUS_PROCESS_INFO,
            (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
            u32::try_from(size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0),
            &mut needed,
        )
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("QueryServiceStatusEx failed with Win32 error {}", unsafe { GetLastError() }));
    }
    Ok(status.dwCurrentState)
}

/// Queries SCM for an installed service's binary path, account, start type, and failure actions.
pub fn query_service_config(service_name: &str) -> Result<ServiceConfigInfo, String> {
    let scm = open_scm(SC_MANAGER_CONNECT)?;
    let svc = open_service(scm.raw(), service_name, SERVICE_QUERY_CONFIG | SERVICE_QUERY_STATUS)?;
    query_service_config_handle(svc.raw())
}

fn query_service_config_handle(
    svc: windows_sys::Win32::System::Services::SC_HANDLE,
) -> Result<ServiceConfigInfo, String> {
    let mut needed: u32 = 0;
    // SAFETY: size query for `QueryServiceConfigW`.
    let _ = unsafe { QueryServiceConfigW(svc, ptr::null_mut(), 0, &mut needed) };
    if needed == 0 {
        // SAFETY: thread-local error code.
        return Err(format!("QueryServiceConfigW size probe failed: Win32 error {}", unsafe { GetLastError() }));
    }
    let min_cfg_words = size_of::<QUERY_SERVICE_CONFIGW>().div_ceil(size_of::<u64>());
    let cfg_words = (needed as usize).div_ceil(size_of::<u64>()).max(min_cfg_words);
    let mut cfg_buf = vec![0u64; cfg_words];
    let cfg_bytes = cfg_buf.len().saturating_mul(size_of::<u64>());
    let cfg_bytes_u32 = u32::try_from(cfg_bytes).map_err(|_| "QueryServiceConfigW buffer overflow".to_owned())?;
    let mut returned: u32 = 0;
    // SAFETY: `cfg_buf` is 8-byte aligned and holds `cfg_bytes` bytes (>= `size_of::<QUERY_SERVICE_CONFIGW>()`).
    if unsafe {
        QueryServiceConfigW(svc, cfg_buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(), cfg_bytes_u32, &mut returned)
    } == 0
    {
        // SAFETY: thread-local error code.
        return Err(format!("QueryServiceConfigW failed: Win32 error {}", unsafe { GetLastError() }));
    }
    if cfg_bytes < size_of::<QUERY_SERVICE_CONFIGW>() {
        return Err("QueryServiceConfigW returned undersized buffer".to_owned());
    }
    // SAFETY: `cfg_buf` is 8-byte aligned (>= `align_of::<QUERY_SERVICE_CONFIGW>()`) and holds a valid
    // `QUERY_SERVICE_CONFIGW` and its trailing UTF-16 strings.
    let cfg = unsafe { &*(cfg_buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
    let binary_path_name = unsafe { wide_ptr_to_string(cfg.lpBinaryPathName, 8192) }.unwrap_or_default();
    let service_start_name = unsafe { wide_ptr_to_string(cfg.lpServiceStartName, 1024) }.unwrap_or_default();

    // Query `SERVICE_CONFIG_FAILURE_ACTIONS`.
    let mut fa_needed: u32 = 0;
    // SAFETY: size query.
    let _ = unsafe { QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, ptr::null_mut(), 0, &mut fa_needed) };
    let mut failure_reset_period_s = 0u32;
    let mut failure_restart_delays_ms = Vec::new();
    if fa_needed as usize >= size_of::<SERVICE_FAILURE_ACTIONSW>() {
        let min_fa_words = size_of::<SERVICE_FAILURE_ACTIONSW>().div_ceil(size_of::<u64>());
        let fa_words = (fa_needed as usize).div_ceil(size_of::<u64>()).max(min_fa_words);
        let mut fa_buf = vec![0u64; fa_words];
        let fa_bytes = fa_buf.len().saturating_mul(size_of::<u64>());
        let fa_bytes_u32 = u32::try_from(fa_bytes).unwrap_or(0);
        let mut fa_returned: u32 = 0;
        // SAFETY: `fa_buf` is 8-byte aligned and holds `fa_bytes` bytes (>= `size_of::<SERVICE_FAILURE_ACTIONSW>()`).
        if fa_bytes >= size_of::<SERVICE_FAILURE_ACTIONSW>()
            && unsafe {
                QueryServiceConfig2W(
                    svc,
                    SERVICE_CONFIG_FAILURE_ACTIONS,
                    fa_buf.as_mut_ptr().cast::<u8>(),
                    fa_bytes_u32,
                    &mut fa_returned,
                )
            } != 0
        {
            // SAFETY: `fa_buf` is 8-byte aligned (>= `align_of::<SERVICE_FAILURE_ACTIONSW>()`) and holds a valid
            // `SERVICE_FAILURE_ACTIONSW`.
            let fa = unsafe { &*(fa_buf.as_ptr().cast::<SERVICE_FAILURE_ACTIONSW>()) };
            failure_reset_period_s = fa.dwResetPeriod;
            if !fa.lpsaActions.is_null() && fa.cActions > 0 && fa.cActions <= 32 {
                // SAFETY: `lpsaActions` points inside `fa_buf` to `cActions` `SC_ACTION` entries.
                let slice = unsafe { std::slice::from_raw_parts(fa.lpsaActions, fa.cActions as usize) };
                for action in slice {
                    if action.Type == SC_ACTION_RESTART {
                        failure_restart_delays_ms.push(action.Delay);
                    }
                }
            }
        }
    }

    // Query `SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`.
    let mut flag = SERVICE_FAILURE_ACTIONS_FLAG { fFailureActionsOnNonCrashFailures: 0 };
    let mut flag_needed: u32 = 0;
    // SAFETY: `flag` is properly aligned as `SERVICE_FAILURE_ACTIONS_FLAG` and has its exact byte size.
    let failure_actions_on_non_crash = unsafe {
        QueryServiceConfig2W(
            svc,
            SERVICE_CONFIG_FAILURE_ACTIONS_FLAG,
            ptr::from_mut(&mut flag).cast::<u8>(),
            u32::try_from(size_of::<SERVICE_FAILURE_ACTIONS_FLAG>()).unwrap_or(0),
            &mut flag_needed,
        )
    } != 0
        && flag.fFailureActionsOnNonCrashFailures != 0;

    Ok(ServiceConfigInfo {
        binary_path_name,
        service_start_name,
        service_type: cfg.dwServiceType,
        start_type: cfg.dwStartType,
        failure_reset_period_s,
        failure_restart_delays_ms,
        failure_actions_on_non_crash,
    })
}

fn open_scm(desired_access: u32) -> Result<OwnedScHandle, String> {
    // SAFETY: null database and machine names open the local SCM active database.
    let raw = unsafe { OpenSCManagerW(ptr::null(), ptr::null(), desired_access) };
    OwnedScHandle::new(raw).ok_or_else(|| {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            "OpenSCManagerW denied (administrator privilege required)".to_owned()
        } else {
            format!("OpenSCManagerW failed with Win32 error {code}")
        }
    })
}

fn open_service(
    scm: windows_sys::Win32::System::Services::SC_HANDLE,
    name: &str,
    desired_access: u32,
) -> Result<OwnedScHandle, String> {
    let wide = to_wide_null(name).map_err(|e| e.to_owned())?;
    // SAFETY: `scm` is open and `wide` is NUL-terminated.
    let raw = unsafe { OpenServiceW(scm, wide.as_ptr(), desired_access) };
    OwnedScHandle::new(raw).ok_or_else(|| {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        format!("OpenServiceW(`{name}`) failed with Win32 error {code}")
    })
}

fn wait_for_service_state(
    svc: windows_sys::Win32::System::Services::SC_HANDLE,
    want: SERVICE_STATUS_CURRENT_STATE,
    timeout: Duration,
) -> Result<(), String> {
    let deadline = Instant::now() + timeout;
    loop {
        let mut status: SERVICE_STATUS_PROCESS = unsafe { std::mem::zeroed() };
        let mut needed: u32 = 0;
        // SAFETY: `status` matches `SC_STATUS_PROCESS_INFO`.
        if unsafe {
            QueryServiceStatusEx(
                svc,
                SC_STATUS_PROCESS_INFO,
                (&mut status as *mut SERVICE_STATUS_PROCESS).cast::<u8>(),
                u32::try_from(size_of::<SERVICE_STATUS_PROCESS>()).unwrap_or(0),
                &mut needed,
            )
        } == 0
        {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_INSUFFICIENT_BUFFER {
                return Err("QueryServiceStatusEx buffer mismatch".to_owned());
            }
            return Err(format!("QueryServiceStatusEx failed with Win32 error {code}"));
        }
        if status.dwCurrentState == want {
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err(format!(
                "timed out waiting for service state {want} (current state {})",
                status.dwCurrentState
            ));
        }
        thread::sleep(Duration::from_millis(100));
    }
}

// ---------------------------------------------------------------------------------------------------------
// SCM Service Dispatcher Runtime (`StartServiceCtrlDispatcherW` / `RegisterServiceCtrlHandlerExW`)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone)]
struct DispatchConfig {
    service_name: String,
    state_dir: PathBuf,
    agent_version: Version,
}

static DISPATCH_CONFIG: OnceLock<Mutex<Option<DispatchConfig>>> = OnceLock::new();

#[derive(Debug)]
struct ControlState {
    status_handle: AtomicUsize,
    signal: Arc<ServiceSignal>,
    checkpoint: AtomicU32,
    stopping: AtomicBool,
    /// Set once the service has its driver.
    terminals: OnceLock<Terminals<ConPtyHost>>,
}

impl ControlState {
    /// Begins to end every terminal, without waiting for the agent's loop (`RT-36`).
    fn end_terminals(&self) {
        if let Some(terminals) = self.terminals.get() {
            terminals.stop();
        }
    }
}

/// How long a stop waits for the terminals to be gone. A teardown has five seconds (`RT-34`).
const TERMINALS_HAVE: Duration = Duration::from_secs(6);

/// Runs the agent as a Windows SCM service (`StartServiceCtrlDispatcherW`).
///
/// Called only when invoked as `ownrmm-agent.exe service [--state-dir <path>]`.
pub fn run_service_dispatcher(service_name: String, state_dir: PathBuf, agent_version: Version) -> Result<(), String> {
    let cell = DISPATCH_CONFIG.get_or_init(|| Mutex::new(None));
    {
        let mut slot = cell.lock().map_err(|_| "service dispatch state poisoned".to_owned())?;
        *slot = Some(DispatchConfig { service_name: service_name.clone(), state_dir, agent_version });
    }

    let mut svc_name_w = to_wide_null(&service_name).map_err(|e| e.to_owned())?;
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: svc_name_w.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None },
    ];

    // SAFETY: `table` is null-terminated and `service_main` matches `LPSERVICE_MAIN_FUNCTIONW`.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        return Err(format!("StartServiceCtrlDispatcherW failed with Win32 error {code}"));
    }
    Ok(())
}

fn report_service_status(
    status_handle: SERVICE_STATUS_HANDLE,
    state: SERVICE_STATUS_CURRENT_STATE,
    win32_exit_code: u32,
    checkpoint: u32,
    wait_hint_ms: u32,
) {
    if status_handle.is_null() {
        return;
    }
    let controls_accepted = if state == SERVICE_RUNNING {
        SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN | SERVICE_ACCEPT_POWEREVENT
    } else {
        0
    };
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: controls_accepted,
        dwWin32ExitCode: win32_exit_code,
        dwServiceSpecificExitCode: 0,
        dwCheckPoint: checkpoint,
        dwWaitHint: wait_hint_ms,
    };
    // SAFETY: `status_handle` was obtained from `RegisterServiceCtrlHandlerExW`.
    unsafe {
        let _ = SetServiceStatus(status_handle, &status);
    }
}

unsafe extern "system" fn service_control_handler(
    control: u32,
    event_type: u32,
    _event_data: *mut c_void,
    context: *mut c_void,
) -> u32 {
    if context.is_null() {
        return NO_ERROR;
    }
    // SAFETY: `context` is the raw pointer to the pinned `ControlState` kept alive for the entire
    // duration of `service_main` until after `SERVICE_STOPPED`. `status_handle` is atomic (`Release`/`Acquire`).
    let state = unsafe { &*(context.cast::<ControlState>()) };
    let handle = state.status_handle.load(Ordering::Acquire) as SERVICE_STATUS_HANDLE;

    match control {
        SERVICE_CONTROL_STOP => {
            if !state.stopping.swap(true, Ordering::SeqCst) {
                let cp = state.checkpoint.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                report_service_status(handle, SERVICE_STOP_PENDING, NO_ERROR, cp, 20_000);
                state.end_terminals();
                state.signal.request_shutdown();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            if !state.stopping.swap(true, Ordering::SeqCst) {
                let cp = state.checkpoint.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                report_service_status(handle, SERVICE_STOP_PENDING, NO_ERROR, cp, 20_000);
                state.end_terminals();
                state.signal.request_os_shutdown();
            }
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        LOCAL_REQUEST_CONTROL => {
            state.signal.notify_local_request();
            NO_ERROR
        }
        SERVICE_CONTROL_POWEREVENT => {
            // Here and now, because Windows gives two seconds and the loop may be busy (`RT-49`).
            if event_type == PBT_APMSUSPEND
                && let Some(terminals) = state.terminals.get()
            {
                terminals.suspend();
            }
            // Every resume brings this one. The other one also comes when somebody first touches a PC that woke by itself,
            // hours later perhaps, and no terminal that was opened meanwhile may end by that.
            if event_type == PBT_APMRESUMEAUTOMATIC
                && let Some(terminals) = state.terminals.get()
            {
                terminals.resume();
            }
            if event_type == PBT_APMRESUMEAUTOMATIC || event_type == PBT_APMRESUMESUSPEND {
                state.signal.notify_resume();
            }
            NO_ERROR
        }
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

unsafe extern "system" fn service_main(_argc: u32, _argv: *mut windows_sys::core::PWSTR) {
    let Some(cfg) = DISPATCH_CONFIG.get().and_then(|m| m.lock().ok()).and_then(|g| g.clone()) else {
        return;
    };
    let Ok(svc_name_w) = to_wide_null(&cfg.service_name) else {
        return;
    };
    let Ok(signal) = ServiceSignal::new().map(Arc::new) else {
        return;
    };

    // Allocate `ControlState` on the heap so its address stays fixed across SCM control callbacks until we
    // reclaim it after `SERVICE_STOPPED`.
    let ctrl_box = Box::new(ControlState {
        status_handle: AtomicUsize::new(0),
        signal: Arc::clone(&signal),
        checkpoint: AtomicU32::new(1),
        stopping: AtomicBool::new(false),
        terminals: OnceLock::new(),
    });
    let ctrl_ptr = Box::into_raw(ctrl_box);

    // SAFETY: `svc_name_w` is NUL-terminated; `ctrl_ptr` remains valid until reclaimed after `SERVICE_STOPPED`.
    let status_handle = unsafe {
        RegisterServiceCtrlHandlerExW(svc_name_w.as_ptr(), Some(service_control_handler), ctrl_ptr.cast::<c_void>())
    };
    if status_handle.is_null() {
        // SAFETY: reclaim `ctrl_ptr` because handler registration failed.
        let _ = unsafe { Box::from_raw(ctrl_ptr) };
        return;
    }
    // SAFETY: `ctrl_ptr` is alive until after `SERVICE_STOPPED`; atomic `Release` store synchronizes with the
    // `Acquire` load in `service_control_handler` without creating a mutable alias (`TM-45`).
    unsafe {
        (*ctrl_ptr).status_handle.store(status_handle as usize, Ordering::Release);
    }

    report_service_status(status_handle, SERVICE_START_PENDING, NO_ERROR, 1, 15_000);

    // `SI-74`, item 2: what another process left behind says nothing about this one. The key goes with it, so that nobody
    // who opened it before it was protected still has it open.
    super::state_value::forget();
    let exit_code = match run_service_body(&cfg, status_handle, ctrl_ptr, Arc::clone(&signal)) {
        Ok(()) => NO_ERROR,
        Err(_) => ERROR_ACCESS_DENIED,
    };
    super::state_value::forget();

    report_service_status(status_handle, SERVICE_STOPPED, exit_code, 0, 0);

    // SAFETY: SCM guarantees no further control handler calls after `SERVICE_STOPPED`; reclaim `ControlState`.
    let _ = unsafe { Box::from_raw(ctrl_ptr) };
}

fn run_service_body(
    cfg: &DispatchConfig,
    status_handle: SERVICE_STATUS_HANDLE,
    ctrl_ptr: *const ControlState,
    signal: Arc<ServiceSignal>,
) -> Result<(), CustodyError> {
    // 1. Verify our own running executable path passes custody checks (not a reparse point, not writable by
    //    standard users, no non-admin-writable ancestor, `TM-39`).
    let exe_path = std::env::current_exe().map_err(|_| CustodyError::InvalidPath)?;
    verify_path_custody(&exe_path, AclPolicy::ProgramBinary, true)?;
    // The package's last action has done this. An installation that was taken back has undone it (`PK-38`).
    let _ = super::msi::forget_source();
    // Reconcile SCM `ImagePath` back to `ownrmm-agent.exe` after a reboot restored it, or clean up leftover
    // `ownrmm-agent.exe.undone` / `ownrmm-agent.rollback.exe` once running from `ownrmm-agent.exe` (`PK-18`, items
    // 2–3). Runs before `SERVICE_RUNNING` with brief patience for a just-exiting `UndoRemoval`; if boot-time Windows
    // Installer activity or a held file defers cleanup, retry non-blockingly in the periodic loop below.
    let mut rollback_reconciled =
        super::msi::reconcile_service_program(&cfg.service_name, &exe_path, super::msi::STARTUP_UNDONE_WAIT);
    let mut last_reconcile_attempt_ms = WindowsMonotonicClock.now_ms();
    let reconcile_exe = exe_path.clone();

    // 2. Open custody-verified protected storage, logs dir, and SYSTEM-only DPAPI key custody (`TM-39`, `D-11`).
    let storage = WindowsStorage::for_service(cfg.state_dir.clone())
        .inspect_err(|_| super::msi::log_refusal(crate::os::msi_setup::Refusal::FolderNotProtected))?;
    // `Q-261`, `Q-266`, `PK-13`: refuse to start or activate any stored identity if either `removal.pending` or the
    // HKLM fallback removal marker is present, failing closed if either check cannot be read.
    let fallback_mark = super::removal_mark::WindowsFallbackMark::new(&cfg.state_dir);
    if !matches!(crate::os::msi_setup::has_unfinished_removal(&storage, &fallback_mark), Ok(false)) {
        super::msi::log_refusal(crate::os::msi_setup::Refusal::RemovalIncomplete);
        return Err(CustodyError::PermissionDenied);
    }
    ensure_own_protected_dir(&cfg.state_dir.join("logs"), SDDL_STATE_DIR, AclPolicy::ProtectedState)?;
    let keys = WindowsDpapiKeyCustody::for_service(cfg.state_dir.join("keys"))?;

    // 3. Load and strictly parse `config.json` through `WindowsStorage` (enforcing no reparse points & ACLs).
    let raw_cfg = storage.read_file("config.json", MAX_CONFIG_BYTES).map_err(|_| CustodyError::PermissionDenied)?;
    let service_cfg = ServiceConfig::parse_bytes(&raw_cfg).map_err(|_| CustodyError::InvalidPath)?;

    let mono = WindowsMonotonicClock;
    let wall = SystemWallClock;

    // 5. Open AgentLoop (performs crash recovery: cleans stale `.tmp.*`, marks interrupted jobs, `PR-78`).
    let loop_cfg = AgentLoopConfig::new(service_cfg.origin.host(), cfg.agent_version);
    let mut driver = WindowsAgentDriver::new(
        storage.clone(),
        keys,
        cfg.state_dir.join("logs").join("agent.log"),
        cfg.state_dir.join("enroll.token"),
        Arc::clone(&signal),
    )
    .with_uninstall_context(cfg.service_name.clone(), exe_path)
    .speaking_for_the_service(cfg.agent_version);
    // From here on a stop and a sleep reach the terminals, before there can be one.
    // SAFETY: `ctrl_ptr` stays valid until the service has said that it stopped, which is after this function.
    let _ = unsafe { &*ctrl_ptr }.terminals.set(driver.terminals());
    // What a killed agent has left behind (`RT-32`). Nobody waits for it.
    drop(ConPtyHost::clear_leftovers(storage.root()));
    let mut agent = AgentLoop::open(loop_cfg, &driver).map_err(|_| CustodyError::Win32(1))?;

    // 4. Check durable restart throttling before opening transport (`P1.6c`). Beside an update that is not over nobody waits and
    //    nothing is counted: a candidate has 90 seconds, and its crashes are not the predecessor's (`UP-19`).
    let mut throttle =
        (agent.updates().phase() == Phase::NoUpdate).then(|| RestartThrottle::new(ThrottleConfig::DEFAULT));
    let delay_ms = throttle
        .as_mut()
        .map_or(0, |throttle| throttle.on_startup(wall.unix_ms(), mono.now_ms(), &storage, &OsRandom).delay_ms);

    // Execute any administrator-staged local identity reset (`PR-133`, `Q-55`) as `LocalSystem` before
    // entering the loop so `SYSTEM`-only DPAPI keys are erased cleanly without relaxing `keys\` ACLs.
    process_pending_identity_reset(&mut agent, &mut driver).map_err(|_| CustodyError::PermissionDenied)?;

    // 6. Report `SERVICE_RUNNING` now so SCM knows startup succeeded and can deliver `STOP` immediately even
    //    if restart throttling or offline boot-before-network waits are active!
    report_service_status(status_handle, SERVICE_RUNNING, NO_ERROR, 0, 0);

    // If an Administrator started a stopped service solely to deliver a staged local `agent.uninstall_report`
    // (`P2.6f`, `PR-184`, `D-11`), send it once with bounded timeouts and exit cleanly (`NO_ERROR`).
    if let Some(staged_uninstall) = driver.take_local_uninstall_request() {
        let timeout_ms = staged_uninstall.receipt_timeout_ms;
        if let Ok(mut uninstall_transport) =
            super::uninstall::build_uninstall_transport(service_cfg.clone(), timeout_ms)
        {
            let outcome = agent.report_local_uninstall(&mut driver, &mut uninstall_transport, staged_uninstall);
            super::uninstall::write_staged_uninstall_status(&storage, &outcome);
        }
        return Ok(());
    }

    // Apply interruptible restart-throttle delay if we are in a crash loop.
    if delay_ms > 0 {
        let deadline = mono.now_ms().saturating_add(delay_ms);
        while !signal.is_shutdown_requested() && mono.now_ms() < deadline {
            let rem = deadline.saturating_sub(mono.now_ms()).min(1_000);
            signal.wait_ms(rem);
        }
    }

    // Build TLS 1.3 transport (`D-10`, compiled-in Mozilla roots + optional pins/proxy).
    let mut transport_cfg = TransportConfig::new(service_cfg.origin.clone());
    transport_cfg.pins = service_cfg.pins.clone();
    transport_cfg.proxy = service_cfg.proxy.clone();
    #[cfg(feature = "dev-ca")]
    if let Some(ca_path) = &service_cfg.dev_ca_path {
        let der = crate::load_dev_ca_der(ca_path).map_err(|_| CustodyError::InvalidPath)?;
        transport_cfg.trust = ownrmm_agent_core::tls::TlsTrust::from_dev_der(vec![der]);
    }
    #[cfg(feature = "dev-ca")]
    if let Some(addr) = service_cfg.connect_addr {
        transport_cfg.resolver = Arc::new(crate::FixedLoopbackResolver(addr));
    }
    let mut transport = LiveTransport::new(transport_cfg);

    // Spawn a lightweight stop-checkpoint watcher so if SCM stops the service while work or a dial is
    // draining, SCM receives periodic `SERVICE_STOP_PENDING` checkpoints until the worker finishes cleanly.
    let done = Arc::new(AtomicBool::new(false));
    let done_watcher = Arc::clone(&done);
    let sig_watcher = Arc::clone(&signal);
    let handle_usize = status_handle as usize;
    let ctrl_usize = ctrl_ptr as usize;
    let watcher = thread::spawn(move || {
        while !done_watcher.load(Ordering::SeqCst) {
            if sig_watcher.is_shutdown_requested() {
                // SAFETY: `ctrl_ptr` remains alive until after `watcher.join()` below.
                let ctrl = unsafe { &*(ctrl_usize as *const ControlState) };
                let cp = ctrl.checkpoint.fetch_add(1, Ordering::SeqCst).saturating_add(1);
                report_service_status(
                    handle_usize as SERVICE_STATUS_HANDLE,
                    SERVICE_STOP_PENDING,
                    NO_ERROR,
                    cp,
                    20_000,
                );
            }
            thread::sleep(Duration::from_millis(1_000));
        }
    });

    // Main loop: run step-by-step so `throttle.maybe_mark_healthy` clears crash history after 60 s uptime.
    let mut remotely_uninstalled = false;
    driver.look_at_capabilities();
    while !signal.is_shutdown_requested() {
        let now_ms = mono.now_ms();
        if !rollback_reconciled && now_ms.saturating_sub(last_reconcile_attempt_ms) >= 30_000 {
            last_reconcile_attempt_ms = now_ms;
            rollback_reconciled =
                super::msi::reconcile_service_program(&cfg.service_name, &reconcile_exe, Duration::ZERO);
        }
        if let Some(throttle) = &mut throttle {
            throttle.maybe_mark_healthy(now_ms, &storage, &OsRandom);
        }
        match agent.step(&mut driver, &mut transport) {
            ownrmm_agent_core::agent::LoopStep::Shutdown => break,
            ownrmm_agent_core::agent::LoopStep::Uninstalled { .. } => {
                remotely_uninstalled = true;
                break;
            }
            _ => {}
        }
    }
    // `RT-36`: the terminals first. The control handler has done it for a stop, and nobody yet for a remote uninstall.
    driver.terminals().stop();
    driver.processes().kill_all();
    agent.finish_policy_cycle(&mut driver);
    let _ = driver.terminals().wait_until_gone(TERMINALS_HAVE);

    // If `SERVICE_CONTROL_STOP` arrived while disconnected/backing off (so the live session did not already
    // consume `uninstall-report.request`), flush one bounded local uninstall report before exiting.
    if !remotely_uninstalled
        && !signal.is_os_shutdown()
        && let Some(staged_uninstall) = driver.take_local_uninstall_request()
    {
        let timeout_ms = staged_uninstall.receipt_timeout_ms;
        if let Ok(mut uninstall_transport) = super::uninstall::build_uninstall_transport(service_cfg, timeout_ms) {
            let outcome = agent.report_local_uninstall(&mut driver, &mut uninstall_transport, staged_uninstall);
            super::uninstall::write_staged_uninstall_status(&storage, &outcome);
        }
    }

    if !remotely_uninstalled && let Some(throttle) = &mut throttle {
        throttle.on_clean_shutdown(&storage, &OsRandom);
    }

    done.store(true, Ordering::SeqCst);
    let _ = watcher.join();
    Ok(())
}

/// Validates custody of the installed service (binary, quoted SCM command line, failure recovery actions,
/// state dir, `keys` dir, and zero listening ports) and returns a structured report (`P1.6c`, `TM-9`, `TM-39`).
pub fn verify_installation_custody(
    service_name: &str,
    state_dir: Option<&Path>,
    exe_path: Option<&Path>,
) -> Result<crate::os::CustodyCheckReport, String> {
    let info = query_service_config(service_name)?;
    let parsed = verify_quoted_service_command(&info.binary_path_name)
        .map_err(|e| format!("registered SCM binary path failed TM-39 check: {e}"))?;

    let resolved_exe = exe_path.map_or_else(|| PathBuf::from(&parsed.exe_path), Path::to_path_buf);
    let resolved_state = state_dir
        .map(Path::to_path_buf)
        .or_else(|| parsed.state_dir.map(PathBuf::from))
        .unwrap_or_else(|| PathBuf::from(DEFAULT_STATE_DIR));

    verify_path_custody(&resolved_exe, AclPolicy::ProgramBinary, true)
        .map_err(|e| format!("executable custody check failed: {e}"))?;
    verify_path_custody(&resolved_state, AclPolicy::ProtectedState, true)
        .map_err(|e| format!("state directory custody check failed: {e}"))?;

    let config_path = resolved_state.join("config.json");
    if config_path.exists() {
        verify_path_custody(&config_path, AclPolicy::ProtectedState, true)
            .map_err(|e| format!("config.json custody check failed: {e}"))?;
    }

    // Live restricted-token check confirming a non-administrator is denied write access to both the
    // installed executable and the protected state directory (`TM-39`, `P1.6c`).
    if !super::inspect::verify_non_admin_denied(&resolved_exe, GENERIC_WRITE)
        .map_err(|e| format!("non-admin write check on executable failed: {e}"))?
    {
        return Err("non-administrator token was not denied write access to executable".to_owned());
    }
    if !super::inspect::verify_non_admin_denied(&resolved_state, GENERIC_WRITE)
        .map_err(|e| format!("non-admin write check on state directory failed: {e}"))?
    {
        return Err("non-administrator token was not denied write access to state directory".to_owned());
    }

    // Verify failure recovery actions are configured (`5s -> 30s -> 120s`, 24 h reset, non-crash flag).
    let failure_recovery_ok = info.failure_reset_period_s == FAILURE_RESET_PERIOD_S
        && info.failure_restart_delays_ms == FAILURE_RESTART_DELAYS_MS
        && info.failure_actions_on_non_crash;

    let ports = super::inspect::process_listening_ports(super::inspect::current_pid())
        .map_err(|e| format!("failed to inspect process listening ports: {e}"))?;
    if !ports.is_empty() {
        return Err(format!("agent process has unexpected open listening ports: {ports:?}"));
    }
    let handle_count = super::inspect::current_process_handle_count()
        .map_err(|e| format!("failed to query process handle count: {e}"))?;

    Ok(crate::os::CustodyCheckReport {
        service_name: service_name.to_owned(),
        quoted_service_path: info.binary_path_name,
        service_account: info.service_start_name,
        failure_recovery_ok,
        listening_tcp_ports: ports.tcp_listening,
        bound_udp_ports: ports.udp_bound,
        process_handle_count: handle_count,
    })
}

#[cfg(test)]
mod terminal_tests {
    use ownrmm_agent_core::terminal::{TerminalBackend as _, TerminalKey, TerminalLimits, TerminalStatus};
    use ownrmm_proto::terminal::{TerminalEnd, TerminalRefusal, TerminalShell, TerminalSize};

    use super::super::terminal::tests::State;
    use super::super::tests::handle_measurement_exclusive;
    use super::*;

    fn open(terminals: &mut Terminals<ConPtyHost>) -> Result<TerminalKey, TerminalRefusal> {
        let limits = TerminalLimits { lease_until_ms: u64::MAX, idle_s: 900, life_s: 14_400 };
        let driver = ownrmm_agent_core::sim::SimulatedDriver::new(1);
        let leave = ownrmm_agent_core::trust::TrustKeeper::open(&driver, ownrmm_proto::update::Phase::NoUpdate)
            .terminal_leave()
            .expect("unsigned test driver mints TerminalLeave");
        terminals.open(TerminalShell::Cmd, TerminalSize::new(80, 25).expect("a size"), limits, leave)
    }

    fn waits_for(terminals: &Terminals<ConPtyHost>, key: TerminalKey, is_so: impl Fn(TerminalStatus) -> bool) {
        let end = std::time::Instant::now() + Duration::from_secs(30);
        while !terminals.status(key).is_some_and(&is_so) {
            assert!(std::time::Instant::now() < end, "{:?}", terminals.status(key));
            thread::sleep(Duration::from_millis(2));
        }
    }

    /// `RT-36`, `RT-49`: what Windows tells the service reaches its terminals at once, with no agent loop in this test.
    #[test]
    fn rt_36_rt_49_the_control_handler_ends_the_terminals_itself() {
        let _alone = handle_measurement_exclusive();
        let folder = State::new("service");
        let mut terminals = folder.terminals();
        let state = ControlState {
            status_handle: AtomicUsize::new(0),
            signal: Arc::new(ServiceSignal::new().expect("a signal")),
            checkpoint: AtomicU32::new(1),
            stopping: AtomicBool::new(false),
            terminals: OnceLock::new(),
        };
        assert!(state.terminals.set(terminals.clone()).is_ok());
        let tell = |control, event| {
            // SAFETY: `state` outlives the call, and the handler takes nothing else from its caller.
            let said = unsafe {
                service_control_handler(control, event, ptr::null_mut(), ptr::from_ref(&state).cast_mut().cast())
            };
            assert_eq!(said, NO_ERROR);
        };
        let ended = |terminals: &mut Terminals<ConPtyHost>, key, why| {
            waits_for(terminals, key, |status| matches!(status, TerminalStatus::Ended(_)));
            let Some(TerminalStatus::Ended(ending)) = terminals.status(key) else { panic!("it has ended") };
            assert_eq!((ending.why, ending.tree_ended), (why, true));
            terminals.forget(key);
        };

        let key = open(&mut terminals).expect("opened");
        waits_for(&terminals, key, |status| status == TerminalStatus::Running);
        // Somebody touches a PC that had woken by itself long ago.
        tell(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMESUSPEND);
        thread::sleep(Duration::from_millis(300));
        assert_eq!(terminals.status(key), Some(TerminalStatus::Running));
        tell(SERVICE_CONTROL_POWEREVENT, PBT_APMSUSPEND);
        ended(&mut terminals, key, TerminalEnd::Suspended);
        assert_eq!(open(&mut terminals), Err(TerminalRefusal::Stopping));
        tell(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMEAUTOMATIC);

        // A sleep that nobody announced.
        let key = open(&mut terminals).expect("opened");
        waits_for(&terminals, key, |status| status == TerminalStatus::Running);
        tell(SERVICE_CONTROL_POWEREVENT, PBT_APMRESUMEAUTOMATIC);
        ended(&mut terminals, key, TerminalEnd::Suspended);

        let key = open(&mut terminals).expect("opened");
        waits_for(&terminals, key, |status| status == TerminalStatus::Running);
        tell(SERVICE_CONTROL_STOP, 0);
        ended(&mut terminals, key, TerminalEnd::Stopping);
        assert_eq!(open(&mut terminals), Err(TerminalRefusal::Stopping));
    }
}
