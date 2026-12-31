//! Operating-system backend facade for `ownrmm-agent` (`AGENTS.md` section 6 & 8).
//!
//! All `cfg(windows)` / `cfg(target_os = ...)` attributes and every `unsafe` Win32 call live exclusively
//! under `crates/ownrmm-agent/src/os/`. `main.rs` calls only the portable types and functions exported here.

pub mod config;
pub mod event_log_parse;
pub mod hold_net;
pub(crate) mod install_msi;
pub mod inventory_net_accounts_parse;
pub mod inventory_parse;
pub mod inventory_readiness_parse;
pub mod inventory_software_services_parse;
pub mod metrics_parse;
pub mod msi_setup;
pub mod patch_parse;
pub mod process_env;
pub mod recovery_command;
pub mod remote_access_parse;
pub mod rustdesk_id;
pub mod rustdesk_service;
pub mod service_path;
pub mod terminal_ipc;
pub mod throttle;
pub mod trust_local;
pub mod uninstall_actor;
pub mod update_local;

#[cfg(unix)]
pub mod unix_policy_cache;

#[cfg(windows)]
pub mod windows;

use ownrmm_agent_core::os::PolicyCacheCustody;

use std::path::{Path, PathBuf};

use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::inventory::InventorySection;
use ownrmm_proto::uninstall::UninstallMechanism;

use self::config::ServiceConfig;
use self::inventory_parse::FinalizedSection;
use self::uninstall_actor::StagedUninstallStatus;

/// Default Windows service name (`OwnRMMAgent`).
pub const DEFAULT_SERVICE_NAME: &str = "OwnRMMAgent";

/// Default Windows state directory (`C:\ProgramData\OwnRMM`).
pub const DEFAULT_WINDOWS_STATE_DIR: &str = r"C:\ProgramData\OwnRMM";

/// Arguments for installing the OwnRMM Windows service.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceInstallArgs {
    /// Windows service name (default: [`DEFAULT_SERVICE_NAME`]).
    pub service_name: String,
    /// Optional executable path override (defaults to `std::env::current_exe()`).
    pub exe_path: Option<PathBuf>,
    /// Protected state directory (default: [`DEFAULT_WINDOWS_STATE_DIR`]).
    pub state_dir: PathBuf,
    /// Optional service configuration written atomically to `<state_dir>\config.json`.
    pub config: Option<ServiceConfig>,
    /// What was said about signed-script mode (`PK-24`, item 6).
    pub trust: msi_setup::Asked,
    /// Read one enrollment token from standard input and stage it atomically inside `<state_dir>\enroll.token`
    /// (`PR-8`, `PR-133`, `TM-39`).
    pub enroll_token_stdin: bool,
}

/// Arguments for running under the Windows Service Control Manager.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceRunArgs {
    /// Windows service name (default: [`DEFAULT_SERVICE_NAME`]).
    pub service_name: String,
    /// Protected state directory (default: [`DEFAULT_WINDOWS_STATE_DIR`]).
    pub state_dir: PathBuf,
}

/// Secret-free report returned by [`verify_custody`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CustodyCheckReport {
    /// Inspected Windows service name.
    pub service_name: String,
    /// Verified quoted `lpBinaryPathName` registered in SCM.
    pub quoted_service_path: String,
    /// Configured service account (e.g. `LocalSystem`).
    pub service_account: String,
    /// Whether SCM failure recovery actions (`5s -> 30s -> 120s`, 24 h reset, non-crash flag) match.
    pub failure_recovery_ok: bool,
    /// Listening TCP ports owned by this process (must be empty, `TM-9`).
    pub listening_tcp_ports: Vec<u16>,
    /// Bound UDP ports owned by this process (must be empty, `TM-9`).
    pub bound_udp_ports: Vec<u16>,
    /// Active OS kernel handle count for this process.
    pub process_handle_count: u32,
}

/// Secret-free report returned by [`verify_scripts`] (`P1.6g`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptVerifyReport {
    /// Whether the current process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Verified fixed PowerShell 5.1 executable path.
    pub powershell_path: String,
    /// Verified fixed `cmd.exe` executable path.
    pub cmd_path: String,
    /// Number of built-in Session 0 script-runner checks passed.
    pub checks_passed: u32,
    /// OS handle count before running the suite.
    pub handles_before: u32,
    /// OS handle count after running the suite.
    pub handles_after: u32,
}

/// Secret-free report returned by [`verify_inventory_delivery`] (`P1.6f`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InventoryDeliveryReport {
    /// Whether the current process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Number of real Windows sections delivered and reassembled (must be 7).
    pub sections_delivered: u32,
    /// Number of real Windows sections spanning > 1 chunk (> 32 KiB).
    pub multi_chunk_sections: u32,
    /// Number of real Windows sections skipped as unchanged on routine re-collection.
    pub unchanged_routine_skipped: u32,
    /// Number of real Windows sections acknowledged `unchanged` on daily refresh.
    pub daily_refresh_unchanged: u32,
    /// Duplicate history entries written during daily refresh (must be 0).
    pub daily_refresh_history_duplicates: u32,
    /// Whether unchanged multi-chunk daily refresh stopped after chunk 0 (`IN-9`).
    pub multi_chunk_stopped_at_chunk_0: bool,
    /// Whether a dropped `inventory.ack` recovered cleanly across restart.
    pub lost_ack_recovered: bool,
    /// Duplicate history entries after lost-ack + offline double-change coalescing (must be 0).
    pub offline_double_change_duplicates: u32,
    /// Listening TCP ports owned by this process (must be 0, `TM-9`).
    pub listening_tcp_ports: usize,
    /// Bound UDP ports owned by this process (must be 0, `TM-9`).
    pub bound_udp_ports: usize,
    /// OS handle count before running the suite.
    pub handles_before: u32,
    /// OS handle count after running the suite.
    pub handles_after: u32,
}

/// Runs portable self-checks covering strict `config.json` round-trip, quoted Windows service command-line
/// validation (`TM-39`), and durable restart throttling (`P1.6c`) without touching the host OS.
pub fn self_check_portable() -> Result<(), String> {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};
    use ownrmm_agent_core::tls::TlsPinSet;
    use ownrmm_agent_core::transport::AgentOrigin;

    let origin = AgentOrigin::new("self-check.invalid").map_err(|e| e.to_string())?;
    let cfg = ServiceConfig {
        origin,
        pins: TlsPinSet::empty(),
        proxy: None,
        trust: ownrmm_agent_core::trust::TrustText::Absent,
        #[cfg(feature = "dev-ca")]
        dev_ca_path: None,
        #[cfg(feature = "dev-ca")]
        connect_addr: None,
    };
    let encoded = cfg.to_canonical_bytes().map_err(|e| e.to_string())?;
    if encoded.len() > config::MAX_CONFIG_BYTES {
        return Err("encoded config exceeded MAX_CONFIG_BYTES".to_owned());
    }
    let decoded = ServiceConfig::parse_bytes(&encoded).map_err(|e| e.to_string())?;
    if decoded != cfg {
        return Err("service config round-trip mismatch".to_owned());
    }

    let cmd = service_path::format_quoted_service_command(
        r"C:\Program Files\OwnRMM\ownrmm-agent.exe",
        Some(DEFAULT_WINDOWS_STATE_DIR),
    )
    .map_err(|e| e.to_string())?;
    let parsed = service_path::verify_quoted_service_command(&cmd).map_err(|e| e.to_string())?;
    if parsed.state_dir.as_deref() != Some(DEFAULT_WINDOWS_STATE_DIR) {
        return Err("quoted service command verification mismatch".to_owned());
    }
    if !service_path::is_shared_windows_root_str("C:/ProgramData")
        || !service_path::has_shared_windows_root_parent_str(r"C:\\ProgramData\OwnRMM")
        || service_path::has_shared_windows_root_parent_str(r"C:\ProgramData\OwnRMM\logs")
    {
        return Err("shared Windows root normalization check failed".to_owned());
    }

    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(1);
    let mut throttle = throttle::RestartThrottle::new(throttle::ThrottleConfig::DEFAULT);
    let decision = throttle.on_startup(1_000_000, 0, &storage, &rng);
    if decision.delay_ms != 0 || !decision.previous_exit_clean || decision.rapid_restart_count != 0 {
        return Err("unexpected initial restart throttle state".to_owned());
    }
    let _ = throttle.maybe_mark_healthy(throttle::ThrottleConfig::DEFAULT.healthy_reset_ms, &storage, &rng);
    throttle.on_clean_shutdown(&storage, &rng);

    let ps_exe =
        process_env::fixed_interpreter_path(r"C:\Windows\System32", ownrmm_proto::job::Interpreter::Powershell)
            .map_err(|e| e.to_string())?;
    let cmd_exe = process_env::fixed_interpreter_path(r"C:\Windows\System32", ownrmm_proto::job::Interpreter::Cmd)
        .map_err(|e| e.to_string())?;
    let _ = process_env::format_powershell_command_line(&ps_exe, r"C:\ProgramData\OwnRMM\jobs\self\run.ps1")
        .map_err(|e| e.to_string())?;
    let _ = process_env::format_cmd_command_line(&cmd_exe, r"C:\ProgramData\OwnRMM\jobs\self\run.cmd")
        .map_err(|e| e.to_string())?;
    let ps_bytes =
        process_env::prepare_staged_script_bytes(ownrmm_proto::job::Interpreter::Powershell, b"Write-Output 1\n")
            .map_err(|e| e.to_string())?;
    if !ps_bytes.starts_with(&process_env::UTF8_BOM) {
        return Err("PowerShell staged script missing UTF-8 BOM".to_owned());
    }
    let cmd_bytes = process_env::prepare_staged_script_bytes(ownrmm_proto::job::Interpreter::Cmd, b"echo 1\n")
        .map_err(|e| e.to_string())?;
    if cmd_bytes != b"echo 1\r\n" {
        return Err("CMD staged script missing CRLF normalization".to_owned());
    }
    let base_env = process_env::build_windows_base_env(
        r"C:\Windows\System32",
        "SELF-CHECK",
        r"C:\ProgramData\OwnRMM\jobs\self\tmp",
        r"C:\Windows\System32\config\systemprofile",
        "AMD64",
        2,
    )
    .map_err(|e| e.to_string())?;
    process_env::validate_windows_process_params(
        ownrmm_proto::job::Interpreter::Powershell,
        &[],
        &std::collections::BTreeMap::new(),
        &base_env,
    )
    .map_err(|e| e.to_string())?;
    let _ = process_env::build_unicode_environment_block(&base_env, &std::collections::BTreeMap::new())
        .map_err(|e| e.to_string())?;
    let caps = inventory_parse::sanitize_capabilities(std::collections::BTreeMap::new());
    if caps.len() != inventory_parse::D9_CAPABILITY_KEYS.len() {
        return Err("D-9 capability set incomplete in portable self-check".to_owned());
    }
    let _net = inventory_net_accounts_parse::finalize_network_section(ownrmm_proto::inventory::NetworkInventory {
        adapters: ownrmm_proto::inventory::Observed::ok(Vec::new()),
    })?;
    let _acc = inventory_net_accounts_parse::finalize_accounts_section(ownrmm_proto::inventory::AccountsInventory {
        local_administrators: ownrmm_proto::inventory::Observed::ok(Vec::new()),
        signed_in_users: ownrmm_proto::inventory::Observed::ok(Vec::new()),
        last_signed_in_user: ownrmm_proto::inventory::Observed::ok(ownrmm_proto::inventory::LastSignedInRecord {
            user: None,
        }),
    })?;
    let _sw =
        inventory_software_services_parse::finalize_software_section(ownrmm_proto::inventory::SoftwareInventory {
            packages: ownrmm_proto::inventory::Observed::ok(Vec::new()),
            unloaded_profiles: ownrmm_proto::inventory::UnloadedProfilesSummary {
                status: ownrmm_proto::inventory::ObservationStatus::Ok,
                scanned_count: 0,
                failed_count: 0,
                detail: None,
            },
        })?;
    let _svc =
        inventory_software_services_parse::finalize_services_section(ownrmm_proto::inventory::ServicesInventory {
            services: ownrmm_proto::inventory::Observed::ok(Vec::new()),
        })?;
    let _rd = inventory_readiness_parse::finalize_readiness_section(ownrmm_proto::inventory::ReadinessInventory {
        windows_11: inventory_readiness_parse::evaluate_windows_11_readiness(
            &inventory_readiness_parse::Windows11HardwareInputs {
                os_kind: inventory_readiness_parse::WindowsOsKind::Windows11Client,
                tpm: ownrmm_proto::inventory::Observed::not_applicable(None),
                firmware: ownrmm_proto::inventory::Observed::not_applicable(None),
                cpu: ownrmm_proto::inventory::Observed::not_applicable(None),
                cpu_is_64_bit: None,
                intel_platform_id: None,
                arm_v81_atomics_api: None,
                arm_cp_4030: None,
                system_model: None,
                memory: ownrmm_proto::inventory::Observed::not_applicable(None),
                storage: inventory_readiness_parse::SystemStorageProbe::Unavailable { detail: String::new() },
            },
        ),
        esu: inventory_readiness_parse::evaluate_esu_readiness(
            inventory_readiness_parse::WindowsOsKind::Windows11Client,
            &inventory_readiness_parse::EsuQueryOutcome::Rows(Vec::new()),
        ),
        secure_boot_2023: inventory_readiness_parse::evaluate_secure_boot_2023_readiness(
            &ownrmm_proto::inventory::Observed::not_applicable(None),
            &inventory_readiness_parse::UefiDbProbeOutcome::Skipped,
            &inventory_readiness_parse::SecureBootServicingProbe::default(),
        ),
    })?;
    ownrmm_agent_core::defender::self_check_portable()?;
    msi_setup::self_check_portable()?;
    trust_local::self_check_portable()?;
    update_local::self_check_portable()?;
    recovery_command::self_check_portable()?;
    let actor = uninstall_actor::build_windows_uninstall_actor(
        Some(uninstall_actor::LOCAL_SYSTEM_SID),
        Some("NT AUTHORITY"),
        Some("SYSTEM"),
    );
    if actor.validate().is_err() {
        return Err("portable uninstall actor self-check failed".to_owned());
    }
    if !uninstall_actor::is_safe_removable_install_dir(
        r"C:\Program Files\OwnRMM",
        r"C:\Program Files\OwnRMM\ownrmm-agent.exe",
    ) || uninstall_actor::is_safe_removable_install_dir(r"C:\Program Files", r"C:\Program Files\ownrmm-agent.exe")
    {
        return Err("portable safe-install-dir guard self-check failed".to_owned());
    }
    let staged_req = uninstall_actor::StagedUninstallRequest {
        report_id: ownrmm_proto::encoding::Id::from_bytes([0x42; 16]),
        mechanism: UninstallMechanism::Script,
        actor,
        staged_at_ms: 1_760_000_000_000,
        receipt_timeout_ms: ownrmm_proto::uninstall::DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
    };
    let staged_bytes = staged_req.to_canonical_bytes()?;
    if staged_bytes.len() > uninstall_actor::MAX_STAGED_UNINSTALL_REQUEST_BYTES
        || uninstall_actor::STAGED_UNINSTALL_REQUEST_PATH.is_empty()
        || uninstall_actor::STAGED_UNINSTALL_STATUS_PATH.is_empty()
        || uninstall_actor::DETACHED_CLEANUP_SCRIPT_REL_PATH.is_empty()
        || !uninstall_actor::DETACHED_CLEANUP_SCRIPT_PS1.contains("OWNRMM_CLEANUP_PID")
    {
        return Err("portable staged uninstall constants self-check failed".to_owned());
    }
    let decoded_req = uninstall_actor::StagedUninstallRequest::parse_bytes(&staged_bytes)?;
    if !decoded_req.is_fresh(1_760_000_000_000 + uninstall_actor::STAGED_UNINSTALL_MAX_AGE_MS) {
        return Err("portable staged uninstall freshness self-check failed".to_owned());
    }
    let _core_req = decoded_req.into_core_request();
    let skipped = uninstall_actor::StagedUninstallStatus::skipped();
    let skipped_bytes = skipped.to_canonical_bytes();
    if skipped_bytes.len() > uninstall_actor::MAX_STAGED_UNINSTALL_STATUS_BYTES
        || uninstall_actor::StagedUninstallStatus::parse_bytes(&skipped_bytes)? != skipped
    {
        return Err("portable staged uninstall status self-check failed".to_owned());
    }
    Ok(())
}

/// Installs the OwnRMM Windows service (`P1.6c`, `P1.6h`).
#[cfg(windows)]
pub fn install_service(args: ServiceInstallArgs, enroll_token: Option<EnrollmentToken>) -> Result<(), String> {
    let exe_path = match args.exe_path {
        Some(p) => p,
        None => std::env::current_exe().map_err(|e| format!("failed to locate current executable: {e}"))?,
    };
    let opts = windows::service::InstallOptions {
        service_name: args.service_name,
        display_name: windows::service::DEFAULT_SERVICE_DISPLAY_NAME.to_owned(),
        exe_path,
        state_dir: args.state_dir,
        config: args.config,
        trust: args.trust,
        enroll_token,
        check_ancestors_admin_only: true,
    };
    let _info = windows::service::install_service(&opts)?;
    Ok(())
}

/// Installs the OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn install_service(_args: ServiceInstallArgs, _enroll_token: Option<EnrollmentToken>) -> Result<(), String> {
    Err("Windows service commands (`install`, `uninstall`, `start`, `stop`, `service`, `verify-custody`) are supported only on Windows".to_owned())
}

/// Atomically stages a one-time protected enrollment token into `<state_dir>\enroll.token` (`P1.6h`, `PR-133`).
#[cfg(windows)]
pub fn stage_token(state_dir: &Path, token: &EnrollmentToken) -> Result<(), String> {
    windows::service::stage_enrollment_token(state_dir, token, true)
}

/// Atomically stages a one-time protected enrollment token (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn stage_token(_state_dir: &Path, _token: &EnrollmentToken) -> Result<(), String> {
    Err("`stage-token` is supported only on Windows".to_owned())
}

/// Requests a deliberate local administrator identity reset (`PR-133`, `Q-55`), optionally staging a
/// replacement enrollment token and restarting the Windows service.
#[cfg(windows)]
pub fn reset_identity(
    service_name: &str,
    state_dir: &Path,
    new_token: Option<&EnrollmentToken>,
    restart: bool,
) -> Result<(), String> {
    windows::service::request_identity_reset(state_dir, new_token, true)?;
    if restart {
        let _ = windows::service::stop_service(service_name);
        windows::service::start_service(service_name)?;
    }
    Ok(())
}

/// Requests a deliberate local administrator identity reset (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn reset_identity(
    _service_name: &str,
    _state_dir: &Path,
    _new_token: Option<&EnrollmentToken>,
    _restart: bool,
) -> Result<(), String> {
    Err("`reset-identity` is supported only on Windows".to_owned())
}

/// Starts the installed OwnRMM Windows service.
#[cfg(windows)]
pub fn start_service(service_name: &str) -> Result<(), String> {
    windows::service::start_service(service_name)
}

/// Starts the installed OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn start_service(_service_name: &str) -> Result<(), String> {
    Err("Windows service commands are supported only on Windows".to_owned())
}

/// Stops the running OwnRMM Windows service.
#[cfg(windows)]
pub fn stop_service(service_name: &str) -> Result<(), String> {
    windows::service::stop_service(service_name)
}

/// Stops the running OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn stop_service(_service_name: &str) -> Result<(), String> {
    Err("Windows service commands are supported only on Windows".to_owned())
}

/// Stops and removes the OwnRMM Windows service after attempting an authenticated pre-removal
/// `agent.uninstall_report` with bounded wait (`P2.6f`, `PR-182` to `PR-185`).
#[cfg(windows)]
pub fn uninstall_service(
    service_name: &str,
    state_dir: Option<&Path>,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
    skip_report: bool,
    agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    windows::uninstall::run_local_uninstall(
        service_name,
        state_dir,
        mechanism,
        receipt_timeout_ms,
        skip_report,
        agent_version,
    )
}

/// Stops and removes the OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn uninstall_service(
    _service_name: &str,
    _state_dir: Option<&Path>,
    _mechanism: UninstallMechanism,
    _receipt_timeout_ms: u64,
    _skip_report: bool,
    _agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    Err("Windows service commands are supported only on Windows".to_owned())
}

/// Sends one authenticated local `agent.uninstall_report` directly as `LocalSystem` (`PR-182` to `PR-185`).
#[cfg(windows)]
pub fn report_uninstall_windows(
    state_dir: &Path,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
    agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    windows::uninstall::report_local_uninstall_as_system(
        state_dir,
        mechanism,
        windows::uninstall::capture_current_windows_actor(),
        receipt_timeout_ms,
        agent_version,
    )
}

/// Shows the notice before a restart to the user whose session this is, for the service that started this process
/// (`P3.2c`, `WU-84`). `false` if there is no such service, or if this is no such session.
#[cfg(windows)]
pub fn run_notice(args: &[String]) -> bool {
    windows::run_notice(args)
}

/// Shows the notice before a restart (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn run_notice(_args: &[String]) -> bool {
    false
}

/// Runs the short-lived per-terminal ConPTY host process (`RT-64`, `Q-205`). `false` if invoked without its
/// parent-supplied control pipe or with invalid arguments/handles.
#[cfg(windows)]
pub fn run_terminal_host(args: &[String]) -> bool {
    windows::run_terminal_host(args)
}

/// Runs the short-lived per-terminal ConPTY host process (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn run_terminal_host(_args: &[String]) -> bool {
    false
}

/// Runs one action of the Windows Installer package as `LocalSystem` and writes its outcome to the event log
/// (`P4.4b1`, `PK-12` to `PK-23`).
#[cfg(windows)]
pub fn run_msi_step(step: Result<msi_setup::MsiStep, msi_setup::Refusal>, agent_version: Version) -> Result<(), u8> {
    windows::msi::run(step, agent_version)
}

/// Runs one action of the Windows Installer package (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn run_msi_step(step: Result<msi_setup::MsiStep, msi_setup::Refusal>, _agent_version: Version) -> Result<(), u8> {
    let refusal = step.err().unwrap_or(msi_setup::Refusal::Arguments);
    eprintln!("error: {refusal}");
    Err(refusal.code())
}

/// Sends one authenticated local `agent.uninstall_report` (unsupported outside Windows unless `--simulated` is set).
#[cfg(not(windows))]
pub fn report_uninstall_windows(
    _state_dir: &Path,
    _mechanism: UninstallMechanism,
    _receipt_timeout_ms: u64,
    _agent_version: Version,
) -> Result<StagedUninstallStatus, String> {
    Err("`report-uninstall` without `--simulated` is supported only on Windows as LocalSystem".to_owned())
}

/// What this PC trusts, for `ownrmm-agent trust show` (`SI-58`, `SI-111`).
#[cfg(windows)]
pub fn show_trust(
    service_name: &str,
    state_dir: Option<&Path>,
    tenant_override: Option<&Id>,
) -> Result<String, String> {
    windows::trust::show(service_name, state_dir, tenant_override)
}

/// What this PC trusts (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn show_trust(
    _service_name: &str,
    _state_dir: Option<&Path>,
    _tenant_override: Option<&Id>,
) -> Result<String, String> {
    Err("`trust` is supported only on Windows".to_owned())
}

/// Has the service change what this PC trusts, after asking whoever sits there (`SI-58`).
#[cfg(windows)]
pub fn change_trust(
    service_name: &str,
    state_dir: Option<&Path>,
    command: &trust_local::LocalTrustCommand,
) -> Result<(), String> {
    windows::trust::change(service_name, state_dir, command)
}

/// Changes what this PC trusts (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn change_trust(
    _service_name: &str,
    _state_dir: Option<&Path>,
    _command: &trust_local::LocalTrustCommand,
) -> Result<(), String> {
    Err("`trust` is supported only on Windows".to_owned())
}

/// What this PC remembers about releases, for `ownrmm-agent updates show` (`UP-3`).
#[cfg(windows)]
pub fn show_updates(service_name: &str, state_dir: Option<&Path>, version: Version) -> Result<String, String> {
    windows::update::show(service_name, state_dir, version)
}

/// What this PC remembers about releases (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn show_updates(_service_name: &str, _state_dir: Option<&Path>, _version: Version) -> Result<String, String> {
    Err("`updates` is supported only on Windows".to_owned())
}

/// Has the service start a new update record in place of one that cannot be read (`UP-3`).
#[cfg(windows)]
pub fn new_update_record(service_name: &str, state_dir: Option<&Path>, retired: Vec<String>) -> Result<String, String> {
    windows::update::new_record(service_name, state_dir, retired)
}

/// Starts a new update record (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn new_update_record(
    _service_name: &str,
    _state_dir: Option<&Path>,
    _retired: Vec<String>,
) -> Result<String, String> {
    Err("`updates` is supported only on Windows".to_owned())
}

/// Runs the recovery service of an update (`UP-11`). Only Windows starts it, with a command line that the agent registered.
#[cfg(windows)]
pub fn run_recovery(args: &[String]) -> Result<(), String> {
    windows::recovery::run_service(args)
}

/// Runs the recovery service of an update (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn run_recovery(_args: &[String]) -> Result<(), String> {
    Err("`recover` is supported only on Windows".to_owned())
}

/// What a candidate says in its self-check (`UP-9`).
#[cfg(windows)]
pub fn update_check(state_dir: &Path, version: Version) -> Result<String, String> {
    windows::update::self_check(state_dir, version, windows::driver::WINDOWS_TARGET)
}

/// What a candidate says in its self-check (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn update_check(_state_dir: &Path, _version: Version) -> Result<String, String> {
    Err("`update-check` is supported only on Windows".to_owned())
}

/// Runs the agent under the Windows Service Control Manager (`StartServiceCtrlDispatcherW`).
#[cfg(windows)]
pub fn run_service(args: ServiceRunArgs, agent_version: Version) -> Result<(), String> {
    windows::service::run_service_dispatcher(args.service_name, args.state_dir, agent_version)
}

/// Runs the agent under the Windows Service Control Manager (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn run_service(_args: ServiceRunArgs, _agent_version: Version) -> Result<(), String> {
    Err("`service` mode is supported only on Windows under the Service Control Manager".to_owned())
}

/// Verifies custody (quoted SCM path, ACLs, no reparse points, failure recovery, zero listening ports).
#[cfg(windows)]
pub fn verify_custody(
    service_name: &str,
    state_dir: Option<&Path>,
    exe_path: Option<&Path>,
) -> Result<CustodyCheckReport, String> {
    windows::service::verify_installation_custody(service_name, state_dir, exe_path)
}

/// Verifies custody (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_custody(
    _service_name: &str,
    _state_dir: Option<&Path>,
    _exe_path: Option<&Path>,
) -> Result<CustodyCheckReport, String> {
    Err("`verify-custody` is supported only on Windows".to_owned())
}

/// Runs the built-in Session 0 Windows script-runner verification suite (`P1.6g`).
#[cfg(windows)]
pub fn verify_scripts(
    state_dir: &Path,
    require_session_0: bool,
    check_ancestors_admin_only: bool,
) -> Result<ScriptVerifyReport, String> {
    let r = windows::process::verify_scripts(state_dir, require_session_0, check_ancestors_admin_only)?;
    Ok(ScriptVerifyReport {
        running_as_system: r.running_as_system,
        session_id: r.session_id,
        powershell_path: r.powershell_path,
        cmd_path: r.cmd_path,
        checks_passed: r.checks_passed,
        handles_before: r.handles_before,
        handles_after: r.handles_after,
    })
}

/// Runs the built-in Session 0 Windows script-runner verification suite (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_scripts(
    _state_dir: &Path,
    _require_session_0: bool,
    _check_ancestors_admin_only: bool,
) -> Result<ScriptVerifyReport, String> {
    Err("`verify-scripts` is supported only on Windows".to_owned())
}

/// Collects, canonicalizes, validates, and hashes the requested Windows inventory sections (`P1.6d`, `P1.6e`).
#[cfg(windows)]
pub fn collect_inventory(sections: &[InventorySection]) -> Result<Vec<FinalizedSection>, String> {
    use ownrmm_agent_core::clock::{MonotonicClock, SystemWallClock, WallClock};

    let want_hw = sections.contains(&InventorySection::Hardware);
    let want_os = sections.contains(&InventorySection::Os);
    let mono = windows::driver::WindowsMonotonicClock;
    let boot_time_ms = SystemWallClock.unix_ms().saturating_sub(mono.now_ms());

    let (hw_opt, os_opt) = match (want_hw, want_os) {
        (true, true) => {
            let (hw, os) = windows::inventory::collect_hardware_and_os(boot_time_ms);
            (Some(hw), Some(os))
        }
        (true, false) => (Some(windows::inventory::collect_hardware_inventory()), None),
        (false, true) => (None, Some(windows::inventory::collect_os_inventory(boot_time_ms))),
        (false, false) => (None, None),
    };

    let mut out = Vec::with_capacity(sections.len());
    for &section in sections {
        match section {
            InventorySection::Hardware => {
                if let Some(hw) = hw_opt.clone() {
                    out.push(inventory_parse::finalize_hardware_section(hw)?);
                }
            }
            InventorySection::Os => {
                if let Some(os) = os_opt.clone() {
                    out.push(inventory_parse::finalize_os_section(os)?);
                }
            }
            InventorySection::Network => {
                let net = windows::inventory_net_accounts::collect_network_inventory();
                out.push(inventory_net_accounts_parse::finalize_network_section(net)?);
            }
            InventorySection::Accounts => {
                let acc = windows::inventory_net_accounts::collect_accounts_inventory();
                out.push(inventory_net_accounts_parse::finalize_accounts_section(acc)?);
            }
            InventorySection::Software => {
                let sw = windows::inventory_software_services::collect_software_inventory();
                out.push(inventory_software_services_parse::finalize_software_section(sw)?);
            }
            InventorySection::Services => {
                let svc = windows::inventory_software_services::collect_services_inventory();
                out.push(inventory_software_services_parse::finalize_services_section(svc)?);
            }
            InventorySection::Readiness => {
                let rd = windows::inventory_readiness::collect_readiness_inventory(hw_opt.as_ref());
                out.push(inventory_readiness_parse::finalize_readiness_section(rd)?);
            }
        }
    }
    Ok(out)
}

/// Collects native inventory sections (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn collect_inventory(_sections: &[InventorySection]) -> Result<Vec<FinalizedSection>, String> {
    Err("`collect-inventory` is supported only on Windows".to_owned())
}

/// PR-133, TM-39. A directory's permissions never establish that its contents are disposable.
/// Both creates must be exclusive. Keep the test identity in a private child, never at the requested root.
#[cfg(any(windows, test))]
fn with_inventory_fixture<T>(
    root: &Path,
    local_system: bool,
    nonce: u128,
    mut create: impl FnMut(&Path) -> Result<bool, String>,
    run: impl FnOnce(&Path) -> Result<T, String>,
) -> Result<T, String> {
    if !local_system {
        return Err("inventory verification requires LocalSystem".to_owned());
    }
    let path = root.to_str().ok_or_else(|| "invalid verification directory".to_owned())?;
    service_path::validate_windows_local_path(path).map_err(|error| error.to_string())?;
    let reserved = DEFAULT_WINDOWS_STATE_DIR.to_ascii_lowercase();
    let lower = path.to_ascii_lowercase();
    if lower == reserved
        || lower.starts_with(&format!("{reserved}\\"))
        || path.split('\\').any(|s| s.ends_with([' ', '.']))
    {
        return Err("choose a fresh --state-dir outside service state".to_owned());
    }
    let child = root.join(format!("inventory-{nonce:032x}"));
    for directory in [root, child.as_path()] {
        if !create(directory)? {
            return Err("verification directory already exists. Choose a fresh --state-dir for each run".to_owned());
        }
    }
    run(&child)
}

#[cfg(test)]
mod inventory_fixture_tests {
    use super::*;

    #[test]
    fn pr_133_inventory_verification_requires_two_fresh_directories() {
        let root = Path::new(r"X:\fixture\check");
        let mut folders = std::collections::BTreeSet::new();
        let mut acquire = |path: &Path| Ok(folders.insert(path.to_owned()));
        let child = with_inventory_fixture(root, true, 42, &mut acquire, |path| Ok(path.to_owned())).unwrap();
        assert_eq!(child.parent(), Some(root));
        let repeat = with_inventory_fixture::<()>(root, true, 43, &mut acquire, |_| panic!("reused the first run"));
        assert!(repeat.unwrap_err().contains("--state-dir"));
        assert_eq!(folders.len(), 2);

        for occupied in [root, child.as_path()] {
            let mut entries = std::collections::BTreeMap::from([(occupied.to_owned(), "untouched")]);
            let result = with_inventory_fixture::<()>(
                root,
                true,
                42,
                |path| match entries.entry(path.to_owned()) {
                    std::collections::btree_map::Entry::Occupied(_) => Ok(false),
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert("new");
                        Ok(true)
                    }
                },
                |_| panic!("a collision reached the verification suite"),
            );
            assert!(result.is_err());
            assert_eq!(entries.get(occupied), Some(&"untouched"));
            assert_eq!(entries.len(), if occupied == root { 1 } else { 2 });
        }
    }

    #[test]
    fn pr_133_inventory_verification_keeps_a_failed_run_separate_from_the_next() {
        let root = Path::new(r"X:\fixture\first");
        let next = Path::new(r"X:\fixture\second");
        let mut folders = std::collections::BTreeSet::new();
        let mut acquire = |path: &Path| Ok(folders.insert(path.to_owned()));
        let failure = with_inventory_fixture::<()>(root, true, 1, &mut acquire, |_| Err("stopped".to_owned()));
        assert_eq!(failure.unwrap_err(), "stopped");
        let repeat = with_inventory_fixture::<()>(root, true, 2, &mut acquire, |_| panic!("reused a failed run"));
        assert!(repeat.is_err());
        let fresh = with_inventory_fixture(next, true, 2, &mut acquire, |dir| Ok(dir.to_owned())).unwrap();
        assert_eq!(fresh.parent(), Some(next));
        assert_eq!(folders.len(), 4);
    }

    #[test]
    fn pr_133_inventory_verification_refuses_before_setup() {
        for (path, authorized) in [
            (r"X:\fixture\new", false),
            (DEFAULT_WINDOWS_STATE_DIR, true),
            (r"X:\fixture\..\new", true),
            (r"X:\fixture\new.", true),
        ] {
            let result = with_inventory_fixture::<()>(
                Path::new(path),
                authorized,
                1,
                |_| panic!("created a directory"),
                |_| panic!("ran the suite"),
            );
            assert!(result.is_err());
        }
        let result = with_inventory_fixture::<()>(
            Path::new(r"X:\fixture\new"),
            true,
            1,
            |_| Err("ancestor check failed".to_owned()),
            |_| panic!("ran the suite"),
        );
        assert_eq!(result.unwrap_err(), "ancestor check failed");
    }
}

/// Runs the native Windows inventory-delivery verification suite (`P1.6f`).
#[cfg(windows)]
pub fn verify_inventory_delivery(
    state_dir: &Path,
    check_ancestors_admin_only: bool,
) -> Result<InventoryDeliveryReport, String> {
    let r = windows::verify_inventory::verify_inventory_delivery(state_dir, check_ancestors_admin_only)?;
    Ok(InventoryDeliveryReport {
        running_as_system: r.running_as_system,
        session_id: r.session_id,
        sections_delivered: r.sections_delivered,
        multi_chunk_sections: r.multi_chunk_sections,
        unchanged_routine_skipped: r.unchanged_routine_skipped,
        daily_refresh_unchanged: r.daily_refresh_unchanged,
        daily_refresh_history_duplicates: r.daily_refresh_history_duplicates,
        multi_chunk_stopped_at_chunk_0: r.multi_chunk_stopped_at_chunk_0,
        lost_ack_recovered: r.lost_ack_recovered,
        offline_double_change_duplicates: r.offline_double_change_duplicates,
        listening_tcp_ports: r.listening_tcp_ports,
        bound_udp_ports: r.bound_udp_ports,
        handles_before: r.handles_before,
        handles_after: r.handles_after,
    })
}

/// Runs the native Windows inventory-delivery verification suite (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_inventory_delivery(
    _state_dir: &Path,
    _check_ancestors_admin_only: bool,
) -> Result<InventoryDeliveryReport, String> {
    Err("`verify-inventory-delivery` is supported only on Windows".to_owned())
}

/// Output of a read-only local Defender observation pass (`P2.2b`, `P2.3a`, `observe-defender`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderObserveOutput {
    /// Canonical JSON encoding of the validated `PR-173` `policy.report` frame.
    pub report_json: String,
    /// Stable antivirus ownership classification label separating unknown from unprotected (`P2.3a`).
    pub antivirus_ownership: String,
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Whether `DF-43` Tamper Protection alert is due against evaluated policy.
    pub tamper_protection_alert: bool,
    /// Whether `DF-14`/`DF-15` signature-age alert is due against evaluated policy.
    pub signature_age_alert: bool,
    /// Number of `MSFT_MpPreference` schema parameters discovered via `DF-7`.
    pub wmi_parameter_count: usize,
}

/// Performs a strictly read-only Windows Defender observation against OwnRMM's built-in baseline (`P2.2b`).
#[cfg(all(windows, test))]
pub fn observe_defender() -> Result<DefenderObserveOutput, String> {
    observe_defender_with_policy(None)
}

/// Performs a strictly read-only Windows Defender observation against OwnRMM's built-in baseline plus an
/// optional `PR-170` tenant-level policy JSON override (`P2.2b`, `P2.3a`). Never writes Defender state (`DF-4`).
#[cfg(windows)]
pub fn observe_defender_with_policy(policy_json_path: Option<&Path>) -> Result<DefenderObserveOutput, String> {
    use ownrmm_agent_core::clock::{MonotonicClock, SystemWallClock, WallClock};
    use ownrmm_agent_core::defender::{
        DefenderObservationContext, DeviceProfile, compile_local_defender_policy, encode_report_canonical_json,
        evaluate_defender_observation,
    };
    use ownrmm_proto::encoding::Id;
    use ownrmm_proto::inventory::InventoryTimeSource;

    let policy_bytes = match policy_json_path {
        Some(p) => Some(std::fs::read(p).map_err(|e| format!("failed to read --policy-json file: {e}"))?),
        None => None,
    };
    let compiled = compile_local_defender_policy(policy_bytes.as_deref())?;

    let os_info = windows::inventory::read_windows_hello_os_info();
    let capabilities = windows::inventory::probe_windows_capabilities(None, None);
    let snapshot = windows::defender::observe_windows_defender();
    let wmi_parameter_count = snapshot.available_wmi_parameters.as_ref().map_or(0, std::collections::BTreeSet::len);
    let profile = DeviceProfile::from_hello(&os_info, &capabilities);
    let now_utc_ms = i64::try_from(SystemWallClock.unix_ms()).unwrap_or(i64::MAX);
    let uptime_ms = windows::driver::WindowsMonotonicClock.now_ms();
    let report_id = Id::parse("00000000-0000-0000-0000-000000000002").map_err(|e| format!("local report id: {e}"))?;
    let ctx = DefenderObservationContext::read_only(
        report_id,
        1,
        now_utc_ms,
        InventoryTimeSource::DeviceWallClock,
        uptime_ms,
    );
    let eval = evaluate_defender_observation(
        &snapshot,
        Some(&compiled.settings),
        Some(compiled.sha256),
        compiled.schema_version,
        &profile,
        &ctx,
    )?;
    let report_json = encode_report_canonical_json(&eval.report)?;
    Ok(DefenderObserveOutput {
        report_json,
        antivirus_ownership: eval.antivirus_ownership.label().to_owned(),
        running_as_system: windows::acl::is_current_process_local_system().unwrap_or(false),
        session_id: windows::inspect::process_session_id(windows::inspect::current_pid()).unwrap_or(u32::MAX),
        tamper_protection_alert: eval.tamper_protection_alert,
        signature_age_alert: eval.signature_age_alert,
        wmi_parameter_count,
    })
}

/// Performs a strictly read-only Defender observation (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn observe_defender_with_policy(_policy_json_path: Option<&Path>) -> Result<DefenderObserveOutput, String> {
    Err("`observe-defender` is supported only on Windows".to_owned())
}

/// Scans for updates once, exactly as the service does, and returns the report it would send (`P3.1b`). Read only:
/// nothing is downloaded, installed or changed, and nothing is sent or stored.
///
/// # Errors
///
/// A message if the scan gives no answer inside `limit_s`, or if the report cannot be written.
#[cfg(windows)]
pub fn observe_updates(limit_s: u64) -> Result<String, String> {
    use ownrmm_agent_core::clock::{ServerTimeEstimator, SystemWallClock, WallClock};
    use ownrmm_agent_core::patch::{PatchEngine, PatchInputs, PatchTiming};
    use ownrmm_agent_core::sim::SimulatedDriver;

    // The engine keeps its record in this driver's memory. Only the update interface under it is real.
    let mut driver = SimulatedDriver::new(1);
    driver.clock.set_wall_ms(SystemWallClock.unix_ms());
    driver.patch = Some(Box::new(windows::wua::WuaBackend::default()));
    let mut engine = PatchEngine::open(&driver);
    let timing = PatchTiming { start_spread_ms: 0, ..PatchTiming::default() };
    let step = std::time::Duration::from_millis(200);
    for _ in 0..limit_s.saturating_mul(5) {
        let now = driver.clock.advance_mono_ms(200);
        engine.tick(&mut driver, &ServerTimeEstimator::new(), &timing, PatchInputs::default(), now);
        if let Some(report) = engine.report().filter(|report| report.attempt.is_some()) {
            let value = report.to_value().map_err(|_| "the report breaks a rule of PR-192".to_owned())?;
            return String::from_utf8(ownrmm_proto::json::to_canonical(&value)).map_err(|error| error.to_string());
        }
        driver.clock.set_wall_ms(SystemWallClock.unix_ms());
        std::thread::sleep(step);
    }
    Err(format!("the scan gave no answer in {limit_s} seconds"))
}

/// Scans for updates once (Windows only).
///
/// # Errors
///
/// Always: there is no Windows Update Agent here.
#[cfg(not(windows))]
pub fn observe_updates(_limit_s: u64) -> Result<String, String> {
    Err("`observe-updates` is supported only on Windows".to_owned())
}

/// Output of one lab-only Defender enforcement verification pass (`P2.2c`, `verify-defender-family1` / `family2`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderFamily1VerifyOutput {
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Number of `MSFT_MpPreference.Set` / `Add` calls attempted.
    pub writes_attempted: u32,
    /// Settings repaired and verified by read-back (`DF-38`, `DF-53`).
    pub settings_repaired: Vec<String>,
    /// Settings skipped with zero writes under `DF-41` / `DF-53` suppression.
    pub settings_suppressed_no_write: Vec<String>,
    /// Settings whose write returned `S_OK` but did not hold, with classified owner (`DF-38`, `DF-39`).
    pub settings_failed_readback: Vec<(String, String)>,
    /// Settings whose write or read-back returned a WMI error (`DF-10`, `DF-51`).
    pub write_errors: Vec<(String, String)>,
    /// Whether the cycle aborted under section 8 after 2 consecutive failures (`DF-51`).
    pub aborted_defender_inactive: bool,
    /// Raw parallel `(AttackSurfaceReductionRules_Ids, AttackSurfaceReductionRules_Actions)` pairs read back
    /// from `MSFT_MpPreference` at the end of the cycle.
    pub raw_asr_pairs: Vec<(String, u64)>,
    /// Canonical JSON encoding of the validated `PR-173` `policy.report` frame.
    pub report_json: String,
}

/// Runs one Family 1 Defender enforcement cycle on a disposable Windows lab VM (`P2.2c`).
#[cfg(windows)]
pub fn verify_defender_family1(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    let out = windows::defender::verify_defender_family1_lab(policy_json_path, state_file_path)?;
    Ok(DefenderFamily1VerifyOutput {
        running_as_system: out.running_as_system,
        session_id: out.session_id,
        writes_attempted: out.writes_attempted,
        settings_repaired: out.settings_repaired,
        settings_suppressed_no_write: out.settings_suppressed_no_write,
        settings_failed_readback: out.settings_failed_readback,
        write_errors: out.write_errors,
        aborted_defender_inactive: out.aborted_defender_inactive,
        raw_asr_pairs: out.raw_asr_pairs,
        report_json: out.report_json,
    })
}

/// Runs one Family 1 Defender enforcement cycle (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_defender_family1(
    _policy_json_path: Option<&Path>,
    _state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    Err("`verify-defender-family1` is supported only on Windows lab VMs".to_owned())
}

/// Runs one Family 2 Defender ASR enforcement cycle on a disposable Windows lab VM (`P2.2c`).
#[cfg(windows)]
pub fn verify_defender_family2(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    let out = windows::defender::verify_defender_family2_lab(policy_json_path, state_file_path)?;
    Ok(DefenderFamily1VerifyOutput {
        running_as_system: out.running_as_system,
        session_id: out.session_id,
        writes_attempted: out.writes_attempted,
        settings_repaired: out.settings_repaired,
        settings_suppressed_no_write: out.settings_suppressed_no_write,
        settings_failed_readback: out.settings_failed_readback,
        write_errors: out.write_errors,
        aborted_defender_inactive: out.aborted_defender_inactive,
        raw_asr_pairs: out.raw_asr_pairs,
        report_json: out.report_json,
    })
}

/// Runs one Family 2 Defender ASR enforcement cycle (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_defender_family2(
    _policy_json_path: Option<&Path>,
    _state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    Err("`verify-defender-family2` is supported only on Windows lab VMs".to_owned())
}

/// Runs one Family 3 Defender exclusions enforcement cycle on a disposable Windows lab VM (`P2.2c`).
#[cfg(windows)]
pub fn verify_defender_family3(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    let out = windows::defender::verify_defender_family3_lab(policy_json_path, state_file_path)?;
    Ok(DefenderFamily1VerifyOutput {
        running_as_system: out.running_as_system,
        session_id: out.session_id,
        writes_attempted: out.writes_attempted,
        settings_repaired: out.settings_repaired,
        settings_suppressed_no_write: out.settings_suppressed_no_write,
        settings_failed_readback: out.settings_failed_readback,
        write_errors: out.write_errors,
        aborted_defender_inactive: out.aborted_defender_inactive,
        raw_asr_pairs: out.raw_asr_pairs,
        report_json: out.report_json,
    })
}

/// Runs one Family 3 Defender exclusions enforcement cycle (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_defender_family3(
    _policy_json_path: Option<&Path>,
    _state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    Err("`verify-defender-family3` is supported only on Windows lab VMs".to_owned())
}

/// Runs one unified Defender integration enforcement cycle across all three families (`DefenderEnforcementScope::All`)
/// on a disposable Windows lab VM (`P2.2`).
#[cfg(windows)]
pub fn verify_defender_integration(
    policy_json_path: Option<&Path>,
    state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    let out = windows::defender::verify_defender_integration_lab(policy_json_path, state_file_path)?;
    Ok(DefenderFamily1VerifyOutput {
        running_as_system: out.running_as_system,
        session_id: out.session_id,
        writes_attempted: out.writes_attempted,
        settings_repaired: out.settings_repaired,
        settings_suppressed_no_write: out.settings_suppressed_no_write,
        settings_failed_readback: out.settings_failed_readback,
        write_errors: out.write_errors,
        aborted_defender_inactive: out.aborted_defender_inactive,
        raw_asr_pairs: out.raw_asr_pairs,
        report_json: out.report_json,
    })
}

/// Builds an OS-appropriate private [`PolicyCacheCustody`] for local filesystem runs (`0600` on Unix).
#[cfg(unix)]
#[must_use]
pub fn create_private_policy_cache(state_dir: PathBuf) -> Option<Box<dyn PolicyCacheCustody>> {
    Some(Box::new(unix_policy_cache::UnixPrivatePolicyCache::new(state_dir)))
}

/// Builds an OS-appropriate private [`PolicyCacheCustody`] for local filesystem runs.
#[cfg(not(unix))]
#[must_use]
pub fn create_private_policy_cache(_state_dir: PathBuf) -> Option<Box<dyn PolicyCacheCustody>> {
    None
}

/// Phase executed by [`verify_offline_policy`] (`P2.4b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OfflinePolicyVerifyMode {
    /// Store compiled policy into DPAPI + `SYSTEM`-only cache, verify ACL & corrupt-incoming refusal, run cycle.
    StoreAndCycle,
    /// Reopen existing state dir (across restart or reboot) and run one offline enforcement cycle.
    CycleOnly,
    /// Flip a byte in `keys\policy.cache.dpapi`, reopen `AgentLoop`, and prove tampered cache is discarded & reported.
    TamperCache,
}

/// Structured output of [`verify_offline_policy`] (`P2.4b`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfflinePolicyVerifyOutput {
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Whether a verified policy is loaded in `AgentStore`.
    pub policy_loaded: bool,
    /// Whether the cached policy was detected as corrupt on open.
    pub policy_corrupt: bool,
    /// Verified policy SHA-256 hex, if held.
    pub policy_sha256: Option<String>,
    /// Whether `keys\policy.cache.dpapi` exists on disk at the end of this phase.
    pub dpapi_file_exists: bool,
    /// Whether a restricted non-admin token is denied read & write access to `keys\policy.cache.dpapi`.
    pub non_admin_denied: bool,
    /// Whether corrupt incoming `policy.set` frames were refused while preserving good cached state.
    pub corrupt_incoming_refused: bool,
    /// Number of enforcement cycles executed in this process.
    pub enforced_count: u64,
    /// Number of queued unacknowledged `policy.report` entries persisted in `policy_reports.spool`.
    pub queued_reports: usize,
    /// Whether dynamic `wscapi.dll` `WscRegisterForChanges` registration succeeded (`DF-47`, `DF-48`).
    pub wsc_watcher_active: bool,
    /// Stable antivirus ownership classification label observed on the cycle (`P2.3a`, `P2.3`).
    pub antivirus_ownership: Option<String>,
    /// Canonical JSON of the latest `policy.report`, if any.
    pub last_report_json: Option<String>,
}

/// Runs one `P2.4b` offline policy enforcement verification phase on a disposable Windows lab VM.
#[cfg(windows)]
pub fn verify_offline_policy(
    state_dir: &Path,
    mode: OfflinePolicyVerifyMode,
    policy_json_path: Option<&Path>,
) -> Result<OfflinePolicyVerifyOutput, String> {
    let win_mode = match mode {
        OfflinePolicyVerifyMode::StoreAndCycle => windows::defender::OfflinePolicyVerifyMode::StoreAndCycle,
        OfflinePolicyVerifyMode::CycleOnly => windows::defender::OfflinePolicyVerifyMode::CycleOnly,
        OfflinePolicyVerifyMode::TamperCache => windows::defender::OfflinePolicyVerifyMode::TamperCache,
    };
    let out = windows::defender::verify_offline_policy_lab(state_dir, win_mode, policy_json_path)?;
    Ok(OfflinePolicyVerifyOutput {
        running_as_system: out.running_as_system,
        session_id: out.session_id,
        policy_loaded: out.policy_loaded,
        policy_corrupt: out.policy_corrupt,
        policy_sha256: out.policy_sha256,
        dpapi_file_exists: out.dpapi_file_exists,
        non_admin_denied: out.non_admin_denied,
        corrupt_incoming_refused: out.corrupt_incoming_refused,
        enforced_count: out.enforced_count,
        queued_reports: out.queued_reports,
        wsc_watcher_active: out.wsc_watcher_active,
        antivirus_ownership: out.antivirus_ownership,
        last_report_json: out.last_report_json,
    })
}

/// Runs one `P2.4b` offline policy enforcement verification phase (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_offline_policy(
    _state_dir: &Path,
    _mode: OfflinePolicyVerifyMode,
    _policy_json_path: Option<&Path>,
) -> Result<OfflinePolicyVerifyOutput, String> {
    Err("`verify-offline-policy` is supported only on Windows lab VMs".to_owned())
}

/// Output of a strictly read-only heartbeat telemetry observation pass (`P2.6b`, `PR-59`, `PR-60`,
/// `observe-heartbeat`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HeartbeatObserveOutput {
    /// Whether the process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Windows session ID (`0` for Session 0 services/tasks).
    pub session_id: u32,
    /// Operating system display name (`hello.os.name`).
    pub os_name: String,
    /// Operating system version (`hello.os.version`).
    pub os_version: String,
    /// Operating system build (`hello.os.build`).
    pub os_build: String,
    /// Operating system edition (`hello.os.edition`).
    pub os_edition: String,
    /// Operating system architecture (`hello.os.arch`).
    pub os_arch: String,
    /// Number of heartbeat frames observed.
    pub count: u32,
    /// Inter-heartbeat interval in milliseconds.
    pub interval_ms: u64,
    /// Listening TCP ports owned by this process (must be 0, `TM-9`).
    pub listening_tcp_ports: usize,
    /// Bound UDP ports owned by this process (must be 0, `TM-9`).
    pub bound_udp_ports: usize,
    /// OS handle count before sampling.
    pub handles_before: u32,
    /// OS handle count after sampling.
    pub handles_after: u32,
    /// Canonical JSON wire encodings of each validated `PR-60` framed `heartbeat` message.
    pub frames_json: Vec<String>,
}

/// Performs a strictly read-only Windows heartbeat telemetry observation pass (`P2.6b`, `PR-59`, `PR-60`).
///
/// Seeds `CpuUsageSampler` from `GetSystemTimes` exactly as `WindowsAgentDriver::new` does, waits 250 ms
/// before the first sample so sample 1 carries a real CPU interval, and waits `interval_ms` between
/// subsequent samples. Every emitted frame is encoded through `ownrmm_proto::channel::Framed::encode`,
/// verified <= 4 KiB (`PR-60`), decoded back with `decode_agent_frame`, and validated through
/// `MetricSampleValues::from_heartbeat`.
#[cfg(windows)]
pub fn observe_heartbeat(count: u32, interval_ms: u64) -> Result<HeartbeatObserveOutput, String> {
    use std::sync::Mutex;
    use std::thread;
    use std::time::Duration;

    use ownrmm_agent_core::clock::{MonotonicClock, SystemWallClock, WallClock};
    use ownrmm_proto::channel::{AgentFrame, Framed, Heartbeat, decode_agent_frame};
    use ownrmm_proto::json::MAX_INT;
    use ownrmm_proto::limits::Limits;
    use ownrmm_proto::metrics::MetricSampleValues;

    if count == 0 || count > 10 {
        return Err("`--count` must be between 1 and 10".to_owned());
    }
    if !(100..=65_000).contains(&interval_ms) {
        return Err("`--interval-ms` must be between 100 and 65000".to_owned());
    }

    const MAX_JSON_U64: u64 = MAX_INT as u64;
    let pid = windows::inspect::current_pid();
    let running_as_system = windows::acl::is_current_process_local_system().unwrap_or(false);
    let session_id = windows::inspect::process_session_id(pid).unwrap_or(u32::MAX);
    let handles_before = windows::inspect::current_process_handle_count().unwrap_or(0);
    let os_info = windows::inventory::read_windows_hello_os_info();

    let mono = windows::driver::WindowsMonotonicClock;
    let wall = SystemWallClock;
    let mut sampler = metrics_parse::CpuUsageSampler::new();
    if let Some(raw_cpu) = windows::driver::read_windows_cpu_times() {
        sampler.seed(mono.now_ms(), raw_cpu);
    }
    let cpu_sampler = Mutex::new(sampler);
    let limits = Limits::defaults().effective();
    let mut frames_json = Vec::with_capacity(usize::try_from(count).unwrap_or(2));

    for idx in 0..count {
        if idx == 0 {
            thread::sleep(Duration::from_millis(250));
        } else {
            thread::sleep(Duration::from_millis(interval_ms));
        }

        let t = windows::driver::read_windows_telemetry(&mono, &cpu_sampler);
        let mem_total_kib = t.mem_total_kib.min(MAX_JSON_U64);
        let mem_used_kib = t.mem_used_kib.min(mem_total_kib);
        let disks = t
            .disks
            .into_iter()
            .filter(|d| !d.mount.is_empty() && d.mount.len() <= 128)
            .take(16)
            .map(|mut d| {
                d.total_kib = d.total_kib.min(MAX_JSON_U64);
                d.free_kib = d.free_kib.min(d.total_kib);
                d
            })
            .collect();
        let hb = Heartbeat {
            time_ms: wall.unix_ms().min(MAX_JSON_U64),
            uptime_s: t.uptime_s.min(MAX_JSON_U64),
            cpu_permille: t.cpu_permille.min(1_000),
            mem_total_kib,
            mem_used_kib,
            disks,
            policy_sha256: None,
            pending_reboot: t.pending_reboot,
            jobs_running: 0,
        };
        let encoded = Framed { seq: u64::from(idx) + 1, re: None, frame: AgentFrame::Heartbeat(hb.clone()) }
            .encode(&limits)
            .map_err(|e| format!("failed to encode PR-60 heartbeat frame: {e:?}"))?;
        if encoded.len() > 4_096 {
            return Err(format!("encoded heartbeat frame exceeded 4096 bytes: {}", encoded.len()));
        }
        let decoded = decode_agent_frame(&encoded, &limits)
            .map_err(|e| format!("failed to round-trip PR-60 heartbeat: {e:?}"))?;
        if !matches!(decoded.frame, AgentFrame::Heartbeat(_)) {
            return Err("round-tripped frame was not heartbeat".to_owned());
        }
        let sample = MetricSampleValues::from_heartbeat(&hb)
            .map_err(|e| format!("MetricSampleValues::from_heartbeat failed: {e}"))?;
        sample.validate().map_err(|e| format!("MetricSampleValues::validate failed: {e}"))?;
        let text = String::from_utf8(encoded).map_err(|e| format!("encoded heartbeat is not UTF-8: {e}"))?;
        frames_json.push(text);
    }

    let ports = windows::inspect::process_listening_ports(pid).unwrap_or_default();
    let handles_after = windows::inspect::current_process_handle_count().unwrap_or(0);

    Ok(HeartbeatObserveOutput {
        running_as_system,
        session_id,
        os_name: os_info.name,
        os_version: os_info.version,
        os_build: os_info.build,
        os_edition: os_info.edition,
        os_arch: match os_info.arch {
            ownrmm_proto::encoding::Arch::X86_64 => "x86_64",
            ownrmm_proto::encoding::Arch::Aarch64 => "aarch64",
        }
        .to_owned(),
        count,
        interval_ms,
        listening_tcp_ports: ports.tcp_listening.len(),
        bound_udp_ports: ports.udp_bound.len(),
        handles_before,
        handles_after,
        frames_json,
    })
}

/// Performs a strictly read-only heartbeat telemetry observation (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn observe_heartbeat(_count: u32, _interval_ms: u64) -> Result<HeartbeatObserveOutput, String> {
    Err("`observe-heartbeat` is supported only on Windows".to_owned())
}

/// Runs one unified Defender integration enforcement cycle (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn verify_defender_integration(
    _policy_json_path: Option<&Path>,
    _state_file_path: Option<&Path>,
) -> Result<DefenderFamily1VerifyOutput, String> {
    Err("`verify-defender-integration` is supported only on Windows lab VMs".to_owned())
}
