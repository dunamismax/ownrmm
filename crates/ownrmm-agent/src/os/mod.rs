//! Operating-system backend facade for `ownrmm-agent` (`AGENTS.md` section 6 & 8).
//!
//! All `cfg(windows)` / `cfg(target_os = ...)` attributes and every `unsafe` Win32 call live exclusively
//! under `crates/ownrmm-agent/src/os/`. `main.rs` calls only the portable types and functions exported here.

pub mod config;
pub mod service_path;
pub mod throttle;

#[cfg(windows)]
pub mod windows;

use std::path::{Path, PathBuf};

use ownrmm_proto::encoding::Version;

use self::config::ServiceConfig;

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

    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(1);
    let mut throttle = throttle::RestartThrottle::new(throttle::ThrottleConfig::DEFAULT);
    let decision = throttle.on_startup(1_000_000, 0, &storage, &rng);
    if decision.delay_ms != 0 || !decision.previous_exit_clean || decision.rapid_restart_count != 0 {
        return Err("unexpected initial restart throttle state".to_owned());
    }
    let _ = throttle.maybe_mark_healthy(throttle::ThrottleConfig::DEFAULT.healthy_reset_ms, &storage, &rng);
    throttle.on_clean_shutdown(&storage, &rng);
    Ok(())
}

/// Installs the OwnRMM Windows service (`P1.6c`).
#[cfg(windows)]
pub fn install_service(args: ServiceInstallArgs) -> Result<(), String> {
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
        check_ancestors_admin_only: true,
    };
    let _info = windows::service::install_service(&opts)?;
    Ok(())
}

/// Installs the OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn install_service(_args: ServiceInstallArgs) -> Result<(), String> {
    Err("Windows service commands (`install`, `uninstall`, `start`, `stop`, `service`, `verify-custody`) are supported only on Windows".to_owned())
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

/// Stops and removes the OwnRMM Windows service.
#[cfg(windows)]
pub fn uninstall_service(service_name: &str) -> Result<(), String> {
    windows::service::uninstall_service(service_name)
}

/// Stops and removes the OwnRMM Windows service (unsupported on non-Windows platforms).
#[cfg(not(windows))]
pub fn uninstall_service(_service_name: &str) -> Result<(), String> {
    Err("Windows service commands are supported only on Windows".to_owned())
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
