//! The OwnRMM agent: the program that runs on every managed computer.
//!
//! The operating-system backends live under `src/os/`, the only place in the workspace where `unsafe` and
//! platform `cfg` attributes are allowed.
//!
//! Running `ownrmm-agent` with no arguments (or `probe`) performs the TLS 1.3 ClientHello self-check used by
//! CI (`P1.5a`). `ownrmm-agent self-check` verifies the core loop, durable cache, and simulated driver
//! without privilege or network access. `ownrmm-agent simulated --origin <host>` runs the unprivileged
//! simulated driver against a TLS 1.3 server without modifying the host machine. On Windows (`P1.6c`),
//! `install`, `start`, `stop`, `uninstall`, `service`, and `verify-custody` manage and run the `LocalSystem`
//! Windows service.

mod os;

use ownrmm_agent_core::os::{InventoryClock, InventoryReading};
use std::collections::BTreeMap;
use std::env;
#[cfg(feature = "dev-ca")]
use std::fs::File;
use std::io::{self, Read as _};
#[cfg(feature = "dev-ca")]
use std::net::SocketAddr;
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::agent::{AgentLoop, AgentLoopConfig, LiveTransport};
use ownrmm_agent_core::clock::{MonotonicClock, OsRandom, RandomSource, StdMonotonicClock, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{
    AgentDriver, EnforcementReport, EventLog, FsStorage, HostTelemetry, KeyCustody, LogEvent, PolicyCacheCustody,
    ProcessRunner, Storage,
};
use ownrmm_agent_core::retry::MeteredState;
use ownrmm_agent_core::sim::{SimulatedDriver, SimulatedFsKeyCustody};
use ownrmm_agent_core::store::VerifiedPolicy;
#[cfg(feature = "dev-ca")]
use ownrmm_agent_core::tls::TlsTrust;
use ownrmm_agent_core::tls::{self, TlsPinSet};
#[cfg(feature = "dev-ca")]
use ownrmm_agent_core::transport::Resolver;
use ownrmm_agent_core::transport::{AgentOrigin, HttpProxy, TransportConfig, TransportTimeouts};
use ownrmm_agent_core::trust::{LocalTrustAction, TrustText};
use ownrmm_agent_core::uninstall::{
    LocalUninstallAction, LocalUninstallRequest, MAX_UNINSTALL_RECEIPT_TIMEOUT_MS, MIN_UNINSTALL_RECEIPT_TIMEOUT_MS,
    generate_report_id,
};
use ownrmm_proto::channel::{Capability, OsInfo, Timezone};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::intent::TrustAnchor;
use ownrmm_proto::inventory::InventorySection;
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::manifest::trusted_release_keys;
use ownrmm_proto::uninstall::{DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallActorReport, UninstallMechanism};

/// Agent version compiled into this binary (`PR-17`).
const AGENT_VERSION: Version = Version::new(0, 4, 0);

/// A single fresh directory per inventory check. Leave the protected artifacts there for inspection.
const INVENTORY_CHECK_DIR: &str = r"C:\ProgramData\OwnRMM-Inventory-Check";

/// Environment variable supplying an enrollment token for local simulated runs (never a CLI argument,
/// `PR-8`).
const ENROLL_TOKEN_ENV: &str = "OWNRMM_ENROLL_TOKEN";

/// Maximum accepted size of a development CA certificate file (`64 KiB`, `dev-ca` builds only).
#[cfg(feature = "dev-ca")]
const MAX_DEV_CA_FILE_BYTES: u64 = 64 * 1024;

#[derive(Debug, PartialEq, Eq)]
struct SimulatedOptions {
    origin: AgentOrigin,
    pins: TlsPinSet,
    proxy: Option<HttpProxy>,
    state_dir: Option<PathBuf>,
    reset_identity: bool,
    duration_s: Option<u64>,
    #[cfg(feature = "dev-ca")]
    dev_ca_path: Option<PathBuf>,
    #[cfg(feature = "dev-ca")]
    connect_addr: Option<SocketAddr>,
}

use crate::os::config::ServiceConfig;
use crate::os::msi_setup::Asked;
use crate::os::recovery_command::RECOVER_COMMAND;
use crate::os::trust_local::LocalTrustCommand;
use crate::os::{DEFAULT_SERVICE_NAME, DEFAULT_WINDOWS_STATE_DIR, ServiceInstallArgs, ServiceRunArgs};

#[derive(Debug, PartialEq, Eq)]
struct ReportUninstallOptions {
    simulated: Option<SimulatedOptions>,
    state_dir: PathBuf,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
}

#[derive(Debug, PartialEq, Eq)]
enum Command {
    Probe,
    SelfCheck,
    Help,
    Simulated(SimulatedOptions),
    Install(ServiceInstallArgs),
    StageToken {
        state_dir: PathBuf,
    },
    ResetIdentity {
        service_name: String,
        state_dir: PathBuf,
        enroll_token_stdin: bool,
        restart: bool,
    },
    Uninstall {
        service_name: String,
        state_dir: Option<PathBuf>,
        mechanism: UninstallMechanism,
        receipt_timeout_ms: u64,
        skip_report: bool,
    },
    ReportUninstall(ReportUninstallOptions),
    /// `trust show`, or a command that changes what this PC trusts (`SI-58`).
    Trust {
        service_name: String,
        state_dir: Option<PathBuf>,
        change: Option<LocalTrustCommand>,
        tenant_id: Option<Id>,
    },
    /// `updates show`, or `updates new-record` with the release keys that are retired (`UP-3`).
    Updates {
        service_name: String,
        state_dir: Option<PathBuf>,
        new_record: Option<Vec<String>>,
    },
    /// The release keys that this program trusts (`PR-98`). It asks nothing of the machine, so that a build can be asked.
    UpdateKeys,
    /// What a candidate says about itself before it takes over (`UP-9`).
    UpdateCheck {
        state_dir: PathBuf,
    },
    /// The recovery service of an update, with the options that the agent registered (`UP-11`).
    Recover(Vec<String>),
    Start {
        service_name: String,
    },
    Stop {
        service_name: String,
    },
    Service(ServiceRunArgs),
    VerifyCustody {
        service_name: String,
        state_dir: Option<PathBuf>,
        exe_path: Option<PathBuf>,
    },
    VerifyScripts {
        state_dir: PathBuf,
        require_session_0: bool,
        allow_temp_ancestors: bool,
    },
    VerifyInventoryDelivery {
        state_dir: PathBuf,
        allow_temp_ancestors: bool,
    },
    CollectInventory {
        sections: Vec<InventorySection>,
    },
    ObserveHeartbeat {
        count: u32,
        interval_ms: u64,
    },
    /// Scan for updates once, read only, and print the report (`P3.1b`).
    ObserveUpdates,
    ObserveDefender {
        policy_json: Option<PathBuf>,
    },
    VerifyDefenderFamily1 {
        policy_json: Option<PathBuf>,
        state_file: Option<PathBuf>,
    },
    VerifyDefenderFamily2 {
        policy_json: Option<PathBuf>,
        state_file: Option<PathBuf>,
    },
    VerifyDefenderFamily3 {
        policy_json: Option<PathBuf>,
        state_file: Option<PathBuf>,
    },
    VerifyDefenderIntegration {
        policy_json: Option<PathBuf>,
        state_file: Option<PathBuf>,
    },
    VerifyOfflinePolicy {
        state_dir: PathBuf,
        mode: os::OfflinePolicyVerifyMode,
        policy_json: Option<PathBuf>,
    },
}

fn parse_args<I>(args: I) -> Result<Command, String>
where
    I: IntoIterator<Item = String>,
{
    let mut iter = args.into_iter();
    let Some(first) = iter.next() else {
        return Ok(Command::Probe);
    };

    match first.as_str() {
        "probe" => {
            if iter.next().is_some() {
                return Err("`probe` takes no additional arguments".to_owned());
            }
            Ok(Command::Probe)
        }
        "self-check" => {
            if iter.next().is_some() {
                return Err("`self-check` takes no additional arguments".to_owned());
            }
            Ok(Command::SelfCheck)
        }
        "-h" | "--help" | "help" => Ok(Command::Help),
        "simulated" => {
            let mut origin_host: Option<String> = None;
            let mut pin_list: Vec<Sha256Hex> = Vec::new();
            let mut proxy: Option<HttpProxy> = None;
            let mut state_dir: Option<PathBuf> = None;
            let mut reset_identity = false;
            let mut duration_s: Option<u64> = None;
            #[cfg(feature = "dev-ca")]
            let mut port_override: Option<u16> = None;
            #[cfg(feature = "dev-ca")]
            let mut dev_ca_path: Option<PathBuf> = None;
            #[cfg(feature = "dev-ca")]
            let mut connect_addr: Option<SocketAddr> = None;

            while let Some(flag) = iter.next() {
                match flag.as_str() {
                    "--origin" => {
                        let val = iter.next().ok_or_else(|| "--origin requires a hostname".to_owned())?;
                        origin_host = Some(val);
                    }
                    "--pin" => {
                        let val = iter.next().ok_or_else(|| "--pin requires a 64-char SHA-256 hex pin".to_owned())?;
                        let pin = Sha256Hex::parse(&val)
                            .map_err(|_| "--pin must be 64 lowercase hexadecimal characters".to_owned())?;
                        pin_list.push(pin);
                    }
                    "--proxy" => {
                        let val = iter.next().ok_or_else(|| "--proxy requires <host>:<port>".to_owned())?;
                        let (host, port_s) = val
                            .rsplit_once(':')
                            .ok_or_else(|| "--proxy must be formatted as <host>:<port>".to_owned())?;
                        let port: u16 =
                            port_s.parse().map_err(|_| "--proxy port must be a valid TCP port".to_owned())?;
                        let parsed = HttpProxy::new(host, port).map_err(|e| e.to_string())?;
                        proxy = Some(parsed);
                    }
                    "--state-dir" => {
                        let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                        if val.is_empty() {
                            return Err("--state-dir cannot be empty".to_owned());
                        }
                        state_dir = Some(PathBuf::from(val));
                    }
                    "--reset-identity" => {
                        reset_identity = true;
                    }
                    "--duration-s" => {
                        let val = iter.next().ok_or_else(|| "--duration-s requires a positive integer".to_owned())?;
                        let secs: u64 = val
                            .parse()
                            .map_err(|_| "--duration-s must be a positive integer count of seconds".to_owned())?;
                        if secs == 0 || secs > 86_400 {
                            return Err("--duration-s must be between 1 and 86400".to_owned());
                        }
                        duration_s = Some(secs);
                    }
                    #[cfg(feature = "dev-ca")]
                    "--port" => {
                        let val = iter.next().ok_or_else(|| "--port requires a TCP port".to_owned())?;
                        let port: u16 = val.parse().map_err(|_| "--port must be a valid TCP port".to_owned())?;
                        if port == 0 {
                            return Err("--port must be non-zero".to_owned());
                        }
                        port_override = Some(port);
                    }
                    #[cfg(feature = "dev-ca")]
                    "--dev-ca" => {
                        let val =
                            iter.next().ok_or_else(|| "--dev-ca requires a path to a DER or PEM file".to_owned())?;
                        if val.is_empty() {
                            return Err("--dev-ca path cannot be empty".to_owned());
                        }
                        dev_ca_path = Some(PathBuf::from(val));
                    }
                    #[cfg(feature = "dev-ca")]
                    "--connect" => {
                        let val = iter.next().ok_or_else(|| "--connect requires <ip>:<port>".to_owned())?;
                        let addr: SocketAddr = val
                            .parse()
                            .map_err(|_| "--connect must be a valid <ip>:<port> socket address".to_owned())?;
                        if !addr.ip().is_loopback() {
                            return Err("--connect accepts loopback addresses only".to_owned());
                        }
                        connect_addr = Some(addr);
                    }
                    other => {
                        return Err(format!("unknown simulated option: {other}"));
                    }
                }
            }

            let host = origin_host.ok_or_else(|| "`simulated` requires --origin <hostname>".to_owned())?;
            #[cfg(feature = "dev-ca")]
            let origin = match port_override {
                Some(port) => AgentOrigin::with_port(&host, port).map_err(|e| e.to_string())?,
                None => AgentOrigin::new(&host).map_err(|e| e.to_string())?,
            };
            #[cfg(not(feature = "dev-ca"))]
            let origin = AgentOrigin::new(&host).map_err(|e| e.to_string())?;
            let pins = TlsPinSet::new(pin_list).map_err(|e| e.to_string())?;
            Ok(Command::Simulated(SimulatedOptions {
                origin,
                pins,
                proxy,
                state_dir,
                reset_identity,
                duration_s,
                #[cfg(feature = "dev-ca")]
                dev_ca_path,
                #[cfg(feature = "dev-ca")]
                connect_addr,
            }))
        }
        "install" => parse_install_args(iter),
        "stage-token" => parse_stage_token_args(iter),
        "reset-identity" => parse_reset_identity_args(iter),
        "uninstall" => parse_uninstall_args(iter),
        "report-uninstall" => parse_report_uninstall_args(iter),
        "trust" => parse_trust_args(iter),
        "updates" => parse_updates_args(iter),
        "update-check" => match (iter.next().as_deref(), iter.next(), iter.next()) {
            (Some("--state-dir"), Some(dir), None) if !dir.is_empty() => {
                Ok(Command::UpdateCheck { state_dir: PathBuf::from(dir) })
            }
            _ => Err("`update-check` takes --state-dir <dir>".to_owned()),
        },
        RECOVER_COMMAND => Ok(Command::Recover(iter.collect())),
        "start" => parse_named_service_arg("start", iter).map(|service_name| Command::Start { service_name }),
        "stop" => parse_named_service_arg("stop", iter).map(|service_name| Command::Stop { service_name }),
        "service" => parse_service_run_args(iter),
        "verify-custody" => parse_verify_custody_args(iter),
        "verify-scripts" => parse_verify_scripts_args(iter),
        "verify-inventory-delivery" => parse_verify_inventory_delivery_args(iter),
        "collect-inventory" => parse_collect_inventory_args(iter),
        "observe-heartbeat" => parse_observe_heartbeat_args(iter),
        "observe-defender" => parse_observe_defender_args(iter),
        "observe-updates" => match iter.next() {
            None => Ok(Command::ObserveUpdates),
            Some(other) => Err(format!("unknown `observe-updates` option: {other}")),
        },
        "verify-defender-family1" => parse_verify_defender_family_args("verify-defender-family1", iter)
            .map(|(policy_json, state_file)| Command::VerifyDefenderFamily1 { policy_json, state_file }),
        "verify-defender-family2" => parse_verify_defender_family_args("verify-defender-family2", iter)
            .map(|(policy_json, state_file)| Command::VerifyDefenderFamily2 { policy_json, state_file }),
        "verify-defender-family3" => parse_verify_defender_family_args("verify-defender-family3", iter)
            .map(|(policy_json, state_file)| Command::VerifyDefenderFamily3 { policy_json, state_file }),
        "verify-defender-integration" => parse_verify_defender_family_args("verify-defender-integration", iter)
            .map(|(policy_json, state_file)| Command::VerifyDefenderIntegration { policy_json, state_file }),
        "verify-offline-policy" => parse_verify_offline_policy_args(iter),
        other => Err(format!("unknown subcommand: {other}")),
    }
}

fn parse_named_service_arg<I>(cmd: &str, mut iter: I) -> Result<String, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            other => return Err(format!("unknown `{cmd}` option: {other}")),
        }
    }
    Ok(service_name)
}

fn validate_service_name(name: &str) -> Result<(), String> {
    if name.is_empty()
        || name.len() > 64
        || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
    {
        return Err("service name must be 1..=64 ASCII letters, digits, `_`, or `-`".to_owned());
    }
    Ok(())
}

fn parse_install_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut exe_path: Option<PathBuf> = None;
    let mut state_dir = PathBuf::from(DEFAULT_WINDOWS_STATE_DIR);
    let mut origin_host: Option<String> = None;
    let mut pin_list: Vec<Sha256Hex> = Vec::new();
    let mut proxy: Option<HttpProxy> = None;
    let mut enroll_token_stdin = false;
    let mut trust = Asked::Nothing;
    #[cfg(feature = "dev-ca")]
    let mut port_override: Option<u16> = None;
    #[cfg(feature = "dev-ca")]
    let mut dev_ca_path: Option<PathBuf> = None;
    #[cfg(feature = "dev-ca")]
    let mut connect_addr: Option<SocketAddr> = None;

    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--trust" | "--allow-unsigned-scripts" if trust != Asked::Nothing => {
                return Err("name one of --trust <trust line> and --allow-unsigned-scripts, once".to_owned());
            }
            "--trust" => trust = Asked::Join(Box::new(parse_trust_line(iter.next())?)),
            "--allow-unsigned-scripts" => trust = Asked::Unsigned,
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            "--exe" => {
                let val = iter.next().ok_or_else(|| "--exe requires an executable path".to_owned())?;
                if val.is_empty() {
                    return Err("--exe cannot be empty".to_owned());
                }
                exe_path = Some(PathBuf::from(val));
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            "--origin" => {
                let val = iter.next().ok_or_else(|| "--origin requires a hostname".to_owned())?;
                origin_host = Some(val);
            }
            "--pin" => {
                let val = iter.next().ok_or_else(|| "--pin requires a 64-char SHA-256 hex pin".to_owned())?;
                let pin = Sha256Hex::parse(&val)
                    .map_err(|_| "--pin must be 64 lowercase hexadecimal characters".to_owned())?;
                pin_list.push(pin);
            }
            "--proxy" => {
                let val = iter.next().ok_or_else(|| "--proxy requires <host>:<port>".to_owned())?;
                let (host, port_s) =
                    val.rsplit_once(':').ok_or_else(|| "--proxy must be formatted as <host>:<port>".to_owned())?;
                let port: u16 = port_s.parse().map_err(|_| "--proxy port must be a valid TCP port".to_owned())?;
                proxy = Some(HttpProxy::new(host, port).map_err(|e| e.to_string())?);
            }
            "--enroll-token-stdin" => {
                enroll_token_stdin = true;
            }
            #[cfg(feature = "dev-ca")]
            "--port" => {
                let val = iter.next().ok_or_else(|| "--port requires a TCP port".to_owned())?;
                let port: u16 = val.parse().map_err(|_| "--port must be a valid TCP port".to_owned())?;
                if port == 0 {
                    return Err("--port must be non-zero".to_owned());
                }
                port_override = Some(port);
            }
            #[cfg(feature = "dev-ca")]
            "--dev-ca" => {
                let val = iter.next().ok_or_else(|| "--dev-ca requires a path to a DER or PEM file".to_owned())?;
                if val.is_empty() {
                    return Err("--dev-ca path cannot be empty".to_owned());
                }
                dev_ca_path = Some(PathBuf::from(val));
            }
            #[cfg(feature = "dev-ca")]
            "--connect" => {
                let val = iter.next().ok_or_else(|| "--connect requires <ip>:<port>".to_owned())?;
                let addr: SocketAddr =
                    val.parse().map_err(|_| "--connect must be a valid <ip>:<port> socket address".to_owned())?;
                if !addr.ip().is_loopback() {
                    return Err("--connect accepts loopback addresses only".to_owned());
                }
                connect_addr = Some(addr);
            }
            other => return Err(format!("unknown `install` option: {other}")),
        }
    }

    let config = match origin_host {
        Some(host) => {
            #[cfg(feature = "dev-ca")]
            let origin = match port_override {
                Some(port) => AgentOrigin::with_port(&host, port).map_err(|e| e.to_string())?,
                None => AgentOrigin::new(&host).map_err(|e| e.to_string())?,
            };
            #[cfg(not(feature = "dev-ca"))]
            let origin = AgentOrigin::new(&host).map_err(|e| e.to_string())?;
            let pins = TlsPinSet::new(pin_list).map_err(|e| e.to_string())?;
            Some(ServiceConfig {
                origin,
                pins,
                proxy,
                // What it says is decided with what is on the PC (`PK-24`).
                trust: TrustText::Absent,
                #[cfg(feature = "dev-ca")]
                dev_ca_path,
                #[cfg(feature = "dev-ca")]
                connect_addr,
            })
        }
        None => {
            #[cfg(feature = "dev-ca")]
            let has_dev = port_override.is_some() || dev_ca_path.is_some() || connect_addr.is_some();
            #[cfg(not(feature = "dev-ca"))]
            let has_dev = false;
            if !pin_list.is_empty() || proxy.is_some() || has_dev || trust != Asked::Nothing {
                return Err(
                    "`--pin`, `--proxy`, `--trust` and lab transport options require `--origin <hostname>`".to_owned()
                );
            }
            None
        }
    };

    Ok(Command::Install(ServiceInstallArgs { service_name, exe_path, state_dir, config, trust, enroll_token_stdin }))
}

fn parse_trust_line(line: Option<String>) -> Result<TrustAnchor, String> {
    let line = line.ok_or_else(|| "the trust line is missing. It begins with ownrmm-trust-v1.".to_owned())?;
    TrustAnchor::parse(line.trim()).map_err(|_| {
        "that is not a trust line, or a character of it is wrong. Take it from whoever holds the root key".to_owned()
    })
}

fn parse_updates_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let makes_new = match iter.next().as_deref() {
        Some("show") => false,
        Some("new-record") => true,
        Some("keys") if iter.next().is_none() => return Ok(Command::UpdateKeys),
        _ => return Err("`updates` takes show, keys or new-record".to_owned()),
    };
    let (mut retired, mut none_retired) = (Vec::new(), false);
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--retired" if makes_new => {
                retired.push(iter.next().ok_or_else(|| "--retired requires a key's identifier".to_owned())?);
            }
            "--none-retired" if makes_new => none_retired = true,
            "--service-name" => {
                service_name = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&service_name)?;
            }
            "--state-dir" => {
                let dir = iter.next().filter(|dir| !dir.is_empty());
                state_dir = Some(PathBuf::from(dir.ok_or_else(|| "--state-dir requires a directory path".to_owned())?));
            }
            other => return Err(format!("unknown `updates` option: {other}")),
        }
    }
    let new_record = makes_new.then(|| os::update_local::retired_keys(&retired, none_retired)).transpose()?;
    Ok(Command::Updates { service_name, state_dir, new_record })
}

fn parse_trust_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let action = match iter.next().as_deref() {
        Some("show") => None,
        Some("join") => Some(LocalTrustAction::Join(parse_trust_line(iter.next())?)),
        Some("new-record") => Some(LocalTrustAction::NewRecord(parse_trust_line(iter.next())?)),
        Some("leave") => Some(LocalTrustAction::Leave),
        _ => return Err("`trust` takes show, join <trust line>, new-record <trust line> or leave".to_owned()),
    };
    let mut change = action.map(|action| LocalTrustCommand { action, yes: false, accept_clock: false });
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir = None;
    let mut tenant_id = None;
    while let Some(flag) = iter.next() {
        match (flag.as_str(), &mut change) {
            ("--yes", Some(change)) => change.yes = true,
            ("--accept-clock", Some(change)) => change.accept_clock = true,
            ("--tenant", None) => {
                if tenant_id.is_some() {
                    return Err("`--tenant` may be given at most once".to_owned());
                }
                let raw = iter.next().ok_or_else(|| "--tenant requires a canonical tenant UUID".to_owned())?;
                let parsed =
                    Id::parse(raw.trim()).map_err(|_| "--tenant requires a canonical tenant UUID".to_owned())?;
                tenant_id = Some(parsed);
            }
            ("--service-name", _) => {
                service_name = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&service_name)?;
            }
            ("--state-dir", _) => {
                let dir = iter.next().filter(|dir| !dir.is_empty());
                state_dir = Some(PathBuf::from(dir.ok_or_else(|| "--state-dir requires a directory path".to_owned())?));
            }
            (other, _) => return Err(format!("unknown `trust` option: {other}")),
        }
    }
    Ok(Command::Trust { service_name, state_dir, change, tenant_id })
}

fn parse_stage_token_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut state_dir = PathBuf::from(DEFAULT_WINDOWS_STATE_DIR);
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            other => return Err(format!("unknown `stage-token` option: {other}")),
        }
    }
    Ok(Command::StageToken { state_dir })
}

fn parse_reset_identity_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir = PathBuf::from(DEFAULT_WINDOWS_STATE_DIR);
    let mut enroll_token_stdin = false;
    let mut restart = false;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            "--enroll-token-stdin" => {
                enroll_token_stdin = true;
            }
            "--restart" => {
                restart = true;
            }
            other => return Err(format!("unknown `reset-identity` option: {other}")),
        }
    }
    Ok(Command::ResetIdentity { service_name, state_dir, enroll_token_stdin, restart })
}

fn parse_uninstall_mechanism(raw: &str) -> Result<UninstallMechanism, String> {
    match raw {
        "cli" => Ok(UninstallMechanism::Cli),
        "script" => Ok(UninstallMechanism::Script),
        "msi" => Ok(UninstallMechanism::Msi),
        "unknown" => Ok(UninstallMechanism::Unknown),
        other => Err(format!("invalid --mechanism `{other}` (expected cli, script, msi, or unknown)")),
    }
}

fn parse_receipt_timeout_ms(raw: &str) -> Result<u64, String> {
    let parsed: u64 = raw.parse().map_err(|_| {
        format!(
            "--receipt-timeout-ms must be an integer between {MIN_UNINSTALL_RECEIPT_TIMEOUT_MS} and {MAX_UNINSTALL_RECEIPT_TIMEOUT_MS}"
        )
    })?;
    if !(MIN_UNINSTALL_RECEIPT_TIMEOUT_MS..=MAX_UNINSTALL_RECEIPT_TIMEOUT_MS).contains(&parsed) {
        return Err(format!(
            "--receipt-timeout-ms must be between {MIN_UNINSTALL_RECEIPT_TIMEOUT_MS} and {MAX_UNINSTALL_RECEIPT_TIMEOUT_MS}"
        ));
    }
    Ok(parsed)
}

fn parse_uninstall_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir: Option<PathBuf> = None;
    let mut mechanism = UninstallMechanism::Cli;
    let mut receipt_timeout_ms = DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS;
    let mut skip_report = false;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = Some(PathBuf::from(val));
            }
            "--mechanism" => {
                let val = iter.next().ok_or_else(|| "--mechanism requires cli|script|msi|unknown".to_owned())?;
                mechanism = parse_uninstall_mechanism(&val)?;
            }
            "--receipt-timeout-ms" => {
                let val = iter.next().ok_or_else(|| "--receipt-timeout-ms requires milliseconds".to_owned())?;
                receipt_timeout_ms = parse_receipt_timeout_ms(&val)?;
            }
            "--skip-report" => {
                skip_report = true;
            }
            other => return Err(format!("unknown `uninstall` option: {other}")),
        }
    }
    Ok(Command::Uninstall { service_name, state_dir, mechanism, receipt_timeout_ms, skip_report })
}

fn parse_report_uninstall_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut simulated = false;
    let mut origin_host: Option<String> = None;
    let mut pin_list: Vec<Sha256Hex> = Vec::new();
    let mut proxy: Option<HttpProxy> = None;
    let mut state_dir: Option<PathBuf> = None;
    let mut mechanism = UninstallMechanism::Cli;
    let mut receipt_timeout_ms = DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS;
    #[cfg(feature = "dev-ca")]
    let mut port_override: Option<u16> = None;
    #[cfg(feature = "dev-ca")]
    let mut dev_ca_path: Option<PathBuf> = None;
    #[cfg(feature = "dev-ca")]
    let mut connect_addr: Option<SocketAddr> = None;

    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--simulated" => simulated = true,
            "--origin" => {
                let val = iter.next().ok_or_else(|| "--origin requires a hostname".to_owned())?;
                origin_host = Some(val);
            }
            "--pin" => {
                let val = iter.next().ok_or_else(|| "--pin requires a 64-char SHA-256 hex pin".to_owned())?;
                let pin = Sha256Hex::parse(&val)
                    .map_err(|_| "--pin must be 64 lowercase hexadecimal characters".to_owned())?;
                pin_list.push(pin);
            }
            "--proxy" => {
                let val = iter.next().ok_or_else(|| "--proxy requires <host>:<port>".to_owned())?;
                let (host, port_s) =
                    val.rsplit_once(':').ok_or_else(|| "--proxy must be formatted as <host>:<port>".to_owned())?;
                let port: u16 = port_s.parse().map_err(|_| "--proxy port must be a valid TCP port".to_owned())?;
                proxy = Some(HttpProxy::new(host, port).map_err(|e| e.to_string())?);
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = Some(PathBuf::from(val));
            }
            "--mechanism" => {
                let val = iter.next().ok_or_else(|| "--mechanism requires cli|script|msi|unknown".to_owned())?;
                mechanism = parse_uninstall_mechanism(&val)?;
            }
            "--receipt-timeout-ms" => {
                let val = iter.next().ok_or_else(|| "--receipt-timeout-ms requires milliseconds".to_owned())?;
                receipt_timeout_ms = parse_receipt_timeout_ms(&val)?;
            }
            #[cfg(feature = "dev-ca")]
            "--port" => {
                let val = iter.next().ok_or_else(|| "--port requires a TCP port".to_owned())?;
                let port: u16 = val.parse().map_err(|_| "--port must be a valid TCP port".to_owned())?;
                if port == 0 {
                    return Err("--port must be non-zero".to_owned());
                }
                port_override = Some(port);
            }
            #[cfg(feature = "dev-ca")]
            "--dev-ca" => {
                let val = iter.next().ok_or_else(|| "--dev-ca requires a path to a DER or PEM file".to_owned())?;
                if val.is_empty() {
                    return Err("--dev-ca path cannot be empty".to_owned());
                }
                dev_ca_path = Some(PathBuf::from(val));
            }
            #[cfg(feature = "dev-ca")]
            "--connect" => {
                let val = iter.next().ok_or_else(|| "--connect requires <ip>:<port>".to_owned())?;
                let addr: SocketAddr =
                    val.parse().map_err(|_| "--connect must be a valid <ip>:<port> socket address".to_owned())?;
                if !addr.ip().is_loopback() {
                    return Err("--connect accepts loopback addresses only".to_owned());
                }
                connect_addr = Some(addr);
            }
            other => return Err(format!("unknown `report-uninstall` option: {other}")),
        }
    }

    if simulated {
        let host =
            origin_host.ok_or_else(|| "`report-uninstall --simulated` requires --origin <hostname>".to_owned())?;
        let dir = state_dir.ok_or_else(|| "`report-uninstall --simulated` requires --state-dir <dir>".to_owned())?;
        #[cfg(feature = "dev-ca")]
        let origin = match port_override {
            Some(port) => AgentOrigin::with_port(&host, port).map_err(|e| e.to_string())?,
            None => AgentOrigin::new(&host).map_err(|e| e.to_string())?,
        };
        #[cfg(not(feature = "dev-ca"))]
        let origin = AgentOrigin::new(&host).map_err(|e| e.to_string())?;
        let pins = TlsPinSet::new(pin_list).map_err(|e| e.to_string())?;
        let sim_opts = SimulatedOptions {
            origin,
            pins,
            proxy,
            state_dir: Some(dir.clone()),
            reset_identity: false,
            duration_s: None,
            #[cfg(feature = "dev-ca")]
            dev_ca_path,
            #[cfg(feature = "dev-ca")]
            connect_addr,
        };
        Ok(Command::ReportUninstall(ReportUninstallOptions {
            simulated: Some(sim_opts),
            state_dir: dir,
            mechanism,
            receipt_timeout_ms,
        }))
    } else {
        #[cfg(feature = "dev-ca")]
        let has_dev = port_override.is_some() || dev_ca_path.is_some() || connect_addr.is_some();
        #[cfg(not(feature = "dev-ca"))]
        let has_dev = false;
        if origin_host.is_some() || !pin_list.is_empty() || proxy.is_some() || has_dev {
            return Err("transport flags on `report-uninstall` require `--simulated`".to_owned());
        }
        Ok(Command::ReportUninstall(ReportUninstallOptions {
            simulated: None,
            state_dir: state_dir.unwrap_or_else(|| PathBuf::from(DEFAULT_WINDOWS_STATE_DIR)),
            mechanism,
            receipt_timeout_ms,
        }))
    }
}

/// Reads and strictly validates one enrollment token from `reader` (up to 1 KiB), wiping the temporary buffer
/// before returning and never echoing any input bytes in error messages (`PR-8`, `PR-27`, `PR-133`).
fn parse_enrollment_token_reader<R: io::Read>(reader: R) -> Result<EnrollmentToken, String> {
    const MAX_STDIN_TOKEN_BYTES: u64 = 1024;
    let mut raw = Vec::new();
    let read_res = reader.take(MAX_STDIN_TOKEN_BYTES + 1).read_to_end(&mut raw);
    let result = match read_res {
        Err(_) => Err("failed to read enrollment token from standard input".to_owned()),
        Ok(_) if raw.len() as u64 > MAX_STDIN_TOKEN_BYTES => {
            Err("standard input exceeded 1 KiB enrollment token limit".to_owned())
        }
        Ok(_) => {
            // Strip optional UTF-8 BOM and surrounding whitespace/line endings.
            let slice = raw.strip_prefix(&[0xEF, 0xBB, 0xBF]).unwrap_or(&raw);
            std::str::from_utf8(slice)
                .ok()
                .and_then(|text| EnrollmentToken::parse(text.trim()).ok())
                .ok_or_else(|| "standard input did not contain a valid OwnRMM enrollment token".to_owned())
        }
    };
    raw.fill(0);
    std::hint::black_box(&raw);
    result
}

fn read_enrollment_token_from_stdin() -> Result<EnrollmentToken, String> {
    parse_enrollment_token_reader(io::stdin().lock())
}

fn parse_service_run_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir = PathBuf::from(DEFAULT_WINDOWS_STATE_DIR);
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            other => return Err(format!("unknown `service` option: {other}")),
        }
    }
    Ok(Command::Service(ServiceRunArgs { service_name, state_dir }))
}

fn parse_verify_custody_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut service_name = DEFAULT_SERVICE_NAME.to_owned();
    let mut state_dir: Option<PathBuf> = None;
    let mut exe_path: Option<PathBuf> = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--service-name" => {
                let val = iter.next().ok_or_else(|| "--service-name requires a service name".to_owned())?;
                validate_service_name(&val)?;
                service_name = val;
            }
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = Some(PathBuf::from(val));
            }
            "--exe" => {
                let val = iter.next().ok_or_else(|| "--exe requires an executable path".to_owned())?;
                if val.is_empty() {
                    return Err("--exe cannot be empty".to_owned());
                }
                exe_path = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown `verify-custody` option: {other}")),
        }
    }
    Ok(Command::VerifyCustody { service_name, state_dir, exe_path })
}

fn parse_verify_scripts_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut state_dir = PathBuf::from(DEFAULT_WINDOWS_STATE_DIR);
    let mut require_session_0 = false;
    let mut allow_temp_ancestors = false;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            "--require-session-0" => {
                require_session_0 = true;
            }
            "--allow-temp-ancestors" => {
                allow_temp_ancestors = true;
            }
            other => return Err(format!("unknown `verify-scripts` option: {other}")),
        }
    }
    Ok(Command::VerifyScripts { state_dir, require_session_0, allow_temp_ancestors })
}

fn parse_verify_inventory_delivery_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut state_dir = PathBuf::from(INVENTORY_CHECK_DIR);
    let mut allow_temp_ancestors = false;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = PathBuf::from(val);
            }
            "--allow-temp-ancestors" => {
                allow_temp_ancestors = true;
            }
            other => return Err(format!("unknown `verify-inventory-delivery` option: {other}")),
        }
    }
    Ok(Command::VerifyInventoryDelivery { state_dir, allow_temp_ancestors })
}

fn parse_collect_inventory_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    const IMPLEMENTED_SECTIONS: [InventorySection; 7] = [
        InventorySection::Hardware,
        InventorySection::Os,
        InventorySection::Network,
        InventorySection::Accounts,
        InventorySection::Software,
        InventorySection::Services,
        InventorySection::Readiness,
    ];
    let mut sections: Vec<InventorySection> = Vec::new();
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--section" => {
                let val = iter.next().ok_or_else(|| {
                    "--section requires `hardware`, `os`, `network`, `accounts`, `software`, `services`, `readiness`, or `all`"
                        .to_owned()
                })?;
                if val == "all" {
                    for s in IMPLEMENTED_SECTIONS {
                        if !sections.contains(&s) {
                            sections.push(s);
                        }
                    }
                } else {
                    let parsed =
                        InventorySection::parse(&val).ok_or_else(|| format!("unknown inventory section: {val}"))?;
                    if !sections.contains(&parsed) {
                        sections.push(parsed);
                    }
                }
            }
            other => return Err(format!("unknown `collect-inventory` option: {other}")),
        }
    }
    if sections.is_empty() {
        sections.extend_from_slice(&IMPLEMENTED_SECTIONS);
    }
    Ok(Command::CollectInventory { sections })
}

fn parse_observe_heartbeat_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut count: u32 = 2;
    let mut interval_ms: u64 = 1_000;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--count" => {
                let val = iter.next().ok_or_else(|| "--count requires an integer between 1 and 10".to_owned())?;
                let parsed: u32 = val.parse().map_err(|_| "--count must be an integer between 1 and 10".to_owned())?;
                if parsed == 0 || parsed > 10 {
                    return Err("--count must be between 1 and 10".to_owned());
                }
                count = parsed;
            }
            "--interval-ms" => {
                let val =
                    iter.next().ok_or_else(|| "--interval-ms requires an integer between 100 and 65000".to_owned())?;
                let parsed: u64 =
                    val.parse().map_err(|_| "--interval-ms must be an integer between 100 and 65000".to_owned())?;
                if !(100..=65_000).contains(&parsed) {
                    return Err("--interval-ms must be between 100 and 65000".to_owned());
                }
                interval_ms = parsed;
            }
            other => return Err(format!("unknown `observe-heartbeat` option: {other}")),
        }
    }
    Ok(Command::ObserveHeartbeat { count, interval_ms })
}

/// How long `observe-updates` waits. The service itself allows a search an hour (`WU-27`).
const OBSERVE_UPDATES_LIMIT_S: u64 = 600;

fn parse_observe_defender_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut policy_json: Option<PathBuf> = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--policy-json" => {
                let val = iter.next().ok_or_else(|| "--policy-json requires a file path".to_owned())?;
                if val.is_empty() {
                    return Err("--policy-json cannot be empty".to_owned());
                }
                policy_json = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown `observe-defender` option: {other}")),
        }
    }
    Ok(Command::ObserveDefender { policy_json })
}

fn parse_verify_defender_family_args<I>(cmd: &str, mut iter: I) -> Result<(Option<PathBuf>, Option<PathBuf>), String>
where
    I: Iterator<Item = String>,
{
    let mut confirmed_lab = false;
    let mut policy_json: Option<PathBuf> = None;
    let mut state_file: Option<PathBuf> = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--i-am-a-disposable-lab-vm" => {
                confirmed_lab = true;
            }
            "--policy-json" => {
                let val = iter.next().ok_or_else(|| "--policy-json requires a file path".to_owned())?;
                if val.is_empty() {
                    return Err("--policy-json path cannot be empty".to_owned());
                }
                policy_json = Some(PathBuf::from(val));
            }
            "--state-file" => {
                let val = iter.next().ok_or_else(|| "--state-file requires a file path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-file path cannot be empty".to_owned());
                }
                state_file = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown `{cmd}` option: {other}")),
        }
    }
    if !confirmed_lab {
        return Err(format!(
            "`{cmd}` mutates Defender settings and requires `--i-am-a-disposable-lab-vm` and `OWNRMM_LAB_DEFENDER_WRITE=1`"
        ));
    }
    Ok((policy_json, state_file))
}

fn parse_verify_offline_policy_args<I>(mut iter: I) -> Result<Command, String>
where
    I: Iterator<Item = String>,
{
    let mut confirmed_lab = false;
    let mut state_dir: Option<PathBuf> = None;
    let mut mode: Option<os::OfflinePolicyVerifyMode> = None;
    let mut policy_json: Option<PathBuf> = None;
    while let Some(flag) = iter.next() {
        match flag.as_str() {
            "--i-am-a-disposable-lab-vm" => confirmed_lab = true,
            "--state-dir" => {
                let val = iter.next().ok_or_else(|| "--state-dir requires a directory path".to_owned())?;
                if val.is_empty() {
                    return Err("--state-dir cannot be empty".to_owned());
                }
                state_dir = Some(PathBuf::from(val));
            }
            "--mode" => {
                let val =
                    iter.next().ok_or_else(|| "--mode requires store-and-cycle|cycle-only|tamper-cache".to_owned())?;
                mode = Some(match val.as_str() {
                    "store-and-cycle" => os::OfflinePolicyVerifyMode::StoreAndCycle,
                    "cycle-only" => os::OfflinePolicyVerifyMode::CycleOnly,
                    "tamper-cache" => os::OfflinePolicyVerifyMode::TamperCache,
                    other => return Err(format!("unknown --mode value: {other}")),
                });
            }
            "--policy-json" => {
                let val = iter.next().ok_or_else(|| "--policy-json requires a file path".to_owned())?;
                if val.is_empty() {
                    return Err("--policy-json path cannot be empty".to_owned());
                }
                policy_json = Some(PathBuf::from(val));
            }
            other => return Err(format!("unknown `verify-offline-policy` option: {other}")),
        }
    }
    if !confirmed_lab {
        return Err("`verify-offline-policy` requires `--i-am-a-disposable-lab-vm` and `OWNRMM_LAB_DEFENDER_WRITE=1`"
            .to_owned());
    }
    let state_dir = state_dir.ok_or_else(|| "`verify-offline-policy` requires `--state-dir <dir>`".to_owned())?;
    let mode = mode.ok_or_else(|| {
        "`verify-offline-policy` requires `--mode <store-and-cycle|cycle-only|tamper-cache>`".to_owned()
    })?;
    Ok(Command::VerifyOfflinePolicy { state_dir, mode, policy_json })
}

fn run_probe() -> ExitCode {
    match tls::client_hello() {
        Ok(hello) => {
            println!("{}: made a TLS 1.3 ClientHello of {} bytes", tls::PROVIDER, hello.len());
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}: {error}", tls::PROVIDER);
            ExitCode::FAILURE
        }
    }
}

fn run_self_check() -> ExitCode {
    let hello = match tls::client_hello() {
        Ok(bytes) => bytes,
        Err(error) => {
            eprintln!("{}: {error}", tls::PROVIDER);
            return ExitCode::FAILURE;
        }
    };

    let driver = SimulatedDriver::new(1);
    let config = AgentLoopConfig::new("self-check.invalid", AGENT_VERSION);
    let agent = match AgentLoop::open(config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("agent core self-check failed: {error}");
            return ExitCode::FAILURE;
        }
    };

    if let Err(error) = os::self_check_portable() {
        eprintln!("agent portable service/custody self-check failed: {error}");
        return ExitCode::FAILURE;
    }

    println!(
        "{}: TLS 1.3 ClientHello ({} bytes), simulated loop and durable store ready (journal {})",
        tls::PROVIDER,
        hello.len(),
        agent.store().journal_id()
    );
    ExitCode::SUCCESS
}

/// Secret-free structured diagnostic logger for local simulated runs (`PR-8`, `PR-109`, `AGENTS.md` section 8).
#[derive(Debug, Default)]
struct StderrEventLog;

impl EventLog for StderrEventLog {
    fn record(&self, event: LogEvent) {
        match event {
            LogEvent::StoreLoaded {
                has_policy,
                spooled_results,
                journal_entries,
                stale_temps_removed,
                policy_corrupt,
                spool_corrupt,
                journal_corrupt,
                inventory_corrupt,
            } => {
                eprintln!(
                    "{{\"event\":\"store_loaded\",\"has_policy\":{has_policy},\"spooled_results\":{spooled_results},\"journal_entries\":{journal_entries},\"stale_temps_removed\":{stale_temps_removed},\"policy_corrupt\":{policy_corrupt},\"spool_corrupt\":{spool_corrupt},\"journal_corrupt\":{journal_corrupt},\"inventory_corrupt\":{inventory_corrupt}}}"
                );
            }
            LogEvent::Enrolled { device_id } => {
                eprintln!("{{\"event\":\"enrolled\",\"device_id\":\"{device_id}\"}}");
            }
            LogEvent::EnrollmentRefused => {
                eprintln!("{{\"event\":\"enrollment_refused\"}}");
            }
            LogEvent::TlsFailure(cause) => {
                eprintln!("{{\"event\":\"tls_failure\",\"cause\":\"{}\"}}", cause.code());
            }
            LogEvent::ChannelAuthenticated { session_id, heartbeat_interval_s } => {
                eprintln!(
                    "{{\"event\":\"channel_authenticated\",\"session_id\":\"{session_id}\",\"heartbeat_interval_s\":{heartbeat_interval_s}}}"
                );
            }
            LogEvent::ChannelEnded { ending, wait_ms } => {
                eprintln!("{{\"event\":\"channel_ended\",\"ending\":\"{ending:?}\",\"wait_ms\":{wait_ms}}}");
            }
            LogEvent::DeviceRevoked => {
                eprintln!("{{\"event\":\"device_revoked\"}}");
            }
            LogEvent::RevocationCleared => {
                eprintln!("{{\"event\":\"revocation_cleared\"}}");
            }
            LogEvent::TrustUnreadable => eprintln!("what this machine trusts cannot be read: it runs no script"),
            LogEvent::TrustChanged { what } => eprintln!("trust changed: {what}"),
            LogEvent::TrustRefused { what, reason } => eprintln!("refused {what}: {reason}"),
            LogEvent::UnsignedRefused { what } => eprintln!("signed-script mode refused: {what}"),
            LogEvent::IdentityReset => {
                eprintln!("{{\"event\":\"identity_reset\"}}");
            }
            LogEvent::InventoryDelivered { section, generation, unchanged } => {
                eprintln!(
                    "{{\"event\":\"inventory_delivered\",\"section\":\"{}\",\"generation\":{generation},\"unchanged\":{unchanged}}}",
                    section.as_str()
                );
            }
            LogEvent::StoreFailure { area, error } => {
                eprintln!("{{\"event\":\"store_failure\",\"area\":\"{area}\",\"error\":\"{error}\"}}");
            }
            LogEvent::ClockBackwardJump { delta_ms } => {
                eprintln!("{{\"event\":\"clock_backward_jump\",\"delta_ms\":{delta_ms}}}");
            }
            LogEvent::UncertainResume => {
                eprintln!("{{\"event\":\"uncertain_resume\"}}");
            }
            LogEvent::PolicyAccepted { sha256, version } => {
                eprintln!("{{\"event\":\"policy_accepted\",\"sha256\":\"{sha256}\",\"version\":{version}}}");
            }
            LogEvent::PolicyRefused { sha256, reason } => {
                eprintln!("{{\"event\":\"policy_refused\",\"sha256\":\"{sha256}\",\"reason\":\"{reason:?}\"}}");
            }
            LogEvent::PolicyEnforced { sha256, online } => {
                eprintln!("{{\"event\":\"policy_enforced\",\"sha256\":\"{sha256}\",\"online\":{online}}}");
            }
            LogEvent::PolicyCacheCorrupt => {
                eprintln!("{{\"event\":\"policy_cache_corrupt\"}}");
            }
            LogEvent::PolicyReportDelivered { family, sequence, duplicate } => {
                eprintln!(
                    "{{\"event\":\"policy_report_delivered\",\"family\":\"{family}\",\"sequence\":{sequence},\"duplicate\":{duplicate}}}"
                );
            }
            LogEvent::PatchScanFinished { trigger, result, source, hresult } => {
                let hresult = hresult.map_or_else(|| "null".to_owned(), |code| format!("\"0x{code:08x}\""));
                eprintln!(
                    "{{\"event\":\"patch_scan_finished\",\"trigger\":\"{trigger}\",\"result\":\"{result}\",\"source\":\"{source}\",\"hresult\":{hresult}}}"
                );
            }
            LogEvent::PatchWorkStarted { operation, updates } => {
                eprintln!("{{\"event\":\"patch_work_started\",\"operation\":\"{operation}\",\"updates\":{updates}}}");
            }
            LogEvent::PatchWorkFinished { operation, code, hresult } => {
                let code = code.map_or_else(|| "null".to_owned(), |code| code.to_string());
                let hresult = hresult.map_or_else(|| "null".to_owned(), |code| format!("\"0x{code:08x}\""));
                eprintln!(
                    "{{\"event\":\"patch_work_finished\",\"operation\":\"{operation}\",\"code\":{code},\"hresult\":{hresult}}}"
                );
            }
            LogEvent::Update(status) => {
                eprintln!(
                    "{{\"event\":\"agent_update\",\"state\":\"{:?}\",\"version\":\"{}\",\"reason\":\"{}\"}}",
                    status.state,
                    status.version,
                    status.reason.as_deref().unwrap_or("none")
                );
            }
            LogEvent::CandidateCannotRead { file } => {
                eprintln!("{{\"event\":\"candidate_cannot_read\",\"file\":\"{file}\"}}");
            }
            LogEvent::UpdateRecordUnreadable => {
                eprintln!("{{\"event\":\"update_record_unreadable\"}}");
            }
            LogEvent::PolicyCheckLost => {
                eprintln!("{{\"event\":\"policy_check_lost\"}}");
            }
            LogEvent::Terminal { terminal_id, state } => {
                eprintln!(
                    "{{\"event\":\"terminal\",\"terminal_id\":\"{}\",\"state\":\"{state}\"}}",
                    terminal_id.as_str()
                );
            }
            LogEvent::PatchScanStuck => {
                eprintln!("{{\"event\":\"patch_scan_stuck\"}}");
            }
            LogEvent::Restart { result, error } => {
                let error = error.map_or_else(|| "null".to_owned(), |code| code.to_string());
                eprintln!("{{\"event\":\"restart\",\"result\":\"{result}\",\"error\":{error}}}");
            }
            LogEvent::Notice { state, people, shown, agreed, snoozes_used, fault } => {
                eprintln!(
                    "{{\"event\":\"notice\",\"state\":\"{state}\",\"people\":{people},\"shown\":{shown},\"agreed\":{agreed},\"snoozes_used\":{snoozes_used},\"fault\":\"{}\"}}",
                    fault.unwrap_or("none")
                );
            }
            LogEvent::PatchReportDelivered { sequence, duplicate } => {
                eprintln!("{{\"event\":\"patch_report_delivered\",\"sequence\":{sequence},\"duplicate\":{duplicate}}}");
            }
            LogEvent::PatchReportRejected { reason } => {
                eprintln!("{{\"event\":\"patch_report_rejected\",\"reason\":\"{reason}\"}}");
            }
            LogEvent::PolicyReportStale { family, accepted_sequence } => {
                eprintln!(
                    "{{\"event\":\"policy_report_stale\",\"family\":\"{family}\",\"accepted_sequence\":{accepted_sequence}}}"
                );
            }
            LogEvent::PolicyReportRejected { family, sequence, reason } => {
                eprintln!(
                    "{{\"event\":\"policy_report_rejected\",\"family\":\"{family}\",\"sequence\":{sequence},\"reason\":\"{}\"}}",
                    reason.as_str()
                );
            }
            LogEvent::JournalRecovered { interrupted_jobs, cleaned_orphans } => {
                eprintln!(
                    "{{\"event\":\"journal_recovered\",\"interrupted_jobs\":{interrupted_jobs},\"cleaned_orphans\":{cleaned_orphans}}}"
                );
            }
            LogEvent::SpoolFull { entries, bytes } => {
                eprintln!("{{\"event\":\"spool_full\",\"entries\":{entries},\"bytes\":{bytes}}}");
            }
            LogEvent::ActivityDeferred(reason) => {
                eprintln!("{{\"event\":\"activity_deferred\",\"reason\":\"{reason:?}\"}}");
            }
            LogEvent::ServerError { code, re } => {
                if let Some(re_seq) = re {
                    eprintln!("{{\"event\":\"server_error\",\"code\":\"{code}\",\"re\":{re_seq}}}");
                } else {
                    eprintln!("{{\"event\":\"server_error\",\"code\":\"{code}\"}}");
                }
            }
            LogEvent::UninstallReportSent { report_id, source, mechanism } => {
                eprintln!(
                    "{{\"event\":\"uninstall_report_sent\",\"report_id\":\"{report_id}\",\"source\":\"{}\",\"mechanism\":\"{}\"}}",
                    source.as_str(),
                    mechanism.as_str()
                );
            }
            LogEvent::UninstallReceiptReceived { report_id, status, confirmed_at_ms } => {
                eprintln!(
                    "{{\"event\":\"uninstall_receipt_received\",\"report_id\":\"{report_id}\",\"status\":\"{}\",\"confirmed_at_ms\":{confirmed_at_ms}}}",
                    status.as_str()
                );
            }
            LogEvent::UninstallReportRejected { report_id, reason } => {
                eprintln!(
                    "{{\"event\":\"uninstall_report_rejected\",\"report_id\":\"{report_id}\",\"reason\":\"{}\"}}",
                    reason.as_str()
                );
            }
            LogEvent::UninstallReceiptMissing { report_id, source } => {
                eprintln!(
                    "{{\"event\":\"uninstall_receipt_missing\",\"report_id\":\"{report_id}\",\"source\":\"{}\"}}",
                    source.as_str()
                );
            }
            LogEvent::UninstallSkippedUnsupported => {
                eprintln!("{{\"event\":\"uninstall_skipped_unsupported\"}}");
            }
            LogEvent::RemoteUninstallInitiated { request_id, report_id } => {
                eprintln!(
                    "{{\"event\":\"remote_uninstall_initiated\",\"request_id\":\"{request_id}\",\"report_id\":\"{report_id}\"}}"
                );
            }
            LogEvent::RemoteUninstallFailed { request_id, report_id } => {
                eprintln!(
                    "{{\"event\":\"remote_uninstall_failed\",\"request_id\":\"{request_id}\",\"report_id\":\"{report_id}\"}}"
                );
            }
        }
    }
}

#[cfg(feature = "dev-ca")]
#[derive(Debug)]
pub(crate) struct FixedLoopbackResolver(pub(crate) SocketAddr);

#[cfg(feature = "dev-ca")]
impl Resolver for FixedLoopbackResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

#[cfg(feature = "dev-ca")]
pub(crate) fn load_dev_ca_der(path: &PathBuf) -> Result<Vec<u8>, String> {
    let file = File::open(path).map_err(|err| format!("failed to open --dev-ca file: {err}"))?;
    let mut raw = Vec::new();
    file.take(MAX_DEV_CA_FILE_BYTES + 1)
        .read_to_end(&mut raw)
        .map_err(|err| format!("failed to read --dev-ca file: {err}"))?;
    if raw.len() as u64 > MAX_DEV_CA_FILE_BYTES {
        return Err("--dev-ca file exceeds 64 KiB limit".to_owned());
    }
    if raw.is_empty() {
        return Err("--dev-ca file is empty".to_owned());
    }
    if let Ok(text) = std::str::from_utf8(&raw)
        && let Some(start) = text.find("-----BEGIN CERTIFICATE-----")
    {
        let after_begin = &text[start + "-----BEGIN CERTIFICATE-----".len()..];
        let end = after_begin
            .find("-----END CERTIFICATE-----")
            .ok_or_else(|| "PEM certificate missing END marker".to_owned())?;
        return decode_std_base64(&after_begin[..end]);
    }
    Ok(raw)
}

#[cfg(feature = "dev-ca")]
fn decode_std_base64(input: &str) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    let mut ended = false;
    for b in input.bytes() {
        if b.is_ascii_whitespace() {
            continue;
        }
        if b == b'=' {
            ended = true;
            continue;
        }
        if ended {
            return Err("invalid base64 padding in --dev-ca PEM".to_owned());
        }
        let val: u32 = match b {
            b'A'..=b'Z' => u32::from(b - b'A'),
            b'a'..=b'z' => u32::from(b - b'a') + 26,
            b'0'..=b'9' => u32::from(b - b'0') + 52,
            b'+' => 62,
            b'/' => 63,
            _ => return Err("invalid base64 character in --dev-ca PEM".to_owned()),
        };
        buf = (buf << 6) | val;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    if out.is_empty() {
        return Err("empty certificate body in --dev-ca PEM".to_owned());
    }
    Ok(out)
}

/// Wraps [`SimulatedDriver`] for interactive developer runs: keeps all enforcement and process execution
/// purely simulated without privilege, while using real OS randomness (`OsRandom`), real monotonic/wall
/// clocks, optional filesystem-backed state/key custody (`--state-dir`), and real bounded sleeps so
/// network retries never busy-spin (`TM-1`, `TM-41`).
#[derive(Debug)]
struct DevSimulatedDriver {
    inner: SimulatedDriver,
    fs_storage: Option<Arc<FsStorage>>,
    fs_keys: Option<SimulatedFsKeyCustody>,
    fs_policy_cache: Option<Box<dyn PolicyCacheCustody>>,
    mono: StdMonotonicClock,
    wall: SystemWallClock,
    rng: OsRandom,
    log: StderrEventLog,
    stop_at_mono_ms: Option<u64>,
}

impl DevSimulatedDriver {
    fn new(state_dir: Option<PathBuf>, duration_s: Option<u64>) -> Self {
        let mono = StdMonotonicClock::new();
        let stop_at_mono_ms = duration_s.map(|secs| mono.now_ms().saturating_add(secs.saturating_mul(1_000)));
        let (fs_storage, fs_keys, fs_policy_cache) = match state_dir {
            Some(dir) => {
                let policy_cache = os::create_private_policy_cache(dir.clone());
                let storage = Arc::new(FsStorage::new(dir));
                let keys = SimulatedFsKeyCustody::new(Arc::clone(&storage) as Arc<dyn Storage>, Arc::new(OsRandom));
                (Some(storage), Some(keys), policy_cache)
            }
            None => (None, None, None),
        };
        Self {
            inner: SimulatedDriver::new(1),
            fs_storage,
            fs_keys,
            fs_policy_cache,
            mono,
            wall: SystemWallClock,
            rng: OsRandom,
            log: StderrEventLog,
            stop_at_mono_ms,
        }
    }
}

impl AgentDriver for DevSimulatedDriver {
    fn storage(&self) -> &dyn Storage {
        match &self.fs_storage {
            Some(fs) => fs.as_ref(),
            None => self.inner.storage(),
        }
    }

    fn keys(&self) -> &dyn KeyCustody {
        match &self.fs_keys {
            Some(keys) => keys,
            None => self.inner.keys(),
        }
    }

    fn policy_cache(&self) -> Option<&dyn PolicyCacheCustody> {
        self.fs_policy_cache.as_deref()
    }

    fn mono_clock(&self) -> &dyn MonotonicClock {
        &self.mono
    }

    fn wall_clock(&self) -> &dyn WallClock {
        &self.wall
    }

    fn rng(&self) -> &dyn RandomSource {
        &self.rng
    }

    fn log(&self) -> &dyn EventLog {
        &self.log
    }

    fn processes(&mut self) -> &mut dyn ProcessRunner {
        self.inner.processes()
    }

    fn hostname(&self) -> String {
        self.inner.hostname()
    }

    fn os_info(&self) -> OsInfo {
        self.inner.os_info()
    }

    fn agent_target(&self) -> String {
        self.inner.agent_target()
    }

    fn timezone(&self) -> Timezone {
        self.inner.timezone()
    }

    fn boot_time_ms(&self) -> u64 {
        self.inner.boot_time_ms()
    }

    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.inner.capabilities()
    }

    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        self.inner.policy_schemas()
    }

    fn telemetry(&self) -> HostTelemetry {
        self.inner.telemetry()
    }

    fn metered_state(&self) -> MeteredState {
        self.inner.metered_state()
    }

    fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
        self.inner.supports_interpreter(interpreter)
    }

    fn reserved_env_names(&self) -> &[&str] {
        self.inner.reserved_env_names()
    }

    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        self.inner.enforce_policy(policy)
    }

    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        self.inner.pending_enrollment_token()
    }

    fn erase_enrollment_token(&mut self) {
        self.inner.erase_enrollment_token();
    }

    fn take_resume_event(&mut self) -> bool {
        self.inner.take_resume_event()
    }

    fn is_shutdown_requested(&self) -> bool {
        if self.inner.is_shutdown_requested() {
            return true;
        }
        self.stop_at_mono_ms.is_some_and(|deadline| self.mono.now_ms() >= deadline)
    }

    fn wait_ms(&mut self, duration_ms: u64) {
        let mut clamped = duration_ms.min(60_000);
        if let Some(deadline) = self.stop_at_mono_ms {
            let now = self.mono.now_ms();
            if now >= deadline {
                return;
            }
            clamped = clamped.min(deadline.saturating_sub(now));
        }
        if clamped > 0 {
            thread::sleep(Duration::from_millis(clamped));
        }
    }

    fn start_inventory_collection(&mut self, sections: &[InventorySection], clock: InventoryClock) -> bool {
        self.inner.start_inventory_with_clocks(sections, clock, &self.mono, &self.wall)
    }

    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        self.inner.poll_inventory_collection()
    }

    fn uninstall_actor(&self) -> UninstallActorReport {
        self.inner.uninstall_actor()
    }

    fn begin_remote_uninstall(
        &mut self,
        request_id: &Id,
        leave: ownrmm_agent_core::trust::UninstallLeave,
    ) -> LocalUninstallAction {
        self.inner.begin_remote_uninstall(request_id, leave)
    }
}

fn run_simulated_report_uninstall(
    opts: SimulatedOptions,
    mechanism: UninstallMechanism,
    receipt_timeout_ms: u64,
) -> ExitCode {
    let mut driver = DevSimulatedDriver::new(opts.state_dir, None);
    let user_env = env::var("USER").or_else(|_| env::var("USERNAME")).ok();
    driver.inner.uninstall_actor =
        os::uninstall_actor::build_unix_uninstall_actor(user_env.as_deref(), user_env.as_deref() == Some("root"));

    let loop_config = AgentLoopConfig::new(opts.origin.host(), AGENT_VERSION);
    let mut agent = match AgentLoop::open(loop_config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("failed to open simulated agent store: {error}");
            return ExitCode::FAILURE;
        }
    };

    let mut transport_config = TransportConfig::new(opts.origin);
    transport_config.pins = opts.pins;
    transport_config.proxy = opts.proxy;
    let step = Duration::from_millis(receipt_timeout_ms.clamp(1_000, 5_000));
    transport_config.timeouts = TransportTimeouts {
        connect: step,
        tls: step,
        headers: step,
        body_idle: step,
        handshake_frame: Duration::from_millis(receipt_timeout_ms),
    };
    #[cfg(feature = "dev-ca")]
    if let Some(ca_path) = opts.dev_ca_path {
        let der = match load_dev_ca_der(&ca_path) {
            Ok(der) => der,
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        };
        transport_config.trust = TlsTrust::from_dev_der(vec![der]);
    }
    #[cfg(feature = "dev-ca")]
    if let Some(addr) = opts.connect_addr {
        transport_config.resolver = Arc::new(FixedLoopbackResolver(addr));
    }
    let mut transport = LiveTransport::new(transport_config);

    let report_id = match generate_report_id(&OsRandom) {
        Ok(id) => id,
        Err(error) => {
            eprintln!("failed to generate report_id: {error}");
            return ExitCode::FAILURE;
        }
    };
    let req = LocalUninstallRequest {
        report_id,
        mechanism,
        actor: driver.uninstall_actor(),
        collected_at_ms: Some(SystemWallClock.unix_ms()),
        receipt_timeout_ms,
    };
    let outcome = agent.report_local_uninstall(&mut driver, &mut transport, req);
    let status = os::uninstall_actor::StagedUninstallStatus::from_outcome(&outcome);
    println!("{status}");
    ExitCode::SUCCESS
}

fn run_simulated(opts: SimulatedOptions) -> ExitCode {
    let mut driver = DevSimulatedDriver::new(opts.state_dir, opts.duration_s);
    if let Ok(raw_token) = env::var(ENROLL_TOKEN_ENV) {
        match EnrollmentToken::parse(raw_token.trim()) {
            Ok(token) => driver.inner.enrollment_token = Some(token),
            Err(_) => {
                eprintln!("{ENROLL_TOKEN_ENV} is not a valid OwnRMM enrollment token");
                return ExitCode::FAILURE;
            }
        }
    }

    let loop_config = AgentLoopConfig::new(opts.origin.host(), AGENT_VERSION);
    let mut agent = match AgentLoop::open(loop_config, &driver) {
        Ok(agent) => agent,
        Err(error) => {
            eprintln!("failed to open simulated agent store: {error}");
            return ExitCode::FAILURE;
        }
    };

    if opts.reset_identity
        && let Err(error) = agent.local_reset_identity(&mut driver)
    {
        eprintln!("failed to reset simulated agent identity: {error}");
        return ExitCode::FAILURE;
    }

    let mut transport_config = TransportConfig::new(opts.origin);
    transport_config.pins = opts.pins;
    transport_config.proxy = opts.proxy;
    #[cfg(feature = "dev-ca")]
    if let Some(ca_path) = opts.dev_ca_path {
        let der = match load_dev_ca_der(&ca_path) {
            Ok(der) => der,
            Err(error) => {
                eprintln!("error: {error}");
                return ExitCode::FAILURE;
            }
        };
        transport_config.trust = TlsTrust::from_dev_der(vec![der]);
    }
    #[cfg(feature = "dev-ca")]
    if let Some(addr) = opts.connect_addr {
        transport_config.resolver = Arc::new(FixedLoopbackResolver(addr));
    }
    let mut transport = LiveTransport::new(transport_config);

    agent.run(&mut driver, &mut transport);
    ExitCode::SUCCESS
}

fn run_verify_defender_family<F>(run: F) -> ExitCode
where
    F: FnOnce() -> Result<os::DefenderFamily1VerifyOutput, String>,
{
    if env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
        eprintln!(
            "error: refusing to mutate Defender settings without OWNRMM_LAB_DEFENDER_WRITE=1 on a disposable lab VM"
        );
        return ExitCode::FAILURE;
    }
    match run() {
        Ok(out) => {
            let mut obj = BTreeMap::new();
            obj.insert("running_as_system".to_owned(), ownrmm_proto::json::Value::Bool(out.running_as_system));
            obj.insert("session_id".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.session_id)));
            obj.insert("writes_attempted".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.writes_attempted)));
            obj.insert(
                "settings_repaired".to_owned(),
                ownrmm_proto::json::Value::Array(
                    out.settings_repaired.into_iter().map(ownrmm_proto::json::Value::Str).collect(),
                ),
            );
            obj.insert(
                "settings_suppressed_no_write".to_owned(),
                ownrmm_proto::json::Value::Array(
                    out.settings_suppressed_no_write.into_iter().map(ownrmm_proto::json::Value::Str).collect(),
                ),
            );
            obj.insert(
                "settings_failed_readback".to_owned(),
                ownrmm_proto::json::Value::Array(
                    out.settings_failed_readback
                        .into_iter()
                        .map(|(setting, owner)| {
                            let mut pair = BTreeMap::new();
                            pair.insert("setting".to_owned(), ownrmm_proto::json::Value::Str(setting));
                            pair.insert("owner".to_owned(), ownrmm_proto::json::Value::Str(owner));
                            ownrmm_proto::json::Value::Object(pair)
                        })
                        .collect(),
                ),
            );
            obj.insert(
                "write_errors".to_owned(),
                ownrmm_proto::json::Value::Array(
                    out.write_errors
                        .into_iter()
                        .map(|(setting, error)| {
                            let mut pair = BTreeMap::new();
                            pair.insert("setting".to_owned(), ownrmm_proto::json::Value::Str(setting));
                            pair.insert("error".to_owned(), ownrmm_proto::json::Value::Str(error));
                            ownrmm_proto::json::Value::Object(pair)
                        })
                        .collect(),
                ),
            );
            obj.insert(
                "aborted_defender_inactive".to_owned(),
                ownrmm_proto::json::Value::Bool(out.aborted_defender_inactive),
            );
            obj.insert(
                "raw_asr_pairs".to_owned(),
                ownrmm_proto::json::Value::Array(
                    out.raw_asr_pairs
                        .into_iter()
                        .map(|(guid, action)| {
                            let mut pair = BTreeMap::new();
                            pair.insert("guid".to_owned(), ownrmm_proto::json::Value::Str(guid));
                            pair.insert(
                                "action".to_owned(),
                                ownrmm_proto::json::Value::Int(i64::try_from(action).unwrap_or(-1)),
                            );
                            ownrmm_proto::json::Value::Object(pair)
                        })
                        .collect(),
                ),
            );
            if let Ok(report_val) =
                ownrmm_proto::json::parse(out.report_json.as_bytes(), ownrmm_proto::limits::FRAME_BYTES_TO_SERVER)
            {
                obj.insert("report_frame".to_owned(), report_val);
            }
            let canonical = ownrmm_proto::json::to_canonical(&ownrmm_proto::json::Value::Object(obj));
            println!("{}", String::from_utf8_lossy(&canonical));
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn print_usage() {
    #[cfg(feature = "dev-ca")]
    let dev_flags = " [--port <port>] [--dev-ca <der-or-pem>] [--connect <loopback-ip:port>]";
    #[cfg(not(feature = "dev-ca"))]
    let dev_flags = "";
    println!(
        "ownrmm-agent {AGENT_VERSION}\n\
         Usage:\n\
         \townrmm-agent [probe]\n\
         \townrmm-agent self-check\n\
         \townrmm-agent simulated --origin <hostname> [--pin <sha256>] [--proxy <host:port>] [--state-dir <dir>] [--reset-identity] [--duration-s <seconds>]{dev_flags}\n\
         \townrmm-agent install [--origin <hostname>] [--pin <sha256>] [--proxy <host:port>] [--state-dir <dir>] [--exe <path>] [--service-name <name>] [--enroll-token-stdin] (--trust <trust line> | --allow-unsigned-scripts){dev_flags}\n\
         \townrmm-agent stage-token [--state-dir <dir>]  (reads enrollment token from stdin)\n\
         \townrmm-agent reset-identity [--state-dir <dir>] [--service-name <name>] [--enroll-token-stdin] [--restart]\n\
         \townrmm-agent trust show\n\
         \townrmm-agent trust join <trust line> [--yes] [--accept-clock]\n\
         \townrmm-agent install-msi --server-host <hostname> --sha256 <package hash> --trust <trust line> --token-variable OwnRMMToken (Windows x64 LocalSystem only)\n\
         \townrmm-agent trust new-record <trust line> [--yes] [--accept-clock]\n\
         \townrmm-agent trust leave [--yes]\n\
         \townrmm-agent updates show|keys\n\
         \townrmm-agent updates new-record (--retired <key identifier>... | --none-retired)\n\
         \townrmm-agent start|stop [--service-name <name>]\n\
         \townrmm-agent uninstall [--service-name <name>] [--state-dir <dir>] [--mechanism cli|script|msi] [--receipt-timeout-ms <1000..=30000>] [--skip-report]\n\
         \townrmm-agent report-uninstall [--state-dir <dir>] [--mechanism cli|script|msi] [--receipt-timeout-ms <1000..=30000>] [--simulated --origin <hostname>{dev_flags}]\n\
         \townrmm-agent service [--state-dir <dir>] [--service-name <name>]\n\
         \townrmm-agent verify-custody [--service-name <name>] [--state-dir <dir>] [--exe <path>]\n\
         \townrmm-agent verify-scripts [--state-dir <dir>] [--require-session-0] [--allow-temp-ancestors]\n\
         \townrmm-agent verify-inventory-delivery [--state-dir <dir>] [--allow-temp-ancestors]\n\
         \t    As LocalSystem, keeps protected test files in a new directory (default {INVENTORY_CHECK_DIR}).\n\
         \t    For another run, choose a fresh --state-dir outside service state.\n\
         \townrmm-agent collect-inventory [--section hardware|os|network|accounts|software|services|readiness|all]\n\
         \townrmm-agent observe-heartbeat [--count <1..=10>] [--interval-ms <100..=65000>]\n\
         \townrmm-agent observe-defender\n\
         \townrmm-agent observe-updates\n\
         \t(Enrollment tokens are read from {ENROLL_TOKEN_ENV} or protected input, never CLI arguments.)"
    );
}

/// Prints the identifiers of the release keys that are compiled in. scripts/agent-trusts-no-dev-key.sh reads it.
fn print_update_keys() {
    let keys = trusted_release_keys();
    println!("trusted release keys: {}", keys.len());
    for key in &keys {
        println!("{}", key.key_id());
    }
}

/// Prints what a command has to say.
fn said(result: Result<String, String>) -> ExitCode {
    match result {
        Ok(text) => {
            println!("{}", text.trim_end());
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("error: {message}");
            ExitCode::FAILURE
        }
    }
}

fn main() -> ExitCode {
    // The Windows Installer package's own actions (PK-10). Their options are read apart, because no message about them
    // may repeat a value.
    // PK-40. An invalid UTF-16 argument must never reach Args' panicking conversion or a diagnostic.
    let mut raw = env::args_os().skip(1);
    if raw.next().is_some_and(|first| first == "install-msi") {
        return os::install_msi::run(raw);
    }
    let Ok(args) = env::args_os().skip(1).map(|arg| arg.into_string()).collect::<Result<Vec<_>, _>>() else {
        return ExitCode::FAILURE;
    };
    if let Some((first, rest)) = args.split_first()
        && first == "msi"
    {
        return os::run_msi_step(os::msi_setup::parse_step(rest), AGENT_VERSION)
            .map_or_else(ExitCode::from, |()| ExitCode::SUCCESS);
    }
    // The notice before a restart, in a user's session (`WU-84`). It comes before anything else, and reads nothing but this.
    if let Some((first, rest)) = args.split_first()
        && first == "notice"
    {
        return if os::run_notice(rest) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    // The per-terminal ConPTY host process (`RT-64`, `Q-205`). Takes no further arguments and reads its startup
    // request from the parent-supplied control pipe on standard input.
    if let Some((first, rest)) = args.split_first()
        && first == "terminal-host"
    {
        return if os::run_terminal_host(rest) { ExitCode::SUCCESS } else { ExitCode::FAILURE };
    }
    match parse_args(args) {
        Ok(Command::Probe) => run_probe(),
        Ok(Command::SelfCheck) => run_self_check(),
        Ok(Command::Help) => {
            print_usage();
            ExitCode::SUCCESS
        }
        Ok(Command::Simulated(opts)) => run_simulated(opts),
        Ok(Command::Install(args)) => {
            let enroll_token = if args.enroll_token_stdin {
                match read_enrollment_token_from_stdin() {
                    Ok(token) => Some(token),
                    Err(message) => {
                        eprintln!("error: {message}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };
            match os::install_service(args, enroll_token) {
                Ok(()) => {
                    println!("service installed");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::StageToken { state_dir }) => {
            let token = match read_enrollment_token_from_stdin() {
                Ok(token) => token,
                Err(message) => {
                    eprintln!("error: {message}");
                    return ExitCode::FAILURE;
                }
            };
            match os::stage_token(&state_dir, &token) {
                Ok(()) => {
                    println!("enrollment token staged");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::ResetIdentity { service_name, state_dir, enroll_token_stdin, restart }) => {
            let new_token = if enroll_token_stdin {
                match read_enrollment_token_from_stdin() {
                    Ok(token) => Some(token),
                    Err(message) => {
                        eprintln!("error: {message}");
                        return ExitCode::FAILURE;
                    }
                }
            } else {
                None
            };
            match os::reset_identity(&service_name, &state_dir, new_token.as_ref(), restart) {
                Ok(()) => {
                    println!("identity reset staged");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::Uninstall { service_name, state_dir, mechanism, receipt_timeout_ms, skip_report }) => {
            match os::uninstall_service(
                &service_name,
                state_dir.as_deref(),
                mechanism,
                receipt_timeout_ms,
                skip_report,
                AGENT_VERSION,
            ) {
                Ok(report_status) => {
                    println!("{report_status}");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::ReportUninstall(opts)) => match opts.simulated {
            Some(sim_opts) => run_simulated_report_uninstall(sim_opts, opts.mechanism, opts.receipt_timeout_ms),
            None => match os::report_uninstall_windows(
                &opts.state_dir,
                opts.mechanism,
                opts.receipt_timeout_ms,
                AGENT_VERSION,
            ) {
                Ok(status) => {
                    println!("{status}");
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            },
        },
        Ok(Command::Trust { service_name, state_dir, change, tenant_id }) => {
            let result = match &change {
                None => os::show_trust(&service_name, state_dir.as_deref(), tenant_id.as_ref())
                    .map(|shown| print!("{shown}")),
                Some(change) => os::change_trust(&service_name, state_dir.as_deref(), change),
            };
            result.map_or_else(
                |message| {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                },
                |()| ExitCode::SUCCESS,
            )
        }
        Ok(Command::Updates { service_name, state_dir, new_record }) => {
            let result = match new_record {
                None => os::show_updates(&service_name, state_dir.as_deref(), AGENT_VERSION),
                Some(retired) => os::new_update_record(&service_name, state_dir.as_deref(), retired),
            };
            said(result)
        }
        Ok(Command::UpdateKeys) => {
            print_update_keys();
            ExitCode::SUCCESS
        }
        Ok(Command::UpdateCheck { state_dir }) => said(os::update_check(&state_dir, AGENT_VERSION)),
        Ok(Command::Recover(args)) => match os::run_recovery(&args) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Start { service_name }) => match os::start_service(&service_name) {
            Ok(()) => {
                println!("service started");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Stop { service_name }) => match os::stop_service(&service_name) {
            Ok(()) => {
                println!("service stopped");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::Service(args)) => match os::run_service(args, AGENT_VERSION) {
            Ok(()) => ExitCode::SUCCESS,
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::VerifyCustody { service_name, state_dir, exe_path }) => {
            match os::verify_custody(&service_name, state_dir.as_deref(), exe_path.as_deref()) {
                Ok(report) => {
                    println!(
                        "{{\"service_name\":\"{}\",\"service_account\":\"{}\",\"failure_recovery_ok\":{},\"listening_tcp_ports\":{},\"bound_udp_ports\":{},\"process_handle_count\":{}}}",
                        report.service_name,
                        report.service_account,
                        report.failure_recovery_ok,
                        report.listening_tcp_ports.len(),
                        report.bound_udp_ports.len(),
                        report.process_handle_count,
                    );
                    if report.failure_recovery_ok
                        && report.listening_tcp_ports.is_empty()
                        && report.bound_udp_ports.is_empty()
                    {
                        ExitCode::SUCCESS
                    } else {
                        ExitCode::FAILURE
                    }
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::VerifyScripts { state_dir, require_session_0, allow_temp_ancestors }) => {
            match os::verify_scripts(&state_dir, require_session_0, !allow_temp_ancestors) {
                Ok(report) => {
                    println!(
                        "{{\"running_as_system\":{},\"session_id\":{},\"checks_passed\":{},\"handles_before\":{},\"handles_after\":{},\"powershell_path\":\"{}\",\"cmd_path\":\"{}\"}}",
                        report.running_as_system,
                        report.session_id,
                        report.checks_passed,
                        report.handles_before,
                        report.handles_after,
                        report.powershell_path.replace('\\', "\\\\"),
                        report.cmd_path.replace('\\', "\\\\"),
                    );
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::VerifyInventoryDelivery { state_dir, allow_temp_ancestors }) => {
            match os::verify_inventory_delivery(&state_dir, !allow_temp_ancestors) {
                Ok(r) => {
                    println!(
                        "{{\"running_as_system\":{},\"session_id\":{},\"sections_delivered\":{},\"multi_chunk_sections\":{},\"unchanged_routine_skipped\":{},\"daily_refresh_unchanged\":{},\"daily_refresh_history_duplicates\":{},\"multi_chunk_stopped_at_chunk_0\":{},\"lost_ack_recovered\":{},\"offline_double_change_duplicates\":{},\"listening_tcp_ports\":{},\"bound_udp_ports\":{},\"handles_before\":{},\"handles_after\":{}}}",
                        r.running_as_system,
                        r.session_id,
                        r.sections_delivered,
                        r.multi_chunk_sections,
                        r.unchanged_routine_skipped,
                        r.daily_refresh_unchanged,
                        r.daily_refresh_history_duplicates,
                        r.multi_chunk_stopped_at_chunk_0,
                        r.lost_ack_recovered,
                        r.offline_double_change_duplicates,
                        r.listening_tcp_ports,
                        r.bound_udp_ports,
                        r.handles_before,
                        r.handles_after,
                    );
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::CollectInventory { sections }) => match os::collect_inventory(&sections) {
            Ok(results) => {
                let mut parts = Vec::with_capacity(results.len());
                for item in results {
                    let data_json = String::from_utf8_lossy(&item.canonical_bytes);
                    parts.push(format!(
                        "{{\"section\":\"{}\",\"section_sha256\":\"{}\",\"total_bytes\":{},\"chunk_count\":{},\"data\":{data_json}}}",
                        item.section.as_str(),
                        item.section_sha256,
                        item.canonical_bytes.len(),
                        item.chunk_count,
                    ));
                }
                println!("[{}]", parts.join(","));
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::ObserveHeartbeat { count, interval_ms }) => match os::observe_heartbeat(count, interval_ms) {
            Ok(out) => {
                let mut frames = Vec::with_capacity(out.frames_json.len());
                for frame_json in &out.frames_json {
                    let parsed =
                        ownrmm_proto::json::parse(frame_json.as_bytes(), ownrmm_proto::limits::FRAME_BYTES_TO_SERVER);
                    match parsed {
                        Ok(val) => frames.push(val),
                        Err(err) => {
                            eprintln!("error: failed to serialize heartbeat frame: {err}");
                            return ExitCode::FAILURE;
                        }
                    }
                }
                let mut os_obj = BTreeMap::new();
                os_obj.insert("name".to_owned(), ownrmm_proto::json::Value::Str(out.os_name));
                os_obj.insert("version".to_owned(), ownrmm_proto::json::Value::Str(out.os_version));
                os_obj.insert("build".to_owned(), ownrmm_proto::json::Value::Str(out.os_build));
                os_obj.insert("edition".to_owned(), ownrmm_proto::json::Value::Str(out.os_edition));
                os_obj.insert("arch".to_owned(), ownrmm_proto::json::Value::Str(out.os_arch));

                let mut obj = BTreeMap::new();
                obj.insert("running_as_system".to_owned(), ownrmm_proto::json::Value::Bool(out.running_as_system));
                obj.insert("session_id".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.session_id)));
                obj.insert("os".to_owned(), ownrmm_proto::json::Value::Object(os_obj));
                obj.insert("count".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.count)));
                obj.insert(
                    "interval_ms".to_owned(),
                    ownrmm_proto::json::Value::Int(i64::try_from(out.interval_ms).unwrap_or(-1)),
                );
                obj.insert(
                    "listening_tcp_ports".to_owned(),
                    ownrmm_proto::json::Value::Int(i64::try_from(out.listening_tcp_ports).unwrap_or(-1)),
                );
                obj.insert(
                    "bound_udp_ports".to_owned(),
                    ownrmm_proto::json::Value::Int(i64::try_from(out.bound_udp_ports).unwrap_or(-1)),
                );
                obj.insert("handles_before".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.handles_before)));
                obj.insert("handles_after".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.handles_after)));
                obj.insert("frames".to_owned(), ownrmm_proto::json::Value::Array(frames));

                let canonical = ownrmm_proto::json::to_canonical(&ownrmm_proto::json::Value::Object(obj));
                println!("{}", String::from_utf8_lossy(&canonical));
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::ObserveUpdates) => match os::observe_updates(OBSERVE_UPDATES_LIMIT_S) {
            Ok(report) => {
                println!("{report}");
                ExitCode::SUCCESS
            }
            Err(message) => {
                eprintln!("error: {message}");
                ExitCode::FAILURE
            }
        },
        Ok(Command::ObserveDefender { policy_json }) => {
            match os::observe_defender_with_policy(policy_json.as_deref()) {
                Ok(out) => {
                    println!(
                        "{{\"antivirus_ownership\":\"{}\",\"running_as_system\":{},\"session_id\":{},\"wmi_parameter_count\":{},\"tamper_protection_alert\":{},\"signature_age_alert\":{},\"report_frame\":{}}}",
                        out.antivirus_ownership,
                        out.running_as_system,
                        out.session_id,
                        out.wmi_parameter_count,
                        out.tamper_protection_alert,
                        out.signature_age_alert,
                        out.report_json,
                    );
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Ok(Command::VerifyDefenderFamily1 { policy_json, state_file }) => {
            run_verify_defender_family(|| os::verify_defender_family1(policy_json.as_deref(), state_file.as_deref()))
        }
        Ok(Command::VerifyDefenderFamily2 { policy_json, state_file }) => {
            run_verify_defender_family(|| os::verify_defender_family2(policy_json.as_deref(), state_file.as_deref()))
        }
        Ok(Command::VerifyDefenderFamily3 { policy_json, state_file }) => {
            run_verify_defender_family(|| os::verify_defender_family3(policy_json.as_deref(), state_file.as_deref()))
        }
        Ok(Command::VerifyDefenderIntegration { policy_json, state_file }) => run_verify_defender_family(|| {
            os::verify_defender_integration(policy_json.as_deref(), state_file.as_deref())
        }),
        Ok(Command::VerifyOfflinePolicy { state_dir, mode, policy_json }) => {
            if env::var("OWNRMM_LAB_DEFENDER_WRITE").as_deref() != Ok("1") {
                eprintln!(
                    "error: refusing to run verify-offline-policy without OWNRMM_LAB_DEFENDER_WRITE=1 on a disposable lab VM"
                );
                return ExitCode::FAILURE;
            }
            match os::verify_offline_policy(&state_dir, mode, policy_json.as_deref()) {
                Ok(out) => {
                    let mut obj = BTreeMap::new();
                    obj.insert("running_as_system".to_owned(), ownrmm_proto::json::Value::Bool(out.running_as_system));
                    obj.insert("session_id".to_owned(), ownrmm_proto::json::Value::Int(i64::from(out.session_id)));
                    obj.insert("policy_loaded".to_owned(), ownrmm_proto::json::Value::Bool(out.policy_loaded));
                    obj.insert("policy_corrupt".to_owned(), ownrmm_proto::json::Value::Bool(out.policy_corrupt));
                    if let Some(sha) = out.policy_sha256 {
                        obj.insert("policy_sha256".to_owned(), ownrmm_proto::json::Value::Str(sha));
                    }
                    obj.insert("dpapi_file_exists".to_owned(), ownrmm_proto::json::Value::Bool(out.dpapi_file_exists));
                    obj.insert("non_admin_denied".to_owned(), ownrmm_proto::json::Value::Bool(out.non_admin_denied));
                    obj.insert(
                        "corrupt_incoming_refused".to_owned(),
                        ownrmm_proto::json::Value::Bool(out.corrupt_incoming_refused),
                    );
                    obj.insert(
                        "enforced_count".to_owned(),
                        ownrmm_proto::json::Value::Int(i64::try_from(out.enforced_count).unwrap_or(-1)),
                    );
                    obj.insert(
                        "queued_reports".to_owned(),
                        ownrmm_proto::json::Value::Int(i64::try_from(out.queued_reports).unwrap_or(-1)),
                    );
                    obj.insert(
                        "wsc_watcher_active".to_owned(),
                        ownrmm_proto::json::Value::Bool(out.wsc_watcher_active),
                    );
                    if let Some(ownership) = out.antivirus_ownership {
                        obj.insert("antivirus_ownership".to_owned(), ownrmm_proto::json::Value::Str(ownership));
                    }
                    if let Some(rep_json) = out.last_report_json
                        && let Ok(val) =
                            ownrmm_proto::json::parse(rep_json.as_bytes(), ownrmm_proto::limits::FRAME_BYTES_TO_SERVER)
                    {
                        obj.insert("last_report".to_owned(), val);
                    }
                    let canonical = ownrmm_proto::json::to_canonical(&ownrmm_proto::json::Value::Object(obj));
                    println!("{}", String::from_utf8_lossy(&canonical));
                    ExitCode::SUCCESS
                }
                Err(message) => {
                    eprintln!("error: {message}");
                    ExitCode::FAILURE
                }
            }
        }
        Err(message) => {
            eprintln!("error: {message}");
            print_usage();
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `WU-147`, `WU-179`: a build without `windows-updates` neither announces update installs/restarts nor enables the switch.
    #[test]
    fn wu_147_only_a_windows_updates_build_installs_by_name() {
        let config = AgentLoopConfig::new("agent.test.invalid", AGENT_VERSION);
        let enabled = cfg!(feature = "windows-updates");
        let install = ownrmm_proto::install::INSTALL_FEATURE;
        let restart = ownrmm_proto::restart::RESTART_FEATURE;
        assert_eq!(config.features.iter().any(|name| name == install), enabled);
        assert_eq!(config.features.iter().any(|name| name == restart), enabled);
        assert_eq!(ownrmm_agent_core::patch::WINDOWS_UPDATES, enabled);
    }

    #[test]
    fn si_58_si_59_trust_is_named_once_and_never_guessed() {
        let words = |text: &str| parse_args(text.split(' ').map(str::to_owned));
        let line = "ownrmm-trust-v1.0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9.\
                    11qYAYKxCrfVS_7TyWQHOg7hcvPapiMlrwIaaPcHURo.1.";
        let line = format!("{line}{}", &Sha256Hex::of(line.trim_end_matches('.').as_bytes()).to_string()[..8]);
        let Ok(Command::Trust { change: Some(join), state_dir: None, .. }) =
            words(&format!("trust join {line} --yes --accept-clock"))
        else {
            panic!("refused")
        };
        assert!(join.yes && join.accept_clock && matches!(join.action, LocalTrustAction::Join(_)));
        assert!(matches!(words("trust show --state-dir x"), Ok(Command::Trust { change: None, tenant_id: None, .. })));
        let tenant_uuid = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        assert!(matches!(
            words(&format!("trust show --tenant {tenant_uuid}")),
            Ok(Command::Trust { change: None, tenant_id: Some(ref id), .. }) if id.as_str() == tenant_uuid
        ));
        assert!(matches!(words("trust leave"), Ok(Command::Trust { change: Some(leave), .. }) if !leave.yes));
        let new_record = |new_record| {
            let service_name = DEFAULT_SERVICE_NAME.to_owned();
            Ok(Command::Updates { service_name, state_dir: None, new_record })
        };
        assert_eq!(words("updates show"), new_record(None));
        assert_eq!(words("updates keys"), Ok(Command::UpdateKeys));
        assert_eq!(words("updates new-record --none-retired"), new_record(Some(Vec::new())));
        let key = "0123456789abcdef".to_owned();
        assert_eq!(words(&format!("updates new-record --retired {key}")), new_record(Some(vec![key])));
        assert_eq!(words("update-check --state-dir x"), Ok(Command::UpdateCheck { state_dir: PathBuf::from("x") }));
        for bad in ["updates", "updates new-record", "updates show --none-retired", "updates keys x", "update-check"] {
            assert!(words(bad).is_err(), "{bad}");
        }
        for bad in [
            "trust",
            "trust join",
            "trust new-record x",
            "trust show --yes",
            "trust show --tenant",
            "trust show --tenant not-a-uuid",
            &format!("trust show --tenant {tenant_uuid} --tenant {tenant_uuid}"),
            &format!("trust join {line} --tenant {tenant_uuid}"),
            &format!("trust new-record {line} --tenant {tenant_uuid}"),
            &format!("trust leave --tenant {tenant_uuid}"),
            "trust leave --force",
            "trust x",
        ] {
            assert!(words(bad).is_err(), "{bad}");
        }
        let install = |rest: &str| words(&format!("install --origin agent.example.test {rest}"));
        let Ok(Command::Install(args)) = install(&format!("--trust {line}")) else { panic!("refused") };
        assert!(matches!(args.trust, Asked::Join(_)));
        assert!(install(&format!("--trust {line} --allow-unsigned-scripts")).is_err());
        assert!(install(&format!("--trust {}x", &line[..line.len() - 1])).is_err());
        assert!(words("install --allow-unsigned-scripts").is_err(), "it goes with a server");
    }

    #[test]
    fn no_args_runs_probe_for_ci_agent_build() {
        assert_eq!(parse_args(Vec::<String>::new()), Ok(Command::Probe));
        assert_eq!(run_probe(), ExitCode::SUCCESS);
    }

    #[test]
    fn self_check_verifies_tls_and_simulated_loop_without_privilege() {
        assert_eq!(parse_args(vec!["self-check".to_owned()]), Ok(Command::SelfCheck));
        assert_eq!(run_self_check(), ExitCode::SUCCESS);
    }

    #[test]
    fn simulated_args_validate_origin_pins_and_reject_unknown_or_token_flags() {
        let ok = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.example.test".to_owned(),
            "--proxy".to_owned(),
            "127.0.0.1:8080".to_owned(),
            "--state-dir".to_owned(),
            "/tmp/ownrmm-sim-test".to_owned(),
            "--reset-identity".to_owned(),
            "--duration-s".to_owned(),
            "30".to_owned(),
        ]);
        assert!(matches!(ok, Ok(Command::Simulated(_))));

        // Reject uppercase / invalid origin and reject passing a token on the CLI (PR-8).
        assert!(parse_args(vec!["simulated".to_owned(), "--origin".to_owned(), "BAD.HOST".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "simulated".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--token".to_owned(),
                "secret".to_owned(),
            ])
            .is_err()
        );
        assert!(
            parse_args(vec![
                "simulated".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--duration-s".to_owned(),
                "0".to_owned(),
            ])
            .is_err()
        );
    }

    #[cfg(not(feature = "dev-ca"))]
    #[test]
    fn pr_1_pr_3_release_build_refuses_dev_ca_port_and_connect_flags() {
        for flag in [vec!["--dev-ca", "/tmp/ca.der"], vec!["--port", "8443"], vec!["--connect", "127.0.0.1:8443"]] {
            let mut sim_args = vec!["simulated".to_owned(), "--origin".to_owned(), "agent.example.test".to_owned()];
            sim_args.extend(flag.iter().map(|s| (*s).to_owned()));
            assert!(parse_args(sim_args).is_err(), "release build must refuse dev-ca flag on simulated");

            let mut inst_args = vec!["install".to_owned(), "--origin".to_owned(), "agent.example.test".to_owned()];
            inst_args.extend(flag.iter().map(|s| (*s).to_owned()));
            assert!(parse_args(inst_args).is_err(), "release build must refuse dev-ca flag on install");
        }
    }

    #[cfg(feature = "dev-ca")]
    #[test]
    fn dev_ca_build_accepts_loopback_connect_and_refuses_non_loopback_connect() {
        let ok = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.localhost".to_owned(),
            "--port".to_owned(),
            "8443".to_owned(),
            "--dev-ca".to_owned(),
            "/tmp/ca.der".to_owned(),
            "--connect".to_owned(),
            "127.0.0.1:8443".to_owned(),
        ]);
        assert!(matches!(ok, Ok(Command::Simulated(_))));

        let non_loopback = parse_args(vec![
            "simulated".to_owned(),
            "--origin".to_owned(),
            "agent.localhost".to_owned(),
            "--connect".to_owned(),
            "10.0.0.1:8443".to_owned(),
        ]);
        assert!(non_loopback.is_err());
    }

    fn check_inventory_default(allow_temp: bool) {
        let mut args = vec!["verify-inventory-delivery"];
        if allow_temp {
            args.push("--allow-temp-ancestors");
        }
        let Ok(Command::VerifyInventoryDelivery { state_dir, allow_temp_ancestors }) =
            parse_args(args.into_iter().map(str::to_owned))
        else {
            panic!("inventory verification accepts an omitted directory");
        };
        assert_eq!(allow_temp_ancestors, allow_temp);
        assert!(state_dir != std::path::Path::new(DEFAULT_WINDOWS_STATE_DIR), "verification selected service state");
    }

    #[test]
    fn pr_133_inventory_verification_defaults_outside_service_state() {
        check_inventory_default(false);
    }

    #[test]
    fn pr_133_inventory_verification_with_temp_ancestors_defaults_outside_service_state() {
        check_inventory_default(true);
    }

    #[test]
    fn pr_133_inventory_verification_preserves_explicit_directory_and_options() {
        let scratch = r"X:\fixture\new check";
        for allow_temp_ancestors in [false, true] {
            let mut args = vec!["verify-inventory-delivery", "--state-dir", scratch];
            if allow_temp_ancestors {
                args.push("--allow-temp-ancestors");
            }
            assert_eq!(
                parse_args(args.into_iter().map(str::to_owned)),
                Ok(Command::VerifyInventoryDelivery { state_dir: PathBuf::from(scratch), allow_temp_ancestors })
            );
        }
        let missing = vec!["verify-inventory-delivery", "--state-dir"];
        let empty = vec!["verify-inventory-delivery", "--state-dir", ""];
        for args in [missing, empty] {
            assert!(parse_args(args.into_iter().map(str::to_owned)).is_err());
        }
    }

    #[test]
    fn p1_6c_service_lifecycle_cli_args_validate_and_reject_token_flag() {
        let install = parse_args(vec![
            "install".to_owned(),
            "--origin".to_owned(),
            "agent.example.test".to_owned(),
            "--state-dir".to_owned(),
            r"C:\ProgramData\OwnRMM".to_owned(),
            "--service-name".to_owned(),
            "OwnRMMAgent".to_owned(),
        ]);
        assert!(matches!(install, Ok(Command::Install(_))));

        // PR-8: enrollment token is NEVER accepted as a CLI flag.
        assert!(
            parse_args(vec![
                "install".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--token".to_owned(),
                "secret".to_owned(),
            ])
            .is_err()
        );

        assert!(matches!(parse_args(vec!["start".to_owned()]), Ok(Command::Start { .. })));
        assert!(matches!(parse_args(vec!["stop".to_owned()]), Ok(Command::Stop { .. })));
        assert!(matches!(parse_args(vec!["uninstall".to_owned()]), Ok(Command::Uninstall { .. })));

        // P2.6f: `uninstall` and `report-uninstall` option validation.
        assert_eq!(
            parse_args(vec![
                "uninstall".to_owned(),
                "--service-name".to_owned(),
                "OwnRMMAgent".to_owned(),
                "--state-dir".to_owned(),
                r"C:\ProgramData\OwnRMM".to_owned(),
                "--mechanism".to_owned(),
                "script".to_owned(),
                "--receipt-timeout-ms".to_owned(),
                "5000".to_owned(),
                "--skip-report".to_owned(),
            ]),
            Ok(Command::Uninstall {
                service_name: "OwnRMMAgent".to_owned(),
                state_dir: Some(PathBuf::from(r"C:\ProgramData\OwnRMM")),
                mechanism: UninstallMechanism::Script,
                receipt_timeout_ms: 5_000,
                skip_report: true,
            })
        );
        assert!(
            parse_args(vec!["uninstall".to_owned(), "--mechanism".to_owned(), "service_command".to_owned()]).is_err()
        );
        assert!(parse_args(vec!["uninstall".to_owned(), "--receipt-timeout-ms".to_owned(), "500".to_owned()]).is_err());
        assert!(
            parse_args(vec!["uninstall".to_owned(), "--receipt-timeout-ms".to_owned(), "30001".to_owned()]).is_err()
        );
        assert!(
            parse_args(vec![
                "report-uninstall".to_owned(),
                "--simulated".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--state-dir".to_owned(),
                "/tmp/ownrmm-sim-test".to_owned(),
                "--mechanism".to_owned(),
                "cli".to_owned(),
            ])
            .is_ok()
        );
        assert!(parse_args(vec!["report-uninstall".to_owned(), "--simulated".to_owned()]).is_err());
        assert!(
            parse_args(vec!["report-uninstall".to_owned(), "--origin".to_owned(), "agent.example.test".to_owned()])
                .is_err()
        );
        assert!(matches!(parse_args(vec!["service".to_owned()]), Ok(Command::Service(_))));
        assert!(matches!(parse_args(vec!["verify-custody".to_owned()]), Ok(Command::VerifyCustody { .. })));
        assert!(matches!(
            parse_args(vec![
                "verify-scripts".to_owned(),
                "--state-dir".to_owned(),
                r"C:\ProgramData\OwnRMM".to_owned(),
                "--require-session-0".to_owned(),
            ]),
            Ok(Command::VerifyScripts { require_session_0: true, allow_temp_ancestors: false, .. })
        ));
        assert!(parse_args(vec!["verify-scripts".to_owned(), "--token".to_owned(), "secret".to_owned()]).is_err());

        // Reject malformed service name with spaces or quotes.
        assert!(parse_args(vec!["start".to_owned(), "--service-name".to_owned(), "bad name".to_owned()]).is_err());

        // `collect-inventory` defaults to all seven inventory sections, accepts explicit sections, and rejects unknown flags.
        assert_eq!(
            parse_args(vec!["collect-inventory".to_owned()]),
            Ok(Command::CollectInventory {
                sections: vec![
                    InventorySection::Hardware,
                    InventorySection::Os,
                    InventorySection::Network,
                    InventorySection::Accounts,
                    InventorySection::Software,
                    InventorySection::Services,
                    InventorySection::Readiness,
                ],
            })
        );
        assert_eq!(
            parse_args(vec!["collect-inventory".to_owned(), "--section".to_owned(), "all".to_owned()]),
            Ok(Command::CollectInventory {
                sections: vec![
                    InventorySection::Hardware,
                    InventorySection::Os,
                    InventorySection::Network,
                    InventorySection::Accounts,
                    InventorySection::Software,
                    InventorySection::Services,
                    InventorySection::Readiness,
                ],
            })
        );
        assert_eq!(
            parse_args(vec!["collect-inventory".to_owned(), "--section".to_owned(), "readiness".to_owned(),]),
            Ok(Command::CollectInventory { sections: vec![InventorySection::Readiness] })
        );
        assert_eq!(
            parse_args(vec![
                "collect-inventory".to_owned(),
                "--section".to_owned(),
                "software".to_owned(),
                "--section".to_owned(),
                "services".to_owned(),
            ]),
            Ok(Command::CollectInventory { sections: vec![InventorySection::Software, InventorySection::Services] })
        );
        assert!(parse_args(vec!["collect-inventory".to_owned(), "--section".to_owned(), "bogus".to_owned()]).is_err());
        assert!(parse_args(vec!["collect-inventory".to_owned(), "--token".to_owned(), "secret".to_owned()]).is_err());
        assert!(matches!(
            parse_args(vec![
                "verify-inventory-delivery".to_owned(),
                "--state-dir".to_owned(),
                r"C:\ProgramData\OwnRMM".to_owned(),
            ]),
            Ok(Command::VerifyInventoryDelivery { allow_temp_ancestors: false, .. })
        ));
        assert!(
            parse_args(vec!["verify-inventory-delivery".to_owned(), "--token".to_owned(), "secret".to_owned()])
                .is_err()
        );

        // P1.6h: protected stdin token staging and local identity reset CLI flags (PR-8, PR-133, Q-55).
        assert!(matches!(
            parse_args(vec![
                "install".to_owned(),
                "--origin".to_owned(),
                "agent.example.test".to_owned(),
                "--enroll-token-stdin".to_owned(),
            ]),
            Ok(Command::Install(ServiceInstallArgs { enroll_token_stdin: true, .. }))
        ));
        assert!(matches!(
            parse_args(vec!["stage-token".to_owned(), "--state-dir".to_owned(), r"C:\ProgramData\OwnRMM".to_owned()]),
            Ok(Command::StageToken { .. })
        ));
        assert!(parse_args(vec!["stage-token".to_owned(), "--token".to_owned(), "secret".to_owned()]).is_err());
        assert!(matches!(
            parse_args(vec![
                "reset-identity".to_owned(),
                "--service-name".to_owned(),
                "OwnRMMAgent".to_owned(),
                "--state-dir".to_owned(),
                r"C:\ProgramData\OwnRMM".to_owned(),
                "--enroll-token-stdin".to_owned(),
                "--restart".to_owned(),
            ]),
            Ok(Command::ResetIdentity { enroll_token_stdin: true, restart: true, .. })
        ));
        assert!(parse_args(vec!["reset-identity".to_owned(), "--token".to_owned(), "secret".to_owned()]).is_err());

        // P2.2b / P2.3a: read-only Defender observation subcommand (with optional read-only `--policy-json`).
        assert_eq!(parse_args(vec!["observe-updates".to_owned()]), Ok(Command::ObserveUpdates));
        assert!(parse_args(vec!["observe-updates".to_owned(), "--install".to_owned()]).is_err());
        assert_eq!(parse_args(vec!["observe-defender".to_owned()]), Ok(Command::ObserveDefender { policy_json: None }));
        assert_eq!(
            parse_args(vec![
                "observe-defender".to_owned(),
                "--policy-json".to_owned(),
                r"C:\Windows\Temp\server-av.json".to_owned(),
            ]),
            Ok(Command::ObserveDefender { policy_json: Some(PathBuf::from(r"C:\Windows\Temp\server-av.json")) })
        );
        assert!(parse_args(vec!["observe-defender".to_owned(), "--policy-json".to_owned()]).is_err());
        assert!(parse_args(vec!["observe-defender".to_owned(), "--extra".to_owned()]).is_err());

        // P2.2c: lab-only Defender Family 1 verification subcommand MUST refuse without explicit lab flag.
        assert!(parse_args(vec!["verify-defender-family1".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "verify-defender-family1".to_owned(),
                "--policy-json".to_owned(),
                "policy.json".to_owned(),
            ])
            .is_err()
        );
        assert_eq!(
            parse_args(vec![
                "verify-defender-family1".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--policy-json".to_owned(),
                r"C:\Windows\Temp\policy.json".to_owned(),
                "--state-file".to_owned(),
                r"C:\Windows\Temp\state.json".to_owned(),
            ]),
            Ok(Command::VerifyDefenderFamily1 {
                policy_json: Some(PathBuf::from(r"C:\Windows\Temp\policy.json")),
                state_file: Some(PathBuf::from(r"C:\Windows\Temp\state.json")),
            })
        );
        assert!(
            parse_args(vec![
                "verify-defender-family1".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--unknown".to_owned(),
            ])
            .is_err()
        );

        // P2.2c: lab-only Defender Family 2 (ASR) verification subcommand MUST refuse without explicit lab flag.
        assert!(parse_args(vec!["verify-defender-family2".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "verify-defender-family2".to_owned(),
                "--policy-json".to_owned(),
                "policy.json".to_owned(),
            ])
            .is_err()
        );
        assert_eq!(
            parse_args(vec![
                "verify-defender-family2".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--policy-json".to_owned(),
                r"C:\Windows\Temp\asr-policy.json".to_owned(),
                "--state-file".to_owned(),
                r"C:\Windows\Temp\asr-state.json".to_owned(),
            ]),
            Ok(Command::VerifyDefenderFamily2 {
                policy_json: Some(PathBuf::from(r"C:\Windows\Temp\asr-policy.json")),
                state_file: Some(PathBuf::from(r"C:\Windows\Temp\asr-state.json")),
            })
        );
        assert!(
            parse_args(vec![
                "verify-defender-family2".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--unknown".to_owned(),
            ])
            .is_err()
        );

        // P2.2c: lab-only Defender Family 3 (exclusions) verification subcommand MUST refuse without explicit lab flag.
        assert!(parse_args(vec!["verify-defender-family3".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "verify-defender-family3".to_owned(),
                "--policy-json".to_owned(),
                "policy.json".to_owned(),
            ])
            .is_err()
        );
        assert_eq!(
            parse_args(vec![
                "verify-defender-family3".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--policy-json".to_owned(),
                r"C:\Windows\Temp\excl-policy.json".to_owned(),
                "--state-file".to_owned(),
                r"C:\Windows\Temp\excl-state.json".to_owned(),
            ]),
            Ok(Command::VerifyDefenderFamily3 {
                policy_json: Some(PathBuf::from(r"C:\Windows\Temp\excl-policy.json")),
                state_file: Some(PathBuf::from(r"C:\Windows\Temp\excl-state.json")),
            })
        );
        assert!(
            parse_args(vec![
                "verify-defender-family3".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--unknown".to_owned(),
            ])
            .is_err()
        );

        // P2.2: lab-only unified Defender integration subcommand MUST refuse without explicit lab flag.
        assert!(parse_args(vec!["verify-defender-integration".to_owned()]).is_err());
        assert!(
            parse_args(vec![
                "verify-defender-integration".to_owned(),
                "--policy-json".to_owned(),
                "policy.json".to_owned(),
            ])
            .is_err()
        );
        assert_eq!(
            parse_args(vec![
                "verify-defender-integration".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--policy-json".to_owned(),
                r"C:\Windows\Temp\all-policy.json".to_owned(),
                "--state-file".to_owned(),
                r"C:\Windows\Temp\all-state.json".to_owned(),
            ]),
            Ok(Command::VerifyDefenderIntegration {
                policy_json: Some(PathBuf::from(r"C:\Windows\Temp\all-policy.json")),
                state_file: Some(PathBuf::from(r"C:\Windows\Temp\all-state.json")),
            })
        );
        assert!(
            parse_args(vec![
                "verify-defender-integration".to_owned(),
                "--i-am-a-disposable-lab-vm".to_owned(),
                "--unknown".to_owned(),
            ])
            .is_err()
        );
        // P2.6b: read-only heartbeat telemetry observation subcommand parses bounds strictly.
        assert_eq!(
            parse_args(vec!["observe-heartbeat".to_owned()]),
            Ok(Command::ObserveHeartbeat { count: 2, interval_ms: 1_000 })
        );
        assert_eq!(
            parse_args(vec![
                "observe-heartbeat".to_owned(),
                "--count".to_owned(),
                "3".to_owned(),
                "--interval-ms".to_owned(),
                "60000".to_owned(),
            ]),
            Ok(Command::ObserveHeartbeat { count: 3, interval_ms: 60_000 })
        );
        assert!(parse_args(vec!["observe-heartbeat".to_owned(), "--count".to_owned(), "0".to_owned()]).is_err());
        assert!(parse_args(vec!["observe-heartbeat".to_owned(), "--count".to_owned(), "11".to_owned()]).is_err());
        assert!(parse_args(vec!["observe-heartbeat".to_owned(), "--interval-ms".to_owned(), "99".to_owned()]).is_err());
        assert!(
            parse_args(vec!["observe-heartbeat".to_owned(), "--interval-ms".to_owned(), "65001".to_owned()]).is_err()
        );
        assert!(parse_args(vec!["observe-heartbeat".to_owned(), "--unknown".to_owned()]).is_err());
    }

    #[test]
    fn p1_6h_pr_8_pr_133_stdin_token_parser_validates_strips_bom_and_never_echoes_secret() {
        let valid = EnrollmentToken::from_random(&[0x5Au8; 32]);
        let mut with_bom_and_crlf = vec![0xEF, 0xBB, 0xBF];
        with_bom_and_crlf.extend_from_slice(valid.expose().as_bytes());
        with_bom_and_crlf.extend_from_slice(b"\r\n");

        let parsed = parse_enrollment_token_reader(with_bom_and_crlf.as_slice()).expect("valid stdin token");
        assert_eq!(parsed.expose(), valid.expose());

        // Malformed secret-looking input must be rejected WITHOUT echoing any input characters.
        let bad_marker = "ownrmm-enroll-v1.SUPER_SECRET_MARKER_NOT_VALID!!!";
        let err = parse_enrollment_token_reader(bad_marker.as_bytes()).expect_err("malformed token must fail");
        assert!(!err.contains("SUPER_SECRET_MARKER"), "error leaked token bytes: {err}");

        // Oversized input (> 1 KiB) must be refused cleanly.
        let huge = vec![b'a'; 2048];
        assert!(parse_enrollment_token_reader(huge.as_slice()).is_err());

        // Empty input must be refused cleanly.
        assert!(parse_enrollment_token_reader(b"   \r\n".as_slice()).is_err());
    }

    #[test]
    fn p4_7b_pf_3_pr_270_pf_23_hooks_and_order() {
        use std::collections::BTreeSet;

        use crate::os::msi_setup::{CONFIG_FILE_NAME, PROOF_FILE_NAME, REMOVAL_MARK, clear_state_three_pass};
        use crate::os::trust_local::format_policy_refusal_event;
        use ownrmm_agent_core::trust::{FLOOR_ENGAGED_PATH, TRUST_RECORD_PATH};
        use ownrmm_proto::intent::{PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE};
        use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;

        // PR-270: feature list stays within the 16-slot Hello/Welcome cap and announces protection-floor.v1.
        let config = AgentLoopConfig::new("agent.test.invalid", AGENT_VERSION);
        assert!(config.features.len() <= 16, "too many features: {:?}", config.features);
        for required in [PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE, POLICY_REPORT_FEATURE] {
            assert!(
                config.features.iter().any(|name| name == required),
                "missing feature {required}: {:?}",
                config.features
            );
        }

        // PF-3: refusal event caps formatted setting names strictly at 32, includes count, and leaks zero values.
        let many: Vec<String> = (0..40).map(|i| format!("defender.setting_{i:02}")).collect();
        let msg = format_policy_refusal_event(&many, 40);
        assert!(msg.contains("count=40"), "{msg}");
        for i in 0..32 {
            assert!(msg.contains(&format!("defender.setting_{i:02}")), "missing setting {i}: {msg}");
        }
        for i in 32..40 {
            assert!(!msg.contains(&format!("defender.setting_{i:02}")), "setting {i} exceeded 32 cap: {msg}");
        }

        let dirty = vec![
            "defender.pua_protection".to_owned(),
            "defender.realtime_protection=off".to_owned(),
            "defender.exclusion_paths:C:\\secret".to_owned(),
            "defender.BAD_UPPER".to_owned(),
            "defender.ctl\nline".to_owned(),
        ];
        let clean_msg = format_policy_refusal_event(&dirty, 5);
        assert!(clean_msg.contains("count=5"), "{clean_msg}");
        let (_, listed) = clean_msg.split_once(": ").expect("has setting list");
        assert_eq!(listed, "defender.pua_protection.");
        for forbidden in ["off", "secret", "BAD_UPPER", "ctl", "line", "=", ":", "\n"] {
            assert!(!listed.contains(forbidden), "leaked `{forbidden}` in `{listed}`");
        }
        assert_eq!(format_policy_refusal_event(&[], 0), "Policy refused by protection floor (count=0).");

        // PF-23 item 1 / PR-274 item 4: three-pass removal deletes config.json strictly before trust.cache,
        // and a failure on pass 2 stops immediately and leaves trust.cache intact.
        let make_files = || {
            BTreeSet::from([
                REMOVAL_MARK,
                PROOF_FILE_NAME,
                CONFIG_FILE_NAME,
                TRUST_RECORD_PATH,
                FLOOR_ENGAGED_PATH,
                "policy.cache",
                "other.bin",
            ])
        };

        let mut files = make_files();
        let mut deleted_order = Vec::new();
        let res = clear_state_three_pass::<&'static str>(|keep| {
            let removed: Vec<&'static str> = files.iter().copied().filter(|name| !keep.contains(name)).collect();
            for name in removed {
                files.remove(name);
                deleted_order.push(name);
            }
            Ok(())
        });
        assert_eq!(res, Ok(()));
        let cfg_pos = deleted_order.iter().position(|n| *n == CONFIG_FILE_NAME).expect("config.json deleted");
        let trust_pos = deleted_order.iter().position(|n| *n == TRUST_RECORD_PATH).expect("trust.cache deleted");
        let engaged_pos =
            deleted_order.iter().position(|n| *n == FLOOR_ENGAGED_PATH).expect("floor_engaged.cache deleted");
        assert!(cfg_pos < trust_pos, "config.json must be deleted before trust.cache: {deleted_order:?}");
        assert!(cfg_pos < engaged_pos, "config.json must be deleted before floor_engaged.cache: {deleted_order:?}");
        assert_eq!(files, BTreeSet::from([REMOVAL_MARK, PROOF_FILE_NAME]));

        // Failure on pass 2 leaves trust.cache, removal.pending, and folder.id intact.
        let mut files = make_files();
        let mut pass = 0usize;
        let failed = clear_state_three_pass(|keep| {
            pass += 1;
            if pass == 2 {
                return Err("config_in_use");
            }
            files.retain(|name| keep.contains(name));
            Ok(())
        });
        assert_eq!(failed, Err("config_in_use"));
        assert_eq!(pass, 2, "must stop after pass 2 failure");
        assert!(files.contains(TRUST_RECORD_PATH), "trust.cache must survive pass 2 failure: {files:?}");
        assert!(files.contains(FLOOR_ENGAGED_PATH), "floor_engaged.cache must survive pass 2 failure: {files:?}");
        assert!(files.contains(CONFIG_FILE_NAME), "config.json remains on pass 2 failure: {files:?}");
        assert!(files.contains(REMOVAL_MARK) && files.contains(PROOF_FILE_NAME));
    }
}
