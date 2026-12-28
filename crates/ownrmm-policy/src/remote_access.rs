//! Dated remote-access product catalog, independent 3-source matcher, and reusable `P4.1` RustDesk
//! relay identity evaluator (`docs/spec/remote-access-catalog.md`; `docs/spec/alerting.md`, `AL-43`, `AL-44`;
//! `docs/spec/protocol.md`, `PR-187` to `PR-190`; `D-19`).
//!
//! Pure and deterministic: no clock, no I/O, no randomness.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::DecodeError;
use ownrmm_proto::alert::AlertSeverity;
use ownrmm_proto::api::RemoteAccessCatalogEntry;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{ObservationStatus, Observed, ServiceInfo, SoftwarePackage};
use ownrmm_proto::json::Value;
use ownrmm_proto::remote_access::{
    MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS, ObservedProcesses, ObservedRustDeskState,
    REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS, RUSTDESK_RELAY_STALE_AFTER_MS, RustDeskObservationStatus,
    RustDeskRelayConfig, RustDeskRelayVerdictCode, is_canonical_rustdesk_host, sanitize_process_executable,
    validate_rustdesk_public_key,
};

use crate::monitor::{
    INVENTORY_STALE_AFTER_MS, MAX_MONITOR_WINDOW_MS, MIN_MONITOR_WINDOW_MS, MonitorEval,
    OBSERVATION_FUTURE_SKEW_TOLERANCE_MS,
};

/// Dated catalog version matching `docs/spec/remote-access-catalog.md`.
pub const REMOTE_ACCESS_CATALOG_VERSION: &str = "2026-12-22";

/// Canonical `product_id` for RustDesk (`D-19` default tenant-relay exception).
pub const RUSTDESK_PRODUCT_ID: &str = "rustdesk";

/// Maximum distinct unapproved products listed in `unapproved_remote_access` alert `detail` (`AL-43.4`).
pub const UNAPPROVED_REMOTE_ACCESS_DETAIL_PRODUCTS_MAX: usize = 32;

/// Maximum depth-3 evidence strings listed per product in `detail` (`AL-43.4`).
pub const UNAPPROVED_REMOTE_ACCESS_DETAIL_EVIDENCE_PER_PRODUCT_MAX: usize = 8;

/// Maximum UTF-8 byte length of one flattened evidence string `"<source>: <value>"` in `detail` (`AL-43.4`).
pub const UNAPPROVED_REMOTE_ACCESS_EVIDENCE_MAX_BYTES: usize = 280;

/// One monitored remote-access or RMM product in the dated catalog (`docs/spec/remote-access-catalog.md`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RemoteAccessProductSpec {
    /// Canonical lowercase product identifier (`^[a-z][a-z0-9_]{0,63}$`).
    pub product_id: &'static str,
    /// Static human-readable product display name (trusted repo string, `AL-2`).
    pub display_name: &'static str,
    /// Exact ASCII-lowercased `installed_software` matches.
    pub software_exact: &'static [&'static str],
    /// Word-delimited ASCII-lowercased `installed_software` prefix matches.
    pub software_prefix: &'static [&'static str],
    /// Multi-word/brand-unique ASCII-lowercased `installed_software` substring matches.
    pub software_contains: &'static [&'static str],
    /// Exact ASCII-lowercased `services` (`name` or `display_name`) matches.
    pub service_exact: &'static [&'static str],
    /// Raw ASCII `starts_with` `services` (`name` or `display_name`) prefix matches.
    pub service_prefix: &'static [&'static str],
    /// Exact ASCII-lowercased executable basenames matched in `running_processes` and `ServiceInfo.executable_path`.
    pub process_executables: &'static [&'static str],
}

/// Authoritative dated catalog of 23 remote-access and third-party RMM products (`2026-12-22`),
/// sorted lexicographically by `product_id` (`docs/spec/remote-access-catalog.md`).
pub const REMOTE_ACCESS_CATALOG: &[RemoteAccessProductSpec] = &[
    RemoteAccessProductSpec {
        product_id: "action1",
        display_name: "Action1",
        software_exact: &[],
        software_prefix: &["action1"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["action1"],
        process_executables: &["action1_agent.exe", "action1-agent.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "anydesk",
        display_name: "AnyDesk",
        software_exact: &[],
        software_prefix: &["anydesk"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["anydesk"],
        process_executables: &["anydesk.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "atera",
        display_name: "Atera",
        software_exact: &[],
        software_prefix: &["ateraagent", "atera agent", "atera rmm"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["ateraagent", "atera agent"],
        process_executables: &["ateraagent.exe", "ateraagentmaintenance.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "beyondtrust_rs",
        display_name: "BeyondTrust Remote Support",
        software_exact: &[],
        software_prefix: &[],
        software_contains: &["beyondtrust remote support", "bomgar jump client", "bomgar representative"],
        service_exact: &[],
        service_prefix: &["bomgar-ps", "bomgar-scc", "beyondtrust remote support"],
        process_executables: &["bomgar-scc.exe", "bomgar-jcs.exe", "bomgar-rdp.exe", "bomgar-pac.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "chrome_remote_desktop",
        display_name: "Chrome Remote Desktop",
        software_exact: &[],
        software_prefix: &[],
        software_contains: &["chrome remote desktop"],
        service_exact: &["chromoting", "chrome remote desktop service"],
        service_prefix: &[],
        process_executables: &["remoting_host.exe", "remoting_desktop.exe", "remoting_native_messaging_host.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "datto_rmm",
        display_name: "Datto RMM",
        software_exact: &[],
        software_prefix: &["datto rmm", "centrastage"],
        software_contains: &[],
        service_exact: &["cagservice"],
        service_prefix: &["datto rmm", "centrastage"],
        process_executables: &["aemagent.exe", "cagservice.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "dwservice",
        display_name: "DWService",
        software_exact: &[],
        software_prefix: &["dwagent", "dwservice"],
        software_contains: &[],
        service_exact: &["dwagent", "dwservice"],
        service_prefix: &[],
        process_executables: &["dwagent.exe", "dwagsvc.exe", "dwaglnc.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "goto_resolve",
        display_name: "GoTo Resolve",
        software_exact: &[],
        software_prefix: &[],
        software_contains: &["goto resolve", "gotoresolve"],
        service_exact: &[],
        service_prefix: &["gotoresolve", "goto resolve"],
        process_executables: &[
            "gotoresolveprocesschecker.exe",
            "gotoresolveunattended.exe",
            "gotoresolveexternalmodulehandler.exe",
            "gotoresolveui.exe",
        ],
    },
    RemoteAccessProductSpec {
        product_id: "kaseya_vsa",
        display_name: "Kaseya VSA",
        software_exact: &[],
        software_prefix: &["kaseya agent", "kaseya vsa", "kaseya live connect"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["kaseya"],
        process_executables: &["kausrtsk.exe", "kaseya.agentendpoint.exe", "kaseyaliveconnect.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "logmein",
        display_name: "LogMeIn",
        software_exact: &[],
        software_prefix: &["logmein"],
        software_contains: &[],
        service_exact: &["lmiguardiansvc", "lmimaint"],
        service_prefix: &["logmein"],
        process_executables: &["logmein.exe", "lmiguardiansvc.exe", "logmeinsystray.exe", "ramaint.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "meshcentral",
        display_name: "MeshCentral",
        software_exact: &[],
        software_prefix: &["meshagent", "meshcentral", "mesh agent"],
        software_contains: &[],
        service_exact: &["mesh agent", "mesh agent service"],
        service_prefix: &["meshagent", "meshcentral"],
        process_executables: &["meshagent.exe", "meshagent64.exe", "meshagent32.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "ninjaone",
        display_name: "NinjaOne",
        software_exact: &[],
        software_prefix: &["ninjarmm", "ninjaone"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["ninjarmm", "ninjaone"],
        process_executables: &["ninjarmmagent.exe", "ninjarmmagentpatcher.exe", "ninjarmm-cli.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "parsec",
        display_name: "Parsec",
        software_exact: &["parsec"],
        software_prefix: &["parsec app", "parsec virtual display"],
        software_contains: &[],
        service_exact: &["parsec", "parsec service"],
        service_prefix: &[],
        process_executables: &["parsecd.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "realvnc",
        display_name: "RealVNC",
        software_exact: &[],
        software_prefix: &["realvnc", "vnc server", "vnc connect"],
        software_contains: &[],
        service_exact: &["vncserver"],
        service_prefix: &["realvnc"],
        process_executables: &["vncserver.exe", "vncservice.exe", "vncserverui.exe"],
    },
    RemoteAccessProductSpec {
        product_id: RUSTDESK_PRODUCT_ID,
        display_name: "RustDesk",
        software_exact: &[],
        software_prefix: &["rustdesk"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["rustdesk"],
        process_executables: &["rustdesk.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "screenconnect",
        display_name: "ScreenConnect (ConnectWise Control)",
        software_exact: &[],
        software_prefix: &[],
        software_contains: &["screenconnect", "connectwise control"],
        service_exact: &[],
        service_prefix: &["screenconnect", "connectwise control"],
        process_executables: &[
            "screenconnect.clientservice.exe",
            "screenconnect.windowsclient.exe",
            "screenconnect.client.exe",
            "screenconnect.service.exe",
            "connectwise.control.client.exe",
        ],
    },
    RemoteAccessProductSpec {
        product_id: "simplehelp",
        display_name: "SimpleHelp",
        software_exact: &[],
        software_prefix: &["simplehelp", "jwrapper-remote access"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["simplehelp", "jwrapper-remote access"],
        process_executables: &["simplehelp.exe", "remote accesswinlauncher.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "splashtop",
        display_name: "Splashtop",
        software_exact: &[],
        software_prefix: &["splashtop"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["splashtop"],
        process_executables: &["splashtopservice.exe", "splashtopstreamer.exe", "splashtopsos.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "tactical_rmm",
        display_name: "Tactical RMM",
        software_exact: &[],
        software_prefix: &["tactical rmm", "tacticalrmm", "tactical agent"],
        software_contains: &[],
        service_exact: &["tacticalagent"],
        service_prefix: &["tacticalrmm", "tactical rmm", "tactical agent"],
        process_executables: &["tacticalrmm.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "teamviewer",
        display_name: "TeamViewer",
        software_exact: &[],
        software_prefix: &["teamviewer"],
        software_contains: &[],
        service_exact: &[],
        service_prefix: &["teamviewer"],
        process_executables: &["teamviewer.exe", "teamviewer_service.exe", "tv_w32.exe", "tv_x64.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "tightvnc",
        display_name: "TightVNC",
        software_exact: &[],
        software_prefix: &["tightvnc"],
        software_contains: &[],
        service_exact: &["tvnserver"],
        service_prefix: &["tightvnc"],
        process_executables: &["tvnserver.exe", "tvnviewer.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "ultravnc",
        display_name: "UltraVNC",
        software_exact: &[],
        software_prefix: &["ultravnc"],
        software_contains: &[],
        service_exact: &["uvnc_service"],
        service_prefix: &["ultravnc"],
        process_executables: &["uvnc_service.exe"],
    },
    RemoteAccessProductSpec {
        product_id: "zoho_assist",
        display_name: "Zoho Assist",
        software_exact: &[],
        software_prefix: &[],
        software_contains: &["zoho assist"],
        service_exact: &[],
        service_prefix: &["zoho assist"],
        process_executables: &["zohoassist.exe", "zohoassistservice.exe", "za_connect.exe"],
    },
];

/// Returns the static catalog slice.
#[must_use]
pub const fn remote_access_catalog() -> &'static [RemoteAccessProductSpec] {
    REMOTE_ACCESS_CATALOG
}

/// Looks up a catalog product by its exact canonical `product_id`.
#[must_use]
pub fn find_remote_access_product(product_id: &str) -> Option<&'static RemoteAccessProductSpec> {
    REMOTE_ACCESS_CATALOG
        .binary_search_by_key(&product_id, |spec| spec.product_id)
        .ok()
        .map(|i| &REMOTE_ACCESS_CATALOG[i])
}

/// Converts the static catalog into API DTO entries (`MT-145.1`).
#[must_use]
pub fn catalog_entries() -> Vec<RemoteAccessCatalogEntry> {
    REMOTE_ACCESS_CATALOG
        .iter()
        .map(|spec| RemoteAccessCatalogEntry {
            product_id: spec.product_id.to_owned(),
            display_name: spec.display_name.to_owned(),
            supports_tenant_relay_exception: spec.product_id == RUSTDESK_PRODUCT_ID,
        })
        .collect()
}

/// Validates and canonically sorts a tenant's replacement `allowed_products` list (`MT-145.2`).
///
/// Rejects `> 64` entries, unknown/non-canonical/uppercase product IDs, and duplicates.
///
/// # Errors
///
/// [`DecodeError::Invalid`] if any entry is unknown, duplicated, or over the limit.
pub fn validate_allowed_remote_access_products(raw: &[String]) -> Result<Vec<String>, DecodeError> {
    if raw.len() > MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS {
        return Err(DecodeError::Invalid);
    }
    let mut seen = BTreeSet::new();
    for id in raw {
        if find_remote_access_product(id).is_none() {
            return Err(DecodeError::Invalid);
        }
        if !seen.insert(id.clone()) {
            return Err(DecodeError::Invalid);
        }
    }
    Ok(seen.into_iter().collect())
}

// ---------------------------------------------------------------------------------------------------------
// Reusable RustDesk relay identity verification (D-19, AL-44, reused in P4.1a)
// ---------------------------------------------------------------------------------------------------------

/// Detailed deterministic verdict from [`evaluate_rustdesk_relay_identity`] (`AL-44`, `P2.6`, `P4.1a`).
///
/// Only [`Self::TrustedMatch`] grants the `D-19` default exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RustDeskRelayVerdict {
    /// Fresh observation confirmed host, port, optional explicit relay host, and public key match tenant config.
    TrustedMatch,
    /// Tenant has not configured a valid RustDesk relay (`host`, `port`, `public_key`).
    NoTenantRelayConfigured,
    /// Device has never reported a RustDesk relay observation.
    ObservationMissing,
    /// Latest RustDesk relay observation is stale or too far in the future.
    ObservationStale,
    /// Observed RustDesk state is not `Configured` (`NotInstalled`, `Unconfigured`, `Ambiguous`, `Unreadable`,
    /// `ParseError`, or `Unavailable`).
    RelayUnknown {
        /// Underlying endpoint observation status.
        status: RustDeskObservationStatus,
    },
    /// Observed `server_host` or explicit `relay_host` differs from tenant's configured `host`.
    HostMismatch,
    /// Observed `server_port` differs from tenant's configured `port`.
    PortMismatch,
    /// Observed `public_key` differs from tenant's configured `public_key`.
    KeyMismatch,
}

impl RustDeskRelayVerdict {
    /// Flat wire/detail verdict code (`AL-44.3`).
    #[must_use]
    pub const fn code(self) -> RustDeskRelayVerdictCode {
        match self {
            Self::TrustedMatch => RustDeskRelayVerdictCode::TrustedMatch,
            Self::NoTenantRelayConfigured => RustDeskRelayVerdictCode::NoTenantRelayConfigured,
            Self::ObservationMissing => RustDeskRelayVerdictCode::ObservationMissing,
            Self::ObservationStale => RustDeskRelayVerdictCode::ObservationStale,
            Self::RelayUnknown { .. } => RustDeskRelayVerdictCode::RelayUnknown,
            Self::HostMismatch => RustDeskRelayVerdictCode::HostMismatch,
            Self::PortMismatch => RustDeskRelayVerdictCode::PortMismatch,
            Self::KeyMismatch => RustDeskRelayVerdictCode::KeyMismatch,
        }
    }

    /// Returns `true` strictly for [`Self::TrustedMatch`] (`AL-44.3`).
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::TrustedMatch)
    }
}

/// Evaluates whether an endpoint's observed RustDesk relay configuration matches the tenant's configured
/// relay identity (`D-19`, `AL-44`, reused directly by `P4.1a`).
///
/// Server callers pass server `received_at_ms` as `observed_at_ms` and [`RUSTDESK_RELAY_STALE_AFTER_MS`]
/// as `stale_after_ms`. Fails closed on every missing, stale, unknown, unconfigured, ambiguous, unreadable,
/// parse-error, or mismatched field.
#[must_use]
pub fn evaluate_rustdesk_relay_identity(
    expected: Option<&RustDeskRelayConfig>,
    observed: Option<&ObservedRustDeskState>,
    observed_at_ms: Option<u64>,
    now_ms: u64,
    stale_after_ms: u64,
) -> RustDeskRelayVerdict {
    let Some(expected) = expected else {
        return RustDeskRelayVerdict::NoTenantRelayConfigured;
    };
    if expected.validate_canonical().is_err() {
        return RustDeskRelayVerdict::NoTenantRelayConfigured;
    }
    let Some(observed) = observed else {
        return RustDeskRelayVerdict::ObservationMissing;
    };
    let Some(obs_ms) = observed_at_ms else {
        return RustDeskRelayVerdict::ObservationStale;
    };
    if !(MIN_MONITOR_WINDOW_MS..=MAX_MONITOR_WINDOW_MS).contains(&stale_after_ms) {
        return RustDeskRelayVerdict::ObservationStale;
    }
    if !is_observation_fresh(obs_ms, now_ms, stale_after_ms) {
        return RustDeskRelayVerdict::ObservationStale;
    }
    if observed.status != RustDeskObservationStatus::Configured {
        return RustDeskRelayVerdict::RelayUnknown { status: observed.status };
    }
    let (Some(obs_host), Some(obs_port), Some(obs_key)) =
        (observed.server_host.as_deref(), observed.server_port, observed.public_key.as_deref())
    else {
        return RustDeskRelayVerdict::RelayUnknown { status: RustDeskObservationStatus::ParseError };
    };
    if !is_canonical_rustdesk_host(obs_host) || obs_port == 0 || !validate_rustdesk_public_key(obs_key) {
        return RustDeskRelayVerdict::RelayUnknown { status: RustDeskObservationStatus::ParseError };
    }
    if let Some(relay_host) = observed.relay_host.as_deref() {
        if !is_canonical_rustdesk_host(relay_host) {
            return RustDeskRelayVerdict::RelayUnknown { status: RustDeskObservationStatus::ParseError };
        }
        if relay_host != expected.host {
            return RustDeskRelayVerdict::HostMismatch;
        }
    }
    if obs_host != expected.host {
        return RustDeskRelayVerdict::HostMismatch;
    }
    if obs_port != expected.port {
        return RustDeskRelayVerdict::PortMismatch;
    }
    if obs_key != expected.public_key {
        return RustDeskRelayVerdict::KeyMismatch;
    }
    RustDeskRelayVerdict::TrustedMatch
}

/// Returns `true` when `observed_at_ms` is within the staleness horizon and future-skew tolerance of `now_ms`
/// (`AL-43.3`, `AL-44.1`, `MT-273`).
#[must_use]
pub const fn is_observation_fresh(observed_at_ms: u64, now_ms: u64, stale_after_ms: u64) -> bool {
    if observed_at_ms > now_ms.saturating_add(OBSERVATION_FUTURE_SKEW_TOLERANCE_MS) {
        return false;
    }
    if observed_at_ms <= now_ms && now_ms.saturating_sub(observed_at_ms) >= stale_after_ms {
        return false;
    }
    true
}

// ---------------------------------------------------------------------------------------------------------
// Independent 3-source matching engine and monitor evaluator (AL-43)
// ---------------------------------------------------------------------------------------------------------

/// One of the three independent evidence sources for `unapproved_remote_access` (`P2.6`, `AL-43`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RemoteAccessEvidenceSource {
    /// `inventory.software` (`SoftwarePackage.name`).
    InstalledSoftware,
    /// `remote_access.report` (`ObservedProcesses.executables`).
    RunningProcesses,
    /// `inventory.services` (`ServiceInfo.{name, display_name, executable_path}`).
    Services,
}

impl RemoteAccessEvidenceSource {
    /// Wire and alert-detail string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InstalledSoftware => "installed_software",
            Self::RunningProcesses => "running_processes",
            Self::Services => "services",
        }
    }

    /// Parses an evidence source name from `detail["tracked_sources"]`.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "installed_software" => Some(Self::InstalledSoftware),
            "running_processes" => Some(Self::RunningProcesses),
            "services" => Some(Self::Services),
            _ => None,
        }
    }
}

/// One matched piece of endpoint evidence for a catalog product.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct RemoteAccessEvidenceHit {
    /// Catalog product identifier.
    pub product_id: &'static str,
    /// Which evidence source produced this hit.
    pub source: RemoteAccessEvidenceSource,
    /// Raw matched endpoint value (package name, service name, or executable basename).
    pub value: String,
}

fn matches_word_delimited_prefix(normalized: &str, prefix: &str) -> bool {
    let Some(rest) = normalized.strip_prefix(prefix) else {
        return false;
    };
    match rest.as_bytes().first().copied() {
        None => true,
        Some(b' ' | b'-' | b'_' | b'(' | b'/' | b':' | b'.') => true,
        Some(_) => false,
    }
}

/// Evaluates `installed_software` packages against the dated remote-access catalog (`AL-43.1`).
#[must_use]
pub fn match_installed_software(packages: &[SoftwarePackage]) -> Vec<RemoteAccessEvidenceHit> {
    let mut hits = BTreeSet::new();
    for pkg in packages {
        let normalized = pkg.name.trim().to_ascii_lowercase();
        if normalized.is_empty() {
            continue;
        }
        for spec in REMOTE_ACCESS_CATALOG {
            let matched = spec.software_exact.contains(&normalized.as_str())
                || spec.software_prefix.iter().any(|p| matches_word_delimited_prefix(&normalized, p))
                || spec.software_contains.iter().any(|sub| normalized.contains(sub));
            if matched {
                hits.insert(RemoteAccessEvidenceHit {
                    product_id: spec.product_id,
                    source: RemoteAccessEvidenceSource::InstalledSoftware,
                    value: pkg.name.clone(),
                });
            }
        }
    }
    hits.into_iter().collect()
}

/// Evaluates `services` against the dated remote-access catalog (`AL-43.1`).
///
/// Matches `ServiceInfo.name`, `ServiceInfo.display_name` (exact or raw ASCII `starts_with` prefix),
/// and the executable basename extracted from `ServiceInfo.executable_path`. Any registered service
/// matches regardless of current `ServiceState`.
#[must_use]
pub fn match_services(services: &[ServiceInfo]) -> Vec<RemoteAccessEvidenceHit> {
    let mut hits = BTreeSet::new();
    for svc in services {
        let name_norm = svc.name.trim().to_ascii_lowercase();
        let display_norm = svc.display_name.trim().to_ascii_lowercase();
        let exe_base = svc.executable_path.as_deref().and_then(sanitize_process_executable);

        for spec in REMOTE_ACCESS_CATALOG {
            let name_match = !name_norm.is_empty()
                && (spec.service_exact.contains(&name_norm.as_str())
                    || spec.service_prefix.iter().any(|p| name_norm.starts_with(p)));
            let display_match = !display_norm.is_empty()
                && (spec.service_exact.contains(&display_norm.as_str())
                    || spec.service_prefix.iter().any(|p| display_norm.starts_with(p)));
            let exe_match = exe_base.as_deref().is_some_and(|exe| spec.process_executables.contains(&exe));

            if name_match || display_match || exe_match {
                hits.insert(RemoteAccessEvidenceHit {
                    product_id: spec.product_id,
                    source: RemoteAccessEvidenceSource::Services,
                    value: svc.name.clone(),
                });
            }
        }
    }
    hits.into_iter().collect()
}

/// Evaluates `running_processes` executable basenames against the dated remote-access catalog (`AL-43.1`).
#[must_use]
pub fn match_running_processes(executables: &[String]) -> Vec<RemoteAccessEvidenceHit> {
    let mut hits = BTreeSet::new();
    for raw_exe in executables {
        let Some(exe) = sanitize_process_executable(raw_exe) else {
            continue;
        };
        for spec in REMOTE_ACCESS_CATALOG {
            if spec.process_executables.contains(&exe.as_str()) {
                hits.insert(RemoteAccessEvidenceHit {
                    product_id: spec.product_id,
                    source: RemoteAccessEvidenceSource::RunningProcesses,
                    value: exe.clone(),
                });
            }
        }
    }
    hits.into_iter().collect()
}

/// Extracts sticky `tracked_sources` from `monitor_states.last_detail` **only when an incident is
/// currently active (`active_alert_open == true`)** (`AL-43.3`).
#[must_use]
pub fn extract_tracked_sources(
    active_alert_open: bool,
    last_detail: Option<&BTreeMap<String, Value>>,
) -> BTreeSet<RemoteAccessEvidenceSource> {
    let mut out = BTreeSet::new();
    if !active_alert_open {
        return out;
    }
    let Some(detail) = last_detail else {
        return out;
    };
    let Some(Value::Array(items)) = detail.get("tracked_sources").or_else(|| detail.get("evidence_sources")) else {
        return out;
    };
    for item in items {
        if let Value::Str(s) = item
            && let Some(src) = RemoteAccessEvidenceSource::parse(s)
        {
            out.insert(src);
        }
    }
    out
}

/// Pure input bundle for [`evaluate_unapproved_remote_access`] (`AL-43`, `AL-44`).
#[derive(Debug, Clone, Copy)]
pub struct RemoteAccessMonitorInput<'a> {
    /// Device being evaluated.
    pub device_id: &'a Id,
    /// Server wall clock in milliseconds since Unix epoch.
    pub now_ms: u64,
    /// Tenant's explicitly allowlisted catalog `product_id`s.
    pub allowed_products: &'a [String],
    /// Tenant's configured RustDesk relay identity (`D-19`), if any.
    pub tenant_rustdesk_relay: Option<&'a RustDeskRelayConfig>,
    /// Latest `inventory.software` observation and its server `received_at_ms`.
    pub installed_software: Option<(&'a Observed<Vec<SoftwarePackage>>, u64)>,
    /// Latest `inventory.services` observation and its server `received_at_ms`.
    pub services: Option<(&'a Observed<Vec<ServiceInfo>>, u64)>,
    /// Latest `remote_access.report` running-process observation and its server `received_at_ms`.
    pub running_processes: Option<(&'a ObservedProcesses, u64)>,
    /// Latest `remote_access.report` RustDesk relay observation and its server `received_at_ms`.
    pub rustdesk: Option<(&'a ObservedRustDeskState, u64)>,
    /// Sticky tracked sources from the currently active incident (`extract_tracked_sources`).
    pub previously_tracked_sources: &'a BTreeSet<RemoteAccessEvidenceSource>,
}

fn format_evidence_string(source: RemoteAccessEvidenceSource, raw_value: &str) -> String {
    let cleaned: String = raw_value.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    let value = if trimmed.is_empty() { "(unnamed)" } else { trimmed };
    let full = format!("{}: {value}", source.as_str());
    if full.len() <= UNAPPROVED_REMOTE_ACCESS_EVIDENCE_MAX_BYTES {
        return full;
    }
    let mut end = UNAPPROVED_REMOTE_ACCESS_EVIDENCE_MAX_BYTES.saturating_sub(3);
    while end > 0 && !full.is_char_boundary(end) {
        end -= 1;
    }
    let mut truncated = full[..end].trim_end().to_owned();
    truncated.push_str("...");
    truncated
}

/// What a RustDesk that is there counts as (`AL-46`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RustDeskStanding {
    Approved,
    /// Its relay is not the tenant's own.
    WrongRelay,
    /// The tenant has named no relay and does not allow it.
    NotAllowed,
    /// Nobody has seen lately which relay it uses, or it could not be told.
    NotConfirmed,
}

impl RustDeskStanding {
    /// The word for it in an alert.
    const fn reason(self) -> &'static str {
        match self {
            Self::WrongRelay => "wrong_relay",
            Self::NotConfirmed => "relay_not_confirmed",
            Self::Approved | Self::NotAllowed => "not_allowed",
        }
    }
}

/// Whoever has named a relay means it, also for a RustDesk that is on the list of allowed products.
const fn rustdesk_standing(is_allowed: bool, verdict: RustDeskRelayVerdict) -> RustDeskStanding {
    match verdict {
        RustDeskRelayVerdict::TrustedMatch => RustDeskStanding::Approved,
        RustDeskRelayVerdict::NoTenantRelayConfigured if is_allowed => RustDeskStanding::Approved,
        RustDeskRelayVerdict::NoTenantRelayConfigured => RustDeskStanding::NotAllowed,
        RustDeskRelayVerdict::ObservationMissing
        | RustDeskRelayVerdict::ObservationStale
        | RustDeskRelayVerdict::RelayUnknown { .. } => RustDeskStanding::NotConfirmed,
        _ => RustDeskStanding::WrongRelay,
    }
}

/// Evaluates all three independent evidence sources (`installed_software`, `services`, `running_processes`),
/// the tenant allowlist, and `D-19`'s RustDesk relay identity check (`AL-43`, `AL-44`, `AL-46`).
///
/// Returns `(dedup_key, MonitorEval)`.
#[must_use]
pub fn evaluate_unapproved_remote_access(input: &RemoteAccessMonitorInput<'_>) -> (String, MonitorEval) {
    let dedup_key = format!("unapproved_remote_access:{}", input.device_id);
    let allowlist: BTreeSet<&str> = input.allowed_products.iter().map(String::as_str).collect();

    let mut fresh_ok_sources = BTreeSet::new();
    let mut all_hits: Vec<RemoteAccessEvidenceHit> = Vec::new();

    // 1. Freshness-filter each evidence source strictly BEFORE matching (`AL-43.3`).
    if let Some((sw_obs, received_at_ms)) = input.installed_software
        && is_observation_fresh(received_at_ms, input.now_ms, INVENTORY_STALE_AFTER_MS)
    {
        if sw_obs.status == ObservationStatus::Ok {
            fresh_ok_sources.insert(RemoteAccessEvidenceSource::InstalledSoftware);
        }
        if matches!(sw_obs.status, ObservationStatus::Ok | ObservationStatus::Partial)
            && let Some(packages) = sw_obs.value.as_deref()
        {
            all_hits.extend(match_installed_software(packages));
        }
    }

    if let Some((svc_obs, received_at_ms)) = input.services
        && is_observation_fresh(received_at_ms, input.now_ms, INVENTORY_STALE_AFTER_MS)
    {
        if svc_obs.status == ObservationStatus::Ok {
            fresh_ok_sources.insert(RemoteAccessEvidenceSource::Services);
        }
        if matches!(svc_obs.status, ObservationStatus::Ok | ObservationStatus::Partial)
            && let Some(services) = svc_obs.value.as_deref()
        {
            all_hits.extend(match_services(services));
        }
    }

    if let Some((proc_obs, received_at_ms)) = input.running_processes
        && is_observation_fresh(received_at_ms, input.now_ms, REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS)
    {
        if proc_obs.status == ObservationStatus::Ok {
            fresh_ok_sources.insert(RemoteAccessEvidenceSource::RunningProcesses);
        }
        if matches!(proc_obs.status, ObservationStatus::Ok | ObservationStatus::Partial) {
            all_hits.extend(match_running_processes(&proc_obs.executables));
        }
    }

    // 2. Evaluate RustDesk relay identity once (`AL-44`).
    let rustdesk_verdict = evaluate_rustdesk_relay_identity(
        input.tenant_rustdesk_relay,
        input.rustdesk.map(|(obs, _)| obs),
        input.rustdesk.map(|(_, ts)| ts),
        input.now_ms,
        RUSTDESK_RELAY_STALE_AFTER_MS,
    );

    // 3. Filter hits against tenant allowlist and RustDesk D-19 default exception (`AL-43.2`).
    let mut by_product: BTreeMap<&'static str, (BTreeSet<RemoteAccessEvidenceSource>, BTreeSet<String>)> =
        BTreeMap::new();
    let mut current_triggering_sources = BTreeSet::new();
    let rustdesk = rustdesk_standing(allowlist.contains(RUSTDESK_PRODUCT_ID), rustdesk_verdict);

    for hit in all_hits {
        if hit.product_id == RUSTDESK_PRODUCT_ID {
            if rustdesk == RustDeskStanding::Approved {
                continue;
            }
        } else if allowlist.contains(hit.product_id) {
            continue;
        }
        current_triggering_sources.insert(hit.source);
        let entry = by_product.entry(hit.product_id).or_default();
        entry.0.insert(hit.source);
        entry.1.insert(format_evidence_string(hit.source, &hit.value));
    }

    // 4. Fail-closed resolution logic (`AL-43.3`).
    if by_product.is_empty() {
        let any_unverified_previous =
            input.previously_tracked_sources.iter().any(|src| !fresh_ok_sources.contains(src));
        if any_unverified_previous || fresh_ok_sources.is_empty() {
            return (dedup_key, MonitorEval::NoOpinion);
        }
        return (dedup_key, MonitorEval::Healthy);
    }

    // Sticky tracked_sources: never drop a previously triggering source until observed fresh + Ok (`AL-43.3`).
    let mut tracked_sources = current_triggering_sources.clone();
    for &prev in input.previously_tracked_sources {
        if !fresh_ok_sources.contains(&prev) {
            tracked_sources.insert(prev);
        }
    }

    let unapproved_count = by_product.len();
    let is_only_rustdesk = unapproved_count == 1 && by_product.contains_key(RUSTDESK_PRODUCT_ID);
    let title = match rustdesk {
        RustDeskStanding::WrongRelay if is_only_rustdesk => "RustDesk does not use the tenant's relay".to_owned(),
        RustDeskStanding::NotConfirmed if is_only_rustdesk => "RustDesk's relay could not be confirmed".to_owned(),
        _ if unapproved_count == 1 => "Unapproved remote-access product detected".to_owned(),
        _ => format!("{unapproved_count} unapproved remote-access products detected"),
    };

    let mut products_json = Vec::with_capacity(unapproved_count.min(UNAPPROVED_REMOTE_ACCESS_DETAIL_PRODUCTS_MAX));
    for (product_id, (sources, evidence)) in by_product.into_iter().take(UNAPPROVED_REMOTE_ACCESS_DETAIL_PRODUCTS_MAX) {
        let display_name = find_remote_access_product(product_id).map_or(product_id, |spec| spec.display_name);
        let mut obj = BTreeMap::new();
        obj.insert("product_id".to_owned(), Value::Str(product_id.to_owned()));
        obj.insert("display_name".to_owned(), Value::Str(display_name.to_owned()));
        obj.insert(
            "evidence_sources".to_owned(),
            Value::Array(sources.into_iter().map(|s| Value::Str(s.as_str().to_owned())).collect()),
        );
        obj.insert(
            "evidence".to_owned(),
            Value::Array(
                evidence
                    .into_iter()
                    .take(UNAPPROVED_REMOTE_ACCESS_DETAIL_EVIDENCE_PER_PRODUCT_MAX)
                    .map(Value::Str)
                    .collect(),
            ),
        );
        if product_id == RUSTDESK_PRODUCT_ID {
            obj.insert("reason".to_owned(), Value::Str(rustdesk.reason().to_owned()));
            obj.insert("rustdesk_relay_verdict".to_owned(), Value::Str(rustdesk_verdict.code().as_str().to_owned()));
            if let Some((obs, _)) = input.rustdesk {
                obj.insert("rustdesk_observation_status".to_owned(), Value::Str(obs.status.as_str().to_owned()));
            }
        }
        products_json.push(Value::Object(obj));
    }

    let mut detail = BTreeMap::new();
    detail.insert("catalog_version".to_owned(), Value::Str(REMOTE_ACCESS_CATALOG_VERSION.to_owned()));
    detail.insert(
        "evidence_sources".to_owned(),
        Value::Array(current_triggering_sources.into_iter().map(|s| Value::Str(s.as_str().to_owned())).collect()),
    );
    detail.insert(
        "tracked_sources".to_owned(),
        Value::Array(tracked_sources.into_iter().map(|s| Value::Str(s.as_str().to_owned())).collect()),
    );
    detail
        .insert("unapproved_product_count".to_owned(), Value::Int(i64::try_from(unapproved_count).unwrap_or(i64::MAX)));
    detail.insert("products".to_owned(), Value::Array(products_json));

    (dedup_key, MonitorEval::Failing { severity: AlertSeverity::High, title, detail, owners_digest: None })
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::inventory::{ServiceStartType, ServiceState, SoftwareArch, SoftwareScope, SoftwareSource};
    use ownrmm_proto::remote_access::RustDeskConfigSource;

    use super::*;

    const NOW_MS: u64 = 1_800_000_000_000;

    fn dev_id() -> Id {
        Id::from_bytes([0xaa; 16])
    }

    fn pkg(name: &str) -> SoftwarePackage {
        SoftwarePackage {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            publisher: None,
            install_date_ms: None,
            scope: SoftwareScope::Machine,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::RegistryUninstall,
            account_name: None,
            account_sid: None,
        }
    }

    fn svc(name: &str, display_name: &str, state: ServiceState, exe: Option<&str>) -> ServiceInfo {
        ServiceInfo {
            name: name.to_owned(),
            display_name: display_name.to_owned(),
            state,
            start_type: ServiceStartType::Auto,
            account: None,
            executable_path: exe.map(str::to_owned),
        }
    }

    fn tenant_relay() -> RustDeskRelayConfig {
        RustDeskRelayConfig {
            host: "rustdesk.clinic.example".to_owned(),
            port: 21116,
            public_key: "ClinicPubKey1234567890==".to_owned(),
        }
    }

    fn matching_rustdesk_obs() -> ObservedRustDeskState {
        ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some("rustdesk.clinic.example".to_owned()),
            server_port: Some(21116),
            relay_host: Some("rustdesk.clinic.example".to_owned()),
            public_key: Some("ClinicPubKey1234567890==".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            client_id: Some("987654321".to_owned()),
            service_version: Some("1.3.2".to_owned()),
            service_state: None,
            client_id_problem: None,
        }
    }

    #[test]
    fn catalog_matches_dated_spec_table_and_is_sorted_unique() {
        assert_eq!(REMOTE_ACCESS_CATALOG.len(), 23);
        let mut prev = "";
        for spec in REMOTE_ACCESS_CATALOG {
            assert!(prev < spec.product_id, "catalog must be strictly sorted by product_id: {}", spec.product_id);
            prev = spec.product_id;
            assert!(!spec.display_name.is_empty());
            assert!(
                !spec.software_exact.is_empty()
                    || !spec.software_prefix.is_empty()
                    || !spec.software_contains.is_empty(),
                "product {} must have software matchers",
                spec.product_id
            );
            assert!(
                !spec.service_exact.is_empty() || !spec.service_prefix.is_empty(),
                "product {} must have service matchers",
                spec.product_id
            );
            assert!(!spec.process_executables.is_empty(), "product {} must have process matchers", spec.product_id);
            for exe in spec.process_executables {
                assert!(
                    ownrmm_proto::remote_access::is_valid_process_executable(exe),
                    "catalog executable must be canonical lowercase basename: {exe}"
                );
            }
        }

        // Verify exact 1-to-1 sync with docs/spec/remote-access-catalog.md.
        let doc = include_str!("../../../docs/spec/remote-access-catalog.md");
        assert!(doc.contains(&format!("`{REMOTE_ACCESS_CATALOG_VERSION}`")));
        let mut doc_ids = Vec::new();
        for line in doc.lines() {
            if let Some(rest) = line.strip_prefix("| `")
                && let Some((id, _)) = rest.split_once("` |")
                && id != "product_id"
            {
                doc_ids.push(id);
            }
        }
        let code_ids: Vec<&str> = REMOTE_ACCESS_CATALOG.iter().map(|s| s.product_id).collect();
        assert_eq!(doc_ids, code_ids, "docs/spec/remote-access-catalog.md and REMOTE_ACCESS_CATALOG must match");
    }

    #[test]
    fn al_43_each_evidence_source_detects_independently_and_recovers_cleanly() {
        let device = dev_id();
        let empty_tracked = BTreeSet::new();

        // 1. Installed software ONLY.
        let sw_only = Observed::ok(vec![pkg("AnyDesk 8.0.10")]);
        let (key, eval) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&sw_only, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &empty_tracked,
        });
        assert_eq!(key, format!("unapproved_remote_access:{device}"));
        match eval {
            MonitorEval::Failing { severity, title, detail, .. } => {
                assert_eq!(severity, AlertSeverity::High);
                assert_eq!(title, "Unapproved remote-access product detected");
                assert_eq!(
                    detail.get("evidence_sources"),
                    Some(&Value::Array(vec![Value::Str("installed_software".to_owned())]))
                );
            }
            other => panic!("expected Failing, got {other:?}"),
        }

        // 2. Services ONLY (including stopped service and concatenated service name like GoToResolveUnattended).
        let svc_only = Observed::ok(vec![svc(
            "GoToResolveUnattended",
            "GoTo Resolve Unattended",
            ServiceState::Stopped,
            Some(r#""C:\Program Files\GoTo Resolve\GoToResolveUnattended.exe""#),
        )]);
        let (_, eval) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: None,
            services: Some((&svc_only, NOW_MS)),
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &empty_tracked,
        });
        match eval {
            MonitorEval::Failing { severity, detail, .. } => {
                assert_eq!(severity, AlertSeverity::High);
                assert_eq!(
                    detail.get("evidence_sources"),
                    Some(&Value::Array(vec![Value::Str("services".to_owned())]))
                );
            }
            other => panic!("expected Failing, got {other:?}"),
        }

        // 3. Running processes ONLY (portable executable with no install or service).
        let proc_only = ObservedProcesses {
            status: ObservationStatus::Ok,
            executables: vec!["explorer.exe".to_owned(), "teamviewer.exe".to_owned()],
        };
        let (_, eval) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: None,
            services: None,
            running_processes: Some((&proc_only, NOW_MS)),
            rustdesk: None,
            previously_tracked_sources: &empty_tracked,
        });
        match eval {
            MonitorEval::Failing { severity, detail, .. } => {
                assert_eq!(severity, AlertSeverity::High);
                assert_eq!(
                    detail.get("evidence_sources"),
                    Some(&Value::Array(vec![Value::Str("running_processes".to_owned())]))
                );
            }
            other => panic!("expected Failing, got {other:?}"),
        }

        // Allowlisting `teamviewer` turns that exact running-process observation Healthy.
        let (_, eval_allowed) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &["teamviewer".to_owned()],
            tenant_rustdesk_relay: None,
            installed_software: None,
            services: None,
            running_processes: Some((&proc_only, NOW_MS)),
            rustdesk: None,
            previously_tracked_sources: &BTreeSet::from([RemoteAccessEvidenceSource::RunningProcesses]),
        });
        assert_eq!(eval_allowed, MonitorEval::Healthy);
    }

    #[test]
    fn al_44_rustdesk_relay_identity_never_fails_open() {
        let relay = tenant_relay();
        let obs = matching_rustdesk_obs();

        // Exact fresh match -> TrustedMatch.
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&obs),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS
            ),
            RustDeskRelayVerdict::TrustedMatch
        );
        assert!(RustDeskRelayVerdict::TrustedMatch.is_trusted());

        // No tenant relay configured -> NOT trusted.
        assert_eq!(
            evaluate_rustdesk_relay_identity(None, Some(&obs), Some(NOW_MS), NOW_MS, RUSTDESK_RELAY_STALE_AFTER_MS),
            RustDeskRelayVerdict::NoTenantRelayConfigured
        );

        // Missing observation -> NOT trusted.
        assert_eq!(
            evaluate_rustdesk_relay_identity(Some(&relay), None, Some(NOW_MS), NOW_MS, RUSTDESK_RELAY_STALE_AFTER_MS),
            RustDeskRelayVerdict::ObservationMissing
        );

        // Stale at exact boundary (`stale_after_ms`) -> NOT trusted; 1 ms fresher -> TrustedMatch.
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&obs),
                Some(NOW_MS - RUSTDESK_RELAY_STALE_AFTER_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS,
            ),
            RustDeskRelayVerdict::ObservationStale
        );
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&obs),
                Some(NOW_MS - RUSTDESK_RELAY_STALE_AFTER_MS + 1),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS,
            ),
            RustDeskRelayVerdict::TrustedMatch
        );

        // Host mismatch, explicit relay_host mismatch, port mismatch, key mismatch -> NOT trusted.
        let mut wrong_host = obs.clone();
        wrong_host.server_host = Some("evil.example".to_owned());
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&wrong_host),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS
            ),
            RustDeskRelayVerdict::HostMismatch
        );

        let mut wrong_relay = obs.clone();
        wrong_relay.relay_host = Some("attacker.example".to_owned());
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&wrong_relay),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS
            ),
            RustDeskRelayVerdict::HostMismatch
        );

        let mut wrong_port = obs.clone();
        wrong_port.server_port = Some(21120);
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&wrong_port),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS
            ),
            RustDeskRelayVerdict::PortMismatch
        );

        let mut wrong_key = obs.clone();
        wrong_key.public_key = Some("DifferentKey999=".to_owned());
        assert_eq!(
            evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&wrong_key),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS
            ),
            RustDeskRelayVerdict::KeyMismatch
        );

        // Every non-Configured status -> RelayUnknown (NOT trusted).
        for status in [
            RustDeskObservationStatus::NotInstalled,
            RustDeskObservationStatus::Unconfigured,
            RustDeskObservationStatus::Ambiguous,
            RustDeskObservationStatus::Unreadable,
            RustDeskObservationStatus::ParseError,
            RustDeskObservationStatus::Unavailable,
        ] {
            let unknown_obs = ObservedRustDeskState {
                status,
                server_host: None,
                server_port: None,
                relay_host: None,
                public_key: None,
                config_source: None,
                client_id: None,
                service_version: None,
                service_state: None,
                client_id_problem: None,
            };
            let verdict = evaluate_rustdesk_relay_identity(
                Some(&relay),
                Some(&unknown_obs),
                Some(NOW_MS),
                NOW_MS,
                RUSTDESK_RELAY_STALE_AFTER_MS,
            );
            assert_eq!(verdict, RustDeskRelayVerdict::RelayUnknown { status });
            assert!(!verdict.is_trusted());
        }
    }

    #[test]
    fn al_43_al_44_rustdesk_default_exception_vs_mismatched_and_unknown_relay() {
        let device = dev_id();
        let relay = tenant_relay();
        let obs_match = matching_rustdesk_obs();
        let sw_rustdesk = Observed::ok(vec![pkg("RustDesk 1.3.2")]);
        let empty = BTreeSet::new();

        // RustDesk with matching tenant relay is allowed by default even with empty allowlist.
        let (_, eval_trusted) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: Some(&relay),
            installed_software: Some((&sw_rustdesk, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: Some((&obs_match, NOW_MS)),
            previously_tracked_sources: &empty,
        });
        assert_eq!(eval_trusted, MonitorEval::Healthy);

        // RustDesk detected in software with NO relay observation -> fails high (observation_missing).
        let (_, eval_unknown) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: Some(&relay),
            installed_software: Some((&sw_rustdesk, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &empty,
        });
        assert!(matches!(eval_unknown, MonitorEval::Failing { severity: AlertSeverity::High, .. }));

        // RustDesk with stale relay observation -> fails high (observation_stale).
        let (_, eval_stale_relay) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: Some(&relay),
            installed_software: Some((&sw_rustdesk, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: Some((&obs_match, NOW_MS - RUSTDESK_RELAY_STALE_AFTER_MS)),
            previously_tracked_sources: &empty,
        });
        assert!(matches!(eval_stale_relay, MonitorEval::Failing { severity: AlertSeverity::High, .. }));
    }

    #[test]
    fn al_43_sticky_tracked_sources_prevents_two_step_false_clear_and_stale_rematch() {
        let device = dev_id();
        let sw_anydesk = Observed::ok(vec![pkg("AnyDesk")]);
        let svc_anydesk = Observed::ok(vec![svc("AnyDesk", "AnyDesk Service", ServiceState::Running, None)]);
        let svc_denied: Observed<Vec<ServiceInfo>> = Observed::access_denied(Some("denied".to_owned()));
        let sw_empty = Observed::ok(vec![]);

        // Step 1: Both installed_software and services trigger.
        let (_, eval1) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&sw_anydesk, NOW_MS)),
            services: Some((&svc_anydesk, NOW_MS)),
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &BTreeSet::new(),
        });
        let detail1 = match eval1 {
            MonitorEval::Failing { detail, .. } => detail,
            other => panic!("expected Failing, got {other:?}"),
        };
        let tracked1 = extract_tracked_sources(true, Some(&detail1));
        assert_eq!(
            tracked1,
            BTreeSet::from([RemoteAccessEvidenceSource::InstalledSoftware, RemoteAccessEvidenceSource::Services])
        );

        // Step 2: services becomes AccessDenied while software still triggers -> tracked_sources MUST retain Services!
        let (_, eval2) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS + 1_000,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&sw_anydesk, NOW_MS + 1_000)),
            services: Some((&svc_denied, NOW_MS + 1_000)),
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &tracked1,
        });
        let detail2 = match eval2 {
            MonitorEval::Failing { detail, .. } => detail,
            other => panic!("expected Failing, got {other:?}"),
        };
        let tracked2 = extract_tracked_sources(true, Some(&detail2));
        assert_eq!(
            tracked2,
            BTreeSet::from([RemoteAccessEvidenceSource::InstalledSoftware, RemoteAccessEvidenceSource::Services])
        );

        // Step 3: software uninstalled while services is STILL AccessDenied -> MUST return NoOpinion, NOT Healthy!
        let (_, eval3) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS + 2_000,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&sw_empty, NOW_MS + 2_000)),
            services: Some((&svc_denied, NOW_MS + 2_000)),
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &tracked2,
        });
        assert_eq!(eval3, MonitorEval::NoOpinion);

        // Stale running_processes observation MUST be excluded before matching AND block false recovery!
        let stale_proc =
            ObservedProcesses { status: ObservationStatus::Ok, executables: vec!["anydesk.exe".to_owned()] };
        let (_, eval_stale) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS + REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&sw_empty, NOW_MS + REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS)),
            services: None,
            running_processes: Some((&stale_proc, NOW_MS)),
            rustdesk: None,
            previously_tracked_sources: &BTreeSet::from([RemoteAccessEvidenceSource::RunningProcesses]),
        });
        assert_eq!(eval_stale, MonitorEval::NoOpinion);
    }

    #[test]
    fn catalog_has_zero_false_positives_on_common_windows_items_and_cross_vnc() {
        let benign_sw = vec![
            pkg("Microsoft Edge"),
            pkg("Tailscale"),
            pkg("WireGuard"),
            pkg("Google Chrome"),
            pkg("Parsec Astronomy Calculator"),
            pkg("Remote Desktop Connection"),
            pkg("RustDesktopWallpaper"),
        ];
        assert!(match_installed_software(&benign_sw).is_empty());

        let benign_svc = vec![
            svc(
                "RemoteAccess",
                "Routing and Remote Access",
                ServiceState::Stopped,
                Some(r#"C:\Windows\System32\svchost.exe"#),
            ),
            svc(
                "TermService",
                "Remote Desktop Services",
                ServiceState::Running,
                Some(r#"C:\Windows\System32\svchost.exe"#),
            ),
            svc(
                "SSUService",
                "Intel System Support Utility",
                ServiceState::Running,
                Some(r#"C:\Program Files\Intel\SSUService.exe"#),
            ),
            svc("Tailscale", "Tailscale", ServiceState::Running, Some(r#"C:\Program Files\Tailscale\tailscaled.exe"#)),
        ];
        assert!(match_services(&benign_svc).is_empty());

        let benign_procs = vec![
            "agent.exe".to_owned(),
            "agentmon.exe".to_owned(),
            "explorer.exe".to_owned(),
            "pservice.exe".to_owned(),
            "simpleservice.exe".to_owned(),
            "srservice.exe".to_owned(),
            "ssuservice.exe".to_owned(),
            "tailscaled.exe".to_owned(),
            "vncviewer.exe".to_owned(),
            "winvnc.exe".to_owned(),
            "zaservice.exe".to_owned(),
        ];
        assert!(match_running_processes(&benign_procs).is_empty());
    }

    #[test]
    fn mt_145_validate_allowed_products_rejects_unknown_uppercase_and_duplicates() {
        assert_eq!(
            validate_allowed_remote_access_products(&["teamviewer".to_owned(), "anydesk".to_owned()]),
            Ok(vec!["anydesk".to_owned(), "teamviewer".to_owned()])
        );
        assert!(validate_allowed_remote_access_products(&["AnyDesk".to_owned()]).is_err());
        assert!(validate_allowed_remote_access_products(&["unknown_tool".to_owned()]).is_err());
        assert!(validate_allowed_remote_access_products(&["anydesk".to_owned(), "anydesk".to_owned()]).is_err());
    }

    /// How a PC with a RustDesk in its list of software is judged. `observed` has its age.
    fn judge(
        allowed: &[&str],
        relay: Option<&RustDeskRelayConfig>,
        observed: Option<(&ObservedRustDeskState, u64)>,
        tracked: &[RemoteAccessEvidenceSource],
    ) -> MonitorEval {
        let allowed: Vec<String> = allowed.iter().map(|id| (*id).to_owned()).collect();
        let software = Observed::ok(vec![pkg("RustDesk")]);
        evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &dev_id(),
            now_ms: NOW_MS,
            allowed_products: &allowed,
            tenant_rustdesk_relay: relay,
            installed_software: Some((&software, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: observed.map(|(state, age_ms)| (state, NOW_MS - age_ms)),
            previously_tracked_sources: &tracked.iter().copied().collect(),
        })
        .1
    }

    #[test]
    fn al_46_the_tenants_own_relay_binds_a_rustdesk_that_is_allowed_as_well() {
        let (relay, right) = (tenant_relay(), matching_rustdesk_obs());
        let text = |text: &str| Some(text.to_owned());
        let other_server = ObservedRustDeskState { server_host: text("other.example"), ..right.clone() };
        let other_relay = ObservedRustDeskState { relay_host: text("other.example"), ..right.clone() };
        let other_port = ObservedRustDeskState { server_port: Some(21216), ..right.clone() };
        let other_key = ObservedRustDeskState { public_key: text("AnotherPubKey1234567890="), ..right.clone() };
        let says = |eval: &MonitorEval| match eval {
            MonitorEval::Failing { title, detail, severity, .. } => {
                assert_eq!(*severity, AlertSeverity::High);
                let detail =
                    String::from_utf8(ownrmm_proto::json::to_canonical(&Value::Object(detail.clone()))).unwrap();
                format!("{title} {detail}")
            }
            other => panic!("{other:?}"),
        };
        for allowed in [&[][..], &["rustdesk"][..]] {
            assert_eq!(judge(allowed, Some(&relay), Some((&right, 0)), &[]), MonitorEval::Healthy, "{allowed:?}");
            for (wrong, code) in [
                (&other_server, "host_mismatch"),
                (&other_relay, "host_mismatch"),
                (&other_port, "port_mismatch"),
                (&other_key, "key_mismatch"),
            ] {
                let said = says(&judge(allowed, Some(&relay), Some((wrong, 0)), &[]));
                assert!(said.starts_with("RustDesk does not use the tenant's relay "), "{said}");
                assert!(said.contains(code) && said.contains(r#""reason":"wrong_relay""#), "{said}");
            }
            // An identity that nobody knows is never accepted, whatever the reason.
            for status in [
                RustDeskObservationStatus::NotInstalled,
                RustDeskObservationStatus::Unconfigured,
                RustDeskObservationStatus::Ambiguous,
                RustDeskObservationStatus::Unreadable,
                RustDeskObservationStatus::ParseError,
                RustDeskObservationStatus::Unavailable,
            ] {
                let unknown = ObservedRustDeskState::bare(status, None);
                let said = says(&judge(allowed, Some(&relay), Some((&unknown, 0)), &[]));
                assert!(said.starts_with("RustDesk's relay could not be confirmed "), "{said}");
                assert!(said.contains("relay_unknown") && said.contains(r#""reason":"relay_not_confirmed""#), "{said}");
            }
        }

        // Without a relay of the tenant's the list decides alone, as before.
        assert_eq!(judge(&["rustdesk"], None, Some((&other_server, 0)), &[]), MonitorEval::Healthy);
        let said = says(&judge(&[], None, Some((&right, 0)), &[]));
        assert!(
            said.starts_with("Unapproved remote-access product detected ") && said.contains("not_allowed"),
            "{said}"
        );
    }

    #[test]
    fn al_46_an_old_observation_or_none_confirms_nothing_also_for_an_allowed_rustdesk() {
        let (relay, right) = (tenant_relay(), matching_rustdesk_obs());
        for allowed in [&[][..], &["rustdesk"][..]] {
            for old in [None, Some((&right, RUSTDESK_RELAY_STALE_AFTER_MS))] {
                let MonitorEval::Failing { title, .. } = judge(allowed, Some(&relay), old, &[]) else {
                    panic!("{old:?}")
                };
                assert_eq!(title, "RustDesk's relay could not be confirmed");
            }
            // The last moment at which it counts.
            let fresh = Some((&right, RUSTDESK_RELAY_STALE_AFTER_MS - 1));
            assert_eq!(judge(allowed, Some(&relay), fresh, &[]), MonitorEval::Healthy);
        }
    }

    #[test]
    fn al_46_what_a_rustdesk_that_is_gone_left_behind_is_no_rustdesk() {
        let left = ObservedRustDeskState { server_host: Some("other.example".to_owned()), ..matching_rustdesk_obs() };
        let nothing = Observed::ok(Vec::new());
        let (_, eval) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &dev_id(),
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: Some(&tenant_relay()),
            installed_software: Some((&nothing, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: Some((&left, NOW_MS)),
            previously_tracked_sources: &BTreeSet::new(),
        });
        assert_eq!(eval, MonitorEval::Healthy);
    }

    #[test]
    fn al_43_installed_software_sole_source_partial_keeps_open_and_alerts_on_readable_hits() {
        let device = dev_id();
        let tracked = BTreeSet::from([RemoteAccessEvidenceSource::InstalledSoftware]);

        // 1. Sole tracked source `installed_software` transitions to `Partial` with clean readable packages ->
        // MUST return `NoOpinion` (keeps alert open), never `Healthy`.
        let partial_clean = Observed::partial(vec![pkg("Mozilla Firefox")], Some("1 Uninstall subkey denied".into()));
        let (_, eval_partial_clean) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&partial_clean, NOW_MS)),
            services: None,
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &tracked,
        });
        assert_eq!(eval_partial_clean, MonitorEval::NoOpinion);

        // 2. `Partial` software observation containing a readable unapproved hit MUST still return `Failing`.
        let partial_hit = Observed::partial(
            vec![pkg("Mozilla Firefox"), pkg("TeamViewer 15")],
            Some("1 unloaded profile unreadable".into()),
        );
        let (_, eval_partial_hit) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS + 1_000,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&partial_hit, NOW_MS + 1_000)),
            services: None,
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &tracked,
        });
        match eval_partial_hit {
            MonitorEval::Failing { severity, detail, .. } => {
                assert_eq!(severity, AlertSeverity::High);
                assert_eq!(
                    detail.get("evidence_sources"),
                    Some(&Value::Array(vec![Value::Str("installed_software".to_owned())]))
                );
                assert_eq!(
                    detail.get("tracked_sources"),
                    Some(&Value::Array(vec![Value::Str("installed_software".to_owned())]))
                );
            }
            other => panic!("expected Failing for readable hit in Partial software, got {other:?}"),
        }

        // 3. Subsequent fresh `Ok` clean software inventory resolves to `Healthy`.
        let ok_clean = Observed::ok(vec![pkg("Mozilla Firefox")]);
        let (_, eval_ok_clean) = evaluate_unapproved_remote_access(&RemoteAccessMonitorInput {
            device_id: &device,
            now_ms: NOW_MS + 2_000,
            allowed_products: &[],
            tenant_rustdesk_relay: None,
            installed_software: Some((&ok_clean, NOW_MS + 2_000)),
            services: None,
            running_processes: None,
            rustdesk: None,
            previously_tracked_sources: &tracked,
        });
        assert_eq!(eval_ok_clean, MonitorEval::Healthy);
    }
}
