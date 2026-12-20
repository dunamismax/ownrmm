//! Server- and agent-side applicability evaluation for compiled Defender policies
//! (`docs/spec/multi-tenancy.md`, MT-59, MT-61; `docs/spec/protocol.md`, PR-67, PR-68, PR-93, PR-96, PR-171;
//! `docs/spec/defender-baseline.md`, DF-2, DF-7, DF-11, DF-24, DF-29, DF-48, DF-60).
//!
//! Device capabilities and operating-system facts never enter compilation (`MT-59`). Instead, both the server
//! (from `hello.os` and `hello.capabilities`) and the agent (from the local machine plus `DF-7` WMI parameter
//! discovery) call [`evaluate_defender_applicability`] to decide which settings apply and why others do not.
//! A setting that does not apply is always [`Applicability::NotApplicable`] with a typed reason, never an error.

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::channel::{Capability, OsInfo};
use ownrmm_proto::encoding::{Id, OsFamily};
use ownrmm_proto::policy::{CompiledDefenderSettings, PolicyValue, asr_rule_by_guid};

/// Capability name for Defender's management WMI interface (`PR-67`, `DF-11`).
pub const CAP_DEFENDER_MODERN: &str = "defender_modern";
/// Capability name for Windows Security Center (`PR-67`, `DF-48`).
pub const CAP_SECURITY_CENTER2: &str = "security_center2";

/// ASR rule 3 (WMI event subscription): OS build `>= 18362` on both clients and servers (`DF-24`, §5, §11 item 11).
pub const ASR_RULE_WMI_PERSISTENCE: &str = "e6db77e5-3df2-4cf1-b95a-636979351e5b";
/// ASR rule 17 (Webshell creation for Servers): Windows Server only (`DF-24`, §5).
pub const ASR_RULE_WEBSHELL_SERVER: &str = "a8f5898e-1dc8-49a9-9878-85004b8a61e6";
/// ASR rule 18 (Win32 API calls from Office macros): Windows 10/11 client only (`DF-24`, §5).
pub const ASR_RULE_OFFICE_MACRO_WIN32: &str = "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b";

/// Windows 10 version 1903 build number (`DF-24`, `DF-43`).
pub const WINDOWS_10_1903_BUILD: u32 = 18362;
/// Windows 10 version 1809 / Windows Server 2019 build number (`DF-24`, `DF-43`).
pub const WINDOWS_1809_BUILD: u32 = 17763;
/// WMI `MSFT_MpPreference` parameter name for per-rule ASR exclusion rule GUIDs (`DF-29`, `Q-105`, §11 item 8).
pub const WMI_PARAM_ASR_RULE_EXCLUSIONS_ID: &str = "AttackSurfaceReductionRules_RuleSpecificExclusions_Id";
/// WMI `MSFT_MpPreference` parameter name for per-rule ASR exclusion path lists (`DF-29`, `Q-105`, §11 item 8).
pub const WMI_PARAM_ASR_RULE_EXCLUSIONS: &str = "AttackSurfaceReductionRules_RuleSpecificExclusions";

/// Whether a Windows machine is a client (Windows 10/11) or Windows Server (`DF-24`, `DF-48`, `DF-60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum WindowsRole {
    /// Windows 10 or Windows 11 client edition.
    Client,
    /// Windows Server 2019 or later.
    Server,
}

/// Pure machine profile used to judge setting applicability (`MT-59`, `PR-67`, `DF-2`, `DF-7`, `DF-11`, `DF-24`).
///
/// The server builds this from `hello.os` and `hello.capabilities` via [`Self::from_hello`]. The agent builds
/// the same profile locally and optionally attaches WMI parameter discovery via [`Self::with_wmi_parameters`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceProfile {
    /// Operating system family (`windows`, `macos`, `linux`).
    pub os_family: OsFamily,
    /// Client vs Server when `os_family == OsFamily::Windows`.
    pub windows_role: Option<WindowsRole>,
    /// Numeric Windows OS build (e.g. `17763`, `18362`, `19045`, `26100`), if known.
    pub windows_build: Option<u32>,
    /// Whether `defender_modern` is available (`DF-11`, `PR-67`, `PR-68`).
    pub defender_modern_available: bool,
    /// Optional detail reported when `defender_modern` is unavailable (`DF-11`).
    pub defender_modern_detail: Option<String>,
    /// Whether `security_center2` is available (`DF-48`, `PR-67`, `PR-68`).
    pub security_center2_available: bool,
    /// Defender `MSFT_MpPreference` parameters discovered via WMI (`DF-7`).
    ///
    /// `None` on the server (which has only `hello` capabilities); `Some(set)` on the agent once WMI class
    /// introspection has run.
    pub available_wmi_parameters: Option<BTreeSet<String>>,
    /// Whether a verified local interface for per-rule ASR exclusions is available (`DF-29`, `Q-28`, `Q-105`).
    ///
    /// Defaults to `false` (reporting `not_applicable(no_local_interface)` when WMI parameters are unavailable
    /// or omit `AttackSurfaceReductionRules_RuleSpecificExclusions*`); enabled automatically by
    /// [`Self::with_wmi_parameters`] when runtime `DF-7` introspection confirms both parameters exist.
    pub local_asr_rule_exclusions_supported: bool,
}

impl DeviceProfile {
    /// Constructs a server- or agent-side profile from `hello.os` and `hello.capabilities` (`MT-59`, `PR-67`,
    /// `PR-68`).
    ///
    /// Missing capabilities are treated as unavailable (`PR-68`).
    #[must_use]
    pub fn from_hello(os: &OsInfo, capabilities: &BTreeMap<String, Capability>) -> Self {
        let (windows_role, windows_build) = if os.family == OsFamily::Windows {
            let role = if is_windows_server(os) { WindowsRole::Server } else { WindowsRole::Client };
            (Some(role), parse_windows_build(&os.build))
        } else {
            (None, None)
        };

        let defender_cap = capabilities.get(CAP_DEFENDER_MODERN);
        let defender_modern_available = defender_cap.is_some_and(|cap| cap.available);
        let defender_modern_detail = defender_cap.and_then(|cap| cap.detail.clone());
        let security_center2_available = capabilities.get(CAP_SECURITY_CENTER2).is_some_and(|cap| cap.available);

        Self {
            os_family: os.family,
            windows_role,
            windows_build,
            defender_modern_available,
            defender_modern_detail,
            security_center2_available,
            available_wmi_parameters: None,
            local_asr_rule_exclusions_supported: false,
        }
    }

    /// Attaches agent-side WMI `MSFT_MpPreference` parameter discovery (`DF-7`, `Q-105`).
    ///
    /// Automatically enables [`Self::local_asr_rule_exclusions_supported`] iff both
    /// [`WMI_PARAM_ASR_RULE_EXCLUSIONS_ID`] and [`WMI_PARAM_ASR_RULE_EXCLUSIONS`] are present.
    #[must_use]
    pub fn with_wmi_parameters<I, S>(mut self, parameters: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let set: BTreeSet<String> = parameters.into_iter().map(Into::into).collect();
        self.local_asr_rule_exclusions_supported =
            set.contains(WMI_PARAM_ASR_RULE_EXCLUSIONS_ID) && set.contains(WMI_PARAM_ASR_RULE_EXCLUSIONS);
        self.available_wmi_parameters = Some(set);
        self
    }

    /// Returns whether this machine is governed by Windows Server primary-AV declaration (`DF-48`, `DF-60`):
    /// either a Windows Server, or a Windows client whose Security Center service is unavailable.
    #[must_use]
    pub const fn requires_server_primary_av_declaration(&self) -> bool {
        matches!(self.os_family, OsFamily::Windows)
            && (matches!(self.windows_role, Some(WindowsRole::Server)) || !self.security_center2_available)
    }

    fn has_wmi_parameter(&self, parameter: &str) -> bool {
        match &self.available_wmi_parameters {
            None => true,
            Some(known) => known.contains(parameter),
        }
    }
}

/// Why a policy setting does not apply to a device (`MT-59`, `MT-61`, `DF-2`, `DF-7`, `DF-11`, `DF-24`, `DF-29`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum NotApplicableReason {
    /// Non-Windows operating system (`DF-2`, `PR-67`).
    UnsupportedOs,
    /// `defender_modern` capability is unavailable or absent (`DF-11`, `PR-68`).
    DefenderUnavailable {
        /// Optional agent-reported detail from `hello.capabilities["defender_modern"].detail`.
        detail: Option<String>,
    },
    /// The Windows build is older than this setting/rule requires (e.g. Windows 10 1809 for ASR rule 3, `DF-24`).
    UnsupportedOsVersion,
    /// Setting or rule applies only to Windows Server (`DF-24` rule 17, `DF-60` on a healthy client).
    ServerOnly,
    /// Setting or rule applies only to Windows 10/11 clients (`DF-24` rule 18).
    ClientOnly,
    /// WMI `MSFT_MpPreference` on this machine lacks the required parameter (`DF-7`).
    NoParameter {
        /// The missing Defender parameter name from `defender-baseline.md` §4.
        parameter: &'static str,
    },
    /// No verified local interface exists for this setting in 1.0 (`DF-29`, `Q-28`).
    NoLocalInterface,
    /// Setting, ASR rule GUID, or effective value came from a newer minor schema (`MT-61`, `PR-93`, `PR-171`).
    UnknownSetting,
}

impl NotApplicableReason {
    /// Canonical machine-readable reason code (`DF-7`, `DF-29`, `MT-59`, `MT-61`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::UnsupportedOs => "unsupported_os",
            Self::DefenderUnavailable { .. } => "defender_unavailable",
            Self::UnsupportedOsVersion => "unsupported_os_version",
            Self::ServerOnly => "server_only",
            Self::ClientOnly => "client_only",
            Self::NoParameter { .. } => "no_parameter",
            Self::NoLocalInterface => "no_local_interface",
            Self::UnknownSetting => "unknown_setting",
        }
    }
}

/// Whether one policy setting applies to a device (`MT-59`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum Applicability {
    /// The setting applies on this device.
    Applicable,
    /// The setting does not apply on this device, with the reason; never an error (`MT-59`).
    NotApplicable(NotApplicableReason),
}

impl Applicability {
    /// Returns `true` if the setting applies to this device.
    #[must_use]
    pub const fn is_applicable(&self) -> bool {
        matches!(self, Self::Applicable)
    }

    /// Returns the reason if not applicable.
    #[must_use]
    pub const fn reason(&self) -> Option<&NotApplicableReason> {
        match self {
            Self::Applicable => None,
            Self::NotApplicable(reason) => Some(reason),
        }
    }
}

/// Complete per-setting applicability judgement for a compiled Defender policy (`MT-59`, `PR-96`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderApplicability {
    /// `realtime_protection`.
    pub realtime_protection: Applicability,
    /// `behavior_monitoring`.
    pub behavior_monitoring: Applicability,
    /// `ioav_protection`.
    pub ioav_protection: Applicability,
    /// `script_scanning`.
    pub script_scanning: Applicability,
    /// `network_protection`.
    pub network_protection: Applicability,
    /// `pua_protection`.
    pub pua_protection: Applicability,
    /// `cloud_protection`.
    pub cloud_protection: Applicability,
    /// `block_at_first_sight`.
    pub block_at_first_sight: Applicability,
    /// `sample_submission`.
    pub sample_submission: Applicability,
    /// `cloud_block_level`.
    pub cloud_block_level: Applicability,
    /// `cloud_extended_timeout_s`.
    pub cloud_extended_timeout_s: Applicability,
    /// `asr_rules`, one entry per rule GUID in the compiled document.
    pub asr_rules: BTreeMap<Id, Applicability>,
    /// `asr_exclusions`.
    pub asr_exclusions: Applicability,
    /// `asr_rule_exclusions` (overall setting applicability, `DF-29`).
    pub asr_rule_exclusions_setting: Applicability,
    /// `asr_rule_exclusions`, one entry per rule GUID present in the compiled document (`DF-29`).
    pub asr_rule_exclusions: BTreeMap<Id, Applicability>,
    /// `exclusion_paths`.
    pub exclusion_paths: Applicability,
    /// `exclusion_extensions`.
    pub exclusion_extensions: Applicability,
    /// `exclusion_processes`.
    pub exclusion_processes: Applicability,
    /// `exclusion_ip_addresses`.
    pub exclusion_ip_addresses: Applicability,
    /// `remove_unlisted_exclusions`.
    pub remove_unlisted_exclusions: Applicability,
    /// `server_primary_antivirus`.
    pub server_primary_antivirus: Applicability,
    /// `enforcement_mode` (`DF-64`).
    pub enforcement_mode: Applicability,
    /// `expect_tamper_protection`.
    pub expect_tamper_protection: Applicability,
    /// `signature_max_age_hours`.
    pub signature_max_age_hours: Applicability,
    /// `drift_interval_minutes`.
    pub drift_interval_minutes: Applicability,
    /// Unknown top-level settings from a newer minor schema (`1.x`, `MT-61`, `PR-171`).
    pub unknown_settings: BTreeMap<String, Applicability>,
}

/// Evaluates setting-by-setting applicability of a compiled Defender policy against a [`DeviceProfile`]
/// (`MT-59`, `MT-61`, `PR-93`, `PR-96`, `PR-171`, `DF-2`, `DF-7`, `DF-11`, `DF-24`, `DF-29`, `DF-48`, `DF-60`).
///
/// This function is pure, deterministic, and never returns an error.
#[must_use]
pub fn evaluate_defender_applicability(
    settings: &CompiledDefenderSettings,
    profile: &DeviceProfile,
) -> DefenderApplicability {
    if let Some(family_reason) = family_not_applicable_reason(profile) {
        return all_not_applicable(settings, &family_reason);
    }

    let scalar = |is_known: bool, wmi_param: Option<&'static str>| -> Applicability {
        if !is_known {
            return Applicability::NotApplicable(NotApplicableReason::UnknownSetting);
        }
        if let Some(param) = wmi_param
            && !profile.has_wmi_parameter(param)
        {
            return Applicability::NotApplicable(NotApplicableReason::NoParameter { parameter: param });
        }
        Applicability::Applicable
    };

    let set_param = |wmi_param: &'static str| -> Applicability {
        if !profile.has_wmi_parameter(wmi_param) {
            return Applicability::NotApplicable(NotApplicableReason::NoParameter { parameter: wmi_param });
        }
        Applicability::Applicable
    };

    let mut asr_rules = BTreeMap::new();
    for (guid, entry) in &settings.asr_rules {
        let app = evaluate_asr_rule_applicability(guid, entry.value.as_known().is_some(), profile);
        asr_rules.insert(guid.clone(), app);
    }

    let asr_rule_exclusions_setting = if profile.local_asr_rule_exclusions_supported {
        Applicability::Applicable
    } else {
        Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
    };
    let mut asr_rule_exclusions = BTreeMap::new();
    for guid in settings.asr_rule_exclusions.keys() {
        let app = if asr_rule_by_guid(guid.as_str()).is_none() {
            Applicability::NotApplicable(NotApplicableReason::UnknownSetting)
        } else if !profile.local_asr_rule_exclusions_supported {
            Applicability::NotApplicable(NotApplicableReason::NoLocalInterface)
        } else {
            evaluate_asr_rule_os_applicability(guid, profile)
        };
        asr_rule_exclusions.insert(guid.clone(), app);
    }

    let server_primary_antivirus = if settings.server_primary_antivirus.value.as_known().is_none() {
        Applicability::NotApplicable(NotApplicableReason::UnknownSetting)
    } else if !profile.requires_server_primary_av_declaration() {
        Applicability::NotApplicable(NotApplicableReason::ServerOnly)
    } else {
        Applicability::Applicable
    };

    let mut unknown_settings = BTreeMap::new();
    for key in settings.unknown_settings.keys() {
        unknown_settings.insert(key.clone(), Applicability::NotApplicable(NotApplicableReason::UnknownSetting));
    }

    DefenderApplicability {
        realtime_protection: scalar(
            settings.realtime_protection.value.as_known().is_some(),
            Some("DisableRealtimeMonitoring"),
        ),
        behavior_monitoring: scalar(
            settings.behavior_monitoring.value.as_known().is_some(),
            Some("DisableBehaviorMonitoring"),
        ),
        ioav_protection: scalar(settings.ioav_protection.value.as_known().is_some(), Some("DisableIOAVProtection")),
        script_scanning: scalar(settings.script_scanning.value.as_known().is_some(), Some("DisableScriptScanning")),
        network_protection: scalar(
            settings.network_protection.value.as_known().is_some(),
            Some("EnableNetworkProtection"),
        ),
        pua_protection: scalar(settings.pua_protection.value.as_known().is_some(), Some("PUAProtection")),
        cloud_protection: scalar(settings.cloud_protection.value.as_known().is_some(), Some("MAPSReporting")),
        block_at_first_sight: scalar(
            settings.block_at_first_sight.value.as_known().is_some(),
            Some("DisableBlockAtFirstSeen"),
        ),
        sample_submission: scalar(settings.sample_submission.value.as_known().is_some(), Some("SubmitSamplesConsent")),
        cloud_block_level: scalar(settings.cloud_block_level.value.as_known().is_some(), Some("CloudBlockLevel")),
        cloud_extended_timeout_s: scalar(
            settings.cloud_extended_timeout_s.value.as_known().is_some(),
            Some("CloudExtendedTimeout"),
        ),
        asr_rules,
        asr_exclusions: set_param("AttackSurfaceReductionOnlyExclusions"),
        asr_rule_exclusions_setting,
        asr_rule_exclusions,
        exclusion_paths: set_param("ExclusionPath"),
        exclusion_extensions: set_param("ExclusionExtension"),
        exclusion_processes: set_param("ExclusionProcess"),
        exclusion_ip_addresses: set_param("ExclusionIpAddress"),
        remove_unlisted_exclusions: scalar(settings.remove_unlisted_exclusions.value.as_known().is_some(), None),
        server_primary_antivirus,
        enforcement_mode: scalar(settings.enforcement_mode.value.as_known().is_some(), None),
        expect_tamper_protection: scalar(settings.expect_tamper_protection.value.as_known().is_some(), None),
        signature_max_age_hours: scalar(settings.signature_max_age_hours.value.as_known().is_some(), None),
        drift_interval_minutes: scalar(settings.drift_interval_minutes.value.as_known().is_some(), None),
        unknown_settings,
    }
}

fn family_not_applicable_reason(profile: &DeviceProfile) -> Option<NotApplicableReason> {
    if profile.os_family != OsFamily::Windows {
        return Some(NotApplicableReason::UnsupportedOs);
    }
    if !profile.defender_modern_available {
        return Some(NotApplicableReason::DefenderUnavailable { detail: profile.defender_modern_detail.clone() });
    }
    None
}

fn all_not_applicable(settings: &CompiledDefenderSettings, reason: &NotApplicableReason) -> DefenderApplicability {
    let na = || Applicability::NotApplicable(reason.clone());
    let asr_rules = settings.asr_rules.keys().map(|guid| (guid.clone(), na())).collect();
    let asr_rule_exclusions = settings.asr_rule_exclusions.keys().map(|guid| (guid.clone(), na())).collect();
    let unknown_settings = settings
        .unknown_settings
        .keys()
        .map(|key| (key.clone(), Applicability::NotApplicable(NotApplicableReason::UnknownSetting)))
        .collect();

    DefenderApplicability {
        realtime_protection: na(),
        behavior_monitoring: na(),
        ioav_protection: na(),
        script_scanning: na(),
        network_protection: na(),
        pua_protection: na(),
        cloud_protection: na(),
        block_at_first_sight: na(),
        sample_submission: na(),
        cloud_block_level: na(),
        cloud_extended_timeout_s: na(),
        asr_rules,
        asr_exclusions: na(),
        asr_rule_exclusions_setting: na(),
        asr_rule_exclusions,
        exclusion_paths: na(),
        exclusion_extensions: na(),
        exclusion_processes: na(),
        exclusion_ip_addresses: na(),
        remove_unlisted_exclusions: na(),
        server_primary_antivirus: na(),
        enforcement_mode: na(),
        expect_tamper_protection: na(),
        signature_max_age_hours: na(),
        drift_interval_minutes: na(),
        unknown_settings,
    }
}

fn evaluate_asr_rule_applicability(guid: &Id, value_is_known: bool, profile: &DeviceProfile) -> Applicability {
    if !value_is_known || asr_rule_by_guid(guid.as_str()).is_none() {
        return Applicability::NotApplicable(NotApplicableReason::UnknownSetting);
    }
    if !profile.has_wmi_parameter("AttackSurfaceReductionRules_Ids") {
        return Applicability::NotApplicable(NotApplicableReason::NoParameter {
            parameter: "AttackSurfaceReductionRules_Ids",
        });
    }
    if !profile.has_wmi_parameter("AttackSurfaceReductionRules_Actions") {
        return Applicability::NotApplicable(NotApplicableReason::NoParameter {
            parameter: "AttackSurfaceReductionRules_Actions",
        });
    }
    evaluate_asr_rule_os_applicability(guid, profile)
}

pub(crate) fn evaluate_asr_rule_os_applicability(guid: &Id, profile: &DeviceProfile) -> Applicability {
    match guid.as_str() {
        ASR_RULE_WEBSHELL_SERVER if matches!(profile.windows_role, Some(WindowsRole::Client)) => {
            Applicability::NotApplicable(NotApplicableReason::ServerOnly)
        }
        ASR_RULE_OFFICE_MACRO_WIN32 if matches!(profile.windows_role, Some(WindowsRole::Server)) => {
            Applicability::NotApplicable(NotApplicableReason::ClientOnly)
        }
        ASR_RULE_WMI_PERSISTENCE if profile.windows_build.is_some_and(|build| build < WINDOWS_10_1903_BUILD) => {
            Applicability::NotApplicable(NotApplicableReason::UnsupportedOsVersion)
        }
        _ => Applicability::Applicable,
    }
}

/// Checks whether a [`PolicyValue`] holds a known value; helper for callers inspecting individual settings.
#[must_use]
pub const fn is_known_value<T>(value: &PolicyValue<T>) -> bool {
    value.as_known().is_some()
}

fn is_windows_server(os: &OsInfo) -> bool {
    os.name.to_ascii_lowercase().contains("server") || os.edition.to_ascii_lowercase().contains("server")
}

fn parse_windows_build(build: &str) -> Option<u32> {
    let trimmed = build.trim();
    if trimmed.is_empty() {
        return None;
    }
    // Supports `"26100"`, `"26100.2314"`, and `"10.0.26100.2314"`.
    let parts: Vec<&str> = trimmed.split('.').collect();
    match parts.as_slice() {
        [single] => single.parse::<u32>().ok(),
        [first, ..] if first.len() >= 4 => first.parse::<u32>().ok(),
        [_, _, third, ..] => third.parse::<u32>().ok(),
        _ => None,
    }
}
