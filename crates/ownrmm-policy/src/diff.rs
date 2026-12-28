//! Pure desired-against-actual diff for Defender policies (`docs/spec/defender-baseline.md`,
//! DF-12 to DF-63; `docs/spec/multi-tenancy.md`, MT-59, MT-61; `docs/spec/protocol.md`, PR-93, PR-96).
//!
//! Both the Windows agent (`P2.2` to `P2.4`) and the server's tests share [`diff_defender`] (`DF-52`).
//! Actual machine state and time are passed in as data; this module performs no I/O and reads no clock.

use std::cmp::Ordering;
use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::Clocks;
use ownrmm_proto::policy::{
    AsrRuleMode, CloudBlockLevel, CompiledDefenderSettings, DEFENDER_FAMILY, EnforcementMode, ExclusionKind,
    MergedScalar, MergedSet, PolicyLevel, PolicyValue, ProtectionMode, ProvenanceSource, SampleSubmission,
    ServerPrimaryAntivirus, Toggle, asr_rule_by_guid,
};
pub use ownrmm_proto::policy_report::{ComplianceState, DefenderRunningMode, PolicyOwner};

use crate::applicability::{
    ASR_RULE_WMI_PERSISTENCE, Applicability, DeviceProfile, NotApplicableReason, WINDOWS_10_1903_BUILD, WindowsRole,
    evaluate_asr_rule_os_applicability, evaluate_defender_applicability,
};
use crate::floor::{Floor, SettingName};

/// Minimum Defender platform version required for ASR `warn` mode (`DF-23`).
pub const ASR_WARN_MIN_PLATFORM: (u32, u32, u32, u32) = (4, 18, 2008, 9);
/// Minimum Defender engine version required for ASR `warn` mode (`DF-23`).
pub const ASR_WARN_MIN_ENGINE: (u32, u32, u32, u32) = (1, 1, 17400, 5);
/// Grace period (4 hours in milliseconds) after boot or Defender activation before raising a signature-age alert
/// (`DF-14`).
pub const SIGNATURE_ALERT_GRACE_MS: u64 = 4 * 60 * 60 * 1_000;
/// `ManagedDefenderProductType` value indicating Configuration Manager (`DF-22`, §3).
pub const MANAGED_DEFENDER_CONFIGMGR: u32 = 7;
/// Sentinel string returned by `MSFT_MpPreference` exclusion properties (even to `NT AUTHORITY\SYSTEM`)
/// when `HideExclusionsFromLocalAdmins = 1` (`DF-36`, §11 item 7).
pub const HIDDEN_EXCLUSIONS_SENTINEL: &str = "N/A: Administrators are not allowed to view exclusions";

/// Why the agent deliberately held back from enforcing a setting (`DF-56`, `DF-19`, `DF-22`, `DF-60`, `DF-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotEnforcedReason {
    /// Policy explicitly selects observation-only mode (`enforcement_mode = observe`, `DF-64`, `P6.4`).
    ObservationOnly,
    /// Windows Server (or client without Security Center) has `server_primary_antivirus = undeclared` (`DF-60`).
    ServerAntivirusUndeclared,
    /// `network_protection` came from `builtin` on Windows Server where it is opt-in (`DF-19`).
    ServerOptIn,
    /// ASR rule 3 (WMI event subscription) came from `builtin` on a Configuration Manager device (`DF-22`).
    ConfigurationManager,
}

impl NotEnforcedReason {
    /// Canonical machine-readable reason code.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ObservationOnly => "observation_only",
            Self::ServerAntivirusUndeclared => "server_antivirus_undeclared",
            Self::ServerOptIn => "server_opt_in",
            Self::ConfigurationManager => "configuration_manager",
        }
    }
}

/// Why an exclusion set cannot be audited (`DF-36`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum NotAuditableReason {
    /// Exclusions are hidden from local queries (`DF-36`).
    Hidden,
}

impl NotAuditableReason {
    /// Canonical wire string (`DF-36`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hidden => "hidden",
        }
    }
}

/// Why reading a setting ended in [`ComplianceState::Error`] (`DF-10`, `DF-16`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum SettingErrorReason {
    /// WMI/system read timed out or failed (`DF-10`).
    ReadError(String),
    /// Machine returned a value this baseline does not recognize (`DF-16`); never overwritten.
    UnknownValue(String),
}

impl SettingErrorReason {
    /// Canonical error code (`DF-10`, `DF-16`).
    #[must_use]
    pub const fn code(&self) -> &'static str {
        match self {
            Self::ReadError(_) => "read_error",
            Self::UnknownValue(_) => "unknown_value",
        }
    }
}

/// Structured detail accompanying a [`ComplianceState`] (`DF-56`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ComplianceDetail {
    /// No additional qualifier (e.g. `Compliant`, `Drift`, `DefenderOff`, `Repaired`).
    None,
    /// Paired with [`ComplianceState::NotApplicable`].
    NotApplicable(NotApplicableReason),
    /// Paired with [`ComplianceState::NotEnforced`].
    NotEnforced(NotEnforcedReason),
    /// Paired with [`ComplianceState::ManagedElsewhere`].
    ManagedElsewhere(PolicyOwner),
    /// Paired with [`ComplianceState::NotAuditable`].
    NotAuditable(NotAuditableReason),
    /// Paired with [`ComplianceState::Error`].
    Error(SettingErrorReason),
}

/// Unmet operational dependency reported alongside a setting's state (`DF-18`, `DF-23`, `DF-27`, `DF-56`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum UnmetDependency {
    /// Defender engine is not in `Active` mode (`DF-18`, `DF-27`).
    DefenderNotActive,
    /// `realtime_protection` is not `on` (`DF-18`, `DF-27`).
    RealtimeProtectionOff,
    /// `behavior_monitoring` is not `on` (`DF-18`).
    BehaviorMonitoringOff,
    /// `cloud_protection` is not `on` (`DF-18`, `DF-27`).
    CloudProtectionOff,
    /// `block_at_first_sight` is not `on` (`DF-18`).
    BlockAtFirstSightOff,
    /// `sample_submission` is `never` (`DF-18`).
    SampleSubmissionNever,
    /// ASR `warn` mode requires Defender platform `>= 4.18.2008.9` (`DF-23`).
    WarnRequiresPlatform {
        /// Platform version read from `MSFT_MpComputerStatus`, if any.
        actual: Option<String>,
    },
    /// ASR `warn` mode requires Defender engine `>= 1.1.17400.5` (`DF-23`).
    WarnRequiresEngine {
        /// Engine version read from `MSFT_MpComputerStatus`, if any.
        actual: Option<String>,
    },
}

/// Classifies `MSFT_MpComputerStatus` running mode per `DF-12` (§11 items 5 and 6).
///
/// Matches both Microsoft's documentation strings (`"Passive"`, `"Passive mode"`) and the exact string table
/// emitted by `ProtectionManagement.dll` (`"Normal"`, `"Passive Mode"`, `"SxS Passive Mode"`,
/// `"EDR Block Mode"`, `"Passive Audit Mode"`, `"Not running"`).
#[must_use]
pub fn classify_running_mode(
    am_service_enabled: bool,
    am_running_mode: Option<&str>,
    force_defender_passive_mode: Option<u32>,
) -> DefenderRunningMode {
    if !am_service_enabled {
        return DefenderRunningMode::Off;
    }
    let Some(raw) = am_running_mode.map(str::trim) else {
        return DefenderRunningMode::Off;
    };
    match raw {
        "Normal" => DefenderRunningMode::Active,
        "Passive" | "Passive mode" | "Passive Mode" | "SxS Passive Mode" | "Passive Audit Mode" => {
            DefenderRunningMode::Passive
        }
        "EDR Block Mode" => {
            if force_defender_passive_mode == Some(0) {
                DefenderRunningMode::Active
            } else {
                DefenderRunningMode::Passive
            }
        }
        _ => DefenderRunningMode::Off,
    }
}

/// Returns `true` if a raw WMI exclusion array carries Defender's hidden-exclusions sentinel (`DF-36`, §11 item 7).
///
/// When `HideExclusionsFromLocalAdmins = 1`, `MSFT_MpPreference` returns a 1-element string array containing
/// [`HIDDEN_EXCLUSIONS_SENTINEL`] even to `NT AUTHORITY\SYSTEM` rather than an empty list. Callers should combine
/// this check with a registry check of `HideExclusionsFromLocalAdmins` under both `Policies` and `Policy Manager`
/// for locale-independent detection.
#[must_use]
pub fn is_hidden_exclusion_sentinel(entries: &[String]) -> bool {
    entries.iter().any(|entry| entry.trim().eq_ignore_ascii_case(HIDDEN_EXCLUSIONS_SENTINEL))
}

/// Signature freshness calculated from UTC timestamps (`DF-14`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SignatureAge {
    /// Whole elapsed hours since `AntivirusSignatureLastUpdated`.
    Hours(u64),
    /// `AntivirusSignatureLastUpdated` is null or `AntivirusSignatureAge == 65535`.
    NeverUpdated,
}

/// Computes Defender signature age in whole UTC hours from passed-in timestamps (`DF-14`).
#[must_use]
pub fn compute_signature_age(
    last_updated_utc_ms: Option<i64>,
    now_utc_ms: i64,
    reported_age_days: Option<u32>,
) -> SignatureAge {
    if reported_age_days == Some(65535) {
        return SignatureAge::NeverUpdated;
    }
    let Some(updated_ms) = last_updated_utc_ms else {
        return SignatureAge::NeverUpdated;
    };
    let elapsed_ms = now_utc_ms.saturating_sub(updated_ms);
    if elapsed_ms <= 0 {
        return SignatureAge::Hours(0);
    }
    SignatureAge::Hours((elapsed_ms as u64) / 3_600_000)
}

/// Returns whether a signature-age alert is due (`DF-14`, `DF-15`).
///
/// Alerts when Defender is `Active` or `Passive`, has been active/passive for at least 4 hours since boot or
/// activation, and signatures were either never updated or are strictly older than `max_age_hours`.
#[must_use]
pub const fn signature_age_alert_due(
    age: SignatureAge,
    max_age_hours: u64,
    running_mode: DefenderRunningMode,
    active_or_passive_duration_ms: u64,
) -> bool {
    if matches!(running_mode, DefenderRunningMode::Off) {
        return false;
    }
    if active_or_passive_duration_ms < SIGNATURE_ALERT_GRACE_MS {
        return false;
    }
    match age {
        SignatureAge::NeverUpdated => true,
        SignatureAge::Hours(hours) => hours > max_age_hours,
    }
}

/// Returns whether a Tamper Protection off alert is due (`DF-24`, `DF-43`).
///
/// Built-in `expect_tamper_protection = on` alerts only on Windows client builds `>= 18362` (Windows 10 1903+
/// and Windows 11), never on Windows Server or unknown OS role/build; an explicit tenant/operator override
/// alerts on every Windows version.
#[must_use]
pub const fn tamper_protection_alert_due(
    desired: &MergedScalar<PolicyValue<Toggle>>,
    is_tamper_protected: Option<bool>,
    profile: &DeviceProfile,
) -> bool {
    if !matches!(desired.value, PolicyValue::Known(Toggle::On)) {
        return false;
    }
    if !matches!(is_tamper_protected, Some(false)) {
        return false;
    }
    if matches!(desired.source.level, PolicyLevel::Builtin) {
        let supported_client = matches!(profile.windows_role, Some(WindowsRole::Client))
            && matches!(profile.windows_build, Some(build) if build >= WINDOWS_10_1903_BUILD);
        if !supported_client {
            return false;
        }
    }
    true
}

/// Observed scalar value read from a machine (`DF-10`, `DF-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedSetting<V> {
    /// Cleanly read value.
    Value(V),
    /// Value read from Defender is outside the known baseline (`DF-16`): reported as `error` / `unknown_value`
    /// and never overwritten.
    UnknownValue(String),
    /// Reading the setting failed or timed out (`DF-10`): reported as `error` / `read_error`.
    ReadError(String),
}

impl<V> ObservedSetting<V> {
    /// Returns the clean observed value, if present.
    #[must_use]
    pub const fn as_value(&self) -> Option<&V> {
        match self {
            Self::Value(v) => Some(v),
            Self::UnknownValue(_) | Self::ReadError(_) => None,
        }
    }
}

/// Observed `CloudBlockLevel` including `Moderate` (`1`), which Defender may report even though OwnRMM does not
/// offer it (`DF-16`).
///
/// Strength order: `Default (0) < Moderate (1) < High (2) < HighPlus (4) < ZeroTolerance (6)`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ObservedCloudBlockLevel {
    /// `0` (`default`).
    Default,
    /// `1` (`moderate`, `DF-16`: lies strictly between `default` and `high`).
    Moderate,
    /// `2` (`high`).
    High,
    /// `4` (`high_plus`).
    HighPlus,
    /// `6` (`zero_tolerance`).
    ZeroTolerance,
}

impl From<CloudBlockLevel> for ObservedCloudBlockLevel {
    fn from(value: CloudBlockLevel) -> Self {
        match value {
            CloudBlockLevel::Default => Self::Default,
            CloudBlockLevel::High => Self::High,
            CloudBlockLevel::HighPlus => Self::HighPlus,
            CloudBlockLevel::ZeroTolerance => Self::ZeroTolerance,
        }
    }
}

/// Observed ASR rule mode read from the machine (`DF-21`).
///
/// Absent rules and Defender code `5` (`Not configured`) both map to [`Self::NotConfigured`], which counts as
/// `off` for policy comparison (`DF-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ObservedAsrRuleMode {
    /// Absent from the machine's list or Defender code `5` (`DF-21`, counts as `off`).
    NotConfigured,
    /// Defender code `0`.
    Off,
    /// Defender code `2`.
    Audit,
    /// Defender code `6`.
    Warn,
    /// Defender code `1`.
    Block,
}

impl ObservedAsrRuleMode {
    /// Effective enforcement mode for comparison (`NotConfigured` counts as `Off`, `DF-21`).
    #[must_use]
    pub const fn as_effective_mode(self) -> AsrRuleMode {
        match self {
            Self::NotConfigured | Self::Off => AsrRuleMode::Off,
            Self::Audit => AsrRuleMode::Audit,
            Self::Warn => AsrRuleMode::Warn,
            Self::Block => AsrRuleMode::Block,
        }
    }
}

/// Observed Defender exclusion list (`DF-10`, `DF-32`, `DF-36`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ObservedSet {
    /// Exclusions read cleanly.
    Values(Vec<String>),
    /// Exclusions are hidden from local queries (`DF-36`): `not_auditable` (`hidden`), never "none unlisted".
    Hidden,
    /// Reading the exclusion list failed (`DF-10`).
    ReadError(String),
}

impl Default for ObservedSet {
    fn default() -> Self {
        Self::Values(Vec::new())
    }
}

/// One exclusion that OwnRMM itself added and cached for `DF-63` tracking.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentAddedExclusion {
    /// Exact text from the policy that requested this exclusion.
    pub policy_text: String,
    /// Text Defender returned on read-back (`DF-63`).
    pub readback_text: String,
}

/// Per-kind exclusion buckets used for `DF-63` agent-added records and `DF-59` Group Policy exclusions.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExclusionsByKind<T> {
    /// `exclusion_paths`.
    pub paths: Vec<T>,
    /// `exclusion_extensions`.
    pub extensions: Vec<T>,
    /// `exclusion_processes`.
    pub processes: Vec<T>,
    /// `exclusion_ip_addresses`.
    pub ip_addresses: Vec<T>,
    /// `asr_exclusions`.
    pub asr_paths: Vec<T>,
}

impl<T> Default for ExclusionsByKind<T> {
    fn default() -> Self {
        Self {
            paths: Vec::new(),
            extensions: Vec::new(),
            processes: Vec::new(),
            ip_addresses: Vec::new(),
            asr_paths: Vec::new(),
        }
    }
}

impl<T> ExclusionsByKind<T> {
    /// Returns the entries for `kind`.
    #[must_use]
    pub fn for_kind(&self, kind: ExclusionKind) -> &[T] {
        match kind {
            ExclusionKind::Path => &self.paths,
            ExclusionKind::Extension => &self.extensions,
            ExclusionKind::Process => &self.processes,
            ExclusionKind::IpAddress => &self.ip_addresses,
            ExclusionKind::AsrPath => &self.asr_paths,
        }
    }
}

/// Complete observed Defender state of one machine passed into [`diff_defender`] (`DF-52`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderActualState {
    /// Classified Defender running mode (`DF-12`).
    pub running_mode: DefenderRunningMode,
    /// Whether another antivirus registered with Windows Security Center (excluding Defender) is `on` (`DF-46`,
    /// `DF-48`).
    pub other_antivirus_active: bool,
    /// Whether `ControlledConfigurationState` reports configuration protection is enforced (`DF-39` check 2).
    pub controlled_configuration_enforced: bool,
    /// `ManagedDefenderProductType` registry value (`6` = Intune, `7` = Configuration Manager, `DF-22`, §3).
    pub managed_defender_product_type: Option<u32>,
    /// Whether `DisableLocalAdminMerge == 1` under Defender's policy registry key (`DF-37`).
    pub disable_local_admin_merge: bool,
    /// `IsTamperProtected` read from `MSFT_MpComputerStatus` (`DF-13`, `DF-43`).
    pub is_tamper_protected: Option<bool>,
    /// Defender platform version string (e.g. `"4.18.24080.9"`, `DF-23`).
    pub platform_version: Option<String>,
    /// Defender engine version string (e.g. `"1.1.24080.9"`, `DF-23`).
    pub engine_version: Option<String>,
    /// Computed signature age (`DF-14`).
    pub signature_age: Option<SignatureAge>,
    /// Elapsed milliseconds Defender has been active or passive since boot or leaving `Off` (`DF-14`).
    pub active_or_passive_duration_ms: u64,
    /// Setting names owned by Group Policy (`HKLM\SOFTWARE\Policies\Microsoft\Windows Defender`, `DF-39` check 3,
    /// `DF-40`), e.g. `"realtime_protection"` or `"asr_rules.<guid>"`.
    pub group_policy_owned: BTreeSet<String>,
    /// Setting names suppressed as `managed_elsewhere(unknown)` after 3 repairs in 7 days (`DF-53`).
    pub flapping_managed_elsewhere: BTreeSet<String>,
    /// Observed `realtime_protection`.
    pub realtime_protection: ObservedSetting<Toggle>,
    /// Observed `behavior_monitoring`.
    pub behavior_monitoring: ObservedSetting<Toggle>,
    /// Observed `ioav_protection`.
    pub ioav_protection: ObservedSetting<Toggle>,
    /// Observed `script_scanning`.
    pub script_scanning: ObservedSetting<Toggle>,
    /// Observed `network_protection`.
    pub network_protection: ObservedSetting<ProtectionMode>,
    /// Observed `AllowNetworkProtectionOnWinServer` (`DF-19`).
    pub allow_network_protection_on_win_server: Option<bool>,
    /// Observed `pua_protection`.
    pub pua_protection: ObservedSetting<ProtectionMode>,
    /// Observed `cloud_protection` (`MAPSReporting` `1` or `2` maps to `On`, `DF-16`).
    pub cloud_protection: ObservedSetting<Toggle>,
    /// Observed `block_at_first_sight`.
    pub block_at_first_sight: ObservedSetting<Toggle>,
    /// Observed `sample_submission`.
    pub sample_submission: ObservedSetting<SampleSubmission>,
    /// Observed `cloud_block_level` (including `Moderate`, `DF-16`).
    pub cloud_block_level: ObservedSetting<ObservedCloudBlockLevel>,
    /// Observed `cloud_extended_timeout_s`.
    pub cloud_extended_timeout_s: ObservedSetting<u64>,
    /// Observed ASR rules keyed by canonical lowercase GUID (absent rules count as `NotConfigured`, `DF-21`;
    /// GUIDs outside the compiled policy are reported untouched in `unmanaged_machine_asr_rules`, `DF-26`).
    pub asr_rules: BTreeMap<Id, ObservedSetting<ObservedAsrRuleMode>>,
    /// Observed `asr_exclusions`.
    pub asr_exclusions: ObservedSet,
    /// Observed `exclusion_paths`.
    pub exclusion_paths: ObservedSet,
    /// Observed `exclusion_extensions`.
    pub exclusion_extensions: ObservedSet,
    /// Observed `exclusion_processes`.
    pub exclusion_processes: ObservedSet,
    /// Observed `exclusion_ip_addresses`.
    pub exclusion_ip_addresses: ObservedSet,
    /// Exclusions OwnRMM itself previously added (`DF-63`).
    pub agent_added_exclusions: ExclusionsByKind<AgentAddedExclusion>,
    /// Exclusions present under Group Policy's exclusions registry key (`DF-59`).
    pub group_policy_exclusions: ExclusionsByKind<String>,
    /// Observed per-rule ASR exclusions keyed by canonical lowercase rule GUID (`DF-29`, `Q-105`, §11 item 8).
    /// Absent GUIDs mean Defender currently reports no per-rule exclusions for that rule.
    pub asr_rule_exclusions: BTreeMap<Id, ObservedSet>,
    /// Per-rule ASR exclusions OwnRMM itself previously added (`DF-63`, `Q-105`).
    pub agent_added_asr_rule_exclusions: BTreeMap<Id, Vec<AgentAddedExclusion>>,
    /// Per-rule ASR exclusions present under Group Policy's `ASR\ASROnlyPerRuleExclusions` key (`DF-59`, `Q-105`).
    pub group_policy_asr_rule_exclusions: BTreeMap<Id, Vec<String>>,
}

impl DefenderActualState {
    /// Builds a healthy, active, fully-compliant-to-builtins Windows machine state for tests and baselines.
    #[must_use]
    pub fn compliant_builtin_defaults() -> Self {
        let mut asr_rules = BTreeMap::new();
        for rule in ownrmm_proto::policy::ASR_RULES {
            #[expect(clippy::expect_used, reason = "ASR_RULES contains compile-time-constant canonical UUIDs")]
            let guid = Id::parse(rule.guid).expect("static canonical ASR GUID");
            let observed = match rule.builtin_mode {
                AsrRuleMode::Off | AsrRuleMode::Unmanaged => ObservedAsrRuleMode::NotConfigured,
                AsrRuleMode::Audit => ObservedAsrRuleMode::Audit,
                AsrRuleMode::Warn => ObservedAsrRuleMode::Warn,
                AsrRuleMode::Block => ObservedAsrRuleMode::Block,
            };
            asr_rules.insert(guid, ObservedSetting::Value(observed));
        }

        Self {
            running_mode: DefenderRunningMode::Active,
            other_antivirus_active: false,
            controlled_configuration_enforced: false,
            managed_defender_product_type: None,
            disable_local_admin_merge: false,
            is_tamper_protected: Some(true),
            platform_version: Some("4.18.24080.9".to_owned()),
            engine_version: Some("1.1.24080.9".to_owned()),
            signature_age: Some(SignatureAge::Hours(1)),
            active_or_passive_duration_ms: SIGNATURE_ALERT_GRACE_MS + 60_000,
            group_policy_owned: BTreeSet::new(),
            flapping_managed_elsewhere: BTreeSet::new(),
            realtime_protection: ObservedSetting::Value(Toggle::On),
            behavior_monitoring: ObservedSetting::Value(Toggle::On),
            ioav_protection: ObservedSetting::Value(Toggle::On),
            script_scanning: ObservedSetting::Value(Toggle::On),
            network_protection: ObservedSetting::Value(ProtectionMode::Audit),
            allow_network_protection_on_win_server: Some(true),
            pua_protection: ObservedSetting::Value(ProtectionMode::Audit),
            cloud_protection: ObservedSetting::Value(Toggle::On),
            block_at_first_sight: ObservedSetting::Value(Toggle::On),
            sample_submission: ObservedSetting::Value(SampleSubmission::Safe),
            cloud_block_level: ObservedSetting::Value(ObservedCloudBlockLevel::High),
            cloud_extended_timeout_s: ObservedSetting::Value(50),
            asr_rules,
            asr_exclusions: ObservedSet::Values(Vec::new()),
            exclusion_paths: ObservedSet::Values(Vec::new()),
            exclusion_extensions: ObservedSet::Values(Vec::new()),
            exclusion_processes: ObservedSet::Values(Vec::new()),
            exclusion_ip_addresses: ObservedSet::Values(Vec::new()),
            agent_added_exclusions: ExclusionsByKind::default(),
            group_policy_exclusions: ExclusionsByKind::default(),
            asr_rule_exclusions: BTreeMap::new(),
            agent_added_asr_rule_exclusions: BTreeMap::new(),
            group_policy_asr_rule_exclusions: BTreeMap::new(),
        }
    }
}

/// Typed diff result for one scalar Defender setting (`DF-52`, `DF-56`, `DF-61`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarDiff<D, A = D> {
    /// Resulting `DF-56` state.
    pub state: ComplianceState,
    /// Structured reason/owner/error detail matching `state`.
    pub detail: ComplianceDetail,
    /// Desired value from the compiled policy.
    pub desired: PolicyValue<D>,
    /// Provenance level that supplied `desired` (`DF-61`).
    pub desired_source: ProvenanceSource,
    /// Observed value read from the machine (if applicable and read).
    pub actual: Option<ObservedSetting<A>>,
    /// Value the agent should write to bring the setting into compliance (`None` when no write is needed/allowed,
    /// `DF-54`).
    pub write_value: Option<D>,
    /// Whether `AllowNetworkProtectionOnWinServer = true` must also be written (`DF-19`, only for
    /// `network_protection` on Windows Server).
    pub set_allow_network_protection_on_win_server: bool,
    /// Unmet operational dependencies reported alongside `state` (`DF-18`, `DF-23`, `DF-27`, `DF-56`).
    pub unmet_dependencies: Vec<UnmetDependency>,
}

impl<D, A> ScalarDiff<D, A> {
    /// Returns `true` if this setting requires a write on the machine (`DF-54`).
    #[must_use]
    pub const fn needs_write(&self) -> bool {
        self.write_value.is_some() || self.set_allow_network_protection_on_win_server
    }
}

/// One unlisted exclusion found on the machine (`DF-34`, `DF-59`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UnlistedExclusion {
    /// Exact exclusion text read from the machine.
    pub value: String,
    /// Non-`None` when Group Policy or another manager owns this unlisted entry (`DF-59`; never removed).
    pub owner: Option<PolicyOwner>,
}

/// Typed diff result for one Defender exclusion set (`DF-32`, `DF-33`, `DF-34`, `DF-36`, `DF-37`, `DF-59`, `DF-63`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetDiff {
    /// Resulting `DF-56` state.
    pub state: ComplianceState,
    /// Structured reason/owner/error detail matching `state`.
    pub detail: ComplianceDetail,
    /// Policy entries missing on the machine that the agent should `Add` (`DF-33`).
    pub to_add: Vec<String>,
    /// OwnRMM-added entries no longer in the policy that the agent should `Remove` without alerting (`DF-63`).
    pub to_remove_own: Vec<AgentAddedExclusion>,
    /// Unlisted non-GP entries to `Remove` when `remove_unlisted_exclusions == on` (`DF-34`, `DF-59`).
    pub to_remove_unlisted: Vec<String>,
    /// All unlisted entries present on the machine (`DF-34`, `DF-59`); empty when `NotAuditable` (`DF-36`: never
    /// claim "none unlisted" when `state == NotAuditable`).
    pub unlisted: Vec<UnlistedExclusion>,
}

impl SetDiff {
    /// Returns `true` if the agent needs to call `Add` or `Remove` on this exclusion set (`DF-54`).
    #[must_use]
    pub fn needs_write(&self) -> bool {
        !self.to_add.is_empty() || !self.to_remove_own.is_empty() || !self.to_remove_unlisted.is_empty()
    }
}

/// Diff result for a policy-only/agent-behavior setting (no Defender WMI write, §4).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySettingStatus<T> {
    /// Resulting `DF-56` state (`NotApplicable` or `Compliant`).
    pub state: ComplianceState,
    /// Structured detail matching `state`.
    pub detail: ComplianceDetail,
    /// Effective policy value.
    pub desired: PolicyValue<T>,
    /// Provenance level that supplied `desired`.
    pub desired_source: ProvenanceSource,
}

/// Complete desired-against-actual diff for a compiled Defender policy (`DF-52`, `DF-56`, `P2.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderDiff {
    /// `realtime_protection`.
    pub realtime_protection: ScalarDiff<Toggle>,
    /// `behavior_monitoring`.
    pub behavior_monitoring: ScalarDiff<Toggle>,
    /// `ioav_protection`.
    pub ioav_protection: ScalarDiff<Toggle>,
    /// `script_scanning`.
    pub script_scanning: ScalarDiff<Toggle>,
    /// `network_protection`.
    pub network_protection: ScalarDiff<ProtectionMode>,
    /// `pua_protection`.
    pub pua_protection: ScalarDiff<ProtectionMode>,
    /// `cloud_protection`.
    pub cloud_protection: ScalarDiff<Toggle>,
    /// `block_at_first_sight`.
    pub block_at_first_sight: ScalarDiff<Toggle>,
    /// `sample_submission`.
    pub sample_submission: ScalarDiff<SampleSubmission>,
    /// `cloud_block_level`.
    pub cloud_block_level: ScalarDiff<CloudBlockLevel, ObservedCloudBlockLevel>,
    /// `cloud_extended_timeout_s`.
    pub cloud_extended_timeout_s: ScalarDiff<u64>,
    /// `asr_rules`, one entry per rule GUID in the compiled document.
    pub asr_rules: BTreeMap<Id, ScalarDiff<AsrRuleMode, ObservedAsrRuleMode>>,
    /// `asr_exclusions`.
    pub asr_exclusions: SetDiff,
    /// `asr_rule_exclusions` (`DF-29`: `not_applicable` / `no_local_interface` in 1.0).
    pub asr_rule_exclusions: BTreeMap<Id, SetDiff>,
    /// `exclusion_paths`.
    pub exclusion_paths: SetDiff,
    /// `exclusion_extensions`.
    pub exclusion_extensions: SetDiff,
    /// `exclusion_processes`.
    pub exclusion_processes: SetDiff,
    /// `exclusion_ip_addresses`.
    pub exclusion_ip_addresses: SetDiff,
    /// `remove_unlisted_exclusions` (governs `DF-34`).
    pub remove_unlisted_exclusions: PolicySettingStatus<Toggle>,
    /// `server_primary_antivirus` (governs `DF-60`).
    pub server_primary_antivirus: PolicySettingStatus<ServerPrimaryAntivirus>,
    /// `enforcement_mode` (governs `DF-64`).
    pub enforcement_mode: PolicySettingStatus<EnforcementMode>,
    /// `expect_tamper_protection` (governs `DF-43`).
    pub expect_tamper_protection: PolicySettingStatus<Toggle>,
    /// `signature_max_age_hours` (governs `DF-14`).
    pub signature_max_age_hours: PolicySettingStatus<u64>,
    /// `drift_interval_minutes` (governs `DF-50`).
    pub drift_interval_minutes: PolicySettingStatus<u64>,
    /// Unknown top-level settings from a newer minor schema (`1.x`, `MT-61`, `PR-171`).
    pub unknown_settings: BTreeMap<String, ComplianceDetail>,
    /// Extra ASR rule GUIDs observed on the machine that are not in the compiled policy (`DF-26`: left untouched).
    pub unmanaged_machine_asr_rules: BTreeMap<Id, ObservedSetting<ObservedAsrRuleMode>>,
    /// Whether `DF-43` says a medium-severity Tamper Protection off alert is due.
    pub tamper_protection_alert: bool,
    /// Whether `DF-14` / `DF-15` says a signature-age alert is due.
    pub signature_age_alert: bool,
}

impl DefenderDiff {
    /// Returns `true` if ANY setting or exclusion set requires a write on the machine (`DF-54`).
    #[must_use]
    pub fn needs_any_write(&self) -> bool {
        self.realtime_protection.needs_write()
            || self.behavior_monitoring.needs_write()
            || self.ioav_protection.needs_write()
            || self.script_scanning.needs_write()
            || self.network_protection.needs_write()
            || self.pua_protection.needs_write()
            || self.cloud_protection.needs_write()
            || self.block_at_first_sight.needs_write()
            || self.sample_submission.needs_write()
            || self.cloud_block_level.needs_write()
            || self.cloud_extended_timeout_s.needs_write()
            || self.asr_rules.values().any(ScalarDiff::needs_write)
            || self.asr_exclusions.needs_write()
            || self.asr_rule_exclusions.values().any(SetDiff::needs_write)
            || self.exclusion_paths.needs_write()
            || self.exclusion_extensions.needs_write()
            || self.exclusion_processes.needs_write()
            || self.exclusion_ip_addresses.needs_write()
    }
}

/// Machine-wide enforcement gate derived from Defender running mode, antivirus ownership, and observation-only
/// mode (`DF-46`, `DF-48`, `DF-51`, `DF-60`, `DF-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MachineGate {
    /// Normal enforcement: Defender is active (and declared primary if on Windows Server / no WSC).
    Enforce,
    /// Explicit observation-only mode (`enforcement_mode = observe` or unknown minor-schema value, `DF-64`).
    /// Never issues writes; preserves `error` (`DF-10`/`DF-16`), `not_auditable` (`DF-36`), `unlisted`
    /// exclusions, and `unmet_dependencies`.
    NotEnforcedObservationOnly,
    /// Windows Server (or client without WSC) with `server_primary_antivirus = undeclared` (`DF-60`).
    NotEnforcedServerUndeclared,
    /// Another active or declared third-party antivirus owns protection (`DF-46`, `DF-60`).
    ManagedElsewhereOtherAv,
    /// Defender is not active and no other antivirus accounts for it (`DF-46`).
    DefenderOff,
}

fn determine_machine_gate(
    desired: &CompiledDefenderSettings,
    actual: &DefenderActualState,
    profile: &DeviceProfile,
) -> MachineGate {
    let observation_only = !matches!(desired.enforcement_mode.value, PolicyValue::Known(EnforcementMode::Enforce));

    if profile.requires_server_primary_av_declaration() {
        if matches!(desired.server_primary_antivirus.value, PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty)) {
            return MachineGate::ManagedElsewhereOtherAv;
        }
        if actual.running_mode != DefenderRunningMode::Active {
            return MachineGate::DefenderOff;
        }
        if observation_only {
            return MachineGate::NotEnforcedObservationOnly;
        }
        return match desired.server_primary_antivirus.value {
            PolicyValue::Known(ServerPrimaryAntivirus::Defender) => MachineGate::Enforce,
            PolicyValue::Known(ServerPrimaryAntivirus::ThirdParty) => MachineGate::ManagedElsewhereOtherAv,
            PolicyValue::Known(ServerPrimaryAntivirus::Undeclared) | PolicyValue::Unknown(_) => {
                MachineGate::NotEnforcedServerUndeclared
            }
        };
    }

    if actual.running_mode != DefenderRunningMode::Active {
        if actual.other_antivirus_active {
            return MachineGate::ManagedElsewhereOtherAv;
        }
        return MachineGate::DefenderOff;
    }

    if observation_only {
        return MachineGate::NotEnforcedObservationOnly;
    }

    MachineGate::Enforce
}

/// Computes the pure desired-against-actual diff for one machine's compiled Defender policy (`DF-52`, `DF-56`,
/// `DF-61`, `MT-59`, `P2.1`).
#[must_use]
pub fn diff_defender(
    desired: &CompiledDefenderSettings,
    actual: &DefenderActualState,
    profile: &DeviceProfile,
) -> DefenderDiff {
    diff_defender_inner(desired, actual, profile, None)
}

/// Computes the pure desired-against-actual diff in signed-script mode (`PF-6`).
///
/// Every graded Defender setting behaves as a floor (leaving stronger local machine values alone regardless of
/// `source.level`), **except** settings for which `floor.is_named` is `true` at `clocks` — those are written exact.
#[must_use]
pub fn diff_defender_in_mode(
    desired: &CompiledDefenderSettings,
    actual: &DefenderActualState,
    profile: &DeviceProfile,
    floor: &Floor,
    clocks: &Clocks,
) -> DefenderDiff {
    let is_named = |setting_name: &str| floor.is_named(&SettingName::new(DEFENDER_FAMILY, setting_name), clocks);
    diff_defender_inner(desired, actual, profile, Some(&is_named))
}

fn diff_defender_inner(
    desired: &CompiledDefenderSettings,
    actual: &DefenderActualState,
    profile: &DeviceProfile,
    exact_if_named: Option<&dyn Fn(&str) -> bool>,
) -> DefenderDiff {
    let app = evaluate_defender_applicability(desired, profile);
    let gate = determine_machine_gate(desired, actual, profile);
    let remove_unlisted = matches!(desired.remove_unlisted_exclusions.value, PolicyValue::Known(Toggle::On));

    let realtime_protection = diff_graded_scalar(
        "realtime_protection",
        &desired.realtime_protection,
        &actual.realtime_protection,
        &app.realtime_protection,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let behavior_monitoring = diff_graded_scalar(
        "behavior_monitoring",
        &desired.behavior_monitoring,
        &actual.behavior_monitoring,
        &app.behavior_monitoring,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let ioav_protection = diff_graded_scalar(
        "ioav_protection",
        &desired.ioav_protection,
        &actual.ioav_protection,
        &app.ioav_protection,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let script_scanning = diff_graded_scalar(
        "script_scanning",
        &desired.script_scanning,
        &actual.script_scanning,
        &app.script_scanning,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let network_protection = diff_network_protection(
        &desired.network_protection,
        &actual.network_protection,
        actual.allow_network_protection_on_win_server,
        &app.network_protection,
        gate,
        actual,
        profile,
        exact_if_named,
    );
    let pua_protection = diff_graded_scalar(
        "pua_protection",
        &desired.pua_protection,
        &actual.pua_protection,
        &app.pua_protection,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let cloud_protection = diff_graded_scalar(
        "cloud_protection",
        &desired.cloud_protection,
        &actual.cloud_protection,
        &app.cloud_protection,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let block_at_first_sight = diff_graded_scalar(
        "block_at_first_sight",
        &desired.block_at_first_sight,
        &actual.block_at_first_sight,
        &app.block_at_first_sight,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let sample_submission = diff_graded_scalar(
        "sample_submission",
        &desired.sample_submission,
        &actual.sample_submission,
        &app.sample_submission,
        gate,
        actual,
        |a, b| a.cmp(b),
        Vec::new(),
        exact_if_named,
    );
    let cloud_block_level = diff_graded_scalar(
        "cloud_block_level",
        &desired.cloud_block_level,
        &actual.cloud_block_level,
        &app.cloud_block_level,
        gate,
        actual,
        |actual_val, desired_val| actual_val.cmp(&ObservedCloudBlockLevel::from(*desired_val)),
        cloud_block_dependencies(actual),
        exact_if_named,
    );
    let cloud_extended_timeout_s = diff_graded_scalar(
        "cloud_extended_timeout_s",
        &desired.cloud_extended_timeout_s,
        &actual.cloud_extended_timeout_s,
        &app.cloud_extended_timeout_s,
        gate,
        actual,
        |a, b| a.cmp(b),
        cloud_timeout_dependencies(actual),
        exact_if_named,
    );

    let mut asr_rules = BTreeMap::new();
    for (guid, entry) in &desired.asr_rules {
        let rule_app = app
            .asr_rules
            .get(guid)
            .cloned()
            .unwrap_or(Applicability::NotApplicable(NotApplicableReason::UnknownSetting));
        let observed =
            actual.asr_rules.get(guid).cloned().unwrap_or(ObservedSetting::Value(ObservedAsrRuleMode::NotConfigured));
        let diff = diff_asr_rule(guid, entry, &observed, &rule_app, gate, actual, exact_if_named);
        asr_rules.insert(guid.clone(), diff);
    }

    let mut unmanaged_machine_asr_rules = BTreeMap::new();
    for (guid, observed) in &actual.asr_rules {
        if !desired.asr_rules.contains_key(guid) {
            unmanaged_machine_asr_rules.insert(guid.clone(), observed.clone());
        }
    }

    let asr_exclusions = diff_exclusion_set(
        "asr_exclusions",
        ExclusionKind::AsrPath,
        &desired.asr_exclusions,
        &actual.asr_exclusions,
        &app.asr_exclusions,
        gate,
        actual,
        actual.group_policy_exclusions.for_kind(ExclusionKind::AsrPath),
        actual.agent_added_exclusions.for_kind(ExclusionKind::AsrPath),
        remove_unlisted,
    );

    let mut rule_excl_guids: BTreeSet<Id> = desired.asr_rule_exclusions.keys().cloned().collect();
    if app.asr_rule_exclusions_setting.is_applicable() {
        for (guid, tracked) in &actual.agent_added_asr_rule_exclusions {
            if !tracked.is_empty() && asr_rule_by_guid(guid.as_str()).is_some() {
                rule_excl_guids.insert(guid.clone());
            }
        }
        for (guid, obs) in &actual.asr_rule_exclusions {
            // DF-62: a failed audit still matters when neither the policy nor the cache lists this rule.
            let report = match obs {
                ObservedSet::Values(entries) => !entries.is_empty(),
                ObservedSet::Hidden | ObservedSet::ReadError(_) => {
                    matches!(gate, MachineGate::Enforce | MachineGate::NotEnforcedObservationOnly)
                        && evaluate_asr_rule_os_applicability(guid, profile).is_applicable()
                }
            };
            if report && asr_rule_by_guid(guid.as_str()).is_some() {
                rule_excl_guids.insert(guid.clone());
            }
        }
    }

    let empty_desired_set = MergedSet { members: Vec::new(), lock: None, refused: Vec::new() };
    let empty_observed_set = ObservedSet::Values(Vec::new());
    let mut asr_rule_exclusions = BTreeMap::new();
    for guid in rule_excl_guids {
        let rule_app = app.asr_rule_exclusions.get(&guid).cloned().unwrap_or_else(|| {
            if !app.asr_rule_exclusions_setting.is_applicable() {
                app.asr_rule_exclusions_setting.clone()
            } else if asr_rule_by_guid(guid.as_str()).is_none() {
                Applicability::NotApplicable(NotApplicableReason::UnknownSetting)
            } else {
                evaluate_asr_rule_os_applicability(&guid, profile)
            }
        });
        let desired_set = desired.asr_rule_exclusions.get(&guid).unwrap_or(&empty_desired_set);
        let actual_obs = actual.asr_rule_exclusions.get(&guid).unwrap_or(&empty_observed_set);
        let gp_entries = actual.group_policy_asr_rule_exclusions.get(&guid).map_or(&[][..], Vec::as_slice);
        let agent_added = actual.agent_added_asr_rule_exclusions.get(&guid).map_or(&[][..], Vec::as_slice);
        let diff = diff_exclusion_set(
            &format!("asr_rule_exclusions.{guid}"),
            ExclusionKind::AsrPath,
            desired_set,
            actual_obs,
            &rule_app,
            gate,
            actual,
            gp_entries,
            agent_added,
            remove_unlisted,
        );
        asr_rule_exclusions.insert(guid, diff);
    }

    let exclusion_paths = diff_exclusion_set(
        "exclusion_paths",
        ExclusionKind::Path,
        &desired.exclusion_paths,
        &actual.exclusion_paths,
        &app.exclusion_paths,
        gate,
        actual,
        actual.group_policy_exclusions.for_kind(ExclusionKind::Path),
        actual.agent_added_exclusions.for_kind(ExclusionKind::Path),
        remove_unlisted,
    );
    let exclusion_extensions = diff_exclusion_set(
        "exclusion_extensions",
        ExclusionKind::Extension,
        &desired.exclusion_extensions,
        &actual.exclusion_extensions,
        &app.exclusion_extensions,
        gate,
        actual,
        actual.group_policy_exclusions.for_kind(ExclusionKind::Extension),
        actual.agent_added_exclusions.for_kind(ExclusionKind::Extension),
        remove_unlisted,
    );
    let exclusion_processes = diff_exclusion_set(
        "exclusion_processes",
        ExclusionKind::Process,
        &desired.exclusion_processes,
        &actual.exclusion_processes,
        &app.exclusion_processes,
        gate,
        actual,
        actual.group_policy_exclusions.for_kind(ExclusionKind::Process),
        actual.agent_added_exclusions.for_kind(ExclusionKind::Process),
        remove_unlisted,
    );
    let exclusion_ip_addresses = diff_exclusion_set(
        "exclusion_ip_addresses",
        ExclusionKind::IpAddress,
        &desired.exclusion_ip_addresses,
        &actual.exclusion_ip_addresses,
        &app.exclusion_ip_addresses,
        gate,
        actual,
        actual.group_policy_exclusions.for_kind(ExclusionKind::IpAddress),
        actual.agent_added_exclusions.for_kind(ExclusionKind::IpAddress),
        remove_unlisted,
    );

    let unknown_settings = app
        .unknown_settings
        .into_iter()
        .map(|(key, entry)| {
            let detail = match entry {
                Applicability::NotApplicable(reason) => ComplianceDetail::NotApplicable(reason),
                Applicability::Applicable => ComplianceDetail::NotApplicable(NotApplicableReason::UnknownSetting),
            };
            (key, detail)
        })
        .collect();

    let tamper_protection_alert = if app.expect_tamper_protection.is_applicable() {
        tamper_protection_alert_due(&desired.expect_tamper_protection, actual.is_tamper_protected, profile)
    } else {
        false
    };

    let signature_age_alert = if app.signature_max_age_hours.is_applicable()
        && let (Some(age), PolicyValue::Known(max_hours)) =
            (actual.signature_age, &desired.signature_max_age_hours.value)
    {
        signature_age_alert_due(age, *max_hours, actual.running_mode, actual.active_or_passive_duration_ms)
    } else {
        false
    };

    DefenderDiff {
        realtime_protection,
        behavior_monitoring,
        ioav_protection,
        script_scanning,
        network_protection,
        pua_protection,
        cloud_protection,
        block_at_first_sight,
        sample_submission,
        cloud_block_level,
        cloud_extended_timeout_s,
        asr_rules,
        asr_exclusions,
        asr_rule_exclusions,
        exclusion_paths,
        exclusion_extensions,
        exclusion_processes,
        exclusion_ip_addresses,
        remove_unlisted_exclusions: policy_only_status(
            &desired.remove_unlisted_exclusions,
            &app.remove_unlisted_exclusions,
        ),
        server_primary_antivirus: policy_only_status(&desired.server_primary_antivirus, &app.server_primary_antivirus),
        enforcement_mode: policy_only_status(&desired.enforcement_mode, &app.enforcement_mode),
        expect_tamper_protection: policy_only_status(&desired.expect_tamper_protection, &app.expect_tamper_protection),
        signature_max_age_hours: policy_only_status(&desired.signature_max_age_hours, &app.signature_max_age_hours),
        drift_interval_minutes: policy_only_status(&desired.drift_interval_minutes, &app.drift_interval_minutes),
        unknown_settings,
        unmanaged_machine_asr_rules,
        tamper_protection_alert,
        signature_age_alert,
    }
}

fn policy_only_status<T: Clone>(desired: &MergedScalar<PolicyValue<T>>, app: &Applicability) -> PolicySettingStatus<T> {
    match app {
        Applicability::NotApplicable(reason) => PolicySettingStatus {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(reason.clone()),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
        },
        Applicability::Applicable => PolicySettingStatus {
            state: ComplianceState::Compliant,
            detail: ComplianceDetail::None,
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
        },
    }
}

#[expect(clippy::too_many_arguments, reason = "pure DF-56 evaluator carries explicit inputs without hidden state")]
fn diff_graded_scalar<D: Copy + Eq, A: Clone>(
    setting_name: &str,
    desired: &MergedScalar<PolicyValue<D>>,
    actual_obs: &ObservedSetting<A>,
    app: &Applicability,
    gate: MachineGate,
    actual_state: &DefenderActualState,
    cmp_actual_to_desired: impl Fn(&A, &D) -> Ordering,
    unmet_dependencies: Vec<UnmetDependency>,
    exact_if_named: Option<&dyn Fn(&str) -> bool>,
) -> ScalarDiff<D, A> {
    if let Applicability::NotApplicable(reason) = app {
        return ScalarDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(reason.clone()),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: None,
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: Vec::new(),
        };
    }

    if let Some((state, detail)) = gate_override(gate) {
        return ScalarDiff {
            state,
            detail,
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies,
        };
    }

    let PolicyValue::Known(desired_val) = desired.value else {
        return ScalarDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(NotApplicableReason::UnknownSetting),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: None,
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: Vec::new(),
        };
    };

    let actual_val = match actual_obs {
        ObservedSetting::Value(v) => v,
        ObservedSetting::UnknownValue(raw) => {
            return ScalarDiff {
                state: ComplianceState::Error,
                detail: ComplianceDetail::Error(SettingErrorReason::UnknownValue(raw.clone())),
                desired: desired.value.clone(),
                desired_source: desired.source.clone(),
                actual: Some(actual_obs.clone()),
                write_value: None,
                set_allow_network_protection_on_win_server: false,
                unmet_dependencies,
            };
        }
        ObservedSetting::ReadError(err) => {
            return ScalarDiff {
                state: ComplianceState::Error,
                detail: ComplianceDetail::Error(SettingErrorReason::ReadError(err.clone())),
                desired: desired.value.clone(),
                desired_source: desired.source.clone(),
                actual: Some(actual_obs.clone()),
                write_value: None,
                set_allow_network_protection_on_win_server: false,
                unmet_dependencies,
            };
        }
    };

    if gate == MachineGate::NotEnforcedObservationOnly {
        return ScalarDiff {
            state: ComplianceState::NotEnforced,
            detail: ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies,
        };
    }

    let is_exact = match exact_if_named {
        // `DF-61`: outside signed-script mode, explicit operator override is held exact.
        None => desired.source.level != PolicyLevel::Builtin,
        // `PF-6`: in signed-script mode, leave stronger local state alone unless explicitly named by signature.
        Some(is_named) => is_named(setting_name),
    };
    let cmp = cmp_actual_to_desired(actual_val, &desired_val);
    let is_compliant = if is_exact { cmp == Ordering::Equal } else { cmp != Ordering::Less };

    if is_compliant {
        return ScalarDiff {
            state: ComplianceState::Compliant,
            detail: ComplianceDetail::None,
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies,
        };
    }

    if let Some(owner) = pre_write_owner(setting_name, actual_state) {
        return ScalarDiff {
            state: ComplianceState::ManagedElsewhere,
            detail: ComplianceDetail::ManagedElsewhere(owner),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies,
        };
    }

    ScalarDiff {
        state: ComplianceState::Drift,
        detail: ComplianceDetail::None,
        desired: desired.value.clone(),
        desired_source: desired.source.clone(),
        actual: Some(actual_obs.clone()),
        write_value: Some(desired_val),
        set_allow_network_protection_on_win_server: false,
        unmet_dependencies,
    }
}

#[expect(clippy::too_many_arguments, reason = "pure DF-19/PF-6 evaluator carries explicit inputs")]
fn diff_network_protection(
    desired: &MergedScalar<PolicyValue<ProtectionMode>>,
    actual_obs: &ObservedSetting<ProtectionMode>,
    allow_on_win_server: Option<bool>,
    app: &Applicability,
    gate: MachineGate,
    actual_state: &DefenderActualState,
    profile: &DeviceProfile,
    exact_if_named: Option<&dyn Fn(&str) -> bool>,
) -> ScalarDiff<ProtectionMode> {
    if let Applicability::NotApplicable(reason) = app {
        return ScalarDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(reason.clone()),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: None,
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: Vec::new(),
        };
    }

    let deps = network_protection_dependencies(actual_state);

    if let Some((state, detail)) = gate_override(gate) {
        return ScalarDiff {
            state,
            detail,
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: deps,
        };
    }

    // `DF-64`: observation-only takes precedence over `server_opt_in` (`DF-19`), while preserving `DF-10`/`DF-16`
    // read/decode errors via `diff_graded_scalar` and making zero writes.
    if gate == MachineGate::NotEnforcedObservationOnly {
        return diff_graded_scalar(
            "network_protection",
            desired,
            actual_obs,
            app,
            gate,
            actual_state,
            |a, b| a.cmp(b),
            deps,
            exact_if_named,
        );
    }

    // `DF-19`: on Windows Server, a `network_protection` value from `builtin` is not enforced (`server_opt_in`).
    if matches!(profile.windows_role, Some(WindowsRole::Server)) && desired.source.level == PolicyLevel::Builtin {
        return ScalarDiff {
            state: ComplianceState::NotEnforced,
            detail: ComplianceDetail::NotEnforced(NotEnforcedReason::ServerOptIn),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: deps,
        };
    }

    let mut diff = diff_graded_scalar(
        "network_protection",
        desired,
        actual_obs,
        app,
        gate,
        actual_state,
        |a, b| a.cmp(b),
        deps,
        exact_if_named,
    );

    // `DF-19`: on Windows Server with an explicit `audit` or `block`, `AllowNetworkProtectionOnWinServer` must
    // also be `true`.
    if matches!(profile.windows_role, Some(WindowsRole::Server))
        && desired.source.level != PolicyLevel::Builtin
        && matches!(desired.value, PolicyValue::Known(ProtectionMode::Audit | ProtectionMode::Block))
        && matches!(diff.state, ComplianceState::Compliant | ComplianceState::Drift)
        && allow_on_win_server != Some(true)
    {
        if let Some(owner) = pre_write_owner("network_protection", actual_state) {
            diff.state = ComplianceState::ManagedElsewhere;
            diff.detail = ComplianceDetail::ManagedElsewhere(owner);
            diff.write_value = None;
            diff.set_allow_network_protection_on_win_server = false;
        } else {
            diff.state = ComplianceState::Drift;
            diff.set_allow_network_protection_on_win_server = true;
        }
    }

    diff
}

fn diff_asr_rule(
    guid: &Id,
    desired: &MergedScalar<PolicyValue<AsrRuleMode>>,
    actual_obs: &ObservedSetting<ObservedAsrRuleMode>,
    app: &Applicability,
    gate: MachineGate,
    actual_state: &DefenderActualState,
    exact_if_named: Option<&dyn Fn(&str) -> bool>,
) -> ScalarDiff<AsrRuleMode, ObservedAsrRuleMode> {
    if let Applicability::NotApplicable(reason) = app {
        return ScalarDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(reason.clone()),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: None,
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: Vec::new(),
        };
    }

    let deps = asr_rule_dependencies(guid, &desired.value, actual_state);

    if let Some((state, detail)) = gate_override(gate) {
        return ScalarDiff {
            state,
            detail,
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: deps,
        };
    }

    // `DF-22`: on Configuration Manager (`ManagedDefenderProductType == 7`), built-in `block` for rule 3 (WMI
    // event subscription) is not enforced (`configuration_manager`); `DF-64` `observation_only` takes precedence
    // over `configuration_manager`.
    if gate != MachineGate::NotEnforcedObservationOnly
        && guid.as_str() == ASR_RULE_WMI_PERSISTENCE
        && actual_state.managed_defender_product_type == Some(MANAGED_DEFENDER_CONFIGMGR)
        && desired.source.level == PolicyLevel::Builtin
        && matches!(desired.value, PolicyValue::Known(AsrRuleMode::Block))
    {
        return ScalarDiff {
            state: ComplianceState::NotEnforced,
            detail: ComplianceDetail::NotEnforced(NotEnforcedReason::ConfigurationManager),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: Some(actual_obs.clone()),
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: deps,
        };
    }

    let PolicyValue::Known(desired_val) = desired.value else {
        return ScalarDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(NotApplicableReason::UnknownSetting),
            desired: desired.value.clone(),
            desired_source: desired.source.clone(),
            actual: None,
            write_value: None,
            set_allow_network_protection_on_win_server: false,
            unmet_dependencies: Vec::new(),
        };
    };

    // `DF-21`: `unmanaged` leaves the rule as found and reports its state (still reporting read/unknown errors).
    if desired_val == AsrRuleMode::Unmanaged {
        return match actual_obs {
            ObservedSetting::Value(_) => ScalarDiff {
                state: ComplianceState::Compliant,
                detail: ComplianceDetail::None,
                desired: desired.value.clone(),
                desired_source: desired.source.clone(),
                actual: Some(actual_obs.clone()),
                write_value: None,
                set_allow_network_protection_on_win_server: false,
                unmet_dependencies: Vec::new(),
            },
            ObservedSetting::UnknownValue(raw) => ScalarDiff {
                state: ComplianceState::Error,
                detail: ComplianceDetail::Error(SettingErrorReason::UnknownValue(raw.clone())),
                desired: desired.value.clone(),
                desired_source: desired.source.clone(),
                actual: Some(actual_obs.clone()),
                write_value: None,
                set_allow_network_protection_on_win_server: false,
                unmet_dependencies: Vec::new(),
            },
            ObservedSetting::ReadError(err) => ScalarDiff {
                state: ComplianceState::Error,
                detail: ComplianceDetail::Error(SettingErrorReason::ReadError(err.clone())),
                desired: desired.value.clone(),
                desired_source: desired.source.clone(),
                actual: Some(actual_obs.clone()),
                write_value: None,
                set_allow_network_protection_on_win_server: false,
                unmet_dependencies: Vec::new(),
            },
        };
    }

    let setting_key = format!("asr_rules.{guid}");
    diff_graded_scalar(
        &setting_key,
        desired,
        actual_obs,
        app,
        gate,
        actual_state,
        |actual_mode, desired_mode| actual_mode.as_effective_mode().cmp(desired_mode),
        deps,
        exact_if_named,
    )
}

#[expect(clippy::too_many_arguments, reason = "pure DF-32/34/36/37/59/63 set diff carries explicit inputs")]
fn diff_exclusion_set(
    setting_name: &str,
    kind: ExclusionKind,
    desired: &MergedSet,
    actual_obs: &ObservedSet,
    app: &Applicability,
    gate: MachineGate,
    actual_state: &DefenderActualState,
    gp_entries: &[String],
    agent_added: &[AgentAddedExclusion],
    remove_unlisted: bool,
) -> SetDiff {
    if let Applicability::NotApplicable(reason) = app {
        return SetDiff {
            state: ComplianceState::NotApplicable,
            detail: ComplianceDetail::NotApplicable(reason.clone()),
            to_add: Vec::new(),
            to_remove_own: Vec::new(),
            to_remove_unlisted: Vec::new(),
            unlisted: Vec::new(),
        };
    }

    if let Some((state, detail)) = gate_override(gate) {
        return SetDiff {
            state,
            detail,
            to_add: Vec::new(),
            to_remove_own: Vec::new(),
            to_remove_unlisted: Vec::new(),
            unlisted: Vec::new(),
        };
    }

    let actual_entries = match actual_obs {
        ObservedSet::Hidden => {
            return SetDiff {
                state: ComplianceState::NotAuditable,
                detail: ComplianceDetail::NotAuditable(NotAuditableReason::Hidden),
                to_add: Vec::new(),
                to_remove_own: Vec::new(),
                to_remove_unlisted: Vec::new(),
                unlisted: Vec::new(),
            };
        }
        ObservedSet::ReadError(err) => {
            return SetDiff {
                state: ComplianceState::Error,
                detail: ComplianceDetail::Error(SettingErrorReason::ReadError(err.clone())),
                to_add: Vec::new(),
                to_remove_own: Vec::new(),
                to_remove_unlisted: Vec::new(),
                unlisted: Vec::new(),
            };
        }
        ObservedSet::Values(entries) => entries,
    };

    let desired_norm: BTreeSet<String> =
        desired.members.iter().map(|m| normalize_exclusion_for_compare(kind, &m.value)).collect();
    let actual_norm: BTreeSet<String> =
        actual_entries.iter().map(|e| normalize_exclusion_for_compare(kind, e)).collect();
    let gp_norm: BTreeSet<String> = gp_entries.iter().map(|e| normalize_exclusion_for_compare(kind, e)).collect();

    let agent_added_readback_norm: BTreeSet<String> =
        agent_added.iter().map(|e| normalize_exclusion_for_compare(kind, &e.readback_text)).collect();
    let agent_added_active_policy_norm: BTreeSet<String> = agent_added
        .iter()
        .filter(|e| actual_norm.contains(&normalize_exclusion_for_compare(kind, &e.readback_text)))
        .map(|e| normalize_exclusion_for_compare(kind, &e.policy_text))
        .collect();

    // Unlisted entries (`DF-34`, `DF-59`, `DF-63`): on the machine, neither in policy nor tracked as agent-added.
    let mut unlisted = Vec::new();
    let mut to_remove_unlisted = Vec::new();
    for entry in actual_entries {
        let norm = normalize_exclusion_for_compare(kind, entry);
        if desired_norm.contains(&norm) || agent_added_readback_norm.contains(&norm) {
            continue;
        }
        let owner = if gp_norm.contains(&norm) {
            Some(PolicyOwner::GroupPolicy)
        } else if actual_state.controlled_configuration_enforced {
            Some(PolicyOwner::ControlledConfiguration)
        } else {
            None
        };
        if remove_unlisted && owner.is_none() {
            to_remove_unlisted.push(entry.clone());
        }
        unlisted.push(UnlistedExclusion { value: entry.clone(), owner });
    }

    // `DF-64`: under observation-only mode, report unlisted exclusions (read-only) with zero local writes while
    // preserving `DF-36` (`not_auditable`) and `DF-10` (`error`) above.
    if gate == MachineGate::NotEnforcedObservationOnly {
        return SetDiff {
            state: ComplianceState::NotEnforced,
            detail: ComplianceDetail::NotEnforced(NotEnforcedReason::ObservationOnly),
            to_add: Vec::new(),
            to_remove_own: Vec::new(),
            to_remove_unlisted: Vec::new(),
            unlisted,
        };
    }

    // Policy entries missing on the machine (`DF-33`, `DF-63`).
    let mut to_add = Vec::new();
    for member in &desired.members {
        let norm = normalize_exclusion_for_compare(kind, &member.value);
        if !actual_norm.contains(&norm) && !agent_added_active_policy_norm.contains(&norm) {
            to_add.push(member.value.clone());
        }
    }

    // OwnRMM-added entries that were removed from policy (`DF-63`): remove unconditionally, no unlisted alert.
    let mut to_remove_own = Vec::new();
    for tracked in agent_added {
        let policy_norm = normalize_exclusion_for_compare(kind, &tracked.policy_text);
        let readback_norm = normalize_exclusion_for_compare(kind, &tracked.readback_text);
        if !desired_norm.contains(&policy_norm)
            && actual_norm.contains(&readback_norm)
            && !gp_norm.contains(&readback_norm)
        {
            to_remove_own.push(tracked.clone());
        }
    }

    // `DF-37`: when `DisableLocalAdminMerge == 1`, locally added exclusions do not apply; if the policy
    // specifies exclusions or requires local changes, report `managed_elsewhere` and make no writes.
    if actual_state.disable_local_admin_merge
        && (!desired.members.is_empty() || !to_remove_own.is_empty() || !to_remove_unlisted.is_empty())
    {
        return SetDiff {
            state: ComplianceState::ManagedElsewhere,
            detail: ComplianceDetail::ManagedElsewhere(PolicyOwner::GroupPolicy),
            to_add: Vec::new(),
            to_remove_own: Vec::new(),
            to_remove_unlisted: Vec::new(),
            unlisted,
        };
    }

    if to_add.is_empty() && to_remove_own.is_empty() && to_remove_unlisted.is_empty() {
        return SetDiff {
            state: ComplianceState::Compliant,
            detail: ComplianceDetail::None,
            to_add,
            to_remove_own,
            to_remove_unlisted,
            unlisted,
        };
    }

    if let Some(owner) = pre_write_owner(setting_name, actual_state) {
        return SetDiff {
            state: ComplianceState::ManagedElsewhere,
            detail: ComplianceDetail::ManagedElsewhere(owner),
            to_add: Vec::new(),
            to_remove_own: Vec::new(),
            to_remove_unlisted: Vec::new(),
            unlisted,
        };
    }

    SetDiff {
        state: ComplianceState::Drift,
        detail: ComplianceDetail::None,
        to_add,
        to_remove_own,
        to_remove_unlisted,
        unlisted,
    }
}

fn gate_override(gate: MachineGate) -> Option<(ComplianceState, ComplianceDetail)> {
    match gate {
        MachineGate::Enforce | MachineGate::NotEnforcedObservationOnly => None,
        MachineGate::NotEnforcedServerUndeclared => Some((
            ComplianceState::NotEnforced,
            ComplianceDetail::NotEnforced(NotEnforcedReason::ServerAntivirusUndeclared),
        )),
        MachineGate::ManagedElsewhereOtherAv => {
            Some((ComplianceState::ManagedElsewhere, ComplianceDetail::ManagedElsewhere(PolicyOwner::OtherAntivirus)))
        }
        MachineGate::DefenderOff => Some((ComplianceState::DefenderOff, ComplianceDetail::None)),
    }
}

fn pre_write_owner(setting_name: &str, actual: &DefenderActualState) -> Option<PolicyOwner> {
    if actual.controlled_configuration_enforced {
        return Some(PolicyOwner::ControlledConfiguration);
    }
    if actual.group_policy_owned.contains(setting_name) {
        return Some(PolicyOwner::GroupPolicy);
    }
    if actual.flapping_managed_elsewhere.contains(setting_name) {
        return Some(PolicyOwner::Unknown);
    }
    None
}

fn network_protection_dependencies(actual: &DefenderActualState) -> Vec<UnmetDependency> {
    let mut deps = Vec::new();
    if actual.running_mode != DefenderRunningMode::Active {
        deps.push(UnmetDependency::DefenderNotActive);
    }
    if actual.realtime_protection.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::RealtimeProtectionOff);
    }
    if actual.behavior_monitoring.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::BehaviorMonitoringOff);
    }
    if actual.cloud_protection.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::CloudProtectionOff);
    }
    deps
}

fn cloud_block_dependencies(actual: &DefenderActualState) -> Vec<UnmetDependency> {
    let mut deps = Vec::new();
    if actual.cloud_protection.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::CloudProtectionOff);
    }
    deps
}

fn cloud_timeout_dependencies(actual: &DefenderActualState) -> Vec<UnmetDependency> {
    let mut deps = Vec::new();
    if actual.cloud_protection.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::CloudProtectionOff);
    }
    if actual.block_at_first_sight.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::BlockAtFirstSightOff);
    }
    if actual.sample_submission.as_value() == Some(&SampleSubmission::Never) {
        deps.push(UnmetDependency::SampleSubmissionNever);
    }
    deps
}

fn asr_rule_dependencies(
    guid: &Id,
    desired: &PolicyValue<AsrRuleMode>,
    actual: &DefenderActualState,
) -> Vec<UnmetDependency> {
    let mut deps = Vec::new();
    if actual.running_mode != DefenderRunningMode::Active {
        deps.push(UnmetDependency::DefenderNotActive);
    }
    if actual.realtime_protection.as_value() != Some(&Toggle::On) {
        deps.push(UnmetDependency::RealtimeProtectionOff);
    }
    if let Some(spec) = asr_rule_by_guid(guid.as_str())
        && spec.requires_cloud
        && actual.cloud_protection.as_value() != Some(&Toggle::On)
    {
        deps.push(UnmetDependency::CloudProtectionOff);
    }
    if matches!(desired, PolicyValue::Known(AsrRuleMode::Warn)) {
        if !version_at_least(actual.platform_version.as_deref(), ASR_WARN_MIN_PLATFORM) {
            deps.push(UnmetDependency::WarnRequiresPlatform { actual: actual.platform_version.clone() });
        }
        if !version_at_least(actual.engine_version.as_deref(), ASR_WARN_MIN_ENGINE) {
            deps.push(UnmetDependency::WarnRequiresEngine { actual: actual.engine_version.clone() });
        }
    }
    deps
}

/// Normalizes an exclusion entry for desired-vs-actual comparison per `DF-32`.
///
/// Paths, extensions, processes and ASR paths are compared case-insensitively with trailing `\` and `/`
/// separators removed; environment variables and wildcards are left as written (`DF-32`). IP addresses and CIDR
/// prefixes are compared case-insensitively without IPv6 canonicalization (`DF-32`, §11 item 7).
#[must_use]
pub fn normalize_exclusion_for_compare(kind: ExclusionKind, entry: &str) -> String {
    match kind {
        ExclusionKind::Path | ExclusionKind::Extension | ExclusionKind::Process | ExclusionKind::AsrPath => {
            let trimmed = entry.trim_end_matches(['\\', '/']);
            trimmed.to_lowercase()
        }
        ExclusionKind::IpAddress => entry.to_ascii_lowercase(),
    }
}

/// Compares a 4-part dotted Defender version string against a minimum required version (`DF-23`).
#[must_use]
pub fn version_at_least(actual: Option<&str>, required: (u32, u32, u32, u32)) -> bool {
    let Some(raw) = actual else {
        return false;
    };
    let mut parts = raw.trim().split('.');
    let Some(a) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(b) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(c) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    let Some(d) = parts.next().and_then(|s| s.parse::<u32>().ok()) else {
        return false;
    };
    if parts.next().is_some() {
        return false;
    }
    (a, b, c, d) >= required
}
