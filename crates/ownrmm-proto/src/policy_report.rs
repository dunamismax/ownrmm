//! Policy compliance and observation reports (`docs/spec/protocol.md`, PR-173 to PR-177;
//! `docs/spec/defender-baseline.md`, DF-12 to DF-18, DF-26, DF-39, DF-46, DF-48, DF-53, DF-55 to DF-59,
//! DF-62; `docs/spec/multi-tenancy.md`, MT-113 to MT-115).
//!
//! This module is pure. It reads no clock and touches no I/O, so the server, the policy engine, the agent
//! and the tests share one deterministic wire contract.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::channel::Hello;
use crate::encoding::{Id, Sha256Hex, is_name, require, text_within};
use crate::error::{DecodeError, EncodeError};
use crate::intent::{MAX_FLOOR_SETTING_NAMES, validate_floor_setting_names};
use crate::inventory::InventoryTimeSource;
use crate::json::{self, MAX_INT, Value};
use crate::policy::{ASR_RULES, DEFENDER_FAMILY, ExclusionKind, SchemaVersion};

/// The optional protocol v1 feature that carries policy compliance reports (`PR-122`, `PR-173`, `PR-177`).
pub const POLICY_REPORT_FEATURE: &str = "policy.report.v1";

/// Maximum setting entries in a single `policy.report` frame (`PR-173`).
pub const MAX_REPORT_SETTINGS: usize = 256;

/// Maximum canonical UTF-8 byte length of a setting's `desired` or `actual` JSON value (`PR-173`).
pub const MAX_REPORT_SETTING_VALUE_BYTES: usize = 65_536;

/// Maximum UTF-8 byte length of a setting's `reason` string (`PR-173`, `compliance_reason_length`).
pub const MAX_REPORT_REASON_BYTES: usize = 256;

/// Maximum entries in a setting's `unmet_dependencies` array (`PR-173`).
pub const MAX_REPORT_UNMET_DEPENDENCIES: usize = 16;

/// Maximum UTF-8 byte length of one dependency code (`PR-173`).
pub const MAX_REPORT_DEPENDENCY_BYTES: usize = 64;

/// Maximum entries in `defender.registered_antivirus` (`PR-173`, `DF-48`).
pub const MAX_REPORT_REGISTERED_AV: usize = 32;

/// Maximum entries in `defender.unmanaged_asr_rules` (`PR-173`, `DF-26`).
pub const MAX_REPORT_UNMANAGED_ASR_RULES: usize = 64;

/// Maximum unlisted exclusion entries listed per kind (`PR-173`, `DF-62`).
pub const MAX_REPORT_UNLISTED_PER_KIND: usize = 64;

/// Maximum UTF-8 byte length of one unlisted exclusion entry (`PR-173`, `DF-62`).
pub const MAX_REPORT_UNLISTED_ENTRY_BYTES: usize = 1_024;

/// Maximum UTF-8 byte length of short Defender metadata text fields (`PR-173`).
pub const MAX_REPORT_META_TEXT_BYTES: usize = 64;

/// Maximum UTF-8 byte length of a registered antivirus display name (`PR-173`).
pub const MAX_REPORT_AV_NAME_BYTES: usize = 128;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// All 22 Defender schema `1.0` scalar and set setting names accepted in `policy.report.settings` (`PR-174`).
/// Bare map names (`asr_rules`, `asr_rule_exclusions`) are excluded because map entries are reported per GUID.
pub const DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS: [&str; 22] = [
    "realtime_protection",
    "behavior_monitoring",
    "ioav_protection",
    "script_scanning",
    "network_protection",
    "pua_protection",
    "cloud_protection",
    "cloud_block_level",
    "cloud_extended_timeout_s",
    "block_at_first_sight",
    "sample_submission",
    "remove_unlisted_exclusions",
    "expect_tamper_protection",
    "signature_max_age_hours",
    "drift_interval_minutes",
    "server_primary_antivirus",
    "enforcement_mode",
    "exclusion_paths",
    "exclusion_extensions",
    "exclusion_processes",
    "exclusion_ip_addresses",
    "asr_exclusions",
];

/// Canonical `unmet_dependencies` codes for Defender `1.0` (`PR-173`, `DF-18`, `DF-23`, `DF-27`).
pub mod dependency_code {
    /// Defender engine is not in `Active` mode (`DF-18`, `DF-27`).
    pub const DEFENDER_NOT_ACTIVE: &str = "defender_not_active";
    /// `realtime_protection` is not `on` (`DF-18`, `DF-27`).
    pub const REALTIME_PROTECTION_OFF: &str = "realtime_protection_off";
    /// `behavior_monitoring` is not `on` (`DF-18`).
    pub const BEHAVIOR_MONITORING_OFF: &str = "behavior_monitoring_off";
    /// `cloud_protection` is not `on` (`DF-18`, `DF-27`).
    pub const CLOUD_PROTECTION_OFF: &str = "cloud_protection_off";
    /// `block_at_first_sight` is not `on` (`DF-18`).
    pub const BLOCK_AT_FIRST_SIGHT_OFF: &str = "block_at_first_sight_off";
    /// `sample_submission` is `never` (`DF-18`).
    pub const SAMPLE_SUBMISSION_NEVER: &str = "sample_submission_never";
    /// ASR `warn` mode requires Defender platform `>= 4.18.2008.9` (`DF-23`).
    pub const WARN_REQUIRES_PLATFORM: &str = "warn_requires_platform";
    /// ASR `warn` mode requires Defender engine `>= 1.1.17400.5` (`DF-23`).
    pub const WARN_REQUIRES_ENGINE: &str = "warn_requires_engine";
}

/// Whether a connection carries the `policy.report.v1` feature: both peers announced [`POLICY_REPORT_FEATURE`]
/// (`PR-122`, `PR-149`, `PR-177`).
#[must_use]
pub fn policy_report_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == POLICY_REPORT_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// All nine `DF-56` per-setting compliance states, ordered in exact `DF-56` precedence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ComplianceState {
    /// Machine cannot have this setting (`DF-2`, `DF-7`, `DF-24`, `DF-29`, `MT-59`, `MT-61`).
    NotApplicable,
    /// Agent is holding back on purpose (`DF-19`, `DF-22`, `DF-60`).
    NotEnforced,
    /// Defender is not active and no other antivirus accounts for it (`DF-46`).
    DefenderOff,
    /// Another authority owns the setting (`DF-39`, `DF-37`, `DF-46`, `DF-53`, `DF-60`).
    ManagedElsewhere,
    /// Exclusions cannot be read (`DF-36`).
    NotAuditable,
    /// Value could not be read or is unknown to this baseline (`DF-10`, `DF-16`).
    Error,
    /// Value matches policy, or is stronger than a `builtin` floor (`DF-61`).
    Compliant,
    /// Value differed, agent wrote it, and read-back held (`DF-53`, `DF-56`).
    Repaired,
    /// Value differs and needs writing (pre-write diff) or write failed (post-write report, `DF-56`).
    Drift,
}

impl ComplianceState {
    /// All nine `DF-56` states in exact precedence order.
    pub const ALL: [Self; 9] = [
        Self::NotApplicable,
        Self::NotEnforced,
        Self::DefenderOff,
        Self::ManagedElsewhere,
        Self::NotAuditable,
        Self::Error,
        Self::Compliant,
        Self::Repaired,
        Self::Drift,
    ];

    /// Canonical wire and database string (`DF-56`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotApplicable => "not_applicable",
            Self::NotEnforced => "not_enforced",
            Self::DefenderOff => "defender_off",
            Self::ManagedElsewhere => "managed_elsewhere",
            Self::NotAuditable => "not_auditable",
            Self::Error => "error",
            Self::Compliant => "compliant",
            Self::Repaired => "repaired",
            Self::Drift => "drift",
        }
    }

    /// Parses one of the nine canonical `DF-56` state names.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "not_applicable" => Some(Self::NotApplicable),
            "not_enforced" => Some(Self::NotEnforced),
            "defender_off" => Some(Self::DefenderOff),
            "managed_elsewhere" => Some(Self::ManagedElsewhere),
            "not_auditable" => Some(Self::NotAuditable),
            "error" => Some(Self::Error),
            "compliant" => Some(Self::Compliant),
            "repaired" => Some(Self::Repaired),
            "drift" => Some(Self::Drift),
            _ => None,
        }
    }
}

/// Authority that owns a setting instead of OwnRMM (`DF-39`, `DF-46`, `DF-53`, `DF-59`, `DF-60`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyOwner {
    /// Another active or declared third-party antivirus owns protection (`DF-46`, `DF-60`).
    OtherAntivirus,
    /// `ControlledConfigurationState` enforces configuration protection (`DF-39` check 2).
    ControlledConfiguration,
    /// Setting exists under `HKLM\SOFTWARE\Policies\Microsoft\Windows Defender` (`DF-39` check 3, `DF-37`, `DF-59`).
    GroupPolicy,
    /// Tamper Protection rejected a write on a tamper-protected setting (`DF-39` check 4).
    TamperProtection,
    /// Intune / Configuration Manager / `Policy Manager` MDM key owns the setting (`DF-39` check 5).
    Mdm,
    /// Unexplained reversion or flapping suppression (`DF-39` check 6, `DF-53`, `DF-59`).
    Unknown,
}

impl PolicyOwner {
    /// All six canonical `DF-39` owners.
    pub const ALL: [Self; 6] = [
        Self::OtherAntivirus,
        Self::ControlledConfiguration,
        Self::GroupPolicy,
        Self::TamperProtection,
        Self::Mdm,
        Self::Unknown,
    ];

    /// Canonical wire and database string (`DF-39`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::OtherAntivirus => "other_antivirus",
            Self::ControlledConfiguration => "controlled_configuration",
            Self::GroupPolicy => "group_policy",
            Self::TamperProtection => "tamper_protection",
            Self::Mdm => "mdm",
            Self::Unknown => "unknown",
        }
    }

    /// Parses one of the six canonical `DF-39` owner names.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "other_antivirus" => Some(Self::OtherAntivirus),
            "controlled_configuration" => Some(Self::ControlledConfiguration),
            "group_policy" => Some(Self::GroupPolicy),
            "tamper_protection" => Some(Self::TamperProtection),
            "mdm" => Some(Self::Mdm),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Defender's classified running mode (`DF-12`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum DefenderRunningMode {
    /// `AMRunningMode == "Normal"` (or `EDR Block Mode` with `ForceDefenderPassiveMode == 0`) and service enabled.
    Active,
    /// `Passive`, `Passive mode`, `SxS Passive Mode`, or `EDR Block Mode` without `ForceDefenderPassiveMode == 0`.
    Passive,
    /// Disabled, service off, missing, or unknown running mode (`DF-12`).
    Off,
}

impl DefenderRunningMode {
    /// Canonical wire string (`DF-12`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Passive => "passive",
            Self::Off => "off",
        }
    }

    /// Parses one of the three running modes.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "active" => Some(Self::Active),
            "passive" => Some(Self::Passive),
            "off" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Reported state of a Windows Security Center registered antivirus product (`DF-48`, `PR-173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AntivirusRegistrationState {
    /// Actively protecting.
    On,
    /// Turned off.
    Off,
    /// Temporarily snoozed.
    Snoozed,
    /// Expired subscription/state.
    Expired,
}

impl AntivirusRegistrationState {
    /// Canonical wire string (`DF-48`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::On => "on",
            Self::Off => "off",
            Self::Snoozed => "snoozed",
            Self::Expired => "expired",
        }
    }

    /// Parses one of the four WSC antivirus states.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "on" => Some(Self::On),
            "off" => Some(Self::Off),
            "snoozed" => Some(Self::Snoozed),
            "expired" => Some(Self::Expired),
            _ => None,
        }
    }
}

/// One Windows Security Center registered antivirus product (`DF-48`, `PR-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct RegisteredAntivirus {
    /// Display name reported by Security Center: 1..=128 bytes, no control chars.
    pub name: String,
    /// Protection state (`DF-48`).
    pub state: AntivirusRegistrationState,
    /// Whether WSC reports its definitions as up to date, if known.
    pub signatures_up_to_date: Option<bool>,
}

/// One local exclusion not allowed by policy, with its detected owner if known (`DF-59`, `DF-62`, `PR-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UnlistedExclusionEntry {
    /// Unlisted exclusion string, truncated on a UTF-8 char boundary to at most 1,024 bytes, no NUL.
    pub value: String,
    /// Authority that wrote the exclusion, if known (`DF-59`).
    pub owner: Option<PolicyOwner>,
}

/// Bounded unlisted exclusions reported for one [`ExclusionKind`] (`DF-59`, `DF-62`, `PR-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UnlistedExclusionBucket {
    /// True count of unlisted exclusions of this kind observed on the machine (`1..=2^53-1`).
    pub total_count: u64,
    /// Up to 64 sampled entries (`0..=64` allowed when frame budget leaves room for `total_count` only).
    pub entries: Vec<UnlistedExclusionEntry>,
}

/// Family-level Microsoft Defender observation accompanying setting compliance states (`DF-57`, `PR-173`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DefenderReportObservation {
    /// Classified Defender running mode (`DF-12`).
    pub running_mode: DefenderRunningMode,
    /// Raw `AMRunningMode` string when reported (`DF-12`).
    pub raw_running_mode: Option<String>,
    /// Whether `DisableAntiSpyware` exists under Group Policy (`DF-46`).
    pub disable_antispyware_gpo: Option<bool>,
    /// `IsTamperProtected` (`None` means unknown, `DF-13`).
    pub tamper_protected: Option<bool>,
    /// `TamperProtectionSource` (`DF-13`).
    pub tamper_protection_source: Option<String>,
    /// Whole UTC hours since last signature update (`None` when unknown or `signature_never_updated == true`, `DF-14`).
    pub signature_age_hours: Option<u64>,
    /// `true` when `AntivirusSignatureLastUpdated` is null or age is `65535` (`DF-14`).
    pub signature_never_updated: bool,
    /// `AntivirusSignatureVersion` (`DF-57`).
    pub signature_version: Option<String>,
    /// `AMProductVersion` (`DF-57`).
    pub product_version: Option<String>,
    /// `AMEngineVersion` (`DF-57`).
    pub engine_version: Option<String>,
    /// `ManagedDefenderProductType` (`DF-57`, section 3).
    pub managed_defender_product_type: Option<u32>,
    /// `ControlledConfigurationState` (`DF-57`, section 3).
    pub controlled_configuration_state: Option<String>,
    /// Whether Windows Security Center could be read (`DF-48`).
    pub security_center_available: Option<bool>,
    /// Registered antivirus products (`DF-48`, at most 32).
    pub registered_antivirus: Vec<RegisteredAntivirus>,
    /// Extra ASR rule GUIDs present on the machine outside the managed catalog (`DF-26`, at most 64).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, string>"))]
    pub unmanaged_asr_rules: BTreeMap<Id, String>,
    /// Unlisted exclusions grouped by kind (`DF-59`, `DF-62`).
    #[cfg_attr(
        any(test, feature = "typescript"),
        ts(type = "Partial<Record<ExclusionKind, UnlistedExclusionBucket>>")
    )]
    pub unlisted_exclusions: BTreeMap<ExclusionKind, UnlistedExclusionBucket>,
}

/// Compliance outcome reported for one setting (`DF-56`, `PR-173`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicySettingReport {
    /// Exactly one of the nine `DF-56` compliance states.
    pub state: ComplianceState,
    /// Machine-readable reason (`not_applicable`, `not_enforced`, `not_auditable`, `error`, optional on
    /// `defender_off`/`drift`, forbidden on `compliant`/`repaired`/`managed_elsewhere`).
    pub reason: Option<String>,
    /// Controlling authority (required iff `state == ManagedElsewhere`, forbidden otherwise, `DF-39`).
    pub owner: Option<PolicyOwner>,
    /// Desired value evaluated by the agent (`<= 65,536` canonical bytes, no `\u0000`).
    pub desired: Option<Value>,
    /// Actual value read from the machine (or value found before repair for `repaired`, `DF-53`, `DF-56`).
    pub actual: Option<Value>,
    /// Unmet operational dependencies, strictly sorted and unique (`DF-18`, `DF-23`, `DF-27`, `DF-56`).
    pub unmet_dependencies: Vec<String>,
}

/// `policy.report`: agent → server compliance and observation report for one family (`PR-173`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReport {
    /// Unique identifier for this cycle's report, kept identical across retries and replays (`PR-173`).
    pub report_id: Id,
    /// Strictly monotonic per-device, per-family report sequence (`1..=2^53-1`).
    pub sequence: u64,
    /// Policy family name (`^[a-z][a-z0-9_]{0,31}$`).
    pub family: String,
    /// Family schema version `"<major>.<minor>"` (`major >= 1`).
    pub schema_version: SchemaVersion,
    /// Hash of the compiled policy evaluated, or `None` if no verified policy is held (`DF-55`, `DF-57`).
    pub policy_sha256: Option<Sha256Hex>,
    /// Endpoint collection timestamp in Unix milliseconds (`PR-15`, `PR-176`).
    pub collected_at_ms: u64,
    /// Clock source that produced `collected_at_ms` (`PR-53`, `PR-176`).
    pub time_source: InventoryTimeSource,
    /// Whether the cycle began or settled without an uninterrupted active authenticated channel session (`PR-173`, `Q-50`, `Q-264`).
    pub collected_offline: bool,
    /// Per-setting compliance outcomes keyed by canonical setting name (at most 256).
    pub settings: BTreeMap<String, PolicySettingReport>,
    /// Defender family-level observation (required iff `family == "defender"`).
    pub defender: Option<DefenderReportObservation>,
    /// Settings raised above the held policy by the protection floor (`PR-275`, `PF-5`). Omitted when empty.
    pub raised_settings: Vec<String>,
}

/// Status of a `policy.report_ack` reply (`PR-174`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReportAckStatus {
    /// Report was stored as the new latest observation for `(device, family)`.
    Accepted,
    /// Identical `(family, sequence, report_id)` was already committed (idempotent replay).
    Duplicate,
    /// Sequence was older than stored (or equal sequence with a different `report_id`); nothing changed.
    Stale,
    /// Structurally valid frame was refused on semantic or lifecycle grounds.
    Rejected,
}

impl PolicyReportAckStatus {
    /// Canonical wire string (`PR-174`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::Stale => "stale",
            Self::Rejected => "rejected",
        }
    }

    /// Parses one of the four acknowledgement statuses.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "accepted" => Some(Self::Accepted),
            "duplicate" => Some(Self::Duplicate),
            "stale" => Some(Self::Stale),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Reason a structurally valid `policy.report` was rejected (`PR-174`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PolicyReportRejectReason {
    /// Policy family is not supported by this server.
    UnsupportedFamily,
    /// Major schema version is not supported by this server.
    UnsupportedSchema,
    /// Family-specific semantic validation failed (e.g. unknown setting key on `1.0`).
    InvalidReport,
    /// Tenant is archived and read-only (`MT-7`).
    ArchivedTenant,
}

impl PolicyReportRejectReason {
    /// Canonical wire string (`PR-174`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::UnsupportedFamily => "unsupported_family",
            Self::UnsupportedSchema => "unsupported_schema",
            Self::InvalidReport => "invalid_report",
            Self::ArchivedTenant => "archived_tenant",
        }
    }

    /// Parses one of the four rejection reasons.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "unsupported_family" => Some(Self::UnsupportedFamily),
            "unsupported_schema" => Some(Self::UnsupportedSchema),
            "invalid_report" => Some(Self::InvalidReport),
            "archived_tenant" => Some(Self::ArchivedTenant),
            _ => None,
        }
    }
}

/// `policy.report_ack`: server → agent reply to `policy.report` (`PR-174`). Travels with `re`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyReportAck {
    /// Echoed from `policy.report.report_id`.
    pub report_id: Id,
    /// Echoed from `policy.report.family`.
    pub family: String,
    /// Echoed from `policy.report.sequence`.
    pub sequence: u64,
    /// Outcome of processing the report.
    pub status: PolicyReportAckStatus,
    /// Latest committed sequence for `(device, family)` on `accepted`, `duplicate`, and `stale`.
    pub accepted_sequence: Option<u64>,
    /// Latest committed `report_id` for `(device, family)` on `accepted`, `duplicate`, and `stale`.
    pub accepted_report_id: Option<Id>,
    /// Rejection reason when `status == Rejected`.
    pub reason: Option<PolicyReportRejectReason>,
}

// ---------------------------------------------------------------------------------------------------------
// Validation helpers
// ---------------------------------------------------------------------------------------------------------

/// Returns `true` if `name` is a valid policy family name (`^[a-z][a-z0-9_]{0,31}$`).
#[must_use]
pub fn is_valid_family_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && is_name(name, 32, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Returns `true` if `name` matches `app.compliance`'s `compliance_setting_form` (`^[a-z0-9][a-z0-9_.-]{0,95}$`).
#[must_use]
pub fn is_valid_setting_name(name: &str) -> bool {
    let bytes = name.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && is_name(name, 96, |byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b'-')
        })
}

/// Returns `true` if `code` matches `PR-173`'s dependency code syntax (1..=64 bytes from `[a-z0-9_.:-]`).
#[must_use]
pub fn is_valid_dependency_code(code: &str) -> bool {
    is_name(code, MAX_REPORT_DEPENDENCY_BYTES, |byte| {
        byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'.' | b':' | b'-')
    })
}

/// Returns `true` if `key` is a valid setting key for Defender schema `1.0` (`PR-174`).
#[must_use]
pub fn is_valid_defender_v1_0_setting_key(key: &str) -> bool {
    if DEFENDER_V1_0_SCALAR_AND_SET_SETTINGS.contains(&key) {
        return true;
    }
    if let Some(guid) = key.strip_prefix("asr_rules.").or_else(|| key.strip_prefix("asr_rule_exclusions.")) {
        return ASR_RULES.iter().any(|rule| rule.guid == guid);
    }
    false
}

/// Returns `true` if any string or object key inside `value` contains U+0000 (`\0`), which PostgreSQL `jsonb`
/// rejects with SQLSTATE `22P05` (`PR-173`).
#[must_use]
pub fn json_has_nul(value: &Value) -> bool {
    match value {
        Value::Null | Value::Bool(_) | Value::Int(_) => false,
        Value::Str(text) => text.contains('\0'),
        Value::Array(items) => items.iter().any(json_has_nul),
        Value::Object(members) => members.iter().any(|(k, v)| k.contains('\0') || json_has_nul(v)),
    }
}

fn validate_nonempty_no_ctrl(text: &str, max_bytes: usize) -> Result<(), DecodeError> {
    require(!text.is_empty())?;
    text_within(text, max_bytes)?;
    require(!text.chars().any(char::is_control))
}

fn validate_opt_nonempty_no_ctrl(text: Option<&str>, max_bytes: usize) -> Result<(), DecodeError> {
    match text {
        Some(value) => validate_nonempty_no_ctrl(value, max_bytes),
        None => Ok(()),
    }
}

fn validate_json_setting_value(value: Option<&Value>) -> Result<(), DecodeError> {
    let Some(val) = value else {
        return Ok(());
    };
    require(!json_has_nul(val))?;
    let canonical = json::to_canonical(val);
    require(canonical.len() <= MAX_REPORT_SETTING_VALUE_BYTES)
}

/// Computes the canonical `PR-175` item 1 `policy_hello_sha256` fingerprint covering `(agent.target,
/// agent.version, policy_schemas)`.
///
/// # Errors
///
/// [`EncodeError`] if canonical encoding fails (unreachable for a validated [`Hello`]).
pub fn policy_hello_fingerprint(hello: &Hello) -> Result<Sha256Hex, EncodeError> {
    let mut schemas = BTreeMap::new();
    for (family, &major) in &hello.policy_schemas {
        schemas.insert(family.clone(), Value::Int(i64::from(major)));
    }
    let mut root = BTreeMap::new();
    root.insert("agent_target".to_owned(), Value::Str(hello.agent.target.clone()));
    root.insert("agent_version".to_owned(), Value::Str(hello.agent.version.to_string()));
    root.insert("policy_schemas".to_owned(), Value::Object(schemas));
    let canonical = json::to_canonical(&Value::Object(root));
    Ok(Sha256Hex::of(&canonical))
}

// ---------------------------------------------------------------------------------------------------------
// Validation + Value codecs (PR-12 unknown-member tolerance, no explicit null on known optional members)
// ---------------------------------------------------------------------------------------------------------

fn req_str<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Result<&'a str, DecodeError> {
    match map.get(key) {
        Some(Value::Str(text)) => Ok(text.as_str()),
        _ => Err(DecodeError::Invalid),
    }
}

fn opt_str<'a>(map: &'a BTreeMap<String, Value>, key: &str) -> Result<Option<&'a str>, DecodeError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::Str(text)) => Ok(Some(text.as_str())),
        Some(_) => Err(DecodeError::Invalid),
    }
}

fn req_u64(map: &BTreeMap<String, Value>, key: &str) -> Result<u64, DecodeError> {
    match map.get(key) {
        Some(Value::Int(n)) if *n >= 0 => Ok(n.unsigned_abs()),
        _ => Err(DecodeError::Invalid),
    }
}

fn opt_u64(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<u64>, DecodeError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::Int(n)) if *n >= 0 => Ok(Some(n.unsigned_abs())),
        Some(_) => Err(DecodeError::Invalid),
    }
}

fn req_bool(map: &BTreeMap<String, Value>, key: &str) -> Result<bool, DecodeError> {
    match map.get(key) {
        Some(Value::Bool(flag)) => Ok(*flag),
        _ => Err(DecodeError::Invalid),
    }
}

fn opt_bool(map: &BTreeMap<String, Value>, key: &str) -> Result<Option<bool>, DecodeError> {
    match map.get(key) {
        None => Ok(None),
        Some(Value::Bool(flag)) => Ok(Some(*flag)),
        Some(_) => Err(DecodeError::Invalid),
    }
}

impl RegisteredAntivirus {
    /// Validates every field of a registered antivirus entry (`PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `name` breaks bounds or contains control characters.
    pub fn validate(&self) -> Result<(), DecodeError> {
        validate_nonempty_no_ctrl(&self.name, MAX_REPORT_AV_NAME_BYTES)
    }

    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let name = req_str(map, "name")?.to_owned();
        let state = AntivirusRegistrationState::parse(req_str(map, "state")?).ok_or(DecodeError::Invalid)?;
        let signatures_up_to_date = opt_bool(map, "signatures_up_to_date")?;
        let item = Self { name, state, signatures_up_to_date };
        item.validate()?;
        Ok(item)
    }

    fn to_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("name".to_owned(), Value::Str(self.name.clone()));
        map.insert("state".to_owned(), Value::Str(self.state.as_str().to_owned()));
        if let Some(up_to_date) = self.signatures_up_to_date {
            map.insert("signatures_up_to_date".to_owned(), Value::Bool(up_to_date));
        }
        Value::Object(map)
    }
}

impl UnlistedExclusionEntry {
    /// Validates one unlisted exclusion entry (`DF-59`, `DF-62`, `PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `value` is empty, over 1,024 bytes, or contains NUL.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(!self.value.is_empty())?;
        text_within(&self.value, MAX_REPORT_UNLISTED_ENTRY_BYTES)?;
        require(!self.value.contains('\0'))
    }

    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let val = req_str(map, "value")?.to_owned();
        let owner = match opt_str(map, "owner")? {
            None => None,
            Some(text) => Some(PolicyOwner::parse(text).ok_or(DecodeError::Invalid)?),
        };
        let entry = Self { value: val, owner };
        entry.validate()?;
        Ok(entry)
    }

    fn to_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("value".to_owned(), Value::Str(self.value.clone()));
        if let Some(owner) = self.owner {
            map.insert("owner".to_owned(), Value::Str(owner.as_str().to_owned()));
        }
        Value::Object(map)
    }
}

impl UnlistedExclusionBucket {
    /// Validates one unlisted exclusion bucket (`DF-62`, `PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on out-of-range counts, too many entries, or invalid entry text.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.total_count))?;
        require(self.entries.len() <= MAX_REPORT_UNLISTED_PER_KIND)?;
        require(u64::try_from(self.entries.len()).unwrap_or(u64::MAX) <= self.total_count)?;
        for entry in &self.entries {
            entry.validate()?;
        }
        Ok(())
    }

    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let total_count = req_u64(map, "total_count")?;
        let Some(Value::Array(raw_entries)) = map.get("entries") else {
            return Err(DecodeError::Invalid);
        };
        require(raw_entries.len() <= MAX_REPORT_UNLISTED_PER_KIND)?;
        let mut entries = Vec::with_capacity(raw_entries.len());
        for raw in raw_entries {
            entries.push(UnlistedExclusionEntry::from_value(raw)?);
        }
        let bucket = Self { total_count, entries };
        bucket.validate()?;
        Ok(bucket)
    }

    fn to_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("total_count".to_owned(), Value::Int(i64::try_from(self.total_count).unwrap_or(MAX_INT)));
        map.insert(
            "entries".to_owned(),
            Value::Array(self.entries.iter().map(UnlistedExclusionEntry::to_value).collect()),
        );
        Value::Object(map)
    }
}

impl DefenderReportObservation {
    /// Validates every field of a Defender family observation (`PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field exceeds bounds or breaks cross-field invariants.
    pub fn validate(&self) -> Result<(), DecodeError> {
        validate_opt_nonempty_no_ctrl(self.raw_running_mode.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        validate_opt_nonempty_no_ctrl(self.tamper_protection_source.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        if let Some(age) = self.signature_age_hours {
            require(!self.signature_never_updated)?;
            require(age <= MAX_INT_U64)?;
        }
        validate_opt_nonempty_no_ctrl(self.signature_version.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        validate_opt_nonempty_no_ctrl(self.product_version.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        validate_opt_nonempty_no_ctrl(self.engine_version.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        validate_opt_nonempty_no_ctrl(self.controlled_configuration_state.as_deref(), MAX_REPORT_META_TEXT_BYTES)?;
        require(self.registered_antivirus.len() <= MAX_REPORT_REGISTERED_AV)?;
        for av in &self.registered_antivirus {
            av.validate()?;
        }
        require(self.unmanaged_asr_rules.len() <= MAX_REPORT_UNMANAGED_ASR_RULES)?;
        for mode in self.unmanaged_asr_rules.values() {
            validate_nonempty_no_ctrl(mode, MAX_REPORT_META_TEXT_BYTES)?;
        }
        for bucket in self.unlisted_exclusions.values() {
            bucket.validate()?;
        }
        Ok(())
    }

    /// Parses a [`DefenderReportObservation`] from a strict JSON [`Value`].
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if required fields are missing or any member fails `PR-173` validation.
    pub fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let running_mode = DefenderRunningMode::parse(req_str(map, "running_mode")?).ok_or(DecodeError::Invalid)?;
        let raw_running_mode = opt_str(map, "raw_running_mode")?.map(str::to_owned);
        let disable_antispyware_gpo = opt_bool(map, "disable_antispyware_gpo")?;
        let tamper_protected = opt_bool(map, "tamper_protected")?;
        let tamper_protection_source = opt_str(map, "tamper_protection_source")?.map(str::to_owned);
        let signature_age_hours = opt_u64(map, "signature_age_hours")?;
        let signature_never_updated = req_bool(map, "signature_never_updated")?;
        let signature_version = opt_str(map, "signature_version")?.map(str::to_owned);
        let product_version = opt_str(map, "product_version")?.map(str::to_owned);
        let engine_version = opt_str(map, "engine_version")?.map(str::to_owned);
        let managed_defender_product_type = match opt_u64(map, "managed_defender_product_type")? {
            None => None,
            Some(v) => Some(u32::try_from(v).map_err(|_| DecodeError::Invalid)?),
        };
        let controlled_configuration_state = opt_str(map, "controlled_configuration_state")?.map(str::to_owned);
        let security_center_available = opt_bool(map, "security_center_available")?;

        let registered_antivirus = match map.get("registered_antivirus") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                require(!items.is_empty() && items.len() <= MAX_REPORT_REGISTERED_AV)?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    out.push(RegisteredAntivirus::from_value(item)?);
                }
                out
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let unmanaged_asr_rules = match map.get("unmanaged_asr_rules") {
            None => BTreeMap::new(),
            Some(Value::Object(entries)) => {
                require(!entries.is_empty() && entries.len() <= MAX_REPORT_UNMANAGED_ASR_RULES)?;
                let mut out = BTreeMap::new();
                for (guid, raw_mode) in entries {
                    let id = Id::parse(guid)?;
                    let Value::Str(mode) = raw_mode else {
                        return Err(DecodeError::Invalid);
                    };
                    out.insert(id, mode.clone());
                }
                out
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let unlisted_exclusions = match map.get("unlisted_exclusions") {
            None => BTreeMap::new(),
            Some(Value::Object(entries)) => {
                require(!entries.is_empty())?;
                let mut out = BTreeMap::new();
                for (kind_str, raw_bucket) in entries {
                    let kind = ExclusionKind::parse(kind_str).ok_or(DecodeError::Invalid)?;
                    let bucket = UnlistedExclusionBucket::from_value(raw_bucket)?;
                    out.insert(kind, bucket);
                }
                out
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let obs = Self {
            running_mode,
            raw_running_mode,
            disable_antispyware_gpo,
            tamper_protected,
            tamper_protection_source,
            signature_age_hours,
            signature_never_updated,
            signature_version,
            product_version,
            engine_version,
            managed_defender_product_type,
            controlled_configuration_state,
            security_center_available,
            registered_antivirus,
            unmanaged_asr_rules,
            unlisted_exclusions,
        };
        obs.validate()?;
        Ok(obs)
    }

    /// Converts this observation into a canonical strict JSON [`Value`].
    #[must_use]
    pub fn to_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("running_mode".to_owned(), Value::Str(self.running_mode.as_str().to_owned()));
        if let Some(raw) = &self.raw_running_mode {
            map.insert("raw_running_mode".to_owned(), Value::Str(raw.clone()));
        }
        if let Some(flag) = self.disable_antispyware_gpo {
            map.insert("disable_antispyware_gpo".to_owned(), Value::Bool(flag));
        }
        if let Some(flag) = self.tamper_protected {
            map.insert("tamper_protected".to_owned(), Value::Bool(flag));
        }
        if let Some(src) = &self.tamper_protection_source {
            map.insert("tamper_protection_source".to_owned(), Value::Str(src.clone()));
        }
        if let Some(age) = self.signature_age_hours {
            map.insert("signature_age_hours".to_owned(), Value::Int(i64::try_from(age).unwrap_or(MAX_INT)));
        }
        map.insert("signature_never_updated".to_owned(), Value::Bool(self.signature_never_updated));
        if let Some(ver) = &self.signature_version {
            map.insert("signature_version".to_owned(), Value::Str(ver.clone()));
        }
        if let Some(ver) = &self.product_version {
            map.insert("product_version".to_owned(), Value::Str(ver.clone()));
        }
        if let Some(ver) = &self.engine_version {
            map.insert("engine_version".to_owned(), Value::Str(ver.clone()));
        }
        if let Some(prod_type) = self.managed_defender_product_type {
            map.insert("managed_defender_product_type".to_owned(), Value::Int(i64::from(prod_type)));
        }
        if let Some(state) = &self.controlled_configuration_state {
            map.insert("controlled_configuration_state".to_owned(), Value::Str(state.clone()));
        }
        if let Some(avail) = self.security_center_available {
            map.insert("security_center_available".to_owned(), Value::Bool(avail));
        }
        if !self.registered_antivirus.is_empty() {
            map.insert(
                "registered_antivirus".to_owned(),
                Value::Array(self.registered_antivirus.iter().map(RegisteredAntivirus::to_value).collect()),
            );
        }
        if !self.unmanaged_asr_rules.is_empty() {
            let mut rules = BTreeMap::new();
            for (id, mode) in &self.unmanaged_asr_rules {
                rules.insert(id.as_str().to_owned(), Value::Str(mode.clone()));
            }
            map.insert("unmanaged_asr_rules".to_owned(), Value::Object(rules));
        }
        if !self.unlisted_exclusions.is_empty() {
            let mut buckets = BTreeMap::new();
            for (kind, bucket) in &self.unlisted_exclusions {
                buckets.insert(kind.as_str().to_owned(), bucket.to_value());
            }
            map.insert("unlisted_exclusions".to_owned(), Value::Object(buckets));
        }
        Value::Object(map)
    }

    /// Encodes this observation as canonical JSON bytes for database storage (`device_policy_reports.summary`).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if validation fails.
    pub fn to_canonical_json(&self) -> Result<String, EncodeError> {
        self.validate()?;
        let bytes = json::to_canonical(&self.to_value());
        String::from_utf8(bytes).map_err(|_| EncodeError(DecodeError::NotUtf8))
    }
}

impl PolicySettingReport {
    /// Validates every field and state-specific invariant of one setting report (`PR-173`, `DF-56`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any constraint fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        validate_opt_nonempty_no_ctrl(self.reason.as_deref(), MAX_REPORT_REASON_BYTES)?;
        match self.state {
            ComplianceState::NotApplicable
            | ComplianceState::NotEnforced
            | ComplianceState::NotAuditable
            | ComplianceState::Error => {
                require(self.reason.is_some())?;
                require(self.owner.is_none())?;
            }
            ComplianceState::DefenderOff | ComplianceState::Drift => {
                require(self.owner.is_none())?;
            }
            ComplianceState::Compliant | ComplianceState::Repaired => {
                require(self.reason.is_none())?;
                require(self.owner.is_none())?;
            }
            ComplianceState::ManagedElsewhere => {
                require(self.reason.is_none())?;
                require(self.owner.is_some())?;
            }
        }
        validate_json_setting_value(self.desired.as_ref())?;
        validate_json_setting_value(self.actual.as_ref())?;
        require(self.unmet_dependencies.len() <= MAX_REPORT_UNMET_DEPENDENCIES)?;
        for dep in &self.unmet_dependencies {
            require(is_valid_dependency_code(dep))?;
        }
        require(self.unmet_dependencies.windows(2).all(|pair| pair[0] < pair[1]))
    }

    fn from_value(value: &Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let state = ComplianceState::parse(req_str(map, "state")?).ok_or(DecodeError::Invalid)?;
        let reason = opt_str(map, "reason")?.map(str::to_owned);
        let owner = match opt_str(map, "owner")? {
            None => None,
            Some(text) => Some(PolicyOwner::parse(text).ok_or(DecodeError::Invalid)?),
        };
        let desired = match map.get("desired") {
            None => None,
            Some(Value::Null) => return Err(DecodeError::Invalid),
            Some(val) => Some(val.clone()),
        };
        let actual = match map.get("actual") {
            None => None,
            Some(Value::Null) => return Err(DecodeError::Invalid),
            Some(val) => Some(val.clone()),
        };
        let unmet_dependencies = match map.get("unmet_dependencies") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                require(!items.is_empty() && items.len() <= MAX_REPORT_UNMET_DEPENDENCIES)?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Str(dep) = item else {
                        return Err(DecodeError::Invalid);
                    };
                    out.push(dep.clone());
                }
                out
            }
            Some(_) => return Err(DecodeError::Invalid),
        };
        let report = Self { state, reason, owner, desired, actual, unmet_dependencies };
        report.validate()?;
        Ok(report)
    }

    fn to_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("state".to_owned(), Value::Str(self.state.as_str().to_owned()));
        if let Some(reason) = &self.reason {
            map.insert("reason".to_owned(), Value::Str(reason.clone()));
        }
        if let Some(owner) = self.owner {
            map.insert("owner".to_owned(), Value::Str(owner.as_str().to_owned()));
        }
        if let Some(desired) = &self.desired {
            map.insert("desired".to_owned(), desired.clone());
        }
        if let Some(actual) = &self.actual {
            map.insert("actual".to_owned(), actual.clone());
        }
        if !self.unmet_dependencies.is_empty() {
            map.insert(
                "unmet_dependencies".to_owned(),
                Value::Array(self.unmet_dependencies.iter().cloned().map(Value::Str).collect()),
            );
        }
        Value::Object(map)
    }
}

impl PolicyReport {
    /// Validates every structural and cross-field rule of `policy.report` (`PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any member breaks `PR-173`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        require(is_valid_family_name(&self.family))?;
        require(self.schema_version.major >= 1)?;
        require(self.collected_at_ms <= MAX_INT_U64)?;
        require(self.settings.len() <= MAX_REPORT_SETTINGS)?;
        if self.policy_sha256.is_none() {
            require(self.settings.is_empty())?;
        }
        for (key, setting) in &self.settings {
            require(is_valid_setting_name(key))?;
            setting.validate()?;
        }
        if self.family == DEFENDER_FAMILY {
            let Some(defender) = &self.defender else {
                return Err(DecodeError::Invalid);
            };
            defender.validate()?;
        } else {
            require(self.defender.is_none())?;
        }
        validate_floor_setting_names(&self.raised_settings)
    }

    /// Parses a `policy.report` frame body from a strict JSON [`Value`], ignoring unknown members (`PR-12`)
    /// and rejecting explicit `null` on known optional members (`PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on any missing or invalid member.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let report_id = Id::parse(req_str(&map, "report_id")?)?;
        let sequence = req_u64(&map, "sequence")?;
        let family = req_str(&map, "family")?.to_owned();
        let schema_version = SchemaVersion::parse(req_str(&map, "schema_version")?)?;
        let policy_sha256 = match opt_str(&map, "policy_sha256")? {
            None => None,
            Some(hex) => Some(Sha256Hex::parse(hex)?),
        };
        let collected_at_ms = req_u64(&map, "collected_at_ms")?;
        let time_source = InventoryTimeSource::parse(req_str(&map, "time_source")?).ok_or(DecodeError::Invalid)?;
        let collected_offline = opt_bool(&map, "collected_offline")?.unwrap_or(false);

        let Some(Value::Object(raw_settings)) = map.get("settings") else {
            return Err(DecodeError::Invalid);
        };
        require(raw_settings.len() <= MAX_REPORT_SETTINGS)?;
        let mut settings = BTreeMap::new();
        for (key, raw_setting) in raw_settings {
            require(is_valid_setting_name(key))?;
            settings.insert(key.clone(), PolicySettingReport::from_value(raw_setting)?);
        }

        let defender = match map.get("defender") {
            None => None,
            Some(raw) => Some(DefenderReportObservation::from_value(raw)?),
        };

        let raised_settings = match map.get("raised_settings") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                require(!items.is_empty() && items.len() <= MAX_FLOOR_SETTING_NAMES)?;
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Str(name) = item else {
                        return Err(DecodeError::Invalid);
                    };
                    out.push(name.clone());
                }
                out
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let report = Self {
            report_id,
            sequence,
            family,
            schema_version,
            policy_sha256,
            collected_at_ms,
            time_source,
            collected_offline,
            settings,
            defender,
            raised_settings,
        };
        report.validate()?;
        Ok(report)
    }

    /// Encodes this validated report into a canonical [`Value`] object (`PR-173`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the report violates any `PR-173` invariant.
    pub fn to_value(&self) -> Result<Value, DecodeError> {
        self.validate()?;
        let mut map = BTreeMap::new();
        map.insert("report_id".to_owned(), Value::Str(self.report_id.as_str().to_owned()));
        map.insert("sequence".to_owned(), Value::Int(i64::try_from(self.sequence).map_err(|_| DecodeError::Invalid)?));
        map.insert("family".to_owned(), Value::Str(self.family.clone()));
        map.insert("schema_version".to_owned(), Value::Str(self.schema_version.to_string()));
        if let Some(sha) = self.policy_sha256 {
            map.insert("policy_sha256".to_owned(), Value::Str(sha.to_string()));
        }
        map.insert(
            "collected_at_ms".to_owned(),
            Value::Int(i64::try_from(self.collected_at_ms).map_err(|_| DecodeError::Invalid)?),
        );
        map.insert("time_source".to_owned(), Value::Str(self.time_source.as_str().to_owned()));
        if self.collected_offline {
            map.insert("collected_offline".to_owned(), Value::Bool(true));
        }
        let mut settings_map = BTreeMap::new();
        for (key, setting) in &self.settings {
            settings_map.insert(key.clone(), setting.to_value());
        }
        map.insert("settings".to_owned(), Value::Object(settings_map));
        if let Some(defender) = &self.defender {
            map.insert("defender".to_owned(), defender.to_value());
        }
        if !self.raised_settings.is_empty() {
            map.insert(
                "raised_settings".to_owned(),
                Value::Array(self.raised_settings.iter().cloned().map(Value::Str).collect()),
            );
        }
        Ok(Value::Object(map))
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        Ok(self.to_value()?.into())
    }
}

impl PolicyReportAck {
    /// Validates `policy.report_ack` invariants (`PR-174`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if status-specific required/forbidden fields disagree.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        require(is_valid_family_name(&self.family))?;
        match self.status {
            PolicyReportAckStatus::Accepted | PolicyReportAckStatus::Duplicate => {
                require(self.accepted_sequence == Some(self.sequence))?;
                require(self.accepted_report_id.as_ref() == Some(&self.report_id))?;
                require(self.reason.is_none())
            }
            PolicyReportAckStatus::Stale => {
                let Some(acc_seq) = self.accepted_sequence else {
                    return Err(DecodeError::Invalid);
                };
                require((1..=MAX_INT_U64).contains(&acc_seq))?;
                require(self.accepted_report_id.is_some())?;
                require(self.reason.is_none())
            }
            PolicyReportAckStatus::Rejected => {
                require(self.accepted_sequence.is_none())?;
                require(self.accepted_report_id.is_none())?;
                require(self.reason.is_some())
            }
        }
    }

    /// Parses a `policy.report_ack` frame body from a strict JSON [`Value`], ignoring unknown members (`PR-12`)
    /// and refusing explicit `null` on known optional members (`PR-174`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on any missing or invalid member.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(map) = value else {
            return Err(DecodeError::Invalid);
        };
        let report_id = Id::parse(req_str(&map, "report_id")?)?;
        let family = req_str(&map, "family")?.to_owned();
        let sequence = req_u64(&map, "sequence")?;
        let status = PolicyReportAckStatus::parse(req_str(&map, "status")?).ok_or(DecodeError::Invalid)?;
        let accepted_sequence = opt_u64(&map, "accepted_sequence")?;
        let accepted_report_id = match opt_str(&map, "accepted_report_id")? {
            None => None,
            Some(text) => Some(Id::parse(text)?),
        };
        let reason = match opt_str(&map, "reason")? {
            None => None,
            Some(text) => Some(PolicyReportRejectReason::parse(text).ok_or(DecodeError::Invalid)?),
        };
        let ack = Self { report_id, family, sequence, status, accepted_sequence, accepted_report_id, reason };
        ack.validate()?;
        Ok(ack)
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = BTreeMap::new();
        map.insert("report_id".to_owned(), Value::Str(self.report_id.as_str().to_owned()));
        map.insert("family".to_owned(), Value::Str(self.family.clone()));
        map.insert("sequence".to_owned(), Value::Int(i64::try_from(self.sequence).map_err(|_| DecodeError::Invalid)?));
        map.insert("status".to_owned(), Value::Str(self.status.as_str().to_owned()));
        if let Some(seq) = self.accepted_sequence {
            map.insert(
                "accepted_sequence".to_owned(),
                Value::Int(i64::try_from(seq).map_err(|_| DecodeError::Invalid)?),
            );
        }
        if let Some(id) = &self.accepted_report_id {
            map.insert("accepted_report_id".to_owned(), Value::Str(id.as_str().to_owned()));
        }
        if let Some(reason) = self.reason {
            map.insert("reason".to_owned(), Value::Str(reason.as_str().to_owned()));
        }
        Ok(Value::Object(map).into())
    }
}
