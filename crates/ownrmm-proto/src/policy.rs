//! Compiled and source policy documents (`docs/spec/protocol.md`, PR-92 to PR-96, PR-168 to PR-172;
//! `docs/spec/multi-tenancy.md`, MT-49 to MT-63, MT-85, MT-96; `docs/spec/defender-baseline.md`, sections 4
//! to 6 and DF-61).
//!
//! This module is pure. It reads no clock and touches no I/O, so the server, the policy compiler, the agent
//! and the tests share one deterministic wire format, validator and `PR-93`/`PR-171` decoder.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::str::FromStr;

use serde::{Deserialize, Serialize};

use crate::api::DeviceRing;
use crate::channel::{PolicyRefusal, PolicySet};
use crate::encoding::{Bytes, Id, Sha256Hex, is_name, require};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, MAX_INT, Value};
use crate::limits::POLICY_BYTES;

mod windows_update;

pub use windows_update::{
    ApprovalLimit, AutomaticUpdating, AwaySessions, CascadePlaces, CompiledWindowsUpdateSettings, DecisionSource,
    Inclusion, LicenceTerms, MAX_MAINTENANCE_WINDOWS, MAX_NOTICE_MESSAGE_BYTES, MAX_RING_WAIT_DAYS,
    MAX_UPDATE_DECISIONS, MaintenanceWindow, MergedDecision, MeteredDownloads, RestartPolicy, RingApproval,
    UpdateDecision, UpdateKey, WINDOWS_UPDATE_BUILTIN_VERSION, WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
    Weekday, WiderDecision, WindowsUpdatePolicyDocument, read_notice_message,
};

/// The compiled policy document envelope format version (`PR-168`).
pub const POLICY_DOCUMENT_FORMAT_V1: u64 = 1;

/// The Defender policy family name (`MT-49`, `PR-170`).
pub const DEFENDER_FAMILY: &str = "defender";

/// Schema version `1.0` of the Defender policy family (`MT-61`, `PR-170`).
pub const DEFENDER_SCHEMA_V1_0: SchemaVersion = SchemaVersion { major: 1, minor: 0 };

/// Initial version of OwnRMM's built-in Defender defaults (`PR-170`).
pub const DEFENDER_BUILTIN_VERSION: u64 = 1;

/// Maximum UTF-8 byte length of one exclusion entry (`DF-30`, `PR-170`).
pub const MAX_EXCLUSION_ENTRY_BYTES: usize = 512;

/// Maximum entries in one effective exclusion set (`DF-30`, `MT-55`, `PR-169`).
pub const MAX_EFFECTIVE_EXCLUSIONS: usize = 64;

/// Maximum byte length of an unknown string enum value accepted in a newer minor schema (`PR-171`).
const MAX_UNKNOWN_ENUM_BYTES: usize = 64;

/// Minimum `cloud_extended_timeout_s` in seconds (`DF-16`, `PR-170`).
pub const CLOUD_EXTENDED_TIMEOUT_MIN_S: u64 = 0;
/// Maximum `cloud_extended_timeout_s` in seconds (`DF-16`, `PR-170`).
pub const CLOUD_EXTENDED_TIMEOUT_MAX_S: u64 = 50;
/// Built-in `cloud_extended_timeout_s` in seconds (`defender-baseline.md` section 4).
pub const CLOUD_EXTENDED_TIMEOUT_BUILTIN_S: u64 = 50;

/// Minimum (strongest) `signature_max_age_hours` (`defender-baseline.md` section 4, `PR-170`).
pub const SIGNATURE_MAX_AGE_MIN_HOURS: u64 = 12;
/// Maximum (weakest) `signature_max_age_hours` (`defender-baseline.md` section 4, `PR-170`).
pub const SIGNATURE_MAX_AGE_MAX_HOURS: u64 = 168;
/// Built-in `signature_max_age_hours` (`DF-14`, `D-17`).
pub const SIGNATURE_MAX_AGE_BUILTIN_HOURS: u64 = 48;

/// Minimum (strongest) `drift_interval_minutes` (`defender-baseline.md` section 4, `PR-170`).
pub const DRIFT_INTERVAL_MIN_MINUTES: u64 = 15;
/// Maximum (weakest) `drift_interval_minutes` (`defender-baseline.md` section 4, `PR-170`).
pub const DRIFT_INTERVAL_MAX_MINUTES: u64 = 60;
/// Built-in `drift_interval_minutes` (`defender-baseline.md` section 4).
pub const DRIFT_INTERVAL_BUILTIN_MINUTES: u64 = 30;

/// User environment variables refused in Windows Defender path/process/ASR exclusions (`DF-30`, `PR-170`).
const USER_ENV_VARS: &[&str] = &[
    "%userprofile%",
    "%appdata%",
    "%localappdata%",
    "%temp%",
    "%tmp%",
    "%homedrive%",
    "%homepath%",
    "%username%",
    "%userdomain%",
    "%userdomain_roamingprofile%",
    "%onedrive%",
    "%onedrivecommercial%",
    "%onedriveconsumer%",
];

const MAX_INT_U64: u64 = MAX_INT as u64;

fn is_family_name(text: &str) -> bool {
    let bytes = text.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && is_name(text, 32, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

fn parse_plain_u16(text: &str) -> Result<u16, DecodeError> {
    let valid = !text.is_empty()
        && text.len() <= 5
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !valid {
        return Err(DecodeError::Invalid);
    }
    text.parse().map_err(|_| DecodeError::Invalid)
}

fn parse_plain_u32(text: &str) -> Result<u32, DecodeError> {
    let valid = !text.is_empty()
        && text.len() <= 10
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !valid {
        return Err(DecodeError::Invalid);
    }
    text.parse().map_err(|_| DecodeError::Invalid)
}

fn parse_plain_u8(text: &str) -> Result<u8, DecodeError> {
    let valid = !text.is_empty()
        && text.len() <= 3
        && text.bytes().all(|byte| byte.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'));
    if !valid {
        return Err(DecodeError::Invalid);
    }
    text.parse().map_err(|_| DecodeError::Invalid)
}

fn ring_as_str(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

fn parse_ring_str(text: &str) -> Result<DeviceRing, DecodeError> {
    match text {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(DecodeError::Invalid),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Schema version, cascade levels and provenance (`PR-168`, `PR-169`, `MT-50` to `MT-61`)
// ---------------------------------------------------------------------------------------------------------

/// A policy family's `<major>.<minor>` schema version (`MT-61`, `PR-168`, `PR-171`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SchemaVersion {
    /// Breaking version (`>= 1`). An agent refuses any major it does not read (`PR-93`).
    pub major: u16,
    /// Additive minor version (`0..=65535`). Only adds settings, map keys or values (`MT-61`).
    pub minor: u16,
}

impl SchemaVersion {
    /// Builds a schema version.
    #[must_use]
    pub const fn new(major: u16, minor: u16) -> Self {
        Self { major, minor }
    }

    /// Parses `<major>.<minor>` using `PR-17` plain-number syntax (`major >= 1`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the text is not two plain unsigned 16-bit integers with `major >= 1`.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        let Some((major_str, minor_str)) = text.split_once('.') else {
            return Err(DecodeError::Invalid);
        };
        if minor_str.contains('.') {
            return Err(DecodeError::Invalid);
        }
        let major = parse_plain_u16(major_str)?;
        let minor = parse_plain_u16(minor_str)?;
        require(major >= 1)?;
        Ok(Self { major, minor })
    }
}

impl fmt::Display for SchemaVersion {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.major, self.minor)
    }
}

/// One level of the policy cascade, ordered from widest (`Builtin`) to narrowest (`Device`) (`MT-50`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PolicyLevel {
    /// Rank 0: family spec hardened defaults.
    Builtin,
    /// Rank 1: platform-wide global policy set by a `super_admin`.
    Global,
    /// Rank 2: tenant-wide policy.
    Tenant,
    /// Rank 3: site-scoped policy.
    Site,
    /// Rank 4: update-ring policy (`canary`, `standard`, `critical`).
    Ring,
    /// Rank 5: tag-scoped policy, further ordered by ascending `tag_priority` (`MT-52`).
    Tag,
    /// Rank 6: single-device policy.
    Device,
}

impl PolicyLevel {
    /// Numeric cascade rank (`0..=6`, `MT-50`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Builtin => 0,
            Self::Global => 1,
            Self::Tenant => 2,
            Self::Site => 3,
            Self::Ring => 4,
            Self::Tag => 5,
            Self::Device => 6,
        }
    }

    /// Canonical wire name (`PR-168`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Builtin => "builtin",
            Self::Global => "global",
            Self::Tenant => "tenant",
            Self::Site => "site",
            Self::Ring => "ring",
            Self::Tag => "tag",
            Self::Device => "device",
        }
    }

    /// Parses a wire level name.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other string.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "builtin" => Ok(Self::Builtin),
            "global" => Ok(Self::Global),
            "tenant" => Ok(Self::Tenant),
            "site" => Ok(Self::Site),
            "ring" => Ok(Self::Ring),
            "tag" => Ok(Self::Tag),
            "device" => Ok(Self::Device),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Provenance identifying one cascade level slot and policy version (`MT-58`, `PR-168`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ProvenanceSource {
    /// The cascade level.
    pub level: PolicyLevel,
    /// Present if and only if `level == PolicyLevel::Tag`.
    pub tag_priority: Option<i32>,
    /// Absent for `builtin`/`global`; `Id` for `tenant`/`site`/`tag`/`device`; ring name for `ring`.
    pub target: Option<String>,
    /// Absent for `builtin`; present for every assigned policy.
    pub policy_id: Option<Id>,
    /// Built-in defaults version or source policy version (`1..=(2^53 - 1)`).
    pub policy_version: u64,
}

impl ProvenanceSource {
    /// Constructs a `builtin` provenance reference.
    #[must_use]
    pub const fn builtin(policy_version: u64) -> Self {
        Self { level: PolicyLevel::Builtin, target: None, tag_priority: None, policy_id: None, policy_version }
    }

    /// Constructs a `global` provenance reference.
    #[must_use]
    pub const fn global(policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Global,
            target: None,
            tag_priority: None,
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Constructs a `tenant` provenance reference.
    #[must_use]
    pub fn tenant(tenant_id: &Id, policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Tenant,
            target: Some(tenant_id.as_str().to_owned()),
            tag_priority: None,
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Constructs a `site` provenance reference.
    #[must_use]
    pub fn site(site_id: &Id, policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Site,
            target: Some(site_id.as_str().to_owned()),
            tag_priority: None,
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Constructs a `ring` provenance reference.
    #[must_use]
    pub fn ring(ring: DeviceRing, policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Ring,
            target: Some(ring_as_str(ring).to_owned()),
            tag_priority: None,
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Constructs a `tag` provenance reference.
    #[must_use]
    pub fn tag(tag_id: &Id, tag_priority: i32, policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Tag,
            target: Some(tag_id.as_str().to_owned()),
            tag_priority: Some(tag_priority),
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Constructs a `device` provenance reference.
    #[must_use]
    pub fn device(device_id: &Id, policy_id: Id, policy_version: u64) -> Self {
        Self {
            level: PolicyLevel::Device,
            target: Some(device_id.as_str().to_owned()),
            tag_priority: None,
            policy_id: Some(policy_id),
            policy_version,
        }
    }

    /// Total cascade ordering key `(level_rank, tag_priority)` (`MT-50`, `MT-52`).
    #[must_use]
    pub const fn cascade_key(&self) -> (u8, i32) {
        (
            self.level.rank(),
            match self.tag_priority {
                Some(priority) => priority,
                None => 0,
            },
        )
    }

    /// Validates all `PR-168` invariants for this provenance reference.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field violates its level's invariants.
    pub fn validate(&self, expected_device_id: Option<&Id>) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.policy_version))?;
        match self.level {
            PolicyLevel::Builtin => {
                require(self.target.is_none() && self.tag_priority.is_none() && self.policy_id.is_none())
            }
            PolicyLevel::Global => {
                require(self.target.is_none() && self.tag_priority.is_none() && self.policy_id.is_some())
            }
            PolicyLevel::Tenant | PolicyLevel::Site => {
                let target = self.target.as_deref().ok_or(DecodeError::Invalid)?;
                Id::parse(target)?;
                require(self.tag_priority.is_none() && self.policy_id.is_some())
            }
            PolicyLevel::Ring => {
                let target = self.target.as_deref().ok_or(DecodeError::Invalid)?;
                parse_ring_str(target)?;
                require(self.tag_priority.is_none() && self.policy_id.is_some())
            }
            PolicyLevel::Tag => {
                let target = self.target.as_deref().ok_or(DecodeError::Invalid)?;
                Id::parse(target)?;
                require(self.tag_priority.is_some() && self.policy_id.is_some())
            }
            PolicyLevel::Device => {
                let target = self.target.as_deref().ok_or(DecodeError::Invalid)?;
                let parsed = Id::parse(target)?;
                if let Some(expected) = expected_device_id {
                    require(&parsed == expected)?;
                }
                require(self.tag_priority.is_none() && self.policy_id.is_some())
            }
        }
    }

    fn write_members_into(&self, map: &mut BTreeMap<String, Value>) {
        map.insert("level".to_owned(), Value::Str(self.level.as_str().to_owned()));
        if let Some(target) = &self.target {
            map.insert("target".to_owned(), Value::Str(target.clone()));
        }
        if let Some(priority) = self.tag_priority {
            map.insert("tag_priority".to_owned(), Value::Int(i64::from(priority)));
        }
        if let Some(policy_id) = &self.policy_id {
            map.insert("policy_id".to_owned(), Value::Str(policy_id.as_str().to_owned()));
        }
        map.insert("policy_version".to_owned(), Value::Int(self.policy_version as i64));
    }

    /// Converts to a canonical [`Value::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        self.write_members_into(&mut map);
        Value::Object(map)
    }

    fn from_object(
        map: &BTreeMap<String, Value>,
        expected_device_id: Option<&Id>,
        allow_family: bool,
    ) -> Result<Self, DecodeError> {
        let mut level: Option<PolicyLevel> = None;
        let mut target: Option<String> = None;
        let mut tag_priority: Option<i32> = None;
        let mut policy_id: Option<Id> = None;
        let mut policy_version: Option<u64> = None;

        for (key, value) in map {
            match key.as_str() {
                "family" if allow_family => {}
                "level" => level = Some(PolicyLevel::parse(expect_str(value)?)?),
                "target" => target = Some(expect_str(value)?.to_owned()),
                "tag_priority" => {
                    let raw = expect_int(value)?;
                    tag_priority = Some(i32::try_from(raw).map_err(|_| DecodeError::Invalid)?);
                }
                "policy_id" => policy_id = Some(Id::parse(expect_str(value)?)?),
                "policy_version" => policy_version = Some(expect_pos_u64(value)?),
                _ => return Err(DecodeError::Invalid),
            }
        }

        let provenance = Self {
            level: level.ok_or(DecodeError::Invalid)?,
            target,
            tag_priority,
            policy_id,
            policy_version: policy_version.ok_or(DecodeError::Invalid)?,
        };
        provenance.validate(expected_device_id)?;
        Ok(provenance)
    }

    fn from_json_value(value: &Value, expected_device_id: Option<&Id>) -> Result<Self, DecodeError> {
        Self::from_object(expect_object(value)?, expected_device_id, false)
    }
}

/// Top-level `sources` entry naming one policy that entered a compiled document (`MT-61`, `PR-168`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct PolicySource {
    /// Policy family name (`^[a-z][a-z0-9_]{0,31}$`).
    pub family: String,
    /// Level, target, optional tag priority, policy identifier and version.
    pub provenance: ProvenanceSource,
}

impl PolicySource {
    /// Canonical ordering key `(family, level_rank, tag_priority)` (`PR-168`).
    #[must_use]
    pub fn sort_key(&self) -> (&str, u8, i32) {
        let (rank, priority) = self.provenance.cascade_key();
        (&self.family, rank, priority)
    }

    /// Converts to a canonical [`Value::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        map.insert("family".to_owned(), Value::Str(self.family.clone()));
        self.provenance.write_members_into(&mut map);
        Value::Object(map)
    }

    fn from_json_value(value: &Value, expected_device_id: &Id) -> Result<Self, DecodeError> {
        let map = expect_object(value)?;
        let family = expect_str(map.get("family").ok_or(DecodeError::Invalid)?)?;
        require(is_family_name(family))?;
        let provenance = ProvenanceSource::from_object(map, Some(expected_device_id), true)?;
        Ok(Self { family: family.to_owned(), provenance })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Defender setting values, ASR catalog and exclusion validation (`DF-16` to `DF-31`, `PR-170`)
// ---------------------------------------------------------------------------------------------------------

/// Binary protection switch, ordered weakest (`Off`) to strongest (`On`) (`defender-baseline.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Toggle {
    /// Protection disabled (`"off"`).
    Off,
    /// Protection enabled (`"on"`).
    On,
}

impl Toggle {
    /// Canonical wire string (`"off"` or `"on"`, `PR-170`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::On => "on",
        }
    }

    /// Parses `"off"` or `"on"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "off" => Ok(Self::Off),
            "on" => Ok(Self::On),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Graded mode for `network_protection` and `pua_protection`: `off < audit < block` (`defender-baseline.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ProtectionMode {
    /// Disabled (`"off"`).
    Off,
    /// Audit only (`"audit"`).
    Audit,
    /// Block (`"block"`).
    Block,
}

impl ProtectionMode {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Audit => "audit",
            Self::Block => "block",
        }
    }

    /// Parses `"off"`, `"audit"`, or `"block"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "off" => Ok(Self::Off),
            "audit" => Ok(Self::Audit),
            "block" => Ok(Self::Block),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Graded `sample_submission` policy: `never < prompt < safe < all` (`defender-baseline.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum SampleSubmission {
    /// Never send (`"never"`, `SubmitSamplesConsent = 2`).
    Never,
    /// Always prompt (`"prompt"`, `SubmitSamplesConsent = 0`).
    Prompt,
    /// Send safe samples automatically (`"safe"`, `SubmitSamplesConsent = 1`).
    Safe,
    /// Send all samples automatically (`"all"`, `SubmitSamplesConsent = 3`).
    All,
}

impl SampleSubmission {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Never => "never",
            Self::Prompt => "prompt",
            Self::Safe => "safe",
            Self::All => "all",
        }
    }

    /// Parses `"never"`, `"prompt"`, `"safe"`, or `"all"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "never" => Ok(Self::Never),
            "prompt" => Ok(Self::Prompt),
            "safe" => Ok(Self::Safe),
            "all" => Ok(Self::All),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Graded `cloud_block_level`: `default < high < high_plus < zero_tolerance` (`defender-baseline.md` §4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum CloudBlockLevel {
    /// Default (`"default"`, `CloudBlockLevel = 0`).
    Default,
    /// High (`"high"`, `CloudBlockLevel = 2`).
    High,
    /// High plus (`"high_plus"`, `CloudBlockLevel = 4`).
    HighPlus,
    /// Zero tolerance (`"zero_tolerance"`, `CloudBlockLevel = 6`).
    ZeroTolerance,
}

impl CloudBlockLevel {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Default => "default",
            Self::High => "high",
            Self::HighPlus => "high_plus",
            Self::ZeroTolerance => "zero_tolerance",
        }
    }

    /// Parses `"default"`, `"high"`, `"high_plus"`, or `"zero_tolerance"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "default" => Ok(Self::Default),
            "high" => Ok(Self::High),
            "high_plus" => Ok(Self::HighPlus),
            "zero_tolerance" => Ok(Self::ZeroTolerance),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Graded attack surface reduction rule mode: `off < unmanaged < audit < warn < block` (`DF-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum AsrRuleMode {
    /// Explicitly disabled (`"off"`, Defender code `0`).
    Off,
    /// Agent leaves the rule alone and reports its state (`"unmanaged"`). Ranks above `Off` (`DF-21`).
    Unmanaged,
    /// Audit mode (`"audit"`, Defender code `2`).
    Audit,
    /// Warn mode (`"warn"`, Defender code `6`). Refused on rules 2 and 11 in schema `1.0` (`DF-23`).
    Warn,
    /// Block mode (`"block"`, Defender code `1`).
    Block,
}

impl AsrRuleMode {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Unmanaged => "unmanaged",
            Self::Audit => "audit",
            Self::Warn => "warn",
            Self::Block => "block",
        }
    }

    /// Parses `"off"`, `"unmanaged"`, `"audit"`, `"warn"`, or `"block"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "off" => Ok(Self::Off),
            "unmanaged" => Ok(Self::Unmanaged),
            "audit" => Ok(Self::Audit),
            "warn" => Ok(Self::Warn),
            "block" => Ok(Self::Block),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Choice setting declaring primary antivirus on Windows Server (`DF-60`, `MT-53`, `MT-96`).
///
/// This is a *choice* setting with no strength order (`Ord` is intentionally not implemented).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum ServerPrimaryAntivirus {
    /// Not yet declared; servers are left untouched and reported `not_enforced` (`DF-60`).
    Undeclared,
    /// Defender is the declared primary antivirus on Windows Server.
    Defender,
    /// A third-party antivirus is the declared primary antivirus on Windows Server.
    ThirdParty,
}

impl ServerPrimaryAntivirus {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Undeclared => "undeclared",
            Self::Defender => "defender",
            Self::ThirdParty => "third_party",
        }
    }

    /// Parses `"undeclared"`, `"defender"`, or `"third_party"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "undeclared" => Ok(Self::Undeclared),
            "defender" => Ok(Self::Defender),
            "third_party" => Ok(Self::ThirdParty),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Choice setting governing whether the agent enforces Defender or runs observation-only (`DF-64`, `P6.4`,
/// `MT-53`, `MT-96`).
///
/// This is a *choice* setting with no strength order (`Ord` is intentionally not implemented): changing it in
/// either direction requires step-up (`MT-96`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum EnforcementMode {
    /// Normal enforcement: agent repairs drifted Defender settings (`DF-1` to `DF-63`).
    Enforce,
    /// Explicit observation-only mode (`P6.4`, `DF-64`): agent makes zero local Defender writes, including
    /// across crashes, restarts, and reboots, while still observing and emitting full `policy.report` frames.
    Observe,
}

impl EnforcementMode {
    /// Canonical wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Enforce => "enforce",
            Self::Observe => "observe",
        }
    }

    /// Parses `"enforce"` or `"observe"`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any other text.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        match text {
            "enforce" => Ok(Self::Enforce),
            "observe" => Ok(Self::Observe),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// Static metadata for one Attack Surface Reduction rule (`defender-baseline.md` section 5, fetched 2026-12-10).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsrRuleSpec {
    /// 1-based row number in `defender-baseline.md` section 5.
    pub number: u8,
    /// Canonical lowercase rule GUID.
    pub guid: &'static str,
    /// Microsoft's rule name.
    pub name: &'static str,
    /// Hardened built-in mode (`DF-22`).
    pub builtin_mode: AsrRuleMode,
    /// Whether the rule supports `warn` mode (`DF-23`).
    pub supports_warn: bool,
    /// Whether the rule requires cloud-delivered protection (`DF-27`).
    pub requires_cloud: bool,
    /// Whether the rule honours ordinary Defender AV file/folder exclusions (`DF-28`).
    pub honours_av_exclusions: bool,
}

/// All 19 Microsoft Defender Attack Surface Reduction rules (`defender-baseline.md` section 5).
pub const ASR_RULES: [AsrRuleSpec; 19] = [
    AsrRuleSpec {
        number: 1,
        guid: "56a863a9-875e-4185-98a7-b882c64b5ce5",
        name: "Block abuse of exploited vulnerable signed drivers (Device)",
        builtin_mode: AsrRuleMode::Block,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 2,
        guid: "9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2",
        name: "Block credential stealing from the Windows local security authority subsystem",
        builtin_mode: AsrRuleMode::Block,
        supports_warn: false,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 3,
        guid: "e6db77e5-3df2-4cf1-b95a-636979351e5b",
        name: "Block persistence through WMI event subscription",
        builtin_mode: AsrRuleMode::Block,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 4,
        guid: "7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c",
        name: "Block Adobe Reader from creating child processes",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 5,
        guid: "d4f940ab-401b-4efc-aadc-ad5f3c50688a",
        name: "Block all Office applications from creating child processes",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 6,
        guid: "be9ba2d9-53ea-4cdc-84e5-9b1eeee46550",
        name: "Block executable content from email client and webmail",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 7,
        guid: "01443614-cd74-433a-b99e-2ecdc07bfc25",
        name: "Block executable files from running unless they meet a prevalence, age, or trusted list criterion",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: true,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 8,
        guid: "5beb7efe-fd9a-4556-801d-275e5ffc04cc",
        name: "Block execution of potentially obfuscated scripts",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: true,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 9,
        guid: "d3e037e1-3eb8-44c8-a917-57927947596d",
        name: "Block JavaScript or VBScript from launching downloaded executable content",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 10,
        guid: "3b576869-a4ec-4529-8536-b80a7769e899",
        name: "Block Office applications from creating executable content",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 11,
        guid: "75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84",
        name: "Block Office applications from injecting code into other processes",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: false,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 12,
        guid: "26190899-1602-49e8-8b27-eb1d0a1ce869",
        name: "Block Office communication application from creating child processes",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 13,
        guid: "d1e49aac-8f56-4280-b9ba-993a6d77406c",
        name: "Block process creations originating from PSExec and WMI commands",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: false,
    },
    AsrRuleSpec {
        number: 14,
        guid: "33ddedf1-c6e0-47cb-833e-de6133960387",
        name: "Block rebooting machine in Safe Mode",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 15,
        guid: "b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4",
        name: "Block untrusted and unsigned processes that run from USB",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 16,
        guid: "c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb",
        name: "Block use of copied or impersonated system tools",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 17,
        guid: "a8f5898e-1dc8-49a9-9878-85004b8a61e6",
        name: "Block Webshell creation for Servers",
        builtin_mode: AsrRuleMode::Unmanaged,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 18,
        guid: "92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b",
        name: "Block Win32 API calls from Office macros",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: false,
        honours_av_exclusions: true,
    },
    AsrRuleSpec {
        number: 19,
        guid: "c1db55ab-c21a-4637-bb3f-a12568109d35",
        name: "Use advanced protection against ransomware",
        builtin_mode: AsrRuleMode::Audit,
        supports_warn: true,
        requires_cloud: true,
        honours_av_exclusions: true,
    },
];

/// Looks up one of the 19 schema `1.0` ASR rules by canonical lowercase GUID.
#[must_use]
pub fn asr_rule_by_guid(guid: &str) -> Option<&'static AsrRuleSpec> {
    ASR_RULES.iter().find(|rule| rule.guid == guid)
}

/// Which Defender exclusion set an entry belongs to (`DF-30`, `PR-170`, `PR-173`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub enum ExclusionKind {
    /// `exclusion_paths`.
    #[serde(rename = "exclusion_paths")]
    Path,
    /// `exclusion_extensions`.
    #[serde(rename = "exclusion_extensions")]
    Extension,
    /// `exclusion_processes`.
    #[serde(rename = "exclusion_processes")]
    Process,
    /// `exclusion_ip_addresses`.
    #[serde(rename = "exclusion_ip_addresses")]
    IpAddress,
    /// `asr_exclusions` or `asr_rule_exclusions`.
    #[serde(rename = "asr_exclusions")]
    AsrPath,
}

impl ExclusionKind {
    /// All five exclusion kinds in canonical order.
    pub const ALL: [Self; 5] = [Self::Path, Self::Extension, Self::Process, Self::IpAddress, Self::AsrPath];

    /// Canonical wire key used in policy documents and `policy.report` (`PR-170`, `PR-173`).
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Path => "exclusion_paths",
            Self::Extension => "exclusion_extensions",
            Self::Process => "exclusion_processes",
            Self::IpAddress => "exclusion_ip_addresses",
            Self::AsrPath => "asr_exclusions",
        }
    }

    /// Parses one of the five canonical exclusion kind wire keys (`PR-173`).
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "exclusion_paths" => Some(Self::Path),
            "exclusion_extensions" => Some(Self::Extension),
            "exclusion_processes" => Some(Self::Process),
            "exclusion_ip_addresses" => Some(Self::IpAddress),
            "asr_exclusions" => Some(Self::AsrPath),
            _ => None,
        }
    }
}

/// Validates one exclusion entry against `DF-30` and `PR-170`.
///
/// # Errors
///
/// [`DecodeError::Invalid`] if the entry breaks any common or kind-specific rule.
pub fn validate_exclusion(kind: ExclusionKind, entry: &str) -> Result<(), DecodeError> {
    if entry.is_empty() || entry.len() > MAX_EXCLUSION_ENTRY_BYTES {
        return Err(DecodeError::Invalid);
    }
    if entry.trim() != entry {
        return Err(DecodeError::Invalid);
    }
    if entry.chars().any(|ch| ch.is_control() || ch == '"' || ch == '\'') {
        return Err(DecodeError::Invalid);
    }
    match kind {
        ExclusionKind::Path | ExclusionKind::Process | ExclusionKind::AsrPath => validate_path_exclusion(entry),
        ExclusionKind::Extension => validate_extension_exclusion(entry),
        ExclusionKind::IpAddress => validate_ip_exclusion(entry),
    }
}

fn validate_path_exclusion(entry: &str) -> Result<(), DecodeError> {
    // 1. Refuse user environment variables (ASCII case-insensitive).
    let lower = entry.to_ascii_lowercase();
    if USER_ENV_VARS.iter().any(|var| lower.contains(var)) {
        return Err(DecodeError::Invalid);
    }

    // 2. Refuse wildcard in a drive-letter prefix: if `:` appears before any `\` or `/`, the prefix before
    // `:` must contain neither `*` nor `?`.
    let first_sep = entry.find(['\\', '/']).unwrap_or(entry.len());
    if let Some(colon) = entry[..first_sep].find(':')
        && entry[..colon].contains(['*', '?'])
    {
        return Err(DecodeError::Invalid);
    }

    // 3. Refuse bare wildcards and bare drive roots: strip optional `\\?\` or `\\.\`, then optional
    // `<ASCII_ALPHA>:`; the remainder must contain at least one character outside `{\, /, *, ?, .}`.
    let after_device = entry.strip_prefix(r"\\?\").or_else(|| entry.strip_prefix(r"\\.\")).unwrap_or(entry);
    let after_drive = match after_device.as_bytes() {
        [drive, b':', ..] if drive.is_ascii_alphabetic() => &after_device[2..],
        _ => after_device,
    };
    if after_drive.chars().all(|ch| matches!(ch, '\\' | '/' | '*' | '?' | '.')) {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}

fn validate_extension_exclusion(entry: &str) -> Result<(), DecodeError> {
    if entry.chars().any(|ch| matches!(ch, '*' | '?' | '\\' | '/' | ':') || ch.is_whitespace()) {
        return Err(DecodeError::Invalid);
    }
    if entry.chars().all(|ch| ch == '.') {
        return Err(DecodeError::Invalid);
    }
    Ok(())
}

fn validate_ip_exclusion(entry: &str) -> Result<(), DecodeError> {
    if let Some((addr_str, prefix_str)) = entry.split_once('/') {
        let prefix = parse_plain_u8(prefix_str)?;
        if let Ok(v4) = core::net::Ipv4Addr::from_str(addr_str) {
            if !(1..=32).contains(&prefix) {
                return Err(DecodeError::Invalid);
            }
            let bits = u32::from(v4);
            let host_mask = if prefix == 32 { 0 } else { u32::MAX >> prefix };
            if bits & host_mask != 0 {
                return Err(DecodeError::Invalid);
            }
            Ok(())
        } else if let Ok(v6) = core::net::Ipv6Addr::from_str(addr_str) {
            if !(1..=128).contains(&prefix) {
                return Err(DecodeError::Invalid);
            }
            let bits = u128::from(v6);
            let host_mask = if prefix == 128 { 0 } else { u128::MAX >> prefix };
            if bits & host_mask != 0 {
                return Err(DecodeError::Invalid);
            }
            Ok(())
        } else {
            Err(DecodeError::Invalid)
        }
    } else if core::net::Ipv4Addr::from_str(entry).is_ok() || core::net::Ipv6Addr::from_str(entry).is_ok() {
        Ok(())
    } else {
        Err(DecodeError::Invalid)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Source Defender policy document (`PR-170`, `MT-49`)
// ---------------------------------------------------------------------------------------------------------

/// One scalar override in a source policy document (`PR-170`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarOverride<V> {
    /// Value supplied by this policy level.
    pub value: V,
    /// Whether this level locks the setting (`MT-56`).
    pub locked: bool,
}

impl<V> ScalarOverride<V> {
    /// Builds an unlocked scalar override.
    #[must_use]
    pub const fn unlocked(value: V) -> Self {
        Self { value, locked: false }
    }

    /// Builds a locked scalar override.
    #[must_use]
    pub const fn locked(value: V) -> Self {
        Self { value, locked: true }
    }
}

/// One set override in a source policy document (`PR-170`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SetOverride {
    /// Members contributed by this policy level (unique by exact UTF-8 byte equality).
    pub values: BTreeSet<String>,
    /// Whether this level locks the set (`MT-56`, `MT-85`). May be `true` with empty `values`.
    pub locked: bool,
}

impl SetOverride {
    /// Builds an unlocked set override from any iterable of strings.
    #[must_use]
    pub fn unlocked<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { values: values.into_iter().map(Into::into).collect(), locked: false }
    }

    /// Builds a locked set override from any iterable of strings.
    #[must_use]
    pub fn locked<I, S>(values: I) -> Self
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Self { values: values.into_iter().map(Into::into).collect(), locked: true }
    }

    /// Builds a lock-only set override contributing zero members (`MT-85`).
    #[must_use]
    pub const fn lock_empty() -> Self {
        Self { values: BTreeSet::new(), locked: true }
    }
}

/// A Defender source policy document (`family = "defender"`, schema `1.0`, `MT-49`, `PR-170`).
///
/// Every setting is optional (absent = unset at this cascade level).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct DefenderPolicyDocument {
    /// `realtime_protection`: graded `off < on`, built-in `on`.
    pub realtime_protection: Option<ScalarOverride<Toggle>>,
    /// `behavior_monitoring`: graded `off < on`, built-in `on`.
    pub behavior_monitoring: Option<ScalarOverride<Toggle>>,
    /// `ioav_protection`: graded `off < on`, built-in `on`.
    pub ioav_protection: Option<ScalarOverride<Toggle>>,
    /// `script_scanning`: graded `off < on`, built-in `on`.
    pub script_scanning: Option<ScalarOverride<Toggle>>,
    /// `network_protection`: graded `off < audit < block`, built-in `audit`.
    pub network_protection: Option<ScalarOverride<ProtectionMode>>,
    /// `pua_protection`: graded `off < audit < block`, built-in `audit`.
    pub pua_protection: Option<ScalarOverride<ProtectionMode>>,
    /// `cloud_protection`: graded `off < on`, built-in `on`.
    pub cloud_protection: Option<ScalarOverride<Toggle>>,
    /// `block_at_first_sight`: graded `off < on`, built-in `on`.
    pub block_at_first_sight: Option<ScalarOverride<Toggle>>,
    /// `sample_submission`: graded `never < prompt < safe < all`, built-in `safe`.
    pub sample_submission: Option<ScalarOverride<SampleSubmission>>,
    /// `cloud_block_level`: graded `default < high < high_plus < zero_tolerance`, built-in `high`.
    pub cloud_block_level: Option<ScalarOverride<CloudBlockLevel>>,
    /// `cloud_extended_timeout_s`: graded `0..=50` (higher is stronger), built-in `50`.
    pub cloud_extended_timeout_s: Option<ScalarOverride<u64>>,
    /// `asr_rules`: map of ASR rule GUID to graded `AsrRuleMode` (`DF-21` to `DF-23`).
    pub asr_rules: BTreeMap<Id, ScalarOverride<AsrRuleMode>>,
    /// `asr_exclusions`: set (larger is weaker), built-in empty (`DF-28`, `DF-30`).
    pub asr_exclusions: Option<SetOverride>,
    /// `asr_rule_exclusions`: map of ASR rule GUID to set (larger is weaker), built-in empty (`DF-29`, `DF-30`).
    pub asr_rule_exclusions: BTreeMap<Id, SetOverride>,
    /// `exclusion_paths`: set (larger is weaker), built-in empty (`DF-30`).
    pub exclusion_paths: Option<SetOverride>,
    /// `exclusion_extensions`: set (larger is weaker), built-in empty (`DF-30`).
    pub exclusion_extensions: Option<SetOverride>,
    /// `exclusion_processes`: set (larger is weaker), built-in empty (`DF-30`).
    pub exclusion_processes: Option<SetOverride>,
    /// `exclusion_ip_addresses`: set (larger is weaker), built-in empty (`DF-30`).
    pub exclusion_ip_addresses: Option<SetOverride>,
    /// `remove_unlisted_exclusions`: graded `off < on`, built-in `off` (`DF-34`).
    pub remove_unlisted_exclusions: Option<ScalarOverride<Toggle>>,
    /// `server_primary_antivirus`: choice `undeclared | defender | third_party`, built-in `undeclared` (`DF-60`).
    pub server_primary_antivirus: Option<ScalarOverride<ServerPrimaryAntivirus>>,
    /// `enforcement_mode`: choice `enforce | observe`, built-in `enforce` (`DF-64`, `P6.4`, `MT-96`).
    pub enforcement_mode: Option<ScalarOverride<EnforcementMode>>,
    /// `expect_tamper_protection`: graded `off < on`, built-in `on` (`DF-43`).
    pub expect_tamper_protection: Option<ScalarOverride<Toggle>>,
    /// `signature_max_age_hours`: graded `168` down to `12` (lower is stronger), built-in `48` (`DF-14`).
    pub signature_max_age_hours: Option<ScalarOverride<u64>>,
    /// `drift_interval_minutes`: graded `60` down to `15` (lower is stronger), built-in `30` (`DF-50`).
    pub drift_interval_minutes: Option<ScalarOverride<u64>>,
}

impl DefenderPolicyDocument {
    /// Parses and validates a Defender source policy JSON document (`PR-170`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on malformed JSON, unknown fields, explicit `null`, duplicate set items, invalid ASR
    /// rule GUIDs, `warn` on rules 2 or 11, out-of-range integers, or invalid exclusion entries.
    pub fn decode(bytes: &[u8]) -> Result<Self, DecodeError> {
        let value = json::parse(bytes, POLICY_BYTES)?;
        Self::from_json_value(&value)
    }

    /// Parses and validates a Defender source policy from a `serde_json::Value` already decoded through
    /// [`crate::json::decode`] (`PR-170`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on non-integer numbers, depth overflow, or any `PR-170` validation failure.
    pub fn from_serde_value(value: &serde_json::Value) -> Result<Self, DecodeError> {
        let parsed = json::from_serde(value)?;
        Self::from_json_value(&parsed)
    }

    /// Parses and validates from an already-parsed strict [`Value`].
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any `PR-170` rule is violated.
    pub fn from_json_value(value: &Value) -> Result<Self, DecodeError> {
        let map = expect_object(value)?;
        let mut doc = Self::default();
        for (key, member) in map {
            match key.as_str() {
                "realtime_protection" => {
                    doc.realtime_protection = Some(parse_scalar_override(member, parse_toggle_val)?)
                }
                "behavior_monitoring" => {
                    doc.behavior_monitoring = Some(parse_scalar_override(member, parse_toggle_val)?)
                }
                "ioav_protection" => doc.ioav_protection = Some(parse_scalar_override(member, parse_toggle_val)?),
                "script_scanning" => doc.script_scanning = Some(parse_scalar_override(member, parse_toggle_val)?),
                "network_protection" => {
                    doc.network_protection = Some(parse_scalar_override(member, parse_protection_val)?)
                }
                "pua_protection" => doc.pua_protection = Some(parse_scalar_override(member, parse_protection_val)?),
                "cloud_protection" => doc.cloud_protection = Some(parse_scalar_override(member, parse_toggle_val)?),
                "block_at_first_sight" => {
                    doc.block_at_first_sight = Some(parse_scalar_override(member, parse_toggle_val)?)
                }
                "sample_submission" => doc.sample_submission = Some(parse_scalar_override(member, parse_sample_val)?),
                "cloud_block_level" => {
                    doc.cloud_block_level = Some(parse_scalar_override(member, parse_cloud_block_val)?)
                }
                "cloud_extended_timeout_s" => {
                    doc.cloud_extended_timeout_s = Some(parse_scalar_override(member, |v| {
                        parse_ranged_u64(v, CLOUD_EXTENDED_TIMEOUT_MIN_S, CLOUD_EXTENDED_TIMEOUT_MAX_S)
                    })?);
                }
                "asr_rules" => {
                    let rules = expect_object(member)?;
                    for (guid_str, entry) in rules {
                        let guid = Id::parse(guid_str)?;
                        let spec = asr_rule_by_guid(guid.as_str()).ok_or(DecodeError::Invalid)?;
                        let parsed = parse_scalar_override(entry, parse_asr_mode_val)?;
                        if parsed.value == AsrRuleMode::Warn && !spec.supports_warn {
                            return Err(DecodeError::Invalid);
                        }
                        doc.asr_rules.insert(guid, parsed);
                    }
                }
                "asr_exclusions" => doc.asr_exclusions = Some(parse_set_override(member, ExclusionKind::AsrPath)?),
                "asr_rule_exclusions" => {
                    let rules = expect_object(member)?;
                    for (guid_str, entry) in rules {
                        let guid = Id::parse(guid_str)?;
                        require(asr_rule_by_guid(guid.as_str()).is_some())?;
                        let parsed = parse_set_override(entry, ExclusionKind::AsrPath)?;
                        doc.asr_rule_exclusions.insert(guid, parsed);
                    }
                }
                "exclusion_paths" => doc.exclusion_paths = Some(parse_set_override(member, ExclusionKind::Path)?),
                "exclusion_extensions" => {
                    doc.exclusion_extensions = Some(parse_set_override(member, ExclusionKind::Extension)?);
                }
                "exclusion_processes" => {
                    doc.exclusion_processes = Some(parse_set_override(member, ExclusionKind::Process)?)
                }
                "exclusion_ip_addresses" => {
                    doc.exclusion_ip_addresses = Some(parse_set_override(member, ExclusionKind::IpAddress)?);
                }
                "remove_unlisted_exclusions" => {
                    doc.remove_unlisted_exclusions = Some(parse_scalar_override(member, parse_toggle_val)?);
                }
                "server_primary_antivirus" => {
                    doc.server_primary_antivirus = Some(parse_scalar_override(member, parse_server_av_val)?);
                }
                "enforcement_mode" => {
                    doc.enforcement_mode = Some(parse_scalar_override(member, parse_enforcement_mode_val)?);
                }
                "expect_tamper_protection" => {
                    doc.expect_tamper_protection = Some(parse_scalar_override(member, parse_toggle_val)?);
                }
                "signature_max_age_hours" => {
                    doc.signature_max_age_hours = Some(parse_scalar_override(member, |v| {
                        parse_ranged_u64(v, SIGNATURE_MAX_AGE_MIN_HOURS, SIGNATURE_MAX_AGE_MAX_HOURS)
                    })?);
                }
                "drift_interval_minutes" => {
                    doc.drift_interval_minutes = Some(parse_scalar_override(member, |v| {
                        parse_ranged_u64(v, DRIFT_INTERVAL_MIN_MINUTES, DRIFT_INTERVAL_MAX_MINUTES)
                    })?);
                }
                _ => return Err(DecodeError::Invalid),
            }
        }
        Ok(doc)
    }

    /// Validates an in-memory source policy document against all `PR-170` constraints.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any integer range, ASR rule GUID, `warn` constraint, set length, or
    /// exclusion entry is invalid.
    pub fn validate(&self) -> Result<(), DecodeError> {
        if let Some(entry) = &self.cloud_extended_timeout_s {
            require((CLOUD_EXTENDED_TIMEOUT_MIN_S..=CLOUD_EXTENDED_TIMEOUT_MAX_S).contains(&entry.value))?;
        }
        if let Some(entry) = &self.signature_max_age_hours {
            require((SIGNATURE_MAX_AGE_MIN_HOURS..=SIGNATURE_MAX_AGE_MAX_HOURS).contains(&entry.value))?;
        }
        if let Some(entry) = &self.drift_interval_minutes {
            require((DRIFT_INTERVAL_MIN_MINUTES..=DRIFT_INTERVAL_MAX_MINUTES).contains(&entry.value))?;
        }
        for (guid, entry) in &self.asr_rules {
            let spec = asr_rule_by_guid(guid.as_str()).ok_or(DecodeError::Invalid)?;
            if entry.value == AsrRuleMode::Warn && !spec.supports_warn {
                return Err(DecodeError::Invalid);
            }
        }
        validate_set_override(self.asr_exclusions.as_ref(), ExclusionKind::AsrPath)?;
        for (guid, set) in &self.asr_rule_exclusions {
            require(asr_rule_by_guid(guid.as_str()).is_some())?;
            validate_set_override(Some(set), ExclusionKind::AsrPath)?;
        }
        validate_set_override(self.exclusion_paths.as_ref(), ExclusionKind::Path)?;
        validate_set_override(self.exclusion_extensions.as_ref(), ExclusionKind::Extension)?;
        validate_set_override(self.exclusion_processes.as_ref(), ExclusionKind::Process)?;
        validate_set_override(self.exclusion_ip_addresses.as_ref(), ExclusionKind::IpAddress)?;
        Ok(())
    }

    /// Converts to a canonical [`Value::Object`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        insert_scalar_override(&mut map, "realtime_protection", self.realtime_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "behavior_monitoring", self.behavior_monitoring.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "ioav_protection", self.ioav_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "script_scanning", self.script_scanning.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "network_protection", self.network_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "pua_protection", self.pua_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "cloud_protection", self.cloud_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "block_at_first_sight", self.block_at_first_sight.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "sample_submission", self.sample_submission.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "cloud_block_level", self.cloud_block_level.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "cloud_extended_timeout_s", self.cloud_extended_timeout_s.as_ref(), |v| {
            Value::Int(*v as i64)
        });
        if !self.asr_rules.is_empty() {
            let mut rules = BTreeMap::new();
            for (guid, entry) in &self.asr_rules {
                rules.insert(
                    guid.as_str().to_owned(),
                    scalar_override_to_value(entry, |v| Value::Str(v.as_str().to_owned())),
                );
            }
            map.insert("asr_rules".to_owned(), Value::Object(rules));
        }
        insert_set_override(&mut map, "asr_exclusions", self.asr_exclusions.as_ref());
        if !self.asr_rule_exclusions.is_empty() {
            let mut rules = BTreeMap::new();
            for (guid, entry) in &self.asr_rule_exclusions {
                rules.insert(guid.as_str().to_owned(), set_override_to_value(entry));
            }
            map.insert("asr_rule_exclusions".to_owned(), Value::Object(rules));
        }
        insert_set_override(&mut map, "exclusion_paths", self.exclusion_paths.as_ref());
        insert_set_override(&mut map, "exclusion_extensions", self.exclusion_extensions.as_ref());
        insert_set_override(&mut map, "exclusion_processes", self.exclusion_processes.as_ref());
        insert_set_override(&mut map, "exclusion_ip_addresses", self.exclusion_ip_addresses.as_ref());
        insert_scalar_override(&mut map, "remove_unlisted_exclusions", self.remove_unlisted_exclusions.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "server_primary_antivirus", self.server_primary_antivirus.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "enforcement_mode", self.enforcement_mode.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "expect_tamper_protection", self.expect_tamper_protection.as_ref(), |v| {
            Value::Str(v.as_str().to_owned())
        });
        insert_scalar_override(&mut map, "signature_max_age_hours", self.signature_max_age_hours.as_ref(), |v| {
            Value::Int(*v as i64)
        });
        insert_scalar_override(&mut map, "drift_interval_minutes", self.drift_interval_minutes.as_ref(), |v| {
            Value::Int(*v as i64)
        });
        Value::Object(map)
    }

    /// Validates and encodes as canonical JSON within `POLICY_BYTES`.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if validation fails or the canonical JSON exceeds `POLICY_BYTES`.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        let bytes = json::to_canonical(&self.to_json_value());
        json::parse(&bytes, POLICY_BYTES)?;
        Ok(bytes)
    }
}

// ---------------------------------------------------------------------------------------------------------
// Compiled policy document types (`PR-168`, `PR-169`, `PR-171`, `MT-58`, `MT-60`, `MT-61`)
// ---------------------------------------------------------------------------------------------------------

/// A value added by a newer minor schema version (`1.x`, `x > 0`, `MT-61`, `PR-93`, `PR-171`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UnknownPolicyValue {
    /// An unrecognized string enum variant (1 to 64 UTF-8 bytes, no control characters).
    String(String),
    /// An integer outside the `1.0` range (within `±(2^53 - 1)`).
    Int(i64),
    /// Any other form, as it came. Only the family `windows_update` has values that are neither text nor a number.
    Other(Value),
}

impl UnknownPolicyValue {
    fn to_json_value(&self) -> Value {
        match self {
            Self::String(text) => Value::Str(text.clone()),
            Self::Int(number) => Value::Int(*number),
            Self::Other(value) => value.clone(),
        }
    }
}

/// Either a known schema `1.0` value or a forward-compatible value from a newer minor schema (`PR-171`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyValue<T> {
    /// Known value in schema `1.0`.
    Known(T),
    /// Unknown value introduced in a newer minor version (`minor > 0`).
    Unknown(UnknownPolicyValue),
}

impl<T> PolicyValue<T> {
    /// Returns the known value, or `None` if it came from a newer minor schema.
    #[must_use]
    pub const fn as_known(&self) -> Option<&T> {
        match self {
            Self::Known(value) => Some(value),
            Self::Unknown(_) => None,
        }
    }
}

/// What a merged value needs to know about the level it comes from: a policy's source, or a decision's (`PR-194`).
trait CascadeSource {
    fn cascade_key(&self) -> (u8, i32);
    fn is_builtin(&self) -> bool;
    fn to_value(&self) -> Value;
}

impl CascadeSource for ProvenanceSource {
    fn cascade_key(&self) -> (u8, i32) {
        Self::cascade_key(self)
    }

    fn is_builtin(&self) -> bool {
        self.level == PolicyLevel::Builtin
    }

    fn to_value(&self) -> Value {
        self.to_json_value()
    }
}

/// Active lock/floor on a compiled scalar setting (`MT-56`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScalarLock<V, S = ProvenanceSource> {
    /// Locked value (exact value for choice; minimum floor for graded).
    pub value: V,
    /// Widest level holding this floor (`MT-85`, `PR-169`).
    pub source: S,
}

/// A narrower scalar value refused by an active lock (`MT-56`, `MT-58`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedScalar<V, S = ProvenanceSource> {
    /// The refused value.
    pub value: V,
    /// The narrower level whose value (and any lock it carried) was refused.
    pub source: S,
}

/// Compiled choice or graded scalar setting with full provenance (`MT-58`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MergedScalar<V, S = ProvenanceSource> {
    /// Winning effective value.
    pub value: V,
    /// Level that supplied `value` (`Builtin` iff never overridden by an accepted narrower level, `DF-61`).
    pub source: S,
    /// Active lock/floor, if any.
    pub lock: Option<ScalarLock<V, S>>,
    /// Narrower values refused by a lock, in strict ascending cascade order.
    pub refused: Vec<RefusedScalar<V, S>>,
}

/// One member of a compiled set with every contributing level in cascade order (`MT-58`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SetMember {
    /// Member text (exact UTF-8 bytes).
    pub value: String,
    /// Every level that contributed this member, in strict ascending cascade order.
    pub sources: Vec<ProvenanceSource>,
}

/// One narrower set contribution refused by an active lock (`MT-56`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RefusedSetEntry {
    /// Refused member text.
    pub value: String,
    /// The narrower level that attempted to contribute it after a lock.
    pub source: ProvenanceSource,
}

/// Compiled set setting with per-member provenance, lock and refusals (`MT-55`, `MT-58`, `MT-85`, `PR-169`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MergedSet {
    /// Effective members sorted in ascending UTF-8 byte order (`MT-60`).
    pub members: Vec<SetMember>,
    /// Widest level that locked this set, if any.
    pub lock: Option<ProvenanceSource>,
    /// Refused contributions in strict ascending `(cascade_order, value)` order.
    pub refused: Vec<RefusedSetEntry>,
}

impl MergedSet {
    /// Whether the set has no members, no lock, and no refused contributions.
    #[must_use]
    pub fn is_trivial(&self) -> bool {
        self.members.is_empty() && self.lock.is_none() && self.refused.is_empty()
    }
}

/// All compiled Defender settings for schema major `1` (`PR-169`, `PR-170`, `PR-171`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledDefenderSettings {
    /// `realtime_protection`.
    pub realtime_protection: MergedScalar<PolicyValue<Toggle>>,
    /// `behavior_monitoring`.
    pub behavior_monitoring: MergedScalar<PolicyValue<Toggle>>,
    /// `ioav_protection`.
    pub ioav_protection: MergedScalar<PolicyValue<Toggle>>,
    /// `script_scanning`.
    pub script_scanning: MergedScalar<PolicyValue<Toggle>>,
    /// `network_protection`.
    pub network_protection: MergedScalar<PolicyValue<ProtectionMode>>,
    /// `pua_protection`.
    pub pua_protection: MergedScalar<PolicyValue<ProtectionMode>>,
    /// `cloud_protection`.
    pub cloud_protection: MergedScalar<PolicyValue<Toggle>>,
    /// `block_at_first_sight`.
    pub block_at_first_sight: MergedScalar<PolicyValue<Toggle>>,
    /// `sample_submission`.
    pub sample_submission: MergedScalar<PolicyValue<SampleSubmission>>,
    /// `cloud_block_level`.
    pub cloud_block_level: MergedScalar<PolicyValue<CloudBlockLevel>>,
    /// `cloud_extended_timeout_s`.
    pub cloud_extended_timeout_s: MergedScalar<PolicyValue<u64>>,
    /// `asr_rules` (always contains all 19 schema `1.0` rules, plus any rules added in `1.minor`, `minor > 0`).
    pub asr_rules: BTreeMap<Id, MergedScalar<PolicyValue<AsrRuleMode>>>,
    /// `asr_exclusions`.
    pub asr_exclusions: MergedSet,
    /// `asr_rule_exclusions` (non-trivial rule exclusion sets).
    pub asr_rule_exclusions: BTreeMap<Id, MergedSet>,
    /// `exclusion_paths`.
    pub exclusion_paths: MergedSet,
    /// `exclusion_extensions`.
    pub exclusion_extensions: MergedSet,
    /// `exclusion_processes`.
    pub exclusion_processes: MergedSet,
    /// `exclusion_ip_addresses`.
    pub exclusion_ip_addresses: MergedSet,
    /// `remove_unlisted_exclusions`.
    pub remove_unlisted_exclusions: MergedScalar<PolicyValue<Toggle>>,
    /// `server_primary_antivirus`.
    pub server_primary_antivirus: MergedScalar<PolicyValue<ServerPrimaryAntivirus>>,
    /// `enforcement_mode` (`DF-64`, `P6.4`).
    pub enforcement_mode: MergedScalar<PolicyValue<EnforcementMode>>,
    /// `expect_tamper_protection`.
    pub expect_tamper_protection: MergedScalar<PolicyValue<Toggle>>,
    /// `signature_max_age_hours`.
    pub signature_max_age_hours: MergedScalar<PolicyValue<u64>>,
    /// `drift_interval_minutes`.
    pub drift_interval_minutes: MergedScalar<PolicyValue<u64>>,
    /// Additional top-level settings introduced in a newer minor schema (`minor > 0`, `MT-61`, `PR-171`).
    pub unknown_settings: BTreeMap<String, Value>,
}

/// One compiled policy family inside [`CompiledPolicyDocument`] (`PR-168`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CompiledFamily {
    /// The `defender` family (schema major `1`).
    Defender {
        /// Family schema version (`1.0` or forward-compatible `1.x`).
        schema_version: SchemaVersion,
        /// Merged settings and provenance.
        settings: Box<CompiledDefenderSettings>,
    },
    /// The `windows_update` family (schema major `1`, `PR-194`).
    WindowsUpdate {
        /// Family schema version.
        schema_version: SchemaVersion,
        /// Merged settings, decisions and provenance.
        settings: Box<CompiledWindowsUpdateSettings>,
    },
}

impl CompiledFamily {
    /// The family's canonical name.
    #[must_use]
    pub const fn family_name(&self) -> &'static str {
        match self {
            Self::Defender { .. } => DEFENDER_FAMILY,
            Self::WindowsUpdate { .. } => WINDOWS_UPDATE_FAMILY,
        }
    }

    /// The family's schema version.
    #[must_use]
    pub const fn schema_version(&self) -> SchemaVersion {
        match self {
            Self::Defender { schema_version, .. } | Self::WindowsUpdate { schema_version, .. } => *schema_version,
        }
    }

    /// The version and settings of the `defender` family, if this is it.
    #[must_use]
    pub const fn as_defender(&self) -> Option<(SchemaVersion, &CompiledDefenderSettings)> {
        match self {
            Self::Defender { schema_version, settings } => Some((*schema_version, settings)),
            Self::WindowsUpdate { .. } => None,
        }
    }

    /// The version and settings of the `windows_update` family, if this is it.
    #[must_use]
    pub const fn as_windows_update(&self) -> Option<(SchemaVersion, &CompiledWindowsUpdateSettings)> {
        match self {
            Self::WindowsUpdate { schema_version, settings } => Some((*schema_version, settings)),
            Self::Defender { .. } => None,
        }
    }

    fn to_json_value(&self) -> Value {
        let settings = match self {
            Self::Defender { settings, .. } => settings.to_json_value(),
            Self::WindowsUpdate { settings, .. } => settings.to_json_value(),
        };
        Value::Object(BTreeMap::from([
            ("schema_version".to_owned(), Value::Str(self.schema_version().to_string())),
            ("settings".to_owned(), settings),
        ]))
    }
}

/// One device's complete compiled effective policy document (`PR-92` to `PR-96`, `PR-168`, `MT-60`, `MT-61`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompiledPolicyDocument {
    /// Document envelope format version (`POLICY_DOCUMENT_FORMAT_V1`).
    pub format_version: u64,
    /// Target device identifier (`PR-93`, `MT-61`).
    pub device_id: Id,
    /// Every policy source that entered compilation, in strict ascending `(family, level_rank, tag_priority)`.
    pub sources: Vec<PolicySource>,
    /// Compiled policy families keyed by family name.
    pub families: BTreeMap<String, CompiledFamily>,
}

impl CompiledPolicyDocument {
    /// Whether somebody's policy entered this family (`PR-168`). A family is compiled for every agent that lists it, from the
    /// built-in values if there is no policy, and then only those are among its sources.
    #[must_use]
    pub fn has_policy_for(&self, family: &str) -> bool {
        let is_set = |source: &PolicySource| source.family == family && source.provenance.level != PolicyLevel::Builtin;
        self.sources.iter().any(is_set)
    }

    /// Converts to its canonical JSON [`Value`].
    #[must_use]
    pub fn to_json_value(&self) -> Value {
        let mut root = BTreeMap::new();
        root.insert("format_version".to_owned(), Value::Int(self.format_version as i64));
        root.insert("device_id".to_owned(), Value::Str(self.device_id.as_str().to_owned()));
        root.insert("sources".to_owned(), Value::Array(self.sources.iter().map(PolicySource::to_json_value).collect()));
        let mut families = BTreeMap::new();
        for (name, family) in &self.families {
            families.insert(name.clone(), family.to_json_value());
        }
        root.insert("families".to_owned(), Value::Object(families));
        Value::Object(root)
    }

    /// Encodes as canonical JSON bytes (`MT-60`) and verifies `PR-92` size and `PR-18` nesting bounds.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if the encoded document exceeds `POLICY_BYTES` (262,144 B) or violates strict JSON rules.
    pub fn encode_canonical(&self) -> Result<Vec<u8>, EncodeError> {
        let bytes = json::to_canonical(&self.to_json_value());
        json::parse(&bytes, POLICY_BYTES)?;
        Ok(bytes)
    }

    /// Computes the SHA-256 digest of the canonical bytes (`MT-61`, `PR-92`).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if [`Self::encode_canonical`] fails.
    pub fn sha256(&self) -> Result<Sha256Hex, EncodeError> {
        Ok(Sha256Hex::of(&self.encode_canonical()?))
    }

    /// Wraps this compiled document in a `policy.set` frame with the per-device `version` counter (`PR-92`,
    /// `MT-62`).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] if [`Self::encode_canonical`] fails.
    pub fn to_policy_set(&self, version: u64) -> Result<PolicySet, EncodeError> {
        let bytes = self.encode_canonical()?;
        let sha256 = Sha256Hex::of(&bytes);
        Ok(PolicySet { version, sha256, document: Bytes(bytes), statement: None })
    }

    /// Verifies and decodes a `policy.set` frame for an agent (`PR-93`, `PR-171`).
    ///
    /// # Errors
    ///
    /// Returns the exact [`PolicyRefusal`] (`HashMismatch`, `Invalid`, or `UnsupportedSchema`) required by
    /// `PR-93` and `PR-171`.
    pub fn decode_policy_set(
        policy_set: &PolicySet,
        expected_device_id: &Id,
        supported_schemas: &BTreeMap<String, u16>,
    ) -> Result<Self, PolicyRefusal> {
        Self::decode_canonical_bytes(&policy_set.document.0, &policy_set.sha256, expected_device_id, supported_schemas)
    }

    /// Verifies and decodes raw canonical policy document bytes (from `policy.set` or cache) (`PR-93`, `PR-171`).
    ///
    /// # Errors
    ///
    /// Returns the exact [`PolicyRefusal`] required by `PR-93` and `PR-171`.
    pub fn decode_canonical_bytes(
        document: &[u8],
        expected_sha256: &Sha256Hex,
        expected_device_id: &Id,
        supported_schemas: &BTreeMap<String, u16>,
    ) -> Result<Self, PolicyRefusal> {
        // Step 1: Size ceiling before hashing, then SHA-256 check (`PR-171` step 1).
        if document.len() > POLICY_BYTES {
            return Err(PolicyRefusal::Invalid);
        }
        if &Sha256Hex::of(document) != expected_sha256 {
            return Err(PolicyRefusal::HashMismatch);
        }

        // Step 2: Strict JSON parse + exact canonical encoding check (`PR-171` step 2).
        let value = json::parse(document, POLICY_BYTES).map_err(|_| PolicyRefusal::Invalid)?;
        if json::to_canonical(&value) != document {
            return Err(PolicyRefusal::Invalid);
        }
        let root = expect_object(&value).map_err(|_| PolicyRefusal::Invalid)?;

        // Step 3: `format_version` check (`PR-171` step 3).
        let format_version = match root.get("format_version") {
            Some(Value::Int(n)) if *n >= 1 && *n <= MAX_INT => *n as u64,
            _ => return Err(PolicyRefusal::Invalid),
        };
        if format_version > POLICY_DOCUMENT_FORMAT_V1 {
            return Err(PolicyRefusal::UnsupportedSchema);
        }

        // Step 4: Validate the `format_version: 1` envelope across ALL families BEFORE Step 5 (`PR-171` step 4).
        if root.len() != 4 {
            return Err(PolicyRefusal::Invalid);
        }
        let device_id_str = root.get("device_id").and_then(|v| expect_str(v).ok()).ok_or(PolicyRefusal::Invalid)?;
        let device_id = Id::parse(device_id_str).map_err(|_| PolicyRefusal::Invalid)?;
        if &device_id != expected_device_id {
            return Err(PolicyRefusal::Invalid);
        }

        let raw_sources = root.get("sources").and_then(|v| expect_array(v).ok()).ok_or(PolicyRefusal::Invalid)?;
        let raw_families = root.get("families").and_then(|v| expect_object(v).ok()).ok_or(PolicyRefusal::Invalid)?;

        // Validate every family envelope (`name`, `schema_version`, `settings` object) before checking support.
        let mut parsed_envelopes: BTreeMap<String, (SchemaVersion, &BTreeMap<String, Value>)> = BTreeMap::new();
        for (family_name, family_val) in raw_families {
            if !is_family_name(family_name) {
                return Err(PolicyRefusal::Invalid);
            }
            let family_obj = expect_object(family_val).map_err(|_| PolicyRefusal::Invalid)?;
            if family_obj.len() != 2 {
                return Err(PolicyRefusal::Invalid);
            }
            let schema_str =
                family_obj.get("schema_version").and_then(|v| expect_str(v).ok()).ok_or(PolicyRefusal::Invalid)?;
            let schema_version = SchemaVersion::parse(schema_str).map_err(|_| PolicyRefusal::Invalid)?;
            let settings_obj =
                family_obj.get("settings").and_then(|v| expect_object(v).ok()).ok_or(PolicyRefusal::Invalid)?;
            parsed_envelopes.insert(family_name.clone(), (schema_version, settings_obj));
        }

        // Validate `sources` ordering, uniqueness, per-family `builtin`, and family membership.
        let mut sources = Vec::with_capacity(raw_sources.len());
        let mut per_family_sources: BTreeMap<&str, BTreeSet<ProvenanceSource>> = BTreeMap::new();
        let mut per_family_builtin: BTreeMap<&str, usize> = BTreeMap::new();
        let mut per_family_tag_ids: BTreeMap<&str, BTreeSet<&str>> = BTreeMap::new();
        let mut prev_sort_key: Option<(String, u8, i32)> = None;

        for item in raw_sources {
            let source = PolicySource::from_json_value(item, &device_id).map_err(|_| PolicyRefusal::Invalid)?;
            if !parsed_envelopes.contains_key(&source.family) {
                return Err(PolicyRefusal::Invalid);
            }
            let key =
                (source.family.clone(), source.provenance.level.rank(), source.provenance.tag_priority.unwrap_or(0));
            if let Some(prev) = &prev_sort_key
                && key <= *prev
            {
                return Err(PolicyRefusal::Invalid);
            }
            prev_sort_key = Some(key);
            sources.push(source);
        }

        for source in &sources {
            let fam = source.family.as_str();
            if source.provenance.level == PolicyLevel::Builtin {
                *per_family_builtin.entry(fam).or_insert(0) += 1;
            }
            if source.provenance.level == PolicyLevel::Tag {
                let tag_id = source.provenance.target.as_deref().ok_or(PolicyRefusal::Invalid)?;
                if !per_family_tag_ids.entry(fam).or_default().insert(tag_id) {
                    return Err(PolicyRefusal::Invalid);
                }
            }
            if !per_family_sources.entry(fam).or_default().insert(source.provenance.clone()) {
                return Err(PolicyRefusal::Invalid);
            }
        }

        for family_name in parsed_envelopes.keys() {
            if per_family_builtin.get(family_name.as_str()).copied().unwrap_or(0) != 1 {
                return Err(PolicyRefusal::Invalid);
            }
        }

        // Step 5: Check `supported_schemas` and implemented majors (`PR-171` step 5).
        for (family_name, (schema_version, _)) in &parsed_envelopes {
            let Some(&supported_major) = supported_schemas.get(family_name) else {
                return Err(PolicyRefusal::UnsupportedSchema);
            };
            if supported_major == 0 || schema_version.major > supported_major {
                return Err(PolicyRefusal::UnsupportedSchema);
            }
            if !([DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY].contains(&family_name.as_str()) && schema_version.major == 1)
            {
                return Err(PolicyRefusal::UnsupportedSchema);
            }
        }

        // Step 6: Validate each supported family's settings and inner provenance (`PR-171` step 6).
        let mut families = BTreeMap::new();
        for (family_name, (schema_version, settings_obj)) in parsed_envelopes {
            let valid_sources = per_family_sources.get(family_name.as_str()).ok_or(PolicyRefusal::Invalid)?;
            if family_name == DEFENDER_FAMILY && schema_version.major == 1 {
                let settings = decode_compiled_defender_settings(settings_obj, schema_version.minor, valid_sources)
                    .map_err(|_| PolicyRefusal::Invalid)?;
                families.insert(family_name, CompiledFamily::Defender { schema_version, settings });
            } else if family_name == WINDOWS_UPDATE_FAMILY && schema_version.major == 1 {
                let settings =
                    CompiledWindowsUpdateSettings::read(settings_obj, schema_version.minor, &device_id, valid_sources)
                        .map_err(|_| PolicyRefusal::Invalid)?;
                families.insert(family_name, CompiledFamily::WindowsUpdate { schema_version, settings });
            } else {
                return Err(PolicyRefusal::UnsupportedSchema);
            }
        }

        Ok(Self { format_version, device_id, sources, families })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Internal JSON conversion & validation helpers
// ---------------------------------------------------------------------------------------------------------

fn expect_object(value: &Value) -> Result<&BTreeMap<String, Value>, DecodeError> {
    match value {
        Value::Object(map) => Ok(map),
        _ => Err(DecodeError::Invalid),
    }
}

fn expect_array(value: &Value) -> Result<&[Value], DecodeError> {
    match value {
        Value::Array(items) => Ok(items),
        _ => Err(DecodeError::Invalid),
    }
}

fn expect_str(value: &Value) -> Result<&str, DecodeError> {
    match value {
        Value::Str(text) => Ok(text),
        _ => Err(DecodeError::Invalid),
    }
}

fn expect_bool(value: &Value) -> Result<bool, DecodeError> {
    match value {
        Value::Bool(flag) => Ok(*flag),
        _ => Err(DecodeError::Invalid),
    }
}

fn expect_int(value: &Value) -> Result<i64, DecodeError> {
    match value {
        Value::Int(number) => Ok(*number),
        _ => Err(DecodeError::Invalid),
    }
}

fn expect_pos_u64(value: &Value) -> Result<u64, DecodeError> {
    match value {
        Value::Int(number) if *number >= 1 && *number <= MAX_INT => Ok(*number as u64),
        _ => Err(DecodeError::Invalid),
    }
}

fn parse_toggle_val(value: &Value) -> Result<Toggle, DecodeError> {
    Toggle::parse(expect_str(value)?)
}

fn parse_protection_val(value: &Value) -> Result<ProtectionMode, DecodeError> {
    ProtectionMode::parse(expect_str(value)?)
}

fn parse_sample_val(value: &Value) -> Result<SampleSubmission, DecodeError> {
    SampleSubmission::parse(expect_str(value)?)
}

fn parse_cloud_block_val(value: &Value) -> Result<CloudBlockLevel, DecodeError> {
    CloudBlockLevel::parse(expect_str(value)?)
}

fn parse_asr_mode_val(value: &Value) -> Result<AsrRuleMode, DecodeError> {
    AsrRuleMode::parse(expect_str(value)?)
}

fn parse_server_av_val(value: &Value) -> Result<ServerPrimaryAntivirus, DecodeError> {
    ServerPrimaryAntivirus::parse(expect_str(value)?)
}

fn parse_enforcement_mode_val(value: &Value) -> Result<EnforcementMode, DecodeError> {
    EnforcementMode::parse(expect_str(value)?)
}

fn parse_ranged_u64(value: &Value, min: u64, max: u64) -> Result<u64, DecodeError> {
    let raw = expect_int(value)?;
    let num = u64::try_from(raw).map_err(|_| DecodeError::Invalid)?;
    require((min..=max).contains(&num))?;
    Ok(num)
}

fn parse_scalar_override<V>(
    value: &Value,
    parse_val: impl Fn(&Value) -> Result<V, DecodeError>,
) -> Result<ScalarOverride<V>, DecodeError> {
    let map = expect_object(value)?;
    let mut parsed_value: Option<V> = None;
    let mut locked = false;
    for (key, member) in map {
        match key.as_str() {
            "value" => parsed_value = Some(parse_val(member)?),
            "locked" => locked = expect_bool(member)?,
            _ => return Err(DecodeError::Invalid),
        }
    }
    Ok(ScalarOverride { value: parsed_value.ok_or(DecodeError::Invalid)?, locked })
}

fn parse_set_override(value: &Value, kind: ExclusionKind) -> Result<SetOverride, DecodeError> {
    let map = expect_object(value)?;
    let mut values = BTreeSet::new();
    let mut locked = false;
    for (key, member) in map {
        match key.as_str() {
            "values" => {
                let items = expect_array(member)?;
                require(items.len() <= MAX_EFFECTIVE_EXCLUSIONS)?;
                for item in items {
                    let text = expect_str(item)?;
                    validate_exclusion(kind, text)?;
                    // Exact UTF-8 byte equality duplicate refusal (`PR-170`).
                    if !values.insert(text.to_owned()) {
                        return Err(DecodeError::Invalid);
                    }
                }
            }
            "locked" => locked = expect_bool(member)?,
            _ => return Err(DecodeError::Invalid),
        }
    }
    Ok(SetOverride { values, locked })
}

fn validate_set_override(set: Option<&SetOverride>, kind: ExclusionKind) -> Result<(), DecodeError> {
    let Some(set) = set else {
        return Ok(());
    };
    require(set.values.len() <= MAX_EFFECTIVE_EXCLUSIONS)?;
    for entry in &set.values {
        validate_exclusion(kind, entry)?;
    }
    Ok(())
}

fn scalar_override_to_value<V>(entry: &ScalarOverride<V>, encode_val: impl Fn(&V) -> Value) -> Value {
    let mut map = BTreeMap::new();
    map.insert("value".to_owned(), encode_val(&entry.value));
    if entry.locked {
        map.insert("locked".to_owned(), Value::Bool(true));
    }
    Value::Object(map)
}

fn insert_scalar_override<V>(
    map: &mut BTreeMap<String, Value>,
    name: &str,
    entry: Option<&ScalarOverride<V>>,
    encode_val: impl Fn(&V) -> Value,
) {
    if let Some(entry) = entry {
        map.insert(name.to_owned(), scalar_override_to_value(entry, encode_val));
    }
}

fn set_override_to_value(entry: &SetOverride) -> Value {
    let mut map = BTreeMap::new();
    if !entry.values.is_empty() {
        map.insert("values".to_owned(), Value::Array(entry.values.iter().cloned().map(Value::Str).collect()));
    }
    if entry.locked {
        map.insert("locked".to_owned(), Value::Bool(true));
    }
    Value::Object(map)
}

fn insert_set_override(map: &mut BTreeMap<String, Value>, name: &str, entry: Option<&SetOverride>) {
    if let Some(entry) = entry {
        map.insert(name.to_owned(), set_override_to_value(entry));
    }
}

fn encode_policy_value<T>(val: &PolicyValue<T>, encode_known: impl Fn(&T) -> Value) -> Value {
    match val {
        PolicyValue::Known(known) => encode_known(known),
        PolicyValue::Unknown(unknown) => unknown.to_json_value(),
    }
}

fn encode_merged_scalar<T, S: CascadeSource>(
    scalar: &MergedScalar<PolicyValue<T>, S>,
    encode_known: impl Fn(&T) -> Value,
) -> Value {
    let mut map = BTreeMap::new();
    map.insert("value".to_owned(), encode_policy_value(&scalar.value, &encode_known));
    map.insert("source".to_owned(), scalar.source.to_value());
    if let Some(lock) = &scalar.lock {
        let mut lock_map = BTreeMap::new();
        lock_map.insert("value".to_owned(), encode_policy_value(&lock.value, &encode_known));
        lock_map.insert("source".to_owned(), lock.source.to_value());
        map.insert("lock".to_owned(), Value::Object(lock_map));
    }
    if !scalar.refused.is_empty() {
        let items = scalar
            .refused
            .iter()
            .map(|entry| {
                let mut item_map = BTreeMap::new();
                item_map.insert("value".to_owned(), encode_policy_value(&entry.value, &encode_known));
                item_map.insert("source".to_owned(), entry.source.to_value());
                Value::Object(item_map)
            })
            .collect();
        map.insert("refused".to_owned(), Value::Array(items));
    }
    Value::Object(map)
}

fn encode_merged_set(set: &MergedSet) -> Value {
    let mut map = BTreeMap::new();
    let members = set
        .members
        .iter()
        .map(|member| {
            let mut m = BTreeMap::new();
            m.insert("value".to_owned(), Value::Str(member.value.clone()));
            m.insert(
                "sources".to_owned(),
                Value::Array(member.sources.iter().map(ProvenanceSource::to_json_value).collect()),
            );
            Value::Object(m)
        })
        .collect();
    map.insert("members".to_owned(), Value::Array(members));
    if let Some(lock) = &set.lock {
        map.insert("lock".to_owned(), lock.to_json_value());
    }
    if !set.refused.is_empty() {
        let refused = set
            .refused
            .iter()
            .map(|entry| {
                let mut r = BTreeMap::new();
                r.insert("value".to_owned(), Value::Str(entry.value.clone()));
                r.insert("source".to_owned(), entry.source.to_json_value());
                Value::Object(r)
            })
            .collect();
        map.insert("refused".to_owned(), Value::Array(refused));
    }
    Value::Object(map)
}

impl CompiledDefenderSettings {
    fn to_json_value(&self) -> Value {
        let mut map = BTreeMap::new();
        let str_val = |s: &str| Value::Str(s.to_owned());
        map.insert(
            "realtime_protection".to_owned(),
            encode_merged_scalar(&self.realtime_protection, |v| str_val(v.as_str())),
        );
        map.insert(
            "behavior_monitoring".to_owned(),
            encode_merged_scalar(&self.behavior_monitoring, |v| str_val(v.as_str())),
        );
        map.insert("ioav_protection".to_owned(), encode_merged_scalar(&self.ioav_protection, |v| str_val(v.as_str())));
        map.insert("script_scanning".to_owned(), encode_merged_scalar(&self.script_scanning, |v| str_val(v.as_str())));
        map.insert(
            "network_protection".to_owned(),
            encode_merged_scalar(&self.network_protection, |v| str_val(v.as_str())),
        );
        map.insert("pua_protection".to_owned(), encode_merged_scalar(&self.pua_protection, |v| str_val(v.as_str())));
        map.insert(
            "cloud_protection".to_owned(),
            encode_merged_scalar(&self.cloud_protection, |v| str_val(v.as_str())),
        );
        map.insert(
            "block_at_first_sight".to_owned(),
            encode_merged_scalar(&self.block_at_first_sight, |v| str_val(v.as_str())),
        );
        map.insert(
            "sample_submission".to_owned(),
            encode_merged_scalar(&self.sample_submission, |v| str_val(v.as_str())),
        );
        map.insert(
            "cloud_block_level".to_owned(),
            encode_merged_scalar(&self.cloud_block_level, |v| str_val(v.as_str())),
        );
        map.insert(
            "cloud_extended_timeout_s".to_owned(),
            encode_merged_scalar(&self.cloud_extended_timeout_s, |v| Value::Int(*v as i64)),
        );
        let mut asr_rules = BTreeMap::new();
        for (guid, entry) in &self.asr_rules {
            asr_rules.insert(guid.as_str().to_owned(), encode_merged_scalar(entry, |v| str_val(v.as_str())));
        }
        map.insert("asr_rules".to_owned(), Value::Object(asr_rules));
        map.insert("asr_exclusions".to_owned(), encode_merged_set(&self.asr_exclusions));
        let mut asr_rule_exclusions = BTreeMap::new();
        for (guid, entry) in &self.asr_rule_exclusions {
            asr_rule_exclusions.insert(guid.as_str().to_owned(), encode_merged_set(entry));
        }
        map.insert("asr_rule_exclusions".to_owned(), Value::Object(asr_rule_exclusions));
        map.insert("exclusion_paths".to_owned(), encode_merged_set(&self.exclusion_paths));
        map.insert("exclusion_extensions".to_owned(), encode_merged_set(&self.exclusion_extensions));
        map.insert("exclusion_processes".to_owned(), encode_merged_set(&self.exclusion_processes));
        map.insert("exclusion_ip_addresses".to_owned(), encode_merged_set(&self.exclusion_ip_addresses));
        map.insert(
            "remove_unlisted_exclusions".to_owned(),
            encode_merged_scalar(&self.remove_unlisted_exclusions, |v| str_val(v.as_str())),
        );
        map.insert(
            "server_primary_antivirus".to_owned(),
            encode_merged_scalar(&self.server_primary_antivirus, |v| str_val(v.as_str())),
        );
        map.insert(
            "enforcement_mode".to_owned(),
            encode_merged_scalar(&self.enforcement_mode, |v| str_val(v.as_str())),
        );
        map.insert(
            "expect_tamper_protection".to_owned(),
            encode_merged_scalar(&self.expect_tamper_protection, |v| str_val(v.as_str())),
        );
        map.insert(
            "signature_max_age_hours".to_owned(),
            encode_merged_scalar(&self.signature_max_age_hours, |v| Value::Int(*v as i64)),
        );
        map.insert(
            "drift_interval_minutes".to_owned(),
            encode_merged_scalar(&self.drift_interval_minutes, |v| Value::Int(*v as i64)),
        );
        for (key, value) in &self.unknown_settings {
            map.insert(key.clone(), value.clone());
        }
        Value::Object(map)
    }
}

fn parse_unknown_str_enum(text: &str) -> Result<UnknownPolicyValue, DecodeError> {
    if text.is_empty() || text.len() > MAX_UNKNOWN_ENUM_BYTES || text.chars().any(char::is_control) {
        return Err(DecodeError::Invalid);
    }
    Ok(UnknownPolicyValue::String(text.to_owned()))
}

fn decode_enum_policy_value<T>(
    value: &Value,
    minor: u16,
    parse_known: impl Fn(&str) -> Result<T, DecodeError>,
) -> Result<PolicyValue<T>, DecodeError> {
    let text = expect_str(value)?;
    if let Ok(known) = parse_known(text) {
        Ok(PolicyValue::Known(known))
    } else if minor > 0 {
        Ok(PolicyValue::Unknown(parse_unknown_str_enum(text)?))
    } else {
        Err(DecodeError::Invalid)
    }
}

fn decode_int_policy_value(value: &Value, minor: u16, min: u64, max: u64) -> Result<PolicyValue<u64>, DecodeError> {
    let raw = expect_int(value)?;
    if let Ok(num) = u64::try_from(raw)
        && (min..=max).contains(&num)
    {
        return Ok(PolicyValue::Known(num));
    }
    if minor > 0 { Ok(PolicyValue::Unknown(UnknownPolicyValue::Int(raw))) } else { Err(DecodeError::Invalid) }
}

fn decode_provenance_checked(
    value: &Value,
    valid_sources: &BTreeSet<ProvenanceSource>,
) -> Result<ProvenanceSource, DecodeError> {
    let parsed = ProvenanceSource::from_json_value(value, None)?;
    require(valid_sources.contains(&parsed))?;
    Ok(parsed)
}

fn decode_merged_scalar<T>(
    value: &Value,
    minor: u16,
    valid_sources: &BTreeSet<ProvenanceSource>,
    parse_val: impl Fn(&Value) -> Result<PolicyValue<T>, DecodeError>,
    check_lock_order: impl Fn(&T, &T) -> bool,
    check_refused_violates: impl Fn(&T, &T) -> bool,
) -> Result<MergedScalar<PolicyValue<T>>, DecodeError> {
    let source = |value: &Value| decode_provenance_checked(value, valid_sources);
    decode_merged(value, minor, source, parse_val, check_lock_order, check_refused_violates)
}

fn decode_merged<T, S: CascadeSource>(
    value: &Value,
    minor: u16,
    read_source: impl Fn(&Value) -> Result<S, DecodeError>,
    parse_val: impl Fn(&Value) -> Result<PolicyValue<T>, DecodeError>,
    check_lock_order: impl Fn(&T, &T) -> bool,
    check_refused_violates: impl Fn(&T, &T) -> bool,
) -> Result<MergedScalar<PolicyValue<T>, S>, DecodeError> {
    let map = expect_object(value)?;
    let mut parsed_value: Option<PolicyValue<T>> = None;
    let mut source: Option<S> = None;
    let mut lock: Option<ScalarLock<PolicyValue<T>, S>> = None;
    let mut refused: Option<Vec<RefusedScalar<PolicyValue<T>, S>>> = None;

    for (key, member) in map {
        match key.as_str() {
            "value" => parsed_value = Some(parse_val(member)?),
            "source" => source = Some(read_source(member)?),
            "lock" => {
                let lock_obj = expect_object(member)?;
                if lock_obj.len() != 2 {
                    return Err(DecodeError::Invalid);
                }
                let lock_val = parse_val(lock_obj.get("value").ok_or(DecodeError::Invalid)?)?;
                let lock_src = read_source(lock_obj.get("source").ok_or(DecodeError::Invalid)?)?;
                require(!lock_src.is_builtin())?;
                lock = Some(ScalarLock { value: lock_val, source: lock_src });
            }
            "refused" => {
                let items = expect_array(member)?;
                require(!items.is_empty())?;
                let mut out = Vec::with_capacity(items.len());
                let mut prev_key: Option<(u8, i32)> = None;
                for item in items {
                    let obj = expect_object(item)?;
                    if obj.len() != 2 {
                        return Err(DecodeError::Invalid);
                    }
                    let val = parse_val(obj.get("value").ok_or(DecodeError::Invalid)?)?;
                    let src = read_source(obj.get("source").ok_or(DecodeError::Invalid)?)?;
                    require(!src.is_builtin())?;
                    let k = src.cascade_key();
                    if let Some(prev) = prev_key
                        && k <= prev
                    {
                        return Err(DecodeError::Invalid);
                    }
                    prev_key = Some(k);
                    out.push(RefusedScalar { value: val, source: src });
                }
                refused = Some(out);
            }
            _ => return Err(DecodeError::Invalid),
        }
    }

    let eff_value = parsed_value.ok_or(DecodeError::Invalid)?;
    let eff_source = source.ok_or(DecodeError::Invalid)?;
    let refused = refused.unwrap_or_default();

    if let Some(active_lock) = &lock {
        require(eff_source.cascade_key() >= active_lock.source.cascade_key())?;
        if minor == 0
            && let (PolicyValue::Known(v), PolicyValue::Known(floor)) = (&eff_value, &active_lock.value)
        {
            require(check_lock_order(v, floor))?;
            for entry in &refused {
                if let PolicyValue::Known(rv) = &entry.value {
                    require(check_refused_violates(rv, floor))?;
                }
            }
        }
    } else {
        require(refused.is_empty())?;
    }

    Ok(MergedScalar { value: eff_value, source: eff_source, lock, refused })
}

fn decode_merged_set(value: &Value, valid_sources: &BTreeSet<ProvenanceSource>) -> Result<MergedSet, DecodeError> {
    let map = expect_object(value)?;
    let mut members: Option<Vec<SetMember>> = None;
    let mut lock: Option<ProvenanceSource> = None;
    let mut refused: Option<Vec<RefusedSetEntry>> = None;

    for (key, member) in map {
        match key.as_str() {
            "members" => {
                let items = expect_array(member)?;
                require(items.len() <= MAX_EFFECTIVE_EXCLUSIONS)?;
                let mut out = Vec::with_capacity(items.len());
                let mut prev_val: Option<&str> = None;
                for item in items {
                    let obj = expect_object(item)?;
                    if obj.len() != 2 {
                        return Err(DecodeError::Invalid);
                    }
                    let text = expect_str(obj.get("value").ok_or(DecodeError::Invalid)?)?;
                    require(
                        !text.is_empty()
                            && text.len() <= MAX_EXCLUSION_ENTRY_BYTES
                            && !text.chars().any(char::is_control),
                    )?;
                    if let Some(prev) = prev_val
                        && text <= prev
                    {
                        return Err(DecodeError::Invalid);
                    }
                    prev_val = Some(text);

                    let srcs_raw = expect_array(obj.get("sources").ok_or(DecodeError::Invalid)?)?;
                    require(!srcs_raw.is_empty())?;
                    let mut srcs = Vec::with_capacity(srcs_raw.len());
                    let mut prev_src_key: Option<(u8, i32)> = None;
                    for s in srcs_raw {
                        let parsed = decode_provenance_checked(s, valid_sources)?;
                        let k = parsed.cascade_key();
                        if let Some(prev) = prev_src_key
                            && k <= prev
                        {
                            return Err(DecodeError::Invalid);
                        }
                        prev_src_key = Some(k);
                        srcs.push(parsed);
                    }
                    out.push(SetMember { value: text.to_owned(), sources: srcs });
                }
                members = Some(out);
            }
            "lock" => {
                let lock_src = decode_provenance_checked(member, valid_sources)?;
                require(lock_src.level != PolicyLevel::Builtin)?;
                lock = Some(lock_src);
            }
            "refused" => {
                let items = expect_array(member)?;
                require(!items.is_empty())?;
                let mut out = Vec::with_capacity(items.len());
                let mut prev_order: Option<((u8, i32), &str)> = None;
                for item in items {
                    let obj = expect_object(item)?;
                    if obj.len() != 2 {
                        return Err(DecodeError::Invalid);
                    }
                    let text = expect_str(obj.get("value").ok_or(DecodeError::Invalid)?)?;
                    require(
                        !text.is_empty()
                            && text.len() <= MAX_EXCLUSION_ENTRY_BYTES
                            && !text.chars().any(char::is_control),
                    )?;
                    let src = decode_provenance_checked(obj.get("source").ok_or(DecodeError::Invalid)?, valid_sources)?;
                    require(src.level != PolicyLevel::Builtin)?;
                    let order = (src.cascade_key(), text);
                    if let Some(prev) = prev_order
                        && order <= prev
                    {
                        return Err(DecodeError::Invalid);
                    }
                    prev_order = Some(order);
                    out.push(RefusedSetEntry { value: text.to_owned(), source: src });
                }
                refused = Some(out);
            }
            _ => return Err(DecodeError::Invalid),
        }
    }

    let members = members.ok_or(DecodeError::Invalid)?;
    let refused = refused.unwrap_or_default();
    if let Some(active_lock) = &lock {
        // Every refused entry must come from a level strictly narrower than the active lock.
        for entry in &refused {
            require(entry.source.cascade_key() > active_lock.cascade_key())?;
        }
    } else {
        require(refused.is_empty())?;
    }

    Ok(MergedSet { members, lock, refused })
}

fn decode_compiled_defender_settings(
    map: &BTreeMap<String, Value>,
    minor: u16,
    valid_sources: &BTreeSet<ProvenanceSource>,
) -> Result<Box<CompiledDefenderSettings>, DecodeError> {
    let mut realtime_protection = None;
    let mut behavior_monitoring = None;
    let mut ioav_protection = None;
    let mut script_scanning = None;
    let mut network_protection = None;
    let mut pua_protection = None;
    let mut cloud_protection = None;
    let mut block_at_first_sight = None;
    let mut sample_submission = None;
    let mut cloud_block_level = None;
    let mut cloud_extended_timeout_s = None;
    let mut asr_rules = None;
    let mut asr_exclusions = None;
    let mut asr_rule_exclusions = None;
    let mut exclusion_paths = None;
    let mut exclusion_extensions = None;
    let mut exclusion_processes = None;
    let mut exclusion_ip_addresses = None;
    let mut remove_unlisted_exclusions = None;
    let mut server_primary_antivirus = None;
    let mut enforcement_mode = None;
    let mut expect_tamper_protection = None;
    let mut signature_max_age_hours = None;
    let mut drift_interval_minutes = None;
    let mut unknown_settings = BTreeMap::new();

    for (key, member) in map {
        match key.as_str() {
            "realtime_protection" => {
                realtime_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "behavior_monitoring" => {
                behavior_monitoring = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "ioav_protection" => {
                ioav_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "script_scanning" => {
                script_scanning = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "network_protection" => {
                network_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, ProtectionMode::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "pua_protection" => {
                pua_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, ProtectionMode::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "cloud_protection" => {
                cloud_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "block_at_first_sight" => {
                block_at_first_sight = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "sample_submission" => {
                sample_submission = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, SampleSubmission::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "cloud_block_level" => {
                cloud_block_level = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, CloudBlockLevel::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "cloud_extended_timeout_s" => {
                cloud_extended_timeout_s = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_int_policy_value(v, minor, CLOUD_EXTENDED_TIMEOUT_MIN_S, CLOUD_EXTENDED_TIMEOUT_MAX_S),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "asr_rules" => {
                let obj = expect_object(member)?;
                let mut parsed = BTreeMap::new();
                for (guid_str, entry) in obj {
                    let guid = Id::parse(guid_str)?;
                    let spec = asr_rule_by_guid(guid.as_str());
                    if minor == 0 && spec.is_none() {
                        return Err(DecodeError::Invalid);
                    }
                    let scalar = decode_merged_scalar(
                        entry,
                        minor,
                        valid_sources,
                        |v| {
                            let val = decode_enum_policy_value(v, minor, AsrRuleMode::parse)?;
                            if minor == 0
                                && val == PolicyValue::Known(AsrRuleMode::Warn)
                                && spec.is_some_and(|rule| !rule.supports_warn)
                            {
                                return Err(DecodeError::Invalid);
                            }
                            Ok(val)
                        },
                        |v, f| v >= f,
                        |v, f| v < f,
                    )?;
                    parsed.insert(guid, scalar);
                }
                // Every schema 1.0 ASR rule must be present (`PR-171` step 6).
                for rule in ASR_RULES {
                    let rule_id = Id::parse(rule.guid)?;
                    require(parsed.contains_key(&rule_id))?;
                }
                asr_rules = Some(parsed);
            }
            "asr_exclusions" => asr_exclusions = Some(decode_merged_set(member, valid_sources)?),
            "asr_rule_exclusions" => {
                let obj = expect_object(member)?;
                let mut parsed = BTreeMap::new();
                for (guid_str, entry) in obj {
                    let guid = Id::parse(guid_str)?;
                    if minor == 0 && asr_rule_by_guid(guid.as_str()).is_none() {
                        return Err(DecodeError::Invalid);
                    }
                    let set = decode_merged_set(entry, valid_sources)?;
                    if minor == 0 && set.is_trivial() {
                        return Err(DecodeError::Invalid);
                    }
                    parsed.insert(guid, set);
                }
                asr_rule_exclusions = Some(parsed);
            }
            "exclusion_paths" => exclusion_paths = Some(decode_merged_set(member, valid_sources)?),
            "exclusion_extensions" => exclusion_extensions = Some(decode_merged_set(member, valid_sources)?),
            "exclusion_processes" => exclusion_processes = Some(decode_merged_set(member, valid_sources)?),
            "exclusion_ip_addresses" => exclusion_ip_addresses = Some(decode_merged_set(member, valid_sources)?),
            "remove_unlisted_exclusions" => {
                remove_unlisted_exclusions = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "server_primary_antivirus" => {
                server_primary_antivirus = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, ServerPrimaryAntivirus::parse),
                    |v, f| v == f,
                    |v, f| v != f,
                )?);
            }
            "enforcement_mode" => {
                enforcement_mode = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, EnforcementMode::parse),
                    |v, f| v == f,
                    |v, f| v != f,
                )?);
            }
            "expect_tamper_protection" => {
                expect_tamper_protection = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_enum_policy_value(v, minor, Toggle::parse),
                    |v, f| v >= f,
                    |v, f| v < f,
                )?);
            }
            "signature_max_age_hours" => {
                // Lower is stronger!
                signature_max_age_hours = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_int_policy_value(v, minor, SIGNATURE_MAX_AGE_MIN_HOURS, SIGNATURE_MAX_AGE_MAX_HOURS),
                    |v, f| v <= f,
                    |v, f| v > f,
                )?);
            }
            "drift_interval_minutes" => {
                // Lower is stronger!
                drift_interval_minutes = Some(decode_merged_scalar(
                    member,
                    minor,
                    valid_sources,
                    |v| decode_int_policy_value(v, minor, DRIFT_INTERVAL_MIN_MINUTES, DRIFT_INTERVAL_MAX_MINUTES),
                    |v, f| v <= f,
                    |v, f| v > f,
                )?);
            }
            other => {
                if minor == 0 {
                    return Err(DecodeError::Invalid);
                }
                unknown_settings.insert(other.to_owned(), member.clone());
            }
        }
    }

    Ok(Box::new(CompiledDefenderSettings {
        realtime_protection: realtime_protection.ok_or(DecodeError::Invalid)?,
        behavior_monitoring: behavior_monitoring.ok_or(DecodeError::Invalid)?,
        ioav_protection: ioav_protection.ok_or(DecodeError::Invalid)?,
        script_scanning: script_scanning.ok_or(DecodeError::Invalid)?,
        network_protection: network_protection.ok_or(DecodeError::Invalid)?,
        pua_protection: pua_protection.ok_or(DecodeError::Invalid)?,
        cloud_protection: cloud_protection.ok_or(DecodeError::Invalid)?,
        block_at_first_sight: block_at_first_sight.ok_or(DecodeError::Invalid)?,
        sample_submission: sample_submission.ok_or(DecodeError::Invalid)?,
        cloud_block_level: cloud_block_level.ok_or(DecodeError::Invalid)?,
        cloud_extended_timeout_s: cloud_extended_timeout_s.ok_or(DecodeError::Invalid)?,
        asr_rules: asr_rules.ok_or(DecodeError::Invalid)?,
        asr_exclusions: asr_exclusions.ok_or(DecodeError::Invalid)?,
        asr_rule_exclusions: asr_rule_exclusions.ok_or(DecodeError::Invalid)?,
        exclusion_paths: exclusion_paths.ok_or(DecodeError::Invalid)?,
        exclusion_extensions: exclusion_extensions.ok_or(DecodeError::Invalid)?,
        exclusion_processes: exclusion_processes.ok_or(DecodeError::Invalid)?,
        exclusion_ip_addresses: exclusion_ip_addresses.ok_or(DecodeError::Invalid)?,
        remove_unlisted_exclusions: remove_unlisted_exclusions.ok_or(DecodeError::Invalid)?,
        server_primary_antivirus: server_primary_antivirus.ok_or(DecodeError::Invalid)?,
        enforcement_mode: enforcement_mode.ok_or(DecodeError::Invalid)?,
        expect_tamper_protection: expect_tamper_protection.ok_or(DecodeError::Invalid)?,
        signature_max_age_hours: signature_max_age_hours.ok_or(DecodeError::Invalid)?,
        drift_interval_minutes: drift_interval_minutes.ok_or(DecodeError::Invalid)?,
        unknown_settings,
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_170_asr_rule_catalog_has_19_distinct_valid_guids_and_exact_warn_rules() {
        assert_eq!(ASR_RULES.len(), 19);
        let mut guids = BTreeSet::new();
        let mut no_warn = Vec::new();
        for (idx, rule) in ASR_RULES.iter().enumerate() {
            assert_eq!(usize::from(rule.number), idx + 1);
            let parsed = Id::parse(rule.guid).expect("canonical lowercase UUID");
            assert!(guids.insert(parsed), "duplicate ASR GUID {}", rule.guid);
            if !rule.supports_warn {
                no_warn.push(rule.number);
            }
        }
        assert_eq!(no_warn, vec![2, 11]);
    }

    #[test]
    fn pr_170_df_30_exclusion_validation_covers_all_kinds_and_refusals() {
        // Valid paths, processes, ASR paths.
        for ok in [
            r"C:\Program Files\Vendor\app.exe",
            r"%ProgramFiles%\Vendor\data\",
            r"%ProgramData%\OwnApp\cache\*",
            r"\\fileserver\share\builds",
            r"\\?\C:\App\file.dll",
            "tool.exe",
        ] {
            assert_eq!(validate_exclusion(ExclusionKind::Path, ok), Ok(()), "path ok: {ok:?}");
            assert_eq!(validate_exclusion(ExclusionKind::Process, ok), Ok(()), "process ok: {ok:?}");
            assert_eq!(validate_exclusion(ExclusionKind::AsrPath, ok), Ok(()), "asr ok: {ok:?}");
        }

        // Refused paths: empty, >512 B, whitespace, quotes, control chars, user env vars, wildcard drives, bare roots.
        let over_512 = format!("C:\\{}", "a".repeat(510));
        assert_eq!(over_512.len(), 513);
        let exact_512 = format!("C:\\{}", "a".repeat(509));
        assert_eq!(exact_512.len(), 512);
        assert_eq!(validate_exclusion(ExclusionKind::Path, &exact_512), Ok(()));
        for bad in [
            "",
            over_512.as_str(),
            " C:\\App",
            "C:\\App ",
            "\u{00a0}C:\\App",
            "\"C:\\App\"",
            "C:\\'App'",
            "C:\\App\n",
            "C:\\App\0",
            r"%USERPROFILE%\Downloads",
            r"%AppData%\Vendor",
            r"%LOCALAPPDATA%\Temp\x",
            r"%TEMP%\foo",
            r"%tmp%\foo",
            r"%OneDrive%\Work",
            r"*:\App",
            r"?:\App",
            r"*:/App",
            "*:",
            "C:",
            r"C:\",
            "C:/",
            r"c:\",
            r"C:\*",
            "C:/*",
            r"C:\*.*",
            r"C:\**\*",
            r"C:\.",
            r"\\?\C:\",
            r"\\.\C:\",
            "*",
            "**",
            "?",
            r"\",
            "/",
            r"\*",
            ".",
            "..",
        ] {
            assert_eq!(validate_exclusion(ExclusionKind::Path, bad), Err(DecodeError::Invalid), "path bad: {bad:?}");
        }

        // Extensions.
        for ok in ["tmp", ".log", "bak.1"] {
            assert_eq!(validate_exclusion(ExclusionKind::Extension, ok), Ok(()), "ext ok: {ok:?}");
        }
        for bad in ["", ".", "..", "*", ".*", "*.tmp", "a?b", r"a\b", "a/b", "a:b", "exe txt", " tmp"] {
            assert_eq!(
                validate_exclusion(ExclusionKind::Extension, bad),
                Err(DecodeError::Invalid),
                "ext bad: {bad:?}"
            );
        }

        // IP addresses & CIDRs.
        for ok in ["192.0.2.10", "10.0.0.0/8", "192.0.2.10/32", "2001:db8::1", "2001:db8::/32", "::1/128"] {
            assert_eq!(validate_exclusion(ExclusionKind::IpAddress, ok), Ok(()), "ip ok: {ok:?}");
        }
        for bad in [
            "",
            "not-an-ip",
            "0.0.0.0/0",
            "::/0",
            "10.0.0.1/24",
            "2001:db8::1/32",
            "10.0.0.0/+8",
            "10.0.0.0/08",
            "10.0.0.0/33",
            "2001:db8::/129",
            "10.0.0.0/",
        ] {
            assert_eq!(validate_exclusion(ExclusionKind::IpAddress, bad), Err(DecodeError::Invalid), "ip bad: {bad:?}");
        }
    }

    #[test]
    fn pr_171_schema_version_parses_strictly() {
        assert_eq!(SchemaVersion::parse("1.0"), Ok(SchemaVersion::new(1, 0)));
        assert_eq!(SchemaVersion::parse("1.12"), Ok(SchemaVersion::new(1, 12)));
        assert_eq!(SchemaVersion::parse("65535.65535"), Ok(SchemaVersion::new(65535, 65535)));
        for bad in ["", "0.0", "0.1", "01.0", "1.00", "1.01", "1", "1.0.0", "+1.0", "1.-0", "65536.0", "1.65536"] {
            assert_eq!(SchemaVersion::parse(bad), Err(DecodeError::Invalid), "bad schema: {bad:?}");
        }
    }
}
