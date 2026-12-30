//! The protection floor: what a PC in signed-script mode accepts without a signature
//! (`docs/spec/protection-floor.md`, `PF-n`).
//!
//! **No agent calls this yet.** `P4.7b` keeps a [`Floor`] on the PC and asks [`Floor::judge`] before it takes a policy.
//!
//! It is not [`crate::weaken`]. That one is the server's: it compares two cascades with their locks, to decide whether
//! an operator needs a fresh proof. This one trusts nothing the server says about itself. It sees only what would be
//! enforced, and every setting it does not find in [`CLASSIFIED`] counts as weakening (`PF-4`).

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ownrmm_proto::DecodeError;
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::protection::in_order;
use ownrmm_proto::intent::{
    Clocks, Exception, Ledger, MAX_FLOOR_SETTING_NAMES, MayAct, Refusal, StoredEntry, StoredFloor, StoredOne, Unused,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ASR_RULES, AsrRuleMode, AutomaticUpdating, AwaySessions, CloudBlockLevel, CompiledDefenderSettings, CompiledFamily,
    CompiledPolicyDocument, CompiledWindowsUpdateSettings, DEFENDER_FAMILY, EnforcementMode, Inclusion, LicenceTerms,
    MaintenanceWindow, MergedScalar, MergedSet, MeteredDownloads, PolicyLevel, PolicyValue, ProtectionMode,
    ProvenanceSource, RestartPolicy, RingApproval, SampleSubmission, ServerPrimaryAntivirus, Toggle,
    UnknownPolicyValue, UpdateDecision, UpdateKey, asr_rule_by_guid, read_notice_message,
};

pub use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

use crate::defender::{DefenderCompileInput, compile_defender};
use crate::updates::{ring_name, says_approve};

/// The nine settings that are signed as one value, the update plan (`PF-10`).
pub const UPDATE_PLAN: [&str; 9] = [
    "away_sessions",
    "enforcement_mode",
    "maintenance_windows",
    "notice_message",
    "notice_minutes",
    "restart_policy",
    "snooze_limit",
    "snooze_minutes",
    "windows_automatic_updates",
];

/// The longest wait of a ring that needs no signature: 14 days (`PF-11`).
pub const FREE_WAIT_DAYS: i64 = 14;

/// How the values of a graded setting are ordered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Scale {
    /// These names, from the weakest to the strongest.
    Names(&'static [&'static str]),
    /// An integer in this range. More is stronger.
    More(i64, i64),
    /// An integer in this range. Less is stronger.
    Less(i64, i64),
}

impl Scale {
    /// How strong a value is, or `None` for one that is not on the scale.
    fn rank(self, value: &Value) -> Option<i64> {
        match (self, value) {
            (Self::Names(names), Value::Str(text)) => {
                names.iter().position(|name| name == text).and_then(|at| i64::try_from(at).ok())
            }
            (Self::More(min, max), Value::Int(number)) if (min..=max).contains(number) => Some(*number),
            (Self::Less(min, max), Value::Int(number)) if (min..=max).contains(number) => number.checked_neg(),
            _ => None,
        }
    }
}

/// When a new value is at or above the floor (`PF-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Rule {
    /// It is the same or stronger.
    Graded(Scale),
    /// As [`Self::Graded`]. And the policy does more when a level other than the built-in one set the value, so once it
    /// did, a value from the built-in level is below the floor.
    GradedWithScope(Scale),
    /// It has no member that the floor does not have.
    List,
    /// It is the same. Both directions can hurt.
    AsSigned,
    /// It is an integer from 0 to the second number, and at most the first, or no more than the floor.
    UpTo(i64, i64),
    /// Always: it cannot weaken a PC.
    Free,
}

impl Rule {
    /// Whether this version of the agent knows the value.
    fn knows(self, value: &Value) -> bool {
        match self {
            Self::Graded(scale) | Self::GradedWithScope(scale) => scale.rank(value).is_some(),
            Self::List => matches!(value, Value::Str(_)),
            Self::AsSigned => {
                matches!(value, Value::Object(plan) if plan.keys().map(String::as_str).eq(UPDATE_PLAN)
                    && plan.iter().all(|(name, value)| is_known_in_a_plan(name, value)))
            }
            Self::UpTo(_, max) => matches!(value, Value::Int(number) if (0..=max).contains(number)),
            Self::Free => true,
        }
    }

    /// Whether `value` is at or above `floor`, scope aside. A value that is not known is below everything.
    fn at_least(self, value: &Value, floor: &Value) -> bool {
        self.knows(value)
            && self.knows(floor)
            && match self {
                Self::Graded(scale) | Self::GradedWithScope(scale) => scale.rank(value) >= scale.rank(floor),
                Self::List | Self::AsSigned => value == floor,
                Self::UpTo(limit, _) => match (value, floor) {
                    (Value::Int(value), Value::Int(floor)) => *value <= limit.max(*floor),
                    _ => false,
                },
                Self::Free => true,
            }
    }
}

/// Where the floor of a new PC starts (`PF-12`). It is written out here and follows no other table: a built-in value
/// that a later version raises must not raise it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Start {
    /// At this name.
    Name(&'static str),
    /// At this number.
    Number(i64),
    /// At an empty list.
    Empty,
    /// At the plan that observes (`WU-53`).
    ObservingPlan,
    /// It has no floor.
    Nowhere,
}

impl Start {
    fn entry(self) -> Option<Entry> {
        let value = match self {
            Self::Name(name) => Value::Str(name.to_owned()),
            Self::Number(number) => Value::Int(number),
            Self::ObservingPlan => observing_plan(),
            Self::Empty => return Some(Entry::List(BTreeMap::new())),
            Self::Nowhere => return None,
        };
        Some(Entry::One { base: One { value, operator_set: false, named: false }, exception: None, over: None })
    }
}

/// Whether `WU-53` has this value for a member of the plan. One part of one window that is not known makes the list
/// unknown (`PF-4`).
fn is_known_in_a_plan(name: &str, value: &Value) -> bool {
    let names = |names: &'static [&'static str]| Scale::Names(names).rank(value).is_some();
    let number = |min, max| Scale::More(min, max).rank(value).is_some();
    match name {
        "away_sessions" => names(&["wait", "after_notice"]),
        "enforcement_mode" => names(&["observe", "enforce"]),
        "maintenance_windows" => MaintenanceWindow::read_list(value).is_ok(),
        "notice_message" => read_notice_message(value).is_ok(),
        "notice_minutes" => number(5, 1_440),
        "restart_policy" => names(&["suppress", "notify", "window_only"]),
        "snooze_limit" => number(0, 20),
        "snooze_minutes" => number(15, 1_440),
        "windows_automatic_updates" => names(&["leave", "hold"]),
        _ => false,
    }
}

/// The built-in values of `WU-53`.
fn observing_plan() -> Value {
    let text = |value: &str| Value::Str(value.to_owned());
    let members = [
        ("away_sessions", text("wait")),
        ("enforcement_mode", text("observe")),
        ("maintenance_windows", Value::Array(Vec::new())),
        ("notice_message", text("")),
        ("notice_minutes", Value::Int(30)),
        ("restart_policy", text("suppress")),
        ("snooze_limit", Value::Int(3)),
        ("snooze_minutes", Value::Int(60)),
        ("windows_automatic_updates", text("hold")),
    ];
    Value::Object(members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect())
}

/// One row of `PF-10`'s table.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Classified {
    /// The family.
    pub family: &'static str,
    /// The setting. One entry of a map is `<map>.<key>`.
    pub setting: &'static str,
    /// Its rule.
    pub rule: Rule,
    /// Where its floor starts.
    pub start: Start,
}

const SWITCH: Scale = Scale::Names(&["off", "on"]);
const PROTECTION: Scale = Scale::Names(&["off", "audit", "block"]);
const ASR: Scale = Scale::Names(&["off", "unmanaged", "audit", "warn", "block"]);
const INCLUDED: Scale = Scale::Names(&["exclude", "include"]);

const fn row(family: &'static str, setting: &'static str, rule: Rule, start: Start) -> Classified {
    Classified { family, setting, rule, start }
}
const fn defender(setting: &'static str, rule: Rule, start: Start) -> Classified {
    row(DEFENDER_FAMILY, setting, rule, start)
}
const fn updates(setting: &'static str, rule: Rule, start: Start) -> Classified {
    row(WINDOWS_UPDATE_FAMILY, setting, rule, start)
}
const fn asr(setting: &'static str, start: &'static str) -> Classified {
    defender(setting, Rule::Graded(ASR), Start::Name(start))
}
const fn list(setting: &'static str) -> Classified {
    defender(setting, Rule::List, Start::Empty)
}

/// Every setting an agent accepts, but for `asr_rule_exclusions.<GUID>`, which is [`Rule::List`] for each of the 19
/// rules (`PF-10`).
pub const CLASSIFIED: &[Classified] = &[
    defender("realtime_protection", Rule::Graded(SWITCH), Start::Name("on")),
    defender("behavior_monitoring", Rule::Graded(SWITCH), Start::Name("on")),
    defender("ioav_protection", Rule::Graded(SWITCH), Start::Name("on")),
    defender("script_scanning", Rule::Graded(SWITCH), Start::Name("on")),
    defender("network_protection", Rule::GradedWithScope(PROTECTION), Start::Name("audit")),
    defender("pua_protection", Rule::Graded(PROTECTION), Start::Name("audit")),
    defender("cloud_protection", Rule::Graded(SWITCH), Start::Name("on")),
    defender("block_at_first_sight", Rule::Graded(SWITCH), Start::Name("on")),
    defender("sample_submission", Rule::Graded(Scale::Names(&["never", "prompt", "safe", "all"])), Start::Name("safe")),
    defender(
        "cloud_block_level",
        Rule::Graded(Scale::Names(&["default", "high", "high_plus", "zero_tolerance"])),
        Start::Name("high"),
    ),
    defender("cloud_extended_timeout_s", Rule::Graded(Scale::More(0, 50)), Start::Number(50)),
    asr("asr_rules.56a863a9-875e-4185-98a7-b882c64b5ce5", "block"),
    asr("asr_rules.9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2", "block"),
    defender("asr_rules.e6db77e5-3df2-4cf1-b95a-636979351e5b", Rule::GradedWithScope(ASR), Start::Name("block")),
    asr("asr_rules.7674ba52-37eb-4a4f-a9a1-f0f9a1619a2c", "audit"),
    asr("asr_rules.d4f940ab-401b-4efc-aadc-ad5f3c50688a", "audit"),
    asr("asr_rules.be9ba2d9-53ea-4cdc-84e5-9b1eeee46550", "audit"),
    asr("asr_rules.01443614-cd74-433a-b99e-2ecdc07bfc25", "audit"),
    asr("asr_rules.5beb7efe-fd9a-4556-801d-275e5ffc04cc", "audit"),
    asr("asr_rules.d3e037e1-3eb8-44c8-a917-57927947596d", "audit"),
    asr("asr_rules.3b576869-a4ec-4529-8536-b80a7769e899", "audit"),
    asr("asr_rules.75668c1f-73b5-4cf0-bb93-3ecf5cb7cc84", "audit"),
    asr("asr_rules.26190899-1602-49e8-8b27-eb1d0a1ce869", "audit"),
    asr("asr_rules.d1e49aac-8f56-4280-b9ba-993a6d77406c", "audit"),
    asr("asr_rules.33ddedf1-c6e0-47cb-833e-de6133960387", "audit"),
    asr("asr_rules.b2b3f03d-6a65-4f7b-a9c7-1c7ef74a9ba4", "audit"),
    asr("asr_rules.c0033c00-d16d-4114-a5a0-dc9b3a7d2ceb", "audit"),
    asr("asr_rules.a8f5898e-1dc8-49a9-9878-85004b8a61e6", "unmanaged"),
    asr("asr_rules.92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b", "audit"),
    asr("asr_rules.c1db55ab-c21a-4637-bb3f-a12568109d35", "audit"),
    list("asr_exclusions"),
    list("exclusion_paths"),
    list("exclusion_extensions"),
    list("exclusion_processes"),
    list("exclusion_ip_addresses"),
    defender("remove_unlisted_exclusions", Rule::Graded(SWITCH), Start::Name("off")),
    defender(
        "server_primary_antivirus",
        Rule::Graded(Scale::Names(&["third_party", "undeclared", "defender"])),
        Start::Name("undeclared"),
    ),
    defender("enforcement_mode", Rule::Graded(Scale::Names(&["observe", "enforce"])), Start::Name("enforce")),
    defender("expect_tamper_protection", Rule::GradedWithScope(SWITCH), Start::Name("on")),
    defender("signature_max_age_hours", Rule::Graded(Scale::Less(12, 168)), Start::Number(48)),
    defender("drift_interval_minutes", Rule::Graded(Scale::Less(15, 60)), Start::Number(30)),
    updates("update_plan", Rule::AsSigned, Start::ObservingPlan),
    updates("classifications.critical_updates", Rule::Graded(INCLUDED), Start::Name("include")),
    updates("classifications.security_updates", Rule::Graded(INCLUDED), Start::Name("include")),
    updates("classifications.update_rollups", Rule::Graded(INCLUDED), Start::Name("include")),
    updates("classifications.updates", Rule::Graded(INCLUDED), Start::Name("include")),
    updates("classifications.service_packs", Rule::Graded(INCLUDED), Start::Name("include")),
    updates("classifications.application", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.connectors", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.definition_updates", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.developer_kits", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.feature_packs", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.guidance", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.tools", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("classifications.upgrades", Rule::Graded(INCLUDED), Start::Name("exclude")),
    updates("own_ring_approval", Rule::Graded(Scale::Names(&["manual", "automatic"])), Start::Name("automatic")),
    updates("own_ring_wait_days", Rule::UpTo(FREE_WAIT_DAYS, 21), Start::Number(FREE_WAIT_DAYS)),
    updates("held_updates", Rule::List, Start::Empty),
    updates("approved_updates", Rule::Free, Start::Nowhere),
    updates("metered_downloads", Rule::Graded(Scale::Names(&["pause", "allow"])), Start::Name("pause")),
    updates("minimum_free_disk_mb", Rule::Graded(Scale::Less(2_048, 102_400)), Start::Number(10_240)),
    updates(
        "licence_terms",
        Rule::Graded(Scale::Names(&["needs_attention", "accept"])),
        Start::Name("needs_attention"),
    ),
    updates("optional_updates", Rule::Free, Start::Nowhere),
    updates("scan_interval_hours", Rule::Free, Start::Nowhere),
];

/// Where each setting of `WU-53` is judged, and `ring` of `PR-194`. A test compares it with what
/// [`Values::of`] reads.
pub const UPDATE_SETTINGS: [(&str, &[&str]); 19] = [
    ("away_sessions", &["update_plan"]),
    ("classifications", &["classifications.*"]),
    ("enforcement_mode", &["update_plan"]),
    ("licence_terms", &["licence_terms"]),
    ("maintenance_windows", &["update_plan"]),
    ("metered_downloads", &["metered_downloads"]),
    ("minimum_free_disk_mb", &["minimum_free_disk_mb"]),
    ("notice_message", &["update_plan"]),
    ("notice_minutes", &["update_plan"]),
    ("optional_updates", &["optional_updates"]),
    ("restart_policy", &["update_plan"]),
    ("ring", &["own_ring_approval", "own_ring_wait_days"]),
    ("ring_approval", &["own_ring_approval"]),
    ("ring_wait_days", &["own_ring_wait_days"]),
    ("scan_interval_hours", &["scan_interval_hours"]),
    ("snooze_limit", &["update_plan"]),
    ("snooze_minutes", &["update_plan"]),
    ("update_decisions", &["held_updates", "approved_updates"]),
    ("windows_automatic_updates", &["update_plan"]),
];

/// The row of a setting, or `None` for one that nobody has classified.
#[must_use]
pub fn classified(family: &str, setting: &str) -> Option<Classified> {
    if family == DEFENDER_FAMILY
        && let Some(guid) = setting.strip_prefix("asr_rule_exclusions.")
    {
        let rule = asr_rule_by_guid(guid)?;
        return (rule.guid == guid).then(|| list("asr_rule_exclusions.<GUID>"));
    }
    CLASSIFIED.iter().find(|row| row.family == family && row.setting == setting).copied()
}

/// A setting of a family, as section 3 of the specification names it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct SettingName {
    /// The family.
    pub family: String,
    /// The setting.
    pub setting: String,
}

impl SettingName {
    /// A name.
    #[must_use]
    pub fn new(family: &str, setting: &str) -> Self {
        Self { family: family.to_owned(), setting: setting.to_owned() }
    }

    fn row(&self) -> Option<Classified> {
        classified(&self.family, &self.setting)
    }
}

impl fmt::Display for SettingName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}.{}", self.family, self.setting)
    }
}

const fn is_wire_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
}

fn require(condition: bool) -> Result<(), DecodeError> {
    condition.then_some(()).ok_or(DecodeError::Invalid)
}

fn is_wire_name(text: &str) -> bool {
    (1..=128).contains(&text.len()) && text.bytes().all(is_wire_name_byte)
}

fn is_setting_name_part(text: &str) -> bool {
    is_wire_name(text)
}

/// Formats a [`SettingName`] into its canonical wire name (`<family>.<setting>`), never including any value
/// (`PR-273`, `PR-275`).
#[must_use]
pub fn setting_wire_name(name: &SettingName) -> String {
    format!("{}.{}", name.family, name.setting)
}

/// Formats setting names for `policy.ack` (`PR-273`) or `policy.report` / `patch.report` (`PR-275`): deduplicated,
/// strictly ascending, filtered to valid `[a-z0-9_.-]{1,128}` names, capped at 32, alongside the total unique count.
/// Never includes any setting value.
#[must_use]
pub fn format_setting_names(names: &[SettingName]) -> (Vec<String>, u32) {
    let mut unique = BTreeSet::new();
    for name in names {
        let wire = setting_wire_name(name);
        if is_wire_name(&wire) {
            unique.insert(wire);
        }
    }
    let total = u32::try_from(unique.len()).unwrap_or(u32::MAX);
    let truncated = unique.into_iter().take(MAX_FLOOR_SETTING_NAMES).collect();
    (truncated, total)
}

/// What a policy says about one setting.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Setting {
    /// A value.
    One {
        /// The value, as the compiled policy writes it.
        value: Value,
        /// Whether a level other than the built-in one set it. Only [`Rule::GradedWithScope`] asks.
        operator_set: bool,
    },
    /// The members of a list.
    List(BTreeSet<String>),
}

/// What a merged value would enforce. A value that this version does not know is kept, and is below every floor.
fn one<T>(merged: &MergedScalar<PolicyValue<T>>, write: impl Fn(&T) -> Value) -> Setting {
    let MergedScalar { value, source, lock: _, refused: _ } = merged;
    let value = match value {
        PolicyValue::Known(value) => write(value),
        PolicyValue::Unknown(UnknownPolicyValue::String(text)) => Value::Str(text.clone()),
        PolicyValue::Unknown(UnknownPolicyValue::Int(number)) => Value::Int(*number),
        PolicyValue::Unknown(UnknownPolicyValue::Other(value)) => value.clone(),
    };
    Setting::One { value, operator_set: source.level != PolicyLevel::Builtin }
}

/// What a policy would enforce, setting by setting. Locks, sources and refused values are left out (`PF-8`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Values(BTreeMap<SettingName, Setting>);

impl Values {
    /// Reads a compiled policy. A setting that this agent does not know changes nothing on the PC and is left out; a
    /// value that it does not know is kept, and is below every floor (`PF-4`).
    ///
    /// Taking each value apart makes a family or a setting that is added later, and not read here, an error.
    #[must_use]
    pub fn of(document: &CompiledPolicyDocument) -> Self {
        let mut values = Self::default();
        for family in document.families.values() {
            match family {
                CompiledFamily::Defender { schema_version: _, settings } => values.read_defender(settings),
                CompiledFamily::WindowsUpdate { schema_version: _, settings } => values.read_updates(settings),
            }
        }
        values
    }

    /// Adds one setting.
    pub fn set(&mut self, family: &str, setting: &str, value: Setting) {
        self.0.insert(SettingName::new(family, setting), value);
    }

    /// Each setting and what is said about it.
    pub fn iter(&self) -> impl Iterator<Item = (&SettingName, &Setting)> {
        self.0.iter()
    }

    /// What is said about one setting.
    #[must_use]
    pub fn get(&self, name: &SettingName) -> Option<&Setting> {
        self.0.get(name)
    }

    fn scalar<T>(&mut self, setting: &str, merged: &MergedScalar<PolicyValue<T>>, write: impl Fn(&T) -> Value) {
        self.set(DEFENDER_FAMILY, setting, one(merged, write));
    }

    fn members(&mut self, setting: &str, merged: Option<&MergedSet>) {
        let members = merged.map_or_else(BTreeSet::new, |merged| {
            let MergedSet { members, lock: _, refused: _ } = merged;
            members.iter().map(|member| member.value.clone()).collect()
        });
        self.set(DEFENDER_FAMILY, setting, Setting::List(members));
    }

    /// Windows Update, by [`UPDATE_SETTINGS`].
    fn read_updates(&mut self, settings: &CompiledWindowsUpdateSettings) {
        let CompiledWindowsUpdateSettings {
            ring,
            enforcement_mode,
            scan_interval_hours,
            windows_automatic_updates,
            optional_updates,
            maintenance_windows,
            restart_policy,
            notice_minutes,
            snooze_minutes,
            snooze_limit,
            notice_message,
            away_sessions,
            metered_downloads,
            minimum_free_disk_mb,
            licence_terms,
            classifications,
            ring_wait_days,
            ring_approval,
            update_decisions,
            unknown_settings: _,
        } = settings;
        let text = |value: &str| Value::Str(value.to_owned());
        let number = |value: &u64| Value::Int(i64::try_from(*value).unwrap_or(i64::MAX));

        let plan = [
            ("away_sessions", one(away_sessions, |v| text(v.as_str()))),
            ("enforcement_mode", one(enforcement_mode, |v| text(v.as_str()))),
            ("maintenance_windows", one(maintenance_windows, |v| MaintenanceWindow::write_list(v))),
            ("notice_message", one(notice_message, |v| text(v))),
            ("notice_minutes", one(notice_minutes, number)),
            ("restart_policy", one(restart_policy, |v| text(v.as_str()))),
            ("snooze_limit", one(snooze_limit, number)),
            ("snooze_minutes", one(snooze_minutes, number)),
            ("windows_automatic_updates", one(windows_automatic_updates, |v| text(v.as_str()))),
        ];
        let mut operators = false;
        let mut members = BTreeMap::new();
        for (name, setting) in plan {
            if let Setting::One { value, operator_set } = setting {
                operators |= operator_set;
                members.insert(name.to_owned(), value);
            }
        }
        let plan = Setting::One { value: Value::Object(members), operator_set: operators };
        self.set(WINDOWS_UPDATE_FAMILY, "update_plan", plan);

        for (name, merged) in classifications {
            // A classification that nobody here knows changes nothing: no update is ever read as one (`WU-8`).
            if classified(WINDOWS_UPDATE_FAMILY, &format!("classifications.{name}")).is_some() {
                let included = one(merged, |v| text(v.as_str()));
                self.set(WINDOWS_UPDATE_FAMILY, &format!("classifications.{name}"), included);
            }
        }

        // A PC sees only its own ring (`PF-11`). A ring this version does not know is an unknown value and
        // below every floor (`PF-4`, item 1): never collapse it to `"manual"` (which an exception could cover)
        // or pass through a raw unknown ring string (which could spell `"automatic"` or `"manual"`).
        match ring.as_known() {
            Some(known_ring) => {
                let own = ring_name(*known_ring);
                let approval =
                    ring_approval.get(own).map_or(Setting::One { value: Value::Null, operator_set: true }, |merged| {
                        one(merged, |v| text(v.as_str()))
                    });
                self.set(WINDOWS_UPDATE_FAMILY, "own_ring_approval", approval);
                if let Some(wait) = ring_wait_days.get(own) {
                    self.set(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days", one(wait, number));
                }
            }
            None => {
                self.set(
                    WINDOWS_UPDATE_FAMILY,
                    "own_ring_approval",
                    Setting::One { value: Value::Null, operator_set: true },
                );
            }
        }

        let mut held = BTreeSet::new();
        let mut approved = BTreeSet::new();
        for (key, decision) in update_decisions {
            // An approval can have a hold behind it, for what it does not reach (`WU-61`). Then the key is in both lists.
            let known = UpdateKey::parse(key).is_ok();
            for (value, _) in decision.in_order() {
                let approves = if known {
                    matches!(value.as_known(), Some(UpdateDecision::Approve(_)))
                } else {
                    says_approve(value)
                };
                let list = if approves { &mut approved } else { &mut held };
                list.insert(key.clone());
            }
        }
        self.set(WINDOWS_UPDATE_FAMILY, "held_updates", Setting::List(held));
        self.set(WINDOWS_UPDATE_FAMILY, "approved_updates", Setting::List(approved));

        self.set(WINDOWS_UPDATE_FAMILY, "metered_downloads", one(metered_downloads, |v| text(v.as_str())));
        self.set(WINDOWS_UPDATE_FAMILY, "minimum_free_disk_mb", one(minimum_free_disk_mb, number));
        self.set(WINDOWS_UPDATE_FAMILY, "licence_terms", one(licence_terms, |v| text(v.as_str())));
        self.set(WINDOWS_UPDATE_FAMILY, "optional_updates", one(optional_updates, |v| text(v.as_str())));
        self.set(WINDOWS_UPDATE_FAMILY, "scan_interval_hours", one(scan_interval_hours, number));
    }

    fn read_defender(&mut self, settings: &CompiledDefenderSettings) {
        let CompiledDefenderSettings {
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
            remove_unlisted_exclusions,
            server_primary_antivirus,
            enforcement_mode,
            expect_tamper_protection,
            signature_max_age_hours,
            drift_interval_minutes,
            unknown_settings: _,
        } = settings;
        let text = |value: &str| Value::Str(value.to_owned());
        // A number that does not fit is on no scale, and so below every floor.
        let number = |value: &u64| Value::Int(i64::try_from(*value).unwrap_or(i64::MAX));
        self.scalar("realtime_protection", realtime_protection, |v| text(v.as_str()));
        self.scalar("behavior_monitoring", behavior_monitoring, |v| text(v.as_str()));
        self.scalar("ioav_protection", ioav_protection, |v| text(v.as_str()));
        self.scalar("script_scanning", script_scanning, |v| text(v.as_str()));
        self.scalar("network_protection", network_protection, |v| text(v.as_str()));
        self.scalar("pua_protection", pua_protection, |v| text(v.as_str()));
        self.scalar("cloud_protection", cloud_protection, |v| text(v.as_str()));
        self.scalar("block_at_first_sight", block_at_first_sight, |v| text(v.as_str()));
        self.scalar("sample_submission", sample_submission, |v| text(v.as_str()));
        self.scalar("cloud_block_level", cloud_block_level, |v| text(v.as_str()));
        self.scalar("cloud_extended_timeout_s", cloud_extended_timeout_s, number);
        let known = |guid: &Id| asr_rule_by_guid(guid.as_str()).is_some();
        for (guid, mode) in asr_rules.iter().filter(|(guid, _)| known(guid)) {
            self.scalar(&format!("asr_rules.{guid}"), mode, |v| text(v.as_str()));
        }
        // The compiled policy leaves out a rule without exclusions. That is an empty list, and not a missing one.
        for rule in &ASR_RULES {
            let merged = asr_rule_exclusions.iter().find(|(guid, _)| guid.as_str() == rule.guid);
            self.members(&format!("asr_rule_exclusions.{}", rule.guid), merged.map(|(_, merged)| merged));
        }
        self.members("asr_exclusions", Some(asr_exclusions));
        self.members("exclusion_paths", Some(exclusion_paths));
        self.members("exclusion_extensions", Some(exclusion_extensions));
        self.members("exclusion_processes", Some(exclusion_processes));
        self.members("exclusion_ip_addresses", Some(exclusion_ip_addresses));
        self.scalar("remove_unlisted_exclusions", remove_unlisted_exclusions, |v| text(v.as_str()));
        self.scalar("server_primary_antivirus", server_primary_antivirus, |v| text(v.as_str()));
        self.scalar("enforcement_mode", enforcement_mode, |v| text(v.as_str()));
        self.scalar("expect_tamper_protection", expect_tamper_protection, |v| text(v.as_str()));
        self.scalar("signature_max_age_hours", signature_max_age_hours, number);
        self.scalar("drift_interval_minutes", drift_interval_minutes, number);
    }
}

/// A value that the floor holds.
#[derive(Debug, Clone, PartialEq, Eq)]
struct One {
    value: Value,
    operator_set: bool,
    /// An operator's signature named it, so it is written as it stands, also over a stronger value (`PF-6`).
    named: bool,
}

impl One {
    /// Whether a policy's value is at or above this one, scope included.
    fn allows(&self, rule: Rule, value: &Value, operator_set: bool) -> bool {
        let scope = !matches!(rule, Rule::GradedWithScope(_)) || operator_set || !self.operator_set;
        scope && rule.at_least(value, &self.value)
    }

    fn to_stored(&self) -> StoredOne {
        StoredOne { value: self.value.clone(), operator_set: self.operator_set, named: self.named }
    }

    fn from_stored(stored: &StoredOne) -> Result<Self, DecodeError> {
        require(stored.value != Value::Null)?;
        Ok(Self { value: stored.value.clone(), operator_set: stored.operator_set, named: stored.named })
    }
}

/// How long something is allowed. `None` is for good, which outlasts every end.
type Until = Option<u64>;

fn is_live(until: Until, clocks: &Clocks) -> bool {
    until.is_none_or(|until_ms| clocks.over(until_ms).is_none())
}

fn longest(ends: impl Iterator<Item = Until>) -> Option<Until> {
    ends.max_by_key(|until| until.unwrap_or(u64::MAX))
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Entry {
    One {
        base: One,
        /// The exception with an end, if there is one.
        exception: Option<(One, u64)>,
        /// What an exception allowed until its end and the policy still says. A policy that has it is raised and not
        /// refused (`PF-16`).
        over: Option<One>,
    },
    /// Each member with the end of its exception.
    List(BTreeMap<String, Until>),
}

impl Entry {
    /// What the floor is now.
    fn now(&self, clocks: &Clocks) -> Setting {
        match self {
            Self::One { base, exception, over: _ } => {
                let live = exception.as_ref().filter(|(_, until_ms)| is_live(Some(*until_ms), clocks));
                let one = live.map_or(base, |(one, _)| one);
                Setting::One { value: one.value.clone(), operator_set: one.operator_set }
            }
            Self::List(members) => Setting::List(
                members
                    .iter()
                    .filter(|(_, until)| is_live(**until, clocks))
                    .map(|(member, _)| member.clone())
                    .collect(),
            ),
        }
    }
}

/// How one setting of a policy compares with the floor.
enum Verdict {
    /// Accepted, and this is the floor from now on.
    Accepted(Entry),
    /// Allowed by an exception that is over: accepted, and raised to the floor.
    Raised(Entry),
    TooWeak,
}

/// Why a policy is refused whole: some settings are below the floor, and no exception covers them (`PF-3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TooWeak {
    /// At most [`TooWeak::NAMED`] of them, in order.
    pub settings: Vec<SettingName>,
    /// How many there are.
    pub count: usize,
}

impl TooWeak {
    /// How many settings a refusal names.
    pub const NAMED: usize = 32;
}

/// A policy that the PC takes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Judgement {
    /// The floor from now on. It is written before the policy is (`PF-7`).
    pub floor: Floor,
    /// Settings in which the policy is weaker than what is enforced, because an exception is over (`PF-16`).
    pub raised: Vec<SettingName>,
    /// Settings the policy does not mention. They stay as they are (`PF-4`, item 3).
    pub missing: Vec<SettingName>,
}

/// A judged policy transition whose new floor cannot be read until its statement (if any) is consumed in the ledger
/// (`PF-7`, `PF-14`, `PF-25`).
#[derive(Debug)]
#[must_use = "commit the floor against the ledger before applying the policy"]
pub struct FloorCommit {
    floor: Floor,
    raised: Vec<SettingName>,
    missing: Vec<SettingName>,
    statement: Option<Unused>,
}

/// A floor transition whose accompanying per-PC statement (if any) has been consumed in the ledger
/// (`PF-7`, `PF-14`, `PF-25`).
#[derive(Debug)]
pub struct CommittedFloor {
    /// The floor from now on. Persist it together with the updated ledger before applying the policy (`PF-7`).
    pub floor: Floor,
    /// Settings in which the policy is weaker than what is enforced, because an exception is over (`PF-16`).
    pub raised: Vec<SettingName>,
    /// Settings the policy does not mention. They stay as they are (`PF-4`, item 3).
    pub missing: Vec<SettingName>,
    /// The consumed statement receipt, if a per-PC statement accompanied the policy.
    pub used: Option<MayAct>,
}

impl FloorCommit {
    /// Consumes the accompanying per-PC statement (if any) in `ledger` **before** releasing the new floor
    /// (`PF-7`, `PF-14`, `PF-25`).
    ///
    /// # Errors
    ///
    /// [`Refusal`] when `ledger.use_statement` rejects the statement; the new floor is dropped.
    pub fn commit(self, ledger: &mut Ledger) -> Result<CommittedFloor, Refusal> {
        let used = self.statement.map(|unused| ledger.use_statement(unused)).transpose()?;
        Ok(CommittedFloor { floor: self.floor, raised: self.raised, missing: self.missing, used })
    }
}

/// The weakest policy a PC takes without a signature (`PF-1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Floor {
    entries: BTreeMap<SettingName, Entry>,
}

impl Floor {
    /// The floor of a PC that has just enrolled, for the families its agent reads (`PF-12`).
    #[must_use]
    pub fn start(families: &[&str]) -> Self {
        Self { entries: BTreeMap::new() }.with_families(families)
    }

    /// The same floor for an agent that reads these families: what is new to it starts where section 3 says (`PF-4`).
    #[must_use]
    pub fn with_families(mut self, families: &[&str]) -> Self {
        let rows = CLASSIFIED.iter().map(|row| (SettingName::new(row.family, row.setting), row.start));
        let rules = ASR_RULES.iter().map(|rule| {
            (SettingName::new(DEFENDER_FAMILY, &format!("asr_rule_exclusions.{}", rule.guid)), Start::Empty)
        });
        for (name, start) in rows.chain(rules).filter(|(name, _)| families.contains(&name.family.as_str())) {
            if let Some(entry) = start.entry() {
                self.entries.entry(name).or_insert(entry);
            }
        }
        self
    }

    /// The floor of a PC that joins the mode with a policy it already holds (section 4), and every setting in which that
    /// policy is weaker than a new PC's floor. A value the agent does not know is not taken over.
    #[must_use]
    pub fn joined(families: &[&str], policy: &Values) -> (Self, Vec<SettingName>) {
        let mut floor = Self::start(families);
        let mut weaker = Vec::new();
        for (name, entry) in &mut floor.entries {
            let (Some(row), Some(setting)) = (name.row(), policy.get(name)) else { continue };
            let held = match (setting, &*entry) {
                (Setting::One { value, operator_set }, Entry::One { base, .. }) if row.rule.knows(value) => {
                    if !base.allows(row.rule, value, *operator_set) {
                        weaker.push(name.clone());
                    }
                    let base = One { value: value.clone(), operator_set: *operator_set, named: false };
                    Entry::One { base, exception: None, over: None }
                }
                (Setting::List(members), Entry::List(_)) => {
                    if !members.is_empty() {
                        weaker.push(name.clone());
                    }
                    Entry::List(members.iter().map(|member| (member.clone(), None)).collect())
                }
                _ => {
                    weaker.push(name.clone());
                    continue;
                }
            };
            *entry = held;
        }
        (floor, weaker)
    }

    /// Judges a policy (`PF-2` to `PF-6`, `PF-15` to `PF-17`). `items` are those of the tenant's list and of the statement
    /// for this PC, each checked at this moment (`PF-18`), and none when there is no such list: raising needs none.
    ///
    /// Production callers should use [`Floor::judge_for_commit`] and [`FloorCommit::commit`] so the type system
    /// prevents releasing the new floor before any per-PC statement is consumed in the ledger (`PF-7`, `PF-14`,
    /// `PF-25`).
    ///
    /// The PC asks when a policy arrives, and for the policy it holds when a tenant's list arrives (`PF-26`). A statement
    /// for one PC is judged only with the policy it came with, and the caller uses it up before it keeps the new floor
    /// (`PF-14`).
    ///
    /// # Errors
    ///
    /// [`TooWeak`]. The PC keeps its floor and its policy.
    pub fn judge(&self, policy: &Values, items: &[Exception], clocks: &Clocks) -> Result<Judgement, TooWeak> {
        let mut floor = self.clone();
        let mut raised = Vec::new();
        let mut too_weak = Vec::new();
        for (name, setting) in policy.iter() {
            let Some(row) = name.row() else {
                too_weak.push(name.clone());
                continue;
            };
            if row.rule == Rule::Free {
                continue;
            }
            let started = row.start.entry();
            let Some(entry) = self.entries.get(name).or(started.as_ref()) else {
                too_weak.push(name.clone());
                continue;
            };
            let items: Vec<&Exception> =
                items.iter().filter(|item| item.family == name.family && item.setting == name.setting).collect();
            match judge_setting(row.rule, entry, setting, &items, clocks) {
                Verdict::Accepted(entry) => {
                    floor.entries.insert(name.clone(), entry);
                }
                Verdict::Raised(entry) => {
                    floor.entries.insert(name.clone(), entry);
                    raised.push(name.clone());
                }
                Verdict::TooWeak => too_weak.push(name.clone()),
            }
        }
        if !too_weak.is_empty() {
            let count = too_weak.len();
            too_weak.truncate(TooWeak::NAMED);
            return Err(TooWeak { settings: too_weak, count });
        }
        let missing = self.entries.keys().filter(|name| policy.get(name).is_none()).cloned().collect();
        Ok(Judgement { floor, raised, missing })
    }

    /// Judges a policy and binds any per-PC statement to a [`FloorCommit`] so the new floor cannot be accessed before
    /// the statement is consumed in the ledger (`PF-7`, `PF-14`, `PF-25`).
    ///
    /// Pass `Some(unused)` **only** with the policy it accompanied; never pass it when re-judging the held policy on
    /// `trust.exceptions` (`PF-26`). On [`Err`], `statement` is dropped without being used up.
    ///
    /// # Errors
    ///
    /// [`TooWeak`]. The PC keeps its floor and its policy.
    pub fn judge_for_commit(
        &self,
        policy: &Values,
        tenant_items: &[Exception],
        statement: Option<Unused>,
        clocks: &Clocks,
    ) -> Result<FloorCommit, TooWeak> {
        let judgement = match statement.as_ref() {
            Some(unused) => {
                let mut combined = Vec::with_capacity(tenant_items.len().saturating_add(unused.exceptions().len()));
                combined.extend_from_slice(tenant_items);
                combined.extend_from_slice(unused.exceptions());
                self.judge(policy, &combined, clocks)?
            }
            None => self.judge(policy, tenant_items, clocks)?,
        };
        Ok(FloorCommit { floor: judgement.floor, raised: judgement.raised, missing: judgement.missing, statement })
    }

    /// Serializes this floor into the persisted record shape (`SI-56` item 2, `PF-1`, `PF-4`, `PF-6`, `PF-16`).
    #[must_use]
    pub fn to_stored(&self) -> StoredFloor {
        let mut entries: BTreeMap<String, BTreeMap<String, StoredEntry>> = BTreeMap::new();
        for (name, entry) in &self.entries {
            let stored_entry = match entry {
                Entry::One { base, exception, over } => StoredEntry::One {
                    base: base.to_stored(),
                    exception: exception.as_ref().map(|(one, until_ms)| (one.to_stored(), *until_ms)),
                    over: over.as_ref().map(One::to_stored),
                },
                Entry::List(members) => StoredEntry::List(members.clone()),
            };
            entries.entry(name.family.clone()).or_default().insert(name.setting.clone(), stored_entry);
        }
        StoredFloor { entries }
    }

    /// Restores a protection floor from its persisted record (`SI-56` item 2, `PF-1`, `PF-4`, `PF-6`, `PF-16`).
    ///
    /// Unknown families and settings are preserved without error for rollback safety (`PF-4`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if a family or setting name is not non-empty ASCII `[a-z0-9_.-]` (at most 128 bytes),
    /// any scalar value is `null`, or a known setting has the wrong entry shape (`List` for a scalar or `One` for a
    /// list).
    pub fn from_stored(stored: &StoredFloor) -> Result<Self, DecodeError> {
        let mut entries = BTreeMap::new();
        for (family, settings) in &stored.entries {
            require(is_setting_name_part(family))?;
            for (setting, stored_entry) in settings {
                require(is_setting_name_part(setting))?;
                let name = SettingName::new(family, setting);
                let entry = match (name.row().map(|row| row.rule), stored_entry) {
                    (Some(Rule::List), StoredEntry::One { .. }) => return Err(DecodeError::Invalid),
                    (Some(rule), StoredEntry::List(_)) if rule != Rule::List => return Err(DecodeError::Invalid),
                    (_, StoredEntry::One { base, exception, over }) => Entry::One {
                        base: One::from_stored(base)?,
                        exception: exception
                            .as_ref()
                            .map(|(one, until_ms)| Ok((One::from_stored(one)?, *until_ms)))
                            .transpose()?,
                        over: over.as_ref().map(One::from_stored).transpose()?,
                    },
                    (_, StoredEntry::List(members)) => Entry::List(members.clone()),
                };
                entries.insert(name, entry);
            }
        }
        Ok(Self { entries })
    }

    /// Raises a compiled Defender policy to at least this floor at `clocks` (`PF-5`, `PF-16` item 5, `PR-275`).
    ///
    /// Only settings present in `settings` are checked and potentially added to the returned `raised` list (`PF-4`
    /// item 3). Returned names are sorted, unique, and capped at [`MAX_FLOOR_SETTING_NAMES`] (32).
    ///
    /// For [`Rule::GradedWithScope`] settings (`network_protection`, `asr_rules.<rule 3>`,
    /// `expect_tamper_protection`), if the floor has `operator_set == true` and the policy came from
    /// [`PolicyLevel::Builtin`], the enforced field's `source` is raised to a non-builtin [`ProvenanceSource`]
    /// (`Global`) so the enforced scope matches the floor while preserving any value already at or above the floor.
    #[must_use]
    pub fn apply_to_defender(
        &self,
        settings: &CompiledDefenderSettings,
        clocks: &Clocks,
    ) -> (CompiledDefenderSettings, Vec<SettingName>) {
        let floor_now = self.now(clocks);
        let mut enforced = settings.clone();
        let mut raised = Vec::new();
        let text = |v: &str| Value::Str(v.to_owned());
        let number = |v: &u64| Value::Int(i64::try_from(*v).unwrap_or(i64::MAX));

        raise_defender_scalar(
            "realtime_protection",
            &mut enforced.realtime_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "behavior_monitoring",
            &mut enforced.behavior_monitoring,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "ioav_protection",
            &mut enforced.ioav_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "script_scanning",
            &mut enforced.script_scanning,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "network_protection",
            &mut enforced.network_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_protection_mode,
            &mut raised,
        );
        raise_defender_scalar(
            "pua_protection",
            &mut enforced.pua_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_protection_mode,
            &mut raised,
        );
        raise_defender_scalar(
            "cloud_protection",
            &mut enforced.cloud_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "block_at_first_sight",
            &mut enforced.block_at_first_sight,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "sample_submission",
            &mut enforced.sample_submission,
            &floor_now,
            |v| text(v.as_str()),
            parse_sample_submission,
            &mut raised,
        );
        raise_defender_scalar(
            "cloud_block_level",
            &mut enforced.cloud_block_level,
            &floor_now,
            |v| text(v.as_str()),
            parse_cloud_block_level,
            &mut raised,
        );
        raise_defender_scalar(
            "cloud_extended_timeout_s",
            &mut enforced.cloud_extended_timeout_s,
            &floor_now,
            number,
            parse_u64,
            &mut raised,
        );
        for (guid, merged) in &mut enforced.asr_rules {
            if asr_rule_by_guid(guid.as_str()).is_none() {
                continue;
            }
            raise_defender_scalar(
                &format!("asr_rules.{guid}"),
                merged,
                &floor_now,
                |v| text(v.as_str()),
                parse_asr_rule_mode,
                &mut raised,
            );
        }
        raise_defender_list("asr_exclusions", &mut enforced.asr_exclusions, &floor_now, &mut raised);
        raise_defender_list("exclusion_paths", &mut enforced.exclusion_paths, &floor_now, &mut raised);
        raise_defender_list("exclusion_extensions", &mut enforced.exclusion_extensions, &floor_now, &mut raised);
        raise_defender_list("exclusion_processes", &mut enforced.exclusion_processes, &floor_now, &mut raised);
        raise_defender_list("exclusion_ip_addresses", &mut enforced.exclusion_ip_addresses, &floor_now, &mut raised);
        for (guid, set) in &mut enforced.asr_rule_exclusions {
            if asr_rule_by_guid(guid.as_str()).is_none() {
                continue;
            }
            raise_defender_list(&format!("asr_rule_exclusions.{guid}"), set, &floor_now, &mut raised);
        }
        raise_defender_scalar(
            "remove_unlisted_exclusions",
            &mut enforced.remove_unlisted_exclusions,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "server_primary_antivirus",
            &mut enforced.server_primary_antivirus,
            &floor_now,
            |v| text(v.as_str()),
            parse_server_primary_av,
            &mut raised,
        );
        raise_defender_scalar(
            "enforcement_mode",
            &mut enforced.enforcement_mode,
            &floor_now,
            |v| text(v.as_str()),
            parse_enforcement_mode,
            &mut raised,
        );
        raise_defender_scalar(
            "expect_tamper_protection",
            &mut enforced.expect_tamper_protection,
            &floor_now,
            |v| text(v.as_str()),
            parse_toggle,
            &mut raised,
        );
        raise_defender_scalar(
            "signature_max_age_hours",
            &mut enforced.signature_max_age_hours,
            &floor_now,
            number,
            parse_u64,
            &mut raised,
        );
        raise_defender_scalar(
            "drift_interval_minutes",
            &mut enforced.drift_interval_minutes,
            &floor_now,
            number,
            parse_u64,
            &mut raised,
        );

        finish_raised_list(&mut raised);
        (enforced, raised)
    }

    /// Builds a [`CompiledDefenderSettings`] holding Defender to this floor when the PC refuses a policy and holds
    /// none (`PF-3`).
    #[must_use]
    pub fn floor_only_defender(&self, clocks: &Clocks) -> CompiledDefenderSettings {
        #[expect(clippy::expect_used, reason = "empty DefenderCompileInput with v1 builtins always compiles")]
        let compiled =
            compile_defender(&DefenderCompileInput::new(Id::from_bytes([0; 16]))).expect("built-in compiles");
        let CompiledFamily::Defender { settings, .. } = compiled
            .document
            .families
            .get(DEFENDER_FAMILY)
            .cloned()
            .unwrap_or_else(|| unreachable!("compile_defender always produces the defender family"))
        else {
            unreachable!("compile_defender always produces CompiledFamily::Defender");
        };
        let (enforced, _) = self.apply_to_defender(&settings, clocks);
        enforced
    }

    /// Raises a compiled Windows Update policy to at least this floor at `clocks` (`PF-5`, `PF-16` item 4, `PR-275`).
    ///
    /// Only settings present in `settings` are checked and potentially added to the returned `raised` list (`PF-4`
    /// item 3). Returned names are sorted, unique, and capped at [`MAX_FLOOR_SETTING_NAMES`] (32).
    #[must_use]
    pub fn apply_to_windows_update(
        &self,
        settings: &CompiledWindowsUpdateSettings,
        ring_name: &str,
        clocks: &Clocks,
    ) -> (CompiledWindowsUpdateSettings, Vec<SettingName>) {
        let floor_now = self.now(clocks);
        let mut enforced = settings.clone();
        let mut raised = Vec::new();
        let text = |v: &str| Value::Str(v.to_owned());
        let number = |v: &u64| Value::Int(i64::try_from(*v).unwrap_or(i64::MAX));

        // 1. `update_plan` (all nine fields as one unit).
        let plan_name = SettingName::new(WINDOWS_UPDATE_FAMILY, "update_plan");
        if let Some(Setting::One { value: floor_val, operator_set: floor_op }) = floor_now.get(&plan_name)
            && let Some(row) = classified(WINDOWS_UPDATE_FAMILY, "update_plan")
        {
            let current_plan = Value::Object(BTreeMap::from([
                ("away_sessions".to_owned(), value_of(&enforced.away_sessions, |v| text(v.as_str()))),
                ("enforcement_mode".to_owned(), value_of(&enforced.enforcement_mode, |v| text(v.as_str()))),
                (
                    "maintenance_windows".to_owned(),
                    value_of(&enforced.maintenance_windows, |v| MaintenanceWindow::write_list(v)),
                ),
                ("notice_message".to_owned(), value_of(&enforced.notice_message, |v| text(v))),
                ("notice_minutes".to_owned(), value_of(&enforced.notice_minutes, number)),
                ("restart_policy".to_owned(), value_of(&enforced.restart_policy, |v| text(v.as_str()))),
                ("snooze_limit".to_owned(), value_of(&enforced.snooze_limit, number)),
                ("snooze_minutes".to_owned(), value_of(&enforced.snooze_minutes, number)),
                (
                    "windows_automatic_updates".to_owned(),
                    value_of(&enforced.windows_automatic_updates, |v| text(v.as_str())),
                ),
            ]));
            if !row.rule.at_least(&current_plan, floor_val) {
                if let Some(plan) = ParsedUpdatePlan::parse(floor_val) {
                    apply_plan_field(&mut enforced.away_sessions, plan.away_sessions, *floor_op);
                    apply_plan_field(&mut enforced.enforcement_mode, plan.enforcement_mode, *floor_op);
                    apply_plan_field(&mut enforced.maintenance_windows, plan.maintenance_windows, *floor_op);
                    apply_plan_field(&mut enforced.notice_message, plan.notice_message, *floor_op);
                    apply_plan_field(&mut enforced.notice_minutes, plan.notice_minutes, *floor_op);
                    apply_plan_field(&mut enforced.restart_policy, plan.restart_policy, *floor_op);
                    apply_plan_field(&mut enforced.snooze_limit, plan.snooze_limit, *floor_op);
                    apply_plan_field(&mut enforced.snooze_minutes, plan.snooze_minutes, *floor_op);
                    apply_plan_field(
                        &mut enforced.windows_automatic_updates,
                        plan.windows_automatic_updates,
                        *floor_op,
                    );
                }
                raised.push(plan_name);
            }
        }

        // 2. `classifications.*`.
        for (class_name, merged) in &mut enforced.classifications {
            let setting = format!("classifications.{class_name}");
            raise_scalar(
                WINDOWS_UPDATE_FAMILY,
                &setting,
                merged,
                &floor_now,
                |v| text(v.as_str()),
                parse_inclusion,
                &mut raised,
            );
        }

        // 3 & 4. `own_ring_approval` and `own_ring_wait_days` (`PF-5`, `PF-11`, `PF-16`).
        // Defense-in-depth: if `enforced.ring` is unknown (`schema_version "1.1"`) while the active floor
        // requires `own_ring_approval = "automatic"`, raise `enforced.ring` to a known ring (`DeviceRing::Standard`)
        // so `UpdateSettings::read` cannot remain permanently frozen at `RingRule::Manual("ring")`.
        let approval_name = SettingName::new(WINDOWS_UPDATE_FAMILY, "own_ring_approval");
        let wait_name = SettingName::new(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days");
        let floor_requires_automatic = matches!(
            floor_now.get(&approval_name),
            Some(Setting::One { value, .. }) if parse_ring_approval(value) == Some(RingApproval::Automatic)
        );
        let effective_ring = match enforced.ring.as_known() {
            Some(known_ring) => {
                if ring_name.is_empty() {
                    crate::updates::ring_name(*known_ring)
                } else {
                    ring_name
                }
            }
            None if floor_requires_automatic => {
                enforced.ring = PolicyValue::Known(DeviceRing::Standard);
                raised.push(approval_name.clone());
                crate::updates::ring_name(DeviceRing::Standard)
            }
            None => ring_name,
        };
        if !effective_ring.is_empty() {
            if let Some(merged) = enforced.ring_approval.get_mut(effective_ring) {
                raise_scalar(
                    WINDOWS_UPDATE_FAMILY,
                    "own_ring_approval",
                    merged,
                    &floor_now,
                    |v| text(v.as_str()),
                    parse_ring_approval,
                    &mut raised,
                );
            } else if floor_requires_automatic {
                enforced.ring_approval.insert(
                    effective_ring.to_owned(),
                    MergedScalar {
                        value: PolicyValue::Known(RingApproval::Automatic),
                        source: floor_operator_source(),
                        lock: None,
                        refused: Vec::new(),
                    },
                );
                raised.push(approval_name);
            }

            if let Some(merged) = enforced.ring_wait_days.get_mut(effective_ring) {
                raise_scalar(
                    WINDOWS_UPDATE_FAMILY,
                    "own_ring_wait_days",
                    merged,
                    &floor_now,
                    number,
                    parse_u64,
                    &mut raised,
                );
            } else if let Some(Setting::One { value, .. }) = floor_now.get(&wait_name)
                && let Some(days) = parse_u64(value)
            {
                enforced.ring_wait_days.insert(
                    effective_ring.to_owned(),
                    MergedScalar {
                        value: PolicyValue::Known(days),
                        source: floor_operator_source(),
                        lock: None,
                        refused: Vec::new(),
                    },
                );
                raised.push(wait_name);
            }
        }

        // 5. `held_updates` (strip any hold/decline/unknown decision not allowed by floor; preserve approvals).
        let held_name = SettingName::new(WINDOWS_UPDATE_FAMILY, "held_updates");
        if let Some(Setting::List(allowed_held)) = floor_now.get(&held_name) {
            let mut held_raised = false;
            enforced.update_decisions.retain(|key, decision| {
                if allowed_held.contains(key) {
                    return true;
                }
                if decision_is_approve(key, &decision.merged.value) {
                    let before = decision.otherwise.len();
                    decision.otherwise.retain(|wider| decision_is_approve(key, &wider.value));
                    if decision.otherwise.len() != before {
                        held_raised = true;
                    }
                    true
                } else {
                    held_raised = true;
                    false
                }
            });
            if held_raised {
                raised.push(held_name);
            }
        }

        // 6. `metered_downloads`, `minimum_free_disk_mb`, `licence_terms`.
        raise_scalar(
            WINDOWS_UPDATE_FAMILY,
            "metered_downloads",
            &mut enforced.metered_downloads,
            &floor_now,
            |v| text(v.as_str()),
            parse_metered_downloads,
            &mut raised,
        );
        raise_scalar(
            WINDOWS_UPDATE_FAMILY,
            "minimum_free_disk_mb",
            &mut enforced.minimum_free_disk_mb,
            &floor_now,
            number,
            parse_u64,
            &mut raised,
        );
        raise_scalar(
            WINDOWS_UPDATE_FAMILY,
            "licence_terms",
            &mut enforced.licence_terms,
            &floor_now,
            |v| text(v.as_str()),
            parse_licence_terms,
            &mut raised,
        );

        finish_raised_list(&mut raised);
        (enforced, raised)
    }

    /// What the floor is now, setting by setting.
    #[must_use]
    pub fn now(&self, clocks: &Clocks) -> Values {
        Values(self.entries.iter().map(|(name, entry)| (name.clone(), entry.now(clocks))).collect())
    }

    /// What the PC enforces of a policy it holds: never below the floor, and the floor itself for what the policy does
    /// not mention (`PF-5`).
    #[must_use]
    pub fn enforced(&self, policy: &Values, clocks: &Clocks) -> Values {
        let mut enforced = self.now(clocks);
        for (name, setting) in policy.iter() {
            let Some(row) = name.row() else { continue };
            let value = match (setting, enforced.0.get(name)) {
                (Setting::One { value, operator_set }, Some(Setting::One { value: least, operator_set: scope })) => {
                    let least = One { value: least.clone(), operator_set: *scope, named: false };
                    least.allows(row.rule, value, *operator_set).then(|| setting.clone())
                }
                (Setting::List(members), Some(Setting::List(most))) => {
                    Some(Setting::List(members.intersection(most).cloned().collect()))
                }
                // It has no floor.
                (_, None) => (row.rule == Rule::Free).then(|| setting.clone()),
                _ => None,
            };
            if let Some(value) = value {
                enforced.0.insert(name.clone(), value);
            }
        }
        enforced
    }

    /// Whether an operator's signature named the value that is the floor now, so that it is written as it stands, also
    /// over a stronger one on the machine (`PF-6`).
    #[must_use]
    pub fn is_named(&self, name: &SettingName, clocks: &Clocks) -> bool {
        match self.entries.get(name) {
            Some(Entry::One { exception: Some((one, until_ms)), .. }) if is_live(Some(*until_ms), clocks) => one.named,
            Some(Entry::One { base, .. }) => base.named,
            Some(Entry::List(_)) | None => false,
        }
    }

    /// Computes what settings in `after` weaken relative to `before` (falling back to [`Floor::start`] when `before`
    /// is `None`, e.g. on a new PC or `MT-55`/`PR-92` overflow recovery) and are not covered by `active_items`
    /// (`MT-287` item 1, `PF-1`–`PF-4`, `PF-10`–`PF-15`).
    ///
    /// A change that only strengthens or stays at/above `before` (including `PF-11` ring moves within
    /// `FREE_WAIT_DAYS`) always yields empty `weakened_settings`, `required_exceptions`, and `unsignable_settings`.
    #[must_use]
    pub fn required_for_transition(
        before: Option<&Values>,
        after: &Values,
        families: &[&str],
        active_items: &[Exception],
        clocks: &Clocks,
    ) -> TransitionNeed {
        let baseline = match before {
            Some(before) => Self::joined(families, before).0,
            None => Self::start(families),
        };
        let mut weakened = BTreeSet::new();
        let mut unsignable = BTreeSet::new();
        let mut required = Vec::new();
        let mut any_covered_by_existing = false;

        for (name, setting) in after.iter() {
            let Some(row) = name.row() else {
                weakened.insert(name.clone());
                unsignable.insert(name.clone());
                continue;
            };
            if row.rule == Rule::Free {
                continue;
            }
            let started = row.start.entry();
            let Some(entry) = baseline.entries.get(name).or(started.as_ref()) else {
                weakened.insert(name.clone());
                unsignable.insert(name.clone());
                continue;
            };
            let live_items: Vec<&Exception> = active_items
                .iter()
                .filter(|item| {
                    item.family == name.family && item.setting == name.setting && is_live(item.until_ms, clocks)
                })
                .collect();
            match (entry, setting) {
                (Entry::One { base, .. }, Setting::One { value, operator_set }) if row.rule != Rule::List => {
                    if base.allows(row.rule, value, *operator_set) {
                        continue;
                    }
                    if !row.rule.knows(value) {
                        weakened.insert(name.clone());
                        unsignable.insert(name.clone());
                        continue;
                    }
                    if live_items.iter().any(|item| row.rule.at_least(value, &item.value)) {
                        any_covered_by_existing = true;
                        continue;
                    }
                    weakened.insert(name.clone());
                    let exc = Exception {
                        family: name.family.clone(),
                        setting: name.setting.clone(),
                        value: value.clone(),
                        until_ms: None,
                    };
                    if exc.is_valid_form() {
                        required.push(exc);
                    } else {
                        unsignable.insert(name.clone());
                    }
                }
                (Entry::List(floor_members), Setting::List(after_members)) if row.rule == Rule::List => {
                    let mut setting_weakened = false;
                    for member in after_members {
                        if floor_members.contains_key(member) {
                            continue;
                        }
                        if live_items.iter().any(|item| matches!(&item.value, Value::Str(text) if text == member)) {
                            any_covered_by_existing = true;
                            continue;
                        }
                        setting_weakened = true;
                        let exc = Exception {
                            family: name.family.clone(),
                            setting: name.setting.clone(),
                            value: Value::Str(member.clone()),
                            until_ms: None,
                        };
                        if exc.is_valid_form() {
                            required.push(exc);
                        } else {
                            unsignable.insert(name.clone());
                        }
                    }
                    if setting_weakened {
                        weakened.insert(name.clone());
                    }
                }
                _ => {
                    weakened.insert(name.clone());
                    unsignable.insert(name.clone());
                }
            }
        }

        TransitionNeed {
            weakened_settings: weakened.into_iter().collect(),
            required_exceptions: merge_required_exceptions(required),
            unsignable_settings: unsignable.into_iter().collect(),
            any_covered_by_existing,
        }
    }
}

/// Result of [`Floor::required_for_transition`] (`MT-287` item 1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TransitionNeed {
    /// Settings in `after` weakened relative to `before` and not covered by `active_items`.
    pub weakened_settings: Vec<SettingName>,
    /// Uncovered [`Exception`] items required, deduplicated and canonically ordered.
    pub required_exceptions: Vec<Exception>,
    /// Settings whose candidate value is unknown/unclassified (`PF-4` item 1) and cannot be signed.
    pub unsignable_settings: Vec<SettingName>,
    /// `true` iff at least one setting weakened relative to `before` and was already covered by `active_items`.
    pub any_covered_by_existing: bool,
}

/// Deduplicates and minimizes required [`Exception`] items across multiple devices or targets (`MT-287` item 1,
/// `PF-15`): for graded and `UpTo` settings, collapses redundant stronger permanent items to the weakest required
/// value, while preserving every distinct `List` member and every distinct `AsSigned` `update_plan`.
#[must_use]
pub fn merge_required_exceptions(items: Vec<Exception>) -> Vec<Exception> {
    let mut grouped: BTreeMap<(String, String), Vec<Exception>> = BTreeMap::new();
    for item in items {
        grouped.entry((item.family.clone(), item.setting.clone())).or_default().push(item);
    }
    let mut kept = Vec::new();
    for ((family, setting), group) in grouped {
        let collapsible = classified(&family, &setting)
            .map(|row| row.rule)
            .filter(|rule| matches!(rule, Rule::Graded(_) | Rule::GradedWithScope(_) | Rule::UpTo(_, _)));
        let Some(rule) = collapsible else {
            kept.extend(group);
            continue;
        };
        let (perm, timed): (Vec<_>, Vec<_>) = group.into_iter().partition(|item| item.until_ms.is_none());
        let mut weakest: Option<Exception> = None;
        for candidate in perm {
            match &weakest {
                None => weakest = Some(candidate),
                Some(current) => {
                    // If `current` is at least as strong as `candidate` (`at_least(current, candidate)`), then
                    // `candidate` is weaker and covers `current`.
                    if rule.at_least(&current.value, &candidate.value) {
                        weakest = Some(candidate);
                    } else if !rule.at_least(&candidate.value, &current.value) {
                        // Incomparable values (e.g. unknown): preserve both.
                        kept.push(candidate);
                    }
                }
            }
        }
        if let Some(best) = weakest {
            kept.push(best);
        }
        kept.extend(timed);
    }
    in_order(kept)
}

/// Classifies each item in `items` as `needed` (`true`) or `unneeded` (`false`) against the tenant's active compiled
/// policies, target baselines, and refusing devices (`MT-286` item 2, `PF-15`, `PF-17`).
///
/// Uses the `PF-15` winning-item rule (longest `until_ms`, where `None` outlasts every finite end, breaking ties by
/// earliest index in `items`) so overlapping items never falsely mark each other unneeded. Expired items always
/// return `false`; live items for unclassified settings return `true` conservatively.
#[must_use]
pub fn classify_needed_exceptions(
    items: &[Exception],
    policies: &[(&Values, Option<&[String]>)],
    clocks: &Clocks,
) -> Vec<bool> {
    let mut needed = vec![false; items.len()];
    for (idx, item) in items.iter().enumerate() {
        if classified(&item.family, &item.setting).is_none() {
            needed[idx] = is_live(item.until_ms, clocks);
        }
    }
    let start_floor = Floor::start(&[DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY]);

    let mut mark_winner = |name: &SettingName, rule: Rule, target_value: &Value| {
        let mut best: Option<(usize, u64)> = None;
        for (idx, item) in items.iter().enumerate() {
            if item.family != name.family || item.setting != name.setting || !is_live(item.until_ms, clocks) {
                continue;
            }
            let covers = match rule {
                Rule::List => item.value == *target_value,
                _ => rule.at_least(target_value, &item.value),
            };
            if !covers {
                continue;
            }
            let rank = item.until_ms.unwrap_or(u64::MAX);
            if best.is_none_or(|(_, best_rank)| rank > best_rank) {
                best = Some((idx, rank));
            }
        }
        if let Some((winner, _)) = best {
            needed[winner] = true;
        }
    };

    for (policy, refused_opt) in policies {
        let refused_set: BTreeSet<&str> =
            refused_opt.map_or(&[][..], |slice| slice).iter().map(String::as_str).collect();
        for (name, setting) in policy.iter() {
            let Some(row) = name.row() else {
                continue;
            };
            if row.rule == Rule::Free {
                continue;
            }
            let wire = setting_wire_name(name);
            let is_refused = refused_set.contains(wire.as_str());
            match (start_floor.entries.get(name), setting) {
                (Some(Entry::One { base, .. }), Setting::One { value, operator_set }) if row.rule != Rule::List => {
                    if !base.allows(row.rule, value, *operator_set) || is_refused {
                        mark_winner(name, row.rule, value);
                    }
                }
                (Some(Entry::List(_)), Setting::List(members)) if row.rule == Rule::List => {
                    for member in members {
                        mark_winner(name, row.rule, &Value::Str(member.clone()));
                    }
                }
                _ => {}
            }
        }
    }
    needed
}

/// Checks whether `items` cover every setting listed in `refused_settings` for `compiled` at `clocks`
/// (`MT-287` item 2, `MT-281` item 2).
///
/// When `refused_settings` is empty (device refused before setting diff, e.g. expired key list), returns `true` so
/// re-push is allowed once exceptions or a statement update.
#[must_use]
pub fn covers_refused_settings(
    compiled: &Values,
    refused_settings: &[String],
    items: &[Exception],
    clocks: &Clocks,
) -> bool {
    if refused_settings.is_empty() {
        return true;
    }
    for wire in refused_settings {
        let Some((family, setting)) = wire.split_once('.') else {
            return false;
        };
        let name = SettingName::new(family, setting);
        let Some(row) = name.row() else {
            return false;
        };
        if row.rule == Rule::Free {
            continue;
        }
        let Some(setting_val) = compiled.get(&name) else {
            continue;
        };
        let live_items: Vec<&Exception> = items
            .iter()
            .filter(|item| item.family == family && item.setting == setting && is_live(item.until_ms, clocks))
            .collect();
        match setting_val {
            Setting::One { value, .. } => {
                if !row.rule.knows(value) || !live_items.iter().any(|item| row.rule.at_least(value, &item.value)) {
                    return false;
                }
            }
            Setting::List(members) => {
                if !members.is_empty()
                    && !members.iter().any(|member| {
                        live_items.iter().any(|item| matches!(&item.value, Value::Str(text) if text == member))
                    })
                {
                    return false;
                }
            }
        }
    }
    true
}

fn judge_setting(rule: Rule, entry: &Entry, setting: &Setting, items: &[&Exception], clocks: &Clocks) -> Verdict {
    match (entry, setting) {
        (Entry::One { base, exception, over }, Setting::One { value, operator_set }) if rule != Rule::List => {
            judge_one(rule, (base, exception.as_ref(), over.as_ref()), (value, *operator_set), items, clocks)
        }
        (Entry::List(floor), Setting::List(members)) if rule == Rule::List => judge_list(floor, members, items, clocks),
        _ => Verdict::TooWeak,
    }
}

fn judge_one(
    rule: Rule,
    (base, exception, over): (&One, Option<&(One, u64)>, Option<&One>),
    (value, operator_set): (&Value, bool),
    items: &[&Exception],
    clocks: &Clocks,
) -> Verdict {
    let one = |named: bool| One { value: value.clone(), operator_set, named };
    if base.allows(rule, value, operator_set) {
        // A signature that names this very value lets it be written over a stronger one, for as long as it is good
        // (`PF-6`).
        let naming = items.iter().filter(|item| item.value == *value).map(|item| item.until_ms);
        let before = exception.filter(|(one, _)| one.value == *value).map(|(_, until_ms)| Some(*until_ms));
        let named = longest(naming.chain(before).filter(|until| is_live(*until, clocks)));
        let for_good = named == Some(None) || (base.named && base.value == *value);
        let exception = named.flatten().filter(|_| !for_good).map(|until_ms| (one(true), until_ms));
        return Verdict::Accepted(Entry::One { base: one(for_good), exception, over: None });
    }
    // An item covers its value from either source, so scope is not asked of it.
    let from_items = items.iter().filter(|item| rule.at_least(value, &item.value)).map(|item| item.until_ms);
    let from_floor =
        exception.filter(|(one, _)| one.allows(rule, value, operator_set)).map(|(_, until_ms)| Some(*until_ms));
    let (live, ended): (Vec<Until>, Vec<Until>) =
        from_items.chain(from_floor).partition(|until| is_live(*until, clocks));
    match longest(live.into_iter()) {
        Some(None) => Verdict::Accepted(Entry::One { base: one(true), exception: None, over: None }),
        Some(Some(until_ms)) => {
            Verdict::Accepted(Entry::One { base: base.clone(), exception: Some((one(true), until_ms)), over: None })
        }
        None if !ended.is_empty() || over.is_some_and(|over| over.allows(rule, value, operator_set)) => {
            // An exception that still runs is stronger than this value, and stays what the floor is.
            let running = exception.filter(|(_, until_ms)| is_live(Some(*until_ms), clocks)).cloned();
            Verdict::Raised(Entry::One { base: base.clone(), exception: running, over: Some(one(false)) })
        }
        None => Verdict::TooWeak,
    }
}

fn judge_list(
    floor: &BTreeMap<String, Until>,
    members: &BTreeSet<String>,
    items: &[&Exception],
    clocks: &Clocks,
) -> Verdict {
    let mut entries = BTreeMap::new();
    let mut raised = false;
    for member in members {
        let from_items =
            items.iter().filter(|item| matches!(&item.value, Value::Str(text) if text == member)).map(|i| i.until_ms);
        let Some(until) = longest(from_items.chain(floor.get(member).copied())) else { return Verdict::TooWeak };
        raised |= !is_live(until, clocks);
        entries.insert(member.clone(), until);
    }
    // A member that the policy no longer has is gone from the floor as well.
    let entry = Entry::List(entries);
    if raised { Verdict::Raised(entry) } else { Verdict::Accepted(entry) }
}

fn floor_operator_source() -> ProvenanceSource {
    ProvenanceSource::global(Id::from_bytes([0; 16]), 1)
}

fn value_of<T>(merged: &MergedScalar<PolicyValue<T>>, write: impl Fn(&T) -> Value) -> Value {
    match one(merged, write) {
        Setting::One { value, .. } => value,
        Setting::List(_) => unreachable!("one() always returns Setting::One"),
    }
}

fn raise_defender_scalar<T>(
    setting: &str,
    merged: &mut MergedScalar<PolicyValue<T>>,
    floor_now: &Values,
    write: impl Fn(&T) -> Value,
    parse: impl Fn(&Value) -> Option<T>,
    raised: &mut Vec<SettingName>,
) {
    raise_scalar(DEFENDER_FAMILY, setting, merged, floor_now, write, parse, raised);
}

fn raise_scalar<T>(
    family: &str,
    setting: &str,
    merged: &mut MergedScalar<PolicyValue<T>>,
    floor_now: &Values,
    write: impl Fn(&T) -> Value,
    parse: impl Fn(&Value) -> Option<T>,
    raised: &mut Vec<SettingName>,
) {
    let name = SettingName::new(family, setting);
    let (Some(row), Some(Setting::One { value: floor_val, operator_set: floor_op })) =
        (classified(family, setting), floor_now.get(&name))
    else {
        return;
    };
    let Setting::One { value: pol_val, operator_set: pol_op } = one(merged, write) else {
        return;
    };
    let least = One { value: floor_val.clone(), operator_set: *floor_op, named: false };
    if least.allows(row.rule, &pol_val, pol_op) {
        return;
    }
    if *floor_op && merged.source.level == PolicyLevel::Builtin {
        merged.source = floor_operator_source();
    }
    if !row.rule.at_least(&pol_val, floor_val)
        && let Some(known) = parse(floor_val)
    {
        merged.value = PolicyValue::Known(known);
        merged.lock = None;
        merged.refused = Vec::new();
    }
    raised.push(name);
}

fn raise_defender_list(setting: &str, set: &mut MergedSet, floor_now: &Values, raised: &mut Vec<SettingName>) {
    let name = SettingName::new(DEFENDER_FAMILY, setting);
    let Some(Setting::List(allowed)) = floor_now.get(&name) else {
        return;
    };
    let before = set.members.len();
    set.members.retain(|member| allowed.contains(&member.value));
    if set.members.len() != before {
        raised.push(name);
    }
}

fn finish_raised_list(raised: &mut Vec<SettingName>) {
    raised.sort();
    raised.dedup();
    raised.truncate(MAX_FLOOR_SETTING_NAMES);
}

fn decision_is_approve(key: &str, value: &PolicyValue<UpdateDecision>) -> bool {
    if UpdateKey::parse(key).is_ok() {
        matches!(value.as_known(), Some(UpdateDecision::Approve(_)))
    } else {
        says_approve(value)
    }
}

fn apply_plan_field<T>(merged: &mut MergedScalar<PolicyValue<T>>, value: T, floor_op: bool) {
    merged.value = PolicyValue::Known(value);
    merged.lock = None;
    merged.refused = Vec::new();
    if floor_op && merged.source.level == PolicyLevel::Builtin {
        merged.source = floor_operator_source();
    }
}

struct ParsedUpdatePlan {
    away_sessions: AwaySessions,
    enforcement_mode: EnforcementMode,
    maintenance_windows: Vec<MaintenanceWindow>,
    notice_message: String,
    notice_minutes: u64,
    restart_policy: RestartPolicy,
    snooze_limit: u64,
    snooze_minutes: u64,
    windows_automatic_updates: AutomaticUpdating,
}

impl ParsedUpdatePlan {
    fn parse(value: &Value) -> Option<Self> {
        let Value::Object(map) = value else {
            return None;
        };
        Some(Self {
            away_sessions: parse_away_sessions(map.get("away_sessions")?)?,
            enforcement_mode: parse_enforcement_mode(map.get("enforcement_mode")?)?,
            maintenance_windows: MaintenanceWindow::read_list(map.get("maintenance_windows")?).ok()?,
            notice_message: read_notice_message(map.get("notice_message")?).ok()?,
            notice_minutes: parse_u64(map.get("notice_minutes")?)?,
            restart_policy: parse_restart_policy(map.get("restart_policy")?)?,
            snooze_limit: parse_u64(map.get("snooze_limit")?)?,
            snooze_minutes: parse_u64(map.get("snooze_minutes")?)?,
            windows_automatic_updates: parse_automatic_updating(map.get("windows_automatic_updates")?)?,
        })
    }
}

fn parse_str_enum<T>(value: &Value, parse: fn(&str) -> Result<T, DecodeError>) -> Option<T> {
    match value {
        Value::Str(text) => parse(text).ok(),
        _ => None,
    }
}

fn parse_u64(value: &Value) -> Option<u64> {
    match value {
        Value::Int(number) => u64::try_from(*number).ok(),
        _ => None,
    }
}

fn parse_toggle(value: &Value) -> Option<Toggle> {
    parse_str_enum(value, Toggle::parse)
}

fn parse_protection_mode(value: &Value) -> Option<ProtectionMode> {
    parse_str_enum(value, ProtectionMode::parse)
}

fn parse_sample_submission(value: &Value) -> Option<SampleSubmission> {
    parse_str_enum(value, SampleSubmission::parse)
}

fn parse_cloud_block_level(value: &Value) -> Option<CloudBlockLevel> {
    parse_str_enum(value, CloudBlockLevel::parse)
}

fn parse_asr_rule_mode(value: &Value) -> Option<AsrRuleMode> {
    parse_str_enum(value, AsrRuleMode::parse)
}

fn parse_server_primary_av(value: &Value) -> Option<ServerPrimaryAntivirus> {
    parse_str_enum(value, ServerPrimaryAntivirus::parse)
}

fn parse_enforcement_mode(value: &Value) -> Option<EnforcementMode> {
    parse_str_enum(value, EnforcementMode::parse)
}

fn parse_inclusion(value: &Value) -> Option<Inclusion> {
    parse_str_enum(value, Inclusion::parse)
}

fn parse_ring_approval(value: &Value) -> Option<RingApproval> {
    parse_str_enum(value, RingApproval::parse)
}

fn parse_away_sessions(value: &Value) -> Option<AwaySessions> {
    parse_str_enum(value, AwaySessions::parse)
}

fn parse_restart_policy(value: &Value) -> Option<RestartPolicy> {
    parse_str_enum(value, RestartPolicy::parse)
}

fn parse_automatic_updating(value: &Value) -> Option<AutomaticUpdating> {
    parse_str_enum(value, AutomaticUpdating::parse)
}

fn parse_metered_downloads(value: &Value) -> Option<MeteredDownloads> {
    parse_str_enum(value, MeteredDownloads::parse)
}

fn parse_licence_terms(value: &Value) -> Option<LicenceTerms> {
    parse_str_enum(value, LicenceTerms::parse)
}
