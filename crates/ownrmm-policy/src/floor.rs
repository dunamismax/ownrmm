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

use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{Clocks, Exception};
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{
    ASR_RULES, CompiledDefenderSettings, CompiledFamily, CompiledPolicyDocument, CompiledWindowsUpdateSettings,
    DEFENDER_FAMILY, MaintenanceWindow, MergedScalar, MergedSet, PolicyLevel, PolicyValue, UnknownPolicyValue,
    UpdateDecision, UpdateKey, asr_rule_by_guid, read_notice_message,
};

pub use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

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

        // A PC sees only its own ring (`PF-11`). One that is not known counts as `manual` (`WU-55`).
        let own = ring.as_known().map(|ring| ring_name(*ring));
        let approval = own.and_then(|own| ring_approval.get(own)).map(|merged| one(merged, |v| text(v.as_str())));
        let manual = Setting::One { value: text("manual"), operator_set: true };
        self.set(WINDOWS_UPDATE_FAMILY, "own_ring_approval", approval.unwrap_or(manual));
        if let Some(wait) = own.and_then(|own| ring_wait_days.get(own)) {
            self.set(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days", one(wait, number));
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
