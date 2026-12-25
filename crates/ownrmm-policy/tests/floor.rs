//! What a PC in signed-script mode accepts without a signature (`docs/spec/protection-floor.md`, `PF-n`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    CLASSIFIED, DecisionLayer, DefenderBuiltins, DefenderCompileInput, DefenderLayer, FREE_WAIT_DAYS, Floor, Judgement,
    Rule, Setting, SettingName, Start, TooWeak, UPDATE_PLAN, UPDATE_SETTINGS, Values, WINDOWS_UPDATE_FAMILY,
    WeakeningKind, WeakeningPass, WindowsUpdateInput, WindowsUpdateLayer, classified, compare_defender_device,
    compile_defender, compile_families,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{Clocks, Exception};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::Classification;
use ownrmm_proto::policy::{
    ASR_RULES, ApprovalLimit, AsrRuleMode, AutomaticUpdating, AwaySessions, CloudBlockLevel, CompiledFamily,
    CompiledPolicyDocument, CompiledWindowsUpdateSettings, DEFENDER_FAMILY, DecisionSource, DefenderPolicyDocument,
    EnforcementMode, Inclusion, LicenceTerms, MaintenanceWindow, MeteredDownloads, PolicyLevel, PolicyValue,
    ProtectionMode, RestartPolicy, RingApproval, SampleSubmission, ScalarOverride, ServerPrimaryAntivirus, SetOverride,
    Toggle, UnknownPolicyValue, UpdateDecision, UpdateKey, Weekday, WindowsUpdatePolicyDocument,
};
use proptest::prelude::*;

const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;
const BOTH: &[&str] = &[DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY];
const DEFENDER: &[&str] = &[DEFENDER_FAMILY];
const WMI_RULE: &str = "asr_rules.e6db77e5-3df2-4cf1-b95a-636979351e5b";

fn at(ms: u64) -> Clocks {
    Clocks { signed_floor_ms: NOW - 100 * DAY, server_ms: Some(ms), wall_ms: ms }
}

fn compiled(document: DefenderPolicyDocument) -> CompiledPolicyDocument {
    let mut input = DefenderCompileInput::new(Id::from_bytes([1; 16]));
    input.layers.push(DefenderLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, document));
    compile_defender(&input).expect("compiles").document
}

/// What one tenant policy gives a PC.
fn policy(document: DefenderPolicyDocument) -> Values {
    Values::of(&compiled(document))
}

fn builtin() -> Values {
    Values::of(&compile_defender(&DefenderCompileInput::new(Id::from_bytes([1; 16]))).expect("compiles").document)
}

fn text(value: &str) -> Value {
    Value::Str(value.to_owned())
}

fn one(value: Value) -> Setting {
    Setting::One { value, operator_set: true }
}

fn members(values: &[&str]) -> Setting {
    Setting::List(values.iter().map(|&value| value.to_owned()).collect())
}

fn defender(setting: &str) -> SettingName {
    SettingName::new(DEFENDER_FAMILY, setting)
}

fn item(family: &str, setting: &str, value: Value, until_ms: Option<u64>) -> Exception {
    Exception { family: family.to_owned(), setting: setting.to_owned(), value, until_ms }
}

fn pua(mode: ProtectionMode) -> Values {
    policy(DefenderPolicyDocument {
        pua_protection: Some(ScalarOverride::unlocked(mode)),
        ..DefenderPolicyDocument::default()
    })
}

fn paths(values: &[&str]) -> Values {
    policy(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked(values.iter().copied())),
        ..DefenderPolicyDocument::default()
    })
}

fn take(floor: &Floor, policy: &Values, items: &[Exception], now: u64) -> Judgement {
    floor.judge(policy, items, &at(now)).expect("accepted")
}

fn refused(floor: &Floor, policy: &Values, items: &[Exception], now: u64) -> Vec<String> {
    let too_weak = floor.judge(policy, items, &at(now)).expect_err("refused");
    assert_eq!(too_weak.settings.len(), too_weak.count.min(TooWeak::NAMED));
    too_weak.settings.iter().map(ToString::to_string).collect()
}

fn floor_of(floor: &Floor, setting: &str, now: u64) -> Setting {
    floor.now(&at(now)).get(&defender(setting)).expect("a floor").clone()
}

// ---------------------------------------------------------------------------------------------------------
// The list of every value (`PF-10`, `PF-12`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pf_10_a_setting_that_nobody_has_classified_fails_here() {
    // The names come from the bytes that are sent, and not from the reader that is tested.
    let document = compiled(DefenderPolicyDocument {
        asr_rule_exclusions: ASR_RULES
            .iter()
            .map(|rule| (Id::parse(rule.guid).expect("a GUID"), SetOverride::unlocked([r"C:\App\a.exe"])))
            .collect(),
        ..DefenderPolicyDocument::default()
    });
    let Value::Object(top) = json::parse(&document.encode_canonical().expect("encodes"), 262_144).expect("parses")
    else {
        panic!("an object")
    };
    let Some(Value::Object(families)) = top.get("families") else { panic!("families") };
    let mut sent = BTreeSet::new();
    for (family, body) in families {
        let Value::Object(body) = body else { panic!("a family") };
        let Some(Value::Object(settings)) = body.get("settings") else { panic!("settings") };
        for (setting, value) in settings {
            match value {
                Value::Object(map) if setting.starts_with("asr_rule") => {
                    sent.extend(map.keys().map(|key| SettingName::new(family, &format!("{setting}.{key}"))));
                }
                _ => {
                    sent.insert(SettingName::new(family, setting));
                }
            }
        }
    }
    for name in &sent {
        assert!(classified(&name.family, &name.setting).is_some(), "{name} is sent to a PC and not classified");
    }
    let values = Values::of(&document);
    let read: BTreeSet<SettingName> = values.iter().map(|(name, _)| name.clone()).collect();
    assert_eq!(read, sent, "the floor reads exactly what is sent");
    let rows: BTreeSet<SettingName> = CLASSIFIED
        .iter()
        .filter(|row| row.family == DEFENDER_FAMILY)
        .map(|row| SettingName::new(row.family, row.setting))
        .chain(ASR_RULES.iter().map(|rule| defender(&format!("asr_rule_exclusions.{}", rule.guid))))
        .collect();
    assert_eq!(rows, sent, "and nothing is classified that no policy has");
    assert_eq!(sent.len(), 24 - 2 + 2 * 19, "the 24 settings of PR-170, two of them with one entry for each rule");
}

/// Each value of a setting, from the weakest to the strongest. A value that is added to one of these types makes the
/// `match` fail to compile.
#[test]
fn pf_10_every_value_of_every_defender_setting_has_its_place() {
    let _: fn(Toggle) = |value| match value {
        Toggle::Off | Toggle::On => {}
    };
    let _: fn(ProtectionMode) = |value| match value {
        ProtectionMode::Off | ProtectionMode::Audit | ProtectionMode::Block => {}
    };
    let _: fn(SampleSubmission) = |value| match value {
        SampleSubmission::Never | SampleSubmission::Prompt | SampleSubmission::Safe | SampleSubmission::All => {}
    };
    let _: fn(CloudBlockLevel) = |value| match value {
        CloudBlockLevel::Default
        | CloudBlockLevel::High
        | CloudBlockLevel::HighPlus
        | CloudBlockLevel::ZeroTolerance => {}
    };
    let _: fn(AsrRuleMode) = |value| match value {
        AsrRuleMode::Off | AsrRuleMode::Unmanaged | AsrRuleMode::Audit | AsrRuleMode::Warn | AsrRuleMode::Block => {}
    };
    let _: fn(ServerPrimaryAntivirus) = |value| match value {
        ServerPrimaryAntivirus::ThirdParty | ServerPrimaryAntivirus::Undeclared | ServerPrimaryAntivirus::Defender => {}
    };
    let _: fn(EnforcementMode) = |value| match value {
        EnforcementMode::Observe | EnforcementMode::Enforce => {}
    };

    let switch = ["off", "on"].map(text).to_vec();
    let protection = ["off", "audit", "block"].map(text).to_vec();
    let asr = ["off", "unmanaged", "audit", "warn", "block"].map(text).to_vec();
    let numbers = |values: &[i64]| values.iter().map(|&number| Value::Int(number)).collect::<Vec<_>>();
    let mut orders: BTreeMap<String, Vec<Value>> = BTreeMap::from([
        ("network_protection".to_owned(), protection.clone()),
        ("pua_protection".to_owned(), protection),
        ("sample_submission".to_owned(), ["never", "prompt", "safe", "all"].map(text).to_vec()),
        ("cloud_block_level".to_owned(), ["default", "high", "high_plus", "zero_tolerance"].map(text).to_vec()),
        ("cloud_extended_timeout_s".to_owned(), numbers(&[0, 1, 49, 50])),
        ("server_primary_antivirus".to_owned(), ["third_party", "undeclared", "defender"].map(text).to_vec()),
        ("enforcement_mode".to_owned(), ["observe", "enforce"].map(text).to_vec()),
        ("signature_max_age_hours".to_owned(), numbers(&[168, 167, 48, 13, 12])),
        ("drift_interval_minutes".to_owned(), numbers(&[60, 59, 30, 16, 15])),
    ]);
    for setting in [
        "realtime_protection",
        "behavior_monitoring",
        "ioav_protection",
        "script_scanning",
        "cloud_protection",
        "block_at_first_sight",
        "remove_unlisted_exclusions",
        "expect_tamper_protection",
    ] {
        orders.insert(setting.to_owned(), switch.clone());
    }
    for rule in &ASR_RULES {
        orders.insert(format!("asr_rules.{}", rule.guid), asr.clone());
    }
    let graded = CLASSIFIED.iter().filter(|row| row.family == DEFENDER_FAMILY && row.rule != Rule::List);
    assert_eq!(graded.map(|row| row.setting).collect::<BTreeSet<_>>(), orders.keys().map(String::as_str).collect());

    let start = Floor::start(DEFENDER);
    for (setting, order) in &orders {
        for (lower, weaker) in order.iter().enumerate() {
            for (upper, stronger) in order.iter().enumerate() {
                let mut held = Values::default();
                held.set(DEFENDER_FAMILY, setting, one(stronger.clone()));
                let (floor, _) = Floor::joined(DEFENDER, &held);
                let mut new = Values::default();
                new.set(DEFENDER_FAMILY, setting, one(weaker.clone()));
                let judged = floor.judge(&new, &[], &at(NOW));
                assert_eq!(judged.is_ok(), lower >= upper, "{setting}: from {stronger:?} to {weaker:?}");
            }
        }
        // What is on no scale is below every floor, the weakest included (`PF-4`).
        for unknown in [text("a_later_value"), Value::Int(-1), Value::Int(100_000), Value::Null, Value::Bool(true)] {
            let mut held = Values::default();
            held.set(DEFENDER_FAMILY, setting, one(order[0].clone()));
            let (floor, _) = Floor::joined(DEFENDER, &held);
            let mut new = Values::default();
            new.set(DEFENDER_FAMILY, setting, one(unknown.clone()));
            assert_eq!(refused(&floor, &new, &[], NOW), [format!("defender.{setting}")]);
            let any = item(DEFENDER_FAMILY, setting, unknown, None);
            assert_eq!(refused(&start, &new, &[any], NOW), [format!("defender.{setting}")], "no item covers it");
        }
    }
}

#[test]
fn pf_12_a_new_pc_starts_at_the_built_in_values_of_version_1() {
    assert_eq!(Floor::start(DEFENDER).now(&at(NOW)), builtin(), "a change of either is a change of PF-12");
    assert_eq!(DefenderBuiltins::v1().version, 1);
    // So the built-in policy is accepted by a PC that has nothing, and changes nothing there.
    let judgement = take(&Floor::start(DEFENDER), &builtin(), &[], NOW);
    assert_eq!(judgement.floor, Floor::start(DEFENDER));
    assert!(judgement.raised.is_empty() && judgement.missing.is_empty());
}

#[test]
fn pf_12_a_new_pc_starts_at_the_built_in_values_of_wu_53() {
    let built_in = |value: Value| Setting::One { value, operator_set: false };
    let include = ["critical_updates", "security_updates", "service_packs", "update_rollups", "updates"];
    let mut expected: BTreeMap<String, Setting> = CLASSIFIED
        .iter()
        .filter_map(|row| row.setting.strip_prefix("classifications."))
        .map(|name| {
            let value = if include.contains(&name) { "include" } else { "exclude" };
            (format!("classifications.{name}"), built_in(text(value)))
        })
        .collect();
    let plan = [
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
    let plan = plan.into_iter().map(|(name, value)| (name.to_owned(), value)).collect();
    expected.insert("update_plan".to_owned(), built_in(Value::Object(plan)));
    expected.insert("own_ring_approval".to_owned(), built_in(text("automatic")));
    expected.insert("own_ring_wait_days".to_owned(), built_in(Value::Int(14)));
    expected.insert("held_updates".to_owned(), members(&[]));
    expected.insert("metered_downloads".to_owned(), built_in(text("pause")));
    expected.insert("minimum_free_disk_mb".to_owned(), built_in(Value::Int(10_240)));
    expected.insert("licence_terms".to_owned(), built_in(text("needs_attention")));
    let start = Floor::start(&[WINDOWS_UPDATE_FAMILY]).now(&at(NOW));
    let start: BTreeMap<String, Setting> =
        start.iter().map(|(name, setting)| (name.setting.clone(), setting.clone())).collect();
    assert_eq!(start, expected);
}

#[test]
fn pf_10_every_setting_of_the_update_family_is_classified() {
    let names = |settings: &[&str]| {
        settings.iter().all(|setting| match setting.strip_suffix(".*") {
            Some(map) => CLASSIFIED.iter().any(|row| row.setting.starts_with(&format!("{map}."))),
            None => classified(WINDOWS_UPDATE_FAMILY, setting).is_some(),
        })
    };
    assert!(UPDATE_SETTINGS.iter().all(|(_, judged)| names(judged)));
    // The 18 settings of WU-53, and `ring`.
    let plan = UPDATE_SETTINGS.iter().filter(|(_, judged)| *judged == ["update_plan"]).map(|(setting, _)| *setting);
    assert!(plan.eq(UPDATE_PLAN));
    let judged: BTreeSet<&str> = UPDATE_SETTINGS
        .iter()
        .flat_map(|(_, judged)| judged.iter().map(|setting| setting.split('.').next().unwrap_or(setting)))
        .collect();
    let rows: BTreeSet<&str> = CLASSIFIED
        .iter()
        .filter(|row| row.family == WINDOWS_UPDATE_FAMILY)
        .map(|row| row.setting.split('.').next().unwrap_or(row.setting))
        .collect();
    assert_eq!(judged, rows);
    let classes = CLASSIFIED.iter().filter_map(|row| row.setting.strip_prefix("classifications."));
    assert_eq!(
        classes.collect::<BTreeSet<_>>(),
        BTreeSet::from([
            "application",
            "connectors",
            "critical_updates",
            "definition_updates",
            "developer_kits",
            "feature_packs",
            "guidance",
            "security_updates",
            "service_packs",
            "tools",
            "update_rollups",
            "updates",
            "upgrades",
        ]),
        "the names of WU-8"
    );
    // Only what is free has no floor.
    for row in CLASSIFIED {
        assert_eq!(row.rule == Rule::Free, row.start == Start::Nowhere, "{}", row.setting);
        assert_eq!(row.rule == Rule::List, row.start == Start::Empty, "{}", row.setting);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Raising and lowering (`PF-2` to `PF-6`)
// ---------------------------------------------------------------------------------------------------------

/// The strongest Defender policy there is.
fn strongest() -> DefenderPolicyDocument {
    let on = Some(ScalarOverride::unlocked(Toggle::On));
    DefenderPolicyDocument {
        realtime_protection: on.clone(),
        behavior_monitoring: on.clone(),
        ioav_protection: on.clone(),
        script_scanning: on.clone(),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        cloud_protection: on.clone(),
        block_at_first_sight: on.clone(),
        sample_submission: Some(ScalarOverride::unlocked(SampleSubmission::All)),
        cloud_block_level: Some(ScalarOverride::unlocked(CloudBlockLevel::ZeroTolerance)),
        cloud_extended_timeout_s: Some(ScalarOverride::unlocked(50)),
        asr_rules: ASR_RULES
            .iter()
            .map(|rule| (Id::parse(rule.guid).expect("a GUID"), ScalarOverride::unlocked(AsrRuleMode::Block)))
            .collect(),
        remove_unlisted_exclusions: on.clone(),
        server_primary_antivirus: Some(ScalarOverride::unlocked(ServerPrimaryAntivirus::Defender)),
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        expect_tamper_protection: on,
        signature_max_age_hours: Some(ScalarOverride::unlocked(12)),
        drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
        ..DefenderPolicyDocument::default()
    }
}

#[test]
fn pf_2_pf_3_everything_can_be_raised_and_then_no_setting_lowered_alone() {
    let raised = take(&Floor::start(DEFENDER), &policy(strongest()), &[], NOW).floor;
    let strong = policy(strongest());
    // A raise needs no server time either.
    let blind = Clocks { signed_floor_ms: 0, server_ms: None, wall_ms: 0 };
    assert_eq!(Floor::start(DEFENDER).judge(&strong, &[], &blind).expect("raised").floor, raised);

    let mut lowered = 0;
    for (name, _) in strong.iter() {
        let row = classified(&name.family, &name.setting).expect("classified");
        let weaker = match row.rule {
            Rule::List => members(&["added"]),
            _ => match row.start {
                Start::Name(_) if name.setting == "enforcement_mode" => one(text("observe")),
                Start::Name(_) if name.setting == "sample_submission" => one(text("safe")),
                Start::Name(_) if name.setting == "cloud_block_level" => one(text("high_plus")),
                Start::Name(_) if name.setting == "server_primary_antivirus" => one(text("undeclared")),
                Start::Name(_) => one(text("off")),
                Start::Number(_) if name.setting == "cloud_extended_timeout_s" => one(Value::Int(49)),
                _ => one(Value::Int(16)),
            },
        };
        let mut policy = strong.clone();
        policy.set(&name.family, &name.setting, weaker.clone());
        assert_eq!(refused(&raised, &policy, &[], NOW), [name.to_string()]);
        // An item for it covers it and nothing else.
        let value = match &weaker {
            Setting::One { value, .. } => value.clone(),
            Setting::List(_) => text("added"),
        };
        let allowed = [item(&name.family, &name.setting, value, None)];
        let floor = take(&raised, &policy, &allowed, NOW).floor;
        assert_eq!(floor.now(&at(NOW)).get(name), Some(&weaker), "{name}");
        // The floor went down for good: the same policy needs no item now, and the strong one is a raise again.
        let again = take(&floor, &policy, &[], NOW + 500 * DAY).floor;
        let back = take(&again, &strong, &[], NOW).floor;
        assert_eq!(refused(&back, &policy, &[], NOW), [name.to_string()]);
        lowered += 1;
    }
    assert_eq!(lowered, 60);
}

#[test]
fn pf_3_one_weak_setting_refuses_the_whole_policy_and_a_refusal_names_at_most_32() {
    let mut document = strongest();
    document.pua_protection = Some(ScalarOverride::unlocked(ProtectionMode::Off));
    let start = Floor::start(DEFENDER);
    assert_eq!(refused(&start, &policy(document), &[], NOW), ["defender.pua_protection"]);

    let off = DefenderPolicyDocument {
        asr_rules: ASR_RULES
            .iter()
            .map(|rule| (Id::parse(rule.guid).expect("a GUID"), ScalarOverride::unlocked(AsrRuleMode::Off)))
            .collect(),
        asr_rule_exclusions: ASR_RULES
            .iter()
            .map(|rule| (Id::parse(rule.guid).expect("a GUID"), SetOverride::unlocked([r"C:\a.exe"])))
            .collect(),
        ..DefenderPolicyDocument::default()
    };
    let too_weak = start.judge(&policy(off), &[], &at(NOW)).expect_err("refused");
    assert_eq!((too_weak.settings.len(), too_weak.count), (32, 38));
}

#[test]
fn pf_4_what_the_pc_does_not_know_switches_nothing_off() {
    let start = Floor::start(DEFENDER);
    // A setting that a later version classifies is not read. A value that nobody knows is below the floor.
    let mut document = compiled(DefenderPolicyDocument::default());
    let CompiledFamily::Defender { settings, .. } = document.families.get_mut(DEFENDER_FAMILY).expect("the family")
    else {
        panic!("the defender family")
    };
    settings.unknown_settings.insert("a_later_setting".to_owned(), text("off"));
    let later_rule = Id::parse("11111111-2222-4333-8444-555555555555").expect("an id");
    let mode = settings.asr_rules.values().next().expect("a rule").clone();
    settings.asr_rules.insert(later_rule.clone(), mode);
    settings.asr_rule_exclusions.insert(later_rule, settings.exclusion_paths.clone());
    assert_eq!(take(&start, &Values::of(&document), &[], NOW).floor, start);
    let CompiledFamily::Defender { settings, .. } = document.families.get_mut(DEFENDER_FAMILY).expect("the family")
    else {
        panic!("the defender family")
    };
    settings.cloud_block_level.value = PolicyValue::Unknown(UnknownPolicyValue::String("absolute".to_owned()));
    assert_eq!(refused(&start, &Values::of(&document), &[], NOW), ["defender.cloud_block_level"]);

    // A name that reaches the floor without a row counts as weakening, and an item cannot help it.
    let mut unclassified = builtin();
    unclassified.set(DEFENDER_FAMILY, "forgotten", one(text("on")));
    let any = item(DEFENDER_FAMILY, "forgotten", text("on"), None);
    assert_eq!(refused(&start, &unclassified, &[any], NOW), ["defender.forgotten"]);
    // A list where a value should be, and the reverse.
    let mut swapped = builtin();
    swapped.set(DEFENDER_FAMILY, "pua_protection", members(&[]));
    swapped.set(DEFENDER_FAMILY, "exclusion_paths", one(text("off")));
    assert_eq!(refused(&start, &swapped, &[], NOW), ["defender.exclusion_paths", "defender.pua_protection"]);

    // A family that is left out stays as it is.
    let raised = take(&start, &pua(ProtectionMode::Block), &[], NOW).floor;
    let nothing = take(&raised, &Values::default(), &[], NOW);
    assert_eq!((&nothing.floor, nothing.missing.len()), (&raised, 60));
    assert_eq!(raised.enforced(&Values::default(), &at(NOW)), raised.now(&at(NOW)));
    // An agent that learns a family starts there, and keeps what it has.
    let both = raised.clone().with_families(BOTH);
    assert_eq!(floor_of(&both, "pua_protection", NOW), one(text("block")));
    assert!(both.now(&at(NOW)).get(&SettingName::new(WINDOWS_UPDATE_FAMILY, "update_plan")).is_some());
}

#[test]
fn pf_6_only_what_a_signature_named_is_written_over_a_stronger_value() {
    let name = defender("pua_protection");
    let start = Floor::start(DEFENDER);
    // The server says that an operator set the built-in value. That lowers nothing on the machine.
    let explicit = take(&start, &pua(ProtectionMode::Audit), &[], NOW).floor;
    assert!(!explicit.is_named(&name, &at(NOW)));
    // An item that names the value does, though the floor needs none.
    let audit = [item(DEFENDER_FAMILY, "pua_protection", text("audit"), None)];
    let named = take(&start, &pua(ProtectionMode::Audit), &audit, NOW).floor;
    assert!(named.is_named(&name, &at(NOW)));
    assert!(take(&named, &pua(ProtectionMode::Audit), &[], NOW).floor.is_named(&name, &at(NOW)), "it is remembered");
    assert!(!take(&named, &pua(ProtectionMode::Block), &audit, NOW).floor.is_named(&name, &at(NOW)));
    // One with an end names it until then, also when the same policy comes again without the item.
    let until = [item(DEFENDER_FAMILY, "pua_protection", text("audit"), Some(NOW + DAY))];
    let for_a_day = take(&start, &pua(ProtectionMode::Audit), &until, NOW).floor;
    let again = take(&for_a_day, &pua(ProtectionMode::Audit), &[], NOW + 1).floor;
    for floor in [&for_a_day, &again] {
        assert!(floor.is_named(&name, &at(NOW + DAY - 1)));
        assert!(!floor.is_named(&name, &at(NOW + DAY)));
        assert_eq!(floor_of(floor, "pua_protection", NOW + DAY), one(text("audit")));
    }
    let late = take(&start, &pua(ProtectionMode::Audit), &until, NOW + DAY).floor;
    assert!(!late.is_named(&name, &at(NOW)), "an item that is over names nothing");
    // So does any value that needed an item, also one above it, and only until it ends.
    let off = [item(DEFENDER_FAMILY, "pua_protection", text("off"), Some(NOW + DAY))];
    let block = take(&start, &pua(ProtectionMode::Block), &[], NOW).floor;
    let lowered = take(&block, &pua(ProtectionMode::Audit), &off, NOW).floor;
    assert!(lowered.is_named(&name, &at(NOW)));
    assert!(!lowered.is_named(&name, &at(NOW + DAY)));
}

#[test]
fn pf_10_a_setting_with_scope_cannot_be_given_back_to_the_built_in_level() {
    let start = Floor::start(DEFENDER);
    for (setting, value) in [("network_protection", "audit"), (WMI_RULE, "block"), ("expect_tamper_protection", "on")] {
        let mut operators = builtin();
        operators.set(DEFENDER_FAMILY, setting, one(text(value)));
        let floor = take(&start, &operators, &[], NOW).floor;
        assert_eq!(refused(&floor, &builtin(), &[], NOW), [format!("defender.{setting}")]);
        // Not at a stronger value either: it may not be applied at all.
        let strongest = if setting == "expect_tamper_protection" { "on" } else { "block" };
        let mut claimed = operators.clone();
        claimed.set(DEFENDER_FAMILY, setting, Setting::One { value: text(strongest), operator_set: false });
        assert_eq!(refused(&floor, &claimed, &[], NOW), [format!("defender.{setting}")]);
        assert_eq!(floor.enforced(&claimed, &at(NOW)).get(&defender(setting)), Some(&one(text(value))));
        // An item covers its value from either source.
        let allowed = [item(DEFENDER_FAMILY, setting, text(value), None)];
        let given_back = take(&floor, &builtin(), &allowed, NOW).floor;
        take(&given_back, &builtin(), &[], NOW);
    }
    // For every other setting the source is the server's own bookkeeping (`PF-8`).
    let floor = take(&start, &pua(ProtectionMode::Audit), &[], NOW).floor;
    take(&floor, &builtin(), &[], NOW);
}

// ---------------------------------------------------------------------------------------------------------
// Exceptions and their end (`PF-15` to `PF-17`, `PF-21`, `PF-26`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pf_16_an_exception_ends_by_itself_and_the_next_policy_is_not_refused_for_it() {
    let end = NOW + 3 * DAY;
    let off = [item(DEFENDER_FAMILY, "pua_protection", text("off"), Some(end))];
    let start = Floor::start(DEFENDER);
    let floor = take(&start, &pua(ProtectionMode::Off), &off, NOW).floor;
    assert_eq!(floor_of(&floor, "pua_protection", end - 1), one(text("off")));
    // At its end the PC goes back, with nobody there and the same policy in its cache.
    let audit = Setting::One { value: text("audit"), operator_set: false };
    assert_eq!(floor_of(&floor, "pua_protection", end), audit);
    let enforced = floor.enforced(&pua(ProtectionMode::Off), &at(end));
    assert_eq!(enforced.get(&defender("pua_protection")), Some(&audit));

    // Somebody edits another setting and the old value is still there: accepted, and raised.
    let mut edited = pua(ProtectionMode::Off);
    edited.set(DEFENDER_FAMILY, "drift_interval_minutes", one(Value::Int(15)));
    let later = take(&floor, &edited, &[], end + DAY);
    assert_eq!(later.raised, [defender("pua_protection")]);
    assert_eq!(floor_of(&later.floor, "drift_interval_minutes", end), one(Value::Int(15)));
    assert_eq!(floor_of(&later.floor, "pua_protection", end), audit);
    // The same for a PC that is added after the end, which knows the item only from the tenant's list.
    let new = take(&start, &pua(ProtectionMode::Off), &off, end + DAY);
    assert_eq!(new.raised, [defender("pua_protection")]);
    assert_eq!(new.floor.enforced(&pua(ProtectionMode::Off), &at(end)).get(&defender("pua_protection")), Some(&audit));
    // Its list is tidied up, and the policy is not yet: still accepted, and no weaker one with it.
    let tidied = take(&new.floor, &pua(ProtectionMode::Off), &[], end + 2 * DAY);
    assert_eq!(tidied.raised, [defender("pua_protection")]);
    // The same while another exception still runs.
    let block = take(&start, &pua(ProtectionMode::Block), &[], NOW).floor;
    let two = [off[0].clone(), item(DEFENDER_FAMILY, "pua_protection", text("audit"), Some(end + 9 * DAY))];
    let audit = take(&block, &pua(ProtectionMode::Audit), &two, NOW).floor;
    let running = take(&audit, &pua(ProtectionMode::Off), &two, end).floor;
    assert_eq!(floor_of(&running, "pua_protection", end), one(text("audit")));
    let again = take(&running, &pua(ProtectionMode::Off), &[], end + DAY);
    assert_eq!(again.raised, [defender("pua_protection")]);
    assert_eq!(floor_of(&again.floor, "pua_protection", end + 9 * DAY), one(text("block")));
    let raised = take(&again.floor, &pua(ProtectionMode::Audit), &[], end + DAY).floor;
    assert_eq!(refused(&raised, &pua(ProtectionMode::Off), &[], end + DAY), ["defender.pua_protection"]);
    // Without any item it stays refused.
    assert_eq!(refused(&start, &pua(ProtectionMode::Off), &[], end), ["defender.pua_protection"]);
}

#[test]
fn pf_21_each_clock_ends_an_exception_and_none_keeps_it_alive() {
    let end = NOW + DAY;
    let off = [item(DEFENDER_FAMILY, "pua_protection", text("off"), Some(end))];
    let floor = take(&Floor::start(DEFENDER), &pua(ProtectionMode::Off), &off, NOW).floor;
    let before = Clocks { signed_floor_ms: end - 1, server_ms: Some(end - 1), wall_ms: end - 1 };
    let name = defender("pua_protection");
    let is_off = |clocks: Clocks| floor.now(&clocks).get(&name) == Some(&one(text("off")));
    assert!(is_off(before));
    assert!(is_off(Clocks { server_ms: None, ..before }), "the other two still watch over it");
    assert!(!is_off(Clocks { signed_floor_ms: end, ..before }));
    assert!(!is_off(Clocks { server_ms: Some(end), ..before }));
    assert!(!is_off(Clocks { wall_ms: end, ..before }));
    assert!(
        !is_off(Clocks { signed_floor_ms: 0, server_ms: Some(0), wall_ms: end }),
        "a server that lies keeps nothing"
    );
}

#[test]
fn pf_16_pf_17_what_a_stronger_policy_ends_and_which_of_two_items_counts() {
    let setting = "pua_protection";
    let until = |value: &str, end: u64| item(DEFENDER_FAMILY, setting, text(value), Some(end));
    let start = Floor::start(DEFENDER);
    let block = take(&start, &pua(ProtectionMode::Block), &[], NOW).floor;

    // A statement for this PC is gone after its first use. Raising the policy ends it before its time.
    let lowered = take(&block, &pua(ProtectionMode::Off), &[until("off", NOW + 9 * DAY)], NOW).floor;
    let half = take(&lowered, &pua(ProtectionMode::Audit), &[], NOW + DAY).floor;
    assert_eq!(refused(&half, &pua(ProtectionMode::Off), &[], NOW + DAY), ["defender.pua_protection"]);
    assert_eq!(floor_of(&half, setting, NOW + 9 * DAY), one(text("block")), "what it goes back to stays");
    let whole = take(&half, &pua(ProtectionMode::Block), &[], NOW + DAY).floor;
    assert_eq!(refused(&whole, &pua(ProtectionMode::Audit), &[], NOW + DAY), ["defender.pua_protection"]);
    // The tenant's list still allows it, until a list without it is signed.
    take(&whole, &pua(ProtectionMode::Off), &[until("off", NOW + 9 * DAY)], NOW + DAY);

    // Of two items, the one that ends last counts, and one without an end lasts longest.
    let two = [until("off", NOW + DAY), until("audit", NOW + 5 * DAY)];
    let audit = take(&block, &pua(ProtectionMode::Audit), &two, NOW).floor;
    assert_eq!(floor_of(&audit, setting, NOW + 4 * DAY), one(text("audit")));
    let off = take(&block, &pua(ProtectionMode::Off), &two, NOW).floor;
    assert_eq!(floor_of(&off, setting, NOW + DAY), one(text("block")), "the longer one does not allow so much");
    let good = item(DEFENDER_FAMILY, setting, text("off"), None);
    let kept = take(&block, &pua(ProtectionMode::Audit), &[until("off", NOW + DAY), good.clone()], NOW).floor;
    assert_eq!(
        floor_of(&kept, setting, NOW + 900 * DAY),
        one(text("audit")),
        "down to the policy's value, not the item's"
    );
    assert_eq!(refused(&kept, &pua(ProtectionMode::Off), &[], NOW), ["defender.pua_protection"]);

    // Renewed before its end, while the policy stays the same (`PF-26`).
    let short = take(&block, &pua(ProtectionMode::Off), &[until("off", NOW + DAY)], NOW).floor;
    let renewed = take(&short, &pua(ProtectionMode::Off), &[until("off", NOW + 30 * DAY)], NOW + DAY - 1).floor;
    assert_eq!(floor_of(&renewed, setting, NOW + 29 * DAY), one(text("off")));
    let forever = take(&short, &pua(ProtectionMode::Off), &[good], NOW + DAY - 1).floor;
    assert_eq!(floor_of(&forever, setting, NOW + 900 * DAY), one(text("off")));

    // Items for another setting, another family or a value that nobody knows cover nothing.
    for wrong in [
        item(DEFENDER_FAMILY, "network_protection", text("off"), None),
        item(WINDOWS_UPDATE_FAMILY, setting, text("off"), None),
        item(DEFENDER_FAMILY, setting, text("none"), None),
        item(DEFENDER_FAMILY, setting, Value::Int(0), None),
        item(DEFENDER_FAMILY, setting, text("block"), None),
    ] {
        assert_eq!(refused(&start, &pua(ProtectionMode::Off), &[wrong], NOW), ["defender.pua_protection"]);
    }
}

#[test]
fn pf_16_each_member_of_a_list_has_an_end_of_its_own() {
    let path = |value: &str, until_ms| item(DEFENDER_FAMILY, "exclusion_paths", text(value), until_ms);
    let (a, b, c, d) = (r"C:\A", r"C:\B", r"C:\C", r"C:\D");
    let items = [path(a, None), path(b, Some(NOW + DAY)), path(c, Some(NOW + 3 * DAY))];
    let start = Floor::start(DEFENDER);
    let floor = take(&start, &paths(&[a, b, c]), &items, NOW).floor;
    assert_eq!(floor_of(&floor, "exclusion_paths", NOW + DAY - 1), members(&[a, b, c]));
    assert_eq!(floor_of(&floor, "exclusion_paths", NOW + DAY), members(&[a, c]));
    assert_eq!(floor_of(&floor, "exclusion_paths", NOW + 3 * DAY), members(&[a]));

    // A new one beside them is refused whole, one that ended is not, and one that is dropped is gone.
    assert_eq!(refused(&floor, &paths(&[a, b, c, d]), &[], NOW), ["defender.exclusion_paths"]);
    let after = take(&floor, &paths(&[a, b]), &[], NOW + 2 * DAY);
    assert_eq!(after.raised, [defender("exclusion_paths")]);
    assert_eq!(
        after.floor.enforced(&paths(&[a, b]), &at(NOW + 2 * DAY)).get(&defender("exclusion_paths")),
        Some(&members(&[a]))
    );
    assert_eq!(refused(&after.floor, &paths(&[a, c]), &[], NOW + 2 * DAY), ["defender.exclusion_paths"]);
    // The text is compared byte for byte.
    assert_eq!(refused(&floor, &paths(&[r"c:\a"]), &[], NOW), ["defender.exclusion_paths"]);
    assert_eq!(refused(&floor, &paths(&[r"C:\A\"]), &[], NOW), ["defender.exclusion_paths"]);
}

// ---------------------------------------------------------------------------------------------------------
// What a PC compares with (section 4)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pf_13_a_pc_that_is_added_gets_the_tenants_policy_with_the_tenants_list_and_nothing_weaker() {
    let folder = r"C:\Clinic";
    let list = [
        item(DEFENDER_FAMILY, "exclusion_paths", text(folder), None),
        item("a_later_family", "exclusion_paths", text(r"C:\Other"), None),
    ];
    let start = Floor::start(DEFENDER);
    take(&start, &paths(&[folder]), &list, NOW);
    assert_eq!(refused(&start, &paths(&[folder]), &[], NOW), ["defender.exclusion_paths"], "not on the server's word");
    assert_eq!(refused(&start, &paths(&[folder, r"C:\Other"]), &list, NOW), ["defender.exclusion_paths"]);
}

#[test]
fn section_4_a_pc_that_joins_keeps_what_it_has_and_says_what_is_weak() {
    let held = policy(DefenderPolicyDocument {
        exclusion_paths: Some(SetOverride::unlocked([r"C:\Clinic"])),
        pua_protection: Some(ScalarOverride::unlocked(ProtectionMode::Off)),
        network_protection: Some(ScalarOverride::unlocked(ProtectionMode::Block)),
        ..DefenderPolicyDocument::default()
    });
    let (floor, weaker) = Floor::joined(DEFENDER, &held);
    assert_eq!(weaker, [defender("exclusion_paths"), defender("pua_protection")]);
    assert_eq!(take(&floor, &held, &[], NOW).floor, floor, "nothing stops working on that day");
    assert_eq!(floor.enforced(&held, &at(NOW)), held);
    assert!(!floor.is_named(&defender("pua_protection"), &at(NOW)), "nobody signed for it");
    assert_eq!(refused(&floor, &builtin(), &[], NOW), ["defender.network_protection"]);
    // A value that nobody knows is not taken over.
    let mut unknown = builtin();
    unknown.set(DEFENDER_FAMILY, "pua_protection", one(text("a_later_value")));
    let (joined, weaker) = Floor::joined(DEFENDER, &unknown);
    assert_eq!((joined, weaker), (Floor::start(DEFENDER), vec![defender("pua_protection")]));
    // With nothing it can read, it starts as a new PC.
    let (floor, weaker) = Floor::joined(DEFENDER, &Values::default());
    assert_eq!((floor, weaker.len()), (Floor::start(DEFENDER), 0));
}

#[test]
fn section_4_moving_back_and_forth_between_two_sites() {
    let (strict, loose) = (paths(&[]), paths(&[r"C:\Clinic"]));
    let list = [item(DEFENDER_FAMILY, "exclusion_paths", text(r"C:\Clinic"), None)];
    let mut floor = Floor::start(DEFENDER);
    for _ in 0..3 {
        floor = take(&floor, &loose, &list, NOW).floor;
        floor = take(&floor, &strict, &list, NOW).floor;
    }
    assert_eq!(
        refused(&floor, &loose, &[], NOW),
        ["defender.exclusion_paths"],
        "a list that ended allows no more moves"
    );
}

// ---------------------------------------------------------------------------------------------------------
// Windows Update
// ---------------------------------------------------------------------------------------------------------

fn plan(change: &[(&str, Value)]) -> Value {
    let Some(Setting::One { value: Value::Object(mut plan), .. }) =
        Floor::start(BOTH).now(&at(NOW)).get(&SettingName::new(WINDOWS_UPDATE_FAMILY, "update_plan")).cloned()
    else {
        panic!("a plan")
    };
    for (name, value) in change {
        assert!(plan.insert((*name).to_owned(), value.clone()).is_some(), "{name} is in the plan");
    }
    Value::Object(plan)
}

fn updates(settings: &[(&str, Setting)]) -> Values {
    let mut values = Values::default();
    for (setting, value) in settings {
        values.set(WINDOWS_UPDATE_FAMILY, setting, value.clone());
    }
    values
}

/// One window of three hours at two in the morning, as a compiled policy writes it.
fn windows(days: &[Weekday]) -> Value {
    let window = MaintenanceWindow::new(days.iter().copied(), 120, 180).expect("a window");
    MaintenanceWindow::write_list(&[window])
}

/// A list in which one day of one window has a name that only a later version knows.
fn a_later_weekday() -> Value {
    let Value::Array(mut list) = windows(&[Weekday::Sunday]) else { panic!("a list") };
    let mut second = list.first().expect("a window").clone();
    let Value::Object(members) = &mut second else { panic!("a window") };
    members.insert("days".to_owned(), Value::Array(vec![text("holiday")]));
    list.push(second);
    Value::Array(list)
}

/// The family as one PC gets it, with one tenant's policy and decisions.
fn update_policy(
    ring: DeviceRing,
    document: WindowsUpdatePolicyDocument,
    decisions: Vec<DecisionLayer>,
    change: impl Fn(&mut CompiledWindowsUpdateSettings),
) -> CompiledPolicyDocument {
    let layers = vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, document)];
    let updates = WindowsUpdateInput { ring, layers, decisions };
    let supported = BOTH.iter().map(|family| ((*family).to_owned(), 1)).collect();
    let defender = DefenderCompileInput::new(Id::from_bytes([1; 16]));
    let mut compiled =
        compile_families(&defender, Some(&updates), &supported, &DefenderBuiltins::v1()).expect("compiles").document;
    let Some(CompiledFamily::WindowsUpdate { settings, .. }) = compiled.families.get_mut(WINDOWS_UPDATE_FAMILY) else {
        panic!("the family")
    };
    change(settings);
    compiled
}

fn decided(level: PolicyLevel, key: &str, value: UpdateDecision) -> DecisionLayer {
    let target = match level {
        PolicyLevel::Tenant => Id::from_bytes([2; 16]),
        _ => Id::from_bytes([1; 16]),
    };
    let decision_id = Id::from_bytes([8; 16]);
    let target = Some(target.as_str().to_owned());
    let source = DecisionSource { level, target, tag_priority: None, decision_id, decision_version: 1 };
    DecisionLayer { key: UpdateKey::parse(key).expect("a key"), source, decision: ScalarOverride::unlocked(value) }
}

#[test]
fn pf_10_the_floor_reads_exactly_what_is_sent_of_the_update_family() {
    let nothing = |_: &mut CompiledWindowsUpdateSettings| ();
    let document = update_policy(DeviceRing::Standard, WindowsUpdatePolicyDocument::default(), Vec::new(), nothing);
    // The names come from the bytes that are sent, and not from the reader that is tested.
    let Value::Object(top) = json::parse(&document.encode_canonical().expect("encodes"), 262_144).expect("parses")
    else {
        panic!("an object")
    };
    let mut at = &Value::Object(top);
    for name in ["families", WINDOWS_UPDATE_FAMILY, "settings"] {
        let Value::Object(map) = at else { panic!("an object") };
        at = &map[name];
    }
    let Value::Object(sent) = at else { panic!("settings") };
    assert!(sent.keys().map(String::as_str).eq(UPDATE_SETTINGS.iter().map(|(name, _)| *name)));
    let values = Values::of(&document);
    let read: BTreeSet<&str> = values
        .iter()
        .filter(|(name, _)| name.family == WINDOWS_UPDATE_FAMILY)
        .map(|(n, _)| n.setting.as_str())
        .collect();
    let rows: BTreeSet<&str> =
        CLASSIFIED.iter().filter(|row| row.family == WINDOWS_UPDATE_FAMILY).map(|row| row.setting).collect();
    assert_eq!(read, rows);
    // The built-in policy needs no signature in any ring, and the plan it holds is the one the floor starts with.
    let start = Floor::start(BOTH);
    for ring in DeviceRing::ALL {
        let document = update_policy(ring, WindowsUpdatePolicyDocument::default(), Vec::new(), nothing);
        assert!(take(&start, &Values::of(&document), &[], NOW).raised.is_empty(), "{ring:?}");
    }
    let name = SettingName::new(WINDOWS_UPDATE_FAMILY, "update_plan");
    let Some(Setting::One { value, .. }) = values.get(&name) else { panic!("a plan") };
    assert_eq!(*value, plan(&[]));
}

#[test]
fn pf_10_each_setting_of_a_compiled_update_policy_is_judged_where_section_3_says() {
    let start = Floor::start(BOTH);
    let judge = |ring, document: WindowsUpdatePolicyDocument, decisions, change: &dyn Fn(&mut _)| {
        refused(&start, &Values::of(&update_policy(ring, document, decisions, change)), &[], NOW)
    };
    let nothing: &dyn Fn(&mut CompiledWindowsUpdateSettings) = &|_| ();
    let default = WindowsUpdatePolicyDocument::default;
    let weak = |document| judge(DeviceRing::Standard, document, Vec::new(), nothing);
    let sunday = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    // Each of the nine is a part of the plan.
    for document in [
        WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
            ..default()
        },
        WindowsUpdatePolicyDocument {
            windows_automatic_updates: Some(ScalarOverride::unlocked(AutomaticUpdating::Leave)),
            ..default()
        },
        WindowsUpdatePolicyDocument { maintenance_windows: Some(ScalarOverride::unlocked(vec![sunday])), ..default() },
        WindowsUpdatePolicyDocument {
            restart_policy: Some(ScalarOverride::unlocked(RestartPolicy::Notify)),
            ..default()
        },
        WindowsUpdatePolicyDocument { notice_minutes: Some(ScalarOverride::unlocked(31)), ..default() },
        WindowsUpdatePolicyDocument { snooze_minutes: Some(ScalarOverride::unlocked(61)), ..default() },
        WindowsUpdatePolicyDocument { snooze_limit: Some(ScalarOverride::unlocked(4)), ..default() },
        WindowsUpdatePolicyDocument { notice_message: Some(ScalarOverride::unlocked("Hello".to_owned())), ..default() },
        WindowsUpdatePolicyDocument {
            away_sessions: Some(ScalarOverride::unlocked(AwaySessions::AfterNotice)),
            ..default()
        },
    ] {
        assert_eq!(weak(document), ["windows_update.update_plan"]);
    }
    // The rest, weaker and stronger.
    let kind = |kind, value| WindowsUpdatePolicyDocument {
        classifications: BTreeMap::from([(kind, ScalarOverride::unlocked(value))]),
        ..WindowsUpdatePolicyDocument::default()
    };
    let security = "windows_update.classifications.security_updates";
    assert_eq!(weak(kind(Classification::SecurityUpdates, Inclusion::Exclude)), [security]);
    let more_room =
        WindowsUpdatePolicyDocument { minimum_free_disk_mb: Some(ScalarOverride::unlocked(10_241)), ..default() };
    assert_eq!(weak(more_room), ["windows_update.minimum_free_disk_mb"]);
    let free = WindowsUpdatePolicyDocument {
        metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
        licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
        optional_updates: Some(ScalarOverride::unlocked(Inclusion::Include)),
        scan_interval_hours: Some(ScalarOverride::unlocked(24)),
        minimum_free_disk_mb: Some(ScalarOverride::unlocked(2_048)),
        ..kind(Classification::Tools, Inclusion::Include)
    };
    let free = Values::of(&update_policy(DeviceRing::Standard, free, Vec::new(), nothing));
    take(&start, &free, &[], NOW);
    // Only the PC's own ring counts.
    let slow = || WindowsUpdatePolicyDocument {
        ring_wait_days: BTreeMap::from([(DeviceRing::Critical, ScalarOverride::unlocked(15))]),
        ring_approval: BTreeMap::from([(DeviceRing::Canary, ScalarOverride::unlocked(RingApproval::Manual))]),
        ..WindowsUpdatePolicyDocument::default()
    };
    assert_eq!(judge(DeviceRing::Critical, slow(), Vec::new(), nothing), ["windows_update.own_ring_wait_days"]);
    assert_eq!(judge(DeviceRing::Canary, slow(), Vec::new(), nothing), ["windows_update.own_ring_approval"]);
    let standard = Values::of(&update_policy(DeviceRing::Standard, slow(), Vec::new(), nothing));
    take(&start, &standard, &[], NOW);

    // Decisions: an approval is free, and a hold behind it is not (`WU-61`).
    let key = "update:0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a";
    let approve = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(200));
    let approved = vec![decided(PolicyLevel::Device, key, approve)];
    let values = Values::of(&update_policy(DeviceRing::Standard, default(), approved.clone(), nothing));
    take(&start, &values, &[], NOW);
    assert_eq!(values.get(&SettingName::new(WINDOWS_UPDATE_FAMILY, "approved_updates")), Some(&members(&[key])));
    let held = ["windows_update.held_updates"];
    for stop in [UpdateDecision::Hold, UpdateDecision::Decline] {
        let alone = vec![decided(PolicyLevel::Tenant, key, stop)];
        assert_eq!(judge(DeviceRing::Standard, default(), alone.clone(), nothing), held);
        let behind = [approved.clone(), alone].concat();
        assert_eq!(judge(DeviceRing::Standard, default(), behind, nothing), held);
    }

    // What the PC does not know (`PF-4`, `WU-54`).
    let later = |word: &str| UnknownPolicyValue::String(word.to_owned());
    let changed = |change: &dyn Fn(&mut _)| judge(DeviceRing::Standard, default(), approved.clone(), change);
    let window = |s: &mut CompiledWindowsUpdateSettings| {
        s.maintenance_windows.value = PolicyValue::Unknown(UnknownPolicyValue::Other(a_later_weekday()));
    };
    assert_eq!(changed(&window), ["windows_update.update_plan"]);
    assert_eq!(changed(&|s| s.ring = PolicyValue::Unknown(later("nightly"))), ["windows_update.own_ring_approval"]);
    let decision = |s: &mut CompiledWindowsUpdateSettings| {
        let entry = s.update_decisions.values_mut().next().expect("a decision");
        entry.merged.value = PolicyValue::Unknown(later("postpone"));
    };
    assert_eq!(changed(&decision), held);
    for (word, expected) in [("hold", &held[..]), ("approve", &[])] {
        let odd_key = |s: &mut CompiledWindowsUpdateSettings| {
            let mut entry = s.update_decisions.values().next().expect("a decision").clone();
            let object = Value::Object(BTreeMap::from([("decision".to_owned(), text(word))]));
            entry.merged.value = PolicyValue::Unknown(UnknownPolicyValue::Other(object));
            s.update_decisions.insert("title:abc".to_owned(), entry);
        };
        let policy = Values::of(&update_policy(DeviceRing::Standard, default(), approved.clone(), odd_key));
        let answer = start.judge(&policy, &[], &at(NOW)).err().map(|weak| weak.settings).unwrap_or_default();
        assert_eq!(answer.iter().map(ToString::to_string).collect::<Vec<_>>(), expected, "{word}");
    }
    let firmware = |s: &mut CompiledWindowsUpdateSettings| {
        let entry = s.classifications["tools"].clone();
        s.classifications.insert("firmware".to_owned(), entry);
        s.unknown_settings.insert("a_later_setting".to_owned(), text("off"));
    };
    let policy = Values::of(&update_policy(DeviceRing::Standard, default(), Vec::new(), firmware));
    take(&start, &policy, &[], NOW);
}

#[test]
fn pf_10_the_update_plan_is_signed_as_one_value() {
    let sunday = plan(&[
        ("enforcement_mode", text("enforce")),
        ("restart_policy", text("window_only")),
        ("maintenance_windows", windows(&[Weekday::Sunday])),
    ]);
    let monday = plan(&[
        ("enforcement_mode", text("enforce")),
        ("restart_policy", text("notify")),
        ("maintenance_windows", windows(&[Weekday::Monday])),
    ]);
    let signed = |value: &Value| item(WINDOWS_UPDATE_FAMILY, "update_plan", value.clone(), None);
    let list = [signed(&sunday), signed(&monday)];
    let start = Floor::start(BOTH);
    let of = |value: &Value| updates(&[("update_plan", one(value.clone()))]);
    let name = "windows_update.update_plan";
    take(&start, &of(&plan(&[])), &[], NOW);
    assert_eq!(refused(&start, &of(&sunday), &[], NOW), [name]);
    let floor = take(&start, &of(&sunday), &list, NOW).floor;
    take(&floor, &of(&sunday), &[], NOW);
    take(&floor, &of(&monday), &list, NOW);
    assert_eq!(refused(&floor, &of(&plan(&[])), &list, NOW), [name], "back to observing needs a signature too");
    // The parts of two signed plans make no signed plan, and each of the nine counts.
    let mixed = plan(&[("enforcement_mode", text("enforce")), ("maintenance_windows", windows(&[Weekday::Sunday]))]);
    assert_eq!(refused(&start, &of(&mixed), &list, NOW), [name]);
    for part in UPDATE_PLAN {
        let changed = plan(&[(part, text("x"))]);
        assert_eq!(refused(&start, &of(&changed), &list, NOW), [name], "{part}");
    }
    // A plan with a value that nobody knows is none, though somebody signed it (`PF-4`).
    for (part, unknown) in [
        ("away_sessions", text("never")),
        ("enforcement_mode", text("a_later_mode")),
        ("maintenance_windows", Value::Array(vec![text("sunday")])),
        ("maintenance_windows", a_later_weekday()),
        ("notice_message", text("a\tb")),
        ("notice_message", text(&"x".repeat(501))),
        ("notice_minutes", Value::Bool(true)),
        ("notice_minutes", Value::Int(4)),
        ("restart_policy", text("at_once")),
        ("snooze_limit", Value::Int(21)),
        ("snooze_minutes", Value::Int(14)),
        ("windows_automatic_updates", text("off")),
    ] {
        let odd = plan(&[(part, unknown)]);
        assert_eq!(refused(&start, &of(&odd), &[signed(&odd)], NOW), [name], "{part}");
    }
    // A plan with a member less or more is none.
    let Value::Object(mut short) = sunday.clone() else { panic!("a plan") };
    short.remove("notice_message");
    let short = Value::Object(short);
    assert_eq!(refused(&start, &of(&short), &[signed(&short)], NOW), [name]);
}

#[test]
fn pf_11_a_ring_is_an_ordinary_place_to_be() {
    let ring = |days: i64, approval: &str| {
        updates(&[("own_ring_wait_days", one(Value::Int(days))), ("own_ring_approval", one(text(approval)))])
    };
    let mut floor = Floor::start(BOTH);
    for days in [7, 0, 14, 7, 14, 0, FREE_WAIT_DAYS] {
        floor = take(&floor, &ring(days, "automatic"), &[], NOW).floor;
    }
    assert_eq!(refused(&floor, &ring(15, "automatic"), &[], NOW), ["windows_update.own_ring_wait_days"]);
    assert_eq!(refused(&floor, &ring(14, "manual"), &[], NOW), ["windows_update.own_ring_approval"]);
    // A longer wait that was signed for lasts, and no longer one comes with it.
    let long = [item(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days", Value::Int(20), None)];
    let floor = take(&floor, &ring(20, "automatic"), &long, NOW).floor;
    let floor = take(&floor, &ring(18, "automatic"), &[], NOW).floor;
    assert_eq!(refused(&floor, &ring(19, "automatic"), &[], NOW), ["windows_update.own_ring_wait_days"]);
    let negative = [item(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days", Value::Int(-1), None)];
    assert_eq!(refused(&floor, &ring(-1, "automatic"), &negative, NOW), ["windows_update.own_ring_wait_days"]);
    let beyond = [item(WINDOWS_UPDATE_FAMILY, "own_ring_wait_days", Value::Int(22), None)];
    assert_eq!(refused(&floor, &ring(22, "automatic"), &beyond, NOW), ["windows_update.own_ring_wait_days"]);
}

#[test]
fn pf_10_holding_an_update_needs_a_signature_and_approving_or_lifting_does_not() {
    let start = Floor::start(BOTH);
    let held = |keys: &[&str]| updates(&[("held_updates", members(keys)), ("approved_updates", members(&["kb:1"]))]);
    take(&start, &held(&[]), &[], NOW);
    assert_eq!(refused(&start, &held(&["kb:5012345"]), &[], NOW), ["windows_update.held_updates"]);
    let hold = [item(WINDOWS_UPDATE_FAMILY, "held_updates", text("kb:5012345"), Some(NOW + 30 * DAY))];
    let floor = take(&start, &held(&["kb:5012345"]), &hold, NOW).floor;
    let lifted = take(&floor, &held(&[]), &[], NOW).floor;
    assert_eq!(refused(&lifted, &held(&["kb:5012345"]), &[], NOW), ["windows_update.held_updates"]);

    for (setting, weaker, stronger) in [
        ("classifications.security_updates", text("exclude"), text("include")),
        ("metered_downloads", text("pause"), text("allow")),
        ("licence_terms", text("needs_attention"), text("accept")),
        ("minimum_free_disk_mb", Value::Int(10_241), Value::Int(2_048)),
    ] {
        let floor = take(&start, &updates(&[(setting, one(stronger))]), &[], NOW).floor;
        assert_eq!(
            refused(&floor, &updates(&[(setting, one(weaker))]), &[], NOW),
            [format!("windows_update.{setting}")]
        );
    }
    for (setting, value) in [("optional_updates", text("exclude")), ("scan_interval_hours", Value::Int(24))] {
        take(&start, &updates(&[(setting, one(value))]), &[], NOW);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Any policy at all
// ---------------------------------------------------------------------------------------------------------

fn maybe<T: Clone + std::fmt::Debug + 'static>(
    values: &'static [T],
) -> impl Strategy<Value = Option<ScalarOverride<T>>> {
    prop::option::of(
        (prop::sample::select(values), any::<bool>()).prop_map(|(value, locked)| ScalarOverride { value, locked }),
    )
}

fn any_document() -> impl Strategy<Value = DefenderPolicyDocument> {
    let modes = &[ProtectionMode::Off, ProtectionMode::Audit, ProtectionMode::Block];
    let rule = prop::sample::select(vec![0_usize, 1, 2, 3, 16]);
    let asr =
        prop::sample::select(vec![AsrRuleMode::Off, AsrRuleMode::Unmanaged, AsrRuleMode::Audit, AsrRuleMode::Block]);
    let some_paths = prop::collection::btree_set(prop::sample::select(vec![r"C:\A", r"C:\B", r"C:\C"]), 0..3);
    (
        maybe(&[Toggle::Off, Toggle::On]),
        maybe(modes),
        maybe(modes),
        maybe(&[EnforcementMode::Observe, EnforcementMode::Enforce]),
        maybe(&[12_u64, 48, 168]),
        maybe(&[Toggle::Off, Toggle::On]),
        prop::collection::btree_map(rule, asr, 0..4),
        prop::option::of((some_paths, any::<bool>())),
    )
        .prop_map(|(realtime, network, pua, mode, age, tamper, rules, paths)| DefenderPolicyDocument {
            realtime_protection: realtime,
            network_protection: network,
            pua_protection: pua,
            enforcement_mode: mode,
            signature_max_age_hours: age,
            expect_tamper_protection: tamper,
            asr_rules: rules
                .into_iter()
                .map(|(at, mode)| (Id::parse(ASR_RULES[at].guid).expect("a GUID"), ScalarOverride::unlocked(mode)))
                .collect(),
            exclusion_paths: paths.map(|(values, locked)| SetOverride {
                values: values.into_iter().map(str::to_owned).collect(),
                locked,
            }),
            ..DefenderPolicyDocument::default()
        })
}

fn cascade(tenant: DefenderPolicyDocument, site: DefenderPolicyDocument) -> DefenderCompileInput {
    let mut input = DefenderCompileInput::new(Id::from_bytes([1; 16]));
    input.layers.push(DefenderLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, tenant));
    input.layers.push(DefenderLayer::site(&Id::from_bytes([4; 16]), Id::from_bytes([5; 16]), 1, site));
    input
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(400))]

    /// Whatever is sent and refused, what the PC enforces never gets weaker without an item.
    #[test]
    fn pf_2_pf_5_no_series_of_policies_lowers_what_is_enforced(documents in prop::collection::vec(any_document(), 1..8)) {
        let clocks = at(NOW);
        let mut floor = Floor::start(DEFENDER);
        let mut policy = Values::default();
        for document in documents {
            let before = floor.enforced(&policy, &clocks);
            let new = self::policy(document);
            if let Ok(judgement) = floor.judge(&new, &[], &clocks) {
                prop_assert!(judgement.raised.is_empty());
                // A crash after the record and before the cache leaves the old policy under the new floor (`PF-7`).
                let crashed = judgement.floor.enforced(&policy, &clocks);
                floor = judgement.floor;
                policy = new;
                prop_assert_eq!(&floor.enforced(&policy, &clocks), &policy);
                let (least, _) = Floor::joined(DEFENDER, &before);
                prop_assert!(least.judge(&crashed, &[], &clocks).is_ok());
            }
            let (least, _) = Floor::joined(DEFENDER, &before);
            prop_assert!(least.judge(&floor.enforced(&policy, &clocks), &[], &clocks).is_ok());
        }
    }

    /// The PC asks for a signature whenever the server's own judgement (`MT-63`) finds that an effective value became
    /// weaker. The two disagree only where the server asks for a proof and the PC loses nothing.
    #[test]
    fn pf_10_the_floor_misses_nothing_that_the_servers_judgement_finds(
        documents in prop::array::uniform4(any_document()),
    ) {
        let [tenant, site, tenant_after, site_after] = documents;
        let (before, after) = (cascade(tenant, site), cascade(tenant_after, site_after));
        let held = Values::of(&compile_defender(&before).expect("compiles").document);
        let new = Values::of(&compile_defender(&after).expect("compiles").document);
        let (floor, _) = Floor::joined(DEFENDER, &held);
        let judged = floor.judge(&new, &[], &at(NOW));
        let report = compare_defender_device(&before, &after).expect("compares");
        let weaker = |kind: WeakeningKind| matches!(
            kind,
            WeakeningKind::ValueWeakened | WeakeningKind::EnforcementScopeRelaxed | WeakeningKind::SetGainedMembers
        );
        let found: BTreeSet<String> = report
            .findings
            .iter()
            .filter(|finding| finding.pass == WeakeningPass::Effective && weaker(finding.kind))
            .map(|finding| finding.setting.clone())
            .collect();
        let refused: BTreeSet<String> =
            judged.err().map(|too_weak| too_weak.settings.into_iter().map(|name| name.setting).collect()).unwrap_or_default();
        prop_assert!(found.is_subset(&refused), "{found:?} is not in {refused:?}");
        // What the floor finds beyond that: a choice that has a direction for the PC, and scope at another value.
        for setting in refused.difference(&found) {
            prop_assert!(
                ["enforcement_mode", "network_protection", WMI_RULE, "expect_tamper_protection"].contains(&setting.as_str()),
                "{setting}"
            );
        }
    }
}
