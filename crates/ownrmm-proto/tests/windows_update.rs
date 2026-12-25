//! The policy family `windows_update` on the wire: the policy that an operator saves, and the compiled family that an
//! agent reads (`docs/spec/patching.md`, `WU-53` to `WU-62`, `WU-120`; `docs/spec/protocol.md`, `PR-168` to `PR-171`,
//! `PR-194`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::PolicyRefusal;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::*;

const DEVICE: &str = "01010101-0101-0101-0101-010101010101";
const TENANT: &str = "02020202-0202-0202-0202-020202020202";
const UPDATE: &str = "update:0a0a0a0a-0a0a-0a0a-0a0a-0a0a0a0a0a0a";

fn parse(text: &str) -> Value {
    // The reader takes objects only, so the value stands in one.
    let Value::Object(mut whole) =
        json::parse(format!(r#"{{"value":{text}}}"#).as_bytes(), 262_144).expect("a fixture parses")
    else {
        panic!("an object")
    };
    whole.remove("value").expect("the value")
}

fn builtin(value: &str) -> String {
    format!(r#"{{"value":{value},"source":{{"level":"builtin","policy_version":1}}}}"#)
}

fn source(level: &str, target: &str, n: u8) -> String {
    let id = Id::from_bytes([n; 16]);
    let target = if target.is_empty() { String::new() } else { format!(r#""target":"{target}","#) };
    format!(r#"{{"level":"{level}",{target}"decision_id":"{id}","decision_version":1}}"#)
}

/// A whole compiled document, written out by hand from the specification.
fn document(minor: u16) -> Value {
    let kinds = [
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
    ];
    let map = |names: &[&str], value: &str| {
        let members: Vec<String> = names.iter().map(|name| format!(r#""{name}":{}"#, builtin(value))).collect();
        format!("{{{}}}", members.join(","))
    };
    let rings = ["canary", "critical", "standard"];
    let settings = [
        ("ring", r#"{"value":"standard"}"#.to_owned()),
        ("enforcement_mode", builtin(r#""observe""#)),
        ("scan_interval_hours", builtin("22")),
        ("windows_automatic_updates", builtin(r#""hold""#)),
        ("optional_updates", builtin(r#""exclude""#)),
        ("maintenance_windows", builtin(r#"[{"days":["friday","sunday"],"length_minutes":240,"start_minute":1380}]"#)),
        ("restart_policy", builtin(r#""window_only""#)),
        ("notice_minutes", builtin("30")),
        ("snooze_minutes", builtin("60")),
        ("snooze_limit", builtin("3")),
        ("notice_message", builtin(r#""Save your work.\nThe IT team""#)),
        ("away_sessions", builtin(r#""wait""#)),
        ("metered_downloads", builtin(r#""pause""#)),
        ("minimum_free_disk_mb", builtin("10240")),
        ("licence_terms", builtin(r#""needs_attention""#)),
        ("classifications", map(&kinds, r#""include""#)),
        ("ring_wait_days", map(&rings, "7")),
        ("ring_approval", map(&rings, r#""automatic""#)),
        ("update_decisions", decisions()),
    ];
    let settings: Vec<String> = settings.iter().map(|(name, value)| format!(r#""{name}":{value}"#)).collect();
    parse(&format!(
        r#"{{"format_version":1,"device_id":"{DEVICE}","sources":[{{"family":"windows_update","level":"builtin","policy_version":1}}],"families":{{"windows_update":{{"schema_version":"1.{minor}","settings":{{{}}}}}}}}}"#,
        settings.join(",")
    ))
}

fn decisions() -> String {
    let approve = r#"{"decision":"approve","through_revision":200}"#;
    let by_kb = r#"{"decision":"approve","released_through_ms":1796688000000}"#;
    let hold = r#"{"decision":"hold"}"#;
    let (tenant, device, global) = (source("tenant", TENANT, 7), source("device", DEVICE, 8), source("global", "", 9));
    format!(
        r#"{{"kb:5031234":{{"value":{by_kb},"source":{global},"lock":{{"value":{by_kb},"source":{global}}},"refused":[{{"value":{hold},"source":{device}}}]}},"{UPDATE}":{{"value":{approve},"source":{device},"otherwise":[{{"value":{hold},"source":{tenant}}}]}}}}"#
    )
}

fn decode(document: &Value) -> Result<CompiledPolicyDocument, PolicyRefusal> {
    let bytes = json::to_canonical(document);
    let supported = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
    let device = Id::parse(DEVICE).expect("an id");
    CompiledPolicyDocument::decode_canonical_bytes(&bytes, &Sha256Hex::of(&bytes), &device, &supported)
}

/// The value at a path of member names. A number is an index.
fn member<'a>(value: &'a mut Value, path: &str) -> &'a mut Value {
    path.split('/').fold(value, |value, name| match value {
        Value::Object(map) => map.get_mut(name).expect("a member"),
        Value::Array(items) => items.get_mut(name.parse::<usize>().expect("an index")).expect("an item"),
        _ => panic!("nothing is below {name}"),
    })
}

fn settings_of(document: &mut Value) -> &mut BTreeMap<String, Value> {
    let Value::Object(map) = member(document, "families/windows_update/settings") else { panic!("an object") };
    map
}

fn set(document: &mut Value, path: &str, value: &str) {
    let (parent, name) = path.rsplit_once('/').expect("a path below a setting");
    let Value::Object(map) = member(document, &format!("families/windows_update/settings/{parent}")) else {
        panic!("an object")
    };
    map.insert(name.to_owned(), parse(value));
}

fn family(document: &CompiledPolicyDocument) -> &CompiledWindowsUpdateSettings {
    document.families[WINDOWS_UPDATE_FAMILY].as_windows_update().expect("the family").1
}

#[test]
fn pr_194_a_document_that_was_written_by_hand_is_read_and_written_back_byte_for_byte() {
    let written = document(0);
    let read = decode(&written).expect("reads");
    assert_eq!(read.encode_canonical().expect("encodes"), json::to_canonical(&written));
    let settings = family(&read);
    assert_eq!(settings.ring, PolicyValue::Known(DeviceRing::Standard));
    let windows = settings.maintenance_windows.value.as_known().expect("known");
    assert_eq!((windows[0].start_minute(), windows[0].length_minutes()), (1_380, 240));
    assert!(windows[0].days().iter().eq([Weekday::Friday, Weekday::Sunday].iter()));
    let approval = &settings.update_decisions[UPDATE];
    let said: Vec<_> = approval.in_order().map(|(value, source)| (value.as_known().copied(), source.level)).collect();
    let through = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(200));
    let expected = [(Some(through), PolicyLevel::Device), (Some(UpdateDecision::Hold), PolicyLevel::Tenant)];
    assert_eq!(said, expected);
    assert_eq!(settings.update_decisions["kb:5031234"].merged.refused.len(), 1);
}

#[test]
fn pr_171_every_setting_has_to_be_there_and_schema_1_0_knows_no_other() {
    let names: Vec<String> = settings_of(&mut document(0)).keys().cloned().collect();
    assert_eq!(names.len(), 19, "the 18 settings of WU-53 and the ring");
    for minor in [0, 3] {
        for name in &names {
            let mut short = document(minor);
            settings_of(&mut short).remove(name);
            assert_eq!(decode(&short), Err(PolicyRefusal::Invalid), "1.{minor} without {name}");
        }
        for (map, key) in [("classifications", "updates"), ("ring_wait_days", "canary"), ("ring_approval", "critical")]
        {
            let mut short = document(minor);
            let Some(Value::Object(entries)) = settings_of(&mut short).get_mut(map) else { panic!("a map") };
            entries.remove(key);
            assert_eq!(decode(&short), Err(PolicyRefusal::Invalid), "1.{minor}: {map} without {key}");
        }
    }
    let mut more = document(0);
    settings_of(&mut more).insert("a_later_setting".to_owned(), Value::Int(1));
    assert_eq!(decode(&more), Err(PolicyRefusal::Invalid));
    let mut later = document(1);
    settings_of(&mut later).insert("a_later_setting".to_owned(), Value::Int(1));
    let read = decode(&later).expect("reads");
    assert_eq!(read.encode_canonical().expect("encodes"), json::to_canonical(&later));
    assert!(family(&read).unknown_settings.contains_key("a_later_setting"));
    settings_of(&mut later).insert("a_later_setting".to_owned(), Value::Null);
    assert_eq!(decode(&later), Err(PolicyRefusal::Invalid), "`null` is no value of any version");

    // A later version may name another ring or kind, and what it calls it is a name.
    for (name, expected) in [("firmware", true), ("Firmware", false), ("", false), ("a b", false)] {
        let mut later = document(1);
        set(&mut later, &format!("classifications/{name}"), &builtin(r#""include""#));
        assert_eq!(decode(&later).is_ok(), expected, "{name}");
        let mut now = document(0);
        set(&mut now, &format!("classifications/{name}"), &builtin(r#""include""#));
        assert_eq!(decode(&now), Err(PolicyRefusal::Invalid), "{name}");
    }
    let mut ring = document(1);
    set(&mut ring, "ring/source", "1");
    assert_eq!(decode(&ring), Err(PolicyRefusal::Invalid), "a ring has a value and nothing else");
}

#[test]
fn pr_169_a_locked_choice_has_the_locked_value_and_refused_the_others() {
    let approve = |at: u32| format!(r#"{{"decision":"approve","released_through_ms":{at}}}"#);
    let locked = |value: &str, refused: &str, lock: &str, loser: &str| {
        let own = source("global", "", 9);
        let hold = r#"{"decision":"hold"}"#;
        with_decisions(
            0,
            &format!(
                r#"{{"kb:1":{{"value":{value},"source":{own},"lock":{{"value":{hold},"source":{lock}}},"refused":[{{"value":{refused},"source":{loser}}}]}}}}"#
            ),
        )
    };
    let (hold, global, tenant) = (r#"{"decision":"hold"}"#, source("global", "", 9), source("tenant", TENANT, 7));
    assert!(locked(hold, &approve(5), &global, &tenant).is_ok());
    assert_eq!(locked(&approve(5), &approve(6), &global, &tenant), Err(PolicyRefusal::Invalid));
    assert_eq!(locked(hold, hold, &global, &tenant), Err(PolicyRefusal::Invalid));
}

/// Values that 1.0 does not have. A later minor version may, and then they are kept as they came.
const LATER: &[(&str, &str)] = &[
    ("ring/value", r#""nightly""#),
    ("enforcement_mode/value", r#""softly""#),
    ("enforcement_mode/value", "true"),
    ("scan_interval_hours/value", "3"),
    ("scan_interval_hours/value", "25"),
    ("windows_automatic_updates/value", r#""off""#),
    ("optional_updates/value", r#""some""#),
    ("restart_policy/value", r#""at_once""#),
    ("notice_minutes/value", "4"),
    ("notice_minutes/value", "1441"),
    ("snooze_minutes/value", "14"),
    ("snooze_limit/value", "21"),
    ("snooze_limit/value", "-1"),
    ("notice_message/value", r#""a\tb""#),
    ("notice_message/value", "7"),
    ("away_sessions/value", r#""sign_out""#),
    ("metered_downloads/value", r#""ask""#),
    ("minimum_free_disk_mb/value", "2047"),
    ("minimum_free_disk_mb/value", "102401"),
    ("licence_terms/value", r#""ask""#),
    ("classifications/updates/value", r#""some""#),
    ("ring_wait_days/critical/value", "22"),
    ("ring_approval/critical/value", r#""vote""#),
    // Any part of any window (`WU-120`).
    ("maintenance_windows/value", r#"[{"days":["holiday"],"length_minutes":60,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":[],"length_minutes":60,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":["sunday","friday"],"length_minutes":60,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday","friday"],"length_minutes":60,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":59,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":1441,"start_minute":0}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":60,"start_minute":1440}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":60,"start_minute":-1}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":60,"start_minute":0,"zone":"UTC"}]"#),
    ("maintenance_windows/value", r#"[{"days":["friday"],"length_minutes":60}]"#),
    (
        "maintenance_windows/value",
        r#"[{"days":["friday"],"length_minutes":60,"start_minute":9},{"days":["friday"],"length_minutes":60,"start_minute":0}]"#,
    ),
    (
        "maintenance_windows/value",
        r#"[{"days":["friday"],"length_minutes":60,"start_minute":0},{"days":["friday"],"length_minutes":60,"start_minute":0}]"#,
    ),
    ("maintenance_windows/value", "{}"),
    // Decisions (`WU-60`, `WU-62`).
    ("update_decisions/kb:5031234/refused/0/value", r#"{"decision":"postpone"}"#),
];

#[test]
fn wu_54_schema_1_0_refuses_what_it_does_not_have_and_a_later_one_keeps_it() {
    for (path, value) in LATER {
        let mut now = document(0);
        let mut later = document(2);
        if path.contains("/refused/0/") {
            for document in [&mut now, &mut later] {
                *member(document, &format!("families/windows_update/settings/{path}")) = parse(value);
            }
        } else {
            set(&mut now, path, value);
            set(&mut later, path, value);
        }
        assert_eq!(decode(&now), Err(PolicyRefusal::Invalid), "{path} = {value}");
        let read = decode(&later).unwrap_or_else(|refusal| panic!("{path} = {value}: {refusal:?}"));
        assert_eq!(read.encode_canonical().expect("encodes"), json::to_canonical(&later), "{path} = {value}");
    }
    // `null` is a value in no version.
    for path in ["ring/value", "enforcement_mode/value", "maintenance_windows/value", "ring_approval/canary/value"] {
        let mut later = document(2);
        set(&mut later, path, "null");
        assert_eq!(decode(&later), Err(PolicyRefusal::Invalid), "{path}");
    }
    // Fifteen windows.
    let window = |start: usize| format!(r#"{{"days":["friday"],"length_minutes":60,"start_minute":{start}}}"#);
    let list = |count: usize| format!("[{}]", (0..count).map(window).collect::<Vec<_>>().join(","));
    let mut most = document(0);
    set(&mut most, "maintenance_windows/value", &list(14));
    assert!(decode(&most).is_ok());
    set(&mut most, "maintenance_windows/value", &list(15));
    assert_eq!(decode(&most), Err(PolicyRefusal::Invalid));
}

/// Replaces the decisions of a document of schema `1.<minor>`.
fn with_decisions(minor: u16, decisions: &str) -> Result<CompiledPolicyDocument, PolicyRefusal> {
    let mut document = document(minor);
    settings_of(&mut document).insert("update_decisions".to_owned(), parse(decisions));
    decode(&document)
}

fn entry(key: &str, value: &str) -> String {
    format!(r#"{{"{key}":{{"value":{value},"source":{}}}}}"#, source("tenant", TENANT, 7))
}

#[test]
fn wu_60_and_wu_62_a_key_has_one_form_and_an_approval_the_limit_that_goes_with_it() {
    let hold = r#"{"decision":"hold"}"#;
    assert!(with_decisions(0, "{}").is_ok());
    for key in ["kb:1", "kb:4294967295", UPDATE] {
        assert!(with_decisions(0, &entry(key, hold)).is_ok(), "{key}");
    }
    let keys = ["kb:0", "kb:01", "kb:4294967296", "kb:", "KB:1", "kb:+1", "title:abc", "", "update:7"];
    for key in keys.into_iter().chain(["update:0A0A0A0A-0a0a-0a0a-0a0a-0a0a0a0a0a0a"]) {
        assert_eq!(with_decisions(0, &entry(key, hold)), Err(PolicyRefusal::Invalid), "{key}");
        assert!(with_decisions(1, &entry(key, hold)).is_ok(), "{key} may be a form of a later version");
    }
    assert_eq!(with_decisions(1, &entry("title:a\\u0007b", hold)), Err(PolicyRefusal::Invalid));
    assert!(with_decisions(1, &entry(&"x".repeat(128), hold)).is_ok());
    assert_eq!(with_decisions(1, &entry(&"x".repeat(129), hold)), Err(PolicyRefusal::Invalid));

    let (revision, date) = (r#""through_revision":200"#, r#""released_through_ms":5"#);
    assert!(with_decisions(0, &entry(UPDATE, &format!(r#"{{"decision":"approve",{revision}}}"#))).is_ok());
    assert!(with_decisions(0, &entry("kb:1", &format!(r#"{{"decision":"approve",{date}}}"#))).is_ok());
    for (key, value) in [
        (UPDATE, r#"{"decision":"approve"}"#.to_owned()),
        (UPDATE, format!(r#"{{"decision":"approve",{date}}}"#)),
        (UPDATE, format!(r#"{{"decision":"approve",{date},{revision}}}"#)),
        (UPDATE, r#"{"decision":"approve","through_revision":2147483648}"#.to_owned()),
        (UPDATE, r#"{"decision":"approve","through_revision":-1}"#.to_owned()),
        (UPDATE, format!(r#"{{"decision":"hold",{revision}}}"#)),
        ("kb:1", r#"{"decision":"approve"}"#.to_owned()),
        ("kb:1", format!(r#"{{"decision":"approve",{revision}}}"#)),
        ("kb:1", format!(r#"{{"decision":"decline",{date}}}"#)),
        ("kb:1", format!("{{{date}}}")),
        ("kb:1", r#""hold""#.to_owned()),
    ] {
        assert_eq!(with_decisions(0, &entry(key, &value)), Err(PolicyRefusal::Invalid), "{key}: {value}");
        // In a later version it is something that this one does not know, and never an approval without its limit.
        let read = with_decisions(1, &entry(key, &value)).expect("kept");
        assert_eq!(family(&read).update_decisions[key].merged.value.as_known(), None, "{key}: {value}");
    }

    let many = |count: usize| {
        let entries =
            (1..=count).map(|n| format!(r#""kb:{n}":{{"value":{hold},"source":{}}}"#, source("tenant", TENANT, 7)));
        format!("{{{}}}", entries.collect::<Vec<_>>().join(","))
    };
    assert!(with_decisions(0, &many(512)).is_ok());
    assert_eq!(with_decisions(9, &many(513)), Err(PolicyRefusal::Invalid));
}

#[test]
fn pr_194_a_decision_names_a_level_that_the_device_has_and_no_policy() {
    let hold = r#"{"decision":"hold"}"#;
    let with = |source: &str| with_decisions(0, &format!(r#"{{"kb:1":{{"value":{hold},"source":{source}}}}}"#));
    let id = Id::from_bytes([7; 16]);
    let ids = format!(r#""decision_id":"{id}","decision_version":1"#);
    assert!(with(&format!(r#"{{"level":"tag","tag_priority":-3,"target":"{TENANT}",{ids}}}"#)).is_ok());
    assert!(with(&source("ring", "critical", 7)).is_ok());
    for wrong in [
        source("builtin", "", 7),
        source("tenant", "", 7),
        source("global", TENANT, 7),
        source("device", TENANT, 7),
        source("ring", "nightly", 7),
        source("tag", TENANT, 7),
        format!(r#"{{"level":"tenant","target":"{TENANT}","decision_id":"{id}"}}"#),
        format!(r#"{{"level":"tenant","target":"{TENANT}","decision_id":"{id}","decision_version":0}}"#),
        format!(r#"{{"level":"tenant","target":"{TENANT}","reason":"because",{ids}}}"#),
        format!(r#"{{"level":"tenant","target":"{TENANT}","policy_id":"{id}","policy_version":1}}"#),
    ] {
        assert_eq!(with(&wrong), Err(PolicyRefusal::Invalid), "{wrong}");
    }
    // One device has one tenant, and a tag has one priority.
    let two = |first: String, second: String| {
        with_decisions(
            0,
            &format!(r#"{{"kb:1":{{"value":{hold},"source":{first}}},"kb:2":{{"value":{hold},"source":{second}}}}}"#),
        )
    };
    let tag = |priority: i32| format!(r#"{{"level":"tag","tag_priority":{priority},"target":"{TENANT}",{ids}}}"#);
    assert!(two(source("tenant", TENANT, 7), source("tenant", TENANT, 8)).is_ok());
    assert!(two(tag(1), tag(1)).is_ok());
    let other_tenant = source("tenant", "03030303-0303-0303-0303-030303030303", 8);
    assert_eq!(two(source("tenant", TENANT, 7), other_tenant), Err(PolicyRefusal::Invalid));
    assert_eq!(two(tag(1), tag(2)), Err(PolicyRefusal::Invalid));
    // That goes for what was refused and for the level that holds a lock, and for the policies of the family.
    let elsewhere = source("tenant", "03030303-0303-0303-0303-030303030303", 8);
    let approve = r#"{"decision":"approve","released_through_ms":5}"#;
    let with_lock = |lock: &str, refused: &str| {
        let (own, device) = (source("tenant", TENANT, 7), source("device", DEVICE, 8));
        with_decisions(
            0,
            &format!(
                r#"{{"kb:1":{{"value":{hold},"source":{device},"lock":{{"value":{hold},"source":{lock}}},"refused":[{{"value":{approve},"source":{refused}}}]}},"kb:2":{{"value":{hold},"source":{own}}}}}"#
            ),
        )
    };
    let (own, site) = (source("tenant", TENANT, 7), source("site", TENANT, 7));
    assert!(with_lock(&own, &site).is_ok());
    assert_eq!(with_lock(&elsewhere, &site), Err(PolicyRefusal::Invalid));
    assert_eq!(with_lock(&source("global", "", 9), &elsewhere), Err(PolicyRefusal::Invalid));
    let with_policy = |tenant: &str| {
        let mut document = document(0);
        let Value::Array(sources) = member(&mut document, "sources") else { panic!("a list") };
        sources.push(parse(&format!(
            r#"{{"family":"windows_update","level":"tenant","target":"{tenant}","policy_id":"{id}","policy_version":1}}"#
        )));
        decode(&document)
    };
    assert!(with_policy(TENANT).is_ok());
    assert_eq!(with_policy("03030303-0303-0303-0303-030303030303"), Err(PolicyRefusal::Invalid));
}

#[test]
fn wu_61_what_stands_behind_an_approval_is_in_order_and_could_speak() {
    let approve = |n: u32| format!(r#"{{"decision":"approve","through_revision":{n}}}"#);
    let hold = || r#"{"decision":"hold"}"#.to_owned();
    let behind = |first: &str, wider: &[(String, String)]| {
        let wider: Vec<String> =
            wider.iter().map(|(value, source)| format!(r#"{{"value":{value},"source":{source}}}"#)).collect();
        let own = source("device", DEVICE, 8);
        with_decisions(
            0,
            &format!(r#"{{"{UPDATE}":{{"value":{first},"source":{own},"otherwise":[{}]}}}}"#, wider.join(",")),
        )
    };
    let (tenant, global) = (|| source("tenant", TENANT, 7), || source("global", "", 9));
    assert!(behind(&approve(5), &[(approve(6), tenant()), (hold(), global())]).is_ok());
    assert!(behind(&approve(5), &[(approve(3), tenant())]).is_ok(), "it is there, though it reaches no further");
    let mut more = document(0);
    set(&mut more, &format!("update_decisions/{UPDATE}/otherwise/0/reason"), "1");
    assert_eq!(decode(&more), Err(PolicyRefusal::Invalid));
    for (first, wider) in [
        (approve(5), vec![]),
        // Not wider, or in the wrong order.
        (approve(5), vec![(hold(), source("device", DEVICE, 8))]),
        (approve(5), vec![(approve(6), global()), (hold(), tenant())]),
        // Never heard.
        (approve(5), vec![(hold(), tenant()), (approve(9), global())]),
        (hold(), vec![(approve(9), tenant())]),
        (approve(5), vec![(r#"{"decision":"approve","released_through_ms":5}"#.to_owned(), tenant())]),
    ] {
        assert_eq!(behind(&first, &wider), Err(PolicyRefusal::Invalid), "{first} {wider:?}");
    }
}

#[test]
fn wu_53_a_policy_that_an_operator_saves_is_read_strictly_and_stored_in_one_form() {
    let text = r#"{
        "enforcement_mode": {"value": "enforce", "locked": true},
        "classifications": {"updates": {"value": "exclude"}},
        "ring_wait_days": {"critical": {"value": 21}},
        "ring_approval": {"canary": {"value": "manual"}},
        "maintenance_windows": {"value": [
            {"days": ["sunday", "friday"], "start_minute": 120, "length_minutes": 180},
            {"days": ["friday"], "start_minute": 60, "length_minutes": 60}
        ]},
        "notice_message": {"value": ""}
    }"#;
    let read = WindowsUpdatePolicyDocument::decode(text.as_bytes()).expect("reads");
    assert_eq!(read.validate(), Ok(()));
    let windows = &read.maintenance_windows.as_ref().expect("set").value;
    assert_eq!(windows.iter().map(MaintenanceWindow::start_minute).collect::<Vec<_>>(), [60, 120], "by their start");
    assert!(windows[1].days().iter().eq([Weekday::Friday, Weekday::Sunday].iter()));
    assert!(read.enforcement_mode.as_ref().expect("set").locked);
    assert_eq!(read.scan_interval_hours, None, "what is not set is left to the wider levels");
    let bytes = read.encode_canonical().expect("encodes");
    assert_eq!(WindowsUpdatePolicyDocument::decode(&bytes), Ok(read.clone()));
    assert_eq!(WindowsUpdatePolicyDocument::decode(b"{}"), Ok(WindowsUpdatePolicyDocument::default()));

    for wrong in [
        // Decisions are rows of their own and no part of a policy (`WU-61`), and the ring is the device's.
        r#"{"update_decisions": {}}"#,
        r#"{"ring": {"value": "canary"}}"#,
        r#"{"a_later_setting": {"value": 1}}"#,
        r#"{"enforcement_mode": {"value": "enforce", "reason": "x"}}"#,
        r#"{"enforcement_mode": {"locked": true}}"#,
        r#"{"enforcement_mode": "enforce"}"#,
        r#"{"classifications": {"unknown": {"value": "include"}}}"#,
        r#"{"classifications": {"firmware": {"value": "include"}}}"#,
        r#"{"ring_wait_days": {"critical": {"value": 22}}}"#,
        r#"{"ring_wait_days": {"nightly": {"value": 1}}}"#,
        r#"{"maintenance_windows": {"value": [{"days": ["friday"], "start_minute": 1, "length_minutes": 60}, {"days": ["friday"], "start_minute": 1, "length_minutes": 60}]}}"#,
        r#"{"maintenance_windows": {"value": [{"days": ["friday", "friday"], "start_minute": 1, "length_minutes": 60}]}}"#,
        r#"{"notice_message": {"value": "a\rb"}}"#,
    ] {
        assert!(WindowsUpdatePolicyDocument::decode(wrong.as_bytes()).is_err(), "{wrong}");
    }
    let long = |n: usize| format!(r#"{{"notice_message": {{"value": "{}"}}}}"#, "x".repeat(n));
    assert!(WindowsUpdatePolicyDocument::decode(long(500).as_bytes()).is_ok());
    assert!(WindowsUpdatePolicyDocument::decode(long(501).as_bytes()).is_err());

    // One that was made in memory is checked by the same rules.
    for wrong in [
        WindowsUpdatePolicyDocument { notice_minutes: Some(ScalarOverride::unlocked(4)), ..read.clone() },
        WindowsUpdatePolicyDocument {
            classifications: BTreeMap::from([(
                ownrmm_proto::patch::Classification::Unknown,
                ScalarOverride::unlocked(Inclusion::Include),
            )]),
            ..read.clone()
        },
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(windows.iter().rev().cloned().collect())),
            ..read.clone()
        },
    ] {
        assert!(wrong.validate().is_err() && wrong.encode_canonical().is_err());
    }
}

#[test]
fn wu_60_keys_are_written_as_they_are_read() {
    for key in ["kb:5031234", UPDATE] {
        assert_eq!(UpdateKey::parse(key).expect("a key").to_string(), key);
    }
}

#[test]
fn pr_194_the_committed_fuzz_seeds_are_these_documents() {
    let source_seed: &[u8] = include_bytes!("../fuzz/seeds/policy-source-windows-update.json");
    let read = WindowsUpdatePolicyDocument::decode(source_seed).expect("reads");
    assert_eq!(read.encode_canonical().as_deref(), Ok(source_seed));
    let compiled_seed: &[u8] = include_bytes!("../fuzz/seeds/policy-compiled-windows-update-v1-2.json");
    let mut later = document(2);
    settings_of(&mut later).insert("a_later_setting".to_owned(), Value::Int(1));
    set(&mut later, "maintenance_windows/value", r#"[{"days":["holiday"],"length_minutes":60,"start_minute":0}]"#);
    set(&mut later, "update_decisions/kb:5031234/value", r#"{"decision":"postpone"}"#);
    assert_eq!(json::to_canonical(&later), compiled_seed);
    assert!(decode(&later).is_ok());
}
