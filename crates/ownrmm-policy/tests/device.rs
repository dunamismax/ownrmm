//! One device's whole policy and the room it takes (`MT-186`, `WU-126`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::BTreeMap;

use ownrmm_policy::{
    CompileError, DecisionLayer, DefenderBuiltins, DefenderCompileInput, DefenderLayer, DeviceInput, Room,
    SAVED_POLICY_BYTES, SharedPolicy, TENANT_KEYS_PER_DEVICE, UpdatePolicyWarning, WindowsUpdateInput,
    WindowsUpdateLayer,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::policy::*;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn decided(level: PolicyLevel, key: u32) -> DecisionLayer {
    let target = match level {
        PolicyLevel::Tenant => Some(id(2).as_str().to_owned()),
        PolicyLevel::Device => Some(id(1).as_str().to_owned()),
        _ => None,
    };
    DecisionLayer {
        key: UpdateKey::Kb(key),
        source: DecisionSource { level, target, tag_priority: None, decision_id: id(7), decision_version: 1 },
        decision: ScalarOverride { value: UpdateDecision::Hold, locked: false },
    }
}

fn input(decisions: Vec<DecisionLayer>) -> DeviceInput {
    let updates = WindowsUpdateInput { ring: DeviceRing::Standard, layers: Vec::new(), decisions };
    DeviceInput { defender: DefenderCompileInput::new(id(1)), updates }
}

fn excluding(name: &str, paths: usize) -> DefenderLayer {
    let values: Vec<_> = (0..paths).map(|n| format!(r#""C:\\{name}\\{n}""#)).collect();
    let text = format!(r#"{{"exclusion_paths":{{"values":[{}],"locked":false}}}}"#, values.join(","));
    DefenderLayer::device(&id(1), id(9), 1, DefenderPolicyDocument::decode(text.as_bytes()).expect("a policy"))
}

fn listing(families: &[&str]) -> BTreeMap<String, u16> {
    families.iter().map(|family| ((*family).to_owned(), 1)).collect()
}

const BOTH: [&str; 2] = [DEFENDER_FAMILY, WINDOWS_UPDATE_FAMILY];

#[test]
fn wu_126_only_what_makes_a_bound_worse_is_refused_and_each_is_judged_for_itself() {
    let (keys, bytes) = (TENANT_KEYS_PER_DEVICE, SAVED_POLICY_BYTES);
    assert_eq!((keys, bytes), (256, 196_608));
    // With the 128 decisions of the `global` level, 512 bytes for each, a device stays below what no policy may pass.
    assert!(keys + 128 <= MAX_UPDATE_DECISIONS && bytes + 128 * 512 <= 262_144);
    let refuses = |before: (usize, usize), after: (usize, usize)| {
        let room = |(tenant_keys, bytes)| Room { tenant_keys, bytes };
        room(before).is_overrun_by(room(after))
    };
    assert!(!refuses((0, 0), (keys, bytes)), "both bounds are allowed");
    assert!(refuses((0, 0), (keys + 1, 0)) && refuses((0, 0), (0, bytes + 1)));
    assert!(refuses((keys, bytes), (keys + 1, 0)), "less of the one makes no room for the other");
    assert!(refuses((keys + 1, bytes + 1), (keys, bytes + 2)));
    assert!(!refuses((keys + 1, bytes + 1), (keys + 1, bytes + 1)), "what was so already is no reason");
    assert!(!refuses((keys + 9, bytes + 9), (keys + 8, bytes + 8)), "nor is what gets better");
}

#[test]
fn wu_126_the_room_is_that_of_the_whole_policy_as_if_the_agent_took_every_family() {
    let builtins = DefenderBuiltins::v1();
    let room = |input: &DeviceInput| input.room(&builtins).expect("measured");
    // A key that two levels of the tenant decide about counts once, and one of all tenants does not.
    let decisions = vec![
        decided(PolicyLevel::Tenant, 1),
        decided(PolicyLevel::Device, 1),
        decided(PolicyLevel::Tenant, 2),
        decided(PolicyLevel::Global, 3),
    ];
    let some = input(decisions);
    let whole = some.compile(&listing(&BOTH), &builtins).expect("compiles");
    assert_eq!(room(&some), Room { tenant_keys: 2, bytes: whole.canonical_bytes.len() });
    // More than fits in a policy is still measured.
    let approved = |level, key| {
        let value = UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(1_797_000_000_000));
        DecisionLayer { decision: ScalarOverride { value, locked: false }, ..decided(level, key) }
    };
    let levels = [PolicyLevel::Global, PolicyLevel::Tenant, PolicyLevel::Device];
    let large = input((1..=512).flat_map(|key| levels.map(|level| approved(level, key))).collect());
    assert!(matches!(large.compile(&listing(&BOTH), &builtins), Err(CompileError::DocumentTooLarge { .. })));
    let Room { tenant_keys, bytes } = room(&large);
    assert!(tenant_keys == 512 && bytes > 262_144 && bytes < usize::MAX, "{tenant_keys} {bytes}");
    // So is what no compiler takes, a set of Defender past its limit or 513 decisions, and what repairs it is smaller.
    let global = ProvenanceSource::global(id(10), 1);
    let excluded = |own: usize| {
        let mut input = some.clone();
        let global = DefenderLayer { source: global.clone(), ..excluding("All", 40) };
        input.defender.layers = vec![excluding("Own", own), global];
        input
    };
    let (full, repaired) = (excluded(25), excluded(24));
    assert!(matches!(full.compile(&listing(&BOTH), &builtins), Err(CompileError::SetLimitExceeded { .. })));
    let whole = repaired.compile(&listing(&BOTH), &builtins).expect("compiles").canonical_bytes.len();
    assert_eq!(room(&repaired).bytes, whole);
    assert!(room(&full).bytes > whole);
    let many = |count| input((1..=count).map(|key| decided(PolicyLevel::Global, key)).collect());
    assert!(many(513).compile(&listing(&BOTH), &builtins).is_err());
    assert!(room(&many(513)).bytes > room(&many(512)).bytes);
    assert_eq!(room(&many(513)).tenant_keys, 0);
}

#[test]
fn mt_186_an_operator_is_shown_what_the_agent_takes_and_defender_always() {
    let builtins = DefenderBuiltins::v1();
    let some = input(vec![decided(PolicyLevel::Tenant, 1)]);
    let families = |compiled: Result<ownrmm_policy::CompiledPolicy, CompileError>| {
        compiled.expect("compiles").document.families.into_keys().collect::<Vec<_>>()
    };
    assert_eq!(families(some.compile_to_show(&listing(&[]), &builtins)), [DEFENDER_FAMILY]);
    assert_eq!(families(some.compile_to_show(&listing(&BOTH), &builtins)), BOTH);
    let many = input((1..=513).map(|key| decided(PolicyLevel::Global, key)).collect());
    assert_eq!(families(many.compile_to_show(&listing(&[DEFENDER_FAMILY]), &builtins)), [DEFENDER_FAMILY]);
    assert!(many.compile_to_show(&listing(&BOTH), &builtins).is_err());
}

#[test]
fn wu_119_a_warning_is_about_the_policies_of_every_level_and_no_decision_hides_it() {
    let set = |text: &str| WindowsUpdatePolicyDocument::decode(text.as_bytes()).expect("a policy");
    let mut some = input((1..=600).map(|key| decided(PolicyLevel::Global, key)).collect());
    assert_eq!(some.warnings().expect("compiles"), []);
    let enforce = set(r#"{"enforcement_mode":{"value":"enforce","locked":false}}"#);
    some.updates.layers.push(WindowsUpdateLayer::tenant(&id(2), id(20), 1, enforce));
    assert_eq!(some.warnings().expect("compiles"), [UpdatePolicyWarning::NoWindow]);
    let calm = set(r#"{"enforcement_mode":{"value":"observe","locked":false}}"#);
    some.updates.layers.push(WindowsUpdateLayer::device(&id(1), id(21), 1, calm));
    assert_eq!(some.warnings().expect("compiles"), [], "the device has it differently");
}

#[test]
fn mt_186_what_was_compiled_for_one_device_becomes_that_of_another_in_the_same_place() {
    let builtins = DefenderBuiltins::v1();
    let mut some = input(vec![decided(PolicyLevel::Tenant, 1)]);
    let of = |device: u8, some: &DeviceInput| {
        let mut other = some.clone();
        other.defender.device_id = id(device);
        other.compile(&listing(&BOTH), &builtins).expect("compiles")
    };
    let (own, folded) = (of(1, &some), of(8, &some));
    let shared = SharedPolicy::of(&own).expect("it names its device once");
    assert_eq!(shared.for_device(&id(8)), (folded.canonical_bytes, folded.sha256));
    assert_eq!(shared.for_device(&id(1)), (own.canonical_bytes, own.sha256));
    // A decision for this one device names it, and so does a text that somebody wrote: neither is another device's.
    let text = format!(r#"{{"notice_message":{{"value":"{}","locked":false}}}}"#, id(1).as_str());
    let written = WindowsUpdatePolicyDocument::decode(text.as_bytes()).expect("a policy");
    let mut noted = some.clone();
    noted.updates.layers.push(WindowsUpdateLayer::tenant(&id(2), id(20), 1, written));
    some.updates.decisions.push(decided(PolicyLevel::Device, 2));
    for input in [some, noted] {
        assert_eq!(SharedPolicy::of(&of(1, &input)), None);
    }
}
