//! What the server judges when somebody changes the family `windows_update` (`docs/spec/patching.md`, `WU-96`, `WU-121`,
//! `WU-122`, `WU-127`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use ownrmm_policy::{
    CompileError, DecisionEffect, DecisionLayer, LimitReports, OuterEffect, WindowsUpdateLayer, approval_limits,
    changes_patching, effect_of_deciding, effect_of_withdrawing, global_changes_patching,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::{
    Classification, EvidenceKind, KbNumbers, OfferedUpdate, PatchDecision, ReleaseEvidence, SourceKind, UpdateIdentity,
};
use ownrmm_proto::policy::*;

const NOW: u64 = 1_797_000_000_000;
const DAY: u64 = 86_400_000;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

/// The levels from the widest to the narrowest, two tags among them.
fn place(n: usize) -> (PolicyLevel, Option<String>, Option<i32>) {
    let text = |n: u8| Some(id(n).as_str().to_owned());
    [
        (PolicyLevel::Global, None, None),
        (PolicyLevel::Tenant, text(2), None),
        (PolicyLevel::Site, text(3), None),
        (PolicyLevel::Ring, Some("standard".to_owned()), None),
        (PolicyLevel::Tag, text(4), Some(-20)),
        (PolicyLevel::Tag, text(5), Some(10)),
        (PolicyLevel::Device, text(1), None),
    ][n]
        .clone()
}

fn document(mode: Option<(EnforcementMode, bool)>) -> WindowsUpdatePolicyDocument {
    WindowsUpdatePolicyDocument {
        enforcement_mode: mode.map(|(value, locked)| ScalarOverride { value, locked }),
        ..WindowsUpdatePolicyDocument::default()
    }
}

fn policy(at: usize, mode: EnforcementMode, locked: bool) -> WindowsUpdateLayer {
    let (level, target, tag_priority) = place(at);
    let policy_id = Some(id(50 + u8::try_from(at).expect("small")));
    WindowsUpdateLayer {
        source: ProvenanceSource { level, target, tag_priority, policy_id, policy_version: 1 },
        document: document(Some((mode, locked))),
    }
}

#[test]
fn wu_127_a_change_that_begins_or_stops_patching_is_found_also_under_a_lock() {
    use EnforcementMode::{Enforce, Observe};
    let changes = |before: &[WindowsUpdateLayer], after: &[WindowsUpdateLayer]| {
        let there = changes_patching(&id(1), before, after).expect("compiles");
        assert_eq!(there, changes_patching(&id(1), after, before).expect("compiles"), "in either direction");
        there
    };
    assert!(!changes(&[], &[]));
    for at in 0..7 {
        assert!(changes(&[], &[policy(at, Enforce, false)]), "level {at}");
        // The built-in value from another level does the same (`WU-127`).
        assert!(!changes(&[], &[policy(at, Observe, false)]), "level {at}");
    }
    // The same value from another level.
    assert!(!changes(&[policy(4, Enforce, false)], &[policy(1, Enforce, false)]));
    // What a lock hides today goes live when the lock goes.
    let locked = [policy(1, Observe, true)];
    let parked = [policy(1, Observe, true), policy(6, Enforce, false)];
    assert!(changes(&locked, &parked));
    // The lock alone: the enforced value changes, though every value stays.
    let free = [policy(1, Observe, false), policy(6, Enforce, false)];
    assert!(changes(&free, &parked));
    // A lock that hides nothing.
    assert!(!changes(&[policy(1, Enforce, false)], &[policy(1, Enforce, true)]));
    // Another setting is none of this.
    let mut other = policy(1, Enforce, false);
    other.document.scan_interval_hours = Some(ScalarOverride { value: 4, locked: true });
    assert!(!changes(&[policy(1, Enforce, false)], &[other]));
    assert_eq!(
        changes_patching(&id(1), &[], &[policy(1, Enforce, false), policy(1, Enforce, false)]),
        Err(CompileError::DuplicateLevel(PolicyLevel::Tenant))
    );
}

#[test]
fn wu_127_every_change_of_the_global_entry_counts() {
    use EnforcementMode::{Enforce, Observe};
    let all = [None, Some((Observe, false)), Some((Observe, true)), Some((Enforce, false)), Some((Enforce, true))];
    for (n, before) in all.iter().enumerate() {
        for (m, after) in all.iter().enumerate() {
            assert_eq!(global_changes_patching(Some(&document(*before)), Some(&document(*after))), n != m);
        }
    }
    assert!(!global_changes_patching(None, Some(&document(None))), "no document says what an empty one says");
    let other = WindowsUpdatePolicyDocument {
        snooze_limit: Some(ScalarOverride { value: 1, locked: true }),
        ..WindowsUpdatePolicyDocument::default()
    };
    assert!(!global_changes_patching(None, Some(&other)));
}

fn offered(n: u8, revision: u32, kb: u32, evidence: Option<(EvidenceKind, u64)>) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(id(n), revision).expect("an identity"),
        kbs: KbNumbers { numbers: vec![kb], truncated: false },
        title: String::new(),
        classification: Classification::SecurityUpdates,
        severity: None,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: None,
        evidence: evidence.map(|(kind, at_ms)| ReleaseEvidence { kind, at_ms }),
        evidence_changed: false,
        supersedes: Vec::new(),
        decision: PatchDecision::Excluded,
        eligible_at_ms: None,
        attention: None,
    }
}

#[test]
fn wu_121_wu_122_an_approval_can_reach_what_devices_report_and_says_how_many_do() {
    use ApprovalLimit::{ReleasedThroughMs, ThroughRevision};
    use EvidenceKind::{Published, ServerDeployed};
    use SourceKind::{Other, WindowsUpdate, Wsus};
    let kb = UpdateKey::Kb(5);
    let limits = |key: &UpdateKey, devices: &[(Vec<OfferedUpdate>, SourceKind)]| -> Vec<(ApprovalLimit, u64, u64)> {
        let devices = devices.iter().map(|(offered, source)| (offered.as_slice(), *source));
        let reports = approval_limits(key, devices, NOW).into_iter();
        reports.map(|(limit, LimitReports { devices, from_wsus })| (limit, devices, from_wsus)).collect()
    };
    let from = |at_ms| offered(1, 200, 5, Some((Published, at_ms)));
    assert_eq!(limits(&kb, &[]), [], "Q-187");
    // One machine that names today stands alone beside the others, and none of its own twice.
    let site = [
        (vec![from(NOW - 9 * DAY)], WindowsUpdate),
        (vec![from(NOW - 9 * DAY), offered(1, 201, 5, Some((Published, NOW - 9 * DAY)))], WindowsUpdate),
        (vec![from(NOW)], WindowsUpdate),
    ];
    assert_eq!(limits(&kb, &site), [(ReleasedThroughMs(NOW - 9 * DAY), 2, 0), (ReleasedThroughMs(NOW), 1, 0)]);
    // Another number, no evidence, evidence that its source cannot give, and dates that cannot be.
    let others = [
        (vec![offered(1, 200, 6, Some((Published, NOW - DAY))), offered(1, 200, 5, None)], WindowsUpdate),
        (vec![from(NOW - DAY)], Wsus),
        (vec![from(NOW - DAY)], Other),
        (vec![from(NOW + 300_001), from(NOW + 1), from(0)], WindowsUpdate),
    ];
    assert_eq!(limits(&kb, &others), []);
    let deployed = (vec![offered(1, 200, 5, Some((ServerDeployed, NOW - 2 * DAY)))], Wsus);
    assert_eq!(limits(&kb, &[deployed]), [(ReleasedThroughMs(NOW - 2 * DAY), 1, 1)]);

    let revision = |n, revision| offered(n, revision, 5, None);
    let site = [
        (vec![revision(1, 199), revision(1, 201)], Other),
        (vec![revision(1, 201), revision(2, 900)], Other),
        (vec![revision(1, i32::MAX.unsigned_abs())], Other),
    ];
    let expected =
        [(ThroughRevision(199), 1, 0), (ThroughRevision(201), 2, 0), (ThroughRevision(i32::MAX.unsigned_abs()), 1, 0)];
    assert_eq!(limits(&UpdateKey::Update(id(1)), &site), expected);
    assert_eq!(limits(&UpdateKey::Update(id(3)), &site), [], "Q-188");
}

fn decided(at: usize, value: UpdateDecision, locked: bool) -> DecisionLayer {
    let (level, target, tag_priority) = place(at);
    let decision_id = id(100 + u8::try_from(at).expect("small"));
    DecisionLayer {
        key: UpdateKey::Kb(5),
        source: DecisionSource { level, target, tag_priority, decision_id, decision_version: 1 },
        decision: ScalarOverride { value, locked },
    }
}

#[test]
fn wu_96_a_decision_is_compared_with_what_the_wider_levels_say_together() {
    use OuterEffect::{Narrows, Same, Widens};
    use UpdateDecision::{Decline, Hold};
    let approve = |at_ms| UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(at_ms));
    let effect = |wider: &[DecisionLayer], own: Option<DecisionLayer>| {
        let own = own.expect("a decision");
        let DecisionEffect { outer, refused_by } = effect_of_deciding(&wider.iter().collect::<Vec<_>>(), &own);
        (outer, refused_by)
    };
    assert_eq!(effect(&[], Some(decided(1, Hold, true))), (None, None), "nothing wider says anything");
    let approved = [decided(1, approve(5), false)];
    let held = [decided(1, Hold, false)];
    assert_eq!(effect(&approved, Some(decided(6, Hold, false))), (Some(Narrows), None));
    assert_eq!(effect(&held, Some(decided(6, approve(5), false))), (Some(Widens), None));
    assert_eq!(effect(&held, Some(decided(6, Decline, false))), (Some(Same), None));
    assert_eq!(effect(&approved, Some(decided(6, approve(6), false))), (Some(Widens), None));
    assert_eq!(effect(&approved, Some(decided(6, approve(4), false))), (Some(Same), None));
    // The narrowest of the wider ones speaks, in whatever order they come.
    let two = [decided(2, approve(5), false), decided(0, Hold, false)];
    assert_eq!(effect(&two, Some(decided(6, Hold, false))), (Some(Narrows), None));
    // An approval behind the first of the wider ones counts too: here the tenant already lets everything up to 5 install.
    let behind = [decided(1, approve(5), false), decided(2, approve(4), false)];
    assert_eq!(effect(&behind, Some(decided(6, approve(5), false))), (Some(Same), None));
    assert_eq!(effect(&behind, Some(decided(6, approve(6), false))), (Some(Widens), None));
    // The tag with the higher priority speaks, whichever comes first.
    for tags in [[(4, Hold), (5, approve(5))], [(5, approve(5)), (4, Hold)]] {
        let tags = tags.map(|(at, value)| decided(at, value, false));
        assert_eq!(effect(&tags, Some(decided(6, Hold, false))), (Some(Narrows), None));
    }
    // A lock voids what differs from it, and what agrees with it stands.
    let locked = [decided(0, Hold, true), decided(1, approve(5), false)];
    assert_eq!(effect(&locked, Some(decided(6, approve(9), true))), (Some(Same), Some(PolicyLevel::Global)));
    assert_eq!(effect(&locked, Some(decided(6, Decline, false))), (Some(Same), Some(PolicyLevel::Global)));
    assert_eq!(effect(&locked, Some(decided(6, Hold, false))), (Some(Same), None));

    // A withdrawal is compared with what counted until then.
    let withdrawn = |wider: &[DecisionLayer], own: DecisionLayer| {
        let effect = effect_of_withdrawing(&wider.iter().collect::<Vec<_>>(), &own);
        assert_eq!(effect.refused_by, None, "a withdrawal is never void");
        effect.outer
    };
    assert_eq!(withdrawn(&approved, decided(6, Hold, false)), Some(Widens));
    assert_eq!(withdrawn(&held, decided(6, approve(5), false)), Some(Narrows));
    assert_eq!(withdrawn(&held, decided(6, Decline, false)), Some(Same));
    assert_eq!(withdrawn(&locked, decided(6, approve(9), true)), Some(Same), "it said nothing under the lock");
    assert_eq!(withdrawn(&[], decided(6, Hold, false)), None);
    // Between two approvals: what reached further is gone, and what reached less far had changed nothing.
    assert_eq!(withdrawn(&approved, decided(6, approve(6), false)), Some(Narrows));
    assert_eq!(withdrawn(&approved, decided(6, approve(4), false)), Some(Same));
    assert_eq!([Widens, Narrows, Same].map(OuterEffect::as_str), ["widens", "narrows", "same"]);
}
