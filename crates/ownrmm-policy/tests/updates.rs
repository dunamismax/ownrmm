//! Which Windows update may install: the cascade of `windows_update`, the cautious reading of what is not known, and the
//! decision for each update (`docs/spec/patching.md`, `WU-48` to `WU-64`, `WU-92`, `WU-119`, `WU-126`; `PR-194`).

#![expect(clippy::expect_used, reason = "test helpers unwrap deterministic fixtures")]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::{
    Cause, CompileError, Decided, DecisionLayer, DefenderBuiltins, DefenderCompileInput, Evidence, FoldMode,
    NameVerdict, Offer, RequestFacts, RingRule, UpdatePolicyWarning, UpdateSettings, WindowsUpdateInput,
    WindowsUpdateLayer, compile_defender, compile_families, compile_windows_update, decide, judge_names,
    update_policy_warnings,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::install::InstallReason;
use ownrmm_proto::json::Value;
use ownrmm_proto::patch::{
    AttentionReason, Classification, EvidenceKind, KbNumbers, OfferedUpdate, PatchDecision, ReleaseEvidence,
    SourceKind, UpdateIdentity, UpdateManager,
};
use ownrmm_proto::policy::*;

const DAY: u64 = 86_400_000;
const RELEASED: u64 = 1_796_688_000_000;
const KB: u32 = 5_031_234;
const SOURCE: SourceKind = SourceKind::WindowsUpdate;

fn id(n: u8) -> Id {
    Id::from_bytes([n; 16])
}

fn device() -> Id {
    id(1)
}

/// Every level that an operator can use, from the widest to the narrowest, for one device in the ring `standard`.
fn places() -> Vec<(PolicyLevel, Option<String>, Option<i32>)> {
    let text = |n: u8| Some(id(n).as_str().to_owned());
    vec![
        (PolicyLevel::Global, None, None),
        (PolicyLevel::Tenant, text(2), None),
        (PolicyLevel::Site, text(3), None),
        (PolicyLevel::Ring, Some("standard".to_owned()), None),
        (PolicyLevel::Tag, text(4), Some(-20)),
        (PolicyLevel::Tag, text(5), Some(10)),
        (PolicyLevel::Device, Some(device().as_str().to_owned()), None),
    ]
}

/// A decision at one of [`places`].
fn made(place: usize, key: UpdateKey, value: UpdateDecision, locked: bool) -> DecisionLayer {
    let (level, target, tag_priority) = places().into_iter().nth(place).expect("a place");
    let decision_id = id(100 + u8::try_from(place).expect("small"));
    let source = DecisionSource { level, target, tag_priority, decision_id, decision_version: 1 };
    DecisionLayer { key, source, decision: ScalarOverride { value, locked } }
}

fn layer(place: usize, document: WindowsUpdatePolicyDocument) -> WindowsUpdateLayer {
    let (level, target, tag_priority) = places().into_iter().nth(place).expect("a place");
    let policy_id = Some(id(50 + u8::try_from(place).expect("small")));
    WindowsUpdateLayer {
        source: ProvenanceSource { level, tag_priority, target, policy_id, policy_version: 1 },
        document,
    }
}

fn input(ring: DeviceRing, layers: Vec<WindowsUpdateLayer>, decisions: Vec<DecisionLayer>) -> WindowsUpdateInput {
    WindowsUpdateInput { ring, layers, decisions }
}

fn compiled(input: &WindowsUpdateInput) -> Box<CompiledWindowsUpdateSettings> {
    compile_windows_update(&device(), input, FoldMode::EnforceLocks).expect("compiles").0
}

fn settings(ring: DeviceRing, layers: Vec<WindowsUpdateLayer>, decisions: Vec<DecisionLayer>) -> UpdateSettings {
    // The ring `standard` is what `places` names, so another ring leaves that level out.
    UpdateSettings::of(Some(&compiled(&input(ring, layers, decisions))))
}

fn standard(decisions: Vec<DecisionLayer>) -> UpdateSettings {
    settings(DeviceRing::Standard, Vec::new(), decisions)
}

const fn through(revision: u32) -> UpdateDecision {
    UpdateDecision::Approve(ApprovalLimit::ThroughRevision(revision))
}

const fn released_through(at_ms: u64) -> UpdateDecision {
    UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(at_ms))
}

/// A security update with a KB number, released at [`RELEASED`].
fn update(n: u8, revision: u32) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(id(n), revision).expect("an identity"),
        kbs: KbNumbers { numbers: vec![KB], truncated: false },
        title: "2026-12 Cumulative Update".to_owned(),
        classification: Classification::SecurityUpdates,
        severity: None,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: None,
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: RELEASED }),
        evidence_changed: false,
        supersedes: Vec::new(),
        decision: PatchDecision::Excluded,
        eligible_at_ms: None,
        attention: None,
    }
}

/// What a machine knows beside its offer.
#[derive(Default)]
struct Known {
    replaces: BTreeMap<Id, BTreeSet<Id>>,
    verified: BTreeSet<Id>,
    unsettled: BTreeSet<Id>,
}

fn decide_all(
    settings: &UpdateSettings,
    updates: &[OfferedUpdate],
    known: &Known,
    now_ms: Option<u64>,
) -> BTreeMap<UpdateIdentity, Decided> {
    let offered: Vec<Offer<'_>> = updates.iter().map(|update| Offer { update, unreadable: false }).collect();
    let Known { replaces, verified, unsettled } = known;
    let evidence = Evidence { offered: &offered, source: SOURCE, replaces, verified, unsettled, now_ms };
    decide(settings, &evidence)
}

fn one(settings: &UpdateSettings, update: &OfferedUpdate, now_ms: Option<u64>) -> Decided {
    let updates = std::slice::from_ref(update);
    decide_all(settings, updates, &Known::default(), now_ms).remove(&update.identity).expect("decided")
}

fn decision(settings: &UpdateSettings, update: &OfferedUpdate, now_ms: u64) -> PatchDecision {
    one(settings, update, Some(now_ms)).decision
}

// ---------------------------------------------------------------------------------------------------------
// Rings and evidence (WU-48, WU-49, WU-53, WU-55, WU-56)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_56_each_ring_waits_from_the_release_date_to_the_millisecond() {
    for (ring, days) in [(DeviceRing::Canary, 0), (DeviceRing::Standard, 7), (DeviceRing::Critical, 14)] {
        let settings = settings(ring, Vec::new(), Vec::new());
        assert_eq!(settings.ring, RingRule::After(days));
        let ends = RELEASED + days * DAY;
        let early = one(&settings, &update(1, 200), Some(ends - 1));
        assert_eq!((early.decision, early.eligible_at_ms), (PatchDecision::Waiting, Some(ends)), "{ring:?}");
        let there = one(&settings, &update(1, 200), Some(ends));
        assert_eq!((there.decision, there.eligible_at_ms), (PatchDecision::Eligible, None), "{ring:?}");
        assert_eq!(there.cause, Cause::Setting("ring_wait_days"));
        // Without a certain time nothing is eligible, and the end of the wait is known all the same.
        let uncertain = one(&settings, &update(1, 200), None);
        assert_eq!((uncertain.decision, uncertain.eligible_at_ms), (PatchDecision::Waiting, Some(ends)));
    }
}

#[test]
fn wu_53_a_ring_can_wait_for_a_person_and_another_ring_does_not_care() {
    let manual = WindowsUpdatePolicyDocument {
        ring_approval: BTreeMap::from([(DeviceRing::Critical, ScalarOverride::unlocked(RingApproval::Manual))]),
        ring_wait_days: BTreeMap::from([(DeviceRing::Standard, ScalarOverride::unlocked(21))]),
        ..WindowsUpdatePolicyDocument::default()
    };
    let late = RELEASED + 60 * DAY;
    let critical = settings(DeviceRing::Critical, vec![layer(1, manual.clone())], Vec::new());
    let waits = one(&critical, &update(1, 200), Some(late));
    assert_eq!((waits.decision, waits.cause), (PatchDecision::AwaitingApproval, Cause::Setting("ring_approval")));
    let approved = [made(1, UpdateKey::Update(id(1)), through(200), false)];
    let critical = settings(DeviceRing::Critical, vec![layer(1, manual.clone())], approved.to_vec());
    assert_eq!(decision(&critical, &update(1, 200), RELEASED), PatchDecision::Eligible);
    let standard = settings(DeviceRing::Standard, vec![layer(1, manual)], Vec::new());
    assert_eq!(standard.ring, RingRule::After(21));
}

#[test]
fn wu_49_an_update_without_a_believable_release_date_waits_for_an_approval_by_name() {
    let settings = standard(Vec::new());
    let now = RELEASED + 30 * DAY;
    let dated = |at_ms: Option<u64>| OfferedUpdate {
        evidence: at_ms.map(|at_ms| ReleaseEvidence { kind: EvidenceKind::Published, at_ms }),
        ..update(1, 200)
    };
    // None, before Windows 10 was released, and a day ahead.
    for at_ms in [None, Some(0), Some(1_438_127_999_999), Some(now + DAY), Some(now + 300_001)] {
        let decided = one(&settings, &dated(at_ms), Some(now));
        assert_eq!((decided.decision, decided.cause), (PatchDecision::ReleaseUnknown, Cause::NoEvidence), "{at_ms:?}");
    }
    assert_eq!(decision(&settings, &dated(Some(1_438_128_000_000)), now), PatchDecision::Eligible);
    assert_eq!(decision(&settings, &dated(Some(now + 300_000)), now), PatchDecision::Waiting);
    // What a WSUS server says is good for the wait, if that is where the scan asked. Another source gives no date.
    let (published, deployed) = (EvidenceKind::Published, EvidenceKind::ServerDeployed);
    for (source, kind, expected) in [
        (SourceKind::MicrosoftUpdate, published, PatchDecision::Eligible),
        (SourceKind::Wsus, deployed, PatchDecision::Eligible),
        (SourceKind::Wsus, published, PatchDecision::ReleaseUnknown),
        (SourceKind::WindowsUpdate, deployed, PatchDecision::ReleaseUnknown),
        (SourceKind::Other, published, PatchDecision::ReleaseUnknown),
        (SourceKind::Unknown, deployed, PatchDecision::ReleaseUnknown),
    ] {
        let update = OfferedUpdate { evidence: Some(ReleaseEvidence { kind, at_ms: RELEASED }), ..update(1, 200) };
        let offered = [Offer { update: &update, unreadable: false }];
        let Known { replaces, verified, unsettled } = &Known::default();
        let evidence = Evidence { offered: &offered, source, replaces, verified, unsettled, now_ms: Some(now) };
        assert_eq!(decide(&settings, &evidence)[&update.identity].decision, expected, "{source:?} {kind:?}");
    }
    // An approval by KB is one for a date, and does not help. One by identity does.
    let by_kb = standard(vec![made(1, UpdateKey::Kb(KB), released_through(now), false)]);
    assert_eq!(decision(&by_kb, &dated(None), now), PatchDecision::ReleaseUnknown);
    assert_eq!(decision(&by_kb, &dated(Some(now + DAY)), now), PatchDecision::ReleaseUnknown);
    let by_name = standard(vec![made(1, UpdateKey::Update(id(1)), through(200), false)]);
    assert_eq!(decision(&by_name, &dated(None), now), PatchDecision::Eligible);
}

#[test]
fn wu_6_a_new_revision_during_the_wait_has_a_wait_of_its_own() {
    let settings = standard(Vec::new());
    let now = RELEASED + 7 * DAY;
    let mut newer = update(1, 201);
    newer.evidence = Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: RELEASED + 5 * DAY });
    let decided = decide_all(&settings, &[update(1, 200), newer.clone()], &Known::default(), Some(now));
    assert_eq!(decided[&update(1, 200).identity].decision, PatchDecision::Eligible);
    let waits = &decided[&newer.identity];
    assert_eq!((waits.decision, waits.eligible_at_ms), (PatchDecision::Waiting, Some(RELEASED + 12 * DAY)));
}

// ---------------------------------------------------------------------------------------------------------
// Each line of WU-63
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_63_the_first_line_that_applies_decides() {
    let now = Some(RELEASED + 30 * DAY);
    let everything = vec![
        made(1, UpdateKey::Update(id(1)), through(1_000), false),
        made(1, UpdateKey::Kb(KB), released_through(RELEASED), false),
    ];
    let settings = standard(everything);
    let changed = |change: fn(&mut OfferedUpdate)| {
        let mut update = update(1, 200);
        change(&mut update);
        one(&settings, &update, now)
    };
    // 1 and 2: no approval reaches these.
    for change in [
        (|u| u.beta = true) as fn(&mut OfferedUpdate),
        |u| u.classification = Classification::Upgrades,
        |u| {
            u.beta = true;
            u.kbs.truncated = true;
        },
    ] {
        let decided = changed(change);
        assert_eq!((decided.decision, &decided.cause), (PatchDecision::Excluded, &Cause::NeverInstalled));
        assert!(!decided.may_be_asked_for());
    }
    let unknown = changed(|u| u.classification = Classification::Unknown);
    assert_eq!((unknown.decision, &unknown.cause), (PatchDecision::Excluded, &Cause::UnknownClassification));
    assert!(!unknown.may_be_asked_for());
    // 3: what could not be read.
    let truncated = changed(|u| u.kbs.truncated = true);
    assert_eq!((truncated.decision, &truncated.cause), (PatchDecision::Held, &Cause::Unreadable));
    assert!(!truncated.may_be_asked_for());
    let update_one = update(1, 200);
    let unread = [Offer { update: &update_one, unreadable: true }];
    let Known { replaces, verified, unsettled } = &Known::default();
    let evidence = Evidence { offered: &unread, source: SOURCE, replaces, verified, unsettled, now_ms: now };
    assert_eq!(decide(&settings, &evidence)[&update_one.identity].decision, PatchDecision::Held);
    // 7: an approval reaches an excluded kind and an optional update.
    assert_eq!(changed(|_| ()).decision, PatchDecision::Eligible);
    assert_eq!(changed(|u| u.optional = true).decision, PatchDecision::Eligible);
    assert_eq!(changed(|u| u.classification = Classification::Tools).decision, PatchDecision::Eligible);

    // 8: without one they stay out, and an operator may ask for them by name.
    let bare = standard(Vec::new());
    let optional = OfferedUpdate { optional: true, ..update(1, 200) };
    let tool = OfferedUpdate { classification: Classification::Tools, ..update(1, 200) };
    for (update, setting) in [(&optional, "optional_updates"), (&tool, "classifications")] {
        let decided = one(&bare, update, now);
        assert_eq!((decided.decision, &decided.cause), (PatchDecision::Excluded, &Cause::Setting(setting)));
        assert!(decided.may_be_asked_for(), "WU-92 stands in for lines 7 to 12");
    }
    assert!(one(&bare, &update(1, 200), Some(RELEASED)).may_be_asked_for(), "one that waits");
}

#[test]
fn wu_8_the_built_in_kinds_and_an_optional_update() {
    let settings = standard(Vec::new());
    let now = RELEASED + 7 * DAY;
    let included: BTreeSet<&str> = Classification::ALL
        .iter()
        .filter(|kind| {
            let update = OfferedUpdate { classification: **kind, ..update(1, 200) };
            decision(&settings, &update, now) == PatchDecision::Eligible
        })
        .map(|kind| kind.as_str())
        .collect();
    let built_in = ["critical_updates", "security_updates", "service_packs", "update_rollups", "updates"];
    assert_eq!(included, BTreeSet::from(built_in));
    let changed = WindowsUpdatePolicyDocument {
        classifications: BTreeMap::from([
            (Classification::SecurityUpdates, ScalarOverride::unlocked(Inclusion::Exclude)),
            (Classification::Upgrades, ScalarOverride::unlocked(Inclusion::Include)),
        ]),
        optional_updates: Some(ScalarOverride::unlocked(Inclusion::Include)),
        ..WindowsUpdatePolicyDocument::default()
    };
    let settings = self::settings(DeviceRing::Standard, vec![layer(2, changed)], Vec::new());
    assert_eq!(decision(&settings, &update(1, 200), now), PatchDecision::Excluded);
    let feature = OfferedUpdate { classification: Classification::Upgrades, ..update(1, 200) };
    assert_eq!(decision(&settings, &feature, now), PatchDecision::Excluded, "no policy installs a feature update");
    let optional = OfferedUpdate { optional: true, classification: Classification::Updates, ..update(1, 200) };
    assert_eq!(decision(&settings, &optional, now), PatchDecision::Eligible);
}

#[test]
fn wu_63_without_a_policy_nothing_is_ever_eligible() {
    let nothing = UpdateSettings::of(None);
    assert!(!nothing.enforce && nothing.windows.is_empty() && nothing.automatic_updates.is_none());
    let now = RELEASED + 90 * DAY;
    let decided = one(&nothing, &update(1, 200), Some(now));
    assert_eq!((decided.decision, decided.cause), (PatchDecision::AwaitingApproval, Cause::Setting("ring")));
    for kind in Classification::ALL {
        for optional in [false, true] {
            let update = OfferedUpdate { classification: *kind, optional, ..update(1, 200) };
            assert_ne!(decision(&nothing, &update, now), PatchDecision::Eligible);
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Decisions at every level (WU-59 to WU-63)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_63_two_keys_that_disagree_at_every_pair_of_levels() {
    let now = RELEASED;
    let approve_kb = released_through(RELEASED);
    for approving in 0..places().len() {
        for stopping in 0..places().len() {
            for (stop, expected) in
                [(UpdateDecision::Hold, PatchDecision::Held), (UpdateDecision::Decline, PatchDecision::Declined)]
            {
                let by_kb = standard(vec![
                    made(approving, UpdateKey::Kb(KB), approve_kb, false),
                    made(stopping, UpdateKey::Update(id(1)), stop, false),
                ]);
                let by_name = standard(vec![
                    made(stopping, UpdateKey::Kb(KB), stop, false),
                    made(approving, UpdateKey::Update(id(1)), through(200), false),
                ]);
                for settings in [by_kb, by_name] {
                    let decided = one(&settings, &update(1, 200), Some(now));
                    assert_eq!(decided.decision, expected, "approved at {approving}, stopped at {stopping}");
                    let Cause::Key(_, source) = &decided.cause else { panic!("a key") };
                    assert_eq!(source.level, places()[stopping].0);
                    assert!(!decided.may_be_asked_for());
                }
            }
        }
    }
    // A decline goes before a hold.
    let both = standard(vec![
        made(6, UpdateKey::Kb(KB), UpdateDecision::Hold, false),
        made(0, UpdateKey::Update(id(1)), UpdateDecision::Decline, false),
    ]);
    assert_eq!(decision(&both, &update(1, 200), now), PatchDecision::Declined);
}

#[test]
fn wu_61_for_one_key_the_narrowest_level_speaks_unless_a_wider_one_is_locked() {
    let key = || UpdateKey::Update(id(1));
    for wider in 0..places().len() {
        for narrower in (wider + 1)..places().len() {
            for (first, second, free, locked) in [
                (UpdateDecision::Hold, through(200), PatchDecision::Eligible, PatchDecision::Held),
                (through(200), UpdateDecision::Decline, PatchDecision::Declined, PatchDecision::Eligible),
                (UpdateDecision::Decline, UpdateDecision::Hold, PatchDecision::Held, PatchDecision::Declined),
            ] {
                for (lock, expected) in [(false, free), (true, locked)] {
                    // In any order: the cascade has its own.
                    let decisions = vec![made(narrower, key(), second, false), made(wider, key(), first, lock)];
                    let settings = standard(decisions);
                    assert_eq!(decision(&settings, &update(1, 200), RELEASED), expected, "{wider} {narrower} {lock}");
                }
            }
        }
    }
}

#[test]
fn wu_61_an_approval_hides_a_wider_hold_only_for_what_it_covers() {
    let now = RELEASED + 90 * DAY;
    let key = || UpdateKey::Update(id(1));
    for (stop, expected) in
        [(UpdateDecision::Hold, PatchDecision::Held), (UpdateDecision::Decline, PatchDecision::Declined)]
    {
        // Revision 200 was approved for this device long ago, and the tenant stops what followed.
        let settings = standard(vec![made(6, key(), through(200), false), made(1, key(), stop, false)]);
        assert_eq!(decision(&settings, &update(1, 200), now), PatchDecision::Eligible);
        let decided = one(&settings, &update(1, 201), Some(now));
        assert_eq!(decided.decision, expected);
        let Cause::Key(_, source) = decided.cause else { panic!("a key") };
        assert_eq!(source.level, PolicyLevel::Tenant);
        // The same by KB and date.
        let kb = || UpdateKey::Kb(KB);
        let settings = standard(vec![made(6, kb(), released_through(RELEASED - 1), false), made(1, kb(), stop, false)]);
        assert_eq!(decision(&settings, &update(1, 200), now), expected);
    }
    // Several approvals: each speaks as far as it reaches, and what is behind the first stop is never heard.
    let chain = vec![
        made(0, key(), through(900), false),
        made(1, key(), UpdateDecision::Decline, false),
        made(2, key(), through(300), false),
        made(4, key(), through(150), false),
        made(6, key(), through(200), false),
    ];
    let compiled = compiled(&input(DeviceRing::Standard, Vec::new(), chain.clone()));
    let entry = &compiled.update_decisions["update:01010101-0101-0101-0101-010101010101"];
    let levels: Vec<_> = entry.in_order().map(|(_, source)| source.level).collect();
    assert_eq!(levels, [PolicyLevel::Device, PolicyLevel::Tag, PolicyLevel::Site, PolicyLevel::Tenant]);
    let settings = standard(chain);
    for (revision, expected) in [
        (150, PatchDecision::Eligible),
        (200, PatchDecision::Eligible),
        (300, PatchDecision::Eligible),
        (301, PatchDecision::Declined),
        (900, PatchDecision::Declined),
    ] {
        assert_eq!(decision(&settings, &update(1, revision), now), expected, "revision {revision}");
    }
    // A negative priority is a wider tag than a positive one (`MT-52`).
    let tags = vec![made(5, key(), UpdateDecision::Hold, false), made(4, key(), through(200), false)];
    assert_eq!(decision(&standard(tags), &update(1, 200), now), PatchDecision::Held);
    let tags = vec![made(5, key(), through(200), false), made(4, key(), UpdateDecision::Hold, false)];
    assert_eq!(decision(&standard(tags), &update(1, 200), now), PatchDecision::Eligible);
    // A decision that lost to a lock does not speak at all.
    let locked = vec![
        made(0, key(), UpdateDecision::Hold, false),
        made(1, key(), through(200), true),
        made(2, key(), UpdateDecision::Decline, false),
    ];
    assert_eq!(decision(&standard(locked), &update(1, 201), now), PatchDecision::Held);
}

#[test]
fn wu_62_an_approval_covers_content_that_existed() {
    let by_kb = standard(vec![made(1, UpdateKey::Kb(KB), released_through(RELEASED), false)]);
    let released = |at_ms| OfferedUpdate {
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms }),
        ..update(1, 201)
    };
    assert_eq!(decision(&by_kb, &released(RELEASED), RELEASED), PatchDecision::Eligible);
    let next = one(&by_kb, &released(RELEASED + 1), Some(RELEASED + 1));
    assert_eq!((next.decision, next.eligible_at_ms), (PatchDecision::Waiting, Some(RELEASED + 1 + 7 * DAY)));
    // A KB key matches each update that carries the number among others, and no other.
    let several = OfferedUpdate { kbs: KbNumbers { numbers: vec![1, KB], truncated: false }, ..update(2, 1) };
    assert_eq!(decision(&by_kb, &several, RELEASED), PatchDecision::Eligible);
    let none = OfferedUpdate { kbs: KbNumbers::default(), ..update(1, 200) };
    assert_eq!(decision(&by_kb, &none, RELEASED), PatchDecision::Waiting);
    // By name: this revision and earlier ones.
    let by_name = standard(vec![made(1, UpdateKey::Update(id(1)), through(200), false)]);
    assert_eq!(decision(&by_name, &update(1, 199), RELEASED), PatchDecision::Eligible);
    assert_eq!(decision(&by_name, &update(1, 201), RELEASED), PatchDecision::Waiting);
    assert_eq!(decision(&by_name, &update(2, 200), RELEASED), PatchDecision::Waiting);
}

#[test]
fn wu_36_the_approvals_that_cover_an_update_are_named_for_the_journal() {
    let key = || UpdateKey::Update(id(1));
    let settings = standard(vec![
        made(1, key(), through(300), false),
        made(6, key(), through(200), false),
        made(2, UpdateKey::Kb(KB), released_through(RELEASED), false),
    ]);
    let approvals = |revision| settings.approvals(&update(1, revision), SOURCE, Some(RELEASED));
    // One behind another is there too: without the device's, the tenant's would speak, and nobody has decided anew.
    assert_eq!(approvals(200), BTreeSet::from([(id(101), 1), (id(102), 1), (id(106), 1)]));
    assert_eq!(approvals(201), BTreeSet::from([(id(101), 1), (id(102), 1)]));
    assert!(standard(Vec::new()).approvals(&update(1, 200), SOURCE, Some(RELEASED)).is_empty());
    // An approval that reaches no further than a narrower one is there as well, and one behind a hold is not.
    let settings = standard(vec![
        made(0, key(), through(900), false),
        made(1, key(), UpdateDecision::Hold, false),
        made(2, key(), through(200), false),
        made(6, key(), through(200), false),
    ]);
    let approvals = settings.approvals(&update(1, 200), SOURCE, Some(RELEASED));
    assert_eq!(approvals, BTreeSet::from([(id(102), 1), (id(106), 1)]));
    // A date that cannot be believed covers nothing.
    let by_kb = standard(vec![made(1, UpdateKey::Kb(KB), released_through(RELEASED), false)]);
    assert!(by_kb.approvals(&update(1, 200), SOURCE, Some(RELEASED - 300_001)).is_empty());
    assert!(by_kb.approvals(&update(1, 200), SourceKind::Other, Some(RELEASED)).is_empty());
}

// ---------------------------------------------------------------------------------------------------------
// Supersedence (WU-50)
// ---------------------------------------------------------------------------------------------------------

fn replacing(n: u8, older: &[u8]) -> OfferedUpdate {
    OfferedUpdate { supersedes: older.iter().map(|n| id(*n)).collect(), kbs: KbNumbers::default(), ..update(n, 1) }
}

fn relations(pairs: &[(u8, u8)]) -> BTreeMap<Id, BTreeSet<Id>> {
    let mut map: BTreeMap<Id, BTreeSet<Id>> = BTreeMap::new();
    for (newer, older) in pairs {
        map.entry(id(*newer)).or_default().insert(id(*older));
    }
    map
}

#[test]
fn wu_50_an_older_update_gives_way_only_to_one_that_can_take_its_place() {
    let now = Some(RELEASED + 7 * DAY);
    let settings = standard(Vec::new());
    let old = update(1, 1);
    let decide_old = |settings: &UpdateSettings, newer: Option<OfferedUpdate>, known: &Known| {
        let updates: Vec<_> = std::iter::once(old.clone()).chain(newer).collect();
        decide_all(settings, &updates, known, now).remove(&old.identity).expect("decided")
    };
    let known = Known::default();
    let newer = || replacing(3, &[1]);
    let superseded = decide_old(&settings, Some(newer()), &known);
    assert_eq!((superseded.decision, &superseded.cause), (PatchDecision::Superseded, &Cause::ReplacedBy(id(3))));
    assert!(!superseded.may_be_asked_for());
    // While the newer one waits, is held or needs a person, the older one is judged on its own.
    let late = ReleaseEvidence { kind: EvidenceKind::Published, at_ms: RELEASED + DAY };
    let waiting = OfferedUpdate { evidence: Some(late), ..newer() };
    assert_eq!(decide_old(&settings, Some(waiting), &known).decision, PatchDecision::Eligible);
    let held = standard(vec![made(1, UpdateKey::Update(id(3)), UpdateDecision::Hold, false)]);
    assert_eq!(decide_old(&held, Some(newer()), &known).decision, PatchDecision::Eligible);
    for (attention, expected) in [
        (AttentionReason::LicenceTerms, PatchDecision::Eligible),
        (AttentionReason::UserInput, PatchDecision::Eligible),
        (AttentionReason::HiddenLocally, PatchDecision::Eligible),
        (AttentionReason::RepeatedFailure, PatchDecision::Eligible),
        (AttentionReason::LowDisk, PatchDecision::Superseded),
    ] {
        let needy = OfferedUpdate { attention: Some(attention), ..newer() };
        assert_eq!(decide_old(&settings, Some(needy), &known).decision, expected, "{attention:?}");
    }
    let accepts = WindowsUpdatePolicyDocument {
        licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
        ..WindowsUpdatePolicyDocument::default()
    };
    let accepts = self::settings(DeviceRing::Standard, vec![layer(1, accepts)], Vec::new());
    let needy = OfferedUpdate { attention: Some(AttentionReason::LicenceTerms), ..newer() };
    assert_eq!(decide_old(&accepts, Some(needy), &known).decision, PatchDecision::Superseded);

    // One that is verified and gone from the offer counts, and so does one whose install is not settled.
    let replaces = || relations(&[(3, 1)]);
    let verified = Known { replaces: replaces(), verified: BTreeSet::from([id(3)]), ..Known::default() };
    assert_eq!(decide_old(&settings, None, &verified).decision, PatchDecision::Superseded);
    let unsettled = Known { replaces: replaces(), unsettled: BTreeSet::from([id(3)]), ..Known::default() };
    assert_eq!(decide_old(&settings, None, &unsettled).decision, PatchDecision::Superseded);
    let seen = Known { replaces: replaces(), ..Known::default() };
    assert_eq!(decide_old(&settings, None, &seen).decision, PatchDecision::Eligible, "neither offered nor installed");
    // One that is offered again is missing, and its own decision counts.
    let again = |settings, known| decide_old(settings, Some(newer()), known).decision;
    assert_eq!(again(&held, &verified), PatchDecision::Eligible);
    assert_eq!(again(&held, &unsettled), PatchDecision::Superseded);

    // A decline or a hold of the older one itself is said first, and an approval of it does not bring it back.
    let declined = standard(vec![made(1, UpdateKey::Update(id(1)), UpdateDecision::Decline, false)]);
    assert_eq!(decide_old(&declined, Some(newer()), &known).decision, PatchDecision::Declined);
    let approved = standard(vec![made(1, UpdateKey::Update(id(1)), through(1), false)]);
    assert_eq!(decide_old(&approved, Some(newer()), &known).decision, PatchDecision::Superseded);
}

#[test]
fn wu_50_relations_reach_through_others_and_a_circle_counts_for_nothing() {
    let now = Some(RELEASED + 7 * DAY);
    let settings = standard(Vec::new());
    let superseded = |settings: &UpdateSettings, updates: &[OfferedUpdate], pairs: &[(u8, u8)]| -> BTreeSet<Id> {
        let known = Known { replaces: relations(pairs), ..Known::default() };
        decide_all(settings, updates, &known, now)
            .into_iter()
            .filter(|(_, decided)| decided.decision == PatchDecision::Superseded)
            .map(|(identity, _)| identity.update_id().clone())
            .collect()
    };
    let ids = |numbers: &[u8]| -> BTreeSet<Id> { numbers.iter().map(|n| id(*n)).collect() };
    // 3 replaces 2, and 2 replaces 1. It does not matter whether 2 is offered, or held.
    assert_eq!(superseded(&settings, &[update(1, 1), replacing(3, &[2])], &[(2, 1)]), ids(&[1]));
    let all = [update(1, 1), replacing(2, &[1]), replacing(3, &[2])];
    assert_eq!(superseded(&settings, &all, &[]), ids(&[1, 2]));
    let held = standard(vec![made(1, UpdateKey::Update(id(2)), UpdateDecision::Hold, false)]);
    assert_eq!(superseded(&held, &all, &[]), ids(&[1]));
    // 1 and 2 replace each other: neither gives way to the other.
    let circle = [replacing(1, &[2]), replacing(2, &[1])];
    assert_eq!(superseded(&settings, &circle, &[]), ids(&[]));
    // 4 replaces 1, which counts. That 1 replaces 2 does not.
    let with_four = [circle.to_vec(), vec![replacing(4, &[1])]].concat();
    assert_eq!(superseded(&settings, &with_four, &[]), ids(&[1]));
    // A relation that leads out of a circle counts as well, also for the member that does not name it.
    let out = [replacing(1, &[2]), replacing(2, &[1, 5]), update(5, 1)];
    assert_eq!(superseded(&settings, &out, &[]), ids(&[5]));
    let long_circle = [replacing(1, &[2]), replacing(2, &[3]), replacing(3, &[1])];
    assert_eq!(superseded(&settings, &long_circle, &[]), ids(&[]));
}

#[test]
fn wu_50_a_chain_of_any_length_is_followed() {
    let identity = |n: u32| {
        let mut bytes = [9; 16];
        bytes[..4].copy_from_slice(&n.to_be_bytes());
        Id::from_bytes(bytes)
    };
    let length = 20_000;
    let replaces = (1..=length).map(|n| (identity(n), BTreeSet::from([identity(n - 1)]))).collect();
    let first = OfferedUpdate { identity: UpdateIdentity::new(identity(0), 1).expect("an identity"), ..update(1, 1) };
    let known = Known { replaces, verified: BTreeSet::from([identity(length)]), ..Known::default() };
    let decided = decide_all(&standard(Vec::new()), std::slice::from_ref(&first), &known, Some(RELEASED + 7 * DAY));
    assert_eq!(decided[&first.identity].decision, PatchDecision::Superseded);
}

// ---------------------------------------------------------------------------------------------------------
// The cascade and its document (WU-52, WU-53, PR-194)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_52_the_built_in_policy_changes_nothing_on_a_machine() {
    let built_in = standard(Vec::new());
    assert!(!built_in.enforce, "observe");
    assert_eq!(built_in.automatic_updates, Some(AutomaticUpdating::Hold));
    assert_eq!((built_in.scan_interval_hours, built_in.minimum_free_disk_mb), (22, Some(10_240)));
    assert!(built_in.windows.is_empty() && !built_in.metered_downloads && !built_in.accept_licences);
    assert_eq!(built_in.restarts.policy, RestartPolicy::Suppress);
    assert_eq!(built_in.restarts.away_sessions, AwaySessions::Wait);
    let notice = built_in.restarts.notice.expect("known");
    assert_eq!((notice.minutes, notice.snooze_minutes, notice.snooze_limit), (30, 60, 3));
    assert_eq!(notice.message, "");
    assert!(built_in.unknown_settings.is_empty());
}

#[test]
fn wu_53_a_setting_follows_the_cascade_and_a_list_of_windows_is_one_value() {
    let windows = |days: &[Weekday]| {
        let window = MaintenanceWindow::new(days.iter().copied(), 60, 120).expect("a window");
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
            ..WindowsUpdatePolicyDocument::default()
        }
    };
    let layers = vec![layer(6, windows(&[Weekday::Sunday])), layer(1, windows(&[Weekday::Monday, Weekday::Friday]))];
    let settings = settings(DeviceRing::Standard, layers.clone(), Vec::new());
    assert!(settings.enforce);
    assert_eq!(settings.windows.len(), 1);
    assert_eq!(settings.windows[0].days(), &BTreeSet::from([Weekday::Sunday]), "the narrowest list, whole");
    let mut locked = layers;
    if let Some(entry) = locked.last_mut().and_then(|layer| layer.document.maintenance_windows.as_mut()) {
        entry.locked = true;
    }
    let compiled = compiled(&input(DeviceRing::Standard, locked.clone(), Vec::new()));
    let merged = &compiled.maintenance_windows;
    assert_eq!((merged.source.level, merged.refused.len()), (PolicyLevel::Tenant, 1));
    let ignoring =
        compile_windows_update(&device(), &input(DeviceRing::Standard, locked, Vec::new()), FoldMode::IgnoreLocks);
    let ignoring = ignoring.expect("compiles").0;
    assert_eq!(ignoring.maintenance_windows.source.level, PolicyLevel::Device, "for the comparison of WU-58");
}

#[test]
fn wu_61_and_wu_97_what_cannot_be_compiled_is_refused() {
    let compile = |input: &WindowsUpdateInput| compile_windows_update(&device(), input, FoldMode::EnforceLocks);
    let refused = |decisions| compile(&input(DeviceRing::Standard, Vec::new(), decisions)).expect_err("refused");
    let name = || UpdateKey::Update(id(1));
    let invalid = CompileError::InvalidDecision(name().to_string());
    // Two decisions of one level for one key, one for another device, for another ring, and at the built-in level.
    let twice = vec![made(1, name(), UpdateDecision::Hold, false), made(1, name(), through(1), false)];
    assert_eq!(refused(twice), invalid);
    let mut foreign = made(6, name(), UpdateDecision::Hold, false);
    foreign.source.target = Some(id(7).as_str().to_owned());
    assert_eq!(refused(vec![foreign]), invalid);
    let mut other_ring = made(3, name(), UpdateDecision::Hold, false);
    other_ring.source.target = Some("critical".to_owned());
    assert_eq!(refused(vec![other_ring]), invalid);
    let mut built_in = made(0, name(), UpdateDecision::Hold, false);
    built_in.source.level = PolicyLevel::Builtin;
    assert_eq!(refused(vec![built_in]), invalid);
    // Two tenants, or a tag with two priorities, over all decisions and policies: no agent would take that.
    let kb = |n| UpdateKey::Kb(n);
    let mut other_tenant = made(1, kb(2), UpdateDecision::Hold, false);
    other_tenant.source.target = Some(id(7).as_str().to_owned());
    let second = CompileError::InvalidDecision("kb:2".to_owned());
    assert_eq!(refused(vec![made(1, kb(1), UpdateDecision::Hold, false), other_tenant.clone()]), second);
    let mut other_priority = made(4, kb(2), UpdateDecision::Hold, false);
    other_priority.source.tag_priority = Some(6);
    for (place, decision) in [(1, other_tenant), (4, other_priority)] {
        let layers = vec![layer(place, WindowsUpdatePolicyDocument::default())];
        assert_eq!(compile(&input(DeviceRing::Standard, layers, vec![decision])), Err(second.clone()));
    }
    // The limit of an approval goes with its key.
    assert_eq!(refused(vec![made(1, name(), released_through(1), false)]), invalid);
    let kb = CompileError::InvalidDecision("kb:7".to_owned());
    assert_eq!(refused(vec![made(1, UpdateKey::Kb(7), through(1), false)]), kb);
    // 512 decisions fit, and one more is refused and never left out.
    let many = |count: u32| -> Vec<_> {
        (1..=count).map(|n| made(1, UpdateKey::Kb(n), UpdateDecision::Hold, false)).collect()
    };
    assert!(compile(&input(DeviceRing::Standard, Vec::new(), many(512))).is_ok());
    let over = CompileError::SetLimitExceeded {
        family: "windows_update",
        setting: "update_decisions",
        count: 513,
        limit: 512,
    };
    assert_eq!(refused(many(513)), over);
    // A policy for another ring, and two at one level.
    let default = WindowsUpdatePolicyDocument::default;
    let wrong = input(DeviceRing::Canary, vec![layer(3, default())], Vec::new());
    assert!(matches!(compile(&wrong), Err(CompileError::InvalidLayerSource(_))));
    let double = input(DeviceRing::Standard, vec![layer(1, default()), layer(1, default())], Vec::new());
    assert!(matches!(compile(&double), Err(CompileError::DuplicateLevel(PolicyLevel::Tenant))));
}

fn busy_input() -> WindowsUpdateInput {
    let window = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    let document = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::locked(vec![window])),
        notice_message: Some(ScalarOverride::unlocked("Save your work.\nThe IT team".to_owned())),
        ..WindowsUpdatePolicyDocument::default()
    };
    let key = || UpdateKey::Update(id(1));
    let decisions = vec![
        made(6, key(), through(200), false),
        made(1, key(), UpdateDecision::Hold, false),
        made(1, UpdateKey::Kb(KB), UpdateDecision::Decline, true),
        made(6, UpdateKey::Kb(KB), released_through(RELEASED), false),
    ];
    let mine = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(Vec::new())),
        ..WindowsUpdatePolicyDocument::default()
    };
    input(DeviceRing::Standard, vec![layer(6, mine), layer(1, document)], decisions)
}

#[test]
fn pr_194_both_families_travel_in_one_document_and_an_old_agent_gets_the_one_it_reads() {
    let defender = DefenderCompileInput::new(device());
    let both = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1), (WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
    let compile = |updates: Option<&WindowsUpdateInput>, supported: &BTreeMap<String, u16>| {
        compile_families(&defender, updates, supported, &DefenderBuiltins::v1())
    };
    let updates = busy_input();
    let policy = compile(Some(&updates), &both).expect("compiles");
    let set = policy.to_policy_set(1);
    let read = CompiledPolicyDocument::decode_policy_set(&set, &device(), &both).expect("an agent reads it");
    assert_eq!(read, policy.document);
    let family = read.families[WINDOWS_UPDATE_FAMILY].as_windows_update().expect("the family");
    assert_eq!(family.1, &*compiled(&updates));
    // Another order of the same input gives the same bytes (`MT-61`).
    let mut turned = updates.clone();
    turned.layers.reverse();
    turned.decisions.reverse();
    assert_eq!(compile(Some(&turned), &both).expect("compiles").canonical_bytes, policy.canonical_bytes);
    // An agent that does not list the family gets exactly what it gets today (`PR-95`).
    let old = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1)]);
    let today = compile_defender(&defender).expect("compiles").canonical_bytes;
    assert_eq!(compile(Some(&updates), &old).expect("compiles").canonical_bytes, today);
    assert_eq!(compile(None, &both).expect("compiles").canonical_bytes, today);
    assert!(CompiledPolicyDocument::decode_policy_set(&set, &device(), &old).is_err());
    // Nothing in the family keeps such an agent from its Defender policy (`MT-186`, item 1).
    let mut broken = updates;
    broken.decisions.push(made(1, UpdateKey::Kb(KB), UpdateDecision::Hold, false));
    assert!(compile(Some(&broken), &both).is_err());
    assert_eq!(compile(Some(&broken), &old).expect("compiles").canonical_bytes, today);
}

// ---------------------------------------------------------------------------------------------------------
// What this version does not know (WU-54)
// ---------------------------------------------------------------------------------------------------------

fn later(value: &str) -> UnknownPolicyValue {
    UnknownPolicyValue::String(value.to_owned())
}

#[test]
fn wu_54_an_unknown_value_is_read_on_the_cautious_side() {
    let window = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    let willing = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        restart_policy: Some(ScalarOverride::unlocked(RestartPolicy::Notify)),
        away_sessions: Some(ScalarOverride::unlocked(AwaySessions::AfterNotice)),
        metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
        licence_terms: Some(ScalarOverride::unlocked(LicenceTerms::Accept)),
        optional_updates: Some(ScalarOverride::unlocked(Inclusion::Include)),
        scan_interval_hours: Some(ScalarOverride::unlocked(4)),
        ..WindowsUpdatePolicyDocument::default()
    };
    let base = compiled(&input(DeviceRing::Standard, vec![layer(1, willing)], Vec::new()));
    let known = UpdateSettings::of(Some(&base));
    assert!(known.enforce && known.metered_downloads && known.accept_licences && known.unknown_settings.is_empty());
    let changed = |change: &dyn Fn(&mut CompiledWindowsUpdateSettings)| {
        let mut settings = base.clone();
        change(&mut settings);
        UpdateSettings::of(Some(&settings))
    };
    let named = |settings: &UpdateSettings, name: &str| assert_eq!(settings.unknown_settings, [name]);

    let mode = changed(&|s| s.enforcement_mode.value = PolicyValue::Unknown(later("enforce_softly")));
    assert!(!mode.enforce);
    assert_eq!(mode.automatic_updates, None, "the hold stays as it is");
    named(&mode, "enforcement_mode");
    let automatic = changed(&|s| s.windows_automatic_updates.value = PolicyValue::Unknown(later("pause")));
    assert!(automatic.enforce && automatic.automatic_updates.is_none());
    named(&automatic, "windows_automatic_updates");
    let windows =
        changed(&|s| s.maintenance_windows.value = PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Null)));
    assert!(windows.windows.is_empty());
    named(&windows, "maintenance_windows");
    let metered = changed(&|s| s.metered_downloads.value = PolicyValue::Unknown(later("ask")));
    assert!(!metered.metered_downloads);
    let licences = changed(&|s| s.licence_terms.value = PolicyValue::Unknown(later("ask")));
    assert!(!licences.accept_licences);
    let room = changed(&|s| s.minimum_free_disk_mb.value = PolicyValue::Unknown(UnknownPolicyValue::Int(1)));
    assert_eq!(room.minimum_free_disk_mb, None, "nothing downloads and nothing installs");
    let scan = changed(&|s| s.scan_interval_hours.value = PolicyValue::Unknown(UnknownPolicyValue::Int(48)));
    assert_eq!(scan.scan_interval_hours, 22);
    let away = changed(&|s| s.away_sessions.value = PolicyValue::Unknown(later("sign_out")));
    assert_eq!(away.restarts.away_sessions, AwaySessions::Wait);
    let optional = changed(&|s| s.optional_updates.value = PolicyValue::Unknown(later("some")));
    let update_one = OfferedUpdate { optional: true, ..update(1, 200) };
    assert_eq!(decision(&optional, &update_one, RELEASED + 7 * DAY), PatchDecision::Excluded);

    // The promise of a notice is kept whole or no restart comes.
    let int = |n| PolicyValue::Unknown(UnknownPolicyValue::Int(n));
    for (name, change) in [
        (
            "restart_policy",
            Box::new(|s: &mut CompiledWindowsUpdateSettings| {
                s.restart_policy.value = PolicyValue::Unknown(later("at_once"));
            }) as Box<dyn Fn(&mut CompiledWindowsUpdateSettings)>,
        ),
        ("notice_minutes", Box::new(move |s| s.notice_minutes.value = int(5_000))),
        ("snooze_minutes", Box::new(move |s| s.snooze_minutes.value = int(1))),
        ("snooze_limit", Box::new(move |s| s.snooze_limit.value = int(21))),
        ("notice_message", Box::new(|s| s.notice_message.value = PolicyValue::Unknown(later("\u{7}")))),
    ] {
        let settings = changed(&*change);
        assert_eq!(settings.restarts.policy, RestartPolicy::Suppress, "{name}");
        assert_eq!(settings.restarts.notice.is_some(), name == "restart_policy", "WU-93 refuses to guess");
        named(&settings, name);
    }

    // The own ring counts, and another ring's value is only reported.
    let now = RELEASED + 90 * DAY;
    for (own, expected) in [("standard", PatchDecision::AwaitingApproval), ("canary", PatchDecision::Eligible)] {
        let waits = changed(&|s| s.ring_wait_days.get_mut(own).expect("a ring").value = int(60));
        assert_eq!(decision(&waits, &update(1, 200), now), expected);
        named(&waits, "ring_wait_days");
        let approval = changed(&|s| {
            s.ring_approval.get_mut(own).expect("a ring").value = PolicyValue::Unknown(later("vote"));
        });
        assert_eq!(decision(&approval, &update(1, 200), now), expected);
    }
    let ring = changed(&|s| s.ring = PolicyValue::Unknown(later("nightly")));
    assert_eq!(ring.ring, RingRule::Manual("ring"));
    named(&ring, "ring");

    // A classification: the one that is not known is left out, and a new name changes nothing for the others.
    let kinds = changed(&|s| {
        s.classifications.get_mut("security_updates").expect("a kind").value = PolicyValue::Unknown(later("some"));
    });
    assert_eq!(decision(&kinds, &update(1, 200), now), PatchDecision::Excluded);
    let firmware = changed(&|s| {
        let entry = s.classifications["updates"].clone();
        s.classifications.insert("firmware".to_owned(), entry);
    });
    assert_eq!(decision(&firmware, &update(1, 200), now), PatchDecision::Eligible);
    named(&firmware, "classifications");
    // A whole setting that a later version adds is reported by its name, if that is one.
    let added = changed(&|s| {
        s.unknown_settings.insert("reboot_party".to_owned(), Value::Null);
        s.unknown_settings.insert("Not a name".to_owned(), Value::Null);
    });
    named(&added, "reboot_party");
}

#[test]
fn wu_54_a_decision_that_is_not_known_holds_and_an_approval_by_an_unknown_key_does_nothing() {
    let now = RELEASED + 90 * DAY;
    let base = compiled(&input(
        DeviceRing::Standard,
        Vec::new(),
        vec![made(1, UpdateKey::Update(id(1)), through(200), false)],
    ));
    let entry = base.update_decisions.values().next().expect("a decision").clone();
    let object = |decision: &str| {
        let members = [("decision", Value::Str(decision.to_owned())), ("days", Value::Int(9))];
        let members = members.into_iter().map(|(name, value)| (name.to_owned(), value)).collect();
        PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Object(members)))
    };
    let with = |key: &str, value: PolicyValue<UpdateDecision>| {
        let mut settings = base.clone();
        let mut entry = entry.clone();
        entry.merged.value = value;
        settings.update_decisions.insert(key.to_owned(), entry);
        UpdateSettings::of(Some(&settings))
    };
    // A decision that nobody here knows holds what it is about, and nothing else. So does an approval with a limit that
    // this version cannot read.
    for word in ["postpone", "approve"] {
        let settings = with("kb:5031234", object(word));
        assert_eq!(decision(&settings, &update(1, 200), now), PatchDecision::Held, "{word}");
        let other = OfferedUpdate { kbs: KbNumbers::default(), ..update(2, 1) };
        assert_eq!(decision(&settings, &other, now), PatchDecision::Eligible);
        assert_eq!(settings.unknown_settings, ["update_decisions"]);
    }
    // A key of an unknown form may mean any update.
    for value in [object("hold"), object("decline"), object("postpone"), PolicyValue::Known(UpdateDecision::Hold)] {
        let settings = with("title:abc", value);
        let decided = one(&settings, &update(2, 1), Some(now));
        assert_eq!(decided.decision, PatchDecision::Held);
        assert!(matches!(decided.cause, Cause::Key(key, _) if key == "title:abc"));
    }
    let ignored = with("title:abc", object("approve"));
    assert_eq!(decision(&ignored, &update(2, 1), RELEASED), PatchDecision::Waiting, "it approves nothing");
    assert_eq!(ignored.unknown_settings, ["update_decisions"]);
    // One goes before a decline, which is only about its own key.
    let mut declined = base.clone();
    let mut odd = entry.clone();
    odd.merged.value = object("hold");
    declined.update_decisions.insert("title:abc".to_owned(), odd);
    if let Some(own) = declined.update_decisions.get_mut("update:01010101-0101-0101-0101-010101010101") {
        own.merged.value = PolicyValue::Known(UpdateDecision::Decline);
    }
    assert_eq!(decision(&UpdateSettings::of(Some(&declined)), &update(1, 200), now), PatchDecision::Held);
    // What stands behind an approval and is not known holds what the approval does not reach, and is reported.
    let mut behind = base.clone();
    if let Some(own) = behind.update_decisions.values_mut().next() {
        let source = made(0, UpdateKey::Kb(1), UpdateDecision::Hold, false).source;
        own.otherwise = vec![WiderDecision { value: object("postpone"), source }];
    }
    let behind = UpdateSettings::of(Some(&behind));
    assert_eq!(decision(&behind, &update(1, 200), RELEASED), PatchDecision::Eligible);
    assert_eq!(decision(&behind, &update(1, 201), now), PatchDecision::Held);
    assert_eq!(behind.unknown_settings, ["update_decisions"]);
    // A hold behind such an approval holds everything too.
    let mut settings = base.clone();
    let mut hidden = entry;
    hidden.merged.value = object("approve");
    let source = made(0, UpdateKey::Kb(1), UpdateDecision::Hold, false).source;
    hidden.otherwise = vec![WiderDecision { value: object("hold"), source }];
    settings.update_decisions.insert("title:abc".to_owned(), hidden);
    assert_eq!(decision(&UpdateSettings::of(Some(&settings)), &update(2, 1), now), PatchDecision::Held);
}

// ---------------------------------------------------------------------------------------------------------
// What the server says (WU-96, WU-119)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_119_a_policy_that_cannot_do_what_it_says_is_warned_about() {
    use UpdatePolicyWarning::{NeverRestarts, NoRestartInWindow, NoWindow, OneInstallPerWindow};
    let warn = |mode, restart, notice, windows: &[(u16, u16)]| {
        let window = |(start, length): &(u16, u16)| MaintenanceWindow::new([Weekday::Sunday], *start, *length);
        let mut windows: Vec<_> = windows.iter().map(|w| window(w).expect("a window")).collect();
        windows.sort();
        let document = WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(mode)),
            restart_policy: Some(ScalarOverride::unlocked(restart)),
            notice_minutes: Some(ScalarOverride::unlocked(notice)),
            maintenance_windows: Some(ScalarOverride::unlocked(windows)),
            ..WindowsUpdatePolicyDocument::default()
        };
        update_policy_warnings(&settings(DeviceRing::Standard, vec![layer(1, document)], Vec::new()))
    };
    let (enforce, notify, window_only) = (EnforcementMode::Enforce, RestartPolicy::Notify, RestartPolicy::WindowOnly);
    assert_eq!(warn(EnforcementMode::Observe, notify, 30, &[]), []);
    assert_eq!(warn(enforce, notify, 30, &[]), [NoWindow]);
    assert_eq!(warn(enforce, notify, 30, &[(120, 180)]), []);
    assert_eq!(warn(enforce, RestartPolicy::Suppress, 30, &[(120, 180)]), [NeverRestarts]);
    assert_eq!(warn(enforce, window_only, 60, &[(120, 60)]), [NoRestartInWindow, OneInstallPerWindow]);
    assert_eq!(warn(enforce, notify, 60, &[(120, 60)]), [OneInstallPerWindow]);
    assert_eq!(warn(enforce, window_only, 60, &[(120, 65)]), [OneInstallPerWindow]);
    assert_eq!(warn(enforce, window_only, 60, &[(120, 70)]), []);
    // Two short windows without a gap are one period, and with a minute between them they are two.
    assert_eq!(warn(enforce, window_only, 60, &[(120, 60), (180, 60)]), []);
    assert_eq!(warn(enforce, window_only, 60, &[(120, 60), (181, 60)]), [NoRestartInWindow, OneInstallPerWindow]);
    let names: Vec<_> = [NoWindow, NoRestartInWindow, OneInstallPerWindow, NeverRestarts].map(|w| w.as_str()).to_vec();
    assert_eq!(names, ["no_window", "no_restart_in_window", "one_install_per_window", "never_restarts"]);
}

#[test]
fn wu_126_global_decisions_add_a_bounded_number_of_bytes_whatever_a_tenant_has_decided() {
    // Each key is decided at every level of the tenant, with a hold on the device that hides the approvals behind it.
    let own = |keys: u32| {
        let at = |key: u32| {
            let approvals = (1..6).map(move |place| made(place, UpdateKey::Kb(key), released_through(RELEASED), false));
            approvals.chain([made(6, UpdateKey::Kb(key), UpdateDecision::Hold, false)])
        };
        (1..=keys).flat_map(at).collect::<Vec<_>>()
    };
    let supported = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
    let size = |decisions: Vec<DecisionLayer>| {
        let updates = input(DeviceRing::Standard, Vec::new(), decisions);
        let defender = DefenderCompileInput::new(device());
        let policy = compile_families(&defender, Some(&updates), &supported, &DefenderBuiltins::v1());
        policy.expect("compiles").canonical_bytes.len()
    };
    let before = size(own(256));
    for (value, locked) in [
        (UpdateDecision::Hold, true),
        (UpdateDecision::Hold, false),
        (released_through(u64::MAX >> 11), true),
        (released_through(u64::MAX >> 11), false),
    ] {
        // The largest number has the longest text. Over keys that the tenant decided, and over new ones.
        for first in [1, 4_000_000_000] {
            let global = (first..first + 128).map(|key| made(0, UpdateKey::Kb(key), value, locked));
            let after = size(own(256).into_iter().chain(global).collect());
            assert!(after <= before + 65_536, "{value:?} {locked} {first}: {before} and {after}");
        }
    }
    // A decision that a lock voids is not sent, and the one that binds is.
    let decisions = vec![
        made(0, UpdateKey::Kb(1), UpdateDecision::Hold, true),
        made(6, UpdateKey::Kb(1), released_through(RELEASED), false),
    ];
    let compiled = compiled(&input(DeviceRing::Standard, Vec::new(), decisions));
    let entry = &compiled.update_decisions["kb:1"];
    assert_eq!((entry.merged.refused.len(), entry.merged.source.level), (0, PolicyLevel::Global));
}

/// `WU-25`: a snapshot is current while its receipt and its observation are both younger than two missed scans, and stale at
/// equality. A time that the device's own clock gave, or that lies more than five minutes ahead, says nothing.
#[test]
fn wu_25_a_snapshot_is_current_until_two_scans_were_missed() {
    use ownrmm_policy::is_snapshot_current;
    use ownrmm_proto::inventory::InventoryTimeSource::{DeviceWallClock, ServerEstimate};
    use ownrmm_proto::patch::Moment;
    const LIMIT: u64 = 22 * 7_920_000;
    let now = 1_800_000_000_000;
    let current = |observed: u64, received: u64| {
        is_snapshot_current(Moment { at_ms: observed, time_source: ServerEstimate }, received, now, 22)
    };
    assert!(current(now, now));
    assert!(current(now - LIMIT + 1, now - LIMIT + 1));
    assert!(!current(now - LIMIT, now), "observed too long ago");
    assert!(!current(now - LIMIT, now - LIMIT), "at equality");
    assert!(!current(now - LIMIT + 1, now - LIMIT), "received too long ago");
    assert!(current(now + 300_000, now) && !current(now + 300_001, now));
    assert!(current(now - 1, now - 300_001) && !current(now, now - 300_001), "observed after it was received");
    let own = Moment { at_ms: now, time_source: DeviceWallClock };
    assert!(!is_snapshot_current(own, now, now, 22));
    assert!(is_snapshot_current(Moment { at_ms: now, time_source: ServerEstimate }, now, now, 1));
}

// ---------------------------------------------------------------------------------------------------------
// An update that an operator asks for by name (WU-92, WU-141)
// ---------------------------------------------------------------------------------------------------------

/// What refuses `asked` on a machine that is offered `updates`, with `change` made to a machine in order.
fn asked_for(
    settings: &UpdateSettings,
    updates: &[OfferedUpdate],
    asked: &OfferedUpdate,
    change: impl FnOnce(&mut RequestFacts<'_>),
) -> NameVerdict {
    let offered: Vec<Offer<'_>> =
        updates.iter().map(|update| Offer { update, unreadable: update.title == "unreadable" }).collect();
    let Known { replaces, verified, unsettled } = &Known::default();
    // Long before the ring's wait is over: a request does not wait for it.
    let evidence =
        Evidence { offered: &offered, source: SOURCE, replaces, verified, unsettled, now_ms: Some(RELEASED) };
    let mut facts = RequestFacts {
        settings,
        manager: UpdateManager::None,
        interface: None,
        evidence: Some(&evidence),
        waiting_for_restart: &BTreeSet::new(),
        restart_first: false,
    };
    change(&mut facts);
    let names = [asked.identity.clone()];
    judge_names(&names, &facts).remove(&asked.identity).expect("judged")
}

fn enforcing(decisions: Vec<DecisionLayer>) -> UpdateSettings {
    let mut settings = standard(decisions);
    settings.enforce = true;
    settings
}

fn refused(reason: InstallReason) -> NameVerdict {
    NameVerdict::Refused(reason)
}

#[test]
fn wu_92_a_request_stands_in_for_the_ring_the_window_and_an_excluded_kind() {
    let settings = enforcing(Vec::new());
    let mut preview = update(1, 200);
    preview.optional = true;
    let mut definitions = update(2, 200);
    definitions.classification = Classification::DefinitionUpdates;
    let mut undated = update(3, 200);
    undated.evidence = None;
    let mut failed_often = update(4, 200);
    failed_often.attention = Some(AttentionReason::RepeatedFailure);
    for asked in [update(5, 200), preview, definitions, undated, failed_often] {
        let offered = std::slice::from_ref(&asked);
        assert_eq!(asked_for(&settings, offered, &asked, |_| ()), NameVerdict::May, "{asked:?}");
    }
}

#[test]
fn wu_141_what_refuses_every_name() {
    let settings = enforcing(Vec::new());
    let asked = update(1, 200);
    let judge = |settings: &UpdateSettings, change: &dyn Fn(&mut RequestFacts<'_>)| {
        asked_for(settings, std::slice::from_ref(&asked), &asked, |facts| change(facts))
    };
    let mut observes = settings.clone();
    observes.enforce = false;
    assert_eq!(judge(&observes, &|_| ()), refused(InstallReason::Observe));
    assert_eq!(judge(&UpdateSettings::of(None), &|_| ()), refused(InstallReason::Observe), "without a policy");
    for manager in [UpdateManager::Elsewhere, UpdateManager::Unknown] {
        let other = |facts: &mut RequestFacts<'_>| facts.manager = manager;
        assert_eq!(judge(&settings, &other), refused(InstallReason::ManagedElsewhere));
    }
    assert_eq!(judge(&settings, &|facts| facts.manager = UpdateManager::SourceOnly), NameVerdict::May);
    for reason in [InstallReason::WuaUnavailable, InstallReason::WuaStuck] {
        assert_eq!(judge(&settings, &|facts| facts.interface = Some(reason)), refused(reason));
    }
    let mut unknown = settings.clone();
    unknown.minimum_free_disk_mb = None;
    assert_eq!(judge(&unknown, &|_| ()), refused(InstallReason::UnknownSetting));
    assert_eq!(judge(&settings, &|facts| facts.restart_first = true), refused(InstallReason::RestartFirst));
    // Before a scan nobody can say more, and what no scan can change is said already.
    assert_eq!(judge(&settings, &|facts| facts.evidence = None), NameVerdict::NotYet);
    assert_eq!(judge(&observes, &|facts| facts.evidence = None), refused(InstallReason::Observe));
}

#[test]
fn wu_141_what_refuses_one_name_and_not_the_other() {
    let good = update(9, 1);
    let judge = |settings: &UpdateSettings, asked: &OfferedUpdate| {
        let offered = [asked.clone(), good.clone()];
        assert_eq!(asked_for(settings, &offered, &good, |_| ()), NameVerdict::May, "the other one goes on");
        asked_for(settings, &offered, asked, |_| ())
    };
    let plain = enforcing(Vec::new());
    let with = |change: &dyn Fn(&mut OfferedUpdate)| {
        let mut update = update(1, 200);
        update.kbs.numbers = vec![KB + 1];
        change(&mut update);
        update
    };
    type Change = dyn Fn(&mut OfferedUpdate);
    let refusals: [(&Change, InstallReason); 8] = [
        (&|update| update.classification = Classification::Upgrades, InstallReason::Excluded),
        (&|update| update.classification = Classification::Unknown, InstallReason::Excluded),
        (&|update| update.beta = true, InstallReason::Excluded),
        (&|update| update.kbs.truncated = true, InstallReason::Held),
        (&|update| update.title = "unreadable".to_owned(), InstallReason::Held),
        (&|update| update.attention = Some(AttentionReason::LicenceTerms), InstallReason::NeedsAttention),
        (&|update| update.attention = Some(AttentionReason::UserInput), InstallReason::NeedsAttention),
        (&|update| update.attention = Some(AttentionReason::HiddenLocally), InstallReason::NeedsAttention),
    ];
    for (change, reason) in refusals {
        let asked = with(change);
        assert_eq!(judge(&plain, &asked), refused(reason), "{asked:?}");
    }

    let key = UpdateKey::Update(id(1));
    let asked = with(&|_| ());
    let hold = enforcing(vec![made(1, key.clone(), UpdateDecision::Hold, false)]);
    assert_eq!(judge(&hold, &asked), refused(InstallReason::Held));
    let decline = enforcing(vec![made(1, key, UpdateDecision::Decline, false)]);
    assert_eq!(judge(&decline, &asked), refused(InstallReason::Declined));

    // Another revision is another name, whatever is offered in its place.
    let other = update(1, 201);
    assert_eq!(asked_for(&plain, std::slice::from_ref(&asked), &other, |_| ()), refused(InstallReason::NotOffered));
    // What waits for its restart may be gone from the offer.
    let waits = BTreeSet::from([other.identity.clone()]);
    let waiting = |evidence: bool| {
        let offered: Vec<Offer<'_>> = Vec::new();
        let Known { replaces, verified, unsettled } = &Known::default();
        let empty = Evidence { offered: &offered, source: SOURCE, replaces, verified, unsettled, now_ms: None };
        let facts = RequestFacts {
            settings: &plain,
            manager: UpdateManager::None,
            interface: None,
            evidence: evidence.then_some(&empty),
            waiting_for_restart: &waits,
            restart_first: false,
        };
        judge_names(std::slice::from_ref(&other.identity), &facts).remove(&other.identity)
    };
    assert_eq!(waiting(true), Some(refused(InstallReason::RestartFirst)));
    assert_eq!(waiting(false), Some(refused(InstallReason::RestartFirst)));
}
