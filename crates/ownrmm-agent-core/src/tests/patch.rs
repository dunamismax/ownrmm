//! Scanning for updates and reporting them, without Windows (`docs/spec/patching.md`, `WU-13` to `WU-29`, `WU-37`,
//! `WU-98`, `WU-115`, `WU-116`; `docs/spec/protocol.md`, `PR-191` to `PR-193`).

use std::collections::BTreeMap;

use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, ServerFrame, Welcome, close, decode_agent_frame};
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::enroll::{EnrollResponse, EnrollmentToken};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::patch::*;

use crate::agent::{AgentLoop, AgentLoopConfig, LoopStep};
use crate::clock::{MonotonicClock, ServerTimeEstimator};
use crate::os::AgentDriver;
use crate::patch::*;
use crate::sim::{ScriptedRecv, SessionTranscript, SimulatedDriver, SimulatedPatchBackend, SimulatedTransport};
use crate::transport::EnrollResult;

pub(super) const HOUR: u64 = 3_600_000;
pub(super) const NOW_MS: u64 = 1_797_900_000_000;
pub(super) const WINDOWS_UPDATE: &str = "9482f4b4-e343-43b6-b170-9a65bc822c77";
const MICROSOFT_UPDATE: &str = "7971f918-a847-4430-9279-4a52d1efe18d";
pub(super) const WSUS: &str = "3da21691-e39d-4da6-8a4b-b43877bcb1b7";
pub(super) const SECURITY: &str = "0fa1201d-4330-4fa8-8ae9-b877473b6441";
pub(super) const DEFINITIONS: &str = "e0789628-ce08-4437-be74-2495b842f43b";
pub(super) const DEAD_SERVER: u32 = 0x8024_0438;
/// 2026-12-08, a second Tuesday.
pub(super) const PATCH_TUESDAY: u64 = 1_796_688_000_000;

pub(super) fn service(id: &str, managed: bool, default_au: bool) -> RawUpdateService {
    RawUpdateService { service_id: id.to_uppercase(), managed, default_au }
}

/// A machine that nobody manages, as the lab machines were.
pub(super) fn plain() -> RawEnvironment {
    RawEnvironment {
        services: Some(vec![service(WINDOWS_UPDATE, false, true)]),
        policy: Some(BTreeMap::new()),
        mdm_registered: Some(false),
        mdm_policy: Some(false),
        configuration_manager: Some(false),
        restart_required: Some(false),
        pause: RawPause::Absent,
        boot: RawBoot::Absent,
        busy: None,
        domain: Some(false),
        hold: RawHold::Unreadable,
    }
}

pub(super) fn number(value: u32) -> RawPolicyValue {
    RawPolicyValue::Number(value)
}

pub(super) fn with_policy(values: &[(&str, RawPolicyValue)]) -> RawEnvironment {
    let policy = values.iter().map(|(name, value)| (name.to_ascii_lowercase(), value.clone())).collect();
    RawEnvironment { policy: Some(policy), ..plain() }
}

pub(super) fn wsus_policy() -> [(&'static str, RawPolicyValue); 2] {
    [("UseWUServer", number(1)), ("WUServer", RawPolicyValue::Text("http://wsus.example.invalid:8530".to_owned()))]
}

pub(super) fn update_id(n: u32) -> String {
    format!("{n:08X}-0000-4000-8000-000000000000")
}

pub(super) fn update(n: u32, revision: i32) -> RawUpdate {
    RawUpdate {
        update_id: Some(update_id(n)),
        revision: Some(revision),
        kbs: Some(vec![(5_000_000 + n).to_string()]),
        title: format!("Update {n}"),
        category_ids: vec![SECURITY.to_owned()],
        severity: Some(String::new()),
        browse_only: Some(false),
        deployment_action: Some(1),
        beta: Some(false),
        hidden: Some(false),
        downloaded: Some(false),
        licence_accepted: Some(true),
        can_request_input: Some(false),
        max_download_bytes: Some(1_594_518_896),
        changed_ms: Some(PATCH_TUESDAY),
        supersedes: Vec::new(),
        supersedes_unreadable: false,
        software: Some(true),
        installed: Some(false),
        restart_required: Some(false),
        recommended_disk_mb: Some(0),
    }
}

pub(super) fn found(code: i32, warnings: &[u32], updates: Vec<RawUpdate>) -> Result<RawSearch, Option<u32>> {
    let returned = u32::try_from(updates.len()).expect("few");
    Ok(RawSearch { code, warnings: Some(warnings.to_vec()), updates, returned })
}

/// A machine with an engine that is ticked by hand.
struct Bench {
    driver: SimulatedDriver,
    machine: SimulatedPatchBackend,
    engine: PatchEngine,
    estimator: ServerTimeEstimator,
    timing: PatchTiming,
}

impl Bench {
    fn new(environment: RawEnvironment) -> Self {
        let mut driver = SimulatedDriver::new(7);
        driver.clock.set_wall_ms(NOW_MS);
        let machine = SimulatedPatchBackend::default();
        machine.0.lock().expect("machine").environment = environment;
        driver.patch = Some(Box::new(machine.clone()));
        let engine = PatchEngine::open(&driver);
        let timing = PatchTiming { start_spread_ms: 0, ..PatchTiming::default() };
        Self { driver, machine, engine, estimator: ServerTimeEstimator::new(), timing }
    }

    fn answer(&self, search: Result<RawSearch, Option<u32>>) {
        self.machine.0.lock().expect("machine").search = Some(search);
    }

    fn surround(&self, environment: RawEnvironment) {
        self.machine.0.lock().expect("machine").environment = environment;
    }

    fn tick(&mut self) {
        let now = self.driver.clock.now_ms();
        self.engine.tick(&mut self.driver, &self.estimator, &self.timing, PatchInputs::default(), now);
    }

    /// Passes time as a machine that is awake does, a minute at a time.
    fn run(&mut self, ms: u64) {
        let mut left = ms;
        while left > 0 {
            let step = left.min(60_000);
            self.driver.clock.advance_both_ms(step);
            left -= step;
            self.tick();
        }
    }

    /// Passes time until one more attempt has ended, and gives the report about it.
    fn scan(&mut self) -> PatchReport {
        let before = self.scans();
        for _ in 0..26 * 60 {
            self.tick();
            self.tick();
            if self.scans() > before && self.machine.0.lock().expect("machine").hangs {
                break;
            }
            if self.scans() > before && self.engine.worker_state() != WorkerState::Running {
                break;
            }
            self.run(60_000);
        }
        assert_eq!(self.scans(), before + 1, "one more scan");
        self.report()
    }

    fn scans(&self) -> usize {
        self.machine.0.lock().expect("machine").started.len()
    }

    fn report(&self) -> PatchReport {
        let report = self.engine.report().expect("a report").clone();
        assert_eq!(report.validate(), Ok(()), "everything the engine makes may be sent");
        report
    }
}

pub(super) fn snapshot(report: &PatchReport) -> &PatchSnapshot {
    report.snapshot.as_ref().expect("a snapshot")
}

pub(super) fn attempt(report: &PatchReport) -> &ScanAttempt {
    report.attempt.as_ref().expect("an attempt")
}

#[test]
fn wu_13_the_source_is_what_windows_uses_and_not_what_a_policy_says() {
    let kind = |env: &RawEnvironment| judge_source(env).kind;
    let services = |list: Vec<RawUpdateService>, env: RawEnvironment| RawEnvironment { services: Some(list), ..env };
    let managed = with_policy(&wsus_policy());

    assert_eq!(kind(&plain()), SourceKind::WindowsUpdate);
    assert_eq!(judge_source(&plain()).service_id, Id::parse(WINDOWS_UPDATE).ok());
    let microsoft = vec![service(MICROSOFT_UPDATE, false, true), service(WINDOWS_UPDATE, false, false)];
    assert_eq!(kind(&services(microsoft, plain())), SourceKind::MicrosoftUpdate);
    // As read on the lab machines, once Windows had read the policy.
    let wsus = vec![service(WSUS, true, true), service(WINDOWS_UPDATE, false, false)];
    assert_eq!(kind(&services(wsus.clone(), managed.clone())), SourceKind::Wsus);
    // A scan-source policy: the server is still registered, and another service is the default.
    let mixed = vec![service(WSUS, true, false), service(WINDOWS_UPDATE, false, true)];
    assert_eq!(kind(&services(mixed, managed.clone())), SourceKind::Other);
    assert_eq!(kind(&services(vec![service(&update_id(9), false, true)], plain())), SourceKind::Other);

    // The policy was written and Windows has not read it, and the reverse.
    assert_eq!(kind(&managed), SourceKind::Unknown);
    assert_eq!(kind(&services(wsus, plain())), SourceKind::Unknown);
    for broken in [
        RawEnvironment { services: None, ..plain() },
        RawEnvironment { policy: None, ..plain() },
        services(Vec::new(), plain()),
        services(vec![service(WINDOWS_UPDATE, false, false)], plain()),
        services(vec![service(WINDOWS_UPDATE, false, true), service(MICROSOFT_UPDATE, false, true)], plain()),
        services(vec![service("not an identifier", false, true)], plain()),
    ] {
        assert_eq!(judge_source(&broken), PatchSource { kind: SourceKind::Unknown, service_id: None }, "{broken:?}");
    }
}

#[test]
fn wu_14_who_manages_updates_by_the_first_line_that_applies() {
    use UpdateManager::*;
    let text = |text: &str| RawPolicyValue::Text(text.to_owned());
    type Case<'a> = (&'a str, Vec<(&'a str, RawPolicyValue)>, UpdateManager);
    let cases: Vec<Case<'_>> = vec![
        ("no policy", vec![], None),
        ("values that decide nothing", vec![("SetActiveHours", number(1)), ("TargetGroup", text("Lab"))], None),
        ("automatic updates explicitly on", vec![("NoAutoUpdate", number(0))], None),
        ("automatic updates off", vec![("NoAutoUpdate", number(1))], SourceOnly),
        ("off beats a schedule", vec![("NoAutoUpdate", number(1)), ("AUOptions", number(4))], SourceOnly),
        ("notify", vec![("AUOptions", number(2))], SourceOnly),
        ("download and let a person install", vec![("AUOptions", number(7))], SourceOnly),
        ("install on a schedule", vec![("AUOptions", number(4))], Elsewhere),
        ("a local administrator chooses", vec![("AUOptions", number(5))], Unknown),
        ("a deferral", vec![("DeferQualityUpdates", number(1))], Elsewhere),
        ("a deferral that is off", vec![("DeferQualityUpdates", number(0))], None),
        ("a pause", vec![("PauseQualityUpdatesStartTime", text("2026-12-20"))], Elsewhere),
        ("an empty pause", vec![("PauseQualityUpdatesStartTime", text(" "))], None),
        ("a deadline beats notify", vec![("AUOptions", number(2)), ("SetComplianceDeadline", number(1))], Elsewhere),
        ("a maintenance window of Windows", vec![("MaintenanceWindowEnabled", number(1))], Elsewhere),
        ("a pinned release", vec![("TargetReleaseVersionInfo", text("25H2"))], Elsewhere),
        ("a name nobody listed, even at 0", vec![("BrandNewPolicy", number(0))], Unknown),
        ("a wrong type", vec![("SetActiveHours", RawPolicyValue::Other)], Unknown),
        ("a switch as text", vec![("NoAutoUpdate", text("1"))], Unknown),
        ("a switch with another number", vec![("NoAutoUpdate", number(2))], Unknown),
        ("a server alone, with automatic updates on by default", wsus_policy().to_vec(), Elsewhere),
    ];
    for (name, values, expected) in cases {
        assert_eq!(judge_manager(&with_policy(&values)), expected, "{name}");
    }
    let mut notify_behind_wsus = wsus_policy().to_vec();
    notify_behind_wsus.push(("AUOptions", number(2)));
    assert_eq!(judge_manager(&with_policy(&notify_behind_wsus)), SourceOnly);
    let served = RawEnvironment { services: Some(vec![service(WSUS, true, true)]), ..plain() };
    assert_eq!(judge_manager(&served), Elsewhere, "Windows still uses a server whose policy is gone");

    for owned in [
        RawEnvironment { mdm_registered: Some(true), ..plain() },
        RawEnvironment { mdm_policy: Some(true), ..plain() },
        RawEnvironment { configuration_manager: Some(true), policy: Option::None, ..plain() },
    ] {
        assert_eq!(judge_manager(&owned), Elsewhere, "{owned:?}");
    }
    for unread in [
        RawEnvironment { mdm_registered: Option::None, ..plain() },
        RawEnvironment { mdm_policy: Option::None, ..plain() },
        RawEnvironment { configuration_manager: Option::None, ..plain() },
        RawEnvironment { policy: Option::None, ..plain() },
    ] {
        assert_eq!(judge_manager(&unread), Unknown, "{unread:?}");
    }
}

#[test]
fn wu_7_to_wu_11_a_good_scan_reports_each_update() {
    let mut bench = Bench::new(plain());
    bench.answer(found(
        2,
        &[],
        vec![
            RawUpdate { severity: Some("Critical".to_owned()), title: "A\r\ntitle ".to_owned(), ..update(2, 201) },
            RawUpdate { kbs: Some(vec![]), browse_only: Some(true), ..update(1, 200) },
            RawUpdate { deployment_action: Some(4), licence_accepted: None, ..update(3, 1) },
            RawUpdate { category_ids: vec![DEFINITIONS.to_uppercase()], downloaded: Some(true), ..update(4, 1) },
            RawUpdate { category_ids: vec!["3689bdc8-b205-4af4-8d4a-a63924c5e9d5".to_owned()], ..update(5, 1) },
            RawUpdate { category_ids: vec![], hidden: Some(true), ..update(6, 1) },
            RawUpdate { beta: Some(true), can_request_input: Some(true), ..update(7, 1) },
            RawUpdate { kbs: Some((1..=20).map(|kb| kb.to_string()).collect()), ..update(8, 1) },
        ],
    ));
    let report = bench.scan();
    assert_eq!(attempt(&report).result, ScanResult::Succeeded);
    assert_eq!(attempt(&report).trigger, ScanTrigger::Startup);
    assert_eq!((report.manager, report.control), (UpdateManager::None, PatchControl::Observe));
    assert_eq!((report.source.kind, report.restart), (SourceKind::WindowsUpdate, RestartReport::None));
    let list = snapshot(&report);
    assert!(list.is_complete(), "{:?}", list.incomplete);
    assert_eq!((list.offered, list.last_complete), (8, Some(list.observed)));
    assert_eq!(list.observed, attempt(&report).started, "as old as the start of the search");

    let row = |n: usize| list.updates.get(n - 1).expect("an update");
    assert_eq!(row(2).title, "Atitle");
    assert_eq!((row(2).severity, row(1).severity), (Some(PatchSeverity::Critical), None));
    assert_eq!(row(2).evidence, Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: PATCH_TUESDAY }));
    assert_eq!(row(2).max_download_bytes, Some(1_594_518_896));
    assert!(row(1).kbs.numbers.is_empty() && !row(1).kbs.truncated, "an update without a number is no doubt");
    let judged: Vec<_> = list.updates.iter().map(|u| (u.classification, u.decision, u.attention)).collect();
    use {AttentionReason as A, Classification as C, PatchDecision as D};
    assert_eq!(
        judged,
        [
            (C::SecurityUpdates, D::Excluded, None),
            (C::SecurityUpdates, D::AwaitingApproval, None),
            (C::SecurityUpdates, D::Excluded, Some(A::LicenceTerms)),
            (C::DefinitionUpdates, D::Excluded, None),
            (C::Upgrades, D::Excluded, None),
            (C::Unknown, D::Excluded, Some(A::HiddenLocally)),
            (C::SecurityUpdates, D::Excluded, Some(A::UserInput)),
            (C::SecurityUpdates, D::Held, None),
        ]
    );
    let optional: Vec<_> = list.updates.iter().map(|u| u.optional).collect();
    assert_eq!(optional, [true, false, true, false, false, false, false, false]);
    assert!(row(4).downloaded && row(8).kbs.truncated);
}

#[test]
fn wu_21_and_wu_24_a_failed_attempt_leaves_the_last_good_list_alone() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], (1..=5).map(|n| update(n, 1)).collect()));
    let good = bench.scan();
    let list = snapshot(&good).clone();

    // Offline, a dead WSUS, and one dead source of two that returned nothing, as the lab showed them.
    let failures = [
        (Err(Some(0x8024_402C)), ScanResult::Failed, Some(0x8024_402C)),
        (Err(None), ScanResult::Failed, None),
        (found(3, &[DEAD_SERVER], vec![]), ScanResult::Failed, Some(DEAD_SERVER)),
        (found(5, &[], vec![]), ScanResult::Aborted, None),
        // The other source did answer, with one update. That is no reason to forget the other five.
        (found(3, &[DEAD_SERVER], vec![update(9, 1)]), ScanResult::Incomplete, Some(DEAD_SERVER)),
        (found(2, &[], vec![RawUpdate::default()]), ScanResult::Succeeded, None),
    ];
    for (answer, result, hresult) in failures {
        bench.answer(answer.clone());
        let report = bench.scan();
        assert_eq!((attempt(&report).result, attempt(&report).hresult), (result, hresult), "{answer:?}");
        assert_eq!(snapshot(&report), &list, "{answer:?}");
    }
    // Good news replaces it, also when it is empty (`WU-23`).
    bench.answer(found(2, &[], vec![]));
    let report = bench.scan();
    assert_eq!((snapshot(&report).updates.len(), snapshot(&report).is_complete()), (0, true));
}

#[test]
fn wu_22_a_partial_list_says_why_and_gives_way_to_another() {
    use IncompleteReason::*;
    let mut bench = Bench::new(plain());
    let reasons = |bench: &mut Bench, answer: Result<RawSearch, Option<u32>>| {
        bench.answer(answer);
        let report = bench.scan();
        assert_eq!(snapshot(&report).last_complete, Option::None, "none was complete yet");
        snapshot(&report).incomplete.clone()
    };
    assert_eq!(reasons(&mut bench, found(3, &[DEAD_SERVER], vec![update(1, 1)])), [Source]);
    assert_eq!(reasons(&mut bench, found(3, &[DEAD_SERVER], vec![update(2, 1)])), [Source]);
    assert_eq!(snapshot(&bench.report()).updates.len(), 1, "one partial list replaces another");
    let restart = WARNING_RESTART_REQUIRED;
    assert_eq!(reasons(&mut bench, found(2, &[restart, restart], vec![update(1, 1)])), [Restart]);
    assert_eq!(attempt(&bench.report()).hresult, Some(restart));
    let unread_warnings = RawSearch { code: 2, warnings: Option::None, updates: vec![update(1, 1)], returned: 1 };
    assert_eq!(reasons(&mut bench, Ok(unread_warnings)), [Source]);
    assert_eq!(
        attempt(&bench.report()).result,
        ScanResult::Incomplete,
        "no warning that could be read is no good news"
    );
    assert_eq!(reasons(&mut bench, found(2, &[], vec![update(1, 1), RawUpdate::default()])), [Unreadable]);

    // More than one report carries, those that are not optional first.
    let many: Vec<RawUpdate> = (1..=200).map(|n| RawUpdate { browse_only: Some(n <= 100), ..update(n, 1) }).collect();
    assert_eq!(reasons(&mut bench, found(2, &[], many)), [Cut]);
    let report = bench.report();
    assert_eq!((snapshot(&report).updates.len(), snapshot(&report).offered), (128, 200));
    assert_eq!(snapshot(&report).updates.iter().filter(|update| !update.optional).count(), 100);
    assert_eq!(bench.engine.worker_state(), WorkerState::Idle, "the agent itself has seen them all");
    let beyond = RawSearch { code: 2, warnings: Some(vec![]), updates: vec![update(1, 1)], returned: 5_000 };
    assert_eq!(reasons(&mut bench, Ok(beyond)), [Cut]);
    assert_eq!(snapshot(&bench.report()).offered, 5_000);
}

#[test]
fn wu_22_a_pause_in_settings_makes_a_list_incomplete_until_it_ends() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![]));
    let cases = [
        (RawPause::Until("2036-01-01T00:00:00Z".to_owned()), true),
        (RawPause::Until("2026-01-01T00:00:00Z".to_owned()), false),
        (RawPause::Until(String::new()), false),
        (RawPause::Until("next week".to_owned()), true),
        (RawPause::Until("2036-02-30T00:00:00Z".to_owned()), true),
        (RawPause::Unreadable, true),
        (RawPause::Absent, false),
    ];
    for (pause, paused) in cases {
        bench.surround(RawEnvironment { pause: pause.clone(), ..plain() });
        let report = bench.scan();
        assert_eq!(attempt(&report).result, ScanResult::Succeeded, "Windows gives no warning");
        let expected: &[IncompleteReason] = if paused { &[IncompleteReason::Paused] } else { &[] };
        assert_eq!(snapshot(&report).incomplete, expected, "{pause:?}");
    }
}

#[test]
fn wu_37_what_could_not_be_read_never_looks_like_good_news() {
    let mut bench = Bench::new(RawEnvironment { restart_required: None, ..plain() });
    let broken: [fn(&mut RawUpdate); 5] = [
        |u| u.browse_only = None,
        |u| u.deployment_action = None,
        |u| u.beta = None,
        |u| u.hidden = None,
        |u| u.downloaded = None,
    ];
    for (n, apply) in broken.into_iter().enumerate() {
        let mut raw = update(1, 1);
        apply(&mut raw);
        bench.answer(found(2, &[], vec![raw]));
        let report = bench.scan();
        let list = snapshot(&report);
        assert_eq!(list.incomplete, [IncompleteReason::Unreadable], "case {n}");
        let row = list.updates.first().expect("the update is still listed");
        assert_eq!((row.optional, row.beta, row.decision), (false, false, PatchDecision::Held), "case {n}");
        assert_eq!(report.restart, RestartReport::Unknown);
    }
    bench.answer(found(2, &[], vec![RawUpdate { kbs: None, ..update(1, 1) }]));
    let report = bench.scan();
    let row = snapshot(&report).updates.first().expect("an update");
    assert!(row.kbs.truncated && row.decision == PatchDecision::Held, "unread numbers are not \"no numbers\"");
}

#[test]
fn wu_115_ten_entries_of_one_identity_are_one_update() {
    let mut bench = Bench::new(plain());
    let day = 86_400_000;
    let entry = |title: &str, days: u64| RawUpdate {
        title: title.to_owned(),
        changed_ms: Some(PATCH_TUESDAY - days * day),
        ..update(1, 200)
    };
    let entries = vec![
        entry("Internal", 9),
        RawUpdate { deployment_action: Some(4), downloaded: Some(true), ..entry("Zulu", 1) },
        entry("Alpha", 1),
        RawUpdate { hidden: Some(true), ..entry("Prerelease", 5) },
    ];
    for order in [entries.clone(), entries.iter().rev().cloned().collect()] {
        bench.answer(found(2, &[], order));
        let report = bench.scan();
        let list = snapshot(&report);
        assert_eq!((list.updates.len(), list.offered, list.is_complete()), (1, 1, true));
        let row = list.updates.first().expect("an update");
        assert_eq!(row.title, "Alpha", "the latest date, then the first title");
        assert_eq!(row.evidence.expect("evidence").at_ms, PATCH_TUESDAY - day);
        // Required once is required, and hidden once is hidden.
        assert_eq!((row.optional, row.downloaded, row.hidden), (false, false, true));
    }
    let mut undated = entries;
    undated.push(RawUpdate { changed_ms: None, ..entry("Undated", 0) });
    let mut fresh = Bench::new(plain());
    fresh.answer(found(2, &[], undated));
    let report = fresh.scan();
    assert_eq!(snapshot(&report).updates.first().expect("an update").evidence, None);
}

#[test]
fn wu_6_and_wu_48_a_changed_revision_is_another_update_with_its_own_evidence() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![update(1, 200)]));
    bench.scan();
    let later = |raw: RawUpdate, days: u64| RawUpdate { changed_ms: Some(PATCH_TUESDAY + days * 86_400_000), ..raw };
    bench.answer(found(2, &[], vec![later(update(1, 200), 2), later(update(1, 201), 3)]));
    let report = bench.scan();
    let rows: Vec<_> = snapshot(&report)
        .updates
        .iter()
        .map(|u| (u.identity.revision(), u.evidence.expect("evidence").at_ms, u.evidence_changed))
        .collect();
    assert_eq!(
        rows,
        [(200, PATCH_TUESDAY, true), (201, PATCH_TUESDAY + 3 * 86_400_000, false)],
        "the first value stays, and the new revision starts again"
    );

    // Another source gives evidence of its own, of another kind.
    let mut wsus = with_policy(&wsus_policy());
    wsus.services = Some(vec![service(WSUS, true, true)]);
    bench.surround(wsus);
    let report = bench.scan();
    let evidence = snapshot(&report).updates.first().expect("an update").evidence;
    let expected = ReleaseEvidence { kind: EvidenceKind::ServerDeployed, at_ms: PATCH_TUESDAY + 2 * 86_400_000 };
    assert_eq!(evidence, Some(expected));
    assert_eq!((report.source.kind, report.manager), (SourceKind::Wsus, UpdateManager::Elsewhere));

    // Dates that nobody can believe, and a source that nobody can name.
    let mut fresh = Bench::new(plain());
    let at = |n: u32, ms: u64| RawUpdate { changed_ms: Some(ms), ..update(n, 1) };
    fresh.answer(found(2, &[], vec![at(1, 1_438_127_999_999), at(2, 1_438_128_000_000), at(3, NOW_MS + 48 * HOUR)]));
    let report = fresh.scan();
    let known: Vec<_> = snapshot(&report).updates.iter().map(|u| u.evidence.is_some()).collect();
    assert_eq!(known, [false, true, false]);
}

#[test]
fn wu_50_an_update_names_only_what_this_machine_was_offered_before() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![update(1, 1), update(2, 1)]));
    bench.scan();
    let newer =
        RawUpdate { supersedes: vec![update_id(1), update_id(3), update_id(77), "junk".to_owned()], ..update(3, 1) };
    bench.answer(found(2, &[], vec![newer]));
    let report = bench.scan();
    let row = snapshot(&report).updates.first().expect("an update").clone();
    assert_eq!(row.supersedes, [Id::parse(&update_id(1).to_lowercase()).expect("an identifier")]);
}

#[test]
fn wu_18_when_it_scans() {
    let mut bench = Bench::new(plain());
    bench.timing.start_spread_ms = HOUR / 2;
    bench.answer(found(2, &[], vec![]));
    bench.tick();
    assert_eq!(bench.scans(), 0, "a new process waits a random time");
    bench.run(HOUR / 2 + 60_000);
    assert_eq!(bench.scans(), 1, "and no longer than half an hour");
    bench.run(19 * HOUR);
    assert_eq!(bench.scans(), 1);
    bench.run(6 * HOUR);
    assert_eq!(bench.scans(), 2, "22 hours, moved by at most a tenth");
    assert_eq!(attempt(&bench.report()).trigger, ScanTrigger::Schedule);

    // 1, 2, 4 and 8 hours after failures, each moved by a tenth, and never past the schedule.
    let mut bench = Bench::new(plain());
    bench.answer(Err(Some(0x8024_402C)));
    bench.scan();
    let mut starts = vec![bench.driver.clock.now_ms()];
    for minute in 0..40 * 60 {
        let before = bench.scans();
        bench.run(60_000);
        if bench.scans() > before {
            starts.push(bench.driver.clock.now_ms());
            bench.tick();
            let trigger = attempt(&bench.report()).trigger;
            assert_eq!(trigger == ScanTrigger::Retry, starts.len() <= 5, "scan {} at minute {minute}", starts.len());
        }
        if starts.len() == 6 {
            break;
        }
    }
    let gaps: Vec<u64> = starts.windows(2).map(|pair| pair[1] - pair[0]).collect();
    for (gap, hours) in gaps.iter().zip([1, 2, 4, 8]) {
        assert!((hours * HOUR * 9 / 10..=hours * HOUR * 11 / 10 + 120_000).contains(gap), "{hours} h: {gap} ms");
    }
    let whole: u64 = gaps.iter().sum();
    assert!(
        (22 * HOUR * 9 / 10..=22 * HOUR * 11 / 10 + 120_000).contains(&whole),
        "the schedule still counts: {whole}"
    );

    // A machine that slept through its scan does not start it with everybody else's.
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![]));
    bench.scan();
    bench.timing.start_spread_ms = HOUR / 2;
    let before = bench.scans();
    bench.driver.clock.advance_both_ms(72 * HOUR);
    bench.tick();
    assert_eq!(bench.scans(), before);
    bench.run(HOUR / 2 + 60_000);
    assert_eq!(bench.scans(), before + 1);

    // A pending restart makes every scan incomplete, and trying again would change nothing.
    let mut bench = Bench::new(RawEnvironment { restart_required: Some(true), ..plain() });
    bench.answer(found(2, &[WARNING_RESTART_REQUIRED], vec![update(1, 1)]));
    bench.scan();
    bench.run(19 * HOUR);
    assert_eq!(bench.scans(), 1);
}

#[test]
fn wu_27_to_wu_29_a_search_that_hangs_is_cancelled_once_and_blocks_nothing() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![update(1, 1)]));
    let good = snapshot(&bench.scan()).clone();
    bench.machine.0.lock().expect("machine").hangs = true;
    bench.answer(found(2, &[], vec![]));
    bench.scan();
    assert_eq!(bench.engine.worker_state(), WorkerState::Running);
    bench.run(HOUR - 60_000);
    assert!(bench.machine.0.lock().expect("machine").aborted.is_empty());
    bench.run(120_000);
    assert_eq!(bench.machine.0.lock().expect("machine").aborted, [2], "cancelled at its limit, once");
    let report = bench.report();
    assert_eq!((attempt(&report).result, report.control), (ScanResult::TimedOut, PatchControl::Observe));
    assert_eq!(snapshot(&report), &good);

    bench.run(16 * 60_000);
    assert_eq!(bench.engine.worker_state(), WorkerState::Stuck);
    assert_eq!(bench.report().control, PatchControl::Held(HeldReason::WuaStuck), "the server can see why");
    bench.run(30 * HOUR);
    assert_eq!(bench.scans(), 2, "nothing is started beside it");
    assert_eq!(bench.machine.0.lock().expect("machine").aborted.len(), 1);

    // A number from before changes nothing. The right one frees the worker and never improves the attempt.
    bench.machine.end_scan(1);
    bench.tick();
    assert_eq!(bench.engine.worker_state(), WorkerState::Stuck);
    bench.machine.end_scan(2);
    bench.machine.0.lock().expect("machine").hangs = false;
    bench.tick();
    let report = bench.report();
    assert_eq!((attempt(&report).result, report.control), (ScanResult::TimedOut, PatchControl::Observe));
    assert_eq!(snapshot(&report), &good);
}

#[test]
fn wu_98_a_look_reports_what_changed_and_nothing_else() {
    let mut bench = Bench::new(plain());
    bench.tick();
    bench.tick();
    let first = bench.report();
    assert_eq!((first.attempt.is_none(), first.snapshot.is_none()), (true, true), "never scanned, and says so");
    assert_eq!((first.manager, first.source.kind), (UpdateManager::None, SourceKind::WindowsUpdate));
    bench.answer(found(2, &[], vec![update(1, 1)]));
    let scanned = bench.scan();
    bench.run(2 * HOUR);
    assert_eq!(bench.report(), scanned, "looks that find nothing new make no report");

    bench.surround(RawEnvironment { restart_required: Some(true), ..plain() });
    bench.run(16 * 60_000);
    let waiting = bench.report();
    let RestartReport::Needed(restart) = waiting.restart else { panic!("a restart is needed") };
    assert_eq!((restart.state, restart.cause), (RestartState::Pending, RestartCause::Other));
    assert_eq!(restart.since, waiting.collected);
    assert_eq!((&waiting.attempt, &waiting.snapshot), (&scanned.attempt, &scanned.snapshot), "a look is no scan");
    assert!(waiting.sequence > scanned.sequence && waiting.report_id != scanned.report_id);

    let mut moved = with_policy(&wsus_policy());
    moved.services = Some(vec![service(WSUS, true, true)]);
    moved.restart_required = Some(true);
    bench.surround(moved);
    bench.run(16 * 60_000);
    let report = bench.report();
    assert_eq!((report.source.kind, report.manager), (SourceKind::Wsus, UpdateManager::Elsewhere));
    assert_eq!(snapshot(&report).source.kind, SourceKind::WindowsUpdate, "the list keeps where it came from");
    assert_eq!(report.restart, waiting.restart, "since the first time");
    bench.run(2 * HOUR);
    assert_eq!(bench.report().sequence, report.sequence);
}

#[test]
fn wu_98_a_machine_without_the_interface_says_that_it_cannot_scan() {
    let mut bench = Bench::new(plain());
    bench.answer(Err(Some(0x8007_0422)));
    assert_eq!(bench.scan().control, PatchControl::Held(HeldReason::WuaUnavailable));
    bench.answer(Err(Some(0x8024_402C)));
    assert_eq!(bench.scan().control, PatchControl::Observe, "an error of the network is another matter");
    // A system that has no such interface at all sends nothing (`WU-1`).
    bench.driver.patch = None;
    let mut engine = PatchEngine::open(&SimulatedDriver::new(3));
    engine.tick(&mut bench.driver, &bench.estimator, &bench.timing, PatchInputs::default(), 1);
    assert!(engine.report().is_none());
}

#[test]
fn wu_116_the_record_survives_a_restart_and_a_damaged_one_is_lost_as_a_whole() {
    let mut bench = Bench::new(plain());
    bench.answer(found(2, &[], vec![update(1, 200)]));
    let report = bench.scan();
    let reopened = PatchEngine::open(&bench.driver);
    assert_eq!(reopened.report(), Some(&report));
    assert!(!reopened.is_confirmed());
    // What was offered, and when, is part of it.
    bench.engine = reopened;
    let later = RawUpdate { changed_ms: Some(PATCH_TUESDAY + 1), ..update(1, 200) };
    bench.answer(found(2, &[], vec![later]));
    let row = snapshot(&bench.scan()).updates.first().expect("an update").clone();
    assert_eq!((row.evidence.expect("evidence").at_ms, row.evidence_changed), (PATCH_TUESDAY, true));

    let mut raw = bench.driver.storage().read_file(PATCH_STATE_PATH, 1 << 21).expect("the record");
    let middle = raw.len() / 2;
    raw[middle] ^= 1;
    crate::store::write_atomic(bench.driver.storage(), PATCH_STATE_PATH, &raw, bench.driver.rng()).expect("written");
    assert!(PatchEngine::open(&bench.driver).report().is_none());
    bench.engine.reset(&bench.driver);
    assert!(bench.engine.report().is_none());
    assert!(bench.driver.storage().read_file(PATCH_STATE_PATH, 1 << 21).is_err(), "nothing of one tenant is left");
}

// ---------------------------------------------------------------------------------------------------------
// Through the agent's loop
// ---------------------------------------------------------------------------------------------------------

pub(super) struct Loop {
    pub agent: AgentLoop,
    pub driver: SimulatedDriver,
    pub transport: SimulatedTransport,
    pub machine: SimulatedPatchBackend,
}

pub(super) fn enrolled(answer: Result<RawSearch, Option<u32>>) -> Loop {
    let mut driver = SimulatedDriver::new(11);
    driver.enrollment_token = Some(EnrollmentToken::from_random(&[0x53; 32]));
    let machine = SimulatedPatchBackend::default();
    {
        let mut inside = machine.0.lock().expect("machine");
        inside.environment = plain();
        inside.search = Some(answer);
    }
    driver.patch = Some(Box::new(machine.clone()));
    let mut transport = SimulatedTransport::new(driver.clock.clone());
    let device_id = Id::parse("00000001-0000-4000-8000-000000000411").expect("device id");
    transport.push_enroll(Ok(EnrollResult::Enrolled(EnrollResponse { device_id, server_time_ms: NOW_MS })));
    let mut config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    assert!(config.features.iter().any(|name| name == PATCH_FEATURE), "PR-191: announced by default");
    config.patch.start_spread_ms = 0;
    let mut agent = AgentLoop::open(config, &driver).expect("open agent");
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::Enrolled(_)));
    Loop { agent, driver, transport, machine }
}

impl Loop {
    /// One connection to a server that announces `features`.
    pub(super) fn connect(&mut self, features: &[&str], script: Vec<ScriptedRecv>) -> Vec<Framed<AgentFrame>> {
        let welcome = Welcome {
            session_id: Id::parse("00000001-0000-4000-8000-000000000422").expect("session id"),
            server_time_ms: NOW_MS + self.driver.clock.now_ms(),
            heartbeat_interval_s: 300,
            limits: Limits::defaults(),
            features: features.iter().map(|name| (*name).to_owned()).collect(),
        };
        let mut script = script;
        script.push(ScriptedRecv::Closed { code: Some(close::GOING_AWAY), reason: "done".to_owned() });
        let transcript: SessionTranscript = self.transport.push_session(welcome, script);
        let _ = self.agent.step(&mut self.driver, &mut self.transport);
        let frames = transcript.sent_frames();
        frames.iter().map(|b| decode_agent_frame(b, &EffectiveLimits::BUILT_IN).expect("a valid frame")).collect()
    }
}

pub(super) fn reports(frames: &[Framed<AgentFrame>]) -> Vec<(u64, PatchReport)> {
    let report = |f: &Framed<AgentFrame>| match &f.frame {
        AgentFrame::PatchReport(report) => Some((f.seq, (**report).clone())),
        _ => None,
    };
    frames.iter().filter_map(report).collect()
}

pub(super) fn ack(seq: u64, re: u64, ack: PatchReportAck) -> ScriptedRecv {
    let framed = Framed { seq, re: Some(re), frame: ServerFrame::PatchReportAck(ack) };
    ScriptedRecv::Text(framed.encode(&EffectiveLimits::BUILT_IN).expect("a valid answer"))
}

pub(super) fn answer(report: &PatchReport, status: PatchAckStatus) -> PatchReportAck {
    PatchReportAck {
        report_id: report.report_id.clone(),
        sequence: report.sequence,
        status,
        accepted: Some((report.sequence, report.report_id.clone())),
        reason: None,
    }
}

pub(super) fn wait(ms: u64) -> ScriptedRecv {
    ScriptedRecv::Tick { advance_ms: ms }
}

#[test]
fn pr_191_a_new_agent_beside_an_old_server_scans_and_sends_nothing() {
    let mut rig = enrolled(found(2, &[], vec![update(1, 1)]));
    let stranger = rig.agent.patch_engine().report().cloned();
    let unsolicited = PatchReportAck {
        report_id: Id::from_bytes([9; 16]),
        sequence: 1,
        status: PatchAckStatus::Accepted,
        accepted: Some((1, Id::from_bytes([9; 16]))),
        reason: None,
    };
    let sent = rig.connect(&["inventory.v1"], vec![wait(500), wait(500), ack(1, 1, unsolicited), wait(500)]);
    assert_eq!(stranger, None);
    assert!(reports(&sent).is_empty());
    let refused =
        |f: &Framed<AgentFrame>| matches!(&f.frame, AgentFrame::Error(e) if e.code == ErrorFrame::NOT_ALLOWED);
    assert!(sent.iter().any(refused), "an answer that belongs to no feature here is refused");
    assert_eq!(rig.machine.0.lock().expect("machine").started.len(), 1, "it scans all the same");
    assert!(!rig.agent.patch_engine().is_confirmed(), "and keeps its latest state for a newer server");
    let sent = rig.connect(&[PATCH_FEATURE], vec![wait(500)]);
    assert_eq!(reports(&sent).len(), 1);
}

#[test]
fn wu_116_and_pr_193_a_report_is_sent_again_unchanged_until_it_is_confirmed() {
    let mut rig = enrolled(found(2, &[], vec![update(1, 1)]));
    // The first look, then the scan a minute later, and no answer for more than 30 seconds.
    let sent = reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), wait(500), wait(61_000), wait(31_000)]));
    let (_, last) = sent.last().expect("reports").clone();
    let same: Vec<_> = sent.iter().filter(|(_, report)| report.sequence == last.sequence).collect();
    assert_eq!(
        same.len(),
        2,
        "sent again after 30 seconds: {:?}",
        sent.iter().map(|s| s.1.sequence).collect::<Vec<_>>()
    );
    assert!(same.iter().all(|(_, report)| *report == last), "byte for byte the same");
    assert!(last.snapshot.is_some());
    assert_eq!(last.collected.time_source, InventoryTimeSource::ServerEstimate);

    // Again on the next connection. The server has it already.
    let script = vec![wait(500), ack(1, 2, answer(&last, PatchAckStatus::Duplicate)), wait(40_000), wait(40_000)];
    let sent = reports(&rig.connect(&[PATCH_FEATURE], script));
    assert_eq!(sent, [(2, last.clone())], "once, and then never again");
    assert!(rig.agent.patch_engine().is_confirmed());
    assert!(reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), wait(40_000)])).is_empty());

    // An enrollment under another identity starts from nothing.
    rig.agent.local_reset_identity(&mut rig.driver).expect("reset");
    assert!(rig.agent.patch_engine().report().is_none());
}

#[test]
fn pr_193_stale_rejected_and_error_each_have_a_way_on() {
    // The record was lost, and the server holds sequence 40.
    let mut rig = enrolled(found(2, &[], vec![update(1, 1)]));
    let first = reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), wait(500)]));
    let (seq, report) = first.first().expect("a report").clone();
    assert_eq!(seq, 2);
    let current = rig.agent.patch_engine().report().expect("a report").clone();
    let stale =
        PatchReportAck { accepted: Some((40, Id::from_bytes([4; 16]))), ..answer(&current, PatchAckStatus::Stale) };
    let scans = rig.machine.0.lock().expect("machine").started.len();
    let sent = reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), ack(1, 2, stale), wait(500), wait(500)]));
    let (_, renewed) = sent.last().expect("a report").clone();
    assert_eq!(renewed.sequence, 41, "after the one that is stored");
    assert_eq!((&renewed.attempt, &renewed.snapshot), (&current.attempt, &current.snapshot));
    assert_ne!(renewed.report_id, report.report_id);
    assert_eq!(rig.machine.0.lock().expect("machine").started.len(), scans, "without another scan");

    // An archived tenant: nothing more on this connection, and the report is kept.
    let refusal =
        |reason| PatchReportAck { accepted: None, reason: Some(reason), ..answer(&renewed, PatchAckStatus::Rejected) };
    let archived = ack(1, 2, refusal(PatchRejectReason::ArchivedTenant));
    let sent = reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), archived, wait(40_000), wait(40_000)]));
    assert_eq!((sent.len(), rig.agent.patch_engine().is_confirmed()), (1, false));
    // A report that breaks a rule is not sent for ever.
    let invalid = ack(1, 2, refusal(PatchRejectReason::InvalidReport));
    let sent = reports(&rig.connect(&[PATCH_FEATURE], vec![wait(500), invalid, wait(40_000), wait(40_000)]));
    assert_eq!((sent.len(), rig.agent.patch_engine().is_confirmed()), (1, true));
}
