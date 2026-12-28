//! Windows Update identity, asynchronous work, partial results and the patch report
//! (`docs/spec/patching.md`; `docs/spec/protocol.md`, `PR-191` to `PR-193`).
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use ownrmm_proto::channel::{AgentFrame, FrameError, Framed, ServerFrame, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::*;

const NOW: u64 = 1_800_000_000_000;
const DEAD: u32 = 0x8024_0438;
const RESTART: u32 = WARNING_RESTART_REQUIRED;
const KIND: [OperationKind; 3] = [OperationKind::Scan, OperationKind::Download, OperationKind::Install];

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn identity(byte: u8, revision: u32) -> UpdateIdentity {
    UpdateIdentity::new(id(byte), revision).expect("a valid revision")
}

fn at(at_ms: u64) -> Moment {
    Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate }
}

fn update(byte: u8, revision: u32) -> OfferedUpdate {
    OfferedUpdate {
        identity: identity(byte, revision),
        kbs: KbNumbers { numbers: vec![5_066_791, 5_072_653], truncated: false },
        title: "2026-12 Cumulative Update".to_owned(),
        classification: Classification::SecurityUpdates,
        severity: Some(PatchSeverity::Critical),
        optional: false,
        beta: false,
        hidden: false,
        downloaded: true,
        max_download_bytes: Some(900_000_000),
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: NOW - 1_000 }),
        evidence_changed: true,
        supersedes: vec![id(0xA0), id(0xA1)],
        decision: PatchDecision::Waiting,
        eligible_at_ms: Some(NOW + 1_000),
        attention: Some(AttentionReason::LicenceTerms),
    }
}

fn source() -> PatchSource {
    PatchSource { kind: SourceKind::MicrosoftUpdate, service_id: Some(id(0x79)) }
}

fn report() -> PatchReport {
    PatchReport {
        report_id: id(1),
        sequence: 7,
        collected: at(NOW),
        policy_sha256: Some(Sha256Hex::of(b"policy")),
        control: PatchControl::Held(HeldReason::ManagedElsewhere),
        manager: UpdateManager::Elsewhere,
        source: PatchSource { kind: SourceKind::Wsus, service_id: Some(id(0x3d)) },
        automatic_updates: AutomaticUpdates::Held,
        hold: Some(HoldReport {
            state: HoldState::Held,
            ends: Some((NOW + 86_400_000, HoldWait::UpdateMissing)),
            gone: None,
        }),
        blocked: Some(BlockedReason::NoWindow),
        unknown_settings: vec!["a_new_setting".to_owned(), "b2".to_owned()],
        attempt: Some(ScanAttempt {
            trigger: ScanTrigger::Retry,
            started: at(NOW - 50),
            finished: at(NOW - 10),
            result: ScanResult::Failed,
            source: source(),
            hresult: Some(0x8024_402C),
        }),
        snapshot: Some(PatchSnapshot {
            observed: at(NOW - 900),
            source: source(),
            incomplete: Vec::new(),
            offered: 3,
            last_complete: Some(at(NOW - 900)),
            updates: vec![update(3, 200), update(3, 201), update(4, 1)],
        }),
        outcomes: vec![PatchOutcome {
            outcome_id: id(9),
            operation: OutcomeOperation::Install,
            identity: identity(3, 200),
            state: OutcomeState::RestartPending,
            started: at(NOW - 800),
            changed: at(NOW - 700),
            licence_accepted: true,
            hresult: None,
            policy_sha256: Some(Sha256Hex([0x5a; 32])),
        }],
        restart: RestartReport::Needed(PatchRestart {
            state: RestartState::Snoozed,
            cause: RestartCause::Ownrmm,
            since: at(NOW - 700),
            until_ms: Some(NOW + 60_000),
            snoozes_used: 2,
            problem: Some(RestartProblem::NoticeFailed),
            people: None,
        }),
        next_window: Some(PatchWindow { start_ms: NOW + 5, end_ms: NOW + 6 }),
        missed_window: Some(PatchWindow { start_ms: NOW - 6, end_ms: NOW - 5 }),
        restarts_left: Some(3),
        last_restart: Some(LastRestart {
            kind: LastRestartKind::Request,
            asked: at(NOW - 90_000),
            result: LastRestartResult::Restarted,
            started_again: Some(true),
        }),
        raised_settings: Vec::new(),
    }
}

fn smallest() -> PatchReport {
    PatchReport {
        policy_sha256: None,
        control: PatchControl::Observe,
        manager: UpdateManager::None,
        automatic_updates: AutomaticUpdates::Left,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: None,
        snapshot: None,
        outcomes: Vec::new(),
        restart: RestartReport::None,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings: Vec::new(),
        ..report()
    }
}

/// The member at `path`, for a test that breaks one.
fn member<'a>(value: &'a mut Value, path: &[&str]) -> &'a mut std::collections::BTreeMap<String, Value> {
    let mut at = value;
    for key in path {
        at = match at {
            Value::Object(members) => members.get_mut(*key).expect("the member is there"),
            Value::Array(items) => items.get_mut(key.parse::<usize>().expect("an index")).expect("the item is there"),
            _ => unreachable!("the path leads through objects and arrays"),
        };
    }
    let Value::Object(members) = at else { unreachable!("the path ends at an object") };
    members
}

#[test]
fn wu_5_an_identity_is_an_update_id_with_a_revision() {
    let upper = UpdateIdentity::from_windows("7971F918-A847-4430-9279-4A52D1EFE18D", 200).expect("a UUID in any case");
    let lower = UpdateIdentity::from_windows("7971f918-a847-4430-9279-4a52d1efe18d", 200).expect("lowercase");
    assert_eq!(upper, lower);
    assert_eq!(upper.update_id().as_str(), "7971f918-a847-4430-9279-4a52d1efe18d");
    // WU-6: another revision is another update.
    assert_ne!(upper, UpdateIdentity::from_windows("7971f918-a847-4430-9279-4a52d1efe18d", 201).expect("valid"));
    for (text, revision) in [("", 1), ("KB5066791", 1), ("{7971f918-a847-4430-9279-4a52d1efe18d}", 1)] {
        assert!(UpdateIdentity::from_windows(text, revision).is_err(), "{text:?} is no identity");
    }
    assert!(UpdateIdentity::from_windows("7971f918-a847-4430-9279-4a52d1efe18d", -1).is_err());
    assert!(UpdateIdentity::new(id(1), 2_147_483_647).is_ok());
    assert!(UpdateIdentity::new(id(1), 2_147_483_648).is_err());
}

#[test]
fn wu_7_an_update_has_no_kb_number_one_or_several() {
    assert_eq!(collect_kbs([]), KbNumbers::default());
    assert_eq!(collect_kbs(["5066791"]).numbers, [5_066_791]);
    assert_eq!(collect_kbs(["KB5072653", "kb5066791", " 5066791 "]).numbers, [5_066_791, 5_072_653]);
    let junk = ["", "KB", "0", "-5", "+5", "5.0", "KBKB5", "4294967296", "５", "é5", "KB 5"];
    assert_eq!(collect_kbs(junk), KbNumbers::default());
    assert_eq!(parse_kb("4294967295"), Some(u32::MAX));

    let many: Vec<String> = (1..=17).map(|number| number.to_string()).collect();
    let forward = collect_kbs(many.iter().map(String::as_str));
    let backward = collect_kbs(many.iter().rev().map(String::as_str));
    assert!(forward.truncated && forward.numbers.len() == MAX_KB_NUMBERS);
    assert_eq!(forward, backward, "the order Windows used does not matter");
    let sixteen = collect_kbs(many.iter().take(16).map(String::as_str));
    assert!(!sixteen.truncated && sixteen.numbers.len() == 16);
    assert!(!collect_kbs(std::iter::repeat_n("5", 40)).truncated, "one number many times is one number");
}

#[test]
fn wu_8_a_classification_comes_from_one_published_identifier() {
    // S-11, copied from Microsoft's page by script and compared with it on 2026-12-22.
    let published = [
        ("5c9376ab-8ce6-464a-b136-22113dd69801", "application"),
        ("434de588-ed14-48f5-8eed-a15e09a991f6", "connectors"),
        ("e6cf1350-c01b-414d-a61f-263d14d133b4", "critical_updates"),
        ("e0789628-ce08-4437-be74-2495b842f43b", "definition_updates"),
        ("e140075d-8433-45c3-ad87-e72345b36078", "developer_kits"),
        ("b54e7d24-7add-428f-8b75-90a396fa584f", "feature_packs"),
        ("9511d615-35b2-47bb-927f-f73d8e9260bb", "guidance"),
        ("0fa1201d-4330-4fa8-8ae9-b877473b6441", "security_updates"),
        ("68c5b0a3-d1a6-4553-ae49-01d3a7827828", "service_packs"),
        ("b4832bd8-e735-4761-8daf-37f882276dab", "tools"),
        ("28bc880e-0592-4cbf-8f95-c79b17911d5f", "update_rollups"),
        ("cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83", "updates"),
        // Not on the page: read from Windows' own root categories on the lab machines, 2026-12-22.
        ("3689bdc8-b205-4af4-8d4a-a63924c5e9d5", "upgrades"),
    ];
    for (category, name) in published {
        assert_eq!(Classification::from_category_ids([category]).as_str(), name);
    }
    let security = "0FA1201D-4330-4FA8-8AE9-B877473B6441";
    let updates = "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83";
    let product = "a3c2375d-0c8a-42f9-bce0-28333e198407";
    assert_eq!(Classification::from_category_ids([product, security]), Classification::SecurityUpdates);
    assert_eq!(Classification::from_category_ids([security, security]), Classification::SecurityUpdates);
    assert_eq!(Classification::from_category_ids([security, updates]), Classification::Unknown);
    assert_eq!(Classification::from_category_ids([product, "Security Updates", ""]), Classification::Unknown);
    assert_eq!(Classification::from_category_ids([]), Classification::Unknown);
}

#[test]
fn wu_9_and_wu_11_an_absent_severity_stays_absent_and_a_title_is_cleaned() {
    assert_eq!(PatchSeverity::from_msrc("Critical"), Some(PatchSeverity::Critical));
    for text in ["", "Unspecified", "Kritisch"] {
        assert_eq!(PatchSeverity::from_msrc(text), None);
    }
    assert_eq!(clean_title(" a\r\nb\u{0}\u{85}c "), "abc");
    assert_eq!(clean_title(&"é".repeat(101)), "é".repeat(100));
    assert_eq!(clean_title(&format!("{}é", "a".repeat(199))).len(), 199, "no half character");
}

#[test]
fn wu_20_and_wu_21_only_a_clean_search_is_complete_and_a_failed_one_makes_no_snapshot() {
    let cases: [(i32, &[u32], bool, ScanResult, bool); 18] = [
        (2, &[], true, ScanResult::Succeeded, true),
        // WU-23: an empty scan is a good answer.
        (2, &[], false, ScanResult::Succeeded, true),
        (2, &[RESTART, RESTART], true, ScanResult::Incomplete, true),
        (2, &[RESTART], false, ScanResult::Incomplete, true),
        (2, &[DEAD], true, ScanResult::Incomplete, true),
        (3, &[], true, ScanResult::Incomplete, true),
        (3, &[DEAD], true, ScanResult::Incomplete, true),
        // As the lab showed it: one source is dead and nothing came back. It must not empty the list.
        (3, &[DEAD], false, ScanResult::Failed, false),
        (3, &[], false, ScanResult::Failed, false),
        (3, &[RESTART], false, ScanResult::Failed, false),
        (2, &[RESTART, DEAD], false, ScanResult::Failed, false),
        (4, &[], true, ScanResult::Failed, false),
        (5, &[], true, ScanResult::Aborted, false),
        (0, &[], true, ScanResult::Failed, false),
        (1, &[], true, ScanResult::Failed, false),
        (6, &[], true, ScanResult::Failed, false),
        (-1, &[], true, ScanResult::Failed, false),
        (4, &[RESTART], false, ScanResult::Failed, false),
    ];
    for (code, warnings, any, result, snapshot) in cases {
        assert_eq!(ScanResult::of_search(code, warnings, any), result, "code {code}, {warnings:x?}, any {any}");
        assert_eq!(result.makes_snapshot(), snapshot, "code {code}");
    }
    assert!(!ScanResult::TimedOut.makes_snapshot());
    assert_eq!(telling_warning(&[RESTART, DEAD, 0x8024_0001]), Some(DEAD), "an error tells more than a note");
    assert_eq!(telling_warning(&[RESTART]), Some(RESTART));
    assert_eq!(telling_warning(&[]), None);
}

#[test]
fn wu_25_a_snapshot_is_stale_after_two_missed_scans() {
    assert_eq!(snapshot_stale_after_ms(22), 174_240_000);
    assert_eq!(snapshot_stale_after_ms(4), 2 * 4 * 3_600_000 * 11 / 10);
}

#[test]
fn wu_32_and_wu_33_each_update_answers_for_itself() {
    use OutcomeState::*;
    let install = [
        (Some(0), NotStarted),
        (Some(1), Unknown),
        (Some(2), InstalledUnverified),
        (Some(3), Unknown),
        (Some(4), Failed),
        (Some(5), Unknown),
        (Some(6), Unknown),
        (Some(i32::MIN), Unknown),
        (None, Unknown),
    ];
    for (code, outcome) in install {
        let (no, yes) = (Some(false), Some(true));
        assert_eq!(OutcomeState::of_install(code, no, no), outcome, "install, code {code:?}");
        let worked = outcome == InstalledUnverified;
        let with_restart = if worked { RestartPending } else { outcome };
        for (own, operation) in [(yes, no), (no, yes), (yes, None), (None, yes)] {
            let read = OutcomeState::of_install(code, own, operation);
            assert_eq!(read, with_restart, "code {code:?}, restart {own:?} and {operation:?}");
        }
        // A restart that could not be read is not "no restart".
        let unread = if worked { Unknown } else { outcome };
        for (own, operation) in [(None, no), (no, None), (None, None)] {
            assert_eq!(OutcomeState::of_install(code, own, operation), unread, "code {code:?}");
        }
        // Every outcome of a download is final, and one that the agent stopped itself did not fail.
        let (download, stopped) = match code {
            Some(2) => (Downloaded, Downloaded),
            Some(0) => (NotStarted, NotStarted),
            _ => (Failed, NotStarted),
        };
        assert_eq!(OutcomeState::of_download(code, false), download, "download, code {code:?}");
        assert_eq!(OutcomeState::of_download(code, true), stopped, "stopped download, code {code:?}");
        assert!(!download.is_open() && !stopped.is_open());
    }
    // A batch of three that Windows calls a success: one worked, one failed, one did not answer.
    let batch = [Some(2), Some(4), None].map(|code| OutcomeState::of_install(code, Some(false), Some(false)));
    assert_eq!(batch, [InstalledUnverified, Failed, Unknown]);
    assert!(batch.iter().all(|outcome| !outcome.is_installed()), "no result closes an update by itself");
}

#[test]
fn wu_34_only_a_complete_later_search_settles_an_outcome() {
    use OutcomeState::*;
    let good = VerifyingSearch {
        quality: SearchQuality::Clean,
        began_after_outcome: true,
        nothing_before: 0,
        finding: SearchFinding::Installed,
    };
    let findings = [
        (SearchFinding::RestartRequired, RestartPending),
        (SearchFinding::Installed, Verified),
        (SearchFinding::NotInstalled, NotInstalled),
        (SearchFinding::ReplacedByInstalled, Superseded),
        (SearchFinding::Nothing, Unresolved),
    ];
    for outcome in OutcomeState::ALL.iter().copied() {
        for (finding, settled) in findings {
            let search = VerifyingSearch { finding, ..good };
            let judged = outcome.is_open() && outcome != RestartPending;
            let expected = if judged { settled } else { outcome };
            assert_eq!(outcome.after_search(&search), expected, "{outcome:?} and {finding:?}");
            for weak in [
                VerifyingSearch { quality: SearchQuality::Unusable, ..search },
                VerifyingSearch { began_after_outcome: false, ..search },
            ] {
                assert_eq!(outcome.after_search(&weak), outcome, "{outcome:?} and {weak:?}");
            }
            // Every search on a machine that waits for a restart says so. It can still show that one update does.
            let waiting = VerifyingSearch { quality: SearchQuality::RestartWarning, ..search };
            let expected = if finding == SearchFinding::RestartRequired { expected } else { outcome };
            assert_eq!(outcome.after_search(&waiting), expected, "{outcome:?} and {waiting:?}");
        }
    }
    // Only a boot ends the wait for a restart, and it proves nothing about the update.
    for outcome in OutcomeState::ALL.iter().copied() {
        let expected = if outcome == RestartPending { InstalledUnverified } else { outcome };
        assert_eq!(outcome.after_boot(), expected);
    }
    // An update that no search finds any more is settled as not installed at the third, never as installed.
    for (nothing_before, settled) in [(1, Unresolved), (2, NotInstalled), (u8::MAX, NotInstalled)] {
        let search = VerifyingSearch { nothing_before, finding: SearchFinding::Nothing, ..good };
        assert_eq!(Unresolved.after_search(&search), settled, "{nothing_before} before");
        assert_eq!(Unresolved.after_search(&VerifyingSearch { nothing_before, ..good }), Verified);
    }
    // WU-35.
    let open: Vec<_> = OutcomeState::ALL.iter().copied().filter(|outcome| outcome.is_open()).collect();
    assert_eq!(open, [Unknown, InstalledUnverified, RestartPending, Unresolved]);
    let installed: Vec<_> = OutcomeState::ALL.iter().copied().filter(|outcome| outcome.is_installed()).collect();
    assert_eq!(installed, [Verified]);
}

#[test]
fn wu_34_a_restart_warning_is_the_only_one_that_a_search_may_carry() {
    use SearchQuality::*;
    let cases: [(i32, Option<&[u32]>, SearchQuality); 9] = [
        (2, Some(&[]), Clean),
        (2, Some(&[RESTART]), RestartWarning),
        (2, Some(&[RESTART, RESTART]), RestartWarning),
        (2, Some(&[RESTART, DEAD]), Unusable),
        (2, Some(&[DEAD]), Unusable),
        (2, None, Unusable),
        (3, Some(&[RESTART]), Unusable),
        (3, Some(&[]), Unusable),
        (4, Some(&[]), Unusable),
    ];
    for (code, warnings, quality) in cases {
        assert_eq!(SearchQuality::of(code, warnings), quality, "code {code}, {warnings:x?}");
    }
}

/// A worker that has made its first complete scan.
fn settled() -> Worker {
    let mut worker = Worker::new();
    let scan = worker.start(OperationKind::Scan, 0).expect("a scan may start");
    assert!(worker.completed(scan, COMPLETE, 0));
    worker
}

const COMPLETE: Completion = Completion::Scan { complete: true };
const CERTAIN: Completion = Completion::Work { certain: true };

#[test]
fn wu_28_one_operation_runs_at_a_time() {
    for kind in KIND {
        let mut worker = settled();
        assert_eq!(worker.state(), WorkerState::Idle);
        let number = worker.start(kind, 0).expect("nothing runs");
        assert_eq!(worker.state(), WorkerState::Running);
        for other in KIND {
            assert_eq!(worker.start(other, 1), Err(StartRefusal::Busy));
        }
        let last = kind.limit_ms() - 1;
        assert_eq!(worker.tick(last), WorkerAction::Nothing);
        let completion = if kind == OperationKind::Scan { COMPLETE } else { CERTAIN };
        let mut late = worker.clone();
        assert!(worker.completed(number, completion, last));
        assert_eq!(worker.state(), WorkerState::Idle);
        assert!(!worker.completed(number, completion, last), "a second completion is dropped");
        assert_ne!(worker.start(kind, 2), Ok(number), "a number is never used again");
        // At the limit it is late, whether or not anybody has looked at the clock.
        assert!(late.completed(number, completion, last + 1));
        assert_eq!(late.state(), WorkerState::RescanRequired);
    }
}

#[test]
fn wu_29_a_hang_is_cancelled_once_then_waited_for_then_scanned() {
    let limit = OperationKind::Install.limit_ms();
    let mut worker = settled();
    let number = worker.start(OperationKind::Install, 100).expect("nothing runs");
    assert_eq!(worker.tick(99 + limit), WorkerAction::Nothing);
    assert_eq!(worker.tick(100 + limit), WorkerAction::RequestAbort, "the limit has passed at equality");
    assert_eq!(worker.state(), WorkerState::Aborting);
    assert_eq!(worker.tick(101 + limit), WorkerAction::Nothing);
    assert_eq!(worker.cancel(102 + limit), WorkerAction::Nothing, "cancellation is requested once");
    assert_eq!(worker.start(OperationKind::Scan, 103 + limit), Err(StartRefusal::Busy));
    assert_eq!(worker.tick(100 + limit + ABORT_GRACE_MS), WorkerAction::ReportStuck);
    assert_eq!(worker.state(), WorkerState::Stuck);
    assert_eq!(worker.tick(u64::MAX), WorkerAction::Nothing);
    assert_eq!(worker.start(OperationKind::Scan, u64::MAX), Err(StartRefusal::Busy), "stuck stays stuck");

    // WU-30: the late completion is read, and starts nothing.
    assert!(worker.completed(number, CERTAIN, u64::MAX));
    assert_eq!(worker.state(), WorkerState::RescanRequired, "late work is in doubt even if it looks certain");
    assert_eq!(worker.start(OperationKind::Install, 0), Err(StartRefusal::RescanFirst));
    assert_eq!(worker.start(OperationKind::Download, 0), Err(StartRefusal::RescanFirst));
    let scan = worker.start(OperationKind::Scan, 0).expect("a scan may start");
    assert!(worker.completed(scan, Completion::Scan { complete: false }, 1));
    assert_eq!(worker.state(), WorkerState::RescanRequired, "a scan that is not complete settles nothing");
    let scan = worker.start(OperationKind::Scan, 0).expect("a scan may start");
    assert!(worker.completed(scan, COMPLETE, 1));
    assert_eq!(worker.state(), WorkerState::Idle);
}

#[test]
fn wu_30_a_completion_with_another_number_or_kind_changes_nothing() {
    let mut worker = settled();
    let first = worker.start(OperationKind::Scan, 0).expect("nothing runs");
    assert!(worker.completed(first, Completion::Scan { complete: false }, 1));
    assert_eq!(worker.state(), WorkerState::Idle, "a scan that fails in time leaves nothing in doubt");
    let second = worker.start(OperationKind::Install, 0).expect("nothing runs");
    let before = worker.clone();
    assert!(!worker.completed(first, CERTAIN, 1));
    assert!(!worker.completed(second + 1, CERTAIN, 1));
    assert!(!worker.completed(second, COMPLETE, 1));
    assert_eq!(worker, before);
    assert!(worker.completed(second, Completion::Work { certain: false }, 1));
    assert_eq!(worker.state(), WorkerState::RescanRequired);
}

#[test]
fn wu_31_a_new_process_always_scans_first_and_a_cancelled_scan_does_not_count() {
    let mut worker = Worker::new();
    assert_eq!(worker, Worker::default());
    assert_eq!(worker.state(), WorkerState::RescanRequired);
    assert_eq!(worker.start(OperationKind::Install, 0), Err(StartRefusal::RescanFirst));
    let scan = worker.start(OperationKind::Scan, 0).expect("a scan may start");
    assert_eq!(worker.cancel(5), WorkerAction::RequestAbort);
    assert!(worker.completed(scan, COMPLETE, 6));
    assert_eq!(worker.state(), WorkerState::RescanRequired);
    assert_eq!(worker.cancel(7), WorkerAction::Nothing, "nothing runs");
}

#[test]
fn wu_31_an_install_of_an_earlier_process_lets_nothing_but_a_scan_start() {
    let mut worker = Worker::inheriting(1_000);
    assert_eq!((worker.state(), worker.current_kind()), (WorkerState::Inherited, None));
    assert_eq!(worker.start(OperationKind::Install, 1_000), Err(StartRefusal::Busy));
    assert_eq!(worker.start(OperationKind::Download, 1_000), Err(StartRefusal::Busy));
    assert_eq!(worker.cancel(1_001), WorkerAction::Nothing, "it is not this process's to cancel");
    let scan = worker.start(OperationKind::Scan, 1_000).expect("a scan may start");
    assert_eq!(worker.state(), WorkerState::Running);
    assert!(worker.completed(scan, COMPLETE, 1_002));
    assert_eq!(worker.state(), WorkerState::Inherited, "a scan does not end it");
    let mut ended = worker.clone();
    ended.inherited_ended();
    assert_eq!(ended.state(), WorkerState::RescanRequired, "and what it left is in doubt all the same");

    // Windows 11 says that it is not busy in the middle of an install.
    let last = 999 + INSTALL_LIMIT_MS;
    for busy in [Some(false), Some(true), None] {
        assert_eq!(worker.look_at_inherited(last, busy), WorkerAction::Nothing);
        assert_eq!(worker.state(), WorkerState::Inherited);
    }
    let mut quiet = worker.clone();
    assert_eq!(quiet.look_at_inherited(last + 1, Some(false)), WorkerAction::Nothing);
    assert_eq!(quiet.state(), WorkerState::RescanRequired, "after its limit that is enough");
    for busy in [Some(true), None] {
        let mut worker = worker.clone();
        assert_eq!(worker.look_at_inherited(last + 1, busy), WorkerAction::ReportStuck);
        assert_eq!(worker.state(), WorkerState::Stuck);
        assert_eq!(worker.look_at_inherited(last + 2, busy), WorkerAction::Nothing, "said once");
        assert_eq!(worker.start(OperationKind::Install, last + 2), Err(StartRefusal::Busy));
        assert_eq!(worker.look_at_inherited(last + 3, Some(false)), WorkerAction::Nothing);
        assert_eq!(worker.state(), WorkerState::RescanRequired);
        assert_eq!(worker.look_at_inherited(last + 4, busy), WorkerAction::Nothing, "it is over");
    }
}

#[test]
fn pr_191_the_feature_needs_both_peers() {
    let with = vec![PATCH_FEATURE.to_owned()];
    let without = vec!["inventory.v1".to_owned()];
    assert!(patch_negotiated(&with, &with));
    assert!(!patch_negotiated(&with, &without) && !patch_negotiated(&without, &with));
}

#[test]
fn pr_192_a_report_round_trips_and_ignores_what_it_does_not_know() {
    for report in [report(), smallest()] {
        let value = report.to_value().expect("a valid report");
        let bytes = json::to_canonical(&value);
        let parsed = json::parse(&bytes, bytes.len()).expect("the canonical form parses");
        assert_eq!(PatchReport::from_value(parsed), Ok(report.clone()));

        let mut newer = value.clone();
        for path in [&[][..], &["control"], &["restart"]] {
            member(&mut newer, path).insert("added_later".to_owned(), Value::Null);
        }
        assert_eq!(PatchReport::from_value(newer), Ok(report));
    }
}

#[test]
fn pr_192_every_known_member_is_required_or_refuses_null() {
    let good = report().to_value().expect("a valid report");
    let optional = [
        "hold",
        "policy_sha256",
        "attempt",
        "snapshot",
        "next_window",
        "missed_window",
        "blocked",
        "hresult",
        "service_id",
        "severity",
        "evidence",
        "max_download_bytes",
        "eligible_at_ms",
        "attention",
        "until_ms",
        "snoozes_used",
        "problem",
        "people",
        "restarts_left",
        "last_restart",
        "started_again",
    ];
    let paths: [&[&str]; 19] = [
        &[],
        &["hold"],
        &["source"],
        &["control"],
        &["attempt"],
        &["attempt", "started"],
        &["attempt", "source"],
        &["snapshot"],
        &["snapshot", "observed"],
        &["snapshot", "updates", "0"],
        &["snapshot", "updates", "0", "evidence"],
        &["outcomes", "0"],
        &["outcomes", "0", "changed"],
        &["restart"],
        &["restart", "since"],
        &["last_restart"],
        &["last_restart", "asked"],
        &["next_window"],
        &["missed_window"],
    ];
    let mut checked = 0;
    for path in paths {
        let keys: Vec<String> = member(&mut good.clone(), path).keys().cloned().collect();
        for key in keys {
            let mut without = good.clone();
            member(&mut without, path).remove(&key);
            let accepted = PatchReport::from_value(without).is_ok();
            assert_eq!(accepted, optional.contains(&key.as_str()), "{path:?} without {key}");
            for wrong in [Value::Null, Value::Int(-1), Value::Str("\u{7}".to_owned())] {
                let mut broken = good.clone();
                member(&mut broken, path).insert(key.clone(), wrong.clone());
                assert!(PatchReport::from_value(broken).is_err(), "{path:?} with {key} = {wrong:?}");
            }
            checked += 1;
        }
    }
    assert!(checked >= 65, "only {checked} members were checked");
}

#[test]
fn pr_192_bounds_hold_in_both_directions() {
    type Break = fn(&mut PatchReport);
    fn first(report: &mut PatchReport) -> &mut OfferedUpdate {
        let snapshot = report.snapshot.as_mut().expect("a snapshot");
        snapshot.updates.first_mut().expect("an update")
    }
    fn snapshot(report: &mut PatchReport) -> &mut PatchSnapshot {
        report.snapshot.as_mut().expect("a snapshot")
    }
    fn restart(report: &mut PatchReport) -> &mut PatchRestart {
        let RestartReport::Needed(restart) = &mut report.restart else { unreachable!("a restart") };
        restart
    }
    let breaks: [(&str, Break); 31] = [
        ("sequence 0", |r| r.sequence = 0),
        ("sequence over 2^53 - 1", |r| r.sequence = 1 << 53),
        ("a time over 2^53 - 1", |r| r.collected.at_ms = 1 << 53),
        ("two revisions out of order", |r| snapshot(r).updates.swap(0, 1)),
        ("one update twice", |r| snapshot(r).updates.insert(0, update(3, 200))),
        ("a complete snapshot that is not the last one", |r| snapshot(r).last_complete = Some(at(NOW - 901))),
        ("a complete snapshot without its time", |r| snapshot(r).last_complete = None),
        ("too many updates", |r| {
            snapshot(r).offered = 129;
            snapshot(r).updates = (0..129).map(|n| update(3, n)).collect();
        }),
        ("more updates than were offered", |r| snapshot(r).offered = 2),
        ("one reason twice", |r| snapshot(r).incomplete = vec![IncompleteReason::Cut, IncompleteReason::Cut]),
        ("reasons out of order", |r| snapshot(r).incomplete = vec![IncompleteReason::Restart, IncompleteReason::Cut]),
        ("17 KB numbers", |r| first(r).kbs.numbers = (1..=17).collect()),
        ("KB 0", |r| first(r).kbs.numbers = vec![0]),
        ("KB numbers out of order", |r| first(r).kbs.numbers = vec![2, 1]),
        ("a long title", |r| first(r).title = "a".repeat(201)),
        ("a line feed in a title", |r| first(r).title = "a\nb".to_owned()),
        ("an update that replaces itself", |r| first(r).supersedes = vec![id(3)]),
        ("an end of a wait that is over", |r| first(r).decision = PatchDecision::Eligible),
        ("one outcome twice", |r| r.outcomes = [r.outcomes.clone(), r.outcomes.clone()].concat()),
        ("a policy for what was only observed", |r| r.outcomes[0].operation = OutcomeOperation::Observed),
        ("a restart that is none", |r| restart(r).state = RestartState::None),
        ("a restart that is unknown", |r| restart(r).state = RestartState::Unknown),
        ("a notice for somebody else's restart", |r| restart(r).cause = RestartCause::Other),
        ("21 snoozes", |r| restart(r).snoozes_used = 21),
        ("an end for a restart that only waits", |r| restart(r).state = RestartState::Pending),
        ("an end for a restart that has begun", |r| restart(r).state = RestartState::Restarting),
        ("setting names out of order", |r| r.unknown_settings.reverse()),
        ("a setting name with a space", |r| r.unknown_settings = vec!["a b".to_owned()]),
        ("a setting name of 65 bytes", |r| r.unknown_settings = vec!["a".repeat(65)]),
        ("33 setting names", |r| r.unknown_settings = (10..43).map(|n| format!("s{n}")).collect()),
        ("a window that ends as it starts", |r| r.next_window = Some(PatchWindow { start_ms: 5, end_ms: 5 })),
    ];
    for (name, apply) in breaks {
        let mut broken = report();
        apply(&mut broken);
        assert!(broken.validate().is_err(), "{name} is refused");
        assert!(broken.to_value().is_err(), "{name} is not written");
    }
    // `PR-304`: of a restart that nobody saw in time it can say that the machine has started since, and not that it has not.
    for (started_again, is_right) in [(None, true), (Some(true), true), (Some(false), false)] {
        let mut unseen = report();
        let last = unseen.last_restart.as_mut().expect("one");
        (last.result, last.started_again) = (LastRestartResult::NotObserved, started_again);
        assert_eq!(unseen.validate().is_ok(), is_right, "{started_again:?}");
    }
    let mut other = report();
    *restart(&mut other) = PatchRestart {
        state: RestartState::Pending,
        cause: RestartCause::Other,
        until_ms: None,
        problem: Some(RestartProblem::StillRequired),
        ..*restart(&mut report())
    };
    assert_eq!(other.validate(), Ok(()));
    restart(&mut other).state = RestartState::Restarting;
    assert!(other.validate().is_err(), "OwnRMM never restarts for somebody else");
    restart(&mut other).cause = RestartCause::Operator;
    assert_eq!(other.validate(), Ok(()));
    other.missed_window = Some(PatchWindow { start_ms: 5, end_ms: 4 });
    assert!(other.validate().is_err(), "a missed window is a window too");
    // WU-22: an incomplete snapshot says why, and may name an older complete one or none.
    let mut partial = report();
    snapshot(&mut partial).incomplete = IncompleteReason::ALL.to_vec();
    snapshot(&mut partial).last_complete = None;
    assert_eq!(partial.validate(), Ok(()));
    assert!(!snapshot(&mut partial).is_complete());
    // WU-37: a restart that could not be read is not "none", and says nothing else.
    let unread = PatchReport { restart: RestartReport::Unknown, ..report() };
    let value = unread.to_value().expect("a valid report");
    assert_eq!(PatchReport::from_value(value.clone()), Ok(unread));
    let mut chatty = value;
    member(&mut chatty, &["restart"]).insert("snoozes_used".to_owned(), Value::Int(1));
    assert!(PatchReport::from_value(chatty).is_err());
    // PR-213: an outcome says which policy allowed it, and one from an older agent does not.
    let mut old = report().to_value().expect("a valid report");
    let Some(Value::Array(outcomes)) = member(&mut old, &[]).get_mut("outcomes") else { panic!("a list") };
    let Value::Object(first) = &mut outcomes[0] else { panic!("an outcome") };
    assert_eq!(first.remove("policy_sha256"), Some(Value::Str("5a".repeat(32))));
    assert_eq!(PatchReport::from_value(old.clone()).expect("a report").outcomes[0].policy_sha256, None);
    let Some(Value::Array(outcomes)) = member(&mut old, &[]).get_mut("outcomes") else { panic!("a list") };
    let Value::Object(first) = &mut outcomes[0] else { panic!("an outcome") };
    for bad in [Value::Null, Value::Str("5A".repeat(32)), Value::Str("5a".repeat(31)), Value::Int(1)] {
        first.insert("policy_sha256".to_owned(), bad.clone());
        assert!(read_outcome(Value::Object(first.clone())).is_err(), "{bad:?}");
    }
    // The reader checks what the writer checks.
    let mut value = report().to_value().expect("a valid report");
    member(&mut value, &["restart"]).insert("state".to_owned(), Value::Str("none".to_owned()));
    assert!(PatchReport::from_value(value).is_err(), "a restart that is none carries nothing else");
    let mut value = report().to_value().expect("a valid report");
    member(&mut value, &["control"]).insert("state".to_owned(), Value::Str("enforce".to_owned()));
    assert!(PatchReport::from_value(value).is_err(), "only held control has a reason");
    let mut value = report().to_value().expect("a valid report");
    member(&mut value, &["restart"]).insert("snoozes_used".to_owned(), Value::Int(0));
    assert!(PatchReport::from_value(value).is_err(), "no snooze is written as absence");
}

#[test]
fn pr_192_the_largest_report_fits_one_frame() {
    let mut report = report();
    let largest = |n: u32| OfferedUpdate {
        identity: UpdateIdentity::new(id(3), 2_147_483_000 + n).expect("a valid revision"),
        kbs: KbNumbers { numbers: (0..16).map(|k| u32::MAX - 15 + k).collect(), truncated: true },
        // A quotation mark takes two bytes in JSON, the most a character of a clean title can cost.
        title: "\"".repeat(MAX_TITLE_BYTES),
        classification: Classification::DefinitionUpdates,
        severity: Some(PatchSeverity::Important),
        max_download_bytes: Some((1 << 53) - 1),
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::ServerDeployed, at_ms: (1 << 53) - 1 }),
        supersedes: (0xA0..0xB0).map(id).collect(),
        eligible_at_ms: Some((1 << 53) - 1),
        attention: Some(AttentionReason::RepeatedFailure),
        ..update(3, 0)
    };
    let snapshot = report.snapshot.as_mut().expect("a snapshot");
    snapshot.updates = (0..128).map(largest).collect();
    snapshot.offered = u32::MAX;
    snapshot.incomplete = IncompleteReason::ALL.to_vec();
    let outcome = PatchOutcome {
        state: OutcomeState::InstalledUnverified,
        identity: UpdateIdentity::new(id(3), 2_147_483_000).expect("a valid revision"),
        hresult: Some(u32::MAX),
        ..report.outcomes.first().expect("an outcome").clone()
    };
    report.unknown_settings = (10..42).map(|n| format!("{}{n}", "s".repeat(62))).collect();
    report.outcomes = (0..64).map(|n| PatchOutcome { outcome_id: id(n), ..outcome.clone() }).collect();
    let bytes = json::to_canonical(&report.to_value().expect("a valid report"));
    let limit = EffectiveLimits::BUILT_IN.frame_bytes_to_server;
    // A frame adds its type, its seq and the braces of its body.
    assert!(bytes.len() as u64 + 256 <= limit, "{} of {limit} bytes", bytes.len());
}

#[test]
fn pr_193_an_acknowledgment_says_what_is_stored() {
    let accepted = PatchReportAck {
        report_id: id(1),
        sequence: 7,
        status: PatchAckStatus::Accepted,
        accepted: Some((7, id(1))),
        reason: None,
    };
    let good = [
        accepted.clone(),
        PatchReportAck { status: PatchAckStatus::Duplicate, ..accepted.clone() },
        PatchReportAck { status: PatchAckStatus::Stale, accepted: Some((9, id(2))), ..accepted.clone() },
        PatchReportAck { status: PatchAckStatus::Stale, accepted: Some((7, id(2))), ..accepted.clone() },
        PatchReportAck {
            status: PatchAckStatus::Rejected,
            accepted: None,
            reason: Some(PatchRejectReason::ArchivedTenant),
            ..accepted.clone()
        },
    ];
    for ack in good {
        let value = ack.to_value().expect("a valid acknowledgment");
        assert_eq!(PatchReportAck::from_value(value.clone()), Ok(ack));
        let mut nulled = value;
        member(&mut nulled, &[]).insert("reason".to_owned(), Value::Null);
        assert!(PatchReportAck::from_value(nulled).is_err());
    }
    let bad = [
        PatchReportAck { accepted: None, ..accepted.clone() },
        PatchReportAck { accepted: Some((8, id(1))), ..accepted.clone() },
        PatchReportAck { status: PatchAckStatus::Stale, ..accepted.clone() },
        PatchReportAck { status: PatchAckStatus::Stale, accepted: Some((6, id(2))), ..accepted.clone() },
        PatchReportAck { status: PatchAckStatus::Rejected, ..accepted.clone() },
        PatchReportAck { reason: Some(PatchRejectReason::InvalidReport), ..accepted.clone() },
        PatchReportAck { sequence: 0, accepted: Some((0, id(1))), ..accepted.clone() },
    ];
    for ack in bad {
        assert!(ack.to_value().is_err(), "{ack:?}");
    }
    let mut half = accepted.to_value().expect("a valid acknowledgment");
    member(&mut half, &[]).remove("accepted_report_id");
    assert!(PatchReportAck::from_value(half).is_err());
}

#[test]
fn pr_192_pr_193_committed_fuzz_seeds_decode_and_round_trip() {
    let report_seed = include_bytes!("../fuzz/seeds/patch-report.json");
    let value = json::parse(report_seed, report_seed.len()).expect("the seed parses");
    let read = PatchReport::from_value(value).expect("the seed is a valid report");
    assert_eq!(read, report());
    assert_eq!(json::to_canonical(&read.to_value().expect("a valid report")), report_seed);

    let ack_seed = include_bytes!("../fuzz/seeds/patch-report-ack.json");
    let value = json::parse(ack_seed, ack_seed.len()).expect("the seed parses");
    let read = PatchReportAck::from_value(value).expect("the seed is a valid acknowledgment");
    assert_eq!(json::to_canonical(&read.to_value().expect("a valid acknowledgment")), ack_seed);
}

#[test]
fn pr_191_pr_192_pr_193_the_two_frames_belong_to_the_feature_and_round_trip() {
    let limits = EffectiveLimits::BUILT_IN;
    let framed = Framed { seq: 4, re: None, frame: AgentFrame::PatchReport(Box::new(report())) };
    assert_eq!((framed.frame.type_name(), framed.frame.feature()), ("patch.report", Some(PATCH_FEATURE)));
    let bytes = framed.encode(&limits).expect("the frame encodes");
    assert_eq!(decode_agent_frame(&bytes, &limits), Ok(framed));

    let ack = PatchReportAck {
        report_id: id(1),
        sequence: 7,
        status: PatchAckStatus::Accepted,
        accepted: Some((7, id(1))),
        reason: None,
    };
    let framed = Framed { seq: 9, re: Some(4), frame: ServerFrame::PatchReportAck(ack.clone()) };
    assert_eq!((framed.frame.type_name(), framed.frame.feature()), ("patch.report_ack", Some(PATCH_FEATURE)));
    let bytes = framed.encode(&limits).expect("the frame encodes");
    assert_eq!(decode_server_frame(&bytes, &limits), Ok(framed));

    // An answer that names no frame is neither written nor read.
    assert!(Framed { seq: 9, re: None, frame: ServerFrame::PatchReportAck(ack) }.encode(&limits).is_err());
    let text = String::from_utf8(bytes).expect("JSON is text").replace("\"re\":4,", "");
    assert_eq!(decode_server_frame(text.as_bytes(), &limits), Err(FrameError::Invalid { seq: 9 }));
    // A bad member costs the frame and not the connection.
    let broken = br#"{"t":"patch.report","seq":5,"sequence":0}"#;
    assert_eq!(decode_agent_frame(broken, &limits), Err(FrameError::Invalid { seq: 5 }));
}

/// Prints the seed anew after a change of the wire form: `cargo test -p ownrmm-proto --test patch -- --ignored
/// --nocapture`. The line goes to `fuzz/seeds/patch-report.json` without a line feed.
#[test]
#[ignore = "prints the seed"]
fn print_the_patch_report_seed() {
    let bytes = json::to_canonical(&report().to_value().expect("a valid report"));
    println!("{}", String::from_utf8_lossy(&bytes));
}

#[test]
fn pr_290_the_members_of_the_hold_go_together() {
    let gone = Some((HoldGone::Limit, at(NOW - 5)));
    let ends = Some((NOW + 5, HoldWait::NoCompleteScan));
    let with = |automatic_updates, state, ends, gone| PatchReport {
        automatic_updates,
        hold: Some(HoldReport { state, ends, gone }),
        ..report()
    };
    use AutomaticUpdates::{Held, Left};
    for good in [
        with(Left, HoldState::None, None, None),
        with(Held, HoldState::Held, ends, None),
        with(Left, HoldState::Gone, None, gone),
    ] {
        let value = good.to_value().expect("writes");
        assert_eq!(PatchReport::from_value(value), Ok(good));
    }
    for bad in [
        with(Left, HoldState::Held, ends, None),
        with(Held, HoldState::Held, None, None),
        with(Held, HoldState::None, None, None),
        with(Held, HoldState::Gone, None, gone),
        with(Left, HoldState::Gone, None, None),
        with(Left, HoldState::None, ends, None),
        with(Left, HoldState::Gone, ends, gone),
        with(Held, HoldState::Held, None, gone),
        with(Held, HoldState::Held, Some((u64::MAX, HoldWait::UpdateMissing)), None),
    ] {
        assert!(bad.validate().is_err(), "{bad:?}");
    }
    // Half of a pair is refused, and so is a name that nobody knows.
    for (name, value) in [("ends_at_ms", None), ("waits_for", None), ("state", Some("lost")), ("waits_for", Some("x"))]
    {
        let mut broken = report().to_value().expect("writes");
        let members = member(&mut broken, &["hold"]);
        match value {
            None => drop(members.remove(name)),
            Some(text) => drop(members.insert(name.to_owned(), Value::Str(text.to_owned()))),
        }
        assert!(PatchReport::from_value(broken).is_err(), "{name}");
    }
    // An agent that knows nothing of it says nothing.
    assert!(!smallest().to_value().is_ok_and(|value| matches!(value, Value::Object(all) if all.contains_key("hold"))));
}

#[test]
fn wu_103_what_counts_for_compliance() {
    use Classification::*;
    let named = [CriticalUpdates, SecurityUpdates, UpdateRollups, Updates, ServicePacks, Unknown];
    for one in Classification::ALL.iter().copied() {
        assert_eq!(is_in_scope(one, None, false, false), named.contains(&one), "{one:?}");
        assert_eq!(is_in_scope(one, Some(PatchSeverity::Low), false, false), one != Upgrades, "{one:?}");
        assert!(!is_in_scope(one, Some(PatchSeverity::Critical), true, false));
        assert!(!is_in_scope(one, Some(PatchSeverity::Critical), false, true));
    }
}
