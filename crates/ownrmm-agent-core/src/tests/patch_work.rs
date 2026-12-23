//! Downloading and installing updates, without Windows (`docs/spec/patching.md`, `WU-4`, `WU-26` to `WU-47`, `WU-114`,
//! `WU-116` to `WU-118`; `docs/spec/protocol.md`, `PR-193`; `P3.1c`).

use std::collections::BTreeSet;

use ownrmm_proto::channel::{AgentFrame, Framed, PolicySet, ServerFrame};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version};
use ownrmm_proto::job::JobAck;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::*;
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};

use super::patch::*;
use crate::agent::{AgentLoop, AgentLoopConfig};
use crate::clock::{MonotonicClock, ServerTimeEstimator};
use crate::os::StorageError;
use crate::patch::*;
use crate::sim::{FaultRule, ScriptedRecv, SimulatedDriver, SimulatedPatchBackend, SimulatedPatchMachine, WriteFault};

const MINUTE: u64 = 60_000;
const GIB: u64 = 1024 * 1024 * 1024;
const RESTART: u32 = WARNING_RESTART_REQUIRED;

fn boot(n: u8) -> RawBoot {
    RawBoot::Is(Id::from_bytes([n; 16]))
}

fn who(n: u32, revision: u32) -> UpdateIdentity {
    UpdateIdentity::from_windows(&update_id(n), i32::try_from(revision).expect("small")).expect("an identity")
}

fn policy() -> Sha256Hex {
    Sha256Hex::of(b"a policy that says enforce")
}

/// Allows these, in a window that stays open for `left_ms`.
fn allow(updates: &[UpdateIdentity], left_ms: Option<u64>) -> PatchPermission {
    let slot = left_ms.map(|left_ms| OpenSlot { id: 1, left_ms });
    PatchPermission::by_hand(policy(), updates.iter().cloned().collect::<BTreeSet<_>>(), slot)
}

fn downloaded(n: u32) -> RawUpdate {
    RawUpdate { downloaded: Some(true), ..update(n, 1) }
}

fn item(code: i32, hresult: u32, restart: bool) -> RawItem {
    RawItem { code: Some(code), hresult: Some(hresult), restart_required: Some(restart) }
}

fn operation(code: i32, restart: bool, items: Vec<RawItem>) -> Option<Result<RawOperation, RawFault>> {
    Some(Ok(RawOperation { code: Some(code), restart_required: Some(restart), items }))
}

/// A machine whose policy allows installing, ticked by hand.
struct Site {
    driver: SimulatedDriver,
    machine: SimulatedPatchBackend,
    engine: PatchEngine,
    estimator: ServerTimeEstimator,
    timing: PatchTiming,
    permission: Option<PatchPermission>,
    script_runs: bool,
}

impl Site {
    /// A good machine that offers `updates`.
    fn new(updates: Vec<RawUpdate>) -> Self {
        let mut driver = SimulatedDriver::new(11);
        driver.clock.set_wall_ms(NOW_MS);
        let machine = SimulatedPatchBackend::default();
        {
            let mut inner = machine.0.lock().expect("machine");
            inner.environment = RawEnvironment { boot: boot(1), ..plain() };
            inner.search = Some(found(2, &[], updates));
            inner.works = true;
            inner.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 * GIB),
                metered: Some(false),
                ..RawMachine::default()
            };
        }
        driver.patch = Some(Box::new(machine.clone()));
        let engine = PatchEngine::open(&driver);
        let timing = PatchTiming { start_spread_ms: 0, ..PatchTiming::default() };
        let mut estimator = ServerTimeEstimator::new();
        estimator.on_welcome(NOW_MS, driver.clock.now_ms(), true).expect("a time");
        Self { driver, machine, engine, estimator, timing, permission: None, script_runs: false }
    }

    fn set(&self, change: impl FnOnce(&mut SimulatedPatchMachine)) {
        change(&mut self.machine.0.lock().expect("machine"));
    }

    fn see<T>(&self, read: impl FnOnce(&SimulatedPatchMachine) -> T) -> T {
        read(&self.machine.0.lock().expect("machine"))
    }

    fn tick(&mut self) {
        let now = self.driver.clock.now_ms();
        let inputs = PatchInputs { permission: self.permission.as_ref(), machine_in_use: self.script_runs };
        self.engine.tick(&mut self.driver, &self.estimator, &self.timing, inputs, now);
    }

    /// Lets it do whatever it wants to do at this moment.
    fn settle(&mut self) {
        for _ in 0..40 {
            self.driver.clock.advance_both_ms(250);
            self.tick();
        }
    }

    /// Passes time as a machine that is awake does.
    fn run(&mut self, ms: u64) {
        for _ in 0..ms / MINUTE {
            self.driver.clock.advance_both_ms(MINUTE);
            self.tick();
        }
        self.settle();
    }

    fn sleep(&mut self, ms: u64) {
        self.driver.clock.advance_both_ms(ms);
        self.tick();
    }

    fn orders(&self) -> Vec<Vec<UpdateIdentity>> {
        self.see(|machine| machine.orders.iter().map(|order| order.updates.clone()).collect())
    }

    /// The operations that were ordered, by what was asked of the backend.
    fn kinds(&self) -> Vec<OperationKind> {
        self.see(|machine| {
            let kind = |number| machine.requests.iter().find(|request| request.number == number).map(|r| r.kind);
            machine.orders.iter().filter_map(|order| kind(order.number)).collect()
        })
    }

    fn scans(&self) -> usize {
        self.see(|machine| machine.started.len())
    }

    fn report(&self) -> PatchReport {
        self.engine.report().expect("a report").clone()
    }

    fn states(&self) -> Vec<(UpdateIdentity, OutcomeState)> {
        let mut states: Vec<_> =
            self.report().outcomes.iter().map(|outcome| (outcome.identity.clone(), outcome.state)).collect();
        states.sort();
        states
    }

    /// The server takes whatever is waiting.
    fn confirm(&mut self) {
        let report = self.report();
        let now = self.driver.clock.now_ms();
        self.engine.on_report_ack(&self.driver, &self.estimator, &answer(&report, PatchAckStatus::Accepted), now);
    }

    /// The agent's process ends and another one starts, on the same disk and the same machine.
    fn restart_agent(&mut self) {
        self.engine = PatchEngine::open(&self.driver);
    }
}

// ---------------------------------------------------------------------------------------------------------
// Nothing installs by accident (WU-4)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_4_without_a_permission_nothing_is_downloaded_or_installed() {
    let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
    site.run(48 * HOUR);
    let (requests, orders, scans) =
        site.see(|machine| (machine.requests.len(), machine.orders.len(), machine.started.len()));
    assert!(scans >= 2, "it scans and reports");
    assert_eq!((requests, orders), (0, 0), "and does not even prepare anything");
    let report = site.report();
    assert_eq!((report.control, report.policy_sha256, report.blocked), (PatchControl::Observe, None, None));
    assert!(snapshot(&report).updates.iter().all(|update| update.decision == PatchDecision::AwaitingApproval));
    assert!(site.driver.storage.raw_file(PATCH_JOURNAL_PATH).is_none(), "nothing was ever intended");
}

#[test]
fn wu_4_a_permission_that_goes_away_stops_everything_at_once() {
    let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(3 * HOUR)));
    site.settle();
    assert_eq!(site.orders(), [vec![who(2, 1)]], "one install runs");
    // The policy says `observe` now, or is gone. What runs goes on (`WU-47`), and nothing follows it.
    site.permission = None;
    site.machine.end_work();
    site.run(30 * HOUR);
    assert_eq!(site.orders().len(), 1);
    assert_eq!(site.report().control, PatchControl::Observe);

    // It goes away between the order to prepare and the answer.
    let mut site = Site::new(vec![downloaded(2)]);
    site.permission = Some(allow(&[who(2, 1)], Some(3 * HOUR)));
    while site.see(|machine| machine.requests.is_empty()) {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    site.permission = None;
    site.settle();
    assert_eq!((site.orders().len(), site.see(|machine| machine.stood_down.len())), (0, 1));
}

#[test]
fn wu_4_a_backend_that_cannot_install_never_does() {
    // What a shipped agent has, even if something gave it a permission.
    let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
    site.set(|machine| machine.works = false);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.run(24 * HOUR);
    assert!(site.orders().is_empty());
    assert!(site.report().outcomes.is_empty());
}

#[test]
fn wu_2_and_wu_63_a_permission_does_not_reach_what_is_never_installed() {
    let of = |n: u32, category: &str| RawUpdate { category_ids: vec![category.to_owned()], ..downloaded(n) };
    let updates = vec![
        of(1, "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"),
        of(2, "11111111-2222-4333-8444-555555555555"),
        RawUpdate { beta: Some(true), ..downloaded(3) },
        RawUpdate { software: Some(false), ..downloaded(4) },
        RawUpdate { kbs: None, ..downloaded(5) },
    ];
    let all: Vec<_> = (1..=5).map(|n| who(n, 1)).collect();
    let mut site = Site::new(updates);
    site.permission = Some(allow(&all, Some(24 * HOUR)));
    site.run(6 * HOUR);
    assert!(site.orders().is_empty(), "a feature update, an unknown one, a beta, a driver and one it cannot match");
}

#[test]
fn wu_15_somebody_elses_machine_is_left_alone() {
    for (environment, reason) in [
        (with_policy(&[("AUOptions", number(4))]), HeldReason::ManagedElsewhere),
        (with_policy(&[("AUOptions", number(5))]), HeldReason::ManagerUnknown),
    ] {
        let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
        site.set(|machine| machine.environment = RawEnvironment { boot: boot(1), ..environment });
        site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
        site.run(3 * HOUR);
        assert!(site.orders().is_empty());
        assert_eq!(site.report().control, PatchControl::Held(reason));
    }
    // It changes hands between the scan and the install.
    let mut site = Site::new(vec![downloaded(2)]);
    site.permission = Some(allow(&[who(2, 1)], None));
    site.settle();
    site.set(|machine| machine.environment = with_policy(&[("AUOptions", number(4))]));
    site.permission = Some(allow(&[who(2, 1)], Some(3 * HOUR)));
    site.settle();
    assert_eq!((site.see(|machine| machine.requests.len()), site.orders().len()), (1, 0));
}

// ---------------------------------------------------------------------------------------------------------
// A good day
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_40_updates_are_downloaded_together_and_installed_one_by_one_and_verified() {
    let optional = RawUpdate { browse_only: Some(true), ..update(1, 1) };
    let mut site = Site::new(vec![optional, update(2, 1), update(3, 1)]);
    let all = [who(1, 1), who(2, 1), who(3, 1)];
    site.permission = Some(allow(&all, None));
    site.settle();
    // A download needs no window (`WU-45`), an install does.
    assert_eq!(site.kinds(), [OperationKind::Download]);
    assert_eq!(site.orders()[0].len(), 3);
    let report = site.report();
    assert_eq!((report.control, report.blocked), (PatchControl::Enforce, Some(BlockedReason::NoWindow)));
    assert_eq!(report.policy_sha256, Some(policy()));
    assert!(snapshot(&report).updates.iter().all(|update| update.decision == PatchDecision::Eligible));
    assert!(site.states().iter().all(|(_, state)| *state == OutcomeState::Downloaded));
    assert_eq!(site.report().outcomes.len(), 3);

    // Once installed, each is found by the search for it.
    site.set(|machine| {
        machine.search = Some(found(2, &[], vec![1, 2, 3].into_iter().map(downloaded).collect()));
        for n in 1..=3 {
            let installed = RawUpdate { installed: Some(true), ..downloaded(n) };
            machine.checks.insert(who(n, 1), found(2, &[], vec![installed]).expect("a search"));
        }
    });
    site.permission = Some(allow(&all, Some(2 * HOUR)));
    site.settle();
    assert_eq!(site.orders()[1..], [vec![who(2, 1)], vec![who(3, 1)], vec![who(1, 1)]], "what is optional comes last");
    let scans = site.scans();
    site.set(|machine| machine.search = Some(found(2, &[], Vec::new())));
    site.settle();
    let installs: Vec<_> =
        site.report().outcomes.into_iter().filter(|o| o.operation == OutcomeOperation::Install).collect();
    assert_eq!(installs.len(), 3);
    assert!(installs.iter().all(|outcome| outcome.state == OutcomeState::Verified), "{installs:?}");
    assert!(site.scans() >= scans, "one scan verified them all");
    site.run(2 * HOUR);
    assert_eq!(site.orders().len(), 4, "and nothing is done twice");
}

#[test]
fn wu_41_an_install_needs_a_window_a_certain_clock_and_a_free_machine() {
    let blocked = |change: &dyn Fn(&mut Site)| {
        let mut site = Site::new(vec![downloaded(1)]);
        site.permission = Some(allow(&[who(1, 1)], Some(HOUR)));
        change(&mut site);
        site.settle();
        assert!(site.orders().is_empty(), "{:?}", site.report().blocked);
        let blocked = site.report().blocked;
        (site, blocked)
    };
    let left = |left_ms| allow(&[who(1, 1)], Some(left_ms));
    let (_, reason) = blocked(&|site| site.permission = Some(allow(&[who(1, 1)], None)));
    assert_eq!(reason, Some(BlockedReason::NoWindow));
    let (mut site, reason) = blocked(&|site| site.permission = Some(left(30 * MINUTE - 1)));
    assert_eq!(reason, Some(BlockedReason::NoWindow));
    site.permission = Some(left(30 * MINUTE));
    site.settle();
    assert_eq!(site.orders().len(), 1, "thirty minutes are enough");

    let (_, reason) = blocked(&|site| site.estimator = ServerTimeEstimator::new());
    assert_eq!(reason, Some(BlockedReason::ClockUncertain));

    let (mut site, reason) = blocked(&|site| site.script_runs = true);
    assert_eq!(reason, Some(BlockedReason::ScriptRunning));
    // The script ends forty minutes later, when too little of the window is left. Every check is made again.
    site.script_runs = false;
    site.permission = Some(left(20 * MINUTE));
    site.settle();
    assert!(site.orders().is_empty());
    assert_eq!(site.report().blocked, Some(BlockedReason::NoWindow));

    let machine = |change: fn(&mut RawMachine)| blocked(&move |site: &mut Site| site.set(|m| change(&mut m.machine)));
    type Change = fn(&mut RawMachine);
    let cases: [(Change, Option<BlockedReason>); 5] = [
        (|m| m.busy = Some(true), Some(BlockedReason::Busy)),
        (|m| m.busy = None, Some(BlockedReason::Busy)),
        (|m| m.restart_first = Some(true), Some(BlockedReason::RestartFirst)),
        (|m| m.restart_first = None, Some(BlockedReason::RescanRequired)),
        (|m| m.free_bytes = None, None),
    ];
    for (change, expected) in cases {
        let (site, reason) = machine(change);
        assert_eq!(reason, expected);
        assert!(site.report().outcomes.is_empty(), "nothing was tried, so there is nothing to report");
    }
    let (_, reason) = blocked(&|site| site.set(|m| m.environment.boot = RawBoot::Unreadable));
    assert_eq!(reason, Some(BlockedReason::BootUnknown));
}

#[test]
fn wu_18_the_first_install_of_a_window_wants_a_fresh_scan() {
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], None));
    site.settle();
    site.run(5 * HOUR);
    let scans = site.scans();
    site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(2)])));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(HOUR)));
    site.settle();
    assert!(site.scans() > scans);
    assert_eq!(attempt(&site.report()).trigger, ScanTrigger::Verify);
    assert_eq!(site.orders(), [vec![who(2, 1)]], "the first is no longer offered");
}

// ---------------------------------------------------------------------------------------------------------
// Results (WU-30, WU-32, WU-33)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_32_a_partial_success_has_a_result_for_each_update() {
    let mut site = Site::new((1..=4).map(|n| update(n, 1)).collect());
    site.set(|machine| {
        // The whole of it succeeded with errors. The last one has no result at all.
        machine.outcome = operation(3, false, vec![item(2, 0, false), item(4, 0x8024_402C, false), item(0, 0, false)]);
    });
    site.permission = Some(allow(&(1..=4).map(|n| who(n, 1)).collect::<Vec<_>>(), None));
    site.settle();
    let report = site.report();
    let of = |n| report.outcomes.iter().find(|outcome| outcome.identity == who(n, 1)).expect("an outcome");
    assert_eq!((of(1).state, of(1).hresult), (OutcomeState::Downloaded, None));
    assert_eq!((of(2).state, of(2).hresult), (OutcomeState::Failed, Some(0x8024_402C)));
    assert_eq!((of(3).state, of(3).hresult), (OutcomeState::NotStarted, None));
    assert_eq!((of(4).state, of(4).hresult), (OutcomeState::Failed, None));
    // The failed ones are made again after an hour, not at once and not together with the good one.
    site.set(|machine| machine.outcome = None);
    site.run(50 * MINUTE);
    assert_eq!(site.orders().len(), 1);
    site.run(20 * MINUTE);
    let again: BTreeSet<_> = site.orders()[1..].concat().into_iter().collect();
    assert_eq!(again, BTreeSet::from([who(2, 1), who(3, 1), who(4, 1)]));
}

#[test]
fn wu_33_an_install_that_fails_is_reported_and_tried_three_times_in_three_slots() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    for slot in 1..=5 {
        let slot = Some(OpenSlot { id: slot, left_ms: 3 * HOUR });
        site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
        site.run(2 * HOUR);
    }
    assert_eq!(site.orders().len(), 3, "once in a slot and three times in all");
    let report = site.report();
    assert_eq!(report.outcomes.len(), 3);
    for outcome in &report.outcomes {
        assert_eq!((outcome.state, outcome.hresult), (OutcomeState::Failed, Some(0x8007_0643)));
    }
    assert_eq!(snapshot(&report).updates[0].attention, Some(AttentionReason::RepeatedFailure));
    // Another revision is another update.
    site.set(|machine| {
        machine.search = Some(found(2, &[], vec![RawUpdate { revision: Some(2), ..downloaded(1) }]));
        machine.outcome = None;
    });
    let slot = Some(OpenSlot { id: 9, left_ms: 3 * HOUR });
    site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1), who(1, 2)]), slot));
    site.run(23 * HOUR);
    assert_eq!(site.orders().len(), 4);
}

#[test]
fn wu_36_an_install_that_worked_does_not_count_as_a_failure() {
    // Somebody removes the update after each install, and it is offered again.
    let mut site = Site::new(vec![downloaded(1)]);
    let installed = RawUpdate { installed: Some(true), ..downloaded(1) };
    site.set(|machine| {
        machine.checks.insert(who(1, 1), found(2, &[], vec![installed]).expect("a search"));
    });
    for id in 1..=5 {
        let slot = Some(OpenSlot { id, left_ms: 3 * HOUR });
        site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
        site.run(2 * HOUR);
        assert_eq!(site.orders().len(), usize::try_from(id).expect("small"), "once in each slot");
    }
    assert!(site.report().outcomes.iter().all(|outcome| outcome.state == OutcomeState::Verified));
    assert_eq!(snapshot(&site.report()).updates[0].attention, None);
}

#[test]
fn wu_28_an_uncertain_end_is_scanned_before_anything_else_is_tried() {
    for end in [
        operation(3, false, vec![item(3, 0, false)]),
        operation(5, false, vec![item(5, 0, false)]),
        operation(2, false, Vec::new()),
        Some(Err(RawFault::Lost(Some(0x8007_0005)))),
    ] {
        let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
        site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(4 * HOUR)));
        site.set(|machine| machine.work_hangs = true);
        site.settle();
        assert_eq!(site.orders().len(), 1);
        // It ends without a clear result, and from now on no scan answers.
        site.set(|machine| {
            machine.search = Some(Err(Some(0x8024_402C)));
            machine.outcome = end.clone();
            machine.work_hangs = false;
        });
        site.machine.end_work();
        site.settle();
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)], "{end:?}");
        assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
        assert_eq!(site.report().blocked, Some(BlockedReason::RescanRequired));
        site.run(20 * MINUTE);
        assert_eq!(site.orders().len(), 1, "the second waits too");

        // The scan works again and shows that the first is not installed. It is not tried twice in one slot.
        site.set(|machine| {
            machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
            machine.checks.insert(who(1, 1), found(2, &[], vec![downloaded(1)]).expect("a search"));
            machine.outcome = None;
        });
        site.run(3 * HOUR);
        assert_eq!(site.orders(), [vec![who(1, 1)], vec![who(2, 1)]]);
        assert_eq!(site.states()[0], (who(1, 1), OutcomeState::NotInstalled));
    }
}

#[test]
fn wu_30_a_late_completion_is_read_and_starts_nothing() {
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.settle();
    let number = site.see(|machine| machine.orders[0].number);
    site.run(3 * HOUR - 2 * MINUTE);
    assert_eq!(site.see(|machine| machine.aborted.clone()), [0; 0], "still inside its limit");
    assert!(site.engine.holds_machine());
    site.run(4 * MINUTE);
    assert_eq!(site.see(|machine| machine.aborted.clone()), [number], "asked to stop, once");
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)], "at the limit nobody knows");
    site.run(20 * MINUTE);
    assert_eq!(site.engine.worker_state(), WorkerState::Stuck);
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::WuaStuck));
    assert!(!site.engine.holds_machine(), "a hung install does not stop scripts for ever");
    let scans = site.scans();
    site.run(30 * HOUR);
    assert_eq!((site.scans(), site.orders().len()), (scans, 1), "and nothing starts beside it");

    // Another operation's number changes nothing.
    let stray = RawWork {
        number: number + 7,
        result: Err(RawFault::Lost(None)),
        licences_accepted: false,
        environment: site.see(|machine| machine.environment.clone()),
    };
    site.machine.push(PatchEvent::Worked(Box::new(stray)));
    site.tick();
    assert_eq!(site.engine.worker_state(), WorkerState::Stuck);

    // It ends at last, and well. Its result counts, and a scan comes before anything else.
    site.set(|machine| machine.search = Some(Err(None)));
    site.machine.end_work();
    site.tick();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)]);
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    site.settle();
    assert_eq!(site.scans(), scans + 1, "a scan comes first, and it fails");
    site.run(30 * MINUTE);
    assert_eq!(site.orders().len(), 1);
}

#[test]
fn wu_27_an_install_does_not_grow_old_while_the_machine_sleeps() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.run(10 * MINUTE);
    site.sleep(12 * HOUR);
    site.run(2 * HOUR);
    assert!(site.see(|machine| machine.aborted.is_empty()), "it has worked for two hours and ten minutes");
    site.run(HOUR);
    assert_eq!(site.see(|machine| machine.aborted.len()), 1);

    // A download does.
    let mut site = Site::new(vec![update(1, 1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], None));
    site.settle();
    site.sleep(7 * HOUR);
    assert_eq!(site.see(|machine| machine.aborted.len()), 1);
}

// ---------------------------------------------------------------------------------------------------------
// What stops it (WU-41 to WU-45)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_33_a_busy_windows_uses_up_no_attempt_and_is_not_asked_in_a_loop() {
    const NOT_ALLOWED: u32 = 0x8024_0016;
    let ends = [
        (Some(Err(RawFault::Refused(Some(0x8024_0009)))), Some(BlockedReason::Busy)),
        (operation(4, false, vec![item(4, 0x8024_0009, false)]), Some(BlockedReason::Busy)),
        (Some(Err(RawFault::Refused(Some(NOT_ALLOWED)))), Some(BlockedReason::RestartFirst)),
    ];
    for (end, reason) in ends {
        let mut site = Site::new(vec![downloaded(1)]);
        site.set(|machine| machine.outcome = end.clone());
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.settle();
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::NotStarted)], "{end:?}");
        assert_eq!(site.report().blocked, reason);
        site.run(14 * MINUTE);
        assert_eq!(site.orders().len(), 1);
        site.run(20 * HOUR);
        assert_eq!(site.orders().len(), 4, "four times in one slot, a quarter of an hour apart");
        // None of them counts, so the next slot begins afresh.
        site.set(|machine| machine.outcome = None);
        let slot = Some(OpenSlot { id: 2, left_ms: 3 * HOUR });
        site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
        site.run(HOUR);
        assert_eq!(site.orders().len(), 5);
    }
}

#[test]
fn wu_74_an_update_that_waits_for_a_restart_is_not_installed_again_and_a_boot_settles_it() {
    let waits = || RawUpdate { restart_required: Some(true), ..downloaded(1) };
    // Windows 11 26H2 lists it without a warning. Windows 10 and Server 2019 warn at every search.
    for warnings in [&[][..], &[RESTART]] {
        let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
        site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
        site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(4 * HOUR)));
        while site.orders().is_empty() {
            site.driver.clock.advance_both_ms(1);
            site.tick();
        }
        site.set(|machine| {
            machine.environment.restart_required = Some(true);
            machine.search = Some(found(2, warnings, vec![waits(), downloaded(2)]));
        });
        site.run(3 * HOUR);
        assert_eq!(site.orders(), [vec![who(1, 1)], vec![who(2, 1)]], "the second is installed too, the first once");
        assert!(site.states().iter().all(|(_, state)| *state == OutcomeState::RestartPending), "{warnings:x?}");
        let RestartReport::Needed(restart) = site.report().restart else { panic!("a restart is needed") };
        assert_eq!((restart.state, restart.cause), (RestartState::Pending, RestartCause::Ownrmm));

        // The machine restarts, and the agent with it. Until a scan nothing is known.
        site.set(|machine| {
            machine.environment = RawEnvironment { boot: boot(2), ..plain() };
            machine.search = Some(found(2, &[], Vec::new()));
            let installed = RawUpdate { installed: Some(true), ..downloaded(1) };
            machine.checks.insert(who(1, 1), found(2, &[], vec![installed]).expect("a search"));
            // The second was rolled back.
            machine.checks.insert(who(2, 1), found(2, &[], vec![downloaded(2)]).expect("a search"));
        });
        site.restart_agent();
        site.settle();
        let settled = [(who(1, 1), OutcomeState::Verified), (who(2, 1), OutcomeState::NotInstalled)];
        assert_eq!(site.states(), settled);
        assert_eq!(site.report().restart, RestartReport::None);
    }
}

#[test]
fn wu_74_what_somebody_else_installed_and_waits_for_a_restart_is_not_even_prepared() {
    for restart_required in [Some(true), None] {
        let mut site = Site::new(vec![RawUpdate { restart_required, ..downloaded(1) }]);
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.run(5 * HOUR);
        assert_eq!(site.see(|machine| machine.requests.len()), 0);
        // Nobody of ours needs the restart, so the cause is not ours either.
        site.set(|machine| machine.environment.restart_required = Some(true));
        site.run(20 * MINUTE);
        let RestartReport::Needed(restart) = site.report().restart else { panic!("a restart is needed") };
        assert_eq!(restart.cause, RestartCause::Other);
    }
}

#[test]
fn wu_74_a_scan_that_answers_in_part_does_not_forget_what_waits_for_a_restart() {
    let waits = RawUpdate { restart_required: Some(true), ..downloaded(1) };
    let mut site = Site::new(vec![waits]);
    site.permission = Some(allow(&[who(1, 1)], None));
    site.run(HOUR);
    // One source is dead now, and the search no longer names it as waiting. The complete list before stays.
    for partial in [found(3, &[DEAD_SERVER], vec![downloaded(2)]), found(4, &[], Vec::new()), Err(None)] {
        site.set(|machine| machine.search = Some(partial));
        site.run(23 * HOUR);
    }
    site.permission = Some(allow(&[who(1, 1)], Some(6 * HOUR)));
    site.run(5 * HOUR);
    assert_eq!(site.see(|machine| machine.requests.len()), 0);
}

#[test]
fn wu_41_a_scan_from_before_the_restart_never_asks_for_another_one() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.search = Some(found(2, &[RESTART], vec![downloaded(1)])));
    site.permission = Some(allow(&[who(1, 1)], Some(4 * HOUR)));
    site.settle();
    assert_eq!(site.report().blocked, Some(BlockedReason::RestartFirst));
    assert!(site.orders().is_empty(), "no scan has settled what the machine has");
    // A person restarts it. The next scan does not come for a while.
    site.set(|machine| machine.environment.boot = boot(2));
    site.timing.start_spread_ms = 30 * MINUTE;
    site.restart_agent();
    site.settle();
    assert_ne!(site.report().blocked, Some(BlockedReason::RestartFirst));
}

#[test]
fn wu_42_and_wu_43_an_update_that_needs_a_person_waits_for_one() {
    let cases = [
        (RawUpdate { licence_accepted: Some(false), ..downloaded(1) }, AttentionReason::LicenceTerms),
        (RawUpdate { licence_accepted: None, ..downloaded(1) }, AttentionReason::LicenceTerms),
        (RawUpdate { can_request_input: Some(true), ..downloaded(1) }, AttentionReason::UserInput),
        (RawUpdate { can_request_input: None, ..downloaded(1) }, AttentionReason::UserInput),
        (RawUpdate { hidden: Some(true), ..downloaded(1) }, AttentionReason::HiddenLocally),
    ];
    for (raw, reason) in cases {
        // Neither installed nor downloaded.
        for raw in [raw.clone(), RawUpdate { downloaded: Some(false), ..raw }] {
            let mut site = Site::new(vec![raw.clone()]);
            site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
            site.run(3 * HOUR);
            assert!(site.orders().is_empty(), "{reason:?}");
            assert_eq!(snapshot(&site.report()).updates[0].attention, Some(reason));

            // The policy accepts licence terms, and nothing else that way.
            let accepting = allow(&[who(1, 1)], Some(24 * HOUR)).accepting_licences();
            site.permission = Some(accepting);
            site.run(HOUR);
            let expected = reason == AttentionReason::LicenceTerms;
            assert_eq!(!site.orders().is_empty(), expected, "{reason:?}");
            if expected {
                assert!(site.see(|machine| machine.orders[0].accept_licences));
                assert!(site.report().outcomes.iter().all(|outcome| outcome.licence_accepted));
            }
        }
    }
    // It turns up only on the live update, after the scan.
    let mut site = Site::new(vec![downloaded(1)]);
    let live = RawUpdate { can_request_input: Some(true), ..downloaded(1) };
    site.set(|machine| machine.machine.found = vec![found(2, &[], vec![live]).expect("a search")]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    assert_eq!((site.see(|machine| machine.requests.len()), site.orders().len()), (1, 0));
    // Terms that cannot be accepted: nothing started.
    let mut site = Site::new(vec![RawUpdate { licence_accepted: Some(false), ..downloaded(1) }]);
    site.set(|machine| machine.outcome = Some(Err(RawFault::Licence(Some(0x8007_0005)))));
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)).accepting_licences());
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::NotStarted)]);
}

#[test]
fn wu_41_too_little_room_waits_until_there_is_some() {
    for downloaded in [true, false] {
        let raw = RawUpdate { downloaded: Some(downloaded), recommended_disk_mb: Some(30 * 1024), ..update(1, 1) };
        let mut site = Site::new(vec![raw]);
        // More than the policy's ten, and less than what this update asks for.
        site.set(|machine| machine.machine.free_bytes = Some(20 * GIB));
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.settle();
        assert!(site.orders().is_empty());
        assert_eq!(snapshot(&site.report()).updates[0].attention, Some(AttentionReason::LowDisk));
        assert!(site.report().outcomes.is_empty(), "nothing was tried");
        site.set(|machine| machine.machine.free_bytes = Some(30 * GIB));
        site.run(16 * MINUTE);
        assert!(!site.orders().is_empty(), "it ends by itself");
        assert_eq!(snapshot(&site.report()).updates[0].attention, None);
    }
}

#[test]
fn wu_45_a_connection_that_costs_money_stops_downloads_and_nothing_else() {
    let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
    site.set(|machine| machine.machine.metered = Some(true));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.settle();
    assert_eq!(site.orders(), [vec![who(2, 1)]], "an install costs nothing");
    assert_eq!(site.report().blocked, Some(BlockedReason::Metered));
    // What cannot be read counts as costing money.
    site.set(|machine| machine.machine.metered = None);
    site.run(HOUR);
    assert_eq!(site.orders().len(), 1);

    // It is free, the download starts, and then it is not.
    site.set(|machine| {
        machine.machine.metered = Some(false);
        machine.work_hangs = true;
    });
    site.run(16 * MINUTE);
    assert_eq!(site.orders().len(), 2);
    let request = site.see(|machine| machine.requests.last().cloned()).expect("a request");
    assert!(request.watch_cost);
    site.set(|machine| {
        machine.outcome = operation(5, false, vec![item(5, 0x8024_000B, false)]);
        machine.machine.metered = Some(true);
    });
    site.machine.push(PatchEvent::Metered(request.number));
    site.tick();
    assert_eq!(site.see(|machine| machine.aborted.clone()), [request.number]);
    site.machine.push(PatchEvent::Metered(request.number));
    site.tick();
    assert_eq!(site.see(|machine| machine.aborted.len()), 1, "asked once");
    site.machine.end_work();
    site.settle();
    let report = site.report();
    let stopped = report.outcomes.iter().find(|outcome| outcome.identity == who(1, 1)).expect("an outcome");
    assert_eq!(stopped.state, OutcomeState::NotStarted, "a pause is no failure");
    assert_eq!(report.blocked, Some(BlockedReason::Metered));
    // Free again: it goes on after a quarter of an hour, and not after the hours of a failure.
    site.set(|machine| {
        machine.machine.metered = Some(false);
        machine.outcome = None;
        machine.work_hangs = false;
    });
    site.run(14 * MINUTE);
    assert_eq!(site.orders().len(), 2);
    site.run(3 * MINUTE);
    assert_eq!(site.orders().len(), 3);
}

#[test]
fn wu_41_content_that_is_gone_is_downloaded_again_and_uses_up_no_attempt() {
    let mut site = Site::new(vec![downloaded(1)]);
    // The scan saw it there. It is gone when the install would start.
    site.set(|machine| machine.machine.found = vec![found(2, &[], vec![update(1, 1)]).expect("a search")]);
    site.permission = Some(allow(&[who(1, 1)], Some(4 * HOUR)));
    while site.orders().is_empty() {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    assert_eq!(site.kinds(), [OperationKind::Download]);
    site.set(|machine| machine.machine.found = vec![found(2, &[], vec![downloaded(1)]).expect("a search")]);
    site.run(16 * MINUTE);
    assert_eq!(site.kinds(), [OperationKind::Download, OperationKind::Install]);
}

#[test]
fn wu_118_an_install_that_finds_no_content_downloads_it_again_once_in_a_slot() {
    // `WU_E_UH_NEEDANOTHERDOWNLOAD`, `WU_E_DM_NOTDOWNLOADED` and what Windows 10 answered in the lab.
    for (code, gone) in [(0x8024_200D, true), (0x8024_6007, true), (0x8024_6010, true), (0x8024_7001, false)] {
        let mut site = Site::new(vec![downloaded(1)]);
        site.set(|machine| machine.outcome = operation(4, false, vec![item(4, code, false)]));
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.run(6 * HOUR);
        let installs = |site: &Site| site.kinds().into_iter().filter(|kind| *kind == OperationKind::Install).count();
        assert_eq!(installs(&site), if gone { 2 } else { 1 }, "{code:x}");
        // It has used up no attempt: three more slots are three more tries.
        for id in 2..=4 {
            let slot = Some(OpenSlot { id, left_ms: 6 * HOUR });
            site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
            site.run(HOUR);
        }
        assert_eq!(installs(&site), if gone { 8 } else { 3 }, "{code:x}");
    }
}

#[test]
fn wu_117_an_update_that_the_live_search_does_not_find_is_not_installed() {
    let gone = [
        found(2, &[], Vec::new()),
        found(2, &[], vec![RawUpdate { revision: Some(2), ..downloaded(1) }]),
        found(2, &[], vec![RawUpdate { installed: Some(true), ..downloaded(1) }]),
        found(2, &[], vec![RawUpdate { installed: None, ..downloaded(1) }]),
        found(2, &[], vec![RawUpdate { restart_required: Some(true), ..downloaded(1) }]),
        found(2, &[DEAD_SERVER], vec![downloaded(1)]),
        found(3, &[], vec![downloaded(1)]),
    ];
    for live in gone {
        let mut site = Site::new(vec![downloaded(1)]);
        site.set(|machine| machine.machine.found = vec![live.clone().expect("a search")]);
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.settle();
        let scans = site.scans();
        assert!(site.orders().is_empty(), "{live:?}");
        assert!(scans >= 2, "it scans again at once");
        site.run(3 * HOUR);
        assert!(site.orders().is_empty());
        assert!(site.scans() < scans + 15, "and does not do so in a loop: {}", site.scans());
        assert!(site.report().outcomes.is_empty());
    }
    // The warning of a machine that waits for a restart does not stop the use of what was found.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.machine.found = vec![found(2, &[RESTART], vec![downloaded(1)]).expect("a search")]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    assert_eq!(site.orders().len(), 1);
}

#[test]
fn q_126_a_pause_that_somebody_set_in_settings_stops_installs() {
    let mut site = Site::new(vec![update(1, 1), downloaded(2)]);
    site.set(|machine| machine.environment.pause = RawPause::Until("2027-01-20T00:00:00Z".to_owned()));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.run(3 * HOUR);
    assert!(site.orders().is_empty());
    assert_eq!(site.report().blocked, Some(BlockedReason::Paused));
}

// ---------------------------------------------------------------------------------------------------------
// The intent (WU-38), overlap (WU-39) and an agent that dies (WU-31)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_38_the_intent_is_on_disk_before_anything_starts_or_nothing_does() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.driver
        .storage
        .inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    assert!(site.orders().is_empty(), "it could not be written down");
    assert_eq!(site.report().blocked, Some(BlockedReason::Journal));
    assert_eq!(site.see(|machine| machine.stood_down.len()), 1);
    site.driver.storage.clear_faults();
    site.run(16 * MINUTE);
    assert_eq!(site.orders().len(), 1);
    assert!(site.report().outcomes.is_empty(), "it runs, and there is nothing to say yet");

    // The agent dies now. What it leaves on disk is enough for the next one to know.
    site.set(|machine| machine.machine.busy = Some(true));
    site.restart_agent();
    assert_eq!(site.engine.worker_state(), WorkerState::Inherited);
    site.settle();
    assert_eq!(site.report().outcomes[0].state, OutcomeState::Unknown);
    assert_eq!(site.report().outcomes[0].identity, who(1, 1));
}

#[test]
fn wu_31_an_install_that_outlives_the_agent_is_waited_for() {
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| {
        machine.machine.busy = Some(true);
        machine.work_hangs = false;
    });
    let scans = site.scans();
    site.restart_agent();
    site.run(HOUR);
    assert!(site.engine.holds_machine(), "no script starts beside it");
    assert_eq!((site.scans(), site.orders().len()), (scans, 1), "Windows still works, so nothing else does");
    // Windows is done, and the update waits for a restart. That is the one thing a search with the warning can say.
    site.set(|machine| {
        machine.machine.busy = Some(false);
        machine.environment.restart_required = Some(true);
        machine.search = Some(found(2, &[RESTART], vec![downloaded(1), downloaded(2)]));
        let waits = RawUpdate { restart_required: Some(true), ..downloaded(1) };
        machine.checks.insert(who(1, 1), found(2, &[RESTART], vec![waits]).expect("a search"));
    });
    site.run(5 * MINUTE);
    assert!(!site.engine.holds_machine());
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
    assert_eq!(site.report().blocked, Some(BlockedReason::RestartFirst));

    // Windows 11 says that it is not busy in the middle of an install. Then only a search that finds it can end the
    // wait: "not installed" may be true for another minute.
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| {
        machine.machine.busy = Some(false);
        machine.checks.insert(who(1, 1), found(2, &[], vec![downloaded(1)]).expect("a search"));
    });
    let scans = site.scans();
    site.restart_agent();
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)], "nobody calls it failed");
    assert!(site.engine.holds_machine());
    assert_eq!(site.orders().len(), 1);
    let looked = site.scans() - scans;
    assert!((5..=8).contains(&looked), "it looks again every ten minutes: {looked}");
    let mut late = site.see(Clone::clone);
    let waits = RawUpdate { restart_required: Some(true), ..downloaded(1) };
    site.set(|machine| {
        machine.checks.insert(who(1, 1), found(2, &[], vec![waits]).expect("a search"));
        machine.work_hangs = false;
    });
    site.run(12 * MINUTE);
    assert!(!site.engine.holds_machine());
    assert_eq!(site.states()[0], (who(1, 1), OutcomeState::RestartPending));
    assert_eq!(site.orders().len(), 2, "and the second has its turn");

    // Nothing ever comes of it. After three hours that is what happened.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    late.machine.busy = Some(false);
    site.set(|machine| (machine.checks, machine.machine) = (late.checks, late.machine));
    site.restart_agent();
    site.run(3 * HOUR - 5 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)]);
    site.run(10 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::NotInstalled)]);
    assert!(!site.engine.holds_machine());

    // One that never ends is given up after three hours, and looked at still.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| machine.machine.busy = Some(true));
    site.restart_agent();
    site.run(3 * HOUR + MINUTE);
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::WuaStuck));
    assert!(!site.engine.holds_machine());
    site.set(|machine| machine.machine.busy = Some(false));
    site.run(2 * MINUTE);
    assert_eq!(site.report().control, PatchControl::Enforce);

    // The power went. After a boot nothing can still run, whatever `IsBusy` says.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| {
        machine.machine.busy = None;
        machine.environment.boot = RawBoot::Absent;
        machine.checks.insert(who(1, 1), found(2, &[], vec![downloaded(1)]).expect("a search"));
    });
    site.restart_agent();
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::NotInstalled)]);
    assert_eq!(site.orders().len(), 1, "it has had its turn in this slot");
}

/// An install that passed its limit, in an agent that then ends. On Windows 11 nothing says that it still runs.
#[test]
fn wu_31_an_install_past_its_limit_is_still_waited_for_after_a_restart() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.run(3 * HOUR + 5 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)]);
    site.set(|machine| {
        machine.machine.busy = Some(false);
        machine.checks.insert(who(1, 1), found(2, &[], vec![downloaded(1)]).expect("a search"));
    });
    site.restart_agent();
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)], "\"not installed\" settles nothing yet");
    assert!(site.engine.holds_machine());
}

#[test]
fn wu_31_a_scan_that_hangs_does_not_let_go_of_an_install_that_may_still_run() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| (machine.machine.busy, machine.hangs) = (Some(false), true));
    site.restart_agent();
    site.run(2 * HOUR);
    assert_eq!(site.engine.worker_state(), WorkerState::Stuck, "that is the scan");
    assert!(site.engine.holds_machine());
    site.run(HOUR + 5 * MINUTE);
    assert!(!site.engine.holds_machine(), "and it does not hold it for ever either");
}

#[test]
fn wu_31_the_agent_does_not_spin_while_it_waits_for_an_earlier_install() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| machine.machine.busy = Some(true));
    site.restart_agent();
    site.permission = None;
    let mut wakes = 0;
    let end = site.driver.clock.now_ms() + HOUR;
    while site.driver.clock.now_ms() < end {
        site.tick();
        let now = site.driver.clock.now_ms();
        let wake = site.engine.next_wake_mono_ms(now, false, &site.timing);
        site.driver.clock.advance_both_ms(wake.saturating_sub(now).max(1));
        wakes += 1;
    }
    assert!(wakes < 400, "{wakes} wakes in an hour");
}

#[test]
fn wu_26_a_look_that_hangs_is_reported_and_holds_nothing_for_ever() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    site.set(|machine| machine.looks_hang = true);
    site.run(HOUR);
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::WuaStuck));
    // It ends after all.
    let environment = site.see(|machine| machine.environment.clone());
    site.machine.push(PatchEvent::Look(Box::new(environment)));
    site.set(|machine| machine.looks_hang = false);
    site.run(30 * MINUTE);
    assert_eq!(site.report().control, PatchControl::Observe);

    // The same while an earlier process's install may still run.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    site.set(|machine| machine.looks_hang = true);
    site.restart_agent();
    site.run(2 * HOUR);
    assert!(site.engine.holds_machine());
    site.run(HOUR + 5 * MINUTE);
    assert!(!site.engine.holds_machine());
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::WuaStuck));
}

#[test]
fn wu_26_a_thread_that_dies_takes_only_its_own_operation_along() {
    let died = |site: &Site| site.set(|machine| machine.died = true);
    // In a look, and in a scan.
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    site.set(|machine| machine.looks_hang = true);
    site.run(16 * MINUTE);
    died(&site);
    site.set(|machine| (machine.looks_hang, machine.hangs) = (false, true));
    let number = site.scans();
    while site.scans() == number {
        site.driver.clock.advance_both_ms(MINUTE);
        site.tick();
    }
    let number = site.scans();
    died(&site);
    site.set(|machine| machine.hangs = false);
    site.settle();
    assert_eq!(attempt(&site.report()).result, ScanResult::Failed);
    site.run(3 * HOUR);
    assert!(site.scans() > number, "it scans again");
    assert_eq!(attempt(&site.report()).result, ScanResult::Succeeded);

    // In an install: nobody saw it end, so it may still run.
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    site.settle();
    died(&site);
    site.set(|machine| {
        machine.machine.busy = Some(false);
        machine.checks.insert(who(1, 1), found(2, &[], vec![downloaded(1)]).expect("a search"));
        machine.work_hangs = false;
    });
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)]);
    assert!(site.engine.holds_machine());
    assert_eq!(site.orders().len(), 1);
    let installed = RawUpdate { installed: Some(true), ..downloaded(1) };
    site.set(|machine| {
        machine.checks.insert(who(1, 1), found(2, &[], vec![installed]).expect("a search"));
    });
    site.run(15 * MINUTE);
    assert_eq!(site.states()[0], (who(1, 1), OutcomeState::Verified));
    assert_eq!(site.orders().len(), 2);
}

#[test]
fn wu_18_a_window_whose_scan_fails_installs_nothing() {
    for (answer, reason) in [
        (Err(Some(DEAD_SERVER)), BlockedReason::RescanRequired),
        (found(3, &[DEAD_SERVER], vec![downloaded(1)]), BlockedReason::RescanRequired),
        (found(2, &[RESTART], vec![downloaded(1)]), BlockedReason::RestartFirst),
    ] {
        let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
        site.permission = Some(allow(&[who(1, 1), who(2, 1)], None));
        site.settle();
        site.set(|machine| machine.search = Some(answer));
        site.run(6 * HOUR);
        site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
        site.run(20 * MINUTE);
        assert!(site.orders().is_empty(), "the last good scan is hours old");
        assert_eq!(site.report().blocked, Some(reason));
        // It works again, and both are installed, however long the first takes.
        site.set(|machine| {
            machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
            machine.work_hangs = true;
        });
        site.run(24 * HOUR);
        assert_eq!(site.orders().len(), 1);
    }
}

#[test]
fn wu_41_a_preparation_that_fails_is_not_repeated_in_a_loop() {
    let fail: [fn(&mut SimulatedPatchMachine); 2] =
        [|machine| machine.prepare_fails = Some(0x8007_0005), |machine| machine.machine.restart_first = None];
    for change in fail {
        let mut site = Site::new(vec![downloaded(1)]);
        site.set(change);
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        site.run(HOUR);
        let (requests, scans) = site.see(|machine| (machine.requests.len(), machine.started.len()));
        assert!(requests <= 5 && scans <= 7, "{requests} preparations and {scans} scans in an hour");
        assert!(site.orders().is_empty());
    }
}

#[test]
fn q_126_a_pause_set_after_the_scan_counts_too() {
    for raw in [downloaded(1), update(1, 1)] {
        let mut site = Site::new(vec![raw]);
        site.settle();
        let until = RawPause::Until("2027-01-20T00:00:00Z".to_owned());
        site.set(|machine| machine.environment.pause = until);
        site.permission = Some(allow(&[who(1, 1)], Some(3 * HOUR)));
        site.settle();
        assert!(site.orders().is_empty());
        assert_eq!(site.report().blocked, Some(BlockedReason::Paused));
    }
}

#[test]
fn wu_116_a_preparation_for_the_old_device_is_not_carried_out_for_the_new_one() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    while site.see(|machine| machine.requests.is_empty()) {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    site.engine.reset(&site.driver);
    site.tick();
    assert!(site.orders().is_empty());
    assert_eq!(site.see(|machine| machine.stood_down.len()), 1);

    // Nor one whose answer is from long ago.
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    while site.see(|machine| machine.requests.is_empty()) {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    site.driver.clock.advance_both_ms(HOUR);
    site.tick();
    assert!(site.orders().is_empty());
}

#[test]
fn wu_14_unreadable_services_are_not_nobodys() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.environment.services = None);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.run(HOUR);
    assert!(site.orders().is_empty());
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::ManagerUnknown));
}

#[test]
fn wu_34_entries_that_disagree_verify_nothing() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    let entry = |installed| RawUpdate { installed: Some(installed), ..downloaded(1) };
    let mixed = found(2, &[], vec![entry(true), entry(false)]).expect("a search");
    site.set(|machine| {
        machine.checks.insert(who(1, 1), mixed);
    });
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)]);
    let all = found(2, &[], vec![entry(true), entry(true)]).expect("a search");
    site.set(|machine| {
        machine.checks.insert(who(1, 1), all);
    });
    site.run(24 * HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
}

#[test]
fn wu_36_a_damaged_journal_leaves_one_attempt() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.driver.storage.overwrite_raw(PATCH_JOURNAL_PATH, b"not a journal".to_vec());
    site.restart_agent();
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    for slot in 1..=4 {
        let slot = Some(OpenSlot { id: slot, left_ms: 3 * HOUR });
        site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
        site.run(HOUR);
    }
    assert_eq!(site.orders().len(), 1);
}

#[test]
fn wu_116_a_new_enrollment_hears_nothing_of_the_old_one() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    assert_eq!(site.orders().len(), 1);
    site.engine.reset(&site.driver);
    site.permission = None;
    assert!(site.engine.holds_machine(), "the machine is the same, and Windows still works on it");
    site.machine.end_work();
    site.run(HOUR);
    assert!(site.report().outcomes.is_empty());
    assert!(!site.engine.holds_machine());
}

// ---------------------------------------------------------------------------------------------------------
// Through the agent's loop
// ---------------------------------------------------------------------------------------------------------

fn server(seq: u64, frame: ServerFrame) -> ScriptedRecv {
    let framed = Framed { seq, re: None, frame };
    ScriptedRecv::Text(framed.encode(&EffectiveLimits::BUILT_IN).expect("a valid frame"))
}

/// A machine that offers one update to download and one to install, with a backend that would do both.
fn willing() -> Loop {
    let agent = enrolled(found(2, &[], vec![update(1, 1), downloaded(2)]));
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.environment.boot = boot(1);
        machine.works = true;
        machine.machine = RawMachine {
            busy: Some(false),
            restart_first: Some(false),
            free_bytes: Some(100 * GIB),
            metered: Some(false),
            ..RawMachine::default()
        };
    }
    agent
}

#[test]
fn wu_4_no_policy_frame_or_cached_policy_starts_an_install() {
    let device = "00000001-0000-4000-8000-000000000411";
    // As good as a policy can look: `enforce`, every ring automatic, a window that is always open.
    let document = format!(
        r#"{{"device_id":"{device}","families":{{"windows_update":{{"schema_version":"1.0","settings":{{"enforcement_mode":{{"source":{{"level":"global"}},"value":"enforce"}}}}}}}},"format_version":1,"sources":[]}}"#
    );
    let document = document.into_bytes();
    let good_hash = Sha256Hex::of(&document);
    let policies = [
        PolicySet { version: 1, sha256: good_hash, document: Bytes(document.clone()) },
        PolicySet { version: 2, sha256: Sha256Hex::of(b"another"), document: Bytes(document.clone()) },
        PolicySet { version: 3, sha256: Sha256Hex::of(b"{"), document: Bytes(b"{".to_vec()) },
    ];
    for policy in policies {
        let mut agent = willing();
        let frames =
            agent.connect(&[PATCH_FEATURE], vec![server(1, ServerFrame::PolicySet(policy)), wait(HOUR), wait(HOUR)]);
        assert!(!reports(&frames).is_empty(), "it scans and reports");
        assert!(reports(&frames).iter().all(|(_, report)| report.control == PatchControl::Observe));
        let machine = agent.machine.0.lock().expect("machine");
        assert_eq!((machine.requests.len(), machine.orders.len()), (0, 0));
    }
    // Whatever lies in the cache, an agent that starts with it allows itself nothing.
    for cache in [&b""[..], b"damaged", &document] {
        let mut agent = willing();
        agent.driver.storage.overwrite_raw("policy.cache", cache.to_vec());
        agent.driver.storage.overwrite_raw("lab-install.json", br#"{"updates":[],"window_minutes":600}"#.to_vec());
        let config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
        agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
        agent.connect(&[PATCH_FEATURE], vec![wait(HOUR), wait(HOUR)]);
        assert_eq!(agent.machine.0.lock().expect("machine").requests.len(), 0);
    }
    assert_eq!(PatchPermission::from_policy(None), None);
}

#[test]
fn wu_39_an_install_and_a_script_never_overlap() {
    let mut agent = willing();
    agent.driver.patch_permission = Some(allow(&[who(2, 1)], Some(24 * HOUR)));
    agent.machine.0.lock().expect("machine").work_hangs = true;
    let job = Id::parse("00000001-0000-4000-8000-0000000004aa").expect("a job");
    let now = NOW_MS + agent.driver.clock.now_ms();
    let offer = super::journal_and_grant::make_offer(job.clone(), now, now + 24 * HOUR);
    let features = [PATCH_FEATURE, "job.start-grant"];
    let mut script = vec![wait(1_000); 8];
    script.push(server(1, ServerFrame::JobOffer(ownrmm_proto::job::JobOffer::Full(Box::new(offer)))));
    script.extend(vec![wait(60_000); 10]);
    let frames = agent.connect(&features, script);
    assert!(agent.agent.patch_engine().holds_machine());
    let took = |frames: &[Framed<AgentFrame>]| {
        frames.iter().any(|f| matches!(&f.frame, AgentFrame::JobAck(JobAck::Accepted { job_id }) if *job_id == job))
    };
    let asked =
        |frames: &[Framed<AgentFrame>]| frames.iter().any(|f| matches!(&f.frame, AgentFrame::JobStartRequest(_)));
    assert!(took(&frames), "the job is taken");
    assert!(!asked(&frames), "and waits while an update is being installed");

    // The install ends, and the script has its turn. Another install waits for it.
    agent.machine.end_work();
    let frames = agent.connect(&features, vec![wait(1_000); 8]);
    assert!(asked(&frames));
    assert!(!agent.agent.patch_engine().holds_machine());
    agent.driver.patch_permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.work_hangs = false;
    }
    let orders = agent.machine.0.lock().expect("machine").orders.len();
    agent.connect(&features, vec![wait(HOUR); 24]);
    assert_eq!(agent.machine.0.lock().expect("machine").orders.len(), orders, "a script holds its place");
    let report = agent.agent.patch_engine().report().expect("a report").clone();
    assert_eq!(report.blocked, Some(BlockedReason::ScriptRunning));
}

/// The agent ends in the middle of an install, with a script waiting. Its next process must not let the script start.
#[test]
fn wu_39_a_script_does_not_start_beside_an_install_that_outlived_the_agent() {
    let mut agent = willing();
    agent.driver.patch_permission = Some(allow(&[who(2, 1)], Some(24 * HOUR)));
    agent.machine.0.lock().expect("machine").work_hangs = true;
    let job = Id::parse("00000001-0000-4000-8000-0000000004ab").expect("a job");
    let now = NOW_MS + agent.driver.clock.now_ms();
    let offer = super::journal_and_grant::make_offer(job, now, now + 24 * HOUR);
    let features = [PATCH_FEATURE, "job.start-grant"];
    let mut script = vec![wait(1_000); 8];
    script.push(server(1, ServerFrame::JobOffer(ownrmm_proto::job::JobOffer::Full(Box::new(offer)))));
    script.extend(vec![wait(1_000); 3]);
    agent.connect(&features, script);
    assert!(agent.agent.patch_engine().holds_machine());

    agent.machine.0.lock().expect("machine").machine.busy = Some(true);
    let config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
    let asked =
        |frames: &[Framed<AgentFrame>]| frames.iter().any(|f| matches!(&f.frame, AgentFrame::JobStartRequest(_)));
    let frames = agent.connect(&features, vec![wait(60_000); 5]);
    assert!(!asked(&frames), "not even with its first frames");
    // The machine boots, and nothing can run any more.
    agent.machine.0.lock().expect("machine").environment.boot = boot(2);
    let frames = agent.connect(&features, vec![wait(30_000); 8]);
    assert!(asked(&frames));
}

#[test]
fn wu_39_a_script_that_waits_has_its_turn_between_two_installs() {
    let mut agent = willing();
    agent.driver.patch_permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
        machine.work_hangs = true;
    }
    let job = Id::parse("00000001-0000-4000-8000-0000000004ac").expect("a job");
    let now = NOW_MS + agent.driver.clock.now_ms();
    let offer = super::journal_and_grant::make_offer(job, now, now + 24 * HOUR);
    let features = [PATCH_FEATURE, "job.start-grant"];
    let mut script = vec![wait(1_000); 8];
    script.push(server(1, ServerFrame::JobOffer(ownrmm_proto::job::JobOffer::Full(Box::new(offer)))));
    script.extend(vec![wait(1_000); 3]);
    agent.connect(&features, script);
    assert_eq!(agent.machine.0.lock().expect("machine").orders.len(), 1);
    agent.machine.end_work();
    let frames = agent.connect(&features, vec![wait(500); 20]);
    assert!(frames.iter().any(|f| matches!(&f.frame, AgentFrame::JobStartRequest(_))));
    assert_eq!(agent.machine.0.lock().expect("machine").orders.len(), 1, "the second install waits for it");
}

#[test]
fn wu_39_a_remote_uninstall_waits_for_an_install() {
    let mut agent = willing();
    // Two are ready. The uninstall goes before the second.
    agent.driver.patch_permission = Some(allow(&[who(1, 1), who(2, 1)], Some(24 * HOUR)));
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
        machine.work_hangs = true;
    }
    let request_id = Id::parse("00000001-0000-4000-8000-000000000902").expect("an id");
    let mut script = vec![wait(1_000); 8];
    script.push(server(1, ServerFrame::AgentUninstall(AgentUninstall { request_id, requested_at_ms: NOW_MS })));
    script.extend(vec![wait(60_000); 5]);
    let uninstalls = |frames: &[Framed<AgentFrame>]| {
        frames.iter().filter(|f| matches!(&f.frame, AgentFrame::AgentUninstallReport(_))).count()
    };
    let frames = agent.connect(&[PATCH_FEATURE, UNINSTALL_FEATURE], script);
    assert_eq!(uninstalls(&frames), 0, "Windows is in the middle of an install");
    let frames = agent.connect(&[PATCH_FEATURE, UNINSTALL_FEATURE], vec![wait(1_000); 3]);
    assert_eq!(uninstalls(&frames), 0, "also after a new connection");
    agent.machine.end_work();
    let frames = agent.connect(&[PATCH_FEATURE, UNINSTALL_FEATURE], vec![wait(1_000); 8]);
    assert!(uninstalls(&frames) >= 1);
    assert_eq!(agent.machine.0.lock().expect("machine").orders.len(), 1);
}

#[test]
fn wu_4_a_lab_file_says_exactly_what_it_allows() {
    let id = update_id(1);
    let whole = format!(
        r#"{{"updates":[["{id}",1]],"slot":7,"window_minutes":120,"accept_licences":true,"minimum_free_mb":2048}}"#
    );
    let slot = Some(OpenSlot { id: 7, left_ms: 120 * MINUTE });
    let expected = PatchPermission::by_hand(Sha256Hex::of(whole.as_bytes()), BTreeSet::from([who(1, 1)]), slot);
    let expected = expected.accepting_licences().with_free_bytes(2 * GIB);
    assert_eq!(PatchPermission::from_lab_file(whole.as_bytes()), Some(expected));
    for bad in [
        String::new(),
        "{}".to_owned(),
        format!(r#"{{"updates":[["{id}",1]],"window":1}}"#),
        format!(r#"{{"updates":[["{id}",-1]]}}"#),
        format!(r#"{{"updates":[["{id}"]]}}"#),
        format!(r#"{{"updates":[["{id}",1]],"window_minutes":"all"}}"#),
        whole.replace("true", "1"),
    ] {
        assert_eq!(PatchPermission::from_lab_file(bad.as_bytes()), None, "{bad}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// What the server confirms (PR-193)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pr_193_an_outcome_is_dropped_only_in_the_state_that_was_confirmed() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(4 * HOUR)));
    site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    while site.orders().is_empty() {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    site.set(|machine| machine.environment.restart_required = Some(true));
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
    site.confirm();
    assert!(site.engine.is_confirmed());
    site.run(HOUR);
    assert!(site.report().outcomes.is_empty(), "it is confirmed, and not said twice");
    // It is still open, so it changes with the boot, and that is news.
    let old = site.report();
    site.set(|machine| {
        machine.environment = RawEnvironment { boot: boot(2), ..plain() };
        machine.search = Some(found(2, &[], Vec::new()));
        let installed = RawUpdate { installed: Some(true), ..downloaded(1) };
        machine.checks.insert(who(1, 1), found(2, &[], vec![installed]).expect("a search"));
    });
    site.restart_agent();
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
    let now = site.driver.clock.now_ms();
    site.engine.on_report_ack(&site.driver, &site.estimator, &answer(&old, PatchAckStatus::Accepted), now);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)], "an answer to an older report confirms nothing");
    site.confirm();
    let journal = site.driver.storage.raw_file(PATCH_JOURNAL_PATH).expect("a journal");
    site.restart_agent();
    site.settle();
    assert!(site.report().outcomes.is_empty());
    assert!(journal.len() < 1_000, "nothing is left of it but its tries");
}

#[test]
fn pr_193_more_outcomes_than_fit_follow_at_once() {
    let mut site = Site::new((1..=100).map(|n| update(n, 1)).collect());
    site.permission = Some(allow(&(1..=100).map(|n| who(n, 1)).collect::<Vec<_>>(), None));
    site.settle();
    assert_eq!(site.orders().iter().map(Vec::len).collect::<Vec<_>>(), [32, 32, 32, 4]);
    let first = site.report();
    assert_eq!(first.outcomes.len(), MAX_PATCH_OUTCOMES);
    site.confirm();
    assert!(!site.engine.is_confirmed(), "the rest makes a report of its own");
    let second = site.report();
    assert_eq!(second.outcomes.len(), 36);
    assert!(second.outcomes.iter().all(|outcome| !first.outcomes.contains(outcome)));
    site.confirm();
    assert!(site.engine.is_confirmed());
}

#[test]
fn pr_193_one_outcome_that_the_server_refuses_does_not_block_the_others() {
    let mut site = Site::new((1..=3).map(|n| update(n, 1)).collect());
    site.permission = Some(allow(&(1..=3).map(|n| who(n, 1)).collect::<Vec<_>>(), None));
    site.settle();
    let bad = site.report().outcomes[1].outcome_id.clone();
    let mut stored = Vec::new();
    for _ in 0..20 {
        if site.engine.is_confirmed() {
            break;
        }
        let report = site.report();
        let refuse = report.outcomes.iter().any(|outcome| outcome.outcome_id == bad);
        let status = if refuse { PatchAckStatus::Rejected } else { PatchAckStatus::Accepted };
        if !refuse {
            stored.extend(report.outcomes.iter().map(|outcome| outcome.outcome_id.clone()));
        }
        let now = site.driver.clock.now_ms();
        site.engine.on_report_ack(&site.driver, &site.estimator, &answer(&report, status), now);
    }
    assert!(site.engine.is_confirmed());
    assert_eq!(stored.len(), 2);
    assert!(!stored.contains(&bad));

    // A report that is refused without any outcome was not refused for one, and none is lost.
    let mut site = Site::new(vec![update(1, 1)]);
    site.permission = Some(allow(&[who(1, 1)], None));
    site.settle();
    for _ in 0..2 {
        let report = site.report();
        let now = site.driver.clock.now_ms();
        let rejected = answer(&report, PatchAckStatus::Rejected);
        site.engine.on_report_ack(&site.driver, &site.estimator, &rejected, now);
    }
    assert!(site.engine.is_confirmed(), "it waits for the next change");
    site.set(|machine| machine.environment.restart_required = Some(true));
    site.run(20 * MINUTE);
    assert_eq!(site.report().outcomes.len(), 1);
}
