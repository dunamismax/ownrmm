//! Downloading and installing updates, without Windows (`docs/spec/patching.md`, `WU-4`, `WU-26` to `WU-47`, `WU-114`,
//! `WU-116` to `WU-118`; `docs/spec/protocol.md`, `PR-193`; `P3.1c`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_policy::windows::{self, LocalClock, SeenSlots};
use ownrmm_policy::{
    DecisionLayer, DefenderBuiltins, DefenderCompileInput, Evidence, FoldMode, Offer, UpdateSettings,
    WindowsUpdateInput, WindowsUpdateLayer, compile_families, compile_windows_update,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::channel::{AgentFrame, Framed, PolicySet, ServerFrame};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version};
use ownrmm_proto::job::JobAck;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{
    ApprovalLimit, DEFENDER_FAMILY, DecisionSource, EnforcementMode, MaintenanceWindow, PolicyLevel, ScalarOverride,
    UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY, Weekday, WindowsUpdatePolicyDocument,
};
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};

use super::patch::*;
use crate::agent::{AgentLoop, AgentLoopConfig};
use crate::clock::{MonotonicClock, ServerTimeEstimator};
use crate::os::{AgentDriver, StorageError};
use crate::patch::*;
use crate::sim::{FaultRule, ScriptedRecv, SimulatedDriver, SimulatedPatchBackend, SimulatedPatchMachine, WriteFault};
use crate::store::{AgentStore, SpoolLimits, open_record, validate_policy_set};

pub(super) const MINUTE: u64 = 60_000;
const GIB: u64 = 1024 * 1024 * 1024;
const RESTART: u32 = WARNING_RESTART_REQUIRED;

pub(super) fn boot(n: u8) -> RawBoot {
    RawBoot::Is(Id::from_bytes([n; 16]))
}

pub(super) fn who(n: u32, revision: u32) -> UpdateIdentity {
    UpdateIdentity::from_windows(&update_id(n), i32::try_from(revision).expect("small")).expect("an identity")
}

pub(super) fn policy() -> Sha256Hex {
    Sha256Hex::of(b"a policy that says enforce")
}

/// Allows these, in a window that stays open for `left_ms`.
pub(super) fn allow(updates: &[UpdateIdentity], left_ms: Option<u64>) -> PatchPermission {
    let slot = left_ms.map(|left_ms| OpenSlot { id: 1, left_ms });
    PatchPermission::by_hand(policy(), updates.iter().cloned().collect::<BTreeSet<_>>(), slot)
}

pub(super) fn downloaded(n: u32) -> RawUpdate {
    RawUpdate { downloaded: Some(true), ..update(n, 1) }
}

pub(super) fn item(code: i32, hresult: u32, restart: bool) -> RawItem {
    RawItem { code: Some(code), hresult: Some(hresult), restart_required: Some(restart) }
}

pub(super) fn operation(code: i32, restart: bool, items: Vec<RawItem>) -> Option<Result<RawOperation, RawFault>> {
    Some(Ok(RawOperation { code: Some(code), restart_required: Some(restart), items }))
}

/// A machine whose policy allows installing, ticked by hand.
pub(super) struct Site {
    pub(super) driver: SimulatedDriver,
    pub(super) machine: SimulatedPatchBackend,
    pub(super) engine: PatchEngine,
    pub(super) estimator: ServerTimeEstimator,
    pub(super) timing: PatchTiming,
    pub(super) permission: Option<PatchPermission>,
    pub(super) request: Option<(InstallRequest, UpdateSettings)>,
    pub(super) script_runs: bool,
}

impl Site {
    /// A good machine that offers `updates`.
    pub(super) fn new(updates: Vec<RawUpdate>) -> Self {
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
        Self { driver, machine, engine, estimator, timing, permission: None, request: None, script_runs: false }
    }

    pub(super) fn set(&self, change: impl FnOnce(&mut SimulatedPatchMachine)) {
        change(&mut self.machine.0.lock().expect("machine"));
    }

    pub(super) fn see<T>(&self, read: impl FnOnce(&SimulatedPatchMachine) -> T) -> T {
        read(&self.machine.0.lock().expect("machine"))
    }

    pub(super) fn tick(&mut self) {
        let now = self.driver.clock.now_ms();
        let inputs = PatchInputs {
            permission: self.permission.as_ref(),
            request: self.request.as_ref().map(|(request, settings)| RequestInput {
                request,
                policy_sha256: Some(policy()),
                settings,
            }),
            machine_in_use: self.script_runs,
        };
        self.engine.tick(&mut self.driver, &self.estimator, &self.timing, inputs, now);
    }

    /// Lets it do whatever it wants to do at this moment.
    pub(super) fn settle(&mut self) {
        for _ in 0..40 {
            self.driver.clock.advance_both_ms(250);
            self.tick();
        }
    }

    /// Passes time as a machine that is awake does.
    pub(super) fn run(&mut self, ms: u64) {
        for _ in 0..ms / MINUTE {
            self.driver.clock.advance_both_ms(MINUTE);
            self.tick();
        }
        self.settle();
    }

    pub(super) fn sleep(&mut self, ms: u64) {
        self.driver.clock.advance_both_ms(ms);
        self.tick();
    }

    pub(super) fn orders(&self) -> Vec<Vec<UpdateIdentity>> {
        self.see(|machine| machine.orders.iter().map(|order| order.updates.clone()).collect())
    }

    /// The operations that were ordered, by what was asked of the backend.
    pub(super) fn kinds(&self) -> Vec<OperationKind> {
        self.see(|machine| {
            let kind = |number| machine.requests.iter().find(|request| request.number == number).map(|r| r.kind);
            machine.orders.iter().filter_map(|order| kind(order.number)).collect()
        })
    }

    pub(super) fn scans(&self) -> usize {
        self.see(|machine| machine.started.len())
    }

    pub(super) fn report(&self) -> PatchReport {
        self.engine.report().expect("a report").clone()
    }

    pub(super) fn states(&self) -> Vec<(UpdateIdentity, OutcomeState)> {
        let mut states: Vec<_> =
            self.report().outcomes.iter().map(|outcome| (outcome.identity.clone(), outcome.state)).collect();
        states.sort();
        states
    }

    /// The server takes whatever is waiting.
    pub(super) fn confirm(&mut self) {
        let report = self.report();
        let now = self.driver.clock.now_ms();
        self.engine.on_report_ack(&self.driver, &self.estimator, &answer(&report, PatchAckStatus::Accepted), now);
    }

    /// The agent's process ends and another one starts, on the same disk and the same machine.
    pub(super) fn restart_agent(&mut self) {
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
    // The journal knows what was offered, and of nothing that was started.
    let journal = site.driver.storage.raw_file(PATCH_JOURNAL_PATH).expect("a journal");
    let journal = open_record("patch_journal.v1", &journal, 65_536, 65_536).expect("an intact one");
    let journal = String::from_utf8(journal).expect("text");
    for nothing in [r#""entries":[]"#, r#""tries":[]"#, r#""installing_in":null"#] {
        assert!(journal.contains(nothing), "nothing was ever intended: {journal}");
    }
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
    assert!(installs.iter().all(|outcome| outcome.policy_sha256 == Some(policy())), "PR-213: {installs:?}");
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

/// A policy of one tenant that enforces, for a PC in the ring `standard` with a window on Sunday from two to five.
pub(super) fn enforcing(decisions: Vec<DecisionLayer>) -> UpdateSettings {
    let window = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    let document = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        ..WindowsUpdatePolicyDocument::default()
    };
    let (device, tenant) = (Id::from_bytes([1; 16]), Id::from_bytes([2; 16]));
    let layers = vec![WindowsUpdateLayer::tenant(&tenant, Id::from_bytes([3; 16]), 1, document)];
    let input = WindowsUpdateInput { ring: DeviceRing::Standard, layers, decisions };
    let compiled = compile_windows_update(&device, &input, FoldMode::EnforceLocks).expect("compiles").0;
    UpdateSettings::of(Some(&compiled))
}

pub(super) fn tenant_decides(n: u32, value: UpdateDecision, decision: u8) -> DecisionLayer {
    let key = UpdateKey::Update(who(n, 1).update_id().clone());
    let source = DecisionSource {
        level: PolicyLevel::Tenant,
        target: Some(Id::from_bytes([2; 16]).as_str().to_owned()),
        tag_priority: None,
        decision_id: Id::from_bytes([decision; 16]),
        decision_version: 1,
    };
    DecisionLayer { key, source, decision: ScalarOverride::unlocked(value) }
}

/// A device in a place where the local clock shows UTC.
struct Greenwich;

impl LocalClock for Greenwich {
    fn offset_minutes(&self, _utc_ms: u64) -> Option<i32> {
        Some(0)
    }
}

impl Site {
    /// Gives the engine what the policy allows now, by its own estimate of the server's time.
    fn follow(&mut self, settings: &UpdateSettings, seen: &mut SeenSlots) {
        let now = self.estimator.estimate_ms(self.driver.clock.now_ms());
        let updates = self.engine.report().and_then(|r| r.snapshot.as_ref()).map(|s| s.updates.clone());
        let updates = updates.unwrap_or_default();
        let offered: Vec<Offer<'_>> = updates.iter().map(|update| Offer { update, unreadable: false }).collect();
        let (replaces, none) = (std::collections::BTreeMap::new(), BTreeSet::new());
        let evidence = Evidence {
            offered: &offered,
            source: SourceKind::WindowsUpdate,
            replaces: &replaces,
            verified: &none,
            unsettled: &none,
            now_ms: now,
        };
        let window = windows::open(&settings.windows, &Greenwich, now, None, seen);
        self.permission = PatchPermission::by_policy(policy(), settings, &evidence, window);
    }

    /// Passes time under a policy, in steps of ten minutes, and says when each install was ordered.
    fn live(&mut self, settings: &UpdateSettings, seen: &mut SeenSlots, ms: u64) -> Vec<u64> {
        let mut installs = Vec::new();
        for _ in 0..ms / (10 * MINUTE) {
            let before = self.orders().len();
            self.follow(settings, seen);
            self.run(10 * MINUTE);
            let now = self.estimator.estimate_ms(self.driver.clock.now_ms()).expect("a time");
            installs.extend((before..self.orders().len()).map(|_| now));
        }
        installs
    }
}

#[test]
fn wu_71_a_compiled_policy_installs_in_its_window_and_nowhere_else() {
    let held = tenant_decides(2, UpdateDecision::Hold, 7);
    let settings = enforcing(vec![held]);
    // `NOW_MS` is Tuesday, 2026-12-22, and both updates were released a fortnight before.
    let mut site = Site::new(vec![downloaded(1), downloaded(2)]);
    let mut seen = SeenSlots::default();
    let installs = site.live(&settings, &mut seen, 8 * 24 * HOUR);
    assert_eq!(site.orders(), [vec![who(1, 1)]], "one is held");
    let sunday = PATCH_TUESDAY + 19 * 24 * HOUR;
    let opened = (sunday + 2 * HOUR)..=(sunday + 5 * HOUR);
    assert!(installs.iter().all(|at| opened.contains(at)), "{installs:?}");

    // The same without a window, and the same policy when it only observes.
    let mut nowhere = settings.clone();
    nowhere.windows.clear();
    let mut observing = settings.clone();
    observing.enforce = false;
    for settings in [nowhere, observing] {
        let mut site = Site::new(vec![downloaded(1)]);
        assert!(site.live(&settings, &mut SeenSlots::default(), 7 * 24 * HOUR).is_empty());
        assert!(site.orders().is_empty());
    }
}

#[test]
fn wu_36_a_new_approval_ends_the_attention_and_an_old_one_does_not() {
    let approve = |decision| tenant_decides(1, UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1)), decision);
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    let slot = |id| Some(windows::Open { slot: windows::Slot { start_ms: 0, end_ms: 0, name: id }, left_ms: 3 * HOUR });
    let run = |site: &mut Site, id: u64, decisions: Vec<DecisionLayer>| {
        let settings = enforcing(decisions);
        for _ in 0..2 {
            site.follow(&settings, &mut SeenSlots::default());
            if let Some(permission) = &mut site.permission {
                *permission = permission.clone().in_window(slot(id));
            }
            site.run(HOUR);
        }
        let attention = snapshot(&site.report()).updates[0].attention;
        (site.orders().len(), attention)
    };
    let needs_a_person = Some(AttentionReason::RepeatedFailure);
    for id in 1..=2 {
        assert_eq!(run(&mut site, id, vec![approve(7)]), (usize::try_from(id).expect("small"), None));
    }
    // Two approvals cover it at the third attempt. Taking one away, or giving it no approval at all, is nothing new.
    let by_kb = |decision| DecisionLayer {
        key: UpdateKey::Kb(5_000_001),
        decision: ScalarOverride::unlocked(UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(NOW_MS))),
        ..approve(decision)
    };
    assert_eq!(run(&mut site, 3, vec![approve(7), by_kb(8)]), (3, needs_a_person));
    for (id, decisions) in [(4, vec![by_kb(8)]), (5, vec![approve(7)]), (6, Vec::new())] {
        assert_eq!(run(&mut site, id, decisions), (3, needs_a_person));
    }
    // It is remembered through a restart of the agent.
    site.restart_agent();
    site.run(HOUR);
    assert_eq!(run(&mut site, 7, vec![approve(7)]), (3, needs_a_person));
    // A new one gives three new attempts, but none in a slot that was used.
    assert_eq!(run(&mut site, 8, vec![approve(9)]).0, 4);
    assert_eq!(run(&mut site, 8, vec![approve(9)]).0, 4);
    assert_eq!(run(&mut site, 9, vec![approve(9)]).0, 5);
    assert_eq!(run(&mut site, 10, vec![approve(9)]), (6, needs_a_person));
    assert_eq!(run(&mut site, 11, vec![approve(9)]), (6, needs_a_person));
    // In the slot of the third attempt a new approval ends the attention and starts nothing.
    assert_eq!(run(&mut site, 10, vec![approve(10)]), (6, None));
    assert_eq!(run(&mut site, 12, vec![approve(10)]).0, 7);
}

#[test]
fn wu_54_a_permission_says_what_the_policy_says() {
    let mut site = Site::new(vec![downloaded(1), RawUpdate { changed_ms: Some(NOW_MS - 1), ..downloaded(2) }]);
    site.settle();
    let report = site.report();
    let updates = &snapshot(&report).updates;
    let offered: Vec<Offer<'_>> = updates.iter().map(|update| Offer { update, unreadable: false }).collect();
    let (replaces, none) = (std::collections::BTreeMap::new(), BTreeSet::new());
    let evidence = Evidence {
        offered: &offered,
        source: SourceKind::WindowsUpdate,
        replaces: &replaces,
        verified: &none,
        unsettled: &none,
        now_ms: Some(NOW_MS),
    };
    let open = windows::Open { slot: windows::Slot { start_ms: 5, end_ms: 9, name: 77 }, left_ms: 1_234_567 };
    let made = |settings: &UpdateSettings, window| PatchPermission::by_policy(policy(), settings, &evidence, window);
    let mut settings = enforcing(Vec::new());
    // The second update still waits for its ring.
    let by_hand = |slot| PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot);
    let slot = Some(OpenSlot { id: 77, left_ms: 1_234_567 });
    assert_eq!(made(&settings, Some(open)), Some(by_hand(slot)));
    assert_eq!(made(&settings, None), Some(by_hand(None)), "downloads may run outside a window");
    settings.accept_licences = true;
    settings.minimum_free_disk_mb = Some(2_048);
    let expected = by_hand(slot).accepting_licences().with_free_bytes(2 * GIB);
    assert_eq!(made(&settings, Some(open)), Some(expected.clone()));
    settings.metered_downloads = true;
    assert_eq!(made(&settings, Some(open)), Some(expected.over_metered()));
    settings.minimum_free_disk_mb = None;
    assert_eq!(made(&settings, Some(open)), None);
    settings.minimum_free_disk_mb = Some(2_048);
    settings.enforce = false;
    assert_eq!(made(&settings, Some(open)), None);
}

#[test]
fn wu_63_without_a_policy_the_agent_decides_as_the_shared_function_does() {
    // The categories of `WU-8`, and none.
    let kinds = [
        "5c9376ab-8ce6-464a-b136-22113dd69801",
        "434de588-ed14-48f5-8eed-a15e09a991f6",
        "e6cf1350-c01b-414d-a61f-263d14d133b4",
        "e0789628-ce08-4437-be74-2495b842f43b",
        "e140075d-8433-45c3-ad87-e72345b36078",
        "b54e7d24-7add-428f-8b75-90a396fa584f",
        "9511d615-35b2-47bb-927f-f73d8e9260bb",
        "0fa1201d-4330-4fa8-8ae9-b877473b6441",
        "68c5b0a3-d1a6-4553-ae49-01d3a7827828",
        "b4832bd8-e735-4761-8daf-37f882276dab",
        "28bc880e-0592-4cbf-8f95-c79b17911d5f",
        "cd5ffd1e-e932-4e3a-bf74-18bf0b1bbd83",
        "3689bdc8-b205-4af4-8d4a-a63924c5e9d5",
        "00000000-0000-0000-0000-000000000000",
    ];
    let mut updates = Vec::new();
    for (n, kind) in (1..).zip(kinds) {
        for (more, optional, beta) in [(0, false, false), (100, true, false), (200, false, true)] {
            let category_ids = vec![kind.to_owned()];
            updates.push(RawUpdate {
                category_ids,
                browse_only: Some(optional),
                beta: Some(beta),
                ..update(n + more, 1)
            });
        }
    }
    updates.push(RawUpdate { kbs: None, ..update(300, 1) });
    let mut site = Site::new(updates);
    site.settle();
    let report = site.report();
    let updates = &snapshot(&report).updates;
    assert_eq!(updates.len(), 3 * 14 + 1);
    let offered: Vec<Offer<'_>> = updates.iter().map(|update| Offer { update, unreadable: false }).collect();
    let (replaces, none) = (std::collections::BTreeMap::new(), BTreeSet::new());
    let evidence = Evidence {
        offered: &offered,
        source: SourceKind::WindowsUpdate,
        replaces: &replaces,
        verified: &none,
        unsettled: &none,
        now_ms: Some(NOW_MS),
    };
    let decided = ownrmm_policy::decide(&UpdateSettings::of(None), &evidence);
    for update in updates {
        assert_eq!(update.decision, decided[&update.identity].decision, "{}", update.title);
    }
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
        licences_accepted: Vec::new(),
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
        let doubtful = [(who(1, 1), OutcomeState::InstalledUnverified), (who(2, 1), OutcomeState::InstalledUnverified)];
        assert_eq!(site.states(), doubtful, "Windows may still be at it");
        site.run(35 * MINUTE);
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
    assert_eq!(site.kinds(), [OperationKind::Install]);
    let install = site.see(|machine| machine.requests.first().cloned()).expect("install prepared");
    assert_eq!(install.kind, OperationKind::Install);
    assert_eq!(install.updates, [who(2, 1)]);
    assert!(!install.watch_cost);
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
fn wu_45_q_262_a_metered_link_changes_neither_window_nor_script_checks() {
    for (slot, running, reason) in
        [(None, false, BlockedReason::NoWindow), (Some(HOUR), true, BlockedReason::ScriptRunning)]
    {
        let mut site = Site::new(vec![downloaded(1)]);
        site.set(|machine| machine.machine.metered = Some(true));
        site.permission = Some(allow(&[who(1, 1)], slot));
        site.script_runs = running;
        site.settle();
        assert!(site.orders().is_empty());
        assert_eq!(site.report().blocked, Some(reason));
    }
}

#[test]
fn wu_45_q_262_a_metered_link_installs_nothing_when_policy_holds_defers_or_closes_the_window() {
    let open = windows::Open { slot: windows::Slot { start_ms: 0, end_ms: 0, name: 1 }, left_ms: 3 * HOUR };
    // Held by policy inside an open window on a metered link.
    let mut held_site = Site::new(vec![downloaded(1)]);
    held_site.set(|machine| machine.machine.metered = Some(true));
    held_site.settle();
    let held_settings = enforcing(vec![tenant_decides(1, UpdateDecision::Hold, 7)]);
    held_site.follow(&held_settings, &mut SeenSlots::default());
    if let Some(permission) = &mut held_site.permission {
        *permission = permission.clone().in_window(Some(open));
    }
    held_site.settle();
    assert!(held_site.orders().is_empty());
    assert!(held_site.see(|machine| machine.requests.is_empty()));

    // Ineligible (still waiting for its ring) inside an open window on a metered link.
    let mut waiting_site = Site::new(vec![RawUpdate { changed_ms: Some(NOW_MS - 1), ..downloaded(1) }]);
    waiting_site.set(|machine| machine.machine.metered = Some(true));
    waiting_site.settle();
    let plain_settings = enforcing(Vec::new());
    waiting_site.follow(&plain_settings, &mut SeenSlots::default());
    if let Some(permission) = &mut waiting_site.permission {
        *permission = permission.clone().in_window(Some(open));
    }
    waiting_site.settle();
    assert!(waiting_site.orders().is_empty());
    assert!(waiting_site.see(|machine| machine.requests.is_empty()));

    // Eligible under policy, but outside the compiled maintenance window on a metered link.
    let mut outside_site = Site::new(vec![downloaded(1)]);
    outside_site.set(|machine| machine.machine.metered = Some(true));
    outside_site.settle();
    outside_site.follow(&plain_settings, &mut SeenSlots::default());
    outside_site.settle();
    assert!(outside_site.orders().is_empty());
    assert!(outside_site.see(|machine| machine.requests.is_empty()));
    assert_eq!(outside_site.report().blocked, Some(BlockedReason::NoWindow));
}

#[test]
fn wu_118_q_262_a_metered_link_pauses_replacing_missing_content() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| {
        machine.machine.metered = Some(true);
        machine.machine.found = vec![found(2, &[], vec![update(1, 1)]).expect("no longer cached")];
    });
    site.permission = Some(allow(&[who(1, 1)], Some(HOUR)));
    site.settle();
    assert!(site.orders().is_empty());
    let prepared = site.see(|machine| machine.requests.iter().map(|r| (r.kind, r.watch_cost)).collect::<Vec<_>>());
    assert_eq!(prepared, [(OperationKind::Install, false), (OperationKind::Download, true)]);
    assert_eq!(site.report().blocked, Some(BlockedReason::Metered));
    assert!(site.report().outcomes.is_empty());
}

#[test]
fn wu_45_q_262_the_cost_changes_during_an_install_and_the_actual_outcome_is_reported() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], Some(HOUR)));
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Install]);
    let request = site.see(|machine| machine.requests.last().cloned()).expect("install prepared");
    assert!(!request.watch_cost);
    site.set(|machine| machine.machine.metered = Some(true));
    site.machine.push(PatchEvent::Metered(request.number));
    site.tick();
    assert!(site.see(|machine| machine.aborted.is_empty()));
    assert!(site.report().outcomes.is_empty());
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    site.machine.end_work();
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Failed)]);
    assert_eq!(site.report().outcomes[0].hresult, Some(0x8007_0643));
    assert_eq!(site.orders().len(), 1);
}

#[test]
fn wu_45_q_262_the_explicit_download_override_still_applies() {
    let mut site = Site::new(vec![update(1, 1)]);
    site.set(|machine| machine.machine.metered = Some(true));
    site.permission = Some(allow(&[who(1, 1)], None).over_metered());
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Download]);
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    assert!(site.see(|machine| machine.requests.iter().all(|r| !r.watch_cost)));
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
    assert!(!site.engine.holds_machine());
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Unknown)], "Windows may still finish it, or take it back");
    site.run(35 * MINUTE);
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

// WU-18, WU-20, WU-22, WU-41 item 3, WU-141. Keep the simulated order in progress so a later
// verification scan cannot overwrite the window scan that the test examines.
fn window_refresh_search(search: RawSearch) -> Site {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], None));
    site.settle();
    let first = site.report();
    assert!(snapshot(&first).incomplete.is_empty());
    assert_eq!(snapshot(&first).last_complete, Some(snapshot(&first).observed));
    site.run(6 * HOUR);
    assert!(site.orders().is_empty());
    let scans = site.scans();
    site.set(|machine| {
        machine.search = Some(Ok(search));
        machine.work_hangs = true;
    });
    site.permission = Some(allow(&[who(1, 1)], Some(2 * HOUR)));
    site.settle();
    let report = site.report();
    assert_eq!(site.scans(), scans + 1);
    assert_eq!(attempt(&report).trigger, ScanTrigger::Window);
    assert_eq!(attempt(&report).result, ScanResult::Succeeded);
    assert_eq!(snapshot(&report).observed, attempt(&report).started);
    assert_ne!(snapshot(&report).observed, snapshot(&first).observed);
    if !snapshot(&report).incomplete.is_empty() {
        assert_eq!(snapshot(&report).last_complete, snapshot(&first).last_complete);
    }
    site
}

fn window_refresh(updates: Vec<RawUpdate>) -> Site {
    window_refresh_search(found(2, &[], updates).expect("a search"))
}

#[test]
fn wu_41_a_window_scan_with_an_unreadable_offer_does_not_refresh_the_first_install() {
    // Missing identity on a second offer (`WU-22`, `WU-37`).
    let mut site = window_refresh(vec![downloaded(1), RawUpdate::default()]);
    let report = site.report();
    assert_eq!(snapshot(&report).incomplete, [IncompleteReason::Unreadable]);
    assert_eq!(snapshot(&report).updates.len(), 1);
    assert_eq!(snapshot(&report).updates[0].identity, who(1, 1));
    assert!(site.orders().is_empty(), "an incomplete search did not renew the old scan");
    assert_eq!(report.blocked, Some(BlockedReason::RescanRequired));

    // Once a subsequent complete scan arrives in a later slot, installing resumes normally.
    site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1)])));
    site.permission =
        Some(PatchPermission::by_hand(policy(), [who(1, 1)].into(), Some(OpenSlot { id: 2, left_ms: 2 * HOUR })));
    site.settle();
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    assert_eq!(site.kinds(), [OperationKind::Install]);
}

#[test]
fn wu_41_a_window_scan_with_unreadable_property_or_missing_items_does_not_refresh_the_first_install() {
    // Unreadable boolean property on a second offer (`WU-22`, `WU-37`).
    let unreadable_prop = window_refresh(vec![downloaded(1), RawUpdate { downloaded: None, ..downloaded(2) }]);
    let report = unreadable_prop.report();
    assert_eq!(snapshot(&report).incomplete, [IncompleteReason::Unreadable]);
    assert_eq!(snapshot(&report).updates.len(), 2);
    assert!(unreadable_prop.orders().is_empty(), "an unreadable property did not renew the old scan");
    assert_eq!(report.blocked, Some(BlockedReason::RescanRequired));

    // Search-level truncation (returned > updates.len(), beyond local MAX_SEARCH_UPDATES): items are missing locally.
    let over_search_cap = u32::try_from(MAX_SEARCH_UPDATES + 1).expect("fits");
    let search_cut = window_refresh_search(RawSearch {
        code: 2,
        warnings: Some(Vec::new()),
        updates: vec![downloaded(1)],
        returned: over_search_cap,
    });
    let report = search_cut.report();
    assert_eq!(snapshot(&report).incomplete, [IncompleteReason::Cut]);
    assert_eq!(snapshot(&report).offered, over_search_cap);
    assert_eq!(snapshot(&report).updates.len(), 1);
    assert!(search_cut.orders().is_empty(), "a locally truncated search did not renew the old scan");
    assert_eq!(report.blocked, Some(BlockedReason::RescanRequired));
}

#[test]
fn wu_41_a_whole_window_scan_counts_even_when_only_the_report_is_cut() {
    let full = window_refresh(vec![downloaded(1)]);
    assert!(snapshot(&full.report()).incomplete.is_empty());
    assert_eq!(full.orders(), [vec![who(1, 1)]]);
    assert_eq!(full.kinds(), [OperationKind::Install]);

    let count = u32::try_from(MAX_PATCH_UPDATES + 1).expect("fits the local search");
    let cut = window_refresh((1..=count).map(downloaded).collect());
    let report = cut.report();
    assert_eq!(snapshot(&report).incomplete, [IncompleteReason::Cut]);
    assert_eq!(snapshot(&report).offered, count);
    assert_eq!(snapshot(&report).updates.len(), MAX_PATCH_UPDATES);
    assert_eq!(cut.orders(), [vec![who(1, 1)]]);
    assert_eq!(cut.kinds(), [OperationKind::Install]);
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
// What OwnRMM did not install (WU-34)
// ---------------------------------------------------------------------------------------------------------

fn there(n: u32, revision: i32) -> RawUpdate {
    RawUpdate { installed: Some(true), ..update(n, revision) }
}

/// A shipped agent, which can install nothing, on a machine that was offered these.
fn watching(updates: Vec<RawUpdate>) -> Site {
    let mut site = Site::new(updates);
    site.set(|machine| (machine.works, machine.environment.boot) = (false, RawBoot::Absent));
    site.settle();
    assert_eq!(site.scans(), 1);
    site.run(35 * MINUTE);
    site
}

fn installed(site: &Site, answer: Result<RawSearch, Option<u32>>) {
    site.set(|machine| machine.installed = answer.ok());
}

fn offer(site: &Site, answer: Result<RawSearch, Option<u32>>) {
    site.set(|machine| machine.search = Some(answer));
}

#[test]
fn wu_34_what_somebody_else_installed_is_observed_once() {
    let offered = vec![update(1, 1), update(2, 1), update(3, 1), update(4, 1), update(5, 1)];
    let mut site = watching(offered);
    assert!(site.report().outcomes.is_empty());
    // 1 was installed at the machine, 2 was replaced by an update that names it, 3 by its own next revision, 4 was
    // withdrawn, and 5 is still offered.
    offer(&site, found(2, &[], vec![update(5, 1)]));
    let names_it = RawUpdate { supersedes: vec![update_id(2)], ..there(9, 1) };
    installed(&site, found(2, &[], vec![there(1, 1), names_it, there(3, 2)]));
    let before = site.driver.clock.now_ms();
    site.run(24 * HOUR);
    let expected = [
        (who(1, 1), OutcomeState::Verified),
        (who(2, 1), OutcomeState::Superseded),
        (who(3, 1), OutcomeState::Superseded),
    ];
    assert_eq!(site.states(), expected);
    for outcome in &site.report().outcomes {
        assert_eq!(outcome.operation, OutcomeOperation::Observed);
        assert_eq!((outcome.licence_accepted, outcome.hresult), (false, None));
        assert!(outcome.started.at_ms <= outcome.changed.at_ms && outcome.started.at_ms > NOW_MS + before);
    }
    // Final and confirmed, so it is said once. Nothing asks what is installed any more either.
    site.confirm();
    installed(&site, Err(None));
    site.run(72 * HOUR);
    assert!(site.report().outcomes.is_empty());
    let wants = |machine: &SimulatedPatchMachine| {
        machine.asked.wants_installed(&found(2, &[], vec![update(5, 1)]).expect("a search"), &[])
    };
    assert!(!site.see(wants));

    // Removed by somebody, offered again and installed again: that is another outcome.
    offer(&site, found(2, &[], vec![update(1, 1), update(5, 1)]));
    site.run(24 * HOUR);
    assert!(site.report().outcomes.is_empty());
    offer(&site, found(2, &[], vec![update(5, 1)]));
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.run(24 * HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
}

#[test]
fn wu_34_an_update_that_is_gone_is_looked_for_until_a_search_can_say() {
    let whole = |updates| found(2, &[], updates);
    let unread = RawUpdate { update_id: None, ..there(8, 1) };
    let cut = RawSearch { returned: 2, ..whole(vec![there(8, 1)]).expect("a search") };
    // Each of these leaves it open: no answer, a warning, a code, an entry that could not be read, too many of them,
    // two entries that disagree, and a property that is missing.
    let doubtful = [
        Err(None),
        found(2, &[DEAD_SERVER], vec![there(1, 1)]),
        found(2, &[RESTART], vec![there(1, 1)]),
        found(3, &[], vec![there(1, 1)]),
        whole(vec![unread]),
        Ok(cut),
        whole(vec![there(1, 1), update(1, 1)]),
        whole(vec![RawUpdate { restart_required: None, ..there(1, 1) }]),
        whole(vec![RawUpdate { supersedes: vec![update_id(1)], restart_required: None, ..there(9, 1) }]),
    ];
    for answer in doubtful {
        let mut site = watching(vec![update(1, 1)]);
        offer(&site, whole(Vec::new()));
        installed(&site, answer.clone());
        site.run(48 * HOUR);
        assert!(site.report().outcomes.is_empty(), "{answer:x?}");
        // Also a new process still knows that it is to be looked for.
        site.restart_agent();
        installed(&site, whole(vec![there(1, 1)]));
        site.run(HOUR);
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)], "{answer:x?}");
    }

    // Neither it nor a successor is there. There is no outcome, and no later search looks for it.
    let mut site = watching(vec![update(1, 1)]);
    offer(&site, whole(Vec::new()));
    installed(&site, whole(vec![there(7, 1)]));
    site.run(24 * HOUR);
    installed(&site, whole(vec![there(1, 1)]));
    site.run(24 * HOUR);
    assert!(site.report().outcomes.is_empty());
}

#[test]
fn wu_34_a_list_that_is_not_whole_says_of_nothing_that_it_is_gone() {
    let paused = RawPause::Until("2099-01-01T00:00:00Z".to_owned());
    let nothing = || found(2, &[], Vec::new());
    let unreadable = RawUpdate { beta: None, ..update(2, 1) };
    let partial = [
        (found(2, &[RESTART], Vec::new()), RawPause::Absent),
        (found(3, &[DEAD_SERVER], vec![update(2, 1)]), RawPause::Absent),
        (found(2, &[], vec![unreadable]), RawPause::Absent),
        (found(4, &[], Vec::new()), RawPause::Absent),
        (Err(Some(DEAD_SERVER)), RawPause::Absent),
        // The monthly updates are missing from every search while somebody has paused them, without a warning.
        (nothing(), paused),
        (nothing(), RawPause::Unreadable),
    ];
    for (answer, pause) in partial {
        let mut site = watching(vec![update(1, 1)]);
        offer(&site, answer.clone());
        site.set(|machine| machine.environment.pause = pause.clone());
        installed(&site, found(2, &[], vec![there(7, 1)]));
        site.run(48 * HOUR);
        assert!(site.report().outcomes.is_empty(), "{answer:x?} {pause:?}");
        // The next whole list is compared with the last whole one.
        offer(&site, nothing());
        site.set(|machine| machine.environment.pause = RawPause::Absent);
        installed(&site, found(2, &[], vec![there(1, 1)]));
        site.run(24 * HOUR);
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)], "{answer:x?} {pause:?}");
    }
}

#[test]
fn wu_34_what_was_observed_to_wait_for_a_restart_is_nobodys_restart() {
    // It vanished from the offer, and the machine still has to restart for it, or for what replaces it.
    let itself = RawUpdate { restart_required: Some(true), ..there(1, 1) };
    let successor = RawUpdate { supersedes: vec![update_id(1)], restart_required: Some(true), ..there(9, 1) };
    for (waits, then) in [(itself, OutcomeState::Verified), (successor, OutcomeState::Superseded)] {
        let mut site = watching(vec![update(1, 1), update(2, 1)]);
        offer(&site, found(2, &[], vec![update(2, 1)]));
        installed(&site, found(2, &[], vec![waits.clone()]));
        site.set(|machine| machine.environment.restart_required = Some(true));
        site.run(24 * HOUR);
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
        let RestartReport::Needed(restart) = site.report().restart else { panic!("a restart is needed") };
        assert_eq!(restart.cause, RestartCause::Other, "OwnRMM never restarts for it (WU-74)");

        // The server knows. The searches that follow say the same, or nothing, and neither makes a new state.
        site.confirm();
        site.set(|machine| {
            let own = if waits.supersedes.is_empty() { vec![waits.clone()] } else { Vec::new() };
            machine.checks.insert(who(1, 1), found(2, &[], own).expect("a search"));
        });
        site.run(24 * HOUR);
        offer(&site, found(2, &[RESTART], vec![update(2, 1)]));
        site.set(|machine| {
            machine.checks.insert(who(1, 1), found(2, &[RESTART], Vec::new()).expect("a search"));
        });
        site.run(48 * HOUR);
        assert!(site.report().outcomes.is_empty(), "{:?}", site.states());

        // The machine restarts. No boot was named for it, so the first whole scan says what came of it.
        site.restart_agent();
        offer(&site, found(2, &[], vec![update(2, 1)]));
        site.set(|machine| {
            machine.environment.restart_required = Some(false);
            let done = RawUpdate { restart_required: Some(false), ..waits.clone() };
            let own = if waits.supersedes.is_empty() { vec![done.clone()] } else { Vec::new() };
            machine.checks.insert(who(1, 1), found(2, &[], own).expect("a search"));
            machine.installed = found(2, &[], vec![done]).ok();
        });
        site.run(HOUR);
        assert_eq!(site.states(), [(who(1, 1), then)], "one outcome, and not a second one");
        assert_eq!(site.report().outcomes[0].operation, OutcomeOperation::Observed);
    }
}

#[test]
fn wu_34_an_install_of_ours_is_not_observed_as_well() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    while site.orders().is_empty() {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    offer(&site, found(2, &[], Vec::new()));
    site.set(|machine| {
        machine.checks.insert(who(1, 1), found(2, &[], vec![there(1, 1)]).expect("a search"));
        machine.installed = found(2, &[], vec![there(1, 1)]).ok();
    });
    site.run(24 * HOUR);
    let own = |site: &Site| site.report().outcomes.iter().map(|outcome| outcome.operation).collect::<Vec<_>>();
    assert_eq!(
        (site.states(), own(&site)),
        (vec![(who(1, 1), OutcomeState::Verified)], vec![OutcomeOperation::Install])
    );
    site.confirm();
    site.run(48 * HOUR);
    assert!(site.report().outcomes.is_empty());

    // One that failed is not what made it vanish. Somebody installed it by hand.
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Failed)]);
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.run(24 * HOUR);
    let mut both: Vec<_> = site.report().outcomes.iter().map(|outcome| (outcome.operation, outcome.state)).collect();
    both.sort_by_key(|(operation, _)| operation.as_str());
    let expected =
        [(OutcomeOperation::Install, OutcomeState::Failed), (OutcomeOperation::Observed, OutcomeState::Verified)];
    assert_eq!(both, expected);
}

/// What replaces an update may be rolled back too, as long as it waits for a restart.
#[test]
fn wu_34_a_successor_that_waits_for_a_restart_settles_no_install_of_ours() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    let successor =
        |restart| RawUpdate { supersedes: vec![update_id(1)], restart_required: Some(restart), ..there(9, 1) };
    site.set(|machine| {
        machine.checks.insert(who(1, 1), found(2, &[], Vec::new()).expect("a search"));
        machine.installed = found(2, &[], vec![successor(true)]).ok();
    });
    site.run(HOUR);
    assert_eq!(site.orders().len(), 1);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)]);
    site.set(|machine| machine.installed = found(2, &[], vec![successor(false)]).ok());
    site.run(24 * HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Superseded)]);
}

#[test]
fn wu_34_what_was_observed_is_on_disk_or_not_known() {
    let mut site = watching(vec![update(1, 1)]);
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.driver
        .storage
        .inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, WriteFault::CreateTemp(StorageError::NoSpace)));
    site.run(24 * HOUR);
    assert!(site.report().outcomes.is_empty(), "nothing is claimed that a restart of the agent would forget");
    site.driver.storage.clear_faults();
    site.run(24 * HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
    site.restart_agent();
    site.run(HOUR);
    assert_eq!(site.states().len(), 1);
    // Another tenant hears nothing of it, and nothing of what the old one was offered (`WU-116`).
    offer(&site, found(2, &[], vec![update(2, 1)]));
    site.run(24 * HOUR);
    site.engine.reset(&site.driver);
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], vec![there(1, 1), there(2, 1)]));
    site.run(24 * HOUR);
    assert!(site.report().outcomes.is_empty());
}

#[test]
fn wu_116_what_was_observed_leaves_room_for_installs() {
    let many = u32::try_from(MAX_JOURNAL_ENTRIES / 2 + 20).expect("small");
    let mut site = watching((1..=many).map(|n| update(n, 1)).collect());
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], (1..=many).map(|n| there(n, 1)).collect()));
    site.run(24 * HOUR);
    // The server takes 64 at a time. What had no room is found by the next scans.
    let mut seen = BTreeSet::new();
    for _ in 0..40 {
        for (identity, state) in site.states() {
            assert_eq!(state, OutcomeState::Verified);
            assert!(seen.insert(identity), "each once");
        }
        site.confirm();
        if site.report().outcomes.is_empty() {
            site.run(24 * HOUR);
        }
    }
    assert_eq!(seen.len(), usize::try_from(many).expect("small"));

    // No server takes them, and an install still finds room.
    let many = u32::try_from(MAX_JOURNAL_ENTRIES - 1).expect("small");
    let mut site = Site::new((1..=many).map(|n| update(n, 1)).collect());
    site.run(35 * MINUTE);
    offer(&site, found(2, &[], vec![downloaded(5_000), downloaded(5_001)]));
    installed(&site, found(2, &[], (1..=many).map(|n| there(n, 1)).collect()));
    site.run(24 * HOUR);
    site.permission = Some(allow(&[who(5_000, 1), who(5_001, 1)], Some(24 * HOUR)));
    site.run(HOUR);
    assert_eq!(site.orders().len(), 2, "{:?}", site.report().blocked);
}

// ---------------------------------------------------------------------------------------------------------
// The first minutes after a boot (WU-34)
// ---------------------------------------------------------------------------------------------------------

/// A machine that has installed update 1, waits for a restart and restarts, with the agent.
#[test]
fn pr_213_an_outcome_keeps_the_policy_that_allowed_it() {
    let mut site = restarted(OutcomeState::Verified);
    // Another policy came meanwhile, and the agent was restarted once more.
    let newer = Sha256Hex([0x77; 32]);
    site.permission = Some(PatchPermission::by_hand(newer, BTreeSet::new(), None));
    site.settle();
    site.restart_agent();
    site.settle();
    let report = site.report();
    assert_eq!(report.policy_sha256, Some(newer));
    assert_eq!(report.outcomes.len(), 1);
    assert_eq!(report.outcomes[0].policy_sha256, Some(policy()));
    // The journal has the policy where an older agent looks for it, and once (`UP-2`).
    let raw = site.driver.storage.raw_file(PATCH_JOURNAL_PATH).expect("a journal");
    let text = open_record("patch_journal.v1", &raw, 65_536, 65_536).expect("an intact one");
    let text = String::from_utf8(text).expect("text");
    assert_eq!(text.matches(&policy().to_string()).count(), 1);
    assert!(!text.contains("policy_sha256"), "{text}");
}

fn restarted(outcome: OutcomeState) -> Site {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
    site.set(|machine| machine.environment.boot = RawBoot::Absent);
    site.restart_agent();
    answers(&site, outcome);
    site.settle();
    site
}

/// What a search for update 1 finds from now on.
fn answers(site: &Site, state: OutcomeState) {
    let (installed, waits) = match state {
        OutcomeState::Verified => (true, false),
        OutcomeState::NotInstalled => (false, false),
        _ => (false, true),
    };
    let entry = RawUpdate { installed: Some(installed), restart_required: Some(waits), ..downloaded(1) };
    site.set(|machine| {
        machine.search = Some(found(2, &[], if installed { Vec::new() } else { vec![entry.clone()] }));
        machine.checks.insert(who(1, 1), found(2, &[], vec![entry]).expect("a search"));
    });
}

/// In the lab Windows 10 had no mark of a restart any more 15 seconds after a boot, and then restarted once more to take
/// the update back. What a search says in such a moment is therefore not the last word.
#[test]
fn wu_34_what_a_search_finds_just_after_a_boot_is_not_the_last_word() {
    let (good, bad) = (OutcomeState::Verified, OutcomeState::NotInstalled);
    for (early, late) in [(good, bad), (bad, good), (good, good), (bad, bad)] {
        let mut site = restarted(early);
        site.run(20 * MINUTE);
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)], "{early:?}");
        assert_eq!(site.orders().len(), 1, "and nothing is installed meanwhile");
        answers(&site, late);
        // Not at the next scan of the schedule, but as soon as it can be known.
        site.run(15 * MINUTE);
        assert_eq!(site.states(), [(who(1, 1), late)], "{early:?}");
        assert_eq!(site.orders().len(), 1, "it has had its turn in this slot");
    }

    // Another update is ready, and waits until Windows has had its time.
    let mut site = restarted(good);
    offer(&site, found(2, &[], vec![downloaded(2)]));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(48 * HOUR)));
    site.set(|machine| machine.environment.boot = boot(2));
    site.restart_agent();
    site.run(25 * MINUTE);
    assert_eq!((site.orders().len(), site.report().blocked), (1, Some(BlockedReason::RescanRequired)));
    let state = |site: &Site| {
        site.report().outcomes.iter().find(|outcome| outcome.identity == who(1, 1)).map(|outcome| outcome.state)
    };
    let mut before = state(&site);
    while site.orders().len() == 1 {
        before = state(&site);
        site.driver.clock.advance_both_ms(250);
        site.tick();
    }
    assert_eq!(before, Some(OutcomeState::Verified), "the scan goes before the next install (WU-83)");

    // That scan fails, and until one succeeds nothing new starts.
    let mut site = restarted(good);
    offer(&site, found(2, &[], vec![downloaded(2)]));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(48 * HOUR)));
    site.set(|machine| machine.environment.boot = boot(2));
    site.restart_agent();
    site.run(25 * MINUTE);
    offer(&site, Err(Some(DEAD_SERVER)));
    site.run(3 * HOUR);
    assert_eq!((site.orders().len(), site.report().blocked), (1, Some(BlockedReason::RescanRequired)));
    offer(&site, found(2, &[], vec![downloaded(2)]));
    site.run(9 * HOUR);
    assert_eq!(site.orders().len(), 2);

    // Windows restarts a second time by itself, and the agent with it: the time begins again.
    let mut site = restarted(good);
    site.run(25 * MINUTE);
    site.restart_agent();
    answers(&site, bad);
    site.run(20 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)]);
    site.run(15 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), bad)]);

    // What one try after the other takes back is given up after the third.
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    for slot in 1..=5 {
        let slot = Some(OpenSlot { id: slot, left_ms: 48 * HOUR });
        site.permission = Some(PatchPermission::by_hand(policy(), BTreeSet::from([who(1, 1)]), slot));
        site.run(2 * HOUR);
        site.set(|machine| machine.environment.boot = RawBoot::Absent);
        site.restart_agent();
        answers(&site, good);
        site.run(20 * MINUTE);
        answers(&site, bad);
        site.run(20 * MINUTE);
        site.set(|machine| machine.environment.boot = boot(9));
    }
    assert_eq!(site.orders().len(), 3);
    assert_eq!(snapshot(&site.report()).updates[0].attention, Some(AttentionReason::RepeatedFailure));
}

#[test]
fn wu_34_a_named_boot_with_another_restart_pending_still_needs_a_settled_scan() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    site.settle();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);

    // Name the new boot before its very first scan. The check for 1 and the offer of 2 are separate.
    site.set(|machine| machine.environment.boot = boot(2));
    site.restart_agent();
    answers(&site, OutcomeState::RestartPending);
    offer(&site, found(2, &[], vec![downloaded(2)]));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(48 * HOUR)));
    let before = site.scans();
    site.run(25 * MINUTE);
    assert!(site.scans() > before);
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
    assert_eq!(site.report().blocked, Some(BlockedReason::RescanRequired));
    assert!(site.engine.is_settling());

    let early = site.scans();
    offer(&site, Err(Some(DEAD_SERVER)));
    site.run(3 * HOUR);
    assert!(site.scans() > early);
    assert!(site.engine.is_settling());
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    assert_eq!(site.report().blocked, Some(BlockedReason::RescanRequired));

    let failed = site.scans();
    answers(&site, OutcomeState::Verified);
    offer(&site, found(2, &[], vec![downloaded(2)]));
    site.run(9 * HOUR);
    assert!(site.scans() > failed);
    assert!(!site.engine.is_settling());
    assert_eq!(site.orders(), [vec![who(1, 1)], vec![who(2, 1)]]);

    // A later reboot into boot 3 still moves update 1 out of RestartPending and verifies it after settling.
    site.set(|machine| machine.environment.boot = boot(3));
    site.restart_agent();
    answers(&site, OutcomeState::Verified);
    offer(&site, found(2, &[], Vec::new()));
    site.run(20 * MINUTE);
    assert!(
        site.states().iter().any(|(id, state)| *id == who(1, 1) && *state == OutcomeState::InstalledUnverified),
        "boot 3 ends boot 2's RestartPending before settling"
    );
    site.run(30 * MINUTE);
    assert!(
        site.states().iter().any(|(id, state)| *id == who(1, 1) && *state == OutcomeState::Verified),
        "boot 3 verifies update 1 after settling"
    );
}

#[test]
fn wu_34_a_second_restart_that_an_update_needs_is_not_forgotten() {
    for name in [RawBoot::Absent, boot(2)] {
        let mut site = restarted(OutcomeState::RestartPending);
        site.set(|machine| {
            machine.environment.boot = name.clone();
            machine.environment.restart_required = Some(true);
        });
        // One look after the other, and scans too. No boot happens, so nothing changes.
        for _ in 0..20 {
            site.run(20 * MINUTE);
            assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)], "{name:?}");
            let RestartReport::Needed(restart) = site.report().restart else { panic!("a restart is needed") };
            assert_eq!(restart.cause, RestartCause::Ownrmm);
        }
        // The second restart.
        site.set(|machine| machine.environment = RawEnvironment { boot: RawBoot::Absent, ..plain() });
        // At once, and also if no scan succeeds for hours, nothing waits for a restart any more (`WU-83`).
        site.set(|machine| machine.search = Some(Err(Some(DEAD_SERVER))));
        site.restart_agent();
        for _ in 0..10 {
            site.run(5 * MINUTE);
            assert_eq!(site.states(), [(who(1, 1), OutcomeState::InstalledUnverified)], "{name:?}");
            assert_eq!(site.report().restart, RestartReport::None);
        }
        answers(&site, OutcomeState::Verified);
        site.run(9 * HOUR);
        assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)], "{name:?}");
        assert_eq!(site.report().restart, RestartReport::None);
    }
}

#[test]
fn wu_34_what_vanished_just_after_a_boot_is_looked_for_again_soon() {
    let mut site = watching(vec![update(1, 1)]);
    site.restart_agent();
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.run(20 * MINUTE);
    assert!(site.report().outcomes.is_empty(), "Windows may still take it back");
    let scans = site.scans();
    site.run(15 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
    assert_eq!(site.scans(), scans + 1, "one more scan, and not a day later");

    // The same if the scan began before the half hour was over and ended after it.
    let mut site = watching(vec![update(1, 1)]);
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.set(|machine| machine.hangs = true);
    site.restart_agent();
    site.run(35 * MINUTE);
    let number = site.see(|machine| *machine.started.last().expect("a scan"));
    site.set(|machine| machine.hangs = false);
    site.machine.end_scan(number);
    site.tick();
    assert!(site.report().outcomes.is_empty());
    site.run(5 * MINUTE);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
}

/// Several entries of one successor are one update, and have to agree (`WU-115`).
#[test]
fn wu_34_a_successor_whose_entries_disagree_proves_nothing() {
    let entry = |installed, restart| RawUpdate {
        supersedes: vec![update_id(1)],
        installed,
        restart_required: Some(restart),
        ..update(9, 1)
    };
    let (yes, no) = (Some(true), Some(false));
    for (entries, expected) in [
        (vec![entry(yes, false), entry(yes, false)], Some(OutcomeState::Superseded)),
        (vec![entry(yes, false), entry(yes, true)], Some(OutcomeState::RestartPending)),
        (vec![entry(yes, false), entry(no, false)], None),
        (vec![entry(None, false)], None),
    ] {
        let mut site = watching(vec![update(1, 1)]);
        offer(&site, found(2, &[], Vec::new()));
        installed(&site, found(2, &[], entries.clone()));
        site.run(24 * HOUR);
        let state = site.report().outcomes.first().map(|outcome| outcome.state);
        assert_eq!(state, expected, "{entries:x?}");
        if expected.is_none() {
            installed(&site, found(2, &[], vec![entry(yes, false)]));
            site.run(24 * HOUR);
            assert_eq!(site.states(), [(who(1, 1), OutcomeState::Superseded)], "it was still looked for");
        }
    }
}

#[test]
fn wu_34_another_source_that_does_not_have_an_update_does_not_end_the_search_for_it() {
    let mut site = watching(vec![update(1, 1)]);
    // A server of the company, which offers nothing.
    let plain_boot = site.see(|machine| machine.environment.clone());
    site.set(|machine| {
        machine.environment = RawEnvironment { boot: RawBoot::Absent, ..with_policy(&wsus_policy()) };
        machine.environment.services = Some(vec![service("3da21691-e39d-4da6-8a4b-b43877bcb1b7", true, true)]);
    });
    offer(&site, found(2, &[], Vec::new()));
    installed(&site, found(2, &[], Vec::new()));
    site.run(24 * HOUR);
    assert_eq!(site.report().source.kind, SourceKind::Wsus);
    // It was installed there in the end, and the machine is back at Windows Update.
    installed(&site, found(2, &[], vec![there(1, 1)]));
    site.set(|machine| machine.environment = plain_boot);
    site.run(24 * HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Verified)]);
}

// ---------------------------------------------------------------------------------------------------------
// What the second reader of the driver found
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_18_a_slot_whose_first_install_was_held_up_gets_another_scan() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.run(6 * HOUR);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.settle();
    assert_eq!(site.orders().len(), 1, "a scan for the window, and then the install");

    // The same, and a script runs from just after that scan on, for longer than the scan is good for.
    let mut site = Site::new(vec![downloaded(1)]);
    site.run(6 * HOUR);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    let scans = site.scans();
    while site.scans() == scans {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    site.script_runs = true;
    site.run(5 * HOUR);
    assert_eq!((site.scans(), site.orders().len()), (scans + 1, 0));
    site.script_runs = false;
    site.settle();
    assert!(site.scans() > scans + 1);
    assert_eq!(site.orders().len(), 1, "the rest of the window is not lost");
}

#[test]
fn q_126_a_pause_that_has_ended_no_longer_counts() {
    let mut site = Site::new(vec![downloaded(1)]);
    // An hour from the start, by the machine's own clock.
    site.set(|machine| machine.environment.pause = RawPause::Until("2026-12-21T17:00:00Z".to_owned()));
    let ends = 1_797_872_400_000;
    site.driver.clock.set_wall_ms(ends - HOUR);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.run(30 * MINUTE);
    assert_eq!((site.report().blocked, site.orders().len()), (Some(BlockedReason::Paused), 0));
    assert!(snapshot(&site.report()).incomplete.contains(&IncompleteReason::Paused));
    site.run(HOUR);
    assert_eq!(site.orders().len(), 1, "without waiting for the next scan");
}

#[test]
fn wu_34_a_restart_that_one_of_several_entries_needs_is_seen() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    let entry =
        |installed, waits| RawUpdate { installed: Some(installed), restart_required: Some(waits), ..downloaded(1) };
    site.set(|machine| {
        let mixed = found(2, &[], vec![entry(true, false), entry(false, true)]).expect("a search");
        machine.checks.insert(who(1, 1), mixed);
    });
    site.run(HOUR);
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
}

#[test]
fn wu_41_a_scan_that_timed_out_says_nothing_about_a_restart() {
    let mut site = Site::new(vec![downloaded(1)]);
    offer(&site, found(2, &[RESTART], vec![downloaded(1)]));
    site.permission = Some(allow(&[who(1, 1)], Some(48 * HOUR)));
    site.settle();
    assert_eq!(site.report().blocked, Some(BlockedReason::RestartFirst));
    site.set(|machine| machine.hangs = true);
    let scans = site.scans();
    while site.scans() == scans {
        site.run(HOUR);
    }
    site.run(2 * HOUR);
    let number = site.see(|machine| *machine.started.last().expect("a scan"));
    site.machine.end_scan(number);
    site.tick();
    assert_eq!(attempt(&site.report()).result, ScanResult::TimedOut);
    site.settle();
    assert_ne!(site.report().blocked, Some(BlockedReason::RestartFirst));
}

#[test]
fn wu_118_a_refusal_does_not_use_up_the_second_try_with_new_content() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8024_0009, false)]));
    site.settle();
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8024_6010, false)]));
    site.run(16 * MINUTE);
    site.set(|machine| machine.outcome = None);
    // The live update says that its content is gone, and is there again after the download.
    offer(&site, found(2, &[], vec![update(1, 1)]));
    site.settle();
    offer(&site, found(2, &[], vec![downloaded(1)]));
    site.run(HOUR);
    let installs = site.kinds().iter().filter(|kind| **kind == OperationKind::Install).count();
    assert_eq!(installs, 3, "{:?}", site.kinds());
}

#[test]
fn wu_33_a_download_has_no_outcome_before_it_has_ended() {
    let mut site = Site::new(vec![update(1, 1)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1)], None));
    site.settle();
    site.run(6 * HOUR + 20 * MINUTE);
    assert_eq!(site.report().control, PatchControl::Held(HeldReason::WuaStuck));
    assert!(site.report().outcomes.is_empty(), "nothing final is said of something that still runs");
    site.confirm();
    site.machine.end_work();
    site.tick();
    assert_eq!(site.states(), [(who(1, 1), OutcomeState::Downloaded)]);
}

#[test]
fn wu_41_what_was_read_minutes_ago_starts_no_install() {
    for (minutes, orders) in [(1, 1), (3, 0)] {
        let mut site = Site::new(vec![downloaded(1)]);
        site.permission = Some(allow(&[who(1, 1)], Some(24 * HOUR)));
        while site.see(|machine| machine.requests.is_empty()) {
            site.driver.clock.advance_both_ms(1);
            site.tick();
        }
        // The answer is there, and the agent sees it this much later.
        site.driver.clock.advance_both_ms(minutes * MINUTE);
        site.tick();
        assert_eq!(site.orders().len(), orders, "{minutes}");
    }
}

#[test]
fn wu_43_each_update_says_for_itself_whether_its_terms_were_accepted() {
    let open = |n| RawUpdate { licence_accepted: Some(false), ..update(n, 1) };
    let mut site = Site::new(vec![open(1), open(2)]);
    site.set(|machine| machine.work_hangs = true);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], None).accepting_licences());
    site.settle();
    let number = site.see(|machine| machine.orders[0].number);
    site.machine.push(PatchEvent::Worked(Box::new(RawWork {
        number,
        result: Err(RawFault::Licence(Some(0x8024_0023))),
        licences_accepted: vec![who(1, 1)],
        environment: plain(),
    })));
    site.tick();
    let accepted: Vec<_> =
        site.report().outcomes.iter().map(|outcome| (outcome.identity.clone(), outcome.licence_accepted)).collect();
    assert!(accepted.contains(&(who(1, 1), true)) && accepted.contains(&(who(2, 1), false)), "{accepted:?}");
}

// ---------------------------------------------------------------------------------------------------------
// Through the agent's loop
// ---------------------------------------------------------------------------------------------------------

fn server(seq: u64, frame: ServerFrame) -> ScriptedRecv {
    let framed = Framed { seq, re: None, frame };
    ScriptedRecv::Text(framed.encode(&EffectiveLimits::BUILT_IN).expect("a valid frame"))
}

/// A machine that offers one update to download and one to install, with a backend that would do both.
pub(super) fn willing() -> Loop {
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

/// Caches a verified enforcing `windows_update` policy with the given maintenance windows in `driver.storage`.
pub(super) fn cache_enforcing_policy_windows(
    driver: &mut SimulatedDriver,
    version: u64,
    windows: Vec<MaintenanceWindow>,
) {
    let device_id = Id::parse("00000001-0000-4000-8000-000000000411").expect("device id");
    let document = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        maintenance_windows: Some(ScalarOverride::unlocked(windows)),
        ..WindowsUpdatePolicyDocument::default()
    };
    let layers = vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, document)];
    let updates = WindowsUpdateInput { ring: DeviceRing::Canary, layers, decisions: Vec::new() };
    let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1), (WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
    let compiled = compile_families(
        &DefenderCompileInput::new(device_id.clone()),
        Some(&updates),
        &schemas,
        &DefenderBuiltins::v1(),
    )
    .expect("a document");
    let policy_set = compiled.to_policy_set(version);
    let max_bytes = usize::try_from(EffectiveLimits::BUILT_IN.policy_bytes).expect("usize");
    let verified = validate_policy_set(&policy_set, Some(&device_id), &schemas, max_bytes).expect("verified");
    driver.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    let (mut store, _) =
        AgentStore::open(&driver.storage, &schemas, SpoolLimits::default(), driver.rng()).expect("store");
    store.save_policy(&driver.storage, verified, driver.rng()).expect("saved");
}

/// Caches a verified enforcing `windows_update` policy with an always-open window in `driver.storage`.
pub(super) fn cache_enforcing_policy(driver: &mut SimulatedDriver, version: u64) {
    let always = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, 1_440).expect("always");
    cache_enforcing_policy_windows(driver, version, vec![always]);
}

/// Caches an enforcing `windows_update` policy and re-opens `agent` with it loaded.
pub(super) fn enforce_updates(agent: &mut Loop) {
    cache_enforcing_policy(&mut agent.driver, 1);
    let mut config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    config.patch.start_spread_ms = 0;
    agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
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
        PolicySet { version: 1, sha256: good_hash, document: Bytes(document.clone()), statement: None },
        PolicySet { version: 2, sha256: Sha256Hex::of(b"another"), document: Bytes(document.clone()), statement: None },
        PolicySet { version: 3, sha256: Sha256Hex::of(b"{"), document: Bytes(b"{".to_vec()), statement: None },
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
    // Whatever lies in the cache, an agent that starts without `windows_update` in its policy schemas allows itself nothing.
    for cache in [&b""[..], b"damaged", &document] {
        let mut agent = willing();
        agent.driver.storage.overwrite_raw("policy.cache", cache.to_vec());
        let config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
        agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
        agent.connect(&[PATCH_FEATURE], vec![wait(HOUR), wait(HOUR)]);
        assert_eq!(agent.machine.0.lock().expect("machine").requests.len(), 0);
    }
    assert_eq!(PatchPermission::from_policy(None), None);
}

#[test]
fn up_19_a_candidate_installs_no_windows_update_until_its_own_is_over() {
    use ownrmm_proto::update::Phase;
    for (phase, installs) in [(Phase::Probation, false), (Phase::Committed, false), (Phase::NoUpdate, true)] {
        let mut agent = willing();
        cache_enforcing_policy(&mut agent.driver, 1);
        *agent.driver.update_phase.lock().expect("a phase") = phase;
        let mut config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
        config.patch.start_spread_ms = 0;
        agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
        agent.connect(&[PATCH_FEATURE], vec![wait(1_000); 8]);
        assert_eq!(!agent.machine.0.lock().expect("machine").orders.is_empty(), installs, "{phase:?}");
    }
}

#[test]
fn up_12_no_windows_update_begins_while_a_candidate_is_asked() {
    use super::update::{enrolled as with_updater, offer, release, trusted};
    let mut agent = willing();
    agent.machine.0.lock().expect("machine").search = Some(found(2, &[], vec![downloaded(2)]));
    // `NOW_MS` is 00:40 UTC; opening the window at 00:41 lets the candidate start before the window opens.
    let later = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 41, 60).expect("window");
    cache_enforcing_policy_windows(&mut agent.driver, 1, vec![later]);
    agent.driver.updates = with_updater(45).updates;
    agent.driver.updates.as_mut().expect("an updater").prints = None;
    let mut config = AgentLoopConfig::new("agent.example", Version::new(1, 5, 0));
    config.release_keys = trusted(&[1]);
    config.patch.start_spread_ms = 0;
    agent.agent = AgentLoop::open(config, &agent.driver).expect("open agent");
    agent.transport.releases.push_back(Some(b"file".to_vec()));
    let now = NOW_MS + agent.driver.clock.now_ms();
    let ack = ServerFrame::HeartbeatAck(ownrmm_proto::channel::HeartbeatAck { server_time_ms: now });
    let ack = Framed { seq: 2, re: Some(1), frame: ack }.encode(&EffectiveLimits::BUILT_IN).expect("a frame");
    let script = vec![server(1, offer(1, &release(6, b"file"))), wait(1), ScriptedRecv::Text(ack), wait(1), wait(1)];
    agent.connect(&[PATCH_FEATURE, "update.v1"], script);
    assert!(agent.agent.updates().holds_work(), "the candidate has not answered yet");
    // `WU-79`, `WU-134`: no notice and no restart either.
    let runs = agent.agent.what_runs();
    assert!(runs.is_changing && runs.is_at_work && !runs.is_briefly_at_work);
    // Now the maintenance window opens and an update of Windows would install.
    agent.driver.clock.advance_both_ms(MINUTE);
    let begins = |agent: &mut Loop| {
        for _ in 0..8 {
            agent.agent.tick_patch(&mut agent.driver);
        }
        !agent.machine.0.lock().expect("machine").orders.is_empty()
    };
    assert!(!begins(&mut agent), "it waits for the agent's own update");
    // The candidate never answers. That is noticed on the next connection, and then it has its turn.
    agent.driver.clock.advance_both_ms(30_000);
    agent.connect(&[PATCH_FEATURE, "update.v1"], vec![wait(1); 8]);
    assert!(!agent.agent.updates().holds_work());
    assert!(begins(&mut agent));
}

#[test]
fn wu_39_an_install_and_a_script_never_overlap() {
    let mut agent = willing();
    enforce_updates(&mut agent);
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(2)]));
        machine.work_hangs = true;
    }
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
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.work_hangs = false;
    }
    let orders = agent.machine.0.lock().expect("machine").orders.len();
    for _ in 0..24 {
        agent.connect(&features, vec![wait(HOUR)]);
    }
    assert_eq!(agent.machine.0.lock().expect("machine").orders.len(), orders, "a script holds its place");
    let report = agent.agent.patch_engine().report().expect("a report").clone();
    assert_eq!(report.blocked, Some(BlockedReason::ScriptRunning));

    // The server is gone. Without it the script cannot start, and the update need not wait for it (`WU-57`).
    let start = agent.driver.clock.now_ms();
    let ordered = |agent: &Loop| agent.machine.0.lock().expect("machine").orders.len();
    while ordered(&agent) == orders {
        assert!(agent.driver.clock.now_ms() < start + 2 * HOUR, "it waits for ever");
        let _ = agent.agent.step(&mut agent.driver, &mut agent.transport);
    }
    assert!(agent.driver.clock.now_ms() >= start + 15 * MINUTE, "a short break changes nothing");
}

/// The agent ends in the middle of an install, with a script waiting. Its next process must not let the script start.
#[test]
fn wu_39_a_script_does_not_start_beside_an_install_that_outlived_the_agent() {
    let mut agent = willing();
    enforce_updates(&mut agent);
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
    enforce_updates(&mut agent);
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
    enforce_updates(&mut agent);
    {
        let mut machine = agent.machine.0.lock().expect("machine");
        machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
        machine.work_hangs = true;
    }
    let request_id = Id::parse("00000001-0000-4000-8000-000000000902").expect("an id");
    let mut script = vec![wait(1_000); 8];
    script.push(server(
        1,
        ServerFrame::AgentUninstall(AgentUninstall { request_id, requested_at_ms: NOW_MS, statement: None }),
    ));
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
    site.run(35 * MINUTE);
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

#[test]
fn wu_64_q_227_persistent_unreadable_scans_proceed_after_three_and_retry_at_1h_2h() {
    let readable = downloaded(1);
    let broken = RawUpdate { downloaded: None, ..downloaded(2) };
    let mut site = Site::new(vec![readable.clone(), broken.clone()]);
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], Some(HOUR)));

    // Scan 1: unreadable_only_scans becomes 1 -> stays RescanRequired, nothing installs, schedules 1h retry (`WU-18`).
    site.settle();
    assert_eq!(site.scans(), 1);
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    assert_eq!(snapshot(&site.report()).incomplete, [IncompleteReason::Unreadable]);
    assert_eq!(snapshot(&site.report()).last_complete, None);
    assert!(site.orders().is_empty(), "scan 1 must not allow installs");

    // Advance 90 minutes -> 1h (±10%) retry fires Scan 2 -> unreadable_only_scans becomes 2 -> still RescanRequired.
    site.run(90 * MINUTE);
    assert_eq!(site.scans(), 2, "WU-18: scan 1 must schedule a ~1h retry");
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    assert!(site.orders().is_empty(), "scan 2 must not allow installs");

    // Simulate process restart: `unreadable_only_scans = 2` persists in `patch_journal.cache`.
    site.engine = PatchEngine::open(&site.driver);
    site.settle();
    // Scan 3 (startup scan in new process) reaches 3 -> clears RescanRequired -> Idle -> installs `who(1, 1)`
    // immediately -> runs post-install verify scan (scan #4)!
    assert_eq!(site.scans(), 4);
    assert_eq!(site.engine.worker_state(), WorkerState::Idle);
    let report = site.report();
    let snap = snapshot(&report);
    assert_eq!(snap.incomplete, [IncompleteReason::Unreadable], "still reports incomplete: [unreadable]");
    assert_eq!(snap.last_complete, None, "must never advance last_complete");
    // Eligible readable update proceeds to install, while the unreadable update stays held (`WU-63` line 3).
    assert_eq!(site.orders(), vec![vec![who(1, 1)]]);
    assert_eq!(site.kinds(), [OperationKind::Install]);
    // Verify rapid retry stopped once count hit 3: advancing 5 hours does NOT trigger another retry scan
    // (only the post-install verify scan ran right after the install).
    let scans_after_install = site.scans();
    site.permission = None;
    site.run(5 * HOUR);
    assert_eq!(site.scans(), scans_after_install, "WU-18: rapid retries must stop at unreadable_only_scans == 3");

    // Verify operator `install_updates` (`WU-141`) also accepts the 3rd unreadable_only scan for eligible updates,
    // while refusing the unreadable update as `held`.
    let mut op_site = Site::new(vec![readable, broken]);
    let enforce_doc = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        ring_wait_days: BTreeMap::from([(DeviceRing::Standard, ScalarOverride::unlocked(0))]),
        ..WindowsUpdatePolicyDocument::default()
    };
    let (compiled, _) = compile_windows_update(
        &Id::from_bytes([1; 16]),
        &WindowsUpdateInput {
            ring: DeviceRing::Standard,
            layers: vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, enforce_doc)],
            decisions: Vec::new(),
        },
        FoldMode::EnforceLocks,
    )
    .expect("compile");
    let settings = UpdateSettings::of(Some(&compiled));
    for _ in 0..3 {
        op_site.engine.rescan();
        op_site.settle();
    }
    assert_eq!(op_site.engine.worker_state(), WorkerState::Idle);
    let req = InstallRequest {
        job_id: Id::from_bytes([0x55; 16]),
        updates: vec![who(1, 1), who(2, 1)],
        expires_ms: NOW_MS + HOUR,
        cancelled: false,
    };
    op_site.request = Some((req.clone(), settings));
    op_site.settle();
    let answers = op_site.engine.request_answers(&req).expect("answers");
    assert_eq!(answers.len(), 2);
    assert!(matches!(answers[0].end, ownrmm_proto::install::InstallEnd::Began(_)), "{:?}", answers[0]);
    assert_eq!(
        answers[1].end,
        ownrmm_proto::install::InstallEnd::NotTried { reason: "held".to_owned(), blocked: None }
    );
}

#[test]
fn wu_64_q_227_disqualifiers_restart_warning_late_completion_and_reset() {
    let readable = downloaded(1);
    let broken = RawUpdate { downloaded: None, ..downloaded(2) };

    // 1. Missing identity, search-truncated (> MAX_SEARCH_UPDATES), paused (before/after/unreadable),
    //    and zero readable updates NEVER qualify as `unreadable_only` — even after 4 scans.
    let cases: Vec<(&str, RawEnvironment, RawEnvironment, RawSearch)> = vec![
        (
            "missing_identity",
            RawEnvironment { boot: boot(1), ..plain() },
            RawEnvironment { boot: boot(1), ..plain() },
            RawSearch {
                code: 2,
                warnings: Some(vec![]),
                updates: vec![readable.clone(), broken.clone(), RawUpdate::default()],
                returned: 3,
            },
        ),
        (
            "search_truncated",
            RawEnvironment { boot: boot(1), ..plain() },
            RawEnvironment { boot: boot(1), ..plain() },
            RawSearch { code: 2, warnings: Some(vec![]), updates: vec![readable.clone(), broken.clone()], returned: 3 },
        ),
        (
            "paused_after",
            RawEnvironment { boot: boot(1), ..plain() },
            RawEnvironment { boot: boot(1), pause: RawPause::Until("2027-01-01T00:00:00Z".to_owned()), ..plain() },
            RawSearch { code: 2, warnings: Some(vec![]), updates: vec![readable.clone(), broken.clone()], returned: 2 },
        ),
        (
            "paused_unreadable",
            RawEnvironment { boot: boot(1), pause: RawPause::Unreadable, ..plain() },
            RawEnvironment { boot: boot(1), ..plain() },
            RawSearch { code: 2, warnings: Some(vec![]), updates: vec![readable.clone(), broken.clone()], returned: 2 },
        ),
        (
            "zero_readable",
            RawEnvironment { boot: boot(1), ..plain() },
            RawEnvironment { boot: boot(1), ..plain() },
            RawSearch { code: 2, warnings: Some(vec![]), updates: vec![broken.clone()], returned: 1 },
        ),
    ];
    for (name, before, after, search) in cases {
        let mut site = Site::new(vec![]);
        site.set(|machine| {
            machine.hangs = true;
            machine.environment = after.clone();
        });
        for _ in 0..4 {
            site.engine.rescan();
            site.tick();
            site.tick();
            let number = site.see(|machine| machine.started.last().copied()).expect("started");
            site.machine.push(PatchEvent::Scan(Box::new(RawScan {
                number,
                before: before.clone(),
                after: after.clone(),
                search: Ok(search.clone()),
                checks: Vec::new(),
                installed: None,
            })));
            site.settle();
        }
        assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired, "disqualifier {name} must never settle");
    }

    // 2. Report-level > 128 cut (returned == updates.len() == 135) DOES qualify as `unreadable_only`.
    let mut over_128: Vec<RawUpdate> = (1..=134).map(downloaded).collect();
    over_128.push(RawUpdate { downloaded: None, ..downloaded(135) });
    let mut site_cut = Site::new(over_128);
    for expected in [WorkerState::RescanRequired, WorkerState::RescanRequired, WorkerState::Idle] {
        site_cut.engine.rescan();
        site_cut.settle();
        assert_eq!(site_cut.engine.worker_state(), expected, "report-level 128-cut must still qualify");
    }
    assert!(snapshot(&site_cut.report()).incomplete.contains(&IncompleteReason::Cut));
    assert!(snapshot(&site_cut.report()).incomplete.contains(&IncompleteReason::Unreadable));

    // 3. `RestartWarning` (0x00240005): resets streak when < 3, preserves streak when == 3.
    let mut site = Site::new(vec![readable.clone(), broken.clone()]);
    for _ in 0..2 {
        site.engine.rescan();
        site.settle();
    }
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    // RestartWarning at count 2 resets to 0.
    site.set(|m| m.search = Some(found(2, &[RESTART], vec![readable.clone(), broken.clone()])));
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    // Now needs 3 full unreadable_only scans again (2 is not enough).
    site.set(|m| m.search = Some(found(2, &[], vec![readable.clone(), broken.clone()])));
    for _ in 0..2 {
        site.engine.rescan();
        site.settle();
        assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    }
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::Idle, "3rd scan after reset settles");
    // Now at count == 3: reopen into RescanRequired (as after reboot/restart) and run a RestartWarning scan:
    // it keeps RescanRequired / RestartFirst while preserving `unreadable_only_scans == 3` in the journal, so the
    // very next `unreadable_only` scan settles immediately to Idle!
    site.engine = PatchEngine::open(&site.driver);
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    site.permission = Some(allow(&[who(1, 1)], Some(HOUR)));
    site.set(|m| m.search = Some(found(2, &[RESTART], vec![readable.clone(), broken.clone()])));
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    assert_eq!(site.report().blocked, Some(BlockedReason::RestartFirst));
    site.permission = None;
    site.set(|m| m.search = Some(found(2, &[], vec![readable.clone(), broken.clone()])));
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::Idle, "preserved count 3 settles on next unreadable_only scan");

    // 4. Late completion (`limit_passed`) resets streak at timeout and NEVER increments or clears `rescan_required`.
    site.set(|m| m.hangs = true); // hang scan
    site.engine.rescan();
    site.settle();
    // Advance past scan timeout (`WU-27`: 1 hour).
    site.run(65 * MINUTE);
    assert_eq!(site.report().attempt.as_ref().map(|a| a.result), Some(ScanResult::TimedOut));
    // Now deliver late completion for that timed-out scan!
    let hung_num = site.see(|m| m.started.last().copied()).expect("hung scan");
    site.machine.push(PatchEvent::Scan(Box::new(RawScan {
        number: hung_num,
        before: RawEnvironment { boot: boot(1), ..plain() },
        after: RawEnvironment { boot: boot(1), ..plain() },
        search: found(2, &[], vec![readable.clone(), broken.clone()]),
        checks: Vec::new(),
        installed: None,
    })));
    site.set(|m| m.hangs = false);
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired, "late completion must never clear doubt");
    // Because timeout reset the streak to 0 and late completion did not increment it, 2 more scans still stay RescanRequired.
    site.set(|m| m.search = Some(found(2, &[], vec![readable.clone(), broken.clone()])));
    for _ in 0..2 {
        site.engine.rescan();
        site.settle();
        assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    }
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::Idle);

    // 5. Complete (`is_whole`) scan resets streak to 0, and `reset()` (re-enrollment) resets streak to 0.
    site.set(|m| m.search = Some(found(2, &[], vec![readable.clone()])));
    site.engine.rescan();
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::Idle);
    // Reopen into RescanRequired: if `is_whole` reset `unreadable_only_scans` to 0, 2 unreadable_only scans stay RescanRequired.
    site.engine = PatchEngine::open(&site.driver);
    site.set(|m| m.search = Some(found(2, &[], vec![readable.clone(), broken.clone()])));
    for _ in 0..2 {
        site.engine.rescan();
        site.settle();
        assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired);
    }
    site.engine.reset(&site.driver);
    site.settle();
    assert_eq!(site.engine.worker_state(), WorkerState::RescanRequired, "reset clears unreadable_only_scans to 0");
}

#[test]
fn wu_64_q_227_transitive_unreadable_hold_supersedes_unreadable_and_real_offer_counts() {
    const CRITICAL: &str = "e6cf1350-c01b-414d-a61f-263d14d133b4";
    const ROLLUPS: &str = "28bc880e-0592-4cbf-8f95-c79b17911d5f";
    const TOOLS: &str = "b4832bd8-e735-4761-8daf-37f882276dab";
    const UPGRADES: &str = "3689bdc8-b205-4af4-8d4a-a63924c5e9d5";

    let enforce_all = |site: &mut Site| {
        let mut classes = BTreeMap::new();
        for kind in [
            Classification::SecurityUpdates,
            Classification::CriticalUpdates,
            Classification::UpdateRollups,
            Classification::Updates,
            Classification::DefinitionUpdates,
            Classification::Tools,
        ] {
            classes.insert(kind, ScalarOverride::unlocked(ownrmm_proto::policy::Inclusion::Include));
        }
        let doc = WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
            ring_wait_days: BTreeMap::from([(DeviceRing::Standard, ScalarOverride::unlocked(0))]),
            classifications: classes,
            ..WindowsUpdatePolicyDocument::default()
        };
        let (compiled, _) = compile_windows_update(
            &Id::from_bytes([1; 16]),
            &WindowsUpdateInput {
                ring: DeviceRing::Standard,
                layers: vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, doc)],
                decisions: Vec::new(),
            },
            FoldMode::EnforceLocks,
        )
        .expect("compile");
        let now = site.driver.clock.now_ms();
        let local = site.driver.local_clock();
        let input = PolicyInput {
            family: Some((policy(), &compiled)),
            is_absent: false,
            is_candidate: false,
            has_policy: true,
            local: local.as_ref(),
            wall_ms: None,
            raised_settings: Vec::new(),
        };
        site.permission = site.engine.meet_policy(&site.driver, &site.estimator, &mut site.timing, &input, now);
    };
    let decision_of = |site: &Site, id: UpdateIdentity| {
        snapshot(&site.report()).updates.iter().find(|u| u.identity == id).expect("listed").decision
    };

    // 1. Transitive reachability across `raw.supersedes` (past MAX_SUPERSEDES=64!) + `WU-115` duplicate merge
    //    + same UpdateID other revision + `WU-63` lines 1-2 precedence (`beta` / `Upgrades` / `Unknown` stay Excluded).
    let mut long_supersedes: Vec<String> = (100..170).map(update_id).collect();
    long_supersedes.push(update_id(2)); // past index 64 (MAX_SUPERSEDES)!
    let u1_a = RawUpdate { supersedes: long_supersedes, ..downloaded(1) };
    let u1_b = RawUpdate { downloaded: None, ..downloaded(1) }; // duplicate entry (WU-115) makes (1,1) unreadable!
    let u1_rev2 = RawUpdate { revision: Some(2), ..downloaded(1) }; // other revision sharing UpdateID(1)
    let u2_mid = RawUpdate { supersedes: vec![update_id(3)], ..downloaded(2) }; // reached past MAX_SUPERSEDES
    let u3_old = downloaded(3); // transitively reached via u1 -> u2 -> u3
    let u4_clean = downloaded(4); // unrelated -> Eligible!
    let u5_beta = RawUpdate { beta: Some(true), downloaded: None, ..downloaded(5) }; // line 1 Excluded beats line 3 Held!
    let u6_upgrade = RawUpdate { category_ids: vec![UPGRADES.to_owned()], downloaded: None, ..downloaded(6) };
    let u7_unknown = RawUpdate { category_ids: vec![], downloaded: None, ..downloaded(7) }; // line 2 Excluded beats line 3 Held!

    let mut site = Site::new(vec![u1_a, u1_b, u1_rev2, u2_mid, u3_old, u4_clean, u5_beta, u6_upgrade, u7_unknown]);
    enforce_all(&mut site);
    site.settle();
    assert_eq!(decision_of(&site, who(1, 1)), PatchDecision::Held, "directly unreadable via WU-115 duplicate");
    assert_eq!(decision_of(&site, who(1, 2)), PatchDecision::Held, "other revision sharing UpdateID");
    assert_eq!(decision_of(&site, who(2, 1)), PatchDecision::Held, "superseded past MAX_SUPERSEDES=64");
    assert_eq!(decision_of(&site, who(3, 1)), PatchDecision::Held, "transitively superseded");
    assert_eq!(decision_of(&site, who(4, 1)), PatchDecision::Eligible, "unrelated readable update stays eligible");
    assert_eq!(decision_of(&site, who(5, 1)), PatchDecision::Excluded, "WU-63 line 1 beta beats line 3");
    assert_eq!(decision_of(&site, who(6, 1)), PatchDecision::Excluded, "WU-63 line 1 Upgrades beats line 3");
    assert_eq!(decision_of(&site, who(7, 1)), PatchDecision::Excluded, "WU-63 line 2 Unknown beats line 3");

    // 2. Pre-128-cut tainting: an unreadable optional update cut out of the 128-update report still holds its
    //    superseded non-optional predecessor kept in the report!
    let mut pre_cut: Vec<RawUpdate> = (1..=128).map(downloaded).collect();
    pre_cut.push(RawUpdate {
        browse_only: Some(true),
        downloaded: None,
        supersedes: vec![update_id(1)],
        ..downloaded(200)
    });
    let mut cut_site = Site::new(pre_cut);
    enforce_all(&mut cut_site);
    cut_site.settle();
    let cut_report = cut_site.report();
    let snap = snapshot(&cut_report);
    assert_eq!(snap.updates.len(), MAX_PATCH_UPDATES);
    assert!(snap.updates.iter().all(|u| u.identity != who(200, 1)), "optional unreadable update was cut");
    assert_eq!(decision_of(&cut_site, who(1, 1)), PatchDecision::Held, "predecessor kept in report is held");
    assert_eq!(decision_of(&cut_site, who(2, 1)), PatchDecision::Eligible, "other updates remain eligible");

    // 3. `supersedes_unreadable` fallback + Real-offer count check (`BUILD.md:322`):
    //    Realistic 5-update Windows Update offer:
    //    1: Defender Security Intelligence Update (DefinitionUpdates)
    //    2: .NET Framework Cumulative Update (UpdateRollups)
    //    3: 2026-12 Windows Cumulative Update (SecurityUpdates) -> unreadable
    //    4: 2026-11 Windows Cumulative Update (SecurityUpdates, superseded by #3)
    //    5: Malicious Software Removal Tool (Tools)
    let real_offer = |supersedes_unreadable: bool| {
        vec![
            RawUpdate {
                category_ids: vec![DEFINITIONS.to_owned()],
                title: "Security Intelligence Update for Microsoft Defender Antivirus".to_owned(),
                ..downloaded(1)
            },
            RawUpdate {
                category_ids: vec![ROLLUPS.to_owned()],
                title: "2026-12 Cumulative Update for .NET Framework".to_owned(),
                ..downloaded(2)
            },
            RawUpdate {
                category_ids: vec![SECURITY.to_owned()],
                title: "2026-12 Cumulative Update for Windows".to_owned(),
                downloaded: if supersedes_unreadable { Some(true) } else { None },
                supersedes: if supersedes_unreadable { Vec::new() } else { vec![update_id(4)] },
                supersedes_unreadable,
                ..downloaded(3)
            },
            RawUpdate {
                category_ids: vec![SECURITY.to_owned()],
                title: "2026-11 Cumulative Update for Windows".to_owned(),
                ..downloaded(4)
            },
            RawUpdate {
                category_ids: vec![TOOLS.to_owned()],
                title: "Windows Malicious Software Removal Tool".to_owned(),
                ..downloaded(5)
            },
        ]
    };

    // Case A: required property unreadable on #3 (knowing supersedes = [#4]) -> 3 of 5 eligible, 2 of 5 held.
    let mut real_a = Site::new(real_offer(false));
    enforce_all(&mut real_a);
    real_a.settle();
    let decisions_a: Vec<PatchDecision> = (1..=5).map(|n| decision_of(&real_a, who(n, 1))).collect();
    assert_eq!(
        decisions_a,
        vec![
            PatchDecision::Eligible, // #1 Defender
            PatchDecision::Eligible, // #2 .NET Rollup
            PatchDecision::Held,     // #3 2026-12 Cumulative (unreadable)
            PatchDecision::Held,     // #4 2026-11 Cumulative (superseded by #3)
            PatchDecision::Eligible, // #5 MSRT
        ]
    );
    let eligible_a = decisions_a.iter().filter(|d| **d == PatchDecision::Eligible).count();
    assert_eq!(eligible_a, 3, "3 of 5 remain eligible when supersession list is known");

    // Case B: `supersedes_unreadable = true` on #3 (SecurityUpdates -> quality group holds Rollups + SecurityUpdates)
    // -> 2 of 5 eligible (#1 Defender, #5 MSRT), 3 of 5 held (#2 .NET Rollup, #3, #4).
    let mut real_b = Site::new(real_offer(true));
    enforce_all(&mut real_b);
    real_b.settle();
    let decisions_b: Vec<PatchDecision> = (1..=5).map(|n| decision_of(&real_b, who(n, 1))).collect();
    assert_eq!(
        decisions_b,
        vec![
            PatchDecision::Eligible, // #1 Defender (DefinitionUpdates)
            PatchDecision::Held,     // #2 .NET Rollup (quality group)
            PatchDecision::Held,     // #3 2026-12 Cumulative (supersedes_unreadable)
            PatchDecision::Held,     // #4 2026-11 Cumulative (quality group)
            PatchDecision::Eligible, // #5 MSRT (Tools)
        ]
    );
    let eligible_b = decisions_b.iter().filter(|d| **d == PatchDecision::Eligible).count();
    assert_eq!(eligible_b, 2, "2 of 5 remain eligible when quality-group fallback applies");

    // Case C: `supersedes_unreadable` on an update with `Unknown` classification holds ALL other offered updates,
    // while the Unknown-classification update itself stays `Excluded` (WU-63 line 2).
    let mut real_c = Site::new(vec![
        RawUpdate { category_ids: vec![DEFINITIONS.to_owned()], ..downloaded(1) },
        RawUpdate { category_ids: vec![CRITICAL.to_owned()], ..downloaded(2) },
        RawUpdate { category_ids: vec![], supersedes_unreadable: true, ..downloaded(3) },
    ]);
    enforce_all(&mut real_c);
    real_c.settle();
    assert_eq!(decision_of(&real_c, who(1, 1)), PatchDecision::Held);
    assert_eq!(decision_of(&real_c, who(2, 1)), PatchDecision::Held);
    assert_eq!(decision_of(&real_c, who(3, 1)), PatchDecision::Excluded);
}
