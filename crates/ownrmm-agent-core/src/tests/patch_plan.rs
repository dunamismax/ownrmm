//! What the agent makes of the policy in force, moment by moment (`docs/spec/patching.md`, `WU-18`, `WU-50`, `WU-57`,
//! `WU-64` to `WU-71`, `WU-150`, `WU-151`; `docs/spec/protection-floor.md`, `PF-27`; `P3.2d1`).
//!
//! `NOW_MS` is Tuesday, 2026-12-22. The policy has a window on Sunday from two to five, local time.

use std::collections::BTreeSet;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use ownrmm_policy::{
    DecisionLayer, FoldMode, UpdateSettings, WindowsUpdateInput, WindowsUpdateLayer, compile_windows_update,
};
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::install::InstallEnd;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{
    ApprovalLimit, CompiledWindowsUpdateSettings, EnforcementMode, MaintenanceWindow, PolicyValue, RingApproval,
    ScalarOverride, UnknownPolicyValue, UpdateDecision, Weekday, WindowsUpdatePolicyDocument,
};

use super::patch::*;
use super::patch_work::*;
use crate::clock::{MonotonicClock, RandomSource, ServerTimeEstimator, WallClock};
use crate::os::{AgentDriver, LogEvent, StorageError};
use crate::patch::*;
use crate::sim::{FaultRule, SimulatedRandom, SimulatedZone, WriteFault};
use crate::store::{open_record, seal_record};

const DAY: u64 = 24 * HOUR;
/// Sunday, 2026-12-27, 00:00 UTC.
const SUNDAY: u64 = PATCH_TUESDAY + 19 * DAY;
const RECORD: usize = 2 * 1024 * 1024;

pub(super) fn window(day: Weekday, start: u16, length: u16) -> MaintenanceWindow {
    MaintenanceWindow::new([day], start, length).expect("a window")
}

pub(super) fn enforcing_document() -> WindowsUpdatePolicyDocument {
    WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window(Weekday::Sunday, 120, 180)])),
        ..WindowsUpdatePolicyDocument::default()
    }
}

pub(super) fn compiled(
    document: WindowsUpdatePolicyDocument,
    decisions: Vec<DecisionLayer>,
) -> CompiledWindowsUpdateSettings {
    let layers = vec![WindowsUpdateLayer::tenant(&Id::from_bytes([2; 16]), Id::from_bytes([3; 16]), 1, document)];
    let input = WindowsUpdateInput { ring: DeviceRing::Standard, layers, decisions };
    *compile_windows_update(&Id::from_bytes([1; 16]), &input, FoldMode::EnforceLocks).expect("compiles").0
}

fn sha(n: u8) -> Sha256Hex {
    Sha256Hex([n; 32])
}

/// A machine that follows a compiled policy, as the agent's loop does it.
pub(super) struct Pc {
    pub(super) site: Site,
    pub(super) policy: Option<(u8, CompiledWindowsUpdateSettings)>,
    /// A verified policy is there and does not speak of updates.
    pub(super) is_absent: bool,
    /// The program is still being tried.
    pub(super) is_candidate: bool,
    in_signed_mode: bool,
    /// Somebody made the policy. Otherwise it is what the server sends without one.
    pub(super) is_made: bool,
}

impl Pc {
    pub(super) fn new(updates: Vec<RawUpdate>) -> Self {
        let policy = Some((1, compiled(enforcing_document(), Vec::new())));
        Self {
            site: Site::new(updates),
            policy,
            is_absent: false,
            is_candidate: false,
            in_signed_mode: false,
            is_made: true,
        }
    }

    /// The next policy.
    pub(super) fn take(&mut self, document: WindowsUpdatePolicyDocument, decisions: Vec<DecisionLayer>) {
        let next = self.policy.as_ref().map_or(1, |(n, _)| n.wrapping_add(1));
        self.policy = Some((next, compiled(document, decisions)));
    }

    pub(super) fn tick(&mut self) {
        let site = &mut self.site;
        let now = site.driver.clock.now_ms();
        let own = site.timing;
        let local = site.driver.local_clock();
        let input = PolicyInput {
            family: self.policy.as_ref().map(|(n, settings)| (sha(*n), settings)),
            is_absent: self.is_absent,
            is_candidate: self.is_candidate,
            has_policy: self.is_made,
            local: local.as_ref(),
            wall_ms: self.in_signed_mode.then(|| site.driver.clock.unix_ms()),
            raised_settings: Vec::new(),
        };
        site.permission = site.engine.meet_policy(&site.driver, &site.estimator, &mut site.timing, &input, now);
        site.tick();
        site.timing = own;
    }

    /// Passes time in steps of a minute, and gives it a few seconds to do something every five.
    fn run(&mut self, ms: u64) {
        for minute in 0..ms / MINUTE {
            if minute % 5 == 0 {
                for _ in 0..12 {
                    self.site.driver.clock.advance_both_ms(5_000);
                    self.tick();
                }
            } else {
                self.site.driver.clock.advance_both_ms(MINUTE);
                self.tick();
            }
        }
    }

    /// Runs until this moment.
    fn until(&mut self, at_ms: u64) {
        self.run(at_ms - self.site.driver.clock.unix_ms());
    }

    fn installed(&self) -> Vec<UpdateIdentity> {
        let orders = self.site.orders().into_iter().zip(self.site.kinds());
        orders.filter(|(_, kind)| *kind == OperationKind::Install).flat_map(|(updates, _)| updates).collect()
    }

    fn decision(&self, n: u32) -> (PatchDecision, Option<u64>) {
        let report = self.site.report();
        let row = snapshot(&report).updates.iter().find(|row| row.identity == who(n, 1)).expect("on offer");
        (row.decision, row.eligible_at_ms)
    }

    /// The agent's process ends, and the next one has no connection yet.
    pub(super) fn restart_offline(&mut self) {
        self.site.restart_agent();
        self.site.estimator = ServerTimeEstimator::new();
    }

    pub(super) fn connect(&mut self) {
        let (wall, now) = (self.site.driver.clock.unix_ms(), self.site.driver.clock.now_ms());
        self.site.estimator.on_welcome(wall, now, true).expect("a time");
    }

    /// What an operator who asks for this one by name is told within ten minutes (`WU-141`).
    fn ask(&mut self, n: u32) -> String {
        let (_, settings) = self.policy.as_ref().expect("a policy");
        let expires_ms = self.site.driver.clock.unix_ms() + HOUR;
        let mut job_id = [0; 16];
        job_id[..8].copy_from_slice(&expires_ms.to_be_bytes());
        let job_id = Id::from_bytes(job_id);
        let request = InstallRequest { job_id, updates: vec![who(n, 1)], expires_ms, cancelled: false };
        self.site.request = Some((request.clone(), UpdateSettings::of(Some(settings))));
        self.run(10 * MINUTE);
        self.site.request = None;
        match self.site.engine.request_answers(&request).expect("an answer").remove(0).end {
            InstallEnd::Began(_) => "began".to_owned(),
            InstallEnd::NotTried { reason, .. } => reason,
        }
    }

    fn journal(&self) -> String {
        let raw = self.site.driver.storage.raw_file(PATCH_JOURNAL_PATH).expect("a journal");
        String::from_utf8(open_record("patch_journal.v1", &raw, RECORD, RECORD).expect("intact")).expect("text")
    }
}

fn between(start_ms: u64, end_ms: u64) -> Option<PatchWindow> {
    Some(PatchWindow { start_ms, end_ms })
}

fn approve(n: u32, decision: u8) -> DecisionLayer {
    tenant_decides(n, UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1)), decision)
}

#[test]
fn wu_150_the_agent_acts_on_the_policy_and_the_report_says_what_it_makes_of_it() {
    // The second was released yesterday and waits for its ring until Monday.
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { changed_ms: Some(NOW_MS - DAY), ..downloaded(2) }]);
    pc.run(HOUR);
    let report = pc.site.report();
    assert_eq!((report.policy_sha256, report.control), (Some(sha(1)), PatchControl::Enforce));
    assert_eq!(pc.decision(1), (PatchDecision::Eligible, None));
    assert_eq!(pc.decision(2), (PatchDecision::Waiting, Some(NOW_MS + 6 * DAY)));
    assert_eq!(report.next_window, between(SUNDAY + 2 * HOUR, SUNDAY + 5 * HOUR));
    assert_eq!((report.missed_window, report.blocked), (None, Some(BlockedReason::NoWindow)));
    pc.until(SUNDAY + 2 * HOUR - 5 * MINUTE);
    assert_eq!(pc.installed(), [], "nothing before the window");
    pc.until(SUNDAY + 3 * HOUR);
    assert_eq!(pc.installed(), [who(1, 1)]);
    // The wait of the second is over on Monday. The report says so without a scan.
    pc.until(NOW_MS + 6 * DAY + HOUR);
    assert_eq!(pc.decision(2), (PatchDecision::Eligible, None));
    assert_eq!(pc.site.report().next_window, between(SUNDAY + 7 * DAY + 2 * HOUR, SUNDAY + 7 * DAY + 5 * HOUR));
    pc.until(SUNDAY + 7 * DAY + 3 * HOUR);
    assert!(pc.installed().contains(&who(2, 1)));
    assert!(pc.site.report().validate().is_ok());
}

#[test]
fn wu_4_a_policy_that_observes_installs_nothing_whatever_else_it_says() {
    let document = |mode| WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(mode)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![
            MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, 1_440).expect("always"),
        ])),
        ..WindowsUpdatePolicyDocument::default()
    };
    let mut pc = Pc::new(vec![downloaded(1), update(2, 1)]);
    pc.take(document(EnforcementMode::Observe), vec![approve(1, 7)]);
    pc.run(9 * DAY);
    let report = pc.site.report();
    assert_eq!((report.control, report.blocked), (PatchControl::Observe, None));
    assert_eq!(report.policy_sha256, Some(sha(2)), "the server can explain the decisions with it");
    assert_eq!(pc.decision(1).0, PatchDecision::Eligible);
    assert_eq!((report.next_window, report.missed_window), (None, None));
    assert_eq!(pc.site.see(|machine| machine.requests.len()), 0, "it does not even prepare anything");

    // It enforces, and changes its mind while Windows is being asked: right before the order.
    for change in [Some(EnforcementMode::Observe), None] {
        let mut pc = Pc::new(vec![downloaded(1)]);
        pc.take(document(EnforcementMode::Enforce), vec![approve(1, 7)]);
        let mut left = 100_000;
        while pc.site.see(|machine| machine.requests.is_empty()) {
            pc.site.driver.clock.advance_both_ms(1);
            pc.tick();
            left -= 1;
            assert!(left > 0, "it never asks");
        }
        match change {
            Some(mode) => pc.take(document(mode), vec![approve(1, 7)]),
            None => pc.policy = None,
        }
        pc.run(DAY);
        assert_eq!((pc.site.orders().len(), pc.site.see(|machine| machine.stood_down.len())), (0, 1));
        assert_eq!(pc.site.report().control, PatchControl::Observe);
    }
}

#[test]
fn wu_150_what_changes_with_time_alone_is_in_the_report_within_a_minute_and_without_a_scan() {
    // A policy that observes: nothing could be installed, and still the wait ends on Monday.
    let waits = || vec![RawUpdate { changed_ms: Some(NOW_MS - DAY), ..downloaded(2) }];
    let mut pc = Pc::new(waits());
    pc.take(
        WindowsUpdatePolicyDocument {
            enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
            ..enforcing_document()
        },
        Vec::new(),
    );
    pc.until(NOW_MS + 6 * DAY - 2 * MINUTE);
    assert_eq!(pc.decision(2), (PatchDecision::Waiting, Some(NOW_MS + 6 * DAY)));
    let scans = pc.site.scans();
    pc.until(NOW_MS + 6 * DAY + MINUTE);
    assert_eq!((pc.decision(2), pc.site.scans()), ((PatchDecision::Eligible, None), scans));

    // The end of a window, on a machine to which nothing is offered. Then nothing changes for a while.
    let mut pc = Pc::new(Vec::new());
    pc.until(SUNDAY + 5 * HOUR - 2 * MINUTE);
    assert_eq!(pc.site.report().next_window, between(SUNDAY + 2 * HOUR, SUNDAY + 5 * HOUR), "the one that is open");
    let scans = pc.site.scans();
    pc.until(SUNDAY + 5 * HOUR + MINUTE);
    let next = between(SUNDAY + 7 * DAY + 2 * HOUR, SUNDAY + 7 * DAY + 5 * HOUR);
    assert_eq!((pc.site.report().next_window, pc.site.scans()), (next, scans));
    let sequence = pc.site.report().sequence;
    let is_written = Arc::new(AtomicBool::new(false));
    for path in [PATCH_JOURNAL_PATH, PATCH_STATE_PATH] {
        let is_written = Arc::clone(&is_written);
        pc.site.driver.storage.on_commit_once(path, move || is_written.store(true, Ordering::Relaxed));
    }
    pc.run(HOUR);
    assert_eq!((pc.site.report().sequence, pc.site.scans()), (sequence, scans), "no report without news");
    assert!(!is_written.load(Ordering::Relaxed), "and nothing is written");
}

#[test]
fn wu_57_offline_the_cached_policy_goes_on_and_a_restart_without_the_time_starts_nothing() {
    // It was connected once and never again: it installs what its policy lets it, in its window.
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { changed_ms: Some(NOW_MS - DAY), ..downloaded(2) }]);
    pc.until(SUNDAY + 5 * HOUR);
    assert_eq!(pc.installed(), [who(1, 1)]);

    // The same, but the agent starts anew without a connection. Its limits stay, and nothing begins.
    let mut pc = Pc::new(vec![downloaded(1), update(2, 1), downloaded(3)]);
    pc.take(enforcing_document(), vec![tenant_decides(3, UpdateDecision::Hold, 7)]);
    pc.run(HOUR);
    let before = pc.site.see(|machine| machine.requests.len());
    pc.restart_offline();
    pc.until(SUNDAY + 5 * HOUR);
    assert_eq!(pc.site.see(|machine| machine.requests.len()), before, "no download and no install");
    let report = pc.site.report();
    assert_eq!((report.control, report.next_window), (PatchControl::Enforce, None));
    assert_eq!(pc.decision(3).0, PatchDecision::Held);
    assert_eq!(pc.decision(1).0, PatchDecision::Waiting, "nobody knows whether its wait is over");
    // The window that passed is not made up for when the time is back.
    pc.connect();
    pc.until(SUNDAY + 2 * DAY);
    assert_eq!(pc.installed(), []);
    assert_eq!(pc.site.report().missed_window, between(SUNDAY + 2 * HOUR, SUNDAY + 5 * HOUR));
    pc.until(SUNDAY + 7 * DAY + 3 * HOUR);
    assert!(pc.installed().contains(&who(1, 1)) && !pc.installed().contains(&who(3, 1)));
}

#[test]
fn wu_46_the_end_of_a_window_and_a_new_policy_leave_a_running_install_alone() {
    let mut pc = Pc::new(vec![downloaded(1), downloaded(2)]);
    pc.site.set(|machine| machine.work_hangs = true);
    // A script holds the machine until four o'clock.
    pc.site.script_runs = true;
    pc.until(SUNDAY + 4 * HOUR);
    pc.site.script_runs = false;
    pc.run(5 * MINUTE);
    assert_eq!(pc.installed(), [who(1, 1)]);
    pc.take(enforcing_document(), vec![tenant_decides(1, UpdateDecision::Decline, 9)]);
    pc.until(SUNDAY + 6 * HOUR);
    assert_eq!(pc.site.see(|machine| machine.aborted.len()), 0, "the window has been over for an hour");
    pc.site.machine.end_work();
    pc.run(DAY);
    assert_eq!(pc.site.see(|machine| machine.aborted.len()), 0);
    assert_eq!(pc.installed().len(), 1, "nothing follows it outside the window");
}

#[test]
fn wu_69_a_machine_that_travels_has_each_window_once_also_through_a_restart_of_the_agent() {
    for restarts in [false, true] {
        let mut pc = Pc::new(vec![downloaded(1), downloaded(2)]);
        pc.site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
        pc.until(SUNDAY + 5 * HOUR);
        assert_eq!(pc.installed().len(), 2);
        // Three hours to the west it is two o'clock on Sunday once more.
        pc.site.driver.zone = SimulatedZone(vec![(0, -180)]);
        if restarts {
            pc.restart_offline();
            pc.connect();
        }
        pc.until(SUNDAY + 9 * HOUR);
        assert_eq!(pc.installed().len(), 2, "restarts: {restarts}");
        assert_eq!(
            pc.site.report().next_window,
            between(SUNDAY + 7 * DAY + 5 * HOUR, SUNDAY + 7 * DAY + 8 * HOUR),
            "the same date and time is not the next window either"
        );
        // The next Sunday is another one.
        pc.until(SUNDAY + 7 * DAY + 6 * HOUR);
        assert_eq!(pc.installed().len(), 4);
    }
    // One whose zone cannot be read has no window.
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.site.driver.zone = SimulatedZone(Vec::new());
    assert_eq!(pc.site.driver.local_clock().offset_minutes(NOW_MS), None);
    pc.until(SUNDAY + 6 * HOUR);
    assert_eq!((pc.installed(), pc.site.report().next_window), (vec![], None));
}

/// The machine sleeps through its window on Sunday.
fn asleep(pc: &mut Pc) {
    pc.until(SUNDAY + HOUR);
    pc.site.driver.clock.advance_both_ms(5 * HOUR);
    pc.run(HOUR);
}

#[test]
fn wu_70_a_missed_window_is_reported_until_another_policy_says_otherwise() {
    let slot = between(SUNDAY + 2 * HOUR, SUNDAY + 5 * HOUR);
    let mut pc = Pc::new(vec![downloaded(1)]);
    asleep(&mut pc);
    assert_eq!((pc.installed(), pc.site.report().missed_window), (vec![], slot));
    // It stays in the report through a restart, also before the time is known, and until the policy has no window.
    pc.restart_offline();
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, slot);
    pc.connect();
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, slot);
    // The same start with another length is another window, which nobody has missed yet.
    let longer = ScalarOverride::unlocked(vec![window(Weekday::Sunday, 120, 181)]);
    let document = WindowsUpdatePolicyDocument { maintenance_windows: Some(longer), ..enforcing_document() };
    let before = pc.policy.clone();
    pc.take(document, Vec::new());
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, None);
    pc.policy = before;
    pc.take(WindowsUpdatePolicyDocument { maintenance_windows: None, ..enforcing_document() }, Vec::new());
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, None);
}

#[test]
fn wu_70_a_clock_or_a_zone_that_was_wrong_for_a_while_hides_no_missed_window() {
    // For an hour the server says that it is 200 days later.
    let mut pc = Pc::new(vec![downloaded(1)]);
    let (wall, now) = (pc.site.driver.clock.unix_ms(), pc.site.driver.clock.now_ms());
    pc.site.estimator = ServerTimeEstimator::new();
    pc.site.estimator.on_welcome(wall + 200 * DAY, now, true).expect("a time");
    pc.run(HOUR);
    pc.restart_offline();
    pc.connect();
    asleep(&mut pc);
    let slot = between(SUNDAY + 2 * HOUR, SUNDAY + 5 * HOUR);
    assert_eq!(pc.site.report().missed_window, slot);
    // The zone cannot be read. What was missed stays in the report.
    pc.site.driver.zone = SimulatedZone(Vec::new());
    pc.run(HOUR);
    assert_eq!((pc.site.report().missed_window, pc.site.report().next_window), (slot, None));
}

#[test]
fn wu_70_no_window_was_missed_in_which_nothing_could_have_been_installed() {
    // An update that is approved only afterwards.
    let manual = WindowsUpdatePolicyDocument {
        ring_approval: [(DeviceRing::Standard, ScalarOverride::unlocked(RingApproval::Manual))].into(),
        ..enforcing_document()
    };
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.take(manual.clone(), Vec::new());
    asleep(&mut pc);
    pc.take(manual, vec![approve(1, 7)]);
    pc.run(HOUR);
    assert_eq!((pc.decision(1).0, pc.site.report().missed_window), (PatchDecision::Eligible, None));

    // A window that is set only afterwards.
    let monday = ScalarOverride::unlocked(vec![window(Weekday::Monday, 120, 180)]);
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.take(WindowsUpdatePolicyDocument { maintenance_windows: Some(monday), ..enforcing_document() }, Vec::new());
    pc.until(SUNDAY + 12 * HOUR);
    pc.take(enforcing_document(), Vec::new());
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, None);

    // An install began in it, whatever came of it. The server has its outcome, and the agent has started anew.
    let mut pc = Pc::new(vec![downloaded(1), downloaded(2)]);
    pc.site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    pc.until(SUNDAY + 6 * HOUR);
    pc.site.confirm();
    pc.restart_offline();
    pc.connect();
    pc.run(HOUR);
    assert_eq!((pc.installed().len(), pc.site.report().missed_window), (2, None));

    // Two windows are open at that moment, and both were used.
    let windows = vec![window(Weekday::Sunday, 120, 180), window(Weekday::Sunday, 180, 140)];
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.take(
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(windows)),
            ..enforcing_document()
        },
        Vec::new(),
    );
    pc.site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]));
    pc.site.script_runs = true;
    pc.until(SUNDAY + 3 * HOUR + 30 * MINUTE);
    pc.site.script_runs = false;
    pc.until(SUNDAY + 7 * HOUR);
    assert_eq!((pc.installed().len(), pc.site.report().missed_window), (1, None));

    // An update that needs a person: nobody accepted its licence terms.
    let mut pc = Pc::new(vec![RawUpdate { licence_accepted: Some(false), ..downloaded(1) }]);
    asleep(&mut pc);
    assert_eq!(pc.site.report().missed_window, None);

    // An update that waits for its restart could not have been installed again.
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    pc.until(SUNDAY + 6 * HOUR);
    assert_eq!(pc.site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
    pc.until(SUNDAY + 7 * DAY + HOUR);
    pc.site.driver.clock.advance_both_ms(5 * HOUR);
    pc.run(HOUR);
    assert_eq!(pc.site.report().missed_window, None);
}

#[test]
fn wu_64_a_hold_that_is_lifted_ends_and_what_could_not_be_read_stays_held() {
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { beta: None, ..downloaded(2) }]);
    pc.take(enforcing_document(), vec![tenant_decides(1, UpdateDecision::Hold, 7)]);
    pc.run(HOUR);
    let scans = pc.site.scans();
    let both = |pc: &Pc| (pc.decision(1).0, pc.decision(2).0);
    assert_eq!(both(&pc), (PatchDecision::Held, PatchDecision::Held));
    // No scan in between, and another process.
    pc.restart_offline();
    pc.connect();
    pc.site.timing.start_spread_ms = 10 * HOUR;
    pc.take(enforcing_document(), vec![approve(1, 8), approve(2, 9)]);
    pc.tick();
    assert_eq!(pc.site.scans(), scans);
    assert_eq!(both(&pc), (PatchDecision::Eligible, PatchDecision::Held));

    // The mark belongs to the list of the report. A partial scan that does not replace the list does not replace it either.
    let mut other = Pc::new(vec![downloaded(1)]);
    other.run(HOUR);
    let partial = found(3, &[DEAD_SERVER], vec![RawUpdate { beta: None, ..downloaded(1) }]);
    other.site.set(|machine| machine.search = Some(partial));
    let scans = other.site.scans();
    other.run(DAY);
    assert!(other.site.scans() > scans);
    assert_eq!(other.decision(1).0, PatchDecision::Eligible);

    // A record from an agent that did not know the mark: whatever it held could not be read.
    let raw = pc.site.driver.storage.raw_file(PATCH_STATE_PATH).expect("a record");
    let raw = open_record("patch_state.v1", &raw, RECORD, RECORD).expect("intact");
    let Value::Object(mut members) = json::parse(&raw, RECORD).expect("json") else { panic!("an object") };
    assert!(members.remove("unreadable").is_some());
    let old = seal_record("patch_state.v1", &json::to_canonical(&Value::Object(members)), RECORD).expect("sealed");
    pc.site.driver.storage.overwrite_raw(PATCH_STATE_PATH, old);
    pc.restart_offline();
    pc.connect();
    pc.tick();
    assert_eq!(both(&pc), (PatchDecision::Eligible, PatchDecision::Held));
}

#[test]
fn wu_50_one_that_waits_for_its_restart_already_stands_for_what_it_replaces() {
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { supersedes: vec![update_id(1)], ..downloaded(2) }]);
    pc.site.set(|machine| {
        machine.outcome = operation(2, true, vec![item(2, 0, true)]);
        machine.work_hangs = true;
    });
    pc.until(SUNDAY + 2 * HOUR + 5 * MINUTE);
    assert_eq!(pc.installed(), [who(2, 1)]);
    // On Windows 10 it may be gone from the offer until then.
    pc.site.set(|machine| {
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.work_hangs = false;
    });
    pc.site.machine.end_work();
    pc.until(SUNDAY + 4 * HOUR + 50 * MINUTE);
    assert_eq!((pc.decision(1).0, pc.installed().len()), (PatchDecision::Superseded, 1));
}

#[test]
fn wu_141_what_a_request_may_not_install_is_what_the_agent_remembers() {
    // The second is there already and replaces the first, says a search from before. Only the first is on offer now.
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { supersedes: vec![update_id(1)], ..downloaded(2) }]);
    pc.run(HOUR);
    pc.site.set(|machine| {
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.installed =
            Some(RawSearch { updates: vec![RawUpdate { installed: Some(true), ..downloaded(2) }], ..empty() });
    });
    pc.run(DAY);
    pc.site.confirm();
    assert!(pc.journal().contains("\"verified\""));
    assert_eq!(pc.decision(1).0, PatchDecision::Superseded, "somebody else installed the second");
    assert_eq!((pc.ask(1), pc.installed()), ("superseded".to_owned(), vec![]));

    // A hold of the policy counts as long as the policy says it, whatever the report said at the scan.
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.take(enforcing_document(), vec![tenant_decides(1, UpdateDecision::Hold, 7)]);
    pc.run(HOUR);
    assert_eq!((pc.ask(1), pc.installed()), ("held".to_owned(), vec![]));
    pc.take(enforcing_document(), Vec::new());
    assert_eq!((pc.ask(1), pc.installed()), ("began".to_owned(), vec![who(1, 1)]));
}

fn empty() -> RawSearch {
    RawSearch { code: 2, warnings: Some(Vec::new()), updates: Vec::new(), returned: 0 }
}

#[test]
fn wu_50_what_replaces_what_and_what_was_verified_is_remembered() {
    let replacing = |n: u32, older: u32| RawUpdate { supersedes: vec![update_id(older)], ..downloaded(n) };
    // The third replaces the second, which replaces the first.
    let mut pc = Pc::new(vec![downloaded(1), replacing(2, 1)]);
    pc.take(enforcing_document(), vec![tenant_decides(2, UpdateDecision::Hold, 7)]);
    pc.run(HOUR);
    assert_eq!(pc.decision(1).0, PatchDecision::Eligible, "a held one stands for nothing");
    pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), replacing(3, 2)])));
    pc.run(DAY);
    assert_eq!(pc.decision(1).0, PatchDecision::Superseded, "through one that is no longer offered");

    // The third is installed and verified, and the server has that. Only the first is offered.
    pc.until(SUNDAY + HOUR);
    pc.site.set(|machine| {
        let there = RawUpdate { installed: Some(true), ..downloaded(3) };
        machine
            .checks
            .insert(who(3, 1), RawSearch { code: 2, warnings: Some(Vec::new()), updates: vec![there], returned: 1 });
    });
    pc.site.set(|machine| machine.work_hangs = true);
    pc.until(SUNDAY + 2 * HOUR + 10 * MINUTE);
    assert_eq!(pc.installed(), [who(3, 1)]);
    pc.site.set(|machine| {
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.work_hangs = false;
    });
    pc.site.machine.end_work();
    pc.until(SUNDAY + 5 * HOUR);
    pc.site.confirm();
    assert_eq!(pc.installed(), [who(3, 1)]);
    assert_eq!(pc.decision(1).0, PatchDecision::Superseded);
    pc.restart_offline();
    pc.connect();
    pc.until(SUNDAY + 7 * DAY + 5 * HOUR);
    assert_eq!((pc.installed(), pc.decision(1).0), (vec![who(3, 1)], PatchDecision::Superseded));

    // Somebody pauses updates, and for two days nothing is on offer. Then the first is back, and still replaced.
    pc.site.set(|machine| machine.search = Some(found(2, &[], Vec::new())));
    pc.run(2 * DAY);
    pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1)])));
    pc.until(SUNDAY + 14 * DAY + 5 * HOUR);
    assert_eq!((pc.installed(), pc.decision(1).0), (vec![who(3, 1)], PatchDecision::Superseded));

    // Somebody removes the third. It is offered again, and then withdrawn: it stands for nothing any more.
    let hold = || vec![tenant_decides(2, UpdateDecision::Hold, 7), tenant_decides(3, UpdateDecision::Hold, 8)];
    pc.take(enforcing_document(), hold());
    pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), replacing(3, 2)])));
    pc.run(DAY);
    pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1)])));
    pc.until(SUNDAY + 21 * DAY + 5 * HOUR);
    assert_eq!(pc.installed(), [who(3, 1), who(1, 1)]);
}

#[test]
fn wu_50_one_that_was_removed_and_is_no_longer_offered_keeps_nothing_away() {
    let there = |n: u32| RawUpdate { installed: Some(true), ..downloaded(n) };
    let installed = |updates: Vec<RawUpdate>| found(2, &[], updates).expect("a search");
    // The second replaces the first, and somebody installs it.
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { supersedes: vec![update_id(1)], ..downloaded(2) }]);
    pc.run(HOUR);
    pc.site.set(|machine| {
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.installed = Some(installed(vec![there(2)]));
    });
    pc.run(DAY);
    assert_eq!(pc.decision(1).0, PatchDecision::Superseded);
    // As long as it is among what is installed, or nobody can say, it stays so.
    for list in [Some(installed(vec![there(2)])), None, Some(RawSearch { code: 3, ..installed(vec![there(9)]) })] {
        pc.site.set(|machine| machine.installed = list);
        pc.run(5 * DAY);
        assert_eq!((pc.decision(1).0, pc.installed()), (PatchDecision::Superseded, vec![]));
    }
    // Windows may still be busy with the last boot, and does not show it yet.
    pc.site.set(|machine| machine.installed = Some(installed(vec![there(9)])));
    pc.restart_offline();
    pc.connect();
    let scans = pc.site.scans();
    pc.run(10 * MINUTE);
    assert!(pc.site.scans() > scans);
    pc.site.set(|machine| machine.installed = Some(installed(vec![there(2)])));
    pc.run(2 * DAY);
    assert_eq!(pc.decision(1).0, PatchDecision::Superseded);
    // Somebody removes it, and nobody offers it any more. The first is needed again.
    pc.site.set(|machine| machine.installed = Some(installed(vec![there(9)])));
    pc.run(2 * DAY);
    assert_eq!(pc.decision(1).0, PatchDecision::Eligible);
}

#[test]
fn wu_151_on_battery_and_on_a_metered_connection_the_report_does_not_change_all_the_time() {
    let always = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, 1_440).expect("always");
    let mut pc = Pc::new(vec![update(1, 1), downloaded(2)]);
    pc.take(
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(vec![always])),
            ..enforcing_document()
        },
        Vec::new(),
    );
    pc.site.set(|machine| (machine.machine.on_battery, machine.machine.metered) = (true, Some(true)));
    pc.run(HOUR);
    let sequence = pc.site.report().sequence;
    pc.run(10 * HOUR);
    assert_eq!(pc.site.report().blocked, Some(BlockedReason::OnBattery));
    let reports = pc.site.report().sequence - sequence;
    assert!(reports <= 2, "{reports} reports in ten hours");
}

#[test]
fn wu_150_whatever_the_journal_could_not_take_is_written_when_there_is_room() {
    // The second also replaces one that this machine was never offered.
    let second = RawUpdate { supersedes: vec![update_id(1), update_id(9)], ..downloaded(2) };
    let mut pc = Pc::new(vec![downloaded(1), second]);
    pc.policy = None;
    let full = WriteFault::CreateTemp(StorageError::NoSpace);
    pc.site.driver.storage.inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, full));
    pc.run(HOUR);
    assert_eq!(pc.site.driver.storage.raw_file(PATCH_JOURNAL_PATH), None);
    pc.site.driver.storage.clear_faults();
    pc.run(5 * MINUTE);
    assert!(pc.journal().contains("\"replaces\""), "{}", pc.journal());
    assert!(!pc.journal().contains(&update_id(9).to_ascii_lowercase()));
}

#[test]
fn pf_27_in_the_mode_a_server_cannot_open_a_window_by_its_own_clock() {
    for (in_signed_mode, installs) in [(false, 1), (true, 0)] {
        // The server says that it is Sunday, two o'clock. The machine knows better.
        let mut pc = Pc::new(vec![downloaded(1)]);
        pc.in_signed_mode = in_signed_mode;
        let now = pc.site.driver.clock.now_ms();
        pc.site.estimator = ServerTimeEstimator::new();
        pc.site.estimator.on_welcome(SUNDAY + 2 * HOUR + 5 * MINUTE, now, true).expect("a time");
        pc.run(2 * HOUR);
        assert_eq!(pc.installed().len(), installs, "in the mode: {in_signed_mode}");
        if in_signed_mode {
            assert_eq!(pc.site.report().blocked, Some(BlockedReason::NoWindow));
        }
    }
    // Both say so: it installs in the mode too.
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.in_signed_mode = true;
    pc.until(SUNDAY + 3 * HOUR);
    assert_eq!(pc.installed(), [who(1, 1)]);
}

#[test]
fn wu_18_the_time_between_scans_is_the_policys_and_a_change_does_not_make_all_scan_at_once() {
    let hours = |hours| WindowsUpdatePolicyDocument {
        scan_interval_hours: Some(ScalarOverride::unlocked(hours)),
        ..enforcing_document()
    };
    let scans_in = |pc: &mut Pc, ms| {
        let before = pc.site.scans();
        pc.run(ms);
        pc.site.scans() - before
    };
    let mut pc = Pc::new(Vec::new());
    pc.take(hours(24), Vec::new());
    pc.run(HOUR);
    assert_eq!(scans_in(&mut pc, 19 * HOUR), 0);
    // The last scan is 20 hours old, and now every four hours count. It waits a random time of up to half an hour.
    pc.site.timing.start_spread_ms = 30 * MINUTE;
    pc.take(hours(4), Vec::new());
    pc.tick();
    assert_eq!(scans_in(&mut pc, 35 * MINUTE), 1);
    let in_a_day = scans_in(&mut pc, DAY);
    assert!((5..=6).contains(&in_a_day), "every four hours, give or take a tenth: {in_a_day}");
    // And back again. The last scan counts, so none comes early.
    pc.take(hours(24), Vec::new());
    assert_eq!(scans_in(&mut pc, 16 * HOUR), 0);
    // Without a policy it is the agent's own time again.
    pc.policy = None;
    assert_eq!(scans_in(&mut pc, 12 * HOUR), 1);
}

#[test]
fn wu_18_interval_change_applies_spread_only_when_already_overdue() {
    let hours = |hours| WindowsUpdatePolicyDocument {
        scan_interval_hours: Some(ScalarOverride::unlocked(hours)),
        ..enforcing_document()
    };
    let start_initial_scan = |pc: &mut Pc| -> u64 {
        let mut last = None;
        for _ in 0..40 {
            pc.tick();
            if pc.site.scans() == 1 && last.is_none() {
                last = Some(pc.site.driver.clock.now_ms());
            }
            if let Some(started) = last
                && pc.site.engine.report().is_some_and(|r| r.attempt.is_some())
            {
                return started;
            }
            pc.site.driver.clock.advance_both_ms(250);
        }
        panic!("initial scan never finished");
    };
    let advance_to = |pc: &mut Pc, target_ms: u64| {
        let now = pc.site.driver.clock.now_ms();
        assert!(target_ms >= now, "target {target_ms} behind clock {now}");
        pc.site.driver.clock.advance_both_ms(target_ms - now);
        pc.tick();
    };
    let four_hours = 4 * HOUR;
    let tenth = four_hours / 10;
    let min_4h = four_hours - tenth; // 216 min
    let max_4h = four_hours + tenth; // 264 min

    // Near-future change: prior scan at `last`, policy switches from 24h to 4h at `last + 255 min`,
    // with `start_spread_ms = 30 min`. Pick a deterministic seed whose 4h jitter lands in `(255 min, 264 min]`
    // and whose spread in `0..=30 min` exceeds 9 min (so unconditional `.max(now + spread)` breaches `+10%`).
    let near_seed = (1_u64..10_000)
        .find(|&seed| {
            let jitter = SimulatedRandom::new(seed).uniform_u64(min_4h, max_4h).expect("jitter");
            let spread = SimulatedRandom::new(seed).uniform_u64(0, 30 * MINUTE).expect("spread");
            jitter > 255 * MINUTE && spread > 9 * MINUTE
        })
        .expect("a deterministic near-future seed");
    let expected_jitter = SimulatedRandom::new(near_seed).uniform_u64(min_4h, max_4h).expect("jitter");
    assert!(expected_jitter > 255 * MINUTE && expected_jitter <= max_4h);

    let mut pc = Pc::new(Vec::new());
    pc.take(hours(24), Vec::new());
    let last = start_initial_scan(&mut pc);
    advance_to(&mut pc, last + 255 * MINUTE);
    let now = pc.site.driver.clock.now_ms();
    assert_eq!(now, last + 255 * MINUTE);
    assert_eq!(pc.site.scans(), 1);

    pc.site.driver.rng = Arc::new(SimulatedRandom::new(near_seed));
    pc.site.timing.start_spread_ms = 30 * MINUTE;
    pc.take(hours(4), Vec::new());
    pc.tick();
    assert_eq!(pc.site.scans(), 1, "future candidate must not fire immediately");

    let expected_due = last + expected_jitter;
    advance_to(&mut pc, expected_due - 1);
    assert_eq!(pc.site.scans(), 1, "must not fire before the jittered candidate");
    advance_to(&mut pc, expected_due);
    assert_eq!(
        pc.site.scans(),
        2,
        "near-future change must fire at the jittered candidate ({expected_due} <= {}) without adding spread",
        last + max_4h
    );

    // Exact equality boundary (`candidate == now`) counts as over already and waits `spread`.
    let mut pc = Pc::new(Vec::new());
    pc.take(hours(24), Vec::new());
    let last = start_initial_scan(&mut pc);
    advance_to(&mut pc, last + four_hours);
    let now = pc.site.driver.clock.now_ms();
    assert_eq!(now, last + four_hours);
    pc.site.driver.rng.set_fail(true);
    pc.site.timing.start_spread_ms = 30 * MINUTE;
    pc.take(hours(4), Vec::new());
    pc.tick();
    assert_eq!(pc.site.scans(), 1, "candidate == now must wait spread");
    advance_to(&mut pc, now + 30 * MINUTE - 1);
    assert_eq!(pc.site.scans(), 1);
    advance_to(&mut pc, now + 30 * MINUTE);
    assert_eq!(pc.site.scans(), 2, "candidate == now fires at now + spread");

    // Strictly overdue change (`now = last + 265 min > last + 264 min`): waits `spread` in `0..=30 min`.
    let overdue_seed = (1_u64..10_000)
        .find(|&seed| {
            let rng = SimulatedRandom::new(seed);
            let _ = rng.uniform_u64(min_4h, max_4h).expect("jitter");
            let spread = rng.uniform_u64(0, 30 * MINUTE).expect("spread");
            spread > 5 * MINUTE
        })
        .expect("a deterministic overdue seed");
    let probe = SimulatedRandom::new(overdue_seed);
    let _ = probe.uniform_u64(min_4h, max_4h).expect("jitter");
    let expected_spread = probe.uniform_u64(0, 30 * MINUTE).expect("spread");
    assert!(expected_spread > 5 * MINUTE && expected_spread <= 30 * MINUTE);

    let mut pc = Pc::new(Vec::new());
    pc.take(hours(24), Vec::new());
    let last = start_initial_scan(&mut pc);
    advance_to(&mut pc, last + 265 * MINUTE);
    let now = pc.site.driver.clock.now_ms();
    assert_eq!(now, last + 265 * MINUTE);
    assert_eq!(pc.site.scans(), 1);

    pc.site.driver.rng = Arc::new(SimulatedRandom::new(overdue_seed));
    pc.site.timing.start_spread_ms = 30 * MINUTE;
    pc.take(hours(4), Vec::new());
    pc.tick();
    assert_eq!(pc.site.scans(), 1, "overdue change must spread across 0..=30 min");
    advance_to(&mut pc, now + expected_spread - 1);
    assert_eq!(pc.site.scans(), 1);
    advance_to(&mut pc, now + expected_spread);
    assert_eq!(pc.site.scans(), 2, "overdue change fires at now + spread");
}

#[test]
fn wu_151_on_battery_the_policy_downloads_and_does_not_install() {
    let mut pc = Pc::new(vec![update(1, 1), downloaded(2)]);
    pc.site.set(|machine| machine.machine.on_battery = true);
    pc.until(SUNDAY + 4 * HOUR);
    assert_eq!(pc.installed(), []);
    assert!(pc.site.kinds().contains(&OperationKind::Download));
    assert_eq!(pc.site.report().blocked, Some(BlockedReason::OnBattery));
    // It is asked again every quarter of an hour, and not all the time.
    let is_install = |request: &&WorkRequest| request.kind == OperationKind::Install;
    let asked = pc.site.see(|machine| machine.requests.iter().filter(is_install).count());
    assert!((5..=9).contains(&asked), "{asked}");
    pc.site.set(|machine| machine.machine.on_battery = false);
    pc.run(20 * MINUTE);
    assert!(!pc.installed().is_empty());

    // In a window that never ends as well, although another update is ready.
    let always = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, 1_440).expect("always");
    let mut pc = Pc::new(vec![update(1, 1), downloaded(2)]);
    pc.take(
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(vec![always])),
            ..enforcing_document()
        },
        Vec::new(),
    );
    pc.site.set(|machine| machine.machine.on_battery = true);
    pc.run(2 * HOUR);
    assert_eq!((pc.installed(), pc.site.kinds()), (vec![], vec![OperationKind::Download]));
    assert_eq!(pc.site.report().blocked, Some(BlockedReason::OnBattery));
}

#[test]
fn wu_151_a_machine_without_a_battery_is_never_held_back() {
    // `ACLineStatus`, `BatteryFlag`.
    for (ac_line, battery, expected) in [
        (0, 0, true),
        (0, 4, true),
        (0, 255, true),
        (0, 128, false),
        (1, 1, false),
        (1, 8, false),
        (1, 128, false),
        (255, 128, false),
        (255, 2, true),
        (255, 255, false),
    ] {
        assert_eq!(lives_on_battery(ac_line, battery), expected, "{ac_line} {battery}");
    }
}

#[test]
fn wu_151_a_window_that_closes_at_the_last_moment_holds_up_no_request() {
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.site.script_runs = true;
    pc.until(SUNDAY + 4 * HOUR + 29 * MINUTE);
    pc.site.driver.clock.advance_both_ms(50_000);
    pc.site.script_runs = false;
    for _ in 0..5_000 {
        if pc.site.see(|machine| !machine.requests.is_empty()) {
            break;
        }
        pc.site.driver.clock.advance_both_ms(1);
        pc.tick();
    }
    // Windows takes a while to answer, and now less than half an hour is left.
    pc.site.driver.clock.advance_both_ms(20_000);
    pc.tick();
    assert_eq!((pc.site.see(|machine| machine.stood_down.len()), pc.installed()), (1, vec![]));
    assert_eq!((pc.ask(1), pc.installed()), ("began".to_owned(), vec![who(1, 1)]));
}

#[test]
fn wu_54_a_window_that_nobody_can_read_is_named_and_there_is_none() {
    let mut pc = Pc::new(vec![downloaded(1)]);
    if let Some((_, settings)) = &mut pc.policy {
        settings.maintenance_windows.value =
            PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Str("whenever".to_owned())));
    }
    pc.until(SUNDAY + 6 * HOUR);
    let report = pc.site.report();
    assert_eq!(report.unknown_settings, ["maintenance_windows"]);
    assert_eq!((report.next_window, report.missed_window, pc.installed()), (None, None, vec![]));
    assert_eq!(report.blocked, Some(BlockedReason::NoWindow));

    // Without the free space that it has to leave, it enforces and neither downloads nor installs.
    let mut pc = Pc::new(vec![update(1, 1), downloaded(2)]);
    if let Some((_, settings)) = &mut pc.policy {
        settings.minimum_free_disk_mb.value = PolicyValue::Unknown(UnknownPolicyValue::Other(Value::Bool(true)));
    }
    pc.until(SUNDAY + 6 * HOUR);
    let report = pc.site.report();
    assert_eq!((report.control, report.unknown_settings), (PatchControl::Enforce, vec!["minimum_free_disk_mb".into()]));
    assert_eq!(pc.site.see(|machine| machine.requests.len()), 0);
}

#[test]
fn wu_150_a_full_disk_costs_time_and_does_not_fill_the_log() {
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.until(SUNDAY + HOUR);
    let full = WriteFault::CreateTemp(StorageError::NoSpace);
    pc.site.driver.storage.inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, full));
    pc.until(SUNDAY + 3 * HOUR);
    assert_eq!(pc.installed(), [], "no intent, no install");
    let events = pc.site.driver.log.events();
    let failures = events.iter().filter(|event| matches!(event, LogEvent::StoreFailure { .. })).count();
    assert!((1..=140).contains(&failures), "{failures} in an hour");
    pc.site.driver.storage.clear_faults();
    pc.until(SUNDAY + 3 * HOUR + 30 * MINUTE);
    assert_eq!(pc.installed(), [who(1, 1)]);
    assert!(pc.journal().contains("\"seen_slots\""), "what was seen is on the disk");
}

#[test]
fn wu_116_a_new_enrollment_keeps_nothing_of_the_policys_notes() {
    let mut pc = Pc::new(vec![downloaded(1), RawUpdate { supersedes: vec![update_id(1)], ..downloaded(2) }]);
    pc.run(HOUR);
    let names = ["seen_slots", "installs_began", "ready_since", "windows", "replaces"];
    let kept = |journal: &str| -> BTreeSet<&str> {
        names.iter().copied().filter(|name| journal.contains(&format!("\"{name}\""))).collect()
    };
    assert_eq!(kept(&pc.journal()), BTreeSet::from(["ready_since", "windows", "replaces"]), "nothing was open yet");
    pc.until(SUNDAY + 3 * HOUR);
    let before = kept(&pc.journal());
    assert!(before.contains("seen_slots") && before.contains("installs_began") && before.contains("replaces"));
    pc.site.engine.reset(&pc.site.driver);
    if pc.site.driver.storage.raw_file(PATCH_JOURNAL_PATH).is_some() {
        assert_eq!(kept(&pc.journal()), BTreeSet::new());
    }
}

#[test]
fn wu_150_the_decisions_are_worked_out_when_something_changed_and_once_a_minute() {
    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.run(HOUR);
    let count = |pc: &mut Pc, ticks: u64| {
        let before = pc.site.engine.decided();
        for _ in 0..ticks {
            pc.site.driver.clock.advance_both_ms(250);
            pc.tick();
        }
        pc.site.engine.decided() - before
    };
    assert!((1..=2).contains(&count(&mut pc, 240)), "a minute, at four looks a second");
    // A new policy, a new estimate of the time and a new list count at once, in the permission and not only in the report.
    let allows = |pc: &Pc, policy: u8, updates: &[UpdateIdentity]| {
        pc.site.permission == Some(PatchPermission::by_hand(sha(policy), updates.iter().cloned().collect(), None))
    };
    let quiet = |pc: &mut Pc| (0..8).for_each(|_| pc.tick());
    assert!(allows(&pc, 1, &[who(1, 1)]));
    pc.take(enforcing_document(), vec![tenant_decides(1, UpdateDecision::Hold, 7)]);
    pc.tick();
    assert!(allows(&pc, 2, &[]) && pc.decision(1).0 == PatchDecision::Held);
    quiet(&mut pc);
    pc.take(enforcing_document(), Vec::new());
    pc.tick();
    assert!(allows(&pc, 3, &[who(1, 1)]) && pc.decision(1).0 == PatchDecision::Eligible);
    quiet(&mut pc);
    let now = pc.site.driver.clock.now_ms();
    pc.site.estimator = ServerTimeEstimator::new();
    pc.site.estimator.on_welcome(PATCH_TUESDAY + DAY, now, true).expect("a time");
    pc.tick();
    assert!(allows(&pc, 3, &[]), "a week before that it still had to wait");
    assert_eq!(pc.decision(1).0, PatchDecision::Waiting);
}

#[test]
fn pf_5_pf_16_meet_policy_invalidates_basis_when_raised_settings_change_within_same_minute() {
    use ownrmm_proto::policy::MeteredDownloads;

    let mut pc = Pc::new(vec![downloaded(1)]);
    pc.run(HOUR);
    // Align to the start of a monotonic minute so both calls fall inside the exact same `now / MINUTE_MS`.
    let now = pc.site.driver.clock.now_ms();
    let align = MINUTE - (now % MINUTE);
    pc.site.driver.clock.advance_both_ms(align);

    let sha_same = sha(7);
    let allow_metered = compiled(
        WindowsUpdatePolicyDocument {
            metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Allow)),
            ..enforcing_document()
        },
        Vec::new(),
    );
    let pause_metered = compiled(
        WindowsUpdatePolicyDocument {
            metered_downloads: Some(ScalarOverride::unlocked(MeteredDownloads::Pause)),
            ..enforcing_document()
        },
        Vec::new(),
    );

    let t1 = pc.site.driver.clock.now_ms();
    let local = pc.site.driver.local_clock();
    let input1 = PolicyInput {
        family: Some((sha_same, &allow_metered)),
        is_absent: false,
        is_candidate: false,
        has_policy: true,
        local: local.as_ref(),
        wall_ms: None,
        raised_settings: Vec::new(),
    };
    let perm1 = pc
        .site
        .engine
        .meet_policy(&pc.site.driver, &pc.site.estimator, &mut pc.site.timing, &input1, t1)
        .expect("permission while timed exception is live");

    // 5 seconds later (strictly within the same monotonic minute and with identical policy SHA-256),
    // the timed exception expires so `floor.apply_to_windows_update` raises `metered_downloads` back to `Pause`.
    pc.site.driver.clock.advance_both_ms(5_000);
    let t2 = pc.site.driver.clock.now_ms();
    assert_eq!(t1 / MINUTE, t2 / MINUTE, "must remain in the same monotonic minute");
    let input2 = PolicyInput {
        family: Some((sha_same, &pause_metered)),
        is_absent: false,
        is_candidate: false,
        has_policy: true,
        local: local.as_ref(),
        wall_ms: None,
        raised_settings: vec!["windows_update.metered_downloads".to_owned()],
    };
    let decided_before = pc.site.engine.decided();
    let perm2 = pc
        .site
        .engine
        .meet_policy(&pc.site.driver, &pc.site.estimator, &mut pc.site.timing, &input2, t2)
        .expect("permission after timed exception expires");
    assert!(
        pc.site.engine.decided() > decided_before && perm2 != perm1,
        "PF-5/PF-16: PatchEngine::meet_policy must invalidate Basis and recompute permission immediately when raised settings change"
    );
}
