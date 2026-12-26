//! What an operator asks for by name (`docs/spec/patching.md`, `WU-92`, `WU-140` to `WU-147`; `P3.2b5`): the engine's side,
//! without Windows. `install_jobs.rs` has the job around it.

use ownrmm_policy::UpdateSettings;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::install::{InstallAnswer, InstallEnd};
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::UpdateDecision;

use super::patch::*;
use super::patch_work::*;
use crate::clock::MonotonicClock;
use crate::os::StorageError;
use crate::patch::*;
use crate::sim::{FaultRule, WriteFault};

const RESTART: u32 = WARNING_RESTART_REQUIRED;

/// A request for these, that ends in four hours.
fn request(updates: &[UpdateIdentity]) -> InstallRequest {
    let mut updates = updates.to_vec();
    updates.sort();
    InstallRequest { job_id: Id::from_bytes([42; 16]), updates, expires_ms: NOW_MS + 4 * HOUR, cancelled: false }
}

impl Site {
    /// Lets an operator ask, under these settings. Until now no window was ever open here.
    fn ask(&mut self, updates: &[UpdateIdentity], settings: UpdateSettings) {
        self.request = Some((request(updates), settings));
    }

    fn asked(updates: Vec<RawUpdate>, names: &[UpdateIdentity], settings: UpdateSettings) -> Self {
        let mut site = Self::new(updates);
        site.ask(names, settings);
        site
    }

    /// What became of each name, once the request is over: `began`, or the reason and what was in the way.
    fn answers(&self) -> Option<Vec<String>> {
        let (request, _) = self.request.as_ref().expect("a request");
        let answers = self.engine.request_answers(request)?;
        let tell = |answer: InstallAnswer| match answer.end {
            InstallEnd::Began(outcome_id) => {
                let outcomes = self.report().outcomes;
                if self.see(|machine| machine.work_hangs) {
                    // An outcome is reported when its operation has ended.
                    return "began".to_owned();
                }
                let outcome = outcomes.iter().find(|outcome| outcome.outcome_id == outcome_id);
                let Some(outcome) = outcome else { panic!("no such outcome among {outcomes:?}, {:?}", self.kinds()) };
                assert_eq!(outcome.identity, answer.update, "the outcome is of the update that was named");
                assert_eq!(outcome.policy_sha256, Some(policy()), "WU-100: what allowed it");
                "began".to_owned()
            }
            InstallEnd::NotTried { reason, blocked } => blocked.map_or(reason.clone(), |why| format!("{reason} {why}")),
        };
        Some(answers.into_iter().map(tell).collect())
    }

    fn told(&self) -> Vec<String> {
        self.answers().expect("the request is over")
    }

    fn installs(&self) -> usize {
        self.kinds().iter().filter(|kind| **kind == OperationKind::Install).count()
    }

    /// Goes on until an operation is asked of the backend, and not further.
    fn until_prepared(&mut self, kind: OperationKind) {
        for _ in 0..10_000 {
            if self.see(|machine| machine.requests.last().is_some_and(|request| request.kind == kind)) {
                return;
            }
            self.driver.clock.advance_both_ms(1);
            self.tick();
        }
        panic!("nothing was prepared");
    }
}

// ---------------------------------------------------------------------------------------------------------
// What it does
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_92_what_an_operator_names_is_installed_outside_every_window_and_nothing_else_is() {
    let mut site =
        Site::asked(vec![update(1, 1), downloaded(2), downloaded(3)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Download);
    // Windows has its content now, and says so.
    site.set(|machine| machine.search = Some(found(2, &[], (1..=3).map(downloaded).collect())));
    site.settle();
    // What is there is installed first, and then the other one is downloaded and installed (`WU-142`).
    assert_eq!(site.kinds(), [OperationKind::Install, OperationKind::Download, OperationKind::Install]);
    assert_eq!(site.orders(), [vec![who(2, 1)], vec![who(1, 1)], vec![who(1, 1)]]);
    assert_eq!(site.told(), ["began", "began"]);
    // It is over. Whatever time passes, nothing follows from it.
    site.request = None;
    site.run(30 * HOUR);
    assert_eq!(site.orders().len(), 3);
    assert_eq!(site.report().control, PatchControl::Observe, "the policy itself still installs nothing (WU-147)");
}

#[test]
fn wu_141_names_are_looked_for_in_a_new_scan() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    let scans = site.scans();
    // Five hours later the list is too old, and the update has another revision by now.
    site.run(5 * HOUR);
    assert_eq!(site.scans(), scans, "the schedule wants none");
    site.set(|machine| machine.search = Some(found(2, &[], vec![RawUpdate { revision: Some(2), ..downloaded(1) }])));
    site.request = Some((InstallRequest { expires_ms: NOW_MS + 9 * HOUR, ..request(&[who(1, 1)]) }, enforcing(vec![])));
    site.settle();
    assert_eq!(site.scans(), scans + 1);
    assert_eq!(
        (site.told(), site.installs()),
        (vec!["not_offered".to_owned()], 0),
        "and no other revision takes its place"
    );
}

#[test]
fn wu_141_without_a_scan_that_can_be_believed_it_waits_and_ends_in_time() {
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.search = Some(Err(Some(DEAD_SERVER))));
    site.run(3 * HOUR);
    assert_eq!((site.answers(), site.installs()), (None, 0));
    site.run(HOUR);
    assert_eq!(site.told(), ["out_of_time rescan_required"]);
    // One that works again in time is enough.
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    let good = site.see(|machine| machine.search.clone());
    site.set(|machine| machine.search = Some(Err(Some(DEAD_SERVER))));
    site.run(HOUR / 2);
    site.set(|machine| machine.search = good);
    site.run(2 * HOUR);
    assert_eq!(site.told(), ["began"]);
}

#[test]
fn wu_142_each_name_is_installed_once_whatever_comes_of_it() {
    let refused = Some(Err(RawFault::Refused(Some(0x8024_0009))));
    let failed = operation(4, false, vec![item(4, 0x8007_0005, false)]);
    let content_is_gone = operation(4, false, vec![item(4, 0x8024_6010, false)]);
    let aborted = operation(5, false, vec![item(5, 0, false)]);
    for outcome in [refused, failed, content_is_gone, aborted] {
        let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
        site.set(|machine| machine.outcome = outcome.clone());
        site.run(3 * HOUR);
        assert_eq!((site.installs(), site.told()), (1, vec!["began".to_owned()]), "{outcome:?}");
    }
    // A download that Windows does not finish is an answer too.
    let mut site = Site::asked(vec![update(1, 1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8024_4022, false)]));
    site.run(3 * HOUR);
    assert_eq!((site.kinds(), site.told()), (vec![OperationKind::Download], vec!["began".to_owned()]));
}

#[test]
fn wu_142_a_request_uses_up_no_attempt_and_no_slot_of_the_policy() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.outcome = operation(4, false, vec![item(4, 0x8007_0005, false)]));
    for n in 1..=5 {
        site.request =
            Some((InstallRequest { job_id: Id::from_bytes([n; 16]), ..request(&[who(1, 1)]) }, enforcing(vec![])));
        site.settle();
        assert_eq!(site.told(), ["began"], "request {n}");
    }
    assert_eq!(site.installs(), 5);
    site.request = None;
    // The policy still has its three, each in a window of its own.
    for slot in 1..=4 {
        let window = OpenSlot { id: slot, left_ms: 3 * HOUR };
        site.permission = Some(PatchPermission::by_hand(policy(), [who(1, 1)].into(), Some(window)));
        site.settle();
    }
    assert_eq!(site.installs(), 8);
    // And three failures of the policy do not stop an operator (`WU-92`).
    site.permission = None;
    site.ask(&[who(1, 1)], enforcing(vec![]));
    site.settle();
    assert_eq!((site.installs(), site.told()), (9, vec!["began".to_owned()]));
}

// ---------------------------------------------------------------------------------------------------------
// What refuses it
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_141_the_policy_of_the_device_decides_and_not_the_request() {
    let mut observes = enforcing(vec![]);
    observes.enforce = false;
    let mut no_room_known = enforcing(vec![]);
    no_room_known.minimum_free_disk_mb = None;
    let refusals = [
        (observes, "observe"),
        (UpdateSettings::of(None), "observe"),
        (no_room_known, "unknown_setting"),
        (enforcing(vec![tenant_decides(1, UpdateDecision::Hold, 7)]), "held"),
        (enforcing(vec![tenant_decides(1, UpdateDecision::Decline, 7)]), "declined"),
    ];
    for (settings, reason) in refusals {
        let mut site = Site::asked(vec![downloaded(1), update(2, 1)], &[who(1, 1)], settings);
        site.run(3 * HOUR);
        assert_eq!(site.told(), [reason]);
        assert_eq!(site.see(|machine| machine.requests.len()), 0, "{reason}: nothing is even prepared");
    }
}

#[test]
fn wu_141_what_is_never_installed_is_not_installed_by_name_either() {
    let of = |n: u32, category: &str| RawUpdate { category_ids: vec![category.to_owned()], ..downloaded(n) };
    let updates = vec![
        of(1, "3689bdc8-b205-4af4-8d4a-a63924c5e9d5"),
        of(2, "11111111-2222-4333-8444-555555555555"),
        RawUpdate { beta: Some(true), ..downloaded(3) },
        RawUpdate { kbs: None, ..downloaded(4) },
        RawUpdate { can_request_input: Some(true), ..downloaded(5) },
        RawUpdate { licence_accepted: Some(false), ..downloaded(6) },
        RawUpdate { hidden: Some(true), ..downloaded(7) },
    ];
    let names: Vec<_> = (1..=8).map(|n| who(n, 1)).collect();
    let mut site = Site::asked(updates, &names, enforcing(vec![]));
    site.run(HOUR);
    let mut told = site.told();
    let by_name: std::collections::BTreeMap<_, _> =
        site.request.as_ref().expect("a request").0.updates.iter().cloned().zip(told.drain(..)).collect();
    let expected = [
        "excluded",
        "excluded",
        "excluded",
        "held",
        "needs_attention",
        "needs_attention",
        "needs_attention",
        "not_offered",
    ];
    for (name, reason) in names.iter().zip(expected) {
        assert_eq!(by_name[name], reason, "{name:?}");
    }
    assert!(site.orders().is_empty());
}

#[test]
fn wu_141_a_hold_that_arrives_meanwhile_still_stops_the_install() {
    let held = || enforcing(vec![tenant_decides(1, UpdateDecision::Hold, 7)]);
    // While it is being downloaded.
    let mut site = Site::asked(vec![update(1, 1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Download]);
    site.ask(&[who(1, 1)], held());
    site.settle();
    site.machine.end_work();
    site.run(HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["held".to_owned()], 0));

    // Between the order to prepare and the last check on the live update.
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Install);
    site.ask(&[who(1, 1)], held());
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["held".to_owned()], 0));
    assert_eq!(site.see(|machine| machine.stood_down.len()), 1);

    // One of two that are prepared together: the other goes on without it.
    let mut site = Site::asked(vec![update(1, 1), update(2, 1)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Download);
    assert_eq!(site.see(|machine| machine.requests[0].updates.len()), 2);
    site.ask(&[who(1, 1), who(2, 1)], held());
    site.tick();
    site.settle();
    assert_eq!(site.orders().first(), Some(&vec![who(2, 1)]));
    assert!(!site.orders().concat().contains(&who(1, 1)));
}

#[test]
fn wu_141_somebody_elses_machine_is_left_alone() {
    let managed = RawEnvironment { boot: boot(1), ..with_policy(&[("AUOptions", number(4))]) };
    let mut site = Site::new(vec![downloaded(1)]);
    site.set(|machine| machine.environment = managed.clone());
    site.ask(&[who(1, 1)], enforcing(vec![]));
    site.run(HOUR);
    assert_eq!((site.told(), site.orders().len()), (vec!["managed_elsewhere".to_owned()], 0));
    // It changes hands between the scan and the install: nothing starts, and the look right before it says why.
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    site.set(|machine| machine.environment = managed);
    site.ask(&[who(1, 1)], enforcing(vec![]));
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["managed_elsewhere".to_owned()], 0));
    assert_eq!(site.see(|machine| machine.requests.len()), 1);
}

#[test]
fn wu_41_every_other_check_holds_for_a_request_too() {
    // What passes by itself is waited for, and what does not is an answer at once.
    type Change = fn(&mut crate::sim::SimulatedPatchMachine);
    let waits: [(Change, &str); 4] = [
        (|machine| machine.machine.busy = Some(true), "out_of_time busy"),
        (|machine| machine.machine.busy = None, "out_of_time busy"),
        (|machine| machine.environment.boot = RawBoot::Unreadable, "out_of_time boot_unknown"),
        (
            |machine| machine.environment.pause = RawPause::Until("2027-12-31T00:00:00Z".to_owned()),
            "out_of_time paused",
        ),
    ];
    for (change, told) in waits {
        let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
        site.set(change);
        site.run(3 * HOUR);
        assert_eq!(site.answers(), None, "{told}: it waits");
        site.run(HOUR);
        assert_eq!((site.told(), site.orders().len()), (vec![told.to_owned()], 0));
    }
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.machine.free_bytes = Some(1024));
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["low_disk".to_owned()], 0));
    // A connection that costs money, for the download.
    let mut site = Site::asked(vec![update(1, 1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.machine.metered = Some(true));
    site.run(4 * HOUR);
    assert_eq!((site.told(), site.orders().len()), (vec!["out_of_time metered".to_owned()], 0));
}

// ---------------------------------------------------------------------------------------------------------
// Restarts
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_142_when_windows_wants_a_restart_first_the_rest_ends_and_nothing_restarts() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.set(|machine| {
        machine.outcome = operation(2, true, vec![item(2, 0, true)]);
        machine.work_hangs = true;
    });
    site.settle();
    site.set(|machine| machine.machine.restart_first = Some(true));
    site.machine.end_work();
    site.run(HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["began".to_owned(), "restart_first".to_owned()], 1));

    // The machine needed one before.
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.search = Some(found(2, &[RESTART], vec![downloaded(1)])));
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["restart_first".to_owned()], 0));
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.machine.restart_first = Some(true));
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["restart_first".to_owned()], 0));
}

#[test]
fn wu_141_what_waits_for_its_restart_is_said_so_even_when_it_is_gone_from_the_offer() {
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
    site.settle();
    assert_eq!(site.told(), ["began"]);
    site.set(|machine| {
        machine.search = Some(found(2, &[], Vec::new()));
        let waits = RawUpdate { restart_required: Some(true), ..downloaded(1) };
        machine.checks.insert(who(1, 1), found(2, &[], vec![waits]).expect("a search"));
    });
    // Asked for once more, by another job.
    site.request =
        Some((InstallRequest { job_id: Id::from_bytes([43; 16]), ..request(&[who(1, 1)]) }, enforcing(vec![])));
    site.run(HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["restart_first".to_owned()], 1));
}

// ---------------------------------------------------------------------------------------------------------
// Its end (WU-143, PR-231)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_143_nothing_begins_at_its_end_and_an_install_that_runs_goes_on() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.installs(), 1);
    if let Some((request, _)) = &mut site.request {
        request.expires_ms = NOW_MS + 20_000;
    }
    site.run(10 * MINUTE);
    assert_eq!(site.answers(), None, "the request ends with the install that runs");
    assert!(site.see(|machine| machine.aborted.is_empty()), "which nobody stops");
    site.machine.end_work();
    site.run(HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["began".to_owned(), "out_of_time".to_owned()], 1));

    // At the end itself, before anything was done: not even a scan.
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    let scans = site.scans();
    site.run(5 * HOUR);
    site.request = Some((InstallRequest { expires_ms: NOW_MS, ..request(&[who(1, 1)]) }, enforcing(vec![])));
    site.settle();
    assert_eq!((site.told(), site.scans()), (vec!["out_of_time".to_owned()], scans));
}

#[test]
fn wu_143_with_no_idea_of_the_time_nothing_begins_and_nothing_is_over() {
    let mut site = Site::new(vec![downloaded(1)]);
    site.settle();
    site.estimator = crate::clock::ServerTimeEstimator::new();
    site.ask(&[who(1, 1)], enforcing(vec![]));
    site.run(10 * HOUR);
    assert_eq!((site.answers(), site.see(|machine| machine.requests.len())), (None, 0));
    let now = site.driver.clock.now_ms();
    site.estimator.on_welcome(NOW_MS + 10 * HOUR, now, true).expect("a time");
    site.settle();
    assert_eq!(site.told(), ["out_of_time clock_uncertain"]);
}

#[test]
fn pr_231_a_cancel_ends_it_at_once_at_every_stage() {
    let cancel = |site: &mut Site| site.request.as_mut().expect("a request").0.cancelled = true;
    // Before anything was done.
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    cancel(&mut site);
    site.tick();
    assert_eq!(site.told(), ["cancelled"]);
    // While it is only prepared.
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Install);
    cancel(&mut site);
    site.settle();
    assert_eq!((site.told(), site.orders().len()), (vec!["cancelled".to_owned()], 0));
    // While it downloads: Windows is asked to stop.
    let mut site = Site::asked(vec![update(1, 1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    cancel(&mut site);
    site.tick();
    assert_eq!((site.told(), site.see(|machine| machine.aborted.len())), (vec!["cancelled".to_owned()], 1));
    // While it installs: that goes on, and the answer is its outcome.
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    cancel(&mut site);
    site.tick();
    assert_eq!(site.told(), ["began", "cancelled"]);
    assert!(site.see(|machine| machine.aborted.is_empty()));
    site.request = None;
    site.machine.end_work();
    site.run(HOUR);
    assert_eq!(site.installs(), 1);
}

#[test]
fn wu_29_an_install_that_hangs_ends_the_request_and_not_the_machine() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    if let Some((request, _)) = &mut site.request {
        request.expires_ms = NOW_MS + 23 * HOUR;
    }
    site.set(|machine| machine.work_hangs = true);
    site.run(4 * HOUR);
    assert_eq!(site.told(), ["began", "wua_stuck"]);
}

// ---------------------------------------------------------------------------------------------------------
// Beside everything else (WU-144)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_144_a_script_goes_first_and_then_the_install() {
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.script_runs = true;
    site.run(HOUR);
    assert_eq!((site.answers(), site.orders().len()), (None, 0));
    site.script_runs = false;
    site.settle();
    assert_eq!(site.told(), ["began"]);
}

#[test]
fn wu_144_the_policy_goes_on_while_a_request_waits() {
    let mut site = Site::asked(vec![update(1, 1), downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    // The request waits for a connection that costs nothing.
    site.set(|machine| machine.machine.metered = Some(true));
    site.permission = Some(allow(&[who(2, 1)], Some(3 * HOUR)));
    site.run(HOUR);
    assert_eq!(site.orders(), [vec![who(2, 1)]], "the policy uses its window");
    assert_eq!(site.answers(), None);
    assert_eq!(site.report().blocked, None, "and what stands in the request's way is not said of the policy");
    site.set(|machine| machine.machine.metered = Some(false));
    site.until_prepared(OperationKind::Download);
    site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1)])));
    site.run(HOUR);
    assert_eq!(site.told(), ["began"]);
}

#[test]
fn wu_147_what_a_request_allows_is_not_what_the_policy_allows() {
    // The window of the policy is closed, and the request names one update of two.
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    site.permission = Some(allow(&[who(1, 1), who(2, 1)], None));
    site.run(3 * HOUR);
    assert_eq!((site.orders(), site.told()), (vec![vec![who(1, 1)]], vec!["began".to_owned()]));
}

// ---------------------------------------------------------------------------------------------------------
// One request after another, and what is not settled
// ---------------------------------------------------------------------------------------------------------

#[test]
fn pr_232_what_was_begun_for_one_request_is_no_answer_of_the_next_one() {
    // A download for the first request hangs, and Windows does not even stop it.
    let mut site = Site::asked(vec![update(1, 1), downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Download]);
    if let Some((request, _)) = &mut site.request {
        request.cancelled = true;
    }
    site.settle();
    assert_eq!(site.told(), ["cancelled"]);
    // The next one names another update, and this one too.
    let next = InstallRequest { job_id: Id::from_bytes([43; 16]), ..request(&[who(1, 1), who(2, 1)]) };
    site.request = Some((next, enforcing(vec![])));
    site.settle();
    assert_eq!(site.answers(), None);
    site.set(|machine| machine.work_hangs = false);
    site.machine.end_work();
    site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)])));
    site.run(HOUR);
    assert_eq!(site.told(), ["began", "began"]);
    assert_eq!(site.installs(), 2, "each was installed, and the old download was taken for neither");
}

#[test]
fn pr_232_a_download_that_outlives_its_request_answers_no_other_one() {
    // Windows does not end the download in six hours, and not when it is asked to. Then the request is taken back.
    let mut site = Site::asked(vec![update(1, 1), downloaded(2)], &[], enforcing(vec![]));
    let day = InstallRequest { expires_ms: NOW_MS + 24 * HOUR, ..request(&[who(1, 1)]) };
    site.request = Some((day.clone(), enforcing(vec![])));
    site.set(|machine| machine.work_hangs = true);
    site.run(6 * HOUR + 5 * MINUTE);
    assert_eq!(site.see(|machine| machine.aborted.len()), 1);
    site.request = Some((InstallRequest { cancelled: true, ..day.clone() }, enforcing(vec![])));
    site.settle();
    assert_eq!(site.told(), ["cancelled"]);
    // The next one names it too, and the old download fails now.
    let next = InstallRequest { job_id: Id::from_bytes([43; 16]), updates: vec![who(1, 1), who(2, 1)], ..day };
    site.request = Some((next, enforcing(vec![])));
    site.tick();
    site.set(|machine| {
        machine.work_hangs = false;
        machine.outcome = operation(4, false, vec![item(4, 0x8024_4022, false)]);
    });
    site.machine.end_work();
    site.settle();
    let report = site.report();
    let failed = report.outcomes.iter().find(|one| one.identity == who(1, 1)).expect("the old download");
    assert_eq!(failed.state, OutcomeState::Failed);
    assert_eq!(site.answers(), None, "nothing was tried for the new request yet, or not everything");
    // Everything works again.
    site.set(|machine| {
        machine.outcome = None;
        machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
    });
    site.run(9 * HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["began".to_owned(); 2], 2));
}

#[test]
fn pr_232_what_was_prepared_for_one_request_does_not_go_on_for_the_next_one() {
    let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Install);
    let next = InstallRequest { job_id: Id::from_bytes([43; 16]), ..request(&[who(1, 1)]) };
    site.request = Some((next, enforcing(vec![])));
    site.settle();
    assert_eq!((site.told(), site.installs()), (vec!["began".to_owned()], 1));
    assert_eq!(site.see(|machine| machine.stood_down.len()), 1);
}

#[test]
fn wu_141_what_is_only_being_downloaded_replaces_nothing_yet() {
    // 1 replaces 2, and the policy would not install it yet. Whether 1 will be there is not known while it is on its way.
    let newer = RawUpdate { supersedes: vec![update_id(2)], browse_only: Some(true), ..update(1, 1) };
    let mut site = Site::asked(vec![newer, update(2, 1)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Download]);
    assert_eq!(site.answers(), None);
    // Neither download succeeds, and each has an answer that says so.
    site.set(|machine| {
        machine.outcome = operation(4, false, vec![item(4, 0x8024_4022, false), item(4, 0x8024_4022, false)]);
    });
    site.machine.end_work();
    site.settle();
    assert_eq!(site.told(), ["began", "began"]);
}

#[test]
fn wu_41_one_name_that_is_not_settled_does_not_hold_up_the_others() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    // The machine goes down in the middle of it. For a while nobody can say what became of 1.
    site.set(|machine| {
        machine.work_hangs = false;
        machine.environment.boot = boot(2);
    });
    site.restart_agent();
    let next = InstallRequest { job_id: Id::from_bytes([43; 16]), ..request(&[who(1, 1), who(2, 1)]) };
    site.request = Some((next, enforcing(vec![])));
    // One search after the boot has to come first. Then 2 is installed, long before 1 is settled.
    for _ in 0..60 {
        if site.orders().len() < 2 {
            site.run(MINUTE);
        }
    }
    assert_eq!(site.orders().last(), Some(&vec![who(2, 1)]));
    let first = site.report().outcomes.iter().find(|one| one.identity == who(1, 1)).map(|one| one.state);
    assert_eq!((first, site.answers()), (Some(OutcomeState::Unknown), None), "1 waits for its answer");
}

#[test]
fn wu_141_what_may_be_installed_already_replaces_what_it_stands_for() {
    // 1 replaces 2, and the policy does not want 1. An operator had it installed, and the machine went down in the middle.
    let newer = RawUpdate { supersedes: vec![update_id(2)], browse_only: Some(true), ..downloaded(1) };
    let mut site = Site::asked(vec![newer, downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.orders(), [vec![who(1, 1)]]);
    site.set(|machine| {
        machine.work_hangs = false;
        machine.environment.boot = boot(2);
    });
    site.restart_agent();
    let next = InstallRequest { job_id: Id::from_bytes([43; 16]), ..request(&[who(2, 1)]) };
    site.request = Some((next, enforcing(vec![])));
    site.run(5 * MINUTE);
    assert_eq!((site.told(), site.installs()), (vec!["superseded".to_owned()], 1));
}

#[test]
fn wu_146_a_request_that_finds_no_room_in_the_journal_leaves_the_policy_its_turn() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1)], enforcing(vec![]));
    site.until_prepared(OperationKind::Install);
    let full = WriteFault::CreateTemp(StorageError::NoSpace);
    site.driver.storage.inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, full));
    while site.see(|machine| machine.stood_down.is_empty()) {
        site.tick();
    }
    site.driver.storage.clear_faults();
    site.permission = Some(allow(&[who(2, 1)], Some(24 * HOUR)));
    site.run(MINUTE);
    assert_eq!(site.orders(), [vec![who(2, 1)]], "the request rests, and the policy does not");
    site.run(HOUR);
    assert_eq!((site.told(), site.orders().len()), (vec!["began".to_owned()], 2));
}

#[test]
fn wu_54_the_free_space_of_the_policy_is_in_megabytes() {
    let settings = enforcing(vec![]);
    let megabytes = settings.minimum_free_disk_mb.expect("a number");
    let least = megabytes * 1024 * 1024;
    for (free, told) in [(least, "began"), (least - 1, "low_disk")] {
        let mut site = Site::asked(vec![downloaded(1)], &[who(1, 1)], settings.clone());
        site.set(|machine| machine.machine.free_bytes = Some(free));
        site.settle();
        assert_eq!(site.told(), [told], "{free}");
    }
}

#[test]
fn wu_39_whatever_waits_has_its_turn_between_two_installs_of_a_request() {
    let mut site = Site::asked(vec![downloaded(1), downloaded(2)], &[who(1, 1), who(2, 1)], enforcing(vec![]));
    while site.installs() == 0 {
        site.driver.clock.advance_both_ms(1);
        site.tick();
    }
    // The first one is over by the next look. For 2 seconds nothing is prepared, and a script that waits begins here.
    for _ in 0..19 {
        site.driver.clock.advance_both_ms(100);
        site.tick();
        assert_eq!(site.see(|machine| machine.requests.len()), 1);
    }
    site.settle();
    assert_eq!(site.told(), ["began", "began"]);
}

#[test]
fn wu_45_a_download_that_the_agent_stopped_itself_is_no_answer() {
    let mut site = Site::asked(vec![update(1, 1)], &[who(1, 1)], enforcing(vec![]));
    site.set(|machine| machine.work_hangs = true);
    site.settle();
    assert_eq!(site.kinds(), [OperationKind::Download]);
    // The connection costs money from now on.
    let number = site.see(|machine| machine.requests.last().map(|request| request.number)).expect("a request");
    site.set(|machine| {
        machine.outcome = operation(5, false, vec![item(5, 0x8024_000B, false)]);
        machine.machine.metered = Some(true);
    });
    site.machine.push(PatchEvent::Metered(number));
    site.tick();
    site.machine.end_work();
    site.settle();
    assert_eq!(site.answers(), None, "it goes on when the connection is free again");
    site.set(|machine| {
        machine.work_hangs = false;
        machine.outcome = None;
        machine.machine.metered = Some(false);
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
    });
    site.run(HOUR);
    assert_eq!((site.told(), site.installs()), (vec!["began".to_owned()], 1));
}
