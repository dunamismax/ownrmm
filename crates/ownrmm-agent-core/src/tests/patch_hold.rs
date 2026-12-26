//! The hold on Windows' own automatic updating (`docs/spec/patching.md`, `WU-16`, `WU-161` to `WU-171`; `P3.2d4`).
//!
//! The one promise: a PC is never left with neither OwnRMM nor Windows updating it. So each sequence is cut off after each
//! of its steps, once with an agent that comes back and once with one that never does.

use std::collections::BTreeMap;

use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{
    AutomaticUpdating, EnforcementMode, PolicyValue, ScalarOverride, UnknownPolicyValue, WindowsUpdatePolicyDocument,
};

use super::patch::*;
use super::patch_plan::*;
use super::patch_work::*;
use crate::clock::{MonotonicClock, WallClock};
use crate::patch::*;
use crate::sim::SimulatedHoldStore;

const DAY: u64 = 24 * HOUR;

fn both() -> Wrote {
    HeldValue::ALL.into_iter().collect()
}

fn free() -> SimulatedHoldStore {
    SimulatedHoldStore { group_policy: Some(BTreeMap::new()), ..SimulatedHoldStore::default() }
}

/// Group Policy sets for each of these just what the agent would write.
fn sets(which: &[HeldValue]) -> Option<BTreeMap<HeldValue, GroupPolicyValue>> {
    Some(which.iter().map(|which| (*which, GroupPolicyValue::Sets(which.data()))).collect())
}

const TAKE: HoldOrder = HoldOrder::Take { wall_ms: NOW_MS, counted_ms: 0 };

fn give_back(why: HoldEnd) -> HoldOrder {
    HoldOrder::GiveBack { why, wall_ms: NOW_MS + DAY, counted_ms: DAY }
}

fn held() -> SimulatedHoldStore {
    let mut store = free();
    carry_out(&mut store, TAKE);
    assert!(store.holds_windows());
    store
}

/// A PC whose policy wants the hold, with an update that is missing and that nobody approves.
fn pc() -> Pc {
    let pc = Pc::new(vec![update(1, 1)]);
    pc.site.set(|machine| machine.hold = Some(free()));
    pc
}

fn store(pc: &Pc) -> SimulatedHoldStore {
    pc.site.see(|machine| machine.hold.clone().expect("a store"))
}

fn change(pc: &Pc, change: impl FnOnce(&mut SimulatedHoldStore)) {
    pc.site.set(|machine| change(machine.hold.as_mut().expect("a store")));
}

/// Passes time in steps of five minutes, and lets Windows run the net whenever it is due.
fn run(pc: &mut Pc, ms: u64) {
    for _ in 0..ms / (5 * MINUTE) {
        pc.site.driver.clock.advance_both_ms(5 * MINUTE - 4);
        for _ in 0..4 {
            pc.site.driver.clock.advance_both_ms(1);
            pc.tick();
        }
        let wall_ms = pc.site.driver.clock.unix_ms();
        change(pc, |store| store.windows_at(wall_ms));
    }
}

/// How many days are left, as the report says it, and `None` if there is no hold.
fn left(pc: &Pc) -> Option<u64> {
    let report = pc.site.report();
    report.hold.and_then(|hold| hold.ends).map(|(at_ms, _)| (at_ms - pc.site.driver.clock.unix_ms() + HOUR) / DAY)
}

fn hold(pc: &Pc) -> HoldReport {
    let report = pc.site.report();
    assert!(report.validate().is_ok());
    report.hold.expect("the agent knows about it")
}

/// The policy without its window, or with another mode or wish.
fn document(change: impl FnOnce(&mut WindowsUpdatePolicyDocument)) -> WindowsUpdatePolicyDocument {
    let mut document = enforcing_document();
    // Nothing may install, so that the days count.
    document.minimum_free_disk_mb = None;
    change(&mut document);
    document
}

/// A policy that installs nothing: its window lies on a day that this test never reaches in time.
fn never_installs(pc: &mut Pc) {
    pc.site.set(|machine| machine.works = false);
}

#[test]
fn wu_161_the_way_back_is_there_before_the_first_value() {
    let mut store = free();
    carry_out(&mut store, TAKE);
    assert_eq!(store.steps, ["record", "net", "record", "NoAutoUpdate", "record", "AUOptions", "record"]);
    assert_eq!(store.net, Some((NOW_MS + HOLD_LIMIT_MS, both())));
    store.steps.clear();
    carry_out(&mut store, give_back(HoldEnd::Policy));
    assert_eq!(store.steps, ["record", "no value", "no value", "no net", "record"]);
    assert!(store.values.is_empty() && store.net.is_none());

    // No net, no hold: not one value is written.
    let mut store = SimulatedHoldStore { has_no_net: true, ..free() };
    carry_out(&mut store, TAKE);
    assert_eq!((store.steps.as_slice(), store.values.len()), (["record"].as_slice(), 0));
}

#[test]
fn wu_167_whatever_is_cut_off_ends_without_a_hold_that_nobody_ends() {
    let orders = [
        TAKE,
        give_back(HoldEnd::Policy),
        give_back(HoldEnd::Owner),
        give_back(HoldEnd::Interrupted),
        give_back(HoldEnd::Limit),
        give_back(HoldEnd::Removed),
        HoldOrder::Keep { counted_ms: 20 * DAY, wall_ms: Some(NOW_MS + 20 * DAY), behind_ms: 0 },
    ];
    let mut cuts = 0;
    for order in orders {
        for steps in 0.. {
            let mut store = if order == TAKE { free() } else { held() };
            store.steps.clear();
            store.steps_left = Some(steps);
            carry_out(&mut store, order);
            let was_cut = store.steps_left == Some(0);
            let what = format!("{order:?} after {steps} steps");
            // At no moment is there a hold without its way back.
            assert!(!store.holds_windows() || store.net.is_some(), "{what}");

            // The agent never comes back.
            let mut dead = store.clone();
            dead.windows_at(NOW_MS + 20 * DAY + HOLD_LIMIT_MS);
            assert!(!dead.holds_windows() && dead.net.is_none(), "{what}: a dead agent");
            assert_eq!(dead.values.get(&HeldValue::NoAutoUpdate), None, "{what}: a dead agent");

            // It does, and its policy wants no hold any more.
            let mut pc = pc();
            pc.take(document(|policy| policy.windows_automatic_updates = Some(leave())), Vec::new());
            pc.site.set(|machine| machine.hold = Some(SimulatedHoldStore { steps_left: None, ..store.clone() }));
            run(&mut pc, 2 * HOUR);
            let after = self::store(&pc);
            assert!(after.values.is_empty() && after.net.is_none(), "{what}: {after:?}");

            // It is removed instead.
            let mut removed = SimulatedHoldStore { steps_left: None, ..store };
            assert_eq!(remove_for_good(&mut removed, NOW_MS), Ok(()));
            assert!(removed.values.is_empty() && removed.net.is_none() && removed.record.is_none(), "{what}");
            cuts += 1;
            if !was_cut {
                break;
            }
        }
    }
    assert!(cuts > 35, "{cuts}");
}

fn leave() -> ScalarOverride<AutomaticUpdating> {
    ScalarOverride::unlocked(AutomaticUpdating::Leave)
}

#[test]
fn wu_162_an_uninstall_that_fails_half_way_leaves_the_net() {
    for steps in 0..5 {
        let mut store = SimulatedHoldStore { steps_left: Some(steps), ..held() };
        assert_eq!(remove_for_good(&mut store, NOW_MS), Err(HoldFault), "{steps}");
        assert!(!store.holds_windows() || store.net.is_some(), "{steps}");
        store.windows_at(NOW_MS + HOLD_LIMIT_MS);
        assert!(store.values.is_empty(), "{steps}");
    }
    // Nothing was ever there.
    let mut store = free();
    assert_eq!(remove_for_good(&mut store, NOW_MS), Ok(()));
    assert_eq!(store.steps, ["no record"]);
}

#[test]
fn wu_16_what_somebody_else_wrote_is_never_written_over_and_never_removed() {
    let foreign = |options: u32| {
        let mut store = free();
        store.values.insert(HeldValue::AuOptions, number(options));
        store
    };
    for options in [2, 3, 4, 5, 7] {
        let mut store = foreign(options);
        carry_out(&mut store, TAKE);
        assert_eq!(store, foreign(options), "nothing was touched");
        assert_eq!(remove_for_good(&mut store, NOW_MS), Ok(()));
        assert_eq!(store.values, foreign(options).values);
    }
    // One is there already, and the other is ours.
    let mut store = free();
    store.values.insert(HeldValue::NoAutoUpdate, number(0));
    carry_out(&mut store, TAKE);
    assert!(store.holds_windows());
    assert_eq!(store.net.as_ref().map(|(_, wrote)| wrote.len()), Some(1));
    let mut by_net = store.clone();
    by_net.windows_at(u64::MAX);
    carry_out(&mut store, give_back(HoldEnd::Policy));
    for store in [store, by_net] {
        assert_eq!(store.values.into_iter().collect::<Vec<_>>(), [(HeldValue::NoAutoUpdate, number(0))]);
    }
    // Ours, until somebody changed it.
    for order in [give_back(HoldEnd::Policy), give_back(HoldEnd::Limit), give_back(HoldEnd::Removed)] {
        let mut store = held();
        store.values.insert(HeldValue::AuOptions, number(4));
        carry_out(&mut store, order);
        assert_eq!(store.values.into_iter().collect::<Vec<_>>(), [(HeldValue::AuOptions, number(4))]);
    }
}

#[test]
fn wu_16_the_hold_is_there_only_while_all_its_conditions_are() {
    let mut good = pc();
    run(&mut good, HOUR);
    assert!(store(&good).holds_windows());
    let report = good.site.report();
    assert_eq!((report.automatic_updates, report.manager), (AutomaticUpdates::Held, UpdateManager::None));
    assert_eq!((hold(&good).state, left(&good)), (HoldState::Held, Some(45)));

    type Change = Box<dyn Fn(&mut Pc)>;
    let environment = |change: fn(&mut RawEnvironment)| -> Change {
        Box::new(move |pc: &mut Pc| pc.site.set(|machine| change(&mut machine.environment)))
    };
    let policy = |change: fn(&mut WindowsUpdatePolicyDocument)| -> Change {
        Box::new(move |pc: &mut Pc| pc.take(document(change), Vec::new()))
    };
    let conditions: Vec<(&str, Change, bool)> = vec![
        (
            "it observes",
            policy(|p| p.enforcement_mode = Some(ScalarOverride::unlocked(EnforcementMode::Observe))),
            true,
        ),
        ("no window", policy(|p| p.maintenance_windows = None), true),
        ("leave", policy(|p| p.windows_automatic_updates = Some(leave())), true),
        ("no policy at all", Box::new(|pc| pc.policy = None), false),
        ("a policy without the family", Box::new(|pc| (pc.policy, pc.is_absent) = (None, true)), true),
        ("a domain", environment(|e| e.domain = Some(true)), true),
        ("perhaps a domain", environment(|e| e.domain = None), false),
        ("MDM", environment(|e| e.mdm_registered = Some(true)), true),
        ("perhaps MDM", environment(|e| e.mdm_registered = None), false),
        ("a policy that cannot be read", environment(|e| e.policy = None), false),
        (
            "another value that decides",
            environment(|e| drop(e.policy.as_mut().expect("read").insert("deferqualityupdates".to_owned(), number(1)))),
            true,
        ),
    ];
    for (what, change, goes) in conditions {
        // It is never taken.
        let mut pc = pc();
        change(&mut pc);
        run(&mut pc, HOUR);
        assert_eq!(store(&pc).steps, Vec::<&str>::new(), "{what}");
        assert_eq!(pc.site.report().automatic_updates, AutomaticUpdates::Left, "{what}");
        // It goes, or stays while nobody can tell. Another owner has three hours for its policy.
        let mut pc = self::pc();
        run(&mut pc, HOUR);
        change(&mut pc);
        run(&mut pc, 4 * HOUR);
        assert_eq!(store(&pc).holds_windows(), !goes, "{what}");
        assert_eq!(store(&pc).net.is_some(), !goes, "{what}");
        assert_eq!(hold(&pc).state, if goes { HoldState::None } else { HoldState::Held }, "{what}");
    }
}

#[test]
fn wu_54_a_value_from_a_newer_version_changes_nothing() {
    fn later<T>() -> PolicyValue<T> {
        PolicyValue::Unknown(UnknownPolicyValue::String("later".to_owned()))
    }
    for which in 0..3 {
        let mut pc = pc();
        run(&mut pc, HOUR);
        let mut settings = pc.policy.clone().expect("a policy").1;
        match which {
            0 => settings.enforcement_mode.value = later(),
            1 => settings.windows_automatic_updates.value = later(),
            _ => settings.maintenance_windows.value = later(),
        }
        pc.policy = Some((9, settings));
        run(&mut pc, DAY);
        assert!(store(&pc).holds_windows(), "{which}");
    }
}

#[test]
fn wu_166_a_value_that_group_policy_names_stays_and_the_other_goes() {
    let mut pc = pc();
    run(&mut pc, HOUR);
    pc.site.set(|machine| machine.environment.domain = Some(true));
    change(&pc, |store| store.group_policy = None);
    run(&mut pc, 5 * HOUR);
    assert!(store(&pc).holds_windows(), "nobody can tell yet whose the values are");
    change(&pc, |store| store.group_policy = sets(&[HeldValue::AuOptions]));
    run(&mut pc, HOUR);
    let after = store(&pc);
    assert_eq!(after.values.into_iter().collect::<Vec<_>>(), [(HeldValue::AuOptions, number(2))]);
    assert_eq!((after.net, hold(&pc).state), (None, HoldState::None));
    // It is theirs from now on, also when the agent goes.
    change(&pc, |store| assert_eq!(remove_for_good(store, NOW_MS), Ok(())));
    assert!(store(&pc).holds_windows());
}

#[test]
fn wu_164_after_45_days_without_an_install_the_hold_goes_and_the_report_warns_from_day_30_on() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, HOUR);
    let taken_ms = pc.site.driver.clock.unix_ms() - HOUR;
    // The day is named from the first one on, so that the server can warn also of a PC that falls silent.
    let (day_ms, why) = hold(&pc).ends.expect("a day");
    assert_eq!(why, HoldWait::UpdateMissing);
    assert!(day_ms.abs_diff(taken_ms + HOLD_LIMIT_MS) < HOUR, "{day_ms}");
    run(&mut pc, 30 * DAY);
    // The day that was named is the day.
    run(&mut pc, 14 * DAY);
    assert_eq!(hold(&pc).ends, Some((day_ms, why)));
    assert!(store(&pc).holds_windows());
    run(&mut pc, DAY + 2 * HOUR);
    assert!(store(&pc).values.is_empty() && store(&pc).net.is_none());
    let report = hold(&pc);
    let (reason, at) = report.gone.expect("gone");
    assert_eq!((report.state, reason), (HoldState::Gone, HoldGone::Limit));
    assert!(at.at_ms.abs_diff(day_ms) < HOUR, "{at:?}");
    // It says the same a week later, and through a restart of the agent.
    run(&mut pc, 7 * DAY);
    pc.site.restart_agent();
    run(&mut pc, HOUR);
    assert_eq!(hold(&pc), report);
}

#[test]
fn wu_164_only_a_clean_scan_or_an_install_in_scope_starts_the_days_again() {
    let days = |change: &dyn Fn(&mut Pc)| {
        let mut pc = pc();
        never_installs(&mut pc);
        run(&mut pc, 29 * DAY);
        change(&mut pc);
        run(&mut pc, 3 * DAY);
        left(&pc).expect("held") > 40
    };
    let offers = |updates: Vec<RawUpdate>| {
        move |pc: &mut Pc| pc.site.set(|machine| machine.search = Some(found(2, &[], updates.clone())))
    };
    assert!(days(&offers(Vec::new())), "nothing is missing");
    let definitions = RawUpdate { category_ids: vec![DEFINITIONS.to_owned()], ..update(2, 1) };
    assert!(days(&offers(vec![definitions])), "definitions are not in scope");
    assert!(days(&offers(vec![RawUpdate { browse_only: Some(true), ..update(2, 1) }])), "neither is a preview");
    assert!(!days(&offers(vec![update(2, 1)])), "another one is missing");
    assert!(!days(&offers(vec![RawUpdate { hidden: Some(true), ..update(1, 1) }])), "hiding it helps nobody");
    // What cannot be believed is not clean.
    for answer in [Err(None), found(2, &[WARNING_RESTART_REQUIRED], Vec::new()), found(3, &[DEAD_SERVER], Vec::new())] {
        let change = |pc: &mut Pc| pc.site.set(|machine| machine.search = Some(answer.clone()));
        assert!(!days(&change), "{answer:?}");
    }
    let paused = |pc: &mut Pc| {
        pc.site.set(|machine| {
            machine.search = Some(found(2, &[], Vec::new()));
            machine.environment.pause = RawPause::Until("2030-01-01T00:00:00Z".to_owned());
        });
    };
    assert!(!days(&paused), "somebody paused updates");
    // A policy that comes and goes wins no time (`WU-164`, `WU-170`).
    let toggled = |pc: &mut Pc| {
        pc.take(document(|policy| policy.windows_automatic_updates = Some(leave())), Vec::new());
        run(pc, HOUR);
        assert!(!store(pc).holds_windows());
        pc.take(enforcing_document(), Vec::new());
        run(pc, HOUR);
        assert!(store(pc).holds_windows());
    };
    assert!(!days(&toggled));
}

#[test]
fn wu_164_no_scan_that_completes_counts_as_well() {
    let mut pc = Pc::new(Vec::new());
    pc.site.set(|machine| {
        machine.hold = Some(free());
        machine.search = Some(Err(Some(DEAD_SERVER)));
    });
    run(&mut pc, 31 * DAY);
    assert_eq!(hold(&pc).ends.map(|(_, why)| why), Some(HoldWait::NoCompleteScan));
    run(&mut pc, 15 * DAY);
    assert_eq!(hold(&pc).state, HoldState::Gone);
}

#[test]
fn wu_164_a_time_without_power_counts_as_a_day_at_most_and_the_net_waits_for_a_living_agent() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 10 * DAY);
    // Eight weeks in a drawer. The net is overdue, and the agent is there within Windows' ten minutes.
    pc.site.driver.clock.set_wall_ms(pc.site.driver.clock.unix_ms() + 56 * DAY);
    pc.restart_offline();
    pc.site.driver.clock.advance_both_ms(MINUTE);
    for _ in 0..6 {
        pc.site.driver.clock.advance_both_ms(5);
        pc.tick();
    }
    let wall_ms = pc.site.driver.clock.unix_ms();
    let (net_ms, _) = store(&pc).net.expect("a net");
    assert!(net_ms.abs_diff(wall_ms + 34 * DAY) < 2 * HOUR, "{}", (net_ms - wall_ms) / HOUR);
    assert_eq!(left(&pc), Some(34), "ten days, and one for the eight weeks");
    run(&mut pc, 20 * DAY);
    assert_eq!(left(&pc), Some(14));
    // Many short days in a row count as what they are.
    for _ in 0..20 {
        pc.site.driver.clock.set_wall_ms(pc.site.driver.clock.unix_ms() + 14 * HOUR);
        pc.restart_offline();
        run(&mut pc, 10 * HOUR);
    }
    assert_eq!(hold(&pc).state, HoldState::Gone);
}

#[test]
fn wu_163_a_clock_that_starts_years_ago_does_not_move_the_net() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 2 * DAY);
    let (right_ms, before) = (pc.site.driver.clock.unix_ms(), store(&pc).net);
    pc.site.driver.clock.set_wall_ms(PATCH_TUESDAY - 5_000 * DAY);
    pc.site.restart_agent();
    run(&mut pc, HOUR);
    assert_eq!(store(&pc).net, before);
    pc.site.driver.clock.set_wall_ms(right_ms + HOUR);
    run(&mut pc, HOUR);
    assert!(store(&pc).holds_windows());
    // One that stays there is the PC's clock from now on.
    pc.site.driver.clock.set_wall_ms(right_ms - 100 * DAY);
    run(&mut pc, 2 * DAY);
    let (net_ms, _) = store(&pc).net.expect("a net");
    assert!(net_ms < right_ms, "{net_ms}");
}

#[test]
fn wu_165_only_an_install_that_is_verified_brings_the_hold_back() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 46 * DAY);
    assert_eq!(hold(&pc).state, HoldState::Gone);
    // A new policy, a new connection, a new agent and a clean scan are not enough.
    pc.take(document(|policy| policy.windows_automatic_updates = Some(leave())), Vec::new());
    run(&mut pc, HOUR);
    assert_eq!(hold(&pc).state, HoldState::None, "the policy wants none, so nothing is missing");
    pc.take(enforcing_document(), Vec::new());
    pc.site.restart_agent();
    pc.site.set(|machine| machine.search = Some(found(2, &[], Vec::new())));
    run(&mut pc, 3 * DAY);
    assert_eq!((hold(&pc).state, store(&pc).values.len()), (HoldState::Gone, 0));

    // OwnRMM installs one at last.
    let install = |pc: &mut Pc, raw: RawUpdate| {
        pc.site.set(|machine| {
            machine.works = true;
            machine.search = Some(found(2, &[], vec![RawUpdate { downloaded: Some(true), ..raw.clone() }]));
            machine.checks.clear();
        });
        let mut left = 15;
        let before = pc.site.orders().len();
        while pc.site.orders().len() == before {
            run(pc, DAY);
            left -= 1;
            assert!(left > 0, "it never installs");
        }
        assert_eq!(hold(pc).state, HoldState::Gone, "an install that began proves nothing");
        let there = RawUpdate { installed: Some(true), restart_required: Some(false), ..raw };
        pc.site.set(|machine| {
            machine.search = Some(found(2, &[], Vec::new()));
            let identity = who(u32::from_str_radix(&there.update_id.as_deref().expect("id")[..8], 16).expect("n"), 1);
            machine.checks.insert(identity, found(2, &[], vec![there.clone()]).expect("a search"));
        });
        for _ in 0..2 * DAY / (5 * MINUTE) {
            run(pc, 5 * MINUTE);
            // Found on Windows: it was free for a quarter of an hour, and the report said that there is no hold.
            assert_ne!(hold(pc).state, HoldState::None);
        }
    };
    let approved = |pc: &mut Pc, n: u32| {
        let value =
            ownrmm_proto::policy::UpdateDecision::Approve(ownrmm_proto::policy::ApprovalLimit::ThroughRevision(1));
        pc.take(enforcing_document(), vec![tenant_decides(n, value, 7)]);
    };
    approved(&mut pc, 8);
    install(&mut pc, RawUpdate { category_ids: vec![DEFINITIONS.to_owned()], ..update(8, 1) });
    assert_eq!(hold(&pc).state, HoldState::Gone, "definitions are not in scope");
    approved(&mut pc, 9);
    install(&mut pc, update(9, 1));
    assert_eq!((hold(&pc).state, left(&pc)), (HoldState::Held, Some(44)));
    assert!(store(&pc).holds_windows());
}

type Touch = (&'static str, fn(&mut SimulatedHoldStore), HoldGone, usize);

#[test]
fn wu_165_whoever_touches_the_hold_ends_it() {
    let touches: [Touch; 6] = [
        ("a value is deleted", |s| drop(s.values.remove(&HeldValue::AuOptions)), HoldGone::Removed, 0),
        ("the other one is", |s| drop(s.values.remove(&HeldValue::NoAutoUpdate)), HoldGone::Removed, 0),
        ("the net went off", |s| s.windows_at(u64::MAX), HoldGone::Removed, 0),
        ("the net is deleted", |s| s.net = None, HoldGone::Removed, 0),
        ("the record is damaged", |s| s.record = Some("{}".to_owned()), HoldGone::RecordLost, 0),
        // Nothing proves that they are ours.
        ("the record and the net", |s| (s.record, s.net) = (Some(String::new()), None), HoldGone::RecordLost, 2),
    ];
    for (what, touch, reason, values) in touches {
        let mut pc = pc();
        run(&mut pc, DAY);
        change(&pc, touch);
        run(&mut pc, HOUR);
        assert_eq!(hold(&pc).gone.map(|(why, _)| why), Some(reason), "{what}");
        assert_eq!((store(&pc).values.len(), store(&pc).net), (values, None), "{what}");
        // It is not written again.
        run(&mut pc, 3 * DAY);
        assert_eq!((hold(&pc).state, store(&pc).values.len()), (HoldState::Gone, values), "{what}");
    }
}

#[test]
fn wu_171_a_new_enrollment_leaves_the_hold_and_its_days() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 29 * DAY);
    let before = store(&pc);
    pc.site.engine.reset(&pc.site.driver);
    run(&mut pc, HOUR);
    assert_eq!((store(&pc).values, store(&pc).net), (before.values, before.net));
    run(&mut pc, 2 * DAY);
    assert_eq!(left(&pc), Some(14), "31 days, whoever the tenant is");
}

#[test]
fn wu_163_a_task_scheduler_that_gives_no_answer_ends_the_hold() {
    // The agent finds it so at its start, and never hears from the scheduler again.
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 10 * DAY);
    change(&pc, |store| store.has_no_net = true);
    pc.site.restart_agent();
    run(&mut pc, 30 * MINUTE);
    assert!(store(&pc).holds_windows(), "it may only be slow after a boot");
    run(&mut pc, 2 * HOUR);
    assert!(store(&pc).values.is_empty());
    assert_eq!(hold(&pc).gone.map(|(why, _)| why), Some(HoldGone::Removed));
    assert_eq!(pc.site.report().automatic_updates, AutomaticUpdates::Left);
    // It tidies up once the scheduler is back.
    change(&pc, |store| store.has_no_net = false);
    run(&mut pc, HOUR);
    assert_eq!((store(&pc).net, hold(&pc).state), (None, HoldState::Gone));
}

#[test]
fn wu_161_what_was_never_written_is_never_deleted() {
    // It is cut off before the second value, and somebody writes that one in the meantime.
    for steps in 0..7 {
        let mut store = SimulatedHoldStore { steps_left: Some(steps), ..free() };
        carry_out(&mut store, TAKE);
        store.steps_left = None;
        // The one that is named and not there is the window that is left (`WU-167`, 19).
        let is_in_between = steps == 5;
        if store.holds_windows() || is_in_between {
            continue;
        }
        store.values.insert(HeldValue::AuOptions, number(2));
        carry_out(&mut store, give_back(HoldEnd::Interrupted));
        assert_eq!(store.values.into_iter().collect::<Vec<_>>(), [(HeldValue::AuOptions, number(2))], "{steps}");
    }
}

#[test]
fn wu_166_what_group_policy_names_is_never_removed_whatever_the_reason() {
    for why in [HoldEnd::Policy, HoldEnd::Owner, HoldEnd::Interrupted, HoldEnd::Limit, HoldEnd::Removed] {
        let mut store = SimulatedHoldStore { group_policy: sets(&HeldValue::ALL), ..held() };
        carry_out(&mut store, give_back(why));
        assert_eq!((store.values.len(), store.net), (2, None), "{why:?}");
        // Nobody can tell. Only the end of the 45 days and of the agent do not wait for an answer.
        let mut store = SimulatedHoldStore { group_policy: None, ..held() };
        carry_out(&mut store, give_back(why));
        let goes = matches!(why, HoldEnd::Limit | HoldEnd::Removed);
        assert_eq!((store.values.is_empty(), store.net.is_none()), (goes, goes), "{why:?}");
    }
    // A local policy writes the same two values on a PC that nobody else manages. They are its own within a look.
    let mut pc = pc();
    run(&mut pc, HOUR);
    change(&pc, |store| store.group_policy = sets(&HeldValue::ALL));
    run(&mut pc, HOUR);
    assert_eq!((store(&pc).values.len(), store(&pc).net.clone(), hold(&pc).state), (2, None, HoldState::None));
}

#[test]
fn wu_166_the_days_go_on_while_nobody_can_tell_whose_the_values_are() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, DAY);
    change(&pc, |store| store.group_policy = None);
    pc.site.set(|machine| machine.environment.domain = Some(true));
    run(&mut pc, 43 * DAY);
    assert_eq!((store(&pc).holds_windows(), left(&pc)), (true, Some(1)));
    run(&mut pc, 2 * DAY);
    assert!(store(&pc).values.is_empty() && store(&pc).net.is_none());
}

#[test]
fn wu_163_a_clock_that_was_ahead_and_is_set_right_brings_the_net_back() {
    let mut pc = pc();
    never_installs(&mut pc);
    pc.site.driver.clock.set_wall_ms(NOW_MS + 1_000 * DAY);
    run(&mut pc, HOUR);
    pc.site.driver.clock.set_wall_ms(NOW_MS);
    // The PC is on for eight hours a day, and never for a whole one.
    for day in 1..=4 {
        run(&mut pc, 8 * HOUR);
        pc.site.driver.clock.set_wall_ms(NOW_MS + day * DAY);
        pc.site.restart_agent();
    }
    run(&mut pc, HOUR);
    let (net_ms, _) = store(&pc).net.expect("a net");
    assert!(net_ms < NOW_MS + 50 * DAY, "{} days ahead", (net_ms - NOW_MS) / DAY);
}

#[test]
fn wu_164_the_days_count_while_a_scan_hangs() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 10 * DAY);
    let named = hold(&pc).ends;
    pc.site.set(|machine| machine.hangs = true);
    run(&mut pc, 40 * DAY);
    // Nothing can be done about it, and the net has done it. The day that the report names is over, and stays.
    assert!(store(&pc).values.is_empty());
    assert_eq!(hold(&pc).ends.map(|(at_ms, _)| at_ms), named.map(|(at_ms, _)| at_ms));
}

#[test]
fn wu_165_a_record_that_is_gone_is_a_record_that_is_lost() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, 10 * DAY);
    change(&pc, |store| store.record = None);
    run(&mut pc, HOUR);
    assert_eq!((store(&pc).values.len(), store(&pc).net.clone()), (0, None));
    assert_eq!(hold(&pc).gone.map(|(why, _)| why), Some(HoldGone::RecordLost));
    // An uninstall finds the net alone, too.
    let mut store = SimulatedHoldStore { record: None, ..held() };
    assert_eq!(remove_for_good(&mut store, NOW_MS), Ok(()));
    assert!(store.values.is_empty() && store.net.is_none() && store.record.is_none());
}

#[test]
fn wu_161_a_program_that_is_still_being_tried_takes_no_hold_and_keeps_one_that_is_there() {
    let mut pc = pc();
    pc.is_candidate = true;
    run(&mut pc, 2 * DAY);
    assert_eq!(
        (store(&pc).steps.len(), hold(&pc).state),
        (0, HoldState::None),
        "the one before it may know nothing of it"
    );
    // It stays. Nobody waits for the next look that is due.
    pc.is_candidate = false;
    for _ in 0..4 {
        pc.site.driver.clock.advance_both_ms(1);
        pc.tick();
    }
    assert!(store(&pc).holds_windows());

    // The next version comes. The hold, its days and its way back go on, also when the net is due meanwhile.
    pc.is_candidate = true;
    pc.site.restart_agent();
    run(&mut pc, 3 * DAY);
    let (net_ms, _) = store(&pc).net.expect("a net");
    assert!(store(&pc).holds_windows() && left(&pc) == Some(42), "{:?}", left(&pc));
    assert!(net_ms.abs_diff(pc.site.driver.clock.unix_ms() + 42 * DAY) < DAY, "the way back moves with it");
    // It gives one back like any other.
    pc.take(document(|policy| policy.windows_automatic_updates = Some(leave())), Vec::new());
    run(&mut pc, HOUR);
    assert!(store(&pc).values.is_empty() && store(&pc).net.is_none());
}

#[test]
fn wu_16_a_pc_that_is_nobody_s_gets_its_updates_back() {
    let mut pc = pc();
    run(&mut pc, HOUR);
    assert!(store(&pc).holds_windows());
    // Its agent was revoked. Nothing patches it now.
    let run_alone = |pc: &mut Pc, ms: u64| {
        for _ in 0..ms / MINUTE {
            pc.site.driver.clock.advance_both_ms(MINUTE);
            let now = pc.site.driver.clock.now_ms();
            pc.site.engine.let_go(&mut pc.site.driver, &pc.site.estimator, &pc.site.timing, now);
        }
    };
    // At once, and not when the next look was due anyway (found on Windows).
    run_alone(&mut pc, 2 * MINUTE);
    assert!(store(&pc).values.is_empty() && store(&pc).net.is_none());
    let looks = pc.site.see(|machine| machine.looks);
    run_alone(&mut pc, DAY);
    assert_eq!(pc.site.see(|machine| machine.looks), looks, "nothing is left to look at");
}

#[test]
fn wu_166_nothing_is_taken_while_group_policy_speaks_about_it_or_nobody_can_tell() {
    // The value is not there: the policy was not applied yet, or somebody deleted it, or the policy deletes it.
    for says in [GroupPolicyValue::Sets(2), GroupPolicyValue::Sets(4), GroupPolicyValue::Other] {
        for which in HeldValue::ALL {
            let mut store = SimulatedHoldStore { group_policy: Some([(which, says)].into()), ..free() };
            carry_out(&mut store, TAKE);
            assert_eq!((store.values.len(), store.steps.len()), (0, 0), "{which:?} {says:?}");
        }
    }
    let mut store = SimulatedHoldStore { group_policy: None, ..free() };
    carry_out(&mut store, TAKE);
    assert_eq!(store.steps.len(), 0);
    // It speaks about it later, and not to say the same. What is there is still the agent's.
    for says in [GroupPolicyValue::Sets(4), GroupPolicyValue::Other] {
        let mut store =
            SimulatedHoldStore { group_policy: Some(HeldValue::ALL.map(|which| (which, says)).into()), ..held() };
        assert!(matches!(RawHold::read(&store), RawHold::There { theirs, .. } if theirs.is_empty()));
        carry_out(&mut store, give_back(HoldEnd::Policy));
        assert!(store.values.is_empty() && store.net.is_none(), "{says:?}");
    }
}

#[test]
fn wu_166_the_days_that_a_refusal_waits_are_kept_through_every_night() {
    let mut pc = pc();
    never_installs(&mut pc);
    run(&mut pc, DAY);
    change(&pc, |store| store.group_policy = None);
    pc.take(document(|policy| policy.windows_automatic_updates = Some(leave())), Vec::new());
    for _ in 0..46 {
        run(&mut pc, 8 * HOUR);
        pc.site.driver.clock.set_wall_ms(pc.site.driver.clock.unix_ms() + 16 * HOUR);
        pc.restart_offline();
    }
    run(&mut pc, HOUR);
    assert!(store(&pc).values.is_empty() && store(&pc).net.is_none());
    assert_eq!((pc.site.report().automatic_updates, hold(&pc).state), (AutomaticUpdates::Left, HoldState::None));
}

#[test]
fn wu_168_a_hold_that_was_cut_off_while_it_was_taken_is_reported_as_one() {
    let mut store = SimulatedHoldStore { steps_left: Some(6), ..free() };
    carry_out(&mut store, TAKE);
    (store.steps_left, store.group_policy) = (None, None);
    assert!(store.holds_windows());
    let mut pc = pc();
    never_installs(&mut pc);
    pc.site.set(|machine| machine.hold = Some(store.clone()));
    run(&mut pc, DAY);
    assert_eq!((hold(&pc).state, left(&pc)), (HoldState::Held, Some(44)));
}

#[test]
fn wu_16_what_runs_when_a_pc_is_revoked_is_brought_to_its_end() {
    let mut pc = pc();
    run(&mut pc, HOUR);
    pc.site.set(|machine| machine.hangs = true);
    for _ in 0..600 {
        if pc.site.engine.worker_state() == WorkerState::Running {
            break;
        }
        run(&mut pc, 5 * MINUTE);
    }
    let number = pc.site.see(|machine| *machine.started.last().expect("a scan"));
    assert_eq!(pc.site.engine.worker_state(), WorkerState::Running);
    // It is revoked in the middle of a scan, which ends later, and is enrolled again.
    let let_go = |pc: &mut Pc| {
        pc.site.driver.clock.advance_both_ms(MINUTE);
        let now = pc.site.driver.clock.now_ms();
        pc.site.engine.let_go(&mut pc.site.driver, &pc.site.estimator, &pc.site.timing, now);
    };
    let_go(&mut pc);
    pc.site.machine.end_scan(number);
    pc.site.set(|machine| machine.hangs = false);
    (0..60).for_each(|_| let_go(&mut pc));
    assert!(store(&pc).values.is_empty(), "nobody patches it now");
    pc.site.engine.reset(&pc.site.driver);
    let before = pc.site.scans();
    run(&mut pc, 3 * DAY);
    assert!(pc.site.scans() >= before + 3, "it scans again");
    assert!(store(&pc).holds_windows());
}
