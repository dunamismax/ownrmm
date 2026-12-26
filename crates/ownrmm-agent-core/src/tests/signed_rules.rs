//! A rule that an operator signed once, against a server that lies (`docs/spec/signed-intent.md`, `SI-76` to `SI-86`). What
//! counts is how many processes were created.

use ownrmm_proto::channel::ServerFrame;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    Action, RuleStatement, RuleTimes, SignedTrigger, TakenBack, TrustWithdraw, UtcOffset, Withdrawal, WithdrawnRule,
};
use ownrmm_proto::job::{AgentJobState, FullOffer, JobAck, JobRef, JobSignature};

use ownrmm_proto::update::Phase;

use super::journal_and_grant::make_offer;
use super::signed_jobs::{ALICE, DAY, DEVICE, HOUR, MINUTE, Machine, TENANT, anchor, job, operator, refused, signed};
use crate::os::{AgentDriver, Storage, StorageError};
use crate::sim::{FaultRule, SimulatedProcessPlan, WriteFault};
use crate::trust::{LocalTrustAction, LocalTrustOutcome, TRUST_RECORD_PATH, Trust, TrustText};

const RULE: u8 = 0x77;

/// A schedule whose slot of today was `minutes` before the PC's present time, and that may start for an hour.
fn daily(machine: &Machine, minutes: u64) -> SignedTrigger {
    let slot_min = (machine.wall() - minutes * MINUTE) / MINUTE;
    SignedTrigger::Schedule(RuleTimes {
        weekdays: 127,
        local_minute: u16::try_from(slot_min % 1440).expect("a minute of a day"),
        offsets: vec![UtcOffset { from_ms: (machine.wall() / MINUTE - 30 * 1440) * MINUTE, utc_offset_min: 0 }],
        start_within_s: 3600,
    })
}

fn alert(gap_s: u32, runs_per_day: u32) -> SignedTrigger {
    SignedTrigger::Alert { alert_kind: "disk_low".to_owned(), gap_s, runs_per_day }
}

/// What a rule's jobs run, whichever job it is.
fn offer(byte: u8, now: u64) -> FullOffer {
    let mut offer = make_offer(job(byte), now, now + 20 * DAY);
    offer.script.env.insert("GREETING".to_owned(), "yes".to_owned());
    offer.timeout_s = 86_400;
    offer
}

#[derive(Clone)]
struct Rule {
    statement: RuleStatement,
    signature: JobSignature,
}

impl Rule {
    fn new(machine: &Machine, trigger: SignedTrigger) -> Self {
        let offer = offer(1, machine.wall());
        let statement = RuleStatement {
            tenant_id: Id::from_bytes(TENANT),
            rule_id: job(RULE),
            target: None,
            every_pc: Some(true),
            signed_ms: machine.wall() - DAY,
            expires_ms: machine.wall() + 60 * DAY,
            trigger,
            action: Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("an action"),
        };
        Self::of(statement)
    }

    fn of(statement: RuleStatement) -> Self {
        let signature = JobSignature { statement: statement.sign(&operator(ALICE)).expect("signs"), salt: None };
        Self { statement, signature }
    }

    fn job(&self, byte: u8, machine: &Machine) -> ServerFrame {
        signed(offer(byte, machine.wall()), self.signature.clone())
    }

    fn taken_back(&self, machine: &Machine) -> ServerFrame {
        let withdrawal = Withdrawal {
            tenant_id: Id::from_bytes(TENANT),
            device_id: Some(Id::from_bytes(DEVICE)),
            every_pc: None,
            signed_ms: machine.wall(),
            withdrawn: TakenBack::Rule(WithdrawnRule {
                rule_id: self.statement.rule_id.clone(),
                signed_ms: self.statement.signed_ms,
            }),
        };
        let withdrawal = withdrawal.sign(&operator(ALICE)).expect("a withdrawal");
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal }))
    }

    /// As the signing tool takes a rule back: on every PC (`SI-100`).
    fn taken_back_everywhere(&self, machine: &Machine, tenant: [u8; 16]) -> ServerFrame {
        let (rule_id, signed_ms) = (self.statement.rule_id.clone(), self.statement.signed_ms);
        let withdrawal = Withdrawal {
            tenant_id: Id::from_bytes(tenant),
            device_id: None,
            every_pc: Some(true),
            signed_ms: machine.wall(),
            withdrawn: TakenBack::Rule(WithdrawnRule { rule_id, signed_ms }),
        };
        let withdrawal = withdrawal.sign(&operator(ALICE)).expect("a withdrawal");
        ServerFrame::TrustWithdraw(Box::new(TrustWithdraw { withdrawal }))
    }
}

fn accepted(byte: u8) -> JobAck {
    JobAck::Accepted { job_id: job(byte) }
}

const FINISHED: Option<(AgentJobState, Option<String>)> = Some((AgentJobState::Finished, None));

#[test]
fn si_79_si_85_a_slot_gives_one_process_whatever_the_server_offers() {
    let mut machine = Machine::in_mode();
    let rule = Rule::new(&machine, daily(&machine, 10));
    // At the moment of the process, the disk says that the slot is used.
    let storage = machine.driver.storage.clone();
    machine.driver.processes.on_spawn_once(move |_| {
        let record = Trust::read(&storage, &TrustText::Absent, 0);
        assert_eq!(record.record().map(crate::trust::TrustRecord::rules), Some(1), "SI-85");
    });
    let first = rule.job(1, &machine);
    machine.session(vec![first.clone()]);
    assert_eq!((machine.acks(1), machine.ended(1)), (vec![accepted(1)], FINISHED));
    // The same job, another job, and both again after a restart of the agent.
    let second = rule.job(2, &machine);
    machine.session(vec![first.clone(), second.clone()]);
    assert_eq!(machine.acks(2), [refused(2, "already_used", None)]);
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(3, &machine)]);
    assert_eq!(machine.acks(3), [refused(3, "already_used", None)]);
    assert_eq!(machine.spawned(), 1);
    // The window is over, and then the next slot comes.
    machine.driver.clock.advance_both_ms(HOUR);
    machine.session(vec![rule.job(4, &machine)]);
    assert_eq!(machine.acks(4), [refused(4, "outside_times", None)]);
    machine.driver.clock.advance_both_ms(23 * HOUR);
    machine.session(vec![rule.job(5, &machine), rule.job(6, &machine)]);
    assert_eq!(machine.spawned(), 2, "two jobs of one slot give one process");
}

#[test]
fn si_81_a_server_does_not_choose_the_hour() {
    let mut machine = Machine::in_mode();
    // The slot is two hours from now.
    let slot = machine.wall() + 2 * HOUR;
    machine.driver.clock.set_wall_ms(slot);
    let trigger = daily(&machine, 0);
    machine.driver.clock.set_wall_ms(slot - 2 * HOUR);
    let rule = Rule::new(&machine, trigger);
    let hours = |hours: i64| hours * i64::try_from(HOUR).expect("small");
    for (byte, lie_ms, reason) in [
        (1, 0, "outside_times"),
        (2, hours(2), "clocks_differ"),
        (3, hours(-22), "clocks_differ"),
        (4, 9 * 60_000, "outside_times"),
    ] {
        machine.lie_ms = lie_ms;
        machine.session(vec![rule.job(byte, &machine)]);
        assert_eq!(machine.acks(byte), [refused(byte, reason, None)]);
    }
    // A wrong clock of the PC is not enough either while the server is honest.
    machine.driver.clock.set_wall_ms(slot);
    machine.lie_ms = hours(-2);
    machine.session(vec![rule.job(5, &machine)]);
    assert_eq!(machine.acks(5), [refused(5, "clocks_differ", None)]);
    assert_eq!(machine.spawned(), 0);
    // When both say so it is that hour, for one run. Put back and there again: none.
    machine.lie_ms = 0;
    machine.session(vec![rule.job(6, &machine)]);
    assert_eq!(machine.spawned(), 1);
    machine.driver.clock.set_wall_ms(slot - 2 * HOUR);
    machine.session(vec![rule.job(7, &machine)]);
    machine.driver.clock.set_wall_ms(slot + MINUTE);
    machine.session(vec![rule.job(8, &machine)]);
    assert_eq!((machine.acks(8), machine.spawned()), (vec![refused(8, "already_used", None)], 1));
}

#[test]
fn si_80_alerts_that_the_server_invents_are_held_to_the_signed_limits() {
    let mut machine = Machine::in_mode();
    let rule = Rule::new(&machine, alert(300, 3));
    let mut offered = 0_u8;
    // An invented alert every ten minutes for a day and a half, with restarts of the agent.
    for round in 0..216_u32 {
        offered = 1 + offered % 0x60;
        machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: Some(1),
            exit: crate::os::ProcessExit::Exited(0),
        });
        // The journal knows the last jobs, so each gets an identifier of its own.
        let mut bytes = [0xd0; 16];
        bytes[..4].copy_from_slice(&round.to_be_bytes());
        let mut offer = offer(offered, machine.wall());
        offer.job_id = Id::from_bytes(bytes);
        offer.expires_ms = machine.wall() + 5 * MINUTE;
        machine.session(vec![signed(offer, rule.signature.clone())]);
        machine.driver.clock.advance_both_ms(10 * MINUTE);
        if round % 40 == 39 {
            machine = machine.restarted();
        }
    }
    assert_eq!(machine.spawned(), 6, "three on each of two days");
}

/// A PC that holds a job of a schedule, and whose server has not granted its start yet.
fn waiting() -> (Machine, Rule) {
    let mut machine = Machine::in_mode();
    let rule = Rule::new(&machine, daily(&machine, 10));
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!((machine.state(1), machine.asked_to_start(1)), (Some(AgentJobState::Accepted), 1));
    let mut core = machine.core.lock().expect("the server");
    core.auto_answer_start_requests = true;
    core.jobs.get_mut(&job(1)).expect("a job").start_requests.clear();
    drop(core);
    (machine, rule)
}

#[test]
fn si_79_a_job_that_waited_does_not_start_in_another_slot() {
    for restart in [false, true] {
        let (mut machine, rule) = waiting();
        if restart {
            machine = machine.restarted();
        }
        machine.driver.clock.advance_both_ms(DAY);
        machine.session(Vec::new());
        assert_eq!(machine.ended(1), Some((AgentJobState::Expired, Some("outside_times".to_owned()))));
        assert_eq!(machine.spawned(), 0);
        machine.session(vec![rule.job(2, &machine)]);
        assert_eq!(machine.ended(2), FINISHED, "the slot of today is free");
    }
}

#[test]
fn si_81_a_job_waits_while_the_clocks_differ() {
    let (mut machine, _) = waiting();
    machine.lie_ms = i64::try_from(11 * MINUTE).expect("small");
    machine.session(Vec::new());
    assert_eq!((machine.asked_to_start(1), machine.state(1)), (0, Some(AgentJobState::Accepted)));
    machine.lie_ms = 0;
    machine.session(Vec::new());
    assert_eq!((machine.spawned(), machine.ended(1)), (1, FINISHED));
}

#[test]
fn si_86_a_cancelled_run_is_a_run_and_the_rule_goes_on() {
    let (mut machine, rule) = waiting();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
    machine.core.lock().expect("the server").auto_answer_start_requests = true;
    assert_eq!(machine.ended(1), Some((AgentJobState::Cancelled, None)));
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!(machine.acks(2), [refused(2, "already_used", None)], "the operator was told that it is over");
    machine.driver.clock.advance_both_ms(DAY);
    machine.session(vec![rule.job(3, &machine)]);
    assert_eq!((machine.spawned(), machine.ended(3)), (1, FINISHED));
}

#[test]
fn si_85_a_record_that_cannot_be_written_starts_nothing_and_a_crash_uses_the_slot_up() {
    let mut machine = Machine::in_mode();
    let rule = Rule::new(&machine, daily(&machine, 10));
    // The record fails: nothing starts, and the slot is free when the disk is well again.
    machine
        .driver
        .storage
        .inject_fault(FaultRule::persistent(TRUST_RECORD_PATH, WriteFault::SyncFile(StorageError::NoSpace)));
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!((machine.spawned(), machine.state(1)), (0, Some(AgentJobState::Accepted)));
    machine.driver.storage.clear_faults();
    // The journal fails after the record was written, and the agent dies.
    machine
        .driver
        .storage
        .inject_fault(FaultRule::persistent("journal.cache", WriteFault::SyncFile(StorageError::NoSpace)));
    machine.session(Vec::new());
    machine.driver.storage.clear_faults();
    let mut machine = machine.restarted();
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), Some((AgentJobState::Interrupted, Some("already_used".to_owned()))));
    assert_eq!(machine.spawned(), 0, "SI-28, item 2: it never ran and never will");
}

#[test]
fn si_86_taking_a_rule_back_ends_what_runs_and_what_waits() {
    let mut machine = Machine::in_mode();
    machine.driver.processes.clear_plans();
    machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: None,
        exit: crate::os::ProcessExit::Exited(0),
    });
    let rule = Rule::new(&machine, alert(300, 100));
    let older = Rule::of(RuleStatement { signed_ms: rule.statement.signed_ms - 1, ..rule.statement.clone() });
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!((machine.spawned(), machine.ended(1)), (1, None), "it runs");
    machine.session(vec![older.taken_back(&machine)]);
    assert_eq!(machine.ended(1), None, "what is taken back is older than what runs");
    machine.session(vec![rule.taken_back(&machine)]);
    assert_eq!(machine.ended(1), Some((AgentJobState::Cancelled, None)));
    machine.driver.clock.advance_both_ms(DAY);
    machine.session(vec![rule.job(2, &machine), older.job(3, &machine)]);
    assert_eq!(machine.acks(2), [refused(2, "withdrawn", None)]);
    assert_eq!(machine.acks(3), [refused(3, "withdrawn", None)], "every older one is taken back too");

    let (mut machine, rule) = waiting();
    machine.core.lock().expect("the server").auto_answer_start_requests = false;
    machine.session(vec![rule.taken_back(&machine)]);
    machine.session(Vec::new());
    assert_eq!(machine.ended(1), Some((AgentJobState::Cancelled, Some("withdrawn".to_owned()))));
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_100_si_106_a_rule_is_taken_back_on_every_pc_also_before_it_was_ever_seen() {
    let taken_back = || {
        let machine = Machine::in_mode();
        let record = Trust::read(machine.driver.storage(), &TrustText::Absent, 0);
        assert_eq!(record.record().map(crate::trust::TrustRecord::taken_back), Some((0, Vec::new())));
        machine
    };
    let mut machine = taken_back();
    let rule = Rule::new(&machine, daily(&machine, 10));
    // One of another tenant says nothing here.
    machine.session(vec![rule.taken_back_everywhere(&machine, [0x99; 16])]);
    machine.session(vec![rule.taken_back_everywhere(&machine, TENANT)]);
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!((machine.acks(1), machine.spawned()), (vec![refused(1, "withdrawn", None)], 0));
    let record = Trust::read(machine.driver.storage(), &TrustText::Absent, 0);
    let known = vec![(rule.statement.rule_id.clone(), rule.statement.signed_ms)];
    assert_eq!(record.record().map(crate::trust::TrustRecord::taken_back), Some((0, known)));
    // What is signed anew is good, and the old withdrawal does nothing to it.
    let anew = Rule::of(RuleStatement { signed_ms: rule.statement.signed_ms + 1, ..rule.statement.clone() });
    machine.session(vec![rule.taken_back_everywhere(&machine, TENANT), anew.job(2, &machine)]);
    machine.session(vec![rule.taken_back_everywhere(&machine, TENANT)]);
    assert_eq!((machine.ended(2), machine.spawned()), (FINISHED, 1));

    let mut machine = taken_back();
    let rule = Rule::new(&machine, daily(&machine, 10));
    machine.session(vec![rule.taken_back_everywhere(&machine, [0x99; 16]), rule.job(1, &machine)]);
    assert_eq!((machine.ended(1), machine.spawned()), (FINISHED, 1), "another tenant's stops nothing");
}

#[test]
fn si_86_taking_a_rule_back_ends_older_runs_of_it_and_no_other_rule() {
    let mut machine = Machine::in_mode();
    machine.driver.processes.clear_plans();
    for _ in 0..2 {
        machine.driver.processes.push_plan(SimulatedProcessPlan::Run {
            output: Vec::new(),
            exit_after_ms: None,
            exit: crate::os::ProcessExit::Exited(0),
        });
    }
    let rule = Rule::new(&machine, alert(300, 100));
    let other = Rule::of(RuleStatement { rule_id: job(0x78), ..rule.statement.clone() });
    let newer = Rule::of(RuleStatement { signed_ms: rule.statement.signed_ms + 1, ..rule.statement.clone() });
    machine.session(vec![rule.job(1, &machine), other.job(2, &machine)]);
    assert_eq!((machine.spawned(), machine.ended(1), machine.ended(2)), (2, None, None), "both run");
    machine.session(vec![newer.taken_back(&machine)]);
    assert_eq!(machine.ended(1), Some((AgentJobState::Cancelled, None)), "every older statement is taken back too");
    assert_eq!(machine.ended(2), None);
}

#[test]
fn si_86_one_start_is_counted_once_however_it_ends() {
    let mut machine = Machine::in_mode();
    machine.driver.processes.clear_plans();
    machine.driver.processes.push_plan(SimulatedProcessPlan::Fail(crate::os::ProcessError::SpawnFailed));
    let run = SimulatedProcessPlan::Run {
        output: Vec::new(),
        exit_after_ms: Some(1),
        exit: crate::os::ProcessExit::Exited(0),
    };
    machine.driver.processes.push_plan(run);
    let rule = Rule::new(&machine, alert(300, 2));
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!(machine.ended(1).map(|(state, _)| state), Some(AgentJobState::FailedToStart));
    machine.driver.clock.advance_both_ms(HOUR);
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!((machine.acks(2), machine.ended(2)), (vec![accepted(2)], FINISHED), "the second of two");
    machine.driver.clock.advance_both_ms(HOUR);
    machine.session(vec![rule.job(3, &machine)]);
    assert_eq!(machine.acks(3), [refused(3, "too_often", None)]);
}

#[test]
fn si_86_an_end_that_is_tried_again_and_again_is_one_run() {
    for full in [&["journal.cache"][..], &["results.spool"], &["journal.cache", "results.spool"]] {
        // Two runs a day. The first job never begins, and its end cannot be written for ten minutes.
        let mut machine = Machine::in_mode();
        let rule = Rule::new(&machine, alert(300, 2));
        machine.core.lock().expect("the server").auto_answer_start_requests = false;
        machine.session(vec![rule.job(1, &machine)]);
        assert_eq!(machine.state(1), Some(AgentJobState::Accepted));
        for path in full {
            machine
                .driver
                .storage
                .inject_fault(FaultRule::persistent(*path, WriteFault::SyncFile(StorageError::NoSpace)));
        }
        machine.session(vec![ServerFrame::JobCancel(JobRef { job_id: job(1) })]);
        for _ in 0..10 {
            machine.driver.clock.advance_both_ms(MINUTE);
            machine.session(Vec::new());
        }
        // The ledger had the run the first time, and gets no second line for the job.
        let record = Trust::read(machine.driver.storage(), &TrustText::Absent, 0).record().expect("a record").clone();
        assert_eq!((record.rules(), record.taken_back()), (1, (0, Vec::new())));
        machine.driver.storage.clear_faults();
        machine.driver.clock.advance_both_ms(5 * MINUTE);
        let mut core = machine.core.lock().expect("the server");
        core.auto_answer_start_requests = true;
        drop(core);
        machine.session(vec![rule.job(2, &machine)]);
        assert_eq!((machine.acks(2), machine.ended(2)), (vec![accepted(2)], FINISHED));
    }
}

#[test]
fn si_71_si_86_what_waited_when_the_journal_was_lost_counts_as_a_run() {
    let (machine, rule) = waiting();
    machine.driver.storage.remove_file("journal.cache").expect("removed");
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!(machine.acks(2), [refused(2, "already_used", None)]);
    assert_eq!(machine.spawned(), 0);
}

#[test]
fn si_82_a_full_record_makes_room_by_itself() {
    let machine = Machine::in_mode();
    // Every place is taken by a rule that was over long ago.
    let long_ago = machine.wall() - 500 * DAY;
    let mut record = Trust::read(machine.driver.storage(), &TrustText::Absent, 0).record().expect("a record").clone();
    record.fill_with_rules(long_ago);
    record.write(machine.driver.storage(), machine.driver.rng(), 0).expect("written");
    let mut machine = machine.restarted();
    let rule = Rule::new(&machine, daily(&machine, 10));
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!(machine.acks(1), [refused(1, "no_room", None)]);
    // The hourly save forgets them.
    machine.driver.clock.advance_mono_ms(61 * MINUTE);
    machine.session(Vec::new());
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!(machine.ended(2), FINISHED);
}

#[test]
fn si_82_an_agent_on_probation_runs_no_rule_and_the_older_one_can_still_read() {
    let machine = Machine::in_mode();
    let rule = Rule::new(&machine, daily(&machine, 10));
    // The record says already that the candidate stays, so it takes jobs. Rules still wait for the end (`UP-19`).
    let set = |machine: &Machine, phase| *machine.driver.update_phase.lock().expect("phase") = phase;
    set(&machine, Phase::Committed);
    let mut machine = machine.restarted();
    let frames = vec![rule.job(1, &machine), rule.taken_back(&machine)];
    machine.session(frames);
    assert_eq!(machine.acks(1), [refused(1, "on_probation", None)]);
    let record = Trust::read(machine.driver.storage(), &TrustText::Absent, 0);
    assert_eq!(record.record().map(crate::trust::TrustRecord::rules), Some(0));
    set(&machine, Phase::NoUpdate);
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!(machine.ended(2), FINISHED);
}

#[test]
fn si_8_si_83_leaving_and_joining_forgets_no_slot() {
    let mut machine = Machine::in_mode();
    let rule = Rule::new(&machine, daily(&machine, 10));
    machine.session(vec![rule.job(1, &machine)]);
    assert_eq!(machine.spawned(), 1);
    assert_eq!(machine.ask(LocalTrustAction::Leave), LocalTrustOutcome::Done);
    assert_eq!(machine.ask(LocalTrustAction::Join(anchor(1))), LocalTrustOutcome::Done);
    let mut machine = machine.restarted();
    machine.session(vec![rule.job(2, &machine)]);
    assert_eq!(machine.acks(2), [refused(2, "already_used", None)]);
    // An alert waits for the mark, 20 minutes.
    let remedy = Rule::of(RuleStatement { rule_id: job(0x78), trigger: alert(300, 5), ..rule.statement });
    machine.session(vec![remedy.job(3, &machine)]);
    assert_eq!(machine.acks(3), [refused(3, "not_yet", None)]);
    machine.driver.clock.advance_both_ms(21 * MINUTE);
    machine.session(vec![remedy.job(4, &machine)]);
    assert_eq!((machine.spawned(), machine.ended(4)), (2, FINISHED));
}
