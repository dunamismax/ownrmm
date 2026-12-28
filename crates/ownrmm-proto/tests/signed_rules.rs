//! A rule that an operator signed once (`docs/spec/signed-intent.md`, `SI-76` to `SI-86`): its times, what a PC remembers of
//! it, and what a server gets out of a PC by lying. The verdicts on single statements are in `intent.rs`.
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::rule::{RULE_ENTRIES, RULE_RUNS};
use ownrmm_proto::intent::*;
use ownrmm_proto::job::{FullOffer, Interpreter, Script};
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use proptest::prelude::*;
use serde_json::Value as Json;

const VECTORS: &str = include_str!("../fixtures/intent/vectors.json");
const SECOND: u64 = 1_000;
const MINUTE: u64 = 60 * SECOND;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * HOUR;
/// A Friday, 08:00 UTC.
const NOW: u64 = 1_800_000_000_000;

fn operator() -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[2; 32])
}

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn offer() -> FullOffer {
    FullOffer {
        job_id: id(9),
        created_ms: NOW,
        expires_ms: NOW + DAY,
        timeout_s: 60,
        output_cap_bytes: 1024,
        script: Script::new(Interpreter::Powershell, "Get-Date".to_owned()),
    }
}

/// Every day at 07:45 UTC, 15 minutes before [`NOW`].
fn daily() -> RuleTimes {
    RuleTimes {
        weekdays: 127,
        local_minute: 7 * 60 + 45,
        offsets: vec![UtcOffset { from_ms: NOW - 400 * DAY, utc_offset_min: 0 }],
        start_within_s: 3600,
    }
}

const SLOT: u64 = NOW - 15 * MINUTE;

fn alert(gap_s: u32, runs_per_day: u32) -> SignedTrigger {
    SignedTrigger::Alert { alert_kind: "disk_low".to_owned(), gap_s, runs_per_day }
}

/// A list that is good for 390 days more.
fn key_list(anchor: &TrustAnchor, now_ms: u64) -> KeyList {
    let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]);
    let keys = vec![KeyEntry::for_scripts(&operator().public_key(), "Alice")];
    let (signed_ms, expires_ms) = (now_ms - 10 * DAY, now_ms + 390 * DAY);
    let list = KeyListDraft { tenant_id: id(1), serial: 1, signed_ms, expires_ms, keys };
    KeyList::read(&list.sign(&root).expect("signs"), anchor).expect("a list")
}

/// One PC and what it remembers.
#[derive(Clone)]
struct Machine {
    anchor: TrustAnchor,
    keys: KeyList,
    ledger: Ledger,
    clocks: Clocks,
    device_id: Id,
    device_key: PublicKey,
    on_probation: bool,
}

impl Machine {
    fn new() -> Self {
        let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]);
        let anchor = TrustAnchor::new(id(1), root.public_key(), 1).expect("an anchor");
        let keys = key_list(&anchor, NOW);
        let device_key = SigningKey::from_seed(KeyFamily::Device, &[3; 32]).public_key();
        let clocks = Clocks { signed_floor_ms: 0, server_ms: Some(NOW), wall_ms: NOW };
        Self { anchor, keys, ledger: Ledger::default(), clocks, device_id: id(2), device_key, on_probation: false }
    }

    fn at(&mut self, now_ms: u64) -> &mut Self {
        self.clocks = Clocks { server_ms: Some(now_ms), wall_ms: now_ms, ..self.clocks };
        self
    }

    fn pc(&self) -> Pc<'_> {
        Pc {
            anchor: &self.anchor,
            keys: Some(&self.keys),
            ledger: &self.ledger,
            clocks: self.clocks,
            device_id: &self.device_id,
            device_key: &self.device_key,
            hostname: Some("LAB-PC"),
            on_probation: self.on_probation,
        }
    }

    fn check(&self, rule: &Signed, accepted: Option<&Over>) -> Result<Authorized, Refusal> {
        check_script(&rule.asked(accepted), &self.pc())
    }

    /// Offers a run, and starts it if the PC would.
    fn run(&mut self, rule: &Signed) -> Result<Over, Refusal> {
        let authorized = self.check(rule, None)?;
        let over = authorized.allowed().over();
        let started = self.ledger.use_once(authorized)?;
        check_start(&rule.asked(Some(&over)), &self.pc(), &started).map(|_| over)
    }

    /// What is on the disk is what counts after a restart.
    fn restart(&mut self) {
        let stored = StoredTrust {
            anchor: Some(self.anchor.clone()),
            key_list: None,
            change_serial: 0,
            floor_ms: self.clocks.signed_floor_ms,
            ledger: self.ledger.clone(),
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
        };
        self.ledger = StoredTrust::from_bytes(&stored.to_bytes().expect("a record")).expect("the same").ledger;
    }
}

/// A rule's statement and what the server offers with it.
#[derive(Clone)]
struct Signed {
    statement: RuleStatement,
    offer: FullOffer,
    envelope: Envelope,
}

impl Signed {
    fn new(trigger: SignedTrigger, signed_ms: u64) -> Self {
        let offer = offer();
        let action = Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("an action");
        let statement = RuleStatement {
            tenant_id: id(1),
            rule_id: id(7),
            target: None,
            every_pc: Some(true),
            signed_ms,
            expires_ms: signed_ms + 180 * DAY,
            trigger,
            action,
        };
        Self { envelope: statement.sign(&operator()).expect("signs"), statement, offer }
    }

    fn with(&self, change: impl FnOnce(&mut RuleStatement)) -> Self {
        let mut statement = self.statement.clone();
        change(&mut statement);
        Self { envelope: statement.sign(&operator()).expect("signs"), statement, offer: self.offer.clone() }
    }

    fn asked<'a>(&'a self, accepted: Option<&'a Over>) -> Asked<'a> {
        let accepted = match accepted {
            Some(Over::Run(run)) => Some(run),
            _ => None,
        };
        Asked { offer: &self.offer, statement: Some(&self.envelope), salt: None, accepted }
    }
}

fn slot_of(over: &Over) -> u64 {
    match over {
        Over::Run(RuleRun { ran: Ran::Slot(slot_ms), .. }) => *slot_ms,
        other => panic!("no slot: {other:?}"),
    }
}

#[test]
fn si_78_the_offsets_give_the_times_that_the_zones_themselves_give() {
    let vectors: Json = serde_json::from_str(VECTORS).expect("JSON");
    let mut compared = 0;
    for case in vectors["slots"].as_array().expect("slots") {
        let name = format!("{} at minute {}", case["zone"], case["local_minute"]);
        let times = RuleTimes {
            weekdays: serde_json::from_value(case["weekdays"].clone()).expect("days"),
            local_minute: serde_json::from_value(case["local_minute"].clone()).expect("a minute"),
            offsets: serde_json::from_value(case["offsets"].clone()).expect("offsets"),
            start_within_s: 3600,
        };
        let slots: Vec<u64> = case["slots"]
            .as_str()
            .expect("text")
            .split(' ')
            .map(|text| text.parse::<u64>().expect("a number") * MINUTE)
            .collect();
        for pair in slots.windows(2) {
            let [slot, next] = pair else { continue };
            assert_eq!(times.next(*slot), Some(*next), "{name}: after {slot}");
            assert_eq!(times.latest(*next), Some(*next), "{name}: at {next}");
            assert_eq!(times.latest(*next - 1), Some(*slot), "{name}: before {next}");
            compared += 1;
        }
    }
    assert!(compared > 7_000, "{compared} slots");
}

#[test]
fn si_78_a_time_that_occurs_twice_or_not_at_all_gives_one_slot() {
    // New York in 2026, as MT-147 measured it on PostgreSQL: 02:30 on 8 March is 07:30 UTC, and 01:30 on 1 November 06:30.
    let new_york = |local_minute| RuleTimes {
        weekdays: 127,
        local_minute,
        offsets: vec![
            UtcOffset { from_ms: 1_767_225_600_000, utc_offset_min: -300 },
            UtcOffset { from_ms: 1_772_953_200_000, utc_offset_min: -240 },
            UtcOffset { from_ms: 1_793_512_800_000, utc_offset_min: -300 },
        ],
        start_within_s: 2_678_400,
    };
    let gap = new_york(150);
    let moved = 1_772_953_200_000 + 30 * MINUTE;
    assert_eq!(gap.latest(moved + DAY - 2 * HOUR), Some(moved), "07:30 UTC");
    assert_eq!(gap.window_ends(moved), moved + 23 * HOUR, "the next slot ends the window");
    let fold = new_york(90);
    let second = 1_793_512_800_000 + 30 * MINUTE;
    assert_eq!(fold.latest(second), Some(second), "06:30 UTC");
    assert_eq!(fold.latest(second - 1), Some(second - 25 * HOUR), "and not also an hour before");
}

#[test]
fn si_79_si_82_each_slot_gives_one_run() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    assert_eq!(slot_of(&pc.run(&rule).expect("the first run")), SLOT);
    for _ in 0..3 {
        assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
        pc.restart();
    }
    // The next day, and three weeks later when the PC was off: one run each, of the latest slot.
    pc.at(NOW + DAY);
    assert_eq!(slot_of(&pc.run(&rule).expect("the next day")), SLOT + DAY);
    pc.at(NOW + 22 * DAY);
    assert_eq!(slot_of(&pc.run(&rule).expect("after three weeks")), SLOT + 22 * DAY);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
    // Off over the slot, and back after its window.
    pc.at(NOW + 23 * DAY + HOUR);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::OutsideTimes);
    // After the end date, by any one clock.
    pc.at(SLOT + 180 * DAY);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::Expired(Clock::Server));
}

#[test]
fn si_81_clocks_that_are_moved_give_no_slot_twice() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    pc.run(&rule).expect("today");
    // Somebody sets the PC a week ahead, and the server agrees.
    pc.at(NOW + 7 * DAY);
    pc.run(&rule).expect("a slot of next week, early");
    // Back again: nothing until that slot is over, and that one not again.
    for day in 0..=7 {
        pc.at(NOW + day * DAY);
        assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed, "day {day}");
    }
    pc.at(NOW + 8 * DAY);
    pc.run(&rule).expect("the week after");
}

#[test]
fn si_79_a_job_keeps_the_slot_it_was_accepted_in() {
    let mut pc = Machine::new();
    let times = RuleTimes { start_within_s: 2_678_400, ..daily() };
    let rule = Signed::new(SignedTrigger::Schedule(times), NOW - 5 * DAY);
    // In the last minute before the next slot both windows are open. The earlier one is taken first.
    pc.at(SLOT + DAY - 30 * SECOND);
    let first = pc.run(&rule).expect("today's");
    assert_eq!(slot_of(&first), SLOT);
    let second = pc.run(&rule).expect("tomorrow's, which begins in 30 seconds");
    assert_eq!(slot_of(&second), SLOT + DAY);
    // A job that was accepted in one slot does not start in the next.
    let mut pc = Machine::new();
    let waits = pc.check(&rule, None).expect("accepted").allowed().over();
    pc.at(SLOT + DAY);
    assert_eq!(pc.check(&rule, Some(&waits)).unwrap_err(), Refusal::OutsideTimes);
    assert!(pc.check(&rule, None).is_ok(), "that slot is another job's");
}

#[test]
fn si_85_a_start_is_checked_again_by_the_window_and_the_clocks() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    let authorized = pc.check(&rule, None).expect("authorized");
    let twice = pc.check(&rule, None).expect("authorized");
    let started = pc.ledger.use_once(authorized).expect("written");
    assert_eq!(pc.ledger.use_once(twice), Err(Refusal::AlreadyUsed), "two checks that both passed give one start");
    let again = |pc: &Machine| check_start(&rule.asked(None), &pc.pc(), &started).map(|_| ());
    assert_eq!(again(&pc), Ok(()));
    let mut later = pc.clone();
    assert_eq!(again(later.at(SLOT + HOUR)), Err(Refusal::OutsideTimes));
    let mut apart = pc.clone();
    apart.clocks.server_ms = Some(NOW + 11 * MINUTE);
    assert_eq!(again(&apart), Err(Refusal::ClocksDiffer));
    // Another statement for the same slot is not the same start.
    let other = rule.with(|statement| statement.expires_ms += 1);
    assert_eq!(check_start(&other.asked(None), &pc.pc(), &started).map(|_| ()), Err(Refusal::AlreadyUsed));
    // Neither is one that the record does not hold.
    pc.ledger = Ledger::default();
    assert_eq!(again(&pc), Err(Refusal::AlreadyUsed));
}

#[test]
fn si_80_an_alert_that_a_server_invents_runs_no_more_often_than_was_signed() {
    let mut pc = Machine::new();
    let rule = Signed::new(alert(3600, 3), NOW - 5 * DAY);
    let mut runs = Vec::new();
    // A server that invents an alert every ten minutes, for three days.
    for step in 0..3 * 24 * 6_u64 {
        let now_ms = NOW + step * 10 * MINUTE;
        match pc.at(now_ms).run(&rule) {
            Ok(_) => runs.push(now_ms),
            Err(refusal) => assert_eq!(refusal, Refusal::TooOften),
        }
        if step % 50 == 0 {
            pc.restart();
        }
    }
    assert_eq!(runs.len(), 9);
    for (index, run) in runs.iter().enumerate() {
        assert!(runs.iter().filter(|other| (*run..*run + DAY).contains(*other)).count() <= 3);
        assert!(runs.get(index + 1).is_none_or(|next| next - run >= HOUR));
    }
    // A clock that goes back gives none back, and what it was set to does not count twice.
    pc.at(NOW + 30 * DAY).run(&rule).expect("a month ahead");
    pc.at(NOW + 4 * DAY);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::TooOften);
}

#[test]
fn si_80_an_onboarding_script_runs_once_for_each_key_of_the_pc() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Enrollment {}, NOW - 5 * DAY);
    pc.run(&rule).expect("the PC is new");
    pc.at(NOW + 90 * DAY);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
    // Signed again, also years later, when the floor has let everything else go.
    let mut renewed = rule;
    for year in 1..=3 {
        let now_ms = NOW + year * 365 * DAY;
        pc.keys = key_list(&pc.anchor, now_ms);
        pc.ledger.forget_ended(now_ms);
        renewed = Signed::new(SignedTrigger::Enrollment {}, now_ms);
        assert_eq!(pc.at(now_ms).run(&renewed).unwrap_err(), Refusal::AlreadyUsed, "SI-82: it is never dropped");
    }
    // The PC enrolled anew and made another key (MT-152, item 6).
    pc.device_key = SigningKey::from_seed(KeyFamily::Device, &[4; 32]).public_key();
    pc.run(&renewed).expect("another device");
    assert_eq!(pc.run(&renewed).unwrap_err(), Refusal::AlreadyUsed);
}

#[test]
fn si_82_a_newer_signature_replaces_an_older_one() {
    let mut pc = Machine::new();
    let old = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    let new = old.with(|statement| statement.signed_ms += DAY);
    // Until the new one was used, the old one is good (SI-88).
    assert!(pc.check(&old, None).is_ok());
    pc.run(&new).expect("the new one");
    pc.at(NOW + DAY);
    assert_eq!(pc.run(&old).unwrap_err(), Refusal::Superseded);
    // Also one that lives longer than the new one, for as long as it does.
    let long = old.with(|statement| statement.expires_ms = statement.signed_ms + 390 * DAY);
    pc.ledger.forget_ended(NOW + 385 * DAY);
    pc.at(NOW + 384 * DAY);
    assert_eq!(pc.run(&long).unwrap_err(), Refusal::Superseded);
    // Signing again gives no second run in a slot, and no alert inside the gap; the count of a day starts again.
    let mut pc = Machine::new();
    pc.run(&old).expect("today's run");
    assert_eq!(pc.run(&new).unwrap_err(), Refusal::AlreadyUsed);
    let mut pc = Machine::new();
    let often = Signed::new(alert(3600, 1), NOW - 5 * DAY);
    let signed_again = often.with(|statement| statement.signed_ms = NOW);
    pc.run(&often).expect("once a day");
    assert_eq!(pc.at(NOW + 59 * MINUTE).run(&signed_again).unwrap_err(), Refusal::TooOften, "the gap holds");
    assert_eq!(pc.at(NOW + HOUR).run(&often).unwrap_err(), Refusal::TooOften);
    pc.run(&signed_again).expect("a person has looked");
}

#[test]
fn si_82_a_newer_signature_counts_its_own_runs_and_keeps_the_latest() {
    let mut pc = Machine::new();
    let old = Signed::new(alert(3600, 3), NOW - 5 * DAY);
    let new = old.with(|statement| statement.signed_ms = NOW - DAY);
    for hour in 0..3 {
        pc.at(NOW + hour * HOUR).run(&old).expect("one of three");
    }
    assert_eq!(pc.at(NOW + 3 * HOUR).run(&old).unwrap_err(), Refusal::TooOften);
    // The latest run of the old one counts for the gap and for the day, and the two before do not.
    pc.run(&new).expect("a person has looked");
    pc.at(NOW + 4 * HOUR).run(&new).expect("the second of its own");
    assert_eq!(pc.at(NOW + 5 * HOUR).run(&new).unwrap_err(), Refusal::TooOften);
    pc.at(NOW + 26 * HOUR).run(&new).expect("a day after the last run of the old one");
    // Also when the older one was taken back in between.
    let mut pc = Machine::new();
    pc.run(&old).expect("a run");
    let withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: id(7), signed_ms: NOW - 2 * DAY });
    pc.ledger.take_back(&withdrawn).expect("room");
    assert_eq!(pc.at(NOW + MINUTE).run(&new).unwrap_err(), Refusal::TooOften, "the gap holds");
    pc.at(NOW + HOUR).run(&new).expect("after the gap");
}

#[test]
fn si_82_a_slot_never_goes_back_and_the_latest_run_is_never_the_one_to_go() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    let waits = pc.check(&rule, None).expect("accepted").allowed().over();
    pc.at(NOW + DAY).run(&rule).expect("the next slot");
    // The job of yesterday ends only now.
    pc.ledger.over(&waits);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);

    let mut pc = Machine::new();
    let remedy = Signed::new(alert(2 * 86_400, 100), NOW - 5 * DAY);
    for minute in 0..RULE_RUNS as u64 + 5 {
        let ran = Ran::Alert(NOW + minute * MINUTE);
        pc.ledger.over(&Over::Run(RuleRun { rule_id: id(7), signed_ms: NOW - 5 * DAY, ran }));
    }
    // None of the day's hundred counts any more, and only the latest run holds the gap.
    let last = NOW + (RULE_RUNS as u64 + 4) * MINUTE;
    assert_eq!(pc.at(last + 2 * DAY - 1).run(&remedy).unwrap_err(), Refusal::TooOften);
    pc.at(last + 2 * DAY).run(&remedy).expect("two days after the latest");
}

#[test]
fn si_82_a_record_that_no_agent_writes_is_not_read() {
    let entry = |runs: &str| format!(r#"{{"runs":[{runs}],"signed_ms":1,"slot_ms":0,"withdrawn":false}}"#);
    let read = |rules: String| {
        serde_json::from_str::<Ledger>(&format!(r#"{{"entries":{{}},"mark_ms":0,"rules":{{{rules}}}}}"#)).is_ok()
    };
    let one = |runs: &str| format!(r#""{}":{}"#, id(7), entry(runs));
    assert!(read(one("1,2,2,3")));
    assert!(!read(one("2,1")), "runs out of order");
    let many = |count: usize| (0..count).map(|run| run.to_string()).collect::<Vec<_>>().join(",");
    assert!(read(one(&many(RULE_RUNS))) && !read(one(&many(RULE_RUNS + 1))));
    let rules = |count: usize| {
        let named = (0..count as u128).map(|rule| format!(r#""{}":{}"#, Id::from_bytes(rule.to_be_bytes()), entry("")));
        named.collect::<Vec<_>>().join(",")
    };
    assert!(read(rules(RULE_ENTRIES)) && !read(rules(RULE_ENTRIES + 1)));
}

#[test]
fn si_20_a_statement_that_can_be_read_in_another_form_is_refused() {
    let pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    let onboarding = Signed::new(SignedTrigger::Enrollment {}, NOW - 5 * DAY);
    for (rule, from, to) in [
        (&onboarding, r#"{"type":"enrollment"}"#.to_owned(), r#"["enrollment"]"#),
        (&rule, r#"{"from_ms":FROM,"utc_offset_min":0}"#.replace("FROM", &(NOW - 400 * DAY).to_string()), "[1,0]"),
    ] {
        let text = String::from_utf8(rule.envelope.payload.0.clone()).expect("text");
        assert!(text.contains(&from), "{text}");
        let payload = text.replace(&from, to).into_bytes();
        let key_id = operator().public_key().key_id();
        let envelope =
            Envelope::seal(&operator(), ownrmm_proto::sign::Purpose::Script, &key_id, payload).expect("seals");
        let other = Signed { envelope, ..rule.clone() };
        assert_eq!(pc.check(&other, None).unwrap_err(), Refusal::Malformed);
    }
}

#[test]
fn si_82_a_changed_trigger_counts_by_itself() {
    let mut pc = Machine::new();
    let schedule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    pc.run(&schedule).expect("a slot");
    let onboarding = schedule.with(|statement| {
        (statement.signed_ms, statement.trigger) = (NOW - 4 * DAY, SignedTrigger::Enrollment {});
    });
    pc.run(&onboarding).expect("the onboarding");
    let back = schedule.with(|statement| statement.signed_ms = NOW - 3 * DAY);
    assert_eq!(pc.run(&back).unwrap_err(), Refusal::AlreadyUsed, "the slot stays used");
}

#[test]
fn si_82_what_is_remembered_outlives_every_signature_it_counts_for() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    pc.run(&rule).expect("a run");
    let life = 400 * DAY + 10 * MINUTE;
    let until = NOW - 5 * DAY + life + DAY;
    pc.ledger.forget_ended(until - 1);
    assert_eq!(pc.ledger.rules().len(), 1);
    pc.ledger.forget_ended(until);
    assert_eq!(pc.ledger.rules().len(), 0);

    // The last run counts for nine days more, because a signature that was made later can still be alive for the same slot.
    let late = rule.with(|statement| statement.expires_ms = statement.signed_ms + 400 * DAY);
    pc.at(NOW + 389 * DAY).run(&late).expect("a run right before the end");
    pc.ledger.forget_ended(until + HOUR);
    assert_eq!(pc.ledger.rules().len(), 1);
    pc.ledger.forget_ended(SLOT + 389 * DAY + 10 * DAY - 1);
    assert_eq!(pc.ledger.rules().len(), 1);
    pc.ledger.forget_ended(SLOT + 389 * DAY + 10 * DAY);
    assert_eq!(pc.ledger.rules().len(), 0);
}

#[test]
fn si_82_a_full_record_runs_no_rule_that_it_does_not_know() {
    let mut pc = Machine::new();
    let known = Signed::new(alert(3600, 5), NOW - 5 * DAY);
    pc.run(&known).expect("a run");
    for number in 1..RULE_ENTRIES {
        let mut bytes = [0xee; 16];
        bytes[..8].copy_from_slice(&(number as u64).to_be_bytes());
        let run = RuleRun { rule_id: Id::from_bytes(bytes), signed_ms: NOW, ran: Ran::Slot(NOW) };
        pc.ledger.over(&Over::Run(run));
    }
    assert_eq!(pc.ledger.rules().len(), RULE_ENTRIES);
    let other = known.with(|statement| statement.rule_id = id(8));
    assert_eq!(pc.check(&other, None).unwrap_err(), Refusal::NoRoom, "said at the offer");
    assert_eq!(pc.run(&other).unwrap_err(), Refusal::NoRoom);
    let withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: id(8), signed_ms: NOW });
    assert_eq!(pc.ledger.take_back(&withdrawn), Err(Refusal::NoRoom));
    pc.at(NOW + 2 * HOUR).run(&known).expect("one that it knows goes on");
    pc.restart();
}

#[test]
fn si_82_the_largest_record_fits() {
    let mut ledger = Ledger::default();
    for rule in 0..RULE_ENTRIES as u64 {
        let mut bytes = [0xee; 16];
        bytes[..8].copy_from_slice(&rule.to_be_bytes());
        for run in 0..RULE_RUNS as u64 + 5 {
            let ran = Ran::Alert(NOW + run * MINUTE);
            ledger.over(&Over::Run(RuleRun { rule_id: Id::from_bytes(bytes), signed_ms: NOW, ran }));
        }
    }
    let pc = Machine::new();
    let stored = StoredTrust {
        anchor: Some(pc.anchor),
        key_list: None,
        change_serial: 0,
        floor_ms: NOW,
        ledger,
        protection_floor: None,
        exceptions_list: None,
        newest_exceptions: None,
        removal_in_progress: None,
    };
    let bytes = stored.to_bytes().expect("it fits");
    // Half of the room is left for the key list, the ledger and what `P4.7b` adds (SI-56, item 2).
    assert!(bytes.len() < TRUST_RECORD_BYTES / 2, "{} bytes", bytes.len());
    assert_eq!(StoredTrust::from_bytes(&bytes), Ok(stored));
}

#[test]
fn si_82_a_record_that_knows_no_rule_is_one_that_an_older_agent_reads() {
    let mut pc = Machine::new();
    let format = |pc: &Machine| -> (u64, bool) {
        let ledger = pc.ledger.clone();
        let stored = StoredTrust {
            anchor: Some(pc.anchor.clone()),
            key_list: None,
            change_serial: 0,
            floor_ms: 0,
            ledger,
            protection_floor: None,
            exceptions_list: None,
            newest_exceptions: None,
            removal_in_progress: None,
        };
        let json: Json = serde_json::from_slice(&stored.to_bytes().expect("a record")).expect("JSON");
        (json["format"].as_u64().expect("a number"), json["ledger"].get("rules").is_some())
    };
    assert_eq!(format(&pc), (1, false));
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    pc.on_probation = true;
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::OnProbation);
    pc.on_probation = false;
    pc.run(&rule).expect("a run");
    assert_eq!(format(&pc), (2, true));
    // Each format says which of the two it is, and nothing passes for the other.
    let ledger = pc.ledger.clone();
    let stored = StoredTrust {
        anchor: Some(pc.anchor.clone()),
        key_list: None,
        change_serial: 0,
        floor_ms: 0,
        ledger,
        protection_floor: None,
        exceptions_list: None,
        newest_exceptions: None,
        removal_in_progress: None,
    };
    let text = String::from_utf8(stored.to_bytes().expect("a record")).expect("text");
    assert!(StoredTrust::from_bytes(text.replace("\"format\":2", "\"format\":1").as_bytes()).is_err());
}

#[test]
fn si_83_a_new_record_forgets_nothing_and_cures_a_clock_that_was_far_ahead() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    let remedy = Signed::new(alert(3600, 5), NOW - 5 * DAY).with(|statement| statement.rule_id = id(8));
    pc.at(NOW + 100 * DAY);
    pc.run(&rule).expect("a slot far ahead");
    pc.run(&remedy).expect("a run far ahead");
    pc.at(NOW);
    pc.ledger = pc.ledger.clone().into_new_record(NOW);
    let mark = NOW + 20 * MINUTE;
    assert_eq!(pc.ledger.mark_ms(), mark);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
    assert_eq!(pc.run(&remedy).unwrap_err(), Refusal::NotYet);
    assert_eq!(pc.at(mark + HOUR - 1).run(&remedy).unwrap_err(), Refusal::TooOften);
    pc.at(mark + HOUR).run(&remedy).expect("an hour after the mark");
    pc.at(NOW + DAY).run(&rule).expect("the next slot");
}

#[test]
fn si_83_a_new_record_under_a_clock_that_is_behind_gives_nothing_back() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - HOUR);
    let remedy = Signed::new(alert(7200, 5), NOW - HOUR).with(|statement| statement.rule_id = id(8));
    let gone = rule.with(|statement| statement.rule_id = id(9));
    pc.run(&rule).expect("today's slot");
    pc.run(&remedy).expect("a run");
    pc.ledger.take_back(&TakenBack::Rule(WithdrawnRule { rule_id: id(9), signed_ms: NOW - HOUR })).expect("room");
    // The PC's clock says that it is three hours ago when an administrator starts a new record, and the server agrees.
    pc.ledger = pc.ledger.clone().into_new_record(NOW - 3 * HOUR);
    pc.at(NOW + 5 * MINUTE);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
    assert_eq!(pc.run(&remedy).unwrap_err(), Refusal::TooOften);
    assert_eq!(pc.run(&gone).unwrap_err(), Refusal::Withdrawn);
}

#[test]
fn si_86_a_rule_that_is_taken_back_and_a_run_that_never_was() {
    let mut pc = Machine::new();
    let rule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
    // A job that ends without a process uses up its slot, and not the rule.
    let over = pc.check(&rule, None).expect("accepted").allowed().over();
    pc.ledger.over(&over);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::AlreadyUsed);
    pc.at(NOW + DAY).run(&rule).expect("the next slot");

    let taken_back = |signed_ms| TakenBack::Rule(WithdrawnRule { rule_id: id(7), signed_ms });
    let older = pc.ledger.clone();
    pc.ledger.take_back(&taken_back(NOW - 6 * DAY)).expect("room");
    assert_eq!(pc.ledger, older, "what is older than the statement in use changes nothing");
    pc.ledger.take_back(&taken_back(NOW - 5 * DAY)).expect("room");
    pc.at(NOW + 2 * DAY);
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::Withdrawn);
    assert_eq!(pc.run(&rule.with(|statement| statement.signed_ms -= 1)).unwrap_err(), Refusal::Withdrawn);
    pc.restart();
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::Withdrawn);
    pc.run(&rule.with(|statement| statement.signed_ms = NOW)).expect("signed again");
    // One that this PC never saw.
    let mut pc = Machine::new();
    pc.ledger.take_back(&taken_back(NOW - 5 * DAY)).expect("room");
    assert_eq!(pc.run(&rule).unwrap_err(), Refusal::Withdrawn);
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(64))]

    /// Whatever a server offers, whenever it says it is, and however the PC's clock is moved: no more runs than were
    /// signed for (SI-81, item 4).
    #[test]
    fn si_81_no_order_of_clocks_and_offers_gives_more_runs_than_were_signed(
        steps in prop::collection::vec((0..30 * 24 * 60_u64, -12..=12_i64, any::<bool>(), 0..6_u8), 1..200)
    ) {
        let mut pc = Machine::new();
        let schedule = Signed::new(SignedTrigger::Schedule(daily()), NOW - 5 * DAY);
        let remedy = Signed::new(alert(7200, 4), NOW - 5 * DAY).with(|statement| statement.rule_id = id(8));
        let mut slots = std::collections::BTreeSet::new();
        let mut remedies: Vec<u64> = Vec::new();
        for (minute, skew, restarts, what) in steps {
            let wall_ms = NOW + minute * MINUTE;
            pc.clocks.wall_ms = wall_ms;
            pc.clocks.server_ms = wall_ms.checked_add_signed(skew * 60_000);
            if restarts {
                pc.restart();
            }
            if what < 3 {
                if let Ok(over) = pc.run(&schedule) {
                    let slot = slot_of(&over);
                    prop_assert!(slots.insert(slot), "a slot gave two runs");
                    prop_assert!(skew.abs() <= 10);
                    prop_assert!(wall_ms + MINUTE >= slot && wall_ms < slot + HOUR, "outside its window");
                }
            } else if pc.run(&remedy).is_ok() {
                prop_assert!(remedies.last().is_none_or(|last| wall_ms >= last + 2 * HOUR), "inside the gap");
                remedies.push(wall_ms);
                prop_assert!(remedies.iter().filter(|run| **run + DAY > wall_ms).count() <= 4, "too many in a day");
            }
        }
    }
}
