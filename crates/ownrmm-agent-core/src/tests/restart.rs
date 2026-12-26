//! Restarts by policy, with people who come, go and answer (`docs/spec/patching.md`, `WU-72` to `WU-83`, `WU-152` to
//! `WU-160`; `P3.2d2`).
//!
//! **Every test checks the promise of `WU-73` by itself:** at each call that would restart the PC, [`House::step`] looks at
//! what the people had on their screens, and not at what the agent thinks.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::{Arc, Mutex, MutexGuard};

use ownrmm_proto::encoding::Id;
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{
    ApprovalLimit, AwaySessions, EnforcementMode, MaintenanceWindow, RestartPolicy, ScalarOverride, UpdateDecision,
    Weekday, WindowsUpdatePolicyDocument,
};

use super::notice::{SimDesk, person};
use super::patch::*;
use super::patch_plan::Pc;
use super::patch_work::*;
use crate::clock::{MonotonicClock, ServerTimeEstimator, WallClock};
use crate::notice::{
    Answer, Kept, Listener, NoticeBackend, NoticeContent, NoticeEngine, NoticeFacts, NoticeFault, NoticeKind, Round,
    Said,
};
use crate::os::{AgentDriver, LogEvent, StorageError};
use crate::patch::*;
use crate::restart::{Moment, RestartEngine};
use crate::sim::{FaultRule, SimulatedClock, WriteFault};
use ownrmm_policy::UpdateSettings;

const DAY: u64 = 24 * HOUR;
/// What the policy of these tests promises.
const NOTICE: u64 = 30 * MINUTE;

/// The notice thread without a thread: it looks when the test says so.
#[derive(Debug, Default)]
pub(super) struct RoomState {
    round: Round<SimDesk>,
    desk: SimDesk,
    order: Option<NoticeContent>,
    facts: Option<NoticeFacts>,
    asked: u64,
    /// Each notice that was ordered, in awake time.
    shows: Vec<(u64, NoticeKind)>,
    /// The thread hangs, or is not there.
    is_dead: bool,
    /// It is so slow that it looks only at every so many turns of the loop.
    looks_every: u32,
    turns: u32,
    /// It looks by itself whenever it is asked, at the time of this clock.
    clock: Option<Arc<SimulatedClock>>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct Room(Arc<Mutex<RoomState>>);

impl Room {
    /// With these people, whose programs the caller has to answer for.
    pub(super) fn with(desk: SimDesk) -> Self {
        let room = Self::default();
        room.state().desk = desk;
        room
    }

    /// Lets it look by itself.
    pub(super) fn lives_by(&self, clock: &Arc<SimulatedClock>) {
        self.state().clock = Some(Arc::clone(clock));
    }

    fn state(&self) -> MutexGuard<'_, RoomState> {
        self.0.lock().expect("the room")
    }

    pub(super) fn look(&self) {
        let mut state = self.state();
        state.turns += 1;
        let is_its_turn = state.turns.is_multiple_of(state.looks_every.max(1));
        let RoomState { round, desk, order, facts, asked, is_dead, .. } = &mut *state;
        if *is_dead || !is_its_turn {
            return;
        }
        let now = desk.pc().now_ms;
        // As many looks as there are people to start a process for.
        for _ in 0..4 {
            round.look(desk);
        }
        *facts = order.is_some().then(|| round.facts(*asked, now));
    }
}

impl NoticeBackend for Room {
    fn show(&mut self, content: &NoticeContent, waits_for_away: bool) {
        let mut state = self.state();
        let RoomState { round, desk, order, facts, shows, .. } = &mut *state;
        shows.push((desk.pc().now_ms, content.kind));
        round.begin(desk, Some((content.clone(), waits_for_away)));
        (*order, *facts) = (Some(content.clone()), None);
    }

    fn withdraw(&mut self) {
        let mut state = self.state();
        let RoomState { round, desk, order, facts, .. } = &mut *state;
        round.begin(desk, None);
        (*order, *facts) = (None, None);
    }

    fn ask(&mut self) -> u64 {
        let mut state = self.state();
        state.asked += 1;
        state.round.list_again();
        state.asked
    }

    fn facts(&self) -> Option<NoticeFacts> {
        let clock = self.state().clock.clone();
        if let Some(clock) = clock {
            self.state().desk.pc().now_ms = clock.now_ms();
            self.look();
        }
        self.state().facts.clone()
    }

    fn is_open(&self, _now_ms: u64) -> bool {
        self.state().round.is_open()
    }
}

/// A PC with an update that waits for its restart, and the people who use it.
struct House {
    pc: Pc,
    desk: SimDesk,
    room: Room,
    engine: RestartEngine,
    /// When each process said that it was shown, in awake time, and whether it answered *Restart now*.
    seen: BTreeMap<usize, (u64, bool)>,
    /// People whose programs say nothing.
    silent: BTreeSet<u64>,
    is_at_work: bool,
    is_briefly_at_work: bool,
    is_changing: bool,
    is_connected: bool,
    boots: u8,
}

pub(super) fn document(restarts: RestartPolicy) -> WindowsUpdatePolicyDocument {
    let always = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, 1_440).expect("always");
    WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Enforce)),
        maintenance_windows: Some(ScalarOverride::unlocked(vec![always])),
        restart_policy: Some(ScalarOverride::unlocked(restarts)),
        notice_minutes: Some(ScalarOverride::unlocked(NOTICE / MINUTE)),
        snooze_minutes: Some(ScalarOverride::unlocked(60)),
        snooze_limit: Some(ScalarOverride::unlocked(2)),
        ..WindowsUpdatePolicyDocument::default()
    }
}

impl House {
    /// The update was installed a moment ago, and the agent has run for longer than half an hour.
    fn new(people: &[u64], document: WindowsUpdatePolicyDocument) -> Self {
        let mut house = Self::before(people, document);
        house.is_at_work = true;
        house.run(40 * MINUTE);
        assert_eq!(house.pc.site.states(), [(who(1, 1), OutcomeState::RestartPending)]);
        assert!(
            house.shows().is_empty() && house.restarts() == 0,
            "nothing in the first half hour, or beside a script"
        );
        house.is_at_work = false;
        house
    }

    fn before(people: &[u64], document: WindowsUpdatePolicyDocument) -> Self {
        let mut pc = Pc::new(vec![downloaded(1)]);
        pc.take(document, Vec::new());
        pc.site.set(|machine| machine.outcome = operation(2, true, vec![item(2, 0, true)]));
        let desk = SimDesk::with(people);
        let room = Room::with(desk.clone());
        pc.site.driver.notices = Some(Box::new(room.clone()));
        let engine = RestartEngine::open(pc.site.engine.restart_notes(), 0);
        Self {
            pc,
            desk,
            room,
            engine,
            seen: BTreeMap::new(),
            silent: BTreeSet::new(),
            is_at_work: false,
            is_briefly_at_work: false,
            is_changing: false,
            is_connected: false,
            boots: 1,
        }
    }

    /// One turn of the agent's loop, `ms` after the last one.
    fn step(&mut self, ms: u64) {
        self.pc.site.driver.clock.advance_both_ms(ms);
        self.look();
    }

    fn look(&mut self) {
        let awake = self.pc.site.driver.awake_ms();
        self.desk.pc().now_ms = awake;
        self.people_see();
        self.room.look();
        self.pc.tick();
        let site = &mut self.pc.site;
        let rules = site.engine.restart_rules().cloned();
        let moment = Moment {
            rules: rules.as_ref(),
            window: site.engine.open_window(),
            need: site.engine.restart_need(),
            is_at_work: self.is_at_work || self.is_changing,
            is_briefly_at_work: self.is_briefly_at_work,
            is_changing: self.is_changing,
            on_battery: site.driver.on_battery,
            is_connected: self.is_connected,
        };
        let before = site.driver.restarts.len();
        // What is on the screens when the call comes. A call that Windows refuses takes it away in the same turn.
        let on_screens: Vec<bool> = {
            let pc = self.desk.pc();
            pc.processes.iter().map(|process| !process.was_ended && !process.is_gone).collect()
        };
        self.engine.tick(&mut site.driver, &site.estimator, &mut site.engine, &moment);
        if site.driver.restarts.len() > before {
            self.check_the_promise(&on_screens);
        }
    }

    /// The program of everybody who has one says that it is on the screen.
    fn people_see(&mut self) {
        let now = self.desk.pc().now_ms;
        let count = self.desk.pc().processes.len();
        for index in 0..count {
            let (logon, is_there) = {
                let pc = self.desk.pc();
                (pc.processes[index].logon - 100, !pc.processes[index].was_ended && !pc.processes[index].is_gone)
            };
            if is_there && !self.seen.contains_key(&index) && !self.silent.contains(&logon) {
                self.seen.insert(index, (now, false));
                self.desk.say(index, Said::Shown);
            }
        }
    }

    /// `WU-73`, from the outside: whoever is signed in now sees a notice that was there for its whole time, or has agreed to it.
    fn check_the_promise(&self, on_screens: &[bool]) {
        let pc = self.desk.pc();
        let said_people = *self.pc.site.driver.restarts.last().expect("a call");
        assert_eq!(said_people, !pc.people.is_empty(), "whether Windows may end programs");
        for person in &pc.people {
            let mut own = pc.processes.iter().enumerate().filter(|(_, process)| process.logon == person.logon.id);
            let on_screen = own.rfind(|(index, _)| on_screens.get(*index) == Some(&true));
            let Some((index, _)) = on_screen else { panic!("{person:?} has no notice, and the PC restarts") };
            let (since, agrees) = self.seen.get(&index).copied().expect("it was shown");
            let had = pc.now_ms - since;
            assert!(agrees || had >= NOTICE, "{person:?} had {had} ms and did not agree");
        }
    }

    fn run(&mut self, ms: u64) {
        for _ in 0..ms / 1_000 {
            self.step(1_000);
        }
    }

    /// Runs until the agent asks for a restart, and says how long that took.
    fn until_restart(&mut self, at_most: u64) -> u64 {
        let (before, began) = (self.restarts(), self.pc.site.driver.clock.now_ms());
        while self.restarts() == before {
            self.step(1_000);
            let took = self.pc.site.driver.clock.now_ms() - began;
            assert!(took <= at_most, "no restart in {at_most} ms: {:?}", self.restart());
        }
        self.pc.site.driver.clock.now_ms() - began
    }

    fn restarts(&self) -> usize {
        self.pc.site.driver.restarts.len()
    }

    fn shows(&self) -> Vec<(u64, NoticeKind)> {
        self.room.state().shows.clone()
    }

    /// Answers the notice that this person has on the screen.
    fn answer(&mut self, logon: u64, answer: Answer) {
        let index = {
            let pc = self.desk.pc();
            let is_theirs = |process: &super::notice::Process| process.logon == 100 + logon && !process.was_ended;
            pc.processes.iter().rposition(is_theirs).expect("a notice")
        };
        self.desk.say(index, Said::Answer(answer));
        if answer == Answer::RestartNow {
            self.seen.get_mut(&index).expect("shown").1 = true;
        }
    }

    fn restart(&self) -> RestartReport {
        self.pc.site.report().restart
    }

    fn stands(&self) -> (RestartState, Option<RestartProblem>) {
        match self.restart() {
            RestartReport::Needed(needed) => (needed.state, needed.problem),
            other => panic!("{other:?}"),
        }
    }

    /// The agent's process ends, and with it every notice. The next one starts.
    fn restart_agent(&mut self) {
        {
            let mut state = self.room.state();
            let RoomState { round, desk, order, facts, .. } = &mut *state;
            round.begin(desk, None);
            (*order, *facts) = (None, None);
        }
        self.pc.site.restart_agent();
        let now = self.pc.site.driver.clock.now_ms();
        self.engine = RestartEngine::open(self.pc.site.engine.restart_notes(), now);
    }

    /// The PC boots: everybody is signed out, and Windows says about the update what `state` says.
    fn boot(&mut self, still_waits: bool) {
        self.boots += 1;
        self.desk.pc().people.clear();
        let boot = boot(self.boots);
        let after = RawUpdate { installed: Some(!still_waits), restart_required: Some(still_waits), ..downloaded(1) };
        self.pc.site.set(|machine| {
            machine.environment.boot = boot;
            let answer = found(2, &[], vec![after]).expect("a search");
            machine.checks.insert(who(1, 1), answer);
            if !still_waits {
                machine.search = Some(found(2, &[], Vec::new()));
            }
        });
        self.restart_agent();
    }
}

// ---------------------------------------------------------------------------------------------------------
// As it should be
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_73_everybody_has_the_whole_time_and_then_the_pc_restarts_once() {
    let mut house = House::new(&[1, 2], document(RestartPolicy::Notify));
    let took = house.until_restart(HOUR);
    assert!((NOTICE..NOTICE + MINUTE).contains(&took), "{took}");
    assert_eq!(house.stands(), (RestartState::Restarting, None));
    assert_eq!(house.shows().len(), 1);
    // The PC restarts, the update is there, and nothing more happens.
    house.boot(false);
    house.desk.pc().people = vec![person(1)];
    house.run(3 * HOUR);
    assert_eq!((house.restarts(), house.shows().len()), (1, 1));
    assert_eq!(house.restart(), RestartReport::None);
}

#[test]
fn wu_74_with_nobody_there_it_restarts_only_while_a_window_is_open() {
    let mut house = House::new(&[], document(RestartPolicy::Notify));
    let took = house.until_restart(HOUR);
    assert!(took < MINUTE, "nobody has to be asked: {took}");
    assert_eq!(house.pc.site.driver.restarts, [false], "so Windows refuses if somebody is there after all");

    // The same with a window that has closed since.
    let mut house = House::new(&[], document(RestartPolicy::Notify));
    let sunday = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    let closed = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(vec![sunday])),
        ..document(RestartPolicy::Notify)
    };
    house.pc.take(closed, Vec::new());
    house.run(5 * HOUR);
    assert_eq!(house.restarts(), 0);
    // Somebody comes. At any time of day they get their notice.
    house.desk.pc().people = vec![person(1)];
    house.until_restart(HOUR);
}

#[test]
fn wu_74_suppress_and_observe_never_restart_and_show_nothing() {
    let observing = WindowsUpdatePolicyDocument {
        enforcement_mode: Some(ScalarOverride::unlocked(EnforcementMode::Observe)),
        ..document(RestartPolicy::Notify)
    };
    for (name, document) in [("suppress", document(RestartPolicy::Suppress)), ("observe", observing)] {
        for people in [&[][..], &[1]] {
            let mut house = House::new(people, self::document(RestartPolicy::Notify));
            house.pc.take(document.clone(), Vec::new());
            house.run(8 * HOUR);
            assert_eq!((house.restarts(), house.shows().len()), (0, 0), "{name}");
            assert_eq!(house.stands(), (RestartState::Pending, None), "{name}");
        }
    }
}

#[test]
fn wu_76_wu_80_a_snooze_counts_for_all_and_is_kept_through_a_restart_of_the_agent() {
    let mut house = House::new(&[1, 2], document(RestartPolicy::Notify));
    house.run(5 * MINUTE);
    house.answer(1, Answer::RestartNow);
    house.answer(2, Answer::Snooze);
    house.run(MINUTE);
    assert_eq!(house.stands().0, RestartState::Snoozed);
    let RestartReport::Needed(needed) = house.restart() else { panic!("needed") };
    let ends_ms = needed.until_ms.expect("its end");
    assert_eq!(needed.snoozes_used, 1);
    // A new process, without a connection for a while: the whole hour counts again.
    house.restart_agent();
    let estimator = std::mem::take(&mut house.pc.site.estimator);
    house.run(20 * MINUTE);
    house.pc.site.estimator = estimator;
    house.run(35 * MINUTE);
    assert_eq!(house.shows().len(), 1, "it is not over");
    let took = house.until_restart(2 * HOUR);
    let now = house.pc.site.driver.clock.unix_ms();
    assert!(now >= ends_ms + NOTICE && took > NOTICE);
    let RestartReport::Needed(needed) = house.restart() else { panic!("needed") };
    assert_eq!(needed.snoozes_used, 1, "and it still counts");
}

#[test]
fn wu_76_when_everybody_agrees_it_restarts_at_once_and_one_alone_changes_nothing() {
    let mut house = House::new(&[1, 2], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.answer(1, Answer::RestartNow);
    house.run(5 * MINUTE);
    assert_eq!((house.restarts(), house.stands().0), (0, RestartState::Noticing));
    house.answer(2, Answer::RestartNow);
    assert!(house.until_restart(MINUTE) < 20_000);
}

#[test]
fn wu_74_in_a_window_there_is_no_snooze_and_the_notice_ends_before_the_window_does() {
    // `NOW_MS` is a Tuesday, 00:53. The window is open until 03:00.
    let hours = |start, length| {
        let window = MaintenanceWindow::new([Weekday::Tuesday], start, length).expect("a window");
        WindowsUpdatePolicyDocument {
            maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
            ..document(RestartPolicy::WindowOnly)
        }
    };
    let start = NOW_MS % DAY / MINUTE;
    let until = |minutes: u64| u16::try_from(start + minutes).expect("a length");
    let mut house = House::new(&[1], hours(0, until(120)));
    house.run(MINUTE);
    assert_eq!(house.room.state().order.as_ref().map(|content| content.snooze_minutes), Some(0));
    house.until_restart(HOUR);
    // 41 minutes have passed when the restart becomes possible. With less than 35 minutes left there is no notice.
    let mut house = House::new(&[1], hours(0, until(41 + 34)));
    house.run(DAY);
    assert_eq!((house.restarts(), house.shows().len()), (0, 0));
}

// ---------------------------------------------------------------------------------------------------------
// Every way in which a notice does not reach somebody (WU-160)
// ---------------------------------------------------------------------------------------------------------

/// What goes wrong, and what is right again after it.
type Change = fn(&mut House);

/// Lets something go wrong `after_ms` into a notice. Until it is right again nothing may restart, and then only after a new
/// notice with its whole time.
fn goes_wrong(row: &str, after_ms: u64, wrong: Change, right: Change, expected: Option<RestartProblem>) {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(after_ms);
    wrong(&mut house);
    house.run(NOTICE + 5 * MINUTE);
    assert_eq!(house.restarts(), 0, "row {row}: nothing restarts");
    assert_eq!(house.stands().1, expected, "row {row}");
    let started = house.desk.pc().processes.len();
    right(&mut house);
    house.until_restart(6 * HOUR);
    assert!(house.desk.pc().processes.len() > started, "row {row}: after a new notice");
}

const LAST_SECOND: u64 = NOTICE - 1_000;

#[test]
fn wu_160_a_notice_that_never_appears_or_goes_restarts_nothing() {
    let failed = Some(RestartProblem::NoticeFailed);
    fn all(house: &House, change: impl Fn(&mut super::notice::Process)) {
        house.desk.pc().processes.iter_mut().for_each(change);
    }
    let gone: Change = |house| {
        all(house, |process| (process.is_gone, process.is_pipe_broken) = (true, true));
        house.silent.insert(1);
    };
    let speaks: Change = |house| house.silent.clear();
    // 3: it dies, or its user ends it, early or in the last second.
    for after_ms in [MINUTE, LAST_SECOND] {
        goes_wrong("3", after_ms, gone, speaks, failed);
    }
    // 5: it sends something malformed.
    let nonsense: Change = |house| {
        all(house, |process| process.pipe.extend([0x55; 24]));
        house.silent.insert(1);
    };
    goes_wrong("5", MINUTE, nonsense, speaks, failed);
    // 7: nobody can say who is there.
    goes_wrong(
        "7",
        MINUTE,
        |house| house.desk.pc().cannot_list = true,
        |house| house.desk.pc().cannot_list = false,
        failed,
    );
    // 8: the thread hangs or dies.
    goes_wrong(
        "8",
        LAST_SECOND,
        |house| house.room.state().is_dead = true,
        |house| house.room.state().is_dead = false,
        failed,
    );
    // 9 and 11: somebody signs in whom the agent cannot reach.
    let unreachable: Change = |house| {
        let stranger = crate::notice::Person { is_reachable: false, ..person(2) };
        house.desk.pc().people.push(stranger);
    };
    goes_wrong("9", LAST_SECOND, unreachable, |house| house.desk.pc().people.truncate(1), failed);
}

#[test]
fn wu_160_a_program_that_does_not_start_or_says_nothing_is_no_notice() {
    let failed = Some(RestartProblem::NoticeFailed);
    // 1: it does not start. 2: it starts and says nothing.
    let cases: [(&str, Change, Change); 2] = [
        ("1", |house| house.desk.pc().fault = Some(NoticeFault::NotStarted), |house| house.desk.pc().fault = None),
        (
            "2",
            |house| {
                house.silent.insert(1);
            },
            |house| house.silent.clear(),
        ),
    ];
    for (row, wrong, right) in cases {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        wrong(&mut house);
        house.run(8 * HOUR);
        assert_eq!((house.restarts(), house.stands().1), (0, failed), "row {row}");
        // It is tried after 15, 30, 60, 120 and 240 minutes.
        assert_eq!(house.shows().len(), 6, "row {row}: {:?}", house.shows());
        right(&mut house);
        house.until_restart(6 * HOUR);
    }
    // 6: the last one does not go away.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.desk.pc().processes[0].is_stubborn = true;
    house.answer(1, Answer::Snooze);
    house.run(3 * HOUR);
    assert_eq!((house.restarts(), house.stands().1), (0, failed));
    house.desk.pc().processes[0].is_gone = true;
    house.until_restart(5 * HOUR);
}

#[test]
fn wu_160_people_come_and_go_in_any_second() {
    // 13 and 14: somebody signs in during the notice, in its last second, or right after its end.
    for after_ms in [MINUTE, LAST_SECOND, NOTICE, NOTICE + 1_000, NOTICE + 2_000] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(after_ms);
        if house.restarts() > 0 {
            continue;
        }
        house.desk.pc().people.push(person(2));
        let took = house.until_restart(2 * HOUR);
        assert!(took >= NOTICE, "after {after_ms} ms: the new one had {took}");
    }
    // 18: another person gets the same session.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(LAST_SECOND);
    house.desk.pc().people[0].logon.id = 777;
    assert!(house.until_restart(2 * HOUR) >= NOTICE);
    // 17: somebody signs out. The other one's time goes on.
    let mut house = House::new(&[1, 2], document(RestartPolicy::Notify));
    house.run(20 * MINUTE);
    house.desk.pc().people.pop();
    assert!(house.until_restart(HOUR) <= 11 * MINUTE);
    // The last person signs out. With an open window nobody has to be asked any more.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.desk.pc().people.clear();
    assert!(house.until_restart(HOUR) < MINUTE);
}

#[test]
fn wu_158_whoever_comes_in_any_moment_of_the_last_steps_is_seen() {
    // The thread is slow, so that what it says is older than the loop's last question. Somebody signs in at every fifth of a
    // second from the deadline on.
    let mut calls = 0;
    for moment in 0..40 {
        for looks_every in [1, 2, 3, 4] {
            let mut house = House::new(&[1], document(RestartPolicy::Notify));
            house.room.state().looks_every = looks_every;
            house.run(LAST_SECOND);
            for _ in 0..moment {
                house.step(200);
            }
            if house.restarts() > 0 {
                calls += 1;
                continue;
            }
            // The call may come in the turn in which they sign in, and in no later one.
            house.desk.pc().people.push(person(2));
            // Their notice comes at once, and it does not count as one that was lost.
            let took = house.until_restart(2 * HOUR);
            assert!(
                (NOTICE..NOTICE + 2 * MINUTE).contains(&took),
                "moment {moment}, every {looks_every} turns: {took}"
            );
        }
    }
    assert!(calls > 20, "the last steps are within these eight seconds: {calls}");
}

/// Runs until the last steps begin.
fn in_the_last_steps(document: WindowsUpdatePolicyDocument) -> House {
    let mut house = House::new(&[1], document);
    house.run(LAST_SECOND);
    let began = house.pc.site.driver.clock.now_ms();
    while !house.engine.holds_machine() {
        house.step(200);
        assert!(house.pc.site.driver.clock.now_ms() - began < MINUTE, "the last steps never begin");
    }
    assert_eq!(house.restarts(), 0);
    house
}

#[test]
fn wu_158_whoever_comes_while_the_note_is_written_is_seen() {
    let mut house = in_the_last_steps(document(RestartPolicy::Notify));
    let (clock, desk) = (house.pc.site.driver.clock.clone(), house.desk.clone());
    let was_slow = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let flag = was_slow.clone();
    house.pc.site.driver.storage.on_commit_once("patch_journal", move || {
        clock.advance_both_ms(6_000);
        desk.pc().people.push(person(2));
        flag.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    assert!(house.until_restart(2 * HOUR) >= NOTICE, "they have the whole time");
    assert!(was_slow.load(std::sync::atomic::Ordering::SeqCst));
}

#[test]
fn wu_158_a_look_from_before_a_sleep_restarts_nothing() {
    // The PC sleeps while the note is written, or right before it. Only the clock that counts sleep knows, and by that one
    // the look is old. Somebody has come meanwhile.
    for minutes in [1, 9 * 60] {
        for sleeps_in_the_write in [true, false] {
            let mut house = in_the_last_steps(document(RestartPolicy::Notify));
            let (clock, desk) = (Arc::clone(&house.pc.site.driver.clock), house.desk.clone());
            let sleep = move || {
                clock.sleep_ms(minutes * MINUTE);
                desk.pc().people.push(person(2));
            };
            if sleeps_in_the_write {
                house.pc.site.driver.storage.on_commit_once("patch_journal", sleep);
            } else {
                let asked = house.room.state().asked;
                while house.room.state().asked == asked {
                    house.step(200);
                    assert_eq!(house.restarts(), 0);
                }
                house.room.look();
                sleep();
            }
            // A sleep in the write falls into the time that is measured here.
            let slept = if sleeps_in_the_write { minutes * MINUTE } else { 0 };
            let took = house.until_restart(slept + 2 * HOUR) - slept;
            assert!(took >= NOTICE, "{minutes} minutes, in the write: {sleeps_in_the_write}: {took}");
        }
    }
}

#[test]
fn wu_158_a_thread_that_hangs_in_the_last_steps_lets_the_machine_go() {
    let mut house = in_the_last_steps(document(RestartPolicy::Notify));
    house.room.state().is_dead = true;
    house.run(2 * MINUTE);
    assert_eq!(house.restarts(), 0);
    assert!(!house.engine.holds_machine(), "scripts can start again");
    assert_eq!(house.stands(), (RestartState::Pending, Some(RestartProblem::NoticeFailed)));
}

#[test]
fn wu_74_whoever_leaves_in_the_last_steps_leaves_a_pc_that_waits_for_its_window() {
    let sunday = MaintenanceWindow::new([Weekday::Sunday], 120, 180).expect("a window");
    let closed = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(vec![sunday])),
        ..document(RestartPolicy::Notify)
    };
    // The update is there already. The window is closed since.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.take(closed, Vec::new());
    house.run(LAST_SECOND);
    while !house.engine.holds_machine() {
        house.step(200);
        assert_eq!(house.restarts(), 0);
    }
    house.desk.pc().people.clear();
    house.run(2 * HOUR);
    assert_eq!(house.restarts(), 0);
}

#[test]
fn wu_75_the_report_says_one_end_for_one_notice() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    let said = house.restart();
    // The estimate of the server's time moves a little with every answer of the server.
    let clock = house.pc.site.driver.clock.clone();
    house.pc.site.estimator = ServerTimeEstimator::new();
    house.pc.site.estimator.on_welcome(clock.unix_ms() + 3_000, clock.now_ms(), true).expect("a time");
    house.run(MINUTE);
    assert_eq!(house.restart(), said);
}

#[test]
fn wu_134_an_update_of_the_agent_takes_a_notice_away() {
    goes_wrong(
        "25",
        MINUTE,
        |house| house.is_changing = true,
        |house| house.is_changing = false,
        Some(RestartProblem::NoticeFailed),
    );

    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.is_changing = true;
    house.run(10_000);
    assert!(house.desk.pc().processes.iter().all(|process| process.was_ended), "nothing is left on the screen");
    assert_eq!(house.stands().0, RestartState::Pending);
}

#[test]
fn wu_160_somebody_who_is_away_keeps_the_pc_running_unless_the_policy_says_otherwise() {
    let away: Change = |house| house.desk.pc().people[0].is_away = true;
    let back: Change = |house| house.desk.pc().people[0].is_away = false;
    for after_ms in [MINUTE, LAST_SECOND] {
        goes_wrong("16", after_ms, away, back, Some(RestartProblem::SessionAway));
    }
    // One of two is away for two days while the other works.
    let mut house = House::new(&[1, 2], document(RestartPolicy::Notify));
    away(&mut house);
    house.run(48 * HOUR);
    assert_eq!((house.restarts(), house.stands().1), (0, Some(RestartProblem::SessionAway)));
    assert!(house.desk.pc().processes.is_empty(), "nobody is asked meanwhile");
    // With the other value the time counts there as well.
    let mut house = House::new(
        &[1],
        WindowsUpdatePolicyDocument {
            away_sessions: Some(ScalarOverride::unlocked(AwaySessions::AfterNotice)),
            ..document(RestartPolicy::Notify)
        },
    );
    away(&mut house);
    house.until_restart(HOUR);
}

#[test]
fn wu_160_an_answer_counts_for_its_own_notice_and_until_the_last_moment() {
    // 19: an answer to an earlier notice, whose program is not gone.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.desk.pc().people.push(person(2));
    house.run(MINUTE);
    house.desk.say(0, Said::Answer(Answer::RestartNow));
    house.run(5 * MINUTE);
    assert_eq!((house.restarts(), house.stands().0), (0, RestartState::Noticing));
    // 20: *Snooze* together with the deadline, and up to the look before the call.
    for after_ms in [LAST_SECOND, NOTICE, NOTICE + 1_000, NOTICE + 2_000, NOTICE + 3_000] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(after_ms);
        if house.restarts() > 0 {
            continue;
        }
        house.answer(1, Answer::Snooze);
        house.run(50 * MINUTE);
        assert_eq!((house.restarts(), house.stands().0), (0, RestartState::Snoozed), "after {after_ms} ms");
    }
}

#[test]
fn wu_160_clocks_and_sleep_shorten_no_notice() {
    // 22: the wall clock, and the server's time, jump by days.
    for days in [-3_i64, 3] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(10 * MINUTE);
        let clock = Arc::clone(&house.pc.site.driver.clock);
        let wall = clock.unix_ms().checked_add_signed(days * 86_400_000).expect("a time");
        clock.set_wall_ms(wall);
        house.pc.site.estimator = ServerTimeEstimator::new();
        house.pc.site.estimator.on_welcome(wall, clock.now_ms(), true).expect("a time");
        let took = house.until_restart(HOUR);
        assert!((19 * MINUTE..22 * MINUTE).contains(&took), "{days} days: {took}");
    }
    // 23: the PC sleeps, or stands still. Everybody gets a new notice at once.
    for (after_ms, sleeps_ms) in [(20 * MINUTE, 3 * MINUTE), (LAST_SECOND, 8 * HOUR)] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(after_ms);
        house.step(sleeps_ms);
        let took = house.until_restart(HOUR);
        assert!(took >= NOTICE && house.shows().len() == 2, "{took}");
    }
}

#[test]
fn wu_160_an_agent_that_starts_anew_starts_the_promise_anew() {
    // 24: in the middle, in the last second, and in the last steps.
    for after_ms in [MINUTE, LAST_SECOND, NOTICE + 1_000, NOTICE + 2_000] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(after_ms);
        if house.restarts() > 0 {
            continue;
        }
        house.restart_agent();
        house.run(29 * MINUTE);
        assert_eq!((house.restarts(), house.shows().len()), (0, 1), "nothing in the first half hour");
        assert!(house.until_restart(2 * HOUR) >= NOTICE);
    }
}

#[test]
fn wu_160_what_the_policy_the_window_and_the_battery_take_away_is_lost() {
    let failed = Some(RestartProblem::NoticeFailed);
    let notify: Change = |house| house.pc.take(document(RestartPolicy::Notify), Vec::new());
    for after_ms in [MINUTE, LAST_SECOND, NOTICE + 1_000] {
        // 25: `suppress`, no policy, an uncertain time.
        let suppress: Change = |house| house.pc.take(document(RestartPolicy::Suppress), Vec::new());
        goes_wrong("25", after_ms, suppress, notify, failed);
        goes_wrong("25", after_ms, |house| house.pc.policy = None, notify, failed);
        let no_time: Change = |house| house.pc.site.estimator = ServerTimeEstimator::new();
        goes_wrong("25", after_ms, no_time, Pc_connect, failed);
        // 25: somebody else manages this PC now, which a look finds.
        let managed: Change = |house| {
            house.pc.site.set(|machine| machine.environment.mdm_registered = Some(true));
            house.run(16 * MINUTE);
        };
        let ours: Change = |house| house.pc.site.set(|machine| machine.environment.mdm_registered = Some(false));
        if after_ms == MINUTE {
            goes_wrong("25", after_ms, managed, ours, failed);
        }
        // 28: the plug is pulled.
        let unplugged: Change = |house| house.pc.site.driver.on_battery = true;
        goes_wrong("28", after_ms, unplugged, |house| house.pc.site.driver.on_battery = false, failed);
    }
    // 26: another text. The next notice comes after a quarter of an hour, with its whole time.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(20 * MINUTE);
    let text = Some(ScalarOverride::unlocked("Another text".to_owned()));
    house.pc.take(WindowsUpdatePolicyDocument { notice_message: text, ..document(RestartPolicy::Notify) }, Vec::new());
    assert!(house.until_restart(2 * HOUR) >= 15 * MINUTE + NOTICE);
}

#[expect(non_snake_case, reason = "a name for a method of another bench, to be used as a value")]
fn Pc_connect(house: &mut House) {
    house.pc.connect();
}

#[test]
fn wu_78_a_window_that_ends_during_the_notice_takes_it_away() {
    // 27: the window is moved while the notice runs.
    let mut house = House::new(&[1], document(RestartPolicy::WindowOnly));
    house.run(10 * MINUTE);
    let start = u16::try_from((house.pc.site.driver.clock.unix_ms() % DAY) / MINUTE).expect("a minute");
    let window = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, start + 10).expect("a window");
    let shorter = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        ..document(RestartPolicy::WindowOnly)
    };
    house.pc.take(shorter, Vec::new());
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.shows().len()), (0, 1));
}

#[test]
fn wu_154_whatever_runs_at_the_end_stops_the_restart_and_something_short_only_delays_it() {
    // 29: a script, a terminal, an operator's install.
    let failed = Some(RestartProblem::NoticeFailed);
    let works: Change = |house| house.is_at_work = true;
    for after_ms in [LAST_SECOND, NOTICE + 1_000] {
        goes_wrong("29", after_ms, works, |house| house.is_at_work = false, failed);
    }
    // A script that ends before the notice does changes nothing.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.is_at_work = true;
    house.run(20 * MINUTE);
    house.is_at_work = false;
    house.until_restart(10 * MINUTE);
    // A policy cycle of 40 seconds, and one that does not end.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(LAST_SECOND);
    house.is_briefly_at_work = true;
    house.run(40_000);
    assert_eq!((house.restarts(), house.stands().0), (0, RestartState::Restarting));
    house.is_briefly_at_work = false;
    assert!(house.until_restart(MINUTE) < 20_000);
    goes_wrong(
        "29",
        LAST_SECOND,
        |house| house.is_briefly_at_work = true,
        |house| house.is_briefly_at_work = false,
        failed,
    );
    // Windows is installing something, or does not say.
    for busy in [Some(true), None] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.pc.site.set(|machine| machine.machine.busy = busy);
        house.run(NOTICE + 5 * MINUTE);
        assert_eq!((house.restarts(), house.stands().1), (0, failed), "{busy:?}");
    }
}

// ---------------------------------------------------------------------------------------------------------
// Once, and what Windows makes of it (WU-82, WU-153, WU-157)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_82_a_call_that_is_refused_is_tried_again_with_a_new_notice() {
    // 31.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.site.driver.restart_error = Some(21);
    house.until_restart(HOUR);
    house.run(MINUTE);
    assert_eq!(house.stands(), (RestartState::Pending, Some(RestartProblem::RestartRefused)));
    let refused = |event: &LogEvent| matches!(event, LogEvent::Restart { result: "refused", error: Some(21) });
    assert!(house.pc.site.driver.log.events().iter().any(refused));
    house.pc.site.driver.restart_error = None;
    assert!(house.until_restart(2 * HOUR) >= 14 * MINUTE + NOTICE);
    // Nobody was there, and Windows says no because somebody is.
    let mut house = House::new(&[], document(RestartPolicy::Notify));
    house.pc.site.driver.restart_error = Some(1_191);
    house.until_restart(HOUR);
    house.pc.site.driver.restart_error = None;
    house.desk.pc().people = vec![person(1)];
    assert!(house.until_restart(2 * HOUR) >= NOTICE);
}

#[test]
fn wu_157_a_restart_that_never_comes_is_not_asked_for_again_and_everybody_is_told_once() {
    // 32.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.run(9 * MINUTE);
    assert_eq!(house.stands().0, RestartState::Restarting);
    house.run(2 * MINUTE);
    let unseen = (RestartState::Pending, Some(RestartProblem::RestartNotObserved));
    assert_eq!(house.stands(), unseen);
    let warned = |house: &House| house.shows().iter().filter(|(_, kind)| *kind == NoticeKind::Accepted).count();
    assert_eq!(warned(&house), 1);
    // Somebody closes it. It does not come back for them, and whoever signs in gets it too.
    let (index, before) = {
        let mut pc = house.desk.pc();
        let index = pc.processes.len() - 1;
        (pc.processes[index].is_gone, pc.processes[index].is_pipe_broken) = (true, true);
        (index, pc.processes.len())
    };
    house.run(5 * HOUR);
    assert_eq!(house.desk.pc().processes.len(), before, "process {index} was closed by its user");
    house.desk.pc().people.push(person(2));
    house.run(MINUTE);
    assert_eq!(house.desk.pc().processes.len(), before + 1);
    // Days, a new policy and a new process change nothing before the boot.
    house.pc.take(document(RestartPolicy::Notify), Vec::new());
    house.run(12 * HOUR);
    house.restart_agent();
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.stands()), (1, unseen));
    assert_eq!(warned(&house), 2, "a new process tells them again");
    // Somebody restarts it by hand.
    house.boot(false);
    house.run(2 * HOUR);
    assert_eq!((house.restarts(), house.restart()), (1, RestartReport::None));
}

#[test]
fn wu_153_a_crash_between_the_note_and_the_call_costs_a_restart_and_never_makes_two() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    // The agent ends right after the note is on the disk.
    while house.engine.looks_again_in() != Some(200) {
        house.step(1_000);
    }
    house.run(1_000);
    let snapshot = Arc::new(Mutex::new(None));
    let (storage, kept) = (house.pc.site.driver.storage.clone(), Arc::clone(&snapshot));
    house.pc.site.driver.storage.on_commit_once(PATCH_JOURNAL_PATH, move || {
        *kept.lock().expect("a place") = Some(storage.snapshot());
    });
    house.until_restart(MINUTE);
    let crashed = snapshot.lock().expect("a place").take().expect("the note was written before the call");
    house.pc.site.driver.storage.restore(&crashed);
    house.pc.site.driver.restarts.clear();
    house.restart_agent();
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.stands().1), (0, Some(RestartProblem::RestartNotObserved)));
    // After a boot by hand the count begins anew, with another update.
    house.boot(false);
    house.run(HOUR);
    assert_eq!(house.restart(), RestartReport::None);
}

#[test]
fn wu_153_without_a_note_on_the_disk_nothing_restarts() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(LAST_SECOND);
    let full = WriteFault::CreateTemp(StorageError::NoSpace);
    house.pc.site.driver.storage.inject_fault(FaultRule::persistent(PATCH_JOURNAL_PATH, full));
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.stands().1), (0, Some(RestartProblem::NoticeFailed)));
    house.pc.site.driver.storage.clear_faults();
    house.until_restart(5 * HOUR);
}

#[test]
fn wu_153_an_update_that_still_wants_a_restart_after_a_boot_is_left_to_a_person() {
    // The PC restarted by policy, or by somebody's hand. Windows wants another one.
    for by_policy in [true, false] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        if by_policy {
            house.until_restart(HOUR);
        }
        let before = house.restarts();
        house.boot(true);
        house.desk.pc().people = vec![person(1)];
        house.run(24 * HOUR);
        assert_eq!(house.restarts(), before, "by policy: {by_policy}");
        assert_eq!(house.stands(), (RestartState::Pending, Some(RestartProblem::StillRequired)));
    }
}

#[test]
fn wu_153_a_shutdown_with_fast_startup_is_no_boot() {
    // The boot keeps its name, and the update still waits. The notice comes again, and so does the restart.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(10 * MINUTE);
    house.desk.pc().people.clear();
    house.step(12 * HOUR);
    house.desk.pc().people = vec![person(1)];
    house.until_restart(2 * HOUR);
    assert_eq!(house.restarts(), 1);
}

#[test]
fn wu_116_with_a_damaged_journal_nothing_restarts_before_the_next_boot() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.site.driver.storage.overwrite_raw(PATCH_JOURNAL_PATH, b"damaged".to_vec());
    house.restart_agent();
    // The same update is installed again, and waits for its restart.
    house.run(12 * HOUR);
    assert_eq!(house.pc.site.states().last().map(|(_, state)| *state), Some(OutcomeState::RestartPending));
    assert_eq!(house.restarts(), 0);
}

#[test]
fn wu_114_without_the_name_of_the_boot_nothing_restarts() {
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| machine.environment.boot = RawBoot::Unreadable);
    house.run(12 * HOUR);
    assert_eq!(house.restarts(), 0);
}

// ---------------------------------------------------------------------------------------------------------
// The sign that Windows wants a restart first (WU-41, WU-74, WU-152)
// ---------------------------------------------------------------------------------------------------------

/// Somebody else's install left a restart, and Windows does not go on without it.
fn with_a_sign(house: &mut House, by_property: bool) {
    house.pc.site.set(|machine| {
        machine.outcome = None;
        if by_property {
            machine.machine.restart_first = Some(true);
        } else {
            machine.search = Some(found(2, &[WARNING_RESTART_REQUIRED], vec![downloaded(1)]));
        }
        machine.environment.restart_required = Some(true);
    });
}

#[test]
fn wu_74_a_restart_that_windows_wants_first_comes_once_and_then_a_person_decides() {
    for by_property in [true, false] {
        let mut house = House::before(&[1], document(RestartPolicy::Notify));
        with_a_sign(&mut house, by_property);
        house.until_restart(3 * HOUR);
        assert_eq!(house.shows().len(), 1, "by property: {by_property}");
        // The sign is still there after the boot.
        house.boot(false);
        with_a_sign(&mut house, by_property);
        house.pc.site.set(|machine| {
            machine.checks.clear();
            if by_property {
                machine.search = Some(found(2, &[], vec![downloaded(1)]));
            }
        });
        house.desk.pc().people = vec![person(1)];
        house.run(30 * HOUR);
        assert_eq!(house.restarts(), 1, "by property: {by_property}");
        assert_eq!(house.stands().1, Some(RestartProblem::StillRequired));
        // Somebody finds out why. The sign goes, and later there is another one.
        house.pc.site.set(|machine| {
            machine.machine.restart_first = Some(false);
            machine.search = Some(found(2, &[], vec![downloaded(1)]));
            machine.outcome = operation(4, false, vec![item(4, 0x8007_0643, false)]);
        });
        house.run(30 * HOUR);
        with_a_sign(&mut house, by_property);
        house.until_restart(60 * HOUR);
    }
}

#[test]
fn wu_152_a_sign_restarts_nothing_while_nothing_waits_for_it() {
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    with_a_sign(&mut house, true);
    house.pc.site.set(|machine| machine.search = Some(found(2, &[WARNING_RESTART_REQUIRED], Vec::new())));
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.shows().len()), (0, 0));
}

#[test]
fn wu_90_the_count_of_lost_notices_starts_again_at_a_boot() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.silent.insert(1);
    house.run(3 * HOUR);
    assert!(house.pc.site.engine.restart_notes().lost > 0);
    house.boot(true);
    house.run(MINUTE);
    assert_eq!(house.pc.site.engine.restart_notes().lost, 0);
}

#[test]
fn wu_116_a_new_enrollment_forgets_the_snoozes_and_not_that_windows_was_asked() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.answer(1, Answer::Snooze);
    house.until_restart(3 * HOUR);
    let before = house.pc.site.engine.restart_notes().clone();
    assert!(before.asked_in.is_some() && before.snoozes_used == 1);
    house.pc.site.engine.reset(&house.pc.site.driver);
    let after = house.pc.site.engine.restart_notes();
    assert_eq!((&after.asked_in, after.snoozes_used), (&before.asked_in, 0));
}

#[test]
fn wu_98_the_report_that_says_restarting_does_not_wait_for_its_minute() {
    let mut house = in_the_last_steps(document(RestartPolicy::Notify));
    // Another report has just gone.
    house.pc.site.engine.sent_just_now(house.pc.site.driver.clock.now_ms());
    let site = &house.pc.site;
    let now = site.driver.clock.now_ms();
    assert!(site.engine.may_send(&site.timing, now));
}

#[test]
fn wu_98_the_restart_waits_five_seconds_for_its_report_and_no_longer() {
    for is_connected in [true, false] {
        let mut house = in_the_last_steps(document(RestartPolicy::Notify));
        house.is_connected = is_connected;
        (0..15).for_each(|_| house.step(200));
        assert_eq!(house.restarts(), usize::from(!is_connected), "the report has not gone yet");
        (0..25).for_each(|_| house.step(200));
        assert_eq!(house.restarts(), 1);
    }
}

#[test]
fn wu_152_a_boot_without_a_name_gets_one_before_a_sign_can_restart_it() {
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    with_a_sign(&mut house, false);
    house.pc.site.set(|machine| {
        machine.environment.boot = RawBoot::Absent;
        machine.next_boot = Some(Id::from_bytes([1; 16]));
    });
    house.until_restart(3 * HOUR);
    // A restart that only the machine wants, and no update of ours waits for, is left to a person.
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| {
        machine.environment.restart_required = Some(true);
        machine.search = Some(found(2, &[], Vec::new()));
    });
    house.run(12 * HOUR);
    assert_eq!((house.restarts(), house.stands()), (0, (RestartState::Pending, None)));
}

// ---------------------------------------------------------------------------------------------------------
// The agent's own work (WU-154)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_154_everything_that_can_be_installed_goes_first_and_one_restart_serves_all() {
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], (1..=5).map(downloaded).collect())));
    house.until_restart(3 * HOUR);
    let waiting = house.pc.site.states().iter().filter(|(_, state)| *state == OutcomeState::RestartPending).count();
    assert_eq!((waiting, house.shows().len()), (5, 1));
}

#[test]
fn wu_154_nothing_of_the_policy_begins_during_a_notice() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    let count = |house: &House| house.pc.site.see(|machine| (machine.requests.len(), machine.started.len()));
    let before = count(&house);
    // A scan is due, and there is something new to download and to install.
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(2), update(3, 1)])));
    house.pc.site.timing.scan_interval_ms = MINUTE;
    house.until_restart(HOUR);
    assert_eq!(count(&house), before);
}

#[test]
fn wu_154_work_that_never_ends_puts_a_restart_off_for_four_hours_and_no_longer() {
    // Whatever is installed, the next scan finds another update that is ready.
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    let began = house.pc.site.driver.clock.now_ms();
    while house.restarts() == 0 {
        let orders = u32::try_from(house.pc.site.see(|machine| machine.orders.len())).expect("few");
        house.pc.site.set(|machine| {
            machine.search = Some(found(2, &[], (1..=orders + 2).map(downloaded).collect()));
            // Windows takes its time for each.
            machine.work_hangs = true;
        });
        house.run(5 * MINUTE);
        house.pc.site.set(|machine| machine.work_hangs = false);
        if house.pc.site.engine.runs().is_some() {
            house.pc.site.machine.end_work();
        }
        house.run(2_000);
        assert!(house.pc.site.driver.clock.now_ms() - began <= 6 * HOUR, "{:?}", house.restart());
    }
    let took = house.pc.site.driver.clock.now_ms() - began;
    assert!(took >= 4 * HOUR, "{took}");

    // A download that takes for ever is waited for until its own limit of six hours.
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), update(2, 1)])));
    while house.pc.site.kinds().last() != Some(&OperationKind::Download) {
        house.run(1_000);
    }
    house.pc.site.set(|machine| machine.work_hangs = true);
    house.run(6 * HOUR);
    assert_eq!(house.restarts(), 0);
}

#[test]
fn wu_154_while_a_restart_waits_no_new_download_begins() {
    // Somebody works on the PC and a script runs, so there is time. Then only the notice is left to do.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![update(2, 1)])));
    house.pc.site.engine.rescan();
    house.until_restart(2 * HOUR);
    let downloads = house.pc.site.kinds().iter().filter(|kind| **kind == OperationKind::Download).count();
    assert_eq!(downloads, 0);
}

// ---------------------------------------------------------------------------------------------------------
// A server that lies (WU-159)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_159_a_policy_that_changes_all_the_time_shows_ten_notices_on_the_first_day_and_six_later() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    let began = house.desk.pc().now_ms;
    for minute in 0..3 * 24 * 60_u64 {
        let text = Some(ScalarOverride::unlocked(format!("text {minute}")));
        house
            .pc
            .take(WindowsUpdatePolicyDocument { notice_message: text, ..document(RestartPolicy::Notify) }, Vec::new());
        house.pc.policy.as_mut().expect("a policy").0 = u8::try_from(minute % 250).expect("small");
        house.run(MINUTE);
    }
    let on_day = |day: u64| house.shows().iter().filter(|(at, _)| (at - began) / DAY == day).count();
    assert_eq!(house.restarts(), 0);
    assert!(on_day(0) <= 10 && on_day(1) <= 6 && on_day(2) <= 6, "{} {} {}", on_day(0), on_day(1), on_day(2));
}

#[test]
fn wu_156_a_server_that_says_a_later_time_ends_no_snooze() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.answer(1, Answer::Snooze);
    house.run(MINUTE);
    let clock = Arc::clone(&house.pc.site.driver.clock);
    house.pc.site.estimator = ServerTimeEstimator::new();
    house.pc.site.estimator.on_welcome(clock.unix_ms() + 5 * DAY, clock.now_ms(), true).expect("a time");
    house.run(55 * MINUTE);
    assert_eq!((house.shows().len(), house.stands().0), (1, RestartState::Snoozed));
    assert!(house.until_restart(2 * HOUR) >= NOTICE);
}

#[test]
fn wu_156_a_snooze_ends_when_the_later_of_both_clocks_says_so() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.answer(1, Answer::Snooze);
    house.run(40 * MINUTE);
    // The server's time was ahead when the snooze began, and is right from now on.
    let clock = Arc::clone(&house.pc.site.driver.clock);
    let RestartReport::Needed(needed) = house.restart() else { panic!("needed") };
    let ends_ms = needed.until_ms.expect("its end");
    house.pc.site.estimator = ServerTimeEstimator::new();
    house.pc.site.estimator.on_welcome(clock.unix_ms() - 30 * MINUTE, clock.now_ms(), true).expect("a time");
    house.run(40 * MINUTE);
    assert!(clock.unix_ms() > ends_ms, "by the PC's own clock it is over");
    assert_eq!((house.shows().len(), house.stands().0), (1, RestartState::Snoozed));
    house.run(15 * MINUTE);
    assert_eq!(house.shows().len(), 2);
}

#[test]
fn wu_80_a_kept_snooze_without_a_time_of_the_server_counts_whole_again() {
    for until_ms in [None, Some(5)] {
        let kept = Kept { snoozes_used: 1, snooze: Some((until_ms, HOUR)), lost: 0 };
        let notices = NoticeEngine::from_kept(kept, 7 * HOUR);
        assert!(notices.rests(8 * HOUR - 1, None));
        assert!(!notices.rests(8 * HOUR, None));
    }
}

#[test]
fn wu_159_the_same_need_never_restarts_a_pc_twice_whatever_the_policy_says() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.boot(true);
    house.desk.pc().people = vec![person(1)];
    for round in 0..48 {
        let policy = if round % 2 == 0 { RestartPolicy::Suppress } else { RestartPolicy::Notify };
        house.pc.take(document(policy), Vec::new());
        house.run(HOUR);
    }
    assert_eq!(house.restarts(), 1);
}

#[test]
fn wu_87_the_third_notice_takes_no_answer() {
    let content = NoticeContent::accepted();
    let id = crate::notice::NoticeId([9; 16]);
    let argument = content.argument(id).expect("a good one");
    assert_eq!(NoticeContent::from_argument(&argument), Ok((id, content.clone())));
    assert!(!content.offers(Answer::RestartNow) && !content.offers(Answer::Snooze));
    // One that has a time, a text or a snooze is none.
    for bad in [
        NoticeContent { seconds: 60, ..content.clone() },
        NoticeContent { message: "text".to_owned(), ..content.clone() },
        NoticeContent { snooze_minutes: 15, ..content.clone() },
        NoticeContent { kind: NoticeKind::Policy, ..content },
    ] {
        assert!(bad.argument(id).is_err(), "{bad:?}");
    }
    assert!(Listener::new(id).take(&Said::Shown.message(id)).is_ok());
}

// ---------------------------------------------------------------------------------------------------------
// What an independent reading found
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_153_a_sign_that_was_never_read_as_false_is_remembered() {
    // The search warned, and the PC restarted. After it the search says nothing, and the property still does.
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    with_a_sign(&mut house, false);
    house.until_restart(3 * HOUR);
    house.boot(false);
    house.pc.site.set(|machine| {
        machine.checks.clear();
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
        machine.machine.restart_first = Some(true);
    });
    house.desk.pc().people = vec![person(1)];
    house.run(30 * HOUR);
    assert_eq!((house.restarts(), house.stands().1), (1, Some(RestartProblem::StillRequired)));
}

#[test]
fn wu_74_an_update_that_windows_takes_back_at_each_boot_restarts_the_pc_once() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    for boot in 0..6 {
        house.boot(false);
        house.pc.site.set(|machine| {
            let nothing = RawUpdate { installed: Some(false), restart_required: Some(false), ..downloaded(1) };
            machine.checks.insert(who(1, 1), found(2, &[], vec![nothing]).expect("a search"));
            machine.search = Some(found(2, &[], vec![downloaded(1)]));
        });
        house.desk.pc().people = vec![person(1)];
        // Another window and another approval each time.
        let length = 1_439 - u16::from(boot % 2 == 0);
        let other = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 0, length).expect("a window");
        let approve = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(1));
        house.pc.take(
            WindowsUpdatePolicyDocument {
                maintenance_windows: Some(ScalarOverride::unlocked(vec![other])),
                ..document(RestartPolicy::Notify)
            },
            vec![tenant_decides(1, approve, 7 + boot)],
        );
        house.run(30 * HOUR);
    }
    assert_eq!(house.restarts(), 1);
    assert_eq!(house.stands().1, Some(RestartProblem::StillRequired));
    let installs = house.pc.site.kinds().iter().filter(|kind| **kind == OperationKind::Install).count();
    assert!(installs > 1, "it was tried again: {installs}");
}

/// After the boot Windows has taken the update back, and offers it again.
fn takes_it_back(house: &mut House) {
    house.boot(false);
    offers_it_again(house, false);
}

fn offers_it_again(house: &mut House, is_installed: bool) {
    house.pc.site.set(|machine| {
        let state = RawUpdate { installed: Some(is_installed), restart_required: Some(false), ..downloaded(1) };
        machine.checks.insert(who(1, 1), found(2, &[], vec![state]).expect("a search"));
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
    });
    house.desk.pc().people = vec![person(1)];
}

#[test]
fn wu_153_after_a_verified_install_the_same_revision_may_restart_again() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.boot(false);
    house.run(3 * HOUR);
    assert_eq!(house.restart(), RestartReport::None);
    // Somebody removes it, and it is offered again.
    house.pc.site.set(|machine| machine.checks.clear());
    offers_it_again(&mut house, false);
    house.pc.site.set(|machine| machine.checks.clear());
    house.until_restart(60 * HOUR);
}

#[test]
fn wu_116_a_new_enrollment_does_not_give_the_pc_another_restart() {
    // The update that came back at the boot.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    takes_it_back(&mut house);
    house.run(MINUTE);
    house.pc.site.engine.reset(&house.pc.site.driver);
    house.run(60 * HOUR);
    assert_eq!(house.restarts(), 1, "the update");
    assert!(house.pc.site.orders().len() > 1, "it was installed again");
    // The sign that outlived a boot.
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    with_a_sign(&mut house, false);
    house.until_restart(3 * HOUR);
    house.boot(false);
    with_a_sign(&mut house, false);
    house.pc.site.set(|machine| machine.checks.clear());
    house.desk.pc().people = vec![person(1)];
    house.run(HOUR);
    house.pc.site.engine.reset(&house.pc.site.driver);
    house.run(60 * HOUR);
    assert_eq!(house.restarts(), 1, "the sign");
    // The journal that was damaged.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.site.driver.storage.overwrite_raw(PATCH_JOURNAL_PATH, b"damaged".to_vec());
    house.pc.site.set(|machine| machine.environment.boot = RawBoot::Unreadable);
    house.restart_agent();
    house.pc.site.engine.reset(&house.pc.site.driver);
    assert!(house.pc.site.engine.restart_notes().in_doubt);
}

#[test]
fn wu_158_windows_is_asked_again_after_something_short() {
    let mut house = in_the_last_steps(document(RestartPolicy::Notify));
    // Windows has said that it is quiet. Then a policy cycle begins.
    house.step(200);
    house.is_briefly_at_work = true;
    house.run(10_000);
    house.pc.site.set(|machine| machine.machine.busy = Some(true));
    house.is_briefly_at_work = false;
    house.run(40_000);
    assert_eq!(house.restarts(), 0, "Windows began to install something meanwhile");
    house.pc.site.set(|machine| machine.machine.busy = Some(false));
    house.until_restart(2 * HOUR);
}

#[test]
fn wu_158_something_short_at_each_question_does_not_keep_the_machine_for_ever() {
    let mut house = in_the_last_steps(document(RestartPolicy::Notify));
    for _ in 0..400 {
        let asked = house.room.state().asked;
        house.step(200);
        house.is_briefly_at_work = house.room.state().asked > asked;
    }
    assert_eq!(house.restarts(), 0);
    assert!(!house.engine.holds_machine());
}

#[test]
fn wu_154_a_download_that_waits_keeps_no_scan_and_no_notice_waiting() {
    // One waits for the restart. The second is installed now, which makes a scan due, and the third has to be downloaded.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    let three = RawUpdate { downloaded: Some(false), ..downloaded(3) };
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2), three])));
    house.pc.site.engine.rescan();
    let before = scans(&house);
    let took = house.until_restart(5 * HOUR);
    assert!(took < NOTICE + 5 * MINUTE, "{took}");
    assert!(scans(&house) >= before + 2, "the one that was due, and the one after the install");
    assert!(!house.pc.site.kinds().contains(&OperationKind::Download));
}

#[test]
fn wu_31_wu_154_no_notice_starts_while_an_earlier_install_may_still_run() {
    // The first update waits for the restart. The agent ends in the middle of the install of the second.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)])));
    house.pc.site.engine.rescan();
    house.pc.site.set(|machine| machine.work_hangs = true);
    while house.pc.site.orders().last() != Some(&vec![who(2, 1)]) {
        house.step(200);
        assert!(house.shows().is_empty());
    }
    house.pc.site.set(|machine| (machine.work_hangs, machine.machine.busy) = (false, Some(true)));
    house.restart_agent();
    assert_eq!(house.pc.site.engine.runs(), Some((OperationKind::Install, false)));
    house.run(45 * MINUTE);
    assert!(house.shows().is_empty(), "nobody knows yet what the last process left");
    house.pc.site.set(|machine| machine.machine.busy = Some(false));
    house.until_restart(5 * HOUR);
}

#[test]
fn wu_159_a_policy_that_changes_with_every_turn_shows_no_more_than_the_waits_allow() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    let texts = ["one", "two"].map(|text| WindowsUpdatePolicyDocument {
        notice_message: Some(ScalarOverride::unlocked(text.to_owned())),
        ..document(RestartPolicy::Notify)
    });
    let before = house.desk.pc().processes.len();
    for turn in 0..7_200 {
        house.pc.take(texts[turn % 2].clone(), Vec::new());
        house.step(500);
    }
    let started = house.desk.pc().processes.len() - before;
    assert!((1..=3).contains(&started), "at once, after 15 minutes and after 45: {started}");
    assert_eq!(house.restarts(), 0);
}

#[test]
fn wu_78_whoever_agrees_late_in_a_window_is_not_told_that_it_is_too_short() {
    let start = NOW_MS % DAY / MINUTE;
    // The notice begins with 41 minutes left, and after 20 of them only 21 are.
    let length = u16::try_from(start + 41 + 41).expect("a length");
    let window = MaintenanceWindow::new([Weekday::Tuesday], 0, length).expect("a window");
    let document = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        ..document(RestartPolicy::WindowOnly)
    };
    let mut house = House::new(&[1], document);
    house.run(20 * MINUTE);
    house.answer(1, Answer::RestartNow);
    assert!(house.until_restart(HOUR) < MINUTE);
}

#[test]
fn wu_116_a_device_that_is_gone_leaves_nothing_on_the_screen() {
    for after_ms in [MINUTE, NOTICE + 20 * MINUTE] {
        let mut house = House::new(&[1], document(RestartPolicy::Notify));
        house.run(after_ms);
        let has_restarted = house.restarts() == 1;
        assert_eq!(has_restarted, after_ms > NOTICE);
        house.engine.stand_down(&mut house.pc.site.driver, &house.pc.site.engine);
        house.room.look();
        assert!(house.desk.pc().processes.iter().all(|process| process.was_ended));
        assert!(!house.engine.holds_machine());
    }
    // What Windows has accepted is not taken back.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.engine.stand_down(&mut house.pc.site.driver, &house.pc.site.engine);
    assert!(house.engine.holds_machine());
}

#[test]
fn wu_74_the_report_says_at_once_that_a_sign_is_ours() {
    for by_property in [true, false] {
        let mut house = House::before(&[1], document(RestartPolicy::Notify));
        with_a_sign(&mut house, by_property);
        let began = house.pc.site.driver.clock.now_ms();
        while !house.pc.site.engine.restart_need().is_ours {
            house.step(1_000);
            assert!(house.pc.site.driver.clock.now_ms() - began < HOUR);
        }
        house.run(2_000);
        let RestartReport::Needed(needed) = house.restart() else { panic!("needed") };
        assert_eq!(needed.cause, RestartCause::Ownrmm, "by property: {by_property}");
    }
}

#[test]
fn wu_156_a_snooze_under_a_wrong_time_ends_when_the_time_is_right_again() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    let clock = Arc::clone(&house.pc.site.driver.clock);
    let says = |house: &mut House, wall_ms: u64| {
        house.pc.site.estimator = ServerTimeEstimator::new();
        house.pc.site.estimator.on_welcome(wall_ms, clock.now_ms(), true).expect("a time");
    };
    says(&mut house, clock.unix_ms() + 700 * DAY);
    house.run(MINUTE);
    house.answer(1, Answer::Snooze);
    house.run(MINUTE);
    says(&mut house, clock.unix_ms());
    house.run(61 * MINUTE);
    assert_eq!((house.shows().len(), house.stands().0), (2, RestartState::Noticing));
}

fn scans(house: &House) -> usize {
    house.pc.site.see(|machine| machine.started.len())
}

#[test]
fn wu_157_after_a_restart_that_was_not_seen_the_policy_only_looks() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.run(11 * MINUTE);
    assert_eq!(house.stands().1, Some(RestartProblem::RestartNotObserved));
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)])));
    let (before, orders) = (scans(&house), house.pc.site.orders().len());
    house.run(50 * HOUR);
    assert!(scans(&house) > before);
    assert_eq!((house.pc.site.orders().len(), house.restarts()), (orders, 1));
}

#[test]
fn wu_154_while_a_notice_is_on_the_screen_the_policy_begins_nothing() {
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    let orders = house.pc.site.orders().len();
    house.pc.site.set(|machine| machine.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)])));
    let before = scans(&house);
    house.pc.site.engine.rescan();
    house.run(10 * MINUTE);
    assert_eq!((house.pc.site.orders().len(), scans(&house)), (orders, before));
    // An operator asks for something that is not there. That lets the policy begin nothing either.
    let expires_ms = house.pc.site.driver.clock.unix_ms() + 4 * HOUR;
    let request =
        InstallRequest { job_id: Id::from_bytes([42; 16]), updates: vec![who(9, 1)], expires_ms, cancelled: false };
    let (_, settings) = house.pc.policy.clone().expect("a policy");
    house.pc.site.request = Some((request, UpdateSettings::of(Some(&settings))));
    house.run(10 * MINUTE);
    assert_eq!(house.pc.site.orders().len(), orders);
    assert_eq!(house.stands().0, RestartState::Noticing);
}

#[test]
fn wu_159_a_revoked_device_gains_no_notice_and_loses_no_snooze() {
    // Taken away and given back every hour, for a day.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    for _ in 0..24 {
        house.run(5 * MINUTE);
        house.engine.pause(&mut house.pc.site.driver, &mut house.pc.site.engine);
        house.room.look();
        assert!(house.desk.pc().processes.iter().all(|process| process.was_ended));
        house.pc.site.driver.clock.advance_both_ms(55 * MINUTE);
    }
    assert!(house.shows().len() <= 10, "{}", house.shows().len());
    // A snooze that runs, and a server that says another time after it.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.run(MINUTE);
    house.answer(1, Answer::Snooze);
    house.run(MINUTE);
    house.engine.pause(&mut house.pc.site.driver, &mut house.pc.site.engine);
    let clock = Arc::clone(&house.pc.site.driver.clock);
    house.pc.site.estimator = ServerTimeEstimator::new();
    house.pc.site.estimator.on_welcome(clock.unix_ms() + 5 * DAY, clock.now_ms(), true).expect("a time");
    house.run(55 * MINUTE);
    assert_eq!((house.shows().len(), house.stands().0), (1, RestartState::Snoozed));
    // One that Windows has accepted stays on its way, and not for ever.
    let mut house = House::new(&[1], document(RestartPolicy::Notify));
    house.until_restart(HOUR);
    house.engine.pause(&mut house.pc.site.driver, &mut house.pc.site.engine);
    assert!(house.engine.holds_machine());
    house.pc.site.driver.clock.advance_both_ms(11 * MINUTE);
    house.engine.pause(&mut house.pc.site.driver, &mut house.pc.site.engine);
    assert!(!house.engine.holds_machine());
}

#[test]
fn wu_78_whoever_signs_out_late_in_a_window_gives_nobody_more_time() {
    let start = NOW_MS % DAY / MINUTE;
    let length = u16::try_from(start + 41 + 41).expect("a length");
    let window = MaintenanceWindow::new([Weekday::Tuesday], 0, length).expect("a window");
    let document = WindowsUpdatePolicyDocument {
        maintenance_windows: Some(ScalarOverride::unlocked(vec![window])),
        ..document(RestartPolicy::WindowOnly)
    };
    for people in [&[1][..], &[1, 2]] {
        let mut house = House::new(people, document.clone());
        house.run(20 * MINUTE);
        if people.len() == 2 {
            house.answer(1, Answer::RestartNow);
            house.run(2_000);
        }
        // Windows ends their programs first, and the session a few seconds later.
        let last = house.desk.pc().processes.len() - 1;
        house.desk.pc().processes[last].is_gone = true;
        house.desk.pc().processes[last].is_pipe_broken = true;
        house.run(4_000);
        house.desk.pc().people.pop();
        assert!(house.until_restart(HOUR) < MINUTE, "{people:?}");
    }
    // Somebody who comes needs the whole time, and there is not enough of it left.
    let mut house = House::new(&[1], document);
    house.run(20 * MINUTE);
    house.desk.pc().people.push(person(2));
    house.run(3 * HOUR);
    assert_eq!(house.restarts(), 0);
}

#[test]
fn wu_153_a_used_sign_of_an_earlier_boot_is_no_need() {
    let mut house = House::before(&[1], document(RestartPolicy::Notify));
    with_a_sign(&mut house, true);
    house.until_restart(3 * HOUR);
    house.boot(false);
    with_a_sign(&mut house, true);
    house.pc.site.set(|machine| {
        machine.checks.clear();
        machine.search = Some(found(2, &[], vec![downloaded(1)]));
    });
    house.run(30 * HOUR);
    assert_eq!(house.stands().1, Some(RestartProblem::StillRequired));
    // A person restarts it. Windows asks for nothing any more, and nothing is offered that would read the property.
    house.boot(false);
    house.pc.site.set(|machine| {
        machine.checks.clear();
        machine.environment.restart_required = Some(false);
        machine.machine.restart_first = Some(false);
        machine.search = Some(found(2, &[], Vec::new()));
    });
    house.run(30 * HOUR);
    assert_eq!(house.restart(), RestartReport::None);
}
