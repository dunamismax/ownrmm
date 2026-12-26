//! The notice before a restart, with a user who does whatever they like (`WU-84` to `WU-91`, `WU-130` to `WU-136`).

use std::collections::VecDeque;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use crate::notice::{
    Answer, Countdown, Desk, Heard, Listener, Logon, Malformed, NoStart, NoticeBackend, NoticeContent, NoticeEngine,
    NoticeFacts, NoticeFault, NoticeId, NoticeKind, NoticeOrder, NoticeThread, Person, Round, Said, SeatFacts,
    SeatState, Verdict, Withdrawn, handle_description, handle_from_description, plain_message, verdict,
};
use crate::os::{AgentDriver as _, LogEvent};
use crate::sim::SimulatedDriver;
use ownrmm_proto::encoding::b64_encode;

const ID: NoticeId = NoticeId([7; 16]);

fn content() -> NoticeContent {
    NoticeContent { kind: NoticeKind::Policy, message: "Save your work.".to_owned(), seconds: 600, snooze_minutes: 60 }
}

// ---------------------------------------------------------------------------------------------------------
// The command line, the handle's value and the messages
// ---------------------------------------------------------------------------------------------------------

#[test]
fn wu_86_the_argument_comes_back_as_it_was_and_needs_no_quoting() {
    for message in ["", "Save your work.\nThank you.", "\" & | % ^ \\ 'ü' \u{1F600}", &"ä".repeat(250)] {
        for kind in [NoticeKind::Policy, NoticeKind::Operator] {
            let content = NoticeContent { kind, message: message.to_owned(), ..content() };
            let argument = content.argument(ID).expect("a notice");
            assert!(argument.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_'), "{argument}");
            assert_eq!(NoticeContent::from_argument(&argument), Ok((ID, content)));
        }
    }
    // The longest text, every character of which the encoding makes longer.
    let long = NoticeContent { message: "\n".repeat(500), ..content() };
    assert!(long.argument(ID).expect("fits").len() < 8_192);
}

#[test]
fn wu_86_nothing_else_is_taken_for_a_notice() {
    for bad in [
        NoticeContent { seconds: 0, ..content() },
        NoticeContent { seconds: 86_401, ..content() },
        NoticeContent { snooze_minutes: 14, ..content() },
        NoticeContent { snooze_minutes: 1_441, ..content() },
        NoticeContent { message: "x".repeat(501), ..content() },
        NoticeContent { message: "a\rb".to_owned(), ..content() },
    ] {
        assert!(bad.argument(ID).is_err(), "{bad:?}");
    }
    let good =
        r#"{"kind":"policy","message":"m","notice_id":"BwcHBwcHBwcHBwcHBwcHBw","seconds":60,"snooze_minutes":0,"v":1}"#;
    assert!(NoticeContent::from_argument(&b64_encode(good.as_bytes())).is_ok());
    for (from, to) in [
        (r#""v":1"#, r#""v":2"#),
        (r#""v":1"#, r#""v":1,"more":1"#),
        (r#""policy""#, r#""other""#),
        (r#""seconds":60"#, r#""seconds":0"#),
        (r#""seconds":60"#, r#""seconds":-60"#),
        (r#""seconds":60"#, r#""seconds":"60""#),
        (r#""snooze_minutes":0,"#, ""),
        (r#""message":"m""#, r#""message":"m\u0007""#),
        ("BwcHBwcHBwcHBwcHBwcHBw", "BwcHBwcHBwcHBwcHBwcH"),
    ] {
        let bad = good.replace(from, to);
        assert_ne!(bad, good);
        assert!(NoticeContent::from_argument(&b64_encode(bad.as_bytes())).is_err(), "{bad}");
    }
    assert!(NoticeContent::from_argument("").is_err());
    assert!(NoticeContent::from_argument("not base64!").is_err());
    assert!(NoticeContent::from_argument(&"A".repeat(20_000)).is_err());
}

#[test]
fn wu_86_only_the_one_form_of_a_description_is_a_handle() {
    assert_eq!(handle_from_description(&handle_description(0x4c)), Some(0x4c));
    assert_eq!(handle_from_description(&handle_description(u64::MAX)), Some(u64::MAX));
    for other in [
        "main",
        "",
        "ownrmm-notice:",
        "ownrmm-notice:4c",
        "ownrmm-notice:000000000000004C",
        "ownrmm-notice:+00000000000004c",
        "ownrmm-notice:000000000000004c0",
        " ownrmm-notice:000000000000004c",
        "ownrmm-notice:0000000000000000",
    ] {
        assert_eq!(handle_from_description(other), None, "{other}");
    }
}

#[test]
fn wu_87_a_message_has_one_form() {
    let shown = Said::Shown.message(ID);
    assert_eq!(&shown[..8], b"ONRN\x01\x01\0\0");
    assert_eq!(shown[8..], [7; 16]);
    let all = [Said::Shown, Said::Answer(Answer::Snooze), Said::Answer(Answer::RestartNow)];
    let bytes: Vec<u8> = all.iter().flat_map(|said| said.message(ID)).collect();
    assert_eq!(Listener::new(ID).take(&bytes), Ok(all.to_vec()));
    // Byte by byte is the same.
    let mut listener = Listener::new(ID);
    let said: Vec<Said> = bytes.iter().flat_map(|b| listener.take(&[*b]).expect("well formed")).collect();
    assert_eq!(said, all);
    assert!(!listener.has_part());
}

#[test]
fn wu_88_every_other_byte_is_malformed() {
    for at in 0..24 {
        for flip in 1..=255_u8 {
            let mut bytes = Said::Shown.message(ID);
            bytes[at] ^= flip;
            // Another kind is well formed, and still wrong as the first message.
            assert_eq!(Listener::new(ID).take(&bytes), Err(Malformed), "byte {at} ^ {flip}");
        }
    }
    let shown = Said::Shown.message(ID);
    let snooze = Said::Answer(Answer::Snooze).message(ID);
    assert_eq!(Listener::new(ID).take(&snooze), Err(Malformed), "an answer before it was shown");
    assert_eq!(Listener::new(ID).take(&[shown, shown].concat()), Err(Malformed), "shown twice");
    let mut listener = Listener::new(ID);
    assert!(listener.take(&[&shown[..], &snooze.repeat(7)].concat()).is_ok(), "eight");
    assert_eq!(listener.take(&snooze), Err(Malformed), "a ninth");
    let mut listener = Listener::new(ID);
    assert_eq!(listener.take(&shown[..23]), Ok(vec![]));
    assert!(listener.has_part());
}

#[test]
fn wu_132_the_text_cannot_change_how_others_are_read() {
    assert_eq!(plain_message("Save your work.\nCall & ask \"IT\"."), "Save your work.\nCall & ask \"IT\".");
    assert_eq!(plain_message("a\u{202E}b\u{2066}c\u{200B}d\u{FEFF}e\u{2028}f\u{AD}g\u{E0041}h\u{7}i\tj"), "abcdefghij");
    assert_eq!(plain_message("a\u{34F}\u{3164}\u{2800}\u{85}\u{E0101}\u{FE0F}b"), "ab");
    for mark in ["\u{301}", "\u{651}", "\u{5B0}", "\u{E49}", "\u{301}\u{200B}", "\u{301}\u{651}"] {
        let plain = plain_message(&format!("a{}b", mark.repeat(40)));
        assert_eq!(plain.chars().count(), 6, "{plain:?}");
    }
    assert_eq!(plain_message("\n\n  \u{200F}\n"), "");
    assert_eq!(plain_message("שלום ä 日本"), "שלום ä 日本");
}

#[test]
fn wu_132_the_countdown_says_what_is_true() {
    let countdown = Countdown::new(600, 1_000);
    assert_eq!([1_000, 1_001, 2_000, 600_000, 601_000, 999_999].map(|at| countdown.left(at)), [600, 600, 599, 1, 0, 0]);
    let words = [0, 1, 59, 60, 61, 600, 3_599, 3_600, 3_660, 7_200, 86_400].map(Countdown::words);
    assert_eq!(
        words,
        [
            "This PC is about to restart.",
            "This PC restarts in 1 second.",
            "This PC restarts in 59 seconds.",
            "This PC restarts in 1 minute.",
            "This PC restarts in 2 minutes.",
            "This PC restarts in 10 minutes.",
            "This PC restarts in 60 minutes.",
            "This PC restarts in 1 hour.",
            "This PC restarts in 1 hour and 1 minute.",
            "This PC restarts in 2 hours.",
            "This PC restarts in 24 hours.",
        ]
    );
    assert!(Countdown::comes_back(301, 300) && Countdown::comes_back(400, 10) && Countdown::comes_back(61, 60));
    assert!(!Countdown::comes_back(300, 299) && !Countdown::comes_back(600, 301) && !Countdown::comes_back(59, 58));
}

// ---------------------------------------------------------------------------------------------------------
// A PC with people who are signed in
// ---------------------------------------------------------------------------------------------------------

/// What one started process did. The tests are the user, who controls all of it.
#[derive(Debug, Default)]
pub(super) struct Process {
    pub(super) logon: u64,
    pub(super) id: Option<NoticeId>,
    /// What waits in the pipe.
    pub(super) pipe: Vec<u8>,
    pub(super) is_pipe_broken: bool,
    pub(super) is_gone: bool,
    /// Windows takes its time to end it.
    pub(super) is_stubborn: bool,
    pub(super) pointed: u32,
    pub(super) was_ended: bool,
    /// Somebody has seen it, and it has said so.
    pub(super) is_seen: bool,
    /// Reads after it was ended would be a fault of the service.
    pub(super) reads_after_the_end: u32,
}

#[derive(Debug, Default)]
pub(super) struct Pc {
    pub(super) now_ms: u64,
    pub(super) people: Vec<Person>,
    pub(super) cannot_list: bool,
    pub(super) fault: Option<NoticeFault>,
    pub(super) has_no_randomness: bool,
    pub(super) processes: Vec<Process>,
    pub(super) ids: u8,
    pub(super) lists: u32,
    pub(super) listing_takes_ms: u64,
    /// Tries to start something.
    pub(super) starts: u32,
    /// Logons that are listed and not there any more.
    pub(super) gone: Vec<u64>,
    /// Each of the next lists says that it was asked for, and waits until it is let go.
    pub(super) gates: VecDeque<(Sender<()>, Receiver<()>)>,
}

#[derive(Debug, Clone, Default)]
pub(super) struct SimDesk(pub(super) Arc<Mutex<Pc>>);

impl SimDesk {
    pub(super) fn pc(&self) -> MutexGuard<'_, Pc> {
        self.0.lock().expect("the PC")
    }

    pub(super) fn with(logons: &[u64]) -> Self {
        let desk = Self::default();
        desk.pc().now_ms = 1_000_000;
        desk.pc().people = logons.iter().map(|id| person(*id)).collect();
        desk
    }

    pub(super) fn say(&self, process: usize, said: Said) {
        let mut pc = self.pc();
        let process = &mut pc.processes[process];
        let id = process.id.expect("an identifier");
        process.pipe.extend(said.message(id));
    }
}

pub(super) const fn person(id: u64) -> Person {
    Person { logon: Logon { session: id as u32, id: 100 + id }, is_away: false, is_reachable: true }
}

impl Desk for SimDesk {
    type Notice = usize;

    fn awake_ms(&self) -> u64 {
        self.pc().now_ms
    }

    fn new_id(&mut self) -> Option<NoticeId> {
        let mut pc = self.pc();
        pc.ids += 1;
        (!pc.has_no_randomness).then_some(NoticeId([pc.ids; 16]))
    }

    fn people(&mut self) -> Option<Vec<Person>> {
        let gate = self.pc().gates.pop_front();
        if let Some((entered, go_on)) = gate {
            let _ = entered.send(());
            let _ = go_on.recv();
        }
        let mut pc = self.pc();
        pc.lists += 1;
        pc.now_ms += pc.listing_takes_ms;
        (!pc.cannot_list).then(|| pc.people.clone())
    }

    fn start(&mut self, who: Logon, argument: &str) -> Result<usize, NoStart> {
        let (id, _) = NoticeContent::from_argument(argument).expect("the service writes only good ones");
        let mut pc = self.pc();
        pc.starts += 1;
        if pc.gone.contains(&who.id) || !pc.people.iter().any(|person| person.logon == who) {
            return Err(NoStart::Gone);
        }
        if let Some(fault) = pc.fault {
            return Err(NoStart::Failed(fault));
        }
        pc.processes.push(Process { logon: who.id, id: Some(id), ..Process::default() });
        Ok(pc.processes.len() - 1)
    }

    fn point(&mut self, notice: &mut usize) {
        self.pc().processes[*notice].pointed += 1;
    }

    fn listen(&mut self, notice: &mut usize, buffer: &mut [u8]) -> Heard {
        let mut pc = self.pc();
        let process = &mut pc.processes[*notice];
        if process.was_ended {
            process.reads_after_the_end += 1;
        }
        let count = process.pipe.len().min(buffer.len());
        if count == 0 {
            return if process.is_pipe_broken { Heard::Broken } else { Heard::Nothing };
        }
        for (slot, byte) in buffer.iter_mut().zip(process.pipe.drain(..count)) {
            *slot = byte;
        }
        Heard::Bytes(count)
    }

    fn has_ended(&mut self, notice: &mut usize) -> bool {
        self.pc().processes[*notice].is_gone
    }

    fn end(&mut self, notice: &mut usize) {
        let mut pc = self.pc();
        let process = &mut pc.processes[*notice];
        process.was_ended = true;
        process.is_gone |= !process.is_stubborn;
    }
}

/// A round, looked at by hand.
struct Scene {
    desk: SimDesk,
    round: Round<SimDesk>,
}

impl Scene {
    fn new(desk: SimDesk, waits_for_away: bool) -> Self {
        let mut scene = Self { desk, round: Round::default() };
        scene.round.begin(&mut scene.desk, Some((content(), waits_for_away)));
        let people = scene.desk.pc().people.len() as u64;
        scene.after(200 * people);
        scene
    }

    /// Lets time pass, and looks every 200 ms.
    fn after(&mut self, ms: u64) {
        let end = self.desk.pc().now_ms + ms;
        loop {
            self.round.look(&mut self.desk);
            let mut pc = self.desk.pc();
            if pc.now_ms >= end {
                return;
            }
            pc.now_ms = end.min(pc.now_ms + 200);
        }
    }

    fn states(&self) -> Vec<SeatState> {
        self.facts().seats.iter().map(|seat| seat.state).collect()
    }

    fn facts(&self) -> NoticeFacts {
        self.round.facts(0, self.desk.pc().now_ms)
    }

    fn verdict(&self) -> Verdict {
        verdict(Some(&self.facts()), content().seconds, self.desk.pc().now_ms)
    }

    fn started(&self) -> usize {
        self.desk.pc().processes.len()
    }
}

#[test]
fn wu_76_two_people_one_snoozes_and_one_restarts_now() {
    let mut scene = Scene::new(SimDesk::with(&[1, 2]), false);
    assert_eq!(scene.states(), [SeatState::Starting; 2]);
    assert_eq!(scene.desk.pc().processes.iter().map(|process| process.logon).collect::<Vec<_>>(), [101, 102]);
    scene.desk.say(0, Said::Shown);
    scene.after(400);
    scene.desk.say(1, Said::Shown);
    scene.after(200);
    assert!(scene.states().iter().all(|state| matches!(state, SeatState::Shown { .. })));
    assert_eq!(scene.verdict(), Verdict::Waiting);
    // One person's yes is not everybody's.
    scene.desk.say(1, Said::Answer(Answer::RestartNow));
    scene.after(200);
    assert_eq!(scene.states()[1], SeatState::RestartNow);
    assert_eq!(scene.verdict(), Verdict::Waiting);
    scene.desk.say(0, Said::Answer(Answer::Snooze));
    scene.after(200);
    assert_eq!(scene.verdict(), Verdict::Snoozed);
    // `WU-89`: the first answer counts.
    scene.desk.say(0, Said::Answer(Answer::RestartNow));
    scene.after(200);
    assert_eq!(scene.verdict(), Verdict::Snoozed);
}

#[test]
fn wu_76_everybody_has_to_agree_or_the_full_time_has_to_pass_after_the_last() {
    let mut scene = Scene::new(SimDesk::with(&[1, 2]), false);
    scene.desk.say(0, Said::Shown);
    scene.after(20_000);
    scene.desk.say(1, Said::Shown);
    scene.after(200);
    scene.after(599_600);
    assert_eq!(scene.verdict(), Verdict::Waiting, "the first has had 620 seconds, the second 599");
    scene.after(1_000);
    assert_eq!(scene.verdict(), Verdict::RanOut);

    let mut scene = Scene::new(SimDesk::with(&[1, 2]), false);
    for process in 0..2 {
        scene.desk.say(process, Said::Shown);
        scene.desk.say(process, Said::Answer(Answer::RestartNow));
    }
    scene.after(0);
    assert_eq!(scene.verdict(), Verdict::Agreed);
}

#[test]
fn wu_131_nobody_is_signed_in_and_nothing_is_started() {
    let mut scene = Scene::new(SimDesk::with(&[]), true);
    scene.after(10_000);
    assert_eq!((scene.started(), scene.verdict()), (0, Verdict::Nobody));
    // `WU-78`: somebody comes, and gets a notice.
    scene.desk.pc().people.push(person(3));
    scene.after(2_200);
    assert_eq!((scene.started(), scene.states()), (1, vec![SeatState::Starting]));
}

#[test]
fn wu_131_in_doubt_nothing_restarts() {
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.after(601_000);
    assert_eq!(scene.verdict(), Verdict::RanOut);
    scene.desk.pc().cannot_list = true;
    scene.after(2_200);
    assert_eq!(scene.verdict(), Verdict::Unknown, "the sessions cannot be listed");
    scene.desk.pc().cannot_list = false;
    scene.after(2_200);
    assert_eq!(scene.verdict(), Verdict::RanOut);

    // Somebody whom Windows does not hand over, beside somebody who agrees.
    let desk = SimDesk::with(&[1, 2]);
    desk.pc().people[1].is_reachable = false;
    let mut scene = Scene::new(desk, false);
    scene.desk.say(0, Said::Shown);
    scene.desk.say(0, Said::Answer(Answer::RestartNow));
    scene.after(59_000);
    assert_eq!((scene.started(), scene.verdict()), (1, Verdict::Waiting), "they may be signing in");
    scene.after(2_000);
    assert_eq!((scene.started(), scene.verdict()), (1, Verdict::Failed("unreachable")));

    // More sessions than anybody has.
    let scene = Scene::new(SimDesk::with(&(1..=257).collect::<Vec<_>>()), false);
    assert_eq!((scene.started(), scene.verdict()), (0, Verdict::Unknown));
}

#[test]
fn wu_133_old_facts_are_no_facts() {
    let seat = SeatFacts { logon: person(1).logon, state: SeatState::RestartNow };
    let facts = NoticeFacts {
        answers: 0,
        looked_ms: 10_000,
        is_listed: true,
        is_away: false,
        seats: vec![seat],
        people: (1, 0),
    };
    assert_eq!(verdict(Some(&facts), 600, 15_000), Verdict::Agreed);
    assert_eq!(verdict(Some(&facts), 600, 15_001), Verdict::Unknown, "the thread hangs");
    assert_eq!(verdict(None, 600, 15_000), Verdict::Unknown);
}

#[test]
fn wu_77_nobody_has_a_notice_while_somebody_is_away() {
    let desk = SimDesk::with(&[1, 2]);
    desk.pc().people[1].is_away = true;
    let mut scene = Scene::new(desk, true);
    scene.after(5_000);
    assert_eq!((scene.started(), scene.verdict()), (0, Verdict::Away));
    // Everybody is back.
    scene.desk.pc().people[1].is_away = false;
    scene.after(2_200);
    assert_eq!(scene.started(), 2);
    for process in 0..2 {
        scene.desk.say(process, Said::Shown);
    }
    scene.after(400_000);
    // Somebody locks their session. Everybody's notice goes, and later everybody gets the full time again.
    scene.desk.pc().people[0].is_away = true;
    scene.after(2_200);
    assert_eq!(scene.verdict(), Verdict::Away);
    assert!(scene.desk.pc().processes.iter().all(|process| process.was_ended));
    assert!(!scene.round.is_open());
    scene.desk.pc().people[0].is_away = false;
    scene.after(2_200);
    for process in 2..4 {
        scene.desk.say(process, Said::Shown);
    }
    scene.after(599_000);
    assert_eq!((scene.started(), scene.verdict()), (4, Verdict::Waiting));

    // With `after_notice` they get theirs like anybody else.
    let desk = SimDesk::with(&[1]);
    desk.pc().people[0].is_away = true;
    let scene = Scene::new(desk, false);
    assert_eq!((scene.started(), scene.states()), (1, vec![SeatState::Starting]));
}

#[test]
fn wu_78_people_come_and_go() {
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.after(599_000);
    scene.desk.pc().people.push(person(2));
    scene.after(3_000);
    assert_eq!(scene.states(), [SeatState::Starting; 2], "everybody has a new notice");
    assert!(scene.desk.pc().processes[0].was_ended);
    // The same session's number with another logon is somebody else.
    scene.desk.pc().people[1].logon.id += 1_000;
    scene.after(2_200);
    assert_eq!(scene.started(), 5);
    for process in 3..5 {
        scene.desk.say(process, Said::Shown);
    }
    scene.after(200);
    // One signs out: Windows ends their programs first, and the session is gone a little later.
    scene.desk.pc().processes[4].is_gone = true;
    scene.after(5_000);
    assert_eq!(scene.states()[1], SeatState::Ending);
    assert_eq!(scene.verdict(), Verdict::Waiting);
    scene.desk.pc().people.pop();
    scene.after(20_000);
    assert_eq!(scene.states().len(), 1, "nobody waits for them, and nothing has failed");
    assert_eq!(scene.verdict(), Verdict::Waiting);
}

#[test]
fn wu_78_somebody_signs_in_and_their_token_comes_later() {
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.after(200);
    let coming = Person { logon: Logon { session: 2, id: 0 }, is_away: false, is_reachable: false };
    scene.desk.pc().people.push(coming);
    scene.after(30_000);
    assert_eq!((scene.started(), scene.verdict()), (1, Verdict::Waiting));
    assert!(!scene.desk.pc().processes[0].was_ended, "the other keeps their notice meanwhile");
    scene.after(599_000);
    assert_ne!(scene.verdict(), Verdict::RanOut, "nothing restarts under somebody who signs in");
    scene.desk.pc().people[1] = person(2);
    scene.after(2_800);
    assert_eq!((scene.started(), scene.states()), (3, vec![SeatState::Starting; 2]));
}

#[test]
fn wu_131_whoever_is_somebody_else_by_now_is_not_started_for() {
    // Only `start` knows that the first person is gone, and the list never does.
    let desk = SimDesk::with(&[1, 2]);
    desk.pc().gone = vec![101];
    let mut scene = Scene::new(desk, false);
    let lists = scene.desk.pc().lists;
    assert!(lists >= 2, "it lists the sessions again at once: {lists}");
    scene.after(2_000);
    assert_eq!(scene.states()[0], SeatState::Failed(NoticeFault::NotStarted));
    assert_eq!((scene.started(), scene.desk.pc().starts), (1, 4), "three tries for one, and one for the other");
}

#[test]
fn wu_88_one_process_at_a_look_and_the_pipes_in_between() {
    let mut desk = SimDesk::with(&(1..=20).collect::<Vec<_>>());
    let mut round = Round::default();
    round.begin(&mut desk, Some((content(), false)));
    for started in 1..=20 {
        assert!(round.look(&mut desk));
        assert_eq!(desk.pc().processes.len(), started);
        desk.say(started - 1, Said::Shown);
    }
    assert!(!round.look(&mut desk));
    assert!(round.facts(0, 0).seats.iter().all(|seat| matches!(seat.state, SeatState::Shown { .. })));
}

#[test]
fn wu_88_a_part_of_a_message_in_a_broken_pipe_is_malformed() {
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.after(200);
    scene.desk.pc().processes[0].pipe = b"ONRN".to_vec();
    scene.desk.pc().processes[0].is_pipe_broken = true;
    scene.after(400);
    assert_eq!(scene.verdict(), Verdict::Failed("malformed"));
}

#[test]
fn wu_133_a_look_that_took_long_is_old_when_it_ends() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[]);
    desk.pc().listing_takes_ms = 5_001;
    *DUE.lock().expect("due") = Some(desk.clone());
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&content(), false);
    until("facts", || notices.facts().is_some());
    for _ in 0..20 {
        let facts = notices.facts().expect("facts");
        // The clock only goes forward, so this is the least that has passed since the question.
        let now = desk.awake_ms();
        assert!(now - facts.looked_ms >= 5_001, "the time before the question counts");
        assert_eq!(verdict(Some(&facts), 600, now), Verdict::Unknown);
        thread::sleep(Duration::from_millis(10));
    }
}

#[test]
fn wu_90_a_notice_that_its_user_ends_has_failed() {
    for is_killed in [true, false] {
        let mut scene = Scene::new(SimDesk::with(&[1]), false);
        scene.desk.say(0, Said::Shown);
        scene.after(200);
        // Killed, or only its handle closed.
        scene.desk.pc().processes[0].is_gone = is_killed;
        scene.desk.pc().processes[0].is_pipe_broken = !is_killed;
        scene.after(9_000);
        assert_eq!(scene.verdict(), Verdict::Waiting);
        scene.after(3_200);
        assert_eq!(scene.verdict(), Verdict::Failed("ended"));
        assert!(!scene.round.is_open());
    }
}

#[test]
fn wu_90_what_the_process_said_last_is_heard() {
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.desk.say(0, Said::Answer(Answer::RestartNow));
    scene.desk.pc().processes[0].is_gone = true;
    scene.desk.pc().processes[0].is_pipe_broken = true;
    scene.after(20_000);
    assert_eq!(scene.verdict(), Verdict::Agreed);
}

#[test]
fn wu_90_each_failure_has_its_name_and_leaves_nothing() {
    // It never speaks.
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.after(29_600);
    assert_eq!(scene.verdict(), Verdict::Waiting);
    assert!(scene.desk.pc().processes[0].pointed > 100, "it is told its handle again and again");
    scene.after(600);
    assert_eq!(scene.verdict(), Verdict::Failed("not_shown"));
    assert!(scene.desk.pc().processes[0].was_ended && !scene.round.is_open());
    // It is late: nobody listens any more.
    scene.desk.say(0, Said::Shown);
    scene.after(5_000);
    assert_eq!((scene.verdict(), scene.desk.pc().processes[0].reads_after_the_end), (Verdict::Failed("not_shown"), 0));

    // It ends at once.
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.pc().processes[0].is_gone = true;
    scene.after(0);
    assert_eq!(scene.verdict(), Verdict::Failed("not_shown"));

    let desk = SimDesk::with(&[1, 2]);
    desk.pc().fault = Some(NoticeFault::NotStarted);
    assert_eq!(Scene::new(desk, false).verdict(), Verdict::Failed("not_started"));

    // It was started and has no pipe: it is ended and waited for, like any other.
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.pc().processes[0].is_pipe_broken = true;
    scene.desk.pc().processes[0].is_stubborn = true;
    scene.after(200);
    assert_eq!(scene.verdict(), Verdict::Failed("not_shown"));
    assert!(scene.desk.pc().processes[0].was_ended && scene.round.is_open());

    let desk = SimDesk::with(&[1]);
    desk.pc().has_no_randomness = true;
    assert_eq!(Scene::new(desk, false).verdict(), Verdict::Failed("not_started"));
}

#[test]
fn wu_88_a_replaced_process_that_floods_or_sends_nonsense_is_ended() {
    let other = Said::Shown.message(NoticeId([99; 16])).to_vec();
    let cases: Vec<Vec<u8>> = vec![
        vec![0],
        b"ONRN".to_vec(),
        vec![0xFF; 1_000_000],
        other,
        Said::Answer(Answer::RestartNow).message(NoticeId([1; 16])).to_vec(),
        Said::Shown.message(NoticeId([1; 16])).repeat(50_000),
    ];
    for bytes in cases {
        let mut scene = Scene::new(SimDesk::with(&[1, 2]), false);
        let sent = bytes.len();
        scene.desk.pc().processes[0].pipe = bytes;
        scene.desk.say(1, Said::Shown);
        scene.desk.say(1, Said::Answer(Answer::RestartNow));
        scene.after(2_400);
        assert_eq!(scene.verdict(), Verdict::Failed("malformed"), "{sent} bytes");
        let pc = scene.desk.pc();
        assert!(pc.processes[0].was_ended && !pc.processes[1].was_ended);
        assert!(sent - pc.processes[0].pipe.len() <= 256, "one look reads one buffer");
        assert_eq!(pc.processes[0].reads_after_the_end, 0);
    }
    // Nonsense after a good answer takes the answer back.
    let mut scene = Scene::new(SimDesk::with(&[1]), false);
    scene.desk.say(0, Said::Shown);
    scene.desk.say(0, Said::Answer(Answer::RestartNow));
    scene.after(200);
    assert_eq!(scene.verdict(), Verdict::Agreed);
    scene.desk.pc().processes[0].pipe.push(1);
    scene.after(2_400);
    assert_eq!(scene.verdict(), Verdict::Failed("malformed"));
}

#[test]
fn wu_89_a_button_that_is_not_there_changes_nothing() {
    let mut desk = SimDesk::with(&[1]);
    let mut round = Round::default();
    round.begin(&mut desk, Some((NoticeContent { snooze_minutes: 0, ..content() }, false)));
    round.look(&mut desk);
    desk.say(0, Said::Shown);
    desk.say(0, Said::Answer(Answer::Snooze));
    round.look(&mut desk);
    assert!(matches!(round.facts(0, 0).seats[0].state, SeatState::Shown { .. }));
    desk.say(0, Said::Answer(Answer::RestartNow));
    round.look(&mut desk);
    assert_eq!(round.facts(0, 0).seats[0].state, SeatState::RestartNow);
}

// ---------------------------------------------------------------------------------------------------------
// The thread and the agent's loop
// ---------------------------------------------------------------------------------------------------------

/// Every thread asks for the PC that is due. A test holds this lock while it runs.
static DUE: Mutex<Option<SimDesk>> = Mutex::new(None);
static ONE_AT_A_TIME: Mutex<()> = Mutex::new(());

fn due_desk() -> SimDesk {
    DUE.lock().expect("the PC that is due").clone().expect("a PC")
}

fn until(what: &str, mut is_so: impl FnMut() -> bool) {
    let end = Instant::now() + Duration::from_secs(20);
    while !is_so() {
        assert!(Instant::now() < end, "never: {what}");
        thread::sleep(Duration::from_millis(5));
    }
}

#[test]
fn wu_91_wu_134_the_thread_shows_withdraws_and_goes() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[1]);
    *DUE.lock().expect("due") = Some(desk.clone());
    let mut notices = NoticeThread::new(due_desk);
    assert!(!notices.is_open(desk.awake_ms()) && notices.facts().is_none());
    notices.show(&content(), false);
    assert!(notices.is_open(desk.awake_ms()));
    until("a process", || desk.pc().processes.len() == 1);
    desk.pc().processes[0].is_stubborn = true;
    let shown =
        |facts: NoticeFacts| matches!(facts.seats.as_slice(), [seat] if matches!(seat.state, SeatState::Shown { .. }));
    desk.say(0, Said::Shown);
    until("the first is shown", || notices.facts().is_some_and(shown));
    // `WU-89`: what an earlier notice says comes to nothing.
    let mut second = content();
    second.message = "Another".to_owned();
    // Hold the PC so the thread cannot publish facts of the second round yet.
    let pc = desk.pc();
    notices.show(&second, false);
    assert!(notices.facts().is_none(), "no fact of the first round is taken for one of the second");
    drop(pc);
    // One process for each person: the second waits until the first is gone.
    until("facts of the second round", || desk.pc().processes[0].was_ended && notices.facts().is_some());
    let facts = notices.facts().expect("the second round");
    assert_eq!(facts.seats, [SeatFacts { logon: person(1).logon, state: SeatState::Starting }]);
    assert_eq!(verdict(Some(&facts), 600, desk.awake_ms()), Verdict::Waiting);
    assert_eq!(desk.pc().processes.len(), 1);
    assert!(!desk.pc().processes[0].is_gone);
    desk.pc().processes[0].is_gone = true;
    until("the second process", || desk.pc().processes.len() == 2);
    desk.say(0, Said::Answer(Answer::RestartNow));
    desk.say(1, Said::Shown);
    until("the second is shown", || notices.facts().is_some_and(shown));
    assert!(desk.pc().processes[0].was_ended);
    assert_eq!(desk.pc().processes[0].reads_after_the_end, 0);
    notices.withdraw();
    until("the second is ended", || desk.pc().processes[1].was_ended);
    until("nothing is open", || !notices.is_open(desk.awake_ms()));
    // And again, on a new thread.
    notices.show(&content(), false);
    until("the third process", || desk.pc().processes.len() == 3);
    drop(notices);
    until("the third is ended", || desk.pc().processes[2].was_ended);
}

#[test]
fn wu_133_before_a_restart_only_an_answer_to_a_new_question_counts() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[]);
    *DUE.lock().expect("due") = Some(desk.clone());
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&content(), false);
    let known = |notices: &NoticeThread<SimDesk>| verdict(notices.facts().as_ref(), 600, desk.awake_ms());
    until("nobody", || known(&notices) == Verdict::Nobody);
    // The clock of this PC stands still, so nothing makes the thread list the sessions again but a question.
    desk.pc().people.push(person(1));
    thread::sleep(Duration::from_millis(500));
    assert_eq!(known(&notices), Verdict::Nobody);
    let asked = notices.ask();
    until("an answer", || notices.facts().is_some_and(|facts| facts.answers >= asked));
    assert_eq!(known(&notices), Verdict::Waiting);
}

#[test]
fn wu_134_what_does_not_go_away_holds_an_update_back_for_ten_minutes() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[1]);
    *DUE.lock().expect("due") = Some(desk.clone());
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&content(), false);
    until("a process", || desk.pc().processes.len() == 1);
    desk.pc().processes[0].is_stubborn = true;
    notices.withdraw();
    until("it is ended", || desk.pc().processes[0].was_ended);
    let at = |ms: u64| 1_000_000 + ms;
    assert!(notices.is_open(at(599_999)));
    assert!(!notices.is_open(at(600_000)));
    // The next round does not start a second one beside it.
    notices.show(&content(), false);
    until("facts", || notices.facts().is_some_and(|facts| facts.seats.len() == 1));
    desk.pc().now_ms += 5_000;
    until("still there", || verdict(notices.facts().as_ref(), 600, desk.awake_ms()) == Verdict::Failed("still_there"));
    assert_eq!(desk.pc().processes.len(), 1);
    desk.pc().processes[0].is_gone = true;
}

#[test]
fn wu_89_wu_133_nothing_of_an_earlier_order_is_taken_for_the_new_one() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[1]);
    let gates = [(); 2].map(|()| {
        let ((entered, has_entered), (let_go, go_on)) = (channel(), channel());
        desk.pc().gates.push_back((entered, go_on));
        (has_entered, let_go)
    });
    *DUE.lock().expect("due") = Some(desk);
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&content(), false);
    // The first round is in the middle of a look when the second order comes.
    gates[0].0.recv().expect("the first list");
    notices.show(&content(), false);
    gates[0].1.send(()).expect("go on");
    gates[1].0.recv().expect("the second list");
    assert_eq!(notices.facts(), None);
    gates[1].1.send(()).expect("go on");
    until("facts of the second", || notices.facts().is_some());
}

#[test]
fn wu_134_a_round_without_a_process_keeps_no_update_back() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    for people in [&[][..], &[1][..]] {
        let desk = SimDesk::with(people);
        for person in &mut desk.pc().people {
            person.is_away = true;
        }
        *DUE.lock().expect("due") = Some(desk.clone());
        let mut notices = NoticeThread::new(due_desk);
        // Check the hold before the thread can list the sessions.
        let pc = desk.pc();
        notices.show(&content(), true);
        assert!(notices.is_open(pc.now_ms), "the thread has not looked yet");
        drop(pc);
        until("facts", || notices.facts().is_some());
        assert!(desk.pc().processes.is_empty());
        assert!(!notices.is_open(desk.awake_ms()), "nobody is there, or somebody is away");
    }
}

#[test]
fn wu_157_the_third_notice_keeps_no_update_back_once_it_is_there() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let desk = SimDesk::with(&[1]);
    *DUE.lock().expect("due") = Some(desk.clone());
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&NoticeContent::accepted(), false);
    until("a process", || desk.pc().processes.len() == 1);
    assert!(notices.is_open(desk.awake_ms()));
    desk.say(0, Said::Shown);
    let is_shown = |facts: &NoticeFacts| facts.seats.iter().all(|seat| matches!(seat.state, SeatState::Shown { .. }));
    until("shown", || notices.facts().as_ref().is_some_and(is_shown));
    for wait_ms in [600_000, 5_000] {
        // Another look of the thread, at the later time.
        let looks = desk.pc().lists;
        desk.pc().now_ms += wait_ms;
        until("a look", || desk.pc().lists > looks);
    }
    assert!(!notices.is_open(desk.awake_ms()), "an update may begin");
    assert!(!desk.pc().processes[0].was_ended, "and it stays on the screen");
}

#[test]
fn wu_157_a_third_notice_that_could_not_be_shown_comes_later() {
    let desk = SimDesk::with(&[1]);
    desk.pc().fault = Some(NoticeFault::NotStarted);
    let mut scene = Scene { desk, round: Round::default() };
    scene.round.begin(&mut scene.desk, Some((NoticeContent::accepted(), false)));
    scene.after(60_000);
    assert_eq!((scene.started(), scene.desk.pc().starts), (0, 1), "it is not tried again and again");
    scene.desk.pc().fault = None;
    scene.after(13 * 60_000);
    assert_eq!(scene.started(), 0);
    scene.after(3 * 60_000);
    assert_eq!(scene.started(), 1);
}

#[test]
fn wu_133_a_thread_that_panics_leaves_no_facts_and_makes_room_for_another() {
    let _one = ONE_AT_A_TIME.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
    let mut notices = NoticeThread::<SimDesk>::new(|| panic!("a test's panic"));
    notices.show(&content(), false);
    until("the thread is gone", || !notices.is_open(0));
    assert_eq!(notices.facts(), None);
    let desk = SimDesk::with(&[]);
    *DUE.lock().expect("due") = Some(desk);
    let mut notices = NoticeThread::new(due_desk);
    notices.show(&content(), false);
    until("facts", || notices.facts().is_some());
}

/// A backend that the test plays.
#[derive(Debug, Clone, Default)]
struct Hand(Arc<Mutex<HandState>>);

#[derive(Debug, Default)]
struct HandState {
    shown: Vec<NoticeContent>,
    waits_for_away: Vec<bool>,
    asked: u64,
    withdrawn: usize,
    facts: Option<NoticeFacts>,
    is_open: bool,
}

impl NoticeBackend for Hand {
    fn show(&mut self, content: &NoticeContent, waits_for_away: bool) {
        let mut hand = self.0.lock().expect("the hand");
        hand.waits_for_away.push(waits_for_away);
        hand.shown.push(content.clone());
        (hand.facts, hand.is_open) = (None, true);
    }

    fn withdraw(&mut self) {
        let mut hand = self.0.lock().expect("the hand");
        hand.withdrawn += 1;
        (hand.facts, hand.is_open) = (None, false);
    }

    fn facts(&self) -> Option<NoticeFacts> {
        self.0.lock().expect("the hand").facts.clone()
    }

    fn ask(&mut self) -> u64 {
        let mut hand = self.0.lock().expect("the hand");
        hand.asked += 1;
        hand.asked
    }

    fn is_open(&self, _now_ms: u64) -> bool {
        self.0.lock().expect("the hand").is_open
    }
}

struct Engine {
    engine: NoticeEngine,
    driver: SimulatedDriver,
    hand: Hand,
}

impl Engine {
    fn new() -> Self {
        let hand = Hand::default();
        let mut driver = SimulatedDriver::new(1);
        driver.notices = Some(Box::new(hand.clone()));
        Self { engine: NoticeEngine::new(), driver, hand }
    }

    fn tick(&mut self, order: Option<NoticeOrder>) {
        match order {
            Some(order) => self.engine.tick(&mut self.driver, order, false, None),
            None => self.engine.withdraw(&mut self.driver, Withdrawn::NoNeed),
        }
    }

    fn states(&self, states: &[SeatState]) {
        let seats = states.iter().map(|state| SeatFacts { logon: person(1).logon, state: *state }).collect();
        let looked_ms = self.driver.awake_ms();
        let mut hand = self.hand.0.lock().expect("the hand");
        hand.facts = Some(NoticeFacts {
            answers: hand.asked,
            looked_ms,
            is_listed: true,
            is_away: false,
            seats,
            people: (1, 0),
        });
    }

    fn withdrawn(&self) -> usize {
        self.hand.0.lock().expect("the hand").withdrawn
    }

    fn shown(&self) -> usize {
        self.hand.0.lock().expect("the hand").shown.len()
    }
}

fn order() -> NoticeOrder {
    NoticeOrder {
        kind: NoticeKind::Policy,
        message: String::new(),
        seconds: 600,
        snooze_minutes: 60,
        snooze_limit: 2,
        waits_for_away: true,
    }
}

const MINUTE: u64 = 60_000;

#[test]
fn wu_74_snoozes_are_counted_and_the_last_notice_offers_none() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    for used in 0..2 {
        engine.states(&[SeatState::RestartNow, SeatState::Snoozed]);
        engine.tick(Some(order()));
        engine.driver.clock.advance_both_ms(60 * MINUTE - 1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), used + 1, "nobody is asked before the snooze is over");
        engine.driver.clock.advance_both_ms(1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), used + 2);
    }
    let offered: Vec<u32> =
        engine.hand.0.lock().expect("the hand").shown.iter().map(|content| content.snooze_minutes).collect();
    assert_eq!(offered, [60, 60, 0]);
    // The need is gone, and so are its snoozes.
    engine.tick(None);
    engine.tick(Some(order()));
    assert_eq!(engine.hand.0.lock().expect("the hand").shown.last().map(|content| content.snooze_minutes), Some(60));
}

#[test]
fn wu_90_after_a_failure_it_waits_twice_as_long_each_time() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    for (round, minutes) in [15, 30, 60, 120, 240, 240, 240].into_iter().enumerate() {
        engine.states(&[SeatState::RestartNow, SeatState::Failed(NoticeFault::Malformed)]);
        engine.tick(Some(order()));
        assert_eq!(engine.hand.0.lock().expect("the hand").withdrawn, round + 1);
        engine.driver.clock.advance_both_ms(minutes * MINUTE - 1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), round + 1);
        engine.driver.clock.advance_both_ms(1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), round + 2);
    }
    let failed =
        |event: &LogEvent| matches!(event, LogEvent::Notice { fault: Some("malformed"), agreed: 1, people: 2, .. });
    assert_eq!(engine.driver.log.events().iter().filter(|event| failed(event)).count(), 7);
}

#[test]
fn wu_133_a_round_of_which_nobody_knows_anything_has_failed_after_a_minute() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    engine.tick(Some(order()));
    engine.driver.clock.advance_both_ms(MINUTE - 1);
    engine.tick(Some(order()));
    assert_eq!(engine.hand.0.lock().expect("the hand").withdrawn, 0);
    engine.driver.clock.advance_both_ms(1);
    engine.tick(Some(order()));
    assert_eq!(engine.hand.0.lock().expect("the hand").withdrawn, 1);
    engine.driver.clock.advance_both_ms(15 * MINUTE);
    engine.tick(Some(order()));
    assert_eq!(engine.shown(), 2);
}

#[test]
fn wu_133_wu_91_when_it_is_over_the_notices_stay_and_nothing_follows_by_itself() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    engine.states(&[SeatState::RestartNow]);
    engine.tick(Some(order()));
    engine.tick(Some(order()));
    assert_eq!((engine.withdrawn(), engine.hand.0.lock().expect("the hand").asked), (0, 1), "it looks once more first");
    // Meanwhile somebody snoozed: the round has not ended after all.
    engine.states(&[SeatState::Shown { at_ms: engine.driver.awake_ms() }]);
    engine.tick(Some(order()));
    assert!(!engine.engine.is_over());
    engine.states(&[SeatState::RestartNow]);
    engine.tick(Some(order()));
    engine.states(&[SeatState::RestartNow]);
    for _ in 0..5 {
        engine.tick(Some(order()));
        engine.driver.clock.advance_both_ms(600 * MINUTE);
    }
    assert!(engine.engine.is_over());
    assert_eq!((engine.shown(), engine.withdrawn()), (1, 0));
    // Something went wrong afterwards. The notices go, and the next one waits.
    engine.engine.lose(&mut engine.driver);
    engine.tick(Some(order()));
    assert_eq!((engine.shown(), engine.withdrawn()), (1, 1));
}

#[test]
fn wu_80_wu_90_another_order_ends_no_wait() {
    for (state, minutes) in [(SeatState::Snoozed, 60), (SeatState::Failed(NoticeFault::Ended), 15)] {
        let mut engine = Engine::new();
        engine.tick(Some(order()));
        engine.states(&[state]);
        engine.tick(Some(order()));
        let other = NoticeOrder { message: "Another text".to_owned(), ..order() };
        engine.driver.clock.advance_both_ms(minutes * MINUTE - 1);
        engine.tick(Some(other.clone()));
        engine.tick(Some(other.clone()));
        assert_eq!(engine.shown(), 1);
        engine.driver.clock.advance_both_ms(1);
        engine.tick(Some(other));
        let hand = engine.hand.0.lock().expect("the hand");
        assert_eq!(hand.shown.last().map(|content| content.message.as_str()), Some("Another text"));
    }
}

#[test]
fn wu_90_the_waits_begin_again_after_a_round_without_a_failure() {
    let mut engine = Engine::new();
    let fail_and_wait = |engine: &mut Engine, minutes: u64| {
        engine.states(&[SeatState::Failed(NoticeFault::Ended)]);
        engine.tick(Some(order()));
        let shown = engine.shown();
        engine.driver.clock.advance_both_ms(minutes * MINUTE - 1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), shown);
        engine.driver.clock.advance_both_ms(1);
        engine.tick(Some(order()));
        assert_eq!(engine.shown(), shown + 1);
    };
    engine.tick(Some(order()));
    fail_and_wait(&mut engine, 15);
    fail_and_wait(&mut engine, 30);
    engine.states(&[SeatState::Snoozed]);
    engine.tick(Some(order()));
    engine.driver.clock.advance_both_ms(60 * MINUTE);
    engine.tick(Some(order()));
    fail_and_wait(&mut engine, 15);
}

#[test]
fn wu_133_a_minute_of_not_knowing_is_a_minute_in_one_piece() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    for _ in 0..3 {
        engine.driver.clock.advance_both_ms(50_000);
        engine.tick(Some(order()));
        engine.states(&[SeatState::Starting]);
        engine.tick(Some(order()));
    }
    assert_eq!(engine.withdrawn(), 0);
}

#[test]
fn wu_76_wu_77_the_round_gets_what_the_policy_says() {
    let mut engine = Engine::new();
    engine.tick(Some(order()));
    engine.engine.withdraw(&mut engine.driver, Withdrawn::Slept);
    engine.tick(Some(NoticeOrder { waits_for_away: false, ..order() }));
    assert_eq!(engine.hand.0.lock().expect("the hand").waits_for_away, [true, false]);
}

#[test]
fn wu_76_whoever_is_not_served_yet_or_no_more_holds_up_the_end() {
    let shown = SeatState::Shown { at_ms: 0 };
    for other in [SeatState::Starting, SeatState::Ending] {
        for first in [shown, SeatState::RestartNow] {
            let seats = [first, other].map(|state| SeatFacts { logon: person(1).logon, state }).to_vec();
            let facts =
                NoticeFacts { answers: 0, looked_ms: 900_000, is_listed: true, is_away: false, seats, people: (1, 0) };
            assert_eq!(verdict(Some(&facts), 600, 900_000), Verdict::Waiting, "{first:?} beside {other:?}");
        }
    }
}
