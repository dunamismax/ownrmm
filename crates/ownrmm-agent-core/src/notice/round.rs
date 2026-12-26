//! One round of notices, on a thread of its own (`WU-85`, `WU-88`, `WU-90`, `WU-91`, `WU-131`, `WU-133`, `WU-134`).
//!
//! The thread is the only one that touches the processes and the pipes, and it does so through [`Desk`]. What it finds
//! it writes down as [`NoticeFacts`]. The agent's loop reads those, gives an order or takes it back, and never waits.

use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, PoisonError};
use std::thread;
use std::time::Duration;

use super::{Answer, Listener, NoticeContent, NoticeId, NoticeKind, Said};

/// How long a process has to say *shown* (`WU-87`).
const SHOWN_WITHIN_MS: u64 = 30_000;
/// How long a part of a message may wait for the rest (`WU-88`).
const PART_WAITS_MS: u64 = 2_000;
/// How often the sessions are listed (`WU-91`).
const LIST_EVERY_MS: u64 = 2_000;
/// How long after its process ended a notice may still belong to somebody who is signing out (`WU-90`).
const SIGNING_OUT_MS: u64 = 10_000;
/// How long a third notice that could not be shown waits until it is tried again (`WU-157`).
const WARN_AGAIN_MS: u64 = 15 * 60_000;
/// How long somebody may take to sign in before a person without a token counts as a failure (`WU-131`).
const SIGNING_IN_MS: u64 = 60_000;
/// How long a process that was ended may keep the next one of the same person from starting (`WU-134`).
const STILL_THERE_MS: u64 = 5_000;
/// How long something that does not go away keeps the agent's own update back (`WU-134`).
const HOLDS_BACK_MS: u64 = 10 * 60_000;
/// How often the start for one person is tried again after they turned out to be somebody else.
const MAX_STARTS: u8 = 3;
/// How old facts may be (`WU-133`).
const FRESH_MS: u64 = 5_000;
/// Most sessions with a person (`WU-131`).
const MAX_PEOPLE: usize = 256;
/// The pause between two looks while a process has to be told its handle, and otherwise (`WU-86`, `WU-88`).
const LOOK_SOON: Duration = Duration::from_millis(100);
const LOOK: Duration = Duration::from_millis(200);
/// The pause after a start. The pipes were read once, and somebody else may wait for their notice.
const GO_ON: Duration = Duration::from_millis(1);

/// One logon of one person: a session's number can be given out again (`WU-131`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct Logon {
    /// The session.
    pub session: u32,
    /// The logon identifier of the user's token. 0 where the token could not be had.
    pub id: u64,
}

/// Somebody who is signed in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Person {
    /// Who.
    pub logon: Logon,
    /// Locked, disconnected, or not known (`WU-77`).
    pub is_away: bool,
    /// Whether the service has their token. Without one there is no notice, and nothing restarts.
    pub is_reachable: bool,
}

/// Why a session has no notice (`WU-90`). A name for the log, never what the process sent.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoticeFault {
    /// Somebody is signed in and Windows does not give their token.
    Unreachable,
    /// The process could not be started or contained.
    NotStarted,
    /// The process of this person's last notice is not gone.
    StillThere,
    /// It did not say *shown* in time, or it could not, because its handle did not reach it.
    NotShown,
    /// It sent something that the program never sends.
    Malformed,
    /// It ended without an answer, and its user is still signed in.
    Ended,
}

impl NoticeFault {
    /// Its name in the log.
    #[must_use]
    pub const fn name(self) -> &'static str {
        match self {
            Self::Unreachable => "unreachable",
            Self::NotStarted => "not_started",
            Self::StillThere => "still_there",
            Self::NotShown => "not_shown",
            Self::Malformed => "malformed",
            Self::Ended => "ended",
        }
    }
}

/// Why nothing was started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NoStart {
    /// That person is not signed in there any more, or somebody else is.
    Gone,
    /// It failed, and nothing of it is left.
    Failed(NoticeFault),
}

/// What a look at a pipe found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Heard {
    /// Nothing is there.
    Nothing,
    /// So many bytes were read.
    Bytes(usize),
    /// Nobody holds the other end any more, and everything was read.
    Broken,
}

/// What the thread needs of the operating system.
pub trait Desk {
    /// The process, its job and its pipe.
    type Notice;

    /// A clock that stops while the machine sleeps (`WU-81`).
    fn awake_ms(&self) -> u64;

    /// 16 random bytes, or nothing.
    fn new_id(&mut self) -> Option<NoticeId>;

    /// Who is signed in (`WU-131`). `None` if that cannot be said for certain.
    fn people(&mut self) -> Option<Vec<Person>>;

    /// Starts the program for that person and hands it its handle (`WU-85`, `WU-130`). If there is a process, it is given
    /// back also when the handle did not reach it: its pipe is then broken, and it is ended like any other.
    ///
    /// # Errors
    ///
    /// Why not.
    fn start(&mut self, who: Logon, argument: &str) -> Result<Self::Notice, NoStart>;

    /// Tells the process its handle once more (`WU-86`).
    fn point(&mut self, notice: &mut Self::Notice);

    /// Reads what is already there, and never waits (`WU-88`).
    fn listen(&mut self, notice: &mut Self::Notice, buffer: &mut [u8]) -> Heard;

    /// Whether every process of it is gone. Never waits.
    fn has_ended(&mut self, notice: &mut Self::Notice) -> bool;

    /// Closes the pipe and ends the process, without waiting for it.
    fn end(&mut self, notice: &mut Self::Notice);
}

/// How it stands with one person's notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SeatState {
    /// It has not said *shown* yet.
    Starting,
    /// It is on the screen, since then.
    Shown {
        /// In awake time.
        at_ms: u64,
    },
    /// It was shown, and its process is gone without an answer. Its user may be signing out (`WU-90`).
    Ending,
    /// The person asked for later.
    Snoozed,
    /// The person agrees to a restart now.
    RestartNow,
    /// There is none.
    Failed(NoticeFault),
}

/// One person's notice.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SeatFacts {
    /// Whose.
    pub logon: Logon,
    /// How it stands.
    pub state: SeatState,
}

/// What is known about a round (`WU-133`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeFacts {
    /// The last [`NoticeBackend::ask`] that they answer: everything was looked at after it.
    pub answers: u64,
    /// When the thread last looked, in awake time.
    pub looked_ms: u64,
    /// Whether it knows who is signed in.
    pub is_listed: bool,
    /// Somebody is away, and so nobody has a notice (`WU-77`).
    pub is_away: bool,
    /// Everybody who is signed in, unless somebody is away.
    pub seats: Vec<SeatFacts>,
    /// How many people are signed in, and how many of them are away (`PR-303`).
    pub people: (u32, u32),
}

impl NoticeFacts {
    /// Whether they still count at `now_ms`. If not, nothing restarts.
    #[must_use]
    pub const fn are_fresh(&self, now_ms: u64) -> bool {
        self.is_listed && now_ms.saturating_sub(self.looked_ms) <= FRESH_MS
    }
}

/// One person with the process that serves them.
struct Seat<N> {
    person: Person,
    listener: Listener,
    notice: Option<N>,
    /// Its process is to be started. So often it was tried.
    due: Option<u8>,
    /// When the process was started, and before that when the seat was made.
    since_ms: u64,
    /// Since when a part of a message waits.
    part_since_ms: Option<u64>,
    /// Since when its process is gone, or its pipe broken.
    gone_since_ms: Option<u64>,
    state: SeatState,
}

/// Processes that were ended and are not gone yet, each with its person (`WU-134`).
type Leaving<N> = Vec<(Logon, N)>;

/// The notices of everybody who is signed in.
pub struct Round<D: Desk> {
    /// What to show, and whether nobody sees it while somebody is away (`WU-77`).
    order: Option<(NoticeContent, bool)>,
    seats: Vec<Seat<D::Notice>>,
    leaving: Leaving<D::Notice>,
    listed_ms: Option<u64>,
    is_listed: bool,
    is_away: bool,
    people: (u32, u32),
}

impl<D: Desk> fmt::Debug for Round<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Round").field("seats", &self.seats.len()).field("leaving", &self.leaving.len()).finish()
    }
}

impl<D: Desk> Default for Round<D> {
    fn default() -> Self {
        Self {
            order: None,
            seats: Vec::new(),
            leaving: Vec::new(),
            listed_ms: None,
            is_listed: false,
            is_away: false,
            people: (0, 0),
        }
    }
}

impl<D: Desk> Round<D> {
    /// Ends what is shown (`WU-91`) and begins with another order, or with none.
    pub fn begin(&mut self, desk: &mut D, order: Option<(NoticeContent, bool)>) {
        self.end_all(desk);
        self.order = order;
        (self.listed_ms, self.is_listed, self.is_away) = (None, false, false);
    }

    /// Looks once at everything, and starts at most one process, so that a start never keeps the others waiting for long.
    /// Waits for nothing but Windows itself. Says whether it has started one.
    pub fn look(&mut self, desk: &mut D) -> bool {
        self.leaving.retain_mut(|(_, notice)| !desk.has_ended(notice));
        let Some((content, waits_for_away)) = self.order.clone() else { return false };
        let is_warning = content.kind == NoticeKind::Accepted;
        for seat in &mut self.seats {
            seat.look(desk, &content, &mut self.leaving);
        }
        let now = desk.awake_ms();
        if self.listed_ms.is_none_or(|listed| now.saturating_sub(listed) >= LIST_EVERY_MS) {
            self.list(desk, waits_for_away, is_warning);
        }
        self.start_one(desk, &content)
    }

    /// Lists the sessions at the next look, whenever the last time was.
    pub fn list_again(&mut self) {
        self.listed_ms = None;
    }

    fn list(&mut self, desk: &mut D, waits_for_away: bool, is_warning: bool) {
        // The time before the question: an answer that took long is old when it comes (`WU-133`).
        self.listed_ms = Some(desk.awake_ms());
        let people = desk.people().filter(|people| people.len() <= MAX_PEOPLE);
        self.is_listed = people.is_some();
        let Some(people) = people else { return };
        let count = |number: usize| u32::try_from(number).unwrap_or(u32::MAX);
        self.people = (count(people.len()), count(people.iter().filter(|person| person.is_away).count()));
        // `WU-90`: whoever is gone is no longer waited for, and their notice has not failed.
        let is_here = |logon: Logon| people.iter().any(|person| person.logon == logon);
        let (stay, gone): (Vec<_>, Vec<_>) = self.seats.drain(..).partition(|seat| is_here(seat.person.logon));
        self.seats = stay;
        for mut seat in gone {
            seat.leave(desk, &mut self.leaving);
        }
        let now = desk.awake_ms();
        if is_warning {
            // `WU-157`: each logon gets it once. Whoever has closed it is served, and whoever could not get it gets it later.
            for seat in self.seats.iter_mut().filter(|seat| matches!(seat.state, SeatState::Failed(_))) {
                if now.saturating_sub(seat.since_ms) >= WARN_AGAIN_MS {
                    *seat = Seat::new(seat.person, now);
                }
            }
            let is_known = |person: &Person| self.seats.iter().any(|seat| seat.person.logon == person.logon);
            let new: Vec<_> = people.into_iter().filter(|person| !is_known(person)).collect();
            self.seats.extend(new.into_iter().map(|person| Seat::new(person, now)));
            return;
        }
        for seat in &mut self.seats {
            if seat.state == SeatState::Ending
                && seat.gone_since_ms.is_some_and(|gone| now.saturating_sub(gone) >= SIGNING_OUT_MS)
            {
                seat.state = SeatState::Failed(NoticeFault::Ended);
            }
        }
        self.is_away = waits_for_away && people.iter().any(|person| person.is_away);
        let is_new = |person: &Person| !self.seats.iter().any(|seat| seat.person.logon == person.logon);
        // Somebody who is about to sign in. The others keep their notice until there is somebody to show it to.
        let coming = people.iter().filter(|person| !person.is_reachable && is_new(person)).copied().collect::<Vec<_>>();
        if self.is_away {
            // `WU-77`: nobody's time runs while the machine waits for somebody else.
            self.end_all(desk);
        } else if people.iter().any(|person| person.is_reachable && is_new(person)) {
            // `WU-78`: somebody came, or everybody is back and nobody has a notice. Everybody gets a new notice with the full time.
            self.end_all(desk);
            self.seats = people.into_iter().map(|person| Seat::new(person, now)).collect();
        } else {
            self.seats.extend(coming.into_iter().map(|person| Seat::new(person, now)));
        }
    }

    /// Starts the process of the next person who waits for one.
    fn start_one(&mut self, desk: &mut D, content: &NoticeContent) -> bool {
        let now = desk.awake_ms();
        for seat in &mut self.seats {
            let Some(tries) = seat.due else { continue };
            // `WU-134`: at most one process for each person, or those that Windows cannot end would pile up.
            if self.leaving.iter().any(|(logon, _)| *logon == seat.person.logon) {
                if now.saturating_sub(seat.since_ms) >= STILL_THERE_MS {
                    seat.due = None;
                    seat.state = SeatState::Failed(NoticeFault::StillThere);
                }
                continue;
            }
            let Some((id, argument)) = desk.new_id().and_then(|id| Some((id, content.argument(id).ok()?))) else {
                seat.due = None;
                seat.state = SeatState::Failed(NoticeFault::NotStarted);
                return true;
            };
            let started = desk.start(seat.person.logon, &argument);
            seat.since_ms = desk.awake_ms();
            seat.due = None;
            match started {
                Ok(notice) => {
                    seat.listener = Listener::new(id);
                    seat.notice = Some(notice);
                }
                Err(NoStart::Gone) if tries < MAX_STARTS => {
                    // The next list says who is there.
                    seat.due = Some(tries + 1);
                    self.listed_ms = None;
                }
                Err(NoStart::Gone) => seat.state = SeatState::Failed(NoticeFault::NotStarted),
                Err(NoStart::Failed(fault)) => seat.state = SeatState::Failed(fault),
            }
            return true;
        }
        false
    }

    /// Ends every notice (`WU-91`). Their processes are waited for in [`Self::look`].
    fn end_all(&mut self, desk: &mut D) {
        for mut seat in self.seats.drain(..) {
            seat.leave(desk, &mut self.leaving);
        }
    }

    /// Whether some process is not gone yet.
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.leaving.is_empty() || self.seats.iter().any(|seat| seat.notice.is_some())
    }

    /// Whether somebody has a process or is about to get one. The third notice counts only until it is shown: it can stay
    /// for days, and keeps no update back for so long (`WU-157`).
    fn is_in_use(&self) -> bool {
        if self.order.as_ref().is_some_and(|(content, _)| content.kind == NoticeKind::Accepted) {
            return self.is_starting();
        }
        self.seats.iter().any(|seat| seat.notice.is_some() || seat.due.is_some())
    }

    /// Whether a process still has to be told its handle, or to be started.
    fn is_starting(&self) -> bool {
        self.seats.iter().any(|seat| seat.state == SeatState::Starting)
    }

    /// What is known. `answers` is the last question that came before the last look, and `now_ms` is when that look began.
    #[must_use]
    pub fn facts(&self, answers: u64, now_ms: u64) -> NoticeFacts {
        NoticeFacts {
            answers,
            looked_ms: now_ms,
            is_listed: self.is_listed && self.listed_ms.is_some(),
            is_away: self.is_away,
            people: self.people,
            seats: self.seats.iter().map(|seat| SeatFacts { logon: seat.person.logon, state: seat.state }).collect(),
        }
    }
}

impl<N> Seat<N> {
    const fn new(person: Person, now_ms: u64) -> Self {
        Self {
            person,
            // Replaced when there is a process to listen to.
            listener: Listener::new(NoticeId([0; 16])),
            notice: None,
            due: if person.is_reachable { Some(1) } else { None },
            since_ms: now_ms,
            part_since_ms: None,
            gone_since_ms: None,
            state: SeatState::Starting,
        }
    }

    /// Ends its process, if it has one.
    fn leave<D: Desk<Notice = N>>(&mut self, desk: &mut D, leaving: &mut Leaving<N>) {
        if let Some(mut notice) = self.notice.take() {
            desk.end(&mut notice);
            if !desk.has_ended(&mut notice) {
                leaving.push((self.person.logon, notice));
            }
        }
    }

    fn look<D: Desk<Notice = N>>(&mut self, desk: &mut D, content: &NoticeContent, leaving: &mut Leaving<N>) {
        let Some(notice) = self.notice.as_mut() else {
            let is_late = desk.awake_ms().saturating_sub(self.since_ms) >= SIGNING_IN_MS;
            if !self.person.is_reachable && self.state == SeatState::Starting && is_late {
                self.state = SeatState::Failed(NoticeFault::Unreachable);
            }
            return;
        };
        if self.state == SeatState::Starting {
            desk.point(notice);
        }
        // First whether it is gone, and then what it left behind.
        let has_ended = desk.has_ended(notice);
        let mut buffer = [0; 256];
        let heard = desk.listen(notice, &mut buffer);
        let now = desk.awake_ms();
        let said = match heard {
            Heard::Bytes(count) => self.listener.take(buffer.get(..count).unwrap_or_default()),
            Heard::Nothing | Heard::Broken => Ok(Vec::new()),
        };
        let Ok(said) = said else { return self.fail(NoticeFault::Malformed, desk, leaving) };
        for said in said {
            match (said, self.state) {
                (Said::Shown, SeatState::Starting) => self.state = SeatState::Shown { at_ms: now },
                // `WU-89`: the first counts, and only one that the notice offers.
                (Said::Answer(answer), SeatState::Shown { .. }) if content.offers(answer) => {
                    self.state = match answer {
                        Answer::Snooze => SeatState::Snoozed,
                        Answer::RestartNow => SeatState::RestartNow,
                    };
                }
                _ => {}
            }
        }
        let is_over = has_ended || heard == Heard::Broken;
        self.part_since_ms = if self.listener.has_part() { self.part_since_ms.or(Some(now)) } else { None };
        if self.part_since_ms.is_some_and(|since| heard == Heard::Broken || now.saturating_sub(since) >= PART_WAITS_MS)
        {
            return self.fail(NoticeFault::Malformed, desk, leaving);
        }
        match self.state {
            SeatState::Starting if is_over => self.fail(NoticeFault::NotShown, desk, leaving),
            SeatState::Starting if now.saturating_sub(self.since_ms) >= SHOWN_WITHIN_MS => {
                self.fail(NoticeFault::NotShown, desk, leaving);
            }
            // What it said last was read just now.
            SeatState::Shown { .. } if is_over => {
                self.gone_since_ms = Some(now);
                self.state = SeatState::Ending;
                self.leave(desk, leaving);
            }
            _ => {}
        }
    }

    fn fail<D: Desk<Notice = N>>(&mut self, fault: NoticeFault, desk: &mut D, leaving: &mut Leaving<N>) {
        self.state = SeatState::Failed(fault);
        self.leave(desk, leaving);
    }
}

// ---------------------------------------------------------------------------------------------------------
// The thread
// ---------------------------------------------------------------------------------------------------------

/// What the agent's loop has of the notices.
pub trait NoticeBackend: fmt::Debug {
    /// Shows this to everybody who is signed in, in place of what is shown now.
    fn show(&mut self, content: &NoticeContent, waits_for_away: bool);

    /// Takes every notice away.
    fn withdraw(&mut self);

    /// Asks for a new look at everything, and gives its number. Before a restart only facts count that answer a question
    /// asked at that moment (`WU-133`): what is older can have missed somebody who has just signed in.
    fn ask(&mut self) -> u64;

    /// What is known about what was ordered last. `None` before the thread has looked, and without an order.
    fn facts(&self) -> Option<NoticeFacts>;

    /// Whether a process of any round may still be there and keeps the agent's own update back (`WU-134`). `now_ms` is awake
    /// time.
    fn is_open(&self, now_ms: u64) -> bool;
}

#[derive(Debug, Default)]
struct Board {
    /// Counts the orders, so that facts about an earlier one are never taken for this one's.
    number: u64,
    order: Option<(NoticeContent, bool)>,
    /// Counts the questions.
    asked: u64,
    facts: Option<NoticeFacts>,
    is_running: bool,
    /// When the thread last had somebody's notice, or was about to start one.
    used_ms: Option<u64>,
}

#[derive(Debug, Default)]
struct Shared {
    board: Mutex<Board>,
    changed: Condvar,
}

impl Shared {
    fn board(&self) -> MutexGuard<'_, Board> {
        self.board.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn order(&self, order: Option<(NoticeContent, bool)>) -> MutexGuard<'_, Board> {
        let mut board = self.board();
        board.number += 1;
        board.order = order;
        board.facts = None;
        self.changed.notify_all();
        board
    }
}

/// The thread, which is there only while there is something to do. `make` builds its [`Desk`] on it.
pub struct NoticeThread<D> {
    shared: Arc<Shared>,
    make: fn() -> D,
}

impl<D> fmt::Debug for NoticeThread<D> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("NoticeThread").field("shared", &self.shared).finish_non_exhaustive()
    }
}

impl<D: Desk + 'static> NoticeThread<D> {
    /// Nothing runs yet.
    #[must_use]
    pub fn new(make: fn() -> D) -> Self {
        Self { shared: Arc::default(), make }
    }
}

impl<D: Desk + 'static> NoticeBackend for NoticeThread<D> {
    fn show(&mut self, content: &NoticeContent, waits_for_away: bool) {
        let mut board = self.shared.order(Some((content.clone(), waits_for_away)));
        if !board.is_running {
            let (shared, make) = (Arc::clone(&self.shared), self.make);
            board.used_ms = None;
            // If there is no thread there are no facts, and so nothing restarts.
            board.is_running =
                thread::Builder::new().name("ownrmm-notice".to_owned()).spawn(move || serve(&shared, make)).is_ok();
        }
    }

    fn withdraw(&mut self) {
        drop(self.shared.order(None));
    }

    fn ask(&mut self) -> u64 {
        let mut board = self.shared.board();
        board.asked += 1;
        self.shared.changed.notify_all();
        board.asked
    }

    fn facts(&self) -> Option<NoticeFacts> {
        self.shared.board().facts.clone()
    }

    fn is_open(&self, now_ms: u64) -> bool {
        let board = self.shared.board();
        // An order that the thread has not looked at yet may start something at any moment. After that a round counts only
        // while it has a process: one in which nobody is there, or in which somebody is away, keeps nothing back.
        let is_new = board.order.is_some() && board.facts.is_none();
        let is_used = board.used_ms.is_some_and(|used| now_ms.saturating_sub(used) < HOLDS_BACK_MS);
        board.is_running && (is_new || is_used)
    }
}

impl<D> Drop for NoticeThread<D> {
    fn drop(&mut self) {
        // The thread ends what it has started. If the program ends first, Windows does it (`WU-85`).
        drop(self.shared.order(None));
    }
}

/// Says that the thread is gone, also when it panicked.
struct Running<'a>(&'a Shared);

impl Drop for Running<'_> {
    fn drop(&mut self) {
        let mut board = self.0.board();
        board.is_running = false;
        board.facts = None;
    }
}

fn serve<D: Desk>(shared: &Shared, make: fn() -> D) {
    let running = Running(shared);
    let mut desk = make();
    let mut round = Round::<D>::default();
    let (mut served, mut answered) = (None, 0);
    loop {
        let now = desk.awake_ms();
        let (number, asked, order) = {
            let mut board = shared.board();
            if board.order.is_none() && !round.is_open() {
                // Said under the lock, so that an order that comes now finds no thread and starts one.
                board.is_running = false;
                std::mem::forget(running);
                return;
            }
            (board.number, board.asked, board.order.clone())
        };
        if served != Some(number) {
            round.begin(&mut desk, order);
            served = Some(number);
        }
        if asked != answered {
            round.list_again();
            answered = asked;
        }
        let pause = if round.look(&mut desk) {
            GO_ON
        } else if round.is_starting() {
            LOOK_SOON
        } else {
            LOOK
        };
        let facts = round.facts(answered, now);
        let mut board = shared.board();
        if round.is_in_use() {
            board.used_ms = Some(now);
        } else if !round.is_open() {
            board.used_ms = None;
        }
        if board.number == number && board.order.is_some() {
            board.facts = Some(facts);
        }
        if board.number == number && board.asked == asked {
            drop(shared.changed.wait_timeout(board, pause).unwrap_or_else(PoisonError::into_inner));
        }
    }
}
