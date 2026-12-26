//! The terminals of one device's connection, on the server (`docs/spec/terminal.md`, `RT-56`; `PR-196` to `PR-199`; `P4.3b`).
//!
//! Each connection has one [`TerminalLink`]. A terminal's own task holds a [`Terminal`]: it puts in what the browser sent and
//! what a judgement allowed, and takes out what the agent sent. The task that serves the connection takes the next frame out
//! right before it writes it, so that nothing judged waits in a queue where an end could not reach it (`RT-8`, item 2).
//!
//! Nothing here waits, asks the database or knows an operator: who may type is decided by `MT-159`, in [`crate::access`] and
//! `terminal_route.rs`. The server does not announce the feature before `P4.3` (`RT-45`), so only tests open a terminal.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError};
use std::time::Duration;

use ownrmm_proto::channel::{AgentFrame, ServerFrame};
use ownrmm_proto::encoding::{Bytes, Id};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::terminal::{
    ReceiveWindow, SendWindow, TERMINAL_INPUT_BYTES, TERMINAL_INPUT_WINDOW_BYTES, TERMINAL_LEASE_MS,
    TERMINAL_OUTPUT_FRAMES, TERMINAL_OUTPUT_WINDOW_BYTES, TERMINALS_PER_DEVICE, TerminalClosed, TerminalEnd,
    TerminalInput, TerminalLeaseFrame, TerminalOpen, TerminalOutput, TerminalRef, TerminalRefusal, TerminalResize,
    TerminalShell, TerminalSize, is_terminal_answer, terminal_time_is_up,
};
use tokio::sync::Notify;

use crate::channel::send_server_frame;
use crate::listener::Stream;
use crate::state::Shared;
use crate::ws::{ServerWs, WsError};

/// How long a judgement of input, or of an opening, is good for (`RT-8`).
const JUDGED_FOR_MS: u64 = 2_000;
/// How long an opening may wait for its write (`RT-8`), and then for its answer (`RT-14`).
const OPENING_MS: u64 = 10_000;
/// How long a terminal that ended is closing at most (`RT-12`, item 3).
const CLOSING_MS: u64 = 15_000;
/// How long the last output of a shell that exited is kept for the browser (`RT-12`, item 1).
const LAST_OUTPUT_MS: u64 = 5_000;
/// `RT-21`, item 2.
const FRAMES_PER_S: u64 = 25;
const FRAMES_BURST: u64 = 32;
const PING_AFTER_FRAMES: u64 = 32;
const FRAMES_ON_THE_WAY: u64 = 64;
const LEASE_EVERY_MS: u64 = 200;
const JUDGE_EVERY_MS: u64 = 100;
const PIECES_OF_ONE_JUDGEMENT: usize = 7;
/// A lease that only got longer is sent this often. `RT-13` asks for ten seconds at most.
const LONGER_LEASE_EVERY_MS: u64 = 5_000;
/// `RT-17`, *Silence*.
const PING_EVERY_MS: u64 = 10_000;
const SILENCE_MS: u64 = 30_000;
/// Pings that a pong can still answer. Two or three are on the way at most, and a later one covers what an earlier one did.
const PINGS_KEPT: usize = 8;
/// How often time alone is looked at while a terminal is held.
const LOOK: Duration = Duration::from_millis(25);
/// Late openings that wait for their `terminal.close`. An honest agent sends no more than it was asked for.
const LATE_CLOSES: usize = 8;

/// One reading of both clocks: the one that nobody can set, and the one that leases and sessions are written in.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Moment {
    /// The server's monotonic clock.
    pub mono_ms: u64,
    /// The server's wall clock.
    pub wall_ms: u64,
}

impl Moment {
    /// Now.
    #[must_use]
    pub(crate) fn now(state: &Shared) -> Self {
        Self { mono_ms: state.clock.monotonic_ms(), wall_ms: state.wall.now_ms() }
    }
}

/// A judgement of the authority that succeeded (`RT-6`, `RT-8`, `RT-9`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Judged {
    /// The reading of the clocks under the locks, or the one before the snapshot.
    pub at: Moment,
    /// The nearer of the session's two limits, on the wall clock.
    pub session_ends_ms: u64,
}

impl Judged {
    const fn is_good(self, now: Moment) -> bool {
        now.mono_ms.saturating_sub(self.at.mono_ms) <= JUDGED_FOR_MS
            && now.wall_ms < self.session_ends_ms
            // A clock that was set back shows nothing about the session.
            && now.wall_ms >= self.at.wall_ms
    }
}

/// What a terminal is opened with. The transaction that records it has committed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Opening {
    /// Its name, random and never used again.
    pub terminal_id: Id,
    /// Which shell.
    pub shell: TerminalShell,
    /// The first size.
    pub size: TerminalSize,
    /// The limits of `RT-27`, in seconds.
    pub idle_s: u32,
    /// See `idle_s`.
    pub life_s: u32,
    /// The judgement of `RT-6`.
    pub judged: Judged,
    /// It is not written before [`Terminal::let_go`]: whoever can end it has to know it first (`MT-240`, item 4).
    pub waits: bool,
}

/// Why a connection takes no terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NotOpened {
    /// The device is not connected by this connection any more, or has not said `hello`.
    Offline,
    /// Its agent does not speak these frames (`RT-46`).
    Outdated,
    /// Its machine has no pseudo-terminal (`RT-47`).
    Unsupported,
    /// It has two (`RT-26`).
    Busy,
}

/// Why a terminal ended, as the record names it (`RT-48`), as far as the device's connection can tell. The reasons that belong
/// to an operator's authority come from [`Terminal::end`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EndReason {
    /// The shell exited by itself.
    Exited,
    /// No act of the operator for the idle limit.
    Idle,
    /// The longest life is over.
    LifeOver,
    /// The agent had no lease any more.
    LeaseExpired,
    /// The pseudo-terminal broke, or the agent failed.
    Failed,
    /// The agent is stopping.
    AgentStopping,
    /// The machine slept.
    Suspended,
    /// A rule of `RT-25` was broken between the server and the agent.
    ProtocolError,
    /// The device's connection is over, or silent.
    AgentLost,
    /// The agent refused the opening.
    Refused(TerminalRefusal),
    /// The agent answered the opening with an `error`.
    Invalid,
    /// The agent did not answer the opening.
    NoAnswer,
    /// The server's own fault.
    ServerError,
    /// The terminal's task ended it, for a reason that it keeps itself.
    Told,
}

/// The end of a terminal.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Over {
    /// Why.
    pub why: EndReason,
    /// How the shell exited, with [`EndReason::Exited`], if the agent could tell.
    pub exit_code: Option<i64>,
    /// Whether the shell had been running.
    pub was_opened: bool,
}

/// What a terminal's task has to know or to do.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum News {
    /// The shell runs.
    Opened,
    /// So many bytes of the browser's input were taken in all (`RT-22`).
    InputTaken(u64),
    /// Something waits for a judgement (`RT-8`). [`Terminal::allow`] or [`Terminal::allow_nothing`] answers it.
    Judge,
    /// What the shell printed.
    Output(Bytes),
    /// It ended, and all its output was given out or dropped.
    Over(Over),
    /// Nothing of it is left on this connection. Nothing comes after this.
    Gone {
        /// Whether the agent saw the whole tree end, if it said so (`RT-39`, item 4).
        tree_ended: Option<bool>,
        /// Whether output was lost.
        output_dropped: bool,
    },
}

/// The browser broke a rule: a gap, a repeat, a piece past the window, an answer with a form that `RT-28` does not know, or a
/// confirmation of what it never got.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BrowserBroke;

/// What the task of the connection writes next.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Write {
    Frame(ServerFrame),
    Ping([u8; 8]),
}

/// Whose turn it is, and for what.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Plan {
    LateClose,
    Close(Id),
    Ping,
    Open(Id),
    Lease(Id),
    Resize(Id, TerminalSize),
    Input(Id),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    /// Its `terminal.open` is not written yet.
    Waiting,
    /// It is, and there is no answer.
    Opening {
        written_ms: u64,
    },
    Open,
    /// It ended here, and the agent may still have something of it (`RT-12`, item 3).
    Closing {
        since_ms: u64,
    },
    Gone,
}

/// Bytes of one future `terminal.input`.
#[derive(Debug)]
struct Piece {
    active: bool,
    data: Bytes,
}

/// What a judgement covers (`RT-56`, item 1).
#[derive(Debug, Clone, Copy, Default)]
struct Covered {
    pieces: usize,
    size: Option<TerminalSize>,
}

/// It has no `Debug`: it holds what was typed and printed.
struct Held {
    opening: Opening,
    news: Arc<Notify>,
    phase: Phase,
    put_in_ms: u64,
    acted_ms: u64,
    /// The number of its `terminal.open`.
    open_seq: Option<u64>,
    /// The latest judgement, which the lease follows from.
    judged: Judged,
    lease_sent_ms: u64,
    lease_sent_until: u64,
    is_lease_wanted: bool,
    // The browser's side.
    typed: ReceiveWindow,
    /// How many bytes the browser has sent in all.
    typed_bytes: u64,
    pieces: VecDeque<Piece>,
    size: Option<TerminalSize>,
    judging: Option<Covered>,
    judging_began_ms: Option<u64>,
    allowed: Option<(Covered, Judged)>,
    sent: SendWindow,
    taken: u64,
    // The agent's side.
    printed: ReceiveWindow,
    output: VecDeque<u8>,
    given: SendWindow,
    output_confirmed: u64,
    frames_read: u64,
    frames_told: u64,
    // What is still to be told.
    tells_opened: bool,
    tells_taken: bool,
    tells_over: bool,
    tells_gone: bool,
    over: Option<Over>,
    over_ms: u64,
    tree_ended: Option<bool>,
    output_dropped: bool,
    is_close_due: bool,
    /// Its task is gone.
    is_left: bool,
}

/// So many a second, and so many at once.
#[derive(Debug)]
struct Bucket {
    /// In thousandths of a frame.
    level: u64,
    at_ms: u64,
}

impl Bucket {
    const FULL: u64 = FRAMES_BURST * 1_000;

    const fn level_at(&self, now_ms: u64) -> u64 {
        let more = now_ms.saturating_sub(self.at_ms).saturating_mul(FRAMES_PER_S);
        let level = self.level.saturating_add(more);
        if level < Self::FULL { level } else { Self::FULL }
    }

    const fn has_one(&self, now_ms: u64) -> bool {
        self.level_at(now_ms) >= 1_000
    }

    const fn take_one(&mut self, now_ms: u64) {
        self.level = self.level_at(now_ms).saturating_sub(1_000);
        self.at_ms = now_ms;
    }
}

struct Inner {
    held: BTreeMap<Id, Held>,
    /// The connection is over, and takes no terminal any more.
    is_over: bool,
    /// The one that was written for last, so that two take turns.
    last_turn: Option<Id>,
    rate: Bucket,
    /// `terminal.*` frames written so far, and how many of them a pong has covered.
    written: u64,
    covered: u64,
    pings: VecDeque<(u64, u64)>,
    ping_number: u64,
    pinged_ms: u64,
    pinged_at_written: u64,
    /// When anything was read from the agent.
    read_ms: u64,
    late_closes: VecDeque<Id>,
    /// The latest reading of the clock, for an end that brings none.
    now_ms: u64,
}

/// The terminals of one connection of a device.
pub struct TerminalLink {
    inner: Mutex<Inner>,
    /// Something can be written.
    to_write: Notify,
}

impl fmt::Debug for TerminalLink {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalLink").field("held", &self.lock().held.len()).finish_non_exhaustive()
    }
}

impl TerminalLink {
    /// A connection without a terminal.
    #[must_use]
    pub fn new(now_ms: u64) -> Arc<Self> {
        Arc::new(Self {
            inner: Mutex::new(Inner {
                held: BTreeMap::new(),
                is_over: false,
                last_turn: None,
                rate: Bucket { level: Bucket::FULL, at_ms: now_ms },
                written: 0,
                covered: 0,
                pings: VecDeque::new(),
                ping_number: 0,
                pinged_ms: now_ms,
                pinged_at_written: 0,
                read_ms: now_ms,
                late_closes: VecDeque::new(),
                now_ms,
            }),
            to_write: Notify::new(),
        })
    }

    fn lock(&self) -> MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// Everything that time alone does, and then `what`.
    fn at<T>(&self, now: Moment, what: impl FnOnce(&mut Inner) -> T) -> T {
        let mut inner = self.lock();
        inner.look_at_the_time(now);
        what(&mut inner)
    }

    /// Puts a terminal into this connection. The registry calls it under its own lock (`MT-159`, item 4).
    ///
    /// # Errors
    ///
    /// [`NotOpened::Offline`] once the connection is over, and [`NotOpened::Busy`] when it has two.
    pub fn put(self: &Arc<Self>, opening: Opening, now: Moment) -> Result<Terminal, NotOpened> {
        let (id, news) = (opening.terminal_id.clone(), Arc::new(Notify::new()));
        self.at(now, |inner| {
            if inner.is_over {
                return Err(NotOpened::Offline);
            }
            let here = inner.held.values().filter(|held| held.phase != Phase::Gone).count();
            if here >= TERMINALS_PER_DEVICE || inner.held.contains_key(&id) {
                return Err(NotOpened::Busy);
            }
            if here == 0 {
                // Silence counts from here: nobody asked the agent before.
                (inner.read_ms, inner.pinged_ms) = (now.mono_ms, now.mono_ms);
            }
            inner.held.insert(id.clone(), Held::new(opening, Arc::clone(&news), now));
            Ok(())
        })?;
        self.to_write.notify_one();
        Ok(Terminal(TerminalHand { link: Arc::clone(self), id, news }))
    }

    /// The connection is over or replaced: its terminals end with it (`RT-56`, item 4).
    pub fn lose(&self) {
        let mut inner = self.lock();
        inner.is_over = true;
        inner.late_closes.clear();
        let now_ms = inner.now_ms;
        for held in inner.held.values_mut() {
            // The last output of a shell that exited is here already, and still goes to the browser (`RT-12`, item 1).
            if !held.over.is_some_and(|over| over.why == EndReason::Exited) {
                held.end(EndReason::AgentLost, now_ms);
            }
            held.leave();
        }
        inner.held.retain(|_, held| !held.is_left);
    }

    /// The device was revoked or its tenant archived: as [`Self::lose`], and what a shell printed last goes to nobody either
    /// (`RT-10`; `RT-12`, item 1).
    pub fn revoke(&self) {
        {
            let mut inner = self.lock();
            let now_ms = inner.now_ms;
            inner.held.values_mut().for_each(|held| held.end(EndReason::AgentLost, now_ms));
        }
        self.lose();
    }

    /// Waits until there is something to write. It can be dropped at any moment.
    pub(crate) async fn ready(&self, state: &Shared) {
        loop {
            let changed = self.to_write.notified();
            let (is_ready, is_empty) = {
                let now = Moment::now(state);
                self.at(now, |inner| (inner.plan(now).is_some(), inner.held.is_empty()))
            };
            if is_ready {
                return;
            }
            if is_empty {
                changed.await;
            } else {
                let _ = tokio::time::timeout(LOOK, changed).await;
            }
        }
    }

    /// Writes one frame or one ping, if there still is something to write.
    ///
    /// # Errors
    ///
    /// The connection's. It is over then.
    pub(crate) async fn write_next(
        &self,
        state: &Shared,
        ws: &mut ServerWs<Stream>,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
    ) -> Result<(), WsError> {
        let timeout = state.bounds.channel_write_timeout;
        match self.next_write(Moment::now(state), *send_seq) {
            Some(Write::Frame(frame)) => send_server_frame(ws, limits, send_seq, None, frame, timeout).await,
            Some(Write::Ping(payload)) => ws.send_ping(&payload, timeout).await,
            None => Ok(()),
        }
    }

    /// The next thing to write, as the frame with the number `seq`. From here on it counts as written (`RT-8`, item 2).
    fn next_write(&self, now: Moment, seq: u64) -> Option<Write> {
        self.at(now, |inner| {
            let plan = inner.plan(now)?;
            Some(inner.carry_out(plan, now, seq))
        })
    }

    /// Something was read from the agent, whatever it was (`RT-17`, *Silence*).
    pub fn note_read(&self, now_ms: u64) {
        let mut inner = self.lock();
        inner.read_ms = inner.read_ms.max(now_ms);
    }

    /// A pong came. It covers every frame that was written before its ping (`RT-21`, item 2).
    pub fn on_pong(&self, payload: &[u8], now_ms: u64) {
        let mut inner = self.lock();
        inner.read_ms = inner.read_ms.max(now_ms);
        let place = inner.pings.iter().position(|(number, _)| number.to_be_bytes() == payload);
        let Some(place) = place else { return };
        // Those before it are covered as well.
        let last = inner.pings.drain(..=place).next_back();
        if let Some((_, written)) = last {
            inner.covered = written;
        }
        drop(inner);
        self.to_write.notify_one();
    }

    /// Acts on a `terminal.*` frame, or on an `error` that may answer an opening. Any other frame is not for a terminal.
    pub fn on_frame(&self, re: Option<u64>, frame: &AgentFrame, now: Moment) {
        self.at(now, |inner| inner.take_frame(re, frame, now));
        self.to_write.notify_one();
    }
}

impl Inner {
    fn look_at_the_time(&mut self, now: Moment) {
        self.now_ms = self.now_ms.max(now.mono_ms);
        let is_silent = now.mono_ms.saturating_sub(self.read_ms) >= SILENCE_MS;
        for held in self.held.values_mut() {
            if is_silent && held.over.is_none() {
                held.end(EndReason::AgentLost, now.mono_ms);
            }
            held.look_at_the_time(now);
        }
        self.held.retain(|_, held| !(held.is_left && held.phase == Phase::Gone));
    }

    /// What may be written now, in the order of `RT-21`. It changes nothing.
    fn plan(&self, now: Moment) -> Option<Plan> {
        if self.is_over {
            return None;
        }
        // An end waits for no rate and for no pong.
        if !self.late_closes.is_empty() {
            return Some(Plan::LateClose);
        }
        if let Some((id, _)) = self.held.iter().find(|(_, held)| held.is_close_due) {
            return Some(Plan::Close(id.clone()));
        }
        let is_held = self.held.values().any(|held| held.phase != Phase::Gone);
        if is_held
            && (self.written - self.pinged_at_written >= PING_AFTER_FRAMES
                || now.mono_ms.saturating_sub(self.pinged_ms) >= PING_EVERY_MS)
        {
            return Some(Plan::Ping);
        }
        if self.written - self.covered >= FRAMES_ON_THE_WAY || !self.rate.has_one(now.mono_ms) {
            return None;
        }
        let after = self.held.iter().filter(|(id, _)| Some(*id) > self.last_turn.as_ref());
        after.chain(self.held.iter()).find_map(|(id, held)| held.plan(id, now))
    }

    fn carry_out(&mut self, plan: Plan, now: Moment, seq: u64) -> Write {
        let close = |terminal_id| Write::Frame(ServerFrame::TerminalClose(TerminalRef { terminal_id }));
        let id = match plan {
            Plan::Ping => {
                self.ping_number += 1;
                (self.pinged_ms, self.pinged_at_written) = (now.mono_ms, self.written);
                self.pings.push_back((self.ping_number, self.written));
                if self.pings.len() > PINGS_KEPT {
                    self.pings.pop_front();
                }
                return Write::Ping(self.ping_number.to_be_bytes());
            }
            Plan::LateClose => {
                self.written += 1;
                // The plan saw one.
                return self.late_closes.pop_front().map_or(Write::Ping([0; 8]), close);
            }
            Plan::Close(id) => {
                self.written += 1;
                if let Some(held) = self.held.get_mut(&id) {
                    held.is_close_due = false;
                }
                return close(id);
            }
            Plan::Open(ref id) | Plan::Lease(ref id) | Plan::Resize(ref id, _) | Plan::Input(ref id) => id.clone(),
        };
        self.written += 1;
        self.rate.take_one(now.mono_ms);
        self.last_turn = Some(id.clone());
        let Some(held) = self.held.get_mut(&id) else { return close(id) };
        Write::Frame(match plan {
            Plan::Open(_) => held.write_open(now, seq),
            Plan::Resize(_, size) => held.write_size(id, size),
            Plan::Input(_) => held.write_input(id),
            _ => held.write_lease(id, now),
        })
    }

    fn take_frame(&mut self, re: Option<u64>, frame: &AgentFrame, now: Moment) {
        match frame {
            AgentFrame::TerminalOpened(terminal) => match self.held.get_mut(&terminal.terminal_id) {
                Some(held) if held.over.is_none() => held.is_open_now(re, now),
                // The close is on its way to the write already.
                Some(held) if held.is_close_due => {}
                // Nobody wants it any more (`RT-14`).
                _ if self.is_over || self.late_closes.len() >= LATE_CLOSES => {}
                _ => self.late_closes.push_back(terminal.terminal_id.clone()),
            },
            AgentFrame::TerminalRefused(refused) => {
                if let Some(held) = self.held.get_mut(&refused.terminal_id) {
                    held.is_refused(re, EndReason::Refused(refused.reason), now);
                }
            }
            AgentFrame::Error(_) => {
                let named = |held: &&mut Held| re.is_some() && held.open_seq == re;
                if let Some(held) = self.held.values_mut().find(named) {
                    held.is_refused(re, EndReason::Invalid, now);
                }
            }
            AgentFrame::TerminalOutput(output) => {
                if let Some(held) = self.held.get_mut(&output.terminal_id)
                    && held.over.is_none()
                    && held.take_output(output).is_none()
                {
                    held.end(EndReason::ProtocolError, now.mono_ms);
                }
            }
            AgentFrame::TerminalClosed(closed) => {
                if let Some(held) = self.held.get_mut(&closed.terminal_id) {
                    held.is_closed(closed, now);
                }
            }
            _ => {}
        }
    }
}

impl Held {
    fn new(opening: Opening, news: Arc<Notify>, now: Moment) -> Self {
        Self {
            judged: opening.judged,
            opening,
            news,
            phase: Phase::Waiting,
            put_in_ms: now.mono_ms,
            acted_ms: now.mono_ms,
            open_seq: None,
            lease_sent_ms: 0,
            lease_sent_until: 0,
            is_lease_wanted: false,
            typed: ReceiveWindow::default(),
            typed_bytes: 0,
            pieces: VecDeque::new(),
            size: None,
            judging: None,
            judging_began_ms: None,
            allowed: None,
            sent: SendWindow::default(),
            taken: 0,
            printed: ReceiveWindow::default(),
            output: VecDeque::new(),
            given: SendWindow::default(),
            output_confirmed: 0,
            frames_read: 0,
            frames_told: 0,
            tells_opened: false,
            tells_taken: false,
            tells_over: false,
            tells_gone: false,
            over: None,
            over_ms: 0,
            tree_ended: None,
            output_dropped: false,
            is_close_due: false,
            is_left: false,
        }
    }

    const fn lease_until(&self) -> u64 {
        self.judged.at.wall_ms.saturating_add(TERMINAL_LEASE_MS)
    }

    /// Marks the end (`RT-12`). The first reason stays.
    fn end(&mut self, why: EndReason, now_ms: u64) {
        (self.judging, self.allowed, self.size) = (None, None, None);
        self.pieces.clear();
        if why != EndReason::Exited {
            // After an exit only its last output is still on its way, and this stops that too.
            self.output_dropped |= !self.output.is_empty();
            self.output.clear();
        }
        if self.over.is_none() {
            let was_opened = self.phase == Phase::Open;
            self.over = Some(Over { why, exit_code: None, was_opened });
            (self.over_ms, self.tells_over) = (now_ms, true);
            match self.phase {
                Phase::Waiting => self.leave(),
                Phase::Opening { .. } | Phase::Open => {
                    (self.phase, self.is_close_due) = (Phase::Closing { since_ms: now_ms }, true);
                }
                Phase::Closing { .. } | Phase::Gone => {}
            }
        }
        self.news.notify_one();
    }

    /// Nothing of it is left on the connection: its place is free.
    fn leave(&mut self) {
        if self.phase != Phase::Gone {
            (self.phase, self.is_close_due, self.tells_gone) = (Phase::Gone, false, true);
            self.news.notify_one();
        }
    }

    fn look_at_the_time(&mut self, now: Moment) {
        let since = |then: u64| now.mono_ms.saturating_sub(then);
        if self.over.is_some() {
            if !self.output.is_empty() && since(self.over_ms) >= LAST_OUTPUT_MS {
                self.output.clear();
                self.output_dropped = true;
                self.news.notify_one();
            }
            if matches!(self.phase, Phase::Closing { since_ms } if since(since_ms) >= CLOSING_MS) {
                self.leave();
            }
            return;
        }
        if self.allowed.is_some_and(|(_, judged)| !judged.is_good(now)) {
            // What it had covered waits for the next judgement (`RT-8`, item 2).
            self.allowed = None;
            self.news.notify_one();
        }
        let why = match self.phase {
            Phase::Waiting if since(self.put_in_ms) >= OPENING_MS => Some(EndReason::ServerError),
            Phase::Opening { written_ms } if since(written_ms) >= OPENING_MS => Some(EndReason::NoAnswer),
            _ if since(self.judged.at.mono_ms) >= TERMINAL_LEASE_MS => Some(EndReason::ServerError),
            _ => {
                let (idle_s, life_s) = (self.opening.idle_s, self.opening.life_s);
                terminal_time_is_up(self.put_in_ms, self.acted_ms, now.mono_ms, idle_s, life_s).map(|end| match end {
                    TerminalEnd::Idle => EndReason::Idle,
                    _ => EndReason::LifeOver,
                })
            }
        };
        if let Some(why) = why {
            self.end(why, now.mono_ms);
        }
    }

    fn plan(&self, id: &Id, now: Moment) -> Option<Plan> {
        if self.over.is_some() {
            return None;
        }
        if self.phase == Phase::Waiting {
            return (!self.opening.waits && self.judged.is_good(now)).then(|| Plan::Open(id.clone()));
        }
        // A lease goes before input, and opens the windows again.
        let passed = now.mono_ms.saturating_sub(self.lease_sent_ms);
        let is_longer = self.lease_until() > self.lease_sent_until && passed >= LONGER_LEASE_EVERY_MS;
        if passed >= LEASE_EVERY_MS && (self.is_lease_wanted || is_longer) {
            return Some(Plan::Lease(id.clone()));
        }
        let (covered, judged) = self.allowed?;
        if self.phase != Phase::Open || !judged.is_good(now) {
            return None;
        }
        if let Some(size) = covered.size {
            return Some(Plan::Resize(id.clone(), size));
        }
        (covered.pieces > 0).then(|| Plan::Input(id.clone()))
    }

    fn write_open(&mut self, now: Moment, seq: u64) -> ServerFrame {
        (self.phase, self.open_seq) = (Phase::Opening { written_ms: now.mono_ms }, Some(seq));
        (self.lease_sent_ms, self.lease_sent_until) = (now.mono_ms, self.lease_until());
        let opening = &self.opening;
        ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: opening.terminal_id.clone(),
            shell: opening.shell,
            cols: opening.size.cols(),
            rows: opening.size.rows(),
            lease_until_ms: self.lease_sent_until,
            idle_s: opening.idle_s,
            life_s: opening.life_s,
        })
    }

    fn write_lease(&mut self, terminal_id: Id, now: Moment) -> ServerFrame {
        (self.lease_sent_ms, self.lease_sent_until) = (now.mono_ms, self.lease_until());
        (self.is_lease_wanted, self.frames_told) = (false, self.frames_read);
        ServerFrame::TerminalLease(TerminalLeaseFrame {
            terminal_id,
            lease_until_ms: self.lease_sent_until,
            output_received: self.output_confirmed,
            frames_received: self.frames_told,
        })
    }

    fn write_size(&mut self, terminal_id: Id, size: TerminalSize) -> ServerFrame {
        self.size = None;
        if let Some((covered, _)) = &mut self.allowed {
            covered.size = None;
        }
        self.settle();
        ServerFrame::TerminalResize(TerminalResize { terminal_id, cols: size.cols(), rows: size.rows() })
    }

    fn write_input(&mut self, terminal_id: Id) -> ServerFrame {
        let piece = self.pieces.pop_front().unwrap_or(Piece { active: true, data: Bytes(Vec::new()) });
        if let Some((covered, _)) = &mut self.allowed {
            covered.pieces = covered.pieces.saturating_sub(1);
        }
        self.settle();
        let offset = self.sent.offset();
        // It fits: the same window has judged the browser.
        let _ = self.sent.send(piece.data.0.len(), TERMINAL_INPUT_WINDOW_BYTES);
        ServerFrame::TerminalInput(TerminalInput { terminal_id, offset, active: piece.active, data: piece.data })
    }

    /// An allowance that is used up makes room for the next judgement.
    fn settle(&mut self) {
        if self.allowed.is_some_and(|(covered, _)| covered.pieces == 0 && covered.size.is_none()) {
            self.allowed = None;
            self.news.notify_one();
        }
    }

    fn is_open_now(&mut self, re: Option<u64>, now: Moment) {
        if matches!(self.phase, Phase::Opening { .. }) && re == self.open_seq {
            (self.phase, self.tells_opened) = (Phase::Open, true);
            self.news.notify_one();
        } else {
            self.end(EndReason::ProtocolError, now.mono_ms);
        }
    }

    fn is_refused(&mut self, re: Option<u64>, why: EndReason, now: Moment) {
        let names_the_opening = self.open_seq.is_some() && re == self.open_seq;
        match self.phase {
            Phase::Opening { .. } if names_the_opening => {
                self.end(why, now.mono_ms);
                self.leave();
            }
            // It ended here while the agent was refusing it.
            Phase::Closing { .. } if names_the_opening => self.leave(),
            Phase::Closing { .. } | Phase::Gone => {}
            _ => self.end(EndReason::ProtocolError, now.mono_ms),
        }
    }

    /// `None` when the agent broke a rule of `RT-25`.
    fn take_output(&mut self, output: &TerminalOutput) -> Option<()> {
        if self.phase != Phase::Open {
            return None;
        }
        let data = &output.data.0;
        self.printed.accept(output.offset, data.len(), TERMINAL_OUTPUT_WINDOW_BYTES).ok()?;
        self.sent.confirm(output.input_received).ok()?;
        self.frames_read += 1;
        if self.frames_read - self.frames_told > TERMINAL_OUTPUT_FRAMES {
            return None;
        }
        if output.input_received > self.taken {
            let more = usize::try_from(output.input_received - self.taken).ok()?;
            self.typed.take(more).ok()?;
            (self.taken, self.tells_taken) = (output.input_received, true);
        }
        self.output.extend(data);
        self.is_lease_wanted = true;
        self.news.notify_one();
        Some(())
    }

    fn is_closed(&mut self, closed: &TerminalClosed, now: Moment) {
        let why = match closed.reason {
            TerminalEnd::Exited => EndReason::Exited,
            // Nobody asked for it: a close of this server would have found it closing.
            TerminalEnd::Closed | TerminalEnd::Failed => EndReason::Failed,
            TerminalEnd::LeaseExpired => EndReason::LeaseExpired,
            TerminalEnd::Idle => EndReason::Idle,
            TerminalEnd::LifeOver => EndReason::LifeOver,
            TerminalEnd::Protocol => EndReason::ProtocolError,
            TerminalEnd::Stopping => EndReason::AgentStopping,
            TerminalEnd::Suspended => EndReason::Suspended,
        };
        match self.phase {
            Phase::Opening { .. } | Phase::Open => {
                self.end(why, now.mono_ms);
                if let Some(over) = &mut self.over {
                    over.exit_code = closed.exit_code;
                }
            }
            Phase::Closing { .. } => {}
            Phase::Waiting | Phase::Gone => return,
        }
        self.tree_ended = Some(closed.tree_ended);
        self.output_dropped |= closed.output_dropped;
        self.leave();
    }

    const fn typed_offset(&self) -> u64 {
        self.typed_bytes
    }

    /// How many pieces at the front a judgement has been asked about or has allowed.
    fn covered_pieces(&self) -> usize {
        self.judging.or(self.allowed.map(|(covered, _)| covered)).map_or(0, |covered| covered.pieces)
    }

    fn take_input(&mut self, offset: u64, active: bool, data: &[u8], now: Moment) -> Result<(), BrowserBroke> {
        if self.phase != Phase::Open || !active && !is_terminal_answer(data) {
            return Err(BrowserBroke);
        }
        self.typed.accept(offset, data.len(), TERMINAL_INPUT_WINDOW_BYTES).map_err(|_| BrowserBroke)?;
        self.typed_bytes += data.len() as u64;
        if active {
            self.acted_ms = self.acted_ms.max(now.mono_ms);
        }
        let mut rest = data;
        if active
            && self.pieces.len() > self.covered_pieces()
            && let Some(last) = self.pieces.back_mut()
            && last.active
        {
            let (fits, more) = rest.split_at(rest.len().min(TERMINAL_INPUT_BYTES - last.data.0.len()));
            last.data.0.extend_from_slice(fits);
            if more.is_empty() {
                return Ok(());
            }
            rest = more;
        }
        if rest.is_empty() {
            self.pieces.push_back(Piece { active, data: Bytes(Vec::new()) });
        }
        for piece in rest.chunks(TERMINAL_INPUT_BYTES) {
            self.pieces.push_back(Piece { active, data: Bytes(piece.to_vec()) });
        }
        Ok(())
    }

    fn wants_judgement(&self, now: Moment) -> bool {
        if self.over.is_some() || self.judging.is_some() {
            return false;
        }
        if self.judging_began_ms.is_some_and(|began| now.mono_ms.saturating_sub(began) < JUDGE_EVERY_MS) {
            return false;
        }
        match self.phase {
            Phase::Waiting => !self.judged.is_good(now),
            Phase::Open => self.allowed.is_none() && (self.size.is_some() || !self.pieces.is_empty()),
            _ => false,
        }
    }

    fn news(&mut self, most: usize, now: Moment) -> Option<News> {
        if std::mem::take(&mut self.tells_opened) {
            return Some(News::Opened);
        }
        if std::mem::take(&mut self.tells_taken) {
            return Some(News::InputTaken(self.taken));
        }
        if self.wants_judgement(now) {
            self.judging_began_ms = Some(now.mono_ms);
            self.judging = Some(Covered { pieces: self.pieces.len().min(PIECES_OF_ONE_JUDGEMENT), size: self.size });
            return Some(News::Judge);
        }
        if !self.output.is_empty() && most > 0 {
            let data: Vec<u8> = self.output.drain(..most.min(self.output.len())).collect();
            // It fits: the same window has judged the agent.
            let _ = self.given.send(data.len(), TERMINAL_OUTPUT_WINDOW_BYTES);
            return Some(News::Output(Bytes(data)));
        }
        if self.output.is_empty()
            && let Some(over) = self.over
        {
            if std::mem::take(&mut self.tells_over) {
                return Some(News::Over(over));
            }
            if std::mem::take(&mut self.tells_gone) {
                return Some(News::Gone { tree_ended: self.tree_ended, output_dropped: self.output_dropped });
            }
        }
        None
    }
}

/// One terminal, in the hands of the task that is responsible for it (`MT-159`, item 3). Dropping it ends the terminal.
#[derive(Debug)]
pub struct Terminal(TerminalHand);

/// The same terminal for whoever is not responsible for it: the browser's connection, and what ends it. Dropping it does
/// nothing, and it goes on for as long as the task that is.
#[derive(Clone)]
pub struct TerminalHand {
    link: Arc<TerminalLink>,
    id: Id,
    news: Arc<Notify>,
}

impl fmt::Debug for TerminalHand {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalHand").field("id", &self.id).finish_non_exhaustive()
    }
}

impl std::ops::Deref for Terminal {
    type Target = TerminalHand;

    fn deref(&self) -> &TerminalHand {
        &self.0
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        let mut inner = self.0.link.lock();
        let now_ms = inner.now_ms;
        if let Some(held) = inner.held.get_mut(&self.0.id) {
            held.end(EndReason::ServerError, now_ms);
            held.is_left = true;
        }
        inner.held.retain(|_, held| !(held.is_left && held.phase == Phase::Gone));
        drop(inner);
        self.0.link.to_write.notify_one();
    }
}

impl TerminalHand {
    /// Its name.
    #[must_use]
    pub const fn id(&self) -> &Id {
        &self.id
    }

    /// Does something with the terminal, and lets the connection's task look whether it has something to write.
    fn with<T>(&self, now: Moment, what: impl FnOnce(&mut Held) -> T) -> Option<T> {
        let done = self.link.at(now, |inner| inner.held.get_mut(&self.id).map(what));
        self.link.to_write.notify_one();
        done
    }

    /// What came next, if anything did. At most `most` bytes of output at once: with 0 the output stays where it is, and the
    /// agent stops at its window (`RT-23`).
    pub fn news(&self, most: usize, now: Moment) -> Option<News> {
        self.link.at(now, |inner| inner.held.get_mut(&self.id).and_then(|held| held.news(most, now)))
    }

    /// Waits until there may be news. It can be dropped at any moment, and it returns without news at times.
    pub async fn changed(&self) {
        let _ = tokio::time::timeout(LOOK, self.news.notified()).await;
    }

    /// Bytes from the browser: typed (`active`), or an answer that its terminal gave by itself (`RT-28`).
    ///
    /// # Errors
    ///
    /// [`BrowserBroke`], and nothing is taken. Input for a terminal that is over is no error and goes nowhere.
    pub fn take_input(&self, offset: u64, active: bool, data: &[u8], now: Moment) -> Result<(), BrowserBroke> {
        self.with(now, |held| match held.over {
            None => held.take_input(offset, active, data, now),
            Some(_) => Ok(()),
        })
        .unwrap_or(Ok(()))
    }

    /// The latest size from the browser. One that still waits is replaced (`RT-24`).
    pub fn resize(&self, size: TerminalSize, now: Moment) {
        self.with(now, |held| {
            if held.over.is_none() {
                held.size = Some(size);
                // The one that a judgement covered is out of date.
                if let Some(covered) = &mut held.judging {
                    covered.size = None;
                }
                if let Some((covered, _)) = &mut held.allowed {
                    covered.size = None;
                }
                held.settle();
            }
        });
    }

    /// The browser has processed so many bytes of output in all (`RT-23`).
    ///
    /// # Errors
    ///
    /// [`BrowserBroke`] for a number that is lower than an earlier one or higher than what it was given.
    pub fn confirm_output(&self, received: u64, now: Moment) -> Result<(), BrowserBroke> {
        self.with(now, |held| {
            held.given.confirm(received).map_err(|_| BrowserBroke)?;
            let more = usize::try_from(received - held.output_confirmed).map_err(|_| BrowserBroke)?;
            held.printed.take(more).map_err(|_| BrowserBroke)?;
            held.output_confirmed = received;
            held.is_lease_wanted |= more > 0;
            Ok(())
        })
        .unwrap_or(Ok(()))
    }

    /// The judgement that [`News::Judge`] asked for succeeded: what it covered may be written, for two seconds.
    pub fn allow(&self, judged: Judged, now: Moment) {
        self.with(now, |held| {
            if let Some(covered) = held.judging.take()
                && held.over.is_none()
            {
                held.renew(judged);
                if held.phase == Phase::Open {
                    held.allowed = Some((covered, judged));
                    held.settle();
                }
            }
        });
    }

    /// There was no judgement, and nobody lost their authority either. What waited is asked about again.
    pub fn allow_nothing(&self, now: Moment) {
        self.with(now, |held| held.judging = None);
    }

    /// The authority was judged again in its time (`RT-9`): the lease gets longer (`RT-13`).
    pub fn renew(&self, judged: Judged, now: Moment) {
        self.with(now, |held| held.renew(judged));
    }

    /// Ends the terminal, for a reason that its task keeps. From here on nothing is written for it but `terminal.close`, and no
    /// output is given out (`RT-12`). One that is over already keeps its reason and loses what is left of its output.
    pub fn end(&self, now: Moment) {
        self.with(now, |held| held.end(EndReason::Told, now.mono_ms));
    }

    /// The operator pressed *Keep open*: an act without a byte (`RT-28`).
    ///
    /// # Errors
    ///
    /// [`BrowserBroke`] before the shell runs.
    pub fn keep_open(&self, now: Moment) -> Result<(), BrowserBroke> {
        self.with(now, |held| match held.over {
            None => {
                let offset = held.typed_offset();
                held.take_input(offset, true, b"", now)
            }
            Some(_) => Ok(()),
        })
        .unwrap_or(Ok(()))
    }

    /// The latest judgement that it goes by.
    #[must_use]
    pub fn judged(&self, now: Moment) -> Judged {
        let latest = self.link.at(now, |inner| inner.held.get(&self.id).map(|held| held.judged));
        // One that is not there any more is judged by nobody.
        latest.unwrap_or(Judged { at: now, session_ends_ms: now.wall_ms })
    }

    /// Whether output of it was lost, as far as this server knows.
    #[must_use]
    pub fn has_dropped_output(&self) -> bool {
        self.link.lock().held.get(&self.id).is_some_and(|held| held.output_dropped)
    }

    /// How much output its task has taken for the browser, and how much of that the browser has confirmed.
    #[cfg(test)]
    pub(crate) fn given(&self) -> (u64, u64) {
        self.link.lock().held.get(&self.id).map_or((0, 0), |held| (held.given.offset(), held.output_confirmed))
    }

    /// Whether the connection knows it no more.
    #[must_use]
    pub fn is_forgotten(&self) -> bool {
        !self.link.lock().held.contains_key(&self.id)
    }

    /// The opening may be written from now on.
    pub fn let_go(&self, now: Moment) {
        self.with(now, |held| held.opening.waits = false);
    }

    /// As [`Self::end`], for a withdrawal, which has no clock at hand. It never waits (`MT-240`, item 3).
    pub(crate) fn stop(&self) {
        let mut inner = self.link.lock();
        let now_ms = inner.now_ms;
        if let Some(held) = inner.held.get_mut(&self.id) {
            held.end(EndReason::Told, now_ms);
        }
        drop(inner);
        self.link.to_write.notify_one();
    }

    /// When the idle limit and the longest life are reached, on the monotonic clock, if nothing else happens (`RT-27`).
    #[must_use]
    pub fn limits_at(&self, now: Moment) -> Option<(u64, u64)> {
        self.link.at(now, |inner| {
            let held = inner.held.get(&self.id).filter(|held| held.over.is_none())?;
            let after = |from: u64, seconds: u32| from.saturating_add(u64::from(seconds) * 1_000);
            Some((after(held.acted_ms, held.opening.idle_s), after(held.put_in_ms, held.opening.life_s)))
        })
    }

    /// The end, as soon as it is marked, while the last output may still be on its way (`RT-12`, item 1).
    #[must_use]
    pub fn over(&self, now: Moment) -> Option<Over> {
        self.link.at(now, |inner| inner.held.get(&self.id).and_then(|held| held.over))
    }
}

impl Held {
    const fn renew(&mut self, judged: Judged) {
        // The later one, whatever the order in which two judgements return.
        if judged.at.mono_ms >= self.judged.at.mono_ms {
            self.judged = judged;
        }
    }
}

#[cfg(test)]
#[path = "tests/terminals.rs"]
mod tests;
