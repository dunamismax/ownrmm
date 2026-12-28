//! The terminals of one connection (`docs/spec/terminal.md`, sections 3 to 6; `PR-196` to `PR-199`; `P4.3b`): what the
//! server's frames do, and when the agent sends which of its own.
//!
//! A terminal is bound to the connection its `terminal.open` arrived on (`RT-18`), so this is empty when a connection begins
//! and is emptied when it ends. The shells are behind [`TerminalBackend`], whose threads watch the lease and the limits of
//! time by themselves (`RT-53`). Nothing here waits.

use std::collections::BTreeMap;
use std::fmt;
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::channel::{AgentFrame, Framed, ServerFrame};
use ownrmm_proto::encoding::{Bytes, Id};
use ownrmm_proto::limits::{EffectiveLimits, FRAMES_PER_SECOND_TO_SERVER};
use ownrmm_proto::terminal::{
    ReceiveWindow, SendWindow, TERMINAL_INPUT_WINDOW_BYTES, TERMINAL_OUTPUT_BYTES, TERMINAL_OUTPUT_FRAMES,
    TERMINAL_OUTPUT_WINDOW_BYTES, TerminalClosed, TerminalEnd, TerminalInput, TerminalLease, TerminalLeaseFrame,
    TerminalOpen, TerminalOutput, TerminalRef, TerminalRefusal, TerminalRefused, TerminalSize, is_terminal_answer,
};

use super::{TerminalBackend, TerminalEnding, TerminalKey, TerminalLimits, TerminalStatus};
use crate::agent::{ChannelSession, send_agent_frame};
use crate::clock::ServerTimeEstimator;
use crate::os::{AgentDriver, LogEvent};
use crate::transport::TransportError;
use crate::trust::TerminalLeave;

/// How long the loop sleeps at most while a terminal is held (`RT-30`).
pub const LOOK_MS: u64 = 25;
/// How long a confirmation of input waits for output to carry it (`RT-55`).
const CONFIRMS_WITHIN_MS: u64 = 100;
/// This much unconfirmed input is confirmed at once, so that the sender's window never runs dry.
const CONFIRMS_AT_BYTES: u64 = TERMINAL_INPUT_WINDOW_BYTES / 4;
/// How long the last output of a shell that exited is sent (`RT-34`, item 4).
const LAST_OUTPUT_MS: u64 = 5_000;
/// How long a terminal that was told to end may say nothing at all. A teardown gives up after 5 seconds and says so
/// (`RT-34`, item 5); a start that never returns says nothing (`RT-54`).
const ENDS_WITHIN_MS: u64 = 6_000;
/// How long a stopping agent waits for its terminals to be over, so that it can say so (`RT-36`).
const GOODBYE: Duration = Duration::from_secs(1);
/// `RT-21`, item 1: output frames of all terminals together.
const OUTPUT_FRAMES_PER_S: u64 = 10;
const OUTPUT_FRAMES_BURST: u64 = 16;
/// What the server lets one connection send at once (`PR-115`), and what a terminal leaves of it for everything else. How many
/// a second is in the connection's limits.
const FRAMES_BURST: u64 = 64;
const FRAMES_LEFT_FOR_OTHERS: u64 = 24;
/// What a frame needs beside its bytes, generously.
const FRAME_OVERHEAD_BYTES: u64 = 512;

/// What a terminal needs of the connection for one look.
pub struct TerminalSessionCtx<'a> {
    /// The operating system, with its terminals.
    pub driver: &'a mut dyn AgentDriver,
    /// The connection.
    pub session: &'a mut dyn ChannelSession,
    /// The connection's limits.
    pub limits: &'a EffectiveLimits,
    /// The number of the next frame.
    pub send_seq: &'a mut u64,
    /// The estimate of the server's clock (`PR-53`).
    pub time_estimator: &'a ServerTimeEstimator,
}

impl fmt::Debug for TerminalSessionCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TerminalSessionCtx").field("send_seq", &self.send_seq).finish_non_exhaustive()
    }
}

/// What decides about an opening beside the terminals themselves and [`TerminalLeave`] (`RT-15`, `SI-117`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OpeningFacts {
    /// The agent is stopping or being removed.
    pub stopping: bool,
    /// An installation, a restart or an update of the agent holds the machine (`RT-38`).
    pub machine_busy: bool,
}

/// So many a second, and so many at once.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    per_s: u64,
    most: u64,
    /// In thousandths of a frame.
    level: u64,
    at_ms: u64,
}

impl Bucket {
    const fn full(per_s: u64, most: u64, now_ms: u64) -> Self {
        Self { per_s, most, level: most * 1_000, at_ms: now_ms }
    }

    fn refill(&mut self, now_ms: u64) {
        let passed = now_ms.saturating_sub(self.at_ms);
        self.level = self.level.saturating_add(passed.saturating_mul(self.per_s)).min(self.most * 1_000);
        self.at_ms = self.at_ms.max(now_ms);
    }

    const fn frames(&self) -> u64 {
        self.level / 1_000
    }

    fn take(&mut self, frames: u64) {
        self.level = self.level.saturating_sub(frames.saturating_mul(1_000));
    }
}

/// One terminal of this connection.
#[derive(Debug)]
struct Held {
    key: TerminalKey,
    /// The number of the `terminal.open`, which the answer names.
    open_seq: u64,
    /// `terminal.opened` was sent.
    is_opened: bool,
    lease: TerminalLease,
    input: ReceiveWindow,
    /// Bytes the pseudo-terminal has taken, as far as they are confirmed.
    confirmed: u64,
    /// Since when there is something to confirm.
    unconfirmed_ms: Option<u64>,
    output: SendWindow,
    frames: SendWindow,
    /// When the end was first seen.
    ending_ms: Option<u64>,
    /// No more of its output may leave: the server closed it, its lease is over, or signed-script mode began.
    is_shut: bool,
    /// Why it was told to end first, and when a look saw that, in milliseconds in which the machine was awake.
    told: Option<TerminalEnd>,
    told_awake_ms: Option<u64>,
}

/// The terminals of the connection that is up.
#[derive(Debug)]
pub struct TerminalEngine {
    held: BTreeMap<Id, Held>,
    /// The one that sent last, so that two take turns.
    last_turn: Option<Id>,
    output_frames: Bucket,
    all_frames: Bucket,
    /// The connection's next number when its frames were last counted.
    counted_seq: u64,
}

impl Default for TerminalEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl TerminalEngine {
    /// No connection yet.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            held: BTreeMap::new(),
            last_turn: None,
            output_frames: Bucket::full(OUTPUT_FRAMES_PER_S, OUTPUT_FRAMES_BURST, 0),
            all_frames: Bucket::full(FRAMES_PER_SECOND_TO_SERVER, FRAMES_BURST, 0),
            counted_seq: 1,
        }
    }

    /// A connection was authenticated, and its next frame has the number 1.
    pub fn on_session_start(&mut self, mono_now: u64) {
        *self = Self::new();
        self.output_frames.at_ms = mono_now;
        self.all_frames.at_ms = mono_now;
    }

    /// The connection is over: each terminal ends, and nothing of it is kept for the next one (`RT-35`).
    pub fn on_session_ended(&mut self, driver: &mut dyn AgentDriver) {
        if let Some(backend) = driver.terminal_backend() {
            for held in self.held.values() {
                backend.forget(held.key);
            }
        }
        self.held.clear();
    }

    /// Whether a terminal is held. It then counts wherever a rule asks whether a script runs (`RT-38`).
    #[must_use]
    pub fn is_open(&self) -> bool {
        !self.held.is_empty()
    }

    /// Ends every terminal of this connection. The server still hears of each.
    pub fn end_all(&mut self, driver: &mut dyn AgentDriver, why: TerminalEnd) {
        if let Some(backend) = driver.terminal_backend() {
            self.held.values_mut().for_each(|held| held.end(backend, why));
        }
    }

    /// Marks every open terminal shut (`is_shut = true`) and ends it immediately so no further input or output
    /// passes through, even before the next session tick (`SI-117`, `PR-152`, `RT-4`).
    pub fn shut_all(&mut self, driver: &mut dyn AgentDriver, why: TerminalEnd) {
        for held in self.held.values_mut() {
            held.is_shut = true;
        }
        self.end_all(driver, why);
    }

    /// The agent stops: ends every terminal, and says so as far as that is quick (`RT-36`).
    ///
    /// # Errors
    ///
    /// The connection's.
    pub fn say_goodbye(&mut self, ctx: &mut TerminalSessionCtx<'_>, signed_mode: bool) -> Result<(), TransportError> {
        self.end_all(ctx.driver, TerminalEnd::Stopping);
        let began = Instant::now();
        while self.is_open() && began.elapsed() < GOODBYE {
            let mono_now = ctx.driver.mono_clock().now_ms();
            self.on_session_tick(ctx, signed_mode, mono_now)?;
            if self.is_open() {
                thread::sleep(Duration::from_millis(5));
            }
        }
        Ok(())
    }

    /// When the loop has to look again.
    #[must_use]
    pub fn next_wake_mono_ms(&self, mono_now: u64) -> Option<u64> {
        self.is_open().then(|| mono_now.saturating_add(LOOK_MS))
    }

    /// Acts on a `terminal.*` frame of the server (`SI-117`, `RT-4`, `PR-152`).
    ///
    /// `leave` comes directly from `TrustKeeper::terminal_leave()` and is `None` whenever the PC is in
    /// signed-script mode or its trust record is unreadable.
    ///
    /// # Errors
    ///
    /// The connection's, when an answer could not be sent.
    pub fn on_frame(
        &mut self,
        ctx: &mut TerminalSessionCtx<'_>,
        facts: OpeningFacts,
        leave: Option<TerminalLeave>,
        framed: Framed<ServerFrame>,
        mono_now: u64,
    ) -> Result<(), TransportError> {
        let estimate = ctx.time_estimator.estimate_ms(mono_now);
        match framed.frame {
            ServerFrame::TerminalOpen(open) => {
                return self.open(ctx, facts, leave, &open, framed.seq, mono_now, estimate);
            }
            ServerFrame::TerminalInput(input) => {
                self.act_if_allowed(ctx, &input.terminal_id, estimate, leave.is_some(), |held, backend| {
                    held.take_input(backend, &input)
                });
            }
            ServerFrame::TerminalResize(resize) => {
                self.act_if_allowed(ctx, &resize.terminal_id, estimate, leave.is_some(), |held, backend| {
                    let size = TerminalSize::new(resize.cols, resize.rows).map_err(|_| Broken)?;
                    if !held.is_opened {
                        return Err(Broken);
                    }
                    backend.resize(held.key, size);
                    Ok(())
                });
            }
            ServerFrame::TerminalLease(lease) => {
                self.act_if_allowed(ctx, &lease.terminal_id, estimate, leave.is_some(), |held, backend| {
                    held.renew(&lease, estimate)?;
                    if held.lease.is_live(estimate) {
                        backend.renew(held.key, on_own_clock(held.lease, mono_now, estimate));
                    }
                    Ok(())
                });
            }
            ServerFrame::TerminalClose(terminal) => {
                // Never judged, by no lease either. A terminal that is not held here is over already (`RT-19`).
                if let (Some(held), Some(backend)) =
                    (self.held.get_mut(&terminal.terminal_id), ctx.driver.terminal_backend())
                {
                    held.is_shut = true;
                    held.end(backend, TerminalEnd::Closed);
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Does something with a terminal that is held here, not shut, allowed by trust, and whose lease is live.
    /// Whenever `!allowed || held.is_shut`, ends and shuts the terminal immediately without invoking `what`
    /// so zero bytes reach the PTY (`SI-117`, `PR-152`). A broken protocol rule ends it (`RT-25`).
    fn act_if_allowed(
        &mut self,
        ctx: &mut TerminalSessionCtx<'_>,
        id: &Id,
        estimate: Option<u64>,
        allowed: bool,
        what: impl FnOnce(&mut Held, &mut dyn TerminalBackend) -> Result<(), Broken>,
    ) {
        let (Some(held), Some(backend)) = (self.held.get_mut(id), ctx.driver.terminal_backend()) else { return };
        if !allowed || held.is_shut {
            held.is_shut = true;
            held.end(backend, TerminalEnd::Closed);
            return;
        }
        if !held.lease.is_live(estimate) {
            held.end(backend, TerminalEnd::LeaseExpired);
        } else if what(held, backend).is_err() {
            held.end(backend, TerminalEnd::Protocol);
        }
    }

    #[expect(clippy::too_many_arguments, reason = "internal terminal open helper")]
    fn open(
        &mut self,
        ctx: &mut TerminalSessionCtx<'_>,
        facts: OpeningFacts,
        leave: Option<TerminalLeave>,
        open: &TerminalOpen,
        seq: u64,
        mono_now: u64,
        estimate: Option<u64>,
    ) -> Result<(), TransportError> {
        let begun = self.begin(ctx.driver, facts, leave, open, mono_now, estimate);
        match begun {
            Ok((key, lease)) => {
                self.held.insert(
                    open.terminal_id.clone(),
                    Held {
                        key,
                        open_seq: seq,
                        is_opened: false,
                        lease,
                        input: ReceiveWindow::default(),
                        confirmed: 0,
                        unconfirmed_ms: None,
                        output: SendWindow::default(),
                        frames: SendWindow::default(),
                        ending_ms: None,
                        is_shut: false,
                        told: None,
                        told_awake_ms: None,
                    },
                );
                Ok(())
            }
            Err(reason) => refuse(ctx, &open.terminal_id, seq, reason),
        }
    }

    /// The reasons of `RT-15`, in their order (`SI-117`).
    fn begin(
        &self,
        driver: &mut dyn AgentDriver,
        facts: OpeningFacts,
        leave: Option<TerminalLeave>,
        open: &TerminalOpen,
        mono_now: u64,
        estimate: Option<u64>,
    ) -> Result<(TerminalKey, TerminalLease), TerminalRefusal> {
        let Some(leave) = leave else {
            return Err(TerminalRefusal::SignedMode);
        };
        let backend = driver.terminal_backend().ok_or(TerminalRefusal::Unsupported)?;
        let room = backend.has_room();
        if facts.stopping || room == Err(TerminalRefusal::Stopping) {
            return Err(TerminalRefusal::Stopping);
        }
        if facts.machine_busy {
            return Err(TerminalRefusal::MachineBusy);
        }
        room?;
        if self.held.contains_key(&open.terminal_id) {
            return Err(TerminalRefusal::Busy);
        }
        let lease = TerminalLease::open(open.lease_until_ms, estimate).ok_or(TerminalRefusal::Expired)?;
        let limits = TerminalLimits {
            lease_until_ms: on_own_clock(lease, mono_now, estimate),
            idle_s: open.idle_s,
            life_s: open.life_s,
        };
        // Its bounds were checked when the frame was read.
        let size = open.size().map_err(|_| TerminalRefusal::FailedToStart)?;
        backend.open(open.shell, size, limits, leave).map(|key| (key, lease))
    }

    /// One look at every terminal: says what became of it, and sends what fits (`RT-54`).
    ///
    /// # Errors
    ///
    /// The connection's.
    pub fn on_session_tick(
        &mut self,
        ctx: &mut TerminalSessionCtx<'_>,
        signed_mode: bool,
        mono_now: u64,
    ) -> Result<(), TransportError> {
        self.count_frames(ctx, mono_now);
        if self.held.is_empty() {
            return Ok(());
        }
        if signed_mode {
            // The mode was turned on while a terminal was open. An honest server has ended it already (`RT-4`).
            self.end_all(ctx.driver, TerminalEnd::Closed);
            self.held.values_mut().for_each(|held| held.is_shut = true);
        }
        let estimate = ctx.time_estimator.estimate_ms(mono_now);
        for id in self.held.keys().cloned().collect::<Vec<_>>() {
            let Some(held) = self.held.get_mut(&id) else { continue };
            let Some(backend) = ctx.driver.terminal_backend() else { continue };
            if held.lease.is_live(estimate) {
                // The terminal's own thread watches the lease on the agent's own clock (`RT-53`).
                backend.renew(held.key, on_own_clock(held.lease, mono_now, estimate));
            } else {
                held.is_shut = true;
                held.end(backend, TerminalEnd::LeaseExpired);
            }
            let status = backend.status(held.key);
            if matches!(status, Some(TerminalStatus::Ending | TerminalStatus::Ended(_))) {
                held.ending_ms.get_or_insert(mono_now);
            }
            match status {
                None | Some(TerminalStatus::NotStarted) => {
                    backend.forget(held.key);
                    let seq = held.open_seq;
                    self.held.remove(&id);
                    refuse(ctx, &id, seq, TerminalRefusal::FailedToStart)?;
                }
                // One that exited meanwhile ran as well, only for a moment.
                Some(
                    TerminalStatus::Running | TerminalStatus::Ended(TerminalEnding { why: TerminalEnd::Exited, .. }),
                ) if !held.is_opened => {
                    held.is_opened = true;
                    let (seq, opened) = (held.open_seq, TerminalRef { terminal_id: id.clone() });
                    ctx.driver.log().record(LogEvent::Terminal { terminal_id: id, state: "opened" });
                    send(ctx, Some(seq), AgentFrame::TerminalOpened(opened))?;
                }
                Some(_) => {}
            }
        }
        self.send_output(ctx, mono_now)?;
        self.say_what_ended(ctx, mono_now)
    }

    /// Counts what this connection has sent, heartbeats and results included, also while no terminal is held.
    fn count_frames(&mut self, ctx: &TerminalSessionCtx<'_>, mono_now: u64) {
        self.all_frames.per_s = ctx.limits.frames_per_second_to_server;
        self.output_frames.refill(mono_now);
        self.all_frames.refill(mono_now);
        self.all_frames.take(ctx.send_seq.saturating_sub(self.counted_seq));
        self.counted_seq = *ctx.send_seq;
    }

    /// Sends output and confirmations as far as `RT-21` allows. The terminals take turns, one frame each.
    fn send_output(&mut self, ctx: &mut TerminalSessionCtx<'_>, mono_now: u64) -> Result<(), TransportError> {
        let largest = largest_piece(ctx.limits);
        loop {
            self.count_frames(ctx, mono_now);
            if self.output_frames.frames() == 0 || self.all_frames.frames() <= FRAMES_LEFT_FOR_OTHERS {
                return Ok(());
            }
            let Some(backend) = ctx.driver.terminal_backend() else { return Ok(()) };
            let after = self.last_turn.clone();
            let order = self.held.keys().filter(|id| Some(*id) > after.as_ref()).chain(self.held.keys()).cloned();
            let next = order
                .collect::<Vec<_>>()
                .into_iter()
                .find_map(|id| self.held.get_mut(&id)?.next_output(&id, backend, largest, mono_now));
            let Some(output) = next else { return Ok(()) };
            self.last_turn = Some(output.terminal_id.clone());
            self.output_frames.take(1);
            send(ctx, None, AgentFrame::TerminalOutput(output))?;
        }
    }

    /// Sends the last frame about each terminal that is over (`PR-199`), and lets go of it.
    fn say_what_ended(&mut self, ctx: &mut TerminalSessionCtx<'_>, mono_now: u64) -> Result<(), TransportError> {
        let awake_ms = ctx.driver.awake_ms();
        for id in self.held.keys().cloned().collect::<Vec<_>>() {
            let (ending, open_seq, is_shut, has_time, mut waiting) = {
                let Some(held) = self.held.get_mut(&id) else { continue };
                let Some(backend) = ctx.driver.terminal_backend() else { continue };
                let ending = match (backend.status(held.key), held.told) {
                    (Some(TerminalStatus::Ended(ending)), _) => {
                        held.ending_ms.get_or_insert(mono_now);
                        ending
                    }
                    // Its place stays taken in the backend, and nothing else waits for it.
                    (_, Some(why))
                        if awake_ms.saturating_sub(*held.told_awake_ms.get_or_insert(awake_ms)) >= ENDS_WITHIN_MS =>
                    {
                        TerminalEnding { why, exit_code: None, tree_ended: false, output_dropped: false }
                    }
                    _ => continue,
                };
                // A shell that finished transitioning `Ending -> Ended(Exited)` between the first status read
                // and this one still ran and must announce `terminal.opened` before any output or `terminal.closed`
                // (`RT-54`, `PR-199`).
                let open_seq = (!held.is_opened && ending.why == TerminalEnd::Exited).then_some(held.open_seq);
                if open_seq.is_some() {
                    held.is_opened = true;
                }
                let has_time = mono_now.saturating_sub(held.ending_ms.unwrap_or(mono_now)) < LAST_OUTPUT_MS;
                let waiting = backend.output_waiting(held.key);
                (ending, open_seq, held.is_shut, has_time, waiting)
            };
            if let Some(seq) = open_seq {
                let opened = TerminalRef { terminal_id: id.clone() };
                ctx.driver.log().record(LogEvent::Terminal { terminal_id: id.clone(), state: "opened" });
                send(ctx, Some(seq), AgentFrame::TerminalOpened(opened))?;
                if waiting > 0 && !is_shut && has_time {
                    self.send_output(ctx, mono_now)?;
                    waiting = self
                        .held
                        .get(&id)
                        .and_then(|held| ctx.driver.terminal_backend().map(|backend| backend.output_waiting(held.key)))
                        .unwrap_or(0);
                }
            }
            if waiting > 0 && !is_shut && has_time {
                continue;
            }
            if let (Some(held), Some(backend)) = (self.held.remove(&id), ctx.driver.terminal_backend()) {
                backend.forget(held.key);
            }
            ctx.driver.log().record(LogEvent::Terminal { terminal_id: id.clone(), state: name_of(ending.why) });
            let closed = TerminalClosed {
                terminal_id: id,
                reason: ending.why,
                exit_code: ending.exit_code.filter(|_| ending.why == TerminalEnd::Exited),
                tree_ended: ending.tree_ended,
                output_dropped: ending.output_dropped || waiting > 0,
            };
            send(ctx, None, AgentFrame::TerminalClosed(closed))?;
        }
        Ok(())
    }
}

/// The server broke a rule of the windows or the offsets, or a frame came out of place.
struct Broken;

impl Held {
    /// Tells the shell to end. The first time counts.
    fn end(&mut self, backend: &mut dyn TerminalBackend, why: TerminalEnd) {
        self.told.get_or_insert(why);
        backend.end(self.key, why);
    }

    fn take_input(&mut self, backend: &mut dyn TerminalBackend, input: &TerminalInput) -> Result<(), Broken> {
        let data = &input.data.0;
        if !self.is_opened || !input.active && !is_terminal_answer(data) {
            return Err(Broken);
        }
        self.input.accept(input.offset, data.len(), TERMINAL_INPUT_WINDOW_BYTES).map_err(|_| Broken)?;
        if backend.status(self.key) != Some(TerminalStatus::Running) {
            // It is ending, and what was typed goes nowhere.
            return Ok(());
        }
        if input.active {
            backend.act(self.key);
        }
        // The buffer holds a whole window, and only bytes that are not confirmed can be in it.
        if backend.offer_input(self.key, data) < data.len() && backend.status(self.key) == Some(TerminalStatus::Running)
        {
            return Err(Broken);
        }
        Ok(())
    }

    fn renew(&mut self, lease: &TerminalLeaseFrame, estimate: Option<u64>) -> Result<(), Broken> {
        self.lease.renew(lease.lease_until_ms, estimate);
        self.output.confirm(lease.output_received).map_err(|_| Broken)?;
        self.frames.confirm(lease.frames_received).map_err(|_| Broken)
    }

    /// The next frame of output, or one that only confirms input, if there is anything to say and room for it.
    fn next_output(
        &mut self,
        id: &Id,
        backend: &mut dyn TerminalBackend,
        largest: usize,
        mono_now: u64,
    ) -> Option<TerminalOutput> {
        if !self.is_opened || self.is_shut || self.frames.room(TERMINAL_OUTPUT_FRAMES) == 0 {
            return None;
        }
        if self.ending_ms.is_some_and(|at| mono_now.saturating_sub(at) >= LAST_OUTPUT_MS) {
            return None;
        }
        let taken = backend.input_taken(self.key);
        let unconfirmed = taken.saturating_sub(self.confirmed);
        let since = if unconfirmed > 0 { *self.unconfirmed_ms.get_or_insert(mono_now) } else { mono_now };
        let room = usize::try_from(self.output.room(TERMINAL_OUTPUT_WINDOW_BYTES)).unwrap_or(usize::MAX);
        let data = backend.take_output(self.key, room.min(largest));
        let is_due = unconfirmed >= CONFIRMS_AT_BYTES || mono_now.saturating_sub(since) >= CONFIRMS_WITHIN_MS;
        if data.is_empty() && !(unconfirmed > 0 && is_due) {
            return None;
        }
        let confirmed = usize::try_from(unconfirmed).ok().and_then(|bytes| self.input.take(bytes).ok())?;
        (self.confirmed, self.unconfirmed_ms) = (confirmed, None);
        let offset = self.output.offset();
        self.output.send(data.len(), TERMINAL_OUTPUT_WINDOW_BYTES).ok()?;
        self.frames.send(1, TERMINAL_OUTPUT_FRAMES).ok()?;
        Some(TerminalOutput { terminal_id: id.clone(), offset, data: Bytes(data), input_received: confirmed })
    }
}

/// The end of a lease on the agent's own clock, which the terminal's thread compares it with (`RT-53`).
fn on_own_clock(lease: TerminalLease, mono_now: u64, estimate: Option<u64>) -> u64 {
    estimate.map_or(mono_now, |now| mono_now.saturating_add(lease.until_ms().saturating_sub(now)))
}

/// How many bytes of output fit into one frame of this connection, written as base64url.
fn largest_piece(limits: &EffectiveLimits) -> usize {
    let bytes = limits.frame_bytes_to_server.saturating_sub(FRAME_OVERHEAD_BYTES) / 4 * 3;
    usize::try_from(bytes).unwrap_or(usize::MAX).min(TERMINAL_OUTPUT_BYTES)
}

fn send(ctx: &mut TerminalSessionCtx<'_>, re: Option<u64>, frame: AgentFrame) -> Result<(), TransportError> {
    send_agent_frame(ctx.session, ctx.limits, ctx.send_seq, re, frame, ctx.driver.rng())
}

fn refuse(ctx: &mut TerminalSessionCtx<'_>, id: &Id, seq: u64, reason: TerminalRefusal) -> Result<(), TransportError> {
    ctx.driver.log().record(LogEvent::Terminal { terminal_id: id.clone(), state: "refused" });
    send(ctx, Some(seq), AgentFrame::TerminalRefused(TerminalRefused { terminal_id: id.clone(), reason }))
}

const fn name_of(end: TerminalEnd) -> &'static str {
    match end {
        TerminalEnd::Exited => "exited",
        TerminalEnd::Closed => "closed",
        TerminalEnd::LeaseExpired => "lease_expired",
        TerminalEnd::Idle => "idle",
        TerminalEnd::LifeOver => "life_over",
        TerminalEnd::Failed => "failed",
        TerminalEnd::Protocol => "protocol",
        TerminalEnd::Stopping => "stopping",
        TerminalEnd::Suspended => "suspended",
    }
}
