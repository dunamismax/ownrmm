//! Interactive terminals on the agent (`docs/spec/terminal.md`, section 6; `P4.3b2`): the threads, the buffers, the limits
//! and the order in which a terminal ends. No operating system is in here, and no frame.
//!
//! Every call to a pseudo-terminal can wait, for a program that does not read or for one that never stops printing. So each
//! has a thread of its own, and the agent's loop only looks at what lies in the buffers ([`TerminalBackend`], `RT-29`,
//! `RT-30`). What is Windows' about it is behind [`PtyHost`] and [`Pty`].

mod session;

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::terminal::{
    TERMINAL_INPUT_BYTES, TERMINAL_INPUT_WINDOW_BYTES, TERMINAL_OUTPUT_WINDOW_BYTES, TERMINALS_PER_DEVICE, TerminalEnd,
    TerminalRefusal, TerminalShell, TerminalSize, terminal_time_is_up,
};

use crate::trust::TerminalLeave;

pub use session::{LOOK_MS, OpeningFacts, TerminalEngine, TerminalSessionCtx};

/// Input that waits for the pseudo-terminal: one window (`RT-22`).
pub const INPUT_BUFFER_BYTES: usize = TERMINAL_INPUT_WINDOW_BYTES as usize;
/// Output that waits for the loop: one window (`RT-23`).
pub const OUTPUT_BUFFER_BYTES: usize = TERMINAL_OUTPUT_WINDOW_BYTES as usize;
/// Most bytes of one read.
const READ_BYTES: usize = 8_192;
/// How often the clock is compared with the lease and the limits. `RT-13` allows 250 milliseconds.
const LOOK: Duration = Duration::from_millis(100);
/// How long a shell that has exited has for its last output (`RT-34`, item 2).
const LAST_OUTPUT: Duration = Duration::from_millis(250);
/// After this time of a teardown the console host is ended by force (`RT-52`).
const HOST_HAS: Duration = Duration::from_secs(3);
/// After this time a teardown counts as failed (`RT-34`, item 5).
const TEARDOWN_HAS: Duration = Duration::from_secs(5);
/// How often a teardown looks whether everything is gone, before and after that time.
const TEARDOWN_LOOK: Duration = Duration::from_millis(5);
const LATE_LOOK: Duration = Duration::from_millis(250);
/// How long the announcement of sleep waits for the trees (`RT-49`, item 1).
const SUSPEND_WAITS: Duration = Duration::from_secs(1);
/// How long an announced sleep that never comes refuses new terminals, while the machine is awake (`RT-49`, item 2).
const SUSPENDED_AT_MOST_MS: u64 = 60_000;

/// The pseudo-terminals of an operating system.
pub trait PtyHost: Send + Sync + 'static {
    /// One of them.
    type Pty: Pty;

    /// Starts the shell in a tree of its own. This can wait.
    ///
    /// # Errors
    ///
    /// [`NotStarted`], and then nothing is left of the attempt.
    fn start(&self, shell: TerminalShell, size: TerminalSize) -> Result<Self::Pty, NotStarted>;

    /// A clock that cannot be set and that counts sleep (`RT-27`).
    fn now_ms(&self) -> u64;

    /// A clock that stands still while the machine sleeps (`RT-49`).
    fn awake_ms(&self) -> u64;
}

/// The shell could not be started.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NotStarted;

/// What [`Pty::wait_for_exit`] observed (`RT-33`, `RT-39`, `RT-64`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PtyExit {
    /// The shell process itself exited, with its exit code if readable.
    Exited(Option<i64>),
    /// The pseudoconsole host or helper process failed unexpectedly while the shell was running.
    Failed,
}

/// One pseudo-terminal with the shell in it. Dropping it gives everything back.
pub trait Pty: Send + Sync + 'static {
    /// Waits for output and gives how many bytes came. 0: the pipe has broken, and nothing comes any more.
    fn read(&self, buffer: &mut [u8]) -> usize;

    /// Hands over input, waits until it is taken and gives how many bytes were. 0: nobody takes any more.
    fn write(&self, bytes: &[u8]) -> usize;

    /// Sets the size. This can wait.
    fn resize(&self, size: TerminalSize);

    /// Waits this long for the shell to exit or the pseudoconsole helper to fail (`RT-64`).
    fn wait_for_exit(&self, most: Duration) -> Option<PtyExit>;

    /// Ends every process of the shell's tree. It does not wait.
    fn end_tree(&self);

    /// Whether no process of that tree is left. `false` when nobody knows.
    fn tree_has_ended(&self) -> bool;

    /// Closes the pseudoconsole. This can wait for as long as nobody reads.
    fn close(&self);

    /// Ends the console host by force, which breaks every pipe. It does not wait.
    fn end_host(&self);

    /// Whether the console host is gone. `false` when nobody knows.
    fn host_has_ended(&self) -> bool;

    /// Deletes what the terminal kept on the disk. This can take long, and nothing waits for it.
    fn clean_up(&self);
}

/// One terminal of this process. A key is never used again.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub struct TerminalKey(pub(crate) u64);

/// What binds a terminal from its beginning. Times are those of [`PtyHost::now_ms`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalLimits {
    /// The end of the first lease (`RT-13`).
    pub lease_until_ms: u64,
    /// Seconds without an act of the operator (`RT-27`).
    pub idle_s: u32,
    /// Seconds in all (`RT-27`).
    pub life_s: u32,
}

/// How a terminal is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TerminalStatus {
    /// The shell is being started.
    Starting,
    /// It could not be started, and nothing is left.
    NotStarted,
    /// The shell runs.
    Running,
    /// It is being torn down (`RT-34`).
    Ending,
    /// It is over.
    Ended(TerminalEnding),
}

/// How a terminal ended (`PR-199`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TerminalEnding {
    /// Why. The first reason stands.
    pub why: TerminalEnd,
    /// The shell's code, if it exited by itself and the code could be read.
    pub exit_code: Option<i64>,
    /// Whether every process is gone, and everything closed, within the time for it.
    pub tree_ended: bool,
    /// Whether output of a shell that exited did not fit any more.
    pub output_dropped: bool,
}

/// What the agent's loop does with terminals (`RT-29`). No call waits.
pub trait TerminalBackend {
    /// Whether one more could be opened now.
    ///
    /// # Errors
    ///
    /// `stopping`, also before a sleep, or `busy` (`RT-15`).
    fn has_room(&self) -> Result<(), TerminalRefusal>;

    /// Begins to start a shell, consuming a [`TerminalLeave`] minted by `TrustKeeper` (`SI-117`).
    ///
    /// # Errors
    ///
    /// `stopping`, `busy` or `failed_to_start` (`RT-15`), and then nothing was started.
    fn open(
        &mut self,
        shell: TerminalShell,
        size: TerminalSize,
        limits: TerminalLimits,
        leave: TerminalLeave,
    ) -> Result<TerminalKey, TerminalRefusal>;

    /// How it is. `None` for one that was forgotten.
    fn status(&self, key: TerminalKey) -> Option<TerminalStatus>;

    /// Takes as many bytes as fit into the buffer, and says how many. None before it runs, and none once it ends.
    fn offer_input(&mut self, key: TerminalKey, bytes: &[u8]) -> usize;

    /// How many bytes of input the pseudo-terminal has taken in all (`RT-22`).
    fn input_taken(&self, key: TerminalKey) -> u64;

    /// Gives at most this many bytes of output.
    fn take_output(&mut self, key: TerminalKey, most: usize) -> Vec<u8>;

    /// How many bytes of output lie there.
    fn output_waiting(&self, key: TerminalKey) -> usize;

    /// Sets the latest size. One that still waits is replaced.
    fn resize(&mut self, key: TerminalKey, size: TerminalSize);

    /// Moves the end of the lease to a later time. A lease that has ended stays ended (`RT-13`, item 4).
    fn renew(&mut self, key: TerminalKey, lease_until_ms: u64);

    /// The operator did something (`RT-28`).
    fn act(&mut self, key: TerminalKey);

    /// Begins to end it.
    fn end(&mut self, key: TerminalKey, why: TerminalEnd);

    /// Begins to end all of them.
    fn end_all(&mut self, why: TerminalEnd);

    /// Lets go of it. One that is not over yet is ended, and keeps its place until everything of it is gone.
    fn forget(&mut self, key: TerminalKey);

    /// How many places are taken (`RT-26`).
    fn count(&self) -> usize;
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex.lock().unwrap_or_else(PoisonError::into_inner)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Phase {
    Starting,
    NotStarted,
    Running,
    Ending,
    Ended { tree_ended: bool },
}

struct State {
    phase: Phase,
    /// The first reason to end. It is never replaced.
    why: Option<TerminalEnd>,
    exit_code: Option<i64>,
    input: VecDeque<u8>,
    input_taken: u64,
    size: Option<TerminalSize>,
    output: VecDeque<u8>,
    output_dropped: bool,
    /// The pipe of the output has broken.
    is_broken: bool,
    may_close: bool,
    is_closed: bool,
    /// The thread that watches it has nothing left to do.
    is_settled: bool,
    /// Nothing is left of it, or nothing was ever there.
    is_gone: bool,
    is_forgotten: bool,
    limits: TerminalLimits,
    opened_ms: u64,
    active_ms: u64,
}

impl State {
    /// Which limit is reached. Each is at equality (`RT-13`, `RT-27`).
    fn over(&self, now_ms: u64) -> Option<TerminalEnd> {
        if now_ms >= self.limits.lease_until_ms {
            return Some(TerminalEnd::LeaseExpired);
        }
        terminal_time_is_up(self.opened_ms, self.active_ms, now_ms, self.limits.idle_s, self.limits.life_s)
    }

    /// Takes the reason, if it is the first one. From then on no input goes in, and what waits is thrown away.
    fn begin_to_end(&mut self, why: TerminalEnd) {
        if self.why.is_some() || self.phase == Phase::NotStarted {
            return;
        }
        self.why = Some(why);
        self.input.iter_mut().for_each(|byte| *byte = 0);
        self.input.clear();
        self.size = None;
        // What the shell printed before it exited by itself is kept, and nothing else is (`RT-34`, item 4).
        if why != TerminalEnd::Exited {
            self.output.clear();
        }
        if self.phase == Phase::Running {
            self.phase = Phase::Ending;
        }
    }

    fn status(&self) -> TerminalStatus {
        match (self.phase, self.why) {
            (Phase::Starting, _) => TerminalStatus::Starting,
            (Phase::NotStarted, _) => TerminalStatus::NotStarted,
            (Phase::Running, _) => TerminalStatus::Running,
            (Phase::Ending, _) => TerminalStatus::Ending,
            (Phase::Ended { tree_ended }, why) => TerminalStatus::Ended(TerminalEnding {
                why: why.unwrap_or(TerminalEnd::Failed),
                exit_code: self.exit_code,
                tree_ended,
                output_dropped: self.output_dropped,
            }),
        }
    }
}

/// What the threads of one terminal share.
struct Terminal<P> {
    state: Mutex<State>,
    changed: Condvar,
    pty: OnceLock<P>,
}

impl<P: Pty> Terminal<P> {
    fn new(limits: TerminalLimits, now_ms: u64) -> Self {
        let state = State {
            phase: Phase::Starting,
            why: None,
            exit_code: None,
            input: VecDeque::new(),
            input_taken: 0,
            size: None,
            output: VecDeque::new(),
            output_dropped: false,
            is_broken: false,
            may_close: false,
            is_closed: false,
            is_settled: false,
            is_gone: false,
            is_forgotten: false,
            limits,
            opened_ms: now_ms,
            active_ms: now_ms,
        };
        Self { state: Mutex::new(state), changed: Condvar::new(), pty: OnceLock::new() }
    }

    fn state(&self) -> MutexGuard<'_, State> {
        lock(&self.state)
    }

    fn wait<'a>(&self, state: MutexGuard<'a, State>) -> MutexGuard<'a, State> {
        self.changed.wait(state).unwrap_or_else(PoisonError::into_inner)
    }

    fn wait_for<'a>(&self, state: MutexGuard<'a, State>, most: Duration) -> MutexGuard<'a, State> {
        self.changed.wait_timeout(state, most).unwrap_or_else(PoisonError::into_inner).0
    }

    /// Any thread can call this, that of the loop included. It does not wait.
    fn end(&self, why: TerminalEnd) {
        self.state().begin_to_end(why);
        self.changed.notify_all();
        // A shell that is just being started is ended by the thread that starts it. It looks for the reason after it has put
        // the pseudo-terminal here, so one of the two always sees the other.
        if let Some(pty) = self.pty.get() {
            pty.end_tree();
        }
    }

    /// Waits until the shell is started. `None`: it never was.
    fn started(&self) -> Option<&P> {
        let mut state = self.state();
        while state.phase == Phase::Starting {
            state = self.wait(state);
        }
        drop(state);
        self.pty.get()
    }

    /// The thread that reads. It never stops before the pipe breaks, because a close waits for whoever reads (`RT-34`).
    fn read_output(&self) {
        let Some(pty) = self.started() else { return };
        let mut buffer = [0; READ_BYTES];
        loop {
            let mut state = self.state();
            // While the terminal is open, a full buffer stops the reading, and the program waits when it prints (`RT-23`).
            while state.why.is_none() && state.output.len() >= OUTPUT_BUFFER_BYTES {
                state = self.wait(state);
            }
            let room = if state.why.is_none() { OUTPUT_BUFFER_BYTES - state.output.len() } else { READ_BYTES };
            drop(state);
            let most = room.min(READ_BYTES);
            let count = pty.read(&mut buffer[..most]).min(most);
            let mut state = self.state();
            if count == 0 {
                state.is_broken = true;
                drop(state);
                self.changed.notify_all();
                return;
            }
            if matches!(state.why, None | Some(TerminalEnd::Exited)) {
                let fits = count.min(OUTPUT_BUFFER_BYTES.saturating_sub(state.output.len()));
                state.output.extend(&buffer[..fits]);
                state.output_dropped |= fits < count;
            }
        }
    }

    /// The thread that writes and sets the size.
    fn write_input(&self, now_ms: impl Fn() -> u64) {
        let Some(pty) = self.started() else { return };
        loop {
            let mut state = self.state();
            while state.why.is_none() && state.size.is_none() && state.input.is_empty() {
                state = self.wait(state);
            }
            if state.why.is_some() {
                return;
            }
            if let Some(size) = state.size.take() {
                drop(state);
                pty.resize(size);
                continue;
            }
            // Once more, immediately before the bytes are handed over (`RT-13`, item 5).
            if let Some(why) = state.over(now_ms()) {
                drop(state);
                self.end(why);
                return;
            }
            let count = state.input.len().min(TERMINAL_INPUT_BYTES);
            let mut piece: Vec<u8> = state.input.drain(..count).collect();
            drop(state);
            let mut done = 0;
            while let Some(rest) = piece.get(done..).filter(|rest| !rest.is_empty()) {
                let taken = pty.write(rest).min(rest.len());
                if taken == 0 {
                    // The reader finds the same end, and says so.
                    piece.fill(0);
                    return;
                }
                done += taken;
                let mut state = self.state();
                state.input_taken += taken as u64;
            }
            piece.fill(0);
        }
    }

    /// The thread that closes.
    fn close(&self) {
        let Some(pty) = self.started() else { return };
        let mut state = self.state();
        while !state.may_close {
            state = self.wait(state);
        }
        drop(state);
        pty.close();
        self.state().is_closed = true;
        self.changed.notify_all();
        // A process that is still there would write into the folder again, or keep it.
        let mut state = self.state();
        while !state.is_settled {
            state = self.wait(state);
        }
        drop(state);
        pty.clean_up();
    }

    /// The thread that starts the shell, watches the clock and takes everything down.
    fn supervise<H: PtyHost<Pty = P>>(&self, host: &H, shell: TerminalShell, size: TerminalSize) {
        let _watch = Watch(self);
        let started = host.start(shell, size);
        let mut state = self.state();
        let Ok(pty) = started else {
            state.is_gone = true;
            state.phase = if state.why.is_some() { Phase::Ended { tree_ended: true } } else { Phase::NotStarted };
            return;
        };
        let pty = self.pty.get_or_init(|| pty);
        // The lease can have ended meanwhile (`RT-29`).
        if let Some(why) = state.over(host.now_ms()) {
            state.begin_to_end(why);
        }
        state.phase = if state.why.is_some() { Phase::Ending } else { Phase::Running };
        drop(state);
        self.changed.notify_all();

        while self.state().why.is_none() {
            let exit = pty.wait_for_exit(LOOK);
            let mut state = self.state();
            if let Some(why) = state.over(host.now_ms()) {
                state.begin_to_end(why);
            } else if let Some(PtyExit::Exited(code)) = exit {
                if state.why.is_none() {
                    state.exit_code = code;
                }
                state.begin_to_end(TerminalEnd::Exited);
            } else if matches!(exit, Some(PtyExit::Failed)) || state.is_broken {
                state.begin_to_end(TerminalEnd::Failed);
            }
        }
        self.changed.notify_all();
        self.take_down(pty, || host.awake_ms());
    }

    /// `RT-34`. The order is fixed: the tree, then the pseudoconsole, and the reader reads to the end.
    fn take_down(&self, pty: &P, awake_ms: impl Fn() -> u64) {
        let began = Instant::now();
        // A machine that falls asleep in the middle takes nobody's time.
        let began_ms = awake_ms();
        let passed = || Duration::from_millis(awake_ms().saturating_sub(began_ms));
        let mut state = self.state();
        while state.why == Some(TerminalEnd::Exited) && !state.is_broken && began.elapsed() < LAST_OUTPUT {
            state = self.wait_for(state, LAST_OUTPUT.saturating_sub(began.elapsed()));
        }
        drop(state);
        pty.end_tree();
        self.state().may_close = true;
        self.changed.notify_all();
        let mut is_forced = false;
        loop {
            // The processes first: once they are gone, nobody can bring one back.
            let is_empty = pty.tree_has_ended();
            if !is_empty {
                pty.end_tree();
            }
            let is_empty = is_empty && pty.host_has_ended();
            let mut state = self.state();
            let is_done = is_empty && state.is_closed && state.is_broken;
            let is_late = passed() >= TEARDOWN_HAS;
            if (is_done || is_late) && state.phase == Phase::Ending {
                state.phase = Phase::Ended { tree_ended: is_done };
            }
            if is_done {
                state.is_gone = true;
                return;
            }
            if !is_forced && passed() >= HOST_HAS {
                is_forced = true;
                drop(state);
                pty.end_host();
                continue;
            }
            drop(self.wait_for(state, if is_late { LATE_LOOK } else { TEARDOWN_LOOK }));
        }
    }
}

/// If the thread that watches the clock panics, the terminal ends with it.
struct Watch<'a, P: Pty>(&'a Terminal<P>);

impl<P: Pty> Drop for Watch<'_, P> {
    fn drop(&mut self) {
        if !matches!(self.0.state().phase, Phase::Ended { .. } | Phase::NotStarted) {
            self.0.end(TerminalEnd::Failed);
            let mut state = self.0.state();
            state.phase = Phase::Ended { tree_ended: false };
            state.may_close = true;
            // A start that did not come back has made nothing that anybody could still look at.
            state.is_gone = self.0.pty.get().is_none();
        }
        self.0.state().is_settled = true;
        self.0.changed.notify_all();
    }
}

struct Board<P> {
    next: u64,
    all: BTreeMap<TerminalKey, Arc<Terminal<P>>>,
    is_stopping: bool,
    /// When sleep was announced, on the clock that stands still in it.
    suspended_ms: Option<u64>,
}

/// Tidies up at the end of a thread.
struct Tidies<'a, H: PtyHost>(&'a Shared<H>);

impl<H: PtyHost> Drop for Tidies<'_, H> {
    fn drop(&mut self) {
        self.0.tidy();
    }
}

/// What one of the four threads of a terminal does.
type Work<H> = Box<dyn FnOnce(&Terminal<<H as PtyHost>::Pty>, &Shared<H>) + Send>;

struct Shared<H: PtyHost> {
    host: H,
    board: Mutex<Board<H::Pty>>,
}

impl<H: PtyHost> Shared<H> {
    /// Takes out what is over and was let go of. The last one to hold it gives its handles back, and that is not done under
    /// the lock, which a stop and a sleep need at once.
    fn tidy(&self) {
        let mut out = Vec::new();
        let mut board = lock(&self.board);
        let is_out = |terminal: &Arc<Terminal<H::Pty>>| {
            let state = terminal.state();
            state.is_gone && state.is_forgotten
        };
        let keys: Vec<_> = board.all.iter().filter(|(_, terminal)| is_out(terminal)).map(|(key, _)| *key).collect();
        for key in keys {
            out.extend(board.all.remove(&key));
        }
        drop(board);
        drop(out);
    }
}

/// The terminals of this process. A clone shares them, so that what hears of a sleep or a stop can end them without the
/// agent's loop (`RT-36`, `RT-49`).
pub struct Terminals<H: PtyHost>(Arc<Shared<H>>);

impl<H: PtyHost> Clone for Terminals<H> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<H: PtyHost> fmt::Debug for Terminals<H> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never what is typed or printed.
        f.debug_struct("Terminals").field("count", &self.count()).finish_non_exhaustive()
    }
}

impl<H: PtyHost> Terminals<H> {
    /// None is open yet, and no thread runs.
    #[must_use]
    pub fn new(host: H) -> Self {
        let board = Board { next: 1, all: BTreeMap::new(), is_stopping: false, suspended_ms: None };
        Self(Arc::new(Shared { host, board: Mutex::new(board) }))
    }

    fn board(&self) -> MutexGuard<'_, Board<H::Pty>> {
        lock(&self.0.board)
    }

    fn get(&self, key: TerminalKey) -> Option<Arc<Terminal<H::Pty>>> {
        self.board().all.get(&key).cloned()
    }

    fn all(&self) -> Vec<Arc<Terminal<H::Pty>>> {
        self.board().all.values().cloned().collect()
    }

    /// Ends all of them, and refuses every new one from now on (`RT-36`).
    pub fn stop(&self) {
        self.board().is_stopping = true;
        self.all().iter().for_each(|terminal| terminal.end(TerminalEnd::Stopping));
    }

    /// Waits until nothing is left of any of them, at most this long. Gives whether that is so.
    #[must_use]
    pub fn wait_until_gone(&self, most: Duration) -> bool {
        let all = self.all();
        wait_until(most, || all.iter().all(|terminal| terminal.state().is_gone))
    }

    /// Sleep was announced (`RT-49`). Ends every tree here and now, and waits for that for at most a second.
    pub fn suspend(&self) {
        self.board().suspended_ms = Some(self.0.host.awake_ms());
        let all = self.all();
        all.iter().for_each(|terminal| terminal.end(TerminalEnd::Suspended));
        // One that is still starting has no tree yet, and is ended by the thread that starts it.
        wait_until(SUSPEND_WAITS, || all.iter().all(|it| it.pty.get().is_none_or(Pty::tree_has_ended)));
    }

    /// The machine woke up, announced or not.
    pub fn resume(&self) {
        self.all().iter().for_each(|terminal| terminal.end(TerminalEnd::Suspended));
        self.board().suspended_ms = None;
    }
}

fn wait_until(most: Duration, is_so: impl Fn() -> bool) -> bool {
    let began = Instant::now();
    loop {
        if is_so() {
            return true;
        }
        if began.elapsed() >= most {
            return false;
        }
        thread::sleep(TEARDOWN_LOOK);
    }
}

impl<P> Board<P> {
    fn has_room(&self, awake_ms: u64) -> Result<(), TerminalRefusal> {
        let is_suspended = self.suspended_ms.is_some_and(|since| awake_ms.saturating_sub(since) < SUSPENDED_AT_MOST_MS);
        if self.is_stopping || is_suspended {
            return Err(TerminalRefusal::Stopping);
        }
        if self.all.len() >= TERMINALS_PER_DEVICE { Err(TerminalRefusal::Busy) } else { Ok(()) }
    }
}

impl<H: PtyHost> TerminalBackend for Terminals<H> {
    fn has_room(&self) -> Result<(), TerminalRefusal> {
        self.board().has_room(self.0.host.awake_ms())
    }

    fn output_waiting(&self, key: TerminalKey) -> usize {
        self.get(key).map_or(0, |terminal| terminal.state().output.len())
    }

    fn open(
        &mut self,
        shell: TerminalShell,
        size: TerminalSize,
        limits: TerminalLimits,
        _leave: TerminalLeave,
    ) -> Result<TerminalKey, TerminalRefusal> {
        let mut board = self.board();
        board.has_room(self.0.host.awake_ms())?;
        let terminal = Arc::new(Terminal::new(limits, self.0.host.now_ms()));
        // All threads are there before the shell is, so that none can be missing when it has to be taken down.
        let spawn = |name: &str, work: Work<H>| {
            let (terminal, shared) = (Arc::clone(&terminal), Arc::clone(&self.0));
            thread::Builder::new().name(format!("ownrmm-pty-{name}")).spawn(move || work(&terminal, &shared)).is_ok()
        };
        let are_there = spawn("read", Box::new(|terminal, _| terminal.read_output()))
            && spawn("write", Box::new(|terminal, shared| terminal.write_input(|| shared.host.now_ms())))
            && spawn("close", Box::new(|terminal, _| terminal.close()))
            && spawn(
                "watch",
                Box::new(move |terminal, shared| {
                    // Also when it panics.
                    let _tidies = Tidies(shared);
                    terminal.supervise(&shared.host, shell, size);
                }),
            );
        if !are_there {
            terminal.state().phase = Phase::NotStarted;
            terminal.changed.notify_all();
            return Err(TerminalRefusal::FailedToStart);
        }
        let key = TerminalKey(board.next);
        board.next += 1;
        board.all.insert(key, terminal);
        Ok(key)
    }

    fn status(&self, key: TerminalKey) -> Option<TerminalStatus> {
        let terminal = self.get(key)?;
        let state = terminal.state();
        (!state.is_forgotten).then(|| state.status())
    }

    fn offer_input(&mut self, key: TerminalKey, bytes: &[u8]) -> usize {
        let Some(terminal) = self.get(key) else { return 0 };
        let mut state = terminal.state();
        if state.phase != Phase::Running || state.why.is_some() {
            return 0;
        }
        let fits = bytes.len().min(INPUT_BUFFER_BYTES.saturating_sub(state.input.len()));
        state.input.extend(&bytes[..fits]);
        drop(state);
        terminal.changed.notify_all();
        fits
    }

    fn input_taken(&self, key: TerminalKey) -> u64 {
        self.get(key).map_or(0, |terminal| terminal.state().input_taken)
    }

    fn take_output(&mut self, key: TerminalKey, most: usize) -> Vec<u8> {
        let Some(terminal) = self.get(key) else { return Vec::new() };
        let mut state = terminal.state();
        let count = most.min(state.output.len());
        let output = state.output.drain(..count).collect();
        drop(state);
        terminal.changed.notify_all();
        output
    }

    fn resize(&mut self, key: TerminalKey, size: TerminalSize) {
        let Some(terminal) = self.get(key) else { return };
        let mut state = terminal.state();
        if state.phase == Phase::Running && state.why.is_none() {
            state.size = Some(size);
        }
        drop(state);
        terminal.changed.notify_all();
    }

    fn renew(&mut self, key: TerminalKey, lease_until_ms: u64) {
        let Some(terminal) = self.get(key) else { return };
        let now_ms = self.0.host.now_ms();
        let mut state = terminal.state();
        if now_ms < state.limits.lease_until_ms {
            state.limits.lease_until_ms = state.limits.lease_until_ms.max(lease_until_ms);
        }
    }

    fn act(&mut self, key: TerminalKey) {
        let Some(terminal) = self.get(key) else { return };
        let now_ms = self.0.host.now_ms();
        let mut state = terminal.state();
        // A limit that is reached stays reached, also when the watching thread has not looked yet.
        if state.over(now_ms).is_none() {
            state.active_ms = state.active_ms.max(now_ms);
        }
    }

    fn end(&mut self, key: TerminalKey, why: TerminalEnd) {
        if let Some(terminal) = self.get(key) {
            terminal.end(why);
        }
    }

    fn end_all(&mut self, why: TerminalEnd) {
        self.all().iter().for_each(|terminal| terminal.end(why));
    }

    fn forget(&mut self, key: TerminalKey) {
        if let Some(terminal) = self.get(key) {
            terminal.end(TerminalEnd::Closed);
            let mut state = terminal.state();
            state.is_forgotten = true;
            state.output.clear();
            drop(state);
            drop(terminal);
            self.0.tidy();
        }
    }

    fn count(&self) -> usize {
        self.board().all.len()
    }
}

#[cfg(test)]
#[path = "tests/terminal.rs"]
mod tests;
