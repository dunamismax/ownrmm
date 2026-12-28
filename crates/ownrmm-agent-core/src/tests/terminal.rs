//! Terminals on the agent (`RT-18` to `RT-36`, `RT-49`, `RT-52`), over a pseudo-terminal that behaves as badly as Windows may:
//! a close waits until somebody has read everything, a write waits for a shell that does not read, and a program never stops
//! printing.

use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::mpsc::{RecvTimeoutError, channel};
use std::sync::{Arc, Condvar, Mutex, MutexGuard};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::terminal::{TerminalEnd, TerminalRefusal, TerminalShell, TerminalSize};

use crate::terminal::{
    INPUT_BUFFER_BYTES, NotStarted, OUTPUT_BUFFER_BYTES, Pty, PtyExit, PtyHost, TerminalBackend as _, TerminalEnding,
    TerminalKey, TerminalLimits, TerminalStatus, Terminals,
};

/// How a pseudo-terminal behaves.
#[derive(Clone, Copy, Default)]
struct Manner {
    /// A program that never stops printing.
    floods: bool,
    /// The shell reads nothing, so a write waits.
    ignores_input: bool,
    /// What still comes after the tree has ended.
    last_bytes: usize,
    /// The close does not return before the console host is ended by force.
    close_hangs: bool,
    /// Nothing ends the tree.
    tree_stays: bool,
    /// The start waits for the test.
    starts_late: bool,
    start_fails: bool,
    start_panics: bool,
    /// The thread that waits for the shell panics.
    wait_panics: bool,
    /// The tree takes this long to be gone.
    tree_takes_ms: u64,
    /// The console host is still there after its pipes are closed, until the test lets it go.
    host_lingers: bool,
    /// Its folder is full, and deleting it takes until the test lets it go.
    cleans_late: bool,
    /// Setting a size takes until the test lets it go.
    resizes_late: bool,
}

#[derive(Default)]
struct Inside {
    printed: Vec<u8>,
    typed: Vec<u8>,
    exit: Option<PtyExit>,
    is_tree_gone: bool,
    is_host_gone: bool,
    may_go: bool,
    size: Option<TerminalSize>,
    calls: Vec<&'static str>,
}

struct Console {
    manner: Manner,
    inside: Mutex<Inside>,
    changed: Condvar,
    was_read: AtomicU64,
    there: Arc<AtomicUsize>,
}

impl Console {
    fn inside(&self) -> MutexGuard<'_, Inside> {
        self.inside.lock().expect("the console")
    }

    fn until<'a>(&self, mut inside: MutexGuard<'a, Inside>, is_so: impl Fn(&Inside) -> bool) -> MutexGuard<'a, Inside> {
        while !is_so(&inside) {
            inside = self.changed.wait(inside).expect("the console");
        }
        inside
    }

    fn change(&self, what: impl FnOnce(&mut Inside)) {
        what(&mut self.inside());
        self.changed.notify_all();
    }

    fn print(&self, bytes: &[u8]) {
        self.change(|inside| inside.printed.extend(bytes));
    }

    fn exits(&self, code: i64) {
        self.change(|inside| inside.exit = Some(PtyExit::Exited(Some(code))));
    }

    fn helper_fails(&self) {
        self.change(|inside| inside.exit = Some(PtyExit::Failed));
    }

    fn typed(&self) -> Vec<u8> {
        self.inside().typed.clone()
    }
}

/// What the terminal holds of it.
struct Held(Arc<Console>);

impl Drop for Held {
    fn drop(&mut self) {
        self.0.there.fetch_sub(1, Ordering::SeqCst);
    }
}

impl Pty for Held {
    fn read(&self, buffer: &mut [u8]) -> usize {
        let floods = self.0.manner.floods;
        let mut inside =
            self.0.until(self.0.inside(), |it| !it.printed.is_empty() || it.is_host_gone || floods && !it.is_tree_gone);
        let count = if inside.printed.is_empty() {
            if inside.is_host_gone {
                return 0;
            }
            buffer.fill(b'x');
            buffer.len()
        } else {
            let count = buffer.len().min(inside.printed.len());
            buffer[..count].copy_from_slice(&inside.printed[..count]);
            inside.printed.drain(..count);
            count
        };
        self.0.was_read.fetch_add(count as u64, Ordering::SeqCst);
        drop(inside);
        self.0.changed.notify_all();
        count
    }

    fn write(&self, bytes: &[u8]) -> usize {
        let ignores = self.0.manner.ignores_input;
        let mut inside = self.0.until(self.0.inside(), |it| it.is_host_gone || !ignores);
        if inside.is_host_gone {
            return 0;
        }
        inside.typed.extend(bytes);
        bytes.len()
    }

    fn resize(&self, size: TerminalSize) {
        let late = self.0.manner.resizes_late;
        drop(self.0.until(self.0.inside(), |it| !late || it.may_go));
        self.0.change(|inside| inside.size = Some(size));
    }

    fn wait_for_exit(&self, most: Duration) -> Option<PtyExit> {
        assert!(!self.0.manner.wait_panics, "a test's panic");
        let inside = self.0.inside();
        let is_there = |it: &mut Inside| it.exit.is_none() && !it.is_tree_gone;
        let (inside, _) = self.0.changed.wait_timeout_while(inside, most, is_there).expect("the console");
        inside.exit.or(inside.is_tree_gone.then_some(PtyExit::Exited(Some(1))))
    }

    fn end_tree(&self) {
        let Manner { tree_stays: stays, last_bytes: last, tree_takes_ms, .. } = self.0.manner;
        if tree_takes_ms > 0 {
            self.0.change(|inside| inside.calls.push("tree"));
            let console = Arc::clone(&self.0);
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(tree_takes_ms));
                console.change(|inside| inside.is_tree_gone = true);
            });
            return;
        }
        self.0.change(|inside| {
            inside.calls.push("tree");
            if !stays && !inside.is_tree_gone {
                inside.is_tree_gone = true;
                inside.printed.extend(vec![b'z'; last]);
            }
        });
    }

    fn tree_has_ended(&self) -> bool {
        self.0.inside().is_tree_gone
    }

    fn close(&self) {
        self.0.change(|inside| inside.calls.push("close"));
        let hangs = self.0.manner.close_hangs;
        // As before Windows 11 24H2: it waits until everything was read.
        let is_over = |it: &Inside| it.is_host_gone || !hangs && it.printed.is_empty() && it.is_tree_gone;
        drop(self.0.until(self.0.inside(), is_over));
        self.0.change(|inside| inside.is_host_gone = true);
    }

    fn end_host(&self) {
        self.0.change(|inside| {
            inside.calls.push("host");
            inside.is_host_gone = true;
        });
    }

    fn host_has_ended(&self) -> bool {
        let inside = self.0.inside();
        inside.is_host_gone && (!self.0.manner.host_lingers || inside.may_go)
    }

    fn clean_up(&self) {
        let late = self.0.manner.cleans_late;
        self.0.until(self.0.inside(), |it| !late || it.may_go).calls.push("clean");
    }
}

#[derive(Default)]
struct Pc {
    manner: Mutex<Manner>,
    consoles: Mutex<Vec<Arc<Console>>>,
    there: Arc<AtomicUsize>,
    now_ms: AtomicU64,
    /// The time of a teardown. It stands still until the test moves it, so no teardown is late because the machine is busy.
    awake_ms: AtomicU64,
    may_start: (Mutex<bool>, Condvar),
}

struct Host(Arc<Pc>);

impl PtyHost for Host {
    type Pty = Held;

    fn start(&self, _shell: TerminalShell, size: TerminalSize) -> Result<Held, NotStarted> {
        let manner = *self.0.manner.lock().expect("the manner");
        if manner.starts_late {
            let (may, changed) = &self.0.may_start;
            drop(changed.wait_while(may.lock().expect("may"), |may| !*may).expect("may"));
        }
        assert!(!manner.start_panics, "a test's panic");
        if manner.start_fails {
            return Err(NotStarted);
        }
        let console = Arc::new(Console {
            manner,
            // Three bytes first, so that no buffer is filled by whole reads.
            inside: Mutex::new(Inside {
                size: Some(size),
                printed: if manner.floods { b"abc".to_vec() } else { Vec::new() },
                ..Inside::default()
            }),
            changed: Condvar::new(),
            was_read: AtomicU64::new(0),
            there: Arc::clone(&self.0.there),
        });
        self.0.there.fetch_add(1, Ordering::SeqCst);
        self.0.consoles.lock().expect("the consoles").push(Arc::clone(&console));
        Ok(Held(console))
    }

    fn now_ms(&self) -> u64 {
        self.0.now_ms.load(Ordering::SeqCst)
    }

    fn awake_ms(&self) -> u64 {
        self.0.awake_ms.load(Ordering::SeqCst)
    }
}

const LIMITS: TerminalLimits = TerminalLimits { lease_until_ms: 30_000, idle_s: 900, life_s: 14_400 };
const LONG: TerminalLimits = TerminalLimits { lease_until_ms: u64::MAX, ..LIMITS };

fn size(cols: u16, rows: u16) -> TerminalSize {
    TerminalSize::new(cols, rows).expect("a size")
}

struct Scene {
    pc: Arc<Pc>,
    terminals: Terminals<Host>,
}

impl Scene {
    fn new(manner: Manner) -> Self {
        let pc = Arc::new(Pc { manner: Mutex::new(manner), ..Pc::default() });
        Self { terminals: Terminals::new(Host(Arc::clone(&pc))), pc }
    }

    fn open(&mut self, limits: TerminalLimits) -> Result<TerminalKey, TerminalRefusal> {
        let driver = crate::sim::SimulatedDriver::new(1);
        let leave = crate::trust::TrustKeeper::open(&driver, ownrmm_proto::update::Phase::NoUpdate)
            .terminal_leave()
            .expect("unsigned test driver mints TerminalLeave");
        self.terminals.open(TerminalShell::Cmd, size(80, 25), limits, leave)
    }

    /// Opens one and waits until it runs.
    fn runs(&mut self, limits: TerminalLimits) -> (TerminalKey, Arc<Console>) {
        let key = self.open(limits).expect("opened");
        until("it runs", || self.terminals.status(key) == Some(TerminalStatus::Running));
        (key, Arc::clone(self.pc.consoles.lock().expect("the consoles").last().expect("one")))
    }

    fn ending(&self, key: TerminalKey) -> TerminalEnding {
        until("it ends", || matches!(self.terminals.status(key), Some(TerminalStatus::Ended(_))));
        match self.terminals.status(key) {
            Some(TerminalStatus::Ended(ending)) => ending,
            other => panic!("{other:?}"),
        }
    }

    fn may_start(&self) {
        *self.pc.may_start.0.lock().expect("may") = true;
        self.pc.may_start.1.notify_all();
    }

    fn nothing_is_left(&mut self, key: TerminalKey) {
        self.terminals.forget(key);
        until("the place is free", || self.terminals.count() == 0);
        // By itself, and not when the next one is opened.
        until("it was given back", || self.pc.there.load(Ordering::SeqCst) == 0);
    }
}

fn until(what: &str, is_so: impl Fn() -> bool) {
    let end = Instant::now() + Duration::from_secs(30);
    while !is_so() {
        assert!(Instant::now() < end, "never came: {what}");
        thread::sleep(Duration::from_millis(1));
    }
}

/// Runs what the loop does while something is held up that only `lets_go` sets free. So it comes back if it does not wait for
/// that, however busy the machine is, and does not come back if it does. Then it is set free after a minute, and that fails.
fn at_once<T>(lets_go: impl FnOnce() + Send + 'static, what: impl FnOnce() -> T) -> T {
    let (is_back, waits) = channel::<()>();
    let watch = thread::spawn(move || {
        let hangs = waits.recv_timeout(Duration::from_secs(60)) == Err(RecvTimeoutError::Timeout);
        if hangs {
            lets_go();
        }
        hangs
    });
    let done = what();
    drop(is_back);
    assert!(!watch.join().expect("the watch"), "the loop waited");
    done
}

/// Sets free what [`Console::until`] holds.
fn let_go(console: &Arc<Console>) -> impl FnOnce() + Send + 'static {
    let console = Arc::clone(console);
    move || console.change(|inside| (inside.may_go, inside.is_host_gone) = (true, true))
}

#[test]
fn rt_18_what_is_typed_reaches_its_own_shell_and_no_other() {
    let mut scene = Scene::new(Manner::default());
    let (one, first) = scene.runs(LONG);
    let (two, second) = scene.runs(LONG);
    for _ in 0..50 {
        assert_eq!(scene.terminals.offer_input(one, b"one "), 4);
        assert_eq!(scene.terminals.offer_input(two, b"two "), 4);
    }
    first.print(b"first");
    second.print(b"second");
    until("it was typed", || scene.terminals.input_taken(one) + scene.terminals.input_taken(two) == 400);
    assert_eq!((first.typed(), second.typed()), (b"one ".repeat(50), b"two ".repeat(50)));
    let mut heard = [Vec::new(), Vec::new()];
    let end = Instant::now() + Duration::from_secs(30);
    while heard.iter().map(Vec::len).sum::<usize>() < 11 {
        assert!(Instant::now() < end, "never printed: {heard:?}");
        for (key, heard) in [one, two].into_iter().zip(&mut heard) {
            heard.extend(scene.terminals.take_output(key, 3));
        }
    }
    assert_eq!(heard, [b"first".to_vec(), b"second".to_vec()]);

    // One ends. What is typed for it afterwards goes nowhere, and the other one goes on.
    scene.terminals.end(one, TerminalEnd::Closed);
    assert_eq!(scene.terminals.offer_input(one, b"late"), 0);
    assert!(scene.ending(one).tree_ended);
    scene.terminals.forget(one);
    assert_eq!((scene.terminals.offer_input(one, b"later"), scene.terminals.status(one)), (0, None));
    let (three, third) = scene.runs(LONG);
    assert_ne!(three, one, "a key is never used again");
    scene.terminals.offer_input(two, b"end");
    until("it was typed", || second.typed().ends_with(b"end"));
    assert!(third.typed().is_empty() && !first.typed().ends_with(b"late"));
}

/// `RT-34` under the heaviest output, with the buffer full and nobody who takes anything out of it.
#[test]
fn rt_34_every_reason_ends_the_whole_tree_under_a_flood() {
    type Ends = fn(&mut Scene, TerminalKey);
    let ways: [(TerminalEnd, Ends); 7] = [
        (TerminalEnd::Closed, |scene, key| scene.terminals.end(key, TerminalEnd::Closed)),
        (TerminalEnd::LeaseExpired, |scene, _| scene.pc.now_ms.store(30_000, Ordering::SeqCst)),
        (TerminalEnd::Idle, |scene, key| {
            scene.terminals.renew(key, u64::MAX);
            scene.pc.now_ms.store(900_000, Ordering::SeqCst);
        }),
        (TerminalEnd::LifeOver, |scene, key| {
            scene.terminals.renew(key, u64::MAX);
            for minute in 1..=240 {
                scene.pc.now_ms.store(minute * 60_000, Ordering::SeqCst);
                scene.terminals.act(key);
            }
        }),
        (TerminalEnd::Stopping, |scene, _| scene.terminals.stop()),
        (TerminalEnd::Suspended, |scene, _| scene.terminals.suspend()),
        (TerminalEnd::Suspended, |scene, _| scene.terminals.resume()),
    ];
    for (why, ends) in ways {
        let mut scene = Scene::new(Manner { floods: true, last_bytes: 300_000, ..Manner::default() });
        let (key, console) = scene.runs(LIMITS);
        until("the buffer is full", || console.was_read.load(Ordering::SeqCst) == OUTPUT_BUFFER_BYTES as u64);
        thread::sleep(Duration::from_millis(20));
        assert_eq!(console.was_read.load(Ordering::SeqCst), OUTPUT_BUFFER_BYTES as u64, "RT-23: it stops reading");
        ends(&mut scene, key);
        let ending = scene.ending(key);
        assert_eq!(ending, TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false });
        assert!(scene.terminals.take_output(key, 100).is_empty(), "nothing is sent after the end");
        let calls = console.inside().calls.clone();
        let place = |what| calls.iter().position(|call| *call == what);
        assert!(place("tree").is_some() && place("tree") < place("close"), "RT-34: the tree goes first: {calls:?}");
        assert_eq!(place("host"), None, "{why:?}: no force was needed");
        if !matches!(why, TerminalEnd::Stopping | TerminalEnd::Suspended) {
            scene.nothing_is_left(key);
        }
    }
}

#[test]
fn rt_22_a_shell_that_does_not_read_fills_one_buffer_and_holds_up_nobody() {
    let mut scene = Scene::new(Manner { ignores_input: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    let mut taken = 0;
    at_once(let_go(&console), || {
        for _ in 0..64 {
            taken += scene.terminals.offer_input(key, &[b'a'; 4_096]);
        }
    });
    // One buffer, and the piece that the waiting thread holds.
    assert!((INPUT_BUFFER_BYTES..=INPUT_BUFFER_BYTES + 4_096).contains(&taken), "{taken}");
    assert_eq!(scene.terminals.input_taken(key), 0);
    at_once(let_go(&console), || scene.terminals.end(key, TerminalEnd::Closed));
    assert!(scene.ending(key).tree_ended);
    scene.nothing_is_left(key);
}

#[test]
fn rt_34_a_shell_that_exits_keeps_its_last_output_as_far_as_it_fits() {
    for (last, kept, dropped) in [(10, 14, false), (2 * OUTPUT_BUFFER_BYTES, OUTPUT_BUFFER_BYTES, true)] {
        let mut scene = Scene::new(Manner { last_bytes: last, ..Manner::default() });
        let (key, console) = scene.runs(LONG);
        console.print(b"bye\n");
        console.exits(-7);
        let ending = scene.ending(key);
        assert_eq!((ending.why, ending.exit_code), (TerminalEnd::Exited, Some(-7)));
        assert_eq!((ending.tree_ended, ending.output_dropped), (true, dropped));
        let output = scene.terminals.take_output(key, usize::MAX);
        assert!(output.starts_with(b"bye\n"));
        assert_eq!(output.len(), kept);
        scene.nothing_is_left(key);
    }
}

#[test]
fn rt_33_the_first_reason_stands() {
    let mut scene = Scene::new(Manner::default());
    let (key, console) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    console.exits(0);
    scene.terminals.end_all(TerminalEnd::Stopping);
    let ending = scene.ending(key);
    assert_eq!((ending.why, ending.exit_code), (TerminalEnd::Closed, None));
}

#[test]
fn rt_52_a_close_that_hangs_is_ended_by_force() {
    let mut scene = Scene::new(Manner { close_hangs: true, floods: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    until("the close hangs", || console.inside().calls.contains(&"close"));
    scene.pc.awake_ms.store(2_999, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Ending));
    assert!(!console.inside().calls.contains(&"host"), "it has three seconds");
    scene.pc.awake_ms.store(3_000, Ordering::SeqCst);
    assert!(scene.ending(key).tree_ended);
    assert!(console.inside().calls.contains(&"host"));
    scene.nothing_is_left(key);
}

#[test]
fn rt_34_a_tree_that_stays_is_said_and_keeps_its_place() {
    let mut scene = Scene::new(Manner { tree_stays: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    until("its time runs", || console.inside().calls.contains(&"close"));
    scene.pc.awake_ms.store(4_999, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(100));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Ending));
    scene.pc.awake_ms.store(5_000, Ordering::SeqCst);
    assert!(!scene.ending(key).tree_ended);
    scene.terminals.forget(key);
    assert_eq!((scene.terminals.count(), scene.terminals.wait_until_gone(Duration::ZERO)), (1, false));
    let (other, second) = scene.runs(LONG);
    assert_eq!(scene.open(LONG), Err(TerminalRefusal::Busy), "RT-26");
    // Somebody ended the process that would not go.
    console.change(|inside| inside.is_tree_gone = true);
    until("the place is free", || scene.terminals.count() == 1);
    assert!(scene.open(LONG).is_ok());
    second.change(|inside| inside.is_tree_gone = true);
    scene.terminals.end(other, TerminalEnd::Closed);
    assert!(scene.ending(other).tree_ended);
}

#[test]
fn rt_29_what_ends_while_it_starts_is_taken_down_when_the_start_returns() {
    type Ends = fn(&mut Scene, TerminalKey);
    let ways: [(TerminalEnd, Ends); 4] = [
        (TerminalEnd::Closed, |scene, key| scene.terminals.end(key, TerminalEnd::Closed)),
        (TerminalEnd::LeaseExpired, |scene, _| scene.pc.now_ms.store(30_000, Ordering::SeqCst)),
        (TerminalEnd::Suspended, |scene, _| scene.terminals.suspend()),
        (TerminalEnd::Stopping, |scene, _| scene.terminals.stop()),
    ];
    for (why, ends) in ways {
        let mut scene = Scene::new(Manner { starts_late: true, floods: true, ..Manner::default() });
        let lets_go = |pc: &Arc<Pc>| {
            let pc = Arc::clone(pc);
            move || {
                *pc.may_start.0.lock().expect("may") = true;
                pc.may_start.1.notify_all();
            }
        };
        let key = at_once(lets_go(&scene.pc), || scene.open(LIMITS)).expect("opened");
        assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Starting));
        assert_eq!(scene.terminals.offer_input(key, b"too early"), 0);
        assert_eq!(scene.terminals.count(), 1, "it has a place already");
        at_once(lets_go(&scene.pc), || ends(&mut scene, key));
        scene.may_start();
        until("it ends", || {
            let status = scene.terminals.status(key);
            assert_ne!(status, Some(TerminalStatus::Running), "{why:?}: it never runs, so nobody is told that it does");
            matches!(status, Some(TerminalStatus::Ended(_)))
        });
        assert_eq!((scene.ending(key).why, scene.ending(key).tree_ended), (why, true));
        let consoles = scene.pc.consoles.lock().expect("the consoles").clone();
        assert!(consoles.iter().all(|console| console.typed().is_empty() && console.inside().is_host_gone));
        assert!(scene.terminals.wait_until_gone(Duration::from_secs(20)));
    }
}

#[test]
fn rt_29_a_start_that_fails_leaves_nothing() {
    let mut scene = Scene::new(Manner { start_fails: true, ..Manner::default() });
    let key = scene.open(LONG).expect("begun");
    until("it failed", || scene.terminals.status(key) == Some(TerminalStatus::NotStarted));
    scene.terminals.forget(key);
    assert_eq!((scene.terminals.count(), scene.terminals.wait_until_gone(Duration::ZERO)), (0, true));

    // It was to end before that was known, and it did.
    let mut scene = Scene::new(Manner { start_fails: true, starts_late: true, ..Manner::default() });
    let key = scene.open(LONG).expect("begun");
    scene.terminals.end(key, TerminalEnd::Closed);
    scene.may_start();
    assert_eq!((scene.ending(key).why, scene.ending(key).tree_ended), (TerminalEnd::Closed, true));
}

#[test]
fn rt_34_a_thread_that_panics_does_not_leave_a_terminal_without_its_clock() {
    let mut scene = Scene::new(Manner { start_panics: true, ..Manner::default() });
    let key = scene.open(LONG).expect("begun");
    let ending = scene.ending(key);
    assert_eq!((ending.why, ending.tree_ended), (TerminalEnd::Failed, false));
    scene.terminals.forget(key);
    assert_eq!(scene.terminals.count(), 0, "nothing was started, so the place is free");
}

#[test]
fn rt_33_a_console_host_that_dies_ends_its_own_terminal_alone() {
    let mut scene = Scene::new(Manner::default());
    let (one, first) = scene.runs(LONG);
    let (two, _) = scene.runs(LONG);
    first.change(|inside| inside.is_host_gone = true);
    assert_eq!((scene.ending(one).why, scene.ending(one).tree_ended), (TerminalEnd::Failed, true));
    assert_eq!(scene.terminals.status(two), Some(TerminalStatus::Running));
}

#[test]
fn rt_13_a_lease_only_grows_and_one_that_has_ended_stays_ended() {
    let mut scene = Scene::new(Manner::default());
    let (key, console) = scene.runs(LIMITS);
    scene.terminals.renew(key, 10_000);
    scene.pc.now_ms.store(29_999, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Running), "an earlier end changes nothing");
    scene.terminals.renew(key, 40_000);
    scene.pc.now_ms.store(39_999, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Running));
    // At its end itself it has ended, and a renewal that comes in the same moment brings nothing back.
    scene.pc.now_ms.store(40_000, Ordering::SeqCst);
    scene.terminals.renew(key, 90_000);
    scene.terminals.offer_input(key, b"del *\r");
    assert_eq!(scene.ending(key).why, TerminalEnd::LeaseExpired);
    assert!(console.typed().is_empty(), "item 5: looked at once more before the bytes are handed over");
}

#[test]
fn rt_27_an_act_keeps_it_open_and_comes_too_late_after_the_limit() {
    let mut scene = Scene::new(Manner::default());
    let (key, _) = scene.runs(TerminalLimits { idle_s: 60, ..LONG });
    scene.pc.now_ms.store(59_999, Ordering::SeqCst);
    scene.terminals.act(key);
    scene.pc.now_ms.store(119_998, Ordering::SeqCst);
    thread::sleep(Duration::from_millis(250));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Running));
    scene.pc.now_ms.store(119_999, Ordering::SeqCst);
    scene.terminals.act(key);
    assert_eq!(scene.ending(key).why, TerminalEnd::Idle);
}

#[test]
fn rt_24_the_latest_size_is_the_one_that_is_set() {
    let mut scene = Scene::new(Manner { resizes_late: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    at_once(let_go(&console), || {
        for cols in 100..200 {
            scene.terminals.resize(key, size(cols, 50));
        }
    });
    console.change(|inside| inside.may_go = true);
    until("the size is set", || console.inside().size == Some(size(199, 50)));
}

#[test]
fn rt_49_while_the_machine_goes_to_sleep_none_is_opened() {
    let mut scene = Scene::new(Manner::default());
    let (key, _) = scene.runs(LONG);
    scene.terminals.suspend();
    assert_eq!(scene.ending(key).why, TerminalEnd::Suspended);
    scene.terminals.forget(key);
    // The sleep itself does not count, however long it was.
    scene.pc.now_ms.store(10 * 3_600_000, Ordering::SeqCst);
    scene.pc.awake_ms.store(59_999, Ordering::SeqCst);
    assert_eq!(scene.open(LONG), Err(TerminalRefusal::Stopping));
    // The resume was never announced.
    scene.pc.awake_ms.store(60_000, Ordering::SeqCst);
    let (key, _) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    scene.terminals.forget(key);
    scene.terminals.suspend();
    scene.terminals.resume();
    assert!(scene.open(LONG).is_ok());
}

#[test]
fn rt_36_a_stop_ends_all_and_opens_no_more() {
    let mut scene = Scene::new(Manner { floods: true, ..Manner::default() });
    scene.runs(LONG);
    scene.runs(LONG);
    let service = scene.terminals.clone();
    service.stop();
    assert!(service.wait_until_gone(Duration::from_secs(20)));
    assert_eq!(scene.open(LONG), Err(TerminalRefusal::Stopping));
}

/// An end reaches the tree on the thread that asks for it, and does not wait for the one that watches.
#[test]
fn rt_49_the_tree_is_ended_here_and_now() {
    let mut scene = Scene::new(Manner { ignores_input: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.terminals.offer_input(key, &[b'p'; INPUT_BUFFER_BYTES]);
    scene.terminals.end(key, TerminalEnd::Closed);
    assert_eq!(console.inside().calls.first(), Some(&"tree"));
    // What was typed and not taken is not kept, for it can be a password.
    let terminal = scene.terminals.get(key).expect("not forgotten");
    assert!(terminal.state().input.is_empty());
}

#[test]
fn rt_49_the_announcement_of_sleep_is_answered_when_the_trees_are_gone() {
    // It waits for one that goes. If this machine is so busy that a second passes first, another try finds a better moment.
    let waits = || {
        let mut scene = Scene::new(Manner { tree_takes_ms: 200, ..Manner::default() });
        let (_, console) = scene.runs(LONG);
        scene.terminals.suspend();
        console.inside().is_tree_gone
    };
    assert!((0..20).any(|_| waits()));
    // It does not wait for one that stays, and gives it its second.
    let mut scene = Scene::new(Manner { tree_stays: true, ..Manner::default() });
    let (_, console) = scene.runs(LONG);
    let (began, lets_go) = (Instant::now(), Arc::clone(&console));
    at_once(move || lets_go.change(|inside| inside.is_tree_gone = true), || scene.terminals.suspend());
    assert!(began.elapsed() >= Duration::from_secs(1) && !console.inside().is_tree_gone);
}

#[test]
fn rt_52_a_console_host_that_is_still_there_keeps_the_terminal_from_being_over() {
    let mut scene = Scene::new(Manner { host_lingers: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    until("it is closed", || console.inside().is_host_gone);
    thread::sleep(Duration::from_millis(200));
    assert_eq!(scene.terminals.status(key), Some(TerminalStatus::Ending));
    assert!(!console.inside().calls.contains(&"clean"), "RT-32: not while something of it is there");
    console.change(|inside| inside.may_go = true);
    assert!(scene.ending(key).tree_ended);
}

#[test]
fn rt_34_a_terminal_whose_watching_thread_panics_is_taken_down_all_the_same() {
    let mut scene = Scene::new(Manner { wait_panics: true, floods: true, ..Manner::default() });
    let key = scene.open(LONG).expect("begun");
    let ending = scene.ending(key);
    assert_eq!((ending.why, ending.tree_ended), (TerminalEnd::Failed, false));
    let console = Arc::clone(scene.pc.consoles.lock().expect("the consoles").last().expect("one"));
    until("it is closed", || console.inside().is_host_gone);
    assert!(console.inside().is_tree_gone);
}

/// `RT-32`: a folder full of files does not keep the place, and does not make a clean end look like one that failed.
#[test]
fn rt_32_nothing_waits_for_the_folder_to_be_deleted() {
    let mut scene = Scene::new(Manner { cleans_late: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    // The folder is held up until the test lets it go, and all of this comes before that.
    scene.terminals.end(key, TerminalEnd::Closed);
    assert!(scene.ending(key).tree_ended);
    at_once(let_go(&console), || scene.terminals.forget(key));
    until("the place is free", || scene.terminals.count() == 0);
    assert!(!console.inside().calls.contains(&"clean"));
    console.change(|inside| inside.may_go = true);
    until("it was given back", || scene.pc.there.load(Ordering::SeqCst) == 0);
}

#[test]
fn rt_29_one_that_is_forgotten_while_it_runs_is_ended() {
    let mut scene = Scene::new(Manner { floods: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.nothing_is_left(key);
    assert!(console.inside().is_tree_gone);
}

#[test]
fn rt_34_what_a_program_prints_just_after_the_shell_has_exited_is_kept() {
    // It has 250 milliseconds. A machine under load can take longer to print, so it may try again.
    let is_kept = || {
        let mut scene = Scene::new(Manner::default());
        let (key, console) = scene.runs(LONG);
        console.exits(0);
        until("it ends", || scene.terminals.status(key) != Some(TerminalStatus::Running));
        if console.inside().is_tree_gone {
            return false;
        }
        console.print(b"late words");
        assert_eq!(scene.ending(key).why, TerminalEnd::Exited);
        scene.terminals.take_output(key, 100) == b"late words"
    };
    assert!((0..20).any(|_| is_kept()));
}

/// A process that is slow to go could still write there.
#[test]
fn rt_32_the_folder_is_deleted_after_the_tree_has_ended() {
    let mut scene = Scene::new(Manner { tree_takes_ms: 400, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    scene.terminals.end(key, TerminalEnd::Closed);
    until("it is deleted", || {
        let inside = console.inside();
        let is_deleted = inside.calls.contains(&"clean");
        assert!(!is_deleted || inside.is_tree_gone);
        is_deleted
    });
}

#[test]
fn rt_26_a_start_that_panics_after_it_was_forgotten_gives_its_place_back() {
    let mut scene = Scene::new(Manner { start_panics: true, starts_late: true, ..Manner::default() });
    let key = scene.open(LONG).expect("begun");
    scene.terminals.forget(key);
    assert_eq!(scene.terminals.count(), 1);
    scene.may_start();
    until("the place is free", || scene.terminals.count() == 0);
}

/// `RT-34`, item 2, when the watching thread itself finds the reason and nobody else has ended the tree. Many times, because
/// two threads could come in either order.
#[test]
fn rt_34_the_tree_is_ended_before_the_close_begins() {
    for _ in 0..30 {
        let mut scene = Scene::new(Manner::default());
        let (key, console) = scene.runs(LIMITS);
        scene.pc.now_ms.store(30_000, Ordering::SeqCst);
        assert!(scene.ending(key).tree_ended);
        assert_eq!(console.inside().calls.first(), Some(&"tree"));
    }
}

/// `RT-64`: an unexpected helper failure while the output buffer is completely full (`RT-23`) ends the terminal
/// immediately as `Failed`, wakes the blocked reader thread without deadlock, and cleans up everything.
#[test]
fn rt_64_helper_failure_with_full_output_buffer_ends_as_failed_without_deadlock() {
    let mut scene = Scene::new(Manner { floods: true, ..Manner::default() });
    let (key, console) = scene.runs(LONG);
    until("the output buffer fills up", || scene.terminals.output_waiting(key) == OUTPUT_BUFFER_BYTES);
    console.helper_fails();
    let ending = scene.ending(key);
    assert_eq!(
        ending,
        TerminalEnding { why: TerminalEnd::Failed, exit_code: None, tree_ended: true, output_dropped: false }
    );
    scene.nothing_is_left(key);
}
