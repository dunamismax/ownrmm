//! The terminals of one connection (`RT-13` to `RT-15`, `RT-18` to `RT-28`, `RT-34` to `RT-38`, `RT-53` to `RT-55`), over
//! shells that do what the test says.

use std::collections::{BTreeMap, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use ownrmm_proto::channel::{AgentFrame, Framed, ServerFrame, decode_agent_frame};
use ownrmm_proto::encoding::{Bytes, Id, Version};
use ownrmm_proto::intent::{SIGNED_MODE_FEATURE, TrustAnchor};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::PATCH_FEATURE;
use ownrmm_proto::policy::{MaintenanceWindow, Weekday};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use ownrmm_proto::terminal::*;
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE};

use super::offline_policy::{encode_server_frame, make_welcome, seed_enrolled_driver, test_id};
use super::patch::{NOW_MS, found, wait};
use super::patch_work::{MINUTE, cache_enforcing_policy_windows, downloaded, enforce_updates, willing};
use crate::agent::{AgentLoop, AgentLoopConfig, ChannelEvent, ChannelSession, LoopStep};
use crate::clock::{MonotonicClock, RandomSource, ServerTimeEstimator};
use crate::sim::{ScriptedRecv, SimulatedClock, SimulatedDriver, SimulatedTransport};
use crate::terminal::*;
use crate::transport::TransportError;
use crate::trust::{LocalTrustAction, LocalTrustRequest};

const SERVER: u64 = 1_760_000_000_000;

#[derive(Debug)]
struct Shell {
    status: TerminalStatus,
    status_queue: VecDeque<TerminalStatus>,
    printed: Vec<u8>,
    typed: Vec<u8>,
    taken: u64,
    /// It takes what is typed at once.
    takes: bool,
    size: TerminalSize,
    limits: TerminalLimits,
    acts: usize,
    why: Option<TerminalEnd>,
    /// It ends as soon as it is told to.
    ends: bool,
    is_forgotten: bool,
}

#[derive(Debug, Default)]
struct Room {
    next: u64,
    shells: BTreeMap<TerminalKey, Shell>,
    refuses: Option<TerminalRefusal>,
    fails: bool,
    no_revival_clock: Option<Arc<AtomicU64>>,
}

#[derive(Debug, Clone, Default)]
struct Desk(Arc<Mutex<Room>>);

impl Desk {
    fn room(&self) -> MutexGuard<'_, Room> {
        self.0.lock().expect("the room")
    }

    /// Does something with the shell that was opened as number `number`.
    fn shell<T>(&self, number: u64, what: impl FnOnce(&mut Shell) -> T) -> T {
        what(self.room().shells.get_mut(&TerminalKey(number)).expect("a shell"))
    }

    fn ends(&self, number: u64, why: TerminalEnd, exit_code: Option<i64>) {
        self.shell(number, |shell| {
            shell.why = Some(why);
            shell.status =
                TerminalStatus::Ended(TerminalEnding { why, exit_code, tree_ended: true, output_dropped: false });
        });
    }
}

impl TerminalBackend for Desk {
    fn has_room(&self) -> Result<(), TerminalRefusal> {
        let room = self.room();
        if let Some(reason) = room.refuses {
            return Err(reason);
        }
        if self.count_in(&room) >= TERMINALS_PER_DEVICE { Err(TerminalRefusal::Busy) } else { Ok(()) }
    }

    fn open(
        &mut self,
        _shell: TerminalShell,
        size: TerminalSize,
        limits: TerminalLimits,
        _leave: crate::trust::TerminalLeave,
    ) -> Result<TerminalKey, TerminalRefusal> {
        self.has_room()?;
        let mut room = self.room();
        room.next += 1;
        let key = TerminalKey(room.next);
        let status = if room.fails { TerminalStatus::NotStarted } else { TerminalStatus::Starting };
        let shell = Shell {
            status,
            status_queue: VecDeque::new(),
            printed: Vec::new(),
            typed: Vec::new(),
            taken: 0,
            takes: true,
            size,
            limits,
            acts: 0,
            why: None,
            ends: true,
            is_forgotten: false,
        };
        room.shells.insert(key, shell);
        Ok(key)
    }

    fn status(&self, key: TerminalKey) -> Option<TerminalStatus> {
        let mut room = self.room();
        let shell = room.shells.get_mut(&key).filter(|shell| !shell.is_forgotten)?;
        if let Some(next) = shell.status_queue.pop_front() {
            shell.status = next;
        }
        Some(shell.status)
    }

    fn offer_input(&mut self, key: TerminalKey, bytes: &[u8]) -> usize {
        self.shell(key.0, |shell| {
            shell.typed.extend(bytes);
            if shell.takes {
                shell.taken = shell.typed.len() as u64;
            }
            bytes.len()
        })
    }

    fn input_taken(&self, key: TerminalKey) -> u64 {
        self.shell(key.0, |shell| shell.taken)
    }

    fn take_output(&mut self, key: TerminalKey, most: usize) -> Vec<u8> {
        self.shell(key.0, |shell| shell.printed.drain(..most.min(shell.printed.len())).collect())
    }

    fn output_waiting(&self, key: TerminalKey) -> usize {
        self.shell(key.0, |shell| shell.printed.len())
    }

    fn resize(&mut self, key: TerminalKey, size: TerminalSize) {
        self.shell(key.0, |shell| shell.size = size);
    }

    fn renew(&mut self, key: TerminalKey, lease_until_ms: u64) {
        let now = self.room().no_revival_clock.as_ref().map(|clock| clock.load(Ordering::SeqCst));
        self.shell(key.0, |shell| {
            if now.is_none_or(|now_ms| now_ms < shell.limits.lease_until_ms) {
                shell.limits.lease_until_ms = shell.limits.lease_until_ms.max(lease_until_ms);
            }
        });
    }

    fn act(&mut self, key: TerminalKey) {
        self.shell(key.0, |shell| shell.acts += 1);
    }

    fn end(&mut self, key: TerminalKey, why: TerminalEnd) {
        self.shell(key.0, |shell| {
            if shell.why.is_none() {
                shell.why = Some(why);
                shell.printed.clear();
                shell.status = TerminalStatus::Ending;
                if shell.ends {
                    let ending = TerminalEnding { why, exit_code: None, tree_ended: true, output_dropped: false };
                    shell.status = TerminalStatus::Ended(ending);
                }
            }
        });
    }

    fn end_all(&mut self, why: TerminalEnd) {
        let keys: Vec<_> = self.room().shells.keys().copied().collect();
        keys.into_iter().for_each(|key| self.end(key, why));
    }

    fn forget(&mut self, key: TerminalKey) {
        self.end(key, TerminalEnd::Closed);
        self.shell(key.0, |shell| shell.is_forgotten = true);
    }

    fn count(&self) -> usize {
        self.count_in(&self.room())
    }
}

impl Desk {
    fn count_in(&self, room: &Room) -> usize {
        room.shells.values().filter(|shell| !shell.is_forgotten).count()
    }
}

/// Where the frames of the engine go.
#[derive(Debug, Default)]
struct Wire(Vec<Vec<u8>>);

impl ChannelSession for Wire {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.0.push(text.to_vec());
        Ok(())
    }

    fn recv_timeout(&mut self, _timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        unreachable!("the engine reads nothing")
    }

    fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        unreachable!("a terminal closes no connection")
    }

    fn send_ping(&mut self, _payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        unreachable!("the engine pings nobody")
    }
}

/// The engine on a connection that is up.
struct Scene {
    desk: Desk,
    driver: SimulatedDriver,
    engine: TerminalEngine,
    estimator: ServerTimeEstimator,
    wire: Wire,
    seq: u64,
    now: u64,
    facts: OpeningFacts,
    signed_mode: bool,
    asked: u64,
    limits: EffectiveLimits,
}

impl Scene {
    fn new() -> Self {
        let (desk, mut driver) = (Desk::default(), SimulatedDriver::new(5));
        driver.terminals = Some(Box::new(desk.clone()));
        let mut estimator = ServerTimeEstimator::new();
        estimator.on_welcome(SERVER, 1_000, true).expect("an estimate");
        let mut engine = TerminalEngine::new();
        engine.on_session_start(1_000);
        let facts = OpeningFacts::default();
        Self {
            desk,
            driver,
            engine,
            estimator,
            wire: Wire::default(),
            seq: 1,
            now: 1_000,
            facts,
            signed_mode: false,
            asked: 100,
            limits: EffectiveLimits::BUILT_IN,
        }
    }

    fn leave(&self) -> Option<crate::trust::TerminalLeave> {
        if self.signed_mode {
            None
        } else {
            let unsigned = SimulatedDriver::new(1);
            crate::trust::TrustKeeper::open(&unsigned, ownrmm_proto::update::Phase::NoUpdate).terminal_leave()
        }
    }

    /// The server's clock.
    fn server(&self) -> u64 {
        SERVER + self.now - 1_000
    }

    fn hears(&mut self, frame: ServerFrame) -> Vec<AgentFrame> {
        self.asked += 1;
        let framed = Framed { seq: self.asked, re: None, frame };
        let leave = self.leave();
        let mut ctx = TerminalSessionCtx {
            driver: &mut self.driver,
            session: &mut self.wire,
            limits: &self.limits,
            send_seq: &mut self.seq,
            time_estimator: &self.estimator,
        };
        self.engine.on_frame(&mut ctx, self.facts, leave, framed, self.now).expect("sent");
        self.said().into_iter().map(|framed| framed.frame).collect()
    }

    /// One look, this much later.
    fn looks(&mut self, later_ms: u64) -> Vec<AgentFrame> {
        self.looks_framed(later_ms).into_iter().map(|framed| framed.frame).collect()
    }

    fn looks_framed(&mut self, later_ms: u64) -> Vec<Framed<AgentFrame>> {
        self.now += later_ms;
        self.driver.clock.advance_mono_ms(later_ms);
        let mut ctx = TerminalSessionCtx {
            driver: &mut self.driver,
            session: &mut self.wire,
            limits: &self.limits,
            send_seq: &mut self.seq,
            time_estimator: &self.estimator,
        };
        self.engine.on_session_tick(&mut ctx, self.signed_mode, self.now).expect("sent");
        self.said()
    }

    fn said(&mut self) -> Vec<Framed<AgentFrame>> {
        let read = |bytes: Vec<u8>| decode_agent_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a frame");
        std::mem::take(&mut self.wire.0).into_iter().map(read).collect()
    }

    fn open(&self, id: u8) -> ServerFrame {
        ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: test_id(id),
            shell: TerminalShell::Cmd,
            cols: 80,
            rows: 25,
            lease_until_ms: self.server() + 30_000,
            idle_s: 900,
            life_s: 14_400,
        })
    }

    /// Opens one, and its shell runs. Gives the number of the shell.
    fn runs(&mut self, id: u8) -> u64 {
        let open = self.open(id);
        assert_eq!(self.hears(open), []);
        let number = self.desk.room().next;
        self.desk.shell(number, |shell| shell.status = TerminalStatus::Running);
        assert_eq!(self.looks(0), [AgentFrame::TerminalOpened(TerminalRef { terminal_id: test_id(id) })]);
        number
    }

    fn lease(&self, id: u8, output_received: u64, frames_received: u64) -> ServerFrame {
        ServerFrame::TerminalLease(TerminalLeaseFrame {
            terminal_id: test_id(id),
            lease_until_ms: self.server() + 30_000,
            output_received,
            frames_received,
        })
    }
}

fn types(id: u8, offset: u64, active: bool, data: &[u8]) -> ServerFrame {
    ServerFrame::TerminalInput(TerminalInput { terminal_id: test_id(id), offset, active, data: Bytes(data.to_vec()) })
}

fn closed(id: u8, reason: TerminalEnd) -> AgentFrame {
    AgentFrame::TerminalClosed(TerminalClosed {
        terminal_id: test_id(id),
        reason,
        exit_code: None,
        tree_ended: true,
        output_dropped: false,
    })
}

fn refused(id: u8, reason: TerminalRefusal) -> AgentFrame {
    AgentFrame::TerminalRefused(TerminalRefused { terminal_id: test_id(id), reason })
}

/// The output of these frames, each with its terminal, its offset and its confirmation.
fn outputs(frames: &[AgentFrame]) -> Vec<(Id, u64, usize, u64)> {
    let read = |frame: &AgentFrame| match frame {
        AgentFrame::TerminalOutput(out) => {
            Some((out.terminal_id.clone(), out.offset, out.data.0.len(), out.input_received))
        }
        _ => None,
    };
    frames.iter().filter_map(read).collect()
}

#[test]
fn rt_15_an_opening_is_refused_with_the_first_reason_that_applies() {
    let mut scene = Scene::new();
    // All of them at once, and one after the other goes away.
    scene.facts = OpeningFacts { stopping: true, machine_busy: true };
    scene.signed_mode = true;
    scene.runs_none_with(TerminalRefusal::SignedMode, |_| {});
    let terminals = scene.driver.terminals.take();
    scene.signed_mode = false;
    scene.runs_none_with(TerminalRefusal::Unsupported, |_| {});
    scene.driver.terminals = terminals;
    scene.runs_none_with(TerminalRefusal::Stopping, |_| {});
    scene.facts.stopping = false;
    scene.desk.room().refuses = Some(TerminalRefusal::Stopping);
    scene.runs_none_with(TerminalRefusal::Stopping, |_| {});
    scene.desk.room().refuses = Some(TerminalRefusal::Busy);
    scene.runs_none_with(TerminalRefusal::MachineBusy, |_| {});
    scene.facts.machine_busy = false;
    let ended = |open: &mut TerminalOpen| open.lease_until_ms = SERVER;
    scene.runs_none_with(TerminalRefusal::Busy, ended);
    scene.desk.room().refuses = None;
    scene.runs_none_with(TerminalRefusal::Expired, ended);
    scene.estimator.invalidate_uncertain();
    scene.runs_none_with(TerminalRefusal::Expired, |_| {});
    assert_eq!(scene.desk.room().next, 0, "nothing was started");
}

impl Scene {
    fn runs_none_with(&mut self, reason: TerminalRefusal, change: impl FnOnce(&mut TerminalOpen)) {
        let ServerFrame::TerminalOpen(mut open) = self.open(1) else { unreachable!() };
        change(&mut open);
        assert_eq!(self.hears(ServerFrame::TerminalOpen(open)), [refused(1, reason)]);
        assert!(!self.engine.is_open());
    }
}

#[test]
fn pr_197_the_answer_names_the_opening_and_comes_when_the_shell_runs() {
    let mut scene = Scene::new();
    let open = scene.open(1);
    scene.hears(open);
    let asked = scene.asked;
    assert_eq!(scene.looks(3_000), [], "it is still starting");
    scene.desk.shell(1, |shell| shell.status = TerminalStatus::Running);
    scene.now += 25;
    let mut ctx = TerminalSessionCtx {
        driver: &mut scene.driver,
        session: &mut scene.wire,
        limits: &EffectiveLimits::BUILT_IN,
        send_seq: &mut scene.seq,
        time_estimator: &scene.estimator,
    };
    scene.engine.on_session_tick(&mut ctx, false, scene.now).expect("sent");
    let said = scene.said();
    assert_eq!(said.len(), 1);
    assert_eq!((said[0].re, said[0].frame.type_name()), (Some(asked), "terminal.opened"));
    // The same name again, while it is held, is one too many (`RT-15`).
    let open = scene.open(1);
    assert_eq!(scene.hears(open), [refused(1, TerminalRefusal::Busy)]);
    assert_eq!(scene.desk.shell(1, |shell| shell.why), None);

    let mut scene = Scene::new();
    scene.desk.room().fails = true;
    let open = scene.open(1);
    scene.hears(open);
    assert_eq!(scene.looks(25), [refused(1, TerminalRefusal::FailedToStart)]);
    assert!(!scene.engine.is_open());
}

#[test]
fn rt_18_input_reaches_the_shell_it_names_and_no_other() {
    let mut scene = Scene::new();
    let (one, two) = (scene.runs(1), scene.runs(2));
    scene.hears(types(1, 0, true, b"dir"));
    scene.hears(types(2, 0, true, b"cd "));
    scene.hears(types(1, 3, true, b"\r"));
    // One that was never opened here, or by an earlier connection (`RT-19`): nothing, and no answer.
    assert_eq!(scene.hears(types(3, 0, true, b"format")), []);
    assert_eq!(scene.desk.shell(one, |shell| shell.typed.clone()), b"dir\r");
    assert_eq!(scene.desk.shell(two, |shell| shell.typed.clone()), b"cd ");

    // The connection ends, and with it both. A new one knows neither.
    scene.engine.on_session_ended(&mut scene.driver);
    assert_eq!(scene.desk.count(), 0, "RT-35");
    assert!(!scene.engine.is_open(), "and no update waits for them while the PC is offline");
    scene.engine.on_session_start(scene.now);
    scene.hears(types(1, 4, true, b"late"));
    assert_eq!(scene.desk.shell(one, |shell| shell.typed.clone()), b"dir\r");
    assert_eq!(scene.looks(25), []);
}

#[test]
fn rt_25_a_broken_rule_ends_the_terminal_and_not_the_connection() {
    let too_much = vec![b'a'; 4_096];
    let cases: [(&str, Vec<ServerFrame>); 6] = [
        ("a gap", vec![types(1, 1, true, b"a")]),
        ("a repeat", vec![types(1, 0, true, b"a"), types(1, 0, true, b"a")]),
        ("past the window", (0..5).map(|i| types(1, i * 4_096, true, &too_much)).collect()),
        ("typed text as an answer", vec![types(1, 0, false, b"calc\r")]),
        ("a confirmation of what was never sent", vec![Scene::new().lease(1, 1, 0)]),
        ("frames that were never sent", vec![Scene::new().lease(1, 0, 1)]),
    ];
    for (what, frames) in cases {
        let mut scene = Scene::new();
        let shell = scene.runs(1);
        scene.desk.shell(shell, |shell| shell.takes = false);
        for frame in frames {
            assert_eq!(scene.hears(frame), [], "{what}: no `error`");
        }
        assert_eq!(scene.looks(25), [closed(1, TerminalEnd::Protocol)], "{what}");
        assert!(!scene.engine.is_open());
    }
    // Before the shell runs there is nothing to type into.
    for frame in [
        types(1, 0, true, b"a"),
        ServerFrame::TerminalResize(TerminalResize { terminal_id: test_id(1), cols: 90, rows: 30 }),
    ] {
        let mut scene = Scene::new();
        let open = scene.open(1);
        scene.hears(open);
        scene.hears(frame);
        assert_eq!(scene.looks(25), [closed(1, TerminalEnd::Protocol)]);
    }
}

#[test]
fn rt_28_only_an_act_of_the_operator_keeps_it_open() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.hears(types(1, 0, false, b"\x1b[12;40R"));
    assert_eq!(scene.desk.shell(shell, |shell| shell.acts), 0);
    // *Keep open* has no bytes.
    scene.hears(types(1, 8, true, b""));
    scene.hears(types(1, 8, true, b"x"));
    assert_eq!(scene.desk.shell(shell, |shell| (shell.acts, shell.typed.clone())), (2, b"\x1b[12;40Rx".to_vec()));
}

#[test]
fn rt_13_the_lease_is_looked_at_with_each_frame_and_each_time() {
    // A frame that waited in the socket while the machine slept.
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.now += 30_000;
    let late = scene.lease(1, 0, 0);
    scene.hears(late);
    scene.hears(types(1, 0, true, b"del *\r"));
    assert_eq!(scene.desk.shell(shell, |shell| shell.typed.clone()), b"");
    assert_eq!(scene.looks(0), [closed(1, TerminalEnd::LeaseExpired)]);

    // One millisecond earlier it still stands, and a renewal moves the end that the shell's own thread knows (`RT-53`).
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    assert_eq!(scene.desk.shell(shell, |shell| shell.limits.lease_until_ms), 31_000);
    scene.now += 29_999;
    let lease = scene.lease(1, 0, 0);
    scene.hears(lease);
    assert_eq!(scene.looks(0), []);
    assert_eq!(scene.desk.shell(shell, |shell| shell.limits.lease_until_ms), scene.now + 30_000);
    // Never more than a minute ahead, whatever the server says.
    let far = TerminalLeaseFrame {
        terminal_id: test_id(1),
        lease_until_ms: scene.server() + 3_600_000,
        output_received: 0,
        frames_received: 0,
    };
    scene.hears(ServerFrame::TerminalLease(far));
    scene.looks(0);
    assert_eq!(scene.desk.shell(shell, |shell| shell.limits.lease_until_ms), scene.now + 60_000);
    // Without an estimate there is no lease.
    scene.estimator.invalidate_uncertain();
    assert_eq!(scene.looks(25), [closed(1, TerminalEnd::LeaseExpired)]);
}

#[test]
fn rt_23_output_stops_at_the_window_and_goes_on_with_a_confirmation() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 200_000]);
    let sent = outputs(&scene.looks(0));
    assert_eq!(sent.iter().map(|out| out.2).sum::<usize>(), 65_536);
    assert!(sent.iter().all(|out| out.2 == 16_384));
    assert_eq!(sent.iter().map(|out| out.1).collect::<Vec<_>>(), [0, 16_384, 32_768, 49_152]);
    assert_eq!(scene.looks(1_000), [], "the window is full");
    let lease = scene.lease(1, 16_384, 4);
    scene.hears(lease);
    assert_eq!(outputs(&scene.looks(25)), [(test_id(1), 65_536, 16_384, 0)]);
}

/// `RT-21`, item 1: eight frames that nobody confirmed, ten a second with sixteen at once, and turns.
#[test]
fn rt_21_two_terminals_share_what_the_connection_leaves_them() {
    let mut scene = Scene::new();
    let (one, two) = (scene.runs(1), scene.runs(2));
    let print = |scene: &Scene| {
        for shell in [one, two] {
            scene.desk.shell(shell, |shell| shell.printed.extend(b"x"));
        }
    };
    print(&scene);
    let first = outputs(&scene.looks(0));
    assert_eq!(first.iter().map(|out| out.0.clone()).collect::<Vec<_>>(), [test_id(1), test_id(2)]);
    // Seven more each, and then neither says anything, however long nobody confirms.
    let mut frames = 0;
    for _ in 0..400 {
        print(&scene);
        frames += outputs(&scene.looks(25)).len();
    }
    assert_eq!(frames, 14);
    // Everything is confirmed each time from here on. The burst is full again after the ten seconds.
    let (mut sent, mut order) = ([(8_u64, 8_u64); 2], Vec::new());
    for look in 0..200 {
        print(&scene);
        for out in outputs(&scene.looks(25)) {
            let which = usize::from(out.0 == test_id(2));
            sent[which] = (out.1 + out.2 as u64, sent[which].1 + 1);
            order.push((look, which));
        }
        for (which, id) in [(0, 1), (1, 2)] {
            let lease = scene.lease(id, sent[which].0, sent[which].1);
            scene.hears(lease);
        }
    }
    // Five seconds: 16 at once and 50 after that.
    assert!((64..=66).contains(&order.len()), "{}", order.len());
    let of_one = order.iter().filter(|(_, which)| *which == 0).count();
    assert!((32..=34).contains(&of_one), "they take turns: {of_one}");
}

#[test]
fn rt_21_heartbeats_and_results_always_find_room() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    // Forty other frames went out in this moment, so 24 are left and none of them is the terminal's.
    scene.seq += 40;
    scene.desk.shell(shell, |shell| shell.printed = b"x".to_vec());
    assert_eq!(scene.looks(0), []);
    assert_eq!(outputs(&scene.looks(100)).len(), 1, "two more are there after a tenth of a second");

    // What the connection allows is obeyed: one frame a second, and small ones.
    let mut scene = Scene::new();
    (scene.limits.frames_per_second_to_server, scene.limits.frame_bytes_to_server) = (1, 8_192);
    let shell = scene.runs(1);
    scene.seq += 39;
    scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 20_000]);
    assert_eq!(scene.looks(999), []);
    let sent = outputs(&scene.looks(1));
    assert_eq!(sent.iter().map(|out| out.2).collect::<Vec<_>>(), [5_760]);

    // A terminal that is opened after a day of heartbeats finds the count as the server has it.
    let mut scene = Scene::new();
    for _ in 0..1_440 {
        scene.seq += 5;
        scene.looks(60_000);
    }
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = b"x".to_vec());
    assert_eq!(outputs(&scene.looks(0)).len(), 1);
}

#[test]
fn rt_55_a_confirmation_goes_with_output_or_a_little_later_alone() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.hears(types(1, 0, true, b"dir\r"));
    assert_eq!(scene.looks(0), [], "the echo is about to come");
    scene.desk.shell(shell, |shell| shell.printed = b"dir\r\n".to_vec());
    assert_eq!(outputs(&scene.looks(25)), [(test_id(1), 0, 5, 4)]);
    // Nothing is printed for a password.
    scene.hears(types(1, 4, true, b"secret\r"));
    assert_eq!(scene.looks(0), []);
    assert_eq!(scene.looks(99), []);
    assert_eq!(outputs(&scene.looks(1)), [(test_id(1), 5, 0, 11)]);
    // A paste is confirmed at once, so that the next piece can come.
    scene.hears(types(1, 11, true, &[b'a'; 4_096]));
    assert_eq!(outputs(&scene.looks(0)), [(test_id(1), 5, 0, 4_107)]);
    // What the pseudo-terminal has not taken is not confirmed (`RT-22`).
    scene.desk.shell(shell, |shell| shell.takes = false);
    scene.hears(types(1, 4_107, true, &[b'a'; 4_096]));
    assert_eq!(scene.looks(1_000), []);
}

#[test]
fn rt_34_the_last_output_comes_before_the_end_and_not_for_ever() {
    // It fits.
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = b"bye".to_vec());
    scene.desk.ends(shell, TerminalEnd::Exited, Some(3));
    let said = scene.looks(25);
    assert_eq!(outputs(&said), [(test_id(1), 0, 3, 0)]);
    let AgentFrame::TerminalClosed(end) = &said[1] else { panic!("{said:?}") };
    assert_eq!((end.reason, end.exit_code, end.output_dropped), (TerminalEnd::Exited, Some(3), false));
    assert_eq!(said.len(), 2, "PR-199: the last frame about it");

    // The browser confirms nothing. After five seconds the rest is given up.
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 65_537]);
    scene.desk.ends(shell, TerminalEnd::Exited, Some(0));
    assert_eq!(outputs(&scene.looks(25)).len(), 4);
    assert_eq!(scene.looks(4_999), []);
    let said = scene.looks(1);
    let [AgentFrame::TerminalClosed(end)] = &said[..] else { panic!("{said:?}") };
    assert_eq!((end.reason, end.output_dropped), (TerminalEnd::Exited, true));

    // The server wants no more of it, and is told at once why it had ended.
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 65_537]);
    scene.desk.ends(shell, TerminalEnd::Exited, Some(0));
    scene.looks(25);
    scene.hears(ServerFrame::TerminalClose(TerminalRef { terminal_id: test_id(1) }));
    let said = scene.looks(25);
    let [AgentFrame::TerminalClosed(end)] = &said[..] else { panic!("{said:?}") };
    assert_eq!((end.reason, end.output_dropped), (TerminalEnd::Exited, true));
}

#[test]
fn pr_199_what_ends_before_it_was_opened_is_closed_and_a_short_life_is_told_whole() {
    let mut scene = Scene::new();
    let open = scene.open(1);
    scene.hears(open);
    scene.hears(ServerFrame::TerminalClose(TerminalRef { terminal_id: test_id(1) }));
    assert_eq!(scene.looks(25), [closed(1, TerminalEnd::Closed)]);
    // The shell ran and exited between two looks.
    let open = scene.open(2);
    scene.hears(open);
    scene.desk.shell(2, |shell| shell.printed = b"not found".to_vec());
    scene.desk.ends(2, TerminalEnd::Exited, Some(1));
    let said = scene.looks(25);
    let names: Vec<_> = said.iter().map(AgentFrame::type_name).collect();
    assert_eq!(names, ["terminal.opened", "terminal.output", "terminal.closed"]);
    assert!(matches!(&said[2], AgentFrame::TerminalClosed(end) if end.exit_code == Some(1) && !end.output_dropped));
}

/// RT-54: a program's last words go nowhere once the lease is over or signed-script mode began.
#[test]
fn rt_54_the_last_output_needs_a_lease_and_a_pc_outside_signed_mode() {
    for signed_mode in [false, true] {
        let mut scene = Scene::new();
        let shell = scene.runs(1);
        scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 20_000]);
        scene.desk.ends(shell, TerminalEnd::Exited, Some(0));
        scene.signed_mode = signed_mode;
        let said = scene.looks(if signed_mode { 0 } else { 30_000 });
        let [AgentFrame::TerminalClosed(end)] = &said[..] else { panic!("{said:?}") };
        assert_eq!((end.reason, end.output_dropped), (TerminalEnd::Exited, true));
    }
}

/// RT-54: a call of Windows that never returns holds up neither an uninstall nor an update.
#[test]
fn rt_54_a_start_that_never_returns_is_given_up_once_it_was_told_to_end() {
    let mut scene = Scene::new();
    let open = scene.open(1);
    scene.hears(open);
    scene.desk.shell(1, |shell| shell.ends = false);
    assert_eq!(scene.looks(20_000), [], "nobody told it to end");
    scene.hears(ServerFrame::TerminalClose(TerminalRef { terminal_id: test_id(1) }));
    assert_eq!(scene.looks(25), []);
    assert_eq!(scene.looks(5_999), []);
    assert!(scene.engine.is_open());
    let said = scene.looks(1);
    let [AgentFrame::TerminalClosed(end)] = &said[..] else { panic!("{said:?}") };
    assert_eq!((end.reason, end.tree_ended), (TerminalEnd::Closed, false));
    assert!(!scene.engine.is_open());
}

#[test]
fn rt_12_a_teardown_that_takes_long_is_waited_for_and_says_nothing_meanwhile() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.ends = false);
    scene.hears(ServerFrame::TerminalClose(TerminalRef { terminal_id: test_id(1) }));
    scene.desk.shell(shell, |shell| shell.printed = b"not any more".to_vec());
    assert_eq!(scene.looks(2_000), []);
    assert!(scene.engine.is_open(), "RT-38: it still counts");
    assert_eq!(scene.engine.next_wake_mono_ms(500), Some(525));
    scene.desk.shell(shell, |shell| shell.printed.clear());
    scene.desk.ends(shell, TerminalEnd::Closed, None);
    assert_eq!(scene.looks(25), [closed(1, TerminalEnd::Closed)]);
    assert_eq!(scene.engine.next_wake_mono_ms(500), None, "TM-41: nothing wakes the loop any more");
}

// ---------------------------------------------------------------------------------------------------------
// In the agent's loop
// ---------------------------------------------------------------------------------------------------------

/// A server that answers what the agent says.
struct Server {
    clock: Arc<SimulatedClock>,
    sent: Arc<Mutex<Vec<AgentFrame>>>,
    seq: u64,
    /// Gives the next frame, a tick of this many milliseconds, or the end of the connection.
    says: Script,
    waits: Arc<Mutex<Vec<Duration>>>,
}

type Script = Box<dyn FnMut(&[AgentFrame], u64) -> Says + Send>;

enum Says {
    Frame(ServerFrame),
    Nothing(u64),
    Closed(u16),
}

impl fmt::Debug for Server {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Server")
    }
}

impl ChannelSession for Server {
    fn send_text(&mut self, text: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        let framed = decode_agent_frame(text, &EffectiveLimits::BUILT_IN).expect("a frame");
        self.sent.lock().expect("sent").push(framed.frame);
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration, _rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        self.waits.lock().expect("waits").push(timeout);
        let sent = self.sent.lock().expect("sent").clone();
        Ok(match (self.says)(&sent, self.seq) {
            Says::Frame(frame) => {
                self.seq += 1;
                ChannelEvent::Text(encode_server_frame(self.seq, None, frame))
            }
            Says::Nothing(ms) => {
                self.clock.advance_mono_ms(ms);
                ChannelEvent::Timeout
            }
            Says::Closed(code) => ChannelEvent::Closed { code: Some(code), reason: String::new() },
        })
    }

    fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }

    fn send_ping(&mut self, _payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }
}

struct Pc {
    desk: Desk,
    driver: SimulatedDriver,
    agent: AgentLoop,
    sent: Arc<Mutex<Vec<AgentFrame>>>,
    waits: Arc<Mutex<Vec<Duration>>>,
}

impl Pc {
    fn new() -> Self {
        let (desk, mut driver) = (Desk::default(), SimulatedDriver::new(5));
        driver.terminals = Some(Box::new(desk.clone()));
        seed_enrolled_driver(&driver, &test_id(0x31));
        let config = AgentLoopConfig::new("agent.example.test", Version::new(0, 1, 0));
        let agent = AgentLoop::open(config, &driver).expect("an agent");
        Self { desk, driver, agent, sent: Arc::default(), waits: Arc::default() }
    }

    fn connects(
        &mut self,
        features: &[&str],
        says: impl FnMut(&[AgentFrame], u64) -> Says + Send + 'static,
    ) -> LoopStep {
        self.sent.lock().expect("sent").clear();
        let mut transport = SimulatedTransport::new(Arc::clone(&self.driver.clock));
        let server = Server {
            clock: Arc::clone(&self.driver.clock),
            sent: Arc::clone(&self.sent),
            seq: 0,
            says: Box::new(says),
            waits: Arc::clone(&self.waits),
        };
        let welcome = make_welcome(SERVER, features.iter().map(|name| (*name).to_owned()).collect());
        transport.push_custom_session(welcome, Box::new(server));
        self.agent.step(&mut self.driver, &mut transport)
    }

    fn terminal_frames(&self) -> Vec<&'static str> {
        let sent = self.sent.lock().expect("sent");
        sent.iter().map(AgentFrame::type_name).filter(|name| name.starts_with("terminal.")).collect()
    }
}

fn opens(id: u8) -> ServerFrame {
    ServerFrame::TerminalOpen(TerminalOpen {
        terminal_id: test_id(id),
        shell: TerminalShell::Cmd,
        cols: 80,
        rows: 25,
        lease_until_ms: SERVER + 30_000,
        idle_s: 900,
        life_s: 14_400,
    })
}

#[test]
fn rt_30_the_loop_looks_every_25_milliseconds_only_while_a_terminal_is_open() {
    let mut pc = Pc::new();
    let desk = pc.desk.clone();
    let mut turn = 0;
    pc.connects(&[TERMINAL_FEATURE], move |_, _| {
        turn += 1;
        match turn {
            1..=5 => Says::Nothing(10),
            6 => Says::Frame(opens(1)),
            7 => {
                desk.shell(1, |shell| shell.status = TerminalStatus::Running);
                Says::Nothing(10)
            }
            8..=12 => Says::Nothing(10),
            13 => Says::Frame(ServerFrame::TerminalClose(TerminalRef { terminal_id: test_id(1) })),
            14..=18 => Says::Nothing(10),
            _ => Says::Closed(1001),
        }
    });
    let waits = pc.waits.lock().expect("waits").clone();
    let look = Duration::from_millis(LOOK_MS);
    assert!(waits[..5].iter().all(|wait| *wait > look), "{waits:?}");
    assert!(waits[7..13].iter().all(|wait| *wait <= look), "{waits:?}");
    assert!(waits[14..].iter().all(|wait| *wait > look), "{waits:?}");
    assert_eq!(pc.terminal_frames(), ["terminal.opened", "terminal.closed"]);
}

/// The first terminal of an agent, or one look at it.
fn drive(agent: &mut AgentLoop, driver: &mut SimulatedDriver, open: bool) {
    let mut estimator = ServerTimeEstimator::new();
    estimator.on_welcome(SERVER, 0, true).expect("an estimate");
    let (mut wire, mut seq) = (Wire::default(), 1);
    let mut ctx = TerminalSessionCtx {
        driver,
        session: &mut wire,
        limits: &EffectiveLimits::BUILT_IN,
        send_seq: &mut seq,
        time_estimator: &estimator,
    };
    let leave = agent.trust().terminal_leave();
    let terminals = agent.terminals_mut();
    if open {
        let framed = Framed { seq: 1, re: None, frame: opens(1) };
        terminals.on_frame(&mut ctx, OpeningFacts::default(), leave, framed, 0).expect("sent");
    } else {
        terminals.on_session_tick(&mut ctx, false, 25).expect("sent");
    }
}

/// The agent's own update waits for a terminal (`UP-13`), and so does an install of Windows updates (`WU-39`).
#[test]
fn rt_38_updates_wait_until_a_terminal_is_over() {
    let (desk, mut pc) = (Desk::default(), willing());
    pc.machine.0.lock().expect("machine").search = Some(found(2, &[], vec![downloaded(2)]));
    pc.driver.terminals = Some(Box::new(desk.clone()));
    // `NOW_MS` is 00:40 UTC; opening the window at 00:41 keeps step 1 scan-only and opens once the terminal is live.
    let later = MaintenanceWindow::new(Weekday::ALL.iter().copied(), 41, 60).expect("window");
    cache_enforcing_policy_windows(&mut pc.driver, 1, vec![later]);
    let mut config = AgentLoopConfig::new("agent.example", Version::new(0, 1, 0));
    config.patch.start_spread_ms = 0;
    pc.agent = AgentLoop::open(config, &pc.driver).expect("open agent");
    pc.connect(&[PATCH_FEATURE], vec![wait(1_000); 8]);
    assert!(!pc.agent.is_at_work(&mut pc.driver));
    drive(&mut pc.agent, &mut pc.driver, true);
    assert!(pc.agent.is_at_work(&mut pc.driver) && pc.agent.what_runs().is_at_work);
    pc.driver.clock.advance_both_ms(MINUTE);
    let machine = pc.machine.clone();
    let begins = |agent: &mut AgentLoop, driver: &mut SimulatedDriver| {
        for _ in 0..8 {
            driver.clock.advance_both_ms(1_000);
            agent.tick_patch(driver);
        }
        !machine.0.lock().expect("machine").orders.is_empty()
    };
    assert!(!begins(&mut pc.agent, &mut pc.driver));
    desk.ends(1, TerminalEnd::Exited, None);
    drive(&mut pc.agent, &mut pc.driver, false);
    assert!(!pc.agent.is_at_work(&mut pc.driver));
    assert!(begins(&mut pc.agent, &mut pc.driver));
}

#[test]
fn rt_4_the_signed_mode_refuses_a_terminal_and_ends_one_that_is_open() {
    let mut scene = Scene::new();
    let shell = scene.runs(1);
    scene.desk.shell(shell, |shell| shell.printed = b"x".to_vec());
    scene.signed_mode = true;
    assert_eq!(scene.looks(25), [closed(1, TerminalEnd::Closed)]);

    // In the agent's loop, by the machine's own administrator.
    let mut pc = Pc::new();
    let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]).public_key();
    pc.driver.trust_requests.push_back(LocalTrustRequest {
        request_id: test_id(0x73),
        action: LocalTrustAction::Join(TrustAnchor::new(test_id(0x74), root, 1).expect("an anchor")),
        clock_confirmed: true,
    });
    pc.connects(&[TERMINAL_FEATURE], |_, seq| if seq == 0 { Says::Frame(opens(1)) } else { Says::Closed(1001) });
    let sent = pc.sent.lock().expect("sent").clone();
    assert!(sent.contains(&refused(1, TerminalRefusal::SignedMode)), "{sent:?}");
    assert_eq!(pc.desk.room().next, 0);
}

#[test]
fn rt_35_the_end_of_the_connection_ends_the_terminal_whatever_ended_it() {
    for code in [1000, 1001, 1012, 4403, 4409, 4429] {
        let mut pc = Pc::new();
        let mut turn = 0;
        pc.connects(&[TERMINAL_FEATURE], move |_, _| {
            turn += 1;
            if turn == 1 { Says::Frame(opens(1)) } else { Says::Closed(code) }
        });
        assert_eq!(
            pc.desk.shell(1, |shell| (shell.why, shell.is_forgotten)),
            (Some(TerminalEnd::Closed), true),
            "{code}"
        );
        // Nothing of it on the next one.
        pc.connects(&[TERMINAL_FEATURE], |_, seq| {
            if seq == 0 { Says::Frame(types(1, 0, true, b"late")) } else { Says::Closed(1001) }
        });
        assert_eq!(pc.terminal_frames(), Vec::<&str>::new());
        assert_eq!(pc.desk.shell(1, |shell| shell.typed.len()), 0);
    }
}

#[test]
fn rt_46_without_the_feature_on_both_sides_nothing_is_opened() {
    let mut pc = Pc::new();
    pc.connects(&[], |_, seq| if seq == 0 { Says::Frame(opens(1)) } else { Says::Closed(1001) });
    let sent = pc.sent.lock().expect("sent").clone();
    assert!(sent.iter().any(|frame| matches!(frame, AgentFrame::Error(error) if error.code == "not_allowed")));
    assert_eq!(pc.desk.room().next, 0);
}

#[test]
fn rt_36_a_stopping_agent_says_so_before_it_closes() {
    let mut pc = Pc::new();
    let (desk, stop) = (pc.desk.clone(), Arc::clone(&pc.driver.shutdown_requested));
    let mut turn = 0;
    let step = pc.connects(&[TERMINAL_FEATURE], move |_, _| {
        turn += 1;
        if turn == 1 {
            return Says::Frame(opens(1));
        }
        desk.shell(1, |shell| shell.status = TerminalStatus::Running);
        if turn > 3 {
            stop.store(true, std::sync::atomic::Ordering::SeqCst);
        }
        Says::Nothing(25)
    });
    assert_eq!(step, LoopStep::Shutdown);
    assert_eq!(pc.terminal_frames(), ["terminal.opened", "terminal.closed"]);
    assert_eq!(pc.desk.shell(1, |shell| shell.why), Some(TerminalEnd::Stopping));
}

/// RT-36: a shell that does not end holds the stop up for a second and no longer.
#[test]
fn rt_36_a_stop_waits_a_second_for_the_goodbye() {
    let mut pc = Pc::new();
    let (desk, stop) = (pc.desk.clone(), Arc::clone(&pc.driver.shutdown_requested));
    let mut turn = 0;
    let step = pc.connects(&[TERMINAL_FEATURE], move |_, _| {
        turn += 1;
        if turn == 1 {
            return Says::Frame(opens(1));
        }
        desk.shell(1, |shell| (shell.status, shell.ends) = (TerminalStatus::Running, false));
        if turn == 2 {
            return Says::Nothing(25);
        }
        // An opening that comes with the stop is refused (`RT-15`).
        stop.store(true, std::sync::atomic::Ordering::SeqCst);
        Says::Frame(opens(2))
    });
    assert_eq!(step, LoopStep::Shutdown);
    let sent = pc.sent.lock().expect("sent").clone();
    assert!(sent.contains(&refused(2, TerminalRefusal::Stopping)), "{sent:?}");
    assert_eq!(pc.terminal_frames(), ["terminal.opened", "terminal.refused"]);
}

/// RT-38: an update that is being installed keeps the machine to itself.
#[test]
fn rt_38_no_terminal_opens_while_an_update_is_installed() {
    let (desk, mut pc) = (Desk::default(), willing());
    pc.driver.terminals = Some(Box::new(desk.clone()));
    enforce_updates(&mut pc);
    pc.machine.0.lock().expect("machine").work_hangs = true;
    let ServerFrame::TerminalOpen(mut open) = opens(1) else { unreachable!() };
    open.lease_until_ms = NOW_MS + pc.driver.clock.now_ms() + 30_000;
    let mut script = vec![wait(1_000); 8];
    script.push(ScriptedRecv::Text(encode_server_frame(1, None, ServerFrame::TerminalOpen(open))));
    let sent = pc.connect(&[PATCH_FEATURE, TERMINAL_FEATURE], script);
    assert!(pc.agent.patch_engine().holds_machine());
    assert!(sent.iter().any(|framed| framed.frame == refused(1, TerminalRefusal::MachineBusy)), "{sent:?}");
    assert_eq!(desk.room().next, 0);
}

#[test]
fn rt_38_an_uninstall_ends_a_terminal_and_waits_only_until_it_is_over() {
    let mut pc = Pc::new();
    let desk = pc.desk.clone();
    let mut turn = 0;
    pc.connects(&[TERMINAL_FEATURE, UNINSTALL_FEATURE, SIGNED_MODE_FEATURE], move |_, _| {
        turn += 1;
        match turn {
            1 => Says::Frame(opens(1)),
            2 => {
                desk.shell(1, |shell| (shell.status, shell.ends) = (TerminalStatus::Running, false));
                Says::Nothing(25)
            }
            3 => {
                let uninstall = AgentUninstall { request_id: test_id(0x55), requested_at_ms: SERVER, statement: None };
                Says::Frame(ServerFrame::AgentUninstall(uninstall))
            }
            // No other one is opened from here on (`RT-15`).
            4 => Says::Frame(opens(2)),
            5 => {
                assert_eq!(desk.shell(1, |shell| shell.why), Some(TerminalEnd::Stopping), "it was told to");
                desk.ends(1, TerminalEnd::Stopping, None);
                Says::Nothing(25)
            }
            6..=8 => Says::Nothing(25),
            _ => Says::Closed(1001),
        }
    });
    assert_eq!(pc.desk.shell(1, |shell| shell.why), Some(TerminalEnd::Stopping));
    let sent = pc.sent.lock().expect("sent").clone();
    let place = |name: &str| sent.iter().position(|frame| frame.type_name() == name);
    assert!(sent.contains(&refused(2, TerminalRefusal::Stopping)));
    assert!(
        place("terminal.closed").is_some() && place("terminal.closed") < place("agent.uninstall_report"),
        "{sent:?}"
    );
}

#[test]
fn f440_rt_34_4_rt_54_last_output_stopped_at_and_after_five_second_cutoff() {
    // At t == 4_999 ms after first seeing the end, restored window room still delivers remaining output.
    {
        let mut scene = Scene::new();
        let shell = scene.runs(1);
        scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 65_537]);
        scene.desk.ends(shell, TerminalEnd::Exited, Some(7));
        assert_eq!(outputs(&scene.looks(25)).len(), 4);
        scene.now += 4_999;
        scene.driver.clock.advance_mono_ms(4_999);
        let lease = scene.lease(1, 65_536, 4);
        scene.hears(lease);
        let said = scene.looks(0);
        assert_eq!(outputs(&said), [(test_id(1), 65_536, 1, 0)]);
        let AgentFrame::TerminalClosed(end) = &said[1] else { panic!("{said:?}") };
        assert_eq!(
            (end.reason, end.exit_code, end.tree_ended, end.output_dropped),
            (TerminalEnd::Exited, Some(7), true, false)
        );
    }

    // At t == 5_000 ms and t == 5_001 ms, restored window room must NOT send remaining output;
    // output is dropped and `TerminalClosed` preserves `exit_code` and `tree_ended` with `output_dropped: true`.
    for elapsed_ms in [5_000_u64, 5_001_u64] {
        let mut scene = Scene::new();
        let shell = scene.runs(1);
        scene.desk.shell(shell, |shell| shell.printed = vec![b'x'; 65_537]);
        scene.desk.ends(shell, TerminalEnd::Exited, Some(7));
        assert_eq!(outputs(&scene.looks(25)).len(), 4);
        scene.now += elapsed_ms;
        scene.driver.clock.advance_mono_ms(elapsed_ms);
        let lease = scene.lease(1, 65_536, 4);
        scene.hears(lease);
        let said = scene.looks(0);
        assert!(outputs(&said).is_empty(), "elapsed_ms={elapsed_ms}: unexpected output {said:?}");
        let [AgentFrame::TerminalClosed(end)] = &said[..] else { panic!("elapsed_ms={elapsed_ms}: {said:?}") };
        assert_eq!(
            (end.reason, end.exit_code, end.tree_ended, end.output_dropped),
            (TerminalEnd::Exited, Some(7), true, true),
            "elapsed_ms={elapsed_ms}"
        );
    }
}

#[test]
fn f441_rt_54_pr_199_fast_exit_ending_to_ended_mid_tick_emits_opened_first() {
    // 1. Mid-tick Ending -> Ended(Exited) with no buffered output: must emit [TerminalOpened(re=open_seq), TerminalClosed].
    {
        let mut scene = Scene::new();
        let open = scene.open(1);
        assert_eq!(scene.hears(open), []);
        let open_seq = scene.asked;
        scene.desk.shell(1, |shell| {
            shell.status_queue.push_back(TerminalStatus::Ending);
            shell.status_queue.push_back(TerminalStatus::Ended(TerminalEnding {
                why: TerminalEnd::Exited,
                exit_code: Some(0),
                tree_ended: true,
                output_dropped: false,
            }));
        });
        let framed = scene.looks_framed(25);
        let summary: Vec<_> = framed.iter().map(|f| (f.frame.type_name(), f.re)).collect();
        assert_eq!(summary, [("terminal.opened", Some(open_seq)), ("terminal.closed", None)]);
        assert!(matches!(
            &framed[1].frame,
            AgentFrame::TerminalClosed(end)
                if end.reason == TerminalEnd::Exited && end.exit_code == Some(0) && end.tree_ended && !end.output_dropped
        ));
    }

    // 2. Mid-tick Ending -> Ended(Exited) with buffered output: [TerminalOpened, TerminalOutput, TerminalClosed].
    {
        let mut scene = Scene::new();
        let open = scene.open(2);
        assert_eq!(scene.hears(open), []);
        let open_seq = scene.asked;
        scene.desk.shell(1, |shell| {
            shell.printed = b"fast".to_vec();
            shell.status_queue.push_back(TerminalStatus::Ending);
            shell.status_queue.push_back(TerminalStatus::Ended(TerminalEnding {
                why: TerminalEnd::Exited,
                exit_code: Some(42),
                tree_ended: true,
                output_dropped: false,
            }));
        });
        let framed = scene.looks_framed(25);
        let summary: Vec<_> = framed.iter().map(|f| (f.frame.type_name(), f.re)).collect();
        assert_eq!(
            summary,
            [("terminal.opened", Some(open_seq)), ("terminal.output", None), ("terminal.closed", None)]
        );
        assert!(matches!(
            &framed[1].frame,
            AgentFrame::TerminalOutput(out) if out.data.0 == b"fast" && out.offset == 0
        ));
        assert!(matches!(
            &framed[2].frame,
            AgentFrame::TerminalClosed(end)
                if end.reason == TerminalEnd::Exited && end.exit_code == Some(42) && !end.output_dropped
        ));
    }

    // 3. Interrupted starts (why != Exited): still emit TerminalClosed alone with no TerminalOpened.
    for why in [TerminalEnd::Closed, TerminalEnd::LeaseExpired] {
        let mut scene = Scene::new();
        let open = scene.open(3);
        assert_eq!(scene.hears(open), []);
        scene.desk.shell(1, |shell| {
            shell.status_queue.push_back(TerminalStatus::Ending);
            shell.status_queue.push_back(TerminalStatus::Ended(TerminalEnding {
                why,
                exit_code: None,
                tree_ended: true,
                output_dropped: false,
            }));
        });
        let framed = scene.looks_framed(25);
        let summary: Vec<_> = framed.iter().map(|f| (f.frame.type_name(), f.re)).collect();
        assert_eq!(summary, [("terminal.closed", None)], "{why:?}");
    }

    // 4. Normal already-opened run transitioning Ending -> Ended(Exited) never duplicates TerminalOpened.
    {
        let mut scene = Scene::new();
        let shell = scene.runs(4);
        scene.desk.shell(shell, |shell| {
            shell.status_queue.push_back(TerminalStatus::Ending);
            shell.status_queue.push_back(TerminalStatus::Ended(TerminalEnding {
                why: TerminalEnd::Exited,
                exit_code: Some(0),
                tree_ended: true,
                output_dropped: false,
            }));
        });
        let framed = scene.looks_framed(25);
        let summary: Vec<_> = framed.iter().map(|f| (f.frame.type_name(), f.re)).collect();
        assert_eq!(summary, [("terminal.closed", None)]);
    }
}

#[test]
fn f442_rt_13_4_rt_53_accepted_lease_renewal_forwards_to_backend_immediately() {
    // 1. Accepted TerminalLease pushes renewed monotonic deadline to backend on receipt (before next tick),
    //    so a backend enforcing terminal.rs's no-revival rule stays alive past the original deadline.
    {
        let mut scene = Scene::new();
        let backend_clock = Arc::new(AtomicU64::new(scene.now));
        scene.desk.room().no_revival_clock = Some(Arc::clone(&backend_clock));

        // Open with lease expiring at monotonic t = 10_000 ms (server() + 9_000 ms at now = 1_000).
        let open = ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: test_id(1),
            shell: TerminalShell::Cmd,
            cols: 80,
            rows: 25,
            lease_until_ms: scene.server() + 9_000,
            idle_s: 900,
            life_s: 14_400,
        });
        assert_eq!(scene.hears(open), []);
        scene.desk.shell(1, |shell| shell.status = TerminalStatus::Running);
        assert_eq!(scene.looks(0), [AgentFrame::TerminalOpened(TerminalRef { terminal_id: test_id(1) })]);
        assert_eq!(scene.desk.shell(1, |shell| shell.limits.lease_until_ms), 10_000);

        // At t = 9_900 ms, receive valid renewal extending to monotonic t = 20_000 ms (without ticking yet).
        scene.now = 9_900;
        backend_clock.store(9_900, Ordering::SeqCst);
        let renew = ServerFrame::TerminalLease(TerminalLeaseFrame {
            terminal_id: test_id(1),
            lease_until_ms: SERVER + (20_000 - 1_000),
            output_received: 0,
            frames_received: 0,
        });
        assert_eq!(scene.hears(renew), []);

        // Advance past old deadline to t = 10_050 ms BEFORE calling on_session_tick.
        scene.now = 10_050;
        backend_clock.store(10_050, Ordering::SeqCst);
        assert_eq!(
            scene.desk.shell(1, |shell| shell.limits.lease_until_ms),
            20_000,
            "backend watcher deadline must be renewed on TerminalLease receipt before the old deadline passes"
        );
        assert_eq!(scene.looks(0), []);
        assert_eq!(scene.desk.shell(1, |shell| shell.limits.lease_until_ms), 20_000);
    }

    // 2. Negative control: lease arriving at exact equality (now == lease_until_ms) is rejected -> LeaseExpired,
    //    and never revives the backend deadline.
    {
        let mut scene = Scene::new();
        let backend_clock = Arc::new(AtomicU64::new(scene.now));
        scene.desk.room().no_revival_clock = Some(Arc::clone(&backend_clock));

        let open = ServerFrame::TerminalOpen(TerminalOpen {
            terminal_id: test_id(2),
            shell: TerminalShell::Cmd,
            cols: 80,
            rows: 25,
            lease_until_ms: scene.server() + 9_000,
            idle_s: 900,
            life_s: 14_400,
        });
        assert_eq!(scene.hears(open), []);
        scene.desk.shell(1, |shell| shell.status = TerminalStatus::Running);
        assert_eq!(scene.looks(0), [AgentFrame::TerminalOpened(TerminalRef { terminal_id: test_id(2) })]);

        scene.now = 10_000;
        backend_clock.store(10_000, Ordering::SeqCst);
        let late_renew = ServerFrame::TerminalLease(TerminalLeaseFrame {
            terminal_id: test_id(2),
            lease_until_ms: SERVER + (20_000 - 1_000),
            output_received: 0,
            frames_received: 0,
        });
        assert_eq!(scene.hears(late_renew), []);
        assert_eq!(scene.desk.shell(1, |shell| shell.limits.lease_until_ms), 10_000);
        assert_eq!(scene.desk.shell(1, |shell| shell.why), Some(TerminalEnd::LeaseExpired));
        assert_eq!(scene.looks(0), [closed(2, TerminalEnd::LeaseExpired)]);
    }
}
