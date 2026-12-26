//! The server's side of a terminal, on a clock of the test (`RT-8`, `RT-12` to `RT-14`, `RT-17`, `RT-19` to `RT-28`, `RT-48`,
//! `RT-56`). What it does on a real socket is in `terminal_channel.rs`.

use ownrmm_proto::channel::ErrorFrame;
use ownrmm_proto::terminal::TerminalRefused;

use super::*;

const WALL: u64 = 1_760_000_000_000;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn size(cols: u16) -> TerminalSize {
    TerminalSize::new(cols, 30).expect("a size")
}

/// A link and its clock. What is written gets the numbers 100, 101 and so on.
struct Desk {
    link: Arc<TerminalLink>,
    now: Moment,
    seq: u64,
}

impl Desk {
    fn new() -> Self {
        Self { link: TerminalLink::new(1_000), now: Moment { mono_ms: 1_000, wall_ms: WALL }, seq: 100 }
    }

    fn passes(&mut self, ms: u64) {
        self.now.mono_ms += ms;
        self.now.wall_ms += ms;
    }

    /// A judgement of this moment, in a session that lives long.
    fn judged(&self) -> Judged {
        Judged { at: self.now, session_ends_ms: self.now.wall_ms + 3_600_000 }
    }

    fn opening(&self, name: u8) -> Opening {
        Opening {
            terminal_id: id(name),
            shell: TerminalShell::Powershell,
            size: size(80),
            idle_s: 900,
            life_s: 14_400,
            judged: self.judged(),
            waits: false,
        }
    }

    fn put(&self, name: u8) -> Terminal {
        self.link.put(self.opening(name), self.now).expect("a place")
    }

    fn one(&mut self) -> Option<Write> {
        let write = self.link.next_write(self.now, self.seq);
        if matches!(write, Some(Write::Frame(_))) {
            self.seq += 1;
        }
        write
    }

    /// Everything that is written now.
    fn writes(&mut self) -> Vec<Write> {
        std::iter::from_fn(|| self.one()).collect()
    }

    fn frames(&mut self) -> Vec<ServerFrame> {
        let only_frames = |write| match write {
            Write::Frame(frame) => Some(frame),
            Write::Ping(_) => None,
        };
        self.writes().into_iter().filter_map(only_frames).collect()
    }

    fn hears(&self, re: Option<u64>, frame: AgentFrame) {
        self.link.on_frame(re, &frame, self.now);
    }

    /// A terminal whose shell runs, and which has told so.
    fn running(&mut self, name: u8) -> Terminal {
        let terminal = self.put(name);
        let seq = self.seq;
        assert!(matches!(self.frames()[..], [ServerFrame::TerminalOpen(_)]));
        self.hears(Some(seq), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(name) }));
        assert_eq!(terminal.news(0, self.now), Some(News::Opened));
        terminal
    }

    fn prints(&self, name: u8, offset: u64, data: &[u8], input_received: u64) {
        self.hears(
            None,
            AgentFrame::TerminalOutput(TerminalOutput {
                terminal_id: id(name),
                offset,
                data: Bytes(data.to_vec()),
                input_received,
            }),
        );
    }

    fn ends(&self, name: u8, reason: TerminalEnd, exit_code: Option<i64>) {
        self.hears(
            None,
            AgentFrame::TerminalClosed(TerminalClosed {
                terminal_id: id(name),
                reason,
                exit_code,
                tree_ended: true,
                output_dropped: false,
            }),
        );
    }

    /// Asks for the judgement that has to be due, and grants it.
    fn grants(&self, terminal: &Terminal) {
        assert_eq!(terminal.news(0, self.now), Some(News::Judge));
        terminal.allow(self.judged(), self.now);
    }
}

fn close(name: u8) -> Write {
    Write::Frame(ServerFrame::TerminalClose(TerminalRef { terminal_id: id(name) }))
}

fn why(terminal: &Terminal, now: Moment) -> Option<EndReason> {
    terminal.over(now).map(|over| over.why)
}

/// The input among these frames: offset, `active` and bytes.
fn typed(frames: &[ServerFrame]) -> Vec<(u64, bool, Vec<u8>)> {
    let read = |frame: &ServerFrame| match frame {
        ServerFrame::TerminalInput(input) => Some((input.offset, input.active, input.data.0.clone())),
        _ => None,
    };
    frames.iter().filter_map(read).collect()
}

fn leases(frames: &[ServerFrame]) -> Vec<(u64, u64, u64)> {
    let read = |frame: &ServerFrame| match frame {
        ServerFrame::TerminalLease(lease) => Some((lease.lease_until_ms, lease.output_received, lease.frames_received)),
        _ => None,
    };
    frames.iter().filter_map(read).collect()
}

#[test]
fn rt_14_an_opening_is_written_once_with_the_lease_of_its_judgement() {
    let mut desk = Desk::new();
    let terminal = desk.put(1);
    desk.passes(1_500);
    let frames = desk.frames();
    let [ServerFrame::TerminalOpen(open)] = &frames[..] else { panic!("{frames:?}") };
    assert_eq!((open.lease_until_ms, open.idle_s, open.life_s), (WALL + 30_000, 900, 14_400), "RT-13: the judgement's");
    // Nobody answers.
    desk.passes(9_999);
    assert!(desk.frames().iter().all(|frame| matches!(frame, ServerFrame::TerminalLease(_))));
    assert_eq!(why(&terminal, desk.now), None);
    desk.passes(1);
    assert_eq!(why(&terminal, desk.now), Some(EndReason::NoAnswer));
    assert_eq!(desk.writes(), [close(1)]);
    // The answer comes after all, and is told again that nobody wants it, also once the server has forgotten the terminal.
    desk.hears(Some(100), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(1) }));
    assert_eq!(desk.writes(), [close(1)]);
    // One that is about to be told is told once.
    let other = desk.put(2);
    let seq = desk.seq;
    desk.frames();
    other.end(desk.now);
    desk.hears(Some(seq), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(2) }));
    assert_eq!(desk.writes(), [close(2)]);
    drop((terminal, other));
    desk.passes(CLOSING_MS);
    desk.hears(Some(100), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(1) }));
    assert_eq!(desk.writes(), [close(1)]);
    assert!(desk.link.lock().held.is_empty());
}

#[test]
fn rt_8_an_opening_that_waits_is_judged_again_and_not_for_ever() {
    let mut desk = Desk::new();
    let terminal = desk.put(1);
    desk.passes(2_001);
    assert_eq!(desk.writes(), [], "the judgement is too old");
    desk.grants(&terminal);
    let frames = desk.frames();
    let [ServerFrame::TerminalOpen(open)] = &frames[..] else { panic!("{frames:?}") };
    assert_eq!(open.lease_until_ms, desk.now.wall_ms + 30_000);

    // The session's limit counts as well, at equality.
    let mut desk = Desk::new();
    let mut opening = desk.opening(1);
    opening.judged.session_ends_ms = WALL + 500;
    let terminal = desk.link.put(opening, desk.now).expect("a place");
    desk.passes(500);
    assert_eq!(desk.writes(), []);
    desk.passes(OPENING_MS - 501);
    assert_eq!(why(&terminal, desk.now), None);
    desk.passes(1);
    assert_eq!(why(&terminal, desk.now), Some(EndReason::ServerError));
    assert_eq!(desk.writes(), [], "RT-12: there is nothing to close");
    assert!(matches!(terminal.news(9, desk.now), Some(News::Over(_))));
    assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: None, output_dropped: false }));
    assert_eq!(terminal.news(9, desk.now), None);
}

#[test]
fn rt_8_nothing_is_typed_without_a_judgement_that_is_still_good() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    terminal.take_input(0, true, b"dir", desk.now).expect("taken");
    assert_eq!(desk.writes(), []);
    assert_eq!(terminal.news(0, desk.now), Some(News::Judge));
    assert_eq!(terminal.news(0, desk.now), None, "one at a time");
    // This came after the judgement began, and is not covered.
    terminal.take_input(3, true, b"\r", desk.now).expect("taken");
    terminal.allow(desk.judged(), desk.now);
    assert_eq!(typed(&desk.frames()), [(0, true, b"dir".to_vec())]);

    // The next one is allowed and waits behind a slow database for longer than two seconds.
    desk.passes(100);
    desk.grants(&terminal);
    desk.passes(2_001);
    assert_eq!(typed(&desk.frames()), []);
    desk.grants(&terminal);
    desk.passes(2_000);
    assert_eq!(typed(&desk.frames()), [(3, true, b"\r".to_vec())], "the offset was not used up");

    // The session reaches its limit while the frame waits.
    terminal.take_input(4, true, b"x", desk.now).expect("taken");
    assert_eq!(terminal.news(0, desk.now), Some(News::Judge));
    terminal.allow(Judged { at: desk.now, session_ends_ms: desk.now.wall_ms + 10 }, desk.now);
    desk.passes(10);
    assert_eq!(typed(&desk.frames()), []);
    // The wall clock was set back before the judgement.
    desk.passes(100);
    desk.grants(&terminal);
    desk.now.wall_ms -= 1_000;
    assert_eq!(typed(&desk.frames()), []);
    desk.now.wall_ms += 1_000;
    assert_eq!(typed(&desk.frames()), [], "it is void for good");
    // A judgement that did not happen allows nothing, and what waits is asked about again.
    desk.passes(100);
    assert_eq!(terminal.news(0, desk.now), Some(News::Judge));
    terminal.allow_nothing(desk.now);
    assert_eq!(typed(&desk.frames()), []);
    desk.passes(100);
    desk.grants(&terminal);
    assert_eq!(typed(&desk.frames()), [(4, true, b"x".to_vec())]);
}

/// RT-10, RT-12: from the mark on, nothing that was allowed is written and nothing that was printed is given out.
#[test]
fn rt_12_an_end_stops_what_was_allowed_and_what_was_printed() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    terminal.take_input(0, true, b"format c:\r", desk.now).expect("taken");
    terminal.resize(size(120), desk.now);
    desk.grants(&terminal);
    desk.prints(1, 0, b"secret", 0);
    terminal.end(desk.now);
    {
        let inner = desk.link.lock();
        let held = &inner.held[&id(1)];
        assert!(held.pieces.is_empty() && held.output.is_empty() && held.allowed.is_none(), "nothing of it is kept");
    }
    assert_eq!(desk.writes(), [close(1)]);
    let over = Over { why: EndReason::Told, exit_code: None, was_opened: true };
    assert_eq!(terminal.news(99, desk.now), Some(News::Over(over)));
    assert_eq!(terminal.news(99, desk.now), None, "it is closing");
    // Late frames of the agent do nothing, and the first reason stays.
    desk.prints(1, 6, b"more", 0);
    terminal.take_input(10, true, b"y", desk.now).expect("no error");
    assert_eq!(desk.writes(), []);
    desk.ends(1, TerminalEnd::Closed, None);
    assert_eq!(terminal.news(99, desk.now), Some(News::Gone { tree_ended: Some(true), output_dropped: true }));
    assert_eq!(why(&terminal, desk.now), Some(EndReason::Told));
}

#[test]
fn rt_12_a_terminal_that_is_closing_keeps_its_place_for_fifteen_seconds() {
    let mut desk = Desk::new();
    let (one, two) = (desk.running(1), desk.running(2));
    let busy = |desk: &Desk| desk.link.put(desk.opening(3), desk.now).err();
    assert_eq!(busy(&desk), Some(NotOpened::Busy));
    one.end(desk.now);
    assert_eq!(busy(&desk), Some(NotOpened::Busy));
    desk.passes(CLOSING_MS - 1);
    assert_eq!(busy(&desk), Some(NotOpened::Busy));
    desk.passes(1);
    assert_eq!(busy(&desk), None, "and dropping it has ended that one at once");
    two.end(desk.now);
    desk.ends(2, TerminalEnd::Closed, None);
    assert_eq!(busy(&desk), None, "`terminal.closed` gives the place back at once");
}

#[test]
fn rt_12_the_last_output_of_an_exit_is_delivered_and_an_end_stops_it() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    desk.prints(1, 0, b"goodbye", 0);
    desk.ends(1, TerminalEnd::Exited, Some(3));
    let over = Over { why: EndReason::Exited, exit_code: Some(3), was_opened: true };
    assert_eq!(terminal.over(desk.now), Some(over), "it is known at once");
    assert_eq!(terminal.news(4, desk.now), Some(News::Output(Bytes(b"good".to_vec()))));
    assert_eq!(terminal.news(0, desk.now), None, "the browser has no room");
    // A frame that comes after the last one changes nothing.
    desk.prints(1, 7, b"more", 0);
    desk.passes(LAST_OUTPUT_MS - 1);
    assert_eq!(terminal.news(9, desk.now), Some(News::Output(Bytes(b"bye".to_vec()))));
    assert_eq!(terminal.news(9, desk.now), Some(News::Over(over)));
    assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: Some(true), output_dropped: false }));
    assert_eq!(desk.writes(), [], "there is nothing to close");

    for is_told in [false, true] {
        let mut desk = Desk::new();
        let terminal = desk.running(1);
        desk.prints(1, 0, b"goodbye", 0);
        desk.ends(1, TerminalEnd::Exited, None);
        if is_told {
            terminal.end(desk.now)
        } else {
            desk.passes(LAST_OUTPUT_MS)
        }
        assert!(matches!(terminal.news(9, desk.now), Some(News::Over(Over { why: EndReason::Exited, .. }))));
        assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: Some(true), output_dropped: true }));
    }
}

#[test]
fn rt_17_a_connection_that_is_over_takes_its_terminals_with_it_and_takes_no_new_one() {
    let mut desk = Desk::new();
    let (one, two) = (desk.running(1), desk.put(2));
    two.end(desk.now);
    one.take_input(0, true, b"x", desk.now).expect("taken");
    desk.grants(&one);
    desk.link.lose();
    assert_eq!(desk.writes(), []);
    assert_eq!(why(&one, desk.now), Some(EndReason::AgentLost));
    assert!(matches!(one.news(9, desk.now), Some(News::Over(_))));
    assert!(matches!(one.news(9, desk.now), Some(News::Gone { tree_ended: None, .. })), "at once");
    assert_eq!(why(&two, desk.now), Some(EndReason::Told), "a reason that was there first stays");
    assert_eq!(desk.link.put(desk.opening(3), desk.now).err(), Some(NotOpened::Offline));
    desk.hears(None, AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(9) }));
    assert_eq!(desk.writes(), []);

    // The last output of a shell that had exited is here already, and still goes to the browser (RT-12).
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    desk.prints(1, 0, b"bye", 0);
    desk.ends(1, TerminalEnd::Exited, Some(0));
    desk.link.lose();
    assert_eq!(terminal.news(9, desk.now), Some(News::Output(Bytes(b"bye".to_vec()))));
    assert!(matches!(terminal.news(9, desk.now), Some(News::Over(Over { why: EndReason::Exited, .. }))));
    assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: Some(true), output_dropped: false }));

    // Not after a revocation (RT-10).
    let mut desk = Desk::new();
    let (terminal, open) = (desk.running(1), desk.running(2));
    desk.prints(1, 0, b"bye", 0);
    desk.ends(1, TerminalEnd::Exited, Some(0));
    desk.link.revoke();
    assert!(matches!(terminal.news(9, desk.now), Some(News::Over(Over { why: EndReason::Exited, .. }))));
    assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: Some(true), output_dropped: true }));
    assert_eq!(why(&open, desk.now), Some(EndReason::AgentLost));
    assert_eq!(desk.link.put(desk.opening(3), desk.now).err(), Some(NotOpened::Offline));
}

/// An agent that names terminals nobody opened, or never answers a ping, makes nothing grow.
#[test]
fn rt_56_what_an_agent_invents_takes_no_room() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    for name in 10..100 {
        desk.hears(Some(1), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(name) }));
    }
    assert_eq!(desk.writes().len(), LATE_CLOSES);
    for _ in 0..100 {
        desk.passes(10_000);
        desk.link.note_read(desk.now.mono_ms);
        terminal.renew(desk.judged(), desk.now);
        desk.writes();
    }
    assert!(desk.link.lock().pings.len() <= PINGS_KEPT);
}

/// RT-34, item 4, and RT-39, item 4: what the agent says about its tree and its output goes on.
#[test]
fn rt_39_the_agents_word_about_the_tree_and_the_output_is_passed_on() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    desk.hears(
        None,
        AgentFrame::TerminalClosed(TerminalClosed {
            terminal_id: id(1),
            reason: TerminalEnd::Idle,
            exit_code: None,
            tree_ended: false,
            output_dropped: true,
        }),
    );
    assert!(matches!(terminal.news(9, desk.now), Some(News::Over(Over { why: EndReason::Idle, .. }))));
    assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: Some(false), output_dropped: true }));
}

#[test]
fn rt_17_an_agent_that_says_nothing_for_thirty_seconds_is_lost() {
    let mut desk = Desk::new();
    desk.passes(100_000);
    let terminal = desk.running(1);
    let mut pings = 0;
    for second in 1..30 {
        desk.passes(1_000);
        terminal.renew(desk.judged(), desk.now);
        pings += desk.writes().iter().filter(|write| matches!(write, Write::Ping(_))).count();
        assert_eq!(why(&terminal, desk.now), None, "{second}");
    }
    assert_eq!(pings, 2);
    desk.passes(1_000);
    assert_eq!(why(&terminal, desk.now), Some(EndReason::AgentLost));
    assert!(desk.writes().contains(&close(1)), "the connection itself goes on");

    // A pong is enough to stay.
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    for _ in 0..12 {
        desk.passes(10_000);
        terminal.renew(desk.judged(), desk.now);
        for write in desk.writes() {
            if let Write::Ping(payload) = write {
                desk.link.on_pong(&payload, desk.now.mono_ms);
            }
        }
    }
    assert_eq!(why(&terminal, desk.now), None);
}

#[test]
fn rt_13_the_lease_follows_the_judgements_and_a_failed_task_ends_the_terminal() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    let first = desk.now.wall_ms + 30_000;
    desk.passes(4_000);
    let old = desk.judged();
    desk.passes(1_000);
    terminal.renew(desk.judged(), desk.now);
    // A judgement that comes back late does not shorten it.
    terminal.renew(old, desk.now);
    let sent = leases(&desk.frames());
    assert_eq!(sent, [(first + 5_000, 0, 0)]);
    assert_eq!(leases(&desk.frames()), [], "there is nothing new to say");
    // Output is confirmed without a judgement, and the lease does not get longer by that.
    desk.passes(4_000);
    desk.prints(1, 0, b"x", 0);
    assert_eq!(leases(&desk.frames()), [(first + 5_000, 0, 1)]);
    desk.link.note_read(desk.now.mono_ms + 20_000);
    desk.passes(25_999);
    assert_eq!(why(&terminal, desk.now), None);
    desk.passes(1);
    assert_eq!(why(&terminal, desk.now), Some(EndReason::ServerError));
}

#[test]
fn rt_27_the_server_keeps_both_limits_of_time() {
    let mut desk = Desk::new();
    let mut opening = desk.opening(1);
    (opening.idle_s, opening.life_s) = (60, 100);
    let terminal = desk.link.put(opening, desk.now).expect("a place");
    desk.frames();
    desk.hears(Some(100), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(1) }));
    let mut offset = 0;
    let mut passes = |desk: &mut Desk, ms: u64, active: Option<bool>| {
        for _ in 0..ms / 1_000 {
            desk.passes(1_000);
            desk.link.note_read(desk.now.mono_ms);
            terminal.renew(desk.judged(), desk.now);
        }
        if let Some(active) = active {
            let data: &[u8] = if active { b"" } else { b"\x1b[0n" };
            terminal.take_input(offset, active, data, desk.now).expect("taken");
            offset += data.len() as u64;
        }
    };
    passes(&mut desk, 59_000, Some(true));
    // An answer is no act, and neither is a size (RT-28).
    passes(&mut desk, 30_000, Some(false));
    terminal.resize(size(90), desk.now);
    assert_eq!(why(&terminal, desk.now), None);
    passes(&mut desk, 11_000, None);
    assert_eq!(why(&terminal, desk.now), Some(EndReason::LifeOver));

    let mut desk = Desk::new();
    let mut opening = desk.opening(1);
    opening.idle_s = 60;
    let terminal = desk.link.put(opening, desk.now).expect("a place");
    desk.frames();
    for second in 1..=60 {
        desk.passes(1_000);
        desk.link.note_read(desk.now.mono_ms);
        if second == 1 {
            desk.hears(Some(100), AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(1) }));
        }
        assert_eq!(why(&terminal, desk.now), None, "{second}");
        terminal.renew(desk.judged(), desk.now);
        if second == 59 {
            terminal.take_input(0, false, b"\x1b[0n", desk.now).expect("taken");
            desk.passes(1_000);
            assert_eq!(why(&terminal, desk.now), Some(EndReason::Idle));
            break;
        }
    }
}

#[test]
fn rt_25_an_agent_that_breaks_a_rule_loses_the_terminal() {
    let output = |offset, len, input_received| {
        AgentFrame::TerminalOutput(TerminalOutput {
            terminal_id: id(1),
            offset,
            data: Bytes(vec![b'x'; len]),
            input_received,
        })
    };
    let opened = || AgentFrame::TerminalOpened(TerminalRef { terminal_id: id(1) });
    let refused = AgentFrame::TerminalRefused(TerminalRefused { terminal_id: id(1), reason: TerminalRefusal::Busy });
    let cases: [(&str, Vec<AgentFrame>); 7] = [
        ("a gap", vec![output(1, 1, 0)]),
        ("a repeat", vec![output(0, 1, 0), output(0, 1, 0)]),
        ("past the window", (0..5).map(|piece| output(piece * 16_384, 16_384, 0)).collect()),
        ("nine frames that nobody confirmed", (0..9).map(|_| output(0, 0, 0)).collect()),
        ("input that was never sent", vec![output(0, 0, 1)]),
        ("opened twice", vec![opened()]),
        ("refused after all", vec![refused.clone()]),
    ];
    for (what, frames) in cases {
        let mut desk = Desk::new();
        let terminal = desk.running(1);
        for frame in frames {
            assert_eq!(why(&terminal, desk.now), None, "{what}: the ones before are allowed");
            desk.hears(Some(100), frame);
        }
        assert_eq!(why(&terminal, desk.now), Some(EndReason::ProtocolError), "{what}");
        assert_eq!(desk.writes(), [close(1)], "{what}");
    }
    // Output before the shell runs, and an answer to something else.
    for (re, frame) in [(None, output(0, 1, 0)), (Some(99), opened()), (Some(99), refused)] {
        let mut desk = Desk::new();
        let terminal = desk.put(1);
        desk.frames();
        desk.hears(re, frame);
        assert_eq!(why(&terminal, desk.now), Some(EndReason::ProtocolError));
    }
}

#[test]
fn rt_25_a_browser_that_breaks_a_rule_is_told_so_and_nothing_is_taken() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    let now = desk.now;
    assert_eq!(terminal.take_input(1, true, b"a", now), Err(BrowserBroke), "a gap");
    assert_eq!(terminal.take_input(0, false, b"calc\r", now), Err(BrowserBroke), "RT-28: no answer");
    assert_eq!(terminal.take_input(0, true, &[b'a'; 16_385], now), Err(BrowserBroke));
    terminal.take_input(0, true, &[b'a'; 16_384], now).expect("a whole window");
    assert_eq!(terminal.take_input(16_384, true, b"a", now), Err(BrowserBroke));
    desk.prints(1, 0, b"12345", 0);
    assert_eq!(terminal.confirm_output(1, now), Err(BrowserBroke), "it was not given out yet");
    assert_eq!(terminal.news(0, now), Some(News::Judge));
    assert_eq!(terminal.news(9, now), Some(News::Output(Bytes(b"12345".to_vec()))));
    terminal.confirm_output(3, now).expect("confirmed");
    assert_eq!(terminal.confirm_output(2, now), Err(BrowserBroke));
    assert_eq!(terminal.confirm_output(6, now), Err(BrowserBroke));
    // Before the shell runs there is nothing to type into.
    let early = desk.put(2);
    assert_eq!(early.take_input(0, true, b"a", now), Err(BrowserBroke));
}

#[test]
fn rt_22_and_rt_23_the_numbers_go_on_to_the_other_side() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    terminal.take_input(0, true, &[b'a'; 16_384], desk.now).expect("a whole window");
    desk.grants(&terminal);
    assert_eq!(typed(&desk.frames()).iter().map(|input| input.0).collect::<Vec<_>>(), [0, 4_096, 8_192, 12_288]);
    desk.passes(1_000);
    desk.prints(1, 0, b"", 5_000);
    assert_eq!(terminal.news(0, desk.now), Some(News::InputTaken(5_000)));
    terminal.take_input(16_384, true, &[b'b'; 5_000], desk.now).expect("there is room again");
    assert_eq!(terminal.take_input(21_384, true, b"b", desk.now), Err(BrowserBroke));

    // The server confirms no output by itself: the browser does (RT-23).
    desk.prints(1, 0, &[b'x'; 10], 5_000);
    assert_eq!(leases(&desk.frames()).iter().map(|lease| (lease.1, lease.2)).collect::<Vec<_>>(), [(0, 2)]);
    desk.grants(&terminal);
    desk.frames();
    assert_eq!(terminal.news(99, desk.now), Some(News::Output(Bytes(vec![b'x'; 10]))));
    desk.passes(200);
    assert_eq!(leases(&desk.frames()), []);
    terminal.confirm_output(10, desk.now).expect("confirmed");
    assert_eq!(leases(&desk.frames()).iter().map(|lease| (lease.1, lease.2)).collect::<Vec<_>>(), [(10, 2)]);
}

#[test]
fn rt_24_only_the_latest_size_is_sent_and_before_the_input() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    terminal.take_input(0, true, b"a", desk.now).expect("taken");
    terminal.resize(size(100), desk.now);
    terminal.resize(size(110), desk.now);
    desk.grants(&terminal);
    let frames = desk.frames();
    assert!(matches!(&frames[0], ServerFrame::TerminalResize(resize) if resize.cols == 110), "{frames:?}");
    assert_eq!((frames.len(), typed(&frames).len()), (2, 1));
    // One that comes after the judgement replaces the covered one, and has to be judged itself.
    desk.passes(100);
    terminal.resize(size(120), desk.now);
    desk.grants(&terminal);
    terminal.resize(size(130), desk.now);
    assert_eq!(desk.frames(), []);
    desk.passes(100);
    assert_eq!(terminal.news(0, desk.now), Some(News::Judge));
    terminal.resize(size(140), desk.now);
    terminal.allow(desk.judged(), desk.now);
    assert_eq!(desk.frames(), [], "also while the judgement is under way");
    desk.passes(100);
    desk.grants(&terminal);
    assert!(matches!(&desk.frames()[..], [ServerFrame::TerminalResize(resize)] if resize.cols == 140));
}

#[test]
fn rt_21_one_judgement_covers_seven_pieces_ten_times_a_second() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    // Answers are looked at one by one, so they are never joined. Typed bytes are.
    let answer = b"\x1b[1;1R";
    let mut offset = 0;
    for _ in 0..9 {
        terminal.take_input(offset, false, answer, desk.now).expect("taken");
        offset += answer.len() as u64;
    }
    for byte in b"dir\r" {
        terminal.take_input(offset, true, &[*byte], desk.now).expect("taken");
        offset += 1;
    }
    desk.grants(&terminal);
    let first = typed(&desk.frames());
    assert_eq!(first.len(), 7);
    assert!(first.iter().all(|(_, active, data)| !active && data == answer));
    assert_eq!(terminal.news(0, desk.now), None, "not yet");
    desk.passes(99);
    assert_eq!(terminal.news(0, desk.now), None);
    desk.passes(1);
    desk.grants(&terminal);
    let second = typed(&desk.frames());
    assert_eq!(second.len(), 3);
    assert_eq!(second[2], (offset - 4, true, b"dir\r".to_vec()));
    // A piece that a judgement is about does not grow behind its back.
    desk.passes(100);
    terminal.take_input(offset, true, b"a", desk.now).expect("taken");
    assert_eq!(terminal.news(0, desk.now), Some(News::Judge));
    terminal.take_input(offset + 1, true, b"b", desk.now).expect("taken");
    terminal.allow(desk.judged(), desk.now);
    assert_eq!(typed(&desk.frames()), [(offset, true, b"a".to_vec())]);
}

/// RT-21, item 2: 25 frames a second with 32 at once, 64 that no pong has covered, turns, and an end that waits for nothing.
#[test]
fn rt_21_a_stalled_network_gets_no_more_than_sixty_four_frames() {
    let mut desk = Desk::new();
    let (one, two) = (desk.running(1), desk.running(2));
    let (mut offsets, mut frames, mut pings) = ([0_u64; 2], vec![], vec![]);
    for _ in 0..100 {
        for (which, terminal) in [&one, &two].into_iter().enumerate() {
            // Answers, so that each is a frame of its own.
            while terminal.take_input(offsets[which], false, b"\x1b[0n", desk.now).is_ok() && offsets[which] < 4_000 {
                offsets[which] += 4;
            }
            if terminal.news(0, desk.now) == Some(News::Judge) {
                terminal.allow(desk.judged(), desk.now);
            }
        }
        for write in desk.writes() {
            match write {
                Write::Frame(frame) => frames.push((desk.now.mono_ms, frame)),
                Write::Ping(payload) => pings.push(payload),
            }
        }
        desk.passes(100);
    }
    assert_eq!(frames.len(), 64 - 2, "the two openings are among the 64");
    let early = frames.iter().filter(|(at, _)| *at < 2_000).count();
    assert!((50..=57).contains(&early), "30 at once, and 25 in the second after: {early}");
    let of_one = frames
        .iter()
        .filter(|(_, frame)| matches!(frame, ServerFrame::TerminalInput(input) if input.terminal_id == id(1)));
    assert!((25..=36).contains(&of_one.count()), "they take turns");
    // An end is told all the same.
    one.end(desk.now);
    assert_eq!(desk.frames(), [ServerFrame::TerminalClose(TerminalRef { terminal_id: id(1) })]);
    // The first ping's pong covers what was written before it, and no more. One that nobody asked for covers nothing.
    desk.link.on_pong(&99_u64.to_be_bytes(), desk.now.mono_ms);
    assert_eq!(desk.frames(), []);
    desk.link.on_pong(&pings[0], desk.now.mono_ms);
    // What the last judgement allowed can go now.
    let more = desk.frames();
    assert!((1..=32).contains(&more.len()), "{}", more.len());
}

#[test]
fn rt_21_a_lease_is_sent_five_times_a_second_at_most_and_goes_before_input() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    let mut sent = 0;
    for tick in 0..100_u64 {
        desk.passes(10);
        if tick % 10 == 0 {
            desk.prints(1, tick / 10, b"x", 0);
        }
        sent += leases(&desk.frames()).len();
        assert_eq!(why(&terminal, desk.now), None);
    }
    assert_eq!(sent, 5);
    terminal.take_input(0, true, b"a", desk.now).expect("taken");
    desk.grants(&terminal);
    desk.passes(200);
    desk.prints(1, 10, b"x", 0);
    let names: Vec<_> = desk.frames().iter().map(ServerFrame::type_name).collect();
    assert_eq!(names, ["terminal.lease", "terminal.input"]);
}

#[test]
fn rt_15_a_refusal_or_an_error_gives_the_place_back_at_once() {
    let refused = AgentFrame::TerminalRefused(TerminalRefused { terminal_id: id(1), reason: TerminalRefusal::Expired });
    let error = AgentFrame::Error(ErrorFrame { code: ErrorFrame::INVALID.to_owned(), message: "no".to_owned() });
    for (frame, reason) in
        [(refused.clone(), EndReason::Refused(TerminalRefusal::Expired)), (error.clone(), EndReason::Invalid)]
    {
        let mut desk = Desk::new();
        let terminal = desk.put(1);
        let _two = desk.put(2);
        assert_eq!(desk.frames().len(), 2);
        desk.hears(Some(100), frame);
        let over = Over { why: reason, exit_code: None, was_opened: false };
        assert_eq!(terminal.news(9, desk.now), Some(News::Over(over)));
        assert_eq!(terminal.news(9, desk.now), Some(News::Gone { tree_ended: None, output_dropped: false }));
        assert_eq!(desk.writes(), [], "there is nothing to close");
        assert!(desk.link.put(desk.opening(3), desk.now).is_ok());
    }
    // An `error` about another frame is not about the opening, and the refusal of one that ended meanwhile frees its place.
    let mut desk = Desk::new();
    let terminal = desk.put(1);
    desk.frames();
    desk.hears(Some(99), error);
    assert_eq!(why(&terminal, desk.now), None);
    terminal.end(desk.now);
    desk.hears(Some(100), refused);
    assert!(matches!(terminal.news(9, desk.now), Some(News::Over(Over { why: EndReason::Told, .. }))));
    assert!(matches!(terminal.news(9, desk.now), Some(News::Gone { .. })));
}

#[test]
fn rt_48_each_end_of_the_agent_has_its_name() {
    for (said, reason) in [
        (TerminalEnd::Exited, EndReason::Exited),
        (TerminalEnd::Closed, EndReason::Failed),
        (TerminalEnd::LeaseExpired, EndReason::LeaseExpired),
        (TerminalEnd::Idle, EndReason::Idle),
        (TerminalEnd::LifeOver, EndReason::LifeOver),
        (TerminalEnd::Failed, EndReason::Failed),
        (TerminalEnd::Protocol, EndReason::ProtocolError),
        (TerminalEnd::Stopping, EndReason::AgentStopping),
        (TerminalEnd::Suspended, EndReason::Suspended),
    ] {
        for is_open in [true, false] {
            let mut desk = Desk::new();
            let terminal = if is_open { desk.running(1) } else { desk.put(1) };
            desk.frames();
            desk.ends(1, said, None);
            let over = Over { why: reason, exit_code: None, was_opened: is_open };
            assert_eq!(terminal.over(desk.now), Some(over), "{said:?}");
            assert_eq!(desk.writes(), []);
        }
    }
}

#[test]
fn rt_12_a_task_that_goes_away_ends_its_terminal() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    drop(terminal);
    assert_eq!(desk.writes(), [close(1)]);
    assert_eq!(desk.link.lock().held.len(), 1, "it keeps its place while it is closing");
    desk.ends(1, TerminalEnd::Closed, None);
    desk.passes(1);
    assert_eq!(desk.writes(), []);
    assert!(desk.link.lock().held.is_empty());
}

/// RT-40: no byte that was typed or printed is in a `Debug` output.
#[test]
fn rt_40_what_is_typed_and_printed_is_not_in_debug_output() {
    let mut desk = Desk::new();
    let terminal = desk.running(1);
    terminal.take_input(0, true, b"hunter2", desk.now).expect("taken");
    desk.prints(1, 0, b"hunter2", 0);
    desk.grants(&terminal);
    let marked = format!("{:?}", b"hunter2".to_vec());
    let marked = marked.trim_matches(['[', ']']);
    let news = terminal.news(9, desk.now);
    desk.prints(1, 7, b"hunter2", 0);
    for text in [format!("{terminal:?}"), format!("{:?}", desk.link), format!("{news:?}")] {
        assert!(!text.contains("hunter2") && !text.contains(marked), "{text}");
    }
}
