//! The interactive terminal's bounds, lease, windows and answers (`docs/spec/terminal.md`;
//! `docs/spec/protocol.md`, `PR-196` to `PR-199`).
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use ownrmm_proto::DecodeError;
use ownrmm_proto::channel::{FrameError, decode_agent_frame, decode_server_frame};
use ownrmm_proto::encoding::{Bytes, Id};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, FRAME_BYTES_TO_AGENT, FRAME_BYTES_TO_SERVER};
use ownrmm_proto::terminal::*;

const NOW: u64 = 1_800_000_000_000;
const ID: &str = "07070707-0707-0707-0707-070707070707";

fn id() -> Id {
    Id::from_bytes([7; 16])
}

fn value(text: &str) -> Value {
    json::parse(text.replace("$ID", ID).as_bytes(), 64 * 1024).expect("well-formed JSON")
}

fn open() -> TerminalOpen {
    TerminalOpen {
        terminal_id: id(),
        shell: TerminalShell::Powershell,
        cols: 120,
        rows: 30,
        lease_until_ms: NOW + TERMINAL_LEASE_MS,
        idle_s: TERMINAL_IDLE_MAX_S,
        life_s: TERMINAL_LIFE_MAX_S,
    }
}

fn input(offset: u64, active: bool, len: usize) -> TerminalInput {
    TerminalInput { terminal_id: id(), offset, active, data: Bytes(vec![b'a'; len]) }
}

fn output(len: usize) -> TerminalOutput {
    TerminalOutput { terminal_id: id(), offset: 0, data: Bytes(vec![b'a'; len]), input_received: 0 }
}

#[test]
fn pr_196_the_feature_needs_both_peers() {
    let with = vec!["job.start-grant".to_owned(), "terminal.v1".to_owned()];
    let without = vec!["job.start-grant".to_owned()];
    assert!(terminal_negotiated(&with, &with));
    assert!(!terminal_negotiated(&with, &without));
    assert!(!terminal_negotiated(&without, &with));
}

/// Each frame as it is on the wire, with its `re` where it is an answer.
const TO_AGENT: [&str; 5] = [
    r#"{"t":"terminal.open","seq":4,"terminal_id":"$ID","shell":"cmd","cols":80,"rows":25,"lease_until_ms":1800000030000,"idle_s":900,"life_s":14400}"#,
    r#"{"t":"terminal.input","seq":4,"terminal_id":"$ID","offset":3,"active":true,"data":"ZGly"}"#,
    r#"{"t":"terminal.resize","seq":4,"terminal_id":"$ID","cols":120,"rows":40}"#,
    r#"{"t":"terminal.lease","seq":4,"terminal_id":"$ID","lease_until_ms":1800000030000,"output_received":7,"frames_received":2}"#,
    r#"{"t":"terminal.close","seq":4,"terminal_id":"$ID"}"#,
];
const TO_SERVER: [&str; 4] = [
    r#"{"t":"terminal.opened","seq":4,"re":3,"terminal_id":"$ID"}"#,
    r#"{"t":"terminal.refused","seq":4,"re":3,"terminal_id":"$ID","reason":"machine_busy"}"#,
    r#"{"t":"terminal.output","seq":4,"terminal_id":"$ID","offset":0,"data":"ZGly","input_received":3}"#,
    r#"{"t":"terminal.closed","seq":4,"terminal_id":"$ID","reason":"exited","exit_code":0,"tree_ended":true,"output_dropped":false}"#,
];

fn on_the_wire(text: &str) -> String {
    text.replace("$ID", ID)
}

#[test]
fn pr_196_each_frame_is_read_and_written_and_belongs_to_the_feature() {
    let limits = EffectiveLimits::BUILT_IN;
    for text in TO_AGENT {
        let framed = decode_server_frame(on_the_wire(text).as_bytes(), &limits).expect(text);
        assert_eq!(framed.frame.feature(), Some(TERMINAL_FEATURE), "{text}");
        let written = framed.encode(&limits).expect(text);
        assert_eq!(decode_server_frame(&written, &limits), Ok(framed), "{text}");
        assert_eq!(value(&String::from_utf8_lossy(&written)), value(&on_the_wire(text)));
    }
    for text in TO_SERVER {
        let framed = decode_agent_frame(on_the_wire(text).as_bytes(), &limits).expect(text);
        assert_eq!(framed.frame.feature(), Some(TERMINAL_FEATURE), "{text}");
        let written = framed.encode(&limits).expect(text);
        assert_eq!(decode_agent_frame(&written, &limits), Ok(framed), "{text}");
        assert_eq!(value(&String::from_utf8_lossy(&written)), value(&on_the_wire(text)));
    }
}

#[test]
fn pr_197_an_answer_to_an_opening_has_to_name_it() {
    let limits = EffectiveLimits::BUILT_IN;
    for text in &TO_SERVER[..2] {
        let without = on_the_wire(text).replace("\"re\":3,", "");
        assert_eq!(decode_agent_frame(without.as_bytes(), &limits), Err(FrameError::Invalid { seq: 4 }), "{text}");
    }
    assert!(TO_SERVER[2..].iter().all(|text| !text.contains("\"re\"")), "and nothing else is an answer");
}

/// PR-57: a frame that breaks a bound is `invalid`, and the connection goes on.
#[test]
fn pr_198_a_frame_that_breaks_a_bound_is_invalid_with_its_number() {
    let limits = EffectiveLimits::BUILT_IN;
    // 4,097 bytes in base64url.
    let long = format!("\"{}YWE\"", "YWFh".repeat(1_365));
    for (which, from, to) in [
        (0, "\"cols\":80", "\"cols\":19"),
        (0, "\"idle_s\":900", "\"idle_s\":901"),
        (0, "\"cmd\"", "\"cmd.exe\""),
        (1, "\"active\":true,\"data\":\"ZGly\"", "\"active\":false,\"data\":\"\""),
        (1, "\"ZGly\"", long.as_str()),
        (2, "\"rows\":40", "\"rows\":201"),
        (3, "\"output_received\":7", "\"output_received\":-1"),
        (4, "$ID", "one"),
    ] {
        assert!(TO_AGENT[which].contains(from), "{from}");
        let text = on_the_wire(&TO_AGENT[which].replace(from, to));
        assert_eq!(decode_server_frame(text.as_bytes(), &limits), Err(FrameError::Invalid { seq: 4 }), "{to:.60}");
    }
    for (which, from, to) in [
        (1, "machine_busy", "because"),
        (2, "\"offset\":0,", ""),
        (3, "\"reason\":\"exited\"", "\"reason\":\"closed\""),
        (3, "\"tree_ended\":true", "\"tree_ended\":1"),
    ] {
        assert!(TO_SERVER[which].contains(from), "{from}");
        let text = on_the_wire(&TO_SERVER[which].replace(from, to));
        assert_eq!(decode_agent_frame(text.as_bytes(), &limits), Err(FrameError::Invalid { seq: 4 }), "{to}");
    }
}

#[test]
fn pr_197_open_holds_its_bounds_and_names_no_program() {
    assert_eq!(open().validate(), Ok(()));
    let broken = |change: fn(&mut TerminalOpen)| {
        let mut frame = open();
        change(&mut frame);
        frame.validate()
    };
    assert!(broken(|frame| frame.idle_s = TERMINAL_IDLE_MAX_S + 1).is_err());
    assert!(broken(|frame| frame.idle_s = 59).is_err());
    assert!(broken(|frame| frame.life_s = TERMINAL_LIFE_MAX_S + 1).is_err());
    assert!(broken(|frame| frame.life_s = 0).is_err());
    assert!(broken(|frame| frame.lease_until_ms = 1 << 53).is_err());

    let text = "{\"t\":\"terminal.open\",\"seq\":3,\"terminal_id\":\"$ID\",\"shell\":\"cmd\",\"cols\":80,\"rows\":25,\
                \"lease_until_ms\":1800000030000,\"idle_s\":900,\"life_s\":14400,\"later\":true}";
    let read = TerminalOpen::from_value(value(text)).expect("a member it does not know is ignored (PR-12)");
    assert_eq!(read.shell, TerminalShell::Cmd);
    for shell in ["C:\\\\evil.exe", "Powershell", "bash", ""] {
        let changed = text.replace("\"cmd\"", &format!("\"{shell}\""));
        assert_eq!(TerminalOpen::from_value(value(&changed)), Err(DecodeError::Invalid), "{shell}");
    }
}

#[test]
fn rt_24_a_window_has_20_to_500_columns_and_5_to_200_rows() {
    for (cols, rows, good) in [
        (20, 5, true),
        (500, 200, true),
        (19, 5, false),
        (20, 4, false),
        (501, 200, false),
        (500, 201, false),
        (0, 0, false),
    ] {
        assert_eq!(TerminalSize::new(cols, rows).is_ok(), good, "{cols}x{rows}");
        let frame = TerminalResize { terminal_id: id(), cols, rows };
        assert_eq!(frame.validate().is_ok(), good, "{cols}x{rows}");
    }
}

#[test]
fn rt_20_a_piece_at_its_limit_is_read_and_one_byte_more_is_not() {
    assert!(input(0, true, TERMINAL_INPUT_BYTES).validate().is_ok());
    assert!(input(0, true, TERMINAL_INPUT_BYTES + 1).validate().is_err());
    assert!(output(TERMINAL_OUTPUT_BYTES).validate().is_ok());
    assert!(output(TERMINAL_OUTPUT_BYTES + 1).validate().is_err());
    assert!(output(0).validate().is_ok(), "an empty piece confirms input");
    assert!(input((1 << 53) - 1, true, 1).validate().is_err(), "the end of a piece is a number of PR-11");
    assert!(input(u64::MAX, true, 1).validate().is_err());

    // The largest piece is far below the frame limits of section 16.
    let encoded = json::encode(&output(TERMINAL_OUTPUT_BYTES), FRAME_BYTES_TO_SERVER).expect("it fits");
    assert!(encoded.len() < 23 * 1024);
    assert!(json::encode(&input(0, true, TERMINAL_INPUT_BYTES), FRAME_BYTES_TO_AGENT).is_ok());
}

#[test]
fn rt_28_an_empty_input_is_only_an_act_of_the_operator() {
    assert!(input(0, true, 0).validate().is_ok(), "Keep open");
    assert!(input(0, false, 0).validate().is_err());
}

#[test]
fn rt_40_debug_shows_a_length_and_never_a_byte() {
    let typed = TerminalInput { data: Bytes(b"hunter2".to_vec()), ..input(0, true, 0) };
    let printed = TerminalOutput { data: Bytes(b"hunter2".to_vec()), ..output(0) };
    for text in [format!("{typed:?}"), format!("{printed:?}")] {
        assert!(text.contains("7 bytes"), "{text}");
        assert!(!text.contains("hunter2") && !text.contains("aHVudGVyMg"), "{text}");
    }
}

#[test]
fn pr_199_only_an_exit_has_a_code() {
    let closed = |reason, exit_code| TerminalClosed {
        terminal_id: id(),
        reason,
        exit_code,
        tree_ended: true,
        output_dropped: false,
    };
    assert!(closed(TerminalEnd::Exited, Some(0)).validate().is_ok());
    assert!(closed(TerminalEnd::Exited, Some(0xC000_013A)).validate().is_ok());
    assert!(closed(TerminalEnd::Exited, None).validate().is_ok(), "the code could not be read");
    assert!(closed(TerminalEnd::Exited, Some(1 << 40)).validate().is_err());
    assert!(closed(TerminalEnd::Idle, Some(0)).validate().is_err());
    let text = "{\"terminal_id\":\"$ID\",\"reason\":\"because\",\"tree_ended\":true,\"output_dropped\":false}";
    assert!(TerminalClosed::from_value(value(text)).is_err());
}

#[test]
fn rt_13_a_lease_ends_at_its_time_and_without_an_estimate() {
    let until = NOW + TERMINAL_LEASE_MS;
    let lease = TerminalLease::open(until, Some(NOW)).expect("live");
    assert!(lease.is_live(Some(until - 1)));
    assert!(!lease.is_live(Some(until)));
    assert!(!lease.is_live(None));
    assert_eq!(TerminalLease::open(until, Some(until)), None);
    assert_eq!(TerminalLease::open(until, None), None);
}

#[test]
fn rt_13_a_lease_reaches_at_most_a_minute_past_the_agents_estimate() {
    let lease = TerminalLease::open(u64::MAX, Some(NOW)).expect("live");
    assert!(lease.is_live(Some(NOW + TERMINAL_LEASE_MAX_MS - 1)));
    assert!(!lease.is_live(Some(NOW + TERMINAL_LEASE_MAX_MS)));
    let mut renewed = lease;
    renewed.renew(u64::MAX, Some(NOW + 10_000));
    assert!(!renewed.is_live(Some(NOW + 10_000 + TERMINAL_LEASE_MAX_MS)));
}

/// A machine that slept reads the frames that waited in its socket: input, then a renewal.
#[test]
fn rt_13_nothing_that_waited_through_a_sleep_brings_a_lease_back() {
    let mut lease = TerminalLease::open(NOW + TERMINAL_LEASE_MS, Some(NOW)).expect("live");
    let woke = Some(NOW + 8 * 60 * 60 * 1000);
    assert!(!lease.is_live(woke), "the input is not used");
    lease.renew(NOW + 40_000, woke);
    lease.renew(NOW + 9 * 60 * 60 * 1000, woke);
    assert!(!lease.is_live(woke), "an ended lease stays ended");

    let mut live = TerminalLease::open(NOW + 30_000, Some(NOW)).expect("live");
    live.renew(NOW + 5_000, Some(NOW + 1_000));
    assert!(live.is_live(Some(NOW + 29_999)), "an earlier end changes nothing");
    live.renew(NOW + 40_000, None);
    assert!(!live.is_live(Some(NOW + 30_000)), "no renewal without an estimate");
}

#[test]
fn rt_22_a_sender_stops_at_the_window_and_goes_on_when_bytes_are_confirmed() {
    let window = TERMINAL_INPUT_WINDOW_BYTES;
    let mut sender = SendWindow::default();
    for _ in 0..4 {
        sender.send(TERMINAL_INPUT_BYTES, window).expect("room");
    }
    assert_eq!(sender.room(window), 0);
    let full = sender;
    assert!(sender.send(1, window).is_err());
    assert_eq!(sender, full, "a refused piece changes nothing");
    sender.confirm(4_096).expect("some arrived");
    assert_eq!(sender.room(window), 4_096);
    assert_eq!(sender.offset(), 16_384);
}

/// A stalled network hands the server everything at once, so what is on the way is bounded and not only what
/// is sent in a second (`RT-21`): two terminals stay far below the 64 frames of section 16.
#[test]
fn rt_21_frames_on_the_way_are_bounded_too() {
    let mut frames = SendWindow::default();
    for _ in 0..TERMINAL_OUTPUT_FRAMES {
        frames.send(1, TERMINAL_OUTPUT_FRAMES).expect("room");
    }
    assert!(frames.send(1, TERMINAL_OUTPUT_FRAMES).is_err());
    assert!(TERMINAL_OUTPUT_FRAMES * (TERMINALS_PER_DEVICE as u64) <= 64 - 24);

    let text = "{\"terminal_id\":\"$ID\",\"lease_until_ms\":1,\"output_received\":0}";
    assert!(TerminalLeaseFrame::from_value(value(text)).is_err(), "the count is always sent");
}

#[test]
fn rt_25_a_confirmation_of_what_was_never_sent_or_a_lower_one_is_refused() {
    let mut sender = SendWindow::default();
    sender.send(100, 1_000).expect("room");
    assert!(sender.confirm(101).is_err());
    sender.confirm(60).expect("in range");
    sender.confirm(60).expect("the same again");
    assert!(sender.confirm(59).is_err());
    assert_eq!(sender.room(1_000), 960);
}

#[test]
fn rt_25_a_receiver_refuses_a_gap_a_repeat_and_a_piece_past_the_window() {
    let mut receiver = ReceiveWindow::default();
    receiver.accept(0, 600, 1_000).expect("the first piece");
    let before = receiver;
    assert!(receiver.accept(0, 600, 1_000).is_err(), "a repeat");
    assert!(receiver.accept(601, 1, 1_000).is_err(), "a gap");
    assert!(receiver.accept(600, 401, 1_000).is_err(), "past the window");
    assert_eq!(receiver, before);
    receiver.accept(600, 400, 1_000).expect("exactly full");
    assert_eq!(receiver.take(300), Ok(300));
    assert!(receiver.take(701).is_err(), "more than arrived");
    receiver.accept(1_000, 300, 1_000).expect("room again");
}

#[test]
fn rt_27_each_limit_ends_the_terminal_at_equality() {
    let up = |opened, active, now| terminal_time_is_up(opened, active, now, 900, 14_400);
    assert_eq!(up(0, 0, 899_999), None);
    assert_eq!(up(0, 0, 900_000), Some(TerminalEnd::Idle));
    assert_eq!(up(0, 14_399_000, 14_399_999), None);
    assert_eq!(up(0, 14_399_999, 14_400_000), Some(TerminalEnd::LifeOver));
    assert_eq!(up(10, 10, 9), None, "a terminal added just after the timer read the clock");
    assert_eq!(up(0, 10, 9), None, "a key pressed just after the timer read the clock");
}

#[test]
fn rt_28_only_fixed_answers_of_digits_are_answers() {
    for good in [&b"\x1b[1;1R"[..], b"\x1b[200;500R", b"\x1b[?1;2c", b"\x1b[?62;1;6;22c", b"\x1b[>0;276;0c", b"\x1b[0n"]
    {
        assert!(is_terminal_answer(good), "{:?}", String::from_utf8_lossy(good));
    }
    for bad in [
        &b""[..],
        b"a",
        b"\x1b",
        b"\x1b[",
        b"\x1b[R",
        b"\x1b[1R",
        b"\x1b[1;2;3R",
        b"\x1b[;R",
        b"\x1b[1;1R\r",
        b"\x1b[1;1Rdel\r",
        b"\x1b[1;1R\x1b[1;1R",
        b"\x1b[123456;1R",
        b"\x1b[1;2c",
        b"\x1b[?c",
        b"\x1b[?1;2;3;4;5;6;7;8;9c",
        b"\x1b[?1;2;3;4;5;6;7;8;9;10;11c",
        b"\x1b[3n",
        b"\x1b]lwhoami\x1b\\",
        b"\x1bP1$r0m\x1b\\",
        b"\x1b[A",
        b"\x1b[200~",
    ] {
        assert!(!is_terminal_answer(bad), "{:?}", String::from_utf8_lossy(bad));
    }
}
