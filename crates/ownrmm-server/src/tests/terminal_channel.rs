//! A terminal over a real socket, with a simulated agent (`P4.3b`; `RT-12`, `RT-14`, `RT-15`, `RT-17`, `RT-19`, `RT-45`, `RT-46`,
//! `RT-56`, `PR-196` to `PR-199`). No route opens one yet, so the test stands where `P4.3c` puts the terminal's task.

use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed, SUBPROTOCOL_V1, ServerFrame, decode_server_frame};
use ownrmm_proto::encoding::{Bytes, Id};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::terminal::{
    TERMINAL_FEATURE, TerminalClosed, TerminalEnd, TerminalOutput, TerminalRef, TerminalShell, TerminalSize,
};

use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::PATIENCE;
use super::world::World;
use super::*;
use crate::terminals::{EndReason, Judged, Moment, News, NotOpened, Opening, Terminal};

fn now(world: &World) -> Moment {
    Moment::now(&world.state().0)
}

fn judged(world: &World) -> Judged {
    let at = now(world);
    Judged { at, session_ends_ms: at.wall_ms + 3_600_000 }
}

fn opening(world: &World, name: u8) -> Opening {
    Opening {
        terminal_id: Id::from_bytes([name; 16]),
        shell: TerminalShell::Cmd,
        size: TerminalSize::new(80, 25).expect("a size"),
        idle_s: 900,
        life_s: 14_400,
        judged: judged(world),
        waits: false,
    }
}

/// A device that is connected and has said `hello`.
struct Pc {
    device: Id,
    session: Id,
    ws: TestWsClient,
    seq: u64,
}

impl Pc {
    async fn connects(world: &World, device: &Id, key: &SigningKey, features: &[&str]) -> Self {
        let mut ws = TestWsClient::connect(world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
        let session = ws.authenticate(device, key, world.now_ms()).await.session_id;
        let mut pc = Self { device: device.clone(), session, ws, seq: 0 };
        pc.says(None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
        // Its answer says that `hello` was read.
        pc.says(None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(pc.hears().await.frame, ServerFrame::HeartbeatAck(_)));
        pc
    }

    async fn says(&mut self, re: Option<u64>, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, re, frame).await;
    }

    /// The next frame. Pings are answered, as an agent does.
    async fn hears(&mut self) -> Framed<ServerFrame> {
        loop {
            match self.ws.recv().await {
                ClientWsEvent::Text(bytes) => {
                    return decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a frame");
                }
                ClientWsEvent::Ping(payload) => self.ws.send_pong(&payload).await,
                event => panic!("{event:?}"),
            }
        }
    }

    /// The next frame, and no ping is answered.
    async fn silently_hears(&mut self) -> Framed<ServerFrame> {
        loop {
            if let ClientWsEvent::Text(bytes) = self.ws.recv().await {
                return decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a frame");
            }
        }
    }

    fn opens(&self, world: &World, name: u8) -> Result<Terminal, NotOpened> {
        world.state().0.channels.open_terminal(&self.device, &self.session, opening(world, name), now(world))
    }

    /// A terminal that the agent has opened.
    async fn runs(&mut self, world: &World, name: u8) -> Terminal {
        let terminal = self.opens(world, name).expect("a place");
        let open = self.hears().await;
        assert!(matches!(&open.frame, ServerFrame::TerminalOpen(open) if open.terminal_id == *terminal.id()));
        self.says(Some(open.seq), AgentFrame::TerminalOpened(TerminalRef { terminal_id: terminal.id().clone() })).await;
        assert_eq!(next(world, &terminal).await, News::Opened);
        terminal
    }

    async fn closes(&mut self, terminal: &Terminal, reason: TerminalEnd) {
        let closed = TerminalClosed {
            terminal_id: terminal.id().clone(),
            reason,
            exit_code: None,
            tree_ended: true,
            output_dropped: false,
        };
        self.says(None, AgentFrame::TerminalClosed(closed)).await;
    }
}

/// What the terminal's task hears next.
async fn next(world: &World, terminal: &Terminal) -> News {
    let wait = async {
        loop {
            if let Some(news) = terminal.news(usize::MAX, now(world)) {
                return news;
            }
            terminal.changed().await;
        }
    };
    tokio::time::timeout(PATIENCE, wait).await.expect("news in time")
}

async fn over(world: &World, terminal: &Terminal) -> EndReason {
    loop {
        if let News::Over(over) = next(world, terminal).await {
            return over.why;
        }
    }
}

const FEATURES: &[&str] = &[TERMINAL_FEATURE];

async fn world() -> Option<(World, String, Id)> {
    let world = World::start(Bounds { channel_features: FEATURES, ..roomy_bounds() }).await?;
    let admin = world.operator("admin", true).await;
    let cookie = world.session(&admin).await;
    let tenant = world.tenant(&cookie, "Tenant Terminal").await;
    Some((world, cookie, tenant))
}

#[test]
fn rt_45_a_server_that_does_not_announce_the_terminal_opens_none() {
    assert!(Bounds::default().channel_features.contains(&TERMINAL_FEATURE));
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(Bounds { channel_features: &[], ..roomy_bounds() }).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Tenant Quiet").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site Q", 0x61).await;
        let mut pc = Pc::connects(&world, &device, &key, FEATURES).await;
        assert_eq!(pc.opens(&world, 1).err(), Some(NotOpened::Outdated));
        // Such a frame is refused and does nothing (PR-196, item 2).
        pc.says(Some(1), AgentFrame::TerminalOpened(TerminalRef { terminal_id: Id::from_bytes([1; 16]) })).await;
        let answer = pc.hears().await;
        assert!(matches!(&answer.frame, ServerFrame::Error(error) if error.code == ErrorFrame::NOT_ALLOWED));
        world.stop().await;
    });
}

#[test]
fn rt_56_a_terminal_from_its_opening_to_its_end() {
    ownrmm_db::testing::run(async {
        let Some((world, cookie, tenant)) = world().await else { return };
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site 1", 0x62).await;
        let mut pc = Pc::connects(&world, &device, &key, FEATURES).await;
        let terminal = pc.runs(&world, 1).await;

        // Typed bytes wait for a judgement, and then reach the agent.
        terminal.take_input(0, true, b"dir\r", now(&world)).expect("taken");
        assert_eq!(next(&world, &terminal).await, News::Judge);
        terminal.allow(judged(&world), now(&world));
        let ServerFrame::TerminalInput(input) = pc.hears().await.frame else { panic!("no input") };
        assert_eq!((input.offset, input.data.0.as_slice()), (0, b"dir\r".as_slice()));

        // What the shell prints comes back, and so do the numbers of both windows.
        let output = |offset, data: &[u8]| {
            let terminal_id = Id::from_bytes([1; 16]);
            AgentFrame::TerminalOutput(TerminalOutput {
                terminal_id,
                offset,
                data: Bytes(data.to_vec()),
                input_received: 4,
            })
        };
        pc.says(None, output(0, b"Volume")).await;
        assert_eq!(next(&world, &terminal).await, News::InputTaken(4));
        assert_eq!(next(&world, &terminal).await, News::Output(Bytes(b"Volume".to_vec())));
        terminal.confirm_output(6, now(&world)).expect("confirmed");
        let mut confirmed = (0, 0);
        while confirmed != (6, 1) {
            let ServerFrame::TerminalLease(lease) = pc.hears().await.frame else { panic!("no lease") };
            confirmed = (lease.output_received, lease.frames_received);
        }

        // Another device's connection cannot speak for it, and the device itself cannot name one that is not there.
        let (other, other_key) = enroll_device(&world, &cookie, &tenant, "Site 2", 0x63).await;
        let mut stranger = Pc::connects(&world, &other, &other_key, FEATURES).await;
        stranger.says(None, output(6, b"forged")).await;
        stranger.closes(&terminal, TerminalEnd::Exited).await;
        stranger.says(None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        // RT-19: neither was answered, not even with an error. The answer here is the one to the heartbeat.
        assert_eq!(stranger.hears().await.re, Some(stranger.seq));
        assert_eq!(terminal.news(99, now(&world)), None);

        // The task ends it. The agent reads that, and its answer gives the place back.
        terminal.end(now(&world));
        assert!(
            matches!(pc.hears().await.frame, ServerFrame::TerminalClose(closed) if closed.terminal_id == *terminal.id())
        );
        assert_eq!(next(&world, &terminal).await, News::Over(terminal.over(now(&world)).expect("over")));
        pc.closes(&terminal, TerminalEnd::Closed).await;
        assert_eq!(next(&world, &terminal).await, News::Gone { tree_ended: Some(true), output_dropped: false });
        world.stop().await;
    });
}

#[test]
fn rt_17_a_terminal_ends_with_its_connection_and_not_with_another() {
    ownrmm_db::testing::run(async {
        let Some((world, cookie, tenant)) = world().await else { return };
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site 1", 0x64).await;

        // The device connects anew while the old connection still stands (PR-51).
        let mut old = Pc::connects(&world, &device, &key, FEATURES).await;
        let terminal = old.runs(&world, 1).await;
        terminal.take_input(0, true, b"del *\r", now(&world)).expect("taken");
        assert_eq!(next(&world, &terminal).await, News::Judge);
        let mut new = Pc::connects(&world, &device, &key, FEATURES).await;
        terminal.allow(judged(&world), now(&world));
        assert_eq!(over(&world, &terminal).await, EndReason::AgentLost);
        assert_eq!(old.opens(&world, 2).err(), Some(NotOpened::Offline), "the old one takes none");
        // Neither connection reads what was typed.
        assert!(matches!(old.ws.recv().await, ClientWsEvent::Ping(_)), "the probe of PR-160");
        let second = new.runs(&world, 3).await;
        second.take_input(0, true, b"dir\r", now(&world)).expect("taken");
        assert_eq!(next(&world, &second).await, News::Judge);
        second.allow(judged(&world), now(&world));
        assert!(matches!(new.hears().await.frame, ServerFrame::TerminalInput(input) if input.data.0 == b"dir\r"));

        // The network goes.
        drop(new);
        assert_eq!(over(&world, &second).await, EndReason::AgentLost);
        assert_eq!(next(&world, &second).await, News::Gone { tree_ended: None, output_dropped: false });

        // The device is revoked.
        let mut last = Pc::connects(&world, &device, &key, FEATURES).await;
        let third = last.runs(&world, 4).await;
        assert!(world.state().0.channels.revoke_device(&tenant, &device) > 0);
        assert!(third.over(now(&world)).is_some(), "in the same step");
        assert_eq!(over(&world, &third).await, EndReason::AgentLost);

        // The tenant is archived.
        let mut last = Pc::connects(&world, &device, &key, FEATURES).await;
        let fourth = last.runs(&world, 5).await;
        assert!(world.state().0.channels.revoke_tenant(&tenant) > 0);
        assert!(fourth.over(now(&world)).is_some(), "in the same step");
        world.stop().await;
    });
}

#[test]
fn rt_19_a_flooding_agent_and_a_task_that_reads_nothing_hold_no_one_up() {
    ownrmm_db::testing::run(async {
        let Some((world, cookie, tenant)) = world().await else { return };
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site 1", 0x65).await;
        let mut pc = Pc::connects(&world, &device, &key, FEATURES).await;
        let terminal = pc.runs(&world, 1).await;
        // Any frame shows that the agent is there, also when a pong is late (RT-17).
        for _ in 0..3 {
            world.state().0.clock.advance_ms(20_000);
            terminal.renew(judged(&world), now(&world));
            pc.seq += 1;
            pc.ws.send_text(format!(r#"{{"t":"future.frame","seq":{}}}"#, pc.seq).as_bytes()).await;
            while pc.silently_hears().await.re != Some(pc.seq) {}
            assert_eq!(terminal.over(now(&world)), None);
        }
        // Four frames fill the window, and nobody takes them out. The connection goes on answering.
        for piece in 0..4_u64 {
            let output = TerminalOutput {
                terminal_id: terminal.id().clone(),
                offset: piece * 16_384,
                data: Bytes(vec![b'x'; 16_384]),
                input_received: 0,
            };
            pc.says(None, AgentFrame::TerminalOutput(output)).await;
        }
        // More than the window ends the terminal and not the connection.
        let more = TerminalOutput {
            terminal_id: terminal.id().clone(),
            offset: 65_536,
            data: Bytes(vec![b'x']),
            input_received: 0,
        };
        // The connection answers something else first, with everything unread.
        pc.seq += 1;
        pc.ws.send_text(format!(r#"{{"t":"future.frame","seq":{}}}"#, pc.seq).as_bytes()).await;
        let asked = pc.seq;
        pc.says(None, AgentFrame::TerminalOutput(more)).await;
        let (mut is_answered, mut is_closed) = (false, false);
        while !(is_answered && is_closed) {
            let framed = pc.hears().await;
            is_answered |= framed.re == Some(asked);
            is_closed |= matches!(framed.frame, ServerFrame::TerminalClose(_));
        }
        assert_eq!(over(&world, &terminal).await, EndReason::ProtocolError);
        world.stop().await;
    });
}

#[test]
fn rt_12_a_task_that_panics_leaves_no_terminal_behind() {
    ownrmm_db::testing::run(async {
        let Some((world, cookie, tenant)) = world().await else { return };
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site 1", 0x66).await;
        let mut pc = Pc::connects(&world, &device, &key, FEATURES).await;
        let terminal = pc.runs(&world, 1).await;
        let task = tokio::spawn(async move {
            let _held = terminal;
            tokio::task::yield_now().await;
        });
        task.abort();
        let _ = task.await;
        assert!(matches!(pc.hears().await.frame, ServerFrame::TerminalClose(_)));
        world.stop().await;
    });
}

/// RT-15 and RT-21 on the wire: an `error` that names the opening refuses it, and pongs keep a terminal going past 64 frames.
#[test]
fn rt_21_pongs_keep_a_terminal_going_and_an_error_refuses_one() {
    ownrmm_db::testing::run(async {
        let Some((world, cookie, tenant)) = world().await else { return };
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Site 1", 0x67).await;
        let mut pc = Pc::connects(&world, &device, &key, FEATURES).await;
        let refused = pc.opens(&world, 1).expect("a place");
        let open = pc.hears().await;
        let error = ErrorFrame { code: ErrorFrame::INVALID.to_owned(), message: "no".to_owned() };
        pc.says(Some(open.seq), AgentFrame::Error(error)).await;
        assert_eq!(over(&world, &refused).await, EndReason::Invalid);

        let terminal = pc.runs(&world, 2).await;
        let mut read = 0;
        for key in 0..80_u64 {
            terminal.take_input(key, true, b"x", now(&world)).expect("taken");
            // The rate and the judgements each have their time.
            world.state().0.clock.advance_ms(110);
            assert_eq!(next(&world, &terminal).await, News::Judge);
            terminal.allow(judged(&world), now(&world));
            while read <= key {
                read += u64::from(matches!(pc.hears().await.frame, ServerFrame::TerminalInput(_)));
            }
        }
        world.stop().await;
    });
}
