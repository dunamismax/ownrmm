//! Who may open a terminal, and every way it ends (`docs/spec/terminal.md`, `RT-5` to `RT-12`, `RT-26`, `RT-39`, `RT-42`, `RT-43`,
//! `RT-48`, `RT-57`; `docs/spec/multi-tenancy.md`, `MT-159` to `MT-162`, `MT-240` to `MT-242`; `P4.3c`): over real sockets, with a
//! real database and a simulated agent. Each row of the table in `RT-57` has the test that it names.

use std::time::Duration;

use ownrmm_db::cross_tenant::take_presence_epoch;
use ownrmm_db::platform::PlatformTx;
use ownrmm_db::{Hold, NewTerminal, Role, TenantScope, TerminalEndReason, TerminalEnding};
use ownrmm_proto::channel::{AgentFrame, Capability, Framed, SUBPROTOCOL_V1, ServerFrame, decode_server_frame};
use ownrmm_proto::encoding::{Bytes, Id, b64_encode};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::terminal::{
    TERMINAL_FEATURE, TERMINAL_OUTPUT_FRAMES, TERMINAL_OUTPUT_WINDOW_BYTES, TerminalClosed, TerminalEnd,
    TerminalOutput, TerminalRef, TerminalRefusal, TerminalRefused, TerminalShell,
};
use ownrmm_proto::uninstall::{
    AgentUninstallReport, UNINSTALL_FEATURE, UninstallActorKind, UninstallActorReport, UninstallMechanism,
    UninstallSource,
};
use serde_json::{Value as Json, json};

use super::authenticator::Authenticator;
use super::channel::{ClientWsEvent, Flood, TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::factors::{register_passkey, replace_totp};
use super::signing::list_file;
use super::world::{Account, World, detail_of};
use super::*;
use crate::entropy::new_id;
use crate::terminal_route::TerminalHook;

const FEATURES: &[&str] = &[TERMINAL_FEATURE, UNINSTALL_FEATURE];

fn bounds() -> Bounds {
    Bounds { channel_features: FEATURES, ..roomy_bounds() }
}

/// The PC, as far as a test speaks for it.
struct Pc {
    ws: TestWsClient,
    seq: u64,
    /// The latest one that it opened.
    last: Option<Id>,
}

impl Pc {
    async fn connects(world: &World, device: &Id, key: &SigningKey) -> Self {
        Self::connects_with(world, device, key, sample_hello(FEATURES)).await
    }

    async fn connects_with(world: &World, device: &Id, key: &SigningKey, hello: ownrmm_proto::channel::Hello) -> Self {
        let mut ws = TestWsClient::connect(world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(device, key, world.now_ms()).await;
        let mut pc = Self { ws, seq: 0, last: None };
        pc.says(None, AgentFrame::Hello(Box::new(hello))).await;
        until("hello was read", || {
            world.state().0.channels.connection_info(device).is_some_and(|connection| connection.hello_received)
        })
        .await;
        pc
    }

    async fn says(&mut self, re: Option<u64>, frame: AgentFrame) {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, re, frame).await;
    }

    /// The next frame about a terminal, or `None` when the connection is over. Pings are answered.
    async fn hears(&mut self) -> Option<Framed<ServerFrame>> {
        loop {
            match self.ws.recv().await {
                ClientWsEvent::Text(bytes) => {
                    let framed = decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("a frame");
                    if framed.frame.feature() == Some(TERMINAL_FEATURE)
                        || matches!(framed.frame, ServerFrame::AgentUninstall(_))
                    {
                        return Some(framed);
                    }
                }
                ClientWsEvent::Ping(payload) => self.ws.send_pong(&payload).await,
                ClientWsEvent::Pong(_) => {}
                ClientWsEvent::Closed { .. } | ClientWsEvent::Eof => return None,
            }
        }
    }

    async fn opens(&mut self) -> Id {
        let (framed, open) = loop {
            let framed = self.hears().await.expect("connected");
            match &framed.frame {
                ServerFrame::TerminalOpen(open) => break (framed.clone(), open.clone()),
                // Another terminal goes on meanwhile.
                ServerFrame::TerminalLease(_) => {}
                frame => panic!("{frame:?}"),
            }
        };
        let terminal = TerminalRef { terminal_id: open.terminal_id.clone() };
        self.says(Some(framed.seq), AgentFrame::TerminalOpened(terminal)).await;
        self.last = Some(open.terminal_id.clone());
        open.terminal_id
    }

    async fn prints(&mut self, terminal: &Id, offset: u64, data: &[u8]) {
        self.says(
            None,
            AgentFrame::TerminalOutput(TerminalOutput {
                terminal_id: terminal.clone(),
                offset,
                data: Bytes(data.to_vec()),
                input_received: 0,
            }),
        )
        .await;
    }

    async fn closes(&mut self, terminal: &Id, reason: TerminalEnd, tree_ended: bool) {
        self.says(
            None,
            AgentFrame::TerminalClosed(TerminalClosed {
                terminal_id: terminal.clone(),
                reason,
                exit_code: (reason == TerminalEnd::Exited).then_some(7),
                tree_ended,
                output_dropped: false,
            }),
        )
        .await;
    }

    /// Everything that was typed until the server closes the terminal, which has to come, or until the connection is over.
    async fn typed_until_closed(&mut self, terminal: &Id) -> (Vec<u8>, bool) {
        let mut typed = Vec::new();
        while let Some(framed) = self.hears().await {
            match framed.frame {
                ServerFrame::TerminalInput(input) if input.terminal_id == *terminal => typed.extend(input.data.0),
                ServerFrame::TerminalClose(closed) if closed.terminal_id == *terminal => return (typed, true),
                _ => {}
            }
        }
        (typed, false)
    }
}

/// The page of an operator.
struct Page(TestWsClient);

impl Page {
    async fn says(&mut self, frame: Json) -> bool {
        self.0.try_send_text(frame.to_string().as_bytes()).await
    }

    async fn types(&mut self, offset: u64, text: &str) -> bool {
        self.says(json!({ "type": "input", "offset": offset, "data_b64": b64_encode(text.as_bytes()) })).await
    }

    /// The next frame. Pings are answered.
    async fn hears(&mut self) -> Result<Json, Option<u16>> {
        loop {
            match self.0.recv().await {
                ClientWsEvent::Text(bytes) => return Ok(serde_json::from_slice(&bytes).expect("JSON")),
                ClientWsEvent::Ping(payload) => {
                    let _ = tokio::time::timeout(Duration::from_secs(1), self.0.send_pong(&payload)).await;
                }
                ClientWsEvent::Pong(_) => {}
                ClientWsEvent::Closed { code, .. } => return Err(code),
                ClientWsEvent::Eof => return Err(None),
            }
        }
    }

    /// Everything that is said until the connection is over, and its code.
    async fn hears_to_the_end(&mut self) -> (Vec<Json>, Option<u16>) {
        let mut heard = Vec::new();
        loop {
            match self.hears().await {
                Ok(frame) => heard.push(frame),
                Err(code) => return (heard, code),
            }
        }
    }
}

struct Stage {
    world: World,
    admin: Account,
    cookie: String,
    tenant: Id,
    device: Id,
    key: SigningKey,
    pc: Pc,
}

impl Stage {
    async fn start(bounds: Bounds) -> Option<Self> {
        let world = World::start(bounds).await?;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Front desk", 0x21).await;
        until("the first look", || world.state().0.terminals.epoch().is_some()).await;
        let pc = Pc::connects(&world, &device, &key).await;
        Some(Self { world, admin, cookie, tenant, device, key, pc })
    }

    fn path(&self) -> String {
        format!("/api/v1/tenants/{}/devices/{}/terminal", self.tenant, self.device)
    }

    async fn asks(&self, cookie: &str) -> Page {
        let mut page = Page(
            TestWsClient::connect_operator(self.world.server.running.operator, CLIENT, &self.path(), cookie).await,
        );
        assert!(page.says(json!({ "type": "open", "shell": "cmd", "cols": 80, "rows": 25 })).await);
        page
    }

    /// Opens a terminal, with the agent's part in it.
    async fn opens(&mut self, cookie: &str) -> (Page, Id) {
        let mut page = self.asks(cookie).await;
        let terminal = self.pc.opens().await;
        let opened = page.hears().await.expect("opened");
        assert_eq!((&opened["type"], &opened["terminal_id"]), (&json!("opened"), &json!(terminal.as_str())));
        (page, terminal)
    }

    /// An operator with a role in the tenant, signed in.
    async fn member(&self, name: &str, role: Role) -> (Account, String) {
        let account = self.world.operator(name, false).await;
        self.world.give(&self.tenant, &self.admin, &account, role).await;
        let cookie = self.world.session(&account).await;
        (account, cookie)
    }

    async fn call(&self, method: &str, path: &str, cookie: &str, body: &Json) -> u16 {
        let body = (method != "DELETE").then(|| body.to_string());
        self.world.call(method, path, Some(cookie), body.as_deref()).await.status
    }

    /// The scope of the tenant, for what is done to the database outside the server's process.
    async fn scope(&self) -> TenantScope {
        TenantScope::for_operator(&self.world.db, &self.admin.id, &self.tenant)
            .await
            .expect("a lookup")
            .expect("a scope")
    }

    /// What the tenant's chain says of a terminal: each entry's action, reason and actor.
    async fn entries(&self, terminal: &Id) -> Vec<(String, Option<String>, bool)> {
        let entries = self.world.tenant_audit(&self.tenant, &self.admin).await;
        let is_about = |stored: &&ownrmm_proto::audit::StoredEntry| {
            stored.entry.target.as_ref().is_some_and(|(kind, id)| kind == "terminal" && id.as_ref() == Some(terminal))
        };
        entries
            .iter()
            .filter(is_about)
            .map(|stored| {
                let is_operator = matches!(stored.entry.actor, ownrmm_proto::audit::AuditActor::Operator(_));
                (stored.entry.action.clone(), detail_of(stored, "reason").map(str::to_owned), is_operator)
            })
            .collect()
    }

    /// Exactly one opening and one end, with this reason (RT-39).
    async fn is_recorded(&self, terminal: &Id, reason: &str) {
        let end = tokio::time::Instant::now() + PATIENCE;
        loop {
            let entries = self.entries(terminal).await;
            if entries.len() >= 2 {
                let by_operator = reason == "operator_closed";
                assert_eq!(
                    entries,
                    [
                        ("terminal.open".to_owned(), None, true),
                        ("terminal.close".to_owned(), Some(reason.to_owned()), by_operator)
                    ]
                );
                return;
            }
            assert!(tokio::time::Instant::now() < end, "never recorded as {reason}: {entries:?}");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    }

    /// What has to be true of every end (RT-10, RT-12, RT-57). The withdrawal has been answered. What is typed and printed from
    /// here on reaches nobody, the browser gets the code, the agent is told, and the record has the reason.
    async fn has_ended(&mut self, mut page: Page, terminal: &Id, reason: &str, code: u16) -> Vec<Json> {
        self.pc.prints(terminal, 0, b"LATE").await;
        let _ = page.types(0, "late\r").await;
        let (heard, closed) = tokio::time::timeout(PATIENCE, page.hears_to_the_end()).await.expect("closed in time");
        assert_eq!(closed, Some(code), "{reason}: {heard:?}");
        assert!(heard.iter().all(|frame| frame["type"] != "output"), "{reason}: {heard:?}");
        let (typed, _) =
            tokio::time::timeout(PATIENCE, self.pc.typed_until_closed(terminal)).await.expect("told in time");
        assert!(typed.is_empty(), "{reason}: {typed:?}");
        self.is_recorded(terminal, reason).await;
        heard
    }

    async fn is_open(&mut self, page: &mut Page, terminal: &Id, offset: u64) {
        self.pc.prints(terminal, offset, b"ok").await;
        let heard = loop {
            let frame = tokio::time::timeout(PATIENCE, page.hears()).await.expect("in time").expect("it is open");
            if frame["type"] == "output" {
                break frame;
            }
        };
        assert_eq!((heard["offset"].as_u64(), heard["data_b64"].as_str()), (Some(offset), Some("b2s")));
    }

    async fn over(self) {
        self.world.stop().await;
    }
}

async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let end = tokio::time::Instant::now() + PATIENCE;
    while !holds() {
        assert!(tokio::time::Instant::now() < end, "never: {what}");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Runs a test on a stage, if there is a database.
fn on_a_stage<F: Future<Output = ()>>(bounds: Bounds, test: impl FnOnce(Stage) -> F) {
    ownrmm_db::testing::run(async {
        if let Some(stage) = Stage::start(bounds).await {
            test(stage).await;
        }
    });
}

// ----------------------------------------------------------------------------------------------------- it works at all

#[test]
fn rt_43_a_terminal_from_the_page_to_the_shell_and_back() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        assert!(page.says(json!({ "type": "resize", "cols": 120, "rows": 40 })).await);
        assert!(page.types(0, "dir\r").await);
        let (mut typed, mut sized) = (Vec::new(), None);
        while typed != b"dir\r" || sized.is_none() {
            match stage.pc.hears().await.expect("connected").frame {
                ServerFrame::TerminalInput(input) => typed.extend(input.data.0),
                ServerFrame::TerminalResize(size) => sized = Some((size.cols, size.rows)),
                ServerFrame::TerminalLease(_) => {}
                frame => panic!("{frame:?}"),
            }
        }
        assert_eq!(sized, Some((120, 40)));
        stage.is_open(&mut page, &terminal, 0).await;
        assert!(page.says(json!({ "type": "ack", "received": 2 })).await);
        loop {
            if let ServerFrame::TerminalLease(lease) = stage.pc.hears().await.expect("connected").frame
                && lease.output_received == 2
            {
                break;
            }
        }
        // The last output comes before the end, and the end says how it was.
        stage.pc.prints(&terminal, 2, b"bye").await;
        stage.pc.closes(&terminal, TerminalEnd::Exited, false).await;
        let (heard, code) = page.hears_to_the_end().await;
        let heard: Vec<_> = heard.iter().filter(|frame| frame["type"] != "ack").collect();
        assert_eq!((heard.len(), &heard[0]["data_b64"], code), (2, &json!("Ynll"), Some(1000)));
        assert_eq!(*heard[1], json!({ "type": "ended", "reason": "exited", "exit_code": 7, "output_dropped": false }));
        // The agent did not see the whole tree end, which is an entry of its own (RT-39, item 4).
        let end = tokio::time::Instant::now() + PATIENCE;
        while stage.entries(&terminal).await.len() < 3 {
            assert!(tokio::time::Instant::now() < end, "no third entry");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        let actions: Vec<_> = stage.entries(&terminal).await.into_iter().map(|entry| entry.0).collect();
        assert_eq!(actions, ["terminal.open", "terminal.close", "terminal.tree_left"]);
        // The page of the device shows it (MT-243), the latest one, and no other device's page does.
        let (other, _) = enroll_device(&stage.world, &stage.cookie, &stage.tenant, "Site 2", 0x7e).await;
        let left_on = async |stage: &Stage, device: &Id| {
            let path = format!("/api/v1/tenants/{}/devices/{device}", stage.tenant);
            let shown = stage.world.call("GET", &path, Some(&stage.cookie), None).await;
            let shown: Json = serde_json::from_slice(&shown.body).expect("JSON");
            shown.get("terminal_tree_left_ms").expect("a member").as_u64()
        };
        let first = left_on(&stage, &stage.device).await.expect("a time");
        assert!((stage.world.now_ms() - 60_000..=stage.world.now_ms()).contains(&first), "{first}");
        assert_eq!(left_on(&stage, &other).await, None);
        stage.world.wall().advance_ms(5_000);
        let (mut page, terminal) = stage.opens(&cookie).await;
        stage.is_open(&mut page, &terminal, 0).await;
        stage.pc.closes(&terminal, TerminalEnd::Exited, false).await;
        page.hears_to_the_end().await;
        let end = tokio::time::Instant::now() + PATIENCE;
        while left_on(&stage, &stage.device).await.is_none_or(|left| left <= first) {
            assert!(tokio::time::Instant::now() < end, "the later one is not shown");
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        assert_eq!(left_on(&stage, &other).await, None);
        stage.over().await;
    });
}

/// RT-40: nothing that is typed or printed is anywhere but on its way.
#[test]
fn rt_40_what_is_typed_and_printed_is_in_no_log_and_in_no_table() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let marks = ["TYPED-hunter2-MARK", "PRINTED-hunter2-MARK"];
        assert!(page.types(0, marks[0]).await);
        stage.pc.prints(&terminal, 0, marks[1].as_bytes()).await;
        while !matches!(stage.pc.hears().await.expect("connected").frame, ServerFrame::TerminalInput(_)) {}
        while page.hears().await.expect("open")["type"] != "output" {}
        assert!(page.says(json!({ "type": "close" })).await);
        stage.closes_with(page, &terminal, "operator_closed", 1000).await;
        let log = stage.world.server.log.lines().join("\n");
        for mark in marks {
            for form in [mark.to_owned(), b64_encode(mark.as_bytes()), format!("{:?}", mark.as_bytes())] {
                assert!(!log.contains(form.trim_matches(['[', ']'])), "the log has {mark}");
                assert!(!stage.world.database.any_table_contains(&form).await, "a table has {mark}");
            }
        }
        stage.over().await;
    });
}

// ------------------------------------------------------------------------------------------- the table of RT-57, row by row

#[test]
fn rt_57_sign_out() {
    on_a_stage(bounds(), |mut stage| async move {
        let mine = stage.world.session(&stage.admin).await;
        let (page, terminal) = stage.opens(&mine).await;
        // Another session of the same operator goes on.
        let other = stage.cookie.clone();
        let (mut stays, second) = stage.opens(&other).await;
        assert_eq!(stage.call("DELETE", "/api/v1/session", &mine, &Json::Null).await, 204);
        stage.has_ended(page, &terminal, "signed_out", 4401).await;
        stage.is_open(&mut stays, &second, 0).await;
        stage.over().await;
    });
}

#[test]
fn rt_57_factor_changed_elsewhere() {
    on_a_stage(bounds(), |mut stage| async move {
        let mine = stage.world.session(&stage.admin).await;
        let (mut stays, second) = stage.opens(&mine).await;
        let mut passkey = Authenticator::new("laptop");
        let mut passkey_id = None;
        for way in 0..4 {
            let other = stage.world.session(&stage.admin).await;
            let (page, terminal) = stage.opens(&other).await;
            match way {
                0 => {
                    let body = json!({ "new_password": "another long password" });
                    assert_eq!(stage.call("PUT", "/api/v1/account/password", &mine, &body).await, 204);
                    stage.admin.password = "another long password".to_owned();
                }
                1 => {
                    let (info, _) = register_passkey(&stage.world, &mine, None, &mut passkey, "laptop").await;
                    passkey_id = Some(info.id);
                }
                2 => {
                    let path = format!("/api/v1/account/passkeys/{}", passkey_id.as_ref().expect("a passkey"));
                    assert_eq!(stage.call("DELETE", &path, &mine, &Json::Null).await, 204);
                }
                _ => replace_totp(&stage.world, &mine).await,
            }
            stage.has_ended(page, &terminal, "signed_out", 4401).await;
            stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
            // The one of the session that made the change is not touched (OA-40).
            stage.is_open(&mut stays, &second, way * 2).await;
        }
        stage.over().await;
    });
}

#[test]
fn rt_57_session_limits() {
    // Idle, the absolute limit, and a clock that goes back before the session's last use. The look of every 5 seconds is far
    // away here, so each is found because its millisecond came.
    for way in 0..3 {
        let bounds = Bounds { stream_auth_recheck_interval: Duration::from_secs(60), ..bounds() };
        on_a_stage(bounds, |mut stage| async move {
            let cookie = stage.cookie.clone();
            let (mut page, terminal) = stage.opens(&cookie).await;
            let world = &stage.world;
            let (idle, life) = (world.state().0.bounds.session_idle, world.state().0.bounds.session_lifetime);
            let ms = |time: Duration| u64::try_from(time.as_millis()).expect("small");
            match way {
                0 => {
                    // A use elsewhere moves the idle limit, and the terminal learns of it (RT-58, item 1).
                    world.wall().advance_ms(ms(idle) - 60_000);
                    assert_eq!(stage.call("POST", "/api/v1/session/activity", &cookie, &json!({})).await, 204);
                    stage.world.wall().advance_ms(120_000);
                    stage.is_open(&mut page, &terminal, 0).await;
                    stage.world.wall().advance_ms(ms(idle));
                }
                1 => {
                    let mut left = ms(life);
                    while left > 0 {
                        let step = left.min(ms(idle) - 60_000);
                        stage.world.wall().advance_ms(step);
                        left -= step;
                        let status = stage.call("POST", "/api/v1/session/activity", &cookie, &json!({})).await;
                        assert_eq!(status, if left == 0 { 401 } else { 204 });
                    }
                }
                _ => {
                    let now = stage.world.now_ms();
                    stage.world.wall().set_ms(now - 600_000);
                }
            }
            let heard = stage.closes_with(page, &terminal, "session_expired", 4401).await;
            assert!(heard.iter().all(|frame| frame["type"] == "ending_soon" || frame["type"] == "ack"), "{heard:?}");
            stage.over().await;
        });
    }
}

/// The absolute limit alone, nearer than the idle one from the start: it is found at its own time.
#[test]
fn rt_57_the_absolute_limit_alone_ends_it_too() {
    let bounds = Bounds {
        session_lifetime: Duration::from_secs(30 * 60),
        stream_auth_recheck_interval: Duration::from_secs(60),
        ..bounds()
    };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.world.session(&stage.admin).await;
        let (mut page, terminal) = stage.opens(&cookie).await;
        stage.world.wall().advance_ms(29 * 60_000);
        let soon = page.hears().await.expect("open");
        assert_eq!((soon["type"].as_str(), soon["reason"].as_str()), (Some("ending_soon"), Some("session_expired")));
        stage.is_open(&mut page, &terminal, 0).await;
        stage.world.wall().advance_ms(60_000);
        stage.closes_with(page, &terminal, "session_expired", 4401).await;
        stage.over().await;
    });
}

/// RT-9, item 1; RT-48: somebody else ended the row. This server ends the terminal and writes nothing about it.
#[test]
fn rt_48_a_row_that_another_has_ended_ends_the_terminal() {
    let bounds = Bounds { stream_auth_recheck_interval: Duration::from_millis(500), ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let mut tx = stage.scope().await.begin(&stage.world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("the tenant");
        let now_ms = stage.world.now_ms();
        let ending = TerminalEnding {
            reason: TerminalEndReason::ServerRestart,
            detail: None,
            exit_code: None,
            ended_ms: now_ms,
        };
        let system = ownrmm_proto::audit::AuditActor::System;
        assert!(tx.end_terminal(&stage.device, &terminal, &ending, system, now_ms).await.expect("ended"));
        tx.commit().await.expect("committed");
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("server_stopping"), Some(1001)));
        assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true));
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
        stage.is_recorded(&terminal, "server_restart").await;
        stage.over().await;
    });
}

/// MT-240, items 1 and 2: once the agent has nothing of a terminal any more its places are free, though its end cannot be
/// recorded yet and its name stays.
#[test]
fn mt_240_places_are_free_while_an_end_waits_to_be_recorded() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let first = stage.opens(&cookie).await;
        let second = stage.opens(&cookie).await;
        let terminals = Arc::clone(&stage.world.state().0.terminals);
        let takes = |stage: &Stage| {
            let id = || new_id().expect("an id");
            terminals.take(crate::terminal_registry::Owner {
                terminal: id(),
                operator: id(),
                session: id(),
                role: Role::TenantAdmin,
                tenant: stage.tenant.clone(),
                device: stage.device.clone(),
            })
        };
        assert!(takes(&stage).is_err(), "two are open");
        stage.world.database.refuse_writes("audit_events", Some("XX000")).await;
        let mut taken = None;
        for ((page, terminal), exits) in [(first, false), (second, true)] {
            if exits {
                stage.pc.closes(&terminal, TerminalEnd::Exited, true).await;
                until("its place is free", || takes(&stage).is_ok()).await;
                drop(page);
            } else {
                drop(page);
                stage.pc.typed_until_closed(&terminal).await;
                assert!(takes(&stage).is_err(), "it is closing");
                stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
                until("its place is free", || takes(&stage).is_ok()).await;
                // Taken again for the next turn.
                taken = takes(&stage).ok();
            }
            assert!(terminals.names().contains(&terminal), "its name stays");
        }
        stage.world.database.refuse_writes("audit_events", None).await;
        drop(taken);
        until("all are recorded", || terminals.names().is_empty()).await;
        stage.over().await;
    });
}

impl Stage {
    /// As [`Self::has_ended`], for an end that the server finds by judging: what is printed meanwhile may still be shown, as long
    /// as the last judgement allows it.
    async fn closes_with(&mut self, mut page: Page, terminal: &Id, reason: &str, code: u16) -> Vec<Json> {
        let (heard, closed) = tokio::time::timeout(PATIENCE, page.hears_to_the_end()).await.expect("closed in time");
        assert_eq!(closed, Some(code), "{reason}: {heard:?}");
        let (typed, _) =
            tokio::time::timeout(PATIENCE, self.pc.typed_until_closed(terminal)).await.expect("told in time");
        assert!(typed.is_empty(), "{reason}: {typed:?}");
        self.is_recorded(terminal, reason).await;
        heard
    }
}

#[test]
fn rt_57_operator_changed() {
    for way in 0..4 {
        on_a_stage(bounds(), |mut stage| async move {
            // Disabled, no `super_admin` any more, recovered, and made one. Somebody else changes them.
            let other = stage.world.operator("other", way != 3).await;
            if way == 3 {
                stage.world.give(&stage.tenant, &stage.admin, &other, Role::TenantAdmin).await;
            }
            let theirs = stage.world.session(&other).await;
            let (page, terminal) = stage.opens(&theirs).await;
            let path = format!("/api/v1/operators/{}", other.id);
            let mine = stage.world.session(&stage.admin).await;
            let change = |is_super_admin: bool, disabled: bool| json!({ "email": other.email, "display_name": "other", "is_super_admin": is_super_admin, "disabled": disabled });
            let status = match way {
                0 => stage.call("PUT", &path, &mine, &change(true, true)).await,
                1 => stage.call("PUT", &path, &mine, &change(false, false)).await,
                3 => stage.call("PUT", &path, &mine, &change(true, false)).await,
                _ => {
                    let body = json!({ "recover": true, "setup_lifetime_s": null });
                    stage.call("POST", &format!("{path}/setup-token"), &mine, &body).await
                }
            };
            assert!((200..300).contains(&status), "way {way}: {status}");
            stage.has_ended(page, &terminal, "operator_changed", 4401).await;
            stage.over().await;
        });
    }
}

/// As `ownrmm-cli operator recover` does it: another process ends the sessions.
#[test]
fn rt_57_recovered_outside() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (page, terminal) = stage.opens(&cookie).await;
        let mut tx = PlatformTx::begin(&stage.world.db).await.expect("begin");
        assert!(tx.revoke_sessions(&stage.admin.id, stage.world.now_ms()).await.expect("revoked") > 0);
        tx.commit().await.expect("committed");
        stage.closes_with(page, &terminal, "signed_out", 4401).await;
        stage.over().await;
    });
}

/// RT-9, item 1; MT-242, item 1: each fact is judged by itself, for whoever changes one without this server's process.
#[test]
fn rt_57_what_changes_outside_the_process_is_found_by_judging() {
    for way in 0..7 {
        let bounds = Bounds { stream_auth_recheck_interval: Duration::from_millis(500), ..bounds() };
        on_a_stage(bounds, |mut stage| async move {
            stage.allows_technicians(true).await;
            let (account, theirs) = match way {
                0 => {
                    let other = stage.world.operator("other", true).await;
                    let cookie = stage.world.session(&other).await;
                    (other, cookie)
                }
                3 => stage.member("tess", Role::Technician).await,
                _ => stage.member("dana", Role::TenantAdmin).await,
            };
            let (page, terminal) = stage.opens(&theirs).await;
            let database = &stage.world.database;
            let (reason, code) = match way {
                0 => {
                    // With a role in the tenant that would do for itself.
                    stage.world.give(&stage.tenant, &stage.admin, &account, Role::TenantAdmin).await;
                    database.demote_super_admin(&account.id).await;
                    ("operator_changed", 4401)
                }
                1 => {
                    database.change_operator(&account.id, "disabled_at = now()").await;
                    ("operator_changed", 4401)
                }
                2 => {
                    database.change_operator(&account.id, "is_super_admin = true").await;
                    ("operator_changed", 4401)
                }
                3 => {
                    stage.world.give(&stage.tenant, &stage.admin, &account, Role::Auditor).await;
                    ("role_lost", 4403)
                }
                4 => {
                    database.change_device(&stage.device, "revoked_at = now()").await;
                    ("device_revoked", 4403)
                }
                5 => {
                    database.change_device(&stage.device, "agent_removed_at = now()").await;
                    ("agent_removed", 4403)
                }
                _ => {
                    let mut tx = stage.scope().await.begin(&stage.world.db).await.expect("begin");
                    tx.lock_tenant(Hold::Exclusive).await.expect("the tenant");
                    tx.archive_tenant(&stage.admin.id, stage.world.now_ms()).await.expect("archived");
                    tx.commit().await.expect("committed");
                    ("tenant_archived", 4403)
                }
            };
            stage.closes_with(page, &terminal, reason, code).await;
            stage.over().await;
        });
    }
}

#[test]
fn rt_57_role_lost() {
    // Removed, lowered to an auditor, and lowered to a technician where technicians may open terminals.
    for role in [None, Some("auditor"), Some("technician")] {
        on_a_stage(bounds(), |mut stage| async move {
            stage.allows_technicians(true).await;
            let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
            let (page, terminal) = stage.opens(&theirs).await;
            let mine = stage.world.session(&stage.admin).await;
            let path = format!("/api/v1/tenants/{}/roles", stage.tenant);
            let body = json!({ "email": account.email, "role": role });
            assert_eq!(stage.call("PUT", &path, &mine, &body).await, 204);
            stage.has_ended(page, &terminal, "role_lost", 4403).await;
            stage.over().await;
        });
    }
    // The same outside the server's process: found by the look, though nothing is typed.
    let bounds_of_a_look = Bounds { stream_auth_recheck_interval: Duration::from_millis(500), ..bounds() };
    on_a_stage(bounds_of_a_look, |mut stage| async move {
        let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
        let (page, terminal) = stage.opens(&theirs).await;
        stage.world.give(&stage.tenant, &stage.admin, &account, Role::Auditor).await;
        stage.closes_with(page, &terminal, "role_lost", 4403).await;
        stage.over().await;
    });
    // And by the judgement of what is typed.
    on_a_stage(bounds(), |mut stage| async move {
        let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
        let (mut page, terminal) = stage.opens(&theirs).await;
        stage.world.give(&stage.tenant, &stage.admin, &account, Role::Auditor).await;
        assert!(page.types(0, "format c:\r").await);
        stage.closes_with(page, &terminal, "role_lost", 4403).await;
        stage.over().await;
    });
}

impl Stage {
    async fn allows_technicians(&self, allowed: bool) {
        let cookie = self.world.session(&self.admin).await;
        let path = format!("/api/v1/tenants/{}/terminal-policy", self.tenant);
        assert_eq!(self.call("PUT", &path, &cookie, &json!({ "technician_terminals": allowed })).await, 200);
    }
}

#[test]
fn rt_57_terminals_disabled() {
    on_a_stage(bounds(), |mut stage| async move {
        stage.allows_technicians(true).await;
        let (_, technician) = stage.member("tess", Role::Technician).await;
        let (_, admin) = stage.member("dana", Role::TenantAdmin).await;
        let (page, terminal) = stage.opens(&technician).await;
        let (mut stays, second) = stage.opens(&admin).await;
        stage.allows_technicians(false).await;
        stage.has_ended(page, &terminal, "terminals_disabled", 4403).await;
        stage.is_open(&mut stays, &second, 0).await;

        // Outside the server's process it is found by judging.
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        stage.allows_technicians(true).await;
        let technician_again = {
            let account = stage.world.operator("theo", false).await;
            stage.world.give(&stage.tenant, &stage.admin, &account, Role::Technician).await;
            stage.world.session(&account).await
        };
        let (page, terminal) = stage.opens(&technician_again).await;
        let mut tx = stage.scope().await.begin(&stage.world.db).await.expect("begin");
        tx.lock_tenant(Hold::Exclusive).await.expect("the tenant");
        tx.set_technician_terminals(false, stage.world.now_ms()).await.expect("set");
        tx.commit().await.expect("committed");
        stage.closes_with(page, &terminal, "terminals_disabled", 4403).await;
        stage.over().await;
    });
}

#[test]
fn rt_57_signed_mode() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.world.session(&stage.admin).await;
        let list = list_file(&stage.tenant, 1, 5, stage.world.now_ms(), &[(2, "Tech")]);
        let signing = format!("/api/v1/tenants/{}/signing", stage.tenant);
        assert_eq!(stage.call("PUT", &signing, &cookie, &json!({ "file": list, "replace_root": false })).await, 200);
        let (page, terminal) = stage.opens(&cookie).await;
        let mode = format!("/api/v1/tenants/{}/signed-mode", stage.tenant);
        assert_eq!(stage.call("PUT", &mode, &cookie, &json!({ "required": true })).await, 200);
        stage.has_ended(page, &terminal, "signed_mode", 4403).await;
        // No other opens there, whoever asks.
        let reply = stage.world.call("GET", &stage.path(), Some(&cookie), None).await;
        assert_eq!(reply.status, 409);
        stage.over().await;
    });
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (page, terminal) = stage.opens(&cookie).await;
        stage.world.database.sign_scripts_only(&stage.tenant).await;
        stage.closes_with(page, &terminal, "signed_mode", 4403).await;
        stage.over().await;
    });
}

#[test]
fn rt_57_tenant_archived() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.world.session(&stage.admin).await;
        let (page, terminal) = stage.opens(&cookie).await;
        let path = format!("/api/v1/tenants/{}/archive", stage.tenant);
        assert_eq!(stage.call("POST", &path, &cookie, &json!({})).await, 200);
        stage.has_ended(page, &terminal, "tenant_archived", 4403).await;
        // Its entry is before the archive's own, which is the last of the chain (MT-160, item 3).
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        assert_eq!(entries.last().expect("entries").entry.action, "tenant.archive");
        assert_eq!(stage.world.call("GET", &stage.path(), Some(&cookie), None).await.status, 409);
        stage.over().await;
    });
}

#[test]
fn rt_57_device_gone() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.world.session(&stage.admin).await;
        let (mut page, terminal) = stage.opens(&cookie).await;
        let path = format!("/api/v1/tenants/{}/devices/{}/revoke", stage.tenant, stage.device);
        assert_eq!(stage.call("POST", &path, &cookie, &json!({})).await, 200);
        // The device's own connection is closed as well, so nobody can speak for it any more.
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard.len(), code), (0, Some(4403)));
        assert_eq!(stage.pc.typed_until_closed(&terminal).await.0, b"");
        stage.is_recorded(&terminal, "device_revoked").await;
        assert_eq!(stage.world.call("GET", &stage.path(), Some(&cookie), None).await.status, 409);
        stage.over().await;
    });
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (page, terminal) = stage.opens(&cookie).await;
        let report = AgentUninstallReport {
            report_id: new_id().expect("an id"),
            source: UninstallSource::Local,
            request_id: None,
            mechanism: UninstallMechanism::ServiceCommand,
            actor: UninstallActorReport { kind: UninstallActorKind::Unknown, name: None, sid: None },
            collected_at_ms: stage.world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
        };
        stage.pc.says(None, AgentFrame::AgentUninstallReport(Box::new(report))).await;
        stage.closes_with(page, &terminal, "agent_removed", 4403).await;
        stage.over().await;
    });
}

/// MT-240, item 3: the change was announced and is not known to be committed, so the terminal ends all the same. The end is
/// recorded once the database takes entries again, with the time that it had (RT-39, item 3).
#[test]
fn rt_57_unknown_outcome() {
    on_a_stage(bounds(), |mut stage| async move {
        let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
        let (page, terminal) = stage.opens(&theirs).await;
        let mine = stage.world.session(&stage.admin).await;
        stage.world.database.refuse_writes("audit_events", Some("XX000")).await;
        let path = format!("/api/v1/tenants/{}/roles", stage.tenant);
        let status = stage.call("PUT", &path, &mine, &json!({ "email": account.email, "role": null })).await;
        assert!(status >= 500, "{status}");
        let mut page = page;
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!(code, Some(1001));
        assert_eq!(
            heard,
            [json!({ "type": "ended", "reason": "server_error", "exit_code": null, "output_dropped": false })]
        );
        assert_eq!(stage.entries(&terminal).await.len(), 1, "it cannot be written yet");
        assert!(stage.world.state().0.terminals.names().contains(&terminal), "and is not forgotten");
        let ended_by = stage.world.now_ms();
        stage.world.wall().advance_ms(100_000);
        stage.world.database.refuse_writes("audit_events", None).await;
        stage.is_recorded(&terminal, "server_error").await;
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        let ended = entries.last().and_then(|stored| stored.entry.detail.get("ended_ms").cloned());
        let Some(ownrmm_proto::json::Value::Int(ended_ms)) = ended else { panic!("{ended:?}") };
        assert!(u64::try_from(ended_ms).expect("a time") <= ended_by, "the time of the end and not of the entry");
        until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
        stage.over().await;
    });
}

/// MT-160, item 4; MT-241: another server on the same database gets the fence. It ends the row, and the first one ends its
/// terminal, records nothing and opens none any more.
#[test]
fn rt_57_another_server() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let first = stage.epoch();
        // The first one loses its connection and is slow to come back.
        stage.world.state().0.scheduler.set_pause_listener(true);
        assert!(stage.world.database.terminate_listener_backends().await > 0);
        until("the fence is lost", || stage.world.state().0.terminals.epoch().is_none()).await;
        until("and presence with it", || stage.world.state().0.presence.epoch().is_none()).await;
        let mut waits = stage.asks(&cookie).await;
        let refused = [json!({ "type": "refused", "reason": "server_error" })];
        assert_eq!(waits.hears_to_the_end().await, (refused.to_vec(), Some(1001)));
        let url = stage.world.database.web_url();
        let other = TestServer::start_on_both(bounds(), &url, Vec::new(), Vec::new()).await;
        until("the other's look", || other.running.state.0.terminals.epoch().is_some()).await;
        assert!(other.running.state.0.terminals.epoch() > Some(first));

        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("server_stopping"), Some(1001)));
        assert!(stage.pc.typed_until_closed(&terminal).await.1);
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
        // One end, and it is the other server's.
        stage.is_recorded(&terminal, "server_restart").await;
        // The first one does not get the epoch while the other has the fence.
        stage.world.state().0.scheduler.set_pause_listener(false);
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(stage.world.state().0.terminals.epoch(), None);
        assert!(other.stop().await);
        until("a new epoch", || stage.world.state().0.terminals.epoch().is_some()).await;
        stage.over().await;
    });
}

/// A server that has never had the fence looks for nothing, takes no epoch and opens nothing (MT-241).
#[test]
fn mt_241_an_epoch_that_somebody_else_took_ends_what_is_open() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        take_presence_epoch(&stage.world.db).await.expect("an epoch from outside");
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("server_stopping"), Some(1001)));
        assert!(stage.pc.typed_until_closed(&terminal).await.1);
        let mut second = stage.asks(&cookie).await;
        let (heard, _) = second.hears_to_the_end().await;
        assert_eq!(heard, [json!({ "type": "refused", "reason": "server_error" })]);
        assert_eq!(stage.entries(&terminal).await.len(), 1);
        stage.over().await;
    });
}

#[test]
fn rt_57_server_stops() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let Stage { world, admin, tenant, mut pc, .. } = stage;
        let World { database, server, db } = world;
        let told = pc.typed_until_closed(&terminal);
        // The entry has to wait a moment, and the stop waits for it.
        let held = database.hold_table("audit_chain_heads").await;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(1_500)).await;
            held.give_back().await;
        });
        // The agent is told, or its connection ends, which ends its terminal as well.
        let (stopped, (heard, code), (typed, _)) = tokio::join!(server.stop(), page.hears_to_the_end(), told);
        assert!(typed.is_empty());
        assert!(stopped, "inside the time to drain");
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("server_stopping"), Some(1001)));
        // It was in the record before the server let go of the database (RT-42).
        let scope = TenantScope::for_operator(&db, &admin.id, &tenant).await.expect("a lookup").expect("a scope");
        let mut tx = scope.begin_read(&db).await.expect("begin");
        let entries = tx.audit_entries(0, 500).await.expect("entries");
        let last = entries.last().expect("an entry");
        assert_eq!(
            (last.entry.action.as_str(), detail_of(last, "reason")),
            ("terminal.close", Some("server_stopping"))
        );
        assert_eq!(last.entry.target.as_ref().and_then(|target| target.1.clone()), Some(terminal));
        assert_eq!(entries.iter().filter(|stored| stored.entry.action == "terminal.close").count(), 1);
        drop(tx);
        db.close().await;
        database.destroy().await;
    });
}

impl Stage {
    /// An open row that no task of this server is responsible for, as one that crashed leaves it.
    async fn leaves_a_row(&self, epoch: u64) -> Id {
        let id = new_id().expect("an id");
        let mut tx = self.scope().await.begin(&self.world.db).await.expect("begin");
        tx.lock_tenant(Hold::Shared).await.expect("the tenant");
        tx.lock_devices_for_run(std::slice::from_ref(&self.device)).await.expect("the device");
        let new = NewTerminal {
            id: id.clone(),
            device: self.device.clone(),
            operator: self.admin.id.clone(),
            shell: TerminalShell::Cmd,
            epoch,
        };
        tx.open_terminal(&new, self.world.now_ms()).await.expect("a row");
        tx.commit().await.expect("committed");
        id
    }

    fn epoch(&self) -> u64 {
        self.world.state().0.terminals.epoch().expect("an epoch")
    }
}

/// The next server ends what a killed one left open, before it opens a terminal itself (MT-160, item 4).
#[test]
fn rt_57_server_killed() {
    on_a_stage(bounds(), |mut stage| async move {
        let left = stage.leaves_a_row(stage.epoch()).await;
        let builtins = ownrmm_policy::DefenderBuiltins::default();
        stage.world = stage.world.restart_with_builtins(bounds(), builtins).await;
        until("the first look", || stage.world.state().0.terminals.epoch().is_some()).await;
        // The look is over, and with it the row.
        assert_eq!(stage.entries(&left).await.len(), 2);
        stage.is_recorded(&left, "server_restart").await;
        stage.over().await;
    });
}

#[test]
fn rt_57_task_failed() {
    let bounds = Bounds { terminal_sweep_interval: Duration::from_millis(100), ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        // One whose name nobody holds, beside one that is open.
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let left = stage.leaves_a_row(stage.epoch()).await;
        stage.is_recorded(&left, "server_error").await;
        stage.is_open(&mut page, &terminal, 0).await;
        assert_eq!(stage.entries(&terminal).await.len(), 1);

        // A task that panics after its commit: the browser hears that it is over, and the look finds the row.
        *stage.world.state().0.terminal_hook.lock().expect("the hook") =
            Some(TerminalHook { panics: true, ..TerminalHook::default() });
        let mut lost = stage.asks(&cookie).await;
        assert_eq!(lost.hears_to_the_end().await, (Vec::new(), Some(1001)));
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        let opened = entries.iter().rev().find(|stored| stored.entry.action == "terminal.open").expect("an opening");
        let its_name = opened.entry.target.as_ref().and_then(|target| target.1.clone()).expect("a name");
        assert_ne!(its_name, terminal);
        stage.is_recorded(&its_name, "server_error").await;

        // One that fails while its shell runs: the agent is told, and the browser too.
        let hook = TerminalHook::default();
        hook.proceed.notify_one();
        *stage.world.state().0.terminal_hook.lock().expect("the hook") = Some(hook.clone());
        let (mut page, terminal) = stage.opens(&cookie).await;
        hook.fails.store(true, std::sync::atomic::Ordering::SeqCst);
        assert_eq!(page.hears_to_the_end().await, (Vec::new(), Some(1001)));
        assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true));
        stage.is_recorded(&terminal, "server_error").await;
        stage.over().await;
    });
}

#[test]
fn rt_57_database_silent() {
    let bounds = Bounds { stream_auth_recheck_interval: Duration::from_millis(600), ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let held = stage.world.database.hold_table("terminals").await;
        let since = tokio::time::Instant::now();
        // What is printed from here on is not shown once the last judgement is too old (RT-9, item 3).
        tokio::time::sleep(Duration::from_millis(700)).await;
        stage.pc.prints(&terminal, 0, b"LATE").await;
        let (heard, code) = page.hears_to_the_end().await;
        assert!(since.elapsed() < Duration::from_secs(8), "its own limit, and not a later one");
        assert!(heard.iter().all(|frame| frame["type"] != "output"), "{heard:?}");
        assert_eq!((heard.last().expect("a frame")["reason"].as_str(), code), (Some("server_error"), Some(1001)));
        held.give_back().await;
        stage.is_recorded(&terminal, "server_error").await;
        stage.over().await;
    });
    // The same for what is typed, which has a limit of its own (RT-8, item 3).
    let bounds = Bounds {
        stream_auth_recheck_interval: Duration::from_secs(60),
        terminal_judgement_timeout: Duration::from_millis(400),
        ..super::terminal_authority::bounds()
    };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let held = stage.world.database.hold_table("terminals").await;
        assert!(page.types(0, "dir\r").await);
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard.last().expect("a frame")["reason"].as_str(), code), (Some("server_error"), Some(1001)));
        assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true));
        held.give_back().await;
        stage.is_recorded(&terminal, "server_error").await;
        stage.over().await;
    });
}

#[test]
fn rt_57_browser_gone() {
    let bounds = Bounds {
        terminal_ping_interval: Duration::from_millis(100),
        terminal_browser_silence: Duration::from_millis(700),
        ..bounds()
    };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        // It leaves.
        let (page, terminal) = stage.opens(&cookie).await;
        drop(page);
        assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true));
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        stage.is_recorded(&terminal, "browser_lost").await;
        // It is there and says nothing, not even a pong.
        let (silent, terminal) = stage.opens(&cookie).await;
        assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true));
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        stage.is_recorded(&terminal, "browser_lost").await;
        drop(silent);
        stage.over().await;
    });

    // It breaks a rule. Each has its code (RT-48).
    let input = |offset: u64, data: &str| json!({ "type": "input", "offset": offset, "data_b64": data }).to_string();
    let cases = [
        ("a gap", input(5, "YQ"), 4400),
        ("no bytes", input(0, ""), 4400),
        ("not base64url", input(0, "a+b/"), 4400),
        ("text as an answer", json!({ "type": "answer", "offset": 0, "data_b64": "Y2FsYw" }).to_string(), 4400),
        ("a second open", json!({ "type": "open", "shell": "cmd", "cols": 80, "rows": 25 }).to_string(), 4400),
        ("too wide", json!({ "type": "resize", "cols": 501, "rows": 25 }).to_string(), 4400),
        ("a confirmation of nothing", json!({ "type": "ack", "received": 1 }).to_string(), 4400),
        ("an unknown frame", json!({ "type": "attach", "terminal_id": "x" }).to_string(), 4400),
        ("a member too many", json!({ "type": "close", "terminal_id": "x" }).to_string(), 4400),
        ("no JSON", "hello".to_owned(), 4400),
        ("over 8 KiB", format!("{:9000}", "{}"), 4413),
    ];
    on_a_stage(super::terminal_authority::bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        for (what, frame, code) in cases {
            let (mut page, terminal) = stage.opens(&cookie).await;
            assert!(page.0.try_send_text(frame.as_bytes()).await, "{what}");
            assert_eq!(page.hears_to_the_end().await, (Vec::new(), Some(code)), "{what}");
            assert_eq!(stage.pc.typed_until_closed(&terminal).await, (Vec::new(), true), "{what}");
            stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
            stage.is_recorded(&terminal, "protocol_error").await;
        }
        let (mut page, terminal) = stage.opens(&cookie).await;
        for _ in 0..150 {
            if !page.says(json!({ "type": "keep" })).await {
                break;
            }
        }
        assert_eq!(page.hears_to_the_end().await.1, Some(4429));
        stage.is_recorded(&terminal, "protocol_error").await;
        stage.over().await;
    });
}

#[test]
fn rt_57_ends_by_itself() {
    let bounds = Bounds { terminal_idle_s: 60, terminal_life_s: 100, channel_errors_per_minute: 1_000, ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        assert!(page.says(json!({ "type": "close" })).await);
        let heard = stage.closes_with(page, &terminal, "operator_closed", 1000).await;
        assert_eq!(heard.last().expect("a frame")["type"], "ended");
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;

        // Both limits are under two minutes here, so the page is told at once, and again when an act moves the first.
        let (mut page, terminal) = stage.opens(&cookie).await;
        let mut told = Vec::new();
        while told.len() < 2 {
            let frame = page.hears().await.expect("open");
            assert_eq!(frame["type"], "ending_soon");
            told.push(frame["reason"].as_str().expect("a reason").to_owned());
        }
        assert_eq!(told, ["idle", "life_over"]);
        stage.pushes_the_clock(50).await;
        assert!(page.says(json!({ "type": "keep" })).await);
        let again = page.hears().await.expect("open");
        assert_eq!((again["type"].as_str(), again["reason"].as_str()), (Some("ending_soon"), Some("idle")));
        // The clock of the server goes on by itself as well, so there is room for that.
        stage.pushes_the_clock(40).await;
        assert_eq!(stage.entries(&terminal).await.len(), 1, "60 seconds since the last act are not over");
        stage.pushes_the_clock(10).await;
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard.last().expect("a frame")["reason"].as_str(), code), (Some("life_over"), Some(1000)));
        stage.is_recorded(&terminal, "life_over").await;
        stage.pc.typed_until_closed(&terminal).await;
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;

        let (mut page, terminal) = stage.opens(&cookie).await;
        stage.pushes_the_clock(60).await;
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard.last().expect("a frame")["reason"].as_str(), code), (Some("idle"), Some(1000)));
        stage.is_recorded(&terminal, "idle").await;
        stage.over().await;
    });
}

/// RT-27: two minutes before, and with the time at which it ends.
#[test]
fn rt_27_the_page_is_told_two_minutes_before() {
    let bounds = Bounds { terminal_idle_s: 300, channel_errors_per_minute: 1_000, ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, _) = stage.opens(&cookie).await;
        stage.pushes_the_clock(165).await;
        // Nothing yet: what the shell prints is the first thing that the page hears.
        stage.pc.prints_to(&mut page).await;
        stage.pushes_the_clock(16).await;
        let told = page.hears().await.expect("open");
        assert_eq!((told["type"].as_str(), told["reason"].as_str()), (Some("ending_soon"), Some("idle")));
        let left = told["at_ms"].as_u64().expect("a time").saturating_sub(stage.world.now_ms());
        assert!((100_000..=120_000).contains(&left), "{left}");
        stage.over().await;
    });
}

/// RT-48: each end that the agent names, or that it leaves to be found, with its record and what the page hears.
#[test]
fn rt_57_the_agent_ends_it() {
    use TerminalEnd as End;
    let cases = [
        (End::Closed, "failed", 1001),
        (End::LeaseExpired, "lease_expired", 1001),
        (End::Idle, "idle", 1000),
        (End::LifeOver, "life_over", 1000),
        (End::Failed, "failed", 1001),
        (End::Protocol, "protocol_error", 1001),
        (End::Stopping, "agent_stopping", 1001),
        (End::Suspended, "suspended", 1001),
        (End::Exited, "exited", 1000),
    ];
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        for (end, reason, code) in cases {
            let (mut page, terminal) = stage.opens(&cookie).await;
            stage.pc.closes(&terminal, end, true).await;
            let (heard, closed) = page.hears_to_the_end().await;
            let exit_code = (end == End::Exited).then_some(7);
            let ended = json!({ "type": "ended", "reason": reason, "exit_code": exit_code, "output_dropped": false });
            assert_eq!((heard, closed), (vec![ended], Some(code)), "{end:?}");
            stage.is_recorded(&terminal, reason).await;
        }
        // It opens none in its time.
        let mut page = stage.asks(&cookie).await;
        let framed = stage.pc.hears().await.expect("connected");
        let ServerFrame::TerminalOpen(open) = framed.frame else { panic!("{:?}", framed.frame) };
        stage.world.state().0.clock.advance_ms(10_000);
        let refused = json!({ "type": "refused", "reason": "no_answer" });
        assert_eq!(page.hears_to_the_end().await, (vec![refused], Some(1001)));
        stage.is_recorded(&open.terminal_id, "no_answer").await;
        assert!(stage.pc.typed_until_closed(&open.terminal_id).await.1);
        // Its connection ends.
        let (mut page, terminal) = stage.opens(&cookie).await;
        let gone = TestWsClient::connect(stage.world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
        drop(std::mem::replace(&mut stage.pc.ws, gone));
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("agent_lost"), Some(1001)));
        stage.is_recorded(&terminal, "agent_lost").await;
        stage.over().await;
    });
}

/// RT-12, item 1: a shell exits, and its last output is still on its way to the page. The record is the exit in every case. A
/// withdrawal, a judgement that fails and five seconds each end the delivery, and nothing of it is shown then.
#[test]
fn rt_12_what_comes_after_an_exit_ends_only_the_delivery() {
    for way in 0..3 {
        let bounds = Bounds { stream_auth_recheck_interval: Duration::from_secs(60), ..bounds() };
        on_a_stage(bounds, |mut stage| async move {
            let mine = stage.world.session(&stage.admin).await;
            let (mut page, terminal) = stage.opens(&mine).await;
            // From here on nobody can judge, and the session is past its limit as far as the terminal knows. So everything
            // that is printed is held.
            let held = stage.world.database.hold_table("terminals").await;
            let idle = u64::try_from(stage.world.state().0.bounds.session_idle.as_millis()).expect("small");
            stage.world.wall().advance_ms(idle - 1_000);
            assert_eq!(stage.call("POST", "/api/v1/session/activity", &mine, &json!({})).await, 204);
            stage.world.wall().advance_ms(2_000);
            for n in 0..4_u64 {
                stage.pc.prints(&terminal, n * 4, b"LATE").await;
            }
            stage.pc.closes(&terminal, TerminalEnd::Exited, true).await;
            tokio::time::sleep(Duration::from_millis(300)).await;
            let (last, code) = match way {
                0 => {
                    assert_eq!(stage.call("DELETE", "/api/v1/session", &mine, &Json::Null).await, 204);
                    (None, 4401)
                }
                1 => {
                    // It judges again, and the session has really ended by now.
                    stage.world.wall().advance_ms(idle);
                    (None, 4401)
                }
                _ => {
                    stage.world.state().0.clock.advance_ms(5_000);
                    (Some(json!({ "type": "ended", "reason": "exited", "exit_code": 7, "output_dropped": true })), 1000)
                }
            };
            let mut held = Some(held);
            if way == 1 {
                held.take().expect("held").give_back().await;
            }
            let (mut heard, closed) = page.hears_to_the_end().await;
            // That the session is about to end was said before.
            heard.retain(|frame| frame["type"] != "ending_soon");
            assert_eq!((heard, closed), (last.into_iter().collect(), Some(code)), "way {way}");
            if let Some(held) = held {
                held.give_back().await;
            }
            stage.is_recorded(&terminal, "exited").await;
            until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
            stage.over().await;
        });
    }
    // And with nobody in its way everything is shown, though the limit had passed for a moment: another request renewed it.
    let bounds = Bounds { stream_auth_recheck_interval: Duration::from_secs(60), ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let mine = stage.world.session(&stage.admin).await;
        let (mut page, terminal) = stage.opens(&mine).await;
        let held = stage.world.database.hold_table("platform_state").await;
        let idle = u64::try_from(stage.world.state().0.bounds.session_idle.as_millis()).expect("small");
        stage.world.wall().advance_ms(idle - 1_000);
        assert_eq!(stage.call("POST", "/api/v1/session/activity", &mine, &json!({})).await, 204);
        stage.world.wall().advance_ms(2_000);
        stage.pc.prints(&terminal, 0, b"bye").await;
        stage.pc.closes(&terminal, TerminalEnd::Exited, true).await;
        // It is recorded while the output is still held.
        stage.is_recorded(&terminal, "exited").await;
        held.give_back().await;
        let (mut heard, code) = page.hears_to_the_end().await;
        heard.retain(|frame| frame["type"] != "ending_soon");
        let shown: Vec<_> = heard.iter().map(|frame| frame["type"].as_str().expect("a type")).collect();
        assert_eq!((shown, code), (vec!["output", "ended"], Some(1000)));
        stage.is_recorded(&terminal, "exited").await;
        stage.over().await;
    });
}

impl Stage {
    /// Prints until the page, which reads nothing, holds up its connection. The page confirms what it was given all the same, as
    /// a hostile one may, until nobody reads that any more. Returns how much was printed. All of it is with the page's
    /// connection then.
    async fn blocks(&mut self, page: &mut Page, terminal: &Id) -> u64 {
        const PIECE: u64 = 16_384;
        let hand = self.world.state().0.terminals.hand(terminal).expect("it is on the connection");
        let piece = vec![b'x'; 16_384];
        let (mut printed, mut told) = (0, 0);
        for _ in 0..600 {
            // No agent sends more than eight frames that the server has not confirmed, nor more than the window.
            while printed / PIECE - told >= TERMINAL_OUTPUT_FRAMES {
                if let ServerFrame::TerminalLease(lease) = self.pc.hears().await.expect("connected").frame {
                    told = lease.frames_received;
                }
            }
            let has_room = tokio::time::timeout(Duration::from_millis(500), async {
                while printed + PIECE - hand.given().1 > TERMINAL_OUTPUT_WINDOW_BYTES {
                    tokio::time::sleep(Duration::from_millis(1)).await;
                }
            });
            if has_room.await.is_err() {
                return printed;
            }
            self.pc.prints(terminal, printed, &piece).await;
            printed += PIECE;
            until("it is passed on", || hand.given().0 == printed).await;
            assert!(page.says(json!({ "type": "ack", "received": printed })).await);
        }
        panic!("the page's connection takes everything");
    }
}

impl Page {
    /// Reads until the connection is over or nothing has come for a second: how much output, what else, and the end if it came.
    async fn reads_on(&mut self) -> (u64, Vec<Json>, Option<Option<u16>>) {
        let (mut shown, mut others) = (0, Vec::new());
        loop {
            match tokio::time::timeout(Duration::from_secs(1), self.hears()).await {
                Err(_) => return (shown, others, None),
                Ok(Err(code)) => return (shown, others, Some(code)),
                Ok(Ok(frame)) if frame["type"] == "output" => {
                    let data = ownrmm_proto::encoding::b64_decode(frame["data_b64"].as_str().expect("text"), 16_384);
                    shown += data.expect("base64url").len() as u64;
                }
                Ok(Ok(frame)) => others.push(frame),
            }
        }
    }
}

/// RT-10, RT-12, item 1, RT-58, items 4 and 5: a page that stops reading, with output waiting for it in every place. What waits is
/// not shown past the session's limit, nor after a withdrawal, nor five seconds after an exit, nor once another server has the
/// epoch. And if nothing of that happens, all of it is shown.
#[test]
fn rt_58_what_waits_for_a_page_that_does_not_read_is_held_to_the_same_rules() {
    // One piece of the window's four is being written, and at least two wait behind it.
    const WAITS: u64 = 2 * 16_384;
    for way in 0..6 {
        let bounds = Bounds {
            stream_auth_recheck_interval: Duration::from_secs(if way >= 4 { 2 } else { 60 }),
            operator_stream_write_timeout: Duration::from_secs(60),
            terminal_client_frames_per_second: 10_000,
            terminal_client_frames_burst: 10_000,
            channel_frames_per_second: 10_000,
            channel_frames_burst: 10_000,
            ..bounds()
        };
        on_a_stage(bounds, |mut stage| async move {
            let mine = stage.world.session(&stage.admin).await;
            let (mut page, terminal) = stage.opens(&mine).await;
            let given = stage.blocks(&mut page, &terminal).await;
            if way >= 2 {
                stage.pc.closes(&terminal, TerminalEnd::Exited, true).await;
                // The record does not wait for the page.
                stage.is_recorded(&terminal, "exited").await;
            }
            let ended = |heard: &[Json]| heard.iter().find(|frame| frame["type"] == "ended").cloned();
            match way {
                0 => {
                    // The session's limit, while nobody can judge.
                    let held = stage.world.database.hold_table("platform_state").await;
                    let idle = u64::try_from(stage.world.state().0.bounds.session_idle.as_millis()).expect("small");
                    stage.world.wall().advance_ms(idle);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let (shown, heard, end) = page.reads_on().await;
                    assert_eq!(end, None, "nobody has judged yet: {heard:?}");
                    assert!(shown + WAITS <= given, "{shown} of {given} were shown");
                    held.give_back().await;
                    let (more, _, end) = page.reads_on().await;
                    assert_eq!((more, end), (0, Some(Some(4401))));
                    stage.is_recorded(&terminal, "session_expired").await;
                }
                // A sign-out, with the shell running and after its exit.
                1 | 2 => {
                    assert_eq!(stage.call("DELETE", "/api/v1/session", &mine, &Json::Null).await, 204);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let (shown, heard, end) = page.reads_on().await;
                    assert!(shown + WAITS <= given, "{shown} of {given} were shown");
                    // Half a frame was on its way, and nothing can follow it.
                    assert_eq!((ended(&heard), end), (None, Some(None)));
                    stage.is_recorded(&terminal, if way == 1 { "signed_out" } else { "exited" }).await;
                }
                3 => {
                    // Five seconds.
                    stage.world.state().0.clock.advance_ms(5_000);
                    tokio::time::sleep(Duration::from_millis(100)).await;
                    let (shown, heard, end) = page.reads_on().await;
                    assert!(shown + WAITS <= given, "{shown} of {given} were shown");
                    let last = json!({ "type": "ended", "reason": "exited", "exit_code": 7, "output_dropped": true });
                    assert_eq!((ended(&heard), end), (Some(last), Some(Some(1000))));
                }
                4 => {
                    // Another server has the epoch, which the next judgement finds.
                    take_presence_epoch(&stage.world.db).await.expect("an epoch from outside");
                    stage.world.state().0.clock.advance_ms(2_000);
                    tokio::time::sleep(Duration::from_millis(500)).await;
                    let (shown, heard, end) = page.reads_on().await;
                    assert!(shown + WAITS <= given, "{shown} of {given} were shown");
                    assert_eq!((ended(&heard), end), (None, Some(None)));
                }
                _ => {
                    // It is judged once more meanwhile, and its row is ended by now.
                    stage.world.state().0.clock.advance_ms(2_000);
                    tokio::time::sleep(Duration::from_millis(300)).await;
                    let (shown, heard, end) = page.reads_on().await;
                    let last = json!({ "type": "ended", "reason": "exited", "exit_code": 7, "output_dropped": false });
                    assert_eq!((shown, ended(&heard), end), (given, Some(last), Some(Some(1000))));
                }
            }
            until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
            stage.over().await;
        });
    }
}

/// MT-240: a withdrawal ends the terminal on the device's connection in its own step, before the change is answered, and not
/// when the terminal's task gets to it.
#[test]
fn mt_240_a_withdrawal_has_ended_it_when_it_returns() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (page, terminal) = stage.opens(&cookie).await;
        let state = stage.world.state().0.clone();
        let hand = state.terminals.hand(&terminal).expect("it is on the connection");
        let now = crate::terminals::Moment::now(&state);
        let withdrawal = crate::terminal_registry::Withdrawal::Tenant(stage.tenant.clone());
        // Both in one step of this thread.
        assert_eq!(hand.over(now), None);
        state.terminals.announce(withdrawal).carried_out();
        assert!(hand.over(now).is_some());
        stage.closes_with(page, &terminal, "tenant_archived", 4403).await;
        stage.over().await;
    });
}

/// MT-159, item 2: also the wait for the audit chain, the opening's last, ends with the browser. Nothing was opened.
#[test]
fn mt_159_an_opening_that_waits_for_the_chain_can_be_interrupted() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let held = stage.world.database.hold_table("audit_chain_heads").await;
        let mut page = stage.asks(&cookie).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        assert!(page.says(json!({ "type": "close" })).await);
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard[0]["reason"].as_str(), code), (Some("operator_closed"), Some(1000)));
        held.give_back().await;
        until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        assert!(!entries.iter().any(|stored| stored.entry.action.starts_with("terminal.")));
        // The agent was not asked: the next thing that it hears is the next one.
        let (_page, _) = stage.opens(&cookie).await;
        stage.over().await;
    });
}

/// MT-240, item 3: whoever withdraws and leaves before the answer has withdrawn all the same, for the right reason.
#[test]
fn mt_240_a_withdrawal_is_carried_out_by_the_commit_and_not_by_the_request() {
    on_a_stage(bounds(), |mut stage| async move {
        let mine = stage.world.session(&stage.admin).await;
        let (page, terminal) = stage.opens(&mine).await;
        let (entered, proceed) = (Arc::new(tokio::sync::Notify::new()), Arc::new(tokio::sync::Notify::new()));
        let hook = (entered.clone(), proceed.clone());
        *stage.world.state().0.commit_hook.lock().expect("the hook") = Some(Arc::new(move || {
            let (entered, proceed) = hook.clone();
            Box::pin(async move {
                entered.notify_one();
                proceed.notified().await;
            })
        }));
        tokio::select! {
            status = stage.call("DELETE", "/api/v1/session", &mine, &Json::Null) => panic!("{status}"),
            () = entered.notified() => {}
        }
        *stage.world.state().0.commit_hook.lock().expect("the hook") = None;
        tokio::time::sleep(Duration::from_millis(100)).await;
        proceed.notify_one();
        stage.closes_with(page, &terminal, "signed_out", 4401).await;
        stage.over().await;
    });
}

impl Pc {
    /// Something printed on the only terminal, which has to be the next thing that the page hears.
    async fn prints_to(&mut self, page: &mut Page) {
        let terminal = self.last.clone().expect("a terminal");
        self.prints(&terminal, 0, b"ok").await;
        assert_eq!(page.hears().await.expect("open")["type"], "output");
    }
}

impl Stage {
    /// Moves the monotonic clock on, a second at a time, so that judgements and pongs keep up with it.
    async fn pushes_the_clock(&mut self, seconds: u64) {
        for _ in 0..seconds {
            self.world.state().0.clock.advance_ms(1_000);
            tokio::time::sleep(Duration::from_millis(15)).await;
            // A frame shows that the agent is there.
            self.pc.seq += 1;
            let frame = format!(r#"{{"t":"future.frame","seq":{}}}"#, self.pc.seq);
            self.pc.ws.send_text(frame.as_bytes()).await;
        }
    }
}

// ------------------------------------------------------------------------------------------------------- what never opens

#[test]
fn rt_57_what_never_opens() {
    on_a_stage(bounds(), |mut stage| async move {
        let status = async |stage: &Stage, cookie: Option<&str>| {
            stage.world.call("GET", &stage.path(), cookie, None).await.status
        };
        // At the gate: nobody, an auditor, a technician before it is turned on, somebody of another tenant.
        assert_eq!(status(&stage, None).await, 401);
        let (_, auditor) = stage.member("ada", Role::Auditor).await;
        assert_eq!(status(&stage, Some(&auditor)).await, 403);
        let (_, technician) = stage.member("tess", Role::Technician).await;
        assert_eq!(status(&stage, Some(&technician)).await, 403);
        let stranger = stage.world.operator("sid", false).await;
        let stranger = stage.world.session(&stranger).await;
        assert_eq!(status(&stage, Some(&stranger)).await, 404);
        // A proof that is five minutes old, at the gate and after it.
        let cookie = stage.world.session(&stage.admin).await;
        let mut waits = Page(
            TestWsClient::connect_operator(stage.world.server.running.operator, CLIENT, &stage.path(), &cookie).await,
        );
        stage.world.wall().advance_ms(300_000);
        assert_eq!(status(&stage, Some(&cookie)).await, 403);
        assert!(waits.says(json!({ "type": "open", "shell": "cmd", "cols": 80, "rows": 25 })).await);
        let refused = |reason: &str| vec![json!({ "type": "refused", "reason": reason })];
        assert_eq!(waits.hears_to_the_end().await, (refused("proof_needed"), Some(1000)));

        // One that grew old behind a lock: the gate and the judgement saw it fresh, and the commit does not.
        let cookie = stage.world.session(&stage.admin).await;
        let before = stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len();
        let held = stage.world.database.hold_table("audit_chain_heads").await;
        let mut waits = stage.asks(&cookie).await;
        tokio::time::sleep(Duration::from_millis(300)).await;
        stage.world.wall().advance_ms(300_000);
        held.give_back().await;
        assert_eq!(waits.hears_to_the_end().await, (refused("proof_needed"), Some(1000)));

        // Too many: two on one device.
        let cookie = stage.world.session(&stage.admin).await;
        let first = stage.opens(&cookie).await;
        let second = stage.opens(&cookie).await;
        let mut third = stage.asks(&cookie).await;
        let (heard, code) = third.hears_to_the_end().await;
        assert_eq!((heard, code), (refused("busy"), Some(1000)));
        assert_eq!(stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len(), before + 2, "only two opened");
        for (page, terminal) in [first, second] {
            drop(page);
            stage.pc.typed_until_closed(&terminal).await;
            stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        }
        until("the places are free", || stage.world.state().0.terminals.names().is_empty()).await;

        // A machine without a pseudo-terminal, an old agent, and no connection at all. None leaves a trace.
        let before = stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len();
        let mut hello = sample_hello(FEATURES);
        hello.capabilities.insert("conpty".to_owned(), Capability { available: false, value: None, detail: None });
        stage.pc = Pc::connects_with(&stage.world, &stage.device, &stage.key, hello).await;
        assert_eq!(stage.asks(&cookie).await.hears_to_the_end().await, (refused("unsupported"), Some(1000)));
        stage.pc = Pc::connects_with(&stage.world, &stage.device, &stage.key, sample_hello(&[UNINSTALL_FEATURE])).await;
        assert_eq!(stage.asks(&cookie).await.hears_to_the_end().await, (refused("agent_outdated"), Some(1000)));
        drop(std::mem::replace(
            &mut stage.pc.ws,
            TestWsClient::connect(stage.world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await,
        ));
        until("the device is gone", || stage.world.state().0.channels.connection_info(&stage.device).is_none()).await;
        assert_eq!(stage.asks(&cookie).await.hears_to_the_end().await, (refused("device_offline"), Some(1000)));
        // And a server that has no epoch.
        stage.pc = Pc::connects(&stage.world, &stage.device, &stage.key).await;
        stage.world.state().0.terminals.fence_is_lost();
        assert_eq!(stage.asks(&cookie).await.hears_to_the_end().await, (refused("server_error"), Some(1001)));
        assert_eq!(stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len(), before);
        stage.over().await;
    });
}

/// MT-159, items 2 and 4: what the gate saw counts for nothing by the time the browser says `open`.
#[test]
fn rt_57_what_changed_before_the_opening() {
    for way in 0..9 {
        on_a_stage(bounds(), |stage| async move {
            stage.allows_technicians(true).await;
            let is_technician = way == 2;
            let role = if is_technician { Role::Technician } else { Role::TenantAdmin };
            let (account, theirs) = stage.member("dana", role).await;
            let agent = stage.world.server.running.operator;
            let mut page = Page(TestWsClient::connect_operator(agent, CLIENT, &stage.path(), &theirs).await);
            let before = stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len();
            let mut code = 4403;
            match way {
                0 => {
                    assert_eq!(stage.call("DELETE", "/api/v1/session", &theirs, &Json::Null).await, 204);
                    code = 4401;
                }
                1 => stage.world.give(&stage.tenant, &stage.admin, &account, Role::Auditor).await,
                2 => {
                    let mut tx = stage.scope().await.begin(&stage.world.db).await.expect("begin");
                    tx.lock_tenant(Hold::Exclusive).await.expect("the tenant");
                    tx.set_technician_terminals(false, stage.world.now_ms()).await.expect("set");
                    tx.commit().await.expect("committed");
                }
                3 => stage.world.database.sign_scripts_only(&stage.tenant).await,
                4 => stage.world.database.change_device(&stage.device, "revoked_at = now()").await,
                5 => stage.world.database.change_device(&stage.device, "agent_removed_at = now()").await,
                6 => {
                    stage.world.wall().advance_ms(60 * 60 * 1_000);
                    code = 4401;
                }
                // Both close the device's connection as well, and that is not what the page hears (RT-48).
                7 => {
                    let mine = stage.world.session(&stage.admin).await;
                    let path = format!("/api/v1/tenants/{}/archive", stage.tenant);
                    assert_eq!(stage.call("POST", &path, &mine, &json!({})).await, 200);
                }
                _ => {
                    let mine = stage.world.session(&stage.admin).await;
                    let path = format!("/api/v1/tenants/{}/devices/{}/revoke", stage.tenant, stage.device);
                    assert_eq!(stage.call("POST", &path, &mine, &json!({})).await, 200);
                }
            }
            assert!(page.says(json!({ "type": "open", "shell": "cmd", "cols": 80, "rows": 25 })).await);
            let (heard, closed) = page.hears_to_the_end().await;
            assert_eq!((heard, closed), (Vec::new(), Some(code)), "way {way}");
            let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
            let opened = entries[before..].iter().filter(|stored| stored.entry.action.starts_with("terminal."));
            assert_eq!(opened.count(), 0, "way {way}");
            stage.over().await;
        });
    }
}

/// RT-26: four for an operator, whatever the device and the tenant.
#[test]
fn rt_26_an_operator_has_four_and_the_server_sixteen() {
    let terminals = crate::terminal_registry::Terminals::new(16, 4, 100);
    let owner = |operator: u8, n: u8| crate::terminal_registry::Owner {
        terminal: Id::from_bytes([operator * 16 + n; 16]),
        operator: Id::from_bytes([operator; 16]),
        session: Id::from_bytes([1; 16]),
        role: Role::TenantAdmin,
        tenant: Id::from_bytes([2; 16]),
        device: Id::from_bytes([3; 16]),
    };
    use crate::terminal_registry::NotTaken;
    assert_eq!(terminals.take(owner(1, 0)).err(), Some(NotTaken::NotReady), "before the first look");
    terminals.fence_is_held(1);
    terminals.is_ready(1);
    let mut places: Vec<_> = (0..4).map(|n| terminals.take(owner(1, n)).expect("a place")).collect();
    assert_eq!(terminals.take(owner(1, 4)).err(), Some(NotTaken::Busy));
    for operator in 2..5 {
        places.extend((0..4).map(|n| terminals.take(owner(operator, n)).expect("a place")));
    }
    assert_eq!(terminals.take(owner(5, 0)).err(), Some(NotTaken::Busy), "sixteen in all");
    // One that is over but not recorded yet has a name and no place.
    places[0].give_back();
    let more = terminals.take(owner(5, 0)).expect("a place");
    assert_eq!(terminals.names().len(), 17);
    drop((places, more));
    assert!(terminals.names().is_empty());
    terminals.stop();
    assert_eq!(terminals.take(owner(1, 0)).err(), Some(NotTaken::NotReady));
}

// ------------------------------------------------------------------------------------------------------- at the wrong moment

/// MT-159, items 3 and 4: a withdrawal right after the commit of the opening, a browser that leaves there, and one that closes.
/// The agent is never asked, and the record has both entries.
#[test]
fn mt_159_what_comes_between_the_commit_and_the_agent_counts() {
    for (way, reason, code) in
        [(0, "signed_out", Some(4401)), (1, "browser_lost", None), (2, "operator_closed", Some(1000))]
    {
        on_a_stage(bounds(), |mut stage| async move {
            let hook = TerminalHook::default();
            *stage.world.state().0.terminal_hook.lock().expect("the hook") = Some(hook.clone());
            let cookie = stage.world.session(&stage.admin).await;
            let mut page = stage.asks(&cookie).await;
            tokio::time::timeout(PATIENCE, hook.entered.notified()).await.expect("committed");
            match way {
                0 => assert_eq!(stage.call("DELETE", "/api/v1/session", &cookie, &Json::Null).await, 204),
                1 => {
                    page.0.send_close(1000, "").await;
                    // Its connection is over once the server has read that.
                    assert!(page.hears().await.is_err());
                }
                _ => {
                    assert!(page.says(json!({ "type": "close" })).await);
                    // The answer to a ping comes after what was said before it.
                    page.0.send_ping(b"read").await;
                    assert!(matches!(page.0.recv().await, ClientWsEvent::Pong(_)));
                }
            }
            hook.proceed.notify_one();
            let (_, closed) = page.hears_to_the_end().await;
            assert!(code.is_none() || closed == code, "{reason}: {closed:?}");
            let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
            let opened = entries.iter().find(|stored| stored.entry.action == "terminal.open").expect("an opening");
            let terminal = opened.entry.target.as_ref().and_then(|target| target.1.clone()).expect("a name");
            stage.is_recorded(&terminal, reason).await;
            // The next thing that the agent hears is another terminal, or the close of one that it never opened.
            *stage.world.state().0.terminal_hook.lock().expect("the hook") = None;
            let cookie = stage.world.session(&stage.admin).await;
            let mut next = stage.asks(&cookie).await;
            let framed = stage.pc.hears().await.expect("connected");
            let ServerFrame::TerminalOpen(open) = framed.frame else { panic!("{reason}: {:?}", framed.frame) };
            assert_ne!(open.terminal_id, terminal, "{reason}: the agent was asked for one that was over");
            assert!(next.says(json!({ "type": "close" })).await);
            stage.over().await;
        });
    }
}

/// RT-8, MT-159, item 5: what is typed waits while another change of the operator holds a row, and a withdrawal that commits
/// before the judgement is seen by it.
#[test]
fn rt_8_what_is_typed_waits_for_its_judgement_and_sees_a_withdrawal() {
    on_a_stage(bounds(), |mut stage| async move {
        let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
        let (mut page, terminal) = stage.opens(&theirs).await;
        // Another process holds the operator's row, and takes the role away before it lets go.
        let mut tx = PlatformTx::begin(&stage.world.db).await.expect("begin");
        assert!(tx.lock_operator(&account.id).await.expect("the row").is_some());
        assert!(page.types(0, "format c:\r").await);
        tokio::time::sleep(Duration::from_millis(300)).await;
        // What the shell prints is still shown meanwhile: only what is typed waits.
        stage.is_open(&mut page, &terminal, 0).await;
        stage.world.give(&stage.tenant, &stage.admin, &account, Role::Auditor).await;
        tx.rollback().await;
        stage.closes_with(page, &terminal, "role_lost", 4403).await;
        stage.over().await;
    });
}

/// MT-159, item 5; MT-95: what is typed waits for the tenant's row, the role's, the device's and the terminal's as well.
#[test]
fn mt_159_what_is_typed_waits_for_every_row_that_its_authority_rests_on() {
    on_a_stage(bounds(), |mut stage| async move {
        let (account, theirs) = stage.member("dana", Role::TenantAdmin).await;
        let (mut page, terminal) = stage.opens(&theirs).await;
        let rows = [
            format!("SELECT 1 FROM app.sessions WHERE operator_id = '{}' FOR UPDATE", account.id),
            format!("SELECT 1 FROM app.tenants WHERE id = '{}' FOR UPDATE", stage.tenant),
            format!("SELECT 1 FROM app.operator_tenant_roles WHERE operator_id = '{}' FOR UPDATE", account.id),
            format!("SELECT 1 FROM app.devices WHERE id = '{}' FOR UPDATE", stage.device),
            format!("SELECT 1 FROM app.terminals WHERE id = '{terminal}' FOR UPDATE"),
        ];
        for (offset, row) in (0..).zip(rows) {
            let held = stage.world.database.hold_rows(&row).await;
            assert!(page.types(offset, "x").await);
            let too_soon = tokio::time::timeout(Duration::from_millis(400), async {
                while !matches!(stage.pc.hears().await.expect("connected").frame, ServerFrame::TerminalInput(_)) {}
            });
            assert!(too_soon.await.is_err(), "it did not wait: {row}");
            held.give_back().await;
            while !matches!(stage.pc.hears().await.expect("connected").frame, ServerFrame::TerminalInput(_)) {}
        }
        stage.over().await;
    });
}

/// RT-15, RT-48: what the agent refuses is told and recorded.
#[test]
fn rt_48_the_agents_refusal_is_told_and_recorded() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let mut page = stage.asks(&cookie).await;
        let framed = stage.pc.hears().await.expect("connected");
        let ServerFrame::TerminalOpen(open) = framed.frame else { panic!("{:?}", framed.frame) };
        let refusal = TerminalRefused { terminal_id: open.terminal_id.clone(), reason: TerminalRefusal::MachineBusy };
        stage.pc.says(Some(framed.seq), AgentFrame::TerminalRefused(refusal)).await;
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard, code), (vec![json!({ "type": "refused", "reason": "machine_busy" })], Some(1000)));
        stage.is_recorded(&open.terminal_id, "refused").await;
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        assert_eq!(detail_of(entries.last().expect("an entry"), "agent_reason"), Some("machine_busy"));
        stage.over().await;
    });
}

/// MT-241: a server that lost its fence opens nothing until it has a new epoch and has looked for lost rows under it.
#[test]
fn mt_241_a_server_that_gets_its_fence_back_begins_a_new_epoch() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        let (mut page, terminal) = stage.opens(&cookie).await;
        let before = stage.epoch();
        assert!(stage.world.database.terminate_listener_backends().await > 0);
        until("a new epoch", || stage.world.state().0.terminals.epoch().is_some_and(|epoch| epoch > before)).await;
        assert_eq!(stage.world.state().0.presence.epoch(), stage.world.state().0.terminals.epoch());
        // The one that was open belongs to the old epoch: it ends, and the look records it as another server's.
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!((heard.last().expect("a frame")["reason"].as_str(), code), (Some("server_stopping"), Some(1001)));
        assert!(stage.pc.typed_until_closed(&terminal).await.1);
        stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
        // Its task asks for a look when its name is gone.
        stage.is_recorded(&terminal, "server_restart").await;
        // And the device looks connected again, because its presence is written once more under the new epoch.
        let cookie = stage.world.session(&stage.admin).await;
        let path = format!("/api/v1/tenants/{}/devices/{}", stage.tenant, stage.device);
        let end = tokio::time::Instant::now() + PATIENCE;
        loop {
            let shown = stage.world.call("GET", &path, Some(&cookie), None).await;
            let shown: Json = serde_json::from_slice(&shown.body).expect("JSON");
            if shown["connected"] == true || shown["summary"]["connected"] == true {
                break;
            }
            assert!(tokio::time::Instant::now() < end, "it still looks offline: {shown}");
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        let (mut page, terminal) = stage.opens(&cookie).await;
        stage.is_open(&mut page, &terminal, 0).await;
        stage.over().await;
    });
}

/// RT-45: the door is open with the bounds that ship.
#[test]
fn rt_45_a_terminal_opens_with_the_bounds_that_ship() {
    on_a_stage(
        Bounds { channel_features: Bounds::default().channel_features, ..roomy_bounds() },
        |mut stage| async move {
            let cookie = stage.cookie.clone();
            let (mut page, terminal) = stage.opens(&cookie).await;
            stage.is_open(&mut page, &terminal, 0).await;
            let policy = format!("/api/v1/tenants/{}/terminal-policy", stage.tenant);
            let shown = stage.world.call("GET", &policy, Some(&stage.cookie), None).await;
            assert!(shown.text().contains(r#""offered":true"#), "{}", shown.text());
            stage.over().await;
        },
    );
}

/// RT-45, MT-243: where the server does not announce the feature nobody opens one, and an attempt leaves nothing behind.
#[test]
fn rt_45_no_terminal_opens_without_the_feature() {
    on_a_stage(Bounds { channel_features: &[], ..roomy_bounds() }, |stage| async move {
        let before = stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len();
        let refused = vec![json!({ "type": "refused", "reason": "agent_outdated" })];
        assert_eq!(stage.asks(&stage.cookie).await.hears_to_the_end().await, (refused, Some(1000)));
        let policy = format!("/api/v1/tenants/{}/terminal-policy", stage.tenant);
        let shown = stage.world.call("GET", &policy, Some(&stage.cookie), None).await;
        assert!(shown.text().contains(r#""offered":false"#), "{}", shown.text());
        assert_eq!(stage.world.tenant_audit(&stage.tenant, &stage.admin).await.len(), before);
        stage.over().await;
    });
}

/// MT-162: who may turn it on, with what, and what it writes.
#[test]
fn mt_162_turning_technicians_terminals_on_asks_for_proof_and_is_recorded() {
    on_a_stage(bounds(), |stage| async move {
        let path = format!("/api/v1/tenants/{}/terminal-policy", stage.tenant);
        let (_, technician) = stage.member("tess", Role::Technician).await;
        let (_, admin) = stage.member("dana", Role::TenantAdmin).await;
        let shown = stage.world.call("GET", &path, Some(&technician), None).await;
        assert_eq!(shown.text(), r#"{"technician_terminals":false,"signed_script_mode":false,"offered":true}"#);
        let (on, off) = (json!({ "technician_terminals": true }), json!({ "technician_terminals": false }));
        assert_eq!(stage.call("PUT", &path, &technician, &on).await, 403);
        for broken in [json!({}), json!({ "technician_terminals": 1 }), json!({ "technician_terminals": true, "x": 1 })]
        {
            assert_eq!(stage.call("PUT", &path, &admin, &broken).await, 400);
        }
        assert_eq!(stage.call("PUT", &path, &admin, &off).await, 200, "it is off already");
        assert_eq!(stage.call("PUT", &path, &admin, &on).await, 200);
        // Without a fresh proof it can be turned off, and not on again.
        stage.world.wall().advance_ms(300_000);
        assert_eq!(stage.call("PUT", &path, &admin, &off).await, 200);
        assert_eq!(stage.call("PUT", &path, &admin, &on).await, 403);
        let entries = stage.world.tenant_audit(&stage.tenant, &stage.admin).await;
        let changes: Vec<_> = entries
            .iter()
            .filter(|stored| stored.entry.action == "tenant.terminal_policy_update")
            .map(|stored| stored.entry.detail.get("technician_terminals").cloned())
            .collect();
        use ownrmm_proto::json::Value;
        assert_eq!(changes, [Some(Value::Bool(true)), Some(Value::Bool(false))]);
        for method in ["GET", "PUT"] {
            let asked = format!("{path}?x=1");
            assert_eq!(stage.world.call(method, &asked, Some(&admin), None).await.status, 400, "{method}");
        }
        let mine = stage.world.session(&stage.admin).await;
        let archive = format!("/api/v1/tenants/{}/archive", stage.tenant);
        assert_eq!(stage.call("POST", &archive, &mine, &json!({})).await, 200);
        assert_eq!(stage.call("PUT", &path, &mine, &off).await, 409);
        assert_eq!(stage.call("PUT", &path, &admin, &off).await, 404);
        stage.over().await;
    });
}

/// RT-48: the page hears why it ended, also when it was still sending and had not read everything. A socket that is dropped with
/// unread bytes in it resets the connection, and what the server had not delivered by then is lost with it, the last word too.
/// Linux does that and macOS does not, so these prove nothing on a Mac.
#[test]
fn rt_48_a_page_that_is_still_sending_hears_ended() {
    a_page_that_is_still_sending_hears(1000);
}

#[test]
fn rt_48_a_page_that_is_still_sending_hears_of_a_sign_out() {
    a_page_that_is_still_sending_hears(4401);
}

#[test]
fn rt_48_a_page_that_is_still_sending_hears_that_it_is_not_allowed() {
    a_page_that_is_still_sending_hears(4403);
}

fn a_page_that_is_still_sending_hears(code: u16) {
    let bounds =
        Bounds { terminal_client_frames_per_second: 10_000_000, terminal_client_frames_burst: 10_000_000, ..bounds() };
    on_a_stage(bounds, |mut stage| async move {
        let mine = stage.world.session(&stage.admin).await;
        let address = stage.world.server.running.operator;
        let path = stage.path();
        let mut page = Page(TestWsClient::connect_operator_taking(Some(4_096), address, CLIENT, &path, &mine).await);
        assert!(page.says(json!({ "type": "open", "shell": "cmd", "cols": 80, "rows": 25 })).await);
        let terminal = stage.pc.opens().await;
        assert_eq!(page.hears().await.expect("opened")["type"], "opened");

        // Most of this waits with the server's system, because the page does not read.
        let hand = stage.world.state().0.terminals.hand(&terminal).expect("it is on the connection");
        for piece in 0..3 {
            stage.pc.prints(&terminal, piece * 16_384, &[b'x'; 16_384]).await;
        }
        until("it is passed on", || hand.given().0 == 3 * 16_384).await;
        tokio::time::sleep(Duration::from_millis(100)).await;
        let mut flood = Flood::of(0x1, br#"{"type":"ack","received":0}"#);
        let ends = async {
            let reason = match code {
                1000 => {
                    stage.pc.closes(&terminal, TerminalEnd::Exited, true).await;
                    "exited"
                }
                4401 => {
                    assert_eq!(stage.call("DELETE", "/api/v1/session", &mine, &Json::Null).await, 204);
                    "signed_out"
                }
                _ => {
                    let path = format!("/api/v1/tenants/{}/devices/{}/revoke", stage.tenant, stage.device);
                    assert_eq!(stage.call("POST", &path, &stage.cookie.clone(), &json!({})).await, 200);
                    "device_revoked"
                }
            };
            if code == 4401 {
                // The agent ends the shell and says so.
                assert!(stage.pc.typed_until_closed(&terminal).await.1);
                stage.pc.closes(&terminal, TerminalEnd::Closed, true).await;
            }
            // Neither the record nor the places wait for the page, which has not read a byte yet.
            stage.is_recorded(&terminal, reason).await;
            until("its name is gone", || stage.world.state().0.terminals.names().is_empty()).await;
        };
        let pours = async {
            loop {
                page.0.pours(&mut flood);
                tokio::task::yield_now().await;
            }
        };
        tokio::select! {
            () = ends => {}
            () = pours => unreachable!("it has no end"),
        }
        let mut has_ended = false;
        let end = loop {
            page.0.pours(&mut flood);
            match page.hears().await {
                Ok(frame) => has_ended |= frame["type"] == "ended",
                Err(end) => break end,
            }
        };
        assert_eq!((end, has_ended), (Some(code), code == 1000));
        stage.over().await;
    });
}

/// Every row of RT-57 names a test, and each of them is there.
#[test]
fn rt_57_every_row_of_the_table_has_its_test() {
    let spec = include_str!("../../../../docs/spec/terminal.md");
    let from = spec.find("- **RT-57.**").expect("RT-57");
    let table = &spec[from..from + spec[from..].find("- **RT-58.**").expect("RT-58")];
    let tests =
        [include_str!("terminal_authority.rs"), include_str!("../../../ownrmm-db/src/tests/terminals.rs")].concat();
    let named: Vec<&str> = table.split('`').filter(|word| word.starts_with("rt_57_")).collect();
    assert!(named.len() >= 20, "{named:?}");
    for name in named {
        assert!(tests.contains(&format!("fn {name}()")), "RT-57 names {name}, which is not there");
    }
}

/// `RT-12`, `RT-43`, `RT-63` (`F597`): a non-exit end that discards queued `TerminalToBrowser::Output` frames
/// sitting in `carry` (`next` or `task.frames`) must NOT deliver the stale output and MUST report
/// `output_dropped: true` on `ended`, while empty-queue and `exited` controls stay unchanged.
#[test]
fn rt_12_rt_43_rt_63_non_exit_end_after_discarding_queued_output_sets_output_dropped() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        // 1. Non-exit `Failed` while an `Output` frame is queued in `carry` (Held.output already drained).
        let (mut page, terminal) = stage.opens(&cookie).await;
        let hold = crate::terminal_route::CarryHold {
            kind: crate::terminal_route::CarryHoldKind::Output,
            entered: Arc::new(tokio::sync::Notify::new()),
            proceed: Arc::new(tokio::sync::Notify::new()),
            fired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
        };
        *stage.world.state().0.terminal_hook.lock().expect("hook") = Some(TerminalHook {
            pause_after_open_commit: false,
            carry_hold: Some(hold.clone()),
            ..TerminalHook::default()
        });
        stage.pc.prints(&terminal, 0, b"STALE-OUTPUT").await;
        tokio::time::timeout(PATIENCE, hold.entered.notified()).await.expect("carry paused on Output");
        stage.pc.closes(&terminal, TerminalEnd::Failed, true).await;
        stage.is_recorded(&terminal, "failed").await;
        hold.proceed.notify_one();
        *stage.world.state().0.terminal_hook.lock().expect("hook") = None;

        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!(
            (heard, code),
            (
                vec![json!({ "type": "ended", "reason": "failed", "exit_code": null, "output_dropped": true })],
                Some(1001),
            ),
            "F597: stale Output must be discarded and ended.output_dropped must be true"
        );

        // 2. Control: ordinary `Exited` drains queued output first and reports `output_dropped: false`.
        let (mut page2, terminal2) = stage.opens(&cookie).await;
        stage.pc.prints(&terminal2, 0, b"FINAL-OK").await;
        stage.pc.closes(&terminal2, TerminalEnd::Exited, true).await;
        let (heard2, code2) = page2.hears_to_the_end().await;
        assert_eq!(heard2.len(), 2, "{heard2:?}");
        assert_eq!(heard2[0]["type"], "output");
        assert_eq!(heard2[1], json!({ "type": "ended", "reason": "exited", "exit_code": 7, "output_dropped": false }));
        assert_eq!(code2, Some(1000));

        // 3. Control: non-exit `Failed` with empty output queue still reports `output_dropped: false`.
        let (mut page3, terminal3) = stage.opens(&cookie).await;
        stage.pc.closes(&terminal3, TerminalEnd::Failed, true).await;
        let (heard3, code3) = page3.hears_to_the_end().await;
        assert_eq!(
            (heard3, code3),
            (
                vec![json!({ "type": "ended", "reason": "failed", "exit_code": null, "output_dropped": false })],
                Some(1001),
            )
        );
        stage.over().await;
    });
}

/// `RT-48` (`F598`): when a non-exit failure (`agent_lost`, `agent_stopping`, `failed`) occurs after the agent
/// sent `terminal.opened` and `Task` queued `Opened`, but before `carry` wrote `Opened` to the browser socket,
/// the browser must receive `refused` (`device_offline` or `server_error`) + `1001` (never `ended` without
/// `opened`), while the DB/audit record keeps the table's reason.
#[test]
fn rt_48_non_exit_failure_before_opened_written_sends_refused_and_keeps_recorded_reason() {
    on_a_stage(bounds(), |mut stage| async move {
        let cookie = stage.cookie.clone();
        for (kind, db_reason, expected_refusal) in [
            ("failed", "failed", "server_error"),
            ("agent_stopping", "agent_stopping", "device_offline"),
            ("agent_lost", "agent_lost", "device_offline"),
        ] {
            let hold = crate::terminal_route::CarryHold {
                kind: crate::terminal_route::CarryHoldKind::Opened,
                entered: Arc::new(tokio::sync::Notify::new()),
                proceed: Arc::new(tokio::sync::Notify::new()),
                fired: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            };
            *stage.world.state().0.terminal_hook.lock().expect("hook") = Some(TerminalHook {
                pause_after_open_commit: false,
                carry_hold: Some(hold.clone()),
                ..TerminalHook::default()
            });
            let mut page = stage.asks(&cookie).await;
            let terminal = stage.pc.opens().await;
            tokio::time::timeout(PATIENCE, hold.entered.notified()).await.expect("carry paused on Opened");
            match kind {
                "failed" => stage.pc.closes(&terminal, TerminalEnd::Failed, true).await,
                "agent_stopping" => stage.pc.closes(&terminal, TerminalEnd::Stopping, true).await,
                _ => {
                    let replacement =
                        TestWsClient::connect(stage.world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
                    drop(std::mem::replace(&mut stage.pc.ws, replacement));
                }
            }
            stage.is_recorded(&terminal, db_reason).await;
            hold.proceed.notify_one();
            *stage.world.state().0.terminal_hook.lock().expect("hook") = None;

            let (heard, code) = page.hears_to_the_end().await;
            assert_eq!(
                (heard, code),
                (vec![json!({ "type": "refused", "reason": expected_refusal })], Some(1001)),
                "F598 ({kind}): browser never received opened so must get refused({expected_refusal}) + 1001"
            );
            if kind == "agent_lost" {
                stage.pc = Pc::connects(&stage.world, &stage.device, &stage.key).await;
            }
        }
        // Control: once `Opened` IS delivered to the browser, `Failed` still sends `ended`.
        let (mut page, terminal) = stage.opens(&cookie).await;
        stage.pc.closes(&terminal, TerminalEnd::Failed, true).await;
        let (heard, code) = page.hears_to_the_end().await;
        assert_eq!(
            (heard, code),
            (
                vec![json!({ "type": "ended", "reason": "failed", "exit_code": null, "output_dropped": false })],
                Some(1001),
            )
        );
        stage.over().await;
    });
}
