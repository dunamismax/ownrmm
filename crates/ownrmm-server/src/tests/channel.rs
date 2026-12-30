//! Real-socket integration tests for `P1.3e`: `GET /v1/agent/channel` (`docs/spec/protocol.md`, PR-9 to
//! PR-26, PR-42 to PR-69, PR-106, PR-110 to PR-127, PR-134, PR-140, PR-149, PR-160 to PR-162;
//! `docs/spec/multi-tenancy.md`, MT-7, MT-39, MT-40, MT-95, MT-97, MT-101, MT-104 to MT-106;
//! `docs/security.md`, sections 1, 5, 6 and 14).

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::panic::Location;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::{ArchiveOutcome, Hold, RevokedDevice, TenantScope};
use ownrmm_proto::api::{CreatedEnrollmentToken, OPERATOR_STREAM_SUBPROTOCOL, SiteInfo};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::backup::BACKUP_FEATURE;
use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, Auth, Bye, ByeReason, Challenge, ErrorFrame, Framed, HandshakePayload, Heartbeat, Hello,
    OsInfo, PROTOCOL_V1, SUBPROTOCOL_V1, ServerFrame, Timezone, Welcome, close, decode_server_frame,
};
use ownrmm_proto::encoding::{Arch, Bytes, FixedBytes, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, ErrorBody, build_enroll_request};
use ownrmm_proto::event_log::EVENT_LOG_FEATURE;
use ownrmm_proto::install::INSTALL_FEATURE;
use ownrmm_proto::intent::{PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE};
use ownrmm_proto::inventory::{
    DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, InventoryChunk, InventorySection, InventoryTimeSource,
};
use ownrmm_proto::job::{
    FullOffer, Interpreter, JobOffer, JobRef, SIGNED_JOB_FEATURE, START_GRANT_FEATURE, Script, StartGrant, StartNonce,
    StartRequest,
};
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::patch::PATCH_FEATURE;
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::remote_access::REMOTE_ACCESS_FEATURE;
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use ownrmm_proto::terminal::TERMINAL_FEATURE;
use ownrmm_proto::uninstall::UNINSTALL_FEATURE;
use serde_json::json as sjson;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::Notify;

use super::client::{PATIENCE, Payload, Reply, parse, request};
use super::world::{Account, World, detail_of};
use super::*;
use crate::channel::HandshakeHookPoint;
use crate::ratelimit::{LockoutRule, Rule};
use crate::registry::ChannelSendError;
use crate::room::Stage;
use crate::ws::compute_accept_key;

const CLIENT_WS_KEY: &str = "dGhlIHNhbXBsZSBub25jZQ==";

#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) enum ClientWsEvent {
    Text(Vec<u8>),
    Ping(Vec<u8>),
    Pong(Vec<u8>),
    Closed { code: Option<u16>, reason: String },
    Eof,
}

/// Raw RFC 6455 client for testing every wire detail (masking, fragments, pings, close codes, pipelining).
pub(super) struct TestWsClient {
    stream: TcpStream,
    buf: Vec<u8>,
    pos: usize,
    mask_seed: u32,
    /// Where the test waits for what comes next. A read that comes to nothing says it.
    waits_at: Option<&'static Location<'static>>,
}

/// The same frame again and again, faster than anybody reads it: bytes of its sender are unread at whatever moment the server
/// ends the connection.
pub(super) struct Flood {
    frames: Vec<u8>,
    at: usize,
}

impl Flood {
    pub(super) fn of(opcode: u8, payload: &[u8]) -> Self {
        let mut frame = vec![0x80 | opcode, 0x80 | u8::try_from(payload.len()).expect("a short one"), 0, 0, 0, 0];
        frame.extend_from_slice(payload);
        Self { frames: frame.repeat(500), at: 0 }
    }
}

impl TestWsClient {
    async fn upgrade_raw(
        addr: SocketAddr,
        from: &str,
        extra_headers: &[(&str, &str)],
        pipelined_after_upgrade: &[u8],
    ) -> (Reply, Self) {
        Self::upgrade_raw_with_mark(addr, AGENT_MARK, from, extra_headers, pipelined_after_upgrade).await
    }

    pub(super) async fn upgrade_raw_with_mark(
        addr: SocketAddr,
        mark: &str,
        from: &str,
        extra_headers: &[(&str, &str)],
        pipelined_after_upgrade: &[u8],
    ) -> (Reply, Self) {
        let mut stream =
            tokio::time::timeout(PATIENCE, TcpStream::connect(addr)).await.expect("connect in time").expect("connect");
        let _ = stream.set_nodelay(true);
        let mut req = format!(
            "GET /v1/agent/channel HTTP/1.1\r\n\
             host: {AGENT_ORIGIN}\r\n\
             x-ownrmm-proxy: {mark}\r\n\
             x-ownrmm-client-address: {from}\r\n"
        );
        for (name, val) in extra_headers {
            req.push_str(&format!("{name}: {val}\r\n"));
        }
        req.push_str("\r\n");
        let mut bytes = req.into_bytes();
        bytes.extend_from_slice(pipelined_after_upgrade);
        stream.write_all(&bytes).await.expect("write upgrade");
        stream.flush().await.expect("flush upgrade");

        let mut head = Vec::new();
        let read_head = async {
            let mut one = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut one).await.expect("read head");
                assert!(n > 0, "server closed before HTTP headers ended");
                head.push(one[0]);
            }
        };
        tokio::time::timeout(PATIENCE, read_head).await.expect("HTTP head in time");
        let mut reply = parse(&head);
        if reply.status != 101 {
            let len: usize = reply.header("content-length").map_or(0, |v| v.parse().expect("content-length"));
            if len > 0 {
                let mut body = vec![0u8; len];
                tokio::time::timeout(PATIENCE, stream.read_exact(&mut body))
                    .await
                    .expect("body in time")
                    .expect("body");
                let mut full = head;
                full.extend_from_slice(&body);
                reply = parse(&full);
            }
        }
        (reply, Self { stream, buf: Vec::new(), pos: 0, mask_seed: 0x1357_9bdf, waits_at: None })
    }

    pub(super) async fn connect(addr: SocketAddr, from: &str, protocols: &str) -> Self {
        Self::connect_with_mark(addr, AGENT_MARK, from, protocols).await
    }

    pub(super) async fn connect_with_mark(addr: SocketAddr, mark: &str, from: &str, protocols: &str) -> Self {
        let (reply, client) = Self::upgrade_raw_with_mark(
            addr,
            mark,
            from,
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
                ("sec-websocket-protocol", protocols),
            ],
            &[],
        )
        .await;
        assert_eq!(reply.status, 101, "expected 101, got {} {}", reply.status, reply.text());
        assert_eq!(reply.header("sec-websocket-accept"), Some(compute_accept_key(CLIENT_WS_KEY).as_str()));
        assert_eq!(reply.header("sec-websocket-protocol"), Some(SUBPROTOCOL_V1));
        assert_eq!(reply.header("sec-websocket-extensions"), None, "PR-126: no extensions");
        assert_baseline_headers(&reply);
        client
    }

    pub(super) async fn upgrade_operator(
        addr: SocketAddr,
        from: &str,
        path: &str,
        cookie: Option<&str>,
        origin: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> (Reply, Self) {
        Self::upgrade_operator_taking(None, addr, from, path, cookie, origin, extra_headers).await
    }

    async fn upgrade_operator_taking(
        takes: Option<u32>,
        addr: SocketAddr,
        from: &str,
        path: &str,
        cookie: Option<&str>,
        origin: Option<&str>,
        extra_headers: &[(&str, &str)],
    ) -> (Reply, Self) {
        // A small place for what arrives: a peer that does not read leaves the rest with the server, as a slow network does.
        let socket = tokio::net::TcpSocket::new_v4().expect("a socket");
        if let Some(bytes) = takes {
            socket.set_recv_buffer_size(bytes).expect("a size");
        }
        let mut stream =
            tokio::time::timeout(PATIENCE, socket.connect(addr)).await.expect("connect in time").expect("connect");
        let _ = stream.set_nodelay(true);
        let host = ORIGIN.strip_prefix("https://").unwrap_or(ORIGIN);
        let mut req = format!(
            "GET {path} HTTP/1.1\r\n\
             host: {host}\r\n\
             x-ownrmm-proxy: {OPERATOR_MARK}\r\n\
             x-ownrmm-client-address: {from}\r\n"
        );
        if let Some(origin) = origin {
            req.push_str(&format!("origin: {origin}\r\n"));
        }
        if let Some(cookie) = cookie {
            req.push_str(&format!("cookie: {cookie}\r\n"));
        }
        for (name, val) in extra_headers {
            req.push_str(&format!("{name}: {val}\r\n"));
        }
        req.push_str("\r\n");
        stream.write_all(req.as_bytes()).await.expect("write upgrade");
        stream.flush().await.expect("flush upgrade");

        let mut head = Vec::new();
        let read_head = async {
            let mut one = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                let n = stream.read(&mut one).await.expect("read head");
                assert!(n > 0, "server closed before HTTP headers ended");
                head.push(one[0]);
            }
        };
        tokio::time::timeout(PATIENCE, read_head).await.expect("HTTP head in time");
        let mut reply = parse(&head);
        if reply.status != 101 {
            let len: usize = reply.header("content-length").map_or(0, |v| v.parse().expect("content-length"));
            if len > 0 {
                let mut body = vec![0u8; len];
                tokio::time::timeout(PATIENCE, stream.read_exact(&mut body))
                    .await
                    .expect("body in time")
                    .expect("body");
                let mut full = head;
                full.extend_from_slice(&body);
                reply = parse(&full);
            }
        }
        (reply, Self { stream, buf: Vec::new(), pos: 0, mask_seed: 0x2468_ace0, waits_at: None })
    }

    pub(super) async fn connect_operator(addr: SocketAddr, from: &str, path: &str, cookie: &str) -> Self {
        Self::connect_operator_taking(None, addr, from, path, cookie).await
    }

    /// With a place for only `takes` bytes that it has not read.
    pub(super) async fn connect_operator_taking(
        takes: Option<u32>,
        addr: SocketAddr,
        from: &str,
        path: &str,
        cookie: &str,
    ) -> Self {
        let (reply, client) = Self::upgrade_operator_taking(
            takes,
            addr,
            from,
            path,
            Some(cookie),
            Some(ORIGIN),
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
                ("sec-websocket-protocol", OPERATOR_STREAM_SUBPROTOCOL),
            ],
        )
        .await;
        assert_eq!(reply.status, 101, "expected 101, got {} {}", reply.status, reply.text());
        assert_eq!(reply.header("sec-websocket-accept"), Some(compute_accept_key(CLIENT_WS_KEY).as_str()));
        assert_eq!(reply.header("sec-websocket-protocol"), Some(OPERATOR_STREAM_SUBPROTOCOL));
        assert_eq!(reply.header("sec-websocket-extensions"), None, "no extensions");
        assert_baseline_headers(&reply);
        client
    }

    /// Sends as much of the flood as the connection takes now, and does not wait. Nothing else may be sent after it.
    pub(super) fn pours(&self, flood: &mut Flood) {
        while let Ok(written) = self.stream.try_write(&flood.frames[flood.at..]) {
            flood.at = (flood.at + written) % flood.frames.len();
        }
    }

    fn next_mask(&mut self) -> [u8; 4] {
        self.mask_seed = self.mask_seed.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        self.mask_seed.to_be_bytes()
    }

    fn encode_masked_frame(&mut self, fin: bool, opcode: u8, payload: &[u8]) -> Vec<u8> {
        let mask = self.next_mask();
        let mut frame = Vec::with_capacity(14 + payload.len());
        frame.push((if fin { 0x80 } else { 0 }) | (opcode & 0x0f));
        if payload.len() <= 125 {
            frame.push(0x80 | u8::try_from(payload.len()).expect("<= 125"));
        } else if let Ok(len16) = u16::try_from(payload.len()) {
            frame.push(0x80 | 126);
            frame.extend_from_slice(&len16.to_be_bytes());
        } else {
            frame.push(0x80 | 127);
            frame.extend_from_slice(&(payload.len() as u64).to_be_bytes());
        }
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
        frame
    }

    async fn send_raw(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.expect("write raw");
        self.stream.flush().await.expect("flush raw");
    }

    pub(super) async fn send_fragment(&mut self, fin: bool, opcode: u8, payload: &[u8]) {
        let frame = self.encode_masked_frame(fin, opcode, payload);
        self.send_raw(&frame).await;
    }

    pub(super) async fn send_text(&mut self, payload: &[u8]) {
        let frame = self.encode_masked_frame(true, 0x1, payload);
        self.send_raw(&frame).await;
    }

    /// [`Self::send_text`] on a connection that the server may have closed. `false` when it has.
    pub(super) async fn try_send_text(&mut self, payload: &[u8]) -> bool {
        let frame = self.encode_masked_frame(true, 0x1, payload);
        self.stream.write_all(&frame).await.is_ok() && self.stream.flush().await.is_ok()
    }

    pub(super) async fn send_binary(&mut self, payload: &[u8]) {
        let frame = self.encode_masked_frame(true, 0x2, payload);
        self.send_raw(&frame).await;
    }

    pub(super) async fn send_ping(&mut self, payload: &[u8]) {
        let frame = self.encode_masked_frame(true, 0x9, payload);
        self.send_raw(&frame).await;
    }

    pub(super) async fn send_close(&mut self, code: u16, reason: &str) {
        let mut payload = Vec::with_capacity(2 + reason.len());
        payload.extend_from_slice(&code.to_be_bytes());
        payload.extend_from_slice(reason.as_bytes());
        let frame = self.encode_masked_frame(true, 0x8, &payload);
        self.send_raw(&frame).await;
    }

    pub(super) async fn send_pong(&mut self, payload: &[u8]) {
        let frame = self.encode_masked_frame(true, 0xA, payload);
        self.send_raw(&frame).await;
    }

    async fn read_exact(&mut self, dst: &mut [u8]) -> bool {
        let mut filled = 0;
        while filled < dst.len() {
            if self.pos < self.buf.len() {
                let take = (self.buf.len() - self.pos).min(dst.len() - filled);
                dst[filled..filled + take].copy_from_slice(&self.buf[self.pos..self.pos + take]);
                self.pos += take;
                filled += take;
                continue;
            }
            let mut tmp = [0u8; 4096];
            let Ok(res) = tokio::time::timeout(PATIENCE, self.stream.read(&mut tmp)).await else {
                let at = self.waits_at.map(ToString::to_string).unwrap_or_default();
                panic!("the server sent nothing for {PATIENCE:?}, awaited at {at}");
            };
            match res {
                Ok(0) | Err(_) => return false,
                Ok(n) => {
                    self.buf.clear();
                    self.buf.extend_from_slice(&tmp[..n]);
                    self.pos = 0;
                }
            }
        }
        true
    }

    /// The next frame. This and the four below that wait as well are no `async fn`s, because only so they learn who calls them.
    #[track_caller]
    pub(super) fn recv(&mut self) -> impl Future<Output = ClientWsEvent> + Send {
        self.waits_at = Some(Location::caller());
        self.next_event()
    }

    async fn next_event(&mut self) -> ClientWsEvent {
        let mut header = [0u8; 2];
        if !self.read_exact(&mut header).await {
            return ClientWsEvent::Eof;
        }
        let fin = (header[0] & 0x80) != 0;
        let rsv = header[0] & 0x70;
        let opcode = header[0] & 0x0f;
        let masked = (header[1] & 0x80) != 0;
        let len7 = header[1] & 0x7f;
        assert!(fin && rsv == 0 && !masked, "server frame must be unmasked FIN=1 RSV=0: {header:?}");
        let len = match len7 {
            0..=125 => usize::from(len7),
            126 => {
                let mut ext = [0u8; 2];
                assert!(self.read_exact(&mut ext).await);
                usize::from(u16::from_be_bytes(ext))
            }
            127 => {
                let mut ext = [0u8; 8];
                assert!(self.read_exact(&mut ext).await);
                usize::try_from(u64::from_be_bytes(ext)).expect("usize")
            }
            _ => unreachable!(),
        };
        let mut payload = vec![0u8; len];
        if len > 0 && !self.read_exact(&mut payload).await {
            return ClientWsEvent::Eof;
        }
        match opcode {
            0x1 => ClientWsEvent::Text(payload),
            0x9 => ClientWsEvent::Ping(payload),
            0xA => ClientWsEvent::Pong(payload),
            0x8 => {
                if payload.len() >= 2 {
                    let code = u16::from_be_bytes([payload[0], payload[1]]);
                    let reason = String::from_utf8(payload[2..].to_vec()).expect("utf8 close reason");
                    ClientWsEvent::Closed { code: Some(code), reason }
                } else {
                    ClientWsEvent::Closed { code: None, reason: String::new() }
                }
            }
            other => panic!("unexpected server opcode {other}"),
        }
    }

    #[track_caller]
    pub(super) fn expect_text(&mut self) -> impl Future<Output = Vec<u8>> + Send {
        self.waits_at = Some(Location::caller());
        self.next_text()
    }

    async fn next_text(&mut self) -> Vec<u8> {
        match self.next_event().await {
            ClientWsEvent::Text(bytes) => bytes,
            other => panic!("expected Text frame, got {other:?}"),
        }
    }

    #[track_caller]
    pub(super) fn expect_close(&mut self, expected_code: u16) -> impl Future<Output = String> + Send {
        self.waits_at = Some(Location::caller());
        async move {
            match self.next_event().await {
                ClientWsEvent::Closed { code, reason } => {
                    assert_eq!(code, Some(expected_code), "close reason: {reason:?}");
                    reason
                }
                other => panic!("expected Close({expected_code}), got {other:?}"),
            }
        }
    }

    #[track_caller]
    pub(super) fn authenticate(
        &mut self,
        device_id: &Id,
        key: &SigningKey,
        now_ms: u64,
    ) -> impl Future<Output = Welcome> + Send {
        self.waits_at = Some(Location::caller());
        async move {
            let challenge = Challenge::decode(&self.next_text().await).expect("Challenge");
            let auth_bytes =
                Auth::build(key, device_id, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), now_ms)
                    .expect("Auth");
            self.send_text(&auth_bytes).await;
            Welcome::decode(&self.next_text().await).expect("Welcome")
        }
    }

    pub(super) async fn send_agent_frame(&mut self, seq: u64, re: Option<u64>, frame: AgentFrame) {
        let bytes = Framed { seq, re, frame }.encode(&EffectiveLimits::BUILT_IN).expect("encode agent frame");
        self.send_text(&bytes).await;
    }

    #[track_caller]
    pub(super) fn recv_server_frame(&mut self) -> impl Future<Output = Framed<ServerFrame>> + Send {
        self.waits_at = Some(Location::caller());
        async move {
            let bytes = self.next_text().await;
            decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("decode server frame")
        }
    }
}

pub(super) fn sample_hello(features: &[&str]) -> Hello {
    Hello {
        hostname: "lab-win11-01".to_owned(),
        os: OsInfo {
            family: OsFamily::Windows,
            name: "Windows 11 Pro".to_owned(),
            version: "24H2".to_owned(),
            build: "26100".to_owned(),
            edition: "Pro".to_owned(),
            arch: Arch::X86_64,
        },
        agent: AgentInfo { version: Version::parse("0.1.0").expect("v"), target: "x86_64-pc-windows-msvc".to_owned() },
        timezone: Timezone { iana: Some("America/Chicago".to_owned()), utc_offset_s: -21_600 },
        boot_time_ms: 1_700_000_000_000,
        policy_sha256: None,
        policy_schemas: BTreeMap::new(),
        journal_id: Id::from_bytes([0xab; 16]),
        capabilities: BTreeMap::new(),
        features: features.iter().map(|s| (*s).to_owned()).collect(),
    }
}

pub(super) fn sample_heartbeat(now_ms: u64) -> Heartbeat {
    Heartbeat {
        time_ms: now_ms,
        uptime_s: 3600,
        cpu_permille: 120,
        mem_total_kib: 16_777_216,
        mem_used_kib: 8_000_000,
        disks: Vec::new(),
        policy_sha256: None,
        pending_reboot: false,
        jobs_running: 0,
    }
}

pub(super) async fn enroll_device(
    world: &World,
    cookie: &str,
    tenant: &Id,
    site_name: &str,
    seed: u8,
) -> (Id, SigningKey) {
    let site_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/sites"),
            Some(cookie),
            Some(&sjson!({ "name": site_name }).to_string()),
        )
        .await;
    assert_eq!(site_reply.status, 201, "{}", site_reply.text());
    let site: SiteInfo = serde_json::from_slice(&site_reply.body).expect("SiteInfo");

    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
            Some(cookie),
            Some(&sjson!({ "site_id": site.id.as_str(), "lifetime_s": 3600, "max_uses": 1 }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "{}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    let token = EnrollmentToken::parse(&created.token).expect("valid token");

    let key = SigningKey::from_seed(KeyFamily::Device, &[seed; 32]);
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: format!("host-{seed}"),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("v"),
        time_ms: world.now_ms(),
    };
    let body = build_enroll_request(&key, &token, facts).expect("enroll body");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(CLIENT)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    let reply = world.server.send(Listener::Agent, &req).await;
    assert_eq!(reply.status, 200, "{}", reply.text());
    let enrolled = EnrollResponse::decode(&reply.body).expect("EnrollResponse");
    (enrolled.device_id, key)
}

async fn revoke_device_in_db(world: &World, tenant: &Id, actor: &Account, device: &Id) {
    let scope = TenantScope::for_operator(&world.db, &actor.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
    let outcome = tx.revoke_device(device, world.now_ms()).await.expect("revoke");
    assert!(matches!(outcome, RevokedDevice::Revoked { .. }));
    tx.commit().await.expect("commit revoke");
}

async fn archive_tenant_in_db(world: &World, tenant: &Id, actor: &Account) {
    let scope = TenantScope::for_operator(&world.db, &actor.id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
    assert!(matches!(
        tx.archive_tenant(&actor.id, world.now_ms()).await.expect("archive"),
        ArchiveOutcome::Archived(_)
    ));
    tx.commit().await.expect("commit archive");
}

async fn until(what: &str, mut holds: impl FnMut() -> bool) {
    let began = Instant::now();
    while !holds() {
        assert!(began.elapsed() < PATIENCE, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(2)).await;
    }
}

async fn duplicate_alerts_for(world: &World, tenant: &Id, device: &Id) -> Vec<(Id, String, i32, String)> {
    world.database.duplicate_identity_alerts(tenant, device).await
}

#[test]
fn pr_42_to_pr_50_pr_127_pr_161_channel_handshake_wrong_signatures_revoked_archived_and_audits() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        let (dev_a, key_a) = enroll_device(world, &admin_s, &tenant_a, "Site A", 0x11).await;
        let (dev_b, key_b) = enroll_device(world, &admin_s, &tenant_b, "Site B", 0x22).await;
        let agent_addr = world.server.running.agent;

        // D-16 / PR-162: operator listener refuses `/v1/agent/channel` with 404; non-GET (including HEAD) on agent returns 405.
        let on_operator = world.server.via_proxy(Listener::Operator, request("GET", "/v1/agent/channel")).await;
        assert_eq!((on_operator.status, error_code(&on_operator).as_str()), (404, "not_found"));
        let wrong_method = world.server.via_proxy(Listener::Agent, request("POST", "/v1/agent/channel")).await;
        assert_eq!((wrong_method.status, error_code(&wrong_method).as_str()), (405, "method_not_allowed"));
        let head_method = world.server.via_proxy(Listener::Agent, request("HEAD", "/v1/agent/channel")).await;
        assert_eq!(head_method.status, 405);

        // Missing WS upgrade headers -> 400 bad_request.
        let plain = world.server.via_proxy(Listener::Agent, request("GET", "/v1/agent/channel")).await;
        assert_eq!((plain.status, error_code(&plain).as_str()), (400, "bad_request"));

        // PR-126: offering `Sec-WebSocket-Extensions: permessage-deflate` gets 101 with NO extension header.
        let (reply, mut ws) = TestWsClient::upgrade_raw(
            agent_addr,
            CLIENT,
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
                ("sec-websocket-protocol", SUBPROTOCOL_V1),
                ("sec-websocket-extensions", "permessage-deflate"),
            ],
            &[],
        )
        .await;
        assert_eq!(reply.status, 101);
        assert_eq!(reply.header("sec-websocket-extensions"), None);

        // Happy-path challenge -> auth -> welcome -> Pending::established exits Stage::Upgrade.
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let welcome = ws.authenticate(&dev_a, &key_a, world.now_ms()).await;
        assert_eq!(welcome.heartbeat_interval_s, 60);
        assert_eq!(welcome.server_time_ms, world.now_ms());
        assert_eq!(
            welcome.features,
            vec![
                START_GRANT_FEATURE.to_owned(),
                INVENTORY_FEATURE.to_owned(),
                DAILY_SERVICES_FEATURE.to_owned(),
                POLICY_REPORT_FEATURE.to_owned(),
                EVENT_LOG_FEATURE.to_owned(),
                UNINSTALL_FEATURE.to_owned(),
                REMOTE_ACCESS_FEATURE.to_owned(),
                PATCH_FEATURE.to_owned(),
                BACKUP_FEATURE.to_owned(),
                SIGNED_MODE_FEATURE.to_owned(),
                SIGNED_JOB_FEATURE.to_owned(),
                PROTECTION_FLOOR_FEATURE.to_owned(),
                INSTALL_FEATURE.to_owned(),
                RESTART_FEATURE.to_owned(),
                TERMINAL_FEATURE.to_owned(),
            ]
        );
        until("upgrade stage released after welcome", || {
            world.state().room(Stage::Upgrade, Listener::Agent).occupied() == 0
        })
        .await;
        assert_eq!(world.state().0.channels.connection_info(&dev_a).expect("live").session_id, welcome.session_id);
        // PR-161 / MT-106: normal handshake writes 0 audit entries.
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);

        // PR-149: `devices.last_protocol_version` persisted as 1.
        {
            let scope = TenantScope::for_device(&world.db, &dev_a).await.expect("scope").expect("found");
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let detail = tx.device_detail(&dev_a).await.expect("detail").expect("present");
            assert_eq!(detail.last_protocol_version, Some(1));
        }
        drop(ws);
        until("channel unregistered after client drop", || world.state().0.channels.active_count() == 0).await;

        // PR-48 / PR-125: unknown device -> 4401, 0 audit entries.
        let unknown_id = Id::from_bytes([0x99; 16]);
        let wrong_key = SigningKey::from_seed(KeyFamily::Device, &[0x77; 32]);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let auth = Auth::build(
            &wrong_key,
            &unknown_id,
            &challenge,
            AGENT_ORIGIN,
            Version::parse("0.1.0").expect("v"),
            world.now_ms(),
        )
        .expect("auth");
        ws.send_text(&auth).await;
        assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated");
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before);

        // PR-48 / PR-161: wrong Ed25519 signature for known device -> 4401 + 1 `device.handshake_failed` (`bad_signature`).
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let auth = Auth::build(
            &wrong_key,
            &dev_a,
            &challenge,
            AGENT_ORIGIN,
            Version::parse("0.1.0").expect("v"),
            world.now_ms(),
        )
        .expect("auth");
        ws.send_text(&auth).await;
        assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated");
        let audit_after_bad_sig = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(audit_after_bad_sig.len(), audit_before + 1);
        let entry = audit_after_bad_sig.last().expect("entry");
        assert_eq!(entry.entry.action, "device.handshake_failed");
        assert_eq!(entry.entry.actor, AuditActor::System);
        assert_eq!(entry.entry.target, Some(("device".to_owned(), Some(dev_a.clone()))));
        assert_eq!(detail_of(entry, "reason"), Some("bad_signature"));
        assert_eq!(detail_of(entry, "client").map(str::len), Some(8));

        // PR-47 / PR-161: wrong nonce, audience, protocol, purpose, and device_id!=key_id all close 4401 and
        // are suppressed within the 1-hour audit cooldown.
        for bad_case in ["wrong_nonce", "wrong_audience", "wrong_protocol", "wrong_purpose", "mismatched_device"] {
            let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
            let payload = HandshakePayload {
                device_id: if bad_case == "mismatched_device" { dev_b.clone() } else { dev_a.clone() },
                nonce: if bad_case == "wrong_nonce" { FixedBytes([0xee; 32]) } else { challenge.nonce },
                audience: if bad_case == "wrong_audience" {
                    "other.example.test".to_owned()
                } else {
                    AGENT_ORIGIN.to_owned()
                },
                protocol: if bad_case == "wrong_protocol" { 2 } else { PROTOCOL_V1 },
                agent_version: Version::parse("0.1.0").expect("v"),
                time_ms: world.now_ms(),
            };
            let payload_bytes = ownrmm_proto::json::encode(&payload, 4096).expect("payload");
            let purpose = if bad_case == "wrong_purpose" { Purpose::Enroll } else { Purpose::Handshake };
            let proof = Envelope::seal(&key_a, purpose, dev_a.as_str(), payload_bytes).expect("seal");
            let wire = ownrmm_proto::json::encode(&sjson!({ "t": "auth", "proof": proof }), 4096).expect("wire");
            ws.send_text(&wire).await;
            assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated", "{bad_case}");
        }
        assert_eq!(
            world.tenant_audit(&tenant_a, &admin).await.len(),
            audit_before + 1,
            "1h cooldown suppresses extras"
        );

        // Advance wall clock by 1 hour: next `bad_claims` failure writes a fresh `device.handshake_failed`.
        world.wall().advance_ms(3_600_000);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let auth = Auth::build(
            &key_a,
            &dev_a,
            &challenge,
            "wrong.example.test",
            Version::parse("0.1.0").expect("v"),
            world.now_ms(),
        )
        .expect("auth");
        ws.send_text(&auth).await;
        assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated");
        let audit_after_1h = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(audit_after_1h.len(), audit_before + 2);
        assert_eq!(detail_of(audit_after_1h.last().expect("entry"), "reason"), Some("bad_claims"));

        // PR-49: revoked device with WRONG signature -> 4401 (does NOT leak revocation); with VALID signature -> 4403!
        revoke_device_in_db(world, &tenant_a, &admin, &dev_a).await;
        world.wall().advance_ms(3_600_000);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let bad_sig = Auth::build(
            &wrong_key,
            &dev_a,
            &challenge,
            AGENT_ORIGIN,
            Version::parse("0.1.0").expect("v"),
            world.now_ms(),
        )
        .expect("auth");
        ws.send_text(&bad_sig).await;
        assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated");

        world.wall().advance_ms(3_600_000);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let good_sig =
            Auth::build(&key_a, &dev_a, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                .expect("auth");
        ws.send_text(&good_sig).await;
        assert_eq!(ws.expect_close(close::REVOKED).await, "revoked");
        let audit_after_revoked = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(detail_of(audit_after_revoked.last().expect("entry"), "reason"), Some("revoked"));

        // MT-7 / PR-49 / PR-161: device of an archived tenant with VALID signature gets `4403` and writes 0 audit entries.
        archive_tenant_in_db(world, &tenant_b, &admin).await;
        let audit_b_before = world.tenant_audit(&tenant_b, &admin).await.len();
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let auth_b =
            Auth::build(&key_b, &dev_b, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                .expect("auth");
        ws.send_text(&auth_b).await;
        assert_eq!(ws.expect_close(close::REVOKED).await, "revoked");
        assert_eq!(world.tenant_audit(&tenant_b, &admin).await.len(), audit_b_before);

        assert!(!world.server.logged("handshake_failures_counted").is_empty());
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("audit chains verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_134_pr_110_pr_160_revocation_races_registration_and_closes_displaced_connections() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_s, "Tenant A").await;
        let tenant_b = world.tenant(&admin_s, "Tenant B").await;
        let agent_addr = world.server.running.agent;

        // Deterministic PR-134 Interleavings A (revoke commits BEFORE register), B (AFTER register BEFORE second
        // read), and C (AFTER second read BEFORE welcome).
        for (idx, target_point) in [
            HandshakeHookPoint::BeforeRegister,
            HandshakeHookPoint::AfterRegisterBeforeRecheck,
            HandshakeHookPoint::AfterRecheckBeforeWelcome,
        ]
        .into_iter()
        .enumerate()
        {
            let seed = 0x30 + u8::try_from(idx).expect("idx");
            let (dev, key) = enroll_device(world, &admin_s, &tenant_a, &format!("Race {idx}"), seed).await;

            let hit = Arc::new(Notify::new());
            let go = Arc::new(Notify::new());
            let (hit_cb, go_cb) = (hit.clone(), go.clone());
            *world.state().0.handshake_hook.lock().expect("hook") = Some(Arc::new(move |pt, _| {
                let (hit_cb, go_cb) = (hit_cb.clone(), go_cb.clone());
                Box::pin(async move {
                    if pt == target_point {
                        hit_cb.notify_one();
                        go_cb.notified().await;
                    }
                })
            }));

            let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
            let auth =
                Auth::build(&key, &dev, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                    .expect("auth");
            ws.send_text(&auth).await;

            tokio::time::timeout(PATIENCE, hit.notified()).await.expect("hook hit");
            revoke_device_in_db(world, &tenant_a, &admin, &dev).await;
            let _ = world.state().0.channels.revoke_device(&tenant_a, &dev);
            go.notify_one();

            // Must receive 4403 directly (never welcome!) and leave zero registered connections.
            assert_eq!(ws.expect_close(close::REVOKED).await, "revoked", "{target_point:?}");
            until("registry empty after PR-134 race", || world.state().0.channels.connection_info(&dev).is_none())
                .await;
            *world.state().0.handshake_hook.lock().expect("hook") = None;
        }

        // Deterministic Interleaving D (PR-160): C1 is live; C2 displaces C1 into its 5-second ping window,
        // and revocation hits before C2's PR-134 second read -> BOTH C1 and C2 close with `4403`!
        let (dev_d, key_d) = enroll_device(world, &admin_s, &tenant_a, "Displaced Race", 0x39).await;
        let mut c1 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _w1 = c1.authenticate(&dev_d, &key_d, world.now_ms()).await;
        c1.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("C1 hello received", || {
            world.state().0.channels.connection_info(&dev_d).is_some_and(|i| i.hello_received)
        })
        .await;

        let hit = Arc::new(Notify::new());
        let go = Arc::new(Notify::new());
        let (hit_cb, go_cb) = (hit.clone(), go.clone());
        *world.state().0.handshake_hook.lock().expect("hook") = Some(Arc::new(move |pt, _| {
            let (hit_cb, go_cb) = (hit_cb.clone(), go_cb.clone());
            Box::pin(async move {
                if pt == HandshakeHookPoint::AfterRegisterBeforeRecheck {
                    hit_cb.notify_one();
                    go_cb.notified().await;
                }
            })
        }));

        let mut c2 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let ch2 = Challenge::decode(&c2.expect_text().await).expect("ch2");
        let auth2 =
            Auth::build(&key_d, &dev_d, &ch2, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                .expect("auth2");
        c2.send_text(&auth2).await;
        tokio::time::timeout(PATIENCE, hit.notified()).await.expect("C2 registered");

        // C1 is now in its 5-second ping window (receiving Ping). Revoke device in DB without even calling
        // `revoke_device` externally — C2's PR-134 second read MUST close BOTH C2 and superseded C1 with 4403!
        assert!(matches!(c1.recv().await, ClientWsEvent::Ping(_)), "C1 entered 5s ping probe");
        revoke_device_in_db(world, &tenant_a, &admin, &dev_d).await;
        go.notify_one();

        assert_eq!(c2.expect_close(close::REVOKED).await, "revoked");
        assert_eq!(c1.expect_close(close::REVOKED).await, "revoked");
        *world.state().0.handshake_hook.lock().expect("hook") = None;
        until("both C1 and C2 unregistered", || {
            world.state().0.channels.active_count() == 0 && world.state().0.channels.superseded_count() == 0
        })
        .await;

        // Tenant-wide revocation isolates tenants: revoking Tenant A closes Tenant A's live channel with 4403
        // while Tenant B's live channel keeps running cleanly.
        let (dev_a2, key_a2) = enroll_device(world, &admin_s, &tenant_a, "Live A", 0x3a).await;
        let (dev_b2, key_b2) = enroll_device(world, &admin_s, &tenant_b, "Live B", 0x3b).await;
        let mut ws_a = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_a.authenticate(&dev_a2, &key_a2, world.now_ms()).await;
        let mut ws_b = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_b.authenticate(&dev_b2, &key_b2, world.now_ms()).await;
        ws_b.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;

        assert_eq!(world.state().0.channels.revoke_tenant(&tenant_a), 1);
        assert_eq!(ws_a.expect_close(close::REVOKED).await, "revoked");
        ws_b.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let ack = ws_b.recv_server_frame().await;
        assert_eq!(ack.re, Some(2));
        assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(_)));
        drop(ws_b);

        // 10-round hook-free concurrent race: handshake vs DB revocation + registry signal.
        for round in 0..10u8 {
            let (dev, key) =
                enroll_device(world, &admin_s, &tenant_a, &format!("Concurrent {round}"), 0x40 + round).await;
            let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let challenge = Challenge::decode(&ws.expect_text().await).expect("challenge");
            let auth =
                Auth::build(&key, &dev, &challenge, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                    .expect("auth");

            let db = world.db.clone();
            let channels = world.state().0.channels.clone();
            let (t_id, actor_id, d_id) = (tenant_a.clone(), admin.id.clone(), dev.clone());
            let now = world.now_ms();
            let revoke_task = tokio::spawn(async move {
                let scope = TenantScope::for_operator(&db, &actor_id, &t_id).await.expect("scope").expect("found");
                let mut tx = scope.begin(&db).await.expect("tx");
                tx.lock_tenant(Hold::Shared).await.expect("lock");
                let _ = tx.revoke_device(&d_id, now).await.expect("revoke");
                tx.commit().await.expect("commit");
                channels.revoke_device(&t_id, &d_id);
            });
            ws.send_text(&auth).await;
            revoke_task.await.expect("revoke task");

            // Either rejected before welcome (4403 immediately) or welcomed and immediately closed 4403.
            match ws.recv().await {
                ClientWsEvent::Closed { code, .. } => assert_eq!(code, Some(close::REVOKED)),
                ClientWsEvent::Text(bytes) => {
                    assert!(Welcome::decode(&bytes).is_ok());
                    assert_eq!(ws.expect_close(close::REVOKED).await, "revoked");
                }
                other => panic!("unexpected event in round {round}: {other:?}"),
            }
            until("revoked device unregistered", || world.state().0.channels.connection_info(&dev).is_none()).await;

            // Reconnect is permanently denied with 4403.
            let mut again = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let ch = Challenge::decode(&again.expect_text().await).expect("ch");
            let a = Auth::build(&key, &dev, &ch, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
                .expect("a");
            again.send_text(&a).await;
            assert_eq!(again.expect_close(close::REVOKED).await, "revoked");
        }

        owned.stop().await;
    });
}

#[test]
fn pr_51_pr_160_replace_live_connection_late_close_live_pong_and_rapid_replace_alerts() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { channel_duplicate_ping_timeout: Duration::from_millis(250), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().stop();
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Dup").await;
        let (device, key) = enroll_device(world, &admin_s, &tenant, "Site Dup", 0x55).await;
        let agent_addr = world.server.running.agent;

        // 1. Live connection C1 established and active.
        let mut c1 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w1 = c1.authenticate(&device, &key, world.now_ms()).await;
        c1.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        c1.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(c1.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // 2. C2 authenticates for the same device; C2 receives welcome immediately while C1 is still open!
        let mut c2 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w2 = c2.authenticate(&device, &key, world.now_ms()).await;
        assert_ne!(w1.session_id, w2.session_id);
        c2.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        c2.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(c2.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // 3. C1 receives the PR-51 WebSocket Ping, sends an ignored >4 KiB protocol frame (proving the probe
        // does not shrink max_recv_bytes below established frame limits), then replies Pong LATE.
        let ping_payload = match c1.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C1, got {other:?}"),
        };
        let large_ignored = format!(r#"{{"t":"job.output","seq":3,"pad":"{}"}}"#, "x".repeat(5_000));
        c1.send_text(large_ignored.as_bytes()).await;
        c1.send_pong(&ping_payload).await;

        // C1 receives bye(replaced) + 4409 (NOT a heartbeat.ack!) and closes late.
        let bye_frame = c1.recv_server_frame().await;
        assert_eq!(bye_frame.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c1.expect_close(close::REPLACED).await, "replaced");
        drop(c1);
        until("C1 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        // Exactly ONE live mapping remains, pointing to C2, and C2 keeps serving frames!
        assert_eq!(world.state().0.channels.active_count(), 1);
        assert_eq!(world.state().0.channels.connection_info(&device).expect("C2 live").session_id, w2.session_id);
        world.state().0.clock.advance_ms(30_000);
        c2.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert_eq!(c2.recv_server_frame().await.re, Some(3));

        // Durable PR-51/PR-160 alert + audit entry recorded.
        let alerts = duplicate_alerts_for(world, &tenant, &device).await;
        assert_eq!(alerts.len(), 1);
        let (alert_id, sev, occ, det) = &alerts[0];
        assert_eq!((sev.as_str(), *occ), ("high", 1));
        let det_json: serde_json::Value = serde_json::from_str(det).expect("detail json");
        assert_eq!(det_json["trigger"], "live_pong");
        assert_eq!(det_json["new_session_id"], w2.session_id.as_str());
        assert_eq!(det_json["previous_session_id"], w1.session_id.as_str());

        let audit = world.tenant_audit(&tenant, &admin).await;
        let dup_entries: Vec<_> = audit.iter().filter(|e| e.entry.action == "duplicate_identity").collect();
        assert_eq!(dup_entries.len(), 1);
        assert_eq!(detail_of(dup_entries[0], "alert_id"), Some(alert_id.as_str()));
        assert_eq!(detail_of(dup_entries[0], "trigger"), Some("live_pong"));

        // 4. Second replacement (C3 replaces C2), C2 does NOT answer Ping -> times out -> 4409, no new alert!
        let mut c3 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w3 = c3.authenticate(&device, &key, world.now_ms()).await;
        assert!(matches!(c2.recv().await, ClientWsEvent::Ping(_)));
        let bye2 = c2.recv_server_frame().await;
        assert_eq!(bye2.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c2.expect_close(close::REPLACED).await, "replaced");
        drop(c2);
        assert_eq!(duplicate_alerts_for(world, &tenant, &device).await[0].2, 1, "silent replacement raises no alert");

        // 5. Third replacement within 10 min (C4 replaces C3) -> `rapid_replace` fires AND C3 also answers Pong.
        // PR-160 dual-trigger dedup: occurrences increments ONCE (1 -> 2), trigger is `rapid_replace`, 0 extra audit within 1h.
        let mut c4 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w4 = c4.authenticate(&device, &key, world.now_ms()).await;
        let ping3 = match c3.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C3, got {other:?}"),
        };
        c3.send_pong(&ping3).await;
        let bye3 = c3.recv_server_frame().await;
        assert_eq!(bye3.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c3.expect_close(close::REPLACED).await, "replaced");
        drop(c3);
        until("C3 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        let alerts_after_3 = duplicate_alerts_for(world, &tenant, &device).await;
        assert_eq!(alerts_after_3.len(), 1);
        assert_eq!(alerts_after_3[0].2, 2, "dual trigger deduplicated to one increment");
        let det3: serde_json::Value = serde_json::from_str(&alerts_after_3[0].3).expect("json");
        assert_eq!(det3["trigger"], "rapid_replace");
        assert_eq!(det3["replacements_in_window"], 3);
        assert_eq!(det3["new_session_id"], w4.session_id.as_str());
        assert_eq!(det3["previous_session_id"], w3.session_id.as_str());
        let dup_count_before_1h =
            world.tenant_audit(&tenant, &admin).await.iter().filter(|e| e.entry.action == "duplicate_identity").count();
        assert_eq!(dup_count_before_1h, 1, "hourly audit cooldown applies after alert open");

        // 6. After 1 hour, another duplicate triggers a second audit entry and increments occurrences to 3.
        world.wall().advance_ms(3_600_000);
        let mut c5 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _w5 = c5.authenticate(&device, &key, world.now_ms()).await;
        let ping4 = match c4.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C4, got {other:?}"),
        };
        c4.send_pong(&ping4).await;
        let _ = c4.recv_server_frame().await;
        assert_eq!(c4.expect_close(close::REPLACED).await, "replaced");
        drop((c4, c5));

        assert_eq!(duplicate_alerts_for(world, &tenant, &device).await[0].2, 3);
        let dup_count_after_1h =
            world.tenant_audit(&tenant, &admin).await.iter().filter(|e| e.entry.action == "duplicate_identity").count();
        assert_eq!(dup_count_after_1h, 2);

        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("audit chains verify");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");
        owned.stop().await;
    });
}

#[test]
fn pr_43_pr_126_pr_127_pr_161_pre_auth_resource_limits_timeouts_and_framing() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_upgrades: Rule { limit: 6, window_ms: 60_000 },
            handshake_failures: LockoutRule { limit: 2, window_ms: 60_000, lockout_ms: 60_000 },
            handshake_failure_slow_concurrency: 2,
            channel_handshake_timeout: Duration::from_millis(350),
            agent_upgrade_timeout: Duration::from_millis(2_000),
            agent_upgrades: 3,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Limits").await;
        let (device, key) = enroll_device(world, &admin_s, &tenant, "Site L", 0x61).await;
        let agent_addr = world.server.running.agent;

        // 1. PR-43 / PR-161 / PR-64: handshake `4408` timeout is sent reliably BEFORE the 2000 ms listener backstop,
        // even while the peer sends WebSocket Pings (which must NOT reset the handshake deadline).
        let started = Instant::now();
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.1", SUBPROTOCOL_V1).await;
        let _ch = Challenge::decode(&ws.expect_text().await).expect("challenge");
        tokio::time::sleep(Duration::from_millis(80)).await;
        ws.send_ping(b"still-here").await;
        assert_eq!(ws.recv().await, ClientWsEvent::Pong(b"still-here".to_vec()));
        assert_eq!(ws.expect_close(close::TIMEOUT).await, "timeout");
        let elapsed = started.elapsed();
        assert!(elapsed >= Duration::from_millis(200) && elapsed < Duration::from_millis(1_500), "elapsed={elapsed:?}");

        // 2. PR-126 / PR-43: > 4 KiB single frame AND multi-fragment overflow during handshake -> 4413.
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.2", SUBPROTOCOL_V1).await;
        let _ch = Challenge::decode(&ws.expect_text().await).expect("challenge");
        ws.send_text(&vec![b'a'; 4097]).await;
        assert_eq!(ws.expect_close(close::TOO_LARGE).await, "too large");

        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.3", SUBPROTOCOL_V1).await;
        let _ch = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let frag1 = ws.encode_masked_frame(false, 0x1, &vec![b'a'; 3000]);
        ws.send_raw(&frag1).await;
        // Second fragment header declares 1500 bytes (3000 + 1500 = 4500 > 4096); don't even send payload!
        let mut frag2_head = vec![0x80u8, 0x80 | 126];
        frag2_head.extend_from_slice(&1500u16.to_be_bytes());
        ws.send_raw(&frag2_head).await;
        assert_eq!(ws.expect_close(close::TOO_LARGE).await, "too large");

        // 3. PR-9 & PR-127 pre-auth protocol violations -> 4400.
        // Binary frame.
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.4", SUBPROTOCOL_V1).await;
        let _ch = ws.expect_text().await;
        ws.send_binary(b"bin").await;
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");

        // Unmasked client frame.
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.5", SUBPROTOCOL_V1).await;
        let _ch = ws.expect_text().await;
        ws.send_raw(&[0x81, 0x02, b'{', b'}']).await;
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");

        // Wrong frame type instead of `auth`.
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.6", SUBPROTOCOL_V1).await;
        let _ch = ws.expect_text().await;
        ws.send_text(br#"{"t":"hello","seq":1}"#).await;
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");

        // Pipelined data frame sent BEFORE server sent `challenge` (PR-127).
        let mask = [1u8, 2, 3, 4];
        let mut early = vec![0x81, 0x80 | 2, mask[0], mask[1], mask[2], mask[3], b'{' ^ mask[0], b'}' ^ mask[1]];
        let (reply, mut ws) = TestWsClient::upgrade_raw(
            agent_addr,
            "198.51.100.7",
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
                ("sec-websocket-protocol", SUBPROTOCOL_V1),
            ],
            &early,
        )
        .await;
        assert_eq!(reply.status, 101);
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");
        early.clear();

        // Second data frame sent immediately after `auth` before `welcome` (PR-127), including behind a Ping!
        let mut ws = TestWsClient::connect(agent_addr, "198.51.100.8", SUBPROTOCOL_V1).await;
        let ch = Challenge::decode(&ws.expect_text().await).expect("challenge");
        let auth = Auth::build(&key, &device, &ch, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
            .expect("auth");
        let mut both = ws.encode_masked_frame(true, 0x1, &auth);
        both.extend_from_slice(&ws.encode_masked_frame(true, 0x9, b"sneaky-ping"));
        both.extend_from_slice(&ws.encode_masked_frame(true, 0x1, br#"{"t":"hello","seq":1}"#));
        ws.send_raw(&both).await;
        assert_eq!(ws.recv().await, ClientWsEvent::Pong(b"sneaky-ping".to_vec()));
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");

        // 4. `CHANNEL_UPGRADES` rate limit (6/min on one address -> 7th gets HTTP 429 + retry-after).
        let limited_ip = "198.51.100.20";
        for _ in 0..6 {
            let mut ws = TestWsClient::connect(agent_addr, limited_ip, SUBPROTOCOL_V1).await;
            let _ = ws.expect_text().await;
            drop(ws);
        }
        let (reply, _) = TestWsClient::upgrade_raw(
            agent_addr,
            limited_ip,
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
                ("sec-websocket-protocol", SUBPROTOCOL_V1),
            ],
            &[],
        )
        .await;
        assert_eq!(reply.status, 429);
        assert_eq!(ErrorBody::decode(&reply.body).expect("err").error, "rate_limited");
        assert!(reply.header("retry-after").is_some());

        // 5. `HANDSHAKE_FAILURES` slows an address after 2 failures without refusing an honest device with 429!
        let office_ip = "198.51.100.30";
        let wrong_key = SigningKey::from_seed(KeyFamily::Device, &[0xfe; 32]);
        for _ in 0..2 {
            let mut ws = TestWsClient::connect(agent_addr, office_ip, SUBPROTOCOL_V1).await;
            let ch = Challenge::decode(&ws.expect_text().await).expect("ch");
            let bad = Auth::build(
                &wrong_key,
                &device,
                &ch,
                AGENT_ORIGIN,
                Version::parse("0.1.0").expect("v"),
                world.now_ms(),
            )
            .expect("bad");
            ws.send_text(&bad).await;
            assert_eq!(ws.expect_close(close::NOT_AUTHENTICATED).await, "not authenticated");
        }
        // Address is now slowed, NOT locked out with 429: prove 2-at-a-time concurrency throttling holds a 3rd
        // simultaneous handshake until one of the first 2 finishes, and frees the gate map on drop!
        let (dev_s2, key_s2) = enroll_device(world, &admin_s, &tenant, "Site S2", 0x62).await;
        let (dev_s3, key_s3) = enroll_device(world, &admin_s, &tenant, "Site S3", 0x63).await;
        let entered = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let release = Arc::new(Notify::new());
        let (entered_cb, release_cb) = (entered.clone(), release.clone());
        *world.state().0.handshake_hook.lock().expect("hook") = Some(Arc::new(move |pt, _| {
            let (entered_cb, release_cb) = (entered_cb.clone(), release_cb.clone());
            Box::pin(async move {
                if pt == HandshakeHookPoint::BeforeRegister {
                    entered_cb.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    release_cb.notified().await;
                }
            })
        }));
        let mut s1 = TestWsClient::connect(agent_addr, office_ip, SUBPROTOCOL_V1).await;
        let ch1 = Challenge::decode(&s1.expect_text().await).expect("ch1");
        let a1 = Auth::build(&key, &device, &ch1, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
            .expect("a1");
        let mut s2 = TestWsClient::connect(agent_addr, office_ip, SUBPROTOCOL_V1).await;
        let ch2 = Challenge::decode(&s2.expect_text().await).expect("ch2");
        let a2 = Auth::build(&key_s2, &dev_s2, &ch2, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
            .expect("a2");
        let mut s3 = TestWsClient::connect(agent_addr, office_ip, SUBPROTOCOL_V1).await;
        let ch3 = Challenge::decode(&s3.expect_text().await).expect("ch3");
        let a3 = Auth::build(&key_s3, &dev_s3, &ch3, AGENT_ORIGIN, Version::parse("0.1.0").expect("v"), world.now_ms())
            .expect("a3");
        s1.send_text(&a1).await;
        s2.send_text(&a2).await;
        until("2 slowed handshakes entered", || entered.load(std::sync::atomic::Ordering::SeqCst) == 2).await;
        s3.send_text(&a3).await;
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(
            entered.load(std::sync::atomic::Ordering::SeqCst),
            2,
            "3rd concurrent handshake from slowed IP must wait for one of the 2 permits"
        );
        release.notify_waiters();
        let _w1 = Welcome::decode(&s1.expect_text().await).expect("w1");
        let _w2 = Welcome::decode(&s2.expect_text().await).expect("w2");
        until("3rd slowed handshake entered after permit freed", || {
            entered.load(std::sync::atomic::Ordering::SeqCst) == 3
        })
        .await;
        release.notify_waiters();
        let _w3 = Welcome::decode(&s3.expect_text().await).expect("w3");
        *world.state().0.handshake_hook.lock().expect("hook") = None;
        until("slow gate entry released on drop", || world.state().0.handshake_failures.active_gates() == 0).await;
        let mut honest = s1;
        drop((s2, s3));

        // 6. `agent_upgrades = 3` room cap: 3 incomplete handshakes held; a 4th evicts the 1st with no close
        // frame, while the already-established `honest` connection is completely untouched!
        let mut h1 = TestWsClient::connect(agent_addr, "198.51.100.41", SUBPROTOCOL_V1).await;
        let _ = h1.expect_text().await;
        until("1 upgrade in progress", || world.state().room(Stage::Upgrade, Listener::Agent).occupied() == 1).await;
        let mut h2 = TestWsClient::connect(agent_addr, "198.51.100.42", SUBPROTOCOL_V1).await;
        let _ = h2.expect_text().await;
        until("2 upgrades in progress", || world.state().room(Stage::Upgrade, Listener::Agent).occupied() == 2).await;
        let mut h3 = TestWsClient::connect(agent_addr, "198.51.100.43", SUBPROTOCOL_V1).await;
        let _ = h3.expect_text().await;
        until("3 upgrades in progress", || world.state().room(Stage::Upgrade, Listener::Agent).occupied() == 3).await;
        let mut h4 = TestWsClient::connect(agent_addr, "198.51.100.44", SUBPROTOCOL_V1).await;
        let _ = h4.expect_text().await;
        assert_eq!(h1.recv().await, ClientWsEvent::Eof, "oldest incomplete upgrade gave way with no close frame");

        // Established `honest` connection still works cleanly.
        honest.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        honest.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(honest.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        drop((honest, h2, h3, h4));

        owned.stop().await;
    });
}

#[test]
fn pr_149_pr_122_version_pairs_feature_negotiation_and_180_day_reconnect() {
    ownrmm_db::testing::run(async {
        // Server A: new server announcing `job.start-grant`.
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Compat").await;
        let (device, key) = enroll_device(world, &admin_s, &tenant, "Site C", 0x71).await;
        let agent_addr = world.server.running.agent;

        // PR-42: unsupported subprotocol -> HTTP 400 with `supported: ["ownrmm.agent.v1"]`.
        for proto_header in [Some("ownrmm.agent.v2"), None] {
            let mut hdrs = vec![
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", CLIENT_WS_KEY),
            ];
            if let Some(p) = proto_header {
                hdrs.push(("sec-websocket-protocol", p));
            }
            let (reply, _) = TestWsClient::upgrade_raw(agent_addr, CLIENT, &hdrs, &[]).await;
            assert_eq!(reply.status, 400, "{proto_header:?}");
            let body = ErrorBody::decode(&reply.body).expect("ErrorBody");
            assert_eq!(body.error, ErrorBody::UNSUPPORTED_PROTOCOL);
            assert_eq!(body.supported, Some(vec![SUBPROTOCOL_V1.to_owned()]));
        }

        // PR-42 / PR-149: newer agent offering `v2, v1` negotiates `v1`.
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, "ownrmm.agent.v2, ownrmm.agent.v1").await;
        let welcome = ws.authenticate(&device, &key, world.now_ms()).await;
        assert_eq!(
            welcome.features,
            vec![
                START_GRANT_FEATURE.to_owned(),
                INVENTORY_FEATURE.to_owned(),
                DAILY_SERVICES_FEATURE.to_owned(),
                POLICY_REPORT_FEATURE.to_owned(),
                EVENT_LOG_FEATURE.to_owned(),
                UNINSTALL_FEATURE.to_owned(),
                REMOTE_ACCESS_FEATURE.to_owned(),
                PATCH_FEATURE.to_owned(),
                BACKUP_FEATURE.to_owned(),
                SIGNED_MODE_FEATURE.to_owned(),
                SIGNED_JOB_FEATURE.to_owned(),
                PROTECTION_FLOOR_FEATURE.to_owned(),
                INSTALL_FEATURE.to_owned(),
                RESTART_FEATURE.to_owned(),
                TERMINAL_FEATURE.to_owned(),
            ]
        );

        // Direction 1: Old agent (omits `job.start-grant`) + New server (announces `job.start-grant`).
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
        until("old agent hello stored", || {
            world.state().0.channels.connection_info(&device).is_some_and(|i| i.hello_received)
        })
        .await;
        let info = world.state().0.channels.connection_info(&device).expect("info");
        assert_eq!(info.protocol_version, 1);
        assert!(info.negotiated_features.is_empty());

        // Server refuses to send `job.start-grant` frames OR full job offers to an agent without the feature.
        let full_offer = ServerFrame::JobOffer(JobOffer::Full(Box::new(FullOffer {
            job_id: Id::from_bytes([0xaa; 16]),
            created_ms: world.now_ms(),
            expires_ms: world.now_ms() + 60_000,
            timeout_s: 30,
            output_cap_bytes: 4096,
            script: Script {
                interpreter: Interpreter::Powershell,
                body: "Write-Output ok".to_owned(),
                body_sha256: Sha256Hex::of(b"Write-Output ok"),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
            },
        })));
        assert_eq!(
            world.state().0.channels.send_frame(&device, full_offer),
            Err(ChannelSendError::FeatureNotNegotiated)
        );
        assert_eq!(
            world.state().0.channels.send_reply(
                &device,
                1,
                ServerFrame::JobStartGrant(StartGrant {
                    job_id: Id::from_bytes([0xaa; 16]),
                    nonce: StartNonce(FixedBytes([1; 32])),
                })
            ),
            Err(ChannelSendError::FeatureNotNegotiated)
        );

        // Channel stays open and heartbeats work; unnegotiated `job.start_request` gets `error` `not_allowed`.
        ws.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        ws.send_agent_frame(
            3,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: Id::from_bytes([0xaa; 16]),
                nonce: StartNonce(FixedBytes([2; 32])),
            }),
        )
        .await;
        let err = ws.recv_server_frame().await;
        assert_eq!(err.re, Some(3));
        assert!(
            matches!(err.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED)
        );
        drop(ws);
        until("unregistered", || world.state().0.channels.active_count() == 0).await;

        // Direction 3: Both announce `job.start-grant`; unnegotiated `inventory.chunk` gets `not_allowed` (PR-167).
        // Also simulate a 180-day absence before reconnecting (PR-149).
        world.wall().advance_ms(180 * 86_400_000);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let welcome_180 = ws.authenticate(&device, &key, world.now_ms()).await;
        assert_eq!(welcome_180.server_time_ms, world.now_ms());
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("negotiated feature stored", || {
            world
                .state()
                .0
                .channels
                .connection_info(&device)
                .is_some_and(|i| i.negotiated_features.contains(START_GRANT_FEATURE))
        })
        .await;
        ws.send_agent_frame(
            2,
            None,
            AgentFrame::InventoryChunk(InventoryChunk {
                section: InventorySection::Hardware,
                generation: 1,
                section_sha256: Sha256Hex::of(b"{}"),
                total_bytes: 2,
                chunk_count: 1,
                chunk_index: 0,
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
                data: Bytes(b"{}".to_vec()),
            }),
        )
        .await;
        let inv_err = ws.recv_server_frame().await;
        assert_eq!(inv_err.re, Some(2));
        assert!(
            matches!(inv_err.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED)
        );
        drop(ws);
        owned.stop().await;

        // Direction 2: New agent (announces `job.start-grant`) + Old server (omits `job.start-grant`).
        let old_server_bounds = Bounds { channel_features: &[], ..roomy_bounds() };
        let Some(old_owned) = World::start(old_server_bounds).await else { return };
        let old_world = &old_owned;
        let admin2 = old_world.operator("admin", true).await;
        let admin2_s = old_world.session(&admin2).await;
        let tenant2 = old_world.tenant(&admin2_s, "Tenant OldServer").await;
        let (dev2, key2) = enroll_device(old_world, &admin2_s, &tenant2, "Site O", 0x72).await;

        let mut ws2 = TestWsClient::connect(old_world.server.running.agent, CLIENT, SUBPROTOCOL_V1).await;
        let w2 = ws2.authenticate(&dev2, &key2, old_world.now_ms()).await;
        assert!(w2.features.is_empty(), "old server announces no start-grant feature");
        ws2.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("hello stored on old server", || {
            old_world.state().0.channels.connection_info(&dev2).is_some_and(|i| i.hello_received)
        })
        .await;
        assert!(old_world.state().0.channels.connection_info(&dev2).expect("info").negotiated_features.is_empty());
        ws2.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(old_world.now_ms()))).await;
        assert!(matches!(ws2.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        ws2.send_agent_frame(
            3,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: Id::from_bytes([0xbb; 16]),
                nonce: StartNonce(FixedBytes([3; 32])),
            }),
        )
        .await;
        let err2 = ws2.recv_server_frame().await;
        assert_eq!(err2.re, Some(3));
        assert!(
            matches!(err2.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED)
        );
        drop(ws2);
        old_owned.stop().await;
    });
}

/// Apart from the test below, and with limits of its own: under a short limit of silence every other part of that one could
/// be ended by it on a slow machine.
#[test]
fn pr_58_pr_63_pr_64_a_channel_without_hello_and_a_silent_one_are_ended_and_pings_change_nothing() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_hello_timeout: Duration::from_secs(2),
            channel_silence_timeout: Duration::from_secs(2),
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Silence").await;
        let (dev1, key1) = enroll_device(&world, &admin_s, &tenant, "Site S1", 0x84).await;
        let agent_addr = world.server.running.agent;

        // PR-58: missing `hello` past `channel_hello_timeout` closes 4408.
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev1, &key1, world.now_ms()).await;
        assert_eq!(ws.expect_close(close::TIMEOUT).await, "timeout");
        drop(ws);

        // PR-63, PR-64: WebSocket Pings are answered with Pongs and do NOT reset the silence timer.
        let mut ws_silent = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_silent.authenticate(&dev1, &key1, world.now_ms()).await;
        // The silence begins when the server has read this frame, and the pings go on until the server ends it. So a slow
        // machine changes only how many of them are answered. If one of them reset the timer, no end would come.
        let silent_start = Instant::now();
        ws_silent.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        let mut answered = 0_u32;
        let reason = loop {
            assert!(
                silent_start.elapsed() < Duration::from_secs(15),
                "{answered} pings kept a silent agent's channel open"
            );
            let ping = format!("ping-{answered}").into_bytes();
            ws_silent.send_ping(&ping).await;
            match ws_silent.recv().await {
                ClientWsEvent::Pong(pong) => {
                    assert_eq!(pong, ping);
                    answered += 1;
                }
                ClientWsEvent::Closed { code, reason } => {
                    assert_eq!(code, Some(close::TIMEOUT), "{answered} answered");
                    break reason;
                }
                other => panic!("neither a pong nor the end: {other:?}"),
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        };
        assert_eq!(reason, "timeout");
        assert!(answered > 0, "no ping was answered");
        assert!(silent_start.elapsed() >= Duration::from_secs(2));
        drop(ws_silent);
        world.stop().await;
    });
}

#[test]
fn pr_55_to_pr_64_pr_106_pr_115_established_bounds_queues_silence_and_shutdown() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_frame_bytes_to_server: 8 * 1024,
            channel_frames_burst: 6,
            channel_frames_per_second: 1,
            channel_errors_per_minute: 3,
            channel_outbound_queue: 2,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant Bounds").await;
        let (dev1, key1) = enroll_device(world, &admin_s, &tenant, "Site B1", 0x81).await;
        let (dev2, key2) = enroll_device(world, &admin_s, &tenant, "Site B2", 0x82).await;
        let (dev3, key3) = enroll_device(world, &admin_s, &tenant, "Site B3", 0x83).await;
        let agent_addr = world.server.running.agent;

        // 1. PR-58 (frame before hello -> not_allowed), PR-59 (heartbeat < half interval -> invalid),
        // PR-57 (unknown_type), PR-117 (error frame never answered with error), and 3-error/min cap -> 4400.
        world.state().0.clock.stop();
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev1, &key1, world.now_ms()).await;
        // Frame before hello -> error #1 (`not_allowed`).
        ws.send_agent_frame(1, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let e1 = ws.recv_server_frame().await;
        assert_eq!(e1.re, Some(1));
        assert!(matches!(e1.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED));
        // Now send hello (`seq = 2`), then PR-117 `error` (`seq = 3`, must NOT consume error budget or reply).
        ws.send_agent_frame(2, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws.send_agent_frame(
            3,
            Some(1),
            AgentFrame::Error(ErrorFrame { code: "internal".to_owned(), message: "ignore".to_owned() }),
        )
        .await;
        // First heartbeat (`seq = 4`) succeeds immediately (PR-59).
        ws.send_agent_frame(4, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert_eq!(ws.recv_server_frame().await.re, Some(4));
        // Second heartbeat 29,999 ms later (< half of 60 s = 30,000 ms) -> error #2 (`invalid`, PR-59).
        world.state().0.clock.advance_ms(29_999);
        ws.send_agent_frame(5, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let e2 = ws.recv_server_frame().await;
        assert_eq!(e2.re, Some(5));
        assert!(matches!(e2.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::INVALID));
        // Advance 1 ms more -> 30,000 ms elapsed -> heartbeat succeeds!
        world.state().0.clock.advance_ms(1);
        ws.send_agent_frame(6, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert_eq!(ws.recv_server_frame().await.re, Some(6));
        // Unknown frame type (`seq = 7`) -> error #3 (`unknown_type`, PR-57).
        world.state().0.clock.advance_ms(2_000); // refill frame rate bucket
        ws.send_text(br#"{"t":"future.frame","seq":7}"#).await;
        let e3 = ws.recv_server_frame().await;
        assert_eq!(e3.re, Some(7));
        assert!(
            matches!(e3.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::UNKNOWN_TYPE)
        );
        // 4th error within 60 s exceeds `channel_errors_per_minute = 3` -> closes 4400!
        ws.send_text(br#"{"t":"future.frame","seq":8}"#).await;
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");
        drop(ws);

        // PR-69: repeat `hello` inside 60 s -> error (`invalid`), after 60 s -> accepted cleanly!
        let mut ws_h = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_h.authenticate(&dev1, &key1, world.now_ms()).await;
        ws_h.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("ws_h hello processed", || {
            world.state().0.channels.connection_info(&dev1).is_some_and(|i| i.hello_received)
        })
        .await;
        world.state().0.clock.advance_ms(59_999);
        ws_h.send_agent_frame(2, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        let err_hello = ws_h.recv_server_frame().await;
        assert_eq!(err_hello.re, Some(2));
        assert!(
            matches!(err_hello.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::INVALID)
        );
        world.state().0.clock.advance_ms(1);
        ws_h.send_agent_frame(3, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws_h.send_agent_frame(4, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert_eq!(ws_h.recv_server_frame().await.re, Some(4));
        drop(ws_h);

        // 2. Oversized established frame (> 8 KiB) -> 4413; bad `seq` -> 4400.
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev1, &key1, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws.send_text(&vec![b'x'; 8 * 1024 + 1]).await;
        assert_eq!(ws.expect_close(close::TOO_LARGE).await, "too large");

        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev1, &key1, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        ws.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await; // skipped seq 2
        assert_eq!(ws.expect_close(close::PROTOCOL_ERROR).await, "protocol error");

        // 3. Inbound frame rate limit (`burst = 6`, `1/s`): 7th frame at same monotonic ms -> bye(rate_limited) + 4429.
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev1, &key1, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        for seq in 2..=6 {
            ws.send_agent_frame(
                seq,
                Some(1),
                AgentFrame::Error(ErrorFrame { code: "internal".to_owned(), message: "burst".to_owned() }),
            )
            .await;
        }
        ws.send_agent_frame(
            7,
            Some(1),
            AgentFrame::Error(ErrorFrame { code: "internal".to_owned(), message: "over".to_owned() }),
        )
        .await;
        let bye_rl = ws.recv_server_frame().await;
        assert_eq!(bye_rl.frame, ServerFrame::Bye(Bye { reason: ByeReason::RateLimited, retry_after_s: 60 }));
        assert_eq!(ws.expect_close(close::RATE_LIMITED).await, "rate limited");
        drop(ws);

        // 4. PR-115 outbound queue overflow: pushing faster than capacity=2 triggers QueueFull without blocking
        // and closes the connection with bye(rate_limited) + 4429.
        let mut ws_ov = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_ov.authenticate(&dev2, &key2, world.now_ms()).await;
        ws_ov.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("dev2 hello", || world.state().0.channels.connection_info(&dev2).is_some_and(|i| i.hello_received)).await;
        let mut saw_full = false;
        for i in 0..256u64 {
            let cancel =
                ServerFrame::JobCancel(JobRef { job_id: Id::from_bytes([u8::try_from(i & 0xff).expect("u8"); 16]) });
            match world.state().0.channels.send_frame(&dev2, cancel) {
                Ok(()) => {}
                Err(ChannelSendError::QueueFull) => {
                    saw_full = true;
                    break;
                }
                Err(other) => panic!("unexpected send error: {other:?}"),
            }
        }
        assert!(saw_full, "outbound queue bound (2) must reject with QueueFull without blocking");
        // Drain any already-written frames until we see bye(rate_limited) + 4429.
        let mut saw_bye = false;
        loop {
            match ws_ov.recv().await {
                ClientWsEvent::Text(bytes) => {
                    let f = decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("frame");
                    if f.frame == ServerFrame::Bye(Bye { reason: ByeReason::RateLimited, retry_after_s: 60 }) {
                        saw_bye = true;
                    }
                }
                ClientWsEvent::Closed { code, reason } => {
                    assert!(saw_bye, "expected bye(rate_limited) before 4429");
                    assert_eq!((code, reason.as_str()), (Some(close::RATE_LIMITED), "rate limited"));
                    break;
                }
                other => panic!("unexpected event during queue overflow: {other:?}"),
            }
        }
        drop(ws_ov);

        // 5. PR-106 / PR-118: graceful shutdown sends `bye { reason: "restart", retry_after_s: 0 }` + close `1012`
        // and drains cleanly!
        let mut ws_shut = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_shut.authenticate(&dev3, &key3, world.now_ms()).await;
        ws_shut.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("dev3 hello", || world.state().0.channels.connection_info(&dev3).is_some_and(|i| i.hello_received)).await;

        let World { database, server, db } = owned;
        let stopping = tokio::spawn(server.stop());
        let bye_shut = ws_shut.recv_server_frame().await;
        assert_eq!(bye_shut.frame, ServerFrame::Bye(Bye { reason: ByeReason::Restart, retry_after_s: 0 }));
        assert_eq!(ws_shut.expect_close(close::SERVICE_RESTART).await, "service restart");
        drop(ws_shut);
        assert!(stopping.await.expect("stop task"), "graceful shutdown drained cleanly inside drain_timeout");
        db.close().await;
        database.destroy().await;
    });
}

/// `PR-51`, `PR-160`, `MT-105` (`F539`): when `rapid_replace` triggers on the 3rd replacement and its DB
/// write fails, the displaced connection's `live_pong` fallback must still persist a durable
/// `duplicate_identity` alert; when `rapid_replace` succeeds, `live_pong` must not double-write.
#[test]
fn pr_51_pr_160_failed_rapid_replace_falls_back_to_live_pong_without_double_writing() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { channel_duplicate_ping_timeout: Duration::from_millis(400), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let admin_s = world.session(&admin).await;
        let tenant = world.tenant(&admin_s, "Tenant F539").await;
        let (device, key) = enroll_device(world, &admin_s, &tenant, "Site F539", 0x69).await;
        let agent_addr = world.server.running.agent;

        // C1 connects, then C2 and C3 displace silently (2 replacements in window, 0 alerts).
        let mut c1 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = c1.authenticate(&device, &key, world.now_ms()).await;
        let mut c2 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = c2.authenticate(&device, &key, world.now_ms()).await;
        assert!(matches!(c1.recv().await, ClientWsEvent::Ping(_)));
        let _ = c1.recv_server_frame().await;
        assert_eq!(c1.expect_close(close::REPLACED).await, "replaced");
        drop(c1);

        let mut c3 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w3 = c3.authenticate(&device, &key, world.now_ms()).await;
        assert!(matches!(c2.recv().await, ClientWsEvent::Ping(_)));
        let _ = c2.recv_server_frame().await;
        assert_eq!(c2.expect_close(close::REPLACED).await, "replaced");
        drop(c2);
        until("C1/C2 teardown finished", || world.state().0.channels.superseded_count() == 0).await;
        assert!(duplicate_alerts_for(world, &tenant, &device).await.is_empty());

        // 3rd replacement (C4 displaces C3): rapid_replace triggers AND fails its DB write, while C3 answers Pong.
        world.state().0.fail_next_rapid_replace.store(true, std::sync::atomic::Ordering::Release);
        let mut c4 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let w4 = c4.authenticate(&device, &key, world.now_ms()).await;
        let ping3 = match c3.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C3, got {other:?}"),
        };
        c3.send_pong(&ping3).await;
        let bye3 = c3.recv_server_frame().await;
        assert_eq!(bye3.frame, ServerFrame::Bye(Bye { reason: ByeReason::Replaced, retry_after_s: 0 }));
        assert_eq!(c3.expect_close(close::REPLACED).await, "replaced");
        drop(c3);
        until("C3 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        let alerts = duplicate_alerts_for(world, &tenant, &device).await;
        assert_eq!(alerts.len(), 1, "F539: LivePong fallback must persist duplicate_identity when RapidReplace fails");
        assert_eq!(alerts[0].2, 1);
        let det: serde_json::Value = serde_json::from_str(&alerts[0].3).expect("detail json");
        assert_eq!(det["trigger"], "live_pong");
        assert_eq!(det["new_session_id"], w4.session_id.as_str());
        assert_eq!(det["previous_session_id"], w3.session_id.as_str());

        // 4th replacement (C5 displaces C4): rapid_replace succeeds AND C4 answers Pong -> exactly 1 increment (1 -> 2)!
        let mut c5 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _w5 = c5.authenticate(&device, &key, world.now_ms()).await;
        let ping4 = match c4.recv().await {
            ClientWsEvent::Ping(p) => p,
            other => panic!("expected Ping on C4, got {other:?}"),
        };
        c4.send_pong(&ping4).await;
        let _ = c4.recv_server_frame().await;
        assert_eq!(c4.expect_close(close::REPLACED).await, "replaced");
        drop((c4, c5));
        until("C4 teardown finished", || world.state().0.channels.superseded_count() == 0).await;

        let alerts2 = duplicate_alerts_for(world, &tenant, &device).await;
        assert_eq!(alerts2.len(), 1);
        assert_eq!(alerts2[0].2, 2, "concurrent RapidReplace + LivePong must never double-write");
        let det2: serde_json::Value = serde_json::from_str(&alerts2[0].3).expect("detail json");
        assert_eq!(det2["trigger"], "rapid_replace");

        owned.stop().await;
    });
}

#[test]
fn tm_10_tm_11_pr_64_pre_auth_ping_flood_closes_4429_and_4408_4413_trigger_handshake_throttle() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_handshake_timeout: Duration::from_millis(200),
            handshake_failures: LockoutRule { limit: 2, window_ms: 60_000, lockout_ms: 60_000 },
            ..quick_bounds()
        };
        let server = TestServer::start(bounds).await;
        let agent_addr = server.address(Listener::Agent);

        // 1. Pre-auth Ping flood must close with 4429 before handshake timeout.
        let mut flood = TestWsClient::connect(agent_addr, "198.51.100.20", SUBPROTOCOL_V1).await;
        let _challenge = flood.next_text().await;
        for i in 0..20u8 {
            flood.send_ping(&[i]).await;
        }
        let mut saw_4429 = false;
        for _ in 0..30 {
            match flood.recv().await {
                ClientWsEvent::Pong(_) => {}
                ClientWsEvent::Closed { code: Some(c), .. } if c == close::RATE_LIMITED => {
                    saw_4429 = true;
                    break;
                }
                other => panic!("expected Pong or 4429 close on pre-auth Ping flood, got {other:?}"),
            }
        }
        assert!(saw_4429, "pre-auth Ping flood must close with 4429");
        drop(flood);

        // 2. Pre-auth 4408 timeout + 4413 oversized frame must both record handshake_failures.
        let attacker = "198.51.100.21";
        let mut c_timeout = TestWsClient::connect(agent_addr, attacker, SUBPROTOCOL_V1).await;
        let _ = c_timeout.next_text().await;
        assert_eq!(c_timeout.expect_close(close::TIMEOUT).await, "timeout");
        drop(c_timeout);

        let mut c_large = TestWsClient::connect(agent_addr, attacker, SUBPROTOCOL_V1).await;
        let _ = c_large.next_text().await;
        c_large.send_text(&vec![b'a'; 5_000]).await;
        assert_eq!(c_large.expect_close(close::TOO_LARGE).await, "too large");
        drop(c_large);

        let key = crate::client::ClientKey::of(&server.running.state.0.salt, attacker.parse().expect("ip"));
        let now_mono = server.running.state.0.clock.monotonic_ms();
        assert!(
            server.running.state.0.handshake_failures.slow_gate(key, now_mono).is_some(),
            "4408 timeout and 4413 oversized frame must record handshake_failures"
        );
        assert!(server.stop().await);
    });
}

#[test]
fn tm_10_pr_64_post_auth_ping_pong_flood_closes_4429() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ping-flood", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Ping Clinic").await;
        let (device, key) = enroll_device(world, &cookie, &tenant, "HQ", 91).await;
        let agent_addr = world.server.address(Listener::Agent);

        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&device, &key, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;

        for i in 0..80u8 {
            ws.send_ping(&[i]).await;
        }
        let mut saw_bye = false;
        let mut saw_4429 = false;
        for _ in 0..100 {
            match ws.recv().await {
                ClientWsEvent::Pong(_) => {}
                ClientWsEvent::Text(bytes) => {
                    let framed = decode_server_frame(&bytes, &EffectiveLimits::BUILT_IN).expect("frame");
                    if matches!(framed.frame, ServerFrame::Bye(Bye { reason: ByeReason::RateLimited, .. })) {
                        saw_bye = true;
                    }
                }
                ClientWsEvent::Closed { code: Some(c), .. } if c == close::RATE_LIMITED => {
                    saw_4429 = true;
                    break;
                }
                other => panic!("unexpected event during post-auth Ping flood: {other:?}"),
            }
        }
        assert!(saw_bye && saw_4429, "post-auth Ping flood must send bye(rate_limited) and close 4429");
        drop(ws);
        owned.stop().await;
    });
}
