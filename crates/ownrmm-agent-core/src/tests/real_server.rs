//! End-to-end integration tests running the real `ownrmm-agent-core` (`AgentLoop`, `JobEngine`,
//! `LiveTransport`, `FsStorage`, `SimulatedFsKeyCustody`, `OsRandom`, TLS 1.3 with `aws-lc-rs`) against a
//! real `ownrmm-server` process backed by PostgreSQL 18 (`P1.5`, `TM-1`, `TM-6`, `TM-8`, `TM-15`, `TM-19`,
//! `TM-52`, `PR-1` to `PR-61`, `PR-110` to `PR-112`, `PR-133`, `PR-144` to `PR-156`, `Q-55`).
//!
//! Respects workspace dependency walls (`scripts/check-workspace.sh`): `ownrmm-agent-core` never links
//! `ownrmm-db`, `ownrmm-server`, or `ownrmm-cli`. Instead, the test provisions a throwaway database via
//! `psql` (when `OWNRMM_TEST_DATABASE_URL` is set) and spawns the compiled `ownrmm-server` and `ownrmm-cli`
//! binaries, placing a TLS 1.3 reverse proxy in front of `ownrmm-server`'s agent listener that injects the
//! proxy headers (`TM-48`) and captures every wire byte sent by every agent (`TM-1`).

use crate::os::{InventoryClock, InventoryReading};
use std::collections::BTreeMap;
use std::env;
use std::fs;
use std::io::{BufRead, BufReader, ErrorKind, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ownrmm_proto::api::{
    CreateEnrollmentTokenRequest, CreateSiteRequest, CreateTenantRequest, CreatedEnrollmentToken, CreatedJobs,
    DeviceInfo, DeviceInventory, InventoryHistoryEntry, JobInfo, JobState, Page, RunAdHocScriptRequest, SignInRequest,
    SiteInfo, SoftwareSearchHit, TenantInfo,
};
use ownrmm_proto::channel::{
    Capability, Framed, HeartbeatAck, OsInfo, PolicyRefusal, PolicySet, ServerFrame, Timezone, Welcome, close,
};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, Version, b64_encode, hex_encode};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::job::{FullOffer, Interpreter, Script, Stream};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::{EffectiveLimits, Limits};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use rustls::{ServerConfig, ServerConnection};
use sha1::{Digest as _, Sha1};

use super::pki::TestCa;
use crate::agent::{AgentLoop, AgentLoopConfig, LiveTransport, LoopStep};
use crate::clock::{MonotonicClock, OsRandom, RandomSource, StdMonotonicClock, SystemWallClock, WallClock};
use crate::os::{
    AgentDriver, DefenderBackend, EnforcementReport, EventLog, FsStorage, HostTelemetry, KeyCustody, KeySlot, LogEvent,
    ProcessExit, ProcessRunner, Storage,
};
use crate::retry::{ConnectionEnding, MeteredState};
use crate::sim::{
    ScriptedRecv, SimulatedDefenderBackend, SimulatedDriver, SimulatedFsKeyCustody, SimulatedProcessPlan,
    SimulatedTransport,
};
use crate::store::{
    IDENTITY_CACHE_PATH, IdentityState, POLICY_CACHE_PATH, SpooledOutputChunk, VerifiedPolicy, validate_policy_set,
};
use crate::tls::{TlsPinSet, TlsTrust};
use crate::transport::{AgentOrigin, EnrollResult, HttpProxy, Resolver, TransportConfig, enroll};

const AGENT_ORIGIN: &str = "agent.ownrmm.test";
const OPERATOR_ORIGIN: &str = "https://rmm.ownrmm.test";
const AGENT_MARK: &str = "p15-real-server-agent-proxy-mark-0123456789abcdef";
const OPERATOR_MARK: &str = "p15-real-server-operator-proxy-mark-0123456789abc";
const SEALING_KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";

// ---------------------------------------------------------------------------------------------------------
// Helpers: TOTP (RFC 6238 using `sha1`), temp directories, and HTTP/1.1 client
// ---------------------------------------------------------------------------------------------------------

fn decode_base32(input: &str) -> Vec<u8> {
    let mut out = Vec::new();
    let mut buf: u32 = 0;
    let mut bits: u8 = 0;
    for b in input.bytes() {
        if b == b'=' || b.is_ascii_whitespace() {
            continue;
        }
        let val = match b.to_ascii_uppercase() {
            b'A'..=b'Z' => u32::from(b.to_ascii_uppercase() - b'A'),
            b'2'..=b'7' => u32::from(b - b'2') + 26,
            other => panic!("unexpected base32 byte: {other}"),
        };
        buf = (buf << 5) | val;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push(((buf >> bits) & 0xff) as u8);
        }
    }
    out
}

fn hmac_sha1(key: &[u8], msg: &[u8]) -> [u8; 20] {
    let mut key_block = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha1::digest(key);
        key_block[..20].copy_from_slice(&digest);
    } else {
        key_block[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5cu8; 64];
    for i in 0..64 {
        ipad[i] ^= key_block[i];
        opad[i] ^= key_block[i];
    }
    let mut inner = Sha1::new();
    inner.update(ipad);
    inner.update(msg);
    let inner_hash = inner.finalize();

    let mut outer = Sha1::new();
    outer.update(opad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn totp_code_now(base32_secret: &str) -> String {
    let key = decode_base32(base32_secret);
    let now_s = SystemTime::now().duration_since(UNIX_EPOCH).expect("unix time").as_secs();
    let step = now_s / 30;
    let mac = hmac_sha1(&key, &step.to_be_bytes());
    let offset = usize::from(mac[19] & 0x0f);
    let binary = (u32::from(mac[offset] & 0x7f) << 24)
        | (u32::from(mac[offset + 1]) << 16)
        | (u32::from(mac[offset + 2]) << 8)
        | u32::from(mac[offset + 3]);
    format!("{:06}", binary % 1_000_000)
}

fn random_hex(n: usize) -> String {
    let mut bytes = vec![0u8; n];
    OsRandom.fill_bytes(&mut bytes).expect("OS random");
    hex_encode(&bytes)
}

fn random_uuid() -> Id {
    let mut bytes = [0u8; 16];
    OsRandom.fill_bytes(&mut bytes).expect("OS random");
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(prefix: &str) -> Self {
        let path = env::temp_dir().join(format!("{prefix}-{}", random_hex(8)));
        fs::create_dir_all(&path).expect("create temp dir");
        Self { path }
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

#[derive(Debug)]
struct FixedResolver(SocketAddr);

impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> std::io::Result<Vec<SocketAddr>> {
        Ok(vec![self.0])
    }
}

struct HttpResponse {
    status: u16,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl HttpResponse {
    fn cookie(&self, name: &str) -> Option<String> {
        let prefix = format!("{name}=");
        for (k, v) in &self.headers {
            if k.eq_ignore_ascii_case("set-cookie")
                && let Some(rest) = v.strip_prefix(&prefix)
            {
                let value = rest.split(';').next().unwrap_or(rest);
                return Some(value.to_owned());
            }
        }
        None
    }
}

fn read_http_response(stream: &mut TcpStream) -> HttpResponse {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        let n = stream.read(&mut tmp).expect("read http response head");
        assert!(n > 0, "EOF before HTTP response head");
        buf.extend_from_slice(&tmp[..n]);
    };

    let head = std::str::from_utf8(&buf[..head_end]).expect("utf8 head");
    let mut lines = head.split("\r\n");
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line.split_whitespace().nth(1).expect("status code").parse().expect("u16 status");
    let mut headers = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut chunked = false;
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim().to_owned();
            let v = v.trim().to_owned();
            if k.eq_ignore_ascii_case("content-length") {
                content_length = Some(v.parse().expect("content-length"));
            }
            if k.eq_ignore_ascii_case("transfer-encoding") && v.to_ascii_lowercase().contains("chunked") {
                chunked = true;
            }
            headers.push((k, v));
        }
    }

    let mut rest = buf[head_end..].to_vec();
    let body = if let Some(len) = content_length {
        while rest.len() < len {
            let n = stream.read(&mut tmp).expect("read http body");
            assert!(n > 0, "EOF mid-body");
            rest.extend_from_slice(&tmp[..n]);
        }
        rest.truncate(len);
        rest
    } else if chunked {
        let mut decoded = Vec::new();
        let mut cursor = 0usize;
        loop {
            while !rest[cursor..].windows(2).any(|w| w == b"\r\n") {
                let n = stream.read(&mut tmp).expect("read chunk size");
                assert!(n > 0, "EOF in chunked");
                rest.extend_from_slice(&tmp[..n]);
            }
            let rel = rest[cursor..].windows(2).position(|w| w == b"\r\n").expect("crlf");
            let size_str = std::str::from_utf8(&rest[cursor..cursor + rel]).expect("chunk size utf8").trim();
            let size = usize::from_str_radix(size_str.split(';').next().expect("hex"), 16).expect("chunk hex");
            cursor += rel + 2;
            if size == 0 {
                break;
            }
            while rest.len() < cursor + size + 2 {
                let n = stream.read(&mut tmp).expect("read chunk data");
                assert!(n > 0, "EOF in chunk data");
                rest.extend_from_slice(&tmp[..n]);
            }
            decoded.extend_from_slice(&rest[cursor..cursor + size]);
            cursor += size + 2;
        }
        decoded
    } else {
        loop {
            match stream.read(&mut tmp) {
                Ok(0) => break,
                Ok(n) => rest.extend_from_slice(&tmp[..n]),
                Err(e) if e.kind() == ErrorKind::WouldBlock || e.kind() == ErrorKind::TimedOut => break,
                Err(e) => panic!("read body: {e}"),
            }
        }
        rest
    };

    HttpResponse { status, headers, body }
}

fn operator_request(
    addr: SocketAddr,
    method: &str,
    path: &str,
    cookie: Option<&str>,
    body: Option<&[u8]>,
) -> HttpResponse {
    let mut stream = TcpStream::connect(addr).expect("connect operator listener");
    stream.set_read_timeout(Some(Duration::from_secs(15))).expect("timeout");
    stream.set_write_timeout(Some(Duration::from_secs(15))).expect("timeout");
    let mut req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: rmm.ownrmm.test\r\n\
         Connection: close\r\n\
         x-ownrmm-proxy: {OPERATOR_MARK}\r\n\
         x-ownrmm-client-address: 127.0.0.1\r\n"
    );
    if method != "GET" && method != "HEAD" {
        req.push_str(&format!("Origin: {OPERATOR_ORIGIN}\r\n"));
    }
    if let Some(c) = cookie {
        req.push_str(&format!("Cookie: __Host-ownrmm_session={c}\r\n"));
    }
    if let Some(b) = body {
        req.push_str(&format!("Content-Type: application/json\r\nContent-Length: {}\r\n", b.len()));
    }
    req.push_str("\r\n");
    stream.write_all(req.as_bytes()).expect("write req head");
    if let Some(b) = body {
        stream.write_all(b).expect("write req body");
    }
    stream.flush().expect("flush");
    read_http_response(&mut stream)
}

// ---------------------------------------------------------------------------------------------------------
// TLS 1.3 reverse proxy in front of `ownrmm-server`'s agent listener (captures all client wire bytes)
// ---------------------------------------------------------------------------------------------------------

struct HoldUntilRetry {
    server_needles: Vec<Vec<u8>>,
    client_retry_needles: Vec<Vec<u8>>,
}

struct ProxyHooks {
    captured_agent_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
    captured_client_ws_frames: Arc<Mutex<Vec<Vec<u8>>>>,
    captured_server_ws_frames: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    network_cut: Arc<AtomicBool>,
    drop_server_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_server_frame: Arc<AtomicBool>,
    hold_server_until_retry: Arc<Mutex<Option<HoldUntilRetry>>>,
    released_held_server_frame_on_retry: Arc<AtomicBool>,
    strip_welcome_feature: Arc<Mutex<Option<String>>>,
    drop_client_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_client_frame: Arc<AtomicBool>,
}

struct TlsAgentProxy {
    addr: SocketAddr,
    upstream: Arc<Mutex<SocketAddr>>,
    hooks: Arc<ProxyHooks>,
    stop: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl TlsAgentProxy {
    fn start(server_config: Arc<ServerConfig>, upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS proxy");
        listener.set_nonblocking(true).expect("nonblocking listener");
        let addr = listener.local_addr().expect("proxy addr");
        let upstream_shared = Arc::new(Mutex::new(upstream));
        let stop = Arc::new(AtomicBool::new(false));
        let hooks = Arc::new(ProxyHooks {
            captured_agent_bytes: Arc::new(Mutex::new(Vec::new())),
            captured_client_ws_frames: Arc::new(Mutex::new(Vec::new())),
            captured_server_ws_frames: Arc::new(Mutex::new(Vec::new())),
            stop: Arc::clone(&stop),
            network_cut: Arc::new(AtomicBool::new(false)),
            drop_server_frame_matching: Arc::new(Mutex::new(None)),
            dropped_server_frame: Arc::new(AtomicBool::new(false)),
            hold_server_until_retry: Arc::new(Mutex::new(None)),
            released_held_server_frame_on_retry: Arc::new(AtomicBool::new(false)),
            strip_welcome_feature: Arc::new(Mutex::new(None)),
            drop_client_frame_matching: Arc::new(Mutex::new(None)),
            dropped_client_frame: Arc::new(AtomicBool::new(false)),
        });

        let hooks_bg = Arc::clone(&hooks);
        let upstream_bg = Arc::clone(&upstream_shared);
        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !hooks_bg.stop.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client_tcp, _)) => {
                        if hooks_bg.network_cut.load(Ordering::SeqCst) {
                            drop(client_tcp);
                            continue;
                        }
                        let cfg = Arc::clone(&server_config);
                        let h = Arc::clone(&hooks_bg);
                        let target = *upstream_bg.lock().expect("upstream lock");
                        workers.push(thread::spawn(move || {
                            proxy_one_connection(client_tcp, cfg, target, h);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self { addr, upstream: upstream_shared, hooks, stop, accept_thread: Some(accept_thread) }
    }

    fn set_upstream(&self, addr: SocketAddr) {
        *self.upstream.lock().expect("upstream lock") = addr;
    }

    fn captured_bytes(&self) -> Vec<Vec<u8>> {
        self.hooks.captured_agent_bytes.lock().expect("lock").clone()
    }

    fn captured_client_ws_frames(&self) -> Vec<Vec<u8>> {
        self.hooks.captured_client_ws_frames.lock().expect("lock").clone()
    }

    fn captured_server_ws_frames(&self) -> Vec<Vec<u8>> {
        self.hooks.captured_server_ws_frames.lock().expect("lock").clone()
    }

    fn clear_ws_frames(&self) {
        self.hooks.captured_client_ws_frames.lock().expect("lock").clear();
        self.hooks.captured_server_ws_frames.lock().expect("lock").clear();
    }

    /// Cuts or restores the network between the agent and `ownrmm-server`: when cut, active TLS connections are
    /// severed immediately and new TCP connections are dropped without completing a handshake.
    fn set_network_cut(&self, cut: bool) {
        self.hooks.network_cut.store(cut, Ordering::SeqCst);
    }

    /// Arms a one-shot fault that drops the next server->agent frame containing all `needles` and severs
    /// the TCP connection (simulating a lost receipt after `ownrmm-server` committed to PostgreSQL).
    fn arm_drop_server_frame_once(&self, needles: Vec<Vec<u8>>) {
        self.hooks.dropped_server_frame.store(false, Ordering::SeqCst);
        *self.hooks.drop_server_frame_matching.lock().expect("lock") = Some(needles);
    }

    fn did_drop_server_frame(&self) -> bool {
        self.hooks.dropped_server_frame.load(Ordering::SeqCst)
    }

    /// Arms a one-shot delay that holds the next server->agent WebSocket text frame matching
    /// `server_needles` (preserving PR-55 frame ordering) until the agent retransmits a client frame
    /// matching `client_retry_needles` on the same open connection, then releases the held frame(s).
    fn arm_hold_server_ws_frame_until_retry_once(
        &self,
        server_needles: Vec<Vec<u8>>,
        client_retry_needles: Vec<Vec<u8>>,
    ) {
        self.hooks.released_held_server_frame_on_retry.store(false, Ordering::SeqCst);
        *self.hooks.hold_server_until_retry.lock().expect("lock") =
            Some(HoldUntilRetry { server_needles, client_retry_needles });
    }

    fn did_release_held_server_frame_on_retry(&self) -> bool {
        self.hooks.released_held_server_frame_on_retry.load(Ordering::SeqCst)
    }

    /// Removes `feature` from `welcome.features` sent to the agent (modeling a peer without that extension).
    fn set_strip_welcome_feature(&self, feature: Option<String>) {
        *self.hooks.strip_welcome_feature.lock().expect("lock") = feature;
    }

    /// Arms a one-shot fault that drops the next client->server WebSocket text frame whose unmasked payload
    /// contains all `needles` and severs the TCP connection BEFORE those bytes reach `ownrmm-server`.
    fn arm_drop_client_frame_once(&self, needles: Vec<Vec<u8>>) {
        self.hooks.dropped_client_frame.store(false, Ordering::SeqCst);
        *self.hooks.drop_client_frame_matching.lock().expect("lock") = Some(needles);
    }

    fn did_drop_client_frame(&self) -> bool {
        self.hooks.dropped_client_frame.load(Ordering::SeqCst)
    }
}

impl Drop for TlsAgentProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(h) = self.accept_thread.take() {
            let _ = h.join();
        }
    }
}

/// Decodes complete RFC 6455 client-masked text frames from `buf`, recording each in `out` and
/// returning newly decoded payloads.
fn drain_ws_client_text_frames(buf: &mut Vec<u8>, frag: &mut Vec<u8>, out: &Mutex<Vec<Vec<u8>>>) -> Vec<Vec<u8>> {
    let mut decoded = Vec::new();
    loop {
        if buf.len() < 2 {
            return decoded;
        }
        let fin = (buf[0] & 0x80) != 0;
        let opcode = buf[0] & 0x0f;
        let masked = (buf[1] & 0x80) != 0;
        if !masked {
            return decoded;
        }
        let (len_field, mut pos) = (buf[1] & 0x7f, 2usize);
        let payload_len = if len_field < 126 {
            usize::from(len_field)
        } else if len_field == 126 {
            if buf.len() < 4 {
                return decoded;
            }
            pos = 4;
            usize::from(u16::from_be_bytes([buf[2], buf[3]]))
        } else {
            if buf.len() < 10 {
                return decoded;
            }
            pos = 10;
            let Ok(len) =
                usize::try_from(u64::from_be_bytes([buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]]))
            else {
                return decoded;
            };
            len
        };
        let Some(total) = pos.checked_add(4).and_then(|p| p.checked_add(payload_len)) else {
            return decoded;
        };
        if buf.len() < total {
            return decoded;
        }
        let mask = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
        let start = pos + 4;
        if opcode == 0x1 || opcode == 0x0 {
            if opcode == 0x1 {
                frag.clear();
            }
            frag.reserve(payload_len);
            for (i, &b) in buf[start..total].iter().enumerate() {
                frag.push(b ^ mask[i % 4]);
            }
            if fin {
                let frame = std::mem::take(frag);
                out.lock().expect("lock").push(frame.clone());
                decoded.push(frame);
            }
        }
        buf.drain(..total);
    }
}

/// Takes one complete RFC 6455 unmasked server frame from `buf`: `(fin, opcode, raw_frame, payload)`.
fn take_one_ws_server_frame(buf: &mut Vec<u8>) -> Option<(bool, u8, Vec<u8>, Vec<u8>)> {
    if buf.len() < 2 {
        return None;
    }
    let fin = (buf[0] & 0x80) != 0;
    let opcode = buf[0] & 0x0f;
    let masked = (buf[1] & 0x80) != 0;
    if masked {
        return None;
    }
    let (len_field, mut pos) = (buf[1] & 0x7f, 2usize);
    let payload_len = if len_field < 126 {
        usize::from(len_field)
    } else if len_field == 126 {
        if buf.len() < 4 {
            return None;
        }
        pos = 4;
        usize::from(u16::from_be_bytes([buf[2], buf[3]]))
    } else {
        if buf.len() < 10 {
            return None;
        }
        pos = 10;
        usize::try_from(u64::from_be_bytes([buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]])).ok()?
    };
    let total = pos.checked_add(payload_len)?;
    if buf.len() < total {
        return None;
    }
    let raw: Vec<u8> = buf.drain(..total).collect();
    let payload = raw[pos..].to_vec();
    Some((fin, opcode, raw, payload))
}

fn encode_ws_server_text_frame(payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 10);
    out.push(0x81);
    if payload.len() < 126 {
        out.push(u8::try_from(payload.len()).expect("short ws len"));
    } else if let Ok(len16) = u16::try_from(payload.len()) {
        out.push(126);
        out.extend_from_slice(&len16.to_be_bytes());
    } else {
        out.push(127);
        out.extend_from_slice(&u64::try_from(payload.len()).expect("u64 ws len").to_be_bytes());
    }
    out.extend_from_slice(payload);
    out
}

/// Best-effort RFC 6455 client-masked WebSocket payload extractor for proxy fault-injection matching.
fn extract_ws_client_payload_prefix(buf: &[u8]) -> Option<Vec<u8>> {
    if buf.len() < 6 {
        return None;
    }
    let b1 = buf[1];
    if (b1 & 0x80) == 0 {
        return None;
    }
    let (len_field, mut pos) = (b1 & 0x7f, 2usize);
    let payload_len = if len_field < 126 {
        usize::from(len_field)
    } else if len_field == 126 {
        if buf.len() < 8 {
            return None;
        }
        pos = 4;
        usize::from(u16::from_be_bytes([buf[2], buf[3]]))
    } else {
        if buf.len() < 14 {
            return None;
        }
        pos = 10;
        usize::try_from(u64::from_be_bytes([buf[2], buf[3], buf[4], buf[5], buf[6], buf[7], buf[8], buf[9]])).ok()?
    };
    if buf.len() < pos + 4 {
        return None;
    }
    let mask = [buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]];
    let start = pos + 4;
    let avail = buf.len().saturating_sub(start).min(payload_len);
    if avail == 0 {
        return None;
    }
    let mut out = Vec::with_capacity(avail);
    for (i, &b) in buf[start..start + avail].iter().enumerate() {
        out.push(b ^ mask[i % 4]);
    }
    Some(out)
}

fn proxy_one_connection(
    mut client_tcp: TcpStream,
    server_config: Arc<ServerConfig>,
    upstream_addr: SocketAddr,
    hooks: Arc<ProxyHooks>,
) {
    let _ = client_tcp.set_nonblocking(false);
    let _ = client_tcp.set_nodelay(true);
    let _ = client_tcp.set_read_timeout(Some(Duration::from_secs(10)));
    let _ = client_tcp.set_write_timeout(Some(Duration::from_secs(10)));
    let Ok(mut conn) = ServerConnection::new(server_config) else {
        return;
    };

    // Complete TLS 1.3 handshake synchronously (flush any trailing server messages too).
    while conn.is_handshaking() || conn.wants_write() {
        if hooks.stop.load(Ordering::SeqCst) {
            return;
        }
        while conn.wants_write() {
            if conn.write_tls(&mut client_tcp).is_err() {
                return;
            }
        }
        if conn.is_handshaking() && conn.wants_read() {
            match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            }
        }
    }

    // Read HTTP/1.1 request head from the TLS client so we can inject the reverse-proxy headers (`TM-48`).
    let mut head_buf = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = head_buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head_buf.len() > 16 * 1024 || hooks.stop.load(Ordering::SeqCst) {
            return;
        }
        match conn.reader().read(&mut tmp) {
            Ok(0) => match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            },
            Ok(n) => head_buf.extend_from_slice(&tmp[..n]),
            Err(e) if e.kind() == ErrorKind::WouldBlock => match conn.read_tls(&mut client_tcp) {
                Ok(0) | Err(_) => return,
                Ok(_) => {
                    if conn.process_new_packets().is_err() {
                        return;
                    }
                }
            },
            Err(_) => return,
        }
    };

    // Record raw request head + any pipelined body/WS bytes already read.
    hooks.captured_agent_bytes.lock().expect("lock").push(head_buf.clone());

    let Ok(head_str) = std::str::from_utf8(&head_buf[..head_end]) else {
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
    let is_channel_ws = req_line.starts_with("GET /v1/agent/channel");
    let mut rewritten = format!("{req_line}\r\n");
    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, _)) = line.split_once(':')
            && (name.eq_ignore_ascii_case("x-ownrmm-proxy") || name.eq_ignore_ascii_case("x-ownrmm-client-address"))
        {
            continue;
        }
        rewritten.push_str(line);
        rewritten.push_str("\r\n");
    }
    rewritten.push_str(&format!("x-ownrmm-proxy: {AGENT_MARK}\r\nx-ownrmm-client-address: 127.0.0.1\r\n\r\n"));

    let Ok(mut upstream_tcp) = TcpStream::connect(upstream_addr) else {
        return;
    };
    let _ = upstream_tcp.set_nodelay(true);
    if upstream_tcp.write_all(rewritten.as_bytes()).is_err() {
        return;
    }
    let mut to_upstream: Vec<u8> = head_buf[head_end..].to_vec();
    let mut client_ws_buf = if is_channel_ws { head_buf[head_end..].to_vec() } else { Vec::new() };
    let mut client_ws_frag = Vec::new();
    if is_channel_ws && !client_ws_buf.is_empty() {
        drain_ws_client_text_frames(&mut client_ws_buf, &mut client_ws_frag, &hooks.captured_client_ws_frames);
    }
    let mut server_http_head = Vec::new();
    let mut server_ws_upgraded = false;
    let mut server_ws_buf = Vec::new();
    let mut held_server_frames: Vec<(Vec<u8>, Option<Vec<u8>>)> = Vec::new();
    let mut waiting_client_retry_needles: Option<Vec<Vec<u8>>> = None;

    // Switch both sockets to nonblocking and pump full-duplex bytes until either side closes.
    if client_tcp.set_nonblocking(true).is_err() || upstream_tcp.set_nonblocking(true).is_err() {
        return;
    }

    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut to_upstream_pos = 0usize;

    while !hooks.stop.load(Ordering::SeqCst) && !hooks.network_cut.load(Ordering::SeqCst) {
        let mut progressed = false;

        // 1. Read TLS bytes from client and feed into rustls.
        if !client_eof {
            match conn.read_tls(&mut client_tcp) {
                Ok(0) => {
                    client_eof = true;
                    progressed = true;
                }
                Ok(_) => {
                    progressed = true;
                    if conn.process_new_packets().is_err() {
                        break;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
            loop {
                match conn.reader().read(&mut tmp) {
                    Ok(0) => break,
                    Ok(n) => {
                        progressed = true;
                        hooks.captured_agent_bytes.lock().expect("lock").push(tmp[..n].to_vec());
                        to_upstream.extend_from_slice(&tmp[..n]);
                        if is_channel_ws {
                            client_ws_buf.extend_from_slice(&tmp[..n]);
                            let new_frames = drain_ws_client_text_frames(
                                &mut client_ws_buf,
                                &mut client_ws_frag,
                                &hooks.captured_client_ws_frames,
                            );
                            if let Some(needles) = waiting_client_retry_needles.as_ref()
                                && new_frames
                                    .iter()
                                    .any(|frame| needles.iter().all(|needle| contains_subslice(frame, needle)))
                            {
                                waiting_client_retry_needles = None;
                                for (raw_held, payload_held) in held_server_frames.drain(..) {
                                    if let Some(p) = payload_held {
                                        hooks.captured_server_ws_frames.lock().expect("lock").push(p);
                                    }
                                    let _ = conn.writer().write_all(&raw_held);
                                }
                                hooks.released_held_server_frame_on_retry.store(true, Ordering::SeqCst);
                            }
                        }
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                    Err(_) => {
                        client_eof = true;
                        break;
                    }
                }
            }
        }

        // 2. Write plaintext client bytes to upstream `ownrmm-server` (or drop mid-send if armed).
        if to_upstream_pos < to_upstream.len() {
            let should_drop_client = {
                let mut guard = hooks.drop_client_frame_matching.lock().expect("lock");
                if let Some(needles) = guard.as_ref()
                    && let Some(unmasked) = extract_ws_client_payload_prefix(&to_upstream[to_upstream_pos..])
                    && needles.iter().all(|needle| contains_subslice(&unmasked, needle))
                {
                    *guard = None;
                    true
                } else {
                    false
                }
            };
            if should_drop_client {
                hooks.dropped_client_frame.store(true, Ordering::SeqCst);
                break;
            }
            match upstream_tcp.write(&to_upstream[to_upstream_pos..]) {
                Ok(n) if n > 0 => {
                    progressed = true;
                    to_upstream_pos += n;
                    if to_upstream_pos == to_upstream.len() {
                        to_upstream.clear();
                        to_upstream_pos = 0;
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Ok(_) | Err(_) => {
                    // Upstream may have closed after writing a server Close frame (e.g. `4403`); stop
                    // forwarding client->upstream bytes but keep draining upstream->client in Steps 3 & 4.
                    to_upstream.clear();
                    to_upstream_pos = 0;
                    client_eof = true;
                }
            }
        }

        // 3. Read plaintext response / WebSocket frames from upstream `ownrmm-server`.
        if !upstream_eof {
            match upstream_tcp.read(&mut tmp) {
                Ok(0) => {
                    upstream_eof = true;
                    if !server_ws_buf.is_empty() {
                        let _ = conn.writer().write_all(&server_ws_buf);
                        server_ws_buf.clear();
                    }
                    conn.send_close_notify();
                    progressed = true;
                }
                Ok(n) => {
                    progressed = true;
                    let should_drop = {
                        let mut guard = hooks.drop_server_frame_matching.lock().expect("lock");
                        if let Some(needles) = guard.as_ref()
                            && any_server_frame_contains_all(&tmp[..n], needles)
                        {
                            *guard = None;
                            true
                        } else {
                            false
                        }
                    };
                    if should_drop {
                        hooks.dropped_server_frame.store(true, Ordering::SeqCst);
                        // Drop the server's frame and sever the socket without forwarding it to the agent.
                        break;
                    }
                    if !is_channel_ws {
                        if conn.writer().write_all(&tmp[..n]).is_err() {
                            break;
                        }
                    } else if !server_ws_upgraded {
                        server_http_head.extend_from_slice(&tmp[..n]);
                        if let Some(pos) = server_http_head.windows(4).position(|w| w == b"\r\n\r\n") {
                            let end = pos + 4;
                            if conn.writer().write_all(&server_http_head[..end]).is_err() {
                                break;
                            }
                            if server_http_head.starts_with(b"HTTP/1.1 101 ") {
                                server_ws_upgraded = true;
                                server_ws_buf.extend_from_slice(&server_http_head[end..]);
                                server_http_head.clear();
                            } else {
                                if conn.writer().write_all(&server_http_head[end..]).is_err() {
                                    break;
                                }
                                server_http_head.clear();
                            }
                        }
                    } else {
                        server_ws_buf.extend_from_slice(&tmp[..n]);
                    }
                    if server_ws_upgraded {
                        let mut write_failed = false;
                        while let Some((fin, opcode, raw, payload)) = take_one_ws_server_frame(&mut server_ws_buf) {
                            if !held_server_frames.is_empty() {
                                held_server_frames.push((raw, (fin && opcode == 0x1).then_some(payload)));
                                continue;
                            }
                            if fin && opcode == 0x1 {
                                let hold_retry_needles = {
                                    let mut guard = hooks.hold_server_until_retry.lock().expect("lock");
                                    if let Some(cfg) = guard.as_ref()
                                        && cfg.server_needles.iter().all(|needle| contains_subslice(&payload, needle))
                                    {
                                        guard.take().map(|c| c.client_retry_needles)
                                    } else {
                                        None
                                    }
                                };
                                if let Some(retry_needles) = hold_retry_needles {
                                    waiting_client_retry_needles = Some(retry_needles);
                                    held_server_frames.push((raw, Some(payload)));
                                    continue;
                                }
                                let strip_feat = hooks.strip_welcome_feature.lock().expect("lock").clone();
                                if let Some(feat) = strip_feat
                                    && contains_subslice(&payload, b"\"t\":\"welcome\"")
                                    && let Ok(mut welcome) = Welcome::decode(&payload)
                                {
                                    welcome.features.retain(|f| f != &feat);
                                    let rewritten_payload = welcome.encode().expect("re-encode welcome");
                                    hooks
                                        .captured_server_ws_frames
                                        .lock()
                                        .expect("lock")
                                        .push(rewritten_payload.clone());
                                    let ws_frame = encode_ws_server_text_frame(&rewritten_payload);
                                    if conn.writer().write_all(&ws_frame).is_err() {
                                        write_failed = true;
                                        break;
                                    }
                                    continue;
                                }
                                hooks.captured_server_ws_frames.lock().expect("lock").push(payload);
                            }
                            if conn.writer().write_all(&raw).is_err() {
                                write_failed = true;
                                break;
                            }
                        }
                        if write_failed {
                            break;
                        }
                    }
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => {
                    upstream_eof = true;
                    conn.send_close_notify();
                }
            }
        }

        // 4. Flush TLS bytes back to client.
        while conn.wants_write() {
            match conn.write_tls(&mut client_tcp) {
                Ok(0) => break,
                Ok(_) => progressed = true,
                Err(e) if e.kind() == ErrorKind::WouldBlock => break,
                Err(_) => return,
            }
        }

        if upstream_eof && !conn.wants_write() {
            // Half-close write side and drain any unread client bytes briefly so dropping `client_tcp`
            // does not send a BSD/macOS TCP RST that wipes out a buffered TLS `4403` Close frame.
            let _ = client_tcp.shutdown(std::net::Shutdown::Write);
            let drain_deadline = Instant::now() + Duration::from_millis(50);
            while Instant::now() < drain_deadline {
                match client_tcp.read(&mut tmp) {
                    Ok(0) => break,
                    Ok(_) => {}
                    Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(2)),
                    Err(_) => break,
                }
            }
            break;
        }
        if client_eof && to_upstream_pos >= to_upstream.len() && upstream_eof {
            break;
        }
        if !progressed {
            thread::sleep(Duration::from_millis(2));
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Real `ownrmm-server` + throwaway PostgreSQL 18 harness (no crate dependency on `ownrmm-db`/`ownrmm-server`)
// ---------------------------------------------------------------------------------------------------------

fn find_workspace_bin(name: &str) -> Option<PathBuf> {
    let exe = env::current_exe().ok()?;
    let deps_dir = exe.parent()?;
    let profile_dir = deps_dir.parent()?;
    [profile_dir.join(name), profile_dir.join(format!("{name}.exe"))].into_iter().find(|candidate| candidate.is_file())
}

fn replace_db_name_in_url(base_url: &str, new_db: &str, role_and_pass: Option<(&str, &str)>) -> String {
    let without_query = base_url.split('?').next().unwrap_or(base_url);
    let (scheme, rest) = without_query.split_once("://").expect("postgres URL scheme");
    let (authority, _old_db) = rest.rsplit_once('/').expect("postgres URL /db");
    let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
    match role_and_pass {
        Some((role, pass)) => format!("{scheme}://{role}:{pass}@{host_port}/{new_db}"),
        None => format!("{scheme}://{authority}/{new_db}"),
    }
}

fn validate_test_database_url(url: &str) {
    let without_query = url.split('?').next().unwrap_or(url);
    let db_name = without_query.rsplit_once('/').map_or("", |(_, db)| db);
    assert!(
        db_name.to_ascii_lowercase().contains("test"),
        "refusing to use OWNRMM_TEST_DATABASE_URL whose database name ({db_name}) does not contain 'test'"
    );
}

fn run_psql(url: &str, sql: &str) {
    let mut child = Command::new("psql")
        .args(["-v", "ON_ERROR_STOP=1", "-q", url])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn psql (required when OWNRMM_TEST_DATABASE_URL is set)");
    child.stdin.take().expect("stdin").write_all(sql.as_bytes()).expect("write sql");
    let out = child.wait_with_output().expect("wait psql");
    assert!(
        out.status.success(),
        "psql failed:\nstdout: {}\nstderr: {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

struct RealServerHarness {
    admin_url: String,
    db_name: String,
    server_bin: PathBuf,
    web_url: String,
    server_child: Child,
    server_logs: Arc<Mutex<Vec<String>>>,
    _log_thread: JoinHandle<()>,
    operator_addr: SocketAddr,
    proxy: TlsAgentProxy,
    ca: TestCa,
    server_pin: Sha256Hex,
    session_cookie: String,
}

struct SpawnedServer {
    child: Child,
    logs: Arc<Mutex<Vec<String>>>,
    log_thread: JoinHandle<()>,
    agent_addr: SocketAddr,
    operator_addr: SocketAddr,
}

fn spawn_server_process(server_bin: &Path, web_url: &str) -> SpawnedServer {
    let mut server_child = Command::new(server_bin)
        .arg("serve")
        .env_remove("DATABASE_URL")
        .env_remove("OWNRMM_STATE_DIR")
        .env("OWNRMM_DATABASE_URL", web_url)
        .env("OWNRMM_AGENT_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_OPERATOR_LISTEN", "127.0.0.1:0")
        .env("OWNRMM_AGENT_PROXY_SECRET", AGENT_MARK)
        .env("OWNRMM_OPERATOR_PROXY_SECRET", OPERATOR_MARK)
        .env("OWNRMM_OPERATOR_ORIGIN", OPERATOR_ORIGIN)
        .env("OWNRMM_AGENT_ORIGIN", AGENT_ORIGIN)
        .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn ownrmm-server serve");

    let stderr = server_child.stderr.take().expect("server stderr");
    let server_logs = Arc::new(Mutex::new(Vec::<String>::new()));
    let logs_bg = Arc::clone(&server_logs);
    let log_thread = thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            logs_bg.lock().expect("lock logs").push(line);
        }
    });

    let deadline = Instant::now() + Duration::from_secs(20);
    let (agent_addr, operator_addr) = loop {
        assert!(Instant::now() < deadline, "ownrmm-server did not log started in time: {:?}", server_logs.lock());
        let snapshot = server_logs.lock().expect("lock logs").clone();
        let mut agent: Option<SocketAddr> = None;
        let mut operator: Option<SocketAddr> = None;
        let mut started = false;
        for line in &snapshot {
            if let Ok(Value::Object(map)) = json::parse(line.as_bytes(), 8192) {
                if map.get("event") == Some(&Value::Str("started".to_owned())) {
                    started = true;
                }
                if map.get("event") == Some(&Value::Str("listening".to_owned()))
                    && let (Some(Value::Str(kind)), Some(Value::Str(addr_s))) =
                        (map.get("listener"), map.get("address"))
                    && let Ok(parsed) = addr_s.parse::<SocketAddr>()
                {
                    if kind == "agent" {
                        agent = Some(parsed);
                    } else if kind == "operator" {
                        operator = Some(parsed);
                    }
                }
            }
        }
        if started && let (Some(a), Some(o)) = (agent, operator) {
            break (a, o);
        }
        thread::sleep(Duration::from_millis(20));
    };

    SpawnedServer { child: server_child, logs: server_logs, log_thread, agent_addr, operator_addr }
}

impl RealServerHarness {
    fn start() -> Option<Self> {
        let required = env::var("OWNRMM_TEST_DATABASE_REQUIRED").ok().as_deref() == Some("1");
        let Ok(admin_url) = env::var("OWNRMM_TEST_DATABASE_URL") else {
            assert!(!required, "OWNRMM_TEST_DATABASE_REQUIRED=1 but OWNRMM_TEST_DATABASE_URL is unset");
            eprintln!("SKIPPED: OWNRMM_TEST_DATABASE_URL is not set");
            return None;
        };
        if admin_url.is_empty() {
            assert!(!required, "OWNRMM_TEST_DATABASE_REQUIRED=1 but OWNRMM_TEST_DATABASE_URL is empty");
            eprintln!("SKIPPED: OWNRMM_TEST_DATABASE_URL is empty");
            return None;
        }
        validate_test_database_url(&admin_url);

        let server_bin =
            env::var("OWNRMM_SERVER_BIN").ok().map(PathBuf::from).or_else(|| find_workspace_bin("ownrmm-server"));
        let cli_bin = env::var("OWNRMM_CLI_BIN").ok().map(PathBuf::from).or_else(|| find_workspace_bin("ownrmm-cli"));
        let (Some(server_bin), Some(cli_bin)) = (server_bin, cli_bin) else {
            assert!(
                !required,
                "OWNRMM_TEST_DATABASE_REQUIRED=1 but ownrmm-server/ownrmm-cli binaries were not found beside test binary; run `cargo test --workspace --locked` or build both binaries first"
            );
            eprintln!("SKIPPED: ownrmm-server / ownrmm-cli binaries not found beside test binary");
            return None;
        };

        let db_name = format!("ownrmm_agent_test_{}", random_hex(6));
        let web_pass = random_hex(16);
        let mig_pass = random_hex(16);

        let manifest_dir = Path::new(env!("CARGO_MANIFEST_DIR"));
        let cluster_sql = fs::read_to_string(manifest_dir.join("../ownrmm-db/provision/cluster.sql"))
            .expect("read cluster.sql")
            .replace("{db}", &db_name)
            .replace("{web_password}", &web_pass)
            .replace("{migration_password}", &mig_pass);
        let database_sql = fs::read_to_string(manifest_dir.join("../ownrmm-db/provision/database.sql"))
            .expect("read database.sql")
            .replace("{db}", &db_name);

        run_psql(&admin_url, &cluster_sql);
        let target_admin_url = replace_db_name_in_url(&admin_url, &db_name, None);
        run_psql(&target_admin_url, &database_sql);

        let web_url = replace_db_name_in_url(&admin_url, &db_name, Some((&format!("{db_name}_web"), &web_pass)));
        let mig_url = replace_db_name_in_url(&admin_url, &db_name, Some((&format!("{db_name}_migration"), &mig_pass)));

        // Migrate throwaway database.
        let mig = Command::new(&server_bin)
            .arg("migrate")
            .env_remove("DATABASE_URL")
            .env("OWNRMM_MIGRATION_DATABASE_URL", &mig_url)
            .output()
            .expect("run ownrmm-server migrate");
        assert!(mig.status.success(), "ownrmm-server migrate failed: {}", String::from_utf8_lossy(&mig.stderr));

        // Bootstrap first super_admin operator.
        let boot = Command::new(&cli_bin)
            .args(["bootstrap", "admin@example.test", "P15 Admin"])
            .env_remove("DATABASE_URL")
            .env("OWNRMM_DATABASE_URL", &web_url)
            .env("OWNRMM_SEALING_KEYS", SEALING_KEYS)
            .output()
            .expect("run ownrmm-cli bootstrap");
        assert!(boot.status.success(), "ownrmm-cli bootstrap failed: {}", String::from_utf8_lossy(&boot.stderr));
        let boot_out = String::from_utf8(boot.stdout).expect("bootstrap utf8");
        let password = boot_out
            .lines()
            .find_map(|l| l.strip_prefix("Password (shown once):"))
            .expect("bootstrap password")
            .trim()
            .to_owned();
        let totp_secret = boot_out
            .lines()
            .find_map(|l| l.strip_prefix("TOTP secret (shown once):"))
            .expect("bootstrap totp")
            .trim()
            .to_owned();

        // Spawn real `ownrmm-server serve`.
        let SpawnedServer { child: server_child, logs: server_logs, log_thread, agent_addr, operator_addr } =
            spawn_server_process(&server_bin, &web_url);

        // Sign in as super_admin (gets a fresh 5-minute step-up session cookie under Q-44).
        let sign_in_body = json::encode(
            &SignInRequest { email: "admin@example.test".to_owned(), password, totp: totp_code_now(&totp_secret) },
            4096,
        )
        .expect("encode sign-in");
        let resp = operator_request(operator_addr, "POST", "/api/v1/session", None, Some(&sign_in_body));
        assert_eq!(resp.status, 200, "operator sign-in failed: {}", String::from_utf8_lossy(&resp.body));
        let session_cookie = resp.cookie("__Host-ownrmm_session").expect("session cookie");

        // Start TLS 1.3 reverse proxy in front of `ownrmm-server`'s agent listener.
        let ca = TestCa::generate([0x31; 32], "OwnRMM P1.5 Dev CA");
        let leaf = ca.issue_server_cert([0x32; 32], &[AGENT_ORIGIN], "200101000000Z", "350101000000Z");
        let server_pin = leaf.spki_pin;
        let proxy = TlsAgentProxy::start(leaf.server_config(), agent_addr);

        Some(Self {
            admin_url,
            db_name,
            server_bin,
            web_url,
            server_child,
            server_logs,
            _log_thread: log_thread,
            operator_addr,
            proxy,
            ca,
            server_pin,
            session_cookie,
        })
    }

    /// Restarts the real `ownrmm-server` subprocess against the same PostgreSQL database and repoints the TLS proxy.
    fn restart_server(&mut self) {
        let _ = self.server_child.kill();
        let _ = self.server_child.wait();
        let SpawnedServer { child: server_child, logs: server_logs, log_thread, agent_addr, operator_addr } =
            spawn_server_process(&self.server_bin, &self.web_url);
        self.server_child = server_child;
        self.server_logs = server_logs;
        self._log_thread = log_thread;
        self.operator_addr = operator_addr;
        self.proxy.set_upstream(agent_addr);
    }

    fn agent_transport(&self) -> LiveTransport {
        let origin = AgentOrigin::with_port(AGENT_ORIGIN, self.proxy.addr.port()).expect("dev origin");
        let mut cfg = TransportConfig::new(origin);
        cfg.trust = TlsTrust::DevRoots(vec![self.ca.cert_der.clone()]);
        cfg.pins = TlsPinSet::new(vec![self.server_pin]).expect("pin");
        cfg.resolver = Arc::new(FixedResolver(self.proxy.addr));
        LiveTransport::new(cfg)
    }

    fn create_tenant(&self, name: &str) -> TenantInfo {
        let body = json::encode(&CreateTenantRequest { name: name.to_owned(), signed_script_mode: Some(false) }, 4096)
            .expect("encode");
        let resp =
            operator_request(self.operator_addr, "POST", "/api/v1/tenants", Some(&self.session_cookie), Some(&body));
        assert_eq!(resp.status, 201, "create tenant: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 16_384).expect("decode TenantInfo")
    }

    fn create_site(&self, tenant_id: &Id, name: &str) -> SiteInfo {
        let body = json::encode(&CreateSiteRequest { name: name.to_owned() }, 4096).expect("encode");
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/sites"),
            Some(&self.session_cookie),
            Some(&body),
        );
        assert_eq!(resp.status, 201, "create site: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 16_384).expect("decode SiteInfo")
    }

    fn create_enrollment_token(&self, tenant_id: &Id, site_id: &Id, max_uses: u32) -> CreatedEnrollmentToken {
        let body = json::encode(
            &CreateEnrollmentTokenRequest {
                site_id: site_id.clone(),
                lifetime_s: Some(3600),
                max_uses: Some(max_uses),
            },
            4096,
        )
        .expect("encode");
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/enrollment-tokens"),
            Some(&self.session_cookie),
            Some(&body),
        );
        assert_eq!(resp.status, 201, "create token: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 16_384).expect("decode CreatedEnrollmentToken")
    }

    fn get_device(&self, tenant_id: &Id, device_id: &Id) -> DeviceInfo {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/devices/{device_id}"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get device: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 65_536).expect("decode DeviceInfo")
    }

    fn revoke_device(&self, tenant_id: &Id, device_id: &Id) -> DeviceInfo {
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/devices/{device_id}/revoke"),
            Some(&self.session_cookie),
            Some(b"{}"),
        );
        assert_eq!(resp.status, 200, "revoke device: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 65_536).expect("decode DeviceInfo")
    }

    fn run_adhoc_job(&self, tenant_id: &Id, device_id: &Id, script_body: &str) -> CreatedJobs {
        let req = RunAdHocScriptRequest {
            request_id: random_uuid(),
            device_ids: vec![device_id.clone()],
            interpreter: Interpreter::Powershell,
            body: script_body.to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            secret_env: Vec::new(),
            stdin: None,
            timeout_s: 30,
            output_cap_bytes: 65_536,
            expires_in_s: Some(3600),
        };
        let body = json::encode(&req, 65_536).expect("encode RunAdHocScriptRequest");
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/jobs/ad-hoc"),
            Some(&self.session_cookie),
            Some(&body),
        );
        assert_eq!(resp.status, 201, "run ad-hoc job: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 65_536).expect("decode CreatedJobs")
    }

    fn get_job(&self, tenant_id: &Id, job_id: &Id) -> JobInfo {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/jobs/{job_id}"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get job: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 65_536).expect("decode JobInfo")
    }

    fn get_audit_raw(&self, path: &str) -> Vec<u8> {
        let resp = operator_request(self.operator_addr, "GET", path, Some(&self.session_cookie), None);
        assert_eq!(resp.status, 200, "get audit {path}: {}", String::from_utf8_lossy(&resp.body));
        resp.body
    }

    fn get_device_inventory(&self, tenant_id: &Id, device_id: &Id) -> DeviceInventory {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get device inventory: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 4 * 1024 * 1024).expect("decode DeviceInventory")
    }

    fn get_device_inventory_history(
        &self,
        tenant_id: &Id,
        device_id: &Id,
        section: &str,
    ) -> Page<InventoryHistoryEntry> {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/devices/{device_id}/inventory/{section}/history"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get inventory history: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 8 * 1024 * 1024).expect("decode Page<InventoryHistoryEntry>")
    }

    fn search_software(&self, tenant_id: &Id, query: &str) -> Page<SoftwareSearchHit> {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/inventory/software?{query}"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "search software: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 4 * 1024 * 1024).expect("decode Page<SoftwareSearchHit>")
    }

    fn server_log_snapshot(&self) -> String {
        self.server_logs.lock().expect("lock logs").join("\n")
    }

    fn create_defender_policy(&self, tenant_id: &Id, name: &str, document_json: &str) -> Id {
        let body = format!("{{\"family\":\"defender\",\"name\":\"{name}\",\"document\":{document_json}}}");
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/policies"),
            Some(&self.session_cookie),
            Some(body.as_bytes()),
        );
        assert_eq!(resp.status, 201, "create policy failed: {}", String::from_utf8_lossy(&resp.body));
        let Value::Object(map) = json::parse(&resp.body, 65_536).expect("parse PolicyInfo") else {
            panic!("expected PolicyInfo object");
        };
        let Some(Value::Str(id_str)) = map.get("id") else {
            panic!("missing policy id");
        };
        Id::parse(id_str).expect("valid policy id")
    }

    fn assign_tenant_policy(&self, tenant_id: &Id, policy_id: &Id, base_policy_version: u64) {
        let body = format!(
            "{{\"policy_id\":\"{policy_id}\",\"target\":{{\"level\":\"tenant\"}},\"base_policy_version\":{base_policy_version},\"base_tenant_revision\":null,\"base_global_version\":null}}"
        );
        let resp = operator_request(
            self.operator_addr,
            "PUT",
            &format!("/api/v1/tenants/{tenant_id}/policy-assignments"),
            Some(&self.session_cookie),
            Some(body.as_bytes()),
        );
        assert_eq!(resp.status, 200, "assign policy failed: {}", String::from_utf8_lossy(&resp.body));
    }

    /// Runs a read-only SQL query against the throwaway test PostgreSQL database and returns stdout trimmed.
    fn query_db_lines(&self, sql: &str) -> Vec<String> {
        let target_url = replace_db_name_in_url(&self.admin_url, &self.db_name, None);
        let out = Command::new("psql")
            .args(["-v", "ON_ERROR_STOP=1", "-At", "-F", "|", &target_url, "-c", sql])
            .output()
            .expect("spawn psql query");
        assert!(
            out.status.success(),
            "psql query failed:\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).expect("utf8").lines().map(ToOwned::to_owned).collect()
    }

    /// Executes SQL statements (such as temporary test triggers) against the throwaway test database.
    fn exec_db(&self, sql: &str) {
        let target_url = replace_db_name_in_url(&self.admin_url, &self.db_name, None);
        run_psql(&target_url, sql);
    }

    fn get_alerts(&self, tenant_id: &Id, query: &str) -> ownrmm_proto::api::AlertListResponse {
        let path = if query.is_empty() {
            format!("/api/v1/tenants/{tenant_id}/alerts")
        } else {
            format!("/api/v1/tenants/{tenant_id}/alerts?{query}")
        };
        let resp = operator_request(self.operator_addr, "GET", &path, Some(&self.session_cookie), None);
        assert_eq!(resp.status, 200, "get alerts: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 1 << 20).expect("decode AlertListResponse")
    }

    fn get_alert_detail(&self, tenant_id: &Id, alert_id: &Id) -> ownrmm_proto::api::AlertDetailResponse {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/alerts/{alert_id}"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get alert detail: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 1 << 20).expect("decode AlertDetailResponse")
    }

    fn create_script(&self, tenant_id: &Id, name: &str, body: &str) -> ownrmm_proto::api::CreatedScript {
        let req = format!(
            r#"{{"name":"{name}","description":"","interpreter":"powershell","body":"{body}","parameters":[],"os_families":["windows"],"timeout_s":30,"output_cap_bytes":65536}}"#
        );
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/scripts"),
            Some(&self.session_cookie),
            Some(req.as_bytes()),
        );
        assert_eq!(resp.status, 201, "create script: {}", String::from_utf8_lossy(&resp.body));
        let created: ownrmm_proto::api::CreatedScript = json::decode(&resp.body, 65_536).expect("decode CreatedScript");
        let approve = operator_request(
            self.operator_addr,
            "PUT",
            &format!(
                "/api/v1/tenants/{tenant_id}/scripts/{}/versions/{}/approval",
                created.script.id, created.version.id
            ),
            Some(&self.session_cookie),
            Some(br#"{"approved_for_technicians":true}"#),
        );
        assert_eq!(approve.status, 200, "approve script version: {}", String::from_utf8_lossy(&approve.body));
        created
    }

    fn create_alert_rule(
        &self,
        tenant_id: &Id,
        name: &str,
        script_version_id: &Id,
        alert_kind: &str,
        enabled: bool,
    ) -> ownrmm_proto::api::RuleInfo {
        let req = format!(
            r#"{{"name":"{name}","library":"tenant","script_version_id":"{script_version_id}","parameters":{{}},"trigger":{{"kind":"alert","alert_kind":"{alert_kind}"}},"target":{{"level":"tenant"}},"cooldown_s":3600,"cutoff_runs":5,"late_limit_s":86400,"job_life_s":86400,"enabled":{enabled}}}"#
        );
        let resp = operator_request(
            self.operator_addr,
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/rules"),
            Some(&self.session_cookie),
            Some(req.as_bytes()),
        );
        assert_eq!(resp.status, 201, "create alert rule: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 65_536).expect("decode RuleInfo")
    }

    fn get_rule_runs(&self, tenant_id: &Id, rule_id: &Id) -> Page<ownrmm_proto::api::RuleRunInfo> {
        let resp = operator_request(
            self.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant_id}/rules/{rule_id}/runs"),
            Some(&self.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "get rule runs: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 1 << 20).expect("decode Page<RuleRunInfo>")
    }
}

impl Drop for RealServerHarness {
    fn drop(&mut self) {
        self.proxy.stop.store(true, Ordering::SeqCst);
        let _ = self.server_child.kill();
        let _ = self.server_child.wait();
        let drop_db = format!("DROP DATABASE IF EXISTS {} WITH (FORCE);", self.db_name);
        let drop_web = format!("DROP ROLE IF EXISTS {}_web;", self.db_name);
        let drop_mig = format!("DROP ROLE IF EXISTS {}_migration;", self.db_name);
        let drop_owner = format!("DROP ROLE IF EXISTS {}_owner;", self.db_name);
        let _ = Command::new("psql")
            .args(["-q", &self.admin_url, "-c", &drop_db, "-c", &drop_web, "-c", &drop_mig, "-c", &drop_owner])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status();
    }
}

// ---------------------------------------------------------------------------------------------------------
// Real-OS-random, filesystem-backed simulated driver for live real-server integration tests
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug)]
struct OffsetMonotonicClock {
    inner: StdMonotonicClock,
    offset_ms: std::sync::atomic::AtomicU64,
}

impl OffsetMonotonicClock {
    fn new() -> Self {
        Self { inner: StdMonotonicClock::new(), offset_ms: std::sync::atomic::AtomicU64::new(0) }
    }

    fn fast_forward_ms(&self, delta_ms: u64) {
        self.offset_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }
}

impl MonotonicClock for OffsetMonotonicClock {
    fn now_ms(&self) -> u64 {
        self.inner.now_ms().saturating_add(self.offset_ms.load(Ordering::SeqCst))
    }

    fn counts_sleep(&self) -> bool {
        self.inner.counts_sleep()
    }
}

#[derive(Debug)]
struct AwakeOffsetClock {
    mono: Arc<OffsetMonotonicClock>,
    lag_ms: Arc<std::sync::atomic::AtomicU64>,
}

impl MonotonicClock for AwakeOffsetClock {
    fn now_ms(&self) -> u64 {
        self.mono.now_ms().saturating_sub(self.lag_ms.load(Ordering::SeqCst))
    }

    fn counts_sleep(&self) -> bool {
        false
    }
}

#[derive(Debug)]
struct RealFsSimDriver {
    inner: SimulatedDriver,
    storage: Arc<FsStorage>,
    keys: SimulatedFsKeyCustody,
    mono: Arc<OffsetMonotonicClock>,
    awake_lag_ms: Arc<std::sync::atomic::AtomicU64>,
    wall: SystemWallClock,
    rng: OsRandom,
    skip_sleep: bool,
}

impl RealFsSimDriver {
    fn new(root: PathBuf, hostname: &str) -> Self {
        let mut inner = SimulatedDriver::new(1);
        inner.hostname = hostname.to_owned();
        let storage = Arc::new(FsStorage::new(root));
        let keys = SimulatedFsKeyCustody::new(Arc::clone(&storage) as Arc<dyn Storage>, Arc::new(OsRandom));
        Self {
            inner,
            storage,
            keys,
            mono: Arc::new(OffsetMonotonicClock::new()),
            awake_lag_ms: Arc::new(std::sync::atomic::AtomicU64::new(0)),
            wall: SystemWallClock,
            rng: OsRandom,
            skip_sleep: true,
        }
    }

    fn awake_clock(&self) -> Arc<dyn MonotonicClock> {
        Arc::new(AwakeOffsetClock { mono: Arc::clone(&self.mono), lag_ms: Arc::clone(&self.awake_lag_ms) })
    }

    fn simulate_sleep_ms(&self, delta_ms: u64) {
        self.mono.fast_forward_ms(delta_ms);
        self.awake_lag_ms.fetch_add(delta_ms, Ordering::SeqCst);
    }

    fn with_defender_backend(mut self, backend: SimulatedDefenderBackend) -> Self {
        self.inner = self.inner.with_defender_backend(backend);
        self
    }
}

#[derive(Debug)]
struct SharedOffsetClock(Arc<OffsetMonotonicClock>);

impl MonotonicClock for SharedOffsetClock {
    fn now_ms(&self) -> u64 {
        self.0.now_ms()
    }
    fn counts_sleep(&self) -> bool {
        self.0.counts_sleep()
    }
}

impl AgentDriver for RealFsSimDriver {
    fn storage(&self) -> &dyn Storage {
        self.storage.as_ref()
    }
    fn keys(&self) -> &dyn KeyCustody {
        &self.keys
    }
    fn mono_clock(&self) -> &dyn MonotonicClock {
        self.mono.as_ref()
    }
    fn clone_mono_clock(&self) -> Option<Box<dyn MonotonicClock>> {
        Some(Box::new(SharedOffsetClock(Arc::clone(&self.mono))))
    }
    fn defender_backend(&mut self) -> Option<&mut dyn DefenderBackend> {
        self.inner.defender_backend()
    }
    fn take_wsc_change_event(&mut self) -> bool {
        self.inner.take_wsc_change_event()
    }
    fn observe_defender(&self) -> crate::defender::DefenderObservationSnapshot {
        self.inner.observe_defender()
    }
    fn wall_clock(&self) -> &dyn WallClock {
        &self.wall
    }
    fn rng(&self) -> &dyn RandomSource {
        &self.rng
    }
    fn log(&self) -> &dyn EventLog {
        self.inner.log()
    }
    fn processes(&mut self) -> &mut dyn ProcessRunner {
        self.inner.processes()
    }
    fn trust_text(&self) -> crate::trust::TrustText {
        self.inner.trust_text()
    }
    fn set_trust_text(&self, text: &crate::trust::TrustText) -> Result<(), crate::os::StorageError> {
        self.inner.set_trust_text(text)
    }
    fn hostname(&self) -> String {
        self.inner.hostname()
    }
    fn os_info(&self) -> OsInfo {
        self.inner.os_info()
    }
    fn agent_target(&self) -> String {
        self.inner.agent_target()
    }
    fn timezone(&self) -> Timezone {
        self.inner.timezone()
    }
    fn boot_time_ms(&self) -> u64 {
        self.inner.boot_time_ms()
    }
    fn capabilities(&self) -> BTreeMap<String, Capability> {
        self.inner.capabilities()
    }
    fn policy_schemas(&self) -> BTreeMap<String, u16> {
        self.inner.policy_schemas()
    }
    fn telemetry(&self) -> HostTelemetry {
        self.inner.telemetry()
    }
    fn metered_state(&self) -> MeteredState {
        self.inner.metered_state()
    }
    fn supports_interpreter(&self, interpreter: Interpreter) -> bool {
        self.inner.supports_interpreter(interpreter)
    }
    fn reserved_env_names(&self) -> &[&str] {
        self.inner.reserved_env_names()
    }
    fn enforce_policy(&mut self, policy: &VerifiedPolicy) -> EnforcementReport {
        self.inner.enforce_policy(policy)
    }
    fn pending_enrollment_token(&self) -> Option<EnrollmentToken> {
        self.inner.pending_enrollment_token()
    }
    fn erase_enrollment_token(&mut self) {
        self.inner.erase_enrollment_token();
    }
    fn take_resume_event(&mut self) -> bool {
        self.inner.take_resume_event()
    }
    fn is_shutdown_requested(&self) -> bool {
        self.inner.is_shutdown_requested()
    }
    fn wait_ms(&mut self, duration_ms: u64) {
        if self.skip_sleep {
            self.mono.fast_forward_ms(duration_ms);
        } else {
            thread::sleep(Duration::from_millis(duration_ms.min(50)));
        }
    }
    fn notice_backend(&mut self) -> Option<&mut dyn crate::notice::NoticeBackend> {
        self.inner.notice_backend()
    }
    fn restart_machine(&mut self, has_people: bool) -> Result<(), u32> {
        self.inner.restart_machine(has_people)
    }
    fn patch_backend(&mut self) -> Option<&mut dyn crate::patch::PatchBackend> {
        self.inner.patch_backend()
    }
    fn local_clock(&self) -> Box<dyn ownrmm_policy::windows::LocalClock> {
        self.inner.local_clock()
    }
    fn awake_ms(&self) -> u64 {
        self.mono.now_ms().saturating_sub(self.awake_lag_ms.load(Ordering::SeqCst))
    }
    fn is_on_battery(&self) -> bool {
        self.inner.is_on_battery()
    }
    fn start_inventory_collection(
        &mut self,
        sections: &[ownrmm_proto::inventory::InventorySection],
        clock: InventoryClock,
    ) -> bool {
        self.inner.start_inventory_with_clocks(sections, clock, self.mono.as_ref(), &self.wall)
    }
    fn poll_inventory_collection(&mut self) -> Option<Vec<InventoryReading>> {
        self.inner.poll_inventory_collection()
    }
}

/// Whether one server frame in `chunk` holds every needle. One TCP read can carry several WebSocket frames, and
/// needles found in different frames are not a match. Bytes that do not start with a text frame (an HTTP
/// response, or the rest of a frame) count as one piece.
fn any_server_frame_contains_all(mut chunk: &[u8], needles: &[Vec<u8>]) -> bool {
    while !chunk.is_empty() {
        let (header, len) = match *chunk {
            [0x81, 126, hi, lo, ..] => (4, usize::from(u16::from_be_bytes([hi, lo]))),
            [0x81, short, ..] if short < 126 => (2, usize::from(short)),
            _ => (0, chunk.len()),
        };
        let (frame, rest) = chunk.split_at((header + len).min(chunk.len()));
        if needles.iter().all(|needle| contains_subslice(frame, needle)) {
            return true;
        }
        chunk = rest;
    }
    false
}

#[test]
fn p1_6f_proxy_matches_needles_inside_one_server_frame_only() {
    fn frame(json: &str) -> Vec<u8> {
        let len = u16::try_from(json.len()).expect("small frame");
        let mut out = vec![0x81];
        match u8::try_from(len) {
            Ok(short) if short < 126 => out.push(short),
            _ => {
                out.push(126);
                out.extend(len.to_be_bytes());
            }
        }
        out.extend(json.as_bytes());
        out
    }
    let needles = [b"\"section\":\"software\"".to_vec(), b"\"status\":\"accepted\"".to_vec()];
    let report_ack = frame(r#"{"status":"accepted","t":"remote_access.report_ack"}"#);
    let sha = "0".repeat(64);
    let chunk_ack = frame(&format!(
        r#"{{"missing_chunks":[2],"section":"software","section_sha256":"{sha}","status":"chunk_received"}}"#
    ));
    let accepted = frame(&format!(r#"{{"section":"software","section_sha256":"{sha}","status":"accepted"}}"#));

    assert!(!any_server_frame_contains_all(&[report_ack.clone(), chunk_ack.clone()].concat(), &needles));
    assert!(any_server_frame_contains_all(&[report_ack, chunk_ack, accepted].concat(), &needles));
    assert!(any_server_frame_contains_all(br#"{"section":"software","status":"accepted"}"#, &needles));
}

fn contains_subslice(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|w| w == needle)
}

fn make_verified_policy_for(device_id: &Id, version: u64, marker: &str) -> VerifiedPolicy {
    use ownrmm_policy::{DefenderCompileInput, DefenderLayer, compile_defender};
    use ownrmm_proto::policy::{DefenderPolicyDocument, SetOverride};

    let mut input = DefenderCompileInput::new(device_id.clone());
    input.layers.push(DefenderLayer::global(
        Id::from_bytes([0x55; 16]),
        1,
        DefenderPolicyDocument {
            exclusion_paths: Some(SetOverride::unlocked([format!(r"C:\Marker\{marker}")])),
            ..Default::default()
        },
    ));
    let compiled = compile_defender(&input).expect("compile defender policy");
    let ps = compiled.to_policy_set(version);
    let schemas = BTreeMap::from([("defender".to_owned(), 1u16)]);
    validate_policy_set(&ps, Some(device_id), &schemas, ownrmm_proto::limits::POLICY_BYTES).expect("valid policy")
}

// ---------------------------------------------------------------------------------------------------------
// Test 1: Full real-server TLS 1.3 integration test (`P1.5`, `TM-1`, `TM-6`, `PR-29`..`PR-61`, `PR-110`..`PR-112`)
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p1_5_tm_1_real_server_identity_enrollment_handshake_jobs_revocation_and_reenrollment() {
    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("P15 Lab Tenant");
    let site = harness.create_site(&tenant.id, "Main Lab");
    let token_initial = harness.create_enrollment_token(&tenant.id, &site.id, 5);
    let parsed_initial_token = EnrollmentToken::parse(&token_initial.token).expect("valid enrollment token");

    let dir1 = TempDir::new("ownrmm-p15-agent1");
    let dir2 = TempDir::new("ownrmm-p15-agent2");

    let mut driver1 = RealFsSimDriver::new(dir1.path.clone(), "lab-agent-1");
    let mut driver2 = RealFsSimDriver::new(dir2.path.clone(), "lab-agent-2");
    driver1.inner.enrollment_token = Some(parsed_initial_token.clone());
    driver2.inner.enrollment_token = Some(parsed_initial_token);

    let mut cfg1 = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg1.poll_slice_ms = 20;
    let mut cfg2 = cfg1.clone();
    cfg2.poll_slice_ms = 20;

    let mut agent1 = AgentLoop::open(cfg1, &driver1).expect("open agent1");
    let mut agent2 = AgentLoop::open(cfg2, &driver2).expect("open agent2");
    let mut transport1 = harness.agent_transport();
    let mut transport2 = harness.agent_transport();

    // 1. First-run identity generation & enrollment against real `ownrmm-server` over TLS 1.3 (`TM-1`, `PR-29`).
    let did1 = match agent1.step(&mut driver1, &mut transport1) {
        LoopStep::Enrolled(id) => id,
        other => panic!(
            "expected Agent 1 Enrolled, got {other:?}\nagent1 log: {:?}\nserver logs:\n{}",
            driver1.inner.log.events(),
            harness.server_log_snapshot()
        ),
    };
    let did2 = match agent2.step(&mut driver2, &mut transport2) {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected Agent 2 Enrolled, got {other:?}"),
    };
    assert_ne!(did1, did2, "TM-1: two agents must receive distinct device_ids");

    let seed1 = driver1.keys.load_seed(KeySlot::Active).expect("load seed1").expect("seed1 present");
    let seed2 = driver2.keys.load_seed(KeySlot::Active).expect("load seed2").expect("seed2 present");
    assert_ne!(seed1, seed2, "TM-1: each agent must generate its own distinct Ed25519 private key");
    assert!(driver1.keys.load_seed(KeySlot::Pending).expect("pending1").is_none(), "PR-133: pending key erased");
    assert!(driver2.keys.load_seed(KeySlot::Pending).expect("pending2").is_none(), "PR-133: pending key erased");
    assert!(driver1.inner.enrollment_token.is_none(), "PR-133: enrollment token erased after enrollment");
    assert!(driver2.inner.enrollment_token.is_none(), "PR-133: enrollment token erased after enrollment");

    // Verify SimulatedFsKeyCustody Debug never prints key material.
    let debug_keys = format!("{:?}", driver1.keys);
    assert!(!debug_keys.contains(&hex_encode(&seed1)) && !debug_keys.contains(&b64_encode(&seed1)));

    // Cache a verified policy on Agent 1 so we prove PR-112 retains policy across revocation and MT-6 clears it
    // on re-enrollment as a new device_id.
    let policy1 = make_verified_policy_for(&did1, 1, "defender-baseline-v1");
    agent1.store_mut().save_policy(driver1.storage(), policy1.clone(), driver1.rng()).expect("save policy1");

    // Script Agent 1's simulated process runner for Job 1 (quick success) and Job 2 (long running, killed by 4403).
    driver1.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"agent1-real-server-ok\n".to_vec() }],
        exit: ProcessExit::Exited(0),
        exit_after_ms: Some(0),
    });
    driver1.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"long-running-before-revoke\n".to_vec() }],
        exit: ProcessExit::Exited(0),
        exit_after_ms: None, // stays running until killed by 4403 revocation!
    });

    // Script Agent 2's simulated process runner for a job run while Agent 1 is revoked.
    driver2.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"agent2-unaffected\n".to_vec() }],
        exit: ProcessExit::Exited(0),
        exit_after_ms: Some(0),
    });

    // 2. Open real TLS 1.3 authenticated channels for both agents (`PR-42`..`PR-61`).
    let shutdown2 = Arc::clone(&driver2.inner.shutdown_requested);
    let agent1_handle = thread::spawn(move || {
        let step = agent1.step(&mut driver1, &mut transport1);
        (agent1, driver1, transport1, step)
    });
    let agent2_handle = thread::spawn(move || {
        let step = agent2.step(&mut driver2, &mut transport2);
        (agent2, driver2, transport2, step)
    });

    // Wait until real `ownrmm-server` reports both devices connected.
    let wait_connected = |did: &Id| {
        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let info = harness.get_device(&tenant.id, did);
            if info.connected {
                return info;
            }
            assert!(Instant::now() < deadline, "device {did} did not become connected on ownrmm-server");
            thread::sleep(Duration::from_millis(25));
        }
    };
    let info1 = wait_connected(&did1);
    let info2 = wait_connected(&did2);
    assert_eq!(info1.hostname.as_deref(), Some("lab-agent-1"));
    assert_eq!(info2.hostname.as_deref(), Some("lab-agent-2"));
    assert_eq!(info1.last_protocol_version, Some(1));

    // 3. Dispatch real ad-hoc job to Agent 1 and verify full start-grant -> output -> result lifecycle.
    let created1 = harness.run_adhoc_job(&tenant.id, &did1, "Write-Output 'ok'");
    let job1_id = created1.jobs[0].id.clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    let finished1 = loop {
        let j = harness.get_job(&tenant.id, &job1_id);
        if j.summary.state == JobState::Finished {
            break j;
        }
        assert!(Instant::now() < deadline, "job1 did not finish; last state: {:?}", j.summary.state);
        thread::sleep(Duration::from_millis(25));
    };
    assert_eq!(finished1.summary.exit_code, Some(0));
    assert_eq!(finished1.summary.output_kept_bytes, 22);
    assert!(!finished1.summary.output_mismatch);

    // 4. Start a long-running job on Agent 1, wait until `running`, then REVOKE Agent 1 (`PR-110`..`PR-112`).
    let created_long = harness.run_adhoc_job(&tenant.id, &did1, "Start-Sleep 300");
    let long_job_id = created_long.jobs[0].id.clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let j = harness.get_job(&tenant.id, &long_job_id);
        if j.summary.state == JobState::Running {
            break;
        }
        assert!(Instant::now() < deadline, "long job did not enter running; state: {:?}", j.summary.state);
        thread::sleep(Duration::from_millis(25));
    }

    let revoked_info = harness.revoke_device(&tenant.id, &did1);
    assert!(revoked_info.revoked_ms.is_some(), "PR-110: device marked revoked");
    let revoked_long = harness.get_job(&tenant.id, &long_job_id);
    assert_eq!(revoked_long.summary.state, JobState::Revoked, "PR-156: running job marked revoked on server");

    // Agent 1's live TLS 1.3 session MUST end immediately with `4403`, killing its running process tree and
    // keeping its last verified policy (`PR-110`, `PR-112`).
    let (mut agent1, mut driver1, mut transport1, revoke_step) = agent1_handle.join().expect("agent1 thread");
    assert!(
        matches!(revoke_step, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(close::REVOKED), .. }),
        "expected immediate 4403 close on revocation, got {revoke_step:?}"
    );
    assert_eq!(driver1.inner.processes.spawn_count, 2, "only job1 and long_job ever launched");
    assert!(driver1.inner.processes.kill_all_count >= 1, "PR-112: running process tree killed on 4403");
    assert!(
        matches!(agent1.store().identity(), IdentityState::Enrolled { device_id, revoked: true, .. } if device_id == &did1),
        "agent1 must persist revoked=true identity"
    );
    let server_builtin_sha = ownrmm_policy::compile_defender(&ownrmm_policy::DefenderCompileInput::new(did1.clone()))
        .expect("compile server builtin policy for did1")
        .sha256;
    assert_eq!(
        agent1.store().policy().map(|p| p.sha256),
        Some(server_builtin_sha),
        "PR-112: last verified policy (delivered by real ownrmm-server) kept intact on revocation"
    );
    assert!(driver1.inner.log.events().iter().any(|e| matches!(e, LogEvent::DeviceRevoked)));

    // 5. Revoked credential CANNOT resume work (`P1.5` criterion 3, `PR-49`, `PR-111`, `PR-36`):
    //    (a) Reconnect attempt with revoked key is denied with `4403` by real `ownrmm-server`.
    let denied_reconnect = agent1.step(&mut driver1, &mut transport1);
    assert!(
        matches!(denied_reconnect, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(close::REVOKED), .. }),
        "PR-49/PR-111: revoked credential reconnect MUST end in 4403, got {denied_reconnect:?}"
    );
    assert_eq!(driver1.inner.processes.spawn_count, 2, "revoked agent cannot resume or launch work");

    //    (b) Attempting to re-enroll the SAME revoked key with a brand-new valid token is refused (`PR-36`, `PR-111`).
    let token_reenroll = harness.create_enrollment_token(&tenant.id, &site.id, 2);
    let parsed_reenroll_token = EnrollmentToken::parse(&token_reenroll.token).expect("valid re-enroll token");
    let revoked_key = SigningKey::from_seed(KeyFamily::Device, &seed1);
    let reuse_res = enroll(
        transport1.config(),
        &revoked_key,
        &parsed_reenroll_token,
        EnrollFacts {
            audience: AGENT_ORIGIN.to_owned(),
            hostname: "lab-agent-1".to_owned(),
            os_family: ownrmm_proto::encoding::OsFamily::Windows,
            arch: ownrmm_proto::encoding::Arch::X86_64,
            agent_version: Version::new(0, 1, 0),
            time_ms: SystemWallClock.unix_ms(),
        },
    )
    .expect("enroll HTTP request completes");
    assert_eq!(
        reuse_res,
        EnrollResult::Refused,
        "PR-36/PR-111: revoked key MUST be refused (403) even with valid token"
    );

    // Verify Agent 2 (unrevoked) is completely unaffected and completes a real job right now.
    let created2 = harness.run_adhoc_job(&tenant.id, &did2, "Write-Output 'agent2'");
    let job2_id = created2.jobs[0].id.clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let j = harness.get_job(&tenant.id, &job2_id);
        if j.summary.state == JobState::Finished {
            assert_eq!(j.summary.exit_code, Some(0));
            assert_eq!(j.summary.output_kept_bytes, 18);
            break;
        }
        assert!(Instant::now() < deadline, "agent2 job did not finish; state: {:?}", j.summary.state);
        thread::sleep(Duration::from_millis(25));
    }

    // 6. Re-enrollment after revocation with a new token generates a BRAND-NEW key pair & new device_id (`PR-41`).
    driver1.inner.enrollment_token = Some(parsed_reenroll_token);
    let did1_new = match agent1.step(&mut driver1, &mut transport1) {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected re-enrollment Enrolled, got {other:?}"),
    };
    assert_ne!(did1_new, did1, "PR-41: re-enrollment creates a new device record");
    let seed1_new = driver1.keys.load_seed(KeySlot::Active).expect("load seed1_new").expect("new seed present");
    assert_ne!(seed1_new, seed1, "PR-41: re-enrollment MUST generate a fresh Ed25519 key pair");
    assert!(driver1.inner.enrollment_token.is_none(), "PR-133: replacement token erased after re-enrollment");
    assert!(agent1.store().policy().is_none(), "MT-6: prior-device policy cache cleared on new device_id");

    // Confirm persistence across a simulated restart (re-opening AgentLoop from `dir1` on disk loads `did1_new`!).
    let mut cfg1_reopen = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg1_reopen.poll_slice_ms = 20;
    let mut agent1_reopened = AgentLoop::open(cfg1_reopen, &driver1).expect("reopen agent1 from disk");
    assert_eq!(agent1_reopened.store().identity().device_id(), Some(&did1_new));
    assert!(agent1_reopened.store().identity().is_active_enrolled());

    driver1.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"reenrolled-ok\n".to_vec() }],
        exit: ProcessExit::Exited(0),
        exit_after_ms: Some(0),
    });
    let shutdown1_new = Arc::clone(&driver1.inner.shutdown_requested);
    let agent1_new_handle = thread::spawn(move || {
        let step = agent1_reopened.step(&mut driver1, &mut transport1);
        (agent1_reopened, driver1, step)
    });

    let info1_new = wait_connected(&did1_new);
    assert!(info1_new.revoked_ms.is_none());
    let old_still_revoked = harness.get_device(&tenant.id, &did1);
    assert!(old_still_revoked.revoked_ms.is_some(), "PR-41: revoked record stays for audit trail");

    // Run a job on the newly re-enrolled device to prove full recovery.
    let created3 = harness.run_adhoc_job(&tenant.id, &did1_new, "Write-Output 'reenrolled'");
    let job3_id = created3.jobs[0].id.clone();
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let j = harness.get_job(&tenant.id, &job3_id);
        if j.summary.state == JobState::Finished {
            assert_eq!(j.summary.exit_code, Some(0));
            assert_eq!(j.summary.output_kept_bytes, 14);
            break;
        }
        assert!(Instant::now() < deadline, "job3 on re-enrolled device did not finish; state: {:?}", j.summary.state);
        thread::sleep(Duration::from_millis(25));
    }

    // Shut down both live agents cleanly.
    shutdown1_new.store(true, Ordering::SeqCst);
    shutdown2.store(true, Ordering::SeqCst);
    let (_, _, step1_end) = agent1_new_handle.join().expect("agent1_new thread");
    let (_, _, _, step2_end) = agent2_handle.join().expect("agent2 thread");
    assert_eq!(step1_end, LoopStep::Shutdown);
    assert_eq!(step2_end, LoopStep::Shutdown);

    // 7. TM-1 / PR-8 / PR-29 / TM-34 secret sweep: NO private key seed (raw, base64url, or hex) may appear
    //    in any captured wire byte, server stderr log, or tenant/platform audit chain!
    let captured_wire: Vec<u8> = harness.proxy.captured_bytes().into_iter().flatten().collect();
    assert!(!captured_wire.is_empty(), "TLS proxy must have captured agent wire traffic");
    let server_logs = harness.server_log_snapshot();
    let tenant_audit = harness.get_audit_raw(&format!("/api/v1/tenants/{}/audit", tenant.id));
    let platform_audit = harness.get_audit_raw("/api/v1/audit");

    for (label, seed) in [("agent1_initial", seed1), ("agent2", seed2), ("agent1_reenrolled", seed1_new)] {
        let seed_b64 = b64_encode(&seed);
        let seed_hex = hex_encode(&seed);
        for (where_name, haystack) in [
            ("captured_wire", captured_wire.as_slice()),
            ("server_logs", server_logs.as_bytes()),
            ("tenant_audit", tenant_audit.as_slice()),
            ("platform_audit", platform_audit.as_slice()),
        ] {
            assert!(
                !contains_subslice(haystack, &seed),
                "TM-1 VIOLATION: raw private key {label} appeared in {where_name}"
            );
            assert!(
                !contains_subslice(haystack, seed_b64.as_bytes()),
                "TM-1 VIOLATION: base64url private key {label} appeared in {where_name}"
            );
            assert!(
                !contains_subslice(haystack, seed_hex.as_bytes()),
                "TM-1 VIOLATION: hex private key {label} appeared in {where_name}"
            );
        }
    }
    // Enrollment tokens must never appear in server logs or audit chains (PR-8, TM-34).
    for token_str in [&token_initial.token, &token_reenroll.token] {
        assert!(!server_logs.contains(token_str), "PR-8: enrollment token leaked to server logs");
        assert!(
            !contains_subslice(&tenant_audit, token_str.as_bytes()),
            "TM-34: enrollment token leaked to tenant audit"
        );
        assert!(
            !contains_subslice(&platform_audit, token_str.as_bytes()),
            "TM-34: enrollment token leaked to platform audit"
        );
    }
}

/// PR-49, PR-110, PR-112 (`P1.11`): a revoked agent whose `4403` is lost on the way keeps its script running only
/// until its next handshake. The proxy drops the server's close frame and cuts the connection, so the agent sees
/// a network error. Its first wait is at most 30 seconds (PR-104), and the handshake after it answers `4403`.
#[test]
fn p1_11_pr_112_a_lost_4403_ends_the_running_script_at_the_next_handshake() {
    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P111 Lab Tenant");
    let site = harness.create_site(&tenant.id, "Main Lab");
    let token = harness.create_enrollment_token(&tenant.id, &site.id, 1);
    let dir = TempDir::new("ownrmm-p111-agent");
    let mut driver = RealFsSimDriver::new(dir.path.clone(), "lab-agent-1");
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&token.token).expect("token"));
    driver.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"still running\n".to_vec() }],
        exit: ProcessExit::Exited(0),
        exit_after_ms: None,
    });
    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    let mut transport = harness.agent_transport();
    let LoopStep::Enrolled(device_id) = agent.step(&mut driver, &mut transport) else {
        panic!("agent did not enroll");
    };

    let session = thread::spawn(move || {
        let step = agent.step(&mut driver, &mut transport);
        (agent, driver, transport, step)
    });
    let until = |what: &str, done: &dyn Fn() -> bool| {
        let deadline = Instant::now() + Duration::from_secs(10);
        while !done() {
            assert!(Instant::now() < deadline, "{what} did not happen in time");
            thread::sleep(Duration::from_millis(25));
        }
    };
    until("the agent's connection", &|| harness.get_device(&tenant.id, &device_id).connected);
    let job_id = harness.run_adhoc_job(&tenant.id, &device_id, "Start-Sleep 300").jobs[0].id.clone();
    until("the script's start", &|| harness.get_job(&tenant.id, &job_id).summary.state == JobState::Running);

    // `4403` and its reason, as the server writes them.
    harness.proxy.arm_drop_server_frame_once(vec![b"\x11\x33revoked".to_vec()]);
    assert!(harness.revoke_device(&tenant.id, &device_id).revoked_ms.is_some());

    let (mut agent, mut driver, mut transport, lost) = session.join().expect("agent thread");
    assert!(harness.proxy.did_drop_server_frame(), "the close frame was the frame that was lost");
    let LoopStep::SessionEnded { ending: ConnectionEnding::NetworkError, wait_ms } = lost else {
        panic!("without the close frame the agent sees a network error, got {lost:?}");
    };
    assert!(wait_ms <= crate::retry::FIRST_WAIT_MAX_MS, "PR-104: the next handshake comes within 30 s: {wait_ms}");
    assert_eq!(driver.inner.processes.kill_all_count, 0, "PR-108: a network error stops no script");
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: false, .. }));

    let told = agent.step(&mut driver, &mut transport);
    assert!(
        matches!(told, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(close::REVOKED), .. }),
        "PR-49: the next handshake says it, got {told:?}"
    );
    assert_eq!(driver.inner.processes.kill_all_count, 1, "PR-112: the script's process tree is ended");
    assert_eq!(driver.inner.processes.spawn_count, 1, "nothing else ever ran");
    assert!(matches!(agent.store().identity(), IdentityState::Enrolled { revoked: true, .. }));
}

// ---------------------------------------------------------------------------------------------------------
// Test 2: Offline proof of `Q-55` local identity reset and `TM-52` 6-month resume / stale schema / corrupt cache
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p1_5_q_55_local_reset_and_tm_52_six_month_resume_with_changed_zone_stale_schema_and_corrupt_cache() {
    // Part A: Q-55 / PR-133 — a device the server forgot (`4401`) NEVER enrolls on a new token alone,
    // and recovers ONLY via deliberate `local_reset_identity`.
    {
        let mut driver = SimulatedDriver::new(5055);
        let orig_id = Id::from_bytes([0xaa; 16]);
        let orig_seed = [0x19u8; 32];
        let orig_key = SigningKey::from_seed(KeyFamily::Device, &orig_seed);
        driver.keys.store_seed(KeySlot::Active, &orig_seed).expect("store active key");
        let (mut store, _) = crate::store::AgentStore::open(
            &driver.storage,
            &driver.policy_schemas,
            crate::store::SpoolLimits::DEFAULT,
            &*driver.rng,
        )
        .expect("open store");
        store
            .save_identity(
                &driver.storage,
                IdentityState::Enrolled {
                    device_id: orig_id.clone(),
                    public_key: orig_key.public_key().to_bytes(),
                    revoked: false,
                    pending_reenroll: None,
                },
                &*driver.rng,
            )
            .expect("save identity");
        let pol = make_verified_policy_for(&orig_id, 1, "pre-reset");
        store.save_policy(&driver.storage, pol, &*driver.rng).expect("save policy");

        let cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));

        // Give the enrolled agent a new enrollment token while the server returns 4401 (restored DB forgot it).
        let fresh_token =
            EnrollmentToken::parse(&format!("ownrmm-enroll-v1.{}", b64_encode(&[0x77; 32]))).expect("tok");
        driver.enrollment_token = Some(fresh_token);
        transport.push_handshake_error(crate::transport::TransportError::ChannelClosed {
            code: Some(close::NOT_AUTHENTICATED),
        });

        let step = agent.step(&mut driver, &mut transport);
        assert!(matches!(
            step,
            LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(close::NOT_AUTHENTICATED), .. }
        ));
        assert_eq!(
            transport.enroll_attempts.len(),
            0,
            "Q-55/PR-133: token alone MUST NOT re-enroll an unrevoked device"
        );
        assert_eq!(agent.store().identity().device_id(), Some(&orig_id));

        // Now administrator runs deliberate local identity reset (`Q-55`).
        agent.local_reset_identity(&mut driver).expect("local reset");
        assert_eq!(agent.store().identity(), &IdentityState::Unenrolled);
        assert!(driver.keys.load_seed(KeySlot::Active).expect("active").is_none());
        assert!(driver.keys.load_seed(KeySlot::Pending).expect("pending").is_none());
        assert!(agent.store().policy().is_none());
        assert!(driver.log.events().iter().any(|e| matches!(e, LogEvent::IdentityReset)));

        // Next step enrolls cleanly with a brand-new key pair and new device_id!
        let replacement_id = Id::from_bytes([0xbb; 16]);
        transport.push_enroll(Ok(EnrollResult::Enrolled(ownrmm_proto::enroll::EnrollResponse {
            device_id: replacement_id.clone(),
            server_time_ms: 1_765_000_000_000,
        })));
        let enrolled_step = agent.step(&mut driver, &mut transport);
        assert_eq!(enrolled_step, LoopStep::Enrolled(replacement_id.clone()));
        let new_seed = driver.keys.load_seed(KeySlot::Active).expect("new active").expect("present");
        assert_ne!(new_seed, orig_seed, "Q-55: local reset generates a brand-new Ed25519 key pair");
        assert!(driver.storage.read_file(IDENTITY_CACHE_PATH, 8192).is_ok());
    }

    // Part B: TM-52 — 6-month (180-day) suspend/resume with changed timezone, corrupt policy cache,
    // stale/unsupported schema, and backward server time blocking jobs until a fresh `welcome`.
    {
        let mut driver = SimulatedDriver::new(5052);
        let dev = Id::from_bytes([0xcc; 16]);
        let seed = [0x22u8; 32];
        let key = SigningKey::from_seed(KeyFamily::Device, &seed);
        driver.keys.store_seed(KeySlot::Active, &seed).expect("store key");
        let (mut store, _) = crate::store::AgentStore::open(
            &driver.storage,
            &driver.policy_schemas,
            crate::store::SpoolLimits::DEFAULT,
            &*driver.rng,
        )
        .expect("open store");
        store
            .save_identity(
                &driver.storage,
                IdentityState::Enrolled {
                    device_id: dev.clone(),
                    public_key: key.public_key().to_bytes(),
                    revoked: false,
                    pending_reenroll: None,
                },
                &*driver.rng,
            )
            .expect("save id");

        // Corrupt `policy.cache` on disk before boot after 6-month dormancy -> rejected, never enforced!
        driver.storage.overwrite_raw(
            POLICY_CACHE_PATH,
            b"{\"v\":1,\"kind\":\"policy\",\"payload\":\"AAAA\",\"tag\":\"0000000000000000000000000000000000000000000000000000000000000000\"}".to_vec(),
        );
        let cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
        let mut agent = AgentLoop::open(cfg, &driver).expect("open");
        assert!(agent.store().policy().is_none(), "TM-52: corrupt policy cache MUST NOT load");
        assert_eq!(agent.enforced_count(), 0, "TM-52: corrupt policy cache MUST NOT be enforced");

        // Simulate 6 months (180 days) passing + timezone change (UTC -> Asia/Tokyo +9h) + uncertain resume.
        let six_months_ms: u64 = 180 * 24 * 60 * 60 * 1_000;
        driver.clock.set_counts_sleep(false);
        driver.clock.advance_both_ms(six_months_ms);
        driver.timezone = Timezone { iana: Some("Asia/Tokyo".to_owned()), utc_offset_s: 32_400 };
        driver.resume_pending.store(true, Ordering::SeqCst);

        // Offer a stale/unsupported schema (`defender: 99.0`), followed by a backward server time `heartbeat.ack`,
        // followed by a job offer that MUST NOT start while the clock is unanchored!
        let base_ms: u64 = 1_780_000_000_000;
        let bad_schema_doc = format!(
            "{{\"device_id\":\"{dev}\",\"families\":{{\"defender\":{{\"schema_version\":\"99.0\",\"settings\":{{}}}}}},\"format_version\":1,\"sources\":[{{\"family\":\"defender\",\"level\":\"builtin\",\"policy_version\":1}}]}}"
        )
        .into_bytes();
        let bad_policy = PolicySet {
            version: 2,
            sha256: Sha256Hex::of(&bad_schema_doc),
            document: Bytes(bad_schema_doc),
            statement: None,
        };
        let offer = FullOffer {
            job_id: Id::from_bytes([0xcd; 16]),
            created_ms: base_ms - 1_000,
            expires_ms: base_ms + 600_000,
            timeout_s: 30,
            output_cap_bytes: 65_536,
            script: Script::new(Interpreter::Powershell, "Write-Output 'must-not-run'".to_owned()),
        };

        let mut transport = SimulatedTransport::new(Arc::clone(&driver.clock));
        let welcome = Welcome {
            session_id: Id::from_bytes([0xce; 16]),
            server_time_ms: base_ms,
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: vec![ownrmm_proto::job::START_GRANT_FEATURE.to_owned()],
        };
        let transcript = transport.push_session(
            welcome,
            vec![
                ScriptedRecv::Text(
                    Framed { seq: 1, re: None, frame: ServerFrame::PolicySet(bad_policy) }
                        .encode(&EffectiveLimits::BUILT_IN)
                        .expect("encode bad policy"),
                ),
                ScriptedRecv::Text(
                    Framed {
                        seq: 2,
                        re: Some(2),
                        frame: ServerFrame::HeartbeatAck(HeartbeatAck { server_time_ms: base_ms - 180_000 }),
                    }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("encode backward heartbeat"),
                ),
                ScriptedRecv::Text(
                    Framed {
                        seq: 3,
                        re: None,
                        frame: ServerFrame::JobOffer(ownrmm_proto::job::JobOffer::Full(Box::new(offer))),
                    }
                    .encode(&EffectiveLimits::BUILT_IN)
                    .expect("encode offer"),
                ),
            ],
        );

        let step = agent.step(&mut driver, &mut transport);
        assert!(matches!(step, LoopStep::SessionEnded { ending: ConnectionEnding::ClockBackwardJump, .. }));
        assert_eq!(driver.processes.spawn_count, 0, "TM-52: backward server time must prevent any job start");
        assert!(agent.store().policy().is_none(), "TM-52: unsupported schema policy must be refused");
        assert!(
            driver
                .log
                .events()
                .iter()
                .any(|e| matches!(e, LogEvent::PolicyRefused { reason: PolicyRefusal::UnsupportedSchema, .. })),
            "TM-52: stale/unsupported schema refused with UnsupportedSchema"
        );
        // Verify changed timezone was reported in `hello`.
        let sent_frames: Vec<_> = transcript
            .sent_frames()
            .iter()
            .map(|raw| {
                ownrmm_proto::channel::decode_agent_frame(raw, &EffectiveLimits::BUILT_IN).expect("decode agent frame")
            })
            .collect();
        let saw_tokyo_hello = sent_frames.iter().any(|f| {
            matches!(
                &f.frame,
                ownrmm_proto::channel::AgentFrame::Hello(h)
                    if h.timezone.iana.as_deref() == Some("Asia/Tokyo") && h.timezone.utc_offset_s == 32_400
            )
        });
        assert!(saw_tokyo_hello, "TM-52: changed timezone must be reported in hello after 6-month resume");
    }
}

// ---------------------------------------------------------------------------------------------------------
// Test 3 (opt-in): Release `ownrmm-agent simulated` idle CPU and peak memory baseline (`P1.5`, `TM-41`)
// ---------------------------------------------------------------------------------------------------------

#[test]
#[ignore = "opt-in idle resource baseline measurement; set OWNRMM_MEASURE_AGENT_IDLE=1 and build release ownrmm-agent with --features dev-ca"]
fn p1_5_tm_41_measure_simulated_agent_idle_baseline() {
    assert_eq!(
        env::var("OWNRMM_MEASURE_AGENT_IDLE").ok().as_deref(),
        Some("1"),
        "set OWNRMM_MEASURE_AGENT_IDLE=1 to run the idle resource baseline measurement"
    );
    let harness = RealServerHarness::start().expect("OWNRMM_TEST_DATABASE_URL required for idle baseline");
    let duration_s: u64 = env::var("OWNRMM_IDLE_DURATION_S").ok().and_then(|s| s.parse().ok()).unwrap_or(120);

    let agent_bin = env::var("OWNRMM_AGENT_BIN").map(PathBuf::from).unwrap_or_else(|_| {
        let exe = env::current_exe().expect("current_exe");
        let target_dir = exe.parent().expect("deps").parent().expect("debug").parent().expect("target");
        target_dir.join("release").join("ownrmm-agent")
    });
    assert!(
        agent_bin.is_file(),
        "release ownrmm-agent binary not found at {}; build with `cargo build --release --locked -p ownrmm-agent --features dev-ca`",
        agent_bin.display()
    );
    let bin_size_bytes = fs::metadata(&agent_bin).expect("agent binary metadata").len();

    let tenant = harness.create_tenant("P15 Idle Baseline");
    let site = harness.create_site(&tenant.id, "Baseline Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);

    let work_dir = TempDir::new("ownrmm-p15-idle");
    let ca_path = work_dir.path.join("dev-ca.der");
    let state_dir = work_dir.path.join("state");
    fs::write(&ca_path, harness.ca.cert_der.as_ref()).expect("write dev CA");

    let proxy_port = harness.proxy.addr.port().to_string();
    let connect_arg = harness.proxy.addr.to_string();
    let pin_arg = harness.server_pin.to_string();
    let dur_arg = duration_s.to_string();

    let use_usr_bin_time = Path::new("/usr/bin/time").is_file();
    let mut cmd = if use_usr_bin_time {
        let mut c = Command::new("/usr/bin/time");
        c.args(["-l", agent_bin.to_str().expect("utf8 path")]);
        c
    } else {
        Command::new(&agent_bin)
    };
    cmd.args([
        "simulated",
        "--origin",
        AGENT_ORIGIN,
        "--port",
        &proxy_port,
        "--connect",
        &connect_arg,
        "--dev-ca",
        ca_path.to_str().expect("utf8 ca path"),
        "--pin",
        &pin_arg,
        "--state-dir",
        state_dir.to_str().expect("utf8 state dir"),
        "--duration-s",
        &dur_arg,
    ])
    .env("OWNRMM_ENROLL_TOKEN", &tok.token)
    .stdout(Stdio::piped())
    .stderr(Stdio::piped());

    let started = Instant::now();
    let mut child = cmd.spawn().expect("spawn release ownrmm-agent");

    // Sample child RSS and CPU% once per second via `ps` while connected and idle.
    let mut rss_kib_samples: Vec<u64> = Vec::new();
    let mut pcpu_samples: Vec<f64> = Vec::new();
    let mut enrolled_device_id: Option<Id> = None;

    loop {
        if child.try_wait().expect("try_wait").is_some() {
            break;
        }
        // Poll server to confirm the release binary enrolled & connected.
        if enrolled_device_id.is_none() {
            let resp = operator_request(
                harness.operator_addr,
                "GET",
                &format!("/api/v1/tenants/{}/devices", tenant.id),
                Some(&harness.session_cookie),
                None,
            );
            if resp.status == 200
                && let Ok(Value::Object(map)) = json::parse(&resp.body, 65_536)
                && let Some(Value::Array(items)) = map.get("items")
                && let Some(Value::Object(first)) = items.first()
                && let Some(Value::Str(id_s)) = first.get("id")
                && let Ok(id) = Id::parse(id_s)
            {
                let dev = harness.get_device(&tenant.id, &id);
                if dev.connected {
                    enrolled_device_id = Some(id);
                }
            }
        }
        // Sample `ownrmm-agent` process directly via `pgrep`/`ps` matching our unique state_dir.
        if let Ok(ps_out) = Command::new("ps").args(["-axo", "pid=,rss=,pcpu=,args="]).output()
            && ps_out.status.success()
        {
            let text = String::from_utf8_lossy(&ps_out.stdout);
            let needle = state_dir.to_string_lossy();
            for line in text.lines() {
                if line.contains(needle.as_ref()) && !line.contains("/usr/bin/time") {
                    let parts: Vec<&str> = line.split_whitespace().collect();
                    if parts.len() >= 3
                        && let (Ok(rss), Ok(cpu)) = (parts[1].parse::<u64>(), parts[2].parse::<f64>())
                    {
                        rss_kib_samples.push(rss);
                        pcpu_samples.push(cpu);
                    }
                }
            }
        }
        thread::sleep(Duration::from_secs(1));
    }

    let wall_elapsed = started.elapsed();
    let output = child.wait_with_output().expect("wait_with_output");
    let stderr_text = String::from_utf8_lossy(&output.stderr);
    assert!(output.status.success(), "release ownrmm-agent exited non-zero:\n{stderr_text}");

    let did = enrolled_device_id.expect("release ownrmm-agent must have enrolled and connected to ownrmm-server");
    let final_dev = harness.get_device(&tenant.id, &did);
    assert!(final_dev.last_seen_ms.is_some(), "server must record presence/heartbeats from release agent");

    // Verify private key persisted into state_dir and never crossed the wire (`TM-1`).
    let storage = Arc::new(FsStorage::new(state_dir));
    let custody = SimulatedFsKeyCustody::new(storage as Arc<dyn Storage>, Arc::new(OsRandom));
    let seed = custody.load_seed(KeySlot::Active).expect("load seed").expect("active seed persisted");
    let captured_wire: Vec<u8> = harness.proxy.captured_bytes().into_iter().flatten().collect();
    assert!(!contains_subslice(&captured_wire, &seed));
    assert!(!contains_subslice(&captured_wire, b64_encode(&seed).as_bytes()));
    assert!(!contains_subslice(&captured_wire, hex_encode(&seed).as_bytes()));

    let peak_sampled_rss_kib = rss_kib_samples.iter().copied().max().unwrap_or(0);
    let median_rss_kib = if rss_kib_samples.is_empty() {
        0
    } else {
        let mut sorted = rss_kib_samples.clone();
        sorted.sort_unstable();
        sorted[sorted.len() / 2]
    };
    let max_pcpu = pcpu_samples.iter().copied().fold(0.0_f64, f64::max);

    eprintln!("=== P1.5 IDLE BASELINE SUMMARY ===");
    eprintln!("binary: {} ({} bytes)", agent_bin.display(), bin_size_bytes);
    eprintln!("device_id: {did}");
    eprintln!("wall_elapsed_s: {:.2}", wall_elapsed.as_secs_f64());
    eprintln!(
        "ps_samples: {}, median_rss_kib: {}, peak_sampled_rss_kib: {}, max_sampled_pcpu: {:.2}%",
        rss_kib_samples.len(),
        median_rss_kib,
        peak_sampled_rss_kib,
        max_pcpu
    );
    eprintln!("agent stderr + /usr/bin/time -l:\n{stderr_text}");
}

// ---------------------------------------------------------------------------------------------------------
// Test 4 (`P1.6f`): Real `ownrmm-server` + PostgreSQL 18 inventory delivery, unchanged suppression,
// 24h daily refresh, and lost-receipt + offline double-change coalescing verified against console API
// ---------------------------------------------------------------------------------------------------------

#[test]
fn p1_6f_real_server_inventory_delivery_unchanged_daily_refresh_and_lost_ack_offline_double_change() {
    use ownrmm_proto::inventory::{
        AccountSource, AccountsInventory, InventorySection, InventorySectionData, LastSignedInRecord, LocalAdmin,
        ObservationStatus, Observed, PrincipalType, SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope,
        SoftwareSource, UnloadedProfilesSummary, section_hash,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("P16f Inventory Delivery");
    let site = harness.create_site(&tenant.id, "Lab Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);
    let state_dir = TempDir::new("ownrmm-p16f-real");

    let make_sw = |tag: &str, count: usize| -> SoftwareInventory {
        let mut packages = Vec::with_capacity(count);
        for i in 0..count {
            packages.push(SoftwarePackage {
                name: format!("OwnRMM P16f Package {tag} #{i:04}"),
                version: format!("4.{i}.0-{tag}"),
                publisher: Some("OwnRMM Verification Publisher".to_owned()),
                install_date_ms: Some(1_735_689_600_000),
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::RegistryUninstall,
                account_name: None,
                account_sid: None,
            });
        }
        let mut data = InventorySectionData::Software(Box::new(SoftwareInventory {
            packages: Observed::ok(packages),
            unloaded_profiles: UnloadedProfilesSummary {
                status: ObservationStatus::Ok,
                scanned_count: 1,
                failed_count: 0,
                detail: None,
            },
        }));
        data.canonicalize();
        match data {
            InventorySectionData::Software(sw) => *sw,
            _ => unreachable!(),
        }
    };

    let make_acc = |extra_admin: Option<&str>| -> AccountsInventory {
        let mut admins = vec![LocalAdmin {
            name: "Administrator".to_owned(),
            sid: Some("S-1-5-21-0-0-0-500".to_owned()),
            principal_type: PrincipalType::LocalUser,
            enabled: Some(true),
            source: AccountSource::LocalSam,
        }];
        if let Some(name) = extra_admin {
            admins.push(LocalAdmin {
                name: name.to_owned(),
                sid: Some("S-1-5-21-0-0-0-1009".to_owned()),
                principal_type: PrincipalType::LocalUser,
                enabled: Some(true),
                source: AccountSource::LocalSam,
            });
        }
        let mut data = InventorySectionData::Accounts(Box::new(AccountsInventory {
            local_administrators: Observed::ok(admins),
            signed_in_users: Observed::ok(Vec::new()),
            last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
        }));
        data.canonicalize();
        match data {
            InventorySectionData::Accounts(acc) => *acc,
            _ => unreachable!(),
        }
    };

    // Multi-chunk `software` (> 64 KiB -> 3 chunks) so real-server delivery exercises multi-chunk reassembly
    // and chunk-0 short-circuit on unchanged 24h refresh.
    let sw_v1 = make_sw("v1", 340);
    let sw_v1_data = InventorySectionData::Software(Box::new(sw_v1.clone()));
    let sw_v1_bytes = sw_v1_data.canonical_bytes().expect("v1 canonical");
    assert!(sw_v1_bytes.len() > 65_536, "v1 software must span >= 3 chunks");
    let sw_v1_sha = section_hash(InventorySection::Software, &sw_v1_bytes);

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 50;
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.inventory_full_refresh_interval_ms = crate::inventory::DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS;

    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "p16f-agent");
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("valid enrollment token"));
    driver.inner.set_inventory_section(sw_v1_data);
    let mut transport = harness.agent_transport();
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open real agent");

    // 1. Enroll against real `ownrmm-server`.
    let device_id = match agent.step(&mut driver, &mut transport) {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected Enrolled, got {other:?}"),
    };

    // 2. Run connected session in background thread -> verify ALL 7 sections arrive in full after enrollment!
    let shared_inv = Arc::clone(&driver.inner.inventory);
    let shared_log = driver.inner.log.clone();
    let (mut agent, mut driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            agent.run(&mut driver, &mut bg_transport);
            (agent, driver)
        });

        let deadline = Instant::now() + Duration::from_secs(20);
        let initial_inv = loop {
            let inv = harness.get_device_inventory(&tenant.id, &device_id);
            let delivered = shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: false, .. }))
                .count();
            if delivered == 7
                && inv.hardware.is_some()
                && inv.os.is_some()
                && inv.network.is_some()
                && inv.software.is_some()
                && inv.services.is_some()
                && inv.accounts.is_some()
                && inv.readiness.is_some()
            {
                break inv;
            }
            assert!(Instant::now() < deadline, "timed out waiting for all 7 initial inventory sections");
            thread::sleep(Duration::from_millis(40));
        };
        assert_eq!(initial_inv.software.as_ref().expect("sw").generation, 1);
        assert_eq!(initial_inv.software.as_ref().expect("sw").section_sha256, sw_v1_sha);
        assert_eq!(initial_inv.software.as_ref().expect("sw").data, sw_v1);
        for sec in InventorySection::ALL {
            let hist = harness.get_device_inventory_history(&tenant.id, &device_id, sec.as_str());
            assert_eq!(hist.items.len(), 1, "initial section {sec:?} must have exactly 1 history row");
        }
        let search_v1 = harness.search_software(&tenant.id, "name=v1+%230000");
        assert_eq!(search_v1.items.len(), 1, "indexed software search must find v1 package");

        stop_flag.store(true, Ordering::SeqCst);
        let (agent, driver) = bg.join().expect("join session 1");
        driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (agent, driver)
    };

    // 3. Routine unchanged collection + 24-hour daily full refresh against real `ownrmm-server`:
    //    verify unchanged sections write ZERO new history rows!
    assert!(agent.collect_inventory_now(&mut driver, false));
    assert_eq!(agent.store().inventory().pending_count(), 0, "routine unchanged collection must queue 0 sections");

    let initial_received_at = harness.get_device_inventory(&tenant.id, &device_id).software.expect("sw").received_at_ms;
    driver.mono.fast_forward_ms(crate::inventory::DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS);
    let (mut agent, mut driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            agent.run(&mut driver, &mut bg_transport);
            (agent, driver)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let unchanged_count = shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count();
            if unchanged_count == 7 {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for all 7 daily unchanged refreshes");
            thread::sleep(Duration::from_millis(40));
        }
        stop_flag.store(true, Ordering::SeqCst);
        let (agent, driver) = bg.join().expect("join daily refresh session");
        driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (agent, driver)
    };
    assert_eq!(
        agent.store().inventory().pending_count(),
        0,
        "daily 24h full refresh must complete and acknowledge all 7 sections"
    );
    for sec in InventorySection::ALL {
        let hist = harness.get_device_inventory_history(&tenant.id, &device_id, sec.as_str());
        assert_eq!(hist.items.len(), 1, "daily unchanged refresh must write 0 new history rows for {sec:?}");
    }
    assert_eq!(
        harness.get_device_inventory(&tenant.id, &device_id).software.expect("sw").received_at_ms,
        initial_received_at,
        "exact-duplicate unchanged daily refresh must write nothing to device_inventory_current"
    );

    // 4. REQUIRED CRITERION 2 (`P1.6f`):
    //    Lose the server's `inventory.ack` receipt for `software`, then mutate `software` TWICE while offline,
    //    reconnect to the real `ownrmm-server`, compare the newest complete report with what the console API
    //    returns, and verify the history holds NO duplicate entry!
    let sw_v2 = make_sw("v2-ack-lost", 342);
    shared_inv
        .lock()
        .expect("lock")
        .insert(InventorySection::Software, InventorySectionData::Software(Box::new(sw_v2.clone())));
    assert!(agent.collect_inventory_now(&mut driver, false));
    assert_eq!(agent.store().inventory().section(InventorySection::Software).expect("sw").generation, 2);

    // Arm the real TLS 1.3 proxy to drop `ownrmm-server`'s `inventory.ack` (`status: accepted`) for `software`
    // AFTER PostgreSQL 18 commits gen 2, and sever the connection!
    harness.proxy.arm_drop_server_frame_once(vec![
        b"\"t\":\"inventory.ack\"".to_vec(),
        b"\"section\":\"software\"".to_vec(),
        b"\"status\":\"accepted\"".to_vec(),
    ]);

    let (mut agent, mut driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            let _ = agent.step(&mut driver, &mut bg_transport);
            (agent, driver)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !harness.proxy.did_drop_server_frame() {
            assert!(Instant::now() < deadline, "timed out waiting for proxy to drop software gen-2 inventory.ack");
            thread::sleep(Duration::from_millis(25));
        }
        stop_flag.store(true, Ordering::SeqCst);
        let (agent, driver) = bg.join().expect("join lost-ack session");
        driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (agent, driver)
    };

    // Confirm real `ownrmm-server` committed gen 2 (`v2-ack-lost`) to PostgreSQL 18 while the agent NEVER
    // received its `inventory.ack` receipt!
    let inv_after_drop = harness.get_device_inventory(&tenant.id, &device_id);
    assert_eq!(inv_after_drop.software.as_ref().expect("sw").generation, 2);
    assert_eq!(inv_after_drop.software.as_ref().expect("sw").data, sw_v2);
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "software").items.len(), 2);
    assert_eq!(
        agent.store().inventory().section(InventorySection::Software).expect("sw").acked_generation,
        Some(1),
        "agent must still have acked_generation == Some(1) after lost receipt"
    );

    // Mutate `software` TWICE while the agent is offline (`v3-offline-1` -> `v4-offline-2`), persisting to
    // real `FsStorage` and restarting a fresh `AgentLoop` from disk before reconnecting!
    let sw_v3 = make_sw("v3-offline-1", 344);
    driver.inner.set_inventory_section(InventorySectionData::Software(Box::new(sw_v3)));
    assert!(agent.collect_inventory_now(&mut driver, false));
    assert_eq!(agent.store().inventory().section(InventorySection::Software).expect("sw").generation, 3);

    let sw_v4 = make_sw("v4-offline-2", 346);
    let sw_v4_data = InventorySectionData::Software(Box::new(sw_v4.clone()));
    let sw_v4_bytes = sw_v4_data.canonical_bytes().expect("v4 canonical");
    let sw_v4_sha = section_hash(InventorySection::Software, &sw_v4_bytes);
    driver.inner.set_inventory_section(sw_v4_data);
    assert!(agent.collect_inventory_now(&mut driver, false));
    assert_eq!(agent.store().inventory().section(InventorySection::Software).expect("sw").generation, 4);

    // Reopen a brand-new `AgentLoop` from the persisted `FsStorage` directory and reconnect to real `ownrmm-server`!
    let mut reconnected = AgentLoop::open(cfg.clone(), &driver).expect("reopen agent from FsStorage");
    assert_eq!(reconnected.store().inventory().section(InventorySection::Software).expect("sw").generation, 4);
    assert_eq!(
        reconnected.store().inventory().section(InventorySection::Software).expect("sw").acked_generation,
        Some(1)
    );

    let (mut reconnected, mut driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            reconnected.run(&mut driver, &mut bg_transport);
            (reconnected, driver)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let inv = harness.get_device_inventory(&tenant.id, &device_id);
            if inv.software.as_ref().is_some_and(|s| s.generation == 4) {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for coalesced gen-4 software after reconnect");
            thread::sleep(Duration::from_millis(40));
        }
        stop_flag.store(true, Ordering::SeqCst);
        let (reconnected, driver) = bg.join().expect("join reconnect session");
        driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (reconnected, driver)
    };

    // Compare the newest complete report (`sw_v4`) against the real operator console API, and verify history
    // holds NO duplicate entry!
    let final_inv = harness.get_device_inventory(&tenant.id, &device_id);
    let sw_snap = final_inv.software.expect("software snapshot from console API");
    assert_eq!(sw_snap.generation, 4);
    assert_eq!(sw_snap.section_sha256, sw_v4_sha);
    assert_eq!(sw_snap.data, sw_v4, "console API must match the newest complete offline report exactly");

    let sw_hist = harness.get_device_inventory_history(&tenant.id, &device_id, "software");
    let sw_gens: Vec<u64> = sw_hist.items.iter().map(|e| e.generation).collect();
    assert_eq!(sw_gens, vec![4, 2, 1], "history must hold [4, 2, 1] with zero duplicates and no stale v3");
    let unique_hashes: std::collections::BTreeSet<Sha256Hex> = sw_hist.items.iter().map(|e| e.section_sha256).collect();
    assert_eq!(unique_hashes.len(), sw_hist.items.len(), "history must contain no duplicate hashes");

    let search_v4 = harness.search_software(&tenant.id, "name=v4-offline-2+%230000");
    assert_eq!(search_v4.items.len(), 1, "software search index must reflect newest coalesced report");
    let search_v3 = harness.search_software(&tenant.id, "name=v3-offline-1");
    assert!(search_v3.items.is_empty(), "coalesced intermediate v3 must never appear in indexed software");

    // 5. Also verify the `A -> B (ack lost) -> offline C -> offline B` double-change revert against real
    //    `ownrmm-server` + PostgreSQL 18: zero duplicate history row when final offline state matches server!
    let acc_b = make_acc(Some("LabAdminB"));
    driver.inner.set_inventory_section(InventorySectionData::Accounts(Box::new(acc_b.clone())));
    assert!(reconnected.collect_inventory_now(&mut driver, false));
    harness.proxy.arm_drop_server_frame_once(vec![
        b"\"t\":\"inventory.ack\"".to_vec(),
        b"\"section\":\"accounts\"".to_vec(),
        b"\"status\":\"accepted\"".to_vec(),
    ]);
    let (mut reconnected, mut driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            let _ = reconnected.step(&mut driver, &mut bg_transport);
            (reconnected, driver)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !harness.proxy.did_drop_server_frame() {
            assert!(Instant::now() < deadline, "timed out waiting for accounts ack drop");
            thread::sleep(Duration::from_millis(25));
        }
        stop_flag.store(true, Ordering::SeqCst);
        let (reconnected, driver) = bg.join().expect("join accounts drop");
        driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (reconnected, driver)
    };
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "accounts").items.len(), 2);

    // Offline mutation 1 (`C`, gen 3), offline mutation 2 (back to `B`, gen 4):
    driver.inner.set_inventory_section(InventorySectionData::Accounts(Box::new(make_acc(Some("LabAdminC")))));
    assert!(reconnected.collect_inventory_now(&mut driver, false));
    driver.inner.set_inventory_section(InventorySectionData::Accounts(Box::new(acc_b.clone())));
    assert!(reconnected.collect_inventory_now(&mut driver, false));
    assert_eq!(reconnected.store().inventory().section(InventorySection::Accounts).expect("acc").generation, 4);

    let (_reconnected, _driver) = {
        let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
        let mut bg_transport = harness.agent_transport();
        let bg = thread::spawn(move || {
            reconnected.run(&mut driver, &mut bg_transport);
            (reconnected, driver)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        loop {
            let inv = harness.get_device_inventory(&tenant.id, &device_id);
            if inv.accounts.as_ref().is_some_and(|a| a.generation == 4) {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for accounts gen-4 unchanged update");
            thread::sleep(Duration::from_millis(40));
        }
        stop_flag.store(true, Ordering::SeqCst);
        bg.join().expect("join accounts reconnect")
    };

    let final_acc_inv = harness.get_device_inventory(&tenant.id, &device_id);
    assert_eq!(final_acc_inv.accounts.as_ref().expect("acc").generation, 4);
    assert_eq!(final_acc_inv.accounts.as_ref().expect("acc").data, acc_b);
    let acc_hist = harness.get_device_inventory_history(&tenant.id, &device_id, "accounts");
    assert_eq!(
        acc_hist.items.len(),
        2,
        "A -> B (ack lost) -> offline C -> offline B must write NO duplicate history entry in PostgreSQL 18"
    );
}

/// Minimal unauthenticated HTTP `CONNECT` proxy for real-socket `PR-6` / `R-7` tests (`P1.6h`).
///
/// Maps `CONNECT <agent-origin>:<port>` to `upstream_tls_addr`, records every `CONNECT` request head,
/// counts tunnels established, and supports forcibly severing active tunnels to test reconnect resilience.
struct TestHttpConnectProxy {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    drop_active_tunnels: Arc<AtomicUsize>,
    connect_requests: Arc<Mutex<Vec<String>>>,
    thread: Option<JoinHandle<()>>,
}

impl TestHttpConnectProxy {
    fn start(upstream_tls_addr: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind HTTP CONNECT proxy");
        listener.set_nonblocking(true).expect("proxy nonblocking");
        let addr = listener.local_addr().expect("proxy addr");
        let stop = Arc::new(AtomicBool::new(false));
        let drop_active_tunnels = Arc::new(AtomicUsize::new(0));
        let connect_requests = Arc::new(Mutex::new(Vec::<String>::new()));

        let stop_bg = Arc::clone(&stop);
        let drop_bg = Arc::clone(&drop_active_tunnels);
        let reqs_bg = Arc::clone(&connect_requests);
        let thread = thread::spawn(move || {
            let mut workers = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client, _)) => {
                        let _ = client.set_nonblocking(false);
                        let _ = client.set_nodelay(true);
                        let stop_w = Arc::clone(&stop_bg);
                        let drop_w = Arc::clone(&drop_bg);
                        let reqs_w = Arc::clone(&reqs_bg);
                        workers.push(thread::spawn(move || {
                            handle_http_connect_tunnel(client, upstream_tls_addr, stop_w, drop_w, reqs_w);
                        }));
                    }
                    Err(e) if e.kind() == ErrorKind::WouldBlock => thread::sleep(Duration::from_millis(5)),
                    Err(_) => break,
                }
            }
            for w in workers {
                let _ = w.join();
            }
        });

        Self { addr, stop, drop_active_tunnels, connect_requests, thread: Some(thread) }
    }

    fn connect_count(&self) -> usize {
        self.connect_requests.lock().expect("lock").len()
    }

    fn requests(&self) -> Vec<String> {
        self.connect_requests.lock().expect("lock").clone()
    }

    fn sever_active_tunnels(&self) {
        self.drop_active_tunnels.fetch_add(1, Ordering::SeqCst);
    }
}

impl Drop for TestHttpConnectProxy {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn handle_http_connect_tunnel(
    mut client: TcpStream,
    upstream_addr: SocketAddr,
    stop: Arc<AtomicBool>,
    drop_epoch: Arc<AtomicUsize>,
    connect_requests: Arc<Mutex<Vec<String>>>,
) {
    let my_epoch = drop_epoch.load(Ordering::SeqCst);
    let _ = client.set_read_timeout(Some(Duration::from_secs(5)));
    let _ = client.set_write_timeout(Some(Duration::from_secs(5)));
    let mut head = Vec::new();
    let mut tmp = [0u8; 4096];
    let head_end = loop {
        if let Some(pos) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos + 4;
        }
        if head.len() > 8192 || stop.load(Ordering::SeqCst) {
            return;
        }
        match client.read(&mut tmp) {
            Ok(0) | Err(_) => return,
            Ok(n) => head.extend_from_slice(&tmp[..n]),
        }
    };
    let head_str = String::from_utf8_lossy(&head[..head_end]).into_owned();
    if !head_str.starts_with("CONNECT ") {
        let _ = client.write_all(b"HTTP/1.1 405 Method Not Allowed\r\nContent-Length: 0\r\n\r\n");
        return;
    }
    connect_requests.lock().expect("lock").push(head_str);

    let Ok(mut upstream) = TcpStream::connect(upstream_addr) else {
        let _ = client.write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n");
        return;
    };
    let _ = upstream.set_nodelay(true);
    if client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").is_err() {
        return;
    }
    if head.len() > head_end && upstream.write_all(&head[head_end..]).is_err() {
        return;
    }
    if client.set_nonblocking(true).is_err() || upstream.set_nonblocking(true).is_err() {
        return;
    }

    let mut to_upstream: Vec<u8> = Vec::new();
    let mut to_client: Vec<u8> = Vec::new();
    let mut u_pos = 0usize;
    let mut c_pos = 0usize;
    while !stop.load(Ordering::SeqCst) && drop_epoch.load(Ordering::SeqCst) == my_epoch {
        let mut progressed = false;
        match client.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                to_upstream.extend_from_slice(&tmp[..n]);
                progressed = true;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        if u_pos < to_upstream.len() {
            match upstream.write(&to_upstream[u_pos..]) {
                Ok(0) => break,
                Ok(n) => {
                    u_pos += n;
                    if u_pos == to_upstream.len() {
                        to_upstream.clear();
                        u_pos = 0;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        match upstream.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => {
                to_client.extend_from_slice(&tmp[..n]);
                progressed = true;
            }
            Err(e) if e.kind() == ErrorKind::WouldBlock => {}
            Err(_) => break,
        }
        if c_pos < to_client.len() {
            match client.write(&to_client[c_pos..]) {
                Ok(0) => break,
                Ok(n) => {
                    c_pos += n;
                    if c_pos == to_client.len() {
                        to_client.clear();
                        c_pos = 0;
                    }
                    progressed = true;
                }
                Err(e) if e.kind() == ErrorKind::WouldBlock => {}
                Err(_) => break,
            }
        }
        if !progressed {
            thread::sleep(Duration::from_millis(2));
        }
    }
}

#[test]
fn p1_6h_pr_133_interrupted_enrollment_and_http_connect_proxy_reconnect() {
    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("P16h Install Reconnect Corp");
    let site = harness.create_site(&tenant.id, "Lab HQ");

    // 1. PR-133 interrupted enrollment on a SINGLE-USE token (`max_uses = 1`):
    //    `ownrmm-server` commits the device and spends the token's only use, then the proxy drops the HTTP 200
    //    response before it reaches the agent (simulating mid-flight network drop or power cut).
    let single_use = harness.create_enrollment_token(&tenant.id, &site.id, 1);
    let parsed_tok1 = EnrollmentToken::parse(&single_use.token).expect("valid tok1");

    let state_dir = TempDir::new("ownrmm-p16h-agent");
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "P16H-LAB-01");
    driver.inner.enrollment_token = Some(parsed_tok1.clone());

    let loop_cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    let mut agent = AgentLoop::open(loop_cfg.clone(), &driver).expect("open agent");

    // Start real unauthenticated HTTP CONNECT proxy in front of the TLS 1.3 reverse proxy (`PR-6`, `R-7`).
    let http_proxy = TestHttpConnectProxy::start(harness.proxy.addr);
    let make_proxied_transport = || {
        let mut cfg = TransportConfig::new(AgentOrigin::with_port(AGENT_ORIGIN, harness.proxy.addr.port()).unwrap());
        cfg.trust = TlsTrust::DevRoots(vec![harness.ca.cert_der.clone()]);
        cfg.pins = TlsPinSet::new(vec![harness.server_pin]).expect("pin");
        cfg.proxy = Some(HttpProxy::new("127.0.0.1", http_proxy.addr.port()).expect("http proxy"));
        LiveTransport::new(cfg)
    };
    let mut transport = make_proxied_transport();

    harness.proxy.arm_drop_server_frame_once(vec![b"\"device_id\"".to_vec(), b"\"server_time_ms\"".to_vec()]);
    let first_step = agent.step(&mut driver, &mut transport);
    assert!(
        matches!(first_step, LoopStep::EnrollmentRetryWait { .. }),
        "dropped HTTP 200 enroll response must back off cleanly: {first_step:?}"
    );
    assert!(harness.proxy.did_drop_server_frame(), "proxy must have dropped the committed enroll response");

    // Verify PR-133 durable pending state: PendingEnrollment + KeySlot::Pending saved, token still staged,
    // and the server already committed exactly 1 device for that public key.
    let pending_pk = match agent.store().identity() {
        IdentityState::PendingEnrollment(attempt) => {
            assert_eq!(attempt.token_sha256, parsed_tok1.sha256());
            attempt.public_key
        }
        other => panic!("expected PendingEnrollment after dropped response, got {other:?}"),
    };
    assert!(driver.keys().load_seed(KeySlot::Pending).expect("pending key").is_some());
    assert!(driver.keys().load_seed(KeySlot::Active).expect("active key").is_none());
    assert!(driver.inner.enrollment_token.is_some());

    // Simulate process restart / reboot from disk (`FsStorage`), then retry with the SAME single-use token
    // through the HTTP CONNECT proxy -> PR-35 returns the EXACT same `device_id` without spending a 2nd use!
    drop(agent);
    let mut restarted = AgentLoop::open(loop_cfg.clone(), &driver).expect("reopen agent after crash");
    let second_step = restarted.step(&mut driver, &mut transport);
    let device_id = match second_step {
        LoopStep::Enrolled(id) => id,
        other => panic!("PR-35/PR-133 repeat with same pending key must succeed, got {other:?}"),
    };
    assert!(driver.inner.enrollment_token.is_none(), "PR-133: token must be erased immediately after enroll");
    assert!(driver.keys().load_seed(KeySlot::Pending).expect("pending cleared").is_none());
    let active_seed = driver.keys().load_seed(KeySlot::Active).expect("active promoted").expect("active seed");
    assert_eq!(SigningKey::from_seed(KeyFamily::Device, &active_seed).public_key().to_bytes(), pending_pk);

    // 2. Stray token on an enrolled unrevoked device must be erased without re-enrolling (`PR-133`).
    let tok_stray = harness.create_enrollment_token(&tenant.id, &site.id, 1);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok_stray.token).expect("stray token"));

    // 3. Open authenticated channel through HTTP CONNECT proxy, sever tunnel mid-session, and prove
    //    automatic reconnect through the HTTP CONNECT proxy (`PR-6`, `R-7`).
    let connects_before_channel = http_proxy.connect_count();
    let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
    let bg_transport = make_proxied_transport();
    let (mut restarted, mut driver) = {
        let mut t = bg_transport;
        let bg = thread::spawn(move || {
            restarted.run(&mut driver, &mut t);
            (restarted, driver)
        });

        // Wait until first authenticated channel through proxy is live on the server.
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let dev = harness.get_device(&tenant.id, &device_id);
            if dev.connected && http_proxy.connect_count() > connects_before_channel {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for initial proxied channel");
            thread::sleep(Duration::from_millis(30));
        }

        // Sever the active CONNECT tunnel abruptly and verify the agent dials a NEW CONNECT tunnel and reconnects!
        let count_after_first = http_proxy.connect_count();
        http_proxy.sever_active_tunnels();
        let deadline = Instant::now() + Duration::from_secs(15);
        loop {
            let dev = harness.get_device(&tenant.id, &device_id);
            if http_proxy.connect_count() > count_after_first && dev.connected {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for reconnect through HTTP CONNECT proxy");
            thread::sleep(Duration::from_millis(30));
        }

        stop_flag.store(true, Ordering::SeqCst);
        let (agent_out, drv_out) = bg.join().expect("join proxied agent");
        drv_out.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (agent_out, drv_out)
    };

    assert!(driver.inner.enrollment_token.is_none(), "PR-133: stray token must be erased while enrolled");
    let proxy_reqs = http_proxy.requests();
    assert!(proxy_reqs.len() >= connects_before_channel + 2, "must have dialed >= 2 CONNECT tunnels for channel");
    for req in &proxy_reqs {
        let lower = req.to_ascii_lowercase();
        assert!(req.starts_with(&format!("CONNECT {AGENT_ORIGIN}:")), "unexpected CONNECT request: {req}");
        assert!(!lower.contains("proxy-authorization:"), "PR-6/PR-8: no proxy credentials");
        assert!(!lower.contains("authorization:"), "PR-7/PR-8: no Authorization header");
        assert!(!lower.contains("cookie:"), "PR-7/PR-8: no Cookie header");
        assert!(!req.contains(&single_use.token), "PR-8: token must never appear in CONNECT headers");
    }

    // 4. Deliberate local administrator reset (`Q-55`, `PR-133`) discards old identity & key and enrolls fresh
    //    as a brand-new `device_id` with a distinct Ed25519 key pair.
    restarted.local_reset_identity(&mut driver).expect("local_reset_identity");
    assert_eq!(restarted.store().identity(), &IdentityState::Unenrolled);
    assert!(driver.keys().load_seed(KeySlot::Active).expect("active erased").is_none());
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok_stray.token).expect("fresh token"));
    let reset_step = restarted.step(&mut driver, &mut transport);
    let new_device_id = match reset_step {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected fresh enrollment after local_reset_identity, got {other:?}"),
    };
    assert_ne!(new_device_id, device_id, "local reset must enroll as a brand-new device");
    let new_seed = driver.keys().load_seed(KeySlot::Active).expect("new active").expect("new seed");
    assert_ne!(new_seed, active_seed, "local reset must generate a brand-new Ed25519 key pair");
    assert!(driver.inner.enrollment_token.is_none(), "fresh token must be erased after enroll");

    // 5. Verify zero token leaks in server logs or agent logs (`PR-8`, `PR-133`).
    let server_logs = harness.server_log_snapshot();
    assert!(!server_logs.contains(&single_use.token), "token 1 leaked in server logs");
    assert!(!server_logs.contains(&tok_stray.token), "token 2 leaked in server logs");
    assert!(!driver.inner.log.contains_text(&single_use.token), "token 1 leaked in agent logs");
    assert!(!driver.inner.log.contains_text(&tok_stray.token), "token 2 leaked in agent logs");
}

/// `P2.4` real-socket end-to-end integration test (`ownrmm-agent-core` over real TLS 1.3 WebSocket +
/// real `ownrmm-server` + PostgreSQL 18):
/// 1. Enrolls a device, assigns a tenant Defender policy via the real operator API, delivers `policy.set`,
///    enforces Defender, and verifies PostgreSQL `app.device_policy_reports` and `app.compliance`.
/// 2. Cuts the network (`TlsAgentProxy::set_network_cut(true)`), mutates a Defender setting by hand while
///    completely unreachable, runs offline enforcement to restore it, and verifies spooled `policy.report`.
/// 3. Disconnects mid-send BEFORE `policy.report` reaches `ownrmm-server` (proxy drops client frame), then
///    disconnects AFTER `ownrmm-server` commits `policy.report` and BEFORE `policy.report_ack` reaches the
///    agent (proxy drops ack), then reconnects to replay -> server acknowledges `duplicate` and PostgreSQL
///    row IDs, timestamps, and audit counts prove **exact single transition** (zero duplicate write).
/// 4. Cuts the network, mutates another setting, enforces offline, **restarts the agent process** from the
///    same on-disk `FsStorage`, proves `DF-55` state & spooled `policy.report` survive restart, proves the
///    post-restart cycle issues **zero Defender writes** (`DF-54`), reconnects cleanly, uploads in ascending
///    sequence order, and verifies zero redundant `policy.set` delivery.
#[test]
fn p2_4_offline_cut_network_restore_disconnect_replay_restart_and_duplicate_policy() {
    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("P24 Offline Enforcement Clinic");
    let site = harness.create_site(&tenant.id, "Main Office");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);

    // Assign a tenant Defender policy via the real operator API BEFORE enrollment so `hello` compiles and
    // delivers it immediately (`cloud_extended_timeout_s = 37`, `pua_protection = block`, `drift_interval = 15m`).
    let policy_id = harness.create_defender_policy(
        &tenant.id,
        "P24 Strict Baseline",
        r#"{"cloud_extended_timeout_s":{"value":37,"locked":false},"pua_protection":{"value":"block","locked":false},"drift_interval_minutes":{"value":15,"locked":false}}"#,
    );
    harness.assign_tenant_policy(&tenant.id, &policy_id, 1);

    let state_dir = TempDir::new("ownrmm-p24-offline");
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(false);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.cloud_extended_timeout_s = Some(10);
        prefs.pua_protection = Some(2); // Audit -> policy wants Block (1)
    }
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "P24-WIN11-01").with_defender_backend(backend);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("valid token"));
    let log_handle = driver.inner.log.clone();

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    cfg.poll_slice_ms = 25;
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open agent");
    let mut transport = harness.agent_transport();

    // 1. Enroll over real TLS 1.3.
    let device_id = match agent.step(&mut driver, &mut transport) {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected Enrolled, got {other:?}"),
    };

    let query_report = |h: &RealServerHarness| -> Option<(String, u64, String, String, String)> {
        let sql = format!(
            "SELECT id::text, sequence, report_id::text, encode(policy_sha256, 'hex'), \
             (extract(epoch FROM received_at) * 1000000)::bigint::text \
             FROM app.device_policy_reports \
             WHERE tenant_id = '{}' AND device_id = '{}' AND family = 'defender'",
            tenant.id, device_id
        );
        h.query_db_lines(&sql).into_iter().next().map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            assert_eq!(parts.len(), 5, "unexpected report row: {line}");
            (
                parts[0].to_owned(),
                parts[1].parse::<u64>().expect("seq"),
                parts[2].to_owned(),
                parts[3].to_owned(),
                parts[4].to_owned(),
            )
        })
    };

    let query_setting = |h: &RealServerHarness, setting: &str| -> Option<(String, String, String, String, String)> {
        let sql = format!(
            "SELECT id::text, state, COALESCE(desired::text, ''), COALESCE(actual::text, ''), \
             (extract(epoch FROM reported_at) * 1000000)::bigint::text \
             FROM app.compliance \
             WHERE tenant_id = '{}' AND device_id = '{}' AND family = 'defender' AND setting = '{setting}'",
            tenant.id, device_id
        );
        h.query_db_lines(&sql).into_iter().next().map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            assert_eq!(parts.len(), 5, "unexpected compliance row: {line}");
            (parts[0].to_owned(), parts[1].to_owned(), parts[2].to_owned(), parts[3].to_owned(), parts[4].to_owned())
        })
    };

    let count_audit = |h: &RealServerHarness| -> i64 {
        let sql = format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{}'", tenant.id);
        h.query_db_lines(&sql).into_iter().next().expect("audit count").parse().expect("i64")
    };

    // Helper: run `agent.run` in background until `pred` returns true, then cleanly signal shutdown and join.
    let run_until = |mut a: AgentLoop,
                     mut d: RealFsSimDriver,
                     mut t: LiveTransport,
                     label: &str,
                     pred: &dyn Fn() -> bool|
     -> (AgentLoop, RealFsSimDriver) {
        let stop = Arc::clone(&d.inner.shutdown_requested);
        stop.store(false, Ordering::SeqCst);
        let bg = thread::spawn(move || {
            a.run(&mut d, &mut t);
            (a, d)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !pred() {
            assert!(Instant::now() < deadline, "timed out waiting for: {label}");
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::SeqCst);
        let (a_out, d_out) = bg.join().expect("join agent thread");
        d_out.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (a_out, d_out)
    };

    // 2. Initial online session: receive `policy.set`, enforce, upload seq 1 -> ingested into PostgreSQL.
    let log_for_seq1 = log_handle.clone();
    let (mut agent, mut driver) =
        run_until(agent, driver, harness.agent_transport(), "initial policy report seq 1", &|| {
            query_report(&harness).is_some_and(|(_, seq, _, _, _)| seq >= 1)
                && log_for_seq1.events().iter().any(|ev| {
                    matches!(
                        ev,
                        LogEvent::PolicyReportDelivered { family, sequence: 1, duplicate: false }
                            if family == "defender"
                    )
                })
        });
    let policy_sha = agent.store().policy_sha256().expect("policy cached locally");
    let (_, seq1, _, sha1_db, _) = query_report(&harness).expect("seq 1 row");
    assert_eq!(seq1, 1);
    assert_eq!(sha1_db, policy_sha.to_string());
    let (_, state_t1, desired_t1, actual_t1, _) =
        query_setting(&harness, "cloud_extended_timeout_s").expect("timeout row");
    assert_eq!(state_t1, "repaired");
    assert_eq!(desired_t1, "37");
    assert_eq!(actual_t1, "10");
    assert_eq!(
        driver
            .inner
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .cloud_extended_timeout_s,
        Some(37)
    );
    assert_eq!(
        driver
            .inner
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .pua_protection,
        Some(1)
    );
    assert_eq!(agent.store().policy_store().queued_len(), 0, "seq 1 must be acknowledged and dequeued");

    // 3. CUT THE NETWORK -> mutate Defender setting by hand -> enforce completely offline -> restored + spooled!
    harness.proxy.set_network_cut(true);
    driver.inner.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").cloud_extended_timeout_s =
        Some(12);
    // Advance monotonic clock past 15-min drift interval + 10% max jitter (`16.5 min = 990s`).
    driver.mono.fast_forward_ms(1_000_000);
    // Attempting a channel step while network is cut MUST fail cleanly and still enforce offline!
    let mut cut_transport = harness.agent_transport();
    let offline_step = agent.step(&mut driver, &mut cut_transport);
    assert!(
        matches!(
            offline_step,
            LoopStep::SessionEnded { ending: ConnectionEnding::NetworkError | ConnectionEnding::TlsFailure(_), .. }
        ),
        "cut network must fail connection + back off, got {offline_step:?}"
    );
    assert_eq!(
        driver
            .inner
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .cloud_extended_timeout_s,
        Some(37),
        "agent must restore manually drifted setting completely offline"
    );
    assert_eq!(agent.store().policy_store().queued_len(), 1, "offline repair must spool seq 2");
    assert_eq!(agent.store().policy_store().queued_reports()[0].sequence, 2);
    let rep2_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    // 4a. Disconnect MID-SEND BEFORE `policy.report` reaches `ownrmm-server`!
    //     Use a single `agent.step(...)` so the agent cannot auto-reconnect before we verify PostgreSQL stayed at seq 1.
    harness.proxy.arm_drop_client_frame_once(vec![b"\"policy.report\"".to_vec()]);
    harness.proxy.set_network_cut(false);
    let mut step_transport = harness.agent_transport();
    let step_4a = agent.step(&mut driver, &mut step_transport);
    assert!(
        matches!(step_4a, LoopStep::SessionEnded { .. }),
        "dropped pre-server policy.report must end the session cleanly, got {step_4a:?}"
    );
    assert!(harness.proxy.did_drop_client_frame(), "proxy must have dropped client policy.report frame mid-send");
    assert_eq!(
        query_report(&harness).expect("still seq 1").1,
        1,
        "dropped pre-server policy.report must NOT have transitioned server past seq 1"
    );
    assert_eq!(
        agent.store().policy_store().queued_len(),
        1,
        "agent must retain unacknowledged seq 2 after mid-send disconnect"
    );

    // 4b. Disconnect AFTER `ownrmm-server` commits seq 2 and BEFORE `policy.report_ack` reaches agent!
    //     Again use a single `agent.step(...)` so we inspect the exact post-commit / pre-replay DB state cleanly.
    harness.proxy.arm_drop_server_frame_once(vec![b"\"policy.report_ack\"".to_vec()]);
    let step_4b = agent.step(&mut driver, &mut step_transport);
    assert!(
        matches!(step_4b, LoopStep::SessionEnded { .. }),
        "dropped policy.report_ack must end the session cleanly, got {step_4b:?}"
    );
    assert!(harness.proxy.did_drop_server_frame(), "proxy must have dropped committed policy.report_ack");
    let report_snap_before_replay = query_report(&harness).expect("seq 2 committed");
    assert_eq!(report_snap_before_replay.1, 2);
    assert_eq!(report_snap_before_replay.2, rep2_id.to_string());
    let setting_snap_before_replay = query_setting(&harness, "cloud_extended_timeout_s").expect("seq 2 repaired row");
    assert_eq!(setting_snap_before_replay.1, "repaired");
    assert_eq!(setting_snap_before_replay.2, "37");
    assert_eq!(setting_snap_before_replay.3, "12");
    let audit_before_replay = count_audit(&harness);
    assert_eq!(
        agent.store().policy_store().queued_len(),
        1,
        "agent must STILL hold seq 2 in spool because policy.report_ack was dropped"
    );

    // 4c. Reconnect -> agent replays seq 2 -> server returns `duplicate` (zero duplicate write), then `DF-50`
    //     immediately runs and uploads fresh connected seq 3 (`collected_offline = false`) so the device leaves
    //     `stale` (`offline_buffered`) without waiting a full drift interval!
    let log_for_dup = log_handle.clone();
    let (mut agent, mut driver) = run_until(
        agent,
        driver,
        harness.agent_transport(),
        "duplicate ack dequeues replayed seq 2 and DF-50 online refresh delivers seq 3",
        &|| {
            log_for_dup.events().iter().any(|ev| {
                matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 2, duplicate: true } if family == "defender")
            }) && log_for_dup.events().iter().any(|ev| {
                matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 3, duplicate: false } if family == "defender")
            })
        },
    );
    assert_eq!(
        agent.store().policy_store().queued_len(),
        0,
        "duplicate seq 2 and online refresh seq 3 must both be dequeued"
    );
    let report_after_refresh = query_report(&harness).expect("seq 3 after DF-50 reconnect refresh");
    assert_eq!(report_after_refresh.1, 3, "DF-50 immediate reconnect refresh must advance server to seq 3");
    assert!(
        !agent.store().policy_store().last_report().expect("last report").collected_offline,
        "DF-50 reconnect refresh seq 3 must carry collected_offline = false"
    );
    assert_eq!(
        count_audit(&harness),
        audit_before_replay,
        "duplicate replay + refresh must write zero extra audit entries"
    );

    // 5. Restart the agent after an offline repair:
    //    Cut network -> mutate `pua_protection` by hand (1 Block -> 2 Audit) -> offline cycle repairs it ->
    //    DROP `AgentLoop` completely and reopen from the same `FsStorage` directory -> prove `DF-55` state and
    //    spooled `seq = 4` survive restart, post-restart startup cycle issues ZERO Defender writes (`DF-54`),
    //    reconnect uploads seq 4, seq 5, and `DF-50` connected refresh seq 6 cleanly in ascending order, and
    //    server pushes NO duplicate `policy.set`.
    harness.proxy.set_network_cut(true);
    driver.inner.defender_backend.as_mut().expect("backend").prefs_mut().expect("prefs").pua_protection = Some(2);
    driver.mono.fast_forward_ms(1_000_000);
    agent.tick_policy_offline(&mut driver);
    assert_eq!(
        driver
            .inner
            .defender_backend
            .as_ref()
            .expect("backend")
            .snapshot
            .preferences
            .as_ref()
            .expect("prefs")
            .pua_protection,
        Some(1),
        "offline cycle must restore manually drifted pua_protection back to Block (1)"
    );
    assert_eq!(agent.store().policy_store().queued_len(), 1);
    assert_eq!(agent.store().policy_store().queued_reports()[0].sequence, 4);
    let rep4_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

    let writes_before_restart = {
        let b = driver.inner.defender_backend.as_ref().expect("backend");
        b.recorded_writes.len() + b.recorded_asr_writes.len() + b.recorded_exclusion_writes.len()
    };

    // Simulate full process restart from disk (`FsStorage`):
    drop(agent);
    let mut restarted = AgentLoop::open(cfg, &driver).expect("reopen agent after offline repair");
    assert_eq!(restarted.store().policy_sha256(), Some(policy_sha), "cached policy must survive restart (DF-55)");
    assert!(
        restarted
            .store()
            .policy_store()
            .defender_state()
            .recent_repair_count("pua_protection", i64::try_from(driver.wall_clock().unix_ms()).unwrap_or(0))
            >= 1,
        "DF-55 repair history must survive restart"
    );
    assert_eq!(restarted.store().policy_store().queued_len(), 1, "spooled seq 4 must survive restart (DF-55)");
    assert_eq!(restarted.store().policy_store().queued_reports()[0].report_id, rep4_id);

    // Run post-restart startup cycle offline: setting is already compliant -> ZERO Defender writes (`DF-54`)!
    restarted.tick_policy_offline(&mut driver);
    let writes_after_restart = {
        let b = driver.inner.defender_backend.as_ref().expect("backend");
        b.recorded_writes.len() + b.recorded_asr_writes.len() + b.recorded_exclusion_writes.len()
    };
    assert_eq!(
        writes_after_restart, writes_before_restart,
        "DF-54: post-restart cycle must NOT re-write already-repaired Defender settings"
    );
    let queued_seqs: Vec<u64> = restarted.store().policy_store().queued_reports().iter().map(|r| r.sequence).collect();
    assert_eq!(queued_seqs, vec![4, 5], "spool must hold repaired seq 4 followed by compliant seq 5");

    // Restore network -> reconnect -> uploads seq 4, seq 5, and DF-50 connected refresh seq 6 in order;
    // server sends NO duplicate `policy.set`!
    harness.proxy.set_network_cut(false);
    let policy_accepted_before =
        log_handle.events().iter().filter(|e| matches!(e, LogEvent::PolicyAccepted { .. })).count();
    let log_for_seq6 = log_handle.clone();
    let (restarted, _driver) =
        run_until(restarted, driver, harness.agent_transport(), "post-restart upload reaches seq 6", &|| {
            query_report(&harness).is_some_and(|(_, seq, _, _, _)| seq == 6)
                && log_for_seq6.events().iter().any(|ev| {
                    matches!(
                        ev,
                        LogEvent::PolicyReportDelivered { family, sequence: 6, duplicate: false }
                            if family == "defender"
                    )
                })
        });
    assert_eq!(
        restarted.store().policy_store().queued_len(),
        0,
        "seq 4, seq 5, and refresh seq 6 must be acknowledged"
    );
    let (_, pua_state, pua_desired, pua_actual, _) =
        query_setting(&harness, "pua_protection").expect("pua_protection compliance row");
    assert_eq!(pua_state, "compliant");
    assert_eq!(pua_desired, "\"block\"");
    assert_eq!(pua_actual, "\"block\"");
    let policy_accepted_after =
        log_handle.events().iter().filter(|e| matches!(e, LogEvent::PolicyAccepted { .. })).count();
    assert_eq!(
        policy_accepted_after, policy_accepted_before,
        "reconnecting with matching cached policy_sha256 must receive ZERO redundant policy.set"
    );
}

/// `P2.3`, `DF-45`–`DF-50`, `DF-55`, `TM-19`–`TM-21`, `PR-92`–`PR-96`, `MT-96`: end-to-end real-server
/// disconnected third-party AV removal + reboot handover and rollout-stop proof on PostgreSQL 18.
///
/// Proves across two real TLS 1.3 + WebSocket + `FsStorage` agents:
/// 1. Both devices receive and cache the compiled Defender policy (`drift_interval_minutes = 15`, hardened
///    scalars + ASR) while a third-party AV is `on` (`managed_elsewhere(other_antivirus)`, `0` writes, `seq 1`
///    uploaded to `ownrmm-server`).
/// 2. With the network cut (`set_network_cut(true)`), third-party AV is removed and both machines reboot
///    (fresh `AgentLoop::open` from disk):
///    - Device 1 transitions to Defender `Active`, rechecks and applies every setting offline within `<= 1`
///      drift interval, and spools handover (`seq 2`) + post-handover steady-state (`seq 3`).
///    - Device 2 fails to activate Defender (`DisableAntiSpyware = 1`, `Not running`), issues `0` writes,
///      spools two consecutive `defender_off` cycles (`seq 2`, `seq 3`) triggering `DF-49`.
/// 3. On reconnect, both agents upload all spooled evidence in ascending sequence order to `ownrmm-server`;
///    PostgreSQL 18 commits Device 1 compliant and Device 2 `defender_off`; `evaluate_handover_cohort` STOPS
///    rollout naming Device 2, and only PROCEEDS after Device 2 activates Defender and uploads `seq 4`.
#[test]
fn p2_3_real_server_disconnected_third_party_av_removal_reboot_handover_and_rollout_stop() {
    use ownrmm_proto::policy_report::{AntivirusRegistrationState, RegisteredAntivirus};

    use crate::defender::{HandoverCohortGate, evaluate_handover_cohort};

    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("P23 Handover Rollout Clinic");
    let site = harness.create_site(&tenant.id, "Main Branch");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 2);

    let policy_id = harness.create_defender_policy(
        &tenant.id,
        "P23 Handover Hardened",
        r#"{"cloud_extended_timeout_s":{"value":43,"locked":false},"pua_protection":{"value":"block","locked":false},"network_protection":{"value":"block","locked":false},"drift_interval_minutes":{"value":15,"locked":false}}"#,
    );
    harness.assign_tenant_policy(&tenant.id, &policy_id, 1);

    let make_passive_av_backend = || {
        let mut backend = SimulatedDefenderBackend::default_win11();
        backend.snapshot.security_center_available = Some(true);
        backend.snapshot.registered_antivirus = vec![
            RegisteredAntivirus {
                name: "Datto Endpoint Security".to_owned(),
                state: AntivirusRegistrationState::On,
                signatures_up_to_date: Some(true),
            },
            RegisteredAntivirus {
                name: "Microsoft Defender Antivirus".to_owned(),
                state: AntivirusRegistrationState::Off,
                signatures_up_to_date: Some(true),
            },
        ];
        if let Some(st) = backend.status_mut() {
            st.is_tamper_protected = Some(false);
            st.am_running_mode = Some("Passive Mode".to_owned());
            st.am_service_enabled = Some(true);
            st.realtime_protection_enabled = Some(false);
        }
        if let Some(prefs) = backend.prefs_mut() {
            prefs.disable_realtime_monitoring = Some(true);
            prefs.enable_network_protection = Some(0);
            prefs.pua_protection = Some(0);
            prefs.cloud_extended_timeout_s = Some(9);
        }
        backend
    };

    let dir1 = TempDir::new("ownrmm-p23-dev1");
    let dir2 = TempDir::new("ownrmm-p23-dev2");
    let mut driver1 =
        RealFsSimDriver::new(dir1.path.clone(), "P23-WIN11-OK").with_defender_backend(make_passive_av_backend());
    let mut driver2 =
        RealFsSimDriver::new(dir2.path.clone(), "P23-WIN11-FAIL").with_defender_backend(make_passive_av_backend());
    driver1.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("tok 1"));
    driver2.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("tok 2"));

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    cfg.poll_slice_ms = 25;
    let mut agent1 = AgentLoop::open(cfg.clone(), &driver1).expect("open agent1");
    let mut agent2 = AgentLoop::open(cfg.clone(), &driver2).expect("open agent2");

    let mut t1 = harness.agent_transport();
    let did1 = match agent1.step(&mut driver1, &mut t1) {
        LoopStep::Enrolled(id) => id,
        other => panic!("agent1 expected Enrolled, got {other:?}"),
    };
    let mut t2 = harness.agent_transport();
    let did2 = match agent2.step(&mut driver2, &mut t2) {
        LoopStep::Enrolled(id) => id,
        other => panic!("agent2 expected Enrolled, got {other:?}"),
    };

    let query_report = |h: &RealServerHarness, did: &Id| -> Option<(u64, String, String)> {
        let sql = format!(
            "SELECT sequence, encode(policy_sha256, 'hex'), \
             COALESCE(summary->>'running_mode', '') \
             FROM app.device_policy_reports \
             WHERE tenant_id = '{}' AND device_id = '{}' AND family = 'defender'",
            tenant.id, did
        );
        h.query_db_lines(&sql).into_iter().next().map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            assert_eq!(parts.len(), 3, "unexpected report row: {line}");
            (parts[0].parse::<u64>().expect("seq"), parts[1].to_owned(), parts[2].to_owned())
        })
    };

    let query_setting_state = |h: &RealServerHarness, did: &Id, setting: &str| -> Option<(String, String)> {
        let sql = format!(
            "SELECT state, COALESCE(owner, '') \
             FROM app.compliance \
             WHERE tenant_id = '{}' AND device_id = '{}' AND family = 'defender' AND setting = '{setting}'",
            tenant.id, did
        );
        h.query_db_lines(&sql).into_iter().next().map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            assert_eq!(parts.len(), 2, "unexpected compliance row: {line}");
            (parts[0].to_owned(), parts[1].to_owned())
        })
    };

    let run_until = |mut a: AgentLoop,
                     mut d: RealFsSimDriver,
                     mut t: LiveTransport,
                     label: &str,
                     pred: &dyn Fn() -> bool|
     -> (AgentLoop, RealFsSimDriver) {
        let stop = Arc::clone(&d.inner.shutdown_requested);
        stop.store(false, Ordering::SeqCst);
        let bg = thread::spawn(move || {
            a.run(&mut d, &mut t);
            (a, d)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !pred() {
            assert!(Instant::now() < deadline, "timed out waiting for: {label}");
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::SeqCst);
        let (a_out, d_out) = bg.join().expect("join agent thread");
        d_out.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (a_out, d_out)
    };

    let drain_policy_ack = |a: AgentLoop, d: RealFsSimDriver, label: &str| -> (AgentLoop, RealFsSimDriver) {
        if a.store().policy_store().queued_len() == 0 {
            return (a, d);
        }
        let target_reports: Vec<(String, u64)> =
            a.store().policy_store().queued_reports().iter().map(|r| (r.family.clone(), r.sequence)).collect();
        let log = d.inner.log.clone();
        let events_before = log.events().len();
        let (a, d) = run_until(a, d, harness.agent_transport(), label, &|| {
            let events = log.events();
            target_reports.iter().all(|(fam, seq)| {
                events[events_before..].iter().any(|ev| {
                    matches!(
                        ev,
                        LogEvent::PolicyReportDelivered { family, sequence, .. }
                            if family == fam && *sequence == *seq
                    )
                })
            })
        });
        assert_eq!(a.store().policy_store().queued_len(), 0, "{label}: policy.report.ack did not drain spool");
        (a, d)
    };

    // 1. Initial online sessions: both receive `policy.set`, observe third-party AV `on` -> 0 writes, seq 1 uploaded!
    let (agent1, driver1) = run_until(agent1, driver1, harness.agent_transport(), "dev1 seq 1", &|| {
        query_report(&harness, &did1).is_some_and(|(seq, _, _)| seq >= 1)
    });
    let (agent1, mut driver1) = drain_policy_ack(agent1, driver1, "dev1 seq 1 ack");
    let (agent2, driver2) = run_until(agent2, driver2, harness.agent_transport(), "dev2 seq 1", &|| {
        query_report(&harness, &did2).is_some_and(|(seq, _, _)| seq >= 1)
    });
    let (agent2, mut driver2) = drain_policy_ack(agent2, driver2, "dev2 seq 1 ack");
    let sha1 = agent1.store().policy_sha256().expect("dev1 policy cached");
    let sha2 = agent2.store().policy_sha256().expect("dev2 policy cached");
    assert_eq!(
        query_setting_state(&harness, &did1, "realtime_protection"),
        Some(("managed_elsewhere".to_owned(), "other_antivirus".to_owned()))
    );
    assert_eq!(
        query_setting_state(&harness, &did2, "realtime_protection"),
        Some(("managed_elsewhere".to_owned(), "other_antivirus".to_owned()))
    );
    assert!(driver1.inner.defender_backend.as_ref().expect("b1").recorded_writes.is_empty());
    assert!(driver2.inner.defender_backend.as_ref().expect("b2").recorded_writes.is_empty());

    // 2. CUT THE NETWORK -> uninstall third-party AV and REBOOT both machines (drop AgentLoop + fresh open from disk)!
    harness.proxy.set_network_cut(true);
    drop(agent1);
    drop(agent2);

    // Device 1: third-party AV removed, Defender becomes Active after reboot.
    {
        let b1 = driver1.inner.defender_backend.as_mut().expect("b1");
        b1.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        let st = b1.status_mut().expect("st1");
        st.am_running_mode = Some("Normal".to_owned());
        st.am_service_enabled = Some(true);
        st.realtime_protection_enabled = Some(true);
    }

    // Device 2: third-party AV removed, but `DisableAntiSpyware = 1` keeps Defender OFF after reboot!
    {
        let b2 = driver2.inner.defender_backend.as_mut().expect("b2");
        b2.snapshot.registered_antivirus.clear();
        b2.snapshot.registry.disable_antispyware_gpo = Some(Some(1));
        let st = b2.status_mut().expect("st2");
        st.am_running_mode = Some("Not running".to_owned());
        st.am_service_enabled = Some(false);
        st.realtime_protection_enabled = Some(false);
    }

    let mut agent1 = AgentLoop::open(cfg.clone(), &driver1).expect("reopen agent1 after reboot");
    let mut agent2 = AgentLoop::open(cfg.clone(), &driver2).expect("reopen agent2 after reboot");

    // Device 1 offline handover cycle (`seq 2`: repairs all drifted settings) + steady-state cycle (`seq 3`: compliant).
    agent1.tick_policy_offline(&mut driver1);
    assert_eq!(agent1.store().policy_store().queued_len(), 1);
    assert_eq!(agent1.store().policy_store().queued_reports()[0].sequence, 2);
    assert_eq!(
        driver1
            .inner
            .defender_backend
            .as_ref()
            .expect("b1")
            .snapshot
            .preferences
            .as_ref()
            .expect("p1")
            .cloud_extended_timeout_s,
        Some(43),
        "dev1 must apply cached policy offline on handover"
    );
    let next1 = agent1.policy_engine().next_cycle_mono_ms().expect("next1");
    let now1 = driver1.mono_clock().now_ms();
    driver1.mono.fast_forward_ms(next1.saturating_sub(now1));
    agent1.tick_policy_offline(&mut driver1);
    assert_eq!(agent1.store().policy_store().queued_len(), 2);

    // Device 2 offline post-removal cycles (`seq 2` and `seq 3` within <= 15m): 0 writes, `defender_off`, DF-49 alert!
    agent2.tick_policy_offline(&mut driver2);
    assert!(driver2.inner.defender_backend.as_ref().expect("b2").recorded_writes.is_empty());
    let next2 = agent2.policy_engine().next_cycle_mono_ms().expect("next2");
    let now2 = driver2.mono_clock().now_ms();
    assert!(next2.saturating_sub(now2) <= 15 * 60 * 1_000, "DF-47: inactive next cycle clamped <= 1 drift interval");
    driver2.mono.fast_forward_ms(next2.saturating_sub(now2));
    agent2.tick_policy_offline(&mut driver2);
    assert!(driver2.inner.defender_backend.as_ref().expect("b2").recorded_writes.is_empty());
    assert!(agent2.policy_engine().df49_no_antivirus_alert(), "DF-49 must trigger after 2 consecutive off cycles");
    assert_eq!(agent2.store().policy_store().queued_len(), 2);

    // Capture exact last reports for cohort gate verification alongside real PostgreSQL state.
    let dev1_report_seq3 = agent1.store().policy_store().last_report().expect("dev1 seq3").clone();
    let dev2_report_seq3 = agent2.store().policy_store().last_report().expect("dev2 seq3").clone();

    // 3. RESTORE NETWORK -> both upload spooled offline evidence (seq 2, seq 3) in ascending sequence order
    //    followed immediately by the `DF-50` connected refresh cycle (seq 4, `collected_offline = false`)!
    harness.proxy.set_network_cut(false);
    let (agent1, driver1) = run_until(agent1, driver1, harness.agent_transport(), "dev1 uploads seq 4", &|| {
        query_report(&harness, &did1).is_some_and(|(seq, _, _)| seq == 4)
    });
    let (agent1, driver1) = drain_policy_ack(agent1, driver1, "dev1 seq 4 ack");
    let (agent2, driver2) = run_until(agent2, driver2, harness.agent_transport(), "dev2 uploads seq 4", &|| {
        query_report(&harness, &did2).is_some_and(|(seq, _, _)| seq == 4)
    });
    let (mut agent2, mut driver2) = drain_policy_ack(agent2, driver2, "dev2 seq 4 ack");

    assert_eq!(agent1.store().policy_store().queued_len(), 0);
    assert_eq!(agent2.store().policy_store().queued_len(), 0);
    assert_eq!(query_report(&harness, &did1), Some((4, sha1.to_string(), "active".to_owned())));
    assert_eq!(query_report(&harness, &did2), Some((4, sha2.to_string(), "off".to_owned())));
    assert_eq!(
        query_setting_state(&harness, &did1, "cloud_extended_timeout_s"),
        Some(("compliant".to_owned(), String::new()))
    );
    assert_eq!(
        query_setting_state(&harness, &did2, "realtime_protection"),
        Some(("defender_off".to_owned(), String::new()))
    );

    // Cohort rollout gate STOPS because Device 2 failed to activate Defender!
    let profile1 = ownrmm_policy::DeviceProfile::from_hello(&driver1.os_info(), &driver1.capabilities());
    let profile2 = ownrmm_policy::DeviceProfile::from_hello(&driver2.os_info(), &driver2.capabilities());
    let settings1 = agent1.store().policy().expect("p1").defender_policy().expect("d1").1.clone();
    let settings2 = agent2.store().policy().expect("p2").defender_policy().expect("d2").1.clone();
    assert_eq!(
        crate::defender::evaluate_handover_device(Some(&dev1_report_seq3), sha1, &profile1, &settings1),
        crate::defender::HandoverDeviceVerdict::ActiveAndCompliant
    );
    let halted = evaluate_handover_cohort(&[(did2.clone(), Some(&dev2_report_seq3), &profile2, &settings2)], sha2);
    assert!(
        matches!(halted, HandoverCohortGate::Stop { ref halted_devices } if halted_devices.contains_key(&did2)),
        "rollout MUST stop when Device 2 fails to activate protection: {halted:?}"
    );

    // 4. Operator remediates Device 2 (`DisableAntiSpyware` cleared, Defender becomes Active) -> WSC wakeup ->
    //    applies cached policy (offline seq 5 repaired), uploads seq 5 + connected refresh seq 6, and rollout gate
    //    now PROCEEDS!
    {
        let b2 = driver2.inner.defender_backend.as_mut().expect("b2");
        b2.snapshot.registry.disable_antispyware_gpo = Some(None);
        b2.snapshot.registered_antivirus = vec![RegisteredAntivirus {
            name: "Microsoft Defender Antivirus".to_owned(),
            state: AntivirusRegistrationState::On,
            signatures_up_to_date: Some(true),
        }];
        let st = b2.status_mut().expect("st2");
        st.am_running_mode = Some("Normal".to_owned());
        st.am_service_enabled = Some(true);
        st.realtime_protection_enabled = Some(true);
    }
    driver2.inner.trigger_wsc_change();
    agent2.tick_policy_offline(&mut driver2);
    let dev2_report_seq5 = agent2.store().policy_store().last_report().expect("dev2 seq5").clone();
    assert_eq!(dev2_report_seq5.sequence, 5);
    assert_eq!(
        dev2_report_seq5.settings.get("cloud_extended_timeout_s").map(|s| s.state),
        Some(ownrmm_proto::policy_report::ComplianceState::Repaired)
    );

    let (agent2, driver2) = run_until(agent2, driver2, harness.agent_transport(), "dev2 uploads seq 6", &|| {
        query_report(&harness, &did2).is_some_and(|(seq, _, _)| seq == 6)
    });
    let (agent2, _driver2) = drain_policy_ack(agent2, driver2, "dev2 seq 6 ack");
    assert_eq!(agent2.store().policy_store().queued_len(), 0);
    assert_eq!(query_report(&harness, &did2), Some((6, sha2.to_string(), "active".to_owned())));
    assert_eq!(
        query_setting_state(&harness, &did2, "cloud_extended_timeout_s"),
        Some(("compliant".to_owned(), String::new()))
    );
    assert_eq!(
        evaluate_handover_cohort(&[(did2, Some(&dev2_report_seq5), &profile2, &settings2)], sha2),
        HandoverCohortGate::Proceed
    );
}

#[test]
fn pr_191_to_pr_193_a_real_server_confirms_what_a_scan_found_and_a_restarted_agent_goes_on() {
    use crate::patch::{RawEnvironment, RawSearch, RawUpdate, RawUpdateService};
    use ownrmm_proto::patch::ScanResult;

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P31b Patch Reports");
    let site = harness.create_site(&tenant.id, "Lab Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);
    let state_dir = TempDir::new("ownrmm-p31b-real");
    let machine = crate::sim::SimulatedPatchBackend::default();
    {
        let mut inside = machine.0.lock().expect("machine");
        inside.environment = RawEnvironment {
            services: Some(vec![RawUpdateService {
                service_id: "9482f4b4-e343-43b6-b170-9a65bc822c77".to_owned(),
                managed: false,
                default_au: true,
            }]),
            policy: Some(BTreeMap::new()),
            mdm_registered: Some(false),
            mdm_policy: Some(false),
            configuration_manager: Some(false),
            restart_required: Some(true),
            ..RawEnvironment::default()
        };
        let update = RawUpdate {
            update_id: Some("CB4F8361-64FB-4E79-B0FA-A54BD6BCA17B".to_owned()),
            revision: Some(1),
            title: "2025-11 Cumulative Update \"é\"".to_owned(),
            ..RawUpdate::default()
        };
        inside.search = Some(Ok(RawSearch { code: 2, warnings: Some(vec![]), updates: vec![update], returned: 1 }));
    }

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    cfg.patch.start_spread_ms = 0;
    cfg.patch.report_interval_ms = 0;
    let open_driver = || {
        let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "p31b-agent");
        driver.inner.patch = Some(Box::new(machine.clone()));
        driver
    };
    let mut driver = open_driver();
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("valid enrollment token"));
    let mut transport = harness.agent_transport();
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open real agent");
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::Enrolled(_)));

    // One connection each time, until the server has confirmed a report that was made after a scan. The report of the
    // first look can be replaced before it is confirmed, so counting them would prove nothing.
    let run = |mut agent: AgentLoop, mut driver: RealFsSimDriver| {
        let log = driver.inner.log.clone();
        let stop = Arc::clone(&driver.inner.shutdown_requested);
        let mut transport = harness.agent_transport();
        let running = thread::spawn(move || {
            agent.run(&mut driver, &mut transport);
            agent
        });
        let delivered = || {
            let events = log.events();
            let scanned = events.iter().position(|event| matches!(event, LogEvent::PatchScanFinished { .. }));
            let after = events.iter().skip(scanned.unwrap_or(events.len()));
            after.filter(|event| matches!(event, LogEvent::PatchReportDelivered { duplicate: false, .. })).count() > 0
        };
        let deadline = Instant::now() + Duration::from_secs(20);
        while !delivered() && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(20));
        }
        stop.store(true, Ordering::SeqCst);
        let agent = running.join().expect("the agent's thread");
        assert!(delivered(), "the server confirmed what the scan found");
        agent
    };
    let agent = run(agent, driver);
    let sent = agent.patch_engine().report().expect("a report").clone();
    assert!(agent.patch_engine().is_confirmed());
    assert_eq!(sent.attempt.as_ref().expect("an attempt").result, ScanResult::Succeeded);
    assert_eq!(sent.snapshot.as_ref().expect("a list").updates.len(), 1);

    // A new process reads its record, scans again, and its next sequence is newer to the server.
    let driver = open_driver();
    let agent = run(AgentLoop::open(cfg, &driver).expect("open again"), driver);
    let next = agent.patch_engine().report().expect("a report");
    assert!(
        agent.patch_engine().is_confirmed() && next.sequence > sent.sequence,
        "{} {}",
        next.sequence,
        sent.sequence
    );
}

/// Runs `agent` against the harness's server until `done`, and gives it back with its driver.
fn run_agent_until(
    harness: &RealServerHarness,
    mut agent: AgentLoop,
    mut driver: RealFsSimDriver,
    what: &str,
    done: &dyn Fn() -> bool,
) -> (AgentLoop, RealFsSimDriver) {
    let stop = Arc::clone(&driver.inner.shutdown_requested);
    let mut transport = harness.agent_transport();
    let running = thread::spawn(move || {
        agent.run(&mut driver, &mut transport);
        (agent, driver)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    // Slowly enough for the server's limit on an operator's requests.
    while !done() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(250));
    }
    let reached = done();
    stop.store(true, Ordering::SeqCst);
    let (agent, driver) = running.join().expect("the agent's thread");
    driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
    assert!(reached, "{what}: {:?}", driver.inner.log.events());
    (agent, driver)
}

/// `P3.2b5`: from the operator's request to what Windows was asked for, with the real server, its database and the real agent
/// loop. The same request twice is one job and one install.
#[test]
fn wu_92_mt_197_pr_231_a_real_server_and_a_real_agent_install_by_name_once() {
    use super::patch::{found, plain};
    use super::patch_work::{boot, downloaded, who};
    use crate::patch::{RawEnvironment, RawMachine};
    use ownrmm_proto::api::{DeviceUpdatesResponse, InstallUpdatesResponse, JobKind};
    use ownrmm_proto::patch::OperationKind;
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P32b5 Install By Name").id;
    let site = harness.create_site(&tenant, "Lab Site");
    let token = harness.create_enrollment_token(&tenant, &site.id, 1);
    let call = |method: &str, path: &str, body: &str| {
        let body = (method != "GET").then_some(body.as_bytes());
        let path = format!("/api/v1/tenants/{tenant}/{path}");
        operator_request(harness.operator_addr, method, &path, Some(&harness.session_cookie), body)
    };
    let text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
    let made = call(
        "POST",
        "policies",
        r#"{"family":"windows_update","name":"Patching","document":{"enforcement_mode":{"value":"enforce","locked":false}}}"#,
    );
    assert_eq!(made.status, 201, "{}", text(&made.body));
    let Value::Object(policy) = json::parse(&made.body, 65_536).expect("a policy") else { panic!("no object") };
    let Some(Value::Str(policy)) = policy.get("id") else { panic!("no identifier") };
    harness.assign_tenant_policy(&tenant, &Id::parse(policy).expect("an identifier"), 1);

    let windows = crate::sim::SimulatedPatchBackend::default();
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment = RawEnvironment { boot: boot(1), ..plain() };
        inside.search = Some(found(2, &[], vec![downloaded(1), downloaded(2)]));
        inside.works = true;
        inside.machine = RawMachine {
            busy: Some(false),
            restart_first: Some(false),
            free_bytes: Some(100 << 30),
            metered: Some(false),
            ..RawMachine::default()
        };
    }
    let installed = || {
        let machine = windows.0.lock().expect("machine");
        let installs: Vec<_> =
            machine.requests.iter().filter(|r| r.kind == OperationKind::Install).map(|r| r.number).collect();
        let orders = machine.orders.iter().filter(|order| installs.contains(&order.number));
        orders.flat_map(|order| order.updates.clone()).collect::<Vec<_>>()
    };
    let state_dir = TempDir::new("ownrmm-p32b5-real");
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "p32b5-agent");
    driver.inner.patch = Some(Box::new(windows.clone()));
    driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&token.token).expect("an enrollment token"));
    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0)).with_installs(true);
    cfg.poll_slice_ms = 20;
    cfg.patch.start_spread_ms = 0;
    cfg.patch.report_interval_ms = 0;
    let mut agent = AgentLoop::open(cfg, &driver).expect("an agent");
    let LoopStep::Enrolled(device) = agent.step(&mut driver, &mut harness.agent_transport()) else {
        panic!("enrolled")
    };

    let updates_of = || -> DeviceUpdatesResponse {
        let reply = call("GET", &format!("devices/{device}/updates"), "");
        assert_eq!(reply.status, 200, "{}", text(&reply.body));
        json::decode(&reply.body, 1 << 20).expect("its updates")
    };
    let is_ready = || {
        let seen = updates_of();
        let offered = seen.snapshot.map(|snapshot| snapshot.updates).unwrap_or_default();
        seen.can_install && offered.len() == 2 && offered.iter().all(|update| update.install_refusal.is_none())
    };
    let (agent, driver) = run_agent_until(&harness, agent, driver, "offers and a policy", &is_ready);

    let ask = |byte: u8, n: u32| {
        let (name, request) = (who(n, 1), Id::from_bytes([byte; 16]));
        let body =
            format!(r#"{{"request_id":"{request}","updates":[{{"update_id":"{}","revision":1}}]}}"#, name.update_id());
        call("POST", &format!("devices/{device}/updates/install"), &body)
    };
    let queued = |byte: u8, n: u32| {
        let reply = ask(byte, n);
        assert_eq!(reply.status, 201, "{}", text(&reply.body));
        json::decode::<InstallUpdatesResponse>(&reply.body, 65_536).expect("a job").job.id
    };
    // The agent is away. The same request comes twice.
    let job = queued(1, 1);
    assert_eq!(queued(1, 1), job);
    let is_done = || harness.get_job(&tenant, &job).summary.state == ownrmm_proto::api::JobState::Finished;
    let (agent, driver) = run_agent_until(&harness, agent, driver, "an answer", &is_done);
    assert_eq!(installed(), [who(1, 1)], "{:?}", driver.inner.log.events());
    let summary = harness.get_job(&tenant, &job).summary;
    assert_eq!(summary.kind, JobKind::InstallUpdates);
    let end = summary.updates.expect("names").remove(0);
    assert!(end.outcome_id.is_some() && end.reason.is_none());

    // Once more, and the agent comes back: nothing is offered or installed again.
    assert_eq!(queued(1, 1), job);
    let sessions = |driver: &RealFsSimDriver| {
        let is_one = |event: &&LogEvent| matches!(event, LogEvent::ChannelAuthenticated { .. });
        driver.inner.log.events().iter().filter(is_one).count()
    };
    let (before, log) = (sessions(&driver), driver.inner.log.clone());
    let delivered = || {
        let events = log.events();
        let is_new = |event: &&LogEvent| matches!(event, LogEvent::ChannelAuthenticated { .. });
        events.iter().filter(is_new).count() > before
    };
    let (_, driver) = run_agent_until(&harness, agent, driver, "another connection", &delivered);
    assert_eq!(installed(), [who(1, 1)], "{:?}", driver.inner.log.events());

    // What somebody holds nobody can ask for. That the PC refuses it too, whatever a server says, is in `install_jobs.rs`.
    let decision = format!(
        r#""key":"update:{}","decision":"hold","through_revision":null,"released_through_ms":null,"locked":false,"target":{{"level":"device","device_id":"{device}"}}"#,
        who(2, 1).update_id()
    );
    let look = call("POST", "update-decisions/preview", &format!(r#"{{"kind":"decide",{decision}}}"#));
    assert_eq!(look.status, 200, "{}", text(&look.body));
    let Value::Object(look) = json::parse(&look.body, 1 << 20).expect("a preview") else { panic!("no object") };
    let base = |name: &str| match look.get(name) {
        Some(Value::Int(version)) => *version,
        other => panic!("{name}: {other:?}"),
    };
    let (tenant_base, global_base) = (base("tenant_revision"), base("global_version"));
    let hold = format!(
        r#"{{{decision},"reason":"A test","base_tenant_revision":{tenant_base},"base_global_version":{global_base}}}"#
    );
    let held = call("POST", "update-decisions", &hold);
    assert_eq!(held.status, 200, "{}", text(&held.body));
    let refused = ask(2, 2);
    assert_eq!(refused.status, 409);
    assert!(text(&refused.body).contains("install_refused"), "{}", text(&refused.body));
}

/// An agent that takes requests to restart, on a PC with nobody signed in and nothing to install.
struct LonePc {
    agent: AgentLoop,
    driver: RealFsSimDriver,
    device: Id,
    windows: crate::sim::SimulatedPatchBackend,
    _state: TempDir,
}

fn restarting_config() -> AgentLoopConfig {
    let mut config = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0)).with_installs(true);
    config.poll_slice_ms = 20;
    config.patch.start_spread_ms = 0;
    config.patch.report_interval_ms = 0;
    config
}

fn lone_pc(harness: &RealServerHarness, tenant: &Id, name: &str) -> LonePc {
    use super::patch::{found, plain};
    use super::patch_work::boot;
    use crate::patch::{RawEnvironment, RawMachine};
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

    let site = harness.create_site(tenant, "Lab Site");
    let token = harness.create_enrollment_token(tenant, &site.id, 1);
    let windows = crate::sim::SimulatedPatchBackend::default();
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment = RawEnvironment { boot: boot(1), ..plain() };
        inside.search = Some(found(2, &[], Vec::new()));
        inside.machine = RawMachine { busy: Some(false), restart_first: Some(false), ..RawMachine::default() };
    }
    let room = super::restart::Room::with(super::notice::SimDesk::with(&[]));
    let state = TempDir::new("ownrmm-restart-real");
    let mut driver = RealFsSimDriver::new(state.path.clone(), name);
    room.lives_by(&driver.inner.clock);
    driver.inner.notices = Some(Box::new(room));
    driver.inner.patch = Some(Box::new(windows.clone()));
    driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&token.token).expect("an enrollment token"));
    let mut agent = AgentLoop::open(restarting_config(), &driver).expect("an agent");
    let LoopStep::Enrolled(device) = agent.step(&mut driver, &mut harness.agent_transport()) else {
        panic!("enrolled")
    };
    LonePc { agent, driver, device, windows, _state: state }
}

/// `WU-93`, `Q-240`: where nobody has made a Windows Update policy, the real server compiles the built-in values, and
/// both the real server and the real agent allow an operator restart request using the 30-minute built-in notice and
/// proactively name the boot.
#[test]
fn wu_93_a_real_server_and_a_real_agent_know_a_pc_that_no_policy_reaches() {
    use crate::patch::{RawBoot, RestartJudgement};
    use ownrmm_policy::UpdateSettings;
    use ownrmm_proto::api::{DeviceUpdatesResponse, JobState, RestartDeviceResponse};
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P32d5 No Policy").id;
    let LonePc { agent, driver, device, windows, _state } = lone_pc(&harness, &tenant, "p32d5-agent");
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment.boot = RawBoot::Absent;
        inside.next_boot = Some(Id::from_bytes([9; 16]));
    }
    let path = format!("/api/v1/tenants/{tenant}/devices/{device}/updates");
    let updates_of = || -> DeviceUpdatesResponse {
        let reply = operator_request(harness.operator_addr, "GET", &path, Some(&harness.session_cookie), None);
        assert_eq!(reply.status, 200);
        json::decode(&reply.body, 1 << 20).expect("its updates")
    };
    // The report comes after the policy, and says how many requests are left; the boot is named proactively.
    let is_told = || {
        updates_of().restarts_left == Some(4)
            && matches!(windows.0.lock().expect("machine").environment.boot, RawBoot::Is(_))
    };
    let (agent, driver) = run_agent_until(&harness, agent, driver, "a report and boot name", &is_told);
    let held = agent.store().policy().expect("a policy");
    assert!(held.windows_update().is_some() && !held.compiled.has_policy_for(WINDOWS_UPDATE_FAMILY));
    assert_eq!(agent.patch_engine().judge_restart(), RestartJudgement::Allowed(UpdateSettings::builtin_notice()));
    assert_eq!(updates_of().restart_refusal, None);

    // Operator restart succeeds end-to-end with no Windows Update policy assigned.
    let body = format!(r#"{{"request_id":"{}"}}"#, Id::from_bytes([0x40; 16]));
    let reply = operator_request(
        harness.operator_addr,
        "POST",
        &format!("/api/v1/tenants/{tenant}/devices/{device}/restart"),
        Some(&harness.session_cookie),
        Some(body.as_bytes()),
    );
    assert_eq!(reply.status, 201, "{}", String::from_utf8_lossy(&reply.body));
    let job_id = json::decode::<RestartDeviceResponse>(&reply.body, 65_536).expect("a job").job.id;
    let log = driver.inner.log.clone();
    let is_asked = || log.events().iter().any(|event| matches!(event, LogEvent::Restart { .. }));
    let (agent, mut driver) = run_agent_until(&harness, agent, driver, "restart with no policy", &is_asked);
    assert_eq!(driver.inner.restarts, [false]);
    assert_eq!(harness.get_job(&tenant, &job_id).summary.state, JobState::Running);
    drop(agent);

    windows.0.lock().expect("machine").environment.boot = RawBoot::Absent;
    driver.inner.enrollment_token = None;
    let agent = AgentLoop::open(restarting_config(), &driver).expect("an agent");
    let is_done = || harness.get_job(&tenant, &job_id).summary.state == JobState::Finished;
    let _ = run_agent_until(&harness, agent, driver, "restart finished", &is_done);
    assert_eq!(harness.get_job(&tenant, &job_id).summary.restart.expect("an end").result.as_deref(), Some("restarted"));
}

/// `P3.2d3`: from the operator's request to the call of Windows and, after the boot, back to the job, with the real server, its
/// database and the real agent loop. Nobody is signed in on this PC, and its policy restarts nothing by itself.
#[test]
fn wu_172_mt_261_pr_300_a_real_server_and_a_real_agent_restart_once() {
    use crate::patch::RawBoot;
    use ownrmm_proto::api::{DeviceUpdatesResponse, JobKind, JobState, RestartDeviceResponse};

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P32d3 Restart").id;
    let call = |method: &str, path: &str, body: &str| {
        let body = (method != "GET").then_some(body.as_bytes());
        let path = format!("/api/v1/tenants/{tenant}/{path}");
        operator_request(harness.operator_addr, method, &path, Some(&harness.session_cookie), body)
    };
    let text = |body: &[u8]| String::from_utf8_lossy(body).into_owned();
    let made = call(
        "POST",
        "policies",
        r#"{"family":"windows_update","name":"Patching","document":{"enforcement_mode":{"value":"enforce","locked":false},"restart_policy":{"value":"suppress","locked":false}}}"#,
    );
    assert_eq!(made.status, 201, "{}", text(&made.body));
    let Value::Object(policy) = json::parse(&made.body, 65_536).expect("a policy") else { panic!("no object") };
    let Some(Value::Str(policy)) = policy.get("id") else { panic!("no identifier") };
    harness.assign_tenant_policy(&tenant, &Id::parse(policy).expect("an identifier"), 1);

    let LonePc { agent, driver, device, windows, _state } = lone_pc(&harness, &tenant, "p32d3-agent");
    let updates_of = || -> DeviceUpdatesResponse {
        let reply = call("GET", &format!("devices/{device}/updates"), "");
        assert_eq!(reply.status, 200, "{}", text(&reply.body));
        json::decode(&reply.body, 1 << 20).expect("its updates")
    };
    let is_ready = || {
        let seen = updates_of();
        seen.can_restart && seen.restart_refusal.is_none() && seen.restarts_left == Some(4)
    };
    let (agent, driver) = run_agent_until(&harness, agent, driver, "a policy and a report", &is_ready);

    // The agent is away. The same request comes twice, and then another one.
    let ask = |byte: u8| {
        let body = format!(r#"{{"request_id":"{}"}}"#, Id::from_bytes([byte; 16]));
        call("POST", &format!("devices/{device}/restart"), &body)
    };
    let [first, again] = [ask(1), ask(1)].map(|reply| {
        assert_eq!(reply.status, 201, "{}", text(&reply.body));
        json::decode::<RestartDeviceResponse>(&reply.body, 65_536).expect("a job").job.id
    });
    assert_eq!(first, again);
    let second = ask(2);
    assert!(second.status == 409 && text(&second.body).contains("restart_open"), "{}", text(&second.body));

    let log = driver.inner.log.clone();
    let is_asked = || log.events().iter().any(|event| matches!(event, LogEvent::Restart { .. }));
    let (agent, mut driver) = run_agent_until(&harness, agent, driver, "the call of Windows", &is_asked);
    assert_eq!(driver.inner.restarts, [false], "{:?}", driver.inner.log.events());
    assert_eq!(harness.get_job(&tenant, &first).summary.state, JobState::Running, "nobody has seen a boot yet");
    drop(agent);

    // The PC boots, and the next agent says what came of it.
    windows.0.lock().expect("machine").environment.boot = RawBoot::Absent;
    driver.inner.enrollment_token = None;
    let agent = AgentLoop::open(restarting_config(), &driver).expect("an agent");
    let is_done = || harness.get_job(&tenant, &first).summary.state == JobState::Finished;
    let (_, driver) = run_agent_until(&harness, agent, driver, "an answer", &is_done);
    let summary = harness.get_job(&tenant, &first).summary;
    assert_eq!(summary.kind, JobKind::Restart);
    let end = summary.restart.expect("an end");
    assert_eq!((end.result.as_deref(), end.reason), (Some("restarted"), None));
    assert_eq!(driver.inner.restarts, [false], "once");
}

/// `P4.6c1`: from the operator's signature to the result, with the real server, its database and the real agent loop.
#[test]
fn si_29_si_34_mt_166_pr_203_a_real_server_delivers_what_was_signed_and_makes_nothing_unsigned() {
    use ownrmm_proto::api::{CreatedScript, CreatedSigningRequest, DeviceSignedModeInfo, TrustPcsDownload};
    use ownrmm_proto::intent::{
        Containment, KeyEntry, KeyListDraft, KeyListFile, NewRoot, SecretSalt, SignedTrustChange, SigningCode,
        SigningRequest, TrustAnchor, TrustChange, TrustChangesFile, TrustPcsFile,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let call = |method: &str, path: &str, cookie: Option<&str>, body: &str| {
        let body = (method != "GET").then_some(body.as_bytes());
        operator_request(harness.operator_addr, method, path, cookie, body)
    };
    let cookie = Some(harness.session_cookie.as_str());
    let tenant = harness.create_tenant("P46c Signed Scripts").id;
    let site = harness.create_site(&tenant, "Lab Site");
    let token = harness.create_enrollment_token(&tenant, &site.id, 1);

    // The root key, the operator's key, and a list that names it.
    let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[1; 32]);
    let operator = SigningKey::from_seed(KeyFamily::Operator, &[2; 32]);
    let anchor = TrustAnchor::new(tenant.clone(), root.public_key(), 1).expect("an anchor");
    let now_ms = SystemWallClock.unix_ms();
    let draft = KeyListDraft {
        tenant_id: tenant.clone(),
        serial: 1,
        signed_ms: now_ms,
        expires_ms: now_ms + 90 * 86_400_000,
        keys: vec![KeyEntry::for_scripts(&operator.public_key(), "Ada")],
    };
    let file = KeyListFile::new(anchor.clone(), draft.sign(&root).expect("a list")).expect("a file");
    let file = BTreeMap::from([("file", file.to_text().expect("text"))]);
    let file = String::from_utf8(json::encode(&file, 65_536).expect("json")).expect("text");
    let body = file.replacen('{', r#"{"replace_root":false,"#, 1);
    let stored = call("PUT", &format!("/api/v1/tenants/{tenant}/signing"), cookie, &body);
    assert_eq!(stored.status, 200, "{}", String::from_utf8_lossy(&stored.body));

    // A PC that joined with its installation.
    let state_dir = TempDir::new("ownrmm-p46c-real");
    let open_driver = || {
        let driver = RealFsSimDriver::new(state_dir.path.clone(), "RECEPTION-1");
        driver.set_trust_text(&crate::trust::TrustText::Line(anchor.to_string())).expect("a configuration");
        driver
    };
    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    let mut driver = open_driver();
    crate::trust::TrustRecord::joining(anchor.clone(), None, None, 0)
        .write(driver.storage(), driver.rng(), 0)
        .expect("a record");
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&token.token).expect("a token"));
    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("an agent");
    let mut transport = harness.agent_transport();
    assert!(matches!(agent.step(&mut driver, &mut transport), LoopStep::Enrolled(_)));
    let IdentityState::Enrolled { device_id: device, .. } = agent.store().identity().clone() else {
        panic!("not enrolled");
    };
    let state = || {
        let reply = call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}/signed-mode"), cookie, "");
        json::decode::<DeviceSignedModeInfo>(&reply.body, 4096).expect("a state").state
    };

    // Outside the setting the server sends what nobody signed, and the PC refuses it.
    let unsigned = harness.run_adhoc_job(&tenant, &device, "Write-Output unsigned").jobs[0].id.clone();
    let (agent, driver) = run_agent_until(&harness, agent, driver, "it is contained and has refused", &|| {
        state() == Containment::Contained && harness.get_job(&tenant, &unsigned).summary.state == JobState::Refused
    });
    let refused = harness.get_job(&tenant, &unsigned);
    assert_eq!(refused.check_reason.as_deref(), Some("unsigned"), "MT-167");
    assert_eq!(driver.inner.processes.launch_counts.values().sum::<u64>(), 0);

    // With it, the server makes no such job at all (SI-34).
    let mode = format!("/api/v1/tenants/{tenant}/signed-mode");
    assert_eq!(call("PUT", &mode, cookie, r#"{"required":true}"#).status, 200);
    let ad_hoc = format!(
        r#"{{"request_id":"{}","device_ids":["{device}"],"interpreter":"powershell","body":"whoami","args":[],"env":{{}},"secret_env":[],"stdin":null,"timeout_s":30,"output_cap_bytes":1000,"expires_in_s":3600}}"#,
        random_uuid()
    );
    let reply = call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), cookie, &ad_hoc);
    assert_eq!(reply.status, 409, "{}", String::from_utf8_lossy(&reply.body));
    assert!(contains_subslice(&reply.body, b"signature_required"));

    // The operator signs a library script with a secret, and the console starts it.
    let script = r#"{"name":"Restart","description":"","interpreter":"powershell","body":"Restart-Service $env:SERVICE","parameters":[{"name":"SERVICE","type":"string","required":true,"secret":false},{"name":"PASSWORD","type":"string","required":true,"secret":true}],"os_families":["windows"],"timeout_s":60,"output_cap_bytes":65536}"#;
    let reply = call("POST", &format!("/api/v1/tenants/{tenant}/scripts"), cookie, script);
    assert_eq!(reply.status, 201, "{}", String::from_utf8_lossy(&reply.body));
    let version = json::decode::<CreatedScript>(&reply.body, 65_536).expect("a script").version.id;
    let requests = format!("/api/v1/tenants/{tenant}/signing-requests");
    let sign = || {
        let run = format!(
            r#"{{"request_id":"{}","library":"tenant","script_version_id":"{version}","device_ids":["{device}"],"parameters":{{"SERVICE":"Spooler"}},"timeout_s":null,"output_cap_bytes":null,"expires_in_s":86400}}"#,
            random_uuid()
        );
        let reply = call("POST", &requests, cookie, &run);
        assert_eq!(reply.status, 201, "{}", String::from_utf8_lossy(&reply.body));
        let made: CreatedSigningRequest = json::decode(&reply.body, 4096).expect("a request");
        let reply = call("POST", "/api/v1/signing/open", None, &format!(r#"{{"code":"{}"}}"#, made.code));
        let shown: SigningRequest = json::decode(&reply.body, 4 << 20).expect("what is shown");
        let secrets = BTreeMap::from([("PASSWORD".to_owned(), "marker-secret".to_owned())]);
        let code = SigningCode::parse(&made.code).expect("a code");
        let salts = [SecretSalt(ownrmm_proto::encoding::FixedBytes([7; 32]))];
        let signed = shown.sign(&operator, &code, SystemWallClock.unix_ms(), secrets, &salts).expect("signed");
        let signed = String::from_utf8(json::encode(&signed, 4 << 20).expect("json")).expect("text");
        assert!(call("POST", "/api/v1/signing/submit", None, &signed).status < 300);
        let reply = call("POST", &format!("{requests}/{}/run", made.id), cookie, "{}");
        assert_eq!(reply.status, 201, "{}", String::from_utf8_lossy(&reply.body));
        json::decode::<CreatedJobs>(&reply.body, 65_536).expect("jobs").jobs[0].id.clone()
    };
    let job = sign();
    let (_, mut driver) = (agent, driver);
    driver.inner.processes.push_plan(SimulatedProcessPlan::Run {
        output: vec![SpooledOutputChunk { stream: Stream::Stdout, data: b"done".to_vec() }],
        exit_after_ms: Some(0),
        exit: ProcessExit::Exited(0),
    });
    let seen = Arc::new(Mutex::new(None));
    let sees = Arc::clone(&seen);
    driver.inner.processes.on_spawn_once(move |spec| *sees.lock().expect("seen") = Some(spec.env.clone()));
    // A new process of the agent, which reads its record and its list from the disk.
    let agent = AgentLoop::open(cfg, &driver).expect("open again");
    let (agent, driver) = run_agent_until(&harness, agent, driver, "the signed script has run", &|| {
        harness.get_job(&tenant, &job).summary.state == JobState::Finished
    });
    let done = harness.get_job(&tenant, &job);
    assert_eq!((done.summary.exit_code, done.output_bytes, done.check_reason), (Some(0), Some(4), None));
    let env = seen.lock().expect("seen").take().expect("a process");
    assert_eq!(env.get("PASSWORD").map(String::as_str), Some("marker-secret"));
    assert_eq!(driver.inner.processes.launch_counts.values().sum::<u64>(), 1);
    assert!(!harness.server_log_snapshot().contains("marker-secret"), "PR-144");

    // `P4.6b2`: the root holder gives the PC another root key, and then lets it leave, both from far away (PR-207).
    let new_root = SigningKey::from_seed(KeyFamily::TenantRoot, &[3; 32]);
    let now_ms = SystemWallClock.unix_ms();
    let draft = KeyListDraft {
        tenant_id: tenant.clone(),
        serial: 1,
        signed_ms: now_ms,
        expires_ms: now_ms + 90 * 86_400_000,
        keys: vec![KeyEntry::for_scripts(&operator.public_key(), "Ada")],
    };
    let new_anchor = TrustAnchor::new(tenant.clone(), new_root.public_key(), 1).expect("an anchor");
    let file = KeyListFile::new(new_anchor.clone(), draft.sign(&new_root).expect("a list")).expect("a file");
    let in_json = |text: String| {
        String::from_utf8(json::encode(&BTreeMap::from([("file", text)]), 65_536).expect("json")).expect("text")
    };
    let body = in_json(file.to_text().expect("text")).replacen('{', r#"{"replace_root":true,"#, 1);
    let reply = call("PUT", &format!("/api/v1/tenants/{tenant}/signing"), cookie, &body);
    assert_eq!(reply.status, 200, "{}", String::from_utf8_lossy(&reply.body));
    assert_eq!(state(), Containment::OtherAnchor, "the server's list is another one, and nothing changed on the PC");
    let store = |signer: &SigningKey, new_root: Option<NewRoot>, serial: u64| {
        let download = call("GET", &format!("/api/v1/tenants/{tenant}/trust-changes/pcs"), cookie, "");
        let download: TrustPcsDownload = json::decode(&download.body, 65_536).expect("a download");
        let offered = TrustPcsFile::parse(&download.file).expect("the PCs");
        assert_eq!(offered.pcs[0].root_key_id, signer.public_key().key_id(), "what the PC reported");
        let now_ms = SystemWallClock.unix_ms();
        let change = TrustChange {
            tenant_id: tenant.clone(),
            target: offered.pcs[0].target.clone(),
            serial,
            signed_ms: now_ms,
            expires_ms: now_ms + 86_400_000,
            new_root,
        };
        let signed = SignedTrustChange::read(change.sign(signer).expect("signed")).expect("a change");
        let file = TrustChangesFile::new(vec![signed]).expect("a file").to_text().expect("text");
        let reply = call("POST", &format!("/api/v1/tenants/{tenant}/trust-changes"), cookie, &in_json(file));
        assert_eq!(reply.status, 200, "{}", String::from_utf8_lossy(&reply.body));
        assert!(contains_subslice(&reply.body, br#""stored":1"#), "{}", String::from_utf8_lossy(&reply.body));
    };
    store(&root, Some(NewRoot { root: new_root.public_key(), min_list_serial: 1 }), 100);
    let (agent, driver) = run_agent_until(&harness, agent, driver, "it trusts the new key and has its list", &|| {
        state() == Containment::Contained
    });
    let held = agent.trust().anchor().expect("an anchor");
    assert!(crate::trust::same_trust(held, &new_anchor));
    store(&new_root, None, 101);
    let (agent, _) = run_agent_until(&harness, agent, driver, "it has left", &|| state() == Containment::NotInMode);
    assert!(agent.trust().allows_unsigned());
}

// ---------------------------------------------------------------------------------------------------------
// Combined agent + real-server daily services proofs (`P1.6f`, `P2.6c`, `IN-9`, `IN-10`, `IN-15`,
// `PR-53`, `PR-146`, `PR-163`..`PR-167`, `AL-4`, `AL-6`, `AL-8`, `AL-11`, `MT-109`, `MT-131`, `MT-152`,
// `Q-250`, `Q-253`).
//
// Clock model: `ownrmm-server` runs as a real subprocess on the system wall clock, and `RealFsSimDriver`
// runs with `skip_sleep = false` and zero monotonic fast-forwarding (`mono.offset_ms == 0`), so the agent's
// PR-53 estimator and server clock advance together in real time. A shortened test-only
// `inventory_full_refresh_interval_ms` (computed from real elapsed time since `last_full_refresh_server_ms`)
// proves the live peer contract because `IN-9` checks strict monotonic cycle ordering and `AL-11` uses
// `debounce_ms = 0`, `recovery_ms = 0`, and `stale_after_ms = 190_080_000`. Whole-day 86,400,000 ms timer
// boundaries are proved separately by `p1_6f_real_server_inventory_delivery_unchanged_daily_refresh_and_lost_ack_offline_double_change`,
// `tests/inventory_delivery.rs` (24-hour agent boundary), and `ownrmm-server`'s `tests/service_alerts.rs`
// (86,400,000 ms stopped-Wall server cases). Native Windows runtime remains separate.
// ---------------------------------------------------------------------------------------------------------

fn make_multi_chunk_services_fixture(
    eventlog_state: ownrmm_proto::inventory::ServiceState,
    bfe_start: ownrmm_proto::inventory::ServiceStartType,
) -> (ownrmm_proto::inventory::ServicesInventory, Sha256Hex) {
    use ownrmm_proto::inventory::{
        INVENTORY_CHUNK_BYTES, InventorySection, InventorySectionData, Observed, ServiceInfo, ServiceStartType,
        ServiceState, ServicesInventory, section_hash,
    };

    let make_svc = |name: String, state: ServiceState, start_type: ServiceStartType| ServiceInfo {
        display_name: format!("OwnRMM Service Fixture {name}"),
        name,
        state,
        start_type,
        account: Some("LocalSystem".to_owned()),
        executable_path: Some(r"C:\Windows\System32\svchost.exe".to_owned()),
    };

    let mut services = Vec::with_capacity(262);
    // Names `Ahead000`..`Ahead259` sort before `EventLog` in UTF-8 byte order (IN-5), pushing
    // `EventLog` past the first 32,768-byte chunk.
    for i in 0..260 {
        services.push(make_svc(format!("Ahead{i:03}"), ServiceState::Running, ServiceStartType::Manual));
    }
    services.push(make_svc("BFE".to_owned(), ServiceState::Running, bfe_start));
    services.push(make_svc("EventLog".to_owned(), eventlog_state, ServiceStartType::Auto));

    let mut data = InventorySectionData::Services(Box::new(ServicesInventory { services: Observed::ok(services) }));
    data.canonicalize();
    let canonical = data.canonical_bytes().expect("canonical multi-chunk services");
    assert!(canonical.len() > INVENTORY_CHUNK_BYTES, "services fixture must span > 1 chunk ({} B)", canonical.len());
    assert!(
        !contains_subslice(&canonical[..INVENTORY_CHUNK_BYTES], b"EventLog"),
        "EventLog must lie wholly beyond chunk 0"
    );
    assert!(contains_subslice(&canonical[INVENTORY_CHUNK_BYTES..], b"EventLog"), "EventLog must appear in chunk 1+");
    let sha = section_hash(InventorySection::Services, &canonical);
    let InventorySectionData::Services(inv) = data else { unreachable!() };
    (*inv, sha)
}

fn service_watch_dedup_key(device_id: &Id, service_name: &str) -> String {
    format!("service_state:{device_id}:{}", ownrmm_proto::alert::alert_dedup_hash(&service_name.to_ascii_lowercase()))
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct MonitorStateRow {
    phase: String,
    consecutive_fail: i32,
    consecutive_ok: i32,
    last_observation_key: Option<String>,
    last_observed_at_ms: Option<u64>,
    stale_due_at_ms: Option<u64>,
    alert_id: Option<String>,
}

fn query_monitor_state(harness: &RealServerHarness, tenant_id: &Id, dedup_key: &str) -> Option<MonitorStateRow> {
    let sql = format!(
        "SELECT phase, consecutive_fail, consecutive_ok, \
                COALESCE(last_observation_key, ''), \
                COALESCE((extract(epoch FROM last_observed_at) * 1000)::bigint::text, ''), \
                COALESCE((extract(epoch FROM stale_due_at) * 1000)::bigint::text, ''), \
                COALESCE(alert_id::text, '') \
         FROM app.monitor_states \
         WHERE tenant_id = '{tenant_id}' AND dedup_key = '{dedup_key}'"
    );
    harness.query_db_lines(&sql).into_iter().next().map(|line| {
        let p: Vec<&str> = line.split('|').collect();
        assert_eq!(p.len(), 7, "unexpected monitor_states row: {line}");
        MonitorStateRow {
            phase: p[0].to_owned(),
            consecutive_fail: p[1].parse().expect("consecutive_fail"),
            consecutive_ok: p[2].parse().expect("consecutive_ok"),
            last_observation_key: (!p[3].is_empty()).then(|| p[3].to_owned()),
            last_observed_at_ms: (!p[4].is_empty()).then(|| p[4].parse().expect("last_observed_at_ms")),
            stale_due_at_ms: (!p[5].is_empty()).then(|| p[5].parse().expect("stale_due_at_ms")),
            alert_id: (!p[6].is_empty()).then(|| p[6].to_owned()),
        }
    })
}

fn query_services_inventory_row(harness: &RealServerHarness, tenant_id: &Id, device_id: &Id) -> String {
    let sql = format!(
        "SELECT id::text, xmin::text, generation, encode(section_sha256, 'hex'), \
                (extract(epoch FROM collected_at) * 1000)::bigint::text, \
                (extract(epoch FROM received_at) * 1000)::bigint::text, \
                time_source \
         FROM app.device_inventory_current \
         WHERE tenant_id = '{tenant_id}' AND device_id = '{device_id}' AND section = 'services'"
    );
    harness.query_db_lines(&sql).into_iter().next().expect("services inventory row")
}

fn set_q250_write_guards(harness: &RealServerHarness, enable: bool) {
    const GUARDED_TABLES: &[&str] = &[
        "device_inventory_current",
        "device_inventory_history",
        "device_installed_software",
        "sites",
        "tenants",
        "alert_deliveries",
    ];
    if enable {
        let mut sql = String::from(
            "CREATE OR REPLACE FUNCTION app.test_q250_refuse_write() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'Q-250/MT-109 forbidden write on %', TG_TABLE_NAME USING ERRCODE = '23514'; END; \
             $$ LANGUAGE plpgsql;\n",
        );
        for table in GUARDED_TABLES {
            sql.push_str(&format!(
                "DROP TRIGGER IF EXISTS test_q250_guard_{table} ON app.{table};\n\
                 CREATE TRIGGER test_q250_guard_{table} \
                 BEFORE INSERT OR UPDATE OR DELETE ON app.{table} \
                 FOR EACH ROW EXECUTE FUNCTION app.test_q250_refuse_write();\n"
            ));
        }
        harness.exec_db(&sql);
    } else {
        let mut sql = String::new();
        for table in GUARDED_TABLES {
            sql.push_str(&format!("DROP TRIGGER IF EXISTS test_q250_guard_{table} ON app.{table};\n"));
        }
        harness.exec_db(&sql);
    }
}

fn set_rule_occurrence_fail_trigger(harness: &RealServerHarness, enable: bool) {
    if enable {
        harness.exec_db(
            "CREATE OR REPLACE FUNCTION app.test_mt152_fail_rule_occurrence() RETURNS trigger AS $$ \
             BEGIN RAISE EXCEPTION 'forced MT-152 rule_occurrences failure' USING ERRCODE = '23514'; END; \
             $$ LANGUAGE plpgsql;\n\
             DROP TRIGGER IF EXISTS test_mt152_fail_rule_occurrence ON app.rule_occurrences;\n\
             CREATE TRIGGER test_mt152_fail_rule_occurrence \
             BEFORE INSERT ON app.rule_occurrences \
             FOR EACH ROW EXECUTE FUNCTION app.test_mt152_fail_rule_occurrence();",
        );
    } else {
        harness.exec_db("DROP TRIGGER IF EXISTS test_mt152_fail_rule_occurrence ON app.rule_occurrences;");
    }
}

fn decoded_client_frames(proxy: &TlsAgentProxy) -> Vec<Framed<ownrmm_proto::channel::AgentFrame>> {
    proxy
        .captured_client_ws_frames()
        .into_iter()
        .filter_map(|raw| ownrmm_proto::channel::decode_agent_frame(&raw, &EffectiveLimits::BUILT_IN).ok())
        .collect()
}

fn decoded_server_frames(proxy: &TlsAgentProxy) -> Vec<Framed<ServerFrame>> {
    proxy
        .captured_server_ws_frames()
        .into_iter()
        .filter_map(|raw| ownrmm_proto::channel::decode_server_frame(&raw, &EffectiveLimits::BUILT_IN).ok())
        .collect()
}

fn run_agent_fast_until(
    harness: &RealServerHarness,
    mut agent: AgentLoop,
    mut driver: RealFsSimDriver,
    what: &str,
    done: &dyn Fn() -> bool,
) -> (AgentLoop, RealFsSimDriver) {
    let stop = Arc::clone(&driver.inner.shutdown_requested);
    stop.store(false, Ordering::SeqCst);
    let mut transport = harness.agent_transport();
    let running = thread::spawn(move || {
        agent.run(&mut driver, &mut transport);
        (agent, driver)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !done() && Instant::now() < deadline {
        thread::sleep(Duration::from_millis(20));
    }
    let reached = done();
    stop.store(true, Ordering::SeqCst);
    let (agent, driver) = running.join().expect("join agent thread");
    driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
    assert!(reached, "{what}: {:?}", driver.inner.log.events());
    (agent, driver)
}

/// Computes a shortened test-only refresh interval (`>= 1000 ms`) so a live connected agent waits
/// ~250 ms of real elapsed time after `welcome` before starting the next scheduled daily pass, while
/// leaving >= 1 s before any subsequent pass so tests can stop cleanly without races.
fn live_daily_interval_ms(agent: &AgentLoop) -> u64 {
    let last = agent.store().inventory().last_full_refresh_server_ms().expect("baseline full refresh time");
    let elapsed = SystemWallClock.unix_ms().saturating_sub(last);
    elapsed.saturating_add(250).max(1_000)
}

#[test]
fn p1_6f_p2_6c_real_server_daily_services_open_q250_q253_rollback_and_retries() {
    use ownrmm_proto::alert::{AlertEventKind, AlertState, alert_event_id, alert_incident_id};
    use ownrmm_proto::api::RuleRunTrigger;
    use ownrmm_proto::channel::AgentFrame;
    use ownrmm_proto::inventory::{
        InventoryAckStatus, InventorySection, InventorySectionData, ServiceStartType, ServiceState,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("F091 Daily Open Rollback Retries");
    let site = harness.create_site(&tenant.id, "Lab Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);

    // Create two matching enabled service_state rules plus disabled and unrelated controls (Q-253, MT-152).
    let script = harness.create_script(&tenant.id, "F091 Fixture", "Write-Output ok");
    let rule_enabled_1 =
        harness.create_alert_rule(&tenant.id, "svc-open-1", &script.version.id, "service_state", true).summary.id;
    let rule_enabled_2 =
        harness.create_alert_rule(&tenant.id, "svc-open-2", &script.version.id, "service_state", true).summary.id;
    let rule_disabled =
        harness.create_alert_rule(&tenant.id, "svc-off", &script.version.id, "service_state", false).summary.id;
    let rule_other =
        harness.create_alert_rule(&tenant.id, "disk-other", &script.version.id, "disk_space", true).summary.id;

    let (svc_stopped, svc_stopped_sha) =
        make_multi_chunk_services_fixture(ServiceState::Stopped, ServiceStartType::Auto);

    let state_dir = TempDir::new("ownrmm-f091-open");
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "f091-open-agent");
    driver.skip_sleep = false; // Keep agent monotonic clock strictly aligned 1:1 with real server clock.
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));
    driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_stopped)));

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.inventory_full_refresh_interval_ms = crate::inventory::DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS;

    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open agent");
    let mut transport = harness.agent_transport();
    let LoopStep::Enrolled(device_id) = agent.step(&mut driver, &mut transport) else {
        panic!("expected Enrolled");
    };
    let dedup_key = service_watch_dedup_key(&device_id, "EventLog");
    let expected_alert_id = alert_incident_id(&tenant.id, &dedup_key, 1);

    // 1. Initial G1 (Stopped EventLog beyond chunk 0) -> multi-chunk accepted -> Debouncing(1), 0 alerts.
    let shared_log = driver.inner.log.clone();
    let (mut agent, mut driver) = run_agent_fast_until(&harness, agent, driver, "initial 7 sections", &|| {
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::InventoryDelivered { .. })).count() == 7
    });
    assert_eq!(agent.store().inventory().pending_count(), 0);
    assert!(agent.store().inventory().last_full_refresh_server_ms().is_some());

    let inv_g1 = harness.get_device_inventory(&tenant.id, &device_id).services.expect("services");
    assert_eq!(inv_g1.generation, 1);
    assert_eq!(inv_g1.section_sha256, svc_stopped_sha);
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 1);
    let monitor_g1 = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("EventLog monitor");
    assert_eq!(
        (monitor_g1.phase.as_str(), monitor_g1.consecutive_fail, monitor_g1.alert_id.as_deref()),
        ("debouncing", 1, None)
    );
    assert_eq!(
        monitor_g1.last_observation_key.as_deref(),
        Some(format!("inventory:services:1:{svc_stopped_sha}").as_str())
    );
    assert!(harness.get_alerts(&tenant.id, "kind=service_state").alerts.is_empty());

    // Verify on real wire that G1 uploaded >= 2 chunks (EventLog beyond chunk 0) and received `accepted`.
    let init_client = decoded_client_frames(&harness.proxy);
    let init_svc_chunks: Vec<u16> = init_client
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::InventoryChunk(c) if c.section == InventorySection::Services => Some(c.chunk_index),
            _ => None,
        })
        .collect();
    assert!(init_svc_chunks.len() >= 2 && init_svc_chunks.contains(&0) && init_svc_chunks.contains(&1));
    assert!(!init_client.iter().any(|f| matches!(f.frame, AgentFrame::InventoryDailyServices(_))));

    let g1_row_snapshot = query_services_inventory_row(&harness, &tenant.id, &device_id);

    // 2. Unmarked control on BOTH-negotiated connection: manual force refresh (`CollectionKind::Force`)
    //    MUST send plain `inventory.chunk` (never `inventory.daily_services`) and MUST NOT open the alert!
    harness.proxy.clear_ws_frames();
    assert!(agent.collect_inventory_now(&mut driver, true));
    let (agent, mut driver) = run_agent_fast_until(&harness, agent, driver, "manual force refresh unchanged", &|| {
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. })).count()
            == 7
    });
    let force_client = decoded_client_frames(&harness.proxy);
    assert!(
        !force_client.iter().any(|f| matches!(f.frame, AgentFrame::InventoryDailyServices(_))),
        "IN-9: manual force refresh must never emit inventory.daily_services"
    );
    assert!(
        force_client
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::InventoryChunk(c) if c.section == InventorySection::Services && c.chunk_index == 0)),
        "manual force refresh must probe services chunk 0 with plain inventory.chunk"
    );
    assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key), Some(monitor_g1.clone()));
    assert!(harness.get_alerts(&tenant.id, "kind=service_state").alerts.is_empty());
    assert_eq!(query_services_inventory_row(&harness, &tenant.id, &device_id), g1_row_snapshot);

    // 3. Q-250 write guards + Q-253 rule-occurrence failure -> rollback + 1001 close + partial completion
    //    preserved across process restart + reconnect preserving first live `cycle_ms`!
    set_q250_write_guards(&harness, true);
    set_rule_occurrence_fail_trigger(&harness, true);
    harness.proxy.clear_ws_frames();

    let mut daily_cfg = cfg.clone();
    daily_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
    drop(agent);
    let mut agent = AgentLoop::open(daily_cfg.clone(), &driver).expect("reopen agent for daily pass");

    let step_log = driver.inner.log.clone();
    let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
    let mut step_transport = harness.agent_transport();
    let step_handle = thread::spawn(move || {
        let step = agent.step(&mut driver, &mut step_transport);
        (agent, driver, step)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !step_log
        .events()
        .iter()
        .any(|e| matches!(e, LogEvent::ChannelEnded { ending: ConnectionEnding::CloseCode(1001), .. }))
    {
        assert!(Instant::now() < deadline, "timed out waiting for 1001 close on forced rule_occurrences rollback");
        thread::sleep(Duration::from_millis(20));
    }
    stop_flag.store(true, Ordering::SeqCst);
    let (agent, driver, step_res) = step_handle.join().expect("join 1001 step");
    driver.inner.shutdown_requested.store(false, Ordering::SeqCst);
    assert!(
        matches!(step_res, LoopStep::SessionEnded { ending: ConnectionEnding::CloseCode(1001), .. }),
        "PR-165/Q-253: forced rule_occurrences error must close channel with 1001, got {step_res:?}"
    );

    // Verify wire frames from the failed pass: earlier sections succeeded (partial completion), services sent
    // `inventory.daily_services` with `cycle_ms`, and ZERO `inventory.ack` was sent for services!
    let failed_client = decoded_client_frames(&harness.proxy);
    let failed_server = decoded_server_frames(&harness.proxy);
    let first_daily = failed_client
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some((f.seq, d.clone())),
            _ => None,
        })
        .expect("agent must have sent inventory.daily_services");
    let first_cycle_ms = first_daily.1.cycle_ms;
    assert_eq!(first_daily.1.chunk.generation, 1);
    assert_eq!(first_daily.1.chunk.section_sha256, svc_stopped_sha);
    assert_eq!(first_daily.1.chunk.chunk_index, 0);
    assert!(first_cycle_ms > inv_g1.collected_at_ms);
    assert!(
        !failed_server
            .iter()
            .any(|f| matches!(&f.frame, ServerFrame::InventoryAck(a) if a.section == InventorySection::Services)),
        "PR-165: server must NOT send inventory.ack when rule_occurrences fails"
    );
    // Verify complete transaction rollback on PostgreSQL + Operator API:
    assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key), Some(monitor_g1.clone()));
    assert!(harness.get_alerts(&tenant.id, "kind=service_state").alerts.is_empty());
    for rule_id in [&rule_enabled_1, &rule_enabled_2, &rule_disabled, &rule_other] {
        assert!(harness.get_rule_runs(&tenant.id, rule_id).items.is_empty(), "rolled-back pass must leave 0 rule runs");
    }

    // Drop ONLY the rule_occurrences failure trigger (keep Q-250 write guards ACTIVE!).
    // Restart `AgentLoop` completely from disk to prove `cycle_ms` and partial pass survive restart!
    set_rule_occurrence_fail_trigger(&harness, false);
    harness.proxy.clear_ws_frames();
    drop(agent);
    let reopened = AgentLoop::open(daily_cfg.clone(), &driver).expect("reopen agent after 1001 rollback");
    let unchanged_before_recover = shared_log
        .events()
        .iter()
        .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
        .count();
    let (agent, driver) = run_agent_fast_until(&harness, reopened, driver, "restarted daily pass completes", &|| {
        let alerts = harness.get_alerts(&tenant.id, "kind=service_state");
        alerts.alerts.len() == 1
            && shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count()
                >= unchanged_before_recover + 3 // services + accounts + readiness remaining from partial pass
    });
    assert_eq!(agent.store().inventory().pending_count(), 0);

    // Verify wire frames: agent preserved `first_cycle_ms`, sent ONLY chunk 0 (no chunk 1), and received
    // real `inventory.ack { status: unchanged, accepted_generation: Some(1) }` matching `seq`!
    let rec_client = decoded_client_frames(&harness.proxy);
    let rec_server = decoded_server_frames(&harness.proxy);
    let (rec_seq, rec_daily) = rec_client
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some((f.seq, d.clone())),
            _ => None,
        })
        .expect("reconnected agent must send inventory.daily_services");
    assert_eq!(rec_daily.cycle_ms, first_cycle_ms, "IN-9: first live cycle_ms must be preserved across restart");
    assert!(
        rec_daily.chunk.collected_at_ms >= first_cycle_ms,
        "IN-10: fresh live reading must have collected_at_ms >= cycle_ms"
    );
    assert!(
        !rec_client
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::InventoryChunk(c) if c.section == InventorySection::Services)),
        "IN-9: exact unchanged daily services must not send chunk 1+"
    );
    let rec_ack = rec_server
        .iter()
        .find_map(|f| match &f.frame {
            ServerFrame::InventoryAck(a) if a.section == InventorySection::Services => Some((f.re, a.clone())),
            _ => None,
        })
        .expect("server must send real inventory.ack for services");
    assert_eq!(rec_ack.0, Some(rec_seq));
    assert_eq!(rec_ack.1.status, InventoryAckStatus::Unchanged);
    assert_eq!(rec_ack.1.accepted_generation, Some(1));

    // Verify opened incident via Operator API, PostgreSQL monitor_states, MT-152 rule runs, and Q-250 unchanged inventory!
    let alert_list = harness.get_alerts(&tenant.id, "kind=service_state");
    assert_eq!(alert_list.alerts.len(), 1);
    let alert = &alert_list.alerts[0];
    assert_eq!(alert.id, expected_alert_id);
    assert_eq!(alert.state, AlertState::Open);
    assert_eq!(alert.occurrences, 1);
    assert!(!alert.observation_stale);
    assert_eq!(alert.last_event_id, Some(alert_event_id(&tenant.id, &expected_alert_id, 1)));
    let detail = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(detail.events.len(), 1);
    assert_eq!(detail.events[0].event_kind, AlertEventKind::Opened);

    let monitor_open = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("open monitor");
    assert_eq!(monitor_open.phase, "open");
    assert_eq!((monitor_open.consecutive_fail, monitor_open.consecutive_ok), (0, 0));
    assert_eq!(
        monitor_open.last_observation_key.as_deref(),
        Some(format!("sd:1:{svc_stopped_sha}:{first_cycle_ms}").as_str())
    );
    assert_eq!(monitor_open.last_observed_at_ms, Some(rec_daily.chunk.collected_at_ms));
    assert_eq!(monitor_open.alert_id.as_deref(), Some(expected_alert_id.as_str()));

    for enabled_rule in [&rule_enabled_1, &rule_enabled_2] {
        let runs = harness.get_rule_runs(&tenant.id, enabled_rule);
        assert_eq!(runs.items.len(), 1, "Q-253/MT-152: enabled service_state rule must record 1 occurrence");
        assert_eq!(
            runs.items[0].trigger,
            RuleRunTrigger::Alert { device_id: device_id.clone(), alert_id: expected_alert_id.clone() }
        );
    }
    assert!(harness.get_rule_runs(&tenant.id, &rule_disabled).items.is_empty(), "disabled rule must stay at 0");
    assert!(harness.get_rule_runs(&tenant.id, &rule_other).items.is_empty(), "unrelated kind rule must stay at 0");
    assert_eq!(query_services_inventory_row(&harness, &tenant.id, &device_id), g1_row_snapshot);
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 1);

    // 4. Same-connection delayed reply + retry (proxy holds `inventory.ack` for `services` preserving
    //    PR-55 sequence order until the agent retransmits `inventory.daily_services` on the SAME connection):
    //    agent ignores the late original `re` (PR-164), server handles the retry idempotently with zero extra
    //    observation, and exact incident identity / rule runs are preserved on the single session!
    harness.proxy.clear_ws_frames();
    harness.proxy.arm_hold_server_ws_frame_until_retry_once(
        vec![
            b"\"t\":\"inventory.ack\"".to_vec(),
            b"\"section\":\"services\"".to_vec(),
            b"\"status\":\"unchanged\"".to_vec(),
        ],
        vec![b"\"t\":\"inventory.daily_services\"".to_vec()],
    );
    let mut retry_cfg = cfg.clone();
    retry_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
    retry_cfg.inventory_ack_timeout_ms = 1_000;
    drop(agent);
    let agent = AgentLoop::open(retry_cfg, &driver).expect("reopen for same-conn retry");
    let sessions_before_same_conn =
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count();
    let unchanged_before_same_conn = shared_log
        .events()
        .iter()
        .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
        .count();
    let (agent, mut driver) = run_agent_fast_until(&harness, agent, driver, "same-connection retry acked", &|| {
        harness.proxy.did_release_held_server_frame_on_retry()
            && shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count()
                >= unchanged_before_same_conn + 7
    });
    assert_eq!(
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count(),
        sessions_before_same_conn + 1,
        "same-connection retry must complete on one authenticated session with zero disconnects"
    );
    let same_conn_client = decoded_client_frames(&harness.proxy);
    let same_conn_server = decoded_server_frames(&harness.proxy);
    let daily_sent: Vec<(u64, ownrmm_proto::inventory::InventoryDailyServices)> = same_conn_client
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some((f.seq, d.clone())),
            _ => None,
        })
        .collect();
    assert!(
        daily_sent.len() >= 2,
        "same-connection delayed ack must produce at least 1 retransmission (got {})",
        daily_sent.len()
    );
    for pair in daily_sent.windows(2) {
        assert!(pair[1].0 > pair[0].0, "retransmission must carry a strictly increasing seq");
    }
    for (_, retry) in &daily_sent[1..] {
        assert_eq!(retry.cycle_ms, daily_sent[0].1.cycle_ms, "retry must preserve exact cycle_ms");
        assert_eq!(
            retry.chunk.collected_at_ms, daily_sent[0].1.chunk.collected_at_ms,
            "IN-10: retry must preserve exact collected_at_ms"
        );
        assert_eq!(retry.chunk.generation, daily_sent[0].1.chunk.generation);
        assert_eq!(retry.chunk.section_sha256, daily_sent[0].1.chunk.section_sha256);
        assert_eq!(retry.chunk.chunk_index, daily_sent[0].1.chunk.chunk_index);
    }
    let retry_acks: Vec<(Option<u64>, InventoryAckStatus)> = same_conn_server
        .iter()
        .filter_map(|f| match &f.frame {
            ServerFrame::InventoryAck(a) if a.section == InventorySection::Services => Some((f.re, a.status)),
            _ => None,
        })
        .collect();
    let expected_retry_acks: Vec<(Option<u64>, InventoryAckStatus)> =
        daily_sent.iter().map(|(seq, _)| (Some(*seq), InventoryAckStatus::Unchanged)).collect();
    assert_eq!(retry_acks, expected_retry_acks);
    // The new daily pass counted once (`occurrences`: 1 -> 2); its same-connection retry added zero extra observation!
    let detail_after_same_conn = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(detail_after_same_conn.alert.id, expected_alert_id);
    assert_eq!(detail_after_same_conn.alert.state, AlertState::Open);
    assert_eq!(detail_after_same_conn.alert.occurrences, 2);
    assert_eq!(detail_after_same_conn.alert.last_event_id, Some(alert_event_id(&tenant.id, &expected_alert_id, 1)));
    assert_eq!(detail_after_same_conn.events.len(), 1);

    // 5. Disconnect lost reply + restart + reconnect retry: proxy drops services `inventory.ack` AND severs TCP
    //    after server committed, agent restarts from disk, reconnects preserving `cycle_ms` -> zero extra obs!
    harness.proxy.clear_ws_frames();
    harness.proxy.arm_drop_server_frame_once(vec![
        b"\"t\":\"inventory.ack\"".to_vec(),
        b"\"section\":\"services\"".to_vec(),
        b"\"status\":\"unchanged\"".to_vec(),
    ]);
    let mut disc_cfg = cfg.clone();
    disc_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
    drop(agent);
    let mut agent = AgentLoop::open(disc_cfg.clone(), &driver).expect("reopen for disconnect lost ack");
    let stop_flag = Arc::clone(&driver.inner.shutdown_requested);
    let mut disc_transport = harness.agent_transport();
    let disc_handle = thread::spawn(move || {
        let step = agent.step(&mut driver, &mut disc_transport);
        (agent, driver, step)
    });
    let deadline = Instant::now() + Duration::from_secs(20);
    while !harness.proxy.did_drop_server_frame() {
        assert!(Instant::now() < deadline, "timed out waiting for disconnect lost services ack");
        thread::sleep(Duration::from_millis(20));
    }
    stop_flag.store(true, Ordering::SeqCst);
    let (agent, driver, _) = disc_handle.join().expect("join disconnect lost ack");
    driver.inner.shutdown_requested.store(false, Ordering::SeqCst);

    let lost_cycle_ms = decoded_client_frames(&harness.proxy)
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some(d.cycle_ms),
            _ => None,
        })
        .expect("must have sent daily_services before disconnect");
    let monitor_before_reconnect = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("committed monitor");
    assert_eq!(
        monitor_before_reconnect.last_observation_key.as_deref(),
        Some(format!("sd:1:{svc_stopped_sha}:{lost_cycle_ms}").as_str())
    );
    let detail_before_reconnect = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(detail_before_reconnect.alert.occurrences, 3);

    harness.proxy.clear_ws_frames();
    drop(agent);
    let reopened2 = AgentLoop::open(disc_cfg, &driver).expect("reopen after disconnect lost ack");
    let unchanged_before_disc_retry = shared_log
        .events()
        .iter()
        .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
        .count();
    let (agent, driver) = run_agent_fast_until(&harness, reopened2, driver, "reconnect lost-ack retry", &|| {
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. })).count()
            >= unchanged_before_disc_retry + 3
    });
    assert_eq!(agent.store().inventory().pending_count(), 0);
    let reconnect_daily = decoded_client_frames(&harness.proxy)
        .iter()
        .find_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some(d.clone()),
            _ => None,
        })
        .expect("reconnected agent must resend daily_services with preserved cycle_ms");
    assert_eq!(reconnect_daily.cycle_ms, lost_cycle_ms);

    // Exact state, incident identity, rule runs, inventory row, and zero monotonic fast-forward preserved!
    // Reconnect retry with preserved `cycle_ms` must NOT bump `occurrences` past 3!
    assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key), Some(monitor_before_reconnect));
    let final_detail = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(final_detail.alert.id, expected_alert_id);
    assert_eq!(final_detail.alert.state, AlertState::Open);
    assert_eq!(final_detail.alert.occurrences, 3);
    assert_eq!(final_detail.alert.last_event_id, Some(alert_event_id(&tenant.id, &expected_alert_id, 1)));
    assert_eq!(final_detail.events.len(), 1);
    for enabled_rule in [&rule_enabled_1, &rule_enabled_2] {
        assert_eq!(harness.get_rule_runs(&tenant.id, enabled_rule).items.len(), 1);
    }
    assert_eq!(query_services_inventory_row(&harness, &tenant.id, &device_id), g1_row_snapshot);
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 1);
    assert_eq!(driver.mono.offset_ms.load(Ordering::SeqCst), 0, "zero agent-only monotonic clock jumps");

    set_q250_write_guards(&harness, false);
}

#[test]
fn p1_6f_p2_6c_real_server_daily_services_g1_g2_g3_g3_recovery_beyond_chunk_zero() {
    use ownrmm_proto::alert::{AlertEventKind, AlertState, alert_event_id, alert_incident_id};
    use ownrmm_proto::channel::AgentFrame;
    use ownrmm_proto::inventory::{
        InventoryAckStatus, InventorySection, InventorySectionData, ServiceStartType, ServiceState,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("F091 Daily Recovery Beyond Chunk Zero");
    let site = harness.create_site(&tenant.id, "Lab Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);

    let (svc_g1, _sha_g1) = make_multi_chunk_services_fixture(ServiceState::Stopped, ServiceStartType::Auto);
    let (svc_g2, _sha_g2) = make_multi_chunk_services_fixture(ServiceState::Stopped, ServiceStartType::Manual);
    let (svc_g3, sha_g3) = make_multi_chunk_services_fixture(ServiceState::Running, ServiceStartType::Manual);

    let state_dir = TempDir::new("ownrmm-f091-recovery");
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "f091-rec-agent");
    driver.skip_sleep = false;
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));
    driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g1)));

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.poll_slice_ms = 20;
    cfg.inventory_collect_interval_ms = 60_000;
    cfg.inventory_full_refresh_interval_ms = crate::inventory::DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS;

    let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open agent");
    let mut transport = harness.agent_transport();
    let LoopStep::Enrolled(device_id) = agent.step(&mut driver, &mut transport) else {
        panic!("expected Enrolled");
    };
    let dedup_key = service_watch_dedup_key(&device_id, "EventLog");
    let expected_alert_id = alert_incident_id(&tenant.id, &dedup_key, 1);
    let shared_log = driver.inner.log.clone();

    // G1: Stopped (BFE Auto) -> Debouncing(1), 0 alerts, 1 history row.
    let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G1 delivered", &|| {
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::InventoryDelivered { .. })).count() == 7
    });
    assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g1").phase, "debouncing");
    assert!(harness.get_alerts(&tenant.id, "kind=service_state").alerts.is_empty());

    // G2: Stopped (BFE Manual -> new hash, gen 2) collected LIVE (`ServerEstimate`) -> alert Opens!
    driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g2)));
    let mut live_cfg = cfg.clone();
    live_cfg.inventory_collect_interval_ms = 50;
    drop(agent);
    let agent = AgentLoop::open(live_cfg.clone(), &driver).expect("reopen for live G2");
    let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G2 opens alert", &|| {
        harness.get_device_inventory(&tenant.id, &device_id).services.is_some_and(|s| s.generation == 2)
            && harness.get_alerts(&tenant.id, "kind=service_state").alerts.len() == 1
    });
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 2);
    let alert_g2 = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(alert_g2.alert.state, AlertState::Open);
    assert_eq!(alert_g2.alert.occurrences, 1);
    assert_eq!(alert_g2.alert.last_event_id, Some(alert_event_id(&tenant.id, &expected_alert_id, 1)));
    assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g2 monitor").phase, "open");

    // G3: Running (BFE Manual -> new hash, gen 3) collected LIVE (`ServerEstimate`) -> Recovering(1), still Open!
    driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g3)));
    drop(agent);
    let agent = AgentLoop::open(live_cfg, &driver).expect("reopen for live G3");
    let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G3 recovering", &|| {
        harness.get_device_inventory(&tenant.id, &device_id).services.is_some_and(|s| s.generation == 3)
            && query_monitor_state(&harness, &tenant.id, &dedup_key)
                .is_some_and(|m| m.phase == "recovering" && m.consecutive_ok == 1)
    });
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 3);
    let inv_g3 = harness.get_device_inventory(&tenant.id, &device_id).services.expect("services g3");
    assert_eq!((inv_g3.generation, inv_g3.section_sha256), (3, sha_g3));
    assert_eq!(harness.get_alert_detail(&tenant.id, &expected_alert_id).alert.state, AlertState::Open);
    let g3_row_snapshot = query_services_inventory_row(&harness, &tenant.id, &device_id);

    // G3 unchanged daily refresh with Q-250 write guards ACTIVE + same-connection delayed reply retry:
    // EventLog lies wholly beyond chunk 0; server validates full stored multi-chunk list, resolves incident
    // on chunk 0 (`inventory.daily_services`), and a same-session retry leaves state and events exact!
    set_q250_write_guards(&harness, true);
    harness.proxy.clear_ws_frames();
    harness.proxy.arm_hold_server_ws_frame_until_retry_once(
        vec![
            b"\"t\":\"inventory.ack\"".to_vec(),
            b"\"section\":\"services\"".to_vec(),
            b"\"status\":\"unchanged\"".to_vec(),
        ],
        vec![b"\"t\":\"inventory.daily_services\"".to_vec()],
    );
    let mut daily_cfg = cfg.clone();
    daily_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
    daily_cfg.inventory_ack_timeout_ms = 1_000;
    drop(agent);
    let agent = AgentLoop::open(daily_cfg, &driver).expect("reopen for G3 daily recovery");
    let sessions_before_g3_daily =
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count();
    let unchanged_before_g3_daily = shared_log
        .events()
        .iter()
        .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
        .count();
    let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G3 daily resolves + retry acked", &|| {
        harness.proxy.did_release_held_server_frame_on_retry()
            && shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count()
                >= unchanged_before_g3_daily + 7
    });
    assert_eq!(agent.store().inventory().pending_count(), 0);
    assert_eq!(
        shared_log.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count(),
        sessions_before_g3_daily + 1,
        "G3 daily recovery + retry must complete on one authenticated session"
    );

    // Verify wire frames: original `inventory.daily_services` + >=1 same-conn retry for G3 chunk 0,
    // 0 chunk 1+ frames, and matching ordered `inventory.ack { status: unchanged, accepted_generation: Some(3) }`.
    let daily_client = decoded_client_frames(&harness.proxy);
    let daily_server = decoded_server_frames(&harness.proxy);
    let sent_daily: Vec<(u64, ownrmm_proto::inventory::InventoryDailyServices)> = daily_client
        .iter()
        .filter_map(|f| match &f.frame {
            AgentFrame::InventoryDailyServices(d) => Some((f.seq, d.clone())),
            _ => None,
        })
        .collect();
    assert!(
        sent_daily.len() >= 2,
        "must send original daily_services plus at least 1 retry after delayed ack (got {})",
        sent_daily.len()
    );
    for pair in sent_daily.windows(2) {
        assert!(pair[1].0 > pair[0].0, "retransmission must carry a strictly increasing seq");
    }
    assert_eq!(sent_daily[0].1.chunk.generation, 3);
    assert_eq!(sent_daily[0].1.chunk.section_sha256, sha_g3);
    assert_eq!(sent_daily[0].1.chunk.chunk_index, 0);
    for (_, retry) in &sent_daily[1..] {
        assert_eq!(retry.chunk.generation, 3);
        assert_eq!(retry.chunk.section_sha256, sha_g3);
        assert_eq!(retry.chunk.chunk_index, 0);
        assert_eq!(retry.cycle_ms, sent_daily[0].1.cycle_ms);
        assert_eq!(retry.chunk.collected_at_ms, sent_daily[0].1.chunk.collected_at_ms);
    }
    assert!(
        !daily_client
            .iter()
            .any(|f| matches!(&f.frame, AgentFrame::InventoryChunk(c) if c.section == InventorySection::Services)),
        "unchanged G3 daily recovery must not send chunk 1+"
    );
    let svc_acks: Vec<(Option<u64>, InventoryAckStatus, Option<u64>)> = daily_server
        .iter()
        .filter_map(|f| match &f.frame {
            ServerFrame::InventoryAck(a) if a.section == InventorySection::Services => {
                Some((f.re, a.status, a.accepted_generation))
            }
            _ => None,
        })
        .collect();
    let expected_svc_acks: Vec<(Option<u64>, InventoryAckStatus, Option<u64>)> =
        sent_daily.iter().map(|(seq, _)| (Some(*seq), InventoryAckStatus::Unchanged, Some(3))).collect();
    assert_eq!(svc_acks, expected_svc_acks);

    // Verify Resolved incident via Operator API + PostgreSQL monitor_states + unchanged G3 snapshot/history!
    let detail = harness.get_alert_detail(&tenant.id, &expected_alert_id);
    assert_eq!(detail.alert.id, expected_alert_id);
    assert_eq!(detail.alert.state, AlertState::Resolved);
    assert_eq!(detail.alert.occurrences, 1);
    assert!(!detail.alert.observation_stale);
    assert_eq!(detail.alert.last_event_id, Some(alert_event_id(&tenant.id, &expected_alert_id, 2)));
    assert_eq!(detail.events.len(), 2);
    assert_eq!(detail.events[0].event_kind, AlertEventKind::Recovered);
    assert_eq!(detail.events[1].event_kind, AlertEventKind::Opened);

    let monitor_final = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("healthy monitor");
    assert_eq!(monitor_final.phase, "healthy");
    assert_eq!((monitor_final.consecutive_fail, monitor_final.consecutive_ok), (0, 0));
    assert_eq!(monitor_final.alert_id, None);
    assert_eq!(monitor_final.stale_due_at_ms, None);
    assert_eq!(
        monitor_final.last_observation_key.as_deref(),
        Some(format!("sd:3:{sha_g3}:{}", sent_daily[0].1.cycle_ms).as_str())
    );
    assert_eq!(monitor_final.last_observed_at_ms, Some(sent_daily[0].1.chunk.collected_at_ms));
    assert_eq!(query_services_inventory_row(&harness, &tenant.id, &device_id), g3_row_snapshot);
    assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 3);
    assert_eq!(driver.mono.offset_ms.load(Ordering::SeqCst), 0, "zero agent-only monotonic clock jumps");

    set_q250_write_guards(&harness, false);
}

#[test]
fn p1_6f_p2_6c_real_server_daily_services_mixed_peers_and_unmarked_controls() {
    use ownrmm_proto::alert::{AlertState, alert_incident_id};
    use ownrmm_proto::channel::AgentFrame;
    use ownrmm_proto::inventory::{
        DAILY_SERVICES_FEATURE, InventoryAckStatus, InventorySection, InventorySectionData, ServiceStartType,
        ServiceState,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("F091 Mixed Peers");
    let site = harness.create_site(&tenant.id, "Lab Site");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 2);

    // Run both mixed directions:
    //   1. Old agent (omits `inventory.daily-services.v1`) against real unmodified `ownrmm-server`.
    //   2. New agent (advertises both features) against real `ownrmm-server` with the test proxy removing
    //      `inventory.daily-services.v1` from `welcome.features` (explicitly modeling an `inventory.v1`-only
    //      server peer, not an old shipped binary).
    for (label, strip_server_feature) in [("old-agent-new-server", false), ("new-agent-modeled-old-server", true)] {
        harness.proxy.clear_ws_frames();
        harness.proxy.set_strip_welcome_feature(strip_server_feature.then(|| DAILY_SERVICES_FEATURE.to_owned()));

        let (svc_g1, _) = make_multi_chunk_services_fixture(ServiceState::Stopped, ServiceStartType::Auto);
        let (svc_g2, _) = make_multi_chunk_services_fixture(ServiceState::Stopped, ServiceStartType::Manual);
        let (svc_g3, _) = make_multi_chunk_services_fixture(ServiceState::Running, ServiceStartType::Manual);
        let (svc_g4, _) = make_multi_chunk_services_fixture(ServiceState::Running, ServiceStartType::Auto);

        let dir = TempDir::new(&format!("ownrmm-f091-{label}"));
        let mut driver = RealFsSimDriver::new(dir.path.clone(), &format!("f091-{label}"));
        driver.skip_sleep = false;
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));
        driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g1)));

        let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
        cfg.poll_slice_ms = 20;
        cfg.inventory_collect_interval_ms = 60_000;
        cfg.inventory_full_refresh_interval_ms = crate::inventory::DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS;
        if !strip_server_feature {
            cfg.features.retain(|f| f != DAILY_SERVICES_FEATURE);
        }

        let mut agent = AgentLoop::open(cfg.clone(), &driver).expect("open agent");
        let mut transport = harness.agent_transport();
        let LoopStep::Enrolled(device_id) = agent.step(&mut driver, &mut transport) else {
            panic!("expected Enrolled for {label}");
        };
        let dedup_key = service_watch_dedup_key(&device_id, "EventLog");
        let expected_alert_id = alert_incident_id(&tenant.id, &dedup_key, 1);
        let shared_log = driver.inner.log.clone();

        // G1 initial delivery -> Debouncing(1), 0 alerts.
        let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G1 initial", &|| {
            shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: false, .. }))
                .count()
                == 7
        });
        assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g1").phase, "debouncing");

        // Confirm feature negotiation on the real wire.
        if strip_server_feature {
            let saw_agent_daily = decoded_client_frames(&harness.proxy).iter().any(|f| {
                matches!(&f.frame, AgentFrame::Hello(h) if h.features.iter().any(|feat| feat == DAILY_SERVICES_FEATURE))
            });
            let saw_welcome_without_daily = harness.proxy.captured_server_ws_frames().iter().any(|raw| {
                Welcome::decode(raw).is_ok_and(|w| !w.features.iter().any(|feat| feat == DAILY_SERVICES_FEATURE))
            });
            assert!(saw_agent_daily, "new agent must advertise {DAILY_SERVICES_FEATURE}");
            assert!(saw_welcome_without_daily, "modeled old server welcome must omit {DAILY_SERVICES_FEATURE}");
        }

        // G1 daily refresh -> MUST send plain `inventory.chunk` (0 `inventory.daily_services`),
        // receive `unchanged`, and stay Debouncing(1) with 0 alerts!
        harness.proxy.clear_ws_frames();
        let mut daily_cfg = cfg.clone();
        daily_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
        drop(agent);
        let agent = AgentLoop::open(daily_cfg, &driver).expect("reopen for G1 daily");
        let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G1 mixed daily", &|| {
            shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count()
                == 7
        });
        let g1_client = decoded_client_frames(&harness.proxy);
        assert!(
            !g1_client.iter().any(|f| matches!(f.frame, AgentFrame::InventoryDailyServices(_))),
            "{label}: mixed peer must never send inventory.daily_services"
        );
        assert!(g1_client.iter().any(|f| {
            matches!(&f.frame, AgentFrame::InventoryChunk(c) if c.section == InventorySection::Services && c.generation == 1 && c.chunk_index == 0)
        }));
        assert!(decoded_server_frames(&harness.proxy).iter().any(|f| {
            matches!(&f.frame, ServerFrame::InventoryAck(a) if a.section == InventorySection::Services && a.status == InventoryAckStatus::Unchanged)
        }));
        let m_after_g1_daily = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("still debouncing");
        assert_eq!((m_after_g1_daily.phase.as_str(), m_after_g1_daily.consecutive_fail), ("debouncing", 1));
        assert!(
            harness.get_alerts(&tenant.id, &format!("device_id={device_id}&kind=service_state")).alerts.is_empty(),
            "{label}: G1/G1 without daily negotiation must not open an alert"
        );

        // Live G2 (Stopped, changed BFE) -> opens alert via ordinary `inventory.chunk` (non-daily baseline).
        driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g2)));
        let mut live_cfg = cfg.clone();
        live_cfg.inventory_collect_interval_ms = 50;
        drop(agent);
        let agent = AgentLoop::open(live_cfg.clone(), &driver).expect("reopen for G2");
        let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G2 opens", &|| {
            harness.get_device_inventory(&tenant.id, &device_id).services.is_some_and(|s| s.generation == 2)
        });
        assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g2 open").phase, "open");
        assert_eq!(harness.get_alert_detail(&tenant.id, &expected_alert_id).alert.state, AlertState::Open);

        // Live G3 (Running) -> enters Recovering(1), alert remains Open.
        driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g3)));
        drop(agent);
        let agent = AgentLoop::open(live_cfg.clone(), &driver).expect("reopen for G3");
        let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G3 recovering", &|| {
            harness.get_device_inventory(&tenant.id, &device_id).services.is_some_and(|s| s.generation == 3)
        });
        let m_g3 = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g3 recovering");
        assert_eq!((m_g3.phase.as_str(), m_g3.consecutive_ok), ("recovering", 1));

        // G3 daily refresh -> without daily negotiation, MUST stay Recovering(1) and alert stays Open!
        harness.proxy.clear_ws_frames();
        let mut daily_g3_cfg = cfg.clone();
        daily_g3_cfg.inventory_full_refresh_interval_ms = live_daily_interval_ms(&agent);
        drop(agent);
        let agent = AgentLoop::open(daily_g3_cfg, &driver).expect("reopen for G3 daily");
        let unchanged_before_g3 = shared_log
            .events()
            .iter()
            .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
            .count();
        let (agent, driver) = run_agent_fast_until(&harness, agent, driver, "G3 mixed daily", &|| {
            shared_log
                .events()
                .iter()
                .filter(|e| matches!(e, LogEvent::InventoryDelivered { unchanged: true, .. }))
                .count()
                >= unchanged_before_g3 + 7
        });
        assert!(
            !decoded_client_frames(&harness.proxy)
                .iter()
                .any(|f| matches!(f.frame, AgentFrame::InventoryDailyServices(_)))
        );
        let m_g3_daily = query_monitor_state(&harness, &tenant.id, &dedup_key).expect("still recovering");
        assert_eq!((m_g3_daily.phase.as_str(), m_g3_daily.consecutive_ok), ("recovering", 1));
        assert_eq!(harness.get_alert_detail(&tenant.id, &expected_alert_id).alert.state, AlertState::Open);

        // Non-daily all-changed baseline (G4 Running with changed BFE): resolves normally via `inventory.chunk`!
        driver.inner.set_inventory_section(InventorySectionData::Services(Box::new(svc_g4)));
        drop(agent);
        let agent = AgentLoop::open(live_cfg, &driver).expect("reopen for G4");
        let (_agent, driver) = run_agent_fast_until(&harness, agent, driver, "G4 resolves", &|| {
            harness.get_device_inventory(&tenant.id, &device_id).services.is_some_and(|s| s.generation == 4)
        });
        assert_eq!(query_monitor_state(&harness, &tenant.id, &dedup_key).expect("g4 healthy").phase, "healthy");
        assert_eq!(harness.get_alert_detail(&tenant.id, &expected_alert_id).alert.state, AlertState::Resolved);
        assert_eq!(harness.get_device_inventory_history(&tenant.id, &device_id, "services").items.len(), 4);
        assert_eq!(driver.mono.offset_ms.load(Ordering::SeqCst), 0);
    }
    harness.proxy.set_strip_welcome_feature(None);
}

#[test]
fn q_264_q_50_df_50_df_65_al_14_short_outage_offline_buffered_and_reconnect_refresh() {
    use ownrmm_proto::alert::AlertState;
    use ownrmm_proto::api::{
        ComplianceStaleReason, ComplianceStatus, DefenderComplianceMatrixResponse, DeviceDefenderComplianceDetail,
    };

    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    let tenant = harness.create_tenant("Q264 End-to-End Clinic");
    let site = harness.create_site(&tenant.id, "Main Office");
    let tok = harness.create_enrollment_token(&tenant.id, &site.id, 1);

    // 15-min drift interval (`stale_after_ms = 33 min`) + Tamper Protection alert expectation (`AL-14.5`).
    let policy_id = harness.create_defender_policy(
        &tenant.id,
        "Q264 E2E Baseline",
        r#"{"realtime_protection":{"value":"on","locked":false},"pua_protection":{"value":"block","locked":false},"expect_tamper_protection":{"value":"on","locked":false},"drift_interval_minutes":{"value":15,"locked":false}}"#,
    );
    harness.assign_tenant_policy(&tenant.id, &policy_id, 1);

    let state_dir = TempDir::new("ownrmm-q264-e2e");
    let mut backend = SimulatedDefenderBackend::default_win11();
    if let Some(st) = backend.status_mut() {
        st.is_tamper_protected = Some(true);
    }
    if let Some(prefs) = backend.prefs_mut() {
        prefs.disable_realtime_monitoring = Some(false);
        prefs.pua_protection = Some(1);
    }
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "Q264-E2E-PC").with_defender_backend(backend);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("valid token"));
    let log_handle = driver.inner.log.clone();

    let mut cfg = AgentLoopConfig::new(AGENT_ORIGIN, Version::new(0, 1, 0));
    cfg.policy_startup_grace_ms = 0;
    cfg.poll_slice_ms = 25;
    let mut agent = AgentLoop::open(cfg, &driver).expect("open agent");
    let mut transport = harness.agent_transport();

    let device_id = match agent.step(&mut driver, &mut transport) {
        LoopStep::Enrolled(id) => id,
        other => panic!("expected Enrolled, got {other:?}"),
    };

    let get_fleet = |h: &RealServerHarness| -> DefenderComplianceMatrixResponse {
        let resp = operator_request(
            h.operator_addr,
            "GET",
            &format!("/api/v1/fleet/compliance/defender?tenant_id={}", tenant.id),
            Some(&h.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "fleet compliance: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 4 * 1024 * 1024).expect("decode fleet compliance")
    };
    let get_tenant = |h: &RealServerHarness| -> DefenderComplianceMatrixResponse {
        let resp = operator_request(
            h.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{}/compliance/defender", tenant.id),
            Some(&h.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "tenant compliance: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 4 * 1024 * 1024).expect("decode tenant compliance")
    };
    let get_detail = |h: &RealServerHarness| -> DeviceDefenderComplianceDetail {
        let resp = operator_request(
            h.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{}/devices/{device_id}/compliance", tenant.id),
            Some(&h.session_cookie),
            None,
        );
        assert_eq!(resp.status, 200, "device compliance: {}", String::from_utf8_lossy(&resp.body));
        json::decode(&resp.body, 4 * 1024 * 1024).expect("decode device compliance")
    };
    let query_db_report = |h: &RealServerHarness| -> Option<(u64, bool)> {
        let sql = format!(
            "SELECT sequence, collected_offline FROM app.device_policy_reports \
             WHERE tenant_id = '{}' AND device_id = '{}' AND family = 'defender'",
            tenant.id, device_id
        );
        h.query_db_lines(&sql).into_iter().next().map(|line| {
            let parts: Vec<&str> = line.split('|').collect();
            (parts[0].parse::<u64>().expect("seq"), parts[1] == "t")
        })
    };

    let run_until = |mut a: AgentLoop,
                     mut d: RealFsSimDriver,
                     mut t: LiveTransport,
                     label: &str,
                     pred: &dyn Fn() -> bool|
     -> (AgentLoop, RealFsSimDriver) {
        let stop = Arc::clone(&d.inner.shutdown_requested);
        stop.store(false, Ordering::SeqCst);
        let bg = thread::spawn(move || {
            a.run(&mut d, &mut t);
            (a, d)
        });
        let deadline = Instant::now() + Duration::from_secs(20);
        while !pred() {
            assert!(Instant::now() < deadline, "timed out waiting for: {label}");
            thread::sleep(Duration::from_millis(25));
        }
        stop.store(true, Ordering::SeqCst);
        let (a_out, d_out) = bg.join().expect("join agent thread");
        d_out.inner.shutdown_requested.store(false, Ordering::SeqCst);
        (a_out, d_out)
    };

    // 1. Connected baseline (`seq 1`): compliant across all 3 operator views (`collected_offline = false`).
    let log_seq1 = log_handle.clone();
    let (agent, mut driver) = run_until(agent, driver, harness.agent_transport(), "baseline seq 1", &|| {
        log_seq1.events().iter().any(|ev| {
            matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 1, duplicate: false } if family == "defender")
        })
    });
    assert_eq!(query_db_report(&harness), Some((1, false)));
    assert_eq!(get_detail(&harness).status, ComplianceStatus::Compliant);
    assert_eq!(get_tenant(&harness).totals.compliant, 1);
    assert_eq!(get_tenant(&harness).totals.df56.compliant, 1);
    assert_eq!(get_fleet(&harness).totals.compliant, 1);
    assert_eq!(get_fleet(&harness).totals.df56.compliant, 1);

    // Trigger an active AL-14.5 Tamper Protection alert via a connected report (`seq 2`).
    driver.inner.defender_backend.as_mut().expect("backend").status_mut().expect("st").is_tamper_protected =
        Some(false);
    let wsc_pending = Arc::clone(&driver.inner.wsc_change_pending);
    let auth_before_seq2 =
        log_handle.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count();
    let log_seq2 = log_handle.clone();
    let triggered_seq2 = AtomicBool::new(false);
    let (mut agent, mut driver) = run_until(agent, driver, harness.agent_transport(), "tp-off alert seq 2", &|| {
        if !triggered_seq2.load(Ordering::SeqCst)
            && log_seq2.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count()
                > auth_before_seq2
        {
            thread::sleep(Duration::from_millis(50));
            wsc_pending.store(true, Ordering::SeqCst);
            triggered_seq2.store(true, Ordering::SeqCst);
        }
        log_seq2.events().iter().any(|ev| {
            matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 2, duplicate: false } if family == "defender")
        })
    });
    assert_eq!(query_db_report(&harness), Some((2, false)));
    let open_alerts =
        harness.get_alerts(&tenant.id, &format!("device_id={device_id}&state=open&kind=defender_tamper_protection"));
    assert_eq!(open_alerts.alerts.len(), 1, "connected tp-off report must open AL-14 tamper protection alert");
    let alert_id = open_alerts.alerts[0].id.clone();

    // 2. Short synchronized outage without restart: ServerTimeEstimator stays valid (< stale_after_ms).
    //    Tamper Protection is re-enabled offline -> WSC change runs offline cycle (`seq 3`, `collected_offline = true`,
    //    `time_source = ServerEstimate`).
    harness.proxy.set_network_cut(true);
    driver.inner.defender_backend.as_mut().expect("backend").status_mut().expect("st").is_tamper_protected = Some(true);
    driver.inner.trigger_wsc_change();
    let mut cut_transport = harness.agent_transport();
    let offline_step = agent.step(&mut driver, &mut cut_transport);
    assert!(matches!(offline_step, LoopStep::SessionEnded { .. }));
    assert_eq!(agent.store().policy_store().queued_len(), 1);
    let spooled = &agent.store().policy_store().queued_reports()[0];
    assert_eq!(spooled.sequence, 3);
    assert!(spooled.collected_offline);
    assert_eq!(spooled.time_source, ownrmm_proto::inventory::InventoryTimeSource::ServerEstimate);

    // 3. Reconnect and drop `policy.report_ack` for seq 3 so seq 3 commits to PostgreSQL FIRST and disconnects
    //    before the immediate post-`hello` online refresh runs -> inspect intermediate server state!
    harness.proxy.set_network_cut(false);
    harness.proxy.arm_drop_server_frame_once(vec![b"\"policy.report_ack\"".to_vec()]);
    let mut step_transport = harness.agent_transport();
    let step_commit = agent.step(&mut driver, &mut step_transport);
    assert!(matches!(step_commit, LoopStep::SessionEnded { .. }));
    assert!(harness.proxy.did_drop_server_frame());

    // Server MUST store `collected_offline = true`, classify all 3 operator views as `stale` (`offline_buffered`),
    // exclude from `compliant` & `df56.compliant`, and keep the active AL-14 alert OPEN!
    assert_eq!(query_db_report(&harness), Some((3, true)));
    let detail_off = get_detail(&harness);
    let tenant_off = get_tenant(&harness);
    let fleet_off = get_fleet(&harness);
    assert_eq!(detail_off.status, ComplianceStatus::Stale);
    assert_eq!(detail_off.stale_reason, Some(ComplianceStaleReason::OfflineBuffered));
    assert_eq!(tenant_off.totals.compliant, 0);
    assert_eq!(tenant_off.totals.stale, 1);
    assert_eq!(tenant_off.totals.df56.compliant, 0);
    assert_eq!(tenant_off.devices[0].stale_reason, Some(ComplianceStaleReason::OfflineBuffered));
    assert_eq!(fleet_off.totals.compliant, 0);
    assert_eq!(fleet_off.totals.stale, 1);
    assert_eq!(fleet_off.totals.df56.compliant, 0);
    assert_eq!(fleet_off.devices[0].stale_reason, Some(ComplianceStaleReason::OfflineBuffered));
    assert_eq!(
        harness.get_alert_detail(&tenant.id, &alert_id).alert.state,
        AlertState::Open,
        "AL-14: offline-buffered healthy report MUST NOT resolve active Defender alert"
    );

    // 4. Reconnect normally: queued offline `seq 3` replays (`duplicate`), then `DF-50` immediately runs and
    //    uploads fresh connected `seq 4` (`collected_offline = false`) -> all 3 operator views transition promptly
    //    to `compliant` and the AL-14 alert resolves!
    let log_seq4 = log_handle.clone();
    let (mut agent, mut driver) = run_until(
        agent,
        driver,
        harness.agent_transport(),
        "seq 3 replay + seq 4 refresh",
        &|| {
            log_seq4.events().iter().any(|ev| {
            matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 3, duplicate: true } if family == "defender")
        }) && log_seq4.events().iter().any(|ev| {
            matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 4, duplicate: false } if family == "defender")
        })
        },
    );
    assert_eq!(query_db_report(&harness), Some((4, false)));
    assert_eq!(get_detail(&harness).status, ComplianceStatus::Compliant);
    assert_eq!(get_detail(&harness).stale_reason, None);
    assert_eq!(get_tenant(&harness).totals.compliant, 1);
    assert_eq!(get_tenant(&harness).totals.df56.compliant, 1);
    assert_eq!(get_fleet(&harness).totals.compliant, 1);
    assert_eq!(get_fleet(&harness).totals.df56.compliant, 1);
    assert_eq!(
        harness.get_alert_detail(&tenant.id, &alert_id).alert.state,
        AlertState::Resolved,
        "AL-14: fresh connected DF-50 refresh must resolve the active Defender alert"
    );

    // 5. Online lost-ACK replay control: run a connected cycle (`seq 5`) whose `policy.report_ack` is dropped on
    //    disconnect, then reconnect -> replays with `collected_offline = false`, stays `compliant`, and triggers
    //    ZERO extra cycle!
    harness.proxy.arm_drop_server_frame_once(vec![b"\"policy.report_ack\"".to_vec()]);
    let wsc_pending5 = Arc::clone(&driver.inner.wsc_change_pending);
    let auth_before_seq5 =
        log_handle.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count();
    let log_seq5_drop = log_handle.clone();
    let triggered_seq5 = AtomicBool::new(false);
    let stop5 = Arc::clone(&driver.inner.shutdown_requested);
    stop5.store(false, Ordering::SeqCst);
    let mut step_transport2 = harness.agent_transport();
    let bg5 = thread::spawn(move || {
        let step = agent.step(&mut driver, &mut step_transport2);
        (agent, driver, step)
    });
    let deadline5 = Instant::now() + Duration::from_secs(20);
    while !triggered_seq5.load(Ordering::SeqCst) {
        assert!(Instant::now() < deadline5, "timed out waiting for session before online seq 5");
        if log_seq5_drop.events().iter().filter(|e| matches!(e, LogEvent::ChannelAuthenticated { .. })).count()
            > auth_before_seq5
        {
            thread::sleep(Duration::from_millis(50));
            wsc_pending5.store(true, Ordering::SeqCst);
            triggered_seq5.store(true, Ordering::SeqCst);
        } else {
            thread::sleep(Duration::from_millis(10));
        }
    }
    let (agent, driver, step_online_drop) = bg5.join().expect("join bg5");
    assert!(matches!(step_online_drop, LoopStep::SessionEnded { .. }));
    assert!(harness.proxy.did_drop_server_frame());
    assert_eq!(query_db_report(&harness), Some((5, false)));
    assert_eq!(agent.store().policy_store().queued_len(), 1);
    assert!(!agent.store().policy_store().queued_reports()[0].collected_offline);

    let enforced_before_replay = agent.enforced_count();
    let log_seq5 = log_handle.clone();
    let (agent, _driver) = run_until(agent, driver, harness.agent_transport(), "online lost-ack seq 5 replay", &|| {
        log_seq5.events().iter().any(|ev| {
            matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 5, duplicate: true } if family == "defender")
        })
    });
    assert_eq!(agent.store().policy_store().queued_len(), 0);
    assert_eq!(agent.enforced_count(), enforced_before_replay, "online lost-ACK replay must trigger ZERO extra cycle");
    assert_eq!(query_db_report(&harness), Some((5, false)));
    assert_eq!(get_detail(&harness).status, ComplianceStatus::Compliant);
}

// ---------------------------------------------------------------------------------------------------------
// P3.2d5 · Open the door: real-server proofs for both acceptance criteria
// ---------------------------------------------------------------------------------------------------------

fn utc_window_json(start_utc_ms: u64, length_minutes: u16) -> String {
    const WEEKDAYS: [&str; 7] = ["monday", "tuesday", "wednesday", "thursday", "friday", "saturday", "sunday"];
    let days = start_utc_ms / 86_400_000;
    let wd = WEEKDAYS[((days + 3) % 7) as usize];
    let start_minute = ((start_utc_ms / 60_000) % 1_440) as u16;
    format!(r#"{{"days":["{wd}"],"start_minute":{start_minute},"length_minutes":{length_minutes}}}"#)
}

fn all_day_window_json() -> &'static str {
    r#"{"days":["monday","tuesday","wednesday","thursday","friday","saturday","sunday"],"start_minute":0,"length_minutes":1440}"#
}

fn p3_2d5_installed_updates(windows: &crate::sim::SimulatedPatchBackend) -> Vec<ownrmm_proto::patch::UpdateIdentity> {
    use ownrmm_proto::patch::OperationKind;
    let machine = windows.0.lock().expect("machine");
    let installs: Vec<u64> =
        machine.requests.iter().filter(|r| r.kind == OperationKind::Install).map(|r| r.number).collect();
    machine
        .orders
        .iter()
        .filter(|order| installs.contains(&order.number))
        .flat_map(|order| order.updates.clone())
        .collect()
}

fn p3_2d5_create_wu_policy(harness: &RealServerHarness, tenant: &Id, name: &str, doc_json: &str) -> Id {
    let body = format!(r#"{{"family":"windows_update","name":"{name}","document":{doc_json}}}"#);
    let resp = operator_request(
        harness.operator_addr,
        "POST",
        &format!("/api/v1/tenants/{tenant}/policies"),
        Some(&harness.session_cookie),
        Some(body.as_bytes()),
    );
    assert_eq!(resp.status, 201, "create windows_update policy: {}", String::from_utf8_lossy(&resp.body));
    let Value::Object(map) = json::parse(&resp.body, 65_536).expect("parse policy") else {
        panic!("expected PolicyInfo object");
    };
    let Some(Value::Str(id_str)) = map.get("id") else {
        panic!("missing policy id");
    };
    Id::parse(id_str).expect("policy id")
}

#[derive(Debug)]
struct HoldablePatchBackend {
    inner: crate::sim::SimulatedPatchBackend,
    hold_ready: Arc<AtomicBool>,
    held: std::collections::VecDeque<crate::patch::PatchEvent>,
}

impl HoldablePatchBackend {
    fn new(inner: crate::sim::SimulatedPatchBackend, hold_ready: Arc<AtomicBool>) -> Self {
        Self { inner, hold_ready, held: std::collections::VecDeque::new() }
    }
}

impl crate::patch::PatchBackend for HoldablePatchBackend {
    fn start_scan(&mut self, request: crate::patch::ScanRequest) -> bool {
        self.inner.start_scan(request)
    }
    fn request_abort(&mut self, number: u64) {
        self.inner.request_abort(number);
    }
    fn start_look(&mut self, busy: bool) -> bool {
        self.inner.start_look(busy)
    }
    fn name_boot(&mut self) -> bool {
        self.inner.name_boot()
    }
    fn name_boot_apart(&mut self) -> crate::patch::RawBoot {
        self.inner.name_boot_apart()
    }
    fn start_work(&mut self, request: crate::patch::WorkRequest) -> bool {
        self.inner.start_work(request)
    }
    fn go_on(&mut self, order: crate::patch::WorkOrder) -> bool {
        self.inner.go_on(order)
    }
    fn start_hold(&mut self, order: crate::patch::HoldOrder) -> bool {
        self.inner.start_hold(order)
    }
    fn stand_down(&mut self, number: u64) {
        self.inner.stand_down(number);
    }
    fn poll(&mut self) -> Option<crate::patch::PatchEvent> {
        if !self.hold_ready.load(Ordering::SeqCst)
            && let Some(ev) = self.held.pop_front()
        {
            return Some(ev);
        }
        while let Some(ev) = self.inner.poll() {
            if self.hold_ready.load(Ordering::SeqCst) && matches!(ev, crate::patch::PatchEvent::Ready(_)) {
                self.held.push_back(ev);
                continue;
            }
            return Some(ev);
        }
        None
    }
    fn thread_died(&mut self) -> bool {
        self.inner.thread_died()
    }
}

fn p3_2d5_update_wu_policy(
    harness: &RealServerHarness,
    tenant: &Id,
    policy_id: &Id,
    name: &str,
    base_version: u64,
    doc_json: &str,
) -> u64 {
    let preview_body = format!(r#"{{"kind":"update_policy","policy_id":"{policy_id}","document":{doc_json}}}"#);
    let preview = operator_request(
        harness.operator_addr,
        "POST",
        &format!("/api/v1/tenants/{tenant}/policies/preview"),
        Some(&harness.session_cookie),
        Some(preview_body.as_bytes()),
    );
    assert_eq!(preview.status, 200, "preview policy: {}", String::from_utf8_lossy(&preview.body));
    let Value::Object(pmap) = json::parse(&preview.body, 2 << 20).expect("parse preview") else {
        panic!("expected preview object");
    };
    let Some(Value::Int(tenant_rev)) = pmap.get("tenant_revision") else {
        panic!("missing tenant_revision");
    };
    let put_body = format!(
        r#"{{"name":"{name}","document":{doc_json},"base_version":{base_version},"base_tenant_revision":{tenant_rev},"base_global_version":null}}"#
    );
    let resp = operator_request(
        harness.operator_addr,
        "PUT",
        &format!("/api/v1/tenants/{tenant}/policies/{policy_id}"),
        Some(&harness.session_cookie),
        Some(put_body.as_bytes()),
    );
    assert_eq!(resp.status, 200, "update windows_update policy: {}", String::from_utf8_lossy(&resp.body));
    let Value::Object(rmap) = json::parse(&resp.body, 256_000).expect("parse update resp") else {
        panic!("expected update object");
    };
    let Some(Value::Object(pol)) = rmap.get("policy") else {
        panic!("missing policy in update response");
    };
    let Some(Value::Int(ver)) = pol.get("version") else {
        panic!("missing version");
    };
    u64::try_from(*ver).expect("non-negative version")
}

fn p3_2d5_assign_site_policy(
    harness: &RealServerHarness,
    tenant: &Id,
    site: &Id,
    policy_id: &Id,
    base_policy_version: u64,
) {
    let body = format!(
        r#"{{"policy_id":"{policy_id}","target":{{"level":"site","site_id":"{site}"}},"base_policy_version":{base_policy_version},"base_tenant_revision":null,"base_global_version":null}}"#
    );
    let resp = operator_request(
        harness.operator_addr,
        "PUT",
        &format!("/api/v1/tenants/{tenant}/policy-assignments"),
        Some(&harness.session_cookie),
        Some(body.as_bytes()),
    );
    assert_eq!(resp.status, 200, "assign site policy: {}", String::from_utf8_lossy(&resp.body));
}

fn p3_2d5_approve_tenant_update(harness: &RealServerHarness, tenant: &Id, update_id: &Id) {
    let decision = format!(
        r#""key":"update:{update_id}","decision":"approve","through_revision":1,"released_through_ms":null,"locked":false,"target":{{"level":"tenant"}}"#
    );
    let look = operator_request(
        harness.operator_addr,
        "POST",
        &format!("/api/v1/tenants/{tenant}/update-decisions/preview"),
        Some(&harness.session_cookie),
        Some(format!(r#"{{"kind":"decide",{decision}}}"#).as_bytes()),
    );
    assert_eq!(look.status, 200, "preview approve: {}", String::from_utf8_lossy(&look.body));
    let Value::Object(lmap) = json::parse(&look.body, 1 << 20).expect("parse preview") else {
        panic!("expected object");
    };
    let base = |key: &str| match lmap.get(key) {
        Some(Value::Int(v)) => *v,
        other => panic!("{key}: {other:?}"),
    };
    let commit_body = format!(
        r#"{{{decision},"reason":"P3.2d5 proof","base_tenant_revision":{},"base_global_version":{}}}"#,
        base("tenant_revision"),
        base("global_version")
    );
    let committed = operator_request(
        harness.operator_addr,
        "POST",
        &format!("/api/v1/tenants/{tenant}/update-decisions"),
        Some(&harness.session_cookie),
        Some(commit_body.as_bytes()),
    );
    assert_eq!(committed.status, 200, "commit approve: {}", String::from_utf8_lossy(&committed.body));
}

/// Enrolls a scout PC in `site` so the real server records the offered updates (`Q-187`) before approvals are
/// created, letting subsequent test PCs receive the complete compiled policy + approvals on their very first
/// `PolicySet` without waiting for `policy_set_min_interval` (60 s).
fn p3_2d5_seed_offered_updates(
    harness: &RealServerHarness,
    tenant: &Id,
    site: &Id,
    updates: Vec<crate::patch::RawUpdate>,
) {
    use super::patch::{found, plain};
    use super::patch_work::boot;
    use crate::patch::{RawEnvironment, RawMachine};
    use ownrmm_proto::api::DeviceUpdatesResponse;

    let expected = updates.len();
    let tok = harness.create_enrollment_token(tenant, site, 1);
    let windows = crate::sim::SimulatedPatchBackend::default();
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment = RawEnvironment { boot: boot(99), ..plain() };
        inside.search = Some(found(2, &[], updates));
        inside.machine = RawMachine { busy: Some(false), restart_first: Some(false), ..RawMachine::default() };
    }
    let dir = TempDir::new("ownrmm-p32d5-scout");
    let mut driver = RealFsSimDriver::new(dir.path.clone(), "p32d5-scout");
    driver.inner.patch = Some(Box::new(windows));
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("scout token"));
    let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open scout");
    let LoopStep::Enrolled(scout_id) = agent.step(&mut driver, &mut harness.agent_transport()) else {
        panic!("scout enrolled");
    };
    let _ = run_agent_until(harness, agent, driver, "scout scan delivered", &|| {
        let reply = operator_request(
            harness.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant}/devices/{scout_id}/updates"),
            Some(&harness.session_cookie),
            None,
        );
        reply.status == 200
            && json::decode::<DeviceUpdatesResponse>(&reply.body, 1 << 20)
                .ok()
                .and_then(|r| r.snapshot)
                .is_some_and(|s| s.updates.len() == expected)
    });
}

fn p3_2d5_desk_people_see(desk: &super::notice::SimDesk, seen: &mut std::collections::BTreeSet<usize>) {
    use crate::notice::Said;
    let count = desk.pc().processes.len();
    for idx in 0..count {
        let should_say = {
            let pc = desk.pc();
            let p = &pc.processes[idx];
            !seen.contains(&idx) && !p.was_ended && !p.is_gone && p.id.is_some()
        };
        if should_say {
            desk.say(idx, Said::Shown);
            seen.insert(idx);
        }
    }
}

fn p3_2d5_active_process_for(desk: &super::notice::SimDesk, logon_num: u64) -> Option<usize> {
    let target_logon = 100 + logon_num;
    let pc = desk.pc();
    pc.processes
        .iter()
        .enumerate()
        .rev()
        .find_map(|(idx, p)| (p.logon == target_logon && !p.was_ended && !p.is_gone && p.id.is_some()).then_some(idx))
}

fn p3_2d5_restart_status(
    agent: &AgentLoop,
) -> Option<(ownrmm_proto::patch::RestartState, Option<ownrmm_proto::patch::RestartProblem>)> {
    match agent.patch_engine().report().expect("report").restart {
        ownrmm_proto::patch::RestartReport::Needed(r) => Some((r.state, r.problem)),
        _ => None,
    }
}

fn p3_2d5_tick_offline(
    agent: &mut AgentLoop,
    driver: &mut RealFsSimDriver,
    desk: &super::notice::SimDesk,
    seen: &mut std::collections::BTreeSet<usize>,
    total_ms: u64,
    step_ms: u64,
) {
    let mut elapsed = 0u64;
    while elapsed < total_ms {
        let dt = step_ms.min(total_ms - elapsed);
        driver.mono.fast_forward_ms(dt);
        p3_2d5_desk_people_see(desk, seen);
        agent.tick_patch(driver);
        agent.tick_restart(driver, false);
        p3_2d5_desk_people_see(desk, seen);
        elapsed += dt;
    }
}

/// `P3.2d5` Criterion 1 (`WU-4`, `WU-41`, `WU-63`, `WU-71`, `WU-74`, `WU-150`, `WU-153`, `PR-146`, `P2.4`):
/// Disconnects the agent after it receives and confirms an enforcing `windows_update` policy with an approval,
/// a maintenance window, and `notify` restart rules from the real server. Proves the disconnected agent enforces
/// its cached approvals, maintenance window, and reboot limits, survives an agent restart while still disconnected,
/// and starts no newly approved work while the server clock estimate is uncertain.
#[test]
fn p3_2d5_c1_disconnected_enforces_cached_policy_across_restart_and_waits_when_time_uncertain() {
    use super::notice::{SimDesk, person};
    use super::patch::{HOUR, found, plain};
    use super::patch_work::{MINUTE, boot, downloaded, item, operation, who};
    use super::restart::Room;
    use crate::notice::NoticeKind;
    use crate::patch::{RawEnvironment, RawMachine, RawUpdate};
    use ownrmm_proto::api::DeviceUpdatesResponse;
    use ownrmm_proto::patch::{BlockedReason, RestartProblem};
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

    let Some(harness) = RealServerHarness::start() else {
        return;
    };

    const DAY_MS: u64 = 24 * HOUR;
    let now_ms = SystemWallClock.unix_ms();
    let tenant = harness.create_tenant("P32d5 Criterion 1").id;
    let site = harness.create_site(&tenant, "Lab Site");
    let make_update = |n: u32| RawUpdate { changed_ms: Some(now_ms - 30 * DAY_MS), ..downloaded(n) };

    // Seed offered updates on the real server (`Q-187`) and approve ONLY u1 and u3 (leaving u2 unapproved).
    p3_2d5_seed_offered_updates(&harness, &tenant, &site.id, vec![make_update(1), make_update(2), make_update(3)]);
    p3_2d5_approve_tenant_update(&harness, &tenant, who(1, 1).update_id());
    p3_2d5_approve_tenant_update(&harness, &tenant, who(3, 1).update_id());

    // Two 3-hour maintenance windows:
    //   Window 1: [now+2h .. now+5h] (used on boot 1 while disconnected)
    //   Window 2: [now+6h .. now+9h] (fresh slot ID used after reboot/restart on boot 2, WU-36)
    let window1_json = utc_window_json(now_ms + 2 * HOUR, 180);
    let window2_json = utc_window_json(now_ms + 6 * HOUR, 180);
    let doc_json = format!(
        r#"{{"enforcement_mode":{{"value":"enforce","locked":false}},"ring_approval":{{"standard":{{"value":"manual","locked":false}}}},"maintenance_windows":{{"value":[{window1_json},{window2_json}],"locked":false}},"restart_policy":{{"value":"notify","locked":false}},"notice_minutes":{{"value":5,"locked":false}},"snooze_minutes":{{"value":15,"locked":false}},"snooze_limit":{{"value":2,"locked":false}},"away_sessions":{{"value":"wait","locked":false}}}}"#
    );
    let policy_id = p3_2d5_create_wu_policy(&harness, &tenant, "C1 Offline Enforcing", &doc_json);
    harness.assign_tenant_policy(&tenant, &policy_id, 1);

    let tok = harness.create_enrollment_token(&tenant, &site.id, 1);
    let windows = crate::sim::SimulatedPatchBackend::default();
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment = RawEnvironment { boot: boot(1), ..plain() };
        // Offer u1 (approved) and u2 (unapproved) first; u3 (approved) is introduced for the post-resume check.
        inside.search = Some(found(2, &[], vec![make_update(1), make_update(2)]));
        inside.works = true;
        inside.machine = RawMachine {
            busy: Some(false),
            restart_first: Some(false),
            free_bytes: Some(100 << 30),
            metered: Some(false),
            ..RawMachine::default()
        };
        inside.outcome = operation(2, true, vec![item(2, 0, true)]);
    }

    let state_dir = TempDir::new("ownrmm-p32d5-c1");
    let desk1 = SimDesk::with(&[1]);
    let room1 = Room::with(desk1.clone());
    let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "p32d5-c1-agent");
    room1.lives_by_mono(driver.awake_clock());
    driver.inner.notices = Some(Box::new(room1.clone()));
    driver.inner.patch = Some(Box::new(windows.clone()));
    driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
    driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("valid token"));

    let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open agent");
    let LoopStep::Enrolled(device_id) = agent.step(&mut driver, &mut harness.agent_transport()) else {
        panic!("expected Enrolled");
    };

    let updates_of = || -> DeviceUpdatesResponse {
        let reply = operator_request(
            harness.operator_addr,
            "GET",
            &format!("/api/v1/tenants/{tenant}/devices/{device_id}/updates"),
            Some(&harness.session_cookie),
            None,
        );
        assert_eq!(reply.status, 200, "{}", String::from_utf8_lossy(&reply.body));
        json::decode(&reply.body, 1 << 20).expect("DeviceUpdatesResponse")
    };
    let log = driver.inner.log.clone();
    let (mut agent, mut driver) =
        run_agent_until(&harness, agent, driver, "enforcing policy + approvals confirmed on agent", &|| {
            let seen = updates_of();
            seen.can_install
                && seen.snapshot.is_some_and(|s| s.updates.len() == 2)
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
        });
    let approved_sha = agent.store().policy().expect("approved policy").sha256;
    assert_eq!(p3_2d5_installed_updates(&windows), [], "nothing installed while outside window");

    // 1. Disconnect the agent from the real server (`proxy.set_network_cut(true)`).
    harness.proxy.set_network_cut(true);
    let mut seen1 = std::collections::BTreeSet::new();

    // Outside the maintenance window (+40 min, still 1h20m before window): zero installs, BlockedReason::NoWindow.
    p3_2d5_tick_offline(&mut agent, &mut driver, &desk1, &mut seen1, 40 * MINUTE, 30_000);
    assert_eq!(p3_2d5_installed_updates(&windows), [], "disconnected agent must not install outside window");
    assert_eq!(agent.patch_engine().report().expect("report").blocked, Some(BlockedReason::NoWindow));
    assert!(driver.inner.restarts.is_empty());

    // Inside the maintenance window (+95 min -> T0+2h15m): step until approved u1 installs (never unapproved u2),
    // then step at 1 s intervals so WU-158's 5 s final check completes cleanly after the 5-minute notice!
    for _ in 0..300 {
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk1, &mut seen1, 30_000, 30_000);
        if !p3_2d5_installed_updates(&windows).is_empty() {
            break;
        }
    }
    assert_eq!(
        p3_2d5_installed_updates(&windows),
        [who(1, 1)],
        "disconnected agent must install approved u1 and skip unapproved u2 inside window"
    );
    p3_2d5_tick_offline(&mut agent, &mut driver, &desk1, &mut seen1, 7 * MINUTE, 1_000);
    assert!(
        room1.shows().iter().any(|(_, kind)| *kind == NoticeKind::Policy),
        "disconnected agent must show policy restart notice"
    );
    assert_eq!(driver.inner.restarts, [true], "disconnected agent must restart once after notice expires");

    // 2. Simulate PC reboot (boot 2) + agent restart from disk while STILL disconnected!
    //    Windows rolled u1 back at boot (`installed = false, restart_required = false`), so u1 is still offered on boot(2).
    drop(agent);
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.environment.boot = boot(2);
        inside.search = Some(found(2, &[], vec![make_update(1), make_update(2)]));
        let rolled_back = RawUpdate { installed: Some(false), restart_required: Some(false), ..make_update(1) };
        inside.checks.insert(who(1, 1), found(2, &[], vec![rolled_back]).expect("rollback check"));
    }
    let desk2 = SimDesk::with(&[1]);
    let room2 = Room::with(desk2.clone());
    let mut driver2 = RealFsSimDriver::new(state_dir.path.clone(), "p32d5-c1-agent");
    room2.lives_by_mono(driver2.awake_clock());
    driver2.inner.notices = Some(Box::new(room2.clone()));
    driver2.inner.patch = Some(Box::new(windows.clone()));
    driver2.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);

    let mut agent2 = AgentLoop::open(restarting_config(), &driver2).expect("reopen agent after reboot");
    assert_eq!(agent2.store().policy().expect("cached policy survived restart").sha256, approved_sha);
    let mut seen2 = std::collections::BTreeSet::new();

    // Immediately after restart while disconnected, server clock estimate is UNCERTAIN (`PR-146`, `P2.4`):
    // must load cached policy (`enforces() == true`) yet start ZERO newly approved installs or restarts!
    p3_2d5_tick_offline(&mut agent2, &mut driver2, &desk2, &mut seen2, 45 * MINUTE, 30_000);
    assert!(agent2.patch_engine().enforces(), "restarted agent loaded cached enforcing policy");
    assert_eq!(
        p3_2d5_installed_updates(&windows),
        [who(1, 1)],
        "PR-146: restarted disconnected agent must start zero newly approved work while time is uncertain"
    );
    assert!(driver2.inner.restarts.is_empty(), "must not restart while time is uncertain");
    assert!(room2.shows().is_empty());

    // Re-anchor time via a brief `Welcome` (verifying ZERO `policy.set` frames sent by server -> policy stays
    // 100% from disk cache!) and immediately disconnect again (`set_network_cut(true)`).
    harness.proxy.clear_ws_frames();
    harness.proxy.set_network_cut(false);
    let log2 = driver2.inner.log.clone();
    let (mut agent2, mut driver2) = run_agent_until(&harness, agent2, driver2, "re-anchor Welcome time", &|| {
        log2.events().iter().any(|ev| matches!(ev, LogEvent::ChannelAuthenticated { .. }))
    });
    harness.proxy.set_network_cut(true);
    let policy_sets_on_reconnect =
        decoded_server_frames(&harness.proxy).iter().filter(|f| matches!(f.frame, ServerFrame::PolicySet(_))).count();
    assert_eq!(policy_sets_on_reconnect, 0, "server must not resend unchanged policy; enforcement uses disk cache");

    // Still disconnected on boot(2): outside the window (+40 min -> still before T0+2h window) -> zero new installs!
    p3_2d5_tick_offline(&mut agent2, &mut driver2, &desk2, &mut seen2, 40 * MINUTE, 30_000);
    assert_eq!(
        p3_2d5_installed_updates(&windows),
        [who(1, 1)],
        "restarted disconnected agent must still enforce cached window outside window"
    );

    // Inside Window 2 (advance +6h into [T0+6h..T0+9h], a fresh slot past rollback backoff):
    // cached approval re-installs u1 (skipping unapproved u2), and the WU-74/WU-153 1-per-revision reboot limit
    // survived the reboot & restart -> ZERO second restart!
    p3_2d5_tick_offline(&mut agent2, &mut driver2, &desk2, &mut seen2, 340 * MINUTE, 30_000);
    assert_eq!(
        p3_2d5_installed_updates(&windows),
        [who(1, 1), who(1, 1)],
        "restarted disconnected agent must install approved u1 from cached policy and never unapproved u2: report={:?}",
        agent2.patch_engine().report()
    );
    p3_2d5_tick_offline(&mut agent2, &mut driver2, &desk2, &mut seen2, 15 * MINUTE, 10_000);
    assert!(
        driver2.inner.restarts.is_empty(),
        "WU-74/WU-153: reboot limit must survive reboot & restart (no second policy restart for rolled-back u1)"
    );
    assert!(room2.shows().is_empty(), "must not show restart notice when revision reboot limit is exhausted");
    assert_eq!(p3_2d5_restart_status(&agent2).and_then(|(_, p)| p), Some(RestartProblem::StillRequired));

    // 3. While still inside the open window and disconnected, trigger a sleep/resume on the non-sleep-counting
    //    monotonic clock (`PR-146` -> UncertainResume) and offer approved u3: must start ZERO newly approved work!
    driver2.inner.resume_pending.store(true, Ordering::SeqCst);
    let mut cut_transport = harness.agent_transport();
    let _ = agent2.step(&mut driver2, &mut cut_transport);
    assert!(
        driver2.inner.log.events().iter().any(|ev| matches!(ev, LogEvent::UncertainResume)),
        "PR-146: resume on non-sleep-counting clock must invalidate server time estimate"
    );
    {
        let mut inside = windows.0.lock().expect("machine");
        inside.search = Some(found(2, &[], vec![make_update(2), make_update(3)]));
    }
    desk2.pc().people = vec![person(1)];
    p3_2d5_tick_offline(&mut agent2, &mut driver2, &desk2, &mut seen2, 30 * MINUTE, 30_000);
    assert_eq!(
        p3_2d5_installed_updates(&windows),
        [who(1, 1), who(1, 1)],
        "P2.4/PR-146: must start zero newly approved work (u3) while server time is uncertain"
    );
}

/// `P3.2d5` Criterion 2 (`WU-4`, `WU-41`, `WU-47`, `WU-74` to `WU-83`, `WU-90`, `WU-152` to `WU-160`, `P6.4`):
/// Proves against a real server:
/// 1. Under `P6.4`'s `observe` policy: neither installs updates nor starts reboots (even with eligible approved
///    updates, open window, and pending reboot).
/// 2. Under `enforce`: immediately re-checks policy/window right before install and right before restart;
///    never interrupts an in-progress WUA install when the window closes; never catches up a missed reboot.
/// 3. Notice edge cases: locked user (`away_sessions = wait` blocks restart), newly connected user resets and
///    gets full notice time, stale reply (old `notice_id`) ignored, lost notice (process dies -> re-shown after
///    wait, no premature restart), conflicting replies (`RestartNow` + `Snooze` -> snooze wins), and snoozes
///    survive a reboot.
#[test]
fn p3_2d5_c2_observe_blocks_all_work_rechecks_snooze_survives_reboot_and_notice_edge_cases() {
    use super::notice::{SimDesk, person};
    use super::patch::{HOUR, found, plain};
    use super::patch_work::{MINUTE, boot, downloaded, item, operation, who};
    use super::restart::Room;
    use crate::notice::{Answer, Said};
    use crate::patch::{RawEnvironment, RawMachine, RawUpdate};
    use ownrmm_proto::patch::{OutcomeState, PatchControl, RestartProblem, RestartState};
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;

    let Some(mut harness) = RealServerHarness::start() else {
        return;
    };

    const DAY_MS: u64 = 24 * HOUR;
    let now_ms = SystemWallClock.unix_ms();
    let tenant = harness.create_tenant("P32d5 Criterion 2").id;
    let site_observe = harness.create_site(&tenant, "Observe Site");
    let site_recheck_install = harness.create_site(&tenant, "Recheck Install Policy Site");
    let site_window = harness.create_site(&tenant, "Window Only Site");
    let site_recheck_restart = harness.create_site(&tenant, "Recheck Restart Policy Site");
    let site_notify = harness.create_site(&tenant, "Notify Site");
    let make_update = |n: u32| RawUpdate { changed_ms: Some(now_ms - 30 * DAY_MS), ..downloaded(n) };

    // Seed u1 and u2 and approve both at the tenant level so every site receives the approvals on its first PolicySet.
    p3_2d5_seed_offered_updates(&harness, &tenant, &site_observe.id, vec![make_update(1), make_update(2)]);
    p3_2d5_approve_tenant_update(&harness, &tenant, who(1, 1).update_id());
    p3_2d5_approve_tenant_update(&harness, &tenant, who(2, 1).update_id());

    // 1. P6.4 observation-only policy (`observe`), always-open window, notify restarts.
    let observe_doc = format!(
        r#"{{"enforcement_mode":{{"value":"observe","locked":false}},"maintenance_windows":{{"value":[{}],"locked":false}},"restart_policy":{{"value":"notify","locked":false}},"notice_minutes":{{"value":5,"locked":false}},"snooze_minutes":{{"value":60,"locked":false}},"snooze_limit":{{"value":2,"locked":false}},"away_sessions":{{"value":"wait","locked":false}}}}"#,
        all_day_window_json()
    );
    let pol_obs = p3_2d5_create_wu_policy(&harness, &tenant, "C2 Observe", &observe_doc);
    p3_2d5_assign_site_policy(&harness, &tenant, &site_observe.id, &pol_obs, 1);

    // 1b. Initially enforcing policy flipped to `observe` on the real server while an install is prepared (`WU-41`).
    let enforce_suppress_doc = format!(
        r#"{{"enforcement_mode":{{"value":"enforce","locked":false}},"maintenance_windows":{{"value":[{}],"locked":false}},"restart_policy":{{"value":"suppress","locked":false}}}}"#,
        all_day_window_json()
    );
    let pol_recheck_install =
        p3_2d5_create_wu_policy(&harness, &tenant, "C2 Recheck Install Policy", &enforce_suppress_doc);
    p3_2d5_assign_site_policy(&harness, &tenant, &site_recheck_install.id, &pol_recheck_install, 1);

    // 2. Enforce + `window_only` with five 60-minute windows:
    //    - Window 1 [now+5m .. now+65m]: proves WU-41 immediate window re-check right before install.
    //    - Window 2 [now+2h .. now+3h]: proves WU-47 never interrupts an in-progress WUA install on window close.
    //    - Window 3 [now+4h .. now+5h]: proves WU-78 awake window re-check withdraws notice when deadline moves past close.
    //    - Window 4 [now+6h .. now+7h]: proves WU-79/WU-158 awake window re-check right before restart call (no sleep).
    //    - Window 5 [now+8h .. now+9h]: proves WU-81 never catches up a missed reboot across sleep/window close.
    let w1 = utc_window_json(now_ms + 5 * MINUTE, 60);
    let w2 = utc_window_json(now_ms + 2 * HOUR, 60);
    let w3 = utc_window_json(now_ms + 4 * HOUR, 60);
    let w4 = utc_window_json(now_ms + 6 * HOUR, 60);
    let w5 = utc_window_json(now_ms + 8 * HOUR, 60);
    let window_doc = format!(
        r#"{{"enforcement_mode":{{"value":"enforce","locked":false}},"maintenance_windows":{{"value":[{w1},{w2},{w3},{w4},{w5}],"locked":false}},"restart_policy":{{"value":"window_only","locked":false}},"notice_minutes":{{"value":5,"locked":false}},"snooze_minutes":{{"value":60,"locked":false}},"snooze_limit":{{"value":2,"locked":false}},"away_sessions":{{"value":"wait","locked":false}}}}"#
    );
    let pol_win = p3_2d5_create_wu_policy(&harness, &tenant, "C2 Window Only", &window_doc);
    p3_2d5_assign_site_policy(&harness, &tenant, &site_window.id, &pol_win, 1);

    // 3. Enforce + `notify` (always-open window, 5-min notice, 60-min snooze, limit 2, `away_sessions = wait`).
    let notify_doc = format!(
        r#"{{"enforcement_mode":{{"value":"enforce","locked":false}},"maintenance_windows":{{"value":[{}],"locked":false}},"restart_policy":{{"value":"notify","locked":false}},"notice_minutes":{{"value":5,"locked":false}},"snooze_minutes":{{"value":60,"locked":false}},"snooze_limit":{{"value":2,"locked":false}},"away_sessions":{{"value":"wait","locked":false}}}}"#,
        all_day_window_json()
    );
    let pol_recheck_restart = p3_2d5_create_wu_policy(&harness, &tenant, "C2 Recheck Restart Policy", &notify_doc);
    p3_2d5_assign_site_policy(&harness, &tenant, &site_recheck_restart.id, &pol_recheck_restart, 1);
    let pol_notify = p3_2d5_create_wu_policy(&harness, &tenant, "C2 Notify", &notify_doc);
    p3_2d5_assign_site_policy(&harness, &tenant, &site_notify.id, &pol_notify, 1);

    // -------------------------------------------------------------------------------------------------
    // Part 1: Under P6.4's `observe` policy, neither installs updates nor starts reboots.
    // -------------------------------------------------------------------------------------------------
    {
        let tok = harness.create_enrollment_token(&tenant, &site_observe.id, 1);
        let windows = crate::sim::SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), restart_required: Some(true), ..plain() };
            inside.search = Some(found(2, &[], vec![make_update(1), make_update(2)]));
            inside.works = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(true),
                free_bytes: Some(100 << 30),
                metered: Some(false),
                ..RawMachine::default()
            };
        }
        let dir = TempDir::new("ownrmm-p32d5-c2-obs");
        let desk = SimDesk::with(&[1]);
        let room = Room::with(desk.clone());
        let mut driver = RealFsSimDriver::new(dir.path.clone(), "p32d5-c2-obs");
        room.lives_by_mono(driver.awake_clock());
        driver.inner.notices = Some(Box::new(room.clone()));
        driver.inner.patch = Some(Box::new(windows.clone()));
        driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

        let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open obs agent");
        assert!(matches!(agent.step(&mut driver, &mut harness.agent_transport()), LoopStep::Enrolled(_)));
        let log = driver.inner.log.clone();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "observe policy delivered", &|| {
            log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PatchScanFinished { .. }))
        });
        let mut seen = std::collections::BTreeSet::new();
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 45 * MINUTE, 30_000);
        assert_eq!(agent.patch_engine().report().expect("report").control, PatchControl::Observe);
        {
            let m = windows.0.lock().expect("machine");
            assert!(m.requests.is_empty() && m.orders.is_empty(), "P6.4 observe must never prepare or install");
        }
        assert!(room.shows().is_empty(), "P6.4 observe must never show a restart notice");
        assert!(driver.inner.restarts.is_empty(), "P6.4 observe must never restart");
    }

    // -------------------------------------------------------------------------------------------------
    // Part 1b: Immediate policy re-check right before install (`WU-41`): flip policy on the real server
    //          from `enforce` to `observe` while u1 is prepared (`Ready` held before `go_on`) -> agent
    //          receives `observe` from the real server and stands down with zero `orders`!
    // -------------------------------------------------------------------------------------------------
    {
        let tok = harness.create_enrollment_token(&tenant, &site_recheck_install.id, 1);
        let windows = crate::sim::SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), ..plain() };
            inside.search = Some(found(2, &[], vec![make_update(1)]));
            inside.works = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 << 30),
                metered: Some(false),
                ..RawMachine::default()
            };
        }
        let hold_ready = Arc::new(AtomicBool::new(true));
        let dir = TempDir::new("ownrmm-p32d5-c2-pol-install");
        let mut driver = RealFsSimDriver::new(dir.path.clone(), "p32d5-c2-pol-install");
        driver.inner.patch = Some(Box::new(HoldablePatchBackend::new(windows.clone(), Arc::clone(&hold_ready))));
        driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

        let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open recheck-install agent");
        assert!(matches!(agent.step(&mut driver, &mut harness.agent_transport()), LoopStep::Enrolled(_)));
        let log = driver.inner.log.clone();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "enforce policy delivered", &|| {
            log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PatchScanFinished { .. }))
        });
        let sha_enforce = agent.store().policy().expect("enforce policy").sha256;

        // Step until u1 is prepared (`requests.len() == 1`, `Ready` held before `go_on`).
        for _ in 0..200 {
            driver.mono.fast_forward_ms(1_000);
            agent.tick_patch(&mut driver);
            if !windows.0.lock().expect("machine").requests.is_empty() {
                break;
            }
        }
        assert_eq!(windows.0.lock().expect("machine").requests.len(), 1, "u1 must be prepared under enforce");
        assert!(windows.0.lock().expect("machine").orders.is_empty(), "order must not start while Ready is held");

        // Flip policy on the real server from `enforce` -> `observe`, restart server to deliver immediately,
        // wait for the real server to push `PolicySet` v2 (`observe`) to the agent.
        let _ = p3_2d5_update_wu_policy(
            &harness,
            &tenant,
            &pol_recheck_install,
            "C2 Recheck Install Policy",
            1,
            &observe_doc,
        );
        harness.restart_server();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "observe v2 delivered", &|| {
            log.events()
                .iter()
                .any(|ev| matches!(ev, LogEvent::PolicyAccepted { sha256, .. } if *sha256 != sha_enforce))
        });

        // Release `Ready`: PatchEngine immediately re-checks live policy (`observe`) right before `go_on` -> stands down!
        hold_ready.store(false, Ordering::SeqCst);
        driver.mono.fast_forward_ms(1_000);
        agent.tick_patch(&mut driver);
        assert_eq!(agent.patch_engine().report().expect("report").control, PatchControl::Observe);
        {
            let m = windows.0.lock().expect("machine");
            assert!(m.orders.is_empty(), "WU-41: policy flip enforce->observe before go_on must issue zero orders");
            assert_eq!(m.stood_down.len(), 1, "WU-41: prepared install must stand down when policy flips to observe");
        }
    }

    // -------------------------------------------------------------------------------------------------
    // Part 2: Under `enforce` (`window_only`): immediate re-check before install (`WU-41`), never
    //         interrupt in-progress WUA install when window closes (`WU-47`), never catch up a missed
    //         reboot (`WU-81`).
    // -------------------------------------------------------------------------------------------------
    {
        let tok = harness.create_enrollment_token(&tenant, &site_window.id, 1);
        let windows = crate::sim::SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), ..plain() };
            inside.search = Some(found(2, &[], vec![make_update(1)]));
            inside.works = true;
            inside.work_hangs = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 << 30),
                metered: Some(false),
                ..RawMachine::default()
            };
            inside.outcome = operation(2, true, vec![item(2, 0, true)]);
        }
        let dir = TempDir::new("ownrmm-p32d5-c2-win");
        let desk = SimDesk::with(&[1]);
        let room = Room::with(desk.clone());
        let mut driver = RealFsSimDriver::new(dir.path.clone(), "p32d5-c2-win");
        room.lives_by_mono(driver.awake_clock());
        driver.inner.notices = Some(Box::new(room.clone()));
        driver.inner.patch = Some(Box::new(windows.clone()));
        driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

        let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open win agent");
        assert!(matches!(agent.step(&mut driver, &mut harness.agent_transport()), LoopStep::Enrolled(_)));
        let log = driver.inner.log.clone();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "window_only policy delivered", &|| {
            log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PatchScanFinished { .. }))
        });
        let mut seen = std::collections::BTreeSet::new();

        // 2a. Immediate re-check right before install (`WU-41`): step into Window 1 (+5m..+65m) until u1 is
        //     prepared (`requests.len() == 1`), then advance 65 min past Window 1 end before `go_on` -> stands down!
        for _ in 0..600 {
            driver.mono.fast_forward_ms(1_000);
            agent.tick_patch(&mut driver);
            if !windows.0.lock().expect("machine").requests.is_empty() {
                break;
            }
        }
        assert_eq!(windows.0.lock().expect("machine").requests.len(), 1, "must prepare u1 inside Window 1");
        assert!(windows.0.lock().expect("machine").orders.is_empty());
        // Advance past Window 1 end (still well before Window 2 at +2h) -> stands down on first tick after close.
        driver.mono.fast_forward_ms(65 * MINUTE);
        agent.tick_patch(&mut driver);
        {
            let m = windows.0.lock().expect("machine");
            assert!(m.orders.is_empty(), "WU-41: must re-check window immediately before install");
            assert_eq!(m.stood_down.len(), 1, "WU-41: prepared install must stand down when window closes");
        }

        // 2b. Never interrupt an in-progress WUA install when Window 2 closes (`WU-47`):
        //     advance into Window 2 (+65 min -> T0+2h05m) until install order starts, then close Window 2 (+65 min).
        for _ in 0..1_000 {
            driver.mono.fast_forward_ms(10_000);
            agent.tick_patch(&mut driver);
            if !windows.0.lock().expect("machine").orders.is_empty() {
                break;
            }
        }
        assert_eq!(windows.0.lock().expect("machine").orders.len(), 1, "u1 install must start inside Window 2");
        // Advance 65 min in 30s steps so Window 2 closes completely while WUA install is running.
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 65 * MINUTE, 30_000);
        assert!(
            windows.0.lock().expect("machine").aborted.is_empty(),
            "WU-47: must NEVER interrupt an in-progress WUA install when the window closes"
        );
        windows.end_work();
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 10_000, 2_000);
        assert!(
            agent
                .patch_engine()
                .report()
                .expect("report")
                .outcomes
                .iter()
                .any(|o| o.identity == who(1, 1) && o.state == OutcomeState::RestartPending),
            "u1 must finish cleanly to RestartPending after Window 2 closed mid-install"
        );
        assert!(room.shows().is_empty() && driver.inner.restarts.is_empty(), "closed window starts no restart");

        // 2c. Awake window re-check immediately before restart under `window_only` (ZERO simulated sleep!):
        //     - Window 3 [now+4h..now+5h]: user 1 noticing; user 2 signs in, then user 3 signs in with < 5 min
        //       left so the new 5-min deadline moves past window close -> notices withdrawn immediately and zero
        //       restarts once window closes (`WU-78`).
        //     - Window 4 [now+6h..now+7h]: notice completes ~10 s before Window 4 closes, enters Step::Telling
        //       (`RestartState::Restarting`), and Window 4 closes while AWAKE in 1 s steps right before the
        //       `WU-79`/`WU-158` shutdown call -> notices withdrawn and zero restarts (`awake_lag_ms == 0`).
        desk.pc().people[0].is_away = true;
        for _ in 0..500 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 30_000);
            if agent.patch_engine().open_window().is_some_and(|w| w.left_ms <= 10 * MINUTE + 30_000) {
                break;
            }
        }
        assert!(
            agent
                .patch_engine()
                .open_window()
                .is_some_and(|w| w.left_ms > 10 * MINUTE && w.left_ms <= 10 * MINUTE + 30_000),
            "must reach final 10m30s of Window 3 while awake"
        );
        desk.pc().people[0].is_away = false;
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 5_000, 1_000);
        let p_w3 = p3_2d5_active_process_for(&desk, 1).expect("notice must start in Window 3");
        // Advance AWAKE 3m30s (left_ms ~6m45s, before 5-min deadline): user 2 signs in -> fresh 5-min notice!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 3 * MINUTE + 30_000, 15_000);
        desk.pc().people.push(person(2));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 10_000, 2_000);
        assert!(desk.pc().processes[p_w3].was_ended);
        let p_w3_u1 = p3_2d5_active_process_for(&desk, 1).expect("fresh Window 3 notice for user 1");
        let p_w3_u2 = p3_2d5_active_process_for(&desk, 2).expect("fresh Window 3 notice for user 2");
        // Advance AWAKE 3m (left_ms ~3m35s < 5 min, still 2 min before deadline): user 3 signs in ->
        // new 5-min notice cannot fit before Window 3 closes -> withdrawn immediately (`WU-78`)!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 3 * MINUTE, 15_000);
        desk.pc().people.push(person(3));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 10_000, 2_000);
        assert!(
            desk.pc().processes[p_w3_u1].was_ended && desk.pc().processes[p_w3_u2].was_ended,
            "WU-78: notices withdrawn when awake deadline passes window close"
        );
        // Advance AWAKE past Window 3 close (+5 min in 15 s steps): zero restarts, zero sleep lag!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 5 * MINUTE, 15_000);
        assert!(agent.patch_engine().open_window().is_none(), "Window 3 must now be closed");
        assert!(driver.inner.restarts.is_empty(), "WU-78: awake window close must cause zero restarts");
        assert_eq!(driver.awake_lag_ms.load(Ordering::SeqCst), 0, "Window 3 check must stay 100% awake");

        // Window 4 [now+6h..now+7h]: notice expires ~10 s before Window 4 closes and enters Step::Telling
        // (`RestartState::Restarting`); Window 4 closes while 100% AWAKE right before WU-79's shutdown call!
        desk.pc().people = vec![person(1)];
        desk.pc().people[0].is_away = true;
        for _ in 0..500 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 30_000);
            if agent.patch_engine().open_window().is_some_and(|w| w.left_ms <= 10 * MINUTE + 30_000) {
                break;
            }
        }
        desk.pc().people[0].is_away = false;
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 5_000, 1_000);
        let _p_w4_first = p3_2d5_active_process_for(&desk, 1).expect("notice must start in Window 4");
        // Advance AWAKE in 1 s steps until ~5m15s remain in Window 4, then user 2 signs in -> fresh 5-min notice
        // expires ~10 s before Window 4 closes!
        for _ in 0..400 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 1_000, 1_000);
            if agent.patch_engine().open_window().is_some_and(|w| w.left_ms <= 5 * MINUTE + 15_000) {
                break;
            }
        }
        desk.pc().people.push(person(2));
        // Tick strictly past RestartEngine's STEP_MS (5 s) so the new session is always polled regardless of phase.
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 6_000, 1_000);
        let p_w4_u1 = p3_2d5_active_process_for(&desk, 1).expect("fresh Window 4 notice for user 1");
        let p_w4_u2 = p3_2d5_active_process_for(&desk, 2).expect("fresh Window 4 notice for user 2");
        // Hold IsBusy look briefly in Step::Telling so Window 4 closes right before WU-79/WU-158 step 4!
        windows.0.lock().expect("machine").looks_hang = true;
        let mut saw_restarting = false;
        for _ in 0..330 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 1_000, 1_000);
            if p3_2d5_restart_status(&agent).map(|(s, _)| s) == Some(RestartState::Restarting) {
                saw_restarting = true;
            }
            if agent.patch_engine().open_window().is_none() {
                break;
            }
        }
        assert!(saw_restarting, "must enter Step::Telling (Restarting) right before Window 4 closes");
        assert!(agent.patch_engine().open_window().is_none(), "Window 4 must close while in Step::Telling");
        windows.0.lock().expect("machine").looks_hang = false;
        windows.push(crate::patch::PatchEvent::Look(Box::new(RawEnvironment {
            boot: boot(1),
            busy: Some(false),
            ..plain()
        })));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 10_000, 1_000);
        assert!(
            desk.pc().processes[p_w4_u1].was_ended && desk.pc().processes[p_w4_u2].was_ended,
            "WU-79: notices withdrawn when Window 4 closes right before restart call"
        );
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Pending));
        assert!(
            driver.inner.restarts.is_empty(),
            "WU-79: awake window close right before restart call must cause zero restarts"
        );
        assert_eq!(driver.awake_lag_ms.load(Ordering::SeqCst), 0, "Window 4 check must stay 100% awake");

        // 2d. Never catch up a missed reboot (`WU-81`): advance into Window 5 [now+8h..now+9h],
        //     wait for 5-min notice to start, then simulate sleep for 65 min (past deadline AND Window 5 end!).
        //     Notice must be withdrawn and ZERO restarts occur!
        desk.pc().people = vec![person(1)];
        let mut p_missed = None;
        for _ in 0..400 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 30_000);
            if let Some(idx) = p3_2d5_active_process_for(&desk, 1) {
                p_missed = Some(idx);
                break;
            }
        }
        let p_missed = p_missed.expect("notice must start when Window 5 opens");
        // Sleep 65 minutes: past BOTH the 5-min notice deadline AND the entire 60-min Window 5 end!
        driver.simulate_sleep_ms(65 * MINUTE);
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 5_000);
        assert!(desk.pc().processes[p_missed].was_ended, "WU-81: notice must be withdrawn after sleep gap");
        assert!(
            driver.inner.restarts.is_empty(),
            "WU-81: must NEVER catch up a missed reboot after sleep/window close"
        );
    }

    // -------------------------------------------------------------------------------------------------
    // Part 2e: Immediate policy re-check right before restart (`WU-75`, `WU-79`): flip policy on the
    //          real server from `enforce`/`notify` to `observe`/`suppress` while `Noticing` -> agent
    //          receives the updated policy from the real server, withdraws notices, and never restarts!
    // -------------------------------------------------------------------------------------------------
    {
        let tok = harness.create_enrollment_token(&tenant, &site_recheck_restart.id, 1);
        let windows = crate::sim::SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), ..plain() };
            inside.search = Some(found(2, &[], vec![make_update(1)]));
            inside.works = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 << 30),
                metered: Some(false),
                ..RawMachine::default()
            };
            inside.outcome = operation(2, true, vec![item(2, 0, true)]);
        }
        let dir = TempDir::new("ownrmm-p32d5-c2-pol-restart");
        let desk = SimDesk::with(&[1]);
        let room = Room::with(desk.clone());
        let mut driver = RealFsSimDriver::new(dir.path.clone(), "p32d5-c2-pol-restart");
        room.lives_by_mono(driver.awake_clock());
        driver.inner.notices = Some(Box::new(room.clone()));
        driver.inner.patch = Some(Box::new(windows.clone()));
        driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

        let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open recheck-restart agent");
        assert!(matches!(agent.step(&mut driver, &mut harness.agent_transport()), LoopStep::Enrolled(_)));
        let log = driver.inner.log.clone();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "notify policy delivered", &|| {
            log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PatchScanFinished { .. }))
        });
        let sha_notify = agent.store().policy().expect("notify policy").sha256;
        let mut seen = std::collections::BTreeSet::new();

        // Advance past 30-min settle until notice is actively shown on user 1's screen (`RestartState::Noticing`).
        let mut p_noticing = None;
        for _ in 0..120 {
            p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 30_000);
            if let Some(idx) = p3_2d5_active_process_for(&desk, 1) {
                p_noticing = Some(idx);
                break;
            }
        }
        let p_noticing = p_noticing.expect("notice must start under enforce/notify");
        // Advance 4 min (1 min left before restart deadline -> still Noticing, 0 restarts).
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 4 * MINUTE, 15_000);
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Noticing));
        assert!(driver.inner.restarts.is_empty());

        // Flip policy on the real server to `observe` + `suppress`, restart server to push immediately,
        // wait for the real server to deliver `PolicySet` v2 while `Noticing`!
        let suppress_doc = format!(
            r#"{{"enforcement_mode":{{"value":"observe","locked":false}},"maintenance_windows":{{"value":[{}],"locked":false}},"restart_policy":{{"value":"suppress","locked":false}}}}"#,
            all_day_window_json()
        );
        let _ = p3_2d5_update_wu_policy(
            &harness,
            &tenant,
            &pol_recheck_restart,
            "C2 Recheck Restart Policy",
            1,
            &suppress_doc,
        );
        harness.restart_server();
        let (mut agent, mut driver) =
            run_agent_until(&harness, agent, driver, "suppress/observe v2 delivered", &|| {
                log.events()
                    .iter()
                    .any(|ev| matches!(ev, LogEvent::PolicyAccepted { sha256, .. } if *sha256 != sha_notify))
            });

        // Advance 5 more min past original notice deadline: notice withdrawn and ZERO restarts!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 5 * MINUTE, 5_000);
        assert!(
            desk.pc().processes[p_noticing].was_ended,
            "WU-75/WU-79: notice must be withdrawn immediately when policy flips to observe/suppress"
        );
        assert_eq!(agent.patch_engine().report().expect("report").control, PatchControl::Observe);
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Pending));
        assert!(driver.inner.restarts.is_empty(), "WU-75/WU-79: policy flip before restart must cause zero restarts");
    }

    // -------------------------------------------------------------------------------------------------
    // Part 3: Under `enforce` (`notify`): locked user, newly connected user (+ session re-check),
    //         stale reply, lost notice, conflicting replies (`RestartNow` + `Snooze`), and snooze
    //         surviving a reboot (`WU-76`, `WU-77`, `WU-78`, `WU-79`, `WU-80`, `WU-90`, `WU-160`).
    // -------------------------------------------------------------------------------------------------
    {
        let tok = harness.create_enrollment_token(&tenant, &site_notify.id, 1);
        let windows = crate::sim::SimulatedPatchBackend::default();
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment = RawEnvironment { boot: boot(1), ..plain() };
            inside.search = Some(found(2, &[], vec![make_update(1)]));
            inside.works = true;
            inside.machine = RawMachine {
                busy: Some(false),
                restart_first: Some(false),
                free_bytes: Some(100 << 30),
                metered: Some(false),
                ..RawMachine::default()
            };
            inside.outcome = operation(2, true, vec![item(2, 0, true)]);
        }
        let state_dir = TempDir::new("ownrmm-p32d5-c2-notify");
        let desk = SimDesk::with(&[1]);
        desk.pc().people[0].is_away = true; // start locked to prove 3a right after u1 installs
        let room = Room::with(desk.clone());
        let mut driver = RealFsSimDriver::new(state_dir.path.clone(), "p32d5-c2-notify");
        room.lives_by_mono(driver.awake_clock());
        driver.inner.notices = Some(Box::new(room.clone()));
        driver.inner.patch = Some(Box::new(windows.clone()));
        driver.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
        driver.inner.enrollment_token = Some(EnrollmentToken::parse(&tok.token).expect("token"));

        let mut agent = AgentLoop::open(restarting_config(), &driver).expect("open notify agent");
        assert!(matches!(agent.step(&mut driver, &mut harness.agent_transport()), LoopStep::Enrolled(_)));
        let log = driver.inner.log.clone();
        let (mut agent, mut driver) = run_agent_until(&harness, agent, driver, "notify policy delivered", &|| {
            log.events().iter().any(|ev| matches!(ev, LogEvent::PolicyAccepted { .. }))
                && log.events().iter().any(|ev| matches!(ev, LogEvent::PatchScanFinished { .. }))
        });
        let mut seen = std::collections::BTreeSet::new();

        // Advance 40 min (past 30-min settle -> u1 installs and creates an Ownrmm restart need; user 1 is LOCKED).
        // Note: u1 may finish installing during the initial connected handshake (so the server confirms its outcome
        // and clears it from `report.outcomes`), so verify via both `windows` orders and the live `Ownrmm` restart need.
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 40 * MINUTE, 30_000);
        assert_eq!(p3_2d5_installed_updates(&windows), [who(1, 1)], "u1 must install on notify site");
        assert!(
            matches!(
                agent.patch_engine().report().expect("report").restart,
                ownrmm_proto::patch::RestartReport::Needed(r)
                    if r.cause == ownrmm_proto::patch::RestartCause::Ownrmm
            ),
            "u1 install must produce an Ownrmm restart need: report={:?}",
            agent.patch_engine().report()
        );

        // 3a. Locked user (`away_sessions = wait` blocks restart, `WU-77`).
        assert!(desk.pc().processes.is_empty(), "WU-77: locked user with away_sessions=wait gets no notice process");
        assert!(driver.inner.restarts.is_empty());
        assert_eq!(p3_2d5_restart_status(&agent), Some((RestartState::Pending, Some(RestartProblem::SessionAway))));

        // Unlock user 1 -> notice starts for user 1.
        desk.pc().people[0].is_away = false;
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 5_000);
        let p_old = p3_2d5_active_process_for(&desk, 1).expect("notice started for unlocked user 1");

        // 3b. Newly connected user resets and gets full notice time (`WU-78`, `WU-79` session re-check).
        //     Advance 4m30s (30s before user 1's 5-min deadline), then user 2 signs in!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 4 * MINUTE + 30_000, 15_000);
        desk.pc().people.push(person(2));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 15_000, 5_000);
        assert!(desk.pc().processes[p_old].was_ended, "WU-78: old notice withdrawn when user 2 signed in");
        let p_u1 = p3_2d5_active_process_for(&desk, 1).expect("fresh notice for user 1");
        let p_u2 = p3_2d5_active_process_for(&desk, 2).expect("fresh notice for user 2");
        assert_ne!(p_u1, p_old);
        // Advance 2 min (past p_old's 5-min deadline, only 2 min into fresh 5-min round) -> must NOT restart!
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 2 * MINUTE, 15_000);
        assert!(driver.inner.restarts.is_empty(), "WU-78: newly connected user must get full notice time");
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Noticing));

        // 3c. Stale reply (old `notice_id` on withdrawn process `p_old`) MUST be ignored (`WU-160` row 19).
        desk.say(p_old, Said::Answer(Answer::RestartNow));
        desk.say(p_u2, Said::Answer(Answer::RestartNow));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 5_000);
        assert!(driver.inner.restarts.is_empty(), "WU-160 row 19: stale reply on old notice_id must be ignored");
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Noticing));

        // 3d. Lost notice (process dies -> re-shown after 15-min wait, no premature restart, `WU-90`, `WU-160` row 3).
        {
            let mut pc = desk.pc();
            pc.processes[p_u1].is_pipe_broken = true;
            pc.processes[p_u1].is_gone = true;
        }
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 30_000, 5_000);
        assert!(driver.inner.restarts.is_empty(), "WU-90: lost notice must not cause premature restart");
        assert_eq!(p3_2d5_restart_status(&agent), Some((RestartState::Pending, Some(RestartProblem::NoticeFailed))));
        assert_eq!(agent.patch_engine().restart_notes().lost, 1);
        let shows_after_lost = room.shows().len();
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 10 * MINUTE, 30_000);
        assert_eq!(room.shows().len(), shows_after_lost, "WU-90: must wait 15 min before re-showing lost notice");
        assert!(driver.inner.restarts.is_empty());
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 6 * MINUTE, 15_000);
        assert!(room.shows().len() > shows_after_lost, "WU-90: lost notice must be re-shown after wait");
        let p_u1_retry = p3_2d5_active_process_for(&desk, 1).expect("re-shown notice for user 1");
        let p_u2_retry = p3_2d5_active_process_for(&desk, 2).expect("re-shown notice for user 2");

        // 3e. Conflicting replies (`RestartNow` + `Snooze` -> snooze wins, `WU-76`).
        desk.say(p_u1_retry, Said::Answer(Answer::RestartNow));
        desk.say(p_u2_retry, Said::Answer(Answer::Snooze));
        p3_2d5_tick_offline(&mut agent, &mut driver, &desk, &mut seen, 20_000, 5_000);
        assert!(driver.inner.restarts.is_empty(), "WU-76: Snooze must beat RestartNow");
        assert_eq!(p3_2d5_restart_status(&agent).map(|(s, _)| s), Some(RestartState::Snoozed));
        assert_eq!(agent.patch_engine().restart_notes().snoozes_used, 1);
        assert!(agent.patch_engine().restart_notes().snooze.is_some());

        // 3f. Snoozes survive a reboot (`WU-80`, `WU-83`): reboot PC (`boot(2)`), restart agent from disk,
        //     install u2 (`RestartPending`), verify pre-boot snooze blocks any notice until snooze expires and
        //     preserves `snoozes_used == 1`, then unanimous `RestartNow` restarts cleanly!
        drop(agent);
        {
            let mut inside = windows.0.lock().expect("machine");
            inside.environment.boot = boot(2);
            inside.search = Some(found(2, &[], vec![make_update(2)]));
            // u1 still requires a restart after boot (`WU-80`, `WU-83`), so the need persists while u2 installs.
            let still_waits = RawUpdate { installed: Some(false), restart_required: Some(true), ..make_update(1) };
            inside.checks.insert(who(1, 1), found(2, &[], vec![still_waits]).expect("still waits check"));
            inside.works = false;
            inside.work_hangs = false;
            inside.outcome = operation(2, true, vec![item(2, 0, true)]);
        }
        let desk_boot2 = SimDesk::with(&[1, 2]);
        let room_boot2 = Room::with(desk_boot2.clone());
        let mut driver_boot2 = RealFsSimDriver::new(state_dir.path.clone(), "p32d5-c2-notify");
        room_boot2.lives_by_mono(driver_boot2.awake_clock());
        driver_boot2.inner.notices = Some(Box::new(room_boot2.clone()));
        driver_boot2.inner.patch = Some(Box::new(windows.clone()));
        driver_boot2.inner.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);

        let agent_boot2 = AgentLoop::open(restarting_config(), &driver_boot2).expect("reopen after reboot");
        assert_eq!(agent_boot2.patch_engine().restart_notes().snoozes_used, 1, "WU-80: snooze count survived reboot");
        assert!(agent_boot2.patch_engine().restart_notes().snooze.is_some(), "WU-80: snooze deadline survived reboot");

        let log_boot2 = driver_boot2.inner.log.clone();
        let (mut agent_boot2, mut driver_boot2) =
            run_agent_until(&harness, agent_boot2, driver_boot2, "post-reboot Welcome time", &|| {
                log_boot2.events().iter().any(|ev| matches!(ev, LogEvent::ChannelAuthenticated { .. }))
            });
        harness.proxy.set_network_cut(true);
        windows.0.lock().expect("machine").works = true;
        let mut seen_boot2 = std::collections::BTreeSet::new();

        // Advance 40 min post-boot (past 30-min settle -> u2 installs to RestartPending, still 20 min before
        // the 60-min surviving snooze expires!): zero notices, zero restarts, snoozes_used stays 1!
        p3_2d5_tick_offline(&mut agent_boot2, &mut driver_boot2, &desk_boot2, &mut seen_boot2, 40 * MINUTE, 30_000);
        assert!(
            agent_boot2
                .patch_engine()
                .report()
                .expect("report")
                .outcomes
                .iter()
                .any(|o| o.identity == who(2, 1) && o.state == OutcomeState::RestartPending),
            "u2 must install to RestartPending on boot(2)"
        );
        assert_eq!(agent_boot2.patch_engine().restart_notes().snoozes_used, 1, "WU-80: snoozes_used stays 1");
        assert!(room_boot2.shows().is_empty(), "WU-80: no notice may start before pre-boot snooze expires");
        assert!(driver_boot2.inner.restarts.is_empty());

        // Advance 22 more min (past 60-min surviving snooze expiry): notice starts for both users with snoozes_used == 1!
        p3_2d5_tick_offline(&mut agent_boot2, &mut driver_boot2, &desk_boot2, &mut seen_boot2, 22 * MINUTE, 15_000);
        assert_eq!(room_boot2.shows().len(), 1, "notice must start once surviving snooze expires");
        assert_eq!(agent_boot2.patch_engine().restart_notes().snoozes_used, 1);
        let p_b2_u1 = p3_2d5_active_process_for(&desk_boot2, 1).expect("post-snooze notice for user 1");
        let p_b2_u2 = p3_2d5_active_process_for(&desk_boot2, 2).expect("post-snooze notice for user 2");
        desk_boot2.say(p_b2_u1, Said::Answer(Answer::RestartNow));
        desk_boot2.say(p_b2_u2, Said::Answer(Answer::RestartNow));
        p3_2d5_tick_offline(&mut agent_boot2, &mut driver_boot2, &desk_boot2, &mut seen_boot2, 20_000, 1_000);
        assert_eq!(driver_boot2.inner.restarts, [true], "unanimous RestartNow after surviving snooze restarts once");
    }
}
