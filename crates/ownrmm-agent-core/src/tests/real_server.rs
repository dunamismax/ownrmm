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

struct TlsAgentProxy {
    addr: SocketAddr,
    captured_agent_bytes: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    network_cut: Arc<AtomicBool>,
    drop_server_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_server_frame: Arc<AtomicBool>,
    drop_client_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_client_frame: Arc<AtomicBool>,
    accept_thread: Option<JoinHandle<()>>,
}

impl TlsAgentProxy {
    fn start(server_config: Arc<ServerConfig>, upstream: SocketAddr) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind TLS proxy");
        listener.set_nonblocking(true).expect("nonblocking listener");
        let addr = listener.local_addr().expect("proxy addr");
        let captured_agent_bytes = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let network_cut = Arc::new(AtomicBool::new(false));
        let drop_server_frame_matching = Arc::new(Mutex::new(None));
        let dropped_server_frame = Arc::new(AtomicBool::new(false));
        let drop_client_frame_matching = Arc::new(Mutex::new(None));
        let dropped_client_frame = Arc::new(AtomicBool::new(false));

        let stop_bg = Arc::clone(&stop);
        let cut_bg = Arc::clone(&network_cut);
        let cap_bg = Arc::clone(&captured_agent_bytes);
        let drop_match_bg = Arc::clone(&drop_server_frame_matching);
        let dropped_bg = Arc::clone(&dropped_server_frame);
        let drop_client_match_bg = Arc::clone(&drop_client_frame_matching);
        let dropped_client_bg = Arc::clone(&dropped_client_frame);
        let accept_thread = thread::spawn(move || {
            let mut workers: Vec<JoinHandle<()>> = Vec::new();
            while !stop_bg.load(Ordering::SeqCst) {
                match listener.accept() {
                    Ok((client_tcp, _)) => {
                        if cut_bg.load(Ordering::SeqCst) {
                            drop(client_tcp);
                            continue;
                        }
                        let cfg = Arc::clone(&server_config);
                        let cap = Arc::clone(&cap_bg);
                        let stop_w = Arc::clone(&stop_bg);
                        let cut_w = Arc::clone(&cut_bg);
                        let dm = Arc::clone(&drop_match_bg);
                        let df = Arc::clone(&dropped_bg);
                        let dcm = Arc::clone(&drop_client_match_bg);
                        let dcf = Arc::clone(&dropped_client_bg);
                        workers.push(thread::spawn(move || {
                            proxy_one_connection(client_tcp, cfg, upstream, cap, stop_w, cut_w, dm, df, dcm, dcf);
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

        Self {
            addr,
            captured_agent_bytes,
            stop,
            network_cut,
            drop_server_frame_matching,
            dropped_server_frame,
            drop_client_frame_matching,
            dropped_client_frame,
            accept_thread: Some(accept_thread),
        }
    }

    fn captured_bytes(&self) -> Vec<Vec<u8>> {
        self.captured_agent_bytes.lock().expect("lock").clone()
    }

    /// Cuts or restores the network between the agent and `ownrmm-server`: when cut, active TLS connections are
    /// severed immediately and new TCP connections are dropped without completing a handshake.
    fn set_network_cut(&self, cut: bool) {
        self.network_cut.store(cut, Ordering::SeqCst);
    }

    /// Arms a one-shot fault that drops the next server->agent frame containing all `needles` and severs
    /// the TCP connection (simulating a lost receipt after `ownrmm-server` committed to PostgreSQL).
    fn arm_drop_server_frame_once(&self, needles: Vec<Vec<u8>>) {
        self.dropped_server_frame.store(false, Ordering::SeqCst);
        *self.drop_server_frame_matching.lock().expect("lock") = Some(needles);
    }

    fn did_drop_server_frame(&self) -> bool {
        self.dropped_server_frame.load(Ordering::SeqCst)
    }

    /// Arms a one-shot fault that drops the next client->server WebSocket text frame whose unmasked payload
    /// contains all `needles` and severs the TCP connection BEFORE those bytes reach `ownrmm-server`.
    fn arm_drop_client_frame_once(&self, needles: Vec<Vec<u8>>) {
        self.dropped_client_frame.store(false, Ordering::SeqCst);
        *self.drop_client_frame_matching.lock().expect("lock") = Some(needles);
    }

    fn did_drop_client_frame(&self) -> bool {
        self.dropped_client_frame.load(Ordering::SeqCst)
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

#[expect(clippy::too_many_arguments, reason = "test TLS reverse proxy fault-injection handles")]
fn proxy_one_connection(
    mut client_tcp: TcpStream,
    server_config: Arc<ServerConfig>,
    upstream_addr: SocketAddr,
    captured: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    network_cut: Arc<AtomicBool>,
    drop_server_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_server_frame: Arc<AtomicBool>,
    drop_client_frame_matching: Arc<Mutex<Option<Vec<Vec<u8>>>>>,
    dropped_client_frame: Arc<AtomicBool>,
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
        if stop.load(Ordering::SeqCst) {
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
        if head_buf.len() > 16 * 1024 || stop.load(Ordering::SeqCst) {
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
    captured.lock().expect("lock").push(head_buf.clone());

    let Ok(head_str) = std::str::from_utf8(&head_buf[..head_end]) else {
        return;
    };
    let mut lines = head_str.split("\r\n");
    let Some(req_line) = lines.next() else {
        return;
    };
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

    // Switch both sockets to nonblocking and pump full-duplex bytes until either side closes.
    if client_tcp.set_nonblocking(true).is_err() || upstream_tcp.set_nonblocking(true).is_err() {
        return;
    }

    let mut client_eof = false;
    let mut upstream_eof = false;
    let mut to_upstream_pos = 0usize;

    while !stop.load(Ordering::SeqCst) && !network_cut.load(Ordering::SeqCst) {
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
                        captured.lock().expect("lock").push(tmp[..n].to_vec());
                        to_upstream.extend_from_slice(&tmp[..n]);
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
                let mut guard = drop_client_frame_matching.lock().expect("lock");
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
                dropped_client_frame.store(true, Ordering::SeqCst);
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
                    conn.send_close_notify();
                    progressed = true;
                }
                Ok(n) => {
                    progressed = true;
                    let should_drop = {
                        let mut guard = drop_server_frame_matching.lock().expect("lock");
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
                        dropped_server_frame.store(true, Ordering::SeqCst);
                        // Drop the server's frame and sever the socket without forwarding it to the agent.
                        break;
                    }
                    if conn.writer().write_all(&tmp[..n]).is_err() {
                        break;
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
    server_child: Child,
    server_logs: Arc<Mutex<Vec<String>>>,
    _log_thread: JoinHandle<()>,
    operator_addr: SocketAddr,
    proxy: TlsAgentProxy,
    ca: TestCa,
    server_pin: Sha256Hex,
    session_cookie: String,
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
        let mut server_child = Command::new(&server_bin)
            .arg("serve")
            .env_remove("DATABASE_URL")
            .env_remove("OWNRMM_STATE_DIR")
            .env("OWNRMM_DATABASE_URL", &web_url)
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

        // Wait until `ownrmm-server` logs both `listening` addresses and `started`.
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

    fn agent_transport(&self) -> LiveTransport {
        let origin = AgentOrigin::with_port(AGENT_ORIGIN, self.proxy.addr.port()).expect("dev origin");
        let mut cfg = TransportConfig::new(origin);
        cfg.trust = TlsTrust::DevRoots(vec![self.ca.cert_der.clone()]);
        cfg.pins = TlsPinSet::new(vec![self.server_pin]).expect("pin");
        cfg.resolver = Arc::new(FixedResolver(self.proxy.addr));
        LiveTransport::new(cfg)
    }

    fn create_tenant(&self, name: &str) -> TenantInfo {
        let body = json::encode(&CreateTenantRequest { name: name.to_owned() }, 4096).expect("encode");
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
struct RealFsSimDriver {
    inner: SimulatedDriver,
    storage: Arc<FsStorage>,
    keys: SimulatedFsKeyCustody,
    mono: Arc<OffsetMonotonicClock>,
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
            wall: SystemWallClock,
            rng: OsRandom,
            skip_sleep: true,
        }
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
        let bad_policy =
            PolicySet { version: 2, sha256: Sha256Hex::of(&bad_schema_doc), document: Bytes(bad_schema_doc) };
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
    let (mut agent, mut driver) =
        run_until(agent, driver, harness.agent_transport(), "initial policy report seq 1", &|| {
            query_report(&harness).is_some_and(|(_, seq, _, _, _)| seq >= 1)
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

    // 4c. Reconnect -> agent replays seq 2 -> server returns `duplicate` -> EXACTLY ONE transition in PostgreSQL!
    let log_for_dup = log_handle.clone();
    let (mut agent, mut driver) = run_until(
        agent,
        driver,
        harness.agent_transport(),
        "duplicate ack dequeues replayed seq 2",
        &|| {
            log_for_dup.events().iter().any(|ev| {
                matches!(ev, LogEvent::PolicyReportDelivered { family, sequence: 2, duplicate: true } if family == "defender")
            })
        },
    );
    assert_eq!(agent.store().policy_store().queued_len(), 0, "duplicate ack must dequeue seq 2");
    assert_eq!(
        query_report(&harness).expect("seq 2 after replay"),
        report_snap_before_replay,
        "duplicate replay must leave device_policy_reports row ID and received_at bit-for-bit identical"
    );
    assert_eq!(
        query_setting(&harness, "cloud_extended_timeout_s").expect("setting after replay"),
        setting_snap_before_replay,
        "duplicate replay must leave app.compliance row ID and reported_at bit-for-bit identical (1 transition)"
    );
    assert_eq!(count_audit(&harness), audit_before_replay, "duplicate replay must write zero extra audit entries");

    // 5. Restart the agent after an offline repair:
    //    Cut network -> mutate `pua_protection` by hand (1 Block -> 2 Audit) -> offline cycle repairs it ->
    //    DROP `AgentLoop` completely and reopen from the same `FsStorage` directory -> prove `DF-55` state and
    //    spooled `seq = 3` survive restart, post-restart startup cycle issues ZERO Defender writes (`DF-54`),
    //    reconnect uploads seq 3 and seq 4 cleanly in ascending order, and server pushes NO duplicate `policy.set`.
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
    assert_eq!(agent.store().policy_store().queued_reports()[0].sequence, 3);
    let rep3_id = agent.store().policy_store().queued_reports()[0].report_id.clone();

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
    assert_eq!(restarted.store().policy_store().queued_len(), 1, "spooled seq 3 must survive restart (DF-55)");
    assert_eq!(restarted.store().policy_store().queued_reports()[0].report_id, rep3_id);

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
    assert_eq!(queued_seqs, vec![3, 4], "spool must hold repaired seq 3 followed by compliant seq 4");

    // Restore network -> reconnect -> uploads seq 3 and seq 4 in order; server sends NO duplicate `policy.set`!
    harness.proxy.set_network_cut(false);
    let policy_accepted_before =
        log_handle.events().iter().filter(|e| matches!(e, LogEvent::PolicyAccepted { .. })).count();
    let log_for_seq4 = log_handle.clone();
    let (restarted, _driver) =
        run_until(restarted, driver, harness.agent_transport(), "post-restart upload reaches seq 4", &|| {
            query_report(&harness).is_some_and(|(_, seq, _, _, _)| seq == 4)
                && log_for_seq4.events().iter().any(|ev| {
                    matches!(
                        ev,
                        LogEvent::PolicyReportDelivered { family, sequence: 4, duplicate: false }
                            if family == "defender"
                    )
                })
        });
    assert_eq!(restarted.store().policy_store().queued_len(), 0, "both seq 3 and seq 4 must be acknowledged");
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

    let drain_policy_ack = |mut a: AgentLoop, mut d: RealFsSimDriver, label: &str| -> (AgentLoop, RealFsSimDriver) {
        let ack_deadline = Instant::now() + Duration::from_secs(5);
        while a.store().policy_store().queued_len() > 0 {
            assert!(Instant::now() < ack_deadline, "{label}: policy.report.ack did not drain spool");
            let start = Instant::now();
            (a, d) =
                run_until(a, d, harness.agent_transport(), label, &|| start.elapsed() >= Duration::from_millis(50));
        }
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

    // 3. RESTORE NETWORK -> both upload spooled evidence in ascending sequence order to real `ownrmm-server`!
    harness.proxy.set_network_cut(false);
    let (agent1, driver1) = run_until(agent1, driver1, harness.agent_transport(), "dev1 uploads seq 3", &|| {
        query_report(&harness, &did1).is_some_and(|(seq, _, _)| seq == 3)
    });
    let (agent1, driver1) = drain_policy_ack(agent1, driver1, "dev1 seq 3 ack");
    let (agent2, driver2) = run_until(agent2, driver2, harness.agent_transport(), "dev2 uploads seq 3", &|| {
        query_report(&harness, &did2).is_some_and(|(seq, _, _)| seq == 3)
    });
    let (mut agent2, mut driver2) = drain_policy_ack(agent2, driver2, "dev2 seq 3 ack");

    assert_eq!(agent1.store().policy_store().queued_len(), 0);
    assert_eq!(agent2.store().policy_store().queued_len(), 0);
    assert_eq!(query_report(&harness, &did1), Some((3, sha1.to_string(), "active".to_owned())));
    assert_eq!(query_report(&harness, &did2), Some((3, sha2.to_string(), "off".to_owned())));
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
    //    applies cached policy, uploads seq 4, and rollout gate now PROCEEDS!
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
    let dev2_report_seq4 = agent2.store().policy_store().last_report().expect("dev2 seq4").clone();
    assert_eq!(dev2_report_seq4.sequence, 4);

    let (agent2, driver2) = run_until(agent2, driver2, harness.agent_transport(), "dev2 uploads seq 4", &|| {
        query_report(&harness, &did2).is_some_and(|(seq, _, _)| seq == 4)
    });
    let (agent2, _driver2) = drain_policy_ack(agent2, driver2, "dev2 seq 4 ack");
    assert_eq!(agent2.store().policy_store().queued_len(), 0);
    assert_eq!(query_report(&harness, &did2), Some((4, sha2.to_string(), "active".to_owned())));
    assert_eq!(
        query_setting_state(&harness, &did2, "cloud_extended_timeout_s"),
        Some(("repaired".to_owned(), String::new()))
    );
    assert_eq!(
        evaluate_handover_cohort(&[(did2, Some(&dev2_report_seq4), &profile2, &settings2)], sha2),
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

/// `WU-93`: where nobody has made a policy, the real server compiles the built-in values, and both it and the real agent that
/// holds them say that there is no policy, and not that one observes.
#[test]
fn wu_93_a_real_server_and_a_real_agent_know_a_pc_that_no_policy_reaches() {
    use crate::patch::RestartJudgement;
    use ownrmm_proto::api::DeviceUpdatesResponse;
    use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;
    use ownrmm_proto::restart::RestartReason;

    let Some(harness) = RealServerHarness::start() else {
        return;
    };
    let tenant = harness.create_tenant("P32d5 No Policy").id;
    let LonePc { agent, driver, device, _state, .. } = lone_pc(&harness, &tenant, "p32d5-agent");
    let path = format!("/api/v1/tenants/{tenant}/devices/{device}/updates");
    let updates_of = || -> DeviceUpdatesResponse {
        let reply = operator_request(harness.operator_addr, "GET", &path, Some(&harness.session_cookie), None);
        assert_eq!(reply.status, 200);
        json::decode(&reply.body, 1 << 20).expect("its updates")
    };
    // The report comes after the policy, and says how many requests are left.
    let is_told = || updates_of().restarts_left == Some(4);
    let (agent, _) = run_agent_until(&harness, agent, driver, "a report", &is_told);
    let held = agent.store().policy().expect("a policy");
    assert!(held.windows_update().is_some() && !held.compiled.has_policy_for(WINDOWS_UPDATE_FAMILY));
    assert_eq!(agent.patch_engine().judge_restart(), RestartJudgement::Refused(RestartReason::NoPolicy));
    assert_eq!(updates_of().restart_refusal.as_deref(), Some("no_policy"));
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
