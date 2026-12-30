use std::collections::BTreeSet;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_proto::channel::{Auth, ByeReason, Challenge, HandshakeExpectation, SUBPROTOCOL_V1, Welcome};
use ownrmm_proto::encoding::{Arch, FixedBytes, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, ErrorBody};
use ownrmm_proto::job::{AckReason, FullOffer, Interpreter, Script};
use ownrmm_proto::limits::{JOB_LIFE_LAG_MS, JOB_LIFE_MS, Limits, START_ANSWER_MS};
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use rustls::{ServerConfig, ServerConnection, StreamOwned};

use crate::agent::{ChannelEvent, ChannelSession, ChannelTransport, LiveTransport};
use crate::clock::{
    BACKWARD_JUMP_TOLERANCE_MS, ClockError, ClockInvalidReason, HeartbeatTimeOutcome, MonotonicClock, OsRandom,
    RandomError, RandomSource, ResumeOutcome, ServerTimeEstimator, WallClock,
};
use crate::retry::{
    ActivityDecision, ConnectionEnding, DeferralReason, EnrollRetryDecision, FIRST_WAIT_MAX_MS, FIRST_WAIT_MIN_MS,
    INITIAL_CEILING_MS, MAX_CEILING_MS, MeteredState, NetworkActivity, REVOKED_WAIT_MAX_MS, REVOKED_WAIT_MIN_MS,
    ReconnectBackoff, STABLE_SESSION_MS, UNSUPPORTED_PROTOCOL_MAX_MS, UNSUPPORTED_PROTOCOL_MIN_MS, decide_activity,
    parse_retry_after_s,
};
use crate::tests::pki::{TestCa, TestServerCert};
use crate::tls::{TlsFailureCause, TlsPinSet, TlsTrust};
use crate::transport::{
    AgentOrigin, EnrollResult, HttpProxy, Resolver, TimeoutStage, TransportConfig, TransportConfigError,
    TransportError, TransportTimeouts, connect_tls, download_release, enroll, open_channel,
};
use crate::ws::{WsError, WsMessage, WsStream, compute_accept_key};

/// 2026-12-14T00:00:00Z in milliseconds.
pub(super) const BASE_UNIX_MS: u64 = 1_797_206_400_000;

#[derive(Debug)]
pub(super) struct FakeWallClock(AtomicU64);

impl FakeWallClock {
    pub(super) fn new(ms: u64) -> Arc<Self> {
        Arc::new(Self(AtomicU64::new(ms)))
    }

    fn set(&self, ms: u64) {
        self.0.store(ms, Ordering::SeqCst);
    }
}

impl WallClock for FakeWallClock {
    fn unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[derive(Debug)]
struct FakeMonoClock {
    now_ms: AtomicU64,
    counts_sleep: bool,
}

impl FakeMonoClock {
    fn new(start_ms: u64, counts_sleep: bool) -> Self {
        Self { now_ms: AtomicU64::new(start_ms), counts_sleep }
    }

    fn advance(&self, delta_ms: u64) -> u64 {
        self.now_ms.fetch_add(delta_ms, Ordering::SeqCst) + delta_ms
    }
}

impl MonotonicClock for FakeMonoClock {
    fn now_ms(&self) -> u64 {
        self.now_ms.load(Ordering::SeqCst)
    }

    fn counts_sleep(&self) -> bool {
        self.counts_sleep
    }
}

#[derive(Debug)]
struct FixedResolver {
    addrs: Mutex<Vec<SocketAddr>>,
    calls: AtomicUsize,
}

impl FixedResolver {
    fn new(addrs: Vec<SocketAddr>) -> Arc<Self> {
        Arc::new(Self { addrs: Mutex::new(addrs), calls: AtomicUsize::new(0) })
    }

    fn set_addrs(&self, addrs: Vec<SocketAddr>) {
        *self.addrs.lock().expect("lock") = addrs;
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl Resolver for FixedResolver {
    fn resolve(&self, _host: &str, _port: u16) -> io::Result<Vec<SocketAddr>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        Ok(self.addrs.lock().expect("lock").clone())
    }
}

/// Deterministic random source picking exact min or max bounds for backoff boundary tests.
#[derive(Debug)]
struct ExtremalRng {
    pick_max: bool,
}

impl RandomSource for ExtremalRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        dest.fill(if self.pick_max { 0xff } else { 0x00 });
        Ok(())
    }

    fn uniform_u64(&self, min_inclusive: u64, max_inclusive: u64) -> Result<u64, RandomError> {
        Ok(if self.pick_max { max_inclusive } else { min_inclusive })
    }
}

/// Faulty RNG always returning 0xff to verify rejection sampling terminates cleanly instead of hanging.
#[derive(Debug)]
struct StuckRng;

impl RandomSource for StuckRng {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        dest.fill(0xff);
        Ok(())
    }
}

pub(super) fn make_test_pki() -> (TestCa, TestServerCert) {
    let ca = TestCa::generate([0x11; 32], "OwnRMM Test CA");
    let cert = ca.issue_server_cert([0x22; 32], &["agent.example.test"], "260101000000Z", "280101000000Z");
    (ca, cert)
}

pub(super) fn make_config(
    addr: SocketAddr,
    ca_der: rustls::pki_types::CertificateDer<'static>,
    pins: TlsPinSet,
    wall: Arc<FakeWallClock>,
) -> TransportConfig {
    let origin = AgentOrigin::with_port("agent.example.test", addr.port()).expect("valid origin");
    TransportConfig {
        origin,
        trust: TlsTrust::DevRoots(vec![ca_der]),
        pins,
        proxy: None,
        timeouts: TransportTimeouts {
            connect: Duration::from_secs(2),
            tls: Duration::from_secs(2),
            headers: Duration::from_secs(2),
            body_idle: Duration::from_secs(2),
            handshake_frame: Duration::from_secs(2),
        },
        wall_clock: wall,
        resolver: FixedResolver::new(vec![addr]),
        rng: Arc::new(OsRandom),
    }
}

fn spawn_one_shot_tls(
    server_cfg: Arc<ServerConfig>,
    handler: impl FnOnce(StreamOwned<ServerConnection, TcpStream>) + Send + 'static,
) -> (SocketAddr, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind loopback");
    let addr = listener.local_addr().expect("local addr");
    let handle = thread::spawn(move || {
        if let Ok((tcp, _)) = listener.accept() {
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
            let mut conn = ServerConnection::new(server_cfg).expect("server conn");
            let mut sock = tcp;
            while conn.is_handshaking() {
                if conn.complete_io(&mut sock).is_err() {
                    return;
                }
            }
            handler(StreamOwned::new(conn, sock));
        }
    });
    (addr, handle)
}

pub(super) fn read_http_request(stream: &mut impl Read) -> String {
    let mut buf = Vec::new();
    let mut tmp = [0u8; 512];
    loop {
        match stream.read(&mut tmp) {
            Ok(0) | Err(_) => break,
            Ok(n) => {
                buf.extend_from_slice(&tmp[..n]);
                if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    let head = String::from_utf8_lossy(&buf[..pos]).to_string();
                    // Check if Content-Length present
                    let cl: usize = head
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok()).flatten()
                        })
                        .unwrap_or(0);
                    let total_needed = pos + 4 + cl;
                    while buf.len() < total_needed {
                        match stream.read(&mut tmp) {
                            Ok(0) | Err(_) => break,
                            Ok(m) => buf.extend_from_slice(&tmp[..m]),
                        }
                    }
                    break;
                }
            }
        }
    }
    String::from_utf8_lossy(&buf).to_string()
}

pub(super) fn write_server_ws_frame(
    stream: &mut impl Write,
    fin: bool,
    opcode: u8,
    masked: bool,
    rsv: u8,
    payload: &[u8],
) {
    let mut frame = Vec::new();
    frame.push((if fin { 0x80 } else { 0 }) | (rsv & 0x70) | (opcode & 0x0f));
    let mask_bit = if masked { 0x80 } else { 0 };
    if payload.len() <= 125 {
        #[expect(clippy::cast_possible_truncation, reason = "payload.len() <= 125")]
        frame.push(mask_bit | (payload.len() as u8));
    } else {
        frame.push(mask_bit | 126);
        let len16 = u16::try_from(payload.len()).expect("test payload fits u16");
        frame.extend_from_slice(&len16.to_be_bytes());
    }
    if masked {
        let mask = [1u8, 2, 3, 4];
        frame.extend_from_slice(&mask);
        for (i, &b) in payload.iter().enumerate() {
            frame.push(b ^ mask[i & 3]);
        }
    } else {
        frame.extend_from_slice(payload);
    }
    let _ = stream.write_all(&frame);
    let _ = stream.flush();
}

pub(super) fn read_client_ws_frame(stream: &mut impl Read) -> io::Result<(u8, Vec<u8>)> {
    let mut hdr = [0u8; 2];
    stream.read_exact(&mut hdr)?;
    let opcode = hdr[0] & 0x0f;
    let masked = (hdr[1] & 0x80) != 0;
    assert!(masked, "RFC 6455 client frames must be masked");
    let len7 = hdr[1] & 0x7f;
    let len = match len7 {
        0..=125 => usize::from(len7),
        126 => {
            let mut ext = [0u8; 2];
            stream.read_exact(&mut ext)?;
            usize::from(u16::from_be_bytes(ext))
        }
        127 => {
            let mut ext = [0u8; 8];
            stream.read_exact(&mut ext)?;
            usize::try_from(u64::from_be_bytes(ext)).expect("fits usize")
        }
        _ => unreachable!(),
    };
    let mut mask = [0u8; 4];
    stream.read_exact(&mut mask)?;
    let mut payload = vec![0u8; len];
    stream.read_exact(&mut payload)?;
    for (i, b) in payload.iter_mut().enumerate() {
        *b ^= mask[i & 3];
    }
    Ok((opcode, payload))
}

pub(super) fn upgrade_server_ws(stream: &mut (impl Read + Write)) -> String {
    let req = read_http_request(stream);
    let key = req
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_owned())
        })
        .expect("Sec-WebSocket-Key present");
    let accept = compute_accept_key(&key);
    let resp = format!(
        "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n"
    );
    stream.write_all(resp.as_bytes()).expect("write 101");
    stream.flush().expect("flush 101");
    req
}

// =========================================================================================================
// 1. TLS 1.3, compiled-in roots, SPKI pinning, PR-109 diagnostics, R-7, TM-8
// =========================================================================================================

/// TM-8, PR-2, PR-3, PR-4: valid TLS 1.3 connection succeeds with trusted CA and matching SPKI pin.
#[test]
fn tm_8_pr_2_valid_tls13_connection_succeeds_with_matching_ca_and_pin() {
    let (ca, cert) = make_test_pki();
    let other_pin = Sha256Hex([0xaa; 32]);
    let pins = TlsPinSet::new(vec![other_pin, cert.spki_pin]).expect("two pins valid");

    let (addr, handle) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let mut buf = [0u8; 4];
        if stream.read_exact(&mut buf).is_ok() {
            let _ = stream.write_all(b"pong");
            let _ = stream.flush();
        }
    });

    let cfg = make_config(addr, ca.cert_der, pins, FakeWallClock::new(BASE_UNIX_MS));
    let mut tls = connect_tls(&cfg).expect("TLS 1.3 with matching CA and pin succeeds");
    tls.write_all(b"ping").expect("write");
    tls.flush().expect("flush");
    let mut reply = [0u8; 4];
    tls.read_exact(&mut reply).expect("read");
    assert_eq!(&reply, b"pong");
    handle.join().expect("server thread");
}

/// TM-8, PR-2: TLS 1.2-only server (both protocol_version alert and TLS 1.2 ServerHello) is rejected as
/// `ProtocolVersion` and never downgraded.
#[test]
fn tm_8_pr_2_tls12_only_server_rejected_as_protocol_version() {
    let (ca, _cert) = make_test_pki();

    // Case 1: TLS 1.2 server replies with fatal alert `protocol_version` (70).
    let listener1 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr1 = listener1.local_addr().expect("addr");
    let h1 = thread::spawn(move || {
        if let Ok((mut tcp, _)) = listener1.accept() {
            let mut buf = [0u8; 2048];
            let _ = tcp.read(&mut buf);
            // TLS 1.2 Alert record: content_type=21, version=0x0303, len=2, level=2 (fatal), desc=70 (protocol_version)
            let _ = tcp.write_all(&[21, 0x03, 0x03, 0x00, 0x02, 0x02, 70]);
            let _ = tcp.flush();
        }
    });

    let cfg1 = make_config(addr1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err1 = connect_tls(&cfg1).expect_err("TLS 1.2 protocol_version alert must fail");
    assert_eq!(err1, TransportError::Tls(TlsFailureCause::ProtocolVersion));
    assert!(err1.to_string().contains("TLS 1.3"));
    h1.join().expect("h1");

    // Case 2: Misbehaving TLS 1.2 server sends a TLS 1.2 ServerHello (no supported_versions extension).
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr2 = listener2.local_addr().expect("addr");
    let h2 = thread::spawn(move || {
        if let Ok((mut tcp, _)) = listener2.accept() {
            let mut buf = [0u8; 2048];
            let _ = tcp.read(&mut buf);
            // Build minimal TLS 1.2 ServerHello: legacy_version 0x0303, 32 random bytes, 0 session_id,
            // cipher TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f), compression 0x00.
            let mut sh_body = Vec::new();
            sh_body.extend_from_slice(&[0x03, 0x03]); // TLS 1.2
            sh_body.extend_from_slice(&[0x42; 32]); // server random
            sh_body.push(0x00); // session_id len
            sh_body.extend_from_slice(&[0xc0, 0x2f]); // TLS 1.2 cipher suite
            sh_body.push(0x00); // compression
            let body_len = u16::try_from(sh_body.len()).expect("fits");
            let mut hs = vec![0x02, 0x00, (body_len >> 8) as u8, (body_len & 0xff) as u8];
            hs.extend_from_slice(&sh_body);
            let rec_len = u16::try_from(hs.len()).expect("fits");
            let mut rec = vec![22, 0x03, 0x03, (rec_len >> 8) as u8, (rec_len & 0xff) as u8];
            rec.extend_from_slice(&hs);
            let _ = tcp.write_all(&rec);
            let _ = tcp.flush();
        }
    });

    let cfg2 = make_config(addr2, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err2 = connect_tls(&cfg2).expect_err("TLS 1.2 ServerHello must be rejected");
    assert_eq!(err2, TransportError::Tls(TlsFailureCause::ProtocolVersion));
    h2.join().expect("h2");
}

/// PR-3, PR-109, R-7, TM-8: TLS inspection by a middlebox (unknown issuer) reports `UnknownIssuer` and
/// never falls back to OS trust store or claims interception as proved.
#[test]
fn pr_3_pr_109_r_7_unknown_issuer_middlebox_inspection_reports_honest_cause() {
    let (trusted_ca, _trusted_cert) = make_test_pki();
    let rogue_ca = TestCa::generate([0x99; 32], "Corporate Intercepting Middlebox CA");
    let rogue_cert = rogue_ca.issue_server_cert([0x88; 32], &["agent.example.test"], "260101000000Z", "280101000000Z");

    let (addr, handle) = spawn_one_shot_tls(rogue_cert.server_config(), |_| {});

    let cfg = make_config(addr, trusted_ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err = connect_tls(&cfg).expect_err("middlebox CA must fail");
    assert_eq!(err, TransportError::Tls(TlsFailureCause::UnknownIssuer));
    let msg = err.to_string();
    assert!(msg.contains("issuer"), "diagnostic must name issuer check: {msg}");
    assert!(msg.contains("possible"), "diagnostic must say possible, never claim proved interception: {msg}");
    assert!(!msg.contains("Corporate Intercepting"), "diagnostic must never leak untrusted cert subject: {msg}");
    handle.join().expect("server");
}

/// PR-109, R-7: wrong clock (behind `notBefore` and ahead of `notAfter`) reports validity dates failure
/// without falsely claiming whether clock or certificate is the root cause.
#[test]
fn pr_109_r_7_wrong_clock_reports_validity_dates_check() {
    let (ca, cert) = make_test_pki(); // valid 2026-01-01 .. 2028-01-01

    // Clock set to 2024-01-01 (before notBefore)
    let past_ms: u64 = 1_704_067_200_000;
    let (addr1, h1) = spawn_one_shot_tls(cert.server_config(), |_| {});
    let cfg1 = make_config(addr1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(past_ms));
    let err1 = connect_tls(&cfg1).expect_err("clock behind notBefore must fail");
    assert_eq!(err1, TransportError::Tls(TlsFailureCause::CertificateNotYetValid));
    assert!(err1.to_string().contains("validity dates"));
    h1.join().expect("h1");

    // Clock set to 2030-01-01 (after notAfter)
    let future_ms: u64 = 1_893_456_000_000;
    let (addr2, h2) = spawn_one_shot_tls(cert.server_config(), |_| {});
    let cfg2 = make_config(addr2, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(future_ms));
    let err2 = connect_tls(&cfg2).expect_err("clock ahead of notAfter must fail");
    assert_eq!(err2, TransportError::Tls(TlsFailureCause::CertificateExpired));
    assert!(err2.to_string().contains("validity dates"));
    h2.join().expect("h2");
}

/// TM-8, PR-109: wrong certificate name reports `NameMismatch`.
#[test]
fn tm_8_pr_109_wrong_hostname_reports_name_mismatch() {
    let ca = TestCa::generate([0x11; 32], "OwnRMM Test CA");
    let wrong_name_cert = ca.issue_server_cert([0x33; 32], &["other.example.test"], "260101000000Z", "280101000000Z");

    let (addr, handle) = spawn_one_shot_tls(wrong_name_cert.server_config(), |_| {});
    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err = connect_tls(&cfg).expect_err("wrong SAN must fail");
    assert_eq!(err, TransportError::Tls(TlsFailureCause::NameMismatch));
    assert!(err.to_string().contains("name"));
    handle.join().expect("server");
}

/// PR-4, PR-109, R-7: wrong SPKI pin reports `PinMismatch` distinct from chain failure, AND a matching pin
/// never bypasses `PR-3` issuer verification.
#[test]
fn pr_4_pr_109_pin_mismatch_is_distinct_and_cannot_bypass_untrusted_issuer() {
    let (ca, cert) = make_test_pki();
    let wrong_pin = TlsPinSet::new(vec![Sha256Hex([0xff; 32])]).expect("pin");

    // 1) Trusted CA + valid name + valid dates + wrong pin -> PinMismatch.
    let (addr1, h1) = spawn_one_shot_tls(cert.server_config(), |_| {});
    let cfg1 = make_config(addr1, ca.cert_der.clone(), wrong_pin, FakeWallClock::new(BASE_UNIX_MS));
    let err1 = connect_tls(&cfg1).expect_err("wrong pin must fail");
    assert_eq!(err1, TransportError::Tls(TlsFailureCause::PinMismatch));
    assert!(err1.to_string().contains("pin"));
    h1.join().expect("h1");

    // 2) Untrusted CA + MATCHING pin -> still fails PR-3 FIRST as UnknownIssuer!
    let other_ca = TestCa::generate([0x55; 32], "Other CA");
    let matching_pin = TlsPinSet::new(vec![cert.spki_pin]).expect("pin");
    let (addr2, h2) = spawn_one_shot_tls(cert.server_config(), |_| {});
    let cfg2 = make_config(addr2, other_ca.cert_der, matching_pin, FakeWallClock::new(BASE_UNIX_MS));
    let err2 = connect_tls(&cfg2).expect_err("untrusted CA with matching pin must still fail PR-3");
    assert_eq!(err2, TransportError::Tls(TlsFailureCause::UnknownIssuer));
    h2.join().expect("h2");
}

// =========================================================================================================
// 2. HTTP Proxy CONNECT, 407 credentials, intercepting proxy, and Q-93 two-packet ClientHello
// =========================================================================================================

/// PR-6, PR-8, Q-93: HTTP CONNECT proxy tunnels a two-packet 1,515-byte post-quantum ClientHello without
/// forwarding any credentials or cookies.
#[test]
fn pr_6_q_93_http_connect_proxy_tunnels_two_packet_client_hello() {
    let (ca, cert) = make_test_pki();

    // Real TLS 1.3 destination server
    let (server_addr, server_handle) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let req = read_http_request(&mut stream);
        assert!(req.starts_with("POST /v1/agent/enroll HTTP/1.1"));
        assert!(!req.to_ascii_lowercase().contains("authorization:"));
        assert!(!req.to_ascii_lowercase().contains("cookie:"));
        let body = EnrollResponse { device_id: Id::from_bytes([0x01; 16]), server_time_ms: BASE_UNIX_MS }
            .encode()
            .expect("encode");
        let resp =
            format!("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n", body.len());
        stream.write_all(resp.as_bytes()).expect("hdr");
        stream.write_all(&body).expect("body");
        stream.flush().expect("flush");
    });

    // Real TCP CONNECT proxy that splits the ClientHello across two TCP segments (<1200 + remainder)
    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind proxy");
    let proxy_addr = proxy_listener.local_addr().expect("proxy addr");
    let observed_hello_bytes = Arc::new(AtomicUsize::new(0));
    let observed_clone = Arc::clone(&observed_hello_bytes);

    let proxy_handle = thread::spawn(move || {
        let (mut client, _) = proxy_listener.accept().expect("accept");
        let _ = client.set_read_timeout(Some(Duration::from_secs(3)));
        let req = read_http_request(&mut client);
        assert!(
            req.starts_with(&format!("CONNECT agent.example.test:{} HTTP/1.1\r\n", server_addr.port())),
            "unexpected CONNECT: {req}"
        );
        assert!(!req.to_ascii_lowercase().contains("proxy-authorization"), "must never send proxy auth");
        assert!(!req.to_ascii_lowercase().contains("authorization"), "must never send auth");
        assert!(!req.to_ascii_lowercase().contains("cookie"), "must never send cookie");

        client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").expect("200");
        client.flush().expect("flush");

        let mut upstream = TcpStream::connect(server_addr).expect("connect upstream");
        let _ = upstream.set_read_timeout(Some(Duration::from_secs(3)));

        // Read ClientHello from client and intentionally forward in two TCP segments (Q-93).
        let mut hello = [0u8; 4096];
        let mut total = 0usize;
        while total < 5 {
            let n = client.read(&mut hello[total..]).expect("read record hdr");
            total += n;
        }
        let rec_len = usize::from(u16::from_be_bytes([hello[3], hello[4]]));
        while total < 5 + rec_len {
            let n = client.read(&mut hello[total..]).expect("read record body");
            total += n;
        }
        observed_clone.store(total, Ordering::SeqCst);
        let split_at = 1_200.min(total);
        upstream.write_all(&hello[..split_at]).expect("seg 1");
        upstream.flush().expect("flush seg 1");
        thread::sleep(Duration::from_millis(10));
        upstream.write_all(&hello[split_at..total]).expect("seg 2");
        upstream.flush().expect("flush seg 2");

        // Relay remaining traffic bidirectionally.
        let mut c2 = client.try_clone().expect("clone client");
        let mut u2 = upstream.try_clone().expect("clone upstream");
        let fwd = thread::spawn(move || {
            let _ = io::copy(&mut client, &mut upstream);
            let _ = upstream.shutdown(std::net::Shutdown::Write);
        });
        let _ = io::copy(&mut u2, &mut c2);
        let _ = c2.shutdown(std::net::Shutdown::Write);
        let _ = fwd.join();
    });

    let wall = FakeWallClock::new(BASE_UNIX_MS);
    let mut cfg = make_config(server_addr, ca.cert_der, TlsPinSet::empty(), wall);
    cfg.proxy = Some(HttpProxy::new("127.0.0.1", proxy_addr.port()).expect("proxy"));
    cfg.resolver = FixedResolver::new(vec![proxy_addr]);

    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let token = EnrollmentToken::from_random(&[0x55; 32]);
    let facts = EnrollFacts {
        audience: "agent.example.test".to_owned(),
        hostname: "lab-win11".to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::new(0, 1, 0),
        time_ms: BASE_UNIX_MS,
    };

    let result = enroll(&cfg, &key, &token, facts).expect("enroll through proxy succeeds");
    assert_eq!(
        result,
        EnrollResult::Enrolled(EnrollResponse { device_id: Id::from_bytes([0x01; 16]), server_time_ms: BASE_UNIX_MS })
    );
    let hello_len = observed_hello_bytes.load(Ordering::SeqCst);
    assert!(hello_len > 1_400, "Q-93: post-quantum ClientHello should exceed one 1400-byte segment, got {hello_len}");

    proxy_handle.join().expect("proxy");
    server_handle.join().expect("server");
}

/// Q-93: a middlebox that drops/resets a split 1,515-byte ClientHello causes a clean `HandshakeFailed`
/// error without hanging, downgrading, or switching trust stores, and maps to `PR-104` backoff.
#[test]
fn q_93_middlebox_resetting_split_client_hello_fails_cleanly_and_backs_off() {
    let (ca, _cert) = make_test_pki();
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        if let Ok((mut tcp, _)) = listener.accept() {
            // Read only first segment (~1200 bytes) of the 1515-byte ClientHello, then drop/reset!
            let mut seg1 = [0u8; 1200];
            let _ = tcp.read_exact(&mut seg1);
            assert_eq!(seg1[0], 22, "first byte is TLS handshake record");
            let rec_len = usize::from(u16::from_be_bytes([seg1[3], seg1[4]]));
            assert!(5 + rec_len > 1200, "ClientHello crosses segment boundary (size {})", 5 + rec_len);
            drop(tcp);
        }
    });

    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err = connect_tls(&cfg).expect_err("reset middlebox must fail cleanly");
    assert_eq!(err, TransportError::Tls(TlsFailureCause::HandshakeFailed));
    assert_eq!(err.to_connection_ending(), ConnectionEnding::TlsFailure(TlsFailureCause::HandshakeFailed));

    let mut backoff = ReconnectBackoff::new();
    let wait = backoff.next_wait_ms(&err.to_connection_ending(), 0, false, &OsRandom).expect("wait");
    assert!((FIRST_WAIT_MIN_MS..=FIRST_WAIT_MAX_MS).contains(&wait));
    handle.join().expect("middlebox");
}

/// PR-6, PR-8: proxy returning `407 Proxy Authentication Required` is refused with `ProxyAuthRequired`,
/// zero credentials sent, no retry loop, and valid `PR-104` backoff.
#[test]
fn pr_6_proxy_407_demands_credentials_without_forwarding_or_looping() {
    let (ca, _cert) = make_test_pki();
    assert_eq!(HttpProxy::new("user:pass@proxy.local", 8080), Err(TransportConfigError::InvalidProxy));

    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_addr = proxy_listener.local_addr().expect("addr");
    let attempts = Arc::new(AtomicUsize::new(0));
    let attempts_clone = Arc::clone(&attempts);

    let proxy_handle = thread::spawn(move || {
        let (mut client, _) = proxy_listener.accept().expect("accept");
        attempts_clone.fetch_add(1, Ordering::SeqCst);
        let req = read_http_request(&mut client);
        assert!(!req.to_ascii_lowercase().contains("proxy-authorization"));
        assert!(!req.to_ascii_lowercase().contains("authorization"));
        client
            .write_all(
                b"HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm=\"corp\"\r\nContent-Length: 0\r\n\r\n",
            )
            .expect("407");
        client.flush().expect("flush");
    });

    let mut cfg = make_config(proxy_addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg.proxy = Some(HttpProxy::new("127.0.0.1", proxy_addr.port()).expect("proxy"));

    let err = connect_tls(&cfg).expect_err("407 must fail");
    assert_eq!(err, TransportError::ProxyAuthRequired);
    assert_eq!(attempts.load(Ordering::SeqCst), 1, "must not retry in a loop inside connect_tls");
    assert_eq!(err.to_connection_ending(), ConnectionEnding::ProxyAuthRequired);

    let min_rng = ExtremalRng { pick_max: false };
    let mut backoff = ReconnectBackoff::new();
    let w1 = backoff.next_wait_ms(&err.to_connection_ending(), 0, false, &min_rng).expect("w1");
    let w2 = backoff.next_wait_ms(&err.to_connection_ending(), w1, false, &min_rng).expect("w2");
    assert_eq!(w1, FIRST_WAIT_MIN_MS);
    assert_eq!(w2, INITIAL_CEILING_MS / 2);

    proxy_handle.join().expect("proxy");
}

/// PR-6: intercepting proxy answering `200` to `CONNECT` and then terminating TLS with its own CA fails
/// `UnknownIssuer` and never falls back to OS roots.
#[test]
fn pr_6_intercepting_proxy_terminating_tls_fails_unknown_issuer() {
    let (trusted_ca, _cert) = make_test_pki();
    let proxy_ca = TestCa::generate([0x77; 32], "Intercepting Proxy CA");
    let proxy_leaf = proxy_ca.issue_server_cert([0x66; 32], &["agent.example.test"], "260101000000Z", "280101000000Z");
    let proxy_tls_cfg = proxy_leaf.server_config();

    let proxy_listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_addr = proxy_listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        let (mut tcp, _) = proxy_listener.accept().expect("accept");
        let _ = read_http_request(&mut tcp);
        tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").expect("200");
        tcp.flush().expect("flush");
        let mut conn = ServerConnection::new(proxy_tls_cfg).expect("server");
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                return;
            }
        }
    });

    let mut cfg = make_config(proxy_addr, trusted_ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg.proxy = Some(HttpProxy::new("127.0.0.1", proxy_addr.port()).expect("proxy"));

    let err = connect_tls(&cfg).expect_err("intercepting proxy must fail UnknownIssuer");
    assert_eq!(err, TransportError::Tls(TlsFailureCause::UnknownIssuer));
    handle.join().expect("proxy");
}

// =========================================================================================================
// 3. Captive portal HTML, redirects, Content-Encoding, timeouts, WebSocket PR-126/PR-9/PR-64
// =========================================================================================================

/// Q-47, PR-7: captive portal answering with HTML (on enroll, channel, and plain-HTTP on TLS port) is
/// detected without authenticating, following redirects, or looping.
#[test]
fn q_47_captive_portal_html_and_redirects_refused_without_looping() {
    let (ca, cert) = make_test_pki();

    // 1) HTML captive portal answering 200 text/html to /v1/agent/channel
    let (addr1, h1) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let html = b"<!DOCTYPE html><html><body><form action='/login'>Wi-Fi Login</form></body></html>";
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: text/html; charset=utf-8\r\nContent-Length: {}\r\n\r\n",
            html.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(html);
        let _ = stream.flush();
    });
    let cfg1 = make_config(addr1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let device_id = Id::from_bytes([0x01; 16]);
    let mono = FakeMonoClock::new(1_000, true);
    let mut est = ServerTimeEstimator::new();
    let err1 = open_channel(&cfg1, &key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("HTML captive portal must be rejected");
    assert_eq!(err1, TransportError::CaptivePortal { status: 200 });
    assert_eq!(err1.to_connection_ending(), ConnectionEnding::CaptivePortal);
    h1.join().expect("h1");

    // 2) Redirect 302 with Location to captive portal -> refused, Location never contacted!
    let (addr2, h2) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream.write_all(
            b"HTTP/1.1 302 Found\r\nLocation: https://portal.example.invalid/login\r\nContent-Length: 0\r\n\r\n",
        );
        let _ = stream.flush();
    });
    let cfg2 = make_config(addr2, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err2 = open_channel(&cfg2, &key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("302 redirect must be refused");
    assert_eq!(err2, TransportError::RedirectRefused { status: 302 });
    h2.join().expect("h2");

    // 3) Plain HTTP captive portal responding on port 443 before TLS handshake -> HandshakeFailed (non-TLS).
    let listener3 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr3 = listener3.local_addr().expect("addr");
    let h3 = thread::spawn(move || {
        if let Ok((mut tcp, _)) = listener3.accept() {
            let mut buf = [0u8; 2048];
            let _ = tcp.read(&mut buf);
            let _ = tcp.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: text/html\r\n\r\n<html>Login</html>");
            let _ = tcp.flush();
        }
    });
    let cfg3 = make_config(addr3, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err3 = connect_tls(&cfg3).expect_err("plain HTML on TLS port must fail");
    assert_eq!(err3, TransportError::Tls(TlsFailureCause::HandshakeFailed));
    h3.join().expect("h3");

    // 4) Disallowed Content-Encoding: gzip -> UnsupportedContentEncoding (PR-7).
    let (addr4, h4) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Encoding: gzip\r\nContent-Length: 0\r\n\r\n");
        let _ = stream.flush();
    });
    let cfg4 = make_config(addr4, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let token = EnrollmentToken::from_random(&[0x55; 32]);
    let facts = EnrollFacts {
        audience: "agent.example.test".to_owned(),
        hostname: "lab".to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::new(0, 1, 0),
        time_ms: BASE_UNIX_MS,
    };
    let err4 = enroll(&cfg4, &key, &token, facts).expect_err("gzip must be refused");
    assert_eq!(err4, TransportError::UnsupportedContentEncoding);
    h4.join().expect("h4");
}

/// PR-127, PR-131: silent peers hit TLS, HTTP header, and channel handshake deadlines cleanly.
#[test]
fn pr_127_pr_131_silent_peers_hit_timeouts() {
    let (ca, cert) = make_test_pki();

    // Silent TCP peer -> TlsHandshake timeout
    let l1 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let a1 = l1.local_addr().expect("addr");
    let stop1 = Arc::new(AtomicBool::new(false));
    let stop1_c = Arc::clone(&stop1);
    let h1 = thread::spawn(move || {
        if let Ok((_tcp, _)) = l1.accept() {
            while !stop1_c.load(Ordering::Relaxed) {
                thread::sleep(Duration::from_millis(10));
            }
        }
    });
    let mut cfg1 = make_config(a1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg1.timeouts.tls = Duration::from_millis(120);
    let err1 = connect_tls(&cfg1).expect_err("silent TLS peer must time out");
    assert_eq!(err1, TransportError::Timeout(TimeoutStage::TlsHandshake));
    stop1.store(true, Ordering::Relaxed);
    h1.join().expect("h1");

    // Silent HTTP peer after TLS -> HttpHeaders timeout
    let stop2 = Arc::new(AtomicBool::new(false));
    let stop2_c = Arc::clone(&stop2);
    let (a2, h2) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = read_http_request(&mut stream);
        while !stop2_c.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(10));
        }
    });
    let mut cfg2 = make_config(a2, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg2.timeouts.headers = Duration::from_millis(120);
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();
    let err2 = open_channel(&cfg2, &key, &Id::from_bytes([1; 16]), Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("silent HTTP headers must time out");
    assert_eq!(err2, TransportError::Timeout(TimeoutStage::HttpHeaders));
    stop2.store(true, Ordering::Relaxed);
    h2.join().expect("h2");
}

/// PR-9, PR-64, PR-126: WebSocket client refuses extensions, rejects binary & masked server frames, enforces
/// max size while reading fragments, and answers interleaved Pings with Pongs.
#[test]
fn pr_9_pr_64_pr_126_ws_strict_framing_and_fragment_bounds() {
    let (ca, cert) = make_test_pki();

    // 1) Server offers Sec-WebSocket-Extensions -> rejected as InvalidUpgrade (PR-126)
    let (addr1, h1) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let req = read_http_request(&mut stream);
        let key = req
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_owned())
            })
            .expect("key");
        let accept = compute_accept_key(&key);
        let resp = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n"
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.flush();
    });
    let cfg1 = make_config(addr1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();
    let err1 = open_channel(&cfg1, &key, &Id::from_bytes([1; 16]), Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("extensions must be refused");
    assert_eq!(err1, TransportError::InvalidUpgrade);
    h1.join().expect("h1");

    // 2) Unit test on loopback pair: fragmented text + interleaved Ping -> Pong answered + text reassembled;
    // then oversized second fragment -> MessageTooLarge; binary frame -> BinaryNotAllowed.
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr = listener.local_addr().expect("addr");
    let server = thread::spawn(move || {
        let (mut s, _) = listener.accept().expect("accept");
        // Fragment 1 of text ("hel")
        write_server_ws_frame(&mut s, false, 0x1, false, 0, b"hel");
        // Interleaved Ping ("hi")
        write_server_ws_frame(&mut s, true, 0x9, false, 0, b"hi");
        // Expect Pong ("hi") from client!
        let (op, pong) = read_client_ws_frame(&mut s).expect("read pong");
        assert_eq!(op, 0xA);
        assert_eq!(pong, b"hi");
        // Fragment 2 of text ("lo")
        write_server_ws_frame(&mut s, true, 0x0, false, 0, b"lo");

        // Now send oversized 2-fragment message (limit = 10 bytes: 6 + 5 = 11 > 10)
        write_server_ws_frame(&mut s, false, 0x1, false, 0, b"123456");
        write_server_ws_frame(&mut s, true, 0x0, false, 0, b"78901");
        let (close_op, close_payload) = read_client_ws_frame(&mut s).expect("close 4413");
        assert_eq!(close_op, 0x8);
        assert_eq!(u16::from_be_bytes([close_payload[0], close_payload[1]]), 4413);
    });

    let client_tcp = TcpStream::connect(addr).expect("connect");
    let mut ws = WsStream::new(client_tcp, Vec::new(), 10, 64);
    let msg = ws.recv(&OsRandom).expect("reassembled text");
    assert_eq!(msg, WsMessage::Text(b"hello".to_vec()));
    let err = ws.recv(&OsRandom).expect_err("oversized fragment rejected");
    assert_eq!(err, WsError::MessageTooLarge);
    server.join().expect("server");

    // 3) Binary frame -> BinaryNotAllowed (PR-9)
    let listener2 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let addr2 = listener2.local_addr().expect("addr");
    let server2 = thread::spawn(move || {
        let (mut s, _) = listener2.accept().expect("accept");
        write_server_ws_frame(&mut s, true, 0x2, false, 0, b"\x00\x01");
        let (close_op, close_payload) = read_client_ws_frame(&mut s).expect("close 4400");
        assert_eq!(close_op, 0x8);
        assert_eq!(u16::from_be_bytes([close_payload[0], close_payload[1]]), 4400);
    });
    let mut ws2 = WsStream::new(TcpStream::connect(addr2).expect("connect"), Vec::new(), 64, 64);
    assert_eq!(ws2.recv(&OsRandom), Err(WsError::BinaryNotAllowed));
    server2.join().expect("server2");
}

// =========================================================================================================
// 4. Stale DNS and server address change (PR-5)
// =========================================================================================================

fn spawn_channel_server(
    server_cfg: Arc<ServerConfig>,
    device_pub: ownrmm_proto::sign::PublicKey,
    server_time_ms: u64,
) -> (SocketAddr, thread::JoinHandle<()>) {
    spawn_one_shot_tls(server_cfg, move |mut stream| {
        let _req = upgrade_server_ws(&mut stream);
        let nonce = FixedBytes([0x7a; 32]);
        let challenge = Challenge { nonce, server_time_ms };
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &challenge.encode().expect("challenge"));

        let (op, auth_raw) = read_client_ws_frame(&mut stream).expect("auth");
        assert_eq!(op, 0x1);
        let auth = Auth::decode(&auth_raw).expect("decode auth");
        let exp = HandshakeExpectation { nonce: &nonce, audience: "agent.example.test", protocol: 1 };
        auth.verify(&device_pub, &exp).expect("verify auth");

        let welcome = Welcome {
            session_id: Id::from_bytes([0x99; 16]),
            server_time_ms,
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: vec!["job.start-grant".to_owned()],
        };
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &welcome.encode().expect("welcome"));
        // Keep connection open briefly until client closes
        let mut buf = [0u8; 64];
        let _ = stream.read(&mut buf);
    })
}

/// PR-5: stale DNS answer fails cleanly, and fresh DNS re-resolution on the next attempt reconnects when
/// the server's address changes.
#[test]
fn pr_5_stale_dns_and_server_address_change_reconnects_after_re_resolution() {
    let (ca, cert) = make_test_pki();
    let device_key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let device_pub = device_key.public_key();
    let device_id = Id::from_bytes([0x01; 16]);
    let mono = FakeMonoClock::new(10_000, true);
    let mut est = ServerTimeEstimator::new();

    // Use a privileged loopback port outside every OS ephemeral range (`32768..65535`) so parallel tests
    // binding `127.0.0.1:0` can never race and reclaim this address while Attempt 1 dials it.
    let dead_addr = SocketAddr::from(([127, 0, 0, 1], 1));

    let (addr_a, h_a) = spawn_channel_server(cert.server_config(), device_pub, BASE_UNIX_MS);
    let (addr_b, h_b) = spawn_channel_server(cert.server_config(), device_pub, BASE_UNIX_MS + 5_000);

    let resolver = FixedResolver::new(vec![dead_addr]);
    let mut cfg = make_config(addr_a, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg.resolver = Arc::clone(&resolver) as Arc<dyn Resolver>;

    // Attempt 1: stale DNS pointing at dead_addr fails.
    let err = open_channel(&cfg, &device_key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("stale DNS must fail");
    assert!(
        matches!(err, TransportError::TcpFailed(_) | TransportError::Timeout(_)),
        "expected TcpFailed/Timeout for closed stale address, got {err:?}"
    );
    assert_eq!(resolver.call_count(), 1);

    // Attempt 2: DNS updates to [dead_addr, addr_a] -> falls through stale first IP and connects to server A.
    resolver.set_addrs(vec![dead_addr, addr_a]);
    let ch_a = open_channel(&cfg, &device_key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect("re-resolves and connects to server A");
    assert_eq!(ch_a.peer_addr, addr_a);
    assert_eq!(resolver.call_count(), 2);
    drop(ch_a);

    // Attempt 3: Server moves to a new address addr_b -> agent re-resolves fresh and connects to server B.
    resolver.set_addrs(vec![addr_b]);
    let ch_b = open_channel(&cfg, &device_key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect("re-resolves and connects to server B");
    assert_eq!(ch_b.peer_addr, addr_b);
    assert_eq!(resolver.call_count(), 3);
    assert_eq!(est.estimate_ms(mono.now_ms()), Some(BASE_UNIX_MS + 5_000));
    drop(ch_b);

    h_a.join().expect("server A");
    h_b.join().expect("server B");
}

// =========================================================================================================
// 5. Clock skew, wall-clock jump, long suspend, backward jump (PR-53, PR-146, TM-52, Q-47)
// =========================================================================================================

fn sample_offer(created_ms: u64, expires_ms: u64) -> FullOffer {
    FullOffer {
        job_id: Id::from_bytes([0x12; 16]),
        created_ms,
        expires_ms,
        timeout_s: 60,
        output_cap_bytes: 65_536,
        script: Script {
            interpreter: Interpreter::Powershell,
            body: "Write-Output ok".to_owned(),
            body_sha256: Sha256Hex::of(b"Write-Output ok"),
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            stdin: None,
            secret_env: Vec::new(),
        },
    }
}

/// PR-53, PR-146, TM-52: wall-clock jumps never affect server-time estimate; heartbeat ack never moves
/// estimate backward within one connection; backward jump > 60s invalidates estimate and suspends work;
/// long suspend preserves validity on sleep-counting clock and invalidates on non-sleep-counting clock.
#[test]
fn pr_53_pr_146_tm_52_clock_skew_wall_jump_backward_jump_and_long_suspend() {
    let mut est = ServerTimeEstimator::new();
    assert!(!est.can_accept_new_work(1_000));
    assert_eq!(est.is_expired(1_000, BASE_UNIX_MS), None);

    // Anchor on welcome with a sleep-counting monotonic clock.
    est.on_welcome(BASE_UNIX_MS, 10_000, true).expect("welcome anchors");
    assert_eq!(est.estimate_ms(15_000), Some(BASE_UNIX_MS + 5_000));

    // Wall-clock jump (+10 years or -10 years) changes NOTHING in ServerTimeEstimator (PR-146).
    let wall = FakeWallClock::new(BASE_UNIX_MS);
    wall.set(BASE_UNIX_MS + 10 * 365 * 86_400 * 1_000);
    assert_eq!(est.estimate_ms(15_000), Some(BASE_UNIX_MS + 5_000));
    wall.set(1_000);
    assert_eq!(est.estimate_ms(15_000), Some(BASE_UNIX_MS + 5_000));

    // Heartbeat ack slightly behind (5s) -> held non-decreasing (PR-146).
    assert_eq!(
        est.on_heartbeat_ack(BASE_UNIX_MS + 55_000, 70_000),
        HeartbeatTimeOutcome::HeldNonDecreasing { estimate_ms: BASE_UNIX_MS + 60_000, server_behind_ms: 5_000 }
    );
    // Boundary: exactly 60,000 ms behind -> still held non-decreasing.
    assert_eq!(
        est.on_heartbeat_ack(BASE_UNIX_MS + 60_000, 130_000),
        HeartbeatTimeOutcome::HeldNonDecreasing {
            estimate_ms: BASE_UNIX_MS + 120_000,
            server_behind_ms: BACKWARD_JUMP_TOLERANCE_MS,
        }
    );
    // Strictly past 60,000 ms behind (60,001 ms) -> BackwardJump invalidates estimate!
    assert_eq!(
        est.on_heartbeat_ack(BASE_UNIX_MS + 119_999, 190_000),
        HeartbeatTimeOutcome::BackwardJump {
            server_ms: BASE_UNIX_MS + 119_999,
            estimate_ms: BASE_UNIX_MS + 180_000,
            delta_ms: BACKWARD_JUMP_TOLERANCE_MS + 1,
        }
    );
    assert!(!est.can_accept_new_work(190_000));
    assert!(matches!(est.invalid_reason(), Some(ClockInvalidReason::BackwardJump { .. })));

    // With invalid estimate, offer checks refuse and expiry checks return None until fresh welcome.
    let offer = sample_offer(BASE_UNIX_MS, BASE_UNIX_MS + 3_600_000);
    assert!(matches!(est.check_offer_times(190_000, &offer), Err(ClockError::EstimateUnavailable(_))));
    assert_eq!(est.is_expired(190_000, BASE_UNIX_MS + 1_000), None);

    // Resynchronize on fresh welcome, then simulate a 180-day suspend on a sleep-counting clock (TM-52).
    let mono_sleep = FakeMonoClock::new(200_000, true);
    est.on_welcome(BASE_UNIX_MS, mono_sleep.now_ms(), mono_sleep.counts_sleep()).expect("resync");
    let six_months_ms = 180u64 * 24 * 60 * 60 * 1_000;
    let after_suspend = mono_sleep.advance(six_months_ms);
    assert_eq!(est.on_resume(after_suspend), ResumeOutcome::Kept { estimate_ms: BASE_UNIX_MS + six_months_ms });
    // Old 30-day job is immediately expired after 6-month suspend!
    assert_eq!(est.is_expired(after_suspend, BASE_UNIX_MS + JOB_LIFE_MS), Some(true));
    let old_offer = sample_offer(BASE_UNIX_MS, BASE_UNIX_MS + JOB_LIFE_MS);
    assert_eq!(est.check_offer_times(after_suspend, &old_offer), Ok(Err(AckReason::Expired)));

    // Now test uncertain resume on a clock that does NOT count sleep (PR-53, PR-146).
    let mut est_no_sleep = ServerTimeEstimator::new();
    est_no_sleep.on_welcome(BASE_UNIX_MS, 10_000, false).expect("welcome");
    assert_eq!(est_no_sleep.on_resume(10_500), ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume));
    assert!(!est_no_sleep.can_accept_new_work(10_500));
    assert_eq!(est_no_sleep.invalid_reason(), Some(ClockInvalidReason::UncertainResume));
}

// =========================================================================================================
// 6. Metered networks (Q-47, Q-262) and release downloads (PR-101, Q-170)
// =========================================================================================================

/// Q-47, Q-262: a metered network defers bulk transfers and generic installs. The cost check permits a cached
/// Windows install (cost only; WU-41 still applies). PR-101, Q-170: a release of the agent is whole or refused.
#[test]
fn q_47_pr_101_metered_networks_defer_bulk_transfers_and_a_release_is_whole_or_given_up() {
    // Policy matrix check
    for activity in [
        NetworkActivity::ControlChannel,
        NetworkActivity::Heartbeat,
        NetworkActivity::JobResult,
        NetworkActivity::PolicyEnforcement,
        NetworkActivity::CachedWindowsUpdateInstall,
    ] {
        assert_eq!(decide_activity(MeteredState::Metered, activity), ActivityDecision::Allow);
        assert_eq!(decide_activity(MeteredState::Unmetered, activity), ActivityDecision::Allow);
    }
    for activity in [NetworkActivity::BulkTransfer, NetworkActivity::UpdateInstall] {
        assert_eq!(
            decide_activity(MeteredState::Metered, activity),
            ActivityDecision::Defer(DeferralReason::MeteredNetwork)
        );
        assert_eq!(decide_activity(MeteredState::Unmetered, activity), ActivityDecision::Allow);
    }

    let (ca, cert) = make_test_pki();
    let payload = b"ownrmm-signed-release-binary-bytes-0123456789".to_vec();
    let expected_sha = Sha256Hex::of(&payload);

    // 1) A download that nobody waits for any more does not even resolve DNS or open a socket.
    let resolver = FixedResolver::new(vec![]);
    let mut cfg = make_config(
        "127.0.0.1:443".parse().expect("addr"),
        ca.cert_der.clone(),
        TlsPinSet::empty(),
        FakeWallClock::new(BASE_UNIX_MS),
    );
    cfg.resolver = Arc::clone(&resolver) as Arc<dyn Resolver>;
    let mut sink = Vec::new();
    let err = download_release(&cfg, &expected_sha, payload.len() as u64, &mut sink, || true).expect_err("given up");
    assert_eq!(err, TransportError::GivenUp);
    assert_eq!(resolver.call_count(), 0, "must not even resolve DNS");
    assert!(sink.is_empty());

    // 2) Otherwise it downloads and verifies exact size and SHA-256 (PR-101), on whatever connection (Q-170).
    let payload_c = payload.clone();
    let expected_path = format!("GET /v1/agent/releases/{expected_sha} HTTP/1.1");
    let (addr1, h1) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let req = read_http_request(&mut stream);
        assert!(req.starts_with(&expected_path), "unexpected path: {req}");
        let resp = format!(
            "HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\n\r\n",
            payload_c.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&payload_c);
        let _ = stream.flush();
    });
    let cfg1 = make_config(addr1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let mut out = Vec::new();
    let n = download_release(&cfg1, &expected_sha, payload.len() as u64, &mut out, || false)
        .expect("the download succeeds");
    assert_eq!(n, payload.len() as u64);
    assert_eq!(out, payload);
    h1.join().expect("h1");

    // 3) Given up in the middle, it ends at the next piece (UP-7).
    let chunk_data = vec![b'x'; 20_000];
    let chunk_sha = Sha256Hex::of(&chunk_data);
    let chunk_c = chunk_data.clone();
    let (addr2, h2) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = read_http_request(&mut stream);
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", chunk_c.len());
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&chunk_c[..8192]);
        let _ = stream.flush();
        thread::sleep(Duration::from_millis(50));
        let _ = stream.write_all(&chunk_c[8192..]);
        let _ = stream.flush();
    });
    let cfg2 = make_config(addr2, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let checks = AtomicUsize::new(0);
    let mut partial = Vec::new();
    let err2 = download_release(&cfg2, &chunk_sha, chunk_data.len() as u64, &mut partial, || {
        checks.fetch_add(1, Ordering::SeqCst) >= 2
    })
    .expect_err("given up in the middle");
    assert_eq!(err2, TransportError::GivenUp);
    h2.join().expect("h2");

    // 4) A server that is full names its wait, and nothing is written (UP-7).
    for (status, header, retry_after_s) in
        [("503 Service Unavailable", "Retry-After: 40\r\n", Some(40)), ("429 Too Many Requests", "", None)]
    {
        let (addr, handle) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
            let _ = read_http_request(&mut stream);
            let _ = stream.write_all(format!("HTTP/1.1 {status}\r\n{header}Content-Length: 0\r\n\r\n").as_bytes());
            let _ = stream.flush();
        });
        let cfg = make_config(addr, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
        let mut nothing = Vec::new();
        let full = download_release(&cfg, &expected_sha, payload.len() as u64, &mut nothing, || false);
        assert_eq!(full, Err(TransportError::RateLimited { retry_after_s }), "{status}");
        assert!(nothing.is_empty());
        handle.join().expect("the server");
    }

    // A page of somebody in between is no such answer.
    let (addr, handle) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = read_http_request(&mut stream);
        let head = "HTTP/1.1 503 Service Unavailable\r\nContent-Type: text/html\r\nContent-Length: 6\r\n\r\n";
        let _ = stream.write_all(format!("{head}<html>").as_bytes());
        let _ = stream.flush();
    });
    let cfg = make_config(addr, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let page = download_release(&cfg, &expected_sha, payload.len() as u64, &mut Vec::new(), || false);
    assert_eq!(page, Err(TransportError::CaptivePortal { status: 503 }));
    handle.join().expect("the server");

    // 5) Tampered byte in release fails ReleaseIntegrityMismatch (PR-101).
    let mut tampered = payload.clone();
    tampered[0] ^= 0xff;
    let (addr3, h3) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = read_http_request(&mut stream);
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Length: {}\r\n\r\n", tampered.len());
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&tampered);
        let _ = stream.flush();
    });
    let cfg3 = make_config(addr3, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let mut bad_out = Vec::new();
    let err3 = download_release(&cfg3, &expected_sha, payload.len() as u64, &mut bad_out, || false)
        .expect_err("tampered release must fail");
    assert_eq!(err3, TransportError::ReleaseIntegrityMismatch);
    h3.join().expect("h3");
}

// =========================================================================================================
// 7. Exponential backoff, close codes, enrollment retry, and 1,000-agent reconnect storm
// =========================================================================================================

/// PR-104, PR-105, PR-106, PR-107, PR-40: exact exponential ceiling, jitter bounds, 60-second reset,
/// close codes, Retry-After parsing, and enrollment 403 final stop.
#[test]
fn pr_40_pr_104_to_pr_107_backoff_bounds_reset_and_endings() {
    // Stuck RNG returning 0xff must fail cleanly rather than infinite-looping in rejection sampling.
    assert_eq!(StuckRng.uniform_u64(1_000, 30_000), Err(RandomError));

    let min_rng = ExtremalRng { pick_max: false };
    let max_rng = ExtremalRng { pick_max: true };

    // Check exact min and max bounds across all PR-104 stages.
    let mut b_min = ReconnectBackoff::new();
    let mut b_max = ReconnectBackoff::new();
    let expected = [
        (FIRST_WAIT_MIN_MS, FIRST_WAIT_MAX_MS),
        (INITIAL_CEILING_MS / 2, INITIAL_CEILING_MS),
        (60_000, 120_000),
        (120_000, 240_000),
        (240_000, 480_000),
        (MAX_CEILING_MS / 2, MAX_CEILING_MS),
        (MAX_CEILING_MS / 2, MAX_CEILING_MS), // capped at 15 minutes
    ];
    for (lo, hi) in expected {
        assert_eq!(b_min.next_wait_ms(&ConnectionEnding::NetworkError, 0, false, &min_rng).expect("min"), lo);
        assert_eq!(b_max.next_wait_ms(&ConnectionEnding::NetworkError, 0, false, &max_rng).expect("max"), hi);
    }

    // PR-105: session lasting 59,999 ms does NOT reset ceiling; 60,000 ms DOES reset.
    b_min.note_authenticated(1_000);
    let still_capped =
        b_min.next_wait_ms(&ConnectionEnding::NetworkError, 1_000 + STABLE_SESSION_MS - 1, false, &min_rng).expect("w");
    assert_eq!(still_capped, MAX_CEILING_MS / 2);

    b_min.note_authenticated(100_000);
    let reset =
        b_min.next_wait_ms(&ConnectionEnding::NetworkError, 100_000 + STABLE_SESSION_MS, false, &min_rng).expect("w");
    assert_eq!(reset, FIRST_WAIT_MIN_MS);

    // PR-107 endings: 4401 starts at 15-minute ceiling; 4403 is 50-70m; unsupported_protocol is 5-7h.
    let mut b_4401 = ReconnectBackoff::new();
    assert_eq!(
        b_4401.next_wait_ms(&ConnectionEnding::CloseCode(4401), 0, false, &min_rng).expect("w"),
        MAX_CEILING_MS / 2
    );
    assert_eq!(b_4401.next_wait_ms(&ConnectionEnding::CloseCode(4401), 0, false, &max_rng).expect("w"), MAX_CEILING_MS);

    let mut b_revoked = ReconnectBackoff::new();
    assert_eq!(
        b_revoked.next_wait_ms(&ConnectionEnding::CloseCode(4403), 0, false, &min_rng).expect("w"),
        REVOKED_WAIT_MIN_MS
    );
    assert_eq!(
        b_revoked.next_wait_ms(&ConnectionEnding::CloseCode(4403), 0, false, &max_rng).expect("w"),
        REVOKED_WAIT_MAX_MS
    );

    let mut b_unsup = ReconnectBackoff::new();
    assert_eq!(
        b_unsup.next_wait_ms(&ConnectionEnding::UnsupportedProtocol, 0, false, &min_rng).expect("w"),
        UNSUPPORTED_PROTOCOL_MIN_MS
    );
    assert_eq!(
        b_unsup.next_wait_ms(&ConnectionEnding::UnsupportedProtocol, 0, false, &max_rng).expect("w"),
        UNSUPPORTED_PROTOCOL_MAX_MS
    );

    // PR-106: Retry-After accepts decimal seconds only (clamped to 3600) and ignores HTTP-dates.
    assert_eq!(parse_retry_after_s("120"), Some(120));
    assert_eq!(parse_retry_after_s("  0\t"), Some(0));
    assert_eq!(parse_retry_after_s("999999"), Some(3_600));
    assert_eq!(parse_retry_after_s("Wed, 21 Oct 2026 07:28:00 GMT"), None);
    assert_eq!(parse_retry_after_s("-5"), None);
    assert_eq!(parse_retry_after_s(""), None);

    // PR-106/PR-107: bye and 429 add retry_after_s + PR-104.
    let mut b_bye = ReconnectBackoff::new();
    let bye_wait = b_bye
        .next_wait_ms(&ConnectionEnding::Bye { reason: ByeReason::Restart, retry_after_s: 15 }, 0, false, &min_rng)
        .expect("bye");
    assert_eq!(bye_wait, 15_000 + FIRST_WAIT_MIN_MS);

    let mut b_429 = ReconnectBackoff::new();
    let rl_wait = b_429
        .next_wait_ms(&ConnectionEnding::HttpStatus { status: 429, retry_after_s: None }, 0, false, &min_rng)
        .expect("429");
    assert_eq!(rl_wait, 60_000 + FIRST_WAIT_MIN_MS);

    // PR-40: enrollment 403 is final; 408/503/429 retry with backoff.
    let mut b_enroll = ReconnectBackoff::new();
    assert_eq!(
        b_enroll.on_enroll_failure(Some(403), None, &min_rng).expect("403"),
        EnrollRetryDecision::StopTokenRefused
    );
    assert_eq!(
        b_enroll.on_enroll_failure(Some(408), None, &min_rng).expect("408"),
        EnrollRetryDecision::RetryAfterMs(FIRST_WAIT_MIN_MS)
    );
    assert_eq!(
        b_enroll.on_enroll_failure(Some(429), Some(45), &min_rng).expect("429"),
        EnrollRetryDecision::RetryAfterMs(45_000 + INITIAL_CEILING_MS / 2)
    );
}

/// PR-195, PR-104 to PR-107 (`P1.11`): while a job runs, the agent's own wait is one of 30 to 60 seconds however far the
/// ceiling has doubled, and the ceiling stays where it was. Waits the server stated are kept in full, and the
/// endings with a wait of their own keep it.
#[test]
fn p1_11_pr_195_pr_104_to_pr_107_a_running_job_limits_the_agents_own_wait_alone() {
    let min_rng = ExtremalRng { pick_max: false };
    let max_rng = ExtremalRng { pick_max: true };
    let range = |b: &ReconnectBackoff, ending: ConnectionEnding, job_running: bool| {
        let (mut lo, mut hi) = (*b, *b);
        (
            lo.next_wait_ms(&ending, 0, job_running, &min_rng).expect("min"),
            hi.next_wait_ms(&ending, 0, job_running, &max_rng).expect("max"),
        )
    };
    let minute = (INITIAL_CEILING_MS / 2, INITIAL_CEILING_MS);
    let network = ConnectionEnding::NetworkError;

    // The first wait is the same with and without a job, and is followed by the 60-second ceiling.
    let mut b = ReconnectBackoff::new();
    assert_eq!(range(&b, network, true), (FIRST_WAIT_MIN_MS, FIRST_WAIT_MAX_MS));
    b.next_wait_ms(&network, 0, true, &min_rng).expect("first");
    assert_eq!(b.next_ceiling_ms(), Some(INITIAL_CEILING_MS));

    // Two waits without a job take the ceiling to four minutes. Any number with one leave it there.
    for _ in 0..2 {
        b.next_wait_ms(&network, 0, false, &min_rng).expect("normal");
    }
    for _ in 0..50 {
        assert_eq!(range(&b, network, true), minute);
        b.next_wait_ms(&network, 0, true, &max_rng).expect("while a job runs");
    }
    assert_eq!(range(&b, network, false), (120_000, 240_000), "the normal waits go on from where they were");

    // Every ending that follows PR-104 is limited, one that could not verify the server among them.
    for ending in [
        ConnectionEnding::TlsFailure(TlsFailureCause::UnknownIssuer),
        ConnectionEnding::Timeout,
        ConnectionEnding::ClockBackwardJump,
        ConnectionEnding::CaptivePortal,
        ConnectionEnding::CloseCode(1006),
        ConnectionEnding::CloseCode(4409),
        ConnectionEnding::HttpStatus { status: 502, retry_after_s: None },
    ] {
        assert_eq!(range(&b, ending, true), minute, "{ending:?}");
    }

    // What the server stated is kept in full, up to its hour. Only the wait added to it is limited.
    let plus = |stated_ms: u64| (stated_ms + minute.0, stated_ms + minute.1);
    let bye = |reason, retry_after_s| ConnectionEnding::Bye { reason, retry_after_s };
    let too_many = |retry_after_s| ConnectionEnding::HttpStatus { status: 429, retry_after_s };
    assert_eq!(range(&b, bye(ByeReason::Shutdown, 3_600), true), plus(3_600_000));
    assert_eq!(range(&b, bye(ByeReason::RateLimited, 90), true), plus(90_000));
    assert_eq!(range(&b, too_many(Some(300)), true), plus(300_000));
    assert_eq!(range(&b, too_many(None), true), plus(60_000));
    assert_eq!(range(&b, ConnectionEnding::CloseCode(4429), true), plus(60_000));

    // PR-107 gives these a wait of their own, job or no job.
    for (ending, own) in [
        (ConnectionEnding::CloseCode(4401), (MAX_CEILING_MS / 2, MAX_CEILING_MS)),
        (ConnectionEnding::CloseCode(4403), (REVOKED_WAIT_MIN_MS, REVOKED_WAIT_MAX_MS)),
        (ConnectionEnding::UnsupportedProtocol, (UNSUPPORTED_PROTOCOL_MIN_MS, UNSUPPORTED_PROTOCOL_MAX_MS)),
    ] {
        assert_eq!(range(&b, ending, true), own, "{ending:?}");
        assert_eq!(range(&b, ending, false), own, "{ending:?}");
    }
}

/// PR-195, TM-41 (`P1.11`): 2,500 agents that lose the server in the same instant, each with a script running, stay
/// spread out through an outage of half an hour. No second sees more of them than the second a server restart
/// brings already, and when the server is back they all return within a minute.
#[test]
fn p1_11_pr_195_tm_41_a_fleet_that_runs_scripts_stays_spread_through_an_outage() {
    const AGENTS: usize = 2_500;
    const OUTAGE_S: usize = 1_800;
    let mut per_second = vec![0usize; OUTAGE_S + 61];
    for _ in 0..AGENTS {
        let (mut backoff, mut now_ms) = (ReconnectBackoff::new(), 0u64);
        loop {
            now_ms += backoff.next_wait_ms(&ConnectionEnding::NetworkError, now_ms, true, &OsRandom).expect("rng");
            let second = usize::try_from(now_ms / 1_000).expect("fits");
            per_second[second] += 1;
            if second >= OUTAGE_S {
                break;
            }
        }
    }

    // 2,500 agents over the 45 seconds of a mean wait are 56 a second. A restart brings 2,500 / 29 = 86.
    let settled = &per_second[300..OUTAGE_S];
    let mean = settled.iter().sum::<usize>() / settled.len();
    assert!((53..=58).contains(&mean), "attempts a second: {mean}");
    let busiest = settled.iter().max().copied().unwrap_or(0);
    assert!(busiest < 110, "no second may stand out: {busiest}");
    let returning = &per_second[OUTAGE_S..];
    assert_eq!(returning.iter().sum::<usize>(), AGENTS, "every agent is back within a minute");
    assert!(returning.iter().all(|&count| count < 110), "the return is spread out: {returning:?}");
}

/// PR-104, TM-41: 1,000 simulated agents dropped simultaneously when the server restarts spread their
/// reconnects across the 1–30 s window and do not all come back in the same second.
#[test]
fn pr_104_tm_41_thousand_agent_reconnect_storm_spreads_across_window() {
    const AGENTS: usize = 1_000;
    let rng = OsRandom;

    // Simulate 1,000 agents authenticated for 120 s whose server sends `bye (restart, retry_after_s: 0)`
    // and closes at t = 120_000 ms.
    let mut agents: Vec<ReconnectBackoff> = (0..AGENTS)
        .map(|_| {
            let mut b = ReconnectBackoff::new();
            b.note_authenticated(0);
            b
        })
        .collect();

    let ending = ConnectionEnding::Bye { reason: ByeReason::Restart, retry_after_s: 0 };
    let mut per_second = [0usize; 31];
    let mut waits_ms = Vec::with_capacity(AGENTS);

    for agent in &mut agents {
        let wait_ms = agent.next_wait_ms(&ending, 120_000, false, &rng).expect("rng");
        assert!(
            (FIRST_WAIT_MIN_MS..=FIRST_WAIT_MAX_MS).contains(&wait_ms),
            "PR-104 first wait out of [1s, 30s]: {wait_ms} ms"
        );
        waits_ms.push(wait_ms);
        let bucket = usize::try_from(wait_ms / 1_000).expect("fits");
        per_second[bucket] += 1;
    }

    assert_eq!(per_second[0], 0, "no agent may reconnect in second 0");
    let occupied_seconds = per_second[1..=30].iter().filter(|&&c| c > 0).count();
    let max_in_one_second = per_second[1..=30].iter().copied().max().unwrap_or(0);
    let distinct_ms: BTreeSet<u64> = waits_ms.iter().copied().collect();

    assert!(occupied_seconds >= 25, "expected arrivals across >= 25 distinct seconds, got {occupied_seconds}");
    assert!(
        max_in_one_second < 100,
        "expected no 1-second spike >= 100 of 1,000 agents (expected ~33/s), got {max_in_one_second}"
    );
    assert!(
        distinct_ms.len() > 900,
        "expected high millisecond entropy across 1,000 agents, got {}",
        distinct_ms.len()
    );

    // Also verify HTTP 400 unsupported_protocol parsing through open_channel -> PR-107 (5-7h backoff).
    let (ca, cert) = make_test_pki();
    let (addr, h) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let body = ErrorBody {
            error: ErrorBody::UNSUPPORTED_PROTOCOL.to_owned(),
            supported: Some(vec!["ownrmm.agent.v2".to_owned()]),
        }
        .encode()
        .expect("encode");
        let resp = format!(
            "HTTP/1.1 400 Bad Request\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    });
    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();
    let err = open_channel(&cfg, &key, &Id::from_bytes([1; 16]), Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("unsupported_protocol");
    assert_eq!(err, TransportError::UnsupportedProtocol);
    let wait = ReconnectBackoff::new().next_wait_ms(&err.to_connection_ending(), 0, false, &rng).expect("wait");
    assert!((UNSUPPORTED_PROTOCOL_MIN_MS..=UNSUPPORTED_PROTOCOL_MAX_MS).contains(&wait));
    h.join().expect("server");
}

// =========================================================================================================
// 8. PR-146 / P1.4a measurement: honest estimate lag and round-trip spread
// =========================================================================================================

/// PR-146, P1.4a: measures honest estimate lag over real local TLS 1.3 WebSocket round-trips and validates
/// the three timing defaults (`BACKWARD_JUMP_TOLERANCE_MS = 60_000`, `JOB_LIFE_LAG_MS = 60_000`,
/// `START_ANSWER_MS = 30_000`) against both measured loopback spread and a conservative WAN + 100 ppm drift model.
#[test]
fn pr_146_measure_honest_estimate_lag_and_round_trip_spread() {
    let (ca, cert) = make_test_pki();
    let device_key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let device_pub = device_key.public_key();
    let device_id = Id::from_bytes([0x01; 16]);
    let server_start = Instant::now();

    const SAMPLES: usize = 50;

    let (addr, handle) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = upgrade_server_ws(&mut stream);
        let now_ms = || BASE_UNIX_MS + u64::try_from(server_start.elapsed().as_millis()).unwrap_or(0);
        let nonce = FixedBytes([0x3c; 32]);
        let challenge = Challenge { nonce, server_time_ms: now_ms() };
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &challenge.encode().expect("challenge"));

        let (_op, auth_raw) = read_client_ws_frame(&mut stream).expect("auth");
        let auth = Auth::decode(&auth_raw).expect("auth decode");
        let exp = HandshakeExpectation { nonce: &nonce, audience: "agent.example.test", protocol: 1 };
        auth.verify(&device_pub, &exp).expect("verify");

        let welcome = Welcome {
            session_id: Id::from_bytes([0x77; 16]),
            server_time_ms: now_ms(),
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: vec!["job.start-grant".to_owned()],
        };
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &welcome.encode().expect("welcome"));

        for seq in 1..=SAMPLES {
            let (_op, _hb) = read_client_ws_frame(&mut stream).expect("hb");
            let ack = format!(r#"{{"t":"heartbeat.ack","seq":{seq},"re":{seq},"server_time_ms":{}}}"#, now_ms());
            write_server_ws_frame(&mut stream, true, 0x1, false, 0, ack.as_bytes());
        }
    });

    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let mono = crate::clock::StdMonotonicClock::new();
    let mut est = ServerTimeEstimator::new();
    let mut ch =
        open_channel(&cfg, &device_key, &device_id, Version::new(0, 1, 0), &mono, &mut est).expect("open channel");

    let mut rtts_us = Vec::with_capacity(SAMPLES);
    let mut max_behind_ms: u64 = 0;

    for seq in 1..=SAMPLES {
        let ping_frame = format!(r#"{{"t":"heartbeat","seq":{seq}}}"#);
        let t0 = Instant::now();
        ch.ws.send_text(ping_frame.as_bytes(), &OsRandom).expect("send");
        let WsMessage::Text(raw) = ch.ws.recv(&OsRandom).expect("recv") else {
            panic!("expected heartbeat.ack text frame");
        };
        let rtt_us = u64::try_from(t0.elapsed().as_micros()).unwrap_or(u64::MAX);
        rtts_us.push(rtt_us);

        let val = ownrmm_proto::json::parse(&raw, 4096).expect("parse ack");
        let ownrmm_proto::json::Value::Object(map) = val else { panic!("object") };
        let ownrmm_proto::json::Value::Int(server_ms_i64) = map["server_time_ms"] else { panic!("int") };
        let server_ms = u64::try_from(server_ms_i64).expect("positive");

        match est.on_heartbeat_ack(server_ms, mono.now_ms()) {
            HeartbeatTimeOutcome::Advanced { .. } => {}
            HeartbeatTimeOutcome::HeldNonDecreasing { server_behind_ms, .. } => {
                max_behind_ms = max_behind_ms.max(server_behind_ms);
            }
            other => panic!("unexpected heartbeat outcome on honest loopback: {other:?}"),
        }
    }

    rtts_us.sort_unstable();
    let max_rtt_ms = rtts_us.last().copied().unwrap_or(0) / 1_000;

    // Measured loopback spread is well below the 60s / 30s defaults.
    assert!(max_behind_ms < 1_000, "honest loopback backward lag should be < 1 s, got {max_behind_ms} ms");
    assert!(max_rtt_ms < 1_000, "honest loopback RTT should be < 1 s, got {max_rtt_ms} ms");

    // Conservative WAN + oscillator-drift budget check:
    // - WAN RTT spike / proxy buffering: 10,000 ms
    // - 100 ppm crystal oscillator drift over a 24-hour suspend without refresh: 8,640 ms
    // - Combined honest lag (~18,640 ms) sits well below 60,000 ms (> 3x headroom) for both
    //   BACKWARD_JUMP_TOLERANCE_MS and JOB_LIFE_LAG_MS, and well below 30,000 ms for START_ANSWER_MS.
    let wan_spike_ms: u64 = 10_000;
    let drift_24h_100ppm_ms: u64 = 8_640;
    let combined_honest_lag_ms = wan_spike_ms + drift_24h_100ppm_ms + max_behind_ms;
    assert!(combined_honest_lag_ms < BACKWARD_JUMP_TOLERANCE_MS);
    assert!(combined_honest_lag_ms < JOB_LIFE_LAG_MS);
    assert!(wan_spike_ms + max_rtt_ms < START_ANSWER_MS);

    // Print summary when run with `--nocapture`.
    let p50_us = rtts_us[SAMPLES / 2];
    let p95_us = rtts_us[(SAMPLES * 95) / 100];
    let max_us = rtts_us[SAMPLES - 1];
    eprintln!(
        "PR-146 loopback measurement ({SAMPLES} samples): rtt_us p50={p50_us} p95={p95_us} max={max_us}, max_behind_ms={max_behind_ms}, wan+24h_100ppm_budget_ms={combined_honest_lag_ms} (tolerance={BACKWARD_JUMP_TOLERANCE_MS}, job_life_lag={JOB_LIFE_LAG_MS}, start_answer={START_ANSWER_MS})"
    );

    drop(ch);
    handle.join().expect("server");
}

// =========================================================================================================
// 9. Hardening proofs from Q-87 fresh-context review (H-1, H-2, M-1..M-6, L-1..L-7, N-1)
// =========================================================================================================

/// H-1, PR-127, PR-64: a slowloris 1-byte drip OR continuous Ping flood during channel handshake cannot
/// extend the overall `handshake_frame` deadline; and a silent HTTP body hits `HttpBodyIdle`.
#[test]
fn pr_127_pr_64_slowloris_drip_and_ping_flood_cannot_bypass_handshake_deadline() {
    let (ca, cert) = make_test_pki();
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let device_id = Id::from_bytes([0x01; 16]);
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();

    // 1) Ping flood every 25 ms against a 120 ms handshake_frame deadline -> must still time out!
    let stop_ping = Arc::new(AtomicBool::new(false));
    let stop_ping_c = Arc::clone(&stop_ping);
    let (addr_ping, h_ping) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = upgrade_server_ws(&mut stream);
        while !stop_ping_c.load(Ordering::Relaxed) {
            write_server_ws_frame(&mut stream, true, 0x9, false, 0, b"keepalive");
            let _ = read_client_ws_frame(&mut stream);
            thread::sleep(Duration::from_millis(25));
        }
    });
    let mut cfg_ping =
        make_config(addr_ping, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg_ping.timeouts.handshake_frame = Duration::from_millis(120);
    let started = Instant::now();
    let err_ping = open_channel(&cfg_ping, &key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("ping flood during handshake must time out");
    assert_eq!(err_ping, TransportError::Timeout(TimeoutStage::ChannelHandshake));
    assert!(started.elapsed() < Duration::from_secs(1), "must not hang past deadline");
    stop_ping.store(true, Ordering::Relaxed);
    h_ping.join().expect("h_ping");

    // 2) Slowloris 1-byte drip of a challenge frame every 30 ms against a 120 ms deadline -> must time out!
    let stop_drip = Arc::new(AtomicBool::new(false));
    let stop_drip_c = Arc::clone(&stop_drip);
    let (addr_drip, h_drip) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = upgrade_server_ws(&mut stream);
        // Header promising 50-byte text frame, then drip 1 byte every 30 ms
        let _ = stream.write_all(&[0x81, 50]);
        let _ = stream.flush();
        for _ in 0..50 {
            if stop_drip_c.load(Ordering::Relaxed) {
                break;
            }
            if stream.write_all(b"a").is_err() {
                break;
            }
            let _ = stream.flush();
            thread::sleep(Duration::from_millis(30));
        }
    });
    let mut cfg_drip =
        make_config(addr_drip, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg_drip.timeouts.handshake_frame = Duration::from_millis(120);
    let err_drip = open_channel(&cfg_drip, &key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("1-byte drip must hit overall handshake deadline");
    assert_eq!(err_drip, TransportError::Timeout(TimeoutStage::ChannelHandshake));
    stop_drip.store(true, Ordering::Relaxed);
    h_drip.join().expect("h_drip");

    // 3) Silent HTTP body after headers -> Timeout(HttpBodyIdle) (PR-131).
    let stop_body = Arc::new(AtomicBool::new(false));
    let stop_body_c = Arc::clone(&stop_body);
    let (addr_body, h_body) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 64\r\n\r\n");
        let _ = stream.flush();
        while !stop_body_c.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(10));
        }
    });
    let mut cfg_body = make_config(addr_body, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    cfg_body.timeouts.body_idle = Duration::from_millis(120);
    let token = EnrollmentToken::from_random(&[0x55; 32]);
    let facts = EnrollFacts {
        audience: "agent.example.test".to_owned(),
        hostname: "lab".to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::new(0, 1, 0),
        time_ms: BASE_UNIX_MS,
    };
    let err_body = enroll(&cfg_body, &key, &token, facts).expect_err("silent body must time out");
    assert_eq!(err_body, TransportError::Timeout(TimeoutStage::HttpBodyIdle));
    stop_body.store(true, Ordering::Relaxed);
    h_body.join().expect("h_body");
}

/// H-2, R-7, PR-109: `InappropriateHandshakeMessage` must classify as `HandshakeFailed`, never claiming
/// `ProtocolVersion` (which would assert an unproved cause).
#[test]
fn r_7_pr_109_inappropriate_handshake_message_is_handshake_failed_not_protocol_version() {
    let err = rustls::Error::InappropriateHandshakeMessage {
        expect_types: vec![rustls::HandshakeType::ServerHello],
        got_type: rustls::HandshakeType::Finished,
    };
    assert_eq!(crate::transport::_classify_direct(&err), TlsFailureCause::HandshakeFailed);
}

/// M-2, M-3, L-4, L-7: >4 KiB HTML captive portal on `enroll` reports `CaptivePortal` (not `BodyTooLarge`),
/// `enroll` distinguishes OwnRMM `403 enrollment_refused` from plain-text WAF `403`, chunked responses work,
/// and `Transfer-Encoding` + `Content-Length` smuggling and conflicting duplicate `Content-Length` are refused.
#[test]
fn pr_7_pr_39_q_47_http_hardening_captive_portal_403_chunked_and_smuggling() {
    let (ca, cert) = make_test_pki();
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let token = EnrollmentToken::from_random(&[0x55; 32]);
    let make_facts = || EnrollFacts {
        audience: "agent.example.test".to_owned(),
        hostname: "lab".to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::new(0, 1, 0),
        time_ms: BASE_UNIX_MS,
    };

    // 1) >4 KiB HTML captive portal on /v1/agent/enroll -> CaptivePortal (not BodyTooLarge!)
    let (a1, h1) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let big_html = format!("<!DOCTYPE html><html><body>{}</body></html>", "A".repeat(10_000));
        let resp = format!("HTTP/1.1 200 OK\r\nContent-Type: text/html\r\nContent-Length: {}\r\n\r\n", big_html.len());
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(big_html.as_bytes());
        let _ = stream.flush();
    });
    let cfg1 = make_config(a1, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(enroll(&cfg1, &key, &token, make_facts()), Err(TransportError::CaptivePortal { status: 200 }));
    h1.join().expect("h1");

    // 2) Genuine 403 `enrollment_refused` -> Refused; plain-text WAF 403 -> RetryableStatus(403).
    let (a2, h2) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let body =
            ErrorBody { error: ErrorBody::ENROLLMENT_REFUSED.to_owned(), supported: None }.encode().expect("enc");
        let resp = format!(
            "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n",
            body.len()
        );
        let _ = stream.write_all(resp.as_bytes());
        let _ = stream.write_all(&body);
        let _ = stream.flush();
    });
    let cfg2 = make_config(a2, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(enroll(&cfg2, &key, &token, make_facts()), Ok(EnrollResult::Refused));
    h2.join().expect("h2");

    let (a3, h3) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream
            .write_all(b"HTTP/1.1 403 Forbidden\r\nContent-Type: text/plain\r\nContent-Length: 11\r\n\r\nWAF blocked");
        let _ = stream.flush();
    });
    let cfg3 = make_config(a3, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(enroll(&cfg3, &key, &token, make_facts()), Ok(EnrollResult::RetryableStatus { status: 403 }));
    h3.join().expect("h3");

    // 3) Chunked 200 enrollment response succeeds.
    let (a4, h4) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let body = EnrollResponse { device_id: Id::from_bytes([0x02; 16]), server_time_ms: BASE_UNIX_MS }
            .encode()
            .expect("enc");
        let half = body.len() / 2;
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n");
        let _ = stream.write_all(format!("{half:x}\r\n").as_bytes());
        let _ = stream.write_all(&body[..half]);
        let _ = stream.write_all(b"\r\n");
        let _ = stream.write_all(format!("{:x}\r\n", body.len() - half).as_bytes());
        let _ = stream.write_all(&body[half..]);
        let _ = stream.write_all(b"\r\n0\r\n\r\n");
        let _ = stream.flush();
    });
    let cfg4 = make_config(a4, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(
        enroll(&cfg4, &key, &token, make_facts()),
        Ok(EnrollResult::Enrolled(EnrollResponse {
            device_id: Id::from_bytes([0x02; 16]),
            server_time_ms: BASE_UNIX_MS
        }))
    );
    h4.join().expect("h4");

    // 4) Transfer-Encoding + Content-Length smuggling rejected as MalformedHttp.
    let (a5, h5) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ =
            stream.write_all(b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Length: 2\r\n\r\n0\r\n\r\n");
        let _ = stream.flush();
    });
    let cfg5 = make_config(a5, ca.cert_der.clone(), TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(enroll(&cfg5, &key, &token, make_facts()), Err(TransportError::MalformedHttp));
    h5.join().expect("h5");

    // 5) Conflicting duplicate Content-Length rejected as MalformedHttp.
    let (a6, h6) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let _ = read_http_request(&mut stream);
        let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nContent-Length: 4\r\n\r\n{}");
        let _ = stream.flush();
    });
    let cfg6 = make_config(a6, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    assert_eq!(enroll(&cfg6, &key, &token, make_facts()), Err(TransportError::MalformedHttp));
    h6.join().expect("h6");
}

/// M-4, PR-53, PR-146: exact `expires_ms - 1` vs `expires_ms` boundary and out-of-range heartbeat timestamps
/// (`0` and `MAX_INT + 1`) report `InvalidTimestamp` rather than `BackwardJump { delta_ms: 0 }`.
#[test]
fn pr_53_pr_146_expiry_boundary_and_out_of_range_heartbeat_timestamp() {
    let mut est = ServerTimeEstimator::new();
    est.on_welcome(BASE_UNIX_MS, 1_000, true).expect("welcome");

    assert_eq!(est.is_expired(1_000, BASE_UNIX_MS + 1), Some(false));
    assert_eq!(est.is_expired(1_000, BASE_UNIX_MS), Some(true));
    assert_eq!(est.is_expired(1_001, BASE_UNIX_MS + 1), Some(true));

    // Timestamp above MAX_INT -> MustResync(InvalidTimestamp), NOT BackwardJump { delta_ms: 0 }
    let too_big = (ownrmm_proto::json::MAX_INT as u64) + 1;
    assert_eq!(
        est.on_heartbeat_ack(too_big, 2_000),
        HeartbeatTimeOutcome::MustResync(ClockInvalidReason::InvalidTimestamp)
    );
    assert_eq!(est.invalid_reason(), Some(ClockInvalidReason::InvalidTimestamp));

    // Re-anchor and test timestamp 0
    est.on_welcome(BASE_UNIX_MS, 3_000, true).expect("welcome");
    assert_eq!(est.on_heartbeat_ack(0, 4_000), HeartbeatTimeOutcome::MustResync(ClockInvalidReason::InvalidTimestamp));
}

/// M-6, L-5, PR-126, PR-48, PR-49: WebSocket rejects masked server frames, non-zero RSV, non-minimal lengths,
/// invalid wire close codes (1005), and `open_channel` surfaces `4401`/`4403` and coalesced `101 + challenge`.
#[test]
fn pr_48_pr_49_pr_126_ws_protocol_violations_and_channel_close_codes() {
    // 1) Masked server frame, non-zero RSV, invalid close code 1005, non-minimal 16-bit length
    let cases: Vec<Vec<u8>> = vec![
        // Server-masked empty text frame (FIN=1, op=1, MASK=1, len=0, mask=1,2,3,4)
        vec![0x81, 0x80, 1, 2, 3, 4],
        // Non-zero RSV1 bit on text frame
        vec![0xC1, 0x00],
        // Invalid close code 1005 (0x03ED)
        vec![0x88, 0x02, 0x03, 0xED],
        // Non-minimal 16-bit length encoding (len7=126, ext_len=10 < 126)
        vec![0x81, 126, 0x00, 10, b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a', b'a'],
    ];
    for wire in cases {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
        let addr = listener.local_addr().expect("addr");
        let h = thread::spawn(move || {
            let (mut s, _) = listener.accept().expect("accept");
            let _ = s.write_all(&wire);
            let _ = s.flush();
            let (op, payload) = read_client_ws_frame(&mut s).expect("client closes 4400");
            assert_eq!(op, 0x8);
            assert_eq!(u16::from_be_bytes([payload[0], payload[1]]), 4400);
        });
        let mut ws = WsStream::new(TcpStream::connect(addr).expect("connect"), Vec::new(), 1024, 1024);
        assert_eq!(ws.recv(&OsRandom), Err(WsError::ProtocolError));
        h.join().expect("server");
    }

    // 2) Coalesced `101 + challenge` in one TCP write + server closing with `4403` after auth (PR-49)
    let (ca, cert) = make_test_pki();
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let device_id = Id::from_bytes([0x01; 16]);
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();

    let (addr, handle) = spawn_one_shot_tls(cert.server_config(), |mut stream| {
        let req = read_http_request(&mut stream);
        let ws_key = req
            .lines()
            .find_map(|l| {
                let (k, v) = l.split_once(':')?;
                k.eq_ignore_ascii_case("sec-websocket-key").then(|| v.trim().to_owned())
            })
            .expect("key");
        let accept = compute_accept_key(&ws_key);
        let challenge =
            Challenge { nonce: FixedBytes([0x11; 32]), server_time_ms: BASE_UNIX_MS }.encode().expect("enc");

        // Coalesce HTTP 101 AND the first WS challenge frame into a single write!
        let mut combined = format!(
            "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: keep-alive\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: {accept}\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n"
        )
        .into_bytes();
        combined.push(0x81);
        #[expect(clippy::cast_possible_truncation, reason = "challenge < 126 bytes")]
        combined.push(challenge.len() as u8);
        combined.extend_from_slice(&challenge);
        stream.write_all(&combined).expect("coalesced write");
        stream.flush().expect("flush");

        // Read auth, then close with 4403 (revoked)
        let (op, _) = read_client_ws_frame(&mut stream).expect("auth");
        assert_eq!(op, 0x1);
        let mut close_payload = 4403u16.to_be_bytes().to_vec();
        close_payload.extend_from_slice(b"revoked");
        write_server_ws_frame(&mut stream, true, 0x8, false, 0, &close_payload);
    });

    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let err = open_channel(&cfg, &key, &device_id, Version::new(0, 1, 0), &mono, &mut est)
        .expect_err("4403 close must surface");
    assert_eq!(err, TransportError::ChannelClosed { code: Some(4403) });
    assert_eq!(err.to_connection_ending(), ConnectionEnding::CloseCode(4403));
    handle.join().expect("server");
}

/// Opens a real channel to a server that welcomes the agent, waits until bytes of the agent's lie unread in its
/// socket, and then sends one text frame and `Close(4403)` in a single TLS record. Both frames share a record so
/// that the agent holds the close frame in its own memory once it has read the text. Only then does the server
/// drop the socket, and the unread bytes make the operating system reset the connection: on Windows a reset also
/// destroys what has arrived and was not read yet. So it can destroy nothing here, on any operating system, and
/// the tests below judge the agent alone.
fn session_whose_server_revoked_it_and_reset() -> (Box<dyn ChannelSession>, thread::JoinHandle<()>) {
    let (ca, cert) = make_test_pki();
    let key = SigningKey::from_seed(KeyFamily::Device, &[0x44; 32]);
    let (record_was_read, agent_has_read) = mpsc::channel();
    let (addr, handle) = spawn_one_shot_tls(cert.server_config(), move |mut stream| {
        let _ = upgrade_server_ws(&mut stream);
        let challenge =
            Challenge { nonce: FixedBytes([0x11; 32]), server_time_ms: BASE_UNIX_MS }.encode().expect("challenge");
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &challenge);
        let (op, _) = read_client_ws_frame(&mut stream).expect("auth");
        assert_eq!(op, 0x1);
        let welcome = Welcome {
            session_id: Id::from_bytes([0x99; 16]),
            server_time_ms: BASE_UNIX_MS,
            heartbeat_interval_s: 60,
            limits: Limits::defaults(),
            features: Vec::new(),
        };
        write_server_ws_frame(&mut stream, true, 0x1, false, 0, &welcome.encode().expect("welcome"));

        assert!(stream.sock.peek(&mut [0u8; 1]).expect("the agent's frame arrives") > 0);
        let mut last_record = Vec::new();
        write_server_ws_frame(&mut last_record, true, 0x1, false, 0, b"last words");
        let mut close = 4403u16.to_be_bytes().to_vec();
        close.extend_from_slice(b"revoked");
        write_server_ws_frame(&mut last_record, true, 0x8, false, 0, &close);
        stream.write_all(&last_record).expect("text and close");
        stream.flush().expect("flush");
        agent_has_read.recv_timeout(Duration::from_secs(10)).expect("the agent reads the record");
    });

    let cfg = make_config(addr, ca.cert_der, TlsPinSet::empty(), FakeWallClock::new(BASE_UNIX_MS));
    let mono = FakeMonoClock::new(0, true);
    let mut est = ServerTimeEstimator::new();
    let mut session = LiveTransport::new(cfg)
        .open_channel(&key, &Id::from_bytes([0x01; 16]), Version::new(0, 1, 0), &mono, &mut est)
        .expect("welcomed")
        .session;
    session.send_text(b"never read by the server", &OsRandom).expect("send");
    assert_eq!(
        session.recv_timeout(Duration::from_secs(3), &OsRandom),
        Ok(ChannelEvent::Text(b"last words".to_vec())),
        "the frame before the close"
    );
    record_was_read.send(()).expect("the server still holds the connection");
    (session, handle)
}

/// PR-110, PR-112 (`P1.11`): a close frame that has arrived is read although the connection is already gone.
/// macOS answers `EINVAL` when a deadline is set on a socket whose peer has closed it, and the agent took that
/// for a network error with `4403` unread behind it.
#[test]
fn pr_112_a_received_4403_is_read_after_the_connection_was_reset() {
    let (mut session, server) = session_whose_server_revoked_it_and_reset();
    server.join().expect("server dropped its socket");
    // Not needed for the answer to be right: it gives the reset time to arrive, which is what is tested.
    thread::sleep(Duration::from_millis(50));

    assert_eq!(
        session.recv_timeout(Duration::from_secs(3), &OsRandom),
        Ok(ChannelEvent::Closed { code: Some(4403), reason: "revoked".to_owned() })
    );
    assert!(!session.is_open());
}

/// PR-110, PR-112 (`P1.11`): an agent that finds out by a failed write that its connection is gone looks for
/// the close frame it had not read yet, and ends as revoked, not as a network error.
#[test]
fn pr_112_a_failed_write_reports_the_4403_that_was_already_received() {
    let (mut session, server) = session_whose_server_revoked_it_and_reset();
    server.join().expect("server dropped its socket");

    let deadline = Instant::now() + Duration::from_secs(5);
    let failed = loop {
        match session.send_text(b"output of the running script", &OsRandom) {
            Ok(()) => assert!(Instant::now() < deadline, "a write to a reset connection must fail"),
            Err(err) => break err,
        }
        thread::sleep(Duration::from_millis(5));
    };
    assert_eq!(failed, TransportError::ChannelClosed { code: Some(4403) });
    assert_eq!(failed.to_connection_ending(), ConnectionEnding::CloseCode(4403));
    assert!(!session.is_open());
}

/// N-1, PR-4: `extract_spki_der` handles X.509 v1 certificates (no `[0]` version tag) and large (>256-byte)
/// SPKI encodings (`0x82` length) while rejecting truncated `Certificate` wrappers missing signature fields.
#[test]
fn pr_4_extract_spki_handles_v1_and_large_spki_and_rejects_truncated_wrapper() {
    fn tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 0x80 {
            #[expect(clippy::cast_possible_truncation, reason = "len < 128")]
            out.push(body.len() as u8);
        } else if body.len() <= 0xff {
            out.push(0x81);
            #[expect(clippy::cast_possible_truncation, reason = "len <= 255")]
            out.push(body.len() as u8);
        } else {
            let l = u16::try_from(body.len()).expect("fits");
            out.push(0x82);
            out.extend_from_slice(&l.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }
    fn seq(parts: &[&[u8]]) -> Vec<u8> {
        let mut b = Vec::new();
        for p in parts {
            b.extend_from_slice(p);
        }
        tlv(0x30, &b)
    }

    let alg = [0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];
    let empty_seq = [0x30, 0x00];
    // Synthetic RSA-2048-sized SPKI (> 270 bytes -> 0x82 length encoding)
    let mut big_key = vec![0x00]; // 0 unused bits
    big_key.extend_from_slice(&[0xab; 270]);
    let spki = seq(&[&alg, &tlv(0x03, &big_key)]);
    assert!(spki.len() > 260);

    // X.509 v1 TBS (starts directly with serialNumber INTEGER, no [0] version)
    let tbs = seq(&[&[0x02, 0x01, 0x07], &alg, &empty_seq, &empty_seq, &empty_seq, &spki]);
    let sig_bits = tlv(0x03, &[0x00, 0xde, 0xad]);
    let full_cert = seq(&[&tbs, &alg, &sig_bits]);
    assert_eq!(crate::tls::extract_spki_der(&full_cert).expect("v1 + big SPKI"), spki.as_slice());

    // Truncated Certificate missing signatureAlgorithm & signatureValue must be rejected
    let truncated_cert = seq(&[&tbs]);
    assert!(crate::tls::extract_spki_der(&truncated_cert).is_err());
}

/// F553 (`PR-64`): `WsStream::recv_until` must preserve the encoded masked Pong frame and byte offset across
/// `WsError::Timeout` during both partial `write()` and `flush()`, and must flush a pending Pong before any
/// subsequent `send_text` frame.
#[test]
fn f553_pr_64_ws_resumes_partial_pong_write_and_flush_without_corruption() {
    use crate::ws::DeadlineIo;

    struct ControlledWsIo {
        incoming: Vec<u8>,
        read_pos: usize,
        written: Arc<Mutex<Vec<u8>>>,
        write_limit_once: Option<usize>,
        fail_next_write: bool,
        fail_flush_once: bool,
    }

    impl Read for ControlledWsIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.read_pos >= self.incoming.len() {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "no more incoming bytes"));
            }
            let take = buf.len().min(self.incoming.len() - self.read_pos);
            buf[..take].copy_from_slice(&self.incoming[self.read_pos..self.read_pos + take]);
            self.read_pos += take;
            Ok(take)
        }
    }

    impl Write for ControlledWsIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_next_write {
                self.fail_next_write = false;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "write timeout"));
            }
            if let Some(limit) = self.write_limit_once.take() {
                let take = limit.min(buf.len());
                self.written.lock().expect("lock").extend_from_slice(&buf[..take]);
                self.fail_next_write = true;
                return Ok(take);
            }
            self.written.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            if self.fail_flush_once {
                self.fail_flush_once = false;
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "flush timeout"));
            }
            Ok(())
        }
    }

    impl DeadlineIo for ControlledWsIo {
        fn set_io_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    // Build incoming stream: server Ping("ping-resume-123") followed by server Text("after-pong").
    let mut wire_in = Vec::new();
    write_server_ws_frame(&mut wire_in, true, 0x9, false, 0, b"ping-resume-123");
    write_server_ws_frame(&mut wire_in, true, 0x1, false, 0, b"after-pong");

    // Case 1: partial Pong write (3 bytes accepted, then WouldBlock) -> resumed on next recv_until.
    {
        let written = Arc::new(Mutex::new(Vec::new()));
        let io = ControlledWsIo {
            incoming: wire_in.clone(),
            read_pos: 0,
            written: Arc::clone(&written),
            write_limit_once: Some(3),
            fail_next_write: false,
            fail_flush_once: false,
        };
        let mut ws = WsStream::new(io, Vec::new(), 65_536, 65_536);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(ws.recv_until(Some(deadline), &OsRandom), Err(WsError::Timeout));
        assert_eq!(
            ws.recv_until(Some(deadline), &OsRandom),
            Ok(WsMessage::Text(b"after-pong".to_vec())),
            "second recv_until must finish Pong and deliver Text"
        );
        let buf = written.lock().expect("lock").clone();
        let mut cursor = io::Cursor::new(buf);
        let (op, payload) = read_client_ws_frame(&mut cursor).expect("single valid masked Pong");
        assert_eq!((op, payload.as_slice()), (0xA, b"ping-resume-123".as_slice()));
        assert_eq!(
            cursor.position() as usize,
            cursor.get_ref().len(),
            "F553: zero extra or corrupted framing bytes after resumed Pong"
        );
    }

    // Case 2: Pong write completes, then flush() returns WouldBlock once -> must NOT emit duplicate Pong!
    {
        let written = Arc::new(Mutex::new(Vec::new()));
        let io = ControlledWsIo {
            incoming: wire_in,
            read_pos: 0,
            written: Arc::clone(&written),
            write_limit_once: None,
            fail_next_write: false,
            fail_flush_once: true,
        };
        let mut ws = WsStream::new(io, Vec::new(), 65_536, 65_536);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(ws.recv_until(Some(deadline), &OsRandom), Err(WsError::Timeout));
        assert_eq!(ws.recv_until(Some(deadline), &OsRandom), Ok(WsMessage::Text(b"after-pong".to_vec())));
        let buf = written.lock().expect("lock").clone();
        let mut cursor = io::Cursor::new(buf);
        let (op, payload) = read_client_ws_frame(&mut cursor).expect("single valid masked Pong");
        assert_eq!((op, payload.as_slice()), (0xA, b"ping-resume-123".as_slice()));
        assert_eq!(
            cursor.position() as usize,
            cursor.get_ref().len(),
            "F553: flush timeout must NOT send a duplicate Pong frame"
        );
    }

    // Case 3: partial Pong write followed by send_text must finish Pong before writing Text.
    {
        let mut ping_only = Vec::new();
        write_server_ws_frame(&mut ping_only, true, 0x9, false, 0, b"pong-first");
        let written = Arc::new(Mutex::new(Vec::new()));
        let io = ControlledWsIo {
            incoming: ping_only,
            read_pos: 0,
            written: Arc::clone(&written),
            write_limit_once: Some(3),
            fail_next_write: false,
            fail_flush_once: false,
        };
        let mut ws = WsStream::new(io, Vec::new(), 65_536, 65_536);
        let deadline = Instant::now() + Duration::from_secs(5);
        assert_eq!(ws.recv_until(Some(deadline), &OsRandom), Err(WsError::Timeout));
        ws.send_text(b"hello-after-pong", &OsRandom).expect("send_text flushes pending Pong first");
        let buf = written.lock().expect("lock").clone();
        let mut cursor = io::Cursor::new(buf);
        let (op1, p1) = read_client_ws_frame(&mut cursor).expect("first frame is Pong");
        assert_eq!((op1, p1.as_slice()), (0xA, b"pong-first".as_slice()));
        let (op2, p2) = read_client_ws_frame(&mut cursor).expect("second frame is Text");
        assert_eq!((op2, p2.as_slice()), (0x1, b"hello-after-pong".as_slice()));
        assert_eq!(cursor.position() as usize, cursor.get_ref().len());
    }
}

#[test]
fn tm_10_ws_stream_caps_inbound_ping_flood_with_4429() {
    use crate::ws::DeadlineIo;

    struct FloodIo {
        incoming: Vec<u8>,
        read_pos: usize,
        written: Arc<Mutex<Vec<u8>>>,
    }
    impl Read for FloodIo {
        fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
            if self.read_pos >= self.incoming.len() {
                return Err(io::Error::new(io::ErrorKind::WouldBlock, "eof"));
            }
            let take = buf.len().min(self.incoming.len() - self.read_pos);
            buf[..take].copy_from_slice(&self.incoming[self.read_pos..self.read_pos + take]);
            self.read_pos += take;
            Ok(take)
        }
    }
    impl Write for FloodIo {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.written.lock().expect("lock").extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }
    impl DeadlineIo for FloodIo {
        fn set_io_timeout(&self, _timeout: Option<Duration>) -> io::Result<()> {
            Ok(())
        }
    }

    let mut flood = Vec::new();
    for i in 0u16..200 {
        write_server_ws_frame(&mut flood, true, 0x9, false, 0, &i.to_be_bytes());
    }
    write_server_ws_frame(&mut flood, true, 0x1, false, 0, b"never-reached");
    let written = Arc::new(Mutex::new(Vec::new()));
    let io = FloodIo { incoming: flood, read_pos: 0, written: Arc::clone(&written) };
    let mut ws = WsStream::new(io, Vec::new(), 65_536, 65_536);
    let res = ws.recv_until(Some(Instant::now() + Duration::from_secs(5)), &OsRandom);
    assert_eq!(res, Err(WsError::RateLimited), "TM-10: WsStream must reject inbound Ping flood with RateLimited");
    let buf = written.lock().expect("lock").clone();
    let mut cursor = io::Cursor::new(buf);
    let mut saw_close_4429 = false;
    let mut pong_count = 0usize;
    while (cursor.position() as usize) < cursor.get_ref().len() {
        let (op, payload) = read_client_ws_frame(&mut cursor).expect("client frame");
        match op {
            0xA => pong_count += 1,
            0x8 if payload.len() >= 2 && u16::from_be_bytes([payload[0], payload[1]]) == 4429 => {
                saw_close_4429 = true;
            }
            _ => {}
        }
    }
    assert!(saw_close_4429, "TM-10: Ping flood must send Close 4429 (echoed {pong_count} pongs)");
    assert!(pong_count < 200, "TM-10: must stop answering pings well before 200, answered {pong_count}");
}
