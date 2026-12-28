//! Comprehensive tests for `P2.6d · Constrain outbound delivery` (`TM-34`, `TM-38`, `TM-56`,
//! `AL-22` to `AL-30`, `MT-135` to `MT-137`).
//!
//! Exercises **both** the synchronous test-send path (`AlertDeliveryCoordinator::test_send_*`) AND the real
//! database-backed delivery worker (`x_due_alert_delivery` -> `app.alert_deliveries` ->
//! `x_due_alert_delivery_attempts` -> `OutboundClient` -> guarded Stage 3 commit) against:
//! - Every disallowed IPv4 & IPv6 range (loopback, link-local/metadata, RFC 1918, CGNAT/Tailscale, ULA,
//!   IPv4-mapped IPv6, NAT64, 6to4, Teredo, multicast, broadcast, documentation, benchmarking, reserved)
//! - Non-canonical URL / host / port / credential / header smuggling inputs
//! - Multi-address DNS where one address is disallowed (fail-closed, zero connect attempts)
//! - Dual-stack IPv6/IPv4 interleaving
//! - DNS rebinding (answer changing between lookup #1 and lookup #2)
//! - HTTP `301`/`302`/`303`/`307`/`308` redirects (refused fail-closed with zero follow-up and zero `Location` leak)
//! - Connect timeout, read timeout, and total timeout
//! - Request payload ceiling (before DNS/connect), response `Content-Length` ceiling, chunked body & trailer
//!   ceilings, response headers ceiling, and `1xx` protocol errors
//! - TLS verification: valid TLS 1.3 & TLS 1.2 + HMAC-SHA256 signature verification, untrusted CA, wrong SAN,
//!   expired certificate (against deterministic `Wall` clock), and IP SAN with no SNI extension
//! - Zero implicit proxy use, zero ambient credentials, and zero secret/header/URL/IP leakage in diagnostics or logs
//! - Bounded durable queue (`queue_overflow` visible permanent failure), bounded atomic global + per-tenant
//!   send rate (`rate_limit_exhausted`), bounded retries + exponential backoff, permanent failure visibility on
//!   `alert_deliveries`, `alert_routes`, `alerts`, and structured logs, and `ServerMode::Candidate` isolation.

use std::collections::VecDeque;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_db::credentials::{SealedPlace, SealingKeys};
use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::testing::run;
use ownrmm_db::{AlertEventWrite, AlertTransitionWrite, Hold, NewAlertRoute, TenantScope};
use ownrmm_proto::alert::{
    AlertActorKind, AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState, alert_event_id,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::pki::TestCa;
use super::world::World;
use super::{SEALING_KEYS, config, quick_bounds, roomy_bounds};
use crate::delivery::{
    ALL_OUTBOUND_ERROR_KINDS, DeliveryRateLimiter, TestSendOutcome, is_valid_error_code_syntax,
    run_delivery_sweep_once, sign_webhook_payload,
};
use crate::entropy::{Clock, Wall};
use crate::log::Log;
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, OutboundErrorKind, OutboundHeader, OutboundHttpRequest,
    OutboundMethod, TcpDialer, check_allowed_ip, parse_https_url, test_tls_config, validate_and_interleave_ips,
};
use crate::ratelimit::Rule;
use crate::serve::start_candidate;
use crate::state::Bounds;

/// Public IPv4 address used as a synthetic allowed target (RFC 2606 / IANA example.com public block).
const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const PUBLIC_V6: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x2800, 0x0220, 0x0001, 0x0248, 0x1893, 0x25c8, 0x1946));
const PUBLIC_V6_B: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2606, 0x4700, 0x4700, 0, 0, 0, 0, 0x1111));
const PUBLIC_V6_C: IpAddr = IpAddr::V6(Ipv6Addr::new(0x2001, 0x4860, 0x4860, 0, 0, 0, 0, 0x8888));

/// Fixed wall time inside test certificate validity (`2027-01-15T08:00:00Z`).
const VALID_WALL_MS: u64 = 1_800_000_000_000;
/// Wall time after leaf cert expiry (`2036-01-01T00:00:00Z`).
const EXPIRED_WALL_MS: u64 = 2_082_758_400_000;

/// Deterministic stub DNS resolver returning a scripted sequence of answers (reusing the last once drained).
#[derive(Debug)]
struct ScriptedResolver {
    calls: AtomicUsize,
    answers: Mutex<VecDeque<Result<Vec<IpAddr>, io::ErrorKind>>>,
    last: Mutex<Result<Vec<IpAddr>, io::ErrorKind>>,
}

impl ScriptedResolver {
    fn constant(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { calls: AtomicUsize::new(0), answers: Mutex::new(VecDeque::new()), last: Mutex::new(Ok(ips)) })
    }

    fn sequence(seq: Vec<Result<Vec<IpAddr>, io::ErrorKind>>) -> Arc<Self> {
        let q: VecDeque<_> = seq.into_iter().collect();
        let fallback = q.back().cloned().unwrap_or(Err(io::ErrorKind::NotFound));
        Arc::new(Self { calls: AtomicUsize::new(0), answers: Mutex::new(q), last: Mutex::new(fallback) })
    }

    fn call_count(&self) -> usize {
        self.calls.load(Ordering::SeqCst)
    }
}

impl DnsResolver for ScriptedResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        let ans = {
            let mut q = self.answers.lock().expect("lock");
            if let Some(next) = q.pop_front() { next } else { self.last.lock().expect("lock").clone() }
        };
        Box::pin(async move { ans.map_err(|kind| io::Error::new(kind, "stub dns error")) })
    }
}

/// Dialer that records every [`SocketAddr`] requested, asserts production `check_allowed_ip` passed, and
/// optionally routes the connection to a local test TLS receiver (or stalls / fails specific addresses).
#[derive(Debug)]
struct SpyRoutedDialer {
    recorded: Mutex<Vec<SocketAddr>>,
    target: Option<SocketAddr>,
    stall: Option<Duration>,
    fail_ipv6: bool,
}

impl SpyRoutedDialer {
    fn spy_only() -> Arc<Self> {
        Arc::new(Self { recorded: Mutex::new(Vec::new()), target: None, stall: None, fail_ipv6: false })
    }

    fn routed_to(target: SocketAddr) -> Arc<Self> {
        Arc::new(Self { recorded: Mutex::new(Vec::new()), target: Some(target), stall: None, fail_ipv6: false })
    }

    fn stalling(delay: Duration) -> Arc<Self> {
        Arc::new(Self { recorded: Mutex::new(Vec::new()), target: None, stall: Some(delay), fail_ipv6: false })
    }

    fn routed_ipv4_only(target: SocketAddr) -> Arc<Self> {
        Arc::new(Self { recorded: Mutex::new(Vec::new()), target: Some(target), stall: None, fail_ipv6: true })
    }

    fn recorded(&self) -> Vec<SocketAddr> {
        self.recorded.lock().expect("lock").clone()
    }
}

impl TcpDialer for SpyRoutedDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        // Production invariant: OutboundClient MUST NEVER invoke TcpDialer::connect on any disallowed IP.
        assert!(check_allowed_ip(addr.ip()).is_ok(), "TM-38 VIOLATION: dialer called on disallowed IP {addr}");
        self.recorded.lock().expect("lock").push(addr);
        let target = self.target;
        let stall = self.stall;
        let fail_ipv6 = self.fail_ipv6;
        Box::pin(async move {
            if let Some(delay) = stall {
                tokio::time::sleep(delay).await;
                return Err(io::Error::new(io::ErrorKind::TimedOut, "stalled dialer"));
            }
            if fail_ipv6 && addr.is_ipv6() {
                return Err(io::Error::new(io::ErrorKind::NetworkUnreachable, "no ipv6 egress"));
            }
            match target {
                Some(local) => TcpStream::connect(local).await,
                None => Err(io::Error::new(io::ErrorKind::ConnectionRefused, "spy dialer has no target")),
            }
        })
    }
}

/// Captured request observed by our hermetic local HTTPS test receiver.
#[derive(Debug, Clone)]
struct CapturedWebhook {
    raw_head: String,
    body: Vec<u8>,
    sni: Option<String>,
}

/// Action performed by our local TLS receiver for one incoming connection.
#[derive(Clone)]
enum ReceiverBehavior {
    Respond { raw_response: Vec<u8> },
    StallBeforeResponse { delay: Duration },
    RespondSlowBody { head: Vec<u8>, delay: Duration, tail: Vec<u8> },
}

/// Hermetic local TLS HTTP/1.1 receiver using `rustls::ServerConnection` over `tokio::net::TcpListener`.
struct MockTlsReceiver {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedWebhook>>>,
    stop: watch::Sender<bool>,
}

impl MockTlsReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, behaviors: Vec<ReceiverBehavior>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local TLS receiver");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = Arc::clone(&captured);
        let (stop, mut stop_rx) = watch::channel(false);
        let queue = Arc::new(Mutex::new(VecDeque::from(behaviors)));

        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut tcp, _)) = accepted else {
                    break;
                };
                let cfg = Arc::clone(&server_cfg);
                let cap = Arc::clone(&captured_bg);
                let behavior = {
                    let mut q = queue.lock().expect("lock");
                    if q.len() > 1 {
                        q.pop_front().expect("non-empty")
                    } else {
                        q.front().cloned().unwrap_or(ReceiverBehavior::Respond {
                            raw_response: b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec(),
                        })
                    }
                };
                tokio::spawn(async move {
                    let _ = handle_mock_tls_conn(&mut tcp, cfg, behavior, cap).await;
                });
            }
        });

        Self { addr, captured, stop }
    }

    fn captured(&self) -> Vec<CapturedWebhook> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockTlsReceiver {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn flush_server_tls(tcp: &mut TcpStream, conn: &mut ServerConnection) -> io::Result<()> {
    while conn.wants_write() {
        let mut out = Vec::new();
        conn.write_tls(&mut out)?;
        if !out.is_empty() {
            tcp.write_all(&out).await?;
        }
    }
    Ok(())
}

async fn write_server_plaintext(tcp: &mut TcpStream, conn: &mut ServerConnection, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut off = 0;
    while off < data.len() {
        let n = conn.writer().write(&data[off..])?;
        off += n;
        flush_server_tls(tcp, conn).await?;
    }
    flush_server_tls(tcp, conn).await
}

async fn handle_mock_tls_conn(
    tcp: &mut TcpStream,
    server_cfg: Arc<ServerConfig>,
    behavior: ReceiverBehavior,
    captured: Arc<Mutex<Vec<CapturedWebhook>>>,
) -> io::Result<()> {
    use std::io::Read as _;
    let mut conn = ServerConnection::new(server_cfg).map_err(io::Error::other)?;
    let mut raw = [0u8; 8192];

    // Complete TLS handshake.
    while conn.is_handshaking() {
        flush_server_tls(tcp, &mut conn).await?;
        if conn.wants_read() {
            let n = tcp.read(&mut raw).await?;
            if n == 0 {
                return Ok(());
            }
            let mut slice = &raw[..n];
            while !slice.is_empty() {
                conn.read_tls(&mut slice)?;
                if conn.process_new_packets().is_err() {
                    let _ = flush_server_tls(tcp, &mut conn).await;
                    return Ok(());
                }
            }
        }
    }
    flush_server_tls(tcp, &mut conn).await?;
    let sni = conn.server_name().map(str::to_owned);

    // Read HTTP request head + Content-Length body.
    let mut req_bytes = Vec::new();
    let mut content_length: Option<usize> = None;
    let mut header_end: Option<usize> = None;
    loop {
        let mut plain = [0u8; 4096];
        loop {
            match conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => req_bytes.extend_from_slice(&plain[..n]),
                _ => break,
            }
        }
        if header_end.is_none()
            && let Some(pos) = req_bytes.windows(4).position(|w| w == b"\r\n\r\n")
        {
            let end = pos + 4;
            header_end = Some(end);
            let head_str = String::from_utf8_lossy(&req_bytes[..end]);
            for line in head_str.lines() {
                if let Some((k, v)) = line.split_once(':')
                    && k.eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse().ok();
                }
            }
        }
        if let Some(end) = header_end {
            let want = content_length.unwrap_or(0);
            if req_bytes.len() >= end + want {
                let raw_head = String::from_utf8_lossy(&req_bytes[..end]).into_owned();
                let body = req_bytes[end..end + want].to_vec();
                captured.lock().expect("lock").push(CapturedWebhook { raw_head, body, sni });
                break;
            }
        }
        let n = tcp.read(&mut raw).await?;
        if n == 0 {
            break;
        }
        let mut slice = &raw[..n];
        while !slice.is_empty() {
            conn.read_tls(&mut slice)?;
            let _ = conn.process_new_packets().map_err(io::Error::other)?;
        }
    }

    match behavior {
        ReceiverBehavior::Respond { raw_response } => {
            let _ = write_server_plaintext(tcp, &mut conn, &raw_response).await;
            conn.send_close_notify();
            let _ = flush_server_tls(tcp, &mut conn).await;
        }
        ReceiverBehavior::StallBeforeResponse { delay } => {
            tokio::time::sleep(delay).await;
        }
        ReceiverBehavior::RespondSlowBody { head, delay, tail } => {
            let _ = write_server_plaintext(tcp, &mut conn, &head).await;
            tokio::time::sleep(delay).await;
            let _ = write_server_plaintext(tcp, &mut conn, &tail).await;
            conn.send_close_notify();
            let _ = flush_server_tls(tcp, &mut conn).await;
        }
    }
    Ok(())
}

fn make_test_wall(ms: u64) -> Wall {
    let wall = Wall::default();
    wall.stop();
    let now = wall.now_ms();
    if ms > now {
        wall.advance_ms(ms - now);
    } else if now > ms {
        // Wall starts at current real time (~2026); advance_ms only moves forward; test certs cover 2020..2035.
        let _ = now;
    }
    wall
}

async fn seed_tenant_without_wall_shift(world: &World, admin_id: &Id, tenant_id: Id, name: &str) -> Id {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: tenant_id.clone() }).expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("begin");
    tx.create_tenant(name, false, admin_id, world.now_ms()).await.expect("create tenant");
    tx.commit().await.expect("commit tenant");
    tenant_id
}

/// Helper: seeds a tenant, webhook route (with optional sealed signing secret), and due alert inside `World`.
#[expect(clippy::too_many_arguments, reason = "test fixture helper")]
async fn seed_route_and_due_alert(
    world: &World,
    tenant_id: &Id,
    route_id: &Id,
    route_name: &str,
    url: &str,
    signing_secret: Option<&str>,
    alert_id: &Id,
    severity: AlertSeverity,
) {
    let keys = SealingKeys::parse(SEALING_KEYS).expect("sealing keys");
    let secret_sealed = signing_secret.map(|secret| {
        let json_secret = format!(r#"{{"signing_secret":"{secret}"}}"#);
        keys.seal(SealedPlace::AlertRouteSecret, route_id, [0x42; 24], json_secret.as_bytes()).expect("seal secret")
    });
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: tenant_id.clone() }).expect("scope");
    let past_ms = 1_700_000_000_000u64;
    let mut tx = scope.begin(&world.db).await.expect("begin");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    let event_id = alert_event_id(tenant_id, alert_id, 1);
    tx.apply_alert_transition(
        &AlertTransitionWrite::Open {
            alert_id: alert_id.clone(),
            device_id: None,
            site_id: None,
            kind: "defender_unauthorized_exclusion".to_owned(),
            dedup_key: format!("test:{alert_id}"),
            severity,
            title: "Unauthorized exclusion detected".to_owned(),
            detail_json: r#"{"count":1,"path":"C:\\temp\\evil"}"#.to_owned(),
            flapping: false,
            flapping_since_ms: None,
            notify_due_at_ms: Some(past_ms),
        },
        &[AlertEventWrite {
            id: event_id,
            alert_id: alert_id.clone(),
            seq: 1,
            event_kind: AlertEventKind::Opened,
            state_after: AlertState::Open,
            severity,
            flapping: false,
            suppressed: false,
            actor_kind: AlertActorKind::System,
            actor_id: None,
            detail_json: r#"{"count":1,"path":"C:\\temp\\evil"}"#.to_owned(),
            occurred_ms: past_ms,
            notify_eligible: true,
            notify_after_ms: None,
        }],
        past_ms,
    )
    .await
    .expect("open alert");

    tx.create_alert_route(&NewAlertRoute {
        id: route_id.clone(),
        name: route_name.to_owned(),
        channel: AlertChannel::Webhook,
        min_severity: AlertSeverity::Info,
        enabled: true,
        config_json: format!(r#"{{"url":"{url}"}}"#),
        secret_sealed,
        updated_ms: past_ms,
    })
    .await
    .expect("create route");
    tx.commit().await.expect("commit seed");
}

// =========================================================================================================
// 1. Pure TM-38 / AL-23 / AL-24 / AL-25 / AL-28 destination, IP, URL, and error-vocabulary tests
// =========================================================================================================

#[test]
fn q_111_al_23_default_https_ports_allow_only_443() {
    let ports = Bounds::default().outbound.https_ports;
    assert_eq!(ports, &[443]);
    assert_eq!(
        parse_https_url("https://hooks.example.test:8443/", ports).unwrap_err().kind,
        OutboundErrorKind::DestinationBlocked
    );
}

#[test]
fn q_111_al_25_al_27_default_dns_timeout_is_three_seconds() {
    assert_eq!(Bounds::default().outbound.dns_timeout, Duration::from_secs(3));
}

#[test]
fn q_111_al_23_standard_https_and_explicit_custom_port_still_parse() {
    let ports = Bounds::default().outbound.https_ports;
    for url in ["https://hooks.example.test/", "https://hooks.example.test:443/"] {
        assert_eq!(parse_https_url(url, ports).expect("standard HTTPS").port, 443);
    }
    let custom = parse_https_url("https://hooks.example.test:8443/", &[8443]).expect("explicitly allowed");
    assert_eq!(custom.port, 8443);
}

#[test]
fn tm_38_al_23_al_24_destination_url_ip_ranges_and_error_vocabulary() {
    // Every OutboundErrorKind code obeys DB regex (`^[a-z][a-z0-9_]{0,63}$`) and short non-empty summary (`AL-28`).
    for kind in ALL_OUTBOUND_ERROR_KINDS {
        assert!(is_valid_error_code_syntax(kind.code()), "bad error code: {}", kind.code());
        assert!(!kind.summary().is_empty() && kind.summary().len() <= 256);
    }

    // Disallowed IPv4 ranges (`AL-24.1`, `TM-38`).
    for ip in [
        "0.0.0.0",
        "0.255.255.255",
        "10.0.0.1",
        "10.255.255.254",
        "100.64.0.1",
        "100.100.100.100",
        "100.127.255.254",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.0.1",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.0.1",
        "192.168.255.254",
        "198.18.0.1",
        "198.19.255.254",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "239.255.255.255",
        "240.0.0.1",
        "255.255.255.255",
    ] {
        let parsed: IpAddr = ip.parse().expect("valid ip");
        assert_eq!(
            check_allowed_ip(parsed).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked,
            "IPv4 {ip} MUST be blocked"
        );
    }

    // Allowed public IPv4 boundaries.
    for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "100.63.255.255", "100.128.0.0", "172.15.255.255", "172.32.0.1"] {
        let parsed: IpAddr = ip.parse().expect("valid ip");
        assert!(check_allowed_ip(parsed).is_ok(), "public IPv4 {ip} should be allowed");
    }

    // Disallowed IPv6 ranges (`AL-24.2`, `TM-38`).
    for ip in [
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "::ffff:10.0.0.1",
        "::ffff:93.184.216.34",
        "::127.0.0.1",
        "64:ff9b::127.0.0.1",
        "64:ff9b:1::10.0.0.1",
        "100::1",
        "2001::1",
        "2001:2::1",
        "2001:10::1",
        "2001:20::1",
        "2001:db8::1",
        "2002:7f00:1::1",
        "3fff::1",
        "fc00::1",
        "fd00::1",
        "fd7a:115c:a1e0::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ] {
        let parsed: IpAddr = ip.parse().expect("valid ipv6");
        assert_eq!(
            check_allowed_ip(parsed).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked,
            "IPv6 {ip} MUST be blocked"
        );
    }

    // Allowed global unicast IPv6.
    for ip in ["2606:2800:220:1:248:1893:25c8:1946", "2606:4700:4700::1111", "2001:4860:4860::8888"] {
        let parsed: IpAddr = ip.parse().expect("valid ipv6");
        assert!(check_allowed_ip(parsed).is_ok(), "public IPv6 {ip} should be allowed");
    }

    // URL parsing & smuggling refusals (`AL-23`).
    let ports = &[443u16, 8443u16];
    assert_eq!(
        parse_https_url("https://user:pass@hooks.example.test/a", ports).unwrap_err().kind,
        OutboundErrorKind::CredentialsInUrl
    );
    assert_eq!(
        parse_https_url("https://@hooks.example.test/a", ports).unwrap_err().kind,
        OutboundErrorKind::CredentialsInUrl
    );
    // `?` terminates authority before `@` so `127.0.0.1` is caught as blocked IP, not credentials bypass!
    assert_eq!(
        parse_https_url("https://127.0.0.1?@hooks.example.test", ports).unwrap_err().kind,
        OutboundErrorKind::DestinationBlocked
    );

    for bad_invalid in [
        "",
        "http://hooks.example.test/a",
        "HTTPS://hooks.example.test/a",
        "ftp://hooks.example.test/a",
        "https://hooks.example.test/a#frag",
        "https://hooks.example.test\\evil.com/a",
        "https://hooks.example.test./a",
        "https://singlelabel/a",
        "https://0177.0.0.1/a",
        "https://0x7f000001/a",
        "https://2130706433/a",
        "https://127.1/a",
        "https://127.0x1/a",
        "https://0x7f.0x1/a",
        "https://0177.0x0.0x0.0x1/a",
        "https://[fe80::1%25eth0]/a",
        "https://[2606:2800:220:1:248:1893:25c8:1946]extra/a",
        "https://hooks.example.test:0/a",
        "https://hooks.example.test:0443/a",
        "https://hooks.example.test/a\r\nX-Injected: 1",
    ] {
        assert_eq!(
            parse_https_url(bad_invalid, ports).unwrap_err().kind,
            OutboundErrorKind::InvalidDestination,
            "expected InvalidDestination for {bad_invalid:?}"
        );
    }

    for bad_blocked in [
        "https://localhost/hook",
        "https://sub.localhost/hook",
        "https://printer.local/hook",
        "https://metadata.google.internal/computeMetadata/v1/",
        "https://box.home.arpa/hook",
        "https://127.0.0.1/hook",
        "https://169.254.169.254/latest/meta-data/",
        "https://100.64.0.1/hook",
        "https://[::1]/hook",
        "https://[fd7a:115c:a1e0::1]/hook",
        "https://[::ffff:127.0.0.1]/hook",
        "https://hooks.example.test:22/hook",
        "https://hooks.example.test:4432/hook",
        "https://hooks.example.test:5432/hook",
    ] {
        assert_eq!(
            parse_https_url(bad_blocked, ports).unwrap_err().kind,
            OutboundErrorKind::DestinationBlocked,
            "expected DestinationBlocked for {bad_blocked:?}"
        );
    }

    // Valid URLs including query-without-slash normalization (`AL-23.6`).
    let ok = parse_https_url("https://Hooks.Example.Test:8443?a=1", ports).expect("valid");
    assert_eq!(ok.port, 8443);
    assert_eq!(ok.path_and_query, "/?a=1");

    // Dual-stack interleaving (`AL-25.3`).
    let interleaved =
        validate_and_interleave_ips(vec![PUBLIC_V6, PUBLIC_V6_B, PUBLIC_V6_C, PUBLIC_V4], 443, 64).expect("all public");
    assert_eq!(
        interleaved,
        vec![
            SocketAddr::new(PUBLIC_V6, 443),
            SocketAddr::new(PUBLIC_V4, 443),
            SocketAddr::new(PUBLIC_V6_B, 443),
            SocketAddr::new(PUBLIC_V6_C, 443),
        ]
    );
}

#[test]
fn q_252_al_25_checks_the_whole_dns_answer_before_deduplication() {
    let limit = Bounds::default().outbound.dns_max_addresses;
    assert_eq!(limit, 64);
    let accepted = validate_and_interleave_ips(vec![PUBLIC_V4; 64], 443, limit).expect("at the limit");
    assert_eq!(accepted, [SocketAddr::new(PUBLIC_V4, 443)]);
    assert_eq!(
        validate_and_interleave_ips(vec![PUBLIC_V4; 65], 443, limit).unwrap_err().kind,
        OutboundErrorKind::DestinationBlocked
    );
    let mut mixed = vec![PUBLIC_V4; 63];
    mixed.push(IpAddr::V6(Ipv6Addr::LOCALHOST));
    assert_eq!(validate_and_interleave_ips(mixed, 443, limit).unwrap_err().kind, OutboundErrorKind::DestinationBlocked);
}

#[derive(Debug, Default)]
struct PendingResolver(AtomicUsize);

impl DnsResolver for PendingResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        self.0.fetch_add(1, Ordering::SeqCst);
        Box::pin(std::future::pending())
    }
}

#[test]
fn q_111_al_23_al_25_al_29_al_34_stored_webhooks_use_the_same_defaults_for_test_and_delivery() {
    use ownrmm_proto::api::TestAlertRouteResponse;

    run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let coordinator = &world.state().0.delivery;
        coordinator.set_paused(true);
        let bounds = coordinator.outbound().bounds();
        assert_eq!(bounds, world.state().0.bounds.outbound);
        assert_eq!(bounds.https_ports, &[443]);
        assert_eq!(bounds.dns_timeout, Duration::from_secs(3));
        let deadline = tokio::time::Instant::now() + bounds.total_timeout;
        assert_eq!(
            crate::outbound::remaining_budget(deadline, bounds.dns_timeout, OutboundErrorKind::DnsFailed),
            Ok((Duration::from_secs(3), OutboundErrorKind::DnsFailed))
        );

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let (_stop_tx, stop_rx) = watch::channel(false);
        let ca = TestCa::generate([0x11; 32], "OwnRMM Test CA");
        let leaf = ca.issue_server_cert([0x33; 32], &["hooks.example.test"], &[], "200101000000Z", "350101000000Z");
        let tls = test_tls_config(ca.root_store(), make_test_wall(VALID_WALL_MS));
        let receiver = MockTlsReceiver::start(leaf.server_config_tls13(), vec![]).await;
        assert!(receiver.addr.ip().is_loopback());

        // One tenant per case keeps fan-out separate. Leave the retryable case last.
        for (name, port, error, status) in [
            ("Old port", 8443, Some("destination_blocked"), AlertDeliveryStatus::PermanentFailure),
            ("Standard port", 443, None, AlertDeliveryStatus::Delivered),
            ("No DNS answer", 443, Some("dns_failed"), AlertDeliveryStatus::Retrying),
        ] {
            let scripted = ScriptedResolver::constant(vec![PUBLIC_V4]);
            let pending = Arc::new(PendingResolver::default());
            let resolver: Arc<dyn DnsResolver> =
                if status == AlertDeliveryStatus::Retrying { pending.clone() } else { scripted.clone() };
            let dialer =
                if error.is_none() { SpyRoutedDialer::routed_to(receiver.addr) } else { SpyRoutedDialer::spy_only() };
            coordinator.set_outbound(Arc::new(OutboundClient::for_tests(
                bounds,
                resolver,
                dialer.clone(),
                tls.clone(),
            )));
            let before = receiver.captured().len();
            let check_io = |attempts: usize| {
                let sent = if error.is_none() { attempts } else { 0 };
                let waiting = if status == AlertDeliveryStatus::Retrying { attempts } else { 0 };
                assert_eq!(scripted.call_count(), sent);
                assert_eq!(pending.0.load(Ordering::SeqCst), waiting);
                assert_eq!(dialer.recorded(), vec![SocketAddr::new(PUBLIC_V4, 443); sent]);
                assert_eq!(receiver.captured().len(), before + sent);
            };
            let tenant = world.tenant(&cookie, name).await;
            let route = crate::entropy::new_id().expect("route");
            let alert = crate::entropy::new_id().expect("alert");
            // A stored route can predate the narrower default. Do not create it through today's validator.
            let url = format!("https://hooks.example.test:{port}/notify");
            seed_route_and_due_alert(&world, &tenant, &route, name, &url, None, &alert, AlertSeverity::High).await;
            let path = format!("/api/v1/tenants/{tenant}/alert-routes/{route}/test");
            let reply = world.call("POST", &path, Some(&cookie), Some("{}")).await;
            assert_eq!(reply.status, 200);
            let outcome: TestAlertRouteResponse = json::decode(&reply.body, 4096).expect("test result");
            assert_eq!(outcome.delivered, error.is_none());
            assert_eq!(outcome.http_status, error.is_none().then_some(200));
            assert_eq!(outcome.error_code.as_deref(), error);
            check_io(1);
            let audit = world.tenant_audit(&tenant, &admin).await;
            let mut tests = audit.iter().filter(|row| row.entry.action == "alert_route.test");
            let entry = tests.next().expect("test send audited");
            assert!(tests.next().is_none());
            assert_eq!(super::world::detail_of(entry, "error_code"), error);
            assert_eq!(entry.entry.detail.get("delivered"), Some(&JsonValue::Bool(error.is_none())));

            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            {
                let mut tx = scope.begin_read(&world.db).await.expect("read");
                assert!(tx.list_alert_deliveries(&alert, 2).await.expect("deliveries").is_empty());
                let health = tx.get_alert_route_health(&route).await.expect("health").expect("route");
                assert!(health.last_delivery_status.is_none());
                assert_eq!(health.permanent_failure_count, 0);
            }

            let report =
                tokio::time::timeout(super::client::PATIENCE, run_delivery_sweep_once(world.state(), &stop_rx))
                    .await
                    .expect("delivery sweep finished");
            assert_eq!(report.attempts_claimed, 1);
            check_io(2);
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let rows = tx.list_alert_deliveries(&alert, 2).await.expect("deliveries");
            let [row] = rows.as_slice() else { panic!("expected one delivery") };
            assert_eq!(row.status, status);
            assert_eq!(row.attempt_count, 1);
            assert_eq!(row.last_error_code.as_deref(), error);
            assert_eq!(row.last_http_status, outcome.http_status);
            assert_eq!(row.next_attempt_at_ms.is_some(), status == AlertDeliveryStatus::Retrying);
            let health = tx.get_alert_route_health(&route).await.expect("health").expect("route");
            assert_eq!(health.last_delivery_status.as_deref(), Some(status.as_str()));
            assert_eq!(health.last_error_code.as_deref(), error);
            let failures = u32::from(status == AlertDeliveryStatus::PermanentFailure);
            assert_eq!(health.permanent_failure_count, failures);
            assert_eq!(tx.alert_permanent_failure_count(&alert).await.expect("failures"), Some(failures));
        }
        world.stop().await;
    });
}

// =========================================================================================================
// 2. TM-38 comprehensive transport matrix: multi-address DNS, IPv6, DNS rebinding, redirects, timeouts,
//    payload ceilings, TLS failures, proxy/credential/secret redaction — on BOTH test-send AND real delivery!
// =========================================================================================================

#[test]
fn tm_38_test_send_and_real_delivery_enforce_dns_ipv6_rebinding_redirects_timeouts_ceilings_tls_and_redaction() {
    run(async {
        let mut bounds = roomy_bounds();
        bounds.delivery_sweep_interval = Duration::from_secs(60);
        bounds.delivery_max_attempts = 2;
        bounds.delivery_retry_base_backoff = Duration::from_millis(20);
        bounds.delivery_retry_max_backoff = Duration::from_millis(50);
        bounds.outbound = OutboundBounds {
            dns_timeout: Duration::from_millis(200),
            connect_timeout: Duration::from_millis(120),
            tls_handshake_timeout: Duration::from_millis(300),
            read_timeout: Duration::from_millis(150),
            total_timeout: Duration::from_millis(600),
            request_body_max: 2_048,
            response_headers_max: 1_024,
            response_body_max: 512,
            ..OutboundBounds::default()
        };
        bounds.outbound_test_send_rate = Rule { limit: 100, window_ms: 60_000 };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);

        let admin = world.operator("admin", true).await;
        let tenant =
            seed_tenant_without_wall_shift(world, &admin.id, Id::from_bytes([0xa1; 16]), "Clinic Outbound").await;
        let (_stop_tx, stop_rx) = watch::channel(false);

        let ca = TestCa::generate([0x11; 32], "OwnRMM Test CA");
        let untrusted_ca = TestCa::generate([0x22; 32], "Evil Untrusted CA");
        let valid_cert =
            ca.issue_server_cert([0x33; 32], &["hooks.example.test"], &[PUBLIC_V4], "200101000000Z", "350101000000Z");
        let wrong_san_cert =
            ca.issue_server_cert([0x34; 32], &["other.example.test"], &[], "200101000000Z", "350101000000Z");
        let untrusted_cert =
            untrusted_ca.issue_server_cert([0x35; 32], &["hooks.example.test"], &[], "200101000000Z", "350101000000Z");
        let expired_cert =
            ca.issue_server_cert([0x36; 32], &["hooks.example.test"], &[], "200101000000Z", "250101000000Z");

        let valid_wall = make_test_wall(VALID_WALL_MS);
        let tls_cfg = test_tls_config(ca.root_store(), valid_wall.clone());
        let clock = Clock::start();
        let coord = &world.state().0.delivery;

        // -----------------------------------------------------------------------------------------------
        // (A) Multi-address DNS where one address is disallowed (IPv4 loopback, tailnet, IPv6 ULA,
        //     IPv4-mapped metadata, > 64 addresses) — BOTH test-send AND real delivery make 0 connects.
        // -----------------------------------------------------------------------------------------------
        let multi_cases: Vec<(&str, Vec<IpAddr>)> = vec![
            ("mixed-loopback", vec![PUBLIC_V4, IpAddr::V4(Ipv4Addr::LOCALHOST)]),
            ("mixed-tailnet", vec![PUBLIC_V4, IpAddr::V4(Ipv4Addr::new(100, 64, 0, 42))]),
            ("mixed-ipv6-ula", vec![PUBLIC_V6, "fd7a:115c:a1e0::1".parse().expect("ip")]),
            ("mixed-ipv4-mapped-meta", vec![PUBLIC_V4, "::ffff:169.254.169.254".parse().expect("ip")]),
            (
                "too-many-addrs",
                (0..65u8).map(|i| IpAddr::V4(Ipv4Addr::new(93, 184, 216, i.saturating_add(1)))).collect(),
            ),
        ];

        for (idx, (label, ips)) in multi_cases.into_iter().enumerate() {
            let resolver = ScriptedResolver::constant(ips);
            let dialer = SpyRoutedDialer::spy_only();
            let client = Arc::new(OutboundClient::for_tests(
                bounds.outbound,
                Arc::clone(&resolver) as Arc<dyn DnsResolver>,
                Arc::clone(&dialer) as Arc<dyn TcpDialer>,
                Arc::clone(&tls_cfg),
            ));
            coord.set_outbound(client);

            // 1. Test-send path.
            let ts = coord
                .test_send_webhook(
                    &tenant,
                    "https://hooks.example.test/SECRET_PATH_A",
                    Some(b"SIGN_SECRET_A"),
                    &clock,
                    VALID_WALL_MS,
                )
                .await;
            assert_eq!(
                ts,
                TestSendOutcome::Failed {
                    error_code: "destination_blocked",
                    error_summary: OutboundErrorKind::DestinationBlocked.summary(),
                    http_status: None,
                },
                "test-send {label}"
            );
            assert!(dialer.recorded().is_empty(), "test-send {label} must make 0 connect attempts");

            // 2. Real delivery path through x_due_alert_delivery -> alert_deliveries -> Stage 3.
            let route_id = Id::from_bytes([0xa0 + u8::try_from(idx).expect("idx"); 16]);
            let alert_id = Id::from_bytes([0xb0 + u8::try_from(idx).expect("idx"); 16]);
            seed_route_and_due_alert(
                world,
                &tenant,
                &route_id,
                &format!("route-{label}"),
                "https://hooks.example.test/SECRET_PATH_REAL?tok=QUERY_SECRET_REAL",
                Some("SIGNING_SECRET_REAL_999"),
                &alert_id,
                AlertSeverity::High,
            )
            .await;

            let rep = run_delivery_sweep_once(world.state(), &stop_rx).await;
            assert_eq!(rep.permanent_failures, 1, "real delivery {label}: {rep:?}");
            assert!(dialer.recorded().is_empty(), "real delivery {label} must make 0 connect attempts");

            // Verify permanent failure visibility and disable route so later cases only trigger their own route.
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let deliveries = tx.list_alert_deliveries(&alert_id, 10).await.expect("list");
            assert_eq!(deliveries.len(), 1);
            assert_eq!(deliveries[0].status, AlertDeliveryStatus::PermanentFailure);
            assert_eq!(deliveries[0].last_error_code.as_deref(), Some("destination_blocked"));
            assert_eq!(tx.alert_permanent_failure_count(&alert_id).await.expect("cnt"), Some(1));
            let health = tx.get_alert_route_health(&route_id).await.expect("h").expect("route");
            assert_eq!(health.permanent_failure_count, 1);
            assert!(tx.set_alert_route_enabled(&route_id, false, VALID_WALL_MS).await.expect("disable"));
            tx.commit().await.expect("commit");
        }

        // -----------------------------------------------------------------------------------------------
        // (B) DNS rebinding (`AL-25.3`, `AL-25.5`, `TM-38`) + TLS 1.3 & TLS 1.2 + HMAC-SHA256 verification
        //     + dual-stack IPv6->IPv4 interleaving fallback.
        // -----------------------------------------------------------------------------------------------
        let ok_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok".to_vec();
        let receiver13 = MockTlsReceiver::start(
            valid_cert.server_config_tls13(),
            vec![
                ReceiverBehavior::Respond { raw_response: ok_resp.clone() },
                ReceiverBehavior::Respond { raw_response: ok_resp.clone() },
            ],
        )
        .await;

        // Lookup #1 -> [PUBLIC_V6, PUBLIC_V6_B, PUBLIC_V6_C, PUBLIC_V4] (interleaving tries PUBLIC_V6 then PUBLIC_V4).
        // Lookup #2 -> [127.0.0.1] (DNS rebinding!).
        let rebind_resolver = ScriptedResolver::sequence(vec![
            Ok(vec![PUBLIC_V6, PUBLIC_V6_B, PUBLIC_V6_C, PUBLIC_V4]),
            Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        ]);
        let rebind_dialer = SpyRoutedDialer::routed_ipv4_only(receiver13.addr);
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&rebind_resolver) as Arc<dyn DnsResolver>,
            Arc::clone(&rebind_dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));

        // Lookup #1 (test-send): resolves ONCE, connects to interleaved checked SocketAddrs (PUBLIC_V6 fail -> PUBLIC_V4 ok),
        // never re-resolves during connect even though lookup #2 would return 127.0.0.1!
        let ts1 = coord
            .test_send_webhook(
                &tenant,
                "https://hooks.example.test/v1/hook",
                Some(b"hmac-key-1"),
                &clock,
                VALID_WALL_MS,
            )
            .await;
        assert_eq!(ts1, TestSendOutcome::Delivered { http_status: Some(200) });
        assert_eq!(rebind_resolver.call_count(), 1, "must resolve exactly once per attempt");
        assert_eq!(
            rebind_dialer.recorded(),
            vec![SocketAddr::new(PUBLIC_V6, 443), SocketAddr::new(PUBLIC_V4, 443)],
            "interleaving must try IPv6 then IPv4 within 3 connect attempts"
        );
        let caps = receiver13.captured();
        assert_eq!(caps.len(), 1);
        assert_eq!(caps[0].sni.as_deref(), Some("hooks.example.test"));
        assert!(
            caps[0].raw_head.starts_with("POST /v1/hook HTTP/1.1\r\n"),
            "must send origin-form request line, never proxy URI"
        );
        let expected_sig = sign_webhook_payload(b"hmac-key-1", &caps[0].body);
        assert!(caps[0].raw_head.contains(&format!("X-OwnRMM-Signature-256: {expected_sig}\r\n")));
        assert!(caps[0].raw_head.contains("Host: hooks.example.test\r\n"));
        assert!(caps[0].raw_head.contains("Connection: close\r\n"));
        let lower_head = caps[0].raw_head.to_ascii_lowercase();
        assert!(!lower_head.contains("proxy-"), "must never emit implicit proxy headers");
        assert!(!lower_head.contains("cookie:"), "must never emit ambient Cookie headers");
        assert!(!lower_head.contains("authorization:"), "must never emit unconfigured Authorization headers");

        // Lookup #2 (real delivery after DNS rebound to 127.0.0.1): resolves fresh -> blocked with 0 new connects!
        let route_rebind = Id::from_bytes([0xc1; 16]);
        let alert_rebind = Id::from_bytes([0xd1; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_rebind,
            "route-rebind",
            "https://hooks.example.test/v1/hook",
            Some("hmac-key-real"),
            &alert_rebind,
            AlertSeverity::High,
        )
        .await;
        let connects_before = rebind_dialer.recorded().len();
        let rep = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep.permanent_failures, 1);
        assert_eq!(rebind_resolver.call_count(), 2);
        assert_eq!(rebind_dialer.recorded().len(), connects_before, "rebound DNS must make 0 connect attempts");
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            assert!(tx.set_alert_route_enabled(&route_rebind, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // TLS 1.2 + real delivery + versioned payload verification (`AL-27.1`, `AL-30.2`) + IP literal SAN (no SNI).
        let receiver12 = MockTlsReceiver::start(
            valid_cert.server_config_tls12(),
            vec![
                ReceiverBehavior::Respond { raw_response: ok_resp.clone() },
                ReceiverBehavior::Respond { raw_response: ok_resp.clone() },
            ],
        )
        .await;
        let dialer12 = SpyRoutedDialer::routed_to(receiver12.addr);
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            Arc::clone(&dialer12) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));
        let route_tls12 = Id::from_bytes([0xc2; 16]);
        let alert_tls12 = Id::from_bytes([0xd2; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_tls12,
            "route-tls12",
            "https://hooks.example.test/v1/real",
            Some("REAL_HMAC_KEY_12"),
            &alert_tls12,
            AlertSeverity::Critical,
        )
        .await;
        let rep12 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep12.delivered, 1, "TLS 1.2 real delivery must succeed");
        // Also test public IP literal destination (no SNI extension per RFC 6066, IP SAN verified!).
        let ts_ip =
            coord.test_send_webhook(&tenant, "https://93.184.216.34/ip-hook", None, &clock, VALID_WALL_MS).await;
        assert_eq!(ts_ip, TestSendOutcome::Delivered { http_status: Some(200) });
        let caps12 = receiver12.captured();
        assert_eq!(caps12.len(), 2);
        let parsed_body = json::parse(&caps12[0].body, 16 * 1024).expect("canonical webhook JSON");
        let JsonValue::Object(map) = parsed_body else { panic!("expected object") };
        assert_eq!(map.get("v"), Some(&JsonValue::Int(1)));
        assert_eq!(map.get("test"), Some(&JsonValue::Bool(false)));
        assert_eq!(map.get("tenant_id"), Some(&JsonValue::Str(tenant.as_str().to_owned())));
        assert_eq!(map.get("incident_id"), Some(&JsonValue::Str(alert_tls12.as_str().to_owned())));
        assert_eq!(map.get("state"), Some(&JsonValue::Str("open".to_owned())));
        assert_eq!(caps12[1].sni, None, "IP literal TLS must not send RFC 6066 SNI extension");
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            assert!(tx.set_alert_route_enabled(&route_tls12, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // -----------------------------------------------------------------------------------------------
        // (C) HTTP redirects (301, 302, 307, 308) with huge Content-Length and secret Location —
        //     BOTH test-send AND real delivery fail closed as `redirect_refused` with 0 follow-ups!
        // -----------------------------------------------------------------------------------------------
        let redirect_302 = b"HTTP/1.1 302 Found\r\nLocation: https://169.254.169.254/SECRET_REDIRECT_TARGET\r\nContent-Length: 99999999\r\n\r\n".to_vec();
        let redirect_307 = b"HTTP/1.1 307 Temporary Redirect\r\nLocation: https://127.0.0.1/SECRET_REDIRECT_307\r\nContent-Length: 0\r\n\r\n".to_vec();
        let redirect_301 = b"HTTP/1.1 301 Moved Permanently\r\nLocation: https://10.0.0.1/SECRET_REDIRECT_301\r\nContent-Length: 0\r\n\r\n".to_vec();
        let redirect_308 = b"HTTP/1.1 308 Permanent Redirect\r\nLocation: https://[::1]/SECRET_REDIRECT_308\r\nContent-Length: 0\r\n\r\n".to_vec();
        let redir_rx = MockTlsReceiver::start(
            valid_cert.server_config_tls13(),
            vec![
                ReceiverBehavior::Respond { raw_response: redirect_302 },
                ReceiverBehavior::Respond { raw_response: redirect_307 },
                ReceiverBehavior::Respond { raw_response: redirect_301 },
                ReceiverBehavior::Respond { raw_response: redirect_308 },
            ],
        )
        .await;
        let redir_dialer = SpyRoutedDialer::routed_to(redir_rx.addr);
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            Arc::clone(&redir_dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));
        for expected_code in [302u16, 307, 301] {
            let ts =
                coord.test_send_webhook(&tenant, "https://hooks.example.test/redir", None, &clock, VALID_WALL_MS).await;
            assert_eq!(
                ts,
                TestSendOutcome::Failed {
                    error_code: "redirect_refused",
                    error_summary: OutboundErrorKind::RedirectRefused.summary(),
                    http_status: Some(expected_code),
                }
            );
        }
        // Real delivery on 308 redirect: immediate permanent failure, 1 connect total, 0 redirect follows.
        let route_redir = Id::from_bytes([0xc3; 16]);
        let alert_redir = Id::from_bytes([0xd3; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_redir,
            "route-redir",
            "https://hooks.example.test/redir",
            None,
            &alert_redir,
            AlertSeverity::High,
        )
        .await;
        let rep_redir = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_redir.permanent_failures, 1);
        assert_eq!(redir_dialer.recorded().len(), 4, "3 test-sends + 1 real delivery; zero redirect hops");
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            let list = tx.list_alert_deliveries(&alert_redir, 5).await.expect("l");
            assert_eq!(list[0].last_error_code.as_deref(), Some("redirect_refused"));
            assert_eq!(list[0].last_http_status, Some(308));
            assert!(tx.set_alert_route_enabled(&route_redir, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // -----------------------------------------------------------------------------------------------
        // (D) TLS failures: untrusted CA, wrong SAN, expired cert — BOTH test-send AND real delivery
        //     fail immediately as permanent `tls_certificate_invalid`!
        // -----------------------------------------------------------------------------------------------
        for (idx, (label, srv_cfg, wall_ms)) in [
            ("untrusted-ca", untrusted_cert.server_config_tls13(), VALID_WALL_MS),
            ("wrong-san", wrong_san_cert.server_config_tls13(), VALID_WALL_MS),
            ("expired-cert", expired_cert.server_config_tls13(), EXPIRED_WALL_MS),
        ]
        .into_iter()
        .enumerate()
        {
            let rx = MockTlsReceiver::start(srv_cfg, vec![]).await;
            let w = make_test_wall(wall_ms);
            let cfg = test_tls_config(ca.root_store(), w);
            coord.set_outbound(Arc::new(OutboundClient::for_tests(
                bounds.outbound,
                ScriptedResolver::constant(vec![PUBLIC_V4]),
                SpyRoutedDialer::routed_to(rx.addr),
                cfg,
            )));

            let ts =
                coord.test_send_webhook(&tenant, "https://hooks.example.test/tls", None, &clock, VALID_WALL_MS).await;
            assert_eq!(
                ts,
                TestSendOutcome::Failed {
                    error_code: "tls_certificate_invalid",
                    error_summary: OutboundErrorKind::TlsCertificateInvalid.summary(),
                    http_status: None,
                },
                "test-send {label}"
            );

            let route_id = Id::from_bytes([0xc4 + u8::try_from(idx).expect("i"); 16]);
            let alert_id = Id::from_bytes([0xd4 + u8::try_from(idx).expect("i"); 16]);
            seed_route_and_due_alert(
                world,
                &tenant,
                &route_id,
                &format!("route-{label}"),
                "https://hooks.example.test/tls",
                None,
                &alert_id,
                AlertSeverity::High,
            )
            .await;
            let rep = run_delivery_sweep_once(world.state(), &stop_rx).await;
            assert_eq!(rep.permanent_failures, 1, "real delivery {label}");
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            let list = tx.list_alert_deliveries(&alert_id, 5).await.expect("l");
            assert_eq!(list[0].last_error_code.as_deref(), Some("tls_certificate_invalid"));
            assert!(tx.set_alert_route_enabled(&route_id, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // -----------------------------------------------------------------------------------------------
        // (E) Payload & framing ceilings: request > ceiling (before DNS/connect), response Content-Length,
        //     chunked body > ceiling, response headers > ceiling, forbidden caller headers (`AL-26.3`, `AL-27.3`).
        // -----------------------------------------------------------------------------------------------
        let spy_res = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let spy_dial = SpyRoutedDialer::spy_only();
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&spy_res) as Arc<dyn DnsResolver>,
            Arc::clone(&spy_dial) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));
        let big_req = OutboundHttpRequest {
            method: OutboundMethod::Post,
            url: "https://hooks.example.test/big".to_owned(),
            headers: vec![OutboundHeader::secret("Authorization", "Bearer SECRET_HDR_TOKEN_777")],
            body: vec![b'x'; bounds.outbound.request_body_max + 1],
            max_response_body_bytes: None,
        };
        assert!(!format!("{big_req:?}").contains("SECRET_HDR_TOKEN_777"), "Debug must redact secret headers");
        let ts_big = coord.test_send_http(&tenant, &big_req, &clock).await;
        assert_eq!(
            ts_big,
            TestSendOutcome::Failed {
                error_code: "request_payload_too_large",
                error_summary: OutboundErrorKind::RequestPayloadTooLarge.summary(),
                http_status: None,
            }
        );
        assert_eq!(spy_res.call_count(), 0, "oversized request must fail before DNS");
        assert!(spy_dial.recorded().is_empty(), "oversized request must fail before connect");

        // Forbidden caller header (`Host`, `Proxy-Authorization`, `Keep-Alive`, `Expect`) rejected before DNS.
        for forbidden in ["Host", "Proxy-Authorization", "Keep-Alive", "Expect"] {
            let bad_hdr_req = OutboundHttpRequest {
                method: OutboundMethod::Post,
                url: "https://hooks.example.test/hdr".to_owned(),
                headers: vec![OutboundHeader::plain(forbidden, "evil")],
                body: b"{}".to_vec(),
                max_response_body_bytes: None,
            };
            let out = coord.test_send_http(&tenant, &bad_hdr_req, &clock).await;
            assert_eq!(
                out,
                TestSendOutcome::Failed {
                    error_code: "invalid_destination",
                    error_summary: OutboundErrorKind::InvalidDestination.summary(),
                    http_status: None,
                },
                "forbidden header {forbidden}"
            );
        }

        // Oversized response Content-Length, oversized chunked body, oversized chunked trailers,
        // 101 Switching Protocols, >2 100 Continue frames, and oversized response headers.
        let big_cl_resp = b"HTTP/1.1 200 OK\r\nContent-Length: 4096\r\n\r\n".to_vec();
        let big_chunk =
            format!("HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n201\r\n{}\r\n0\r\n\r\n", "a".repeat(513))
                .into_bytes();
        let big_trailer = format!(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n2\r\nok\r\n0\r\nX-Trailer: {}\r\n\r\n",
            "t".repeat(17_000)
        )
        .into_bytes();
        let switching_101 = b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n".to_vec();
        let too_many_100 = b"HTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 100 Continue\r\n\r\nHTTP/1.1 200 OK\r\nContent-Length: 0\r\n\r\n".to_vec();
        let big_hdrs =
            format!("HTTP/1.1 200 OK\r\nX-Pad: {}\r\nContent-Length: 0\r\n\r\n", "h".repeat(1_200)).into_bytes();
        let ceil_rx = MockTlsReceiver::start(
            valid_cert.server_config_tls13(),
            vec![
                ReceiverBehavior::Respond { raw_response: big_cl_resp },
                ReceiverBehavior::Respond { raw_response: big_chunk },
                ReceiverBehavior::Respond { raw_response: big_trailer },
                ReceiverBehavior::Respond { raw_response: switching_101 },
                ReceiverBehavior::Respond { raw_response: too_many_100 },
                ReceiverBehavior::Respond { raw_response: big_hdrs.clone() },
                ReceiverBehavior::Respond { raw_response: big_hdrs },
            ],
        )
        .await;
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            SpyRoutedDialer::routed_to(ceil_rx.addr),
            Arc::clone(&tls_cfg),
        )));
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/cl", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "response_payload_too_large",
                error_summary: OutboundErrorKind::ResponsePayloadTooLarge.summary(),
                http_status: Some(200),
            }
        );
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/chunk", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "response_payload_too_large",
                error_summary: OutboundErrorKind::ResponsePayloadTooLarge.summary(),
                http_status: Some(200),
            }
        );
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/trailer", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "response_payload_too_large",
                error_summary: OutboundErrorKind::ResponsePayloadTooLarge.summary(),
                http_status: Some(200),
            }
        );
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/101", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "http_protocol_error",
                error_summary: OutboundErrorKind::HttpProtocolError.summary(),
                http_status: None,
            }
        );
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/100x3", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "http_protocol_error",
                error_summary: OutboundErrorKind::HttpProtocolError.summary(),
                http_status: None,
            }
        );
        assert_eq!(
            coord.test_send_webhook(&tenant, "https://hooks.example.test/hdrs", None, &clock, VALID_WALL_MS).await,
            TestSendOutcome::Failed {
                error_code: "response_headers_too_large",
                error_summary: OutboundErrorKind::ResponseHeadersTooLarge.summary(),
                http_status: None,
            }
        );
        // Real delivery also fails permanently on oversized response headers.
        let route_ceil = Id::from_bytes([0xc8; 16]);
        let alert_ceil = Id::from_bytes([0xd8; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_ceil,
            "route-ceil",
            "https://hooks.example.test/hdrs",
            None,
            &alert_ceil,
            AlertSeverity::High,
        )
        .await;
        let rep_ceil = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_ceil.permanent_failures, 1);
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            assert!(tx.set_alert_route_enabled(&route_ceil, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // -----------------------------------------------------------------------------------------------
        // (F) Connect timeout & read timeout (`AL-27.2`) — BOTH test-send AND real delivery.
        // -----------------------------------------------------------------------------------------------
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            SpyRoutedDialer::stalling(Duration::from_secs(2)),
            Arc::clone(&tls_cfg),
        )));
        let ts_conn_to = coord
            .test_send_webhook(&tenant, "https://hooks.example.test/stall-connect", None, &clock, VALID_WALL_MS)
            .await;
        assert_eq!(
            ts_conn_to,
            TestSendOutcome::Failed {
                error_code: "connect_timeout",
                error_summary: OutboundErrorKind::ConnectTimeout.summary(),
                http_status: None,
            }
        );

        let stall_rx = MockTlsReceiver::start(
            valid_cert.server_config_tls13(),
            vec![
                ReceiverBehavior::StallBeforeResponse { delay: Duration::from_secs(2) },
                ReceiverBehavior::RespondSlowBody {
                    head: b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\n12345".to_vec(),
                    delay: Duration::from_secs(2),
                    tail: b"67890".to_vec(),
                },
                ReceiverBehavior::StallBeforeResponse { delay: Duration::from_secs(2) },
            ],
        )
        .await;
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            SpyRoutedDialer::routed_to(stall_rx.addr),
            Arc::clone(&tls_cfg),
        )));
        let ts_read_to = coord
            .test_send_webhook(&tenant, "https://hooks.example.test/stall-read", None, &clock, VALID_WALL_MS)
            .await;
        assert_eq!(
            ts_read_to,
            TestSendOutcome::Failed {
                error_code: "read_timeout",
                error_summary: OutboundErrorKind::ReadTimeout.summary(),
                http_status: None,
            }
        );
        let ts_slow_body =
            coord.test_send_webhook(&tenant, "https://hooks.example.test/slow-body", None, &clock, VALID_WALL_MS).await;
        assert_eq!(
            ts_slow_body,
            TestSendOutcome::Failed {
                error_code: "read_timeout",
                error_summary: OutboundErrorKind::ReadTimeout.summary(),
                http_status: None,
            }
        );
        let route_to = Id::from_bytes([0xc9; 16]);
        let alert_to = Id::from_bytes([0xd9; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_to,
            "route-read-timeout",
            "https://hooks.example.test/stall-read",
            None,
            &alert_to,
            AlertSeverity::High,
        )
        .await;
        let rep_to = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_to.retried, 1, "read_timeout is transient on attempt 1 of 2");
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            assert!(tx.set_alert_route_enabled(&route_to, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }

        // Non-retryable 400 vs retryable 429 (with Retry-After) + test-send rate-limit (`AL-29.4`, `AL-29.6`).
        let status_rx = MockTlsReceiver::start(
            valid_cert.server_config_tls13(),
            vec![
                ReceiverBehavior::Respond {
                    raw_response: b"HTTP/1.1 400 Bad Request\r\nContent-Length: 3\r\n\r\nbad".to_vec(),
                },
                ReceiverBehavior::Respond {
                    raw_response: b"HTTP/1.1 429 Too Many Requests\r\nRetry-After: 5\r\nContent-Length: 4\r\n\r\nslow"
                        .to_vec(),
                },
            ],
        )
        .await;
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            SpyRoutedDialer::routed_to(status_rx.addr),
            Arc::clone(&tls_cfg),
        )));
        let route_400 = Id::from_bytes([0xca; 16]);
        let alert_400 = Id::from_bytes([0xda; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_400,
            "route-400",
            "https://hooks.example.test/400",
            None,
            &alert_400,
            AlertSeverity::High,
        )
        .await;
        let rep_400 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_400.permanent_failures, 1, "HTTP 400 must fail permanently on attempt 1 without retry");
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            assert!(tx.set_alert_route_enabled(&route_400, false, VALID_WALL_MS).await.expect("d"));
            tx.commit().await.expect("c");
        }
        let route_429 = Id::from_bytes([0xcb; 16]);
        let alert_429 = Id::from_bytes([0xdb; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_429,
            "route-429",
            "https://hooks.example.test/429",
            None,
            &alert_429,
            AlertSeverity::High,
        )
        .await;
        let rep_429 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_429.retried, 1, "HTTP 429 must be retried with Retry-After clamped to retry max");

        // -----------------------------------------------------------------------------------------------
        // (G) Secret / URL / header redaction verification across ALL captured server logs (`AL-28`, `TM-34`).
        // -----------------------------------------------------------------------------------------------
        let log_dump = world.server.log.lines().join("\n");
        for forbidden in [
            "SECRET_PATH_A",
            "SIGN_SECRET_A",
            "SECRET_PATH_REAL",
            "QUERY_SECRET_REAL",
            "SIGNING_SECRET_REAL_999",
            "SECRET_REDIRECT_TARGET",
            "SECRET_REDIRECT_308",
            "SECRET_HDR_TOKEN_777",
            "hooks.example.test",
            "93.184.216.34",
            "169.254.169.254",
        ] {
            assert!(!log_dump.contains(forbidden), "server log leaked forbidden secret/detail {forbidden:?}");
        }
        assert!(
            log_dump.contains("alert_delivery_permanent_failure"),
            "permanent failures must be logged with non-secret structured event"
        );

        owned.stop().await;
    });
}

// =========================================================================================================
// 3. Bounded queue, atomic global+tenant send rate, bounded retries + permanent failure visibility,
//    and ServerMode::Candidate isolation (`AL-29`, `TM-56`)
// =========================================================================================================

#[test]
fn tm_38_tm_56_al_29_bounded_retries_rate_limits_queue_cap_permanent_visibility_and_candidate_isolation() {
    run(async {
        // First prove atomic dual rate limiter (`AL-29.3`): rejection by one never burns a token in the other.
        let t0_ms = 1_000u64;
        let tenant_a = Id::from_bytes([0x01; 16]);
        let tenant_b = Id::from_bytes([0x02; 16]);
        let limiter =
            DeliveryRateLimiter::new(Rule { limit: 3, window_ms: 60_000 }, Rule { limit: 2, window_ms: 60_000 }, 64);
        assert!(limiter.check_and_admit(&tenant_a, t0_ms).is_ok()); // global 1/3, A 1/2
        assert!(limiter.check_and_admit(&tenant_a, t0_ms).is_ok()); // global 2/3, A 2/2
        // Tenant A is now at 2/2 -> rejected! Must NOT burn global slot #3!
        assert!(limiter.check_and_admit(&tenant_a, t0_ms).is_err());
        assert!(limiter.check_and_admit(&tenant_a, t0_ms).is_err());
        // Tenant B must STILL get global slot #3!
        assert!(limiter.check_and_admit(&tenant_b, t0_ms).is_ok()); // global 3/3, B 1/2
        // Global is now 3/3 -> B rejected!
        assert!(limiter.check_and_admit(&tenant_b, t0_ms).is_err());

        // Now exercise full DB-backed bounded retries (max_attempts = 3 -> permanent_failure on 3rd 503),
        // queue_overflow cap, rate_limit_exhausted permanent failure, and ServerMode::Candidate isolation (`TM-56`).
        let mut bounds = roomy_bounds();
        bounds.delivery_sweep_interval = Duration::from_secs(60);
        bounds.delivery_max_attempts = 3;
        bounds.delivery_retry_base_backoff = Duration::from_millis(10);
        bounds.delivery_retry_max_backoff = Duration::from_millis(20);
        // Global limit = 3/1s allows alert_1's 3 attempts; with monotonic clock stopped, alert_rl hits
        // 1s rate-limit deferrals without resetting the window until delivery_max_rate_deferrals = 2 exhausts!
        bounds.delivery_global_rate = Rule { limit: 3, window_ms: 1_000 };
        bounds.delivery_tenant_rate = Rule { limit: 10, window_ms: 60_000 };
        bounds.delivery_max_rate_deferrals = 2;
        bounds.delivery_queue_per_tenant = 1;
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        let _ = world.state().0.clock.stop();

        let admin = world.operator("admin", true).await;
        let tenant = seed_tenant_without_wall_shift(world, &admin.id, Id::from_bytes([0xa2; 16]), "Clinic Retry").await;
        let tenant_rl =
            seed_tenant_without_wall_shift(world, &admin.id, Id::from_bytes([0xa3; 16]), "Clinic Rate Limit").await;
        let (_stop_tx, stop_rx) = watch::channel(false);

        let ca = TestCa::generate([0x51; 32], "Retry Test CA");
        let cert = ca.issue_server_cert([0x52; 32], &["hooks.example.test"], &[], "200101000000Z", "350101000000Z");
        let resp_503 = b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 4\r\n\r\nbusy".to_vec();
        let rx_503 = MockTlsReceiver::start(
            cert.server_config_tls13(),
            vec![ReceiverBehavior::Respond { raw_response: resp_503 }],
        )
        .await;
        let tls_cfg = test_tls_config(ca.root_store(), make_test_wall(VALID_WALL_MS));
        world.state().0.delivery.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            SpyRoutedDialer::routed_to(rx_503.addr),
            tls_cfg,
        )));

        let route_id = Id::from_bytes([0xe1; 16]);
        let alert_1 = Id::from_bytes([0xf1; 16]);
        let alert_2 = Id::from_bytes([0xf2; 16]);
        seed_route_and_due_alert(
            world,
            &tenant,
            &route_id,
            "route-retry",
            "https://hooks.example.test/503",
            None,
            &alert_1,
            AlertSeverity::High,
        )
        .await;

        // Pass 1: fans out alert_1 (queued=1), attempts #1 -> 503 -> retrying (attempt_count = 1).
        let r1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!((r1.deliveries_queued, r1.retried, r1.permanent_failures), (1, 1, 0));

        // While alert_1 occupies the single queue slot (`delivery_queue_per_tenant = 1`), seed alert_2:
        // Stage 1 must record `queue_overflow` permanent failure immediately!
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            let ev2 = alert_event_id(&tenant, &alert_2, 1);
            let past_ms = 1_700_000_000_000u64;
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_2.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("overflow:{alert_2}"),
                    severity: AlertSeverity::Critical,
                    title: "Disk critical".to_owned(),
                    detail_json: r#"{}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: ev2,
                    alert_id: alert_2.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{}"#.to_owned(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                past_ms,
            )
            .await
            .expect("open alert 2");
            tx.commit().await.expect("c");
        }

        // Wait past 20 ms retry backoff and run pass 2 -> alert_2 hits queue_overflow, alert_1 retries attempt #2.
        tokio::time::sleep(Duration::from_millis(35)).await;
        let r2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(r2.queue_overflows, 1, "alert_2 must record visible queue_overflow");
        assert_eq!(r2.retried, 1, "alert_1 attempt #2 -> retrying");

        // Wait past 20 ms retry backoff and run pass 3 -> alert_1 attempt #3 exhausts max_attempts = 3 -> permanent_failure!
        tokio::time::sleep(Duration::from_millis(35)).await;
        let r3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(r3.permanent_failures, 1, "alert_1 attempt #3 must become permanent_failure");

        // Verify permanent failure visibility on deliveries, route health, and alerts.
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin_read(&world.db).await.expect("r");
            let d1 = tx.list_alert_deliveries(&alert_1, 5).await.expect("d1");
            assert_eq!(d1[0].status, AlertDeliveryStatus::PermanentFailure);
            assert_eq!(d1[0].attempt_count, 3);
            assert_eq!(d1[0].last_http_status, Some(503));
            assert_eq!(d1[0].last_error_code.as_deref(), Some("http_server_error"));
            assert_eq!(tx.alert_permanent_failure_count(&alert_1).await.expect("c1"), Some(1));
            assert_eq!(tx.alert_permanent_failure_count(&alert_2).await.expect("c2"), Some(1));
            let health = tx.get_alert_route_health(&route_id).await.expect("h").expect("route");
            assert_eq!(health.permanent_failure_count, 2, "1 queue_overflow + 1 retry-exhausted");
            assert_eq!(health.last_delivery_status.as_deref(), Some("permanent_failure"));
            tx.commit().await.expect("c");
        }

        // Global rate limit (3/1s) is now exhausted at the stopped monotonic clock! Seed an alert on tenant_rl:
        // - Pass 4 defers it (`rate_limit_deferrals = 1`, `attempt_count = 0`, `next_attempt_at = now() + 1s`).
        // - Wait 1.05s real wall time while monotonic clock stays stopped -> Pass 5 hits deferral #2 ->
        //   exhausts `delivery_max_rate_deferrals = 2` -> `permanent_failure` (`rate_limit_exhausted`)!
        let route_rl = Id::from_bytes([0xe9; 16]);
        let alert_rl = Id::from_bytes([0xf9; 16]);
        seed_route_and_due_alert(
            world,
            &tenant_rl,
            &route_rl,
            "route-rl",
            "https://hooks.example.test/503",
            None,
            &alert_rl,
            AlertSeverity::High,
        )
        .await;
        let r4 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!((r4.deliveries_queued, r4.rate_deferred, r4.permanent_failures), (1, 1, 0));
        {
            let scope =
                TenantScope::for_claimed(&Claimed { tenant: tenant_rl.clone(), id: tenant_rl.clone() }).expect("s");
            let mut tx = scope.begin_read(&world.db).await.expect("r");
            let drl = tx.list_alert_deliveries(&alert_rl, 5).await.expect("drl");
            assert_eq!(drl[0].status, AlertDeliveryStatus::Retrying);
            assert_eq!(drl[0].attempt_count, 0, "rate-limit deferral must not consume attempt_count");
            assert_eq!(drl[0].rate_limit_deferrals, 1);
            tx.commit().await.expect("c");
        }
        tokio::time::sleep(Duration::from_millis(1_050)).await;
        let r5 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(r5.permanent_failures, 1, "2nd deferral must exhaust budget into rate_limit_exhausted");
        {
            let scope =
                TenantScope::for_claimed(&Claimed { tenant: tenant_rl.clone(), id: tenant_rl.clone() }).expect("s");
            let mut tx = scope.begin_read(&world.db).await.expect("r");
            let drl = tx.list_alert_deliveries(&alert_rl, 5).await.expect("drl");
            assert_eq!(drl[0].status, AlertDeliveryStatus::PermanentFailure);
            assert_eq!(drl[0].attempt_count, 0);
            assert_eq!(drl[0].rate_limit_deferrals, 2);
            assert_eq!(drl[0].last_error_code.as_deref(), Some("rate_limit_exhausted"));
            assert_eq!(tx.alert_permanent_failure_count(&alert_rl).await.expect("crl"), Some(1));
            let hrl = tx.get_alert_route_health(&route_rl).await.expect("hrl").expect("route");
            assert_eq!(hrl.permanent_failure_count, 1);
            tx.commit().await.expect("c");
        }

        // Candidate-mode isolation (`TM-56`, `AL-29.1`): seed a due alert, start a Candidate instance with
        // 20 ms sweep interval, wait 120 ms, and prove candidate NEVER claims `x_due_alert_delivery` or sends!
        let alert_cand = Id::from_bytes([0xf3; 16]);
        {
            let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("s");
            let mut tx = scope.begin(&world.db).await.expect("b");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("l"), Some(false));
            let ev = alert_event_id(&tenant, &alert_cand, 1);
            let past_ms = 1_700_000_000_000u64;
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_cand.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("cand:{alert_cand}"),
                    severity: AlertSeverity::High,
                    title: "Candidate check".to_owned(),
                    detail_json: r#"{}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: ev,
                    alert_id: alert_cand.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{}"#.to_owned(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                past_ms,
            )
            .await
            .expect("open cand alert");
            tx.commit().await.expect("c");
        }
        let cand_bounds = Bounds { delivery_sweep_interval: Duration::from_millis(20), ..quick_bounds() };
        let cand_cfg = config(&world.database.web_url(), 1);
        let (cand_log, _cand_buf) = Log::captured();
        let cand = start_candidate(&cand_cfg, cand_bounds, cand_log).await.expect("start candidate");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(cand.state.0.delivery.sweeps_completed(), 0, "candidate mode must never run delivery sweeps");
        let due_after_cand = cross_tenant::due_alert_delivery(&world.db, 50).await.expect("due");
        assert!(
            due_after_cand.iter().any(|c| c.id == alert_cand),
            "candidate mode must leave alert_cand untouched and unleased"
        );
        cand.stop().await;

        owned.stop().await;
    });
}
