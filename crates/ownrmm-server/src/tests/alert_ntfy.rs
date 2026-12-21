//! Hermetic real-TLS integration tests for `P2.6e` Session 4: ntfy push channel adapter
//! (`docs/spec/alerting.md`, `AL-2`, `AL-4`, `AL-22`–`AL-34`, `AL-39`; `TM-34`, `TM-37`, `TM-38`).
//!
//! All synthetic ntfy access tokens and URLs are constructed dynamically at runtime (`format!`) and routed
//! strictly to a test-controlled local TLS 1.3 receiver with zero real recipients or external network traffic.

use std::collections::{BTreeMap, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_db::credentials::{SealedPlace, SealingKeys};
use ownrmm_db::testing::run;
use ownrmm_db::{
    AlertEventWrite, AlertRouteSecretMutation, AlertTransitionWrite, Hold, TenantScope, UpdateAlertRouteInput,
};
use ownrmm_proto::alert::{
    AlertActorKind, AlertDeliveryStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{AlertDeliveryListResponse, AlertRouteInfo, TestAlertRouteResponse};
use ownrmm_proto::json::{self, Value as JsonValue};
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::pki::TestCa;
use super::world::{World, actions};
use super::{SEALING_KEYS, roomy_bounds};
use crate::delivery::run_delivery_sweep_once;
use crate::ntfy::NTFY_MESSAGE_MAX_BYTES;
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, TcpDialer, check_allowed_ip, test_tls_config,
};
use crate::state::Bounds;

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
/// Fixed wall time inside test certificate validity (`2020..2035`) and strictly before PostgreSQL `now()`.
const VALID_WALL_MS: u64 = 1_700_000_000_000;

/// Closed allowlist of HTTP request header names that OwnRMM's ntfy adapter may ever emit (`AL-39.3`).
const ALLOWED_NTFY_HEADERS: &[&str] = &[
    "host",
    "user-agent",
    "connection",
    "content-length",
    "content-type",
    "x-title",
    "x-priority",
    "x-tags",
    "authorization",
];

#[derive(Debug)]
struct ScriptedResolver {
    ips: Mutex<Vec<IpAddr>>,
}

impl ScriptedResolver {
    fn constant(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { ips: Mutex::new(ips) })
    }

    fn set_ips(&self, ips: Vec<IpAddr>) {
        *self.ips.lock().expect("lock") = ips;
    }
}

impl DnsResolver for ScriptedResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        let ips = self.ips.lock().expect("lock").clone();
        Box::pin(async move { Ok(ips) })
    }
}

#[derive(Debug)]
struct RoutedDialer {
    target: SocketAddr,
    dial_count: AtomicUsize,
}

impl RoutedDialer {
    fn to(target: SocketAddr) -> Arc<Self> {
        Arc::new(Self { target, dial_count: AtomicUsize::new(0) })
    }

    fn dials(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl TcpDialer for RoutedDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        assert!(check_allowed_ip(addr.ip()).is_ok(), "TM-38 VIOLATION: dialer called on disallowed IP {addr}");
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let target = self.target;
        Box::pin(async move { TcpStream::connect(target).await })
    }
}

#[derive(Debug, Clone)]
struct CapturedNtfyRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedNtfyRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn body_text(&self) -> &str {
        std::str::from_utf8(&self.body).expect("ntfy body must be valid UTF-8 plain text")
    }

    fn assert_strict_header_allowlist(&self) {
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            assert!(
                ALLOWED_NTFY_HEADERS.contains(&lower.as_str()),
                "unexpected/forbidden ntfy HTTP header emitted: {name}: {value}"
            );
            assert!(
                value.bytes().all(|b| (0x20..=0x7E).contains(&b)),
                "header {name} contains non-printable-ASCII byte: {value:?}"
            );
        }
    }
}

#[derive(Debug, Clone)]
struct ScriptedNtfyResponse {
    status: u16,
    extra_headers: Vec<(String, String)>,
    body: String,
}

impl ScriptedNtfyResponse {
    fn ok() -> Self {
        Self { status: 200, extra_headers: Vec::new(), body: r#"{"id":"msg1","event":"message"}"#.to_owned() }
    }

    fn status_body(status: u16, body: &str) -> Self {
        Self { status, extra_headers: Vec::new(), body: body.to_owned() }
    }

    fn rate_limited(retry_after_secs: u64, body: &str) -> Self {
        Self {
            status: 429,
            extra_headers: vec![("Retry-After".to_owned(), retry_after_secs.to_string())],
            body: body.to_owned(),
        }
    }

    fn redirect(status: u16, location: &str) -> Self {
        Self { status, extra_headers: vec![("Location".to_owned(), location.to_owned())], body: String::new() }
    }
}

#[derive(Debug, Default)]
struct NtfyReceiverState {
    scripted: BTreeMap<String, VecDeque<ScriptedNtfyResponse>>,
    captured: Vec<CapturedNtfyRequest>,
}

impl NtfyReceiverState {
    fn handle(&mut self, req: CapturedNtfyRequest) -> ScriptedNtfyResponse {
        let path = req.path.clone();
        self.captured.push(req);
        self.scripted.get_mut(&path).and_then(VecDeque::pop_front).unwrap_or_else(ScriptedNtfyResponse::ok)
    }
}

struct MockNtfyReceiver {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl MockNtfyReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, state: Arc<Mutex<NtfyReceiverState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local ntfy TLS receiver");
        let addr = listener.local_addr().expect("local addr");
        let (stop, mut stop_rx) = watch::channel(false);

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
                let st = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = handle_tls_http(&mut tcp, cfg, st).await;
                });
            }
        });

        Self { addr, stop }
    }
}

impl Drop for MockNtfyReceiver {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn flush_tls(tcp: &mut TcpStream, conn: &mut ServerConnection) -> io::Result<()> {
    while conn.wants_write() {
        let mut out = Vec::new();
        conn.write_tls(&mut out)?;
        if !out.is_empty() {
            tcp.write_all(&out).await?;
        }
    }
    Ok(())
}

async fn write_tls_plain(tcp: &mut TcpStream, conn: &mut ServerConnection, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    let mut off = 0;
    while off < data.len() {
        let n = conn.writer().write(&data[off..])?;
        off += n;
        flush_tls(tcp, conn).await?;
    }
    flush_tls(tcp, conn).await
}

async fn handle_tls_http(
    tcp: &mut TcpStream,
    server_cfg: Arc<ServerConfig>,
    state: Arc<Mutex<NtfyReceiverState>>,
) -> io::Result<()> {
    use std::io::Read as _;
    let mut conn = ServerConnection::new(server_cfg).map_err(io::Error::other)?;
    let mut raw = [0u8; 8192];

    while conn.is_handshaking() {
        flush_tls(tcp, &mut conn).await?;
        if conn.wants_read() {
            let n = tcp.read(&mut raw).await?;
            if n == 0 {
                return Ok(());
            }
            let mut slice = &raw[..n];
            while !slice.is_empty() {
                conn.read_tls(&mut slice)?;
                if conn.process_new_packets().is_err() {
                    let _ = flush_tls(tcp, &mut conn).await;
                    return Ok(());
                }
            }
        }
    }
    flush_tls(tcp, &mut conn).await?;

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
            header_end = Some(pos + 4);
            let head = String::from_utf8_lossy(&req_bytes[..pos]);
            for line in head.lines().skip(1) {
                if let Some((k, v)) = line.split_once(':')
                    && k.trim().eq_ignore_ascii_case("content-length")
                {
                    content_length = v.trim().parse::<usize>().ok();
                }
            }
        }
        if let Some(end) = header_end {
            let need = content_length.unwrap_or(0);
            if req_bytes.len() >= end + need {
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
            let _ = conn.process_new_packets();
        }
    }

    let end = header_end.unwrap_or(req_bytes.len());
    let head_text = String::from_utf8_lossy(&req_bytes[..end]).into_owned();
    let body = req_bytes.get(end..).unwrap_or_default().to_vec();
    let mut lines = head_text.lines();
    let req_line = lines.next().unwrap_or("");
    let mut parts = req_line.split_whitespace();
    let method = parts.next().unwrap_or("").to_owned();
    let path = parts.next().unwrap_or("/").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }

    let resp = state.lock().expect("lock").handle(CapturedNtfyRequest { method, path, headers, body });
    let reason = match resp.status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        401 => "Unauthorized",
        403 => "Forbidden",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut wire = format!("HTTP/1.1 {} {reason}\r\n", resp.status);
    for (k, v) in &resp.extra_headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    wire.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    wire.push_str("Connection: close\r\n\r\n");
    wire.push_str(&resp.body);
    write_tls_plain(tcp, &mut conn, wire.as_bytes()).await?;
    conn.send_close_notify();
    let _ = flush_tls(tcp, &mut conn).await;
    Ok(())
}

fn make_outbound_client(
    ca: &TestCa,
    wall: crate::entropy::Wall,
    resolver: Arc<dyn DnsResolver>,
    dialer: Arc<dyn TcpDialer>,
) -> Arc<OutboundClient> {
    let tls_cfg = test_tls_config(ca.root_store(), wall);
    let bounds = OutboundBounds {
        dns_timeout: Duration::from_secs(2),
        connect_timeout: Duration::from_secs(2),
        tls_handshake_timeout: Duration::from_secs(2),
        read_timeout: Duration::from_secs(2),
        total_timeout: Duration::from_secs(5),
        ..OutboundBounds::default()
    };
    Arc::new(OutboundClient::for_tests(bounds, resolver, dialer, tls_cfg))
}

/// Assembles a synthetic ntfy Bearer access token dynamically at runtime so secret scanners never flag fixtures.
fn synthetic_ntfy_token(label: &str) -> String {
    format!("{}_{label}_{}", "tk", "9".repeat(16))
}

#[test]
fn p2_6e_s4_al_39_ntfy_auth_unauth_markup_header_injection_retries_429_permanent_duplicate_and_delayed_recovery() {
    run(async {
        let bounds = Bounds {
            delivery_retry_base_backoff: Duration::from_millis(15),
            delivery_retry_max_backoff: Duration::from_millis(80),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x61u8; 32], "ownrmm-ntfy-test-ca");
        let leaf = ca.issue_server_cert(
            [0x62u8; 32],
            &["ntfy.example.com", "push.example.org"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let server_cfg = leaf.server_config_tls13();

        let token_primary = synthetic_ntfy_token("primary_alpha");
        let topic_primary = "clinic_ops_primary";
        let topic_public = "clinic_ops_public";
        let topic_403 = "clinic_ops_forbidden";
        let topic_400 = "clinic_ops_badreq";

        let path_primary = format!("/{topic_primary}");
        let path_public = format!("/prefix/{topic_public}");
        let path_403 = format!("/{topic_403}");
        let path_400 = format!("/{topic_400}");

        let receiver_state = Arc::new(Mutex::new(NtfyReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            // Authenticated primary route: 500 -> 429 Retry-After: 1 (clamped to 80 ms) -> 200 OK -> recovery 200 OK.
            st.scripted.insert(
                path_primary.clone(),
                VecDeque::from([
                    ScriptedNtfyResponse::status_body(500, "SENSITIVE_NTFY_500_BODY"),
                    ScriptedNtfyResponse::rate_limited(1, "SENSITIVE_NTFY_429_BODY"),
                    ScriptedNtfyResponse::ok(),
                    ScriptedNtfyResponse::ok(),
                ]),
            );
            // Unauthenticated subpath route on port 8443: open 200 OK + recovery 200 OK.
            st.scripted
                .insert(path_public.clone(), VecDeque::from([ScriptedNtfyResponse::ok(), ScriptedNtfyResponse::ok()]));
            // Permanent 403 Forbidden and 400 Bad Request routes.
            st.scripted.insert(
                path_403.clone(),
                VecDeque::from([ScriptedNtfyResponse::status_body(403, "SENSITIVE_NTFY_403_BODY")]),
            );
            st.scripted.insert(
                path_400.clone(),
                VecDeque::from([ScriptedNtfyResponse::status_body(400, "SENSITIVE_NTFY_400_BODY")]),
            );
        }

        let receiver = MockNtfyReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "ntfy Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // Create 4 ntfy routes via the real HTTP API (authenticated root, unauthenticated subpath:8443, 403, 400).
        let r_primary = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"ntfy Primary Auth","min_severity":"warning","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com/","topic":"{topic_primary}"}},"secret":{{"channel":"ntfy","access_token":"{token_primary}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_primary.status, 201, "{}", r_primary.text());
        let route_primary: AlertRouteInfo = serde_json::from_slice(&r_primary.body).expect("route_primary");
        assert!(route_primary.channel_supported, "ntfy must report channel_supported = true in Session 4");
        assert!(route_primary.has_secret);

        let r_public = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"ntfy Public Unauth","min_severity":"warning","enabled":true,"config":{{"channel":"ntfy","server_url":"https://push.example.org:8443/prefix/","topic":"{topic_public}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_public.status, 201, "{}", r_public.text());
        let route_public: AlertRouteInfo = serde_json::from_slice(&r_public.body).expect("route_public");
        assert!(route_public.channel_supported);
        assert!(!route_public.has_secret);

        let r_403 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"ntfy Forbidden","min_severity":"high","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"{topic_403}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_403.status, 201, "{}", r_403.text());
        let route_403: AlertRouteInfo = serde_json::from_slice(&r_403.body).expect("route_403");

        let r_400 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"ntfy BadReq","min_severity":"high","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"{topic_400}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_400.status, 201, "{}", r_400.text());
        let route_400: AlertRouteInfo = serde_json::from_slice(&r_400.body).expect("route_400");

        // Open an incident packed with HTTP header-injection attempts, mentions, markdown, URLs, and bidi/control smuggling!
        let dedup_key = format!("defender_unauthorized_exclusion:ws-04:{}", alert_dedup_hash("path"));
        let incident_id = alert_incident_id(&tenant, &dedup_key, 1);
        let ev_open = alert_event_id(&tenant, &incident_id, 1);
        let hostile_title = "Alert\r\nX-Injected: bad\r\nX-Markdown: yes\r\nX-Click: https://evil.example\r\nX-Template: yes @everyone @here <!channel> **bold** [click](https://evil.example) <\u{202E}!here>";
        let hostile_detail = json::to_canonical(&JsonValue::Object(BTreeMap::from([
            (
                "host".to_owned(),
                JsonValue::Str("ws-04\r\nX-Injected: detail www.evil.example WWW.PHISH.TEST @everyone".to_owned()),
            ),
            (
                "path".to_owned(),
                JsonValue::Str("C:\\Temp\\https:\x07//evil.example/phish\nw\u{202E}ww.evil.test".to_owned()),
            ),
            ("total_count".to_owned(), JsonValue::Int(2)),
        ])));
        let hostile_detail_str = String::from_utf8(hostile_detail).expect("utf8");
        let past_ms = VALID_WALL_MS;

        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: incident_id.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "defender_unauthorized_exclusion".to_owned(),
                    dedup_key: dedup_key.clone(),
                    severity: AlertSeverity::High,
                    title: hostile_title.to_owned(),
                    detail_json: hostile_detail_str.clone(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: ev_open.clone(),
                    alert_id: incident_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: hostile_detail_str.clone(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                }],
                past_ms,
            )
            .await
            .expect("open alert");
            tx.commit().await.expect("commit");
        }

        let (_stop_tx, stop_rx) = watch::channel(false);

        // Sweep 1: Public succeeds (`200`), Primary gets `500` (retrying), `403` and `400` fail permanently!
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.delivered, 1, "unauthenticated subpath route must succeed on attempt 1");
        assert_eq!(rep1.retried, 1, "primary 500 must retry");
        assert_eq!(rep1.permanent_failures, 2, "403 and 400 must fail permanently on attempt 1");

        // Sweep 2 (after 15..20 ms backoff): Primary gets `429 Retry-After: 1` (clamped to 80 ms).
        tokio::time::sleep(Duration::from_millis(35)).await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.retried, 1, "primary 429 must retry honoring Retry-After");
        assert_eq!(rep2.delivered, 0);

        // Confirm `Retry-After` pushed attempt 3 past the 15 ms base backoff.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let rep_early = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_early.attempts_claimed, 0, "429 Retry-After must delay retry past base backoff");

        // Sweep 3 (after 80 ms clamp expires): Primary gets `200 OK` -> DELIVERED!
        tokio::time::sleep(Duration::from_millis(75)).await;
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.delivered, 1, "primary retry attempt 3 must succeed on 200 OK");

        // Disable the two permanently-failing routes via PATCH so delayed recovery targets Primary + Public.
        for dead_id in [&route_403.id, &route_400.id] {
            let p =
                world.call("PATCH", &format!("{base}/{dead_id}"), Some(&cookie), Some(r#"{"enabled":false}"#)).await;
            assert_eq!(p.status, 200);
        }

        // Delayed recovery: advance wall clock 10 minutes, resolve incident, deliver recovery to both healthy routes!
        world.wall().advance_ms(600_000);
        let recover_ms = past_ms + 600_000;
        let ev_recover = alert_event_id(&tenant, &incident_id, 2);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: incident_id.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(recover_ms),
                    clear_notify: false,
                    delivery_watermark_seq: 1,
                },
                &[AlertEventWrite {
                    id: ev_recover.clone(),
                    alert_id: incident_id.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"total_count":0}"#.to_owned(),
                    occurred_ms: recover_ms,
                    notify_eligible: true,
                }],
                recover_ms,
            )
            .await
            .expect("resolve alert");
            tx.commit().await.expect("commit");
        }

        let rep4 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep4.delivered, 2, "delayed recovery must deliver to both authenticated and unauthenticated routes");

        // Inspect EVERY captured ntfy HTTP request for strict header hygiene, Bearer auth, duplicate stability, and recovery!
        {
            let st = receiver_state.lock().expect("lock");
            let primary_reqs: Vec<&CapturedNtfyRequest> =
                st.captured.iter().filter(|r| r.path == path_primary).collect();
            let public_reqs: Vec<&CapturedNtfyRequest> = st.captured.iter().filter(|r| r.path == path_public).collect();
            assert_eq!(primary_reqs.len(), 4, "3 opened attempts (500, 429, 200) + 1 recovered attempt (200)");
            assert_eq!(public_reqs.len(), 2, "1 opened attempt + 1 recovered attempt");

            // Duplicate retries (attempts 1..=3) send byte-for-byte identical plain-text bodies with stable IDs!
            assert_eq!(primary_reqs[0].body, primary_reqs[1].body, "retry 2 body must match attempt 1");
            assert_eq!(primary_reqs[0].body, primary_reqs[2].body, "retry 3 body must match attempt 1");
            assert_eq!(primary_reqs[0].body, public_reqs[0].body, "both routes must receive identical plain-text body");

            let expected_bearer = format!("Bearer {token_primary}");
            for req in &primary_reqs {
                req.assert_strict_header_allowlist();
                assert_eq!(req.method, "POST");
                assert_eq!(req.header_ci("content-type"), Some("text/plain; charset=utf-8"));
                assert_eq!(req.header_ci("user-agent"), Some("ownrmm-server/1"));
                assert_eq!(req.header_ci("authorization"), Some(expected_bearer.as_str()));
                assert!(req.header_ci("x-injected").is_none());
                assert!(req.body.len() <= NTFY_MESSAGE_MAX_BYTES);
            }
            for req in &public_reqs {
                req.assert_strict_header_allowlist();
                assert_eq!(req.method, "POST");
                assert_eq!(req.header_ci("host"), Some("push.example.org:8443"));
                assert_eq!(req.header_ci("content-type"), Some("text/plain; charset=utf-8"));
                assert!(req.header_ci("authorization").is_none(), "unauthenticated route must send zero Authorization");
                assert!(req.body.len() <= NTFY_MESSAGE_MAX_BYTES);
            }

            // Opened event headers & sanitized plain-text body.
            assert_eq!(primary_reqs[0].header_ci("x-title"), Some("[HIGH] [OPEN] defender_unauthorized_exclusion"));
            assert_eq!(primary_reqs[0].header_ci("x-priority"), Some("4"));
            assert_eq!(primary_reqs[0].header_ci("x-tags"), Some("warning,ownrmm"));

            let open_body = primary_reqs[0].body_text();
            for forbidden in [
                "\r",
                "\x00",
                "\u{202E}",
                "@everyone",
                "@here",
                "<!channel>",
                "<!here>",
                "https://evil.example",
                "www.evil.example",
                "WWW.PHISH.TEST",
                "www.evil.test",
            ] {
                assert!(!open_body.contains(forbidden), "forbidden token {forbidden:?} leaked in body: {open_body}");
            }
            assert!(open_body.contains(&format!("Tenant: {}", tenant.as_str())));
            assert!(open_body.contains(&format!("Incident: {}", incident_id.as_str())));
            assert!(open_body.contains(&format!("Event: {}", ev_open.as_str())));
            assert!(open_body.contains("Sequence / Kind: #1 (opened)"));
            assert!(open_body.contains("State: open"));
            assert!(open_body.contains("Severity / Monitor: high / defender_unauthorized_exclusion"));
            assert!(open_body.contains("@\u{200B}everyone"));
            assert!(open_body.contains("<\u{200B}!channel>"));
            assert!(open_body.contains("https:\u{200B}//evil.example"));
            assert!(open_body.contains("www.\u{200B}evil.example"));

            // Delayed recovery event headers & plain-text body.
            assert_eq!(primary_reqs[3].header_ci("x-title"), Some("[HIGH] [RESOLVED] defender_unauthorized_exclusion"));
            assert_eq!(primary_reqs[3].header_ci("x-priority"), Some("3"));
            assert_eq!(primary_reqs[3].header_ci("x-tags"), Some("white_check_mark,ownrmm"));
            let rec_body = primary_reqs[3].body_text();
            assert!(rec_body.contains(&format!("Tenant: {}", tenant.as_str())));
            assert!(rec_body.contains(&format!("Incident: {}", incident_id.as_str())));
            assert!(rec_body.contains(&format!("Event: {}", ev_recover.as_str())));
            assert!(rec_body.contains("Sequence / Kind: #2 (recovered)"));
            assert!(rec_body.contains("State: resolved"));
            assert_eq!(public_reqs[1].body, primary_reqs[3].body);
        }

        // Verify deliveries API, route health counters, and ZERO token/topic/URL/response-body leaks!
        let del_resp = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{incident_id}/deliveries"), Some(&cookie), None)
            .await;
        assert_eq!(del_resp.status, 200, "{}", del_resp.text());
        let deliveries: AlertDeliveryListResponse = serde_json::from_slice(&del_resp.body).expect("deliveries");
        assert_eq!(deliveries.deliveries.len(), 6);
        assert_eq!(
            deliveries
                .deliveries
                .iter()
                .filter(|d| (d.alert_route_id == route_primary.id || d.alert_route_id == route_public.id)
                    && d.status == AlertDeliveryStatus::Delivered
                    && d.last_http_status == Some(200))
                .count(),
            4
        );
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_403.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(403)
            && d.last_error_code.as_deref() == Some("http_client_error")));
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_400.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(400)
            && d.last_error_code.as_deref() == Some("http_client_error")));

        let dead_403_resp = world.call("GET", &format!("{base}/{}", route_403.id), Some(&cookie), None).await;
        let dead_403_info: AlertRouteInfo = serde_json::from_slice(&dead_403_resp.body).expect("dead_403_info");
        assert_eq!(dead_403_info.last_delivery_status.as_deref(), Some("permanent_failure"));
        assert_eq!(dead_403_info.permanent_failure_count, 1);
        assert_eq!(dead_403_info.consecutive_failures, 1);
        assert_eq!(dead_403_info.last_error_code.as_deref(), Some("http_client_error"));

        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        let audit_dump = format!("{:?}", world.tenant_audit(&tenant, &admin).await);
        for forbidden in [
            token_primary.as_str(),
            topic_primary,
            topic_public,
            topic_403,
            topic_400,
            "ntfy.example.com",
            "push.example.org",
            "SENSITIVE_NTFY_500_BODY",
            "SENSITIVE_NTFY_429_BODY",
            "SENSITIVE_NTFY_403_BODY",
            "SENSITIVE_NTFY_400_BODY",
        ] {
            assert!(!del_resp.text().contains(forbidden), "deliveries API leaked {forbidden}");
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_logs.contains(forbidden), "server log leaked {forbidden}");
        }
        // Route detail exposes non-secret config (`server_url`/`topic`), never secrets or remote response bodies.
        let primary_detail_resp = world.call("GET", &format!("{base}/{}", route_primary.id), Some(&cookie), None).await;
        assert!(!primary_detail_resp.text().contains(&token_primary));
        assert!(!dead_403_resp.text().contains("SENSITIVE_NTFY_403_BODY"));

        owned.stop().await;
    });
}

#[test]
fn p2_6e_s4_al_39_ntfy_test_send_secret_rotation_clear_302_4xx_ssrf_corrupt_secrets_and_remaining_unsupported() {
    run(async {
        let bounds = Bounds {
            outbound_test_send_rate: crate::ratelimit::Rule { limit: 100, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x63u8; 32], "ownrmm-ntfy-probe-ca");
        let leaf = ca.issue_server_cert([0x64u8; 32], &["ntfy.example.com"], &[], "200101000000Z", "350101000000Z");
        let server_cfg = leaf.server_config_tls13();

        let topic = "probe_ops_topic";
        let path = format!("/{topic}");
        let tok1 = synthetic_ntfy_token("probe_one");
        let tok2 = synthetic_ntfy_token("probe_two");

        let receiver_state = Arc::new(Mutex::new(NtfyReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            st.scripted.insert(
                path.clone(),
                VecDeque::from([
                    ScriptedNtfyResponse::ok(),                                                    // 1: unauth 200
                    ScriptedNtfyResponse::ok(),                                                    // 2: tok1 200
                    ScriptedNtfyResponse::ok(),                                                    // 3: tok2 200
                    ScriptedNtfyResponse::ok(),                                                    // 4: cleared 200
                    ScriptedNtfyResponse::redirect(302, "https://127.0.0.1/secret-ntfy-redirect"), // 5: 302
                    ScriptedNtfyResponse::status_body(400, "SECRET_NTFY_400_BODY"),                // 6: 400
                    ScriptedNtfyResponse::status_body(401, "SECRET_NTFY_401_BODY"),                // 7: 401
                    ScriptedNtfyResponse::status_body(403, "SECRET_NTFY_403_BODY"),                // 8: 403
                    ScriptedNtfyResponse::status_body(404, "SECRET_NTFY_404_BODY"),                // 9: 404
                ]),
            );
        }

        let receiver = MockNtfyReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "ntfy Probe Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // 1. Create unauthenticated ntfy route -> test-send 200 OK with zero Authorization header.
        let created = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"ntfy Probe","min_severity":"warning","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"{topic}"}}}}"#
                )),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let route: AlertRouteInfo = serde_json::from_slice(&created.body).expect("route");
        assert!(route.channel_supported);
        assert!(!route.has_secret);

        let t1 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t1.status, 200, "{}", t1.text());
        let resp1: TestAlertRouteResponse = serde_json::from_slice(&t1.body).expect("resp1");
        assert_eq!(
            resp1,
            TestAlertRouteResponse { delivered: true, http_status: Some(200), error_code: None, error_summary: None }
        );
        {
            let st = receiver_state.lock().expect("lock");
            let req = st.captured.last().expect("cap 1");
            req.assert_strict_header_allowlist();
            assert_eq!(req.header_ci("content-type"), Some("text/plain; charset=utf-8"));
            assert_eq!(req.header_ci("x-title"), Some("[INFO] [TEST] OwnRMM test notification"));
            assert_eq!(req.header_ci("x-priority"), Some("3"));
            assert_eq!(req.header_ci("x-tags"), Some("information_source,ownrmm"));
            assert!(req.header_ci("authorization").is_none());
            let body = req.body_text();
            assert!(body.starts_with("Alert: OwnRMM test notification\n\n"));
            assert!(body.contains(&format!("Tenant: {}", tenant.as_str())));
            assert!(body.contains("Incident: 00000000-0000-0000-0000-000000000000"));
            assert!(body.contains("Event: 00000000-0000-0000-0000-000000000000"));
            assert!(body.contains("Sequence / Kind: #0 (test)"));
            assert!(body.contains("State: open"));
            assert!(body.contains("Severity / Monitor: info / test"));
            assert!(body.ends_with("Details:\nConnectivity test from OwnRMM."));
        }

        // 2. Add, rotate, and clear Bearer access token via PATCH -> verify Authorization header follows each state!
        for (patch_body, expected_has_secret, expected_auth) in [
            (
                format!(
                    r#"{{"secret_update":{{"action":"replace","secret":{{"channel":"ntfy","access_token":"{tok1}"}}}}}}"#
                ),
                true,
                Some(format!("Bearer {tok1}")),
            ),
            (
                format!(
                    r#"{{"secret_update":{{"action":"replace","secret":{{"channel":"ntfy","access_token":"{tok2}"}}}}}}"#
                ),
                true,
                Some(format!("Bearer {tok2}")),
            ),
            (r#"{"secret_update":{"action":"clear"}}"#.to_owned(), false, None),
        ] {
            let p = world.call("PATCH", &format!("{base}/{}", route.id), Some(&cookie), Some(&patch_body)).await;
            assert_eq!(p.status, 200, "{}", p.text());
            let updated: AlertRouteInfo = serde_json::from_slice(&p.body).expect("updated");
            assert_eq!(updated.has_secret, expected_has_secret);
            assert!(!p.text().contains(&tok1));
            assert!(!p.text().contains(&tok2));

            let t = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(t.status, 200, "{}", t.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&t.body).expect("tr");
            assert!(tr.delivered);
            assert_eq!(tr.http_status, Some(200));

            let st = receiver_state.lock().expect("lock");
            let req = st.captured.last().expect("cap");
            req.assert_strict_header_allowlist();
            assert_eq!(req.header_ci("authorization"), expected_auth.as_deref());
        }

        // 3. Redirect 302 refused fail-closed without echoing Location (`AL-26.1`).
        let t_redir = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t_redir.status, 200);
        let resp_redir: TestAlertRouteResponse = serde_json::from_slice(&t_redir.body).expect("redir");
        assert!(!resp_redir.delivered);
        assert_eq!(resp_redir.http_status, Some(302));
        assert_eq!(resp_redir.error_code.as_deref(), Some("redirect_refused"));
        assert!(!t_redir.text().contains("secret-ntfy-redirect"));

        // 4. Permanent 400/401/403/404 client errors fail cleanly without leaking remote response bodies.
        for (expected_status, secret_body) in [
            (400u16, "SECRET_NTFY_400_BODY"),
            (401u16, "SECRET_NTFY_401_BODY"),
            (403u16, "SECRET_NTFY_403_BODY"),
            (404u16, "SECRET_NTFY_404_BODY"),
        ] {
            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.http_status, Some(expected_status));
            assert_eq!(tr.error_code.as_deref(), Some("http_client_error"));
            assert!(!r.text().contains(secret_body));
        }

        // 5. DNS-rebinding SSRF (`127.0.0.1`, `169.254.169.254`, `100.64.0.1`, `::1`) -> `destination_blocked`
        //    with ZERO sockets dialed!
        let dials_before_blocks = dialer.dials();
        for blocked_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            resolver.set_ips(vec![blocked_ip]);
            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some("destination_blocked"));
            assert!(!r.text().contains(&blocked_ip.to_string()));
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "DNS-rebinding SSRF must dial ZERO sockets");

        // 6. Corrupt/empty/extra-keyed/CRLF sealed secrets & tampered stored configs fail closed with ZERO dials
        //    (never silently downgrading an authenticated ntfy route to unauthenticated)!
        resolver.set_ips(vec![PUBLIC_V4]);
        let keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
        let valid_cfg = format!(r#"{{"server_url":"https://ntfy.example.com","topic":"{topic}"}}"#);
        let tamper_cases: Vec<(String, AlertRouteSecretMutation, &str)> = vec![
            (
                valid_cfg.clone(),
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0xA1u8; 24], br#"{}"#).expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                valid_cfg.clone(),
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0xA2u8; 24], br#"{"access_token":""}"#)
                        .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                valid_cfg.clone(),
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0xA3u8; 24],
                        format!(r#"{{"access_token":"{tok1}","extra":"1"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                valid_cfg.clone(),
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0xA4u8; 24],
                        br#"{"access_token":"bad\r\nX-Injected: 1"}"#,
                    )
                    .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                valid_cfg.clone(),
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0xA5u8; 24],
                        br#"{"access_token":"has space"}"#,
                    )
                    .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                format!(r#"{{"server_url":"https://127.0.0.1","topic":"{topic}"}}"#),
                AlertRouteSecretMutation::Clear,
                "destination_blocked",
            ),
            (
                format!(r#"{{"server_url":"https://ntfy.example.com:5432","topic":"{topic}"}}"#),
                AlertRouteSecretMutation::Clear,
                "destination_blocked",
            ),
            (
                format!(r#"{{"server_url":"https://user:pass@ntfy.example.com","topic":"{topic}"}}"#),
                AlertRouteSecretMutation::Clear,
                "credentials_in_url",
            ),
            (
                format!(r#"{{"server_url":"https://ntfy.example.com/prefix\\..","topic":"{topic}"}}"#),
                AlertRouteSecretMutation::Clear,
                "invalid_route_config",
            ),
            (
                r#"{"server_url":"https://ntfy.example.com","topic":"bad/topic"}"#.to_owned(),
                AlertRouteSecretMutation::Clear,
                "invalid_route_config",
            ),
            (
                format!(r#"{{"server_url":"https://ntfy.example.com","topic":"{topic}","extra":true}}"#),
                AlertRouteSecretMutation::Clear,
                "invalid_route_config",
            ),
        ];

        for (cfg_json, mutation, expected_code) in tamper_cases {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            let locked = tx.lock_alert_route(&route.id).await.expect("lock route").expect("route");
            tx.apply_alert_route_update(&UpdateAlertRouteInput {
                route_id: locked.id,
                name: locked.name,
                min_severity: locked.min_severity,
                enabled: locked.enabled,
                config_json: cfg_json,
                secret: mutation,
                updated_ms: world.now_ms(),
            })
            .await
            .expect("apply tampered config/secret");
            tx.commit().await.expect("commit");

            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "corrupt/tampered secrets/config must dial ZERO sockets");

        // 7. Verify remaining 2 channels (`pushover`, `smtp`) remain `unsupported_channel` with zero dials!
        let unsupported_creates = [
            r#"{"name":"Pushover Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"pushover"},"secret":{"channel":"pushover","api_token":"PushoverTok123","user_key":"PushoverUser456"}}"#,
            r#"{"name":"SMTP Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"a@example.com","to_addresses":["b@example.com"]}}"#,
        ];
        for body in unsupported_creates {
            let c = world.call("POST", &base, Some(&cookie), Some(body)).await;
            assert_eq!(c.status, 201, "{}", c.text());
            let info: AlertRouteInfo = serde_json::from_slice(&c.body).expect("info");
            assert!(!info.channel_supported, "{:?} must remain unsupported", info.channel);
            let t = world.call("POST", &format!("{base}/{}/test", info.id), Some(&cookie), Some("{}")).await;
            assert_eq!(t.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&t.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some("unsupported_channel"));
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "unsupported channels must dial ZERO sockets");

        // 8. Verify zero token/URL/topic/response-body leaks across audit & logs, and 0 delivery rows.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert!(actions(&audit_entries).iter().filter(|a| **a == "alert_route.test").count() >= 26);
        let audit_dump = format!("{audit_entries:?}");
        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        for forbidden in [
            tok1.as_str(),
            tok2.as_str(),
            topic,
            "ntfy.example.com",
            "secret-ntfy-redirect",
            "SECRET_NTFY_400_BODY",
            "SECRET_NTFY_401_BODY",
            "SECRET_NTFY_403_BODY",
            "SECRET_NTFY_404_BODY",
            "127.0.0.1",
            "169.254.169.254",
        ] {
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_logs.contains(forbidden), "server log leaked {forbidden}");
        }

        // Synchronous test-sends write zero `alert_deliveries` rows -> DELETE succeeds with `204`.
        let del = world.call("DELETE", &format!("{base}/{}", route.id), Some(&cookie), None).await;
        assert_eq!(del.status, 204, "test-send must write zero alert_deliveries rows: {}", del.text());

        owned.stop().await;
    });
}
