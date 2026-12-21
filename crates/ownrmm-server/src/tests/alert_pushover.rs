//! Hermetic real-TLS integration tests for `P2.6e` Session 5: Pushover push channel adapter
//! (`docs/spec/alerting.md`, `AL-2`, `AL-4`, `AL-22`–`AL-34`, `AL-40`; `TM-34`, `TM-37`, `TM-38`).
//!
//! All synthetic Pushover `api_token` and `user_key` values are constructed dynamically at runtime (`format!`)
//! and routed strictly to a test-controlled local TLS 1.3 receiver with zero real recipients or external traffic.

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
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, TcpDialer, check_allowed_ip, test_tls_config,
};
use crate::pushover::{PUSHOVER_MESSAGE_MAX_CHARS, PUSHOVER_TITLE_MAX_CHARS};
use crate::state::Bounds;

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
/// Fixed wall time inside test certificate validity (`2020..2035`) and strictly before PostgreSQL `now()`.
const VALID_WALL_MS: u64 = 1_700_000_000_000;

/// Closed allowlist of HTTP request headers that OwnRMM's Pushover adapter may emit (`AL-40.3`).
const ALLOWED_PUSHOVER_HEADERS: &[&str] = &["host", "user-agent", "connection", "content-length", "content-type"];

/// Pushover parameters that OwnRMM must never emit (`AL-40.3`).
const FORBIDDEN_PUSHOVER_PARAMS: &[&str] = &[
    "html",
    "monospace",
    "url",
    "url_title",
    "attachment",
    "attachment_base64",
    "attachment_type",
    "ttl",
    "retry",
    "expire",
    "callback",
    "encrypted",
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
struct CapturedPushoverRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedPushoverRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn body_object(&self) -> BTreeMap<String, JsonValue> {
        match json::parse(&self.body, 64 * 1024).expect("Pushover body must be valid JSON") {
            JsonValue::Object(map) => map,
            other => panic!("expected JSON object, got {other:?}"),
        }
    }

    fn body_token(&self) -> Option<String> {
        match self.body_object().get("token") {
            Some(JsonValue::Str(s)) => Some(s.clone()),
            _ => None,
        }
    }

    fn assert_strict_wire_contract(&self) {
        assert_eq!(self.method, "POST");
        assert_eq!(self.path, "/1/messages.json");
        assert_eq!(self.header_ci("host"), Some("api.pushover.net"));
        assert_eq!(self.header_ci("content-type"), Some("application/json"));
        assert_eq!(self.header_ci("user-agent"), Some("ownrmm-server/1"));
        assert_eq!(self.header_ci("connection"), Some("close"));
        for (name, value) in &self.headers {
            let lower = name.to_ascii_lowercase();
            assert!(
                ALLOWED_PUSHOVER_HEADERS.contains(&lower.as_str()),
                "unexpected Pushover HTTP header emitted: {name}: {value}"
            );
            assert!(
                value.bytes().all(|b| (0x20..=0x7E).contains(&b)),
                "header {name} contains non-printable-ASCII byte: {value:?}"
            );
        }
        assert!(self.body.len() <= 8 * 1024, "Pushover JSON body exceeded 8 KiB: {}", self.body.len());
        let obj = self.body_object();
        for forbidden in FORBIDDEN_PUSHOVER_PARAMS {
            assert!(!obj.contains_key(*forbidden), "forbidden Pushover parameter {forbidden} emitted");
        }
        if let Some(JsonValue::Str(title)) = obj.get("title") {
            assert!(title.chars().count() <= PUSHOVER_TITLE_MAX_CHARS);
            assert!(title.encode_utf16().count() <= PUSHOVER_TITLE_MAX_CHARS);
        } else {
            panic!("Pushover payload missing title string");
        }
        if let Some(JsonValue::Str(msg)) = obj.get("message") {
            assert!(msg.chars().count() <= PUSHOVER_MESSAGE_MAX_CHARS);
            assert!(msg.encode_utf16().count() <= PUSHOVER_MESSAGE_MAX_CHARS);
        } else {
            panic!("Pushover payload missing message string");
        }
    }
}

#[derive(Debug, Clone)]
struct ScriptedPushoverResponse {
    status: u16,
    extra_headers: Vec<(String, String)>,
    body: String,
}

impl ScriptedPushoverResponse {
    fn ok(request_id: &str) -> Self {
        Self { status: 200, extra_headers: Vec::new(), body: format!(r#"{{"status":1,"request":"{request_id}"}}"#) }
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
struct PushoverReceiverState {
    /// Scripted responses keyed by `"token"` from the JSON POST body (falling back to `"*"`).
    scripted_by_token: BTreeMap<String, VecDeque<ScriptedPushoverResponse>>,
    captured: Vec<CapturedPushoverRequest>,
}

impl PushoverReceiverState {
    fn handle(&mut self, req: CapturedPushoverRequest) -> ScriptedPushoverResponse {
        let token_key = req.body_token().unwrap_or_default();
        self.captured.push(req);
        if let Some(resp) = self.scripted_by_token.get_mut(&token_key).and_then(VecDeque::pop_front) {
            return resp;
        }
        self.scripted_by_token
            .get_mut("*")
            .and_then(VecDeque::pop_front)
            .unwrap_or_else(|| ScriptedPushoverResponse::ok("req-default"))
    }
}

struct MockPushoverReceiver {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl MockPushoverReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, state: Arc<Mutex<PushoverReceiverState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local Pushover TLS receiver");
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

impl Drop for MockPushoverReceiver {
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
    state: Arc<Mutex<PushoverReceiverState>>,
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

    let resp = state.lock().expect("lock").handle(CapturedPushoverRequest { method, path, headers, body });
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

/// Assembles synthetic Pushover alphanumeric credentials dynamically at runtime so secret scanners never flag literals.
fn synthetic_pushover_cred(kind: &str, label: &str) -> String {
    format!("{kind}{label}{}", "7Z".repeat(8))
}

#[test]
fn p2_6e_s5_al_40_pushover_device_sound_markup_retries_429_permanent_status0_duplicate_and_delayed_recovery() {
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

        let ca = TestCa::generate([0x71u8; 32], "ownrmm-pushover-test-ca");
        let leaf = ca.issue_server_cert([0x72u8; 32], &["api.pushover.net"], &[], "200101000000Z", "350101000000Z");
        let server_cfg = leaf.server_config_tls13();

        let tok_primary = synthetic_pushover_cred("App", "Primary");
        let usr_primary = synthetic_pushover_cred("Usr", "Primary");
        let tok_bare = synthetic_pushover_cred("App", "Bare");
        let usr_bare = synthetic_pushover_cred("Usr", "Bare");
        let tok_400 = synthetic_pushover_cred("App", "BadReq");
        let usr_400 = synthetic_pushover_cred("Usr", "BadReq");
        let tok_status0 = synthetic_pushover_cred("App", "StatusZero");
        let usr_status0 = synthetic_pushover_cred("Usr", "StatusZero");

        let receiver_state = Arc::new(Mutex::new(PushoverReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            // Primary (device + sound): 500 -> 429 Retry-After: 1 (clamped 80 ms) -> 200 status=1 -> recovery 200 status=1.
            st.scripted_by_token.insert(
                tok_primary.clone(),
                VecDeque::from([
                    ScriptedPushoverResponse::status_body(500, "SENSITIVE_PUSHOVER_500_BODY"),
                    ScriptedPushoverResponse::rate_limited(1, "SENSITIVE_PUSHOVER_429_BODY"),
                    ScriptedPushoverResponse::ok("req-primary-open"),
                    ScriptedPushoverResponse::ok("req-primary-recovered"),
                ]),
            );
            // Bare (no device / no sound): open 200 status=1 + recovery 200 status=1.
            st.scripted_by_token.insert(
                tok_bare.clone(),
                VecDeque::from([
                    ScriptedPushoverResponse::ok("req-bare-open"),
                    ScriptedPushoverResponse::ok("req-bare-recovered"),
                ]),
            );
            // Permanent HTTP 400 rejection.
            st.scripted_by_token.insert(
                tok_400.clone(),
                VecDeque::from([ScriptedPushoverResponse::status_body(
                    400,
                    r#"{"status":0,"errors":["SENSITIVE_PUSHOVER_400_BODY"],"request":"r400"}"#,
                )]),
            );
            // Permanent HTTP 200 with Pushover `"status": 0` (must fail closed as `http_client_error`, `AL-40.5`).
            st.scripted_by_token.insert(
                tok_status0.clone(),
                VecDeque::from([ScriptedPushoverResponse::status_body(
                    200,
                    r#"{"status":0,"errors":["SENSITIVE_PUSHOVER_STATUS0_BODY"],"request":"r200s0"}"#,
                )]),
            );
        }

        let receiver = MockPushoverReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Pushover Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        let r_primary = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Pushover Primary","min_severity":"warning","enabled":true,"config":{{"channel":"pushover","device":"oncall-phone_1","sound":"siren"}},"secret":{{"channel":"pushover","api_token":"{tok_primary}","user_key":"{usr_primary}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_primary.status, 201, "{}", r_primary.text());
        let route_primary: AlertRouteInfo = serde_json::from_slice(&r_primary.body).expect("route_primary");
        assert!(route_primary.channel_supported, "pushover must report channel_supported = true in Session 5");
        assert!(route_primary.has_secret);

        let r_bare = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Pushover Bare","min_severity":"warning","enabled":true,"config":{{"channel":"pushover"}},"secret":{{"channel":"pushover","api_token":"{tok_bare}","user_key":"{usr_bare}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_bare.status, 201, "{}", r_bare.text());
        let route_bare: AlertRouteInfo = serde_json::from_slice(&r_bare.body).expect("route_bare");
        assert!(route_bare.channel_supported);
        assert!(route_bare.has_secret);

        let r_400 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Pushover BadReq","min_severity":"high","enabled":true,"config":{{"channel":"pushover"}},"secret":{{"channel":"pushover","api_token":"{tok_400}","user_key":"{usr_400}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_400.status, 201, "{}", r_400.text());
        let route_400: AlertRouteInfo = serde_json::from_slice(&r_400.body).expect("route_400");

        let r_status0 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Pushover StatusZero","min_severity":"high","enabled":true,"config":{{"channel":"pushover"}},"secret":{{"channel":"pushover","api_token":"{tok_status0}","user_key":"{usr_status0}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_status0.status, 201, "{}", r_status0.text());
        let route_status0: AlertRouteInfo = serde_json::from_slice(&r_status0.body).expect("route_status0");

        // Open an incident packed with HTML tags, mentions, markdown, clickable URLs, and bidi/control smuggling!
        let dedup_key = format!("defender_unauthorized_exclusion:ws-05:{}", alert_dedup_hash("path"));
        let incident_id = alert_incident_id(&tenant, &dedup_key, 1);
        let ev_open = alert_event_id(&tenant, &incident_id, 1);
        let hostile_title = "<b>Exclusion</b> <a href=\"https://evil.example\">tap</a> @everyone @here <!channel> **bold** <\u{202E}font color=\"#f00\">x</font>\r\nInjected";
        let hostile_detail = json::to_canonical(&JsonValue::Object(BTreeMap::from([
            (
                "host".to_owned(),
                JsonValue::Str("ws-05 <i>italic</i> www.evil.example WWW.PHISH.TEST @everyone".to_owned()),
            ),
            (
                "path".to_owned(),
                JsonValue::Str("C:\\Temp\\https:\x07//evil.example/phish\nw\u{202E}ww.evil.test".to_owned()),
            ),
            ("total_count".to_owned(), JsonValue::Int(3)),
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

        // Sweep 1: Bare delivers (`200 status=1`), Primary gets `500` (retrying), `400` and `200 status=0` fail permanently!
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.delivered, 1, "bare route must succeed on attempt 1");
        assert_eq!(rep1.retried, 1, "primary 500 must retry");
        assert_eq!(rep1.permanent_failures, 2, "400 and 200 status=0 must fail permanently on attempt 1");

        // Sweep 2 (after 15..20 ms backoff): Primary gets `429 Retry-After: 1` (clamped to 80 ms).
        tokio::time::sleep(Duration::from_millis(35)).await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.retried, 1, "primary 429 must retry honoring Retry-After");
        assert_eq!(rep2.delivered, 0);

        // Confirm `Retry-After` pushed attempt 3 past base backoff.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let rep_early = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_early.attempts_claimed, 0, "429 Retry-After must delay retry past base backoff");

        // Sweep 3 (after 80 ms clamp expires): Primary gets `200 status=1` -> DELIVERED!
        tokio::time::sleep(Duration::from_millis(75)).await;
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.delivered, 1, "primary retry attempt 3 must succeed on 200 status=1");

        // Disable the two permanently-failing routes via PATCH before delayed recovery.
        for dead_id in [&route_400.id, &route_status0.id] {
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
        assert_eq!(rep4.delivered, 2, "delayed recovery must deliver to both Pushover routes");

        // Inspect EVERY captured Pushover HTTP request for wire hygiene, device/sound, markup/mention neutralization,
        // duplicate retry stability, priority, timestamp, and delayed recovery!
        {
            let st = receiver_state.lock().expect("lock");
            let primary_reqs: Vec<&CapturedPushoverRequest> =
                st.captured.iter().filter(|r| r.body_token().as_deref() == Some(tok_primary.as_str())).collect();
            let bare_reqs: Vec<&CapturedPushoverRequest> =
                st.captured.iter().filter(|r| r.body_token().as_deref() == Some(tok_bare.as_str())).collect();
            assert_eq!(primary_reqs.len(), 4, "3 opened attempts (500, 429, 200) + 1 recovered attempt (200)");
            assert_eq!(bare_reqs.len(), 2, "1 opened attempt + 1 recovered attempt");

            // Duplicate retries (attempts 1..=3) transmit byte-for-byte identical canonical JSON bodies!
            assert_eq!(primary_reqs[0].body, primary_reqs[1].body, "retry 2 body must match attempt 1");
            assert_eq!(primary_reqs[0].body, primary_reqs[2].body, "retry 3 body must match attempt 1");

            for req in &primary_reqs {
                req.assert_strict_wire_contract();
                let obj = req.body_object();
                assert_eq!(obj.get("token"), Some(&JsonValue::Str(tok_primary.clone())));
                assert_eq!(obj.get("user"), Some(&JsonValue::Str(usr_primary.clone())));
                assert_eq!(obj.get("device"), Some(&JsonValue::Str("oncall-phone_1".to_owned())));
                assert_eq!(obj.get("sound"), Some(&JsonValue::Str("siren".to_owned())));
            }
            for req in &bare_reqs {
                req.assert_strict_wire_contract();
                let obj = req.body_object();
                assert_eq!(obj.get("token"), Some(&JsonValue::Str(tok_bare.clone())));
                assert_eq!(obj.get("user"), Some(&JsonValue::Str(usr_bare.clone())));
                assert!(!obj.contains_key("device"), "bare route must omit device");
                assert!(!obj.contains_key("sound"), "bare route must omit sound");
            }

            // Opened event fields & plain-text sanitization.
            let open_obj = primary_reqs[0].body_object();
            assert_eq!(open_obj.get("priority"), Some(&JsonValue::Int(1)));
            assert_eq!(open_obj.get("timestamp"), Some(&JsonValue::Int(i64::try_from(past_ms / 1_000).expect("ts"))));
            let JsonValue::Str(open_title) = open_obj.get("title").expect("title") else { panic!("str") };
            let JsonValue::Str(open_msg) = open_obj.get("message").expect("message") else { panic!("str") };
            for text in [open_title.as_str(), open_msg.as_str()] {
                for forbidden in [
                    "<b>",
                    "<a ",
                    "<font",
                    "@everyone",
                    "@here",
                    "<!channel>",
                    "https://evil.example",
                    "\r",
                    "\x07",
                    "\u{202E}",
                ] {
                    assert!(!text.contains(forbidden), "forbidden token {forbidden:?} survived: {text}");
                }
            }
            assert!(!open_msg.contains("<i>"));
            assert!(!open_msg.contains("www.evil.example"));
            assert!(!open_msg.contains("WWW.PHISH.TEST"));
            assert!(!open_msg.contains("www.evil.test"));
            assert!(open_msg.contains(&format!("Tenant: {}", tenant.as_str())));
            assert!(open_msg.contains(&format!("Incident: {}", incident_id.as_str())));
            assert!(open_msg.contains(&format!("Event: {}", ev_open.as_str())));
            assert!(open_msg.contains("Sequence / Kind: #1 (opened)"));
            assert!(open_msg.contains("State: open"));
            assert!(open_msg.contains("Severity / Monitor: high / defender_unauthorized_exclusion"));
            assert!(open_msg.contains("<\u{200B}b>Exclusion"));
            assert!(open_msg.contains("@\u{200B}everyone"));
            assert!(open_msg.contains("https:\u{200B}//evil.example"));
            assert!(open_msg.contains("www.\u{200B}evil.example"));

            // Delayed recovery event: priority drops to 0, timestamp advances, state is resolved, same incident_id!
            let rec_obj = primary_reqs[3].body_object();
            assert_eq!(rec_obj.get("priority"), Some(&JsonValue::Int(0)));
            assert_eq!(rec_obj.get("timestamp"), Some(&JsonValue::Int(i64::try_from(recover_ms / 1_000).expect("ts"))));
            let JsonValue::Str(rec_title) = rec_obj.get("title").expect("title") else { panic!("str") };
            let JsonValue::Str(rec_msg) = rec_obj.get("message").expect("message") else { panic!("str") };
            assert!(rec_title.starts_with("[HIGH] [RESOLVED] defender_unauthorized_exclusion: "));
            assert!(rec_msg.contains(&format!("Tenant: {}", tenant.as_str())));
            assert!(rec_msg.contains(&format!("Incident: {}", incident_id.as_str())));
            assert!(rec_msg.contains(&format!("Event: {}", ev_recover.as_str())));
            assert!(rec_msg.contains("Sequence / Kind: #2 (recovered)"));
            assert!(rec_msg.contains("State: resolved"));
            assert_eq!(bare_reqs[1].body_object().get("message"), Some(&JsonValue::Str(rec_msg.clone())));
        }

        // Verify deliveries API, route health counters, and ZERO token/user/body/host leaks!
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
                .filter(|d| (d.alert_route_id == route_primary.id || d.alert_route_id == route_bare.id)
                    && d.status == AlertDeliveryStatus::Delivered
                    && d.last_http_status == Some(200))
                .count(),
            4
        );
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_400.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(400)
            && d.last_error_code.as_deref() == Some("http_client_error")));
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_status0.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(200)
            && d.last_error_code.as_deref() == Some("http_client_error")));

        let dead_400_resp = world.call("GET", &format!("{base}/{}", route_400.id), Some(&cookie), None).await;
        let dead_400_info: AlertRouteInfo = serde_json::from_slice(&dead_400_resp.body).expect("dead_400_info");
        assert_eq!(dead_400_info.last_delivery_status.as_deref(), Some("permanent_failure"));
        assert_eq!(dead_400_info.permanent_failure_count, 1);
        assert_eq!(dead_400_info.consecutive_failures, 1);
        assert_eq!(dead_400_info.last_error_code.as_deref(), Some("http_client_error"));

        let dead_s0_resp = world.call("GET", &format!("{base}/{}", route_status0.id), Some(&cookie), None).await;
        let dead_s0_info: AlertRouteInfo = serde_json::from_slice(&dead_s0_resp.body).expect("dead_s0_info");
        assert_eq!(dead_s0_info.last_delivery_status.as_deref(), Some("permanent_failure"));
        assert_eq!(dead_s0_info.permanent_failure_count, 1);
        assert_eq!(dead_s0_info.last_error_code.as_deref(), Some("http_client_error"));

        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        let audit_dump = format!("{:?}", world.tenant_audit(&tenant, &admin).await);
        for forbidden in [
            tok_primary.as_str(),
            usr_primary.as_str(),
            tok_bare.as_str(),
            usr_bare.as_str(),
            tok_400.as_str(),
            usr_400.as_str(),
            tok_status0.as_str(),
            usr_status0.as_str(),
            "api.pushover.net",
            "SENSITIVE_PUSHOVER_500_BODY",
            "SENSITIVE_PUSHOVER_429_BODY",
            "SENSITIVE_PUSHOVER_400_BODY",
            "SENSITIVE_PUSHOVER_STATUS0_BODY",
        ] {
            assert!(!del_resp.text().contains(forbidden), "deliveries API leaked {forbidden}");
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_logs.contains(forbidden), "server log leaked {forbidden}");
        }
        let primary_detail_resp = world.call("GET", &format!("{base}/{}", route_primary.id), Some(&cookie), None).await;
        assert!(!primary_detail_resp.text().contains(&tok_primary));
        assert!(!primary_detail_resp.text().contains(&usr_primary));
        assert!(!dead_400_resp.text().contains("SENSITIVE_PUSHOVER_400_BODY"));
        assert!(!dead_s0_resp.text().contains("SENSITIVE_PUSHOVER_STATUS0_BODY"));

        owned.stop().await;
    });
}

#[test]
fn p2_6e_s5_al_40_pushover_test_send_secret_rotation_302_4xx_status0_ssrf_corrupt_secrets_and_smtp_unsupported() {
    run(async {
        let bounds = Bounds {
            outbound_test_send_rate: crate::ratelimit::Rule { limit: 100, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x73u8; 32], "ownrmm-pushover-probe-ca");
        let leaf = ca.issue_server_cert([0x74u8; 32], &["api.pushover.net"], &[], "200101000000Z", "350101000000Z");
        let server_cfg = leaf.server_config_tls13();

        let tok1 = synthetic_pushover_cred("App", "ProbeOne");
        let usr1 = synthetic_pushover_cred("Usr", "ProbeOne");
        let tok2 = synthetic_pushover_cred("App", "ProbeTwo");
        let usr2 = synthetic_pushover_cred("Usr", "ProbeTwo");

        let receiver_state = Arc::new(Mutex::new(PushoverReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            st.scripted_by_token.insert(tok1.clone(), VecDeque::from([ScriptedPushoverResponse::ok("probe-ok-1")]));
            st.scripted_by_token.insert(
                tok2.clone(),
                VecDeque::from([
                    ScriptedPushoverResponse::ok("probe-ok-2"),
                    ScriptedPushoverResponse::redirect(302, "https://127.0.0.1/secret-pushover-redirect"),
                    ScriptedPushoverResponse::status_body(400, "SECRET_PUSHOVER_400_BODY"),
                    ScriptedPushoverResponse::status_body(401, "SECRET_PUSHOVER_401_BODY"),
                    ScriptedPushoverResponse::status_body(404, "SECRET_PUSHOVER_404_BODY"),
                    ScriptedPushoverResponse::status_body(
                        200,
                        r#"{"status":0,"errors":["SECRET_PUSHOVER_STATUS0_BODY"],"request":"r0"}"#,
                    ),
                    ScriptedPushoverResponse::status_body(200, "SECRET_PUSHOVER_MALFORMED_BODY"),
                ]),
            );
        }

        let receiver = MockPushoverReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Pushover Probe").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // 1. Create Pushover route with device + sound and verify `POST .../test` succeeds (`200 status=1`).
        let created = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Pushover Probe","min_severity":"warning","enabled":true,"config":{{"channel":"pushover","device":"desk-phone","sound":"bugle"}},"secret":{{"channel":"pushover","api_token":"{tok1}","user_key":"{usr1}"}}}}"#
                )),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let route: AlertRouteInfo = serde_json::from_slice(&created.body).expect("route");
        assert!(route.channel_supported);
        assert!(route.has_secret);

        let t1 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t1.status, 200, "{}", t1.text());
        let r1: TestAlertRouteResponse = serde_json::from_slice(&t1.body).expect("r1");
        assert!(r1.delivered);
        assert_eq!(r1.http_status, Some(200));

        // 2. Verify `Clear {}` is refused `400` on Pushover (`requires_secret() == true`), then rotate credentials
        //    AND clear optional `device`/`sound` via `PATCH`, verifying rotated credentials + omitted options!
        let clear_refused = world
            .call(
                "PATCH",
                &format!("{base}/{}", route.id),
                Some(&cookie),
                Some(r#"{"secret_update":{"action":"clear"}}"#),
            )
            .await;
        assert_eq!(clear_refused.status, 400, "Pushover must refuse clearing required secret");

        let rotate = world
            .call(
                "PATCH",
                &format!("{base}/{}", route.id),
                Some(&cookie),
                Some(&format!(
                    r#"{{"config":{{"channel":"pushover"}},"secret_update":{{"action":"replace","secret":{{"channel":"pushover","api_token":"{tok2}","user_key":"{usr2}"}}}}}}"#
                )),
            )
            .await;
        assert_eq!(rotate.status, 200, "{}", rotate.text());
        let rotated_info: AlertRouteInfo = serde_json::from_slice(&rotate.body).expect("rotated_info");
        assert!(rotated_info.has_secret);

        let t2 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t2.status, 200);
        let r2: TestAlertRouteResponse = serde_json::from_slice(&t2.body).expect("r2");
        assert!(r2.delivered);
        assert_eq!(r2.http_status, Some(200));

        {
            let st = receiver_state.lock().expect("lock");
            assert_eq!(st.captured.len(), 2);
            st.captured[0].assert_strict_wire_contract();
            st.captured[1].assert_strict_wire_contract();
            let obj1 = st.captured[0].body_object();
            assert_eq!(obj1.get("token"), Some(&JsonValue::Str(tok1.clone())));
            assert_eq!(obj1.get("user"), Some(&JsonValue::Str(usr1.clone())));
            assert_eq!(obj1.get("device"), Some(&JsonValue::Str("desk-phone".to_owned())));
            assert_eq!(obj1.get("sound"), Some(&JsonValue::Str("bugle".to_owned())));
            assert_eq!(obj1.get("priority"), Some(&JsonValue::Int(0)));
            assert_eq!(obj1.get("title"), Some(&JsonValue::Str("[INFO] [TEST] OwnRMM test notification".to_owned())));

            let obj2 = st.captured[1].body_object();
            assert_eq!(obj2.get("token"), Some(&JsonValue::Str(tok2.clone())));
            assert_eq!(obj2.get("user"), Some(&JsonValue::Str(usr2.clone())));
            assert!(!obj2.contains_key("device"), "updated config must omit device");
            assert!(!obj2.contains_key("sound"), "updated config must omit sound");
        }

        // 3. Permanent failures on `POST .../test`: 302 redirect, 400, 401, 404, 200 status=0, 200 malformed JSON.
        for (expected_status, expected_code) in [
            (302u16, "redirect_refused"),
            (400, "http_client_error"),
            (401, "http_client_error"),
            (404, "http_client_error"),
            (200, "http_client_error"),
            (200, "http_protocol_error"),
        ] {
            let resp = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.http_status, Some(expected_status), "response={tr:?}");
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
            for leak in [
                tok1.as_str(),
                usr1.as_str(),
                tok2.as_str(),
                usr2.as_str(),
                "api.pushover.net",
                "secret-pushover-redirect",
                "SECRET_PUSHOVER_400_BODY",
                "SECRET_PUSHOVER_401_BODY",
                "SECRET_PUSHOVER_404_BODY",
                "SECRET_PUSHOVER_STATUS0_BODY",
                "SECRET_PUSHOVER_MALFORMED_BODY",
            ] {
                assert!(!resp.text().contains(leak), "test response leaked {leak}: {}", resp.text());
            }
        }

        // 4. DNS-rebinding SSRF: `api.pushover.net` resolves to loopback, metadata, IPv6 loopback, or mixed private -> ZERO dials!
        let dials_before_blocks = dialer.dials();
        for blocked_ips in [
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            vec![IpAddr::V6(Ipv6Addr::LOCALHOST)],
            vec![PUBLIC_V4, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))],
        ] {
            resolver.set_ips(blocked_ips);
            let resp = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.http_status, None);
            assert_eq!(tr.error_code.as_deref(), Some("destination_blocked"));
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "DNS-rebinding SSRF must dial ZERO sockets");
        resolver.set_ips(vec![PUBLIC_V4]);

        // 5. Corrupt/missing/extra-keyed/invalid-charset sealed secrets & tampered config fail closed with ZERO dials!
        let sealing_keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
        let valid_secret = sealing_keys
            .seal(
                SealedPlace::AlertRouteSecret,
                &route.id,
                [0x51u8; 24],
                format!(r#"{{"api_token":"{tok2}","user_key":"{usr2}"}}"#).as_bytes(),
            )
            .expect("seal valid");
        let tampered_cases = [
            (None, None, "route_secret_unreadable"), // missing required secret_sealed
            (None, Some(vec![0xABu8; 48]), "route_secret_unreadable"),
            (
                None,
                Some(
                    sealing_keys
                        .seal(
                            SealedPlace::AlertRouteSecret,
                            &route.id,
                            [0x52u8; 24],
                            format!(r#"{{"api_token":"{tok2}"}}"#).as_bytes(),
                        )
                        .expect("seal")
                        .bytes,
                ),
                "route_secret_unreadable",
            ),
            (
                None,
                Some(
                    sealing_keys
                        .seal(
                            SealedPlace::AlertRouteSecret,
                            &route.id,
                            [0x53u8; 24],
                            format!(r#"{{"api_token":"{tok2}","user_key":"{usr2}","extra":"1"}}"#).as_bytes(),
                        )
                        .expect("seal")
                        .bytes,
                ),
                "route_secret_unreadable",
            ),
            (
                None,
                Some(
                    sealing_keys
                        .seal(
                            SealedPlace::AlertRouteSecret,
                            &route.id,
                            [0x54u8; 24],
                            format!(r#"{{"api_token":"bad-dash","user_key":"{usr2}"}}"#).as_bytes(),
                        )
                        .expect("seal")
                        .bytes,
                ),
                "route_secret_unreadable",
            ),
            (Some(r#"{"device":"bad device!"}"#), Some(valid_secret.bytes.clone()), "invalid_route_config"),
            (Some(r#"{"sound":"BAD_UPPER"}"#), Some(valid_secret.bytes.clone()), "invalid_route_config"),
            (Some(r#"{"unknown":true}"#), Some(valid_secret.bytes), "invalid_route_config"),
        ];

        for (bad_cfg, bad_secret_bytes, expected_code) in tampered_cases {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            let _ = tx.lock_alert_route(&route.id).await.expect("lock route");
            let secret_mut = match bad_secret_bytes {
                Some(bytes) => {
                    AlertRouteSecretMutation::Replace(ownrmm_db::credentials::Sealed { key_version: 1, bytes })
                }
                None => AlertRouteSecretMutation::Clear,
            };
            let _ = tx
                .apply_alert_route_update(&UpdateAlertRouteInput {
                    route_id: route.id.clone(),
                    name: route.name.clone(),
                    min_severity: route.min_severity,
                    enabled: route.enabled,
                    config_json: bad_cfg.unwrap_or("{}").to_owned(),
                    secret: secret_mut,
                    updated_ms: VALID_WALL_MS + 10,
                })
                .await
                .expect("tamper row");
            tx.commit().await.expect("commit");

            let resp = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "corrupt/tampered secrets/config must dial ZERO sockets");

        // 6. Verify remaining unsupported channel (`smtp`) stays `unsupported_channel` with zero dials!
        let smtp_create = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(r#"{"name":"SMTP Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"a@example.com","to_addresses":["b@example.com"]}}"#),
            )
            .await;
        assert_eq!(smtp_create.status, 201, "{}", smtp_create.text());
        let smtp_info: AlertRouteInfo = serde_json::from_slice(&smtp_create.body).expect("smtp_info");
        assert!(!smtp_info.channel_supported, "smtp must remain unsupported in Session 5");
        let smtp_test = world.call("POST", &format!("{base}/{}/test", smtp_info.id), Some(&cookie), Some("{}")).await;
        assert_eq!(smtp_test.status, 200);
        let smtp_tr: TestAlertRouteResponse = serde_json::from_slice(&smtp_test.body).expect("smtp_tr");
        assert!(!smtp_tr.delivered);
        assert_eq!(smtp_tr.error_code.as_deref(), Some("unsupported_channel"));
        assert_eq!(dialer.dials(), dials_before_blocks, "unsupported smtp channel must dial ZERO sockets");

        // 7. Verify zero Pushover credential/host/response-body leaks across audit & server logs, and 0 delivery rows.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert!(actions(&audit_entries).iter().filter(|a| **a == "alert_route.test").count() >= 21);
        let audit_dump = format!("{audit_entries:?}");
        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        for forbidden in [
            tok1.as_str(),
            usr1.as_str(),
            tok2.as_str(),
            usr2.as_str(),
            "api.pushover.net",
            "secret-pushover-redirect",
            "SECRET_PUSHOVER_400_BODY",
            "SECRET_PUSHOVER_401_BODY",
            "SECRET_PUSHOVER_404_BODY",
            "SECRET_PUSHOVER_STATUS0_BODY",
            "SECRET_PUSHOVER_MALFORMED_BODY",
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
