//! Hermetic real-TLS integration tests for `P2.6e` Session 3: Slack Incoming Webhook channel adapter
//! (`docs/spec/alerting.md`, `AL-2`, `AL-4`, `AL-22`–`AL-34`, `AL-38`; `TM-34`, `TM-37`, `TM-38`).
//!
//! All synthetic Slack webhook URLs are constructed dynamically at runtime (`format!`) and routed strictly
//! to a test-controlled local TLS 1.3 receiver with zero real recipients or external network connections.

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
use crate::state::Bounds;

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
/// Fixed wall time inside test certificate validity (`2020..2035`) and strictly before PostgreSQL `now()`.
const VALID_WALL_MS: u64 = 1_700_000_000_000;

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
struct CapturedSlackRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedSlackRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn json_root(&self) -> BTreeMap<String, JsonValue> {
        let parsed = json::parse(&self.body, 64 * 1024).expect("valid canonical Slack JSON");
        let JsonValue::Object(map) = parsed else {
            panic!("Slack webhook body must be a JSON object");
        };
        map
    }
}

#[derive(Debug, Clone)]
struct ScriptedSlackResponse {
    status: u16,
    extra_headers: Vec<(String, String)>,
    body: String,
}

impl ScriptedSlackResponse {
    fn ok() -> Self {
        Self { status: 200, extra_headers: Vec::new(), body: "ok".to_owned() }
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
struct SlackReceiverState {
    scripted: BTreeMap<String, VecDeque<ScriptedSlackResponse>>,
    captured: Vec<CapturedSlackRequest>,
}

impl SlackReceiverState {
    fn handle(&mut self, req: CapturedSlackRequest) -> ScriptedSlackResponse {
        let path = req.path.clone();
        self.captured.push(req);
        self.scripted.get_mut(&path).and_then(VecDeque::pop_front).unwrap_or_else(ScriptedSlackResponse::ok)
    }
}

struct MockSlackReceiver {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl MockSlackReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, state: Arc<Mutex<SlackReceiverState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local Slack TLS receiver");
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

impl Drop for MockSlackReceiver {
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
    state: Arc<Mutex<SlackReceiverState>>,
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

    let resp = state.lock().expect("lock").handle(CapturedSlackRequest { method, path, headers, body });
    let reason = match resp.status {
        200 => "OK",
        302 => "Found",
        400 => "Bad Request",
        403 => "Forbidden",
        404 => "Not Found",
        410 => "Gone",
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

/// Assembles a synthetic Slack webhook URL at runtime so secret scanners never flag test fixtures.
fn synthetic_slack_url(host: &str, s1: &str, s2: &str, s3: &str) -> String {
    format!("https://{host}/{}/{s1}/{s2}/{s3}", "services")
}

fn extract_block_field_value(blocks: &[JsonValue], label: &str) -> String {
    let JsonValue::Object(b2) = &blocks[2] else { panic!("block 2 obj") };
    let Some(JsonValue::Array(fields)) = b2.get("fields") else { panic!("fields") };
    let prefix = format!("*{label}*\n");
    for field in fields {
        let JsonValue::Object(fm) = field else { panic!("field obj") };
        if let Some(JsonValue::Str(text)) = fm.get("text")
            && let Some(val) = text.strip_prefix(&prefix)
        {
            return val.to_owned();
        }
    }
    panic!("Slack field {label:?} not found");
}

#[test]
fn p2_6e_s3_al_38_slack_markup_mentions_retries_429_permanent_failure_duplicate_and_delayed_recovery() {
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

        let ca = TestCa::generate([0x71u8; 32], "ownrmm-slack-test-ca");
        let leaf = ca.issue_server_cert(
            [0x72u8; 32],
            &["hooks.slack.com", "hooks.slack-gov.com"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let server_cfg = leaf.server_config_tls13();

        let (s1_ok, s2_ok, s3_ok) = ("T11111111", "B11111111", "SYNTHETIC_SLACK_PRIMARY_TOKEN_ALPHA");
        let path_ok = format!("/{}/{s1_ok}/{s2_ok}/{s3_ok}", "services");
        let url_ok = synthetic_slack_url("hooks.slack.com", s1_ok, s2_ok, s3_ok);

        let (s1_404, s2_404, s3_404) = ("T22222222", "B22222222", "SYNTHETIC_SLACK_GOV_404_TOKEN_BETA");
        let path_404 = format!("/{}/{s1_404}/{s2_404}/{s3_404}", "services");
        let url_404 = synthetic_slack_url("hooks.slack-gov.com", s1_404, s2_404, s3_404);

        let (s1_400, s2_400, s3_400) = ("T33333333", "B33333333", "SYNTHETIC_SLACK_BADREQ_TOKEN_GAMMA");
        let path_400 = format!("/{}/{s1_400}/{s2_400}/{s3_400}", "services");
        let url_400 = synthetic_slack_url("hooks.slack.com", s1_400, s2_400, s3_400);

        let receiver_state = Arc::new(Mutex::new(SlackReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            // Primary route: attempt 1 -> 500 (transient), attempt 2 -> 429 Retry-After: 1 (clamped to 80 ms),
            // attempt 3 -> 200 OK ("ok"), delayed recovery -> 200 OK ("ok")!
            st.scripted.insert(
                path_ok.clone(),
                VecDeque::from([
                    ScriptedSlackResponse::status_body(500, "SENSITIVE_SLACK_500_ROLLUP_BODY"),
                    ScriptedSlackResponse::rate_limited(1, "SENSITIVE_SLACK_429_BODY"),
                    ScriptedSlackResponse::ok(),
                    ScriptedSlackResponse::ok(),
                ]),
            );
            // Permanent 404 no_service on hooks.slack-gov.com
            st.scripted.insert(
                path_404.clone(),
                VecDeque::from([ScriptedSlackResponse::status_body(404, "SENSITIVE_SLACK_NO_SERVICE_404_BODY")]),
            );
            // Permanent 400 invalid_payload on hooks.slack.com
            st.scripted.insert(
                path_400.clone(),
                VecDeque::from([ScriptedSlackResponse::status_body(400, "SENSITIVE_SLACK_INVALID_PAYLOAD_400_BODY")]),
            );
        }

        let receiver = MockSlackReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Slack Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // Create 3 Slack routes via the real HTTP API.
        let r_ok = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Slack Primary","min_severity":"warning","enabled":true,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{url_ok}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_ok.status, 201, "{}", r_ok.text());
        let route_ok: AlertRouteInfo = serde_json::from_slice(&r_ok.body).expect("route_ok");
        assert!(route_ok.channel_supported, "Slack must report channel_supported = true in Session 3");
        assert!(route_ok.has_secret);

        let r_404 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Slack Gov Deleted","min_severity":"high","enabled":true,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{url_404}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_404.status, 201, "{}", r_404.text());
        let route_404: AlertRouteInfo = serde_json::from_slice(&r_404.body).expect("route_404");

        let r_400 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Slack BadReq","min_severity":"high","enabled":true,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{url_400}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_400.status, 201, "{}", r_400.text());
        let route_400: AlertRouteInfo = serde_json::from_slice(&r_400.body).expect("route_400");

        // Open an incident with hostile untrusted Slack mentions, spoofed links, entities, markdown, emoji, and bidi/control smuggling!
        let dedup_key = format!("defender_unauthorized_exclusion:ws-02:{}", alert_dedup_hash("path"));
        let incident_id = alert_incident_id(&tenant, &dedup_key, 1);
        let ev_open = alert_event_id(&tenant, &incident_id, 1);
        let hostile_title = "Alert <!channel> <!here> <!everyone> <!subteam^S123> <@U123> <#C123> <https://evil.example|click> A & B > q *bold* ```code``` :white_check_mark: <\u{202E}!channel>";
        let hostile_detail = json::to_canonical(&JsonValue::Object(BTreeMap::from([
            ("host".to_owned(), JsonValue::Str("ws-02 www.evil.example WWW.PHISH.TEST @everyone".to_owned())),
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

        // Sweep 1: Primary gets 500 (retrying), Gov Deleted gets 404 (permanent_failure), BadReq gets 400 (permanent_failure).
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.retried, 1, "primary 500 must retry");
        assert_eq!(rep1.permanent_failures, 2, "404 and 400 must fail permanently on attempt 1");
        assert_eq!(rep1.delivered, 0);

        // Sweep 2 (after 15..20 ms backoff): Primary gets 429 with `Retry-After: 1` (clamped to max 80 ms)!
        tokio::time::sleep(Duration::from_millis(35)).await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.retried, 1, "primary 429 must retry honoring Retry-After");
        assert_eq!(rep2.delivered, 0);

        // Verify Retry-After pushed the retry beyond the 15 ms base backoff.
        tokio::time::sleep(Duration::from_millis(25)).await;
        let rep_early = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_early.attempts_claimed, 0, "429 Retry-After must delay retry past base backoff");

        // Sweep 3 (after the 80 ms Retry-After clamp expires): Primary gets 200 OK ("ok") -> DELIVERED!
        tokio::time::sleep(Duration::from_millis(75)).await;
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.delivered, 1, "primary retry attempt 3 must succeed on 200 OK");

        // Disable permanent-failure routes via PATCH so delayed recovery targets Primary cleanly.
        for dead_id in [&route_404.id, &route_400.id] {
            let p =
                world.call("PATCH", &format!("{base}/{dead_id}"), Some(&cookie), Some(r#"{"enabled":false}"#)).await;
            assert_eq!(p.status, 200);
        }

        // Delayed recovery: advance wall clock by 10 minutes, resolve incident, and deliver recovery (`200 OK`).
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
        assert_eq!(rep4.delivered, 1, "delayed recovery must deliver cleanly on 200 OK");

        // Inspect every captured Slack HTTP request for markup/mention safety, duplicate stability, and recovery!
        {
            let st = receiver_state.lock().expect("lock");
            let primary_reqs: Vec<&CapturedSlackRequest> = st.captured.iter().filter(|r| r.path == path_ok).collect();
            assert_eq!(primary_reqs.len(), 4, "3 opened attempts (500, 429, 200) + 1 recovered attempt (200)");

            // Attempts 1..=3 (duplicate retries) must send byte-for-byte identical bodies with stable IDs!
            assert_eq!(primary_reqs[0].body, primary_reqs[1].body, "retry 2 body must match attempt 1");
            assert_eq!(primary_reqs[0].body, primary_reqs[2].body, "retry 3 body must match attempt 1");
            assert_eq!(primary_reqs[0].method, "POST");
            assert_eq!(primary_reqs[0].header_ci("content-type"), Some("application/json"));
            assert_eq!(primary_reqs[0].header_ci("user-agent"), Some("ownrmm-server/1"));

            for req in &primary_reqs {
                let raw_text = std::str::from_utf8(&req.body).expect("utf8");
                for forbidden_token in [
                    "<!channel>",
                    "<!here>",
                    "<!everyone>",
                    "<!subteam^",
                    "<@U123>",
                    "<#C123>",
                    "<https://",
                    "https://evil.example",
                    "www.evil.example",
                    "WWW.PHISH.TEST",
                    "www.evil.test",
                    "@everyone",
                ] {
                    assert!(
                        !raw_text.contains(forbidden_token),
                        "raw Slack token {forbidden_token:?} leaked into payload: {raw_text}"
                    );
                }
                assert!(req.body.len() <= 16 * 1024);

                let root = req.json_root();
                assert_eq!(root.get("mrkdwn"), Some(&JsonValue::Bool(false)));
                assert_eq!(root.get("unfurl_links"), Some(&JsonValue::Bool(false)));
                assert_eq!(root.get("unfurl_media"), Some(&JsonValue::Bool(false)));
            }

            // Verify opened top-level text entity escaping and Block Kit structure.
            let open_root = primary_reqs[0].json_root();
            let Some(JsonValue::Str(open_text)) = open_root.get("text") else { panic!("text") };
            assert!(open_text.contains("&lt;!channel&gt;"));
            assert!(open_text.contains("&lt;https:\u{200B}//evil.example|click&gt;"));
            assert!(open_text.contains("A &amp; B &gt; q"));

            let Some(JsonValue::Array(open_blocks)) = open_root.get("blocks") else { panic!("blocks") };
            assert_eq!(open_blocks.len(), 4);
            let JsonValue::Object(b1) = &open_blocks[1] else { panic!("b1") };
            let JsonValue::Object(b1_text) = b1.get("text").expect("b1 text") else { panic!("b1_text") };
            assert_eq!(b1_text.get("type"), Some(&JsonValue::Str("plain_text".to_owned())));
            assert_eq!(b1_text.get("emoji"), Some(&JsonValue::Bool(false)));
            let Some(JsonValue::Str(b1_str)) = b1_text.get("text") else { panic!("b1_str") };
            assert!(!b1_str.contains("&lt;"), "plain_text block must not render literal HTML entities");
            assert!(b1_str.contains("<\u{200B}!channel>"));
            assert!(b1_str.contains("www.\u{200B}evil.example"));

            assert_eq!(extract_block_field_value(open_blocks, "Tenant"), tenant.as_str());
            assert_eq!(extract_block_field_value(open_blocks, "Incident"), incident_id.as_str());
            assert_eq!(extract_block_field_value(open_blocks, "Event"), ev_open.as_str());
            assert_eq!(extract_block_field_value(open_blocks, "Sequence / Kind"), "#1 (`opened`)");
            assert_eq!(extract_block_field_value(open_blocks, "State"), "open");
            assert_eq!(
                extract_block_field_value(open_blocks, "Severity / Monitor"),
                "high / `defender_unauthorized_exclusion`"
            );

            // Verify delayed recovery Slack message fields & header.
            let rec_root = primary_reqs[3].json_root();
            let Some(JsonValue::Str(rec_text)) = rec_root.get("text") else { panic!("rec_text") };
            assert!(rec_text.starts_with("[HIGH] [RESOLVED] defender_unauthorized_exclusion: "));
            let Some(JsonValue::Array(rec_blocks)) = rec_root.get("blocks") else { panic!("rec_blocks") };
            assert_eq!(extract_block_field_value(rec_blocks, "Tenant"), tenant.as_str());
            assert_eq!(extract_block_field_value(rec_blocks, "Incident"), incident_id.as_str());
            assert_eq!(extract_block_field_value(rec_blocks, "Event"), ev_recover.as_str());
            assert_eq!(extract_block_field_value(rec_blocks, "Sequence / Kind"), "#2 (`recovered`)");
            assert_eq!(extract_block_field_value(rec_blocks, "State"), "resolved");
        }

        // Verify route health counters and deliveries via operator API, plus ZERO secret/body leakage!
        let del_resp = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{incident_id}/deliveries"), Some(&cookie), None)
            .await;
        assert_eq!(del_resp.status, 200, "{}", del_resp.text());
        let deliveries: AlertDeliveryListResponse = serde_json::from_slice(&del_resp.body).expect("deliveries");
        assert_eq!(deliveries.deliveries.len(), 4);
        assert_eq!(
            deliveries
                .deliveries
                .iter()
                .filter(|d| d.alert_route_id == route_ok.id
                    && d.status == AlertDeliveryStatus::Delivered
                    && d.last_http_status == Some(200))
                .count(),
            2
        );
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_404.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(404)
            && d.last_error_code.as_deref() == Some("http_client_error")));
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_400.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(400)
            && d.last_error_code.as_deref() == Some("http_client_error")));

        let ok_info: AlertRouteInfo = serde_json::from_slice(
            &world.call("GET", &format!("{base}/{}", route_ok.id), Some(&cookie), None).await.body,
        )
        .expect("ok_info");
        assert_eq!(ok_info.last_delivery_status.as_deref(), Some("delivered"));
        assert_eq!(ok_info.consecutive_failures, 0);
        assert_eq!(ok_info.permanent_failure_count, 0);

        let dead_404_resp = world.call("GET", &format!("{base}/{}", route_404.id), Some(&cookie), None).await;
        let dead_404_info: AlertRouteInfo = serde_json::from_slice(&dead_404_resp.body).expect("dead_404_info");
        assert_eq!(dead_404_info.last_delivery_status.as_deref(), Some("permanent_failure"));
        assert_eq!(dead_404_info.permanent_failure_count, 1);
        assert_eq!(dead_404_info.consecutive_failures, 1);
        assert_eq!(dead_404_info.last_error_code.as_deref(), Some("http_client_error"));

        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        let audit_dump = format!("{:?}", world.tenant_audit(&tenant, &admin).await);
        for forbidden in [
            url_ok.as_str(),
            url_404.as_str(),
            url_400.as_str(),
            s1_ok,
            s2_ok,
            s3_ok,
            s1_404,
            s2_404,
            s3_404,
            s1_400,
            s2_400,
            s3_400,
            "SENSITIVE_SLACK_500_ROLLUP_BODY",
            "SENSITIVE_SLACK_429_BODY",
            "SENSITIVE_SLACK_NO_SERVICE_404_BODY",
            "SENSITIVE_SLACK_INVALID_PAYLOAD_400_BODY",
            "hooks.slack.com",
            "hooks.slack-gov.com",
        ] {
            assert!(!del_resp.text().contains(forbidden), "deliveries API leaked {forbidden}");
            assert!(!dead_404_resp.text().contains(forbidden), "route API leaked {forbidden}");
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_logs.contains(forbidden), "server log leaked {forbidden}");
        }

        owned.stop().await;
    });
}

#[test]
fn p2_6e_s3_al_38_slack_test_send_200_redirect_404_ssrf_corrupt_secret_and_other_channels_unsupported() {
    run(async {
        let bounds = Bounds {
            outbound_test_send_rate: crate::ratelimit::Rule { limit: 100, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x81u8; 32], "ownrmm-slack-probe-ca");
        let leaf = ca.issue_server_cert(
            [0x82u8; 32],
            &["hooks.slack.com", "hooks.slack-gov.com"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let server_cfg = leaf.server_config_tls13();

        let (s1, s2, s3) = ("T99999999", "B88888888", "SYNTHETIC_TEST_SEND_SLACK_SECRET_777");
        let hook_path = format!("/{}/{s1}/{s2}/{s3}", "services");
        let hook_url = synthetic_slack_url("hooks.slack.com", s1, s2, s3);

        let receiver_state = Arc::new(Mutex::new(SlackReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            st.scripted.insert(
                hook_path.clone(),
                VecDeque::from([
                    ScriptedSlackResponse::ok(), // test 1: 200 OK ("ok")
                    ScriptedSlackResponse::redirect(302, "https://127.0.0.1/secret-redirect"), // test 2: 302
                    ScriptedSlackResponse::status_body(404, "SECRET_SLACK_404_RESPONSE_BODY"), // test 3: 404
                    ScriptedSlackResponse::status_body(410, "SECRET_SLACK_410_ARCHIVED_BODY"), // test 4: 410
                ]),
            );
        }

        let receiver = MockSlackReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Slack Probe Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // 1. Create Slack route -> test-send gets 200 OK ("ok") and sends expected test envelope.
        let created = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Slack Probe","min_severity":"warning","enabled":true,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{hook_url}"}}}}"#
                )),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let route: AlertRouteInfo = serde_json::from_slice(&created.body).expect("route");
        assert!(route.channel_supported);

        let t1 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t1.status, 200, "{}", t1.text());
        let resp1: TestAlertRouteResponse = serde_json::from_slice(&t1.body).expect("resp1");
        assert_eq!(
            resp1,
            TestAlertRouteResponse { delivered: true, http_status: Some(200), error_code: None, error_summary: None }
        );
        {
            let st = receiver_state.lock().expect("lock");
            let root = st.captured.last().expect("captured 1").json_root();
            assert_eq!(root.get("mrkdwn"), Some(&JsonValue::Bool(false)));
            assert_eq!(root.get("unfurl_links"), Some(&JsonValue::Bool(false)));
            assert_eq!(root.get("unfurl_media"), Some(&JsonValue::Bool(false)));
            assert_eq!(root.get("text"), Some(&JsonValue::Str("[INFO] [TEST] OwnRMM test notification".to_owned())));
            let Some(JsonValue::Array(blocks)) = root.get("blocks") else { panic!("blocks") };
            assert_eq!(blocks.len(), 4);
            assert_eq!(extract_block_field_value(blocks, "Tenant"), tenant.as_str());
            assert_eq!(extract_block_field_value(blocks, "Sequence / Kind"), "#0 (`test`)");
        }

        // 2. Redirect 302 refused fail-closed without echoing Location (`AL-26.1`).
        let t2 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t2.status, 200);
        let resp2: TestAlertRouteResponse = serde_json::from_slice(&t2.body).expect("resp2");
        assert!(!resp2.delivered);
        assert_eq!(resp2.http_status, Some(302));
        assert_eq!(resp2.error_code.as_deref(), Some("redirect_refused"));
        assert!(!t2.text().contains("secret-redirect"));

        // 3. 404 & 410 permanent client errors fail cleanly without leaking remote body.
        for (expected_status, secret_body) in
            [(404u16, "SECRET_SLACK_404_RESPONSE_BODY"), (410u16, "SECRET_SLACK_410_ARCHIVED_BODY")]
        {
            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.http_status, Some(expected_status));
            assert_eq!(tr.error_code.as_deref(), Some("http_client_error"));
            assert!(!r.text().contains(secret_body));
        }

        // 4. DNS-rebinding SSRF (`127.0.0.1`, `169.254.169.254`, `100.64.0.1`, `::1`) -> `destination_blocked`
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

        // 5. Corrupt, missing, extra-keyed, or tampered secrets & corrupt stored config fail closed with ZERO dials!
        resolver.set_ips(vec![PUBLIC_V4]);
        let keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
        let secret_cases: Vec<(&str, AlertRouteSecretMutation, &str)> = vec![
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0x91u8; 24], br#"{}"#).expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0x92u8; 24], br#"{"webhook_url":""}"#)
                        .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x93u8; 24],
                        format!(r#"{{"webhook_url":"{hook_url}","extra":"1"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            ("{}", AlertRouteSecretMutation::Clear, "route_secret_unreadable"),
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x94u8; 24],
                        format!(r#"{{"webhook_url":"{}"}}"#, synthetic_slack_url("evil.example.com", s1, s2, s3))
                            .as_bytes(),
                    )
                    .expect("seal"),
                ),
                "destination_blocked",
            ),
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x95u8; 24],
                        format!(r#"{{"webhook_url":"https://hooks.slack.com:8443/{}/{s1}/{s2}/{s3}"}}"#, "services")
                            .as_bytes(),
                    )
                    .expect("seal"),
                ),
                "destination_blocked",
            ),
            (
                "{}",
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x96u8; 24],
                        format!(r#"{{"webhook_url":"{hook_url}?x=1"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "invalid_destination",
            ),
            (
                r#"{"unexpected":true}"#,
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x97u8; 24],
                        format!(r#"{{"webhook_url":"{hook_url}"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "invalid_route_config",
            ),
        ];

        for (cfg_json, mutation, expected_code) in secret_cases {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            let locked = tx.lock_alert_route(&route.id).await.expect("lock route").expect("route");
            tx.apply_alert_route_update(&UpdateAlertRouteInput {
                route_id: locked.id,
                name: locked.name,
                min_severity: locked.min_severity,
                enabled: locked.enabled,
                config_json: cfg_json.to_owned(),
                secret: mutation,
                updated_ms: world.now_ms(),
            })
            .await
            .expect("apply tampered secret/config");
            tx.commit().await.expect("commit");

            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "corrupt/tampered secrets/config must dial ZERO sockets");

        // 6. Verify remaining 3 channels (`ntfy`, `pushover`, `smtp`) remain `unsupported_channel` with zero dials!
        let unsupported_creates = [
            r#"{"name":"Ntfy Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"ops"}}"#,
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

        // 7. Verify zero Slack webhook URL/token/host/response-body leaks across audit & logs, and 0 delivery rows.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert!(actions(&audit_entries).iter().filter(|a| **a == "alert_route.test").count() >= 19);
        let audit_dump = format!("{audit_entries:?}");
        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        for forbidden in [
            hook_url.as_str(),
            s1,
            s2,
            s3,
            "hooks.slack.com",
            "hooks.slack-gov.com",
            "evil.example.com",
            "secret-redirect",
            "SECRET_SLACK_404_RESPONSE_BODY",
            "SECRET_SLACK_410_ARCHIVED_BODY",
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
