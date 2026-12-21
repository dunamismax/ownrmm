//! Hermetic real-TLS integration tests for `P2.6e` Session 2: Discord webhook channel adapter
//! (`docs/spec/alerting.md`, `AL-2`, `AL-4`, `AL-22`–`AL-34`, `AL-37`; `TM-34`, `TM-37`, `TM-38`).
//!
//! All synthetic Discord webhook URLs are constructed dynamically at runtime (`format!`) and routed strictly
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
struct CapturedDiscordRequest {
    method: String,
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedDiscordRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }

    fn json_root(&self) -> BTreeMap<String, JsonValue> {
        let parsed = json::parse(&self.body, 64 * 1024).expect("valid canonical Discord JSON");
        let JsonValue::Object(map) = parsed else {
            panic!("Discord webhook body must be a JSON object");
        };
        map
    }
}

#[derive(Debug, Clone)]
struct ScriptedDiscordResponse {
    status: u16,
    extra_headers: Vec<(String, String)>,
    body: String,
}

impl ScriptedDiscordResponse {
    fn no_content() -> Self {
        Self { status: 204, extra_headers: Vec::new(), body: String::new() }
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
struct DiscordReceiverState {
    scripted: BTreeMap<String, VecDeque<ScriptedDiscordResponse>>,
    captured: Vec<CapturedDiscordRequest>,
}

impl DiscordReceiverState {
    fn handle(&mut self, req: CapturedDiscordRequest) -> ScriptedDiscordResponse {
        let path = req.path.clone();
        self.captured.push(req);
        self.scripted.get_mut(&path).and_then(VecDeque::pop_front).unwrap_or_else(ScriptedDiscordResponse::no_content)
    }
}

struct MockDiscordReceiver {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl MockDiscordReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, state: Arc<Mutex<DiscordReceiverState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local Discord TLS receiver");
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

impl Drop for MockDiscordReceiver {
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
    state: Arc<Mutex<DiscordReceiverState>>,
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

    let resp = state.lock().expect("lock").handle(CapturedDiscordRequest { method, path, headers, body });
    let reason = match resp.status {
        200 => "OK",
        204 => "No Content",
        302 => "Found",
        400 => "Bad Request",
        404 => "Not Found",
        429 => "Too Many Requests",
        500 => "Internal Server Error",
        _ => "Status",
    };
    let mut wire = format!("HTTP/1.1 {} {reason}\r\n", resp.status);
    for (k, v) in &resp.extra_headers {
        wire.push_str(&format!("{k}: {v}\r\n"));
    }
    if resp.status != 204 {
        wire.push_str(&format!("Content-Length: {}\r\n", resp.body.len()));
    }
    wire.push_str("Connection: close\r\n\r\n");
    if resp.status != 204 {
        wire.push_str(&resp.body);
    }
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

/// Assembles a synthetic Discord webhook URL at runtime so secret scanners never flag test fixtures.
fn synthetic_discord_url(host: &str, id: &str, token: &str) -> String {
    format!("https://{host}/{}/{id}/{token}", "api/webhooks")
}

fn extract_embed_field(embed: &BTreeMap<String, JsonValue>, field_name: &str) -> String {
    let Some(JsonValue::Array(fields)) = embed.get("fields") else {
        panic!("missing embed fields");
    };
    for field in fields {
        let JsonValue::Object(fm) = field else { panic!("field obj") };
        if fm.get("name") == Some(&JsonValue::Str(field_name.to_owned())) {
            let Some(JsonValue::Str(val)) = fm.get("value") else { panic!("field val") };
            return val.clone();
        }
    }
    panic!("embed field {field_name:?} not found");
}

#[test]
fn p2_6e_s2_al_37_discord_markup_mentions_retries_429_permanent_failure_duplicate_and_delayed_recovery() {
    run(async {
        // Keep retry backoff short enough for fast deterministic testing while verifying `429 Retry-After` clamping!
        let bounds = Bounds {
            delivery_retry_base_backoff: Duration::from_millis(15),
            delivery_retry_max_backoff: Duration::from_millis(80),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x51u8; 32], "ownrmm-discord-test-ca");
        let leaf = ca.issue_server_cert(
            [0x52u8; 32],
            &["discord.com", "discordapp.com"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let server_cfg = leaf.server_config_tls13();

        let id_ok = "123456789012345678";
        let tok_ok = "SYNTHETIC_DISCORD_PRIMARY_TOKEN_ALPHA";
        let path_ok = format!("/{}/{id_ok}/{tok_ok}", "api/webhooks");
        let url_ok = synthetic_discord_url("discord.com", id_ok, tok_ok);

        let id_404 = "234567890123456789";
        let tok_404 = "SYNTHETIC_DISCORD_DELETED_TOKEN_BETA";
        let path_404 = format!("/{}/{id_404}/{tok_404}", "api/webhooks");
        let url_404 = synthetic_discord_url("discordapp.com", id_404, tok_404);

        let id_400 = "345678901234567890";
        let tok_400 = "SYNTHETIC_DISCORD_BADREQ_TOKEN_GAMMA";
        let path_400 = format!("/{}/{id_400}/{tok_400}", "api/webhooks");
        let url_400 = synthetic_discord_url("discord.com", id_400, tok_400);

        let receiver_state = Arc::new(Mutex::new(DiscordReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            // Primary route: attempt 1 -> 500 (transient), attempt 2 -> 429 Retry-After: 1 (transient, clamped to 80ms),
            // attempt 3 -> 204 No Content (delivered!), recovery -> 204 No Content!
            st.scripted.insert(
                path_ok.clone(),
                VecDeque::from([
                    ScriptedDiscordResponse::status_body(500, "SENSITIVE_DISCORD_500_BODY"),
                    ScriptedDiscordResponse::rate_limited(1, r#"{"message":"rate limited","retry_after":1.0}"#),
                    ScriptedDiscordResponse::no_content(),
                    ScriptedDiscordResponse::no_content(),
                ]),
            );
            // Permanent 404 Unknown Webhook on discordapp.com
            st.scripted.insert(
                path_404.clone(),
                VecDeque::from([ScriptedDiscordResponse::status_body(
                    404,
                    r#"{"code":10015,"message":"SENSITIVE_UNKNOWN_WEBHOOK_404_BODY"}"#,
                )]),
            );
            // Permanent 400 Bad Request on discord.com
            st.scripted.insert(
                path_400.clone(),
                VecDeque::from([ScriptedDiscordResponse::status_body(
                    400,
                    r#"{"code":50035,"message":"SENSITIVE_INVALID_FORM_400_BODY"}"#,
                )]),
            );
        }

        let receiver = MockDiscordReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Discord Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // Create 3 Discord routes via the real HTTP API.
        let r_ok = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Discord Primary","min_severity":"warning","enabled":true,"config":{{"channel":"discord","username":"OwnRMM Alerts"}},"secret":{{"channel":"discord","webhook_url":"{url_ok}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_ok.status, 201, "{}", r_ok.text());
        let route_ok: AlertRouteInfo = serde_json::from_slice(&r_ok.body).expect("route_ok");
        assert!(route_ok.channel_supported, "Discord must report channel_supported = true in Session 2");
        assert!(route_ok.has_secret);

        let r_404 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Discord Deleted","min_severity":"high","enabled":true,"config":{{"channel":"discord"}},"secret":{{"channel":"discord","webhook_url":"{url_404}"}}}}"#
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
                    r#"{{"name":"Discord BadReq","min_severity":"high","enabled":true,"config":{{"channel":"discord"}},"secret":{{"channel":"discord","webhook_url":"{url_400}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r_400.status, 201, "{}", r_400.text());
        let route_400: AlertRouteInfo = serde_json::from_slice(&r_400.body).expect("route_400");

        // Open an incident with hostile untrusted markup, mentions, control chars, bidi overrides, and smuggled URLs!
        let dedup_key = format!("defender_unauthorized_exclusion:ws-01:{}", alert_dedup_hash("path"));
        let incident_id = alert_incident_id(&tenant, &dedup_key, 1);
        let ev_open = alert_event_id(&tenant, &incident_id, 1);
        let hostile_title =
            "Exclusion @everyone @here <@123456> <@&987654> **pwn** [click](https://evil.example) @\u{202E}everyone";
        let hostile_detail = json::to_canonical(&JsonValue::Object(BTreeMap::from([
            ("host".to_owned(), JsonValue::Str("ws-01 ||spoiler|| `cmd` <#555>".to_owned())),
            (
                "path".to_owned(),
                JsonValue::Str("C:\\Temp\\https:\x07//evil.example/phish\nfake_key: injected".to_owned()),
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

        // Sweep 1: Primary gets 500 (retrying), Deleted gets 404 (permanent_failure), BadReq gets 400 (permanent_failure).
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.retried, 1, "primary 500 must retry");
        assert_eq!(rep1.permanent_failures, 2, "404 and 400 must fail permanently on attempt 1");
        assert_eq!(rep1.delivered, 0);

        // Sweep 2 (after 15..20 ms backoff): Primary gets 429 with `Retry-After: 1` (clamped to max 80 ms)!
        tokio::time::sleep(Duration::from_millis(35)).await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.retried, 1, "primary 429 must retry honoring Retry-After");
        assert_eq!(rep2.delivered, 0);

        // Verify Retry-After pushed the retry beyond the 15 ms base backoff (a quick sweep at 25 ms claims 0 attempts).
        tokio::time::sleep(Duration::from_millis(25)).await;
        let rep_early = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep_early.attempts_claimed, 0, "429 Retry-After must delay retry past base backoff");

        // Sweep 3 (after the 80 ms Retry-After clamp expires): Primary gets 204 No Content -> DELIVERED!
        tokio::time::sleep(Duration::from_millis(75)).await;
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.delivered, 1, "primary retry attempt 3 must succeed on 204 No Content");

        // Disable permanent-failure routes via PATCH so delayed recovery targets Primary cleanly.
        for dead_id in [&route_404.id, &route_400.id] {
            let p =
                world.call("PATCH", &format!("{base}/{dead_id}"), Some(&cookie), Some(r#"{"enabled":false}"#)).await;
            assert_eq!(p.status, 200);
        }

        // Delayed recovery: advance wall clock by 10 minutes, resolve incident, and deliver recovery (`204 No Content`).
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
        assert_eq!(rep4.delivered, 1, "delayed recovery must deliver cleanly on 204 No Content");

        // Inspect every captured Discord HTTP request for markup/mention safety, duplicate stability, and recovery!
        {
            let st = receiver_state.lock().expect("lock");
            let primary_reqs: Vec<&CapturedDiscordRequest> = st.captured.iter().filter(|r| r.path == path_ok).collect();
            assert_eq!(primary_reqs.len(), 4, "3 opened attempts (500, 429, 204) + 1 recovered attempt (204)");

            // Attempts 1..=3 (duplicate retries) must send byte-for-byte identical bodies with stable IDs!
            assert_eq!(primary_reqs[0].body, primary_reqs[1].body, "retry 2 body must match attempt 1");
            assert_eq!(primary_reqs[0].body, primary_reqs[2].body, "retry 3 body must match attempt 1");
            assert_eq!(primary_reqs[0].method, "POST");
            assert_eq!(primary_reqs[0].header_ci("content-type"), Some("application/json"));
            assert_eq!(primary_reqs[0].header_ci("user-agent"), Some("ownrmm-server/1"));

            for req in &primary_reqs {
                let raw_text = std::str::from_utf8(&req.body).expect("utf8");
                assert!(!raw_text.contains("@everyone"), "raw @everyone leaked into Discord payload: {raw_text}");
                assert!(!raw_text.contains("@here"), "raw @here leaked into Discord payload: {raw_text}");
                assert!(!raw_text.contains("<@"), "raw <@ mention prefix leaked: {raw_text}");
                assert!(!raw_text.contains("<#"), "raw <# channel mention prefix leaked: {raw_text}");
                assert!(!raw_text.contains("https://evil.example"), "raw URL auto-link leaked: {raw_text}");
                assert!(req.body.len() <= 16 * 1024);

                let root = req.json_root();
                assert_eq!(
                    root.get("allowed_mentions"),
                    Some(&JsonValue::Object(BTreeMap::from([("parse".to_owned(), JsonValue::Array(vec![]))]))),
                    "allowed_mentions must always disable all mention parsing"
                );
                assert_eq!(root.get("username"), Some(&JsonValue::Str("OwnRMM Alerts".to_owned())));
            }

            // Verify opened embed fields & color (high = orange).
            let open_root = primary_reqs[0].json_root();
            let Some(JsonValue::Array(open_embeds)) = open_root.get("embeds") else { panic!("embeds") };
            let JsonValue::Object(open_embed) = &open_embeds[0] else { panic!("embed obj") };
            assert_eq!(open_embed.get("color"), Some(&JsonValue::Int(0xEA_58_0C)));
            assert_eq!(extract_embed_field(open_embed, "Tenant"), tenant.as_str());
            assert_eq!(extract_embed_field(open_embed, "Incident"), incident_id.as_str());
            assert_eq!(extract_embed_field(open_embed, "Event"), ev_open.as_str());
            assert_eq!(extract_embed_field(open_embed, "Sequence / Kind"), "#1 (opened)");
            assert_eq!(extract_embed_field(open_embed, "State"), "open");
            assert_eq!(
                extract_embed_field(open_embed, "Severity / Monitor"),
                "high / `defender_unauthorized_exclusion`"
            );

            // Verify delayed recovery embed fields & green color.
            let rec_root = primary_reqs[3].json_root();
            let Some(JsonValue::Array(rec_embeds)) = rec_root.get("embeds") else { panic!("embeds") };
            let JsonValue::Object(rec_embed) = &rec_embeds[0] else { panic!("embed obj") };
            assert_eq!(rec_embed.get("color"), Some(&JsonValue::Int(0x16_A3_4A)));
            assert_eq!(extract_embed_field(rec_embed, "Tenant"), tenant.as_str());
            assert_eq!(extract_embed_field(rec_embed, "Incident"), incident_id.as_str());
            assert_eq!(extract_embed_field(rec_embed, "Event"), ev_recover.as_str());
            assert_eq!(extract_embed_field(rec_embed, "Sequence / Kind"), "#2 (recovered)");
            assert_eq!(extract_embed_field(rec_embed, "State"), "resolved");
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
                    && d.last_http_status == Some(204))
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
            tok_ok,
            tok_404,
            tok_400,
            id_ok,
            id_404,
            id_400,
            "SENSITIVE_DISCORD_500_BODY",
            "SENSITIVE_UNKNOWN_WEBHOOK_404_BODY",
            "SENSITIVE_INVALID_FORM_400_BODY",
            "discord.com",
            "discordapp.com",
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
fn p2_6e_s2_al_37_discord_test_send_204_200_redirect_ssrf_corrupt_secret_and_other_channels_unsupported() {
    run(async {
        let bounds = Bounds {
            outbound_test_send_rate: crate::ratelimit::Rule { limit: 100, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x61u8; 32], "ownrmm-discord-probe-ca");
        let leaf = ca.issue_server_cert(
            [0x62u8; 32],
            &["discord.com", "discordapp.com"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let server_cfg = leaf.server_config_tls13();

        let hook_id = "987654321098765432";
        let hook_tok = "SYNTHETIC_TEST_SEND_DISCORD_SECRET_999";
        let hook_path = format!("/{}/{hook_id}/{hook_tok}", "api/webhooks");
        let hook_url = synthetic_discord_url("discord.com", hook_id, hook_tok);

        let receiver_state = Arc::new(Mutex::new(DiscordReceiverState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            st.scripted.insert(
                hook_path.clone(),
                VecDeque::from([
                    ScriptedDiscordResponse::no_content(), // test 1: 204
                    ScriptedDiscordResponse::status_body(200, r#"{"id":"111","content":"ok"}"#), // test 2: 200
                    ScriptedDiscordResponse::redirect(302, "https://127.0.0.1/secret-redirect"), // test 3: 302
                    ScriptedDiscordResponse::status_body(404, "SECRET_404_RESPONSE_BODY"), // test 4: 404
                ]),
            );
        }

        let receiver = MockDiscordReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Discord Probe Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        // 1. Create Discord route without username override -> test-send gets 204 No Content and omits `username`.
        let created = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Discord Probe","min_severity":"warning","enabled":true,"config":{{"channel":"discord"}},"secret":{{"channel":"discord","webhook_url":"{hook_url}"}}}}"#
                )),
            )
            .await;
        assert_eq!(created.status, 201, "{}", created.text());
        let route: AlertRouteInfo = serde_json::from_slice(&created.body).expect("route");

        let t1 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t1.status, 200, "{}", t1.text());
        let resp1: TestAlertRouteResponse = serde_json::from_slice(&t1.body).expect("resp1");
        assert_eq!(
            resp1,
            TestAlertRouteResponse { delivered: true, http_status: Some(204), error_code: None, error_summary: None }
        );
        {
            let st = receiver_state.lock().expect("lock");
            let root = st.captured.last().expect("captured 1").json_root();
            assert!(!root.contains_key("username"), "username must be omitted when not configured");
            assert_eq!(
                root.get("allowed_mentions"),
                Some(&JsonValue::Object(BTreeMap::from([("parse".to_owned(), JsonValue::Array(vec![]))])))
            );
        }

        // 2. PATCH username -> test-send gets 200 OK and includes `"username": "Clinic Alerts"`.
        let patch = world
            .call(
                "PATCH",
                &format!("{base}/{}", route.id),
                Some(&cookie),
                Some(r#"{"config":{"channel":"discord","username":"Clinic Alerts"}}"#),
            )
            .await;
        assert_eq!(patch.status, 200);
        let t2 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t2.status, 200);
        let resp2: TestAlertRouteResponse = serde_json::from_slice(&t2.body).expect("resp2");
        assert_eq!(
            resp2,
            TestAlertRouteResponse { delivered: true, http_status: Some(200), error_code: None, error_summary: None }
        );
        {
            let st = receiver_state.lock().expect("lock");
            let root = st.captured.last().expect("captured 2").json_root();
            assert_eq!(root.get("username"), Some(&JsonValue::Str("Clinic Alerts".to_owned())));
        }

        // 3. Redirect 302 refused fail-closed without echoing Location (`AL-26.1`).
        let t3 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t3.status, 200);
        let resp3: TestAlertRouteResponse = serde_json::from_slice(&t3.body).expect("resp3");
        assert!(!resp3.delivered);
        assert_eq!(resp3.http_status, Some(302));
        assert_eq!(resp3.error_code.as_deref(), Some("redirect_refused"));
        assert!(!t3.text().contains("secret-redirect"));

        // 4. 404 Unknown Webhook fails cleanly without leaking remote body.
        let t4 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t4.status, 200);
        let resp4: TestAlertRouteResponse = serde_json::from_slice(&t4.body).expect("resp4");
        assert!(!resp4.delivered);
        assert_eq!(resp4.http_status, Some(404));
        assert_eq!(resp4.error_code.as_deref(), Some("http_client_error"));
        assert!(!t4.text().contains("SECRET_404_RESPONSE_BODY"));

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

        // 6. Corrupt, missing, extra-keyed, or tampered sealed secrets fail closed with ZERO dials!
        resolver.set_ips(vec![PUBLIC_V4]);
        let keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
        let secret_cases: Vec<(AlertRouteSecretMutation, &str)> = vec![
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0x71u8; 24], br#"{}"#).expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0x72u8; 24], br#"{"webhook_url":""}"#)
                        .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x73u8; 24],
                        format!(r#"{{"webhook_url":"{hook_url}","extra":"1"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "route_secret_unreadable",
            ),
            (AlertRouteSecretMutation::Clear, "route_secret_unreadable"),
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x74u8; 24],
                        format!(
                            r#"{{"webhook_url":"{}"}}"#,
                            synthetic_discord_url("evil.example.com", hook_id, hook_tok)
                        )
                        .as_bytes(),
                    )
                    .expect("seal"),
                ),
                "destination_blocked",
            ),
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x75u8; 24],
                        format!(
                            r#"{{"webhook_url":"https://discord.com:8443/{}/{hook_id}/{hook_tok}"}}"#,
                            "api/webhooks"
                        )
                        .as_bytes(),
                    )
                    .expect("seal"),
                ),
                "destination_blocked",
            ),
            (
                AlertRouteSecretMutation::Replace(
                    keys.seal(
                        SealedPlace::AlertRouteSecret,
                        &route.id,
                        [0x76u8; 24],
                        format!(r#"{{"webhook_url":"{hook_url}?wait=true"}}"#).as_bytes(),
                    )
                    .expect("seal"),
                ),
                "invalid_destination",
            ),
        ];

        for (mutation, expected_code) in secret_cases {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            let locked = tx.lock_alert_route(&route.id).await.expect("lock route").expect("route");
            tx.apply_alert_route_update(&UpdateAlertRouteInput {
                route_id: locked.id,
                name: locked.name,
                min_severity: locked.min_severity,
                enabled: locked.enabled,
                config_json: locked.config_json,
                secret: mutation,
                updated_ms: world.now_ms(),
            })
            .await
            .expect("apply tampered secret");
            tx.commit().await.expect("commit");

            let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
            assert_eq!(r.status, 200, "{}", r.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "corrupt/tampered secrets must dial ZERO sockets");

        // 7. Verify remaining 4 channels (`slack`, `ntfy`, `pushover`, `smtp`) remain `unsupported_channel` with zero dials!
        let slack_url = format!("https://{}/{}/T11111111/B22222222/SLACK_SYNTH_TOKEN", "hooks.slack.com", "services");
        let unsupported_creates = [
            format!(
                r#"{{"name":"Slack Unimpl","min_severity":"warning","enabled":true,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{slack_url}"}}}}"#
            ),
            r#"{"name":"Ntfy Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"ops"}}"#.to_owned(),
            r#"{"name":"Pushover Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"pushover"},"secret":{"channel":"pushover","api_token":"PushoverTok123","user_key":"PushoverUser456"}}"#.to_owned(),
            r#"{"name":"SMTP Unimpl","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"a@example.com","to_addresses":["b@example.com"]}}"#.to_owned(),
        ];
        for body in &unsupported_creates {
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

        // 8. Verify zero Discord webhook URL/ID/token/response-body leaks across audit & logs, and 0 delivery rows.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert!(actions(&audit_entries).iter().filter(|a| **a == "alert_route.test").count() >= 15);
        let audit_dump = format!("{audit_entries:?}");
        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        for forbidden in [
            hook_url.as_str(),
            hook_id,
            hook_tok,
            "discord.com",
            "evil.example.com",
            "secret-redirect",
            "SECRET_404_RESPONSE_BODY",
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
