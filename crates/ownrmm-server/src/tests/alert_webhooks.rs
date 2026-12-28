//! End-to-end integration tests for `P2.6e` Session 1:
//! - Alert route CRUD across all 6 channels (`webhook`, `discord`, `slack`, `ntfy`, `pushover`, `smtp`),
//!   sealed-secret encryption and zero leakage, static SSRF/validation refusals, `PATCH` no-op zero-audit
//!   semantics, `MT-16`/`AL-30.3` `InUse` deletion refusal, archived-tenant handling, and foreign-tenant `404`.
//! - Versioned `v: 1` JSON webhook adapter (`AL-30`, `AL-36`) against a hermetic real-TLS synthetic ticketing
//!   receiver proving constant-time HMAC-SHA256 verification, duplicate-delivery & retry idempotency (opens 1
//!   ticket and closes it on delayed recovery even when every event is retried), distinct incident IDs and
//!   separate tickets for the same outage across two tenants (`AL-4`), untrusted endpoint markup/mention safety
//!   (`AL-2`), and permanent failure visibility (`AL-29.5`) via `GET .../alert-routes/{id}` and
//!   `GET .../alerts/{id}/deliveries`.
//! - Two-phase synchronous `POST /api/v1/tenants/{tenant_id}/alert-routes/{route_id}/test` (`AL-34`) proving
//!   real TLS + HMAC verification, secret rotation and clearing, fail-closed `route_secret_unreadable`, DNS
//!   rebinding SSRF refusal (`destination_blocked`, zero sockets dialed), `unsupported_channel`, and
//!   `429 rate_limited` with `Retry-After` and zero audit writes.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ownrmm_db::credentials::{SealedPlace, SealingKeys};
use ownrmm_db::testing::run;
use ownrmm_db::{
    AlertEventWrite, AlertRouteSecretMutation, AlertTransitionWrite, Hold, Role, TenantScope, UpdateAlertRouteInput,
};
use ownrmm_proto::alert::{
    AlertActorKind, AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertSeverity, AlertState, alert_dedup_hash,
    alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{AlertDeliveryListResponse, AlertRouteConfig, AlertRouteInfo, Page, TestAlertRouteResponse};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::{self, Value as JsonValue};
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::pki::TestCa;
use super::world::{World, actions};
use super::{SEALING_KEYS, error_code, roomy_bounds};
use crate::delivery::{run_delivery_sweep_once, sign_webhook_payload};
use crate::entropy::new_id;
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, TcpDialer, check_allowed_ip, test_tls_config,
};
use crate::ratelimit::Rule;
use crate::state::Bounds;

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
/// Fixed wall time inside test certificate validity (`2020..2035`) and strictly before PostgreSQL `now()`.
const VALID_WALL_MS: u64 = 1_700_000_000_000;

/// Deterministic stub DNS resolver returning scripted answers (repeating the last once drained).
#[derive(Debug)]
struct ScriptedResolver {
    answers: Mutex<VecDeque<Result<Vec<IpAddr>, io::ErrorKind>>>,
    last: Mutex<Result<Vec<IpAddr>, io::ErrorKind>>,
}

impl ScriptedResolver {
    fn constant(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { answers: Mutex::new(VecDeque::new()), last: Mutex::new(Ok(ips)) })
    }

    fn set_ips(&self, ips: Vec<IpAddr>) {
        self.answers.lock().expect("lock").clear();
        *self.last.lock().expect("lock") = Ok(ips);
    }
}

impl DnsResolver for ScriptedResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        let ans = {
            let mut q = self.answers.lock().expect("lock");
            if let Some(next) = q.pop_front() { next } else { self.last.lock().expect("lock").clone() }
        };
        Box::pin(async move { ans.map_err(|kind| io::Error::new(kind, "stub dns error")) })
    }
}

/// Dialer asserting `check_allowed_ip` passed before routing to a local TLS receiver.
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
struct CapturedRequest {
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedRequest {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

/// Synthetic external ticketing receiver implementing `AL-36.3` over real TLS 1.3.
#[derive(Debug, Clone, PartialEq, Eq)]
struct SyntheticTicket {
    tenant_id: String,
    incident_id: String,
    status: &'static str,
    last_event_seq: i64,
    last_title: String,
    updates: usize,
    is_tombstone: bool,
}

#[derive(Debug, Default)]
struct TicketingState {
    seen_events: BTreeSet<(String, String)>,
    tickets: BTreeMap<(String, String), SyntheticTicket>,
    secrets_by_path: BTreeMap<String, Vec<u8>>,
    scripted_statuses: BTreeMap<String, VecDeque<(u16, String)>>,
    captured: Vec<CapturedRequest>,
    duplicate_events_ignored: usize,
    stale_events_ignored: usize,
    test_events_seen: usize,
    bad_signatures: usize,
}

impl TicketingState {
    fn process_request(&mut self, req: CapturedRequest) -> (u16, String) {
        let path = req.path.clone();
        self.captured.push(req.clone());

        // Check scripted error response that simulates e.g. HTTP 400 permanent failure before processing.
        let scripted = self.scripted_statuses.get_mut(&path).and_then(VecDeque::pop_front);

        // Verify HMAC-SHA256 if a signing secret is configured for this path (`AL-36.3`).
        if let Some(secret) = self.secrets_by_path.get(&path) {
            let expected = sign_webhook_payload(secret, &req.body);
            let matched =
                req.header_ci("X-OwnRMM-Signature-256").is_some_and(|got| ct_eq(got.as_bytes(), expected.as_bytes()));
            if !matched {
                self.bad_signatures += 1;
                return (401, "invalid signature".to_owned());
            }
        }

        // If scripted 4xx permanent failure, reject without creating a ticket.
        if let Some((status, body)) = &scripted
            && (400..500).contains(status)
        {
            return (*status, body.clone());
        }

        // Parse canonical `v: 1` webhook JSON (`AL-36.2`).
        let parsed = json::parse(&req.body, 64 * 1024).expect("valid canonical webhook JSON");
        let JsonValue::Object(map) = parsed else {
            panic!("webhook body must be a JSON object");
        };
        assert_eq!(map.get("v"), Some(&JsonValue::Int(1)));
        let is_test = matches!(map.get("test"), Some(JsonValue::Bool(true)));
        if is_test {
            self.test_events_seen += 1;
            return scripted.unwrap_or_else(|| (200, "test-ok".to_owned()));
        }

        let Some(JsonValue::Str(tenant_id)) = map.get("tenant_id") else {
            panic!("missing tenant_id");
        };
        let Some(JsonValue::Str(incident_id)) = map.get("incident_id") else {
            panic!("missing incident_id");
        };
        let Some(JsonValue::Str(event_id)) = map.get("event_id") else {
            panic!("missing event_id");
        };
        let Some(JsonValue::Int(event_seq)) = map.get("event_seq") else {
            panic!("missing event_seq");
        };
        let Some(JsonValue::Str(state)) = map.get("state") else {
            panic!("missing state");
        };
        let Some(JsonValue::Str(title)) = map.get("title") else {
            panic!("missing title");
        };

        // Deduplicate strictly by `(tenant_id, event_id)` (`AL-36.3`).
        if !self.seen_events.insert((tenant_id.clone(), event_id.clone())) {
            self.duplicate_events_ignored += 1;
            return scripted.unwrap_or_else(|| (200, "duplicate-ignored".to_owned()));
        }

        // Key tickets strictly by `(tenant_id, incident_id)` (`AL-36.3`).
        let key = (tenant_id.clone(), incident_id.clone());
        match self.tickets.get_mut(&key) {
            Some(existing) => {
                if *event_seq <= existing.last_event_seq {
                    self.stale_events_ignored += 1;
                } else {
                    existing.last_event_seq = *event_seq;
                    existing.last_title = title.clone();
                    existing.updates += 1;
                    if state == "resolved" {
                        existing.status = "closed";
                    } else {
                        existing.status = "open";
                        existing.is_tombstone = false;
                    }
                }
            }
            None => {
                if state == "resolved" {
                    // Out-of-order `recovered` before `opened`: store closed tombstone without opening a ticket.
                    self.tickets.insert(
                        key,
                        SyntheticTicket {
                            tenant_id: tenant_id.clone(),
                            incident_id: incident_id.clone(),
                            status: "closed",
                            last_event_seq: *event_seq,
                            last_title: title.clone(),
                            updates: 0,
                            is_tombstone: true,
                        },
                    );
                } else {
                    self.tickets.insert(
                        key,
                        SyntheticTicket {
                            tenant_id: tenant_id.clone(),
                            incident_id: incident_id.clone(),
                            status: "open",
                            last_event_seq: *event_seq,
                            last_title: title.clone(),
                            updates: 1,
                            is_tombstone: false,
                        },
                    );
                }
            }
        }

        // Notice: scripted 5xx returns AFTER processing, simulating transient receiver/network failure after
        // ticket mutation so retry idempotency is proven under real duplicates!
        scripted.unwrap_or_else(|| (200, "ok".to_owned()))
    }
}

struct MockTicketingWebhookReceiver {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl MockTicketingWebhookReceiver {
    async fn start(server_cfg: Arc<ServerConfig>, state: Arc<Mutex<TicketingState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local TLS receiver");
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

impl Drop for MockTicketingWebhookReceiver {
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
    state: Arc<Mutex<TicketingState>>,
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
    let path = req_line.split_whitespace().nth(1).unwrap_or("/").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }

    let (status, resp_body) = state.lock().expect("lock").process_request(CapturedRequest { path, headers, body });
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        401 => "Unauthorized",
        500 => "Internal Server Error",
        503 => "Service Unavailable",
        _ => "Status",
    };
    let response = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}",
        resp_body.len()
    );
    write_tls_plain(tcp, &mut conn, response.as_bytes()).await?;
    conn.send_close_notify();
    let _ = flush_tls(tcp, &mut conn).await;
    Ok(())
}

fn ct_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (x, y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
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

#[test]
fn p2_6e_s1_alert_route_crud_all_six_channels_sealed_secrets_ssrf_and_delete_in_use() {
    run(async {
        let bounds = Bounds { alert_routes_per_tenant: 7, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);

        let admin = world.operator("admin", true).await;
        let tenant_admin = world.operator("tadmin", false).await;
        let outsider = world.operator("outsider", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Route Clinic A").await;
        let tenant_b = world.tenant(&admin_cookie, "Route Clinic B").await;
        world.give(&tenant_a, &admin, &tenant_admin, Role::TenantAdmin).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        let tadmin_cookie = world.session(&tenant_admin).await;
        let outsider_cookie = world.session(&outsider).await;
        let base_a = format!("/api/v1/tenants/{tenant_a}/alert-routes");

        // Synthetic bearer fixtures assembled at runtime so secret scanners never false-positive on test strings.
        let webhook_secret = "WH_SIGNING_SECRET_MARKER_0123456789";
        let discord_secret_url =
            format!("https://{}/{}/123456789012345678/DISCORD_BEARER_SECRET_999", "discord.com", "api/webhooks");
        let slack_secret_url =
            format!("https://{}/{}/T11111111/B22222222/SLACK_BEARER_SECRET_888", "hooks.slack.com", "services");
        let ntfy_token = format!("{}_{}", "tk", "NTFY_BEARER_SECRET_777");
        let pushover_token = "PushoverTokenSecret666";
        let pushover_user = "PushoverUserKeySecret555";
        let smtp_password = "SMTP_PASSWORD_SECRET_444";

        // 1. Create routes for ALL 6 channels via the real HTTP API (`AL-31`–`AL-33`).
        let payloads = [
            (
                "01 Webhook",
                format!(
                    r#"{{"name":"01 Webhook","min_severity":"warning","enabled":true,"config":{{"channel":"webhook","url":"https://hooks.example.com/ownrmm"}},"secret":{{"channel":"webhook","signing_secret":"{webhook_secret}"}}}}"#
                ),
                AlertChannel::Webhook,
                true,
                true,
            ),
            (
                "02 Discord",
                format!(
                    r#"{{"name":"02 Discord","min_severity":"high","enabled":true,"config":{{"channel":"discord","username":"OwnRMM Alerts"}},"secret":{{"channel":"discord","webhook_url":"{discord_secret_url}"}}}}"#
                ),
                AlertChannel::Discord,
                true,
                true,
            ),
            (
                "03 Slack",
                format!(
                    r#"{{"name":"03 Slack","min_severity":"critical","enabled":false,"config":{{"channel":"slack"}},"secret":{{"channel":"slack","webhook_url":"{slack_secret_url}"}}}}"#
                ),
                AlertChannel::Slack,
                true,
                true,
            ),
            (
                "04 ntfy",
                format!(
                    r#"{{"name":"04 ntfy","min_severity":"info","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com/","topic":"ops_alerts"}},"secret":{{"channel":"ntfy","access_token":"{ntfy_token}"}}}}"#
                ),
                AlertChannel::Ntfy,
                true,
                true,
            ),
            (
                "05 Pushover",
                format!(
                    r#"{{"name":"05 Pushover","min_severity":"high","enabled":true,"config":{{"channel":"pushover","device":"oncall-phone","sound":"siren"}},"secret":{{"channel":"pushover","api_token":"{pushover_token}","user_key":"{pushover_user}"}}}}"#
                ),
                AlertChannel::Pushover,
                true,
                true,
            ),
            (
                "06 SMTP",
                format!(
                    r#"{{"name":"06 SMTP","min_severity":"warning","enabled":true,"config":{{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"alerts@example.com","to_addresses":["ops@example.com"],"username":"mailer"}},"secret":{{"channel":"smtp","password":"{smtp_password}"}}}}"#
                ),
                AlertChannel::Smtp,
                true,
                true,
            ),
        ];

        let mut created_ids = Vec::new();
        for (name, body, expected_ch, expected_supported, expected_has_secret) in &payloads {
            let reply = world.call("POST", &base_a, Some(&tadmin_cookie), Some(body)).await;
            assert_eq!(reply.status, 201, "create {name}: {}", reply.text());
            let info: AlertRouteInfo = serde_json::from_slice(&reply.body).expect("AlertRouteInfo");
            assert_eq!(info.name, *name);
            assert_eq!(info.channel, *expected_ch);
            assert_eq!(info.channel_supported, *expected_supported);
            assert_eq!(info.has_secret, *expected_has_secret);
            if *expected_ch == AlertChannel::Ntfy {
                assert_eq!(
                    info.config,
                    AlertRouteConfig::Ntfy {
                        server_url: "https://ntfy.example.com".to_owned(),
                        topic: "ops_alerts".to_owned(),
                    }
                );
            }
            created_ids.push(info.id);
        }
        let webhook_route_id = created_ids[0].clone();
        let smtp_route_id = created_ids[5].clone();

        // 2. Verify secrets are encrypted in PostgreSQL (no plaintext in `secret_sealed` or `config`) and never
        //    echoed in API list/detail responses, audit events, or server logs (`TM-34`, `AL-28`).
        let all_secret_markers = [
            webhook_secret,
            discord_secret_url.as_str(),
            "DISCORD_BEARER_SECRET_999",
            slack_secret_url.as_str(),
            "SLACK_BEARER_SECRET_888",
            ntfy_token.as_str(),
            pushover_token,
            pushover_user,
            smtp_password,
        ];
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            for route_id in &created_ids {
                let target = tx.get_alert_route_for_test(route_id).await.expect("query route").expect("route row");
                let sealed = target.secret_sealed.as_ref().expect("sealed bytes present");
                assert!(sealed.bytes.len() >= 40);
                for marker in &all_secret_markers {
                    assert!(!target.config_json.contains(marker), "config leaked secret {marker}");
                    assert!(
                        !sealed.bytes.windows(marker.len()).any(|w| w == marker.as_bytes()),
                        "secret_sealed contained plaintext {marker}"
                    );
                }
            }
            tx.commit().await.expect("commit");
        }

        // Exact-page-size pagination (`limit=6` returns `next_cursor: null`; `limit=4` paginates cleanly).
        let list_all = world.call("GET", &format!("{base_a}?limit=6"), Some(&tadmin_cookie), None).await;
        assert_eq!(list_all.status, 200);
        for marker in &all_secret_markers {
            assert!(!list_all.text().contains(marker), "GET list leaked {marker}");
        }
        let page_all: Page<AlertRouteInfo> = serde_json::from_slice(&list_all.body).expect("Page");
        assert_eq!(page_all.items.len(), 6);
        assert!(page_all.next_cursor.is_none(), "exact 6-of-6 page must have null next_cursor");

        let list_p1 = world.call("GET", &format!("{base_a}?limit=4"), Some(&tadmin_cookie), None).await;
        assert_eq!(list_p1.status, 200);
        let p1: Page<AlertRouteInfo> = serde_json::from_slice(&list_p1.body).expect("p1");
        assert_eq!(p1.items.len(), 4);
        let cursor = p1.next_cursor.expect("cursor for remaining 2");
        let list_p2 = world.call("GET", &format!("{base_a}?after={cursor}&limit=4"), Some(&tadmin_cookie), None).await;
        assert_eq!(list_p2.status, 200);
        let p2: Page<AlertRouteInfo> = serde_json::from_slice(&list_p2.body).expect("p2");
        assert_eq!(p2.items.len(), 2);
        assert!(p2.next_cursor.is_none());

        // Foreign tenant outsider gets 404 on every route (`MT-65`).
        assert_eq!(world.call("GET", &base_a, Some(&outsider_cookie), None).await.status, 404);
        assert_eq!(
            world.call("GET", &format!("{base_a}/{webhook_route_id}"), Some(&outsider_cookie), None).await.status,
            404
        );

        // 3. Static SSRF, validation, duplicate name, and per-tenant cap refusals (`AL-31`, `AL-33`).
        for bad_create in [
            // SSRF & scheme refusals
            r#"{"name":"Bad1","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"http://hooks.example.com/x"}}"#,
            r#"{"name":"Bad2","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://127.0.0.1/x"}}"#,
            r#"{"name":"Bad3","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://169.254.169.254/latest"}}"#,
            r#"{"name":"Bad4","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://100.64.0.1/tailnet"}}"#,
            r#"{"name":"Bad5","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://[::1]/loopback"}}"#,
            r#"{"name":"Bad6","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://localhost/local"}}"#,
            r#"{"name":"Bad7","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://user:pass@hooks.example.com/x"}}"#,
            r#"{"name":"Bad8","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://hooks.example.com:5432/pg"}}"#,
            // Missing required secret on discord/slack/pushover
            r#"{"name":"Bad9","min_severity":"warning","enabled":true,"config":{"channel":"discord"}}"#,
            r#"{"name":"Bad10","min_severity":"warning","enabled":true,"config":{"channel":"slack"}}"#,
            r#"{"name":"Bad11","min_severity":"warning","enabled":true,"config":{"channel":"pushover"}}"#,
            // SMTP plaintext port 25 and username without password
            r#"{"name":"Bad12","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.com","port":25,"tls_mode":"starttls","from_address":"a@example.com","to_addresses":["b@example.com"]}}"#,
            r#"{"name":"Bad13","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"a@example.com","to_addresses":["b@example.com"],"username":"u"}}"#,
            // Channel mismatch between config and secret
            r#"{"name":"Bad14","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://hooks.example.com/x"},"secret":{"channel":"ntfy","access_token":"tok"}}"#,
        ] {
            let r = world.call("POST", &base_a, Some(&tadmin_cookie), Some(bad_create)).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "expected 400 for {bad_create}");
        }
        // Empty struct variant unknown-field refusal (`Slack {}`)
        let bad_slack_extra = format!(
            r#"{{"name":"Bad15","min_severity":"warning","enabled":true,"config":{{"channel":"slack","extra":1}},"secret":{{"channel":"slack","webhook_url":"{slack_secret_url}"}}}}"#
        );
        let r = world.call("POST", &base_a, Some(&tadmin_cookie), Some(&bad_slack_extra)).await;
        assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "expected 400 for Bad15");

        // Duplicate name -> 409 conflict.
        let dup = world
            .call(
                "POST",
                &base_a,
                Some(&tadmin_cookie),
                Some(r#"{"name":"01 Webhook","min_severity":"warning","enabled":true,"config":{"channel":"webhook","url":"https://hooks.example.com/dup"}}"#),
            )
            .await;
        assert_eq!((dup.status, error_code(&dup).as_str()), (409, "conflict"));

        // 7th route succeeds, 8th route hits `alert_routes_per_tenant = 7` -> 409 conflict.
        let r7 = world
            .call(
                "POST",
                &base_a,
                Some(&tadmin_cookie),
                Some(r#"{"name":"07 Extra Webhook","min_severity":"info","enabled":false,"config":{"channel":"webhook","url":"https://hooks.example.com/7"}}"#),
            )
            .await;
        assert_eq!(r7.status, 201);
        let route7: AlertRouteInfo = serde_json::from_slice(&r7.body).expect("route7");
        let r8 = world
            .call(
                "POST",
                &base_a,
                Some(&tadmin_cookie),
                Some(r#"{"name":"08 Over Cap","min_severity":"info","enabled":false,"config":{"channel":"webhook","url":"https://hooks.example.com/8"}}"#),
            )
            .await;
        assert_eq!((r8.status, error_code(&r8).as_str()), (409, "conflict"));

        // 4. PATCH no-op writes 0 audit entries & preserves updated_ms (`MT-72`, Q-87 finding #4).
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        world.wall().advance_ms(5_000);
        let noop_patch = world
            .call(
                "PATCH",
                &format!("{base_a}/{}", route7.id),
                Some(&tadmin_cookie),
                Some(r#"{"name":"07 Extra Webhook","enabled":false,"config":{"channel":"webhook","url":"https://hooks.example.com/7"},"secret_update":{"action":"clear"}}"#),
            )
            .await;
        assert_eq!(noop_patch.status, 200, "{}", noop_patch.text());
        let noop_info: AlertRouteInfo = serde_json::from_slice(&noop_patch.body).expect("noop");
        assert_eq!(noop_info.updated_ms, route7.updated_ms, "no-op PATCH must preserve updated_ms");
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before, "no-op PATCH writes 0 audit");

        // Invalid PATCH bodies: empty `{}`, explicit `null`, channel switch, clearing required secret, clearing SMTP password while username set, query string.
        for bad_patch in [
            "{}",
            r#"{"name":null}"#,
            r#"{"enabled":null}"#,
            r#"{"config":{"channel":"slack"}}"#,
            r#"{"secret_update":{"action":"keep","extra":1}}"#,
        ] {
            let r = world
                .call("PATCH", &format!("{base_a}/{webhook_route_id}"), Some(&tadmin_cookie), Some(bad_patch))
                .await;
            assert_eq!(r.status, 400, "expected 400 for PATCH {bad_patch}");
        }
        assert_eq!(
            world
                .call(
                    "PATCH",
                    &format!("{base_a}/{}", created_ids[1]),
                    Some(&tadmin_cookie),
                    Some(r#"{"secret_update":{"action":"clear"}}"#),
                )
                .await
                .status,
            400,
            "cannot clear required Discord secret"
        );
        assert_eq!(
            world
                .call(
                    "PATCH",
                    &format!("{base_a}/{smtp_route_id}"),
                    Some(&tadmin_cookie),
                    Some(r#"{"secret_update":{"action":"clear"}}"#),
                )
                .await
                .status,
            400,
            "cannot clear SMTP password while username is set"
        );
        assert_eq!(
            world
                .call(
                    "PATCH",
                    &format!("{base_a}/{webhook_route_id}?extra=1"),
                    Some(&tadmin_cookie),
                    Some(r#"{"enabled":false}"#),
                )
                .await
                .status,
            400
        );

        // Real PATCH updates fields, writes `alert_route.update` with sorted `changed_fields` and zero secrets.
        let real_patch = world
            .call(
                "PATCH",
                &format!("{base_a}/{webhook_route_id}"),
                Some(&tadmin_cookie),
                Some(r#"{"name":"01 Webhook Renamed","min_severity":"high","secret_update":{"action":"replace","secret":{"channel":"webhook","signing_secret":"ROTATED_SECRET_XYZ"}}}"#),
            )
            .await;
        assert_eq!(real_patch.status, 200, "{}", real_patch.text());
        assert!(!real_patch.text().contains("ROTATED_SECRET_XYZ"));
        let audit_after = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(audit_after.len(), audit_before + 1);
        let last_audit = audit_after.last().expect("audit");
        assert_eq!(last_audit.entry.action, "alert_route.update");
        assert_eq!(
            last_audit.entry.detail.get("changed_fields"),
            Some(&JsonValue::Array(vec![
                JsonValue::Str("min_severity".to_owned()),
                JsonValue::Str("name".to_owned()),
                JsonValue::Str("secret".to_owned()),
            ]))
        );

        // 5. DELETE unreferenced route7 -> 204; DELETE webhook_route_id referenced by alert_deliveries -> 409 (`MT-16`, `AL-30.3`).
        let del7 = world.call("DELETE", &format!("{base_a}/{}", route7.id), Some(&tadmin_cookie), None).await;
        assert_eq!(del7.status, 204);
        assert_eq!(world.call("GET", &format!("{base_a}/{}", route7.id), Some(&tadmin_cookie), None).await.status, 404);

        // Seed an alert and fan out one delivery referencing `webhook_route_id`.
        let alert_id = new_id().expect("alert id");
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let now_ms = world.now_ms();
            let ev_id = alert_event_id(&tenant_a, &alert_id, 1);
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:delref:{alert_id}"),
                    severity: AlertSeverity::Critical,
                    title: "Disk critical".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(now_ms.saturating_sub(1_000)),
                },
                &[AlertEventWrite {
                    id: ev_id,
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: now_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                now_ms,
            )
            .await
            .expect("open alert");
            let fanout = tx.fanout_alert_deliveries(&alert_id, now_ms, 5, 1000).await.expect("fanout");
            assert!(fanout.queued >= 1);
            tx.commit().await.expect("commit");
        }
        let del_in_use =
            world.call("DELETE", &format!("{base_a}/{webhook_route_id}"), Some(&tadmin_cookie), None).await;
        assert_eq!((del_in_use.status, error_code(&del_in_use).as_str()), (409, "conflict"));

        // 6. Archive tenant_a: super_admin can still read GET routes/deliveries (`200`), but POST/PATCH/DELETE/test
        //    answer `409 conflict`; tenant_admin gets `404` on everything (`MT-7`, `AL-34.1`).
        let fresh_admin = world.session(&admin).await;
        let arch =
            world.call("POST", &format!("/api/v1/tenants/{tenant_a}/archive"), Some(&fresh_admin), Some("{}")).await;
        assert_eq!(arch.status, 200);

        assert_eq!(world.call("GET", &base_a, Some(&fresh_admin), None).await.status, 200);
        assert_eq!(
            world.call("GET", &format!("{base_a}/{webhook_route_id}"), Some(&fresh_admin), None).await.status,
            200
        );
        assert_eq!(
            world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_a}/alerts/{alert_id}/deliveries"),
                    Some(&fresh_admin),
                    None
                )
                .await
                .status,
            200
        );
        assert_eq!(
            world
                .call("POST", &format!("{base_a}/{webhook_route_id}/test"), Some(&fresh_admin), Some("{}"))
                .await
                .status,
            409
        );
        assert_eq!(
            world
                .call(
                    "PATCH",
                    &format!("{base_a}/{webhook_route_id}"),
                    Some(&fresh_admin),
                    Some(r#"{"enabled":false}"#)
                )
                .await
                .status,
            409
        );
        assert_eq!(
            world.call("DELETE", &format!("{base_a}/{webhook_route_id}"), Some(&fresh_admin), None).await.status,
            409
        );
        assert_eq!(world.call("GET", &base_a, Some(&tadmin_cookie), None).await.status, 404);
        assert_eq!(
            world
                .call("POST", &format!("{base_a}/{webhook_route_id}/test"), Some(&tadmin_cookie), Some("{}"))
                .await
                .status,
            404
        );

        // Audit log and server log lines contain zero secret markers (`TM-34`, `AL-28`).
        let all_audit = world.tenant_audit(&tenant_a, &admin).await;
        let audit_dump = format!("{all_audit:?}");
        let log_dump = world.server.log.lines().join("\n");
        for marker in all_secret_markers.iter().chain(&["ROTATED_SECRET_XYZ"]) {
            assert!(!audit_dump.contains(marker), "audit leaked {marker}");
            assert!(!log_dump.contains(marker), "server log leaked {marker}");
        }

        owned.stop().await;
    });
}

#[test]
fn p2_6e_s1_webhook_synthetic_ticketing_receiver_idempotent_retries_multi_tenant_markup_and_delayed_recovery() {
    run(async {
        let bounds = Bounds {
            delivery_retry_base_backoff: Duration::from_secs(60),
            delivery_retry_max_backoff: Duration::from_secs(600),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x31u8; 32], "ownrmm-webhook-test-ca");
        let leaf = ca.issue_server_cert([0x32u8; 32], &["tickets.example.com"], &[], "200101000000Z", "350101000000Z");
        let server_cfg = leaf.server_config_tls13();

        let secret_a = b"tenant-a-webhook-hmac-secret-0123456789";
        let secret_b = b"tenant-b-webhook-hmac-secret-9876543210";

        let receiver_state = Arc::new(Mutex::new(TicketingState::default()));
        {
            let mut st = receiver_state.lock().expect("lock");
            st.secrets_by_path.insert("/tenant-a".to_owned(), secret_a.to_vec());
            st.secrets_by_path.insert("/tenant-b".to_owned(), secret_b.to_vec());
            // Script transient failures AFTER processing on both `opened` and `recovered` for Tenant A!
            st.scripted_statuses.insert(
                "/tenant-a".to_owned(),
                VecDeque::from([
                    (503, "transient-after-open".to_owned()),
                    (200, "retry-open-ok".to_owned()),
                    (500, "transient-after-recover".to_owned()),
                    (200, "retry-recover-ok".to_owned()),
                ]),
            );
            // Script a permanent HTTP 400 with sensitive response body on `/perm-fail`.
            st.scripted_statuses.insert(
                "/perm-fail".to_owned(),
                VecDeque::from([(400, "SENSITIVE_RECEIVER_BODY_DO_NOT_LEAK".to_owned())]),
            );
        }

        let receiver = MockTicketingWebhookReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Clinic Alpha").await;
        let tenant_b = world.tenant(&admin_cookie, "Clinic Beta").await;

        // Create signed webhook routes for Tenant A, Tenant B, and a permanent-fail route on Tenant A via HTTP API.
        let r_a = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alert-routes"),
                Some(&admin_cookie),
                Some(&format!(
                    r#"{{"name":"Ticketing A","min_severity":"warning","enabled":true,"config":{{"channel":"webhook","url":"https://tickets.example.com/tenant-a"}},"secret":{{"channel":"webhook","signing_secret":"{}"}}}}"#,
                    std::str::from_utf8(secret_a).expect("utf8")
                )),
            )
            .await;
        assert_eq!(r_a.status, 201, "{}", r_a.text());
        let route_a: AlertRouteInfo = serde_json::from_slice(&r_a.body).expect("route_a");

        let r_perm = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alert-routes"),
                Some(&admin_cookie),
                Some(r#"{"name":"PermFail A","min_severity":"high","enabled":true,"config":{"channel":"webhook","url":"https://tickets.example.com/perm-fail"}}"#),
            )
            .await;
        assert_eq!(r_perm.status, 201, "{}", r_perm.text());
        let route_perm: AlertRouteInfo = serde_json::from_slice(&r_perm.body).expect("route_perm");

        let r_b = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_b}/alert-routes"),
                Some(&admin_cookie),
                Some(&format!(
                    r#"{{"name":"Ticketing B","min_severity":"warning","enabled":true,"config":{{"channel":"webhook","url":"https://tickets.example.com/tenant-b"}},"secret":{{"channel":"webhook","signing_secret":"{}"}}}}"#,
                    std::str::from_utf8(secret_b).expect("utf8")
                )),
            )
            .await;
        assert_eq!(r_b.status, 201, "{}", r_b.text());

        // Identical logical outage at Tenant A and Tenant B (`disk_space` on `C:\`) with untrusted markup & mentions!
        let dedup_key = format!("disk_space:shared-disk:{}", alert_dedup_hash("C:\\"));
        let incident_a = alert_incident_id(&tenant_a, &dedup_key, 1);
        let incident_b = alert_incident_id(&tenant_b, &dedup_key, 1);
        assert_ne!(incident_a, incident_b, "AL-4: same outage at second tenant MUST produce distinct incident_id");

        let markup_title = "Disk <script>alert(1)</script> @everyone <!channel> **C:\\** \"low\"";
        let markup_detail = json::to_canonical(&JsonValue::Object(BTreeMap::from([
            ("host".to_owned(), JsonValue::Str("ws-01 <img src=x onerror=1> @here".to_owned())),
            ("mount".to_owned(), JsonValue::Str("C:\\Users\\<@&999>\\line1\nline2".to_owned())),
            ("free_kib".to_owned(), JsonValue::Int(2048)),
        ])));
        let markup_detail_str = String::from_utf8(markup_detail).expect("utf8");

        let past_ms = 1_700_000_000_000u64;
        let ev_a_open = alert_event_id(&tenant_a, &incident_a, 1);
        let ev_b_open = alert_event_id(&tenant_b, &incident_b, 1);

        for (tid, inc, ev) in [(&tenant_a, &incident_a, &ev_a_open), (&tenant_b, &incident_b, &ev_b_open)] {
            let scope = TenantScope::for_operator(&world.db, &admin.id, tid).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: inc.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup_key.clone(),
                    severity: AlertSeverity::High,
                    title: markup_title.to_owned(),
                    detail_json: markup_detail_str.clone(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(past_ms),
                },
                &[AlertEventWrite {
                    id: ev.clone(),
                    alert_id: inc.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: markup_detail_str.clone(),
                    occurred_ms: past_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                past_ms,
            )
            .await
            .expect("open alert");
            tx.commit().await.expect("commit");
        }

        let (_stop_tx, stop_rx) = watch::channel(false);

        // Sweep 1: Tenant A `/tenant-a` gets 503 (retrying after opening ticket), `/perm-fail` gets 400 (permanent_failure),
        //          Tenant B `/tenant-b` gets 200 (delivered, opens its own separate ticket).
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.delivered, 1, "Tenant B delivered on attempt 1");
        assert_eq!(rep1.retried, 1, "Tenant A scheduled for retry after 503");
        assert_eq!(rep1.permanent_failures, 1, "PermFail A failed permanently on HTTP 400");

        // The retry becomes due, and Sweep 2 runs -> Tenant A retries the EXACT same event_id -> 200!
        world.database.make_alert_retry_due().await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.delivered, 1, "Tenant A retry succeeded");

        // Verify Tenant A has 1 open ticket (deduplicated retry) and Tenant B has its own separate 1 open ticket!
        {
            let st = receiver_state.lock().expect("lock");
            assert_eq!(st.bad_signatures, 0, "every webhook carried a valid HMAC-SHA256 signature");
            assert_eq!(st.tickets.len(), 2, "one ticket for Tenant A + one distinct ticket for Tenant B");
            assert_eq!(
                st.duplicate_events_ignored, 1,
                "retried opened event was deduplicated by (tenant_id, event_id)"
            );
            let ticket_a =
                st.tickets.get(&(tenant_a.as_str().to_owned(), incident_a.as_str().to_owned())).expect("ticket A");
            let ticket_b =
                st.tickets.get(&(tenant_b.as_str().to_owned(), incident_b.as_str().to_owned())).expect("ticket B");
            assert_eq!(ticket_a.status, "open");
            assert_eq!(ticket_b.status, "open");
            assert_eq!(ticket_a.last_title, markup_title, "markup/mentions preserved faithfully as plain JSON string");
        }

        // Disable `PermFail A` via HTTP PATCH so recovery targets `Ticketing A` cleanly.
        let disable_perm = world
            .call(
                "PATCH",
                &format!("/api/v1/tenants/{tenant_a}/alert-routes/{}", route_perm.id),
                Some(&admin_cookie),
                Some(r#"{"enabled":false}"#),
            )
            .await;
        assert_eq!(disable_perm.status, 200, "{}", disable_perm.text());

        // Delayed recovery on Tenant A (advance wall clock by 10 minutes, then resolve incident_a).
        world.wall().advance_ms(600_000);
        let recover_ms = past_ms + 600_000;
        let ev_a_recover = alert_event_id(&tenant_a, &incident_a, 2);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: incident_a.clone(),
                    reason: ownrmm_proto::alert::AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(recover_ms),
                    clear_notify: false,
                    delivery_watermark_seq: 1,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: ev_a_recover.clone(),
                    alert_id: incident_a.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"free_kib":90000}"#.to_owned(),
                    occurred_ms: recover_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                recover_ms,
            )
            .await
            .expect("resolve alert A");
            tx.commit().await.expect("commit resolve A");
        }

        // Sweep 3: recovery attempt #1 -> receiver closes ticket A, returns 500 (transient).
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.retried, 1, "recovery attempt 1 retried on 500");

        // Sweep 4: recovery attempt #2 -> receiver deduplicates event_seq 2, returns 200!
        world.database.make_alert_retry_due().await;
        let rep4 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep4.delivered, 1, "recovery retry succeeded");

        // Explicit duplicate + out-of-order stale replay + out-of-order tombstone check on the synthetic receiver (`AL-36.3`).
        {
            let mut st = receiver_state.lock().expect("lock");
            let opened_req = st.captured.iter().find(|r| r.path == "/tenant-a").expect("opened req").clone();
            // Replay exact duplicate opened event -> ignored, ticket stays closed!
            let (dup_status, _) = st.process_request(opened_req);
            assert_eq!(dup_status, 200);

            // Simulate out-of-order `recovered` (seq=2) arriving BEFORE `opened` (seq=1) for a brand-new incident:
            let ooo_inc = new_id().expect("inc");
            let ooo_ev2 = alert_event_id(&tenant_a, &ooo_inc, 2);
            let ooo_ev1 = alert_event_id(&tenant_a, &ooo_inc, 1);
            let make_req = |ev: &Id, seq: i64, kind: &str, state: &str| {
                let body = json::to_canonical(&JsonValue::Object(BTreeMap::from([
                    ("detail".to_owned(), JsonValue::Object(BTreeMap::new())),
                    ("event_id".to_owned(), JsonValue::Str(ev.as_str().to_owned())),
                    ("event_kind".to_owned(), JsonValue::Str(kind.to_owned())),
                    ("event_seq".to_owned(), JsonValue::Int(seq)),
                    ("flapping".to_owned(), JsonValue::Bool(false)),
                    ("incident_id".to_owned(), JsonValue::Str(ooo_inc.as_str().to_owned())),
                    ("kind".to_owned(), JsonValue::Str("disk_space".to_owned())),
                    ("occurred_ms".to_owned(), JsonValue::Int(i64::try_from(recover_ms).expect("i64"))),
                    ("severity".to_owned(), JsonValue::Str("high".to_owned())),
                    ("state".to_owned(), JsonValue::Str(state.to_owned())),
                    ("tenant_id".to_owned(), JsonValue::Str(tenant_a.as_str().to_owned())),
                    ("test".to_owned(), JsonValue::Bool(false)),
                    ("title".to_owned(), JsonValue::Str("OOO".to_owned())),
                    ("v".to_owned(), JsonValue::Int(1)),
                ])));
                let sig = sign_webhook_payload(secret_a, &body);
                CapturedRequest {
                    path: "/tenant-a".to_owned(),
                    headers: vec![("x-ownrmm-signature-256".to_owned(), sig)],
                    body,
                }
            };
            assert_eq!(st.process_request(make_req(&ooo_ev2, 2, "recovered", "resolved")).0, 200);
            assert_eq!(st.process_request(make_req(&ooo_ev1, 1, "opened", "open")).0, 200);

            let ticket_a =
                st.tickets.get(&(tenant_a.as_str().to_owned(), incident_a.as_str().to_owned())).expect("ticket A");
            let ticket_b =
                st.tickets.get(&(tenant_b.as_str().to_owned(), incident_b.as_str().to_owned())).expect("ticket B");
            let ooo_ticket =
                st.tickets.get(&(tenant_a.as_str().to_owned(), ooo_inc.as_str().to_owned())).expect("tombstone");

            assert_eq!(ticket_a.status, "closed", "Tenant A ticket closed cleanly on recovery despite retries");
            assert_eq!(ticket_a.last_event_seq, 2);
            assert_eq!(ticket_a.updates, 2, "exactly 1 open + 1 close despite 4+ deliveries");
            assert_eq!(ticket_b.status, "open", "Tenant B ticket untouched by Tenant A recovery");
            assert!(
                ooo_ticket.is_tombstone && ooo_ticket.status == "closed",
                "late opened never creates zombie ticket"
            );
            assert_eq!(st.bad_signatures, 0);
        }

        // Inspect deliveries & route health via real operator HTTP API (`GET .../alerts/{id}/deliveries`, `GET .../alert-routes/{id}`).
        let del_resp = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/alerts/{incident_a}/deliveries"),
                Some(&admin_cookie),
                None,
            )
            .await;
        assert_eq!(del_resp.status, 200, "{}", del_resp.text());
        assert!(!del_resp.text().contains("SENSITIVE_RECEIVER_BODY_DO_NOT_LEAK"));
        assert!(!del_resp.text().contains("tickets.example.com"));
        let deliveries: AlertDeliveryListResponse = serde_json::from_slice(&del_resp.body).expect("deliveries");
        assert!(!deliveries.truncated);
        assert_eq!(deliveries.deliveries.len(), 3, "opened->Ticketing A, opened->PermFail A, recovered->Ticketing A");
        assert!(deliveries.deliveries.iter().any(|d| d.alert_route_id == route_perm.id
            && d.status == AlertDeliveryStatus::PermanentFailure
            && d.last_http_status == Some(400)
            && d.last_error_code.as_deref() == Some("http_client_error")));
        assert_eq!(
            deliveries
                .deliveries
                .iter()
                .filter(|d| d.alert_route_id == route_a.id && d.status == AlertDeliveryStatus::Delivered)
                .count(),
            2
        );

        let route_a_get = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/alert-routes/{}", route_a.id), Some(&admin_cookie), None)
            .await;
        let route_a_info: AlertRouteInfo = serde_json::from_slice(&route_a_get.body).expect("route_a_info");
        assert_eq!(route_a_info.last_delivery_status.as_deref(), Some("delivered"));
        assert_eq!(route_a_info.consecutive_failures, 0);
        assert_eq!(route_a_info.permanent_failure_count, 0);

        let route_perm_get = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/alert-routes/{}", route_perm.id),
                Some(&admin_cookie),
                None,
            )
            .await;
        let route_perm_info: AlertRouteInfo = serde_json::from_slice(&route_perm_get.body).expect("route_perm_info");
        assert_eq!(route_perm_info.last_delivery_status.as_deref(), Some("permanent_failure"));
        assert_eq!(route_perm_info.permanent_failure_count, 1);
        assert_eq!(route_perm_info.last_error_code.as_deref(), Some("http_client_error"));
        assert!(!route_perm_get.text().contains("SENSITIVE_RECEIVER_BODY_DO_NOT_LEAK"));

        owned.stop().await;
    });
}

#[test]
fn p2_6e_s1_test_send_route_tls_hmac_rotation_clear_ssrf_rebinding_and_rate_limits() {
    run(async {
        let bounds = Bounds { outbound_test_send_rate: Rule { limit: 6, window_ms: 60_000 }, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let ca = TestCa::generate([0x41u8; 32], "ownrmm-probe-test-ca");
        let leaf = ca.issue_server_cert([0x42u8; 32], &["probe.example.com"], &[], "200101000000Z", "350101000000Z");
        let server_cfg = leaf.server_config_tls13();

        let receiver_state = Arc::new(Mutex::new(TicketingState::default()));
        let receiver = MockTicketingWebhookReceiver::start(server_cfg, Arc::clone(&receiver_state)).await;
        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(&ca, world.wall().clone(), resolver.clone(), dialer.clone());
        world.state().0.delivery.set_outbound(client);

        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Probe Clinic").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before_tests = world.server.log.lines().len();

        let secret1 = "PROBE_SECRET_V1_AABBCC";
        let secret2 = "PROBE_SECRET_V2_DDEEFF";

        // 1. Create signed webhook route and test-send -> 200 OK, HMAC matches secret1, 0 alert_deliveries rows, 1 audit entry.
        let created = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Probe Hook","min_severity":"warning","enabled":true,"config":{{"channel":"webhook","url":"https://probe.example.com/test-hook"}},"secret":{{"channel":"webhook","signing_secret":"{secret1}"}}}}"#
                )),
            )
            .await;
        assert_eq!(created.status, 201);
        let route: AlertRouteInfo = serde_json::from_slice(&created.body).expect("route");

        let t1 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t1.status, 200, "{}", t1.text());
        let resp1: TestAlertRouteResponse = serde_json::from_slice(&t1.body).expect("resp1");
        assert_eq!(
            resp1,
            TestAlertRouteResponse { delivered: true, http_status: Some(200), error_code: None, error_summary: None }
        );
        {
            let st = receiver_state.lock().expect("lock");
            assert_eq!(st.test_events_seen, 1);
            let req = st.captured.last().expect("captured");
            let sig = req.header_ci("X-OwnRMM-Signature-256").expect("signature header present");
            assert_eq!(sig, sign_webhook_payload(secret1.as_bytes(), &req.body));
        }

        // 2. Rotate secret via PATCH -> test-send immediately signs with secret2!
        let rot = world
            .call(
                "PATCH",
                &format!("{base}/{}", route.id),
                Some(&cookie),
                Some(&format!(
                    r#"{{"secret_update":{{"action":"replace","secret":{{"channel":"webhook","signing_secret":"{secret2}"}}}}}}"#
                )),
            )
            .await;
        assert_eq!(rot.status, 200);
        let t2 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t2.status, 200);
        {
            let st = receiver_state.lock().expect("lock");
            let req = st.captured.last().expect("captured");
            let sig = req.header_ci("X-OwnRMM-Signature-256").expect("rotated signature");
            assert_eq!(sig, sign_webhook_payload(secret2.as_bytes(), &req.body));
            assert_ne!(sig, sign_webhook_payload(secret1.as_bytes(), &req.body));
        }

        // 3. Clear secret via PATCH -> test-send omits X-OwnRMM-Signature-256!
        let clr = world
            .call(
                "PATCH",
                &format!("{base}/{}", route.id),
                Some(&cookie),
                Some(r#"{"secret_update":{"action":"clear"}}"#),
            )
            .await;
        assert_eq!(clr.status, 200);
        let t3 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t3.status, 200);
        {
            let st = receiver_state.lock().expect("lock");
            let req = st.captured.last().expect("captured");
            assert!(req.header_ci("X-OwnRMM-Signature-256").is_none(), "cleared secret sends no signature");
        }

        // 4. DNS rebinding to loopback / metadata / CGNAT / IPv6 loopback -> destination_blocked with ZERO sockets dialed!
        let dials_before_ssrf = dialer.dials();
        for blocked_ip in [
            IpAddr::V4(Ipv4Addr::LOCALHOST),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
            IpAddr::V4(Ipv4Addr::new(100, 64, 1, 1)),
            IpAddr::V6(Ipv6Addr::LOCALHOST),
        ] {
            resolver.set_ips(vec![blocked_ip]);
            // Run just 2 of these via HTTP inside our 6-request rate limit window:
            if matches!(blocked_ip, IpAddr::V4(v4) if v4 == Ipv4Addr::LOCALHOST || v4 == Ipv4Addr::new(169, 254, 169, 254))
            {
                let r = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
                assert_eq!(r.status, 200, "{}", r.text());
                let tr: TestAlertRouteResponse = serde_json::from_slice(&r.body).expect("tr");
                assert!(!tr.delivered);
                assert_eq!(tr.error_code.as_deref(), Some("destination_blocked"));
                assert!(!r.text().contains(&blocked_ip.to_string()), "IP leaked in test response");
                assert!(!r.text().contains("probe.example.com"), "host leaked in test response");
            }
        }
        assert_eq!(dialer.dials(), dials_before_ssrf, "SSRF rebinding must dial ZERO sockets");

        // 5. Corrupted non-null `secret_sealed` (missing `"signing_secret"`) fails closed as `route_secret_unreadable`
        //    (never silently downgrading to unsigned webhook, Q-87 finding #5).
        resolver.set_ips(vec![PUBLIC_V4]);
        {
            let keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
            let bad_sealed = keys.seal(SealedPlace::AlertRouteSecret, &route.id, [0x77u8; 24], br#"{}"#).expect("seal");
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            let locked = tx.lock_alert_route(&route.id).await.expect("lock route").expect("route exists");
            tx.apply_alert_route_update(&UpdateAlertRouteInput {
                route_id: locked.id,
                name: locked.name,
                min_severity: locked.min_severity,
                enabled: locked.enabled,
                config_json: locked.config_json,
                secret: AlertRouteSecretMutation::Replace(bad_sealed),
                updated_ms: world.now_ms(),
            })
            .await
            .expect("corrupt secret_sealed");
            tx.commit().await.expect("commit corrupt secret");
        }
        let t6 = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!(t6.status, 200);
        let resp6: TestAlertRouteResponse = serde_json::from_slice(&t6.body).expect("resp6");
        assert!(!resp6.delivered);
        assert_eq!(resp6.error_code.as_deref(), Some("route_secret_unreadable"));
        assert_eq!(dialer.dials(), dials_before_ssrf, "corrupt secret must fail closed before dialing");

        // 6. 7th test-send within 60 s hits `outbound_test_send_rate` (`6/60 s`) -> `429 rate_limited` + `Retry-After`
        //    and writes 0 audit entries (`AL-34.2`, `MT-45`).
        let audit_before_rl = world.tenant_audit(&tenant, &admin).await;
        let rl = world.call("POST", &format!("{base}/{}/test", route.id), Some(&cookie), Some("{}")).await;
        assert_eq!((rl.status, error_code(&rl).as_str()), (429, "rate_limited"));
        let retry_after = rl
            .headers
            .iter()
            .find(|(k, _)| k.eq_ignore_ascii_case("retry-after"))
            .map(|(_, v)| v.parse::<u64>().expect("integer Retry-After"))
            .expect("Retry-After header on 429");
        assert!(retry_after >= 1);
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), audit_before_rl.len());

        // Verify all 6 admitted test-sends wrote `alert_route.test` audit entries with zero secret/URL/IP leaks.
        let test_audits: Vec<_> = audit_before_rl.iter().filter(|e| e.entry.action == "alert_route.test").collect();
        assert_eq!(test_audits.len(), 6);
        assert_eq!(actions(&audit_before_rl).iter().filter(|a| **a == "alert_route.test").count(), 6);
        let audit_dump = format!("{audit_before_rl:?}");
        let post_startup_logs =
            world.server.log.lines().into_iter().skip(logs_before_tests).collect::<Vec<_>>().join("\n");
        for forbidden in [secret1, secret2, "probe.example.com", "127.0.0.1", "169.254.169.254"] {
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_startup_logs.contains(forbidden), "logs leaked {forbidden}");
        }

        // Zero rows written to `app.alert_deliveries` by synchronous test-sends (`AL-34.2`): deleting the route
        // succeeds with `204` rather than refusing `409 in_use`.
        let del = world.call("DELETE", &format!("{base}/{}", route.id), Some(&cookie), None).await;
        assert_eq!(del.status, 204, "test-send must write zero alert_deliveries rows: {}", del.text());

        owned.stop().await;
    });
}

/// A loopback receiver for monitor tests. Only the test may run a delivery pass.
pub(super) struct MonitorReceiver {
    _server: MockTicketingWebhookReceiver,
    state: Arc<Mutex<TicketingState>>,
}

impl MonitorReceiver {
    pub(super) async fn start(world: &World) -> Self {
        world.state().0.delivery.set_paused(true);
        let ca = TestCa::generate([0x31; 32], "ownrmm-monitor-test-ca");
        let leaf = ca.issue_server_cert([0x32; 32], &["tickets.example.com"], &[], "200101000000Z", "350101000000Z");
        let state = Arc::new(Mutex::new(TicketingState::default()));
        let server = MockTicketingWebhookReceiver::start(leaf.server_config_tls13(), Arc::clone(&state)).await;
        let client = make_outbound_client(
            &ca,
            world.wall().clone(),
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            RoutedDialer::to(server.addr),
        );
        world.state().0.delivery.set_outbound(client);
        Self { _server: server, state }
    }

    pub(super) fn assert_single_ticket(&self, tenant: &Id, incident: &Id, status: &str, seq: u64) {
        let state = self.state.lock().expect("lock");
        assert_eq!(state.tickets.len(), 1);
        let ticket = state.tickets.get(&(tenant.to_string(), incident.to_string())).expect("ticket");
        assert!(!ticket.is_tombstone);
        assert_eq!(ticket.status, status);
        assert_eq!(ticket.last_event_seq, i64::try_from(seq).expect("event sequence"));
    }

    pub(super) fn reject_once(&self, path: &str, status: u16) {
        assert!((400..500).contains(&status));
        self.state
            .lock()
            .expect("lock")
            .scripted_statuses
            .insert(path.to_owned(), VecDeque::from([(status, "rejected".to_owned())]));
    }

    pub(super) fn fail_once(&self, path: &str) {
        self.state
            .lock()
            .expect("lock")
            .scripted_statuses
            .insert(path.to_owned(), VecDeque::from([(503, "retry".to_owned())]));
    }

    pub(super) fn take(&self) -> Vec<(String, serde_json::Value)> {
        let mut state = self.state.lock().expect("lock");
        assert_eq!(state.test_events_seen, 0);
        let mut notices: Vec<_> =
            state.captured.drain(..).map(|r| (r.path, json::decode(&r.body, 64 * 1024).expect("webhook"))).collect();
        notices.sort_by(|a, b| a.0.cmp(&b.0));
        notices
    }
}

/// `H06-01` (`AL-29.1`, `TM-56`): shutdown must NOT abort `run_delivery_sweep_once` while a worker has
/// already received HTTP `200 OK` and is completing Stage 3 `commit_transition`, while still cancelling
/// slow Stage 2 outbound HTTP I/O promptly.
#[test]
fn al_29_1_shutdown_preserves_in_flight_stage3_delivery_commit_and_cancels_stage2_io() {
    run(async {
        let bounds = Bounds { delivery_sweep_interval: Duration::from_secs(3600), ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);
        world.state().0.delivery.set_paused(true);

        let admin = world.operator("h0601-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "H0601Clinic").await;

        let ca = TestCa::generate([0x61; 32], "ownrmm-h0601-ca");
        let leaf = ca.issue_server_cert([0x62; 32], &["hooks.example.com"], &[], "200101000000Z", "350101000000Z");
        let receiver_state = Arc::new(Mutex::new(TicketingState::default()));
        let receiver =
            MockTicketingWebhookReceiver::start(leaf.server_config_tls13(), Arc::clone(&receiver_state)).await;
        let dialer = RoutedDialer::to(receiver.addr);
        let client = make_outbound_client(
            &ca,
            world.wall().clone(),
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            dialer as Arc<dyn TcpDialer>,
        );
        world.state().0.delivery.set_outbound(client);

        // Create webhook route.
        let route_body = r#"{"name":"H0601 Hook","min_severity":"info","enabled":true,"config":{"channel":"webhook","url":"https://hooks.example.com/h0601"}}"#;
        let r_route = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/alert-routes"), Some(&cookie), Some(route_body))
            .await;
        assert_eq!(r_route.status, 201, "{}", r_route.text());

        // Open an alert and fan out 1 pending delivery.
        let alert_id = new_id().expect("alert id");
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let now_ms = world.now_ms();
            let ev_id = alert_event_id(&tenant, &alert_id, 1);
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:h0601:{alert_id}"),
                    severity: AlertSeverity::Critical,
                    title: "Disk critical".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(now_ms.saturating_sub(1_000)),
                },
                &[AlertEventWrite {
                    id: ev_id,
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: now_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                now_ms,
            )
            .await
            .expect("open alert");
            let fanout = tx.fanout_alert_deliveries(&alert_id, now_ms, 5, 1000).await.expect("fanout");
            assert_eq!(fanout.queued, 1);
            tx.commit().await.expect("commit");
        }

        // Read the delivery id via API.
        let r_del = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/deliveries"), Some(&cookie), None)
            .await;
        assert_eq!(r_del.status, 200);
        let del_list: AlertDeliveryListResponse = serde_json::from_slice(&r_del.body).expect("deliveries");
        assert_eq!(del_list.deliveries.len(), 1);
        let delivery_id = del_list.deliveries[0].id.clone();

        // Hold an exclusive lock on the tenant row in a separate transaction. Stage 2 claim
        // (`x_due_alert_delivery_attempts`), read-only snapshot (`begin_read`), and outbound HTTP 200 OK
        // do NOT lock `app.tenants`, whereas Stage 3 `commit_transition` calls `tx.lock_tenant(Hold::Shared)`
        // and blocks cleanly until we roll back!
        let lock_scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
        let mut lock_tx = lock_scope.begin(&world.db).await.expect("lock_tx");
        assert_eq!(lock_tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant"), Some(false));

        // Unpause the server's real background `delivery::run_periodic` worker and trigger dispatch.
        world.state().0.delivery.set_paused(false);
        world.state().0.delivery.request_dispatch();

        // Wait until the webhook receiver has received and answered HTTP 200 OK (worker is now in Stage 3
        // blocked on our `app.tenants` lock inside `commit_transition`).
        super::authority::until("webhook 200 OK delivered", || {
            receiver_state.lock().expect("lock").captured.len() == 1
        })
        .await;
        // Wait until the Stage 3 commit transaction is visibly waiting on PostgreSQL's lock.
        let lock_deadline = std::time::Instant::now() + Duration::from_secs(3);
        while ownrmm_db::testing::waiting_for_a_lock(&world.db).await < 1 {
            assert!(std::time::Instant::now() < lock_deadline, "stage 3 did not block on tenant lock in time");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Trigger REAL server shutdown (`serve.rs` 5-second stop budget) while Stage 3 commit is blocked!
        let World { database, server, db } = owned;
        let stop_task = tokio::spawn(async move { server.stop().await });
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert!(
            !stop_task.is_finished(),
            "H06-01: server shutdown must wait for in-flight Stage 3 commit instead of aborting delivery sweep"
        );

        // Release the DB lock within the 5-second stop budget -> Stage 3 commits and server stops cleanly!
        let _ = lock_tx.rollback().await;
        assert!(
            tokio::time::timeout(Duration::from_secs(4), stop_task)
                .await
                .expect("server stops within budget")
                .expect("stop join"),
            "server drained cleanly"
        );

        // Verify the already-delivered webhook committed durably as `delivered` (NOT stranded `pending`)!
        {
            let mut rtx = lock_scope.begin_read(&db).await.expect("read");
            let deliveries = rtx.list_alert_deliveries(&alert_id, 10).await.expect("list deliveries");
            let _ = rtx.rollback().await;
            assert_eq!(deliveries.len(), 1);
            assert_eq!(deliveries[0].id, delivery_id);
            assert_eq!(
                deliveries[0].status,
                AlertDeliveryStatus::Delivered,
                "H06-01: shutdown must let in-flight Stage 3 commit finish so delivered webhook is not replayed"
            );
        }
        db.close().await;
        drop(receiver);
        database.destroy().await;

        // Part B: slow outbound HTTP receiver stalls mid-request; shutdown cancels Stage 2 I/O promptly.
        let bounds2 = Bounds { delivery_sweep_interval: Duration::from_secs(3600), ..roomy_bounds() };
        let Some(owned2) = World::start(bounds2).await else { return };
        owned2.wall().set_ms(VALID_WALL_MS);
        owned2.state().0.delivery.set_paused(true);
        let admin2 = owned2.operator("h0601-admin2", true).await;
        let cookie2 = owned2.session(&admin2).await;
        let tenant2 = owned2.tenant(&cookie2, "H0601StallClinic").await;

        let stall_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind stall");
        let stall_addr = stall_listener.local_addr().expect("addr");
        let stall_accepted = Arc::new(AtomicUsize::new(0));
        let stall_accepted_bg = Arc::clone(&stall_accepted);
        let stall_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((tcp, _)) = stall_listener.accept().await {
                stall_accepted_bg.fetch_add(1, Ordering::SeqCst);
                // Hold the TCP socket open without speaking TLS/HTTP so outbound I/O stalls.
                held.push(tcp);
            }
        });
        let stall_dialer = RoutedDialer::to(stall_addr);
        let stall_client = make_outbound_client(
            &ca,
            owned2.wall().clone(),
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            stall_dialer as Arc<dyn TcpDialer>,
        );
        owned2.state().0.delivery.set_outbound(stall_client);

        let r_route2 = owned2
            .call("POST", &format!("/api/v1/tenants/{tenant2}/alert-routes"), Some(&cookie2), Some(route_body))
            .await;
        assert_eq!(r_route2.status, 201, "{}", r_route2.text());

        let alert2 = new_id().expect("alert2");
        {
            let scope = TenantScope::for_operator(&owned2.db, &admin2.id, &tenant2).await.expect("op").expect("scope");
            let mut tx = scope.begin(&owned2.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let now_ms = owned2.now_ms();
            let ev_id = alert_event_id(&tenant2, &alert2, 1);
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert2.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: format!("disk_space:h0601-stall:{alert2}"),
                    severity: AlertSeverity::Critical,
                    title: "Disk stall".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(now_ms.saturating_sub(1_000)),
                },
                &[AlertEventWrite {
                    id: ev_id,
                    alert_id: alert2.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: now_ms,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                now_ms,
            )
            .await
            .expect("open alert2");
            tx.fanout_alert_deliveries(&alert2, now_ms, 5, 1000).await.expect("fanout2");
            tx.commit().await.expect("commit2");
        }

        owned2.state().0.delivery.set_paused(false);
        owned2.state().0.delivery.request_dispatch();
        super::authority::until("stalled outbound connected", || stall_accepted.load(Ordering::SeqCst) >= 1).await;

        let started_stop = std::time::Instant::now();
        owned2.stop().await;
        assert!(
            started_stop.elapsed() < Duration::from_secs(2),
            "Stage 2 stalled HTTP must cancel promptly on shutdown (elapsed={:?})",
            started_stop.elapsed()
        );

        stall_task.abort();
    });
}
