//! Opt-in Windows lab end-to-end verifier for `P2.6e` Session 8:
//! ingests verbatim `PR-173` `policy.report` frames captured by the CI-built `+crt-static`
//! `ownrmm-agent.exe` running as `NT AUTHORITY\SYSTEM` in Session 0 on clean Windows 10, Windows 11,
//! and Windows Server 2019 lab VMs over real WebSockets into `ownrmm-server` + PostgreSQL 18.
//!
//! Verifies end-to-end against test-controlled local TLS 1.3 and STARTTLS receivers (`AL-14`, `AL-22`–`AL-41`,
//! `DF-34`, `DF-39`–`DF-41`, `DF-56`, `DF-62`, `TM-21`, `TM-34`, `TM-38`):
//! 1. Clean baseline report with an allowlisted exclusion path raises zero alerts and zero deliveries.
//! 2. Group Policy ownership conflict (`DF-40`/`DF-41`) opens `defender_managed_elsewhere` (`warning`) and
//!    unmanaged local path + process exclusions open two independent `defender_unauthorized_exclusion` (`high`)
//!    incidents, delivering across configured tenant routes (signed `v: 1` JSON webhook, `high`-only `ntfy`,
//!    and STARTTLS `smtp` email).
//! 3. Identical repeat report bumps `occurrences` with zero duplicate `alert_events` and zero duplicate
//!    notifications (`DF-41`: once, not in a loop).
//! 4. Authority set change (`group_policy` added setting, and on Windows 10/11 real `tamper_protection`
//!    ownership transition) emits `authority_changed` (`notify_eligible = true`) and delivers once per change,
//!    updating the existing webhook ticket and threading SMTP replies via `In-Reply-To`/`References`.
//! 5. Cleanup/recovery resolves both `defender_managed_elsewhere` and `defender_unauthorized_exclusion`
//!    (`resolved_reason = recovered`) and delivers recovery notifications across every matching route.
//! 6. Operator API (`GET .../alerts`, `GET .../alerts/{id}`, `GET .../alerts/{id}/deliveries`,
//!    `GET .../alert-routes`) surfaces all incidents, severities, timelines, and `delivered` rows with zero
//!    secret leakage.

use std::collections::{BTreeMap, BTreeSet};
use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ownrmm_db::testing::run;
use ownrmm_proto::alert::{
    AlertChannel, AlertDeliveryStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState,
    alert_incident_id,
};
use ownrmm_proto::api::{AlertDeliveryListResponse, AlertDetailResponse, AlertListResponse, AlertRouteInfo, Page};
use ownrmm_proto::channel::{AgentFrame, Capability, OsInfo, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource};
use ownrmm_proto::json::{self, Value as JsonValue};
use ownrmm_proto::limits::FRAME_BYTES_TO_SERVER;
use ownrmm_proto::policy::{DEFENDER_FAMILY, ExclusionKind};
use ownrmm_proto::policy_report::{POLICY_REPORT_FEATURE, PolicyReport, PolicyReportAck, PolicyReportAckStatus};
use rustls::{ServerConfig, ServerConnection};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::pki::TestCa;
use super::world::World;
use super::{OPERATOR_MARK, ORIGIN, roomy_bounds};
use crate::delivery::{run_delivery_sweep_once, sign_webhook_payload};
use crate::entropy::new_id;
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, TcpDialer, check_allowed_ip, test_tls_config,
};
use crate::state::{Bounds, Listener};

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const VALID_WALL_MS: u64 = 1_700_000_000_000;

#[derive(Debug)]
struct ConstantResolver {
    ips: Vec<IpAddr>,
}

impl DnsResolver for ConstantResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        let ips = self.ips.clone();
        Box::pin(async move { Ok(ips) })
    }
}

#[derive(Debug)]
struct LabPortRoutedDialer {
    https_target: SocketAddr,
    smtp_target: SocketAddr,
    dials: AtomicUsize,
}

impl TcpDialer for LabPortRoutedDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        assert!(check_allowed_ip(addr.ip()).is_ok(), "TM-38 VIOLATION: dialer called on disallowed IP {addr}");
        self.dials.fetch_add(1, Ordering::SeqCst);
        let target = match addr.port() {
            443 => self.https_target,
            587 => self.smtp_target,
            other => panic!("unexpected outbound port dialed: {other}"),
        };
        Box::pin(async move { TcpStream::connect(target).await })
    }
}

#[derive(Debug, Clone)]
struct CapturedHttpReq {
    path: String,
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedHttpReq {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

#[derive(Debug, Clone)]
struct LabTicket {
    status: &'static str,
    last_event_seq: i64,
    event_kinds: Vec<String>,
    severity: String,
    kind: String,
}

#[derive(Debug, Default)]
struct LabHttpsReceiverState {
    webhook_secret: Vec<u8>,
    ntfy_bearer: String,
    webhook_requests: Vec<CapturedHttpReq>,
    ntfy_requests: Vec<CapturedHttpReq>,
    tickets: BTreeMap<(String, String), LabTicket>,
    seen_webhook_events: BTreeSet<(String, String)>,
}

impl LabHttpsReceiverState {
    fn handle(&mut self, req: CapturedHttpReq) -> (u16, &'static str) {
        if req.path == "/v1/tickets" {
            let expected = sign_webhook_payload(&self.webhook_secret, &req.body);
            assert_eq!(
                req.header_ci("X-OwnRMM-Signature-256"),
                Some(expected.as_str()),
                "webhook HMAC-SHA256 signature must verify"
            );
            let parsed = json::parse(&req.body, 64 * 1024).expect("valid canonical webhook JSON");
            let JsonValue::Object(map) = parsed else {
                panic!("webhook body must be JSON object");
            };
            assert_eq!(map.get("v"), Some(&JsonValue::Int(1)));
            let JsonValue::Str(tenant_id) = map.get("tenant_id").expect("tenant_id") else { panic!() };
            let JsonValue::Str(incident_id) = map.get("incident_id").expect("incident_id") else { panic!() };
            let JsonValue::Str(event_id) = map.get("event_id").expect("event_id") else { panic!() };
            let JsonValue::Int(event_seq) = map.get("event_seq").expect("event_seq") else { panic!() };
            let JsonValue::Str(event_kind) = map.get("event_kind").expect("event_kind") else { panic!() };
            let JsonValue::Str(state) = map.get("state").expect("state") else { panic!() };
            let JsonValue::Str(severity) = map.get("severity").expect("severity") else { panic!() };
            let JsonValue::Str(kind) = map.get("kind").expect("kind") else { panic!() };

            assert!(
                self.seen_webhook_events.insert((tenant_id.clone(), event_id.clone())),
                "unexpected duplicate webhook event_id {event_id}"
            );
            let key = (tenant_id.clone(), incident_id.clone());
            let entry = self.tickets.entry(key).or_insert_with(|| LabTicket {
                status: "open",
                last_event_seq: 0,
                event_kinds: Vec::new(),
                severity: severity.clone(),
                kind: kind.clone(),
            });
            assert!(*event_seq > entry.last_event_seq, "event_seq must strictly advance");
            entry.last_event_seq = *event_seq;
            entry.event_kinds.push(event_kind.clone());
            entry.status = if state == "resolved" { "closed" } else { "open" };

            self.webhook_requests.push(req);
            (200, "ok")
        } else if req.path == "/lab_defender_high" {
            let expected_auth = format!("Bearer {}", self.ntfy_bearer);
            assert_eq!(req.header_ci("Authorization"), Some(expected_auth.as_str()), "ntfy bearer must match");
            self.ntfy_requests.push(req);
            (200, "ok")
        } else {
            panic!("unexpected HTTPS receiver path: {}", req.path);
        }
    }
}

struct LabHttpsServer {
    addr: SocketAddr,
    stop: watch::Sender<bool>,
}

impl LabHttpsServer {
    async fn start(cfg: Arc<ServerConfig>, state: Arc<Mutex<LabHttpsReceiverState>>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local TLS HTTP");
        let addr = listener.local_addr().expect("addr");
        let (stop, mut stop_rx) = watch::channel(false);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((mut tcp, _)) = accepted else { break };
                let cfg_c = Arc::clone(&cfg);
                let st_c = Arc::clone(&state);
                tokio::spawn(async move {
                    let _ = serve_tls_http(&mut tcp, cfg_c, st_c).await;
                });
            }
        });
        Self { addr, stop }
    }
}

impl Drop for LabHttpsServer {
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

async fn serve_tls_http(
    tcp: &mut TcpStream,
    cfg: Arc<ServerConfig>,
    state: Arc<Mutex<LabHttpsReceiverState>>,
) -> io::Result<()> {
    use std::io::{Read as _, Write as _};
    let mut conn = ServerConnection::new(cfg).map_err(io::Error::other)?;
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
                conn.process_new_packets().map_err(io::Error::other)?;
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
        if let Some(end) = header_end
            && req_bytes.len() >= end + content_length.unwrap_or(0)
        {
            break;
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
    let path = lines.next().unwrap_or("").split_whitespace().nth(1).unwrap_or("/").to_owned();
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((k.trim().to_owned(), v.trim().to_owned()));
        }
    }
    let (status, resp_body) = state.lock().expect("lock").handle(CapturedHttpReq { path, headers, body });
    let resp =
        format!("HTTP/1.1 {status} OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp_body}", resp_body.len());
    conn.writer().write_all(resp.as_bytes())?;
    flush_tls(tcp, &mut conn).await?;
    conn.send_close_notify();
    let _ = flush_tls(tcp, &mut conn).await;
    Ok(())
}

#[derive(Debug, Clone)]
struct CapturedLabEmail {
    mail_from: String,
    rcpt_to: Vec<String>,
    data_text: String,
}

struct LabStarttlsSmtpServer {
    addr: SocketAddr,
    emails: Arc<Mutex<Vec<CapturedLabEmail>>>,
    stop: watch::Sender<bool>,
}

impl LabStarttlsSmtpServer {
    async fn start(tls_cfg: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind local STARTTLS SMTP");
        let addr = listener.local_addr().expect("addr");
        let emails = Arc::new(Mutex::new(Vec::new()));
        let (stop, mut stop_rx) = watch::channel(false);
        let emails_c = Arc::clone(&emails);
        tokio::spawn(async move {
            loop {
                let accepted = tokio::select! {
                    _ = stop_rx.changed() => break,
                    res = listener.accept() => res,
                };
                let Ok((stream, _)) = accepted else { break };
                let cfg = Arc::clone(&tls_cfg);
                let out = Arc::clone(&emails_c);
                tokio::spawn(async move {
                    if let Ok(email) = serve_starttls_smtp(stream, cfg).await {
                        out.lock().expect("lock").push(email);
                    }
                });
            }
        });
        Self { addr, emails, stop }
    }
}

impl Drop for LabStarttlsSmtpServer {
    fn drop(&mut self) {
        let _ = self.stop.send(true);
    }
}

async fn read_plain_line(stream: &mut TcpStream, buf: &mut Vec<u8>) -> io::Result<String> {
    let mut tmp = [0u8; 1024];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        let n = stream.read(&mut tmp).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_tls_line(stream: &mut TcpStream, conn: &mut ServerConnection, buf: &mut Vec<u8>) -> io::Result<String> {
    use std::io::Read as _;
    let mut raw = [0u8; 4096];
    let mut plain = [0u8; 4096];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        let mut got = false;
        loop {
            match conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => {
                    buf.extend_from_slice(&plain[..n]);
                    got = true;
                }
                _ => break,
            }
        }
        if got {
            continue;
        }
        let n = stream.read(&mut raw).await?;
        if n == 0 {
            return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "eof"));
        }
        let mut slice = &raw[..n];
        while !slice.is_empty() {
            conn.read_tls(&mut slice)?;
            conn.process_new_packets().map_err(io::Error::other)?;
        }
    }
}

async fn write_tls_bytes(stream: &mut TcpStream, conn: &mut ServerConnection, data: &[u8]) -> io::Result<()> {
    use std::io::Write as _;
    conn.writer().write_all(data)?;
    flush_tls(stream, conn).await
}

async fn serve_starttls_smtp(mut stream: TcpStream, tls_cfg: Arc<ServerConfig>) -> io::Result<CapturedLabEmail> {
    let mut plain_buf = Vec::new();
    stream.write_all(b"220 mail.example.com ESMTP lab\r\n").await?;
    let ehlo1 = read_plain_line(&mut stream, &mut plain_buf).await?;
    assert!(ehlo1.starts_with("EHLO "));
    stream.write_all(b"250-mail.example.com\r\n250 STARTTLS\r\n").await?;
    let starttls = read_plain_line(&mut stream, &mut plain_buf).await?;
    assert_eq!(starttls, "STARTTLS");
    stream.write_all(b"220 2.0.0 Ready to start TLS\r\n").await?;

    let mut conn = ServerConnection::new(tls_cfg).map_err(io::Error::other)?;
    let mut raw = [0u8; 8192];
    while conn.is_handshaking() {
        flush_tls(&mut stream, &mut conn).await?;
        if conn.wants_read() {
            let n = stream.read(&mut raw).await?;
            if n == 0 {
                return Err(io::Error::new(io::ErrorKind::UnexpectedEof, "tls eof"));
            }
            let mut slice = &raw[..n];
            while !slice.is_empty() {
                conn.read_tls(&mut slice)?;
                conn.process_new_packets().map_err(io::Error::other)?;
            }
        }
    }
    flush_tls(&mut stream, &mut conn).await?;

    let mut tls_buf = Vec::new();
    let ehlo2 = read_tls_line(&mut stream, &mut conn, &mut tls_buf).await?;
    assert!(ehlo2.starts_with("EHLO "));
    write_tls_bytes(&mut stream, &mut conn, b"250-mail.example.com\r\n250 AUTH PLAIN\r\n").await?;

    let auth = read_tls_line(&mut stream, &mut conn, &mut tls_buf).await?;
    assert!(auth.starts_with("AUTH PLAIN"));
    write_tls_bytes(&mut stream, &mut conn, b"334 \r\n").await?;
    let _creds = read_tls_line(&mut stream, &mut conn, &mut tls_buf).await?;
    write_tls_bytes(&mut stream, &mut conn, b"235 2.7.0 Auth OK\r\n").await?;

    let mut mail_from = String::new();
    let mut rcpt_to = Vec::new();
    let mut data_lines = Vec::new();
    loop {
        let cmd = read_tls_line(&mut stream, &mut conn, &mut tls_buf).await?;
        if let Some(rest) = cmd.strip_prefix("MAIL FROM:") {
            mail_from = rest.trim().to_owned();
            write_tls_bytes(&mut stream, &mut conn, b"250 2.1.0 OK\r\n").await?;
        } else if let Some(rest) = cmd.strip_prefix("RCPT TO:") {
            rcpt_to.push(rest.trim().to_owned());
            write_tls_bytes(&mut stream, &mut conn, b"250 2.1.5 OK\r\n").await?;
        } else if cmd == "DATA" {
            write_tls_bytes(&mut stream, &mut conn, b"354 Go ahead\r\n").await?;
            loop {
                let line = read_tls_line(&mut stream, &mut conn, &mut tls_buf).await?;
                if line == "." {
                    break;
                }
                let unstuffed = line.strip_prefix("..").map_or(line.as_str(), |s| s);
                data_lines.push(unstuffed.to_owned());
            }
            write_tls_bytes(&mut stream, &mut conn, b"250 2.0.0 Queued\r\n").await?;
        } else if cmd == "QUIT" {
            write_tls_bytes(&mut stream, &mut conn, b"221 2.0.0 Bye\r\n").await?;
            break;
        } else {
            return Err(io::Error::other(format!("unexpected SMTP cmd: {cmd}")));
        }
    }
    Ok(CapturedLabEmail { mail_from, rcpt_to, data_text: data_lines.join("\r\n") })
}

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn send_policy_report(ws: &mut TestWsClient, ws_seq: &mut u64, report: PolicyReport) -> PolicyReportAck {
    let sent_seq = *ws_seq;
    *ws_seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::PolicyReport(Box::new(report))).await;
    loop {
        let framed = ws.recv_server_frame().await;
        match framed.frame {
            ServerFrame::PolicyReportAck(ack) => {
                assert_eq!(framed.re, Some(sent_seq));
                return ack;
            }
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected PolicyReportAck, got {other:?}"),
        }
    }
}

fn load_verbatim_windows_report(path: &Path) -> PolicyReport {
    let bytes = std::fs::read(path).unwrap_or_else(|e| panic!("read {}: {e}", path.display()));
    let parsed = json::parse(&bytes, FRAME_BYTES_TO_SERVER * 2)
        .unwrap_or_else(|e| panic!("parse {} through ownrmm_proto::json: {e}", path.display()));
    let JsonValue::Object(map) = parsed else {
        panic!("{} root must be JSON object", path.display());
    };
    assert_eq!(
        map.get("running_as_system"),
        Some(&JsonValue::Bool(true)),
        "{} must run as NT AUTHORITY\\SYSTEM",
        path.display()
    );
    assert_eq!(map.get("session_id"), Some(&JsonValue::Int(0)), "{} must run in Session 0", path.display());
    assert_eq!(
        map.get("write_errors"),
        Some(&JsonValue::Array(Vec::new())),
        "{} must have zero write_errors",
        path.display()
    );
    let report_val = map.get("report_frame").expect("report_frame member");
    PolicyReport::from_value(report_val.clone())
        .unwrap_or_else(|e| panic!("decode verbatim PolicyReport in {}: {e}", path.display()))
}

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let reply = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET alert {alert_id}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

async fn fetch_alert_deliveries(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDeliveryListResponse {
    let reply =
        world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/deliveries"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET deliveries {alert_id}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDeliveryListResponse")
}

async fn fetch_alerts(world: &World, cookie: &str, tenant: &Id, query: &str) -> AlertListResponse {
    let path = if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/alerts")
    } else {
        format!("/api/v1/tenants/{tenant}/alerts?{query}")
    };
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET alerts {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertListResponse")
}

#[test]
#[ignore = "opt-in Windows lab verbatim Defender alert & notification verifier; set OWNRMM_WINDOWS_DEFENDER_SCENARIO_DIRS"]
fn p2_6e_verify_verbatim_windows_defender_alerts_and_deliveries_against_real_server() {
    let dirs_raw = std::env::var("OWNRMM_WINDOWS_DEFENDER_SCENARIO_DIRS")
        .expect("set OWNRMM_WINDOWS_DEFENDER_SCENARIO_DIRS to comma-separated lab VM report directories");
    let dirs: Vec<String> = dirs_raw.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
    assert!(!dirs.is_empty(), "OWNRMM_WINDOWS_DEFENDER_SCENARIO_DIRS must list at least one directory");

    run(async {
        let ca = TestCa::generate([0x61u8; 32], "ownrmm-p26e-lab-ca");
        let leaf = ca.issue_server_cert(
            [0x62u8; 32],
            &["hooks.example.com", "ntfy.example.com", "mail.example.com"],
            &[],
            "200101000000Z",
            "350101000000Z",
        );
        let tls_cfg = leaf.server_config_tls13();

        let webhook_secret = format!("lab-wh-{}", "hmac-key-2026-verify");
        let ntfy_token = format!("tk_{}", "lab_ntfy_high_only_token");
        let smtp_password = format!("pw_{}", "lab_smtp_starttls_pass");

        let https_state = Arc::new(Mutex::new(LabHttpsReceiverState {
            webhook_secret: webhook_secret.as_bytes().to_vec(),
            ntfy_bearer: ntfy_token.clone(),
            ..LabHttpsReceiverState::default()
        }));
        let https_srv = LabHttpsServer::start(Arc::clone(&tls_cfg), Arc::clone(&https_state)).await;
        let smtp_srv = LabStarttlsSmtpServer::start(Arc::clone(&tls_cfg)).await;

        let dialer = Arc::new(LabPortRoutedDialer {
            https_target: https_srv.addr,
            smtp_target: smtp_srv.addr,
            dials: AtomicUsize::new(0),
        });
        let resolver = Arc::new(ConstantResolver { ips: vec![PUBLIC_V4] });

        let bounds = Bounds {
            delivery_sweep_interval: Duration::from_secs(3600),
            delivery_retry_base_backoff: Duration::from_millis(50),
            delivery_retry_max_backoff: Duration::from_secs(2),
            delivery_global_rate: crate::ratelimit::Rule { limit: 1_000, window_ms: 60_000 },
            delivery_tenant_rate: crate::ratelimit::Rule { limit: 1_000, window_ms: 60_000 },
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let outbound = Arc::new(OutboundClient::for_tests(
            OutboundBounds::default(),
            resolver,
            dialer.clone(),
            test_tls_config(ca.root_store(), world.wall().clone()),
        ));
        world.state().0.delivery.set_outbound(outbound);
        let (_sweep_stop_tx, sweep_stop_rx) = watch::channel(false);

        let admin = world.operator("p26e-lab-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Windows Lab Defender Alerts").await;

        // Configure 3 real tenant notification routes through the real Operator HTTP API (`AL-31`–`AL-41`).
        let routes_base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let route_bodies = [
            format!(
                r#"{{"name":"Lab Ticketing Webhook","min_severity":"warning","enabled":true,"config":{{"channel":"webhook","url":"https://hooks.example.com/v1/tickets"}},"secret":{{"channel":"webhook","signing_secret":"{webhook_secret}"}}}}"#
            ),
            format!(
                r#"{{"name":"Lab High-Severity ntfy","min_severity":"high","enabled":true,"config":{{"channel":"ntfy","server_url":"https://ntfy.example.com","topic":"lab_defender_high"}},"secret":{{"channel":"ntfy","access_token":"{ntfy_token}"}}}}"#
            ),
            format!(
                r#"{{"name":"Lab Ops STARTTLS SMTP","min_severity":"warning","enabled":true,"config":{{"channel":"smtp","host":"mail.example.com","port":587,"tls_mode":"starttls","from_address":"alerts@example.com","to_addresses":["ops@example.com"],"username":"lab-mailer"}},"secret":{{"channel":"smtp","password":"{smtp_password}"}}}}"#
            ),
        ];
        let mut route_ids = Vec::new();
        for body in &route_bodies {
            let r = world.call("POST", &routes_base, Some(&admin_cookie), Some(body)).await;
            assert_eq!(r.status, 201, "create route: {}", r.text());
            let info: AlertRouteInfo = serde_json::from_slice(&r.body).expect("AlertRouteInfo");
            assert!(info.channel_supported);
            assert!(info.has_secret);
            route_ids.push(info.id);
        }
        let webhook_route_id = route_ids[0].clone();
        let ntfy_route_id = route_ids[1].clone();
        let smtp_route_id = route_ids[2].clone();

        let mut t = VALID_WALL_MS + 60_000;
        let mut expected_webhook_total = 0usize;
        let mut expected_ntfy_total = 0usize;
        let mut expected_smtp_total = 0usize;
        let mut total_incidents = 0usize;

        for (idx, dir_str) in dirs.iter().enumerate() {
            // Refresh operator session so the 5-minute step-up window stays fresh for enrollment token creation (`D-14`).
            let admin_cookie = world.session(&admin).await;
            t = t.max(world.now_ms());
            let dir = Path::new(dir_str);
            let meta_bytes = std::fs::read(dir.join("meta.json")).expect("read meta.json");
            let meta: serde_json::Value = serde_json::from_slice(&meta_bytes).expect("parse meta.json");
            assert_eq!(meta["threats_before"], 0, "{dir_str} threats_before must be 0");
            assert_eq!(meta["threats_after_scan"], 0, "{dir_str} threats_after_scan must be 0");
            assert_eq!(meta["threats_after_run"], 0, "{dir_str} threats_after_run must be 0");
            assert_eq!(meta["rtp"], true, "{dir_str} Defender RTP must be enabled");
            assert_eq!(meta["am_running_mode"], "Normal", "{dir_str} Defender must be active");

            let caption = meta["caption"].as_str().expect("caption");
            let version = meta["version"].as_str().expect("version");
            let build = meta["build"].as_str().expect("build");
            let ubr = meta["ubr"].as_u64().unwrap_or(0);
            let has_tp = dir.join("05_authority_change_tamper_protection.json").exists();

            let seed = u8::try_from(0x70 + idx).expect("seed");
            let site_name = format!("Lab OS Cohort {idx}");
            let (dev_id, key) = enroll_device(&world, &admin_cookie, &tenant, &site_name, seed).await;

            t += 10_000;
            world.wall().set_ms(t);
            let mut ws =
                TestWsClient::connect(world.server.address(Listener::Agent), "203.0.113.80", SUBPROTOCOL_V1).await;
            let welcome = ws.authenticate(&dev_id, &key, t).await;
            assert!(welcome.features.contains(&POLICY_REPORT_FEATURE.to_owned()));
            let mut hello = sample_hello(&[INVENTORY_FEATURE, POLICY_REPORT_FEATURE]);
            hello.hostname = format!("LAB-WIN-{}", idx + 1);
            hello.os = OsInfo {
                family: OsFamily::Windows,
                name: caption.to_owned(),
                version: version.to_owned(),
                build: build.to_owned(),
                edition: caption.to_owned(),
                arch: Arch::X86_64,
            };
            hello.boot_time_ms = t - 20_000_000;
            hello.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
            hello.capabilities = BTreeMap::from([
                ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
                (
                    "security_center2".to_owned(),
                    Capability { available: !caption.contains("Server"), value: None, detail: None },
                ),
            ]);
            ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
            until("agent hello", || {
                world.state().0.channels.connection_info(&dev_id).is_some_and(|info| info.hello_received)
            })
            .await;
            let policy_sha: Sha256Hex = match ws.recv_server_frame().await.frame {
                ServerFrame::PolicySet(set) => set.sha256,
                other => panic!("expected PolicySet, got {other:?}"),
            };

            let mut ws_seq = 2u64;
            let mut rep_seq = 0u64;
            let mut send_lab_cycle = |file: &str, now_ms: u64| {
                rep_seq += 1;
                let mut report = load_verbatim_windows_report(&dir.join(file));
                report.report_id = new_id().expect("report_id");
                report.sequence = rep_seq;
                report.policy_sha256 = Some(policy_sha);
                report.collected_at_ms = now_ms;
                report.time_source = InventoryTimeSource::ServerEstimate;
                report
            };

            // Cycle 1: Clean baseline -> zero DF-41 or exclusion alerts, zero deliveries.
            t += 60_000;
            world.wall().set_ms(t);
            let r1 = send_lab_cycle("01_clean.json", t);
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r1).await.status, PolicyReportAckStatus::Accepted);
            run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;
            assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
            assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
            assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);

            // Cycle 2: GPO conflict + unmanaged local path & process exclusions -> opens 1 DF-41 (warning) + 2 exclusions (high).
            t += 60_000;
            world.wall().set_ms(t);
            let r2 = send_lab_cycle("02_gpo_and_exclusion.json", t);
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r2).await.status, PolicyReportAckStatus::Accepted);
            run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;

            let me_id = alert_incident_id(&tenant, &format!("defender_managed_elsewhere:{dev_id}"), 1);
            let path_id = alert_incident_id(
                &tenant,
                &format!("defender_unauthorized_exclusion:{dev_id}:{}", ExclusionKind::Path.as_str()),
                1,
            );
            let proc_id = alert_incident_id(
                &tenant,
                &format!("defender_unauthorized_exclusion:{dev_id}:{}", ExclusionKind::Process.as_str()),
                1,
            );

            let me_d2 = fetch_alert_detail(&world, &admin_cookie, &tenant, &me_id).await;
            assert_eq!(me_d2.alert.severity, AlertSeverity::Warning);
            assert_eq!(me_d2.alert.state, AlertState::Open);
            assert_eq!(me_d2.alert.occurrences, 1);
            assert_eq!(me_d2.events.len(), 1);
            assert_eq!(me_d2.events[0].event_kind, AlertEventKind::Opened);

            let path_d2 = fetch_alert_detail(&world, &admin_cookie, &tenant, &path_id).await;
            assert_eq!(path_d2.alert.severity, AlertSeverity::High);
            assert_eq!(path_d2.alert.state, AlertState::Open);
            assert_eq!(path_d2.detail["total_count"], 1);
            assert_eq!(path_d2.detail["entries"][0]["value"], r"C:\OwnRMM-Lab-Unmanaged-Exclusion-Test");

            let proc_d2 = fetch_alert_detail(&world, &admin_cookie, &tenant, &proc_id).await;
            assert_eq!(proc_d2.alert.severity, AlertSeverity::High);
            assert_eq!(proc_d2.alert.state, AlertState::Open);
            assert_eq!(proc_d2.detail["total_count"], 1);
            assert_eq!(proc_d2.detail["entries"][0]["value"], "ownrmm-lab-unlisted-test.exe");

            // Webhook (min=warning) gets all 3 opens; ntfy (min=high) gets ONLY the 2 high exclusions; SMTP (min=warning) gets all 3.
            expected_webhook_total += 3;
            expected_ntfy_total += 2;
            expected_smtp_total += 3;
            assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
            assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
            assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);

            // Cycle 3: Identical repeat -> occurrences=2, ZERO new events, ZERO duplicate deliveries (`DF-41` once, not in a loop).
            t += 60_000;
            world.wall().set_ms(t);
            let r3 = send_lab_cycle("03_repeat_same_owner.json", t);
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r3).await.status, PolicyReportAckStatus::Accepted);
            run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;

            let me_d3 = fetch_alert_detail(&world, &admin_cookie, &tenant, &me_id).await;
            assert_eq!(me_d3.alert.occurrences, 2);
            assert_eq!(me_d3.alert.version, 1);
            assert_eq!(me_d3.events.len(), 1, "identical DF-41 repeat must emit 0 new events");
            assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
            assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
            assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);

            // Cycle 4: DF-41 authority set change #1 (second GPO setting added) -> ONE `AuthorityChanged` delivered to webhook + SMTP.
            t += 60_000;
            world.wall().set_ms(t);
            let r4 = send_lab_cycle("04_authority_change_gpo_added.json", t);
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r4).await.status, PolicyReportAckStatus::Accepted);
            run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;

            let me_d4 = fetch_alert_detail(&world, &admin_cookie, &tenant, &me_id).await;
            assert_eq!(me_d4.alert.occurrences, 3);
            assert_eq!(me_d4.alert.version, 2);
            assert_eq!(me_d4.events.len(), 2);
            assert_eq!(me_d4.events[0].event_kind, AlertEventKind::AuthorityChanged);
            assert!(me_d4.events[0].notify_eligible);
            expected_webhook_total += 1;
            expected_smtp_total += 1;
            assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
            assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
            assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);

            // Cycle 5 (Windows 10/11 with Tamper Protection): real `group_policy -> tamper_protection` transition!
            let mut expected_me_events = 2usize;
            if has_tp {
                t += 60_000;
                world.wall().set_ms(t);
                let r5 = send_lab_cycle("05_authority_change_tamper_protection.json", t);
                assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r5).await.status, PolicyReportAckStatus::Accepted);
                run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;

                expected_me_events += 1;
                let me_d5 = fetch_alert_detail(&world, &admin_cookie, &tenant, &me_id).await;
                assert_eq!(me_d5.alert.occurrences, 4);
                assert_eq!(me_d5.events.len(), expected_me_events);
                assert_eq!(me_d5.events[0].event_kind, AlertEventKind::AuthorityChanged);
                assert_eq!(me_d5.detail["owners"]["behavior_monitoring"], "tamper_protection");
                expected_webhook_total += 1;
                expected_smtp_total += 1;
                assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
                assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
                assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);
            }

            // Cycle 6: Full recovery -> all 3 incidents resolve (`recovered`) and deliver recovery notices!
            t += 60_000;
            world.wall().set_ms(t);
            let r6 = send_lab_cycle("06_recovered.json", t);
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r6).await.status, PolicyReportAckStatus::Accepted);
            run_delivery_sweep_once(world.state(), &sweep_stop_rx).await;

            expected_me_events += 1;
            let me_rec = fetch_alert_detail(&world, &admin_cookie, &tenant, &me_id).await;
            assert_eq!(me_rec.alert.state, AlertState::Resolved);
            assert_eq!(me_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(me_rec.events.len(), expected_me_events);
            assert_eq!(me_rec.events[0].event_kind, AlertEventKind::Recovered);

            let path_rec = fetch_alert_detail(&world, &admin_cookie, &tenant, &path_id).await;
            assert_eq!(path_rec.alert.state, AlertState::Resolved);
            assert_eq!(path_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            let proc_rec = fetch_alert_detail(&world, &admin_cookie, &tenant, &proc_id).await;
            assert_eq!(proc_rec.alert.state, AlertState::Resolved);
            assert_eq!(proc_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

            expected_webhook_total += 3;
            expected_ntfy_total += 2;
            expected_smtp_total += 3;
            assert_eq!(https_state.lock().expect("lock").webhook_requests.len(), expected_webhook_total);
            assert_eq!(https_state.lock().expect("lock").ntfy_requests.len(), expected_ntfy_total);
            assert_eq!(smtp_srv.emails.lock().expect("lock").len(), expected_smtp_total);

            // Verify persisted `GET .../alerts/{id}/deliveries` records for all 3 incidents!
            let me_deliv = fetch_alert_deliveries(&world, &admin_cookie, &tenant, &me_id).await;
            assert_eq!(me_deliv.deliveries.len(), expected_me_events * 2, "DF-41 delivers to webhook + smtp only");
            assert!(me_deliv.deliveries.iter().all(|d| d.status == AlertDeliveryStatus::Delivered));
            assert!(me_deliv.deliveries.iter().all(|d| d.alert_route_id != ntfy_route_id));

            for excl_id in [&path_id, &proc_id] {
                let excl_deliv = fetch_alert_deliveries(&world, &admin_cookie, &tenant, excl_id).await;
                assert_eq!(excl_deliv.deliveries.len(), 6, "2 events (opened + recovered) x 3 routes");
                assert!(excl_deliv.deliveries.iter().all(|d| d.status == AlertDeliveryStatus::Delivered));
                assert!(excl_deliv.deliveries.iter().any(|d| d.alert_route_id == webhook_route_id));
                assert!(excl_deliv.deliveries.iter().any(|d| d.alert_route_id == ntfy_route_id));
                assert!(excl_deliv.deliveries.iter().any(|d| d.alert_route_id == smtp_route_id));
            }

            // Verify synthetic webhook tickets opened and closed cleanly for all 3 incidents.
            {
                let st = https_state.lock().expect("lock");
                for (id, exp_kind, exp_sev, exp_events) in [
                    (&me_id, "defender_managed_elsewhere", "warning", expected_me_events),
                    (&path_id, "defender_unauthorized_exclusion", "high", 2),
                    (&proc_id, "defender_unauthorized_exclusion", "high", 2),
                ] {
                    let ticket = st.tickets.get(&(tenant.to_string(), id.to_string())).expect("ticket");
                    assert_eq!(ticket.status, "closed");
                    assert_eq!(ticket.kind, exp_kind);
                    assert_eq!(ticket.severity, exp_sev);
                    assert_eq!(ticket.event_kinds.len(), exp_events);
                }
            }

            total_incidents += 3;
            eprintln!(
                "verified_p2_6e_windows_lab os=\"{caption}\" build={version}.{ubr} tp_transition={has_tp} df41_events={expected_me_events} excl_incidents=2 webhook_total={expected_webhook_total} ntfy_total={expected_ntfy_total} smtp_total={expected_smtp_total}"
            );
            drop(ws);
        }

        // Verify overall tenant alert list & route health via real Operator HTTP API.
        let admin_cookie = world.session(&admin).await;
        let all_alerts = fetch_alerts(&world, &admin_cookie, &tenant, "limit=50").await;
        assert_eq!(all_alerts.alerts.len(), total_incidents);
        assert_eq!(all_alerts.totals.open, 0);
        assert_eq!(all_alerts.totals.resolved, u64::try_from(total_incidents).expect("u64"));

        let routes_reply = world.call("GET", &routes_base, Some(&admin_cookie), None).await;
        assert_eq!(routes_reply.status, 200);
        for secret in [&webhook_secret, &ntfy_token, &smtp_password] {
            assert!(!routes_reply.text().contains(secret), "route list leaked secret");
        }
        let routes_page: Page<AlertRouteInfo> = serde_json::from_slice(&routes_reply.body).expect("routes page");
        assert_eq!(routes_page.items.len(), 3);
        for r in &routes_page.items {
            assert_eq!(r.last_delivery_status.as_deref(), Some("delivered"));
            assert_eq!(r.consecutive_failures, 0);
            assert_eq!(r.permanent_failure_count, 0);
            assert!(
                r.channel == AlertChannel::Webhook
                    || r.channel == AlertChannel::Ntfy
                    || r.channel == AlertChannel::Smtp
            );
        }

        // Verify SMTP threading headers (`In-Reply-To` and `References`) appeared on follow-up emails.
        {
            let emails = smtp_srv.emails.lock().expect("lock");
            assert_eq!(emails.len(), expected_smtp_total);
            let threaded = emails
                .iter()
                .filter(|e| e.data_text.contains("\r\nIn-Reply-To: <") && e.data_text.contains("\r\nReferences: <"))
                .count();
            assert!(threaded >= dirs.len() * 3, "expected threaded follow-up/recovery SMTP emails, got {threaded}");
            for email in emails.iter() {
                assert_eq!(email.mail_from, "<alerts@example.com>");
                assert_eq!(email.rcpt_to, vec!["<ops@example.com>".to_owned()]);
            }
        }

        // Optional live console check hook when `OWNRMM_LAB_CONSOLE_CMD` is set (runs Playwright against this live server).
        if let Ok(console_cmd) = std::env::var("OWNRMM_LAB_CONSOLE_CMD")
            && !console_cmd.trim().is_empty()
        {
            let op_addr = world.server.address(Listener::Operator).to_string();
            let cookie_val = admin_cookie.clone();
            let tenant_str = tenant.to_string();
            let status = tokio::task::spawn_blocking(move || {
                std::process::Command::new("bash")
                    .arg("-c")
                    .arg(&console_cmd)
                    .env("OWNRMM_LAB_OP_ADDR", op_addr)
                    .env("OWNRMM_LAB_OP_MARK", OPERATOR_MARK)
                    .env("OWNRMM_LAB_OP_ORIGIN", ORIGIN)
                    .env("OWNRMM_LAB_COOKIE", cookie_val)
                    .env("OWNRMM_LAB_TENANT_ID", tenant_str)
                    .status()
            })
            .await
            .expect("join console hook")
            .expect("run OWNRMM_LAB_CONSOLE_CMD");
            assert!(status.success(), "OWNRMM_LAB_CONSOLE_CMD failed with {status}");
        }

        eprintln!(
            "verified_p2_6e_windows_lab_summary vms={} incidents={} webhook_deliveries={} ntfy_deliveries={} smtp_deliveries={} total_dials={}",
            dirs.len(),
            total_incidents,
            expected_webhook_total,
            expected_ntfy_total,
            expected_smtp_total,
            dialer.dials.load(Ordering::SeqCst),
        );

        world.stop().await;
    });
}
