//! Hermetic real-TLS and STARTTLS integration tests for `P2.6e` Session 6: SMTP email channel adapter
//! (`docs/spec/alerting.md`, `AL-2`, `AL-4`, `AL-22`–`AL-34`, `AL-41`; `TM-34`, `TM-37`, `TM-38`).
//!
//! All synthetic SMTP credentials are assembled dynamically at runtime (`format!`) and routed strictly to
//! test-controlled local TLS 1.3 / STARTTLS SMTP receivers with zero real recipients or external traffic.

use std::collections::VecDeque;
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
use crate::smtp::{SMTP_MESSAGE_GUARANTEED_MAX_BYTES, encode_base64_standard};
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
struct PortRoutedDialer {
    target_465: SocketAddr,
    target_587: SocketAddr,
    dial_count: AtomicUsize,
}

impl PortRoutedDialer {
    fn new(target_465: SocketAddr, target_587: SocketAddr) -> Arc<Self> {
        Arc::new(Self { target_465, target_587, dial_count: AtomicUsize::new(0) })
    }

    fn dials(&self) -> usize {
        self.dial_count.load(Ordering::SeqCst)
    }
}

impl TcpDialer for PortRoutedDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        assert!(check_allowed_ip(addr.ip()).is_ok(), "TM-38 VIOLATION: dialer called on disallowed IP {addr}");
        self.dial_count.fetch_add(1, Ordering::SeqCst);
        let target = match addr.port() {
            465 => self.target_465,
            587 => self.target_587,
            other => panic!("unexpected SMTP port dialed: {other}"),
        };
        Box::pin(async move { TcpStream::connect(target).await })
    }
}

#[derive(Debug, Clone, Default)]
struct CapturedSmtpSession {
    implicit_tls: bool,
    tls_upgraded: bool,
    sni: Option<String>,
    plaintext_commands: Vec<String>,
    tls_commands: Vec<String>,
    auth_mechanism: Option<String>,
    auth_lines: Vec<String>,
    mail_from: Option<String>,
    rcpt_to: Vec<String>,
    raw_data_wire: Option<Vec<u8>>,
    quit_seen: bool,
}

impl CapturedSmtpSession {
    fn data_text(&self) -> &str {
        let wire = self.raw_data_wire.as_deref().expect("DATA captured");
        std::str::from_utf8(wire).expect("ASCII RFC 5322 wire data")
    }
}

#[derive(Debug, Clone)]
struct ScriptedSmtpBehavior {
    implicit_tls: bool,
    greeting: Vec<u8>,
    pre_tls_ehlo: Vec<u8>,
    starttls_reply: Vec<u8>,
    post_tls_ehlo: Vec<u8>,
    auth_step1_reply: Vec<u8>,
    auth_step2_reply: Vec<u8>,
    auth_step3_reply: Vec<u8>,
    mail_from_reply: Vec<u8>,
    rcpt_replies: Vec<Vec<u8>>,
    data_prompt_reply: Vec<u8>,
    data_final_reply: Vec<u8>,
    quit_reply: Vec<u8>,
}

impl ScriptedSmtpBehavior {
    fn starttls_plain_ok() -> Self {
        Self {
            implicit_tls: false,
            greeting: b"220 mail.example.test ESMTP SECRET_SMTP_BANNER\r\n".to_vec(),
            pre_tls_ehlo: b"250-mail.example.test Hello\r\n250-SIZE 52428800\r\n250 STARTTLS\r\n".to_vec(),
            starttls_reply: b"220 2.0.0 Ready to start TLS\r\n".to_vec(),
            post_tls_ehlo: b"250-mail.example.test Hello TLS\r\n250-SIZE 52428800\r\n250 AUTH PLAIN LOGIN\r\n".to_vec(),
            auth_step1_reply: b"334 \r\n".to_vec(),
            auth_step2_reply: b"235 2.7.0 Authentication successful\r\n".to_vec(),
            auth_step3_reply: b"235 2.7.0 Authentication successful\r\n".to_vec(),
            mail_from_reply: b"250 2.1.0 OK\r\n".to_vec(),
            rcpt_replies: vec![b"250 2.1.5 OK\r\n".to_vec(), b"251 2.1.5 Forwarded OK\r\n".to_vec()],
            data_prompt_reply: b"354 End data with <CR><LF>.<CR><LF>\r\n".to_vec(),
            data_final_reply: b"250 2.0.0 Queued\r\n".to_vec(),
            quit_reply: b"221 2.0.0 Bye\r\n".to_vec(),
        }
    }

    fn implicit_tls_unauth_ok() -> Self {
        Self {
            implicit_tls: true,
            greeting: b"220 mail.example.test ESMTP SMTPS\r\n".to_vec(),
            pre_tls_ehlo: Vec::new(),
            starttls_reply: Vec::new(),
            post_tls_ehlo: b"250-mail.example.test Hello SMTPS\r\n250 SIZE 52428800\r\n".to_vec(),
            auth_step1_reply: b"503 Not expected\r\n".to_vec(),
            auth_step2_reply: b"503 Not expected\r\n".to_vec(),
            auth_step3_reply: b"503 Not expected\r\n".to_vec(),
            mail_from_reply: b"250 2.1.0 OK\r\n".to_vec(),
            rcpt_replies: vec![b"250 2.1.5 OK\r\n".to_vec()],
            data_prompt_reply: b"354 Go ahead\r\n".to_vec(),
            data_final_reply: b"250 2.0.0 Accepted\r\n".to_vec(),
            quit_reply: b"221 2.0.0 Bye\r\n".to_vec(),
        }
    }
}

struct MockSmtpServer {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedSmtpSession>>>,
    queue: Arc<Mutex<VecDeque<ScriptedSmtpBehavior>>>,
    stop_tx: watch::Sender<bool>,
}

impl MockSmtpServer {
    async fn start(tls_config: Arc<ServerConfig>, default_behavior: ScriptedSmtpBehavior) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind mock SMTP");
        let addr = listener.local_addr().expect("addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let cap_clone = Arc::clone(&captured);
        let q_clone = Arc::clone(&queue);
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    biased;
                    _ = stop_rx.changed() => break,
                    accepted = listener.accept() => {
                        let Ok((stream, _)) = accepted else { break };
                        let behavior = q_clone
                            .lock()
                            .expect("lock")
                            .pop_front()
                            .unwrap_or_else(|| default_behavior.clone());
                        let tls = Arc::clone(&tls_config);
                        let cap = Arc::clone(&cap_clone);
                        tokio::spawn(async move {
                            let session = handle_mock_smtp_conn(stream, tls, behavior).await;
                            cap.lock().expect("lock").push(session);
                        });
                    }
                }
            }
        });

        Self { addr, captured, queue, stop_tx }
    }

    fn push(&self, behavior: ScriptedSmtpBehavior) {
        self.queue.lock().expect("lock").push_back(behavior);
    }

    fn captured(&self) -> Vec<CapturedSmtpSession> {
        self.captured.lock().expect("lock").clone()
    }
}

impl Drop for MockSmtpServer {
    fn drop(&mut self) {
        let _ = self.stop_tx.send(true);
    }
}

struct ServerTlsStream {
    stream: TcpStream,
    conn: ServerConnection,
    buf: Vec<u8>,
}

impl ServerTlsStream {
    async fn accept(mut stream: TcpStream, config: Arc<ServerConfig>) -> Result<(Self, Option<String>), ()> {
        let mut conn = ServerConnection::new(config).map_err(|_| ())?;
        let mut raw = [0u8; 8192];
        while conn.is_handshaking() {
            while conn.wants_write() {
                let mut out = Vec::new();
                conn.write_tls(&mut out).map_err(|_| ())?;
                if !out.is_empty() {
                    stream.write_all(&out).await.map_err(|_| ())?;
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let n = stream.read(&mut raw).await.map_err(|_| ())?;
                if n == 0 {
                    return Err(());
                }
                let mut slice = &raw[..n];
                while !slice.is_empty() {
                    conn.read_tls(&mut slice).map_err(|_| ())?;
                    conn.process_new_packets().map_err(|_| ())?;
                }
            }
        }
        while conn.wants_write() {
            let mut out = Vec::new();
            conn.write_tls(&mut out).map_err(|_| ())?;
            if !out.is_empty() {
                stream.write_all(&out).await.map_err(|_| ())?;
            }
        }
        let sni = conn.server_name().map(str::to_owned);
        Ok((Self { stream, conn, buf: Vec::new() }, sni))
    }

    async fn write_all(&mut self, data: &[u8]) -> Result<(), ()> {
        use std::io::Write as _;
        self.conn.writer().write_all(data).map_err(|_| ())?;
        while self.conn.wants_write() {
            let mut out = Vec::new();
            self.conn.write_tls(&mut out).map_err(|_| ())?;
            if !out.is_empty() {
                self.stream.write_all(&out).await.map_err(|_| ())?;
            }
        }
        Ok(())
    }

    async fn read_line(&mut self) -> Result<String, ()> {
        use std::io::Read as _;
        let mut raw = [0u8; 4096];
        let mut plain = [0u8; 4096];
        loop {
            if let Some(pos) = self.buf.windows(2).position(|w| w == b"\r\n") {
                let line = String::from_utf8_lossy(&self.buf[..pos]).into_owned();
                self.buf.drain(..pos + 2);
                return Ok(line);
            }
            match self.conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => {
                    self.buf.extend_from_slice(&plain[..n]);
                    continue;
                }
                Ok(_) | Err(_) => {}
            }
            let n = self.stream.read(&mut raw).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            let mut slice = &raw[..n];
            while !slice.is_empty() {
                self.conn.read_tls(&mut slice).map_err(|_| ())?;
                self.conn.process_new_packets().map_err(|_| ())?;
            }
        }
    }

    async fn read_data_until_dot(&mut self) -> Result<Vec<u8>, ()> {
        use std::io::Read as _;
        let mut raw = [0u8; 8192];
        let mut plain = [0u8; 8192];
        loop {
            if let Some(pos) = self.buf.windows(5).position(|w| w == b"\r\n.\r\n") {
                let end = pos + 5;
                let data = self.buf[..end].to_vec();
                self.buf.drain(..end);
                return Ok(data);
            }
            match self.conn.reader().read(&mut plain) {
                Ok(n) if n > 0 => {
                    self.buf.extend_from_slice(&plain[..n]);
                    continue;
                }
                Ok(_) | Err(_) => {}
            }
            let n = self.stream.read(&mut raw).await.map_err(|_| ())?;
            if n == 0 {
                return Err(());
            }
            let mut slice = &raw[..n];
            while !slice.is_empty() {
                self.conn.read_tls(&mut slice).map_err(|_| ())?;
                self.conn.process_new_packets().map_err(|_| ())?;
            }
        }
    }
}

async fn read_plain_line(stream: &mut TcpStream, buf: &mut Vec<u8>) -> Result<String, ()> {
    let mut tmp = [0u8; 2048];
    loop {
        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
            let line = String::from_utf8_lossy(&buf[..pos]).into_owned();
            buf.drain(..pos + 2);
            return Ok(line);
        }
        let n = stream.read(&mut tmp).await.map_err(|_| ())?;
        if n == 0 {
            return Err(());
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn handle_mock_smtp_conn(
    mut stream: TcpStream,
    tls_config: Arc<ServerConfig>,
    behavior: ScriptedSmtpBehavior,
) -> CapturedSmtpSession {
    let mut cap = CapturedSmtpSession { implicit_tls: behavior.implicit_tls, ..CapturedSmtpSession::default() };

    let mut tls = if behavior.implicit_tls {
        let Ok((mut tls, sni)) = ServerTlsStream::accept(stream, tls_config).await else {
            return cap;
        };
        cap.tls_upgraded = true;
        cap.sni = sni;
        if tls.write_all(&behavior.greeting).await.is_err() {
            return cap;
        }
        tls
    } else {
        if stream.write_all(&behavior.greeting).await.is_err() {
            return cap;
        }
        let mut pbuf = Vec::new();
        loop {
            let Ok(line) = read_plain_line(&mut stream, &mut pbuf).await else {
                return cap;
            };
            cap.plaintext_commands.push(line.clone());
            let upper = line.to_ascii_uppercase();
            if upper.starts_with("EHLO ") {
                if stream.write_all(&behavior.pre_tls_ehlo).await.is_err() {
                    return cap;
                }
            } else if upper == "STARTTLS" {
                if stream.write_all(&behavior.starttls_reply).await.is_err() {
                    return cap;
                }
                if behavior.starttls_reply.starts_with(b"220") {
                    break;
                }
            } else if upper == "QUIT" {
                cap.quit_seen = true;
                let _ = stream.write_all(&behavior.quit_reply).await;
                return cap;
            } else {
                let _ = stream.write_all(b"503 Unexpected plaintext command\r\n").await;
                return cap;
            }
        }
        let Ok((tls, sni)) = ServerTlsStream::accept(stream, tls_config).await else {
            return cap;
        };
        cap.tls_upgraded = true;
        cap.sni = sni;
        tls
    };

    let mut rcpt_idx: usize = 0;
    loop {
        let Ok(line) = tls.read_line().await else {
            return cap;
        };
        cap.tls_commands.push(line.clone());
        let upper = line.to_ascii_uppercase();
        if upper.starts_with("EHLO ") {
            if tls.write_all(&behavior.post_tls_ehlo).await.is_err() {
                return cap;
            }
        } else if upper == "AUTH PLAIN" {
            cap.auth_mechanism = Some("PLAIN".to_owned());
            if tls.write_all(&behavior.auth_step1_reply).await.is_err() {
                return cap;
            }
            if !behavior.auth_step1_reply.starts_with(b"334") {
                continue;
            }
            let Ok(cred) = tls.read_line().await else {
                return cap;
            };
            cap.auth_lines.push(cred);
            if tls.write_all(&behavior.auth_step2_reply).await.is_err() {
                return cap;
            }
        } else if upper == "AUTH LOGIN" {
            cap.auth_mechanism = Some("LOGIN".to_owned());
            if tls.write_all(&behavior.auth_step1_reply).await.is_err() {
                return cap;
            }
            if !behavior.auth_step1_reply.starts_with(b"334") {
                continue;
            }
            let Ok(u) = tls.read_line().await else {
                return cap;
            };
            cap.auth_lines.push(u);
            if tls.write_all(&behavior.auth_step2_reply).await.is_err() {
                return cap;
            }
            if !behavior.auth_step2_reply.starts_with(b"334") {
                continue;
            }
            let Ok(p) = tls.read_line().await else {
                return cap;
            };
            cap.auth_lines.push(p);
            if tls.write_all(&behavior.auth_step3_reply).await.is_err() {
                return cap;
            }
        } else if upper.starts_with("MAIL FROM:") {
            cap.mail_from = Some(line[10..].to_owned());
            if tls.write_all(&behavior.mail_from_reply).await.is_err() {
                return cap;
            }
        } else if upper.starts_with("RCPT TO:") {
            cap.rcpt_to.push(line[8..].to_owned());
            let reply = behavior
                .rcpt_replies
                .get(rcpt_idx)
                .or_else(|| behavior.rcpt_replies.last())
                .map_or(&b"250 OK\r\n"[..], Vec::as_slice);
            rcpt_idx += 1;
            if tls.write_all(reply).await.is_err() {
                return cap;
            }
        } else if upper == "DATA" {
            if tls.write_all(&behavior.data_prompt_reply).await.is_err() {
                return cap;
            }
            if !behavior.data_prompt_reply.starts_with(b"354") {
                continue;
            }
            let Ok(raw_data) = tls.read_data_until_dot().await else {
                return cap;
            };
            cap.raw_data_wire = Some(raw_data);
            if tls.write_all(&behavior.data_final_reply).await.is_err() {
                return cap;
            }
        } else if upper == "QUIT" {
            cap.quit_seen = true;
            let _ = tls.write_all(&behavior.quit_reply).await;
            return cap;
        } else {
            let _ = tls.write_all(b"500 Unknown command\r\n").await;
        }
    }
}

#[test]
fn al_41_smtp_real_delivery_starttls_implicit_tls_auth_markup_retries_duplicates_and_delayed_recovery() {
    run(async {
        let ca = TestCa::generate([0x81u8; 32], "ownrmm-smtp-test-ca");
        let valid_cert =
            ca.issue_server_cert([0x82u8; 32], &["mail.example.test"], &[PUBLIC_V4], "200101000000Z", "350101000000Z");
        // Exercise TLS 1.3 on STARTTLS (587) and TLS 1.2 on Implicit TLS (465) (`AL-27.1`, `AL-41.3`).
        let srv_587 =
            MockSmtpServer::start(valid_cert.server_config_tls13(), ScriptedSmtpBehavior::starttls_plain_ok()).await;
        let srv_465 =
            MockSmtpServer::start(valid_cert.server_config_tls12(), ScriptedSmtpBehavior::implicit_tls_unauth_ok())
                .await;

        let bounds = Bounds {
            delivery_sweep_interval: Duration::from_secs(3600),
            delivery_retry_base_backoff: Duration::from_secs(60),
            delivery_retry_max_backoff: Duration::from_secs(600),
            delivery_max_attempts: 3,
            outbound: OutboundBounds {
                connect_timeout: Duration::from_secs(3),
                tls_handshake_timeout: Duration::from_secs(3),
                read_timeout: Duration::from_secs(3),
                total_timeout: Duration::from_secs(6),
                ..OutboundBounds::default()
            },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);
        let coord = Arc::clone(&world.state().0.delivery);
        coord.set_paused(true);

        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = PortRoutedDialer::new(srv_465.addr, srv_587.addr);
        let tls_cfg = test_tls_config(ca.root_store(), world.wall().clone());
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&resolver) as Arc<dyn DnsResolver>,
            Arc::clone(&dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));

        let admin = world.operator("smtp-real", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "SMTP Tenant").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");

        let smtp_user = "ownrmm-mailer";
        let pw1 = format!("SynthSmtpPass_{}_A1!", 9041);
        let pw2 = format!("SynthSmtpPass_{}_B2!", 7732);

        // 1. Create STARTTLS (587, auth, 2 recipients) and Implicit TLS (465, unauth, 1 recipient) routes.
        let r587_resp = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"Primary STARTTLS","min_severity":"warning","enabled":true,"config":{{"channel":"smtp","host":"mail.example.test","port":587,"tls_mode":"starttls","from_address":"alerts@example.com","to_addresses":["oncall@example.com","secops@example.com"],"username":"{smtp_user}"}},"secret":{{"channel":"smtp","password":"{pw1}"}}}}"#
                )),
            )
            .await;
        assert_eq!(r587_resp.status, 201, "{}", r587_resp.text());
        assert!(!r587_resp.text().contains(&pw1));
        let route_587: AlertRouteInfo = serde_json::from_slice(&r587_resp.body).expect("route_587");
        assert!(route_587.channel_supported);
        assert!(route_587.has_secret);

        let r465_resp = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(r#"{"name":"Backup SMTPS","min_severity":"warning","enabled":true,"config":{"channel":"smtp","host":"mail.example.test","port":465,"tls_mode":"implicit_tls","from_address":"alerts@example.com","to_addresses":["noc@example.com"]}}"#),
            )
            .await;
        assert_eq!(r465_resp.status, 201, "{}", r465_resp.text());
        let route_465: AlertRouteInfo = serde_json::from_slice(&r465_resp.body).expect("route_465");
        assert!(route_465.channel_supported);
        assert!(!route_465.has_secret);

        // 2. Open an incident with adversarial markup/mentions/CRLF injection/RFC 2047 smuggling/leading dot.
        //    Script transient 451 on STARTTLS attempt 1, then 250 on retry attempt 2 (`AL-41.5`, `P2.6e` crit 3).
        let mut transient_451 = ScriptedSmtpBehavior::starttls_plain_ok();
        transient_451.data_final_reply = b"451 4.7.1 Try again later SECRET_SMTP_451_REPLY\r\n".to_vec();
        srv_587.push(transient_451);
        srv_587.push(ScriptedSmtpBehavior::starttls_plain_ok());
        srv_465.push(ScriptedSmtpBehavior::implicit_tls_unauth_ok());

        let dedup_key = format!("disk_space:smtp:{}", alert_dedup_hash("C:\\"));
        let alert_id = alert_incident_id(&tenant, &dedup_key, 1);
        let ev1 = alert_event_id(&tenant, &alert_id, 1);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "disk_space".to_owned(),
                    dedup_key: dedup_key.clone(),
                    severity: AlertSeverity::Critical,
                    title: "Disk\r\nBcc: attacker@evil.test\r\n<script>alert(1)</script> @everyone https://evil.test www.phish.test \u{202E}rtl =?UTF-8?B?eA==?=".to_owned(),
                    detail_json: r#"{"dot_line":".dot-at-start","html":"<b>bold</b> https://bad.example @here"}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(VALID_WALL_MS - 1_000),
                },
                &[AlertEventWrite {
                    id: ev1.clone(),
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"dot_line":".dot-at-start","html":"<b>bold</b> https://bad.example @here"}"#.to_owned(),
                    occurred_ms: VALID_WALL_MS,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                VALID_WALL_MS,
            )
            .await
            .expect("open alert");
            tx.commit().await.expect("commit");
        }

        let (_stop_tx, stop_rx) = watch::channel(false);
        let rep1 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep1.deliveries_queued, 2);
        assert_eq!(rep1.delivered, 1, "SMTPS 465 delivers on attempt 1");
        assert_eq!(rep1.retried, 1, "STARTTLS 587 retries on 451");

        // Advance past retry backoff and sweep again -> STARTTLS 587 succeeds on attempt 2!
        world.database.make_alert_retry_due().await;
        let rep2 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep2.delivered, 1, "STARTTLS 587 must succeed on retry attempt 2");

        // Inspect captured STARTTLS + Implicit TLS sessions.
        let cap587 = srv_587.captured();
        assert_eq!(cap587.len(), 2, "STARTTLS should have attempt 1 (451) + attempt 2 (250)");
        let expected_auth_plain = encode_base64_standard(format!("\0{smtp_user}\0{pw1}").as_bytes());
        for s in &cap587 {
            assert!(!s.implicit_tls);
            assert!(s.tls_upgraded);
            assert_eq!(s.sni.as_deref(), Some("mail.example.test"));
            assert_eq!(s.plaintext_commands, vec!["EHLO example.com", "STARTTLS"]);
            assert_eq!(s.tls_commands[0], "EHLO example.com", "RFC 3207 §4.2 fresh EHLO over TLS required");
            assert_eq!(s.auth_mechanism.as_deref(), Some("PLAIN"));
            assert_eq!(s.auth_lines, vec![expected_auth_plain.clone()]);
            assert_eq!(s.mail_from.as_deref(), Some("<alerts@example.com>"));
            assert_eq!(s.rcpt_to, vec!["<oncall@example.com>", "<secops@example.com>"]);
            assert!(s.quit_seen);
        }
        // Duplicate delivery identity stability: attempt 1 and attempt 2 carry byte-identical RFC 5322 Message-ID/headers/body!
        assert_eq!(cap587[0].raw_data_wire, cap587[1].raw_data_wire);

        let wire_text = cap587[1].data_text();
        assert!(wire_text.len() <= SMTP_MESSAGE_GUARANTEED_MAX_BYTES + 16);
        assert!(wire_text.ends_with("\r\n.\r\n") && !wire_text.ends_with("\r\n\r\n.\r\n"));
        let (headers, body) = wire_text.split_once("\r\n\r\n").expect("headers/body");
        assert!(headers.contains("Content-Type: text/plain; charset=utf-8\r\n"));
        assert!(headers.contains("Content-Transfer-Encoding: quoted-printable\r\n"));
        assert!(headers.contains("Auto-Submitted: auto-generated\r\n"));
        assert!(!headers.to_ascii_lowercase().contains("text/html"));
        assert!(!headers.contains("\r\nBcc:"), "CRLF header injection must be neutralized");
        assert!(headers.contains(&format!("Message-ID: <ownrmm.event.{}@example.com>\r\n", ev1.as_str())));
        assert!(headers.contains(&format!("References: <ownrmm.incident.{}@example.com>\r\n", alert_id.as_str())));
        assert!(headers.contains(&format!("X-OwnRMM-Tenant-Id: {}\r\n", tenant.as_str())));
        assert!(headers.contains(&format!("X-OwnRMM-Incident-Id: {}\r\n", alert_id.as_str())));
        assert!(headers.contains(&format!("X-OwnRMM-Event-Id: {}\r\n", ev1.as_str())));
        assert!(headers.contains("X-OwnRMM-Event-Seq: 1\r\n"));
        assert!(headers.contains("X-OwnRMM-Event-Kind: opened\r\n"));
        assert!(headers.ends_with("X-OwnRMM-Severity: critical"));
        assert!(!body.contains("<script>"));
        assert!(!body.contains("<b>"));
        assert!(!body.contains("https://"));
        assert!(!body.contains("www.phish"));
        assert!(!body.contains("@everyone"));
        assert!(!body.contains("@here"));

        // Verify Implicit TLS (465) session: immediate TLS, zero plaintext commands, zero AUTH.
        let cap465 = srv_465.captured();
        assert_eq!(cap465.len(), 1);
        assert!(cap465[0].implicit_tls && cap465[0].tls_upgraded);
        assert!(cap465[0].plaintext_commands.is_empty());
        assert!(cap465[0].auth_mechanism.is_none());
        assert_eq!(cap465[0].rcpt_to, vec!["<noc@example.com>"]);
        assert!(cap465[0].quit_seen);

        // 3. Rotate SMTP password via PATCH and verify AUTH LOGIN fallback + delayed recovery (`seq = 2`)!
        let rot = world
            .call(
                "PATCH",
                &format!("{base}/{}", route_587.id),
                Some(&cookie),
                Some(&format!(
                    r#"{{"secret_update":{{"action":"replace","secret":{{"channel":"smtp","password":"{pw2}"}}}}}}"#
                )),
            )
            .await;
        assert_eq!(rot.status, 200, "{}", rot.text());
        assert!(!rot.text().contains(&pw2));

        // Disable backup 465 route to isolate 587 AUTH LOGIN + recovery verification.
        let dis =
            world.call("PATCH", &format!("{base}/{}", route_465.id), Some(&cookie), Some(r#"{"enabled":false}"#)).await;
        assert_eq!(dis.status, 200);

        let mut login_only = ScriptedSmtpBehavior::starttls_plain_ok();
        login_only.post_tls_ehlo = b"250-mail.example.test Hello\r\n250 AUTH LOGIN\r\n".to_vec();
        login_only.auth_step1_reply = b"334 VXNlcm5hbWU6\r\n".to_vec();
        login_only.auth_step2_reply = b"334 UGFzc3dvcmQ6\r\n".to_vec();
        login_only.auth_step3_reply = b"235 2.7.0 Authenticated\r\n".to_vec();
        srv_587.push(login_only);

        let ev2 = alert_event_id(&tenant, &alert_id, 2);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Resolve {
                    alert_id: alert_id.clone(),
                    reason: AlertResolvedReason::Recovered,
                    schedule_notify_at_ms: Some(VALID_WALL_MS + 60_000),
                    clear_notify: false,
                    delivery_watermark_seq: 1,
                    opened_or_reopened_seq: 0,
                },
                &[AlertEventWrite {
                    id: ev2.clone(),
                    alert_id: alert_id.clone(),
                    seq: 2,
                    event_kind: AlertEventKind::Recovered,
                    state_after: AlertState::Resolved,
                    severity: AlertSeverity::Critical,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: r#"{"free_kib":50000000}"#.to_owned(),
                    occurred_ms: VALID_WALL_MS + 60_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                VALID_WALL_MS + 60_000,
            )
            .await
            .expect("resolve alert");
            tx.commit().await.expect("commit");
        }
        world.wall().set_ms(VALID_WALL_MS + 61_000);
        let rep3 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep3.delivered, 1, "delayed recovery over AUTH LOGIN must succeed");

        let cap587_after = srv_587.captured();
        assert_eq!(cap587_after.len(), 3);
        let rec = &cap587_after[2];
        assert_eq!(rec.auth_mechanism.as_deref(), Some("LOGIN"));
        assert_eq!(
            rec.auth_lines,
            vec![encode_base64_standard(smtp_user.as_bytes()), encode_base64_standard(pw2.as_bytes())]
        );
        let rec_text = rec.data_text();
        assert!(rec_text.contains(&format!("Message-ID: <ownrmm.event.{}@example.com>\r\n", ev2.as_str())));
        assert!(rec_text.contains(&format!("References: <ownrmm.incident.{}@example.com>\r\n", alert_id.as_str())));
        assert!(rec_text.contains(&format!("In-Reply-To: <ownrmm.incident.{}@example.com>\r\n", alert_id.as_str())));
        assert!(rec_text.contains("X-OwnRMM-Event-Seq: 2\r\n"));
        assert!(rec_text.contains("X-OwnRMM-Event-Kind: recovered\r\n"));
        assert!(rec_text.contains("State: resolved\r\n"));
        assert!(rec_text.contains("Subject: =?UTF-8?B?"), "non-ASCII / =? title must be RFC 2047 Base64 encoded");

        // 4. Atomic multi-recipient refusal: recipient 1 gets 250, recipient 2 gets 550 -> abort BEFORE DATA,
        //    permanent_failure (`smtp_permanent_error`, `last_http_status == None`) on attempt 1!
        let mut rcpt2_reject = ScriptedSmtpBehavior::starttls_plain_ok();
        rcpt2_reject.rcpt_replies =
            vec![b"250 OK\r\n".to_vec(), b"550 5.1.1 No such user SECRET_SMTP_550_REPLY\r\n".to_vec()];
        srv_587.push(rcpt2_reject);

        let alert2_id = alert_incident_id(&tenant, "service_state:smtp-fail", 1);
        let alert2_ev = alert_event_id(&tenant, &alert2_id, 1);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert2_id.clone(),
                    device_id: None,
                    site_id: None,
                    kind: "service_state".to_owned(),
                    dedup_key: "service_state:smtp-fail".to_owned(),
                    severity: AlertSeverity::High,
                    title: "EventLog stopped".to_owned(),
                    detail_json: "{}".to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(VALID_WALL_MS + 61_000),
                },
                &[AlertEventWrite {
                    id: alert2_ev,
                    alert_id: alert2_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    actor_kind: AlertActorKind::System,
                    actor_id: None,
                    detail_json: "{}".to_owned(),
                    occurred_ms: VALID_WALL_MS + 61_000,
                    notify_eligible: true,
                    notify_after_ms: None,
                }],
                VALID_WALL_MS + 61_000,
            )
            .await
            .expect("open alert 2");
            tx.commit().await.expect("commit");
        }
        let rep4 = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert_eq!(rep4.permanent_failures, 1);

        let cap587_final = srv_587.captured();
        assert_eq!(cap587_final.len(), 4);
        assert!(cap587_final[3].raw_data_wire.is_none(), "must abort before DATA when any RCPT TO fails");
        assert!(cap587_final[3].quit_seen);

        // Verify visible permanent failure via API (`last_http_status == None`, `smtp_permanent_error`).
        let deliv_resp = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert2_id}/deliveries"), Some(&cookie), None)
            .await;
        assert_eq!(deliv_resp.status, 200);
        let deliv_list: AlertDeliveryListResponse = serde_json::from_slice(&deliv_resp.body).expect("list");
        assert_eq!(deliv_list.deliveries.len(), 1);
        assert_eq!(deliv_list.deliveries[0].status, AlertDeliveryStatus::PermanentFailure);
        assert_eq!(deliv_list.deliveries[0].last_http_status, None);
        assert_eq!(deliv_list.deliveries[0].last_error_code.as_deref(), Some("smtp_permanent_error"));

        let route_after = world.call("GET", &format!("{base}/{}", route_587.id), Some(&cookie), None).await;
        let rinfo: AlertRouteInfo = serde_json::from_slice(&route_after.body).expect("rinfo");
        assert_eq!(rinfo.permanent_failure_count, 1);
        assert_eq!(rinfo.last_error_code.as_deref(), Some("smtp_permanent_error"));

        // Verify zero secret / server reply text leaks across API, audit, and logs.
        let logs = world.server.log.lines().join("\n");
        let audit_dump = format!("{:?}", world.tenant_audit(&tenant, &admin).await);
        for forbidden in [
            pw1.as_str(),
            pw2.as_str(),
            expected_auth_plain.as_str(),
            "SECRET_SMTP_BANNER",
            "SECRET_SMTP_451_REPLY",
            "SECRET_SMTP_550_REPLY",
            "mail.example.test",
            "oncall@example.com",
            "secops@example.com",
            "alerts@example.com",
        ] {
            assert!(!logs.contains(forbidden), "server log leaked {forbidden}");
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!deliv_resp.text().contains(forbidden), "deliveries API leaked {forbidden}");
        }
        owned.stop().await;
    });
}

#[test]
fn al_41_smtp_test_send_starttls_downgrade_cve_2011_0411_auth_tls_ssrf_and_redaction() {
    run(async {
        let ca = TestCa::generate([0x91u8; 32], "ownrmm-smtp-test-ca-2");
        let valid_cert =
            ca.issue_server_cert([0x92u8; 32], &["mail.example.test"], &[PUBLIC_V4], "200101000000Z", "350101000000Z");
        let other_ca = TestCa::generate([0x93u8; 32], "ownrmm-smtp-untrusted-ca");
        let untrusted_cert =
            other_ca.issue_server_cert([0x94u8; 32], &["mail.example.test"], &[], "200101000000Z", "350101000000Z");

        let srv_587 =
            MockSmtpServer::start(valid_cert.server_config_tls13(), ScriptedSmtpBehavior::starttls_plain_ok()).await;
        let srv_465 =
            MockSmtpServer::start(valid_cert.server_config_tls13(), ScriptedSmtpBehavior::implicit_tls_unauth_ok())
                .await;
        let srv_bad_tls_587 =
            MockSmtpServer::start(untrusted_cert.server_config_tls13(), ScriptedSmtpBehavior::starttls_plain_ok())
                .await;
        let srv_bad_tls_465 =
            MockSmtpServer::start(untrusted_cert.server_config_tls13(), ScriptedSmtpBehavior::implicit_tls_unauth_ok())
                .await;

        let bounds = Bounds {
            delivery_sweep_interval: Duration::from_secs(3600),
            outbound_test_send_rate: crate::ratelimit::Rule { limit: 100, window_ms: 60_000 },
            outbound: OutboundBounds {
                connect_timeout: Duration::from_secs(3),
                tls_handshake_timeout: Duration::from_secs(3),
                read_timeout: Duration::from_secs(3),
                total_timeout: Duration::from_secs(6),
                ..OutboundBounds::default()
            },
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);
        let coord = Arc::clone(&world.state().0.delivery);
        coord.set_paused(true);

        let resolver = ScriptedResolver::constant(vec![PUBLIC_V4]);
        let dialer = PortRoutedDialer::new(srv_465.addr, srv_587.addr);
        let tls_cfg = test_tls_config(ca.root_store(), world.wall().clone());
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&resolver) as Arc<dyn DnsResolver>,
            Arc::clone(&dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));

        let admin = world.operator("smtp-test", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "SMTP Test Tenant").await;
        let base = format!("/api/v1/tenants/{tenant}/alert-routes");
        let logs_before = world.server.log.lines().len();

        let pw = format!("SynthTestSmtpPw_{}_Z9!", 4418);

        let c587 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(&format!(
                    r#"{{"name":"STARTTLS Test","min_severity":"info","enabled":true,"config":{{"channel":"smtp","host":"mail.example.test","port":587,"tls_mode":"starttls","from_address":"alerts@example.com","to_addresses":["ops@example.com"],"username":"tester"}},"secret":{{"channel":"smtp","password":"{pw}"}}}}"#
                )),
            )
            .await;
        assert_eq!(c587.status, 201, "{}", c587.text());
        let route_587: AlertRouteInfo = serde_json::from_slice(&c587.body).expect("route_587");

        let c465 = world
            .call(
                "POST",
                &base,
                Some(&cookie),
                Some(r#"{"name":"SMTPS Test","min_severity":"info","enabled":true,"config":{"channel":"smtp","host":"mail.example.test","port":465,"tls_mode":"implicit_tls","from_address":"alerts@example.com","to_addresses":["ops@example.com"]}}"#),
            )
            .await;
        assert_eq!(c465.status, 201, "{}", c465.text());
        let route_465: AlertRouteInfo = serde_json::from_slice(&c465.body).expect("route_465");

        // 1. Happy-path test-send on both STARTTLS (587) and Implicit TLS (465): delivered: true, http_status: None!
        for r_id in [&route_587.id, &route_465.id] {
            let resp = world.call("POST", &format!("{base}/{r_id}/test"), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200, "{}", resp.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(tr.delivered, "expected delivered: {tr:?}");
            assert_eq!(tr.http_status, None);
            assert_eq!(tr.error_code, None);
        }
        let test_mail = srv_587.captured().pop().expect("captured 587").data_text().to_owned();
        assert!(test_mail.contains("Subject: [INFO] [TEST] OwnRMM test notification\r\n"));
        assert!(test_mail.contains("X-OwnRMM-Event-Seq: 0\r\n"));
        assert!(test_mail.contains("X-OwnRMM-Event-Kind: test\r\n"));
        assert!(test_mail.contains("X-OwnRMM-Severity: info\r\n\r\n"));
        assert!(test_mail.contains("Auto-Submitted: auto-generated\r\n"));

        // 2. STARTTLS downgrade & RFC 3207 §4.2 & CVE-2011-0411 & AUTH/protocol error matrix.
        let mut no_starttls = ScriptedSmtpBehavior::starttls_plain_ok();
        no_starttls.pre_tls_ehlo = b"250-mail.example.test STARTTLS\r\n250 AUTH PLAIN\r\n".to_vec(); // STARTTLS only on line 0 greeting!

        let mut starttls_502 = ScriptedSmtpBehavior::starttls_plain_ok();
        starttls_502.starttls_reply = b"502 Command not implemented\r\n".to_vec();

        let mut starttls_454 = ScriptedSmtpBehavior::starttls_plain_ok();
        starttls_454.starttls_reply = b"454 TLS not available due to temporary reason\r\n".to_vec();

        let mut cve_2011_0411 = ScriptedSmtpBehavior::starttls_plain_ok();
        cve_2011_0411.starttls_reply = b"220 Go ahead\r\n250 Injected plaintext reply\r\n".to_vec();

        let mut pre_tls_auth_only = ScriptedSmtpBehavior::starttls_plain_ok();
        pre_tls_auth_only.pre_tls_ehlo = b"250-mail.example.test\r\n250-STARTTLS\r\n250 AUTH PLAIN\r\n".to_vec();
        pre_tls_auth_only.post_tls_ehlo = b"250-mail.example.test\r\n250 SIZE 10485760\r\n".to_vec();

        let mut auth_535 = ScriptedSmtpBehavior::starttls_plain_ok();
        auth_535.auth_step2_reply = b"535 5.7.8 Bad credentials SECRET_SMTP_535_REPLY\r\n".to_vec();

        let mut auth_454 = ScriptedSmtpBehavior::starttls_plain_ok();
        auth_454.auth_step2_reply = b"454 4.7.0 Temp auth error\r\n".to_vec();

        let mut mail_530 = ScriptedSmtpBehavior::starttls_plain_ok();
        mail_530.mail_from_reply = b"530 5.7.0 Authentication required\r\n".to_vec();

        let mut bare_lf = ScriptedSmtpBehavior::starttls_plain_ok();
        bare_lf.greeting = b"220 bare-lf-greeting\n".to_vec();

        let mut mismatched_multiline = ScriptedSmtpBehavior::starttls_plain_ok();
        mismatched_multiline.pre_tls_ehlo = b"250-mail.example.test\r\n251 STARTTLS\r\n".to_vec();

        let mut oversized_reply = ScriptedSmtpBehavior::starttls_plain_ok();
        oversized_reply.greeting = format!("220 {}\r\n", "X".repeat(2_200)).into_bytes();

        let mut greeting_421 = ScriptedSmtpBehavior::starttls_plain_ok();
        greeting_421.greeting = b"421 Service not available\r\n".to_vec();

        let mut greeting_554 = ScriptedSmtpBehavior::starttls_plain_ok();
        greeting_554.greeting = b"554 No SMTP service here\r\n".to_vec();

        for (label, behavior, expected_code) in [
            ("no_starttls_line0_only", no_starttls, "smtp_starttls_unavailable"),
            ("starttls_502", starttls_502, "smtp_starttls_unavailable"),
            ("starttls_454", starttls_454, "smtp_transient_error"),
            ("cve_2011_0411_pipelined", cve_2011_0411, "smtp_protocol_error"),
            ("rfc3207_discard_pre_tls_auth", pre_tls_auth_only, "smtp_auth_failed"),
            ("auth_535", auth_535, "smtp_auth_failed"),
            ("auth_454", auth_454, "smtp_transient_error"),
            ("mail_530", mail_530, "smtp_auth_failed"),
            ("bare_lf", bare_lf, "smtp_protocol_error"),
            ("mismatched_multiline", mismatched_multiline, "smtp_protocol_error"),
            ("oversized_reply", oversized_reply, "smtp_protocol_error"),
            ("greeting_421", greeting_421, "smtp_transient_error"),
            ("greeting_554", greeting_554, "smtp_permanent_error"),
        ] {
            srv_587.push(behavior);
            let resp = world.call("POST", &format!("{base}/{}/test", route_587.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200, "{label}: {}", resp.text());
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered, "{label} must fail");
            assert_eq!(tr.http_status, None, "{label} must report http_status: None");
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "{label}: {tr:?}");
        }
        // Verify the `no_starttls_line0_only` session never sent AUTH/MAIL FROM in plaintext and `rfc3207_discard_pre_tls_auth` never sent AUTH!
        let all_587 = srv_587.captured();
        assert!(!all_587[1].tls_upgraded && all_587[1].auth_lines.is_empty());
        assert!(
            all_587[5].tls_upgraded && all_587[5].auth_lines.is_empty(),
            "RFC 3207 §4.2 must never use pre-TLS AUTH"
        );

        // 3. Untrusted TLS certificate fails closed as `tls_certificate_invalid` on BOTH 587 STARTTLS and 465 SMTPS!
        let bad_tls_dialer = PortRoutedDialer::new(srv_bad_tls_465.addr, srv_bad_tls_587.addr);
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&resolver) as Arc<dyn DnsResolver>,
            Arc::clone(&bad_tls_dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));
        for r_id in [&route_587.id, &route_465.id] {
            let resp = world.call("POST", &format!("{base}/{r_id}/test"), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some("tls_certificate_invalid"));
        }
        assert!(
            srv_bad_tls_587.captured().iter().all(|s| s.auth_lines.is_empty()),
            "must send zero creds to untrusted TLS"
        );

        // 4. DNS rebinding / SSRF IP checks (`AL-24`, `AL-25`, `TM-38`) dial ZERO sockets!
        coord.set_outbound(Arc::new(OutboundClient::for_tests(
            bounds.outbound,
            Arc::clone(&resolver) as Arc<dyn DnsResolver>,
            Arc::clone(&dialer) as Arc<dyn TcpDialer>,
            Arc::clone(&tls_cfg),
        )));
        let dials_before_blocks = dialer.dials();
        for bad_ips in [
            vec![IpAddr::V4(Ipv4Addr::LOCALHOST)],
            vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))],
            vec![IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))],
            vec![PUBLIC_V4, IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001))],
        ] {
            resolver.set_ips(bad_ips);
            let resp = world.call("POST", &format!("{base}/{}/test", route_587.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some("destination_blocked"));
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "SSRF DNS answers must dial ZERO sockets");
        resolver.set_ips(vec![PUBLIC_V4]);

        // 5. Tampered DB config/secret fail-closed matrix (ZERO sockets dialed!).
        let keys = SealingKeys::parse(SEALING_KEYS).expect("keys");
        let bad_pw_extra = keys
            .seal(SealedPlace::AlertRouteSecret, &route_587.id, [0x21u8; 24], br#"{"password":"ok","extra":"no"}"#)
            .expect("seal");
        let bad_pw_ctrl = keys
            .seal(SealedPlace::AlertRouteSecret, &route_587.id, [0x22u8; 24], br#"{"password":"bad\r\npw"}"#)
            .expect("seal");
        let ok_pw = keys
            .seal(SealedPlace::AlertRouteSecret, &route_587.id, [0x23u8; 24], br#"{"password":"ok-pw"}"#)
            .expect("seal");

        let tampered_cases: [(&str, AlertRouteSecretMutation, &str); 6] = [
            (
                r#"{"from_address":"alerts@example.com","host":"mail.example.test","port":25,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#,
                AlertRouteSecretMutation::Clear,
                "invalid_route_config",
            ),
            (
                r#"{"from_address":"alerts@example.com","host":"mail.localhost","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#,
                AlertRouteSecretMutation::Clear,
                "destination_blocked",
            ),
            (
                r#"{"from_address":"alerts@example.com","host":"mail.example.test","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"],"username":"tester"}"#,
                AlertRouteSecretMutation::Clear,
                "route_secret_unreadable",
            ),
            (
                r#"{"from_address":"alerts@example.com","host":"mail.example.test","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"],"username":"tester"}"#,
                AlertRouteSecretMutation::Replace(bad_pw_extra),
                "route_secret_unreadable",
            ),
            (
                r#"{"from_address":"alerts@example.com","host":"mail.example.test","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"],"username":"tester"}"#,
                AlertRouteSecretMutation::Replace(bad_pw_ctrl),
                "route_secret_unreadable",
            ),
            (
                r#"{"from_address":"alerts@example.com","host":"mail.example.test","port":587,"tls_mode":"starttls","to_addresses":["ops@example.com"]}"#,
                AlertRouteSecretMutation::Replace(ok_pw),
                "invalid_route_config",
            ),
        ];
        for (cfg_json, secret_mut, expected_code) in tampered_cases {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("op").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            tx.lock_alert_route(&route_587.id).await.expect("lock route");
            tx.apply_alert_route_update(&UpdateAlertRouteInput {
                route_id: route_587.id.clone(),
                name: route_587.name.clone(),
                min_severity: route_587.min_severity,
                enabled: true,
                config_json: cfg_json.to_owned(),
                secret: secret_mut,
                updated_ms: VALID_WALL_MS + 1,
            })
            .await
            .expect("tamper update");
            tx.commit().await.expect("commit");

            let resp = world.call("POST", &format!("{base}/{}/test", route_587.id), Some(&cookie), Some("{}")).await;
            assert_eq!(resp.status, 200);
            let tr: TestAlertRouteResponse = serde_json::from_slice(&resp.body).expect("tr");
            assert!(!tr.delivered);
            assert_eq!(tr.error_code.as_deref(), Some(expected_code), "response={tr:?}");
        }
        assert_eq!(dialer.dials(), dials_before_blocks, "tampered SMTP routes must dial ZERO sockets");

        // 6. Verify audit counts and zero credential/host/mailbox/reply-text leaks across audit & server logs.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        assert!(actions(&audit_entries).iter().filter(|a| **a == "alert_route.test").count() >= 27);
        let audit_dump = format!("{audit_entries:?}");
        let post_logs = world.server.log.lines().into_iter().skip(logs_before).collect::<Vec<_>>().join("\n");
        let b64_auth = encode_base64_standard(format!("\0tester\0{pw}").as_bytes());
        for forbidden in [
            pw.as_str(),
            b64_auth.as_str(),
            "mail.example.test",
            "alerts@example.com",
            "ops@example.com",
            "SECRET_SMTP_BANNER",
            "SECRET_SMTP_535_REPLY",
            "127.0.0.1",
            "169.254.169.254",
        ] {
            assert!(!audit_dump.contains(forbidden), "audit leaked {forbidden}");
            assert!(!post_logs.contains(forbidden), "server log leaked {forbidden}");
        }
        owned.stop().await;
    });
}
