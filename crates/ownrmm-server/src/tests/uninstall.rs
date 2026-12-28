//! Real-socket integration tests for `P2.6f` Session 2:
//! - Step-up remote uninstall (`POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall`),
//!   live `agent.uninstall` push (zero operator PII, `PR-183`), `agent.uninstall_report` -> durable
//!   `agent.uninstall_ack` receipt + clean `1000` closure (`PR-184`, `PR-185`), immutable confirmed
//!   history (`GET /api/v1/tenants/{tenant_id}/uninstall-history`, `MT-141`), `agent_removed` alert +
//!   webhook delivery (`AL-42`, `AL-36`, `TM-37`), unfinished job interruption + secret erasure (`TM-50`),
//!   and `409 device_agent_removed` / `device_already_removed` / `device_revoked` refusals (`MT-140`, `MT-141`).
//! - Local uninstall reports with Windows account actor and `unknown` actor fallback (`PR-184`),
//!   pending remote request superseding (`superseded_local`), `%3A` cursor pagination (`MT-141.2`),
//!   lost-ack `duplicate` / `already_removed` retries, and `PR-186.3` post-removal channel restriction.
//! - Unauthenticated removal report refusal, pre-`hello` refusal, forged `remote_operator` `request_id`
//!   refusal (`unknown_request`), and archived-tenant `rejected` (`archived_tenant`) semantics (`PR-182`, `PR-185`).
//! - Missing receipt & sudden power loss leaving the device `offline` (`AL-17`), while confirmed
//!   `agent_removed` devices are excluded from `device_offline` and synchronously cleared from active
//!   `site_offline_members` (`AL-17`, `AL-42`, `PR-185.7`).
//! - Old agent / new server compatibility (`PR-149`, `PR-182.4`) and reconnect `hello` dispatch (`PR-183`).

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::testing::run;
use ownrmm_db::{ArchiveOutcome, Hold, JobState, Role, TenantScope};
use ownrmm_proto::alert::{AlertSeverity, AlertState};
use ownrmm_proto::api::{
    AlertListResponse, AlertRouteInfo, CreatedEnrollmentToken, DeviceInfo, DeviceSummary,
    DeviceUninstallHistoryResponse, DeviceUninstallRequestResponse, FleetDeviceInfo, Page, SiteInfo,
    SiteOfflineMembersPage,
};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken, build_enroll_request};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use ownrmm_proto::uninstall::{
    AgentUninstallReport, DeviceUninstallRequestStatus, UNINSTALL_FEATURE, UninstallAckStatus, UninstallActorKind,
    UninstallActorReport, UninstallMechanism, UninstallRecordActorKind, UninstallRejectReason, UninstallSource,
};
use rustls::{ServerConfig, ServerConnection};
use serde_json::json as sjson;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;

use super::authority::until;
use super::channel::{TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::{Payload, request};
use super::pki::TestCa;
use super::world::{World, actions};
use super::{AGENT_MARK, AGENT_ORIGIN, CLIENT, Listener, error_code, roomy_bounds};
use crate::delivery::{run_delivery_sweep_once, sign_webhook_payload};
use crate::entropy::new_id;
use crate::outbound::{
    BoxFuture, DnsResolver, OutboundBounds, OutboundClient, TcpDialer, check_allowed_ip, test_tls_config,
};

const PUBLIC_V4: IpAddr = IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34));
const VALID_WALL_MS: u64 = 1_700_000_000_000;

#[derive(Debug)]
struct ScriptedResolver {
    ips: Vec<IpAddr>,
}

impl ScriptedResolver {
    fn constant(ips: Vec<IpAddr>) -> Arc<Self> {
        Arc::new(Self { ips })
    }
}

impl DnsResolver for ScriptedResolver {
    fn resolve<'a>(&'a self, _host: &'a str, _port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        let ips = self.ips.clone();
        Box::pin(async move { Ok(ips) })
    }
}

#[derive(Debug)]
struct RoutedDialer {
    target: SocketAddr,
    dials: AtomicUsize,
}

impl RoutedDialer {
    fn to(target: SocketAddr) -> Arc<Self> {
        Arc::new(Self { target, dials: AtomicUsize::new(0) })
    }
}

impl TcpDialer for RoutedDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        assert!(check_allowed_ip(addr.ip()).is_ok(), "TM-38 violation on {addr}");
        self.dials.fetch_add(1, Ordering::SeqCst);
        let target = self.target;
        Box::pin(async move { TcpStream::connect(target).await })
    }
}

#[derive(Debug, Clone)]
struct CapturedWebhook {
    headers: Vec<(String, String)>,
    body: Vec<u8>,
}

impl CapturedWebhook {
    fn header_ci(&self, name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k.eq_ignore_ascii_case(name)).map(|(_, v)| v.as_str())
    }
}

struct WebhookReceiver {
    addr: SocketAddr,
    captured: Arc<Mutex<Vec<CapturedWebhook>>>,
    stop_tx: watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
}

impl WebhookReceiver {
    async fn start(tls_config: Arc<ServerConfig>) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind receiver");
        let addr = listener.local_addr().expect("local addr");
        let captured = Arc::new(Mutex::new(Vec::new()));
        let captured_bg = captured.clone();
        let (stop_tx, mut stop_rx) = watch::channel(false);

        let task = tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = stop_rx.changed() => {
                        if *stop_rx.borrow() {
                            break;
                        }
                    }
                    accepted = listener.accept() => {
                        let Ok((mut tcp, _)) = accepted else { break };
                        let tls = tls_config.clone();
                        let cap = captured_bg.clone();
                        tokio::spawn(async move {
                            let mut conn = match ServerConnection::new(tls) {
                                Ok(c) => c,
                                Err(_) => return,
                            };
                            let mut raw = Vec::new();
                            let mut buf = [0u8; 4096];
                            // Complete TLS handshake + read HTTP/1.1 request.
                            loop {
                                while conn.wants_write() {
                                    let mut out = Vec::new();
                                    if conn.write_tls(&mut out).is_err() {
                                        return;
                                    }
                                    if !out.is_empty() && tcp.write_all(&out).await.is_err() {
                                        return;
                                    }
                                }
                                let _ = tcp.flush().await;
                                if let Some(req) = try_parse_http_request(&raw) {
                                    cap.lock().expect("cap").push(req);
                                    let resp = b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
                                    let _ = std::io::Write::write_all(&mut conn.writer(), resp);
                                    conn.send_close_notify();
                                    while conn.wants_write() {
                                        let mut out = Vec::new();
                                        if conn.write_tls(&mut out).is_err() || out.is_empty() {
                                            break;
                                        }
                                        let _ = tcp.write_all(&out).await;
                                    }
                                    let _ = tcp.flush().await;
                                    return;
                                }
                                let n = match tcp.read(&mut buf).await {
                                    Ok(0) | Err(_) => return,
                                    Ok(n) => n,
                                };
                                let mut slice = &buf[..n];
                                if conn.read_tls(&mut slice).is_err() {
                                    return;
                                }
                                if conn.process_new_packets().is_err() {
                                    return;
                                }
                                let mut plain = [0u8; 4096];
                                loop {
                                    match std::io::Read::read(&mut conn.reader(), &mut plain) {
                                        Ok(0) => break,
                                        Ok(k) => raw.extend_from_slice(&plain[..k]),
                                        Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
                                        Err(_) => return,
                                    }
                                }
                            }
                        });
                    }
                }
            }
        });

        Self { addr, captured, stop_tx, task }
    }

    fn captured(&self) -> Vec<CapturedWebhook> {
        self.captured.lock().expect("cap").clone()
    }

    async fn stop(self) {
        let _ = self.stop_tx.send(true);
        let _ = self.task.await;
    }
}

fn try_parse_http_request(raw: &[u8]) -> Option<CapturedWebhook> {
    let head_end = raw.windows(4).position(|w| w == b"\r\n\r\n")?;
    let head = std::str::from_utf8(&raw[..head_end]).ok()?;
    let mut lines = head.split("\r\n");
    let _req_line = lines.next()?;
    let mut headers = Vec::new();
    let mut content_len: usize = 0;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_owned();
            let val = v.trim().to_owned();
            if key.eq_ignore_ascii_case("content-length") {
                content_len = val.parse().ok()?;
            }
            headers.push((key, val));
        }
    }
    let body_start = head_end + 4;
    if raw.len() < body_start + content_len {
        return None;
    }
    Some(CapturedWebhook { headers, body: raw[body_start..body_start + content_len].to_vec() })
}

async fn enroll_device_at_site(world: &World, cookie: &str, tenant: &Id, site_id: &Id, seed: u8) -> (Id, SigningKey) {
    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/enrollment-tokens"),
            Some(cookie),
            Some(&sjson!({ "site_id": site_id.as_str(), "lifetime_s": 3600, "max_uses": 1 }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "{}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("CreatedEnrollmentToken");
    let token = EnrollmentToken::parse(&created.token).expect("valid token");

    let key = SigningKey::from_seed(KeyFamily::Device, &[seed; 32]);
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: format!("uninstall-host-{seed}"),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("v"),
        time_ms: world.now_ms(),
    };
    let body = build_enroll_request(&key, &token, facts).expect("enroll body");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(CLIENT)
        .header("content-type", "application/json")
        .payload(Payload::Sized(body));
    let reply = world.server.send(Listener::Agent, &req).await;
    assert_eq!(reply.status, 200, "enroll failed: {} {}", reply.status, reply.text());
    let enrolled = ownrmm_proto::enroll::EnrollResponse::decode(&reply.body).expect("EnrollResponse");
    (enrolled.device_id, key)
}

/// Writes these rows, and first what the server itself has still to write: a disconnect that its own flusher wrote later
/// would put the time back to now.
async fn flush_presence_rows(world: &World, rows: &[Presence]) {
    let state = &world.state().0;
    state.presence.flush_once(&world.db, state.clock.monotonic_ms()).await.expect("the server's own flush");
    let epoch = state.presence.epoch().expect("active server holds presence epoch");
    let _ = cross_tenant::presence_flush(&world.db, epoch, rows).await.expect("presence_flush");
}

async fn trigger_site_offline_sweep(world: &World) {
    let before = world.state().0.site_offline.sweeps_completed();
    world.state().0.site_offline.request_sweep();
    until("site offline sweep completed", || world.state().0.site_offline.sweeps_completed() > before).await;
}

/// Proves the full remote step-up uninstall lifecycle:
/// `POST .../uninstall` (step-up, query guard, role/tenant checks, idempotent repeat) -> live `agent.uninstall`
/// (zero operator PII) -> `agent.uninstall_report` -> `agent.uninstall_ack` (`accepted`) + clean `1000` close
/// -> `DeviceInfo` / `DeviceSummary` / `FleetDeviceInfo` / `GET .../uninstall-history` -> unfinished job
/// interrupted & sealed secret erased (`TM-50`) -> `409 device_agent_removed` on jobs -> `409 device_already_removed`
/// on repeat uninstall -> `agent_removed` `warning` alert + signed TLS webhook delivery (`AL-42`, `AL-36`)
/// -> verified end-to-end audit chain.
#[test]
fn pr_182_to_186_al_42_mt_141_step_up_remote_uninstall_receipt_alert_delivery_and_history() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.state().0.delivery.set_paused(true);
        world.wall().set_ms(VALID_WALL_MS);

        let admin = world.operator("uninstall-admin", true).await;
        let tech = world.operator("uninstall-tech", false).await;
        let outsider = world.operator("uninstall-out", false).await;

        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Uninstall Tenant A").await;
        let tenant_b = world.tenant(&admin_cookie, "Uninstall Tenant B").await;
        world.give(&tenant_a, &admin, &tech, Role::Technician).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;

        // Configure hermetic real-TLS webhook receiver for `AL-42` delivery proof.
        let ca = TestCa::generate([1; 32], "Uninstall Test CA");
        let leaf = ca.issue_server_cert([2; 32], &["hooks.example.test"], &[], "200101000000Z", "350101000000Z");
        let receiver = WebhookReceiver::start(leaf.server_config_tls13()).await;
        let dialer = RoutedDialer::to(receiver.addr);
        let outbound = OutboundClient::for_tests(
            OutboundBounds::default(),
            ScriptedResolver::constant(vec![PUBLIC_V4]),
            dialer,
            test_tls_config(ca.root_store(), world.wall().clone()),
        );
        world.state().0.delivery.set_outbound(Arc::new(outbound));

        let signing_secret = "whsec_uninstall_test_secret_0123456789";
        let route_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/alert-routes"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "name": "Uninstall Webhook",
                        "min_severity": "info",
                        "enabled": true,
                        "config": { "channel": "webhook", "url": "https://hooks.example.test/events" },
                        "secret": { "channel": "webhook", "signing_secret": signing_secret }
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(route_reply.status, 201, "create route: {}", route_reply.text());
        let _route: AlertRouteInfo = serde_json::from_slice(&route_reply.body).expect("AlertRouteInfo");

        // Enroll device A in tenant A and connect with `uninstall.v1` + `job.start-grant`.
        let (dev_a, key_a) = enroll_device(world, &admin_cookie, &tenant_a, "Clinic HQ", 0x41).await;
        let dev_a_info_before: DeviceInfo = {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}"), Some(&admin_cookie), None)
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("DeviceInfo")
        };
        let site_a = dev_a_info_before.site_id.clone();

        // Queue an ad-hoc job with a secret env var BEFORE connecting so it stays `queued` with `secret_env_sealed`.
        let secret_val = "SuperSecretUninstallJobToken_998877!";
        let job_req_id = new_id().expect("job req id");
        let job_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/jobs/ad-hoc"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "request_id": job_req_id.as_str(),
                        "device_ids": [dev_a.as_str()],
                        "interpreter": "powershell",
                        "body": "Write-Output 'hi'",
                        "args": [],
                        "env": { "SECRET_TOKEN": secret_val },
                        "secret_env": ["SECRET_TOKEN"],
                        "stdin": null,
                        "timeout_s": 60,
                        "output_cap_bytes": 1024,
                        "expires_in_s": 3600
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(job_reply.status, 201, "queue secret job: {}", job_reply.text());
        let job_created: serde_json::Value = serde_json::from_slice(&job_reply.body).expect("job created");
        let queued_job_id = Id::parse(job_created["jobs"][0]["id"].as_str().expect("job id")).expect("valid job id");

        // Connect device A with `uninstall.v1` ONLY (so `job.start-grant` does not claim the queued job yet).
        let agent_addr = world.server.address(Listener::Agent);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let welcome = ws.authenticate(&dev_a, &key_a, world.now_ms()).await;
        assert!(welcome.features.contains(&UNINSTALL_FEATURE.to_owned()));
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_a hello received", || {
            world.state().0.channels.connection_info(&dev_a).is_some_and(|i| i.hello_received)
        })
        .await;

        // Authorization & validation checks before happy path.
        let uninstall_path = format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}/uninstall");

        // Technician -> 403 permission_denied.
        let tech_cookie = world.session(&tech).await;
        let r_tech = world.call("POST", &uninstall_path, Some(&tech_cookie), Some("{}")).await;
        assert_eq!((r_tech.status, error_code(&r_tech).as_str()), (403, "permission_denied"));

        // Foreign tenant admin -> 404 not_found.
        let out_cookie = world.session(&outsider).await;
        let r_out = world.call("POST", &uninstall_path, Some(&out_cookie), Some("{}")).await;
        assert_eq!((r_out.status, error_code(&r_out).as_str()), (404, "not_found"));

        // Stale step-up -> 403 step_up_required (advance clock past 5 minutes).
        let stale_admin_cookie = world.session(&admin).await;
        world.wall().advance_ms(301_000);
        let r_stale = world.call("POST", &uninstall_path, Some(&stale_admin_cookie), Some("{}")).await;
        assert_eq!((r_stale.status, error_code(&r_stale).as_str()), (403, "step_up_required"));

        // Fresh step-up session.
        let fresh_cookie = world.session(&admin).await;

        // Non-empty query string -> 400 bad_request (`MT-141.1`).
        let r_query =
            world.call("POST", &format!("{uninstall_path}?force=true"), Some(&fresh_cookie), Some("{}")).await;
        assert_eq!((r_query.status, error_code(&r_query).as_str()), (400, "bad_request"));

        // Happy path: POST .../uninstall with fresh step-up -> 200 OK + live `agent.uninstall` push.
        let audit_before = world.tenant_audit(&tenant_a, &admin).await.len();
        let r_req = world.call("POST", &uninstall_path, Some(&fresh_cookie), Some("{}")).await;
        assert_eq!(r_req.status, 200, "remote uninstall: {}", r_req.text());
        let req_resp: DeviceUninstallRequestResponse =
            serde_json::from_slice(&r_req.body).expect("DeviceUninstallRequestResponse");
        assert!(!req_resp.already_pending);
        assert!(req_resp.device_connected);
        assert_eq!(req_resp.agent_supports_uninstall, Some(true));
        assert!(req_resp.dispatched);
        assert_eq!(req_resp.request.device_id, dev_a);
        assert_eq!(req_resp.request.requested_by, admin.id);
        assert_eq!(req_resp.request.requested_by_display_name.as_deref(), Some("uninstall-admin"));
        assert_eq!(req_resp.request.status, DeviceUninstallRequestStatus::Pending);
        assert_eq!(req_resp.request.dispatched_at_ms, None, "dispatched_at is stamped by channel.rs on wire write");
        assert_eq!(req_resp.request.resolved_at_ms, None);

        // Exactly 1 `device.uninstall_request` audit entry written.
        let audit_after_req = world.tenant_audit(&tenant_a, &admin).await;
        assert_eq!(audit_after_req.len(), audit_before + 1);
        assert_eq!(actions(&audit_after_req[audit_before..]), ["device.uninstall_request"]);

        // Repeat POST .../uninstall -> 200 OK `already_pending: true`, 0 extra audit entries (`MT-72`).
        let r_repeat = world.call("POST", &uninstall_path, Some(&fresh_cookie), Some("{}")).await;
        assert_eq!(r_repeat.status, 200);
        let repeat_resp: DeviceUninstallRequestResponse =
            serde_json::from_slice(&r_repeat.body).expect("repeat response");
        assert!(repeat_resp.already_pending);
        assert_eq!(repeat_resp.request.id, req_resp.request.id);
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before + 1);

        // Pending request alone NEVER marks `agent_removed_ms` or opens an `agent_removed` alert (`PR-183`).
        {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}"), Some(&fresh_cookie), None)
                .await;
            assert_eq!(r.status, 200);
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
            assert_eq!(info.agent_removed_ms, None);
            assert_eq!(info.agent_removal, None);
            assert_eq!(info.pending_uninstall_request.as_ref().map(|p| &p.id), Some(&req_resp.request.id));
        }

        // Read live `agent.uninstall` frame(s) on the agent WebSocket (skipping any `policy.set` if present)
        // and verify zero operator PII/UUIDs on the wire (`PR-183`, `TM-34`).
        let mut received_cmd = None;
        for _ in 0..4 {
            let raw = ws.expect_text().await;
            let raw_text = std::str::from_utf8(&raw).expect("utf8");
            let framed =
                ownrmm_proto::channel::decode_server_frame(&raw, &ownrmm_proto::limits::Limits::defaults().effective())
                    .expect("decode server frame");
            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                assert!(!raw_text.contains(admin.email.as_str()), "operator email leaked on wire");
                assert!(!raw_text.contains(admin.id.as_str()), "operator id leaked on wire");
                assert!(!raw_text.contains("uninstall-admin"), "operator display name leaked on wire");
                received_cmd = Some(cmd);
                break;
            }
        }
        let cmd = received_cmd.expect("agent received live agent.uninstall frame");
        assert_eq!(cmd.request_id, req_resp.request.id);
        assert_eq!(cmd.requested_at_ms, req_resp.request.requested_at_ms);

        // Once the wire frame has been written, `channel.rs` records `dispatched_at_ms` in PostgreSQL (`MT-140.2`).
        let mut stamped = false;
        for _ in 0..40 {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}"), Some(&fresh_cookie), None)
                .await;
            assert_eq!(r.status, 200);
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
            if info.pending_uninstall_request.as_ref().and_then(|p| p.dispatched_at_ms).is_some() {
                stamped = true;
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        assert!(stamped, "channel.rs must record dispatched_at_ms after writing agent.uninstall on wire");

        // Agent sends authenticated `agent.uninstall_report` referencing `cmd.request_id`.
        // Even if the endpoint supplies a bogus local actor, server must attribute authoritatively to the operator (`PR-185.4`).
        let report_id = new_id().expect("report id");
        let collected_at_ms = world.now_ms();
        let report = AgentUninstallReport {
            report_id: report_id.clone(),
            source: UninstallSource::RemoteOperator,
            request_id: Some(cmd.request_id.clone()),
            mechanism: UninstallMechanism::ServiceCommand,
            actor: UninstallActorReport {
                kind: UninstallActorKind::WindowsAccount,
                name: Some("FORGED\\spoofed".to_owned()),
                sid: Some("S-1-5-21-9-9-9-9".to_owned()),
            },
            collected_at_ms,
            time_source: InventoryTimeSource::ServerEstimate,
        };
        ws.send_agent_frame(2, None, AgentFrame::AgentUninstallReport(Box::new(report))).await;

        // Read `agent.uninstall_ack` (`accepted`) — skipping duplicate `agent.uninstall` from the repeat POST if queued.
        let mut ack_received = None;
        for _ in 0..4 {
            let framed = ws.recv_server_frame().await;
            if let ServerFrame::AgentUninstallAck(ack) = framed.frame {
                assert_eq!(framed.re, Some(2));
                ack_received = Some(ack);
                break;
            }
        }
        let ack = ack_received.expect("received agent.uninstall_ack");
        assert_eq!(ack.report_id, report_id);
        assert_eq!(ack.status, UninstallAckStatus::Accepted);
        assert!(ack.confirmed_at_ms.is_some());
        assert_eq!(ack.reason, None);

        // Server closes the channel cleanly with `1000` Normal Closure after flushing receipt (`PR-185.6`).
        let _reason = ws.expect_close(close::NORMAL).await;

        // Verify DeviceInfo, DeviceSummary, and FleetDeviceInfo all reflect `agent_removed_ms` & authoritative actor.
        let confirmed_ms = ack.confirmed_at_ms.expect("confirmed_at_ms");
        {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a}"), Some(&fresh_cookie), None)
                .await;
            assert_eq!(r.status, 200);
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("DeviceInfo");
            assert_eq!(info.agent_removed_ms, Some(confirmed_ms));
            assert!(!info.connected);
            assert_eq!(info.pending_uninstall_request, None);
            let rem = info.agent_removal.expect("agent_removal populated");
            assert_eq!(rem.report_id, report_id);
            assert_eq!(rem.site_id, site_a);
            assert_eq!(rem.source, UninstallSource::RemoteOperator);
            assert_eq!(rem.mechanism, UninstallMechanism::ServiceCommand);
            assert_eq!(rem.uninstall_request_id, Some(req_resp.request.id.clone()));
            assert_eq!(rem.actor.kind, UninstallRecordActorKind::Operator);
            assert_eq!(rem.actor.operator_id, Some(admin.id.clone()));
            assert_eq!(rem.actor.operator_display_name.as_deref(), Some("uninstall-admin"));
            assert_eq!(rem.actor.name, None);
            assert_eq!(rem.actor.sid, None);
            assert_eq!(rem.confirmed_at_ms, confirmed_ms);
        }
        {
            let r = world.call("GET", &format!("/api/v1/tenants/{tenant_a}/devices"), Some(&fresh_cookie), None).await;
            assert_eq!(r.status, 200);
            let page: Page<DeviceSummary> = serde_json::from_slice(&r.body).expect("Page<DeviceSummary>");
            let sum = page.items.iter().find(|d| d.id == dev_a).expect("dev_a in list");
            assert_eq!(sum.agent_removed_ms, Some(confirmed_ms));
        }
        {
            let r = world.call("GET", "/api/v1/fleet/devices", Some(&fresh_cookie), None).await;
            assert_eq!(r.status, 200);
            let page: Page<FleetDeviceInfo> = serde_json::from_slice(&r.body).expect("Page<FleetDeviceInfo>");
            let item = page.items.iter().find(|d| d.device_id == dev_a).expect("dev_a in fleet");
            assert_eq!(item.agent_removed_ms, Some(confirmed_ms));
        }

        // Verify `GET /api/v1/tenants/{tenant_id}/uninstall-history` filtering & 400/404 validation (`MT-141.2`).
        {
            let r = world
                .call(
                    "GET",
                    &format!(
                        "/api/v1/tenants/{tenant_a}/uninstall-history?site_id={site_a}&device_id={dev_a}&source=remote_operator&limit=10"
                    ),
                    Some(&fresh_cookie),
                    None,
                )
                .await;
            assert_eq!(r.status, 200, "{}", r.text());
            let hist: DeviceUninstallHistoryResponse =
                serde_json::from_slice(&r.body).expect("DeviceUninstallHistoryResponse");
            assert_eq!(hist.items.len(), 1);
            assert_eq!(hist.items[0].device_id, dev_a);
            assert_eq!(hist.items[0].actor.kind, UninstallRecordActorKind::Operator);
            assert_eq!(hist.next_cursor, None);

            // source=local returns 0 items.
            let r_local = world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_a}/uninstall-history?source=local"),
                    Some(&fresh_cookie),
                    None,
                )
                .await;
            assert_eq!(r_local.status, 200);
            let hist_local: DeviceUninstallHistoryResponse = serde_json::from_slice(&r_local.body).expect("hist");
            assert!(hist_local.items.is_empty());

            // Unknown site_id / device_id -> 404; bad query -> 400; foreign tenant -> 404.
            let r_missing_site = world
                .call(
                    "GET",
                    &format!(
                        "/api/v1/tenants/{tenant_a}/uninstall-history?site_id=00000000-0000-4000-8000-000000000000"
                    ),
                    Some(&fresh_cookie),
                    None,
                )
                .await;
            assert_eq!((r_missing_site.status, error_code(&r_missing_site).as_str()), (404, "not_found"));
            let r_bad_limit = world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_a}/uninstall-history?limit=201"),
                    Some(&fresh_cookie),
                    None,
                )
                .await;
            assert_eq!((r_bad_limit.status, error_code(&r_bad_limit).as_str()), (400, "bad_request"));
            let r_foreign = world
                .call("GET", &format!("/api/v1/tenants/{tenant_a}/uninstall-history"), Some(&out_cookie), None)
                .await;
            assert_eq!((r_foreign.status, error_code(&r_foreign).as_str()), (404, "not_found"));
        }

        // Verify unfinished job was interrupted and its sealed secret was erased (`TM-50`, `PR-185.6`).
        {
            let scope_a =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope_a.begin_read(&world.db).await.expect("read tx");
            let rec = tx.job_record(&queued_job_id).await.expect("job record").expect("exists");
            assert_eq!(rec.state, JobState::Interrupted);
            assert!(rec.finished_ms.is_some());
            assert!(!rec.has_sealed_secret, "TM-50: secret_env_sealed must be erased on uninstall confirmation");
            assert_eq!(rec.secret_key_version, None);
        }

        // Verify new ad-hoc job on `agent_removed` device is refused `409 device_agent_removed` (`MT-140.3`).
        {
            let req2 = new_id().expect("job req 2");
            let r_job = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/jobs/ad-hoc"),
                    Some(&fresh_cookie),
                    Some(
                        &sjson!({
                            "request_id": req2.as_str(),
                            "device_ids": [dev_a.as_str()],
                            "interpreter": "powershell",
                            "body": "Write-Output 'blocked'",
                            "args": [],
                            "env": {},
                            "secret_env": [],
                            "stdin": null,
                            "timeout_s": 60,
                            "output_cap_bytes": 1024,
                            "expires_in_s": 3600
                        })
                        .to_string(),
                    ),
                )
                .await;
            assert_eq!((r_job.status, error_code(&r_job).as_str()), (409, "device_agent_removed"));
        }

        // Verify repeat POST .../uninstall on already-removed device -> `409 device_already_removed` (`MT-141.1`).
        {
            let r_again = world.call("POST", &uninstall_path, Some(&fresh_cookie), Some("{}")).await;
            assert_eq!((r_again.status, error_code(&r_again).as_str()), (409, "device_already_removed"));
        }

        // Verify dedicated `agent_removed` `warning` alert opened with static ASCII title (`AL-42`).
        {
            let r_alerts = world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant_a}/alerts?kind=agent_removed"),
                    Some(&fresh_cookie),
                    None,
                )
                .await;
            assert_eq!(r_alerts.status, 200);
            let list: AlertListResponse = serde_json::from_slice(&r_alerts.body).expect("AlertListResponse");
            assert_eq!(list.alerts.len(), 1);
            let alert = &list.alerts[0];
            assert_eq!(alert.kind, "agent_removed");
            assert_eq!(alert.severity, AlertSeverity::Warning);
            assert_eq!(alert.state, AlertState::Open);
            assert_eq!(alert.title, "Agent removed by operator");
            assert_eq!(alert.device_id, Some(dev_a.clone()));
            assert_eq!(alert.site_id, Some(site_a.clone()));
            assert!(!alert.title.contains("FORGED"));
            assert!(!alert.title.contains(admin.email.as_str()));
        }

        // Deliver the `agent_removed` alert through the real constrained outbound webhook pipeline (`AL-36`, `AL-42`).
        let (_stop_tx, stop_rx) = watch::channel(false);
        let sweep = run_delivery_sweep_once(world.state(), &stop_rx).await;
        assert!(sweep.deliveries_queued >= 1, "expected agent_removed alert fanned out: {sweep:?}");
        assert!(sweep.delivered >= 1, "expected webhook delivery dispatched: {sweep:?}");
        let webhooks = receiver.captured();
        assert_eq!(webhooks.len(), 1, "exactly one signed webhook delivered");
        let wh = &webhooks[0];
        let sig_hdr = wh.header_ci("x-ownrmm-signature-256").expect("signature header");
        let expected_sig = sign_webhook_payload(signing_secret.as_bytes(), &wh.body);
        assert_eq!(sig_hdr, expected_sig, "HMAC-SHA256 signature must verify");
        let wh_json: serde_json::Value = serde_json::from_slice(&wh.body).expect("webhook json");
        assert_eq!(wh_json["v"], 1);
        assert_eq!(wh_json["kind"], "agent_removed");
        assert_eq!(wh_json["severity"], "warning");
        assert_eq!(wh_json["title"], "Agent removed by operator");
        assert_eq!(wh_json["detail"]["actor_kind"], "operator");
        assert_eq!(wh_json["detail"]["operator_id"], admin.id.as_str());
        assert_eq!(wh_json["detail"]["uninstall_request_id"], req_resp.request.id.as_str());
        assert!(!std::str::from_utf8(&wh.body).expect("utf8").contains(admin.email.as_str()));

        // Verify zero secret or endpoint actor text leaked into server logs (`TM-50`, `AL-2`).
        for line in world.server.log.lines() {
            assert!(!line.contains(secret_val), "secret job env leaked to log");
            assert!(!line.contains("FORGED\\spoofed"), "untrusted endpoint actor leaked to log");
            assert!(!line.contains(signing_secret), "webhook secret leaked to log");
        }

        // Verify audit chain integrity end-to-end (`D-15`).
        let audit_final = world.tenant_audit(&tenant_a, &admin).await;
        assert!(audit_final.iter().any(|e| e.entry.action == "device.uninstall_request"));
        assert!(audit_final.iter().any(|e| e.entry.action == "device.agent_removed"));
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "{reports:?}");

        receiver.stop().await;
        owned.stop().await;
    });
}

/// Proves local uninstall reports (both Windows account with untrusted markup and `unknown` actor fallback),
/// superseding pending remote requests (`superseded_local`), `%3A` keyset pagination, lost-ack `duplicate` /
/// `already_removed` retries, `PR-186.3` post-removal channel restriction, and revoking an `agent_removed` device.
#[test]
fn pr_184_pr_185_al_42_local_uninstall_windows_actor_unknown_fallback_and_history_pagination() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);

        let admin = world.operator("local-uninst-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Local Uninstall Tenant").await;

        let site_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/sites"),
                Some(&cookie),
                Some(&sjson!({"name": "Branch"}).to_string()),
            )
            .await;
        assert_eq!(site_r.status, 201);
        let site: SiteInfo = serde_json::from_slice(&site_r.body).expect("SiteInfo");

        let (dev_win, key_win) = enroll_device_at_site(world, &cookie, &tenant, &site.id, 0x51).await;
        let (dev_unk, key_unk) = enroll_device_at_site(world, &cookie, &tenant, &site.id, 0x52).await;
        let (dev_rev, _key_rev) = enroll_device_at_site(world, &cookie, &tenant, &site.id, 0x53).await;

        // Revoke `dev_rev` and prove `POST .../uninstall` returns `409 device_revoked` (`MT-141.1`).
        let r_rev = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_rev}/revoke"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(r_rev.status, 200);
        let r_uninst_rev = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_rev}/uninstall"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!((r_uninst_rev.status, error_code(&r_uninst_rev).as_str()), (409, "device_revoked"));

        // Create an offline pending remote uninstall request on `dev_win` first so we prove:
        // (a) `hello` dispatches it on reconnect (`PR-183`), and
        // (b) a local uninstall supersedes it (`superseded_local`, `PR-185.5`).
        let r_pending = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_win}/uninstall"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(r_pending.status, 200);
        let pending_resp: DeviceUninstallRequestResponse = serde_json::from_slice(&r_pending.body).expect("resp");
        assert!(!pending_resp.device_connected);
        assert_eq!(pending_resp.agent_supports_uninstall, None);
        assert!(!pending_resp.dispatched);

        let agent_addr = world.server.address(Listener::Agent);
        let mut ws_win = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_win.authenticate(&dev_win, &key_win, world.now_ms()).await;
        ws_win.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;

        // Reconnect dispatches pending `agent.uninstall` (`PR-183`).
        let mut saw_pending_cmd = false;
        for _ in 0..4 {
            let framed = ws_win.recv_server_frame().await;
            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                assert_eq!(cmd.request_id, pending_resp.request.id);
                saw_pending_cmd = true;
                break;
            }
        }
        assert!(saw_pending_cmd, "pending remote uninstall must dispatch on reconnect hello");

        // Now `dev_win` reports a LOCAL uninstall by a Windows account carrying hostile markup/mentions (`AL-2`).
        let hostile_actor = "CONTOSO\\alice @everyone <script>alert(1)</script>";
        let win_sid = "S-1-5-21-3623811015-3361044348-30300820-1013";
        let report_win = new_id().expect("report win");
        ws_win
            .send_agent_frame(
                2,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: report_win.clone(),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Script,
                    actor: UninstallActorReport {
                        kind: UninstallActorKind::WindowsAccount,
                        name: Some(hostile_actor.to_owned()),
                        sid: Some(win_sid.to_owned()),
                    },
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::DeviceWallClock,
                })),
            )
            .await;
        let ack_win = ws_win.recv_server_frame().await;
        assert_eq!(ack_win.re, Some(2));
        let ServerFrame::AgentUninstallAck(ack_win) = ack_win.frame else {
            panic!("expected AgentUninstallAck, got {:?}", ack_win.frame);
        };
        assert_eq!(ack_win.status, UninstallAckStatus::Accepted);
        let _ = ws_win.expect_close(close::NORMAL).await;

        // Verify pending request was superseded (no longer pending on `dev_win`).
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            assert_eq!(tx.pending_uninstall_request(&dev_win).await.expect("pending"), None);
        }

        // Advance clock by 5 s so `dev_unk` confirms strictly later (deterministic DESC pagination order).
        world.wall().advance_ms(5_000);

        // `dev_unk` connects and reports a local uninstall with `actor: { kind: "unknown" }` (`PR-184`).
        let mut ws_unk = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_unk.authenticate(&dev_unk, &key_unk, world.now_ms()).await;
        ws_unk.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_unk hello", || world.state().0.channels.connection_info(&dev_unk).is_some_and(|i| i.hello_received))
            .await;

        let report_unk = new_id().expect("report unk");
        ws_unk
            .send_agent_frame(
                2,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: report_unk.clone(),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let mut ack_unk = None;
        for _ in 0..4 {
            let framed = ws_unk.recv_server_frame().await;
            if let ServerFrame::AgentUninstallAck(a) = framed.frame {
                assert_eq!(framed.re, Some(2));
                ack_unk = Some(a);
                break;
            }
        }
        let ack_unk = ack_unk.expect("ack_unk");
        assert_eq!(ack_unk.status, UninstallAckStatus::Accepted);
        let confirmed_unk_ms = ack_unk.confirmed_at_ms.expect("confirmed_unk_ms");
        let _ = ws_unk.expect_close(close::NORMAL).await;

        // Verify `high` `agent_removed` alerts carry static ASCII titles with ZERO endpoint text (`AL-42`, `AL-2`).
        let r_alerts = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=agent_removed"), Some(&cookie), None)
            .await;
        assert_eq!(r_alerts.status, 200);
        let alerts: AlertListResponse = serde_json::from_slice(&r_alerts.body).expect("alerts");
        assert_eq!(alerts.alerts.len(), 2);
        for alert in &alerts.alerts {
            assert_eq!(alert.severity, AlertSeverity::High);
            assert_eq!(alert.title, "Agent removed locally");
            assert!(!alert.title.contains("@everyone"));
            assert!(!alert.title.contains("<script>"));
        }

        // Verify zero hostile endpoint text entered server logs (`AL-2`).
        for line in world.server.log.lines() {
            assert!(!line.contains(hostile_actor), "hostile actor text leaked to log");
            assert!(!line.contains(win_sid), "SID leaked to log");
        }

        // Verify `%3A` keyset pagination (`limit=1`, `limit + 1` lookahead -> exact last page has `next_cursor: None`).
        let page1_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/uninstall-history?limit=1"), Some(&cookie), None)
            .await;
        assert_eq!(page1_r.status, 200);
        let page1: DeviceUninstallHistoryResponse = serde_json::from_slice(&page1_r.body).expect("page1");
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].device_id, dev_unk);
        assert_eq!(page1.items[0].actor.kind, UninstallRecordActorKind::Unknown);
        assert_eq!(page1.items[0].actor.name, None);
        assert_eq!(page1.items[0].actor.sid, None);
        let cursor = page1.next_cursor.expect("page1 has next_cursor");
        let encoded_cursor = cursor.replace(':', "%3A");

        let page2_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/uninstall-history?limit=1&after={encoded_cursor}"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(page2_r.status, 200, "{}", page2_r.text());
        let page2: DeviceUninstallHistoryResponse = serde_json::from_slice(&page2_r.body).expect("page2");
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].device_id, dev_win);
        assert_eq!(page2.items[0].actor.kind, UninstallRecordActorKind::WindowsAccount);
        assert_eq!(page2.items[0].actor.name.as_deref(), Some(hostile_actor));
        assert_eq!(page2.items[0].actor.sid.as_deref(), Some(win_sid));
        assert_eq!(page2.next_cursor, None, "exact last page must return next_cursor: None");

        // PR-185.3 & PR-186.3: lost-ack retry + post-removal channel restriction on `dev_unk`.
        let audit_before_retry = world.tenant_audit(&tenant, &admin).await.len();
        let mut ws_retry = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_retry.authenticate(&dev_unk, &key_unk, world.now_ms()).await;
        ws_retry.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("retry hello", || world.state().0.channels.connection_info(&dev_unk).is_some_and(|i| i.hello_received))
            .await;

        // Flush presence: `agent_removed` device must remain `connected: false` (`PR-186.2`).
        let _ = world.state().0.presence.flush_once(&world.db, world.state().0.clock.monotonic_ms()).await;
        {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_unk}"), Some(&cookie), None).await;
            let info: DeviceInfo = serde_json::from_slice(&r.body).expect("info");
            assert!(!info.connected, "post-removal connection must never flip connected=true");
        }

        // Sending a `Heartbeat` on an `agent_removed` channel answers `error` `not_allowed` (`PR-186.3`).
        ws_retry.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let err_frame = ws_retry.recv_server_frame().await;
        assert_eq!(err_frame.re, Some(2));
        match err_frame.frame {
            ServerFrame::Error(e) => assert_eq!(e.code, ErrorFrame::NOT_ALLOWED),
            other => panic!("expected error(not_allowed), got {other:?}"),
        }

        // Retrying the SAME `report_id` returns `duplicate` with original `confirmed_at_ms` and closes `1000`.
        ws_retry
            .send_agent_frame(
                3,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: report_unk.clone(),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let dup_ack = ws_retry.recv_server_frame().await;
        assert_eq!(dup_ack.re, Some(3));
        match dup_ack.frame {
            ServerFrame::AgentUninstallAck(ack) => {
                assert_eq!(ack.status, UninstallAckStatus::Duplicate);
                assert_eq!(ack.confirmed_at_ms, Some(confirmed_unk_ms));
                assert_eq!(ack.reason, None);
            }
            other => panic!("expected duplicate ack, got {other:?}"),
        }
        let _ = ws_retry.expect_close(close::NORMAL).await;

        // Retrying with a DIFFERENT `report_id` returns `already_removed` with original `confirmed_at_ms` and closes `1000`.
        let mut ws_retry2 = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_retry2.authenticate(&dev_unk, &key_unk, world.now_ms()).await;
        ws_retry2.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("retry2 hello", || world.state().0.channels.connection_info(&dev_unk).is_some_and(|i| i.hello_received))
            .await;
        ws_retry2
            .send_agent_frame(
                2,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: new_id().expect("other report id"),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let already_ack = ws_retry2.recv_server_frame().await;
        assert_eq!(already_ack.re, Some(2));
        match already_ack.frame {
            ServerFrame::AgentUninstallAck(ack) => {
                assert_eq!(ack.status, UninstallAckStatus::AlreadyRemoved);
                assert_eq!(ack.confirmed_at_ms, Some(confirmed_unk_ms));
                assert_eq!(ack.reason, None);
            }
            other => panic!("expected already_removed ack, got {other:?}"),
        }
        let _ = ws_retry2.expect_close(close::NORMAL).await;

        // Zero extra audit entries or history rows from retries.
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), audit_before_retry);

        // Revoking an `agent_removed` device preserves `agent_removed_at` and history while cutting off key (`PR-186.4`).
        let r_rev_removed = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_unk}/revoke"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(r_rev_removed.status, 200);
        let rev_info: DeviceInfo = serde_json::from_slice(&r_rev_removed.body).expect("DeviceInfo");
        assert!(rev_info.revoked_ms.is_some());
        assert_eq!(rev_info.agent_removed_ms, Some(confirmed_unk_ms));
        assert!(rev_info.agent_removal.is_some());
        owned.stop().await;
    });
}

/// Proves unauthenticated HTTP/WS removal reports, pre-`hello` reports, forged/cross-tenant `request_id`
/// reports (`unknown_request`), and archived-tenant reports (`archived_tenant`) are refused with zero writes.
#[test]
fn pr_182_pr_185_unauthenticated_and_forged_uninstall_reports_refused() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);

        let admin = world.operator("refuse-uninst-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&cookie, "Refuse Tenant A").await;
        let tenant_b = world.tenant(&cookie, "Refuse Tenant B").await;

        let (dev_a, key_a) = enroll_device(world, &cookie, &tenant_a, "Site A", 0x61).await;
        let (dev_b, _key_b) = enroll_device(world, &cookie, &tenant_b, "Site B", 0x62).await;

        // Create a real pending uninstall request in tenant B so we can prove cross-tenant forgery fails.
        let r_b = world
            .call("POST", &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b}/uninstall"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(r_b.status, 200);
        let req_b: DeviceUninstallRequestResponse = serde_json::from_slice(&r_b.body).expect("req_b");

        // 1. Agent listener exposes NO HTTP endpoint for unauthenticated uninstall reports (`PR-182.3`, `MT-101`).
        for path in ["/v1/agent/uninstall", "/v1/agent/uninstall-report", "/v1/agent/uninstall_report"] {
            let req = request("POST", path)
                .mark(AGENT_MARK)
                .from(CLIENT)
                .header("content-type", "application/json")
                .payload(Payload::Sized(b"{}".to_vec()));
            let reply = world.server.send(Listener::Agent, &req).await;
            assert_eq!(reply.status, 404, "agent listener must not expose {path}");
        }

        // 2. Bad Ed25519 signature over WebSocket -> `4401` and 0 uninstall history rows.
        let agent_addr = world.server.address(Listener::Agent);
        {
            let mut ws_bad = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
            let wrong_key = SigningKey::from_seed(KeyFamily::Device, &[0xff; 32]);
            let chal_bytes = ws_bad.expect_text().await;
            let chal = ownrmm_proto::channel::Challenge::decode(&chal_bytes).expect("Challenge");
            let auth_bytes = ownrmm_proto::channel::Auth::build(
                &wrong_key,
                &dev_a,
                &chal,
                AGENT_ORIGIN,
                Version::parse("0.1.0").expect("v"),
                world.now_ms(),
            )
            .expect("Auth");
            ws_bad.send_text(&auth_bytes).await;
            let _ = ws_bad.expect_close(close::NOT_AUTHENTICATED).await;
        }

        // 3. Pre-`hello` `agent.uninstall_report` -> `error` `not_allowed` (`PR-58`, `PR-182.3`).
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws.authenticate(&dev_a, &key_a, world.now_ms()).await;
        ws.send_agent_frame(
            1,
            None,
            AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                report_id: new_id().expect("r1"),
                source: UninstallSource::Local,
                request_id: None,
                mechanism: UninstallMechanism::Cli,
                actor: UninstallActorReport::unknown(),
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
            })),
        )
        .await;
        let pre_hello_err = ws.recv_server_frame().await;
        assert_eq!(pre_hello_err.re, Some(1));
        match pre_hello_err.frame {
            ServerFrame::Error(e) => assert_eq!(e.code, ErrorFrame::NOT_ALLOWED),
            other => panic!("expected not_allowed before hello, got {other:?}"),
        }

        // Complete `hello` with `uninstall.v1`.
        ws.send_agent_frame(2, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_a hello", || world.state().0.channels.connection_info(&dev_a).is_some_and(|i| i.hello_received))
            .await;

        // 4. Forged `remote_operator` reports (both random UUID and tenant B's real pending request_id) ->
        //    `agent.uninstall_ack` `rejected` (`unknown_request`), connection stays open, 0 writes (`PR-185.4`).
        let mut seq = 3_u64;
        for forged_req_id in [new_id().expect("random req"), req_b.request.id.clone()] {
            let rep_id = new_id().expect("forged rep");
            ws.send_agent_frame(
                seq,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: rep_id.clone(),
                    source: UninstallSource::RemoteOperator,
                    request_id: Some(forged_req_id),
                    mechanism: UninstallMechanism::ServiceCommand,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
            let mut got_ack = None;
            for _ in 0..4 {
                let framed = ws.recv_server_frame().await;
                if let ServerFrame::AgentUninstallAck(ack) = framed.frame {
                    assert_eq!(framed.re, Some(seq));
                    got_ack = Some(ack);
                    break;
                }
            }
            let ack = got_ack.expect("expected rejected ack");
            assert_eq!(ack.report_id, rep_id);
            assert_eq!(ack.status, UninstallAckStatus::Rejected);
            assert_eq!(ack.confirmed_at_ms, None);
            assert_eq!(ack.reason, Some(UninstallRejectReason::UnknownRequest));
            seq += 1;
        }

        // Verify channel is still open and zero history/alerts were written for `dev_a`.
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let hb_ack = ws.recv_server_frame().await;
        assert!(matches!(hb_ack.frame, ServerFrame::HeartbeatAck(_)));
        seq += 1;

        let hist_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/uninstall-history"), Some(&cookie), None).await;
        let hist: DeviceUninstallHistoryResponse = serde_json::from_slice(&hist_r.body).expect("hist");
        assert!(hist.items.is_empty());

        let alerts_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/alerts?kind=agent_removed"), Some(&cookie), None)
            .await;
        let alerts: AlertListResponse = serde_json::from_slice(&alerts_r.body).expect("alerts");
        assert!(alerts.alerts.is_empty());

        // 5. Archived tenant race (`PR-185.1`): archive tenant A directly via `ownrmm-db` without firing
        //    `channels.revoke_tenant` so the live socket delivers `agent.uninstall_report` against an archived tenant.
        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            let outcome = tx.archive_tenant(&admin.id, world.now_ms()).await.expect("archive");
            assert!(matches!(outcome, ArchiveOutcome::Archived { .. }));
            tx.commit().await.expect("commit archive");
        }
        let rep_arch = new_id().expect("rep arch");
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                report_id: rep_arch.clone(),
                source: UninstallSource::Local,
                request_id: None,
                mechanism: UninstallMechanism::Cli,
                actor: UninstallActorReport::unknown(),
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
            })),
        )
        .await;
        let arch_ack = ws.recv_server_frame().await;
        assert_eq!(arch_ack.re, Some(seq));
        match arch_ack.frame {
            ServerFrame::AgentUninstallAck(ack) => {
                assert_eq!(ack.report_id, rep_arch);
                assert_eq!(ack.status, UninstallAckStatus::Rejected);
                assert_eq!(ack.confirmed_at_ms, None);
                assert_eq!(ack.reason, Some(UninstallRejectReason::ArchivedTenant));
            }
            other => panic!("expected rejected(archived_tenant), got {other:?}"),
        }
        drop(ws);
        owned.stop().await;
    });
}

/// Proves missing receipt / sudden power loss leaves a device `offline` (`AL-17`), never `agent_removed`,
/// while confirmed `agent_removed` devices are excluded from `device_offline` and synchronously cleared from
/// active `site_offline_members` (`AL-17`, `AL-42`, `PR-185.7`).
#[test]
fn pr_185_al_17_al_42_missing_receipt_and_sudden_power_loss_stay_offline_not_agent_removed() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;

        let admin = world.operator("offline-uninst-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Offline Uninstall Tenant").await;

        let site_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/sites"),
                Some(&cookie),
                Some(&sjson!({"name": "HQ"}).to_string()),
            )
            .await;
        assert_eq!(site_r.status, 201);
        let site: SiteInfo = serde_json::from_slice(&site_r.body).expect("SiteInfo");

        let (dev_silent, key_silent) = enroll_device_at_site(world, &cookie, &tenant, &site.id, 0x71).await;
        let (dev_removed, key_removed) = enroll_device_at_site(world, &cookie, &tenant, &site.id, 0x72).await;

        // Connect `dev_silent` with `uninstall.v1`, issue remote uninstall, receive `agent.uninstall`, then
        // drop TCP immediately without sending `agent.uninstall_report` (power loss / missing receipt).
        let agent_addr = world.server.address(Listener::Agent);
        let mut ws_silent = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_silent.authenticate(&dev_silent, &key_silent, world.now_ms()).await;
        ws_silent.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_silent hello", || {
            world.state().0.channels.connection_info(&dev_silent).is_some_and(|i| i.hello_received)
        })
        .await;

        let r_uninst = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_silent}/uninstall"),
                Some(&cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(r_uninst.status, 200);
        let req_silent: DeviceUninstallRequestResponse = serde_json::from_slice(&r_uninst.body).expect("resp");
        assert!(req_silent.dispatched);

        // Read `agent.uninstall` and abruptly drop socket (simulating sudden power loss before receipt).
        let mut saw_cmd = false;
        for _ in 0..4 {
            let framed = ws_silent.recv_server_frame().await;
            if matches!(framed.frame, ServerFrame::AgentUninstall(_)) {
                saw_cmd = true;
                break;
            }
        }
        assert!(saw_cmd);
        drop(ws_silent);
        until("dev_silent unregistered", || world.state().0.channels.connection_info(&dev_silent).is_none()).await;

        // Mark both `dev_silent` and `dev_removed` disconnected with `last_seen_ms` 5 minutes before PG `now()`
        // so `AL-17`'s `SiteOfflineSweeper` groups both into a `device_offline` incident.
        let five_min_ago = world.now_ms().saturating_sub(300_000);
        flush_presence_rows(
            world,
            &[
                Presence {
                    tenant: tenant.clone(),
                    device: dev_silent.clone(),
                    seen_ms: five_min_ago,
                    connected: false,
                },
                Presence {
                    tenant: tenant.clone(),
                    device: dev_removed.clone(),
                    seen_ms: five_min_ago,
                    connected: false,
                },
            ],
        )
        .await;
        trigger_site_offline_sweep(world).await;

        // Verify `dev_silent` is `offline` (in `device_offline`), NOT `agent_removed`, with 0 history & 0 `agent_removed` alerts.
        let dev_silent_info: DeviceInfo = {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_silent}"), Some(&cookie), None).await;
            serde_json::from_slice(&r.body).expect("DeviceInfo")
        };
        assert_eq!(dev_silent_info.agent_removed_ms, None);
        assert_eq!(dev_silent_info.agent_removal, None);
        assert!(dev_silent_info.pending_uninstall_request.is_some());

        let offline_list: AlertListResponse = {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=device_offline"), Some(&cookie), None)
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("AlertListResponse")
        };
        assert_eq!(offline_list.alerts.len(), 1);
        let offline_alert_id = offline_list.alerts[0].id.clone();

        // Both devices are currently active `site_offline_members`.
        let members_before: SiteOfflineMembersPage = {
            let r = world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant}/alerts/{offline_alert_id}/members?active_only=true"),
                    Some(&cookie),
                    None,
                )
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("SiteOfflineMembersPage")
        };
        assert_eq!(members_before.members.len(), 2);

        // Now `dev_removed` connects and confirms a local uninstall -> synchronously removed from
        // `site_offline_members`, excluded from `device_offline`, and opens its own `agent_removed` alert!
        let mut ws_rem = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_rem.authenticate(&dev_removed, &key_removed, world.now_ms()).await;
        ws_rem.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_removed hello", || {
            world.state().0.channels.connection_info(&dev_removed).is_some_and(|i| i.hello_received)
        })
        .await;

        ws_rem
            .send_agent_frame(
                2,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: new_id().expect("rep rem"),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let mut accepted = false;
        for _ in 0..4 {
            let framed = ws_rem.recv_server_frame().await;
            if let ServerFrame::AgentUninstallAck(ack) = framed.frame {
                assert_eq!(ack.status, UninstallAckStatus::Accepted);
                accepted = true;
                break;
            }
        }
        assert!(accepted);
        let _ = ws_rem.expect_close(close::NORMAL).await;

        // Re-run `SiteOfflineSweeper` after `dev_removed` confirmed uninstall.
        trigger_site_offline_sweep(world).await;

        // Only `dev_silent` remains an active member of `device_offline`; `dev_removed` is excluded (`AL-17.1`, `AL-42.4`),
        // and the open site incident downgrades from 2-device High to 1-device Warning with `site_group_updated` (`AL-17.2`, `MT-132.2`).
        let members_after: SiteOfflineMembersPage = {
            let r = world
                .call(
                    "GET",
                    &format!("/api/v1/tenants/{tenant}/alerts/{offline_alert_id}/members?active_only=true"),
                    Some(&cookie),
                    None,
                )
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("SiteOfflineMembersPage")
        };
        assert_eq!(members_after.members.len(), 1);
        assert_eq!(members_after.members[0].device_id, dev_silent);

        let offline_detail: ownrmm_proto::api::AlertDetailResponse = {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{offline_alert_id}"), Some(&cookie), None)
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("AlertDetailResponse")
        };
        assert_eq!(offline_detail.alert.state, ownrmm_proto::alert::AlertState::Open);
        assert_eq!(offline_detail.alert.severity, ownrmm_proto::alert::AlertSeverity::Warning);
        assert_eq!(offline_detail.alert.title, "1 device lost connectivity at site");
        assert_eq!(offline_detail.detail["offline_device_count"], 1);
        assert_eq!(offline_detail.detail["sample_device_ids"], serde_json::json!([dev_silent.as_str()]));
        assert_eq!(offline_detail.events[0].event_kind, ownrmm_proto::alert::AlertEventKind::SiteGroupUpdated);
        assert!(!offline_detail.events[0].notify_eligible);

        let removed_alerts: AlertListResponse = {
            let r = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=agent_removed"), Some(&cookie), None)
                .await;
            assert_eq!(r.status, 200);
            serde_json::from_slice(&r.body).expect("AlertListResponse")
        };
        assert_eq!(removed_alerts.alerts.len(), 1);
        assert_eq!(removed_alerts.alerts[0].device_id, Some(dev_removed));
        owned.stop().await;
    });
}

/// Proves `PR-149` / `PR-182.4` old-agent / new-server compatibility:
/// - Old agent without `uninstall.v1` in `hello.features`: `POST .../uninstall` returns
///   `device_connected: true`, `agent_supports_uninstall: Some(false)`, `dispatched: false` without breaking
///   the channel; unsolicited `agent.uninstall_report` gets `error` `not_allowed` and keeps channel open.
/// - Once the agent upgrades and reconnects announcing `uninstall.v1`, `hello` dispatches the pending
///   `agent.uninstall` and the report confirms cleanly (`PR-183`).
#[test]
fn pr_149_pr_182_old_agent_new_server_compatibility_and_reconnect_dispatch() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().set_ms(VALID_WALL_MS);

        let admin = world.operator("compat-uninst-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Compat Uninstall Tenant").await;

        let (dev_old, key_old) = enroll_device(world, &cookie, &tenant, "Legacy Site", 0x81).await;
        let agent_addr = world.server.address(Listener::Agent);

        // Connect as an old agent that omits `uninstall.v1`.
        let mut ws_old = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_old.authenticate(&dev_old, &key_old, world.now_ms()).await;
        ws_old.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE])))).await;
        until("dev_old hello", || world.state().0.channels.connection_info(&dev_old).is_some_and(|i| i.hello_received))
            .await;

        // Operator requests remote uninstall: server persists `pending` request, does NOT send `agent.uninstall`,
        // and reports `agent_supports_uninstall: Some(false)`, `dispatched: false` (`PR-182.4`).
        let r_uninst = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_old}/uninstall"), Some(&cookie), Some("{}"))
            .await;
        assert_eq!(r_uninst.status, 200, "{}", r_uninst.text());
        let resp: DeviceUninstallRequestResponse = serde_json::from_slice(&r_uninst.body).expect("resp");
        assert!(resp.device_connected);
        assert_eq!(resp.agent_supports_uninstall, Some(false));
        assert!(!resp.dispatched);
        assert!(!resp.already_pending);
        assert_eq!(resp.request.dispatched_at_ms, None);

        // Old agent's channel stays completely healthy and never receives `agent.uninstall`.
        ws_old.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let mut got_hb_ack = false;
        for _ in 0..4 {
            let framed = ws_old.recv_server_frame().await;
            assert!(
                !matches!(framed.frame, ServerFrame::AgentUninstall(_)),
                "must never send agent.uninstall to an old agent without uninstall.v1"
            );
            if matches!(framed.frame, ServerFrame::HeartbeatAck(_)) {
                got_hb_ack = true;
                break;
            }
        }
        assert!(got_hb_ack);

        // Unsolicited `agent.uninstall_report` from an agent that did not negotiate `uninstall.v1` answers
        // `error` `not_allowed` and keeps the connection open (`PR-122`, `PR-182.2`).
        ws_old
            .send_agent_frame(
                3,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: new_id().expect("unsolicited"),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let err = ws_old.recv_server_frame().await;
        assert_eq!(err.re, Some(3));
        match err.frame {
            ServerFrame::Error(e) => assert_eq!(e.code, ErrorFrame::NOT_ALLOWED),
            other => panic!("expected error(not_allowed), got {other:?}"),
        }
        drop(ws_old);
        until("dev_old unregistered", || world.state().0.channels.connection_info(&dev_old).is_none()).await;

        // Upgraded agent reconnects announcing `uninstall.v1` -> server immediately dispatches pending `agent.uninstall`.
        let mut ws_new = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _ = ws_new.authenticate(&dev_old, &key_old, world.now_ms()).await;
        ws_new
            .send_agent_frame(
                1,
                None,
                AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE, UNINSTALL_FEATURE]))),
            )
            .await;

        let mut received_cmd = None;
        for _ in 0..4 {
            let framed = ws_new.recv_server_frame().await;
            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                received_cmd = Some(cmd);
                break;
            }
        }
        let cmd = received_cmd.expect("upgraded agent receives pending agent.uninstall on hello");
        assert_eq!(cmd.request_id, resp.request.id);

        ws_new
            .send_agent_frame(
                2,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: new_id().expect("upgraded report"),
                    source: UninstallSource::RemoteOperator,
                    request_id: Some(cmd.request_id),
                    mechanism: UninstallMechanism::ServiceCommand,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        let ack = ws_new.recv_server_frame().await;
        assert_eq!(ack.re, Some(2));
        match ack.frame {
            ServerFrame::AgentUninstallAck(a) => assert_eq!(a.status, UninstallAckStatus::Accepted),
            other => panic!("expected accepted ack, got {other:?}"),
        }
        let _ = ws_new.expect_close(close::NORMAL).await;

        // Verify confirmed removal record exists in history.
        let hist_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/uninstall-history?device_id={dev_old}"),
                Some(&cookie),
                None,
            )
            .await;
        assert_eq!(hist_r.status, 200);
        let hist: DeviceUninstallHistoryResponse = serde_json::from_slice(&hist_r.body).expect("hist");
        assert_eq!(hist.items.len(), 1);
        assert_eq!(hist.items[0].uninstall_request_id, Some(resp.request.id));
        owned.stop().await;
    });
}

/// `F477` (`MT-140.2`, `MT-141.1`, `PR-183`): `POST .../uninstall` must not stamp `dispatched_at` before
/// `channel.rs` writes `agent.uninstall` onto the wire, and repeat pushes at later clocks must preserve the
/// canonical first `dispatched_at` timestamp (agreeing between `POST` and `GET`) with `AND dispatched_at IS NULL`.
#[test]
fn mt_140_2_pr_183_uninstall_post_does_not_stamp_dispatched_at_before_wire_write_or_disagree_with_get() {
    run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("f477-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "F477Clinic").await;

        // 1. Queue-then-disconnect: channel is registered with `uninstall.v1`, `POST` enqueues into its
        //    outbound queue, and the channel drops before ever writing the frame onto any wire.
        let (dev_drop, _key_drop) = enroll_device(world, &cookie, &tenant, "HQ", 0x71).await;
        let scope_drop = TenantScope::for_device(&world.db, &dev_drop).await.expect("scope").expect("found");
        let sess_id = new_id().expect("sess");
        let reg = world.state().0.channels.register(
            scope_drop.clone(),
            dev_drop.clone(),
            sess_id.clone(),
            1,
            world.now_ms(),
            world.state().0.clock.monotonic_ms(),
        );
        world.state().0.channels.mark_hello(
            &dev_drop,
            &sess_id,
            std::collections::BTreeSet::from([UNINSTALL_FEATURE.to_owned()]),
            world.now_ms(),
        );

        let fresh_cookie = world.session(&admin).await;
        let r_drop = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_drop}/uninstall"),
                Some(&fresh_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(r_drop.status, 200, "{}", r_drop.text());
        let drop_resp: DeviceUninstallRequestResponse = serde_json::from_slice(&r_drop.body).expect("resp");
        assert!(drop_resp.dispatched, "enqueued onto outbound channel");
        assert_eq!(
            drop_resp.request.dispatched_at_ms, None,
            "F477: POST must not stamp dispatched_at before wire write"
        );
        // Drop the registered channel without ever flushing `reg.0` (`outbound_rx`) to a wire.
        drop(reg);

        let r_dev_drop =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_drop}"), Some(&fresh_cookie), None).await;
        assert_eq!(r_dev_drop.status, 200);
        let dev_drop_info: DeviceInfo = serde_json::from_slice(&r_dev_drop.body).expect("DeviceInfo");
        assert_eq!(
            dev_drop_info.pending_uninstall_request.as_ref().and_then(|r| r.dispatched_at_ms),
            None,
            "F477: DB/GET must keep dispatched_at_ms = None when wire write never happened"
        );

        // 2. Real channel write at T1 followed by repeat POST at T2 > T1: canonical T1 preserved everywhere,
        //    second wire frame still pushed, and DB `mark_uninstall_request_dispatched` returns false once set.
        let (dev_live, key_live) = enroll_device(world, &cookie, &tenant, "Branch", 0x72).await;
        let agent_addr = world.server.address(Listener::Agent);
        let mut ws = TestWsClient::connect(agent_addr, CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(&dev_live, &key_live, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[UNINSTALL_FEATURE])))).await;
        until("dev_live hello received", || {
            world.state().0.channels.connection_info(&dev_live).is_some_and(|i| i.hello_received)
        })
        .await;

        let fresh_cookie2 = world.session(&admin).await;
        let path_live = format!("/api/v1/tenants/{tenant}/devices/{dev_live}/uninstall");
        let r1 = world.call("POST", &path_live, Some(&fresh_cookie2), Some("{}")).await;
        assert_eq!(r1.status, 200, "{}", r1.text());
        let resp1: DeviceUninstallRequestResponse = serde_json::from_slice(&r1.body).expect("resp1");
        assert!(resp1.dispatched);
        assert_eq!(resp1.request.dispatched_at_ms, None);

        // Read first `agent.uninstall` frame on wire.
        let mut got_first = false;
        for _ in 0..4 {
            let raw = ws.expect_text().await;
            let framed =
                ownrmm_proto::channel::decode_server_frame(&raw, &ownrmm_proto::limits::Limits::defaults().effective())
                    .expect("decode");
            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                assert_eq!(cmd.request_id, resp1.request.id);
                got_first = true;
                break;
            }
        }
        assert!(got_first, "agent received first agent.uninstall frame");

        // Poll GET until channel.rs finishes stamping `dispatched_at_ms`.
        let mut t_first = None;
        for _ in 0..40 {
            let r_get = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_live}"), Some(&fresh_cookie2), None)
                .await;
            let info: DeviceInfo = serde_json::from_slice(&r_get.body).expect("DeviceInfo");
            if let Some(ts) = info.pending_uninstall_request.and_then(|r| r.dispatched_at_ms) {
                t_first = Some(ts);
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(25)).await;
        }
        let t_first = t_first.expect("channel.rs stamped dispatched_at after wire write");

        // Advance wall clock by 60 seconds and send repeat POST.
        world.wall().advance_ms(60_000);
        let t_second = world.now_ms();
        assert!(t_second > t_first);

        let r2 = world.call("POST", &path_live, Some(&fresh_cookie2), Some("{}")).await;
        assert_eq!(r2.status, 200, "{}", r2.text());
        let resp2: DeviceUninstallRequestResponse = serde_json::from_slice(&r2.body).expect("resp2");
        assert!(resp2.already_pending);
        assert!(resp2.dispatched);
        assert_eq!(
            resp2.request.dispatched_at_ms,
            Some(t_first),
            "repeat POST must return canonical first dispatched_at_ms"
        );

        // Second `agent.uninstall` frame must still be pushed on the wire.
        let mut got_second = false;
        for _ in 0..4 {
            let raw = ws.expect_text().await;
            let framed =
                ownrmm_proto::channel::decode_server_frame(&raw, &ownrmm_proto::limits::Limits::defaults().effective())
                    .expect("decode");
            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                assert_eq!(cmd.request_id, resp1.request.id);
                got_second = true;
                break;
            }
        }
        assert!(got_second, "repeat POST must still push agent.uninstall frame");

        // Direct DB invariant: `mark_uninstall_request_dispatched` returns `false` once stamped (`AND dispatched_at IS NULL`).
        let scope_live = TenantScope::for_device(&world.db, &dev_live).await.expect("scope").expect("found");
        let mut tx = scope_live.begin(&world.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let marked_again =
            tx.mark_uninstall_request_dispatched(&dev_live, &resp1.request.id, t_second).await.expect("mark again");
        assert!(!marked_again, "F477: second mark_uninstall_request_dispatched must return false");
        let _ = tx.rollback().await;

        drop(ws);
        owned.stop().await;
    });
}
