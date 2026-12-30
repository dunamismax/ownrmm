//! Real-socket integration tests for `P1.4e` (*Dispatch and recover*):
//! `TM-15`, `TM-35`, `TM-50`; `PR-69` to `PR-90`, `PR-128`, `PR-129`, `PR-136`, `PR-137`, `PR-139`,
//! `PR-144` to `PR-150`, `PR-153` to `PR-158`; `MT-23`, `MT-42`, `MT-88`, `MT-91`, `MT-93`, `MT-95`.

use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::{JobState as DbJobState, TenantScope};
use ownrmm_proto::api::{CancelJobResponse, CreatedJobs, JobInfo, JobState};
use ownrmm_proto::channel::{AgentFrame, ByeReason, ErrorFrame, SUBPROTOCOL_V1, ServerFrame, close};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex};
use ownrmm_proto::job::{
    AckReason, AgentJobState, JobAck, JobOffer, JobOutput, JobResult, JobStatus, START_GRANT_FEATURE, StartNonce,
    StartRefusalReason, StartRequest, Stream,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::channel::{ClientWsEvent, TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::world::{Account, World};
use super::*;
use crate::channel::{JobHook, JobHookPoint};
use crate::entropy::new_id;

fn p14e_bounds() -> Bounds {
    Bounds {
        // Keep step-up & request limits roomy for multi-step socket tests.
        operator_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        agent_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_upgrades: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_heartbeat_interval_s: 30,
        // Keep heartbeat cadence test-friendly while still exercising real timers.
        job_reconcile_interval: Duration::from_secs(30),
        job_busy_retry_interval: Duration::from_secs(300),
        job_journal_full_retry_interval: Duration::from_secs(300),
        job_expiry_sweep_interval: Duration::from_secs(60),
        job_listen_reconnect_initial: Duration::from_millis(50),
        job_listen_reconnect_max: Duration::from_millis(200),
        ..roomy_bounds()
    }
}

async fn until(label: &str, mut cond: impl FnMut() -> bool) {
    let start = Instant::now();
    while !cond() {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn until_async<F, Fut>(label: &str, mut cond: F)
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while !cond().await {
        assert!(start.elapsed() < Duration::from_secs(10), "timed out waiting for: {label}");
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
}

async fn step_up(world: &World, account: &Account, cookie: &str) {
    let code = world.next_code(account);
    let reply =
        world.call("POST", "/api/v1/session/step-up", Some(cookie), Some(&sjson!({ "totp": code }).to_string())).await;
    assert_eq!(reply.status, 200, "step-up: {}", reply.text());
}

async fn create_ad_hoc_job(
    world: &World,
    cookie: &str,
    tenant: &Id,
    device: &Id,
    body: &str,
    secret_val: Option<&str>,
    expires_in_s: Option<u64>,
) -> Id {
    let req_id = new_id().expect("req id");
    let (env, secret_env) = match secret_val {
        Some(secret) => (sjson!({ "PUB": "visible", "API_TOKEN": secret }), sjson!(["API_TOKEN"])),
        None => (sjson!({ "PUB": "visible" }), sjson!([])),
    };
    let payload = sjson!({
        "request_id": req_id.as_str(),
        "device_ids": [device.as_str()],
        "interpreter": "powershell",
        "body": body,
        "args": [],
        "env": env,
        "stdin": null,
        "secret_env": secret_env,
        "timeout_s": 60,
        "output_cap_bytes": 4096,
        "expires_in_s": expires_in_s,
    });
    let reply = world
        .call("POST", &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"), Some(cookie), Some(&payload.to_string()))
        .await;
    assert_eq!(reply.status, 201, "create ad-hoc job: {}", reply.text());
    let created: CreatedJobs = serde_json::from_slice(&reply.body).expect("CreatedJobs");
    assert_eq!(created.jobs.len(), 1);
    created.jobs[0].id.clone()
}

async fn get_job(world: &World, cookie: &str, tenant: &Id, job_id: &Id) -> JobInfo {
    let reply = world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}"), Some(cookie), None).await;
    assert_eq!(reply.status, 200, "get job: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("JobInfo")
}

async fn cancel_job_api(world: &World, cookie: &str, tenant: &Id, job_id: &Id) -> CancelJobResponse {
    let reply =
        world.call("POST", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}/cancel"), Some(cookie), Some("{}")).await;
    assert_eq!(reply.status, 200, "cancel job: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("CancelJobResponse")
}

async fn connect_and_hello(
    addr: std::net::SocketAddr,
    device: &Id,
    key: &SigningKey,
    now_ms: u64,
    journal_id: Id,
    features: &[&str],
) -> TestWsClient {
    let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device, key, now_ms).await;
    let mut hello = sample_hello(features);
    hello.journal_id = journal_id;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    ws
}

/// Criterion 1: single `LISTEN` connection outside pool (`MT-23`), wakeup hint via per-device registry map
/// removed on disconnect (`PR-145`), dropped `LISTEN` recovery via BOTH periodic reconcile AND reconnect
/// reconcile, 4-slot cap with slot release (`MT-42`, `PR-76`, `PR-156`), secret custody (`PR-144`, `TM-50`),
/// and cross-device / cross-tenant isolation (`PR-80`, `PR-128`).
#[test]
fn p14e_mt_23_pr_145_single_listener_wakeup_dropped_listener_reconcile_and_four_slot_cap() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            job_reconcile_interval: Duration::from_millis(250),
            channel_errors_per_minute: 3,
            ..p14e_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant_a = world.tenant(&cookie, "Dispatch Tenant A").await;
        let tenant_b = world.tenant(&cookie, "Dispatch Tenant B").await;
        let (dev1, key1) = enroll_device(world, &cookie, &tenant_a, "Site A1", 0x11).await;
        let (dev2, key2) = enroll_device(world, &cookie, &tenant_a, "Site A2", 0x12).await;
        let (dev3, key3) = enroll_device(world, &cookie, &tenant_b, "Site B1", 0x13).await;
        let agent_addr = world.server.running.agent;

        // 1. Exactly one dedicated LISTEN connection outside the pool (MT-23).
        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;
        assert_eq!(world.database.listener_backend_count().await, 1);

        // Connect all three devices; verify registry maps one entry per connected device.
        let mut ws1 = connect_and_hello(
            agent_addr,
            &dev1,
            &key1,
            world.now_ms(),
            Id::from_bytes([0xa1; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut ws2 = connect_and_hello(
            agent_addr,
            &dev2,
            &key2,
            world.now_ms(),
            Id::from_bytes([0xa2; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let mut ws3 = connect_and_hello(
            agent_addr,
            &dev3,
            &key3,
            world.now_ms(),
            Id::from_bytes([0xa3; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        until("all three hellos stored", || {
            [&dev1, &dev2, &dev3]
                .iter()
                .all(|d| world.state().0.channels.connection_info(d).is_some_and(|i| i.hello_received))
        })
        .await;
        assert_eq!(world.state().0.channels.active_count(), 3);

        // 2. Normal wakeup hint via NOTIFY delivers FullOffer with secret parameter intact, then erases secret
        // on ack (PR-144, TM-50), and NEVER sends dev1's job to dev2 or dev3.
        let secret_text = "super-secret-p14e-token-value";
        let j_wake =
            create_ad_hoc_job(world, &cookie, &tenant_a, &dev1, "Write-Output hi", Some(secret_text), None).await;
        let offer_frame = ws1.recv_server_frame().await;
        assert_eq!(offer_frame.re, None);
        let ServerFrame::JobOffer(JobOffer::Full(full)) = offer_frame.frame else {
            panic!("expected FullOffer on ws1, got {:?}", offer_frame.frame);
        };
        assert_eq!(full.job_id, j_wake);
        assert_eq!(full.script.env.get("API_TOKEN").map(String::as_str), Some(secret_text));
        assert_eq!(full.script.secret_env, vec!["API_TOKEN".to_owned()]);

        // Verify dev2 and dev3 did NOT receive dev1's job (synchronous heartbeat round-trip barrier).
        ws2.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws2.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        ws3.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws3.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // Foreign device (same tenant and cross tenant) probing dev1's job gets `not_allowed` (PR-128), and
        // foreign `job.result` gets `job.result_ack` while spending the 10/min (here 3/min) error budget (PR-80).
        ws2.send_agent_frame(3, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_wake.clone() })).await;
        let err = ws2.recv_server_frame().await;
        assert_eq!(err.re, Some(3));
        assert!(
            matches!(err.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED)
        );

        let foreign_result = JobResult {
            job_id: j_wake.clone(),
            state: AgentJobState::Finished,
            exit_code: Some(0),
            started_ms: Some(world.now_ms()),
            finished_ms: world.now_ms(),
            output_bytes: 0,
            output_kept_bytes: 0,
            output_sha256: Sha256Hex::of(b""),
            check: None,
            updates: None,
            restart: None,
        };
        // Spend the 3-error budget on ws3 (foreign tenant) via foreign `job.result`: 1..=3 get `job.result_ack`,
        // 4th closes `4400` (`PR-80`).
        for seq in 3..=5u64 {
            ws3.send_agent_frame(seq, None, AgentFrame::JobResult(foreign_result.clone())).await;
            let ack = ws3.recv_server_frame().await;
            assert!(matches!(ack.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_wake));
        }
        ws3.send_agent_frame(6, None, AgentFrame::JobResult(foreign_result)).await;
        assert_eq!(ws3.expect_close(close::PROTOCOL_ERROR).await, "protocol error");
        drop(ws3);
        until("dev3 unregistered after close", || {
            world.state().0.channels.connection_info(&dev3).is_none() && world.state().0.channels.active_count() == 2
        })
        .await;

        // Ack + grant + status + output + result for j_wake on dev1.
        let mut seq1 = 2u64;
        ws1.send_agent_frame(seq1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_wake.clone() })).await;
        seq1 += 1;
        until_async("j_wake acknowledged and secret erased", || async {
            let scope = TenantScope::for_device(&world.db, &dev1).await.expect("scope").expect("found");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j_wake).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            rec.state == DbJobState::Acknowledged && !rec.has_sealed_secret
        })
        .await;

        let nonce = StartNonce(FixedBytes([0x41; 32]));
        ws1.send_agent_frame(seq1, None, AgentFrame::JobStartRequest(StartRequest { job_id: j_wake.clone(), nonce }))
            .await;
        let grant_re = seq1;
        seq1 += 1;
        let grant_frame = ws1.recv_server_frame().await;
        assert_eq!(grant_frame.re, Some(grant_re));
        assert!(
            matches!(grant_frame.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_wake && g.nonce == nonce)
        );

        ws1.send_agent_frame(
            seq1,
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: j_wake.clone(),
                state: AgentJobState::Running,
                started_ms: world.now_ms(),
            }),
        )
        .await;
        seq1 += 1;
        ws1.send_agent_frame(
            seq1,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: j_wake.clone(),
                stream: Stream::Stdout,
                offset: 0,
                data: Bytes(b"hi\n".to_vec()),
            }),
        )
        .await;
        seq1 += 1;
        let out_ack = ws1.recv_server_frame().await;
        assert!(matches!(out_ack.frame, ServerFrame::JobOutputAck(ref a) if a.job_id == j_wake && a.received == 3));

        ws1.send_agent_frame(
            seq1,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_wake.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(world.now_ms()),
                finished_ms: world.now_ms(),
                output_bytes: 3,
                output_kept_bytes: 3,
                output_sha256: Sha256Hex::of(b"hi\n"),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq1 += 1;
        let res_ack = ws1.recv_server_frame().await;
        assert!(matches!(res_ack.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_wake));
        assert_eq!(get_job(world, &cookie, &tenant_a, &j_wake).await.summary.state, JobState::Finished);

        // 3. Dropped LISTEN connection while jobs are queued:
        //    (a) Hold listener reconnect paused -> kill PostgreSQL LISTEN backend -> enqueue 2 jobs ->
        //        notifications are genuinely lost, yet periodic reconcile delivers BOTH within the interval!
        world.state().0.scheduler.set_pause_listener(true);
        assert_eq!(world.database.terminate_listener_backends().await, 1);
        until_async("listener backend gone", || async { world.database.listener_backend_count().await == 0 }).await;

        let j_drop1 = create_ad_hoc_job(world, &cookie, &tenant_a, &dev1, "Write-Output d1", None, None).await;
        let j_drop2 = create_ad_hoc_job(world, &cookie, &tenant_a, &dev1, "Write-Output d2", None, None).await;
        let mut got_drop = Vec::new();
        for _ in 0..2 {
            let f = ws1.recv_server_frame().await;
            let ServerFrame::JobOffer(JobOffer::Full(full)) = f.frame else {
                panic!("expected FullOffer from periodic reconcile, got {:?}", f.frame);
            };
            got_drop.push(full.job_id);
        }
        assert_eq!(got_drop, vec![j_drop1.clone(), j_drop2.clone()]);

        // Complete both dropped-listener jobs so all 4 slots are free again.
        for jid in [&j_drop1, &j_drop2] {
            ws1.send_agent_frame(seq1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: jid.clone() })).await;
            seq1 += 1;
            ws1.send_agent_frame(
                seq1,
                None,
                AgentFrame::JobResult(JobResult {
                    job_id: jid.clone(),
                    state: AgentJobState::Finished,
                    exit_code: Some(0),
                    started_ms: None,
                    finished_ms: world.now_ms(),
                    output_bytes: 0,
                    output_kept_bytes: 0,
                    output_sha256: Sha256Hex::of(b""),
                    check: None,
                    updates: None,
                    restart: None,
                }),
            )
            .await;
            seq1 += 1;
            let ack = ws1.recv_server_frame().await;
            assert!(matches!(ack.frame, ServerFrame::JobResultAck(ref r) if r.job_id == *jid));
        }

        //    (b) Re-establish LISTEN connection -> verify reconnect count increments and single backend is back.
        let before_reconnect = world.state().0.scheduler.listener_connects();
        world.state().0.scheduler.set_pause_listener(false);
        until("listener reconnected", || world.state().0.scheduler.listener_connects() > before_reconnect).await;
        assert_eq!(world.database.listener_backend_count().await, 1);

        // 4. Fill all 4 slots of dev1 + queue 2 more (jobs 5 and 6); verify exactly 4 offered, then release
        //    one via `job.result` (job 5 offered) and release one via operator cancel before grant (job 6 offered).
        let mut six = Vec::new();
        for i in 0..6 {
            six.push(
                create_ad_hoc_job(world, &cookie, &tenant_a, &dev1, &format!("Write-Output s{i}"), None, None).await,
            );
        }
        let mut offered_four = Vec::new();
        for _ in 0..4 {
            let f = ws1.recv_server_frame().await;
            let ServerFrame::JobOffer(JobOffer::Full(full)) = f.frame else {
                panic!("expected FullOffer in first 4, got {:?}", f.frame);
            };
            offered_four.push(full.job_id);
        }
        assert_eq!(offered_four, six[0..4]);

        // Acknowledge all 4 so all 4 slots are occupied.
        for jid in &six[0..4] {
            ws1.send_agent_frame(seq1, None, AgentFrame::JobAck(JobAck::Accepted { job_id: jid.clone() })).await;
            seq1 += 1;
        }
        // Wait for a reconcile pass and verify jobs 5 & 6 are STILL queued (heartbeat barrier proves no offer).
        let rc_before = world.state().0.scheduler.reconcile_count();
        until("reconcile ran while 4 slots full", || world.state().0.scheduler.reconcile_count() > rc_before).await;
        ws1.send_agent_frame(seq1, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        seq1 += 1;
        assert!(matches!(ws1.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant_a, &six[4]).await.summary.state, JobState::Queued);
        assert_eq!(get_job(world, &cookie, &tenant_a, &six[5]).await.summary.state, JobState::Queued);

        // Release slot 1 via `job.result` -> job 5 is offered immediately!
        ws1.send_agent_frame(
            seq1,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: six[0].clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: None,
                finished_ms: world.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq1 += 1;
        let ack0 = ws1.recv_server_frame().await;
        assert!(matches!(ack0.frame, ServerFrame::JobResultAck(ref r) if r.job_id == six[0]));
        let offer5 = ws1.recv_server_frame().await;
        assert!(matches!(offer5.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == six[4]));
        assert_eq!(get_job(world, &cookie, &tenant_a, &six[5]).await.summary.state, JobState::Queued);

        // Release slot 2 via operator cancel before grant (`CancelledBeforeGrant`) -> live `job.cancel` +
        // `reminder` arrive in order (`PR-156` item 4) AND job 6 is offered immediately!
        let cancel_resp = cancel_job_api(world, &cookie, &tenant_a, &six[1]).await;
        assert!(cancel_resp.changed && cancel_resp.cancel_owed);
        assert_eq!(cancel_resp.job.summary.state, JobState::Cancelled);

        let mut saw_cancel = false;
        let mut saw_reminder_after_cancel = false;
        let mut saw_offer6 = false;
        for _ in 0..3 {
            let f = ws1.recv_server_frame().await;
            match f.frame {
                ServerFrame::JobCancel(ref r) if r.job_id == six[1] => {
                    assert!(!saw_reminder_after_cancel, "cancel must precede its reminder");
                    saw_cancel = true;
                }
                ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == six[1] => {
                    assert!(saw_cancel, "reminder must follow job.cancel");
                    saw_reminder_after_cancel = true;
                }
                ServerFrame::JobOffer(JobOffer::Full(ref full)) if full.job_id == six[5] => {
                    saw_offer6 = true;
                }
                other => panic!("unexpected frame after live cancel: {other:?}"),
            }
        }
        assert!(saw_cancel && saw_reminder_after_cancel && saw_offer6);

        // Clean disconnect removes entries from registry map (PR-145).
        drop(ws1);
        drop(ws2);
        until("all devices removed on disconnect", || world.state().0.channels.active_count() == 0).await;

        // Verify all audit chains remain intact.
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "audit chain problems: {reports:?}");

        // Suppress unused `seq1` warning.
        let _ = seq1;
        owned.stop().await;
    });
}

/// Criterion 1 + `P1.2r` note: `busy` (cleared on `job.result` OR 5-minute timer, secrets preserved) and
/// `journal_full` (5-minute timer NOT cleared early by `job.result`, secrets preserved, high-severity alert
/// raised per `PR-81`).
#[test]
fn p14e_pr_76_pr_81_pr_145_busy_and_journal_full_backoff_five_minute_retry_and_alert() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            job_reconcile_interval: Duration::from_millis(80),
            job_busy_retry_interval: Duration::from_millis(350),
            job_journal_full_retry_interval: Duration::from_millis(400),
            // AL-29.2: only the alert's own wake-up can reach the delivery worker in this test.
            delivery_sweep_interval: Duration::from_secs(3600),
            ..p14e_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Backoff Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site Backoff", 0x21).await;
        let agent_addr = world.server.running.agent;

        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;
        let mut ws = connect_and_hello(
            agent_addr,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xb1; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        until("hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let mut seq = 2u64;

        // Part A: `busy` cleared early by `job.result`, secret preserved across requeue (PR-76, PR-144).
        let j1 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output j1", None, None).await;
        let f1 = ws.recv_server_frame().await;
        assert!(matches!(f1.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j1));
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j1.clone() })).await;
        seq += 1;

        let j2 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output j2", Some("secret-j2"), None).await;
        let f2 = ws.recv_server_frame().await;
        assert!(matches!(f2.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j2));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j2.clone(), reason: AckReason::Busy }),
        )
        .await;
        seq += 1;

        // Wait until j2 is requeued and prove reconcile does NOT spam it while busy backoff is active.
        until_async("j2 requeued with secret intact", || async {
            let scope = TenantScope::for_device(&world.db, &dev).await.expect("scope").expect("found");
            let mut tx = scope.begin_read(&world.db).await.expect("tx");
            let rec = tx.job_record(&j2).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            rec.state == DbJobState::Queued && rec.has_sealed_secret
        })
        .await;
        let rc = world.state().0.scheduler.reconcile_count();
        until("reconcile tick during busy backoff", || world.state().0.scheduler.reconcile_count() > rc).await;
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant, &j2).await.summary.state, JobState::Queued);

        // Complete j1 -> clears `busy` immediately and re-offers j2 WITH its secret intact!
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j1.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: None,
                finished_ms: world.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j1));
        let f2_again = ws.recv_server_frame().await;
        let ServerFrame::JobOffer(JobOffer::Full(full2)) = f2_again.frame else {
            panic!("expected j2 re-offer immediately after j1 result, got {:?}", f2_again.frame);
        };
        assert_eq!(full2.job_id, j2);
        assert_eq!(full2.script.env.get("API_TOKEN").map(String::as_str), Some("secret-j2"));

        // Part B: `busy` retried by timer (when no result arrives).
        let busy_sent_at = Instant::now();
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j2.clone(), reason: AckReason::Busy }),
        )
        .await;
        seq += 1;
        let f2_timer = ws.recv_server_frame().await;
        assert!(matches!(f2_timer.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j2));
        assert!(
            busy_sent_at.elapsed() >= Duration::from_millis(300),
            "busy retry fired too early: {:?}",
            busy_sent_at.elapsed()
        );
        // Accept j2 so we can test `journal_full` with a running job whose result arrives mid-backoff.
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j2.clone() })).await;
        seq += 1;

        // Part C: `journal_full` raises high-severity alert (`PR-81`), keeps secret, is NOT cleared early by
        // `job.result` of j2, and retries after `job_journal_full_retry_interval` (`PR-145`).
        let j3 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output j3", Some("secret-j3"), None).await;
        let f3 = ws.recv_server_frame().await;
        assert!(matches!(f3.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j3));

        let passes = world.delivery_passes();
        let jf_sent_at = Instant::now();
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j3.clone(), reason: AckReason::JournalFull }),
        )
        .await;
        seq += 1;

        until_async("device_journal_full alert created", || async {
            world.database.alerts_of_kind(&tenant, &dev, "device_journal_full").await.len() == 1
        })
        .await;
        let alerts = world.database.alerts_of_kind(&tenant, &dev, "device_journal_full").await;
        assert_eq!(alerts[0].1, "high");
        world.until_delivery_woken(passes, "device_journal_full").await;

        // Completing j2 while `journal_full` is active must NOT clear `journal_full` backoff early!
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j2.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: None,
                finished_ms: world.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j2));

        // Now wait for the 5-minute (400ms in test) `journal_full` retry timer to fire and re-offer j3.
        let f3_retry = ws.recv_server_frame().await;
        let ServerFrame::JobOffer(JobOffer::Full(full3)) = f3_retry.frame else {
            panic!("expected j3 re-offer after journal_full timer, got {:?}", f3_retry.frame);
        };
        assert_eq!(full3.job_id, j3);
        assert_eq!(full3.script.env.get("API_TOKEN").map(String::as_str), Some("secret-j3"));
        assert!(
            jf_sent_at.elapsed() >= Duration::from_millis(350),
            "journal_full retry fired too early (must not clear on j2 result): {:?}",
            jf_sent_at.elapsed()
        );

        drop(ws);
        let _ = seq;
        owned.stop().await;
    });
}

/// `P1.4a` note + `PR-149` + `PR-156` + `PR-136` + `PR-137` + `PR-148`:
/// - No full offer on a connection without `job.start-grant`; unnegotiated feature frames get `not_allowed`.
/// - Strict post-`hello` wire ordering: ALL owed `job.cancel` -> ALL `reminder`s -> ALL full offers.
/// - Non-final duplicate `job.ack` does NOT resolve a cancel; `unknown` and `job.result` DO resolve it and
///   stop future reminders (`PR-136`, `PR-148`).
/// - Changed `journal_id` marks offered unfinished jobs `lost` and leaves `queued` jobs eligible (`PR-137`).
#[test]
fn p14e_pr_149_pr_156_start_grant_feature_gating_and_strict_hello_replay_ordering() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { job_reconcile_interval: Duration::from_millis(120), ..p14e_bounds() };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Ordering Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site Order", 0x31).await;
        let agent_addr = world.server.running.agent;
        let journal_v1 = Id::from_bytes([0xc1; 16]);

        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;

        // 1. Old agent WITHOUT `job.start-grant`: server sends ZERO full offers; heartbeats work;
        //    `job.start_request` gets `error` `not_allowed` (`PR-149`).
        let mut ws_old = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal_v1.clone(), &[]).await;
        until("old hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let j_gated = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output gated", None, None).await;
        let rc = world.state().0.scheduler.reconcile_count();
        until("reconcile ran without start-grant", || world.state().0.scheduler.reconcile_count() > rc + 1).await;
        ws_old.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws_old.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant, &j_gated).await.summary.state, JobState::Queued);

        ws_old
            .send_agent_frame(
                3,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_gated.clone(),
                    nonce: StartNonce(FixedBytes([0x55; 32])),
                }),
            )
            .await;
        let err = ws_old.recv_server_frame().await;
        assert_eq!(err.re, Some(3));
        assert!(
            matches!(err.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED)
        );
        drop(ws_old);
        until("old disconnected", || world.state().0.channels.active_count() == 0).await;

        // 2. Reconnect WITH `job.start-grant`: `j_gated` is immediately offered! Set up all 6 job states for
        //    strict `PR-156` item 4 reconnect ordering.
        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal_v1.clone(), &[START_GRANT_FEATURE]).await;
        let f_gated = ws.recv_server_frame().await;
        assert!(matches!(f_gated.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_gated));

        // j_gated = R1 (acknowledged)
        let mut seq = 2u64;
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_gated.clone() })).await;
        seq += 1;

        // j_c1: sent -> will be cancelled before grant while offline (`owed_cancel` + `reminder`).
        // j_c2: granted -> will be cancelled after grant while offline (`owed_cancel` + `reminder`).
        // j_r2: running with 5 bytes of output (`reminder` with `received == 5`).
        let j_c1 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output c1", None, None).await;
        let f = ws.recv_server_frame().await;
        assert!(matches!(f.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_c1));

        let j_c2 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output c2", None, None).await;
        let f = ws.recv_server_frame().await;
        assert!(matches!(f.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_c2));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_c2.clone(),
                nonce: StartNonce(FixedBytes([0x62; 32])),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_c2));

        let j_r2 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output r2", None, None).await;
        let f = ws.recv_server_frame().await;
        assert!(matches!(f.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_r2));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_r2.clone(),
                nonce: StartNonce(FixedBytes([0x63; 32])),
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_r2));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobOutput(JobOutput {
                job_id: j_r2.clone(),
                stream: Stream::Stdout,
                offset: 0,
                data: Bytes(b"hello".to_vec()),
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOutputAck(ref a) if a.received == 5));

        // Disconnect device before cancelling c1 & c2 and queueing j_q1 (so j_c1 frees 1 of the 4 slots ->
        // on reconnect we have 3 active slots: j_gated, j_c2, j_r2, leaving 1 free slot for j_q1!).
        drop(ws);
        until("ws disconnected", || world.state().0.channels.active_count() == 0).await;

        // Also mark one `sent` job? Wait: 3 active slots are occupied (j_gated, j_c2, j_r2). Let's cancel j_c1
        // (frees slot 4 -> now 3 active), then queue j_q1 (will fill slot 4 on reconnect AFTER owed cancels &
        // reminders!). Let's also verify `sent` re-offer by leaving j_s1 in `sent`? We have 4 max slots total,
        // so let's cancel j_gated as well? No, keep j_gated (`acknowledged`), j_c2 (`granted`+cancel), j_r2
        // (`running`+5 bytes), j_c1 (`cancelled`+owed_cancel, holds 0 slots!), and queue j_q1 (`queued`, fits in
        // slot 4!).
        assert!(cancel_job_api(world, &cookie, &tenant, &j_c1).await.cancel_owed);
        assert!(cancel_job_api(world, &cookie, &tenant, &j_c2).await.cancel_owed);
        let j_q1 = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output q1", None, None).await;

        // Reconnect and verify EXACT `PR-156` item 4 ordering:
        //   2 JobCancel frames (`j_c1`, `j_c2`)
        //   -> 4 Reminder frames (`j_gated`, `j_c1`, `j_c2`, `j_r2` with received=5)
        //   -> 1 FullOffer (`j_q1`)
        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal_v1.clone(), &[START_GRANT_FEATURE]).await;

        let mut phase = 0u8; // 0 = cancels, 1 = reminders, 2 = full offers
        let mut cancels = Vec::new();
        let mut reminders = Vec::new();
        let mut fulls = Vec::new();
        for _ in 0..7 {
            let f = ws.recv_server_frame().await;
            match f.frame {
                ServerFrame::JobCancel(r) => {
                    assert_eq!(phase, 0, "PR-156: job.cancel arrived after reminders/offers");
                    cancels.push(r.job_id);
                }
                ServerFrame::JobOffer(JobOffer::Reminder(r)) => {
                    assert!(phase <= 1, "PR-156: reminder arrived after full offer");
                    phase = 1;
                    reminders.push((r.job_id, r.received));
                }
                ServerFrame::JobOffer(JobOffer::Full(full)) => {
                    phase = 2;
                    fulls.push(full.job_id);
                }
                other => panic!("unexpected replay frame: {other:?}"),
            }
        }
        assert_eq!(cancels, vec![j_c1.clone(), j_c2.clone()]);
        assert_eq!(reminders.len(), 4);
        assert!(reminders.contains(&(j_r2.clone(), 5)));
        assert!(reminders.iter().any(|(id, _)| *id == j_c1));
        assert!(reminders.iter().any(|(id, _)| *id == j_c2));
        assert!(reminders.iter().any(|(id, _)| *id == j_gated));
        assert_eq!(fulls, vec![j_q1.clone()]);

        // Resolve j_c1 with `unknown` (PR-148: stays cancelled, stops future reminders) and answer j_c2 with
        // non-final duplicate `running` (PR-83/PR-148: must NOT resolve cancel!).
        let mut seq = 2u64;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j_c1.clone(), reason: AckReason::Unknown }),
        )
        .await;
        seq += 1;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Duplicate { job_id: j_c2.clone(), state: AgentJobState::Running }),
        )
        .await;
        seq += 1;
        // Wait for both acks to commit via heartbeat barrier.
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant, &j_c1).await.summary.state, JobState::Cancelled);
        assert!(get_job(world, &cookie, &tenant, &j_c1).await.cancel_resolved_ms.is_some());
        assert!(get_job(world, &cookie, &tenant, &j_c2).await.cancel_resolved_ms.is_none());

        // Reconnect with same journal_id:
        // - j_c1 gets NEITHER cancel NOR reminder (resolved, PR-136/PR-148)!
        // - j_c2 STILL gets JobCancel + Reminder (non-final duplicate did not resolve it)!
        // - j_q1 was unacknowledged `sent`, so it gets re-offered in full AFTER cancels and reminders!
        drop(ws);
        until("ws2 disconnected", || world.state().0.channels.active_count() == 0).await;

        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal_v1.clone(), &[START_GRANT_FEATURE]).await;
        let f_c2 = ws.recv_server_frame().await;
        assert!(matches!(f_c2.frame, ServerFrame::JobCancel(ref r) if r.job_id == j_c2));
        let mut rem_ids = Vec::new();
        for _ in 0..3 {
            let f = ws.recv_server_frame().await;
            let ServerFrame::JobOffer(JobOffer::Reminder(r)) = f.frame else {
                panic!("expected 3 reminders (j_gated, j_c2, j_r2), got {:?}", f.frame);
            };
            rem_ids.push(r.job_id);
        }
        assert!(!rem_ids.contains(&j_c1), "resolved cancel must never be reminded again (PR-136)");
        assert!(rem_ids.contains(&j_c2) && rem_ids.contains(&j_gated) && rem_ids.contains(&j_r2));
        let f_q1_again = ws.recv_server_frame().await;
        assert!(matches!(f_q1_again.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_q1));

        // 3. Reconnect with a NEW `journal_id` (`PR-137`): all offered unfinished jobs (`j_gated`, `j_c2`,
        //    `j_r2`, `j_q1`) become `lost`, while a newly `queued` job (`j_fresh`) stays eligible and is offered!
        drop(ws);
        until("ws3 disconnected", || world.state().0.channels.active_count() == 0).await;
        let j_fresh = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output fresh", None, None).await;

        let mut ws = connect_and_hello(
            agent_addr,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xc2; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let f_fresh = ws.recv_server_frame().await;
        assert!(matches!(f_fresh.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_fresh));
        for lost_id in [&j_gated, &j_c2, &j_r2, &j_q1] {
            assert_eq!(get_job(world, &cookie, &tenant, lost_id).await.summary.state, JobState::Lost);
        }

        drop(ws);
        let reports = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "audit chain problems: {reports:?}");
        owned.stop().await;
    });
}

/// Criterion 2: over real authenticated sockets, lose acknowledgments, deterministically race cancel against
/// grant in BOTH commit orders, and restart the server mid-grant and mid-replay. Confirms exactly one grant,
/// startup expiry before dispatch (`PR-146`), no leaked slots, and intact audit chains.
#[test]
fn p14e_tm_15_pr_147_pr_153_pr_156_lost_acks_cancel_vs_grant_races_and_server_restart_during_replay() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14e_bounds(), 6).await else { return };
        let admin = owned.operator("admin", true).await;
        let cookie = owned.session(&admin).await;
        step_up(&owned, &admin, &cookie).await;

        let tenant = owned.tenant(&cookie, "Faults Tenant").await;
        let (dev, key) = enroll_device(&owned, &cookie, &tenant, "Site Faults", 0x41).await;
        let journal_id = Id::from_bytes([0xd1; 16]);
        let agent_addr = owned.server.running.agent;

        until("listener connected", || owned.state().0.scheduler.listener_connects() >= 1).await;

        // 1. Lost `job.ack`: agent drops first ack, reconnects, receives FullOffer again, and replies
        //    `duplicate(accepted)` (PR-75, PR-83); plus second job where agent goes straight to `job.start_request`
        //    after a lost `job.ack` (PR-75, PR-147).
        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, owned.now_ms(), journal_id.clone(), &[START_GRANT_FEATURE]).await;
        until("hello stored", || owned.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let j_lost_ack =
            create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output lost1", Some("sec1"), None).await;
        let f = ws.recv_server_frame().await;
        assert!(matches!(f.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_lost_ack));
        // Simulate lost `job.ack` by disconnecting without sending it!
        drop(ws);
        until("disconnected after lost ack", || owned.state().0.channels.active_count() == 0).await;
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_lost_ack).await.summary.state, JobState::Sent);

        // Reconnect: server re-offers j_lost_ack in full -> agent answers `duplicate(accepted)` -> moves to
        // `acknowledged` and erases secret!
        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, owned.now_ms(), journal_id.clone(), &[START_GRANT_FEATURE]).await;
        let f_re = ws.recv_server_frame().await;
        assert!(matches!(f_re.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_lost_ack));
        let mut seq = 2u64;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobAck(JobAck::Duplicate { job_id: j_lost_ack.clone(), state: AgentJobState::Accepted }),
        )
        .await;
        seq += 1;
        ws.send_agent_frame(seq, None, AgentFrame::Heartbeat(sample_heartbeat(owned.now_ms()))).await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(&owned, &cookie, &tenant, &j_lost_ack).await.summary.state, JobState::Acknowledged);

        // 2. Deterministic cancel-vs-grant Race A: CANCEL commits BEFORE grant.
        //    Pause `job.start_request` right before opening its DB tx (`BeforeStartGrantTx`), commit operator
        //    cancel, release hook -> start_request MUST receive `JobStartRefusal(Cancelled)` and DB holds 0 grants!
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let target_a = j_lost_ack.clone();
        let hook_a: JobHook = {
            let entered = entered.clone();
            let release = release.clone();
            Arc::new(move |point, id| {
                let entered = entered.clone();
                let release = release.clone();
                let hit = point == JobHookPoint::BeforeStartGrantTx && *id == target_a;
                Box::pin(async move {
                    if hit {
                        entered.notify_one();
                        release.notified().await;
                    }
                })
            })
        };
        *owned.state().0.job_hook.lock().expect("hook") = Some(hook_a);

        let nonce_a = StartNonce(FixedBytes([0x71; 32]));
        let req_seq_a = seq;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest { job_id: j_lost_ack.clone(), nonce: nonce_a }),
        )
        .await;
        seq += 1;
        tokio::time::timeout(Duration::from_secs(5), entered.notified()).await.expect("hook entered");

        // Commit operator cancel while start_request is paused before its DB tx.
        let cancel_a = cancel_job_api(&owned, &cookie, &tenant, &j_lost_ack).await;
        assert!(cancel_a.changed && cancel_a.cancel_owed);
        assert_eq!(cancel_a.job.summary.state, JobState::Cancelled);
        assert!(cancel_a.job.granted_ms.is_none());

        *owned.state().0.job_hook.lock().expect("hook") = None;
        release.notify_one();

        // Agent receives `JobStartRefusal(Cancelled)` (for `req_seq_a`) AND `JobCancel` + `Reminder`!
        let mut saw_refusal = false;
        let mut saw_cancel = false;
        let mut saw_rem = false;
        for _ in 0..3 {
            let f = ws.recv_server_frame().await;
            match f.frame {
                ServerFrame::JobStartRefusal(ref r)
                    if r.job_id == j_lost_ack && r.reason == StartRefusalReason::Cancelled =>
                {
                    assert_eq!(f.re, Some(req_seq_a));
                    saw_refusal = true;
                }
                ServerFrame::JobCancel(ref r) if r.job_id == j_lost_ack => saw_cancel = true,
                ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_lost_ack => saw_rem = true,
                other => panic!("unexpected frame in Race A: {other:?}"),
            }
        }
        assert!(saw_refusal && saw_cancel && saw_rem);
        // Resolve cancel via `job.result(cancelled, started_ms: null)` so slot & cancel state are clean.
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_lost_ack.clone(),
                state: AgentJobState::Cancelled,
                exit_code: None,
                started_ms: None,
                finished_ms: owned.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq += 1;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_lost_ack)
        );
        assert!(get_job(&owned, &cookie, &tenant, &j_lost_ack).await.granted_ms.is_none());

        // 3. Deterministic cancel-vs-grant Race B: GRANT commits BEFORE cancel (crossing frames, PR-156 item 6).
        //    Pause right AFTER `request_job_start` commits `Granted` and BEFORE sending `job.start_grant`,
        //    commit operator cancel -> release -> agent receives BOTH `JobStartGrant` AND `JobCancel` + `Reminder`,
        //    DB holds EXACTLY ONE grant, and agent's `job.result(cancelled)` resolves cancel and frees slot!
        let j_race_b = create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output raceb", None, None).await;
        let f_b = ws.recv_server_frame().await;
        assert!(matches!(f_b.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_race_b));
        // Skip `job.ack` deliberately to ALSO prove `job.start_request` acknowledges `sent` (PR-75, PR-147)!
        let entered_b = Arc::new(Notify::new());
        let release_b = Arc::new(Notify::new());
        let target_b = j_race_b.clone();
        let hook_b: JobHook = {
            let entered = entered_b.clone();
            let release = release_b.clone();
            Arc::new(move |point, id| {
                let entered = entered.clone();
                let release = release.clone();
                let hit = point == JobHookPoint::AfterStartGrantCommitBeforeSend && *id == target_b;
                Box::pin(async move {
                    if hit {
                        entered.notify_one();
                        release.notified().await;
                    }
                })
            })
        };
        *owned.state().0.job_hook.lock().expect("hook") = Some(hook_b);

        let nonce_b = StartNonce(FixedBytes([0x72; 32]));
        let req_seq_b = seq;
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest { job_id: j_race_b.clone(), nonce: nonce_b }),
        )
        .await;
        seq += 1;
        tokio::time::timeout(Duration::from_secs(5), entered_b.notified()).await.expect("hook B entered");

        // Cancel commits AFTER grant: job stays `granted` with `cancelled_ms` set and `cancel_owed: true`.
        let cancel_b = cancel_job_api(&owned, &cookie, &tenant, &j_race_b).await;
        assert!(cancel_b.changed && cancel_b.cancel_owed);
        assert_eq!(cancel_b.job.summary.state, JobState::Granted);
        assert!(cancel_b.job.granted_ms.is_some());

        *owned.state().0.job_hook.lock().expect("hook") = None;
        release_b.notify_one();

        let mut saw_grant = false;
        let mut saw_cancel_b = false;
        let mut saw_rem_b = false;
        for _ in 0..3 {
            let f = ws.recv_server_frame().await;
            match f.frame {
                ServerFrame::JobStartGrant(ref g) if g.job_id == j_race_b && g.nonce == nonce_b => {
                    assert_eq!(f.re, Some(req_seq_b));
                    saw_grant = true;
                }
                ServerFrame::JobCancel(ref r) if r.job_id == j_race_b => saw_cancel_b = true,
                ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_race_b => saw_rem_b = true,
                other => panic!("unexpected frame in Race B: {other:?}"),
            }
        }
        assert!(saw_grant && saw_cancel_b && saw_rem_b);

        // Agent reports `cancelled` -> resolves cancel, frees slot.
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_race_b.clone(),
                state: AgentJobState::Cancelled,
                exit_code: None,
                started_ms: None,
                finished_ms: owned.now_ms(),
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        seq += 1;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_race_b));
        let info_b = get_job(&owned, &cookie, &tenant, &j_race_b).await;
        assert_eq!(info_b.summary.state, JobState::Cancelled);
        assert!(info_b.cancel_resolved_ms.is_some());

        // 4. Server restart right after grant commit (before `job.start_grant` is written) AND during reconnect
        //    replay (`BeforeReconnectOfferSend`), plus startup expiry before dispatch (`PR-146`)!
        let j_restart_grant = create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output rg", None, None).await;
        let f_rg = ws.recv_server_frame().await;
        assert!(matches!(f_rg.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_restart_grant));
        ws.send_agent_frame(seq, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_restart_grant.clone() })).await;
        seq += 1;

        let j_replay = create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output replay", None, None).await;
        let f_rp = ws.recv_server_frame().await;
        assert!(matches!(f_rp.frame, ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_replay));
        // Leave `j_replay` unacknowledged (`sent`) so reconnect must replay its FullOffer!

        let j_expired_while_stopped =
            create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output exp", Some("exp-secret"), Some(60)).await;
        let f_exp = ws.recv_server_frame().await;
        assert!(matches!(
            f_exp.frame,
            ServerFrame::JobOffer(JobOffer::Full(ref x)) if x.job_id == j_expired_while_stopped
        ));

        // Pause `j_restart_grant` after commit and before writing `job.start_grant`, then gracefully stop Server 1!
        let entered_rg = Arc::new(Notify::new());
        let release_rg = Arc::new(Notify::new());
        let target_rg = j_restart_grant.clone();
        let hook_rg: JobHook = {
            let entered = entered_rg.clone();
            let release = release_rg.clone();
            Arc::new(move |point, id| {
                let entered = entered.clone();
                let release = release.clone();
                let hit = point == JobHookPoint::AfterStartGrantCommitBeforeSend && *id == target_rg;
                Box::pin(async move {
                    if hit {
                        entered.notify_one();
                        release.notified().await;
                    }
                })
            })
        };
        *owned.state().0.job_hook.lock().expect("hook") = Some(hook_rg);

        let nonce_rg = StartNonce(FixedBytes([0x73; 32]));
        ws.send_agent_frame(
            seq,
            None,
            AgentFrame::JobStartRequest(StartRequest { job_id: j_restart_grant.clone(), nonce: nonce_rg }),
        )
        .await;
        tokio::time::timeout(Duration::from_secs(5), entered_rg.notified()).await.expect("hook rg entered");

        // Unpack `World` so we can restart servers against the SAME PostgreSQL database!
        let World { database, server: server1, db } = owned;
        let web_url = database.web_url();
        let migration_url = database.migration_url();

        // Release hook and stop Server 1: agent gets `bye(restart)` + `1012` (server shuts down cleanly).
        let stop_task = tokio::spawn(async move { server1.stop().await });
        release_rg.notify_one();
        // Drain until `bye(restart)` + `1012` (or EOF).
        loop {
            match ws.recv().await {
                ClientWsEvent::Text(bytes) => {
                    let f = ownrmm_proto::channel::decode_server_frame(
                        &bytes,
                        &ownrmm_proto::limits::EffectiveLimits::BUILT_IN,
                    )
                    .expect("decode");
                    if matches!(f.frame, ServerFrame::Bye(ref b) if b.reason == ByeReason::Restart) {
                        assert_eq!(ws.expect_close(close::SERVICE_RESTART).await, "service restart");
                        break;
                    }
                }
                ClientWsEvent::Closed { code: Some(c), .. } if c == close::SERVICE_RESTART => break,
                ClientWsEvent::Eof => break,
                other => panic!("unexpected during server 1 stop: {other:?}"),
            }
        }
        drop(ws);
        assert!(stop_task.await.expect("stop join"), "server 1 drained cleanly");

        // While the server is stopped, move `j_expired_while_stopped.expires_at` into the past so Server 2's
        // startup expiry sweep (`PR-146`) MUST expire it and erase its secret BEFORE dispatching anything!
        database.set_job_expires_ms(&tenant, &j_expired_while_stopped, 1_700_000_000_000).await;

        // Start Server 2 on the SAME database, installing `BeforeReconnectOfferSend` on `j_replay` to restart
        // Server 2 right in the middle of reconnect replay!
        let server2 = TestServer::start_sized(p14e_bounds(), &web_url, 6, Vec::new(), Vec::new()).await;
        let state2 = &server2.running.state.0;
        assert!(state2.scheduler.is_startup_expiry_done(), "PR-146: startup expiry sweep ran before dispatch");

        // Confirm `j_expired_while_stopped` was already expired and its secret erased BEFORE any device connected!
        let scope = TenantScope::for_device(&db, &dev).await.expect("scope").expect("found");
        {
            let mut tx = scope.begin_read(&db).await.expect("read");
            let rec = tx.job_record(&j_expired_while_stopped).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            assert_eq!(rec.state, DbJobState::Expired);
            assert!(!rec.has_sealed_secret, "PR-144/TM-50: expired job secret erased at startup");
        }

        let entered_rep = Arc::new(Notify::new());
        let release_rep = Arc::new(Notify::new());
        let target_rep = j_replay.clone();
        let hook_rep: JobHook = {
            let entered = entered_rep.clone();
            let release = release_rep.clone();
            Arc::new(move |point, id| {
                let entered = entered.clone();
                let release = release.clone();
                let hit = point == JobHookPoint::BeforeReconnectOfferSend && *id == target_rep;
                Box::pin(async move {
                    if hit {
                        entered.notify_one();
                        release.notified().await;
                    }
                })
            })
        };
        *state2.job_hook.lock().expect("hook2") = Some(hook_rep);

        let now2 = state2.wall.now_ms();
        let mut ws2 =
            connect_and_hello(server2.running.agent, &dev, &key, now2, journal_id.clone(), &[START_GRANT_FEATURE])
                .await;
        // Reminder for `j_restart_grant` arrives FIRST (before `j_replay`'s FullOffer)!
        let rem_rg = ws2.recv_server_frame().await;
        assert!(
            matches!(rem_rg.frame, ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_restart_grant)
        );

        // Server 2 pauses right before sending `j_replay`'s FullOffer -> restart Server 2 mid-replay!
        tokio::time::timeout(Duration::from_secs(5), entered_rep.notified()).await.expect("mid-replay hook");
        let stop2 = tokio::spawn(async move { server2.stop().await });
        release_rep.notify_one();
        // Close socket cleanly and wait for Server 2 to drain.
        drop(ws2);
        assert!(stop2.await.expect("stop2 join"), "server 2 drained cleanly during replay");

        // Start Server 3 on the SAME database and complete both `j_restart_grant` and `j_replay`!
        let server3 = TestServer::start_sized(p14e_bounds(), &web_url, 6, Vec::new(), Vec::new()).await;
        let now3 = server3.running.state.0.wall.now_ms();
        let mut ws3 =
            connect_and_hello(server3.running.agent, &dev, &key, now3, journal_id.clone(), &[START_GRANT_FEATURE])
                .await;

        // Strict PR-156 order on Server 3: Reminder for `j_restart_grant`, then FullOffer for `j_replay`.
        let r3 = ws3.recv_server_frame().await;
        assert!(matches!(r3.frame, ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_restart_grant));
        let o3 = ws3.recv_server_frame().await;
        assert!(matches!(o3.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_replay));

        // Capture `granted_ms` recorded by Server 1 before resuming on Server 3.
        let orig_granted_ms = {
            let mut tx = scope.begin_read(&db).await.expect("read");
            let rec = tx.job_record(&j_restart_grant).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            rec.granted_ms.expect("granted on server 1")
        };

        // (a) Different nonce (e.g. restarted agent process) is refused `already_granted` (`PR-147`, `PR-154`)!
        ws3.send_agent_frame(
            2,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_restart_grant.clone(),
                nonce: StartNonce(FixedBytes([0x99; 32])),
            }),
        )
        .await;
        let ref3 = ws3.recv_server_frame().await;
        assert_eq!(ref3.re, Some(2));
        assert!(matches!(
            ref3.frame,
            ServerFrame::JobStartRefusal(ref r)
                if r.job_id == j_restart_grant && r.reason == StartRefusalReason::AlreadyGranted
        ));

        // (b) Same nonce (same live agent process resuming after server restart) gets `GrantedAgain`,
        //     with the EXACT same single grant record (`granted_ms` unchanged, `PR-147`, `PR-153`)!
        ws3.send_agent_frame(
            3,
            None,
            AgentFrame::JobStartRequest(StartRequest { job_id: j_restart_grant.clone(), nonce: nonce_rg }),
        )
        .await;
        let grant3 = ws3.recv_server_frame().await;
        assert_eq!(grant3.re, Some(3));
        assert!(matches!(
            grant3.frame,
            ServerFrame::JobStartGrant(ref g) if g.job_id == j_restart_grant && g.nonce == nonce_rg
        ));
        {
            let mut tx = scope.begin_read(&db).await.expect("read");
            let rec = tx.job_record(&j_restart_grant).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            assert_eq!(rec.granted_ms, Some(orig_granted_ms), "resumed grant must not mint a second grant");
        }

        // Complete both `j_restart_grant` and `j_replay` and verify ZERO leaked active slots!
        ws3.send_agent_frame(
            4,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_restart_grant.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now3),
                finished_ms: now3,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(
            matches!(ws3.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_restart_grant)
        );

        let nonce_rp = StartNonce(FixedBytes([0x74; 32]));
        ws3.send_agent_frame(
            5,
            None,
            AgentFrame::JobStartRequest(StartRequest { job_id: j_replay.clone(), nonce: nonce_rp }),
        )
        .await;
        assert!(
            matches!(ws3.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_replay)
        );
        ws3.send_agent_frame(
            6,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_replay.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now3),
                finished_ms: now3,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(
            matches!(ws3.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_replay)
        );

        // Prove ZERO leaked slots: `device_reconnect_work` has zero active jobs, zero cancels, zero reminders!
        {
            let keys = ownrmm_db::credentials::SealingKeys::parse(SEALING_KEYS).expect("keys");
            let mut tx = scope.begin_read(&db).await.expect("read");
            let work = tx.device_reconnect_work(&dev, now3, &keys).await.expect("work");
            let _ = tx.rollback().await;
            assert!(work.owed_cancels.is_empty());
            assert!(work.reminders.is_empty());
            assert!(work.sent_offers.is_empty());
        }

        drop(ws3);
        let reports = verify_audit_chains(&migration_url).await.expect("verify chains");
        assert!(reports.iter().all(|r| r.problem.is_none()), "audit chain problems: {reports:?}");
        db.close().await;
        assert!(server3.stop().await);
        database.destroy().await;
    });
}

/// Criterion 1 (`PR-145`): with the full 30-second periodic reconcile interval unchanged, dropping the
/// `LISTEN` connection while a job is queued causes immediate delivery as soon as `LISTEN` re-establishes
/// (well before 30 seconds pass).
#[test]
fn p14e_pr_145_listener_reconnect_reconciles_queued_work_immediately_without_waiting_30s() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            // Keep the full 30-second periodic interval so delivery MUST come from reconnect reconcile!
            job_reconcile_interval: Duration::from_secs(30),
            ..p14e_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Reconnect Reconcile Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site RR", 0x51).await;
        let agent_addr = world.server.running.agent;

        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;
        let mut ws = connect_and_hello(
            agent_addr,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xe1; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        until("hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        // Drop the LISTEN backend and hold reconnect paused while queueing a job (NOTIFY is lost).
        world.state().0.scheduler.set_pause_listener(true);
        assert_eq!(world.database.terminate_listener_backends().await, 1);
        until_async("listener backend gone", || async { world.database.listener_backend_count().await == 0 }).await;

        let job_id = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output rr", None, None).await;
        // Heartbeat barrier proves NOTIFY was truly lost and periodic 30 s reconcile has NOT fired yet.
        ws.send_agent_frame(2, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant, &job_id).await.summary.state, JobState::Queued);

        // Allow LISTEN to re-establish: reconnect triggers immediate reconcile and offers `job_id` in <2 s!
        let before = world.state().0.scheduler.listener_connects();
        let resumed = Instant::now();
        world.state().0.scheduler.set_pause_listener(false);
        let offer = ws.recv_server_frame().await;
        assert!(matches!(offer.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == job_id));
        assert!(
            resumed.elapsed() < Duration::from_secs(5),
            "reconnect reconcile took too long: {:?}",
            resumed.elapsed()
        );
        assert!(world.state().0.scheduler.listener_connects() > before);
        assert_eq!(world.database.listener_backend_count().await, 1);

        drop(ws);
        owned.stop().await;
    });
}

/// Regression proofs (`PR-69`, `PR-148`, `PR-149`, `PR-154`, `TM-50`):
/// - `TM-50`: plaintext secret env values and their SHA-256 hex digests never appear in `app.audit_events` or
///   server logs, while the agent still receives the plaintext secret in `JobOffer::Full`.
/// - `PR-148`: an unreadable sealed secret (unknown key version) raises a deduplicated `job_secret_unreadable`
///   alert and never starves readable jobs queued behind it for the same device.
/// - `PR-69` / `PR-149`: a second `hello` dropping `job.start-grant` stops new full offers and causes
///   `job.start_request` to be answered `error { code: "not_allowed" }`.
/// - `PR-154`: `job.start_request` after device revocation or tenant archive closes `4403` without granting.
#[test]
fn p14e_pr_148_pr_69_pr_154_tm_50_unreadable_secret_second_hello_drop_revoked_start_and_secret_custody() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            channel_hello_min_interval: Duration::from_millis(50),
            // AL-29.2: only the alert's own wake-up can reach the delivery worker in this test.
            delivery_sweep_interval: Duration::from_secs(3600),
            ..p14e_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Edge Custody Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site EC", 0x61).await;
        let agent_addr = world.server.running.agent;
        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;

        // 1. TM-50: deliver a secret-bearing job, complete it, and verify zero leakage in audit or logs.
        let secret_plain = "s3cr3t-p14e-never-leak-value";
        let secret_hash = Sha256Hex::of(secret_plain.as_bytes()).to_string();
        let mut ws = connect_and_hello(
            agent_addr,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xf1; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        until("hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        let j_sec =
            create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output sec", Some(secret_plain), None).await;
        let offer = ws.recv_server_frame().await;
        match offer.frame {
            ServerFrame::JobOffer(JobOffer::Full(full)) => {
                assert_eq!(full.job_id, j_sec);
                assert_eq!(full.script.env.get("API_TOKEN").map(String::as_str), Some(secret_plain));
                assert_eq!(full.script.secret_env, vec!["API_TOKEN".to_owned()]);
            }
            other => panic!("expected full offer for j_sec, got {other:?}"),
        }
        ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_sec.clone() })).await;
        ws.send_agent_frame(
            3,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_sec.clone(),
                nonce: StartNonce(FixedBytes([0x71; 32])),
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_sec));
        let now = world.now_ms();
        ws.send_agent_frame(
            4,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_sec.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now),
                finished_ms: now,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_sec));

        assert!(!world.database.audit_contains_substring(secret_plain).await, "TM-50: plaintext secret in audit");
        assert!(!world.database.audit_contains_substring(&secret_hash).await, "TM-50: secret SHA-256 in audit");
        for line in world.server.log.lines() {
            assert!(!line.contains(secret_plain), "TM-50: plaintext secret in server log: {line}");
            assert!(!line.contains(&secret_hash), "TM-50: secret SHA-256 in server log: {line}");
        }

        // 2. PR-148: unreadable sealed secret raises a deduplicated alert and does NOT starve readable work.
        drop(ws);
        until("dev disconnected", || world.state().0.channels.active_count() == 0).await;
        let j_bad =
            create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output bad", Some("unreadable-val"), None).await;
        world.database.set_job_secret_key_version(&tenant, &j_bad, 99).await;
        let passes = world.delivery_passes();
        let j_good = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output good", None, None).await;

        let mut ws = connect_and_hello(
            agent_addr,
            &dev,
            &key,
            world.now_ms(),
            Id::from_bytes([0xf1; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let good_offer = ws.recv_server_frame().await;
        assert!(
            matches!(good_offer.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_good),
            "PR-148: readable job behind unreadable job must not starve: {good_offer:?}"
        );
        assert_eq!(get_job(world, &cookie, &tenant, &j_bad).await.summary.state, JobState::Queued);
        until_async("job_secret_unreadable alert recorded", || async {
            world.database.alerts_of_kind(&tenant, &dev, "job_secret_unreadable").await.len() == 1
        })
        .await;
        world.until_delivery_woken(passes, "job_secret_unreadable").await;
        // Re-triggering dispatch must keep the alert deduplicated at 1.
        ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_good.clone() })).await;
        ws.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(world.database.alerts_of_kind(&tenant, &dev, "job_secret_unreadable").await.len(), 1);

        // 3. PR-69 / PR-149: second `hello` after min interval dropping `job.start-grant` halts new offers and
        //    rejects `job.start_request` with `error { code: "not_allowed" }`.
        tokio::time::sleep(Duration::from_millis(65)).await;
        let mut drop_hello = sample_hello(&[]);
        drop_hello.journal_id = Id::from_bytes([0xf1; 16]);
        ws.send_agent_frame(4, None, AgentFrame::Hello(Box::new(drop_hello))).await;
        // Reminder for `j_good` (acknowledged) arrives on second hello replay, NOT a full offer.
        let rem = ws.recv_server_frame().await;
        assert!(matches!(rem.frame, ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_good));

        let j_after_drop = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output drop", None, None).await;
        ws.send_agent_frame(
            5,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_good.clone(),
                nonce: StartNonce(FixedBytes([0x72; 32])),
            }),
        )
        .await;
        let err = ws.recv_server_frame().await;
        assert_eq!(err.re, Some(5));
        assert!(matches!(err.frame, ServerFrame::Error(ref e) if e.code == ErrorFrame::NOT_ALLOWED));
        assert!(!world.state().0.channels.wake_device(&dev), "PR-149: wake_device must skip without job.start-grant");
        assert_eq!(get_job(world, &cookie, &tenant, &j_after_drop).await.summary.state, JobState::Queued);
        drop(ws);

        // 4. PR-154: revoked device `job.start_request` closes 4403 and never grants.
        let (dev_rev, key_rev) = enroll_device(world, &cookie, &tenant, "Site Rev", 0x62).await;
        let mut ws_rev = connect_and_hello(
            agent_addr,
            &dev_rev,
            &key_rev,
            world.now_ms(),
            Id::from_bytes([0xf2; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let j_rev = create_ad_hoc_job(world, &cookie, &tenant, &dev_rev, "Write-Output rev", None, None).await;
        assert!(
            matches!(ws_rev.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_rev)
        );
        ws_rev.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_rev.clone() })).await;
        ws_rev.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws_rev.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        world.database.revoke_device_in_db(&tenant, &dev_rev, world.now_ms()).await;
        ws_rev
            .send_agent_frame(
                4,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_rev.clone(),
                    nonce: StartNonce(FixedBytes([0x73; 32])),
                }),
            )
            .await;
        let _ = ws_rev.expect_close(close::REVOKED).await;
        assert_eq!(get_job(world, &cookie, &tenant, &j_rev).await.summary.state, JobState::Acknowledged);

        // 5. PR-154: archived tenant `job.start_request` closes 4403 and never grants.
        let tenant_arch = world.tenant(&cookie, "Archive Start Tenant").await;
        let (dev_arch, key_arch) = enroll_device(world, &cookie, &tenant_arch, "Site Arch", 0x63).await;
        let mut ws_arch = connect_and_hello(
            agent_addr,
            &dev_arch,
            &key_arch,
            world.now_ms(),
            Id::from_bytes([0xf3; 16]),
            &[START_GRANT_FEATURE],
        )
        .await;
        let j_arch = create_ad_hoc_job(world, &cookie, &tenant_arch, &dev_arch, "Write-Output arch", None, None).await;
        assert!(
            matches!(ws_arch.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_arch)
        );
        ws_arch.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_arch.clone() })).await;
        ws_arch.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws_arch.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        world.database.archive_tenant(&tenant_arch, world.now_ms()).await;
        ws_arch
            .send_agent_frame(
                4,
                None,
                AgentFrame::JobStartRequest(StartRequest {
                    job_id: j_arch.clone(),
                    nonce: StartNonce(FixedBytes([0x74; 32])),
                }),
            )
            .await;
        let _ = ws_arch.expect_close(close::REVOKED).await;
        assert_eq!(get_job(world, &cookie, &tenant_arch, &j_arch).await.summary.state, JobState::Acknowledged);

        owned.stop().await;
    });
}

/// Regression proofs (Review findings #1 and #4):
/// - `PR-76`: `busy` backoff is NOT cleared early by cancelling another job or refusing another job `invalid`;
///   it clears only on a real `job.result` (or the 5-minute timer).
/// - Displaced `C1`/`C2` dispatch race: if `C1` commits `claim_queued_jobs` (`sent`) and is displaced by `C2`
///   before writing `JobOffer::Full`, `C1` stops sending offers and `C2` receives the `sent` offer without
///   stranding the job.
#[test]
fn p14e_pr_76_busy_survives_cancel_and_displaced_dispatch_does_not_strand_sent_job() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14e_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Busy And Race Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site BR", 0x64).await;
        let agent_addr = world.server.running.agent;
        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;

        let journal = Id::from_bytes([0xf4; 16]);
        let mut ws =
            connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal.clone(), &[START_GRANT_FEATURE]).await;
        until("hello stored", || world.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received))
            .await;

        // Start `j_run` (occupying slot 1) and accept `j_cancel` (slot 2), then refuse `j_busy` with `busy`.
        let j_run = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output run", None, None).await;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_run)
        );
        ws.send_agent_frame(
            2,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_run.clone(),
                nonce: StartNonce(FixedBytes([0x81; 32])),
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_run));

        let j_cancel = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output cancel", None, None).await;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_cancel)
        );
        ws.send_agent_frame(3, None, AgentFrame::JobAck(JobAck::Accepted { job_id: j_cancel.clone() })).await;

        let j_busy = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output busy", None, None).await;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_busy)
        );
        ws.send_agent_frame(
            4,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j_busy.clone(), reason: AckReason::Busy }),
        )
        .await;
        ws.send_agent_frame(5, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(get_job(world, &cookie, &tenant, &j_busy).await.summary.state, JobState::Queued);

        // Operator cancels `j_cancel` (frees slot 2) -> sends live JobCancel + Reminder, MUST NOT clear `busy`!
        assert!(cancel_job_api(world, &cookie, &tenant, &j_cancel).await.cancel_owed);
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobCancel(ref c) if c.job_id == j_cancel));
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == j_cancel)
        );
        // Resolving `j_cancel` with `unknown` also MUST NOT clear `busy` backoff!
        ws.send_agent_frame(
            6,
            None,
            AgentFrame::JobAck(JobAck::Refused { job_id: j_cancel.clone(), reason: AckReason::Unknown }),
        )
        .await;
        until_async("j_cancel resolved", || async {
            get_job(world, &cookie, &tenant, &j_cancel).await.cancel_resolved_ms.is_some()
        })
        .await;
        assert!(
            !world.state().0.channels.wake_device(&dev),
            "PR-76: cancelling or refusing another job must not clear `busy` backoff early"
        );
        assert_eq!(
            get_job(world, &cookie, &tenant, &j_busy).await.summary.state,
            JobState::Queued,
            "PR-76: j_busy must stay queued while `busy` backoff is active"
        );

        // Finishing `j_run` with a real `job.result` DOES clear `busy` immediately and offers `j_busy`!
        let now = world.now_ms();
        ws.send_agent_frame(
            7,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_run.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now),
                finished_ms: now,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        let mut saw_ack = false;
        let mut saw_busy_offer = false;
        for _ in 0..2 {
            match ws.recv_server_frame().await.frame {
                ServerFrame::JobResultAck(r) if r.job_id == j_run => saw_ack = true,
                ServerFrame::JobOffer(JobOffer::Full(f)) if f.job_id == j_busy => saw_busy_offer = true,
                other => panic!("unexpected frame after j_run result: {other:?}"),
            }
        }
        assert!(saw_ack && saw_busy_offer);
        // Clean up `j_busy` so slot state is tidy for the displacement test.
        ws.send_agent_frame(
            8,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_busy.clone(),
                nonce: StartNonce(FixedBytes([0x82; 32])),
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_busy));
        ws.send_agent_frame(
            9,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_busy.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now),
                finished_ms: now,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_busy));

        // 2. Displaced `C1`/`C2` dispatch race: pause `C1` right after committing `claim_queued_jobs` (`sent`)
        //    and before writing `JobOffer::Full`, then connect `C2` to displace `C1`.
        let reached = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let hook: JobHook = {
            let reached = reached.clone();
            let release = release.clone();
            Arc::new(move |point, _id| {
                let reached = reached.clone();
                let release = release.clone();
                let hit = point == JobHookPoint::AfterClaimBeforeOfferSend;
                Box::pin(async move {
                    if hit {
                        reached.notify_one();
                        release.notified().await;
                    }
                })
            })
        };
        *world.state().0.job_hook.lock().expect("hook") = Some(hook);
        let j_race = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output race", None, None).await;
        tokio::time::timeout(Duration::from_secs(5), reached.notified()).await.expect("hook reached");
        *world.state().0.job_hook.lock().expect("hook") = None;

        // `j_race` is now committed `sent` in DB while `C1` hasn't sent it yet; connect `C2` to displace `C1`.
        let mut ws2 = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal, &[START_GRANT_FEATURE]).await;
        // Release `C1`: `C1` sees `Displaced`, must NOT send `JobOffer::Full`, and enters the PR-51/PR-160
        // displaced probe (sending a WebSocket Ping first, never the full offer).
        release.notify_one();
        let c1_ev = ws.recv().await;
        assert!(
            matches!(c1_ev, ClientWsEvent::Ping(_)),
            "displaced C1 must enter displaced probe (Ping), not send full offer: {c1_ev:?}"
        );

        // `C2` receives `JobOffer::Full` for `j_race` (never stranded in `sent`) and finishes it cleanly!
        // Note: because `C1` also calls `request_sent_replay` on displacement before `j_race` is acknowledged,
        // `C2` may legally receive an idempotent duplicate full offer for `j_race` before `JobStartGrant`.
        let c2_offer = ws2.recv_server_frame().await;
        assert!(matches!(c2_offer.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_race));
        ws2.send_agent_frame(
            2,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_race.clone(),
                nonce: StartNonce(FixedBytes([0x83; 32])),
            }),
        )
        .await;
        loop {
            match ws2.recv_server_frame().await.frame {
                ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == j_race => continue,
                ServerFrame::JobStartGrant(ref g) if g.job_id == j_race => break,
                other => panic!("unexpected frame on C2 while awaiting grant for j_race: {other:?}"),
            }
        }
        ws2.send_agent_frame(
            3,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_race.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now),
                finished_ms: now,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(matches!(ws2.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_race));

        drop(ws);
        drop(ws2);
        owned.stop().await;
    });
}

#[test]
fn mt_23_mt_99_9_pr_136_pr_156_4_q_56_multipage_quarantined_reconnect_preserves_phase_order_and_64_unreadable_dispatch()
{
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14e_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Multipage Reconnect Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site MR", 0x65).await;
        let agent_addr = world.server.running.agent;
        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;

        let scope = TenantScope::for_device(&world.state().0.db, &dev).await.expect("lookup").expect("tenant");
        let base_ms = world.now_ms();
        let author = admin.id.clone();

        // 1. Seed 220 quarantined jobs (exceeding RECONNECT_PAGE = 200), plus 1 early unresolved cancel before
        //    page 1, 1 late unresolved cancel in page 2, and 1 active `sent` script offer!
        let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("tenant"), Some(false));
        let large_body = "Write-Output '".to_owned() + &"a".repeat(8 * 1024) + "'";
        for n in 1..=220u32 {
            let mut b = [0u8; 16];
            b[0] = 0xAA;
            b[12..16].copy_from_slice(&n.to_be_bytes());
            tx.enqueue_job(&ownrmm_db::NewJob {
                id: Id::from_bytes(b),
                device: dev.clone(),
                tenant_script_version: None,
                global_script_version: None,
                author: author.clone(),
                interpreter: ownrmm_proto::job::Interpreter::Powershell,
                body: large_body.clone(),
                args: Vec::new(),
                env: std::collections::BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 4096,
                created_ms: base_ms - 10_000 + u64::from(n),
                expires_ms: base_ms + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("enqueue quarantined");
        }
        tx.commit().await.expect("commit 220");

        let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Exclusive).await.expect("tenant"), Some(false));
        assert_eq!(tx.quarantine_restored_jobs(base_ms - 5_000).await.expect("quarantine"), 220);
        tx.commit().await.expect("commit quarantine");

        let early_cancel_id = Id::from_bytes([0xB1; 16]);
        let late_cancel_id = Id::from_bytes([0xB2; 16]);
        let active_sent_id = Id::from_bytes([0xB3; 16]);
        let keys = world.state().0.sealing_keys.clone();
        let make_simple = |id: Id, created_ms: u64| ownrmm_db::NewJob {
            id,
            device: dev.clone(),
            tenant_script_version: None,
            global_script_version: None,
            author: author.clone(),
            interpreter: ownrmm_proto::job::Interpreter::Powershell,
            body: "Write-Output ok".to_owned(),
            args: Vec::new(),
            env: std::collections::BTreeMap::new(),
            stdin: None,
            secret_env: Vec::new(),
            secret_env_sealed: None,
            timeout_s: 60,
            output_cap_bytes: 4096,
            created_ms,
            expires_ms: base_ms + 3_600_000,
            request_id: None,
            request_fingerprint: None,
        };
        let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&make_simple(early_cancel_id.clone(), base_ms - 20_000)).await.expect("e1");
        tx.enqueue_job(&make_simple(late_cancel_id.clone(), base_ms - 1_000)).await.expect("e2");
        assert_eq!(tx.claim_queued_jobs(&dev, 2, base_ms - 500, &keys).await.expect("claim 2").claimed.len(), 2);
        tx.commit().await.expect("commit");
        for cid in [&early_cancel_id, &late_cancel_id] {
            let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("tenant"), Some(false));
            assert!(matches!(
                tx.cancel_job(cid, &author, base_ms - 400).await.expect("cancel"),
                ownrmm_db::CancelJobOutcome::CancelledBeforeGrant { cancel_owed: true, .. }
            ));
            tx.commit().await.expect("commit cancel");
        }
        let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("tenant"), Some(false));
        tx.enqueue_job(&make_simple(active_sent_id.clone(), base_ms - 200)).await.expect("e3");
        assert_eq!(tx.claim_queued_jobs(&dev, 1, base_ms - 100, &keys).await.expect("claim 3").claimed.len(), 1);
        tx.commit().await.expect("commit active");

        // Reconnect and assert strict PR-156.4 ordering across ALL pages:
        // Phase 1: BOTH owed cancels (page 1 early + page 2 late)
        // Phase 2: ALL 222 reminders (220 quarantined + 2 cancels)
        // Phase 3: 1 active `sent` FullOffer
        let journal = Id::from_bytes([0xf5; 16]);
        let mut ws = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal, &[START_GRANT_FEATURE]).await;
        let mut phase = 0u8;
        let mut cancels = Vec::new();
        let mut reminders = Vec::new();
        let mut offers = Vec::new();
        for _ in 0..(2 + 222 + 1) {
            let frame = tokio::time::timeout(Duration::from_secs(10), ws.recv_server_frame())
                .await
                .expect("reconnect frame in time")
                .frame;
            match frame {
                ServerFrame::JobCancel(r) => {
                    assert_eq!(phase, 0, "PR-156.4: cancel arrived after reminders/offers");
                    cancels.push(r.job_id);
                }
                ServerFrame::JobOffer(JobOffer::Reminder(r)) => {
                    assert!(phase <= 1, "PR-156.4: reminder arrived after full offer");
                    phase = 1;
                    reminders.push(r.job_id);
                }
                ServerFrame::JobOffer(JobOffer::Full(o)) => {
                    phase = 2;
                    offers.push(o.job_id);
                }
                other => panic!("unexpected frame during multipage reconnect: {other:?}"),
            }
        }
        assert_eq!(cancels, vec![early_cancel_id.clone(), late_cancel_id.clone()]);
        assert_eq!(reminders.len(), 222);
        assert_eq!(offers, vec![active_sent_id.clone()]);

        // 2. End-to-end F385 channel dispatch check: occupy 2 more slots (3 active total with active_sent_id),
        //    enqueue 64 unreadable-secret jobs + 1 readable job #65, wake device, and assert readable #65 is
        //    delivered on the live WebSocket without starvation!
        for _ in 1..=2u8 {
            let id = create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output slot", None, None).await;
            assert!(
                matches!(ws.recv_server_frame().await.frame, ServerFrame::JobOffer(JobOffer::Full(ref f)) if f.job_id == id)
            );
        }
        let foreign_keys = ownrmm_db::credentials::SealingKeys::parse(&format!("9:{}", "99".repeat(32)))
            .expect("foreign sealing keys");
        let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("tenant"), Some(false));
        let now_unreadable = world.now_ms();
        for n in 1..=64u32 {
            let mut b = [0u8; 16];
            b[0] = 0xCC;
            b[12..16].copy_from_slice(&n.to_be_bytes());
            let jid = Id::from_bytes(b);
            let sealed = ownrmm_db::seal_job_secret_env(
                &foreign_keys,
                &jid,
                [0x77; 24],
                &std::collections::BTreeMap::from([("SECRET_K".to_owned(), "v".to_owned())]),
            )
            .expect("seal");
            tx.enqueue_job(&ownrmm_db::NewJob {
                id: jid,
                device: dev.clone(),
                tenant_script_version: None,
                global_script_version: None,
                author: author.clone(),
                interpreter: ownrmm_proto::job::Interpreter::Powershell,
                body: "Write-Output bad".to_owned(),
                args: Vec::new(),
                env: std::collections::BTreeMap::new(),
                stdin: None,
                secret_env: vec!["SECRET_K".to_owned()],
                secret_env_sealed: Some(sealed),
                timeout_s: 60,
                output_cap_bytes: 4096,
                created_ms: now_unreadable + u64::from(n),
                expires_ms: now_unreadable + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("enqueue unreadable");
        }
        let readable_after_64 = Id::from_bytes([0xCD; 16]);
        tx.enqueue_job(&make_simple(readable_after_64.clone(), now_unreadable + 500)).await.expect("enqueue #65");
        tx.commit().await.expect("commit 64 unreadable + #65");

        let _ = world.state().0.channels.wake_device(&dev);
        let delivered = tokio::time::timeout(Duration::from_secs(10), ws.recv_server_frame())
            .await
            .expect("F385: readable job #65 behind 64 unreadable jobs must arrive without starvation")
            .frame;
        assert!(
            matches!(&delivered, ServerFrame::JobOffer(JobOffer::Full(o)) if o.job_id == readable_after_64),
            "expected readable job #65, got {delivered:?}"
        );

        drop(ws);
        owned.stop().await;
    });
}

/// `PR-75`, `PR-145`, `PR-155`, `MT-42` (`F538`): an uncertain `tx.commit()` error after `claim_jobs_for`
/// committed `sent` must request a `sent` replay on the active channel so the offer delivers immediately
/// without stranding, while a confirmed rollback re-claims and delivers once without pre-commit sends.
#[test]
fn pr_75_pr_145_pr_155_uncertain_claim_commit_replays_sent_offer_on_active_channel() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14e_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Uncertain Claim Commit Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site F538", 0x67).await;
        let agent_addr = world.server.running.agent;
        until("listener connected", || world.state().0.scheduler.listener_connects() >= 1).await;

        let journal = Id::from_bytes([0x68; 16]);
        let mut ws = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal, &[START_GRANT_FEATURE]).await;

        // 1. Uncertain commit: PG commits `sent`, `tx.commit()` returns Err(Unavailable).
        *world.state().0.dispatch_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::CommitThenError);
        let j_uncertain =
            create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output f538-commit", None, None).await;

        // Same active channel must receive `JobOffer::Full` promptly without reconnecting or waiting 30 s.
        let offer = tokio::time::timeout(Duration::from_secs(3), ws.recv_server_frame())
            .await
            .expect("F538: committed sent offer must replay on active channel without stranding")
            .frame;
        assert!(
            matches!(&offer, ServerFrame::JobOffer(JobOffer::Full(f)) if f.job_id == j_uncertain),
            "expected full offer for {j_uncertain}, got {offer:?}"
        );

        // Complete job 1 cleanly to verify single-grant proof (PR-75).
        let now = world.now_ms();
        ws.send_agent_frame(
            2,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: j_uncertain.clone(),
                nonce: StartNonce(FixedBytes([0x84; 32])),
            }),
        )
        .await;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobStartGrant(ref g) if g.job_id == j_uncertain)
        );
        ws.send_agent_frame(
            3,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: j_uncertain.clone(),
                state: AgentJobState::Finished,
                exit_code: Some(0),
                started_ms: Some(now),
                finished_ms: now,
                output_bytes: 0,
                output_kept_bytes: 0,
                output_sha256: Sha256Hex::of(b""),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
        assert!(
            matches!(ws.recv_server_frame().await.frame, ServerFrame::JobResultAck(ref r) if r.job_id == j_uncertain)
        );

        // 2. Confirmed rollback control: PG rolls back (job stays queued), `tx.commit()` returns Err(Unavailable).
        //    No offer is sent before commit; replay finds nothing sent, then re-claim delivers once cleanly.
        *world.state().0.dispatch_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::RollbackAndError);
        let j_rollback =
            create_ad_hoc_job(world, &cookie, &tenant, &dev, "Write-Output f538-rollback", None, None).await;
        let offer2 = tokio::time::timeout(Duration::from_secs(3), ws.recv_server_frame())
            .await
            .expect("rollback control must claim and deliver on replay wake")
            .frame;
        assert!(
            matches!(&offer2, ServerFrame::JobOffer(JobOffer::Full(f)) if f.job_id == j_rollback),
            "expected full offer for {j_rollback}, got {offer2:?}"
        );

        drop(ws);
        owned.stop().await;
    });
}

/// `F307` (`PR-146`, `PR-157`): startup expiry sweep must reclaim stale predecessor leases under the
/// active fence and must never declare startup expiry done while any due expired job remains unreconciled.
#[test]
fn pr_146_pr_157_startup_expiry_reclaims_predecessor_lease_and_never_declares_ready_while_due() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(p14e_bounds()).await else { return };
        let web_url = owned.database.web_url();
        let db = owned.database.connect(4).await;
        let admin = owned.operator("f307-admin", true).await;
        let cookie = owned.session(&admin).await;
        let tenant = owned.tenant(&cookie, "F307Clinic").await;
        let (dev, _key) = enroll_device(&owned, &cookie, &tenant, "HQ", 0xF3).await;

        let j_leased_expired = create_ad_hoc_job(
            &owned,
            &cookie,
            &tenant,
            &dev,
            "Write-Output f307-leased",
            Some("f307-top-secret"),
            None,
        )
        .await;
        let j_locked_expired =
            create_ad_hoc_job(&owned, &cookie, &tenant, &dev, "Write-Output f307-locked", None, None).await;

        // Stop the first server (keeping the test database alive) so we can move `j_leased_expired` into
        // the past and simulate an interrupted predecessor expiry sweep leaving a 5-minute lease.
        let World { database, server, db: world_db } = owned;
        assert!(server.stop().await);
        world_db.close().await;

        database.set_job_expires_ms(&tenant, &j_leased_expired, 1_700_000_000_000).await;
        let claimed = ownrmm_db::cross_tenant::due_job_expiry(&db, 10).await.expect("pre-claim");
        assert_eq!(claimed.len(), 1, "predecessor sweep claimed the expired job and left a 5-minute lease");
        assert_eq!(claimed[0].id, j_leased_expired);

        // Start a fresh server on the same database: its startup expiry sweep runs under the active fence
        // and MUST reclaim the stale predecessor lease and expire the job BEFORE marking startup expiry done.
        let server2 = TestServer::start_sized(p14e_bounds(), &web_url, 6, Vec::new(), Vec::new()).await;
        let state2 = &server2.running.state.0;
        assert!(state2.scheduler.is_startup_expiry_done(), "startup expiry sweep completed");

        let scope = TenantScope::for_device(&db, &dev).await.expect("scope").expect("found");
        {
            let mut tx = scope.begin_read(&db).await.expect("read");
            let rec = tx.job_record(&j_leased_expired).await.expect("rec").expect("exists");
            let _ = tx.rollback().await;
            assert_eq!(
                rec.state,
                DbJobState::Expired,
                "F307: startup expiry must reclaim predecessor lease and expire due job before declaring ready"
            );
            assert!(!rec.has_sealed_secret, "PR-144: expired job secret must be erased before startup ready");
        }
        assert!(server2.stop().await);

        // Part 2: expire `j_locked_expired`, pre-lease it, and hold a row lock on `app.jobs` (so
        // `x_due_job_expiry_startup` skips it via `SKIP LOCKED` and `run_periodic`'s `x_due_job_expiry`
        // returns 0 rows). Neither `run_startup_expiry` nor `run_periodic` may declare startup expiry done
        // until the row lock is released and `j_locked_expired` is actually reconciled.
        database.set_job_expires_ms(&tenant, &j_locked_expired, 1_700_000_000_000).await;
        let claimed2 = ownrmm_db::cross_tenant::due_job_expiry(&db, 10).await.expect("pre-claim2");
        assert_eq!(claimed2.len(), 1);
        let mut hold_tx = scope.begin(&db).await.expect("hold tx");
        assert_eq!(hold_tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("lock tenant"), Some(false));
        let _ = hold_tx.reconcile_due_job(&j_locked_expired, 1_700_000_000_001).await.expect("lock job row");
        // Keep `hold_tx` uncommitted (will roll back) so `j_locked_expired` stays locked & due!

        let bounds3 = Bounds {
            job_expiry_sweep_interval: Duration::from_millis(50),
            job_listen_reconnect_initial: Duration::from_millis(50),
            job_listen_reconnect_max: Duration::from_millis(100),
            health_timeout: Duration::from_millis(200),
            ..p14e_bounds()
        };
        let server3 = TestServer::start_sized(bounds3, &web_url, 6, Vec::new(), Vec::new()).await;
        // Let both startup retry and periodic expiry tick several times while `j_locked_expired` is locked.
        tokio::time::sleep(Duration::from_millis(250)).await;
        assert!(
            !server3.running.state.0.scheduler.is_startup_expiry_done(),
            "F307: neither startup nor periodic sweep may mark startup expiry done while a due job remains"
        );

        // Release the lock (rolling back so the job is still `queued` and due) -> startup expiry finishes!
        let _ = hold_tx.rollback().await;
        let ready_deadline = std::time::Instant::now() + Duration::from_secs(5);
        while !server3.running.state.0.scheduler.is_startup_expiry_done() {
            assert!(std::time::Instant::now() < ready_deadline, "startup expiry did not complete after lock release");
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
        {
            let mut tx = scope.begin_read(&db).await.expect("read2");
            let rec = tx.job_record(&j_locked_expired).await.expect("rec2").expect("exists");
            let _ = tx.rollback().await;
            assert_eq!(rec.state, DbJobState::Expired);
        }

        assert!(server3.stop().await);
        db.close().await;
        database.destroy().await;
    });
}
