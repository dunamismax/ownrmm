//! Real-socket integration tests for `P1.4f` (*Bound and stream output*):
//! `MT-7`, `MT-23`, `MT-37`, `MT-66`, `MT-88`, `MT-95`, `MT-97`, `MT-112`;
//! `PR-77`, `PR-85` to `PR-91`, `PR-126`, `PR-129`, `PR-139`, `PR-153` to `PR-156`;
//! `TM-27`, `TM-35`, `TM-57`, `Q-11`, `Q-45`.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::maintenance::{purge_expired_job_output, verify_audit_chains};
use ownrmm_db::platform::{PlatformTx, session_by_token};
use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_proto::api::{
    CancelJobResponse, CreatedJobs, CreatedScript, JobInfo, JobOutputPage, JobOutputStreamFrame, JobState,
    OPERATOR_STREAM_SUBPROTOCOL, ScriptVersionInfo,
};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, b64_decode, hex_encode, sha256};
use ownrmm_proto::job::{
    AckReason, AgentJobState, JobAck, JobOffer, JobOutput, JobResult, JobStatus, START_GRANT_FEATURE, StartNonce,
    StartRequest, Stream,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::channel::{ClientWsEvent, Flood, TestWsClient, enroll_device, sample_hello};
use super::world::{Account, World, actions};
use super::*;
use crate::entropy::new_id;
use crate::stream::{StreamHook, StreamHookPoint, stream_close};

fn p14f_bounds() -> Bounds {
    Bounds {
        operator_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        agent_requests: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_upgrades: crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 },
        channel_heartbeat_interval_s: 30,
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

pub(super) async fn step_up(world: &World, account: &Account, cookie: &str) {
    let code = world.next_code(account);
    let reply =
        world.call("POST", "/api/v1/session/step-up", Some(cookie), Some(&sjson!({ "totp": code }).to_string())).await;
    assert_eq!(reply.status, 200, "step-up: {}", reply.text());
}

async fn create_ad_hoc_job_capped(
    world: &World,
    cookie: &str,
    tenant: &Id,
    device: &Id,
    body: &str,
    output_cap_bytes: u32,
) -> Id {
    let req_id = new_id().expect("req id");
    let payload = sjson!({
        "request_id": req_id.as_str(),
        "device_ids": [device.as_str()],
        "interpreter": "powershell",
        "body": body,
        "args": [],
        "env": {},
        "stdin": null,
        "secret_env": [],
        "timeout_s": 60,
        "output_cap_bytes": output_cap_bytes,
        "expires_in_s": null,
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
    addr: SocketAddr,
    device: &Id,
    key: &SigningKey,
    now_ms: u64,
    journal_id: Id,
) -> TestWsClient {
    let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device, key, now_ms).await;
    let mut hello = sample_hello(&[START_GRANT_FEATURE]);
    hello.journal_id = journal_id;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    ws
}

fn decode_piece(data_b64: &str) -> Vec<u8> {
    b64_decode(data_b64, 65_536).expect("b64")
}

/// Drives an already-connected agent from `job.offer` -> `job.ack` -> `job.start_request` ->
/// `job.start_grant` -> `job.status(Running)`, and waits until the server commits `JobState::Running`
/// (since `job.status` has no ack frame), returning the next agent sequence number.
#[allow(clippy::too_many_arguments)]
async fn start_job_on_agent(
    server: &TestServer,
    cookie: &str,
    tenant: &Id,
    agent: &mut TestWsClient,
    job_id: &Id,
    now_ms: u64,
    mut seq: u64,
) -> u64 {
    let offer = agent.recv_server_frame().await;
    let offer_seq = offer.seq;
    match offer.frame {
        ServerFrame::JobOffer(o) => match o {
            JobOffer::Full(f) => assert_eq!(f.job_id, *job_id),
            other => assert_eq!(other.job_id(), job_id),
        },
        other => panic!("expected JobOffer for {job_id}, got {other:?}"),
    }
    agent.send_agent_frame(seq, Some(offer_seq), AgentFrame::JobAck(JobAck::Accepted { job_id: job_id.clone() })).await;
    seq += 1;

    let nonce = StartNonce(FixedBytes([u8::try_from(seq % 251).expect("u8"); 32]));
    agent
        .send_agent_frame(seq, None, AgentFrame::JobStartRequest(StartRequest { job_id: job_id.clone(), nonce }))
        .await;
    seq += 1;

    let grant = agent.recv_server_frame().await;
    assert!(matches!(grant.frame, ServerFrame::JobStartGrant(g) if g.job_id == *job_id && g.nonce == nonce));

    agent
        .send_agent_frame(
            seq,
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: job_id.clone(),
                state: AgentJobState::Running,
                started_ms: now_ms,
            }),
        )
        .await;
    seq += 1;

    until_async("job reaches Running after job.status", || async {
        let reply = server
            .via_proxy(
                Listener::Operator,
                World::build("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_id}"), Some(cookie), None),
            )
            .await;
        assert_eq!(reply.status, 200, "get job while waiting for Running: {}", reply.text());
        let info: JobInfo = serde_json::from_slice(&reply.body).expect("JobInfo");
        info.summary.state == JobState::Running
    })
    .await;

    seq
}

async fn recv_stream_frame(ws: &mut TestWsClient) -> JobOutputStreamFrame {
    let raw = ws.expect_text().await;
    serde_json::from_slice(&raw).expect("JobOutputStreamFrame")
}

async fn send_chunk_and_wait_ack(
    agent: &mut TestWsClient,
    seq: &mut u64,
    job_id: &Id,
    offset: u64,
    stream: Stream,
    data: &[u8],
) -> u64 {
    let my_seq = *seq;
    *seq += 1;
    agent
        .send_agent_frame(
            my_seq,
            None,
            AgentFrame::JobOutput(JobOutput { job_id: job_id.clone(), offset, stream, data: Bytes(data.to_vec()) }),
        )
        .await;
    let ack = agent.recv_server_frame().await;
    match ack.frame {
        ServerFrame::JobOutputAck(a) => {
            assert_eq!(a.job_id, *job_id);
            a.received
        }
        other => panic!("expected JobOutputAck, got {other:?}"),
    }
}

#[allow(clippy::too_many_arguments)]
async fn send_result_and_wait_ack(
    agent: &mut TestWsClient,
    seq: &mut u64,
    job_id: &Id,
    started_ms: u64,
    finished_ms: u64,
    exit_code: Option<i64>,
    state: AgentJobState,
    output_bytes: u64,
    output_kept_bytes: u64,
    output_sha256: [u8; 32],
) {
    let my_seq = *seq;
    *seq += 1;
    agent
        .send_agent_frame(
            my_seq,
            None,
            AgentFrame::JobResult(JobResult {
                job_id: job_id.clone(),
                state,
                exit_code,
                started_ms: Some(started_ms),
                finished_ms,
                output_bytes,
                output_kept_bytes,
                output_sha256: Sha256Hex(output_sha256),
                check: None,
                updates: None,
                restart: None,
            }),
        )
        .await;
    let ack = agent.recv_server_frame().await;
    match ack.frame {
        ServerFrame::JobResultAck(a) => assert_eq!(a.job_id, *job_id),
        other => panic!("expected JobResultAck, got {other:?}"),
    }
}

/// Complete a real exchange with one identifiable output chunk, independent of any cleanup pass.
pub(super) async fn finish_with_output(world: &World, cookie: &str, seed: u8, marker: &str) -> (Id, Id) {
    let tenant = world.tenant(cookie, &format!("Retention {seed}")).await;
    let (device, key) = enroll_device(world, cookie, &tenant, "HQ", seed).await;
    let now = world.now_ms();
    let mut agent = connect_and_hello(world.server.running.agent, &device, &key, now, new_id().expect("journal")).await;
    let job = create_ad_hoc_job_capped(world, cookie, &tenant, &device, "echo test", 16_384).await;
    let mut seq = start_job_on_agent(&world.server, cookie, &tenant, &mut agent, &job, now, 2).await;
    let bytes = marker.as_bytes();
    let len = u64::try_from(bytes.len()).expect("marker size");
    assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job, 0, Stream::Stdout, bytes).await, len);
    send_result_and_wait_ack(
        &mut agent,
        &mut seq,
        &job,
        now,
        world.now_ms(),
        Some(0),
        AgentJobState::Finished,
        len,
        len,
        sha256(bytes),
    )
    .await;
    (tenant, job)
}

#[test]
fn mt_111_output_retention_http_and_stream_omit_expired_bytes_before_cleanup() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(p14f_bounds()).await else { return };
        let now = u64::try_from(world.database.clock_ms().await).expect("database time");
        world.wall().set_ms(now - 3 * 86_400_000);
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(&world, &admin, &cookie).await;
        let marker = "retention-read";
        let (tenant, job) = finish_with_output(&world, &cookie, 0x71, marker).await;
        let path = format!("/api/v1/tenants/{tenant}/jobs/{job}/output");
        let read = || world.call("GET", &path, Some(&cookie), None);
        let before = read().await;
        assert_eq!(before.status, 200);
        let page: JobOutputPage = serde_json::from_slice(&before.body).expect("retained page");
        assert_eq!(page.items.len(), 1);
        assert!(decode_piece(&page.items[0].data_b64) == marker.as_bytes());

        // A locked chunk cannot be purged. Neither reader can rely on cleanup having run.
        let hold = world.database.hold_rows("SELECT id FROM app.job_output FOR UPDATE").await;
        world.database.set_output_retention_days(&tenant, 1).await;
        let expired = read().await;
        assert_eq!(expired.status, 200);
        let page: JobOutputPage = serde_json::from_slice(&expired.body).expect("expired page");
        let mut ws = TestWsClient::connect_operator(
            world.server.running.operator,
            CLIENT,
            &stream_path(&tenant, &job, ""),
            &cookie,
        )
        .await;
        let first = recv_stream_frame(&mut ws).await;
        assert!(world.database.jobs_and_output_contain_substring(marker).await);
        hold.give_back().await;
        assert_eq!((page.items.len(), matches!(first, JobOutputStreamFrame::Piece(_))), (0, false));
        assert_eq!(page.next_offset, None);
        let JobOutputStreamFrame::End(end) = first else { panic!("expected final metadata") };
        assert_eq!(end.job_id, job);
        assert_eq!(end.state, JobState::Finished);
        assert_eq!(end.output_kept_bytes, marker.len() as u64);
        assert_eq!(end.output_sha256, Some(hex_encode(&sha256(marker.as_bytes()))));
        assert!(!end.output_mismatch);
        ws.expect_close(stream_close::NORMAL).await;
        world.stop().await;
    });
}

#[test]
fn mt_111_mt_112_expired_prefix_keeps_offsets_on_http_replay_and_lagged_catchup() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { job_output_page: 1, operator_stream_queue: 1, ..p14f_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(&world, &admin, &cookie).await;
        let tenant = world.tenant(&cookie, "Mixed").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x72).await;
        let now = world.now_ms();
        let mut agent =
            connect_and_hello(world.server.running.agent, &device, &key, now, new_id().expect("journal")).await;
        let job = create_ad_hoc_job_capped(&world, &cookie, &tenant, &device, "echo test", 1024).await;
        let mut seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job, now, 2).await;

        // Pause a subscriber at offset zero. Its one-piece queue will overflow during the two fresh writes.
        let hook = StreamHook {
            point: StreamHookPoint::AfterCaughtUp,
            entered: Arc::new(Notify::new()),
            proceed: Arc::new(Notify::new()),
        };
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook.clone());
        let path = stream_path(&tenant, &job, "");
        let addr = world.server.running.operator;
        let mut lagged = TestWsClient::connect_operator(addr, CLIENT, &path, &cookie).await;
        tokio::time::timeout(Duration::from_secs(10), hook.entered.notified()).await.expect("caught up");
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        assert!(matches!(recv_stream_frame(&mut lagged).await, JobOutputStreamFrame::CaughtUp { next_offset: 0, .. }));

        // Use the DB entry point for a historical receipt without advancing the session clock.
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Shared).await.expect("lock");
        let prefix =
            JobOutput { job_id: job.clone(), offset: 0, stream: Stream::Stdout, data: Bytes(b"expired".to_vec()) };
        let aged = u64::try_from(world.database.clock_ms().await).expect("database time") - 3 * 86_400_000;
        let stored = tx.append_job_output(&device, &new_id().expect("chunk"), &prefix, aged).await.expect("append");
        assert!(matches!(stored, ownrmm_db::JobOutputOutcome::Stored { received: 7, .. }));
        tx.commit().await.expect("commit");
        let hold = world.database.hold_rows("SELECT id FROM app.job_output FOR UPDATE").await;
        world.database.set_output_retention_days(&tenant, 1).await;
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job, 7, Stream::Stderr, b"fresh").await, 12);
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job, 12, Stream::Stdout, b"tail").await, 16);
        let hash = sha256(b"expiredfreshtail");
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job,
            now,
            world.now_ms(),
            Some(0),
            AgentJobState::Finished,
            16,
            16,
            hash,
        )
        .await;

        let mut expected = Vec::new();
        for (from, offset, data, next) in [(0, 7, &b"fresh"[..], 12), (12, 12, &b"tail"[..], 16)] {
            let url = format!("/api/v1/tenants/{tenant}/jobs/{job}/output?from_offset={from}");
            let reply = world.call("GET", &url, Some(&cookie), None).await;
            assert_eq!(reply.status, 200);
            let mut page: JobOutputPage = serde_json::from_slice(&reply.body).expect("page");
            assert_eq!(page.next_offset, Some(next));
            assert_eq!(page.items.len(), 1);
            let piece = page.items.pop().expect("one piece");
            assert_eq!(piece.offset_bytes, offset);
            assert!(decode_piece(&piece.data_b64) == data);
            expected.push(piece);
        }
        hook.proceed.notify_one();
        assert!(matches!(recv_stream_frame(&mut lagged).await, JobOutputStreamFrame::Lagged { next_offset: 0 }));
        let replay = TestWsClient::connect_operator(addr, CLIENT, &path, &cookie).await;
        for mut ws in [lagged, replay] {
            for piece in &expected {
                let JobOutputStreamFrame::Piece(got) = recv_stream_frame(&mut ws).await else {
                    panic!("expected piece")
                };
                assert_eq!(&got, piece);
            }
            let JobOutputStreamFrame::End(end) = recv_stream_frame(&mut ws).await else { panic!("expected end") };
            assert_eq!(end.state, JobState::Finished);
            assert_eq!(end.output_kept_bytes, 16);
            assert_eq!(end.output_sha256, Some(hex_encode(&hash)));
            assert!(!end.output_mismatch);
            ws.expect_close(stream_close::NORMAL).await;
        }
        assert!(world.database.jobs_and_output_contain_substring("expired").await);
        hold.give_back().await;
        drop(agent);
        world.stop().await;
    });
}

#[test]
fn mt_111_pr_129_late_result_hashes_the_bytes_still_in_storage() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { metric_rollup_interval: Duration::from_millis(100), ..p14f_bounds() };
        let Some(world) = World::start(bounds).await else { return };
        let now = u64::try_from(world.database.clock_ms().await).expect("database time");
        world.wall().set_ms(now - 3 * 86_400_000);
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(&world, &admin, &cookie).await;
        let tenant = world.tenant(&cookie, "Late results").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x42).await;
        let now = world.now_ms();
        let mut agent =
            connect_and_hello(world.server.running.agent, &device, &key, now, new_id().expect("journal")).await;
        let mut seq = 2;
        for (marker, purged) in [("still-locked", false), ("since-purged", true)] {
            world.database.set_output_retention_days(&tenant, 5).await;
            let job = create_ad_hoc_job_capped(&world, &cookie, &tenant, &device, "echo late", 1024).await;
            seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job, now, seq).await;
            let bytes = marker.as_bytes();
            let len = u64::try_from(bytes.len()).expect("marker size");
            assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job, 0, Stream::Stdout, bytes).await, len);
            assert!(world.database.jobs_and_output_contain_substring(marker).await);
            let hold = world.database.hold_rows("SELECT id FROM app.job_output FOR UPDATE").await;
            world.database.set_output_retention_days(&tenant, 1).await;
            if purged {
                hold.give_back().await;
                until_async("expired output removed", || async {
                    !world.database.jobs_and_output_contain_substring(marker).await
                })
                .await;
            }
            send_result_and_wait_ack(
                &mut agent,
                &mut seq,
                &job,
                now,
                now,
                Some(0),
                AgentJobState::Finished,
                len,
                len,
                sha256(bytes),
            )
            .await;
            let info = get_job(&world, &cookie, &tenant, &job).await;
            assert_eq!(info.output_bytes, Some(len));
            assert_eq!(info.summary.output_kept_bytes, len);
            assert_eq!(info.summary.output_mismatch, purged);
            assert_eq!(info.agent_output_sha256, Some(hex_encode(&sha256(bytes))));
            let stored = if purged { &[][..] } else { bytes };
            assert_eq!(info.summary.output_sha256, Some(hex_encode(&sha256(stored))));
        }
        drop(agent);
        world.stop().await;
    });
}

fn cookie_token_sha256(cookie: &str) -> [u8; 32] {
    let (_, val) = cookie.split_once('=').expect("cookie name=value");
    let raw = b64_decode(val, 128).expect("cookie b64");
    sha256(&raw)
}

fn stream_path(tenant: &Id, job_id: &Id, query: &str) -> String {
    if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output/stream")
    } else {
        format!("/api/v1/tenants/{tenant}/jobs/{job_id}/output/stream?{query}")
    }
}

const WS_HEADERS: [(&str, &str); 5] = [
    ("connection", "Upgrade"),
    ("upgrade", "websocket"),
    ("sec-websocket-version", "13"),
    ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
    ("sec-websocket-protocol", OPERATOR_STREAM_SUBPROTOCOL),
];

/// Suite 1: live streaming, slow subscriber drop-to-catchup (`Lagged` + PostgreSQL catch-up without gaps
/// or duplicates), Leg 1 / Leg 2 flow-control decoupling, and stalled-browser write-timeout eviction.
#[test]
fn p14f_live_streaming_slow_subscriber_drop_to_catchup_and_leg1_isolation() {
    ownrmm_db::testing::run(async {
        let bounds =
            Bounds { operator_stream_queue: 4, operator_stream_write_timeout: Duration::from_secs(5), ..p14f_bounds() };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Stream Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site S1", 0x31).await;
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), Id::from_bytes([0x11; 16])).await;
        let job_id = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "Write-Output stream", 65_536).await;
        let mut seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job_id, world.now_ms(), 2).await;

        let path = stream_path(&tenant, &job_id, "");
        let op_addr = world.server.running.operator;
        let mut fast_ws = TestWsClient::connect_operator(op_addr, CLIENT, &path, &cookie).await;
        assert!(matches!(
            recv_stream_frame(&mut fast_ws).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));

        // Pause `slow_ws` right after `CaughtUp` so the 4-piece queue deterministically overflows while
        // the agent blasts 20 chunks + `job.result` (proving Leg 1 isolation AND real-socket `Lagged`).
        let slow_hook = StreamHook {
            point: StreamHookPoint::AfterCaughtUp,
            entered: Arc::new(Notify::new()),
            proceed: Arc::new(Notify::new()),
        };
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(slow_hook.clone());
        let mut slow_ws = TestWsClient::connect_operator(op_addr, CLIENT, &path, &cookie).await;
        slow_hook.entered.notified().await;
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        assert!(matches!(
            recv_stream_frame(&mut slow_ws).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));

        // Also open a third viewer that drops abruptly mid-stream without affecting agent or other viewers.
        let mut dropped_ws = TestWsClient::connect_operator(op_addr, CLIENT, &path, &cookie).await;
        assert!(matches!(
            recv_stream_frame(&mut dropped_ws).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));
        assert_eq!(world.state().0.output_hub.active_count(), 3);

        // Leave `slow_ws` paused while the agent blasts 20 chunks and receives every `job.output_ack`
        // immediately (Leg 1 is fully decoupled from Leg 2).
        let mut all_bytes = Vec::new();
        let mut offset = 0_u64;
        for i in 0..20_u32 {
            if i == 5 {
                dropped_ws.send_close(1000, "").await;
                drop(dropped_ws);
                break;
            }
            let chunk = format!("line-{i:02}: the quick brown fox jumps over the lazy dog\n");
            let stream = if i % 2 == 0 { Stream::Stdout } else { Stream::Stderr };
            let received =
                send_chunk_and_wait_ack(&mut agent, &mut seq, &job_id, offset, stream, chunk.as_bytes()).await;
            all_bytes.extend_from_slice(chunk.as_bytes());
            offset += chunk.len() as u64;
            assert_eq!(received, offset);

            // Fast viewer drains live without lagging.
            match recv_stream_frame(&mut fast_ws).await {
                JobOutputStreamFrame::Piece(p) => {
                    assert_eq!(p.offset_bytes, offset - chunk.len() as u64);
                    assert_eq!(p.stream, stream);
                    assert_eq!(decode_piece(&p.data_b64), chunk.as_bytes());
                }
                other => panic!("fast_ws expected live Piece #{i}, got {other:?}"),
            }
        }
        for i in 5..20_u32 {
            let chunk = format!("line-{i:02}: the quick brown fox jumps over the lazy dog\n");
            let stream = if i % 2 == 0 { Stream::Stdout } else { Stream::Stderr };
            let received =
                send_chunk_and_wait_ack(&mut agent, &mut seq, &job_id, offset, stream, chunk.as_bytes()).await;
            all_bytes.extend_from_slice(chunk.as_bytes());
            offset += chunk.len() as u64;
            assert_eq!(received, offset);

            match recv_stream_frame(&mut fast_ws).await {
                JobOutputStreamFrame::Piece(p) => {
                    assert_eq!(p.offset_bytes, offset - chunk.len() as u64);
                    assert_eq!(p.stream, stream);
                    assert_eq!(decode_piece(&p.data_b64), chunk.as_bytes());
                }
                other => panic!("fast_ws expected live Piece #{i}, got {other:?}"),
            }
        }

        let expected_sha = sha256(&all_bytes);
        let expected_hex = hex_encode(&expected_sha);
        // Agent sends `job.result` and gets `job.result_ack` immediately while `slow_ws` is still paused!
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_id,
            world.now_ms(),
            world.now_ms() + 50,
            Some(0),
            AgentJobState::Finished,
            all_bytes.len() as u64,
            all_bytes.len() as u64,
            expected_sha,
        )
        .await;

        // Fast viewer receives `End` + Close 1000.
        match recv_stream_frame(&mut fast_ws).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.job_id, job_id);
                assert_eq!(end.state, JobState::Finished);
                assert_eq!(end.exit_code, Some(0));
                assert_eq!(end.output_bytes, Some(all_bytes.len() as u64));
                assert_eq!(end.output_kept_bytes, all_bytes.len() as u64);
                assert_eq!(end.output_sha256.as_deref(), Some(expected_hex.as_str()));
                assert!(!end.output_mismatch);
            }
            other => panic!("fast_ws expected End, got {other:?}"),
        }
        fast_ws.expect_close(stream_close::NORMAL).await;

        // Now resume `slow_ws`: must emit `Lagged { next_offset: 0 }`, catch up all 20 chunks from
        // PostgreSQL without gaps or duplicates, emit `End`, and close `1000`!
        slow_hook.proceed.notify_one();
        let mut slow_bytes = Vec::new();
        let mut expected_next = 0_u64;
        let mut saw_end = false;
        let mut saw_lagged = false;
        loop {
            match slow_ws.recv().await {
                ClientWsEvent::Text(raw) => {
                    let frame: JobOutputStreamFrame = serde_json::from_slice(&raw).expect("frame");
                    match frame {
                        JobOutputStreamFrame::Piece(p) => {
                            assert_eq!(p.offset_bytes, expected_next, "slow_ws gap or duplicate");
                            let decoded = decode_piece(&p.data_b64);
                            expected_next += decoded.len() as u64;
                            slow_bytes.extend_from_slice(&decoded);
                        }
                        JobOutputStreamFrame::Lagged { next_offset } => {
                            assert_eq!(next_offset, expected_next);
                            saw_lagged = true;
                        }
                        JobOutputStreamFrame::End(end) => {
                            assert_eq!(end.state, JobState::Finished);
                            assert_eq!(end.output_sha256.as_deref(), Some(expected_hex.as_str()));
                            assert!(!end.output_mismatch);
                            saw_end = true;
                        }
                        JobOutputStreamFrame::CaughtUp { .. } => panic!("unexpected second CaughtUp"),
                    }
                }
                ClientWsEvent::Closed { code, .. } => {
                    assert_eq!(code, Some(stream_close::NORMAL));
                    break;
                }
                other => panic!("unexpected slow_ws event: {other:?}"),
            }
        }
        assert!(saw_lagged, "slow_ws must receive Lagged when queue overflows");
        assert!(saw_end, "slow_ws must receive End");
        assert_eq!(slow_bytes, all_bytes, "slow_ws must reconstruct exact output without gaps or duplicates");

        until("active_count returns to 0", || world.state().0.output_hub.active_count() == 0).await;
        drop(agent);

        assert!(
            verify_audit_chains(&world.database.migration_url())
                .await
                .expect("audit chains intact")
                .iter()
                .all(|r| r.problem.is_none())
        );
        owned.stop().await;
    });
}

/// Suite 2: holes, duplicates, output cap (`Q-11` / `PR-87` including lower-offset over-cap),
/// empty output & `output_cap_bytes = 0`, final hash match/mismatch (`PR-129`), and late authentic
/// result correction eligibility (`PR-77`, `PR-129`, `PR-139`, `PR-156`).
#[test]
fn p14f_holes_duplicates_cap_empty_output_final_hash_and_late_correction_eligibility() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            job_expiry_sweep_interval: Duration::from_millis(120),
            channel_errors_per_minute: 100,
            ..p14f_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Bounds Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site B1", 0x41).await;
        let agent_addr = world.server.running.agent;
        let op_addr = world.server.running.operator;

        let journal_id = Id::from_bytes([0x22; 16]);
        let mut agent = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), journal_id.clone()).await;
        let mut seq = 2_u64;

        // --- Job 1: holes, duplicates, exact cap=10, lower-offset over-cap (PR-87), matching final hash ---
        let job1 = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo cap10", 10).await;
        seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job1, world.now_ms(), seq).await;

        let mut ws1 = TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant, &job1, ""), &cookie).await;
        assert!(matches!(
            recv_stream_frame(&mut ws1).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));

        // Hole: offset 4 when received == 0 -> ErrorFrame(invalid), nothing on operator stream.
        let hole_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                hole_seq,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job1.clone(),
                    offset: 4,
                    stream: Stream::Stdout,
                    data: Bytes(b"hole".to_vec()),
                }),
            )
            .await;
        let err = agent.recv_server_frame().await;
        assert_eq!(err.re, Some(hole_seq));
        assert!(matches!(err.frame, ServerFrame::Error(e) if e.code == "invalid"));

        // Valid chunk 1: offset 0, "hello" (5 bytes).
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job1, 0, Stream::Stdout, b"hello").await, 5);
        match recv_stream_frame(&mut ws1).await {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 0);
                assert_eq!(decode_piece(&p.data_b64), b"hello");
            }
            other => panic!("expected Piece 'hello', got {other:?}"),
        }

        // Exact duplicate (offset 0, "hello") and overlapping duplicate (offset 2, "llo") within cap ->
        // both get JobOutputAck { received: 5 } and emit ZERO duplicate frames on operator stream.
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job1, 0, Stream::Stdout, b"hello").await, 5);
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job1, 2, Stream::Stdout, b"llo").await, 5);

        // Over-cap at frontier: offset 5 + 6 = 11 > 10 -> ErrorFrame(invalid).
        let over_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                over_seq,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job1.clone(),
                    offset: 5,
                    stream: Stream::Stdout,
                    data: Bytes(b"123456".to_vec()),
                }),
            )
            .await;
        let err = agent.recv_server_frame().await;
        assert_eq!(err.re, Some(over_seq));
        assert!(matches!(err.frame, ServerFrame::Error(e) if e.code == "invalid"));

        // Lower-offset over-cap (PR-87 fix): offset 3 + 8 = 11 > 10 -> MUST be ErrorFrame(invalid), NOT Duplicate ack!
        let low_over_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                low_over_seq,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job1.clone(),
                    offset: 3,
                    stream: Stream::Stdout,
                    data: Bytes(b"12345678".to_vec()),
                }),
            )
            .await;
        let err = agent.recv_server_frame().await;
        assert_eq!(err.re, Some(low_over_seq));
        assert!(matches!(err.frame, ServerFrame::Error(e) if e.code == "invalid"));

        // Exact cap fill: offset 5, "world" -> received == 10.
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job1, 5, Stream::Stderr, b"world").await, 10);
        // Next frame on ws1 MUST be "world" at offset 5 (proving zero duplicates were emitted earlier).
        match recv_stream_frame(&mut ws1).await {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 5);
                assert_eq!(p.stream, Stream::Stderr);
                assert_eq!(decode_piece(&p.data_b64), b"world");
            }
            other => panic!("expected Piece 'world', got {other:?}"),
        }

        // Beyond exact cap (offset 10, "x") -> ErrorFrame(invalid).
        let past_cap_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                past_cap_seq,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job1.clone(),
                    offset: 10,
                    stream: Stream::Stdout,
                    data: Bytes(b"x".to_vec()),
                }),
            )
            .await;
        assert!(matches!(agent.recv_server_frame().await.frame, ServerFrame::Error(e) if e.code == "invalid"));

        // Complete job1 with matching server SHA-256 of "helloworld" (output_bytes = 25 > cap 10).
        let sha_hw = sha256(b"helloworld");
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job1,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            25,
            10,
            sha_hw,
        )
        .await;
        match recv_stream_frame(&mut ws1).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.state, JobState::Finished);
                assert_eq!(end.output_bytes, Some(25));
                assert_eq!(end.output_kept_bytes, 10);
                assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&sha_hw).as_str()));
                assert!(!end.output_mismatch);
            }
            other => panic!("expected End for job1, got {other:?}"),
        }
        ws1.expect_close(stream_close::NORMAL).await;

        // Repeat job.result on already-finished job1 (ineligible for correction): idempotent ack,
        // state & exit_code stay unchanged (no `job.result_corrected`).
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job1,
            world.now_ms(),
            world.now_ms() + 20,
            Some(42),
            AgentJobState::TimedOut,
            25,
            10,
            sha_hw,
        )
        .await;
        let info1 = get_job(world, &cookie, &tenant, &job1).await;
        assert_eq!(info1.summary.state, JobState::Finished);
        assert_eq!(info1.summary.exit_code, Some(0));

        // --- Job 2: Final hash mismatch (PR-129) ---
        let job2 = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo mismatch", 1024).await;
        seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job2, world.now_ms(), seq).await;
        let mut ws2 = TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant, &job2, ""), &cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws2).await, JobOutputStreamFrame::CaughtUp { .. }));

        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job2, 0, Stream::Stdout, b"abc").await, 3);
        let _ = recv_stream_frame(&mut ws2).await;
        let wrong_sha = [0xff; 32];
        let true_sha = sha256(b"abc");
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job2,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            3,
            3,
            wrong_sha,
        )
        .await;
        match recv_stream_frame(&mut ws2).await {
            JobOutputStreamFrame::End(end) => {
                assert!(end.output_mismatch, "PR-129 must flag output_mismatch");
                assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&true_sha).as_str()));
            }
            other => panic!("expected End for job2, got {other:?}"),
        }
        ws2.expect_close(stream_close::NORMAL).await;
        let info2 = get_job(world, &cookie, &tenant, &job2).await;
        assert!(info2.summary.output_mismatch);
        assert_eq!(info2.summary.output_sha256.as_deref(), Some(hex_encode(&true_sha).as_str()));
        assert_eq!(info2.agent_output_sha256.as_deref(), Some(hex_encode(&wrong_sha).as_str()));

        // --- Job 3: Empty output with output_cap_bytes = 0 ---
        let job3 = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "exit 0", 0).await;
        seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job3, world.now_ms(), seq).await;
        let mut ws3 = TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant, &job3, ""), &cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws3).await, JobOutputStreamFrame::CaughtUp { .. }));

        // Sending any non-empty chunk when cap == 0 -> ErrorFrame(invalid).
        let cap0_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                cap0_seq,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job3.clone(),
                    offset: 0,
                    stream: Stream::Stdout,
                    data: Bytes(b"a".to_vec()),
                }),
            )
            .await;
        assert!(matches!(agent.recv_server_frame().await.frame, ServerFrame::Error(e) if e.code == "invalid"));

        let empty_sha = sha256(b"");
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job3,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        match recv_stream_frame(&mut ws3).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.output_bytes, Some(0));
                assert_eq!(end.output_kept_bytes, 0);
                assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&empty_sha).as_str()));
                assert!(!end.output_mismatch);
            }
            other => panic!("expected End with empty output, got {other:?}"),
        }
        ws3.expect_close(stream_close::NORMAL).await;

        // --- Late authentic result correction: ELIGIBLE vs INELIGIBLE ---
        // (a) Eligible: `cancelled` after offer/ack (still no result yet).
        let job_cancel_elig = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo c-elig", 1024).await;
        let offer = agent.recv_server_frame().await;
        let o_seq = offer.seq;
        let ack_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                ack_seq,
                Some(o_seq),
                AgentFrame::JobAck(JobAck::Accepted { job_id: job_cancel_elig.clone() }),
            )
            .await;
        until_async("job_cancel_elig acknowledged", || async {
            get_job(world, &cookie, &tenant, &job_cancel_elig).await.summary.state == JobState::Acknowledged
        })
        .await;
        let cancel_res = cancel_job_api(world, &cookie, &tenant, &job_cancel_elig).await;
        assert_eq!(cancel_res.job.summary.state, JobState::Cancelled);
        // Drain server's `job.cancel` frame and its paired unresolved-cancel `Reminder` (PR-136, PR-156).
        let cancel_frame = agent.recv_server_frame().await;
        assert!(matches!(cancel_frame.frame, ServerFrame::JobCancel(_)));
        let cancel_reminder = agent.recv_server_frame().await;
        assert!(matches!(cancel_reminder.frame, ServerFrame::JobOffer(JobOffer::Reminder(_))));

        // Now late authentic result arrives -> MUST correct `cancelled` -> `succeeded` and audit `job.result_corrected`!
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_cancel_elig,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        let info_ce = get_job(world, &cookie, &tenant, &job_cancel_elig).await;
        assert_eq!(info_ce.summary.state, JobState::Finished);

        // (b) Eligible: `expired` after offer/ack.
        let job_exp_elig = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo exp-elig", 1024).await;
        let offer = agent.recv_server_frame().await;
        let ack_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                ack_seq,
                Some(offer.seq),
                AgentFrame::JobAck(JobAck::Accepted { job_id: job_exp_elig.clone() }),
            )
            .await;
        until_async("job_exp_elig acknowledged", || async {
            get_job(world, &cookie, &tenant, &job_exp_elig).await.summary.state == JobState::Acknowledged
        })
        .await;
        world.database.set_job_expires_ms(&tenant, &job_exp_elig, world.now_ms().saturating_sub(400_000)).await;
        until_async("job_exp_elig expired by sweep", || async {
            get_job(world, &cookie, &tenant, &job_exp_elig).await.summary.state == JobState::Expired
        })
        .await;
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_exp_elig,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        assert_eq!(get_job(world, &cookie, &tenant, &job_exp_elig).await.summary.state, JobState::Finished);

        // (c) Eligible: `lost` after device reconnects with changed `journal_id`.
        let job_lost_elig = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo lost-elig", 1024).await;
        let offer = agent.recv_server_frame().await;
        let ack_seq = seq;
        agent
            .send_agent_frame(
                ack_seq,
                Some(offer.seq),
                AgentFrame::JobAck(JobAck::Accepted { job_id: job_lost_elig.clone() }),
            )
            .await;
        until_async("job_lost_elig acknowledged", || async {
            get_job(world, &cookie, &tenant, &job_lost_elig).await.summary.state == JobState::Acknowledged
        })
        .await;
        drop(agent);
        let mut agent = connect_and_hello(agent_addr, &dev, &key, world.now_ms(), Id::from_bytes([0x33; 16])).await;
        seq = 2;
        until_async("job_lost_elig marked lost on journal change", || async {
            get_job(world, &cookie, &tenant, &job_lost_elig).await.summary.state == JobState::Lost
        })
        .await;
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_lost_elig,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        assert_eq!(get_job(world, &cookie, &tenant, &job_lost_elig).await.summary.state, JobState::Finished);

        // (d) Ineligible: `refused` job -> PR-80 returns `JobResultAck` while keeping state `refused` and writing 0 corrections.
        let job_refused = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo refused", 1024).await;
        let offer = agent.recv_server_frame().await;
        let ack_seq = seq;
        seq += 1;
        agent
            .send_agent_frame(
                ack_seq,
                Some(offer.seq),
                AgentFrame::JobAck(JobAck::Refused { job_id: job_refused.clone(), reason: AckReason::Unsupported }),
            )
            .await;
        until_async("job_refused marked refused", || async {
            get_job(world, &cookie, &tenant, &job_refused).await.summary.state == JobState::Refused
        })
        .await;
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_refused,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        let info_refused = get_job(world, &cookie, &tenant, &job_refused).await;
        assert_eq!(info_refused.summary.state, JobState::Refused);
        assert_eq!(info_refused.result_received_ms, None);

        // (e) Ineligible: never-offered `queued` job cancelled before agent ever received it -> PR-80 acks and ignores.
        let (dev_off, _key_off) = enroll_device(world, &cookie, &tenant, "Site Off", 0x42).await;
        let job_never_offered = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev_off, "echo off", 1024).await;
        assert_eq!(
            cancel_job_api(world, &cookie, &tenant, &job_never_offered).await.job.summary.state,
            JobState::Cancelled
        );
        let mut agent_off =
            connect_and_hello(agent_addr, &dev_off, &_key_off, world.now_ms(), Id::from_bytes([0x44; 16])).await;
        let mut seq_off = 2_u64;
        send_result_and_wait_ack(
            &mut agent_off,
            &mut seq_off,
            &job_never_offered,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;
        let info_never = get_job(world, &cookie, &tenant, &job_never_offered).await;
        assert_eq!(info_never.summary.state, JobState::Cancelled);
        assert_eq!(info_never.result_received_ms, None);

        // (f) Ineligible: foreign / unknown `job_id` -> PR-80 acks without leaking existence.
        let unknown_id = new_id().expect("id");
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &unknown_id,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            0,
            0,
            empty_sha,
        )
        .await;

        // Verify `job.result_corrected` audit entries were written for the 3 eligible corrections ONLY.
        let entries = world.tenant_audit(&tenant, &admin).await;
        let corrected_count = actions(&entries).iter().filter(|a| **a == "job.result_corrected").count();
        assert_eq!(corrected_count, 3, "expected exactly 3 job.result_corrected audit entries");

        drop(agent);
        drop(agent_off);
        assert!(
            verify_audit_chains(&world.database.migration_url())
                .await
                .expect("audit chains intact")
                .iter()
                .all(|r| r.problem.is_none())
        );
        owned.stop().await;
    });
}

/// Suite 3: server restart (`1001` close on stop, live resume via `?from_offset` after restart),
/// `?from_offset` edge cases (0, mid-chunk, past-end, malformed), and Q-11 retention-purged replay.
#[test]
fn p14f_restart_catchup_and_from_offset_semantics() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14f_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;

        let tenant = world.tenant(&cookie, "Restart Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site R1", 0x51).await;
        let journal_id = Id::from_bytes([0x55; 16]);
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), journal_id.clone()).await;
        let job_id = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "echo restart", 4096).await;
        let mut seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job_id, world.now_ms(), 2).await;

        let mut ws1 = TestWsClient::connect_operator(
            world.server.running.operator,
            CLIENT,
            &stream_path(&tenant, &job_id, ""),
            &cookie,
        )
        .await;
        assert!(matches!(
            recv_stream_frame(&mut ws1).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));

        // Send 3 chunks (7 bytes each = 21 bytes) before restart.
        for (i, text) in [(0_u64, b"chunk1:" as &[u8]), (7, b"chunk2:"), (14, b"chunk3:")] {
            assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job_id, i, Stream::Stdout, text).await, i + 7);
            match recv_stream_frame(&mut ws1).await {
                JobOutputStreamFrame::Piece(p) => {
                    assert_eq!(p.offset_bytes, i);
                    assert_eq!(decode_piece(&p.data_b64), text);
                }
                other => panic!("expected Piece at {i}, got {other:?}"),
            }
        }

        // Stop Server 1 while `ws1` is open -> must send Close 1001 (`going_away`).
        let server1_now = world.now_ms();
        let db_url = world.database.web_url();
        let migration_url = world.database.migration_url();
        let World { database, server: server1, db } = owned;
        drop(agent);
        let stop_task = tokio::spawn(async move { server1.stop().await });
        ws1.expect_close(stream_close::GOING_AWAY).await;
        assert!(stop_task.await.expect("stop join"));
        drop(ws1);

        // Start Server 2 on the SAME PostgreSQL database and align its clock with Server 1's wall.
        let server2 = TestServer::start_sized(p14f_bounds(), &db_url, 6, Vec::new(), Vec::new()).await;
        server2.running.state.0.wall.set_ms(server1_now);
        let op2 = server2.running.operator;
        let ag2 = server2.running.agent;
        let now_ms = server2.running.state.0.wall.now_ms();

        // Operator reconnects with `?from_offset=14`: replays chunk 3, then `CaughtUp { next_offset: 21 }`.
        let mut ws2 =
            TestWsClient::connect_operator(op2, CLIENT, &stream_path(&tenant, &job_id, "from_offset=14"), &cookie)
                .await;
        match recv_stream_frame(&mut ws2).await {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 14);
                assert_eq!(decode_piece(&p.data_b64), b"chunk3:");
            }
            other => panic!("expected replayed chunk3, got {other:?}"),
        }
        assert!(matches!(
            recv_stream_frame(&mut ws2).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 21, state: JobState::Running }
        ));

        // Agent reconnects with the SAME `journal_id` -> receives `Reminder { received: 21 }` -> streams chunks 4 & 5 + result.
        let mut agent2 = connect_and_hello(ag2, &dev, &key, now_ms, journal_id).await;
        let reminder = agent2.recv_server_frame().await;
        match reminder.frame {
            ServerFrame::JobOffer(o) => match o {
                JobOffer::Reminder(r) => {
                    assert_eq!(r.job_id, job_id);
                    assert_eq!(r.received, 21);
                }
                other => panic!("expected Reminder, got {other:?}"),
            },
            other => panic!("expected JobOffer Reminder, got {other:?}"),
        }
        let mut seq2 = 2_u64;
        assert_eq!(send_chunk_and_wait_ack(&mut agent2, &mut seq2, &job_id, 21, Stream::Stdout, b"chunk4:").await, 28);
        assert_eq!(send_chunk_and_wait_ack(&mut agent2, &mut seq2, &job_id, 28, Stream::Stderr, b"chunk5!").await, 35);
        let full_output = b"chunk1:chunk2:chunk3:chunk4:chunk5!";
        let full_sha = sha256(full_output);
        send_result_and_wait_ack(
            &mut agent2,
            &mut seq2,
            &job_id,
            now_ms,
            now_ms + 100,
            Some(0),
            AgentJobState::Finished,
            35,
            35,
            full_sha,
        )
        .await;

        match recv_stream_frame(&mut ws2).await {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 21);
                assert_eq!(decode_piece(&p.data_b64), b"chunk4:");
            }
            other => panic!("expected live chunk4, got {other:?}"),
        }
        match recv_stream_frame(&mut ws2).await {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 28);
                assert_eq!(decode_piece(&p.data_b64), b"chunk5!");
            }
            other => panic!("expected live chunk5, got {other:?}"),
        }
        match recv_stream_frame(&mut ws2).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.output_kept_bytes, 35);
                assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&full_sha).as_str()));
                assert!(!end.output_mismatch);
            }
            other => panic!("expected End, got {other:?}"),
        }
        ws2.expect_close(stream_close::NORMAL).await;

        // `?from_offset` edge cases on finished job (NO `CaughtUp`, direct `Piece* -> End -> Close 1000`):
        // (a) mid-chunk `from_offset=10` (inside chunk 2 [7..14]): replays chunks with `offset_bytes >= 10` (14, 21, 28).
        let mut ws_mid =
            TestWsClient::connect_operator(op2, CLIENT, &stream_path(&tenant, &job_id, "from_offset=10"), &cookie)
                .await;
        let mut mid_offsets = Vec::new();
        loop {
            match ws_mid.recv().await {
                ClientWsEvent::Text(raw) => {
                    match serde_json::from_slice::<JobOutputStreamFrame>(&raw).expect("frame") {
                        JobOutputStreamFrame::Piece(p) => mid_offsets.push(p.offset_bytes),
                        JobOutputStreamFrame::End(end) => assert_eq!(end.output_kept_bytes, 35),
                        JobOutputStreamFrame::CaughtUp { .. } => panic!("finished replay must omit CaughtUp"),
                        JobOutputStreamFrame::Lagged { .. } => panic!("unexpected Lagged"),
                    }
                }
                ClientWsEvent::Closed { code, .. } => {
                    assert_eq!(code, Some(stream_close::NORMAL));
                    break;
                }
                other => panic!("unexpected: {other:?}"),
            }
        }
        assert_eq!(mid_offsets, vec![14, 21, 28]);

        // (b) past-end `from_offset=999`: 0 pieces -> End -> Close 1000.
        let mut ws_past =
            TestWsClient::connect_operator(op2, CLIENT, &stream_path(&tenant, &job_id, "from_offset=999"), &cookie)
                .await;
        assert!(
            matches!(recv_stream_frame(&mut ws_past).await, JobOutputStreamFrame::End(e) if e.output_kept_bytes == 35)
        );
        ws_past.expect_close(stream_close::NORMAL).await;

        // (c) malformed `from_offset=abc`: HTTP 400 bad_request.
        let (bad_reply, _) = TestWsClient::upgrade_operator(
            op2,
            CLIENT,
            &stream_path(&tenant, &job_id, "from_offset=abc"),
            Some(&cookie),
            Some(ORIGIN),
            &WS_HEADERS,
        )
        .await;
        assert_eq!((bad_reply.status, error_code(&bad_reply).as_str()), (400, "bad_request"));

        // (d) Q-11 retention-purged finished job: create a finished job with chunk timestamp 40 days ago,
        // purge via real `purge_expired_job_output`, then stream -> emits `End` + Close 1000 without stalling.
        let job_old_req = sjson!({
            "request_id": new_id().expect("id").as_str(),
            "device_ids": [dev.as_str()],
            "interpreter": "powershell",
            "body": "echo old",
            "args": [],
            "env": {},
            "stdin": null,
            "secret_env": [],
            "timeout_s": 60,
            "output_cap_bytes": 1024,
            "expires_in_s": null,
        })
        .to_string();
        let old_reply = server2
            .via_proxy(
                Listener::Operator,
                World::build(
                    "POST",
                    &format!("/api/v1/tenants/{tenant}/jobs/ad-hoc"),
                    Some(&cookie),
                    Some(&job_old_req),
                ),
            )
            .await;
        assert_eq!(old_reply.status, 201);
        let job_old = serde_json::from_slice::<CreatedJobs>(&old_reply.body).expect("CreatedJobs").jobs[0].id.clone();
        // Drive offer -> ack -> start -> write aged output row + result via TenantTx (3 days old, inside
        // existing partition) and lower tenant retention to 1 day so real `purge_expired_job_output` deletes it.
        let _ = start_job_on_agent(&server2, &cookie, &tenant, &mut agent2, &job_old, now_ms, seq2).await;
        database.set_output_retention_days(&tenant, 1).await;
        let aged_ms = now_ms - 3 * 86_400_000;
        let old_bytes = b"aged output bytes";
        let old_sha = sha256(old_bytes);
        {
            let scope = TenantScope::for_operator(&db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let _ = tx
                .append_job_output(
                    &dev,
                    &new_id().expect("chunk id"),
                    &JobOutput {
                        job_id: job_old.clone(),
                        offset: 0,
                        stream: Stream::Stdout,
                        data: Bytes(old_bytes.to_vec()),
                    },
                    aged_ms,
                )
                .await
                .expect("append aged");
            let _ = tx
                .record_job_result(
                    &dev,
                    &JobResult {
                        job_id: job_old.clone(),
                        state: AgentJobState::Finished,
                        exit_code: Some(0),
                        started_ms: Some(aged_ms),
                        finished_ms: aged_ms + 10,
                        output_bytes: old_bytes.len() as u64,
                        output_kept_bytes: old_bytes.len() as u64,
                        output_sha256: Sha256Hex(old_sha),
                        check: None,
                        updates: None,
                        restart: None,
                    },
                    aged_ms + 10,
                )
                .await
                .expect("record aged result");
            tx.commit().await.expect("commit aged");
        }
        let report = purge_expired_job_output(&migration_url, 100).await.expect("purge expired");
        assert!(report.rows_deleted >= 1, "expected aged chunk to be purged: {report:?}");

        let mut ws_purged =
            TestWsClient::connect_operator(op2, CLIENT, &stream_path(&tenant, &job_old, "from_offset=0"), &cookie)
                .await;
        match recv_stream_frame(&mut ws_purged).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.job_id, job_old);
                assert_eq!(end.state, JobState::Finished);
                assert_eq!(end.output_kept_bytes, old_bytes.len() as u64);
                assert_eq!(end.output_sha256.as_deref(), Some(hex_encode(&old_sha).as_str()));
                assert!(!end.output_mismatch);
            }
            other => panic!("purged job stream must emit End immediately, got {other:?}"),
        }
        ws_purged.expect_close(stream_close::NORMAL).await;

        drop(agent2);
        assert!(
            verify_audit_chains(&migration_url).await.expect("audit chains intact").iter().all(|r| r.problem.is_none())
        );
        server2.stop().await;
        database.destroy().await;
    });
}

/// Suite 4: `MT-112` revoked subscribers across EVERY withdrawal path (sign-out, own factor change keeping
/// acting session, operator disable, operator recover, tenant role removal/lowering while super_admin stays
/// open, tenant archive closing active streams + allowing super_admin replay on already-archived tenant,
/// tenant & global script version approval withdrawal, upgrade-window race via `StreamHook`, out-of-process
/// DB revocation, `Q-45` non-renewal, concurrent `/session/activity` renewal, and exact idle/absolute deadlines).
#[test]
fn p14f_mt_112_revoked_subscribers_all_withdrawal_paths_deadlines_and_upgrade_race() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { stream_auth_recheck_interval: Duration::from_millis(100), ..p14f_bounds() };
        let Some(owned) = World::start_with_pool(bounds, 8).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let ta = world.operator("ta", false).await;
        let tech = world.operator("tech", false).await;
        let victim_dis = world.operator("victim-dis", false).await;
        let victim_rec = world.operator("victim-rec", false).await;

        let admin_cookie = world.session(&admin).await;
        step_up(world, &admin, &admin_cookie).await;
        let tenant = world.tenant(&admin_cookie, "Revoke Tenant").await;
        world.give(&tenant, &admin, &ta, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        world.give(&tenant, &admin, &victim_dis, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &victim_rec, Role::TenantAdmin).await;

        let (dev, key) = enroll_device(world, &admin_cookie, &tenant, "Site M1", 0x61).await;
        let op_addr = world.server.running.operator;
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), Id::from_bytes([0x66; 16])).await;
        let mut seq = 2_u64;

        // Create approved tenant script & global script versions, then start 3 running jobs.
        step_up(world, &admin, &admin_cookie).await;
        let ts_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/scripts"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "name": "Tenant Approved",
                        "description": "",
                        "interpreter": "powershell",
                        "body": "Write-Output tenant",
                        "parameters": [],
                        "os_families": ["windows"],
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(ts_reply.status, 201, "{}", ts_reply.text());
        let ts_created: CreatedScript = serde_json::from_slice(&ts_reply.body).expect("CreatedScript");
        let app_t = world
            .call(
                "PUT",
                &format!(
                    "/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval",
                    ts_created.script.id, ts_created.version.id
                ),
                Some(&admin_cookie),
                Some(r#"{"approved_for_technicians":true}"#),
            )
            .await;
        assert_eq!(app_t.status, 200, "{}", app_t.text());
        let _: ScriptVersionInfo = serde_json::from_slice(&app_t.body).expect("ver");

        let gs_reply = world
            .call(
                "POST",
                "/api/v1/scripts",
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "name": "Global Approved",
                        "description": "",
                        "interpreter": "powershell",
                        "body": "Write-Output global",
                        "parameters": [],
                        "os_families": ["windows"],
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(gs_reply.status, 201, "{}", gs_reply.text());
        let gs_created: CreatedScript = serde_json::from_slice(&gs_reply.body).expect("CreatedScript");
        let app_g = world
            .call(
                "PUT",
                &format!("/api/v1/scripts/{}/versions/{}/approval", gs_created.script.id, gs_created.version.id),
                Some(&admin_cookie),
                Some(r#"{"approved_for_technicians":true}"#),
            )
            .await;
        assert_eq!(app_g.status, 200, "{}", app_g.text());

        // Start 3 jobs: ad-hoc, tenant library, global library.
        let job_adhoc = create_ad_hoc_job_capped(world, &admin_cookie, &tenant, &dev, "echo adhoc", 4096).await;
        seq = start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_adhoc, world.now_ms(), seq)
            .await;

        let run_t_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/jobs"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev.as_str()],
                        "library": "tenant",
                        "script_version_id": ts_created.version.id.as_str(),
                        "parameters": {},
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(run_t_reply.status, 201, "{}", run_t_reply.text());
        let job_tlib = serde_json::from_slice::<CreatedJobs>(&run_t_reply.body).expect("jobs").jobs[0].id.clone();
        seq =
            start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_tlib, world.now_ms(), seq).await;

        let run_g_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/jobs"),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "request_id": new_id().expect("id").as_str(),
                        "device_ids": [dev.as_str()],
                        "library": "global",
                        "script_version_id": gs_created.version.id.as_str(),
                        "parameters": {},
                        "timeout_s": 60,
                        "output_cap_bytes": 4096,
                        "expires_in_s": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(run_g_reply.status, 201, "{}", run_g_reply.text());
        let job_glib = serde_json::from_slice::<CreatedJobs>(&run_g_reply.body).expect("jobs").jobs[0].id.clone();
        seq =
            start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_glib, world.now_ms(), seq).await;

        let adhoc_path = stream_path(&tenant, &job_adhoc, "");
        let tlib_path = stream_path(&tenant, &job_tlib, "");
        let glib_path = stream_path(&tenant, &job_glib, "");

        // 1. DELETE /api/v1/session -> 4401 immediately.
        let s_signout = world.session(&ta).await;
        let mut ws_signout = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_signout).await;
        assert!(matches!(recv_stream_frame(&mut ws_signout).await, JobOutputStreamFrame::CaughtUp { .. }));
        assert_eq!(world.call("DELETE", "/api/v1/session", Some(&s_signout), None).await.status, 204);
        ws_signout.expect_close(stream_close::UNAUTHENTICATED).await;

        // 2. PUT /api/v1/account/password -> revokes OTHER session (4401), keeps ACTING session open!
        let s_other = world.session(&ta).await;
        let s_acting = world.session(&ta).await;
        let mut ws_other = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_other).await;
        let mut ws_acting = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_acting).await;
        assert!(matches!(recv_stream_frame(&mut ws_other).await, JobOutputStreamFrame::CaughtUp { .. }));
        assert!(matches!(recv_stream_frame(&mut ws_acting).await, JobOutputStreamFrame::CaughtUp { .. }));
        let new_pw = "ta: brand new secure password";
        let pw_reply = world
            .call(
                "PUT",
                "/api/v1/account/password",
                Some(&s_acting),
                Some(&sjson!({ "new_password": new_pw }).to_string()),
            )
            .await;
        assert_eq!(pw_reply.status, 204, "{}", pw_reply.text());
        ws_other.expect_close(stream_close::UNAUTHENTICATED).await;
        // Acting session still receives live output!
        assert_eq!(
            send_chunk_and_wait_ack(&mut agent, &mut seq, &job_adhoc, 0, Stream::Stdout, b"still-open").await,
            10
        );
        assert!(
            matches!(recv_stream_frame(&mut ws_acting).await, JobOutputStreamFrame::Piece(p) if p.offset_bytes == 0)
        );

        // 3. PUT /api/v1/operators/{id} disable -> 4401 immediately.
        let s_dis = world.session(&victim_dis).await;
        let mut ws_dis = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_dis).await;
        assert!(matches!(recv_stream_frame(&mut ws_dis).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_dis).await, JobOutputStreamFrame::CaughtUp { .. }));
        step_up(world, &admin, &admin_cookie).await;
        let dis_reply = world
            .call(
                "PUT",
                &format!("/api/v1/operators/{}", victim_dis.id),
                Some(&admin_cookie),
                Some(
                    &sjson!({
                        "email": victim_dis.email,
                        "display_name": "Disabled",
                        "is_super_admin": false,
                        "disabled": true,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(dis_reply.status, 200, "{}", dis_reply.text());
        ws_dis.expect_close(stream_close::UNAUTHENTICATED).await;

        // 4. POST /api/v1/operators/{id}/setup-token (recover: true) -> 4401 immediately.
        let s_rec = world.session(&victim_rec).await;
        let mut ws_rec = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_rec).await;
        assert!(matches!(recv_stream_frame(&mut ws_rec).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_rec).await, JobOutputStreamFrame::CaughtUp { .. }));
        step_up(world, &admin, &admin_cookie).await;
        let rec_reply = world
            .call(
                "POST",
                &format!("/api/v1/operators/{}/setup-token", victim_rec.id),
                Some(&admin_cookie),
                Some(r#"{"recover":true,"setup_lifetime_s":3600}"#),
            )
            .await;
        assert_eq!(rec_reply.status, 201, "{}", rec_reply.text());
        ws_rec.expect_close(stream_close::UNAUTHENTICATED).await;

        // 5. Tenant & global script approval withdrawal -> closes technician streams with 4403, keeps admins open!
        let s_tech = world.session(&tech).await;
        let mut ws_tech_t = TestWsClient::connect_operator(op_addr, CLIENT, &tlib_path, &s_tech).await;
        let mut ws_admin_t = TestWsClient::connect_operator(op_addr, CLIENT, &tlib_path, &s_acting).await;
        let mut ws_tech_g = TestWsClient::connect_operator(op_addr, CLIENT, &glib_path, &s_tech).await;
        let mut ws_super_g = TestWsClient::connect_operator(op_addr, CLIENT, &glib_path, &admin_cookie).await;
        for ws in [&mut ws_tech_t, &mut ws_admin_t, &mut ws_tech_g, &mut ws_super_g] {
            assert!(matches!(recv_stream_frame(ws).await, JobOutputStreamFrame::CaughtUp { .. }));
        }

        step_up(world, &admin, &admin_cookie).await;
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!(
                        "/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval",
                        ts_created.script.id, ts_created.version.id
                    ),
                    Some(&admin_cookie),
                    Some(r#"{"approved_for_technicians":false}"#),
                )
                .await
                .status,
            200
        );
        ws_tech_t.expect_close(stream_close::FORBIDDEN).await;
        // Tenant admin stream on `job_tlib` stays open and receives a live chunk!
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job_tlib, 0, Stream::Stdout, b"tlib-ok").await, 7);
        assert!(matches!(recv_stream_frame(&mut ws_admin_t).await, JobOutputStreamFrame::Piece(_)));

        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!("/api/v1/scripts/{}/versions/{}/approval", gs_created.script.id, gs_created.version.id),
                    Some(&admin_cookie),
                    Some(r#"{"approved_for_technicians":false}"#),
                )
                .await
                .status,
            200
        );
        ws_tech_g.expect_close(stream_close::FORBIDDEN).await;
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job_glib, 0, Stream::Stdout, b"glib-ok").await, 7);
        assert!(matches!(recv_stream_frame(&mut ws_super_g).await, JobOutputStreamFrame::Piece(_)));

        // 6. PUT /api/v1/tenants/{id}/roles lowering tenant_admin -> technician closes ad-hoc stream (4403),
        // while super_admin stream stays open (MT-66).
        let mut ws_super_adhoc = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_super_adhoc).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_super_adhoc).await, JobOutputStreamFrame::CaughtUp { .. }));
        step_up(world, &admin, &admin_cookie).await;
        let lower_reply = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/roles"),
                Some(&admin_cookie),
                Some(&sjson!({ "email": ta.email, "role": "technician" }).to_string()),
            )
            .await;
        assert_eq!(lower_reply.status, 204, "{}", lower_reply.text());
        // `ws_acting` (on adhoc) and `ws_admin_t` (on now-unapproved tlib) BOTH close with 4403!
        ws_acting.expect_close(stream_close::FORBIDDEN).await;
        ws_admin_t.expect_close(stream_close::FORBIDDEN).await;
        // Super admin stays open and receives a live chunk!
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job_adhoc, 10, Stream::Stdout, b"-super").await, 16);
        assert!(
            matches!(recv_stream_frame(&mut ws_super_adhoc).await, JobOutputStreamFrame::Piece(p) if p.offset_bytes == 10)
        );

        ws_super_adhoc.send_close(1000, "").await;
        ws_super_g.send_close(1000, "").await;
        drop(ws_super_adhoc);
        drop(ws_super_g);
        drop(agent);

        // 7. POST /api/v1/tenants/{id}/archive: closes ALL active streams (including super_admin) with 4403;
        // subsequent super_admin connect on the already-archived tenant replays Piece* -> End -> Close 1000 (MT-7),
        // while tenant_admin gets 404.
        let tenant_arch = world.tenant(&admin_cookie, "Archive Tenant").await;
        let arch_ta = world.operator("arch-ta", false).await;
        world.give(&tenant_arch, &admin, &arch_ta, Role::TenantAdmin).await;
        let (dev_a, key_a) = enroll_device(world, &admin_cookie, &tenant_arch, "Site A", 0x62).await;
        let mut agent_a =
            connect_and_hello(world.server.running.agent, &dev_a, &key_a, world.now_ms(), Id::from_bytes([0x67; 16]))
                .await;
        step_up(world, &admin, &admin_cookie).await;
        let job_arch = create_ad_hoc_job_capped(world, &admin_cookie, &tenant_arch, &dev_a, "echo arch", 1024).await;
        let mut seq_a =
            start_job_on_agent(&world.server, &admin_cookie, &tenant_arch, &mut agent_a, &job_arch, world.now_ms(), 2)
                .await;
        assert_eq!(
            send_chunk_and_wait_ack(&mut agent_a, &mut seq_a, &job_arch, 0, Stream::Stdout, b"archived!").await,
            9
        );

        let arch_path = stream_path(&tenant_arch, &job_arch, "");
        let s_arch_ta = world.session(&arch_ta).await;
        let mut ws_arch_ta = TestWsClient::connect_operator(op_addr, CLIENT, &arch_path, &s_arch_ta).await;
        let mut ws_arch_sa = TestWsClient::connect_operator(op_addr, CLIENT, &arch_path, &admin_cookie).await;
        for ws in [&mut ws_arch_ta, &mut ws_arch_sa] {
            assert!(matches!(recv_stream_frame(ws).await, JobOutputStreamFrame::Piece(_)));
            assert!(matches!(recv_stream_frame(ws).await, JobOutputStreamFrame::CaughtUp { .. }));
        }
        step_up(world, &admin, &admin_cookie).await;
        let arch_reply = world
            .call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&admin_cookie), Some("{}"))
            .await;
        assert_eq!(arch_reply.status, 200, "{}", arch_reply.text());
        ws_arch_ta.expect_close(stream_close::FORBIDDEN).await;
        ws_arch_sa.expect_close(stream_close::FORBIDDEN).await;
        drop(agent_a);

        // Tenant admin connecting to archived tenant -> 404.
        let (ta_after, _) =
            TestWsClient::upgrade_operator(op_addr, CLIENT, &arch_path, Some(&s_arch_ta), Some(ORIGIN), &WS_HEADERS)
                .await;
        assert_eq!((ta_after.status, error_code(&ta_after).as_str()), (404, "not_found"));

        // Super admin connecting to already-archived tenant replays stored output + End + Close 1000 (MT-7)!
        let mut ws_sa_replay = TestWsClient::connect_operator(op_addr, CLIENT, &arch_path, &admin_cookie).await;
        match recv_stream_frame(&mut ws_sa_replay).await {
            JobOutputStreamFrame::Piece(p) => assert_eq!(decode_piece(&p.data_b64), b"archived!"),
            other => panic!("expected archived replay Piece, got {other:?}"),
        }
        assert!(
            matches!(recv_stream_frame(&mut ws_sa_replay).await, JobOutputStreamFrame::End(e) if e.state == JobState::Revoked)
        );
        ws_sa_replay.expect_close(stream_close::NORMAL).await;

        // 8. Upgrade-window race via `StreamHook`: revoke session AFTER 101 + registration and BEFORE
        // post-registration DB recheck -> MUST close 4401 with ZERO Piece/CaughtUp frames!
        let s_race = world.session(&admin).await;
        let hook = StreamHook {
            point: StreamHookPoint::BeforeRecheck,
            entered: Arc::new(Notify::new()),
            proceed: Arc::new(Notify::new()),
        };
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = Some(hook.clone());
        let race_path = adhoc_path.clone();
        let race_cookie = s_race.clone();
        let race_task =
            tokio::spawn(
                async move { TestWsClient::connect_operator(op_addr, CLIENT, &race_path, &race_cookie).await },
            );
        hook.entered.notified().await;
        // Revoke `s_race` while upgraded task is paused right before post-registration recheck.
        assert_eq!(world.call("DELETE", "/api/v1/session", Some(&s_race), None).await.status, 204);
        hook.proceed.notify_one();
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut ws_race = race_task.await.expect("race connect");
        // First event MUST be Close 4401 — zero Piece or CaughtUp frames leaked!
        ws_race.expect_close(stream_close::UNAUTHENTICATED).await;

        // 9. Out-of-process DB revocation (simulating `ownrmm-cli operator recover`): caught by periodic recheck!
        let s_oop = world.session(&admin).await;
        let mut ws_oop = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_oop).await;
        assert!(matches!(recv_stream_frame(&mut ws_oop).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_oop).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_oop).await, JobOutputStreamFrame::CaughtUp { .. }));
        {
            let token_sha = cookie_token_sha256(&s_oop);
            let sess_row = session_by_token(&world.db, &token_sha).await.expect("lookup").expect("row");
            let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
            tx.revoke_session(&sess_row.id, world.now_ms()).await.expect("revoke_session");
            tx.commit().await.expect("commit");
        }
        ws_oop.expect_close(stream_close::UNAUTHENTICATED).await;

        // 9b. Regression test for MT-112 periodic recheck starvation: legal client `Ping` frames sent
        // faster than `stream_auth_recheck_interval` (every 30 ms < 100 ms) must NEVER starve out-of-process
        // revocation detection!
        let s_ping_oop = world.session(&admin).await;
        let mut ws_ping_oop = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_ping_oop).await;
        assert!(matches!(recv_stream_frame(&mut ws_ping_oop).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_ping_oop).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_ping_oop).await, JobOutputStreamFrame::CaughtUp { .. }));
        {
            let token_sha = cookie_token_sha256(&s_ping_oop);
            let sess_row = session_by_token(&world.db, &token_sha).await.expect("lookup").expect("row");
            let mut tx = PlatformTx::begin(&world.db).await.expect("tx");
            tx.revoke_session(&sess_row.id, world.now_ms()).await.expect("revoke_session");
            tx.commit().await.expect("commit");
        }
        let mut closed_4401 = false;
        for i in 0..10_u8 {
            tokio::time::sleep(Duration::from_millis(30)).await;
            ws_ping_oop.send_ping(&[i]).await;
            match ws_ping_oop.recv().await {
                ClientWsEvent::Pong(_) => {}
                ClientWsEvent::Closed { code: Some(c), .. } if c == stream_close::UNAUTHENTICATED => {
                    closed_4401 = true;
                    break;
                }
                other => panic!("unexpected event during ping-revocation test: {other:?}"),
            }
        }
        assert!(closed_4401, "legal Ping frames must never starve MT-112 periodic authority recheck");

        // 9c. Regression test for upgrade-window `TenantAdmin -> Technician` downgrade on an approved script:
        // must close `4403` rather than keeping stale `is_technician: false` in OutputHub.
        let downgrade_ta = world.operator("downgrade-ta", false).await;
        world.give(&tenant, &admin, &downgrade_ta, Role::TenantAdmin).await;
        // Re-approve tenant script version so Technician would otherwise pass `JobATechnicianCouldStart`.
        step_up(world, &admin, &admin_cookie).await;
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!(
                        "/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval",
                        ts_created.script.id, ts_created.version.id
                    ),
                    Some(&admin_cookie),
                    Some(r#"{"approved_for_technicians":true}"#),
                )
                .await
                .status,
            200
        );
        let s_down = world.session(&downgrade_ta).await;
        let down_hook = StreamHook {
            point: StreamHookPoint::BeforeRecheck,
            entered: Arc::new(Notify::new()),
            proceed: Arc::new(Notify::new()),
        };
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) =
            Some(down_hook.clone());
        let down_path = tlib_path.clone();
        let down_cookie = s_down.clone();
        let down_task =
            tokio::spawn(
                async move { TestWsClient::connect_operator(op_addr, CLIENT, &down_path, &down_cookie).await },
            );
        down_hook.entered.notified().await;
        // Simulate an out-of-process / pre-register downgrade of `downgrade_ta` from TenantAdmin -> Technician
        // directly in the DB (bypassing `OutputHub`) so only `recheck_snapshot`'s `initial_role` guard catches it!
        world.give(&tenant, &admin, &downgrade_ta, Role::Technician).await;
        down_hook.proceed.notify_one();
        *world.state().0.stream_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner) = None;
        let mut ws_down = down_task.await.expect("down connect");
        ws_down.expect_close(stream_close::FORBIDDEN).await;

        // 9d. PUT /api/v1/operators/{id} demoting `is_super_admin: true -> false` closes live stream 4401.
        let demoted_sa = world.operator("demoted-sa", true).await;
        let s_demoted = world.session(&demoted_sa).await;
        let mut ws_demoted = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_demoted).await;
        assert!(matches!(recv_stream_frame(&mut ws_demoted).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_demoted).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_demoted).await, JobOutputStreamFrame::CaughtUp { .. }));
        step_up(world, &admin, &admin_cookie).await;
        assert_eq!(
            world
                .call(
                    "PUT",
                    &format!("/api/v1/operators/{}", demoted_sa.id),
                    Some(&admin_cookie),
                    Some(
                        &sjson!({
                            "email": demoted_sa.email,
                            "display_name": "Demoted SA",
                            "is_super_admin": false,
                            "disabled": false,
                        })
                        .to_string(),
                    ),
                )
                .await
                .status,
            200
        );
        ws_demoted.expect_close(stream_close::UNAUTHENTICATED).await;

        // 10. Non-renewal (Q-45), concurrent `/session/activity` renewal, exact idle & absolute deadlines!
        world.wall().stop();
        let s_dead = world.session(&admin).await;
        let start_ms = world.now_ms();
        let mut ws_dead = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_dead).await;
        assert!(matches!(recv_stream_frame(&mut ws_dead).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_dead).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_dead).await, JobOutputStreamFrame::CaughtUp { .. }));

        // Advance 20 minutes: opening/keeping stream MUST NOT renew `last_seen_ms` (Q-45).
        let idle_ms = u64::try_from(world.state().0.bounds.session_idle.as_millis()).expect("idle_ms");
        world.wall().advance_ms(20 * 60_000);
        tokio::time::sleep(Duration::from_millis(160)).await;
        {
            let token_sha = cookie_token_sha256(&s_dead);
            let row = session_by_token(&world.db, &token_sha).await.expect("lookup").expect("row");
            assert!(
                row.last_seen_ms.unwrap_or(row.created_ms) <= start_ms,
                "stream must never renew session last_seen_ms (Q-45)"
            );
        }

        // Concurrent `POST /api/v1/session/activity` renews `last_seen_ms` to `start_ms + 20 min`!
        let act_reply = world.call("POST", "/api/v1/session/activity", Some(&s_dead), Some("{}")).await;
        assert_eq!(act_reply.status, 204, "{}", act_reply.text());
        let renewed_ms = world.now_ms();

        // Advance to `start_ms + idle_ms` (past original idle deadline, still 20 min before renewed deadline):
        // stream MUST stay open!
        world.wall().advance_ms((start_ms + idle_ms) - world.now_ms());
        tokio::time::sleep(Duration::from_millis(180)).await;
        ws_dead.send_ping(b"alive").await;
        assert_eq!(ws_dead.recv().await, ClientWsEvent::Pong(b"alive".to_vec()));

        // Advance to 1 ms before exact new idle deadline (`renewed_ms + idle_ms - 1`): still open!
        world.wall().advance_ms((renewed_ms + idle_ms - 1) - world.now_ms());
        tokio::time::sleep(Duration::from_millis(160)).await;
        ws_dead.send_ping(b"almost").await;
        assert_eq!(ws_dead.recv().await, ClientWsEvent::Pong(b"almost".to_vec()));

        // Advance the final 1 ms to exact new idle deadline (`renewed_ms + idle_ms`): stream MUST close 4401!
        world.wall().advance_ms(1);
        ws_dead.expect_close(stream_close::UNAUTHENTICATED).await;

        // Exact absolute `expires_ms` deadline (12 hours for standard operator; keep idle alive via `activity`).
        let s_abs = world.session(&admin).await;
        let abs_created_ms = world.now_ms();
        let abs_expires_ms = {
            let token_sha = cookie_token_sha256(&s_abs);
            let row = session_by_token(&world.db, &token_sha).await.expect("lookup").expect("row");
            row.expires_ms
        };
        let mut ws_abs = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_abs).await;
        assert!(matches!(recv_stream_frame(&mut ws_abs).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_abs).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_abs).await, JobOutputStreamFrame::CaughtUp { .. }));

        // Step forward in 20-minute increments calling `/session/activity` until 1 ms before `expires_ms`.
        while world.now_ms() + 20 * 60_000 < abs_expires_ms {
            world.wall().advance_ms(20 * 60_000);
            assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&s_abs), Some("{}")).await.status, 204);
        }
        let almost = (abs_expires_ms - 1).saturating_sub(world.now_ms());
        world.wall().advance_ms(almost);
        assert!(world.now_ms() == abs_expires_ms - 1 && abs_expires_ms > abs_created_ms);
        tokio::time::sleep(Duration::from_millis(160)).await;
        ws_abs.send_ping(b"still").await;
        assert_eq!(ws_abs.recv().await, ClientWsEvent::Pong(b"still".to_vec()));

        // Advance the final 1 ms to exact `expires_ms` -> closes 4401!
        world.wall().advance_ms(1);
        ws_abs.expect_close(stream_close::UNAUTHENTICATED).await;

        // Backward clock (`now_ms < created_ms`) closes 4401 immediately on next recheck!
        let s_back = world.session(&admin).await;
        let back_created_ms = world.now_ms();
        let mut ws_back = TestWsClient::connect_operator(op_addr, CLIENT, &adhoc_path, &s_back).await;
        assert!(matches!(recv_stream_frame(&mut ws_back).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_back).await, JobOutputStreamFrame::Piece(_)));
        assert!(matches!(recv_stream_frame(&mut ws_back).await, JobOutputStreamFrame::CaughtUp { .. }));
        world.wall().set_ms(back_created_ms.saturating_sub(1));
        ws_back.expect_close(stream_close::UNAUTHENTICATED).await;
        world.wall().set_ms(back_created_ms);

        until("all streams unregistered", || world.state().0.output_hub.active_count() == 0).await;
        assert!(
            verify_audit_chains(&world.database.migration_url())
                .await
                .expect("audit chains intact")
                .iter()
                .all(|r| r.problem.is_none())
        );
        owned.stop().await;
    });
}

/// Suite 5: `auditor` refusal (live AND finished replay), `technician` refusal on ad-hoc/unapproved,
/// `TM-27` `Origin` check, `HEAD -> 405`, subprotocol/extension negotiation, client data/fragment/oversize
/// frame rejection (`4400`/`4413`), control-frame flood (`4429`), and admission bounds (`429`/`503`).
#[test]
fn p14f_auditor_technician_refusal_origin_control_limits_and_admission_bounds() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            operator_streams_per_operator: 2,
            operator_streams_per_job: 3,
            operator_streams_total: 4,
            operator_stream_control_frames_per_minute: 3,
            operator_stream_max_client_frame_bytes: 1024,
            ..p14f_bounds()
        };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let op2 = world.operator("op2", false).await;
        let op3 = world.operator("op3", false).await;
        let tech = world.operator("tech", false).await;
        let auditor = world.operator("auditor", false).await;

        let admin_cookie = world.session(&admin).await;
        step_up(world, &admin, &admin_cookie).await;
        let tenant = world.tenant(&admin_cookie, "Limits Tenant").await;
        world.give(&tenant, &admin, &op2, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &op3, Role::TenantAdmin).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;

        let (dev, key) = enroll_device(world, &admin_cookie, &tenant, "Site L1", 0x71).await;
        let op_addr = world.server.running.operator;
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), Id::from_bytes([0x77; 16])).await;
        let mut seq = 2_u64;

        step_up(world, &admin, &admin_cookie).await;
        let job_live = create_ad_hoc_job_capped(world, &admin_cookie, &tenant, &dev, "echo live", 4096).await;
        seq =
            start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_live, world.now_ms(), seq).await;

        let job_done = create_ad_hoc_job_capped(world, &admin_cookie, &tenant, &dev, "echo done", 4096).await;
        seq =
            start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_done, world.now_ms(), seq).await;
        assert_eq!(send_chunk_and_wait_ack(&mut agent, &mut seq, &job_done, 0, Stream::Stdout, b"finished").await, 8);
        send_result_and_wait_ack(
            &mut agent,
            &mut seq,
            &job_done,
            world.now_ms(),
            world.now_ms() + 10,
            Some(0),
            AgentJobState::Finished,
            8,
            8,
            sha256(b"finished"),
        )
        .await;

        let live_path = stream_path(&tenant, &job_live, "");
        let done_path = stream_path(&tenant, &job_done, "");
        let s_auditor = world.session(&auditor).await;
        let s_tech = world.session(&tech).await;
        let s_op2 = world.session(&op2).await;
        let s_op3 = world.session(&op3).await;

        // 1. Auditor is refused 403 on BOTH live and finished replay (both `/output` and `/output/stream`).
        for path in [&live_path, &done_path] {
            let (r, _) =
                TestWsClient::upgrade_operator(op_addr, CLIENT, path, Some(&s_auditor), Some(ORIGIN), &WS_HEADERS)
                    .await;
            assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "auditor stream {path}");
        }
        for job in [&job_live, &job_done] {
            let r =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job}/output"), Some(&s_auditor), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "auditor GET output");
        }
        // Admin can read finished `/output` cleanly.
        let ok_page = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{job_done}/output"), Some(&admin_cookie), None)
            .await;
        assert_eq!(ok_page.status, 200);
        let page: JobOutputPage = serde_json::from_slice(&ok_page.body).expect("page");
        assert_eq!(page.items.len(), 1);

        // 2. Technician is refused 403 on ad-hoc live AND finished replay.
        for path in [&live_path, &done_path] {
            let (r, _) =
                TestWsClient::upgrade_operator(op_addr, CLIENT, path, Some(&s_tech), Some(ORIGIN), &WS_HEADERS).await;
            assert_eq!((r.status, error_code(&r).as_str()), (403, "permission_denied"), "tech ad-hoc {path}");
        }

        // 3. TM-27 Origin enforcement on Upgrade: missing Origin -> 403, foreign Origin -> 403.
        let (no_orig, _) =
            TestWsClient::upgrade_operator(op_addr, CLIENT, &live_path, Some(&admin_cookie), None, &WS_HEADERS).await;
        assert_eq!((no_orig.status, error_code(&no_orig).as_str()), (403, "origin_refused"));
        let (bad_orig, _) = TestWsClient::upgrade_operator(
            op_addr,
            CLIENT,
            &live_path,
            Some(&admin_cookie),
            Some("https://evil.example"),
            &WS_HEADERS,
        )
        .await;
        assert_eq!((bad_orig.status, error_code(&bad_orig).as_str()), (403, "origin_refused"));

        // 4. HEAD -> 405 Method Not Allowed; missing/wrong subprotocol -> 400; Sec-WebSocket-Extensions ignored.
        let head_reply = world.call("HEAD", &live_path, Some(&admin_cookie), None).await;
        assert_eq!(head_reply.status, 405, "HEAD on stream route must answer 405");

        let (no_proto, _) = TestWsClient::upgrade_operator(
            op_addr,
            CLIENT,
            &live_path,
            Some(&admin_cookie),
            Some(ORIGIN),
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
            ],
        )
        .await;
        assert_eq!((no_proto.status, error_code(&no_proto).as_str()), (400, "bad_request"));

        let (ext_reply, mut ext_ws) = TestWsClient::upgrade_operator(
            op_addr,
            CLIENT,
            &live_path,
            Some(&admin_cookie),
            Some(ORIGIN),
            &[
                ("connection", "Upgrade"),
                ("upgrade", "websocket"),
                ("sec-websocket-version", "13"),
                ("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
                ("sec-websocket-protocol", OPERATOR_STREAM_SUBPROTOCOL),
                ("sec-websocket-extensions", "permessage-deflate; client_max_window_bits"),
            ],
        )
        .await;
        assert_eq!(ext_reply.status, 101);
        assert_eq!(ext_reply.header("sec-websocket-extensions"), None, "must ignore extensions");
        assert!(matches!(recv_stream_frame(&mut ext_ws).await, JobOutputStreamFrame::CaughtUp { .. }));
        ext_ws.send_close(1000, "").await;
        let _ = ext_ws.recv().await;

        // 5. Client data frames (text, fragmented FIN=0 text, binary) -> 4400; >1024 B -> 4413.
        let mut ws_txt = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_txt).await, JobOutputStreamFrame::CaughtUp { .. }));
        ws_txt.send_text(b"hello").await;
        ws_txt.expect_close(stream_close::PROTOCOL_ERROR).await;

        let mut ws_frag = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_frag).await, JobOutputStreamFrame::CaughtUp { .. }));
        ws_frag.send_fragment(false, 0x1, b"part1").await;
        ws_frag.expect_close(stream_close::PROTOCOL_ERROR).await;

        let mut ws_bin = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_bin).await, JobOutputStreamFrame::CaughtUp { .. }));
        ws_bin.send_binary(&[0x01, 0x02]).await;
        ws_bin.expect_close(stream_close::PROTOCOL_ERROR).await;

        let mut ws_big = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_big).await, JobOutputStreamFrame::CaughtUp { .. }));
        ws_big.send_text(&vec![b'x'; 1025]).await;
        ws_big.expect_close(stream_close::MESSAGE_TOO_LARGE).await;

        let mut ws_big_bin = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_big_bin).await, JobOutputStreamFrame::CaughtUp { .. }));
        ws_big_bin.send_binary(&vec![0x5a; 1025]).await;
        ws_big_bin.expect_close(stream_close::MESSAGE_TOO_LARGE).await;

        // 6. Control frames: Ping -> Pong, exceeding 3/min -> 4429 RATE_LIMITED.
        let mut ws_ctrl = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut ws_ctrl).await, JobOutputStreamFrame::CaughtUp { .. }));
        for i in 0..3_u8 {
            ws_ctrl.send_ping(&[i]).await;
            assert_eq!(ws_ctrl.recv().await, ClientWsEvent::Pong(vec![i]));
        }
        ws_ctrl.send_ping(b"4th").await;
        ws_ctrl.expect_close(stream_close::RATE_LIMITED).await;

        // 7. Admission bounds: per_operator=2 (429), per_job=3 (429), total=4 (503).
        until("clean hub before admission test", || world.state().0.output_hub.active_count() == 0).await;
        let job_live2 = create_ad_hoc_job_capped(world, &admin_cookie, &tenant, &dev, "echo live2", 4096).await;
        let _ = start_job_on_agent(&world.server, &admin_cookie, &tenant, &mut agent, &job_live2, world.now_ms(), seq)
            .await;
        let live2_path = stream_path(&tenant, &job_live2, "");

        let mut s1 = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        let mut s2 = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &admin_cookie).await;
        assert!(matches!(recv_stream_frame(&mut s1).await, JobOutputStreamFrame::CaughtUp { .. }));
        assert!(matches!(recv_stream_frame(&mut s2).await, JobOutputStreamFrame::CaughtUp { .. }));

        // 3rd stream for `admin` (even on a different job!) hits `per_operator = 2` -> 429.
        let (r_op, _) = TestWsClient::upgrade_operator(
            op_addr,
            CLIENT,
            &live2_path,
            Some(&admin_cookie),
            Some(ORIGIN),
            &WS_HEADERS,
        )
        .await;
        assert_eq!((r_op.status, error_code(&r_op).as_str()), (429, "rate_limited"));

        // `op2` opens 3rd stream on `job_live` (hits `per_job = 3`).
        let mut s3 = TestWsClient::connect_operator(op_addr, CLIENT, &live_path, &s_op2).await;
        assert!(matches!(recv_stream_frame(&mut s3).await, JobOutputStreamFrame::CaughtUp { .. }));
        let (r_job, _) =
            TestWsClient::upgrade_operator(op_addr, CLIENT, &live_path, Some(&s_op3), Some(ORIGIN), &WS_HEADERS).await;
        assert_eq!((r_job.status, error_code(&r_job).as_str()), (429, "rate_limited"));

        // `op2` opens 1 stream on `job_live2` (now 4 total -> hits `total = 4`).
        let mut s4 = TestWsClient::connect_operator(op_addr, CLIENT, &live2_path, &s_op2).await;
        assert!(matches!(recv_stream_frame(&mut s4).await, JobOutputStreamFrame::CaughtUp { .. }));
        let (r_tot, _) =
            TestWsClient::upgrade_operator(op_addr, CLIENT, &live2_path, Some(&s_op3), Some(ORIGIN), &WS_HEADERS).await;
        assert_eq!((r_tot.status, error_code(&r_tot).as_str()), (503, "unavailable"));

        for mut ws in [s1, s2, s3, s4] {
            ws.send_close(1000, "").await;
            let _ = ws.recv().await;
        }
        until("hub count returns to 0 after closing all streams", || world.state().0.output_hub.active_count() == 0)
            .await;

        // 8. Server-side finalization (`POST .../cancel` on a queued job) notifies active live stream
        // with nullable `JobStreamEnd` fields (`exit_code: None, output_bytes: None, output_sha256: None`) + Close 1000.
        let (dev_q, _key_q) = enroll_device(world, &admin_cookie, &tenant, "Site CancelQ", 0x72).await;
        step_up(world, &admin, &admin_cookie).await;
        let job_q = create_ad_hoc_job_capped(world, &admin_cookie, &tenant, &dev_q, "echo q", 1024).await;
        let mut ws_q =
            TestWsClient::connect_operator(op_addr, CLIENT, &stream_path(&tenant, &job_q, ""), &admin_cookie).await;
        assert!(matches!(
            recv_stream_frame(&mut ws_q).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Queued }
        ));
        let cancel_res = cancel_job_api(world, &admin_cookie, &tenant, &job_q).await;
        assert_eq!(cancel_res.job.summary.state, JobState::Cancelled);
        match recv_stream_frame(&mut ws_q).await {
            JobOutputStreamFrame::End(end) => {
                assert_eq!(end.job_id, job_q);
                assert_eq!(end.state, JobState::Cancelled);
                assert_eq!(end.exit_code, None);
                assert_eq!(end.output_bytes, None);
                assert_eq!(end.output_kept_bytes, 0);
                assert_eq!(end.output_sha256, None);
                assert!(!end.output_mismatch);
            }
            other => panic!("expected End on server-side cancel, got {other:?}"),
        }
        ws_q.expect_close(stream_close::NORMAL).await;
        until("hub empty after cancel stream", || world.state().0.output_hub.active_count() == 0).await;

        drop(agent);
        assert!(
            verify_audit_chains(&world.database.migration_url())
                .await
                .expect("audit chains intact")
                .iter()
                .all(|r| r.problem.is_none())
        );
        owned.stop().await;
    });
}

/// MT-112: a page that is still sending hears why its stream was closed, though it had not read everything (`HEARS_THE_CLOSE`).
/// Linux loses the reason without that and macOS does not, so this proves nothing on a Mac.
#[test]
fn mt_112_a_page_that_is_still_sending_hears_why_its_stream_was_closed() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(p14f_bounds(), 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;
        let tenant = world.tenant(&cookie, "Stream Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site S1", 0x31).await;
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), Id::from_bytes([0x11; 16])).await;
        let job_id = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "Write-Output stream", 65_536).await;
        let mut seq = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job_id, world.now_ms(), 2).await;
        for piece in 0..4 {
            let offset = piece * 8_192;
            send_chunk_and_wait_ack(&mut agent, &mut seq, &job_id, offset, Stream::Stdout, &[b'x'; 8_192]).await;
        }

        let path = stream_path(&tenant, &job_id, "");
        let address = world.server.running.operator;
        let mut page = TestWsClient::connect_operator_taking(Some(4_096), address, CLIENT, &path, &cookie).await;
        // Most of the output waits with the server's system now.
        tokio::time::sleep(Duration::from_millis(300)).await;
        // It may send nothing of the kind, and is told so.
        let mut flood = Flood::of(0x1, b"{}");
        page.pours(&mut flood);
        until("its place is free", || world.state().0.output_hub.active_count() == 0).await;
        let code = loop {
            page.pours(&mut flood);
            match page.recv().await {
                ClientWsEvent::Closed { code, .. } => break code,
                ClientWsEvent::Eof => break None,
                _ => {}
            }
        };
        assert_eq!(code, Some(stream_close::PROTOCOL_ERROR));
        drop(page);
        drop(agent);
        owned.stop().await;
    });
}

/// `PR-87`, `PR-89`, `PR-90`, `MT-112.4` (`F546`): a caught-up viewer on a non-final job must recover a
/// committed output chunk whose commit reply was lost — both via periodic `Event::Recheck` when
/// `output_kept_bytes > cursor_offset` and immediately via `OutputHub::mark_refresh_needed` on uncertain
/// `handle_job_output` commit — with zero duplicates and nothing sent on a rolled-back write.
#[test]
fn pr_87_pr_89_pr_90_mt_112_4_caught_up_viewer_recovers_after_lost_output_commit_reply() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { stream_auth_recheck_interval: Duration::from_millis(120), ..p14f_bounds() };
        let Some(owned) = World::start_with_pool(bounds, 6).await else { return };
        let world = &owned;
        let admin = world.operator("admin", true).await;
        let cookie = world.session(&admin).await;
        step_up(world, &admin, &cookie).await;
        let tenant = world.tenant(&cookie, "F546 Stream Tenant").await;
        let (dev, key) = enroll_device(world, &cookie, &tenant, "Site F546", 0x73).await;
        let op_addr = world.server.running.operator;
        let journal = Id::from_bytes([0x74; 16]);
        let mut agent =
            connect_and_hello(world.server.running.agent, &dev, &key, world.now_ms(), journal.clone()).await;
        let job_id = create_ad_hoc_job_capped(world, &cookie, &tenant, &dev, "Write-Output f546", 4096).await;
        let _ = start_job_on_agent(&world.server, &cookie, &tenant, &mut agent, &job_id, world.now_ms(), 2).await;

        let path = stream_path(&tenant, &job_id, "");
        let mut viewer = TestWsClient::connect_operator(op_addr, CLIENT, &path, &cookie).await;
        assert!(matches!(
            recv_stream_frame(&mut viewer).await,
            JobOutputStreamFrame::CaughtUp { next_offset: 0, state: JobState::Running }
        ));

        // 1. Direct DB commit without `output_hub.publish_piece` (non-final job): Event::Recheck MUST drain it
        //    and keep the live stream open!
        {
            let scope = TenantScope::for_device(&world.db, &dev).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(ownrmm_db::Hold::Shared).await.expect("t"), Some(false));
            assert!(matches!(
                tx.append_job_output(
                    &dev,
                    &Id::from_bytes([0x75; 16]),
                    &JobOutput {
                        job_id: job_id.clone(),
                        stream: Stream::Stdout,
                        offset: 0,
                        data: Bytes(b"recheck-0".to_vec()),
                    },
                    world.now_ms(),
                )
                .await
                .expect("append"),
                ownrmm_db::JobOutputOutcome::Stored { received: 9, .. }
            ));
            tx.commit().await.expect("commit");
        }
        let p0 = tokio::time::timeout(Duration::from_secs(2), recv_stream_frame(&mut viewer))
            .await
            .expect("F546: Event::Recheck must drain stored output on non-final job");
        match p0 {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 0);
                assert_eq!(decode_piece(&p.data_b64), b"recheck-0");
            }
            other => panic!("expected Piece at offset 0, got {other:?}"),
        }

        // 2. Uncertain `handle_job_output` commit (CommitThenError) with long recheck interval: viewer MUST
        //    recover immediately via `mark_refresh_needed` without waiting for recheck!
        //    Test with a fresh server whose recheck interval is 60 s so Event::Recheck cannot mask a missing wake.
        drop(viewer);
        drop(agent);
        owned.stop().await;

        let slow_bounds = Bounds { stream_auth_recheck_interval: Duration::from_secs(60), ..p14f_bounds() };
        let Some(owned2) = World::start_with_pool(slow_bounds, 6).await else { return };
        let world2 = &owned2;
        let admin2 = world2.operator("admin2", true).await;
        let cookie2 = world2.session(&admin2).await;
        step_up(world2, &admin2, &cookie2).await;
        let tenant2 = world2.tenant(&cookie2, "F546 Uncertain Tenant").await;
        let (dev2, key2) = enroll_device(world2, &cookie2, &tenant2, "Site F546B", 0x76).await;
        let op_addr2 = world2.server.running.operator;
        let mut agent2 =
            connect_and_hello(world2.server.running.agent, &dev2, &key2, world2.now_ms(), journal.clone()).await;
        let job2 = create_ad_hoc_job_capped(world2, &cookie2, &tenant2, &dev2, "Write-Output f546b", 4096).await;
        let mut seq2 =
            start_job_on_agent(&world2.server, &cookie2, &tenant2, &mut agent2, &job2, world2.now_ms(), 2).await;

        let path2 = stream_path(&tenant2, &job2, "");
        let mut viewer2 = TestWsClient::connect_operator(op_addr2, CLIENT, &path2, &cookie2).await;
        assert!(matches!(recv_stream_frame(&mut viewer2).await, JobOutputStreamFrame::CaughtUp { next_offset: 0, .. }));

        // Negative control: rolled-back commit sends nothing spurious to viewer.
        *world2.state().0.output_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::RollbackAndError);
        agent2
            .send_agent_frame(
                seq2,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job2.clone(),
                    stream: Stream::Stdout,
                    offset: 0,
                    data: Bytes(b"rolled-back".to_vec()),
                }),
            )
            .await;
        let _ = agent2.expect_close(ownrmm_proto::channel::close::GOING_AWAY).await;
        drop(agent2);
        assert!(
            tokio::time::timeout(Duration::from_millis(200), viewer2.recv()).await.is_err(),
            "rolled-back output must never be sent to viewer"
        );

        // Uncertain commit (PG commits, reply lost): viewer receives chunk immediately despite 60 s recheck!
        let mut agent3 =
            connect_and_hello(world2.server.running.agent, &dev2, &key2, world2.now_ms(), journal.clone()).await;
        // Drain the PR-136 reconnect reminder for the running job (received == 0 before uncertain commit).
        assert!(matches!(
            agent3.recv_server_frame().await.frame,
            ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == job2 && r.received == 0
        ));
        seq2 = 2;
        *world2.state().0.output_commit_fault.lock().expect("fault") =
            Some(crate::channel::CommitFault::CommitThenError);
        agent3
            .send_agent_frame(
                seq2,
                None,
                AgentFrame::JobOutput(JobOutput {
                    job_id: job2.clone(),
                    stream: Stream::Stdout,
                    offset: 0,
                    data: Bytes(b"committed-0".to_vec()),
                }),
            )
            .await;
        let _ = agent3.expect_close(ownrmm_proto::channel::close::GOING_AWAY).await;
        drop(agent3);

        let p_uncertain = tokio::time::timeout(Duration::from_secs(2), recv_stream_frame(&mut viewer2))
            .await
            .expect("F546: uncertain output commit must wake viewer immediately via mark_refresh_needed");
        match p_uncertain {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 0);
                assert_eq!(decode_piece(&p.data_b64), b"committed-0");
            }
            other => panic!("expected Piece committed-0, got {other:?}"),
        }

        // Agent reconnects, receives reminder with received=11, resends offset 0 (duplicate -> ack received=11,
        // NOT republished), then sends offset 11.
        let mut agent4 = connect_and_hello(world2.server.running.agent, &dev2, &key2, world2.now_ms(), journal).await;
        assert!(matches!(
            agent4.recv_server_frame().await.frame,
            ServerFrame::JobOffer(JobOffer::Reminder(ref r)) if r.job_id == job2 && r.received == 11
        ));
        let mut seq4 = 2_u64;
        assert_eq!(send_chunk_and_wait_ack(&mut agent4, &mut seq4, &job2, 0, Stream::Stdout, b"committed-0").await, 11);
        assert_eq!(send_chunk_and_wait_ack(&mut agent4, &mut seq4, &job2, 11, Stream::Stdout, b"-next").await, 16);
        let p_next = tokio::time::timeout(Duration::from_secs(2), recv_stream_frame(&mut viewer2))
            .await
            .expect("next piece after resume");
        match p_next {
            JobOutputStreamFrame::Piece(p) => {
                assert_eq!(p.offset_bytes, 11);
                assert_eq!(decode_piece(&p.data_b64), b"-next");
            }
            other => panic!("expected Piece at offset 11 with zero duplicate of offset 0, got {other:?}"),
        }

        drop(viewer2);
        drop(agent4);
        owned2.stop().await;
    });
}
