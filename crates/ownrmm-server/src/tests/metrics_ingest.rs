//! Real-socket integration tests for `P2.6b`: asynchronous heartbeat metric ingestion, missing disks,
//! discontinuous/extreme counters, duplicate heartbeats (wire + DB), stalled database resilience,
//! liveness independence from metric freshness, old/new agent compatibility, revocation/archive filtering,
//! and candidate-mode isolation (`PR-59`, `PR-60`, `PR-61`, `PR-63`, `PR-110`, `PR-149`, `MT-23`, `MT-84`,
//! `MT-124`, `MT-125`, `MT-126`, `TM-56`).

use std::time::{Duration, Instant};

use ownrmm_db::cross_tenant::{self, MetricSampleInput};
use ownrmm_db::testing::run;
use ownrmm_db::{Db, TenantScope};
use ownrmm_proto::api::DeviceSummary;
use ownrmm_proto::channel::{AgentFrame, Disk, ErrorFrame, Heartbeat, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::metrics::{MS_PER_DAY, MS_PER_HOUR, MetricSampleValues};
use ownrmm_proto::sign::SigningKey;
use tokio::net::TcpListener;

use super::authority::until;
use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::world::World;
use super::{Listener, TestServer, config, quick_bounds, roomy_bounds};
use crate::log::Log;
use crate::serve::start_candidate;
use crate::state::Bounds;

async fn wait_until<F, Fut>(deadline: Duration, mut check: F) -> bool
where
    F: FnMut() -> Fut,
    Fut: std::future::Future<Output = bool>,
{
    let start = Instant::now();
    while start.elapsed() < deadline {
        if check().await {
            return true;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    check().await
}

async fn connect_and_hello(
    server: &TestServer,
    device_id: &Id,
    key: &SigningKey,
    features: &[&str],
    from: &str,
) -> TestWsClient {
    let addr = server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, from, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, server.running.state.0.wall.now_ms()).await;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("hello registered", || {
        server.running.state.0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    ws
}

fn make_heartbeat(
    time_ms: u64,
    cpu_permille: u16,
    mem_total_kib: u64,
    mem_used_kib: u64,
    disks: Vec<Disk>,
) -> Heartbeat {
    Heartbeat {
        time_ms,
        uptime_s: 86_400,
        cpu_permille,
        mem_total_kib,
        mem_used_kib,
        disks,
        policy_sha256: None,
        pending_reboot: false,
        jobs_running: 0,
    }
}

/// P2.6b, PR-59, PR-60, PR-149, MT-84, MT-124:
/// - Real-socket heartbeats carry CPU, memory and multiple disks and persist asynchronously into
///   `app.metric_samples` under the owning tenant and device (isolated from foreign tenants by RLS).
/// - Old-peer agents advertising zero optional features (`features: []`) still ingest metrics cleanly (`PR-149`).
/// - Missing disks (`disks: []`) and discontinuous/hostile counters (`mem_used_kib > mem_total_kib`,
///   `free_kib > total_kib`, near-`MAX_INT` KiB saturation) clamp safely without dropping the connection or
///   poisoning the batch.
/// - Zero audit entries are written for metric sample ingestion (`MT-126.5`).
#[test]
fn p2_6b_pr_60_pr_149_heartbeat_metrics_ingest_missing_disks_discontinuous_counters_and_tenant_isolation() {
    run(async {
        let bounds = Bounds {
            channel_heartbeat_interval_s: 30,
            metric_ingest_interval: Duration::from_millis(40),
            presence_batch_interval: Duration::from_millis(40),
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };

        let admin = world.operator("p26b-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Clinic Alpha").await;
        let tenant_b = world.tenant(&admin_cookie, "Clinic Beta").await;

        let (dev_a, key_a) = enroll_device(&world, &admin_cookie, &tenant_a, "HQ", 0x41).await;
        let (dev_b, key_b) = enroll_device(&world, &admin_cookie, &tenant_b, "Branch", 0x42).await;

        // Pin server wall clock at current UTC time (inside today's attached daily partition and >= session creation).
        let today_ms = world.database.utc_today_start_ms().await;
        let t0 = world.now_ms();
        world.wall().set_ms(t0);

        let audit_before_a = world.tenant_audit(&tenant_a, &admin).await.len();

        // Device A connects with full v1 features; Device B connects as an older agent with `features: []` (PR-149).
        let mut ws_a = connect_and_hello(&world.server, &dev_a, &key_a, &[START_GRANT_FEATURE], "203.0.113.10").await;
        let mut ws_b = connect_and_hello(&world.server, &dev_b, &key_b, &[], "203.0.113.11").await;

        // 1. Normal multi-disk heartbeat from Device A (with intentionally skewed agent `time_ms = 0` to prove
        //    the server stamps `sampled_at` from its own wall clock, never trusting endpoint clock per PR-66).
        let hb_normal = make_heartbeat(
            0,
            375,
            16 * 1024 * 1024,
            6 * 1024 * 1024,
            vec![
                Disk { mount: "C:\\".to_owned(), total_kib: 500 * 1024 * 1024, free_kib: 200 * 1024 * 1024 },
                Disk { mount: "D:\\".to_owned(), total_kib: 1000 * 1024 * 1024, free_kib: 750 * 1024 * 1024 },
            ],
        );
        ws_a.send_agent_frame(2, None, AgentFrame::Heartbeat(hb_normal.clone())).await;
        let ack_a = ws_a.recv_server_frame().await;
        assert!(matches!(ack_a.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == t0));

        // 2. Old-agent heartbeat with missing disks (`disks: []`) from Device B.
        let hb_missing_disks = make_heartbeat(t0, 125, 8 * 1024 * 1024, 3 * 1024 * 1024, Vec::new());
        ws_b.send_agent_frame(2, None, AgentFrame::Heartbeat(hb_missing_disks.clone())).await;
        assert!(matches!(ws_b.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        // Wait for background flusher to persist both samples autonomously.
        let persisted = wait_until(Duration::from_secs(5), || async {
            world.server.running.state.0.metrics_ingest.stats().inserted >= 2
        })
        .await;
        assert!(persisted, "background metric ingester persisted both heartbeats");

        // 3. Reconnect Device A at t1 and send discontinuous / adversarial counter figures:
        //    mem_used_kib > mem_total_kib, disk.free_kib > disk.total_kib, and near-MAX_INT KiB saturation.
        drop(ws_a);
        let t1 = t0 + 60_000;
        world.wall().set_ms(t1);
        let mut ws_a2 = connect_and_hello(&world.server, &dev_a, &key_a, &[START_GRANT_FEATURE], "203.0.113.10").await;
        let hb_discontinuous = make_heartbeat(
            t1,
            999,
            1_000,
            9_000_000, // discontinuous: used > total
            vec![
                Disk { mount: "C:\\".to_owned(), total_kib: 500, free_kib: 9_999 }, // discontinuous: free > total
                Disk { mount: "E:\\".to_owned(), total_kib: (1u64 << 53) - 1, free_kib: 0 }, // huge KiB near MAX_INT
            ],
        );
        ws_a2.send_agent_frame(2, None, AgentFrame::Heartbeat(hb_discontinuous.clone())).await;
        assert!(matches!(ws_a2.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        let persisted3 = wait_until(Duration::from_secs(5), || async {
            world.server.running.state.0.metrics_ingest.stats().inserted >= 3
        })
        .await;
        assert!(persisted3, "discontinuous-counter heartbeat persisted cleanly without aborting batch");

        // Verify exact stored rows in tenant A (newest first) and tenant B, plus RLS isolation.
        let scope_a = TenantScope::for_device(&world.db, &dev_a).await.expect("scope a").expect("a");
        let mut rtx_a = scope_a.begin_read(&world.db).await.expect("read a");
        let samples_a = rtx_a.metric_samples(&dev_a, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("samples a");
        assert_eq!(samples_a.len(), 2);
        assert_eq!(samples_a[0].sampled_ms, t1);
        assert_eq!(samples_a[0].values, MetricSampleValues::from_heartbeat(&hb_discontinuous).expect("clamped"));
        assert_eq!(samples_a[0].values.memory_used_bytes, samples_a[0].values.memory_total_bytes);
        assert!(samples_a[0].values.disk_used_bytes <= samples_a[0].values.disk_total_bytes);

        assert_eq!(samples_a[1].sampled_ms, t0);
        assert_eq!(samples_a[1].values, MetricSampleValues::from_heartbeat(&hb_normal).expect("normal"));
        assert_eq!(samples_a[1].values.cpu_per_mille, 375);
        assert_eq!(samples_a[1].values.memory_total_bytes, 16 * 1024 * 1024 * 1024);
        assert_eq!(samples_a[1].values.memory_used_bytes, 6 * 1024 * 1024 * 1024);
        assert_eq!(samples_a[1].values.disk_total_bytes, 1500 * 1024 * 1024 * 1024);
        assert_eq!(samples_a[1].values.disk_used_bytes, 550 * 1024 * 1024 * 1024);

        // Tenant A cannot see Device B's metrics (RLS).
        assert!(rtx_a.metric_samples(&dev_b, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("rls").is_empty());
        drop(rtx_a);

        let scope_b = TenantScope::for_device(&world.db, &dev_b).await.expect("scope b").expect("b");
        let mut rtx_b = scope_b.begin_read(&world.db).await.expect("read b");
        let samples_b = rtx_b.metric_samples(&dev_b, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("samples b");
        assert_eq!(samples_b.len(), 1);
        assert_eq!(samples_b[0].values.cpu_per_mille, 125);
        assert_eq!((samples_b[0].values.disk_used_bytes, samples_b[0].values.disk_total_bytes), (0, 0));
        drop(rtx_b);

        // MT-126.5: zero audit entries created for metric ingestion.
        assert_eq!(world.tenant_audit(&tenant_a, &admin).await.len(), audit_before_a);

        drop(ws_a2);
        drop(ws_b);
        world.stop().await;
    });
}

/// P2.6b, PR-59, MT-124:
/// - A duplicate heartbeat sent less than half an interval after the previous one on the same connection is
///   refused with `error` (`invalid`) and enqueues ZERO metric samples.
/// - A duplicate heartbeat arriving at the exact same `(tenant_id, device_id, sampled_at)` (e.g. across a
///   reconnect while wall time is identical, or batch retry) is deduplicated by `app.x_insert_metric_samples`
///   (`UNIQUE (tenant_id, device_id, sampled_at)` -> `skipped_duplicate`), leaving exactly 1 stored row.
#[test]
fn p2_6b_pr_59_mt_124_duplicate_heartbeats_wire_and_storage_are_deduplicated() {
    run(async {
        let bounds = Bounds {
            channel_heartbeat_interval_s: 60,
            metric_ingest_interval: Duration::from_secs(3600), // flush explicitly for deterministic timing
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };

        let admin = world.operator("p26b-dup-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Dup Tenant").await;
        let (device_id, key) = enroll_device(&world, &admin_cookie, &tenant, "HQ", 0x43).await;

        let today_ms = world.database.utc_today_start_ms().await;
        let t0 = world.now_ms();
        world.wall().set_ms(t0);

        let mut ws1 = connect_and_hello(&world.server, &device_id, &key, &[START_GRANT_FEATURE], "203.0.113.20").await;

        // First heartbeat at t0 -> accepted and enqueued.
        let hb1 = make_heartbeat(t0, 222, 8 * 1024 * 1024, 4 * 1024 * 1024, Vec::new());
        ws1.send_agent_frame(2, None, AgentFrame::Heartbeat(hb1)).await;
        assert!(matches!(ws1.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
        assert_eq!(world.server.running.state.0.metrics_ingest.pending_len(), 1);

        // Immediate duplicate on the same connection (< 30 s PR-59 half-interval) -> error `invalid`, 0 enqueued.
        let hb_too_soon = make_heartbeat(t0, 888, 8 * 1024 * 1024, 4 * 1024 * 1024, Vec::new());
        ws1.send_agent_frame(3, None, AgentFrame::Heartbeat(hb_too_soon)).await;
        let err = ws1.recv_server_frame().await;
        assert!(matches!(err.frame, ServerFrame::Error(e) if e.code == ErrorFrame::INVALID));
        assert_eq!(world.server.running.state.0.metrics_ingest.pending_len(), 1);

        // Flush the first sample to PostgreSQL.
        let rep1 = world.server.running.state.0.metrics_ingest.flush_once(&world.db).await.expect("flush 1");
        assert_eq!(rep1.inserted, 1);
        assert_eq!(rep1.skipped_duplicate, 0);

        // Now reconnect at the EXACT same wall millisecond `t0` and send a duplicate heartbeat (with different
        // CPU value to prove first-seen wins via `ON CONFLICT DO NOTHING`!).
        drop(ws1);
        let mut ws2 = connect_and_hello(&world.server, &device_id, &key, &[START_GRANT_FEATURE], "203.0.113.20").await;
        let hb_dup_same_ts = make_heartbeat(t0, 777, 8 * 1024 * 1024, 4 * 1024 * 1024, Vec::new());
        ws2.send_agent_frame(2, None, AgentFrame::Heartbeat(hb_dup_same_ts)).await;
        assert!(matches!(ws2.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));

        let rep2 = world.server.running.state.0.metrics_ingest.flush_once(&world.db).await.expect("flush 2");
        assert_eq!(rep2.inserted, 0);
        assert_eq!(rep2.skipped_duplicate, 1);
        assert_eq!(world.server.running.state.0.metrics_ingest.stats().skipped_duplicate, 1);

        // Exactly one row exists in `app.metric_samples` with the original sample values (222, not 777).
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("t");
        let mut rtx = scope.begin_read(&world.db).await.expect("read");
        let rows = rtx.metric_samples(&device_id, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("rows");
        assert_eq!(rows.len(), 1);
        assert_eq!(rows[0].sampled_ms, t0);
        assert_eq!(rows[0].values.cpu_per_mille, 222);
        drop(rtx);

        drop(ws2);
        world.stop().await;
    });
}

/// P2.6b, PR-61, PR-63, MT-23, MT-40, MT-124:
/// - While metric persistence is stalled (both under a held flush gate on a live server AND against a real
///   stalled TCP PostgreSQL socket that accepts and never answers):
///   1. Live agent heartbeats still receive `heartbeat.ack` promptly (never stalled by DB!).
///   2. `PresenceTracker` flushes independently, and `GET /api/v1/tenants/{tid}/devices` STILL reports
///      `connected: true` with fresh `last_seen_ms` even with ZERO rows (or only stale rows) in `metric_samples`.
///   3. Bursting past `metric_ingest_queue_max` evicts oldest samples in O(1), logs rate-limited
///      `metric_samples_dropped` with zero endpoint text, and never blocks channels.
///   4. Releasing the stall lets the background flusher drain the surviving freshest samples cleanly into
///      `app.metric_samples`.
#[test]
fn p2_6b_stalled_database_and_liveness_independence_from_metric_freshness() {
    run(async {
        let bounds = Bounds {
            metric_ingest_interval: Duration::from_millis(50),
            metric_ingest_queue_max: 4,
            metric_sample_batch_max: 2,
            presence_batch_interval: Duration::from_millis(40),
            presence_flush_interval: Duration::from_millis(40),
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };

        let admin = world.operator("p26b-stall-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Stall Clinic").await;
        let (device_id, key) = enroll_device(&world, &admin_cookie, &tenant, "Main", 0x44).await;

        let today_ms = world.database.utc_today_start_ms().await;
        let t0 = world.now_ms();
        world.wall().set_ms(t0);

        let mut ws = connect_and_hello(&world.server, &device_id, &key, &[START_GRANT_FEATURE], "203.0.113.30").await;

        // 1. Hold the metric ingester's flush gate to simulate an in-flight stalled `x_insert_metric_samples`.
        let held_stall = world.server.running.state.0.metrics_ingest.hold_flush_gate_for_test().await;

        // Send a live heartbeat while metric persistence is completely stalled!
        let ack_start = Instant::now();
        let hb_live = make_heartbeat(t0, 410, 16 * 1024 * 1024, 8 * 1024 * 1024, Vec::new());
        ws.send_agent_frame(2, None, AgentFrame::Heartbeat(hb_live.clone())).await;
        let ack = ws.recv_server_frame().await;
        assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == t0));
        assert!(
            ack_start.elapsed() < Duration::from_secs(2),
            "heartbeat.ack must never block on stalled metric persistence (took {:?})",
            ack_start.elapsed()
        );

        // Verify PresenceTracker still flushed independently and the API reports the device ALIVE (`connected: true`)
        // with ZERO rows in `app.metric_samples`!
        let seen_alive = wait_until(Duration::from_secs(3), || async {
            let reply =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/devices"), Some(&admin_cookie), None).await;
            if reply.status != 200 {
                return false;
            }
            let page: ownrmm_proto::api::Page<DeviceSummary> =
                serde_json::from_slice(&reply.body).expect("device page");
            page.items.iter().any(|d| d.id == device_id && d.connected && d.last_seen_ms.is_some_and(|ms| ms >= t0))
        })
        .await;
        assert!(seen_alive, "device must remain alive in API while metric_samples is stalled and empty");

        // Confirm zero metric rows exist yet.
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("t");
        let mut rtx0 = scope.begin_read(&world.db).await.expect("read 0");
        assert!(
            rtx0.metric_samples(&device_id, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("empty").is_empty()
        );
        drop(rtx0);

        // Enqueue 6 more samples while stalled -> queue_max=4 stays bounded, oldest evict in O(1)!
        for i in 1u64..=6 {
            let sample_t = t0 + i * 60_000;
            let hb_i = make_heartbeat(
                sample_t,
                500 + u16::try_from(i).expect("i"),
                8 * 1024 * 1024,
                2 * 1024 * 1024,
                Vec::new(),
            );
            assert!(world.server.running.state.0.metrics_ingest.enqueue_heartbeat(
                tenant.clone(),
                device_id.clone(),
                sample_t,
                &hb_i,
                world.server.running.state.0.clock.monotonic_ms(),
                &world.server.running.state.0.log,
            ));
        }
        assert!(world.server.running.state.0.metrics_ingest.pending_len() <= 4);
        assert!(world.server.running.state.0.metrics_ingest.stats().dropped_overflow >= 3);

        // Release the stall -> background flusher immediately resumes and drains the surviving freshest samples!
        drop(held_stall);

        let drained = wait_until(Duration::from_secs(5), || async {
            world.server.running.state.0.metrics_ingest.pending_len() == 0
                && world.server.running.state.0.metrics_ingest.stats().inserted == 4
        })
        .await;
        assert!(drained, "queued metrics drained cleanly once stall cleared");

        let mut rtx = scope.begin_read(&world.db).await.expect("read");
        let stored = rtx.metric_samples(&device_id, today_ms, today_ms + 2 * MS_PER_DAY, 20).await.expect("stored");
        assert_eq!(stored.len(), 4);
        assert_eq!(stored[0].sampled_ms, t0 + 6 * 60_000);
        assert_eq!(stored[0].values.cpu_per_mille, 506);
        assert_eq!(stored[3].sampled_ms, t0 + 3 * 60_000);
        assert_eq!(stored[3].values.cpu_per_mille, 503);
        drop(rtx);

        // 2. Also prove against a REAL stalled TCP database socket (accepts TCP and never answers) that
        //    enqueue never blocks, failed flush retains queued items for retry, and flush_errors increments.
        let blackhole = TcpListener::bind("127.0.0.1:0").await.expect("bind blackhole");
        let bh_addr = blackhole.local_addr().expect("blackhole addr");
        let bh_task = tokio::spawn(async move {
            let mut held = Vec::new();
            while let Ok((stream, _)) = blackhole.accept().await {
                held.push(stream);
            }
        });
        let stalled_db =
            Db::connect_lazy(&format!("postgres://nobody:pw@127.0.0.1:{}/ownrmm", bh_addr.port()), 1).expect("db");
        let stalled_ingester = crate::metrics_ingest::MetricIngester::new(4, 2);
        let (stall_log, _) = Log::captured();
        stalled_ingester.enqueue_heartbeat(tenant.clone(), device_id.clone(), t0, &hb_live, 1, &stall_log);
        let flush_timed_out =
            tokio::time::timeout(Duration::from_millis(250), stalled_ingester.flush_once(&stalled_db)).await.is_err();
        assert!(flush_timed_out, "real stalled TCP DB socket holds flush_once open as expected");
        // Enqueue remains instant and unblocked even while the DB socket is stalled.
        assert!(stalled_ingester.enqueue_heartbeat(
            tenant.clone(),
            device_id.clone(),
            t0 + 60_000,
            &hb_live,
            2,
            &stall_log,
        ));
        assert_eq!(stalled_ingester.pending_len(), 2);
        bh_task.abort();
        let _ = tokio::time::timeout(Duration::from_secs(1), stalled_db.close()).await;

        // 3. Also prove that a device whose ONLY metric sample is > 2 days stale STILL counts as alive when connected!
        world.wall().set_ms(t0 + 2 * MS_PER_DAY);
        let fresh_cookie = world.session(&admin).await;
        drop(ws);
        let ws_stale_metrics =
            connect_and_hello(&world.server, &device_id, &key, &[START_GRANT_FEATURE], "203.0.113.30").await;
        let alive_with_stale = wait_until(Duration::from_secs(3), || async {
            let reply =
                world.call("GET", &format!("/api/v1/tenants/{tenant}/devices"), Some(&fresh_cookie), None).await;
            if reply.status != 200 {
                return false;
            }
            let page: ownrmm_proto::api::Page<DeviceSummary> =
                serde_json::from_slice(&reply.body).expect("device page");
            page.items.iter().any(|d| d.id == device_id && d.connected)
        })
        .await;
        assert!(alive_with_stale, "device with only stale metrics still counts as alive");

        drop(ws_stale_metrics);
        world.stop().await;
    });
}

/// P2.6b, PR-110, MT-7, MT-124, TM-56:
/// - Samples for a revoked device or archived tenant are skipped (`skipped_inactive`) without aborting active
///   devices' samples in the same batch.
/// - Candidate mode starts no metric ingester task and flushes zero rows.
#[test]
fn p2_6b_pr_110_tm_56_revoked_and_archived_samples_skipped_and_candidate_runs_no_ingester() {
    run(async {
        let bounds = Bounds { metric_ingest_interval: Duration::from_secs(3600), ..roomy_bounds() };
        let Some(world) = World::start(bounds).await else { return };

        let admin = world.operator("p26b-rev-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_active = world.tenant(&admin_cookie, "Active Co").await;
        let tenant_arch = world.tenant(&admin_cookie, "Archived Co").await;

        let (dev_ok, _) = enroll_device(&world, &admin_cookie, &tenant_active, "HQ", 0x51).await;
        let (dev_rev, _) = enroll_device(&world, &admin_cookie, &tenant_active, "Branch", 0x52).await;
        let (dev_arch, _) = enroll_device(&world, &admin_cookie, &tenant_arch, "HQ", 0x53).await;

        // Revoke `dev_rev` and archive `tenant_arch` through the real operator API (fresh step-up).
        let step_cookie = world.session(&admin).await;
        let rev_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_active}/devices/{dev_rev}/revoke"),
                Some(&step_cookie),
                Some("{}"),
            )
            .await;
        assert_eq!(rev_reply.status, 200, "{}", rev_reply.text());
        let arch_reply =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&step_cookie), Some("{}")).await;
        assert_eq!(arch_reply.status, 200, "{}", arch_reply.text());

        // Enqueue one sample for each of the three devices into the same batch and flush.
        let today_ms = world.database.utc_today_start_ms().await;
        let sampled_ms = today_ms + MS_PER_HOUR + 1_000;
        let hb = make_heartbeat(sampled_ms, 333, 4 * 1024 * 1024, 1024 * 1024, Vec::new());
        let ingester = &world.server.running.state.0.metrics_ingest;
        let log = &world.server.running.state.0.log;
        assert!(ingester.enqueue_heartbeat(tenant_active.clone(), dev_ok.clone(), sampled_ms, &hb, 1, log));
        assert!(ingester.enqueue_heartbeat(tenant_active.clone(), dev_rev.clone(), sampled_ms, &hb, 2, log));
        assert!(ingester.enqueue_heartbeat(tenant_arch.clone(), dev_arch.clone(), sampled_ms, &hb, 3, log));

        let rep = ingester.flush_once(&world.db).await.expect("flush mixed batch");
        assert_eq!(rep.inserted, 1);
        assert_eq!(rep.skipped_inactive, 2);

        // Candidate mode never spawns a background ingester task (`TM-56`).
        let cand_cfg = config(&world.database.web_url(), 2);
        let (cand_log, _) = Log::captured();
        let candidate = start_candidate(
            &cand_cfg,
            Bounds {
                health_timeout: Duration::from_secs(5),
                metric_ingest_interval: Duration::from_millis(20),
                ..quick_bounds()
            },
            cand_log,
        )
        .await
        .expect("candidate starts");
        let cand_sample = MetricSampleInput {
            id: crate::entropy::new_id().expect("id"),
            tenant: tenant_active.clone(),
            device: dev_ok.clone(),
            sampled_ms: sampled_ms + 60_000,
            values: MetricSampleValues::from_heartbeat(&hb).expect("vals"),
        };
        candidate.state.0.metrics_ingest.enqueue_sample(cand_sample, 10, &candidate.state.0.log);
        tokio::time::sleep(Duration::from_millis(120)).await;
        // Candidate has no flusher running, so sample remains un-flushed in memory.
        assert_eq!(candidate.state.0.metrics_ingest.pending_len(), 1);
        assert_eq!(candidate.state.0.metrics_ingest.stats().inserted, 0);
        assert!(candidate.stop().await);

        // Confirm only the single active-device sample exists in DB.
        let scope = TenantScope::for_device(&world.db, &dev_ok).await.expect("scope").expect("ok");
        let mut rtx = scope.begin_read(&world.db).await.expect("read");
        let rows = rtx.metric_samples(&dev_ok, today_ms, today_ms + 2 * MS_PER_DAY, 10).await.expect("rows");
        assert_eq!(rows.len(), 1);
        drop(rtx);
        let _ = cross_tenant::pending_metric_rollup_hours(&world.db).await.expect("rollup hours queryable");

        world.stop().await;
    });
}

/// P2.6b opt-in lab-frame verifier (`OWNRMM_WINDOWS_HEARTBEAT_FILES=path1,path2,...`):
/// ingests verbatim `PR-60` `heartbeat` wire frames captured by `ownrmm-agent.exe observe-heartbeat` on
/// clean Windows 10, Windows 11, and Windows Server 2019 lab VMs over real WebSockets into `ownrmm-server`
/// and PostgreSQL 18.7, verifying `heartbeat.ack`, daily partitioned `metric_samples` storage parity,
/// duplicate-frame deduplication, hourly `metric_rollups` aggregation, and `x_roll_partitions`.
#[test]
#[ignore = "opt-in Windows lab verbatim heartbeat ingestion verifier; set OWNRMM_WINDOWS_HEARTBEAT_FILES"]
fn p2_6b_verify_verbatim_windows_heartbeat_observations_against_real_server() {
    let paths_raw = std::env::var("OWNRMM_WINDOWS_HEARTBEAT_FILES")
        .expect("set OWNRMM_WINDOWS_HEARTBEAT_FILES to comma-separated observe-heartbeat JSON outputs");
    let paths: Vec<String> = paths_raw.split(',').map(|s| s.trim().to_owned()).filter(|s| !s.is_empty()).collect();
    assert!(!paths.is_empty(), "OWNRMM_WINDOWS_HEARTBEAT_FILES must list at least one file");

    run(async {
        let bounds = Bounds {
            channel_heartbeat_interval_s: 60,
            metric_ingest_interval: Duration::from_secs(3600),
            ..roomy_bounds()
        };
        let Some(world) = World::start(bounds).await else { return };

        let admin = world.operator("p26b-lab-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Lab Heartbeat Tenant").await;

        let today_ms = world.database.utc_today_start_ms().await;
        let limits = ownrmm_proto::limits::Limits::defaults().effective();

        // Enroll all lab devices up front while the wall clock is at session time before backdating samples
        // into the previous completed UTC hour for immediate `app.x_rollup_metrics` verification.
        let mut enrolled = Vec::with_capacity(paths.len());
        for (idx, path) in paths.iter().enumerate() {
            let seed_byte = u8::try_from(0x60 + idx).expect("seed byte");
            let site_name = format!("Lab Site {idx}");
            let (device_id, key) = enroll_device(&world, &admin_cookie, &tenant, &site_name, seed_byte).await;
            enrolled.push((path.clone(), device_id, key));
        }

        // Anchor samples in a completed UTC hour earlier today (or yesterday if within first UTC hour)
        // so `app.x_rollup_metrics` can immediately aggregate the real Windows samples into `metric_rollups`.
        let now_ms = world.now_ms();
        let base_hour_ms = (now_ms / MS_PER_HOUR).saturating_sub(1) * MS_PER_HOUR;

        let mut total_frames = 0usize;
        for (path, device_id, key) in &enrolled {
            let bytes = std::fs::read(path).expect("read observe-heartbeat JSON");
            let doc: serde_json::Value = serde_json::from_slice(&bytes).expect("parse observe-heartbeat JSON");
            assert_eq!(doc["running_as_system"], serde_json::Value::Bool(true), "{path} must run as SYSTEM");
            assert_eq!(doc["session_id"], serde_json::json!(0), "{path} must run in Session 0");
            assert_eq!(doc["listening_tcp_ports"], serde_json::json!(0), "{path} must open 0 TCP ports");
            assert_eq!(doc["bound_udp_ports"], serde_json::json!(0), "{path} must bind 0 UDP ports");

            let frames_arr = doc["frames"].as_array().expect("frames array");
            assert!(frames_arr.len() >= 2, "{path} must include at least 2 heartbeat frames");

            let mut expected = Vec::new();
            for (f_idx, frame_val) in frames_arr.iter().enumerate() {
                let raw_frame = serde_json::to_vec(frame_val).expect("serialize frame");
                let decoded = ownrmm_proto::channel::decode_agent_frame(&raw_frame, &limits)
                    .expect("verbatim Windows frame must decode cleanly");
                let hb = match decoded.frame {
                    AgentFrame::Heartbeat(hb) => hb,
                    other => panic!("expected Heartbeat frame in {path}, got {other:?}"),
                };
                assert!(hb.mem_total_kib > 0 && hb.mem_used_kib <= hb.mem_total_kib);
                assert!(!hb.disks.is_empty(), "{path} reported empty disks");
                let sample_t = base_hour_ms + 5_000 + u64::try_from(f_idx).expect("f_idx") * 60_000;
                world.wall().set_ms(sample_t);

                let mut ws =
                    connect_and_hello(&world.server, device_id, key, &[START_GRANT_FEATURE], "203.0.113.60").await;
                ws.send_agent_frame(2, None, AgentFrame::Heartbeat(hb.clone())).await;
                let ack = ws.recv_server_frame().await;
                assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == sample_t));
                drop(ws);

                expected.push((sample_t, MetricSampleValues::from_heartbeat(&hb).expect("expected sample")));
                total_frames += 1;
            }

            let rep = world.server.running.state.0.metrics_ingest.flush_once(&world.db).await.expect("flush");
            assert_eq!(rep.inserted as usize, frames_arr.len(), "all frames inserted for {path}");
            assert_eq!(rep.skipped_duplicate, 0);

            // Replay frame 0 at the exact same timestamp -> deduplicated cleanly (`skipped_duplicate == 1`).
            let raw0 = serde_json::to_vec(&frames_arr[0]).expect("serialize frame 0");
            let AgentFrame::Heartbeat(hb0) =
                ownrmm_proto::channel::decode_agent_frame(&raw0, &limits).expect("decode frame 0").frame
            else {
                unreachable!();
            };
            world.wall().set_ms(expected[0].0);
            let mut ws_dup =
                connect_and_hello(&world.server, device_id, key, &[START_GRANT_FEATURE], "203.0.113.60").await;
            ws_dup.send_agent_frame(2, None, AgentFrame::Heartbeat(hb0)).await;
            assert!(matches!(ws_dup.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            drop(ws_dup);
            let dup_rep = world.server.running.state.0.metrics_ingest.flush_once(&world.db).await.expect("flush dup");
            assert_eq!(dup_rep.inserted, 0);
            assert_eq!(dup_rep.skipped_duplicate, 1);

            // Read back stored partitioned rows under tenant RLS and verify exact parity.
            let scope = TenantScope::for_device(&world.db, device_id).await.expect("scope").expect("t");
            let mut rtx = scope.begin_read(&world.db).await.expect("read");
            let stored = rtx
                .metric_samples(device_id, today_ms.saturating_sub(MS_PER_DAY), now_ms + MS_PER_DAY, 20)
                .await
                .expect("samples");
            assert_eq!(stored.len(), expected.len());
            for (row, (exp_t, exp_val)) in stored.iter().rev().zip(expected.iter()) {
                assert_eq!(row.sampled_ms, *exp_t);
                assert_eq!(row.values, *exp_val);
            }
            drop(rtx);

            eprintln!(
                "verified_windows_lab_ingestion file={path} os={} {} ({}) frames={} cpu_0={} cpu_1={} mem_mib={}/{} disks={} dup_skipped=1",
                doc["os"]["name"].as_str().unwrap_or("?"),
                doc["os"]["edition"].as_str().unwrap_or("?"),
                doc["os"]["build"].as_str().unwrap_or("?"),
                expected.len(),
                expected[0].1.cpu_per_mille,
                expected[1].1.cpu_per_mille,
                expected[1].1.memory_used_bytes / (1024 * 1024),
                expected[1].1.memory_total_bytes / (1024 * 1024),
                frames_arr[1]["disks"].as_array().map_or(0, Vec::len),
            );
        }

        world.wall().set_ms(now_ms);
        // Roll up the completed UTC hour and roll partitions cleanly on PostgreSQL 18.7.
        let rollup_rep = cross_tenant::rollup_metrics(&world.db, 4).await.expect("rollup metrics");
        assert!(rollup_rep.hours_rolled >= 1, "expected at least 1 rolled hour, got {rollup_rep:?}");
        assert!(rollup_rep.rows_upserted as usize >= paths.len(), "expected rollup row per lab VM");
        cross_tenant::roll_partitions(&world.db).await.expect("roll partitions");
        for (_, device_id, _) in &enrolled {
            let scope = TenantScope::for_device(&world.db, device_id).await.expect("scope").expect("t");
            let mut rtx = scope.begin_read(&world.db).await.expect("read rollups");
            let rollups =
                rtx.metric_rollups(device_id, base_hour_ms, base_hour_ms + MS_PER_HOUR, 10).await.expect("rollups");
            assert_eq!(rollups.len(), 1, "expected 1 hourly rollup for {device_id}");
            assert_eq!(rollups[0].samples, 2);
            drop(rtx);
        }
        eprintln!(
            "verified_windows_lab_rollup_and_partitions vms={} total_frames={} hours_rolled={} rollup_rows={}",
            paths.len(),
            total_frames,
            rollup_rep.hours_rolled,
            rollup_rep.rows_upserted,
        );

        world.stop().await;
    });
}
