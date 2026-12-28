//! Real-socket upgrade, candidate isolation, and active-server fencing tests (`TM-56`, `MT-23`, `MT-40`, `P1.9c`).

use std::time::Duration;

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::testing::{TestDatabase, run};
use ownrmm_db::{migrate_up_to, platform};
use ownrmm_proto::encoding::Id;

use super::client::{self, Payload, request};
use super::{AGENT_MARK, CLIENT, NO_DATABASE, OPERATOR_MARK, TestServer, config, quick_bounds};
use crate::log::{Captured, Log};
use crate::serve::{StartError, start, start_candidate};
use crate::state::{Bounds, Listener};

fn parsed_lines(captured: &Captured) -> Vec<serde_json::Value> {
    captured.lines().into_iter().map(|line| serde_json::from_str(&line).expect("json log line")).collect()
}

fn generous_bounds() -> Bounds {
    Bounds {
        health_timeout: Duration::from_secs(5),
        active_fence_timeout: Duration::from_secs(5),
        job_expiry_sweep_interval: Duration::from_secs(3600),
        job_reconcile_interval: Duration::from_secs(3600),
        ..quick_bounds()
    }
}

#[test]
fn tm_56_candidate_isolation_beside_active_server() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let web_url = database.web_url();
        let db = database.connect(2).await;

        // Seed one operator with a sealed TOTP seed so candidate mode proves sealing-key verification too.
        let keys = SealingKeys::parse(super::SEALING_KEYS).expect("keys");
        let op_id = Id::from_bytes([0x41; 16]);
        let mut ptx = platform::PlatformTx::begin(&db).await.expect("ptx");
        ptx.create_operator(&platform::NewOperator {
            id: op_id.clone(),
            email: "admin@example.test".to_owned(),
            display_name: "Admin".to_owned(),
            is_super_admin: true,
            created_ms: 1_750_000_000_000,
        })
        .await
        .expect("create op");
        let sealed = keys
            .seal(ownrmm_db::credentials::SealedPlace::OperatorTotpSeed, &op_id, [0x11; 24], &[0x22; 20])
            .expect("seal");
        ptx.set_totp(&op_id, &sealed, true, 1_750_000_000_000).await.expect("set totp");
        ptx.commit().await.expect("commit op");

        // Prepare a temporary OWNRMM_STATE_DIR owned by the active server.
        let state_path = std::env::temp_dir().join(format!("ownrmm-cand-iso-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&state_path);
        std::fs::create_dir_all(&state_path).expect("state dir");

        let mut active_cfg = config(&web_url, 4);
        active_cfg.state_dir = Some(state_path.clone());
        let active = TestServer::start_configured(&active_cfg, generous_bounds(), Vec::new(), Vec::new()).await;
        let epoch_before = active.running.state.0.presence.epoch().expect("active acquired presence_epoch");
        assert_eq!(database.listener_backend_count().await, 1, "active holds 1 LISTEN/fence connection");

        // Start a candidate BESIDE the active server using the same DB, proxy marks, sealing keys, and state_dir.
        let mut cand_cfg = config(&web_url, 10);
        cand_cfg.state_dir = Some(state_path.clone());
        let (cand_log, cand_captured) = Log::captured();
        let candidate = start_candidate(&cand_cfg, generous_bounds(), cand_log).await.expect("candidate starts");

        // 1. Candidate operator `/healthz` answers 200 with revision and `database: ok`, and requires proxy mark.
        let health =
            client::send(candidate.operator, &request("GET", "/healthz").mark(OPERATOR_MARK).from(CLIENT)).await;
        assert_eq!(health.status, 200);
        assert_eq!(health.all("cache-control"), ["no-store"]);
        let body: serde_json::Value = serde_json::from_slice(&health.body).expect("json");
        assert_eq!(body["status"], "ok");
        assert_eq!(body["database"], "ok");
        assert!(body["revision"].is_string());

        // Without proxy mark -> 403 on both candidate listeners (TM-48).
        assert_eq!(client::send(candidate.operator, &request("GET", "/healthz").from(CLIENT)).await.status, 403);
        assert_eq!(client::send(candidate.agent, &request("GET", "/healthz").from(CLIENT)).await.status, 403);

        // 2. Candidate agent listener answers 404 to EVERY path including enroll and WebSocket channel upgrade.
        for req in [
            request("GET", "/healthz"),
            request("POST", "/v1/agent/enroll").payload(Payload::Sized(b"{}".to_vec())),
            request("GET", "/v1/agent/channel")
                .header("connection", "Upgrade")
                .header("upgrade", "websocket")
                .header("sec-websocket-version", "13")
                .header("sec-websocket-key", "dGhlIHNhbXBsZSBub25jZQ=="),
        ] {
            let reply = client::send(candidate.agent, &req.mark(AGENT_MARK).from(CLIENT)).await;
            assert_eq!(reply.status, 404, "candidate agent listener must return 404");
            let err: serde_json::Value = serde_json::from_slice(&reply.body).expect("agent error json");
            assert_eq!(err["error"], "not_found");
        }

        // 3. Candidate operator listener answers 404 to ALL `/api/*` routes (no sign-in, no mutations, no reads).
        for req in [
            request("GET", "/api/v1/session"),
            request("POST", "/api/v1/session").origin(super::ORIGIN).payload(Payload::Sized(b"{}".to_vec())),
            request("GET", "/api/v1/tenants"),
            request("GET", "/api/v1/fleet/devices"),
        ] {
            let reply = client::send(candidate.operator, &req.mark(OPERATOR_MARK).from(CLIENT)).await;
            assert_eq!(reply.status, 404, "candidate operator listener must return 404 on /api/*");
        }

        // 4. Candidate did NOT advance presence_epoch, did NOT open a LISTEN connection, and started no sweeps.
        assert_eq!(candidate.state.0.presence.epoch(), None, "candidate must never acquire a presence epoch");
        assert_eq!(candidate.state.0.scheduler.listener_connects(), 0, "candidate must never open LISTEN");
        assert_eq!(candidate.state.0.scheduler.reconcile_count(), 0, "candidate must never reconcile jobs");
        assert!(!candidate.state.0.scheduler.is_startup_expiry_done(), "candidate must never run expiry sweep");
        assert_eq!(database.listener_backend_count().await, 1, "still only active server's LISTEN/fence connection");

        // Confirm DB `presence_epoch` itself was NOT incremented by the candidate.
        let epoch_after = ownrmm_db::cross_tenant::take_presence_epoch(&db).await.expect("probe epoch");
        assert_eq!(epoch_after, epoch_before + 1, "candidate must not have incremented platform_state.presence_epoch");

        // Confirm candidate logged `mode: "candidate"` and stops cleanly while active remains healthy.
        let started_line = parsed_lines(&cand_captured)
            .into_iter()
            .find(|line| line["event"] == "started")
            .expect("candidate started log");
        assert_eq!(started_line["mode"], "candidate");
        assert!(candidate.stop().await, "candidate drained cleanly");

        let active_health = active.via_proxy(Listener::Operator, request("GET", "/healthz")).await;
        assert_eq!(active_health.status, 200, "incumbent active server remains healthy after candidate stops");

        assert!(active.stop().await);
        db.close().await;
        let _ = std::fs::remove_dir_all(&state_path);
        database.destroy().await;
    });
}

#[test]
fn tm_56_candidate_fails_cleanly_on_old_schema_wrong_sealing_key_unreachable_db_or_quarantine() {
    run(async {
        // 1. Unreachable database -> CandidateNotReady.
        let bad_db_cfg = config(NO_DATABASE, 1);
        let (log, _) = Log::captured();
        let err = start_candidate(&bad_db_cfg, quick_bounds(), log)
            .await
            .expect_err("candidate must fail when DB is unreachable");
        assert!(matches!(err, StartError::CandidateNotReady(_)), "{err:?}");

        // 2. Old schema (0007 < 0009) -> CandidateNotReady.
        let Some(old_db) = TestDatabase::create_unmigrated().await else { return };
        migrate_up_to(&old_db.migration_url(), 7, Duration::from_secs(5)).await.expect("up to 7");
        let old_cfg = config(&old_db.web_url(), 1);
        let (log, _) = Log::captured();
        let err = start_candidate(&old_cfg, generous_bounds(), log)
            .await
            .expect_err("candidate must fail on schema behind 0009");
        assert!(matches!(err, StartError::CandidateNotReady(_)), "{err:?}");
        old_db.destroy().await;

        // 3. Wrong sealing key against populated operator_totp -> CandidateNotReady.
        let Some(database) = TestDatabase::create().await else { return };
        let db = database.connect(1).await;
        let good_keys = SealingKeys::parse(super::SEALING_KEYS).expect("good keys");
        let op_id = Id::from_bytes([0x42; 16]);
        let mut ptx = platform::PlatformTx::begin(&db).await.expect("ptx");
        ptx.create_operator(&platform::NewOperator {
            id: op_id.clone(),
            email: "seal@example.test".to_owned(),
            display_name: "Seal".to_owned(),
            is_super_admin: true,
            created_ms: 1_750_000_000_000,
        })
        .await
        .expect("op");
        let sealed = good_keys
            .seal(ownrmm_db::credentials::SealedPlace::OperatorTotpSeed, &op_id, [0x33; 24], &[0x44; 20])
            .expect("seal");
        ptx.set_totp(&op_id, &sealed, true, 1_750_000_000_000).await.expect("set totp");
        ptx.commit().await.expect("commit");
        db.close().await;

        let mut wrong_cfg = config(&database.web_url(), 1);
        wrong_cfg.sealing_keys = SealingKeys::parse(&format!("1:{}", "7c".repeat(32))).expect("wrong keys");
        let (log, _) = Log::captured();
        let err = start_candidate(&wrong_cfg, generous_bounds(), log)
            .await
            .expect_err("candidate must fail when sealing keys cannot open stored TOTP seeds");
        assert!(matches!(err, StartError::CandidateNotReady(_)), "{err:?}");

        // 4. Latched TM-53 quarantine -> Quarantined (without mutating state_dir).
        let q_path = std::env::temp_dir().join(format!("ownrmm-cand-q-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&q_path);
        let state_dir = ownrmm_db::recovery::StateDir::new(q_path.clone()).expect("state dir");
        state_dir
            .write_quarantine(&ownrmm_db::recovery::QuarantineState {
                reason: ownrmm_db::recovery::QuarantineReason::Restore,
                entered_at_ms: 1_750_000_000_000,
                watermark_seq: None,
                observed_seq: None,
            })
            .expect("write quarantine");
        let mut q_cfg = config(&database.web_url(), 1);
        q_cfg.state_dir = Some(q_path.clone());
        let (log, _) = Log::captured();
        let err = start_candidate(&q_cfg, generous_bounds(), log)
            .await
            .expect_err("candidate must refuse to start in TM-53 quarantine");
        assert!(matches!(err, StartError::Quarantined { .. }), "{err:?}");

        let _ = std::fs::remove_dir_all(&q_path);
        database.destroy().await;
    });
}

#[test]
fn tm_56_active_server_fences_successor_until_incumbent_stops_cleanly() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let web_url = database.web_url();

        // Start incumbent active server #1.
        let server1 = TestServer::start_sized(generous_bounds(), &web_url, 4, Vec::new(), Vec::new()).await;
        let epoch1 = server1.running.state.0.presence.epoch().expect("server1 epoch");

        // 1. A second active server with a short fence timeout MUST fail with ActiveFenceBusy without taking
        //    presence_epoch or disturbing server1.
        let short_bounds = Bounds { active_fence_timeout: Duration::from_millis(300), ..generous_bounds() };
        let cfg2 = config(&web_url, 4);
        let (log2, cap2) = Log::captured();
        let err = start(&cfg2, short_bounds, log2)
            .await
            .expect_err("second active server must fail while incumbent holds fence");
        assert!(matches!(err, StartError::ActiveFenceBusy), "{err:?}");
        let events2: Vec<String> =
            parsed_lines(&cap2).into_iter().filter_map(|l| l["event"].as_str().map(str::to_owned)).collect();
        assert!(events2.contains(&"active_fence_waiting".to_owned()), "{events2:?}");
        assert!(events2.contains(&"active_fence_busy".to_owned()), "{events2:?}");
        assert!(!events2.contains(&"listening".to_owned()), "fenced server must never bind listeners: {events2:?}");

        // 2. Start successor #3 concurrently with a 5 s fence timeout: it waits on the fence until server1
        //    stops cleanly, then acquires the fence and takes `epoch1 + 1` with zero dual-active overlap!
        let cfg3 = config(&web_url, 4);
        let (log3, cap3) = Log::captured();
        let bounds3 = generous_bounds();
        let start3 = tokio::spawn(async move { start(&cfg3, bounds3, log3).await });

        // Wait until server3 is observed waiting for the fence (never sleep and assume).
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            if parsed_lines(&cap3).iter().any(|l| l["event"] == "active_fence_waiting") {
                break;
            }
            assert!(tokio::time::Instant::now() < deadline, "server3 never logged active_fence_waiting");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(
            !parsed_lines(&cap3).iter().any(|l| l["event"] == "listening" || l["event"] == "presence_epoch"),
            "waiting successor must not bind listeners or advance presence_epoch while incumbent is alive"
        );

        // Stop incumbent cleanly: releases the PostgreSQL session advisory lock LAST.
        assert!(server1.stop().await);

        let server3 = start3.await.expect("join server3").expect("server3 starts after incumbent stops");
        let epoch3 = server3.state.0.presence.epoch().expect("server3 epoch");
        assert_eq!(epoch3, epoch1 + 1, "successor takes the very next presence epoch with zero gap or overlap");
        let health3 =
            client::send(server3.operator, &request("GET", "/healthz").mark(OPERATOR_MARK).from(CLIENT)).await;
        assert_eq!(health3.status, 200);

        assert!(server3.stop().await);
        database.destroy().await;
    });
}

/// `F265` (`P1.9c`, `TM-56`): once `acquire_active_fence` has observed `FenceAttempt::Busy` (proving an
/// incumbent active server holds the lock), a subsequent transient DB/network error must NEVER fall through
/// to unfenced `Ok(None)` startup; it must retry until deadline and fail with `StartError::ActiveFenceBusy`.
#[test]
fn tm_56_acquire_active_fence_never_falls_through_after_observing_busy() {
    run(async {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicBool, Ordering};
        use tokio::net::{TcpListener, TcpStream};

        let Some(database) = TestDatabase::create().await else { return };
        let web_url = database.web_url();

        // Start incumbent holding the active fence.
        let incumbent_cfg = config(&web_url, 4);
        let incumbent = TestServer::start_configured(&incumbent_cfg, generous_bounds(), Vec::new(), Vec::new()).await;

        // Parse real PostgreSQL host:port from `web_url` (`postgres://user:pass@host:port/db`).
        let after_at = web_url.split_once('@').expect("url has @").1;
        let (host_port, db_suffix) = after_at.split_once('/').expect("url has /");
        let pg_addr = if host_port.contains(':') { host_port.to_owned() } else { format!("{host_port}:5432") };
        let before_at = web_url.split_once('@').expect("url has @").0;

        // Start a loopback TCP proxy that forwards to PG while `allow_connect` is true, and immediately
        // closes incoming connections once `allow_connect` is flipped false.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind proxy");
        let proxy_addr = listener.local_addr().expect("proxy addr");
        let allow_connect = Arc::new(AtomicBool::new(true));
        let allow_bg = Arc::clone(&allow_connect);
        let pg_addr_bg = pg_addr.clone();
        let proxy_task = tokio::spawn(async move {
            loop {
                let Ok((mut inbound, _)) = listener.accept().await else { break };
                if !allow_bg.load(Ordering::Acquire) {
                    drop(inbound);
                    continue;
                }
                let target = pg_addr_bg.clone();
                tokio::spawn(async move {
                    if let Ok(mut outbound) = TcpStream::connect(&target).await {
                        let _ = tokio::io::copy_bidirectional(&mut inbound, &mut outbound).await;
                    }
                });
            }
        });

        let proxy_url = format!("{before_at}@{proxy_addr}/{db_suffix}");
        let mut successor_cfg = config(&proxy_url, 2);
        successor_cfg.agent_listen = "127.0.0.1:0".parse().expect("addr");
        successor_cfg.operator_listen = "127.0.0.1:0".parse().expect("addr");
        let bounds = Bounds { active_fence_timeout: Duration::from_millis(600), ..generous_bounds() };
        let (log, captured) = Log::captured();

        let start_handle = tokio::spawn(async move { start(&successor_cfg, bounds, log).await });

        // Wait until the successor observes `FenceAttempt::Busy` against the real incumbent.
        super::authority::until("active_fence_waiting logged", || {
            parsed_lines(&captured).iter().any(|l| l["event"] == "active_fence_waiting")
        })
        .await;

        // Inject transient DB/network errors after Busy was observed.
        allow_connect.store(false, Ordering::Release);

        let result = start_handle.await.expect("join successor");
        match result {
            Err(StartError::ActiveFenceBusy) => {}
            Ok(unfenced) => {
                let _ = unfenced.stop().await;
                panic!("F265: successor fell through to unfenced startup after observing Busy!");
            }
            Err(other) => panic!("expected ActiveFenceBusy, got {other:?}"),
        }

        proxy_task.abort();
        assert!(incumbent.stop().await);
        database.destroy().await;
    });
}
