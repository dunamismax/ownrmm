//! Real-socket integration tests for `P6.3b` (`MT-315`–`MT-318`, `TM-34`, `TM-47`, `TM-48`, `TM-56`):
//! dedicated loopback-only `/metrics` listener, HTTP check precedence, local header-stall defense,
//! candidate-mode isolation, live queue/partition/connection-budget/stage-full metrics, bounded
//! stalled-database recovery, strict label hygiene, and real end-to-end external probe delivery.

use std::collections::BTreeMap;
use std::process::Command;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use ownrmm_db::testing::TestDatabase;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::client::{Payload, send};
use super::*;
use crate::metrics_export::PROMETHEUS_CONTENT_TYPE;
use crate::serve::{start, start_candidate};

fn parse_metrics(body: &str) -> BTreeMap<String, f64> {
    let mut out = BTreeMap::new();
    for line in body.lines() {
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let (key, val) = line.split_once(' ').unwrap_or_else(|| panic!("invalid metric line: {line}"));
        let parsed: f64 = val.parse().unwrap_or_else(|e| panic!("non-numeric metric value on `{line}`: {e}"));
        assert!(parsed.is_finite(), "non-finite metric value on `{line}`");
        assert!(out.insert(key.to_owned(), parsed).is_none(), "duplicate metric series `{key}`");
    }
    out
}

/// Minimal loopback HTTP/1.1 receiver simulating an external ntfy endpoint completely outside `ownrmm-server`.
async fn spawn_external_receiver()
-> (std::net::SocketAddr, Arc<Mutex<Vec<(String, String)>>>, tokio::task::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind external receiver");
    let addr = listener.local_addr().expect("receiver addr");
    let received: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let store = received.clone();
    let task = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let store = store.clone();
            tokio::spawn(async move {
                let mut buf = Vec::with_capacity(4_096);
                let mut chunk = [0u8; 1_024];
                let mut header_end = None;
                let mut content_len = 0usize;
                loop {
                    let Ok(n) = stream.read(&mut chunk).await else { return };
                    if n == 0 {
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                    if header_end.is_none()
                        && let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n")
                    {
                        header_end = Some(pos + 4);
                        let head = String::from_utf8_lossy(&buf[..pos]);
                        for line in head.lines() {
                            if let Some((k, v)) = line.split_once(':')
                                && k.eq_ignore_ascii_case("content-length")
                            {
                                content_len = v.trim().parse().unwrap_or(0);
                            }
                        }
                    }
                    if let Some(end) = header_end
                        && buf.len() >= end + content_len
                    {
                        break;
                    }
                }
                if let Some(end) = header_end {
                    let head = String::from_utf8_lossy(&buf[..end]);
                    let mut title = String::new();
                    for line in head.lines() {
                        if let Some((k, v)) = line.split_once(':')
                            && k.eq_ignore_ascii_case("title")
                        {
                            title = v.trim().to_owned();
                        }
                    }
                    let body = String::from_utf8_lossy(&buf[end..buf.len().min(end + content_len)]).into_owned();
                    store.lock().expect("lock").push((title, body));
                }
                let _ = stream.write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok").await;
            });
        }
    });
    (addr, received, task)
}

#[test]
fn mt_315_metrics_listener_isolation_http_rules_local_dos_defense_and_candidate_mode() {
    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut cfg = config(&database.web_url(), POOL);
        cfg.metrics_listen = Some(any_port());
        let (log, _captured) = Log::captured();
        let running = start(&cfg, quick_bounds(), log).await.expect("active server with metrics");
        let metrics_addr = running.metrics.expect("metrics listener bound in active mode");

        // 1. Neither agent nor operator listener serves `/metrics` (D-16, TM-12, MT-80).
        let agent_reply = send(running.agent, &get("/metrics").mark(AGENT_MARK).from(CLIENT)).await;
        assert_eq!(agent_reply.status, 404);
        let operator_reply = send(running.operator, &get("/metrics").mark(OPERATOR_MARK).from(CLIENT)).await;
        assert_eq!(operator_reply.status, 404);

        // 2. GET /metrics and HEAD /metrics succeed directly on loopback without proxy headers.
        let reply = send(metrics_addr, &get("/metrics")).await;
        assert_eq!(reply.status, 200);
        assert_eq!(reply.header("content-type"), Some(PROMETHEUS_CONTENT_TYPE));
        assert_eq!(reply.header("connection"), Some("close"));
        assert_baseline_headers(&reply);
        assert_eq!(reply.all("cache-control"), ["no-store"]);
        assert!(reply.text().contains("ownrmm_up 1\n"));

        let head = send(metrics_addr, &request("HEAD", "/metrics")).await;
        assert_eq!((head.status, head.body.len()), (200, 0));
        assert_eq!(head.header("content-type"), Some(PROMETHEUS_CONTENT_TYPE));
        assert_baseline_headers(&head);

        // 3. Exact HTTP check precedence (`MT-315.4`): 413 -> 404 -> 405 -> 400.
        let too_large =
            send(metrics_addr, &request("POST", "/unknown").payload(Payload::Sized(b"hello".to_vec()))).await;
        assert_eq!(too_large.status, 413);
        assert_baseline_headers(&too_large);

        let chunked =
            send(metrics_addr, &request("GET", "/metrics").payload(Payload::Chunked(vec![b"x".to_vec()]))).await;
        assert_eq!(chunked.status, 413);
        assert_baseline_headers(&chunked);

        for path in ["/", "/healthz", "/metrics/extra", "/api/v1/session"] {
            let r = send(metrics_addr, &get(path)).await;
            assert_eq!(r.status, 404, "{path}");
            assert_baseline_headers(&r);
        }

        let wrong_method = send(metrics_addr, &request("POST", "/metrics")).await;
        assert_eq!(wrong_method.status, 405);
        assert_eq!(wrong_method.header("allow"), Some("GET, HEAD"));
        assert_baseline_headers(&wrong_method);

        for query_path in ["/metrics?foo=1", "/metrics?"] {
            let bad_q = send(metrics_addr, &get(query_path)).await;
            assert_eq!(bad_q.status, 400, "{query_path}");
            assert_baseline_headers(&bad_q);
        }

        // 4. Local-DoS defense (`C-2`, `TM-48`): holding `metrics_waiting` (4) idle sockets that send 0 bytes
        //    leaves accept capacity open (`metrics_connections = 8 > 4`) and a 5th scrape succeeds promptly.
        let mut stallers = Vec::new();
        for _ in 0..4 {
            stallers.push(TcpStream::connect(metrics_addr).await.expect("connect staller"));
        }
        let ok_under_stall = send(metrics_addr, &get("/metrics")).await;
        assert_eq!(ok_under_stall.status, 200);
        drop(stallers);

        // 5. Candidate mode beside the active server validates `metrics_listen` but NEVER binds it (`TM-56`).
        let mut cand_cfg = config(&database.web_url(), 1);
        cand_cfg.metrics_listen = Some(metrics_addr);
        let (cand_log, _) = Log::captured();
        let candidate = start_candidate(&cand_cfg, quick_bounds(), cand_log)
            .await
            .expect("candidate starts beside active without colliding on metrics port");
        assert_eq!(candidate.metrics, None);
        assert!(candidate.stop().await);

        assert!(running.stop().await);
        database.destroy().await;
    });
}

#[test]
fn mt_316_mt_317_live_metrics_cover_queues_partitions_budget_stalled_db_and_label_hygiene() {
    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut cfg = config(&database.web_url(), POOL);
        cfg.metrics_listen = Some(any_port());
        let bounds = Bounds {
            partition_roll_interval: Duration::from_secs(24 * 60 * 60),
            delivery_sweep_interval: Duration::from_secs(3_600),
            job_reconcile_interval: Duration::from_secs(3_600),
            job_expiry_sweep_interval: Duration::from_secs(3_600),
            ..quick_bounds()
        };
        let (log, captured) = Log::captured();
        let running = start(&cfg, bounds, log).await.expect("active server");
        let metrics_addr = running.metrics.expect("metrics listener");

        // 1. Initial healthy scrape after startup partition roll.
        let body = send(metrics_addr, &get("/metrics")).await.text();
        let m = parse_metrics(&body);
        assert_eq!(m["ownrmm_up"], 1.0);
        assert_eq!(m["ownrmm_database_up"], 1.0);
        assert!(
            m["ownrmm_database_pool_connections{state=\"active\"}"]
                + m["ownrmm_database_pool_connections{state=\"idle\"}"]
                <= f64::from(POOL)
        );
        assert_eq!(m["ownrmm_database_pool_connections{state=\"max\"}"], f64::from(POOL));
        assert_eq!(m["ownrmm_agent_connections_active"], 0.0);
        assert_eq!(m["ownrmm_agent_connections_max"], 8_192.0);
        assert_eq!(m["ownrmm_agent_connection_budget_ratio"], 0.0);
        assert_eq!(m["ownrmm_job_queue_depth"], 0.0);
        assert_eq!(m["ownrmm_job_queue_oldest_age_seconds"], 0.0);
        assert_eq!(m["ownrmm_alert_delivery_queue_depth"], 0.0);
        assert_eq!(m["ownrmm_alert_delivery_oldest_age_seconds"], 0.0);
        assert!(m["ownrmm_partition_roll_last_success_timestamp_seconds"] > 1_700_000_000.0);
        assert!(m["ownrmm_partition_roll_age_seconds"] < 10.0);
        assert_eq!(m["ownrmm_partition_roll_failures_total"], 0.0);

        // 2. Open TCP connection on agent listener -> active count = 1, budget ratio > 0 (no off-by-one!).
        let agent_conn = TcpStream::connect(running.agent).await.expect("agent socket");
        let started = Instant::now();
        loop {
            let snap = parse_metrics(&send(metrics_addr, &get("/metrics")).await.text());
            if snap["ownrmm_agent_connections_active"] >= 1.0 {
                assert!(snap["ownrmm_agent_connection_budget_ratio"] > 0.0);
                break;
            }
            assert!(started.elapsed() < Duration::from_secs(2), "agent_connections_active never rose: {snap:?}");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(agent_conn);

        // 3. Wait for the startup maintenance pass to settle so it cannot race our clock advance,
        //    then delay partition roll via monotonic clock -> age exceeds 26h; re-running roll resets age.
        let wait_start = Instant::now();
        while running.state.0.metrics_maintenance.daily_passes_completed() < 1 {
            assert!(wait_start.elapsed() < Duration::from_secs(5), "startup maintenance pass did not finish");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        running.state.0.clock.advance_ms(27 * 3_600 * 1_000);
        let delayed = parse_metrics(&send(metrics_addr, &get("/metrics")).await.text());
        assert!(delayed["ownrmm_partition_roll_age_seconds"] >= 27.0 * 3_600.0, "{delayed:?}");
        let (_tx, stop_rx) = tokio::sync::watch::channel(false);
        crate::metrics_maintenance::run_full_maintenance_pass(&running.state.0, &stop_rx)
            .await
            .expect("full maintenance pass");
        let recovered_part = parse_metrics(&send(metrics_addr, &get("/metrics")).await.text());
        assert!(recovered_part["ownrmm_partition_roll_age_seconds"] < 10.0, "{recovered_part:?}");

        // 4. Seed realistic tenant, connected device, operator, queued job, alert delivery, and route;
        //    verify queue depth/age accuracy AND strict label hygiene (zero IDs, hostnames, emails, secrets!).
        let (op_id, tenant_id, site_id, dev_id, alert_id, route_id) =
            database.seed_aged_service_queues(0xcc, 1_200, 450).await;

        let queued_body = send(metrics_addr, &get("/metrics")).await.text();
        let qm = parse_metrics(&queued_body);
        assert_eq!(qm["ownrmm_job_queue_depth"], 1.0);
        assert!(qm["ownrmm_job_queue_oldest_age_seconds"] >= 1_190.0, "{qm:?}");
        assert_eq!(qm["ownrmm_alert_delivery_queue_depth"], 1.0);
        assert!(qm["ownrmm_alert_delivery_oldest_age_seconds"] >= 440.0, "{qm:?}");

        // Strict label & secret hygiene check (`MT-316.2`, `TM-34`).
        for forbidden in [
            op_id.as_str(),
            tenant_id.as_str(),
            site_id.as_str(),
            dev_id.as_str(),
            alert_id.as_str(),
            route_id.as_str(),
            "CLINIC-WORKSTATION-SECRET-99",
            "SecretClinicTenantXYZ",
            "topsecret-admin@clinic.example",
            "SecretHQ",
            "SecretNtfyRoute",
            "secret-dedup-key",
            AGENT_MARK,
            OPERATOR_MARK,
            SEALING_KEYS,
            "postgres://",
        ] {
            assert!(!queued_body.contains(forbidden), "metric output leaked `{forbidden}`:\n{queued_body}");
        }
        for line in queued_body.lines().filter(|l| !l.is_empty() && !l.starts_with('#')) {
            if let Some(open) = line.find('{') {
                let close = line.find('}').expect("closing brace");
                let labels = &line[open + 1..close];
                assert!(
                    matches!(
                        labels,
                        "state=\"active\""
                            | "state=\"idle\""
                            | "state=\"max\""
                            | "listener=\"agent\""
                            | "listener=\"operator\""
                    ),
                    "unexpected label set in `{line}`"
                );
            }
        }

        // 5. Stall PostgreSQL with ACCESS EXCLUSIVE lock on `app.jobs`: `/metrics` answers 200 promptly
        //    with `ownrmm_database_up 0`, omits DB-derived queue metrics, and recovers once unlocked.
        let hold = database.hold_table("jobs").await;
        let stall_start = Instant::now();
        let stalled_reply = send(metrics_addr, &get("/metrics")).await;
        let stall_elapsed = stall_start.elapsed();
        assert_eq!(stalled_reply.status, 200);
        assert!(stall_elapsed < Duration::from_secs(2), "stalled scrape hung: {stall_elapsed:?}");
        let stalled_body = stalled_reply.text();
        let sm = parse_metrics(&stalled_body);
        assert_eq!(sm["ownrmm_up"], 1.0);
        assert_eq!(sm["ownrmm_database_up"], 0.0);
        assert!(!stalled_body.contains("ownrmm_job_queue_depth"));
        assert!(!stalled_body.contains("ownrmm_alert_delivery_queue_depth"));

        hold.give_back().await;
        let restored = parse_metrics(&send(metrics_addr, &get("/metrics")).await.text());
        assert_eq!(restored["ownrmm_database_up"], 1.0);
        assert_eq!(restored["ownrmm_job_queue_depth"], 1.0);

        let all_logs = captured.lines().join("\n");
        assert!(all_logs.contains("\"event\":\"metrics_database_probe_failed\""));
        assert!(
            !all_logs.contains("postgres://") && !all_logs.contains(AGENT_MARK) && !all_logs.contains(OPERATOR_MARK)
        );

        assert!(running.stop().await);
        database.destroy().await;
    });
}

#[test]
fn mt_318_check_ownrmm_health_end_to_end_against_real_server_postgres_and_external_receiver() {
    ownrmm_db::testing::run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let (notify_addr, received, notify_task) = spawn_external_receiver().await;

        let mut cfg = config(&database.web_url(), POOL);
        cfg.metrics_listen = Some(any_port());
        let bounds = Bounds {
            partition_roll_interval: Duration::from_secs(24 * 60 * 60),
            delivery_sweep_interval: Duration::from_secs(3_600),
            job_reconcile_interval: Duration::from_secs(3_600),
            job_expiry_sweep_interval: Duration::from_secs(3_600),
            ..quick_bounds()
        };
        let (log, _) = Log::captured();
        let running = start(&cfg, bounds, log).await.expect("active server");
        let metrics_addr = running.metrics.expect("metrics addr");
        let operator_addr = running.operator;

        let tmp_dir = std::env::temp_dir().join(format!("ownrmm-e2e-health-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&tmp_dir);
        std::fs::create_dir_all(&tmp_dir).expect("mkdir tmp");
        let proxy_file = tmp_dir.join("proxy.mark");
        std::fs::write(&proxy_file, format!("{OPERATOR_MARK}\n")).expect("write proxy");
        let notify_file = tmp_dir.join("notify.url");
        std::fs::write(&notify_file, format!("http://{notify_addr}/ownrmm-alerts\n")).expect("write notify");
        let state_file = tmp_dir.join("state.env");
        let stamp_file = tmp_dir.join("backup.stamp");
        let now_s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("unix").as_secs();
        std::fs::write(&stamp_file, format!("{now_s}\n")).expect("write stamp");

        let probe_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../deploy/check-ownrmm-health.sh");
        let probe_args: Vec<String> = vec![
            "--healthz-url".to_owned(),
            format!("http://{operator_addr}/healthz"),
            "--proxy-secret-file".to_owned(),
            proxy_file.to_str().expect("utf8").to_owned(),
            "--metrics-url".to_owned(),
            format!("http://{metrics_addr}/metrics"),
            "--skip-disk".to_owned(),
            "--backup-stamp-file".to_owned(),
            stamp_file.to_str().expect("utf8").to_owned(),
            "--state-file".to_owned(),
            state_file.to_str().expect("utf8").to_owned(),
            "--notify-url-file".to_owned(),
            notify_file.to_str().expect("utf8").to_owned(),
            "--http-timeout".to_owned(),
            "3".to_owned(),
        ];
        let run_probe = || {
            let path = probe_path.clone();
            let args = probe_args.clone();
            async move {
                tokio::task::spawn_blocking(move || {
                    let output = Command::new("bash")
                        .arg(&path)
                        .args(&args)
                        .output()
                        .expect("run deploy/check-ownrmm-health.sh");
                    (
                        output.status.code().unwrap_or(-1),
                        String::from_utf8_lossy(&output.stdout).into_owned(),
                        String::from_utf8_lossy(&output.stderr).into_owned(),
                    )
                })
                .await
                .expect("join")
            }
        };

        // 1. Healthy real server -> exit 0, zero external alerts.
        let (rc, out, err) = run_probe().await;
        assert_eq!(rc, 0, "expected healthy pass: out={out} err={err}");
        assert_eq!(received.lock().expect("lock").len(), 0);

        // 2. Stall real PostgreSQL -> probe fails with database_up=0 and external receiver gets DOWN;
        //    unlock -> probe passes and external receiver gets RECOVERED.
        let hold = database.hold_table("jobs").await;
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 1, "expected stalled DB fail: out={out}");
        assert!(out.contains("database_up=0"), "{out}");
        assert_eq!(received.lock().expect("lock").len(), 1);
        assert_eq!(received.lock().expect("lock")[0].0, "OwnRMM health DOWN");
        hold.give_back().await;

        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 0, "expected DB recovery: out={out}");
        assert_eq!(received.lock().expect("lock").len(), 2);
        assert_eq!(received.lock().expect("lock")[1].0, "OwnRMM health RECOVERED");

        // 3. Wait for the startup maintenance pass to settle, then delay partition roll (>26h) -> DOWN;
        //    run maintenance pass -> RECOVERED.
        let wait_start = Instant::now();
        while running.state.0.metrics_maintenance.daily_passes_completed() < 1 {
            assert!(wait_start.elapsed() < Duration::from_secs(5), "startup maintenance pass did not finish");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        running.state.0.clock.advance_ms(27 * 3_600 * 1_000);
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 1, "expected delayed partition fail: out={out}");
        assert!(out.contains("partition_roll_age="), "{out}");
        assert_eq!(received.lock().expect("lock").len(), 3);
        assert_eq!(received.lock().expect("lock")[2].0, "OwnRMM health DOWN");
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        crate::metrics_maintenance::run_full_maintenance_pass(&running.state.0, &stop_rx)
            .await
            .expect("maintenance pass");
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 0, "expected partition recovery: out={out}");
        assert_eq!(received.lock().expect("lock").len(), 4);
        assert_eq!(received.lock().expect("lock")[3].0, "OwnRMM health RECOVERED");

        // 4. Fill real job & alert delivery queues (aged past thresholds) -> DOWN; drain -> RECOVERED.
        let _ = database.seed_aged_service_queues(0xee, 1_200, 450).await;
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 1, "expected filled/aged queues fail: out={out}");
        assert!(out.contains("job_queue_age=") && out.contains("alert_queue_age="), "{out}");
        assert_eq!(received.lock().expect("lock").len(), 5);
        assert_eq!(received.lock().expect("lock")[4].0, "OwnRMM health DOWN");

        database.drain_service_queues().await;
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 0, "expected queue drain recovery: out={out}");
        assert_eq!(received.lock().expect("lock").len(), 6);
        assert_eq!(received.lock().expect("lock")[5].0, "OwnRMM health RECOVERED");

        // 5. Stop real ownrmm-server -> DOWN; start replacement on the same ports -> RECOVERED.
        assert!(running.stop().await);
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 1, "expected stopped server fail: out={out}");
        assert!(out.contains("metrics=unreachable"), "{out}");
        assert_eq!(received.lock().expect("lock").len(), 7);
        assert_eq!(received.lock().expect("lock")[6].0, "OwnRMM health DOWN");

        let mut restart_cfg = config(&database.web_url(), POOL);
        restart_cfg.operator_listen = operator_addr;
        restart_cfg.metrics_listen = Some(metrics_addr);
        let (log2, _) = Log::captured();
        let restarted = start(&restart_cfg, bounds, log2).await.expect("restarted server");
        let (rc, out, _) = run_probe().await;
        assert_eq!(rc, 0, "expected restarted server recovery: out={out}");
        assert_eq!(received.lock().expect("lock").len(), 8);
        assert_eq!(received.lock().expect("lock")[7].0, "OwnRMM health RECOVERED");

        assert!(restarted.stop().await);
        notify_task.abort();
        let _ = std::fs::remove_dir_all(&tmp_dir);
        database.destroy().await;
    });
}
