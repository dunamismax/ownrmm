//! End-to-end server partition, output retention and rollup maintenance tests (`P1.4b`, `P2.6a`;
//! `MT-84`, `MT-111`, `MT-124`, `MT-125`, `MT-126`, `TM-56`, `Q-11`, `Q-12`).

use std::time::{Duration, Instant};

use ownrmm_db::TenantScope;
use ownrmm_db::cross_tenant::{self, MetricSampleInput};
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_db::testing::{TestDatabase, run};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::metrics::{MS_PER_DAY, MS_PER_HOUR, MetricSampleValues, compute_hourly_rollup};

use super::channel::enroll_device;
use super::output_stream::{finish_with_output, step_up};
use super::world::World;
use super::{TestServer, config, quick_bounds, roomy_bounds};
use crate::log::Log;
use crate::serve::start_candidate;
use crate::state::Bounds;

fn sample_id(salt: u32, idx: u32) -> Id {
    let mut bytes = [0x82u8; 16];
    bytes[4..8].copy_from_slice(&salt.to_be_bytes());
    bytes[8..12].copy_from_slice(&idx.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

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

#[test]
fn mt_111_output_retention_at_active_startup_only() {
    run(check_output_retention(true));
}

#[test]
fn mt_111_output_retention_on_subsequent_passes() {
    run(check_output_retention(false));
}

/// MT-111, MT-126. Inspect storage independently of the read filter. Each tenant's output
/// arrived at the same time, inside a month the partition roller always keeps.
async fn check_output_retention(expired_at_start: bool) {
    let Some(world) = World::start(roomy_bounds()).await else { return };
    let now = u64::try_from(world.database.clock_ms().await).expect("database time");
    world.wall().set_ms(now - 3 * MS_PER_DAY);
    let admin = world.operator("retention", true).await;
    let cookie = world.session(&admin).await;
    step_up(&world, &admin, &cookie).await;
    let mut fixtures = Vec::new();
    for (seed, marker) in [(0x31, "~"), (0x32, "short-archived"), (0x33, "long-active")] {
        let backlog = expired_at_start && seed == 0x31;
        let payload = marker.repeat(if backlog { 10_001 } else { 1 });
        let (tenant, job) = finish_with_output(&world, &cookie, seed, &payload).await;
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin_read(&world.db).await.expect("read");
        let record = tx.job_record(&job).await.expect("job").expect("present");
        let chunks = tx.job_output(&job, 0, 10).await.expect("output");
        assert_eq!(chunks.len(), 1);
        assert!(chunks[0].data == payload.as_bytes());
        drop(tx);
        if backlog {
            let rows = world.database.split_job_output(&job).await;
            assert_eq!(rows, 10_001);
            assert!(rows > u64::from(cross_tenant::OUTPUT_PURGE_BATCH));
        }
        fixtures.push((tenant, job, marker, record, chunks));
    }
    let archive = format!("/api/v1/tenants/{}/archive", fixtures[1].0);
    assert_eq!(world.call("POST", &archive, Some(&cookie), Some("{}")).await.status, 200);
    assert!(world.server.stop().await);
    let database = world.database;
    let before = verify_audit_chains(&database.migration_url()).await.expect("chains before");
    assert!(before.iter().all(|chain| chain.problem.is_none()));
    database.set_output_retention_days(&fixtures[2].0, 5).await;
    if expired_at_start {
        database.set_output_retention_days(&fixtures[0].0, 1).await;
        database.set_output_retention_days(&fixtures[1].0, 2).await;
    }

    let cfg = config(&database.web_url(), 4);
    let (log, _) = Log::captured();
    let candidate = start_candidate(&cfg, roomy_bounds(), log).await.expect("candidate");
    assert!(candidate.stop().await);
    for (_, _, marker, _, _) in &fixtures {
        assert!(database.jobs_and_output_contain_substring(marker).await, "candidate changed output");
    }

    let interval = if expired_at_start { Duration::from_secs(3600) } else { Duration::from_millis(100) };
    // In the periodic case defer the foreground partition roll to the active worker.
    let blocked = if expired_at_start { None } else { Some(database.hold_table("metric_rollup_hours").await) };
    let bounds = Bounds {
        partition_roll_interval: Duration::from_secs(3600),
        metric_rollup_interval: interval,
        health_timeout: Duration::from_secs(1),
        ..roomy_bounds()
    };
    let server = TestServer::start_configured(&cfg, bounds, Vec::new(), Vec::new()).await;
    let worker = &server.running.state.0.metrics_maintenance;
    if let Some(hold) = blocked {
        assert!(!worker.is_initial_roll_done());
        hold.give_back().await;
    }
    let deadline = Duration::from_secs(5);
    assert!(wait_until(deadline, || async { worker.daily_passes_completed() > 0 }).await);
    if !expired_at_start {
        assert!(wait_until(deadline, || async { worker.rollup_passes_completed() > 1 }).await);
        for (_, _, marker, _, _) in &fixtures {
            assert!(database.jobs_and_output_contain_substring(marker).await, "startup removed fresh output");
        }
        let hold = database
            .hold_rows(&format!("SELECT id FROM app.job_output WHERE tenant_id = '{}' FOR UPDATE", fixtures[1].0))
            .await;
        database.set_output_retention_days(&fixtures[1].0, 2).await;
        database.set_output_retention_days(&fixtures[0].0, 1).await;
        assert!(
            wait_until(deadline, || async { !database.jobs_and_output_contain_substring(fixtures[0].2).await }).await
        );
        assert!(database.jobs_and_output_contain_substring(fixtures[1].2).await, "locked chunk must be skipped");
        hold.give_back().await;
    }
    assert!(
        wait_until(deadline, || async {
            !database.jobs_and_output_contain_substring(fixtures[0].2).await
                && !database.jobs_and_output_contain_substring(fixtures[1].2).await
        })
        .await
    );
    if !expired_at_start {
        let passes = worker.rollup_passes_completed();
        assert!(wait_until(deadline, || async { worker.rollup_passes_completed() >= passes + 2 }).await);
    }
    assert_eq!(worker.daily_passes_completed(), 1, "no subsequent daily roll");
    assert!(server.stop().await);
    assert_eq!(verify_audit_chains(&database.migration_url()).await.expect("chains after"), before);
    let mut present = Vec::new();
    for (tenant, job, marker, record, chunks) in &fixtures {
        present.push(database.jobs_and_output_contain_substring(marker).await);
        let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin_read(&world.db).await.expect("read");
        assert!(tx.job_record(job).await.expect("job").as_ref() == Some(record), "job metadata changed");
        if *tenant == fixtures[2].0 {
            assert_eq!(&tx.job_output(job, 0, 10).await.expect("retained"), chunks);
        }
    }
    world.db.close().await;
    database.destroy().await;
    assert_eq!(present, [false, false, true], "expired active and archived output must be deleted");
}

#[test]
fn mt_111_output_retention_retries_a_failed_purge_without_stopping_rollups() {
    run(async {
        let bounds = Bounds {
            partition_roll_interval: Duration::from_secs(3600),
            metric_rollup_interval: Duration::from_millis(100),
            health_timeout: Duration::from_secs(5),
            ..roomy_bounds()
        };
        let Some(world) = World::start_limited(bounds, 4, Some(2000)).await else { return };
        let now = u64::try_from(world.database.clock_ms().await).expect("database time");
        world.wall().set_ms(now - 3 * MS_PER_DAY);
        let admin = world.operator("retention", true).await;
        let cookie = world.session(&admin).await;
        step_up(&world, &admin, &cookie).await;
        let marker = "retention-retry";
        let (tenant, _) = finish_with_output(&world, &cookie, 0x34, marker).await;
        let worker = &world.state().0.metrics_maintenance;
        let deadline = Duration::from_secs(8);
        assert!(wait_until(deadline, || async { worker.daily_passes_completed() > 0 }).await);
        assert!(world.database.jobs_and_output_contain_substring(marker).await);
        let hold = world.database.hold_table("job_output").await;
        world.database.set_output_retention_days(&tenant, 1).await;
        assert!(
            wait_until(deadline, || async {
                world.server.log.lines().iter().any(|line| line.contains("job_output_purge_failed"))
            })
            .await
        );
        let passes = worker.rollup_passes_completed();
        hold.give_back().await;
        assert!(
            wait_until(deadline, || async {
                worker.rollup_passes_completed() > passes
                    && !world.database.jobs_and_output_contain_substring(marker).await
            })
            .await
        );
        assert_eq!(worker.daily_passes_completed(), 1);
        // Stop while another pass is waiting in PostgreSQL. A shutdown must not report a failed purge.
        let hold = world.database.hold_table("job_output").await;
        super::authority::until_waiting_at(&world.db, "app.x_purge_expired_job_output").await;
        let log = world.server.log.clone();
        let failures = || log.lines().iter().filter(|line| line.contains("job_output_purge_failed")).count();
        let before = failures();
        assert!(tokio::time::timeout(deadline, world.server.stop()).await.expect("shutdown"));
        hold.give_back().await;
        assert_eq!(failures(), before);
        world.db.close().await;
        world.database.destroy().await;
    });
}

#[test]
fn mt_126_partitions_created_at_startup_and_daily_and_candidate_runs_no_ddl() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let web_url = database.web_url();

        // 1. Remove upcoming partitions BEFORE startup so startup creation is unambiguously proved.
        database.drop_metric_sample_partition_offset(3).await;
        database.drop_metric_rollup_partition_offset(1).await;
        assert!(!database.metric_sample_partition_exists_offset(3).await);
        assert!(!database.metric_rollup_partition_exists_offset(1).await);

        // 2. Candidate mode (`TM-56`, `MT-126.1`) passes readiness and performs ZERO partition DDL.
        let cand_cfg = config(&web_url, 2);
        let (cand_log, _) = Log::captured();
        let candidate =
            start_candidate(&cand_cfg, Bounds { health_timeout: Duration::from_secs(5), ..quick_bounds() }, cand_log)
                .await
                .expect("candidate starts");
        assert!(
            !database.metric_sample_partition_exists_offset(3).await,
            "candidate must not create sample partitions"
        );
        assert!(
            !database.metric_rollup_partition_exists_offset(1).await,
            "candidate must not create rollup partitions"
        );
        assert!(candidate.stop().await);

        // 3. Active server startup recreates both missing partitions immediately (before serving!).
        let bounds = Bounds {
            health_timeout: Duration::from_secs(5),
            partition_roll_interval: Duration::from_millis(120),
            metric_rollup_interval: Duration::from_millis(60),
            job_expiry_sweep_interval: Duration::from_secs(3600),
            job_reconcile_interval: Duration::from_secs(3600),
            ..quick_bounds()
        };
        let cfg = config(&web_url, 4);
        let server = TestServer::start_configured(&cfg, bounds, Vec::new(), Vec::new()).await;

        assert!(server.running.state.0.metrics_maintenance.is_initial_roll_done());
        assert!(
            database.metric_sample_partition_exists_offset(3).await,
            "active startup created missing metric_samples +3d partition"
        );
        assert!(
            database.metric_rollup_partition_exists_offset(1).await,
            "active startup created missing metric_rollups +1m partition"
        );

        // Wait for the initial background daily pass before dropping the partition so we unambiguously
        // observe a subsequent periodic pass even under heavy CI load.
        let initial_pass = wait_until(Duration::from_secs(5), || async {
            server.running.state.0.metrics_maintenance.daily_passes_completed() >= 1
        })
        .await;
        assert!(initial_pass, "initial background daily pass completed");
        let passes_before = server.running.state.0.metrics_maintenance.daily_passes_completed();

        // 4. Daily periodic pass recreates a missing upcoming partition while the server stays running.
        database.drop_metric_sample_partition_offset(3).await;
        assert!(!database.metric_sample_partition_exists_offset(3).await);
        let recreated = wait_until(Duration::from_secs(5), || async {
            database.metric_sample_partition_exists_offset(3).await
                && server.running.state.0.metrics_maintenance.daily_passes_completed() > passes_before
        })
        .await;
        assert!(recreated, "daily periodic partition roll recreated metric_samples +3d partition");
        assert!(server.running.state.0.metrics_maintenance.daily_passes_completed() > passes_before);

        server.stop().await;
        database.destroy().await;
    });
}

#[test]
fn mt_125_mt_126_server_maintenance_rolls_up_before_drop_handles_missed_runs_and_late_samples() {
    run(async {
        // 1. Provision a real tenant, site and enrolled device through the live HTTP server, then stop
        //    the server to simulate downtime with unrolled samples across an expiring partition.
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("p26a-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_id = world.tenant(&admin_cookie, "Clinic Metrics").await;
        let (device_id, _key) = enroll_device(&world, &admin_cookie, &tenant_id, "HQ", 0x33).await;

        // Extract DB coordinates and stop the initial server cleanly (keeping the DB alive).
        let web_url = world.database.web_url();
        let today_ms = world.database.utc_today_start_ms().await;
        world.server.stop().await;

        // 2. While the server is stopped, pre-create an expiring partition (today - 16) and a retained
        //    partition (today - 2), and insert 3 missed hours of samples.
        world.database.create_metric_sample_partition_offset(-16).await;
        world.database.create_metric_sample_partition_offset(-2).await;

        let day16_h0 = today_ms - 16 * MS_PER_DAY;
        let day16_h1 = day16_h0 + MS_PER_HOUR;
        let day2_h4 = today_ms - 2 * MS_PER_DAY + 4 * MS_PER_HOUR;

        let mut initial_samples = Vec::new();
        let mut idx = 0u32;
        for (hour_start, base_cpu) in [(day16_h0, 100u16), (day16_h1, 200u16), (day2_h4, 300u16)] {
            for m in 0u64..10 {
                initial_samples.push(MetricSampleInput {
                    id: sample_id(1, idx),
                    tenant: tenant_id.clone(),
                    device: device_id.clone(),
                    sampled_ms: hour_start + m * 60_000,
                    values: MetricSampleValues {
                        cpu_per_mille: base_cpu + u16::try_from(m * 5).expect("m"),
                        memory_used_bytes: 2_000_000_000 + m * 10_000_000,
                        memory_total_bytes: 8_000_000_000,
                        disk_used_bytes: 100_000_000_000 + m * 1_000_000,
                        disk_total_bytes: 500_000_000_000,
                    },
                });
                idx += 1;
            }
        }
        let ins = cross_tenant::insert_metric_samples(&world.db, &initial_samples).await.expect("insert initial");
        assert_eq!(ins.inserted, 30);
        assert!(world.database.metric_sample_partition_exists_offset(-16).await);

        // 3. Start a new active server with truncated catch-up settings (2 hours/call, 1 batch/pass) so
        //    3 missed hours MUST span multiple yielded passes and autonomously drop day-16 after rollup!
        let bounds = Bounds {
            health_timeout: Duration::from_secs(5),
            partition_roll_interval: Duration::from_secs(3600),
            metric_rollup_interval: Duration::from_millis(80),
            metric_rollup_hours_per_call: 2,
            metric_rollup_max_batches_per_pass: 1,
            job_expiry_sweep_interval: Duration::from_secs(3600),
            job_reconcile_interval: Duration::from_secs(3600),
            ..quick_bounds()
        };
        let cfg = config(&web_url, 4);
        let server = TestServer::start_configured(&cfg, bounds, Vec::new(), Vec::new()).await;

        let drained = wait_until(Duration::from_secs(5), || async {
            let pending = cross_tenant::pending_metric_rollup_hours(&world.db).await.unwrap_or(1);
            let day16_gone = !world.database.metric_sample_partition_exists_offset(-16).await;
            pending == 0 && day16_gone
        })
        .await;
        assert!(drained, "server autonomously rolled up missed hours across truncated passes and dropped day-16");

        // Confirm day-16's two rolled-up hours survived in metric_rollups with exact values!
        let scope = TenantScope::for_device(&world.db, &device_id).await.expect("scope").expect("t1");
        let mut rtx = scope.begin_read(&world.db).await.expect("read rollups");
        let day16_rollups =
            rtx.metric_rollups(&device_id, day16_h0, day16_h0 + 2 * MS_PER_HOUR, 10).await.expect("day16 rollups");
        assert_eq!(day16_rollups.len(), 2);
        let exp_h0 = compute_hourly_rollup(&initial_samples[0..10].iter().map(|s| s.values).collect::<Vec<_>>())
            .expect("exp h0");
        assert_eq!(day16_rollups[0].samples, exp_h0.samples);
        assert_eq!(day16_rollups[0].cpu_per_mille_avg, exp_h0.cpu_per_mille_avg);
        assert_eq!(day16_rollups[0].cpu_per_mille_max, exp_h0.cpu_per_mille_max);
        drop(rtx);

        // 4. Inject a LATE-ARRIVING sample into already-rolled day2_h4 while the server is running!
        let late = MetricSampleInput {
            id: sample_id(2, 1),
            tenant: tenant_id.clone(),
            device: device_id.clone(),
            sampled_ms: day2_h4 + 30_000,
            values: MetricSampleValues {
                cpu_per_mille: 987,
                memory_used_bytes: 7_500_000_000,
                memory_total_bytes: 16_000_000_000,
                disk_used_bytes: 450_000_000_000,
                disk_total_bytes: 500_000_000_000,
            },
        };
        let late_ins = cross_tenant::insert_metric_samples(&world.db, &[late]).await.expect("insert late");
        assert_eq!(late_ins.inserted, 1);

        let late_rolled = wait_until(Duration::from_secs(5), || async {
            let Ok(mut rtx) = scope.begin_read(&world.db).await else { return false };
            let Ok(rows) = rtx.metric_rollups(&device_id, day2_h4, day2_h4 + MS_PER_HOUR, 5).await else {
                return false;
            };
            rows.first().is_some_and(|r| r.samples == 11 && r.cpu_per_mille_max == 987)
        })
        .await;
        assert!(late_rolled, "periodic rollup worker re-rolled already-rolled hour after late sample arrived");

        server.stop().await;
        world.db.close().await;
        world.database.destroy().await;
    });
}

#[test]
fn mt_313_mt_314_active_worker_purges_stale_auth_data_and_candidate_never_purges() {
    run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("p63a-admin", true).await;
        let _active_cookie = world.session(&admin).await;
        let web_url = world.database.web_url();
        world.server.stop().await;

        // Seed 1 stale (>45d) session + 1 recent (10d) session, each with 1 sa_view_uses row;
        // 1 stale (>40d) setup token + 1 recent (5d) setup token;
        // 2 stale (>24h) ceremonies (one on the stale session, one standalone) + 1 recent (1h) ceremony.
        world.database.seed_stale_auth_rows(&admin.id).await;
        let before = world.database.count_auth_tables().await;
        assert_eq!(
            before,
            (3, 2, 3, 2),
            "3 ceremonies, 2 sa_view_uses, 3 sessions (1 active+2 seeded), 2 setup tokens"
        );

        // 1. Candidate mode (`TM-56`, `MT-314`) MUST NOT purge a single row.
        let cand_cfg = config(&web_url, 2);
        let (cand_log, _) = Log::captured();
        let candidate =
            start_candidate(&cand_cfg, Bounds { health_timeout: Duration::from_secs(5), ..quick_bounds() }, cand_log)
                .await
                .expect("candidate starts");
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert_eq!(world.database.count_auth_tables().await, before, "candidate mode must purge nothing");
        assert!(candidate.stop().await);

        // 2. Active server's periodic maintenance loop purges stale rows in bounded batches (batch=1) while
        //    leaving active and recent rows untouched, logging only non-secret integer counts.
        let bounds = Bounds {
            health_timeout: Duration::from_secs(5),
            partition_roll_interval: Duration::from_secs(3600),
            metric_rollup_interval: Duration::from_secs(3600),
            stale_auth_purge_interval: Duration::from_millis(60),
            stale_auth_purge_batch: 1,
            job_expiry_sweep_interval: Duration::from_secs(3600),
            job_reconcile_interval: Duration::from_secs(3600),
            ..quick_bounds()
        };
        let cfg = config(&web_url, 4);
        let server = TestServer::start_configured(&cfg, bounds, Vec::new(), Vec::new()).await;

        let purged =
            wait_until(Duration::from_secs(5), || async { world.database.count_auth_tables().await == (1, 1, 2, 1) })
                .await;
        assert!(
            purged,
            "active maintenance loop must purge stale auth rows and preserve active/recent ones, got {:?}",
            world.database.count_auth_tables().await
        );

        let logs = server.log.lines().join("\n");
        assert!(logs.contains("\"event\":\"stale_auth_purge_pass\""), "{logs}");
        assert!(!logs.contains("stale_auth_purge_failed"), "{logs}");

        server.stop().await;
        world.db.close().await;
        world.database.destroy().await;
    });
}
