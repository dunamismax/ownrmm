//! Tests for `MT-317` (`0051_service_metrics.sql`): read-only cross-tenant queue depth & overdue lag
//! metrics, pool stats, and bounded timeout under a stalled database (`P6.3b`).

use std::time::{Duration, Instant};

use sqlx::Connection;

use crate::cross_tenant::service_queue_metrics;
use crate::testing::{TestDatabase, run};
use crate::{ErrorKind, cross_tenant};

#[test]
fn mt_317_service_queue_metrics_distinguishes_stalled_work_from_offline_and_backoff_rows() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let db = database.connect(2).await;
        let mut admin = database.connect_as_superuser(true).await;

        // 1. Empty database: pool stats before query show 0 active, all queue metrics are 0.
        let stats_before = db.pool_stats();
        assert_eq!(stats_before.max, 2);
        assert_eq!(stats_before.active, 0);
        let initial = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("initial metrics");
        assert_eq!(initial.job_queue_depth, 0);
        assert_eq!(initial.job_queue_oldest_age_seconds, 0.0);
        assert_eq!(initial.alert_delivery_queue_depth, 0);
        assert_eq!(initial.alert_delivery_oldest_age_seconds, 0.0);
        let stats_after = db.pool_stats();
        assert_eq!(stats_after.max, 2);
        assert!(stats_after.active + stats_after.idle <= stats_after.max);

        let epoch = cross_tenant::take_presence_epoch(&db).await.expect("epoch");
        assert!(epoch >= 1);

        // Seed operator, tenant, site, two devices (one offline, one connected at current epoch),
        // an alert, an alert event, and an alert route.
        let op_id = "00000000-0000-4000-8000-00000000aa01";
        let tenant_id = "00000000-0000-4000-8000-00000000aa02";
        let site_id = "00000000-0000-4000-8000-00000000aa03";
        let offline_dev = "00000000-0000-4000-8000-00000000aa04";
        let online_dev = "00000000-0000-4000-8000-00000000aa05";
        let stale_epoch_dev = "00000000-0000-4000-8000-00000000aa06";
        let alert_id = "00000000-0000-4000-8000-00000000aa07";
        let event1_id = "00000000-0000-4000-8000-00000000aa08";
        let event2_id = "00000000-0000-4000-8000-00000000aa09";
        let route_id = "00000000-0000-4000-8000-00000000aa0a";

        sqlx::query(
            "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
             VALUES ($1::uuid, 'metrics@example.test', 'Metrics', true, now())",
        )
        .bind(op_id)
        .execute(&mut admin)
        .await
        .expect("operator");
        sqlx::query("INSERT INTO app.tenants (id, name, created_at) VALUES ($1::uuid, 'Clinic', now())")
            .bind(tenant_id)
            .execute(&mut admin)
            .await
            .expect("tenant");
        sqlx::query("INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ($1::uuid, $2::uuid, 'HQ', now())")
            .bind(site_id)
            .bind(tenant_id)
            .execute(&mut admin)
            .await
            .expect("site");
        for (dev_id, connected, dev_epoch) in [
            (offline_dev, false, i64::try_from(epoch).expect("epoch")),
            (online_dev, true, i64::try_from(epoch).expect("epoch")),
            (stale_epoch_dev, true, i64::try_from(epoch.saturating_sub(1)).expect("old epoch")),
        ] {
            sqlx::query(
                "INSERT INTO app.devices
                     (id, tenant_id, site_id, enrolled_at, hostname, os_family, connected, presence_epoch)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, now(), 'host', 'windows', $4, $5)",
            )
            .bind(dev_id)
            .bind(tenant_id)
            .bind(site_id)
            .bind(connected)
            .bind(dev_epoch)
            .execute(&mut admin)
            .await
            .expect("device");
        }

        // 2. Old queued jobs for an offline device and a stale-epoch device (unexpired):
        //    depth = 2, overdue age MUST stay 0 (zero false-positive alerts on offline laptops!).
        for (job_id, dev_id) in [
            ("00000000-0000-4000-8000-00000000ab01", offline_dev),
            ("00000000-0000-4000-8000-00000000ab02", stale_epoch_dev),
        ] {
            sqlx::query(
                "INSERT INTO app.jobs (
                     id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                     timeout_s, output_cap_bytes, created_at, expires_at
                 ) VALUES (
                     $1::uuid, $2::uuid, $3::uuid, $4::uuid, 'queued', 'powershell', 'ok', $5,
                     60, 4096, now() - interval '6 hours', now() + interval '18 hours'
                 )",
            )
            .bind(job_id)
            .bind(tenant_id)
            .bind(dev_id)
            .bind(op_id)
            .bind(&[0x11u8; 32][..])
            .execute(&mut admin)
            .await
            .expect("offline queued job");
        }
        let m = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("offline metrics");
        assert_eq!(m.job_queue_depth, 2);
        assert_eq!(m.job_queue_oldest_age_seconds, 0.0);

        // 3. Queued job for a connected current-epoch device created 1200s ago -> age >= 1190s.
        sqlx::query(
            "INSERT INTO app.jobs (
                 id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                 timeout_s, output_cap_bytes, created_at, expires_at
             ) VALUES (
                 '00000000-0000-4000-8000-00000000ab03'::uuid, $1::uuid, $2::uuid, $3::uuid, 'queued',
                 'powershell', 'ok', $4, 60, 4096, now() - interval '1200 seconds', now() + interval '1 hour'
             )",
        )
        .bind(tenant_id)
        .bind(online_dev)
        .bind(op_id)
        .bind(&[0x22u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("online queued job");
        let m = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("online metrics");
        assert_eq!(m.job_queue_depth, 3);
        assert!(m.job_queue_oldest_age_seconds >= 1_190.0 && m.job_queue_oldest_age_seconds < 1_300.0, "{m:?}");

        // 4. Un-swept expired queued job on offline device (expired 2000s ago) -> age >= 1990s.
        sqlx::query(
            "INSERT INTO app.jobs (
                 id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                 timeout_s, output_cap_bytes, created_at, expires_at
             ) VALUES (
                 '00000000-0000-4000-8000-00000000ab04'::uuid, $1::uuid, $2::uuid, $3::uuid, 'queued',
                 'powershell', 'ok', $4, 60, 4096, now() - interval '5000 seconds', now() - interval '2000 seconds'
             )",
        )
        .bind(tenant_id)
        .bind(offline_dev)
        .bind(op_id)
        .bind(&[0x33u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("expired queued job");
        let m = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("expired metrics");
        assert_eq!(m.job_queue_depth, 4);
        assert!(m.job_queue_oldest_age_seconds >= 1_990.0 && m.job_queue_oldest_age_seconds < 2_100.0, "{m:?}");

        // 5. Alert delivery in retry backoff (next_attempt_at in future): depth = 1, overdue age = 0.
        sqlx::query(
            "INSERT INTO app.alerts (id, tenant_id, device_id, kind, severity, dedup_key, title, opened_at, last_seen_at)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'disk_space', 'warning', 'disk:1', 'Disk', now(), now())",
        )
        .bind(alert_id)
        .bind(tenant_id)
        .bind(online_dev)
        .execute(&mut admin)
        .await
        .expect("alert");
        for (seq, ev_id) in [(1i64, event1_id), (2i64, event2_id)] {
            sqlx::query(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, $4, 'opened', 'open', 'warning', 'system', now())",
            )
            .bind(ev_id)
            .bind(tenant_id)
            .bind(alert_id)
            .bind(seq)
            .execute(&mut admin)
            .await
            .expect("alert event");
        }
        sqlx::query(
            "INSERT INTO app.alert_routes (id, tenant_id, name, channel, updated_at)
             VALUES ($1::uuid, $2::uuid, 'ops', 'ntfy', now())",
        )
        .bind(route_id)
        .bind(tenant_id)
        .execute(&mut admin)
        .await
        .expect("alert route");
        sqlx::query(
            "INSERT INTO app.alert_deliveries
                 (id, tenant_id, alert_id, alert_event_id, alert_route_id, status, attempt_count,
                  next_attempt_at, created_at, updated_at)
             VALUES (
                 '00000000-0000-4000-8000-00000000ac01'::uuid, $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                 'retrying', 2, now() + interval '120 seconds', now() - interval '600 seconds', now()
             )",
        )
        .bind(tenant_id)
        .bind(alert_id)
        .bind(event1_id)
        .bind(route_id)
        .execute(&mut admin)
        .await
        .expect("retrying future delivery");
        let m = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("backoff delivery metrics");
        assert_eq!(m.alert_delivery_queue_depth, 1);
        assert_eq!(m.alert_delivery_oldest_age_seconds, 0.0);

        // 6. Due pending alert delivery (next_attempt_at 450s ago) -> depth = 2, overdue age >= 440s.
        sqlx::query(
            "INSERT INTO app.alert_deliveries
                 (id, tenant_id, alert_id, alert_event_id, alert_route_id, status, attempt_count,
                  next_attempt_at, created_at, updated_at)
             VALUES (
                 '00000000-0000-4000-8000-00000000ac02'::uuid, $1::uuid, $2::uuid, $3::uuid, $4::uuid,
                 'pending', 0, now() - interval '450 seconds', now() - interval '450 seconds', now()
             )",
        )
        .bind(tenant_id)
        .bind(alert_id)
        .bind(event2_id)
        .bind(route_id)
        .execute(&mut admin)
        .await
        .expect("due pending delivery");
        let m = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("due delivery metrics");
        assert_eq!(m.alert_delivery_queue_depth, 2);
        assert!(m.alert_delivery_oldest_age_seconds >= 440.0 && m.alert_delivery_oldest_age_seconds < 520.0, "{m:?}");

        // 7. Stalled database (ACCESS EXCLUSIVE lock on app.jobs): fails cleanly within bounded timeout
        //    and returns connection to pool cleanly after lock release.
        let mut blocker = database.connect_as_superuser(true).await;
        let mut tx = blocker.begin().await.expect("blocker tx");
        sqlx::query("LOCK TABLE app.jobs IN ACCESS EXCLUSIVE MODE").execute(&mut *tx).await.expect("lock app.jobs");
        let started = Instant::now();
        let err = service_queue_metrics(&db, Duration::from_millis(250))
            .await
            .expect_err("must time out under ACCESS EXCLUSIVE lock");
        let elapsed = started.elapsed();
        assert!(elapsed < Duration::from_secs(2), "probe must return promptly within timeout, took {elapsed:?}");
        assert!(
            matches!(err.kind(), ErrorKind::Unavailable | ErrorKind::Database),
            "expected timeout/cancel error, got {err:?}"
        );
        tx.rollback().await.expect("release lock");
        // Pool recovers cleanly immediately after lock release.
        let recovered = service_queue_metrics(&db, Duration::from_secs(2)).await.expect("recovered after lock");
        assert_eq!(recovered.job_queue_depth, 4);

        db.close().await;
        database.destroy().await;
    });
}
