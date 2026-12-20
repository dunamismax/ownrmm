//! Metric retention, hourly rollups, late-arriving samples, missed runs, restore safety, and Q-41
//! sizing/query-plan proofs (`P2.6a`; `Q-12`, `Q-41`, `MT-23`, `MT-34`, `MT-84`, `MT-124`, `MT-125`).

use std::time::Instant;

use ownrmm_proto::encoding::Id;
use ownrmm_proto::metrics::{
    METRIC_SAMPLE_BATCH_MAX, MS_PER_DAY, MS_PER_HOUR, MetricSampleValues, compute_hourly_rollup,
};
use sqlx::Connection;

use super::{count, exec, fixture_id, id, must, new_id, sqlstate, text, two_tenants};
use crate::cross_tenant::{self, MetricSampleInput, MetricSampleInsertReport};
use crate::testing::run;
use crate::{ErrorKind, TenantScope, maintenance};

fn deterministic_sample_id(salt: u32, index: u32) -> Id {
    let mut bytes = [0x91u8; 16];
    bytes[4..8].copy_from_slice(&salt.to_be_bytes());
    bytes[8..12].copy_from_slice(&index.to_be_bytes());
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    Id::from_bytes(bytes)
}

async fn create_sample_partition(admin: &mut sqlx::postgres::PgConnection, db_name: &str, days_ago: i32) {
    let owner = format!("{db_name}_owner");
    let web = format!("{db_name}_web");
    let sql = format!(
        "SET ROLE {owner};
         DO $do$
         DECLARE
             d date := (now() AT TIME ZONE 'UTC')::date - {days_ago};
             p name := 'metric_samples_' || to_char(d, 'YYYYMMDD');
         BEGIN
             IF to_regclass(format('app.%I', p)) IS NULL THEN
                 EXECUTE format(
                     'CREATE TABLE app.%I PARTITION OF app.metric_samples FOR VALUES FROM (%L) TO (%L)',
                     p, d::timestamp AT TIME ZONE 'UTC', (d + 1)::timestamp AT TIME ZONE 'UTC'
                 );
                 EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', p);
                 EXECUTE format(
                     'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO {web} '
                     'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                     p
                 );
                 EXECUTE format('REVOKE ALL ON app.%I FROM {web}', p);
             END IF;
         END
         $do$;
         RESET ROLE;"
    );
    must(admin, &sql).await;
}

async fn create_rollup_partition(admin: &mut sqlx::postgres::PgConnection, db_name: &str, months_ago: i32) {
    let owner = format!("{db_name}_owner");
    let web = format!("{db_name}_web");
    let sql = format!(
        "SET ROLE {owner};
         DO $do$
         DECLARE
             m date := (date_trunc('month', now() AT TIME ZONE 'UTC') - make_interval(months => {months_ago}))::date;
             p name := 'metric_rollups_' || to_char(m, 'YYYYMM');
         BEGIN
             IF to_regclass(format('app.%I', p)) IS NULL THEN
                 EXECUTE format(
                     'CREATE TABLE app.%I PARTITION OF app.metric_rollups FOR VALUES FROM (%L) TO (%L)',
                     p, m::timestamp AT TIME ZONE 'UTC', (m + interval '1 month')::timestamp AT TIME ZONE 'UTC'
                 );
                 EXECUTE format('ALTER TABLE app.%I ENABLE ROW LEVEL SECURITY', p);
                 EXECUTE format(
                     'CREATE POLICY tenant_isolation ON app.%I FOR ALL TO {web} '
                     'USING (tenant_id = app.current_tenant()) WITH CHECK (tenant_id = app.current_tenant())',
                     p
                 );
                 EXECUTE format('REVOKE ALL ON app.%I FROM {web}', p);
             END IF;
         END
         $do$;
         RESET ROLE;"
    );
    must(admin, &sql).await;
}

async fn sample_partition_exists(admin: &mut sqlx::postgres::PgConnection, days_ago: i32) -> bool {
    count(
        admin,
        &format!(
            "SELECT count(*) FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE i.inhparent = 'app.metric_samples'::regclass
               AND n.nspname = 'app'
               AND c.relname = 'metric_samples_' || to_char((now() AT TIME ZONE 'UTC')::date - {days_ago}, 'YYYYMMDD')"
        ),
    )
    .await
        == 1
}

async fn rollup_partition_exists(admin: &mut sqlx::postgres::PgConnection, months_ago: i32) -> bool {
    count(
        admin,
        &format!(
            "SELECT count(*) FROM pg_inherits i
             JOIN pg_class c ON c.oid = i.inhrelid
             JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE i.inhparent = 'app.metric_rollups'::regclass
               AND n.nspname = 'app'
               AND c.relname = 'metric_rollups_' || to_char((date_trunc('month', now() AT TIME ZONE 'UTC') - make_interval(months => {months_ago}))::date, 'YYYYMM')"
        ),
    )
    .await
        == 1
}

async fn utc_today_start_ms(admin: &mut sqlx::postgres::PgConnection) -> u64 {
    let ms: i64 = sqlx::query_scalar(
        "SELECT (extract(epoch FROM ((now() AT TIME ZONE 'UTC')::date::timestamp AT TIME ZONE 'UTC')) * 1000)::bigint",
    )
    .fetch_one(admin)
    .await
    .expect("utc today start");
    u64::try_from(ms).expect("non-negative epoch ms")
}

async fn utc_current_hour_ms(admin: &mut sqlx::postgres::PgConnection) -> u64 {
    let ms: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM date_trunc('hour', now(), 'UTC')) * 1000)::bigint")
        .fetch_one(admin)
        .await
        .expect("utc current hour");
    u64::try_from(ms).expect("non-negative epoch ms")
}

#[test]
fn mt_124_mt_125_replay_14_days_and_13_months_idempotency_before_expiry_missed_runs_and_late_samples() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db_name = database.name().to_owned();
        let db = database.connect(4).await;

        let t1 = id(&fixture_id(1, 1));
        let d1 = id(&fixture_id(1, 6));
        let t2 = id(&fixture_id(2, 1));
        let d2 = id(&fixture_id(2, 6));

        // Clear the single fixture sample/rollup rows from `seed_tenant` so counts are exact.
        must(&mut admin, "DELETE FROM app.metric_samples; DELETE FROM app.metric_rollups;").await;

        // 1. Pre-create historical partitions:
        //    - 17 daily partitions: today - 16 (expiring) through today (15 full past days + today).
        //    - 16 monthly rollup partitions: this_month - 15 (expired) through this_month.
        for days_ago in 2..=16 {
            create_sample_partition(&mut admin, &db_name, days_ago).await;
        }
        for months_ago in 2..=15 {
            create_rollup_partition(&mut admin, &db_name, months_ago).await;
        }

        // Seed 13+ months of historical hourly rollups (every hour of months -15..-2, ~10,000+ rows)
        // to exercise 13-month retention alongside the 14-day 1-minute sample replay.
        let seeded_hist_rollups = must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_rollups (
                     id, tenant_id, device_id, hour, samples,
                     cpu_per_mille_avg, cpu_per_mille_max,
                     memory_used_bytes_avg, memory_used_bytes_max, memory_total_bytes,
                     disk_used_bytes_max, disk_total_bytes
                 )
                 SELECT
                     md5('{t1}:{d1}:' || to_char(hr AT TIME ZONE 'UTC', 'YYYY-MM-DD\"T\"HH24:MI:SS\"Z\"'))::uuid,
                     '{t1}'::uuid,
                     '{d1}'::uuid,
                     hr,
                     60,
                     250,
                     500,
                     4294967296,
                     6442450944,
                     17179869184,
                     107374182400,
                     536870912000
                 FROM generate_series(
                     (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '15 months')::timestamp AT TIME ZONE 'UTC',
                     (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '1 month' - interval '1 hour')::timestamp AT TIME ZONE 'UTC',
                     interval '1 hour'
                 ) AS hr"
            ),
        )
        .await;
        assert!(
            seeded_hist_rollups >= 9_500,
            "expected >= 13 months (~9,500+ hours) of seeded hourly rollups, got {seeded_hist_rollups}"
        );

        // 2. Replay 16 full days of 1-minute samples (days -16 through -1 = 16 * 1,440 = 23,040 samples!)
        //    through the real cross_tenant::insert_metric_samples batch path (5 batches of <= 5,000).
        let today_ms = utc_today_start_ms(&mut admin).await;
        let mut all_samples = Vec::with_capacity(16 * 1_440);
        let mut seq_idx = 0u32;
        for days_ago in (1u64..=16).rev() {
            let day_start = today_ms - days_ago * MS_PER_DAY;
            for minute in 0u64..1_440 {
                let sampled_ms = day_start + minute * 60_000;
                let cpu = u16::try_from((days_ago * 17 + minute) % 900).expect("cpu");
                let mem_used = 4_000_000_000u64 + (minute * 1_000_000);
                let disk_used = 100_000_000_000u64 + (days_ago * 1_000_000_000) + (minute * 100_000);
                all_samples.push(MetricSampleInput {
                    id: deterministic_sample_id(1, seq_idx),
                    tenant: t1.clone(),
                    device: d1.clone(),
                    sampled_ms,
                    values: MetricSampleValues {
                        cpu_per_mille: cpu,
                        memory_used_bytes: mem_used,
                        memory_total_bytes: 17_179_869_184,
                        disk_used_bytes: disk_used,
                        disk_total_bytes: 536_870_912_000,
                    },
                });
                seq_idx += 1;
            }
        }
        assert_eq!(all_samples.len(), 23_040);

        let mut total_inserted = 0u32;
        for chunk in all_samples.chunks(METRIC_SAMPLE_BATCH_MAX) {
            let rep = cross_tenant::insert_metric_samples(&db, chunk).await.expect("insert 16d chunk");
            assert_eq!(rep.skipped_duplicate, 0);
            assert_eq!(rep.skipped_inactive, 0);
            assert_eq!(rep.skipped_out_of_window, 0);
            total_inserted += rep.inserted;
        }
        assert_eq!(total_inserted, 23_040);

        // Also seed 1 hour of samples for tenant 2's device in day -16, then REVOKE d2 BEFORE rollup
        // to prove historical samples survive revocation (MT-7, MT-125.2).
        let d2_hour = today_ms - 16 * MS_PER_DAY + 5 * MS_PER_HOUR;
        let d2_samples: Vec<MetricSampleInput> = (0u64..10)
            .map(|m| MetricSampleInput {
                id: deterministic_sample_id(2, u32::try_from(m).expect("m")),
                tenant: t2.clone(),
                device: d2.clone(),
                sampled_ms: d2_hour + m * 60_000,
                values: MetricSampleValues {
                    cpu_per_mille: u16::try_from(100 + m * 10).expect("cpu"),
                    memory_used_bytes: 2_000_000_000 + m * 100,
                    memory_total_bytes: 8_000_000_000,
                    disk_used_bytes: 50_000_000_000 + m * 1000,
                    disk_total_bytes: 200_000_000_000,
                },
            })
            .collect();
        let d2_rep = cross_tenant::insert_metric_samples(&db, &d2_samples).await.expect("insert t2 samples");
        assert_eq!(d2_rep.inserted, 10);
        must(&mut admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{d2}'")).await;

        // 3. Rollup-before-drop protection (MT-125.3):
        //    Calling roll_partitions() BEFORE rollups MUST drop expired metric_rollups_<month-15>
        //    and MUST NOT drop unrolled metric_samples_<today-16>!
        assert!(sample_partition_exists(&mut admin, 16).await);
        assert!(rollup_partition_exists(&mut admin, 15).await);
        assert!(rollup_partition_exists(&mut admin, 14).await);

        let pre_roll_changed = cross_tenant::roll_partitions(&db).await.expect("roll before rollup");
        assert_eq!(pre_roll_changed, 1, "only expired metric_rollups_<month-15> drops; unrolled day-16 stays");
        assert!(sample_partition_exists(&mut admin, 16).await, "unrolled day-16 must NOT be dropped");
        assert!(!rollup_partition_exists(&mut admin, 15).await, "expired month-15 rollup partition dropped");
        assert!(rollup_partition_exists(&mut admin, 14).await, "retained month-14 rollup partition stays");

        // 4. Drain rollups in bounded batches (oldest-first, 24 hours per call = 16 calls for 384 hours).
        assert_eq!(cross_tenant::pending_metric_rollup_hours(&db).await.expect("pending"), 384);
        let mut total_hours_rolled = 0u32;
        let mut total_rows_upserted = 0u32;
        loop {
            let rep = cross_tenant::rollup_metrics(&db, 24).await.expect("rollup batch");
            assert_eq!(rep.skipped_missing_partition, 0);
            total_hours_rolled += rep.hours_rolled;
            total_rows_upserted += rep.rows_upserted;
            if rep.hours_rolled == 0 {
                break;
            }
        }
        assert_eq!(total_hours_rolled, 384, "16 days * 24 hours");
        assert_eq!(total_rows_upserted, 385, "384 hours for t1 + 1 hour for revoked t2 device");
        assert_eq!(cross_tenant::pending_metric_rollup_hours(&db).await.expect("pending 0"), 0);

        // Verify exact rollup arithmetic against ownrmm_proto::metrics::compute_hourly_rollup
        // via tenant-scoped TenantTx::metric_rollups (MT-27, MT-125.2).
        let day16_start = today_ms - 16 * MS_PER_DAY;
        let scope1 = TenantScope::for_device(&db, &d1).await.expect("scope").expect("t1");
        let mut tx1 = scope1.begin_read(&db).await.expect("read t1");
        let t1_day16_rollups =
            tx1.metric_rollups(&d1, day16_start, day16_start + MS_PER_DAY, 100).await.expect("t1 day-16 rollups");
        assert_eq!(t1_day16_rollups.len(), 24);
        // Tenant 1 cannot read Tenant 2's device rollups.
        assert!(tx1.metric_rollups(&d2, day16_start, today_ms, 100).await.expect("foreign rollups").is_empty());
        for hour_idx in 0usize..24 {
            let expected_values: Vec<MetricSampleValues> =
                all_samples[hour_idx * 60..(hour_idx + 1) * 60].iter().map(|s| s.values).collect();
            let expected = compute_hourly_rollup(&expected_values).expect("expected rollup");
            let actual = &t1_day16_rollups[hour_idx];
            assert_eq!(actual.hour_ms, day16_start + u64::try_from(hour_idx).expect("h") * MS_PER_HOUR);
            assert_eq!(actual.samples, expected.samples);
            assert_eq!(actual.cpu_per_mille_avg, expected.cpu_per_mille_avg);
            assert_eq!(actual.cpu_per_mille_max, expected.cpu_per_mille_max);
            assert_eq!(actual.memory_used_bytes_avg, expected.memory_used_bytes_avg);
            assert_eq!(actual.memory_used_bytes_max, expected.memory_used_bytes_max);
            assert_eq!(actual.memory_total_bytes, expected.memory_total_bytes);
            assert_eq!(actual.disk_used_bytes_max, expected.disk_used_bytes_max);
            assert_eq!(actual.disk_total_bytes, expected.disk_total_bytes);
        }
        drop(tx1);

        // Verify revoked d2's historical rollup was still produced accurately.
        let scope2 = TenantScope::for_device(&db, &d2).await.expect("scope2").expect("t2");
        let mut tx2 = scope2.begin_read(&db).await.expect("read t2");
        let t2_rollups = tx2.metric_rollups(&d2, d2_hour, d2_hour + MS_PER_HOUR, 10).await.expect("t2 rollup");
        assert_eq!(t2_rollups.len(), 1);
        let d2_expected =
            compute_hourly_rollup(&d2_samples.iter().map(|s| s.values).collect::<Vec<_>>()).expect("d2 exp");
        assert_eq!(t2_rollups[0].samples, d2_expected.samples);
        assert_eq!(t2_rollups[0].cpu_per_mille_avg, d2_expected.cpu_per_mille_avg);
        assert_eq!(t2_rollups[0].cpu_per_mille_max, d2_expected.cpu_per_mille_max);
        drop(tx2);

        // 5. Rollup idempotency:
        //    (a) Calling rollup_metrics when clean is a no-op.
        let noop = cross_tenant::rollup_metrics(&db, 24).await.expect("noop rollup");
        assert_eq!((noop.hours_rolled, noop.rows_upserted, noop.skipped_missing_partition), (0, 0, 0));
        //    (b) Even forcing a re-rollup on an already-rolled hour writes 0 rows (IS DISTINCT FROM) and
        //        preserves the exact row id.
        let before_id = t1_day16_rollups[0].id.clone();
        must(
            &mut admin,
            "UPDATE app.metric_rollup_hours SET dirty_seq = dirty_seq + 1
             WHERE hour = (SELECT min(hour) FROM app.metric_rollup_hours)",
        )
        .await;
        let rerun = cross_tenant::rollup_metrics(&db, 4).await.expect("idempotent rerun");
        assert_eq!(rerun.hours_rolled, 1);
        assert_eq!(rerun.rows_upserted, 0, "unchanged re-rollup must write 0 rows");
        let mut tx1 = scope1.begin_read(&db).await.expect("read t1 after rerun");
        let after_rollup = tx1.metric_rollups(&d1, day16_start, day16_start + MS_PER_HOUR, 1).await.expect("r");
        assert_eq!(after_rollup[0].id, before_id);
        drop(tx1);

        // 6. Now that day-16 is rolled up, roll_partitions() detaches and drops metric_samples_<today-16>,
        //    cleans up day-16's rows in metric_rollup_hours, keeps days -15..today, and preserves day-16's
        //    hourly rollups in app.metric_rollups!
        let post_roll_changed = cross_tenant::roll_partitions(&db).await.expect("drop day-16 after rollup");
        assert_eq!(post_roll_changed, 1);
        assert!(!sample_partition_exists(&mut admin, 16).await, "day-16 sample partition now dropped");
        for kept_day in 0..=15 {
            assert!(sample_partition_exists(&mut admin, kept_day).await, "day-{kept_day} must remain");
        }
        let remaining_tracked = count(&mut admin, "SELECT count(*) FROM app.metric_rollup_hours").await;
        assert_eq!(remaining_tracked, 15 * 24, "day-16 tracking rows pruned; 15 days remain");

        let mut tx1 = scope1.begin_read(&db).await.expect("read t1 post-drop");
        let survived =
            tx1.metric_rollups(&d1, day16_start, day16_start + MS_PER_DAY, 100).await.expect("survived day-16 rollups");
        assert_eq!(survived.len(), 24, "day-16 rollups survive dropping day-16 samples");
        drop(tx1);

        // 7. Late-arriving samples (within retained window + expiring day + out-of-window + duplicates):
        //    (a) Late sample into an already-rolled hour 10 days ago with a higher CPU/mem/disk spike.
        let late_hour = today_ms - 10 * MS_PER_DAY + 3 * MS_PER_HOUR;
        let late_ts = late_hour + 30_000; // :00:30, distinct from minute-aligned :00:00..:59:00
        let late_sample = MetricSampleInput {
            id: deterministic_sample_id(3, 1),
            tenant: t1.clone(),
            device: d1.clone(),
            sampled_ms: late_ts,
            values: MetricSampleValues {
                cpu_per_mille: 999,
                memory_used_bytes: 16_000_000_000,
                memory_total_bytes: 34_359_738_368,
                disk_used_bytes: 400_000_000_000,
                disk_total_bytes: 600_000_000_000,
            },
        };
        // Mix in: duplicate of late_sample in same batch, duplicate of existing DB sample, revoked d2,
        // out-of-window expired timestamp (day -30), and far-future overflow-safe MAX_INT-1 timestamp!
        let mixed_batch = vec![
            late_sample.clone(),
            MetricSampleInput { id: deterministic_sample_id(3, 2), ..late_sample.clone() }, // intra-batch dup
            MetricSampleInput {
                id: deterministic_sample_id(3, 3),
                sampled_ms: late_hour, // already in DB
                ..late_sample.clone()
            },
            MetricSampleInput {
                id: deterministic_sample_id(3, 4),
                tenant: t2.clone(),
                device: d2.clone(), // revoked
                sampled_ms: late_ts,
                values: late_sample.values,
            },
            MetricSampleInput {
                id: deterministic_sample_id(3, 5),
                sampled_ms: today_ms - 30 * MS_PER_DAY, // expired partition
                ..late_sample.clone()
            },
            MetricSampleInput {
                id: deterministic_sample_id(3, 6),
                sampled_ms: (1u64 << 53) - 1, // far-future MAX_INT overflow-safe
                ..late_sample.clone()
            },
        ];
        let mixed_rep = cross_tenant::insert_metric_samples(&db, &mixed_batch).await.expect("mixed batch");
        assert_eq!(
            mixed_rep,
            MetricSampleInsertReport {
                inserted: 1,
                skipped_duplicate: 2,
                skipped_inactive: 1,
                skipped_out_of_window: 2,
            }
        );
        assert_eq!(cross_tenant::pending_metric_rollup_hours(&db).await.expect("1 dirty late hour"), 1);

        // Pure duplicate batch must NOT bump dirty_seq.
        let dirty_before =
            count(&mut admin, "SELECT dirty_seq FROM app.metric_rollup_hours WHERE rolled_seq < dirty_seq").await;
        let dup_only = cross_tenant::insert_metric_samples(
            &db,
            &[MetricSampleInput { id: deterministic_sample_id(3, 7), ..late_sample.clone() }],
        )
        .await
        .expect("dup only");
        assert_eq!(dup_only.inserted, 0);
        assert_eq!(dup_only.skipped_duplicate, 1);
        let dirty_after =
            count(&mut admin, "SELECT dirty_seq FROM app.metric_rollup_hours WHERE rolled_seq < dirty_seq").await;
        assert_eq!(dirty_after, dirty_before, "duplicate sample must not bump dirty_seq");

        // Roll up the late-arriving hour and verify exact updated count (61) and peak values!
        let late_rollup = cross_tenant::rollup_metrics(&db, 4).await.expect("late rollup");
        assert_eq!(
            (late_rollup.hours_rolled, late_rollup.rows_upserted, late_rollup.skipped_missing_partition),
            (1, 1, 0)
        );

        let mut tx1 = scope1.begin_read(&db).await.expect("read late rollup");
        let updated = tx1.metric_rollups(&d1, late_hour, late_hour + MS_PER_HOUR, 1).await.expect("updated");
        assert_eq!(updated.len(), 1);
        assert_eq!(updated[0].samples, 61);
        assert_eq!(updated[0].cpu_per_mille_max, 999);
        assert_eq!(updated[0].memory_used_bytes_max, 16_000_000_000);
        assert_eq!(updated[0].memory_total_bytes, 34_359_738_368);
        assert_eq!(updated[0].disk_used_bytes_max, 400_000_000_000);
        assert_eq!(updated[0].disk_total_bytes, 600_000_000_000);
        drop(tx1);

        // 8. Missed runs + missing rollup partition + direct SQL backfill + >14-month expiry drop:
        //    (a) Expiring sample partition 100 days ago whose target metric_rollups partition was dropped.
        create_sample_partition(&mut admin, &db_name, 100).await;
        let owner = format!("{db_name}_owner");
        must(
            &mut admin,
            &format!(
                "SET ROLE {owner};
                 DO $do$
                 DECLARE
                     m date := date_trunc('month', ((now() AT TIME ZONE 'UTC')::date - 100))::date;
                     p name := 'metric_rollups_' || to_char(m, 'YYYYMM');
                 BEGIN
                     IF to_regclass(format('app.%I', p)) IS NOT NULL THEN
                         EXECUTE format('ALTER TABLE app.metric_rollups DETACH PARTITION app.%I', p);
                         EXECUTE format('DROP TABLE app.%I', p);
                     END IF;
                 END
                 $do$;
                 RESET ROLE;"
            ),
        )
        .await;
        // Direct SQL insert (bypassing x_insert_metric_samples) into day-100!
        let day100_hour = today_ms - 100 * MS_PER_DAY + 2 * MS_PER_HOUR;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_samples (
                     id, tenant_id, device_id, sampled_at,
                     cpu_per_mille, memory_used_bytes, memory_total_bytes,
                     disk_used_bytes, disk_total_bytes
                 ) VALUES (
                     '{}'::uuid, '{t1}'::uuid, '{d1}'::uuid,
                     'epoch'::timestamptz + {day100_hour} * interval '1 millisecond',
                     777, 1000, 2000, 3000, 4000
                 )",
                deterministic_sample_id(4, 1)
            ),
        )
        .await;
        // Also seed a 500-day-old sample partition (> 14 months old, past rollup retention): must drop
        // immediately without deferring!
        create_sample_partition(&mut admin, &db_name, 500).await;
        let day500_hour = today_ms - 500 * MS_PER_DAY + MS_PER_HOUR;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_samples (
                     id, tenant_id, device_id, sampled_at,
                     cpu_per_mille, memory_used_bytes, memory_total_bytes,
                     disk_used_bytes, disk_total_bytes
                 ) VALUES (
                     '{}'::uuid, '{t1}'::uuid, '{d1}'::uuid,
                     'epoch'::timestamptz + {day500_hour} * interval '1 millisecond',
                     111, 100, 200, 300, 400
                 )",
                deterministic_sample_id(4, 2)
            ),
        )
        .await;

        // Pass 1 of roll_partitions: drops day-500 (>14m), backfills day-100 into metric_rollup_hours,
        // recreates day-100's missing metric_rollups_YYYYMM partition, and DEFERS dropping day-100!
        let r1 = cross_tenant::roll_partitions(&db).await.expect("roll pass 1");
        assert_eq!(r1, 2, "1 dropped (day-500) + 1 created (day-100 target rollup partition)");
        assert!(!sample_partition_exists(&mut admin, 500).await, "500-day-old partition dropped immediately");
        assert!(sample_partition_exists(&mut admin, 100).await, "day-100 deferred until rolled up");
        assert_eq!(cross_tenant::pending_metric_rollup_hours(&db).await.expect("day-100 dirty"), 1);

        // Pass 2: rollup_metrics rolls up day-100!
        let r2 = cross_tenant::rollup_metrics(&db, 4).await.expect("rollup day-100");
        assert_eq!((r2.hours_rolled, r2.rows_upserted, r2.skipped_missing_partition), (1, 1, 0));

        // Pass 3: roll_partitions now drops day-100 cleanly!
        let r3 = cross_tenant::roll_partitions(&db).await.expect("drop day-100");
        assert_eq!(r3, 1);
        assert!(!sample_partition_exists(&mut admin, 100).await);

        let mut tx1 = scope1.begin_read(&db).await.expect("verify day-100 rollup");
        let day100_rollup = tx1.metric_rollups(&d1, day100_hour, day100_hour + MS_PER_HOUR, 1).await.expect("r");
        assert_eq!(day100_rollup.len(), 1);
        assert_eq!(day100_rollup[0].cpu_per_mille_max, 777);
        drop(tx1);

        // 9. Missing target rollup partition signal when rollup_metrics runs before roll_partitions:
        let day95_hour = today_ms - 95 * MS_PER_DAY;
        create_sample_partition(&mut admin, &db_name, 95).await;
        // Drop day-95's rollup month if present.
        must(
            &mut admin,
            &format!(
                "SET ROLE {owner};
                 DO $do$
                 DECLARE
                     m date := date_trunc('month', ((now() AT TIME ZONE 'UTC')::date - 95))::date;
                     p name := 'metric_rollups_' || to_char(m, 'YYYYMM');
                 BEGIN
                     IF to_regclass(format('app.%I', p)) IS NOT NULL THEN
                         EXECUTE format('ALTER TABLE app.metric_rollups DETACH PARTITION app.%I', p);
                         EXECUTE format('DROP TABLE app.%I', p);
                     END IF;
                 END
                 $do$;
                 RESET ROLE;"
            ),
        )
        .await;
        let rep95 = cross_tenant::insert_metric_samples(
            &db,
            &[MetricSampleInput {
                id: deterministic_sample_id(5, 1),
                tenant: t1.clone(),
                device: d1.clone(),
                sampled_ms: day95_hour,
                values: late_sample.values,
            }],
        )
        .await
        .expect("insert day95");
        assert_eq!(rep95.inserted, 1);
        let missing = cross_tenant::rollup_metrics(&db, 4).await.expect("missing partition signal");
        assert_eq!(missing.skipped_missing_partition, 1);
        assert_eq!(missing.hours_rolled, 0);
        // roll_partitions creates the missing rollup month, then rollup succeeds, then day-95 drops.
        assert!(cross_tenant::roll_partitions(&db).await.expect("create missing rollup month") >= 1);
        let fixed = cross_tenant::rollup_metrics(&db, 4).await.expect("rollup after create");
        assert_eq!((fixed.hours_rolled, fixed.rows_upserted, fixed.skipped_missing_partition), (1, 1, 0));
        assert_eq!(cross_tenant::roll_partitions(&db).await.expect("drop day95"), 1);

        // 10. Current open UTC hour is NOT rolled up early; zero-limit fast-path returns (0, 0, 0).
        let current_hour = utc_current_hour_ms(&mut admin).await;
        let open_rep = cross_tenant::insert_metric_samples(
            &db,
            &[MetricSampleInput {
                id: deterministic_sample_id(6, 1),
                tenant: t1.clone(),
                device: d1.clone(),
                sampled_ms: current_hour,
                values: late_sample.values,
            }],
        )
        .await
        .expect("insert open hour");
        assert_eq!(open_rep.inserted, 1);
        let zero = cross_tenant::rollup_metrics(&db, 0).await.expect("zero limit");
        assert_eq!((zero.hours_rolled, zero.rows_upserted, zero.skipped_missing_partition), (0, 0, 0));
        let open_rollup = cross_tenant::rollup_metrics(&db, 4).await.expect("open hour skipped");
        assert_eq!(open_rollup.hours_rolled, 0);

        // 11. Validation refusals (MT-124.4):
        //     - Empty batch returns zeroes.
        assert_eq!(
            cross_tenant::insert_metric_samples(&db, &[]).await.expect("empty batch"),
            MetricSampleInsertReport::default()
        );
        //     - Batch > 5,000 refused in Rust before DB.
        let over: Vec<MetricSampleInput> = (0..=METRIC_SAMPLE_BATCH_MAX)
            .map(|i| MetricSampleInput {
                id: deterministic_sample_id(7, u32::try_from(i).expect("i")),
                ..late_sample.clone()
            })
            .collect();
        assert_eq!(
            cross_tenant::insert_metric_samples(&db, &over).await.expect_err("over 5000").kind(),
            ErrorKind::Invalid
        );
        //     - Duplicate sample IDs in one batch refused with 22023.
        let dup_ids = vec![
            MetricSampleInput {
                id: deterministic_sample_id(8, 1),
                sampled_ms: current_hour + 1000,
                ..late_sample.clone()
            },
            MetricSampleInput {
                id: deterministic_sample_id(8, 1),
                sampled_ms: current_hour + 2000,
                ..late_sample.clone()
            },
        ];
        assert_eq!(
            cross_tenant::insert_metric_samples(&db, &dup_ids).await.expect_err("dup ids").kind(),
            ErrorKind::Invalid
        );
        //     - Direct SQL validation: NULL array, unequal length, NULL element, non-finite timestamptz -> 22023.
        let mut web_conn = super::web(&database).await;
        for bad_sql in [
            "SELECT * FROM app.x_insert_metric_samples(NULL, '{}', '{}', '{}', '{}', '{}', '{}', '{}', '{}')",
            "SELECT * FROM app.x_insert_metric_samples(ARRAY['00000000-0000-4000-8000-000000000001'::uuid], '{}', '{}', '{}', '{}', '{}', '{}', '{}', '{}')",
            "SELECT * FROM app.x_insert_metric_samples(ARRAY['00000000-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000006'::uuid], ARRAY['infinity'::timestamptz], ARRAY[10], ARRAY[1], ARRAY[2], ARRAY[1], ARRAY[2])",
            "SELECT * FROM app.x_insert_metric_samples(ARRAY['00000000-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000006'::uuid], ARRAY[now()], ARRAY[NULL::integer], ARRAY[1], ARRAY[2], ARRAY[1], ARRAY[2])",
            "SELECT * FROM app.x_insert_metric_samples(ARRAY['00000000-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000001'::uuid], ARRAY['00000001-0000-4000-8000-000000000006'::uuid], ARRAY[now()], ARRAY[1001], ARRAY[1], ARRAY[2], ARRAY[1], ARRAY[2])",
        ] {
            let err = exec(&mut web_conn, bad_sql).await.expect_err("bad sql must fail");
            assert_eq!(sqlstate(&err), "22023", "{bad_sql}");
        }
        web_conn.close().await.expect("close web");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_125_mt_111_restore_purge_preserves_unrolled_metric_samples_while_purging_job_output() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db_name = database.name().to_owned();
        let owner = format!("{db_name}_owner");
        let t1 = fixture_id(1, 1);
        let d1 = fixture_id(1, 6);
        let j1 = fixture_id(1, 0x0b);

        // Create an expiring unrolled metric_samples partition (20 days ago) with 1 sample.
        create_sample_partition(&mut admin, &db_name, 20).await;
        let today_ms = utc_today_start_ms(&mut admin).await;
        let day20_ms = today_ms - 20 * MS_PER_DAY + MS_PER_HOUR;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_samples (
                     id, tenant_id, device_id, sampled_at,
                     cpu_per_mille, memory_used_bytes, memory_total_bytes,
                     disk_used_bytes, disk_total_bytes
                 ) VALUES (
                     '{}'::uuid, '{t1}'::uuid, '{d1}'::uuid,
                     'epoch'::timestamptz + {day20_ms} * interval '1 millisecond',
                     555, 1000, 2000, 3000, 4000
                 )",
                new_id(50)
            ),
        )
        .await;

        // Also create an expired job_output partition (5 months ago) with 1 expired row.
        must(
            &mut admin,
            &format!(
                "SET ROLE {owner};
                 DO $do$
                 DECLARE
                     m date := (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '5 months')::date;
                     p name := 'job_output_' || to_char(m, 'YYYYMM');
                 BEGIN
                     EXECUTE format(
                         'CREATE TABLE app.%I PARTITION OF app.job_output FOR VALUES FROM (%L) TO (%L)',
                         p, m::timestamp AT TIME ZONE 'UTC', (m + interval '1 month')::timestamp AT TIME ZONE 'UTC'
                     );
                 END
                 $do$;
                 RESET ROLE;
                 INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                 VALUES ('{}'::uuid, '{t1}'::uuid, '{j1}'::uuid, 100, 'stdout', 'old'::bytea,
                         (date_trunc('month', now() AT TIME ZONE 'UTC') - interval '5 months')::timestamp AT TIME ZONE 'UTC' + interval '1 day')",
                new_id(51)
            ),
        )
        .await;

        let mig_url = database.migration_url();
        let report = maintenance::purge_expired_job_output(&mig_url, cross_tenant::OUTPUT_PURGE_BATCH)
            .await
            .expect("restore purge");
        assert!(report.partitions_changed >= 1, "expired job_output partition dropped");
        assert!(
            sample_partition_exists(&mut admin, 20).await,
            "unrolled metric_samples day-20 must survive restore quarantine purge"
        );
        let expired_out =
            count(&mut admin, "SELECT count(*) FROM app.job_output WHERE received_at < now() - interval '90 days'")
                .await;
        assert_eq!(expired_out, 0, "expired job_output was dropped");

        database.destroy().await;
    });
}

#[test]
fn q_41_mt_34_metric_sizing_composite_key_comparison_and_query_plans() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let t1 = id(&fixture_id(1, 1));
        let s1 = id(&fixture_id(1, 2));

        // Seed 2,500 devices in tenant 1 (reusing fixture device 1 + 2,499 new devices).
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version)
                 SELECT md5('q41-dev-' || g::text)::uuid, '{t1}'::uuid, '{s1}'::uuid, now(),
                        'ws-' || lpad(g::text, 4, '0'), 'windows', 'x86_64', '0.1.0'
                 FROM generate_series(1, 2499) AS g"
            ),
        )
        .await;
        let device_ids: Vec<Id> = sqlx::query_scalar::<_, sqlx::types::Uuid>(
            "SELECT id FROM app.devices WHERE tenant_id = $1::uuid ORDER BY id",
        )
        .bind(t1.as_str())
        .fetch_all(&mut admin)
        .await
        .expect("2500 devices")
        .into_iter()
        .map(crate::convert::id)
        .collect();
        assert_eq!(device_ids.len(), 2_500);

        must(&mut admin, "DELETE FROM app.metric_samples; DELETE FROM app.metric_rollups;").await;

        // Measure 4 full hours at 2,500 devices (4 * 150,000 = 600,000 sample rows in yesterday's partition)
        // — Wait: keep normal test fast (< ~5 s): seed 1 full hour (150,000 rows = 60 minutes * 2,500 devices)
        // in yesterday's partition using realistic batches, PLUS 4 distinct completed hours (4 * 25,000 = 100,000
        // rows or 4 full hours if fast) — let's measure 1 full 2,500-device minute batch via x_insert_metric_samples
        // for exact WAL/write cost, then seed 4 completed hours * 15 samples/hr (150,000 rows total) in both
        // Layout A (MT-84) and Layout B (scratch composite-key) so the comparison is exact on identical rows!
        let today_ms = utc_today_start_ms(&mut admin).await;
        let yday_start = today_ms - MS_PER_DAY;

        // 1. Measure exact WAL and wall-clock latency for ONE 2,500-device minute batch through
        //    app.x_insert_metric_samples (Layout A, production MT-84).
        let minute0_batch: Vec<MetricSampleInput> = device_ids
            .iter()
            .enumerate()
            .map(|(i, dev)| MetricSampleInput {
                id: deterministic_sample_id(10, u32::try_from(i).expect("i")),
                tenant: t1.clone(),
                device: dev.clone(),
                sampled_ms: yday_start,
                values: MetricSampleValues {
                    cpu_per_mille: u16::try_from((i * 13) % 1000).expect("cpu"),
                    memory_used_bytes: 6_000_000_000 + u64::try_from(i).expect("i") * 1_048_576,
                    memory_total_bytes: 17_179_869_184,
                    disk_used_bytes: 150_000_000_000 + u64::try_from(i).expect("i") * 4_194_304,
                    disk_total_bytes: 536_870_912_000,
                },
            })
            .collect();

        let lsn_before_a: String =
            sqlx::query_scalar("SELECT pg_current_wal_lsn()::text").fetch_one(&mut admin).await.expect("lsn before a");
        let t_write_a = Instant::now();
        let rep = cross_tenant::insert_metric_samples(&db, &minute0_batch).await.expect("insert 2500 batch");
        let write_a_ms = t_write_a.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(rep.inserted, 2_500);
        let wal_batch_a: i64 = sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::bigint")
            .bind(&lsn_before_a)
            .fetch_one(&mut admin)
            .await
            .expect("wal batch a");

        // 2. Seed 4 full completed hours of 2,500 devices * 60 minutes (600,000 rows total — wait: 4 hours
        //    * 150,000 = 600,000 rows takes ~1.5s via SQL generate_series and gives an EXACT 4-hour 2,500-device
        //    x_rollup_metrics(4) benchmark!).
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_samples (
                     id, tenant_id, device_id, sampled_at,
                     cpu_per_mille, memory_used_bytes, memory_total_bytes,
                     disk_used_bytes, disk_total_bytes
                 )
                 SELECT
                     md5('s-' || d.rn::text || '-' || m::text)::uuid,
                     '{t1}'::uuid,
                     d.id,
                     ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC' + make_interval(mins => m),
                     ((d.rn * 13 + m * 7) % 1000)::integer,
                     6000000000::bigint + (d.rn::bigint * 1048576) + (m::bigint * 65536),
                     17179869184::bigint,
                     150000000000::bigint + (d.rn::bigint * 4194304) + (m::bigint * 1024),
                     536870912000::bigint
                 FROM (
                     SELECT id, row_number() OVER (ORDER BY id) AS rn
                     FROM app.devices WHERE tenant_id = '{t1}'::uuid
                 ) AS d
                 CROSS JOIN generate_series(1, 239) AS m"
            ),
        )
        .await;
        // Mark hours 0..=3 dirty for x_rollup_metrics(4).
        must(
            &mut admin,
            "INSERT INTO app.metric_rollup_hours (hour, dirty_seq, rolled_seq)
             SELECT ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC' + make_interval(hours => h), 1, 0
             FROM generate_series(0, 3) AS h
             ON CONFLICT (hour) DO UPDATE SET dirty_seq = app.metric_rollup_hours.dirty_seq + 1",
        )
        .await;
        must(&mut admin, "VACUUM ANALYZE app.metric_samples").await;

        let yday_part = text(
            &mut admin,
            "SELECT 'app.metric_samples_' || to_char((now() AT TIME ZONE 'UTC')::date - 1, 'YYYYMMDD')",
        )
        .await;
        let sample_rows_a = count(&mut admin, &format!("SELECT count(*) FROM {yday_part}")).await;
        assert_eq!(sample_rows_a, 600_000, "4 full hours * 60 min * 2,500 devices");

        let (heap_a, idx_a, total_a): (i64, i64, i64) = sqlx::query_as(
            "SELECT pg_relation_size($1::regclass), pg_indexes_size($1::regclass), pg_total_relation_size($1::regclass)",
        )
        .bind(&yday_part)
        .fetch_one(&mut admin)
        .await
        .expect("sizes a");

        // 3. Measure x_rollup_metrics(4) wall-clock time & WAL on 600,000 rows (4 full 2,500-device hours!).
        let lsn_before_rollup: String = sqlx::query_scalar("SELECT pg_current_wal_lsn()::text")
            .fetch_one(&mut admin)
            .await
            .expect("lsn before rollup");
        let t_rollup = Instant::now();
        let rollup_rep = cross_tenant::rollup_metrics(&db, 4).await.expect("rollup 4 hours at 2500 devices");
        let rollup_4h_ms = t_rollup.elapsed().as_secs_f64() * 1000.0;
        let wal_rollup_4h: i64 = sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::bigint")
            .bind(&lsn_before_rollup)
            .fetch_one(&mut admin)
            .await
            .expect("wal rollup 4h");
        assert_eq!(
            (rollup_rep.hours_rolled, rollup_rep.rows_upserted, rollup_rep.skipped_missing_partition),
            (4, 10_000, 0)
        );
        assert!(
            rollup_4h_ms < 15_000.0,
            "MT-23: x_rollup_metrics(4) at 2,500 devices took {rollup_4h_ms:.1} ms (must stay well below 30 s)"
        );

        // Capture EXPLAIN (ANALYZE, BUFFERS) for one 1-hour aggregation query on 600,000-row partition.
        let explain_rollup: Vec<String> = sqlx::query_scalar(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT s.tenant_id, s.device_id,
                    least(count(*), 3600)::integer,
                    round(avg(s.cpu_per_mille))::integer,
                    max(s.cpu_per_mille)::integer
             FROM app.metric_samples AS s
             WHERE s.sampled_at >= ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC'
               AND s.sampled_at < ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC' + interval '1 hour'
             GROUP BY s.tenant_id, s.device_id",
        )
        .fetch_all(&mut admin)
        .await
        .expect("explain rollup");

        must(&mut admin, "VACUUM ANALYZE app.metric_rollups").await;
        let rollup_part = text(
            &mut admin,
            "SELECT 'app.metric_rollups_' || to_char(((now() AT TIME ZONE 'UTC')::date - 1), 'YYYYMM')",
        )
        .await;
        let (r_heap_a, r_idx_a, r_total_a): (i64, i64, i64) = sqlx::query_as(
            "SELECT pg_relation_size($1::regclass), pg_indexes_size($1::regclass), pg_total_relation_size($1::regclass)",
        )
        .bind(&rollup_part)
        .fetch_one(&mut admin)
        .await
        .expect("rollup sizes a");

        // 4. Scratch composite-key Layout B comparison (Q-41) on identical 600,000 sample rows + 10,000 rollup rows
        //    in a temporary schema outside `app`.
        must(
            &mut admin,
            "CREATE SCHEMA scratch_q41;
             CREATE TABLE scratch_q41.metric_samples_composite (
                 tenant_id uuid NOT NULL,
                 device_id uuid NOT NULL,
                 sampled_at timestamptz NOT NULL,
                 cpu_per_mille integer NOT NULL,
                 memory_used_bytes bigint NOT NULL,
                 memory_total_bytes bigint NOT NULL,
                 disk_used_bytes bigint NOT NULL,
                 disk_total_bytes bigint NOT NULL,
                 PRIMARY KEY (tenant_id, device_id, sampled_at)
             );
             CREATE TABLE scratch_q41.metric_rollups_composite (
                 tenant_id uuid NOT NULL,
                 device_id uuid NOT NULL,
                 hour timestamptz NOT NULL,
                 samples integer NOT NULL,
                 cpu_per_mille_avg integer NOT NULL,
                 cpu_per_mille_max integer NOT NULL,
                 memory_used_bytes_avg bigint NOT NULL,
                 memory_used_bytes_max bigint NOT NULL,
                 memory_total_bytes bigint NOT NULL,
                 disk_used_bytes_max bigint NOT NULL,
                 disk_total_bytes bigint NOT NULL,
                 PRIMARY KEY (tenant_id, device_id, hour)
             );",
        )
        .await;

        // Measure 1-minute 2,500-device batch write latency & WAL on Layout B.
        let lsn_before_b: String =
            sqlx::query_scalar("SELECT pg_current_wal_lsn()::text").fetch_one(&mut admin).await.expect("lsn before b");
        let t_write_b = Instant::now();
        must(
            &mut admin,
            &format!(
                "INSERT INTO scratch_q41.metric_samples_composite
                 SELECT tenant_id, device_id, sampled_at, cpu_per_mille,
                        memory_used_bytes, memory_total_bytes, disk_used_bytes, disk_total_bytes
                 FROM {yday_part}
                 WHERE sampled_at = ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC'"
            ),
        )
        .await;
        let write_b_ms = t_write_b.elapsed().as_secs_f64() * 1000.0;
        let wal_batch_b: i64 = sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::bigint")
            .bind(&lsn_before_b)
            .fetch_one(&mut admin)
            .await
            .expect("wal batch b");

        // Load all remaining 597,500 sample rows + all 10,000 rollup rows into Layout B.
        must(
            &mut admin,
            &format!(
                "INSERT INTO scratch_q41.metric_samples_composite
                 SELECT tenant_id, device_id, sampled_at, cpu_per_mille,
                        memory_used_bytes, memory_total_bytes, disk_used_bytes, disk_total_bytes
                 FROM {yday_part}
                 WHERE sampled_at > ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC';
                 INSERT INTO scratch_q41.metric_rollups_composite
                 SELECT tenant_id, device_id, hour, samples, cpu_per_mille_avg, cpu_per_mille_max,
                        memory_used_bytes_avg, memory_used_bytes_max, memory_total_bytes,
                        disk_used_bytes_max, disk_total_bytes
                 FROM {rollup_part};"
            ),
        )
        .await;
        must(&mut admin, "VACUUM ANALYZE scratch_q41.metric_samples_composite").await;
        must(&mut admin, "VACUUM ANALYZE scratch_q41.metric_rollups_composite").await;

        let (heap_b, idx_b, total_b): (i64, i64, i64) = sqlx::query_as(
            "SELECT pg_relation_size('scratch_q41.metric_samples_composite'),
                    pg_indexes_size('scratch_q41.metric_samples_composite'),
                    pg_total_relation_size('scratch_q41.metric_samples_composite')",
        )
        .fetch_one(&mut admin)
        .await
        .expect("sizes b");
        let (r_heap_b, r_idx_b, r_total_b): (i64, i64, i64) = sqlx::query_as(
            "SELECT pg_relation_size('scratch_q41.metric_rollups_composite'),
                    pg_indexes_size('scratch_q41.metric_rollups_composite'),
                    pg_total_relation_size('scratch_q41.metric_rollups_composite')",
        )
        .fetch_one(&mut admin)
        .await
        .expect("rollup sizes b");

        // 5. Measure WAL of dropping a populated daily partition via DETACH + DROP.
        let owner = format!("{}_owner", database.name());
        create_sample_partition(&mut admin, database.name(), 20).await;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.metric_samples
                 SELECT md5('drop-' || id::text)::uuid, tenant_id, device_id,
                        sampled_at - interval '19 days',
                        cpu_per_mille, memory_used_bytes, memory_total_bytes, disk_used_bytes, disk_total_bytes
                 FROM {yday_part}
                 LIMIT 25000"
            ),
        )
        .await;
        let lsn_before_drop: String = sqlx::query_scalar("SELECT pg_current_wal_lsn()::text")
            .fetch_one(&mut admin)
            .await
            .expect("lsn before drop");
        must(
            &mut admin,
            &format!(
                "SET ROLE {owner};
                 DO $do$
                 DECLARE p name := 'metric_samples_' || to_char((now() AT TIME ZONE 'UTC')::date - 20, 'YYYYMMDD');
                 BEGIN
                     EXECUTE format('ALTER TABLE app.metric_samples DETACH PARTITION app.%I', p);
                     EXECUTE format('DROP TABLE app.%I', p);
                 END
                 $do$;
                 RESET ROLE;"
            ),
        )
        .await;
        let wal_drop_part: i64 = sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::bigint")
            .bind(&lsn_before_drop)
            .fetch_one(&mut admin)
            .await
            .expect("wal drop part");

        // 6. Verify MT-34 query plans as the web role under RLS for TenantTx::metric_samples and metric_rollups!
        let mut web = super::web(&database).await;
        let mut wtx = web.begin().await.expect("begin web tx");
        sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
            .bind(t1.as_str())
            .execute(&mut *wtx)
            .await
            .expect("set tenant");
        let sample_plan: Vec<String> = sqlx::query_scalar(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT id, device_id, sampled_at, cpu_per_mille
             FROM app.metric_samples
             WHERE tenant_id = $1::uuid
               AND device_id = $2::uuid
               AND sampled_at >= ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC'
               AND sampled_at < (now() AT TIME ZONE 'UTC')::date::timestamp AT TIME ZONE 'UTC'
             ORDER BY sampled_at DESC
             LIMIT 100",
        )
        .bind(t1.as_str())
        .bind(device_ids[0].as_str())
        .fetch_all(&mut *wtx)
        .await
        .expect("explain sample read");
        let sample_plan_text = sample_plan.join("\n");
        assert!(
            sample_plan_text.contains("Index Scan") && !sample_plan_text.contains("Seq Scan"),
            "MT-34 sample read must use tenant-leading index:\n{sample_plan_text}"
        );

        let rollup_plan: Vec<String> = sqlx::query_scalar(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT id, device_id, hour, samples, cpu_per_mille_avg
             FROM app.metric_rollups
             WHERE tenant_id = $1::uuid
               AND device_id = $2::uuid
               AND hour >= ((now() AT TIME ZONE 'UTC')::date - 1)::timestamp AT TIME ZONE 'UTC'
               AND hour < (now() AT TIME ZONE 'UTC')::date::timestamp AT TIME ZONE 'UTC'
             ORDER BY hour ASC
             LIMIT 100",
        )
        .bind(t1.as_str())
        .bind(device_ids[0].as_str())
        .fetch_all(&mut *wtx)
        .await
        .expect("explain rollup read");
        let rollup_plan_text = rollup_plan.join("\n");
        assert!(
            rollup_plan_text.contains("Index Scan") && !rollup_plan_text.contains("Seq Scan"),
            "MT-34 rollup read must use tenant-leading index:\n{rollup_plan_text}"
        );
        wtx.rollback().await.expect("rollback explain tx");
        web.close().await.expect("close web");

        // Print full Q-41 comparison numbers for docs/schema.md (`-- --nocapture`).
        eprintln!(
            "\n=== Q-41 Metric Sizing Benchmark (PostgreSQL 18.7, 2,500 devices, 600,000 samples / 10,000 rollups) ===\n\
             Layout A (MT-84 samples):   heap={heap_a} B ({:.1} B/row), idx={idx_a} B ({:.1} B/row), total={total_a} B ({:.1} B/row)\n\
             Layout B (composite samp):  heap={heap_b} B ({:.1} B/row), idx={idx_b} B ({:.1} B/row), total={total_b} B ({:.1} B/row) [ratio={:.3}x]\n\
             Layout A (MT-84 rollups):   heap={r_heap_a} B ({:.1} B/row), idx={r_idx_a} B ({:.1} B/row), total={r_total_a} B ({:.1} B/row)\n\
             Layout B (composite roll):  heap={r_heap_b} B ({:.1} B/row), idx={r_idx_b} B ({:.1} B/row), total={r_total_b} B ({:.1} B/row) [ratio={:.3}x]\n\
             2,500-device 1-min batch A: time={write_a_ms:.2} ms, WAL={wal_batch_a} B ({:.1} B/row)\n\
             2,500-device 1-min batch B: time={write_b_ms:.2} ms, WAL={wal_batch_b} B ({:.1} B/row)\n\
             x_rollup_metrics(4) (600k): time={rollup_4h_ms:.2} ms, WAL={wal_rollup_4h} B\n\
             DETACH+DROP daily part WAL: {wal_drop_part} B\n\
             --- EXPLAIN 1-hour rollup (600k-row daily partition) ---\n{}\n\
             --- EXPLAIN TenantTx::metric_samples ---\n{}\n\
             --- EXPLAIN TenantTx::metric_rollups ---\n{}\n",
            heap_a as f64 / 600_000.0,
            idx_a as f64 / 600_000.0,
            total_a as f64 / 600_000.0,
            heap_b as f64 / 600_000.0,
            idx_b as f64 / 600_000.0,
            total_b as f64 / 600_000.0,
            total_b as f64 / total_a as f64,
            r_heap_a as f64 / 10_000.0,
            r_idx_a as f64 / 10_000.0,
            r_total_a as f64 / 10_000.0,
            r_heap_b as f64 / 10_000.0,
            r_idx_b as f64 / 10_000.0,
            r_total_b as f64 / 10_000.0,
            r_total_b as f64 / r_total_a as f64,
            wal_batch_a as f64 / 2_500.0,
            wal_batch_b as f64 / 2_500.0,
            explain_rollup.join("\n"),
            sample_plan_text,
            rollup_plan_text,
        );

        must(&mut admin, "DROP SCHEMA scratch_q41 CASCADE").await;
        db.close().await;
        database.destroy().await;
    });
}
