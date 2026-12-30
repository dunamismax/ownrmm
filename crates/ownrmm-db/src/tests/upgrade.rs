//! Upgrade, migration safety, candidate readiness, and active-server fence tests (`TM-56`, `MT-19`,
//! `MT-23`, `MT-40`, `P1.9c`).

use std::time::{Duration, Instant};

use ownrmm_proto::encoding::Id;
use sqlx::{AssertSqlSafe, Connection, Executor};

use crate::credentials::{SealedPlace, SealingKeys};
use crate::testing::{TestDatabase, run};
use crate::{
    ACTIVE_FENCE_KEY_HI, ACTIVE_FENCE_KEY_LO, ErrorKind, FenceAttempt, JobWakeListener, LISTENER_APPLICATION_NAME,
    migrate_up_to, migrate_with_lock_timeout, migration_versions,
};

fn test_sealing_keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "5a".repeat(32))).expect("valid sealing keys")
}

fn wrong_sealing_keys() -> SealingKeys {
    SealingKeys::parse(&format!("1:{}", "6b".repeat(32))).expect("valid wrong sealing keys")
}

#[test]
fn tm_56_migrate_from_every_old_schema_version_to_current_preserves_data_and_readiness() {
    run(async {
        let versions = migration_versions();
        assert_eq!(
            versions,
            vec![
                1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24, 25, 26, 27, 28,
                29, 30, 31, 32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52
            ],
            "update test if a new migration is added"
        );
        let keys = test_sealing_keys();

        // Rehearse clean install (0) and every historical schema version (1..=51) stepping forward to 52.
        for start_version in 0..=51i64 {
            let Some(database) = TestDatabase::create_unmigrated().await else { return };
            let mig_url = database.migration_url();
            let web_url = database.web_url();

            if start_version > 0 {
                migrate_up_to(&mig_url, start_version, Duration::from_secs(5))
                    .await
                    .unwrap_or_else(|e| panic!("migrate_up_to({start_version}) failed: {e}"));
            }

            // Seed realistic live rows compatible with `start_version` so we prove forward migrations preserve
            // existing data without destructive loss.
            let mut admin = database.connect_as_superuser(true).await;
            let op_id = Id::from_bytes([1u8; 16]);
            let tenant_id = Id::from_bytes([2u8; 16]);
            let site_id = Id::from_bytes([3u8; 16]);
            let dev_id = Id::from_bytes([4u8; 16]);
            let job_id = Id::from_bytes([5u8; 16]);

            if start_version >= 1 {
                let sealed =
                    keys.seal(SealedPlace::OperatorTotpSeed, &op_id, [0x22; 24], &[0x11; 20]).expect("seal totp");
                sqlx::query(
                    "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                     VALUES ($1::uuid, 'op@example.test', 'Op', true, now())",
                )
                .bind(op_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed operator");
                sqlx::query(
                    "INSERT INTO app.operator_totp (operator_id, seed_sealed, seed_key_version, created_at)
                     VALUES ($1::uuid, $2, $3, now())",
                )
                .bind(op_id.as_str())
                .bind(&sealed.bytes)
                .bind(i32::try_from(sealed.key_version).expect("v"))
                .execute(&mut admin)
                .await
                .expect("seed operator_totp");
            }

            if start_version >= 2 {
                sqlx::query("INSERT INTO app.tenants (id, name, created_at) VALUES ($1::uuid, 'Clinic', now())")
                    .bind(tenant_id.as_str())
                    .execute(&mut admin)
                    .await
                    .expect("seed tenant");
                sqlx::query(
                    "INSERT INTO app.tenant_settings (id, tenant_id, updated_at) VALUES ($1::uuid, $1::uuid, now())",
                )
                .bind(tenant_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed tenant_settings");
                sqlx::query(
                    "INSERT INTO app.audit_chain_heads (id, tenant_id, seq, head_hash)
                     VALUES ($1::uuid, $1::uuid, 0, $2)",
                )
                .bind(tenant_id.as_str())
                .bind(&[0u8; 32][..])
                .execute(&mut admin)
                .await
                .expect("seed audit_chain_heads");
                sqlx::query(
                    "INSERT INTO app.sites (id, tenant_id, name, created_at)
                     VALUES ($1::uuid, $2::uuid, 'HQ', now())",
                )
                .bind(site_id.as_str())
                .bind(tenant_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed site");
                sqlx::query(
                    "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version)
                     VALUES ($1::uuid, $2::uuid, $3::uuid, now(), 'ws-01', 'windows', 'x86_64', '0.1.0')",
                )
                .bind(dev_id.as_str())
                .bind(tenant_id.as_str())
                .bind(site_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed device");
                sqlx::query(
                    "INSERT INTO app.jobs (
                         id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                         timeout_s, output_cap_bytes, created_at, expires_at
                     ) VALUES (
                         $1::uuid, $2::uuid, $3::uuid, $4::uuid, 'queued', 'powershell', 'Write-Output ok', $5,
                         60, 4096, now(), now() + interval '1 hour'
                     )",
                )
                .bind(job_id.as_str())
                .bind(tenant_id.as_str())
                .bind(dev_id.as_str())
                .bind(op_id.as_str())
                .bind(&[0x33u8; 32][..])
                .execute(&mut admin)
                .await
                .expect("seed job");
                let alert_id = Id::from_bytes([7u8; 16]);
                sqlx::query(
                    "INSERT INTO app.alerts (
                         id, tenant_id, device_id, kind, severity, dedup_key, title, opened_at, last_seen_at
                     ) VALUES (
                         $1::uuid, $2::uuid, $3::uuid, 'disk_space', 'warning', 'disk_space:test',
                         'Legacy alert before 0014', now(), now()
                     )",
                )
                .bind(alert_id.as_str())
                .bind(tenant_id.as_str())
                .bind(dev_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed pre-0014 alert");
            }

            if start_version >= 6 {
                let chunk_id = Id::from_bytes([6u8; 16]);
                sqlx::query(
                    "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
                     VALUES ($1::uuid, $2::uuid, $3::uuid, 0, 'stdout', $4, now())",
                )
                .bind(chunk_id.as_str())
                .bind(tenant_id.as_str())
                .bind(job_id.as_str())
                .bind(&b"hello"[..])
                .execute(&mut admin)
                .await
                .expect("seed partitioned job_output");
            }
            if start_version == 43 {
                // MT-277, MT-279, SI-35: seed a signed queued script job whose statement JSON holds a valid 16-hex
                // key_id while leaving the existing tenant's signed_script_mode = false untouched.
                sqlx::query(
                    r#"UPDATE app.jobs
                       SET statement = '{"key_id":"0123456789abcdef","purpose":"ownrmm.v1.script","payload":"AA","signature":"AA"}'
                       WHERE tenant_id = $1::uuid AND id = $2::uuid"#,
                )
                .bind(tenant_id.as_str())
                .bind(job_id.as_str())
                .execute(&mut admin)
                .await
                .expect("seed pre-0044 signed job statement");
            }
            if start_version == 41 {
                // MT-130.3, MT-132.2: seed a pre-0042 alert_events row omitting notify_after so migration 0042
                // proves additive NULL compatibility on existing append-only alert_events rows.
                sqlx::query(
                    "INSERT INTO app.alert_events
                         (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                     SELECT id, tenant_id, id, 1, 'opened', 'open', 'warning', 'system', now() FROM app.alerts",
                )
                .execute(&mut admin)
                .await
                .expect("seed pre-0042 alert_events row");
            }
            if start_version == 39 {
                // MT-113, MT-127.3, Q-264: seed a pre-0040 device_policy_reports row and verify migration 0040
                // backfills `collected_offline = false` without fabricating offline flags.
                sqlx::query(
                    "INSERT INTO app.device_policy_reports
                         (id, tenant_id, device_id, family, report_id, sequence, schema_version, policy_sha256,
                          summary, collected_at, time_source, received_at, settings_total, cnt_compliant)
                     VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', $4::uuid, 1, '1.0', $5,
                             '{}'::jsonb, now(), 'server_estimate', now(), 1, 1)",
                )
                .bind(Id::from_bytes([0x40; 16]).as_str())
                .bind(tenant_id.as_str())
                .bind(dev_id.as_str())
                .bind(Id::from_bytes([0x41; 16]).as_str())
                .bind(&[0x55u8; 32][..])
                .execute(&mut admin)
                .await
                .expect("seed pre-0040 device_policy_reports row");
            }
            if start_version == 38 {
                // MT-220, Q-247: seed a pre-repair backup.v1 development row carrying job name and error text;
                // migration 0039 must delete it and enforce device_backup_reports_v2_no_free_text.
                sqlx::query(
                    r#"INSERT INTO app.device_backup_reports
                           (id, tenant_id, device_id, report_id, sequence, collected_at, time_source, received_at, report)
                       VALUES ($1::uuid, $2::uuid, $3::uuid, $4::uuid, 1, now(), 'server_estimate', now(),
                               '{"installations":[{"source_id":"0123456789abcdef","place":"program_data","jobs":[{"job_id":1,"name":"correct horse battery staple","last_run":{"outcome":"failed"},"last_error":{"at_ms":1,"text":"storage server backup network"}}]}]}'::jsonb)"#,
                )
                .bind(Id::from_bytes([0x39; 16]).as_str())
                .bind(tenant_id.as_str())
                .bind(dev_id.as_str())
                .bind(Id::from_bytes([0x40; 16]).as_str())
                .execute(&mut admin)
                .await
                .expect("seed legacy backup.v1 row");
            }
            if start_version == 37 {
                // MT-135.5. A historical success has no proof of which route settings were used.
                admin
                    .execute(AssertSqlSafe(
                        "INSERT INTO app.alert_routes (id, tenant_id, name, channel, updated_at)
                         SELECT id, id, 'ops', 'ntfy', now() FROM app.tenants;
                     INSERT INTO app.alert_events
                         (id, tenant_id, alert_id, seq, event_kind, state_after, severity, actor_kind, occurred_at)
                         SELECT id, tenant_id, id, 1, 'opened', 'open', 'warning', 'system', now() FROM app.alerts;
                     INSERT INTO app.alert_deliveries
                         (id, tenant_id, alert_id, alert_event_id, alert_route_id, status, attempt_count,
                          created_at, updated_at, completed_at)
                         SELECT id, tenant_id, id, id, tenant_id, 'delivered', 1, now(), now(), now() FROM app.alerts",
                    ))
                    .await
                    .expect("seed legacy delivery");
            }
            if start_version == 36 {
                // MT-190, UP-36. The same cause can survive on a skipped row after a bar and a repeat.
                for (n, state, cause, offers) in [
                    (1, "rolled_back", "timeout_connect", 1i16),
                    (2, "rolled_back", "timeout_connect", 0),
                    (3, "failed", "timeout_connect", 1),
                    (4, "rolled_back", "timeout_ack", 1),
                    (5, "passed_over", "by_hand", 0),
                ] {
                    sqlx::query(
                        r#"WITH r AS (
                            INSERT INTO app.agent_rollouts
                                (id, version, programs, state, waiting_ms, reason, started_by, started_at, changed_at)
                            VALUES ($1::uuid, ARRAY[1,0,$2], '{"legacy":{}}', 'ended', 0, 'test', $3::uuid, now(), now())
                            RETURNING id
                         )
                         INSERT INTO app.agent_rollout_targets
                             (id, tenant_id, rollout_id, device_id, ring, state, reason, offers, offered_at)
                         SELECT $4::uuid, $5::uuid, id, $6::uuid, 'canary', $7, $8, $9,
                                CASE WHEN $9 > 0 THEN now() END FROM r"#,
                    )
                    .bind(Id::from_bytes([n; 16]).as_str())
                    .bind(i32::from(n))
                    .bind(op_id.as_str())
                    .bind(Id::from_bytes([n; 16]).as_str())
                    .bind(tenant_id.as_str())
                    .bind(dev_id.as_str())
                    .bind(state)
                    .bind(cause)
                    .bind(offers)
                    .execute(&mut admin)
                    .await
                    .expect("seed rollout history");
                }
            }
            admin.close().await.expect("close admin");

            // Before upgrading, candidate readiness MUST fail cleanly.
            let db = crate::Db::connect(&web_url, 1).await.expect("connect web");
            let before = db.check_candidate_readiness(&keys).await;
            let pre_err = before.expect_err("candidate readiness must fail on a schema older than 42");
            assert_eq!(pre_err.kind(), ErrorKind::Invalid, "start_version={start_version}: {pre_err}");

            // Migrate forward to current (10), then run again (idempotent no-op).
            migrate_with_lock_timeout(&mig_url, Duration::from_secs(5))
                .await
                .unwrap_or_else(|e| panic!("forward migrate from {start_version} failed: {e}"));
            migrate_with_lock_timeout(&mig_url, Duration::from_secs(5))
                .await
                .unwrap_or_else(|e| panic!("repeated migrate from {start_version} failed: {e}"));

            // Candidate readiness now PASSES with the right keys and FAILS with wrong keys (when TOTP row exists).
            db.check_candidate_readiness(&keys)
                .await
                .unwrap_or_else(|e| panic!("candidate readiness after upgrading from {start_version} failed: {e}"));
            if start_version >= 1 {
                let wrong_err = db
                    .check_candidate_readiness(&wrong_sealing_keys())
                    .await
                    .expect_err("wrong sealing keys must fail candidate readiness");
                assert_eq!(wrong_err.kind(), ErrorKind::Invalid);
            }

            // Confirm seeded rows survived intact and all audit chains verify cleanly.
            let mut verify_conn = database.connect_as_superuser(true).await;
            if start_version >= 1 {
                let op_count: i64 = sqlx::query_scalar("SELECT count(*) FROM app.operators")
                    .fetch_one(&mut verify_conn)
                    .await
                    .expect("count operators");
                assert_eq!(op_count, 1, "start_version={start_version}");
            }
            if start_version >= 2 {
                let dev_count: i64 = sqlx::query_scalar("SELECT count(*) FROM app.devices")
                    .fetch_one(&mut verify_conn)
                    .await
                    .expect("count devices");
                let job_count: i64 = sqlx::query_scalar("SELECT count(*) FROM app.jobs")
                    .fetch_one(&mut verify_conn)
                    .await
                    .expect("count jobs");
                let backfilled_site: Option<String> =
                    sqlx::query_scalar("SELECT site_id::text FROM app.alerts WHERE kind = 'disk_space'")
                        .fetch_one(&mut verify_conn)
                        .await
                        .expect("verify backfilled alert site_id");
                if start_version < 14 {
                    assert_eq!(
                        backfilled_site.as_deref(),
                        Some(site_id.as_str()),
                        "migration 0014 must backfill alerts.site_id from devices.site_id (start_version={start_version})"
                    );
                }
                assert_eq!((dev_count, job_count), (1, 1), "start_version={start_version}");
            }
            if start_version >= 6 {
                let out_count: i64 = sqlx::query_scalar("SELECT count(*) FROM app.job_output")
                    .fetch_one(&mut verify_conn)
                    .await
                    .expect("count job_output");
                assert_eq!(out_count, 1, "start_version={start_version}");
            }
            if start_version == 43 {
                let existing_mode: bool =
                    sqlx::query_scalar("SELECT signed_script_mode FROM app.tenant_settings WHERE tenant_id = $1::uuid")
                        .bind(tenant_id.as_str())
                        .fetch_one(&mut verify_conn)
                        .await
                        .expect("read existing tenant_settings");
                assert!(
                    !existing_mode,
                    "migration 0044 must leave existing tenant signed_script_mode untouched (SI-35)"
                );
                let backfilled_key_id: Option<String> = sqlx::query_scalar(
                    "SELECT signed_key_id FROM app.jobs WHERE tenant_id = $1::uuid AND id = $2::uuid",
                )
                .bind(tenant_id.as_str())
                .bind(job_id.as_str())
                .fetch_one(&mut verify_conn)
                .await
                .expect("read backfilled signed_key_id");
                assert_eq!(backfilled_key_id.as_deref(), Some("0123456789abcdef"));
            }
            if start_version == 41 {
                let notify_after_null: bool = sqlx::query_scalar(
                    "SELECT notify_after IS NULL
                     FROM app.alert_events
                     WHERE tenant_id = $1::uuid AND seq = 1",
                )
                .bind(tenant_id.as_str())
                .fetch_one(&mut verify_conn)
                .await
                .expect("verify nullable 0042 alert_events.notify_after");
                assert!(
                    notify_after_null,
                    "migration 0042 must add nullable alert_events.notify_after defaulting to NULL"
                );
            }
            if start_version == 40 {
                let nulls: (bool, bool) = sqlx::query_as(
                    "SELECT agent_finalized_at IS NULL, secret_retry_after IS NULL
                     FROM app.jobs
                     WHERE tenant_id = $1::uuid AND id = $2::uuid",
                )
                .bind(tenant_id.as_str())
                .bind(job_id.as_str())
                .fetch_one(&mut verify_conn)
                .await
                .expect("verify nullable 0041 columns on existing job");
                assert_eq!(
                    nulls,
                    (true, true),
                    "migration 0041 must add nullable agent_finalized_at and secret_retry_after as NULL"
                );
            }
            if start_version == 39 {
                let collected_offline: bool = sqlx::query_scalar(
                    "SELECT collected_offline FROM app.device_policy_reports
                     WHERE tenant_id = $1::uuid AND device_id = $2::uuid AND family = 'defender'",
                )
                .bind(tenant_id.as_str())
                .bind(dev_id.as_str())
                .fetch_one(&mut verify_conn)
                .await
                .expect("verify backfilled collected_offline after 0040");
                assert!(
                    !collected_offline,
                    "migration 0040 must backfill historical rows to collected_offline = false"
                );
            }
            if start_version == 38 {
                let remaining_backup_rows: i64 = sqlx::query_scalar("SELECT count(*) FROM app.device_backup_reports")
                    .fetch_one(&mut verify_conn)
                    .await
                    .expect("count backup reports after 0039");
                assert_eq!(
                    remaining_backup_rows, 0,
                    "migration 0039 must delete pre-repair backup.v1 development rows"
                );
            }
            if start_version == 37 {
                let legacy: (i64, Option<i64>, String) = sqlx::query_as(
                    "SELECT r.route_revision, d.group_route_revision, d.status FROM app.alert_deliveries d
                     JOIN app.alert_routes r ON r.tenant_id = d.tenant_id AND r.id = d.alert_route_id",
                )
                .fetch_one(&mut verify_conn)
                .await
                .expect("legacy delivery");
                assert_eq!(legacy, (1, None, "delivered".to_owned()));
            }
            if start_version == 36 {
                let history: Vec<(bool, bool, bool)> = sqlx::query_as(
                    "SELECT x.was_target, x.connection_rollback, app.x_agent_rollout_connection_stop(r.id)
                     FROM app.agent_rollout_targets x JOIN app.agent_rollouts r ON r.id = x.rollout_id
                     ORDER BY r.version",
                )
                .fetch_all(&mut verify_conn)
                .await
                .expect("legacy target evidence");
                assert_eq!(
                    history,
                    [
                        (true, true, true),
                        (false, false, false),
                        (true, false, false),
                        (true, false, false),
                        (false, false, false)
                    ]
                );
            }
            verify_conn.close().await.expect("close verify");

            let audit_report =
                crate::maintenance::verify_audit_chains(&mig_url).await.expect("audit verify after upgrade");
            assert!(
                audit_report.iter().all(|chain| chain.problem.is_none()),
                "start_version={start_version}: {audit_report:?}"
            );

            db.close().await;
            database.destroy().await;
        }
    });
}

/// How `app.compiled_policies.document` is compressed: `l` for `lz4`, nothing for the server's default.
async fn compression_of_policies(connection: &mut sqlx::PgConnection) -> String {
    sqlx::query_scalar(
        "SELECT attcompression::text FROM pg_attribute
         WHERE attrelid = 'app.compiled_policies'::regclass AND attname = 'document'",
    )
    .fetch_one(connection)
    .await
    .expect("the column")
}

/// Migration 29 (`P3.2b3`): policies are compressed with `lz4` where PostgreSQL has it. Where it was built without, that one
/// answer changes nothing and stops nothing, and every other error still fails the migration.
#[test]
fn tm_56_migration_0029_uses_lz4_and_goes_on_without_it() {
    const STATEMENT: &str = "ALTER TABLE app.compiled_policies ALTER COLUMN document SET COMPRESSION lz4;";
    const MIGRATION: &str = include_str!("../../migrations/0029_policy_compression.sql");
    run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let url = database.migration_url();
        migrate_up_to(&url, 28, Duration::from_secs(5)).await.expect("to 28");
        let mut owner = database.connect_as_superuser(true).await;
        let has_lz4: bool = sqlx::query_scalar(
            "SELECT 'lz4' = ANY(enumvals) FROM pg_settings WHERE name = 'default_toast_compression'",
        )
        .fetch_one(&mut owner)
        .await
        .expect("what this server can do");

        // A server without it answers `0A000` (`NO_LZ4_SUPPORT` in PostgreSQL's `toast_compression.c`). None is at hand, so
        // the statement is replaced by that answer. What catches it is the migration's own text.
        let answering = |state: &str| {
            assert_eq!(MIGRATION.matches(STATEMENT).count(), 1);
            let answer = format!("RAISE EXCEPTION 'compression method lz4 not supported' USING ERRCODE = '{state}';");
            MIGRATION.replace(STATEMENT, &answer)
        };
        owner.execute(AssertSqlSafe(answering("0A000"))).await.expect("a server without lz4 goes on");
        assert_eq!(compression_of_policies(&mut owner).await, "", "and the column is as it was");
        for state in ["55P03", "42501", "42703", "22023"] {
            let failed = owner.execute(AssertSqlSafe(answering(state))).await.expect_err("any other error stops it");
            assert_eq!(failed.as_database_error().and_then(|e| e.code()).as_deref(), Some(state));
        }

        migrate_with_lock_timeout(&url, Duration::from_secs(5)).await.expect("to the current version");
        assert_eq!(compression_of_policies(&mut owner).await, if has_lz4 { "l" } else { "" });
        owner.close().await.expect("close");
        database.destroy().await;
    });
}

#[test]
fn tm_56_concurrent_migrations_serialize_cleanly() {
    run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let url_a = database.migration_url();
        let url_b = database.migration_url();

        let barrier = std::sync::Arc::new(std::sync::Barrier::new(2));
        let b1 = barrier.clone();
        let t1 = std::thread::spawn(move || {
            b1.wait();
            run(async move { migrate_with_lock_timeout(&url_a, Duration::from_secs(10)).await })
        });
        let b2 = barrier;
        let t2 = std::thread::spawn(move || {
            b2.wait();
            run(async move { migrate_with_lock_timeout(&url_b, Duration::from_secs(10)).await })
        });
        t1.join().expect("join t1").expect("first concurrent migration succeeds");
        t2.join().expect("join t2").expect("second concurrent migration succeeds");

        let db = database.connect(1).await;
        db.check_candidate_readiness(&test_sealing_keys()).await.expect("schema ready after concurrent migrations");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_56_migration_respects_lock_timeout_and_recovers_on_fix_forward_retry() {
    run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let mig_url = database.migration_url();

        // Advance to migration 7 so migration 8 (`ALTER TABLE app.devices SET (fillfactor = 45)`) needs an
        // ACCESS EXCLUSIVE lock on `app.devices`.
        migrate_up_to(&mig_url, 7, Duration::from_secs(5)).await.expect("migrate up to 7");

        // Hold an ACCESS EXCLUSIVE lock on `app.devices` in another session.
        let mut blocker = database.connect_as_superuser(true).await;
        blocker.execute(AssertSqlSafe("BEGIN")).await.expect("begin blocker");
        blocker.execute(AssertSqlSafe("LOCK TABLE app.devices IN ACCESS EXCLUSIVE MODE")).await.expect("lock devices");

        let started = Instant::now();
        let error = migrate_with_lock_timeout(&mig_url, Duration::from_millis(300))
            .await
            .expect_err("blocked migration must fail at lock_timeout");
        let elapsed = started.elapsed();

        assert_eq!(error.kind(), ErrorKind::Migration, "{error}");
        assert_eq!(error.sqlstate(), Some("55P03"), "{error}");
        assert!(error.to_string().contains("lock timed out"), "{error}");
        assert!(elapsed < Duration::from_secs(5), "lock timeout took too long: {elapsed:?}");

        // Release blocker and fix forward: retry succeeds cleanly and advances to 9.
        blocker.execute(AssertSqlSafe("ROLLBACK")).await.expect("rollback blocker");
        blocker.close().await.expect("close blocker");

        migrate_with_lock_timeout(&mig_url, Duration::from_secs(5))
            .await
            .expect("fix-forward retry after lock release succeeds");

        let db = database.connect(1).await;
        db.check_candidate_readiness(&test_sealing_keys()).await.expect("ready after fix-forward retry");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_56_active_server_advisory_fence_excludes_second_instance_until_released() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let web_url = database.web_url();

        let first = match JobWakeListener::try_connect_fenced(&web_url).await.expect("first connect") {
            FenceAttempt::Acquired(listener) => listener,
            FenceAttempt::Busy => panic!("first active fence must acquire"),
        };

        // Verify PostgreSQL holds the exact advisory lock on the single `ownrmm-server-listen` connection.
        // `pg_locks` shows the whole cluster, where another `ownrmm-server` may hold the same key in its own database.
        let mut owner = database.connect_as_superuser(true).await;
        let lock_holders: i64 = sqlx::query_scalar(
            "SELECT count(*)
             FROM pg_locks l
             JOIN pg_stat_activity a ON a.pid = l.pid
             WHERE l.locktype = 'advisory'
               AND l.classid = $1::bigint::oid
               AND l.objid = $2::bigint::oid
               AND l.granted
               AND l.database = (SELECT oid FROM pg_database WHERE datname = current_database())
               AND a.application_name = $3",
        )
        .bind(i64::from(u32::from_ne_bytes(ACTIVE_FENCE_KEY_HI.to_ne_bytes())))
        .bind(i64::from(u32::from_ne_bytes(ACTIVE_FENCE_KEY_LO.to_ne_bytes())))
        .bind(LISTENER_APPLICATION_NAME)
        .fetch_one(&mut owner)
        .await
        .expect("query pg_locks");
        assert_eq!(lock_holders, 1, "active fence advisory lock must be held on the single LISTEN session");

        // A second active server MUST see `Busy` immediately!
        assert!(
            matches!(JobWakeListener::try_connect_fenced(&web_url).await.expect("second connect"), FenceAttempt::Busy),
            "second active server must be fenced off while first holds lock"
        );

        // Once the first releases/closes, the second immediately acquires!
        first.close().await;
        let second = match JobWakeListener::try_connect_fenced(&web_url).await.expect("second after close") {
            FenceAttempt::Acquired(listener) => listener,
            FenceAttempt::Busy => panic!("second active server must acquire once first released"),
        };
        second.close().await;
        owner.close().await.expect("close owner");
        database.destroy().await;
    });
}

#[test]
fn tm_56_migration_0006_refuses_to_drop_populated_job_output() {
    run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let mig_url = database.migration_url();
        migrate_up_to(&mig_url, 5, Duration::from_secs(5)).await.expect("migrate up to 5");

        let mut admin = database.connect_as_superuser(true).await;
        let op_id = Id::from_bytes([11u8; 16]);
        let tenant_id = Id::from_bytes([12u8; 16]);
        let site_id = Id::from_bytes([13u8; 16]);
        let dev_id = Id::from_bytes([14u8; 16]);
        let job_id = Id::from_bytes([15u8; 16]);
        let out_id = Id::from_bytes([16u8; 16]);
        sqlx::query(
            "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
             VALUES ($1::uuid, 'op6@example.test', 'Op6', true, now())",
        )
        .bind(op_id.as_str())
        .execute(&mut admin)
        .await
        .expect("op");
        sqlx::query("INSERT INTO app.tenants (id, name, created_at) VALUES ($1::uuid, 'Guard', now())")
            .bind(tenant_id.as_str())
            .execute(&mut admin)
            .await
            .expect("tenant");
        sqlx::query("INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ($1::uuid, $2::uuid, 'S', now())")
            .bind(site_id.as_str())
            .bind(tenant_id.as_str())
            .execute(&mut admin)
            .await
            .expect("site");
        sqlx::query(
            "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version)
             VALUES ($1::uuid, $2::uuid, $3::uuid, now(), 'ws-06', 'windows', 'x86_64', '0.1.0')",
        )
        .bind(dev_id.as_str())
        .bind(tenant_id.as_str())
        .bind(site_id.as_str())
        .execute(&mut admin)
        .await
        .expect("dev");
        sqlx::query(
            "INSERT INTO app.jobs (
                 id, tenant_id, device_id, author_operator_id, state, interpreter, body, body_sha256,
                 timeout_s, output_cap_bytes, created_at, expires_at
             ) VALUES (
                 $1::uuid, $2::uuid, $3::uuid, $4::uuid, 'queued', 'powershell', 'Write-Output ok', $5,
                 60, 4096, now(), now() + interval '1 hour'
             )",
        )
        .bind(job_id.as_str())
        .bind(tenant_id.as_str())
        .bind(dev_id.as_str())
        .bind(op_id.as_str())
        .bind(&[0x33u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("job");
        sqlx::query(
            "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 0, 'stdout', $4, now())",
        )
        .bind(out_id.as_str())
        .bind(tenant_id.as_str())
        .bind(job_id.as_str())
        .bind(&b"keep-me"[..])
        .execute(&mut admin)
        .await
        .expect("job_output");

        let err = migrate_with_lock_timeout(&mig_url, Duration::from_secs(5))
            .await
            .expect_err("0006 must refuse dropping populated job_output");
        assert_eq!(err.kind(), ErrorKind::Migration);
        assert_eq!(err.sqlstate(), Some("P0001"));

        // Confirm the row was NOT dropped (transaction rolled back cleanly).
        let kept: i64 =
            sqlx::query_scalar("SELECT count(*) FROM app.job_output").fetch_one(&mut admin).await.expect("count kept");
        assert_eq!(kept, 1, "populated job_output row must survive failed 0006 migration");

        admin.close().await.expect("close admin");
        database.destroy().await;
    });
}
