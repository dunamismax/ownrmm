//! Sealing key rotation, retirement checks, and bounded stale authentication data purge tests
//! (`P6.3a`: `MT-310`–`MT-314`, `TM-32`, `TM-34`, `TM-53`, `TM-56`, `MT-16`, `MT-20`, `MT-95`).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};

use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use sqlx::{Connection, Row};

use super::{
    ADMIN, ADMIN_SESSION, T0, count, exec, fixture_id, id, must, new_id, seed_platform, seed_tenant, sqlstate, web,
};
use crate::credentials::{Sealed, SealedPlace, SealingKeys, TotpSeed};
use crate::cross_tenant;
use crate::maintenance::{self, ResealOptions};
use crate::platform::{NewOperator, PlatformTx};
use crate::testing::{TestDatabase, run};
use crate::{AuditRecord, SuperAdminView};

const K1_HEX: &str = "1111111111111111111111111111111111111111111111111111111111111111";
const K2_HEX: &str = "2222222222222222222222222222222222222222222222222222222222222222";

fn k1() -> SealingKeys {
    SealingKeys::parse(&format!("1:{K1_HEX}")).expect("k1")
}

fn k1_k2() -> SealingKeys {
    SealingKeys::parse(&format!("1:{K1_HEX},2:{K2_HEX}")).expect("k1+k2")
}

fn k2_only() -> SealingKeys {
    SealingKeys::parse(&format!("2:{K2_HEX}")).expect("k2")
}

fn det_nonce(counter: &AtomicU8) -> Option<[u8; 24]> {
    let n = counter.fetch_add(1, Ordering::Relaxed);
    let mut out = [0u8; 24];
    out[0] = n;
    out[23] = n.wrapping_mul(3).wrapping_add(7);
    Some(out)
}

#[test]
fn mt_310_mt_311_reseal_all_five_columns_interrupt_resume_concurrent_writes_and_atomic_jobs() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;
        seed_tenant(&mut admin, 2).await;
        // Replace seed_tenant's synthetic non-hashed dummy audit rows so verify_audit_chains verifies every chain!
        must(&mut admin, "DELETE FROM app.audit_events").await;
        // Archive tenant 2 so we prove resealing covers archived tenants too!
        let tenant1 = fixture_id(1, 1);
        let tenant2 = fixture_id(2, 1);
        must(&mut admin, &format!("UPDATE app.tenants SET archived_at = now() WHERE id = '{tenant2}'")).await;

        let db = database.connect(4).await;
        let keys_v1 = k1();
        let keys_both = k1_k2();
        let keys_v2 = k2_only();
        let nonce_seq = AtomicU8::new(1);

        // 1. operator_totp.seed_sealed (2 rows under v1: ADMIN + op2)
        let op2 = new_id(1001);
        let seed_admin = TotpSeed::new([0xa1; 20]);
        let seed_op2 = TotpSeed::new([0xa2; 20]);
        let sealed_admin = keys_v1
            .seal(SealedPlace::OperatorTotpSeed, &id(ADMIN), det_nonce(&nonce_seq).expect("n"), seed_admin.bytes())
            .expect("seal admin");
        let sealed_op2 = keys_v1
            .seal(SealedPlace::OperatorTotpSeed, &op2, det_nonce(&nonce_seq).expect("n"), seed_op2.bytes())
            .expect("seal op2");
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.set_totp(&id(ADMIN), &sealed_admin, true, T0).await.expect("set totp admin");
        ptx.create_operator(&NewOperator {
            id: op2.clone(),
            email: "op2@example.test".to_owned(),
            display_name: "Op 2".to_owned(),
            is_super_admin: false,
            created_ms: T0,
        })
        .await
        .expect("op2");
        ptx.set_totp(&op2, &sealed_op2, false, T0).await.expect("set totp op2");
        ptx.audit(AuditRecord {
            time_ms: T0,
            actor: AuditActor::System,
            action: "test.seed_ops".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        ptx.commit().await.expect("commit ops");

        // 2. ceremonies.pending_seed_sealed (totp_replace ceremony under v1)
        let ceremony_id = new_id(1002);
        let pending_seed = [0xb3u8; 20];
        let sealed_ceremony = keys_v1
            .seal(SealedPlace::CeremonyPendingSeed, &ceremony_id, det_nonce(&nonce_seq).expect("n"), &pending_seed)
            .expect("seal ceremony");
        sqlx::query(
            "INSERT INTO app.ceremonies
                 (id, purpose, browser_sha256, session_id, operator_id, begun_at, expires_at,
                  pending_seed_sealed, pending_seed_key_version)
             VALUES ($1::uuid, 'totp_replace', $2, $3::uuid, $4::uuid, now(), now() + interval '10 minutes', $5, 1)",
        )
        .bind(ceremony_id.as_str())
        .bind(&[0x44u8; 32][..])
        .bind(ADMIN_SESSION)
        .bind(ADMIN)
        .bind(&sealed_ceremony.bytes)
        .execute(&mut admin)
        .await
        .expect("insert ceremony");

        // 3 & 4. jobs.secret_env_sealed + jobs.statement_salt_sealed (signed job in tenant 1 + plain job in archived tenant 2)
        let job1_id: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.jobs WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant1)
                .fetch_one(&mut admin)
                .await
                .expect("job1");
        let job1 = Id::from_bytes(*job1_id.as_bytes());
        let job1_secret = br#"{"DB_PASS":"signed-job-secret-val"}"#;
        let job1_salt = [0xc4u8; 32];
        let sealed_job1_env = keys_v1
            .seal(SealedPlace::JobSecretEnv, &job1, det_nonce(&nonce_seq).expect("n"), job1_secret)
            .expect("seal job1 env");
        let sealed_job1_salt = keys_v1
            .seal(SealedPlace::JobStatementSalt, &job1, det_nonce(&nonce_seq).expect("n"), &job1_salt)
            .expect("seal job1 salt");
        assert_eq!(sealed_job1_salt.bytes.len(), 72);
        sqlx::query(
            r#"UPDATE app.jobs
               SET state = 'queued',
                   rule_id = NULL,
                   rule_occurrence_id = NULL,
                   secret_env = ARRAY['DB_PASS'],
                   secret_env_sealed = $1,
                   secret_key_version = 1,
                   statement = '{"purpose":"ownrmm.v1.script","key_id":"0123456789abcdef","payload":"AA","signature":"AA"}',
                   statement_salt_sealed = $2
               WHERE id = $3"#,
        )
        .bind(&sealed_job1_env.bytes)
        .bind(&sealed_job1_salt.bytes)
        .bind(job1_id)
        .execute(&mut admin)
        .await
        .expect("update signed job1");

        let job2_id: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.jobs WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant2)
                .fetch_one(&mut admin)
                .await
                .expect("job2");
        let job2 = Id::from_bytes(*job2_id.as_bytes());
        let job2_secret = br#"{"ARCHIVE_KEY":"archived-secret-val"}"#;
        let sealed_job2_env = keys_v1
            .seal(SealedPlace::JobSecretEnv, &job2, det_nonce(&nonce_seq).expect("n"), job2_secret)
            .expect("seal job2 env");
        sqlx::query(
            "UPDATE app.jobs
             SET state = 'queued', rule_id = NULL, rule_occurrence_id = NULL,
                 secret_env = ARRAY['ARCHIVE_KEY'], secret_env_sealed = $1, secret_key_version = 1
             WHERE id = $2",
        )
        .bind(&sealed_job2_env.bytes)
        .bind(job2_id)
        .execute(&mut admin)
        .await
        .expect("update archived job2");

        // 5. alert_routes.secret_sealed (active tenant 1 + archived tenant 2)
        let route1_id: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.alert_routes WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant1)
                .fetch_one(&mut admin)
                .await
                .expect("route1");
        let route1 = Id::from_bytes(*route1_id.as_bytes());
        let route1_secret = br#"{"webhook_url":"https://hooks.example.test/r1"}"#;
        let sealed_route1 = keys_v1
            .seal(SealedPlace::AlertRouteSecret, &route1, det_nonce(&nonce_seq).expect("n"), route1_secret)
            .expect("seal route1");
        sqlx::query("UPDATE app.alert_routes SET secret_sealed = $1, secret_key_version = 1 WHERE id = $2")
            .bind(&sealed_route1.bytes)
            .bind(route1_id)
            .execute(&mut admin)
            .await
            .expect("update route1");
        let route1_meta_before: (i64, i64) = sqlx::query_as(
            "SELECT route_revision, (extract(epoch FROM updated_at) * 1000)::bigint FROM app.alert_routes WHERE id = $1",
        )
        .bind(route1_id)
        .fetch_one(&mut admin)
        .await
        .expect("route1 meta");

        let route2_id: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.alert_routes WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant2)
                .fetch_one(&mut admin)
                .await
                .expect("route2");
        let route2 = Id::from_bytes(*route2_id.as_bytes());
        let route2_secret = br#"{"access_token":"archived-route-tok"}"#;
        let sealed_route2 = keys_v1
            .seal(SealedPlace::AlertRouteSecret, &route2, det_nonce(&nonce_seq).expect("n"), route2_secret)
            .expect("seal route2");
        sqlx::query("UPDATE app.alert_routes SET secret_sealed = $1, secret_key_version = 1 WHERE id = $2")
            .bind(&sealed_route2.bytes)
            .bind(route2_id)
            .execute(&mut admin)
            .await
            .expect("update route2");

        // Verify initial status sees all 5 columns on v1 (7 table rows = 8 sealed values).
        let status_before =
            maintenance::sealing_key_status_with(database.migration_options()).await.expect("status before");
        assert_eq!(status_before.total_rows(), 8);
        assert_eq!(status_before.rows_for_version(1).len(), 5);

        // Interrupt mid-way: reseal at most 3 table rows with batch_size = 2!
        let partial = maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions { batch_size: 2, max_rows: Some(3) },
            T0 + 100,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("partial reseal");
        assert_eq!(partial.target_version, 2);
        assert_eq!(partial.rows_resealed, 3);
        assert!(partial.failures.is_empty());
        assert!(partial.has_remaining(), "4 table rows must remain on v1");

        // Verify database is completely consistent mid-rotation under k1+k2!
        let mid_verify = maintenance::verify_sealed_columns_with(database.migration_options(), &keys_both)
            .await
            .expect("mid verify");
        assert!(mid_verify.is_ok(), "{mid_verify:?}");
        assert_eq!(mid_verify.total_checked(), 8);

        // Concurrent live write + held FOR NO KEY UPDATE lock on route1 while resealing!
        // Hold a row lock on route1 in another connection, AND concurrently insert a new v2 operator_totp row.
        let mut locker = database.connect_as_superuser(true).await;
        must(&mut locker, "BEGIN").await;
        must(&mut locker, &format!("SELECT id FROM app.alert_routes WHERE id = '{route1_id}' FOR NO KEY UPDATE")).await;

        let op3 = new_id(1003);
        let seed_op3 = TotpSeed::new([0xa3; 20]);
        let sealed_op3 = keys_both
            .seal(SealedPlace::OperatorTotpSeed, &op3, det_nonce(&nonce_seq).expect("n"), seed_op3.bytes())
            .expect("seal op3 v2");
        let mut ptx3 = PlatformTx::begin(&db).await.expect("ptx3");
        ptx3.create_operator(&NewOperator {
            id: op3.clone(),
            email: "op3@example.test".to_owned(),
            display_name: "Op 3".to_owned(),
            is_super_admin: false,
            created_ms: T0 + 200,
        })
        .await
        .expect("op3");
        ptx3.set_totp(&op3, &sealed_op3, true, T0 + 200).await.expect("op3 totp");
        ptx3.commit().await.expect("commit op3");

        // Run reseal while route1 is locked: MUST NOT block or deadlock, skips locked route1, reseals the rest!
        let skipped_run = maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions { batch_size: 2, max_rows: None },
            T0 + 300,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("reseal with lock");
        assert!(skipped_run.failures.is_empty());
        assert_eq!(skipped_run.rows_resealed, 3, "jobs (2) + route2 (1) resealed while route1 locked");
        assert_eq!(
            skipped_run.remaining_by_column.get(SealedPlace::AlertRouteSecret.column_name()),
            Some(&1),
            "locked route1 stayed untouched on v1"
        );

        // Release lock and resume reseal: converges to 100% v2!
        must(&mut locker, "ROLLBACK").await;
        locker.close().await.expect("close locker");

        let resumed = maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions { batch_size: 2, max_rows: None },
            T0 + 400,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("resume reseal");
        assert!(resumed.is_complete(), "{resumed:?}");
        assert_eq!(resumed.rows_resealed, 1);

        // Every single row across all 5 columns now opens under k2 ALONE with exact original plaintext!
        let post_verify =
            maintenance::verify_sealed_columns_with(database.migration_options(), &keys_v2).await.expect("v2 verify");
        assert!(post_verify.is_ok(), "{post_verify:?}");
        assert_eq!(post_verify.total_checked(), 9, "8 original + 1 concurrent op3");

        // Spot-check exact decrypted plaintexts and preserved metadata (route_revision, updated_at, 72-byte salt).
        let r1_row = sqlx::query(
            "SELECT secret_sealed, secret_key_version, route_revision, (extract(epoch FROM updated_at) * 1000)::bigint
             FROM app.alert_routes WHERE id = $1",
        )
        .bind(route1_id)
        .fetch_one(&mut admin)
        .await
        .expect("read r1");
        let r1_bytes: Vec<u8> = r1_row.get(0);
        assert_eq!(r1_row.get::<i32, _>(1), 2);
        assert_eq!((r1_row.get::<i64, _>(2), r1_row.get::<i64, _>(3)), route1_meta_before);
        assert_eq!(
            keys_v2
                .open(SealedPlace::AlertRouteSecret, &route1, &Sealed { key_version: 2, bytes: r1_bytes })
                .expect("open r1"),
            route1_secret
        );

        let j1_row = sqlx::query(
            "SELECT secret_env_sealed, statement_salt_sealed, secret_key_version FROM app.jobs WHERE id = $1",
        )
        .bind(job1_id)
        .fetch_one(&mut admin)
        .await
        .expect("read j1");
        let j1_env: Vec<u8> = j1_row.get(0);
        let j1_salt: Vec<u8> = j1_row.get(1);
        assert_eq!(j1_row.get::<i32, _>(2), 2);
        assert_eq!(j1_salt.len(), 72);
        assert_eq!(
            keys_v2
                .open(SealedPlace::JobSecretEnv, &job1, &Sealed { key_version: 2, bytes: j1_env })
                .expect("open env"),
            job1_secret
        );
        assert_eq!(
            keys_v2
                .open(SealedPlace::JobStatementSalt, &job1, &Sealed { key_version: 2, bytes: j1_salt })
                .expect("open salt"),
            job1_salt
        );

        // Concurrent op3 TOTP seed untouched and opens under v2!
        let op3_bytes: Vec<u8> =
            sqlx::query_scalar("SELECT seed_sealed FROM app.operator_totp WHERE operator_id = $1::uuid")
                .bind(op3.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("op3 seed");
        assert_eq!(
            keys_v2
                .open(SealedPlace::OperatorTotpSeed, &op3, &Sealed { key_version: 2, bytes: op3_bytes })
                .expect("op3"),
            seed_op3.bytes()
        );

        // Verify `sealing.reseal` platform audit entries were written with zero secret leakage, and audit chains verify!
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'sealing.reseal'").await,
            3
        );
        let details: Vec<String> =
            sqlx::query_scalar("SELECT detail::text FROM app.platform_audit_events WHERE action = 'sealing.reseal'")
                .fetch_all(&mut admin)
                .await
                .expect("audit details");
        for d in &details {
            assert!(
                !d.contains("signed-job-secret-val")
                    && !d.contains("archived-secret-val")
                    && !d.contains(K1_HEX)
                    && !d.contains(K2_HEX),
                "{d}"
            );
        }
        let chains = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("chains");
        assert!(chains.iter().all(|c| c.problem.is_none()), "{chains:?}");

        // Atomic dual-column failure test on `app.jobs`: corrupt ONLY `statement_salt_sealed` on a v1 job;
        // resealing to v2 MUST leave BOTH `secret_env_sealed` and `statement_salt_sealed` untouched on v1!
        let mut bad_salt = sealed_job1_salt.bytes.clone();
        bad_salt[30] ^= 0xff;
        sqlx::query(
            "UPDATE app.jobs SET secret_env_sealed = $1, statement_salt_sealed = $2, secret_key_version = 1 WHERE id = $3",
        )
        .bind(&sealed_job1_env.bytes)
        .bind(&bad_salt)
        .bind(job1_id)
        .execute(&mut admin)
        .await
        .expect("corrupt salt");

        let corrupt_run = maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions::default(),
            T0 + 500,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("corrupt reseal returns report");
        assert_eq!(corrupt_run.rows_resealed, 0);
        assert_eq!(corrupt_run.failures.len(), 1);
        assert_eq!(corrupt_run.failures[0].column, SealedPlace::JobStatementSalt.column_name());
        assert!(!corrupt_run.failures[0].missing_key);
        let untouched_ver: i32 = sqlx::query_scalar("SELECT secret_key_version FROM app.jobs WHERE id = $1")
            .bind(job1_id)
            .fetch_one(&mut admin)
            .await
            .expect("ver");
        assert_eq!(untouched_ver, 1, "corrupt salt must leave the entire jobs row untouched on v1");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_312_check_retire_refuses_active_key_and_every_single_sealed_column_individually() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;
        let tenant1 = fixture_id(1, 1);

        let keys_v1 = k1();
        let keys_both = k1_k2();
        let keys_v2 = k2_only();
        let nonce_seq = AtomicU8::new(10);

        // On an empty sealed DB: retiring active key v2 is refused; retiring sole key v1 is refused; retiring v1 under v1+v2 passes.
        let active_refused =
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 2).await.expect("r");
        assert!(!active_refused.can_retire() && active_refused.is_active_key);

        let sole_refused =
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_v1, 1).await.expect("r");
        assert!(!sole_refused.can_retire() && sole_refused.is_active_key && sole_refused.would_leave_no_keys);

        let empty_ok =
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1).await.expect("r");
        assert!(empty_ok.can_retire());

        // Helper closure to test one column at a time: seal ONLY that column under v1, confirm refusal names it,
        // then reseal to v2 and confirm retirement succeeds!
        // 1. operator_totp.seed_sealed
        let sealed_totp = keys_v1
            .seal(SealedPlace::OperatorTotpSeed, &id(ADMIN), det_nonce(&nonce_seq).expect("n"), &[0x11; 20])
            .expect("totp");
        sqlx::query(
            "INSERT INTO app.operator_totp (operator_id, seed_sealed, seed_key_version, created_at)
             VALUES ($1::uuid, $2, 1, now())",
        )
        .bind(ADMIN)
        .bind(&sealed_totp.bytes)
        .execute(&mut admin)
        .await
        .expect("insert totp");
        let rep = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("check totp");
        assert!(!rep.can_retire());
        assert_eq!(rep.blocking_rows.get(SealedPlace::OperatorTotpSeed.column_name()), Some(&1));
        maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions::default(),
            T0,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("reseal totp");
        assert!(
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
                .await
                .expect("ok")
                .can_retire()
        );

        // 2. ceremonies.pending_seed_sealed
        let cid = new_id(2001);
        let sealed_c = keys_v1
            .seal(SealedPlace::CeremonyPendingSeed, &cid, det_nonce(&nonce_seq).expect("n"), &[0x22; 20])
            .expect("cer");
        sqlx::query(
            "INSERT INTO app.ceremonies
                 (id, purpose, browser_sha256, session_id, operator_id, begun_at, expires_at,
                  pending_seed_sealed, pending_seed_key_version)
             VALUES ($1::uuid, 'totp_replace', $2, $3::uuid, $4::uuid, now(), now() + interval '10 minutes', $5, 1)",
        )
        .bind(cid.as_str())
        .bind(&[0x55u8; 32][..])
        .bind(ADMIN_SESSION)
        .bind(ADMIN)
        .bind(&sealed_c.bytes)
        .execute(&mut admin)
        .await
        .expect("insert cer");
        let rep = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("check cer");
        assert!(!rep.can_retire());
        assert_eq!(rep.blocking_rows.get(SealedPlace::CeremonyPendingSeed.column_name()), Some(&1));
        maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions::default(),
            T0 + 1,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("reseal cer");
        assert!(
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
                .await
                .expect("ok")
                .can_retire()
        );

        // 3 & 4. jobs.secret_env_sealed (alone) AND jobs.statement_salt_sealed (with secret_env_sealed)
        let job_uuid: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.jobs WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant1)
                .fetch_one(&mut admin)
                .await
                .expect("job");
        let job_id = Id::from_bytes(*job_uuid.as_bytes());
        let sealed_j = keys_v1
            .seal(SealedPlace::JobSecretEnv, &job_id, det_nonce(&nonce_seq).expect("n"), b"{\"A\":\"1\"}")
            .expect("job");
        sqlx::query(
            "UPDATE app.jobs
             SET state = 'queued', rule_id = NULL, rule_occurrence_id = NULL,
                 secret_env = ARRAY['A'], secret_env_sealed = $1, secret_key_version = 1
             WHERE id = $2",
        )
        .bind(&sealed_j.bytes)
        .bind(job_uuid)
        .execute(&mut admin)
        .await
        .expect("update job env");
        let rep = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("check job env");
        assert!(!rep.can_retire());
        assert_eq!(rep.blocking_rows.get(SealedPlace::JobSecretEnv.column_name()), Some(&1));

        let sealed_salt = keys_v1
            .seal(SealedPlace::JobStatementSalt, &job_id, det_nonce(&nonce_seq).expect("n"), &[0x77; 32])
            .expect("salt");
        sqlx::query(
            r#"UPDATE app.jobs
               SET statement = '{"purpose":"ownrmm.v1.script","key_id":"0123456789abcdef","payload":"AA","signature":"AA"}',
                   statement_salt_sealed = $1
               WHERE id = $2"#,
        )
        .bind(&sealed_salt.bytes)
        .bind(job_uuid)
        .execute(&mut admin)
        .await
        .expect("update job salt");
        let rep = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("check job salt");
        assert!(!rep.can_retire());
        assert_eq!(rep.blocking_rows.get(SealedPlace::JobSecretEnv.column_name()), Some(&1));
        assert_eq!(rep.blocking_rows.get(SealedPlace::JobStatementSalt.column_name()), Some(&1));
        maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions::default(),
            T0 + 2,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("reseal job");
        assert!(
            maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
                .await
                .expect("ok")
                .can_retire()
        );

        // 5. alert_routes.secret_sealed
        let route_uuid: sqlx::types::Uuid =
            sqlx::query_scalar("SELECT id FROM app.alert_routes WHERE tenant_id = $1::uuid LIMIT 1")
                .bind(&tenant1)
                .fetch_one(&mut admin)
                .await
                .expect("route");
        let route_id = Id::from_bytes(*route_uuid.as_bytes());
        let sealed_r = keys_v1
            .seal(SealedPlace::AlertRouteSecret, &route_id, det_nonce(&nonce_seq).expect("n"), b"{\"password\":\"p\"}")
            .expect("route");
        sqlx::query("UPDATE app.alert_routes SET secret_sealed = $1, secret_key_version = 1 WHERE id = $2")
            .bind(&sealed_r.bytes)
            .bind(route_uuid)
            .execute(&mut admin)
            .await
            .expect("update route");
        let rep = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("check route");
        assert!(!rep.can_retire());
        assert_eq!(rep.blocking_rows.get(SealedPlace::AlertRouteSecret.column_name()), Some(&1));
        maintenance::reseal_sealed_columns_with(
            database.migration_options(),
            &keys_both,
            ResealOptions::default(),
            T0 + 3,
            || det_nonce(&nonce_seq),
        )
        .await
        .expect("reseal route");

        // Final check: passes under BOTH v1+v2 AND idempotently under v2 alone!
        let ok_both = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_both, 1)
            .await
            .expect("ok both");
        assert!(ok_both.can_retire());
        let ok_v2_only = maintenance::check_sealing_key_retire_with(database.migration_options(), &keys_v2, 1)
            .await
            .expect("ok v2 only");
        assert!(ok_v2_only.can_retire());

        database.destroy().await;
    });
}

#[test]
fn mt_313_mt_314_stale_auth_purge_bounded_batches_sa_view_uses_grants_audit_and_locks() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;
        must(&mut admin, "DELETE FROM app.audit_events").await;
        let db = database.connect(4).await;

        // 1. Web role STILL lacks direct DELETE on operator_setup_tokens, sa_view_uses, audit_events, platform_audit_events (MT-20).
        let mut web_conn = web(&database).await;
        for stmt in [
            "DELETE FROM app.operator_setup_tokens",
            "DELETE FROM app.sa_view_uses",
            "DELETE FROM app.audit_events",
            "DELETE FROM app.platform_audit_events",
        ] {
            let err = exec(&mut web_conn, stmt).await.expect_err("direct delete must be denied");
            assert_eq!(sqlstate(&err), "42501", "{stmt}");
        }
        web_conn.close().await.expect("close web");

        // Record a real super_admin.view audit entry via SuperAdminView so platform_audit_events has real evidence!
        let view = SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("v").expect("some");
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("lock");
        let _ = ptx.sa_tenants(&view, None, 10, T0).await.expect("sa_tenants");
        ptx.commit().await.expect("commit view");
        let audit_before = count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await;
        let tenant_audit_before = count(&mut admin, "SELECT count(*) FROM app.audit_events").await;
        let roles_before = count(&mut admin, "SELECT count(*) FROM app.operator_tenant_roles").await;
        let enroll_tokens_before = count(&mut admin, "SELECT count(*) FROM app.enrollment_tokens").await;
        assert!(audit_before >= 1);

        // 2. Seed old (> 30d) sessions with step_up_at, sa_view_uses, and ceremonies;
        //    recent (15d old) expired session with sa_view_uses (MUST STAY!);
        //    old (> 30d) spent, replaced, and unspent-expired setup tokens with ceremonies;
        //    recent (10d old) setup token (MUST STAY!);
        //    old (> 24h) standalone sign_in ceremonies + recent (2h old) ceremony (MUST STAY!).
        let old_s1 = new_id(3001);
        let old_s2 = new_id(3002);
        let old_s3_locked = new_id(3003);
        let recent_s = new_id(3004);

        for (idx, (sid, days_ago)) in
            [(&old_s1, 45), (&old_s2, 40), (&old_s3_locked, 35), (&recent_s, 15)].into_iter().enumerate()
        {
            let tok = [u8::try_from(idx + 10).expect("u8"); 32];
            sqlx::query(
                "INSERT INTO app.sessions
                     (id, operator_id, token_sha256, created_at, expires_at, last_seen_at, step_up_at)
                 VALUES ($1::uuid, $2::uuid, $3,
                         now() - make_interval(hours => $4 * 24 + 12),
                         now() - make_interval(hours => $4 * 24),
                         now() - make_interval(hours => $4 * 24 + 1),
                         now() - make_interval(hours => $4 * 24 + 2))",
            )
            .bind(sid.as_str())
            .bind(ADMIN)
            .bind(&tok[..])
            .bind(days_ago)
            .execute(&mut admin)
            .await
            .expect("insert session");

            // Attach sa_view_uses rows (two distinct views) to each seeded session!
            for view_name in ["tenants", "backups"] {
                sqlx::query(
                    "INSERT INTO app.sa_view_uses (session_id, view, hour)
                     VALUES ($1::uuid, $2, date_trunc('hour', now() - make_interval(hours => $3 * 24 + 1), 'UTC'))",
                )
                .bind(sid.as_str())
                .bind(view_name)
                .bind(days_ago)
                .execute(&mut admin)
                .await
                .expect("insert sa_view_uses");
            }
        }

        // Attach ceremonies to old_s1 (expired > 24h) and old_s2 (expired 40d ago), plus standalone ceremonies.
        let c_old_s1 = new_id(3010);
        let c_old_standalone_1 = new_id(3011);
        let c_old_standalone_2 = new_id(3012);
        let c_recent_expired = new_id(3013);
        sqlx::query(
            "INSERT INTO app.ceremonies
                 (id, purpose, challenge, browser_sha256, session_id, operator_id, begun_at, expires_at)
             VALUES ($1::uuid, 'step_up', $2, $3, $4::uuid, $5::uuid,
                     now() - interval '45 days 1 hour', now() - interval '45 days')",
        )
        .bind(c_old_s1.as_str())
        .bind(&[0x11u8; 32][..])
        .bind(&[0x12u8; 32][..])
        .bind(old_s1.as_str())
        .bind(ADMIN)
        .execute(&mut admin)
        .await
        .expect("c_old_s1");

        for (cid, byte, hours_ago) in
            [(&c_old_standalone_1, 0x21u8, 48), (&c_old_standalone_2, 0x22u8, 30), (&c_recent_expired, 0x23u8, 2)]
        {
            sqlx::query(
                "INSERT INTO app.ceremonies
                     (id, purpose, challenge, browser_sha256, begun_at, expires_at)
                 VALUES ($1::uuid, 'sign_in', $2, $3,
                         now() - make_interval(hours => $4 + 1),
                         now() - make_interval(hours => $4))",
            )
            .bind(cid.as_str())
            .bind(&[byte; 32][..])
            .bind(&[byte; 32][..])
            .bind(hours_ago)
            .execute(&mut admin)
            .await
            .expect("standalone ceremony");
        }

        // Seed setup tokens: 2 old (> 30d: one spent, one replaced) + 1 recent (10d, spent) + ceremony on old token.
        let tok_old_spent = new_id(3020);
        let tok_old_replaced = new_id(3021);
        let tok_recent = new_id(3022);
        let c_old_tok = new_id(3023);
        sqlx::query(
            "INSERT INTO app.operator_setup_tokens
                 (id, operator_id, token_sha256, issued_at, expires_at, spent_at)
             VALUES ($1::uuid, $2::uuid, $3, now() - interval '40 days 1 hour', now() - interval '40 days', now() - interval '40 days 30 minutes')",
        )
        .bind(tok_old_spent.as_str())
        .bind(ADMIN)
        .bind(&[0x31u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("tok_old_spent");
        sqlx::query(
            "INSERT INTO app.operator_setup_tokens
                 (id, operator_id, token_sha256, issued_at, expires_at, replaced_at)
             VALUES ($1::uuid, $2::uuid, $3, now() - interval '35 days 1 hour', now() - interval '35 days', now())",
        )
        .bind(tok_old_replaced.as_str())
        .bind(ADMIN)
        .bind(&[0x32u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("tok_old_replaced");
        sqlx::query(
            "INSERT INTO app.operator_setup_tokens
                 (id, operator_id, token_sha256, issued_at, expires_at, spent_at)
             VALUES ($1::uuid, $2::uuid, $3, now() - interval '10 days 1 hour', now() - interval '10 days', now() - interval '10 days 30 minutes')",
        )
        .bind(tok_recent.as_str())
        .bind(ADMIN)
        .bind(&[0x33u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("tok_recent");
        sqlx::query(
            "INSERT INTO app.ceremonies
                 (id, purpose, challenge, browser_sha256, operator_id, setup_token_id, begun_at, expires_at)
             VALUES ($1::uuid, 'setup_register', $2, $3, $4::uuid, $5::uuid,
                     now() - interval '40 days 1 hour', now() - interval '40 days')",
        )
        .bind(c_old_tok.as_str())
        .bind(&[0x34u8; 32][..])
        .bind(&[0x35u8; 32][..])
        .bind(ADMIN)
        .bind(tok_old_spent.as_str())
        .execute(&mut admin)
        .await
        .expect("c_old_tok");

        // 3. Hold a concurrent FOR NO KEY UPDATE lock on old_s3_locked to prove FOR UPDATE SKIP LOCKED
        //    never blocks or deadlocks and skips locked rows cleanly!
        let mut locker = database.connect_as_superuser(true).await;
        must(&mut locker, "BEGIN").await;
        must(&mut locker, &format!("SELECT id FROM app.sessions WHERE id = '{old_s3_locked}' FOR NO KEY UPDATE")).await;

        // Drain in tiny bounded batches (limit = 2)!
        let mut total_ceremonies = 0u64;
        let mut total_sa_views = 0u64;
        let mut total_sessions = 0u64;
        let mut total_tokens = 0u64;
        let mut passes = 0u32;
        loop {
            let rep = cross_tenant::purge_stale_auth_data(&db, 2).await.expect("purge batch");
            assert!(rep.primary_deleted() <= 2, "batch exceeded limit 2: {rep:?}");
            total_ceremonies += rep.ceremonies_deleted;
            total_sa_views += rep.sa_view_uses_deleted;
            total_sessions += rep.sessions_deleted;
            total_tokens += rep.setup_tokens_deleted;
            if rep.total_deleted() == 0 {
                break;
            }
            passes += 1;
            assert!(passes < 20, "must converge cleanly");
        }
        assert!(passes >= 4, "tiny limit=2 must take multiple bounded passes, took {passes}");
        assert_eq!(total_ceremonies, 4, "c_old_s1 + c_old_standalone_1 + c_old_standalone_2 + c_old_tok");
        assert_eq!(total_sessions, 2, "old_s1 + old_s2 purged while old_s3_locked skipped");
        assert_eq!(total_sa_views, 4, "2 views each for old_s1 and old_s2");
        assert_eq!(total_tokens, 2, "tok_old_spent + tok_old_replaced (even with recent replaced_at!)");

        // Locked old_s3_locked + its sa_view_uses are still present; release lock and drain again!
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.sessions WHERE id = '{old_s3_locked}'")).await,
            1
        );
        must(&mut locker, "ROLLBACK").await;
        locker.close().await.expect("close locker");

        let final_pass = cross_tenant::purge_stale_auth_data(&db, 100).await.expect("final pass");
        assert_eq!(final_pass.sessions_deleted, 1);
        assert_eq!(final_pass.sa_view_uses_deleted, 2);

        // Active session, recent (15d) session + its sa_view_uses, recent (2h) ceremony, recent (10d) setup token,
        // RBAC roles, enrollment tokens, and BOTH audit chains stay 100% intact!
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sessions").await, 2, "ADMIN_SESSION + recent_s");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sa_view_uses").await, 3, "1 ADMIN_SESSION + 2 recent_s");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.ceremonies").await, 1, "c_recent_expired");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operator_setup_tokens").await, 1, "tok_recent");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.platform_audit_events").await, audit_before);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.audit_events").await, tenant_audit_before);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.operator_tenant_roles").await, roles_before);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.enrollment_tokens").await, enroll_tokens_before);

        // 4. Regression test for Q-87 Critical #1: `restore_quarantine_db` stamps `revoked_at = now()` and
        //    `replaced_at = now()` onto naturally-expired (> 30d) sessions and live-expired setup tokens, AND
        //    must STILL purge them during its post-quarantine drain!
        //    Mark seed_tenant's synthetic fixture job finished first so its dummy audit_events row does not
        //    conflict with restore_quarantine_db appending to tenant 1's chain.
        must(&mut admin, "UPDATE app.jobs SET state = 'finished', finished_at = now() WHERE state = 'queued'").await;
        must(&mut admin, "UPDATE app.terminals SET ended_at = now(), end_reason = 'closed' WHERE ended_at IS NULL")
            .await;
        let old_unrevoked = new_id(3030);
        let old_unreplaced_tok = new_id(3031);
        sqlx::query(
            "INSERT INTO app.sessions (id, operator_id, token_sha256, created_at, expires_at)
             VALUES ($1::uuid, $2::uuid, $3, now() - interval '60 days 1 hour', now() - interval '60 days')",
        )
        .bind(old_unrevoked.as_str())
        .bind(ADMIN)
        .bind(&[0x61u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("old unrevoked");
        sqlx::query(
            "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at)
             VALUES ($1::uuid, $2::uuid, $3, now() - interval '60 days 1 hour', now() - interval '60 days')",
        )
        .bind(old_unreplaced_tok.as_str())
        .bind(ADMIN)
        .bind(&[0x62u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("old unreplaced tok");

        let qdb = maintenance::restore_quarantine_db_with(database.migration_options(), T0 + 1000, 1000)
            .await
            .expect("restore quarantine");
        assert!(qdb.stale_auth_rows_deleted >= 2, "expected >= 2 stale rows purged, got {qdb:?}");
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.sessions WHERE id = '{old_unrevoked}'")).await,
            0
        );
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.operator_setup_tokens WHERE id = '{old_unreplaced_tok}'")
            )
            .await,
            0
        );

        let chains = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("chains");
        assert!(chains.iter().all(|c| c.problem.is_none()), "{chains:?}");

        db.close().await;
        database.destroy().await;
    });
}
