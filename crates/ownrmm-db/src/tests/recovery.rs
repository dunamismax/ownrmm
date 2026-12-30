//! Isolated recovery, synchronized snapshots, anchor checks, sealing-key verification and TM-53 quarantine
//! tests (`P1.9b`: TM-33, TM-34, TM-53, PR-148, Q-48, Q-56).

use std::collections::BTreeMap;

use ownrmm_proto::audit::{AuditActor, AuditChain};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use sqlx::types::Uuid;

use super::{ADMIN, ADMIN_SESSION, ROLLOUT, T0, count, fixture_id, id, must, new_id, seed_platform, seed_tenant};
use crate::credentials::{SealedPlace, SealingKeys, TotpSeed};
use crate::maintenance::{
    self, AnchorCheckMode, AnchorMismatch, HostDeviceRevoke, HostOperatorDisable, RestoreReleaseResult,
    SnapshotSession, is_valid_pg_snapshot_id,
};
use crate::platform::{self, NewOperator, PlatformTx};
use crate::recovery::AuditAnchor;
use crate::testing::{TestDatabase, run};
use crate::{AuditRecord, SuperAdminView, TenantScope};

fn keys(version: u32, byte: u8) -> SealingKeys {
    SealingKeys::parse(&format!("{version}:{}", format!("{byte:02x}").repeat(32))).expect("keys")
}

#[test]
fn tm_33_snapshot_session_isolates_concurrent_writes_and_anchor_catches_rewrites() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let view = SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("view").expect("some");
        let tenant_a = new_id(101);
        let scope_a = TenantScope::for_new_tenant(&view, &tenant_a).expect("scope");
        let mut tx = scope_a.begin(&db).await.expect("tx");
        tx.create_tenant("Alpha", false, &id(ADMIN), T0).await.expect("create");
        tx.commit().await.expect("commit");

        // Open an exported snapshot BEFORE concurrent writes happen.
        let mut session = SnapshotSession::open_with(database.migration_options()).await.expect("snapshot");
        assert!(is_valid_pg_snapshot_id(session.snapshot_id()), "{}", session.snapshot_id());

        // Reject malformed snapshot IDs strictly.
        for bad in ["", "bad", "1-2", "1-2-3; DROP TABLE app.tenants", "zzzz-1-1", "1-2-abc"] {
            assert!(!is_valid_pg_snapshot_id(bad), "{bad}");
            assert!(
                maintenance::verify_audit_chains_at_snapshot(&database.migration_url(), bad).await.is_err(),
                "{bad}"
            );
        }

        // Commit concurrent writes on both chains while the snapshot is open.
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.audit(AuditRecord {
            time_ms: T0 + 10,
            actor: AuditActor::System,
            action: "test.after_snapshot".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        ptx.commit().await.expect("pcommit");

        let mut ttx = scope_a.begin(&db).await.expect("ttx");
        ttx.audit(AuditRecord {
            time_ms: T0 + 11,
            actor: AuditActor::Operator(id(ADMIN)),
            action: "test.after_snapshot".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        ttx.commit().await.expect("tcommit");

        // Both the exporting session AND a second connection joining via SET TRANSACTION SNAPSHOT see the exact
        // pre-write snapshot (1 platform entry, 1 tenant entry), NOT the 2 entries committed after open().
        let snap_reports = session.verify_audit_chains().await.expect("snap verify");
        let joined_reports =
            maintenance::verify_audit_chains_at_snapshot(&database.migration_url(), session.snapshot_id())
                .await
                .expect("joined verify");
        assert_eq!(snap_reports, joined_reports);
        assert_eq!(snap_reports.len(), 2);
        assert_eq!(snap_reports[0].entries, 1);
        assert_eq!(snap_reports[1].entries, 1);

        let anchor = AuditAnchor::from_reports(&snap_reports, T0 + 5).expect("anchor");
        session.close().await.expect("close");

        // Now live DB has 2 entries on each chain: Exact fails with EntryCount, PrefixExtension passes!
        let exact = maintenance::verify_audit_chains_against_anchor_with(
            database.migration_options(),
            &anchor,
            AnchorCheckMode::Exact,
        )
        .await
        .expect("exact");
        assert!(!exact.is_ok());
        assert_eq!(exact.mismatches.len(), 2);

        let prefix = maintenance::verify_audit_chains_against_anchor_with(
            database.migration_options(),
            &anchor,
            AnchorCheckMode::PrefixExtension,
        )
        .await
        .expect("prefix");
        assert!(prefix.is_ok(), "{prefix:?}");

        // R-10 / TM-33: an anchor with a different head hash at seq 1 catches a rewritten chain.
        let mut tampered_anchor = anchor.clone();
        tampered_anchor.chains[0].head[0] ^= 0xff;
        let rewritten = maintenance::verify_audit_chains_against_anchor_with(
            database.migration_options(),
            &tampered_anchor,
            AnchorCheckMode::PrefixExtension,
        )
        .await
        .expect("rewritten");
        assert!(!rewritten.is_ok());
        assert_eq!(rewritten.mismatches, vec![AnchorMismatch::HashMismatch { chain: AuditChain::Platform, seq: 1 }]);

        // Missing chain detection.
        let mut extra_anchor = anchor.clone();
        let phantom = Id::from_bytes([0xee; 16]);
        extra_anchor.chains.push(crate::recovery::AnchorChain {
            chain: AuditChain::Tenant(phantom.clone()),
            entries: 0,
            head: [0; 32],
        });
        let missing = maintenance::verify_audit_chains_against_anchor_with(
            database.migration_options(),
            &extra_anchor,
            AnchorCheckMode::PrefixExtension,
        )
        .await
        .expect("missing");
        assert_eq!(missing.mismatches, vec![AnchorMismatch::MissingChain(AuditChain::Tenant(phantom))]);

        // Unexpected chain detection in PrefixExtension mode (a forged/extra tenant chain must be rejected).
        let mut trimmed_anchor = anchor.clone();
        trimmed_anchor.chains.retain(|c| c.chain == AuditChain::Platform);
        let unexpected = maintenance::verify_audit_chains_against_anchor_with(
            database.migration_options(),
            &trimmed_anchor,
            AnchorCheckMode::PrefixExtension,
        )
        .await
        .expect("unexpected");
        assert_eq!(unexpected.mismatches, vec![AnchorMismatch::UnexpectedChain(AuditChain::Tenant(tenant_a))]);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn q_48_tm_34_verify_sealed_columns_checks_every_sealed_column_and_catches_wrong_or_missing_keys() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let tenant = id(&fixture_id(1, 1));
        seed_tenant(&mut admin, 1).await;
        let db = database.connect(2).await;

        let good_keys = keys(1, 0x5a);
        let wrong_keys = keys(1, 0x6b);
        let other_version_keys = keys(2, 0x7c);

        // Seal a TOTP seed for ADMIN with good_keys (v1).
        let seed = TotpSeed::new([0x11; 20]);
        let sealed_totp =
            good_keys.seal(SealedPlace::OperatorTotpSeed, &id(ADMIN), [0x22; 24], seed.bytes()).expect("seal totp");
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        ptx.set_totp(&id(ADMIN), &sealed_totp, true, T0).await.expect("set totp");
        ptx.commit().await.expect("commit");

        // Also seed a sealed job secret and a sealed alert route secret directly via superuser.
        let tenant_uuid = Uuid::parse_str(tenant.as_str()).expect("u");
        let actual_job_id: Uuid = sqlx::query_scalar("SELECT id FROM app.jobs WHERE tenant_id = $1 LIMIT 1")
            .bind(tenant_uuid)
            .fetch_one(&mut admin)
            .await
            .expect("job id");
        let actual_job_sealed = good_keys
            .seal(
                SealedPlace::JobSecretEnv,
                &Id::from_bytes(*actual_job_id.as_bytes()),
                [0x34; 24],
                b"{\"TOKEN\":\"s3cr3t\"}",
            )
            .expect("seal");
        // The fixture's job is a rule's, and a rule's job carries no secret (MT-151).
        sqlx::query(
            "UPDATE app.jobs
             SET secret_env_sealed = $1, secret_key_version = 1, rule_id = NULL, rule_occurrence_id = NULL
             WHERE id = $2",
        )
        .bind(&actual_job_sealed.bytes)
        .bind(actual_job_id)
        .execute(&mut admin)
        .await
        .expect("update job");

        let actual_route_id: Uuid = sqlx::query_scalar("SELECT id FROM app.alert_routes WHERE tenant_id = $1 LIMIT 1")
            .bind(tenant_uuid)
            .fetch_one(&mut admin)
            .await
            .expect("route id");
        let actual_route_sealed = good_keys
            .seal(
                SealedPlace::AlertRouteSecret,
                &Id::from_bytes(*actual_route_id.as_bytes()),
                [0x35; 24],
                b"webhook-secret",
            )
            .expect("seal route");
        sqlx::query("UPDATE app.alert_routes SET secret_sealed = $1, secret_key_version = 1 WHERE id = $2")
            .bind(&actual_route_sealed.bytes)
            .bind(actual_route_id)
            .execute(&mut admin)
            .await
            .expect("update route");

        // Good keys open all 3 sealed rows cleanly.
        let ok = maintenance::verify_sealed_columns_with(database.migration_options(), &good_keys).await.expect("ok");
        assert!(ok.is_ok(), "{ok:?}");
        assert_eq!(ok.total_checked(), 3);
        assert_eq!(ok.checked.get("operator_totp.seed_sealed"), Some(&1));
        assert_eq!(ok.checked.get("jobs.secret_env_sealed"), Some(&1));
        assert_eq!(ok.checked.get("alert_routes.secret_sealed"), Some(&1));

        // Wrong key bytes (same version 1) fail authentication on all 3 rows (`missing_key: false`).
        let bad =
            maintenance::verify_sealed_columns_with(database.migration_options(), &wrong_keys).await.expect("bad");
        assert!(!bad.is_ok());
        assert_eq!(bad.failures.len(), 3);
        assert!(bad.failures.iter().all(|f| !f.missing_key && f.key_version == 1));
        // No secret ever appears in Debug output.
        let dbg = format!("{bad:?}");
        assert!(!dbg.contains("s3cr3t") && !dbg.contains("webhook-secret"));

        // Missing key version fails on all 3 rows (`missing_key: true`).
        let missing = maintenance::verify_sealed_columns_with(database.migration_options(), &other_version_keys)
            .await
            .expect("missing");
        assert!(!missing.is_ok());
        assert_eq!(missing.failures.len(), 3);
        assert!(missing.failures.iter().all(|f| f.missing_key && f.key_version == 1));

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn tm_53_pr_148_q_56_restore_quarantine_withdrawals_and_release_gates() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let good_keys = keys(1, 0x5a);
        let wrong_keys = keys(1, 0x99);

        // Create a real tenant (so its audit chain is valid) and a second operator to disable offline.
        let view = SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("view").expect("some");
        let tenant = new_id(301);
        let scope = TenantScope::for_new_tenant(&view, &tenant).expect("scope");
        let mut ttx = scope.begin(&db).await.expect("tx");
        ttx.create_tenant("RestoreCo", false, &id(ADMIN), T0).await.expect("create");
        ttx.commit().await.expect("commit");

        // Add TOTP sealed under good_keys for ADMIN, and create a second operator.
        let bob = new_id(302);
        let mut ptx = PlatformTx::begin(&db).await.expect("ptx");
        let seed = TotpSeed::new([0x44; 20]);
        let sealed_totp =
            good_keys.seal(SealedPlace::OperatorTotpSeed, &id(ADMIN), [0x45; 24], seed.bytes()).expect("seal");
        ptx.set_totp(&id(ADMIN), &sealed_totp, true, T0 + 1).await.expect("totp");
        ptx.create_operator(&NewOperator {
            id: bob.clone(),
            email: "bob@example.test".to_owned(),
            display_name: "Bob".to_owned(),
            is_super_admin: false,
            created_ms: T0 + 1,
        })
        .await
        .expect("bob");
        ptx.audit(AuditRecord {
            time_ms: T0 + 1,
            actor: AuditActor::System,
            action: "operator.create".to_owned(),
            target: Some(("operator".to_owned(), Some(bob.clone()))),
            detail: BTreeMap::from([("test".to_owned(), Value::Bool(true))]),
        });
        ptx.commit().await.expect("pcommit");

        // Seed a site, device, an open ceremony, a queued job with sealed secret, and a cancelled-in-flight
        // job (PR-156) in RestoreCo.
        let site_id = new_id(303);
        let device_id = new_id(304);
        let job_id = new_id(305);
        let cancelled_job_id = new_id(306);
        let ceremony_id = new_id(307);
        let sealed_job = good_keys
            .seal(SealedPlace::JobSecretEnv, &job_id, [0x46; 24], b"{\"SECRET\":\"topsecret\"}")
            .expect("seal job");
        sqlx::query(
            "INSERT INTO app.ceremonies (id, purpose, challenge, browser_sha256, begun_at, expires_at)
             VALUES ($1, 'sign_in', $2, $3, '2026-12-10T00:00:00Z', '2026-12-11T00:00:00Z')",
        )
        .bind(Uuid::parse_str(ceremony_id.as_str()).expect("c"))
        .bind(&[0x51_u8; 32][..])
        .bind(&[0x52_u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("insert ceremony");
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at)
                 VALUES ('{}', '{}', 'HQ', '2026-12-10T00:00:00Z')",
                site_id.as_str(),
                tenant.as_str(),
            ),
        )
        .await;
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, connected, presence_epoch)
                 VALUES ('{}', '{}', '{}', '2026-12-10T00:00:00Z', true, 1)",
                device_id.as_str(),
                tenant.as_str(),
                site_id.as_str(),
            ),
        )
        .await;
        sqlx::query(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, author_operator_id, interpreter, body, body_sha256,
                  secret_env, secret_env_sealed, secret_key_version,
                  timeout_s, output_cap_bytes, state, created_at, expires_at)
             VALUES ($1, $2, $3, $4, 'powershell', 'echo hi', $5, ARRAY['SECRET'], $6, 1,
                     60, 4096, 'queued', '2026-12-10T00:00:00Z', '2026-12-11T00:00:00Z')",
        )
        .bind(Uuid::parse_str(job_id.as_str()).expect("j"))
        .bind(Uuid::parse_str(tenant.as_str()).expect("t"))
        .bind(Uuid::parse_str(device_id.as_str()).expect("d"))
        .bind(Uuid::parse_str(ADMIN).expect("a"))
        .bind(&[0xaa_u8; 32][..])
        .bind(&sealed_job.bytes)
        .execute(&mut admin)
        .await
        .expect("insert job");
        sqlx::query(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, author_operator_id, interpreter, body, body_sha256,
                  timeout_s, output_cap_bytes, state, created_at, expires_at,
                  sent_at, cancelled_by, cancelled_at)
             VALUES ($1, $2, $3, $4, 'powershell', 'echo cancel', $5,
                     60, 4096, 'sent', '2026-12-10T00:00:00Z', '2026-12-11T00:00:00Z',
                     '2026-12-10T00:00:01Z', $4, '2026-12-10T00:00:02Z')",
        )
        .bind(Uuid::parse_str(cancelled_job_id.as_str()).expect("cj"))
        .bind(Uuid::parse_str(tenant.as_str()).expect("t"))
        .bind(Uuid::parse_str(device_id.as_str()).expect("d"))
        .bind(Uuid::parse_str(ADMIN).expect("a"))
        .bind(&[0xbb_u8; 32][..])
        .execute(&mut admin)
        .await
        .expect("insert cancelled job");

        // Capture anchor of this exact snapshot.
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        let anchor = AuditAnchor::from_reports(&reports, T0 + 10).expect("anchor");

        // MT-173, item 3: a trust change that waits, as the backup has it.
        let waiting_change = format!(
            "INSERT INTO app.device_trust_changes
                 (id, tenant_id, device_id, kind, serial, signed_at, expires_at, root_key, statement, stored_at, stored_by)
             VALUES (gen_random_uuid(), '{}', '{}', 'leave', 1, now(), now() + interval '1 day', sha256(''), 'x', now(),
                     '{ADMIN}')",
            tenant.as_str(),
            device_id.as_str()
        );
        must(&mut admin, &waiting_change).await;
        // MT-176, item 5: a rule that is signed and enabled, as the backup has it, beside one that nobody signed.
        let signed_rule = format!(
            "INSERT INTO app.rules
                 (id, tenant_id, name, global_script_version_id, trigger, alert_kind, level, cooldown_s, cutoff_runs,
                  late_limit_s, job_life_s, enabled, created_by, created_at, author_operator_id, updated_at, signed_at,
                  signed_until, signed_key_id, signed_by, signed_high_at)
             SELECT gen_random_uuid(), '{0}', n.name, (SELECT id FROM app.global_script_versions LIMIT 1), 'alert',
                    'disk_space', 'tenant', 3600, 5, 3600, 86400, true, '{ADMIN}', now(), '{ADMIN}', now(), n.at,
                    n.at + interval '9 days', CASE WHEN n.at IS NOT NULL THEN repeat('a', 16) END,
                    CASE WHEN n.at IS NOT NULL THEN '{ADMIN}'::uuid END, n.at
             FROM (VALUES ('signed', now()), ('not signed', NULL::timestamptz)) AS n (name, at)",
            tenant.as_str(),
        );
        must(&mut admin, &signed_rule).await;
        // MT-160, item 5: a terminal that was open when the backup was made.
        let open_terminal = format!(
            "INSERT INTO app.terminals (id, tenant_id, device_id, operator_id, shell, epoch, opened_at)
             VALUES (gen_random_uuid(), '{}', '{}', '{ADMIN}', 'cmd', 1, now())",
            tenant.as_str(),
            device_id.as_str()
        );
        must(&mut admin, &open_terminal).await;
        must(&mut admin, &format!("UPDATE app.agent_rollouts SET state = 'running' WHERE id = '{ROLLOUT}'")).await;

        // Attempt to release quarantine BEFORE sanitizing DB: must be BLOCKED (active session + open ceremony
        // + unfinished jobs + sealed job secret).
        let blocked = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 20,
        )
        .await
        .expect("blocked check");
        let RestoreReleaseResult::Blocked(readiness) = blocked else {
            panic!("release must be blocked before quarantine-db");
        };
        assert_eq!(readiness.active_sessions, 1);
        assert_eq!(readiness.open_ceremonies, 1);
        assert_eq!(readiness.unfinished_jobs, 2);
        assert_eq!(readiness.sealed_job_secrets, 1);
        assert_eq!(readiness.waiting_trust_changes, 1);
        assert_eq!(readiness.enabled_signed_rules, 1);
        assert_eq!(readiness.running_rollouts, 1);
        assert_eq!(readiness.open_terminals, 1);

        // Run restore_quarantine_db: voids sessions and ceremonies, ends jobs as lost, erases secret_env_sealed,
        // and preserves cancel_resolved_at IS NULL on the pre-backup cancelled job (PR-156).
        let sanitized =
            maintenance::restore_quarantine_db_with(database.migration_options(), T0 + 30, 1000).await.expect("qdb");
        assert_eq!(sanitized.sessions_voided, 1);
        assert_eq!(sanitized.ceremonies_voided, 1);
        assert_eq!(sanitized.jobs_lost, 2);
        assert_eq!(sanitized.trust_changes_dropped, 1);
        assert_eq!(sanitized.signed_rules_disabled, 1);
        assert_eq!(sanitized.terminals_ended, 1);
        let closed = "SELECT count(*) FROM app.audit_events
             WHERE action = 'terminal.close' AND detail ->> 'reason' = 'server_restart'";
        assert_eq!(count(&mut admin, closed).await, 1);
        // UP-41: a person goes on with it, or ends it.
        assert_eq!(sanitized.rollouts_paused, 1);
        let paused = "SELECT count(*) FROM app.agent_rollouts WHERE state = 'paused' AND changed_by IS NULL";
        assert_eq!(count(&mut admin, paused).await, 1);
        assert_eq!(
            count(
                &mut admin,
                "SELECT count(*) FROM app.rules WHERE name = 'signed' AND NOT enabled AND signed_at IS NOT NULL"
            )
            .await,
            1,
            "it keeps its signature"
        );
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.rules WHERE name = 'not signed' AND enabled").await, 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.device_trust_changes").await, 0);
        assert_eq!(sanitized.tenants_with_lost_jobs, 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.sessions WHERE revoked_at IS NULL").await, 0);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.ceremonies WHERE consumed_at IS NULL").await, 0);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.jobs WHERE state = 'lost' AND secret_env_sealed IS NULL AND restore_reconcile_needed").await, 2);
        assert_eq!(
            count(
                &mut admin,
                "SELECT count(*) FROM app.jobs WHERE state = 'lost' AND cancelled_at IS NOT NULL AND cancel_resolved_at IS NULL"
            )
            .await,
            1
        );
        // Verify device_reconnect_work still owes job.cancel for the cancelled-in-flight job after quarantine.
        let mut rtx = scope.begin(&db).await.expect("rtx");
        let work = rtx.device_reconnect_work(&device_id, T0 + 35, &good_keys).await.expect("reconnect work");
        assert_eq!(work.owed_cancels, vec![cancelled_job_id]);
        let _ = rtx.rollback().await;

        // Idempotent second run changes nothing.
        let again =
            maintenance::restore_quarantine_db_with(database.migration_options(), T0 + 31, 1000).await.expect("again");
        assert_eq!((again.sessions_voided, again.jobs_lost), (0, 0));

        // Apply post-backup withdrawals offline while quarantined.
        assert_eq!(
            maintenance::restore_revoke_device_with(database.migration_options(), &tenant, &device_id, T0 + 40)
                .await
                .expect("revoke"),
            HostDeviceRevoke::Revoked { jobs_revoked: 0 }
        );
        assert_eq!(
            maintenance::restore_revoke_device_with(database.migration_options(), &tenant, &device_id, T0 + 41)
                .await
                .expect("revoke repeat"),
            HostDeviceRevoke::AlreadyRevoked
        );
        assert_eq!(
            maintenance::restore_disable_operator_with(database.migration_options(), "bob@example.test", T0 + 42)
                .await
                .expect("disable"),
            HostOperatorDisable::Disabled { operator: bob.clone(), sessions_ended: 0 }
        );
        assert_eq!(
            maintenance::restore_disable_operator_with(database.migration_options(), "bob@example.test", T0 + 43)
                .await
                .expect("disable repeat"),
            HostOperatorDisable::AlreadyDisabled { operator: bob }
        );

        // Release with WRONG sealing keys is BLOCKED.
        let blocked_keys = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &wrong_keys,
            Some(&anchor),
            T0 + 50,
        )
        .await
        .expect("wrong keys");
        assert!(matches!(blocked_keys, RestoreReleaseResult::Blocked(r) if !r.sealed.is_ok()));

        // A trust change alone that waits keeps the server closed.
        must(&mut admin, &waiting_change).await;
        let blocked_change = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 55,
        )
        .await
        .expect("a waiting change");
        assert!(matches!(blocked_change, RestoreReleaseResult::Blocked(r) if r.waiting_trust_changes == 1));
        must(&mut admin, "DELETE FROM app.device_trust_changes").await;

        // And so does a signed rule that is enabled.
        must(&mut admin, "UPDATE app.rules SET enabled = true WHERE name = 'signed'").await;
        let blocked_rule = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 56,
        )
        .await
        .expect("an enabled rule");
        assert!(matches!(blocked_rule, RestoreReleaseResult::Blocked(r) if r.enabled_signed_rules == 1));
        must(&mut admin, "UPDATE app.rules SET enabled = false WHERE name = 'signed'").await;

        // And an open terminal alone (MT-160, item 5).
        must(&mut admin, &open_terminal).await;
        let blocked_terminal = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 57,
        )
        .await
        .expect("an open terminal");
        assert!(matches!(blocked_terminal, RestoreReleaseResult::Blocked(r) if r.open_terminals == 1));
        must(&mut admin, "DELETE FROM app.terminals WHERE ended_at IS NULL").await;

        // A running agent rollout alone keeps quarantine closed (UP-41, MT-322).
        must(&mut admin, &format!("UPDATE app.agent_rollouts SET state = 'running' WHERE id = '{ROLLOUT}'")).await;
        let blocked_rollout = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 58,
        )
        .await
        .expect("a running rollout");
        assert!(matches!(blocked_rollout, RestoreReleaseResult::Blocked(r) if r.running_rollouts == 1));
        must(&mut admin, &format!("UPDATE app.agent_rollouts SET state = 'paused' WHERE id = '{ROLLOUT}'")).await;

        // A live setup token alone keeps quarantine closed (MT-322).
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.operator_setup_tokens (id, operator_id, token_sha256, issued_at, expires_at)
                 VALUES (gen_random_uuid(), '{ADMIN}', decode('{}', 'hex'), now(), now() + interval '1 hour')",
                "cd".repeat(32),
            ),
        )
        .await;
        let blocked_setup = maintenance::release_restore_quarantine_with(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            T0 + 59,
        )
        .await
        .expect("a live setup token");
        assert!(matches!(blocked_setup, RestoreReleaseResult::Blocked(r) if r.live_setup_tokens == 1));
        must(
            &mut admin,
            "UPDATE app.operator_setup_tokens SET replaced_at = now() WHERE spent_at IS NULL AND replaced_at IS NULL",
        )
        .await;

        // A stale or future-skewed anchor keeps quarantine closed without appending platform audit rows (MT-320).
        let head_before_stale = platform::platform_audit_head(&db).await.expect("head before stale");
        let blocked_stale = maintenance::release_restore_quarantine_with_options(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            Some(60),
            anchor.captured_at_ms + 60_000,
        )
        .await
        .expect("stale anchor");
        assert!(matches!(
            blocked_stale,
            RestoreReleaseResult::Blocked(r)
                if r.anchor_freshness == Some(crate::recovery::AnchorFreshnessError::Stale { age_secs: 60, max_age_secs: 60 })
        ));
        let blocked_future = maintenance::release_restore_quarantine_with_options(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            Some(60),
            anchor.captured_at_ms - 300_001,
        )
        .await
        .expect("future anchor");
        assert!(matches!(
            blocked_future,
            RestoreReleaseResult::Blocked(r)
                if r.anchor_freshness == Some(crate::recovery::AnchorFreshnessError::FutureTimestamp { ahead_secs: 301 })
        ));
        assert_eq!(platform::platform_audit_head(&db).await.expect("head after stale"), head_before_stale);

        // Release with GOOD sealing keys and fresh anchor (prefix-extension!) SUCCEEDS and returns the new platform head!
        let released = maintenance::release_restore_quarantine_with_options(
            database.migration_options(),
            &good_keys,
            Some(&anchor),
            Some(3_600),
            T0 + 60,
        )
        .await
        .expect("released");
        let RestoreReleaseResult::Released { platform_head, readiness } = released else {
            panic!("expected Released");
        };
        assert!(readiness.is_ready());
        let db_head = platform::platform_audit_head(&db).await.expect("head");
        assert_eq!(platform_head, db_head);
        let entry_at_anchor = platform::platform_audit_entry_hash(&db, anchor.chains[0].entries).await.expect("entry");
        assert_eq!(entry_at_anchor, Some(anchor.chains[0].head));

        db.close().await;
        database.destroy().await;
    });
}

/// `SR-010`, `TM-53`, `MT-284`, `MT-322`, `Q-280`: `restore_quarantine_db` must quarantine all pending
/// `device_uninstall_requests` (clearing `statement`) and clear `devices.policy_statement*`; `release_restore_quarantine`
/// must mechanically refuse to lift quarantine if either remains.
#[test]
fn sr_010_tm_53_mt_284_mt_322_restore_quarantine_clears_uninstall_requests_and_policy_statements() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;
        let good_keys = keys(1, 0x5a);

        let view = SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("view").expect("some");
        let tenant = new_id(401);
        let scope = TenantScope::for_new_tenant(&view, &tenant).expect("scope");
        let mut ttx = scope.begin(&db).await.expect("tx");
        ttx.create_tenant("UninstallQuarantineCo", false, &id(ADMIN), T0).await.expect("create");
        ttx.commit().await.expect("commit");

        let site_id = new_id(402);
        let device_id = new_id(403);
        let req_id = new_id(404);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at)
                 VALUES ('{site_id}', '{tenant}', 'HQ', now());
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, policy_statement, policy_statement_id, policy_statement_sha256)
                 VALUES ('{device_id}', '{tenant}', '{site_id}', now(), '{{\"kind\":\"pc\"}}', '{req_id}', repeat('a', 64));
                 INSERT INTO app.device_uninstall_requests (id, tenant_id, device_id, requested_by, status, requested_at, statement)
                 VALUES ('{req_id}', '{tenant}', '{device_id}', '{ADMIN}', 'pending', now(), '{{\"kind\":\"remove_agent\"}}');"
            ),
        )
        .await;

        // First sanitize everything else, then check that pending uninstall requests & device policy statements were cleared.
        let report =
            maintenance::restore_quarantine_db_with(database.migration_options(), T0 + 100, 1000).await.expect("qdb");
        assert_eq!(report.uninstall_requests_quarantined, 1);
        assert_eq!(report.device_policy_statements_cleared, 1);

        let remaining_pending_uninstalls = count(
            &mut admin,
            "SELECT count(*) FROM app.device_uninstall_requests WHERE status = 'pending' OR statement IS NOT NULL",
        )
        .await;
        assert_eq!(remaining_pending_uninstalls, 0, "pending uninstall request and statement must be quarantined");

        let quarantined_rows = count(
            &mut admin,
            &format!(
                "SELECT count(*) FROM app.device_uninstall_requests
                 WHERE id = '{req_id}' AND status = 'restore_quarantined' AND resolved_at IS NOT NULL AND statement IS NULL"
            ),
        )
        .await;
        assert_eq!(
            quarantined_rows, 1,
            "uninstall request must transition to restore_quarantined with resolved_at set"
        );

        let remaining_policy_stmts = count(
            &mut admin,
            "SELECT count(*) FROM app.devices
             WHERE policy_statement IS NOT NULL OR policy_statement_id IS NOT NULL OR policy_statement_sha256 IS NOT NULL",
        )
        .await;
        assert_eq!(remaining_policy_stmts, 0, "devices.policy_statement* must be cleared");

        // Re-inserting a pending uninstall request alone must block release_restore_quarantine.
        let req2 = new_id(405);
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_uninstall_requests (id, tenant_id, device_id, requested_by, status, requested_at, statement)
                 VALUES ('{req2}', '{tenant}', '{device_id}', '{ADMIN}', 'pending', now(), '{{\"kind\":\"remove_agent\"}}')"
            ),
        )
        .await;
        let blocked_uninstall =
            maintenance::release_restore_quarantine_with(database.migration_options(), &good_keys, None, T0 + 200)
                .await
                .expect("check uninstall blocker");
        assert!(
            matches!(blocked_uninstall, RestoreReleaseResult::Blocked(ref r) if r.pending_uninstall_requests == 1),
            "pending device_uninstall_requests must block restore release: {blocked_uninstall:?}"
        );
        must(
            &mut admin,
            &format!(
                "UPDATE app.device_uninstall_requests SET status = 'restore_quarantined', resolved_at = now(), statement = NULL WHERE id = '{req2}'"
            ),
        )
        .await;

        // Re-setting devices.policy_statement alone must also block release_restore_quarantine.
        must(
            &mut admin,
            &format!(
                "UPDATE app.devices SET policy_statement = '{{\"kind\":\"pc\"}}', policy_statement_id = '{req2}', policy_statement_sha256 = repeat('b', 64) WHERE id = '{device_id}'"
            ),
        )
        .await;
        let blocked_policy =
            maintenance::release_restore_quarantine_with(database.migration_options(), &good_keys, None, T0 + 210)
                .await
                .expect("check policy statement blocker");
        assert!(
            matches!(blocked_policy, RestoreReleaseResult::Blocked(ref r) if r.device_policy_statements == 1),
            "devices.policy_statement* must block restore release: {blocked_policy:?}"
        );

        db.close().await;
        database.destroy().await;
    });
}

/// `SR-010`, `MT-140.4`, `MT-131.4`, `AL-17.2`: offline `restore_revoke_device` must match live `TenantTx::revoke_device`
/// by resolving pending uninstall requests (`device_revoked`, `statement = NULL`), clearing site offline leases, resetting
/// monitor states, resolving open device alerts with `alert_events`, and closing active `site_offline_members`.
#[test]
fn sr_010_mt_140_4_mt_131_4_restore_revoke_device_cleans_uninstall_monitors_alerts_and_offline_members() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let view = SuperAdminView::for_session(&db, &id(ADMIN), &id(ADMIN_SESSION)).await.expect("view").expect("some");
        let tenant = new_id(421);
        let scope = TenantScope::for_new_tenant(&view, &tenant).expect("scope");
        let mut ttx = scope.begin(&db).await.expect("tx");
        ttx.create_tenant("OfflineRevokeCo", false, &id(ADMIN), T0).await.expect("create");
        ttx.commit().await.expect("commit");

        let site_id = new_id(422);
        let device_id = new_id(423);
        let req_id = new_id(424);
        let alert_id = new_id(425);
        let monitor_id = new_id(426);
        let site_alert_id = new_id(427);
        let member_id = new_id(428);
        let ev1_id = new_id(429);
        let ev2_id = new_id(430);

        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at, site_offline_lease_until)
                 VALUES ('{site_id}', '{tenant}', 'Branch', now(), now() + interval '5 minutes');
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, connected, presence_epoch)
                 VALUES ('{device_id}', '{tenant}', '{site_id}', now(), true, 1);
                 INSERT INTO app.device_uninstall_requests (id, tenant_id, device_id, requested_by, status, requested_at, statement)
                 VALUES ('{req_id}', '{tenant}', '{device_id}', '{ADMIN}', 'pending', now(), '{{\"kind\":\"remove_agent\"}}');
                 INSERT INTO app.alerts (id, tenant_id, device_id, site_id, kind, severity, dedup_key, title, state, opened_at, last_seen_at, last_event_seq, last_event_id)
                 VALUES ('{alert_id}', '{tenant}', '{device_id}', '{site_id}', 'disk_space', 'warning', 'disk_space:{device_id}', 'Disk full', 'open', now(), now(), 1, '{ev1_id}');
                 INSERT INTO app.alerts (id, tenant_id, device_id, site_id, kind, severity, dedup_key, title, state, opened_at, last_seen_at, last_event_seq, last_event_id)
                 VALUES ('{site_alert_id}', '{tenant}', NULL, '{site_id}', 'site_offline', 'high', 'site_offline:{site_id}', 'Site offline', 'open', now(), now(), 1, '{ev2_id}');
                 INSERT INTO app.monitor_states (id, tenant_id, device_id, kind, dedup_key, phase, alert_id, stale_due_at, lease_until, updated_at)
                 VALUES ('{monitor_id}', '{tenant}', '{device_id}', 'disk_space', 'disk_space:{device_id}', 'open', '{alert_id}', now() + interval '1 minute', now() + interval '5 minutes', now());
                 INSERT INTO app.site_offline_members (id, tenant_id, site_id, device_id, alert_id, offline_since, last_seen_at)
                 VALUES ('{member_id}', '{tenant}', '{site_id}', '{device_id}', '{site_alert_id}', now(), now());"
            ),
        )
        .await;

        let res = maintenance::restore_revoke_device_with(database.migration_options(), &tenant, &device_id, T0 + 500)
            .await
            .expect("restore revoke device");
        assert_eq!(res, HostDeviceRevoke::Revoked { jobs_revoked: 0 });

        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.device_uninstall_requests
                     WHERE id = '{req_id}' AND status = 'device_revoked' AND resolved_at IS NOT NULL AND statement IS NULL"
                ),
            )
            .await,
            1,
            "MT-140.4: pending uninstall request must be marked device_revoked with statement NULL"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.sites WHERE id = '{site_id}' AND site_offline_lease_until IS NULL"),
            )
            .await,
            1,
            "MT-131.4: site_offline_lease_until must be cleared"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.monitor_states
                     WHERE id = '{monitor_id}' AND phase = 'healthy' AND alert_id IS NULL
                       AND last_resolved_reason = 'device_revoked' AND stale_due_at IS NULL AND lease_until IS NULL"
                ),
            )
            .await,
            1,
            "MT-131.4: monitor_states must be reset"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.alerts
                     WHERE id = '{alert_id}' AND state = 'resolved' AND resolved_reason = 'device_revoked' AND last_event_seq = 2"
                ),
            )
            .await,
            1,
            "MT-131.4: open device alert must be resolved with device_revoked"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.alert_events
                     WHERE alert_id = '{alert_id}' AND seq = 2 AND event_kind = 'resolved'"
                ),
            )
            .await,
            1,
            "MT-131.4: resolved alert_event must be recorded"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.site_offline_members WHERE id = '{member_id}' AND recovered_at IS NOT NULL"),
            )
            .await,
            1,
            "AL-17.2: active site_offline_members row must be closed"
        );

        db.close().await;
        database.destroy().await;
    });
}
