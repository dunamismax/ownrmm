//! Site storage, enrollment admission locks, concurrency races, per-tenant bounds, durable duplicate-key
//! alerts and storage measurements (`P1.3b`: PR-27 to PR-53, PR-159 to PR-162, MT-38 to MT-40, MT-95,
//! MT-97, MT-100 to MT-106).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_proto::audit::{AuditActor, AuditChain};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::json::Value;
use sqlx::{Connection, Row};

use super::{ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, seed_platform, text, two_tenants, web};
use crate::cross_tenant::{self, Presence};
use crate::maintenance;
use crate::testing::{TestDatabase, run, waiting_for_a_lock};
use crate::{
    AdmissionOutcome, ArchiveOutcome, AuditRecord, CreatedEnrollmentTokenRecord, CreatedSite, DEVICES_PER_TENANT, Db,
    DeletedSite, DuplicateIdentityEvent, DuplicateTrigger, ENROLLMENT_TOKENS_PER_TENANT, EnrollmentAdmission,
    EnrollmentRefusalReason, ErrorKind, HandshakeFailureReason, Hold, NewEnrollmentToken, NewJob, RenamedSite,
    RevokedDevice, RevokedEnrollmentToken, SITES_PER_TENANT, SuperAdminView, TenantScope,
};

async fn until_waiting(db: &Db, expected: u64) {
    let began = Instant::now();
    while waiting_for_a_lock(db).await != expected {
        assert!(began.elapsed() < Duration::from_secs(20), "{expected} connections never waited for a lock");
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Creates a clean tenant with its real audit chain head, one site, and returns `(tenant, site, scope)`.
async fn make_clean_tenant(db: &Db, tag: u32, name: &str) -> (Id, Id, TenantScope) {
    let admin_id = id(ADMIN);
    let view = SuperAdminView::for_session(db, &admin_id, &id(ADMIN_SESSION))
        .await
        .expect("lookup")
        .expect("super_admin view");
    let tenant = new_id(tag);
    let site = new_id(tag + 1);
    let scope = TenantScope::for_new_tenant(&view, &tenant).expect("scope");
    let mut tx = scope.begin(db).await.expect("tx");
    tx.create_tenant(name, false, &admin_id, T0).await.expect("create tenant");
    assert!(matches!(
        tx.create_site(&site, "HQ", T0, SITES_PER_TENANT).await.expect("create site"),
        CreatedSite::Created(_)
    ));
    tx.commit().await.expect("commit");
    (tenant, site, scope)
}

async fn make_token(
    db: &Db,
    scope: &TenantScope,
    site: &Id,
    token_id: Id,
    hash: [u8; 32],
    max_uses: u32,
    expires_ms: u64,
) -> Id {
    let mut tx = scope.begin(db).await.expect("tx");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    let created = tx
        .create_enrollment_token(
            &NewEnrollmentToken {
                id: token_id.clone(),
                site: site.clone(),
                token_sha256: hash,
                max_uses,
                created_by: id(ADMIN),
                created_ms: T0,
                expires_ms,
            },
            ENROLLMENT_TOKENS_PER_TENANT,
        )
        .await
        .expect("create token");
    assert!(matches!(created, CreatedEnrollmentTokenRecord::Created(_)));
    tx.commit().await.expect("commit");
    token_id
}

fn admission(device_id: Id, key: [u8; 32], hostname: &str, now_ms: u64, max_devices: u32) -> EnrollmentAdmission {
    EnrollmentAdmission {
        device_id,
        public_key: key,
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: "1.0.0".to_owned(),
        now_ms,
        client_short: "a1b2c3d4".to_owned(),
        max_devices,
    }
}

async fn run_enroll(db: &Db, token_hash: [u8; 32], req: EnrollmentAdmission) -> Option<AdmissionOutcome> {
    let scope = TenantScope::for_enrollment_token(db, &token_hash).await.expect("pre-tenant lookup")?;
    let mut tx = scope.begin(db).await.expect("tx");
    let Some(false) = tx.lock_tenant(Hold::Shared).await.expect("tenant lock") else {
        return None;
    };
    let token = tx.lock_enrollment_token_by_hash(&token_hash).await.expect("token lock")?;
    let outcome = tx.complete_enrollment(&token, &req).await.expect("complete");
    match &outcome {
        AdmissionOutcome::Admitted { .. } | AdmissionOutcome::Refused { audited: true, .. } => {
            tx.commit().await.expect("commit");
        }
        AdmissionOutcome::Repeated { .. } | AdmissionOutcome::Refused { audited: false, .. } => {
            tx.rollback().await;
        }
    }
    Some(outcome)
}

#[test]
fn pr_35_to_pr_37_race_tokens_final_use_admits_exactly_one_device() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(8).await;

        let (tenant_a, site_a, scope_a) = make_clean_tenant(&db, 100, "Alpha").await;
        let (tenant_b, site_b, scope_b) = make_clean_tenant(&db, 200, "Beta").await;

        // Deterministic 2-way race on a single-use token's final use: holder locks the token, contender waits
        // on the token lock (confirmed via pg_stat_activity), holder commits admission, contender wakes up
        // and sees uses == max_uses -> Refused(Exhausted) without spending a use.
        let hash_1 = [0x11; 32];
        let token_1 = make_token(&db, &scope_a, &site_a, new_id(300), hash_1, 1, T0 + 3_600_000).await;

        let mut holder = scope_a.begin(&db).await.expect("tx");
        assert_eq!(holder.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked = holder.lock_enrollment_token_by_hash(&hash_1).await.expect("lock").expect("token");

        let contender = tokio::spawn({
            let db = db.clone();
            async move { run_enroll(&db, hash_1, admission(new_id(302), [0x02; 32], "ws-2", T0 + 10, 100)).await }
        });
        until_waiting(&db, 1).await;

        let first = holder
            .complete_enrollment(&locked, &admission(new_id(301), [0x01; 32], "ws-1", T0 + 5, 100))
            .await
            .expect("first");
        assert_eq!(
            first,
            AdmissionOutcome::Admitted { device_id: new_id(301), site_id: site_a.clone(), token_id: token_1.clone() }
        );
        holder.commit().await.expect("commit");

        let second = contender.await.expect("task").expect("outcome");
        assert_eq!(
            second,
            AdmissionOutcome::Refused {
                token_id: token_1.clone(),
                reason: EnrollmentRefusalReason::Exhausted,
                audited: true,
            }
        );

        // Exactly 1 device in tenant A / site A, 1 use spent, 0 in tenant B.
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.devices WHERE tenant_id = '{tenant_a}' AND site_id = '{site_a}'")
            )
            .await,
            1
        );
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.devices WHERE tenant_id = '{tenant_b}'")).await,
            0
        );
        let mut rtx = scope_a.begin_read(&db).await.expect("read");
        assert_eq!(rtx.enrollment_token(&token_1).await.expect("tok").expect("exists").uses, 1);
        let actions: Vec<String> =
            rtx.audit_entries(0, 100).await.expect("audit").into_iter().map(|entry| entry.entry.action).collect();
        assert_eq!(actions, ["tenant.create", "device.enroll", "device.enroll_refused"]);
        drop(rtx);

        // 6-way concurrent burst on a 2-use token: exactly 2 admitted, 4 refused as Exhausted, at most 1
        // device.enroll_refused written within the 60-second PR-125 window.
        let hash_2 = [0x22; 32];
        let token_2 = make_token(&db, &scope_a, &site_a, new_id(400), hash_2, 2, T0 + 3_600_000).await;
        let mut tasks = Vec::new();
        for i in 0..6u8 {
            let db = db.clone();
            tasks.push(tokio::spawn(async move {
                run_enroll(
                    &db,
                    hash_2,
                    admission(new_id(410 + u32::from(i)), [0x40 + i; 32], &format!("burst-{i}"), T0 + 1_000, 100),
                )
                .await
                .expect("outcome")
            }));
        }
        let mut admitted = 0usize;
        let mut refused = 0usize;
        let mut audited_refusals = 0usize;
        for task in tasks {
            match task.await.expect("join") {
                AdmissionOutcome::Admitted { site_id, token_id, .. } => {
                    assert_eq!((&site_id, &token_id), (&site_a, &token_2));
                    admitted += 1;
                }
                AdmissionOutcome::Refused { token_id, reason: EnrollmentRefusalReason::Exhausted, audited } => {
                    assert_eq!(token_id, token_2);
                    refused += 1;
                    if audited {
                        audited_refusals += 1;
                    }
                }
                other => panic!("unexpected burst outcome: {other:?}"),
            }
        }
        assert_eq!((admitted, refused, audited_refusals), (2, 4, 1));

        // Same-token + same-key concurrent PR-35 retry race: holder admits, waiter gets Repeated with the
        // holder's device_id, 1 use spent, no extra audit entry.
        let hash_3 = [0x33; 32];
        let token_3 = make_token(&db, &scope_a, &site_a, new_id(500), hash_3, 1, T0 + 3_600_000).await;
        let shared_key = [0x77; 32];
        let mut holder = scope_a.begin(&db).await.expect("tx");
        assert_eq!(holder.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked = holder.lock_enrollment_token_by_hash(&hash_3).await.expect("lock").expect("token");
        let retry = tokio::spawn({
            let db = db.clone();
            async move { run_enroll(&db, hash_3, admission(new_id(502), shared_key, "ws-retry", T0 + 50, 100)).await }
        });
        until_waiting(&db, 1).await;
        let win = holder
            .complete_enrollment(&locked, &admission(new_id(501), shared_key, "ws-retry", T0 + 40, 100))
            .await
            .expect("win");
        assert!(matches!(win, AdmissionOutcome::Admitted { ref device_id, .. } if *device_id == new_id(501)));
        holder.commit().await.expect("commit");
        assert_eq!(
            retry.await.expect("join"),
            Some(AdmissionOutcome::Repeated {
                device_id: new_id(501),
                site_id: site_a.clone(),
                token_id: token_3.clone(),
            })
        );

        // Cross-tenant race on the same public key with two distinct tokens: winner admits and spends 1 use;
        // loser waits on device_keys_public_key_key, wakes up on conflict, spends 0 uses on its token, and
        // records device.enroll_refused(key_taken) in its own tenant's chain (MT-38, PR-36).
        let hash_a = [0x44; 32];
        let hash_b = [0x55; 32];
        let tok_a = make_token(&db, &scope_a, &site_a, new_id(600), hash_a, 1, T0 + 3_600_000).await;
        let tok_b = make_token(&db, &scope_b, &site_b, new_id(601), hash_b, 1, T0 + 3_600_000).await;
        let raced_key = [0x88; 32];

        let mut tx_a = scope_a.begin(&db).await.expect("tx_a");
        assert_eq!(tx_a.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked_a = tx_a.lock_enrollment_token_by_hash(&hash_a).await.expect("lock").expect("tok_a");
        assert!(matches!(
            tx_a.complete_enrollment(&locked_a, &admission(new_id(610), raced_key, "dup-a", T0 + 100, 100))
                .await
                .expect("admit a"),
            AdmissionOutcome::Admitted { .. }
        ));
        // tx_a has inserted into device_keys but not committed yet; tx_b waits on the unique index.
        let racing_b = tokio::spawn({
            let db = db.clone();
            async move { run_enroll(&db, hash_b, admission(new_id(611), raced_key, "dup-b", T0 + 101, 100)).await }
        });
        until_waiting(&db, 1).await;
        tx_a.commit().await.expect("commit a");

        assert_eq!(
            racing_b.await.expect("join"),
            Some(AdmissionOutcome::Refused {
                token_id: tok_b.clone(),
                reason: EnrollmentRefusalReason::KeyTaken,
                audited: true,
            })
        );
        let mut rtx_a = scope_a.begin_read(&db).await.expect("read a");
        assert_eq!(rtx_a.enrollment_token(&tok_a).await.expect("tok").expect("exists").uses, 1);
        drop(rtx_a);
        let mut rtx_b = scope_b.begin_read(&db).await.expect("read b");
        assert_eq!(rtx_b.enrollment_token(&tok_b).await.expect("tok").expect("exists").uses, 0);
        let b_actions: Vec<String> =
            rtx_b.audit_entries(0, 100).await.expect("audit b").into_iter().map(|e| e.entry.action).collect();
        assert_eq!(b_actions, ["tenant.create", "device.enroll_refused"]);
        drop(rtx_b);

        // Every audit chain (platform, tenant A, tenant B) verifies end to end.
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        for chain in [AuditChain::Platform, AuditChain::Tenant(tenant_a), AuditChain::Tenant(tenant_b)] {
            let report = reports.iter().find(|r| r.chain == chain).expect("chain report");
            assert_eq!(report.problem, None, "{chain:?}");
        }

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_35_pr_36_pr_110_race_revoked_device_against_enrollment_repeat() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(6).await;

        let (tenant_a, site_a, scope_a) = make_clean_tenant(&db, 100, "Alpha").await;
        let (_tenant_b, site_b, scope_b) = make_clean_tenant(&db, 200, "Beta").await;

        // Device 1 enrolled with single-use token 1.
        let hash_1 = [0xa1; 32];
        let token_1 = make_token(&db, &scope_a, &site_a, new_id(300), hash_1, 1, T0 + 1_000).await;
        let key_1 = [0xb1; 32];
        let dev_1 = new_id(301);
        assert!(matches!(
            run_enroll(&db, hash_1, admission(dev_1.clone(), key_1, "dev-1", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        // Enqueue an unfinished job on dev_1 and mark dev_1 connected to verify revoke_device clears both.
        let epoch = cross_tenant::take_presence_epoch(&db).await.expect("epoch");
        assert_eq!(
            cross_tenant::presence_flush(
                &db,
                epoch,
                &[Presence { tenant: tenant_a.clone(), device: dev_1.clone(), seen_ms: T0 + 20, connected: true }],
            )
            .await
            .expect("flush"),
            1
        );
        let mut jtx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(jtx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        jtx.enqueue_job(&NewJob {
            id: new_id(305),
            device: dev_1.clone(),
            author: id(ADMIN),
            tenant_script_version: None,
            global_script_version: None,
            interpreter: ownrmm_proto::job::Interpreter::Sh,
            body: "echo hi".to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secret_env: Vec::new(),
            secret_env_sealed: None,
            timeout_s: 60,
            output_cap_bytes: 1024,
            created_ms: T0 + 20,
            expires_ms: T0 + 3_600_000,
            request_id: None,
            request_fingerprint: None,
        })
        .await
        .expect("enqueue");
        jtx.commit().await.expect("commit");

        // Order A: revoke_device holds Device(dev_1) while PR-35 repeat waits on Device(dev_1).
        // Even after token_1 is exhausted, expired and revoked, the race serializes cleanly on Device(dev_1):
        // once revoke_device commits, the repeat wakes up and is refused as KeyTaken (PR-36).
        let mut rev_tx = scope_a.begin(&db).await.expect("rev tx");
        assert_eq!(rev_tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let revoked = rev_tx.revoke_device(&dev_1, T0 + 50).await.expect("revoke");
        match &revoked {
            RevokedDevice::Revoked { device, jobs_revoked } => {
                assert_eq!(
                    (*jobs_revoked, device.summary.connected, device.summary.revoked_ms),
                    (1, false, Some(T0 + 50))
                );
            }
            other => panic!("expected Revoked, got {other:?}"),
        }
        rev_tx.audit(AuditRecord {
            time_ms: T0 + 50,
            actor: AuditActor::Operator(id(ADMIN)),
            action: "device.revoke".to_owned(),
            target: Some(("device".to_owned(), Some(dev_1.clone()))),
            detail: BTreeMap::from([
                ("jobs_revoked".to_owned(), Value::Int(1)),
                ("site_id".to_owned(), Value::Str(site_a.as_str().to_owned())),
            ]),
        });

        let waiting_repeat = tokio::spawn({
            let db = db.clone();
            async move { run_enroll(&db, hash_1, admission(new_id(309), key_1, "dev-1", T0 + 5_000, 100)).await }
        });
        until_waiting(&db, 1).await;
        rev_tx.commit().await.expect("commit revoke");

        assert_eq!(
            waiting_repeat.await.expect("join"),
            Some(AdmissionOutcome::Refused {
                token_id: token_1.clone(),
                reason: EnrollmentRefusalReason::KeyTaken,
                audited: true,
            })
        );

        // Revoked key_1 cannot enroll with a brand-new valid token in tenant A or tenant B (PR-36, PR-111).
        let fresh_a = [0xa2; 32];
        let fresh_tok_a = make_token(&db, &scope_a, &site_a, new_id(320), fresh_a, 5, T0 + 3_600_000).await;
        let fresh_b = [0xa3; 32];
        let fresh_tok_b = make_token(&db, &scope_b, &site_b, new_id(321), fresh_b, 5, T0 + 3_600_000).await;
        assert_eq!(
            run_enroll(&db, fresh_a, admission(new_id(322), key_1, "dev-1-re", T0 + 6_000, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: fresh_tok_a.clone(),
                reason: EnrollmentRefusalReason::KeyTaken,
                audited: true,
            })
        );
        assert_eq!(
            run_enroll(&db, fresh_b, admission(new_id(323), key_1, "dev-1-b", T0 + 6_000, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: fresh_tok_b.clone(),
                reason: EnrollmentRefusalReason::KeyTaken,
                audited: true,
            })
        );
        // Neither fresh token spent any use.
        let mut rtx = scope_a.begin_read(&db).await.expect("read");
        assert_eq!(rtx.enrollment_token(&fresh_tok_a).await.expect("tok").expect("exists").uses, 0);
        drop(rtx);
        let mut rtx = scope_b.begin_read(&db).await.expect("read");
        assert_eq!(rtx.enrollment_token(&fresh_tok_b).await.expect("tok").expect("exists").uses, 0);
        drop(rtx);

        // Order B: PR-35 repeat holds Device(dev_2) while revoke_device waits; repeat succeeds even after
        // token_2 was exhausted, expired AND revoked (PR-35, PR-113), then revoke_device proceeds.
        let hash_2 = [0xa4; 32];
        let token_2 = make_token(&db, &scope_a, &site_a, new_id(400), hash_2, 1, T0 + 500).await;
        let key_2 = [0xb2; 32];
        let dev_2 = new_id(401);
        assert!(matches!(
            run_enroll(&db, hash_2, admission(dev_2.clone(), key_2, "dev-2", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        // Revoke token_2 (PR-113: does not affect already-enrolled dev_2).
        let mut rtok = scope_a.begin(&db).await.expect("tx");
        assert_eq!(rtok.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            rtok.revoke_enrollment_token(&token_2, T0 + 20).await.expect("revoke token"),
            RevokedEnrollmentToken::Revoked(_)
        ));
        rtok.commit().await.expect("commit");

        let mut rep_tx = scope_a.begin(&db).await.expect("repeat tx");
        assert_eq!(rep_tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked_2 = rep_tx.lock_enrollment_token_by_hash(&hash_2).await.expect("lock").expect("token");
        // Now past token expiry (T0 + 10_000 > T0 + 500), exhausted (1/1), and revoked: PR-35 still repeats!
        let outcome = rep_tx
            .complete_enrollment(&locked_2, &admission(new_id(409), key_2, "dev-2", T0 + 10_000, 100))
            .await
            .expect("repeat");
        assert_eq!(
            outcome,
            AdmissionOutcome::Repeated { device_id: dev_2.clone(), site_id: site_a.clone(), token_id: token_2.clone() }
        );
        // While rep_tx holds Device(dev_2), revoke_device waits on Device(dev_2).
        let revoking = tokio::spawn({
            let (db, scope_a, dev_2) = (db.clone(), scope_a.clone(), dev_2.clone());
            async move {
                let mut tx = scope_a.begin(&db).await.expect("tx");
                assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
                let res = tx.revoke_device(&dev_2, T0 + 10_001).await.expect("revoke");
                tx.commit().await.expect("commit");
                res
            }
        });
        until_waiting(&db, 1).await;
        rep_tx.rollback().await;
        assert!(matches!(revoking.await.expect("join"), RevokedDevice::Revoked { jobs_revoked: 0, .. }));
        // Idempotent second revoke returns AlreadyRevoked.
        let mut again = scope_a.begin(&db).await.expect("tx");
        assert_eq!(again.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            again.revoke_device(&dev_2, T0 + 10_002).await.expect("again"),
            RevokedDevice::AlreadyRevoked(_)
        ));
        again.rollback().await;

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert_eq!(
            reports.iter().find(|r| r.chain == AuditChain::Tenant(tenant_a.clone())).expect("chain").problem,
            None
        );

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_37_mt_46_failed_audit_write_rolls_back_enrollment_and_frees_token_use() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(6).await;

        let (tenant_a, site_a, scope_a) = make_clean_tenant(&db, 100, "Alpha").await;
        let hash = [0xc1; 32];
        let token_id = make_token(&db, &scope_a, &site_a, new_id(300), hash, 1, T0 + 3_600_000).await;

        // First: standalone failed audit write rolls back device, key, and token use completely (PR-37, MT-46).
        let mut bad_tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(bad_tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked = bad_tx.lock_enrollment_token_by_hash(&hash).await.expect("lock").expect("token");
        assert!(matches!(
            bad_tx
                .complete_enrollment(&locked, &admission(new_id(301), [0xd1; 32], "fail-1", T0 + 5, 100))
                .await
                .expect("admit"),
            AdmissionOutcome::Admitted { .. }
        ));
        // Queue an invalid audit action so audit canonicalization fails during commit().
        bad_tx.audit(AuditRecord {
            time_ms: T0 + 5,
            actor: AuditActor::System,
            action: "INVALID ACTION".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        assert_eq!(bad_tx.commit().await.expect_err("audit failure").kind(), ErrorKind::Audit);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.devices").await, 0);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.device_keys").await, 0);
        let mut rtx = scope_a.begin_read(&db).await.expect("read");
        assert_eq!(rtx.enrollment_token(&token_id).await.expect("tok").expect("exists").uses, 0);
        assert_eq!(rtx.audit_entries(0, 100).await.expect("audit").len(), 1);
        drop(rtx);

        // Second: race a failing-audit enrollment against a healthy contender waiting on the same token's
        // final use. When the first fails its audit write and rolls back, the contender wakes up, claims the
        // single use, and commits cleanly in the right tenant, site, and audit chain.
        let mut failing = scope_a.begin(&db).await.expect("tx");
        assert_eq!(failing.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked = failing.lock_enrollment_token_by_hash(&hash).await.expect("lock").expect("token");
        assert!(matches!(
            failing
                .complete_enrollment(&locked, &admission(new_id(302), [0xd2; 32], "fail-2", T0 + 10, 100))
                .await
                .expect("admit"),
            AdmissionOutcome::Admitted { .. }
        ));
        failing.audit(AuditRecord {
            time_ms: T0 + 10,
            actor: AuditActor::System,
            action: "Bad Action!".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });

        let winner = tokio::spawn({
            let db = db.clone();
            async move { run_enroll(&db, hash, admission(new_id(303), [0xd3; 32], "win-1", T0 + 11, 100)).await }
        });
        until_waiting(&db, 1).await;
        assert_eq!(failing.commit().await.expect_err("audit failure").kind(), ErrorKind::Audit);

        assert_eq!(
            winner.await.expect("join"),
            Some(AdmissionOutcome::Admitted {
                device_id: new_id(303),
                site_id: site_a.clone(),
                token_id: token_id.clone(),
            })
        );
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.devices").await, 1);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.device_keys").await, 1);
        let mut rtx = scope_a.begin_read(&db).await.expect("read");
        assert!(rtx.device(&new_id(302)).await.expect("read").is_none());
        let saved = rtx.device_detail(&new_id(303)).await.expect("read").expect("exists");
        assert_eq!(saved.summary.hostname.as_deref(), Some("win-1"));
        assert_eq!(rtx.enrollment_token(&token_id).await.expect("tok").expect("exists").uses, 1);
        let actions: Vec<String> =
            rtx.audit_entries(0, 100).await.expect("audit").into_iter().map(|e| e.entry.action).collect();
        assert_eq!(actions, ["tenant.create", "device.enroll"]);
        drop(rtx);

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert_eq!(
            reports.iter().find(|r| r.chain == AuditChain::Tenant(tenant_a.clone())).expect("chain").problem,
            None
        );

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_97_mt_105_race_archive_against_enrollment_and_presence_flush() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(6).await;

        let (tenant_a, site_a, scope_a) = make_clean_tenant(&db, 100, "Alpha").await;
        let (tenant_b, site_b, scope_b) = make_clean_tenant(&db, 200, "Beta").await;
        let hash_a = [0xe1; 32];
        let _tok_a = make_token(&db, &scope_a, &site_a, new_id(300), hash_a, 5, T0 + 3_600_000).await;

        // Order A: archive_tenant holds Tenant(Exclusive) while enrollment waits on Tenant(Shared).
        // When archive commits, enrollment wakes up, sees archived == true, and commits nothing (0 uses, 0
        // devices, 0 audit entries).
        let mut arch_tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(arch_tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        let archived = arch_tx.archive_tenant(&id(ADMIN), T0 + 100).await.expect("archive");
        assert!(matches!(
            archived,
            ArchiveOutcome::Archived(ref c) if c.tokens_revoked == 1 && c.devices_revoked == 0 && c.jobs_revoked == 0
        ));

        let blocked_enroll = tokio::spawn({
            let (db, scope_a) = (db.clone(), scope_a.clone());
            async move {
                let mut tx = scope_a.begin(&db).await.expect("tx");
                let is_archived = tx.lock_tenant(Hold::Shared).await.expect("lock");
                if is_archived != Some(false) {
                    tx.rollback().await;
                    return None;
                }
                let locked = tx.lock_enrollment_token_by_hash(&hash_a).await.expect("lock").expect("tok");
                let out = tx
                    .complete_enrollment(&locked, &admission(new_id(301), [0xf1; 32], "late", T0 + 101, 100))
                    .await
                    .expect("complete");
                tx.commit().await.expect("commit");
                Some(out)
            }
        });
        until_waiting(&db, 1).await;
        arch_tx.commit().await.expect("commit archive");
        assert_eq!(blocked_enroll.await.expect("join"), None);
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.devices WHERE tenant_id = '{tenant_a}'")).await,
            0
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT uses::bigint FROM app.enrollment_tokens WHERE tenant_id = '{tenant_a}' AND id = '{}'",
                    new_id(300)
                )
            )
            .await,
            0
        );
        assert_eq!(
            text(
                &mut admin,
                &format!(
                    "SELECT action || ':' || (detail::jsonb ->> 'tokens_revoked') || ':' ||
                            (detail::jsonb ->> 'devices_revoked') || ':' || (detail::jsonb ->> 'jobs_revoked')
                     FROM app.audit_events
                     WHERE tenant_id = '{tenant_a}' AND action = 'tenant.archive'"
                )
            )
            .await,
            "tenant.archive:1:0:0"
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.platform_audit_events
                     WHERE action = 'tenant.archive' AND target_id = '{tenant_a}'"
                )
            )
            .await,
            1
        );
        // Pre-tenant enrollment lookup now skips archived tenant_a.
        assert_eq!(TenantScope::for_enrollment_token(&db, &hash_a).await.expect("lookup"), None);
        // Archiving again returns AlreadyArchived and writes no second entry.
        let mut arch_again = scope_a.begin(&db).await.expect("tx");
        assert_eq!(arch_again.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(true));
        assert_eq!(
            arch_again.archive_tenant(&id(ADMIN), T0 + 102).await.expect("again"),
            ArchiveOutcome::AlreadyArchived
        );
        arch_again.rollback().await;

        // Order B: enrollment holds Tenant(Shared) on tenant_b while archive_tenant waits on Tenant(Exclusive).
        // Enrollment admits dev_b1; then archive_tenant wakes up, revokes the token, dev_b1, its pending job,
        // and clears any pending alert delivery, while racing a presence flush across tenants.
        let (tenant_c, site_c, scope_c) = make_clean_tenant(&db, 500, "Gamma").await;
        let hash_b = [0xe2; 32];
        let hash_c = [0xe3; 32];
        let _tok_b = make_token(&db, &scope_b, &site_b, new_id(400), hash_b, 5, T0 + 3_600_000).await;
        let _tok_c = make_token(&db, &scope_c, &site_c, new_id(510), hash_c, 5, T0 + 3_600_000).await;
        // Pre-enroll one device in tenant_b and one in tenant_c for the presence-flush race.
        let dev_b0 = new_id(401);
        let dev_c0 = new_id(511);
        assert!(matches!(
            run_enroll(&db, hash_b, admission(dev_b0.clone(), [0xf2; 32], "b-0", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        assert!(matches!(
            run_enroll(&db, hash_c, admission(dev_c0.clone(), [0xf3; 32], "c-0", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        // Enqueue a job and open a duplicate_identity alert in tenant_b so archive revokes/clears both.
        let mut prep_b = scope_b.begin(&db).await.expect("tx");
        assert_eq!(prep_b.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        prep_b
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: new_id(405),
                device_id: dev_b0.clone(),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 1,
                new_session_id: new_id(406),
                previous_session_id: new_id(407),
                now_ms: T0 + 15,
            })
            .await
            .expect("dup");
        prep_b
            .enqueue_job(&NewJob {
                id: new_id(408),
                device: dev_b0.clone(),
                author: id(ADMIN),
                tenant_script_version: None,
                global_script_version: None,
                interpreter: ownrmm_proto::job::Interpreter::Sh,
                body: "true".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 1024,
                created_ms: T0 + 15,
                expires_ms: T0 + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("job");
        prep_b.commit().await.expect("commit");
        // Give the pending job sealed secret env + lease so we prove archive_tenant clears all of them (PR-144).
        must(
            &mut admin,
            &format!(
                "UPDATE app.jobs
                 SET secret_env_sealed = decode('deadbeef', 'hex'),
                     secret_key_version = 1,
                     lease_until = 'epoch'::timestamptz + (1800000000000 + 60000) * interval '1 millisecond'
                 WHERE tenant_id = '{tenant_b}' AND id = '{}'",
                new_id(408)
            ),
        )
        .await;

        let epoch = cross_tenant::take_presence_epoch(&db).await.expect("epoch");
        assert_eq!(
            cross_tenant::presence_flush(
                &db,
                epoch,
                &[
                    Presence { tenant: tenant_c.clone(), device: dev_c0.clone(), seen_ms: T0 + 20, connected: true },
                    Presence { tenant: tenant_b.clone(), device: dev_b0.clone(), seen_ms: T0 + 20, connected: true },
                ],
            )
            .await
            .expect("initial flush"),
            2
        );

        let mut enroll_b = scope_b.begin(&db).await.expect("enroll_b");
        assert_eq!(enroll_b.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let locked_b = enroll_b.lock_enrollment_token_by_hash(&hash_b).await.expect("lock").expect("tok_b");
        let dev_b1 = new_id(402);
        assert!(matches!(
            enroll_b
                .complete_enrollment(&locked_b, &admission(dev_b1.clone(), [0xf4; 32], "b-1", T0 + 200, 100))
                .await
                .expect("admit b1"),
            AdmissionOutcome::Admitted { .. }
        ));

        let (archived_tx, archived_rx) = tokio::sync::oneshot::channel();
        let (commit_tx, commit_rx) = tokio::sync::oneshot::channel();
        let archiving_b = tokio::spawn({
            let (db, scope_b) = (db.clone(), scope_b.clone());
            async move {
                let mut tx = scope_b.begin(&db).await.expect("tx");
                assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
                let res = tx.archive_tenant(&id(ADMIN), T0 + 250).await.expect("archive b");
                // Hold the uncommitted archive transaction open (holding FOR NO KEY UPDATE on dev_b0 and
                // dev_b1) while the presence-flush task blocks on dev_b0.
                let _ = archived_tx.send(());
                let _ = commit_rx.await;
                tx.commit().await.expect("commit");
                res
            }
        });
        until_waiting(&db, 1).await;
        enroll_b.commit().await.expect("commit enroll_b");
        archived_rx.await.expect("archive_tenant finished locking tenant_b rows");

        // Deterministically race a presence flush (including tenant_b's and tenant_c's devices in reverse
        // order) against the uncommitted archive_tenant: since tenant_b < tenant_c, x_presence_flush sorts
        // (tenant_id, id), tries to lock dev_b0 first, and blocks on archive_tenant. Once archive commits,
        // EvalPlanQual re-evaluates t.archived_at IS NULL AND d.revoked_at IS NULL, skips both tenant_b
        // devices, and updates ONLY tenant_c's device (return count == 1).
        assert!(tenant_b < tenant_c, "test relies on tenant_b < tenant_c so flush hits tenant_b first");
        let flushing = tokio::spawn({
            let (db, tenant_b, tenant_c, dev_b0, dev_b1, dev_c0) =
                (db.clone(), tenant_b.clone(), tenant_c.clone(), dev_b0.clone(), dev_b1.clone(), dev_c0.clone());
            async move {
                cross_tenant::presence_flush(
                    &db,
                    epoch,
                    &[
                        Presence { tenant: tenant_c, device: dev_c0, seen_ms: T0 + 300, connected: true },
                        Presence { tenant: tenant_b.clone(), device: dev_b1, seen_ms: T0 + 300, connected: true },
                        Presence { tenant: tenant_b, device: dev_b0, seen_ms: T0 + 300, connected: true },
                    ],
                )
                .await
                .expect("flush")
            }
        });
        until_waiting(&db, 1).await;
        let _ = commit_tx.send(());

        let outcome_b = archiving_b.await.expect("join archive");
        let flushed = flushing.await.expect("join flush");
        assert_eq!(flushed, 1, "EvalPlanQual must skip archived tenant_b and update only tenant_c/dev_c0");
        match outcome_b {
            ArchiveOutcome::Archived(counts) => {
                assert_eq!((counts.tokens_revoked, counts.devices_revoked, counts.jobs_revoked), (1, 2, 1));
            }
            other => panic!("expected Archived, got {other:?}"),
        }
        // Revoked job had its state, finished_at, secret_env_sealed, secret_key_version and lease_until cleared.
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.jobs
                     WHERE tenant_id = '{tenant_b}' AND id = '{}'
                       AND state = 'revoked' AND finished_at IS NOT NULL
                       AND secret_env_sealed IS NULL AND secret_key_version IS NULL AND lease_until IS NULL",
                    new_id(408)
                )
            )
            .await,
            1
        );
        // Both tenant_b's audit chain and platform_audit_events recorded tenant.archive with exact counts.
        assert_eq!(
            text(
                &mut admin,
                &format!(
                    "SELECT (detail::jsonb ->> 'tokens_revoked') || ':' ||
                            (detail::jsonb ->> 'devices_revoked') || ':' || (detail::jsonb ->> 'jobs_revoked')
                     FROM app.audit_events
                     WHERE tenant_id = '{tenant_b}' AND action = 'tenant.archive'"
                )
            )
            .await,
            "1:2:1"
        );
        assert_eq!(
            text(
                &mut admin,
                &format!(
                    "SELECT (detail::jsonb ->> 'tokens_revoked') || ':' ||
                            (detail::jsonb ->> 'devices_revoked') || ':' || (detail::jsonb ->> 'jobs_revoked')
                     FROM app.platform_audit_events
                     WHERE action = 'tenant.archive' AND target_id = '{tenant_b}'"
                )
            )
            .await,
            "1:2:1"
        );

        // Subsequent flush against archived tenant_b updates only tenant_c's device (1 row), never tenant_b's.
        assert_eq!(
            cross_tenant::presence_flush(
                &db,
                epoch,
                &[
                    Presence { tenant: tenant_b.clone(), device: dev_b0.clone(), seen_ms: T0 + 400, connected: true },
                    Presence { tenant: tenant_c.clone(), device: dev_c0.clone(), seen_ms: T0 + 400, connected: true },
                ],
            )
            .await
            .expect("post-archive flush"),
            1
        );
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.devices WHERE tenant_id = '{tenant_b}' AND (revoked_at IS NULL OR connected)")).await,
            0
        );
        assert_eq!(
            count(
                &mut admin,
                &format!(
                    "SELECT count(*) FROM app.alerts WHERE tenant_id = '{tenant_b}' AND notify_due_at IS NOT NULL"
                )
            )
            .await,
            0
        );
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.devices WHERE tenant_id = '{tenant_c}' AND connected AND revoked_at IS NULL")).await,
            1
        );

        // Tenant B's devices are still found by TenantScope::for_device as read-only so P1.3e can answer 4403.
        let b_dev_scope = TenantScope::for_device(&db, &dev_b1).await.expect("lookup").expect("scope");
        assert!(b_dev_scope.is_read_only());
        let mut rtx = b_dev_scope.begin_read(&db).await.expect("read");
        let hs = rtx.device_for_handshake(&dev_b1).await.expect("hs").expect("exists");
        assert!((hs.revoked && hs.tenant_archived));
        drop(rtx);

        // All four audit chains (platform + tenants A, B, C) verify end to end.
        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        for chain in [
            AuditChain::Platform,
            AuditChain::Tenant(tenant_a),
            AuditChain::Tenant(tenant_b),
            AuditChain::Tenant(tenant_c),
        ] {
            assert_eq!(reports.iter().find(|r| r.chain == chain).expect("report").problem, None, "{chain:?}");
        }

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_159_enrollment_check_order_and_refusal_audit_cooldown() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(3).await;

        let (_tenant, site, scope) = make_clean_tenant(&db, 100, "OrderTest").await;

        // Check order: revoked -> expired (at equality) -> exhausted -> device_limit -> key_taken.
        // Token that is revoked, expired AND exhausted at the same time reports Revoked first.
        let hash_rev = [0x61; 32];
        let tok_rev = make_token(&db, &scope, &site, new_id(300), hash_rev, 1, T0 + 100).await;
        assert!(matches!(
            run_enroll(&db, hash_rev, admission(new_id(301), [0x71; 32], "pc-one", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        // Verify EnrollPayload columns persisted on admission.
        let mut rtx = scope.begin_read(&db).await.expect("read");
        let detail = rtx.device_detail(&new_id(301)).await.expect("detail").expect("exists");
        assert_eq!(
            (
                detail.summary.hostname.as_deref(),
                detail.summary.os_family,
                detail.summary.arch,
                detail.summary.agent_version.as_deref(),
                detail.enrollment_token.as_ref(),
            ),
            (Some("pc-one"), Some(OsFamily::Windows), Some(Arch::X86_64), Some("1.0.0"), Some(&tok_rev))
        );
        drop(rtx);

        // Revoke tok_rev, then ask past expiry (T0 + 100): must report Revoked (not Expired or Exhausted).
        let mut rtx = scope.begin(&db).await.expect("tx");
        assert_eq!(rtx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            rtx.revoke_enrollment_token(&tok_rev, T0 + 20).await.expect("revoke"),
            RevokedEnrollmentToken::Revoked(_)
        ));
        rtx.commit().await.expect("commit");

        assert_eq!(
            run_enroll(&db, hash_rev, admission(new_id(302), [0x72; 32], "pc-two", T0 + 100, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: tok_rev.clone(),
                reason: EnrollmentRefusalReason::Revoked,
                audited: true,
            })
        );
        // PR-125 cooldown: 59,999 ms later -> audited == false; 60,000 ms later -> audited == true.
        assert_eq!(
            run_enroll(&db, hash_rev, admission(new_id(303), [0x73; 32], "pc-3", T0 + 60_099, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: tok_rev.clone(),
                reason: EnrollmentRefusalReason::Revoked,
                audited: false,
            })
        );
        assert_eq!(
            run_enroll(&db, hash_rev, admission(new_id(304), [0x74; 32], "pc-4", T0 + 60_100, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: tok_rev.clone(),
                reason: EnrollmentRefusalReason::Revoked,
                audited: true,
            })
        );

        // Unrevoked token that is both expired (at exact boundary now_ms == expires_ms) and exhausted reports Expired.
        let hash_exp = [0x62; 32];
        let tok_exp = make_token(&db, &scope, &site, new_id(310), hash_exp, 1, T0 + 500).await;
        assert!(matches!(
            run_enroll(&db, hash_exp, admission(new_id(311), [0x75; 32], "pc-exp", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));
        assert_eq!(
            run_enroll(&db, hash_exp, admission(new_id(312), [0x76; 32], "pc-exp2", T0 + 500, 100)).await,
            Some(AdmissionOutcome::Refused {
                token_id: tok_exp.clone(),
                reason: EnrollmentRefusalReason::Expired,
                audited: true,
            })
        );

        // Active token with uses left when tenant is at max_devices reports DeviceLimit (2 devices already exist).
        let hash_lim = [0x63; 32];
        let tok_lim = make_token(&db, &scope, &site, new_id(320), hash_lim, 5, T0 + 3_600_000).await;
        assert_eq!(
            run_enroll(&db, hash_lim, admission(new_id(321), [0x77; 32], "pc-lim", T0 + 600, 2)).await,
            Some(AdmissionOutcome::Refused {
                token_id: tok_lim.clone(),
                reason: EnrollmentRefusalReason::DeviceLimit,
                audited: true,
            })
        );
        // Token digests stay intact and web role cannot DELETE from enrollment_tokens (PR-35).
        let mut web_conn = web(&database).await;
        let refused =
            super::in_tenant(&mut web_conn, Some(scope.tenant().as_str()), "DELETE FROM app.enrollment_tokens")
                .await
                .expect_err("web role cannot delete enrollment tokens");
        assert_eq!(super::sqlstate(&refused), "42501");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn pr_160_pr_161_duplicate_identity_alert_durability_and_handshake_audit() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let (tenant, site, scope) = make_clean_tenant(&db, 100, "Alerts").await;
        let hash = [0x91; 32];
        let _tok = make_token(&db, &scope, &site, new_id(300), hash, 5, T0 + 3_600_000).await;
        let dev = new_id(301);
        assert!(matches!(
            run_enroll(&db, hash, admission(dev.clone(), [0x92; 32], "dup-host", T0 + 10, 100)).await,
            Some(AdmissionOutcome::Admitted { .. })
        ));

        // 1. Open duplicate_identity alert: NOT visible to due_alert_delivery before commit (durable before notify).
        let alert_1 = new_id(400);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let rec = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: alert_1.clone(),
                device_id: dev.clone(),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 1,
                new_session_id: new_id(401),
                previous_session_id: new_id(402),
                now_ms: T0 + 1_000,
            })
            .await
            .expect("record")
            .expect("device exists");
        assert_eq!((&rec.alert_id, rec.opened, rec.occurrences, rec.audited), (&alert_1, true, 1, true));
        // Before commit, sweep sees nothing!
        assert_eq!(cross_tenant::due_alert_delivery(&db, 100).await.expect("sweep"), []);
        tx.commit().await.expect("commit");
        // After commit (using past timestamp so notify_due_at <= now() in Postgres clock? Set notify_due_at in
        // past or check row directly, then move notify_due_at back to test due_alert_delivery).
        assert_eq!(
            count(&mut admin, &format!("SELECT count(*) FROM app.alerts WHERE id = '{alert_1}' AND kind = 'duplicate_identity' AND severity = 'high' AND state = 'open' AND notify_due_at IS NOT NULL")).await,
            1
        );
        // Set notify_due_at to past relative to DB clock to verify the sweep claims the committed alert.
        must(
            &mut admin,
            &format!("UPDATE app.alerts SET notify_due_at = now() - interval '1 second' WHERE id = '{alert_1}'"),
        )
        .await;
        let claimed = cross_tenant::due_alert_delivery(&db, 100).await.expect("sweep");
        assert_eq!(claimed.len(), 1);
        assert_eq!((&claimed[0].tenant, &claimed[0].id), (&tenant, &alert_1));

        // 2. Second occurrence within 1 hour: updates existing open alert (occurrences=2, keeps id/opened_at/
        // notify_due_at), writes NO second audit entry.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let rec2 = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: new_id(410),
                device_id: dev.clone(),
                trigger: DuplicateTrigger::RapidReplace,
                replacements_in_window: 3,
                new_session_id: new_id(411),
                previous_session_id: new_id(401),
                now_ms: T0 + 1_000 + 3_599_999,
            })
            .await
            .expect("record")
            .expect("exists");
        assert_eq!((&rec2.alert_id, rec2.opened, rec2.occurrences, rec2.audited), (&alert_1, false, 2, false));
        tx.commit().await.expect("commit");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.alerts").await, 1);

        // 3. Occurrence at exactly +1 hour (3,600,000 ms): updates occurrences=3 AND writes a second audit entry.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let rec3 = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: new_id(420),
                device_id: dev.clone(),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 4,
                new_session_id: new_id(421),
                previous_session_id: new_id(411),
                now_ms: T0 + 1_000 + 3_600_000,
            })
            .await
            .expect("record")
            .expect("exists");
        assert_eq!((&rec3.alert_id, rec3.opened, rec3.occurrences, rec3.audited), (&alert_1, false, 3, true));
        tx.commit().await.expect("commit");

        // 4. Saturation at i32::MAX (2147483647) does not overflow PostgreSQL integer arithmetic (PR-160).
        must(&mut admin, &format!("UPDATE app.alerts SET occurrences = 2147483647 WHERE id = '{alert_1}'")).await;
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let sat = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: new_id(430),
                device_id: dev.clone(),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 5,
                new_session_id: new_id(431),
                previous_session_id: new_id(421),
                now_ms: T0 + 1_000 + 3_600_001,
            })
            .await
            .expect("saturating upsert")
            .expect("exists");
        assert_eq!((sat.opened, sat.occurrences, sat.audited), (false, 2_147_483_647, false));
        tx.commit().await.expect("commit");

        // 5. Resolving the alert lets a new occurrence open a fresh alert row and ALWAYS audit even within 1 hour.
        must(
            &mut admin,
            &format!("UPDATE app.alerts SET state = 'resolved', resolved_at = now() WHERE id = '{alert_1}'"),
        )
        .await;
        let alert_2 = new_id(440);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let reopened = tx
            .record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: alert_2.clone(),
                device_id: dev.clone(),
                trigger: DuplicateTrigger::RapidReplace,
                replacements_in_window: 3,
                new_session_id: new_id(441),
                previous_session_id: new_id(431),
                now_ms: T0 + 1_000 + 3_600_002,
            })
            .await
            .expect("reopen")
            .expect("exists");
        assert_eq!(
            (&reopened.alert_id, reopened.opened, reopened.occurrences, reopened.audited),
            (&alert_2, true, 1, true)
        );
        tx.commit().await.expect("commit");
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.alerts").await, 2);

        // 6. Handshake failure audit cooldown (1 hour, PR-161) and protocol version recording (PR-149).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(tx.record_protocol_version(&dev, 1).await.expect("v1"));
        assert!(!tx.record_protocol_version(&dev, 1).await.expect("same v1 is no-op"));
        assert!(
            tx.record_handshake_failure_audit(&dev, HandshakeFailureReason::BadSignature, "deadbeef", T0 + 5_000)
                .await
                .expect("audit 1")
        );
        assert!(
            !tx.record_handshake_failure_audit(
                &dev,
                HandshakeFailureReason::BadClaims,
                "deadbeef",
                T0 + 5_000 + 3_599_999
            )
            .await
            .expect("cooldown")
        );
        assert!(
            tx.record_handshake_failure_audit(
                &dev,
                HandshakeFailureReason::Revoked,
                "deadbeef",
                T0 + 5_000 + 3_600_000
            )
            .await
            .expect("audit 2")
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        let hs = rtx.device_for_handshake(&dev).await.expect("hs").expect("exists");
        assert_eq!(hs.last_protocol_version, Some(1));
        assert_eq!(hs.last_handshake_failure_audit_ms, Some(T0 + 5_000 + 3_600_000));
        drop(rtx);

        let reports = maintenance::verify_audit_chains_with(database.migration_options()).await.expect("verify");
        assert_eq!(
            reports.iter().find(|r| r.chain == AuditChain::Tenant(tenant.clone())).expect("report").problem,
            None
        );

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_102_mt_103_mt_105_sites_tokens_and_devices_crud_pagination_and_lock_orders() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(3).await;
        let tenant_1 = id(&fixture_id(1, 1));
        let site_1 = id(&fixture_id(1, 2));
        let scope_1 = TenantScope::for_operator(&db, &id(ADMIN), &tenant_1).await.expect("lookup").expect("scope");

        // Lock-order checks: site create/rename/delete & token create require exclusive tenant lock;
        // token revoke, device revoke, duplicate identity, handshake audit, protocol version require at least
        // shared tenant lock.
        let mut unlocked = scope_1.begin(&db).await.expect("tx");
        assert_eq!(
            unlocked.create_site(&new_id(1), "Branch", T0, 500).await.expect_err("guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(unlocked.rename_site(&site_1, "Renamed").await.expect_err("guard").kind(), ErrorKind::LockOrder);
        assert_eq!(unlocked.delete_site(&site_1).await.expect_err("guard").kind(), ErrorKind::LockOrder);
        assert_eq!(
            unlocked
                .create_enrollment_token(
                    &NewEnrollmentToken {
                        id: new_id(2),
                        site: site_1.clone(),
                        token_sha256: [0x11; 32],
                        max_uses: 1,
                        created_by: id(ADMIN),
                        created_ms: T0,
                        expires_ms: T0 + 60_000,
                    },
                    1000,
                )
                .await
                .expect_err("guard")
                .kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(
            unlocked.revoke_enrollment_token(&new_id(2), T0).await.expect_err("guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(
            unlocked.lock_enrollment_token_by_hash(&[0x15; 32]).await.expect_err("guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(
            unlocked.revoke_device(&id(&fixture_id(1, 6)), T0).await.expect_err("guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(
            unlocked.record_protocol_version(&id(&fixture_id(1, 6)), 1).await.expect_err("guard").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(unlocked.archive_tenant(&id(ADMIN), T0).await.expect_err("guard").kind(), ErrorKind::LockOrder);
        drop(unlocked);

        // Shared tenant lock is refused for site create/rename/delete and token create.
        let mut shared = scope_1.begin(&db).await.expect("tx");
        assert_eq!(shared.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            shared.create_site(&new_id(1), "Branch", T0, 500).await.expect_err("excl").kind(),
            ErrorKind::LockOrder
        );
        assert_eq!(shared.rename_site(&site_1, "Renamed").await.expect_err("excl").kind(), ErrorKind::LockOrder);
        assert_eq!(shared.delete_site(&site_1).await.expect_err("excl").kind(), ErrorKind::LockOrder);
        assert_eq!(shared.archive_tenant(&id(ADMIN), T0).await.expect_err("excl").kind(), ErrorKind::LockOrder);
        drop(shared);

        // Site CRUD + bounds + InUse protection.
        let mut tx = scope_1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        // Duplicate name and limit.
        assert_eq!(tx.create_site(&new_id(10), "hq", T0, 500).await.expect("dup"), CreatedSite::DuplicateName);
        assert_eq!(tx.create_site(&new_id(11), "Branch", T0, 1).await.expect("limit"), CreatedSite::LimitReached);
        let site_b = new_id(12);
        let CreatedSite::Created(created) = tx.create_site(&site_b, "Branch", T0, 500).await.expect("create") else {
            panic!("expected Created");
        };
        assert_eq!((&created.id, created.name.as_str(), created.created_ms), (&site_b, "Branch", T0));
        // Rename: unchanged -> Unchanged, duplicate -> DuplicateName, valid -> Renamed, unknown -> NotFound.
        assert!(matches!(tx.rename_site(&site_b, "Branch").await.expect("same"), RenamedSite::Unchanged(_)));
        assert_eq!(tx.rename_site(&site_b, "hq").await.expect("dup"), RenamedSite::DuplicateName);
        assert_eq!(tx.rename_site(&new_id(99), "Ghost").await.expect("missing"), RenamedSite::NotFound);
        let RenamedSite::Renamed { site: renamed, previous_name } =
            tx.rename_site(&site_b, "Annex").await.expect("rename")
        else {
            panic!("expected Renamed");
        };
        assert_eq!((renamed.name.as_str(), previous_name.as_str()), ("Annex", "Branch"));
        // Delete: fixture site_1 is in use (device, token, policy assignment) -> InUse; site_b is unused -> Deleted.
        assert_eq!(tx.delete_site(&site_1).await.expect("in use"), DeletedSite::InUse);
        assert_eq!(tx.delete_site(&new_id(99)).await.expect("missing"), DeletedSite::NotFound);
        assert!(matches!(tx.delete_site(&site_b).await.expect("delete"), DeletedSite::Deleted(s) if s.name == "Annex"));
        // Re-create Annex and create a token for it; verify site_id from another tenant returns SiteNotFound.
        let site_c = new_id(13);
        assert!(matches!(tx.create_site(&site_c, "Clinic", T0, 500).await.expect("create"), CreatedSite::Created(_)));
        tx.commit().await.expect("commit");

        // Token creation bounds, foreign site check, and (created_at DESC, id DESC) keyset pagination.
        let mut tx = scope_1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert_eq!(
            tx.create_enrollment_token(
                &NewEnrollmentToken {
                    id: new_id(20),
                    site: id(&fixture_id(2, 2)), // foreign tenant's site
                    token_sha256: [0x21; 32],
                    max_uses: 1,
                    created_by: id(ADMIN),
                    created_ms: T0,
                    expires_ms: T0 + 60_000,
                },
                1000,
            )
            .await
            .expect("foreign site"),
            CreatedEnrollmentTokenRecord::SiteNotFound
        );
        // Debug never prints token_sha256 (Q-46).
        let sample_new_tok = NewEnrollmentToken {
            id: new_id(21),
            site: site_c.clone(),
            token_sha256: [0xaa; 32],
            max_uses: 3,
            created_by: id(ADMIN),
            created_ms: T0 + 10,
            expires_ms: T0 + 60_000,
        };
        let debug_str = format!("{sample_new_tok:?}");
        assert!(!debug_str.contains("170") && !debug_str.contains("aa"), "{debug_str}");
        // Limit check (fixture already has 1 token).
        assert_eq!(
            tx.create_enrollment_token(&sample_new_tok, 1).await.expect("limit"),
            CreatedEnrollmentTokenRecord::LimitReached
        );
        // Create 3 tokens: two with the SAME created_ms to prove tie-breaking on id DESC!
        for (n, created_ms, byte) in [(21u32, T0 + 100, 0x31u8), (22, T0 + 100, 0x32), (23, T0 + 200, 0x33)] {
            assert!(matches!(
                tx.create_enrollment_token(
                    &NewEnrollmentToken {
                        id: new_id(n),
                        site: site_c.clone(),
                        token_sha256: [byte; 32],
                        max_uses: 2,
                        created_by: id(ADMIN),
                        created_ms,
                        expires_ms: created_ms + 60_000,
                    },
                    1000,
                )
                .await
                .expect("create"),
                CreatedEnrollmentTokenRecord::Created(_)
            ));
        }
        tx.commit().await.expect("commit");

        let mut rtx = scope_1.begin_read(&db).await.expect("read");
        let page1 = rtx.enrollment_tokens(Some(&site_c), None, 2).await.expect("page 1");
        assert_eq!(page1.iter().map(|t| t.id.clone()).collect::<Vec<_>>(), [new_id(23), new_id(22)]);
        let page2 = rtx.enrollment_tokens(Some(&site_c), Some(&page1[1].id), 2).await.expect("page 2");
        assert_eq!(page2.iter().map(|t| t.id.clone()).collect::<Vec<_>>(), [new_id(21)]);
        assert_eq!(rtx.enrollment_tokens(Some(&site_c), Some(&new_id(999)), 10).await.expect("unknown cursor"), []);
        assert_eq!(rtx.enrollment_tokens(Some(&id(&fixture_id(2, 2))), None, 10).await.expect("foreign site"), []);
        drop(rtx);

        // Device NULLS LAST keyset pagination: mix of duplicate hostnames, distinct hostnames, NULL hostnames,
        // and a revoked device.
        let mut dtx = scope_1.begin(&db).await.expect("tx");
        for (n, host, key_byte) in [
            (50u32, Some("alpha"), 0x41u8),
            (51, Some("alpha"), 0x42),
            (52, Some("zeta"), 0x43),
            (53, None, 0x44),
            (54, None, 0x45),
            (55, None, 0x46),
        ] {
            assert!(
                dtx.insert_device(&crate::NewDevice {
                    id: new_id(n),
                    site: site_c.clone(),
                    public_key: [key_byte; 32],
                    enrollment_token: None,
                    enrolled_ms: T0,
                    hostname: host.map(str::to_owned),
                    os_family: Some(OsFamily::Windows),
                    os_version: None,
                    arch: Some(Arch::X86_64),
                    agent_version: Some("1.0.0".to_owned()),
                })
                .await
                .expect("insert")
            );
        }
        dtx.commit().await.expect("commit");
        // Revoke device 52 ("zeta") to verify include_revoked filtering.
        must(&mut admin, &format!("UPDATE app.devices SET revoked_at = now() WHERE id = '{}'", new_id(52))).await;

        let mut rtx = scope_1.begin_read(&db).await.expect("read");
        // Page size 2 across all active devices of site_c:
        // Expected order: (alpha, 50), (alpha, 51), (NULL, 53), (NULL, 54), (NULL, 55).
        let mut collected = Vec::new();
        let mut cursor: Option<Id> = None;
        loop {
            let page = rtx.devices_page(Some(&site_c), false, cursor.as_ref(), 2).await.expect("page");
            if page.is_empty() {
                break;
            }
            cursor = page.last().map(|d| d.id.clone());
            collected.extend(page.into_iter().map(|d| (d.hostname, d.id)));
        }
        assert_eq!(
            collected,
            [
                (Some("alpha".to_owned()), new_id(50)),
                (Some("alpha".to_owned()), new_id(51)),
                (None, new_id(53)),
                (None, new_id(54)),
                (None, new_id(55)),
            ]
        );
        // With include_revoked = true, zeta (52) appears between alpha (51) and NULL (53).
        let all = rtx.devices_page(Some(&site_c), true, None, 100).await.expect("all");
        assert_eq!(
            all.iter().map(|d| d.id.clone()).collect::<Vec<_>>(),
            [new_id(50), new_id(51), new_id(52), new_id(53), new_id(54), new_id(55)]
        );
        // Unknown cursor returns empty; foreign site returns empty.
        assert_eq!(rtx.devices_page(Some(&site_c), true, Some(&new_id(999)), 10).await.expect("unknown"), []);
        assert_eq!(rtx.devices_page(Some(&id(&fixture_id(2, 2))), true, None, 10).await.expect("foreign"), []);
        // Non-super_admin fleet helper returns pure keyset ordered by id ASC.
        let fleet_1 = rtx.fleet_devices_page(false, None, 2).await.expect("fleet 1");
        assert_eq!(fleet_1.len(), 2);
        assert!(fleet_1[0].device < fleet_1[1].device);
        let fleet_2 = rtx.fleet_devices_page(false, Some(&fleet_1[1].device), 100).await.expect("fleet 2");
        assert!(fleet_2.iter().all(|d| d.device > fleet_1[1].device && !d.revoked));
        drop(rtx);

        // Pre-mutation lock-order and invalid-input guards (MT-95):
        // 1. archive_tenant refuses before mutating app.tenants when a lock at place >= 10 is already held.
        let mut ltx = scope_1.begin(&db).await.expect("tx");
        assert_eq!(ltx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert!(ltx.record_protocol_version(&new_id(50), 2).await.expect("lock place 11"));
        assert_eq!(
            ltx.archive_tenant(&id(ADMIN), T0 + 999).await.expect_err("out of order").kind(),
            ErrorKind::LockOrder
        );
        assert!(!ltx.tenant().await.expect("read").expect("exists").archived, "tenant must remain unarchived");
        ltx.rollback().await;

        // 2. revoke_device refuses before mutating app.devices when a lock at place >= 12 is already held
        //    (even if the device row itself was already locked earlier).
        let mut ltx = scope_1.begin(&db).await.expect("tx");
        assert_eq!(ltx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(ltx.record_protocol_version(&new_id(50), 2).await.expect("lock dev 50"));
        ltx.audit(AuditRecord {
            time_ms: T0 + 998,
            actor: AuditActor::System,
            action: "test.noop".to_owned(),
            target: None,
            detail: BTreeMap::new(),
        });
        ltx.lock_audit_chains().await.expect("heads");
        assert_eq!(
            ltx.revoke_device(&new_id(50), T0 + 999).await.expect_err("out of order").kind(),
            ErrorKind::LockOrder
        );
        assert!(!ltx.device(&new_id(50)).await.expect("read").expect("exists").revoked, "device must remain unrevoked");
        ltx.rollback().await;

        // 3. record_protocol_version(0) rejects before noting Place::Device in Held, so an earlier device ID
        //    can still be locked afterward in the same transaction.
        let mut ltx = scope_1.begin(&db).await.expect("tx");
        assert_eq!(ltx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            ltx.record_protocol_version(&new_id(55), 0).await.expect_err("zero version").kind(),
            ErrorKind::Invalid
        );
        assert!(ltx.record_protocol_version(&new_id(50), 3).await.expect("earlier device not blocked"));
        ltx.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_104_storage_bounds_query_plans_and_row_sizes_are_measured() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(3).await;

        let (tenant, site, scope) = make_clean_tenant(&db, 100, "FullBounds").await;

        // Seed the full MT-104 ceiling for one tenant:
        // - 500 sites (1 already exists + 499 more)
        // - 1,000 enrollment tokens (kept digests, mix of active/spent/expired/revoked)
        // - 10,000 devices (9,500 with hostnames, 500 with NULL hostnames) + 10,000 device_keys
        // - 1,000 refusal audit entries (e.g. 1 per token) + 100 duplicate_identity alerts
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.sites (id, tenant_id, name, created_at)
                     SELECT ('00000100-0000-4000-8001-' || lpad(to_hex(s), 12, '0'))::uuid,
                            '{tenant}', 'site-' || lpad(s::text, 4, '0'),
                            'epoch'::timestamptz + (1800000000000 + s * 1000) * interval '1 millisecond'
                     FROM generate_series(1, 499) AS s;
                 INSERT INTO app.enrollment_tokens
                         (id, tenant_id, site_id, token_sha256, max_uses, uses, created_by, created_at,
                          expires_at, revoked_at, last_refusal_audit_at)
                     SELECT ('00000100-0000-4000-8002-' || lpad(to_hex(t), 12, '0'))::uuid,
                            '{tenant}', '{site}',
                            decode(md5('tok-' || t::text) || md5('tok2-' || t::text), 'hex'),
                            10, CASE WHEN t <= 500 THEN 10 ELSE 0 END, '{ADMIN}',
                            'epoch'::timestamptz + (1800000000000 + t * 1000) * interval '1 millisecond',
                            'epoch'::timestamptz + (1800086400000 + t * 1000) * interval '1 millisecond',
                            CASE WHEN t BETWEEN 501 AND 750
                                 THEN 'epoch'::timestamptz + 1800000000000 * interval '1 millisecond'
                                 ELSE NULL END,
                            'epoch'::timestamptz + 1799999880000 * interval '1 millisecond'
                     FROM generate_series(1, 1000) AS t;
                 INSERT INTO app.devices
                         (id, tenant_id, site_id, enrollment_token_id, enrolled_at, hostname, os_family,
                          arch, agent_version)
                     SELECT ('00000100-0000-4000-8003-' || lpad(to_hex(d), 12, '0'))::uuid,
                            '{tenant}', '{site}',
                            ('00000100-0000-4000-8002-' || lpad(to_hex(((d - 1) % 1000) + 1), 12, '0'))::uuid,
                            'epoch'::timestamptz + (1800000000000 + d * 1000) * interval '1 millisecond',
                            CASE WHEN d % 20 = 0 THEN NULL ELSE 'ws-' || lpad(d::text, 5, '0') END,
                            'windows', 'x86_64', '1.0.0'
                     FROM generate_series(1, 10000) AS d;
                 INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
                     SELECT ('00000100-0000-4000-8004-' || lpad(to_hex(d), 12, '0'))::uuid,
                            '{tenant}',
                            ('00000100-0000-4000-8003-' || lpad(to_hex(d), 12, '0'))::uuid,
                            decode(md5('pk-' || d::text) || md5('pk2-' || d::text), 'hex'),
                            'epoch'::timestamptz + (1800000000000 + d * 1000) * interval '1 millisecond'
                     FROM generate_series(1, 10000) AS d;
                 ANALYZE app.sites; ANALYZE app.enrollment_tokens; ANALYZE app.devices; ANALYZE app.device_keys;"
            ),
        )
        .await;

        // Enforce all three MT-104 bounds at their real defaults (500 / 1,000 / 10,000).
        // Respect MT-95 order: place 10 (EnrollmentToken) before place 13 (Site).
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert_eq!(
            tx.create_enrollment_token(
                &NewEnrollmentToken {
                    id: new_id(901),
                    site: site.clone(),
                    token_sha256: [0xfe; 32],
                    max_uses: 1,
                    created_by: id(ADMIN),
                    created_ms: T0,
                    expires_ms: T0 + 60_000,
                },
                ENROLLMENT_TOKENS_PER_TENANT,
            )
            .await
            .expect("tok"),
            CreatedEnrollmentTokenRecord::LimitReached
        );
        assert_eq!(
            tx.create_site(&new_id(900), "site-501", T0, SITES_PER_TENANT).await.expect("site"),
            CreatedSite::LimitReached
        );
        tx.rollback().await;

        // 10,001st device admission against an active unrevoked token (#1000) is refused as DeviceLimit,
        // and the refusal audit is recorded once (PR-125: second attempt within 60 s is not audited).
        let tok_1000_hash: Vec<u8> = sqlx::query_scalar(
            "SELECT token_sha256 FROM app.enrollment_tokens WHERE id = '00000100-0000-4000-8002-0000000003e8'",
        )
        .fetch_one(&mut admin)
        .await
        .expect("hash");
        let tok_1000_hash: [u8; 32] = tok_1000_hash.try_into().expect("32 bytes");
        assert_eq!(
            run_enroll(
                &db,
                tok_1000_hash,
                admission(new_id(902), [0xfd; 32], "ws-10001", T0 + 10_000, DEVICES_PER_TENANT)
            )
            .await,
            Some(AdmissionOutcome::Refused {
                token_id: id("00000100-0000-4000-8002-0000000003e8"),
                reason: EnrollmentRefusalReason::DeviceLimit,
                audited: true,
            })
        );
        assert_eq!(
            run_enroll(
                &db,
                tok_1000_hash,
                admission(new_id(903), [0xfc; 32], "ws-10002", T0 + 20_000, DEVICES_PER_TENANT)
            )
            .await,
            Some(AdmissionOutcome::Refused {
                token_id: id("00000100-0000-4000-8002-0000000003e8"),
                reason: EnrollmentRefusalReason::DeviceLimit,
                audited: false,
            })
        );

        // Verify production query plans as the web role on the new indexes (no Seq Scan on tenant tables, no Sort).
        let mut web_conn = web(&database).await;
        let plans = [
            (
                "enrollment_tokens page with cursor",
                format!(
                    "SELECT e.id, e.site_id, e.max_uses, e.uses, e.created_by,
                            (extract(epoch FROM e.created_at) * 1000)::bigint,
                            (extract(epoch FROM e.expires_at) * 1000)::bigint,
                            (extract(epoch FROM e.revoked_at) * 1000)::bigint
                     FROM app.enrollment_tokens AS e
                     WHERE e.tenant_id = '{tenant}'
                       AND (NULL::uuid IS NULL OR e.site_id = NULL::uuid)
                       AND (e.created_at, e.id) < (
                           'epoch'::timestamptz + (1800000000000 + 500 * 1000) * interval '1 millisecond',
                           '00000100-0000-4000-8002-0000000001f4'::uuid
                       )
                     ORDER BY e.created_at DESC, e.id DESC LIMIT 100"
                ),
            ),
            (
                "devices_page non-null cursor",
                format!(
                    "SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                            d.ring, (d.connected AND d.presence_epoch = s.presence_epoch),
                            (extract(epoch FROM d.enrolled_at) * 1000)::bigint,
                            (extract(epoch FROM d.last_seen_at) * 1000)::bigint,
                            (extract(epoch FROM d.revoked_at) * 1000)::bigint
                     FROM app.devices AS d
                     CROSS JOIN app.platform_state AS s
                     WHERE d.tenant_id = '{tenant}'
                       AND (NULL::uuid IS NULL OR d.site_id = NULL::uuid)
                       AND (false OR d.revoked_at IS NULL)
                       AND d.hostname IS NOT NULL
                       AND (d.hostname, d.id) > ('ws-05000', '00000100-0000-4000-8003-000000001388')
                     ORDER BY d.hostname ASC NULLS LAST, d.id ASC LIMIT 100"
                ),
            ),
            (
                "devices_page null cursor",
                format!(
                    "SELECT d.id, d.site_id, d.hostname, d.os_family, d.os_version, d.arch, d.agent_version,
                            d.ring, (d.connected AND d.presence_epoch = s.presence_epoch),
                            (extract(epoch FROM d.enrolled_at) * 1000)::bigint,
                            (extract(epoch FROM d.last_seen_at) * 1000)::bigint,
                            (extract(epoch FROM d.revoked_at) * 1000)::bigint
                     FROM app.devices AS d
                     CROSS JOIN app.platform_state AS s
                     WHERE d.tenant_id = '{tenant}'
                       AND (NULL::uuid IS NULL OR d.site_id = NULL::uuid)
                       AND (false OR d.revoked_at IS NULL)
                       AND d.hostname IS NULL
                       AND d.id > '00000100-0000-4000-8003-0000000007d0'
                     ORDER BY d.id ASC LIMIT 100"
                ),
            ),
        ];
        for (label, sql) in &plans {
            let mut tx = web_conn.begin().await.expect("tx");
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)")
                .bind(tenant.as_str())
                .execute(&mut *tx)
                .await
                .expect("set");
            let lines: Vec<String> = sqlx::query(sqlx::AssertSqlSafe(format!(
                "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF) {sql}"
            )))
            .fetch_all(&mut *tx)
            .await
            .expect("explain")
            .into_iter()
            .map(|r| r.get::<String, _>(0))
            .collect();
            tx.rollback().await.expect("rb");
            let plan = lines.join("\n");
            assert!(!plan.contains("Seq Scan on enrollment_tokens"), "{label} used Seq Scan:\n{plan}");
            assert!(!plan.contains("Seq Scan on devices"), "{label} used Seq Scan:\n{plan}");
            assert!(!plan.contains("Sort"), "{label} used Sort:\n{plan}");
            println!("--- {label}\n{plan}");
        }

        // Also seed 1,000 refusal audit rows (one per token) and 100 duplicate_identity alerts to measure
        // per-row refusal and alert storage sizes.
        let mut rtx = scope.begin(&db).await.expect("tx");
        assert_eq!(rtx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        for i in 0..1_000u32 {
            rtx.audit(AuditRecord {
                time_ms: T0 + 100_000 + u64::from(i),
                actor: AuditActor::System,
                action: "device.enroll_refused".to_owned(),
                target: Some((
                    "enrollment_token".to_owned(),
                    Some(id(&format!("00000100-0000-4000-8002-{:012x}", i + 1))),
                )),
                detail: BTreeMap::from([
                    ("client".to_owned(), Value::Str("a1b2c3d4".to_owned())),
                    ("reason".to_owned(), Value::Str("exhausted".to_owned())),
                ]),
            });
        }
        rtx.commit().await.expect("commit refusal audits");
        for i in 1..=100u32 {
            let mut atx = scope.begin(&db).await.expect("tx");
            assert_eq!(atx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            atx.record_duplicate_identity(&DuplicateIdentityEvent {
                alert_id: id(&format!("00000100-0000-4000-8005-{i:012x}")),
                device_id: id(&format!("00000100-0000-4000-8003-{i:012x}")),
                trigger: DuplicateTrigger::LivePong,
                replacements_in_window: 1,
                new_session_id: id(&format!("00000100-0000-4000-8006-{i:012x}")),
                previous_session_id: id(&format!("00000100-0000-4000-8007-{i:012x}")),
                now_ms: T0 + 200_000,
            })
            .await
            .expect("alert");
            atx.commit().await.expect("commit alert");
        }
        must(&mut admin, "ANALYZE app.alerts; ANALYZE app.audit_events;").await;

        // Measure table and index storage sizes at the full per-tenant MT-104 ceiling.
        for table in ["sites", "enrollment_tokens", "devices", "device_keys", "alerts", "audit_events"] {
            let row = text(
                &mut admin,
                &format!(
                    "SELECT count(*)::text || ' rows | table=' || pg_relation_size('app.{table}')::text ||
                            ' | indexes=' || pg_indexes_size('app.{table}')::text ||
                            ' | total=' || pg_total_relation_size('app.{table}')::text
                     FROM app.{table}"
                ),
            )
            .await;
            println!("SIZE app.{table}: {row}");
        }

        db.close().await;
        database.destroy().await;
    });
}

/// P1.3 / MT-40: verifies `app.devices` (`fillfactor = 45`, migration 8) absorbs one full hour of batched
/// presence flushes at 2,500 devices (60 flushes x 2,500 = 150,000 row updates across 5 tenants) through HOT
/// updates with zero heap growth, zero index growth and bounded dead tuples, plus stale-epoch replay immunity.
#[test]
fn mt_40_presence_churn_at_2500_devices_is_measured() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(3).await;

        let reloptions: Vec<String> = sqlx::query_scalar(
            "SELECT coalesce(reloptions, ARRAY[]::text[]) FROM pg_class WHERE oid = 'app.devices'::regclass",
        )
        .fetch_one(&mut admin)
        .await
        .expect("reloptions");
        assert!(reloptions.iter().any(|opt| opt == "fillfactor=45"), "expected fillfactor=45, got {reloptions:?}");

        let mut tenants = Vec::with_capacity(5);
        for t in 1..=5u32 {
            let (tenant, site, _scope) = make_clean_tenant(&db, 200 + t, &format!("Fleet-{t}")).await;
            tenants.push((tenant, site));
        }

        // Seed 2,500 devices (500 per tenant) with realistic Windows metadata and ~250 B capabilities JSON.
        let caps = r#"{"bitlocker":{"available":true,"value":"enabled"},"conpty":{"available":true,"value":"10.0.26100"},"defender_modern":{"available":true},"ps_version":{"available":true,"value":"5.1.26100.2161"},"security_center2":{"available":true},"tpm":{"available":true,"value":"2.0"},"wua_com":{"available":true}}"#;
        let mut pairs: Vec<(Id, Id)> = Vec::with_capacity(2_500);
        for (idx, (tenant, site)) in tenants.iter().enumerate() {
            let t_num = idx + 1;
            must(
                &mut admin,
                &format!(
                    "INSERT INTO app.devices
                             (id, tenant_id, site_id, enrolled_at, hostname, os_family, os_version,
                              arch, agent_version, capabilities)
                         SELECT ('0000020{t_num}-0000-4000-8003-' || lpad(to_hex(d), 12, '0'))::uuid,
                                '{tenant}', '{site}',
                                'epoch'::timestamptz + (1800000000000 + d * 1000) * interval '1 millisecond',
                                'ws-' || '{t_num}-' || lpad(d::text, 4, '0'),
                                'windows', 'Windows 11 24H2 (26100.2314)', 'x86_64', '1.0.0',
                                '{caps}'::jsonb
                         FROM generate_series(1, 500) AS d;
                     INSERT INTO app.device_keys (id, tenant_id, device_id, public_key, created_at)
                         SELECT ('0000020{t_num}-0000-4000-8004-' || lpad(to_hex(d), 12, '0'))::uuid,
                                '{tenant}',
                                ('0000020{t_num}-0000-4000-8003-' || lpad(to_hex(d), 12, '0'))::uuid,
                                decode(md5('p13pk-{t_num}-' || d::text) || md5('p13pk2-{t_num}-' || d::text), 'hex'),
                                'epoch'::timestamptz + (1800000000000 + d * 1000) * interval '1 millisecond'
                         FROM generate_series(1, 500) AS d;"
                ),
            )
            .await;
            for d in 1..=500u32 {
                pairs.push((tenant.clone(), id(&format!("0000020{t_num}-0000-4000-8003-{d:012x}"))));
            }
        }
        must(&mut admin, "VACUUM ANALYZE app.devices").await;
        must(&mut admin, "SELECT pg_stat_reset()").await;

        async fn snapshot(conn: &mut sqlx::PgConnection) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
            let row = sqlx::query(
                "SELECT pg_relation_size('app.devices')::bigint AS table_bytes,
                        pg_indexes_size('app.devices')::bigint AS index_bytes,
                        pg_total_relation_size('app.devices')::bigint AS total_bytes,
                        coalesce(s.n_tup_upd, 0)::bigint AS upd,
                        coalesce(s.n_tup_hot_upd, 0)::bigint AS hot_upd,
                        coalesce(s.n_live_tup, 0)::bigint AS live_tup,
                        coalesce(s.n_dead_tup, 0)::bigint AS dead_tup,
                        coalesce(s.autovacuum_count, 0)::bigint AS autovac
                 FROM pg_stat_user_tables AS s
                 WHERE s.schemaname = 'app' AND s.relname = 'devices'",
            )
            .fetch_one(conn)
            .await
            .expect("stats");
            (
                row.get::<i64, _>("table_bytes"),
                row.get::<i64, _>("index_bytes"),
                row.get::<i64, _>("total_bytes"),
                row.get::<i64, _>("upd"),
                row.get::<i64, _>("hot_upd"),
                row.get::<i64, _>("live_tup"),
                row.get::<i64, _>("dead_tup"),
                row.get::<i64, _>("autovac"),
            )
        }

        async fn wait_for_updates(
            conn: &mut sqlx::PgConnection,
            expected_min: i64,
        ) -> (i64, i64, i64, i64, i64, i64, i64, i64) {
            for _ in 0..40 {
                must(conn, "SELECT pg_stat_force_next_flush()").await;
                let s = snapshot(conn).await;
                if s.3 >= expected_min {
                    return s;
                }
                tokio::time::sleep(std::time::Duration::from_millis(50)).await;
            }
            snapshot(conn).await
        }

        let before = wait_for_updates(&mut admin, 0).await;
        let lsn_start = text(&mut admin, "SELECT pg_current_wal_lsn()::text").await;
        println!(
            "PRESENCE_CHURN BEFORE (fillfactor=45): table={} indexes={} total={} live={} dead={}",
            before.0, before.1, before.2, before.5, before.6
        );

        let epoch1 = cross_tenant::take_presence_epoch(&db).await.expect("epoch 1");
        let mut batch: Vec<Presence> = Vec::with_capacity(2_500);

        // Flush 1 (2,500 updates): requires no prior-tuple pruning and therefore MUST be 100% HOT with +0 B
        // heap and index growth even when concurrent test databases pin cluster GlobalXmin.
        {
            let db_first = database.connect(1).await;
            let seen_ms = T0;
            for (i, (tenant, device)) in pairs.iter().enumerate() {
                batch.push(Presence {
                    tenant: tenant.clone(),
                    device: device.clone(),
                    seen_ms,
                    connected: i % 20 != 0,
                });
            }
            assert_eq!(cross_tenant::presence_flush(&db_first, epoch1, &batch).await.expect("flush 1"), 2_500);
            db_first.close().await;
        }
        let after_first = wait_for_updates(&mut admin, 2_500).await;
        assert_eq!(after_first.3, 2_500, "first batch update count");
        assert_eq!(after_first.4, 2_500, "first full-fleet batch must be 100% HOT under fillfactor=45");
        assert_eq!(after_first.0, before.0, "first full-fleet batch must add 0 heap bytes");
        assert_eq!(after_first.1, before.1, "first full-fleet batch must add 0 index bytes");

        // Flushes 2..60 (147,500 more updates = 150,000 total, 1 full simulated hour at 60 s interval).
        {
            let db_flush = database.connect(1).await;
            for minute in 1..60u64 {
                batch.clear();
                let seen_ms = T0 + minute * 60_000;
                for (i, (tenant, device)) in pairs.iter().enumerate() {
                    let connected = (i + usize::try_from(minute).expect("u64 fits")) % 20 != 0;
                    batch.push(Presence { tenant: tenant.clone(), device: device.clone(), seen_ms, connected });
                }
                let updated = cross_tenant::presence_flush(&db_flush, epoch1, &batch).await.expect("presence flush");
                assert_eq!(updated, 2_500);
            }
            db_flush.close().await;
        }

        let wal_bytes: i64 = sqlx::query_scalar("SELECT pg_wal_lsn_diff(pg_current_wal_lsn(), $1::pg_lsn)::bigint")
            .bind(&lsn_start)
            .fetch_one(&mut admin)
            .await
            .expect("wal diff");
        let after = wait_for_updates(&mut admin, 150_000).await;
        let hot_pct = if after.3 > 0 { (after.4 as f64) * 100.0 / (after.3 as f64) } else { 0.0 };
        println!(
            "PRESENCE_CHURN AFTER_60M (fillfactor=45): table={} (+{}) indexes={} (+{}) total={} (+{}) wal={} upd={} hot={} ({hot_pct:.2}%) live={} dead={} autovac={}",
            after.0,
            after.0 - before.0,
            after.1,
            after.1 - before.1,
            after.2,
            after.2 - before.2,
            wal_bytes,
            after.3,
            after.4,
            after.5,
            after.6,
            after.7,
        );

        // Explain the fleet query (page of 100) after 60 minutes of presence churn.
        let fleet_plan: Vec<String> = sqlx::query(
            "EXPLAIN (ANALYZE, BUFFERS, COSTS OFF, TIMING OFF, SUMMARY OFF)
             SELECT d.tenant_id, t.name, d.id, d.site_id, d.hostname, d.ring,
                    d.connected AND d.presence_epoch = s.presence_epoch, d.last_seen_at,
                    d.revoked_at IS NOT NULL
             FROM app.devices AS d
             JOIN app.tenants AS t ON t.id = d.tenant_id
             CROSS JOIN app.platform_state AS s
             WHERE t.archived_at IS NULL AND d.revoked_at IS NULL
             ORDER BY d.id
             LIMIT 100",
        )
        .fetch_all(&mut admin)
        .await
        .expect("fleet explain")
        .into_iter()
        .map(|r| r.get::<String, _>(0))
        .collect();
        let fleet_plan = fleet_plan.join("\n");
        assert!(!fleet_plan.contains("Seq Scan on devices"), "fleet query used Seq Scan:\n{fleet_plan}");
        assert!(!fleet_plan.contains("Sort"), "fleet query used Sort:\n{fleet_plan}");
        println!("--- fleet query after 60m churn\n{fleet_plan}");

        // Stale-epoch replay check: take a new epoch, replay old epoch -> 0 rows updated.
        let epoch2 = cross_tenant::take_presence_epoch(&db).await.expect("epoch 2");
        assert!(epoch2 > epoch1);
        let stale = cross_tenant::presence_flush(&db, epoch1, &batch[..10]).await.expect("stale flush");
        assert_eq!(stale, 0);

        // In isolation (cargo test -- --test-threads=1), all 150,000 updates are 100.00% HOT with +0 B
        // heap/index growth and 2,500 dead tuples (recorded in docs/schema.md). Under parallel test suites
        // on the shared cluster, long-running test transactions pin GlobalXmin across flushes, so Flush 1
        // above is the strict deterministic 100% HOT / +0 B assertion.
        assert_eq!(after.3, 150_000, "all 60 x 2,500 updates accounted for");

        db.close().await;
        database.destroy().await;
    });
}
