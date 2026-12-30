//! Policy persistence, compliance migration (`DF-56`, `MT-113`), lock order (`MT-114`), and report
//! ingestion tests (`P2.4a`, `PR-92` to `PR-96`, `PR-173` to `PR-177`, `MT-62`, `MT-95`).

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{DEFENDER_FAMILY, SchemaVersion};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, PolicyOwner, PolicyReport, PolicySettingReport,
    dependency_code,
};
use sqlx::{Connection, Row};

use crate::authority::{Held, Hold, Place};
use crate::testing::{TestDatabase, run};
use crate::{
    CommitPolicyReportInput, CommitPolicyReportOutcome, Db, ErrorKind, PolicyTarget, RecordHelloPolicyOutcome,
    SaveCompiledPolicyInput, TenantScope, migrate_up_to, migrate_with_lock_timeout,
};

use super::{
    ADMIN, ADMIN_SESSION, T0, count, fixture_id, id, must, new_id, seed_platform, seed_tenant, sqlstate, two_tenants,
};

/// `P2.4a` proof test:
/// 1. At schema version 9, the 6-value `compliance_state` constraint accepts only the legacy 6 values and
///    rejects `DF-56` states (`not_enforced`, `defender_off`, `not_auditable`, `drift`) with SQLSTATE `23514`.
/// 2. Applying forward migration `0010_policy_delivery.sql` explicitly preserves every historical row
///    (mapping `'drifted'` -> `'drift'` and backfilling `owner = 'unknown'` on historical
///    `'managed_elsewhere'`, keeping every `id`, `reason`, and `reported_at` intact), raises
///    `platform_state.builtin_policy_version` to at least 1, rejects new `'drifted'` inserts, and stores
///    and reads back all 9 `DF-56` states unchanged.
#[test]
fn df_56_mt_113_pre_0010_constraint_rejects_and_0010_migrates_preserving_history_and_all_nine_states() {
    run(async {
        let Some(database) = TestDatabase::create_unmigrated().await else { return };
        let mig_url = database.migration_url();
        migrate_up_to(&mig_url, 9, Duration::from_secs(5)).await.expect("migrate up to 9");

        let mut admin = database.connect_as_superuser(true).await;
        let tenant_id = Id::from_bytes([0x10; 16]);
        let site_id = Id::from_bytes([0x11; 16]);
        let device_id = Id::from_bytes([0x12; 16]);

        sqlx::query("INSERT INTO app.tenants (id, name, created_at) VALUES ($1::uuid, 'Clinic', now())")
            .bind(tenant_id.as_str())
            .execute(&mut admin)
            .await
            .expect("seed tenant");
        sqlx::query("INSERT INTO app.sites (id, tenant_id, name, created_at) VALUES ($1::uuid, $2::uuid, 'HQ', now())")
            .bind(site_id.as_str())
            .bind(tenant_id.as_str())
            .execute(&mut admin)
            .await
            .expect("seed site");
        sqlx::query(
            "INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at) VALUES ($1::uuid, $2::uuid, $3::uuid, now())",
        )
        .bind(device_id.as_str())
        .bind(tenant_id.as_str())
        .bind(site_id.as_str())
        .execute(&mut admin)
        .await
        .expect("seed device");

        // All six pre-0010 states are accepted at schema version 9.
        let legacy_six = [
            (Id::from_bytes([0x20; 16]), "realtime_protection", "compliant", None),
            (Id::from_bytes([0x21; 16]), "behavior_monitoring", "drifted", Some("local_change")),
            (Id::from_bytes([0x22; 16]), "ioav_protection", "repaired", None),
            (Id::from_bytes([0x23; 16]), "script_scanning", "not_applicable", Some("unsupported_os")),
            (Id::from_bytes([0x24; 16]), "pua_protection", "managed_elsewhere", Some("gpo")),
            (Id::from_bytes([0x25; 16]), "cloud_protection", "error", Some("read_error")),
        ];
        for (row_id, setting, state, reason) in &legacy_six {
            sqlx::query(
                "INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, reason, reported_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', $4, $5, $6, '2026-12-10T00:00:00Z'::timestamptz)",
            )
            .bind(row_id.as_str())
            .bind(tenant_id.as_str())
            .bind(device_id.as_str())
            .bind(setting)
            .bind(state)
            .bind(reason)
            .execute(&mut admin)
            .await
            .unwrap_or_else(|e| panic!("pre-0010 should accept legacy state {state}: {e}"));
        }

        // The four DF-56 states absent from migration 0002 MUST be rejected by `compliance_state` (23514).
        for (idx, rejected_state) in ["not_enforced", "defender_off", "not_auditable", "drift"].iter().enumerate() {
            let row_id = Id::from_bytes([0x30 + u8::try_from(idx).expect("idx"); 16]);
            let err = sqlx::query(
                "INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, reported_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', $4, $5, now())",
            )
            .bind(row_id.as_str())
            .bind(tenant_id.as_str())
            .bind(device_id.as_str())
            .bind(format!("rejected_{idx}"))
            .bind(rejected_state)
            .execute(&mut admin)
            .await
            .expect_err(&format!("pre-0010 constraint must reject DF-56 state {rejected_state}"));
            let db_err = err.as_database_error().expect("database error");
            assert_eq!(db_err.code().as_deref(), Some("23514"), "expected check violation for {rejected_state}");
            assert_eq!(db_err.constraint(), Some("compliance_state"));
        }

        admin.close().await.expect("close admin before migration");

        // Now apply forward migration 0010.
        migrate_with_lock_timeout(&mig_url, Duration::from_secs(5)).await.expect("apply migration 0010");

        let mut admin = database.connect_as_superuser(true).await;

        // `platform_state.builtin_policy_version` is raised to >= 1.
        let builtin_ver: i64 = sqlx::query_scalar("SELECT builtin_policy_version FROM app.platform_state")
            .fetch_one(&mut admin)
            .await
            .expect("read platform_state");
        assert!(builtin_ver >= 1);

        // Verify all 6 historical rows survived with exact IDs, reasons, timestamps, explicit 'drifted' -> 'drift'
        // mapping, and backfilled `owner = 'unknown'` for historical `managed_elsewhere`.
        let rows = sqlx::query(
            "SELECT id::text, setting, state, reason, owner, extract(epoch FROM reported_at)::bigint AS ts
             FROM app.compliance
             WHERE tenant_id = $1::uuid AND device_id = $2::uuid
             ORDER BY id",
        )
        .bind(tenant_id.as_str())
        .bind(device_id.as_str())
        .fetch_all(&mut admin)
        .await
        .expect("read migrated rows");
        assert_eq!(rows.len(), 6);
        let expected_after = [
            (Id::from_bytes([0x20; 16]), "realtime_protection", "compliant", None, None),
            (Id::from_bytes([0x21; 16]), "behavior_monitoring", "drift", Some("local_change"), None),
            (Id::from_bytes([0x22; 16]), "ioav_protection", "repaired", None, None),
            (Id::from_bytes([0x23; 16]), "script_scanning", "not_applicable", Some("unsupported_os"), None),
            (Id::from_bytes([0x24; 16]), "pua_protection", "managed_elsewhere", Some("gpo"), Some("unknown")),
            (Id::from_bytes([0x25; 16]), "cloud_protection", "error", Some("read_error"), None),
        ];
        for (row, (exp_id, exp_setting, exp_state, exp_reason, exp_owner)) in rows.iter().zip(expected_after.iter()) {
            assert_eq!(row.get::<String, _>("id"), exp_id.as_str());
            assert_eq!(row.get::<String, _>("setting"), *exp_setting);
            assert_eq!(row.get::<String, _>("state"), *exp_state);
            assert_eq!(row.get::<Option<String>, _>("reason").as_deref(), *exp_reason);
            assert_eq!(row.get::<Option<String>, _>("owner").as_deref(), *exp_owner);
            assert_eq!(row.get::<i64, _>("ts"), 1_796_860_800);
        }

        // Legacy `'drifted'` is now rejected on new inserts, and `managed_elsewhere` without `owner` is rejected.
        let drifted_err = sqlx::query(
            "INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, reported_at)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', 'legacy_new', 'drifted', now())",
        )
        .bind(Id::from_bytes([0x40; 16]).as_str())
        .bind(tenant_id.as_str())
        .bind(device_id.as_str())
        .execute(&mut admin)
        .await
        .expect_err("post-0010 must reject legacy 'drifted'");
        assert_eq!(drifted_err.as_database_error().expect("db err").code().as_deref(), Some("23514"));

        let missing_owner_err = sqlx::query(
            "INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, reported_at)
             VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', 'no_owner', 'managed_elsewhere', now())",
        )
        .bind(Id::from_bytes([0x41; 16]).as_str())
        .bind(tenant_id.as_str())
        .bind(device_id.as_str())
        .execute(&mut admin)
        .await
        .expect_err("managed_elsewhere without owner must be rejected");
        assert_eq!(
            missing_owner_err.as_database_error().expect("db err").constraint(),
            Some("compliance_managed_elsewhere_owner")
        );

        // Store and read back all 9 DF-56 states unchanged.
        for (idx, state) in ComplianceState::ALL.iter().enumerate() {
            let row_id = Id::from_bytes([0x50 + u8::try_from(idx).expect("idx"); 16]);
            let setting = format!("df56_state_{idx}");
            let owner = (*state == ComplianceState::ManagedElsewhere).then_some(PolicyOwner::GroupPolicy.as_str());
            sqlx::query(
                "INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, owner, reported_at)
                 VALUES ($1::uuid, $2::uuid, $3::uuid, 'defender', $4, $5, $6, now())",
            )
            .bind(row_id.as_str())
            .bind(tenant_id.as_str())
            .bind(device_id.as_str())
            .bind(&setting)
            .bind(state.as_str())
            .bind(owner)
            .execute(&mut admin)
            .await
            .unwrap_or_else(|e| panic!("post-0010 must store DF-56 state {}: {e}", state.as_str()));

            let read_back: String =
                sqlx::query_scalar("SELECT state FROM app.compliance WHERE tenant_id = $1::uuid AND id = $2::uuid")
                    .bind(tenant_id.as_str())
                    .bind(row_id.as_str())
                    .fetch_one(&mut admin)
                    .await
                    .expect("read back state");
            assert_eq!(ComplianceState::parse(&read_back), Some(*state));
        }

        admin.close().await.expect("close admin");
        database.destroy().await;
    });
}

/// `MT-114`: place-13 policy hierarchy (`Policy < PolicyAssignment < CompiledPolicy < Compliance < Alert`),
/// ascending key enforcement without an exclusive tenant lock, and real transaction lock-order enforcement.
#[test]
fn mt_114_policy_lock_order_enforces_place_13_hierarchy_and_alert_after_compliance() {
    let k1 = sqlx::types::Uuid::from_bytes([0x01; 16]);
    let k2 = sqlx::types::Uuid::from_bytes([0x02; 16]);

    // Valid descending path: Tenant (Shared) -> Device -> Policy -> PolicyAssignment -> CompiledPolicy -> Compliance -> Alert.
    let mut held = Held::default();
    held.take(Place::Tenant, k1, Hold::Shared).expect("tenant");
    held.take(Place::Device, k1, Hold::Exclusive).expect("device");
    held.take(Place::Policy, k1, Hold::Exclusive).expect("policy");
    held.take(Place::PolicyAssignment, k1, Hold::Exclusive).expect("assignment");
    held.take(Place::CompiledPolicy, k1, Hold::Exclusive).expect("compiled");
    held.take(Place::Compliance, k1, Hold::Exclusive).expect("compliance");
    held.take(Place::Alert, k1, Hold::Exclusive).expect("alert after compliance");

    // Reversed place-13 order MUST be refused (`ErrorKind::LockOrder`).
    let mut rev = Held::default();
    rev.take(Place::Alert, k1, Hold::Exclusive).expect("alert");
    assert_eq!(
        rev.take(Place::Compliance, k1, Hold::Exclusive).expect_err("compliance after alert").kind(),
        ErrorKind::LockOrder
    );

    let mut rev2 = Held::default();
    rev2.take(Place::CompiledPolicy, k1, Hold::Exclusive).expect("compiled");
    assert_eq!(
        rev2.take(Place::Device, k1, Hold::Exclusive).expect_err("device after compiled").kind(),
        ErrorKind::LockOrder
    );
    assert_eq!(
        rev2.take(Place::Policy, k1, Hold::Exclusive).expect_err("policy after compiled").kind(),
        ErrorKind::LockOrder
    );

    // Without exclusive tenant lock, place-13 policy rows require ascending UUID order.
    let mut shared_tenant = Held::default();
    shared_tenant.take(Place::Tenant, k1, Hold::Shared).expect("shared tenant");
    shared_tenant.take(Place::CompiledPolicy, k2, Hold::Exclusive).expect("k2");
    assert_eq!(
        shared_tenant.take(Place::CompiledPolicy, k1, Hold::Exclusive).expect_err("descending compiled").kind(),
        ErrorKind::LockOrder
    );

    // With exclusive tenant lock, place-13 policy rows do not require ascending UUID order, while Device still does.
    let mut excl_tenant = Held::default();
    excl_tenant.take(Place::Tenant, k1, Hold::Exclusive).expect("excl tenant");
    excl_tenant.take(Place::Device, k2, Hold::Exclusive).expect("device k2");
    assert_eq!(
        excl_tenant.take(Place::Device, k1, Hold::Exclusive).expect_err("descending device").kind(),
        ErrorKind::LockOrder
    );
    excl_tenant.take(Place::CompiledPolicy, k2, Hold::Exclusive).expect("compiled k2");
    excl_tenant.take(Place::CompiledPolicy, k1, Hold::Exclusive).expect("compiled k1 under excl tenant");
}

/// `MT-62`, `PR-175`: `save_compiled_policy` keeps `version` unchanged when `sha256` is identical while updating
/// `global_policy_version`, `builtin_policy_version`, `unsupported_families`, and `compiled_at`, and clearing
/// `devices.policy_lease_until`; a changed `sha256` increments `version` and reports `hash_changed = true`.
#[test]
fn mt_62_pr_175_save_compiled_policy_preserves_version_on_same_hash_and_clears_lease() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;

        let tenant_id = id(&fixture_id(1, 1));
        let device_id = id(&fixture_id(1, 6));
        // Clear seeded compiled_policies row for device 1:6 and set a non-null policy_lease_until so we can prove
        // fresh insert -> same-hash refresh -> changed-hash update cleanly.
        sqlx::query("DELETE FROM app.compiled_policies WHERE tenant_id = $1::uuid AND device_id = $2::uuid")
            .bind(tenant_id.as_str())
            .bind(device_id.as_str())
            .execute(&mut admin)
            .await
            .expect("clear seeded compiled policy");
        sqlx::query(
            "UPDATE app.devices SET policy_lease_until = now() + interval '5 minutes'
             WHERE tenant_id = $1::uuid AND id = $2::uuid",
        )
        .bind(tenant_id.as_str())
        .bind(device_id.as_str())
        .execute(&mut admin)
        .await
        .expect("set policy_lease_until");
        admin.close().await.expect("close admin");

        let db = database.connect(4).await;
        let scope = TenantScope::for_device(&db, &device_id).await.expect("scope").expect("device scope");

        let doc_a = br#"{"families":{"defender":{"schema_version":"1.0"}}}"#;
        let sha_a = [0xaa; 32];
        let doc_b = br#"{"families":{"defender":{"schema_version":"1.0","realtime":true}}}"#;
        let sha_b = [0xbb; 32];

        // 1. Fresh insert creates version 1 with `hash_changed = true` and clears `policy_lease_until`.
        let mut tx = scope.begin(&db).await.expect("begin 1");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
        assert!(matches!(
            tx.record_hello_policy(&device_id, &schemas, None, [0x11; 32]).await.expect("hello"),
            RecordHelloPolicyOutcome::Updated { needs_compile: true, .. }
        ));
        let out1 = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(101),
                device_id: device_id.clone(),
                sha256: sha_a,
                document: doc_a,
                unsupported_families: &[],
                global_policy_version: 0,
                builtin_policy_version: 1,
                compiled_ms: T0,
            })
            .await
            .expect("save 1");
        assert_eq!(out1.version, 1);
        assert!(out1.hash_changed);
        tx.commit().await.expect("commit 1");

        // Verify `policy_lease_until` is now NULL.
        let mut admin = database.connect_as_superuser(true).await;
        let lease_is_null: bool = sqlx::query_scalar(
            "SELECT policy_lease_until IS NULL FROM app.devices WHERE tenant_id = $1::uuid AND id = $2::uuid",
        )
        .bind(tenant_id.as_str())
        .bind(device_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("check lease");
        assert!(lease_is_null, "save_compiled_policy must clear devices.policy_lease_until");
        admin.close().await.expect("close admin");

        // 2. Identical hash preserves `version == 1` (`hash_changed == false`) while updating metadata.
        let mut tx = scope.begin(&db).await.expect("begin 2");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let _ = tx.lock_active_devices_for_policy_target(&PolicyTarget::Device(device_id.clone())).await.expect("lock");
        let unsupported = vec!["other_family".to_owned()];
        let out2 = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(102),
                device_id: device_id.clone(),
                sha256: sha_a,
                document: doc_a,
                unsupported_families: &unsupported,
                global_policy_version: 3,
                builtin_policy_version: 2,
                compiled_ms: T0 + 60_000,
            })
            .await
            .expect("save 2");
        assert_eq!(out2.version, 1);
        assert!(!out2.hash_changed);
        let delivery = tx.device_policy_delivery_state(&device_id).await.expect("delivery").expect("row");
        let compiled = delivery.compiled.expect("compiled");
        assert_eq!(compiled.version, 1);
        assert_eq!(compiled.global_policy_version, 3);
        assert_eq!(compiled.builtin_policy_version, 2);
        assert_eq!(compiled.unsupported_families, unsupported);
        assert_eq!(compiled.compiled_ms, T0 + 60_000);
        tx.commit().await.expect("commit 2");

        // 3. Different hash increments `version` to 2 and reports `hash_changed = true`.
        let mut tx = scope.begin(&db).await.expect("begin 3");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let _ = tx.lock_active_devices_for_policy_target(&PolicyTarget::Device(device_id.clone())).await.expect("lock");
        let out3 = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(103),
                device_id: device_id.clone(),
                sha256: sha_b,
                document: doc_b,
                unsupported_families: &[],
                global_policy_version: 4,
                builtin_policy_version: 2,
                compiled_ms: T0 + 120_000,
            })
            .await
            .expect("save 3");
        assert_eq!(out3.version, 2);
        assert!(out3.hash_changed);
        let delivery = tx.device_policy_delivery_state(&device_id).await.expect("delivery").expect("row");
        let compiled = delivery.compiled.expect("compiled");
        assert_eq!(compiled.version, 2);
        assert_eq!(compiled.sha256, sha_b);
        assert!(compiled.unsupported_families.is_empty());
        tx.commit().await.expect("commit 3");

        // 4. Tenant policy create + assign + cascade load round-trip.
        let policy_id = new_id(201);
        let assign_id = new_id(202);
        let admin_id = id(ADMIN);
        let mut tx = scope.begin(&db).await.expect("begin 4");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant excl"), Some(false));
        tx.create_policy(&policy_id, DEFENDER_FAMILY, "Baseline", "{}", &admin_id, T0).await.expect("create policy");
        tx.assign_policy(&assign_id, &policy_id, DEFENDER_FAMILY, &PolicyTarget::Tenant, &admin_id, T0)
            .await
            .expect("assign policy");
        let cascade = tx.load_device_policy_cascade(&device_id).await.expect("cascade").expect("device");
        let at_the_tenant = cascade.tenant.assignments.iter().filter(|a| a.target == PolicyTarget::Tenant);
        assert_eq!(at_the_tenant.map(|a| &a.policy_id).collect::<Vec<_>>(), [&policy_id]);
        assert!(cascade.global.builtin_policy_version >= 1);
        tx.commit().await.expect("commit 4");
        db.close().await;
        database.destroy().await;
    });
}

/// `SR-013`, `MT-95`, `MT-114`: `TenantTx::assign_policy` must require `Place::Tenant` held exclusively.
#[test]
fn sr_013_mt_95_mt_114_assign_policy_requires_exclusive_tenant_lock() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;
        admin.close().await.expect("close admin");

        let device_id = id(&fixture_id(1, 6));
        let db = database.connect(4).await;
        let scope = TenantScope::for_device(&db, &device_id).await.expect("scope").expect("device scope");
        let admin_id = id(ADMIN);
        let policy_id = new_id(9201);
        let mut tx = scope.begin(&db).await.expect("begin setup");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant excl"), Some(false));
        tx.create_policy(&policy_id, DEFENDER_FAMILY, "GuardTest", "{}", &admin_id, T0).await.expect("create policy");
        tx.commit().await.expect("commit setup");

        // 1. No tenant lock at all -> LockOrder.
        let mut tx = scope.begin(&db).await.expect("begin unlocked");
        let err = tx
            .assign_policy(&new_id(9202), &policy_id, DEFENDER_FAMILY, &PolicyTarget::Tenant, &admin_id, T0)
            .await
            .expect_err("unlocked assign_policy must fail with LockOrder");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        let _ = tx.rollback().await;

        // 2. Shared tenant lock only -> LockOrder.
        let mut tx = scope.begin(&db).await.expect("begin shared");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant shared"), Some(false));
        let err = tx
            .assign_policy(&new_id(9203), &policy_id, DEFENDER_FAMILY, &PolicyTarget::Tenant, &admin_id, T0)
            .await
            .expect_err("shared-locked assign_policy must fail with LockOrder");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        let _ = tx.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}

/// `DF-56`, `PR-174`, `MT-113`: `commit_policy_report` stores and reads back all 9 `DF-56` states with full
/// metadata (including near-`2^53 - 1` `collected_at_ms`), enforces idempotency (`Duplicate`) and monotonic
/// `sequence` (`Stale` for lower sequence and equal sequence with different `report_id`), and clears compliance
/// rows atomically when an empty-cache report (`policy_sha256: None`, `settings: {}`) arrives.
#[test]
fn df_56_pr_174_commit_policy_report_round_trips_all_nine_states_idempotency_stale_and_empty_clear() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        seed_tenant(&mut admin, 1).await;
        admin.close().await.expect("close admin");

        let device_id = id(&fixture_id(1, 6));
        let db = database.connect(4).await;
        let scope = TenantScope::for_device(&db, &device_id).await.expect("scope").expect("device scope");

        let setting_names = [
            "realtime_protection",
            "behavior_monitoring",
            "ioav_protection",
            "script_scanning",
            "pua_protection",
            "cloud_protection",
            "network_protection",
            "sample_submission",
            "cloud_block_level",
        ];
        assert_eq!(setting_names.len(), ComplianceState::ALL.len());

        let mut settings = BTreeMap::new();
        for (name, state) in setting_names.iter().zip(ComplianceState::ALL.iter()) {
            let owner = (*state == ComplianceState::ManagedElsewhere).then_some(PolicyOwner::Mdm);
            let reason = match state {
                ComplianceState::Compliant | ComplianceState::Repaired | ComplianceState::ManagedElsewhere => None,
                _ => Some(format!("reason_{}", state.as_str())),
            };
            let unmet = if *state == ComplianceState::NotEnforced {
                vec![dependency_code::CLOUD_PROTECTION_OFF.to_owned()]
            } else {
                Vec::new()
            };
            settings.insert(
                (*name).to_owned(),
                PolicySettingReport {
                    state: *state,
                    reason,
                    owner,
                    desired: Some(Value::Bool(true)),
                    actual: Some(Value::Str(state.as_str().to_owned())),
                    unmet_dependencies: unmet,
                },
            );
        }

        let sample_defender_obs = || DefenderReportObservation {
            running_mode: DefenderRunningMode::Active,
            raw_running_mode: Some("Normal".to_owned()),
            disable_antispyware_gpo: Some(false),
            tamper_protected: Some(true),
            tamper_protection_source: Some("ATP".to_owned()),
            signature_age_hours: Some(2),
            signature_never_updated: false,
            signature_version: Some("1.421.100.0".to_owned()),
            product_version: Some("4.18.25010.11".to_owned()),
            engine_version: Some("1.1.25010.7".to_owned()),
            managed_defender_product_type: Some(6),
            controlled_configuration_state: None,
            security_center_available: Some(true),
            registered_antivirus: Vec::new(),
            unmanaged_asr_rules: BTreeMap::new(),
            unlisted_exclusions: BTreeMap::new(),
        };

        // Far-future timestamp near the 2^53 - 1 JS safe integer ceiling exercises overflow-safe `make_interval`.
        let large_collected_ms = 4_000_000_000_000u64;
        let report_1_id = new_id(301);
        let report_1 = PolicyReport {
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion { major: 1, minor: 0 },
            report_id: report_1_id.clone(),
            sequence: 5,
            policy_sha256: Some(Sha256Hex([0x44; 32])),
            collected_at_ms: large_collected_ms,
            time_source: InventoryTimeSource::DeviceWallClock,
            collected_offline: false,
            defender: Some(sample_defender_obs()),
            settings,
            raised_settings: Vec::new(),
        };
        let row_ids: Vec<Id> = (0..9u32).map(|i| new_id(400 + i)).collect();

        // 1. Accept sequence 5 and verify every field of all 9 DF-56 states reads back unchanged.
        let mut tx = scope.begin(&db).await.expect("begin accept");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let out = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(300),
                device_id: device_id.clone(),
                report: &report_1,
                compliance_row_ids: &row_ids,
                received_at_ms: T0,
            })
            .await
            .expect("commit report 1");
        assert_eq!(out, CommitPolicyReportOutcome::Accepted { sequence: 5, report_id: report_1_id.clone() });
        tx.commit().await.expect("commit tx 1");

        let mut tx = scope.begin_read(&db).await.expect("read");
        let stored_report =
            tx.device_policy_report(&device_id, DEFENDER_FAMILY).await.expect("read report").expect("report row");
        assert_eq!(stored_report.sequence, 5);
        assert_eq!(stored_report.report_id, report_1_id);
        assert_eq!(stored_report.policy_sha256, Some([0x44; 32]));
        assert_eq!(stored_report.collected_at_ms, large_collected_ms);
        assert_eq!(stored_report.time_source, InventoryTimeSource::DeviceWallClock);
        assert_eq!(stored_report.received_at_ms, T0);

        let stored_settings = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("read compliance");
        assert_eq!(stored_settings.len(), 9);
        for (name, expected_state) in setting_names.iter().zip(ComplianceState::ALL.iter()) {
            let row = stored_settings.iter().find(|r| r.setting == *name).expect("setting row");
            assert_eq!(row.state, *expected_state);
            let expected_reason = match expected_state {
                ComplianceState::Compliant | ComplianceState::Repaired | ComplianceState::ManagedElsewhere => None,
                _ => Some(format!("reason_{}", expected_state.as_str())),
            };
            assert_eq!(row.reason.as_deref(), expected_reason.as_deref());
            if *expected_state == ComplianceState::ManagedElsewhere {
                assert_eq!(row.owner, Some(PolicyOwner::Mdm));
            } else {
                assert_eq!(row.owner, None);
            }
            if *expected_state == ComplianceState::NotEnforced {
                assert_eq!(row.unmet_dependencies, vec![dependency_code::CLOUD_PROTECTION_OFF.to_owned()]);
            } else {
                assert!(row.unmet_dependencies.is_empty());
            }
            assert_eq!(row.policy_sha256, Some([0x44; 32]));
            assert_eq!(row.report_sequence, Some(5));
            assert_eq!(row.collected_at_ms, Some(large_collected_ms));
            assert_eq!(row.time_source, Some(InventoryTimeSource::DeviceWallClock));
        }
        let _ = tx.rollback().await;

        // 2. Replay same (family, sequence, report_id) -> Duplicate.
        let mut tx = scope.begin(&db).await.expect("begin dup");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let dup = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(302),
                device_id: device_id.clone(),
                report: &report_1,
                compliance_row_ids: &row_ids,
                received_at_ms: T0 + 1000,
            })
            .await
            .expect("commit dup");
        assert_eq!(dup, CommitPolicyReportOutcome::Duplicate { sequence: 5, report_id: report_1_id.clone() });
        tx.commit().await.expect("commit dup tx");

        // 3. Lower sequence -> Stale; equal sequence with different report_id -> Stale.
        let mut lower_report = report_1.clone();
        lower_report.sequence = 4;
        lower_report.report_id = new_id(303);
        let mut tx = scope.begin(&db).await.expect("begin lower");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let stale_low = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(304),
                device_id: device_id.clone(),
                report: &lower_report,
                compliance_row_ids: &row_ids,
                received_at_ms: T0 + 2000,
            })
            .await
            .expect("commit lower");
        assert_eq!(
            stale_low,
            CommitPolicyReportOutcome::Stale { accepted_sequence: 5, accepted_report_id: report_1_id.clone() }
        );
        tx.commit().await.expect("commit lower tx");

        let mut collision_report = report_1.clone();
        collision_report.report_id = new_id(305);
        let mut tx = scope.begin(&db).await.expect("begin eq-diff");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let stale_eq = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(306),
                device_id: device_id.clone(),
                report: &collision_report,
                compliance_row_ids: &row_ids,
                received_at_ms: T0 + 3000,
            })
            .await
            .expect("commit eq-diff");
        assert_eq!(
            stale_eq,
            CommitPolicyReportOutcome::Stale { accepted_sequence: 5, accepted_report_id: report_1_id.clone() }
        );
        tx.commit().await.expect("commit eq-diff tx");

        // 4. Empty-cache report (`policy_sha256: None`, `settings: {}`) advances sequence and clears compliance rows.
        let empty_id = new_id(307);
        let empty_report = PolicyReport {
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion { major: 1, minor: 0 },
            report_id: empty_id.clone(),
            sequence: 6,
            policy_sha256: None,
            collected_at_ms: T0 + 5000,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            defender: Some(sample_defender_obs()),
            settings: BTreeMap::new(),
            raised_settings: Vec::new(),
        };
        let mut tx = scope.begin(&db).await.expect("begin empty");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        let cleared = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(308),
                device_id: device_id.clone(),
                report: &empty_report,
                compliance_row_ids: &[],
                received_at_ms: T0 + 6000,
            })
            .await
            .expect("commit empty");
        assert_eq!(cleared, CommitPolicyReportOutcome::Accepted { sequence: 6, report_id: empty_id.clone() });
        tx.commit().await.expect("commit empty tx");

        let mut tx = scope.begin_read(&db).await.expect("read after empty");
        let after_report =
            tx.device_policy_report(&device_id, DEFENDER_FAMILY).await.expect("read report").expect("row");
        assert_eq!(after_report.sequence, 6);
        assert_eq!(after_report.policy_sha256, None);
        let after_settings = tx.device_compliance(&device_id, DEFENDER_FAMILY).await.expect("read compliance");
        assert!(after_settings.is_empty(), "empty-cache report must clear prior compliance rows");
        let _ = tx.rollback().await;
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_117_mt_119_policy_authoring_tags_placement_and_revision_locks() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect web");
        let admin_id = id(ADMIN);
        let tenant1_id = id(&fixture_id(1, 0x01));
        let active_dev = id(&fixture_id(1, 6));
        let scope = TenantScope::for_operator(&db, &admin_id, &tenant1_id).await.expect("scope").expect("tenant 1");

        // `bump_tenant_policy_revision` requires exclusive tenant lock (`MT-119`).
        let mut tx = scope.begin(&db).await.expect("begin shared");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("shared"), Some(false));
        assert_eq!(tx.tenant_policy_revision().await.expect("rev"), 0);
        assert_eq!(tx.bump_tenant_policy_revision().await.expect_err("shared rejected").kind(), ErrorKind::LockOrder);
        let _ = tx.rollback().await;

        // Create a second site, two tags, and two devices (one active, one revoked).
        let site_b = new_id(401);
        let tag_a = new_id(402);
        let tag_b = new_id(403);
        let pol_id = new_id(404);
        let assign_site = new_id(405);
        let assign_tag = new_id(406);
        let revoked_dev = new_id(407);

        let mut tx = scope.begin(&db).await.expect("begin setup 1");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        tx.create_site(&site_b, "Branch Office", T0, 500).await.expect("site_b");
        assert!(matches!(
            tx.create_tag(&tag_a, "kiosk", 100, T0, 500).await.expect("tag_a"),
            crate::CreatedTag::Created(_)
        ));
        assert!(matches!(
            tx.create_tag(&tag_b, "finance", 200, T0, 500).await.expect("tag_b"),
            crate::CreatedTag::Created(_)
        ));
        let dup_prio = tx.create_tag(&new_id(408), "other", 100, T0, 500).await.expect("dup prio");
        assert_eq!(dup_prio, crate::CreatedTag::DuplicatePriority);
        let created_pol = tx
            .create_policy_bounded(&pol_id, DEFENDER_FAMILY, "Strict Defender", "{}", &admin_id, T0, 500)
            .await
            .expect("create policy");
        assert!(matches!(created_pol, crate::CreatedPolicy::Created(ref p) if p.version == 1));
        tx.commit().await.expect("commit setup 1");

        let mut tx = scope.begin(&db).await.expect("begin setup 2");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        tx.insert_device(&crate::NewDevice {
            id: revoked_dev.clone(),
            site: site_b.clone(),
            enrollment_token: None,
            public_key: [0x44; 32],
            hostname: Some("revoked-box".to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("24H2".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
            enrolled_ms: T0,
        })
        .await
        .expect("insert revoked_dev");
        tx.commit().await.expect("commit setup 2");

        // Put both active_dev and revoked_dev on tag_a, and move active_dev to site_b + ring canary.
        let mut tx = scope.begin(&db).await.expect("begin place active");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        assert!(tx.lock_device_for_placement(&active_dev).await.expect("lock active").is_some());
        tx.update_device_placement(&active_dev, &site_b, DeviceRing::Canary, &[(new_id(409), tag_a.clone())])
            .await
            .expect("place active");
        tx.commit().await.expect("commit place active");

        let mut tx = scope.begin(&db).await.expect("begin place rev");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        assert!(tx.lock_device_for_placement(&revoked_dev).await.expect("lock rev").is_some());
        tx.update_device_placement(&revoked_dev, &site_b, DeviceRing::Standard, &[(new_id(410), tag_a.clone())])
            .await
            .expect("place rev");
        tx.commit().await.expect("commit place rev");

        let mut tx = scope.begin(&db).await.expect("begin revoke");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("shared"), Some(false));
        tx.revoke_device(&revoked_dev, T0 + 1).await.expect("revoke");
        tx.commit().await.expect("commit revoke");

        // Assign pol_id to BOTH site_b and tag_a (overlapping targets!).
        let mut tx = scope.begin(&db).await.expect("begin assign");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        tx.set_policy_assignment(
            &assign_site,
            &pol_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Site(site_b.clone()),
            &admin_id,
            T0 + 2,
        )
        .await
        .expect("assign site");
        tx.set_policy_assignment(
            &assign_tag,
            &pol_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tag(tag_a.clone()),
            &admin_id,
            T0 + 2,
        )
        .await
        .expect("assign tag");
        assert_eq!(tx.bump_tenant_policy_revision().await.expect("bump"), 1);
        tx.commit().await.expect("commit assign");

        // Deduplicated union lock across overlapping targets returns active_dev once and excludes revoked_dev.
        let mut tx = scope.begin(&db).await.expect("begin union");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        let locked = tx
            .lock_active_devices_for_targets(&[PolicyTarget::Site(site_b.clone()), PolicyTarget::Tag(tag_a.clone())])
            .await
            .expect("union lock");
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].device_id, active_dev);
        // Deleting tag_a cleans up BOTH active and revoked device_tags AND policy_assignments without FK error!
        let deleted = tx.delete_tag_cascade(&tag_a, &id(ADMIN), T0).await.expect("delete tag").expect("deleted");
        assert_eq!(deleted.tag.id, tag_a);
        assert_eq!(deleted.devices_untagged, 2, "must delete device_tags for both active and revoked devices");
        assert_eq!(deleted.assignments_removed, 1);
        tx.commit().await.expect("commit tag delete");

        // Deleting pol_id removes remaining site assignment cleanly in its own transaction.
        let mut tx = scope.begin(&db).await.expect("begin pol delete");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("excl"), Some(false));
        let (deleted_pol, pol_assigns_removed) =
            tx.delete_policy_with_assignments(&pol_id).await.expect("delete pol").expect("deleted");
        assert_eq!(deleted_pol.id, pol_id);
        assert_eq!(pol_assigns_removed, 1);
        tx.commit().await.expect("commit pol delete");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_119_global_policy_place_1_and_place_7_lock_order() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 2).await.expect("connect web");
        let admin_id = id(ADMIN);

        // Locking global policy without place 1 (`platform_state`) is refused with LockOrder.
        let mut tx = crate::PlatformTx::begin(&db).await.expect("begin");
        assert_eq!(
            tx.lock_global_policy(DEFENDER_FAMILY).await.expect_err("requires place 1").kind(),
            ErrorKind::LockOrder
        );
        let _ = tx.rollback().await;

        // Place 1 -> place 7 -> upsert succeeds and increments both version and platform_state.global_policy_version.
        let mut tx = crate::PlatformTx::begin(&db).await.expect("begin ok");
        tx.lock_platform_state().await.expect("place 1");
        let snap1 = tx.lock_global_policy(DEFENDER_FAMILY).await.expect("lock global");
        assert!(snap1.policy.is_none());
        assert_eq!(snap1.global_policy_version, 0);
        let (gp1, gver1) = tx
            .upsert_global_policy(
                &new_id(420),
                DEFENDER_FAMILY,
                r#"{"realtime_protection":{"value":"on","locked":true}}"#,
                &admin_id,
                T0,
            )
            .await
            .expect("insert global");
        assert_eq!(gp1.version, 1);
        assert_eq!(gver1, 1);
        tx.commit().await.expect("commit insert");

        // Second edit without calling `lock_global_policy` first is refused by `require_exclusive(Place::GlobalPolicy)`.
        let mut tx = crate::PlatformTx::begin(&db).await.expect("begin missing place 7");
        tx.lock_platform_state().await.expect("place 1");
        assert_eq!(
            tx.upsert_global_policy(&new_id(421), DEFENDER_FAMILY, "{}", &admin_id, T0 + 1)
                .await
                .expect_err("must lock existing global policy first")
                .kind(),
            ErrorKind::LockOrder
        );
        let _ = tx.rollback().await;

        // Proper lock order updates version 1 -> 2 and global_policy_version 1 -> 2.
        let mut tx = crate::PlatformTx::begin(&db).await.expect("begin update");
        tx.lock_platform_state().await.expect("place 1");
        let snap2 = tx.lock_global_policy(DEFENDER_FAMILY).await.expect("lock global");
        assert_eq!(snap2.policy.as_ref().map(|p| p.version), Some(1));
        let (gp2, gver2) = tx
            .upsert_global_policy(&new_id(422), DEFENDER_FAMILY, "{}", &admin_id, T0 + 2)
            .await
            .expect("update global");
        assert_eq!(gp2.id, gp1.id);
        assert_eq!(gp2.version, 2);
        assert_eq!(gver2, 2);
        tx.commit().await.expect("commit update");

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_121_mt_122_mt_123_builtin_sync_monotonic_save_recompile_check_and_limit_alerts() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let tenant_a = id(&fixture_id(1, 1));
        let dev_a = id(&fixture_id(1, 6));
        sqlx::query("DELETE FROM app.compiled_policies WHERE tenant_id = $1::uuid AND device_id = $2::uuid")
            .bind(tenant_a.as_str())
            .bind(dev_a.as_str())
            .execute(&mut admin)
            .await
            .expect("clear seeded compiled policy");
        let db = Db::connect(&database.web_url(), 2).await.expect("connect web");
        let scope_a = TenantScope::for_device(&db, &dev_a).await.expect("scope").expect("device scope");

        // MT-121.2: sync_builtin_policy_version refuses 0, raises monotonically with GREATEST, and never downgrades.
        assert_eq!(
            crate::cross_tenant::sync_builtin_policy_version(&db, 0).await.expect_err("0 refused").kind(),
            ErrorKind::Invalid
        );
        assert_eq!(crate::cross_tenant::builtin_policy_version(&db).await.expect("read v1"), 1);
        assert_eq!(crate::cross_tenant::sync_builtin_policy_version(&db, 3).await.expect("sync 3"), 3);
        assert_eq!(crate::cross_tenant::sync_builtin_policy_version(&db, 2).await.expect("no downgrade"), 3);
        assert_eq!(crate::cross_tenant::builtin_policy_version(&db).await.expect("still 3"), 3);

        // MT-122.3: save_compiled_policy enforces monotonic (global_policy_version, builtin_policy_version).
        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            tx.lock_device_for_recompile(&dev_a).await.expect("due"),
            crate::RecompileDeviceCheck::Due { global_policy_version: 0, builtin_policy_version: 3 }
        ));
        let doc1 = br#"{"format_version":1}"#;
        let saved = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(501),
                device_id: dev_a.clone(),
                sha256: [0x11; 32],
                document: doc1,
                unsupported_families: &[],
                global_policy_version: 2,
                builtin_policy_version: 3,
                compiled_ms: T0,
            })
            .await
            .expect("save initial");
        assert_eq!(saved.version, 1);
        tx.commit().await.expect("commit");

        // Regression on global_policy_version (1 < 2) or builtin_policy_version (2 < 3) is refused with Invalid.
        for (gv, bv) in [(1, 3), (2, 2)] {
            let mut tx = scope_a.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx.lock_device_for_recompile(&dev_a).await.expect("check");
            let err = tx
                .save_compiled_policy(&SaveCompiledPolicyInput {
                    row_id: new_id(502),
                    device_id: dev_a.clone(),
                    sha256: [0x22; 32],
                    document: doc1,
                    unsupported_families: &[],
                    global_policy_version: gv,
                    builtin_policy_version: bv,
                    compiled_ms: T0 + 1,
                })
                .await
                .expect_err("must refuse version regression");
            assert_eq!(err.kind(), ErrorKind::Invalid);
            let _ = tx.rollback().await;
        }

        // MT-122.3: AlreadyCurrent check + clear_device_policy_lease.
        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            tx.lock_device_for_recompile(&dev_a).await.expect("current"),
            crate::RecompileDeviceCheck::AlreadyCurrent { has_lease: false, .. }
        ));
        tx.set_device_policy_lease(&dev_a).await.expect("set lease");
        tx.commit().await.expect("commit lease");

        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            tx.lock_device_for_recompile(&dev_a).await.expect("current with lease"),
            crate::RecompileDeviceCheck::AlreadyCurrent { has_lease: true, .. }
        ));
        tx.clear_device_policy_lease(&dev_a).await.expect("clear lease");
        tx.commit().await.expect("commit clear");

        // MT-123: policy_compile_limit alert upsert deduplication, notify_due_at preservation, and batch resolution.
        let detail_set = crate::PolicyCompileLimitDetail::SetLimitExceeded {
            family: DEFENDER_FAMILY.to_owned(),
            setting: "exclusion_paths".to_owned(),
            count: 70,
            limit: 64,
            global_policy_version: 2,
            builtin_policy_version: 3,
        };
        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.lock_device_for_recompile(&dev_a).await.expect("lock dev");
        assert!(tx.record_policy_compile_limit_alert(&new_id(510), &dev_a, &detail_set, T0 + 100).await.expect("open"));
        tx.commit().await.expect("commit open alert");

        let detail_doc = crate::PolicyCompileLimitDetail::DocumentTooLarge {
            limit: 262_144,
            global_policy_version: 3,
            builtin_policy_version: 3,
        };
        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.lock_device_for_recompile(&dev_a).await.expect("lock dev");
        assert!(
            !tx.record_policy_compile_limit_alert(&new_id(511), &dev_a, &detail_doc, T0 + 200).await.expect("dedup")
        );
        tx.commit().await.expect("commit dedup alert");

        let (occurrences, notify_ms, detail_text): (i32, Option<i64>, String) = sqlx::query_as(
            "SELECT occurrences, (extract(epoch FROM notify_due_at) * 1000)::bigint, detail::text
             FROM app.alerts
             WHERE tenant_id = $1::uuid AND kind = 'policy_compile_limit'",
        )
        .bind(tenant_a.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("read alert");
        assert_eq!(occurrences, 2);
        assert_eq!(notify_ms, Some((T0 + 100) as i64), "notify_due_at stays at initial open timestamp");
        assert!(detail_text.contains("\"document_too_large\""));
        assert!(!detail_text.contains("\"family\""));

        // Batch resolution resolves open alert and clears notify_due_at + lease_until.
        let mut tx = scope_a.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
        assert_eq!(
            tx.resolve_policy_compile_limit_alerts(std::slice::from_ref(&dev_a), T0 + 300).await.expect("resolve"),
            1
        );
        tx.commit().await.expect("commit resolve");

        let (state, notify_after, lease_after): (String, Option<i64>, Option<i64>) = sqlx::query_as(
            "SELECT state, (extract(epoch FROM notify_due_at) * 1000)::bigint,
                    (extract(epoch FROM lease_until) * 1000)::bigint
             FROM app.alerts
             WHERE tenant_id = $1::uuid AND kind = 'policy_compile_limit'",
        )
        .bind(tenant_a.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("read resolved alert");
        assert_eq!(state, "resolved");
        assert_eq!(notify_after, None);
        assert_eq!(lease_after, None);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_127_df_65_compliance_matrix_rollups_staleness_and_x_sa_guards() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect web");

        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let dev1 = id(&fixture_id(1, 6));
        let tenant2 = id(&fixture_id(2, 1));
        let site2 = id(&fixture_id(2, 2));
        let dev2 = id(&fixture_id(2, 6));
        let admin_id = id(ADMIN);
        let admin_session = id(ADMIN_SESSION);

        let sample_obs = || DefenderReportObservation {
            running_mode: DefenderRunningMode::Active,
            raw_running_mode: Some("Normal".to_owned()),
            disable_antispyware_gpo: Some(false),
            tamper_protected: Some(true),
            tamper_protection_source: Some("Signatures".to_owned()),
            signature_age_hours: Some(3),
            signature_never_updated: false,
            signature_version: Some("1.421.100.0".to_owned()),
            product_version: Some("4.18.26110.10".to_owned()),
            engine_version: Some("1.1.26110.10".to_owned()),
            managed_defender_product_type: Some(0),
            controlled_configuration_state: None,
            security_center_available: Some(true),
            registered_antivirus: Vec::new(),
            unmanaged_asr_rules: BTreeMap::new(),
            unlisted_exclusions: BTreeMap::new(),
        };

        // Save compiled policy on dev1 with custom drift_interval_minutes = 15 (33 min stale threshold).
        let compiled_doc_15 = br#"{"families":{"defender":{"settings":{"drift_interval_minutes":{"value":15}}}}}"#;
        let hash1 = [0x44u8; 32];
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("scope1").expect("dev1");
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.lock_device_for_recompile(&dev1).await.expect("lock dev1");
        tx.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(700),
            device_id: dev1.clone(),
            sha256: hash1,
            document: compiled_doc_15,
            unsupported_families: &[],
            global_policy_version: 0,
            builtin_policy_version: 1,
            compiled_ms: T0,
        })
        .await
        .expect("save compiled dev1");

        // Commit a policy report with compliant + managed_elsewhere(group_policy) + not_enforced(server_opt_in).
        let mut settings = BTreeMap::new();
        settings.insert(
            "realtime_protection".to_owned(),
            PolicySettingReport {
                state: ComplianceState::Compliant,
                reason: None,
                owner: None,
                desired: Some(Value::Str("on".to_owned())),
                actual: Some(Value::Str("on".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );
        settings.insert(
            "cloud_block_level".to_owned(),
            PolicySettingReport {
                state: ComplianceState::ManagedElsewhere,
                reason: None,
                owner: Some(PolicyOwner::GroupPolicy),
                desired: Some(Value::Str("high".to_owned())),
                actual: Some(Value::Str("default".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );
        settings.insert(
            "network_protection".to_owned(),
            PolicySettingReport {
                state: ComplianceState::NotEnforced,
                reason: Some("server_opt_in".to_owned()),
                owner: None,
                desired: Some(Value::Str("audit".to_owned())),
                actual: Some(Value::Str("off".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );
        let report1 = PolicyReport {
            report_id: new_id(701),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(Sha256Hex(hash1)),
            collected_at_ms: T0,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            defender: Some(sample_obs()),
            settings,
            raised_settings: Vec::new(),
        };
        let ids1 = [new_id(702), new_id(703), new_id(704)];
        let outcome = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(705),
                device_id: dev1.clone(),
                report: &report1,
                compliance_row_ids: &ids1,
                received_at_ms: T0,
            })
            .await
            .expect("commit report1");
        assert!(matches!(outcome, CommitPolicyReportOutcome::Accepted { sequence: 2, .. }), "got {outcome:?}");
        tx.commit().await.expect("commit dev1");

        // Verify drift_interval_minutes = 15 and all pre-aggregated counts stored cleanly.
        let mut rtx = scope1.begin_read(&db).await.expect("read");
        let detail = rtx.device_defender_compliance_detail(&dev1).await.expect("detail").expect("found");
        assert_eq!(detail.drift_interval_minutes, 15);
        let m = detail.report_metrics.expect("metrics");
        assert_eq!(m.settings_total, 3);
        assert_eq!(m.df56_counts.compliant, 1);
        assert_eq!(m.df56_counts.managed_elsewhere, 1);
        assert_eq!(m.df56_counts.not_enforced, 1);
        assert!(!m.has_blocking_not_enforced);
        assert!(!m.has_observation_only);
        assert_eq!(m.owners, vec![PolicyOwner::GroupPolicy]);
        assert_eq!(m.differing_count, 2);

        // At T0 + 33m - 1ms (1_979_999 ms): dev1 is fresh (`failing` due to managed_elsewhere); at T0 + 33m: `stale`.
        let sum_fresh = rtx.defender_compliance_summary(T0 + 1_979_999, None, false).await.expect("sum").expect("some");
        assert_eq!(sum_fresh.totals.total_devices, 1);
        assert_eq!(sum_fresh.totals.failing, 1);
        assert_eq!(sum_fresh.totals.stale, 0);
        assert_eq!(sum_fresh.totals.df56.managed_elsewhere, 1);

        let sum_stale = rtx.defender_compliance_summary(T0 + 1_980_000, None, false).await.expect("sum").expect("some");
        assert_eq!(sum_stale.totals.total_devices, 1);
        assert_eq!(sum_stale.totals.failing, 0);
        assert_eq!(sum_stale.totals.stale, 1);
        assert_eq!(sum_stale.totals.df56.managed_elsewhere, 0, "stale devices excluded from current DF-56 counts");

        // Foreign site_id returns None.
        assert!(rtx.defender_compliance_summary(T0, Some(&site2), false).await.expect("foreign site").is_none());
        drop(rtx);

        // Non-super_admin calling x_sa_* directly gets 42501.
        let non_sa = id(&fixture_id(1, 0x05));
        let mut web = sqlx::postgres::PgConnection::connect(&database.web_url()).await.expect("web conn");
        let denied = sqlx::query("SELECT * FROM app.x_sa_defender_compliance_summary($1::uuid, now(), NULL, NULL)")
            .bind(non_sa.as_str())
            .fetch_all(&mut web)
            .await
            .expect_err("non-super_admin must be denied");
        assert_eq!(sqlstate(&denied), "42501");

        // Invalid enum / empty array validation.
        let bad_status = sqlx::query(
            "SELECT * FROM app.x_sa_defender_compliance_devices($1::uuid, now(), NULL, NULL, 'bogus', NULL, NULL, NULL, NULL, 10)",
        )
        .bind(admin_id.as_str())
        .fetch_all(&mut web)
        .await
        .expect_err("bad status");
        assert_eq!(sqlstate(&bad_status), "22023");

        let empty_diffs =
            sqlx::query("SELECT * FROM app.x_sa_defender_compliance_diffs($1::uuid, '{}'::uuid[], '{}'::uuid[])")
                .bind(admin_id.as_str())
                .fetch_all(&mut web)
                .await
                .expect("empty array returns 0 rows");
        assert!(empty_diffs.is_empty());
        web.close().await.expect("close web");

        // super_admin P0002 (unknown tenant) returns Ok(None) and writes ZERO super_admin.view audit entries (MT-94).
        let mut ptx = crate::PlatformTx::begin(&db).await.expect("ptx");
        let locked = ptx.lock_actor(&admin_id, &admin_session).await.expect("lock actor").expect("session");
        let view = crate::SuperAdminView::from_locked_session(&locked).expect("sa view");
        let missing = ptx
            .sa_defender_compliance_matrix(
                &view,
                &crate::cross_tenant::SaComplianceMatrixQuery {
                    tenant_id: Some(&new_id(999)),
                    limit: 100,
                    ..Default::default()
                },
                T0 + 1_000,
            )
            .await
            .expect("p0002 -> None");
        assert!(missing.is_none());
        ptx.commit().await.expect("commit empty");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            0,
            "404 scope check must write zero super_admin.view audit entries"
        );

        // Valid super_admin fleet call sees both tenants (dev1 failing; dev2 seeded report is stale against fixture compiled policy) and writes 1 super_admin.view.
        let mut ptx = crate::PlatformTx::begin(&db).await.expect("ptx");
        let locked = ptx.lock_actor(&admin_id, &admin_session).await.expect("lock actor").expect("session");
        let view = crate::SuperAdminView::from_locked_session(&locked).expect("sa view");
        let matrix = ptx
            .sa_defender_compliance_matrix(
                &view,
                &crate::cross_tenant::SaComplianceMatrixQuery { limit: 100, ..Default::default() },
                T0 + 1_000,
            )
            .await
            .expect("matrix")
            .expect("some");
        ptx.commit().await.expect("commit matrix");
        assert_eq!(matrix.summary.totals.total_devices, 2);
        assert_eq!(matrix.summary.totals.failing, 1);
        assert_eq!(matrix.summary.totals.stale + matrix.summary.totals.unknown, 1);
        assert_eq!(matrix.devices.len(), 2);
        assert_eq!(matrix.diffs.len(), 2, "only the 2 non-compliant/non-applicable settings on dev1");
        assert_eq!(
            count(&mut admin, "SELECT count(*) FROM app.platform_audit_events WHERE action = 'super_admin.view'").await,
            1
        );

        // Empty-cache report resets all 14 pre-aggregated columns cleanly (`ON CONFLICT DO UPDATE`, MT-127.1).
        let empty_report = PolicyReport {
            report_id: new_id(710),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: None,
            collected_at_ms: T0 + 2_000,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            defender: Some(sample_obs()),
            settings: BTreeMap::new(),
            raised_settings: Vec::new(),
        };
        let mut tx = scope1.begin(&db).await.expect("tx empty");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        tx.commit_policy_report(&CommitPolicyReportInput {
            report_row_id: new_id(711),
            device_id: dev1.clone(),
            report: &empty_report,
            compliance_row_ids: &[],
            received_at_ms: T0 + 2_000,
        })
        .await
        .expect("commit empty report");
        tx.commit().await.expect("commit");
        let mut rtx = scope1.begin_read(&db).await.expect("read after empty");
        let d_after = rtx.device_defender_compliance_detail(&dev1).await.expect("detail").expect("some");
        let m_after = d_after.report_metrics.expect("metrics");
        assert_eq!(m_after.settings_total, 0);
        assert_eq!(m_after.differing_count, 0);
        assert!(m_after.owners.is_empty());
        assert_eq!(
            rtx.defender_compliance_summary(T0 + 3_000, Some(&site1), false)
                .await
                .expect("sum")
                .expect("some")
                .totals
                .unknown,
            1
        );
        drop(rtx);

        let _ = (tenant1, tenant2, dev2);

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_129_compliance_matrix_query_plans_at_2500_devices() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        let admin_id = id(ADMIN);

        // Seed 1 super_admin, 5 tenants × 5 sites = 25 sites, 2,500 devices, 2,500 compiled_policies,
        // 2,300 device_policy_reports (200 unknown), and 2,300 * 41 = 94,300 app.compliance rows!
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.operators (id, email, display_name, is_super_admin, created_at)
                 VALUES ('{admin_id}', 'sa@example.test', 'Admin', true, '2027-01-15T08:00:00Z');
                 INSERT INTO app.tenants (id, name, created_at)
                 SELECT ('10000000-0000-4000-8000-' || lpad(to_hex(t), 12, '0'))::uuid,
                        'Tenant ' || t, '2027-01-15T08:00:00Z'
                 FROM generate_series(1, 5) AS t;
                 INSERT INTO app.sites (id, tenant_id, name, created_at)
                 SELECT ('20000000-0000-4000-8000-' || lpad(to_hex((t - 1) * 5 + s), 12, '0'))::uuid,
                        ('10000000-0000-4000-8000-' || lpad(to_hex(t), 12, '0'))::uuid,
                        'Site ' || t || '-' || s, '2027-01-15T08:00:00Z'
                 FROM generate_series(1, 5) AS t, generate_series(1, 5) AS s;
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, os_family, arch, agent_version, ring, connected, presence_epoch, last_seen_at)
                 SELECT ('30000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid,
                        ('10000000-0000-4000-8000-' || lpad(to_hex(((n - 1) % 5) + 1), 12, '0'))::uuid,
                        ('20000000-0000-4000-8000-' || lpad(to_hex((((n - 1) % 5) * 5) + (((n - 1) / 5) % 5) + 1), 12, '0'))::uuid,
                        '2027-01-15T08:00:00Z',
                        'ws-' || lpad(n::text, 4, '0'),
                        'windows', 'x86_64', '0.1.0', 'standard',
                        true, (SELECT presence_epoch FROM app.platform_state WHERE singleton), '2027-01-15T09:00:00Z'
                 FROM generate_series(1, 2500) AS n;
                 INSERT INTO app.compiled_policies (id, tenant_id, device_id, version, sha256, document, global_policy_version, builtin_policy_version, compiled_at, drift_interval_minutes)
                 SELECT ('40000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid,
                        d.tenant_id, d.id, 1, decode(repeat('aa', 32), 'hex'), '{{}}'::bytea, 0, 1, '2027-01-15T08:00:00Z', 30
                 FROM app.devices AS d
                 JOIN generate_series(1, 2500) AS n ON d.id = ('30000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid;
                 INSERT INTO app.device_policy_reports
                     (id, tenant_id, device_id, family, report_id, sequence, schema_version, policy_sha256, summary,
                      collected_at, time_source, received_at, settings_total,
                      cnt_not_applicable, cnt_not_enforced, cnt_defender_off, cnt_managed_elsewhere,
                      cnt_not_auditable, cnt_error, cnt_compliant, cnt_repaired, cnt_drift,
                      has_blocking_not_enforced, has_observation_only, owners, differing_count)
                 SELECT ('50000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid,
                        d.tenant_id, d.id, 'defender',
                        ('60000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid,
                        1, '1.0', decode(repeat('aa', 32), 'hex'),
                        '{{\"running_mode\":\"active\",\"tamper_protected\":true,\"signature_age_hours\":4,\"signature_never_updated\":false}}'::jsonb,
                        CASE WHEN n % 10 = 0 THEN '2027-01-15T07:00:00Z'::timestamptz ELSE '2027-01-15T08:55:00Z'::timestamptz END,
                        'server_estimate',
                        CASE WHEN n % 10 = 0 THEN '2027-01-15T07:00:00Z'::timestamptz ELSE '2027-01-15T08:55:00Z'::timestamptz END,
                        41,
                        2, 0,
                        CASE WHEN n % 20 = 1 THEN 1 ELSE 0 END,
                        CASE WHEN n % 20 = 2 THEN 1 ELSE 0 END,
                        0, 0,
                        CASE WHEN n % 20 IN (1, 2, 3) THEN 38 ELSE 39 END,
                        0,
                        CASE WHEN n % 20 = 3 THEN 1 ELSE 0 END,
                        false, false,
                        CASE WHEN n % 20 = 2 THEN ARRAY['group_policy']::text[] ELSE '{{}}'::text[] END,
                        CASE WHEN n % 20 IN (1, 2, 3) THEN 1 ELSE 0 END
                 FROM app.devices AS d
                 JOIN generate_series(1, 2300) AS n ON d.id = ('30000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid;
                 INSERT INTO app.compliance (id, tenant_id, device_id, family, setting, state, owner, desired, actual, reported_at)
                 SELECT md5(d.id::text || ':' || k)::uuid,
                        d.tenant_id, d.id, 'defender', 'setting_' || lpad(k::text, 2, '0'),
                        CASE
                            WHEN k <= 2 THEN 'not_applicable'
                            WHEN k = 3 AND n % 20 = 1 THEN 'defender_off'
                            WHEN k = 3 AND n % 20 = 2 THEN 'managed_elsewhere'
                            WHEN k = 3 AND n % 20 = 3 THEN 'drift'
                            ELSE 'compliant'
                        END,
                        CASE WHEN k = 3 AND n % 20 = 2 THEN 'group_policy' ELSE NULL END,
                        '\"on\"'::jsonb,
                        CASE WHEN k = 3 AND n % 20 IN (1, 2, 3) THEN '\"off\"'::jsonb ELSE '\"on\"'::jsonb END,
                        '2027-01-15T08:55:00Z'::timestamptz
                 FROM app.devices AS d
                 JOIN generate_series(1, 2300) AS n ON d.id = ('30000000-0000-4000-8000-' || lpad(to_hex(n), 12, '0'))::uuid
                 CROSS JOIN generate_series(1, 41) AS k;
                 ANALYZE app.tenants, app.sites, app.devices, app.compiled_policies, app.device_policy_reports, app.compliance;"
            ),
        )
        .await;

        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.devices").await, 2500);
        assert_eq!(count(&mut admin, "SELECT count(*) FROM app.compliance").await, 94_300);

        let mut web = sqlx::postgres::PgConnection::connect(&database.web_url()).await.expect("web conn");

        let summary_start = std::time::Instant::now();
        let summary_rows = sqlx::query(
            "SELECT * FROM app.x_sa_defender_compliance_summary($1::uuid, '2027-01-15T09:00:00Z'::timestamptz, NULL, NULL)",
        )
        .bind(admin_id.as_str())
        .fetch_all(&mut web)
        .await
        .expect("summary");
        let summary_ms = summary_start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(summary_rows.len(), 26, "1 total row + 25 site rows");

        let dev_start = std::time::Instant::now();
        let dev_rows = sqlx::query(
            "SELECT * FROM app.x_sa_defender_compliance_devices($1::uuid, '2027-01-15T09:00:00Z'::timestamptz, NULL, NULL, 'failing', NULL, NULL, NULL, NULL, 100)",
        )
        .bind(admin_id.as_str())
        .fetch_all(&mut web)
        .await
        .expect("devices");
        let dev_ms = dev_start.elapsed().as_secs_f64() * 1000.0;
        assert_eq!(dev_rows.len(), 100);

        // Verify EXPLAIN (ANALYZE, BUFFERS) on the diffs query uses `compliance_tenant_device_differing`.
        let explain_diffs: Vec<(String,)> = sqlx::query_as(
            "EXPLAIN (ANALYZE, BUFFERS)
             SELECT c.tenant_id, c.device_id, c.setting, c.state, c.reason, c.owner, c.desired::text, c.actual::text, c.unmet_dependencies::text
             FROM app.devices AS d
             JOIN app.compliance AS c
               ON c.tenant_id = d.tenant_id AND c.device_id = d.id
              AND c.family = 'defender' AND c.state NOT IN ('compliant', 'not_applicable')
             WHERE d.tenant_id = '10000000-0000-4000-8000-000000000001'::uuid
               AND d.id = ANY(ARRAY[
                   '30000000-0000-4000-8000-000000000001'::uuid,
                   '30000000-0000-4000-8000-000000000006'::uuid,
                   '30000000-0000-4000-8000-00000000000b'::uuid
               ])
             ORDER BY c.device_id ASC, c.setting ASC",
        )
        .fetch_all(&mut admin)
        .await
        .expect("explain diffs");
        let plan_text: String = explain_diffs.into_iter().map(|(line,)| line).collect::<Vec<_>>().join("\n");
        eprintln!(
            "MT-129 2,500-device timings: summary={summary_ms:.2} ms, failing_page_100={dev_ms:.2} ms\nDiffs plan:\n{plan_text}"
        );
        assert!(
            plan_text.contains("compliance_tenant_device_differing"),
            "diffs query must use partial index compliance_tenant_device_differing:\n{plan_text}"
        );
        assert!(summary_ms < 5000.0, "summary query took {summary_ms:.2} ms");
        assert!(dev_ms < 5000.0, "device page query took {dev_ms:.2} ms");

        web.close().await.expect("close web");
        database.destroy().await;
    });
}

#[test]
fn mt_127_df_65_q_264_offline_buffered_persistence_and_cross_classifier_parity() {
    run(async {
        let Some((database, admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("connect web");

        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let dev1 = id(&fixture_id(1, 6));
        let admin_id = id(ADMIN);
        let admin_session = id(ADMIN_SESSION);
        let scope1 = TenantScope::for_device(&db, &dev1).await.expect("scope1").expect("dev1");

        let sample_obs = || DefenderReportObservation {
            running_mode: DefenderRunningMode::Active,
            raw_running_mode: Some("Normal".to_owned()),
            disable_antispyware_gpo: Some(false),
            tamper_protected: Some(true),
            tamper_protection_source: Some("ATP".to_owned()),
            signature_age_hours: Some(1),
            signature_never_updated: false,
            signature_version: None,
            product_version: None,
            engine_version: None,
            managed_defender_product_type: Some(6),
            controlled_configuration_state: None,
            security_center_available: Some(true),
            registered_antivirus: Vec::new(),
            unmanaged_asr_rules: BTreeMap::new(),
            unlisted_exclusions: BTreeMap::new(),
        };

        let doc_15m =
            br#"{"families":{"defender":{"schema_version":1,"settings":{"drift_interval_minutes":{"value":15}}}}}"#;
        let hash1 = [0x91; 32];
        let hash_other = [0x92; 32];
        let mut tx = scope1.begin(&db).await.expect("tx compile");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.lock_device_for_recompile(&dev1).await.expect("lock dev1");
        tx.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(800),
            device_id: dev1.clone(),
            document: doc_15m,
            sha256: hash1,
            unsupported_families: &[],
            global_policy_version: 0,
            builtin_policy_version: 1,
            compiled_ms: T0,
        })
        .await
        .expect("save compiled");

        let mut compliant_settings = BTreeMap::new();
        compliant_settings.insert(
            "realtime_protection".to_owned(),
            PolicySettingReport {
                state: ComplianceState::Compliant,
                reason: None,
                owner: None,
                desired: Some(Value::Str("on".to_owned())),
                actual: Some(Value::Str("on".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );

        // 1. Commit a fresh-aged synchronized report collected offline (`collected_offline = true`, age = 60s < 33m).
        let rep_offline_id = new_id(801);
        let rep_offline = PolicyReport {
            report_id: rep_offline_id.clone(),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(Sha256Hex(hash1)),
            collected_at_ms: T0,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: true,
            defender: Some(sample_obs()),
            settings: compliant_settings.clone(),
            raised_settings: Vec::new(),
        };
        let out = tx
            .commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(802),
                device_id: dev1.clone(),
                report: &rep_offline,
                compliance_row_ids: &[new_id(803)],
                received_at_ms: T0 + 60_000,
            })
            .await
            .expect("commit offline report");
        assert_eq!(out, CommitPolicyReportOutcome::Accepted { sequence: 2, report_id: rep_offline_id.clone() });
        tx.commit().await.expect("commit tx1");

        // Verify stored `collected_offline = true` and exact parity across tenant summary/sites/devices,
        // `x_sa_*` summary/sites/devices, and `device_defender_compliance_detail` at `T0 + 61_000` (< 33m).
        let eval_ms = T0 + 61_000;
        let mut rtx = scope1.begin_read(&db).await.expect("read");
        let stored = rtx.device_policy_report(&dev1, DEFENDER_FAMILY).await.expect("stored").expect("some");
        assert!(stored.collected_offline);
        let detail = rtx.device_defender_compliance_detail(&dev1).await.expect("detail").expect("some");
        assert!(detail.report.as_ref().expect("report").collected_offline);

        let t_sum = rtx.defender_compliance_summary(eval_ms, Some(&site1), false).await.expect("t_sum").expect("some");
        assert_eq!(t_sum.totals.compliant, 0);
        assert_eq!(t_sum.totals.stale, 1);
        assert_eq!(t_sum.totals.df56.compliant, 0);
        assert_eq!(t_sum.sites[0].counts.compliant, 0);
        assert_eq!(t_sum.sites[0].counts.stale, 1);
        assert_eq!(t_sum.sites[0].counts.df56.compliant, 0);

        let t_devs = rtx
            .defender_compliance_devices(
                &crate::compliance::ComplianceDevicesQuery {
                    now_ms: eval_ms,
                    site_id: Some(&site1),
                    status: None,
                    df56_state: None,
                    owner: None,
                    query: None,
                    after: None,
                    limit: 100,
                },
                false,
            )
            .await
            .expect("t_devs");
        assert_eq!(t_devs.len(), 1);
        assert_eq!(t_devs[0].status, ownrmm_proto::api::ComplianceStatus::Stale);
        assert_eq!(t_devs[0].stale_reason, Some(ownrmm_proto::api::ComplianceStaleReason::OfflineBuffered));
        assert!(t_devs[0].policy_sha256_matches);
        drop(rtx);

        let mut ptx = crate::PlatformTx::begin(&db).await.expect("ptx");
        let locked = ptx.lock_actor(&admin_id, &admin_session).await.expect("lock").expect("session");
        let view = crate::SuperAdminView::from_locked_session(&locked).expect("sa view");
        let sa = ptx
            .sa_defender_compliance_matrix(
                &view,
                &crate::cross_tenant::SaComplianceMatrixQuery {
                    tenant_id: Some(&tenant1),
                    site_id: Some(&site1),
                    limit: 100,
                    ..Default::default()
                },
                eval_ms,
            )
            .await
            .expect("sa")
            .expect("some");
        ptx.commit().await.expect("commit sa");
        assert_eq!(sa.summary.totals.compliant, 0);
        assert_eq!(sa.summary.totals.stale, 1);
        assert_eq!(sa.summary.totals.df56.compliant, 0);
        assert_eq!(sa.summary.sites[0].counts.compliant, 0);
        assert_eq!(sa.summary.sites[0].counts.stale, 1);
        assert_eq!(sa.summary.sites[0].counts.df56.compliant, 0);
        assert_eq!(sa.devices[0].status, ownrmm_proto::api::ComplianceStatus::Stale);
        assert_eq!(sa.devices[0].stale_reason, Some(ownrmm_proto::api::ComplianceStaleReason::OfflineBuffered));
        assert!(sa.devices[0].policy_sha256_matches);

        // Precedence checks on the same offline-buffered row:
        // - At `T0 + 1_980_000` (observation expired, receipt fresh since received at T0 + 60_000): `observation_expired` beats `offline_buffered`.
        let obs_exp_ms = T0 + 1_980_000;
        let mut rtx = scope1.begin_read(&db).await.expect("read obs_exp");
        let t_obs = rtx
            .defender_compliance_devices(
                &crate::compliance::ComplianceDevicesQuery {
                    now_ms: obs_exp_ms,
                    site_id: Some(&site1),
                    status: None,
                    df56_state: None,
                    owner: None,
                    query: None,
                    after: None,
                    limit: 100,
                },
                false,
            )
            .await
            .expect("t_obs");
        assert_eq!(t_obs[0].stale_reason, Some(ownrmm_proto::api::ComplianceStaleReason::ObservationExpired));
        drop(rtx);

        // - Policy hash mismatch on an offline-buffered row: `offline_buffered` (Rule 4) beats `policy_superseded` (Rule 5).
        let rep_offline_mismatch = PolicyReport {
            report_id: new_id(804),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(Sha256Hex(hash_other)),
            collected_at_ms: T0,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: true,
            defender: Some(sample_obs()),
            settings: compliant_settings.clone(),
            raised_settings: Vec::new(),
        };
        let mut tx = scope1.begin(&db).await.expect("tx mismatch");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        tx.commit_policy_report(&CommitPolicyReportInput {
            report_row_id: new_id(805),
            device_id: dev1.clone(),
            report: &rep_offline_mismatch,
            compliance_row_ids: &[new_id(806)],
            received_at_ms: T0 + 60_000,
        })
        .await
        .expect("commit mismatch");
        tx.commit().await.expect("commit");
        let mut rtx = scope1.begin_read(&db).await.expect("read mismatch");
        let t_mm = rtx
            .defender_compliance_devices(
                &crate::compliance::ComplianceDevicesQuery {
                    now_ms: eval_ms,
                    site_id: Some(&site1),
                    status: None,
                    df56_state: None,
                    owner: None,
                    query: None,
                    after: None,
                    limit: 100,
                },
                false,
            )
            .await
            .expect("t_mm");
        assert_eq!(t_mm[0].stale_reason, Some(ownrmm_proto::api::ComplianceStaleReason::OfflineBuffered));
        assert!(!t_mm[0].policy_sha256_matches);
        drop(rtx);

        // 2. Fresh connected report (`collected_offline = false`, sequence 4) resets `collected_offline` via
        //    `ON CONFLICT DO UPDATE` and restores `compliant` + `df56.compliant = 1` across both SQL paths.
        let rep_online = PolicyReport {
            report_id: new_id(807),
            sequence: 4,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(Sha256Hex(hash1)),
            collected_at_ms: eval_ms,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            defender: Some(sample_obs()),
            settings: compliant_settings,
            raised_settings: Vec::new(),
        };
        let mut tx = scope1.begin(&db).await.expect("tx online");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        tx.commit_policy_report(&CommitPolicyReportInput {
            report_row_id: new_id(808),
            device_id: dev1.clone(),
            report: &rep_online,
            compliance_row_ids: &[new_id(809)],
            received_at_ms: eval_ms,
        })
        .await
        .expect("commit online");
        tx.commit().await.expect("commit");

        let mut rtx = scope1.begin_read(&db).await.expect("read online");
        assert!(
            !rtx.device_policy_report(&dev1, DEFENDER_FAMILY).await.expect("stored").expect("some").collected_offline
        );
        let t_sum2 =
            rtx.defender_compliance_summary(eval_ms + 1_000, Some(&site1), false).await.expect("t_sum2").expect("some");
        assert_eq!(t_sum2.totals.compliant, 1);
        assert_eq!(t_sum2.totals.stale, 0);
        assert_eq!(t_sum2.totals.df56.compliant, 1);
        drop(rtx);

        let mut ptx = crate::PlatformTx::begin(&db).await.expect("ptx2");
        let locked = ptx.lock_actor(&admin_id, &admin_session).await.expect("lock").expect("session");
        let view = crate::SuperAdminView::from_locked_session(&locked).expect("sa view");
        let sa2 = ptx
            .sa_defender_compliance_matrix(
                &view,
                &crate::cross_tenant::SaComplianceMatrixQuery {
                    tenant_id: Some(&tenant1),
                    site_id: Some(&site1),
                    limit: 100,
                    ..Default::default()
                },
                eval_ms + 1_000,
            )
            .await
            .expect("sa2")
            .expect("some");
        ptx.commit().await.expect("commit sa2");
        assert_eq!(sa2.summary.totals.compliant, 1);
        assert_eq!(sa2.summary.totals.stale, 0);
        assert_eq!(sa2.summary.totals.df56.compliant, 1);
        assert_eq!(sa2.devices[0].status, ownrmm_proto::api::ComplianceStatus::Compliant);
        assert_eq!(sa2.devices[0].stale_reason, None);

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}

/// `PR-175.4`, `MT-114.3`, `MT-122.3`: under `READ COMMITTED`, `record_policy_ack`, `lock_device_for_recompile`,
/// and `record_hello_policy` must read `app.compiled_policies` AFTER waiting on `app.devices FOR NO KEY UPDATE`,
/// never from a stale pre-wait statement snapshot.
#[test]
fn pr_175_4_mt_114_3_mt_122_3_locked_reads_see_post_wait_compiled_policy() {
    use ownrmm_proto::channel::{PolicyAck, PolicyRefusal};

    use crate::{RecompileDeviceCheck, RecordPolicyAckOutcome};

    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let tenant1 = id(&fixture_id(1, 1));
        let dev1 = id(&fixture_id(1, 6));
        let admin_id = id(ADMIN);
        let scope1 = TenantScope::for_operator(&db, &admin_id, &tenant1).await.expect("scope").expect("found");

        let hash1 = [0x11u8; 32];
        let hash2 = [0x22u8; 32];
        let hello_hash = [0x33u8; 32];
        let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);

        // Seed initial hello + compiled policy H1 at global_policy_version = 1, builtin_policy_version = 1.
        let mut init = scope1.begin(&db).await.expect("init");
        assert_eq!(init.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = init.record_hello_policy(&dev1, &schemas, None, hello_hash).await.expect("hello init");
        init.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(901),
            device_id: dev1.clone(),
            sha256: hash1,
            document: b"{}",
            unsupported_families: &[],
            global_policy_version: 1,
            builtin_policy_version: 1,
            compiled_ms: T0,
        })
        .await
        .expect("save H1");
        init.commit().await.expect("commit init");

        // Bump global_policy_version to 2 so H1 is behind platform_state.
        must(&mut admin, "UPDATE app.platform_state SET global_policy_version = 2").await;

        async fn wait_for_device_lock(admin: &mut sqlx::PgConnection) {
            let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
            while count(admin, "SELECT count(*) FROM pg_locks WHERE NOT granted").await == 0 {
                assert!(tokio::time::Instant::now() < deadline, "waiter never blocked on device row lock");
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        }

        // 1. `record_policy_ack`: Tx1 locks device, saves H2, commits while Tx2 blocks on `record_policy_ack(H1, refused)`.
        //    Tx2 MUST see H2 (StaleRefused) and leave `policy_refused_sha256` NULL.
        let mut tx1 = scope1.begin(&db).await.expect("tx1");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("t1"), Some(false));
        assert!(matches!(tx1.lock_device_for_recompile(&dev1).await.expect("lock1"), RecompileDeviceCheck::Due { .. }));

        let db_ack = db.clone();
        let scope_ack = scope1.clone();
        let dev_ack = dev1.clone();
        let ack_task = tokio::spawn(async move {
            let mut tx2 = scope_ack.begin(&db_ack).await.expect("tx2");
            assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("t2"), Some(false));
            let outcome = tx2
                .record_policy_ack(&dev_ack, &PolicyAck::rejected(Sha256Hex(hash1), PolicyRefusal::Invalid))
                .await
                .expect("ack");
            tx2.commit().await.expect("commit tx2");
            outcome
        });
        wait_for_device_lock(&mut admin).await;

        tx1.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(902),
            device_id: dev1.clone(),
            sha256: hash2,
            document: b"{}",
            unsupported_families: &[],
            global_policy_version: 2,
            builtin_policy_version: 1,
            compiled_ms: T0 + 1000,
        })
        .await
        .expect("save H2");
        tx1.commit().await.expect("commit tx1");

        let ack_outcome = ack_task.await.expect("ack join");
        assert_eq!(
            ack_outcome,
            RecordPolicyAckOutcome::StaleRefused,
            "record_policy_ack must read post-wait compiled sha256 H2, not stale pre-wait H1"
        );
        let refused_count = count(
            &mut admin,
            &format!("SELECT count(*) FROM app.devices WHERE id = '{dev1}' AND policy_refused_sha256 IS NOT NULL"),
        )
        .await;
        assert_eq!(refused_count, 0, "stale refusal must not overwrite policy_refused_sha256");

        // 2. `lock_device_for_recompile`: bump global_policy_version to 3; Tx1 saves v3 while Tx2 blocks on device lock.
        //    Tx2 MUST see AlreadyCurrent, not Due.
        must(&mut admin, "UPDATE app.platform_state SET global_policy_version = 3").await;
        let mut tx1 = scope1.begin(&db).await.expect("tx1 rec");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("t1 rec"), Some(false));
        assert!(matches!(
            tx1.lock_device_for_recompile(&dev1).await.expect("lock1 rec"),
            RecompileDeviceCheck::Due { .. }
        ));

        let db_rec = db.clone();
        let scope_rec = scope1.clone();
        let dev_rec = dev1.clone();
        let rec_task = tokio::spawn(async move {
            let mut tx2 = scope_rec.begin(&db_rec).await.expect("tx2 rec");
            assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("t2 rec"), Some(false));
            let check = tx2.lock_device_for_recompile(&dev_rec).await.expect("lock2 rec");
            let _ = tx2.rollback().await;
            check
        });
        wait_for_device_lock(&mut admin).await;

        tx1.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(903),
            device_id: dev1.clone(),
            sha256: [0x44u8; 32],
            document: b"{}",
            unsupported_families: &[],
            global_policy_version: 3,
            builtin_policy_version: 1,
            compiled_ms: T0 + 2000,
        })
        .await
        .expect("save v3");
        tx1.commit().await.expect("commit v3");

        let rec_check = rec_task.await.expect("rec join");
        assert!(
            matches!(rec_check, RecompileDeviceCheck::AlreadyCurrent { global_policy_version: 3, .. }),
            "lock_device_for_recompile must see post-wait v3 as AlreadyCurrent, got {rec_check:?}"
        );

        // 3. `record_hello_policy`: bump global_policy_version to 4; Tx1 saves v4 while Tx2 blocks in `record_hello_policy`.
        //    Tx2 MUST see `needs_compile == false`.
        must(&mut admin, "UPDATE app.platform_state SET global_policy_version = 4").await;
        let mut tx1 = scope1.begin(&db).await.expect("tx1 hello");
        assert_eq!(tx1.lock_tenant(Hold::Shared).await.expect("t1 hello"), Some(false));
        assert!(matches!(
            tx1.lock_device_for_recompile(&dev1).await.expect("lock1 hello"),
            RecompileDeviceCheck::Due { .. }
        ));

        let db_hello = db.clone();
        let scope_hello = scope1.clone();
        let dev_hello = dev1.clone();
        let schemas_hello = schemas.clone();
        let hello_task = tokio::spawn(async move {
            let mut tx2 = scope_hello.begin(&db_hello).await.expect("tx2 hello");
            assert_eq!(tx2.lock_tenant(Hold::Shared).await.expect("t2 hello"), Some(false));
            let outcome = tx2
                .record_hello_policy(&dev_hello, &schemas_hello, Some([0x44u8; 32]), hello_hash)
                .await
                .expect("hello2");
            tx2.commit().await.expect("commit hello2");
            outcome
        });
        wait_for_device_lock(&mut admin).await;

        tx1.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(904),
            device_id: dev1.clone(),
            sha256: [0x55u8; 32],
            document: b"{}",
            unsupported_families: &[],
            global_policy_version: 4,
            builtin_policy_version: 1,
            compiled_ms: T0 + 3000,
        })
        .await
        .expect("save v4");
        tx1.commit().await.expect("commit v4");

        let hello_outcome = hello_task.await.expect("hello join");
        assert_eq!(
            hello_outcome,
            RecordHelloPolicyOutcome::Updated { schemas_changed: false, needs_compile: false },
            "record_hello_policy must see post-wait v4 as current (needs_compile == false)"
        );

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}

/// `MT-95`: `save_compiled_policy` (which updates `app.devices.policy_lease_until` after `Place::CompiledPolicy`)
/// and `mark_policy_due` must require `Place::Device` held exclusively for the target device — refusing callers
/// that hold only the tenant row or that batch-locked a disjoint device set.
#[test]
fn mt_95_save_compiled_policy_and_mark_policy_due_require_exclusive_device_lock() {
    run(async {
        let Some((database, admin)) = two_tenants().await else { return };
        let db = database.connect(4).await;
        let tenant1 = id(&fixture_id(1, 1));
        let site1 = id(&fixture_id(1, 2));
        let dev1 = id(&fixture_id(1, 6));
        let dev2 = new_id(950);
        let admin_id = id(ADMIN);
        let scope1 = TenantScope::for_operator(&db, &admin_id, &tenant1).await.expect("scope").expect("found");

        // Add a second active device in tenant 1 so we can prove batch-locking dev1 alone does not authorize dev2.
        let mut seed = scope1.begin(&db).await.expect("seed tx");
        assert_eq!(seed.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
        assert!(
            seed.insert_device(&crate::NewDevice {
                id: dev2.clone(),
                site: site1.clone(),
                public_key: [0x95; 32],
                enrollment_token: None,
                enrolled_ms: T0,
                hostname: Some("dev2".to_owned()),
                os_family: Some(ownrmm_proto::encoding::OsFamily::Windows),
                os_version: Some("10.0.26100".to_owned()),
                arch: Some(ownrmm_proto::encoding::Arch::X86_64),
                agent_version: Some("0.1.0".to_owned()),
            })
            .await
            .expect("insert dev2")
        );
        seed.commit().await.expect("commit seed");

        for mode in [Hold::Shared, Hold::Exclusive] {
            let mut tx = scope1.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(mode).await.expect("tenant"), Some(false));
            let err = tx
                .save_compiled_policy(&SaveCompiledPolicyInput {
                    row_id: new_id(951),
                    device_id: dev1.clone(),
                    sha256: [0xab; 32],
                    document: b"{}",
                    unsupported_families: &[],
                    global_policy_version: 0,
                    builtin_policy_version: 1,
                    compiled_ms: T0,
                })
                .await
                .expect_err("save_compiled_policy without device lock must be refused");
            assert_eq!(err.kind(), ErrorKind::LockOrder);
            let err = tx.mark_policy_due(&dev1).await.expect_err("mark_policy_due without device lock must be refused");
            assert_eq!(err.kind(), ErrorKind::LockOrder);
            let _ = tx.rollback().await;
        }

        // Batch-locking dev1 via `lock_active_devices_for_targets` authorizes dev1 and still refuses dev2.
        let mut tx = scope1.begin(&db).await.expect("batch tx");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
        let locked =
            tx.lock_active_devices_for_targets(&[PolicyTarget::Device(dev1.clone())]).await.expect("lock target");
        assert_eq!(locked.len(), 1);
        assert_eq!(locked[0].device_id, dev1);

        let err = tx
            .save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(952),
                device_id: dev2.clone(),
                sha256: [0xcd; 32],
                document: b"{}",
                unsupported_families: &[],
                global_policy_version: 0,
                builtin_policy_version: 1,
                compiled_ms: T0,
            })
            .await
            .expect_err("unlocked dev2 must be refused");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        assert_eq!(
            tx.mark_policy_due(&dev2).await.expect_err("unlocked dev2 mark_policy_due").kind(),
            ErrorKind::LockOrder
        );

        tx.save_compiled_policy(&SaveCompiledPolicyInput {
            row_id: new_id(953),
            device_id: dev1.clone(),
            sha256: [0xef; 32],
            document: b"{}",
            unsupported_families: &[],
            global_policy_version: 0,
            builtin_policy_version: 1,
            compiled_ms: T0,
        })
        .await
        .expect("locked dev1 save_compiled_policy");
        tx.mark_policy_due(&dev1).await.expect("locked dev1 mark_policy_due");
        tx.commit().await.expect("commit batch tx");

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}
