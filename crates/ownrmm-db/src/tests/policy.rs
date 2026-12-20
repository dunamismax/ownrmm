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

use super::{ADMIN, T0, fixture_id, id, new_id, seed_platform, seed_tenant, two_tenants};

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
        assert_eq!(cascade.tenant_defender.as_ref().map(|r| &r.policy_id), Some(&policy_id));
        assert!(cascade.builtin_policy_version >= 1);
        tx.commit().await.expect("commit 4");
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
            defender: Some(sample_defender_obs()),
            settings,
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
            defender: Some(sample_defender_obs()),
            settings: BTreeMap::new(),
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
        let (deleted_tag, devices_untagged, assignments_removed) =
            tx.delete_tag_cascade(&tag_a).await.expect("delete tag").expect("deleted");
        assert_eq!(deleted_tag.id, tag_a);
        assert_eq!(devices_untagged, 2, "must delete device_tags for both active and revoked devices");
        assert_eq!(assignments_removed, 1);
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
