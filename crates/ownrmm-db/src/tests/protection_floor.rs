//! Protection floor database storage, rolling-upgrade compatibility, delivery trackers, signed removal, and
//! withdrawal clearing (`docs/spec/multi-tenancy.md`, `MT-280` to `MT-284`; `docs/spec/protocol.md`, `PR-270` to
//! `PR-275`; `TM-56`).

use std::collections::BTreeMap;

use ownrmm_proto::channel::{PolicyAck, PolicyRefusal};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, hex_encode};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::patch::{
    AutomaticUpdates, Moment, PatchControl, PatchReport, PatchSource, RestartReport, SourceKind, UpdateManager,
};
use ownrmm_proto::policy::DEFENDER_SCHEMA_V1_0;
use ownrmm_proto::policy_report::PolicyReport;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, UninstallActorKind, UninstallActorReport, UninstallMechanism, UninstallSource,
};
use sqlx::{AssertSqlSafe, Connection, Row};

use super::{ADMIN, ADMIN_SESSION, T0, id, new_id, seed_platform};
use crate::cross_tenant::Claimed;
use crate::testing::{TestDatabase, run};
use crate::{
    CommitPatchReportInput, CommitPolicyReportInput, ConfirmUninstallInput, Hold, NewDevice, PlatformTx, PolicyTarget,
    RecordHelloPolicyOutcome, RecordPolicyAckOutcome, RequestUninstallOutcome, SaveCompiledPolicyInput,
    StorePolicyStatementOutcome, SuperAdminView, TenantScope,
};

fn scope_for(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

async fn setup_tenant_with_site(db: &crate::Db, tenant_id: &Id, site_id: &Id) {
    let mut ptx = PlatformTx::begin(db).await.expect("begin platform");
    let locked = ptx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("lock actor").expect("admin");
    let view = SuperAdminView::from_locked_session(&locked).expect("sa view");
    let scope = TenantScope::for_new_tenant(&view, tenant_id).expect("new tenant scope");
    ptx.rollback().await;

    let mut tx = scope.begin(db).await.expect("begin new tenant");
    tx.create_tenant("PF", false, &id(ADMIN), T0).await.expect("create tenant");
    tx.create_site(site_id, "HQ", T0, 500).await.expect("create site");
    tx.commit().await.expect("commit tenant");
}

async fn add_device(db: &crate::Db, tenant_id: &Id, site_id: &Id, device_id: &Id, key_byte: u8, hostname: &str) {
    let scope = scope_for(tenant_id);
    let mut tx = scope.begin(db).await.expect("begin add device");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
    assert!(
        tx.insert_device(&NewDevice {
            id: device_id.clone(),
            site: site_id.clone(),
            public_key: [key_byte; 32],
            enrollment_token: None,
            enrolled_ms: T0,
            hostname: Some(hostname.to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("10.0.26100".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
        })
        .await
        .expect("insert device")
    );
    tx.commit().await.expect("commit add device");
}

#[test]
fn mt_280_migration_0045_checks_and_rolling_upgrade_safety() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut conn = database.connect_as_superuser(true).await;
        seed_platform(&mut conn).await;
        let db = database.connect(4).await;

        let tid = new_id(1);
        let site = new_id(2);
        let dev1 = new_id(3);
        setup_tenant_with_site(&db, &tid, &site).await;
        add_device(&db, &tid, &site, &dev1, 0x11, "PC-1").await;

        // `devices_policy_refused_reason` CHECK from 0010 MUST NOT be widened (`MT-280`, `MT-282`).
        let check_def: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conname = 'devices_policy_refused_reason'",
        )
        .fetch_one(&mut conn)
        .await
        .expect("constraint definition");
        assert!(!check_def.contains("below_floor"), "0010 CHECK must not be widened: {check_def}");

        // `device_uninstall_requests_status` CHECK MUST NOT be widened (`MT-280`, `TM-56`).
        let req_check: String = sqlx::query_scalar(
            "SELECT pg_get_constraintdef(oid) FROM pg_constraint
             WHERE conname = 'device_uninstall_requests_status'",
        )
        .fetch_one(&mut conn)
        .await
        .expect("uninstall status constraint");
        assert!(!req_check.contains("cancelled"), "0016 status CHECK must not be widened: {req_check}");

        let too_big_exc = "a".repeat(196_609);
        assert!(
            sqlx::query(AssertSqlSafe(format!(
                "UPDATE app.tenant_settings SET protection_exceptions = '{too_big_exc}' WHERE tenant_id = '{tid}'"
            )))
            .execute(&mut conn)
            .await
            .is_err()
        );
        assert!(
            sqlx::query(AssertSqlSafe(format!(
                "UPDATE app.tenant_settings SET protection_exceptions_signed_ms = -1 WHERE tenant_id = '{tid}'"
            )))
            .execute(&mut conn)
            .await
            .is_err()
        );

        let too_many_names: Vec<String> = (0..33).map(|i| format!("\"s{i}\"")).collect();
        let too_many_json = format!("[{}]", too_many_names.join(","));
        for bad_sql in [
            format!("UPDATE app.devices SET policy_statement = '{}' WHERE id = '{dev1}'", "x".repeat(196_609)),
            format!("UPDATE app.devices SET policy_refused_settings = '{{}}'::jsonb WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET policy_refused_settings = '{too_many_json}'::jsonb WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET policy_refused_count = -1 WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET policy_refused_check = 'BAD!' WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET policy_refused_detail = 'bad space' WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET policy_raised_settings = '123'::jsonb WHERE id = '{dev1}'"),
            format!("UPDATE app.devices SET patch_raised_settings = '123'::jsonb WHERE id = '{dev1}'"),
        ] {
            assert!(
                sqlx::query(AssertSqlSafe(bad_sql.clone())).execute(&mut conn).await.is_err(),
                "expected CHECK refusal for: {bad_sql}"
            );
        }

        let req_id = new_id(50);
        assert!(
            sqlx::query(AssertSqlSafe(format!(
                "INSERT INTO app.device_uninstall_requests (id, tenant_id, device_id, requested_by, status, requested_at, statement)
                 VALUES ('{req_id}', '{tid}', '{dev1}', '{}', 'pending', now(), '{}')",
                id(ADMIN),
                "z".repeat(8193)
            )))
            .execute(&mut conn)
            .await
            .is_err()
        );

        let _ = conn.close().await;
        db.close().await;
    });
}

#[test]
fn mt_281_mt_282_exceptions_statement_below_floor_and_raised_settings() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut owner = database.connect_as_superuser(true).await;
        seed_platform(&mut owner).await;
        let db = database.connect(4).await;

        let tid = new_id(10);
        let site = new_id(11);
        let dev1 = new_id(12);
        setup_tenant_with_site(&db, &tid, &site).await;
        add_device(&db, &tid, &site, &dev1, 0x21, "PC-1").await;
        let scope = scope_for(&tid);

        let doc = br#"{"families":{"defender":{"schema_version":"1.0","settings":{}}}}"#;
        let doc_sha = Sha256Hex::of(doc).0;
        let doc_hex = hex_encode(&doc_sha);
        let hello_sha = [7u8; 32];
        let stmt_id = new_id(60);

        {
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            assert!(
                tx.store_protection_exceptions("{\"v\":1}", T0 + 100, T0).await.expect("store exc 1"),
                "first list stores"
            );
            assert!(
                !tx.store_protection_exceptions("{\"v\":1}", T0 + 100, T0 + 1).await.expect("same signed_ms"),
                "equal signed_ms refused"
            );
            assert!(
                !tx.store_protection_exceptions("{\"v\":0}", T0 + 50, T0 + 2).await.expect("older signed_ms"),
                "older signed_ms refused"
            );
            assert!(
                tx.store_protection_exceptions("{\"v\":2}", T0 + 200, T0 + 3).await.expect("newer signed_ms"),
                "strictly newer signed_ms stores"
            );
            let exc = tx.protection_exceptions().await.expect("read exc").expect("present");
            assert_eq!((exc.exceptions_list.as_str(), exc.signed_ms), ("{\"v\":2}", T0 + 200));
            tx.commit().await.expect("commit exc");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx2");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let hello = tx
                .record_hello_policy(&dev1, &BTreeMap::from([("defender".to_owned(), 1)]), None, hello_sha)
                .await
                .expect("hello");
            assert!(matches!(hello, RecordHelloPolicyOutcome::Updated { .. }));
            tx.save_compiled_policy(&SaveCompiledPolicyInput {
                row_id: new_id(61),
                device_id: dev1.clone(),
                sha256: doc_sha,
                document: doc,
                unsupported_families: &[],
                global_policy_version: 1,
                builtin_policy_version: 1,
                compiled_ms: T0,
            })
            .await
            .expect("save compiled");

            assert_eq!(
                tx.store_policy_statement(&dev1, &"0".repeat(64), stmt_id.as_str(), "{\"s\":1}")
                    .await
                    .expect("mismatch"),
                StorePolicyStatementOutcome::PolicyMismatch
            );
            assert_eq!(
                tx.store_policy_statement(&dev1, &doc_hex, stmt_id.as_str(), "{\"s\":1}").await.expect("stored"),
                StorePolicyStatementOutcome::Stored
            );
            tx.commit().await.expect("commit");
        }

        // Record `below_floor` refusal -> stored as `'invalid'` in SQL (`MT-282`).
        let ack_refuse = PolicyAck {
            sha256: Sha256Hex(doc_sha),
            accepted: false,
            reason: Some(PolicyRefusal::BelowFloor),
            weakened_settings: vec!["defender.cloud_protection".to_owned(), "defender.realtime_protection".to_owned()],
            weakened_count: Some(2),
            check: Some("below_floor".to_owned()),
            detail: Some("realtime_protection".to_owned()),
        };
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert_eq!(
                tx.record_policy_ack(&dev1, &ack_refuse).await.expect("ack"),
                RecordPolicyAckOutcome::CurrentRefused
            );
            tx.note_below_floor_repush(&dev1, Some(T0 + 200), Some(stmt_id.as_str())).await.expect("note repush");
            tx.commit().await.expect("commit");
        }

        let sql_reason: String = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT policy_refused_reason FROM app.devices WHERE id = '{dev1}'"
        )))
        .fetch_one(&mut owner)
        .await
        .expect("raw reason");
        assert_eq!(sql_reason, "invalid", "MT-282: SQL keeps 'invalid' for rolling upgrades");

        {
            let mut tx = scope.begin_read(&db).await.expect("read");
            let state = tx.device_policy_delivery_state(&dev1).await.expect("state").expect("present");
            assert_eq!(state.policy_refused_reason, Some(PolicyRefusal::BelowFloor));
            assert_eq!(
                state.policy_refused_settings.as_deref(),
                Some(&["defender.cloud_protection".to_owned(), "defender.realtime_protection".to_owned()][..])
            );
            assert_eq!(state.policy_refused_count, Some(2));
            assert_eq!(state.policy_refused_check.as_deref(), Some("below_floor"));
            assert_eq!(state.policy_refused_detail.as_deref(), Some("realtime_protection"));
            assert_eq!(state.policy_refused_exceptions_signed_ms, Some(T0 + 200));
            assert_eq!(state.policy_refused_statement_id.as_deref(), Some(stmt_id.as_str()));
            assert_eq!(state.policy_statement_id.as_deref(), Some(stmt_id.as_str()));
            let _ = tx.rollback().await;
        }

        // Accepted `policy.ack` clears ALL `policy_refused_*` and single-use `policy_statement*` (`MT-281` item 3).
        {
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert_eq!(
                tx.record_policy_ack(&dev1, &PolicyAck::accepted(Sha256Hex(doc_sha))).await.expect("accept"),
                RecordPolicyAckOutcome::CurrentAccepted
            );
            let pol_report = PolicyReport {
                report_id: new_id(70),
                family: "defender".to_owned(),
                schema_version: DEFENDER_SCHEMA_V1_0,
                sequence: 1,
                policy_sha256: Some(Sha256Hex(doc_sha)),
                collected_at_ms: T0 + 500,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                defender: None,
                settings: BTreeMap::new(),
                raised_settings: vec!["defender.realtime_protection".to_owned()],
            };
            tx.commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id(71),
                device_id: dev1.clone(),
                report: &pol_report,
                compliance_row_ids: &[],
                received_at_ms: T0 + 600,
            })
            .await
            .expect("commit policy report");
            tx.commit().await.expect("commit policy report tx");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx patch");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let patch_report = PatchReport {
                report_id: new_id(72),
                sequence: 1,
                collected: Moment { at_ms: T0 + 500, time_source: InventoryTimeSource::ServerEstimate },
                policy_sha256: Some(Sha256Hex(doc_sha)),
                control: PatchControl::Observe,
                manager: UpdateManager::None,
                source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: Some(new_id(77)) },
                automatic_updates: AutomaticUpdates::Left,
                hold: None,
                blocked: None,
                unknown_settings: Vec::new(),
                attempt: None,
                snapshot: None,
                outcomes: Vec::new(),
                restart: RestartReport::None,
                next_window: None,
                missed_window: None,
                restarts_left: None,
                last_restart: None,
                raised_settings: vec!["windows_update.own_ring_approval".to_owned()],
            };
            tx.commit_patch_report(&CommitPatchReportInput {
                row_id: &new_id(73),
                outcome_row_ids: &[],
                device_id: &dev1,
                report: &patch_report,
                received_at_ms: T0 + 600,
            })
            .await
            .expect("commit patch report");
            tx.commit().await.expect("commit");
        }

        let row = sqlx::query(AssertSqlSafe(format!(
            "SELECT policy_statement, policy_statement_id, policy_statement_sha256,
                    policy_refused_settings::text, policy_refused_count, policy_refused_check,
                    policy_refused_detail, policy_refused_exceptions_signed_ms, policy_refused_statement_id,
                    policy_raised_settings::text, patch_raised_settings::text
             FROM app.devices WHERE id = '{dev1}'"
        )))
        .fetch_one(&mut owner)
        .await
        .expect("row");
        assert!(row.get::<Option<String>, _>(0).is_none());
        assert!(row.get::<Option<String>, _>(1).is_none());
        assert!(row.get::<Option<String>, _>(2).is_none());
        assert!(row.get::<Option<String>, _>(3).is_none());
        assert!(row.get::<Option<i32>, _>(4).is_none());
        assert!(row.get::<Option<String>, _>(5).is_none());
        assert!(row.get::<Option<String>, _>(6).is_none());
        assert!(row.get::<Option<i64>, _>(7).is_none());
        assert!(row.get::<Option<String>, _>(8).is_none());
        assert_eq!(row.get::<Option<String>, _>(9).as_deref(), Some("[\"defender.realtime_protection\"]"));
        assert_eq!(row.get::<Option<String>, _>(10).as_deref(), Some("[\"windows_update.own_ring_approval\"]"));

        let _ = owner.close().await;
        db.close().await;
    });
}

#[test]
fn mt_283_mt_284_signed_uninstall_lifecycle_and_withdrawal_clearing() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut owner = database.connect_as_superuser(true).await;
        seed_platform(&mut owner).await;
        let db = database.connect(4).await;

        let tid = new_id(20);
        let site = new_id(21);
        let dev1 = new_id(22);
        let dev2 = new_id(23);
        let req1 = new_id(80);
        let req_other = new_id(81);
        let stmt1 = new_id(82);
        let stmt2 = new_id(83);
        setup_tenant_with_site(&db, &tid, &site).await;
        add_device(&db, &tid, &site, &dev1, 0x31, "PC-1").await;
        add_device(&db, &tid, &site, &dev2, 0x32, "PC-2").await;
        let scope = scope_for(&tid);

        {
            let mut tx = scope.begin(&db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            let _ = tx.lock_active_devices_for_policy_target(&PolicyTarget::Tenant).await.expect("lock devices");
            for (d, k) in [(&dev1, 1u8), (&dev2, 2u8)] {
                tx.save_compiled_policy(&SaveCompiledPolicyInput {
                    row_id: new_id(u32::from(k) + 90),
                    device_id: d.clone(),
                    sha256: [k; 32],
                    document: br#"{"families":{"defender":{"schema_version":"1.0","settings":{}}}}"#,
                    unsupported_families: &[],
                    global_policy_version: 1,
                    builtin_policy_version: 1,
                    compiled_ms: T0,
                })
                .await
                .expect("compiled");
            }
            tx.commit().await.expect("commit compiled");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx uninstall");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            assert!(matches!(
                tx.request_device_uninstall_with_statement(&req1, &dev1, &id(ADMIN), None, T0)
                    .await
                    .expect("create unsigned"),
                RequestUninstallOutcome::Created(_)
            ));
            // Mismatching statement_id on AlreadyPending returns StatementConflict (`MT-283` item 2).
            assert_eq!(
                tx.request_device_uninstall_with_statement(
                    &req_other,
                    &dev1,
                    &id(ADMIN),
                    Some((&req_other, "{\"rm\":1}")),
                    T0 + 1
                )
                .await
                .expect("conflict"),
                RequestUninstallOutcome::StatementConflict
            );
            // Matching statement_id attaches onto existing pending request (`MT-288`: emits attach audit).
            assert!(matches!(
                tx.request_device_uninstall_with_statement(
                    &req1,
                    &dev1,
                    &id(ADMIN),
                    Some((&req1, "{\"rm\":1}")),
                    T0 + 2
                )
                .await
                .expect("attach"),
                RequestUninstallOutcome::StatementAttached(_)
            ));
            // Re-attaching once a statement is already present is idempotent `AlreadyPending`.
            assert!(matches!(
                tx.request_device_uninstall_with_statement(
                    &req1,
                    &dev1,
                    &id(ADMIN),
                    Some((&req1, "{\"rm\":1}")),
                    T0 + 3
                )
                .await
                .expect("re-attach"),
                RequestUninstallOutcome::AlreadyPending(_)
            ));
            assert_eq!(
                tx.pending_uninstall_request_with_statement(&dev1).await.expect("read").and_then(|(_, s)| s),
                Some("{\"rm\":1}".to_owned())
            );

            // Attach per-PC policy statements on both devices (separate txs per MT-95 order).
            tx.commit().await.expect("commit uninstall tx");
        }
        for (d, b, s_id, text) in [(&dev1, 1u8, &stmt1, "{\"pc\":1}"), (&dev2, 2u8, &stmt2, "{\"pc\":2}")] {
            let mut tx = scope.begin(&db).await.expect("tx stmt");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.store_policy_statement(d, &hex_encode(&[b; 32]), s_id.as_str(), text).await.expect("store stmt");
            tx.commit().await.expect("commit stmt");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx clear");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            // `stored_statements` hides protection/removal statements from technicians (`MT-284` items 2 & 3).
            let (tech_stmts, _) = tx.stored_statements(true, 100).await.expect("tech");
            assert!(tech_stmts.is_empty());
            let (admin_stmts, admin_all) = tx.stored_statements(false, 100).await.expect("admin");
            assert_eq!(admin_all, 3);
            assert_eq!(admin_stmts.len(), 3);

            // Clear strictly `(dev1, stmt1)` and `(dev1, req1)` — `dev2` MUST remain untouched (`MT-284` item 4).
            let locked = tx.lock_devices_for_withdrawals(std::slice::from_ref(&dev1)).await.expect("lock dev1");
            assert_eq!(locked, vec![dev1.clone()]);
            let (pol_cleared, rm_cleared) = tx
                .clear_withdrawn_protection_statements(&[(dev1.clone(), stmt1.clone()), (dev1.clone(), req1.clone())])
                .await
                .expect("clear");
            assert_eq!((pol_cleared, rm_cleared), (1, 1));
            assert!(
                tx.device_policy_delivery_state(&dev1).await.expect("d1").expect("some").policy_statement.is_none()
            );
            assert!(
                tx.device_policy_delivery_state(&dev2).await.expect("d2").expect("some").policy_statement.is_some()
            );
            assert!(
                tx.pending_uninstall_request_with_statement(&dev1).await.expect("r1").and_then(|(_, s)| s).is_none()
            );
            tx.commit().await.expect("commit clear");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx confirm");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock");
            // Re-attach and confirm terminal clear (`confirmed`).
            tx.request_device_uninstall_with_statement(&req1, &dev1, &id(ADMIN), Some((&req1, "{\"rm\":2}")), T0 + 3)
                .await
                .expect("reattach");
            tx.commit().await.expect("commit reattach");
        }
        {
            let mut tx = scope.begin(&db).await.expect("tx confirm2");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            tx.confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(99),
                device_id: dev1.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(100),
                    source: UninstallSource::RemoteOperator,
                    mechanism: UninstallMechanism::Msi,
                    actor: UninstallActorReport { kind: UninstallActorKind::System, name: None, sid: None },
                    request_id: Some(req1.clone()),
                    collected_at_ms: T0 + 10,
                    time_source: InventoryTimeSource::ServerEstimate,
                },
                now_ms: T0 + 11,
            })
            .await
            .expect("confirm");
            tx.commit().await.expect("commit");
        }

        let cleared_stmt: Option<String> = sqlx::query_scalar(AssertSqlSafe(format!(
            "SELECT statement FROM app.device_uninstall_requests WHERE id = '{req1}'"
        )))
        .fetch_one(&mut owner)
        .await
        .expect("statement");
        assert!(cleared_stmt.is_none(), "terminal transition must clear statement");

        let _ = owner.close().await;
        db.close().await;
    });
}
