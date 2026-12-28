//! PostgreSQL 18 tests for `P2.6f` agent uninstall requests, immutable confirmed uninstall history,
//! `agent_removed` alert & job/secret cleanup, sweep exclusion, and tenant isolation
//! (`MT-139` to `MT-142`, `PR-183` to `PR-186`, `AL-17`, `AL-42`, `TM-50`).

use std::collections::BTreeMap;

use ownrmm_proto::alert::{AlertKind, AlertSeverity, alert_incident_id};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::metrics::MetricSampleValues;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, DeviceUninstallRequestStatus, UninstallActorKind, UninstallActorReport,
    UninstallHistoryCursor, UninstallMechanism, UninstallRecordActorKind, UninstallSource,
};
use sqlx::{Connection, Row};

use super::{ADMIN, ADMIN_SESSION, T0, count, id, must, new_id, seed_platform};
use crate::credentials::{SealedPlace, SealingKeys};
use crate::cross_tenant::{
    Claimed, MetricSampleInput, Presence, due_offline_sites, due_recompile, insert_metric_samples, presence_flush,
    roll_partitions,
};
use crate::testing::{TestDatabase, run};
use crate::{
    ConfirmUninstallInput, ConfirmUninstallOutcome, DeletedSite, Hold, NewDevice, NewJob, PlatformTx,
    RecompileDeviceCheck, RequestUninstallOutcome, RevokedDevice, SuperAdminView, TenantScope, UninstallHistoryFilter,
    maintenance,
};

fn scope_for(tenant: &Id) -> TenantScope {
    TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope")
}

async fn setup_tenant_with_site_and_device(
    db: &crate::Db,
    tenant_id: &Id,
    tenant_name: &str,
    site_id: &Id,
    device_id: &Id,
    key_byte: u8,
    hostname: &str,
) {
    let mut ptx = PlatformTx::begin(db).await.expect("begin platform");
    let locked = ptx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("lock actor").expect("admin");
    let view = SuperAdminView::from_locked_session(&locked).expect("sa view");
    let scope = TenantScope::for_new_tenant(&view, tenant_id).expect("new tenant scope");
    ptx.rollback().await;

    let mut tx = scope.begin(db).await.expect("begin new tenant");
    tx.create_tenant(tenant_name, false, &id(ADMIN), T0).await.expect("create tenant");
    tx.create_site(site_id, "HQ", T0, 500).await.expect("create site");
    tx.commit().await.expect("commit tenant");
    add_device(db, tenant_id, site_id, device_id, key_byte, hostname).await;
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
fn mt_139_al_42_local_uninstall_named_actor_unknown_fallback_max_int_and_idempotency() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let tenant_id = new_id(1);
        let site_id = new_id(2);
        let dev_named = new_id(3);
        let dev_unknown = new_id(4);

        setup_tenant_with_site_and_device(&db, &tenant_id, "Clinic A", &site_id, &dev_named, 0x11, "WS-FRONT").await;
        add_device(&db, &tenant_id, &site_id, &dev_unknown, 0x12, "WS-BACK").await;

        let scope = scope_for(&tenant_id);
        let report_1 = AgentUninstallReport {
            report_id: new_id(101),
            source: UninstallSource::Local,
            request_id: None,
            mechanism: UninstallMechanism::Cli,
            actor: UninstallActorReport {
                kind: UninstallActorKind::WindowsAccount,
                name: Some("CLINIC\\jdoe".to_owned()),
                sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
            },
            collected_at_ms: T0 + 5_000,
            time_source: InventoryTimeSource::ServerEstimate,
        };

        let mut tx = scope.begin(&db).await.expect("begin confirm 1");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let outcome = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(201),
                device_id: dev_named.clone(),
                report: report_1.clone(),
                now_ms: T0 + 10_000,
            })
            .await
            .expect("confirm local named");
        tx.commit().await.expect("commit confirm 1");

        let ConfirmUninstallOutcome::Confirmed { record, alert_id, alert_severity, jobs_interrupted } = outcome else {
            panic!("expected Confirmed, got {outcome:?}");
        };
        assert_eq!(record.id, new_id(201));
        assert_eq!(record.report_id, new_id(101));
        assert_ne!(record.id, record.report_id);
        assert_eq!(record.source, UninstallSource::Local);
        assert_eq!(record.mechanism, UninstallMechanism::Cli);
        assert_eq!(record.actor.kind, UninstallRecordActorKind::WindowsAccount);
        assert_eq!(record.actor.name.as_deref(), Some("CLINIC\\jdoe"));
        assert_eq!(record.actor.sid.as_deref(), Some("S-1-5-21-100-200-300-1001"));
        assert_eq!(record.actor.operator_id, None);
        assert_eq!(record.device_hostname.as_deref(), Some("WS-FRONT"));
        assert_eq!(record.agent_version.as_deref(), Some("0.1.0"));
        assert_eq!(record.confirmed_at_ms, T0 + 10_000);
        assert_eq!(jobs_interrupted, 0);
        assert_eq!(alert_severity, AlertSeverity::High);
        assert_eq!(alert_id, alert_incident_id(&tenant_id, &format!("agent_removed:{dev_named}"), 1));

        // Verify alerts row + alert_events row 1 parity (`AL-42.6`).
        let alert_row = sqlx::query(
            "SELECT a.kind, a.severity, a.state, a.title, a.detail::text AS a_detail, e.detail::text AS e_detail
             FROM app.alerts AS a
             JOIN app.alert_events AS e ON e.tenant_id = a.tenant_id AND e.alert_id = a.id AND e.seq = 1
             WHERE a.id = $1::uuid",
        )
        .bind(alert_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("fetch alert + event");
        assert_eq!(alert_row.get::<String, _>("kind"), AlertKind::AgentRemoved.as_str());
        assert_eq!(alert_row.get::<String, _>("severity"), "high");
        assert_eq!(alert_row.get::<String, _>("state"), "open");
        assert_eq!(alert_row.get::<String, _>("title"), "Agent removed locally");
        assert_eq!(alert_row.get::<String, _>("a_detail"), alert_row.get::<String, _>("e_detail"));

        // Device detail reflects agent_removed_ms and embedded agent_removal record.
        let mut rtx = scope.begin_read(&db).await.expect("begin read detail");
        let detail = rtx.device_detail(&dev_named).await.expect("detail").expect("exists");
        assert_eq!(detail.summary.agent_removed_ms, Some(T0 + 10_000));
        assert!(!detail.summary.connected);
        assert_eq!(detail.agent_removal, Some(*record));
        assert_eq!(detail.pending_uninstall_request, None);
        drop(rtx);

        // Exact report_id replay -> Duplicate, zero extra audit entries.
        let audit_before =
            count(&mut admin, &format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant_id}'")).await;
        let mut tx = scope.begin(&db).await.expect("begin dup");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let dup = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(202),
                device_id: dev_named.clone(),
                report: report_1,
                now_ms: T0 + 11_000,
            })
            .await
            .expect("confirm dup");
        tx.commit().await.expect("commit dup");
        assert_eq!(dup, ConfirmUninstallOutcome::Duplicate { confirmed_at_ms: T0 + 10_000 });

        // Different report_id -> AlreadyRemoved, zero extra audit entries.
        let mut tx = scope.begin(&db).await.expect("begin already");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let already = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(203),
                device_id: dev_named.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(102),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Unknown,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: T0 + 12_000,
                    time_source: InventoryTimeSource::DeviceWallClock,
                },
                now_ms: T0 + 12_000,
            })
            .await
            .expect("confirm already");
        tx.commit().await.expect("commit already");
        assert_eq!(already, ConfirmUninstallOutcome::AlreadyRemoved { confirmed_at_ms: T0 + 10_000 });
        let audit_after =
            count(&mut admin, &format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant_id}'")).await;
        assert_eq!(audit_before, audit_after);

        // Unknown actor fallback + MAX_INT collected_at_ms (proves day-split make_interval avoids PG 22008 overflow).
        let max_int_u64 = u64::try_from(MAX_INT).expect("MAX_INT fits u64");
        let mut tx = scope.begin(&db).await.expect("begin unknown");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let unknown_out = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(204),
                device_id: dev_unknown.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(103),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Msi,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: max_int_u64,
                    time_source: InventoryTimeSource::DeviceWallClock,
                },
                now_ms: T0 + 20_000,
            })
            .await
            .expect("confirm unknown MAX_INT");
        tx.commit().await.expect("commit unknown");

        let ConfirmUninstallOutcome::Confirmed { record: unknown_rec, alert_id: unknown_alert_id, .. } = unknown_out
        else {
            panic!("expected Confirmed for unknown actor, got {unknown_out:?}");
        };
        assert_eq!(unknown_rec.actor.kind, UninstallRecordActorKind::Unknown);
        assert_eq!(unknown_rec.actor.name, None);
        assert_eq!(unknown_rec.actor.sid, None);
        assert_eq!(unknown_rec.reported_at_ms, max_int_u64);
        let unknown_title: String = sqlx::query_scalar("SELECT title FROM app.alerts WHERE id = $1::uuid")
            .bind(unknown_alert_id.as_str())
            .fetch_one(&mut admin)
            .await
            .expect("fetch unknown title");
        assert_eq!(unknown_title, "Agent removed locally");

        // Site deletion is refused with InUse when uninstall history references the site.
        let mut tx = scope.begin(&db).await.expect("begin delete site");
        assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant"), Some(false));
        assert_eq!(tx.delete_site(&site_id).await.expect("delete site"), DeletedSite::InUse);
        tx.rollback().await;

        // Audit chain verifies cleanly.
        let chain_report = maintenance::verify_audit_chains(&database.migration_url()).await.expect("verify chains");
        assert!(chain_report.iter().all(|c| c.problem.is_none()), "{chain_report:?}");

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_140_pr_183_remote_operator_request_dispatch_authoritative_attribution_and_local_supersede() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let tenant_id = new_id(10);
        let site_id = new_id(11);
        let dev_remote = new_id(12);
        let dev_supersede = new_id(13);

        setup_tenant_with_site_and_device(&db, &tenant_id, "Clinic B", &site_id, &dev_remote, 0x21, "WS-REM").await;
        add_device(&db, &tenant_id, &site_id, &dev_supersede, 0x22, "WS-SUP").await;

        let scope = scope_for(&tenant_id);
        let req_id = new_id(301);

        // Create remote uninstall request -> pending, device NOT marked agent_removed yet.
        let mut tx = scope.begin(&db).await.expect("begin request");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let created =
            tx.request_device_uninstall(&req_id, &dev_remote, &id(ADMIN), T0 + 1_000).await.expect("request uninstall");
        tx.commit().await.expect("commit request");

        let RequestUninstallOutcome::Created(info) = created else {
            panic!("expected Created, got {created:?}");
        };
        assert_eq!(info.id, req_id);
        assert_eq!(info.requested_by, id(ADMIN));
        assert_eq!(info.requested_by_display_name.as_deref(), Some("Admin"));
        assert_eq!(info.status, DeviceUninstallRequestStatus::Pending);
        assert_eq!(info.dispatched_at_ms, None);
        assert_eq!(info.resolved_at_ms, None);

        // Idempotent second request returns AlreadyPending without extra audit.
        let audit_before =
            count(&mut admin, &format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant_id}'")).await;
        let mut tx = scope.begin(&db).await.expect("begin second request");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let second = tx
            .request_device_uninstall(&new_id(302), &dev_remote, &id(ADMIN), T0 + 2_000)
            .await
            .expect("second request");
        tx.commit().await.expect("commit second request");
        assert_eq!(second, RequestUninstallOutcome::AlreadyPending(info));
        let audit_after =
            count(&mut admin, &format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{tenant_id}'")).await;
        assert_eq!(audit_before, audit_after);

        // Missing receipt: device still has agent_removed_ms == None and pending_uninstall_request == Some(...).
        let mut rtx = scope.begin_read(&db).await.expect("read pending");
        let detail = rtx.device_detail(&dev_remote).await.expect("detail").expect("exists");
        assert_eq!(detail.summary.agent_removed_ms, None);
        assert_eq!(detail.agent_removal, None);
        assert_eq!(detail.pending_uninstall_request.as_ref().map(|r| &r.id), Some(&req_id));
        drop(rtx);

        // Mark dispatched once; second call returns false (`AND dispatched_at IS NULL`) and preserves the
        // original first-dispatch timestamp (`MT-140.2`, `PR-183`).
        let mut tx = scope.begin(&db).await.expect("begin dispatch");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        assert!(tx.mark_uninstall_request_dispatched(&dev_remote, &req_id, T0 + 3_000).await.expect("dispatch 1"));
        tx.commit().await.expect("commit dispatch");

        let mut tx = scope.begin(&db).await.expect("begin dispatch 2");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        assert!(!tx.mark_uninstall_request_dispatched(&dev_remote, &req_id, T0 + 4_000).await.expect("dispatch 2"));
        tx.commit().await.expect("commit dispatch 2");
        {
            let mut rtx = scope.begin_read(&db).await.expect("read dispatched");
            let pending = rtx.pending_uninstall_request(&dev_remote).await.expect("pending").expect("some");
            assert_eq!(pending.dispatched_at_ms, Some(T0 + 3_000));
        }

        // Remote report with mismatched uninstall_request_id is rejected with UnknownRequest.
        let mut tx = scope.begin(&db).await.expect("begin bad req");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let rejected = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(401),
                device_id: dev_remote.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(501),
                    source: UninstallSource::RemoteOperator,
                    request_id: Some(new_id(999)),
                    mechanism: UninstallMechanism::ServiceCommand,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: T0 + 5_000,
                    time_source: InventoryTimeSource::ServerEstimate,
                },
                now_ms: T0 + 5_000,
            })
            .await
            .expect("confirm wrong req");
        tx.commit().await.expect("commit bad req");
        assert_eq!(rejected, ConfirmUninstallOutcome::UnknownRequest);

        // Confirm matching remote request with a spoofed endpoint actor -> server ignores endpoint actor
        // and attributes the stored operator (`PR-185.3`, `MT-140.3`).
        let mut tx = scope.begin(&db).await.expect("begin remote confirm");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let confirmed = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(402),
                device_id: dev_remote.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(502),
                    source: UninstallSource::RemoteOperator,
                    request_id: Some(req_id.clone()),
                    mechanism: UninstallMechanism::ServiceCommand,
                    actor: UninstallActorReport {
                        kind: UninstallActorKind::WindowsAccount,
                        name: Some("SPOOF\\attacker".to_owned()),
                        sid: Some("S-1-5-21-999-999".to_owned()),
                    },
                    collected_at_ms: T0 + 6_000,
                    time_source: InventoryTimeSource::ServerEstimate,
                },
                now_ms: T0 + 6_000,
            })
            .await
            .expect("confirm remote");
        tx.commit().await.expect("commit remote confirm");

        let ConfirmUninstallOutcome::Confirmed { record, alert_id, alert_severity, .. } = confirmed else {
            panic!("expected Confirmed, got {confirmed:?}");
        };
        assert_eq!(record.source, UninstallSource::RemoteOperator);
        assert_eq!(record.uninstall_request_id.as_ref(), Some(&req_id));
        assert_eq!(record.actor.kind, UninstallRecordActorKind::Operator);
        assert_eq!(record.actor.operator_id, Some(id(ADMIN)));
        assert_eq!(record.actor.operator_display_name.as_deref(), Some("Admin"));
        assert_eq!(record.actor.name, None);
        assert_eq!(record.actor.sid, None);
        assert_eq!(alert_severity, AlertSeverity::Warning);

        let title: String = sqlx::query_scalar("SELECT title FROM app.alerts WHERE id = $1::uuid")
            .bind(alert_id.as_str())
            .fetch_one(&mut admin)
            .await
            .expect("fetch remote alert title");
        assert_eq!(title, "Agent removed by operator");

        let req_status: String =
            sqlx::query_scalar("SELECT status FROM app.device_uninstall_requests WHERE id = $1::uuid")
                .bind(req_id.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("fetch req status");
        assert_eq!(req_status, "confirmed");

        // Subsequent request on already-removed device returns DeviceAlreadyRemoved.
        let mut tx = scope.begin(&db).await.expect("begin already removed req");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        assert_eq!(
            tx.request_device_uninstall(&new_id(303), &dev_remote, &id(ADMIN), T0 + 7_000)
                .await
                .expect("already removed req"),
            RequestUninstallOutcome::DeviceAlreadyRemoved
        );
        tx.commit().await.expect("commit already removed req");

        // Pending remote request superseded by local removal transitions to superseded_local.
        let sup_req_id = new_id(304);
        let mut tx = scope.begin(&db).await.expect("begin sup req");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let _ = tx.request_device_uninstall(&sup_req_id, &dev_supersede, &id(ADMIN), T0 + 8_000).await.expect("req");
        tx.commit().await.expect("commit sup req");

        let mut tx = scope.begin(&db).await.expect("begin sup local");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let sup_out = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(403),
                device_id: dev_supersede.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(503),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Script,
                    actor: UninstallActorReport { kind: UninstallActorKind::System, name: None, sid: None },
                    collected_at_ms: T0 + 9_000,
                    time_source: InventoryTimeSource::ServerEstimate,
                },
                now_ms: T0 + 9_000,
            })
            .await
            .expect("confirm local supersede");
        tx.commit().await.expect("commit sup local");
        assert!(matches!(sup_out, ConfirmUninstallOutcome::Confirmed { .. }));

        let sup_status: String =
            sqlx::query_scalar("SELECT status FROM app.device_uninstall_requests WHERE id = $1::uuid")
                .bind(sup_req_id.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("fetch sup status");
        assert_eq!(sup_status, "superseded_local");

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_140_mt_142_tm_50_al_17_uninstall_interrupts_jobs_erases_secrets_and_excludes_sweeps() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;
        let _ = roll_partitions(&db).await.expect("roll partitions");

        let tenant_id = new_id(20);
        let site_1 = new_id(21);
        let site_2 = new_id(22);
        let dev_removed = new_id(23);
        let dev_silent = new_id(24);
        let job_id = new_id(25);
        let sec_alert_id = new_id(26);
        let off_alert_id = new_id(27);

        setup_tenant_with_site_and_device(&db, &tenant_id, "Clinic C", &site_1, &dev_removed, 0x31, "WS-GONE").await;
        let scope = scope_for(&tenant_id);
        {
            let mut tx = scope.begin(&db).await.expect("create site 2");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            tx.create_site(&site_2, "Branch", T0, 500).await.expect("site 2");
            tx.commit().await.expect("commit site 2");
        }
        add_device(&db, &tenant_id, &site_2, &dev_silent, 0x32, "WS-SILENT").await;

        // Seed an unfinished job with a sealed secret on dev_removed.
        let keys = SealingKeys::parse(&format!("1:{}", "aa".repeat(32))).expect("sealing keys");
        let sealed = keys
            .seal(SealedPlace::JobSecretEnv, &job_id, [0x44; 24], br#"{"API_KEY":"top-secret"}"#)
            .expect("seal job secret");
        {
            let mut tx = scope.begin(&db).await.expect("enqueue job");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.enqueue_job(&NewJob {
                id: job_id.clone(),
                device: dev_removed.clone(),
                tenant_script_version: None,
                global_script_version: None,
                author: id(ADMIN),
                interpreter: Interpreter::Powershell,
                body: "Write-Output ok".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: vec!["API_KEY".to_owned()],
                secret_env_sealed: Some(sealed),
                timeout_s: 60,
                output_cap_bytes: 4096,
                created_ms: T0,
                expires_ms: T0 + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("enqueue");
            tx.commit().await.expect("commit enqueue");
        }

        // Seed an open security alert, a stale monitor state, old last_seen_at (> 180s ago), and active
        // site_offline_members for dev_removed (plus a pending uninstall request on dev_silent that never got
        // a receipt — simulating sudden power loss!).
        must(
            &mut admin,
            &format!(
                "UPDATE app.devices SET last_seen_at = now() - interval '10 minutes', connected = true
                     WHERE id IN ('{dev_removed}', '{dev_silent}');
                 UPDATE app.sites SET site_offline_lease_until = now() + interval '5 minutes'
                     WHERE id IN ('{site_1}', '{site_2}');
                 INSERT INTO app.alerts
                     (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, opened_at, last_seen_at)
                 VALUES
                     ('{sec_alert_id}', '{tenant_id}', '{site_1}', '{dev_removed}', 'defender_disabled', 'critical',
                      'defender_disabled:{dev_removed}', 'open', 'Defender off', now(), now()),
                     ('{off_alert_id}', '{tenant_id}', '{site_1}', NULL, 'device_offline', 'warning',
                      'device_offline:site:{site_1}', 'open', 'Site offline', now(), now());
                 INSERT INTO app.monitor_states
                     (id, tenant_id, device_id, site_id, kind, dedup_key, phase, incident_epoch, alert_id,
                      stale_due_at, lease_until, updated_at)
                 VALUES
                     ('{}', '{tenant_id}', '{dev_removed}', '{site_1}', 'defender_disabled',
                      'defender_disabled:{dev_removed}', 'open', 1, '{sec_alert_id}',
                      now() + interval '1 hour', now() + interval '5 minutes', now());
                 INSERT INTO app.site_offline_members
                     (id, tenant_id, alert_id, site_id, device_id, offline_since, last_seen_at, drop_count)
                 VALUES
                     ('{}', '{tenant_id}', '{off_alert_id}', '{site_1}', '{dev_removed}',
                      now() - interval '10 minutes', now() - interval '10 minutes', 1);",
                new_id(28),
                new_id(29),
            ),
        )
        .await;

        // Pending remote request on dev_silent with NO receipt (sudden power loss): stays offline, NOT removed.
        {
            let mut tx = scope.begin(&db).await.expect("pending silent");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx.request_device_uninstall(&new_id(30), &dev_silent, &id(ADMIN), T0 + 1_000).await.expect("req");
            tx.commit().await.expect("commit silent req");
        }

        // Confirm uninstall on dev_removed.
        let mut tx = scope.begin(&db).await.expect("confirm removed");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let outcome = tx
            .confirm_device_uninstall(&ConfirmUninstallInput {
                history_id: new_id(31),
                device_id: dev_removed.clone(),
                report: AgentUninstallReport {
                    report_id: new_id(32),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport::unknown(),
                    collected_at_ms: T0 + 2_000,
                    time_source: InventoryTimeSource::ServerEstimate,
                },
                now_ms: T0 + 2_000,
            })
            .await
            .expect("confirm");
        tx.commit().await.expect("commit confirm");
        let ConfirmUninstallOutcome::Confirmed { jobs_interrupted, .. } = outcome else {
            panic!("expected Confirmed, got {outcome:?}");
        };
        assert_eq!(jobs_interrupted, 1);

        // Job is interrupted and secret_env_sealed is erased (`TM-50`).
        let job_row = sqlx::query(
            "SELECT state, secret_env_sealed IS NULL AS erased, secret_key_version IS NULL AS ver_erased
             FROM app.jobs WHERE id = $1::uuid",
        )
        .bind(job_id.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("job row");
        assert_eq!(job_row.get::<String, _>("state"), "interrupted");
        assert!(job_row.get::<bool, _>("erased"));
        assert!(job_row.get::<bool, _>("ver_erased"));

        // Open security alert stays open; monitor_states stale/lease cleared; offline member closed; site_1 lease cleared.
        let sec_state: String = sqlx::query_scalar("SELECT state FROM app.alerts WHERE id = $1::uuid")
            .bind(sec_alert_id.as_str())
            .fetch_one(&mut admin)
            .await
            .expect("sec alert");
        assert_eq!(sec_state, "open");
        let ms_row = sqlx::query(
            "SELECT stale_due_at IS NULL AS no_stale, lease_until IS NULL AS no_lease
             FROM app.monitor_states WHERE device_id = $1::uuid",
        )
        .bind(dev_removed.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("ms row");
        assert!(ms_row.get::<bool, _>("no_stale"));
        assert!(ms_row.get::<bool, _>("no_lease"));
        let active_members = count(
            &mut admin,
            &format!("SELECT count(*) FROM app.site_offline_members WHERE device_id = '{dev_removed}' AND recovered_at IS NULL"),
        )
        .await;
        assert_eq!(active_members, 0);
        let site1_lease_cleared: bool =
            sqlx::query_scalar("SELECT site_offline_lease_until IS NULL FROM app.sites WHERE id = $1::uuid")
                .bind(site_1.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("site 1 lease");
        assert!(site1_lease_cleared);

        // Clear site_2 lease and resolve site_1's pre-existing open offline alert so we test fresh offline detection.
        must(
            &mut admin,
            &format!(
                "UPDATE app.alerts SET state = 'resolved', resolved_at = now(), resolved_reason = 'recovered'
                     WHERE id = '{off_alert_id}';
                 UPDATE app.sites SET site_offline_lease_until = NULL WHERE id IN ('{site_1}', '{site_2}');"
            ),
        )
        .await;

        // x_due_offline_sites excludes site_1 (only dev_removed is there) and claims site_2 (dev_silent has no receipt!).
        let due_sites = due_offline_sites(&db, 50).await.expect("due offline sites");
        let due_ids: Vec<Id> = due_sites.into_iter().map(|c| c.id).collect();
        assert!(!due_ids.contains(&site_1), "site_1 must not trigger device_offline for agent_removed device");
        assert!(due_ids.contains(&site_2), "site_2 must trigger device_offline for unconfirmed silent device");

        // list_site_devices_for_offline exposes agent_removed flag accurately.
        {
            let mut rtx = scope.begin_read(&db).await.expect("read site 1");
            let (s1_devs, s1_active) = rtx.list_site_devices_for_offline(&site_1).await.expect("s1");
            assert_eq!(s1_devs.len(), 1);
            assert!(s1_devs[0].agent_removed);
            assert!(s1_active.is_empty());
            let (s2_devs, _) = rtx.list_site_devices_for_offline(&site_2).await.expect("s2");
            assert_eq!(s2_devs.len(), 1);
            assert!(!s2_devs[0].agent_removed);
        }

        // x_presence_flush never flips agent_removed device back to connected.
        let epoch = crate::cross_tenant::take_presence_epoch(&db).await.expect("epoch");
        let flushed = presence_flush(
            &db,
            epoch,
            &[
                Presence {
                    tenant: tenant_id.clone(),
                    device: dev_removed.clone(),
                    seen_ms: T0 + 9_000,
                    connected: true,
                },
                Presence {
                    tenant: tenant_id.clone(),
                    device: dev_silent.clone(),
                    seen_ms: T0 + 9_000,
                    connected: true,
                },
            ],
        )
        .await
        .expect("presence flush");
        assert_eq!(flushed, 1);

        // x_due_recompile and lock_device_for_recompile skip dev_removed.
        let due_rec = due_recompile(&db, 50).await.expect("due recompile");
        let rec_ids: Vec<Id> = due_rec.into_iter().map(|c| c.id).collect();
        assert!(!rec_ids.contains(&dev_removed));
        assert!(rec_ids.contains(&dev_silent));
        {
            let mut tx = scope.begin(&db).await.expect("lock recompile");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert_eq!(
                tx.lock_device_for_recompile(&dev_removed).await.expect("lock dev recompile"),
                RecompileDeviceCheck::RevokedOrMissing
            );
            tx.rollback().await;
        }

        // x_insert_metric_samples skips dev_removed as inactive.
        let now_ms_row: i64 = sqlx::query_scalar("SELECT (extract(epoch FROM now()) * 1000)::bigint")
            .fetch_one(&mut admin)
            .await
            .expect("now ms");
        let now_ms = u64::try_from(now_ms_row).expect("positive");
        let metrics_report = insert_metric_samples(
            &db,
            &[MetricSampleInput {
                id: new_id(33),
                tenant: tenant_id.clone(),
                device: dev_removed.clone(),
                sampled_ms: now_ms,
                values: MetricSampleValues {
                    cpu_per_mille: 100,
                    memory_used_bytes: 1024,
                    memory_total_bytes: 4096,
                    disk_used_bytes: 2048,
                    disk_total_bytes: 8192,
                },
            }],
        )
        .await
        .expect("insert metrics");
        assert_eq!(metrics_report.inserted, 0);
        assert_eq!(metrics_report.skipped_inactive, 1);

        // Enqueue a fresh queued job on dev_removed (testing DB defense-in-depth): neither
        // devices_with_eligible_queued_jobs nor claim_queued_jobs will claim it.
        {
            let mut tx = scope.begin(&db).await.expect("enqueue job 2");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            tx.enqueue_job(&NewJob {
                id: new_id(34),
                device: dev_removed.clone(),
                tenant_script_version: None,
                global_script_version: None,
                author: id(ADMIN),
                interpreter: Interpreter::Powershell,
                body: "Write-Output ok".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 4096,
                created_ms: T0 + 3_000,
                expires_ms: T0 + 3_600_000,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .expect("enqueue 2");
            tx.commit().await.expect("commit 2");
        }
        {
            let mut rtx = scope.begin_read(&db).await.expect("eligible read");
            let eligible = rtx
                .devices_with_eligible_queued_jobs(std::slice::from_ref(&dev_removed), T0 + 4_000)
                .await
                .expect("eligible");
            assert!(eligible.is_empty());
        }
        {
            let mut tx = scope.begin(&db).await.expect("claim");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let claimed = tx.claim_queued_jobs(&dev_removed, 4, T0 + 4_000, &keys).await.expect("claim");
            assert!(claimed.claimed.is_empty());
            tx.commit().await.expect("commit claim");
        }

        // x_sa_fleet_devices surfaces agent_removed_ms accurately.
        {
            let mut ptx = PlatformTx::begin(&db).await.expect("begin platform");
            let locked_session =
                ptx.lock_actor(&id(ADMIN), &id(ADMIN_SESSION)).await.expect("lock actor").expect("admin session");
            let view = SuperAdminView::from_locked_session(&locked_session).expect("sa view");
            let fleet = ptx.sa_devices(&view, false, None, 200, T0 + 10_000).await.expect("sa_devices");
            ptx.commit().await.expect("commit platform");
            let removed_row = fleet.iter().find(|d| d.device == dev_removed).expect("removed in fleet");
            let silent_row = fleet.iter().find(|d| d.device == dev_silent).expect("silent in fleet");
            assert_eq!(removed_row.agent_removed_ms, Some(T0 + 2_000));
            assert_eq!(silent_row.agent_removed_ms, None);
        }

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_140_mt_141_revocation_archive_history_pagination_and_tenant_isolation() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;
        seed_platform(&mut admin).await;
        let db = database.connect(4).await;

        let t1 = new_id(40);
        let t1_site_a = new_id(41);
        let t1_site_b = new_id(42);
        let t1_dev_1 = new_id(43);
        let t1_dev_2 = new_id(44);
        let t1_dev_rev = new_id(45);

        let t2 = new_id(50);
        let t2_site = new_id(51);
        let t2_dev = new_id(52);

        setup_tenant_with_site_and_device(&db, &t1, "Tenant 1", &t1_site_a, &t1_dev_1, 0x41, "T1-D1").await;
        {
            let scope = scope_for(&t1);
            let mut tx = scope.begin(&db).await.expect("site b");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            tx.create_site(&t1_site_b, "Branch B", T0, 500).await.expect("create site b");
            tx.commit().await.expect("commit site b");
        }
        add_device(&db, &t1, &t1_site_b, &t1_dev_2, 0x42, "T1-D2").await;
        add_device(&db, &t1, &t1_site_a, &t1_dev_rev, 0x43, "T1-REV").await;
        setup_tenant_with_site_and_device(&db, &t2, "Tenant 2", &t2_site, &t2_dev, 0x44, "T2-D1").await;

        let s1 = scope_for(&t1);
        let s2 = scope_for(&t2);

        // Pending uninstall request on t1_dev_rev resolves to device_revoked when device is revoked.
        let rev_req_id = new_id(601);
        {
            let mut tx = s1.begin(&db).await.expect("req rev");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx.request_device_uninstall(&rev_req_id, &t1_dev_rev, &id(ADMIN), T0 + 1_000).await.expect("req");
            tx.commit().await.expect("commit req");
        }
        {
            let mut tx = s1.begin(&db).await.expect("revoke");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let rev = tx.revoke_device(&t1_dev_rev, T0 + 2_000).await.expect("revoke");
            assert!(matches!(rev, RevokedDevice::Revoked { .. }));
            tx.commit().await.expect("commit revoke");
        }
        let rev_req_status: String =
            sqlx::query_scalar("SELECT status FROM app.device_uninstall_requests WHERE id = $1::uuid")
                .bind(rev_req_id.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("rev req status");
        assert_eq!(rev_req_status, "device_revoked");

        // Request and confirm on revoked device are refused cleanly.
        {
            let mut tx = s1.begin(&db).await.expect("after revoke");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert_eq!(
                tx.request_device_uninstall(&new_id(602), &t1_dev_rev, &id(ADMIN), T0 + 3_000)
                    .await
                    .expect("req revoked"),
                RequestUninstallOutcome::DeviceRevoked
            );
            tx.rollback().await;
        }
        {
            let mut tx = s1.begin(&db).await.expect("confirm revoked");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert_eq!(
                tx.confirm_device_uninstall(&ConfirmUninstallInput {
                    history_id: new_id(603),
                    device_id: t1_dev_rev.clone(),
                    report: AgentUninstallReport {
                        report_id: new_id(604),
                        source: UninstallSource::Local,
                        request_id: None,
                        mechanism: UninstallMechanism::Cli,
                        actor: UninstallActorReport::unknown(),
                        collected_at_ms: T0 + 3_000,
                        time_source: InventoryTimeSource::ServerEstimate,
                    },
                    now_ms: T0 + 3_000,
                })
                .await
                .expect("confirm revoked"),
                ConfirmUninstallOutcome::DeviceRevokedOrMissing
            );
            tx.rollback().await;
        }

        // Confirm local uninstall on t1_dev_1 (at T0 + 10_000) and remote uninstall on t1_dev_2 (at T0 + 20_000).
        let remote_req_2 = new_id(605);
        {
            let mut tx = s1.begin(&db).await.expect("confirm t1_dev_1");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx
                .confirm_device_uninstall(&ConfirmUninstallInput {
                    history_id: new_id(610),
                    device_id: t1_dev_1.clone(),
                    report: AgentUninstallReport {
                        report_id: new_id(611),
                        source: UninstallSource::Local,
                        request_id: None,
                        mechanism: UninstallMechanism::Cli,
                        actor: UninstallActorReport::unknown(),
                        collected_at_ms: T0 + 10_000,
                        time_source: InventoryTimeSource::ServerEstimate,
                    },
                    now_ms: T0 + 10_000,
                })
                .await
                .expect("confirm 1");
            tx.commit().await.expect("commit 1");
        }
        {
            let mut tx = s1.begin(&db).await.expect("req t1_dev_2");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ =
                tx.request_device_uninstall(&remote_req_2, &t1_dev_2, &id(ADMIN), T0 + 15_000).await.expect("req 2");
            tx.commit().await.expect("commit req 2");
        }
        {
            let mut tx = s1.begin(&db).await.expect("confirm t1_dev_2");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx
                .confirm_device_uninstall(&ConfirmUninstallInput {
                    history_id: new_id(612),
                    device_id: t1_dev_2.clone(),
                    report: AgentUninstallReport {
                        report_id: new_id(613),
                        source: UninstallSource::RemoteOperator,
                        request_id: Some(remote_req_2),
                        mechanism: UninstallMechanism::ServiceCommand,
                        actor: UninstallActorReport::unknown(),
                        collected_at_ms: T0 + 20_000,
                        time_source: InventoryTimeSource::ServerEstimate,
                    },
                    now_ms: T0 + 20_000,
                })
                .await
                .expect("confirm 2");
            tx.commit().await.expect("commit 2");
        }

        // History pagination (limit = 1), ordering (newest first), filtering, and 404 on foreign site/device.
        {
            let mut rtx = s1.begin_read(&db).await.expect("read history");
            let page1 = rtx
                .list_uninstall_history(&UninstallHistoryFilter { limit: 1, ..UninstallHistoryFilter::default() })
                .await
                .expect("page 1")
                .expect("some");
            assert_eq!(page1.items.len(), 1);
            assert_eq!(page1.items[0].device_id, t1_dev_2);
            let cursor = UninstallHistoryCursor::parse(page1.next_cursor.as_deref().expect("cursor")).expect("parse");

            let page2 = rtx
                .list_uninstall_history(&UninstallHistoryFilter {
                    after: Some(cursor),
                    limit: 1,
                    ..UninstallHistoryFilter::default()
                })
                .await
                .expect("page 2")
                .expect("some");
            assert_eq!(page2.items.len(), 1);
            assert_eq!(page2.items[0].device_id, t1_dev_1);
            assert_eq!(page2.next_cursor, None);

            // Source & site filters.
            let local_only = rtx
                .list_uninstall_history(&UninstallHistoryFilter {
                    source: Some(UninstallSource::Local),
                    ..UninstallHistoryFilter::default()
                })
                .await
                .expect("local")
                .expect("some");
            assert_eq!(local_only.items.len(), 1);
            assert_eq!(local_only.items[0].device_id, t1_dev_1);

            let site_b = rtx
                .list_uninstall_history(&UninstallHistoryFilter {
                    site_id: Some(t1_site_b.clone()),
                    ..UninstallHistoryFilter::default()
                })
                .await
                .expect("site b")
                .expect("some");
            assert_eq!(site_b.items.len(), 1);
            assert_eq!(site_b.items[0].device_id, t1_dev_2);

            // Cross-tenant site_id or device_id returns Ok(None) (404 not_found).
            assert_eq!(
                rtx.list_uninstall_history(&UninstallHistoryFilter {
                    site_id: Some(t2_site.clone()),
                    ..UninstallHistoryFilter::default()
                })
                .await
                .expect("foreign site"),
                None
            );
            assert_eq!(
                rtx.list_uninstall_history(&UninstallHistoryFilter {
                    device_id: Some(t2_dev.clone()),
                    ..UninstallHistoryFilter::default()
                })
                .await
                .expect("foreign dev"),
                None
            );
        }

        // Tenant 2 cannot see tenant 1's history or requests, and archive_tenant transitions pending requests
        // to tenant_archived.
        let t2_req_id = new_id(620);
        {
            let mut rtx = s2.begin_read(&db).await.expect("t2 read");
            let t2_hist =
                rtx.list_uninstall_history(&UninstallHistoryFilter::default()).await.expect("t2 hist").expect("some");
            assert!(t2_hist.items.is_empty());
            assert_eq!(rtx.device_uninstall_record(&t1_dev_1).await.expect("foreign rec"), None);
        }
        {
            let mut tx = s2.begin(&db).await.expect("t2 req");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let _ = tx.request_device_uninstall(&t2_req_id, &t2_dev, &id(ADMIN), T0 + 25_000).await.expect("t2 req");
            tx.commit().await.expect("commit t2 req");
        }
        {
            let mut tx = s2.begin(&db).await.expect("archive t2");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            let _ = tx.archive_tenant(&id(ADMIN), T0 + 30_000).await.expect("archive");
            tx.commit().await.expect("commit archive");
        }
        let t2_req_status: String =
            sqlx::query_scalar("SELECT status FROM app.device_uninstall_requests WHERE id = $1::uuid")
                .bind(t2_req_id.as_str())
                .fetch_one(&mut admin)
                .await
                .expect("t2 req status");
        assert_eq!(t2_req_status, "tenant_archived");

        admin.close().await.expect("close admin");
        db.close().await;
        database.destroy().await;
    });
}
