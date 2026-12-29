//! The last `backup.v2` report of a device (`MT-220`; `PR-261`, `PR-262`; `Q-247`).

use ownrmm_proto::backup::{
    BackupError, BackupErrorCategory, BackupInstallation, BackupJob, BackupPlace, BackupReport, BackupRun, BackupState,
    BackupUnknown,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use sqlx::Connection as _;

use super::{fixture_id, id, must, new_id, two_tenants};
use crate::cross_tenant::Claimed;
use crate::{CommitBackupReportInput, CommitBackupReportOutcome, ErrorKind, Hold, StoredBackupReport, TenantScope};

const T0: u64 = 1_798_200_000_000;

fn report(n: u32, sequence: u64) -> BackupReport {
    let job = BackupJob {
        job_id: 1,
        last_run: BackupRun::unknown(BackupUnknown::NotFinished),
        last_completed_ms: Some(T0 - 5),
        last_error: Some(BackupError { at_ms: T0 - 2, category: BackupErrorCategory::Network }),
    };
    BackupReport {
        report_id: new_id(n),
        sequence,
        collected_at_ms: T0,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: T0 + 3,
        state: BackupState::Found,
        program_present: true,
        incomplete: false,
        installations: vec![BackupInstallation {
            source_id: "0123456789abcdef".to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![job],
            jobs_omitted: 0,
        }],
    }
}

#[test]
fn mt_220_the_last_report_takes_the_place_of_the_one_before() {
    crate::testing::run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let (tenant, device) = (id(&fixture_id(1, 1)), id(&fixture_id(1, 6)));
        let other_device = id(&fixture_id(2, 6));
        must(&mut admin, "DELETE FROM app.device_backup_reports").await;
        let db = database.connect(3).await;
        let scope = TenantScope::for_claimed(&Claimed { tenant: tenant.clone(), id: tenant.clone() }).expect("scope");
        let mut rows = 9_000;
        let mut send = async |report: &BackupReport, device: &Id, received_at_ms: u64| {
            rows += 1;
            let row_id = new_id(rows);
            let mut tx = scope.begin(&db).await.expect("begin");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            let input = CommitBackupReportInput { row_id: &row_id, device_id: device, report, received_at_ms };
            let outcome = tx.commit_backup_report(&input).await;
            if outcome.is_ok() {
                tx.commit().await.expect("commit");
            } else {
                let _ = tx.rollback().await;
            }
            outcome
        };
        let stored = async |device: &Id| {
            let mut tx = scope.begin(&db).await.expect("begin");
            tx.device_backup_report(device).await.expect("read")
        };
        assert_eq!(stored(&device).await, None, "a PC that never said anything");
        let first = report(1, 40);
        assert!(matches!(
            send(&first, &device, T0 + 100).await.expect("stored"),
            CommitBackupReportOutcome::Accepted { previous: None, .. }
        ));
        let kept = StoredBackupReport { report: first.clone(), received_at_ms: T0 + 100 };
        assert_eq!(stored(&device).await, Some(kept.clone()));
        // The same once more changes nothing, not even the time.
        assert_eq!(send(&first, &device, T0 + 200).await.expect("known"), CommitBackupReportOutcome::Duplicate);
        assert_eq!(stored(&device).await, Some(kept.clone()));
        // The agent was started again, and counts from the beginning; `previous` returns the overwritten report (`BK-23.3`).
        let second = BackupReport { state: BackupState::NotFound, installations: Vec::new(), ..report(2, 1) };
        match send(&second, &device, T0 + 300).await.expect("stored") {
            CommitBackupReportOutcome::Accepted { previous, .. } => {
                assert_eq!(
                    previous.as_deref(),
                    Some(&kept),
                    "BK-23.3: previous report must be returned before overwrite"
                );
            }
            other => panic!("expected Accepted, got {other:?}"),
        }
        assert_eq!(stored(&device).await, Some(StoredBackupReport { report: second, received_at_ms: T0 + 300 }));
        // MT-65: another tenant's device is none.
        assert_eq!(send(&first, &other_device, T0).await.expect("gone"), CommitBackupReportOutcome::DeviceRevoked);
        assert_eq!(stored(&other_device).await, None);
        // What the reader would refuse is not written.
        let odd = BackupReport { state: BackupState::NotFound, ..report(3, 2) };
        assert_eq!(send(&odd, &device, T0).await.expect_err("invalid").kind(), ErrorKind::Invalid);
        // The tenant's row comes first (MT-95).
        let mut tx = scope.begin(&db).await.expect("begin");
        let row_id = new_id(8_000);
        let input = CommitBackupReportInput { row_id: &row_id, device_id: &device, report: &first, received_at_ms: T0 };
        assert_eq!(tx.commit_backup_report(&input).await.expect_err("no tenant").kind(), ErrorKind::LockOrder);
        drop(tx);

        for (column, outcome) in [
            ("agent_removed_at", CommitBackupReportOutcome::DeviceAgentRemoved),
            ("revoked_at", CommitBackupReportOutcome::DeviceRevoked),
        ] {
            must(&mut admin, &format!("UPDATE app.devices SET {column} = now() WHERE id = '{}'", device.as_str()))
                .await;
            assert_eq!(send(&report(5, 9), &device, T0).await.expect("answered"), outcome);
        }
        // A `CHECK` that is asked something it does not know lets nothing in, and migration 0039's
        // `device_backup_reports_v2_no_free_text` rejects legacy `name`, `name_withheld`, `last_error.text`,
        // and any non-null `last_error` without a string `category`.
        for wrong in [
            "{}",
            "[]",
            "null",
            r#"{"installations": null}"#,
            r#"{"installations": {}}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"name":"Office to B2"}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"name":null}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"name_withheld":true}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"name_withheld":false}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"last_error":{"at_ms":1,"text":"failed"}}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"last_error":{"at_ms":1,"category":"network","text":null}}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"last_error":{"at_ms":1}}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"last_error":{"at_ms":1,"category":123}}]}]}"#,
            r#"{"installations":[{"jobs":[{"job_id":1,"last_error":{"at_ms":1,"category":null}}]}]}"#,
        ] {
            let sql = format!("UPDATE app.device_backup_reports SET report = '{wrong}'");
            let refused = sqlx::query(sqlx::AssertSqlSafe(sql)).execute(&mut admin).await;
            assert!(refused.is_err(), "{wrong} must be rejected by CHECK");
        }
        // Stored row with an unknown category string passes SQL type check but fails closed in Rust decode (MT-220).
        let bad_cat = ownrmm_proto::json::encode(&first, 1 << 20).expect("encode");
        let bad_cat = String::from_utf8(bad_cat).expect("utf8").replacen("\"network\"", "\"future_cat\"", 1);
        sqlx::query("UPDATE app.device_backup_reports SET report = $1::text::jsonb WHERE device_id = $2::uuid")
            .bind(&bad_cat)
            .bind(device.as_str())
            .execute(&mut admin)
            .await
            .expect("update with unknown string category");
        let mut tx = scope.begin(&db).await.expect("begin");
        assert_eq!(
            tx.device_backup_report(&device).await.expect_err("unknown category fails closed").kind(),
            ErrorKind::Invalid
        );
        drop(tx);

        db.close().await;
        let _ = admin.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_304_mt_307_mt_95_mt_152_backup_settings_sweep_tenants_and_lock_order() {
    use ownrmm_proto::alert::{
        AlertActorKind, AlertEventKind, AlertKind, AlertSeverity, AlertState, MonitorKind, MonitorPhase,
    };
    use ownrmm_proto::api::BackupMonitorMode;

    use crate::{
        AlertEventWrite, AlertTransitionWrite, MonitorStateWrite, TenantBackupSettings,
        UpdateTenantBackupSettingsInput, UpdatedTenantBackupSettings, cross_tenant,
    };

    crate::testing::run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        must(&mut admin, "DELETE FROM app.device_backup_reports").await;
        let (t1, s1, d1) = (id(&fixture_id(1, 1)), id(&fixture_id(1, 2)), id(&fixture_id(1, 6)));
        let (t2, s2) = (id(&fixture_id(2, 1)), id(&fixture_id(2, 2)));
        let db = database.connect(4).await;
        let scope1 = TenantScope::for_claimed(&Claimed { tenant: t1.clone(), id: t1.clone() }).expect("scope1");
        let scope2 = TenantScope::for_claimed(&Claimed { tenant: t2.clone(), id: t2.clone() }).expect("scope2");

        // 1. Default settings match BK-19 (`detected`, 36h, 3h, 6h, 3h, updated_ms = None).
        let mut tx = scope1.begin_read(&db).await.expect("read");
        assert_eq!(tx.backup_monitor_settings().await.expect("defaults"), TenantBackupSettings::default());
        drop(tx);

        // Record tenant_settings.updated_at before update to verify Q-87 minor 2 (updated_at stays untouched).
        let before_updated_at: i64 = sqlx::query_scalar(
            "SELECT round(extract(epoch FROM updated_at) * 1000)::bigint FROM app.tenant_settings WHERE tenant_id = $1::uuid",
        )
        .bind(t1.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("updated_at");

        // 2. Update settings (`MT-95`: Tenant Shared -> TenantSettings Exclusive) + no-op returns Unchanged.
        let req = UpdateTenantBackupSettingsInput {
            mode: BackupMonitorMode::Required,
            overdue_after_hours: 24,
            report_stale_after_hours: 2,
            transient_after_hours: 4,
            no_report_grace_hours: 1,
        };
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let updated = tx.update_backup_monitor_settings(req, T0 + 5_000).await.expect("update");
        match updated {
            UpdatedTenantBackupSettings::Updated { previous, current } => {
                assert_eq!(previous, TenantBackupSettings::default());
                assert_eq!(current.mode, BackupMonitorMode::Required);
                assert_eq!(current.overdue_after_hours, 24);
                assert_eq!(current.updated_ms, Some(T0 + 5_000));
            }
            other => panic!("expected Updated, got {other:?}"),
        }
        tx.commit().await.expect("commit");

        let after_updated_at: i64 = sqlx::query_scalar(
            "SELECT round(extract(epoch FROM updated_at) * 1000)::bigint FROM app.tenant_settings WHERE tenant_id = $1::uuid",
        )
        .bind(t1.as_str())
        .fetch_one(&mut admin)
        .await
        .expect("updated_at");
        assert_eq!(
            before_updated_at, after_updated_at,
            "PUT backup settings must not touch tenant_settings.updated_at"
        );

        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert!(matches!(
            tx.update_backup_monitor_settings(req, T0 + 9_000).await.expect("noop"),
            UpdatedTenantBackupSettings::Unchanged(_)
        ));
        let _ = tx.rollback().await;

        // 3. `x_backup_sweep_tenants`: turns tenant 2 `off` -> excluded; only tenant 1 returned!
        let mut tx = scope2.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let off_req = UpdateTenantBackupSettingsInput { mode: BackupMonitorMode::Off, ..req };
        let _ = tx.update_backup_monitor_settings(off_req, T0 + 6_000).await.expect("off");
        tx.commit().await.expect("commit");

        let swept = cross_tenant::backup_sweep_tenants(&db, None, 100).await.expect("sweep");
        assert_eq!(swept, vec![t1.clone()], "off tenant with no active backup_status monitor is skipped");

        // 4. MT-95 single-transaction lock order: Tenant (S) -> Device (E) -> DeviceBackupReport (E) -> MonitorState (E) -> Alert (E)
        //    plus `save_monitor_tracker_detail` and snapshot readers.
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let rep = report(50, 1);
        let row_id = new_id(5001);
        assert!(matches!(
            tx.commit_backup_report(&CommitBackupReportInput {
                row_id: &row_id,
                device_id: &d1,
                report: &rep,
                received_at_ms: T0 + 10_000,
            })
            .await
            .expect("commit report"),
            CommitBackupReportOutcome::Accepted { .. }
        ));
        let dedup = format!("backup_status:{d1}");
        let seed_id = new_id(5002);
        let locked_ms = tx
            .ensure_and_lock_monitor_state(
                &seed_id,
                Some(&d1),
                Some(&s1),
                MonitorKind::BackupStatus.as_str(),
                &dedup,
                T0 + 10_000,
            )
            .await
            .expect("ensure monitor_state after DeviceBackupReport");
        tx.save_monitor_tracker_detail(&locked_ms.id, r#"{"tracker":{"fingerprint":"abc"}}"#, T0 + 10_000)
            .await
            .expect("save tracker detail");

        let alert_id = new_id(5003);
        let event_id = new_id(5004);
        let _ = tx
            .apply_alert_transition(
                &AlertTransitionWrite::Open {
                    alert_id: alert_id.clone(),
                    device_id: Some(d1.clone()),
                    site_id: Some(s1.clone()),
                    kind: AlertKind::BackupStatus.as_str().to_owned(),
                    dedup_key: dedup.clone(),
                    severity: AlertSeverity::High,
                    title: "Backup job failed".to_owned(),
                    detail_json: r#"{"device_status":"failed","recovery_status":"untested"}"#.to_owned(),
                    flapping: false,
                    flapping_since_ms: None,
                    notify_due_at_ms: Some(T0 + 10_000),
                },
                &[AlertEventWrite {
                    id: event_id,
                    alert_id: alert_id.clone(),
                    seq: 1,
                    event_kind: AlertEventKind::Opened,
                    state_after: AlertState::Open,
                    severity: AlertSeverity::High,
                    flapping: false,
                    suppressed: false,
                    notify_eligible: true,
                    notify_after_ms: None,
                    actor_kind: AlertActorKind::Device,
                    actor_id: Some(d1.clone()),
                    detail_json: r#"{"device_status":"failed","recovery_status":"untested"}"#.to_owned(),
                    occurred_ms: T0 + 10_000,
                }],
                T0 + 10_000,
            )
            .await
            .expect("open alert after MonitorState");

        let _ = tx
            .save_monitor_state(
                &MonitorStateWrite {
                    id: locked_ms.id.clone(),
                    device_id: Some(d1.clone()),
                    site_id: Some(s1.clone()),
                    kind: MonitorKind::BackupStatus.as_str().to_owned(),
                    dedup_key: dedup.clone(),
                    phase: MonitorPhase::Open,
                    incident_epoch: 1,
                    alert_id: Some(alert_id.clone()),
                    last_resolved_alert_id: None,
                    last_resolved_at_ms: None,
                    last_resolved_reason: None,
                    consecutive_fail: 0,
                    first_fail_at_ms: None,
                    consecutive_ok: 0,
                    first_ok_at_ms: None,
                    flapping: false,
                    flapping_since_ms: None,
                    flap_stable_since_ms: None,
                    flap_transitions_ms: vec![T0 + 10_000],
                    last_observed_at_ms: Some(T0 + 10_000),
                    last_observation_key: Some("backup:report:test".to_owned()),
                    last_sample_failing: Some(true),
                    last_severity: Some(AlertSeverity::High),
                    last_detail_json: r#"{"tracker":{"fingerprint":"def"}}"#.to_owned(),
                    last_owners_digest: None,
                    stale_due_at_ms: None,
                    lease_until_ms: None,
                    updated_at_ms: T0 + 10_000,
                },
                true,
            )
            .await
            .expect("save monitor state");
        tx.commit().await.expect("commit full MT-95 chain");

        // 5. Verify device detail & tenant snapshot readers, including foreign site_id -> None.
        let mut rtx = scope1.begin_read(&db).await.expect("read");
        let detail = rtx.load_device_backup_detail(&d1).await.expect("detail").expect("device");
        assert_eq!(detail.active_alert.as_ref().map(|a| &a.alert_id), Some(&alert_id));
        assert!(detail.report.is_some());
        assert_eq!(rtx.load_tenant_backup_snapshot(Some(&s2), false).await.expect("foreign site"), None);
        let snap = rtx.load_tenant_backup_snapshot(Some(&s1), false).await.expect("snap").expect("tenant");
        assert_eq!(snap.devices.len(), 1);
        assert_eq!(snap.devices[0].active_alert.as_ref().map(|a| &a.alert_id), Some(&alert_id));
        drop(rtx);

        // 6. Verify Q-87 M6: turning tenant 1 `off` still surfaces it in `x_backup_sweep_tenants` while `d1` has an open monitor,
        //    and once `d1` is marked `agent_removed_at IS NOT NULL`, `x_backup_sweep_tenants` stops returning tenant 1!
        let mut tx = scope1.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.update_backup_monitor_settings(off_req, T0 + 12_000).await.expect("off");
        tx.commit().await.expect("commit");
        assert_eq!(cross_tenant::backup_sweep_tenants(&db, None, 100).await.expect("sweep"), vec![t1.clone()]);

        must(&mut admin, &format!("UPDATE app.devices SET agent_removed_at = now() WHERE id = '{}'", d1.as_str()))
            .await;
        assert_eq!(
            cross_tenant::backup_sweep_tenants(&db, None, 100).await.expect("sweep after agent_removed"),
            Vec::<Id>::new(),
            "Q-87 M6: off tenant with only agent_removed device must not busy-loop in x_backup_sweep_tenants"
        );

        db.close().await;
        let _ = admin.close().await;
        database.destroy().await;
    });
}
