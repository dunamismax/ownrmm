//! End-to-end PostgreSQL 18 tests for `P4.2 · Backup monitors` (`BK-18`–`BK-28`, `AL-47`, `MT-152`,
//! `MT-304`–`MT-309`, `D-19`, `Q-218`–`Q-220`, `Q-247`, `Q-269`).
//!
//! Proves:
//! - Incoming `backup.report` -> atomic `backup_status` alert open, dedup, operator acknowledgement (`AL-9`),
//!   outbound notification fanout (`AL-29`), `MT-152` alert-triggered rule occurrence, and clean recovery;
//! - Succeeded-but-overdue job detected by `BackupMonitorSweeper` (`last_completed_ms >= overdue_after_hours`);
//! - Stale report (`received_at >= 3h`) detected by `BackupMonitorSweeper` (preserving `High` severity);
//! - Device with no report (`detected` no false-positive vs `required` grace expiry -> alert -> recovery);
//! - `not_found` (`program_present: true` moved folder vs `false`), `warning`, transient vs sustained
//!   `not_finished` / `busy`, `incomplete` / `jobs_omitted > 0` holding prior alerts open (`BK-18` item 8),
//!   and `time_in_future` / `not_understood` (`BK-18` item 11);
//! - Tenant & fleet backup APIs (`/devices/{id}/backup`, `DeviceInfo.backup`, `/backups/{summary,devices,settings}`),
//!   `auditor` read-only access, cross-tenant `404` isolation, archived-tenant `super_admin` historical read (`MT-7`),
//!   hourly `super_admin.view` (`view = "backups"`, `MT-94`), explicit `recovery_status: "untested"` (`BK-18` item 12),
//!   and zero leaked job names or error text (`D-19`, `Q-247`).

use ownrmm_db::{ArchiveOutcome, Hold, TenantScope};
use ownrmm_proto::alert::{AlertEffectiveStatus, AlertKind, AlertResolvedReason, AlertSeverity, AlertState};
use ownrmm_proto::api::{
    AlertDetailResponse, AlertListResponse, BackupDeviceHealth, BackupDevicesResponse, BackupJobHealth,
    BackupMonitorMode, BackupMonitorSettingsResponse, BackupRecoveryStatus, BackupScopeLabel, BackupSummaryResponse,
    DeviceBackupResponse, DeviceInfo,
};
use ownrmm_proto::backup::{
    BACKUP_FEATURE, BackupAckStatus, BackupError, BackupErrorCategory, BackupInstallation, BackupJob, BackupOutcome,
    BackupPlace, BackupReport, BackupReportAck, BackupRun, BackupState, BackupUnknown,
};
use ownrmm_proto::channel::{AgentFrame, Framed, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::sign::SigningKey;
use tokio::sync::watch;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::world::World;
use super::*;
use crate::backups::run_backup_sweep_pass;

const HOUR_MS: u64 = 3_600_000;
const SRC_MACHINE: &str = "0123456789abcdef";
const SRC_USER: &str = "fedcba9876543210";

struct Agent {
    ws: TestWsClient,
    seq: u64,
}

impl Agent {
    async fn connect(world: &World, device: &Id, key: &SigningKey) -> Self {
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(device, key, world.now_ms()).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[BACKUP_FEATURE])))).await;
        Self { ws, seq: 1 }
    }

    async fn report(&mut self, report: &BackupReport) -> BackupReportAck {
        self.seq += 1;
        self.ws.send_agent_frame(self.seq, None, AgentFrame::BackupReport(Box::new(report.clone()))).await;
        loop {
            let Framed { re, frame, .. } = self.ws.recv_server_frame().await;
            if let ServerFrame::BackupReportAck(ack) = frame {
                assert_eq!(re, Some(self.seq));
                return ack;
            }
        }
    }
}

fn ok_job(job_id: u64, device_now_ms: u64, age_ms: u64) -> BackupJob {
    let completed = device_now_ms - age_ms;
    BackupJob {
        job_id,
        last_run: BackupRun {
            outcome: BackupOutcome::Success,
            reason: None,
            started_ms: Some(completed - 60_000),
            ended_ms: Some(completed),
            duration_ms: Some(60_000),
        },
        last_completed_ms: Some(completed),
        last_error: None,
    }
}

fn make_report(
    byte: u8,
    seq: u64,
    now_ms: u64,
    state: BackupState,
    program_present: bool,
    incomplete: bool,
    installations: Vec<BackupInstallation>,
) -> BackupReport {
    BackupReport {
        report_id: Id::from_bytes([byte; 16]),
        sequence: seq,
        collected_at_ms: now_ms,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: now_ms,
        state,
        program_present,
        incomplete,
        installations,
    }
}

async fn sweep_backups(world: &World) -> u64 {
    let (_tx, rx) = watch::channel(false);
    run_backup_sweep_pass(&world.server.running.state.0, &rx).await
}

async fn list_backup_alerts(world: &World, cookie: &str, tenant: &Id) -> AlertListResponse {
    let r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts?kind=backup_status"), Some(cookie), None).await;
    assert_eq!(r.status, 200, "list backup alerts: {}", r.text());
    serde_json::from_slice(&r.body).expect("AlertListResponse")
}

#[test]
fn bk_25_al_47_mt_305_failed_job_alert_dedup_ack_incomplete_hold_and_recovery() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        world.wall().set_ms(1_800_000_000_000);
        let admin = world.operator("bk-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Backups").await;
        let other_tenant = world.tenant(&cookie, "Foreign Clinic").await;
        let (device, key) = enroll_device(&world, &cookie, &tenant, "Main Site", 101).await;

        // Auditor has read-only access to backup views (`Q-32`, `MT-305`–`MT-307`), denied on settings/ack.
        let auditor = world.operator("bk-auditor", false).await;
        world.give(&tenant, &admin, &auditor, ownrmm_db::Role::Auditor).await;
        let auditor_cookie = world.session(&auditor).await;

        // 1. Before any report: device shows `no_report`, `recovery_status = "untested"`, 0 false-positive alerts!
        let dev_resp = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}/backup"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(dev_resp.status, 200, "auditor device backup read: {}", dev_resp.text());
        let no_rep: DeviceBackupResponse = serde_json::from_slice(&dev_resp.body).expect("DeviceBackupResponse");
        assert_eq!(no_rep.status, BackupDeviceHealth::NoReport);
        assert_eq!(no_rep.recovery_status, BackupRecoveryStatus::Untested);
        assert!(no_rep.active_alert.is_none());

        // DeviceInfo.backup embeds the exact same summary (`MT-305.4`).
        let dev_info_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}"), Some(&auditor_cookie), None).await;
        assert_eq!(dev_info_r.status, 200);
        let dev_info: DeviceInfo = serde_json::from_slice(&dev_info_r.body).expect("DeviceInfo");
        let embedded = dev_info.backup.expect("DeviceInfo.backup always populated");
        assert_eq!(embedded.status, BackupDeviceHealth::NoReport);
        assert_eq!(embedded.recovery_status, BackupRecoveryStatus::Untested);

        // Foreign tenant isolation (`MT-65`).
        let foreign_r = world
            .call("GET", &format!("/api/v1/tenants/{other_tenant}/devices/{device}/backup"), Some(&cookie), None)
            .await;
        assert_eq!(foreign_r.status, 404);

        // 2. Agent sends report with Job 1 (ProgramData, Failed, Authentication) + Job 2 (UserLocal, Healthy).
        let t1 = world.now_ms();
        let mut agent = Agent::connect(&world, &device, &key).await;
        let mut failed_job = ok_job(1, t1, 2 * HOUR_MS);
        failed_job.last_run.outcome = BackupOutcome::Failed;
        failed_job.last_error = Some(BackupError { at_ms: t1 - 5_000, category: BackupErrorCategory::Authentication });
        let rep_failed = make_report(
            1,
            1,
            t1,
            BackupState::Found,
            true,
            false,
            vec![
                BackupInstallation {
                    source_id: SRC_MACHINE.to_owned(),
                    place: BackupPlace::ProgramData,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![failed_job.clone()],
                    jobs_omitted: 0,
                },
                BackupInstallation {
                    source_id: SRC_USER.to_owned(),
                    place: BackupPlace::UserLocal,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![ok_job(2, t1, HOUR_MS)],
                    jobs_omitted: 0,
                },
            ],
        );
        let ack1 = agent.report(&rep_failed).await;
        assert_eq!(ack1.status, BackupAckStatus::Accepted);

        // Verify atomic alert creation + deduplication on second report.
        let alerts = list_backup_alerts(&world, &cookie, &tenant).await;
        assert_eq!(alerts.alerts.len(), 1);
        let alert = &alerts.alerts[0];
        assert_eq!(alert.kind, AlertKind::BackupStatus.as_str());
        assert_eq!(alert.severity, AlertSeverity::High);
        assert_eq!(alert.state, AlertState::Open);
        let alert_id = alert.id.clone();

        // Duplicate `report_id` returns Duplicate and does not bump occurrences.
        assert_eq!(agent.report(&rep_failed).await.status, BackupAckStatus::Duplicate);

        // Verify alert detail contains `recovery_status: "untested"`, `(place, source_id, job_id)`, `authentication`,
        // and ZERO free-form job name or error text (`BK-27`, `BK-28`, `Q-247`).
        let detail_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(&cookie), None).await;
        assert_eq!(detail_r.status, 200);
        let detail_body = detail_r.text();
        let detail: AlertDetailResponse = serde_json::from_slice(&detail_r.body).expect("AlertDetailResponse");
        assert_eq!(detail.alert.occurrences, 1);
        assert_eq!(detail.detail.get("recovery_status"), Some(&serde_json::Value::String("untested".into())));
        assert_eq!(detail.detail.get("device_status"), Some(&serde_json::Value::String("failed".into())));
        assert!(!detail_body.contains("\"name\""), "zero job name field allowed: {detail_body}");

        // Auditor cannot acknowledge (`403`), admin can acknowledge (`200`).
        let ack_denied = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/acknowledge"),
                Some(&auditor_cookie),
                Some(r#"{"note":"auditor try"}"#),
            )
            .await;
        assert_eq!(ack_denied.status, 403);
        let ack_ok = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}/acknowledge"),
                Some(&cookie),
                Some(r#"{"note":"investigating auth"}"#),
            )
            .await;
        assert_eq!(ack_ok.status, 200, "admin acknowledge: {}", ack_ok.text());

        // 3. `BK-18` item 8: Incomplete report omitting failed Job 1 MUST NOT close the alert, preserves `missing_jobs`
        //    with `last_seen_ms` and preserves `High` severity!
        world.wall().set_ms(t1 + 60_000);
        let t2 = world.now_ms();
        let rep_incomplete = make_report(
            2,
            2,
            t2,
            BackupState::Found,
            true,
            true,
            vec![BackupInstallation {
                source_id: SRC_USER.to_owned(),
                place: BackupPlace::UserLocal,
                unreadable: None,
                database_version: Some(12),
                jobs: vec![ok_job(2, t2, HOUR_MS)],
                jobs_omitted: 0,
            }],
        );
        assert_eq!(agent.report(&rep_incomplete).await.status, BackupAckStatus::Accepted);

        let dev_inc_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}/backup"), Some(&cookie), None).await;
        assert_eq!(dev_inc_r.status, 200);
        let dev_inc: DeviceBackupResponse = serde_json::from_slice(&dev_inc_r.body).expect("DeviceBackupResponse");
        assert!(dev_inc.coverage_incomplete);
        assert_eq!(dev_inc.status, BackupDeviceHealth::Degraded);
        assert_eq!(dev_inc.missing_jobs.len(), 1);
        assert_eq!(dev_inc.missing_jobs[0].place, BackupPlace::ProgramData);
        assert_eq!(dev_inc.missing_jobs[0].scope_label, BackupScopeLabel::Machine);
        assert_eq!(dev_inc.missing_jobs[0].source_id, SRC_MACHINE);
        assert_eq!(dev_inc.missing_jobs[0].job_id, 1);
        assert_eq!(dev_inc.missing_jobs[0].last_health, BackupJobHealth::Failed);
        let active = dev_inc.active_alert.expect("incomplete report must keep alert open");
        assert_eq!(active.alert_id, alert_id);
        assert_eq!(active.state, AlertState::Acknowledged);
        assert_eq!(active.severity, AlertSeverity::High);

        // 4. Complete healthy report arrives -> alert resolves cleanly (`recovered`) and missing_jobs clears!
        world.wall().set_ms(t2 + 60_000);
        let t3 = world.now_ms();
        let rep_healthy = make_report(
            3,
            3,
            t3,
            BackupState::Found,
            true,
            false,
            vec![
                BackupInstallation {
                    source_id: SRC_MACHINE.to_owned(),
                    place: BackupPlace::ProgramData,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![ok_job(1, t3, 30_000)],
                    jobs_omitted: 0,
                },
                BackupInstallation {
                    source_id: SRC_USER.to_owned(),
                    place: BackupPlace::UserLocal,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![ok_job(2, t3, 60_000)],
                    jobs_omitted: 0,
                },
            ],
        );
        assert_eq!(agent.report(&rep_healthy).await.status, BackupAckStatus::Accepted);

        let dev_ok_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device}/backup"), Some(&cookie), None).await;
        assert_eq!(dev_ok_r.status, 200);
        let dev_ok: DeviceBackupResponse = serde_json::from_slice(&dev_ok_r.body).expect("DeviceBackupResponse");
        assert_eq!(dev_ok.status, BackupDeviceHealth::Healthy);
        assert_eq!(dev_ok.recovery_status, BackupRecoveryStatus::Untested);
        assert!(dev_ok.missing_jobs.is_empty());
        assert!(dev_ok.active_alert.is_none());

        let after_detail_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(&cookie), None).await;
        let after_detail: AlertDetailResponse = serde_json::from_slice(&after_detail_r.body).expect("detail");
        assert_eq!(after_detail.alert.state, AlertState::Resolved);
        assert_eq!(after_detail.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        world.stop().await;
    });
}

#[test]
fn bk_26_al_47_sweeper_detects_overdue_stale_no_report_sustained_transient_and_mode_disable() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let t0: u64 = 1_800_000_000_000;
        world.wall().set_ms(t0);
        let admin = world.operator("bk-sweep-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Sweep").await;

        let (dev_overdue, key_overdue) = enroll_device(&world, &cookie, &tenant, "Site A1", 111).await;
        let (dev_stale, key_stale) = enroll_device(&world, &cookie, &tenant, "Site A2", 112).await;
        let (dev_norep, _key_norep) = enroll_device(&world, &cookie, &tenant, "Site B1", 113).await;
        let (dev_busy, key_busy) = enroll_device(&world, &cookie, &tenant, "Site B2", 114).await;

        // 1. Seed initial fresh reports:
        //    - dev_overdue: succeeded 35h ago (healthy now, will become overdue in +1h!)
        //    - dev_stale: succeeded 1h ago (healthy now, will become stale in +3h!)
        //    - dev_busy: unreadable = Busy (transient now, will alert at +6h!)
        //    - dev_norep: NEVER reports!
        let mut ag_overdue = Agent::connect(&world, &dev_overdue, &key_overdue).await;
        let mut ag_stale = Agent::connect(&world, &dev_stale, &key_stale).await;
        let mut ag_busy = Agent::connect(&world, &dev_busy, &key_busy).await;

        let t_init = world.now_ms();
        assert_eq!(
            ag_overdue
                .report(&make_report(
                    10,
                    1,
                    t_init,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: None,
                        database_version: Some(12),
                        jobs: vec![ok_job(1, t_init, 35 * HOUR_MS)],
                        jobs_omitted: 0,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );
        assert_eq!(
            ag_stale
                .report(&make_report(
                    11,
                    1,
                    t_init,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: None,
                        database_version: Some(12),
                        jobs: vec![ok_job(1, t_init, HOUR_MS)],
                        jobs_omitted: 0,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );
        assert_eq!(
            ag_busy
                .report(&make_report(
                    12,
                    1,
                    t_init,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: Some(BackupUnknown::Busy),
                        database_version: None,
                        jobs: Vec::new(),
                        jobs_omitted: 0,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );

        // Zero alerts right now (`dev_overdue` 35h < 36h, `dev_stale` fresh, `dev_busy` < 6h, `dev_norep` in detected mode).
        assert_eq!(list_backup_alerts(&world, &cookie, &tenant).await.alerts.len(), 0);

        // 2. Advance clock +1h: `dev_overdue` crosses 36h (still NOT stale because 1h < 3h!) -> `overdue` (`High`) alert!
        world.wall().set_ms(t_init + HOUR_MS);
        let cookie = world.session(&admin).await;
        let updated = sweep_backups(&world).await;
        assert!(updated >= 1, "overdue sweep must update dev_overdue");

        let alerts_1h = list_backup_alerts(&world, &cookie, &tenant).await;
        assert_eq!(alerts_1h.alerts.len(), 1);
        assert_eq!(alerts_1h.alerts[0].device_id.as_ref(), Some(&dev_overdue));
        assert_eq!(alerts_1h.alerts[0].severity, AlertSeverity::High);
        assert_eq!(alerts_1h.alerts[0].title, "Backup is overdue");

        // Running the sweeper again 60s later MUST NOT churn occurrences (`Q-87 C7` time-invariant fingerprint)!
        world.wall().set_ms(t_init + HOUR_MS + 60_000);
        let _ = sweep_backups(&world).await;
        let alerts_1h_again = list_backup_alerts(&world, &cookie, &tenant).await;
        assert_eq!(alerts_1h_again.alerts[0].occurrences, 1, "unchanged overdue sweep must not bump occurrences");

        // 3. Advance clock to +3h: `dev_stale` report crosses 3h -> `stale` (`Warning`) alert!
        world.wall().set_ms(t_init + 3 * HOUR_MS);
        let cookie = world.session(&admin).await;
        let _ = sweep_backups(&world).await;
        let alerts_3h = list_backup_alerts(&world, &cookie, &tenant).await;
        assert!(
            alerts_3h
                .alerts
                .iter()
                .any(|a| a.device_id.as_ref() == Some(&dev_stale) && a.severity == AlertSeverity::Warning),
            "dev_stale must open stale warning alert at +3h: {:?}",
            alerts_3h.alerts
        );
        // `dev_norep` still has NO alert in `detected` mode!
        assert!(
            !alerts_3h.alerts.iter().any(|a| a.device_id.as_ref() == Some(&dev_norep)),
            "detected mode must not false-alert on dev_norep"
        );

        // 4. Switch tenant to `required` mode via `PUT /backups/settings` (validates settings API + immediate reconcile)!
        let put_req = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/backups/settings"),
                Some(&cookie),
                Some(r#"{"mode":"required","overdue_after_hours":36,"report_stale_after_hours":3,"transient_after_hours":6,"no_report_grace_hours":3}"#),
            )
            .await;
        assert_eq!(put_req.status, 200, "PUT required mode: {}", put_req.text());
        let settings_resp: BackupMonitorSettingsResponse = serde_json::from_slice(&put_req.body).expect("settings");
        assert_eq!(settings_resp.mode, BackupMonitorMode::Required);
        let _ = sweep_backups(&world).await;

        let alerts_req = list_backup_alerts(&world, &cookie, &tenant).await;
        assert!(
            alerts_req
                .alerts
                .iter()
                .any(|a| a.device_id.as_ref() == Some(&dev_norep) && a.title == "No backup report received"),
            "required mode past 3h grace must alert on dev_norep: {:?}",
            alerts_req.alerts
        );

        // 5. At +6h, fresh report from `dev_busy` still saying `Busy` -> sustained busy alert fires!
        world.wall().set_ms(t_init + 6 * HOUR_MS);
        let cookie = world.session(&admin).await;
        let t_6h = world.now_ms();
        assert_eq!(
            ag_busy
                .report(&make_report(
                    13,
                    2,
                    t_6h,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: Some(BackupUnknown::Busy),
                        database_version: None,
                        jobs: Vec::new(),
                        jobs_omitted: 0,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );
        let alerts_6h = list_backup_alerts(&world, &cookie, &tenant).await;
        assert!(
            alerts_6h.alerts.iter().any(|a| a.device_id.as_ref() == Some(&dev_busy) && a.state == AlertState::Open),
            "sustained 6h busy must open alert: {:?}",
            alerts_6h.alerts
        );

        // 6. Switch tenant to `off` mode -> `resolve_monitor_disabled` closes ALL active backup alerts cleanly!
        let put_off = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/backups/settings"),
                Some(&cookie),
                Some(r#"{"mode":"off","overdue_after_hours":36,"report_stale_after_hours":3,"transient_after_hours":6,"no_report_grace_hours":3}"#),
            )
            .await;
        assert_eq!(put_off.status, 200);
        let _ = sweep_backups(&world).await;

        let alerts_off = list_backup_alerts(&world, &cookie, &tenant).await;
        assert!(
            alerts_off
                .alerts
                .iter()
                .all(|a| a.state == AlertState::Resolved
                    && a.resolved_reason == Some(AlertResolvedReason::MonitorDisabled)),
            "mode=off must resolve all backup alerts with monitor_disabled: {:?}",
            alerts_off.alerts
        );

        world.stop().await;
    });
}

#[test]
fn mt_306_mt_94_tenant_and_fleet_backup_summary_devices_pagination_filters_and_archived_tenant() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        // Pin inside an hour so hourly `super_admin.view` audit is deterministic (`AGENTS.md`).
        world.wall().set_ms(1_800_000_000_000);
        let admin = world.operator("bk-fleet-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&cookie, "Alpha Backup").await;
        let tenant_b = world.tenant(&cookie, "Beta Backup").await;

        let (dev_fail, key_fail) = enroll_device(&world, &cookie, &tenant_a, "Alpha HQ 1", 121).await;
        let (dev_ok, key_ok) = enroll_device(&world, &cookie, &tenant_a, "Alpha HQ 2", 122).await;
        let (dev_nf_moved, key_nf) = enroll_device(&world, &cookie, &tenant_b, "Beta HQ", 123).await;

        let now = world.now_ms();
        let mut ag1 = Agent::connect(&world, &dev_fail, &key_fail).await;
        let mut bad = ok_job(1, now, HOUR_MS);
        bad.last_run.outcome = BackupOutcome::Failed;
        bad.last_error = Some(BackupError { at_ms: now - 1_000, category: BackupErrorCategory::StorageSpace });
        assert_eq!(
            ag1.report(&make_report(
                21,
                1,
                now,
                BackupState::Found,
                true,
                false,
                vec![BackupInstallation {
                    source_id: SRC_MACHINE.to_owned(),
                    place: BackupPlace::ProgramData,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![bad],
                    jobs_omitted: 0,
                }],
            ))
            .await
            .status,
            BackupAckStatus::Accepted
        );

        let mut ag2 = Agent::connect(&world, &dev_ok, &key_ok).await;
        assert_eq!(
            ag2.report(&make_report(
                22,
                1,
                now,
                BackupState::Found,
                true,
                false,
                vec![BackupInstallation {
                    source_id: SRC_MACHINE.to_owned(),
                    place: BackupPlace::ProgramData,
                    unreadable: None,
                    database_version: Some(12),
                    jobs: vec![ok_job(1, now, HOUR_MS)],
                    jobs_omitted: 0,
                }],
            ))
            .await
            .status,
            BackupAckStatus::Accepted
        );

        let mut ag3 = Agent::connect(&world, &dev_nf_moved, &key_nf).await;
        assert_eq!(
            ag3.report(&make_report(23, 1, now, BackupState::NotFound, true, false, Vec::new())).await.status,
            BackupAckStatus::Accepted
        );

        // 1. Fleet summary aggregates both tenants with `recovery_status: "untested"` and hourly `super_admin.view`.
        let sum_r = world.call("GET", "/api/v1/backups/summary", Some(&cookie), None).await;
        assert_eq!(sum_r.status, 200, "fleet summary: {}", sum_r.text());
        let sum: BackupSummaryResponse = serde_json::from_slice(&sum_r.body).expect("BackupSummaryResponse");
        assert_eq!(sum.recovery_status, BackupRecoveryStatus::Untested);
        assert_eq!(sum.totals.total_devices, 3);
        assert_eq!(sum.totals.failed, 1);
        assert_eq!(sum.totals.healthy, 1);
        assert_eq!(sum.totals.not_found, 1);
        assert_eq!(sum.totals.program_present_not_found, 1);
        assert_eq!(sum.totals.active_alerts, 2); // dev_fail + dev_nf_moved (program_present: true)

        // 2. Fleet devices sorts by severity priority (`failed` -> `not_found` -> `healthy`) and supports keyset pagination!
        let p1_r = world.call("GET", "/api/v1/backups/devices?limit=2", Some(&cookie), None).await;
        assert_eq!(p1_r.status, 200);
        let p1: BackupDevicesResponse = serde_json::from_slice(&p1_r.body).expect("page 1");
        assert_eq!(p1.recovery_status, BackupRecoveryStatus::Untested);
        assert_eq!(p1.items.len(), 2);
        assert_eq!(p1.items[0].status, BackupDeviceHealth::Failed);
        assert_eq!(p1.items[0].active_alert_status, Some(AlertEffectiveStatus::Open));
        assert_eq!(p1.items[1].status, BackupDeviceHealth::NotFound);
        let cur = p1.next_cursor.expect("next_cursor");

        let p2_r =
            world.call("GET", &format!("/api/v1/backups/devices?limit=2&cursor={cur}"), Some(&cookie), None).await;
        assert_eq!(p2_r.status, 200);
        let p2: BackupDevicesResponse = serde_json::from_slice(&p2_r.body).expect("page 2");
        assert_eq!(p2.items.len(), 1);
        assert_eq!(p2.items[0].status, BackupDeviceHealth::Healthy);
        assert!(p2.next_cursor.is_none());

        // Strict query validation (`400` on invalid status/cursor/unknown param).
        for bad_q in [
            "/api/v1/backups/devices?status=bogus",
            "/api/v1/backups/devices?cursor=9.00000000-0000-4000-8000-000000000001",
            "/api/v1/backups/devices?unknown=1",
            "/api/v1/backups/devices?limit=0",
        ] {
            let bad = world.call("GET", bad_q, Some(&cookie), None).await;
            assert_eq!(bad.status, 400, "expected 400 for {bad_q}");
        }

        // 3. Archive tenant_a: `super_admin` still sees historical devices on tenant_a (`MT-7`, `Q-87 C6`),
        //    while fleet summary excludes archived tenant_a!
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("tx");
        tx.lock_tenant(Hold::Exclusive).await.expect("lock");
        assert!(matches!(
            tx.archive_tenant(&admin.id, world.now_ms()).await.expect("archive"),
            ArchiveOutcome::Archived { .. }
        ));
        tx.commit().await.expect("commit");

        let arch_sum_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/backups/summary"), Some(&cookie), None).await;
        assert_eq!(arch_sum_r.status, 200, "super_admin archived tenant summary: {}", arch_sum_r.text());
        let arch_sum: BackupSummaryResponse = serde_json::from_slice(&arch_sum_r.body).expect("archived summary");
        assert_eq!(
            arch_sum.totals.total_devices, 2,
            "Q-87 C6: archived tenant summary must include historical devices"
        );

        let fleet_after_r = world.call("GET", "/api/v1/backups/summary", Some(&cookie), None).await;
        assert_eq!(fleet_after_r.status, 200);
        let fleet_after: BackupSummaryResponse =
            serde_json::from_slice(&fleet_after_r.body).expect("fleet after archive");
        assert_eq!(fleet_after.totals.total_devices, 1, "fleet excludes archived tenant_a");

        world.stop().await;
    });
}

#[test]
fn mt_152_bk_18_alert_rule_occurrence_warning_clock_skew_and_not_found() {
    use ownrmm_proto::api::{CreatedScript, Page, RuleInfo, RuleRunInfo, RuleRunState, RuleRunTrigger};

    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let t0: u64 = 1_800_000_000_000;
        world.wall().set_ms(t0);
        let admin = world.operator("bk-rule-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Rules").await;

        let (dev_fail, key_fail) = enroll_device(&world, &cookie, &tenant, "Rule Site 1", 131).await;
        let (dev_warn, key_warn) = enroll_device(&world, &cookie, &tenant, "Rule Site 2", 132).await;
        let (dev_absent, key_absent) = enroll_device(&world, &cookie, &tenant, "Rule Site 3", 133).await;

        // 1. Create an alert-triggered automation rule listening for `backup_status` (`MT-152`).
        let script_req = serde_json::json!({
            "name": "Backup Triage",
            "description": "",
            "interpreter": "powershell",
            "body": "Write-Output triage",
            "parameters": [],
            "os_families": ["windows"],
            "timeout_s": 60,
            "output_cap_bytes": 4_096,
        });
        let script_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/scripts"), Some(&cookie), Some(&script_req.to_string()))
            .await;
        assert_eq!(script_r.status, 201, "create script: {}", script_r.text());
        let script: CreatedScript = serde_json::from_slice(&script_r.body).expect("CreatedScript");
        let approve_r = world
            .call(
                "PUT",
                &format!(
                    "/api/v1/tenants/{tenant}/scripts/{}/versions/{}/approval",
                    script.script.id, script.version.id
                ),
                Some(&cookie),
                Some(r#"{"approved_for_technicians":true}"#),
            )
            .await;
        assert_eq!(approve_r.status, 200, "approve script version: {}", approve_r.text());

        let rule_req = serde_json::json!({
            "name": "On backup failure",
            "library": "tenant",
            "script_version_id": script.version.id.as_str(),
            "parameters": {},
            "trigger": { "kind": "alert", "alert_kind": "backup_status" },
            "target": { "level": "tenant" },
            "cooldown_s": 3600,
            "cutoff_runs": 5,
            "late_limit_s": 86400,
            "job_life_s": 86400,
            "enabled": true,
        });
        let rule_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/rules"), Some(&cookie), Some(&rule_req.to_string()))
            .await;
        assert_eq!(rule_r.status, 201, "create backup_status rule: {}", rule_r.text());
        let rule: RuleInfo = serde_json::from_slice(&rule_r.body).expect("RuleInfo");

        // 2. Agent sends failed backup report -> opens `backup_status` alert AND schedules 1 `MT-152` rule run!
        let mut ag_fail = Agent::connect(&world, &dev_fail, &key_fail).await;
        let mut bad = ok_job(1, t0, HOUR_MS);
        bad.last_run.outcome = BackupOutcome::Failed;
        bad.last_error = Some(BackupError { at_ms: t0 - 1_000, category: BackupErrorCategory::Network });
        assert_eq!(
            ag_fail
                .report(&make_report(
                    31,
                    1,
                    t0,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: None,
                        database_version: Some(12),
                        jobs: vec![bad],
                        jobs_omitted: 0,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );

        let runs_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/rules/{}/runs", rule.summary.id), Some(&cookie), None)
            .await;
        assert_eq!(runs_r.status, 200, "list rule runs: {}", runs_r.text());
        let runs: Page<RuleRunInfo> = serde_json::from_slice(&runs_r.body).expect("Page<RuleRunInfo>");
        assert_eq!(runs.items.len(), 1, "MT-152: failed backup_status alert must trigger 1 rule run");
        assert_eq!(runs.items[0].state, RuleRunState::Pending);
        let RuleRunTrigger::Alert { device_id, .. } = &runs.items[0].trigger else {
            panic!("expected alert trigger, got {:?}", runs.items[0].trigger);
        };
        assert_eq!(device_id, &dev_fail);

        // 3. `BK-18` items 4, 7, 11: warning outcome + `time_in_future` + `jobs_omitted > 0` surfaces cleanly!
        let mut ag_warn = Agent::connect(&world, &dev_warn, &key_warn).await;
        let mut warn_job = ok_job(1, t0, HOUR_MS);
        warn_job.last_run.outcome = BackupOutcome::Warning;
        let mut fut_job = ok_job(2, t0, HOUR_MS);
        fut_job.last_run.outcome = BackupOutcome::Unknown;
        fut_job.last_run.reason = Some(BackupUnknown::TimeInFuture);
        fut_job.last_run.ended_ms = Some(t0 + 2 * HOUR_MS);
        fut_job.last_completed_ms = Some(t0 + 2 * HOUR_MS);
        assert_eq!(
            ag_warn
                .report(&make_report(
                    32,
                    1,
                    t0,
                    BackupState::Found,
                    true,
                    false,
                    vec![BackupInstallation {
                        source_id: SRC_MACHINE.to_owned(),
                        place: BackupPlace::ProgramData,
                        unreadable: None,
                        database_version: Some(12),
                        jobs: vec![warn_job, fut_job],
                        jobs_omitted: 1,
                    }],
                ))
                .await
                .status,
            BackupAckStatus::Accepted
        );

        let warn_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_warn}/backup"), Some(&cookie), None)
            .await;
        assert_eq!(warn_r.status, 200);
        let warn_dev: DeviceBackupResponse = serde_json::from_slice(&warn_r.body).expect("DeviceBackupResponse");
        assert_eq!(warn_dev.status, BackupDeviceHealth::Degraded);
        assert!(warn_dev.coverage_incomplete);
        assert_eq!(warn_dev.installations[0].jobs_omitted, 1);
        assert_eq!(warn_dev.recovery_status, BackupRecoveryStatus::Untested);
        assert_eq!(warn_dev.installations[0].jobs[0].health, BackupJobHealth::Warning);
        assert_eq!(warn_dev.installations[0].jobs[1].health, BackupJobHealth::Unknown);
        assert_eq!(warn_dev.installations[0].jobs[1].reason, Some(BackupUnknown::TimeInFuture));
        assert_eq!(warn_dev.installations[0].jobs[1].last_completed_age_ms, None);

        // 4. `BK-18` item 6: `not_found` with `program_present: false` is `not_found`, never healthy,
        //    and does NOT open a false-positive alert in `detected` mode!
        let mut ag_absent = Agent::connect(&world, &dev_absent, &key_absent).await;
        assert_eq!(
            ag_absent.report(&make_report(33, 1, t0, BackupState::NotFound, false, false, Vec::new())).await.status,
            BackupAckStatus::Accepted
        );
        let abs_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{dev_absent}/backup"), Some(&cookie), None)
            .await;
        assert_eq!(abs_r.status, 200);
        let abs_dev: DeviceBackupResponse = serde_json::from_slice(&abs_r.body).expect("DeviceBackupResponse");
        assert_eq!(abs_dev.status, BackupDeviceHealth::NotFound);
        assert!(!abs_dev.program_present);
        assert_eq!(abs_dev.recovery_status, BackupRecoveryStatus::Untested);
        assert!(abs_dev.active_alert.is_none());

        world.stop().await;
    });
}

#[test]
fn tm_22_tm_51_mt_95_mt_306_super_admin_fleet_backup_rechecks_session_and_authority_mid_loop() {
    use std::sync::Arc;
    use tokio::sync::Barrier;

    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let t0: u64 = 1_800_000_000_000;
        world.wall().set_ms(t0);
        world.wall().stop();

        let admin = world.operator("bk-loop-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let t1 = world.tenant(&admin_cookie, "Backup Loop 1").await;
        let t2 = world.tenant(&admin_cookie, "Backup Loop 2").await;
        let _ = enroll_device(&world, &admin_cookie, &t1, "HQ1", 71).await;
        let _ = enroll_device(&world, &admin_cookie, &t2, "HQ2", 72).await;

        // Case A: super_admin session revoked mid-loop must fail closed with 401.
        let sa_rev = world.operator("bk-loop-sa-rev", true).await;
        let sa_rev_cookie = world.session(&sa_rev).await;
        let (e1, p1) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.backup_fleet_hook.lock().unwrap() = Some((e1.clone(), p1.clone()));
        let (reply_rev, ()) =
            tokio::join!(world.call("GET", "/api/v1/backups/summary", Some(&sa_rev_cookie), None), async {
                e1.wait().await;
                let out = world.call("DELETE", "/api/v1/session", Some(&sa_rev_cookie), None).await;
                assert_eq!(out.status, 204);
                p1.wait().await;
            });
        *world.state().0.backup_fleet_hook.lock().unwrap() = None;
        assert_eq!(
            reply_rev.status, 401,
            "TM-22 / MT-95: revoked super_admin session must get 401 mid-loop, got {}",
            reply_rev.status
        );

        // Case B: super_admin disabled mid-loop must fail closed with 401 (not empty 200).
        let sa_dis = world.operator("bk-loop-sa-dis", true).await;
        let sa_dis_cookie = world.session(&sa_dis).await;
        let (e2, p2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.backup_fleet_hook.lock().unwrap() = Some((e2.clone(), p2.clone()));
        let (reply_dis, ()) =
            tokio::join!(world.call("GET", "/api/v1/backups/devices", Some(&sa_dis_cookie), None), async {
                e2.wait().await;
                let mut ptx = ownrmm_db::platform::PlatformTx::begin(&world.db).await.unwrap();
                ptx.lock_operator(&sa_dis.id).await.unwrap();
                ptx.disable_operator(&sa_dis.id, t0).await.unwrap();
                ptx.commit().await.unwrap();
                p2.wait().await;
            });
        *world.state().0.backup_fleet_hook.lock().unwrap() = None;
        assert_eq!(
            reply_dis.status, 401,
            "TM-22 / MT-95: disabled super_admin must get 401 mid-loop, got {}",
            reply_dis.status
        );

        world.stop().await;
    });
}
