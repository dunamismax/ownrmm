//! Pure deterministic tests for `ownrmm_policy::backup` and `resolve_monitor_disabled` (`P4.2`;
//! `docs/spec/backup-monitoring.md`, `BK-18` to `BK-28`; `docs/spec/alerting.md`, `AL-6.3`, `AL-47`).

use ownrmm_policy::{
    BACKUP_FUTURE_SKEW_TOLERANCE_MS, BACKUP_HOUR_MS, BackupAlertAction, BackupMonitorSettings, BackupReportInput,
    BackupSummaryAccumulator, BackupTrackerState, DeviceBackupEvalInput, DeviceTimeAge, MonitorEval,
    MonitorObservation, MonitorPolicyConfig, MonitorSnapshot, device_time_age, evaluate_device_backup,
    evaluate_monitor, report_since_made_ms, resolve_monitor_disabled,
};
use ownrmm_proto::alert::{AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorKind, MonitorPhase};
use ownrmm_proto::api::{
    BackupDeviceHealth, BackupJobHealth, BackupMonitorMode, BackupRecoveryStatus, BackupScopeLabel,
};
use ownrmm_proto::backup::{
    BackupError, BackupErrorCategory, BackupInstallation, BackupJob, BackupOutcome, BackupPlace, BackupReport,
    BackupRun, BackupState, BackupUnknown,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::InventoryTimeSource;

const T0: u64 = 1_800_000_000_000;
const SRC_A: &str = "0123456789abcdef";
const SRC_B: &str = "fedcba9876543210";

fn dev_id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn success_job(job_id: u64, device_now_ms: u64, age_ms: u64) -> BackupJob {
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

fn found_report(
    byte: u8,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    device_now_ms: u64,
    installations: Vec<BackupInstallation>,
    incomplete: bool,
) -> BackupReport {
    BackupReport {
        report_id: Id::from_bytes([byte; 16]),
        sequence: 1,
        collected_at_ms,
        time_source,
        device_now_ms,
        state: BackupState::Found,
        program_present: true,
        incomplete,
        installations,
    }
}

fn base_input<'a>(
    device: &'a Id,
    current_report: Option<BackupReportInput<'a>>,
    now_ms: u64,
) -> DeviceBackupEvalInput<'a> {
    DeviceBackupEvalInput {
        device_id: device,
        enrolled_at_ms: T0,
        current_report,
        previous_report: None,
        settings: BackupMonitorSettings::default(),
        prior_tracker: None,
        has_active_alert: false,
        active_alert_severity: None,
        now_ms,
    }
}

#[test]
fn bk_18_item_1_no_report_is_unknown_never_healthy_and_respects_mode_and_grace() {
    let device = dev_id(1);
    let now = T0 + 10 * BACKUP_HOUR_MS;

    // Default `detected` mode: no_report is never healthy, recovery is untested, and monitor is disabled (no false-positive spam).
    let detected = evaluate_device_backup(&base_input(&device, None, now));
    assert_eq!(detected.status, BackupDeviceHealth::NoReport);
    assert_eq!(detected.recovery_status, BackupRecoveryStatus::Untested);
    assert_eq!(detected.alert_action, BackupAlertAction::DisableMonitor);

    // `required` mode inside grace window (exact boundary - 1 ms): still `no_report` (never healthy), no alert yet.
    let mut req_before = base_input(&device, None, T0 + 3 * BACKUP_HOUR_MS - 1);
    req_before.settings.mode = BackupMonitorMode::Required;
    let before = evaluate_device_backup(&req_before);
    assert_eq!(before.status, BackupDeviceHealth::NoReport);
    assert_eq!(before.recovery_status, BackupRecoveryStatus::Untested);
    assert_eq!(before.alert_action, BackupAlertAction::Evaluate(MonitorEval::Healthy));

    // `required` mode at exact grace boundary (`3h`): alerts as warning (`no_report`).
    let mut req_at = base_input(&device, None, T0 + 3 * BACKUP_HOUR_MS);
    req_at.settings.mode = BackupMonitorMode::Required;
    let at = evaluate_device_backup(&req_at);
    assert_eq!(at.status, BackupDeviceHealth::NoReport);
    assert_eq!(at.recovery_status, BackupRecoveryStatus::Untested);
    match at.alert_action {
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity, ref detail, .. }) => {
            assert_eq!(severity, AlertSeverity::Warning);
            assert_eq!(
                detail.get("device_status").and_then(|v| format!("{v:?}").into()),
                Some("Str(\"no_report\")".into())
            );
            assert_eq!(detail.get("recovery_status"), Some(&ownrmm_proto::json::Value::Str("untested".into())));
        }
        other => panic!("expected Failing, got {other:?}"),
    }
}

#[test]
fn bk_18_item_2_bk_20_report_staleness_exact_boundary_and_preserves_high_severity() {
    let device = dev_id(2);
    let report = found_report(
        1,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![success_job(1, T0, BACKUP_HOUR_MS)],
            jobs_omitted: 0,
        }],
        false,
    );
    let current = BackupReportInput { report: &report, received_at_ms: T0 };

    // 3h - 1ms: still fresh -> healthy.
    let fresh = evaluate_device_backup(&base_input(&device, Some(current), T0 + 3 * BACKUP_HOUR_MS - 1));
    assert!(!fresh.report_stale);
    assert_eq!(fresh.status, BackupDeviceHealth::Healthy);
    assert_eq!(fresh.recovery_status, BackupRecoveryStatus::Untested);

    // Exact 3h: stale -> warning alert, never healthy, still surfaces last-known installations.
    let stale = evaluate_device_backup(&base_input(&device, Some(current), T0 + 3 * BACKUP_HOUR_MS));
    assert!(stale.report_stale);
    assert_eq!(stale.status, BackupDeviceHealth::Stale);
    assert_eq!(stale.installations.len(), 1);
    assert!(matches!(
        stale.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::Warning, .. })
    ));

    // When the underlying report was already `Failed` (High), going stale MUST preserve High severity (`BK-24.3`).
    let mut failed_report = report.clone();
    failed_report.installations[0].jobs[0].last_run.outcome = BackupOutcome::Failed;
    let current_failed = BackupReportInput { report: &failed_report, received_at_ms: T0 };
    let stale_failed = evaluate_device_backup(&base_input(&device, Some(current_failed), T0 + 3 * BACKUP_HOUR_MS));
    assert_eq!(stale_failed.status, BackupDeviceHealth::Stale);
    assert!(matches!(
        stale_failed.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));
}

#[test]
fn bk_18_item_3_bk_20_clock_safe_age_device_skew_offline_wait_and_future_clamp() {
    // PC clock is 5 hours ahead of server clock (`device_now = T0 + 5h`), report waited offline 2h before arriving (`ServerEstimate`).
    let since_made_est =
        report_since_made_ms(T0, InventoryTimeSource::ServerEstimate, T0 + 2 * BACKUP_HOUR_MS, T0 + 3 * BACKUP_HOUR_MS);
    assert_eq!(since_made_est, 3 * BACKUP_HOUR_MS, "offline wait + elapsed since receipt");

    // Malicious/buggy future `collected_at_ms > received_at_ms` is clamped to `received_at_ms` so overdue cannot be suppressed.
    let since_made_clamped = report_since_made_ms(
        T0 + 99 * BACKUP_HOUR_MS,
        InventoryTimeSource::ServerEstimate,
        T0 + 2 * BACKUP_HOUR_MS,
        T0 + 3 * BACKUP_HOUR_MS,
    );
    assert_eq!(since_made_clamped, BACKUP_HOUR_MS);

    // `DeviceWallClock` ignores `collected_at_ms` and counts strictly from `received_at_ms`.
    let since_made_wall = report_since_made_ms(
        T0 - 50 * BACKUP_HOUR_MS,
        InventoryTimeSource::DeviceWallClock,
        T0 + 2 * BACKUP_HOUR_MS,
        T0 + 3 * BACKUP_HOUR_MS,
    );
    assert_eq!(since_made_wall, BACKUP_HOUR_MS);

    // Up to +600_000 ms (10 min) ahead of `device_now_ms` clamps to 0 in-report age; +600_001 ms yields `Future`.
    let pc_now = T0 + 5 * BACKUP_HOUR_MS;
    assert_eq!(device_time_age(pc_now, pc_now + BACKUP_FUTURE_SKEW_TOLERANCE_MS, 5_000), DeviceTimeAge::Age(5_000));
    assert_eq!(device_time_age(pc_now, pc_now + BACKUP_FUTURE_SKEW_TOLERANCE_MS + 1, 5_000), DeviceTimeAge::Future);

    // Full evaluator test with PC clock 5 hours behind server clock and 10-min future skew: still Healthy!
    let device = dev_id(3);
    let skewed_pc_now = T0 - 5 * BACKUP_HOUR_MS;
    let mut job = success_job(7, skewed_pc_now, 0);
    job.last_completed_ms = Some(skewed_pc_now + BACKUP_FUTURE_SKEW_TOLERANCE_MS);
    let report = found_report(
        3,
        T0,
        InventoryTimeSource::ServerEstimate,
        skewed_pc_now,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![job],
            jobs_omitted: 0,
        }],
        false,
    );
    let eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &report, received_at_ms: T0 }),
        T0 + 10_000,
    ));
    assert_eq!(eval.status, BackupDeviceHealth::Healthy);
    assert_eq!(eval.installations[0].jobs[0].last_completed_age_ms, Some(10_000));

    // +600_001 ms future timestamp -> `unknown` (`time_in_future`, High)!
    let mut future_report = report;
    future_report.installations[0].jobs[0].last_completed_ms =
        Some(skewed_pc_now + BACKUP_FUTURE_SKEW_TOLERANCE_MS + 1);
    let future_eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &future_report, received_at_ms: T0 }),
        T0 + 10_000,
    ));
    assert_eq!(future_eval.status, BackupDeviceHealth::Degraded);
    assert_eq!(future_eval.installations[0].jobs[0].health, BackupJobHealth::Unknown);
    assert_eq!(future_eval.installations[0].jobs[0].reason, Some(BackupUnknown::TimeInFuture));
    assert!(matches!(
        future_eval.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));
}

#[test]
fn bk_18_items_4_5_warning_overdue_and_sustained_not_finished_and_busy() {
    let device = dev_id(4);

    // 1. `warning` outcome within overdue window -> degraded (`warning`), never healthy.
    let warn_job = BackupJob {
        job_id: 1,
        last_run: BackupRun {
            outcome: BackupOutcome::Warning,
            reason: None,
            started_ms: Some(T0 - 2 * BACKUP_HOUR_MS),
            ended_ms: Some(T0 - BACKUP_HOUR_MS),
            duration_ms: Some(BACKUP_HOUR_MS),
        },
        last_completed_ms: Some(T0 - BACKUP_HOUR_MS),
        last_error: None,
    };
    let warn_rep = found_report(
        4,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![warn_job],
            jobs_omitted: 0,
        }],
        false,
    );
    let warn_eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &warn_rep, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(warn_eval.status, BackupDeviceHealth::Degraded);
    assert_eq!(warn_eval.installations[0].jobs[0].health, BackupJobHealth::Warning);
    assert!(!warn_eval.installations[0].jobs[0].is_overdue);
    assert!(matches!(
        warn_eval.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::Warning, .. })
    ));

    // 2. Succeeded previously, now at exact `36h - 1ms` -> Healthy; at exact `36h` -> Overdue (`High`)!
    let ok_35h = found_report(
        5,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![success_job(1, T0, 35 * BACKUP_HOUR_MS)],
            jobs_omitted: 0,
        }],
        false,
    );
    let before_overdue = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &ok_35h, received_at_ms: T0 }),
        T0 + BACKUP_HOUR_MS - 1,
    ));
    assert_eq!(before_overdue.status, BackupDeviceHealth::Healthy);
    assert!(!before_overdue.installations[0].jobs[0].is_overdue);

    let at_overdue = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &ok_35h, received_at_ms: T0 }),
        T0 + BACKUP_HOUR_MS,
    ));
    assert_eq!(at_overdue.status, BackupDeviceHealth::Overdue);
    assert_eq!(at_overdue.installations[0].jobs[0].health, BackupJobHealth::Overdue);
    assert!(at_overdue.installations[0].jobs[0].is_overdue);
    assert!(matches!(
        at_overdue.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));

    // 3. `not_finished` under 6h -> `in_progress` (no new alert; holds open alert via `NoOpinion`); at 6h -> `stuck_running` (`High`)!
    let running_job = BackupJob {
        job_id: 2,
        last_run: BackupRun {
            outcome: BackupOutcome::Unknown,
            reason: Some(BackupUnknown::NotFinished),
            started_ms: Some(T0 - 5 * BACKUP_HOUR_MS),
            ended_ms: None,
            duration_ms: None,
        },
        last_completed_ms: Some(T0 - 20 * BACKUP_HOUR_MS),
        last_error: None,
    };
    let running_rep = found_report(
        6,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![running_job],
            jobs_omitted: 0,
        }],
        false,
    );
    let mut in_prog_in = base_input(
        &device,
        Some(BackupReportInput { report: &running_rep, received_at_ms: T0 }),
        T0 + BACKUP_HOUR_MS - 1,
    );
    let in_prog = evaluate_device_backup(&in_prog_in);
    assert_eq!(in_prog.status, BackupDeviceHealth::InProgress);
    assert_eq!(in_prog.installations[0].jobs[0].health, BackupJobHealth::InProgress);
    assert_eq!(in_prog.alert_action, BackupAlertAction::Evaluate(MonitorEval::Healthy));

    // If an alert was already open, transient `in_progress` yields `NoOpinion` (holds open alert!).
    in_prog_in.has_active_alert = true;
    in_prog_in.active_alert_severity = Some(AlertSeverity::High);
    let held = evaluate_device_backup(&in_prog_in);
    assert_eq!(held.alert_action, BackupAlertAction::Evaluate(MonitorEval::NoOpinion));

    // At exact 6h running -> `stuck_running` (`High`)!
    let stuck = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &running_rep, received_at_ms: T0 }),
        T0 + BACKUP_HOUR_MS,
    ));
    assert_eq!(stuck.status, BackupDeviceHealth::Degraded);
    assert_eq!(stuck.installations[0].jobs[0].health, BackupJobHealth::StuckRunning);
    assert!(matches!(
        stuck.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));

    // 4. Transient installation `unreadable = Some(Busy)` reaches `in_progress` (not `no_jobs`!) and alerts at 6h via tracker!
    let busy_inst_rep = found_report(
        7,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: Some(BackupUnknown::Busy),
            database_version: None,
            jobs: Vec::new(),
            jobs_omitted: 0,
        }],
        false,
    );
    let busy_t0 = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &busy_inst_rep, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(
        busy_t0.status,
        BackupDeviceHealth::InProgress,
        "Q-87 C3: transient busy installation must NOT trigger no_jobs"
    );
    assert_eq!(busy_t0.alert_action, BackupAlertAction::Evaluate(MonitorEval::Healthy));
    assert_eq!(busy_t0.next_tracker.inst_transient_since_ms.len(), 1);

    // Same busy installation 6h later (with fresh report at T0+6h carrying prior tracker) -> `degraded` (`Warning`)!
    let busy_rep_6h = found_report(
        8,
        T0 + 6 * BACKUP_HOUR_MS,
        InventoryTimeSource::ServerEstimate,
        T0 + 6 * BACKUP_HOUR_MS,
        busy_inst_rep.installations.clone(),
        false,
    );
    let mut busy_in_6h = base_input(
        &device,
        Some(BackupReportInput { report: &busy_rep_6h, received_at_ms: T0 + 6 * BACKUP_HOUR_MS }),
        T0 + 6 * BACKUP_HOUR_MS,
    );
    busy_in_6h.prior_tracker = Some(&busy_t0.next_tracker);
    let busy_6h = evaluate_device_backup(&busy_in_6h);
    assert_eq!(busy_6h.status, BackupDeviceHealth::Degraded);
    assert!(matches!(
        busy_6h.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::Warning, .. })
    ));

    // 5. Severity inversion check (Q-87 M2): Interrupted job that is ALSO overdue alerts at `High` (not `Warning`)!
    let interrupted_overdue = BackupJob {
        job_id: 9,
        last_run: BackupRun {
            outcome: BackupOutcome::Interrupted,
            reason: None,
            started_ms: Some(T0 - 2_000),
            ended_ms: Some(T0 - 1_000),
            duration_ms: Some(1_000),
        },
        last_completed_ms: Some(T0 - 48 * BACKUP_HOUR_MS),
        last_error: Some(BackupError { at_ms: T0 - 1_000, category: BackupErrorCategory::CancelledOrTimeout }),
    };
    let int_rep = found_report(
        9,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![BackupInstallation {
            source_id: SRC_A.to_owned(),
            place: BackupPlace::ProgramData,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![interrupted_overdue],
            jobs_omitted: 0,
        }],
        false,
    );
    let int_eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &int_rep, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(int_eval.status, BackupDeviceHealth::Overdue);
    assert!(int_eval.installations[0].jobs[0].is_overdue);
    assert!(matches!(
        int_eval.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));
}

#[test]
fn bk_18_items_6_7_8_9_10_11_12_not_found_incomplete_retention_places_and_recovery_untested() {
    let device = dev_id(6);

    // Item 6: `not_found` with `program_present: false` vs `true` (`Q-219`).
    let nf_plain = BackupReport {
        report_id: Id::from_bytes([10; 16]),
        sequence: 1,
        collected_at_ms: T0,
        time_source: InventoryTimeSource::ServerEstimate,
        device_now_ms: T0,
        state: BackupState::NotFound,
        program_present: false,
        incomplete: false,
        installations: Vec::new(),
    };
    let eval_nf_det = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &nf_plain, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(eval_nf_det.status, BackupDeviceHealth::NotFound);
    assert!(!eval_nf_det.program_present);
    assert_eq!(eval_nf_det.recovery_status, BackupRecoveryStatus::Untested);
    assert_eq!(eval_nf_det.alert_action, BackupAlertAction::DisableMonitor);

    let mut nf_moved = nf_plain;
    nf_moved.program_present = true;
    let eval_nf_moved = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &nf_moved, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(eval_nf_moved.status, BackupDeviceHealth::NotFound);
    assert!(eval_nf_moved.program_present);
    assert!(matches!(
        eval_nf_moved.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::Warning, ref title, .. })
        if title == "Duplicati data folder not found"
    ));

    // Items 7, 8, 9, 10: Complete report with Job 1 (ProgramData, Failed) + Job 2 (UserLocal, Healthy),
    // followed by an `incomplete: true` report omitting Job 1 -> retains Job 1 in `missing_jobs` with `last_seen_ms`,
    // NEVER resolves the open alert, and preserves `High` severity!
    let mut failed_job = success_job(1, T0, 5 * BACKUP_HOUR_MS);
    failed_job.last_run.outcome = BackupOutcome::Failed;
    failed_job.last_error = Some(BackupError { at_ms: T0 - 10_000, category: BackupErrorCategory::Authentication });

    let prev_rep = found_report(
        11,
        T0,
        InventoryTimeSource::ServerEstimate,
        T0,
        vec![
            BackupInstallation {
                source_id: SRC_A.to_owned(),
                place: BackupPlace::ProgramData,
                unreadable: None,
                database_version: Some(12),
                jobs: vec![failed_job],
                jobs_omitted: 0,
            },
            BackupInstallation {
                source_id: SRC_B.to_owned(),
                place: BackupPlace::UserLocal,
                unreadable: None,
                database_version: Some(12),
                jobs: vec![success_job(2, T0, BACKUP_HOUR_MS)],
                jobs_omitted: 0,
            },
        ],
        false,
    );
    let prev_eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &prev_rep, received_at_ms: T0 }),
        T0,
    ));
    assert_eq!(prev_eval.installations[0].scope_label, BackupScopeLabel::Machine);
    assert_eq!(prev_eval.installations[1].scope_label, BackupScopeLabel::User);

    // Roundtrip tracker through canonical JSON (`monitor_states.last_detail`).
    let tracker_json = String::from_utf8(ownrmm_proto::json::to_canonical(&ownrmm_proto::json::Value::Object(
        prev_eval.next_tracker.to_last_detail_map(),
    )))
    .expect("utf8");
    let decoded_tracker = BackupTrackerState::from_last_detail_json(&tracker_json);
    assert_eq!(decoded_tracker, prev_eval.next_tracker);

    let incomplete_rep = found_report(
        12,
        T0 + 60_000,
        InventoryTimeSource::ServerEstimate,
        T0 + 60_000,
        vec![BackupInstallation {
            source_id: SRC_B.to_owned(),
            place: BackupPlace::UserLocal,
            unreadable: None,
            database_version: Some(12),
            jobs: vec![success_job(2, T0 + 60_000, BACKUP_HOUR_MS)],
            jobs_omitted: 0,
        }],
        true,
    );
    let mut inc_in = base_input(
        &device,
        Some(BackupReportInput { report: &incomplete_rep, received_at_ms: T0 + 60_000 }),
        T0 + 60_000,
    );
    inc_in.previous_report = Some(BackupReportInput { report: &prev_rep, received_at_ms: T0 });
    inc_in.prior_tracker = Some(&decoded_tracker);
    inc_in.has_active_alert = true;
    inc_in.active_alert_severity = Some(AlertSeverity::High);

    let inc_eval = evaluate_device_backup(&inc_in);
    assert!(inc_eval.coverage_incomplete);
    assert_eq!(inc_eval.status, BackupDeviceHealth::Degraded);
    assert_eq!(inc_eval.missing_jobs.len(), 1);
    assert_eq!(inc_eval.missing_jobs[0].place, BackupPlace::ProgramData);
    assert_eq!(inc_eval.missing_jobs[0].source_id, SRC_A);
    assert_eq!(inc_eval.missing_jobs[0].job_id, 1);
    assert_eq!(inc_eval.missing_jobs[0].last_seen_ms, T0);
    assert_eq!(inc_eval.missing_jobs[0].last_health, BackupJobHealth::Failed);
    assert!(matches!(
        inc_eval.alert_action,
        BackupAlertAction::Evaluate(MonitorEval::Failing { severity: AlertSeverity::High, .. })
    ));

    // Item 7: `jobs_omitted > 0` prevents healthy even when all visible jobs succeed.
    let mut omitted_rep = incomplete_rep;
    omitted_rep.incomplete = false;
    omitted_rep.installations[0].jobs_omitted = 2;
    let omitted_eval = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &omitted_rep, received_at_ms: T0 + 120_000 }),
        T0 + 120_000,
    ));
    assert!(omitted_eval.coverage_incomplete);
    assert_eq!(omitted_eval.status, BackupDeviceHealth::Degraded);

    // Time-invariant fingerprint (`Q-87 C7`): advancing `now_ms` by 60 s while status/severity/jobs stay identical
    // produces the EXACT same `verdict_fingerprint`!
    let eval_t1 = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &prev_rep, received_at_ms: T0 }),
        T0 + 60_000,
    ));
    let eval_t2 = evaluate_device_backup(&base_input(
        &device,
        Some(BackupReportInput { report: &prev_rep, received_at_ms: T0 }),
        T0 + 120_000,
    ));
    assert_eq!(eval_t1.verdict_fingerprint, eval_t2.verdict_fingerprint);

    // Summary accumulator checks.
    let mut acc = BackupSummaryAccumulator::new();
    let t_id = dev_id(90);
    let s_id = dev_id(91);
    acc.add_device(&t_id, "Clinic", BackupMonitorMode::Detected, &s_id, "HQ", &eval_nf_moved, true);
    let (totals, tenants, sites, truncated) = acc.finish(10);
    assert!(!truncated);
    assert_eq!(totals.total_devices, 1);
    assert_eq!(totals.not_found, 1);
    assert_eq!(totals.program_present_not_found, 1);
    assert_eq!(totals.active_alerts, 1);
    assert_eq!(tenants.len(), 1);
    assert_eq!(sites.len(), 1);
}

#[test]
fn al_6_3_al_47_3_resolve_monitor_disabled_closes_flapping_and_prevents_reopen() {
    let tenant = dev_id(50);
    let dedup = "backup_status:00000000-0000-4000-8000-000000000001";
    let cfg = MonitorPolicyConfig::for_kind(MonitorKind::BackupStatus);
    assert_eq!(cfg.stale_after_ms, ownrmm_policy::MAX_MONITOR_WINDOW_MS);

    let failing = || MonitorEval::Failing {
        severity: AlertSeverity::High,
        title: "Backup job failed".to_owned(),
        detail: Default::default(),
        owners_digest: None,
    };

    // Open -> recover -> reopen -> recover -> flap!
    let mut snap = MonitorSnapshot::default();
    let mut t = T0;
    for step in 0..4u64 {
        t += 1_000;
        let eval = if step % 2 == 0 { failing() } else { MonitorEval::Healthy };
        let out = evaluate_monitor(
            &tenant,
            dedup,
            &cfg,
            &snap,
            &MonitorObservation { observed_at_ms: t, observation_key: Some(format!("k{step}")), verdict: eval },
            t,
        )
        .expect("eval");
        snap = out.next;
    }
    assert!(snap.flapping, "must be flapping after 4 transitions in window");
    assert_eq!(snap.phase, MonitorPhase::Open);
    let old_alert_id = snap.alert_id.clone().expect("active alert");

    // `resolve_monitor_disabled` closes even a flapping incident unconditionally with `MonitorDisabled` and `notify_eligible = false`.
    t += 5_000;
    let disabled = resolve_monitor_disabled(&tenant, &snap, t);
    assert_eq!(disabled.next.phase, MonitorPhase::Healthy);
    assert!(disabled.next.alert_id.is_none());
    assert!(!disabled.next.flapping);
    assert!(disabled.next.flap_transitions_ms.is_empty());
    assert_eq!(disabled.next.last_resolved_reason, Some(AlertResolvedReason::MonitorDisabled));
    assert_eq!(disabled.events.len(), 1);
    assert_eq!(disabled.events[0].event_kind, AlertEventKind::Resolved);
    assert_eq!(disabled.events[0].state_after, AlertState::Resolved);
    assert!(!disabled.events[0].notify_eligible);

    // Re-enabling within `reopen_window_ms` MUST open a brand-new incident (NEVER reopen `MonitorDisabled`, amended `AL-6.3`).
    t += 5_000;
    let reopened = evaluate_monitor(
        &tenant,
        dedup,
        &cfg,
        &disabled.next,
        &MonitorObservation { observed_at_ms: t, observation_key: Some("re-enabled".to_owned()), verdict: failing() },
        t,
    )
    .expect("re-eval");
    let new_alert_id = reopened.next.alert_id.expect("new alert");
    assert_ne!(new_alert_id, old_alert_id, "AL-6.3: MonitorDisabled must never reopen in place");
    assert_eq!(reopened.events[0].event_kind, AlertEventKind::Opened);
}
