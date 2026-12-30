//! Duplicati backup monitoring, alerting integration, periodic freshness/overdue sweeper, and operator
//! backup API routes (`P4.2`; `docs/spec/backup-monitoring.md`, `BK-18` to `BK-28`;
//! `docs/spec/alerting.md`, `AL-47`; `docs/spec/multi-tenancy.md`, `MT-304` to `MT-309`).
//!
//! Seven operator routes:
//! - `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/backup` (`Action::SeeDevices`)
//! - `GET /api/v1/tenants/{tenant_id}/backups/summary` (`Action::SeeDevices`)
//! - `GET /api/v1/tenants/{tenant_id}/backups/devices` (`Action::SeeDevices`)
//! - `GET /api/v1/backups/summary` (`Access::Session`)
//! - `GET /api/v1/backups/devices` (`Access::Session`)
//! - `GET /api/v1/tenants/{tenant_id}/backups/settings` (`Action::SeeDevices`)
//! - `PUT /api/v1/tenants/{tenant_id}/backups/settings` (`Action::ManageTenantObjects`, ruling out `TagChangeWeakensDefender`)

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::{self, Claimed, SaPatchComplianceScope};
use ownrmm_db::{
    AuditRecord, BackupSweepDeviceRow, DeviceBackupAlertRow, DeviceBackupDetailSnapshot, ErrorKind, Hold,
    StoredBackupReport, SuperAdminView, TenantBackupSettings, TenantBackupSnapshot, TenantScope, TenantTx,
    UpdateTenantBackupSettingsInput, UpdatedTenantBackupSettings,
};
use ownrmm_policy::backup::{
    BackupAlertAction, BackupMonitorSettings, BackupReportInput, BackupSummaryAccumulator, BackupTrackerState,
    DeviceBackupEvalInput, EvaluatedDeviceBackup, backup_device_sort_key, backup_monitor_dedup_key,
    evaluate_device_backup,
};
use ownrmm_policy::monitor::{
    EvalOutcome, MonitorEval, MonitorObservation, MonitorPolicyConfig, evaluate_monitor, resolve_monitor_disabled,
};
use ownrmm_proto::alert::{MonitorKind, MonitorPhase};
use ownrmm_proto::api::{
    BackupDeviceHealth, BackupDeviceRow, BackupDevicesResponse, BackupRecoveryStatus, BackupSummaryResponse,
    DeviceBackupAlertSummary, DeviceBackupSummary, SMALL_REQUEST_BYTES, UpdateBackupMonitorSettingsRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use tokio::sync::{Notify, watch};
use tokio::time::Instant;

use crate::access::Granted;
use crate::authz::{Action, Condition, Facts, Verdict, decide as decide_authz};
use crate::devices::DEVICE_PARAMETER;
use crate::entropy::new_id;
use crate::log::{Log, Value as Logged};
use crate::monitor_worker::{
    MonitorEventActor, MonitorWorkerError, canonical_object_json, event_writes_from_planned, snapshot_from_record,
    transition_from_mutation, write_from_snapshot,
};
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};

/// Default periodic cadence for `BackupMonitorSweeper` (`MT-308.2`: 60 seconds).
pub const DEFAULT_BACKUP_SWEEP_INTERVAL: Duration = Duration::from_secs(60);

/// Default maximum active tenants claimed per periodic backup sweep pass (`MT-308.2`).
pub const DEFAULT_BACKUP_SWEEP_TENANTS_PER_PASS: u32 = 100;

/// Default active devices listed per keyset page during backup sweeps (`MT-308.2`).
pub const DEFAULT_BACKUP_SWEEP_DEVICES_PAGE: u32 = 100;

/// Default maximum pages scanned per tenant per backup sweep pass (`100 × 100 = 10,000` covering `MT-104`, `MT-308.2`).
pub const DEFAULT_BACKUP_SWEEP_MAX_PAGES_PER_TENANT: usize = 100;

/// Default maximum distinct tenants queued in `BackupMonitorSweeper` on settings updates (`MT-308.2`).
pub const DEFAULT_BACKUP_REEVAL_QUEUE_MAX: usize = 1_024;

/// Maximum decoded UTF-8 bytes accepted for the hostname substring filter `q` (`MT-306.3`).
pub const MAX_BACKUP_QUERY_BYTES: usize = 64;

/// Minimum interval between rate-limited queue-overflow warning logs.
const SWEEP_DROP_LOG_MIN_INTERVAL_MS: u64 = 10_000;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn reject_non_empty_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_some_and(|q| !q.is_empty()) { Err(Refusal::BadRequest) } else { Ok(()) }
}

fn named_device(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

const fn to_policy_settings(s: TenantBackupSettings) -> BackupMonitorSettings {
    BackupMonitorSettings {
        mode: s.mode,
        overdue_after_hours: s.overdue_after_hours,
        report_stale_after_hours: s.report_stale_after_hours,
        transient_after_hours: s.transient_after_hours,
        no_report_grace_hours: s.no_report_grace_hours,
    }
}

fn to_api_alert_summary(row: DeviceBackupAlertRow) -> DeviceBackupAlertSummary {
    DeviceBackupAlertSummary {
        alert_id: row.alert_id,
        state: row.state,
        effective_status: row.effective_status,
        severity: row.severity,
        flapping: row.flapping,
        observation_stale: row.observation_stale,
        title: row.title,
        opened_ms: row.opened_ms,
        last_seen_ms: row.last_seen_ms,
    }
}

fn evaluate_detail_snapshot(snap: &DeviceBackupDetailSnapshot, now_ms: u64) -> EvaluatedDeviceBackup {
    let prior_tracker = snap.monitor_last_detail_json.as_deref().map(BackupTrackerState::from_last_detail_json);
    evaluate_device_backup(&DeviceBackupEvalInput {
        device_id: &snap.device_id,
        enrolled_at_ms: snap.enrolled_at_ms,
        current_report: snap
            .report
            .as_ref()
            .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
        previous_report: None,
        settings: to_policy_settings(snap.settings),
        prior_tracker: prior_tracker.as_ref(),
        has_active_alert: snap.active_alert.is_some(),
        active_alert_severity: snap.active_alert.as_ref().map(|a| a.severity),
        now_ms,
    })
}

/// Evaluates [`DeviceBackupSummary`] for embedding on `GET /api/v1/tenants/{tenant_id}/devices/{device_id}` (`MT-305.4`).
#[must_use]
pub(crate) fn device_backup_summary_from_snapshot(
    snap: &DeviceBackupDetailSnapshot,
    now_ms: u64,
) -> DeviceBackupSummary {
    let eval = evaluate_detail_snapshot(snap, now_ms);
    eval.to_device_summary(snap.active_alert.as_ref().map(|a| a.alert_id.clone()))
}

// =========================================================================================================
// 1. Atomic backup monitor evaluation inside an open `TenantTx` (`BK-24`, `BK-25`, `AL-47`, `MT-95`)
// =========================================================================================================

/// What triggered an `AL-47` `backup_status` monitor evaluation.
#[derive(Debug, Clone)]
pub(crate) enum BackupMonitorEvalTrigger {
    /// Incoming `backup.report` committed in the same transaction (`BK-25`).
    Report {
        /// Accepted `report_id`.
        report_id: Id,
        /// Immediately preceding stored report read before overwrite (`BK-23.3`).
        previous: Option<Box<StoredBackupReport>>,
    },
    /// Tenant backup settings changed (`PUT /backups/settings`, `AL-47.5`).
    SettingsUpdate {
        /// Settings update timestamp (ms).
        updated_ms: u64,
    },
    /// Periodic `BackupMonitorSweeper` pass (`BK-26`, `AL-47.5`).
    Sweep,
}

/// Outcome of [`evaluate_backup_monitor_in_tx`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackupMonitorEvalResult {
    /// Whether any row in `monitor_states` or `alerts` was mutated.
    pub wrote: bool,
    /// Whether at least one alert event was persisted (caller wakes `AlertDeliveryWorker` after commit).
    pub should_fanout: bool,
}

/// Evaluates `AL-47` `backup_status` inside an already-open [`TenantTx`] that holds `Place::Tenant (8, S)`
/// and `Place::Device (11, E)` (and `Place::DeviceBackupReport (13, E)` on report ingest), strictly obeying
/// `MT-95`: `MonitorState (13, E) -> Alert (13, E) -> RuleOccurrence (13, E)`.
///
/// # Errors
///
/// [`MonitorWorkerError`] on entropy, encoding, or database/lock-order error.
#[expect(clippy::too_many_arguments, reason = "explicit locked device and backup inputs without extra DB queries")]
pub(crate) async fn evaluate_backup_monitor_in_tx(
    tx: &mut TenantTx,
    tenant_id: &Id,
    device_id: &Id,
    site_id: &Id,
    enrolled_at_ms: u64,
    current_report: Option<&StoredBackupReport>,
    settings: TenantBackupSettings,
    eval_now_ms: u64,
    trigger: BackupMonitorEvalTrigger,
) -> Result<BackupMonitorEvalResult, MonitorWorkerError> {
    let dedup_key = backup_monitor_dedup_key(device_id);
    let policy_settings = to_policy_settings(settings);
    let config = MonitorPolicyConfig::for_kind(MonitorKind::BackupStatus);

    // Peek/lock existing monitor_states row first (Place::MonitorState, 13, E).
    let existing = tx.lock_monitor_state_by_key(&dedup_key).await?;
    let prior_tracker = existing
        .as_ref()
        .map(|rec| BackupTrackerState::from_last_detail_json(&rec.last_detail_json))
        .unwrap_or_default();
    let has_active_alert = existing.as_ref().is_some_and(|rec| rec.alert_id.is_some());
    let active_alert_severity = existing.as_ref().and_then(|rec| rec.alert_id.as_ref().and(rec.last_severity));

    let previous_report = match &trigger {
        BackupMonitorEvalTrigger::Report { previous, .. } => previous.as_deref(),
        BackupMonitorEvalTrigger::SettingsUpdate { .. } | BackupMonitorEvalTrigger::Sweep => None,
    };

    let eval = evaluate_device_backup(&DeviceBackupEvalInput {
        device_id,
        enrolled_at_ms,
        current_report: current_report
            .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
        previous_report: previous_report
            .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
        settings: policy_settings,
        prior_tracker: Some(&prior_tracker),
        has_active_alert,
        active_alert_severity,
        now_ms: eval_now_ms,
    });

    let tracker_json = canonical_object_json(&eval.next_tracker.to_last_detail_map())?;
    let tracker_changed = eval.next_tracker != prior_tracker;

    match eval.alert_action {
        BackupAlertAction::DisableMonitor => {
            let Some(record) = existing else {
                return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
            };
            let snapshot = snapshot_from_record(&record);
            let output = resolve_monitor_disabled(tenant_id, &snapshot, eval_now_ms);
            if output.outcome == EvalOutcome::NoOpinion && !tracker_changed {
                return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
            }
            if output.outcome == EvalOutcome::NoOpinion {
                tx.save_monitor_tracker_detail(&record.id, &tracker_json, eval_now_ms).await?;
                return Ok(BackupMonitorEvalResult { wrote: true, should_fanout: false });
            }
            let event_writes = event_writes_from_planned(&output.events, &MonitorEventActor::System)?;
            let event_ids = if let Some(transition) = transition_from_mutation(
                &output.alert_mutation,
                Some(device_id),
                Some(site_id),
                &record.kind,
                &record.dedup_key,
            )? {
                tx.apply_alert_transition(&transition, &event_writes, eval_now_ms).await?
            } else {
                Vec::new()
            };
            let mut next = output.next;
            next.stale_due_at_ms = None;
            let state_write = write_from_snapshot(
                &record,
                &next,
                Some(device_id.clone()),
                Some(site_id.clone()),
                tracker_json,
                None,
                eval_now_ms,
            );
            tx.save_monitor_state(&state_write, true).await?;
            Ok(BackupMonitorEvalResult { wrote: true, should_fanout: !event_ids.is_empty() })
        }
        BackupAlertAction::Evaluate(MonitorEval::NoOpinion) => {
            // BK-24.4 / Q-87 C5: Persist tracker updates (`seen_jobs`, `transient_since_ms`, `fingerprint`)
            // without disturbing `phase`, `alert_id`, `last_observed_at`, or `last_observation_key`.
            if !tracker_changed {
                return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
            }
            let record = match existing {
                Some(rec) => rec,
                None => {
                    if !eval.next_tracker.has_tracking_data() {
                        return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
                    }
                    let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
                    tx.ensure_and_lock_monitor_state(
                        &seed_id,
                        Some(device_id),
                        Some(site_id),
                        MonitorKind::BackupStatus.as_str(),
                        &dedup_key,
                        eval_now_ms,
                    )
                    .await?
                }
            };
            tx.save_monitor_tracker_detail(&record.id, &tracker_json, eval_now_ms).await?;
            Ok(BackupMonitorEvalResult { wrote: true, should_fanout: false })
        }
        BackupAlertAction::Evaluate(verdict) => {
            // On periodic sweeps, skip `evaluate_monitor` when the time-invariant fingerprint already matches
            // AND no phase transition is required (`Q-87 C7`: zero 60 s occurrence churn!).
            if matches!(trigger, BackupMonitorEvalTrigger::Sweep) {
                let fp_same =
                    prior_tracker.last_verdict_fingerprint.as_deref() == Some(eval.verdict_fingerprint.as_str());
                let state_consistent = match (&verdict, existing.as_ref()) {
                    (MonitorEval::Healthy, None) => true,
                    (MonitorEval::Healthy, Some(rec)) => rec.phase == MonitorPhase::Healthy && rec.alert_id.is_none(),
                    (MonitorEval::Failing { .. }, Some(rec)) => rec.alert_id.is_some(),
                    (MonitorEval::Failing { .. }, None) => false,
                    _ => true,
                };
                if fp_same && state_consistent {
                    if tracker_changed && let Some(rec) = existing {
                        tx.save_monitor_tracker_detail(&rec.id, &tracker_json, eval_now_ms).await?;
                        return Ok(BackupMonitorEvalResult { wrote: true, should_fanout: false });
                    }
                    return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
                }
            }

            let is_healthy_with_no_row = matches!(verdict, MonitorEval::Healthy) && existing.is_none();
            if is_healthy_with_no_row {
                // Only create a `healthy` monitor_states row if transient tracking data (`transient_since_ms`)
                // needs persistence across sweeps (`BK-24.4`, `Q-87 C5`). Plain healthy devices leave zero idle rows!
                let needs_transient_row = !eval.next_tracker.job_transient_since_ms.is_empty()
                    || !eval.next_tracker.inst_transient_since_ms.is_empty();
                if !needs_transient_row {
                    return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
                }
                let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
                let rec = tx
                    .ensure_and_lock_monitor_state(
                        &seed_id,
                        Some(device_id),
                        Some(site_id),
                        MonitorKind::BackupStatus.as_str(),
                        &dedup_key,
                        eval_now_ms,
                    )
                    .await?;
                tx.save_monitor_tracker_detail(&rec.id, &tracker_json, eval_now_ms).await?;
                return Ok(BackupMonitorEvalResult { wrote: true, should_fanout: false });
            }

            let record = match existing {
                Some(rec) => rec,
                None => {
                    let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
                    tx.ensure_and_lock_monitor_state(
                        &seed_id,
                        Some(device_id),
                        Some(site_id),
                        MonitorKind::BackupStatus.as_str(),
                        &dedup_key,
                        eval_now_ms,
                    )
                    .await?
                }
            };

            let snapshot = snapshot_from_record(&record);
            let observed_at_ms = eval_now_ms.max(snapshot.last_observed_at_ms.unwrap_or(0));
            let (obs_key, actor) = match &trigger {
                BackupMonitorEvalTrigger::Report { report_id, .. } => {
                    (format!("backup:report:{report_id}"), MonitorEventActor::Device(device_id.clone()))
                }
                BackupMonitorEvalTrigger::SettingsUpdate { updated_ms } => (
                    format!("backup:settings:{updated_ms}:{}", policy_settings.settings_hash16()),
                    MonitorEventActor::System,
                ),
                BackupMonitorEvalTrigger::Sweep => {
                    (format!("backup:sweep:{eval_now_ms}:{}", eval.verdict_fingerprint), MonitorEventActor::System)
                }
            };

            let output = evaluate_monitor(
                tenant_id,
                &dedup_key,
                &config,
                &snapshot,
                &MonitorObservation { observed_at_ms, observation_key: Some(obs_key), verdict },
                eval_now_ms,
            )?;

            if output.outcome != EvalOutcome::Applied {
                if tracker_changed {
                    tx.save_monitor_tracker_detail(&record.id, &tracker_json, eval_now_ms).await?;
                    return Ok(BackupMonitorEvalResult { wrote: true, should_fanout: false });
                }
                return Ok(BackupMonitorEvalResult { wrote: false, should_fanout: false });
            }

            let event_writes = event_writes_from_planned(&output.events, &actor)?;
            let event_ids = if let Some(transition) = transition_from_mutation(
                &output.alert_mutation,
                Some(device_id),
                Some(site_id),
                &record.kind,
                &record.dedup_key,
            )? {
                tx.apply_alert_transition(&transition, &event_writes, eval_now_ms).await?
            } else {
                Vec::new()
            };

            // AL-47.4: Always keep `stale_due_at_ms = None` so `StaleMonitorSweeper` never fights `BackupMonitorSweeper`.
            let mut next = output.next;
            next.stale_due_at_ms = None;
            let state_write = write_from_snapshot(
                &record,
                &next,
                Some(device_id.clone()),
                Some(site_id.clone()),
                tracker_json,
                None,
                eval_now_ms,
            );
            tx.save_monitor_state(&state_write, true).await?;
            Ok(BackupMonitorEvalResult { wrote: true, should_fanout: !event_ids.is_empty() })
        }
    }
}

// =========================================================================================================
// 2. Bounded `BackupMonitorSweeper` (periodic overdue/stale/no_report + settings-change re-evaluation)
// =========================================================================================================

#[derive(Default)]
struct BackupSweepQueueState {
    pending: VecDeque<Id>,
    queued: BTreeSet<Id>,
    in_progress: Option<Id>,
    rerun_current: bool,
    dropped_overflow: u64,
    round_robin_cursor: Option<Id>,
}

/// Process-wide coordinator for periodic backup freshness/overdue sweeps and immediate settings-change
/// reconciliation (`BK-26`, `MT-308`, `AL-47`).
pub struct BackupMonitorSweeper {
    queue: Mutex<BackupSweepQueueState>,
    queue_max: usize,
    wake_notify: Notify,
    passes_completed: AtomicU64,
    devices_updated: AtomicU64,
    last_drop_log_ms: AtomicU64,
    log: Log,
}

impl fmt::Debug for BackupMonitorSweeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("BackupMonitorSweeper")
            .field("pending", &state.pending.len())
            .field("in_progress", &state.in_progress.is_some())
            .field("queue_max", &self.queue_max)
            .field("passes_completed", &self.passes_completed.load(Ordering::Acquire))
            .field("devices_updated", &self.devices_updated.load(Ordering::Acquire))
            .finish()
    }
}

impl BackupMonitorSweeper {
    /// Creates a new bounded backup monitor sweeper coordinator.
    #[must_use]
    pub fn new(queue_max: usize, log: Log) -> Arc<Self> {
        Arc::new(Self {
            queue: Mutex::new(BackupSweepQueueState::default()),
            queue_max: queue_max.max(1),
            wake_notify: Notify::new(),
            passes_completed: AtomicU64::new(0),
            devices_updated: AtomicU64::new(0),
            last_drop_log_ms: AtomicU64::new(0),
            log,
        })
    }

    /// Enqueues `tenant_id` for immediate backup monitor reconciliation (safe inside `Kept::commit_then`).
    pub fn enqueue_tenant(&self, tenant_id: Id) {
        let mut dropped_total = None;
        {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if guard.in_progress.as_ref() == Some(&tenant_id) {
                guard.rerun_current = true;
            } else if !guard.queued.contains(&tenant_id) {
                if guard.pending.len() >= self.queue_max
                    && let Some(evicted) = guard.pending.pop_front()
                {
                    guard.queued.remove(&evicted);
                    guard.dropped_overflow = guard.dropped_overflow.saturating_add(1);
                    dropped_total = Some(guard.dropped_overflow);
                }
                guard.queued.insert(tenant_id.clone());
                guard.pending.push_back(tenant_id);
            }
        }
        if let Some(total) = dropped_total {
            self.log_drop_rate_limited(total);
        }
        self.wake_notify.notify_one();
    }

    /// Requests an immediate periodic sweep pass. Non-blocking and non-losing.
    pub fn request_sweep(&self) {
        self.wake_notify.notify_one();
    }

    /// Number of completed sweep passes since process start.
    #[must_use]
    pub fn passes_completed(&self) -> u64 {
        self.passes_completed.load(Ordering::Acquire)
    }

    /// Returns `true` when zero queued settings-update tenants are pending or in progress.
    #[must_use]
    pub fn is_idle(&self) -> bool {
        let guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        guard.pending.is_empty() && guard.in_progress.is_none()
    }

    fn log_drop_rate_limited(&self, dropped_total: u64) {
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let prev = self.last_drop_log_ms.load(Ordering::Acquire);
        if (prev == 0 || now_ms.saturating_sub(prev) >= SWEEP_DROP_LOG_MIN_INTERVAL_MS)
            && self.last_drop_log_ms.compare_exchange(prev, now_ms, Ordering::AcqRel, Ordering::Acquire).is_ok()
        {
            self.log.warn(
                "backup_reeval_queue_overflow",
                &[
                    ("dropped_total", Logged::Number(dropped_total)),
                    ("queue_max", Logged::Number(u64::try_from(self.queue_max).unwrap_or(u64::MAX))),
                ],
            );
        }
    }

    fn pop_next_tenant(&self) -> Option<Id> {
        let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let next = guard.pending.pop_front()?;
        guard.queued.remove(&next);
        guard.in_progress = Some(next.clone());
        guard.rerun_current = false;
        Some(next)
    }

    fn finish_current_tenant(&self) {
        let mut requeued = false;
        {
            let mut guard = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            if let Some(finished) = guard.in_progress.take()
                && guard.rerun_current
            {
                guard.rerun_current = false;
                if !guard.queued.contains(&finished) {
                    if guard.pending.len() >= self.queue_max
                        && let Some(evicted) = guard.pending.pop_front()
                    {
                        guard.queued.remove(&evicted);
                        guard.dropped_overflow = guard.dropped_overflow.saturating_add(1);
                    }
                    guard.queued.insert(finished.clone());
                    guard.pending.push_back(finished);
                    requeued = true;
                }
            }
        }
        if requeued {
            self.wake_notify.notify_one();
        }
    }

    fn round_robin_cursor(&self) -> Option<Id> {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).round_robin_cursor.clone()
    }

    fn set_round_robin_cursor(&self, next: Option<Id>) {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).round_robin_cursor = next;
    }
}

/// Checks whether a read-only sweep row needs a locked per-device write transaction (`BK-26`).
fn sweep_row_needs_write(row: &BackupSweepDeviceRow, settings: TenantBackupSettings, now_ms: u64) -> bool {
    let prior_tracker =
        row.monitor_last_detail_json.as_deref().map(BackupTrackerState::from_last_detail_json).unwrap_or_default();
    let eval = evaluate_device_backup(&DeviceBackupEvalInput {
        device_id: &row.device_id,
        enrolled_at_ms: row.enrolled_at_ms,
        current_report: row
            .report
            .as_ref()
            .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
        previous_report: None,
        settings: to_policy_settings(settings),
        prior_tracker: Some(&prior_tracker),
        has_active_alert: row.has_active_alert,
        active_alert_severity: row.active_alert_severity,
        now_ms,
    });

    match eval.alert_action {
        BackupAlertAction::DisableMonitor => {
            row.has_active_alert
                || row.monitor_phase.is_some_and(|p| p != MonitorPhase::Healthy)
                || (row.monitor_phase.is_some() && eval.next_tracker != prior_tracker)
        }
        BackupAlertAction::Evaluate(MonitorEval::NoOpinion) => {
            eval.next_tracker != prior_tracker && (row.monitor_phase.is_some() || eval.next_tracker.has_tracking_data())
        }
        BackupAlertAction::Evaluate(MonitorEval::Healthy) => {
            row.has_active_alert
                || row.monitor_phase.is_some_and(|p| p != MonitorPhase::Healthy)
                || (row.monitor_phase.is_none()
                    && (!eval.next_tracker.job_transient_since_ms.is_empty()
                        || !eval.next_tracker.inst_transient_since_ms.is_empty()))
                || (row.monitor_phase.is_some() && eval.next_tracker != prior_tracker)
        }
        BackupAlertAction::Evaluate(MonitorEval::Failing { .. }) => {
            !row.has_active_alert
                || prior_tracker.last_verdict_fingerprint.as_deref() != Some(eval.verdict_fingerprint.as_str())
                || eval.next_tracker != prior_tracker
        }
        BackupAlertAction::Evaluate(MonitorEval::SubThreshold { .. }) => false,
    }
}

/// Runs one TOCTOU-free per-device backup monitor write transaction (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) -> Alert (13, E)`).
async fn reconcile_one_backup_device(
    state: &Shared,
    tenant_id: &Id,
    device_id: &Id,
    from_settings_update: bool,
) -> Result<bool, MonitorWorkerError> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin(&state.db).await?;
    match tx.lock_tenant(Hold::Shared).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Ok(false);
        }
    }

    // Re-read device, report, and tenant_settings under `Place::Device (11, E)` lock (`Q-87 M3`).
    let Some(locked) = tx.lock_device_for_backup_monitor(device_id).await? else {
        let _ = tx.rollback().await;
        return Ok(false);
    };

    let now_ms = state.wall.now_ms();
    let trigger = if from_settings_update {
        BackupMonitorEvalTrigger::SettingsUpdate { updated_ms: locked.settings.updated_ms.unwrap_or(now_ms) }
    } else {
        BackupMonitorEvalTrigger::Sweep
    };

    let result = match evaluate_backup_monitor_in_tx(
        &mut tx,
        tenant_id,
        device_id,
        &locked.site_id,
        locked.enrolled_at_ms,
        locked.report.as_ref(),
        locked.settings,
        now_ms,
        trigger,
    )
    .await
    {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if !result.wrote {
        let _ = tx.rollback().await;
        return Ok(false);
    }

    tx.commit().await?;
    if result.should_fanout {
        state.delivery.request_fanout();
    }
    Ok(true)
}

/// Scans one tenant's active devices in bounded read-only pages and reconciles only candidates whose
/// state actually needs an update (`BK-26`, `MT-308.2`).
async fn sweep_one_tenant(
    state: &Shared,
    tenant_id: &Id,
    from_settings_update: bool,
    stop: &watch::Receiver<bool>,
) -> u64 {
    let Ok(scope) = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: tenant_id.clone() }) else {
        return 0;
    };
    let page_limit = state.bounds.backup_sweep_devices_page.clamp(1, 500);
    let max_pages = state.bounds.backup_sweep_max_pages_per_tenant.max(1);
    let mut after_device: Option<Id> = None;
    let mut updated_count: u64 = 0;

    for _ in 0..max_pages {
        if *stop.borrow() {
            break;
        }
        let Ok(mut rtx) = scope.begin_read(&state.db).await else {
            state.log.warn("backup_sweep_read_failed", &[("stage", Logged::Text("begin_read"))]);
            break;
        };
        let Ok(settings) = rtx.backup_monitor_settings().await else {
            let _ = rtx.rollback().await;
            break;
        };
        let rows = match rtx.list_backup_sweep_page(after_device.as_ref(), page_limit).await {
            Ok(rows) => rows,
            Err(err) => {
                let _ = rtx.rollback().await;
                state.log.warn("backup_sweep_read_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
                break;
            }
        };
        drop(rtx);

        if rows.is_empty() {
            break;
        }
        let reached_end = rows.len() < usize::try_from(page_limit).unwrap_or(usize::MAX);
        after_device = rows.last().map(|r| r.device_id.clone());

        let now_ms = state.wall.now_ms();
        for row in &rows {
            if *stop.borrow() {
                return updated_count;
            }
            if from_settings_update || sweep_row_needs_write(row, settings, now_ms) {
                match reconcile_one_backup_device(state, tenant_id, &row.device_id, from_settings_update).await {
                    Ok(true) => {
                        updated_count = updated_count.saturating_add(1);
                    }
                    Ok(false) => {}
                    Err(err) => {
                        state.log.warn(
                            "backup_sweep_device_failed",
                            &[(
                                "reason",
                                Logged::Text(match err {
                                    MonitorWorkerError::Database(_) => "database",
                                    MonitorWorkerError::Config(_) => "config",
                                    MonitorWorkerError::Encoding => "encoding",
                                    MonitorWorkerError::Entropy => "entropy",
                                    MonitorWorkerError::Retry => "retry",
                                }),
                            )],
                        );
                    }
                }
            }
        }

        if reached_end {
            break;
        }
    }

    updated_count
}

/// Executes one bounded pass of `BackupMonitorSweeper`: first drains any settings-update enqueued tenants,
/// then advances one bounded page of active tenants via `app.x_backup_sweep_tenants` (`BK-26`, `MT-308`).
pub(crate) async fn run_backup_sweep_pass(state: &Shared, stop: &watch::Receiver<bool>) -> u64 {
    let mut updated_total: u64 = 0;

    // 1. Drain settings-update queue first for immediate reconciliation.
    while !*stop.borrow() {
        let Some(tenant_id) = state.backup_monitors.pop_next_tenant() else {
            break;
        };
        let n = sweep_one_tenant(state, &tenant_id, true, stop).await;
        updated_total = updated_total.saturating_add(n);
        state.backup_monitors.finish_current_tenant();
    }

    if *stop.borrow() {
        return updated_total;
    }

    // 2. Round-robin periodic pass across active tenants returned by `app.x_backup_sweep_tenants`.
    let limit = state.bounds.backup_sweep_tenants_per_pass.clamp(1, 100);
    let cursor = state.backup_monitors.round_robin_cursor();
    let tenants = match cross_tenant::backup_sweep_tenants(&state.db, cursor.as_ref(), limit).await {
        Ok(list) => list,
        Err(err) => {
            state.log.warn("backup_sweep_tenants_failed", &[("kind", Logged::Text(&format!("{:?}", err.kind())))]);
            state.backup_monitors.passes_completed.fetch_add(1, Ordering::AcqRel);
            return updated_total;
        }
    };

    if tenants.len() < usize::try_from(limit).unwrap_or(usize::MAX) {
        state.backup_monitors.set_round_robin_cursor(None);
    } else {
        state.backup_monitors.set_round_robin_cursor(tenants.last().cloned());
    }

    for tenant_id in tenants {
        if *stop.borrow() {
            break;
        }
        let n = sweep_one_tenant(state, &tenant_id, false, stop).await;
        updated_total = updated_total.saturating_add(n);
    }

    if updated_total > 0 {
        state.backup_monitors.devices_updated.fetch_add(updated_total, Ordering::AcqRel);
    }
    state.backup_monitors.passes_completed.fetch_add(1, Ordering::AcqRel);
    updated_total
}

/// Long-running periodic `BackupMonitorSweeper` worker (`ServerMode::Active` only, `BK-26`, `TM-56`).
/// Sleeps before its first pass and races every pass against stop (`docs/security.md` §6).
pub async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let interval = state.0.bounds.backup_sweep_interval.max(Duration::from_millis(50));
    let mut next_tick = Instant::now() + interval;

    loop {
        if *stop.borrow() {
            break;
        }
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            () = state.0.backup_monitors.wake_notify.notified() => {}
            () = tokio::time::sleep_until(next_tick) => {}
        }
        if *stop.borrow() {
            break;
        }
        let pass_stop = stop.clone();
        tokio::select! {
            biased;
            _ = stop.changed() => {
                if *stop.borrow() {
                    break;
                }
            }
            _ = run_backup_sweep_pass(&state.0, &pass_stop) => {}
        }
        next_tick = Instant::now() + interval;
    }
}

// =========================================================================================================
// 3. Query parsing helpers (`MT-306.3`, matching `patch_compliance.rs` strict parsing)
// =========================================================================================================

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

fn decode_text_filter(raw: &str, max_bytes: usize) -> Result<String, Refusal> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len().min(max_bytes + 1));
    let mut index = 0;
    while index < bytes.len() {
        match bytes[index] {
            b'+' => {
                decoded.push(b' ');
                index += 1;
            }
            b'%' => {
                let hi = bytes.get(index + 1).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                let lo = bytes.get(index + 2).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                decoded.push((hi << 4) | lo);
                index += 3;
            }
            other => {
                decoded.push(other);
                index += 1;
            }
        }
        if decoded.len() > max_bytes {
            return Err(Refusal::BadRequest);
        }
    }
    if decoded.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let text = String::from_utf8(decoded).map_err(|_| Refusal::BadRequest)?;
    if text.chars().any(char::is_control) {
        return Err(Refusal::BadRequest);
    }
    Ok(text)
}

fn parse_limit(raw: &str, max_limit: u32) -> Result<u32, Refusal> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Refusal::BadRequest);
    }
    let parsed: u32 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if parsed == 0 || parsed > max_limit {
        return Err(Refusal::BadRequest);
    }
    Ok(parsed)
}

/// Strict keyset cursor for `/backups/devices`: `^[0-8]\.<uuid>$` (`MT-306.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
struct BackupDeviceCursor {
    priority: u8,
    device_id: Id,
}

impl BackupDeviceCursor {
    fn parse(raw: &str) -> Result<Self, Refusal> {
        let mut parts = raw.split('.');
        let (Some(prio), Some(dev), None) = (parts.next(), parts.next(), parts.next()) else {
            return Err(Refusal::BadRequest);
        };
        if prio.len() != 1 {
            return Err(Refusal::BadRequest);
        }
        let b = prio.as_bytes()[0];
        if !(b'0'..=b'8').contains(&b) {
            return Err(Refusal::BadRequest);
        }
        let priority = b - b'0';
        let device_id = Id::parse(dev).map_err(|_| Refusal::BadRequest)?;
        Ok(Self { priority, device_id })
    }

    fn encode(priority: u8, device_id: &Id) -> String {
        format!("{priority}.{}", device_id.as_str())
    }
}

struct SummaryQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
}

fn parse_summary_query(query: Option<&str>, allow_tenant_id: bool) -> Result<SummaryQuery, Refusal> {
    let mut tenant_id: Option<Id> = None;
    let mut site_id: Option<Id> = None;
    if let Some(raw) = query
        && !raw.is_empty()
    {
        for pair in raw.split('&') {
            if pair.is_empty() {
                return Err(Refusal::BadRequest);
            }
            let (name, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
            if value.is_empty() {
                return Err(Refusal::BadRequest);
            }
            match name {
                "tenant_id" if allow_tenant_id => {
                    if tenant_id.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
                }
                "site_id" => {
                    if site_id.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
                }
                _ => return Err(Refusal::BadRequest),
            }
        }
    }
    Ok(SummaryQuery { tenant_id, site_id })
}

struct DevicesQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    status: Option<BackupDeviceHealth>,
    q_lower: Option<String>,
    cursor: Option<BackupDeviceCursor>,
    limit: u32,
}

fn parse_devices_query(
    query: Option<&str>,
    allow_tenant_id: bool,
    default_limit: u32,
    max_limit: u32,
) -> Result<DevicesQuery, Refusal> {
    let mut tenant_id: Option<Id> = None;
    let mut site_id: Option<Id> = None;
    let mut status: Option<BackupDeviceHealth> = None;
    let mut q_lower: Option<String> = None;
    let mut cursor: Option<BackupDeviceCursor> = None;
    let mut limit: Option<u32> = None;

    if let Some(raw) = query
        && !raw.is_empty()
    {
        for pair in raw.split('&') {
            if pair.is_empty() {
                return Err(Refusal::BadRequest);
            }
            let (name, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
            if value.is_empty() {
                return Err(Refusal::BadRequest);
            }
            match name {
                "tenant_id" if allow_tenant_id => {
                    if tenant_id.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
                }
                "site_id" => {
                    if site_id.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
                }
                "status" => {
                    if status.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    status = Some(BackupDeviceHealth::parse(value).ok_or(Refusal::BadRequest)?);
                }
                "q" => {
                    if q_lower.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    q_lower = Some(decode_text_filter(value, MAX_BACKUP_QUERY_BYTES)?.to_lowercase());
                }
                "cursor" => {
                    if cursor.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    cursor = Some(BackupDeviceCursor::parse(value)?);
                }
                "limit" => {
                    if limit.is_some() {
                        return Err(Refusal::BadRequest);
                    }
                    limit = Some(parse_limit(value, max_limit)?);
                }
                _ => return Err(Refusal::BadRequest),
            }
        }
    }

    Ok(DevicesQuery { tenant_id, site_id, status, q_lower, cursor, limit: limit.unwrap_or(default_limit) })
}

// =========================================================================================================
// 4. Multi-tenant fleet snapshot loading (`MT-306.2`, `MT-94`, matching `patch_compliance.rs`)
// =========================================================================================================

struct FleetBackupSnapshots {
    eval_now_ms: u64,
    snapshots: Vec<TenantBackupSnapshot>,
}

async fn super_admin_load_backup_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<Option<FleetBackupSnapshots>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let limits = signed.limits();

    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let Some(view) = SuperAdminView::from_locked_session(change.session()) else {
        change.tx.rolled_back().await;
        return Err(Refusal::PermissionDenied);
    };
    let now_ms = change.now_ms;
    let tenant_ids =
        match change.tx.sa_backup_scope(&view, tenant_id, site_id, state.bounds.backup_max_tenants, now_ms).await {
            Ok(SaPatchComplianceScope::Ready(ids)) => ids,
            Ok(SaPatchComplianceScope::NotFound) => {
                change.tx.rolled_back().await;
                return Err(Refusal::NotFound);
            }
            Ok(SaPatchComplianceScope::TooManyTenants) => {
                change.tx.rolled_back().await;
                return Err(Refusal::Conflict);
            }
            Err(error) if error.kind() == ErrorKind::Denied => {
                change.tx.rolled_back().await;
                return Err(Refusal::PermissionDenied);
            }
            Err(error) => {
                change.tx.rolled_back().await;
                return Err(failed(error));
            }
        };
    change.commit(state).await?;

    #[cfg(test)]
    {
        let hook = state.backup_fleet_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some((entered, proceed)) = hook {
            entered.wait().await;
            proceed.wait().await;
        }
    }

    let eval_now_ms = state.wall.now_ms();
    let mut snapshots = Vec::with_capacity(tenant_ids.len());
    for tid in tenant_ids {
        let Some(scope) = TenantScope::for_operator(&state.db, &operator_id, &tid).await.map_err(failed)? else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        };
        if scope.is_read_only() {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if !session.operator.is_super_admin {
                return Ok(None);
            }
            continue;
        }
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if !session.operator.is_super_admin {
            drop(tx);
            return Ok(None);
        }
        let snap = tx.load_tenant_backup_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap
            && !snap.archived
        {
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && snapshots.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if !session.operator.is_super_admin {
            return Ok(None);
        }
        return Err(Refusal::NotFound);
    }

    Ok(Some(FleetBackupSnapshots { eval_now_ms, snapshots }))
}

async fn load_fleet_backup_snapshots(
    state: &Shared,
    signed: &Signed,
    tenant_id: Option<&Id>,
    site_id: Option<&Id>,
) -> Result<FleetBackupSnapshots, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    if signed.session.operator.is_super_admin
        && let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await?
    {
        return Ok(loaded);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let all_tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::Conflict);
    }

    if all_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        if tenant_id.is_some() || site_id.is_some() {
            return Err(Refusal::NotFound);
        }
        return Ok(FleetBackupSnapshots { eval_now_ms: state.wall.now_ms(), snapshots: Vec::new() });
    }

    let target_tenants: Vec<_> = match tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).collect(),
        None => all_tenants,
    };
    if target_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await?
        {
            return Ok(loaded);
        }
        return Err(Refusal::NotFound);
    }

    let eval_now_ms = state.wall.now_ms();
    let limits = signed.limits();
    let mut snapshots = Vec::with_capacity(target_tenants.len());
    let mut matched = false;

    for op_tenant in target_tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await?
            {
                return Ok(loaded);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(loaded) = super_admin_load_backup_snapshots(state, signed, tenant_id, site_id).await? {
                return Ok(loaded);
            }
            continue;
        }
        let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
            continue;
        };
        if !matches!(decide_authz(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
            continue;
        }
        let snap = tx.load_tenant_backup_snapshot(site_id, false).await.map_err(failed)?;
        drop(tx);
        if let Some(snap) = snap
            && !snap.archived
        {
            matched = true;
            snapshots.push(snap);
        }
    }

    if (tenant_id.is_some() || site_id.is_some()) && !matched {
        return Err(Refusal::NotFound);
    }

    Ok(FleetBackupSnapshots { eval_now_ms, snapshots })
}

fn build_summary_response(
    snapshots: &[TenantBackupSnapshot],
    eval_now_ms: u64,
    max_sites: usize,
) -> BackupSummaryResponse {
    let mut acc = BackupSummaryAccumulator::new();
    for snap in snapshots {
        acc.register_tenant(&snap.tenant_id, &snap.tenant_name, snap.settings.mode);
        let policy_settings = to_policy_settings(snap.settings);
        for dev in &snap.devices {
            let prior_tracker = dev.monitor_last_detail_json.as_deref().map(BackupTrackerState::from_last_detail_json);
            let eval = evaluate_device_backup(&DeviceBackupEvalInput {
                device_id: &dev.device_id,
                enrolled_at_ms: dev.enrolled_at_ms,
                current_report: dev
                    .report
                    .as_ref()
                    .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
                previous_report: None,
                settings: policy_settings,
                prior_tracker: prior_tracker.as_ref(),
                has_active_alert: dev.active_alert.is_some(),
                active_alert_severity: dev.active_alert.as_ref().map(|a| a.severity),
                now_ms: eval_now_ms,
            });
            acc.add_device(
                &snap.tenant_id,
                &snap.tenant_name,
                snap.settings.mode,
                &dev.site_id,
                &dev.site_name,
                &eval,
                dev.active_alert.is_some(),
            );
        }
    }
    let (totals, tenants, sites, sites_truncated) = acc.finish(max_sites);
    BackupSummaryResponse {
        evaluated_at_ms: eval_now_ms,
        recovery_status: BackupRecoveryStatus::Untested,
        totals,
        tenants,
        sites,
        sites_truncated,
    }
}

fn build_devices_response(
    snapshots: &[TenantBackupSnapshot],
    eval_now_ms: u64,
    query: &DevicesQuery,
) -> BackupDevicesResponse {
    let mut rows: Vec<BackupDeviceRow> = Vec::new();
    for snap in snapshots {
        let policy_settings = to_policy_settings(snap.settings);
        for dev in &snap.devices {
            if let Some(ref q) = query.q_lower {
                let matches_host = dev.hostname.as_deref().is_some_and(|h| h.to_lowercase().contains(q.as_str()));
                if !matches_host {
                    continue;
                }
            }
            let prior_tracker = dev.monitor_last_detail_json.as_deref().map(BackupTrackerState::from_last_detail_json);
            let eval = evaluate_device_backup(&DeviceBackupEvalInput {
                device_id: &dev.device_id,
                enrolled_at_ms: dev.enrolled_at_ms,
                current_report: dev
                    .report
                    .as_ref()
                    .map(|r| BackupReportInput { report: &r.report, received_at_ms: r.received_at_ms }),
                previous_report: None,
                settings: policy_settings,
                prior_tracker: prior_tracker.as_ref(),
                has_active_alert: dev.active_alert.is_some(),
                active_alert_severity: dev.active_alert.as_ref().map(|a| a.severity),
                now_ms: eval_now_ms,
            });
            if let Some(wanted) = query.status
                && eval.status != wanted
            {
                continue;
            }
            if let Some(ref cur) = query.cursor {
                let key = backup_device_sort_key(eval.status, &dev.device_id);
                let cur_key = (cur.priority, cur.device_id.clone());
                if key <= cur_key {
                    continue;
                }
            }
            rows.push(eval.to_device_row(
                snap.tenant_id.clone(),
                snap.tenant_name.clone(),
                dev.site_id.clone(),
                dev.site_name.clone(),
                dev.device_id.clone(),
                dev.hostname.clone(),
                dev.connected,
                snap.settings.mode,
                dev.active_alert.as_ref().map(|a| a.alert_id.clone()),
                dev.active_alert.as_ref().map(|a| a.effective_status),
            ));
        }
    }

    rows.sort_by(|a, b| {
        backup_device_sort_key(a.status, &a.device_id).cmp(&backup_device_sort_key(b.status, &b.device_id))
    });

    let limit = usize::try_from(query.limit).unwrap_or(100);
    let has_more = rows.len() > limit;
    rows.truncate(limit);
    let next_cursor = if has_more {
        rows.last().map(|last| BackupDeviceCursor::encode(last.status.sort_priority(), &last.device_id))
    } else {
        None
    };

    BackupDevicesResponse {
        evaluated_at_ms: eval_now_ms,
        recovery_status: BackupRecoveryStatus::Untested,
        items: rows,
        next_cursor,
    }
}

// =========================================================================================================
// 5. Seven operator HTTP route handlers (`MT-305`, `MT-306`, `MT-307`)
// =========================================================================================================

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/backup` (`Action::SeeDevices`, `MT-305`).
pub async fn device(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_device(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_device(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named_device(parameters)?;
    reject_non_empty_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let eval_now_ms = state.wall.now_ms();
    let detail = reading.tx.load_device_backup_detail(&device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    drop(reading);

    let eval = evaluate_detail_snapshot(&detail, eval_now_ms);
    let settings_resp = to_policy_settings(detail.settings).to_response(detail.settings.updated_ms);
    let resp = eval.to_device_response(
        detail.device_id,
        detail.site_id,
        detail.hostname,
        eval_now_ms,
        settings_resp,
        detail.active_alert.map(to_api_alert_summary),
    );
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `GET /api/v1/tenants/{tenant_id}/backups/summary` (`Action::SeeDevices`, `MT-306`).
pub async fn tenant_summary(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_summary(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_summary(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let parsed = parse_summary_query(query, false)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let include_inactive = reading.tenant_archived;
    let eval_now_ms = state.wall.now_ms();
    let snap = reading
        .tx
        .load_tenant_backup_snapshot(parsed.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let resp = build_summary_response(&[snap], eval_now_ms, state.bounds.backup_summary_sites_max);
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `GET /api/v1/tenants/{tenant_id}/backups/devices` (`Action::SeeDevices`, `MT-306`).
pub async fn tenant_devices(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_devices(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_devices(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let parsed =
        parse_devices_query(query, false, state.bounds.backup_devices_page, state.bounds.backup_devices_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let include_inactive = reading.tenant_archived;
    let eval_now_ms = state.wall.now_ms();
    let snap = reading
        .tx
        .load_tenant_backup_snapshot(parsed.site_id.as_ref(), include_inactive)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    drop(reading);

    let resp = build_devices_response(&[snap], eval_now_ms, &parsed);
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `GET /api/v1/backups/summary` (`Access::Session`, `MT-306`, `MT-94`).
pub async fn fleet_summary(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_summary(&state.0, signed, request.uri().query()).await)
}

async fn try_fleet_summary(state: &Shared, signed: Signed, query: Option<&str>) -> Result<Response, Refusal> {
    let parsed = parse_summary_query(query, true)?;
    let loaded =
        load_fleet_backup_snapshots(state, &signed, parsed.tenant_id.as_ref(), parsed.site_id.as_ref()).await?;
    let resp = build_summary_response(&loaded.snapshots, loaded.eval_now_ms, state.bounds.backup_summary_sites_max);
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `GET /api/v1/backups/devices` (`Access::Session`, `MT-306`, `MT-94`).
pub async fn fleet_devices(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_devices(&state.0, signed, request.uri().query()).await)
}

async fn try_fleet_devices(state: &Shared, signed: Signed, query: Option<&str>) -> Result<Response, Refusal> {
    let parsed =
        parse_devices_query(query, true, state.bounds.backup_devices_page, state.bounds.backup_devices_page_max)?;
    let loaded =
        load_fleet_backup_snapshots(state, &signed, parsed.tenant_id.as_ref(), parsed.site_id.as_ref()).await?;
    let resp = build_devices_response(&loaded.snapshots, loaded.eval_now_ms, &parsed);
    Ok(respond::body(StatusCode::OK, &resp))
}

/// `GET /api/v1/tenants/{tenant_id}/backups/settings` (`Action::SeeDevices`, `MT-307`).
pub async fn get_settings(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_get_settings(&state.0, granted, request.uri().query()).await)
}

async fn try_get_settings(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    reject_non_empty_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let settings = reading.tx.backup_monitor_settings().await.map_err(failed)?;
    drop(reading);
    Ok(respond::body(StatusCode::OK, &to_policy_settings(settings).to_response(settings.updated_ms)))
}

/// `PUT /api/v1/tenants/{tenant_id}/backups/settings` (`Action::ManageTenantObjects`, `MT-307`).
pub async fn put_settings(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_put_settings(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_put_settings(
    state: &Shared,
    granted: Granted,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    // Rules out `TagChangeWeakensDefender` so backup monitor settings need no step-up (`MT-307.2`).
    let cleared = granted.confirm(Facts::none().rules_out(Condition::TagChangeWeakensDefender))?;
    reject_non_empty_query(query)?;
    let req: UpdateBackupMonitorSettingsRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let policy_candidate = BackupMonitorSettings {
        mode: req.mode,
        overdue_after_hours: req.overdue_after_hours,
        report_stale_after_hours: req.report_stale_after_hours,
        transient_after_hours: req.transient_after_hours,
        no_report_grace_hours: req.no_report_grace_hours,
    };
    if !policy_candidate.is_valid() {
        return Err(Refusal::BadRequest);
    }

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    let outcome = change
        .tx
        .update_backup_monitor_settings(
            UpdateTenantBackupSettingsInput {
                mode: req.mode,
                overdue_after_hours: req.overdue_after_hours,
                report_stale_after_hours: req.report_stale_after_hours,
                transient_after_hours: req.transient_after_hours,
                no_report_grace_hours: req.no_report_grace_hours,
            },
            now_ms,
        )
        .await
        .map_err(failed)?;

    let (persisted, should_enqueue) = match outcome {
        UpdatedTenantBackupSettings::NotFound => return Err(Refusal::NotFound),
        UpdatedTenantBackupSettings::Unchanged(current) => (current, false),
        UpdatedTenantBackupSettings::Updated { previous, current } => {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "tenant.backup_settings_update".to_owned(),
                target: Some(("tenant".to_owned(), Some(tenant_id.clone()))),
                detail: BTreeMap::from([
                    ("previous_mode".to_owned(), Value::Str(previous.mode.as_str().to_owned())),
                    ("mode".to_owned(), Value::Str(current.mode.as_str().to_owned())),
                    ("previous_overdue_after_hours".to_owned(), Value::Int(i64::from(previous.overdue_after_hours))),
                    ("overdue_after_hours".to_owned(), Value::Int(i64::from(current.overdue_after_hours))),
                    (
                        "previous_report_stale_after_hours".to_owned(),
                        Value::Int(i64::from(previous.report_stale_after_hours)),
                    ),
                    ("report_stale_after_hours".to_owned(), Value::Int(i64::from(current.report_stale_after_hours))),
                    (
                        "previous_transient_after_hours".to_owned(),
                        Value::Int(i64::from(previous.transient_after_hours)),
                    ),
                    ("transient_after_hours".to_owned(), Value::Int(i64::from(current.transient_after_hours))),
                    (
                        "previous_no_report_grace_hours".to_owned(),
                        Value::Int(i64::from(previous.no_report_grace_hours)),
                    ),
                    ("no_report_grace_hours".to_owned(), Value::Int(i64::from(current.no_report_grace_hours))),
                ]),
            });
            (current, true)
        }
    };

    if should_enqueue {
        let sweeper = state.backup_monitors.clone();
        let enqueue_tenant = tenant_id.clone();
        change
            .commit_then(state, move || {
                sweeper.enqueue_tenant(enqueue_tenant);
            })
            .await?;
    } else {
        change.commit(state).await?;
    }

    Ok(respond::body(StatusCode::OK, &to_policy_settings(persisted).to_response(persisted.updated_ms)))
}
