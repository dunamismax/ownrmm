//! Pure deterministic Duplicati backup monitoring evaluator (`P4.2`; `docs/spec/backup-monitoring.md`,
//! `BK-18` to `BK-28`; `docs/spec/alerting.md`, `AL-47`; `docs/spec/multi-tenancy.md`, `MT-304` to `MT-309`).
//!
//! Pure: zero I/O, zero system clock, zero floats, zero free-form Duplicati job names or error text
//! (`D-19`, `Q-218`, `Q-247`, `BK-27`). Every evaluated job, device, and rollup carries
//! [`BackupRecoveryStatus::Untested`] unless a restore has been verified (`BK-18` item 12, `BK-28`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::alert::AlertSeverity;
use ownrmm_proto::api::{
    BackupDeviceHealth, BackupDeviceRow, BackupJobHealth, BackupMonitorMode, BackupMonitorSettingsResponse,
    BackupRecoveryStatus, BackupScopeLabel, BackupSiteSummaryRow, BackupStatusCounts, BackupTenantSummaryRow,
    DeviceBackupAlertSummary, DeviceBackupResponse, DeviceBackupSummary, EvaluatedBackupInstallation,
    EvaluatedBackupJob, MissingBackupJobInfo,
};
use ownrmm_proto::backup::{
    BackupErrorCategory, BackupInstallation, BackupJob, BackupOutcome, BackupPlace, BackupReport, BackupState,
    BackupUnknown, MAX_BACKUP_INSTALLATIONS, MAX_BACKUP_JOBS,
};
use ownrmm_proto::encoding::{Id, hex_encode, sha256};
use ownrmm_proto::inventory::InventoryTimeSource;
use ownrmm_proto::json::{self, Value};

use crate::monitor::MonitorEval;

/// One hour in milliseconds (`3_600_000`).
pub const BACKUP_HOUR_MS: u64 = 3_600_000;

/// Maximum future clock skew tolerated on PC-clock timestamps in a report (`BK-8` line 2, `BK-18` item 3, `BK-20`).
pub const BACKUP_FUTURE_SKEW_TOLERANCE_MS: u64 = 600_000;

/// Default tenant backup monitor mode (`BK-19`, `Q-269`).
pub const BACKUP_DEFAULT_MODE: BackupMonitorMode = BackupMonitorMode::Detected;

/// Default overdue threshold in hours (`BK-19`, `Q-269`: 36 hours).
pub const BACKUP_DEFAULT_OVERDUE_AFTER_HOURS: u32 = 36;

/// Default report staleness threshold in hours (`BK-18` item 2, `BK-19`: 3 hours).
pub const BACKUP_DEFAULT_REPORT_STALE_AFTER_HOURS: u32 = 3;

/// Default sustained `not_finished`/`busy` threshold in hours (`BK-18` item 5, `BK-19`: 6 hours).
pub const BACKUP_DEFAULT_TRANSIENT_AFTER_HOURS: u32 = 6;

/// Default enrollment grace before `required` mode alerts on `no_report` (`BK-19`, `Q-269`: 3 hours).
pub const BACKUP_DEFAULT_NO_REPORT_GRACE_HOURS: u32 = 3;

/// Bounds for `backup_overdue_after_hours` (`BK-19`).
pub const BACKUP_OVERDUE_HOURS_MIN: u32 = 1;
/// Upper bound for `backup_overdue_after_hours` (`BK-19`: 30 days).
pub const BACKUP_OVERDUE_HOURS_MAX: u32 = 720;

/// Bounds for `backup_report_stale_after_hours` (`BK-19`).
pub const BACKUP_STALE_HOURS_MIN: u32 = 1;
/// Upper bound for `backup_report_stale_after_hours` (`BK-19`: 7 days).
pub const BACKUP_STALE_HOURS_MAX: u32 = 168;

/// Bounds for `backup_transient_after_hours` (`BK-19`).
pub const BACKUP_TRANSIENT_HOURS_MIN: u32 = 1;
/// Upper bound for `backup_transient_after_hours` (`BK-19`: 3 days).
pub const BACKUP_TRANSIENT_HOURS_MAX: u32 = 72;

/// Bounds for `backup_no_report_grace_hours` (`BK-19`).
pub const BACKUP_NO_REPORT_GRACE_HOURS_MIN: u32 = 1;
/// Upper bound for `backup_no_report_grace_hours` (`BK-19`: 7 days).
pub const BACKUP_NO_REPORT_GRACE_HOURS_MAX: u32 = 168;

/// Domain separation prefix for time-invariant backup monitor fingerprints (`AL-47.5`).
const FINGERPRINT_TAG: &[u8] = b"ownrmm.v1.backup_fingerprint\0";

/// Domain separation prefix for settings-update observation keys (`AL-47.5`).
const SETTINGS_KEY_TAG: &[u8] = b"ownrmm.v1.backup_settings_key\0";

/// Maximum JSON size accepted when decoding internal tracker metadata from `monitor_states.last_detail`.
const TRACKER_DECODE_MAX_BYTES: usize = 262_144;

/// Validated tenant backup monitor settings (`BK-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackupMonitorSettings {
    /// Monitoring mode (`off`, `detected`, or `required`).
    pub mode: BackupMonitorMode,
    /// Hours after `last_completed_ms` before a job flips to `overdue` (`1..=720`).
    pub overdue_after_hours: u32,
    /// Hours after server `received_at` before a report flips to `stale` (`1..=168`).
    pub report_stale_after_hours: u32,
    /// Hours before sustained `not_finished` or `busy` alerts (`1..=72`).
    pub transient_after_hours: u32,
    /// Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`).
    pub no_report_grace_hours: u32,
}

impl Default for BackupMonitorSettings {
    fn default() -> Self {
        Self {
            mode: BACKUP_DEFAULT_MODE,
            overdue_after_hours: BACKUP_DEFAULT_OVERDUE_AFTER_HOURS,
            report_stale_after_hours: BACKUP_DEFAULT_REPORT_STALE_AFTER_HOURS,
            transient_after_hours: BACKUP_DEFAULT_TRANSIENT_AFTER_HOURS,
            no_report_grace_hours: BACKUP_DEFAULT_NO_REPORT_GRACE_HOURS,
        }
    }
}

impl BackupMonitorSettings {
    /// Checks all numeric bounds of `BK-19`.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        self.overdue_after_hours >= BACKUP_OVERDUE_HOURS_MIN
            && self.overdue_after_hours <= BACKUP_OVERDUE_HOURS_MAX
            && self.report_stale_after_hours >= BACKUP_STALE_HOURS_MIN
            && self.report_stale_after_hours <= BACKUP_STALE_HOURS_MAX
            && self.transient_after_hours >= BACKUP_TRANSIENT_HOURS_MIN
            && self.transient_after_hours <= BACKUP_TRANSIENT_HOURS_MAX
            && self.no_report_grace_hours >= BACKUP_NO_REPORT_GRACE_HOURS_MIN
            && self.no_report_grace_hours <= BACKUP_NO_REPORT_GRACE_HOURS_MAX
    }

    /// Overdue threshold in milliseconds (`BK-19`).
    #[must_use]
    pub const fn overdue_after_ms(self) -> u64 {
        (self.overdue_after_hours as u64) * BACKUP_HOUR_MS
    }

    /// Report staleness threshold in milliseconds (`BK-19`).
    #[must_use]
    pub const fn report_stale_after_ms(self) -> u64 {
        (self.report_stale_after_hours as u64) * BACKUP_HOUR_MS
    }

    /// Sustained transient (`not_finished`/`busy`) threshold in milliseconds (`BK-19`).
    #[must_use]
    pub const fn transient_after_ms(self) -> u64 {
        (self.transient_after_hours as u64) * BACKUP_HOUR_MS
    }

    /// Enrollment grace window for `required` mode `no_report` alerts in milliseconds (`BK-19`).
    #[must_use]
    pub const fn no_report_grace_ms(self) -> u64 {
        (self.no_report_grace_hours as u64) * BACKUP_HOUR_MS
    }

    /// Deterministic 16-hex digest of these settings for `backup:settings:<updated_ms>:<hash16>` (`AL-47.5`).
    #[must_use]
    pub fn settings_hash16(self) -> String {
        let mut buf = Vec::with_capacity(64);
        buf.extend_from_slice(SETTINGS_KEY_TAG);
        buf.extend_from_slice(self.mode.as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&self.overdue_after_hours.to_be_bytes());
        buf.extend_from_slice(&self.report_stale_after_hours.to_be_bytes());
        buf.extend_from_slice(&self.transient_after_hours.to_be_bytes());
        buf.extend_from_slice(&self.no_report_grace_hours.to_be_bytes());
        let digest = sha256(&buf);
        hex_encode(&digest[..8])
    }

    /// Projects settings into the API response type.
    #[must_use]
    pub const fn to_response(self, updated_ms: Option<u64>) -> BackupMonitorSettingsResponse {
        BackupMonitorSettingsResponse {
            mode: self.mode,
            overdue_after_hours: self.overdue_after_hours,
            report_stale_after_hours: self.report_stale_after_hours,
            transient_after_hours: self.transient_after_hours,
            no_report_grace_hours: self.no_report_grace_hours,
            updated_ms,
        }
    }
}

/// Safe age computed from a PC-clock timestamp inside `BackupReport` (`BK-18` item 3, `BK-20`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeviceTimeAge {
    /// Valid elapsed age in milliseconds (`>= 0`, with up to 10-minute future skew clamped to `0`).
    Age(u64),
    /// Timestamp exceeded `device_now_ms + 600_000` (`BK-20.3`, `BK-18` item 11).
    Future,
}

/// Computes `report_made_at_ms` and `since_made_ms` (`BK-18` item 3, `BK-20.2`).
///
/// When `time_source == ServerEstimate`, clamps `collected_at_ms` to `<= received_at_ms` so a future
/// `collected_at_ms` can never shrink a backup's age while preserving offline wait time.
#[must_use]
pub const fn report_since_made_ms(
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    received_at_ms: u64,
    now_ms: u64,
) -> u64 {
    let made_at = match time_source {
        InventoryTimeSource::ServerEstimate => {
            if collected_at_ms < received_at_ms {
                collected_at_ms
            } else {
                received_at_ms
            }
        }
        InventoryTimeSource::DeviceWallClock => received_at_ms,
    };
    now_ms.saturating_sub(made_at)
}

/// Computes the clock-safe age of one PC-clock timestamp (`BK-18` item 3, `BK-20.3`).
#[must_use]
pub const fn device_time_age(device_now_ms: u64, t_device_ms: u64, since_made_ms: u64) -> DeviceTimeAge {
    if t_device_ms > device_now_ms {
        let ahead = t_device_ms - device_now_ms;
        if ahead <= BACKUP_FUTURE_SKEW_TOLERANCE_MS { DeviceTimeAge::Age(since_made_ms) } else { DeviceTimeAge::Future }
    } else {
        let in_report = device_now_ms - t_device_ms;
        DeviceTimeAge::Age(in_report.saturating_add(since_made_ms))
    }
}

/// Stable identity of one backup job across reports (`BK-11`, `BK-18` item 9, `Q-247`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupJobKey {
    /// Installation folder kind.
    pub place: BackupPlace,
    /// Stable 16-hex installation identifier.
    pub source_id: String,
    /// Local Duplicati integer `Backup.ID`.
    pub job_id: u64,
}

/// Stable identity of one Duplicati installation across reports (`BK-11`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct BackupInstallationKey {
    /// Installation folder kind.
    pub place: BackupPlace,
    /// Stable 16-hex installation identifier.
    pub source_id: String,
}

/// Last-seen metadata retained across incomplete reports (`BK-18` item 8, `BK-23`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrackedSeenJob {
    /// Server receipt timestamp (ms) when this job was last observed in a report.
    pub last_seen_ms: u64,
    /// Evaluated job health at that observation.
    pub last_health: BackupJobHealth,
}

/// Bounded per-device tracker state persisted in `monitor_states.last_detail` (`BK-23`, `AL-47.5`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BackupTrackerState {
    /// Most recently seen jobs (bounded to [`MAX_BACKUP_JOBS`]).
    pub seen_jobs: BTreeMap<BackupJobKey, TrackedSeenJob>,
    /// Most recently seen installations (`last_seen_ms`, bounded to [`MAX_BACKUP_INSTALLATIONS`]).
    pub seen_installations: BTreeMap<BackupInstallationKey, u64>,
    /// Server timestamp when a job first entered a transient `Busy` or `NotFinished` (without `started_ms`) state.
    pub job_transient_since_ms: BTreeMap<BackupJobKey, u64>,
    /// Server timestamp when an installation first entered `unreadable = Some(Busy)`.
    pub inst_transient_since_ms: BTreeMap<BackupInstallationKey, u64>,
    /// Time-invariant fingerprint of the last applied monitor verdict (`AL-47.5`).
    pub last_verdict_fingerprint: Option<String>,
}

impl BackupTrackerState {
    /// Whether this tracker holds any active transient timestamps or retained seen jobs.
    #[must_use]
    pub fn has_tracking_data(&self) -> bool {
        !self.seen_jobs.is_empty()
            || !self.seen_installations.is_empty()
            || !self.job_transient_since_ms.is_empty()
            || !self.inst_transient_since_ms.is_empty()
    }

    /// Encodes this tracker into the `monitor_states.last_detail` JSON object (`BK-23`, `BK-27`).
    #[must_use]
    pub fn to_last_detail_map(&self) -> BTreeMap<String, Value> {
        let mut tracker = BTreeMap::new();
        if let Some(fp) = &self.last_verdict_fingerprint {
            tracker.insert("fingerprint".to_owned(), Value::Str(fp.clone()));
        }
        if !self.seen_jobs.is_empty() {
            let items: Vec<Value> = self
                .seen_jobs
                .iter()
                .take(MAX_BACKUP_JOBS)
                .map(|(k, v)| {
                    let mut obj = BTreeMap::new();
                    obj.insert("place".to_owned(), Value::Str(place_as_str(k.place).to_owned()));
                    obj.insert("source_id".to_owned(), Value::Str(k.source_id.clone()));
                    obj.insert("job_id".to_owned(), int_value(k.job_id));
                    obj.insert("last_seen_ms".to_owned(), int_value(v.last_seen_ms));
                    obj.insert("last_health".to_owned(), Value::Str(v.last_health.as_str().to_owned()));
                    Value::Object(obj)
                })
                .collect();
            tracker.insert("seen_jobs".to_owned(), Value::Array(items));
        }
        if !self.seen_installations.is_empty() {
            let items: Vec<Value> = self
                .seen_installations
                .iter()
                .take(MAX_BACKUP_INSTALLATIONS)
                .map(|(k, &ts)| {
                    let mut obj = BTreeMap::new();
                    obj.insert("place".to_owned(), Value::Str(place_as_str(k.place).to_owned()));
                    obj.insert("source_id".to_owned(), Value::Str(k.source_id.clone()));
                    obj.insert("last_seen_ms".to_owned(), int_value(ts));
                    Value::Object(obj)
                })
                .collect();
            tracker.insert("seen_installations".to_owned(), Value::Array(items));
        }
        if !self.job_transient_since_ms.is_empty() {
            let items: Vec<Value> = self
                .job_transient_since_ms
                .iter()
                .take(MAX_BACKUP_JOBS)
                .map(|(k, &ts)| {
                    let mut obj = BTreeMap::new();
                    obj.insert("place".to_owned(), Value::Str(place_as_str(k.place).to_owned()));
                    obj.insert("source_id".to_owned(), Value::Str(k.source_id.clone()));
                    obj.insert("job_id".to_owned(), int_value(k.job_id));
                    obj.insert("since_ms".to_owned(), int_value(ts));
                    Value::Object(obj)
                })
                .collect();
            tracker.insert("job_transient_since_ms".to_owned(), Value::Array(items));
        }
        if !self.inst_transient_since_ms.is_empty() {
            let items: Vec<Value> = self
                .inst_transient_since_ms
                .iter()
                .take(MAX_BACKUP_INSTALLATIONS)
                .map(|(k, &ts)| {
                    let mut obj = BTreeMap::new();
                    obj.insert("place".to_owned(), Value::Str(place_as_str(k.place).to_owned()));
                    obj.insert("source_id".to_owned(), Value::Str(k.source_id.clone()));
                    obj.insert("since_ms".to_owned(), int_value(ts));
                    Value::Object(obj)
                })
                .collect();
            tracker.insert("inst_transient_since_ms".to_owned(), Value::Array(items));
        }
        let mut root = BTreeMap::new();
        root.insert("tracker".to_owned(), Value::Object(tracker));
        root
    }

    /// Parses tracker state defensively from `monitor_states.last_detail` JSON text.
    /// Malformed or absent tracker sections yield an empty default tracker (fail-safe).
    #[must_use]
    pub fn from_last_detail_json(raw_json: &str) -> Self {
        let Ok(Value::Object(root)) = json::parse(raw_json.as_bytes(), TRACKER_DECODE_MAX_BYTES) else {
            return Self::default();
        };
        let Some(Value::Object(tracker)) = root.get("tracker") else {
            return Self::default();
        };
        let mut out = Self::default();
        if let Some(Value::Str(fp)) = tracker.get("fingerprint") {
            out.last_verdict_fingerprint = Some(fp.clone());
        }
        if let Some(Value::Array(items)) = tracker.get("seen_jobs") {
            for item in items.iter().take(MAX_BACKUP_JOBS) {
                if let Value::Object(map) = item
                    && let Some(place) = map.get("place").and_then(val_str).and_then(parse_place)
                    && let Some(source_id) = map.get("source_id").and_then(val_str)
                    && let Some(job_id) = map.get("job_id").and_then(val_u64)
                    && let Some(last_seen_ms) = map.get("last_seen_ms").and_then(val_u64)
                    && let Some(last_health) = map.get("last_health").and_then(val_str).and_then(BackupJobHealth::parse)
                {
                    out.seen_jobs.insert(
                        BackupJobKey { place, source_id: source_id.to_owned(), job_id },
                        TrackedSeenJob { last_seen_ms, last_health },
                    );
                }
            }
        }
        if let Some(Value::Array(items)) = tracker.get("seen_installations") {
            for item in items.iter().take(MAX_BACKUP_INSTALLATIONS) {
                if let Value::Object(map) = item
                    && let Some(place) = map.get("place").and_then(val_str).and_then(parse_place)
                    && let Some(source_id) = map.get("source_id").and_then(val_str)
                    && let Some(last_seen_ms) = map.get("last_seen_ms").and_then(val_u64)
                {
                    out.seen_installations
                        .insert(BackupInstallationKey { place, source_id: source_id.to_owned() }, last_seen_ms);
                }
            }
        }
        if let Some(Value::Array(items)) = tracker.get("job_transient_since_ms") {
            for item in items.iter().take(MAX_BACKUP_JOBS) {
                if let Value::Object(map) = item
                    && let Some(place) = map.get("place").and_then(val_str).and_then(parse_place)
                    && let Some(source_id) = map.get("source_id").and_then(val_str)
                    && let Some(job_id) = map.get("job_id").and_then(val_u64)
                    && let Some(since_ms) = map.get("since_ms").and_then(val_u64)
                {
                    out.job_transient_since_ms
                        .insert(BackupJobKey { place, source_id: source_id.to_owned(), job_id }, since_ms);
                }
            }
        }
        if let Some(Value::Array(items)) = tracker.get("inst_transient_since_ms") {
            for item in items.iter().take(MAX_BACKUP_INSTALLATIONS) {
                if let Value::Object(map) = item
                    && let Some(place) = map.get("place").and_then(val_str).and_then(parse_place)
                    && let Some(source_id) = map.get("source_id").and_then(val_str)
                    && let Some(since_ms) = map.get("since_ms").and_then(val_u64)
                {
                    out.inst_transient_since_ms
                        .insert(BackupInstallationKey { place, source_id: source_id.to_owned() }, since_ms);
                }
            }
        }
        out
    }
}

/// Stored backup report pair passed into the pure evaluator (`BK-18`).
#[derive(Debug, Clone, Copy)]
pub struct BackupReportInput<'a> {
    /// Validated `backup.v2` report document.
    pub report: &'a BackupReport,
    /// Server receipt timestamp (ms).
    pub received_at_ms: u64,
}

/// Pure input bundle for [`evaluate_device_backup`] (`BK-18`–`BK-28`, `AL-47`).
#[derive(Debug, Clone, Copy)]
pub struct DeviceBackupEvalInput<'a> {
    /// Device identifier.
    pub device_id: &'a Id,
    /// Server timestamp (ms) when this device enrolled (`no_report` grace in `required` mode).
    pub enrolled_at_ms: u64,
    /// Latest stored backup report, or `None` if the device has never reported.
    pub current_report: Option<BackupReportInput<'a>>,
    /// Immediately preceding stored backup report read before `commit_backup_report` overwrote it (`BK-23.3`).
    pub previous_report: Option<BackupReportInput<'a>>,
    /// Tenant's backup monitor settings (`BK-19`).
    pub settings: BackupMonitorSettings,
    /// Previously persisted tracker state from `monitor_states.last_detail`, if any.
    pub prior_tracker: Option<&'a BackupTrackerState>,
    /// Whether an active non-resolved `backup_status` alert is currently open on this device.
    pub has_active_alert: bool,
    /// Current severity of the active `backup_status` alert, if open (for high-severity preservation on incomplete/stale).
    pub active_alert_severity: Option<AlertSeverity>,
    /// Server wall clock (ms).
    pub now_ms: u64,
}

/// Action the backup monitor layer should take on `app.monitor_states` / `app.alerts` (`BK-24`, `AL-47`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BackupAlertAction {
    /// Close any active `backup_status` alert via `resolve_monitor_disabled` (`mode == Off` or `detected` without Duplicati).
    DisableMonitor,
    /// Pass this [`MonitorEval`] into `evaluate_monitor` (when needed).
    Evaluate(MonitorEval),
}

/// Complete deterministic output of [`evaluate_device_backup`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EvaluatedDeviceBackup {
    /// Evaluated device backup health (`BK-22`).
    pub status: BackupDeviceHealth,
    /// Always [`BackupRecoveryStatus::Untested`] unless a restore has been verified (`BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Server receipt timestamp (ms) of the latest report, if any.
    pub report_received_ms: Option<u64>,
    /// Collection timestamp (ms) of the latest report, if any.
    pub report_collected_ms: Option<u64>,
    /// Time source of the latest report, if any.
    pub time_source: Option<InventoryTimeSource>,
    /// Elapsed server time (ms) since `report_received_ms`, if any.
    pub report_age_ms: Option<u64>,
    /// `true` iff a stored report exists and `report_age_ms >= report_stale_after_ms`.
    pub report_stale: bool,
    /// Raw top-level `BackupState`, if a report exists.
    pub report_state: Option<BackupState>,
    /// Whether Duplicati's program folder was detected (`Q-219`).
    pub program_present: bool,
    /// Raw `incomplete` flag from the report.
    pub incomplete: bool,
    /// `true` iff `incomplete`, any `jobs_omitted > 0`, or any installation is `unreadable` (`BK-22.3`).
    pub coverage_incomplete: bool,
    /// Evaluated installations in ascending `(place, source_id)` order.
    pub installations: Vec<EvaluatedBackupInstallation>,
    /// Previously seen jobs absent from an incomplete report (`BK-18` item 8).
    pub missing_jobs: Vec<MissingBackupJobInfo>,
    /// Distinct places reported across installations, in ascending order.
    pub places: Vec<BackupPlace>,
    /// Total number of reported jobs across all installations.
    pub job_count: u32,
    /// Number of jobs in `Failed` or `Error`.
    pub failing_job_count: u32,
    /// Number of jobs with `is_overdue == true`.
    pub overdue_job_count: u32,
    /// Number of jobs in `Warning`, `Interrupted`, `Unknown`, `StuckRunning`, `StuckBusy`, or `NeverRan`.
    pub warning_job_count: u32,
    /// Number of jobs in `Healthy`.
    pub healthy_job_count: u32,
    /// Most recent valid `last_completed_age_ms` across reported jobs, if any.
    pub last_completed_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp for `last_completed_age_ms`, if any.
    pub estimated_last_completed_ms: Option<u64>,
    /// Worst fixed error category reported among jobs, if any (`BK-13`).
    pub worst_error_category: Option<BackupErrorCategory>,
    /// Alerting action for `AL-47` (`DisableMonitor` or `Evaluate(MonitorEval)`).
    pub alert_action: BackupAlertAction,
    /// Updated bounded tracker state (with `last_verdict_fingerprint` already populated).
    pub next_tracker: BackupTrackerState,
    /// Time-invariant canonical fingerprint (`AL-47.5`).
    pub verdict_fingerprint: String,
}

impl EvaluatedDeviceBackup {
    /// Builds [`DeviceBackupSummary`] for embedding on `DeviceInfo` (`MT-305.4`).
    #[must_use]
    pub fn to_device_summary(&self, active_alert_id: Option<Id>) -> DeviceBackupSummary {
        DeviceBackupSummary {
            status: self.status,
            recovery_status: self.recovery_status,
            report_received_ms: self.report_received_ms,
            report_age_ms: self.report_age_ms,
            report_stale: self.report_stale,
            program_present: self.program_present,
            coverage_incomplete: self.coverage_incomplete,
            installation_count: u32::try_from(self.installations.len()).unwrap_or(u32::MAX),
            job_count: self.job_count,
            failing_job_count: self.failing_job_count,
            overdue_job_count: self.overdue_job_count,
            warning_job_count: self.warning_job_count,
            healthy_job_count: self.healthy_job_count,
            places: self.places.clone(),
            last_completed_age_ms: self.last_completed_age_ms,
            estimated_last_completed_ms: self.estimated_last_completed_ms,
            active_alert_id,
        }
    }

    /// Builds [`DeviceBackupResponse`] for `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/backup` (`MT-305`).
    #[must_use]
    pub fn to_device_response(
        &self,
        device_id: Id,
        site_id: Id,
        hostname: Option<String>,
        evaluated_at_ms: u64,
        settings: BackupMonitorSettingsResponse,
        active_alert: Option<DeviceBackupAlertSummary>,
    ) -> DeviceBackupResponse {
        DeviceBackupResponse {
            device_id,
            site_id,
            hostname,
            evaluated_at_ms,
            monitor_mode: settings.mode,
            settings,
            status: self.status,
            recovery_status: self.recovery_status,
            report_received_ms: self.report_received_ms,
            report_collected_ms: self.report_collected_ms,
            time_source: self.time_source,
            report_age_ms: self.report_age_ms,
            report_stale: self.report_stale,
            report_state: self.report_state,
            program_present: self.program_present,
            incomplete: self.incomplete,
            coverage_incomplete: self.coverage_incomplete,
            installations: self.installations.clone(),
            missing_jobs: self.missing_jobs.clone(),
            active_alert,
        }
    }

    /// Builds one [`BackupDeviceRow`] for `/backups/devices` (`MT-306`).
    #[must_use]
    #[expect(clippy::too_many_arguments, reason = "projects evaluated backup alongside tenant/site/device metadata")]
    pub fn to_device_row(
        &self,
        tenant_id: Id,
        tenant_name: String,
        site_id: Id,
        site_name: String,
        device_id: Id,
        hostname: Option<String>,
        connected: bool,
        monitor_mode: BackupMonitorMode,
        active_alert_id: Option<Id>,
        active_alert_status: Option<ownrmm_proto::alert::AlertEffectiveStatus>,
    ) -> BackupDeviceRow {
        BackupDeviceRow {
            tenant_id,
            tenant_name,
            site_id,
            site_name,
            device_id,
            hostname,
            connected,
            monitor_mode,
            status: self.status,
            recovery_status: self.recovery_status,
            report_received_ms: self.report_received_ms,
            report_age_ms: self.report_age_ms,
            report_stale: self.report_stale,
            program_present: self.program_present,
            coverage_incomplete: self.coverage_incomplete,
            installation_count: u32::try_from(self.installations.len()).unwrap_or(u32::MAX),
            job_count: self.job_count,
            failing_job_count: self.failing_job_count,
            overdue_job_count: self.overdue_job_count,
            warning_job_count: self.warning_job_count,
            healthy_job_count: self.healthy_job_count,
            places: self.places.clone(),
            last_completed_age_ms: self.last_completed_age_ms,
            estimated_last_completed_ms: self.estimated_last_completed_ms,
            worst_error_category: self.worst_error_category,
            active_alert_id,
            active_alert_status,
        }
    }
}

/// Deterministic canonical `dedup_key` for a device's `backup_status` monitor (`AL-47.1`).
#[must_use]
pub fn backup_monitor_dedup_key(device_id: &Id) -> String {
    format!("backup_status:{device_id}")
}

/// Deterministic sort key for `/backups/devices`: `(status.sort_priority(), device_id)` (`MT-306.3`).
#[must_use]
pub fn backup_device_sort_key(status: BackupDeviceHealth, device_id: &Id) -> (u8, Id) {
    (status.sort_priority(), device_id.clone())
}

/// Accumulator for tenant/site backup summary rollups (`MT-306`).
#[derive(Debug, Default)]
pub struct BackupSummaryAccumulator {
    totals: BackupStatusCounts,
    tenants: BTreeMap<(String, Id), (BackupMonitorMode, BackupStatusCounts)>,
    sites: BTreeMap<(String, Id, String, Id), BackupStatusCounts>,
}

impl BackupSummaryAccumulator {
    /// Creates an empty summary accumulator.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a tenant with zero devices so empty tenants still appear in `tenants`.
    pub fn register_tenant(&mut self, tenant_id: &Id, tenant_name: &str, mode: BackupMonitorMode) {
        self.tenants
            .entry((tenant_name.to_owned(), tenant_id.clone()))
            .or_insert_with(|| (mode, BackupStatusCounts::default()));
    }

    /// Adds one evaluated device to totals, tenant rollup, and site rollup.
    #[expect(clippy::too_many_arguments, reason = "carries exact rollup dimensions for one device")]
    pub fn add_device(
        &mut self,
        tenant_id: &Id,
        tenant_name: &str,
        monitor_mode: BackupMonitorMode,
        site_id: &Id,
        site_name: &str,
        eval: &EvaluatedDeviceBackup,
        has_active_alert: bool,
    ) {
        record_count(&mut self.totals, eval.status, eval.program_present, has_active_alert);
        let (_, tenant_counts) = self
            .tenants
            .entry((tenant_name.to_owned(), tenant_id.clone()))
            .or_insert_with(|| (monitor_mode, BackupStatusCounts::default()));
        record_count(tenant_counts, eval.status, eval.program_present, has_active_alert);
        let site_counts = self
            .sites
            .entry((tenant_name.to_owned(), tenant_id.clone(), site_name.to_owned(), site_id.clone()))
            .or_default();
        record_count(site_counts, eval.status, eval.program_present, has_active_alert);
    }

    /// Finishes the rollups, capping `sites` at `max_sites` while keeping `totals` and `tenants` exact (`MT-306.3`).
    #[must_use]
    pub fn finish(
        self,
        max_sites: usize,
    ) -> (BackupStatusCounts, Vec<BackupTenantSummaryRow>, Vec<BackupSiteSummaryRow>, bool) {
        let tenants = self
            .tenants
            .into_iter()
            .map(|((tenant_name, tenant_id), (monitor_mode, counts))| BackupTenantSummaryRow {
                tenant_id,
                tenant_name,
                monitor_mode,
                counts,
            })
            .collect();
        let sites_truncated = self.sites.len() > max_sites;
        let sites = self
            .sites
            .into_iter()
            .take(max_sites)
            .map(|((tenant_name, tenant_id, site_name, site_id), counts)| BackupSiteSummaryRow {
                tenant_id,
                tenant_name,
                site_id,
                site_name,
                counts,
            })
            .collect();
        (self.totals, tenants, sites, sites_truncated)
    }
}

fn record_count(
    counts: &mut BackupStatusCounts,
    status: BackupDeviceHealth,
    program_present: bool,
    active_alert: bool,
) {
    counts.total_devices = counts.total_devices.saturating_add(1);
    match status {
        BackupDeviceHealth::Healthy => counts.healthy = counts.healthy.saturating_add(1),
        BackupDeviceHealth::Failed => counts.failed = counts.failed.saturating_add(1),
        BackupDeviceHealth::Overdue => counts.overdue = counts.overdue.saturating_add(1),
        BackupDeviceHealth::Degraded => counts.degraded = counts.degraded.saturating_add(1),
        BackupDeviceHealth::InProgress => counts.in_progress = counts.in_progress.saturating_add(1),
        BackupDeviceHealth::NotFound => {
            counts.not_found = counts.not_found.saturating_add(1);
            if program_present {
                counts.program_present_not_found = counts.program_present_not_found.saturating_add(1);
            }
        }
        BackupDeviceHealth::Unavailable => counts.unavailable = counts.unavailable.saturating_add(1),
        BackupDeviceHealth::Stale => counts.stale = counts.stale.saturating_add(1),
        BackupDeviceHealth::NoReport => counts.no_report = counts.no_report.saturating_add(1),
    }
    if active_alert {
        counts.active_alerts = counts.active_alerts.saturating_add(1);
    }
}

/// Evaluates one device's backup state, alerting decision, and tracker state (`BK-18`–`BK-28`, `AL-47`).
#[must_use]
#[expect(clippy::too_many_lines, reason = "single pure deterministic BK-19..BK-28 evaluator")]
pub fn evaluate_device_backup(input: &DeviceBackupEvalInput<'_>) -> EvaluatedDeviceBackup {
    let settings = if input.settings.is_valid() { input.settings } else { BackupMonitorSettings::default() };
    let now_ms = input.now_ms;
    let overdue_after_ms = settings.overdue_after_ms();
    let stale_after_ms = settings.report_stale_after_ms();
    let transient_after_ms = settings.transient_after_ms();
    let grace_ms = settings.no_report_grace_ms();

    let prior = input.prior_tracker.cloned().unwrap_or_default();

    // Case 1: No report row in `app.device_backup_reports` (`BK-18` item 1, `BK-22.4` row 1).
    let Some(current) = input.current_report else {
        let mut next_tracker = prior;
        let (alert_action, alert_severity_for_fp, disabled_for_fp) = match settings.mode {
            BackupMonitorMode::Off | BackupMonitorMode::Detected => {
                next_tracker.seen_jobs.clear();
                next_tracker.seen_installations.clear();
                next_tracker.job_transient_since_ms.clear();
                next_tracker.inst_transient_since_ms.clear();
                (BackupAlertAction::DisableMonitor, None, true)
            }
            BackupMonitorMode::Required => {
                let elapsed = now_ms.saturating_sub(input.enrolled_at_ms);
                if elapsed >= grace_ms {
                    let detail = build_alert_detail(
                        BackupDeviceHealth::NoReport,
                        false,
                        false,
                        false,
                        settings.overdue_after_hours,
                        None,
                        None,
                        &[],
                        &[],
                        &[],
                    );
                    (
                        BackupAlertAction::Evaluate(MonitorEval::Failing {
                            severity: AlertSeverity::Warning,
                            title: "No backup report received".to_owned(),
                            detail,
                            owners_digest: None,
                        }),
                        Some(AlertSeverity::Warning),
                        false,
                    )
                } else if input.has_active_alert {
                    (BackupAlertAction::Evaluate(MonitorEval::NoOpinion), input.active_alert_severity, false)
                } else {
                    (BackupAlertAction::Evaluate(MonitorEval::Healthy), None, false)
                }
            }
        };
        let fp = compute_fingerprint(
            settings.mode,
            BackupDeviceHealth::NoReport,
            alert_severity_for_fp,
            false,
            false,
            false,
            &[],
            &[],
            &[],
            disabled_for_fp,
        );
        next_tracker.last_verdict_fingerprint = Some(fp.clone());
        return EvaluatedDeviceBackup {
            status: BackupDeviceHealth::NoReport,
            recovery_status: BackupRecoveryStatus::Untested,
            report_received_ms: None,
            report_collected_ms: None,
            time_source: None,
            report_age_ms: None,
            report_stale: false,
            report_state: None,
            program_present: false,
            incomplete: false,
            coverage_incomplete: false,
            installations: Vec::new(),
            missing_jobs: Vec::new(),
            places: Vec::new(),
            job_count: 0,
            failing_job_count: 0,
            overdue_job_count: 0,
            warning_job_count: 0,
            healthy_job_count: 0,
            last_completed_age_ms: None,
            estimated_last_completed_ms: None,
            worst_error_category: None,
            alert_action,
            next_tracker,
            verdict_fingerprint: fp,
        };
    };

    let report = current.report;
    let received_at_ms = current.received_at_ms;
    let report_age_ms = now_ms.saturating_sub(received_at_ms);
    let report_stale = report_age_ms >= stale_after_ms;
    let since_made_ms = report_since_made_ms(report.collected_at_ms, report.time_source, received_at_ms, now_ms);

    // Build prior job/installation universe by unioning persisted tracker with immediately preceding report (`BK-23.3`).
    let mut prior_jobs = prior.seen_jobs.clone();
    let mut prior_insts = prior.seen_installations.clone();
    if let Some(prev) = input.previous_report {
        let prev_since_made = report_since_made_ms(
            prev.report.collected_at_ms,
            prev.report.time_source,
            prev.received_at_ms,
            prev.received_at_ms,
        );
        for inst in &prev.report.installations {
            let inst_key = BackupInstallationKey { place: inst.place, source_id: inst.source_id.clone() };
            prior_insts
                .entry(inst_key)
                .and_modify(|ts| *ts = (*ts).max(prev.received_at_ms))
                .or_insert(prev.received_at_ms);
            for job in &inst.jobs {
                let job_key = BackupJobKey { place: inst.place, source_id: inst.source_id.clone(), job_id: job.job_id };
                let (eval_job, _) = evaluate_job(
                    job,
                    prev.report.device_now_ms,
                    prev_since_made,
                    overdue_after_ms,
                    transient_after_ms,
                    None,
                    prev.received_at_ms,
                );
                prior_jobs
                    .entry(job_key)
                    .and_modify(|existing| {
                        if prev.received_at_ms >= existing.last_seen_ms {
                            existing.last_seen_ms = prev.received_at_ms;
                            existing.last_health = eval_job.health;
                        }
                    })
                    .or_insert(TrackedSeenJob { last_seen_ms: prev.received_at_ms, last_health: eval_job.health });
            }
        }
    }

    // Track updated transient timestamps (`BK-21.3`, `BK-22.2`).
    let mut next_job_transient = prior.job_transient_since_ms.clone();
    let mut next_inst_transient = prior.inst_transient_since_ms.clone();

    let mut evaluated_installations = Vec::with_capacity(report.installations.len());
    let mut current_job_keys = BTreeSet::new();
    let mut current_inst_keys = BTreeSet::new();
    let mut current_seen_jobs: BTreeMap<BackupJobKey, TrackedSeenJob> = BTreeMap::new();
    let mut current_seen_insts: BTreeMap<BackupInstallationKey, u64> = BTreeMap::new();

    let mut places_set = BTreeSet::new();
    let mut any_jobs_omitted = false;
    let mut any_inst_unreadable = false;
    let mut any_inst_non_transient_unreadable = false;
    let mut any_inst_transient_busy = false;
    let mut any_inst_no_jobs = false;
    let mut worst_inst_severity: Option<AlertSeverity> = None;
    let mut unreadable_inst_details: Vec<UnreadableInstSummary> = Vec::new();

    let mut job_count: u32 = 0;
    let mut failing_job_count: u32 = 0;
    let mut overdue_job_count: u32 = 0;
    let mut warning_job_count: u32 = 0;
    let mut healthy_job_count: u32 = 0;
    let mut any_job_failed_or_error = false;
    let mut any_job_overdue = false;
    let mut any_job_degraded = false;
    let mut any_job_transient = false;
    let mut worst_job_severity: Option<AlertSeverity> = None;
    let mut last_completed_age_ms: Option<u64> = None;
    let mut worst_error_category: Option<BackupErrorCategory> = None;
    let mut failing_job_details: Vec<FailingJobSummary> = Vec::new();

    let mut sorted_insts: Vec<&BackupInstallation> = report.installations.iter().collect();
    sorted_insts.sort_by(|a, b| (a.place, &a.source_id).cmp(&(b.place, &b.source_id)));

    for inst in sorted_insts {
        places_set.insert(inst.place);
        let inst_key = BackupInstallationKey { place: inst.place, source_id: inst.source_id.clone() };
        current_inst_keys.insert(inst_key.clone());
        current_seen_insts.insert(inst_key.clone(), received_at_ms);

        if inst.jobs_omitted > 0 {
            any_jobs_omitted = true;
            worst_inst_severity = max_severity(worst_inst_severity, Some(AlertSeverity::Warning));
        }

        if let Some(reason) = inst.unreadable {
            any_inst_unreadable = true;
            if reason == BackupUnknown::Busy {
                let first_busy =
                    *next_inst_transient.entry(inst_key.clone()).or_insert_with(|| received_at_ms.min(now_ms));
                let busy_age = now_ms.saturating_sub(first_busy);
                if busy_age >= transient_after_ms {
                    any_inst_non_transient_unreadable = true;
                    worst_inst_severity = max_severity(worst_inst_severity, Some(AlertSeverity::Warning));
                    unreadable_inst_details.push(UnreadableInstSummary {
                        place: inst.place,
                        source_id: inst.source_id.clone(),
                        reason,
                    });
                } else {
                    any_inst_transient_busy = true;
                }
            } else {
                next_inst_transient.remove(&inst_key);
                any_inst_non_transient_unreadable = true;
                let sev = unknown_reason_severity(reason);
                worst_inst_severity = max_severity(worst_inst_severity, Some(sev));
                unreadable_inst_details.push(UnreadableInstSummary {
                    place: inst.place,
                    source_id: inst.source_id.clone(),
                    reason,
                });
            }
        } else {
            next_inst_transient.remove(&inst_key);
            // BK-22.4 row 7(c): `no_jobs` applies ONLY when the installation is readable (`unreadable.is_none()`).
            if inst.jobs.is_empty() && inst.jobs_omitted == 0 {
                any_inst_no_jobs = true;
                worst_inst_severity = max_severity(worst_inst_severity, Some(AlertSeverity::Warning));
            }
        }

        let mut sorted_jobs: Vec<&BackupJob> = inst.jobs.iter().collect();
        sorted_jobs.sort_by_key(|j| j.job_id);
        let mut eval_jobs = Vec::with_capacity(sorted_jobs.len());

        for job in sorted_jobs {
            let job_key = BackupJobKey { place: inst.place, source_id: inst.source_id.clone(), job_id: job.job_id };
            current_job_keys.insert(job_key.clone());

            let needs_tracker_transient = matches!(
                (job.last_run.outcome, job.last_run.reason, job.last_run.started_ms),
                (BackupOutcome::Unknown, Some(BackupUnknown::Busy), _)
                    | (BackupOutcome::Unknown, Some(BackupUnknown::NotFinished), None)
            );
            let tracker_since = if needs_tracker_transient {
                Some(*next_job_transient.entry(job_key.clone()).or_insert_with(|| received_at_ms.min(now_ms)))
            } else {
                next_job_transient.remove(&job_key);
                None
            };

            let (eval_job, job_sev) = evaluate_job(
                job,
                report.device_now_ms,
                since_made_ms,
                overdue_after_ms,
                transient_after_ms,
                tracker_since,
                now_ms,
            );

            current_seen_jobs
                .insert(job_key.clone(), TrackedSeenJob { last_seen_ms: received_at_ms, last_health: eval_job.health });

            job_count = job_count.saturating_add(1);
            if let Some(age) = eval_job.last_completed_age_ms {
                last_completed_age_ms = Some(last_completed_age_ms.map_or(age, |best| best.min(age)));
            }
            if let Some(cat) = eval_job.last_error_category
                && worst_error_category.is_none_or(|prev| error_category_rank(cat) < error_category_rank(prev))
            {
                worst_error_category = Some(cat);
            }
            if eval_job.is_overdue {
                overdue_job_count = overdue_job_count.saturating_add(1);
                any_job_overdue = true;
            }
            match eval_job.health {
                BackupJobHealth::Failed | BackupJobHealth::Error => {
                    failing_job_count = failing_job_count.saturating_add(1);
                    any_job_failed_or_error = true;
                }
                BackupJobHealth::Overdue => {
                    any_job_overdue = true;
                }
                BackupJobHealth::Interrupted
                | BackupJobHealth::Unknown
                | BackupJobHealth::StuckRunning
                | BackupJobHealth::StuckBusy
                | BackupJobHealth::NeverRan
                | BackupJobHealth::Warning => {
                    warning_job_count = warning_job_count.saturating_add(1);
                    any_job_degraded = true;
                }
                BackupJobHealth::InProgress | BackupJobHealth::Busy => {
                    any_job_transient = true;
                }
                BackupJobHealth::Healthy => {
                    healthy_job_count = healthy_job_count.saturating_add(1);
                }
            }

            if let Some(sev) = job_sev {
                worst_job_severity = max_severity(worst_job_severity, Some(sev));
                failing_job_details.push(FailingJobSummary {
                    place: inst.place,
                    source_id: inst.source_id.clone(),
                    job_id: eval_job.job_id,
                    status: eval_job.health,
                    outcome: eval_job.outcome,
                    reason: eval_job.reason,
                    error_category: eval_job.last_error_category,
                    last_completed_age_ms: eval_job.last_completed_age_ms,
                    is_overdue: eval_job.is_overdue,
                });
            }

            eval_jobs.push(eval_job);
        }

        evaluated_installations.push(EvaluatedBackupInstallation {
            source_id: inst.source_id.clone(),
            place: inst.place,
            scope_label: BackupScopeLabel::from_place(inst.place),
            unreadable: inst.unreadable,
            database_version: inst.database_version,
            jobs_omitted: inst.jobs_omitted,
            jobs: eval_jobs,
        });
    }

    let coverage_incomplete = report.incomplete || any_jobs_omitted || any_inst_unreadable;
    let is_complete_found = report.state == BackupState::Found && !coverage_incomplete;

    // BK-21.3 / BK-23: Clear removed jobs/installations ONLY on a complete report!
    if is_complete_found {
        next_job_transient.retain(|k, _| current_job_keys.contains(k));
        next_inst_transient.retain(|k, _| current_inst_keys.contains(k));
    }

    // BK-23.2 & BK-23.3: Retain previously seen jobs/installations on incomplete or unavailable reports.
    let mut missing_jobs: Vec<MissingBackupJobInfo> = Vec::new();
    let (next_seen_jobs, next_seen_insts) = if is_complete_found {
        (current_seen_jobs, current_seen_insts)
    } else if report.state == BackupState::NotFound && !report.program_present && !report.incomplete {
        if settings.mode == BackupMonitorMode::Detected && !input.has_active_alert {
            next_job_transient.clear();
            next_inst_transient.clear();
            (BTreeMap::new(), BTreeMap::new())
        } else {
            (BTreeMap::new(), BTreeMap::new())
        }
    } else {
        // Incomplete, Unavailable, or Found with unreadable/omitted: retain missing jobs deterministically (`BK-23.3`).
        let mut missing_candidates: Vec<(BackupJobKey, TrackedSeenJob)> =
            prior_jobs.into_iter().filter(|(k, _)| !current_job_keys.contains(k)).collect();
        missing_candidates.sort_by(|(ka, va), (kb, vb)| {
            job_health_severity_rank(vb.last_health)
                .cmp(&job_health_severity_rank(va.last_health))
                .then_with(|| vb.last_seen_ms.cmp(&va.last_seen_ms))
                .then_with(|| ka.cmp(kb))
        });

        let mut merged_jobs = current_seen_jobs;
        let remaining_cap = MAX_BACKUP_JOBS.saturating_sub(merged_jobs.len());
        for (k, v) in missing_candidates.into_iter().take(remaining_cap) {
            missing_jobs.push(MissingBackupJobInfo {
                place: k.place,
                scope_label: BackupScopeLabel::from_place(k.place),
                source_id: k.source_id.clone(),
                job_id: k.job_id,
                last_seen_ms: v.last_seen_ms,
                last_health: v.last_health,
            });
            merged_jobs.insert(k, v);
        }

        let mut merged_insts = current_seen_insts;
        let inst_remaining = MAX_BACKUP_INSTALLATIONS.saturating_sub(merged_insts.len());
        let mut missing_inst_candidates: Vec<(BackupInstallationKey, u64)> =
            prior_insts.into_iter().filter(|(k, _)| !current_inst_keys.contains(k)).collect();
        missing_inst_candidates.sort_by(|(ka, tsa), (kb, tsb)| tsb.cmp(tsa).then_with(|| ka.cmp(kb)));
        for (k, ts) in missing_inst_candidates.into_iter().take(inst_remaining) {
            merged_insts.insert(k, ts);
        }
        (merged_jobs, merged_insts)
    };

    // Underlying (non-stale) device health (`BK-22.4` rows 3..=9).
    let underlying_status = match report.state {
        BackupState::Unavailable => BackupDeviceHealth::Unavailable,
        BackupState::NotFound => BackupDeviceHealth::NotFound,
        BackupState::Found => {
            if any_job_failed_or_error {
                BackupDeviceHealth::Failed
            } else if any_job_overdue {
                BackupDeviceHealth::Overdue
            } else if any_job_degraded
                || report.incomplete
                || any_jobs_omitted
                || any_inst_non_transient_unreadable
                || any_inst_no_jobs
            {
                BackupDeviceHealth::Degraded
            } else if any_job_transient || any_inst_transient_busy {
                BackupDeviceHealth::InProgress
            } else if job_count > 0 {
                BackupDeviceHealth::Healthy
            } else {
                BackupDeviceHealth::Degraded
            }
        }
    };

    // Final device health (`BK-22.4` row 2 overrides when `report_stale == true`).
    let status = if report_stale { BackupDeviceHealth::Stale } else { underlying_status };

    // Determine whether any missing job had high severity (`BK-24.3`).
    let missing_had_high = missing_jobs.iter().any(|m| job_health_is_high_severity(m.last_health));

    // Underlying severity across jobs, installations, and incomplete flags (`BK-24.3`).
    let mut underlying_severity = max_severity(worst_job_severity, worst_inst_severity);
    if matches!(underlying_status, BackupDeviceHealth::Unavailable | BackupDeviceHealth::NotFound) {
        underlying_severity = max_severity(underlying_severity, Some(AlertSeverity::Warning));
    }
    if report.incomplete {
        underlying_severity = max_severity(underlying_severity, Some(AlertSeverity::Warning));
    }
    if (coverage_incomplete || report.state == BackupState::Unavailable)
        && (missing_had_high || input.active_alert_severity == Some(AlertSeverity::High))
    {
        underlying_severity = max_severity(underlying_severity, Some(AlertSeverity::High));
    }

    // Mode gating (`BK-24.2`, `AL-47.3`).
    let monitored_in_detected = report.state == BackupState::Found
        || report.program_present
        || report.state == BackupState::Unavailable
        || report.incomplete;

    let (alert_action, alert_severity_for_fp, disabled_for_fp) = match settings.mode {
        BackupMonitorMode::Off => (BackupAlertAction::DisableMonitor, None, true),
        BackupMonitorMode::Detected if !monitored_in_detected => (BackupAlertAction::DisableMonitor, None, true),
        BackupMonitorMode::Detected | BackupMonitorMode::Required => match status {
            BackupDeviceHealth::Healthy => (BackupAlertAction::Evaluate(MonitorEval::Healthy), None, false),
            BackupDeviceHealth::InProgress => {
                // BK-24.4: Transient `in_progress`/`busy` under `transient_after_hours` holds open alerts (`NoOpinion`),
                // never opens a new alert, and still persists tracker state!
                if input.has_active_alert {
                    (BackupAlertAction::Evaluate(MonitorEval::NoOpinion), input.active_alert_severity, false)
                } else {
                    (BackupAlertAction::Evaluate(MonitorEval::Healthy), None, false)
                }
            }
            BackupDeviceHealth::Stale => {
                // BK-24.3: Preserve `High` if underlying state or active alert was already `High`.
                let sev = max_severity(
                    Some(AlertSeverity::Warning),
                    max_severity(underlying_severity, input.active_alert_severity),
                )
                .unwrap_or(AlertSeverity::Warning);
                let detail = build_alert_detail(
                    status,
                    true,
                    coverage_incomplete,
                    report.program_present,
                    settings.overdue_after_hours,
                    Some(received_at_ms),
                    Some(report_age_ms),
                    &failing_job_details,
                    &unreadable_inst_details,
                    &missing_jobs,
                );
                (
                    BackupAlertAction::Evaluate(MonitorEval::Failing {
                        severity: sev,
                        title: static_alert_title(status, report.program_present).to_owned(),
                        detail,
                        owners_digest: None,
                    }),
                    Some(sev),
                    false,
                )
            }
            BackupDeviceHealth::Failed
            | BackupDeviceHealth::Overdue
            | BackupDeviceHealth::Degraded
            | BackupDeviceHealth::Unavailable
            | BackupDeviceHealth::NotFound
            | BackupDeviceHealth::NoReport => {
                let sev = underlying_severity.unwrap_or(AlertSeverity::Warning);
                let detail = build_alert_detail(
                    status,
                    false,
                    coverage_incomplete,
                    report.program_present,
                    settings.overdue_after_hours,
                    Some(received_at_ms),
                    Some(report_age_ms),
                    &failing_job_details,
                    &unreadable_inst_details,
                    &missing_jobs,
                );
                (
                    BackupAlertAction::Evaluate(MonitorEval::Failing {
                        severity: sev,
                        title: static_alert_title(status, report.program_present).to_owned(),
                        detail,
                        owners_digest: None,
                    }),
                    Some(sev),
                    false,
                )
            }
        },
    };

    let fp = compute_fingerprint(
        settings.mode,
        status,
        alert_severity_for_fp,
        report_stale,
        coverage_incomplete,
        report.program_present,
        &failing_job_details,
        &unreadable_inst_details,
        &missing_jobs,
        disabled_for_fp,
    );

    let next_tracker = BackupTrackerState {
        seen_jobs: next_seen_jobs,
        seen_installations: next_seen_insts,
        job_transient_since_ms: next_job_transient,
        inst_transient_since_ms: next_inst_transient,
        last_verdict_fingerprint: Some(fp.clone()),
    };

    let estimated_last_completed_ms = last_completed_age_ms.map(|age| now_ms.saturating_sub(age));

    EvaluatedDeviceBackup {
        status,
        recovery_status: BackupRecoveryStatus::Untested,
        report_received_ms: Some(received_at_ms),
        report_collected_ms: Some(report.collected_at_ms),
        time_source: Some(report.time_source),
        report_age_ms: Some(report_age_ms),
        report_stale,
        report_state: Some(report.state),
        program_present: report.program_present,
        incomplete: report.incomplete,
        coverage_incomplete,
        installations: evaluated_installations,
        missing_jobs,
        places: places_set.into_iter().collect(),
        job_count,
        failing_job_count,
        overdue_job_count,
        warning_job_count,
        healthy_job_count,
        last_completed_age_ms,
        estimated_last_completed_ms,
        worst_error_category,
        alert_action,
        next_tracker,
        verdict_fingerprint: fp,
    }
}

fn evaluate_job(
    job: &BackupJob,
    device_now_ms: u64,
    since_made_ms: u64,
    overdue_after_ms: u64,
    transient_after_ms: u64,
    tracker_transient_since_ms: Option<u64>,
    now_ms: u64,
) -> (EvaluatedBackupJob, Option<AlertSeverity>) {
    let mut any_future = false;

    let completed_age = job.last_completed_ms.map(|ts| {
        let age = device_time_age(device_now_ms, ts, since_made_ms);
        if age == DeviceTimeAge::Future {
            any_future = true;
        }
        age
    });
    let started_age = job.last_run.started_ms.map(|ts| {
        let age = device_time_age(device_now_ms, ts, since_made_ms);
        if age == DeviceTimeAge::Future {
            any_future = true;
        }
        age
    });
    let ended_age = job.last_run.ended_ms.map(|ts| {
        let age = device_time_age(device_now_ms, ts, since_made_ms);
        if age == DeviceTimeAge::Future {
            any_future = true;
        }
        age
    });
    let error_age = job.last_error.map(|e| {
        let age = device_time_age(device_now_ms, e.at_ms, since_made_ms);
        if age == DeviceTimeAge::Future {
            any_future = true;
        }
        age
    });

    let last_completed_age_ms = match completed_age {
        Some(DeviceTimeAge::Age(ms)) => Some(ms),
        _ => None,
    };
    let last_run_started_age_ms = match started_age {
        Some(DeviceTimeAge::Age(ms)) => Some(ms),
        _ => None,
    };
    let last_run_ended_age_ms = match ended_age {
        Some(DeviceTimeAge::Age(ms)) => Some(ms),
        _ => None,
    };
    let last_error_age_ms = match error_age {
        Some(DeviceTimeAge::Age(ms)) => Some(ms),
        _ => None,
    };

    // BK-21.2: overdue at exact `>= overdue_after_ms`.
    let is_overdue = last_completed_age_ms.is_some_and(|age| age >= overdue_after_ms);

    // BK-21.3: sustained `not_finished` / `busy` at exact `>= transient_after_ms`.
    let is_not_finished =
        job.last_run.outcome == BackupOutcome::Unknown && job.last_run.reason == Some(BackupUnknown::NotFinished);
    let is_busy = job.last_run.outcome == BackupOutcome::Unknown && job.last_run.reason == Some(BackupUnknown::Busy);

    let sustained_not_finished = if is_not_finished {
        let running_age = last_run_started_age_ms
            .or_else(|| tracker_transient_since_ms.map(|since| now_ms.saturating_sub(since)))
            .unwrap_or(since_made_ms);
        running_age >= transient_after_ms
    } else {
        false
    };
    let sustained_busy = if is_busy {
        let busy_age = tracker_transient_since_ms.map_or(0, |since| now_ms.saturating_sub(since));
        busy_age >= transient_after_ms
    } else {
        false
    };

    // BK-21.4: strict 12-row precedence + no severity inversion.
    let (health, effective_reason, base_severity) = match job.last_run.outcome {
        BackupOutcome::Failed => (BackupJobHealth::Failed, job.last_run.reason, Some(AlertSeverity::High)),
        BackupOutcome::Error => (BackupJobHealth::Error, job.last_run.reason, Some(AlertSeverity::High)),
        BackupOutcome::Interrupted => (BackupJobHealth::Interrupted, job.last_run.reason, Some(AlertSeverity::Warning)),
        BackupOutcome::Unknown if any_future => {
            (BackupJobHealth::Unknown, Some(BackupUnknown::TimeInFuture), Some(AlertSeverity::High))
        }
        BackupOutcome::Unknown if !is_not_finished && !is_busy => {
            let reason = job.last_run.reason.unwrap_or(BackupUnknown::NotUnderstood);
            (BackupJobHealth::Unknown, Some(reason), Some(unknown_reason_severity(reason)))
        }
        _ if any_future => (BackupJobHealth::Unknown, Some(BackupUnknown::TimeInFuture), Some(AlertSeverity::High)),
        BackupOutcome::Success | BackupOutcome::Warning if last_completed_age_ms.is_none() => {
            // BK-10 / BK-21.4: Success or Warning without valid last_completed_ms fails closed to `result_missing`.
            (BackupJobHealth::Unknown, Some(BackupUnknown::ResultMissing), Some(AlertSeverity::Warning))
        }
        _ if is_overdue => (BackupJobHealth::Overdue, job.last_run.reason, Some(AlertSeverity::High)),
        BackupOutcome::Unknown if is_not_finished && sustained_not_finished => {
            (BackupJobHealth::StuckRunning, Some(BackupUnknown::NotFinished), Some(AlertSeverity::High))
        }
        BackupOutcome::Unknown if is_busy && sustained_busy => {
            (BackupJobHealth::StuckBusy, Some(BackupUnknown::Busy), Some(AlertSeverity::Warning))
        }
        BackupOutcome::Unknown if is_not_finished => {
            (BackupJobHealth::InProgress, Some(BackupUnknown::NotFinished), None)
        }
        BackupOutcome::Unknown if is_busy => (BackupJobHealth::Busy, Some(BackupUnknown::Busy), None),
        BackupOutcome::Never => (BackupJobHealth::NeverRan, None, Some(AlertSeverity::Warning)),
        BackupOutcome::Warning => (BackupJobHealth::Warning, None, Some(AlertSeverity::Warning)),
        BackupOutcome::Success => (BackupJobHealth::Healthy, None, None),
        BackupOutcome::Unknown => {
            (BackupJobHealth::Unknown, Some(BackupUnknown::NotUnderstood), Some(AlertSeverity::High))
        }
    };

    // BK-21.4: No severity inversion when a job is ALSO overdue or has a future timestamp.
    let mut final_severity = base_severity;
    if is_overdue || any_future {
        final_severity = max_severity(final_severity, Some(AlertSeverity::High));
    }

    let eval_job = EvaluatedBackupJob {
        job_id: job.job_id,
        health,
        outcome: job.last_run.outcome,
        reason: effective_reason,
        last_completed_age_ms,
        estimated_last_completed_ms: last_completed_age_ms.map(|age| now_ms.saturating_sub(age)),
        last_run_started_age_ms,
        estimated_last_run_started_ms: last_run_started_age_ms.map(|age| now_ms.saturating_sub(age)),
        last_run_ended_age_ms,
        estimated_last_run_ended_ms: last_run_ended_age_ms.map(|age| now_ms.saturating_sub(age)),
        duration_ms: job.last_run.duration_ms,
        last_error_category: job.last_error.map(|e| e.category),
        last_error_age_ms,
        estimated_last_error_ms: last_error_age_ms.map(|age| now_ms.saturating_sub(age)),
        is_overdue,
        recovery_status: BackupRecoveryStatus::Untested,
    };

    (eval_job, final_severity)
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct FailingJobSummary {
    place: BackupPlace,
    source_id: String,
    job_id: u64,
    status: BackupJobHealth,
    outcome: BackupOutcome,
    reason: Option<BackupUnknown>,
    error_category: Option<BackupErrorCategory>,
    last_completed_age_ms: Option<u64>,
    is_overdue: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct UnreadableInstSummary {
    place: BackupPlace,
    source_id: String,
    reason: BackupUnknown,
}

#[expect(clippy::too_many_arguments, reason = "builds exact AL-47.6 canonical alert detail object")]
fn build_alert_detail(
    device_status: BackupDeviceHealth,
    report_stale: bool,
    coverage_incomplete: bool,
    program_present: bool,
    overdue_after_hours: u32,
    report_received_ms: Option<u64>,
    report_age_ms: Option<u64>,
    failing_jobs: &[FailingJobSummary],
    unreadable_installations: &[UnreadableInstSummary],
    missing_jobs: &[MissingBackupJobInfo],
) -> BTreeMap<String, Value> {
    let mut detail = BTreeMap::new();
    detail.insert("device_status".to_owned(), Value::Str(device_status.as_str().to_owned()));
    detail.insert("recovery_status".to_owned(), Value::Str(BackupRecoveryStatus::Untested.as_str().to_owned()));
    detail.insert("report_stale".to_owned(), Value::Bool(report_stale));
    detail.insert("coverage_incomplete".to_owned(), Value::Bool(coverage_incomplete));
    detail.insert("program_present".to_owned(), Value::Bool(program_present));
    detail.insert("overdue_after_hours".to_owned(), Value::Int(i64::from(overdue_after_hours)));
    if let Some(ts) = report_received_ms {
        detail.insert("report_received_ms".to_owned(), int_value(ts));
    }
    if let Some(age) = report_age_ms {
        detail.insert("report_age_ms".to_owned(), int_value(age));
    }
    if !failing_jobs.is_empty() {
        let arr: Vec<Value> = failing_jobs
            .iter()
            .take(MAX_BACKUP_JOBS)
            .map(|j| {
                let mut m = BTreeMap::new();
                m.insert("place".to_owned(), Value::Str(place_as_str(j.place).to_owned()));
                m.insert("source_id".to_owned(), Value::Str(j.source_id.clone()));
                m.insert("job_id".to_owned(), int_value(j.job_id));
                m.insert("status".to_owned(), Value::Str(j.status.as_str().to_owned()));
                m.insert("outcome".to_owned(), Value::Str(outcome_as_str(j.outcome).to_owned()));
                m.insert("is_overdue".to_owned(), Value::Bool(j.is_overdue));
                if let Some(reason) = j.reason {
                    m.insert("reason".to_owned(), Value::Str(reason.as_str().to_owned()));
                }
                if let Some(cat) = j.error_category {
                    m.insert("error_category".to_owned(), Value::Str(cat.as_str().to_owned()));
                }
                if let Some(age) = j.last_completed_age_ms {
                    m.insert("last_completed_age_ms".to_owned(), int_value(age));
                }
                Value::Object(m)
            })
            .collect();
        detail.insert("failing_jobs".to_owned(), Value::Array(arr));
    }
    if !unreadable_installations.is_empty() {
        let arr: Vec<Value> = unreadable_installations
            .iter()
            .take(MAX_BACKUP_INSTALLATIONS)
            .map(|u| {
                let mut m = BTreeMap::new();
                m.insert("place".to_owned(), Value::Str(place_as_str(u.place).to_owned()));
                m.insert("source_id".to_owned(), Value::Str(u.source_id.clone()));
                m.insert("reason".to_owned(), Value::Str(u.reason.as_str().to_owned()));
                Value::Object(m)
            })
            .collect();
        detail.insert("unreadable_installations".to_owned(), Value::Array(arr));
    }
    if !missing_jobs.is_empty() {
        let arr: Vec<Value> = missing_jobs
            .iter()
            .take(MAX_BACKUP_JOBS)
            .map(|m_job| {
                let mut m = BTreeMap::new();
                m.insert("place".to_owned(), Value::Str(place_as_str(m_job.place).to_owned()));
                m.insert("source_id".to_owned(), Value::Str(m_job.source_id.clone()));
                m.insert("job_id".to_owned(), int_value(m_job.job_id));
                m.insert("last_seen_ms".to_owned(), int_value(m_job.last_seen_ms));
                m.insert("last_health".to_owned(), Value::Str(m_job.last_health.as_str().to_owned()));
                Value::Object(m)
            })
            .collect();
        detail.insert("missing_jobs".to_owned(), Value::Array(arr));
    }
    detail
}

/// Computes the strictly time-invariant verdict fingerprint (`AL-47.5`) — zero `*_age_ms` fields!
#[expect(clippy::too_many_arguments, reason = "hashes every time-invariant AL-47.5 verdict field")]
fn compute_fingerprint(
    mode: BackupMonitorMode,
    device_status: BackupDeviceHealth,
    severity: Option<AlertSeverity>,
    report_stale: bool,
    coverage_incomplete: bool,
    program_present: bool,
    failing_jobs: &[FailingJobSummary],
    unreadable_installations: &[UnreadableInstSummary],
    missing_jobs: &[MissingBackupJobInfo],
    monitor_disabled: bool,
) -> String {
    let mut buf = Vec::with_capacity(256);
    buf.extend_from_slice(FINGERPRINT_TAG);
    buf.extend_from_slice(mode.as_str().as_bytes());
    buf.push(b'|');
    buf.extend_from_slice(device_status.as_str().as_bytes());
    buf.push(b'|');
    buf.extend_from_slice(severity.map_or("none", AlertSeverity::as_str).as_bytes());
    buf.push(b'|');
    buf.extend_from_slice(&[
        u8::from(report_stale),
        u8::from(coverage_incomplete),
        u8::from(program_present),
        u8::from(monitor_disabled),
    ]);
    buf.extend_from_slice(b"|jobs:");
    for j in failing_jobs.iter().take(MAX_BACKUP_JOBS) {
        buf.extend_from_slice(place_as_str(j.place).as_bytes());
        buf.push(b',');
        buf.extend_from_slice(j.source_id.as_bytes());
        buf.push(b',');
        buf.extend_from_slice(&j.job_id.to_be_bytes());
        buf.push(b',');
        buf.extend_from_slice(j.status.as_str().as_bytes());
        buf.push(b',');
        buf.extend_from_slice(outcome_as_str(j.outcome).as_bytes());
        buf.push(b',');
        buf.extend_from_slice(j.reason.map_or("", BackupUnknown::as_str).as_bytes());
        buf.push(b',');
        buf.extend_from_slice(j.error_category.map_or("", BackupErrorCategory::as_str).as_bytes());
        buf.push(u8::from(j.is_overdue));
        buf.push(b';');
    }
    buf.extend_from_slice(b"|unreadable:");
    for u in unreadable_installations.iter().take(MAX_BACKUP_INSTALLATIONS) {
        buf.extend_from_slice(place_as_str(u.place).as_bytes());
        buf.push(b',');
        buf.extend_from_slice(u.source_id.as_bytes());
        buf.push(b',');
        buf.extend_from_slice(u.reason.as_str().as_bytes());
        buf.push(b';');
    }
    buf.extend_from_slice(b"|missing:");
    for m in missing_jobs.iter().take(MAX_BACKUP_JOBS) {
        buf.extend_from_slice(place_as_str(m.place).as_bytes());
        buf.push(b',');
        buf.extend_from_slice(m.source_id.as_bytes());
        buf.push(b',');
        buf.extend_from_slice(&m.job_id.to_be_bytes());
        buf.push(b',');
        buf.extend_from_slice(m.last_health.as_str().as_bytes());
        buf.push(b';');
    }
    let digest = sha256(&buf);
    hex_encode(&digest[..8])
}

const fn static_alert_title(status: BackupDeviceHealth, program_present: bool) -> &'static str {
    match status {
        BackupDeviceHealth::Failed => "Backup job failed",
        BackupDeviceHealth::Overdue => "Backup is overdue",
        BackupDeviceHealth::Stale => "Backup report is stale",
        BackupDeviceHealth::NoReport => "No backup report received",
        BackupDeviceHealth::NotFound if program_present => "Duplicati data folder not found",
        BackupDeviceHealth::NotFound => "Duplicati backup not found",
        BackupDeviceHealth::Unavailable => "Backup status unavailable",
        BackupDeviceHealth::Degraded => "Backup status is degraded",
        BackupDeviceHealth::InProgress => "Backup in progress",
        BackupDeviceHealth::Healthy => "Backup healthy",
    }
}

const fn unknown_reason_severity(reason: BackupUnknown) -> AlertSeverity {
    match reason {
        BackupUnknown::TimeInFuture
        | BackupUnknown::NotUnderstood
        | BackupUnknown::Damaged
        | BackupUnknown::UntrustedPlace => AlertSeverity::High,
        BackupUnknown::AccessDenied
        | BackupUnknown::Busy
        | BackupUnknown::TooLarge
        | BackupUnknown::UnsupportedVersion
        | BackupUnknown::Unavailable
        | BackupUnknown::ResultMissing
        | BackupUnknown::NotFinished
        | BackupUnknown::Elsewhere
        | BackupUnknown::Shared => AlertSeverity::Warning,
    }
}

const fn job_health_is_high_severity(health: BackupJobHealth) -> bool {
    matches!(
        health,
        BackupJobHealth::Failed
            | BackupJobHealth::Error
            | BackupJobHealth::Overdue
            | BackupJobHealth::StuckRunning
            | BackupJobHealth::Unknown
    )
}

const fn job_health_severity_rank(health: BackupJobHealth) -> u8 {
    match health {
        BackupJobHealth::Failed => 11,
        BackupJobHealth::Error => 10,
        BackupJobHealth::Overdue => 9,
        BackupJobHealth::StuckRunning => 8,
        BackupJobHealth::Unknown => 7,
        BackupJobHealth::Interrupted => 6,
        BackupJobHealth::StuckBusy => 5,
        BackupJobHealth::NeverRan => 4,
        BackupJobHealth::Warning => 3,
        BackupJobHealth::InProgress => 2,
        BackupJobHealth::Busy => 1,
        BackupJobHealth::Healthy => 0,
    }
}

const fn error_category_rank(cat: BackupErrorCategory) -> u8 {
    match cat {
        BackupErrorCategory::Encryption => 0,
        BackupErrorCategory::StorageSpace => 1,
        BackupErrorCategory::Authentication => 2,
        BackupErrorCategory::RemoteMissingOrCorrupt => 3,
        BackupErrorCategory::LocalDatabase => 4,
        BackupErrorCategory::SourceOrPermission => 5,
        BackupErrorCategory::Network => 6,
        BackupErrorCategory::CancelledOrTimeout => 7,
        BackupErrorCategory::LockedOrBusy => 8,
        BackupErrorCategory::Configuration => 9,
        BackupErrorCategory::Other => 10,
    }
}

const fn max_severity(a: Option<AlertSeverity>, b: Option<AlertSeverity>) -> Option<AlertSeverity> {
    match (a, b) {
        (None, other) | (other, None) => other,
        (Some(x), Some(y)) => {
            if x.rank() >= y.rank() {
                Some(x)
            } else {
                Some(y)
            }
        }
    }
}

const fn place_as_str(place: BackupPlace) -> &'static str {
    match place {
        BackupPlace::ProgramData => "program_data",
        BackupPlace::SystemProfile => "system_profile",
        BackupPlace::UserLocal => "user_local",
        BackupPlace::UserRoaming => "user_roaming",
    }
}

fn parse_place(value: &str) -> Option<BackupPlace> {
    match value {
        "program_data" => Some(BackupPlace::ProgramData),
        "system_profile" => Some(BackupPlace::SystemProfile),
        "user_local" => Some(BackupPlace::UserLocal),
        "user_roaming" => Some(BackupPlace::UserRoaming),
        _ => None,
    }
}

const fn outcome_as_str(outcome: BackupOutcome) -> &'static str {
    match outcome {
        BackupOutcome::Success => "success",
        BackupOutcome::Warning => "warning",
        BackupOutcome::Error => "error",
        BackupOutcome::Failed => "failed",
        BackupOutcome::Interrupted => "interrupted",
        BackupOutcome::Never => "never",
        BackupOutcome::Unknown => "unknown",
    }
}

fn int_value(v: u64) -> Value {
    Value::Int(i64::try_from(v).unwrap_or(i64::MAX))
}

fn val_str(v: &Value) -> Option<&str> {
    match v {
        Value::Str(s) => Some(s.as_str()),
        _ => None,
    }
}

fn val_u64(v: &Value) -> Option<u64> {
    match v {
        Value::Int(n) => u64::try_from(*n).ok(),
        _ => None,
    }
}
