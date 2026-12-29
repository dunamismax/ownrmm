//! Operator API types for Duplicati backup monitoring, settings, device detail, and tenant/fleet
//! overview routes (`P4.2`; `docs/spec/backup-monitoring.md`, `BK-18` to `BK-28`;
//! `docs/spec/alerting.md`, `AL-47`; `docs/spec/multi-tenancy.md`, `MT-304` to `MT-309`).
//!
//! Pure wire contracts. Zero Duplicati job names, zero free-form error text, and zero Windows
//! usernames appear in any type here (`D-19`, `Q-218`, `Q-247`, `BK-27`). Every job, device, and
//! summary carries [`BackupRecoveryStatus`] (`"untested"` unless a restore is verified, `BK-28`).

use serde::{Deserialize, Serialize};

use crate::alert::{AlertEffectiveStatus, AlertSeverity, AlertState};
use crate::backup::{BackupErrorCategory, BackupOutcome, BackupPlace, BackupState, BackupUnknown};
use crate::encoding::Id;
use crate::inventory::InventoryTimeSource;

macro_rules! declared {
    ($($kind:ident),+ $(,)?) => {
        /// The declaration of each type here, for `web/src/lib/api/types.ts`.
        #[cfg(any(test, feature = "typescript"))]
        pub(super) fn backup_declarations(config: &ts_rs::Config) -> Vec<String> {
            use ts_rs::TS as _;
            vec![$($kind::decl(config)),+]
        }
    };
}

declared!(
    BackupState,
    BackupPlace,
    BackupUnknown,
    BackupOutcome,
    BackupErrorCategory,
    BackupMonitorMode,
    BackupRecoveryStatus,
    BackupScopeLabel,
    BackupJobHealth,
    BackupDeviceHealth,
    BackupMonitorSettingsResponse,
    UpdateBackupMonitorSettingsRequest,
    EvaluatedBackupJob,
    EvaluatedBackupInstallation,
    MissingBackupJobInfo,
    DeviceBackupAlertSummary,
    DeviceBackupResponse,
    DeviceBackupSummary,
    BackupStatusCounts,
    BackupTenantSummaryRow,
    BackupSiteSummaryRow,
    BackupSummaryResponse,
    BackupDeviceRow,
    BackupDevicesResponse,
);

/// Tenant backup monitoring mode (`BK-19`, `BK-24`, `MT-304`, `Q-269`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupMonitorMode {
    /// Backup alerts are disabled; console still displays evaluated state.
    Off,
    /// Alert automatically on any device where Duplicati is detected (`Found`, `program_present`,
    /// `Unavailable`, or `incomplete`, including subsequent staleness or overdue). Default.
    Detected,
    /// Alert on every active device in the tenant, including `no_report` (after grace) and `not_found`.
    Required,
}

impl BackupMonitorMode {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Detected => "detected",
            Self::Required => "required",
        }
    }

    /// Parses a wire or database backup monitor mode string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "off" => Some(Self::Off),
            "detected" => Some(Self::Detected),
            "required" => Some(Self::Required),
            _ => None,
        }
    }
}

/// Whether restore verification has been performed for a backup job or scope (`BK-18` item 12, `BK-28`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupRecoveryStatus {
    /// No verified restore has been proven; backup results alone do not prove recoverability.
    Untested,
    /// Reserved for a future verified-restore check.
    Verified,
}

impl BackupRecoveryStatus {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Untested => "untested",
            Self::Verified => "verified",
        }
    }
}

/// Machine vs user installation scope label derived from [`BackupPlace`] without usernames (`Q-218`, `BK-22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupScopeLabel {
    /// Machine-wide installation (`program_data` or `system_profile`).
    Machine,
    /// User-profile installation (`user_local` or `user_roaming`; displayed as "a user", `Q-218`).
    User,
}

impl BackupScopeLabel {
    /// Derives the scope label from a [`BackupPlace`].
    #[must_use]
    pub const fn from_place(place: BackupPlace) -> Self {
        match place {
            BackupPlace::ProgramData | BackupPlace::SystemProfile => Self::Machine,
            BackupPlace::UserLocal | BackupPlace::UserRoaming => Self::User,
        }
    }

    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::User => "user",
        }
    }
}

/// Evaluated health state of one Duplicati backup job (`BK-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupJobHealth {
    /// Last run failed (`BK-8` line 3/4, `Q-220`).
    Failed,
    /// Last run ended with errors.
    Error,
    /// Last run was stopped or saved as a partial backup (`BK-9`).
    Interrupted,
    /// Last run could not be trusted or understood (`time_in_future`, `not_understood`, `damaged`, etc.).
    Unknown,
    /// Last completed backup age reached or exceeded `overdue_after_hours` (`BK-18` items 4–5).
    Overdue,
    /// `not_finished` lasted at or past `transient_after_hours` (`BK-18` item 5).
    StuckRunning,
    /// `busy` lasted at or past `transient_after_hours` (`BK-18` item 5).
    StuckBusy,
    /// `not_finished` under `transient_after_hours` and not overdue.
    InProgress,
    /// `busy` under `transient_after_hours` and not overdue.
    Busy,
    /// Configured job has never completed a run (`BK-9`).
    NeverRan,
    /// Last run completed with warnings and is not overdue (`BK-18` item 4).
    Warning,
    /// Last run succeeded, `last_completed_ms` is valid and within `overdue_after_hours` (`BK-21` row 12).
    Healthy,
}

impl BackupJobHealth {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Error => "error",
            Self::Interrupted => "interrupted",
            Self::Unknown => "unknown",
            Self::Overdue => "overdue",
            Self::StuckRunning => "stuck_running",
            Self::StuckBusy => "stuck_busy",
            Self::InProgress => "in_progress",
            Self::Busy => "busy",
            Self::NeverRan => "never_ran",
            Self::Warning => "warning",
            Self::Healthy => "healthy",
        }
    }

    /// Parses a wire job health string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "failed" => Some(Self::Failed),
            "error" => Some(Self::Error),
            "interrupted" => Some(Self::Interrupted),
            "unknown" => Some(Self::Unknown),
            "overdue" => Some(Self::Overdue),
            "stuck_running" => Some(Self::StuckRunning),
            "stuck_busy" => Some(Self::StuckBusy),
            "in_progress" => Some(Self::InProgress),
            "busy" => Some(Self::Busy),
            "never_ran" => Some(Self::NeverRan),
            "warning" => Some(Self::Warning),
            "healthy" => Some(Self::Healthy),
            _ => None,
        }
    }
}

/// Evaluated device-level backup health state (`BK-22`, `MT-306`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BackupDeviceHealth {
    /// At least one job has `failed` or `error`.
    Failed,
    /// At least one job is overdue (`last_completed_age_ms >= overdue_after_ms`).
    Overdue,
    /// Degraded (`warning`, `interrupted`, `unknown`, `stuck_*`, `never_ran`, `incomplete`, `jobs_omitted > 0`, unreadable, or `no_jobs`).
    Degraded,
    /// Stored report's `received_at` exceeded `report_stale_after_hours` (`BK-18` item 2).
    Stale,
    /// Agent reported `state = unavailable` (`BK-16`).
    Unavailable,
    /// Agent reported `state = not_found` (`program_present` distinguishes moved folder, `BK-18` item 6).
    NotFound,
    /// Device has never sent a `backup.report` (`BK-18` item 1).
    NoReport,
    /// Only transient `in_progress` or `busy` (under `transient_after_hours`, not overdue, not incomplete).
    InProgress,
    /// Fresh, complete `Found` report with `>= 1` job and every job `healthy` (`BK-22` row 9).
    Healthy,
}

impl BackupDeviceHealth {
    /// Deterministic sort priority for `/backups/devices` pagination (`0..=8`, `MT-306.3`).
    #[must_use]
    pub const fn sort_priority(self) -> u8 {
        match self {
            Self::Failed => 0,
            Self::Overdue => 1,
            Self::Degraded => 2,
            Self::Stale => 3,
            Self::Unavailable => 4,
            Self::NotFound => 5,
            Self::NoReport => 6,
            Self::InProgress => 7,
            Self::Healthy => 8,
        }
    }

    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Failed => "failed",
            Self::Overdue => "overdue",
            Self::Degraded => "degraded",
            Self::Stale => "stale",
            Self::Unavailable => "unavailable",
            Self::NotFound => "not_found",
            Self::NoReport => "no_report",
            Self::InProgress => "in_progress",
            Self::Healthy => "healthy",
        }
    }

    /// Parses a wire device health string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "failed" => Some(Self::Failed),
            "overdue" => Some(Self::Overdue),
            "degraded" => Some(Self::Degraded),
            "stale" => Some(Self::Stale),
            "unavailable" => Some(Self::Unavailable),
            "not_found" => Some(Self::NotFound),
            "no_report" => Some(Self::NoReport),
            "in_progress" => Some(Self::InProgress),
            "healthy" => Some(Self::Healthy),
            _ => None,
        }
    }
}

/// Tenant backup monitor settings response (`GET`/`PUT /api/v1/tenants/{tenant_id}/backups/settings`, `BK-19`, `MT-307`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupMonitorSettingsResponse {
    /// Active monitoring mode (`off`, `detected`, or `required`).
    pub mode: BackupMonitorMode,
    /// Hours after last completed backup before a job flips to `overdue` (`1..=720`, default `36`).
    pub overdue_after_hours: u32,
    /// Hours after server `received_at` before a report flips to `stale` (`1..=168`, default `3`).
    pub report_stale_after_hours: u32,
    /// Hours before sustained `not_finished` or `busy` alerts (`1..=72`, default `6`).
    pub transient_after_hours: u32,
    /// Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`, default `3`).
    pub no_report_grace_hours: u32,
    /// Server timestamp (ms) of the last backup settings update, or `null` if never changed from defaults.
    pub updated_ms: Option<u64>,
}

/// Request body for `PUT /api/v1/tenants/{tenant_id}/backups/settings` (`BK-19`, `MT-307`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct UpdateBackupMonitorSettingsRequest {
    /// Active monitoring mode (`off`, `detected`, or `required`).
    pub mode: BackupMonitorMode,
    /// Hours after last completed backup before a job flips to `overdue` (`1..=720`).
    pub overdue_after_hours: u32,
    /// Hours after server `received_at` before a report flips to `stale` (`1..=168`).
    pub report_stale_after_hours: u32,
    /// Hours before sustained `not_finished` or `busy` alerts (`1..=72`).
    pub transient_after_hours: u32,
    /// Hours after device enrollment before `required` mode alerts on `no_report` (`1..=168`).
    pub no_report_grace_hours: u32,
}

/// One evaluated Duplicati backup job (`BK-21`, `BK-27`, `BK-28`).
///
/// Identified solely by `(place, source_id, job_id)` — never any user-typed name or free-form error text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct EvaluatedBackupJob {
    /// Duplicati's stable local integer ID (`Backup.ID`).
    pub job_id: u64,
    /// Evaluated job health (`BK-21`).
    pub health: BackupJobHealth,
    /// Raw outcome from Duplicati (`BK-9`).
    pub outcome: BackupOutcome,
    /// Effective unknown reason when applicable (`time_in_future`, `not_understood`, etc., `BK-18` item 11).
    pub reason: Option<BackupUnknown>,
    /// Safe age in milliseconds since `last_completed_ms`, or `null` if none / future (`BK-20`).
    pub last_completed_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp (`now_ms - last_completed_age_ms`), or `null` (`BK-20.4`).
    pub estimated_last_completed_ms: Option<u64>,
    /// Safe age in milliseconds since `last_run.started_ms`, or `null` (`BK-20`).
    pub last_run_started_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp (`now_ms - last_run_started_age_ms`), or `null`.
    pub estimated_last_run_started_ms: Option<u64>,
    /// Safe age in milliseconds since `last_run.ended_ms`, or `null` (`BK-20`).
    pub last_run_ended_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp (`now_ms - last_run_ended_age_ms`), or `null`.
    pub estimated_last_run_ended_ms: Option<u64>,
    /// Run duration reported by Duplicati in milliseconds, or `null`.
    pub duration_ms: Option<u64>,
    /// Fixed error category classified locally on the agent (`BK-13`), or `null`.
    pub last_error_category: Option<BackupErrorCategory>,
    /// Safe age in milliseconds since `last_error.at_ms`, or `null` (`BK-20`).
    pub last_error_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp (`now_ms - last_error_age_ms`), or `null`.
    pub estimated_last_error_ms: Option<u64>,
    /// `true` iff `last_completed_age_ms >= overdue_after_ms` (`BK-21.2`).
    pub is_overdue: bool,
    /// Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
}

/// One evaluated Duplicati installation on a device (`BK-22`, `Q-218`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct EvaluatedBackupInstallation {
    /// Stable 16-hex installation identifier without usernames (`BK-11`).
    pub source_id: String,
    /// Folder category (`program_data`, `system_profile`, `user_local`, `user_roaming`, `BK-2`).
    pub place: BackupPlace,
    /// Machine vs user scope (`"machine"` or `"user"`, displayed as "a user" without usernames, `Q-218`).
    pub scope_label: BackupScopeLabel,
    /// Why this installation could not be read, or `null` (`BK-15`).
    pub unreadable: Option<BackupUnknown>,
    /// Duplicati server SQLite schema version, or `null`.
    pub database_version: Option<u32>,
    /// Number of additional jobs omitted by report size caps (`BK-18` item 7).
    pub jobs_omitted: u32,
    /// Evaluated jobs in ascending `job_id` order.
    pub jobs: Vec<EvaluatedBackupJob>,
}

/// Previously observed job missing from a subsequent incomplete report (`BK-18` item 8, `BK-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct MissingBackupJobInfo {
    /// Folder category where the job was last seen.
    pub place: BackupPlace,
    /// Machine vs user scope label (`Q-218`).
    pub scope_label: BackupScopeLabel,
    /// Installation `source_id`.
    pub source_id: String,
    /// Local Duplicati `job_id`.
    pub job_id: u64,
    /// Server receipt timestamp (ms) when this job was last seen.
    pub last_seen_ms: u64,
    /// Last evaluated health before the report became incomplete.
    pub last_health: BackupJobHealth,
}

/// Compact summary of the active non-resolved `backup_status` alert on a device, if any (`MT-305`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceBackupAlertSummary {
    /// Active incident identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub alert_id: Id,
    /// Persisted incident state (`open` or `acknowledged`).
    pub state: AlertState,
    /// Derived operator-facing status (`open`, `acknowledged`, or `suppressed`).
    pub effective_status: AlertEffectiveStatus,
    /// Current alert severity.
    pub severity: AlertSeverity,
    /// Whether flapping suppression is active.
    pub flapping: bool,
    /// Whether observations are marked stale on the incident.
    pub observation_stale: bool,
    /// Static plain-text alert title.
    pub title: String,
    /// Server timestamp (ms) when the incident opened.
    pub opened_ms: u64,
    /// Server timestamp (ms) when the failing condition was last seen.
    pub last_seen_ms: u64,
}

/// Full per-device backup evaluation (`GET /api/v1/tenants/{tenant_id}/devices/{device_id}/backup`, `MT-305`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceBackupResponse {
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Owning site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Endpoint hostname, or `null`.
    pub hostname: Option<String>,
    /// Server timestamp (ms) at which this evaluation ran.
    pub evaluated_at_ms: u64,
    /// Tenant's active backup monitoring mode.
    pub monitor_mode: BackupMonitorMode,
    /// Tenant's active backup monitor settings.
    pub settings: BackupMonitorSettingsResponse,
    /// Evaluated device backup health (`BK-22`).
    pub status: BackupDeviceHealth,
    /// Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Server receipt timestamp (ms) of the latest stored `backup.report`, or `null` if never reported.
    pub report_received_ms: Option<u64>,
    /// Collection timestamp (ms) reported by the agent, or `null`.
    pub report_collected_ms: Option<u64>,
    /// Clock source of `report_collected_ms`, or `null`.
    pub time_source: Option<InventoryTimeSource>,
    /// Elapsed server time (ms) since `report_received_ms`, or `null`.
    pub report_age_ms: Option<u64>,
    /// `true` iff a stored report exists and `report_age_ms >= report_stale_after_hours * 3_600_000`.
    pub report_stale: bool,
    /// Raw top-level `BackupState` from the latest report, or `null`.
    pub report_state: Option<BackupState>,
    /// Whether Duplicati's program folder was detected (`Q-219`, `BK-18` item 6).
    pub program_present: bool,
    /// Raw `incomplete` flag from the latest report.
    pub incomplete: bool,
    /// `true` iff `incomplete`, any `jobs_omitted > 0`, or any installation is `unreadable` (`BK-22.3`).
    pub coverage_incomplete: bool,
    /// Evaluated installations in ascending `(place, source_id)` order.
    pub installations: Vec<EvaluatedBackupInstallation>,
    /// Previously seen jobs absent from an incomplete report (`BK-18` item 8).
    pub missing_jobs: Vec<MissingBackupJobInfo>,
    /// Active non-resolved `backup_status` incident on this device, if any.
    pub active_alert: Option<DeviceBackupAlertSummary>,
}

/// Additive backup summary embedded on `DeviceInfo` (`MT-305.4`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DeviceBackupSummary {
    /// Evaluated device backup health (`BK-22`).
    pub status: BackupDeviceHealth,
    /// Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Server receipt timestamp (ms) of the latest stored report, or `null`.
    pub report_received_ms: Option<u64>,
    /// Elapsed server time (ms) since `report_received_ms`, or `null`.
    pub report_age_ms: Option<u64>,
    /// `true` iff the latest stored report exceeded `report_stale_after_hours`.
    pub report_stale: bool,
    /// Whether Duplicati's program folder was detected (`Q-219`).
    pub program_present: bool,
    /// `true` iff coverage is incomplete (`BK-22.3`).
    pub coverage_incomplete: bool,
    /// Number of reported installations.
    pub installation_count: u32,
    /// Total number of reported jobs across installations.
    pub job_count: u32,
    /// Number of jobs in `failed` or `error`.
    pub failing_job_count: u32,
    /// Number of jobs with `is_overdue == true`.
    pub overdue_job_count: u32,
    /// Number of jobs in `warning`, `interrupted`, `unknown`, `stuck_*`, or `never_ran`.
    pub warning_job_count: u32,
    /// Number of jobs in `healthy`.
    pub healthy_job_count: u32,
    /// Distinct installation places reported, in ascending order (`Q-218`).
    pub places: Vec<BackupPlace>,
    /// Most recent valid `last_completed_age_ms` across reported jobs, or `null`.
    pub last_completed_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp for `last_completed_age_ms`, or `null`.
    pub estimated_last_completed_ms: Option<u64>,
    /// Active non-resolved `backup_status` incident identifier, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub active_alert_id: Option<Id>,
}

/// Device counts across all 9 [`BackupDeviceHealth`] states plus active backup alerts (`MT-306`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupStatusCounts {
    /// Total evaluated devices in scope.
    pub total_devices: u32,
    /// Devices in `healthy`.
    pub healthy: u32,
    /// Devices in `failed`.
    pub failed: u32,
    /// Devices in `overdue`.
    pub overdue: u32,
    /// Devices in `degraded`.
    pub degraded: u32,
    /// Devices in `in_progress`.
    pub in_progress: u32,
    /// Devices in `not_found` (both with and without `program_present`).
    pub not_found: u32,
    /// Subset of `not_found` devices where `program_present == true` (moved/unconfigured data folder, `Q-219`).
    pub program_present_not_found: u32,
    /// Devices in `unavailable`.
    pub unavailable: u32,
    /// Devices in `stale`.
    pub stale: u32,
    /// Devices in `no_report`.
    pub no_report: u32,
    /// Devices with an active non-resolved `backup_status` alert.
    pub active_alerts: u32,
}

/// Per-tenant backup summary rollup row (`MT-306`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupTenantSummaryRow {
    /// Tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Tenant name.
    pub tenant_name: String,
    /// Tenant's active backup monitoring mode.
    pub monitor_mode: BackupMonitorMode,
    /// Per-state device counts for this tenant.
    pub counts: BackupStatusCounts,
}

/// Per-site backup summary rollup row (`MT-306`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupSiteSummaryRow {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant name.
    pub tenant_name: String,
    /// Site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Site name.
    pub site_name: String,
    /// Per-state device counts for this site.
    pub counts: BackupStatusCounts,
}

/// Tenant or fleet backup summary response (`GET /api/v1/[tenants/{id}/]backups/summary`, `MT-306`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupSummaryResponse {
    /// Server timestamp (ms) at which this summary was evaluated.
    pub evaluated_at_ms: u64,
    /// Explicit recovery verification status (`"untested"` unless restores are verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Aggregate device counts across the requested scope.
    pub totals: BackupStatusCounts,
    /// Per-tenant rollups in ascending `(tenant_name, tenant_id)` order.
    pub tenants: Vec<BackupTenantSummaryRow>,
    /// Per-site rollups (capped at `backup_summary_sites_max = 2000`).
    pub sites: Vec<BackupSiteSummaryRow>,
    /// `true` iff `sites` was capped at `backup_summary_sites_max`; `totals` and `tenants` remain exact.
    pub sites_truncated: bool,
}

/// One device row in `GET /api/v1/[tenants/{id}/]backups/devices` (`MT-306`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupDeviceRow {
    /// Owning tenant identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub tenant_id: Id,
    /// Owning tenant name.
    pub tenant_name: String,
    /// Owning site identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub site_id: Id,
    /// Owning site name.
    pub site_name: String,
    /// Device identifier.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string"))]
    pub device_id: Id,
    /// Endpoint hostname, or `null`.
    pub hostname: Option<String>,
    /// Whether the device currently holds a live channel on the active server epoch.
    pub connected: bool,
    /// Tenant's active backup monitoring mode.
    pub monitor_mode: BackupMonitorMode,
    /// Evaluated device backup health (`BK-22`).
    pub status: BackupDeviceHealth,
    /// Explicit recovery verification status (`"untested"` unless a restore is verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Server receipt timestamp (ms) of the latest report, or `null`.
    pub report_received_ms: Option<u64>,
    /// Elapsed server time (ms) since `report_received_ms`, or `null`.
    pub report_age_ms: Option<u64>,
    /// `true` iff the latest stored report exceeded `report_stale_after_hours`.
    pub report_stale: bool,
    /// Whether Duplicati's program folder was detected (`Q-219`).
    pub program_present: bool,
    /// `true` iff coverage is incomplete (`BK-22.3`).
    pub coverage_incomplete: bool,
    /// Number of reported installations.
    pub installation_count: u32,
    /// Total number of reported jobs.
    pub job_count: u32,
    /// Number of jobs in `failed` or `error`.
    pub failing_job_count: u32,
    /// Number of jobs with `is_overdue == true`.
    pub overdue_job_count: u32,
    /// Number of jobs in `warning`, `interrupted`, `unknown`, `stuck_*`, or `never_ran`.
    pub warning_job_count: u32,
    /// Number of jobs in `healthy`.
    pub healthy_job_count: u32,
    /// Distinct installation places reported, in ascending order (`Q-218`).
    pub places: Vec<BackupPlace>,
    /// Most recent valid `last_completed_age_ms` across reported jobs, or `null`.
    pub last_completed_age_ms: Option<u64>,
    /// Derived server-timeline reference timestamp for `last_completed_age_ms`, or `null`.
    pub estimated_last_completed_ms: Option<u64>,
    /// Worst fixed error category reported among jobs, if any (`BK-13`).
    pub worst_error_category: Option<BackupErrorCategory>,
    /// Active non-resolved `backup_status` incident identifier, if any.
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "string | null"))]
    pub active_alert_id: Option<Id>,
    /// Active non-resolved `backup_status` incident effective status, if any.
    pub active_alert_status: Option<AlertEffectiveStatus>,
}

/// Paginated device backup drilldown response (`GET /api/v1/[tenants/{id}/]backups/devices`, `MT-306`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BackupDevicesResponse {
    /// Server timestamp (ms) at which this page was evaluated.
    pub evaluated_at_ms: u64,
    /// Explicit recovery verification status (`"untested"` unless restores are verified, `BK-28`).
    pub recovery_status: BackupRecoveryStatus,
    /// Evaluated devices on this page, sorted by severity priority then `device_id`.
    pub items: Vec<BackupDeviceRow>,
    /// Opaque keyset cursor (`<priority>.<device_id>`) for the next page, or `null`.
    pub next_cursor: Option<String>,
}
