//! Shared monitor evaluation helper and cross-tenant background alert workers (`P2.6c`;
//! `docs/spec/alerting.md`, `AL-1` to `AL-18`; `docs/spec/multi-tenancy.md`,
//! `MT-41`, `MT-93`, `MT-95`, `MT-130` to `MT-132`).
//!
//! - [`evaluate_monitor_in_tx`] and [`evaluate_and_commit_monitor`] bridge `ownrmm_policy::monitor`
//!   and `ownrmm_db` inside strict `MT-131` lock order (`Tenant (8, S) -> [Device (11, E)] -> MonitorState (13, E) -> Alert (13, E)`).
//! - [`evaluate_defender_policy_report`] wires all six `AL-14` Defender findings monitors
//!   (`defender_signature_age`, `defender_unauthorized_exclusion`, `defender_managed_elsewhere` `DF-41`,
//!   `defender_off` `DF-49`, `defender_tamper_protection` `DF-43`, and `defender_server_undeclared` `DF-60`)
//!   into `policy.report` ingestion using short per-monitor `MT-131.3` transactions and idempotent
//!   `policy_report:<report_id>` replay keys (`AL-4`).
//! - [`evaluate_services_inventory`] wires the `AL-11` `service_state` monitor into `inventory.chunk`
//!   (`services` section) ingestion using short per-service `MT-131.3` transactions and idempotent
//!   `inventory:services:<generation>:<section_sha256>` replay keys (`AL-4.3`, `IN-10`, `Q-109`).
//! - [`evaluate_accounts_inventory`] wires the `AL-13` `unexpected_local_admin` monitor into `inventory.chunk`
//!   (`accounts` section) ingestion using a short `MT-131.3` transaction and idempotent
//!   `inventory:accounts:<generation>:<section_sha256>` replay keys (`AL-4.3`, `IN-10`).
//! - [`evaluate_readiness_inventory`] wires the `AL-16` `secure_boot_2023_missing` monitor into
//!   `inventory.chunk` (`readiness` section) ingestion using a short `MT-131.3` transaction and idempotent
//!   `inventory:readiness:<generation>:<section_sha256>` replay keys (`AL-4.3`, `IN-10`, `IN-11`).
//! - [`HeartbeatMonitorIngester`] buffers accepted heartbeat monitor evaluations (`AL-10` `disk_space` and
//!   `AL-15` `pending_reboot`, with optional `inventory.os.pending_reboot.reasons` display metadata)
//!   in O(1) without touching PostgreSQL on the WebSocket path (`PR-61`, `PR-63`, `MT-124`), draining them
//!   sequentially on one pool connection in `ServerMode::Active` only (`TM-56`, `Q-108`).
//! - [`StaleMonitorSweeper`] runs sequentially in `ServerMode::Active` only (never in `ServerMode::Candidate`,
//!   `TM-56`), draining `app.x_due_stale_monitors(limit)` on one pool connection at a time (`MT-23`, `Q-15`)
//!   so stale partial debounces reset to `healthy` and silent active incidents are marked `observation_stale = true`
//!   without ever falsely resolving (`AL-8`, `Q-50`).
//! - [`SiteOfflineSweeper`] runs sequentially in `ServerMode::Active` only (never in `ServerMode::Candidate`,
//!   `TM-56`), draining `app.x_due_offline_sites(limit)` on one pool connection at a time (`MT-23`, `Q-15`)
//!   under `MT-131.3` lock order (`Tenant (8, S) -> Site (13, E, FOR NO KEY UPDATE) -> MonitorState (13, E) -> Alert (13, E) -> SiteOfflineMember (13, E)`)
//!   to group simultaneous device-offline drops per `(tenant_id, site_id)` with a 60-second coalescing hold
//!   window and strictly observation-only wording (`AL-17`).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
#[cfg(test)]
use std::future::Future;
use std::ops::ControlFlow;
#[cfg(test)]
use std::pin::Pin;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use ownrmm_db::cross_tenant::{self, Claimed};
use ownrmm_db::{
    AlertEventWrite, AlertTransitionWrite, CompiledPolicyRow, ErrorKind, Hold, MonitorStateRecord, MonitorStateWrite,
    SiteOfflineMemberUpsert, StoredInventorySnapshot, TenantScope, TenantTx,
};
use ownrmm_policy::compliance::DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES;
use ownrmm_policy::monitor::{
    AlertMutation, DiskSpaceConfig, DiskSpaceFinding, EvalOutcome, EventLogRuleConfig, LocalAdminAllowlist,
    MAX_MONITOR_WINDOW_MS, MonitorConfigError, MonitorEval, MonitorObservation, MonitorPolicyConfig, MonitorSnapshot,
    PENDING_REBOOT_THRESHOLD_MS_DEFAULT, PlannedAlertEvent, ServiceWatchRule, SiteOfflineConfig,
    SiteOfflineDeviceInput, UNEXPECTED_ADMIN_DETAIL_MAX, evaluate_defender_managed_elsewhere, evaluate_defender_off,
    evaluate_defender_server_undeclared, evaluate_defender_signature_age, evaluate_defender_tamper_protection,
    evaluate_defender_unauthorized_exclusions, evaluate_disk_space, evaluate_event_log_matches, evaluate_monitor,
    evaluate_pending_reboot, evaluate_secure_boot_2023, evaluate_service_state, evaluate_site_offline,
    evaluate_unexpected_local_admins, expire_stale_monitor, parse_windows_domain_rid,
};
use ownrmm_policy::{DefenderBuiltins, DeviceProfile, WindowsRole};
use ownrmm_proto::alert::{AlertActorKind, AlertResolvedReason, MonitorKind, MonitorPhase};
use ownrmm_proto::channel::{Disk, OsInfo};
use ownrmm_proto::encoding::{Id, OsFamily, Sha256Hex};
use ownrmm_proto::event_log::{EventLogReport, EventLogRuleObservation, EventLogWatchSpec, StaticEventLogWatchSpec};
use ownrmm_proto::inventory::{
    AccountSource, CompletedSection, DAILY_SERVICES_FEATURE, INVENTORY_CHUNK_BYTES, INVENTORY_FEATURE,
    InventoryDailyServices, InventorySection, InventorySectionData, InventoryTimeSource, LocalAdmin, ObservationStatus,
    OsInventory, PendingRebootReason, PrincipalType, SecureBootServicingStatus, StoredSectionState, section_hash,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::{
    CompiledDefenderSettings, CompiledFamily, DEFENDER_FAMILY, MergedScalar, PolicyLevel, PolicyValue,
    ProvenanceSource, Toggle,
};
use ownrmm_proto::policy_report::{DefenderReportObservation, DefenderRunningMode, PolicyReport};
use tokio::sync::{Mutex as AsyncMutex, Notify, watch};
use tokio::time::Instant;

use crate::entropy::new_id;
use crate::installs::document_in_force;
use crate::log::{Log, Value as Logged};
use crate::patch_silence::{SITE_OFFLINE_PATCH_SILENCE_CHUNK_SIZE, evaluate_device_patch_silence};
use crate::state::{AppState, Shared};

/// Static watched-service rule entry for `AL-11` (`service_state`, `Q-109`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticServiceWatchRule {
    /// Service name to watch (matched ASCII case-insensitively).
    pub service_name: &'static str,
    /// When `true`, absence from `inventory.services` is failing; when `false`, absence yields `NoOpinion`.
    pub require_present: bool,
}

impl StaticServiceWatchRule {
    /// Converts this static rule into the owned [`ServiceWatchRule`] consumed by `ownrmm_policy::monitor`.
    #[must_use]
    pub fn to_watch_rule(self) -> ServiceWatchRule {
        ServiceWatchRule { service_name: self.service_name.to_owned(), require_present: self.require_present }
    }
}

/// Default built-in Windows services watched by `service_state` (`AL-11`, `Q-109`).
///
/// Every built-in rule uses `require_present: false` so non-Windows endpoints, minimal inventories, and
/// environments lacking a service never false-alert or allocate idle `monitor_states` rows, while any
/// monitored core Windows service present in a non-`Running` state (`Stopped`, `Paused`, `StartPending`,
/// `StopPending`, `Unknown`) trips `AL-11`'s 2-sample debounce.
pub const DEFAULT_SERVICE_WATCH_RULES: &[StaticServiceWatchRule] = &[
    StaticServiceWatchRule { service_name: "EventLog", require_present: false },
    StaticServiceWatchRule { service_name: "BFE", require_present: false },
    StaticServiceWatchRule { service_name: "CryptSvc", require_present: false },
    StaticServiceWatchRule { service_name: "Schedule", require_present: false },
];

/// Maximum UTF-8 byte length of a watched service name (matching `IN-1` `ServiceInfo.name`).
const SERVICE_NAME_MAX_BYTES: usize = 256;

/// Maximum UTF-8 byte length of an allowlisted local administrator SID (matching `IN-1` `LocalAdmin.sid`).
const LOCAL_ADMIN_SID_MAX_BYTES: usize = 128;

/// Maximum UTF-8 byte length of an allowlisted local administrator name (matching `IN-1` `LocalAdmin.name`).
const LOCAL_ADMIN_NAME_MAX_BYTES: usize = 256;

/// Static allowlisted `(source, name)` entry for `AL-13` (`unexpected_local_admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticAllowedLocalAdminName {
    /// Authority that owns the principal (`local_sam`, `active_directory`, `entra_id`, `unknown`).
    pub source: AccountSource,
    /// Principal name matched ASCII case-insensitively (`1..=256` bytes, no NUL).
    pub name: &'static str,
}

/// Static allowlist configuration for `AL-13` (`unexpected_local_admin`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticLocalAdminAllowlist {
    /// Allow canonical `S-1-5-21-<u32>-<u32>-<u32>-500` (built-in Administrator). Default `true`.
    pub allow_builtin_administrator: bool,
    /// Allow canonical `S-1-5-21-<u32>-<u32>-<u32>-512` (Domain Admins). Default `true`.
    pub allow_domain_admins: bool,
    /// Explicit allowlisted SIDs (matched ASCII case-insensitively, `1..=128` bytes, no NUL).
    pub allowed_sids: &'static [&'static str],
    /// Explicit allowlisted `(source, name)` pairs (matched on exact `source` and ASCII-lowercase `name`).
    pub allowed_names: &'static [StaticAllowedLocalAdminName],
}

impl StaticLocalAdminAllowlist {
    /// Converts this static allowlist into the owned [`LocalAdminAllowlist`] consumed by `ownrmm_policy::monitor`.
    #[must_use]
    pub fn to_allowlist(self) -> LocalAdminAllowlist {
        LocalAdminAllowlist {
            allow_builtin_administrator: self.allow_builtin_administrator,
            allow_domain_admins: self.allow_domain_admins,
            allowed_sids: self.allowed_sids.iter().map(|sid| (*sid).to_owned()).collect(),
            allowed_names: self.allowed_names.iter().map(|entry| (entry.source, entry.name.to_owned())).collect(),
        }
    }
}

/// Default built-in `AL-13` allowlist: allows canonical built-in Administrator (`-500`) and Domain Admins (`-512`)
/// only, with zero implicit extra SIDs or account names (`D-20`, `AL-13`).
pub const DEFAULT_LOCAL_ADMIN_ALLOWLIST: StaticLocalAdminAllowlist = StaticLocalAdminAllowlist {
    allow_builtin_administrator: true,
    allow_domain_admins: true,
    allowed_sids: &[],
    allowed_names: &[],
};

/// Clock-skew lease backoff (5 seconds) when PostgreSQL `now()` considers a monitor due while the server
/// wall clock is slightly behind (`MT-131.3`, `MT-132.3`).
const CLOCK_SKEW_LEASE_BACKOFF_MS: u64 = 5_000;

/// Minimum spacing between rate-limited heartbeat monitor warning log lines.
const HEARTBEAT_MONITOR_LOG_MIN_INTERVAL_MS: u64 = 10_000;

/// Default bounded in-memory heartbeat monitor queue capacity (4 minutes at 2,500 devices; `Q-108`).
pub const DEFAULT_HEARTBEAT_MONITOR_QUEUE_MAX: usize = 10_000;

/// Default maximum queued heartbeat monitor items drained per pass before yielding (`Q-108`).
pub const DEFAULT_HEARTBEAT_MONITOR_BATCH_MAX: usize = 256;

/// Default sustained `pending_reboot` threshold (`AL-15`: 72 hours = `259_200_000 ms`).
pub const DEFAULT_PENDING_REBOOT_THRESHOLD_MS: u64 = PENDING_REBOOT_THRESHOLD_MS_DEFAULT;

/// Default periodic sweep cadence for `app.x_due_stale_monitors` (`MT-132.3`, `Q-106`: 30 seconds).
pub const DEFAULT_STALE_MONITOR_SWEEP_INTERVAL: Duration = Duration::from_secs(30);

/// Default batch size claimed per `app.x_due_stale_monitors` call (`MT-132.3`, `Q-106`: 100, clamped `1..=500`).
pub const DEFAULT_STALE_MONITOR_BATCH_LIMIT: u32 = 100;

/// Default maximum `app.x_due_stale_monitors` batches drained per pass before yielding (`Q-106`: 25).
pub const DEFAULT_STALE_MONITOR_MAX_BATCHES_PER_PASS: usize = 25;

/// Default periodic sweep cadence for `app.x_due_offline_sites` (`AL-17`, `MT-132.2`, `Q-107`: 15 seconds).
pub const DEFAULT_SITE_OFFLINE_SWEEP_INTERVAL: Duration = Duration::from_secs(15);

/// Default batch size claimed per `app.x_due_offline_sites` call (`MT-132.2`, `Q-107`: 100, clamped `1..=500`).
pub const DEFAULT_SITE_OFFLINE_BATCH_LIMIT: u32 = 100;

/// Default maximum `app.x_due_offline_sites` batches drained per pass before yielding (`Q-107`: 25).
pub const DEFAULT_SITE_OFFLINE_MAX_BATCHES_PER_PASS: usize = 25;

/// Test-only async hook invoked inside [`evaluate_and_commit_monitor`] right before `tx.commit().await`
/// so real-socket tests can deterministically hold `Place::Alert` while racing `POST .../acknowledge` (`AL-9`).
#[cfg(test)]
pub(crate) type MonitorCommitHook = Arc<dyn Fn(&str) -> Pin<Box<dyn Future<Output = ()> + Send>> + Send + Sync>;

/// Actor recorded on `app.alert_events` rows generated by monitor evaluations (`MT-130.3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorEventActor {
    /// Server background sweep or system-level monitor (`actor_id = NULL`).
    System,
    /// Endpoint device observation (`actor_id = Some(device_id)`).
    Device(Id),
    /// Triggered rule (`P2.7`, `actor_id = Some(rule_id)`).
    Rule(Id),
}

impl MonitorEventActor {
    fn as_parts(&self) -> (AlertActorKind, Option<Id>) {
        match self {
            Self::System => (AlertActorKind::System, None),
            Self::Device(id) => (AlertActorKind::Device, Some(id.clone())),
            Self::Rule(id) => (AlertActorKind::Rule, Some(id.clone())),
        }
    }
}

/// Complete input to [`evaluate_monitor_in_tx`] and [`evaluate_and_commit_monitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorEvalRequest {
    /// Optional owning device identifier (`None` for site-level monitors).
    pub device_id: Option<Id>,
    /// Optional owning site identifier.
    pub site_id: Option<Id>,
    /// Monitor kind (`disk_space`, `defender_signature_age`, etc.).
    pub kind: String,
    /// Tenant-unique deduplication key (`1..=256` ASCII bytes, `AL-3`).
    pub dedup_key: String,
    /// State-machine thresholds for this monitor (`AL-6`).
    pub config: MonitorPolicyConfig,
    /// Timestamped verdict from the pure monitor evaluator.
    pub observation: MonitorObservation,
    /// Event actor stored on any emitted `app.alert_events` rows.
    pub actor: MonitorEventActor,
    /// Optional replacement `monitor_states.last_detail` object persisted when `Applied` (e.g. `AL-14.1`'s
    /// `active_or_passive_since_ms` metadata). When `None`, failing/sub-threshold observations persist their
    /// verdict's `detail` and healthy observations preserve the previously stored `last_detail`.
    pub last_detail_override: Option<BTreeMap<String, Value>>,
}

/// Result of [`evaluate_monitor_in_tx`] or [`evaluate_and_commit_monitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorCommitResult {
    /// Target tenant is archived or no longer exists; no rows were written.
    SkippedInactive,
    /// Observation was evaluated against the locked monitor state.
    Evaluated {
        /// Whether the observation was applied or ignored (`AL-6.1`).
        outcome: EvalOutcome,
        /// Active or affected incident identifier, if any.
        alert_id: Option<Id>,
        /// Deterministic event identifiers planned in this step. Note: if a concurrent operator
        /// acknowledgement committed immediately before `Resolve` acquired `Place::Alert`, PostgreSQL
        /// re-numbered the persisted recovery event strictly above the live sequence (`AL-9`).
        event_ids: Vec<Id>,
        /// Resulting monitor snapshot after evaluation.
        next: Box<MonitorSnapshot>,
    },
}

/// Error returned by [`evaluate_monitor_in_tx`] or [`evaluate_and_commit_monitor`].
#[derive(Debug)]
pub enum MonitorWorkerError {
    /// Monitor configuration failed `AL-6` validation.
    Config(MonitorConfigError),
    /// A service watch needs a fresh attempt after waiting for its incident.
    Retry,
    /// Operating-system random source failed while generating a row identifier.
    Entropy,
    /// Canonical JSON encoding failed UTF-8 validation.
    Encoding,
    /// Database error from `ownrmm-db`.
    Database(ownrmm_db::Error),
}

impl fmt::Display for MonitorWorkerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(err) => write!(f, "invalid monitor config: {err}"),
            Self::Retry => f.write_str("service watch needs another attempt"),
            Self::Entropy => f.write_str("random identifier generation failed"),
            Self::Encoding => f.write_str("canonical monitor detail encoding failed"),
            Self::Database(err) => write!(f, "monitor database error: {err}"),
        }
    }
}

impl std::error::Error for MonitorWorkerError {}

impl From<MonitorConfigError> for MonitorWorkerError {
    fn from(value: MonitorConfigError) -> Self {
        Self::Config(value)
    }
}

impl From<ownrmm_db::Error> for MonitorWorkerError {
    fn from(value: ownrmm_db::Error) -> Self {
        Self::Database(value)
    }
}

/// Encodes a canonical JSON object map (`BTreeMap<String, Value>`) to UTF-8 bytes via `ownrmm_proto::json`.
///
/// # Errors
///
/// [`MonitorWorkerError::Encoding`] if the encoded bytes are not valid UTF-8.
pub(crate) fn canonical_object_json(map: &BTreeMap<String, Value>) -> Result<String, MonitorWorkerError> {
    String::from_utf8(json::to_canonical(&Value::Object(map.clone()))).map_err(|_| MonitorWorkerError::Encoding)
}

/// Converts a database [`MonitorStateRecord`] into the pure [`MonitorSnapshot`] consumed by `ownrmm-policy`.
///
/// Under `AL-21.4`, when an active, non-flapping incident carries an active `maintenance_silenced_until`
/// hold for an undrained opening event, projects `max(alert_opened_or_reopened_notify_after_ms,
/// alert_maintenance_silenced_until_ms)` into `opened_or_reopened_notify_after_ms` so unedited
/// `ownrmm-policy` computes `coalesced_away` accurately while `MonitorStateRecord` keeps the raw 60 s
/// `alert_opened_or_reopened_notify_after_ms` intact for `UpdateActive`.
#[must_use]
pub(crate) fn snapshot_from_record(record: &MonitorStateRecord) -> MonitorSnapshot {
    let effective_opened_notify_after_ms = if !record.flapping
        && record.alert_opened_or_reopened_notify_eligible
        && record.alert_delivery_watermark_seq < record.alert_opened_or_reopened_seq
        && let Some(sil_ms) = record.alert_maintenance_silenced_until_ms
    {
        Some(record.alert_opened_or_reopened_notify_after_ms.map_or(sil_ms, |a| a.max(sil_ms)))
    } else {
        record.alert_opened_or_reopened_notify_after_ms
    };
    MonitorSnapshot {
        phase: record.phase,
        incident_epoch: record.incident_epoch,
        alert_id: record.alert_id.clone(),
        alert_state: record.alert_state,
        last_event_seq: record.alert_last_event_seq,
        delivery_watermark_seq: record.alert_delivery_watermark_seq,
        notify_due_at_ms: record.alert_notify_due_at_ms,
        opened_or_reopened_seq: record.alert_opened_or_reopened_seq,
        opened_or_reopened_notify_eligible: record.alert_opened_or_reopened_notify_eligible,
        opened_or_reopened_notify_after_ms: effective_opened_notify_after_ms,
        last_resolved_alert_id: record.last_resolved_alert_id.clone(),
        last_resolved_at_ms: record.last_resolved_at_ms,
        last_resolved_reason: record.last_resolved_reason,
        last_resolved_event_seq: record.last_resolved_event_seq,
        consecutive_fail: record.consecutive_fail,
        first_fail_at_ms: record.first_fail_at_ms,
        consecutive_ok: record.consecutive_ok,
        first_ok_at_ms: record.first_ok_at_ms,
        flapping: record.flapping,
        flapping_since_ms: record.flapping_since_ms,
        flap_stable_since_ms: record.flap_stable_since_ms,
        flap_transitions_ms: record.flap_transitions_ms.clone(),
        observation_stale: record.alert_observation_stale,
        observation_stale_at_ms: record.alert_observation_stale_at_ms,
        last_observed_at_ms: record.last_observed_at_ms,
        last_observation_key: record.last_observation_key.clone(),
        last_sample_failing: record.last_sample_failing,
        last_severity: record.last_severity,
        last_owners_digest: record.last_owners_digest.clone(),
        stale_due_at_ms: record.stale_due_at_ms,
    }
}

/// Converts a pure [`AlertMutation`] into an `ownrmm-db` [`AlertTransitionWrite`].
///
/// # Errors
///
/// [`MonitorWorkerError::Encoding`] if canonical JSON serialization fails.
pub(crate) fn transition_from_mutation(
    mutation: &AlertMutation,
    device_id: Option<&Id>,
    site_id: Option<&Id>,
    kind: &str,
    dedup_key: &str,
) -> Result<Option<AlertTransitionWrite>, MonitorWorkerError> {
    let converted = match mutation {
        AlertMutation::None => return Ok(None),
        AlertMutation::Open { alert_id, severity, title, detail, flapping, flapping_since_ms, notify_due_at_ms } => {
            AlertTransitionWrite::Open {
                alert_id: alert_id.clone(),
                device_id: device_id.cloned(),
                site_id: site_id.cloned(),
                kind: kind.to_owned(),
                dedup_key: dedup_key.to_owned(),
                severity: *severity,
                title: title.clone(),
                detail_json: canonical_object_json(detail)?,
                flapping: *flapping,
                flapping_since_ms: *flapping_since_ms,
                notify_due_at_ms: *notify_due_at_ms,
            }
        }
        AlertMutation::Reopen { alert_id, severity, title, detail, flapping, flapping_since_ms, notify_due_at_ms } => {
            AlertTransitionWrite::Reopen {
                alert_id: alert_id.clone(),
                severity: *severity,
                title: title.clone(),
                detail_json: canonical_object_json(detail)?,
                flapping: *flapping,
                flapping_since_ms: *flapping_since_ms,
                notify_due_at_ms: *notify_due_at_ms,
            }
        }
        AlertMutation::UpdateActive {
            alert_id,
            severity,
            title,
            detail,
            bump_occurrences,
            bump_version,
            flapping,
            flapping_since_ms,
            observation_stale,
            observation_stale_at_ms,
            schedule_notify_at_ms,
        } => AlertTransitionWrite::UpdateActive {
            alert_id: alert_id.clone(),
            severity: *severity,
            title: title.clone(),
            detail_json: detail.as_ref().map(canonical_object_json).transpose()?,
            bump_occurrences: *bump_occurrences,
            bump_version: *bump_version,
            flapping: *flapping,
            flapping_since_ms: *flapping_since_ms,
            observation_stale: *observation_stale,
            observation_stale_at_ms: *observation_stale_at_ms,
            schedule_notify_at_ms: *schedule_notify_at_ms,
        },
        AlertMutation::Resolve {
            alert_id,
            reason,
            schedule_notify_at_ms,
            clear_notify,
            delivery_watermark_seq,
            opened_or_reopened_seq,
        } => AlertTransitionWrite::Resolve {
            alert_id: alert_id.clone(),
            reason: *reason,
            schedule_notify_at_ms: *schedule_notify_at_ms,
            clear_notify: *clear_notify,
            delivery_watermark_seq: *delivery_watermark_seq,
            opened_or_reopened_seq: *opened_or_reopened_seq,
        },
    };
    Ok(Some(converted))
}

/// Converts planned pure events into [`AlertEventWrite`] rows carrying `actor`.
///
/// # Errors
///
/// [`MonitorWorkerError::Encoding`] if canonical JSON serialization fails.
pub(crate) fn event_writes_from_planned(
    events: &[PlannedAlertEvent],
    actor: &MonitorEventActor,
) -> Result<Vec<AlertEventWrite>, MonitorWorkerError> {
    let (actor_kind, actor_id) = actor.as_parts();
    let mut out = Vec::with_capacity(events.len());
    for ev in events {
        out.push(AlertEventWrite {
            id: ev.id.clone(),
            alert_id: ev.alert_id.clone(),
            seq: ev.seq,
            event_kind: ev.event_kind,
            state_after: ev.state_after,
            severity: ev.severity,
            flapping: ev.flapping,
            suppressed: ev.suppressed,
            actor_kind,
            actor_id: actor_id.clone(),
            detail_json: canonical_object_json(&ev.detail)?,
            occurred_ms: ev.occurred_ms,
            notify_eligible: ev.notify_eligible,
            notify_after_ms: ev.notify_after_ms,
        });
    }
    Ok(out)
}

/// Builds a [`MonitorStateWrite`] from a locked [`MonitorStateRecord`] and the next [`MonitorSnapshot`].
pub(crate) fn write_from_snapshot(
    record: &MonitorStateRecord,
    next: &MonitorSnapshot,
    device_id: Option<Id>,
    site_id: Option<Id>,
    last_detail_json: String,
    lease_until_ms: Option<u64>,
    updated_at_ms: u64,
) -> MonitorStateWrite {
    MonitorStateWrite {
        id: record.id.clone(),
        device_id,
        site_id,
        kind: record.kind.clone(),
        dedup_key: record.dedup_key.clone(),
        phase: next.phase,
        incident_epoch: next.incident_epoch,
        alert_id: next.alert_id.clone(),
        last_resolved_alert_id: next.last_resolved_alert_id.clone(),
        last_resolved_at_ms: next.last_resolved_at_ms,
        last_resolved_reason: next.last_resolved_reason,
        consecutive_fail: next.consecutive_fail,
        first_fail_at_ms: next.first_fail_at_ms,
        consecutive_ok: next.consecutive_ok,
        first_ok_at_ms: next.first_ok_at_ms,
        flapping: next.flapping,
        flapping_since_ms: next.flapping_since_ms,
        flap_stable_since_ms: next.flap_stable_since_ms,
        flap_transitions_ms: next.flap_transitions_ms.clone(),
        last_observed_at_ms: next.last_observed_at_ms,
        last_observation_key: next.last_observation_key.clone(),
        last_sample_failing: next.last_sample_failing,
        last_severity: next.last_severity,
        last_detail_json,
        last_owners_digest: next.last_owners_digest.clone(),
        stale_due_at_ms: next.stale_due_at_ms,
        lease_until_ms,
        updated_at_ms,
    }
}

/// Evaluates one monitor observation inside an already-open [`TenantTx`] holding `Place::Tenant (Hold::Shared)`
/// (and optionally `Place::Device`), obeying `MT-131` lock order (`MonitorState (13, E) -> Alert (13, E)`).
///
/// # Errors
///
/// [`MonitorWorkerError`] on invalid monitor config, entropy failure, or database/lock-order error.
pub async fn evaluate_monitor_in_tx(
    tx: &mut TenantTx,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    now_ms: u64,
) -> Result<MonitorCommitResult, MonitorWorkerError> {
    let (result, _wrote) = evaluate_monitor_in_tx_inner(tx, tenant_id, input, now_ms).await?;
    Ok(result)
}

async fn evaluate_monitor_in_tx_inner(
    tx: &mut TenantTx,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    now_ms: u64,
) -> Result<(MonitorCommitResult, bool), MonitorWorkerError> {
    match lock_monitor(tx, tenant_id, input, now_ms).await? {
        MonitorLock::Continue(record) => apply_locked_monitor(tx, tenant_id, input, record, now_ms).await,
        MonitorLock::Break(result) => Ok((result, false)),
    }
}

type MonitorLock = ControlFlow<MonitorCommitResult, MonitorStateRecord>;

async fn lock_monitor(
    tx: &mut TenantTx,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    now_ms: u64,
) -> Result<MonitorLock, MonitorWorkerError> {
    input.config.validate()?;

    let record = match tx.lock_monitor_state_by_key(&input.dedup_key).await? {
        Some(existing) => existing,
        None => {
            // Avoid inserting an empty monitor_states row when the very first observation is NoOpinion,
            // stale/rejected (`AL-6.1`), or an uneventful Healthy/SubThreshold observation with no custom
            // `last_detail_override` (keeping `app.monitor_states` free of idle healthy-only rows).
            let probe = evaluate_monitor(
                tenant_id,
                &input.dedup_key,
                &input.config,
                &MonitorSnapshot::new(),
                &input.observation,
                now_ms,
            )?;
            let needs_row = probe.outcome == EvalOutcome::Applied
                && (probe.next.phase != MonitorPhase::Healthy
                    || probe.alert_mutation != AlertMutation::None
                    || !probe.events.is_empty()
                    || input.last_detail_override.is_some());
            if !needs_row {
                return Ok(MonitorLock::Break(MonitorCommitResult::Evaluated {
                    outcome: probe.outcome,
                    alert_id: None,
                    event_ids: Vec::new(),
                    next: Box::new(probe.next),
                }));
            }
            let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
            tx.ensure_and_lock_monitor_state(
                &seed_id,
                input.device_id.as_ref(),
                input.site_id.as_ref(),
                &input.kind,
                &input.dedup_key,
                now_ms,
            )
            .await?
        }
    };

    Ok(MonitorLock::Continue(record))
}

async fn apply_locked_monitor(
    tx: &mut TenantTx,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    record: MonitorStateRecord,
    now_ms: u64,
) -> Result<(MonitorCommitResult, bool), MonitorWorkerError> {
    let snapshot = snapshot_from_record(&record);
    let output = evaluate_monitor(tenant_id, &input.dedup_key, &input.config, &snapshot, &input.observation, now_ms)?;
    if output.outcome != EvalOutcome::Applied {
        return Ok((
            MonitorCommitResult::Evaluated {
                outcome: output.outcome,
                alert_id: record.alert_id,
                event_ids: Vec::new(),
                next: Box::new(output.next),
            },
            false,
        ));
    }

    let device_id = input.device_id.clone().or_else(|| record.device_id.clone());
    let site_id = input.site_id.clone().or_else(|| record.site_id.clone());
    let event_writes = event_writes_from_planned(&output.events, &input.actor)?;

    let event_ids = if let Some(transition) = transition_from_mutation(
        &output.alert_mutation,
        device_id.as_ref(),
        site_id.as_ref(),
        &record.kind,
        &record.dedup_key,
    )? {
        tx.apply_alert_transition(&transition, &event_writes, now_ms).await?
    } else {
        Vec::new()
    };

    let last_detail_json = if let Some(override_detail) = &input.last_detail_override {
        canonical_object_json(override_detail)?
    } else {
        match &input.observation.verdict {
            MonitorEval::Failing { detail, .. } | MonitorEval::SubThreshold { detail } => {
                canonical_object_json(detail)?
            }
            MonitorEval::Healthy | MonitorEval::NoOpinion => record.last_detail_json.clone(),
        }
    };

    let state_write = write_from_snapshot(&record, &output.next, device_id, site_id, last_detail_json, None, now_ms);
    tx.save_monitor_state(&state_write, true).await?;

    let alert_id = output.next.alert_id.clone().or(record.alert_id);
    Ok((
        MonitorCommitResult::Evaluated {
            outcome: EvalOutcome::Applied,
            alert_id,
            event_ids,
            next: Box::new(output.next),
        },
        true,
    ))
}

/// Evaluates and commits one monitor observation in its own short tenant-scoped transaction
/// (`Tenant (8, S) -> [Device (11, E)] -> MonitorState (13, E) -> Alert (13, E)`, `MT-131.3`).
///
/// Archived or missing tenants and revoked or missing target devices return
/// [`MonitorCommitResult::SkippedInactive`] with zero writes. For device-scoped monitors, `site_id` is
/// refreshed from the locked device row so site moves never leave stale placement references.
///
/// # Errors
///
/// [`MonitorWorkerError`] on invalid monitor config, entropy failure, or database error.
pub async fn evaluate_and_commit_monitor(
    state: &AppState,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    now_ms: u64,
) -> Result<MonitorCommitResult, MonitorWorkerError> {
    let (result, _wrote) = evaluate_and_commit_monitor_detailed(state, tenant_id, input, now_ms).await?;
    Ok(result)
}

/// Same as [`evaluate_and_commit_monitor`], additionally returning `wrote: bool` indicating whether a
/// `monitor_states` write committed in PostgreSQL (used by multi-rule `event_log.report` ingestion to
/// distinguish pure duplicate replays from mid-loop crash catch-up when some rules are unallocated healthy,
/// `PR-179`).
///
/// # Errors
///
/// [`MonitorWorkerError`] on invalid monitor config, entropy failure, or database error.
pub async fn evaluate_and_commit_monitor_detailed(
    state: &AppState,
    tenant_id: &Id,
    input: &MonitorEvalRequest,
    now_ms: u64,
) -> Result<(MonitorCommitResult, bool), MonitorWorkerError> {
    let shared = &state.0;
    input.config.validate()?;
    let target_id = input.device_id.clone().or_else(|| input.site_id.clone()).unwrap_or_else(|| tenant_id.clone());
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: target_id })?;
    let mut tx = scope.begin(&shared.db).await?;

    match tx.lock_tenant(Hold::Shared).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Ok((MonitorCommitResult::SkippedInactive, false));
        }
    }

    // MT-131.3: lock `Place::Device` (11, E) before `Place::MonitorState` (13, E) for device-scoped monitors
    // so revoked devices never open zombie alerts racing against `revoke_device` and `site_id` stays live.
    let mut resolved_input;
    let eval_input = if let Some(device_id) = &input.device_id {
        let locked = match tx.lock_devices_for_run(std::slice::from_ref(device_id)).await {
            Ok(rows) => rows,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
        };
        if !locked.first().is_some_and(|dev| !dev.revoked && !dev.agent_removed) {
            let _ = tx.rollback().await;
            return Ok((MonitorCommitResult::SkippedInactive, false));
        }
        let live_site_id = match tx.device(device_id).await {
            Ok(Some(dev)) => Some(dev.site),
            Ok(None) => {
                let _ = tx.rollback().await;
                return Ok((MonitorCommitResult::SkippedInactive, false));
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
        };
        resolved_input = input.clone();
        resolved_input.site_id = live_site_id;
        &resolved_input
    } else {
        input
    };

    let (result, wrote) = match evaluate_monitor_in_tx_inner(&mut tx, tenant_id, eval_input, now_ms).await {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if !wrote {
        let _ = tx.rollback().await;
        return Ok((result, false));
    }

    commit_monitor(shared, tx, &eval_input.dedup_key, &result).await?;
    Ok((result, true))
}

async fn commit_monitor(
    shared: &Shared,
    tx: TenantTx,
    _key: &str,
    result: &MonitorCommitResult,
) -> Result<(), MonitorWorkerError> {
    #[cfg(test)]
    {
        let hook = shared.monitor_commit_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner).clone();
        if let Some(hook) = hook {
            hook(_key).await;
        }
    }

    tx.commit().await?;
    if matches!(result, MonitorCommitResult::Evaluated { event_ids, .. } if !event_ids.is_empty()) {
        shared.delivery.request_fanout();
    }
    Ok(())
}

// =========================================================================================================
// Defender findings monitor ingestion (`AL-14`, `DF-14`, `DF-34`, `DF-41`, `DF-43`, `DF-49`, `DF-56`, `DF-62`)
// =========================================================================================================

/// Maximum JSON byte length accepted when parsing internal `monitor_states.last_detail` metadata.
const MONITOR_DETAIL_PARSE_LIMIT: usize = 65_536;

/// Connection-scoped fallback OS profile and boot timestamp from `hello`, used only when `inventory.os` has
/// not yet been committed for a device (`AL-14.1`, `AL-14.5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DefenderHelloFallback {
    /// OS/capability profile derived from `hello.os` and `hello.capabilities`.
    pub profile: DeviceProfile,
    /// Endpoint boot time in Unix milliseconds (`None` if `hello.boot_time_ms == 0`).
    pub boot_time_ms: Option<u64>,
}

/// Summary of evaluating all five `AL-14` Defender findings monitors for one `policy.report`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct DefenderPolicyReportEvalSummary {
    /// Per-monitor evaluations applied (`EvalOutcome::Applied`).
    pub applied: u64,
    /// Per-monitor evaluations ignored (`IgnoredStale`, `DuplicateOrOutOfOrder`, `NoOpinion`).
    pub ignored: u64,
    /// `true` if the target tenant was archived or the device was revoked/missing.
    pub skipped_inactive: bool,
    /// `true` if the report sequence is stale relative to the already-committed `device_policy_reports` row.
    pub skipped_stale: bool,
    /// `true` if `report.time_source != InventoryTimeSource::ServerEstimate` (`DF-65.2`, `Q-50`).
    pub ignored_ambiguous_time: bool,
    /// `true` if `report.collected_offline` was set (`AL-14`, `AL-6.1`, `DF-65.2`, `Q-50`, `Q-264`).
    pub ignored_offline_buffered: bool,
}

enum LoadedDefenderEvalContext {
    Ready(Box<DefenderEvalContext>),
    Inactive,
    Stale,
}

impl DefenderPolicyReportEvalSummary {
    fn record(&mut self, res: MonitorCommitResult) -> bool {
        match res {
            MonitorCommitResult::SkippedInactive => {
                self.skipped_inactive = true;
                false
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. } => {
                self.applied = self.applied.saturating_add(1);
                true
            }
            MonitorCommitResult::Evaluated { .. } => {
                self.ignored = self.ignored.saturating_add(1);
                true
            }
        }
    }
}

struct DefenderEvalContext {
    drift_interval_minutes: u16,
    signature_max_age_hours: u64,
    expect_tamper_protection: MergedScalar<PolicyValue<Toggle>>,
    profile: DeviceProfile,
    boot_time_ms: Option<u64>,
}

/// Parses persisted `AL-14.1` signature-age grace metadata from `monitor_states.last_detail`.
///
/// Returns `(active_or_passive_since_ms, defender_was_off)`.
#[must_use]
pub(crate) fn parse_signature_age_tracking(last_detail_json: &str) -> (Option<u64>, bool) {
    let Ok(Value::Object(map)) = json::parse(last_detail_json.as_bytes(), MONITOR_DETAIL_PARSE_LIMIT) else {
        return (None, false);
    };
    let since_ms = match map.get("active_or_passive_since_ms") {
        Some(Value::Int(v)) => u64::try_from(*v).ok(),
        _ => None,
    };
    let was_off = matches!(map.get("defender_was_off"), Some(Value::Bool(true)));
    (since_ms, was_off)
}

/// Resolves `(prev_active_or_passive_since_ms, effective_boot_time_ms)` for `evaluate_defender_signature_age`
/// (`AL-14.1`, `DF-14`):
///
/// - Coming out of `Off` (`prev_was_off == true`) ignores an older `boot_time_ms` so the 4-hour grace period
///   starts at `observed_at_ms` rather than at a much older boot timestamp.
/// - While `is_healthy == true` (no active signature-age incident), a newer boot timestamp (`prev < boot <=
///   observed_at_ms`) grants a fresh 4-hour post-boot grace period (`DF-14`, e.g. a laptop asleep over a weekend).
/// - While an incident is already active (`is_healthy == false`), rebooting never resets `prev_since_ms` so a
///   reboot cannot falsely resolve an open out-of-date-signatures alert.
#[must_use]
pub(crate) fn resolve_signature_age_inputs(
    prev_since_ms: Option<u64>,
    prev_was_off: bool,
    is_healthy: bool,
    boot_time_ms: Option<u64>,
    observed_at_ms: u64,
) -> (Option<u64>, Option<u64>) {
    if prev_was_off {
        return (None, None);
    }
    if let Some(prev) = prev_since_ms {
        if is_healthy
            && let Some(boot) = boot_time_ms
            && boot > prev
            && boot <= observed_at_ms
        {
            return (Some(boot), Some(boot));
        }
        return (Some(prev), boot_time_ms);
    }
    (None, boot_time_ms)
}

fn default_expect_tamper_protection(builtins: &DefenderBuiltins) -> MergedScalar<PolicyValue<Toggle>> {
    MergedScalar {
        value: PolicyValue::Known(builtins.expect_tamper_protection),
        lock: None,
        refused: Vec::new(),
        source: ProvenanceSource {
            level: PolicyLevel::Builtin,
            target: None,
            tag_priority: None,
            policy_id: None,
            policy_version: builtins.version,
        },
    }
}

fn unknown_windows_profile() -> DeviceProfile {
    DeviceProfile {
        os_family: OsFamily::Windows,
        windows_role: None,
        windows_build: None,
        defender_modern_available: true,
        defender_modern_detail: None,
        security_center2_available: true,
        available_wmi_parameters: None,
        local_asr_rule_exclusions_supported: false,
    }
}

pub(crate) fn profile_from_os_inventory(os_inv: &OsInventory) -> (DeviceProfile, Option<u64>) {
    let os_info = OsInfo {
        family: os_inv.os.family,
        name: os_inv.os.name.clone(),
        version: os_inv.os.version.clone(),
        build: os_inv.os.build.clone(),
        edition: os_inv.os.edition.clone(),
        arch: os_inv.os.arch,
    };
    let profile = DeviceProfile::from_hello(&os_info, &os_inv.capabilities);
    let boot_time_ms =
        if os_inv.boot_time_ms.status == ObservationStatus::Ok { os_inv.boot_time_ms.value } else { None };
    (profile, boot_time_ms)
}

fn decode_defender_compiled_settings(
    compiled: &CompiledPolicyRow,
    device_id: &Id,
) -> Option<Box<CompiledDefenderSettings>> {
    let doc = document_in_force(device_id, Some(compiled))?;
    doc.families.into_values().find_map(|family| match family {
        CompiledFamily::Defender { settings, .. } => Some(settings),
        CompiledFamily::WindowsUpdate { .. } => None,
    })
}

fn drift_minutes_from_compiled(compiled: Option<&CompiledPolicyRow>, device_id: &Id, default_minutes: u64) -> u16 {
    let fallback = u16::try_from(default_minutes).unwrap_or(DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES);
    compiled
        .and_then(|row| decode_defender_compiled_settings(row, device_id))
        .and_then(|settings| settings.drift_interval_minutes.value.as_known().copied())
        .and_then(|v| u16::try_from(v).ok())
        .unwrap_or(fallback)
}

async fn load_defender_eval_context(
    shared: &Shared,
    tenant_id: &Id,
    device_id: &Id,
    report: &PolicyReport,
    fallback_hello: Option<&DefenderHelloFallback>,
) -> Result<LoadedDefenderEvalContext, MonitorWorkerError> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin_read(&shared.db).await?;

    // Check `device_policy_reports` first so stale/out-of-order reports never trigger monitor evaluation
    // when invoked before `commit_policy_report`, while exact duplicates still run idempotently (`AL-4.3`).
    match tx.device_policy_report(device_id, &report.family).await {
        Ok(Some(prev)) => {
            let is_duplicate = report.sequence == prev.sequence && report.report_id == prev.report_id;
            if !is_duplicate && report.sequence <= prev.sequence {
                let _ = tx.rollback().await;
                return Ok(LoadedDefenderEvalContext::Stale);
            }
        }
        Ok(None) => {}
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    }

    let delivery = match tx.device_policy_delivery_state(device_id).await {
        Ok(Some(row)) if !row.revoked => row,
        Ok(Some(_) | None) => {
            let _ = tx.rollback().await;
            return Ok(LoadedDefenderEvalContext::Inactive);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    let os_section = match tx.device_inventory_section(device_id, InventorySection::Os).await {
        Ok(Some(opt)) => opt,
        Ok(None) => {
            let _ = tx.rollback().await;
            return Ok(LoadedDefenderEvalContext::Inactive);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let _ = tx.rollback().await;

    let decoded = delivery.compiled.as_ref().and_then(|row| decode_defender_compiled_settings(row, device_id));
    let default_drift =
        u16::try_from(shared.builtins.drift_interval_minutes).unwrap_or(DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES);
    let (drift_interval_minutes, signature_max_age_hours, expect_tamper_protection) = match decoded {
        Some(settings) => (
            settings
                .drift_interval_minutes
                .value
                .as_known()
                .copied()
                .and_then(|v| u16::try_from(v).ok())
                .unwrap_or(default_drift),
            settings
                .signature_max_age_hours
                .value
                .as_known()
                .copied()
                .unwrap_or(shared.builtins.signature_max_age_hours),
            settings.expect_tamper_protection,
        ),
        None => {
            (default_drift, shared.builtins.signature_max_age_hours, default_expect_tamper_protection(&shared.builtins))
        }
    };

    let (profile, boot_time_ms) = match os_section {
        Some(snapshot) => match snapshot.payload {
            InventorySectionData::Os(os_inv) => profile_from_os_inventory(&os_inv),
            _ => match fallback_hello {
                Some(hello) => (hello.profile.clone(), hello.boot_time_ms),
                None => (unknown_windows_profile(), None),
            },
        },
        None => match fallback_hello {
            Some(hello) => (hello.profile.clone(), hello.boot_time_ms),
            None => (unknown_windows_profile(), None),
        },
    };

    Ok(LoadedDefenderEvalContext::Ready(Box::new(DefenderEvalContext {
        drift_interval_minutes,
        signature_max_age_hours,
        expect_tamper_protection,
        profile,
        boot_time_ms,
    })))
}

#[expect(clippy::too_many_arguments, reason = "locks MonitorState before computing AL-14.1 active_or_passive_since_ms")]
async fn evaluate_and_commit_defender_signature_age(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    obs: &DefenderReportObservation,
    ctx: &DefenderEvalContext,
    observed_at_ms: u64,
    observation_key: &str,
    now_ms: u64,
) -> Result<MonitorCommitResult, MonitorWorkerError> {
    let shared = &state.0;
    let config = MonitorPolicyConfig::for_kind_with_defender_drift(
        MonitorKind::DefenderSignatureAge,
        ctx.drift_interval_minutes,
    );
    config.validate()?;
    let dedup_key = format!("defender_signature_age:{device_id}");

    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin(&shared.db).await?;

    match tx.lock_tenant(Hold::Shared).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Ok(MonitorCommitResult::SkippedInactive);
        }
    }

    // MT-131.3: Place::Device (11, E) before Place::MonitorState (13, E).
    let locked = match tx.lock_devices_for_run(std::slice::from_ref(device_id)).await {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    if !locked.first().is_some_and(|dev| !dev.revoked && !dev.agent_removed) {
        let _ = tx.rollback().await;
        return Ok(MonitorCommitResult::SkippedInactive);
    }
    let live_site_id = match tx.device(device_id).await {
        Ok(Some(dev)) => Some(dev.site),
        Ok(None) => {
            let _ = tx.rollback().await;
            return Ok(MonitorCommitResult::SkippedInactive);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    // Place::MonitorState (13, E): read persisted `active_or_passive_since_ms` / `defender_was_off` under lock.
    let existing = match tx.lock_monitor_state_by_key(&dedup_key).await {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let (prev_since_ms, prev_was_off) =
        existing.as_ref().map(|rec| parse_signature_age_tracking(&rec.last_detail_json)).unwrap_or((None, false));
    let is_healthy = existing.as_ref().is_none_or(|rec| rec.phase == MonitorPhase::Healthy);
    let (effective_prev, effective_boot) =
        resolve_signature_age_inputs(prev_since_ms, prev_was_off, is_healthy, ctx.boot_time_ms, observed_at_ms);

    let (computed_key, next_since_ms, mut verdict) = evaluate_defender_signature_age(
        device_id,
        obs,
        ctx.signature_max_age_hours,
        effective_prev,
        effective_boot,
        observed_at_ms,
    );
    debug_assert_eq!(computed_key, dedup_key);

    // DF-14: On Windows Server, note that Windows Update must be allowed to install security intelligence updates.
    if ctx.profile.windows_role == Some(WindowsRole::Server)
        && let MonitorEval::Failing { detail, .. } = &mut verdict
    {
        detail.insert(
            "windows_server_note".to_owned(),
            Value::Str(
                "Windows Update must be allowed to install security intelligence updates on Windows Server".to_owned(),
            ),
        );
    }

    let last_detail_override = if matches!(obs.running_mode, DefenderRunningMode::Off) {
        Some(BTreeMap::from([("defender_was_off".to_owned(), Value::Bool(true))]))
    } else if matches!(verdict, MonitorEval::Failing { .. }) {
        // Failing detail already contains `active_or_passive_since_ms` alongside signature age fields.
        None
    } else {
        next_since_ms.map(|since| {
            BTreeMap::from([(
                "active_or_passive_since_ms".to_owned(),
                Value::Int(i64::try_from(since).unwrap_or(i64::MAX)),
            )])
        })
    };

    let observation = MonitorObservation {
        observed_at_ms,
        observation_key: Some(observation_key.to_owned()),
        verdict: verdict.clone(),
    };

    let record = match existing {
        Some(row) => row,
        None => {
            let probe =
                evaluate_monitor(tenant_id, &dedup_key, &config, &MonitorSnapshot::new(), &observation, now_ms)?;
            let needs_row = probe.outcome == EvalOutcome::Applied
                && (probe.next.phase != MonitorPhase::Healthy
                    || probe.alert_mutation != AlertMutation::None
                    || !probe.events.is_empty()
                    || last_detail_override.is_some());
            if !needs_row {
                let _ = tx.rollback().await;
                return Ok(MonitorCommitResult::Evaluated {
                    outcome: probe.outcome,
                    alert_id: None,
                    event_ids: Vec::new(),
                    next: Box::new(probe.next),
                });
            }
            let seed_id = new_id().map_err(|_| MonitorWorkerError::Entropy)?;
            match tx
                .ensure_and_lock_monitor_state(
                    &seed_id,
                    Some(device_id),
                    live_site_id.as_ref(),
                    MonitorKind::DefenderSignatureAge.as_str(),
                    &dedup_key,
                    now_ms,
                )
                .await
            {
                Ok(row) => row,
                Err(err) => {
                    let _ = tx.rollback().await;
                    return Err(err.into());
                }
            }
        }
    };

    let snapshot = snapshot_from_record(&record);
    let output = evaluate_monitor(tenant_id, &dedup_key, &config, &snapshot, &observation, now_ms)?;
    if output.outcome != EvalOutcome::Applied {
        let _ = tx.rollback().await;
        return Ok(MonitorCommitResult::Evaluated {
            outcome: output.outcome,
            alert_id: record.alert_id,
            event_ids: Vec::new(),
            next: Box::new(output.next),
        });
    }

    let actor = MonitorEventActor::Device(device_id.clone());
    let event_writes = event_writes_from_planned(&output.events, &actor)?;

    let event_ids = if let Some(transition) = transition_from_mutation(
        &output.alert_mutation,
        Some(device_id),
        live_site_id.as_ref(),
        &record.kind,
        &record.dedup_key,
    )? {
        match tx.apply_alert_transition(&transition, &event_writes, now_ms).await {
            Ok(ids) => ids,
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
        }
    } else {
        Vec::new()
    };

    let last_detail_json = if let Some(override_detail) = &last_detail_override {
        canonical_object_json(override_detail)?
    } else {
        match &verdict {
            MonitorEval::Failing { detail, .. } | MonitorEval::SubThreshold { detail } => {
                canonical_object_json(detail)?
            }
            MonitorEval::Healthy | MonitorEval::NoOpinion => record.last_detail_json.clone(),
        }
    };

    let state_write = write_from_snapshot(
        &record,
        &output.next,
        Some(device_id.clone()),
        live_site_id,
        last_detail_json,
        None,
        now_ms,
    );
    if let Err(err) = tx.save_monitor_state(&state_write, true).await {
        let _ = tx.rollback().await;
        return Err(err.into());
    }

    #[cfg(test)]
    {
        let hook = shared.monitor_commit_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hook) = hook {
            hook(&dedup_key).await;
        }
    }

    tx.commit().await?;
    let alert_id = output.next.alert_id.clone().or(record.alert_id);
    Ok(MonitorCommitResult::Evaluated {
        outcome: EvalOutcome::Applied,
        alert_id,
        event_ids,
        next: Box::new(output.next),
    })
}

/// Evaluates all six `AL-14` Defender findings monitors (`defender_signature_age`,
/// `defender_unauthorized_exclusion`, `defender_managed_elsewhere` `DF-41`, `defender_off` `DF-49`,
/// `defender_tamper_protection` `DF-43`, and `defender_server_undeclared` `DF-60`) for a committed or
/// replayed Defender `policy.report`.
///
/// Each monitor runs in its own short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) ->
/// MonitorState (13, E) -> Alert (13, E)`) using the idempotent replay key `policy_report:<report_id>`
/// (`AL-4.3`), so duplicate `policy.report` deliveries never duplicate alert events or mutate state while
/// mid-report crashes still catch up cleanly on replay.
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_defender_policy_report(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    report: &PolicyReport,
    fallback_hello: Option<&DefenderHelloFallback>,
    now_ms: u64,
) -> Result<DefenderPolicyReportEvalSummary, MonitorWorkerError> {
    let mut summary = DefenderPolicyReportEvalSummary::default();
    if report.family != DEFENDER_FAMILY {
        return Ok(summary);
    }
    let Some(defender_obs) = &report.defender else {
        return Ok(summary);
    };

    // DF-65.2 / Q-50: untrusted/unsynchronized `device_wall_clock` timestamps are ambiguous and treated as
    // stale — never falsely opening alerts, advancing debounce, or resolving active incidents.
    if report.time_source != InventoryTimeSource::ServerEstimate {
        summary.ignored_ambiguous_time = true;
        return Ok(summary);
    }

    // AL-14 / AL-6.1 / DF-65.2 / Q-50 / Q-264: offline-collected reports are stale (`offline_buffered`) and
    // ignored identically to ambiguous timestamps — never opening alerts, advancing debounce, clearing
    // `observation_stale`, updating `last_observed_at`, or resolving active incidents.
    if report.collected_offline {
        summary.ignored_offline_buffered = true;
        return Ok(summary);
    }

    let ctx = match load_defender_eval_context(&state.0, tenant_id, device_id, report, fallback_hello).await? {
        LoadedDefenderEvalContext::Ready(ctx) => ctx,
        LoadedDefenderEvalContext::Inactive => {
            summary.skipped_inactive = true;
            return Ok(summary);
        }
        LoadedDefenderEvalContext::Stale => {
            summary.skipped_stale = true;
            return Ok(summary);
        }
    };

    let obs_key = format!("policy_report:{}", report.report_id);
    let obs_ms = report.collected_at_ms;
    let drift = ctx.drift_interval_minutes;

    // 1. AL-14.1 / DF-14: Signature age (persisting `active_or_passive_since_ms` / `defender_was_off` under lock).
    let sig_res = evaluate_and_commit_defender_signature_age(
        state,
        tenant_id,
        device_id,
        defender_obs,
        &ctx,
        obs_ms,
        &obs_key,
        now_ms,
    )
    .await?;
    if !summary.record(sig_res) {
        return Ok(summary);
    }

    // 2. AL-14.2 / TM-21 / DF-34 / DF-59 / DF-62: Unauthorized exclusions (one independent monitor per ExclusionKind).
    let excl_config =
        MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderUnauthorizedExclusion, drift);
    for (_excl_kind, dedup_key, verdict) in evaluate_defender_unauthorized_exclusions(device_id, report) {
        if matches!(verdict, MonitorEval::NoOpinion) {
            summary.ignored = summary.ignored.saturating_add(1);
            continue;
        }
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::DefenderUnauthorizedExclusion.as_str().to_owned(),
            dedup_key,
            config: excl_config,
            observation: MonitorObservation { observed_at_ms: obs_ms, observation_key: Some(obs_key.clone()), verdict },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };
        let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
        if !summary.record(res) {
            return Ok(summary);
        }
    }

    // 3. AL-14.3 / DF-41 / DF-39: Managed elsewhere / external authority change.
    let (me_key, me_verdict) = evaluate_defender_managed_elsewhere(device_id, report);
    if matches!(me_verdict, MonitorEval::NoOpinion) {
        summary.ignored = summary.ignored.saturating_add(1);
    } else {
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::DefenderManagedElsewhere.as_str().to_owned(),
            dedup_key: me_key,
            config: MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderManagedElsewhere, drift),
            observation: MonitorObservation {
                observed_at_ms: obs_ms,
                observation_key: Some(obs_key.clone()),
                verdict: me_verdict,
            },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };
        let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
        if !summary.record(res) {
            return Ok(summary);
        }
    }

    // 4. AL-14.4 / DF-49 / DF-46: Defender off with no other antivirus (2 consecutive cycles).
    let (off_key, off_verdict) = evaluate_defender_off(device_id, report);
    if matches!(off_verdict, MonitorEval::NoOpinion) {
        summary.ignored = summary.ignored.saturating_add(1);
    } else {
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::DefenderOff.as_str().to_owned(),
            dedup_key: off_key,
            config: MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderOff, drift),
            observation: MonitorObservation {
                observed_at_ms: obs_ms,
                observation_key: Some(obs_key.clone()),
                verdict: off_verdict,
            },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };
        let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
        if !summary.record(res) {
            return Ok(summary);
        }
    }

    // 5. AL-14.5 / DF-43: Tamper Protection off (respecting builtin vs tenant override and OS version).
    let (tp_key, tp_verdict) =
        evaluate_defender_tamper_protection(device_id, defender_obs, &ctx.expect_tamper_protection, &ctx.profile);
    if matches!(tp_verdict, MonitorEval::NoOpinion) {
        summary.ignored = summary.ignored.saturating_add(1);
    } else {
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::DefenderTamperProtection.as_str().to_owned(),
            dedup_key: tp_key,
            config: MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderTamperProtection, drift),
            observation: MonitorObservation {
                observed_at_ms: obs_ms,
                observation_key: Some(obs_key.clone()),
                verdict: tp_verdict,
            },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };
        let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
        if !summary.record(res) {
            return Ok(summary);
        }
    }

    // 6. AL-14.6 / DF-60 / DF-48 / Q-267: Primary antivirus undeclared; Defender is not enforced.
    let (undeclared_key, undeclared_verdict) = evaluate_defender_server_undeclared(device_id, report, &ctx.profile);
    if matches!(undeclared_verdict, MonitorEval::NoOpinion) {
        summary.ignored = summary.ignored.saturating_add(1);
    } else {
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::DefenderServerUndeclared.as_str().to_owned(),
            dedup_key: undeclared_key,
            config: MonitorPolicyConfig::for_kind_with_defender_drift(MonitorKind::DefenderServerUndeclared, drift),
            observation: MonitorObservation {
                observed_at_ms: obs_ms,
                observation_key: Some(obs_key),
                verdict: undeclared_verdict,
            },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };
        let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
        let _ = summary.record(res);
    }

    Ok(summary)
}

// =========================================================================================================
// Service state monitor ingestion (`AL-11`, `IN-1`, `IN-10`, `MT-131.3`, `Q-109`)
// =========================================================================================================

/// Summary of evaluating `AL-11` `service_state` watch rules for one `inventory.services` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ServicesInventoryEvalSummary {
    /// Per-service evaluations applied (`EvalOutcome::Applied`).
    pub applied: u64,
    /// Per-service evaluations ignored (`IgnoredStale`, `DuplicateOrOutOfOrder`, `NoOpinion`).
    pub ignored: u64,
    /// `true` if the target tenant was archived or the device was revoked/missing.
    pub skipped_inactive: bool,
    /// `true` if the section generation is stale relative to the already-committed `device_inventory_current` row.
    pub skipped_stale: bool,
    /// `true` if `completed.time_source != InventoryTimeSource::ServerEstimate` (`IN-10`, `Q-50`).
    pub ignored_ambiguous_time: bool,
}

impl ServicesInventoryEvalSummary {
    fn record(&mut self, res: MonitorCommitResult) -> bool {
        match res {
            MonitorCommitResult::SkippedInactive => {
                self.skipped_inactive = true;
                false
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. } => {
                self.applied = self.applied.saturating_add(1);
                true
            }
            MonitorCommitResult::Evaluated { .. } => {
                self.ignored = self.ignored.saturating_add(1);
                true
            }
        }
    }
}

enum LoadedInventoryEvalPrecheck {
    Ready,
    Inactive,
    Stale,
}

/// Validates and deterministically deduplicates `AL-11` watched-service rules (`AL-2`, `AL-11`).
///
/// Drops empty, overlong (`> 256` bytes), or NUL-bearing names, and folds ASCII case-insensitive duplicates
/// fail-closed (`require_present |= rule.require_present`) in ascending lowercase key order.
#[must_use]
pub(crate) fn sanitize_service_watch_rules(rules: &[ServiceWatchRule]) -> Vec<ServiceWatchRule> {
    let mut deduped: BTreeMap<String, ServiceWatchRule> = BTreeMap::new();
    for rule in rules {
        if rule.service_name.is_empty()
            || rule.service_name.len() > SERVICE_NAME_MAX_BYTES
            || rule.service_name.contains('\0')
        {
            continue;
        }
        let key = rule.service_name.to_ascii_lowercase();
        deduped
            .entry(key)
            .and_modify(|existing| {
                existing.require_present |= rule.require_present;
            })
            .or_insert_with(|| rule.clone());
    }
    deduped.into_values().collect()
}

async fn load_inventory_eval_precheck(
    shared: &Shared,
    tenant_id: &Id,
    device_id: &Id,
    section: InventorySection,
    completed: &CompletedSection,
) -> Result<LoadedInventoryEvalPrecheck, MonitorWorkerError> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin_read(&shared.db).await?;

    let check = match tx.inventory_section_state(device_id, section).await {
        Ok(check) => check,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let _ = tx.rollback().await;

    let Some(check) = check else {
        return Ok(LoadedInventoryEvalPrecheck::Inactive);
    };
    if check.tenant_archived || check.device_revoked {
        return Ok(LoadedInventoryEvalPrecheck::Inactive);
    }
    if let Some(stored) = check.stored {
        let is_stale = completed.generation < stored.generation
            || (completed.generation == stored.generation && completed.section_sha256 != stored.section_sha256);
        if is_stale {
            return Ok(LoadedInventoryEvalPrecheck::Stale);
        }
    }

    Ok(LoadedInventoryEvalPrecheck::Ready)
}

/// Evaluates all configured `AL-11` `service_state` watch rules (`Bounds::service_watch_rules`) for one
/// completed `inventory.services` section.
///
/// Each watched service runs in its own short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) ->
/// MonitorState (13, E) -> Alert (13, E)`) keyed by `inventory:services:<generation>:<section_sha256>`
/// (`AL-4.3`), so duplicate `inventory.chunk` replays never duplicate alert events or bump occurrences while
/// mid-commit crashes catch up idempotently on reconnect.
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure, or
/// [`MonitorWorkerError::Retry`] if the reopen decision changes a second time after waiting for the
/// incident lock.
pub async fn evaluate_services_inventory(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    completed: &CompletedSection,
    now_ms: u64,
) -> Result<ServicesInventoryEvalSummary, MonitorWorkerError> {
    let rules: Vec<ServiceWatchRule> =
        state.0.bounds.service_watch_rules.iter().copied().map(StaticServiceWatchRule::to_watch_rule).collect();
    evaluate_services_inventory_with_rules(state, tenant_id, device_id, completed, &rules, now_ms).await
}

/// Evaluates explicit `AL-11` `service_state` watch rules for one completed `inventory.services` section.
/// The caller's receipt time is retained in the interface. Each watch reads the server clock again
/// after waiting for locks (MT-131.3).
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure, or
/// [`MonitorWorkerError::Retry`] if the reopen decision changes a second time after waiting for the
/// incident lock.
pub async fn evaluate_services_inventory_with_rules(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    completed: &CompletedSection,
    rules: &[ServiceWatchRule],
    _received_at_ms: u64,
) -> Result<ServicesInventoryEvalSummary, MonitorWorkerError> {
    let mut summary = ServicesInventoryEvalSummary::default();
    if completed.section != InventorySection::Services {
        return Ok(summary);
    }
    let InventorySectionData::Services(services_inv) = &completed.data else {
        return Ok(summary);
    };

    // IN-10 / Q-50: unsynchronized `device_wall_clock` collection timestamps are ambiguous and treated as
    // stale — never falsely opening alerts, advancing debounce, or resolving active incidents.
    if completed.time_source != InventoryTimeSource::ServerEstimate {
        summary.ignored_ambiguous_time = true;
        return Ok(summary);
    }

    let sanitized_rules = sanitize_service_watch_rules(rules);
    if sanitized_rules.is_empty() {
        return Ok(summary);
    }

    match load_inventory_eval_precheck(&state.0, tenant_id, device_id, InventorySection::Services, completed).await? {
        LoadedInventoryEvalPrecheck::Ready => {}
        LoadedInventoryEvalPrecheck::Inactive => {
            summary.skipped_inactive = true;
            return Ok(summary);
        }
        LoadedInventoryEvalPrecheck::Stale => {
            summary.skipped_stale = true;
            return Ok(summary);
        }
    }

    // AL-11: only `ObservationStatus::Ok` evaluates; `Partial`, `NotApplicable`, `Unavailable`, and
    // `AccessDenied` yield `MonitorEval::NoOpinion` (zero DB writes and zero false alerts/recoveries).
    if services_inv.services.status != ObservationStatus::Ok || services_inv.services.value.is_none() {
        summary.ignored = u64::try_from(sanitized_rules.len()).unwrap_or(u64::MAX);
        return Ok(summary);
    }

    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let reading = ServiceReading {
        state: &state.0,
        scope: &scope,
        device: device_id,
        source: ServiceSource::Ordinary(completed),
    };
    match reading.run(&sanitized_rules, &mut summary).await? {
        ServicesResult::Done => {}
        ServicesResult::Stale(_) => summary.skipped_stale = true,
        ServicesResult::Archived | ServicesResult::Inactive => summary.skipped_inactive = true,
        ServicesResult::Interrupted => return Err(MonitorWorkerError::Retry),
    }
    Ok(summary)
}

pub(crate) enum ServicesResult {
    Done,
    Stale(StoredSectionState),
    Archived,
    Inactive,
    Interrupted,
}

pub(crate) async fn evaluate_daily_services(
    state: &Shared,
    scope: &TenantScope,
    device: &Id,
    session: &Id,
    daily: &InventoryDailyServices,
) -> Result<ServicesResult, MonitorWorkerError> {
    let rules: Vec<_> =
        state.bounds.service_watch_rules.iter().copied().map(StaticServiceWatchRule::to_watch_rule).collect();
    let reading = ServiceReading { state, scope, device, source: ServiceSource::Daily(daily, session) };
    reading.run(&sanitize_service_watch_rules(&rules), &mut ServicesInventoryEvalSummary::default()).await
}

#[derive(Clone, Copy)]
enum ServiceSource<'a> {
    Ordinary(&'a CompletedSection),
    Daily(&'a InventoryDailyServices, &'a Id),
}

struct ServiceReading<'a> {
    state: &'a Shared,
    scope: &'a TenantScope,
    device: &'a Id,
    source: ServiceSource<'a>,
}

enum WatchStep {
    Stop(ServicesResult),
    Ignore,
    Retry,
    Evaluated { key: String, result: MonitorCommitResult, wrote: bool },
}

// AL-11. A newer generation can have committed its monitor before committing inventory.
// Both writers must therefore compare against the key on the locked row.
fn service_follows(record: &MonitorStateRecord, pair: StoredSectionState, cycle: Option<u64>) -> bool {
    if cycle.is_some_and(|at| record.last_observed_at_ms.is_some_and(|last| at <= last)) {
        return false;
    }
    let Some(key) = record.last_observation_key.as_deref() else { return true };
    let (pair_text, previous_cycle) = if let Some(ordinary) = key.strip_prefix("inventory:services:") {
        (ordinary, None)
    } else if let Some(daily) = key.strip_prefix("sd:") {
        let Some((previous, at)) = daily.rsplit_once(':') else { return false };
        let Ok(at) = at.parse::<u64>() else { return false };
        (previous, Some(at))
    } else {
        return false;
    };
    let Some((generation, digest)) = pair_text.split_once(':') else { return false };
    let (Ok(generation), Ok(digest)) = (generation.parse::<u64>(), Sha256Hex::parse(digest)) else { return false };
    pair.generation > generation
        || (pair.generation == generation
            && pair.section_sha256 == digest
            && cycle.is_some_and(|at| previous_cycle.is_none_or(|last| at > last)))
}

// PR-165. JSONB does not retain the original wire formatting. Recreate the canonical
// bytes from the complete typed section and compare the exact split, including piece zero.
fn daily_matches(stored: &StoredInventorySnapshot, daily: &InventoryDailyServices) -> bool {
    let chunk = &daily.chunk;
    if daily.validate().is_err()
        || stored.section != InventorySection::Services
        || stored.generation != chunk.generation
        || stored.section_sha256 != chunk.section_sha256
        || (stored.time_source == InventoryTimeSource::ServerEstimate && daily.cycle_ms <= stored.collected_at_ms)
    {
        return false;
    }
    let Ok(bytes) = stored.payload.canonical_bytes() else { return false };
    usize::try_from(chunk.total_bytes) == Ok(bytes.len())
        && bytes.chunks(INVENTORY_CHUNK_BYTES).len() == usize::from(chunk.chunk_count)
        && bytes.chunks(INVENTORY_CHUNK_BYTES).next() == Some(chunk.data.0.as_slice())
        && section_hash(InventorySection::Services, &bytes) == chunk.section_sha256
}

impl ServiceReading<'_> {
    fn current(&self) -> bool {
        let ServiceSource::Daily(_, session) = self.source else { return true };
        self.state.channels.connection_info(self.device).is_some_and(|info| {
            info.session_id == *session
                && info.tenant_id == *self.scope.tenant()
                && info.hello_received
                && info.negotiated_features.contains(INVENTORY_FEATURE)
                && info.negotiated_features.contains(DAILY_SERVICES_FEATURE)
        })
    }

    async fn run(
        &self,
        rules: &[ServiceWatchRule],
        summary: &mut ServicesInventoryEvalSummary,
    ) -> Result<ServicesResult, MonitorWorkerError> {
        for rule in rules {
            let mut retried = false;
            loop {
                let mut tx = self.scope.begin(&self.state.db).await?;
                let step = self.watch(&mut tx, rule).await;
                if let Ok(WatchStep::Evaluated { key, result, wrote: true }) = step {
                    commit_monitor(self.state, tx, &key, &result).await?;
                    summary.record(result);
                    break;
                }
                let _ = tx.rollback().await;
                match step? {
                    WatchStep::Stop(reason) => return Ok(reason),
                    WatchStep::Retry if !retried => retried = true,
                    WatchStep::Retry => return Err(MonitorWorkerError::Retry),
                    WatchStep::Evaluated { result, .. } => {
                        summary.record(result);
                        break;
                    }
                    WatchStep::Ignore => {
                        summary.ignored = summary.ignored.saturating_add(1);
                        break;
                    }
                }
            }
        }
        Ok(ServicesResult::Done)
    }

    async fn watch(&self, tx: &mut TenantTx, rule: &ServiceWatchRule) -> Result<WatchStep, MonitorWorkerError> {
        if tx.lock_tenant(Hold::Shared).await? != Some(false) {
            return Ok(WatchStep::Stop(ServicesResult::Archived));
        }
        let stored;
        let (site, payload, pair, cycle, observed_at_ms) = match self.source {
            ServiceSource::Daily(daily, _) => {
                let Some((site, snapshot)) = tx.lock_daily_services(self.device).await? else {
                    return Ok(WatchStep::Stop(ServicesResult::Inactive));
                };
                let Some(snapshot) = snapshot else { return Ok(WatchStep::Stop(ServicesResult::Interrupted)) };
                stored = snapshot;
                let pair = StoredSectionState { generation: stored.generation, section_sha256: stored.section_sha256 };
                if pair.generation != daily.chunk.generation || pair.section_sha256 != daily.chunk.section_sha256 {
                    return Ok(WatchStep::Stop(ServicesResult::Stale(pair)));
                }
                if !self.current() {
                    return Ok(WatchStep::Stop(ServicesResult::Interrupted));
                }
                if !daily_matches(&stored, daily) {
                    return Ok(WatchStep::Stop(ServicesResult::Done));
                }
                (site, &stored.payload, pair, Some(daily.cycle_ms), daily.chunk.collected_at_ms)
            }
            ServiceSource::Ordinary(section) => {
                let devices = tx.lock_devices_for_run(std::slice::from_ref(self.device)).await?;
                if !devices.first().is_some_and(|d| !d.revoked && !d.agent_removed) {
                    return Ok(WatchStep::Stop(ServicesResult::Inactive));
                }
                let Some(device) = tx.device(self.device).await? else {
                    return Ok(WatchStep::Stop(ServicesResult::Inactive));
                };
                // Another ordinary commit may have won since the read-only precheck.
                let Some(check) = tx.inventory_section_state(self.device, InventorySection::Services).await? else {
                    return Ok(WatchStep::Stop(ServicesResult::Inactive));
                };
                if let Some(current) = check.stored
                    && section.generation <= current.generation
                {
                    if section.generation == current.generation && section.section_sha256 == current.section_sha256 {
                        return Ok(WatchStep::Ignore);
                    }
                    return Ok(WatchStep::Stop(ServicesResult::Stale(current)));
                }
                let pair =
                    StoredSectionState { generation: section.generation, section_sha256: section.section_sha256 };
                (device.site, &section.data, pair, None, section.collected_at_ms)
            }
        };
        let InventorySectionData::Services(services) = payload else { return Ok(WatchStep::Ignore) };
        let (dedup_key, verdict) = evaluate_service_state(self.device, &services.services, rule);
        if matches!(verdict, MonitorEval::NoOpinion) {
            return Ok(WatchStep::Ignore);
        }
        let observation_key = match cycle {
            Some(at) => format!("sd:{}:{}:{at}", pair.generation, pair.section_sha256),
            None => format!("inventory:services:{}:{}", pair.generation, pair.section_sha256),
        };
        let input = MonitorEvalRequest {
            device_id: Some(self.device.clone()),
            site_id: Some(site),
            kind: MonitorKind::ServiceState.as_str().to_owned(),
            dedup_key,
            config: MonitorPolicyConfig::for_kind(MonitorKind::ServiceState),
            observation: MonitorObservation { observed_at_ms, observation_key: Some(observation_key), verdict },
            actor: MonitorEventActor::Device(self.device.clone()),
            last_detail_override: None,
        };
        let mut record = match lock_monitor(tx, self.scope.tenant(), &input, self.state.wall.now_ms()).await? {
            MonitorLock::Continue(record) => record,
            MonitorLock::Break(result) => {
                return Ok(WatchStep::Evaluated { key: input.dedup_key, result, wrote: false });
            }
        };
        if !service_follows(&record, pair, cycle) {
            return Ok(WatchStep::Ignore);
        }
        // MT-131.3. The join at the monitor lock does not serialize an acknowledgement.
        let resolved_at = record.last_resolved_at_ms;
        let reopen =
            |at: u64| resolved_at.is_some_and(|resolved| at.saturating_sub(resolved) <= input.config.reopen_window_ms);
        let has_resolved = record.alert_id.is_none()
            && record.last_resolved_alert_id.is_some()
            && !matches!(
                record.last_resolved_reason,
                Some(AlertResolvedReason::DeviceRevoked | AlertResolvedReason::TenantArchived)
            );
        let considering_reopen = has_resolved && reopen(self.state.wall.now_ms());
        if record.alert_id.is_some() || considering_reopen {
            tx.lock_service_incident(&mut record).await?;
        }
        if !self.current() {
            return Ok(WatchStep::Stop(ServicesResult::Interrupted));
        }
        let now = self.state.wall.now_ms();
        if has_resolved && considering_reopen != reopen(now) {
            // Release the old Alert lock before a new incident can take a different ID.
            return Ok(WatchStep::Retry);
        }
        let (result, wrote) = apply_locked_monitor(tx, self.scope.tenant(), &input, record, now).await?;
        Ok(WatchStep::Evaluated { key: input.dedup_key, result, wrote })
    }
}

// =========================================================================================================
// Unexpected local administrator monitor ingestion (`AL-13`, `D-20`, `IN-1`, `IN-10`, `MT-131.3`)
// =========================================================================================================

/// Summary of evaluating `AL-13` `unexpected_local_admin` for one `inventory.accounts` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct AccountsInventoryEvalSummary {
    /// Monitor evaluations applied (`EvalOutcome::Applied`).
    pub applied: u64,
    /// Monitor evaluations ignored (`IgnoredStale`, `DuplicateOrOutOfOrder`, `NoOpinion`).
    pub ignored: u64,
    /// `true` if the target tenant was archived or the device was revoked/missing.
    pub skipped_inactive: bool,
    /// `true` if the section generation is stale relative to the already-committed `device_inventory_current` row.
    pub skipped_stale: bool,
    /// `true` if `completed.time_source != InventoryTimeSource::ServerEstimate` (`IN-10`, `Q-50`).
    pub ignored_ambiguous_time: bool,
}

impl AccountsInventoryEvalSummary {
    fn record(&mut self, res: MonitorCommitResult) {
        match res {
            MonitorCommitResult::SkippedInactive => {
                self.skipped_inactive = true;
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. } => {
                self.applied = self.applied.saturating_add(1);
            }
            MonitorCommitResult::Evaluated { .. } => {
                self.ignored = self.ignored.saturating_add(1);
            }
        }
    }
}

/// Validates and deterministically normalizes an `AL-13` [`LocalAdminAllowlist`] (`AL-2`, `AL-13`).
///
/// Drops empty, overlong (`> 128` B SID / `> 256` B name), or NUL-bearing entries and folds SIDs and names
/// to ASCII lowercase so allowlist comparisons are canonical and bounded.
#[must_use]
pub(crate) fn sanitize_local_admin_allowlist(allowlist: &LocalAdminAllowlist) -> LocalAdminAllowlist {
    let allowed_sids = allowlist
        .allowed_sids
        .iter()
        .filter(|sid| !sid.is_empty() && sid.len() <= LOCAL_ADMIN_SID_MAX_BYTES && !sid.contains('\0'))
        .map(|sid| sid.to_ascii_lowercase())
        .collect();
    let allowed_names = allowlist
        .allowed_names
        .iter()
        .filter(|(_, name)| !name.is_empty() && name.len() <= LOCAL_ADMIN_NAME_MAX_BYTES && !name.contains('\0'))
        .map(|(source, name)| (*source, name.to_ascii_lowercase()))
        .collect();
    LocalAdminAllowlist {
        allow_builtin_administrator: allowlist.allow_builtin_administrator,
        allow_domain_admins: allowlist.allow_domain_admins,
        allowed_sids,
        allowed_names,
    }
}

const fn principal_type_wire_str(kind: PrincipalType) -> &'static str {
    match kind {
        PrincipalType::DomainUser => "domain_user",
        PrincipalType::EntraUser => "entra_user",
        PrincipalType::Group => "group",
        PrincipalType::LocalUser => "local_user",
        PrincipalType::Unknown => "unknown",
        PrincipalType::WellKnown => "well_known",
    }
}

const fn account_source_wire_str(source: AccountSource) -> &'static str {
    match source {
        AccountSource::ActiveDirectory => "active_directory",
        AccountSource::EntraId => "entra_id",
        AccountSource::LocalSam => "local_sam",
        AccountSource::Unknown => "unknown",
    }
}

fn is_allowed_local_admin(admin: &LocalAdmin, sanitized: &LocalAdminAllowlist) -> bool {
    if let Some(sid) = &admin.sid {
        if let Some(rid) = parse_windows_domain_rid(sid)
            && ((sanitized.allow_builtin_administrator && rid == 500) || (sanitized.allow_domain_admins && rid == 512))
        {
            return true;
        }
        if sanitized.allowed_sids.contains(&sid.to_ascii_lowercase()) {
            return true;
        }
    }
    sanitized.allowed_names.contains(&(admin.source, admin.name.to_ascii_lowercase()))
}

/// Builds canonical, bounded (`<= 64`) `AL-13` `detail.members` entries carrying `name`, optional `sid`,
/// `principal_type`, and `source` sorted deterministically.
fn build_unexpected_admin_detail_members(
    admins: &[LocalAdmin],
    sanitized: &LocalAdminAllowlist,
) -> (usize, Vec<Value>) {
    let mut unexpected: Vec<&LocalAdmin> =
        admins.iter().filter(|admin| !is_allowed_local_admin(admin, sanitized)).collect();
    unexpected.sort_by(|a, b| {
        a.sid
            .cmp(&b.sid)
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.principal_type.cmp(&b.principal_type))
            .then_with(|| a.source.cmp(&b.source))
    });
    let total = unexpected.len();
    let entries = unexpected
        .into_iter()
        .take(UNEXPECTED_ADMIN_DETAIL_MAX)
        .map(|admin| {
            let mut m = BTreeMap::new();
            m.insert("name".to_owned(), Value::Str(admin.name.clone()));
            m.insert("principal_type".to_owned(), Value::Str(principal_type_wire_str(admin.principal_type).to_owned()));
            if let Some(sid) = &admin.sid {
                m.insert("sid".to_owned(), Value::Str(sid.clone()));
            }
            m.insert("source".to_owned(), Value::Str(account_source_wire_str(admin.source).to_owned()));
            Value::Object(m)
        })
        .collect();
    (total, entries)
}

/// Evaluates `AL-13` `unexpected_local_admin` using `Bounds::local_admin_allowlist` for one completed
/// `inventory.accounts` section.
///
/// Runs in one short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) ->
/// Alert (13, E)`) keyed by `inventory:accounts:<generation>:<section_sha256>` (`AL-4.3`), so duplicate
/// `inventory.chunk` replays never duplicate alert events or bump occurrences while mid-commit crashes
/// catch up idempotently on reconnect.
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_accounts_inventory(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    completed: &CompletedSection,
    now_ms: u64,
) -> Result<AccountsInventoryEvalSummary, MonitorWorkerError> {
    let allowlist = state.0.bounds.local_admin_allowlist.to_allowlist();
    evaluate_accounts_inventory_with_allowlist(state, tenant_id, device_id, completed, &allowlist, now_ms).await
}

/// Evaluates `AL-13` `unexpected_local_admin` with an explicit [`LocalAdminAllowlist`] for one completed
/// `inventory.accounts` section.
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_accounts_inventory_with_allowlist(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    completed: &CompletedSection,
    allowlist: &LocalAdminAllowlist,
    now_ms: u64,
) -> Result<AccountsInventoryEvalSummary, MonitorWorkerError> {
    let mut summary = AccountsInventoryEvalSummary::default();
    if completed.section != InventorySection::Accounts {
        return Ok(summary);
    }
    let InventorySectionData::Accounts(accounts_inv) = &completed.data else {
        return Ok(summary);
    };

    // IN-10 / Q-50: unsynchronized `device_wall_clock` collection timestamps are ambiguous and treated as
    // stale — never falsely opening alerts or resolving active incidents.
    if completed.time_source != InventoryTimeSource::ServerEstimate {
        summary.ignored_ambiguous_time = true;
        return Ok(summary);
    }

    match load_inventory_eval_precheck(&state.0, tenant_id, device_id, InventorySection::Accounts, completed).await? {
        LoadedInventoryEvalPrecheck::Ready => {}
        LoadedInventoryEvalPrecheck::Inactive => {
            summary.skipped_inactive = true;
            return Ok(summary);
        }
        LoadedInventoryEvalPrecheck::Stale => {
            summary.skipped_stale = true;
            return Ok(summary);
        }
    }

    // AL-13: only `ObservationStatus::Ok` evaluates; `Partial`, `NotApplicable`, `Unavailable`, and
    // `AccessDenied` yield `MonitorEval::NoOpinion` (zero DB writes and zero false alerts/recoveries).
    let Some(admins_list) = &accounts_inv.local_administrators.value else {
        summary.ignored = 1;
        return Ok(summary);
    };
    if accounts_inv.local_administrators.status != ObservationStatus::Ok {
        summary.ignored = 1;
        return Ok(summary);
    }

    let sanitized = sanitize_local_admin_allowlist(allowlist);
    let (dedup_key, mut verdict) =
        evaluate_unexpected_local_admins(device_id, &accounts_inv.local_administrators, &sanitized);
    if matches!(verdict, MonitorEval::NoOpinion) {
        summary.ignored = 1;
        return Ok(summary);
    }

    // AL-13: include `principal_type` and `source` alongside `name` and optional `sid` in bounded `detail.members`.
    if let MonitorEval::Failing { detail, .. } = &mut verdict {
        let (total, members) = build_unexpected_admin_detail_members(admins_list, &sanitized);
        debug_assert_eq!(
            detail.get("total_unexpected_count"),
            Some(&Value::Int(i64::try_from(total).unwrap_or(i64::MAX)))
        );
        detail.insert("members".to_owned(), Value::Array(members));
    }

    let obs_key = format!("inventory:accounts:{}:{}", completed.generation, completed.section_sha256);
    let config = MonitorPolicyConfig::for_kind(MonitorKind::UnexpectedLocalAdmin);
    let req = MonitorEvalRequest {
        device_id: Some(device_id.clone()),
        site_id: None,
        kind: MonitorKind::UnexpectedLocalAdmin.as_str().to_owned(),
        dedup_key,
        config,
        observation: MonitorObservation {
            observed_at_ms: completed.collected_at_ms,
            observation_key: Some(obs_key),
            verdict,
        },
        actor: MonitorEventActor::Device(device_id.clone()),
        last_detail_override: None,
    };
    let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
    summary.record(res);

    Ok(summary)
}

// =========================================================================================================
// Secure Boot 2023 certificate monitor ingestion (`AL-16`, `IN-10`, `IN-11`, `MT-131.3`)
// =========================================================================================================

/// Summary of evaluating `AL-16` `secure_boot_2023_missing` for one `inventory.readiness` section.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct ReadinessInventoryEvalSummary {
    /// Monitor evaluations applied (`EvalOutcome::Applied`).
    pub applied: u64,
    /// Monitor evaluations ignored (`IgnoredStale`, `DuplicateOrOutOfOrder`, `NoOpinion`).
    pub ignored: u64,
    /// `true` if the target tenant was archived or the device was revoked/missing.
    pub skipped_inactive: bool,
    /// `true` if the section generation is stale relative to the already-committed `device_inventory_current` row.
    pub skipped_stale: bool,
    /// `true` if `completed.time_source != InventoryTimeSource::ServerEstimate` (`IN-10`, `Q-50`).
    pub ignored_ambiguous_time: bool,
}

impl ReadinessInventoryEvalSummary {
    fn record(&mut self, res: MonitorCommitResult) {
        match res {
            MonitorCommitResult::SkippedInactive => {
                self.skipped_inactive = true;
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. } => {
                self.applied = self.applied.saturating_add(1);
            }
            MonitorCommitResult::Evaluated { .. } => {
                self.ignored = self.ignored.saturating_add(1);
            }
        }
    }
}

const fn secure_boot_servicing_status_wire_str(status: SecureBootServicingStatus) -> &'static str {
    match status {
        SecureBootServicingStatus::NotStarted => "not_started",
        SecureBootServicingStatus::InProgress => "in_progress",
        SecureBootServicingStatus::Updated => "updated",
        SecureBootServicingStatus::Unknown => "unknown",
        SecureBootServicingStatus::NotApplicable => "not_applicable",
    }
}

/// Evaluates `AL-16` `secure_boot_2023_missing` for one completed `inventory.readiness` section.
///
/// Runs in one short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) ->
/// Alert (13, E)`) keyed by `inventory:readiness:<generation>:<section_sha256>` (`AL-4.3`), so duplicate
/// `inventory.chunk` replays never duplicate alert events or bump occurrences while mid-commit crashes
/// catch up idempotently on reconnect.
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_readiness_inventory(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    completed: &CompletedSection,
    now_ms: u64,
) -> Result<ReadinessInventoryEvalSummary, MonitorWorkerError> {
    let mut summary = ReadinessInventoryEvalSummary::default();
    if completed.section != InventorySection::Readiness {
        return Ok(summary);
    }
    let InventorySectionData::Readiness(readiness_inv) = &completed.data else {
        return Ok(summary);
    };

    // IN-10 / Q-50: unsynchronized `device_wall_clock` collection timestamps are ambiguous and treated as
    // stale — never falsely opening alerts or resolving active incidents.
    if completed.time_source != InventoryTimeSource::ServerEstimate {
        summary.ignored_ambiguous_time = true;
        return Ok(summary);
    }

    match load_inventory_eval_precheck(&state.0, tenant_id, device_id, InventorySection::Readiness, completed).await? {
        LoadedInventoryEvalPrecheck::Ready => {}
        LoadedInventoryEvalPrecheck::Inactive => {
            summary.skipped_inactive = true;
            return Ok(summary);
        }
        LoadedInventoryEvalPrecheck::Stale => {
            summary.skipped_stale = true;
            return Ok(summary);
        }
    }

    let sb = &readiness_inv.secure_boot_2023;
    let (dedup_key, mut verdict) = evaluate_secure_boot_2023(device_id, sb);
    if matches!(verdict, MonitorEval::NoOpinion) {
        summary.ignored = 1;
        return Ok(summary);
    }

    // AL-2 / AL-16: include closed-enum `servicing_status` alongside `firmware_capable`, `certificates_present`,
    // and optional non-zero `error_code` (zero untrusted endpoint text).
    if let MonitorEval::Failing { detail, .. } = &mut verdict {
        detail.insert(
            "servicing_status".to_owned(),
            Value::Str(secure_boot_servicing_status_wire_str(sb.servicing_status).to_owned()),
        );
    }

    let obs_key = format!("inventory:readiness:{}:{}", completed.generation, completed.section_sha256);
    let config = MonitorPolicyConfig::for_kind(MonitorKind::SecureBoot2023Missing);
    let req = MonitorEvalRequest {
        device_id: Some(device_id.clone()),
        site_id: None,
        kind: MonitorKind::SecureBoot2023Missing.as_str().to_owned(),
        dedup_key,
        config,
        observation: MonitorObservation {
            observed_at_ms: completed.collected_at_ms,
            observation_key: Some(obs_key),
            verdict,
        },
        actor: MonitorEventActor::Device(device_id.clone()),
        last_detail_override: None,
    };
    let res = evaluate_and_commit_monitor(state, tenant_id, &req, now_ms).await?;
    summary.record(res);

    Ok(summary)
}

// =========================================================================================================
// Event log match monitor ingestion (`AL-12`, `PR-178` to `PR-181`, `MT-131.3`, `Q-50`, `Q-110`)
// =========================================================================================================

/// Outcome of evaluating one validated `event_log.report` against configured `AL-12` watch rules (`PR-179`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EventLogReportEvalOutcome {
    /// Device and tenant are active; every configured rule in the report was evaluated (or safely skipped).
    Evaluated {
        /// Rule evaluations returning `EvalOutcome::Applied` (including zero-write unallocated healthy probes).
        applied: u64,
        /// Rule evaluations that actually committed a `monitor_states` update in PostgreSQL.
        wrote: u64,
        /// Rule evaluations returning `EvalOutcome::DuplicateOrOutOfOrder`.
        duplicate: u64,
        /// Observations skipped fail-closed (unknown `rule_key`, non-`Ok`, mismatched `channel`/`window_ms`,
        /// `truncated && match_count < min_matches`, or `IgnoredStale` / `NoOpinion`).
        ignored: u64,
        /// `true` if `report.time_source != InventoryTimeSource::ServerEstimate` (`PR-179`, `Q-50`).
        ignored_ambiguous_time: bool,
    },
    /// Target tenant is archived (reply `event_log.report_ack` `rejected` with `archived_tenant`, `PR-179`).
    TenantArchived,
    /// Target device is revoked or missing (close WebSocket with `4403`, `PR-179`).
    DeviceRevoked,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EventLogDeviceStatus {
    Active,
    TenantArchived,
    DeviceRevoked,
}

async fn load_event_log_device_status(
    shared: &Shared,
    tenant_id: &Id,
    device_id: &Id,
) -> Result<EventLogDeviceStatus, MonitorWorkerError> {
    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin_read(&shared.db).await?;
    let row = match tx.device_for_handshake(device_id).await {
        Ok(row) => row,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    let _ = tx.rollback().await;
    Ok(match row {
        Some(dev) if dev.tenant_archived => EventLogDeviceStatus::TenantArchived,
        Some(dev) if dev.revoked => EventLogDeviceStatus::DeviceRevoked,
        Some(_) => EventLogDeviceStatus::Active,
        None => EventLogDeviceStatus::DeviceRevoked,
    })
}

/// Validates and deterministically indexes server-side `AL-12` event-log watch rules by `rule_key`, dropping
/// any malformed entries and keeping the first valid definition for duplicate `rule_key`s (`PR-178`, `PR-179`).
#[must_use]
pub(crate) fn sanitize_event_log_rules(rules: &[EventLogWatchSpec]) -> BTreeMap<String, (EventLogRuleConfig, u64)> {
    let mut map = BTreeMap::new();
    for spec in rules {
        if spec.quiet_recovery_ms > MAX_MONITOR_WINDOW_MS {
            continue;
        }
        let cfg = EventLogRuleConfig {
            rule_key: spec.rule_key.clone(),
            channel: spec.channel.clone(),
            min_matches: spec.min_matches,
            match_window_ms: spec.match_window_ms,
            severity: spec.severity,
        };
        if cfg.validate().is_err() {
            continue;
        }
        map.entry(cfg.rule_key.clone()).or_insert((cfg, spec.quiet_recovery_ms));
    }
    map
}

/// Builds the `AL-12` [`MonitorPolicyConfig`] for `event_log_match`, applying the rule's bounded
/// `quiet_recovery_ms` (`<= 7 days`, default `900_000 ms` = 15 min) while preserving all other pinned `AL-12`
/// defaults (`debounce_samples = 1`, `debounce_ms = 0`, `recovery_samples = 1`, `reopen_window_ms = 30 m`,
/// `flap_window_ms = 60 m`, `flap_enter_transitions = 4`, `flap_clear_ms = 30 m`, `stale_after_ms = 660_000 ms`,
/// `recovery_reason = StaleQuietWindow`).
#[must_use]
pub(crate) fn event_log_policy_config(quiet_recovery_ms: u64) -> MonitorPolicyConfig {
    let mut cfg = MonitorPolicyConfig::for_kind(MonitorKind::EventLogMatch);
    cfg.recovery_ms = quiet_recovery_ms.min(MAX_MONITOR_WINDOW_MS);
    cfg
}

/// Builds canonical, bounded `AL-2`-safe extra metadata for an `event_log_match` observation (`PR-178`).
///
/// Strictly structured fields (`truncated`, optional `matched_event_ids`, `latest_event_ms`,
/// `latest_record_id`, `sample_providers`) — zero raw event message text or user-data XML (`AL-2`).
#[must_use]
pub(crate) fn build_event_log_extra_detail(obs: &EventLogRuleObservation) -> BTreeMap<String, Value> {
    let mut extra = BTreeMap::new();
    extra.insert("truncated".to_owned(), Value::Bool(obs.truncated));
    if !obs.matched_event_ids.is_empty() {
        extra.insert(
            "matched_event_ids".to_owned(),
            Value::Array(obs.matched_event_ids.iter().map(|&id| Value::Int(i64::from(id))).collect()),
        );
    }
    if let Some(ts) = obs.latest_event_ms {
        extra.insert("latest_event_ms".to_owned(), Value::Int(i64::try_from(ts).unwrap_or(i64::MAX)));
    }
    if let Some(rec_id) = obs.latest_record_id {
        extra.insert("latest_record_id".to_owned(), Value::Int(i64::try_from(rec_id).unwrap_or(i64::MAX)));
    }
    if !obs.sample_providers.is_empty() {
        extra.insert(
            "sample_providers".to_owned(),
            Value::Array(obs.sample_providers.iter().map(|p| Value::Str(p.clone())).collect()),
        );
    }
    extra
}

/// Evaluates one validated `event_log.report` against `Bounds::event_log_rules` (`AL-12`, `PR-178`, `PR-179`,
/// `MT-131.3`).
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_event_log_report(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    report: &EventLogReport,
    now_ms: u64,
) -> Result<EventLogReportEvalOutcome, MonitorWorkerError> {
    let rules: Vec<EventLogWatchSpec> =
        state.0.bounds.event_log_rules.iter().copied().map(StaticEventLogWatchSpec::to_owned_spec).collect();
    evaluate_event_log_report_with_rules(state, tenant_id, device_id, report, &rules, now_ms).await
}

/// Evaluates one validated `event_log.report` against explicit `AL-12` watch rules (`PR-178`, `PR-179`, `MT-131.3`).
///
/// Always checks `(tenant_archived, device_revoked)` via a lock-free `REPEATABLE READ, READ ONLY` snapshot
/// FIRST (before `DeviceWallClock` or allowlist skips) so archived tenants always receive
/// `Rejected(ArchivedTenant)` and revoked devices always close with `4403`. Each configured rule runs in its
/// own short `MT-131.3` transaction keyed by `event_log:<report_id>` (`AL-4.3`).
///
/// # Errors
///
/// [`MonitorWorkerError`] on database, config, entropy, or encoding failure.
pub async fn evaluate_event_log_report_with_rules(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    report: &EventLogReport,
    rules: &[EventLogWatchSpec],
    now_ms: u64,
) -> Result<EventLogReportEvalOutcome, MonitorWorkerError> {
    // PR-179: check tenant archive & device revocation BEFORE any `DeviceWallClock` or allowlist short-circuit.
    match load_event_log_device_status(&state.0, tenant_id, device_id).await? {
        EventLogDeviceStatus::Active => {}
        EventLogDeviceStatus::TenantArchived => return Ok(EventLogReportEvalOutcome::TenantArchived),
        EventLogDeviceStatus::DeviceRevoked => return Ok(EventLogReportEvalOutcome::DeviceRevoked),
    }

    // PR-179 / Q-50: `device_wall_clock` reports carry unsynchronized timestamps and yield `NoOpinion` for all
    // rules (accepted with zero monitor_states mutations so the agent does not spin-retry).
    if report.time_source != InventoryTimeSource::ServerEstimate {
        return Ok(EventLogReportEvalOutcome::Evaluated {
            applied: 0,
            wrote: 0,
            duplicate: 0,
            ignored: u64::try_from(report.observations.len()).unwrap_or(u64::MAX),
            ignored_ambiguous_time: true,
        });
    }

    let allowed = sanitize_event_log_rules(rules);
    let obs_key = format!("event_log:{}", report.report_id);

    let mut applied: u64 = 0;
    let mut wrote: u64 = 0;
    let mut duplicate: u64 = 0;
    let mut ignored: u64 = 0;

    for obs in &report.observations {
        let Some((rule_cfg, quiet_recovery_ms)) = allowed.get(&obs.rule_key) else {
            ignored = ignored.saturating_add(1);
            continue;
        };
        // PR-178 / PR-179 / AL-12: fail closed on non-`Ok`, mismatched channel or window, or scan-cap
        // truncation with `match_count < min_matches`.
        if obs.status != ObservationStatus::Ok
            || !obs.channel.eq_ignore_ascii_case(&rule_cfg.channel)
            || obs.window_ms != rule_cfg.match_window_ms
            || (obs.truncated && obs.match_count < rule_cfg.min_matches)
        {
            ignored = ignored.saturating_add(1);
            continue;
        }

        let extra_detail = build_event_log_extra_detail(obs);
        let (dedup_key, verdict) = evaluate_event_log_matches(device_id, rule_cfg, obs.match_count, extra_detail)?;
        let req = MonitorEvalRequest {
            device_id: Some(device_id.clone()),
            site_id: None,
            kind: MonitorKind::EventLogMatch.as_str().to_owned(),
            dedup_key,
            config: event_log_policy_config(*quiet_recovery_ms),
            observation: MonitorObservation {
                observed_at_ms: report.collected_at_ms,
                observation_key: Some(obs_key.clone()),
                verdict,
            },
            actor: MonitorEventActor::Device(device_id.clone()),
            last_detail_override: None,
        };

        let (commit_res, rule_wrote) = evaluate_and_commit_monitor_detailed(state, tenant_id, &req, now_ms).await?;
        match commit_res {
            MonitorCommitResult::SkippedInactive => {
                // Re-read status so concurrent tenant archive vs device revocation returns the exact response.
                return match load_event_log_device_status(&state.0, tenant_id, device_id).await? {
                    EventLogDeviceStatus::TenantArchived => Ok(EventLogReportEvalOutcome::TenantArchived),
                    EventLogDeviceStatus::DeviceRevoked | EventLogDeviceStatus::Active => {
                        Ok(EventLogReportEvalOutcome::DeviceRevoked)
                    }
                };
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. } => {
                applied = applied.saturating_add(1);
                if rule_wrote {
                    wrote = wrote.saturating_add(1);
                }
            }
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::DuplicateOrOutOfOrder, .. } => {
                duplicate = duplicate.saturating_add(1);
            }
            MonitorCommitResult::Evaluated { .. } => {
                ignored = ignored.saturating_add(1);
            }
        }
    }

    Ok(EventLogReportEvalOutcome::Evaluated { applied, wrote, duplicate, ignored, ignored_ambiguous_time: false })
}

// =========================================================================================================
// Bounded asynchronous heartbeat monitor ingester (`AL-10` `disk_space`, `AL-15` `pending_reboot`, `PR-60`,
// `PR-61`, `PR-63`, `Q-108`)
// =========================================================================================================

/// Filters raw endpoint `heartbeat.disks` entries before pure `AL-10` evaluation: ignores empty mounts,
/// zero-capacity volumes (`total_kib == 0`), and NUL-bearing mounts (`AL-2`, preventing PostgreSQL `jsonb`
/// `22P05` rejections without poisoning valid volumes in the same heartbeat).
#[must_use]
pub(crate) fn sanitize_heartbeat_disks(disks: &[Disk]) -> Vec<Disk> {
    disks
        .iter()
        .filter(|disk| !disk.mount.is_empty() && disk.total_kib > 0 && !disk.mount.contains('\0'))
        .cloned()
        .collect()
}

/// Builds the `AL-15` [`MonitorPolicyConfig`] for `pending_reboot`, applying the bounded
/// `pending_reboot_threshold_ms` (`<= 7 days`, default `259_200_000 ms` = 72 hours) while preserving all other
/// pinned `AL-15` defaults (`debounce_samples = 1`, `recovery_samples = 2`, `recovery_ms = 60_000`,
/// `reopen_window_ms = 3_600_000`, `flap_window_ms = 7_200_000`, `flap_enter_transitions = 4`,
/// `flap_clear_ms = 3_600_000`, `stale_after_ms = 86_400_000`).
#[must_use]
pub(crate) fn pending_reboot_policy_config(threshold_ms: u64) -> MonitorPolicyConfig {
    let mut cfg = MonitorPolicyConfig::for_kind(MonitorKind::PendingReboot);
    cfg.debounce_ms = threshold_ms.min(MAX_MONITOR_WINDOW_MS);
    cfg
}

/// Extracts sorted, deduplicated `inventory.os.pending_reboot.reasons` strictly as optional display metadata
/// for an already-failing `heartbeat.pending_reboot = true` observation (`AL-15`).
///
/// Never acts as a verdict source or timestamp stream: returns an empty vector whenever `os.pending_reboot`
/// is non-`Ok`/`Partial`, has no value, or reports `required == false`.
#[must_use]
pub(crate) fn extract_pending_reboot_reasons(os_inv: &OsInventory) -> Vec<PendingRebootReason> {
    if !matches!(os_inv.pending_reboot.status, ObservationStatus::Ok | ObservationStatus::Partial) {
        return Vec::new();
    }
    let Some(pending) = &os_inv.pending_reboot.value else {
        return Vec::new();
    };
    if !pending.required {
        return Vec::new();
    }
    let mut reasons = pending.reasons.clone();
    reasons.sort();
    reasons.dedup();
    reasons
}

/// Evaluates and commits `AL-15` `pending_reboot` from the canonical `heartbeat.pending_reboot` flag in one
/// short `MT-131.3` transaction (`Tenant (8, S) -> Device (11, E) -> MonitorState (13, E) -> Alert (13, E)`).
///
/// Only reads stored `inventory.os.pending_reboot.reasons` (plain `SELECT`, zero extra locks) when
/// `pending_reboot == true` so healthy `pending_reboot == false` heartbeats incur zero inventory reads and
/// allocate zero idle `monitor_states` rows.
#[expect(clippy::too_many_arguments, reason = "explicit AL-15 monitor inputs without hidden state")]
async fn evaluate_and_commit_pending_reboot(
    state: &AppState,
    tenant_id: &Id,
    device_id: &Id,
    pending_reboot: bool,
    observed_at_ms: u64,
    observation_key: &str,
    config: MonitorPolicyConfig,
    now_ms: u64,
) -> Result<MonitorCommitResult, MonitorWorkerError> {
    let shared = &state.0;
    config.validate()?;

    let scope = TenantScope::for_claimed(&Claimed { tenant: tenant_id.clone(), id: device_id.clone() })?;
    let mut tx = scope.begin(&shared.db).await?;

    match tx.lock_tenant(Hold::Shared).await? {
        Some(false) => {}
        Some(true) | None => {
            let _ = tx.rollback().await;
            return Ok(MonitorCommitResult::SkippedInactive);
        }
    }

    // MT-131.3: Place::Device (11, E) before Place::MonitorState (13, E) so revoked devices never open zombie
    // alerts and live `site_id` is refreshed after site moves.
    let locked = match tx.lock_devices_for_run(std::slice::from_ref(device_id)).await {
        Ok(rows) => rows,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };
    if !locked.first().is_some_and(|dev| !dev.revoked && !dev.agent_removed) {
        let _ = tx.rollback().await;
        return Ok(MonitorCommitResult::SkippedInactive);
    }
    let live_site_id = match tx.device(device_id).await {
        Ok(Some(dev)) => Some(dev.site),
        Ok(None) => {
            let _ = tx.rollback().await;
            return Ok(MonitorCommitResult::SkippedInactive);
        }
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err.into());
        }
    };

    // AL-15: read `inventory.os.pending_reboot.reasons` strictly as optional display metadata when failing.
    let reasons = if pending_reboot {
        match tx.device_inventory_section(device_id, InventorySection::Os).await {
            Ok(Some(Some(snapshot))) => match snapshot.payload {
                InventorySectionData::Os(os_inv) => extract_pending_reboot_reasons(&os_inv),
                _ => Vec::new(),
            },
            Ok(Some(None)) => Vec::new(),
            Ok(None) => {
                let _ = tx.rollback().await;
                return Ok(MonitorCommitResult::SkippedInactive);
            }
            Err(err) => {
                let _ = tx.rollback().await;
                return Err(err.into());
            }
        }
    } else {
        Vec::new()
    };

    let (dedup_key, verdict) = evaluate_pending_reboot(device_id, pending_reboot, &reasons);
    let req = MonitorEvalRequest {
        device_id: Some(device_id.clone()),
        site_id: live_site_id,
        kind: MonitorKind::PendingReboot.as_str().to_owned(),
        dedup_key: dedup_key.clone(),
        config,
        observation: MonitorObservation { observed_at_ms, observation_key: Some(observation_key.to_owned()), verdict },
        actor: MonitorEventActor::Device(device_id.clone()),
        last_detail_override: None,
    };

    let (result, wrote) = match evaluate_monitor_in_tx_inner(&mut tx, tenant_id, &req, now_ms).await {
        Ok(res) => res,
        Err(err) => {
            let _ = tx.rollback().await;
            return Err(err);
        }
    };

    if !wrote {
        let _ = tx.rollback().await;
        return Ok(result);
    }

    #[cfg(test)]
    {
        let hook = shared.monitor_commit_hook.lock().unwrap_or_else(PoisonError::into_inner).clone();
        if let Some(hook) = hook {
            hook(&dedup_key).await;
        }
    }

    tx.commit().await?;
    Ok(result)
}

/// Summary of one [`HeartbeatMonitorIngester::flush_once`] pass (`AL-10`, `AL-15`, `Q-108`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeartbeatMonitorFlushReport {
    /// Queued heartbeat items processed (acknowledged and removed from the queue).
    pub heartbeats_processed: u64,
    /// Per-monitor evaluations applied (`EvalOutcome::Applied`).
    pub evaluations_applied: u64,
    /// Per-monitor evaluations skipped because the device was revoked or its tenant was archived.
    pub evaluations_skipped_inactive: u64,
    /// Per-monitor evaluations ignored as stale, duplicate/out-of-order, or `NoOpinion`.
    pub evaluations_ignored: u64,
    /// Non-transient errors dropped so malformed/failing items cannot head-of-line block the queue.
    pub dropped_errors: u64,
    /// `true` if the pass reached `batch_max` with additional items still queued.
    pub truncated: bool,
}

/// Cumulative process-wide counters for asynchronous heartbeat monitor evaluation (zero endpoint text).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HeartbeatMonitorStats {
    /// Heartbeat payloads accepted into the bounded in-memory queue since process start.
    pub enqueued: u64,
    /// Oldest queued payloads evicted when `queue_max` was reached.
    pub dropped_overflow: u64,
    /// Heartbeat payloads completely processed by the sequential worker.
    pub processed: u64,
    /// Per-monitor evaluations applied.
    pub applied: u64,
    /// Per-monitor evaluations skipped due to revoked device or archived tenant.
    pub skipped_inactive: u64,
    /// Per-monitor evaluations ignored (`IgnoredStale`, `DuplicateOrOutOfOrder`, `NoOpinion`).
    pub ignored: u64,
    /// Transient database errors triggering exponential backoff and idempotent retry.
    pub transient_errors: u64,
    /// Non-transient errors logged and dropped.
    pub dropped_errors: u64,
}

#[derive(Clone)]
struct QueuedHeartbeat {
    tenant_id: Id,
    device_id: Id,
    observed_at_ms: u64,
    observation_key: String,
    disk_findings: Vec<DiskSpaceFinding>,
    pending_reboot: Option<bool>,
}

struct QueuedHeartbeatMonitorItem {
    seq: u64,
    payload: QueuedHeartbeat,
}

struct HeartbeatMonitorQueueState {
    next_seq: u64,
    items: VecDeque<QueuedHeartbeatMonitorItem>,
}

/// Process-wide bounded asynchronous queue evaluating heartbeat-driven monitors (`AL-10` `disk_space` and
/// `AL-15` `pending_reboot`) off the WebSocket path (`PR-61`, `PR-63`, `MT-124`, `Q-108`).
pub struct HeartbeatMonitorIngester {
    queue_max: usize,
    batch_max: usize,
    disk_config: DiskSpaceConfig,
    queue: Mutex<HeartbeatMonitorQueueState>,
    wake: Notify,
    flush_gate: AsyncMutex<()>,
    enqueued_total: AtomicU64,
    dropped_overflow_total: AtomicU64,
    processed_total: AtomicU64,
    applied_total: AtomicU64,
    skipped_inactive_total: AtomicU64,
    ignored_total: AtomicU64,
    transient_errors_total: AtomicU64,
    dropped_errors_total: AtomicU64,
    last_drop_log_ms: AtomicU64,
    last_error_log_ms: AtomicU64,
}

impl fmt::Debug for HeartbeatMonitorIngester {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let pending = self.queue.lock().unwrap_or_else(PoisonError::into_inner).items.len();
        f.debug_struct("HeartbeatMonitorIngester")
            .field("queue_max", &self.queue_max)
            .field("batch_max", &self.batch_max)
            .field("pending", &pending)
            .field("stats", &self.stats())
            .finish_non_exhaustive()
    }
}

impl HeartbeatMonitorIngester {
    /// Creates an empty bounded heartbeat monitor ingester (`queue_max >= 1`, `batch_max >= 1`).
    #[must_use]
    pub fn new(queue_max: usize, batch_max: usize) -> Arc<Self> {
        Arc::new(Self {
            queue_max: queue_max.max(1),
            batch_max: batch_max.max(1),
            disk_config: DiskSpaceConfig::default(),
            queue: Mutex::new(HeartbeatMonitorQueueState { next_seq: 1, items: VecDeque::new() }),
            wake: Notify::new(),
            flush_gate: AsyncMutex::new(()),
            enqueued_total: AtomicU64::new(0),
            dropped_overflow_total: AtomicU64::new(0),
            processed_total: AtomicU64::new(0),
            applied_total: AtomicU64::new(0),
            skipped_inactive_total: AtomicU64::new(0),
            ignored_total: AtomicU64::new(0),
            transient_errors_total: AtomicU64::new(0),
            dropped_errors_total: AtomicU64::new(0),
            last_drop_log_ms: AtomicU64::new(0),
            last_error_log_ms: AtomicU64::new(0),
        })
    }

    /// Number of heartbeat monitor items currently buffered in memory awaiting evaluation.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.queue.lock().unwrap_or_else(PoisonError::into_inner).items.len()
    }

    /// Snapshot of process-wide heartbeat monitor evaluation counters.
    #[must_use]
    pub fn stats(&self) -> HeartbeatMonitorStats {
        HeartbeatMonitorStats {
            enqueued: self.enqueued_total.load(Ordering::Acquire),
            dropped_overflow: self.dropped_overflow_total.load(Ordering::Acquire),
            processed: self.processed_total.load(Ordering::Acquire),
            applied: self.applied_total.load(Ordering::Acquire),
            skipped_inactive: self.skipped_inactive_total.load(Ordering::Acquire),
            ignored: self.ignored_total.load(Ordering::Acquire),
            transient_errors: self.transient_errors_total.load(Ordering::Acquire),
            dropped_errors: self.dropped_errors_total.load(Ordering::Acquire),
        }
    }

    fn push_payload(&self, payload: QueuedHeartbeat, now_mono_ms: u64, log: &Log) {
        let dropped_total = {
            let mut state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
            let dropped = if state.items.len() >= self.queue_max {
                let _ = state.items.pop_front();
                Some(self.dropped_overflow_total.fetch_add(1, Ordering::AcqRel) + 1)
            } else {
                None
            };
            let seq = state.next_seq;
            state.next_seq = seq.saturating_add(1);
            state.items.push_back(QueuedHeartbeatMonitorItem { seq, payload });
            self.enqueued_total.fetch_add(1, Ordering::Release);
            dropped
        };

        if let Some(total) = dropped_total
            && Self::should_log_rate_limited(&self.last_drop_log_ms, now_mono_ms)
        {
            log.warn(
                "heartbeat_monitor_observations_dropped",
                &[
                    ("dropped_total", Logged::Number(total)),
                    ("queue_max", Logged::Number(u64::try_from(self.queue_max).unwrap_or(u64::MAX))),
                ],
            );
        }

        self.wake.notify_one();
    }

    /// Evaluates pure `AL-10` disk thresholds on sanitized `heartbeat.disks` and enqueues both `disk_space`
    /// findings and the canonical `AL-15` `heartbeat.pending_reboot` flag in O(1) without touching PostgreSQL
    /// or blocking the WebSocket channel (`PR-60`, `PR-61`, `PR-63`).
    #[expect(clippy::too_many_arguments, reason = "O(1) heartbeat monitor enqueue takes explicit fields")]
    pub fn enqueue_heartbeat(
        &self,
        tenant_id: Id,
        device_id: Id,
        observed_at_ms: u64,
        disks: &[Disk],
        pending_reboot: bool,
        now_mono_ms: u64,
        log: &Log,
    ) -> bool {
        let sanitized = sanitize_heartbeat_disks(disks);
        let disk_findings = if sanitized.is_empty() {
            Vec::new()
        } else {
            evaluate_disk_space(&device_id, &sanitized, &self.disk_config).unwrap_or_default()
        };

        let payload = QueuedHeartbeat {
            tenant_id,
            device_id,
            observed_at_ms,
            observation_key: format!("hb:{observed_at_ms}"),
            disk_findings,
            pending_reboot: Some(pending_reboot),
        };
        self.push_payload(payload, now_mono_ms, log);
        true
    }

    /// Evaluates pure `AL-10` disk thresholds on sanitized `heartbeat.disks` and enqueues the per-volume
    /// findings in O(1) without touching PostgreSQL or blocking the WebSocket channel (`PR-61`, `PR-63`).
    ///
    /// Returns `false` when `disks` yields zero valid volumes (e.g. empty list, zero-capacity, or NUL mounts).
    pub fn enqueue_disk_heartbeat(
        &self,
        tenant_id: Id,
        device_id: Id,
        observed_at_ms: u64,
        disks: &[Disk],
        now_mono_ms: u64,
        log: &Log,
    ) -> bool {
        let sanitized = sanitize_heartbeat_disks(disks);
        if sanitized.is_empty() {
            return false;
        }
        let Ok(disk_findings) = evaluate_disk_space(&device_id, &sanitized, &self.disk_config) else {
            return false;
        };
        if disk_findings.is_empty() {
            return false;
        }

        let payload = QueuedHeartbeat {
            tenant_id,
            device_id,
            observed_at_ms,
            observation_key: format!("hb:{observed_at_ms}"),
            disk_findings,
            pending_reboot: None,
        };
        self.push_payload(payload, now_mono_ms, log);
        true
    }

    fn should_log_rate_limited(slot: &AtomicU64, now_mono_ms: u64) -> bool {
        let stamp = now_mono_ms.max(1);
        let prev = slot.load(Ordering::Acquire);
        if prev != 0 && stamp.saturating_sub(prev) < HEARTBEAT_MONITOR_LOG_MIN_INTERVAL_MS {
            return false;
        }
        slot.compare_exchange(prev, stamp, Ordering::AcqRel, Ordering::Acquire).is_ok()
    }

    fn peek_front(&self) -> Option<(u64, QueuedHeartbeat)> {
        let state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        state.items.front().map(|item| (item.seq, item.payload.clone()))
    }

    fn ack_up_to(&self, last_seq: u64) {
        let mut state = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        while state.items.front().is_some_and(|item| item.seq <= last_seq) {
            let _ = state.items.pop_front();
        }
    }

    /// Test-only helper that acquires the serialized flush gate to simulate an in-flight stalled monitor
    /// worker deterministically while proving WebSocket `heartbeat.ack` and device liveness stay unaffected.
    #[cfg(test)]
    pub(crate) async fn hold_flush_gate_for_test(&self) -> tokio::sync::MutexGuard<'_, ()> {
        self.flush_gate.lock().await
    }

    fn record_non_transient_eval_error(
        &self,
        state: &AppState,
        err: &MonitorWorkerError,
        report: &mut HeartbeatMonitorFlushReport,
    ) {
        let kind_label = match err {
            MonitorWorkerError::Database(db_err) => format!("{:?}", db_err.kind()),
            MonitorWorkerError::Config(_) => "Config".to_owned(),
            MonitorWorkerError::Retry => "Retry".to_owned(),
            MonitorWorkerError::Entropy => "Entropy".to_owned(),
            MonitorWorkerError::Encoding => "Encoding".to_owned(),
        };
        let now_mono = state.0.clock.monotonic_ms();
        if Self::should_log_rate_limited(&self.last_error_log_ms, now_mono) {
            state.0.log.warn(
                "heartbeat_monitor_eval_failed",
                &[("kind", Logged::Text(&kind_label)), ("transient", Logged::Flag(false))],
            );
        }
        report.dropped_errors = report.dropped_errors.saturating_add(1);
        self.dropped_errors_total.fetch_add(1, Ordering::Release);
    }

    /// Drains up to `batch_max` queued heartbeat monitor items sequentially on one pool connection
    /// (`MT-23`, `MT-131.3`, `AL-10`, `AL-15`, `Q-108`).
    ///
    /// Transient database errors (`ErrorKind::Unavailable`) leave the current item at the head of the queue
    /// for idempotent retry (`AL-4.3`) and return `Err`. Non-transient errors log a rate-limited warning
    /// (zero endpoint text) and advance past the item so it never head-of-line blocks the queue.
    ///
    /// # Errors
    ///
    /// Transient [`MonitorWorkerError::Database`] (`ErrorKind::Unavailable`) so the periodic worker backs off.
    pub async fn flush_once(&self, state: &AppState) -> Result<HeartbeatMonitorFlushReport, MonitorWorkerError> {
        let _guard = self.flush_gate.lock().await;
        let mut report = HeartbeatMonitorFlushReport::default();
        let disk_policy = MonitorPolicyConfig::for_kind(MonitorKind::DiskSpace);
        let pending_reboot_policy = pending_reboot_policy_config(state.0.bounds.pending_reboot_threshold_ms);

        for _ in 0..self.batch_max {
            let Some((seq, item)) = self.peek_front() else {
                break;
            };

            let mut item_skipped_inactive = false;
            let mut item_dropped_error = false;
            for finding in &item.disk_findings {
                let req = MonitorEvalRequest {
                    device_id: Some(item.device_id.clone()),
                    site_id: None,
                    kind: MonitorKind::DiskSpace.as_str().to_owned(),
                    dedup_key: finding.dedup_key.clone(),
                    config: disk_policy,
                    observation: MonitorObservation {
                        observed_at_ms: item.observed_at_ms,
                        observation_key: Some(item.observation_key.clone()),
                        verdict: finding.verdict.clone(),
                    },
                    actor: MonitorEventActor::Device(item.device_id.clone()),
                    last_detail_override: None,
                };
                let now_ms = state.0.wall.now_ms();
                match evaluate_and_commit_monitor(state, &item.tenant_id, &req, now_ms).await {
                    Ok(MonitorCommitResult::SkippedInactive) => {
                        report.evaluations_skipped_inactive = report.evaluations_skipped_inactive.saturating_add(1);
                        self.skipped_inactive_total.fetch_add(1, Ordering::Release);
                        item_skipped_inactive = true;
                        break;
                    }
                    Ok(MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. }) => {
                        report.evaluations_applied = report.evaluations_applied.saturating_add(1);
                        self.applied_total.fetch_add(1, Ordering::Release);
                    }
                    Ok(MonitorCommitResult::Evaluated { .. }) => {
                        report.evaluations_ignored = report.evaluations_ignored.saturating_add(1);
                        self.ignored_total.fetch_add(1, Ordering::Release);
                    }
                    Err(MonitorWorkerError::Database(err)) if err.kind() == ErrorKind::Unavailable => {
                        self.transient_errors_total.fetch_add(1, Ordering::Release);
                        return Err(MonitorWorkerError::Database(err));
                    }
                    Err(err) => {
                        self.record_non_transient_eval_error(state, &err, &mut report);
                        item_dropped_error = true;
                        break;
                    }
                }
            }

            if !item_skipped_inactive && let Some(pending_reboot) = item.pending_reboot {
                let now_ms = state.0.wall.now_ms();
                match evaluate_and_commit_pending_reboot(
                    state,
                    &item.tenant_id,
                    &item.device_id,
                    pending_reboot,
                    item.observed_at_ms,
                    &item.observation_key,
                    pending_reboot_policy,
                    now_ms,
                )
                .await
                {
                    Ok(MonitorCommitResult::SkippedInactive) => {
                        report.evaluations_skipped_inactive = report.evaluations_skipped_inactive.saturating_add(1);
                        self.skipped_inactive_total.fetch_add(1, Ordering::Release);
                    }
                    Ok(MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, .. }) => {
                        report.evaluations_applied = report.evaluations_applied.saturating_add(1);
                        self.applied_total.fetch_add(1, Ordering::Release);
                    }
                    Ok(MonitorCommitResult::Evaluated { .. }) => {
                        report.evaluations_ignored = report.evaluations_ignored.saturating_add(1);
                        self.ignored_total.fetch_add(1, Ordering::Release);
                    }
                    Err(MonitorWorkerError::Database(err)) if err.kind() == ErrorKind::Unavailable => {
                        self.transient_errors_total.fetch_add(1, Ordering::Release);
                        return Err(MonitorWorkerError::Database(err));
                    }
                    Err(err) => {
                        self.record_non_transient_eval_error(state, &err, &mut report);
                        item_dropped_error = true;
                    }
                }
            }

            self.ack_up_to(seq);
            if !item_dropped_error {
                report.heartbeats_processed = report.heartbeats_processed.saturating_add(1);
                self.processed_total.fetch_add(1, Ordering::Release);
            }
        }

        report.truncated = self.pending_len() > 0;
        Ok(report)
    }
}

/// Runs the active server's sequential asynchronous heartbeat monitor worker (`AL-10` `disk_space`, `TM-56`,
/// `Q-108`) until `stop` becomes `true`, then performs one bounded final drain after listeners stop.
pub(crate) async fn run_heartbeat_monitors(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let initial_backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.job_listen_reconnect_max.max(initial_backoff);
    let mut backoff = initial_backoff;
    let mut in_backoff = false;
    let mut retry_at = Instant::now();

    loop {
        if *stop.borrow() {
            break;
        }

        if in_backoff {
            let sleep = tokio::time::sleep_until(retry_at);
            tokio::pin!(sleep);
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                    continue;
                }
                () = &mut sleep => {}
            }
        } else if shared.heartbeat_monitors.pending_len() == 0 {
            tokio::select! {
                biased;
                changed = stop.changed() => {
                    if changed.is_err() || *stop.borrow() {
                        break;
                    }
                    continue;
                }
                () = shared.heartbeat_monitors.wake.notified() => {}
            }
        }

        if *stop.borrow() {
            break;
        }

        match shared.heartbeat_monitors.flush_once(&state).await {
            Ok(report) => {
                backoff = initial_backoff;
                in_backoff = false;
                if report.truncated {
                    tokio::task::yield_now().await;
                }
            }
            Err(error) => {
                let now_mono = shared.clock.monotonic_ms();
                if HeartbeatMonitorIngester::should_log_rate_limited(
                    &shared.heartbeat_monitors.last_error_log_ms,
                    now_mono,
                ) {
                    let kind_label = match &error {
                        MonitorWorkerError::Database(db_err) => format!("{:?}", db_err.kind()),
                        MonitorWorkerError::Config(_) => "Config".to_owned(),
                        MonitorWorkerError::Retry => "Retry".to_owned(),
                        MonitorWorkerError::Entropy => "Entropy".to_owned(),
                        MonitorWorkerError::Encoding => "Encoding".to_owned(),
                    };
                    shared.log.warn(
                        "heartbeat_monitor_eval_failed",
                        &[
                            ("kind", Logged::Text(&kind_label)),
                            ("transient", Logged::Flag(true)),
                            (
                                "pending",
                                Logged::Number(
                                    u64::try_from(shared.heartbeat_monitors.pending_len()).unwrap_or(u64::MAX),
                                ),
                            ),
                        ],
                    );
                }
                in_backoff = true;
                retry_at = Instant::now() + backoff;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }

    // Final drain after listeners stop so recently received heartbeats evaluate cleanly before pool close.
    if shared.heartbeat_monitors.pending_len() > 0 {
        let _ = shared.heartbeat_monitors.flush_once(&state).await;
    }
}

/// Summary of one [`run_stale_monitor_sweep_once`] pass (`AL-8`, `MT-132.3`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct StaleMonitorSweepReport {
    /// Total `(tenant_id, monitor_state_id)` rows claimed from `app.x_due_stale_monitors`.
    pub claimed: u64,
    /// Rows that transitioned (`debouncing -> healthy` or `observation_stale = true` with `stale_marked`).
    pub expired: u64,
    /// Subset of `expired` where an active incident was marked `observation_stale = true`.
    pub marked_stale: u64,
    /// Subset of `expired` where a stale partial debounce reset cleanly to `healthy`.
    pub reset_debouncing: u64,
    /// Rows no longer due at the server wall clock (cleared lease or short 5 s clock-skew backoff).
    pub not_due: u64,
    /// Rows skipped because their tenant was archived or the row vanished before locking.
    pub skipped_inactive: u64,
    /// Per-row database or serialization errors.
    pub errors: u64,
    /// `true` if shutdown was signaled before the pass drained every batch.
    pub stopped: bool,
    /// `true` if the pass stopped at `Bounds::stale_monitor_max_batches_per_pass` with a full last batch.
    pub truncated: bool,
}

/// Process-wide coordinator for the `app.x_due_stale_monitors` background worker (`AL-8`, `MT-132.3`).
pub struct StaleMonitorSweeper {
    sweep_notify: Notify,
    sweeps_completed: AtomicU64,
}

impl fmt::Debug for StaleMonitorSweeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("StaleMonitorSweeper")
            .field("sweeps_completed", &self.sweeps_completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl StaleMonitorSweeper {
    /// Creates initial stale-monitor sweeper coordination state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self { sweep_notify: Notify::new(), sweeps_completed: AtomicU64::new(0) })
    }

    /// Requests an immediate stale-monitor sweep pass. Non-blocking and non-losing.
    pub fn request_sweep(&self) {
        self.sweep_notify.notify_one();
    }

    /// Number of completed sweep passes since process start.
    #[must_use]
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed.load(Ordering::Acquire)
    }
}

enum StaleMonitorStep {
    Expired { marked_stale: bool, reset_debouncing: bool },
    NotDue,
    SkippedInactive,
    Error,
}

fn is_defender_monitor_kind(kind: MonitorKind) -> bool {
    matches!(
        kind,
        MonitorKind::DefenderSignatureAge
            | MonitorKind::DefenderUnauthorizedExclusion
            | MonitorKind::DefenderManagedElsewhere
            | MonitorKind::DefenderOff
            | MonitorKind::DefenderTamperProtection
            | MonitorKind::DefenderServerUndeclared
    )
}

async fn config_for_stale_expiry(
    tx: &mut TenantTx,
    state: &Shared,
    record: &MonitorStateRecord,
) -> MonitorPolicyConfig {
    let Some(kind) = MonitorKind::parse(&record.kind) else {
        return MonitorPolicyConfig::for_kind(MonitorKind::DiskSpace);
    };
    if is_defender_monitor_kind(kind)
        && let Some(device_id) = &record.device_id
        && let Ok(Some(delivery)) = tx.device_policy_delivery_state(device_id).await
    {
        let drift =
            drift_minutes_from_compiled(delivery.compiled.as_ref(), device_id, state.builtins.drift_interval_minutes);
        return MonitorPolicyConfig::for_kind_with_defender_drift(kind, drift);
    }
    MonitorPolicyConfig::for_kind(kind)
}

async fn expire_one_stale_monitor(state: &Shared, claimed: &Claimed) -> StaleMonitorStep {
    let Ok(scope) = TenantScope::for_claimed(claimed) else {
        return StaleMonitorStep::Error;
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        state.log.warn("stale_monitor_sweep_failed", &[("stage", Logged::Text("begin"))]);
        return StaleMonitorStep::Error;
    };

    // Place 8 (Hold::Shared): skip archived or deleted tenants (`MT-7`, `MT-131`).
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return StaleMonitorStep::SkippedInactive;
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return StaleMonitorStep::Error;
        }
    }

    // Place 13 (MonitorState, FOR NO KEY UPDATE).
    let record = match tx.lock_monitor_state_by_id(&claimed.id).await {
        Ok(Some(row)) => row,
        Ok(None) => {
            let _ = tx.rollback().await;
            return StaleMonitorStep::SkippedInactive;
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return StaleMonitorStep::Error;
        }
    };

    let snapshot = snapshot_from_record(&record);
    let config = config_for_stale_expiry(&mut tx, state, &record).await;
    let now_ms = state.wall.now_ms();

    let output = match expire_stale_monitor(scope.tenant(), &record.dedup_key, &config, &snapshot, now_ms) {
        Ok(out) => out,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("stage", Logged::Text("config"))]);
            return StaleMonitorStep::Error;
        }
    };

    if output.outcome != EvalOutcome::Applied {
        // If `stale_due_at_ms` is still set, PG `now()` was ahead of Rust `now_ms`; apply a short 5 s backoff
        // lease so the sweeper does not tight-loop (`MT-131.3`). Otherwise clear any leftover lease.
        let next_lease = snapshot.stale_due_at_ms.map(|_| now_ms.saturating_add(CLOCK_SKEW_LEASE_BACKOFF_MS));
        let write = write_from_snapshot(
            &record,
            &snapshot,
            record.device_id.clone(),
            record.site_id.clone(),
            record.last_detail_json.clone(),
            next_lease,
            now_ms,
        );
        if let Err(error) = tx.save_monitor_state(&write, true).await {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return StaleMonitorStep::Error;
        }
        if let Err(error) = tx.commit().await {
            state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return StaleMonitorStep::Error;
        }
        return StaleMonitorStep::NotDue;
    }

    let event_writes = match event_writes_from_planned(&output.events, &MonitorEventActor::System) {
        Ok(events) => events,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("stage", Logged::Text("encode_events"))]);
            return StaleMonitorStep::Error;
        }
    };

    let marked_stale = matches!(output.alert_mutation, AlertMutation::UpdateActive { observation_stale: true, .. });
    let reset_debouncing = record.phase == MonitorPhase::Debouncing && output.next.phase == MonitorPhase::Healthy;

    let transition = match transition_from_mutation(
        &output.alert_mutation,
        record.device_id.as_ref(),
        record.site_id.as_ref(),
        &record.kind,
        &record.dedup_key,
    ) {
        Ok(t) => t,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("stale_monitor_sweep_failed", &[("stage", Logged::Text("encode_transition"))]);
            return StaleMonitorStep::Error;
        }
    };

    if let Some(transition) = transition
        && let Err(error) = tx.apply_alert_transition(&transition, &event_writes, now_ms).await
    {
        let _ = tx.rollback().await;
        state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return StaleMonitorStep::Error;
    }

    let write = write_from_snapshot(
        &record,
        &output.next,
        record.device_id.clone(),
        record.site_id.clone(),
        record.last_detail_json.clone(),
        None,
        now_ms,
    );
    if let Err(error) = tx.save_monitor_state(&write, true).await {
        let _ = tx.rollback().await;
        state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return StaleMonitorStep::Error;
    }
    if let Err(error) = tx.commit().await {
        state.log.warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return StaleMonitorStep::Error;
    }

    StaleMonitorStep::Expired { marked_stale, reset_debouncing }
}

/// Runs one bounded cross-tenant stale-monitor expiry pass over `app.x_due_stale_monitors` (`AL-8`, `MT-132.3`).
///
/// # Errors
///
/// A database error from `app.x_due_stale_monitors`. Per-row errors are logged, counted in
/// [`StaleMonitorSweepReport::errors`], and skipped so one failing row never stalls others.
pub(crate) async fn run_stale_monitor_sweep_once(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<StaleMonitorSweepReport, ownrmm_db::Error> {
    let mut report = StaleMonitorSweepReport::default();

    let batch_limit = state.bounds.stale_monitor_batch_limit.clamp(1, 500);
    let batch_cap = usize::try_from(batch_limit).unwrap_or(100);
    let max_batches = state.bounds.stale_monitor_max_batches_per_pass.max(1);

    for batch_idx in 0..max_batches {
        if *stop.borrow() {
            report.stopped = true;
            break;
        }
        let due = cross_tenant::due_stale_monitors(&state.db, batch_limit).await?;
        let batch_len = due.len();
        report.claimed = report.claimed.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));

        for claimed in &due {
            if *stop.borrow() {
                report.stopped = true;
                break;
            }
            match expire_one_stale_monitor(state, claimed).await {
                StaleMonitorStep::Expired { marked_stale, reset_debouncing } => {
                    report.expired = report.expired.saturating_add(1);
                    if marked_stale {
                        report.marked_stale = report.marked_stale.saturating_add(1);
                    }
                    if reset_debouncing {
                        report.reset_debouncing = report.reset_debouncing.saturating_add(1);
                    }
                }
                StaleMonitorStep::NotDue => {
                    report.not_due = report.not_due.saturating_add(1);
                }
                StaleMonitorStep::SkippedInactive => {
                    report.skipped_inactive = report.skipped_inactive.saturating_add(1);
                }
                StaleMonitorStep::Error => {
                    report.errors = report.errors.saturating_add(1);
                }
            }
        }

        if report.stopped {
            break;
        }
        if batch_len < batch_cap {
            break;
        }
        if batch_idx + 1 == max_batches {
            report.truncated = true;
        }
    }

    if report.expired > 0 || report.errors > 0 {
        state.log.info(
            "stale_monitor_sweep",
            &[
                ("claimed", Logged::Number(report.claimed)),
                ("expired", Logged::Number(report.expired)),
                ("marked_stale", Logged::Number(report.marked_stale)),
                ("reset_debouncing", Logged::Number(report.reset_debouncing)),
                ("errors", Logged::Number(report.errors)),
            ],
        );
    }

    if !report.stopped {
        state.stale_monitors.sweeps_completed.fetch_add(1, Ordering::AcqRel);
    }
    Ok(report)
}

/// Runs the active server's sequential stale-monitor expiry loop until `stop` becomes `true` (`AL-8`, `MT-132.3`).
pub(crate) async fn run_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let initial_backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.stale_monitor_sweep_interval.max(initial_backoff);
    let mut backoff = initial_backoff;
    let mut next_tick = Instant::now() + shared.bounds.stale_monitor_sweep_interval;

    loop {
        if *stop.borrow() {
            return;
        }

        let sleep = tokio::time::sleep_until(next_tick);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            () = shared.stale_monitors.sweep_notify.notified() => {}
            () = &mut sleep => {}
        }

        if *stop.borrow() {
            return;
        }

        let stop_for_pass = stop.clone();
        let result = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            res = run_stale_monitor_sweep_once(shared, &stop_for_pass) => res,
        };

        match result {
            Ok(report) => {
                if report.stopped || *stop.borrow() {
                    return;
                }
                backoff = initial_backoff;
                if report.truncated && report.expired > 0 && report.errors == 0 {
                    tokio::task::yield_now().await;
                    next_tick = Instant::now();
                } else {
                    next_tick = Instant::now() + shared.bounds.stale_monitor_sweep_interval;
                }
            }
            Err(error) => {
                shared
                    .log
                    .warn("stale_monitor_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                next_tick = Instant::now() + backoff;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }
}

// =========================================================================================================
// Site-grouped `device_offline` worker (`AL-17`, `MT-131.3`, `MT-132.2`, `Q-107`)
// =========================================================================================================

/// Summary of one [`run_site_offline_sweep_once`] pass (`AL-17`, `MT-132.2`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SiteOfflineSweepReport {
    /// Total `(tenant_id, site_id)` rows claimed from `app.x_due_offline_sites`.
    pub claimed: u64,
    /// Sites whose incident or offline membership state transitioned.
    pub updated: u64,
    /// Subset of `updated` where a site incident opened or reopened.
    pub opened: u64,
    /// Subset of `updated` where a site incident resolved.
    pub resolved: u64,
    /// Sites claimed by PostgreSQL `now()` where Rust `wall` saw no state change (5 s clock-skew backoff).
    pub not_due: u64,
    /// Sites skipped because the tenant was archived or the site vanished before locking.
    pub skipped_inactive: u64,
    /// Per-site database, entropy, or encoding errors.
    pub errors: u64,
    /// `true` if shutdown was signaled before the pass drained every batch.
    pub stopped: bool,
    /// `true` if the pass stopped at `Bounds::site_offline_max_batches_per_pass` with a full last batch.
    pub truncated: bool,
}

/// Process-wide coordinator for the `app.x_due_offline_sites` background worker (`AL-17`, `MT-132.2`).
pub struct SiteOfflineSweeper {
    sweep_notify: Notify,
    sweeps_completed: AtomicU64,
}

impl fmt::Debug for SiteOfflineSweeper {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SiteOfflineSweeper")
            .field("sweeps_completed", &self.sweeps_completed.load(Ordering::Acquire))
            .finish_non_exhaustive()
    }
}

impl SiteOfflineSweeper {
    /// Creates initial site-offline sweeper coordination state.
    #[must_use]
    pub fn new() -> Arc<Self> {
        Arc::new(Self { sweep_notify: Notify::new(), sweeps_completed: AtomicU64::new(0) })
    }

    /// Requests an immediate site-offline sweep pass. Non-blocking and non-losing.
    pub fn request_sweep(&self) {
        self.sweep_notify.notify_one();
    }

    /// Number of completed site-offline sweep passes since process start.
    #[must_use]
    pub fn sweeps_completed(&self) -> u64 {
        self.sweeps_completed.load(Ordering::Acquire)
    }
}

enum SiteOfflineStep {
    Updated { opened: bool, resolved: bool },
    NotDue,
    SkippedInactive,
    Error,
}

enum SiteOfflineAttempt {
    Done(SiteOfflineStep),
    NeedsSecondPassAfterRecovery,
}

/// Reads the canonical `"first_offline_at_ms"` integer field from `monitor_states.last_detail` so active
/// site-offline incidents preserve their initial outage timestamp across membership updates (`AL-17.4`).
fn extract_first_offline_at_ms(last_detail_json: &str) -> Option<u64> {
    let parsed = json::parse(last_detail_json.as_bytes(), 262_144).ok()?;
    let Value::Object(map) = parsed else {
        return None;
    };
    let Value::Int(ts) = map.get("first_offline_at_ms")? else {
        return None;
    };
    u64::try_from(*ts).ok()
}

fn detail_json_for_site_offline(mutation: &AlertMutation, fallback: &str) -> Result<String, MonitorWorkerError> {
    match mutation {
        AlertMutation::Open { detail, .. }
        | AlertMutation::Reopen { detail, .. }
        | AlertMutation::UpdateActive { detail: Some(detail), .. } => canonical_object_json(detail),
        AlertMutation::None | AlertMutation::UpdateActive { detail: None, .. } | AlertMutation::Resolve { .. } => {
            Ok(fallback.to_owned())
        }
    }
}

/// Evaluates `WU-99` / `AL-21.2`–`AL-21.3` site-grouped maintenance silence across all currently offline
/// devices in bounded chunks (`<= 16`), short-circuiting immediately on the first unsilenced device (`AL-21.5`).
async fn compute_site_patch_silence_until(
    tx: &mut ownrmm_db::TenantTx,
    offline_devices: &[(Id, u64)],
    now_ms: u64,
) -> Result<Option<u64>, ownrmm_db::Error> {
    if offline_devices.is_empty() {
        return Ok(None);
    }
    let ids: Vec<Id> = offline_devices.iter().map(|(id, _)| id.clone()).collect();
    let mut min_end: Option<u64> = None;
    for chunk in ids.chunks(SITE_OFFLINE_PATCH_SILENCE_CHUNK_SIZE) {
        let rows = tx.load_device_patch_silence_rows(chunk).await?;
        if rows.len() != chunk.len() {
            return Ok(None);
        }
        for row in &rows {
            let Some(end_ms) = evaluate_device_patch_silence(row, now_ms) else {
                return Ok(None);
            };
            min_end = Some(min_end.map_or(end_ms, |cur| cur.min(end_ms)));
        }
    }
    Ok(min_end)
}

/// Executes one site-offline reconciliation transaction obeying `MT-131.3` lock order:
/// `Tenant (8, S) -> Site (13, E, FOR NO KEY UPDATE) -> MonitorState (13, E) -> Alert (13, E) -> SiteOfflineMember (13, E)`.
///
/// When both newly offline and newly recovered devices appear in the same tick, commits recovery membership
/// closure in a first short transaction (holding a 5 s temporary site lease) and returns
/// [`SiteOfflineAttempt::NeedsSecondPassAfterRecovery`] so the caller immediately runs a second transaction
/// for the upsert and alert transition without taking `Place::SiteOfflineMember` batch locks twice in one tx.
#[expect(clippy::too_many_lines, reason = "single MT-131.3 lock-ordered reconciliation transaction")]
async fn reconcile_one_offline_site_once(
    state: &Shared,
    claimed: &Claimed,
    config: &SiteOfflineConfig,
) -> SiteOfflineAttempt {
    let Ok(scope) = TenantScope::for_claimed(claimed) else {
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    };
    let Ok(mut tx) = scope.begin(&state.db).await else {
        state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("begin"))]);
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    };

    // Place 8 (Tenant, Hold::Shared): skip archived or deleted tenants (`MT-7`, `MT-131.3`).
    match tx.lock_tenant(Hold::Shared).await {
        Ok(Some(false)) => {}
        Ok(Some(true) | None) => {
            let _ = tx.rollback().await;
            return SiteOfflineAttempt::Done(SiteOfflineStep::SkippedInactive);
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    }

    // Place 13 (Site, Hold::Exclusive, FOR NO KEY UPDATE): clear `site_offline_lease_until = NULL` so the
    // 60 s coalescing window stays responsive; if Rust `wall` sees no work or flapping-with-zero-members
    // keeps SQL Condition 3a true, we set a 5 s backoff before commit without strengthening the lock (`MT-131.3`).
    match tx.lock_site_for_offline_check(&claimed.id, None).await {
        Ok(true) => {}
        Ok(false) => {
            let _ = tx.rollback().await;
            return SiteOfflineAttempt::Done(SiteOfflineStep::SkippedInactive);
        }
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    }

    let (device_rows, active_member_vec) = match tx.list_site_devices_for_offline(&claimed.id).await {
        Ok(pair) => pair,
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };
    let device_inputs: Vec<SiteOfflineDeviceInput> = device_rows
        .into_iter()
        .map(|row| SiteOfflineDeviceInput {
            device_id: row.device_id,
            last_seen_at_ms: row.last_seen_ms,
            revoked: row.revoked,
            agent_removed: row.agent_removed,
        })
        .collect();
    let active_members: BTreeSet<Id> = active_member_vec.into_iter().collect();

    let dedup_key = format!("device_offline:site:{}", claimed.id);
    // Place 13 (MonitorState, Hold::Exclusive, FOR NO KEY UPDATE).
    let mut existing_record = match tx.lock_monitor_state_by_key(&dedup_key).await {
        Ok(row) => row,
        Err(error) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };

    // Place 13 (`MT-131.3`, `AL-17.2`): whenever an active site incident exists, lock its `app.alerts` row
    // (`FOR NO KEY UPDATE`) BEFORE calling `evaluate_site_offline` so live `delivery_watermark_seq`,
    // `notify_due_at`, `detail->>'offline_device_count'`, and the latest `opened`/`reopened` event metadata
    // are read atomically against Stage 1 `fanout_alert_deliveries`.
    let persisted_offline_count = if let Some(record) = existing_record.as_mut()
        && record.alert_id.is_some()
    {
        match tx.lock_site_offline_incident(record).await {
            Ok(count) => count,
            Err(error) => {
                let _ = tx.rollback().await;
                state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
            }
        }
    } else {
        None
    };

    let snapshot = existing_record.as_ref().map_or_else(MonitorSnapshot::new, snapshot_from_record);
    let first_offline_at_ms = if snapshot.alert_id.is_some() {
        existing_record.as_ref().and_then(|r| extract_first_offline_at_ms(&r.last_detail_json))
    } else {
        None
    };
    let now_ms = state.wall.now_ms();

    let site_eval = match evaluate_site_offline(
        scope.tenant(),
        &claimed.id,
        config,
        &snapshot,
        &device_inputs,
        &active_members,
        first_offline_at_ms,
        persisted_offline_count,
        now_ms,
    ) {
        Ok(res) => res,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("config"))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };

    let membership_changed = !site_eval.newly_offline.is_empty() || !site_eval.newly_recovered.is_empty();
    let state_changed = site_eval.eval.next.phase != snapshot.phase
        || site_eval.eval.next.flapping != snapshot.flapping
        || site_eval.eval.next.alert_id != snapshot.alert_id
        || site_eval.eval.next.flap_stable_since_ms != snapshot.flap_stable_since_ms
        || !site_eval.eval.events.is_empty();
    let has_work = site_eval.eval.outcome == EvalOutcome::Applied && (membership_changed || state_changed);

    if !has_work {
        // PostgreSQL `now()` was ahead of Rust `wall`, or a flapping-healthy site is waiting for `flap_clear_ms`;
        // apply a 5 s backoff lease on the already-locked `Site` row so the sweeper does not tight-loop (`MT-131.3`).
        let backoff_until = now_ms.saturating_add(CLOCK_SKEW_LEASE_BACKOFF_MS);
        if let Err(error) = tx.lock_site_for_offline_check(&claimed.id, Some(backoff_until)).await {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
        if let Err(error) = tx.commit().await {
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
        return SiteOfflineAttempt::Done(SiteOfflineStep::NotDue);
    }

    // Simultaneous drop + recovery in the same tick: close recovered members in tx 1 under a short 5 s lease
    // (taking `Place::SiteOfflineMember` batch once), then immediately run tx 2 for the upsert + alert transition.
    if !site_eval.newly_offline.is_empty()
        && !site_eval.newly_recovered.is_empty()
        && let Some(target_alert) = snapshot.alert_id.as_ref().or(snapshot.last_resolved_alert_id.as_ref())
    {
        let temp_lease = now_ms.saturating_add(CLOCK_SKEW_LEASE_BACKOFF_MS);
        if let Err(error) = tx.lock_site_for_offline_check(&claimed.id, Some(temp_lease)).await {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
        if let Err(error) =
            tx.mark_site_offline_members_recovered(target_alert, &site_eval.newly_recovered, now_ms).await
        {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
        if let Err(error) = tx.commit().await {
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
        return SiteOfflineAttempt::NeedsSecondPassAfterRecovery;
    }

    // Ensure `MonitorState` row exists and is locked at Place 13 strictly before `Place::Alert` (`MT-131.3`).
    let record = match existing_record {
        Some(row) => row,
        None => {
            let Ok(seed_id) = new_id() else {
                let _ = tx.rollback().await;
                state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("entropy"))]);
                return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
            };
            match tx
                .ensure_and_lock_monitor_state(
                    &seed_id,
                    None,
                    Some(&claimed.id),
                    MonitorKind::DeviceOffline.as_str(),
                    &dedup_key,
                    now_ms,
                )
                .await
            {
                Ok(row) => row,
                Err(error) => {
                    let _ = tx.rollback().await;
                    state
                        .log
                        .warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                    return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
                }
            }
        }
    };

    let event_writes = match event_writes_from_planned(&site_eval.eval.events, &MonitorEventActor::System) {
        Ok(events) => events,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("encode_events"))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };

    let opened = matches!(site_eval.eval.alert_mutation, AlertMutation::Open { .. } | AlertMutation::Reopen { .. });
    let resolved = matches!(site_eval.eval.alert_mutation, AlertMutation::Resolve { .. });

    // Place 13 (Alert, Hold::Exclusive, FOR NO KEY UPDATE).
    let transition = match transition_from_mutation(
        &site_eval.eval.alert_mutation,
        None,
        Some(&claimed.id),
        MonitorKind::DeviceOffline.as_str(),
        &dedup_key,
    ) {
        Ok(t) => t,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("encode_transition"))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };
    if let Some(transition) = transition
        && let Err(error) = tx.apply_alert_transition(&transition, &event_writes, now_ms).await
    {
        let _ = tx.rollback().await;
        state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    }

    // Planned patch maintenance silencing (`WU-99`, `AL-21.1`–`AL-21.5`): runs strictly after Pass 1 of
    // `NeedsSecondPassAfterRecovery` and under the already-held `Place::Alert` exclusive lock.
    let mut wake_fanout = false;
    match &site_eval.eval.alert_mutation {
        AlertMutation::Open { alert_id, flapping, .. } | AlertMutation::Reopen { alert_id, flapping, .. } => {
            if *flapping {
                wake_fanout = true;
            } else {
                let site_silence_until_ms =
                    match compute_site_patch_silence_until(&mut tx, &site_eval.offline_devices, now_ms).await {
                        Ok(val) => val,
                        Err(error) => {
                            let _ = tx.rollback().await;
                            state.log.warn(
                                "site_offline_sweep_failed",
                                &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                            );
                            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
                        }
                    };
                if site_silence_until_ms.is_some() {
                    let coalesce_floor = Some(now_ms.saturating_add(config.coalesce_ms));
                    let open_seq = site_eval.eval.next.last_event_seq;
                    match tx
                        .update_site_offline_maintenance_silence(
                            alert_id,
                            site_silence_until_ms,
                            coalesce_floor,
                            open_seq,
                            now_ms,
                        )
                        .await
                    {
                        Ok(due) => wake_fanout = due.is_some_and(|ts| ts <= now_ms),
                        Err(error) => {
                            let _ = tx.rollback().await;
                            state.log.warn(
                                "site_offline_sweep_failed",
                                &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                            );
                            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
                        }
                    }
                }
            }
        }
        AlertMutation::UpdateActive { alert_id, flapping, schedule_notify_at_ms, .. } => {
            if *flapping || schedule_notify_at_ms.is_some() {
                wake_fanout = schedule_notify_at_ms.is_some_and(|ts| ts <= now_ms) || *flapping;
            } else if record.alert_opened_or_reopened_notify_eligible
                && record.alert_delivery_watermark_seq < record.alert_opened_or_reopened_seq
            {
                let site_silence_until_ms =
                    match compute_site_patch_silence_until(&mut tx, &site_eval.offline_devices, now_ms).await {
                        Ok(val) => val,
                        Err(error) => {
                            let _ = tx.rollback().await;
                            state.log.warn(
                                "site_offline_sweep_failed",
                                &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                            );
                            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
                        }
                    };
                if site_silence_until_ms.is_some() || record.alert_maintenance_silenced_until_ms.is_some() {
                    match tx
                        .update_site_offline_maintenance_silence(
                            alert_id,
                            site_silence_until_ms,
                            record.alert_opened_or_reopened_notify_after_ms,
                            record.alert_opened_or_reopened_seq,
                            now_ms,
                        )
                        .await
                    {
                        Ok(due) => wake_fanout = due.is_some_and(|ts| ts <= now_ms),
                        Err(error) => {
                            let _ = tx.rollback().await;
                            state.log.warn(
                                "site_offline_sweep_failed",
                                &[("kind", Logged::Text(&format!("{:?}", error.kind())))],
                            );
                            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
                        }
                    }
                }
            }
        }
        AlertMutation::Resolve { schedule_notify_at_ms, clear_notify, .. } => {
            wake_fanout = !*clear_notify && schedule_notify_at_ms.is_some_and(|ts| ts <= now_ms);
        }
        AlertMutation::None => {}
    }

    // Place 13 (SiteOfflineMember, Hold::Exclusive batch — strictly after Alert, at most one batch call per tx).
    if !site_eval.newly_offline.is_empty()
        && let Some(alert_id) = site_eval.eval.next.alert_id.as_ref()
    {
        let mut upserts = Vec::with_capacity(site_eval.newly_offline.len());
        for (device_id, last_seen_ms) in &site_eval.newly_offline {
            let Ok(row_id) = new_id() else {
                let _ = tx.rollback().await;
                state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("entropy"))]);
                return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
            };
            upserts.push(SiteOfflineMemberUpsert { row_id, device_id: device_id.clone(), last_seen_ms: *last_seen_ms });
        }
        if let Err(error) = tx.upsert_site_offline_members(alert_id, &claimed.id, &upserts, now_ms).await {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    } else if !site_eval.newly_recovered.is_empty()
        && let Some(target_alert) = site_eval
            .eval
            .next
            .alert_id
            .as_ref()
            .or(record.alert_id.as_ref())
            .or(record.last_resolved_alert_id.as_ref())
        && let Err(error) =
            tx.mark_site_offline_members_recovered(target_alert, &site_eval.newly_recovered, now_ms).await
    {
        let _ = tx.rollback().await;
        state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    }

    // Persist already-locked `monitor_states` row with `stale_due_at_ms = None` (`AL-17.3`: `device_offline` is
    // server-driven via `x_due_offline_sites` and is never marked observation-stale by `x_due_stale_monitors`).
    let mut next_snapshot = site_eval.eval.next;
    next_snapshot.stale_due_at_ms = None;
    let last_detail_json = match detail_json_for_site_offline(&site_eval.eval.alert_mutation, &record.last_detail_json)
    {
        Ok(raw) => raw,
        Err(_) => {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("stage", Logged::Text("encode_detail"))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    };
    let state_write =
        write_from_snapshot(&record, &next_snapshot, None, Some(claimed.id.clone()), last_detail_json, None, now_ms);
    if let Err(error) = tx.save_monitor_state(&state_write, true).await {
        let _ = tx.rollback().await;
        state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    }

    // If the site is flapping with 0 active members, SQL Condition 3a (`a.state <> 'resolved' AND NOT EXISTS
    // active members`) remains true until `flap_clear_ms`; set a 5 s backoff lease so the same sweep pass does
    // not immediately re-claim this site in the next batch while keeping periodic checks responsive.
    if next_snapshot.flapping && site_eval.offline_devices.is_empty() {
        let backoff_until = now_ms.saturating_add(CLOCK_SKEW_LEASE_BACKOFF_MS);
        if let Err(error) = tx.lock_site_for_offline_check(&claimed.id, Some(backoff_until)).await {
            let _ = tx.rollback().await;
            state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
            return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
        }
    }

    if let Err(error) = tx.commit().await {
        state.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
        return SiteOfflineAttempt::Done(SiteOfflineStep::Error);
    }

    if wake_fanout {
        state.delivery.request_fanout();
    }

    SiteOfflineAttempt::Done(SiteOfflineStep::Updated { opened, resolved })
}

async fn reconcile_one_offline_site(state: &Shared, claimed: &Claimed) -> SiteOfflineStep {
    let config = SiteOfflineConfig::default();
    for _ in 0..2 {
        match reconcile_one_offline_site_once(state, claimed, &config).await {
            SiteOfflineAttempt::Done(step) => return step,
            SiteOfflineAttempt::NeedsSecondPassAfterRecovery => {}
        }
    }
    SiteOfflineStep::Updated { opened: false, resolved: false }
}

/// Runs one bounded cross-tenant site-offline sweep pass over `app.x_due_offline_sites` (`AL-17`, `MT-132.2`).
///
/// # Errors
///
/// A database error from `app.x_due_offline_sites`. Per-site errors are logged, counted in
/// [`SiteOfflineSweepReport::errors`], and skipped so one failing site never stalls others.
pub(crate) async fn run_site_offline_sweep_once(
    state: &Shared,
    stop: &watch::Receiver<bool>,
) -> Result<SiteOfflineSweepReport, ownrmm_db::Error> {
    let mut report = SiteOfflineSweepReport::default();

    let batch_limit = state.bounds.site_offline_batch_limit.clamp(1, 500);
    let batch_cap = usize::try_from(batch_limit).unwrap_or(100);
    let max_batches = state.bounds.site_offline_max_batches_per_pass.max(1);

    for batch_idx in 0..max_batches {
        if *stop.borrow() {
            report.stopped = true;
            break;
        }
        let due = cross_tenant::due_offline_sites(&state.db, batch_limit).await?;
        let batch_len = due.len();
        report.claimed = report.claimed.saturating_add(u64::try_from(batch_len).unwrap_or(u64::MAX));

        for claimed in &due {
            if *stop.borrow() {
                report.stopped = true;
                break;
            }
            match reconcile_one_offline_site(state, claimed).await {
                SiteOfflineStep::Updated { opened, resolved } => {
                    report.updated = report.updated.saturating_add(1);
                    if opened {
                        report.opened = report.opened.saturating_add(1);
                    }
                    if resolved {
                        report.resolved = report.resolved.saturating_add(1);
                    }
                }
                SiteOfflineStep::NotDue => {
                    report.not_due = report.not_due.saturating_add(1);
                }
                SiteOfflineStep::SkippedInactive => {
                    report.skipped_inactive = report.skipped_inactive.saturating_add(1);
                }
                SiteOfflineStep::Error => {
                    report.errors = report.errors.saturating_add(1);
                }
            }
        }

        if report.stopped {
            break;
        }
        if batch_len < batch_cap {
            break;
        }
        if batch_idx + 1 == max_batches {
            report.truncated = true;
        }
    }

    if report.updated > 0 || report.errors > 0 {
        state.log.info(
            "site_offline_sweep",
            &[
                ("claimed", Logged::Number(report.claimed)),
                ("updated", Logged::Number(report.updated)),
                ("opened", Logged::Number(report.opened)),
                ("resolved", Logged::Number(report.resolved)),
                ("errors", Logged::Number(report.errors)),
            ],
        );
    }

    if !report.stopped {
        state.site_offline.sweeps_completed.fetch_add(1, Ordering::AcqRel);
    }
    Ok(report)
}

/// Runs the active server's sequential site-grouped `device_offline` loop until `stop` becomes `true`
/// (`AL-17`, `MT-132.2`, `TM-56`).
pub(crate) async fn run_site_offline_periodic(state: AppState, mut stop: watch::Receiver<bool>) {
    let shared = &state.0;
    let initial_backoff = shared.bounds.job_listen_reconnect_initial;
    let max_backoff = shared.bounds.site_offline_sweep_interval.max(initial_backoff);
    let mut backoff = initial_backoff;
    let mut next_tick = Instant::now() + shared.bounds.site_offline_sweep_interval;

    loop {
        if *stop.borrow() {
            return;
        }
        let sleep = tokio::time::sleep_until(next_tick);
        tokio::pin!(sleep);
        tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            () = shared.site_offline.sweep_notify.notified() => {}
            () = &mut sleep => {}
        }

        if *stop.borrow() {
            return;
        }

        let stop_for_pass = stop.clone();
        let result = tokio::select! {
            biased;
            changed = stop.changed() => {
                if changed.is_err() || *stop.borrow() {
                    return;
                }
                continue;
            }
            res = run_site_offline_sweep_once(shared, &stop_for_pass) => res,
        };

        match result {
            Ok(report) => {
                if report.stopped || *stop.borrow() {
                    return;
                }
                backoff = initial_backoff;
                if report.truncated && report.updated > 0 && report.errors == 0 {
                    tokio::task::yield_now().await;
                    next_tick = Instant::now();
                } else {
                    next_tick = Instant::now() + shared.bounds.site_offline_sweep_interval;
                }
            }
            Err(error) => {
                shared.log.warn("site_offline_sweep_failed", &[("kind", Logged::Text(&format!("{:?}", error.kind())))]);
                next_tick = Instant::now() + backoff;
                backoff = backoff.saturating_mul(2).min(max_backoff);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_165_daily_services_matching_requires_the_complete_digest_and_exact_piece() {
        use ownrmm_proto::inventory::{
            Observed, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, split_section,
        };
        let list = (0..400)
            .map(|i| ServiceInfo {
                name: format!("svc{i:03}"),
                display_name: "Example service".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: Some("LocalSystem".to_owned()),
                executable_path: None,
            })
            .collect();
        let payload = InventorySectionData::Services(Box::new(ServicesInventory { services: Observed::ok(list) }));
        let split = |data: &InventorySectionData| {
            split_section(data, 1, 20, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES).expect("split")
        };
        let chunks = split(&payload);
        assert!(chunks.len() > 1);
        let mut daily = InventoryDailyServices { chunk: chunks[0].clone(), cycle_ms: 20 };
        let mut stored = StoredInventorySnapshot {
            section: InventorySection::Services,
            generation: 1,
            section_sha256: daily.chunk.section_sha256,
            collected_at_ms: 10,
            time_source: InventoryTimeSource::ServerEstimate,
            received_at_ms: 11,
            payload,
        };
        assert!(daily_matches(&stored, &daily));
        daily.chunk.total_bytes -= 1;
        assert!(daily.validate().is_ok());
        assert!(!daily_matches(&stored, &daily));
        daily.chunk.total_bytes += 1;
        daily.chunk.data.0[0] ^= 1;
        assert!(!daily_matches(&stored, &daily));
        daily.chunk.data.0[0] ^= 1;
        let InventorySectionData::Services(services) = &mut stored.payload else { panic!() };
        services.services.value.as_mut().expect("list").last_mut().expect("last").state = ServiceState::Stopped;
        let changed = split(&stored.payload);
        assert_eq!(changed[0].total_bytes, daily.chunk.total_bytes);
        assert_eq!(changed[0].data, daily.chunk.data);
        assert_ne!(changed[0].section_sha256, daily.chunk.section_sha256);
        assert!(!daily_matches(&stored, &daily));
    }

    #[test]
    fn al_17_extract_first_offline_at_ms_parses_canonical_detail_and_rejects_malformed() {
        assert_eq!(
            extract_first_offline_at_ms(r#"{"first_offline_at_ms":1700000000000,"offline_device_count":3}"#),
            Some(1_700_000_000_000)
        );
        assert_eq!(extract_first_offline_at_ms(r#"{"first_offline_at_ms":0}"#), Some(0));
        assert_eq!(extract_first_offline_at_ms(r#"{"first_offline_at_ms":-1}"#), None);
        assert_eq!(extract_first_offline_at_ms(r#"{"first_offline_at_ms":"123"}"#), None);
        assert_eq!(extract_first_offline_at_ms(r#"{}"#), None);
        assert_eq!(extract_first_offline_at_ms("not json"), None);
        assert_eq!(extract_first_offline_at_ms("[]"), None);
    }

    #[test]
    fn al_2_al_10_sanitize_heartbeat_disks_filters_empty_zero_and_nul_mounts() {
        let disks = vec![
            Disk { mount: String::new(), total_kib: 100_000, free_kib: 1_000 },
            Disk { mount: "Z:\\".to_owned(), total_kib: 0, free_kib: 0 },
            Disk { mount: "X:\\\0evil".to_owned(), total_kib: 100_000, free_kib: 1_000 },
            Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 10_000 },
            Disk { mount: "D:\\data".to_owned(), total_kib: 200_000, free_kib: 100_000 },
        ];
        let sanitized = sanitize_heartbeat_disks(&disks);
        let mounts: Vec<&str> = sanitized.iter().map(|d| d.mount.as_str()).collect();
        assert_eq!(mounts, vec!["C:\\", "D:\\data"]);
    }

    #[test]
    fn al_2_al_10_q_108_heartbeat_monitor_queue_bounds_evict_oldest_rate_limit_logs_and_preserve_newer_items() {
        let ingester = HeartbeatMonitorIngester::new(3, 2);
        let (log, captured) = Log::captured();
        let tenant = Id::from_bytes([1; 16]);
        let device = Id::from_bytes([2; 16]);

        // Empty / invalid-only disks never enqueue.
        assert!(!ingester.enqueue_disk_heartbeat(tenant.clone(), device.clone(), 1_000, &[], 10, &log));
        assert!(!ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            1_000,
            &[
                Disk { mount: String::new(), total_kib: 100_000, free_kib: 0 },
                Disk { mount: "Z:\\".to_owned(), total_kib: 0, free_kib: 0 },
                Disk { mount: "X:\\\0bad".to_owned(), total_kib: 100_000, free_kib: 0 },
            ],
            10,
            &log,
        ));
        assert_eq!(ingester.pending_len(), 0);
        assert_eq!(ingester.stats().enqueued, 0);

        let disk = |mount: &str, free_kib: u64| vec![Disk { mount: mount.to_owned(), total_kib: 100_000, free_kib }];
        assert!(ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            1_000,
            &disk("C:\\secret-mount", 5_000),
            10,
            &log
        ));
        assert!(ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            2_000,
            &disk("C:\\secret-mount", 5_000),
            20,
            &log
        ));
        assert!(ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            3_000,
            &disk("C:\\secret-mount", 5_000),
            30,
            &log
        ));
        assert_eq!(ingester.pending_len(), 3);

        // Simulate in-flight peek of seq 1 while two more arrivals overflow queue_max=3.
        let (seq1, item1) = ingester.peek_front().expect("front");
        assert_eq!(item1.observed_at_ms, 1_000);
        assert_eq!(item1.observation_key, "hb:1000");

        assert!(ingester.enqueue_disk_heartbeat(
            tenant.clone(),
            device.clone(),
            4_000,
            &disk("C:\\secret-mount", 5_000),
            40,
            &log
        ));
        assert!(ingester.enqueue_disk_heartbeat(tenant, device, 5_000, &disk("C:\\secret-mount", 5_000), 50, &log));
        assert_eq!(ingester.pending_len(), 3);
        assert_eq!(ingester.stats().dropped_overflow, 2);

        // Rate-limited drop log emitted once with zero endpoint mount text (`AL-2`).
        let lines = captured.lines();
        let drop_logs: Vec<_> =
            lines.iter().filter(|l| l.contains("\"event\":\"heartbeat_monitor_observations_dropped\"")).collect();
        assert_eq!(drop_logs.len(), 1);
        assert!(drop_logs[0].contains("\"queue_max\":3"));
        assert!(!lines.iter().any(|l| l.contains("secret-mount")), "logs must never contain endpoint mount text");

        // Completing in-flight seq1 must NOT remove newer items (3_000, 4_000, 5_000).
        ingester.ack_up_to(seq1);
        assert_eq!(ingester.pending_len(), 3);
        let (_, remaining) = ingester.peek_front().expect("remaining");
        assert_eq!(remaining.observed_at_ms, 3_000);
    }

    #[test]
    fn al_14_signature_age_tracking_parser_and_grace_resolution_cover_boot_off_and_reboot() {
        assert_eq!(
            parse_signature_age_tracking(r#"{"active_or_passive_since_ms":1700000000000}"#),
            (Some(1_700_000_000_000), false)
        );
        assert_eq!(parse_signature_age_tracking(r#"{"defender_was_off":true}"#), (None, true));
        assert_eq!(
            parse_signature_age_tracking(r#"{"active_or_passive_since_ms":-5,"defender_was_off":"yes"}"#),
            (None, false)
        );
        assert_eq!(parse_signature_age_tracking("not json"), (None, false));

        // First report: passes boot_time_ms directly.
        assert_eq!(resolve_signature_age_inputs(None, false, true, Some(1_000), 20_000), (None, Some(1_000)));
        // Off -> Active/Passive transition: drops old boot_time_ms so 4h grace starts at observed_at_ms.
        assert_eq!(resolve_signature_age_inputs(Some(1_000), true, true, Some(1_000), 20_000), (None, None));
        assert_eq!(resolve_signature_age_inputs(None, true, true, Some(1_000), 20_000), (None, None));
        // Steady Active/Passive without reboot: preserves prev_since_ms.
        assert_eq!(
            resolve_signature_age_inputs(Some(5_000), false, true, Some(1_000), 20_000),
            (Some(5_000), Some(1_000))
        );
        // Reboot after prev_since_ms while healthy (and <= observed_at_ms): resets grace anchor to new boot_time_ms.
        assert_eq!(
            resolve_signature_age_inputs(Some(5_000), false, true, Some(15_000), 20_000),
            (Some(15_000), Some(15_000))
        );
        // Reboot while an incident is ALREADY active (`is_healthy = false`): keeps `prev_since_ms` so reboot cannot falsely clear alert.
        assert_eq!(
            resolve_signature_age_inputs(Some(5_000), false, false, Some(15_000), 20_000),
            (Some(5_000), Some(15_000))
        );
        // Future skewed boot_time_ms (> observed_at_ms): does not corrupt prev_since_ms.
        assert_eq!(
            resolve_signature_age_inputs(Some(5_000), false, true, Some(25_000), 20_000),
            (Some(5_000), Some(25_000))
        );
    }

    #[test]
    fn al_2_al_11_sanitize_service_watch_rules_filters_invalid_and_folds_case_duplicates_fail_closed() {
        let overlong = "a".repeat(SERVICE_NAME_MAX_BYTES + 1);
        let rules = vec![
            ServiceWatchRule { service_name: String::new(), require_present: true },
            ServiceWatchRule { service_name: "bad\0svc".to_owned(), require_present: true },
            ServiceWatchRule { service_name: overlong, require_present: true },
            ServiceWatchRule { service_name: "EventLog".to_owned(), require_present: false },
            ServiceWatchRule { service_name: "eventlog".to_owned(), require_present: true },
            ServiceWatchRule { service_name: "BFE".to_owned(), require_present: false },
            ServiceWatchRule { service_name: "bfe".to_owned(), require_present: false },
        ];
        let sanitized = sanitize_service_watch_rules(&rules);
        assert_eq!(
            sanitized,
            vec![
                ServiceWatchRule { service_name: "BFE".to_owned(), require_present: false },
                ServiceWatchRule { service_name: "EventLog".to_owned(), require_present: true },
            ]
        );

        let default_owned: Vec<ServiceWatchRule> =
            DEFAULT_SERVICE_WATCH_RULES.iter().copied().map(StaticServiceWatchRule::to_watch_rule).collect();
        assert_eq!(sanitize_service_watch_rules(&default_owned).len(), DEFAULT_SERVICE_WATCH_RULES.len());
    }

    #[test]
    fn al_2_al_13_sanitize_local_admin_allowlist_and_member_enrichment_are_bounded_and_canonical() {
        let overlong_sid = format!("S-1-5-21-{}", "1".repeat(LOCAL_ADMIN_SID_MAX_BYTES));
        let overlong_name = "a".repeat(LOCAL_ADMIN_NAME_MAX_BYTES + 1);
        let raw = LocalAdminAllowlist {
            allow_builtin_administrator: true,
            allow_domain_admins: false,
            allowed_sids: BTreeSet::from([
                String::new(),
                "S-1-5-21-1-2-3-1000\0evil".to_owned(),
                overlong_sid,
                "S-1-5-21-111-222-333-1050".to_owned(),
                "s-1-5-21-111-222-333-1050".to_owned(),
            ]),
            allowed_names: BTreeSet::from([
                (AccountSource::LocalSam, String::new()),
                (AccountSource::LocalSam, "bad\0name".to_owned()),
                (AccountSource::LocalSam, overlong_name),
                (AccountSource::ActiveDirectory, "IT-Admins".to_owned()),
                (AccountSource::ActiveDirectory, "it-admins".to_owned()),
            ]),
        };
        let sanitized = sanitize_local_admin_allowlist(&raw);
        assert!(sanitized.allow_builtin_administrator);
        assert!(!sanitized.allow_domain_admins);
        assert_eq!(sanitized.allowed_sids, BTreeSet::from(["s-1-5-21-111-222-333-1050".to_owned()]));
        assert_eq!(sanitized.allowed_names, BTreeSet::from([(AccountSource::ActiveDirectory, "it-admins".to_owned())]));

        let default_owned = DEFAULT_LOCAL_ADMIN_ALLOWLIST.to_allowlist();
        assert_eq!(default_owned, LocalAdminAllowlist::default());

        // 70 unexpected principals cap `detail.members` at 64 (`UNEXPECTED_ADMIN_DETAIL_MAX`) with `principal_type` + `source`.
        let mut admins = Vec::new();
        admins.push(LocalAdmin {
            name: "Administrator".to_owned(),
            sid: Some("S-1-5-21-111-222-333-500".to_owned()),
            principal_type: PrincipalType::LocalUser,
            enabled: Some(true),
            source: AccountSource::LocalSam,
        });
        admins.push(LocalAdmin {
            name: "NoSidAdmin".to_owned(),
            sid: None,
            principal_type: PrincipalType::Unknown,
            enabled: None,
            source: AccountSource::Unknown,
        });
        for idx in 0..69u32 {
            admins.push(LocalAdmin {
                name: format!("ExtraAdmin{idx:03}"),
                sid: Some(format!("S-1-5-21-111-222-333-{}", 2000 + idx)),
                principal_type: PrincipalType::DomainUser,
                enabled: Some(true),
                source: AccountSource::ActiveDirectory,
            });
        }
        let (total, members) = build_unexpected_admin_detail_members(&admins, &sanitized);
        assert_eq!(total, 70);
        assert_eq!(members.len(), UNEXPECTED_ADMIN_DETAIL_MAX);
        // `sid: None` sorts before `Some(...)` and omits `"sid"` while keeping `name`, `principal_type`, `source`.
        let Value::Object(first) = &members[0] else {
            panic!("expected member object");
        };
        assert_eq!(first.get("name"), Some(&Value::Str("NoSidAdmin".to_owned())));
        assert_eq!(first.get("principal_type"), Some(&Value::Str("unknown".to_owned())));
        assert_eq!(first.get("source"), Some(&Value::Str("unknown".to_owned())));
        assert!(!first.contains_key("sid"));

        let Value::Object(second) = &members[1] else {
            panic!("expected member object");
        };
        assert_eq!(second.get("name"), Some(&Value::Str("ExtraAdmin000".to_owned())));
        assert_eq!(second.get("principal_type"), Some(&Value::Str("domain_user".to_owned())));
        assert_eq!(second.get("source"), Some(&Value::Str("active_directory".to_owned())));
        assert_eq!(second.get("sid"), Some(&Value::Str("S-1-5-21-111-222-333-2000".to_owned())));
    }

    #[test]
    fn al_15_pending_reboot_policy_reasons_and_empty_disk_enqueue_match_spec() {
        let cfg = pending_reboot_policy_config(DEFAULT_PENDING_REBOOT_THRESHOLD_MS);
        assert_eq!(cfg, MonitorPolicyConfig::for_kind(MonitorKind::PendingReboot));
        assert_eq!(cfg.debounce_samples, 1);
        assert_eq!(cfg.debounce_ms, 259_200_000);
        assert_eq!(cfg.recovery_samples, 2);
        assert_eq!(cfg.recovery_ms, 60_000);
        assert_eq!(cfg.reopen_window_ms, 3_600_000);
        assert_eq!(cfg.flap_window_ms, 7_200_000);
        assert_eq!(cfg.flap_enter_transitions, 4);
        assert_eq!(cfg.flap_clear_ms, 3_600_000);
        assert_eq!(cfg.stale_after_ms, 86_400_000);
        assert!(cfg.validate().is_ok());

        let clamped = pending_reboot_policy_config(u64::MAX);
        assert_eq!(clamped.debounce_ms, MAX_MONITOR_WINDOW_MS);
        assert!(clamped.validate().is_ok());

        // `extract_pending_reboot_reasons`: sorts/dedups `Ok` and `Partial` when `required == true`,
        // returns empty for `required == false` or non-`Ok`/`Partial` statuses.
        let make_os =
            |pending: ownrmm_proto::inventory::Observed<ownrmm_proto::inventory::PendingReboot>| OsInventory {
                hostname: "host-01".to_owned(),
                os: ownrmm_proto::inventory::OsDetail {
                    family: OsFamily::Windows,
                    name: "Windows 11".to_owned(),
                    version: "10.0".to_owned(),
                    display_version: Some("24H2".to_owned()),
                    build: "26100".to_owned(),
                    ubr: Some(1),
                    edition: "Pro".to_owned(),
                    arch: ownrmm_proto::encoding::Arch::X86_64,
                },
                activation: ownrmm_proto::inventory::Observed::not_applicable(None),
                join: ownrmm_proto::inventory::Observed::not_applicable(None),
                boot_time_ms: ownrmm_proto::inventory::Observed::ok(1_700_000_000_000),
                pending_reboot: pending,
                timezone: ownrmm_proto::channel::Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
                capabilities: BTreeMap::new(),
            };
        let os_ok = make_os(ownrmm_proto::inventory::Observed::ok(ownrmm_proto::inventory::PendingReboot {
            required: true,
            reasons: vec![
                PendingRebootReason::WindowsUpdate,
                PendingRebootReason::Cbs,
                PendingRebootReason::WindowsUpdate,
            ],
        }));
        assert_eq!(
            extract_pending_reboot_reasons(&os_ok),
            vec![PendingRebootReason::Cbs, PendingRebootReason::WindowsUpdate]
        );
        let os_partial = make_os(ownrmm_proto::inventory::Observed::partial(
            ownrmm_proto::inventory::PendingReboot { required: true, reasons: vec![PendingRebootReason::FileRename] },
            Some("one registry hive denied".to_owned()),
        ));
        assert_eq!(extract_pending_reboot_reasons(&os_partial), vec![PendingRebootReason::FileRename]);
        let os_false = make_os(ownrmm_proto::inventory::Observed::ok(ownrmm_proto::inventory::PendingReboot {
            required: false,
            reasons: vec![PendingRebootReason::WindowsUpdate],
        }));
        assert!(extract_pending_reboot_reasons(&os_false).is_empty());
        let os_unavail = make_os(ownrmm_proto::inventory::Observed::unavailable(None));
        assert!(extract_pending_reboot_reasons(&os_unavail).is_empty());

        // `enqueue_heartbeat` ALWAYS enqueues `pending_reboot` even when `disks` is empty.
        let ingester = HeartbeatMonitorIngester::new(4, 2);
        let (log, _) = Log::captured();
        let tenant = Id::from_bytes([3; 16]);
        let device = Id::from_bytes([4; 16]);
        assert!(ingester.enqueue_heartbeat(tenant, device, 5_000, &[], true, 10, &log));
        assert_eq!(ingester.pending_len(), 1);
        let (_, item) = ingester.peek_front().expect("queued");
        assert!(item.disk_findings.is_empty());
        assert_eq!(item.pending_reboot, Some(true));
        assert_eq!(item.observation_key, "hb:5000");
    }

    #[test]
    fn al_16_secure_boot_2023_policy_defaults_classification_matrix_and_servicing_labels_match_spec() {
        use ownrmm_proto::alert::{AlertResolvedReason, AlertSeverity};
        use ownrmm_proto::inventory::{SecureBoot2023Readiness, TriState};

        let cfg = MonitorPolicyConfig::for_kind(MonitorKind::SecureBoot2023Missing);
        assert_eq!(cfg.debounce_samples, 1);
        assert_eq!(cfg.debounce_ms, 0);
        assert_eq!(cfg.recovery_samples, 1);
        assert_eq!(cfg.recovery_ms, 0);
        assert_eq!(cfg.reopen_window_ms, 3_600_000);
        assert_eq!(cfg.flap_window_ms, 86_400_000);
        assert_eq!(cfg.flap_enter_transitions, 4);
        assert_eq!(cfg.flap_clear_ms, 21_600_000);
        assert_eq!(cfg.stale_after_ms, 190_080_000);
        assert_eq!(cfg.recovery_reason, AlertResolvedReason::Recovered);
        assert!(cfg.validate().is_ok());

        let dev = Id::from_bytes([0x6c; 16]);
        let all_tri = [TriState::Yes, TriState::No, TriState::Unknown, TriState::NotApplicable];
        for fw in all_tri {
            for cert in all_tri {
                let readiness = SecureBoot2023Readiness {
                    firmware_capable: fw,
                    certificates_present: cert,
                    servicing_status: SecureBootServicingStatus::Unknown,
                    error_code: None,
                    detail: None,
                };
                let (key, verdict) = evaluate_secure_boot_2023(&dev, &readiness);
                assert_eq!(key, format!("secure_boot_2023_missing:{dev}"));
                match (fw, cert) {
                    (TriState::No | TriState::NotApplicable, _) | (TriState::Yes, TriState::Yes) => {
                        assert_eq!(verdict, MonitorEval::Healthy, "expected Healthy for ({fw:?}, {cert:?})");
                    }
                    (TriState::Unknown, _) | (TriState::Yes, TriState::Unknown | TriState::NotApplicable) => {
                        assert_eq!(verdict, MonitorEval::NoOpinion, "expected NoOpinion for ({fw:?}, {cert:?})");
                    }
                    (TriState::Yes, TriState::No) => {
                        assert!(
                            matches!(verdict, MonitorEval::Failing { severity: AlertSeverity::Warning, .. }),
                            "expected Warning for (Yes, No) without error_code"
                        );
                    }
                }
            }
        }

        // Exact error_code boundary: `None` and `Some(0)` -> Warning (no error_code key); `Some(1)` and
        // `Some(u32::MAX)` -> High with integer `error_code`.
        for (code, expected_sev, expect_key) in [
            (None, AlertSeverity::Warning, false),
            (Some(0), AlertSeverity::Warning, false),
            (Some(1), AlertSeverity::High, true),
            (Some(0x8007_0005), AlertSeverity::High, true),
            (Some(u32::MAX), AlertSeverity::High, true),
        ] {
            let readiness = SecureBoot2023Readiness {
                firmware_capable: TriState::Yes,
                certificates_present: TriState::No,
                servicing_status: SecureBootServicingStatus::InProgress,
                error_code: code,
                detail: Some("untrusted endpoint note".to_owned()),
            };
            let (_, verdict) = evaluate_secure_boot_2023(&dev, &readiness);
            let MonitorEval::Failing { severity, detail, .. } = verdict else {
                panic!("expected Failing for error_code={code:?}");
            };
            assert_eq!(severity, expected_sev);
            if expect_key {
                assert_eq!(detail.get("error_code"), Some(&Value::Int(i64::from(code.unwrap_or(0)))));
            } else {
                assert!(!detail.contains_key("error_code"));
            }
        }

        assert_eq!(secure_boot_servicing_status_wire_str(SecureBootServicingStatus::NotStarted), "not_started");
        assert_eq!(secure_boot_servicing_status_wire_str(SecureBootServicingStatus::InProgress), "in_progress");
        assert_eq!(secure_boot_servicing_status_wire_str(SecureBootServicingStatus::Updated), "updated");
        assert_eq!(secure_boot_servicing_status_wire_str(SecureBootServicingStatus::Unknown), "unknown");
        assert_eq!(secure_boot_servicing_status_wire_str(SecureBootServicingStatus::NotApplicable), "not_applicable");
    }

    #[test]
    fn al_12_pr_178_pr_179_event_log_rule_sanitization_config_and_extra_detail() {
        use ownrmm_proto::alert::{AlertResolvedReason, AlertSeverity};
        use ownrmm_proto::event_log::{DEFAULT_EVENT_LOG_WATCH_SPECS, EventLogMinLevel, default_event_log_watch_specs};

        let mut rules = default_event_log_watch_specs();
        assert_eq!(rules.len(), DEFAULT_EVENT_LOG_WATCH_SPECS.len());
        // Add invalid rules and a duplicate rule_key (first valid wins).
        rules.push(EventLogWatchSpec {
            rule_key: "system_disk_errors".to_owned(),
            channel: "Application".to_owned(),
            event_ids: vec![1],
            providers: Vec::new(),
            min_level: EventLogMinLevel::Error,
            match_window_ms: 60_000,
            quiet_recovery_ms: 60_000,
            min_matches: 9,
            severity: AlertSeverity::Info,
        });
        rules.push(EventLogWatchSpec {
            rule_key: "Bad-Key!".to_owned(),
            channel: "System".to_owned(),
            event_ids: vec![7],
            providers: Vec::new(),
            min_level: EventLogMinLevel::Error,
            match_window_ms: 900_000,
            quiet_recovery_ms: 900_000,
            min_matches: 1,
            severity: AlertSeverity::Warning,
        });
        rules.push(EventLogWatchSpec {
            rule_key: "over_max_quiet".to_owned(),
            channel: "System".to_owned(),
            event_ids: vec![7],
            providers: Vec::new(),
            min_level: EventLogMinLevel::Error,
            match_window_ms: 900_000,
            quiet_recovery_ms: MAX_MONITOR_WINDOW_MS + 1,
            min_matches: 1,
            severity: AlertSeverity::Warning,
        });
        rules.push(EventLogWatchSpec {
            rule_key: "over_max_matches".to_owned(),
            channel: "System".to_owned(),
            event_ids: vec![7],
            providers: Vec::new(),
            min_level: EventLogMinLevel::Error,
            match_window_ms: 900_000,
            quiet_recovery_ms: 900_000,
            min_matches: 1_001,
            severity: AlertSeverity::Warning,
        });

        let sanitized = sanitize_event_log_rules(&rules);
        assert_eq!(sanitized.len(), DEFAULT_EVENT_LOG_WATCH_SPECS.len());
        let (disk_cfg, disk_quiet) = sanitized.get("system_disk_errors").expect("disk rule present");
        assert_eq!(disk_cfg.channel, "System");
        assert_eq!(disk_cfg.min_matches, 1);
        assert_eq!(*disk_quiet, 900_000);

        let cfg = event_log_policy_config(1_200_000);
        assert_eq!(cfg.debounce_samples, 1);
        assert_eq!(cfg.debounce_ms, 0);
        assert_eq!(cfg.recovery_samples, 1);
        assert_eq!(cfg.recovery_ms, 1_200_000);
        assert_eq!(cfg.stale_after_ms, 660_000);
        assert_eq!(cfg.recovery_reason, AlertResolvedReason::StaleQuietWindow);
        assert!(cfg.validate().is_ok());

        let obs = EventLogRuleObservation {
            rule_key: "system_disk_errors".to_owned(),
            channel: "System".to_owned(),
            status: ObservationStatus::Ok,
            window_ms: 900_000,
            match_count: 2,
            truncated: true,
            matched_event_ids: vec![7, 55],
            latest_event_ms: Some(1_760_000_000_000),
            latest_record_id: Some(42),
            sample_providers: vec!["disk".to_owned()],
        };
        let extra = build_event_log_extra_detail(&obs);
        assert_eq!(extra.get("truncated"), Some(&Value::Bool(true)));
        assert_eq!(extra.get("matched_event_ids"), Some(&Value::Array(vec![Value::Int(7), Value::Int(55)])));
        assert_eq!(extra.get("latest_event_ms"), Some(&Value::Int(1_760_000_000_000)));
        assert_eq!(extra.get("latest_record_id"), Some(&Value::Int(42)));
        assert_eq!(extra.get("sample_providers"), Some(&Value::Array(vec![Value::Str("disk".to_owned())])));
        assert!(!extra.contains_key("message"));
    }
}
