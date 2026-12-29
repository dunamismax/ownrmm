//! Pure, deterministic incident state machine and built-in monitor evaluators
//! (`docs/spec/alerting.md`, `AL-1` to `AL-17`).
//!
//! No I/O, no async runtime, no system clock, no floats: callers supply `now_ms`, `observed_at_ms`,
//! and persisted state snapshots so every threshold, debounce, flap, recovery, reopen, stale, and
//! site-grouping transition is exact and reproducible.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use ownrmm_proto::alert::{
    AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, FLAP_TRANSITIONS_MAX, MonitorKind, MonitorPhase,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::channel::Disk;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::event_log::{
    DEFAULT_EVENT_LOG_SCAN_CAP, MAX_EVENT_LOG_CHANNEL_BYTES, is_valid_event_log_rule_key, is_valid_event_log_text,
};
use ownrmm_proto::inventory::{
    AccountSource, LocalAdmin, ObservationStatus, Observed, PendingRebootReason, SecureBoot2023Readiness, ServiceInfo,
    ServiceState, TriState,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::policy::{DEFENDER_FAMILY, ExclusionKind, MergedScalar, PolicyValue, Toggle};
use ownrmm_proto::policy_report::{ComplianceState, DefenderReportObservation, DefenderRunningMode, PolicyReport};

use crate::applicability::{DeviceProfile, WindowsRole};
use crate::compliance::defender_stale_after_ms;
use crate::diff::{SignatureAge, signature_age_alert_due, tamper_protection_alert_due};

/// Maximum future observation skew tolerated before rejecting as stale (`+300_000 ms`, `AL-6.1`, `DF-65`).
pub const OBSERVATION_FUTURE_SKEW_TOLERANCE_MS: u64 = 300_000;

/// Default disk free-space warning threshold (`100` per-mille = 10.0%, `AL-10`).
pub const DISK_WARNING_FREE_PERMILLE_DEFAULT: u16 = 100;

/// Default disk free-space critical threshold (`50` per-mille = 5.0%, `AL-10`).
pub const DISK_CRITICAL_FREE_PERMILLE_DEFAULT: u16 = 50;

/// Default pending-reboot sustained duration threshold (`72 h` = `259_200_000 ms`, `AL-15`).
pub const PENDING_REBOOT_THRESHOLD_MS_DEFAULT: u64 = 72 * 60 * 60 * 1_000;

/// Default per-device offline connectivity threshold (`180 s` = `180_000 ms`, `AL-17`).
pub const DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT: u64 = 180_000;

/// Default site-level device-offline notification coalescing hold (`60 s` = `60_000 ms`, `AL-17`).
pub const SITE_OFFLINE_COALESCE_MS_DEFAULT: u64 = 60_000;

/// Inventory full-refresh stale horizon (`2 × 1.1 × 24 h` = `190_080_000 ms`, `Q-50`, `AL-11`/`AL-13`/`AL-16`).
pub const INVENTORY_STALE_AFTER_MS: u64 = 2 * 24 * 60 * 60 * 1_100;

/// Heartbeat stale horizon (`2 × 1.1 × 60 s` = `132_000 ms`, `Q-50`, `DF-65`, `AL-10`).
pub const HEARTBEAT_STALE_AFTER_MS: u64 = 132_000;

/// Pending-reboot stale horizon (`24 h` = `86_400_000 ms`, `AL-15`).
pub const PENDING_REBOOT_STALE_AFTER_MS: u64 = 24 * 60 * 60 * 1_000;

/// Event-log poll stale horizon (`2 × 1.1 × 5 min` = `660_000 ms`, `AL-12`).
pub const EVENT_LOG_STALE_AFTER_MS: u64 = 660_000;

/// Event-log default quiet-window recovery duration (`15 min` = `900_000 ms`, `AL-12`).
pub const EVENT_LOG_QUIET_RECOVERY_MS_DEFAULT: u64 = 15 * 60 * 1_000;

/// Maximum allowed duration configuration parameter (`7 days` = `604_800_000 ms`, `AL-6`).
pub const MAX_MONITOR_WINDOW_MS: u64 = 7 * 24 * 60 * 60 * 1_000;

/// Minimum allowed flap/stale window (`60 s` = `60_000 ms`, `AL-6`).
pub const MIN_MONITOR_WINDOW_MS: u64 = 60_000;

/// Maximum sample device identifiers included inline in a `device_offline` alert `detail` (`AL-17`).
pub const SITE_OFFLINE_SAMPLE_IDS_MAX: usize = 16;

/// Maximum unexpected local administrators listed inline in `detail` (`AL-13`).
pub const UNEXPECTED_ADMIN_DETAIL_MAX: usize = 64;

/// Validation error returned when a monitor configuration violates `AL-6` or monitor-specific bounds.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorConfigError {
    /// One or more state-machine parameters are outside `AL-6` bounds.
    InvalidStateMachineConfig(&'static str),
    /// Monitor-specific threshold parameters are invalid.
    InvalidThresholdConfig(&'static str),
}

impl fmt::Display for MonitorConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidStateMachineConfig(msg) | Self::InvalidThresholdConfig(msg) => f.write_str(msg),
        }
    }
}

impl std::error::Error for MonitorConfigError {}

/// Pinned state-machine parameters for one monitor (`AL-6`, `AL-7`, `AL-8`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MonitorPolicyConfig {
    /// Consecutive failing observations required to open/reopen (`1..=60`).
    pub debounce_samples: u32,
    /// Minimum elapsed milliseconds from `first_fail_at_ms` to open/reopen (`0..=604_800_000`).
    pub debounce_ms: u64,
    /// Consecutive healthy observations required to recover (`1..=60`).
    pub recovery_samples: u32,
    /// Minimum elapsed milliseconds from `first_ok_at_ms` to recover (`0..=604_800_000`).
    pub recovery_ms: u64,
    /// Window after resolution during which a new failure reopens the same incident in place (`0..=604_800_000`).
    pub reopen_window_ms: u64,
    /// Sliding window for counting open/recover/reopen transitions (`60_000..=604_800_000`).
    pub flap_window_ms: u64,
    /// Transition count inside `flap_window_ms` that enters flapping suppression (`2..=32`).
    pub flap_enter_transitions: u32,
    /// Continuous stable duration without polarity change required to clear flapping (`60_000..=604_800_000`).
    pub flap_clear_ms: u64,
    /// Observation staleness horizon (`60_000..=604_800_000`, `Q-50`).
    pub stale_after_ms: u64,
    /// Resolution reason recorded when recovery completes (`Recovered`, or `StaleQuietWindow` for `AL-12`).
    pub recovery_reason: AlertResolvedReason,
}

impl MonitorPolicyConfig {
    /// Returns the pinned default configuration for a built-in monitor kind (`AL-10`–`AL-17`).
    #[must_use]
    pub const fn for_kind(kind: MonitorKind) -> Self {
        Self::for_kind_with_defender_drift(kind, crate::compliance::DEFENDER_DEFAULT_DRIFT_INTERVAL_MINUTES)
    }

    /// Returns the pinned default configuration for a built-in monitor kind, using `drift_interval_minutes`
    /// (`15..=60`, clamped safely) for Defender `policy.report` staleness (`AL-14`, `DF-65`).
    #[must_use]
    pub const fn for_kind_with_defender_drift(kind: MonitorKind, drift_interval_minutes: u16) -> Self {
        let defender_stale = defender_stale_after_ms(drift_interval_minutes);
        match kind {
            MonitorKind::DiskSpace => Self {
                debounce_samples: 3,
                debounce_ms: 120_000,
                recovery_samples: 2,
                recovery_ms: 60_000,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 1_800_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 900_000,
                stale_after_ms: HEARTBEAT_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::ServiceState => Self {
                debounce_samples: 2,
                debounce_ms: 0,
                recovery_samples: 2,
                recovery_ms: 0,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 3_600_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 1_800_000,
                stale_after_ms: INVENTORY_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::EventLogMatch => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: EVENT_LOG_QUIET_RECOVERY_MS_DEFAULT,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 3_600_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 1_800_000,
                stale_after_ms: EVENT_LOG_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::StaleQuietWindow,
            },
            MonitorKind::UnexpectedLocalAdmin => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 3_600_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 1_800_000,
                stale_after_ms: INVENTORY_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::DefenderSignatureAge
            | MonitorKind::DefenderUnauthorizedExclusion
            | MonitorKind::DefenderManagedElsewhere
            | MonitorKind::DefenderTamperProtection
            | MonitorKind::DefenderServerUndeclared => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 3_600_000,
                flap_window_ms: 7_200_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 3_600_000,
                stale_after_ms: defender_stale,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::DefenderOff => Self {
                debounce_samples: 2,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 3_600_000,
                flap_window_ms: 7_200_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 3_600_000,
                stale_after_ms: defender_stale,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::PendingReboot => Self {
                debounce_samples: 1,
                debounce_ms: PENDING_REBOOT_THRESHOLD_MS_DEFAULT,
                recovery_samples: 2,
                recovery_ms: 60_000,
                reopen_window_ms: 3_600_000,
                flap_window_ms: 7_200_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 3_600_000,
                stale_after_ms: PENDING_REBOOT_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::SecureBoot2023Missing => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 3_600_000,
                flap_window_ms: 86_400_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 21_600_000,
                stale_after_ms: INVENTORY_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::DeviceOffline => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 1_800_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 900_000,
                stale_after_ms: MAX_MONITOR_WINDOW_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            MonitorKind::UnapprovedRemoteAccess => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 1_800_000,
                flap_window_ms: 3_600_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 1_800_000,
                stale_after_ms: INVENTORY_STALE_AFTER_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
            // AL-47.4: BackupMonitorSweeper owns backup report staleness directly (`stale_due_at_ms = None`),
            // so `StaleMonitorSweeper` never oscillates against it.
            MonitorKind::BackupStatus => Self {
                debounce_samples: 1,
                debounce_ms: 0,
                recovery_samples: 1,
                recovery_ms: 0,
                reopen_window_ms: 3_600_000,
                flap_window_ms: 7_200_000,
                flap_enter_transitions: 4,
                flap_clear_ms: 3_600_000,
                stale_after_ms: MAX_MONITOR_WINDOW_MS,
                recovery_reason: AlertResolvedReason::Recovered,
            },
        }
    }

    /// Validates all bounds of `AL-6`.
    ///
    /// # Errors
    ///
    /// [`MonitorConfigError::InvalidStateMachineConfig`] if any field is out of range.
    pub fn validate(&self) -> Result<(), MonitorConfigError> {
        if !(1..=60).contains(&self.debounce_samples) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("debounce_samples must be 1..=60"));
        }
        if self.debounce_ms > MAX_MONITOR_WINDOW_MS {
            return Err(MonitorConfigError::InvalidStateMachineConfig("debounce_ms exceeds 7 days"));
        }
        if !(1..=60).contains(&self.recovery_samples) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("recovery_samples must be 1..=60"));
        }
        if self.recovery_ms > MAX_MONITOR_WINDOW_MS {
            return Err(MonitorConfigError::InvalidStateMachineConfig("recovery_ms exceeds 7 days"));
        }
        if self.reopen_window_ms > MAX_MONITOR_WINDOW_MS {
            return Err(MonitorConfigError::InvalidStateMachineConfig("reopen_window_ms exceeds 7 days"));
        }
        if !(MIN_MONITOR_WINDOW_MS..=MAX_MONITOR_WINDOW_MS).contains(&self.flap_window_ms) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("flap_window_ms must be 60 s..=7 days"));
        }
        if !(2..=32).contains(&self.flap_enter_transitions) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("flap_enter_transitions must be 2..=32"));
        }
        if !(MIN_MONITOR_WINDOW_MS..=MAX_MONITOR_WINDOW_MS).contains(&self.flap_clear_ms) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("flap_clear_ms must be 60 s..=7 days"));
        }
        if !(MIN_MONITOR_WINDOW_MS..=MAX_MONITOR_WINDOW_MS).contains(&self.stale_after_ms) {
            return Err(MonitorConfigError::InvalidStateMachineConfig("stale_after_ms must be 60 s..=7 days"));
        }
        Ok(())
    }
}

/// Persisted snapshot of one monitor's state machine and active incident fields (`AL-1`, `AL-5`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorSnapshot {
    /// Current evaluation phase.
    pub phase: MonitorPhase,
    /// Monotonic count of distinct incidents opened for this `(tenant_id, dedup_key)` (`>= 0`).
    pub incident_epoch: u64,
    /// Active incident identifier (`Some` iff `phase` is `Open` or `Recovering`).
    pub alert_id: Option<Id>,
    /// Active incident's lifecycle state (`Open` or `Acknowledged` when active; `Resolved` or `None` otherwise).
    pub alert_state: Option<AlertState>,
    /// Latest event sequence number of the active (or last resolved) incident.
    pub last_event_seq: u64,
    /// Outbound delivery watermark sequence on the active (or last resolved) incident (`AL-17.2`).
    pub delivery_watermark_seq: u64,
    /// Pending `notify_due_at` timestamp on the active incident, if scheduled.
    pub notify_due_at_ms: Option<u64>,
    /// Sequence number of the active incident's current `opened` or `reopened` event (`0` when none, `AL-17.2`).
    pub opened_or_reopened_seq: u64,
    /// Whether the current `opened` or `reopened` event had `notify_eligible = true` (`AL-6.3`, `AL-17.2`).
    pub opened_or_reopened_notify_eligible: bool,
    /// Per-event `notify_after` hold (ms) on the current `opened` or `reopened` event (`AL-6.3`, `AL-17.2`).
    pub opened_or_reopened_notify_after_ms: Option<u64>,
    /// Most recently resolved incident identifier (cleared on reopen, `AL-6.3`).
    pub last_resolved_alert_id: Option<Id>,
    /// Timestamp when `last_resolved_alert_id` resolved.
    pub last_resolved_at_ms: Option<u64>,
    /// Resolution reason of `last_resolved_alert_id`.
    pub last_resolved_reason: Option<AlertResolvedReason>,
    /// Event sequence of `last_resolved_alert_id` (used to continue `seq` cleanly on in-place reopen).
    pub last_resolved_event_seq: u64,
    /// Consecutive failing observations during `Debouncing`.
    pub consecutive_fail: u32,
    /// Timestamp of first failing observation in current `Debouncing` run.
    pub first_fail_at_ms: Option<u64>,
    /// Consecutive healthy observations during `Recovering`.
    pub consecutive_ok: u32,
    /// Timestamp of first healthy observation in current `Recovering` run.
    pub first_ok_at_ms: Option<u64>,
    /// Whether flapping suppression is active.
    pub flapping: bool,
    /// Timestamp when flapping suppression started.
    pub flapping_since_ms: Option<u64>,
    /// Timestamp since which raw polarity has remained constant while flapping.
    pub flap_stable_since_ms: Option<u64>,
    /// Recent transition timestamps inside `flap_window_ms` (ascending, `<= 32`).
    pub flap_transitions_ms: Vec<u64>,
    /// Whether the active incident is currently flagged `observation_stale`.
    pub observation_stale: bool,
    /// Timestamp when `observation_stale` was marked.
    pub observation_stale_at_ms: Option<u64>,
    /// Timestamp of the last accepted non-`NoOpinion` observation.
    pub last_observed_at_ms: Option<u64>,
    /// Idempotency key of the last accepted non-`NoOpinion` observation.
    pub last_observation_key: Option<String>,
    /// Raw failing polarity of the last accepted non-`NoOpinion` observation.
    pub last_sample_failing: Option<bool>,
    /// Last severity recorded on this monitor.
    pub last_severity: Option<AlertSeverity>,
    /// Canonical digest of `(setting -> owner)` for `DF-41` authority-change detection (`AL-14.3`).
    pub last_owners_digest: Option<String>,
    /// Next timestamp at which `expire_stale_monitor` should fire (`None` when `Healthy` or `observation_stale`).
    pub stale_due_at_ms: Option<u64>,
}

impl Default for MonitorSnapshot {
    fn default() -> Self {
        Self::new()
    }
}

impl MonitorSnapshot {
    /// Clean initial snapshot for a newly observed monitor target.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            phase: MonitorPhase::Healthy,
            incident_epoch: 0,
            alert_id: None,
            alert_state: None,
            last_event_seq: 0,
            delivery_watermark_seq: 0,
            notify_due_at_ms: None,
            opened_or_reopened_seq: 0,
            opened_or_reopened_notify_eligible: false,
            opened_or_reopened_notify_after_ms: None,
            last_resolved_alert_id: None,
            last_resolved_at_ms: None,
            last_resolved_reason: None,
            last_resolved_event_seq: 0,
            consecutive_fail: 0,
            first_fail_at_ms: None,
            consecutive_ok: 0,
            first_ok_at_ms: None,
            flapping: false,
            flapping_since_ms: None,
            flap_stable_since_ms: None,
            flap_transitions_ms: Vec::new(),
            observation_stale: false,
            observation_stale_at_ms: None,
            last_observed_at_ms: None,
            last_observation_key: None,
            last_sample_failing: None,
            last_severity: None,
            last_owners_digest: None,
            stale_due_at_ms: None,
        }
    }
}

/// Verdict produced by a pure monitor evaluator for one observation (`AL-6`, `AL-10`–`AL-16`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MonitorEval {
    /// Condition is healthy (clears debounce or advances recovery).
    Healthy,
    /// Condition is failing.
    Failing {
        /// Incident severity for this sample.
        severity: AlertSeverity,
        /// Short bounded human-readable title (`<= 256` bytes).
        title: String,
        /// Canonical detail object (`AL-2`).
        detail: BTreeMap<String, Value>,
        /// Optional canonical authority digest for `DF-41` (`AL-14.3`).
        owners_digest: Option<String>,
    },
    /// Sub-threshold activity (`AL-12`: `0 < match_count < min_matches`): cancels partial quiet recovery on an
    /// active incident without opening a new incident or bumping occurrences.
    SubThreshold {
        /// Canonical detail object.
        detail: BTreeMap<String, Value>,
    },
    /// Signal could not be reliably evaluated (`Unavailable`, `AccessDenied`, `Partial`, `NotAuditable`,
    /// `DF-55` empty report, or unknown): never alerts and never resolves (`AL-6.1`).
    NoOpinion,
}

/// Timestamped observation submitted to [`evaluate_monitor`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorObservation {
    /// Observation timestamp in Unix milliseconds.
    pub observed_at_ms: u64,
    /// Optional stable idempotency key (e.g. `report_id`, `section:generation`, `hb:<ms>`).
    pub observation_key: Option<String>,
    /// Evaluated monitor verdict.
    pub verdict: MonitorEval,
}

/// Disposition of an evaluation call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EvalOutcome {
    /// Observation was rejected as stale or too far in the future (`Q-50`, `AL-6.1`).
    IgnoredStale,
    /// Observation matched `last_observation_key` or was out-of-order/duplicate (`AL-4`, `AL-6.1`).
    DuplicateOrOutOfOrder,
    /// Observation carried `MonitorEval::NoOpinion` (`AL-6.1`).
    NoOpinion,
    /// Observation or stale sweep was applied to the state machine.
    Applied,
}

/// One deterministic immutable event to append to `app.alert_events` (`AL-1`, `AL-4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PlannedAlertEvent {
    /// Deterministic `alert_event_id(tenant_id, alert_id, seq)`.
    pub id: Id,
    /// Parent incident identifier.
    pub alert_id: Id,
    /// Strictly sequential event sequence (`>= 1`).
    pub seq: u64,
    /// Event kind.
    pub event_kind: AlertEventKind,
    /// Incident lifecycle state immediately after this event.
    pub state_after: AlertState,
    /// Severity at this event.
    pub severity: AlertSeverity,
    /// Whether the incident is flapping immediately after this event.
    pub flapping: bool,
    /// Whether outbound notification is suppressed for this event.
    pub suppressed: bool,
    /// Whether outbound delivery should consider this event (`P2.6d`, `P2.6e`).
    pub notify_eligible: bool,
    /// Optional per-event delivery hold timestamp in ms (`AL-6.3`, `AL-17.2`, `AL-29.2`).
    pub notify_after_ms: Option<u64>,
    /// Event detail object.
    pub detail: BTreeMap<String, Value>,
    /// Server timestamp (ms) when this event occurred.
    pub occurred_ms: u64,
}

/// Required mutation on `app.alerts` corresponding to one state-machine step.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AlertMutation {
    /// No row change on `app.alerts`.
    None,
    /// Insert a new incident row (`state = 'open'`).
    Open {
        /// Deterministic incident identifier (`AL-4`).
        alert_id: Id,
        /// Initial severity.
        severity: AlertSeverity,
        /// Bounded title.
        title: String,
        /// Canonical detail object.
        detail: BTreeMap<String, Value>,
        /// Whether flapping started immediately.
        flapping: bool,
        /// Flapping start timestamp if `flapping == true`.
        flapping_since_ms: Option<u64>,
        /// Notification schedule timestamp (`now_ms` or `now_ms + coalesce_ms`).
        notify_due_at_ms: Option<u64>,
    },
    /// Reopen an existing resolved incident row in place (`resolved -> open`, `AL-6.3`).
    Reopen {
        /// Existing resolved incident identifier to reopen.
        alert_id: Id,
        /// Current severity.
        severity: AlertSeverity,
        /// Bounded title.
        title: String,
        /// Canonical detail object.
        detail: BTreeMap<String, Value>,
        /// Whether flapping started on reopen.
        flapping: bool,
        /// Flapping start timestamp if `flapping == true`.
        flapping_since_ms: Option<u64>,
        /// Notification schedule timestamp.
        notify_due_at_ms: Option<u64>,
    },
    /// Update an already-active (`open` or `acknowledged`) incident row.
    UpdateActive {
        /// Active incident identifier.
        alert_id: Id,
        /// Updated severity.
        severity: AlertSeverity,
        /// Updated title (when `Some`).
        title: Option<String>,
        /// Updated detail (when `Some`).
        detail: Option<BTreeMap<String, Value>>,
        /// Whether to increment `occurrences` (saturating at `i32::MAX`).
        bump_occurrences: bool,
        /// Whether to increment `version` (only on lifecycle/event transitions, `AL-5`).
        bump_version: bool,
        /// Updated `flapping` flag.
        flapping: bool,
        /// Updated `flapping_since` timestamp.
        flapping_since_ms: Option<u64>,
        /// Updated `observation_stale` flag.
        observation_stale: bool,
        /// Updated `observation_stale_at` timestamp.
        observation_stale_at_ms: Option<u64>,
        /// If `Some(ts)`, set `notify_due_at = coalesce(notify_due_at, ts)`.
        schedule_notify_at_ms: Option<u64>,
    },
    /// Resolve an active incident (`open | acknowledged -> resolved`).
    Resolve {
        /// Active incident identifier.
        alert_id: Id,
        /// Resolution reason.
        reason: AlertResolvedReason,
        /// If `Some(ts)`, set `notify_due_at = coalesce(notify_due_at, ts)`; if `None` and `clear_notify` is
        /// true, clear `notify_due_at = NULL` (coalesced-away site drop).
        schedule_notify_at_ms: Option<u64>,
        /// Clear `notify_due_at` and advance `delivery_watermark_seq` (`AL-17.2`).
        clear_notify: bool,
        /// Updated `delivery_watermark_seq`.
        delivery_watermark_seq: u64,
        /// Sequence number of the resolved episode's `opened` or `reopened` event (`0` when unknown, `AL-17.2`).
        opened_or_reopened_seq: u64,
    },
}

/// Result of one pure state-machine step (`evaluate_monitor` or `expire_stale_monitor`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MonitorEvalOutput {
    /// Whether the observation was applied or ignored.
    pub outcome: EvalOutcome,
    /// Next persisted monitor snapshot.
    pub next: MonitorSnapshot,
    /// Mutation to apply to `app.alerts`.
    pub alert_mutation: AlertMutation,
    /// Immutable events to append to `app.alert_events` in ascending `seq` order.
    pub events: Vec<PlannedAlertEvent>,
}

#[expect(clippy::too_many_arguments, reason = "internal event builder carries exact AL-1/AL-4 event fields")]
fn push_event(
    events: &mut Vec<PlannedAlertEvent>,
    tenant_id: &Id,
    alert_id: &Id,
    seq: &mut u64,
    event_kind: AlertEventKind,
    state_after: AlertState,
    severity: AlertSeverity,
    flapping: bool,
    suppressed: bool,
    notify_eligible: bool,
    notify_after_ms: Option<u64>,
    detail: BTreeMap<String, Value>,
    occurred_ms: u64,
) {
    *seq = seq.saturating_add(1);
    let id = alert_event_id(tenant_id, alert_id, *seq);
    events.push(PlannedAlertEvent {
        id,
        alert_id: alert_id.clone(),
        seq: *seq,
        event_kind,
        state_after,
        severity,
        flapping,
        suppressed,
        notify_eligible,
        notify_after_ms,
        detail,
        occurred_ms,
    });
}

fn record_flap_transition(transitions: &mut Vec<u64>, now_ms: u64, window_ms: u64) -> usize {
    let cutoff = now_ms.saturating_sub(window_ms);
    transitions.retain(|&ts| ts >= cutoff);
    transitions.push(now_ms);
    if transitions.len() > FLAP_TRANSITIONS_MAX {
        let drop_n = transitions.len().saturating_sub(FLAP_TRANSITIONS_MAX);
        transitions.drain(0..drop_n);
    }
    transitions.len()
}

fn update_stale_due(next: &mut MonitorSnapshot, config: &MonitorPolicyConfig, now_ms: u64, observed_at_ms: u64) {
    if next.phase == MonitorPhase::Healthy || next.observation_stale {
        next.stale_due_at_ms = None;
    } else {
        let anchor = now_ms.min(observed_at_ms);
        next.stale_due_at_ms = Some(anchor.saturating_add(config.stale_after_ms));
    }
}

/// Evaluates one timestamped observation against `snapshot` under `AL-5` to `AL-7`.
///
/// # Errors
///
/// [`MonitorConfigError`] if `config` violates `AL-6`.
pub fn evaluate_monitor(
    tenant_id: &Id,
    dedup_key: &str,
    config: &MonitorPolicyConfig,
    snapshot: &MonitorSnapshot,
    observation: &MonitorObservation,
    now_ms: u64,
) -> Result<MonitorEvalOutput, MonitorConfigError> {
    evaluate_monitor_with_coalesce(tenant_id, dedup_key, config, snapshot, observation, now_ms, 0)
}

/// Internal variant supporting an optional initial notification coalescing delay (`coalesce_ms > 0` for
/// site-grouped `device_offline`, `AL-17.2`).
#[expect(clippy::too_many_lines, reason = "single pure state-machine transition table for AL-5..AL-7")]
fn evaluate_monitor_with_coalesce(
    tenant_id: &Id,
    dedup_key: &str,
    config: &MonitorPolicyConfig,
    snapshot: &MonitorSnapshot,
    observation: &MonitorObservation,
    now_ms: u64,
    coalesce_ms: u64,
) -> Result<MonitorEvalOutput, MonitorConfigError> {
    config.validate()?;

    let obs_ms = observation.observed_at_ms;
    // AL-6.1: Future skew ceiling (+300_000 ms allowed; +300_001 ms rejected) and stale age ceiling (stale at equality).
    if obs_ms > now_ms.saturating_add(OBSERVATION_FUTURE_SKEW_TOLERANCE_MS) {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::IgnoredStale,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }
    if obs_ms <= now_ms && now_ms.saturating_sub(obs_ms) >= config.stale_after_ms {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::IgnoredStale,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }

    // AL-4 / AL-6.1: Idempotent replay and out-of-order rejection.
    let key_non_empty = observation.observation_key.as_deref().filter(|k| !k.is_empty());
    if let Some(key) = key_non_empty
        && snapshot.last_observation_key.as_deref() == Some(key)
    {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::DuplicateOrOutOfOrder,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }
    if let Some(last_obs) = snapshot.last_observed_at_ms
        && (obs_ms < last_obs || (key_non_empty.is_none() && obs_ms == last_obs))
    {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::DuplicateOrOutOfOrder,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }

    // AL-6.1: NoOpinion never mutates incident state or clears staleness.
    if matches!(observation.verdict, MonitorEval::NoOpinion) {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::NoOpinion,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }

    let mut next = snapshot.clone();
    let mut events = Vec::new();
    let mut stale_cleared_event = false;

    // AL-6.1: Detect stale gap since previous accepted observation.
    let had_stale_gap =
        snapshot.last_observed_at_ms.is_some_and(|last| obs_ms.saturating_sub(last) >= config.stale_after_ms);
    if had_stale_gap {
        match next.phase {
            MonitorPhase::Debouncing => {
                next.phase = MonitorPhase::Healthy;
                next.consecutive_fail = 0;
                next.first_fail_at_ms = None;
            }
            MonitorPhase::Recovering => {
                next.phase = MonitorPhase::Open;
                next.consecutive_ok = 0;
                next.first_ok_at_ms = None;
            }
            MonitorPhase::Healthy | MonitorPhase::Open => {}
        }
        if next.flapping {
            // Finding 11: unobserved silence during a stale gap never counts toward flap_clear_ms.
            next.flap_stable_since_ms = Some(now_ms);
        }
    }

    // AL-6.1: Clear observation_stale on an active incident when a fresh observation arrives.
    if next.observation_stale
        && let Some(alert_id) = next.alert_id.clone()
    {
        next.observation_stale = false;
        next.observation_stale_at_ms = None;
        if next.flapping {
            next.flap_stable_since_ms = Some(now_ms);
        }
        let state_after = next.alert_state.unwrap_or(AlertState::Open);
        let sev = next.last_severity.unwrap_or(AlertSeverity::Warning);
        push_event(
            &mut events,
            tenant_id,
            &alert_id,
            &mut next.last_event_seq,
            AlertEventKind::StaleCleared,
            state_after,
            sev,
            next.flapping,
            next.flapping,
            false,
            None,
            BTreeMap::new(),
            now_ms,
        );
        stale_cleared_event = true;
    }

    let prev_sample_failing = next.last_sample_failing;
    next.last_observed_at_ms = Some(obs_ms);
    next.last_observation_key = key_non_empty.map(str::to_owned);

    match &observation.verdict {
        MonitorEval::NoOpinion => unreachable!("handled above"),
        MonitorEval::SubThreshold { detail } => {
            // AL-12: 0 < match_count < min_matches cancels partial failure debounce and partial quiet recovery,
            // and breaks flapping stability without opening an alert or bumping occurrences.
            next.last_sample_failing = None;
            let mut alert_mutation = AlertMutation::None;
            if next.phase == MonitorPhase::Debouncing {
                next.phase = MonitorPhase::Healthy;
                next.consecutive_fail = 0;
                next.first_fail_at_ms = None;
            } else if next.phase == MonitorPhase::Recovering {
                next.phase = MonitorPhase::Open;
                next.consecutive_ok = 0;
                next.first_ok_at_ms = None;
            }
            if next.flapping {
                next.flap_stable_since_ms = Some(now_ms);
            }
            if stale_cleared_event && let Some(alert_id) = next.alert_id.clone() {
                alert_mutation = AlertMutation::UpdateActive {
                    alert_id,
                    severity: next.last_severity.unwrap_or(AlertSeverity::Warning),
                    title: None,
                    detail: Some(detail.clone()),
                    bump_occurrences: false,
                    bump_version: true,
                    flapping: next.flapping,
                    flapping_since_ms: next.flapping_since_ms,
                    observation_stale: false,
                    observation_stale_at_ms: None,
                    schedule_notify_at_ms: None,
                };
            }
            update_stale_due(&mut next, config, now_ms, obs_ms);
            Ok(MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation, events })
        }
        MonitorEval::Failing { severity, title, detail, owners_digest } => {
            next.last_sample_failing = Some(true);
            next.last_severity = Some(*severity);
            let prev_owners = next.last_owners_digest.clone();
            if owners_digest.is_some() {
                next.last_owners_digest.clone_from(owners_digest);
            }

            let alert_mutation = match next.phase {
                MonitorPhase::Healthy | MonitorPhase::Debouncing => {
                    if next.phase == MonitorPhase::Healthy {
                        next.phase = MonitorPhase::Debouncing;
                        next.consecutive_fail = 1;
                        next.first_fail_at_ms = Some(obs_ms);
                    } else {
                        next.consecutive_fail = next.consecutive_fail.saturating_add(1);
                    }
                    let first_fail = next.first_fail_at_ms.unwrap_or(obs_ms);
                    let elapsed = obs_ms.saturating_sub(first_fail);
                    if next.consecutive_fail >= config.debounce_samples && elapsed >= config.debounce_ms {
                        // Debounce satisfied -> open or reopen in place (AL-6.2, AL-6.3).
                        next.phase = MonitorPhase::Open;
                        next.consecutive_fail = 0;
                        next.first_fail_at_ms = None;
                        next.consecutive_ok = 0;
                        next.first_ok_at_ms = None;

                        let can_reopen = next.last_resolved_alert_id.is_some()
                            && next.last_resolved_at_ms.is_some_and(|resolved_at| {
                                now_ms.saturating_sub(resolved_at) <= config.reopen_window_ms
                            })
                            && !matches!(
                                next.last_resolved_reason,
                                Some(
                                    AlertResolvedReason::DeviceRevoked
                                        | AlertResolvedReason::TenantArchived
                                        | AlertResolvedReason::MonitorDisabled
                                )
                            );

                        let transition_count =
                            record_flap_transition(&mut next.flap_transitions_ms, now_ms, config.flap_window_ms);
                        let entered_flap =
                            transition_count >= usize::try_from(config.flap_enter_transitions).unwrap_or(usize::MAX);
                        if entered_flap {
                            next.flapping = true;
                            next.flapping_since_ms = Some(now_ms);
                            next.flap_stable_since_ms = Some(now_ms);
                        }
                        let open_notify_eligible = !entered_flap;
                        let open_notify_after_ms =
                            (coalesce_ms > 0 && open_notify_eligible).then(|| now_ms.saturating_add(coalesce_ms));
                        let reopen_notify_at = open_notify_after_ms.unwrap_or(now_ms);
                        next.alert_state = Some(AlertState::Open);

                        if can_reopen && let Some(reopen_id) = next.last_resolved_alert_id.take() {
                            next.notify_due_at_ms =
                                Some(next.notify_due_at_ms.map_or(reopen_notify_at, |prev| prev.min(reopen_notify_at)));
                            next.last_resolved_at_ms = None;
                            next.last_resolved_reason = None;
                            next.alert_id = Some(reopen_id.clone());
                            next.last_event_seq = next.last_resolved_event_seq;
                            push_event(
                                &mut events,
                                tenant_id,
                                &reopen_id,
                                &mut next.last_event_seq,
                                AlertEventKind::Reopened,
                                AlertState::Open,
                                *severity,
                                entered_flap,
                                entered_flap,
                                open_notify_eligible,
                                open_notify_after_ms,
                                detail.clone(),
                                now_ms,
                            );
                            next.opened_or_reopened_seq = next.last_event_seq;
                            next.opened_or_reopened_notify_eligible = open_notify_eligible;
                            next.opened_or_reopened_notify_after_ms = open_notify_after_ms;
                            if entered_flap {
                                push_event(
                                    &mut events,
                                    tenant_id,
                                    &reopen_id,
                                    &mut next.last_event_seq,
                                    AlertEventKind::FlappingSuppressed,
                                    AlertState::Open,
                                    *severity,
                                    true,
                                    true,
                                    true,
                                    None,
                                    BTreeMap::from([(
                                        "transitions_in_window".to_owned(),
                                        Value::Int(i64::try_from(transition_count).unwrap_or(i64::MAX)),
                                    )]),
                                    now_ms,
                                );
                            }
                            AlertMutation::Reopen {
                                alert_id: reopen_id,
                                severity: *severity,
                                title: title.clone(),
                                detail: detail.clone(),
                                flapping: next.flapping,
                                flapping_since_ms: next.flapping_since_ms,
                                notify_due_at_ms: Some(reopen_notify_at),
                            }
                        } else {
                            next.notify_due_at_ms = Some(reopen_notify_at);
                            next.incident_epoch = next.incident_epoch.saturating_add(1);
                            let new_alert_id = alert_incident_id(tenant_id, dedup_key, next.incident_epoch);
                            next.alert_id = Some(new_alert_id.clone());
                            next.last_event_seq = 0;
                            next.delivery_watermark_seq = 0;
                            next.last_resolved_alert_id = None;
                            next.last_resolved_at_ms = None;
                            next.last_resolved_reason = None;
                            push_event(
                                &mut events,
                                tenant_id,
                                &new_alert_id,
                                &mut next.last_event_seq,
                                AlertEventKind::Opened,
                                AlertState::Open,
                                *severity,
                                entered_flap,
                                entered_flap,
                                open_notify_eligible,
                                open_notify_after_ms,
                                detail.clone(),
                                now_ms,
                            );
                            next.opened_or_reopened_seq = next.last_event_seq;
                            next.opened_or_reopened_notify_eligible = open_notify_eligible;
                            next.opened_or_reopened_notify_after_ms = open_notify_after_ms;
                            if entered_flap {
                                push_event(
                                    &mut events,
                                    tenant_id,
                                    &new_alert_id,
                                    &mut next.last_event_seq,
                                    AlertEventKind::FlappingSuppressed,
                                    AlertState::Open,
                                    *severity,
                                    true,
                                    true,
                                    true,
                                    None,
                                    BTreeMap::from([(
                                        "transitions_in_window".to_owned(),
                                        Value::Int(i64::try_from(transition_count).unwrap_or(i64::MAX)),
                                    )]),
                                    now_ms,
                                );
                            }
                            AlertMutation::Open {
                                alert_id: new_alert_id,
                                severity: *severity,
                                title: title.clone(),
                                detail: detail.clone(),
                                flapping: next.flapping,
                                flapping_since_ms: next.flapping_since_ms,
                                notify_due_at_ms: Some(reopen_notify_at),
                            }
                        }
                    } else {
                        AlertMutation::None
                    }
                }
                MonitorPhase::Open | MonitorPhase::Recovering => {
                    next.phase = MonitorPhase::Open;
                    next.consecutive_ok = 0;
                    next.first_ok_at_ms = None;
                    let alert_id = next
                        .alert_id
                        .clone()
                        .unwrap_or_else(|| alert_incident_id(tenant_id, dedup_key, next.incident_epoch.max(1)));
                    let state_after = next.alert_state.unwrap_or(AlertState::Open);
                    let mut schedule_notify_at_ms = None;
                    let mut bump_version = stale_cleared_event;

                    // AL-7.3 & AL-7.4: While flapping, track polarity stability and clear once stable >= flap_clear_ms.
                    if next.flapping {
                        if prev_sample_failing != Some(true) {
                            next.flap_stable_since_ms = Some(now_ms);
                        } else if let Some(stable_since) = next.flap_stable_since_ms
                            && now_ms.saturating_sub(stable_since) >= config.flap_clear_ms
                        {
                            next.flapping = false;
                            next.flapping_since_ms = None;
                            next.flap_stable_since_ms = None;
                            next.flap_transitions_ms.clear();
                            push_event(
                                &mut events,
                                tenant_id,
                                &alert_id,
                                &mut next.last_event_seq,
                                AlertEventKind::FlapCleared,
                                state_after,
                                *severity,
                                false,
                                false,
                                true,
                                None,
                                detail.clone(),
                                now_ms,
                            );
                            schedule_notify_at_ms = Some(now_ms);
                            bump_version = true;
                        }
                    }

                    // AL-14.3 / DF-41: Notify once when external authority map changes on an already-open incident.
                    if let Some(new_digest) = owners_digest
                        && prev_owners.as_deref() != Some(new_digest.as_str())
                    {
                        let notify_eligible = !next.flapping;
                        push_event(
                            &mut events,
                            tenant_id,
                            &alert_id,
                            &mut next.last_event_seq,
                            AlertEventKind::AuthorityChanged,
                            state_after,
                            *severity,
                            next.flapping,
                            next.flapping,
                            notify_eligible,
                            None,
                            detail.clone(),
                            now_ms,
                        );
                        if notify_eligible {
                            schedule_notify_at_ms = Some(now_ms);
                        }
                        bump_version = true;
                    }

                    AlertMutation::UpdateActive {
                        alert_id,
                        severity: *severity,
                        title: Some(title.clone()),
                        detail: Some(detail.clone()),
                        bump_occurrences: true,
                        bump_version,
                        flapping: next.flapping,
                        flapping_since_ms: next.flapping_since_ms,
                        observation_stale: false,
                        observation_stale_at_ms: None,
                        schedule_notify_at_ms,
                    }
                }
            };

            update_stale_due(&mut next, config, now_ms, obs_ms);
            Ok(MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation, events })
        }
        MonitorEval::Healthy => {
            next.last_sample_failing = Some(false);
            let alert_mutation = match next.phase {
                MonitorPhase::Healthy => AlertMutation::None,
                MonitorPhase::Debouncing => {
                    // AL-6.2: Healthy observation cancels debouncing cleanly with zero incident opened.
                    next.phase = MonitorPhase::Healthy;
                    next.consecutive_fail = 0;
                    next.first_fail_at_ms = None;
                    AlertMutation::None
                }
                MonitorPhase::Open | MonitorPhase::Recovering => {
                    let alert_id = next
                        .alert_id
                        .clone()
                        .unwrap_or_else(|| alert_incident_id(tenant_id, dedup_key, next.incident_epoch.max(1)));
                    let state_after = next.alert_state.unwrap_or(AlertState::Open);
                    let sev = next.last_severity.unwrap_or(AlertSeverity::Warning);

                    if next.flapping {
                        // AL-7.3 & AL-7.4: While flapping, healthy observations do not resolve until stable >= flap_clear_ms.
                        next.phase = MonitorPhase::Open;
                        next.consecutive_ok = 0;
                        next.first_ok_at_ms = None;
                        if prev_sample_failing != Some(false) {
                            next.flap_stable_since_ms = Some(now_ms);
                        }
                        let stable_enough = next
                            .flap_stable_since_ms
                            .is_some_and(|since| now_ms.saturating_sub(since) >= config.flap_clear_ms);
                        if stable_enough {
                            next.flapping = false;
                            next.flapping_since_ms = None;
                            next.flap_stable_since_ms = None;
                            next.flap_transitions_ms.clear();
                            push_event(
                                &mut events,
                                tenant_id,
                                &alert_id,
                                &mut next.last_event_seq,
                                AlertEventKind::FlapCleared,
                                state_after,
                                sev,
                                false,
                                false,
                                false,
                                None,
                                BTreeMap::new(),
                                now_ms,
                            );
                            resolve_active_incident(
                                tenant_id,
                                &alert_id,
                                sev,
                                config.recovery_reason,
                                &mut next,
                                &mut events,
                                now_ms,
                                false,
                            )
                        } else if stale_cleared_event {
                            AlertMutation::UpdateActive {
                                alert_id,
                                severity: sev,
                                title: None,
                                detail: None,
                                bump_occurrences: false,
                                bump_version: true,
                                flapping: true,
                                flapping_since_ms: next.flapping_since_ms,
                                observation_stale: false,
                                observation_stale_at_ms: None,
                                schedule_notify_at_ms: None,
                            }
                        } else {
                            AlertMutation::None
                        }
                    } else {
                        // AL-6.4: Recovery debounce.
                        if next.phase == MonitorPhase::Open {
                            next.phase = MonitorPhase::Recovering;
                            next.consecutive_ok = 1;
                            next.first_ok_at_ms = Some(obs_ms);
                        } else {
                            next.consecutive_ok = next.consecutive_ok.saturating_add(1);
                        }
                        let first_ok = next.first_ok_at_ms.unwrap_or(obs_ms);
                        let elapsed = obs_ms.saturating_sub(first_ok);
                        if next.consecutive_ok >= config.recovery_samples && elapsed >= config.recovery_ms {
                            let transition_count =
                                record_flap_transition(&mut next.flap_transitions_ms, now_ms, config.flap_window_ms);
                            if transition_count >= usize::try_from(config.flap_enter_transitions).unwrap_or(usize::MAX)
                            {
                                // AL-7.2: Entering flapping during recovery suppresses resolution.
                                next.phase = MonitorPhase::Open;
                                next.consecutive_ok = 0;
                                next.first_ok_at_ms = None;
                                next.flapping = true;
                                next.flapping_since_ms = Some(now_ms);
                                next.flap_stable_since_ms = Some(now_ms);
                                next.notify_due_at_ms = Some(next.notify_due_at_ms.unwrap_or(now_ms));
                                push_event(
                                    &mut events,
                                    tenant_id,
                                    &alert_id,
                                    &mut next.last_event_seq,
                                    AlertEventKind::FlappingSuppressed,
                                    state_after,
                                    sev,
                                    true,
                                    true,
                                    true,
                                    None,
                                    BTreeMap::from([(
                                        "transitions_in_window".to_owned(),
                                        Value::Int(i64::try_from(transition_count).unwrap_or(i64::MAX)),
                                    )]),
                                    now_ms,
                                );
                                AlertMutation::UpdateActive {
                                    alert_id,
                                    severity: sev,
                                    title: None,
                                    detail: None,
                                    bump_occurrences: false,
                                    bump_version: true,
                                    flapping: true,
                                    flapping_since_ms: Some(now_ms),
                                    observation_stale: false,
                                    observation_stale_at_ms: None,
                                    schedule_notify_at_ms: Some(now_ms),
                                }
                            } else {
                                let coalesced_away = coalesce_ms > 0
                                    && next.opened_or_reopened_seq > 0
                                    && next.opened_or_reopened_notify_eligible
                                    && next.delivery_watermark_seq < next.opened_or_reopened_seq
                                    && next
                                        .opened_or_reopened_notify_after_ms
                                        .or(next.notify_due_at_ms)
                                        .is_some_and(|due| due > now_ms);
                                resolve_active_incident(
                                    tenant_id,
                                    &alert_id,
                                    sev,
                                    config.recovery_reason,
                                    &mut next,
                                    &mut events,
                                    now_ms,
                                    coalesced_away,
                                )
                            }
                        } else if stale_cleared_event {
                            AlertMutation::UpdateActive {
                                alert_id,
                                severity: sev,
                                title: None,
                                detail: None,
                                bump_occurrences: false,
                                bump_version: true,
                                flapping: false,
                                flapping_since_ms: None,
                                observation_stale: false,
                                observation_stale_at_ms: None,
                                schedule_notify_at_ms: None,
                            }
                        } else {
                            AlertMutation::None
                        }
                    }
                }
            };

            update_stale_due(&mut next, config, now_ms, obs_ms);
            Ok(MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation, events })
        }
    }
}

#[expect(clippy::too_many_arguments, reason = "pure helper transitioning an active incident to resolved")]
fn resolve_active_incident(
    tenant_id: &Id,
    alert_id: &Id,
    severity: AlertSeverity,
    reason: AlertResolvedReason,
    next: &mut MonitorSnapshot,
    events: &mut Vec<PlannedAlertEvent>,
    now_ms: u64,
    coalesced_away: bool,
) -> AlertMutation {
    let opened_or_reopened_seq = next.opened_or_reopened_seq;
    let event_kind =
        if reason == AlertResolvedReason::Recovered { AlertEventKind::Recovered } else { AlertEventKind::Resolved };
    let notify_eligible = !coalesced_away;
    let mut detail = BTreeMap::new();
    detail.insert("resolved_reason".to_owned(), Value::Str(reason.as_str().to_owned()));
    push_event(
        events,
        tenant_id,
        alert_id,
        &mut next.last_event_seq,
        event_kind,
        AlertState::Resolved,
        severity,
        false,
        coalesced_away,
        notify_eligible,
        None,
        detail,
        now_ms,
    );
    if coalesced_away {
        next.delivery_watermark_seq = next.last_event_seq;
        next.notify_due_at_ms = None;
    } else {
        next.notify_due_at_ms = Some(next.notify_due_at_ms.unwrap_or(now_ms));
    }
    next.opened_or_reopened_seq = 0;
    next.opened_or_reopened_notify_eligible = false;
    next.opened_or_reopened_notify_after_ms = None;
    next.phase = MonitorPhase::Healthy;
    next.alert_id = None;
    next.alert_state = Some(AlertState::Resolved);
    next.last_resolved_alert_id = Some(alert_id.clone());
    next.last_resolved_at_ms = Some(now_ms);
    next.last_resolved_reason = Some(reason);
    next.last_resolved_event_seq = next.last_event_seq;
    next.consecutive_fail = 0;
    next.first_fail_at_ms = None;
    next.consecutive_ok = 0;
    next.first_ok_at_ms = None;
    next.observation_stale = false;
    next.observation_stale_at_ms = None;
    next.stale_due_at_ms = None;
    next.last_owners_digest = None;

    AlertMutation::Resolve {
        alert_id: alert_id.clone(),
        reason,
        schedule_notify_at_ms: if coalesced_away { None } else { Some(now_ms) },
        clear_notify: coalesced_away,
        delivery_watermark_seq: next.delivery_watermark_seq,
        opened_or_reopened_seq,
    }
}

/// Unconditionally closes an active incident (including `acknowledged` or `flapping`) or clears a pending
/// debounce when a monitor is disabled or no longer applicable (`AL-6.3`, `AL-47.3`, `BK-24.2`).
///
/// Emits `AlertEventKind::Resolved` with `AlertResolvedReason::MonitorDisabled` and `notify_eligible = false`,
/// clears `flapping` and `flap_transitions_ms`, preserves any undrained opening delivery (`clear_notify: false`),
/// and marks `last_resolved_reason = Some(MonitorDisabled)` so `AL-6.3` never reopens it within `reopen_window_ms`.
#[must_use]
pub fn resolve_monitor_disabled(tenant_id: &Id, snapshot: &MonitorSnapshot, now_ms: u64) -> MonitorEvalOutput {
    let mut next = snapshot.clone();
    let mut events = Vec::new();
    match next.phase {
        MonitorPhase::Healthy => {
            if next.alert_id.is_none()
                && !next.flapping
                && next.stale_due_at_ms.is_none()
                && next.consecutive_fail == 0
                && next.consecutive_ok == 0
            {
                return MonitorEvalOutput {
                    outcome: EvalOutcome::NoOpinion,
                    next,
                    alert_mutation: AlertMutation::None,
                    events,
                };
            }
            next.flapping = false;
            next.flapping_since_ms = None;
            next.flap_stable_since_ms = None;
            next.flap_transitions_ms.clear();
            next.stale_due_at_ms = None;
            next.consecutive_fail = 0;
            next.first_fail_at_ms = None;
            next.consecutive_ok = 0;
            next.first_ok_at_ms = None;
            MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation: AlertMutation::None, events }
        }
        MonitorPhase::Debouncing => {
            next.phase = MonitorPhase::Healthy;
            next.consecutive_fail = 0;
            next.first_fail_at_ms = None;
            next.consecutive_ok = 0;
            next.first_ok_at_ms = None;
            next.flapping = false;
            next.flapping_since_ms = None;
            next.flap_stable_since_ms = None;
            next.flap_transitions_ms.clear();
            next.stale_due_at_ms = None;
            MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation: AlertMutation::None, events }
        }
        MonitorPhase::Open | MonitorPhase::Recovering => {
            let Some(alert_id) = next.alert_id.clone() else {
                next.phase = MonitorPhase::Healthy;
                next.flapping = false;
                next.flapping_since_ms = None;
                next.flap_stable_since_ms = None;
                next.flap_transitions_ms.clear();
                next.stale_due_at_ms = None;
                next.consecutive_ok = 0;
                next.first_ok_at_ms = None;
                return MonitorEvalOutput {
                    outcome: EvalOutcome::Applied,
                    next,
                    alert_mutation: AlertMutation::None,
                    events,
                };
            };
            let sev = next.last_severity.unwrap_or(AlertSeverity::Warning);
            let opened_or_reopened_seq = next.opened_or_reopened_seq;
            push_event(
                &mut events,
                tenant_id,
                &alert_id,
                &mut next.last_event_seq,
                AlertEventKind::Resolved,
                AlertState::Resolved,
                sev,
                false,
                false,
                false,
                None,
                BTreeMap::from([(
                    "resolved_reason".to_owned(),
                    Value::Str(AlertResolvedReason::MonitorDisabled.as_str().to_owned()),
                )]),
                now_ms,
            );
            next.opened_or_reopened_seq = 0;
            next.opened_or_reopened_notify_eligible = false;
            next.opened_or_reopened_notify_after_ms = None;
            next.phase = MonitorPhase::Healthy;
            next.alert_id = None;
            next.alert_state = Some(AlertState::Resolved);
            next.last_resolved_alert_id = Some(alert_id.clone());
            next.last_resolved_at_ms = Some(now_ms);
            next.last_resolved_reason = Some(AlertResolvedReason::MonitorDisabled);
            next.last_resolved_event_seq = next.last_event_seq;
            next.consecutive_fail = 0;
            next.first_fail_at_ms = None;
            next.consecutive_ok = 0;
            next.first_ok_at_ms = None;
            next.flapping = false;
            next.flapping_since_ms = None;
            next.flap_stable_since_ms = None;
            next.flap_transitions_ms.clear();
            next.observation_stale = false;
            next.observation_stale_at_ms = None;
            next.stale_due_at_ms = None;
            next.last_owners_digest = None;

            let alert_mutation = AlertMutation::Resolve {
                alert_id,
                reason: AlertResolvedReason::MonitorDisabled,
                schedule_notify_at_ms: None,
                clear_notify: false,
                delivery_watermark_seq: next.delivery_watermark_seq,
                opened_or_reopened_seq,
            };
            MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation, events }
        }
    }
}

/// Applies `AL-8` stale-expiry logic when `now_ms >= stale_due_at_ms`.
///
/// Never resolves a failing incident because observations stopped arriving (`Q-50`).
///
/// # Errors
///
/// [`MonitorConfigError`] if `config` violates `AL-6`.
pub fn expire_stale_monitor(
    tenant_id: &Id,
    dedup_key: &str,
    config: &MonitorPolicyConfig,
    snapshot: &MonitorSnapshot,
    now_ms: u64,
) -> Result<MonitorEvalOutput, MonitorConfigError> {
    config.validate()?;
    let Some(due_at) = snapshot.stale_due_at_ms else {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::NoOpinion,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    };
    if now_ms < due_at {
        return Ok(MonitorEvalOutput {
            outcome: EvalOutcome::NoOpinion,
            next: snapshot.clone(),
            alert_mutation: AlertMutation::None,
            events: Vec::new(),
        });
    }

    let mut next = snapshot.clone();
    let mut events = Vec::new();
    let alert_mutation = match next.phase {
        MonitorPhase::Healthy => {
            next.stale_due_at_ms = None;
            AlertMutation::None
        }
        MonitorPhase::Debouncing => {
            // AL-8.1: Stale partial debounce resets to healthy with zero incident opened.
            next.phase = MonitorPhase::Healthy;
            next.consecutive_fail = 0;
            next.first_fail_at_ms = None;
            next.stale_due_at_ms = None;
            AlertMutation::None
        }
        MonitorPhase::Open | MonitorPhase::Recovering => {
            // AL-8.2: Cancel partial recovery and mark active incident observation_stale without resolving.
            next.phase = MonitorPhase::Open;
            next.consecutive_ok = 0;
            next.first_ok_at_ms = None;
            next.stale_due_at_ms = None;
            if next.observation_stale {
                AlertMutation::None
            } else {
                let alert_id = next
                    .alert_id
                    .clone()
                    .unwrap_or_else(|| alert_incident_id(tenant_id, dedup_key, next.incident_epoch.max(1)));
                let state_after = next.alert_state.unwrap_or(AlertState::Open);
                let sev = next.last_severity.unwrap_or(AlertSeverity::Warning);
                next.observation_stale = true;
                next.observation_stale_at_ms = Some(now_ms);
                let mut detail = BTreeMap::new();
                detail.insert(
                    "stale_after_ms".to_owned(),
                    Value::Int(i64::try_from(config.stale_after_ms).unwrap_or(i64::MAX)),
                );
                if let Some(last_obs) = next.last_observed_at_ms {
                    detail.insert(
                        "last_observed_at_ms".to_owned(),
                        Value::Int(i64::try_from(last_obs).unwrap_or(i64::MAX)),
                    );
                }
                push_event(
                    &mut events,
                    tenant_id,
                    &alert_id,
                    &mut next.last_event_seq,
                    AlertEventKind::StaleMarked,
                    state_after,
                    sev,
                    next.flapping,
                    true,
                    false,
                    None,
                    detail,
                    now_ms,
                );
                AlertMutation::UpdateActive {
                    alert_id,
                    severity: sev,
                    title: None,
                    detail: None,
                    bump_occurrences: false,
                    bump_version: true,
                    flapping: next.flapping,
                    flapping_since_ms: next.flapping_since_ms,
                    observation_stale: true,
                    observation_stale_at_ms: Some(now_ms),
                    schedule_notify_at_ms: None,
                }
            }
        }
    };

    Ok(MonitorEvalOutput { outcome: EvalOutcome::Applied, next, alert_mutation, events })
}

// =========================================================================================================
// Pure built-in monitor evaluators (`AL-10` to `AL-17`)
// =========================================================================================================

/// Threshold configuration for `disk_space` (`AL-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DiskSpaceConfig {
    /// Free-space warning threshold in per-mille (`0..=1000`, default `100` = 10.0%).
    pub warning_free_permille: u16,
    /// Free-space critical threshold in per-mille (`0..=warning_free_permille`, default `50` = 5.0%).
    pub critical_free_permille: u16,
}

impl Default for DiskSpaceConfig {
    fn default() -> Self {
        Self {
            warning_free_permille: DISK_WARNING_FREE_PERMILLE_DEFAULT,
            critical_free_permille: DISK_CRITICAL_FREE_PERMILLE_DEFAULT,
        }
    }
}

impl DiskSpaceConfig {
    /// Validates `critical_free_permille <= warning_free_permille <= 1000` (`AL-10`).
    ///
    /// # Errors
    ///
    /// [`MonitorConfigError::InvalidThresholdConfig`] if bounds are violated.
    pub fn validate(&self) -> Result<(), MonitorConfigError> {
        if self.warning_free_permille > 1000 || self.critical_free_permille > self.warning_free_permille {
            return Err(MonitorConfigError::InvalidThresholdConfig(
                "disk thresholds must satisfy critical_free_permille <= warning_free_permille <= 1000",
            ));
        }
        Ok(())
    }
}

/// Evaluated disk-space finding for one unique non-empty mount point (`AL-10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiskSpaceFinding {
    /// Raw mount point string (untrusted text, `AL-2`).
    pub mount: String,
    /// Bounded deterministic `dedup_key = "disk_space:<device_id>:<hash>"` (`AL-3`).
    pub dedup_key: String,
    /// Verdict for this mount.
    pub verdict: MonitorEval,
}

/// Evaluates `heartbeat.disks` under `AL-10` using exact `u128` cross-multiplication (no floats).
///
/// Ignores empty mounts and zero-byte volumes (`total_kib == 0`), clamps `free_kib <= total_kib`, and
/// collapses duplicate mount strings in one heartbeat to the worst free ratio.
///
/// # Errors
///
/// [`MonitorConfigError::InvalidThresholdConfig`] if `config` is invalid.
pub fn evaluate_disk_space(
    device_id: &Id,
    disks: &[Disk],
    config: &DiskSpaceConfig,
) -> Result<Vec<DiskSpaceFinding>, MonitorConfigError> {
    config.validate()?;
    let mut best_by_mount: BTreeMap<&str, (u64, u64)> = BTreeMap::new();
    for disk in disks {
        if disk.mount.is_empty() || disk.total_kib == 0 {
            continue;
        }
        let clamped_free = disk.free_kib.min(disk.total_kib);
        best_by_mount
            .entry(disk.mount.as_str())
            .and_modify(|(prev_total, prev_free)| {
                // Keep the lower free ratio: clamped_free / total < prev_free / prev_total
                if u128::from(clamped_free) * u128::from(*prev_total)
                    < u128::from(*prev_free) * u128::from(disk.total_kib)
                {
                    *prev_total = disk.total_kib;
                    *prev_free = clamped_free;
                }
            })
            .or_insert((disk.total_kib, clamped_free));
    }

    let mut out = Vec::with_capacity(best_by_mount.len());
    for (mount, (total_kib, free_kib)) in best_by_mount {
        let dedup_key = format!("disk_space:{device_id}:{}", alert_dedup_hash(mount));
        let lhs = u128::from(free_kib) * 1000;
        let crit_rhs = u128::from(total_kib) * u128::from(config.critical_free_permille);
        let warn_rhs = u128::from(total_kib) * u128::from(config.warning_free_permille);
        let free_permille = u64::try_from(lhs / u128::from(total_kib)).unwrap_or(1000);

        let verdict = if lhs <= crit_rhs {
            let mut detail = BTreeMap::new();
            detail.insert("mount".to_owned(), Value::Str(mount.to_owned()));
            detail.insert("free_kib".to_owned(), Value::Int(i64::try_from(free_kib).unwrap_or(i64::MAX)));
            detail.insert("total_kib".to_owned(), Value::Int(i64::try_from(total_kib).unwrap_or(i64::MAX)));
            detail.insert("free_permille".to_owned(), Value::Int(i64::try_from(free_permille).unwrap_or(1000)));
            detail.insert("threshold_permille".to_owned(), Value::Int(i64::from(config.critical_free_permille)));
            MonitorEval::Failing {
                severity: AlertSeverity::Critical,
                title: "Critically low disk space".to_owned(),
                detail,
                owners_digest: None,
            }
        } else if lhs <= warn_rhs {
            let mut detail = BTreeMap::new();
            detail.insert("mount".to_owned(), Value::Str(mount.to_owned()));
            detail.insert("free_kib".to_owned(), Value::Int(i64::try_from(free_kib).unwrap_or(i64::MAX)));
            detail.insert("total_kib".to_owned(), Value::Int(i64::try_from(total_kib).unwrap_or(i64::MAX)));
            detail.insert("free_permille".to_owned(), Value::Int(i64::try_from(free_permille).unwrap_or(1000)));
            detail.insert("threshold_permille".to_owned(), Value::Int(i64::from(config.warning_free_permille)));
            MonitorEval::Failing {
                severity: AlertSeverity::Warning,
                title: "Low disk space".to_owned(),
                detail,
                owners_digest: None,
            }
        } else {
            MonitorEval::Healthy
        };
        out.push(DiskSpaceFinding { mount: mount.to_owned(), dedup_key, verdict });
    }
    Ok(out)
}

/// Configuration for watching one operating system service (`AL-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceWatchRule {
    /// Service name to watch (matched ASCII case-insensitively).
    pub service_name: String,
    /// When `true`, absence from `services` is failing; when `false`, absence yields `NoOpinion`.
    pub require_present: bool,
}

/// Evaluates `inventory.services` against one watched service rule (`AL-11`).
#[must_use]
pub fn evaluate_service_state(
    device_id: &Id,
    services: &Observed<Vec<ServiceInfo>>,
    rule: &ServiceWatchRule,
) -> (String, MonitorEval) {
    let lower = rule.service_name.to_ascii_lowercase();
    let dedup_key = format!("service_state:{device_id}:{}", alert_dedup_hash(&lower));
    if services.status != ObservationStatus::Ok {
        return (dedup_key, MonitorEval::NoOpinion);
    }
    let Some(list) = &services.value else {
        return (dedup_key, MonitorEval::NoOpinion);
    };

    let mut matched_any = false;
    let mut non_running: Option<&ServiceInfo> = None;
    for svc in list {
        if svc.name.to_ascii_lowercase() == lower {
            matched_any = true;
            if svc.state != ServiceState::Running && non_running.is_none() {
                non_running = Some(svc);
            }
        }
    }

    if let Some(svc) = non_running {
        let mut detail = BTreeMap::new();
        detail.insert("service_name".to_owned(), Value::Str(svc.name.clone()));
        detail.insert("state".to_owned(), Value::Str(service_state_str(svc.state).to_owned()));
        detail.insert("expected_state".to_owned(), Value::Str("running".to_owned()));
        return (
            dedup_key,
            MonitorEval::Failing {
                severity: AlertSeverity::High,
                title: "Monitored service is not running".to_owned(),
                detail,
                owners_digest: None,
            },
        );
    }

    if matched_any {
        return (dedup_key, MonitorEval::Healthy);
    }

    if rule.require_present {
        let mut detail = BTreeMap::new();
        detail.insert("service_name".to_owned(), Value::Str(rule.service_name.clone()));
        detail.insert("state".to_owned(), Value::Str("missing".to_owned()));
        detail.insert("expected_state".to_owned(), Value::Str("running".to_owned()));
        (
            dedup_key,
            MonitorEval::Failing {
                severity: AlertSeverity::High,
                title: "Required service is missing".to_owned(),
                detail,
                owners_digest: None,
            },
        )
    } else {
        (dedup_key, MonitorEval::NoOpinion)
    }
}

const fn service_state_str(state: ServiceState) -> &'static str {
    match state {
        ServiceState::Running => "running",
        ServiceState::Stopped => "stopped",
        ServiceState::Paused => "paused",
        ServiceState::StartPending => "start_pending",
        ServiceState::StopPending => "stop_pending",
        ServiceState::Unknown => "unknown",
    }
}

/// Configuration for one event-log match rule (`AL-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogRuleConfig {
    /// Stable rule identifier (embedded via `alert_dedup_hash`).
    pub rule_key: String,
    /// Windows Event Log channel name (e.g., `"System"`, `"Application"`).
    pub channel: String,
    /// Minimum match count within `match_window_ms` required to trigger (`>= 1`).
    pub min_matches: u32,
    /// Window length in milliseconds (default `900_000` = 15 min).
    pub match_window_ms: u64,
    /// Alert severity when triggered (default `Warning`).
    pub severity: AlertSeverity,
}

impl EventLogRuleConfig {
    /// Validates `AL-12` / `PR-178` / `PR-179` rule bounds (`rule_key`, `channel`, `min_matches` in
    /// `1..=1_000`, `match_window_ms` in `1..=MAX_MONITOR_WINDOW_MS`).
    ///
    /// # Errors
    ///
    /// [`MonitorConfigError::InvalidThresholdConfig`] on invalid fields.
    pub fn validate(&self) -> Result<(), MonitorConfigError> {
        if !is_valid_event_log_rule_key(&self.rule_key)
            || !is_valid_event_log_text(&self.channel, MAX_EVENT_LOG_CHANNEL_BYTES)
            || self.min_matches == 0
            || self.min_matches > DEFAULT_EVENT_LOG_SCAN_CAP
            || self.match_window_ms == 0
            || self.match_window_ms > MAX_MONITOR_WINDOW_MS
        {
            return Err(MonitorConfigError::InvalidThresholdConfig(
                "event log rule requires valid rule_key/channel, min_matches in 1..=1000, match_window_ms in 1..=604800000",
            ));
        }
        Ok(())
    }
}

/// Evaluates an event-log match count for one fresh checkpoint under `AL-12`.
///
/// - `match_count >= min_matches` → `Failing`
/// - `0 < match_count < min_matches` → `SubThreshold` (cancels partial quiet recovery without opening)
/// - `match_count == 0` → `Healthy` (advances quiet-window recovery toward `StaleQuietWindow`)
///
/// # Errors
///
/// [`MonitorConfigError::InvalidThresholdConfig`] if `rule` is invalid.
pub fn evaluate_event_log_matches(
    device_id: &Id,
    rule: &EventLogRuleConfig,
    match_count: u32,
    extra_detail: BTreeMap<String, Value>,
) -> Result<(String, MonitorEval), MonitorConfigError> {
    rule.validate()?;
    let dedup_key = format!("event_log_match:{device_id}:{}", alert_dedup_hash(&rule.rule_key));
    let mut detail = extra_detail;
    detail.insert("rule_key".to_owned(), Value::Str(rule.rule_key.clone()));
    detail.insert("channel".to_owned(), Value::Str(rule.channel.clone()));
    detail.insert("match_count".to_owned(), Value::Int(i64::from(match_count)));
    detail.insert("min_matches".to_owned(), Value::Int(i64::from(rule.min_matches)));
    detail.insert("match_window_ms".to_owned(), Value::Int(i64::try_from(rule.match_window_ms).unwrap_or(i64::MAX)));

    if match_count >= rule.min_matches {
        Ok((
            dedup_key,
            MonitorEval::Failing {
                severity: rule.severity,
                title: "Event log match threshold exceeded".to_owned(),
                detail,
                owners_digest: None,
            },
        ))
    } else if match_count > 0 {
        Ok((dedup_key, MonitorEval::SubThreshold { detail }))
    } else {
        Ok((dedup_key, MonitorEval::Healthy))
    }
}

/// Allowlist configuration for `unexpected_local_admin` (`AL-13`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LocalAdminAllowlist {
    /// Allow canonical `S-1-5-21-<u32>-<u32>-<u32>-500` (built-in Administrator). Default `true`.
    pub allow_builtin_administrator: bool,
    /// Allow canonical `S-1-5-21-<u32>-<u32>-<u32>-512` (Domain Admins). Default `true`.
    pub allow_domain_admins: bool,
    /// Explicit allowlisted SIDs (compared ASCII case-insensitively).
    pub allowed_sids: BTreeSet<String>,
    /// Explicit allowlisted `(source, name_ascii_lower)` pairs.
    pub allowed_names: BTreeSet<(AccountSource, String)>,
}

impl Default for LocalAdminAllowlist {
    fn default() -> Self {
        Self {
            allow_builtin_administrator: true,
            allow_domain_admins: true,
            allowed_sids: BTreeSet::new(),
            allowed_names: BTreeSet::new(),
        }
    }
}

/// Returns `Some(rid)` iff `sid` is strictly a canonical Windows domain/machine SID of the form
/// `S-1-5-21-<u32>-<u32>-<u32>-<rid_u32>` (ASCII decimal digits, no leading `+`/`-`, `AL-13`).
#[must_use]
pub fn parse_windows_domain_rid(sid: &str) -> Option<u32> {
    let rest = sid.strip_prefix("S-1-5-21-").or_else(|| sid.strip_prefix("s-1-5-21-"))?;
    let mut parts = rest.split('-');
    let a = parts.next()?;
    let b = parts.next()?;
    let c = parts.next()?;
    let rid = parts.next()?;
    if parts.next().is_some() {
        return None;
    }
    let parse_u32 = |s: &str| -> Option<u32> {
        if s.is_empty() || !s.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        s.parse::<u32>().ok()
    };
    let _ = parse_u32(a)?;
    let _ = parse_u32(b)?;
    let _ = parse_u32(c)?;
    parse_u32(rid)
}

/// Evaluates `accounts.local_administrators` against `allowlist` under `AL-13`.
#[must_use]
pub fn evaluate_unexpected_local_admins(
    device_id: &Id,
    admins: &Observed<Vec<LocalAdmin>>,
    allowlist: &LocalAdminAllowlist,
) -> (String, MonitorEval) {
    let dedup_key = format!("unexpected_local_admin:{device_id}");
    if admins.status != ObservationStatus::Ok {
        return (dedup_key, MonitorEval::NoOpinion);
    }
    let Some(list) = &admins.value else {
        return (dedup_key, MonitorEval::NoOpinion);
    };

    let allowed_sids_lower: BTreeSet<String> = allowlist.allowed_sids.iter().map(|s| s.to_ascii_lowercase()).collect();
    let allowed_names_lower: BTreeSet<(AccountSource, String)> =
        allowlist.allowed_names.iter().map(|(src, name)| (*src, name.to_ascii_lowercase())).collect();

    let mut unexpected: Vec<&LocalAdmin> = list
        .iter()
        .filter(|admin| {
            if let Some(sid) = &admin.sid {
                if let Some(rid) = parse_windows_domain_rid(sid)
                    && ((allowlist.allow_builtin_administrator && rid == 500)
                        || (allowlist.allow_domain_admins && rid == 512))
                {
                    return false;
                }
                if allowed_sids_lower.contains(&sid.to_ascii_lowercase()) {
                    return false;
                }
            }
            !allowed_names_lower.contains(&(admin.source, admin.name.to_ascii_lowercase()))
        })
        .collect();

    if unexpected.is_empty() {
        return (dedup_key, MonitorEval::Healthy);
    }

    unexpected.sort_by(|a, b| a.sid.cmp(&b.sid).then_with(|| a.name.cmp(&b.name)));
    let total = unexpected.len();
    let entries: Vec<Value> = unexpected
        .into_iter()
        .take(UNEXPECTED_ADMIN_DETAIL_MAX)
        .map(|admin| {
            let mut m = BTreeMap::new();
            m.insert("name".to_owned(), Value::Str(admin.name.clone()));
            if let Some(sid) = &admin.sid {
                m.insert("sid".to_owned(), Value::Str(sid.clone()));
            }
            Value::Object(m)
        })
        .collect();

    let mut detail = BTreeMap::new();
    detail.insert("total_unexpected_count".to_owned(), Value::Int(i64::try_from(total).unwrap_or(i64::MAX)));
    detail.insert("members".to_owned(), Value::Array(entries));
    (
        dedup_key,
        MonitorEval::Failing {
            severity: AlertSeverity::High,
            title: "Unexpected local administrator detected".to_owned(),
            detail,
            owners_digest: None,
        },
    )
}

/// Computes `active_or_passive_since_ms` and evaluates Defender signature age (`AL-14.1`, `DF-14`).
///
/// Returns `(dedup_key, next_active_or_passive_since_ms, verdict)`.
#[must_use]
pub fn evaluate_defender_signature_age(
    device_id: &Id,
    obs: &DefenderReportObservation,
    max_age_hours: u64,
    prev_active_or_passive_since_ms: Option<u64>,
    boot_time_ms: Option<u64>,
    observed_at_ms: u64,
) -> (String, Option<u64>, MonitorEval) {
    let dedup_key = format!("defender_signature_age:{device_id}");
    if matches!(obs.running_mode, DefenderRunningMode::Off) {
        return (dedup_key, None, MonitorEval::Healthy);
    }

    let since_ms = prev_active_or_passive_since_ms
        .unwrap_or_else(|| boot_time_ms.map_or(observed_at_ms, |boot| boot.min(observed_at_ms)));
    let duration_ms = observed_at_ms.saturating_sub(since_ms);

    let age = if obs.signature_never_updated {
        SignatureAge::NeverUpdated
    } else if let Some(hours) = obs.signature_age_hours {
        SignatureAge::Hours(hours)
    } else {
        return (dedup_key, Some(since_ms), MonitorEval::NoOpinion);
    };

    if signature_age_alert_due(age, max_age_hours, obs.running_mode, duration_ms) {
        let mut detail = BTreeMap::new();
        detail.insert("max_age_hours".to_owned(), Value::Int(i64::try_from(max_age_hours).unwrap_or(i64::MAX)));
        detail.insert("signature_never_updated".to_owned(), Value::Bool(obs.signature_never_updated));
        if let Some(hours) = obs.signature_age_hours {
            detail.insert("signature_age_hours".to_owned(), Value::Int(i64::try_from(hours).unwrap_or(i64::MAX)));
        }
        detail.insert("active_or_passive_since_ms".to_owned(), Value::Int(i64::try_from(since_ms).unwrap_or(i64::MAX)));
        (
            dedup_key,
            Some(since_ms),
            MonitorEval::Failing {
                severity: AlertSeverity::High,
                title: "Defender antivirus signatures are out of date".to_owned(),
                detail,
                owners_digest: None,
            },
        )
    } else {
        (dedup_key, Some(since_ms), MonitorEval::Healthy)
    }
}

const fn exclusion_kind_setting_name(kind: ExclusionKind) -> &'static str {
    match kind {
        ExclusionKind::Path => "exclusion_paths",
        ExclusionKind::Extension => "exclusion_extensions",
        ExclusionKind::Process => "exclusion_processes",
        ExclusionKind::IpAddress => "exclusion_ip_addresses",
        ExclusionKind::AsrPath => "asr_exclusions",
    }
}

const ALL_EXCLUSION_KINDS: [ExclusionKind; 5] = [
    ExclusionKind::Path,
    ExclusionKind::Extension,
    ExclusionKind::Process,
    ExclusionKind::IpAddress,
    ExclusionKind::AsrPath,
];

/// Evaluates unauthorized Defender exclusions across all five `ExclusionKind`s (`AL-14.2`, `TM-21`, `DF-34`,
/// `DF-59`, `DF-62`).
///
/// Fails closed (`NoOpinion`) on `DF-55` empty/corrupt reports, inactive/passive Defender, or non-auditable/error
/// exclusion settings so open high-severity exclusion incidents are never falsely cleared.
#[must_use]
pub fn evaluate_defender_unauthorized_exclusions(
    device_id: &Id,
    report: &PolicyReport,
) -> Vec<(ExclusionKind, String, MonitorEval)> {
    let mut out = Vec::with_capacity(ALL_EXCLUSION_KINDS.len());
    let Some(defender) = &report.defender else {
        for kind in ALL_EXCLUSION_KINDS {
            let dedup_key = format!("defender_unauthorized_exclusion:{device_id}:{}", kind.as_str());
            out.push((kind, dedup_key, MonitorEval::NoOpinion));
        }
        return out;
    };

    let report_usable = report.policy_sha256.is_some()
        && !report.settings.is_empty()
        && defender.running_mode == DefenderRunningMode::Active;

    for kind in ALL_EXCLUSION_KINDS {
        let dedup_key = format!("defender_unauthorized_exclusion:{device_id}:{}", kind.as_str());
        if !report_usable {
            out.push((kind, dedup_key, MonitorEval::NoOpinion));
            continue;
        }
        let setting_name = exclusion_kind_setting_name(kind);
        let auditable = report.settings.get(setting_name).is_some_and(|s| {
            matches!(
                s.state,
                ComplianceState::Compliant
                    | ComplianceState::Repaired
                    | ComplianceState::Drift
                    | ComplianceState::ManagedElsewhere
            ) || (s.state == ComplianceState::NotEnforced && s.reason.as_deref() == Some("observation_only"))
        });
        if !auditable {
            out.push((kind, dedup_key, MonitorEval::NoOpinion));
            continue;
        }

        let verdict = match defender.unlisted_exclusions.get(&kind) {
            Some(bucket) if bucket.total_count >= 1 => {
                let entries: Vec<Value> = bucket
                    .entries
                    .iter()
                    .map(|e| {
                        let mut m = BTreeMap::new();
                        m.insert("value".to_owned(), Value::Str(e.value.clone()));
                        if let Some(owner) = e.owner {
                            m.insert("owner".to_owned(), Value::Str(owner.as_str().to_owned()));
                        }
                        Value::Object(m)
                    })
                    .collect();
                let mut detail = BTreeMap::new();
                detail.insert("exclusion_kind".to_owned(), Value::Str(kind.as_str().to_owned()));
                detail.insert(
                    "total_count".to_owned(),
                    Value::Int(i64::try_from(bucket.total_count).unwrap_or(i64::MAX)),
                );
                detail.insert("entries".to_owned(), Value::Array(entries));
                MonitorEval::Failing {
                    severity: AlertSeverity::High,
                    title: "Unauthorized Defender exclusion detected".to_owned(),
                    detail,
                    owners_digest: None,
                }
            }
            // AL-14.2: visible findings stand, but a partial ASR read cannot establish recovery.
            _ if kind == ExclusionKind::AsrPath
                && report.settings.iter().any(|(key, row)| {
                    matches!(row.state, ComplianceState::NotAuditable | ComplianceState::Error)
                        && key.strip_prefix("asr_rule_exclusions.").is_some_and(|guid| Id::parse(guid).is_ok())
                }) =>
            {
                MonitorEval::NoOpinion
            }
            _ => MonitorEval::Healthy,
        };
        out.push((kind, dedup_key, verdict));
    }
    out
}

/// Returns `true` when any setting in `report` reports an antivirus-ownership read error
/// (`status_read_error` under `DF-10` or `security_center_read_error` under `DF-48` / `H03-04`).
fn has_av_ownership_read_error(report: &PolicyReport) -> bool {
    report.settings.values().any(|s| {
        s.state == ComplianceState::Error
            && matches!(s.reason.as_deref(), Some("status_read_error" | "security_center_read_error"))
    })
}

/// Evaluates `defender_managed_elsewhere` (`AL-14.3`, `DF-41`, `DF-39`, `DF-56`) with a canonical
/// `owners_digest` so the server notifies once on open or when the `(setting -> owner)` map changes.
#[must_use]
pub fn evaluate_defender_managed_elsewhere(device_id: &Id, report: &PolicyReport) -> (String, MonitorEval) {
    let dedup_key = format!("defender_managed_elsewhere:{device_id}");
    if report.policy_sha256.is_none() || report.settings.is_empty() {
        return (dedup_key, MonitorEval::NoOpinion);
    }

    let mut owners_map: BTreeMap<String, Value> = BTreeMap::new();
    for (setting, row) in &report.settings {
        if row.state == ComplianceState::ManagedElsewhere
            && let Some(owner) = row.owner
        {
            owners_map.insert(setting.clone(), Value::Str(owner.as_str().to_owned()));
        }
    }

    if owners_map.is_empty() {
        if has_av_ownership_read_error(report) {
            return (dedup_key, MonitorEval::NoOpinion);
        }
        return (dedup_key, MonitorEval::Healthy);
    }

    let canonical = json::to_canonical(&Value::Object(owners_map.clone()));
    let owners_digest = alert_dedup_hash(&String::from_utf8_lossy(&canonical));
    let mut detail = BTreeMap::new();
    detail.insert("managed_settings_count".to_owned(), Value::Int(i64::try_from(owners_map.len()).unwrap_or(i64::MAX)));
    detail.insert("owners".to_owned(), Value::Object(owners_map));
    detail.insert("owners_digest".to_owned(), Value::Str(owners_digest.clone()));

    (
        dedup_key,
        MonitorEval::Failing {
            severity: AlertSeverity::Warning,
            title: "Defender settings are managed by another authority".to_owned(),
            detail,
            owners_digest: Some(owners_digest),
        },
    )
}

/// Evaluates `defender_off` (`AL-14.4`, `DF-49`, `DF-46`, `DF-56`).
#[must_use]
pub fn evaluate_defender_off(device_id: &Id, report: &PolicyReport) -> (String, MonitorEval) {
    let dedup_key = format!("defender_off:{device_id}");
    if report.policy_sha256.is_none() || report.settings.is_empty() {
        return (dedup_key, MonitorEval::NoOpinion);
    }
    let off_count = report.settings.values().filter(|s| s.state == ComplianceState::DefenderOff).count();
    if off_count == 0 {
        if has_av_ownership_read_error(report) {
            return (dedup_key, MonitorEval::NoOpinion);
        }
        return (dedup_key, MonitorEval::Healthy);
    }
    let mut detail = BTreeMap::new();
    detail.insert("defender_off_settings".to_owned(), Value::Int(i64::try_from(off_count).unwrap_or(i64::MAX)));
    if let Some(defender) = &report.defender
        && let Some(gpo) = defender.disable_antispyware_gpo
    {
        detail.insert("disable_antispyware_gpo".to_owned(), Value::Bool(gpo));
    }
    (
        dedup_key,
        MonitorEval::Failing {
            severity: AlertSeverity::High,
            title: "Microsoft Defender is inactive with no other antivirus".to_owned(),
            detail,
            owners_digest: None,
        },
    )
}

/// Evaluates `defender_tamper_protection` (`AL-14.5`, `DF-43`), failing closed to `NoOpinion` when
/// `expect_tamper_protection == On` and `tamper_protected` is `None`.
#[must_use]
pub fn evaluate_defender_tamper_protection(
    device_id: &Id,
    obs: &DefenderReportObservation,
    desired_expect_tp: &MergedScalar<PolicyValue<Toggle>>,
    profile: &DeviceProfile,
) -> (String, MonitorEval) {
    let dedup_key = format!("defender_tamper_protection:{device_id}");
    if matches!(desired_expect_tp.value, PolicyValue::Known(Toggle::On)) && obs.tamper_protected.is_none() {
        return (dedup_key, MonitorEval::NoOpinion);
    }
    if tamper_protection_alert_due(desired_expect_tp, obs.tamper_protected, profile) {
        let mut detail = BTreeMap::new();
        detail.insert("tamper_protected".to_owned(), Value::Bool(false));
        if let Some(src) = &obs.tamper_protection_source {
            detail.insert("tamper_protection_source".to_owned(), Value::Str(src.clone()));
        }
        (
            dedup_key,
            MonitorEval::Failing {
                severity: AlertSeverity::Warning,
                title: "Defender Tamper Protection is off".to_owned(),
                detail,
                owners_digest: None,
            },
        )
    } else {
        (dedup_key, MonitorEval::Healthy)
    }
}

/// Evaluates `defender_server_undeclared` (`AL-14.6`, `DF-60`, `DF-48`, `DF-64`, `Q-31`, `Q-267`).
///
/// Fails closed (`NoOpinion`) on non-Defender/missing-observation/`DF-55` empty reports, `status_read_error`,
/// and `DefenderOff` while primary antivirus remains undeclared (except a Windows client whose Security Center
/// has recovered with `server_primary_antivirus = NotApplicable(server_only)`).
#[must_use]
pub fn evaluate_defender_server_undeclared(
    device_id: &Id,
    report: &PolicyReport,
    profile: &DeviceProfile,
) -> (String, MonitorEval) {
    let dedup_key = format!("defender_server_undeclared:{device_id}");
    if report.family != DEFENDER_FAMILY || report.policy_sha256.is_none() || report.settings.is_empty() {
        return (dedup_key, MonitorEval::NoOpinion);
    }
    let Some(defender) = &report.defender else {
        return (dedup_key, MonitorEval::NoOpinion);
    };

    let spa_entry = report.settings.get("server_primary_antivirus");
    let spa_desired = spa_entry.and_then(|s| s.desired.as_ref());
    let undeclared_settings = report
        .settings
        .values()
        .filter(|s| {
            s.state == ComplianceState::NotEnforced && s.reason.as_deref() == Some("server_antivirus_undeclared")
        })
        .count();

    if undeclared_settings >= 1 {
        let mut detail = BTreeMap::new();
        detail.insert("reason".to_owned(), Value::Str("server_antivirus_undeclared".to_owned()));
        detail.insert(
            "undeclared_settings".to_owned(),
            Value::Int(i64::try_from(undeclared_settings).unwrap_or(i64::MAX)),
        );
        let spa_value = match spa_desired {
            None => "undeclared",
            Some(Value::Str(v)) if v == "undeclared" => "undeclared",
            _ => "unknown",
        };
        detail.insert("server_primary_antivirus".to_owned(), Value::Str(spa_value.to_owned()));
        if let Some(wsc) = defender.security_center_available {
            detail.insert("security_center_available".to_owned(), Value::Bool(wsc));
        }
        if let Some(role) = profile.windows_role {
            let role_str = match role {
                WindowsRole::Server => "server",
                WindowsRole::Client => "client",
            };
            detail.insert("windows_role".to_owned(), Value::Str(role_str.to_owned()));
        }
        let action_required = if profile.windows_role == Some(WindowsRole::Client)
            && defender.security_center_available == Some(false)
        {
            "Restore the Windows Security Center service on this client, or declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site."
        } else {
            "Declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site."
        };
        detail.insert("action_required".to_owned(), Value::Str(action_required.to_owned()));
        return (
            dedup_key,
            MonitorEval::Failing {
                severity: AlertSeverity::Warning,
                title: "Primary antivirus is undeclared; Defender is not enforced".to_owned(),
                detail,
                owners_digest: None,
            },
        );
    }

    if has_av_ownership_read_error(report) {
        return (dedup_key, MonitorEval::NoOpinion);
    }

    if report.settings.values().any(|s| s.state == ComplianceState::DefenderOff) {
        let spa_declared = matches!(spa_desired, Some(Value::Str(v)) if v == "defender" || v == "third_party");
        let client_wsc_recovered = profile.windows_role == Some(WindowsRole::Client)
            && defender.security_center_available == Some(true)
            && spa_entry.is_some_and(|s| {
                s.state == ComplianceState::NotApplicable && s.reason.as_deref() == Some("server_only")
            });
        if spa_declared || client_wsc_recovered {
            return (dedup_key, MonitorEval::Healthy);
        }
        return (dedup_key, MonitorEval::NoOpinion);
    }

    (dedup_key, MonitorEval::Healthy)
}

/// Evaluates `pending_reboot` from the canonical heartbeat flag (`AL-15`), attaching optional OS inventory
/// reasons strictly as display metadata.
#[must_use]
pub fn evaluate_pending_reboot(
    device_id: &Id,
    pending_reboot: bool,
    reasons: &[PendingRebootReason],
) -> (String, MonitorEval) {
    let dedup_key = format!("pending_reboot:{device_id}");
    if !pending_reboot {
        return (dedup_key, MonitorEval::Healthy);
    }
    let mut detail = BTreeMap::new();
    detail.insert("pending_reboot".to_owned(), Value::Bool(true));
    if !reasons.is_empty() {
        let vals = reasons.iter().map(|r| Value::Str(pending_reboot_reason_str(*r).to_owned())).collect();
        detail.insert("reasons".to_owned(), Value::Array(vals));
    }
    (
        dedup_key,
        MonitorEval::Failing {
            severity: AlertSeverity::Warning,
            title: "Device has a sustained pending reboot".to_owned(),
            detail,
            owners_digest: None,
        },
    )
}

const fn pending_reboot_reason_str(reason: PendingRebootReason) -> &'static str {
    match reason {
        PendingRebootReason::Cbs => "cbs",
        PendingRebootReason::ComputerRename => "computer_rename",
        PendingRebootReason::DomainJoin => "domain_join",
        PendingRebootReason::FileRename => "file_rename",
        PendingRebootReason::Other => "other",
        PendingRebootReason::WindowsUpdate => "windows_update",
    }
}

/// Evaluates `secure_boot_2023_missing` from `readiness.secure_boot_2023` (`AL-16`, `IN-11`).
#[must_use]
pub fn evaluate_secure_boot_2023(device_id: &Id, readiness: &SecureBoot2023Readiness) -> (String, MonitorEval) {
    let dedup_key = format!("secure_boot_2023_missing:{device_id}");
    match (readiness.firmware_capable, readiness.certificates_present) {
        (TriState::No | TriState::NotApplicable, _) | (TriState::Yes, TriState::Yes) => {
            (dedup_key, MonitorEval::Healthy)
        }
        (TriState::Unknown, _) | (TriState::Yes, TriState::Unknown | TriState::NotApplicable) => {
            (dedup_key, MonitorEval::NoOpinion)
        }
        (TriState::Yes, TriState::No) => {
            let has_error = readiness.error_code.is_some_and(|c| c != 0);
            let severity = if has_error { AlertSeverity::High } else { AlertSeverity::Warning };
            let mut detail = BTreeMap::new();
            detail.insert("firmware_capable".to_owned(), Value::Str("yes".to_owned()));
            detail.insert("certificates_present".to_owned(), Value::Str("no".to_owned()));
            if let Some(code) = readiness.error_code.filter(|&c| c != 0) {
                detail.insert("error_code".to_owned(), Value::Int(i64::from(code)));
            }
            (
                dedup_key,
                MonitorEval::Failing {
                    severity,
                    title: "2023 Secure Boot UEFI CA certificates are missing".to_owned(),
                    detail,
                    owners_digest: None,
                },
            )
        }
    }
}

// =========================================================================================================
// Site-grouped device-offline evaluator (`AL-17`)
// =========================================================================================================

/// Configuration for site-grouped device-offline evaluation (`AL-17`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SiteOfflineConfig {
    /// Per-device silence duration required to classify a monitored device as offline (default `180_000 ms`).
    pub offline_threshold_ms: u64,
    /// Coalescing hold before the site's first notification fires (default `60_000 ms`).
    pub coalesce_ms: u64,
    /// Underlying incident state-machine parameters (`AL-17.3`).
    pub state_machine: MonitorPolicyConfig,
}

impl Default for SiteOfflineConfig {
    fn default() -> Self {
        Self {
            offline_threshold_ms: DEVICE_OFFLINE_THRESHOLD_MS_DEFAULT,
            coalesce_ms: SITE_OFFLINE_COALESCE_MS_DEFAULT,
            state_machine: MonitorPolicyConfig::for_kind(MonitorKind::DeviceOffline),
        }
    }
}

/// One monitored device in a site evaluated by [`evaluate_site_offline`] (`AL-17.1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOfflineDeviceInput {
    /// Device identifier.
    pub device_id: Id,
    /// Last seen timestamp (`None` means never connected -> not monitored yet).
    pub last_seen_at_ms: Option<u64>,
    /// `true` if device is revoked.
    pub revoked: bool,
    /// `true` if device was cleanly uninstalled (`P2.6f` `agent_removed` stays separate from `device_offline`).
    pub agent_removed: bool,
}

/// Result of evaluating all devices at one site for `device_offline` (`AL-17`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOfflineEvaluation {
    /// Canonical `dedup_key = "device_offline:site:<site_id>"`.
    pub dedup_key: String,
    /// Count of monitored devices (`!revoked && !agent_removed && last_seen_at_ms.is_some()`).
    pub monitored_count: u64,
    /// Currently offline devices `(device_id, last_seen_at_ms)` sorted by `device_id ASC`.
    pub offline_devices: Vec<(Id, u64)>,
    /// Newly dropped devices (not previously in `active_member_ids`).
    pub newly_offline: Vec<(Id, u64)>,
    /// Devices that were in `active_member_ids` and are no longer offline.
    pub newly_recovered: Vec<Id>,
    /// State-machine output (with site-grouped title, detail, coalesced `notify_due_at_ms`, and events).
    pub eval: MonitorEvalOutput,
}

/// Pure site-grouped device-offline evaluator (`AL-17`).
///
/// Guarantees:
/// - Exact offline boundary: `now_ms - last_seen_at_ms >= offline_threshold_ms` (`179_999 ms` online, `180_000 ms` offline).
/// - All offline devices at one `(tenant_id, site_id)` share one incident (`dedup_key = "device_offline:site:<site_id>"`)
///   with a `coalesce_ms` hold (`60 s`) before first notification.
/// - Partial recovery (e.g., 9 of 10 devices reconnect) keeps the site incident open with the remaining device(s)
///   visible and updates `title`/`detail`/`site_group_updated`.
/// - Wording strictly describes observed loss of connectivity and never guesses cause.
///
/// # Errors
///
/// [`MonitorConfigError`] if `config` is invalid.
#[expect(clippy::too_many_arguments, reason = "pure site-offline evaluator takes explicit state without I/O")]
pub fn evaluate_site_offline(
    tenant_id: &Id,
    site_id: &Id,
    config: &SiteOfflineConfig,
    snapshot: &MonitorSnapshot,
    devices: &[SiteOfflineDeviceInput],
    active_member_ids: &BTreeSet<Id>,
    first_offline_at_ms: Option<u64>,
    persisted_offline_count: Option<u64>,
    now_ms: u64,
) -> Result<SiteOfflineEvaluation, MonitorConfigError> {
    if config.offline_threshold_ms == 0 {
        return Err(MonitorConfigError::InvalidThresholdConfig("offline_threshold_ms must be >= 1"));
    }
    config.state_machine.validate()?;

    let dedup_key = format!("device_offline:site:{site_id}");
    let mut monitored_count = 0u64;
    let mut offline_devices: Vec<(Id, u64)> = Vec::new();
    for dev in devices {
        if dev.revoked || dev.agent_removed {
            continue;
        }
        let Some(last_seen) = dev.last_seen_at_ms else {
            continue;
        };
        monitored_count = monitored_count.saturating_add(1);
        if now_ms.saturating_sub(last_seen) >= config.offline_threshold_ms {
            offline_devices.push((dev.device_id.clone(), last_seen));
        }
    }
    offline_devices.sort_by(|a, b| a.0.as_str().cmp(b.0.as_str()));

    let offline_set: BTreeSet<Id> = offline_devices.iter().map(|(id, _)| id.clone()).collect();
    let newly_offline: Vec<(Id, u64)> =
        offline_devices.iter().filter(|(id, _)| !active_member_ids.contains(id)).cloned().collect();
    let newly_recovered: Vec<Id> = active_member_ids.iter().filter(|id| !offline_set.contains(*id)).cloned().collect();
    let membership_changed = !newly_offline.is_empty() || !newly_recovered.is_empty();

    let offline_count = u64::try_from(offline_devices.len()).unwrap_or(u64::MAX);
    let count_diverged =
        snapshot.alert_id.is_some() && offline_count >= 1 && persisted_offline_count != Some(offline_count);
    let group_changed = membership_changed || count_diverged;
    let verdict = if offline_count == 0 {
        MonitorEval::Healthy
    } else {
        // AL-17.2: Exact integer severity scaling.
        let severity =
            if offline_count >= 3 || (offline_count >= 2 && offline_count.saturating_mul(2) >= monitored_count) {
                AlertSeverity::High
            } else {
                AlertSeverity::Warning
            };
        // AL-17.4: Strictly observation-only wording (never speculates about cause).
        let title = if offline_count == 1 {
            "1 device lost connectivity at site".to_owned()
        } else {
            format!("{offline_count} devices lost connectivity at site")
        };
        let sample_ids: Vec<Value> = offline_devices
            .iter()
            .take(SITE_OFFLINE_SAMPLE_IDS_MAX)
            .map(|(id, _)| Value::Str(id.as_str().to_owned()))
            .collect();
        let mut detail = BTreeMap::new();
        detail.insert(
            "first_offline_at_ms".to_owned(),
            Value::Int(i64::try_from(first_offline_at_ms.unwrap_or(now_ms)).unwrap_or(i64::MAX)),
        );
        detail.insert(
            "monitored_device_count".to_owned(),
            Value::Int(i64::try_from(monitored_count).unwrap_or(i64::MAX)),
        );
        detail.insert("observation".to_owned(), Value::Str("loss_of_connectivity".to_owned()));
        detail.insert("offline_device_count".to_owned(), Value::Int(i64::try_from(offline_count).unwrap_or(i64::MAX)));
        detail.insert("sample_device_ids".to_owned(), Value::Array(sample_ids));
        detail.insert("site_id".to_owned(), Value::Str(site_id.as_str().to_owned()));
        detail.insert(
            "threshold_ms".to_owned(),
            Value::Int(i64::try_from(config.offline_threshold_ms).unwrap_or(i64::MAX)),
        );
        MonitorEval::Failing { severity, title, detail, owners_digest: None }
    };

    // Build a deterministic observation key when membership or persisted count changes so re-running at the
    // same ms with identical state is a pure idempotent no-op, while a newly dropped/recovered device or
    // count-divergence reconciliation at the same ms applies (`AL-17.2`).
    let persisted_tag = persisted_offline_count.map_or_else(|| "none".to_owned(), |n| n.to_string());
    let key_input = format!(
        "site:{site_id}:ms:{now_ms}:persisted:{persisted_tag}:offline:{}",
        offline_devices.iter().map(|(id, _)| id.as_str()).collect::<Vec<_>>().join(",")
    );
    let obs = MonitorObservation {
        observed_at_ms: now_ms,
        observation_key: Some(format!("site_offline:{}", alert_dedup_hash(&key_input))),
        verdict: verdict.clone(),
    };

    let mut eval = evaluate_monitor_with_coalesce(
        tenant_id,
        &dedup_key,
        &config.state_machine,
        snapshot,
        &obs,
        now_ms,
        config.coalesce_ms,
    )?;

    // If the site incident was ALREADY active and remains active with changed membership or persisted count
    // divergence (e.g. devices 2..10 drop, 9 of 10 recover, or synchronous member closure shrank active count),
    // emit one `site_group_updated` event (`notify_eligible = false`) and bump version (`AL-17.2`).
    if eval.outcome == EvalOutcome::Applied
        && group_changed
        && matches!(eval.alert_mutation, AlertMutation::UpdateActive { .. })
        && let Some(alert_id) = eval.next.alert_id.clone()
        && let MonitorEval::Failing { severity, detail, .. } = verdict
    {
        let state_after = eval.next.alert_state.unwrap_or(AlertState::Open);
        push_event(
            &mut eval.events,
            tenant_id,
            &alert_id,
            &mut eval.next.last_event_seq,
            AlertEventKind::SiteGroupUpdated,
            state_after,
            severity,
            eval.next.flapping,
            true,
            false,
            None,
            detail,
            now_ms,
        );
        if let AlertMutation::UpdateActive { bump_version, bump_occurrences, .. } = &mut eval.alert_mutation {
            *bump_version = true;
            *bump_occurrences = !newly_offline.is_empty();
        }
    }

    Ok(SiteOfflineEvaluation { dedup_key, monitored_count, offline_devices, newly_offline, newly_recovered, eval })
}
