//! Alerting, incident identifiers, lifecycle enums, and cursor helpers (`docs/spec/alerting.md`,
//! `AL-1` to `AL-19`).
//!
//! Pure and deterministic: no clock, no I/O, no randomness.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{Id, is_name, require};
use crate::error::DecodeError;
use crate::json::MAX_INT;

/// Domain separation prefix for deterministic monitor incident identifiers (`AL-4`).
const INCIDENT_ID_TAG: &[u8] = b"ownrmm.v1.alert_incident\0";

/// Domain separation prefix for deterministic alert event identifiers (`AL-4`).
const EVENT_ID_TAG: &[u8] = b"ownrmm.v1.alert_event\0";

/// Domain separation prefix for bounded `dedup_key` discriminator hashes (`AL-3`).
const DEDUP_KEY_TAG: &[u8] = b"ownrmm.v1.alert_key\0";

/// Domain separation prefix for deterministic alert delivery identifiers (`AL-29`).
const DELIVERY_ID_TAG: &[u8] = b"ownrmm.v1.alert_delivery\0";

/// Domain separation prefix for deterministic alert delivery retry jitter (`AL-29.4`).
const DELIVERY_JITTER_TAG: &[u8] = b"ownrmm.v1.delivery_jitter\0";

/// Maximum UTF-8 byte length of an operator acknowledgement note (`AL-9`, `MT-130`).
pub const ACK_NOTE_MAX_BYTES: usize = 512;

/// Maximum UTF-8 byte length of an alert `dedup_key` (`AL-3`, `MT-130`).
pub const DEDUP_KEY_MAX_BYTES: usize = 256;

/// Maximum UTF-8 byte length of an alert `title` (`MT-130`).
pub const ALERT_TITLE_MAX_BYTES: usize = 256;

/// Maximum UTF-8 byte length of a `monitor_states.last_observation_key` (`MT-130`).
pub const OBSERVATION_KEY_MAX_BYTES: usize = 128;

/// Maximum number of timestamps retained in `monitor_states.flap_transitions_ms` (`AL-7`, `MT-130`).
pub const FLAP_TRANSITIONS_MAX: usize = 32;

/// Severity of an incident or alert event (`app.alerts.severity`, `AL-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertSeverity {
    /// Informational event.
    Info,
    /// Medium / warning condition (`DF-43`, `AL-10`, `AL-15`, `AL-16`, `AL-17`).
    Warning,
    /// High-severity security or availability condition (`TM-21`, `DF-14`, `DF-34`, `DF-49`, `PR-160`).
    High,
    /// Critical condition (`AL-10` <= 5% free space).
    Critical,
}

impl AlertSeverity {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Info => "info",
            Self::Warning => "warning",
            Self::High => "high",
            Self::Critical => "critical",
        }
    }

    /// Parses a wire or database severity string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "info" => Some(Self::Info),
            "warning" => Some(Self::Warning),
            "high" => Some(Self::High),
            "critical" => Some(Self::Critical),
            _ => None,
        }
    }

    /// Explicit integer severity rank (`info = 0 < warning = 1 < high = 2 < critical = 3`, `AL-29.2`).
    #[must_use]
    pub const fn rank(self) -> u8 {
        match self {
            Self::Info => 0,
            Self::Warning => 1,
            Self::High => 2,
            Self::Critical => 3,
        }
    }
}

/// Alert notification channel kind (`app.alert_routes.channel`, `D-20`, `AL-30`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertChannel {
    /// SMTP email delivery (`P2.6e`).
    Smtp,
    /// HTTPS JSON webhook delivery (`P2.6d`, `P2.6e`).
    Webhook,
    /// Discord webhook (`P2.6e`).
    Discord,
    /// Slack webhook (`P2.6e`).
    Slack,
    /// ntfy push notification (`P2.6e`).
    Ntfy,
    /// Pushover push notification (`P2.6e`).
    Pushover,
}

impl AlertChannel {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Smtp => "smtp",
            Self::Webhook => "webhook",
            Self::Discord => "discord",
            Self::Slack => "slack",
            Self::Ntfy => "ntfy",
            Self::Pushover => "pushover",
        }
    }

    /// Parses a wire or database channel string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "smtp" => Some(Self::Smtp),
            "webhook" => Some(Self::Webhook),
            "discord" => Some(Self::Discord),
            "slack" => Some(Self::Slack),
            "ntfy" => Some(Self::Ntfy),
            "pushover" => Some(Self::Pushover),
            _ => None,
        }
    }

    /// Whether outbound delivery and synchronous test-send are enabled for this channel (`AL-31.7`, `AL-37.1`, `AL-38.1`, `AL-39.1`, `AL-40.1`, `AL-41.1`, `P2.6e`).
    ///
    /// Session 1 enabled `webhook`; Session 2 enabled `discord`; Session 3 enabled `slack`; Session 4 enabled `ntfy`; Session 5 enabled `pushover`; Session 6 enables `smtp`.
    #[must_use]
    pub const fn is_delivery_supported(self) -> bool {
        matches!(self, Self::Smtp | Self::Webhook | Self::Discord | Self::Slack | Self::Ntfy | Self::Pushover)
    }

    /// Whether this channel mandates a sealed secret (cannot be created without one or cleared, `AL-31`).
    #[must_use]
    pub const fn requires_secret(self) -> bool {
        matches!(self, Self::Discord | Self::Slack | Self::Pushover)
    }
}

/// Lifecycle state of a persisted per-route delivery attempt (`app.alert_deliveries.status`, `AL-29`, `MT-135`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertDeliveryStatus {
    /// Queued for initial delivery.
    Pending,
    /// Scheduled for retry or rate-limit deferral.
    Retrying,
    /// Successfully delivered to the remote endpoint.
    Delivered,
    /// Terminal failure (non-retryable error, queue overflow, rate-limit exhaustion, or retry budget exhausted).
    PermanentFailure,
    /// Cancelled before delivery (disabled route or archived tenant).
    Cancelled,
}

impl AlertDeliveryStatus {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pending => "pending",
            Self::Retrying => "retrying",
            Self::Delivered => "delivered",
            Self::PermanentFailure => "permanent_failure",
            Self::Cancelled => "cancelled",
        }
    }

    /// Parses a wire or database delivery status string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "pending" => Some(Self::Pending),
            "retrying" => Some(Self::Retrying),
            "delivered" => Some(Self::Delivered),
            "permanent_failure" => Some(Self::PermanentFailure),
            "cancelled" => Some(Self::Cancelled),
            _ => None,
        }
    }

    /// Whether the delivery is still active in the retry/dispatch queue.
    #[must_use]
    pub const fn is_active(self) -> bool {
        matches!(self, Self::Pending | Self::Retrying)
    }

    /// Whether the delivery has reached a terminal state.
    #[must_use]
    pub const fn is_terminal(self) -> bool {
        !self.is_active()
    }
}

/// Persisted lifecycle state of an incident (`app.alerts.state`, `AL-5`, `AL-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertState {
    /// Active and not yet acknowledged.
    Open,
    /// Active and acknowledged by an operator.
    Acknowledged,
    /// Closed / recovered.
    Resolved,
}

impl AlertState {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Resolved => "resolved",
        }
    }

    /// Parses a wire or database state string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "acknowledged" => Some(Self::Acknowledged),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

/// Operator-facing derived status combining `state` and `flapping` suppression (`AL-5`, `AL-19`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertEffectiveStatus {
    /// Active, unacknowledged, and not flapping.
    Open,
    /// Active, acknowledged, and not flapping.
    Acknowledged,
    /// Active (`open` or `acknowledged`) and suppressed while flapping.
    Suppressed,
    /// Resolved / recovered.
    Resolved,
}

impl AlertEffectiveStatus {
    /// Derives the canonical operator-facing status from persisted `(state, flapping)` (`AL-5`).
    #[must_use]
    pub const fn derive(state: AlertState, flapping: bool) -> Self {
        match state {
            AlertState::Resolved => Self::Resolved,
            AlertState::Open if flapping => Self::Suppressed,
            AlertState::Acknowledged if flapping => Self::Suppressed,
            AlertState::Open => Self::Open,
            AlertState::Acknowledged => Self::Acknowledged,
        }
    }

    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Open => "open",
            Self::Acknowledged => "acknowledged",
            Self::Suppressed => "suppressed",
            Self::Resolved => "resolved",
        }
    }

    /// Parses a wire effective status string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "open" => Some(Self::Open),
            "acknowledged" => Some(Self::Acknowledged),
            "suppressed" => Some(Self::Suppressed),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }
}

/// Kind of immutable transition recorded in `app.alert_events` (`AL-1`, `AL-19`, `MT-130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertEventKind {
    /// New incident opened.
    Opened,
    /// Previously resolved incident reopened in place within `reopen_window_ms`.
    Reopened,
    /// Operator acknowledged the active incident.
    Acknowledged,
    /// Flapping threshold reached; outbound transition notifications suppressed until stable.
    FlappingSuppressed,
    /// Signal remained continuously stable for `flap_clear_ms`; suppression cleared.
    FlapCleared,
    /// External authority set changed on an open `defender_managed_elsewhere` incident (`DF-41`).
    AuthorityChanged,
    /// Monitored condition recovered cleanly (`resolved_reason = recovered`).
    Recovered,
    /// Incident resolved for a non-recovery lifecycle reason (`device_revoked`, `tenant_archived`,
    /// `monitor_disabled`, or `stale_quiet_window`).
    Resolved,
    /// Active incident stopped receiving fresh observations past `stale_after_ms` (`Q-50`).
    StaleMarked,
    /// Fresh observation arrived for a previously stale active incident.
    StaleCleared,
    /// Site-level `device_offline` membership changed while the site incident remained active.
    SiteGroupUpdated,
}

impl AlertEventKind {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Opened => "opened",
            Self::Reopened => "reopened",
            Self::Acknowledged => "acknowledged",
            Self::FlappingSuppressed => "flapping_suppressed",
            Self::FlapCleared => "flap_cleared",
            Self::AuthorityChanged => "authority_changed",
            Self::Recovered => "recovered",
            Self::Resolved => "resolved",
            Self::StaleMarked => "stale_marked",
            Self::StaleCleared => "stale_cleared",
            Self::SiteGroupUpdated => "site_group_updated",
        }
    }

    /// Parses a wire or database event kind string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "opened" => Some(Self::Opened),
            "reopened" => Some(Self::Reopened),
            "acknowledged" => Some(Self::Acknowledged),
            "flapping_suppressed" => Some(Self::FlappingSuppressed),
            "flap_cleared" => Some(Self::FlapCleared),
            "authority_changed" => Some(Self::AuthorityChanged),
            "recovered" => Some(Self::Recovered),
            "resolved" => Some(Self::Resolved),
            "stale_marked" => Some(Self::StaleMarked),
            "stale_cleared" => Some(Self::StaleCleared),
            "site_group_updated" => Some(Self::SiteGroupUpdated),
            _ => None,
        }
    }
}

/// Machine-readable reason why an incident transitioned to `resolved` (`AL-6`, `AL-19`, `MT-130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertResolvedReason {
    /// Underlying condition returned to healthy.
    Recovered,
    /// Owning device was revoked (`MT-131`).
    DeviceRevoked,
    /// Owning tenant was archived.
    TenantArchived,
    /// Monitor rule was disabled or removed.
    MonitorDisabled,
    /// Event-log monitor observed zero matching events on fresh checkpoints for `quiet_recovery_ms` (`AL-12`).
    StaleQuietWindow,
}

impl AlertResolvedReason {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Recovered => "recovered",
            Self::DeviceRevoked => "device_revoked",
            Self::TenantArchived => "tenant_archived",
            Self::MonitorDisabled => "monitor_disabled",
            Self::StaleQuietWindow => "stale_quiet_window",
        }
    }

    /// Parses a wire or database resolved-reason string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "recovered" => Some(Self::Recovered),
            "device_revoked" => Some(Self::DeviceRevoked),
            "tenant_archived" => Some(Self::TenantArchived),
            "monitor_disabled" => Some(Self::MonitorDisabled),
            "stale_quiet_window" => Some(Self::StaleQuietWindow),
            _ => None,
        }
    }
}

/// Actor kind stored on an `app.alert_events` row (`AL-19`, `MT-130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertActorKind {
    /// Server background monitor or lifecycle transition.
    System,
    /// Authenticated operator action (such as acknowledgement).
    Operator,
    /// Device-originated report or event.
    Device,
    /// Triggered rule (`P2.7`).
    Rule,
}

impl AlertActorKind {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::System => "system",
            Self::Operator => "operator",
            Self::Device => "device",
            Self::Rule => "rule",
        }
    }

    /// Parses a wire or database actor kind string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "system" => Some(Self::System),
            "operator" => Some(Self::Operator),
            "device" => Some(Self::Device),
            "rule" => Some(Self::Rule),
            _ => None,
        }
    }
}

/// Evaluation phase persisted on `app.monitor_states` (`AL-5`, `MT-130`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum MonitorPhase {
    /// No active incident and zero pending failing samples.
    Healthy,
    /// Failing observations received, below the debounce threshold.
    Debouncing,
    /// An active incident exists in `app.alerts`.
    Open,
    /// An active incident exists and healthy observations are accumulating toward recovery.
    Recovering,
}

impl MonitorPhase {
    /// Database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Healthy => "healthy",
            Self::Debouncing => "debouncing",
            Self::Open => "open",
            Self::Recovering => "recovering",
        }
    }

    /// Parses a database phase string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "healthy" => Some(Self::Healthy),
            "debouncing" => Some(Self::Debouncing),
            "open" => Some(Self::Open),
            "recovering" => Some(Self::Recovering),
            _ => None,
        }
    }
}

/// Canonical built-in monitor kinds specified in `AL-10` to `AL-17` and `AL-43`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum MonitorKind {
    /// Low disk free space (`AL-10`).
    DiskSpace,
    /// Watched operating system service not running (`AL-11`).
    ServiceState,
    /// Windows Event Log rule match (`AL-12`).
    EventLogMatch,
    /// Unexpected local administrator (`AL-13`).
    UnexpectedLocalAdmin,
    /// Microsoft Defender signature age exceeded (`AL-14.1`, `DF-14`).
    DefenderSignatureAge,
    /// Unauthorized Microsoft Defender exclusion (`AL-14.2`, `TM-21`, `DF-34`, `DF-62`).
    DefenderUnauthorizedExclusion,
    /// Microsoft Defender setting managed by another authority (`AL-14.3`, `DF-41`, `DF-56`).
    DefenderManagedElsewhere,
    /// Microsoft Defender inactive with no other antivirus (`AL-14.4`, `DF-49`, `DF-56`).
    DefenderOff,
    /// Microsoft Defender Tamper Protection off (`AL-14.5`, `DF-43`).
    DefenderTamperProtection,
    /// Primary antivirus is undeclared; Defender is not enforced (`AL-14.6`, `DF-60`, `DF-48`, `Q-267`).
    DefenderServerUndeclared,
    /// Sustained pending reboot (`AL-15`).
    PendingReboot,
    /// Missing 2023 Secure Boot UEFI CA certificates (`AL-16`, `IN-11`).
    #[serde(rename = "secure_boot_2023_missing")]
    SecureBoot2023Missing,
    /// Site-grouped loss of device connectivity (`AL-17`).
    DeviceOffline,
    /// Unapproved remote-access or RMM product detected (`AL-43`, `AL-44`, `P2.6`).
    UnapprovedRemoteAccess,
    /// Duplicati backup health, overdue, staleness, or missing-report alert (`AL-47`, `BK-18`–`BK-28`, `P4.2`).
    BackupStatus,
}

impl MonitorKind {
    /// Canonical `alerts.kind` / `monitor_states.kind` identifier.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiskSpace => "disk_space",
            Self::ServiceState => "service_state",
            Self::EventLogMatch => "event_log_match",
            Self::UnexpectedLocalAdmin => "unexpected_local_admin",
            Self::DefenderSignatureAge => "defender_signature_age",
            Self::DefenderUnauthorizedExclusion => "defender_unauthorized_exclusion",
            Self::DefenderManagedElsewhere => "defender_managed_elsewhere",
            Self::DefenderOff => "defender_off",
            Self::DefenderTamperProtection => "defender_tamper_protection",
            Self::DefenderServerUndeclared => "defender_server_undeclared",
            Self::PendingReboot => "pending_reboot",
            Self::SecureBoot2023Missing => "secure_boot_2023_missing",
            Self::DeviceOffline => "device_offline",
            Self::UnapprovedRemoteAccess => "unapproved_remote_access",
            Self::BackupStatus => "backup_status",
        }
    }

    /// Parses a built-in monitor kind identifier.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "disk_space" => Some(Self::DiskSpace),
            "service_state" => Some(Self::ServiceState),
            "event_log_match" => Some(Self::EventLogMatch),
            "unexpected_local_admin" => Some(Self::UnexpectedLocalAdmin),
            "defender_signature_age" => Some(Self::DefenderSignatureAge),
            "defender_unauthorized_exclusion" => Some(Self::DefenderUnauthorizedExclusion),
            "defender_managed_elsewhere" => Some(Self::DefenderManagedElsewhere),
            "defender_off" => Some(Self::DefenderOff),
            "defender_tamper_protection" => Some(Self::DefenderTamperProtection),
            "defender_server_undeclared" => Some(Self::DefenderServerUndeclared),
            "pending_reboot" => Some(Self::PendingReboot),
            "secure_boot_2023_missing" => Some(Self::SecureBoot2023Missing),
            "device_offline" => Some(Self::DeviceOffline),
            "unapproved_remote_access" => Some(Self::UnapprovedRemoteAccess),
            "backup_status" => Some(Self::BackupStatus),
            _ => None,
        }
    }
}

/// Complete catalog of built-in `app.alerts.kind` values: the 14 continuous polling monitors of
/// [`MonitorKind`] (`AL-10`–`AL-17`, `AL-43`), the 4 direct operational/security alerts of `AL-18`,
/// [`AlertKind::AgentRemoved`] (`AL-42`, `P2.6f`), and [`AlertKind::RuleStopped`] (`AL-45`, `P2.7b`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AlertKind {
    /// Low disk free space (`AL-10`).
    DiskSpace,
    /// Watched operating system service not running (`AL-11`).
    ServiceState,
    /// Windows Event Log rule match (`AL-12`).
    EventLogMatch,
    /// Unexpected local administrator (`AL-13`).
    UnexpectedLocalAdmin,
    /// Microsoft Defender signature age exceeded (`AL-14.1`, `DF-14`).
    DefenderSignatureAge,
    /// Unauthorized Microsoft Defender exclusion (`AL-14.2`, `TM-21`, `DF-34`, `DF-62`).
    DefenderUnauthorizedExclusion,
    /// Microsoft Defender setting managed by another authority (`AL-14.3`, `DF-41`, `DF-56`).
    DefenderManagedElsewhere,
    /// Microsoft Defender inactive with no other antivirus (`AL-14.4`, `DF-49`, `DF-56`).
    DefenderOff,
    /// Microsoft Defender Tamper Protection off (`AL-14.5`, `DF-43`).
    DefenderTamperProtection,
    /// Primary antivirus is undeclared; Defender is not enforced (`AL-14.6`, `DF-60`, `DF-48`, `Q-267`).
    DefenderServerUndeclared,
    /// Sustained pending reboot (`AL-15`).
    PendingReboot,
    /// Missing 2023 Secure Boot UEFI CA certificates (`AL-16`, `IN-11`).
    #[serde(rename = "secure_boot_2023_missing")]
    SecureBoot2023Missing,
    /// Site-grouped loss of device connectivity (`AL-17`).
    DeviceOffline,
    /// Two live holders of one enrolled device key (`AL-18`, `PR-51`, `PR-160`).
    DuplicateIdentity,
    /// Compiled policy exceeded size or exclusion limit (`AL-18`, `MT-55`, `MT-123`).
    PolicyCompileLimit,
    /// Agent offline result spool reached capacity (`AL-18`, `PR-81`).
    DeviceJournalFull,
    /// Sealed job secret could not be opened (`AL-18`, `PR-148`).
    JobSecretUnreadable,
    /// Confirmed agent uninstall reported over the authenticated device channel (`AL-42`, `P2.6f`).
    AgentRemoved,
    /// Unapproved remote-access or RMM product detected (`AL-43`, `AL-44`, `P2.6`).
    UnapprovedRemoteAccess,
    /// The server stopped a schedule or a triggered remediation (`AL-45`, `MT-89`, `P2.7b`).
    RuleStopped,
    /// Duplicati backup health, overdue, staleness, or missing-report alert (`AL-47`, `BK-18`–`BK-28`, `P4.2`).
    BackupStatus,
}

impl AlertKind {
    /// Canonical `app.alerts.kind` wire string.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::DiskSpace => "disk_space",
            Self::ServiceState => "service_state",
            Self::EventLogMatch => "event_log_match",
            Self::UnexpectedLocalAdmin => "unexpected_local_admin",
            Self::DefenderSignatureAge => "defender_signature_age",
            Self::DefenderUnauthorizedExclusion => "defender_unauthorized_exclusion",
            Self::DefenderManagedElsewhere => "defender_managed_elsewhere",
            Self::DefenderOff => "defender_off",
            Self::DefenderTamperProtection => "defender_tamper_protection",
            Self::DefenderServerUndeclared => "defender_server_undeclared",
            Self::PendingReboot => "pending_reboot",
            Self::SecureBoot2023Missing => "secure_boot_2023_missing",
            Self::DeviceOffline => "device_offline",
            Self::DuplicateIdentity => "duplicate_identity",
            Self::PolicyCompileLimit => "policy_compile_limit",
            Self::DeviceJournalFull => "device_journal_full",
            Self::JobSecretUnreadable => "job_secret_unreadable",
            Self::AgentRemoved => "agent_removed",
            Self::UnapprovedRemoteAccess => "unapproved_remote_access",
            Self::RuleStopped => "rule_stopped",
            Self::BackupStatus => "backup_status",
        }
    }

    /// Parses any built-in `app.alerts.kind` string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "disk_space" => Some(Self::DiskSpace),
            "service_state" => Some(Self::ServiceState),
            "event_log_match" => Some(Self::EventLogMatch),
            "unexpected_local_admin" => Some(Self::UnexpectedLocalAdmin),
            "defender_signature_age" => Some(Self::DefenderSignatureAge),
            "defender_unauthorized_exclusion" => Some(Self::DefenderUnauthorizedExclusion),
            "defender_managed_elsewhere" => Some(Self::DefenderManagedElsewhere),
            "defender_off" => Some(Self::DefenderOff),
            "defender_tamper_protection" => Some(Self::DefenderTamperProtection),
            "defender_server_undeclared" => Some(Self::DefenderServerUndeclared),
            "pending_reboot" => Some(Self::PendingReboot),
            "secure_boot_2023_missing" => Some(Self::SecureBoot2023Missing),
            "device_offline" => Some(Self::DeviceOffline),
            "duplicate_identity" => Some(Self::DuplicateIdentity),
            "policy_compile_limit" => Some(Self::PolicyCompileLimit),
            "device_journal_full" => Some(Self::DeviceJournalFull),
            "job_secret_unreadable" => Some(Self::JobSecretUnreadable),
            "agent_removed" => Some(Self::AgentRemoved),
            "unapproved_remote_access" => Some(Self::UnapprovedRemoteAccess),
            "rule_stopped" => Some(Self::RuleStopped),
            "backup_status" => Some(Self::BackupStatus),
            _ => None,
        }
    }
}

impl From<MonitorKind> for AlertKind {
    fn from(kind: MonitorKind) -> Self {
        match kind {
            MonitorKind::DiskSpace => Self::DiskSpace,
            MonitorKind::ServiceState => Self::ServiceState,
            MonitorKind::EventLogMatch => Self::EventLogMatch,
            MonitorKind::UnexpectedLocalAdmin => Self::UnexpectedLocalAdmin,
            MonitorKind::DefenderSignatureAge => Self::DefenderSignatureAge,
            MonitorKind::DefenderUnauthorizedExclusion => Self::DefenderUnauthorizedExclusion,
            MonitorKind::DefenderManagedElsewhere => Self::DefenderManagedElsewhere,
            MonitorKind::DefenderOff => Self::DefenderOff,
            MonitorKind::DefenderTamperProtection => Self::DefenderTamperProtection,
            MonitorKind::DefenderServerUndeclared => Self::DefenderServerUndeclared,
            MonitorKind::PendingReboot => Self::PendingReboot,
            MonitorKind::SecureBoot2023Missing => Self::SecureBoot2023Missing,
            MonitorKind::DeviceOffline => Self::DeviceOffline,
            MonitorKind::UnapprovedRemoteAccess => Self::UnapprovedRemoteAccess,
            MonitorKind::BackupStatus => Self::BackupStatus,
        }
    }
}

/// Validates an `alerts.kind` string (`^[a-z][a-z0-9_.]{0,63}$`, `MT-133`).
#[must_use]
pub fn is_valid_alert_kind(kind: &str) -> bool {
    let bytes = kind.as_bytes();
    let Some(&first) = bytes.first() else {
        return false;
    };
    first.is_ascii_lowercase()
        && is_name(kind, 64, |b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'_' || b == b'.')
}

/// Validates a `dedup_key` (1..=256 bytes, printable ASCII with no control characters, `AL-3`).
#[must_use]
pub fn is_valid_dedup_key(key: &str) -> bool {
    !key.is_empty() && key.len() <= DEDUP_KEY_MAX_BYTES && key.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
}

/// Validates an optional operator acknowledgement note (`AL-9`, `MT-130`): 1..=512 UTF-8 bytes, no NUL or
/// disallowed control characters (`\t` and `\n` permitted).
///
/// # Errors
///
/// [`DecodeError::Invalid`] if the note is empty, exceeds 512 bytes, or contains NUL / disallowed control bytes.
pub fn validate_ack_note(note: &str) -> Result<(), DecodeError> {
    require(!note.is_empty() && note.len() <= ACK_NOTE_MAX_BYTES)?;
    require(note.chars().all(|ch| !ch.is_control() || ch == '\t' || ch == '\n'))
}

/// Returns the deterministic 32-character lowercase hex hash used to safely embed an untrusted discriminator
/// (mount path, service name, rule key, or canonical owners digest) in a `dedup_key` (`AL-3`).
#[must_use]
pub fn alert_dedup_hash(raw: &str) -> String {
    let mut hasher = Sha256::new();
    hasher.update(DEDUP_KEY_TAG);
    hasher.update(raw.as_bytes());
    let digest = hasher.finalize();
    let mut out = String::with_capacity(32);
    for byte in &digest[..16] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Computes the deterministic incident identifier for one tenant, `dedup_key`, and `incident_epoch` (`AL-4`).
///
/// First 16 bytes of `SHA-256("ownrmm.v1.alert_incident\0" || tenant_id || dedup_key_len_u32_be || dedup_key || incident_epoch_u64_be)`.
#[must_use]
pub fn alert_incident_id(tenant_id: &Id, dedup_key: &str, incident_epoch: u64) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(INCIDENT_ID_TAG);
    hasher.update(tenant_id.to_bytes());
    let key_len = u32::try_from(dedup_key.len()).unwrap_or(u32::MAX);
    hasher.update(key_len.to_be_bytes());
    hasher.update(dedup_key.as_bytes());
    hasher.update(incident_epoch.to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Id::from_bytes(bytes)
}

/// Computes the deterministic, restart-stable event identifier for `(tenant_id, alert_id, seq)` (`AL-4`).
///
/// First 16 bytes of `SHA-256("ownrmm.v1.alert_event\0" || tenant_id || alert_id || seq_u64_be)`.
#[must_use]
pub fn alert_event_id(tenant_id: &Id, alert_id: &Id, seq: u64) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(EVENT_ID_TAG);
    hasher.update(tenant_id.to_bytes());
    hasher.update(alert_id.to_bytes());
    hasher.update(seq.to_be_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Id::from_bytes(bytes)
}

/// Computes the deterministic, idempotent delivery identifier for `(tenant_id, alert_event_id, alert_route_id)`
/// (`AL-29.2`, `MT-135`).
///
/// First 16 bytes of `SHA-256("ownrmm.v1.alert_delivery\0" || tenant_id || alert_event_id || alert_route_id)`.
#[must_use]
pub fn alert_delivery_id(tenant_id: &Id, alert_event_id: &Id, alert_route_id: &Id) -> Id {
    let mut hasher = Sha256::new();
    hasher.update(DELIVERY_ID_TAG);
    hasher.update(tenant_id.to_bytes());
    hasher.update(alert_event_id.to_bytes());
    hasher.update(alert_route_id.to_bytes());
    let digest = hasher.finalize();
    let mut bytes = [0u8; 16];
    bytes.copy_from_slice(&digest[..16]);
    Id::from_bytes(bytes)
}

/// Computes deterministic bounded exponential backoff with `0..=25%` integer jitter (`AL-29.4`).
///
/// For failure `attempt_count >= 1`, computes `base_delay_ms * 3^(attempt_count - 1)` clamped to
/// `max_delay_ms`, adds deterministic jitter in `[0, base / 4]` derived from
/// `SHA-256("ownrmm.v1.delivery_jitter\0" || delivery_id || attempt_count_u32_be)`, clamps to `max_delay_ms`,
/// and if an HTTP `429` `Retry-After` hint is provided clamps it to `[computed, max_delay_ms]`.
#[must_use]
pub fn delivery_backoff_ms(
    delivery_id: &Id,
    attempt_count: u32,
    base_delay_ms: u64,
    max_delay_ms: u64,
    retry_after_ms: Option<u64>,
) -> u64 {
    let ceiling = max_delay_ms.max(base_delay_ms);
    let exponent = attempt_count.saturating_sub(1).min(20);
    let mut scaled = base_delay_ms;
    for _ in 0..exponent {
        scaled = scaled.saturating_mul(3).min(ceiling);
    }
    let jitter_span = (scaled / 4).saturating_add(1);
    let mut hasher = Sha256::new();
    hasher.update(DELIVERY_JITTER_TAG);
    hasher.update(delivery_id.to_bytes());
    hasher.update(attempt_count.to_be_bytes());
    let digest = hasher.finalize();
    let mut seed = [0u8; 8];
    seed.copy_from_slice(&digest[..8]);
    let jitter = u64::from_be_bytes(seed) % jitter_span;
    let computed = scaled.saturating_add(jitter).min(ceiling);
    match retry_after_ms {
        Some(hint) => hint.max(computed).min(ceiling),
        None => computed,
    }
}

/// Validated composite keyset cursor `<opened_ms>:<alert_id>` for alert listings (`AL-19`, `MT-133`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AlertCursor {
    /// Timestamp `opened_at` in Unix milliseconds (`0..=2^53 - 1`).
    pub opened_ms: u64,
    /// Tie-breaker alert identifier.
    pub id: Id,
}

impl AlertCursor {
    /// Formats this cursor as `<opened_ms>:<uuid>` (zero endpoint text, `AL-2`).
    #[must_use]
    pub fn format(&self) -> String {
        format!("{}:{}", self.opened_ms, self.id)
    }

    /// Parses a `<opened_ms>:<uuid>` cursor strictly (`AL-19`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the string is malformed, has leading zeroes on a multi-digit number,
    /// exceeds `MAX_INT`, or does not hold a canonical UUID.
    pub fn parse(raw: &str) -> Result<Self, DecodeError> {
        let Some((ms_str, id_str)) = raw.split_once(':') else {
            return Err(DecodeError::Invalid);
        };
        if ms_str.is_empty() || (ms_str.len() > 1 && ms_str.starts_with('0')) {
            return Err(DecodeError::Invalid);
        }
        if !ms_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DecodeError::Invalid);
        }
        let opened_ms = ms_str.parse::<u64>().map_err(|_| DecodeError::Invalid)?;
        let max_u64 = u64::try_from(MAX_INT).unwrap_or(u64::MAX);
        require(opened_ms <= max_u64)?;
        let id = Id::parse(id_str)?;
        Ok(Self { opened_ms, id })
    }
}

/// Validated composite keyset cursor `<active_flag>:<offline_since_ms>:<device_id>` for site-offline member
/// pagination (`AL-19`, `AL-20`). `active_flag` is `0` for active (`recovered_at IS NULL`) and `1` for recovered.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SiteOfflineMemberCursor {
    /// `true` for active (`recovered_at IS NULL`, wire `"0"`), `false` for recovered (wire `"1"`).
    pub active: bool,
    /// `offline_since` in Unix milliseconds (`0..=2^53 - 1`).
    pub offline_since_ms: u64,
    /// Tie-breaker device identifier.
    pub device_id: Id,
}

impl SiteOfflineMemberCursor {
    /// Formats this cursor as `<0|1>:<offline_since_ms>:<device_id>`.
    #[must_use]
    pub fn format(&self) -> String {
        let flag = if self.active { 0 } else { 1 };
        format!("{flag}:{}:{}", self.offline_since_ms, self.device_id)
    }

    /// Parses a `<0|1>:<offline_since_ms>:<device_id>` cursor strictly (`AL-19`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any component is malformed or out of range.
    pub fn parse(raw: &str) -> Result<Self, DecodeError> {
        let mut parts = raw.splitn(3, ':');
        let flag_str = parts.next().ok_or(DecodeError::Invalid)?;
        let ms_str = parts.next().ok_or(DecodeError::Invalid)?;
        let id_str = parts.next().ok_or(DecodeError::Invalid)?;
        let active = match flag_str {
            "0" => true,
            "1" => false,
            _ => return Err(DecodeError::Invalid),
        };
        if ms_str.is_empty() || (ms_str.len() > 1 && ms_str.starts_with('0')) {
            return Err(DecodeError::Invalid);
        }
        if !ms_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DecodeError::Invalid);
        }
        let offline_since_ms = ms_str.parse::<u64>().map_err(|_| DecodeError::Invalid)?;
        let max_u64 = u64::try_from(MAX_INT).unwrap_or(u64::MAX);
        require(offline_since_ms <= max_u64)?;
        let device_id = Id::parse(id_str)?;
        Ok(Self { active, offline_since_ms, device_id })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn al_3_al_4_deterministic_incident_event_and_dedup_ids_are_stable_and_tenant_isolated() {
        let tenant_a = Id::parse("00000001-0000-4000-8000-000000000001").expect("tenant a");
        let tenant_b = Id::parse("00000002-0000-4000-8000-000000000001").expect("tenant b");
        let key = "device_offline:site:00000001-0000-4000-8000-000000000010";

        let inc_a1 = alert_incident_id(&tenant_a, key, 1);
        let inc_a1_replay = alert_incident_id(&tenant_a, key, 1);
        let inc_a2 = alert_incident_id(&tenant_a, key, 2);
        let inc_b1 = alert_incident_id(&tenant_b, key, 1);

        assert_eq!(inc_a1, inc_a1_replay, "incident ID must be deterministic across replays");
        assert_ne!(inc_a1, inc_a2, "distinct epochs must produce distinct incident IDs");
        assert_ne!(inc_a1, inc_b1, "same outage at two tenants must get distinct incident IDs");

        let ev_1 = alert_event_id(&tenant_a, &inc_a1, 1);
        let ev_1_replay = alert_event_id(&tenant_a, &inc_a1, 1);
        let ev_2 = alert_event_id(&tenant_a, &inc_a1, 2);
        let ev_b1 = alert_event_id(&tenant_b, &inc_a1, 1);

        assert_eq!(ev_1, ev_1_replay, "event ID must be deterministic across replays");
        assert_ne!(ev_1, ev_2, "distinct sequences must produce distinct event IDs");
        assert_ne!(ev_1, ev_b1, "tenant_id is bound into event ID");

        let h1 = alert_dedup_hash("C:\\");
        let h2 = alert_dedup_hash("C:\\");
        let h3 = alert_dedup_hash("D:\\");
        assert_eq!(h1.len(), 32);
        assert!(h1.bytes().all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase()));
        assert_eq!(h1, h2);
        assert_ne!(h1, h3);
    }

    #[test]
    fn al_5_effective_status_combines_state_and_flapping() {
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Open, false), AlertEffectiveStatus::Open);
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Open, true), AlertEffectiveStatus::Suppressed);
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Acknowledged, false), AlertEffectiveStatus::Acknowledged);
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Acknowledged, true), AlertEffectiveStatus::Suppressed);
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Resolved, false), AlertEffectiveStatus::Resolved);
        assert_eq!(AlertEffectiveStatus::derive(AlertState::Resolved, true), AlertEffectiveStatus::Resolved);
    }

    #[test]
    fn al_9_al_19_cursors_and_ack_note_validation_reject_bad_inputs() {
        let id = Id::parse("00000001-0000-4000-8000-000000000099").expect("id");
        let cursor = AlertCursor { opened_ms: 1_800_000_000_000, id: id.clone() };
        let formatted = cursor.format();
        assert_eq!(AlertCursor::parse(&formatted), Ok(cursor));
        assert_eq!(AlertCursor::parse("0:00000001-0000-4000-8000-000000000099").map(|c| c.opened_ms), Ok(0));
        for bad in [
            "",
            "1800000000000",
            "01:00000001-0000-4000-8000-000000000099",
            "-1:00000001-0000-4000-8000-000000000099",
            "9007199254740992:00000001-0000-4000-8000-000000000099",
            "10:not-a-uuid",
        ] {
            assert_eq!(AlertCursor::parse(bad), Err(DecodeError::Invalid), "must reject {bad:?}");
        }

        let m_cursor = SiteOfflineMemberCursor { active: true, offline_since_ms: 1_800_000_000_123, device_id: id };
        assert_eq!(SiteOfflineMemberCursor::parse(&m_cursor.format()), Ok(m_cursor));
        assert_eq!(
            SiteOfflineMemberCursor::parse("1:0:00000001-0000-4000-8000-000000000099").map(|c| c.active),
            Ok(false)
        );
        for bad in
            ["2:10:00000001-0000-4000-8000-000000000099", "0:01:00000001-0000-4000-8000-000000000099", "0:10:bad"]
        {
            assert_eq!(SiteOfflineMemberCursor::parse(bad), Err(DecodeError::Invalid), "must reject {bad:?}");
        }

        assert_eq!(validate_ack_note("Investigating disk growth\n\tstep 1"), Ok(()));
        assert_eq!(validate_ack_note(""), Err(DecodeError::Invalid));
        assert_eq!(validate_ack_note(&"x".repeat(ACK_NOTE_MAX_BYTES)), Ok(()));
        assert_eq!(validate_ack_note(&"x".repeat(ACK_NOTE_MAX_BYTES + 1)), Err(DecodeError::Invalid));
        assert_eq!(validate_ack_note("nul\0byte"), Err(DecodeError::Invalid));
        assert_eq!(validate_ack_note("esc\x1bseq"), Err(DecodeError::Invalid));

        assert!(is_valid_alert_kind("disk_space"));
        assert!(is_valid_alert_kind("disk.low"));
        assert!(!is_valid_alert_kind(""));
        assert!(!is_valid_alert_kind("DiskSpace"));
        assert!(!is_valid_alert_kind("1bad"));
    }

    #[test]
    fn al_16_al_19_monitor_kind_and_alert_enums_serde_match_as_str_and_parse() {
        let kinds = [
            MonitorKind::DiskSpace,
            MonitorKind::ServiceState,
            MonitorKind::EventLogMatch,
            MonitorKind::UnexpectedLocalAdmin,
            MonitorKind::DefenderSignatureAge,
            MonitorKind::DefenderUnauthorizedExclusion,
            MonitorKind::DefenderManagedElsewhere,
            MonitorKind::DefenderOff,
            MonitorKind::DefenderTamperProtection,
            MonitorKind::DefenderServerUndeclared,
            MonitorKind::PendingReboot,
            MonitorKind::SecureBoot2023Missing,
            MonitorKind::DeviceOffline,
            MonitorKind::UnapprovedRemoteAccess,
        ];
        for kind in kinds {
            let expected_json = format!("\"{}\"", kind.as_str());
            let encoded = serde_json::to_string(&kind).expect("serialize MonitorKind");
            assert_eq!(encoded, expected_json, "MonitorKind::{kind:?} serde must equal as_str()");
            let decoded: MonitorKind = serde_json::from_str(&encoded).expect("deserialize MonitorKind");
            assert_eq!(decoded, kind);
            assert_eq!(MonitorKind::parse(kind.as_str()), Some(kind));
            assert!(is_valid_alert_kind(kind.as_str()));
        }
        assert_eq!(
            serde_json::to_string(&MonitorKind::SecureBoot2023Missing).expect("secure boot"),
            "\"secure_boot_2023_missing\""
        );
        assert!(serde_json::from_str::<MonitorKind>("\"secure_boot2023_missing\"").is_err());

        for sev in [AlertSeverity::Info, AlertSeverity::Warning, AlertSeverity::High, AlertSeverity::Critical] {
            let encoded = serde_json::to_string(&sev).expect("serialize severity");
            assert_eq!(encoded, format!("\"{}\"", sev.as_str()));
            assert_eq!(serde_json::from_str::<AlertSeverity>(&encoded).expect("deserialize severity"), sev);
            assert_eq!(AlertSeverity::parse(sev.as_str()), Some(sev));
        }
        for state in [AlertState::Open, AlertState::Acknowledged, AlertState::Resolved] {
            let encoded = serde_json::to_string(&state).expect("serialize state");
            assert_eq!(encoded, format!("\"{}\"", state.as_str()));
            assert_eq!(serde_json::from_str::<AlertState>(&encoded).expect("deserialize state"), state);
            assert_eq!(AlertState::parse(state.as_str()), Some(state));
        }
        for eff in [
            AlertEffectiveStatus::Open,
            AlertEffectiveStatus::Acknowledged,
            AlertEffectiveStatus::Suppressed,
            AlertEffectiveStatus::Resolved,
        ] {
            let encoded = serde_json::to_string(&eff).expect("serialize eff");
            assert_eq!(encoded, format!("\"{}\"", eff.as_str()));
            assert_eq!(serde_json::from_str::<AlertEffectiveStatus>(&encoded).expect("deserialize eff"), eff);
            assert_eq!(AlertEffectiveStatus::parse(eff.as_str()), Some(eff));
        }
        for kind in [
            AlertEventKind::Opened,
            AlertEventKind::Reopened,
            AlertEventKind::Acknowledged,
            AlertEventKind::FlappingSuppressed,
            AlertEventKind::FlapCleared,
            AlertEventKind::AuthorityChanged,
            AlertEventKind::Recovered,
            AlertEventKind::Resolved,
            AlertEventKind::StaleMarked,
            AlertEventKind::StaleCleared,
            AlertEventKind::SiteGroupUpdated,
        ] {
            let encoded = serde_json::to_string(&kind).expect("serialize event kind");
            assert_eq!(encoded, format!("\"{}\"", kind.as_str()));
            assert_eq!(serde_json::from_str::<AlertEventKind>(&encoded).expect("deserialize event kind"), kind);
            assert_eq!(AlertEventKind::parse(kind.as_str()), Some(kind));
        }
        for reason in [
            AlertResolvedReason::Recovered,
            AlertResolvedReason::DeviceRevoked,
            AlertResolvedReason::TenantArchived,
            AlertResolvedReason::MonitorDisabled,
            AlertResolvedReason::StaleQuietWindow,
        ] {
            let encoded = serde_json::to_string(&reason).expect("serialize reason");
            assert_eq!(encoded, format!("\"{}\"", reason.as_str()));
            assert_eq!(serde_json::from_str::<AlertResolvedReason>(&encoded).expect("deserialize reason"), reason);
            assert_eq!(AlertResolvedReason::parse(reason.as_str()), Some(reason));
        }
        for actor in [AlertActorKind::System, AlertActorKind::Operator, AlertActorKind::Device, AlertActorKind::Rule] {
            let encoded = serde_json::to_string(&actor).expect("serialize actor");
            assert_eq!(encoded, format!("\"{}\"", actor.as_str()));
            assert_eq!(serde_json::from_str::<AlertActorKind>(&encoded).expect("deserialize actor"), actor);
            assert_eq!(AlertActorKind::parse(actor.as_str()), Some(actor));
        }
        for phase in [MonitorPhase::Healthy, MonitorPhase::Debouncing, MonitorPhase::Open, MonitorPhase::Recovering] {
            let encoded = serde_json::to_string(&phase).expect("serialize phase");
            assert_eq!(encoded, format!("\"{}\"", phase.as_str()));
            assert_eq!(serde_json::from_str::<MonitorPhase>(&encoded).expect("deserialize phase"), phase);
            assert_eq!(MonitorPhase::parse(phase.as_str()), Some(phase));
        }
        for channel in [
            AlertChannel::Smtp,
            AlertChannel::Webhook,
            AlertChannel::Discord,
            AlertChannel::Slack,
            AlertChannel::Ntfy,
            AlertChannel::Pushover,
        ] {
            let encoded = serde_json::to_string(&channel).expect("serialize channel");
            assert_eq!(encoded, format!("\"{}\"", channel.as_str()));
            assert_eq!(serde_json::from_str::<AlertChannel>(&encoded).expect("deserialize channel"), channel);
            assert_eq!(AlertChannel::parse(channel.as_str()), Some(channel));
        }
        for status in [
            AlertDeliveryStatus::Pending,
            AlertDeliveryStatus::Retrying,
            AlertDeliveryStatus::Delivered,
            AlertDeliveryStatus::PermanentFailure,
            AlertDeliveryStatus::Cancelled,
        ] {
            let encoded = serde_json::to_string(&status).expect("serialize delivery status");
            assert_eq!(encoded, format!("\"{}\"", status.as_str()));
            assert_eq!(serde_json::from_str::<AlertDeliveryStatus>(&encoded).expect("deserialize status"), status);
            assert_eq!(AlertDeliveryStatus::parse(status.as_str()), Some(status));
        }
    }

    #[test]
    fn al_29_delivery_id_severity_rank_and_deterministic_backoff() {
        assert_eq!(AlertSeverity::Info.rank(), 0);
        assert_eq!(AlertSeverity::Warning.rank(), 1);
        assert_eq!(AlertSeverity::High.rank(), 2);
        assert_eq!(AlertSeverity::Critical.rank(), 3);

        let tenant_a = Id::parse("00000001-0000-4000-8000-000000000001").expect("id");
        let tenant_b = Id::parse("00000002-0000-4000-8000-000000000001").expect("id");
        let event = Id::parse("00000001-0000-4000-8000-000000000010").expect("id");
        let route_1 = Id::parse("00000001-0000-4000-8000-000000000020").expect("id");
        let route_2 = Id::parse("00000001-0000-4000-8000-000000000021").expect("id");

        let d1 = alert_delivery_id(&tenant_a, &event, &route_1);
        assert_eq!(d1, alert_delivery_id(&tenant_a, &event, &route_1));
        assert_ne!(d1, alert_delivery_id(&tenant_b, &event, &route_1));
        assert_ne!(d1, alert_delivery_id(&tenant_a, &event, &route_2));

        let base = 10_000;
        let max = 300_000;
        let b1 = delivery_backoff_ms(&d1, 1, base, max, None);
        let b2 = delivery_backoff_ms(&d1, 2, base, max, None);
        let b3 = delivery_backoff_ms(&d1, 3, base, max, None);
        let b4 = delivery_backoff_ms(&d1, 4, base, max, None);
        assert!((10_000..=12_500).contains(&b1), "b1={b1}");
        assert!((30_000..=37_500).contains(&b2), "b2={b2}");
        assert!((90_000..=112_500).contains(&b3), "b3={b3}");
        assert!((270_000..=300_000).contains(&b4), "b4={b4}");
        assert_eq!(b1, delivery_backoff_ms(&d1, 1, base, max, None));
        // Retry-After lower than computed keeps computed; higher clamps at max.
        assert_eq!(delivery_backoff_ms(&d1, 1, base, max, Some(1_000)), b1);
        assert_eq!(delivery_backoff_ms(&d1, 1, base, max, Some(60_000)), 60_000);
        assert_eq!(delivery_backoff_ms(&d1, 1, base, max, Some(9_999_999)), max);
        // Huge attempt_count never overflows.
        assert_eq!(delivery_backoff_ms(&d1, u32::MAX, base, max, None), max);
    }
}
