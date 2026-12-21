//! Bounded Windows Event Log observation frames and watch-rule definitions (`docs/spec/protocol.md`,
//! `PR-178` to `PR-181`; `docs/spec/alerting.md`, `AL-2`, `AL-12`).
//!
//! Pure and deterministic: no clock, no I/O, no randomness. Raw event message text is never
//! represented on the wire (`AL-2`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::alert::AlertSeverity;
use crate::encoding::{Id, is_name, require};
use crate::error::DecodeError;
use crate::inventory::{InventoryTimeSource, ObservationStatus};
use crate::json::{MAX_INT, Value};

/// Optional protocol v1 feature carrying bounded event-log match observations (`PR-122`, `PR-178`, `PR-181`).
pub const EVENT_LOG_FEATURE: &str = "event-log.v1";

/// Maximum rule observations carried in one `event_log.report` frame (`PR-178`).
pub const MAX_EVENT_LOG_OBSERVATIONS: usize = 32;

/// Maximum UTF-8 byte length of an event-log `rule_key` (`PR-178`).
pub const MAX_EVENT_LOG_RULE_KEY_BYTES: usize = 64;

/// Maximum UTF-8 byte length of an event-log `channel` name (`PR-178`).
pub const MAX_EVENT_LOG_CHANNEL_BYTES: usize = 128;

/// Maximum distinct matched Windows Event IDs sampled per rule observation (`PR-178`).
pub const MAX_EVENT_LOG_MATCHED_IDS: usize = 16;

/// Maximum distinct provider names sampled per rule observation (`PR-178`).
pub const MAX_EVENT_LOG_SAMPLE_PROVIDERS: usize = 8;

/// Maximum UTF-8 byte length of one sampled provider name (`PR-178`).
pub const MAX_EVENT_LOG_PROVIDER_BYTES: usize = 128;

/// Maximum lookback window length in milliseconds (7 days, matching `AL-6` / `PR-178`).
pub const MAX_EVENT_LOG_WINDOW_MS: u64 = 604_800_000;

/// Default lookback window length in milliseconds (15 minutes, `AL-12`, `PR-178`).
pub const DEFAULT_EVENT_LOG_WINDOW_MS: u64 = 900_000;

/// Default quiet-window recovery duration in milliseconds (15 minutes, `AL-12`, `PR-178`).
pub const DEFAULT_EVENT_LOG_QUIET_RECOVERY_MS: u64 = 900_000;

/// Default agent event-log poll cadence in milliseconds (5 minutes, matching `AL-12` `stale_after_ms = 660_000`).
pub const DEFAULT_EVENT_LOG_POLL_INTERVAL_MS: u64 = 300_000;

/// Default maximum matching/scanned Windows Event Log records per rule per poll (`PR-178`).
pub const DEFAULT_EVENT_LOG_SCAN_CAP: u32 = 1_000;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Whether a connection carries `event-log.v1`: both peers announced [`EVENT_LOG_FEATURE`] (`PR-122`, `PR-181`).
#[must_use]
pub fn event_log_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == EVENT_LOG_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Validates an event-log `rule_key` (`^[a-z0-9][a-z0-9_.-]{0,63}$`, `PR-178`).
#[must_use]
pub fn is_valid_event_log_rule_key(key: &str) -> bool {
    let Some(&first) = key.as_bytes().first() else {
        return false;
    };
    (first.is_ascii_lowercase() || first.is_ascii_digit())
        && is_name(key, MAX_EVENT_LOG_RULE_KEY_BYTES, |b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'_' | b'.' | b'-')
        })
}

/// Validates a bounded trimmed plain-text event-log metadata field (`channel` or `provider`, `PR-178`, `AL-2`).
#[must_use]
pub fn is_valid_event_log_text(text: &str, max_bytes: usize) -> bool {
    !text.is_empty() && text.len() <= max_bytes && text.trim() == text && !text.chars().any(char::is_control)
}

/// Sanitizes an endpoint Windows Event Log provider string into a wire-safe `sample_providers` entry (`PR-178`,
/// `AL-2`): strips Unicode control characters, trims whitespace, truncates on a UTF-8 character boundary to at
/// most [`MAX_EVENT_LOG_PROVIDER_BYTES`], and returns `None` if nothing remains.
#[must_use]
pub fn sanitize_provider_name(raw: &str) -> Option<String> {
    let cleaned: String = raw.chars().filter(|ch| !ch.is_control()).collect();
    let trimmed = cleaned.trim();
    if trimmed.is_empty() {
        return None;
    }
    let mut end = trimmed.len().min(MAX_EVENT_LOG_PROVIDER_BYTES);
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    let truncated = trimmed[..end].trim();
    if truncated.is_empty() { None } else { Some(truncated.to_owned()) }
}

/// Minimum Windows Event Log severity level for a watch rule (`PR-178`).
///
/// Windows Event Log `Level` codes (`winmeta.h` `WINEVENT_LEVEL_*`):
/// - `0` = `LogAlways` (used by Security audit records)
/// - `1` = `Critical`
/// - `2` = `Error`
/// - `3` = `Warning`
/// - `4` = `Information`
/// - `5` = `Verbose`
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLogMinLevel {
    /// Matches Windows `Level == 1` (`Critical`) only.
    Critical,
    /// Matches Windows `Level` in `{1, 2}` (`Critical`, `Error`).
    Error,
    /// Matches Windows `Level` in `{1, 2, 3}` (`Critical`, `Error`, `Warning`).
    Warning,
    /// Matches Windows `Level` in `{0, 1, 2, 3, 4}` (`LogAlways`, `Critical`, `Error`, `Warning`, `Information`).
    Information,
    /// Matches Windows `Level` in `{0, 1, 2, 3, 4, 5}` (all standard levels including `Verbose` and `LogAlways`).
    Verbose,
}

impl EventLogMinLevel {
    /// Returns `true` iff a raw Windows `EvtSystemLevel` byte satisfies this minimum level (`PR-178`).
    ///
    /// Explicitly excludes `Level == 0` (`LogAlways`) for `Critical`, `Error`, and `Warning`.
    #[must_use]
    pub const fn matches_windows_level(self, level: u8) -> bool {
        match self {
            Self::Critical => level == 1,
            Self::Error => matches!(level, 1 | 2),
            Self::Warning => matches!(level, 1..=3),
            Self::Information => level <= 4,
            Self::Verbose => level <= 5,
        }
    }

    /// Returns the exact Windows Event Log XPath predicate matching [`Self::matches_windows_level`] (`PR-178`).
    ///
    /// Never emits `Level<=N` for `Critical`, `Error`, or `Warning` so `Level=0` (`LogAlways`) never false-matches.
    #[must_use]
    pub const fn xpath_predicate(self) -> &'static str {
        match self {
            Self::Critical => "Level=1",
            Self::Error => "(Level=1 or Level=2)",
            Self::Warning => "(Level=1 or Level=2 or Level=3)",
            Self::Information => "(Level=0 or Level=1 or Level=2 or Level=3 or Level=4)",
            Self::Verbose => "(Level=0 or Level=1 or Level=2 or Level=3 or Level=4 or Level=5)",
        }
    }
}

/// Static built-in event-log watch specification shared by default between agent and server (`PR-178`, `Q-110`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StaticEventLogWatchSpec {
    /// Stable rule identifier (`^[a-z0-9][a-z0-9_.-]{0,63}$`).
    pub rule_key: &'static str,
    /// Windows Event Log channel name (e.g. `"System"`).
    pub channel: &'static str,
    /// Unqualified Windows Event IDs to match (empty means any Event ID matching `min_level` and `providers`).
    pub event_ids: &'static [u32],
    /// Optional provider allowlist matched ASCII case-insensitively (empty means any provider).
    pub providers: &'static [&'static str],
    /// Minimum event severity level.
    pub min_level: EventLogMinLevel,
    /// Lookback window in milliseconds (`1..=604_800_000`).
    pub match_window_ms: u64,
    /// Continuous zero-match duration required to resolve (`<= 604_800_000`).
    pub quiet_recovery_ms: u64,
    /// Minimum match count inside `match_window_ms` required to trigger (`1..=1_000`).
    pub min_matches: u32,
    /// Authoritative alert severity on trigger.
    pub severity: AlertSeverity,
}

impl StaticEventLogWatchSpec {
    /// Converts this static spec into an owned [`EventLogWatchSpec`].
    #[must_use]
    pub fn to_owned_spec(self) -> EventLogWatchSpec {
        EventLogWatchSpec {
            rule_key: self.rule_key.to_owned(),
            channel: self.channel.to_owned(),
            event_ids: self.event_ids.to_vec(),
            providers: self.providers.iter().map(|p| (*p).to_owned()).collect(),
            min_level: self.min_level,
            match_window_ms: self.match_window_ms,
            quiet_recovery_ms: self.quiet_recovery_ms,
            min_matches: self.min_matches,
            severity: self.severity,
        }
    }
}

/// Owned event-log watch specification used by the agent collector and server evaluator (`PR-178`, `AL-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogWatchSpec {
    /// Stable rule identifier (`^[a-z0-9][a-z0-9_.-]{0,63}$`).
    pub rule_key: String,
    /// Windows Event Log channel name.
    pub channel: String,
    /// Unqualified Windows Event IDs to match (empty means any Event ID).
    pub event_ids: Vec<u32>,
    /// Optional provider allowlist matched ASCII case-insensitively (empty means any provider).
    pub providers: Vec<String>,
    /// Minimum event severity level.
    pub min_level: EventLogMinLevel,
    /// Lookback window in milliseconds (`1..=604_800_000`).
    pub match_window_ms: u64,
    /// Continuous zero-match duration required to resolve (`<= 604_800_000`).
    pub quiet_recovery_ms: u64,
    /// Minimum match count inside `match_window_ms` required to trigger (`1..=1_000`).
    pub min_matches: u32,
    /// Authoritative alert severity on trigger.
    pub severity: AlertSeverity,
}

/// Built-in default zero-noise Windows `System` Event Log watch rules (`PR-178`, `Q-110`).
pub const DEFAULT_EVENT_LOG_WATCH_SPECS: &[StaticEventLogWatchSpec] = &[
    StaticEventLogWatchSpec {
        rule_key: "system_disk_errors",
        channel: "System",
        event_ids: &[7, 55],
        providers: &["disk", "Ntfs", "Microsoft-Windows-Ntfs"],
        min_level: EventLogMinLevel::Error,
        match_window_ms: DEFAULT_EVENT_LOG_WINDOW_MS,
        quiet_recovery_ms: DEFAULT_EVENT_LOG_QUIET_RECOVERY_MS,
        min_matches: 1,
        severity: AlertSeverity::High,
    },
    StaticEventLogWatchSpec {
        rule_key: "system_bugcheck",
        channel: "System",
        event_ids: &[1001],
        providers: &["Microsoft-Windows-WER-SystemErrorReporting", "BugCheck"],
        min_level: EventLogMinLevel::Error,
        match_window_ms: DEFAULT_EVENT_LOG_WINDOW_MS,
        quiet_recovery_ms: DEFAULT_EVENT_LOG_QUIET_RECOVERY_MS,
        min_matches: 1,
        severity: AlertSeverity::High,
    },
    StaticEventLogWatchSpec {
        rule_key: "system_unexpected_shutdown",
        channel: "System",
        event_ids: &[41, 6008],
        providers: &["Microsoft-Windows-Kernel-Power", "EventLog"],
        min_level: EventLogMinLevel::Error,
        match_window_ms: DEFAULT_EVENT_LOG_WINDOW_MS,
        quiet_recovery_ms: DEFAULT_EVENT_LOG_QUIET_RECOVERY_MS,
        min_matches: 1,
        severity: AlertSeverity::Warning,
    },
];

/// Returns owned copies of [`DEFAULT_EVENT_LOG_WATCH_SPECS`].
#[must_use]
pub fn default_event_log_watch_specs() -> Vec<EventLogWatchSpec> {
    DEFAULT_EVENT_LOG_WATCH_SPECS.iter().copied().map(StaticEventLogWatchSpec::to_owned_spec).collect()
}

/// One rule's bounded event-log checkpoint observation (`PR-178`, `AL-2`, `AL-12`).
///
/// Carries zero raw event message text or user-data XML payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogRuleObservation {
    /// Stable rule identifier (`^[a-z0-9][a-z0-9_.-]{0,63}$`).
    pub rule_key: String,
    /// Event Log channel name (`1..=128` bytes, trimmed, no control chars).
    pub channel: String,
    /// Collection status (`ok`, `not_applicable`, `unavailable`, `access_denied`, `partial`).
    pub status: ObservationStatus,
    /// Lookback window queried by the agent in milliseconds (`1..=604_800_000`).
    pub window_ms: u64,
    /// Number of matching events found inside `[local_wall_now_ms - window_ms, local_wall_now_ms]`.
    pub match_count: u32,
    /// `true` iff the agent stopped at its per-rule scan cap with `match_count > 0` before exhausting the window.
    pub truncated: bool,
    /// Strictly sorted ascending unique matched Windows Event IDs (`<= 16`, omitted when empty).
    pub matched_event_ids: Vec<u32>,
    /// Unix millisecond timestamp of the newest matched event (display metadata only; `<= MAX_INT`).
    pub latest_event_ms: Option<u64>,
    /// Windows `EventRecordID` of the newest matched event (`<= MAX_INT`).
    pub latest_record_id: Option<u64>,
    /// Strictly sorted ascending unique bounded provider names (`<= 8`, each `1..=128` B trimmed no control chars).
    pub sample_providers: Vec<String>,
}

impl EventLogRuleObservation {
    /// Validates every `PR-178` invariant on this observation.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field violates `PR-178` bounds or cross-field rules.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(is_valid_event_log_rule_key(&self.rule_key))?;
        require(is_valid_event_log_text(&self.channel, MAX_EVENT_LOG_CHANNEL_BYTES))?;
        require((1..=MAX_EVENT_LOG_WINDOW_MS).contains(&self.window_ms))?;

        let non_counting_status = matches!(
            self.status,
            ObservationStatus::NotApplicable | ObservationStatus::Unavailable | ObservationStatus::AccessDenied
        );
        if non_counting_status {
            require(self.match_count == 0)?;
        }

        if self.match_count == 0 {
            require(!self.truncated)?;
            require(self.matched_event_ids.is_empty())?;
            require(self.latest_event_ms.is_none())?;
            require(self.latest_record_id.is_none())?;
            require(self.sample_providers.is_empty())?;
        } else {
            require(self.matched_event_ids.len() <= MAX_EVENT_LOG_MATCHED_IDS)?;
            for pair in self.matched_event_ids.windows(2) {
                require(pair[0] < pair[1])?;
            }
            if let Some(ms) = self.latest_event_ms {
                require(ms <= MAX_INT_U64)?;
            }
            if let Some(record_id) = self.latest_record_id {
                require(record_id <= MAX_INT_U64)?;
            }
            require(self.sample_providers.len() <= MAX_EVENT_LOG_SAMPLE_PROVIDERS)?;
            for provider in &self.sample_providers {
                require(is_valid_event_log_text(provider, MAX_EVENT_LOG_PROVIDER_BYTES))?;
            }
            for pair in self.sample_providers.windows(2) {
                require(pair[0] < pair[1])?;
            }
        }
        Ok(())
    }

    /// Decodes an [`EventLogRuleObservation`] from a parsed [`Value`] ignoring unknown object members (`PR-12`,
    /// `PR-178`) while refusing explicit `null` or empty arrays on omitted-when-empty fields.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on missing required fields, wrong types, explicit `null`, or violated bounds.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let rule_key = take_string(&mut obj, "rule_key")?;
        let channel = take_string(&mut obj, "channel")?;
        let status = parse_observation_status(&take_string(&mut obj, "status")?)?;
        let window_ms = take_u64(&mut obj, "window_ms")?;
        let match_count = take_u32(&mut obj, "match_count")?;
        let truncated = take_bool(&mut obj, "truncated")?;

        let matched_event_ids = match obj.remove("matched_event_ids") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                require(!items.is_empty() && items.len() <= MAX_EVENT_LOG_MATCHED_IDS)?;
                let mut ids = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Int(n) = item else {
                        return Err(DecodeError::Invalid);
                    };
                    let id = u32::try_from(n).map_err(|_| DecodeError::Invalid)?;
                    ids.push(id);
                }
                ids
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let latest_event_ms = match obj.remove("latest_event_ms") {
            None => None,
            Some(Value::Int(n)) if n >= 0 => Some(n.unsigned_abs()),
            Some(_) => return Err(DecodeError::Invalid),
        };

        let latest_record_id = match obj.remove("latest_record_id") {
            None => None,
            Some(Value::Int(n)) if n >= 0 => Some(n.unsigned_abs()),
            Some(_) => return Err(DecodeError::Invalid),
        };

        let sample_providers = match obj.remove("sample_providers") {
            None => Vec::new(),
            Some(Value::Array(items)) => {
                require(!items.is_empty() && items.len() <= MAX_EVENT_LOG_SAMPLE_PROVIDERS)?;
                let mut providers = Vec::with_capacity(items.len());
                for item in items {
                    let Value::Str(s) = item else {
                        return Err(DecodeError::Invalid);
                    };
                    providers.push(s);
                }
                providers
            }
            Some(_) => return Err(DecodeError::Invalid),
        };

        let obs = Self {
            rule_key,
            channel,
            status,
            window_ms,
            match_count,
            truncated,
            matched_event_ids,
            latest_event_ms,
            latest_record_id,
            sample_providers,
        };
        obs.validate()?;
        Ok(obs)
    }

    /// Serializes this observation into a `serde_json::Value` object omitting empty optional fields (`PR-178`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("rule_key".to_owned(), serde_json::Value::String(self.rule_key.clone()));
        map.insert("channel".to_owned(), serde_json::Value::String(self.channel.clone()));
        map.insert("status".to_owned(), serde_json::Value::String(observation_status_str(self.status).to_owned()));
        map.insert("window_ms".to_owned(), serde_json::Value::Number(self.window_ms.into()));
        map.insert("match_count".to_owned(), serde_json::Value::Number(self.match_count.into()));
        map.insert("truncated".to_owned(), serde_json::Value::Bool(self.truncated));
        if !self.matched_event_ids.is_empty() {
            map.insert(
                "matched_event_ids".to_owned(),
                serde_json::Value::Array(
                    self.matched_event_ids.iter().map(|&id| serde_json::Value::Number(id.into())).collect(),
                ),
            );
        }
        if let Some(ms) = self.latest_event_ms {
            map.insert("latest_event_ms".to_owned(), serde_json::Value::Number(ms.into()));
        }
        if let Some(record_id) = self.latest_record_id {
            map.insert("latest_record_id".to_owned(), serde_json::Value::Number(record_id.into()));
        }
        if !self.sample_providers.is_empty() {
            map.insert(
                "sample_providers".to_owned(),
                serde_json::Value::Array(
                    self.sample_providers.iter().cloned().map(serde_json::Value::String).collect(),
                ),
            );
        }
        Ok(serde_json::Value::Object(map))
    }
}

/// `event_log.report` (agent -> server): bounded event-log checkpoint report (`PR-178`, feature `event-log.v1`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogReport {
    /// Unique identifier for this checkpoint, kept unchanged across retries (`AL-4.3`).
    pub report_id: Id,
    /// Strictly monotonic integer per agent process lifetime (`1..=MAX_INT`).
    pub sequence: u64,
    /// Endpoint checkpoint timestamp in Unix milliseconds (`0..=MAX_INT`).
    pub collected_at_ms: u64,
    /// Clock domain of `collected_at_ms` (`server_estimate` or `device_wall_clock`).
    pub time_source: InventoryTimeSource,
    /// Bounded non-empty list (`1..=32`) of rule observations with unique `rule_key`s.
    pub observations: Vec<EventLogRuleObservation>,
}

impl EventLogReport {
    /// Validates every `PR-178` invariant on this report.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field or observation violates `PR-178`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        require(self.collected_at_ms <= MAX_INT_U64)?;
        require(!self.observations.is_empty() && self.observations.len() <= MAX_EVENT_LOG_OBSERVATIONS)?;
        let mut seen_keys: BTreeSet<&str> = BTreeSet::new();
        for obs in &self.observations {
            obs.validate()?;
            require(seen_keys.insert(obs.rule_key.as_str()))?;
        }
        Ok(())
    }

    /// Decodes an [`EventLogReport`] from a parsed [`Value`] ignoring unknown object members (`PR-12`, `PR-178`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on malformed structure, missing fields, duplicate `rule_key`, or violated bounds.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let report_id = Id::parse(&take_string(&mut obj, "report_id")?)?;
        let sequence = take_u64(&mut obj, "sequence")?;
        let collected_at_ms = take_u64(&mut obj, "collected_at_ms")?;
        let time_source = parse_time_source(&take_string(&mut obj, "time_source")?)?;

        let Some(Value::Array(raw_obs)) = obj.remove("observations") else {
            return Err(DecodeError::Invalid);
        };
        require(!raw_obs.is_empty() && raw_obs.len() <= MAX_EVENT_LOG_OBSERVATIONS)?;
        let mut observations = Vec::with_capacity(raw_obs.len());
        for item in raw_obs {
            observations.push(EventLogRuleObservation::from_value(item)?);
        }

        let report = Self { report_id, sequence, collected_at_ms, time_source, observations };
        report.validate()?;
        Ok(report)
    }

    /// Serializes this report into a `serde_json::Value` object (`PR-178`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("sequence".to_owned(), serde_json::Value::Number(self.sequence.into()));
        map.insert("collected_at_ms".to_owned(), serde_json::Value::Number(self.collected_at_ms.into()));
        map.insert("time_source".to_owned(), serde_json::Value::String(time_source_str(self.time_source).to_owned()));
        let mut obs_json = Vec::with_capacity(self.observations.len());
        for obs in &self.observations {
            obs_json.push(obs.to_json()?);
        }
        map.insert("observations".to_owned(), serde_json::Value::Array(obs_json));
        Ok(serde_json::Value::Object(map))
    }
}

/// Outcome carried in `event_log.report_ack` (`PR-179`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLogReportAckStatus {
    /// Checkpoint evaluated (or harmlessly ignored for unconfigured rules / healthy zero-row fast path).
    Accepted,
    /// Idempotent replay where at least one rule saw `DuplicateOrOutOfOrder` and zero rules persisted changes.
    Duplicate,
    /// Checkpoint rejected (`reason` is required).
    Rejected,
}

impl EventLogReportAckStatus {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::Rejected => "rejected",
        }
    }

    /// Parses a wire ack status string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "duplicate" => Some(Self::Duplicate),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Rejection reason carried in `event_log.report_ack` when `status == "rejected"` (`PR-179`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EventLogReportRejectReason {
    /// Device's tenant is archived and read-only (`MT-7`).
    ArchivedTenant,
    /// Reserved for future semantic report rejections (`PR-179`).
    InvalidReport,
}

impl EventLogReportRejectReason {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchivedTenant => "archived_tenant",
            Self::InvalidReport => "invalid_report",
        }
    }

    /// Parses a wire rejection reason string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "archived_tenant" => Some(Self::ArchivedTenant),
            "invalid_report" => Some(Self::InvalidReport),
            _ => None,
        }
    }
}

/// `event_log.report_ack` (server -> agent): reply frame acknowledging an `event_log.report` (`PR-179`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EventLogReportAck {
    /// The report's identifier.
    pub report_id: Id,
    /// The report's process-scoped sequence number (`1..=MAX_INT`).
    pub sequence: u64,
    /// Server outcome (`accepted`, `duplicate`, or `rejected`).
    pub status: EventLogReportAckStatus,
    /// Required when `status == Rejected`; absent otherwise.
    pub reason: Option<EventLogReportRejectReason>,
}

impl EventLogReportAck {
    /// Validates every `PR-179` invariant on this acknowledgement.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `sequence` is out of range or `reason` presence disagrees with `status`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        match self.status {
            EventLogReportAckStatus::Accepted | EventLogReportAckStatus::Duplicate => require(self.reason.is_none()),
            EventLogReportAckStatus::Rejected => require(self.reason.is_some()),
        }
    }

    /// Decodes an [`EventLogReportAck`] from a parsed [`Value`] ignoring unknown object members (`PR-12`, `PR-179`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] on missing required fields, wrong types, explicit `null` on `reason`, or invalid state.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut obj) = value else {
            return Err(DecodeError::NotAnObject);
        };
        let report_id = Id::parse(&take_string(&mut obj, "report_id")?)?;
        let sequence = take_u64(&mut obj, "sequence")?;
        let status = EventLogReportAckStatus::parse(&take_string(&mut obj, "status")?).ok_or(DecodeError::Invalid)?;
        let reason = match obj.remove("reason") {
            None => None,
            Some(Value::Str(raw)) => Some(EventLogReportRejectReason::parse(&raw).ok_or(DecodeError::Invalid)?),
            Some(_) => return Err(DecodeError::Invalid),
        };
        let ack = Self { report_id, sequence, status, reason };
        ack.validate()?;
        Ok(ack)
    }

    /// Serializes this acknowledgement into a `serde_json::Value` object (`PR-179`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation fails.
    pub fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("sequence".to_owned(), serde_json::Value::Number(self.sequence.into()));
        map.insert("status".to_owned(), serde_json::Value::String(self.status.as_str().to_owned()));
        if let Some(reason) = self.reason {
            map.insert("reason".to_owned(), serde_json::Value::String(reason.as_str().to_owned()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

fn take_string(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<String, DecodeError> {
    match obj.remove(key) {
        Some(Value::Str(s)) => Ok(s),
        _ => Err(DecodeError::Invalid),
    }
}

fn take_u64(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<u64, DecodeError> {
    match obj.remove(key) {
        Some(Value::Int(n)) if n >= 0 => Ok(n.unsigned_abs()),
        _ => Err(DecodeError::Invalid),
    }
}

fn take_u32(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<u32, DecodeError> {
    match obj.remove(key) {
        Some(Value::Int(n)) => u32::try_from(n).map_err(|_| DecodeError::Invalid),
        _ => Err(DecodeError::Invalid),
    }
}

fn take_bool(obj: &mut std::collections::BTreeMap<String, Value>, key: &str) -> Result<bool, DecodeError> {
    match obj.remove(key) {
        Some(Value::Bool(b)) => Ok(b),
        _ => Err(DecodeError::Invalid),
    }
}

fn parse_observation_status(raw: &str) -> Result<ObservationStatus, DecodeError> {
    match raw {
        "ok" => Ok(ObservationStatus::Ok),
        "not_applicable" => Ok(ObservationStatus::NotApplicable),
        "unavailable" => Ok(ObservationStatus::Unavailable),
        "access_denied" => Ok(ObservationStatus::AccessDenied),
        "partial" => Ok(ObservationStatus::Partial),
        _ => Err(DecodeError::Invalid),
    }
}

const fn observation_status_str(status: ObservationStatus) -> &'static str {
    match status {
        ObservationStatus::Ok => "ok",
        ObservationStatus::NotApplicable => "not_applicable",
        ObservationStatus::Unavailable => "unavailable",
        ObservationStatus::AccessDenied => "access_denied",
        ObservationStatus::Partial => "partial",
    }
}

fn parse_time_source(raw: &str) -> Result<InventoryTimeSource, DecodeError> {
    match raw {
        "server_estimate" => Ok(InventoryTimeSource::ServerEstimate),
        "device_wall_clock" => Ok(InventoryTimeSource::DeviceWallClock),
        _ => Err(DecodeError::Invalid),
    }
}

const fn time_source_str(source: InventoryTimeSource) -> &'static str {
    match source {
        InventoryTimeSource::ServerEstimate => "server_estimate",
        InventoryTimeSource::DeviceWallClock => "device_wall_clock",
    }
}
