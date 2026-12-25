//! Bounded Windows Event Log aggregation and `event-log.v1` checkpoint scheduling (`docs/spec/protocol.md`,
//! `PR-178` to `PR-181`; `docs/spec/alerting.md`, `AL-2`, `AL-12`).
//!
//! Pure over [`RawEventLogRecord`] and [`AgentDriver::poll_event_log_matches`]: no OS calls and no raw event
//! message bodies anywhere in `ownrmm-agent-core`.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;
use std::sync::mpsc::{Receiver, TryRecvError, sync_channel};
use std::thread;

use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::event_log::{
    EventLogReport, EventLogReportAck, EventLogReportAckStatus, EventLogReportRejectReason, EventLogRuleObservation,
    EventLogWatchSpec, MAX_EVENT_LOG_MATCHED_IDS, MAX_EVENT_LOG_OBSERVATIONS, MAX_EVENT_LOG_SAMPLE_PROVIDERS,
    sanitize_provider_name,
};
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;

use crate::agent::ChannelSession;
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;
use crate::transport::TransportError;

/// Maximum unacknowledged `event_log.report` checkpoints kept in memory (`PR-179` item 6).
pub const MAX_EVENT_LOG_PENDING_REPORTS: usize = 8;

/// Default timeout waiting for `event_log.report_ack` before retransmitting (`PR-179` item 6: 30 s).
pub const DEFAULT_EVENT_LOG_ACK_TIMEOUT_MS: u64 = 30_000;

/// How often the loop looks for the answer of the thread that reads the log.
const ANSWER_POLL_MS: u64 = 250;

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Reads the event log for these rules, at this local time, with this most of records a rule. It runs on a thread of its own,
/// because the log's service can take its time (`RT-51`).
pub type ReadsEventLog = Box<dyn FnOnce(&[EventLogWatchSpec], u64, u32) -> Vec<EventLogRuleObservation> + Send>;

/// Structured Windows Event Log system-header record read via `EvtRenderContextSystem` (`PR-178`, `AL-2`).
///
/// Intentionally carries ZERO raw event message text or user-data XML payloads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEventLogRecord {
    /// Unqualified 16-bit `EvtSystemEventID` promoted to `u32` (no `Qualifiers`).
    pub event_id: u32,
    /// Raw `EvtSystemLevel` byte (`0 = LogAlways`, `1 = Critical`, `2 = Error`, `3 = Warning`, `4 = Info`, `5 = Verbose`).
    pub level: u8,
    /// `EvtSystemTimeCreated` converted from `FILETIME` to Unix milliseconds (`None` if pre-1970 or unreadable).
    pub time_created_ms: Option<u64>,
    /// `EvtSystemEventRecordId` (`None` if absent).
    pub record_id: Option<u64>,
    /// Raw `EvtSystemProviderName` string (`None` if absent).
    pub provider: Option<String>,
}

/// Pure deterministic event-log aggregation over raw system-header records (`PR-178`, `AL-2`, `AL-12`).
///
/// Filters records against:
/// 1. Exact inclusive local UTC window `[local_wall_now_ms.saturating_sub(spec.match_window_ms), local_wall_now_ms]`;
/// 2. `spec.min_level.matches_windows_level(rec.level)` (excluding `Level = 0` for Critical/Error/Warning);
/// 3. `spec.event_ids` (if non-empty);
/// 4. `spec.providers` ASCII case-insensitively (if non-empty).
///
/// If `scan_cap` (or `query_hit_cap`) is reached before exhausting the query with `match_count == 0`, returns
/// `ObservationStatus::Partial` (`match_count = 0, truncated = false`) so the server fails closed (`NoOpinion`)
/// rather than falsely clearing an active incident (`PR-178`, `Q-50`).
#[must_use]
pub fn aggregate_event_log_matches(
    spec: &EventLogWatchSpec,
    records: &[RawEventLogRecord],
    local_wall_now_ms: u64,
    scan_cap: u32,
    query_hit_cap: bool,
) -> EventLogRuleObservation {
    let effective_cap = scan_cap.max(1);
    let window_start_ms = local_wall_now_ms.saturating_sub(spec.match_window_ms);

    let mut scanned: u32 = 0;
    let mut hit_cap = query_hit_cap;
    let mut match_count: u32 = 0;
    let mut matched_ids: BTreeSet<u32> = BTreeSet::new();
    let mut providers: BTreeSet<String> = BTreeSet::new();
    let mut latest_pair: Option<(u64, Option<u64>)> = None;

    for rec in records {
        if scanned >= effective_cap {
            hit_cap = true;
            break;
        }
        scanned = scanned.saturating_add(1);

        let Some(ts) = rec.time_created_ms else {
            continue;
        };
        if ts < window_start_ms || ts > local_wall_now_ms {
            continue;
        }
        if !spec.min_level.matches_windows_level(rec.level) {
            continue;
        }
        if !spec.event_ids.is_empty() && !spec.event_ids.contains(&rec.event_id) {
            continue;
        }
        let sanitized_provider = rec.provider.as_deref().and_then(sanitize_provider_name);
        if !spec.providers.is_empty() {
            let matched_provider = sanitized_provider
                .as_deref()
                .is_some_and(|prov| spec.providers.iter().any(|allowed| allowed.eq_ignore_ascii_case(prov)));
            if !matched_provider {
                continue;
            }
        }

        match_count = match_count.saturating_add(1);
        if matched_ids.len() < MAX_EVENT_LOG_MATCHED_IDS {
            matched_ids.insert(rec.event_id);
        }
        if providers.len() < MAX_EVENT_LOG_SAMPLE_PROVIDERS
            && let Some(sanitized) = sanitized_provider
        {
            providers.insert(sanitized);
        }
        let rec_id = rec.record_id.filter(|&id| id <= MAX_INT_U64);
        if ts <= MAX_INT_U64 {
            let replace = match latest_pair {
                None => true,
                Some((prev_ts, prev_id)) => ts > prev_ts || (ts == prev_ts && rec_id > prev_id),
            };
            if replace {
                latest_pair = Some((ts, rec_id));
            }
        }
    }

    if hit_cap && match_count == 0 {
        return EventLogRuleObservation {
            rule_key: spec.rule_key.clone(),
            channel: spec.channel.clone(),
            status: ObservationStatus::Partial,
            window_ms: spec.match_window_ms,
            match_count: 0,
            truncated: false,
            matched_event_ids: Vec::new(),
            latest_event_ms: None,
            latest_record_id: None,
            sample_providers: Vec::new(),
        };
    }

    let (latest_event_ms, latest_record_id) = match latest_pair {
        Some((ts, rec_id)) => (Some(ts), rec_id),
        None => (None, None),
    };

    EventLogRuleObservation {
        rule_key: spec.rule_key.clone(),
        channel: spec.channel.clone(),
        status: ObservationStatus::Ok,
        window_ms: spec.match_window_ms,
        match_count,
        truncated: hit_cap && match_count > 0,
        matched_event_ids: matched_ids.into_iter().collect(),
        latest_event_ms,
        latest_record_id,
        sample_providers: providers.into_iter().collect(),
    }
}

/// Active-session context passed to [`EventLogEngine`] on each loop tick (`PR-178`, `PR-179`).
pub struct EventLogSessionCtx<'a> {
    /// OS driver backing `poll_event_log_matches`, clocks, and RNG.
    pub driver: &'a dyn AgentDriver,
    /// Authenticated WebSocket session.
    pub session: &'a mut dyn ChannelSession,
    /// Effective frame limits negotiated with the server (`PR-140`).
    pub limits: &'a EffectiveLimits,
    /// Outbound WebSocket sequence counter.
    pub send_seq: &'a mut u64,
    /// `PR-53` server time estimator.
    pub time_estimator: &'a ServerTimeEstimator,
    /// Whether both peers announced `event-log.v1` (`PR-181`).
    pub has_event_log: bool,
    /// Configured event-log watch rules (capped at `MAX_EVENT_LOG_OBSERVATIONS`).
    pub rules: &'a [EventLogWatchSpec],
    /// Poll cadence in milliseconds (default `300_000` = 5 min).
    pub poll_interval_ms: u64,
    /// Ack retry timeout in milliseconds (default `30_000` = 30 s).
    pub ack_timeout_ms: u64,
    /// Maximum records scanned per rule per poll (default `1_000`).
    pub scan_cap: u32,
}

impl fmt::Debug for EventLogSessionCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("EventLogSessionCtx")
            .field("has_event_log", &self.has_event_log)
            .field("rules_len", &self.rules.len())
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("ack_timeout_ms", &self.ack_timeout_ms)
            .field("scan_cap", &self.scan_cap)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InFlightReport {
    frame_seq: u64,
    report_id: Id,
    sequence: u64,
    sent_mono_ms: u64,
}

/// Bounded in-memory scheduler and upload queue for `event-log.v1` (`PR-178`, `PR-179`, `PR-181`).
#[derive(Debug)]
pub struct EventLogEngine {
    /// A thread reads the log, for a report with this time of the server.
    reading: Option<(Receiver<Vec<EventLogRuleObservation>>, u64)>,
    next_sequence: u64,
    last_poll_mono_ms: Option<u64>,
    pending: VecDeque<EventLogReport>,
    in_flight: Option<InFlightReport>,
    paused_for_session: bool,
    max_pending: usize,
}

impl Default for EventLogEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl EventLogEngine {
    /// Creates an empty event-log engine with `MAX_EVENT_LOG_PENDING_REPORTS` capacity.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            reading: None,
            next_sequence: 1,
            last_poll_mono_ms: None,
            pending: VecDeque::new(),
            in_flight: None,
            paused_for_session: false,
            max_pending: MAX_EVENT_LOG_PENDING_REPORTS,
        }
    }

    /// Overrides the in-memory pending queue cap for deterministic overflow tests.
    pub fn set_max_pending_for_test(&mut self, max_pending: usize) {
        self.max_pending = max_pending.max(1);
    }

    /// Number of unacknowledged checkpoints currently buffered in memory.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Whether uploads are paused for the current session (e.g., `archived_tenant` or server `internal` error).
    #[must_use]
    pub const fn is_paused_for_session(&self) -> bool {
        self.paused_for_session
    }

    /// Resets per-connection transmission state when a new authenticated session starts (`PR-179` item 6).
    pub fn on_session_start(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Clears per-connection transmission state when a session ends.
    pub fn on_session_ended(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Clears all queued checkpoints and resets sequence state on local device identity reset (`PR-133`, `PR-179`).
    pub fn reset(&mut self) {
        self.reading = None;
        self.next_sequence = 1;
        self.last_poll_mono_ms = None;
        self.pending.clear();
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Polls configured event-log rules when due (strictly while in an `event-log.v1` session with a valid
    /// `PR-53` `ServerEstimate`) and flushes the head pending checkpoint (`PR-178`, `PR-179`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame on the WebSocket session fails.
    pub fn on_session_tick(&mut self, ctx: &mut EventLogSessionCtx<'_>, mono_now: u64) -> Result<(), TransportError> {
        if !ctx.has_event_log || ctx.rules.is_empty() {
            return Ok(());
        }

        if let Some((answers, server_now_ms)) = &self.reading {
            let server_now_ms = *server_now_ms;
            match answers.try_recv() {
                Ok(observations) => {
                    self.reading = None;
                    self.report(ctx, observations, server_now_ms);
                }
                Err(TryRecvError::Empty) => {}
                Err(TryRecvError::Disconnected) => self.reading = None,
            }
        }

        let poll_interval = ctx.poll_interval_ms.max(1);
        let due_for_poll = match self.last_poll_mono_ms {
            None => true,
            Some(last) => mono_now.saturating_sub(last) >= poll_interval,
        };

        // One at a time. While the log's service does not answer, nothing is reported, and the server has no opinion.
        if due_for_poll
            && self.reading.is_none()
            && let Some(server_now_ms) = ctx.time_estimator.estimate_ms(mono_now)
        {
            self.last_poll_mono_ms = Some(mono_now);
            let bounded_rules = &ctx.rules[..ctx.rules.len().min(MAX_EVENT_LOG_OBSERVATIONS)];
            let local_wall_now_ms = ctx.driver.wall_clock().unix_ms();
            if let Some(reads) = ctx.driver.detached_event_log() {
                let (sender, answers) = sync_channel(1);
                let (rules, scan_cap) = (bounded_rules.to_vec(), ctx.scan_cap);
                let work = move || drop(sender.send(reads(&rules, local_wall_now_ms, scan_cap)));
                if thread::Builder::new().name("ownrmm-events".to_owned()).spawn(work).is_ok() {
                    self.reading = Some((answers, server_now_ms));
                }
            } else {
                let observations = ctx.driver.poll_event_log_matches(bounded_rules, local_wall_now_ms, ctx.scan_cap);
                self.report(ctx, observations, server_now_ms);
            }
        }

        self.flush_head(ctx, mono_now)
    }

    /// Queues a report on what was read when the server's clock stood at `server_now_ms`.
    fn report(&mut self, ctx: &EventLogSessionCtx<'_>, observations: Vec<EventLogRuleObservation>, server_now_ms: u64) {
        let mut id_bytes = [0u8; 16];
        if observations.is_empty() || ctx.driver.rng().fill_bytes(&mut id_bytes).is_err() {
            return;
        }
        let sequence = self.next_sequence;
        self.next_sequence = self.next_sequence.saturating_add(1).min(MAX_INT_U64);
        let report = EventLogReport {
            report_id: Id::from_bytes(id_bytes),
            sequence,
            collected_at_ms: server_now_ms.min(MAX_INT_U64),
            time_source: InventoryTimeSource::ServerEstimate,
            observations,
        };
        if report.validate().is_ok() {
            self.enqueue_report(report);
        }
    }

    fn enqueue_report(&mut self, report: EventLogReport) {
        while self.pending.len() >= self.max_pending {
            if let Some(evicted) = self.pending.pop_front()
                && self
                    .in_flight
                    .as_ref()
                    .is_some_and(|f| f.report_id == evicted.report_id && f.sequence == evicted.sequence)
            {
                self.in_flight = None;
            }
        }
        self.pending.push_back(report);
    }

    fn flush_head(&mut self, ctx: &mut EventLogSessionCtx<'_>, mono_now: u64) -> Result<(), TransportError> {
        if !ctx.has_event_log || self.paused_for_session {
            return Ok(());
        }

        loop {
            let Some(head) = self.pending.front().cloned() else {
                self.in_flight = None;
                return Ok(());
            };

            if let Some(in_flight) = &self.in_flight {
                if in_flight.report_id == head.report_id
                    && in_flight.sequence == head.sequence
                    && mono_now.saturating_sub(in_flight.sent_mono_ms) < ctx.ack_timeout_ms.max(1)
                {
                    return Ok(());
                }
                self.in_flight = None;
            }

            let frame_seq = *ctx.send_seq;
            let framed = Framed { seq: frame_seq, re: None, frame: AgentFrame::EventLogReport(Box::new(head.clone())) };
            let Ok(encoded) = framed.encode(ctx.limits) else {
                // Drop unencodable report (e.g., server lowered `frame_bytes_to_server`) so it cannot head-of-line
                // block newer checkpoints (`PR-179` item 6).
                self.remove_matching(&head.report_id, head.sequence);
                continue;
            };

            *ctx.send_seq = frame_seq.saturating_add(1);
            ctx.session.send_text(&encoded, ctx.driver.rng())?;
            self.in_flight = Some(InFlightReport {
                frame_seq,
                report_id: head.report_id,
                sequence: head.sequence,
                sent_mono_ms: mono_now,
            });
            return Ok(());
        }
    }

    fn remove_matching(&mut self, report_id: &Id, sequence: u64) {
        if let Some(pos) = self.pending.iter().position(|r| &r.report_id == report_id && r.sequence == sequence) {
            let _ = self.pending.remove(pos);
        }
        if self.in_flight.as_ref().is_some_and(|f| &f.report_id == report_id && f.sequence == sequence) {
            self.in_flight = None;
        }
    }

    /// Processes an incoming `event_log.report_ack` frame (`PR-179` item 6).
    pub fn on_report_ack(&mut self, ack: &EventLogReportAck, re: Option<u64>) {
        let matches_inflight = self
            .in_flight
            .as_ref()
            .is_some_and(|f| re == Some(f.frame_seq) || (ack.report_id == f.report_id && ack.sequence == f.sequence));
        let matches_pending = self.pending.iter().any(|r| r.report_id == ack.report_id && r.sequence == ack.sequence);
        if !matches_inflight && !matches_pending {
            return;
        }

        match ack.status {
            EventLogReportAckStatus::Accepted | EventLogReportAckStatus::Duplicate => {
                self.remove_matching(&ack.report_id, ack.sequence);
            }
            EventLogReportAckStatus::Rejected => match ack.reason {
                Some(EventLogReportRejectReason::InvalidReport) => {
                    self.remove_matching(&ack.report_id, ack.sequence);
                }
                Some(EventLogReportRejectReason::ArchivedTenant) | None => {
                    if matches_inflight {
                        self.in_flight = None;
                    }
                    self.paused_for_session = true;
                }
            },
        }
    }

    /// Processes an incoming server `error` frame correlated to an in-flight `event_log.report` (`PR-179` item 6).
    pub fn on_server_error(&mut self, code: &str, re: Option<u64>) {
        let Some(re_seq) = re else {
            return;
        };
        let Some(in_flight) = self.in_flight.clone() else {
            return;
        };
        if in_flight.frame_seq != re_seq {
            return;
        }

        if code == ErrorFrame::INVALID {
            self.remove_matching(&in_flight.report_id, in_flight.sequence);
        } else {
            self.in_flight = None;
            self.paused_for_session = true;
        }
    }

    /// Next monotonic wakeup timestamp needed for polling or ack timeout retransmission.
    #[must_use]
    pub fn next_wake_mono_ms(
        &self,
        mono_now: u64,
        has_event_log: bool,
        has_rules: bool,
        poll_interval_ms: u64,
        ack_timeout_ms: u64,
    ) -> Option<u64> {
        if !has_event_log || !has_rules {
            return None;
        }
        let mut wake: Option<u64> = match self.last_poll_mono_ms {
            None => Some(mono_now),
            Some(last) => Some(last.saturating_add(poll_interval_ms.max(1))),
        };
        if self.reading.is_some() {
            wake = Some(mono_now.saturating_add(ANSWER_POLL_MS));
        }
        if !self.paused_for_session {
            if let Some(in_flight) = &self.in_flight {
                let retry_at = in_flight.sent_mono_ms.saturating_add(ack_timeout_ms.max(1));
                wake = Some(wake.map_or(retry_at, |w| w.min(retry_at)));
            } else if !self.pending.is_empty() {
                wake = Some(mono_now);
            }
        }
        wake
    }
}
