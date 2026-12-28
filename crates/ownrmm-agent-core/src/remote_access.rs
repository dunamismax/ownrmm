//! Bounded remote-access observation normalization and `remote-access.v1` reporting engine
//! (`docs/spec/protocol.md`, `PR-187` to `PR-190`; `docs/spec/alerting.md`, `AL-43`, `AL-44`).
//!
//! Pure over [`AgentDriver::observe_running_processes`] and [`AgentDriver::observe_rustdesk_state`]:
//! zero OS calls, zero `unsafe`, zero command-line collection (`TM-34`, `IN-12`, `AL-2`), and zero
//! untrusted endpoint text in logs.

use std::collections::{BTreeSet, VecDeque};
use std::fmt;

use ownrmm_policy::remote_access::REMOTE_ACCESS_CATALOG;
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, Framed};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{InventoryTimeSource, ObservationStatus};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::remote_access::{
    MAX_RUNNING_PROCESS_EXECUTABLES, ObservedProcesses, ObservedRustDeskState, RemoteAccessReport,
    RemoteAccessReportAck, RemoteAccessReportAckStatus, RemoteAccessReportRejectReason, sanitize_process_executable,
};

use crate::agent::ChannelSession;
use crate::clock::ServerTimeEstimator;
use crate::os::AgentDriver;
use crate::transport::TransportError;

/// Maximum unacknowledged `remote_access.report` snapshots buffered in memory (`PR-188`, `PR-189`).
pub const MAX_REMOTE_ACCESS_PENDING_REPORTS: usize = 4;

/// Default timeout waiting for `remote_access.report_ack` before retransmitting (`PR-188`, `PR-189`: 30 s).
pub const DEFAULT_REMOTE_ACCESS_ACK_TIMEOUT_MS: u64 = 30_000;

/// Default interval between local change-detection polls (`60_000` ms = 1 min, `PR-188`).
///
/// Quiet polls with unchanged snapshots emit zero wire frames until `poll_interval_ms` (default 5 min)
/// elapses; a newly launched process or modified `RustDesk2.toml` is reported immediately on the next
/// change check rather than waiting the full 5-minute freshness cadence.
pub const DEFAULT_REMOTE_ACCESS_CHANGE_CHECK_INTERVAL_MS: u64 = 60_000;

const MAX_INT_U64: u64 = MAX_INT as u64;

fn is_catalog_process_executable(exe_lower: &str) -> bool {
    REMOTE_ACCESS_CATALOG.iter().any(|spec| spec.process_executables.contains(&exe_lower))
}

/// Normalizes, deduplicates, sorts, and bounds a collection of raw endpoint process names or paths into
/// a wire-valid [`ObservedProcesses`] (`PR-188`, `AL-43.1`, `TM-34`, `IN-12`).
///
/// - Strips directory prefixes and surrounding quotes via [`sanitize_process_executable`] (dropping raw
///   command lines, control characters, drive/colon fragments, `.` / `..`, and oversized names).
/// - Always emits an empty list when `status` is `NotApplicable`, `AccessDenied`, or `Unavailable`.
/// - When distinct valid basenames exceed [`MAX_RUNNING_PROCESS_EXECUTABLES`] (`512`), degrades
///   `ObservationStatus::Ok` fail-closed to `ObservationStatus::Partial` (`AL-43.3`) and retains any
///   catalog-monitored executables first before filling remaining slots in deterministic ascending order,
///   preventing process-flood evasion past the 512-entry cap.
#[must_use]
pub fn normalize_running_processes<I, S>(status: ObservationStatus, raw_names: I) -> ObservedProcesses
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    if matches!(
        status,
        ObservationStatus::NotApplicable | ObservationStatus::AccessDenied | ObservationStatus::Unavailable
    ) {
        return ObservedProcesses { status, executables: Vec::new() };
    }

    let mut unique = BTreeSet::new();
    for raw in raw_names {
        if let Some(clean) = sanitize_process_executable(raw.as_ref()) {
            unique.insert(clean);
        }
    }

    if unique.len() <= MAX_RUNNING_PROCESS_EXECUTABLES {
        return ObservedProcesses { status, executables: unique.into_iter().collect() };
    }

    // Over 512 distinct basenames: prioritize catalog-monitored executables so decoy processes cannot push
    // a monitored tool past the wire cap, then fill remaining slots deterministically and re-sort ascending.
    let mut selected: Vec<String> = Vec::with_capacity(MAX_RUNNING_PROCESS_EXECUTABLES);
    let mut others: Vec<String> = Vec::new();
    for exe in unique {
        if is_catalog_process_executable(&exe) {
            if selected.len() < MAX_RUNNING_PROCESS_EXECUTABLES {
                selected.push(exe);
            }
        } else {
            others.push(exe);
        }
    }
    let remaining = MAX_RUNNING_PROCESS_EXECUTABLES.saturating_sub(selected.len());
    selected.extend(others.into_iter().take(remaining));
    selected.sort();

    let effective_status = match status {
        ObservationStatus::Ok => ObservationStatus::Partial,
        other => other,
    };
    ObservedProcesses { status: effective_status, executables: selected }
}

/// Active-session context passed to [`RemoteAccessEngine`] on each loop tick (`PR-187` to `PR-189`).
pub struct RemoteAccessSessionCtx<'a> {
    /// OS driver backing `observe_running_processes`, `observe_rustdesk_state`, clocks, and RNG.
    pub driver: &'a dyn AgentDriver,
    /// Authenticated WebSocket session.
    pub session: &'a mut dyn ChannelSession,
    /// Effective frame limits negotiated with the server (`PR-140`).
    pub limits: &'a EffectiveLimits,
    /// Outbound WebSocket sequence counter.
    pub send_seq: &'a mut u64,
    /// `PR-53` server time estimator.
    pub time_estimator: &'a ServerTimeEstimator,
    /// Whether both peers announced `remote-access.v1` (`PR-122`, `PR-187`).
    pub has_remote_access: bool,
    /// Periodic freshness report cadence in milliseconds (default `300_000` = 5 min, `PR-188`).
    pub poll_interval_ms: u64,
    /// Local change-detection poll cadence in milliseconds (default `60_000` = 1 min, clamped to `poll_interval_ms`).
    pub change_check_interval_ms: u64,
    /// Ack retry timeout in milliseconds (default `30_000` = 30 s).
    pub ack_timeout_ms: u64,
}

impl fmt::Debug for RemoteAccessSessionCtx<'_> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("RemoteAccessSessionCtx")
            .field("has_remote_access", &self.has_remote_access)
            .field("poll_interval_ms", &self.poll_interval_ms)
            .field("change_check_interval_ms", &self.change_check_interval_ms)
            .field("ack_timeout_ms", &self.ack_timeout_ms)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct InFlightRemoteAccessReport {
    frame_seq: u64,
    report_id: Id,
    sent_mono_ms: u64,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ObservedSnapshot {
    processes: ObservedProcesses,
    rustdesk: ObservedRustDeskState,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct PendingReport {
    report: RemoteAccessReport,
    enqueued_mono_ms: u64,
}

/// Bounded in-memory scheduler, change detector, and upload queue for `remote-access.v1`
/// (`PR-187`, `PR-188`, `PR-189`).
#[derive(Debug, Clone)]
pub struct RemoteAccessEngine {
    next_sequence: u64,
    last_report_mono_ms: Option<u64>,
    last_change_check_mono_ms: Option<u64>,
    last_snapshot: Option<ObservedSnapshot>,
    session_initial_poll_done: bool,
    change_hint_pending: bool,
    pending: VecDeque<PendingReport>,
    in_flight: Option<InFlightRemoteAccessReport>,
    paused_for_session: bool,
    max_pending: usize,
}

impl Default for RemoteAccessEngine {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteAccessEngine {
    /// Creates an empty remote-access reporting engine with [`MAX_REMOTE_ACCESS_PENDING_REPORTS`] capacity.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            next_sequence: 1,
            last_report_mono_ms: None,
            last_change_check_mono_ms: None,
            last_snapshot: None,
            session_initial_poll_done: false,
            change_hint_pending: false,
            pending: VecDeque::new(),
            in_flight: None,
            paused_for_session: false,
            max_pending: MAX_REMOTE_ACCESS_PENDING_REPORTS,
        }
    }

    /// Overrides the in-memory pending queue cap for deterministic overflow tests.
    pub fn set_max_pending_for_test(&mut self, max_pending: usize) {
        self.max_pending = max_pending.max(1);
    }

    /// Requests an immediate change check on the next session tick (for tests or OS wake hints).
    pub fn notify_change(&mut self) {
        self.change_hint_pending = true;
    }

    /// Number of unacknowledged `remote_access.report` frames currently buffered in memory.
    #[must_use]
    pub fn pending_len(&self) -> usize {
        self.pending.len()
    }

    /// Whether uploads are paused for the current session (e.g., `archived_tenant` or server error).
    #[must_use]
    pub const fn is_paused_for_session(&self) -> bool {
        self.paused_for_session
    }

    /// Resets per-connection transmission state when a new authenticated session starts (`PR-187`, `PR-188`).
    pub fn on_session_start(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
        self.session_initial_poll_done = false;
    }

    /// Clears per-connection transmission state when a session ends.
    pub fn on_session_ended(&mut self) {
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Clears all queued reports and resets sequence/snapshot state on local device identity reset (`PR-133`).
    pub fn reset(&mut self) {
        self.next_sequence = 1;
        self.last_report_mono_ms = None;
        self.last_change_check_mono_ms = None;
        self.last_snapshot = None;
        self.session_initial_poll_done = false;
        self.change_hint_pending = false;
        self.pending.clear();
        self.in_flight = None;
        self.paused_for_session = false;
    }

    /// Collects running-process and RustDesk observations on startup, change, or periodic freshness cadence
    /// (strictly while `remote-access.v1` is negotiated) and flushes the head pending report (`PR-187` to `PR-189`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame on the WebSocket session fails.
    pub fn on_session_tick(
        &mut self,
        ctx: &mut RemoteAccessSessionCtx<'_>,
        mono_now: u64,
    ) -> Result<(), TransportError> {
        if !ctx.has_remote_access {
            return Ok(());
        }

        let poll_interval = ctx.poll_interval_ms.max(1);
        let change_interval = ctx.change_check_interval_ms.max(1).min(poll_interval);

        let due_periodic = match self.last_report_mono_ms {
            None => true,
            Some(last) => mono_now.saturating_sub(last) >= poll_interval,
        };
        let due_initial = !self.session_initial_poll_done;
        let due_change = self.change_hint_pending
            || match self.last_change_check_mono_ms {
                None => true,
                Some(last) => mono_now.saturating_sub(last) >= change_interval,
            };

        if due_initial && due_periodic {
            // What waited through a long break has been overtaken. The server would take it for what is so now.
            self.pending.clear();
            self.in_flight = None;
        }
        // AL-46.1 / Q-50 / F021: drop any queued report that has aged past the 5-minute break limit,
        // even when a newer queued report kept `last_report_mono_ms` recent.
        self.drop_aged_pending(mono_now, poll_interval);

        if due_periodic || due_initial || due_change {
            self.session_initial_poll_done = true;
            self.change_hint_pending = false;
            self.last_change_check_mono_ms = Some(mono_now);

            let raw_processes = ctx.driver.observe_running_processes();
            let processes = normalize_running_processes(raw_processes.status, raw_processes.executables);
            let raw_rustdesk = ctx.driver.observe_rustdesk_state();
            let rustdesk =
                if raw_rustdesk.validate().is_ok() { raw_rustdesk } else { ObservedRustDeskState::unavailable() };
            let snapshot = ObservedSnapshot { processes, rustdesk };

            let changed = self.last_snapshot.as_ref() != Some(&snapshot);
            let should_emit = due_periodic || (due_initial && self.pending.is_empty()) || changed;

            if should_emit {
                let mut id_bytes = [0u8; 16];
                if ctx.driver.rng().fill_bytes(&mut id_bytes).is_ok() {
                    let report_id = Id::from_bytes(id_bytes);
                    let sequence = self.next_sequence;
                    self.next_sequence = self.next_sequence.saturating_add(1).min(MAX_INT_U64);
                    let (collected_at_ms, time_source) = match ctx.time_estimator.estimate_ms(mono_now) {
                        Some(server_ms) => (server_ms.min(MAX_INT_U64), InventoryTimeSource::ServerEstimate),
                        None => {
                            (ctx.driver.wall_clock().unix_ms().min(MAX_INT_U64), InventoryTimeSource::DeviceWallClock)
                        }
                    };
                    let report = RemoteAccessReport {
                        report_id,
                        sequence,
                        collected_at_ms,
                        time_source,
                        processes: snapshot.processes.clone(),
                        rustdesk: snapshot.rustdesk.clone(),
                    };
                    if report.validate().is_ok() {
                        self.last_report_mono_ms = Some(mono_now);
                        self.last_snapshot = Some(snapshot);
                        self.enqueue_report(report, mono_now);
                    }
                }
            }
        }

        self.flush_head(ctx, mono_now, poll_interval)
    }

    fn drop_aged_pending(&mut self, mono_now: u64, poll_interval: u64) {
        self.pending.retain(|entry| {
            let keep = mono_now.saturating_sub(entry.enqueued_mono_ms) < poll_interval;
            if !keep && self.in_flight.as_ref().is_some_and(|f| f.report_id == entry.report.report_id) {
                self.in_flight = None;
            }
            keep
        });
    }

    fn enqueue_report(&mut self, report: RemoteAccessReport, enqueued_mono_ms: u64) {
        while self.pending.len() >= self.max_pending {
            if let Some(evicted) = self.pending.pop_front()
                && self.in_flight.as_ref().is_some_and(|f| f.report_id == evicted.report.report_id)
            {
                self.in_flight = None;
            }
        }
        self.pending.push_back(PendingReport { report, enqueued_mono_ms });
    }

    fn flush_head(
        &mut self,
        ctx: &mut RemoteAccessSessionCtx<'_>,
        mono_now: u64,
        poll_interval: u64,
    ) -> Result<(), TransportError> {
        if !ctx.has_remote_access || self.paused_for_session {
            return Ok(());
        }

        self.drop_aged_pending(mono_now, poll_interval);

        loop {
            let Some(head) = self.pending.front().map(|entry| entry.report.clone()) else {
                self.in_flight = None;
                return Ok(());
            };

            if let Some(in_flight) = &self.in_flight {
                if in_flight.report_id == head.report_id
                    && mono_now.saturating_sub(in_flight.sent_mono_ms) < ctx.ack_timeout_ms.max(1)
                {
                    return Ok(());
                }
                self.in_flight = None;
            }

            let frame_seq = *ctx.send_seq;
            let framed =
                Framed { seq: frame_seq, re: None, frame: AgentFrame::RemoteAccessReport(Box::new(head.clone())) };
            let Ok(encoded) = framed.encode(ctx.limits) else {
                // Drop unencodable report (e.g., server lowered `frame_bytes_to_server`) so it cannot head-of-line
                // block newer observations (`PR-188`).
                self.remove_matching(&head.report_id);
                continue;
            };

            *ctx.send_seq = frame_seq.saturating_add(1);
            ctx.session.send_text(&encoded, ctx.driver.rng())?;
            self.in_flight =
                Some(InFlightRemoteAccessReport { frame_seq, report_id: head.report_id, sent_mono_ms: mono_now });
            return Ok(());
        }
    }

    fn remove_matching(&mut self, report_id: &Id) {
        if let Some(pos) = self.pending.iter().position(|r| &r.report.report_id == report_id) {
            let _ = self.pending.remove(pos);
        }
        if self.in_flight.as_ref().is_some_and(|f| &f.report_id == report_id) {
            self.in_flight = None;
        }
    }

    /// Processes an incoming `remote_access.report_ack` frame (`PR-189`).
    pub fn on_report_ack(&mut self, ack: &RemoteAccessReportAck, _re: Option<u64>) {
        let matches_inflight = self.in_flight.as_ref().is_some_and(|f| f.report_id == ack.report_id);
        let matches_pending = self.pending.iter().any(|r| r.report.report_id == ack.report_id);
        if !matches_inflight && !matches_pending {
            return;
        }

        match ack.status {
            RemoteAccessReportAckStatus::Accepted | RemoteAccessReportAckStatus::Duplicate => {
                self.remove_matching(&ack.report_id);
            }
            RemoteAccessReportAckStatus::Rejected => match ack.reason {
                Some(RemoteAccessReportRejectReason::InvalidReport) => {
                    self.remove_matching(&ack.report_id);
                }
                Some(RemoteAccessReportRejectReason::ArchivedTenant) | None => {
                    if matches_inflight {
                        self.in_flight = None;
                    }
                    self.paused_for_session = true;
                }
            },
        }
    }

    /// Processes an incoming server `error` frame correlated to an in-flight `remote_access.report` (`PR-189`).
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
            self.remove_matching(&in_flight.report_id);
        } else {
            self.in_flight = None;
            self.paused_for_session = true;
        }
    }

    /// Next monotonic wakeup timestamp needed for polling, change checks, or ack-timeout retransmission.
    #[must_use]
    pub fn next_wake_mono_ms(
        &self,
        mono_now: u64,
        has_remote_access: bool,
        poll_interval_ms: u64,
        change_check_interval_ms: u64,
        ack_timeout_ms: u64,
    ) -> Option<u64> {
        if !has_remote_access {
            return None;
        }
        let poll_interval = poll_interval_ms.max(1);
        let change_interval = change_check_interval_ms.max(1).min(poll_interval);

        let mut wake: u64 = if !self.session_initial_poll_done || self.change_hint_pending {
            mono_now
        } else {
            let periodic_due = match self.last_report_mono_ms {
                None => mono_now,
                Some(last) => last.saturating_add(poll_interval),
            };
            let change_due = match self.last_change_check_mono_ms {
                None => mono_now,
                Some(last) => last.saturating_add(change_interval),
            };
            periodic_due.min(change_due)
        };

        if !self.paused_for_session {
            if let Some(in_flight) = &self.in_flight {
                let retry_at = in_flight.sent_mono_ms.saturating_add(ack_timeout_ms.max(1));
                wake = wake.min(retry_at);
            } else if !self.pending.is_empty() {
                wake = wake.min(mono_now);
            }
        }
        Some(wake)
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use ownrmm_proto::channel::{AgentFrame, decode_agent_frame};
    use ownrmm_proto::limits::EffectiveLimits;
    use ownrmm_proto::remote_access::{
        ObservedRustDeskState, RustDeskConfigSource, RustDeskObservationStatus, RustDeskServiceState,
    };

    use super::*;
    use crate::agent::ChannelEvent;
    use crate::clock::{MonotonicClock, RandomSource, ServerTimeEstimator};
    use crate::sim::SimulatedDriver;
    use crate::transport::TransportError;

    #[derive(Debug)]
    struct RecordingSession {
        sent: Vec<Vec<u8>>,
    }

    impl ChannelSession for RecordingSession {
        fn send_text(&mut self, payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
            self.sent.push(payload.to_vec());
            Ok(())
        }

        fn recv_timeout(
            &mut self,
            _timeout: Duration,
            _rng: &dyn RandomSource,
        ) -> Result<ChannelEvent, TransportError> {
            Ok(ChannelEvent::Timeout)
        }

        fn send_close(&mut self, _code: u16, _reason: &str, _rng: &dyn RandomSource) -> Result<(), TransportError> {
            Ok(())
        }
    }

    fn running_rustdesk_state(client_id: Option<&str>) -> ObservedRustDeskState {
        ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some("rd.example.invalid".to_owned()),
            server_port: Some(21116),
            relay_host: Some("rd.example.invalid".to_owned()),
            public_key: Some("TestPublicKeyBase64Value0123456789+/=".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            service_state: Some(RustDeskServiceState::Running),
            service_version: Some("1.5.5.0".to_owned()),
            client_id: client_id.map(str::to_owned),
            client_id_problem: None,
        }
    }

    #[test]
    fn pr_312_6_sub_minute_reconnect_does_not_satisfy_one_minute_running_window_early() {
        const MIN_RUNNING_MS: u64 = 60_000;

        let driver = SimulatedDriver::new(19);
        driver.set_rustdesk_state(running_rustdesk_state(None));
        let mut engine = RemoteAccessEngine::new();
        let mut session = RecordingSession { sent: Vec::new() };
        let limits = EffectiveLimits::BUILT_IN;
        let estimator = ServerTimeEstimator::default();
        let mut send_seq = 1u64;

        // Track the unbroken running-window start as `PR-312.6` specifies when polls arrive from `RemoteAccessEngine`.
        let mut first_running_ms: Option<u64> = None;
        let mut asked_at_ms: Vec<u64> = Vec::new();
        let mut last_polls = 0u64;

        let t0 = driver.clock.now_ms();
        let tick_and_observe = |engine: &mut RemoteAccessEngine,
                                session: &mut RecordingSession,
                                send_seq: &mut u64,
                                first_running_ms: &mut Option<u64>,
                                asked_at_ms: &mut Vec<u64>,
                                last_polls: &mut u64| {
            let now = driver.clock.now_ms();
            let mut ctx = RemoteAccessSessionCtx {
                driver: &driver,
                session,
                limits: &limits,
                send_seq,
                time_estimator: &estimator,
                has_remote_access: true,
                poll_interval_ms: 300_000,
                change_check_interval_ms: DEFAULT_REMOTE_ACCESS_CHANGE_CHECK_INTERVAL_MS,
                ack_timeout_ms: DEFAULT_REMOTE_ACCESS_ACK_TIMEOUT_MS,
            };
            engine.on_session_tick(&mut ctx, now).expect("session tick");
            let polls = driver.rustdesk_poll_count();
            if polls > *last_polls {
                *last_polls = polls;
                let since = *first_running_ms.get_or_insert(now);
                if now.saturating_sub(since) >= MIN_RUNNING_MS && asked_at_ms.is_empty() {
                    asked_at_ms.push(now);
                    driver.set_rustdesk_state(running_rustdesk_state(Some("123456789")));
                }
            }
        };

        // Initial connect at t = 0 ms starts the unbroken running window without launching.
        engine.on_session_start();
        tick_and_observe(
            &mut engine,
            &mut session,
            &mut send_seq,
            &mut first_running_ms,
            &mut asked_at_ms,
            &mut last_polls,
        );
        assert_eq!(last_polls, 1);
        assert!(asked_at_ms.is_empty());

        // Acknowledge the initial report so later changed snapshots flush immediately.
        let first = decode_agent_frame(&session.sent[0], &limits).expect("decode initial frame");
        let AgentFrame::RemoteAccessReport(first_report) = first.frame else {
            panic!("expected remote_access.report");
        };
        assert_eq!(first_report.rustdesk.client_id, None);
        engine.on_report_ack(
            &RemoteAccessReportAck {
                report_id: first_report.report_id,
                status: RemoteAccessReportAckStatus::Accepted,
                reason: None,
            },
            Some(first.seq),
        );

        // Sub-minute reconnect at t = 5,000 ms polls immediately (`due_initial`), but must neither satisfy the
        // 60,000 ms running window early nor reset the unbroken running anchor from t = 0 ms.
        driver.clock.advance_both_ms(5_000);
        engine.on_session_ended();
        engine.on_session_start();
        tick_and_observe(
            &mut engine,
            &mut session,
            &mut send_seq,
            &mut first_running_ms,
            &mut asked_at_ms,
            &mut last_polls,
        );
        assert_eq!(last_polls, 2);
        assert!(asked_at_ms.is_empty(), "sub-minute reconnect at 5,000 ms must not satisfy 60,000 ms running window");
        assert_eq!(first_running_ms, Some(t0), "sub-minute reconnect must not reset the unbroken running anchor");

        // Another sub-minute poll at t = 59,999 ms is still 1 ms short.
        driver.clock.advance_both_ms(54_999);
        engine.on_session_ended();
        engine.on_session_start();
        tick_and_observe(
            &mut engine,
            &mut session,
            &mut send_seq,
            &mut first_running_ms,
            &mut asked_at_ms,
            &mut last_polls,
        );
        assert_eq!(last_polls, 3);
        assert!(asked_at_ms.is_empty());

        // At t = 60,000 ms, a poll satisfies the unbroken 60,000 ms running window (anchor stayed at t = 0 ms).
        driver.clock.advance_both_ms(1);
        engine.notify_change();
        tick_and_observe(
            &mut engine,
            &mut session,
            &mut send_seq,
            &mut first_running_ms,
            &mut asked_at_ms,
            &mut last_polls,
        );
        assert_eq!(last_polls, 4);
        assert_eq!(asked_at_ms, vec![t0 + 60_000]);

        // Acknowledge all earlier reports so the newly discovered `client_id` flushes immediately on the next poll.
        for bytes in &session.sent {
            let framed = decode_agent_frame(bytes, &limits).expect("decode prior frame");
            if let AgentFrame::RemoteAccessReport(report) = framed.frame {
                engine.on_report_ack(
                    &RemoteAccessReportAck {
                        report_id: report.report_id,
                        status: RemoteAccessReportAckStatus::Accepted,
                        reason: None,
                    },
                    Some(framed.seq),
                );
            }
        }

        // Next poll after the answer arrives reports the newly discovered `client_id`.
        driver.clock.advance_both_ms(60_000);
        tick_and_observe(
            &mut engine,
            &mut session,
            &mut send_seq,
            &mut first_running_ms,
            &mut asked_at_ms,
            &mut last_polls,
        );
        let latest = decode_agent_frame(session.sent.last().expect("latest report"), &limits).expect("decode latest");
        let AgentFrame::RemoteAccessReport(latest_report) = latest.frame else {
            panic!("expected remote_access.report");
        };
        assert_eq!(latest_report.rustdesk.client_id.as_deref(), Some("123456789"));
    }
}
