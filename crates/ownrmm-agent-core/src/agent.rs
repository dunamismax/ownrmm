//! The OwnRMM agent main loop, session state machine, and transport adapter (`PR-40` to `PR-69`, `PR-74`,
//! `PR-80`, `PR-86` to `PR-89`, `PR-92` to `PR-96`, `PR-100`, `PR-102`, `PR-104` to `PR-112`, `PR-116` to
//! `PR-119`, `PR-122`, `PR-129`, `PR-133`, `PR-135`, `PR-136`, `PR-140`, `PR-146`, `PR-149`, `PR-150`,
//! `TM-1`, `TM-8`, `TM-15`, `TM-19`, `TM-41`, `TM-52`).
//!
//! Every operating-system interaction goes through [`AgentDriver`] and every network interaction goes
//! through [`ChannelTransport`], so the exact same loop runs both over live TLS 1.3 WebSockets
//! ([`LiveTransport`]) and in deterministic, unprivileged, fault-injected tests
//! ([`crate::sim::SimulatedDriver`]).

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::fmt;
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_policy::UpdateSettings;
use ownrmm_policy::floor::format_setting_names;
use ownrmm_proto::api::DeviceRing;
use ownrmm_proto::backup::{BACKUP_FEATURE, backup_negotiated};
use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, Bye, Disk, ErrorFrame, FrameError, Framed, Heartbeat, Hello, PolicyAck, PolicyRefusal,
    SeqCheck, ServerFrame, Welcome, close, decode_server_frame,
};
use ownrmm_proto::encoding::{Bytes, Id, OsFamily, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::event_log::{
    DEFAULT_EVENT_LOG_POLL_INTERVAL_MS, DEFAULT_EVENT_LOG_SCAN_CAP, EVENT_LOG_FEATURE, EventLogWatchSpec,
    default_event_log_watch_specs, event_log_negotiated,
};
use ownrmm_proto::install::InstallOffer;
use ownrmm_proto::install::{INSTALL_FEATURE, InstallAnswer, install_negotiated};
use ownrmm_proto::intent::{
    Asked, PROTECTION_FLOOR_FEATURE, Refusal, SIGNED_MODE_FEATURE, TakenBack, TrustAck, TrustRefusal, WithdrawnRule,
    protection_floor_negotiated, signed_mode_negotiated,
};
use ownrmm_proto::inventory::{
    DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, daily_services_negotiated, inventory_negotiated,
};
use ownrmm_proto::job::{
    AckReason, AgentJobState, FullOffer, JobAck, JobOffer, JobOutput, SIGNED_JOB_FEATURE, START_GRANT_FEATURE,
    StartGrant, StartRefusal, signed_job_negotiated, start_grant_negotiated,
};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::manifest::trusted_release_keys;
use ownrmm_proto::patch::{PATCH_FEATURE, patch_negotiated};
use ownrmm_proto::policy::WINDOWS_UPDATE_FAMILY;
use ownrmm_proto::policy_report::{POLICY_REPORT_FEATURE, policy_report_negotiated};
use ownrmm_proto::remote_access::{
    DEFAULT_REMOTE_ACCESS_POLL_INTERVAL_MS, REMOTE_ACCESS_FEATURE, remote_access_negotiated,
};
use ownrmm_proto::restart::RestartOffer;
use ownrmm_proto::restart::{RESTART_FEATURE, restart_negotiated};
use ownrmm_proto::sign::{KeyFamily, PublicKey, SigningKey};
use ownrmm_proto::terminal::{TERMINAL_FEATURE, TerminalEnd};
use ownrmm_proto::uninstall::{
    DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UNINSTALL_FEATURE, UninstallMechanism, UninstallSource, uninstall_negotiated,
};
use ownrmm_proto::update::UPDATE_FEATURE;

use crate::backup::{BackupEngine, BackupSessionCtx};
use crate::clock::{
    ClockInvalidReason, HeartbeatTimeOutcome, MonotonicClock, RandomSource, ResumeOutcome, ServerTimeEstimator,
};
use crate::event_log::{DEFAULT_EVENT_LOG_ACK_TIMEOUT_MS, EventLogEngine, EventLogSessionCtx};
use crate::inventory::{
    DEFAULT_INVENTORY_ACK_TIMEOUT_MS, DEFAULT_INVENTORY_COLLECT_INTERVAL_MS,
    DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS, InventoryDeliveryEngine, InventorySessionCtx,
};
use crate::jobs::JobEngine;
use crate::journal::{KeptSignature, delete_params_file, job_dir_path, orphaned_statements, read_takes_back_result};
use crate::notice::NoticeEngine;
use crate::os::{AgentDriver, KeySlot, LogEvent};
use crate::patch::{
    InstallRequest, PatchEngine, PatchInputs, PatchSessionCtx, PatchTiming, PolicyInput, RequestInput, WINDOWS_UPDATES,
};
use crate::policy_engine::{
    DEFAULT_POLICY_REPORT_ACK_TIMEOUT_MS, DEFAULT_STARTUP_GRACE_MS, PolicyEnforcementEngine, PolicySessionCtx,
};
use crate::remote_access::{
    DEFAULT_REMOTE_ACCESS_ACK_TIMEOUT_MS, DEFAULT_REMOTE_ACCESS_CHANGE_CHECK_INTERVAL_MS, RemoteAccessEngine,
    RemoteAccessSessionCtx,
};
use crate::restart::{Moment as RestartMoment, RequestOutcome, RestartEngine, RestartRequest};
use crate::retry::{ConnectionEnding, EnrollRetryDecision, ReconnectBackoff};
use crate::store::{
    AgentStore, IdentityState, MIN_RESULT_RESERVATION_BYTES, PendingAttempt, SpoolLimits, StoragePolicyCache,
    StoreError, VerifiedPolicy, validate_policy_set,
};
use crate::terminal::{OpeningFacts, TerminalEngine, TerminalSessionCtx};
use crate::transport::{
    ChannelStep, EnrollResult, TlsStream, TransportConfig, TransportError, download_release, enroll,
    open_channel_with_progress,
};
use crate::trust::{OwnIdentity, TrustKeeper};
use crate::uninstall::{
    LocalUninstallAction, LocalUninstallRequest, PendingRemoteUninstall, SendUninstallReportArgs,
    UninstallMissingReceiptReason, UninstallReportOutcome, generate_report_id, send_report_and_wait_ack,
};
use crate::update::{FetchOrder, Moment, Own, Stage, UpdateEngine};
use crate::ws::{WsError, WsMessage, WsStream};

/// Maximum `error` frames sent to a peer within one 60-second rolling window before closing `4400`
/// (`docs/spec/protocol.md`, section 16).
const MAX_ERRORS_PER_MINUTE: usize = 10;
/// Rolling window for the `error` frame cap (60 seconds).
const ERROR_WINDOW_MS: u64 = 60_000;
/// Minimum interval between `hello` updates on the same connection (`PR-69`: once a minute).
const HELLO_RESEND_MIN_INTERVAL_MS: u64 = 60_000;
/// Default local policy enforcement interval (`D-17`: 15 minutes).
pub const DEFAULT_ENFORCE_INTERVAL_MS: u64 = 15 * 60 * 1_000;
/// Default poll slice while waiting for incoming frames or shutdown (500 ms; running jobs wake every 50 ms
/// via [`JobOfferHandler::next_wake_mono_ms`], and incoming server frames wake immediately on socket
/// readiness, `TM-41`).
pub const DEFAULT_POLL_SLICE_MS: u64 = 500;

/// Event returned by [`ChannelSession::recv_timeout`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChannelEvent {
    /// One complete UTF-8 WebSocket text message (`PR-9`).
    Text(Vec<u8>),
    /// Peer sent a WebSocket Close frame (`PR-118`).
    Closed {
        /// Optional close code.
        code: Option<u16>,
        /// Close reason text.
        reason: String,
    },
    /// Poll interval elapsed with no incoming message; the loop checks timers and continues.
    Timeout,
}

/// Authenticated WebSocket session used by [`AgentLoop`].
pub trait ChannelSession: fmt::Debug {
    /// Sends one UTF-8 protocol frame.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending fails.
    fn send_text(&mut self, text: &[u8], rng: &dyn RandomSource) -> Result<(), TransportError>;

    /// Waits up to `timeout` for the next incoming text message or close frame.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on WebSocket protocol violation, oversized frame, EOF, or I/O error.
    fn recv_timeout(&mut self, timeout: Duration, rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError>;

    /// Sends a WebSocket Close frame (`PR-118`, `PR-119`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending fails.
    fn send_close(&mut self, code: u16, reason: &str, rng: &dyn RandomSource) -> Result<(), TransportError>;

    /// Sends a WebSocket Ping control frame (`PR-64`) to probe liveness (for example immediately after
    /// OS resume from sleep/hibernate on platforms whose monotonic clock counts sleep).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if writing the Ping frame fails (indicating a dead connection).
    fn send_ping(&mut self, _payload: &[u8], _rng: &dyn RandomSource) -> Result<(), TransportError> {
        Ok(())
    }

    /// Returns `true` while the underlying authenticated connection is still open (`PR-153` item 4).
    fn is_open(&self) -> bool {
        true
    }
}

/// An opened, authenticated channel returned by [`ChannelTransport::open_channel`].
#[derive(Debug)]
pub struct OpenedChannel {
    /// Live WebSocket session.
    pub session: Box<dyn ChannelSession>,
    /// Server `welcome` frame (`PR-50`).
    pub welcome: Welcome,
    /// Effective limits for this connection (`PR-140`).
    pub effective_limits: EffectiveLimits,
}

/// Outbound enrollment and channel transport interface for [`AgentLoop`].
pub trait ChannelTransport: fmt::Debug {
    /// Sends `POST /v1/agent/enroll` (`PR-30`, `PR-38` to `PR-40`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on network, TLS, proxy, timeout, or decode failure.
    fn enroll(
        &mut self,
        signing_key: &SigningKey,
        token: &EnrollmentToken,
        facts: EnrollFacts,
    ) -> Result<EnrollResult, TransportError>;

    /// Opens `GET /v1/agent/channel`, completes the Ed25519 handshake, and anchors `time_estimator` (`PR-42`
    /// to `PR-53`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] on TLS, upgrade, handshake, close, or clock failure.
    fn open_channel(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError>;

    /// As [`Self::open_channel`], retaining the interrupted step for probation (UP-18).
    /// Transports without progress information report no completed step.
    ///
    /// # Errors
    ///
    /// Returns the interrupted step and the original transport error.
    fn open_channel_with_progress(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, (ChannelStep, TransportError)> {
        self.open_channel(signing_key, device_id, agent_version, mono_clock, time_estimator)
            .map_err(|error| (ChannelStep::Connection, error))
    }

    /// Fetches a release beside the channel, without making anybody wait (`PR-101`). An order that is dropped has failed.
    fn fetch_release(&mut self, _order: FetchOrder) {}

    /// An update is on probation, or no longer: attempts to connect are given less time (`UP-19`).
    fn set_on_probation(&mut self, _on_probation: bool) {}
}

/// Live TLS 1.3 [`ChannelTransport`] backed by [`crate::transport`].
#[derive(Debug, Clone)]
pub struct LiveTransport {
    config: TransportConfig,
    on_probation: bool,
}

impl LiveTransport {
    /// Creates a live transport using `config`.
    #[must_use]
    pub fn new(config: TransportConfig) -> Self {
        Self { config, on_probation: false }
    }

    /// Underlying transport configuration.
    #[must_use]
    pub const fn config(&self) -> &TransportConfig {
        &self.config
    }
}

#[derive(Debug)]
struct LiveChannelSession {
    ws: WsStream<TlsStream>,
    write_timeout: Duration,
    closed: bool,
}

/// How long a broken connection is read for a close frame that arrived before it broke.
const LAST_READ_TIMEOUT: Duration = Duration::from_secs(1);

impl LiveChannelSession {
    /// Ends the session after `err`. If the connection broke, the server's close frame may have arrived without
    /// having been read, and it says why: a revoked agent must stop its scripts now (`PR-112`), not after its
    /// next handshake. Other frames found on the way are dropped, as they are whenever a connection breaks.
    fn end_broken(&mut self, err: WsError, rng: &dyn RandomSource) -> TransportError {
        self.closed = true;
        if matches!(err, WsError::Io(_) | WsError::UnexpectedEof | WsError::Timeout) {
            self.ws.stream_mut().discard_writes();
            let deadline = Instant::now().checked_add(LAST_READ_TIMEOUT).unwrap_or_else(Instant::now);
            loop {
                match self.ws.recv_until(Some(deadline), rng) {
                    Ok(WsMessage::Text(_)) => {}
                    Ok(WsMessage::Closed { code, .. }) => return TransportError::ChannelClosed { code },
                    Err(_) => break,
                }
            }
        }
        TransportError::WebSocket(err)
    }
}

impl ChannelSession for LiveChannelSession {
    fn send_text(&mut self, text: &[u8], rng: &dyn RandomSource) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::WebSocket(WsError::UnexpectedEof));
        }
        let deadline = Instant::now().checked_add(self.write_timeout).unwrap_or_else(Instant::now);
        self.ws.send_text_until(text, Some(deadline), rng).map_err(|err| self.end_broken(err, rng))
    }

    fn recv_timeout(&mut self, timeout: Duration, rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        if self.closed {
            return Ok(ChannelEvent::Closed { code: Some(1006), reason: String::new() });
        }
        let clamped = timeout.max(Duration::from_millis(1)).min(Duration::from_secs(60));
        let deadline = Instant::now().checked_add(clamped).unwrap_or_else(Instant::now);
        match self.ws.recv_until(Some(deadline), rng) {
            Ok(WsMessage::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
            Ok(WsMessage::Closed { code, reason }) => {
                self.closed = true;
                Ok(ChannelEvent::Closed { code, reason })
            }
            Err(WsError::Timeout) => Ok(ChannelEvent::Timeout),
            Err(err) => Err(self.end_broken(err, rng)),
        }
    }

    fn send_close(&mut self, code: u16, reason: &str, rng: &dyn RandomSource) -> Result<(), TransportError> {
        self.closed = true;
        let deadline = Instant::now().checked_add(self.write_timeout).unwrap_or_else(Instant::now);
        self.ws.send_close_until(code, reason, Some(deadline), rng).map_err(TransportError::WebSocket)
    }

    fn send_ping(&mut self, payload: &[u8], rng: &dyn RandomSource) -> Result<(), TransportError> {
        if self.closed {
            return Err(TransportError::WebSocket(WsError::UnexpectedEof));
        }
        let deadline = Instant::now().checked_add(self.write_timeout).unwrap_or_else(Instant::now);
        self.ws.send_ping_until(payload, Some(deadline), rng).map_err(|err| self.end_broken(err, rng))
    }

    fn is_open(&self) -> bool {
        !self.closed
    }
}

impl ChannelTransport for LiveTransport {
    fn enroll(
        &mut self,
        signing_key: &SigningKey,
        token: &EnrollmentToken,
        facts: EnrollFacts,
    ) -> Result<EnrollResult, TransportError> {
        enroll(&self.config, signing_key, token, facts)
    }

    fn open_channel(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, TransportError> {
        self.open_channel_with_progress(signing_key, device_id, agent_version, mono_clock, time_estimator)
            .map_err(|(_, error)| error)
    }

    fn open_channel_with_progress(
        &mut self,
        signing_key: &SigningKey,
        device_id: &Id,
        agent_version: Version,
        mono_clock: &dyn MonotonicClock,
        time_estimator: &mut ServerTimeEstimator,
    ) -> Result<OpenedChannel, (ChannelStep, TransportError)> {
        let mut config = self.config.clone();
        if self.on_probation {
            config.timeouts = config.timeouts.on_probation();
        }
        let channel =
            open_channel_with_progress(&config, signing_key, device_id, agent_version, mono_clock, time_estimator)?;
        Ok(OpenedChannel {
            session: Box::new(LiveChannelSession {
                ws: channel.ws,
                write_timeout: config.timeouts.headers,
                closed: false,
            }),
            welcome: channel.welcome,
            effective_limits: channel.effective_limits,
        })
    }

    fn fetch_release(&mut self, order: FetchOrder) {
        let config = self.config.clone();
        // If there is no thread to be had, the order is dropped, and so it has failed.
        let _ = thread::Builder::new().name("release".to_owned()).spawn(move || {
            order.carry_out(|sha256, size_bytes, file, gives_up| {
                download_release(&config, sha256, size_bytes, file, gives_up)
            });
        });
    }

    fn set_on_probation(&mut self, on_probation: bool) {
        self.on_probation = on_probation;
    }
}

/// Per-job output and result flush tracking for one authenticated session (`PR-88`, `PR-89`, `PR-129`).
#[derive(Debug, Default, Clone)]
pub struct JobFlushState {
    /// Output bytes transmitted on this connection so far.
    pub sent_offset: u64,
    /// Output bytes acknowledged by the server via `job.output_ack` or reminder `received`.
    pub acked_offset: u64,
    /// Whether `job.result` has already been sent on this connection.
    pub result_sent: bool,
    /// End offsets of in-flight `job.output` pieces on this connection, for `PR-87` overlap rewind.
    pub in_flight_ends: VecDeque<u64>,
    /// Bounded retry deadline after a transient storage read error on `output.spool` (`F606`).
    pub read_retry_after_mono_ms: Option<u64>,
}

/// Live session context passed to [`JobOfferHandler`] hooks during an authenticated channel session.
#[derive(Debug)]
pub struct JobSessionCtx<'a> {
    /// Operating-system driver (storage, clocks, RNG, log, process runner).
    pub driver: &'a mut dyn AgentDriver,
    /// Durable offline store (including the job journal and unsent-result spool).
    pub store: &'a mut AgentStore,
    /// Active authenticated WebSocket session.
    pub session: &'a mut dyn ChannelSession,
    /// Effective limits for this connection (`PR-140`).
    pub limits: &'a EffectiveLimits,
    /// Next outgoing agent frame sequence number.
    pub send_seq: &'a mut u64,
    /// Output/result flush tracking map for spooled finished jobs.
    pub flush_states: &'a mut BTreeMap<Id, JobFlushState>,
    /// Monotonic server-time estimator (`PR-53`, `PR-146`).
    pub time_estimator: &'a mut ServerTimeEstimator,
    /// Unique identifier for this authenticated connection (`PR-153` item 2 & 4).
    pub connection_id: u64,
    /// Whether both peers negotiated `job.start-grant` on this connection (`PR-149`, `PR-153`).
    pub has_start_grant: bool,
    /// Monotonic timestamp of the last server frame received (`PR-62`).
    pub last_server_frame_mono_ms: u64,
    /// Silence timeout (`2 * heartbeat_interval_s` in ms, `PR-62`).
    pub silence_limit_ms: u64,
    /// What the PC trusts: it judges every start (`SI-70`).
    pub trust: &'a mut TrustKeeper,
    /// Policy enforcement engine notified when `poll_resume` consumes an OS resume event (`DF-50`, `F621`).
    pub policy_engine: &'a mut PolicyEnforcementEngine,
    /// Set when `poll_resume` observes `ResumeOutcome::Kept` so the session loop sends the `PR-64` resume Ping (`F621`).
    pub resume_ping_needed: &'a mut bool,
}

impl JobSessionCtx<'_> {
    /// Returns `true` if this authenticated connection is open and alive under `PR-62`.
    #[must_use]
    pub fn is_connection_alive(&self, mono_now_ms: u64) -> bool {
        self.session.is_open() && mono_now_ms.saturating_sub(self.last_server_frame_mono_ms) < self.silence_limit_ms
    }

    /// Asks the keeper of the PC's trust, with what the PC knows about itself at this moment (`SI-30`, rows 11 and 12).
    ///
    /// # Errors
    ///
    /// The [`TrustRefusal`] of `ask`.
    pub fn with_own<T>(
        &mut self,
        ask: impl FnOnce(
            &mut TrustKeeper,
            OwnIdentity<'_>,
            &dyn AgentDriver,
            &ServerTimeEstimator,
        ) -> Result<T, TrustRefusal>,
    ) -> Result<T, TrustRefusal> {
        with_own_identity(self.store, self.driver, |own, driver| ask(self.trust, own, driver, self.time_estimator))
    }

    /// Current `PR-53` server-time estimate at `mono_now_ms`, if valid.
    #[must_use]
    pub fn server_now_ms(&self, mono_now_ms: u64) -> Option<u64> {
        self.time_estimator.estimate_ms(mono_now_ms)
    }

    /// Polls any pending machine resume event, notifies `policy_engine` (`DF-50`, `F621`), and updates
    /// `time_estimator` (`PR-53`, `PR-64`, `PR-146`, `TM-52`).
    ///
    /// Returns `true` if an uncertain resume invalidated the server-time estimate.
    pub fn poll_resume(&mut self, mono_now_ms: u64) -> bool {
        if self.driver.take_resume_event() {
            self.policy_engine.on_immediate_event(mono_now_ms);
            match self.time_estimator.on_resume(mono_now_ms) {
                ResumeOutcome::UncertainMustResync(reason) => {
                    if reason == ClockInvalidReason::UncertainResume {
                        self.driver.log().record(LogEvent::UncertainResume);
                    }
                    return true;
                }
                ResumeOutcome::Kept { .. } => {
                    *self.resume_ping_needed = true;
                }
                ResumeOutcome::NotSynchronized => {}
            }
        }
        false
    }

    /// Sends one framed [`AgentFrame`] on this session and returns the exact `seq` assigned to it.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if encoding or writing the frame fails.
    pub fn send_frame(&mut self, re: Option<u64>, frame: AgentFrame) -> Result<u64, TransportError> {
        let seq = *self.send_seq;
        send_agent_frame(self.session, self.limits, self.send_seq, re, frame, self.driver.rng())?;
        Ok(seq)
    }
}

/// Extension point for job offer acceptance and execution (`JobEngine` is the default implementation).
///
/// [`AgentLoop`] performs protocol-level checks (known-job duplicates, `PR-146` time checks, `PR-149`
/// start-grant feature check, `PR-135`/`PR-150` validation, interpreter support, and spool-full backpressure)
/// before invoking [`Self::on_offer_checked`] / [`Self::on_valid_offer`].
pub trait JobOfferHandler: fmt::Debug {
    /// Records orphan job IDs whose `params.bin` failed transiently during journal-loss recovery so
    /// [`Self::on_startup`] preserves them from deletion (`F012`).
    fn preserve_orphan_params(&mut self, _job_ids: &BTreeSet<Id>) {}

    /// Called once during [`AgentLoop::open`] after opening [`AgentStore`] for startup recovery (`PR-78`).
    fn on_startup(&mut self, _driver: &dyn AgentDriver, _store: &mut AgentStore) {}

    /// Looks up whether `job_id` is already known in the durable journal (`PR-74` rule 1).
    fn lookup_known_job(&self, _store: &AgentStore, _job_id: &Id) -> Option<AgentJobState> {
        None
    }

    /// Number of active (`Accepted` or `Running`) jobs currently occupying spool reservation slots.
    fn active_job_count(&self, _store: &AgentStore) -> usize {
        0
    }

    /// Worst-case offline spool bytes reserved for currently active (`Accepted` or `Running`) jobs.
    fn active_reserved_bytes(&self, _store: &AgentStore) -> usize {
        0
    }

    /// Handles a validated full job offer when the spool has room (simple fallback for test stubs).
    fn on_valid_offer(&mut self, offer: FullOffer, server_now_ms: u64) -> JobAck;

    /// Handles a validated full job offer with access to effective limits, driver, and durable store. In signed-script mode
    /// it has been judged (`SI-67`), and `signed` is what the agent keeps of its signature.
    fn on_offer_checked(
        &mut self,
        offer: FullOffer,
        _signed: Option<KeptSignature>,
        server_now_ms: u64,
        _limits: &EffectiveLimits,
        _driver: &mut dyn AgentDriver,
        _store: &mut AgentStore,
    ) -> JobAck {
        self.on_valid_offer(offer, server_now_ms)
    }

    /// Takes or refuses a request to install updates by name, which the loop has checked (`PR-230`). `unsupported` for a
    /// handler that has no such jobs.
    fn on_install_offer(
        &mut self,
        offer: InstallOffer,
        _server_now_ms: u64,
        _limits: &EffectiveLimits,
        _driver: &mut dyn AgentDriver,
        _store: &mut AgentStore,
    ) -> JobAck {
        JobAck::Refused { job_id: offer.job_id, reason: AckReason::Unsupported }
    }

    /// Takes or refuses a request to restart the machine, which the loop has checked (`PR-300`).
    fn on_restart_offer(
        &mut self,
        offer: RestartOffer,
        _server_now_ms: u64,
        _limits: &EffectiveLimits,
        _driver: &mut dyn AgentDriver,
        _store: &mut AgentStore,
    ) -> JobAck {
        JobAck::Refused { job_id: offer.job_id, reason: AckReason::Unsupported }
    }

    /// Says whether this agent restarts the machine by request (`PR-300`). Said once, before [`Self::on_startup`].
    fn take_restarts(&mut self, _takes: bool) {}

    /// The request to restart that runs (`PR-301`).
    fn restart_request(&self) -> Option<&RestartRequest> {
        None
    }

    /// The request that runs has come to its end (`PR-302`).
    fn on_restart_ended(&mut self, _outcome: RequestOutcome, _driver: &dyn AgentDriver, _store: &mut AgentStore) {}

    /// Whether anything runs, or may start, but the request to restart itself (`WU-79`).
    fn works_beside_restart(&self) -> bool {
        self.is_busy_for_update()
    }

    /// Says whether this agent installs updates by name (`PR-230`). Said once, before [`Self::on_startup`].
    fn take_installs(&mut self, _takes: bool) {}

    /// The request to install updates that runs (`PR-231`).
    fn install_request(&self) -> Option<&InstallRequest> {
        None
    }

    /// The request that runs has an answer for each of its names (`PR-232`).
    fn on_install_ended(&mut self, _answers: Vec<InstallAnswer>, _driver: &dyn AgentDriver, _store: &mut AgentStore) {}

    /// Called after sending `JobAck::Duplicate` for a known job (`PR-74` rule 1, `PR-89`, `PR-136`, `PR-148`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a follow-up frame fails.
    fn on_known_offer(
        &mut self,
        _job_id: &Id,
        _reminder_received: Option<u64>,
        _ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        Ok(())
    }

    /// Called immediately after `hello` is sent on a newly authenticated connection (`PR-153`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame fails.
    fn on_session_started(&mut self, _ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        Ok(())
    }

    /// Called on every tick of an authenticated session to poll child processes, expire jobs, drive
    /// start-grant requests, and stream live output.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame fails.
    fn on_session_tick(&mut self, _ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        Ok(())
    }

    /// Called when an authenticated session ends for any reason (`PR-147`, `PR-153` item 5).
    fn on_session_ended(&mut self, _driver: &mut dyn AgentDriver, _store: &mut AgentStore) {}

    /// Called while offline (`PR-108`) to finish already-running processes without starting any waiting job.
    fn on_offline_tick(&mut self, _driver: &mut dyn AgentDriver, _store: &mut AgentStore) {}

    /// Handles `job.cancel` (`PR-82`, `PR-156`) for simple test stubs.
    fn on_cancel(&mut self, _job_id: &Id) {}

    /// Handles `job.cancel` (`PR-82`, `PR-156`) with full session context.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame fails.
    fn on_job_cancel(&mut self, job_id: &Id, _ctx: &mut JobSessionCtx<'_>) -> Result<(), TransportError> {
        self.on_cancel(job_id);
        Ok(())
    }

    /// Handles `job.start_grant` (`PR-153`) for simple test stubs.
    fn on_start_grant(&mut self, _grant: StartGrant, _re: u64, _server_now_ms: u64) {}

    /// Handles `job.start_grant` (`PR-153` item 4) with full session context.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame fails.
    fn on_job_start_grant(
        &mut self,
        grant: StartGrant,
        re: Option<u64>,
        ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        let mono = ctx.driver.mono_clock().now_ms();
        if let (Some(re_seq), Some(now_ms)) = (re, ctx.server_now_ms(mono)) {
            self.on_start_grant(grant, re_seq, now_ms);
        }
        Ok(())
    }

    /// Handles `job.start_refusal` (`PR-154`) for simple test stubs.
    fn on_start_refusal(&mut self, _refusal: StartRefusal, _re: u64) {}

    /// Handles `job.start_refusal` (`PR-154`) with full session context.
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a frame fails.
    fn on_job_start_refusal(
        &mut self,
        refusal: StartRefusal,
        re: Option<u64>,
        _ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        if let Some(re_seq) = re {
            self.on_start_refusal(refusal, re_seq);
        }
        Ok(())
    }

    /// Handles `job.output_ack` for any live running job (`PR-87`, `PR-88`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending follow-up output pieces fails.
    fn on_job_output_ack(
        &mut self,
        _job_id: &Id,
        _received: u64,
        _ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        Ok(())
    }

    /// Handles `job.result_ack` to mark the durable journal entry acknowledged and clean up its directory
    /// (`PR-80`, `PR-81`, `PR-144` item 4).
    fn on_job_result_ack(
        &mut self,
        _job_id: &Id,
        _server_now_ms: Option<u64>,
        _driver: &mut dyn AgentDriver,
        _store: &mut AgentStore,
    ) {
    }

    /// Handles server `error` frames (`PR-154`: `not_allowed` matching a bound `job.start_request` ends the job).
    ///
    /// # Errors
    ///
    /// Returns [`TransportError`] if sending a follow-up `job.result` fails.
    fn on_server_error(
        &mut self,
        _code: &str,
        _re: Option<u64>,
        _ctx: &mut JobSessionCtx<'_>,
    ) -> Result<(), TransportError> {
        Ok(())
    }

    /// Called when the server revokes the device (`4403`, `PR-112`) for simple test stubs.
    fn on_revoked(&mut self) {}

    /// Called when the server revokes the device (`4403`, `PR-112`) with driver and durable store access.
    fn on_device_revoked(&mut self, _driver: &mut dyn AgentDriver, _store: &mut AgentStore, _trust: &mut TrustKeeper) {
        self.on_revoked();
    }

    /// Called when re-enrollment assigns a brand-new `device_id` (`PR-41`, `MT-6`).
    fn on_new_device_reset(&mut self) {}

    /// Earliest monotonic wake deadline (ms) needed for running timeouts, start-grant retries, or job expiry.
    fn next_wake_mono_ms(&self, _mono_now_ms: u64, _server_now_ms: Option<u64>, _store: &AgentStore) -> Option<u64> {
        None
    }

    /// Number of currently running jobs reported in `heartbeat` (`PR-60`).
    fn jobs_running(&self) -> u32 {
        0
    }

    /// Returns `true` if a running job or an active start-grant attempt blocks installing an update (`PR-130`,
    /// `PR-153` item 1).
    fn is_busy_for_update(&self) -> bool {
        self.jobs_running() > 0
    }

    /// Whether a script runs or could start soon, so that no update is installed (`WU-39`). A job that has asked for its
    /// start gives its place up once the connection has been gone for a while: without one it cannot start.
    fn holds_machine(&self) -> bool {
        self.is_busy_for_update()
    }

    /// Whether to ask for no new start for now, because an update is being installed (`WU-39`). A job that waits
    /// keeps its expiry.
    /// Requests to install updates can be held back for longer (`UP-19`).
    fn hold_starts(&mut self, _held: bool, _held_installs: bool) {}

    /// The scripts that run now under this rule's statement or an older one of the rule (`SI-86`). Those that wait are judged
    /// again before they start.
    fn running_of_rule(&self, _withdrawn: &WithdrawnRule) -> Vec<Id> {
        Vec::new()
    }

    /// Called when the agent has read what the PC trusts, and when that has changed. In signed-script mode every waiting job
    /// that came without a statement ends without a process (`SI-60`, `SI-72`). Answers how many did.
    fn on_trust_changed(
        &mut self,
        _driver: &dyn AgentDriver,
        _store: &mut AgentStore,
        _trust: &mut TrustKeeper,
    ) -> usize {
        0
    }
}

/// Hands `ask` what the PC knows about itself: its identifier, its key and its name at this moment (`SI-30`, rows 11 and 12;
/// `SI-64`).
fn with_own_identity<T, E: From<TrustRefusal>>(
    store: &AgentStore,
    driver: &dyn AgentDriver,
    ask: impl FnOnce(OwnIdentity<'_>, &dyn AgentDriver) -> Result<T, E>,
) -> Result<T, E> {
    let IdentityState::Enrolled { device_id, public_key, .. } = store.identity() else {
        return Err(TrustRefusal::Check(Refusal::WrongDevice).into());
    };
    let device_key =
        PublicKey::from_bytes(KeyFamily::Device, public_key).map_err(|_| TrustRefusal::Check(Refusal::WrongDevice))?;
    let name = driver.own_name();
    ask(OwnIdentity { device_id, device_key: &device_key, hostname: name.as_deref() }, driver)
}

const fn ring_name(ring: DeviceRing) -> &'static str {
    match ring {
        DeviceRing::Canary => "canary",
        DeviceRing::Standard => "standard",
        DeviceRing::Critical => "critical",
    }
}

/// The same answer for a server that does not know the reasons of the check (`PR-204`, item 1).
fn without_the_feature(ack: JobAck) -> JobAck {
    match ack {
        JobAck::Unauthorized { job_id, passes, .. } => {
            JobAck::Refused { job_id, reason: if passes { AckReason::Busy } else { AckReason::Unsupported } }
        }
        other => other,
    }
}

/// Safe default job handler used before `P1.5d` attaches the durable journal and start-grant engine.
///
/// Leaves valid offers queued on the server (`AckReason::Busy`) without ever launching a process without a
/// start grant (`TM-15`, `PR-147`).
#[derive(Debug, Default, Clone, Copy)]
pub struct DeferringJobHandler;

impl JobOfferHandler for DeferringJobHandler {
    fn on_valid_offer(&mut self, offer: FullOffer, _server_now_ms: u64) -> JobAck {
        JobAck::Refused { job_id: offer.job_id, reason: AckReason::Busy }
    }
}

/// Which requests a connection carries (`PR-230`, `PR-300`).
#[derive(Debug, Clone, Copy)]
struct Requests {
    installs: bool,
    restarts: bool,
}

/// A request to the agent itself.
enum Requested {
    Install(InstallOffer),
    Restart(RestartOffer),
}

/// What runs and speaks against a restart by policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Running {
    /// A script, a terminal, an operator's install, a removal or the agent's own update.
    pub(crate) is_at_work: bool,
    /// A policy cycle, which is over soon.
    pub(crate) is_briefly_at_work: bool,
    /// The agent's own update alone.
    pub(crate) is_changing: bool,
}

/// Configuration for [`AgentLoop`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentLoopConfig {
    /// Lowercase agent origin hostname (`PR-1`, `PR-31`, `PR-45`).
    pub origin_host: String,
    /// Agent semantic version (`PR-17`).
    pub agent_version: Version,
    /// Bounds for the offline unsent-result spool.
    pub spool_limits: SpoolLimits,
    /// Local policy enforcement interval in milliseconds (`D-17`, default 15 minutes).
    pub enforce_interval_ms: u64,
    /// Routine inventory change-detection interval in milliseconds (`P1.6f`, default 15 minutes).
    pub inventory_collect_interval_ms: u64,
    /// Full inventory refresh interval in milliseconds (`P1.6f`, `IN-9`, default 24 hours).
    pub inventory_full_refresh_interval_ms: u64,
    /// Lost `inventory.ack` retry timeout in milliseconds (`IN-9`, default 15 seconds).
    pub inventory_ack_timeout_ms: u64,
    /// Non-blocking `DF-49` startup grace waiting for Defender's service before the first cycle (default 5 min).
    pub policy_startup_grace_ms: u64,
    /// Timeout waiting for `policy.report_ack` before retransmitting the head report (default 30 s).
    pub policy_report_ack_timeout_ms: u64,
    /// Configured Windows Event Log watch rules (`AL-12`, `PR-178`, `Q-110`).
    pub event_log_rules: Vec<EventLogWatchSpec>,
    /// Event-log poll cadence in milliseconds (default `300_000` = 5 minutes, `AL-12`).
    pub event_log_poll_interval_ms: u64,
    /// Timeout waiting for `event_log.report_ack` before retransmitting (default `30_000` = 30 s).
    pub event_log_ack_timeout_ms: u64,
    /// Maximum Windows Event Log records scanned per rule per poll (default `1_000`, `PR-178`).
    pub event_log_scan_cap: u32,
    /// Periodic freshness cadence for `remote_access.report` in milliseconds (default `300_000` = 5 min, `PR-188`).
    pub remote_access_poll_interval_ms: u64,
    /// Local change-check cadence for `remote_access.report` in milliseconds (default `60_000` = 1 min, `PR-188`).
    pub remote_access_change_check_interval_ms: u64,
    /// Timeout waiting for `remote_access.report_ack` before retransmitting (default `30_000` = 30 s, `PR-189`).
    pub remote_access_ack_timeout_ms: u64,
    /// How often the agent scans for updates, and how it sends what it found (`WU-18`, `WU-98`).
    pub patch: PatchTiming,
    /// Maximum receive poll slice in milliseconds before checking timers and shutdown.
    pub poll_slice_ms: u64,
    /// Bounded wait for `agent.uninstall_ack` after sending `agent.uninstall_report` (`PR-185.7`, default 10 s).
    pub uninstall_receipt_timeout_ms: u64,
    /// Protocol features advertised by this agent in `hello` (`PR-122`, `PR-149`, `PR-163`, `PR-173`, `PR-178`, `PR-182`, `PR-187`).
    pub features: Vec<String>,
    /// The release keys of this build (`PR-98`). Nothing outside this crate can set them: they are compiled in.
    pub(crate) release_keys: Vec<PublicKey>,
}

impl AgentLoopConfig {
    /// Creates a configuration with protocol defaults for `origin_host` and `agent_version`.
    #[must_use]
    pub fn new(origin_host: impl Into<String>, agent_version: Version) -> Self {
        Self {
            origin_host: origin_host.into(),
            agent_version,
            spool_limits: SpoolLimits::DEFAULT,
            enforce_interval_ms: DEFAULT_ENFORCE_INTERVAL_MS,
            inventory_collect_interval_ms: DEFAULT_INVENTORY_COLLECT_INTERVAL_MS,
            inventory_full_refresh_interval_ms: DEFAULT_INVENTORY_FULL_REFRESH_INTERVAL_MS,
            inventory_ack_timeout_ms: DEFAULT_INVENTORY_ACK_TIMEOUT_MS,
            policy_startup_grace_ms: DEFAULT_STARTUP_GRACE_MS,
            policy_report_ack_timeout_ms: DEFAULT_POLICY_REPORT_ACK_TIMEOUT_MS,
            event_log_rules: default_event_log_watch_specs(),
            event_log_poll_interval_ms: DEFAULT_EVENT_LOG_POLL_INTERVAL_MS,
            event_log_ack_timeout_ms: DEFAULT_EVENT_LOG_ACK_TIMEOUT_MS,
            event_log_scan_cap: DEFAULT_EVENT_LOG_SCAN_CAP,
            remote_access_poll_interval_ms: DEFAULT_REMOTE_ACCESS_POLL_INTERVAL_MS,
            remote_access_change_check_interval_ms: DEFAULT_REMOTE_ACCESS_CHANGE_CHECK_INTERVAL_MS,
            remote_access_ack_timeout_ms: DEFAULT_REMOTE_ACCESS_ACK_TIMEOUT_MS,
            patch: PatchTiming::default(),
            poll_slice_ms: DEFAULT_POLL_SLICE_MS,
            uninstall_receipt_timeout_ms: DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
            features: vec![
                START_GRANT_FEATURE.to_owned(),
                INVENTORY_FEATURE.to_owned(),
                DAILY_SERVICES_FEATURE.to_owned(),
                POLICY_REPORT_FEATURE.to_owned(),
                EVENT_LOG_FEATURE.to_owned(),
                UNINSTALL_FEATURE.to_owned(),
                REMOTE_ACCESS_FEATURE.to_owned(),
                PATCH_FEATURE.to_owned(),
                BACKUP_FEATURE.to_owned(),
                SIGNED_MODE_FEATURE.to_owned(),
                SIGNED_JOB_FEATURE.to_owned(),
                TERMINAL_FEATURE.to_owned(),
                PROTECTION_FLOOR_FEATURE.to_owned(),
            ],
            release_keys: trusted_release_keys(),
        }
        .with_installs(cfg!(feature = "windows-updates"))
    }

    /// Adds or removes the features by which updates are installed by name and restarts are requested
    /// (`PR-230`, `WU-147`, `WU-179`).
    #[must_use]
    pub fn with_installs(mut self, can: bool) -> Self {
        self.features.retain(|feature| feature != INSTALL_FEATURE && feature != RESTART_FEATURE);
        if can {
            self.features.push(INSTALL_FEATURE.to_owned());
            self.features.push(RESTART_FEATURE.to_owned());
        }
        self
    }
}

/// Outcome of one iteration of [`AgentLoop::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopStep {
    /// Clean shutdown was requested by the driver.
    Shutdown,
    /// Confirmed remote `agent.uninstall` (`PR-185`) completed, channel closed `1000`, and detached OS removal
    /// was initiated; the service must exit without reconnecting.
    Uninstalled {
        /// Server remote uninstall request identifier.
        request_id: Id,
        /// Confirmed report identifier.
        report_id: Id,
    },
    /// Waiting for an enrollment token to be supplied.
    WaitingForToken,
    /// Enrollment completed and `device_id` was stored atomically (`PR-40`, `PR-133`).
    Enrolled(Id),
    /// Enrollment was permanently refused (`403 enrollment_refused`, `PR-40`); token erased.
    EnrollmentRefused,
    /// Enrollment failed transiently and backed off (`PR-40`).
    EnrollmentRetryWait {
        /// Backoff wait applied in milliseconds.
        wait_ms: u64,
    },
    /// Channel connection attempt or authenticated session ended and backed off (`PR-104` to `PR-107`).
    SessionEnded {
        /// How the attempt or session ended.
        ending: ConnectionEnding,
        /// Backoff wait applied in milliseconds.
        wait_ms: u64,
    },
}

#[derive(Debug)]
enum SessionOutcome {
    Ended(ConnectionEnding),
    RemoteUninstalled { request_id: Id, report_id: Id },
}

/// The core OwnRMM agent state machine and loop.
#[derive(Debug)]
pub struct AgentLoop<H = JobEngine> {
    config: AgentLoopConfig,
    store: AgentStore,
    time_estimator: ServerTimeEstimator,
    backoff: ReconnectBackoff,
    job_handler: H,
    inventory_engine: InventoryDeliveryEngine,
    policy_engine: PolicyEnforcementEngine,
    event_log_engine: EventLogEngine,
    terminals: TerminalEngine,
    remote_access_engine: RemoteAccessEngine,
    backup_engine: BackupEngine,
    patch_engine: PatchEngine,
    restart: RestartEngine,
    pending_remote_uninstall: Option<PendingRemoteUninstall>,
    /// Set at startup when `trust.cache` holds `removal_in_progress` so the removal resumes immediately (`PF-23.2`).
    removal_resume_pending: Option<Id>,
    /// Set when startup (or runtime) observed a held policy or corrupt `policy.cache` before a protection floor
    /// could be durably engaged (for example during probation on a format 1/2 record or while `trust.cache` was
    /// transiently unreadable), so engagement completes as soon as probation ends or `trust.cache` recovers
    /// (`PF-3`, `PF-9`, `DF-55`, `SI-57` item 4).
    pending_floor_engagement: bool,
    trust: TrustKeeper,
    updates: UpdateEngine,
    held: HeldFrames,
    /// Orphan job IDs whose `params.bin` was transiently unreadable after journal loss (`F012`), retried
    /// until readable/withdrawn or permanently gone.
    pending_orphan_withdrawals: BTreeSet<Id>,
    next_orphan_withdrawal_mono_ms: u64,
    next_connection_id: u64,
}

/// Sustained server-to-agent frame rate (`docs/spec/protocol.md §16`, `TM-10`).
const SERVER_TO_AGENT_FRAMES_PER_SECOND: u64 = 50;

/// Burst server-to-agent frames allowed before closing `4429` (`docs/spec/protocol.md §16`, `TM-10`).
const SERVER_TO_AGENT_FRAMES_BURST: u64 = 128;

/// Deterministic monotonic token bucket enforcing `protocol.md §16` server-to-agent frame limits (`TM-10`).
#[derive(Debug)]
struct InboundFrameRateLimiter {
    tokens_milli: u64,
    capacity_milli: u64,
    rate_per_sec: u64,
    last_mono_ms: u64,
}

impl InboundFrameRateLimiter {
    const fn new(rate_per_sec: u64, burst: u64, now_mono_ms: u64) -> Self {
        let capacity_milli = burst.saturating_mul(1_000);
        Self { tokens_milli: capacity_milli, capacity_milli, rate_per_sec, last_mono_ms: now_mono_ms }
    }

    fn admit(&mut self, now_mono_ms: u64) -> bool {
        let elapsed_ms = now_mono_ms.saturating_sub(self.last_mono_ms);
        if elapsed_ms > 0 {
            self.last_mono_ms = now_mono_ms;
            let refill = elapsed_ms.saturating_mul(self.rate_per_sec);
            self.tokens_milli = self.tokens_milli.saturating_add(refill).min(self.capacity_milli);
        }
        if self.tokens_milli >= 1_000 {
            self.tokens_milli -= 1_000;
            true
        } else {
            false
        }
    }
}

/// What the server sent to be stored while an update may still go back: of each the newest, unanswered (`UP-19`). The server
/// sends all of it again on the next connection, because nothing was acknowledged.
#[derive(Debug, Default)]
struct HeldFrames {
    policy: Option<Framed<ServerFrame>>,
    keys: Option<Framed<ServerFrame>>,
    change: Option<Framed<ServerFrame>>,
}

impl HeldFrames {
    /// Keeps a frame if it is one that waits now, or gives it back.
    fn hold(&mut self, framed: Framed<ServerFrame>, updates: &UpdateEngine) -> Option<Framed<ServerFrame>> {
        let place = match &framed.frame {
            ServerFrame::PolicySet(_) if updates.holds_policy() => &mut self.policy,
            ServerFrame::TrustKeys(_) if updates.phase().holds_work() => &mut self.keys,
            ServerFrame::TrustChange(_) if updates.phase().holds_work() => &mut self.change,
            _ => return Some(framed),
        };
        *place = Some(framed);
        None
    }

    /// The next one that waits no longer, in the order in which they are taken: a trust change may drop the list.
    fn next(&mut self, updates: &UpdateEngine) -> Option<Framed<ServerFrame>> {
        let trust = !updates.phase().holds_work();
        let keys = self.keys.take_if(|_| trust);
        let change = || self.change.take_if(|_| trust);
        keys.or_else(change).or_else(|| self.policy.take_if(|_| !updates.holds_policy()))
    }
}

impl AgentLoop<JobEngine> {
    /// Initializes an [`AgentLoop`] with the durable [`JobEngine`], opening the durable store and running
    /// startup journal recovery (`PR-78`, `PR-137`, `PR-144`).
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if generating a fresh `journal_id` fails.
    pub fn open(config: AgentLoopConfig, driver: &dyn AgentDriver) -> Result<Self, StoreError> {
        Self::open_with_handler(config, driver, JobEngine::new())
    }
}

impl<H: JobOfferHandler> AgentLoop<H> {
    /// Initializes an [`AgentLoop`] with a custom [`JobOfferHandler`], opening the durable store from
    /// `driver.storage()`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if generating a fresh `journal_id` fails.
    pub fn open_with_handler(
        mut config: AgentLoopConfig,
        driver: &dyn AgentDriver,
        mut job_handler: H,
    ) -> Result<Self, StoreError> {
        let schemas = driver.policy_schemas();
        let (mut store, report) = if let Some(policy_cache) = driver.policy_cache() {
            AgentStore::open_with_policy_cache(
                driver.storage(),
                policy_cache,
                &schemas,
                config.spool_limits,
                driver.rng(),
            )?
        } else {
            AgentStore::open(driver.storage(), &schemas, config.spool_limits, driver.rng())?
        };
        driver.log().record(LogEvent::StoreLoaded {
            has_policy: store.policy().is_some(),
            spooled_results: store.spool_len(),
            journal_entries: store.journal().len(),
            stale_temps_removed: report.stale_temps_removed,
            policy_corrupt: report.policy_corrupt,
            spool_corrupt: report.spool_corrupt,
            journal_corrupt: report.journal_corrupt,
            inventory_corrupt: report.inventory_corrupt,
        });
        if report.policy_corrupt {
            driver.log().record(LogEvent::PolicyCacheCorrupt);
        }
        // `PR-209`: only an agent that can replace itself, and that trusts a key to say with what.
        let announces = !config.release_keys.is_empty() && driver.can_update();
        if !config.features.iter().any(|f| f == INVENTORY_FEATURE) {
            config.features.retain(|f| f != DAILY_SERVICES_FEATURE);
        }
        config.features.retain(|feature| feature != UPDATE_FEATURE);
        if announces {
            config.features.push(UPDATE_FEATURE.to_owned());
        }
        // `WU-147`, `WU-179`: a build without `windows-updates` never announces them, whatever its configuration says.
        config.features.retain(|feature| WINDOWS_UPDATES || (feature != INSTALL_FEATURE && feature != RESTART_FEATURE));
        job_handler.take_restarts(config.features.iter().any(|feature| feature == RESTART_FEATURE));
        job_handler.take_installs(config.features.iter().any(|feature| feature == INSTALL_FEATURE));
        let updates = UpdateEngine::open(driver);
        let mut trust = TrustKeeper::open(driver, updates.phase());
        // `PF-9`, `PF-20`: upgrade an existing format 1/2 record to format 3 once not on probation.
        let _ = trust.ensure_floor(driver, store.policy().map(|p| &p.compiled));
        // `PF-3`, `DF-55`: a PC that holds a verified policy or detected a corrupt `policy.cache` on startup
        // durably engages its protection floor so subsequent restarts/erasure still hold Defender to the floor.
        let mut pending_floor_engagement = store.policy().is_some() || report.policy_corrupt;
        if pending_floor_engagement && trust.floor().is_some() {
            trust.engage_floor(driver);
            if !updates.phase().on_probation() && trust.is_floor_engaged() {
                pending_floor_engagement = false;
            }
        } else if trust.allows_unsigned() {
            pending_floor_engagement = false;
        }
        let removal_resume_pending = trust.resume_removal_in_progress();
        let mut pending_orphan_withdrawals = BTreeSet::new();
        if report.journal_id_regenerated {
            // The server hears that these are lost. What they kept is about to be deleted, so it is used now (`SI-71`).
            let orphaned = orphaned_statements(driver.storage(), store.journal());
            for withdrawn in orphaned.statements {
                let _ = trust.over(&withdrawn, driver);
            }
            if !orphaned.unreadable_jobs.is_empty() {
                job_handler.preserve_orphan_params(&orphaned.unreadable_jobs);
                pending_orphan_withdrawals = orphaned.unreadable_jobs;
            }
        }
        job_handler.on_startup(driver, &mut store);
        if job_handler.on_trust_changed(driver, &mut store, &mut trust) > 0 {
            driver.log().record(LogEvent::UnsignedRefused { what: "waiting_scripts" });
        }
        let mono_now = driver.mono_clock().now_ms();
        let inventory_engine = InventoryDeliveryEngine::new(
            mono_now,
            config.inventory_collect_interval_ms,
            config.inventory_full_refresh_interval_ms,
        );
        let mut policy_engine = PolicyEnforcementEngine::new(
            mono_now,
            config.policy_startup_grace_ms,
            config.enforce_interval_ms,
            report.policy_corrupt,
        );
        policy_engine.set_floor_active(trust.is_floor_engaged());
        let patch_engine = PatchEngine::open(driver);
        let restart = RestartEngine::open(patch_engine.restart_notes(), driver.mono_clock().now_ms());
        // `WU-31`: an install of an earlier process may still run, and no script starts beside it.
        let held = patch_engine.holds_machine() || updates.holds_work();
        job_handler.hold_starts(held, held || updates.phase().on_probation());
        let mut backoff = ReconnectBackoff::new();
        backoff.set_on_probation(updates.phase().on_probation());
        Ok(Self {
            config,
            store,
            time_estimator: ServerTimeEstimator::new(),
            backoff,
            job_handler,
            inventory_engine,
            policy_engine,
            event_log_engine: EventLogEngine::new(),
            terminals: TerminalEngine::new(),
            remote_access_engine: RemoteAccessEngine::new(),
            backup_engine: BackupEngine::new(),
            patch_engine,
            restart,
            pending_remote_uninstall: None,
            removal_resume_pending,
            pending_floor_engagement,
            trust,
            updates,
            held: HeldFrames::default(),
            pending_orphan_withdrawals,
            next_orphan_withdrawal_mono_ms: 0,
            next_connection_id: 1,
        })
    }

    /// Borrow the durable offline store.
    #[must_use]
    pub const fn store(&self) -> &AgentStore {
        &self.store
    }

    /// Mutably borrow the durable offline store (for tests or `P1.5d` spooling).
    pub fn store_mut(&mut self) -> &mut AgentStore {
        &mut self.store
    }

    /// Borrow the server-time estimator (`PR-53`, `PR-146`).
    #[must_use]
    pub const fn time_estimator(&self) -> &ServerTimeEstimator {
        &self.time_estimator
    }

    /// Borrow the reconnect backoff scheduler (`PR-104` to `PR-107`).
    #[must_use]
    pub const fn backoff(&self) -> &ReconnectBackoff {
        &self.backoff
    }

    /// Borrow the job offer handler.
    #[must_use]
    pub const fn job_handler(&self) -> &H {
        &self.job_handler
    }

    /// Total number of local policy enforcement passes executed so far.
    #[must_use]
    pub const fn enforced_count(&self) -> u64 {
        self.policy_engine.enforced_count()
    }

    /// Borrow the offline/online policy enforcement engine (`P2.4b`).
    #[must_use]
    pub const fn policy_engine(&self) -> &PolicyEnforcementEngine {
        &self.policy_engine
    }

    /// Mutably borrow the offline/online policy enforcement engine (`P2.4b`).
    pub const fn policy_engine_mut(&mut self) -> &mut PolicyEnforcementEngine {
        &mut self.policy_engine
    }

    /// Borrow the event-log checkpoint engine (`PR-178`, `AL-12`).
    #[must_use]
    pub const fn event_log_engine(&self) -> &EventLogEngine {
        &self.event_log_engine
    }

    /// Mutably borrow the event-log checkpoint engine (for deterministic tests).
    pub const fn event_log_engine_mut(&mut self) -> &mut EventLogEngine {
        &mut self.event_log_engine
    }

    /// Borrow the remote-access observation engine (`PR-187` to `PR-190`).
    #[must_use]
    pub const fn remote_access_engine(&self) -> &RemoteAccessEngine {
        &self.remote_access_engine
    }

    /// What the agent knows of backup results (`BK-16`).
    #[must_use]
    pub const fn backup_engine(&self) -> &BackupEngine {
        &self.backup_engine
    }

    /// Mutably borrow the remote-access observation engine (for deterministic tests).
    pub const fn remote_access_engine_mut(&mut self) -> &mut RemoteAccessEngine {
        &mut self.remote_access_engine
    }

    /// Borrow the engine that scans for updates (`WU-18` to `WU-29`).
    #[must_use]
    pub const fn patch_engine(&self) -> &PatchEngine {
        &self.patch_engine
    }

    /// What this PC trusts (`SI-9`).
    #[must_use]
    pub const fn trust(&self) -> &TrustKeeper {
        &self.trust
    }

    /// What the agent's own update is doing (`UP-6` to `UP-13`).
    #[must_use]
    pub const fn updates(&self) -> &UpdateEngine {
        &self.updates
    }

    /// Tells the jobs what may begin now. A request to install updates waits longer than a script (`WU-144`).
    fn hold_starts(&mut self) {
        let held = self.machine_is_held();
        self.job_handler.hold_starts(held, held || self.updates.phase().on_probation());
    }

    /// The restart by policy.
    #[cfg(test)]
    pub(crate) const fn restart(&self) -> &RestartEngine {
        &self.restart
    }

    /// The terminals of the connection.
    #[cfg(test)]
    pub(crate) const fn terminals_mut(&mut self) -> &mut TerminalEngine {
        &mut self.terminals
    }

    /// Whether nothing may begin that changes the machine: Windows updates are being installed (`WU-39`), or the agent is
    /// about to be replaced or was just now (`UP-12`, `UP-19`).
    const fn machine_is_held(&self) -> bool {
        self.patch_engine.holds_machine() || self.updates.holds_work() || self.restart.holds_machine()
    }

    /// Whether a remote uninstall waits: for the machine (`WU-39`), for an update on probation/checking (`UP-19`,
    /// `SI-56` item 2), or for a policy cycle, which writes no more from now on (`RT-51`).
    fn uninstall_has_to_wait(&self) -> bool {
        if self.machine_is_held() || self.updates.holds_trust() {
            return true;
        }
        self.policy_engine.stand_down();
        // An open terminal was told to end when the uninstall came, and has a few seconds for it (`RT-38`).
        self.policy_engine.is_asking() || self.terminals.is_open()
    }

    /// Whether something runs that the agent's own update waits for (`UP-13`).
    pub(crate) fn is_at_work(&self, driver: &mut dyn AgentDriver) -> bool {
        self.works_for_somebody()
            || self.patch_engine.holds_machine()
            || self.restart.holds_machine()
            || NoticeEngine::is_open(driver)
            || self.policy_engine.is_asking()
    }

    /// What runs beside a restart by policy (`WU-79`, `WU-154`).
    pub(crate) fn what_runs(&self) -> Running {
        // `WU-134`: a notice runs the program that an update is about to exchange.
        let is_changing = self.updates.holds_work() || self.updates.phase().on_probation();
        // One that hangs gives the machine up (`WU-39`), and an operator may restart then (`WU-29`). The policy may not, and
        // asks for itself.
        let runs_for_somebody =
            !self.patch_engine.is_stuck() && self.patch_engine.runs().is_some_and(|(_, by_request)| by_request);
        Running {
            is_at_work: self.job_handler.works_beside_restart()
                || self.pending_remote_uninstall.is_some()
                || self.terminals.is_open()
                || runs_for_somebody
                || is_changing,
            is_briefly_at_work: self.policy_engine.is_asking(),
            is_changing,
        }
    }

    /// Whether a script, a terminal or a removal runs, which neither the agent's own update nor a restart cuts off (`UP-13`,
    /// `WU-79`).
    fn works_for_somebody(&self) -> bool {
        self.job_handler.is_busy_for_update() || self.pending_remote_uninstall.is_some() || self.terminals.is_open()
    }

    /// Lets the agent's own update go on. `acknowledged_ms` is when the server last acknowledged a heartbeat of this
    /// connection, and `transport` is there only while there is one.
    fn tick_update(
        &mut self,
        driver: &mut dyn AgentDriver,
        transport: Option<&mut dyn ChannelTransport>,
        acknowledged_ms: Option<u64>,
    ) {
        if let Some(request) = driver.take_new_record_request() {
            let outcome = self.updates.new_record(driver, &request.retired_keys, self.config.agent_version);
            driver.answer_new_record_request(&request.request_id, outcome);
        }
        let now = driver.mono_clock().now_ms();
        let at_work = self.is_at_work(driver);
        let moment = Moment {
            at_work,
            connected: transport.is_some(),
            acknowledged_ago_ms: acknowledged_ms.map(|acknowledged| now.saturating_sub(acknowledged)),
        };
        let own = Own { version: self.config.agent_version, trusted: &self.config.release_keys };
        let changed = match transport {
            Some(transport) => {
                self.updates.tick(driver, own, moment, Some(&mut |order| transport.fetch_release(order)))
            }
            None => self.updates.tick(driver, own, moment, None),
        };
        if changed {
            let phase = self.updates.phase();
            self.trust.set_phase(phase);
            self.reconcile_floor_engagement(driver);
            self.backoff.set_on_probation(phase.on_probation());
        }
        self.hold_starts();
    }

    /// Sends what there is to say about the agent's own update (`PR-102`, `UP-30`).
    fn flush_update_reports(
        &mut self,
        driver: &dyn AgentDriver,
        session: &mut dyn ChannelSession,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
    ) -> Result<(), TransportError> {
        while let Some(status) = self.updates.next_report() {
            send_agent_frame(session, limits, send_seq, None, AgentFrame::UpdateStatus(status), driver.rng())?;
        }
        Ok(())
    }

    /// Does what an administrator has asked for on this PC, if they have (`SI-57`), and saves the signed floor when that
    /// is due (`SI-24`).
    fn tick_trust(&mut self, driver: &mut dyn AgentDriver) {
        if let Some(request) = driver.take_local_trust_request() {
            let held_policy = self.store.policy().map(|p| &p.compiled);
            let outcome = self.trust.local_with_policy(
                &request,
                self.updates.holds_trust(),
                driver,
                &self.time_estimator,
                held_policy,
            );
            // The scripts first: whoever asked may be told only what is already so.
            self.follow_trust(driver);
            let weaker = if outcome == crate::trust::LocalTrustOutcome::Done
                && matches!(
                    request.action,
                    crate::trust::LocalTrustAction::Join(_) | crate::trust::LocalTrustAction::NewRecord(_)
                ) {
                ownrmm_policy::format_setting_names(self.trust.weaker_than_start()).0
            } else {
                Vec::new()
            };
            driver.answer_local_trust_request_with_weaker(&request.request_id, outcome, &weaker);
        }
        let changes = self.trust.changes();
        self.trust.tick(driver);
        if self.trust.changes() != changes {
            self.follow_trust(driver);
        } else if self.pending_floor_engagement
            || (!self.updates.phase().on_probation() && !self.trust.allows_unsigned() && self.trust.floor().is_none())
        {
            self.reconcile_floor_engagement(driver);
        }
    }

    /// Reconciles deferred format 1/2 -> 3 floor initialization and durable `floor_engaged` persistence across
    /// probation exit, transient `trust.cache` unreadability (`SI-57` item 4), and transient storage failures.
    fn reconcile_floor_engagement(&mut self, driver: &mut dyn AgentDriver) {
        if !self.updates.phase().on_probation() && self.trust.floor().is_none() {
            let _ = self.trust.ensure_floor(driver, self.store.policy().map(|p| &p.compiled));
        }
        if self.store.policy().is_some() || self.policy_engine.is_corrupt_cache_report_pending() {
            self.pending_floor_engagement = true;
        }
        if self.trust.allows_unsigned() {
            // Leaving signed-script mode clears any deferred engagement from before leaving (`§4` row 9).
            self.pending_floor_engagement = false;
        } else if self.pending_floor_engagement && self.trust.floor().is_some() {
            self.trust.engage_floor(driver);
            if !self.updates.phase().on_probation() && self.trust.is_floor_engaged() {
                self.pending_floor_engagement = false;
            }
        } else if self.trust.is_floor_engaged() && !self.updates.phase().on_probation() {
            self.trust.engage_floor(driver);
        }
        self.policy_engine.set_floor_active(self.trust.is_floor_engaged());
    }

    /// Retries withdrawing any orphan `params.bin` files that were transiently unreadable when the
    /// journal was lost (`F012`, `SI-71` item 3).
    fn retry_orphan_withdrawals(&mut self, driver: &dyn AgentDriver, mono_now: u64, force: bool) {
        if self.pending_orphan_withdrawals.is_empty() || (!force && mono_now < self.next_orphan_withdrawal_mono_ms) {
            return;
        }
        let storage = driver.storage();
        let mut still_unreadable = BTreeSet::new();
        let pending = std::mem::take(&mut self.pending_orphan_withdrawals);
        for job_id in pending {
            if self.store.journal().get(&job_id).is_some() {
                continue;
            }
            match read_takes_back_result(storage, &job_id) {
                Ok(Some(over)) => {
                    // Per `SI-71` item 3, attempt to record the withdrawal before deleting `params.bin`;
                    // ledger-write failure still cleans up the orphan file.
                    let _ = self.trust.over(&over, driver);
                    delete_params_file(storage, &job_id);
                    if self.store.spooled_result(&job_id).is_none() {
                        let _ = storage.remove_dir(&job_dir_path(&job_id));
                    }
                }
                Ok(None) => {
                    delete_params_file(storage, &job_id);
                    if self.store.spooled_result(&job_id).is_none() {
                        let _ = storage.remove_dir(&job_dir_path(&job_id));
                    }
                }
                Err(err) if err.is_permanent_output_read_error() => {
                    delete_params_file(storage, &job_id);
                    if self.store.spooled_result(&job_id).is_none() {
                        let _ = storage.remove_dir(&job_dir_path(&job_id));
                    }
                }
                Err(StoreError::Storage(se)) => {
                    driver.log().record(LogEvent::StoreFailure { area: "journal", error: se });
                    still_unreadable.insert(job_id);
                }
                Err(_) => {
                    still_unreadable.insert(job_id);
                }
            }
        }
        self.pending_orphan_withdrawals = still_unreadable;
        if !self.pending_orphan_withdrawals.is_empty() {
            self.next_orphan_withdrawal_mono_ms = mono_now.saturating_add(ORPHAN_WITHDRAWAL_RETRY_MS);
        }
    }

    /// Lets the rest of the agent go by what the PC trusts now (`SI-60`, `SI-62`, `SI-117`, `PF-3`).
    fn follow_trust(&mut self, driver: &mut dyn AgentDriver) {
        self.reconcile_floor_engagement(driver);
        if !self.pending_orphan_withdrawals.is_empty() {
            self.next_orphan_withdrawal_mono_ms = 0;
        }
        let allowed = self.trust.allows_unsigned();
        if !allowed {
            // `SI-117`, `RT-4`, `PR-152`: immediately mark every open terminal shut and end it without
            // waiting for the next session tick, closing pipelined `TrustChange(join)` + `TerminalInput`.
            self.terminals.shut_all(driver, TerminalEnd::Closed);
        }
        if self.job_handler.on_trust_changed(driver, &mut self.store, &mut self.trust) > 0 {
            driver.log().record(LogEvent::UnsignedRefused { what: "waiting_scripts" });
        }
        if !allowed
            && self
                .pending_remote_uninstall
                .take_if(|pending| {
                    !pending.report_sent
                        && self.trust.resume_removal_in_progress().as_ref() != Some(&pending.request_id)
                })
                .is_some()
        {
            driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
        }
    }

    /// Judges one of the trust frames of `PR-201` / `PR-271`.
    /// Gives the answer, and the jobs that a withdrawal ends (`SI-63`, `SI-86`).
    fn take_trust_frame(&mut self, driver: &mut dyn AgentDriver, frame: ServerFrame) -> (TrustAck, Vec<Id>) {
        let (time, trust) = (&self.time_estimator, &mut self.trust);
        let held_policy = self.store.policy().map(|p| &p.compiled);
        let mut accepted_exceptions = false;
        let (what, outcome) = match frame {
            ServerFrame::TrustKeys(keys) => ("trust.keys", trust.take_keys(keys.key_list, driver, time).map(|()| None)),
            ServerFrame::TrustChange(change) => (
                "trust.change",
                with_own_identity(&self.store, driver, |own, driver| {
                    trust.take_change(&change.change, own, driver, time)
                })
                .map(|()| None),
            ),
            ServerFrame::TrustWithdraw(withdraw) => (
                "trust.withdraw",
                with_own_identity(&self.store, driver, |own, driver| {
                    trust.take_withdrawal(&withdraw.withdrawal, own, driver, time)
                })
                .map(|withdrawal| Some(withdrawal.withdrawn)),
            ),
            ServerFrame::TrustExceptions(exceptions) => {
                let res = with_own_identity(&self.store, driver, |own, driver| {
                    trust.receive_exceptions(exceptions.exceptions_list, own, driver, time, held_policy)
                });
                accepted_exceptions = res.is_ok();
                ("trust.exceptions", res.map(|()| None))
            }
            _ => return (TrustAck::of(Ok(())), Vec::new()),
        };
        if accepted_exceptions
            && let Some(held_doc) = held_policy
            && let Ok(Some(accepted)) = with_own_identity(&self.store, driver, |own, driver| {
                self.trust.judge_and_commit_policy(held_doc, None, own, driver, &self.time_estimator)
            })
            && !accepted.raised.is_empty()
        {
            // `PF-26`: held policy re-judged with `statement = None`; trigger enforcement if anything raised.
            self.policy_engine.on_immediate_event(driver.mono_clock().now_ms());
        }
        self.follow_trust(driver);
        if let Err(refusal) = &outcome {
            driver.log().record(LogEvent::TrustRefused { what, reason: refusal.reason() });
        }
        let ack = TrustAck::of(outcome.as_ref().map(|_| ()).map_err(|refusal| *refusal));
        let ended = match outcome.ok().flatten() {
            Some(TakenBack::Once(withdrawn)) => vec![withdrawn.statement_id],
            Some(TakenBack::Rule(withdrawn)) => self.job_handler.running_of_rule(&withdrawn),
            None => Vec::new(),
        };
        (ack, ended)
    }

    /// Lets the update scanner work, if this agent is enrolled (`WU-26`). Never waits.
    pub(crate) fn tick_patch(&mut self, driver: &mut dyn AgentDriver) {
        if matches!(self.store.identity(), IdentityState::Enrolled { revoked: false, .. }) {
            let now = driver.mono_clock().now_ms();
            // `WU-4`: a build that ships acts on no policy yet, so there this is always `None`.
            let mut timing = self.config.patch;
            let policy = self.store.policy();
            let local = driver.local_clock();
            let floor_ctx = self.trust.floor_and_clocks(driver, &self.time_estimator);
            let raised_wu = match (policy.and_then(|p| Some((p.sha256, p.windows_update()?))), &floor_ctx) {
                (Some((sha256, wu)), Some((floor, clocks))) => {
                    let ring = wu.ring.as_known().map_or("", |r| ring_name(*r));
                    let (enforced, raised) = floor.apply_to_windows_update(wu, ring, clocks);
                    let (raised_wire, _) = format_setting_names(&raised);
                    Some((sha256, Some(enforced), raised_wire))
                }
                (Some((sha256, _)), None) => Some((sha256, None, Vec::new())),
                (None, _) => None,
            };
            let family = match &raised_wu {
                Some((sha256, Some(enforced), _)) => Some((*sha256, enforced)),
                Some((sha256, None, _)) => policy.and_then(VerifiedPolicy::windows_update).map(|wu| (*sha256, wu)),
                None => None,
            };
            let raised_settings = raised_wu.as_ref().map(|(_, _, names)| names.clone()).unwrap_or_default();
            let input = PolicyInput {
                family,
                // `PF-4`: in signed-script mode a family that is missing is a doubt.
                is_absent: self.trust.allows_unsigned()
                    && policy.is_some_and(|policy| policy.windows_update().is_none()),
                is_candidate: self.updates.phase().on_probation(),
                has_policy: policy.is_some_and(|policy| policy.compiled.has_policy_for(WINDOWS_UPDATE_FAMILY)),
                local: local.as_ref(),
                // `PF-27`: whoever has the server also has the time that it says.
                wall_ms: (!self.trust.allows_unsigned()).then(|| driver.wall_clock().unix_ms()),
                raised_settings,
            };
            let permission = self.patch_engine.meet_policy(driver, &self.time_estimator, &mut timing, &input, now);
            // A remote uninstall that waits goes before the next install, as a script does (`WU-39`).
            // So does all that belongs to the agent's own update: a policy that comes before it is over is not in force yet
            // (`UP-19`).
            let machine_in_use = self.job_handler.holds_machine()
                || self.pending_remote_uninstall.is_some()
                || self.updates.holds_work()
                || self.updates.phase().on_probation()
                || self.terminals.is_open()
                || self.restart.holds_machine();
            // `UP-19`: a candidate installs nothing until the update is over.
            let permission = permission.filter(|_| !self.updates.phase().on_probation());
            // `WU-140`: a request is judged by the policy that is in force now. Nothing is read of it while none runs.
            let request = self.job_handler.install_request().cloned();
            let policy = self.store.policy().filter(|_| request.is_some());
            let effective_wu = match (&raised_wu, policy.and_then(VerifiedPolicy::windows_update)) {
                (Some((_, Some(enforced), _)), _) => Some(enforced),
                (_, raw) => raw,
            };
            let settings = request.is_some().then(|| UpdateSettings::of(effective_wu));
            let policy_sha256 = policy.map(|policy| policy.sha256);
            let asked = request.as_ref().zip(settings.as_ref());
            let request_input = asked.map(|(request, settings)| RequestInput { request, policy_sha256, settings });
            let inputs = PatchInputs { permission: permission.as_ref(), request: request_input, machine_in_use };
            self.patch_engine.tick(driver, &self.time_estimator, &timing, inputs, now);
            if let Some(answers) = request.and_then(|request| self.patch_engine.request_answers(&request)) {
                self.job_handler.on_install_ended(answers, driver, &mut self.store);
            }
            // `WU-39`: one operation that changes the machine at a time.
            self.hold_starts();
        } else {
            let now = driver.mono_clock().now_ms();
            self.patch_engine.let_go(driver, &self.time_estimator, &self.config.patch, now);
        }
    }

    /// Goes on with a restart by policy (`WU-72` to `WU-83`, `WU-152` to `WU-160`). Never waits. Everything that the last
    /// checks need is read here, in the turn in which they are made.
    pub(crate) fn tick_restart(&mut self, driver: &mut dyn AgentDriver, is_connected: bool) {
        if !matches!(self.store.identity(), IdentityState::Enrolled { revoked: false, .. }) {
            self.restart.pause(driver, &mut self.patch_engine);
            return;
        }
        let rules = self.patch_engine.restart_rules().cloned();
        let request = self.job_handler.restart_request().cloned();
        let Running { is_at_work, is_briefly_at_work, is_changing } = self.what_runs();
        let moment = RestartMoment {
            rules: rules.as_ref(),
            window: self.patch_engine.open_window(),
            need: self.patch_engine.restart_need(),
            is_at_work,
            is_briefly_at_work,
            is_changing,
            on_battery: driver.is_on_battery(),
            is_connected,
            request: request.as_ref(),
            takes_requests: self.config.features.iter().any(|feature| feature == RESTART_FEATURE),
        };
        self.restart.tick(driver, &self.time_estimator, &mut self.patch_engine, &moment);
        if let Some(outcome) = request.as_ref().and_then(|request| self.restart.take_outcome(&request.job_id)) {
            self.job_handler.on_restart_ended(outcome, driver, &mut self.store);
        }
        // Only once its end is on the disk, or an agent that starts meanwhile would not know what the boot was for (`WU-177`).
        let noted = self.patch_engine.restart_notes().request.as_ref().map(|(job, _)| job);
        let is_over = |job| self.store.journal().get(job).is_none_or(|entry| entry.state.is_final());
        if noted.is_some_and(is_over) {
            self.patch_engine.forget_request(driver);
        }
        self.hold_starts();
    }

    /// Executes one local policy enforcement tick (offline) without opening a network channel (`P2.4b`).
    pub fn tick_policy_offline(&mut self, driver: &mut dyn AgentDriver) {
        let floor_ctx = self.trust.floor_and_clocks(driver, &self.time_estimator);
        let floor_engaged = self.trust.is_floor_engaged();
        self.policy_engine.tick_local(driver, &mut self.store, &self.time_estimator, false, floor_ctx, floor_engaged);
    }

    #[cfg(test)]
    pub(crate) fn policy_session_started_for_test(&mut self, session_id: u64, has_policy_report: bool, mono_now: u64) {
        self.policy_engine.on_session_started(session_id, has_policy_report, &self.store, mono_now);
    }

    #[cfg(test)]
    pub(crate) fn tick_policy_online_for_test(&mut self, driver: &mut dyn AgentDriver) {
        let floor_ctx = self.trust.floor_and_clocks(driver, &self.time_estimator);
        let floor_engaged = self.trust.is_floor_engaged();
        self.policy_engine.tick_local(driver, &mut self.store, &self.time_estimator, true, floor_ctx, floor_engaged);
    }

    /// Triggers an immediate inventory collection pass across all seven sections, updating `inventory.cache`
    /// and coalescing any changed snapshots on disk (`P1.6f`, `IN-9`).
    ///
    /// Returns `true` if collection started (and completed synchronously for simulated drivers), or `false`
    /// if a background collection is already running.
    pub fn collect_inventory_now(&mut self, driver: &mut dyn AgentDriver, full_refresh: bool) -> bool {
        let mono_now = driver.mono_clock().now_ms();
        self.inventory_engine.collect_now(
            driver,
            &mut self.store,
            &self.time_estimator,
            full_refresh,
            mono_now,
            self.config.inventory_collect_interval_ms,
        )
    }

    /// Polls any in-flight non-blocking OS inventory collection pass and persists its completed sections
    /// without starting a new collection (`P1.6f`). Returns `true` if collection is still running.
    pub fn poll_inventory_now(&mut self, driver: &mut dyn AgentDriver) -> bool {
        let mono_now = driver.mono_clock().now_ms();
        self.inventory_engine.poll_now(driver, &mut self.store, mono_now)
    }

    /// Returns `true` if a non-blocking OS inventory collection pass is currently in flight.
    #[must_use]
    pub const fn is_inventory_collecting(&self) -> bool {
        self.inventory_engine.is_collecting()
    }

    /// Deliberate local administrator reset (`Q-55`, `PR-133`): terminates any running child process trees,
    /// erases active and pending device keys, resets `identity.cache` to `Unenrolled`, clears prior-device
    /// policy, spool, inventory, and job journal state, and resets backoff and server-time estimation so the
    /// agent can enroll fresh with a new token and new Ed25519 key pair.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if persisting the unenrolled state or erasing stored keys fails.
    pub fn local_reset_identity(&mut self, driver: &mut dyn AgentDriver) -> Result<(), StoreError> {
        driver.processes().kill_all();
        // What a cycle has written belongs to the old identity, and so does what it says of it (`RT-51`).
        self.finish_policy_cycle(driver);
        // Before the identity goes: a cut between the two must not leave the outcome to the next one (`UP-3`),
        // and any deferred/dirty `floor_engaged.cache` marker must be flushed before `policy.cache` is erased.
        self.reconcile_floor_engagement(driver);
        self.updates.on_new_identity(driver);
        if let Some(policy_cache) = driver.policy_cache() {
            self.store.local_reset_identity_with_custody(
                driver.storage(),
                driver.keys(),
                policy_cache,
                driver.rng(),
            )?;
        } else {
            self.store.local_reset_identity(driver.storage(), driver.keys(), driver.rng())?;
        }
        self.job_handler.on_new_device_reset();
        let mono_now = driver.mono_clock().now_ms();
        self.inventory_engine.reset(
            mono_now,
            self.config.inventory_collect_interval_ms,
            self.config.inventory_full_refresh_interval_ms,
        );
        self.policy_engine.reset(mono_now);
        self.policy_engine.set_floor_active(self.trust.is_floor_engaged());
        self.event_log_engine.reset();
        self.remote_access_engine.reset();
        self.backup_engine.reset();
        self.patch_engine.reset(driver);
        self.restart.stand_down(driver, &self.patch_engine);
        self.pending_remote_uninstall = None;
        self.pending_orphan_withdrawals.clear();
        self.next_orphan_withdrawal_mono_ms = 0;
        self.backoff.reset();
        self.time_estimator = ServerTimeEstimator::new();
        driver.log().record(LogEvent::IdentityReset);
        Ok(())
    }

    /// Sends one authenticated local `agent.uninstall_report` over a fresh TLS 1.3 WebSocket channel and
    /// waits up to `request.receipt_timeout_ms` on `driver.mono_clock()` for `agent.uninstall_ack` (`PR-182`,
    /// `PR-184`, `PR-185`).
    ///
    /// Callers must stop any running agent service before calling this method so only one device channel is
    /// open at a time (`PR-51`, `PR-184`). Against an older server that does not announce `uninstall.v1`,
    /// sends `hello`, sends zero `agent.uninstall_report` frames, closes cleanly, and returns
    /// [`UninstallReportOutcome::UnsupportedByServer`] (`PR-182.4`, `PR-149`).
    pub fn report_local_uninstall(
        &mut self,
        driver: &mut dyn AgentDriver,
        transport: &mut dyn ChannelTransport,
        request: LocalUninstallRequest,
    ) -> UninstallReportOutcome {
        let (device_id, expected_pk) = match self.store.identity() {
            IdentityState::Enrolled { device_id, public_key, .. } => (device_id.clone(), *public_key),
            IdentityState::Unenrolled | IdentityState::PendingEnrollment(_) => {
                return UninstallReportOutcome::NotEnrolled;
            }
        };

        let seed = match load_or_finish_active_key(driver, &expected_pk) {
            Ok(Some(seed)) => seed,
            Ok(None) => return UninstallReportOutcome::NotEnrolled,
            Err(err) => {
                driver.log().record(LogEvent::StoreFailure { area: "identity", error: err });
                return UninstallReportOutcome::NotEnrolled;
            }
        };
        let signing_key = SigningKey::from_seed(KeyFamily::Device, &seed);

        let mut opened = match transport.open_channel(
            &signing_key,
            &device_id,
            self.config.agent_version,
            driver.mono_clock(),
            &mut self.time_estimator,
        ) {
            Ok(opened) => opened,
            Err(err) => {
                if let TransportError::Tls(cause) = err {
                    driver.log().record(LogEvent::TlsFailure(cause));
                }
                let ending = err.to_connection_ending();
                driver.log().record(LogEvent::UninstallReceiptMissing {
                    report_id: request.report_id.clone(),
                    source: UninstallSource::Local,
                });
                return UninstallReportOutcome::MissingReceipt {
                    report_id: request.report_id,
                    reason: UninstallMissingReceiptReason::ConnectFailed(ending),
                };
            }
        };

        let mut send_seq: u64 = 1;
        let mut recv_seq = SeqCheck::new();

        // PR-58: first frame after `welcome` MUST be `hello`.
        let hello = self.build_hello(driver);
        if send_agent_frame(
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            None,
            AgentFrame::Hello(Box::new(hello)),
            driver.rng(),
        )
        .is_err()
        {
            driver.log().record(LogEvent::UninstallReceiptMissing {
                report_id: request.report_id.clone(),
                source: UninstallSource::Local,
            });
            return UninstallReportOutcome::MissingReceipt {
                report_id: request.report_id,
                reason: UninstallMissingReceiptReason::SendFailed,
            };
        }

        // PR-182.4, PR-149: skip sending `agent.uninstall_report` to an older server without `uninstall.v1`.
        if !uninstall_negotiated(&self.config.features, &opened.welcome.features) {
            driver.log().record(LogEvent::UninstallSkippedUnsupported);
            let _ = opened.session.send_close(close::GOING_AWAY, "uninstall.v1 unsupported", driver.rng());
            return UninstallReportOutcome::UnsupportedByServer;
        }

        send_report_and_wait_ack(
            driver,
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            &mut recv_seq,
            &self.time_estimator,
            SendUninstallReportArgs {
                report_id: request.report_id,
                source: UninstallSource::Local,
                request_id: None,
                mechanism: request.mechanism,
                actor: request.actor,
                fallback_wall_ms: request.collected_at_ms,
                receipt_timeout_ms: request.receipt_timeout_ms,
                poll_slice_ms: self.config.poll_slice_ms,
                stop_on_shutdown: false,
            },
        )
    }

    /// Runs the agent loop until `driver.is_shutdown_requested()` becomes `true` or a confirmed remote
    /// `agent.uninstall` completes (`PR-185`).
    pub fn run(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) {
        while !driver.is_shutdown_requested() {
            if matches!(self.step(driver, transport), LoopStep::Shutdown | LoopStep::Uninstalled { .. }) {
                break;
            }
        }
        driver.processes().kill_all();
        self.finish_policy_cycle(driver);
    }

    /// Lets a running policy cycle end, and keeps what it has done (`RT-51`). Whoever calls [`Self::step`] calls this after
    /// the last one: a stop can come right behind it.
    pub fn finish_policy_cycle(&mut self, driver: &mut dyn AgentDriver) {
        self.policy_engine.finish(driver, &mut self.store);
    }

    /// Executes one top-level lifecycle iteration (enrollment attempt or channel session + backoff).
    pub fn step(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
        let step = self.step_once(driver, transport);
        if driver.is_shutdown_requested() || matches!(step, LoopStep::Shutdown | LoopStep::Uninstalled { .. }) {
            self.finish_policy_cycle(driver);
        }
        step
    }

    fn step_once(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
        if driver.is_shutdown_requested() {
            driver.processes().kill_all();
            return LoopStep::Shutdown;
        }

        // `PF-23`, item 2 & `UP-19`: resume an interrupted signed removal recorded in `trust.cache` on startup
        // without re-verifying any signature, once no self-update is on probation or holding trust.
        if !self.updates.holds_trust()
            && let Some(request_id) = self.removal_resume_pending.take()
            && let Some(leave) = self.trust.removal_leave_for_resume()
        {
            driver.processes().kill_all();
            let report_id = generate_report_id(driver.rng()).unwrap_or_else(|_| request_id.clone());
            match driver.begin_remote_uninstall(&request_id, leave) {
                LocalUninstallAction::Initiated => {
                    driver.log().record(LogEvent::RemoteUninstallInitiated {
                        request_id: request_id.clone(),
                        report_id: report_id.clone(),
                    });
                    return LoopStep::Uninstalled { request_id, report_id };
                }
                LocalUninstallAction::NotSupported | LocalUninstallAction::Failed(_) => {
                    driver.log().record(LogEvent::RemoteUninstallFailed {
                        request_id: request_id.clone(),
                        report_id: report_id.clone(),
                    });
                }
            }
        }

        // Handle any pending resume event before starting work (`PR-53`, `PR-146`, `DF-50`).
        if driver.take_resume_event() {
            let mono = driver.mono_clock().now_ms();
            if matches!(
                self.time_estimator.on_resume(mono),
                ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume)
            ) {
                driver.log().record(LogEvent::UncertainResume);
            }
            self.policy_engine.on_immediate_event(mono);
        }

        // Poll any already-running jobs offline (never starts waiting jobs, `PR-108`), collect scheduled
        // offline inventory changes (`IN-9`, `P1.6f`), and run local enforcement of any verified cached policy
        // before dialing (`TM-19`).
        self.job_handler.on_offline_tick(driver, &mut self.store);
        let offline_mono = driver.mono_clock().now_ms();
        self.retry_orphan_withdrawals(driver, offline_mono, false);
        self.tick_trust(driver);
        self.poll_inventory_offline(driver);
        self.maybe_enforce_policy(driver, false);

        // Determine whether to enroll or open the channel (`PR-41`, `PR-112`, `PR-133`).
        let should_enroll = match self.store.identity() {
            IdentityState::Enrolled { revoked: false, .. } => false,
            IdentityState::Enrolled { revoked: true, .. } => driver.pending_enrollment_token().is_some(),
            IdentityState::Unenrolled | IdentityState::PendingEnrollment(_) => true,
        };

        if should_enroll {
            return self.step_enrollment(driver, transport);
        }

        self.step_channel(driver, transport)
    }

    fn maybe_enforce_policy(&mut self, driver: &mut dyn AgentDriver, online: bool) {
        let floor_ctx = self.trust.floor_and_clocks(driver, &self.time_estimator);
        let floor_engaged = self.trust.is_floor_engaged();
        self.policy_engine.tick_local(driver, &mut self.store, &self.time_estimator, online, floor_ctx, floor_engaged);
    }

    /// Sends what is seen of remote access, when it is time (`PR-188`).
    fn tick_remote_access(
        &mut self,
        driver: &mut dyn AgentDriver,
        session: &mut dyn ChannelSession,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
        has_remote_access: bool,
    ) -> Result<(), TransportError> {
        let mono_now = driver.mono_clock().now_ms();
        let mut ctx = RemoteAccessSessionCtx {
            driver,
            session,
            limits,
            send_seq,
            time_estimator: &self.time_estimator,
            has_remote_access,
            poll_interval_ms: self.config.remote_access_poll_interval_ms,
            change_check_interval_ms: self.config.remote_access_change_check_interval_ms,
            ack_timeout_ms: self.config.remote_access_ack_timeout_ms,
        };
        self.remote_access_engine.on_session_tick(&mut ctx, mono_now)
    }

    fn poll_inventory_offline(&mut self, driver: &mut dyn AgentDriver) {
        let enrolled_active = matches!(self.store.identity(), IdentityState::Enrolled { revoked: false, .. });
        let inventory_enabled = enrolled_active && self.config.features.iter().any(|f| f == INVENTORY_FEATURE);
        let mono_now = driver.mono_clock().now_ms();
        self.inventory_engine.on_offline_tick(
            driver,
            &mut self.store,
            &self.time_estimator,
            mono_now,
            self.config.inventory_collect_interval_ms,
            inventory_enabled,
        );
    }

    /// Draws the wait before the next attempt to open the channel (`PR-104` to `PR-107`, `PR-195`), or `fallback_ms` if the
    /// random source fails.
    fn next_channel_wait_ms(&mut self, driver: &dyn AgentDriver, ending: &ConnectionEnding, fallback_ms: u64) -> u64 {
        let job_running = self.job_handler.jobs_running() > 0;
        self.backoff
            .next_wait_ms(ending, driver.mono_clock().now_ms(), job_running, driver.rng())
            .unwrap_or(fallback_ms)
    }

    /// [`Self::wait_offline_enforcing`] for tests of other modules.
    #[cfg(test)]
    pub(crate) fn wait_offline(&mut self, driver: &mut dyn AgentDriver, total_wait_ms: u64) {
        self.wait_offline_enforcing(driver, total_wait_ms);
    }

    /// Waits for `total_wait_ms` while continuing offline policy enforcement (`PR-108`, `PR-112`), scheduled
    /// offline inventory coalescing (`IN-9`, `P1.6f`), and polling already-running jobs without starting any
    /// waiting job (`PR-78`, `TM-15`), waking promptly on shutdown.
    fn wait_offline_enforcing(&mut self, driver: &mut dyn AgentDriver, total_wait_ms: u64) {
        let start = driver.mono_clock().now_ms();
        let target = start.saturating_add(total_wait_ms);
        loop {
            if driver.is_shutdown_requested() {
                return;
            }
            // Check machine resume while waiting offline so `DF-50`'s immediate post-sleep cycle runs right away.
            if driver.take_resume_event() {
                let resume_mono = driver.mono_clock().now_ms();
                if matches!(
                    self.time_estimator.on_resume(resume_mono),
                    ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume)
                ) {
                    driver.log().record(LogEvent::UncertainResume);
                }
                self.policy_engine.on_immediate_event(resume_mono);
            }
            self.job_handler.on_offline_tick(driver, &mut self.store);
            self.tick_trust(driver);
            self.poll_inventory_offline(driver);
            self.maybe_enforce_policy(driver, false);
            self.tick_patch(driver);
            self.tick_restart(driver, false);
            self.tick_update(driver, None, None);
            let now = driver.mono_clock().now_ms();
            if now >= target {
                return;
            }
            let remaining = target.saturating_sub(now);
            let mut slice = remaining;
            if let Some(pol_wake) =
                self.policy_engine.next_wake_mono_ms(now, &self.store, false, self.config.policy_report_ack_timeout_ms)
            {
                let until_pol = pol_wake.saturating_sub(now).max(1);
                slice = slice.min(until_pol);
            }
            if let Some(job_wake) = self.job_handler.next_wake_mono_ms(now, None, &self.store) {
                let until_job = job_wake.saturating_sub(now).max(1);
                slice = slice.min(until_job);
            }
            if matches!(self.store.identity(), IdentityState::Enrolled { revoked: false, .. })
                && self.config.features.iter().any(|f| f == INVENTORY_FEATURE)
            {
                let inv_wake = self.inventory_engine.next_offline_wake(now);
                let until_inv = inv_wake.saturating_sub(now).max(1);
                slice = slice.min(until_inv);
            }
            if driver.patch_backend().is_some() {
                let wake = if matches!(self.store.identity(), IdentityState::Enrolled { revoked: false, .. }) {
                    Some(self.patch_engine.next_wake_mono_ms(now, false, &self.config.patch))
                } else {
                    // `WU-16`: a PC that is nobody's gets its updates back now, and not when the wait is over.
                    self.patch_engine.next_wake_while_nobodys(now)
                };
                if let Some(wake) = wake {
                    slice = slice.min(wake.saturating_sub(now).max(1));
                }
            }
            if let Some(notice_ms) = self.restart.looks_again_in() {
                slice = slice.min(notice_ms);
            }
            if let Some(update_ms) = self.updates.looks_again_in(self.config.poll_slice_ms) {
                slice = slice.min(update_ms.max(1));
            }
            driver.wait_ms(slice.max(1));
        }
    }

    fn step_enrollment(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
        // A device that enrolls again gives up its old identity here, and with it the old policy.
        self.finish_policy_cycle(driver);
        let Some(token) = driver.pending_enrollment_token() else {
            self.wait_offline_enforcing(driver, self.config.poll_slice_ms.max(1));
            return LoopStep::WaitingForToken;
        };

        let token_sha256 = token.sha256();
        let (seed, signing_key) = match self.prepare_pending_key(driver, token_sha256) {
            Ok(pair) => pair,
            Err(err) => {
                if let StoreError::Storage(se) = err {
                    driver.log().record(LogEvent::StoreFailure { area: "identity", error: se });
                }
                let wait_ms = self.backoff.on_enroll_failure(None, None, driver.rng()).map_or(1_000, |d| match d {
                    EnrollRetryDecision::RetryAfterMs(ms) => ms,
                    EnrollRetryDecision::Enrolled | EnrollRetryDecision::StopTokenRefused => 1_000,
                });
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::EnrollmentRetryWait { wait_ms };
            }
        };

        const MAX_JSON_U64: u64 = MAX_INT as u64;
        let os = driver.os_info();
        let facts = EnrollFacts {
            audience: self.config.origin_host.clone(),
            hostname: driver.hostname(),
            os_family: os.family,
            arch: os.arch,
            agent_version: self.config.agent_version,
            time_ms: driver.wall_clock().unix_ms().min(MAX_JSON_U64),
        };

        match transport.enroll(&signing_key, &token, facts) {
            Ok(EnrollResult::Enrolled(resp)) => {
                // PR-40, PR-41, PR-133, MT-6: save identity.cache FIRST while KeySlot::Pending holds the new
                // seed (so a failed write never clobbers a revoked device's Active key), then promote
                // Pending -> Active. If the device_id changed on re-enrollment, clear prior-device spool and
                // device-bound policy cache so old-tenant data cannot leak.
                let prior_device_id = self.store.identity().device_id().cloned();
                let new_identity = IdentityState::Enrolled {
                    device_id: resp.device_id.clone(),
                    public_key: signing_key.public_key().to_bytes(),
                    revoked: false,
                    pending_reenroll: None,
                };
                // First, because from the next line on this PC speaks in the new name, whatever goes wrong after that (`UP-3`).
                if prior_device_id.as_ref() != Some(&resp.device_id) {
                    self.updates.on_new_identity(driver);
                }
                if let Err(err) = self.store.save_identity(driver.storage(), new_identity, driver.rng()) {
                    if let StoreError::Storage(se) = err {
                        driver.log().record(LogEvent::StoreFailure { area: "identity", error: se });
                    }
                    let wait_ms = match self.backoff.on_enroll_failure(None, None, driver.rng()) {
                        Ok(EnrollRetryDecision::RetryAfterMs(ms)) => ms,
                        _ => 5_000,
                    };
                    self.wait_offline_enforcing(driver, wait_ms);
                    return LoopStep::EnrollmentRetryWait { wait_ms };
                }
                if let Err(err) = driver.keys().store_seed(KeySlot::Active, &seed) {
                    driver.log().record(LogEvent::StoreFailure { area: "identity", error: err });
                    // KeySlot::Pending still holds the matching seed so step_channel can complete promotion.
                    let wait_ms = match self.backoff.on_enroll_failure(None, None, driver.rng()) {
                        Ok(EnrollRetryDecision::RetryAfterMs(ms)) => ms,
                        _ => 5_000,
                    };
                    self.wait_offline_enforcing(driver, wait_ms);
                    return LoopStep::EnrollmentRetryWait { wait_ms };
                }
                let _ = driver.keys().erase_seed(KeySlot::Pending);
                if prior_device_id.as_ref().is_some_and(|old| old != &resp.device_id) {
                    if let Some(policy_cache) = driver.policy_cache() {
                        self.store.clear_for_new_device_with_custody(
                            driver.storage(),
                            policy_cache,
                            &resp.device_id,
                            driver.rng(),
                        );
                    } else {
                        self.store.clear_for_new_device(driver.storage(), &resp.device_id, driver.rng());
                    }
                    self.job_handler.on_new_device_reset();
                    let mono_now = driver.mono_clock().now_ms();
                    self.inventory_engine.reset(
                        mono_now,
                        self.config.inventory_collect_interval_ms,
                        self.config.inventory_full_refresh_interval_ms,
                    );
                    self.policy_engine.reset(mono_now);
                    self.policy_engine.set_floor_active(self.trust.is_floor_engaged());
                    self.event_log_engine.reset();
                    self.remote_access_engine.reset();
                    self.backup_engine.reset();
                    self.patch_engine.reset(driver);
                    self.restart.stand_down(driver, &self.patch_engine);
                    self.pending_remote_uninstall = None;
                    self.pending_orphan_withdrawals.clear();
                    self.next_orphan_withdrawal_mono_ms = 0;
                }
                driver.erase_enrollment_token();
                self.backoff.reset();
                driver.log().record(LogEvent::Enrolled { device_id: resp.device_id.clone() });
                LoopStep::Enrolled(resp.device_id)
            }
            Ok(EnrollResult::Refused) => {
                // PR-40, PR-133: 403 enrollment_refused is final for this token; erase token and pending key.
                // Preserve any prior revoked Enrolled identity so PR-112 hourly checks still work.
                driver.erase_refused_token(&token);
                let _ = driver.keys().erase_seed(KeySlot::Pending);
                let cleared = match self.store.identity().clone() {
                    IdentityState::PendingEnrollment(_) => Some(IdentityState::Unenrolled),
                    IdentityState::Enrolled { device_id, public_key, revoked, pending_reenroll: Some(_) } => {
                        Some(IdentityState::Enrolled { device_id, public_key, revoked, pending_reenroll: None })
                    }
                    _ => None,
                };
                if let Some(next_id) = cleared {
                    let _ = self.store.save_identity(driver.storage(), next_id, driver.rng());
                }
                driver.log().record(LogEvent::EnrollmentRefused);
                LoopStep::EnrollmentRefused
            }
            Ok(EnrollResult::RateLimited { retry_after_s }) => {
                let wait_ms = match self.backoff.on_enroll_failure(Some(429), retry_after_s, driver.rng()) {
                    Ok(EnrollRetryDecision::RetryAfterMs(ms)) => ms,
                    _ => 60_000,
                };
                self.wait_offline_enforcing(driver, wait_ms);
                LoopStep::EnrollmentRetryWait { wait_ms }
            }
            Ok(EnrollResult::RetryableStatus { status }) => {
                let wait_ms = match self.backoff.on_enroll_failure(Some(status), None, driver.rng()) {
                    Ok(EnrollRetryDecision::RetryAfterMs(ms)) => ms,
                    _ => 5_000,
                };
                self.wait_offline_enforcing(driver, wait_ms);
                LoopStep::EnrollmentRetryWait { wait_ms }
            }
            Err(err) => {
                if let TransportError::Tls(cause) = err {
                    driver.log().record(LogEvent::TlsFailure(cause));
                }
                let wait_ms = match self.backoff.on_enroll_failure(None, None, driver.rng()) {
                    Ok(EnrollRetryDecision::RetryAfterMs(ms)) => ms,
                    _ => 5_000,
                };
                self.wait_offline_enforcing(driver, wait_ms);
                LoopStep::EnrollmentRetryWait { wait_ms }
            }
        }
    }

    /// Implements `PR-133`: reuses the pending key for the exact same token, or erases the abandoned pending
    /// key and durably creates a new key pair + pending enrollment record before dialing.
    fn prepare_pending_key(
        &mut self,
        driver: &dyn AgentDriver,
        token_sha256: ownrmm_proto::encoding::Sha256Hex,
    ) -> Result<([u8; 32], SigningKey), StoreError> {
        if let Some(existing) = self.store.identity().pending_attempt()
            && existing.token_sha256 == token_sha256
            && let Ok(Some(seed)) = driver.keys().load_seed(KeySlot::Pending)
        {
            let key = SigningKey::from_seed(KeyFamily::Device, &seed);
            if key.public_key().to_bytes() == existing.public_key {
                return Ok((seed, key));
            }
        }

        // PR-133: replacement token or fresh attempt — erase abandoned pending private key and mint a new one.
        let _ = driver.keys().erase_seed(KeySlot::Pending);
        let mut seed = [0u8; 32];
        driver.rng().fill_bytes(&mut seed).map_err(|_| StoreError::Random)?;
        let key = SigningKey::from_seed(KeyFamily::Device, &seed);
        driver.keys().store_seed(KeySlot::Pending, &seed)?;
        let attempt = PendingAttempt { token_sha256, public_key: key.public_key().to_bytes() };
        let next_state = match self.store.identity().clone() {
            IdentityState::Enrolled { device_id, public_key, revoked: true, .. } => {
                IdentityState::Enrolled { device_id, public_key, revoked: true, pending_reenroll: Some(attempt) }
            }
            _ => IdentityState::PendingEnrollment(attempt),
        };
        self.store.save_identity(driver.storage(), next_state, driver.rng())?;
        Ok((seed, key))
    }

    fn step_channel(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
        let (device_id, expected_pk, was_revoked) = match self.store.identity() {
            IdentityState::Enrolled { device_id, public_key, revoked, .. } => {
                (device_id.clone(), *public_key, *revoked)
            }
            IdentityState::Unenrolled | IdentityState::PendingEnrollment(_) => {
                return LoopStep::WaitingForToken;
            }
        };

        let seed = match load_or_finish_active_key(driver, &expected_pk) {
            Ok(Some(seed)) => seed,
            Ok(None) => {
                // Active key missing from custody; back off rather than spinning.
                let ending = ConnectionEnding::CloseCode(close::NOT_AUTHENTICATED);
                let wait_ms = self.next_channel_wait_ms(driver, &ending, 60_000);
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
            Err(err) => {
                driver.log().record(LogEvent::StoreFailure { area: "identity", error: err });
                let ending = ConnectionEnding::NetworkError;
                let wait_ms = self.next_channel_wait_ms(driver, &ending, 5_000);
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
        };
        let signing_key = SigningKey::from_seed(KeyFamily::Device, &seed);

        transport.set_on_probation(self.updates.phase().on_probation());
        let opened = match transport.open_channel_with_progress(
            &signing_key,
            &device_id,
            self.config.agent_version,
            driver.mono_clock(),
            &mut self.time_estimator,
        ) {
            Ok(opened) => opened,
            Err((step, err)) => {
                if let TransportError::Tls(cause) = err {
                    driver.log().record(LogEvent::TlsFailure(cause));
                }
                match step {
                    ChannelStep::Connection => {}
                    ChannelStep::Handshake => self.updates.has_come(Stage::Reached, driver.awake_ms()),
                    ChannelStep::Setup => self.updates.has_come(Stage::Welcomed, driver.awake_ms()),
                }
                let ending = err.to_connection_ending();
                if matches!(ending, ConnectionEnding::CloseCode(close::REVOKED)) {
                    self.handle_revoked(driver);
                }
                let wait_ms = self.next_channel_wait_ms(driver, &ending, 5_000);
                driver.log().record(LogEvent::ChannelEnded { ending, wait_ms });
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
        };

        // PR-105: record authentication timestamp so backoff resets after 60 s authenticated.
        let auth_mono_ms = driver.mono_clock().now_ms();
        self.backoff.note_authenticated(auth_mono_ms);
        self.updates.has_come(Stage::Welcomed, driver.awake_ms());
        driver.log().record(LogEvent::ChannelAuthenticated {
            session_id: opened.welcome.session_id.clone(),
            heartbeat_interval_s: opened.welcome.heartbeat_interval_s,
        });

        // PR-133: once authenticated, erase any lingering enrollment token left behind by a crash between
        // storing `device_id` and erasing `enroll.token` (while preserving a staged token before `local_reset_identity`
        // if an unrevoked device is receiving `4401` after a server restore, `Q-55`).
        if driver.pending_enrollment_token().is_some() {
            driver.erase_enrollment_token();
        }
        // Windows skips the installer's last step when the power goes, or when the clock is set back meanwhile.
        driver.finish_installation(self.trust.anchor());

        // PR-112: if a previously revoked device is welcomed again, return to normal service.
        if was_revoked
            && let IdentityState::Enrolled { device_id, public_key, revoked: true, .. } = self.store.identity().clone()
        {
            let _ = driver.keys().erase_seed(KeySlot::Pending);
            let _ = self.store.save_identity(
                driver.storage(),
                IdentityState::Enrolled { device_id, public_key, revoked: false, pending_reenroll: None },
                driver.rng(),
            );
            driver.log().record(LogEvent::RevocationCleared);
        }

        let outcome = self.run_authenticated_session(driver, transport, opened, auth_mono_ms);
        self.held = HeldFrames::default();
        // PR-147, PR-153 item 5: unbind every start-grant attempt immediately when a session ends.
        self.job_handler.on_session_ended(driver, &mut self.store);
        self.policy_engine.on_session_ended();
        self.inventory_engine.on_session_ended();
        self.event_log_engine.on_session_ended();
        self.terminals.on_session_ended(driver);
        self.remote_access_engine.on_session_ended();
        self.patch_engine.on_session_ended();
        let ending = match outcome {
            SessionOutcome::RemoteUninstalled { request_id, report_id } => {
                driver.processes().kill_all();
                return LoopStep::Uninstalled { request_id, report_id };
            }
            SessionOutcome::Ended(ending) => ending,
        };
        if driver.is_shutdown_requested() {
            driver.processes().kill_all();
            return LoopStep::Shutdown;
        }
        if matches!(ending, ConnectionEnding::CloseCode(close::REVOKED)) {
            self.handle_revoked(driver);
        }

        let wait_ms = self.next_channel_wait_ms(driver, &ending, 5_000);
        driver.log().record(LogEvent::ChannelEnded { ending, wait_ms });
        self.wait_offline_enforcing(driver, wait_ms);
        LoopStep::SessionEnded { ending, wait_ms }
    }

    /// The server has revoked this device.
    pub(crate) fn handle_revoked(&mut self, driver: &mut dyn AgentDriver) {
        // PR-112: kill running processes, notify job handler, mark revoked, KEEP last verified policy!
        driver.processes().kill_all();
        self.job_handler.on_device_revoked(driver, &mut self.store, &mut self.trust);
        if let IdentityState::Enrolled { device_id, public_key, revoked: false, .. } = self.store.identity().clone() {
            let _ = self.store.save_identity(
                driver.storage(),
                IdentityState::Enrolled { device_id, public_key, revoked: true, pending_reenroll: None },
                driver.rng(),
            );
        }
        driver.log().record(LogEvent::DeviceRevoked);
    }

    fn run_authenticated_session(
        &mut self,
        driver: &mut dyn AgentDriver,
        transport: &mut dyn ChannelTransport,
        mut opened: OpenedChannel,
        auth_mono_ms: u64,
    ) -> SessionOutcome {
        let connection_id = self.next_connection_id;
        self.next_connection_id = self.next_connection_id.saturating_add(1);

        let mut send_seq: u64 = 1;
        let mut recv_seq = SeqCheck::new();
        let mut last_server_frame_mono_ms = auth_mono_ms;
        let mut errors_sent: VecDeque<u64> = VecDeque::with_capacity(MAX_ERRORS_PER_MINUTE + 1);
        let mut pending_bye: Option<Bye> = None;
        let mut flush_states: BTreeMap<Id, JobFlushState> = BTreeMap::new();

        // PR-122, PR-149: negotiated feature intersection for this connection.
        let negotiated_features: BTreeSet<String> = self
            .config
            .features
            .iter()
            .filter(|f| opened.welcome.features.iter().any(|sf| sf == *f))
            .cloned()
            .collect();
        let has_start_grant = start_grant_negotiated(&self.config.features, &opened.welcome.features);
        let has_signed_job = signed_job_negotiated(&self.config.features, &opened.welcome.features);
        let kinds = Requests {
            installs: install_negotiated(&self.config.features, &opened.welcome.features),
            restarts: restart_negotiated(&self.config.features, &opened.welcome.features),
        };
        let has_inventory = inventory_negotiated(&self.config.features, &opened.welcome.features);
        let has_policy_report = policy_report_negotiated(&self.config.features, &opened.welcome.features);
        let has_event_log = event_log_negotiated(&self.config.features, &opened.welcome.features);
        let has_uninstall = uninstall_negotiated(&self.config.features, &opened.welcome.features);
        let has_remote_access = remote_access_negotiated(&self.config.features, &opened.welcome.features);
        self.event_log_engine.on_session_start();
        self.terminals.on_session_start(auth_mono_ms);
        self.remote_access_engine.on_session_start();
        let backup_device = Some(&opened.welcome.features)
            .filter(|features| backup_negotiated(&self.config.features, features))
            .and_then(|_| self.store.identity().device_id().cloned());
        self.backup_engine.on_session_start();
        let has_patch = patch_negotiated(&self.config.features, &opened.welcome.features);
        self.patch_engine.on_session_start();
        let has_update = negotiated_features.contains(UPDATE_FEATURE);
        self.updates.on_session_start();
        // When the server last acknowledged a heartbeat of this connection (`UP-13`).
        let mut acknowledged_ms: Option<u64> = None;
        let has_signed_mode = signed_mode_negotiated(&self.config.features, &opened.welcome.features);
        let has_protection_floor = protection_floor_negotiated(&self.config.features, &opened.welcome.features);
        // The state of the last `trust.report` on this connection (`PR-202`).
        let mut reported_trust: Option<u64> = None;

        // PR-58: first frame after `welcome` MUST be `hello`.
        let mut last_hello = self.build_hello(driver);
        let mut last_hello_mono_ms = auth_mono_ms;
        if let Err(err) = send_agent_frame(
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            None,
            AgentFrame::Hello(Box::new(last_hello.clone())),
            driver.rng(),
        ) {
            return SessionOutcome::Ended(err.to_connection_ending());
        }

        // PR-184, PR-185.7, PR-186.3: if an earlier remote `agent.uninstall` report lost its
        // `agent.uninstall_ack` in transit, immediately retry with the exact same `report_id` BEFORE sending
        // heartbeats/jobs/inventory (since an already-removed device only accepts `agent.uninstall_report`).
        // `WU-39`: while an update is being installed it waits, here and below.
        let mut deferred_signed_uninstall: Option<(Id, Option<ownrmm_proto::sign::Envelope>, u64)> = None;
        let mut uninstall_waits =
            has_uninstall && self.pending_remote_uninstall.is_some() && self.uninstall_has_to_wait();
        let mut inbound_frame_rate =
            InboundFrameRateLimiter::new(SERVER_TO_AGENT_FRAMES_PER_SECOND, SERVER_TO_AGENT_FRAMES_BURST, auth_mono_ms);
        if has_uninstall
            && !uninstall_waits
            && self.pending_remote_uninstall.is_some()
            && let Some(outcome) = self.execute_remote_uninstall_report(
                driver,
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                &mut recv_seq,
            )
        {
            return outcome;
        }

        // Schedule first heartbeat (`PR-59`, `PR-151`). A candidate in probation sends its first heartbeat
        // immediately after `hello`, BEFORE flushing spooled results, so a large spool cannot delay probation.
        let interval_s = opened.welcome.heartbeat_interval_s;
        let silence_limit_ms = u64::from(interval_s).saturating_mul(2_000);
        let mut next_heartbeat_mono_ms = if self.updates.phase().on_probation() {
            let hb = self.build_heartbeat(driver, &opened.effective_limits, send_seq);
            if let Err(err) = send_agent_frame(
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                None,
                AgentFrame::Heartbeat(hb),
                driver.rng(),
            ) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
            schedule_next_heartbeat(auth_mono_ms, interval_s, driver.rng())
        } else {
            schedule_first_heartbeat(auth_mono_ms, interval_s, false, driver.rng())
        };

        self.retry_orphan_withdrawals(driver, auth_mono_ms, false);

        if has_signed_mode {
            reported_trust = Some(self.trust.changes());
            let report = AgentFrame::TrustReport(Box::new(self.trust.report()));
            if let Err(err) = send_agent_frame(
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                None,
                report,
                driver.rng(),
            ) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
        }

        // `UP-30`: the last outcome comes after the first `hello` of every connection.
        if has_update
            && let Err(err) =
                self.flush_update_reports(driver, opened.session.as_mut(), &opened.effective_limits, &mut send_seq)
        {
            return SessionOutcome::Ended(err.to_connection_ending());
        }

        // Flush any unacknowledged results from the offline spool (`PR-80`, `PR-129`).
        if let Err(err) = self.flush_spooled_results(
            driver,
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            &mut flush_states,
        ) {
            return SessionOutcome::Ended(err.to_connection_ending());
        }

        let mut resume_ping_needed = false;

        // Notify job engine that `hello` has been sent so it can resume unbound attempts, start waiting
        // accepted jobs, stream live output, and flush any newly finalized results (`PR-153`).
        {
            let mut ctx = JobSessionCtx {
                driver,
                store: &mut self.store,
                session: opened.session.as_mut(),
                limits: &opened.effective_limits,
                send_seq: &mut send_seq,
                flush_states: &mut flush_states,
                time_estimator: &mut self.time_estimator,
                connection_id,
                has_start_grant,
                last_server_frame_mono_ms,
                silence_limit_ms,
                trust: &mut self.trust,
                policy_engine: &mut self.policy_engine,
                resume_ping_needed: &mut resume_ping_needed,
            };
            if let Err(err) = self.job_handler.on_session_started(&mut ctx) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
        }
        if std::mem::take(&mut resume_ping_needed)
            && let Err(err) = opened.session.send_ping(b"resume", driver.rng())
        {
            return SessionOutcome::Ended(err.to_connection_ending());
        }
        if let Err(err) = self.flush_spooled_results(
            driver,
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            &mut flush_states,
        ) {
            return SessionOutcome::Ended(err.to_connection_ending());
        }

        // What is seen of remote access goes out before the inventory: a PC that comes back would otherwise be judged by a
        // RustDesk that is there and by a relay that was seen days ago (`AL-46`).
        if let Err(err) = self.tick_remote_access(
            driver,
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            has_remote_access,
        ) {
            return SessionOutcome::Ended(err.to_connection_ending());
        }

        // Start initial post-enrollment full inventory collection or resume pending snapshots (`IN-9`, `P1.6f`).
        {
            let mut inv_ctx = InventorySessionCtx {
                driver,
                store: &mut self.store,
                session: opened.session.as_mut(),
                limits: &opened.effective_limits,
                send_seq: &mut send_seq,
                time_estimator: &self.time_estimator,
                has_inventory,
                collect_interval_ms: self.config.inventory_collect_interval_ms,
                full_refresh_interval_ms: self.config.inventory_full_refresh_interval_ms,
                ack_timeout_ms: self.config.inventory_ack_timeout_ms,
            };
            if let Err(err) = self.inventory_engine.on_session_started(
                &mut inv_ctx,
                auth_mono_ms,
                daily_services_negotiated(&self.config.features, &opened.welcome.features),
            ) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
        }

        // Notify policy engine strictly after `hello` (`PR-58`) is sent (`DF-50`, `Q-264`).
        self.policy_engine.on_session_started(
            connection_id,
            has_policy_report,
            &self.store,
            driver.mono_clock().now_ms(),
        );

        loop {
            if driver.is_shutdown_requested() {
                let mut ctx = TerminalSessionCtx {
                    driver,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                };
                if let Err(err) = self.terminals.say_goodbye(&mut ctx, !self.trust.allows_unsigned()) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
                if let Some(local_req) = driver.take_local_uninstall_request() {
                    if has_uninstall {
                        let outcome = send_report_and_wait_ack(
                            driver,
                            opened.session.as_mut(),
                            &opened.effective_limits,
                            &mut send_seq,
                            &mut recv_seq,
                            &self.time_estimator,
                            SendUninstallReportArgs {
                                report_id: local_req.report_id,
                                source: UninstallSource::Local,
                                request_id: None,
                                mechanism: local_req.mechanism,
                                actor: local_req.actor,
                                fallback_wall_ms: local_req.collected_at_ms,
                                receipt_timeout_ms: local_req.receipt_timeout_ms,
                                poll_slice_ms: self.config.poll_slice_ms,
                                stop_on_shutdown: false,
                            },
                        );
                        driver.on_local_uninstall_outcome(&outcome);
                        if matches!(outcome, UninstallReportOutcome::Confirmed { .. }) {
                            return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::NORMAL));
                        }
                        if matches!(outcome, UninstallReportOutcome::Rejected { .. }) {
                            let _ = opened.session.send_close(close::GOING_AWAY, "uninstall rejected", driver.rng());
                        }
                        return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::GOING_AWAY));
                    }
                    driver.log().record(LogEvent::UninstallSkippedUnsupported);
                    driver.on_local_uninstall_outcome(&UninstallReportOutcome::UnsupportedByServer);
                    let _ = opened.session.send_close(close::GOING_AWAY, "uninstall.v1 unsupported", driver.rng());
                    return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::GOING_AWAY));
                }
                let _ = opened.session.send_close(close::GOING_AWAY, "going away", driver.rng());
                return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::GOING_AWAY));
            }

            let mono_now = driver.mono_clock().now_ms();

            // Check machine resume (`PR-53`, `PR-64`, `PR-146`, `TM-52`, `DF-50`).
            if driver.take_resume_event() {
                self.policy_engine.on_immediate_event(mono_now);
                match self.time_estimator.on_resume(mono_now) {
                    ResumeOutcome::UncertainMustResync(reason) => {
                        if reason == ClockInvalidReason::UncertainResume {
                            driver.log().record(LogEvent::UncertainResume);
                        }
                        let _ = opened.session.send_close(close::GOING_AWAY, "going away", driver.rng());
                        return SessionOutcome::Ended(ConnectionEnding::Timeout);
                    }
                    ResumeOutcome::Kept { .. } => {
                        // Sleep-counting clock (e.g. Windows `GetTickCount64`): probe the socket immediately
                        // with a `PR-64` WebSocket Ping so a dead/half-open connection after sleep/hibernate
                        // triggers prompt reconnect without violating `PR-59` heartbeat spacing.
                        if let Err(err) = opened.session.send_ping(b"resume", driver.rng()) {
                            return SessionOutcome::Ended(err.to_connection_ending());
                        }
                    }
                    ResumeOutcome::NotSynchronized => {}
                }
            }

            // PR-62: silence for two heartbeat intervals means the connection is dead.
            if mono_now.saturating_sub(last_server_frame_mono_ms) >= silence_limit_ms {
                let _ = opened.session.send_close(close::TIMEOUT, "timeout", driver.rng());
                return SessionOutcome::Ended(ConnectionEnding::Timeout);
            }

            // What an administrator asks for here comes before the next script (`SI-57`), and the server hears of it.
            self.retry_orphan_withdrawals(driver, mono_now, false);
            self.tick_trust(driver);
            if has_signed_mode && reported_trust != Some(self.trust.changes()) {
                reported_trust = Some(self.trust.changes());
                let report = AgentFrame::TrustReport(Box::new(self.trust.report()));
                if let Err(err) = send_agent_frame(
                    opened.session.as_mut(),
                    &opened.effective_limits,
                    &mut send_seq,
                    None,
                    report,
                    driver.rng(),
                ) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // What became of the terminals, and what they print (`RT-54`).
            {
                let mut ctx = TerminalSessionCtx {
                    driver,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                };
                if let Err(err) = self.terminals.on_session_tick(&mut ctx, !self.trust.allows_unsigned(), mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // Drive job polling, expiry, start-grant requests, and live output streaming (`PR-153`, `PR-85`).
            {
                let mut ctx = JobSessionCtx {
                    driver,
                    store: &mut self.store,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    flush_states: &mut flush_states,
                    time_estimator: &mut self.time_estimator,
                    connection_id,
                    has_start_grant,
                    last_server_frame_mono_ms,
                    silence_limit_ms,
                    trust: &mut self.trust,
                    policy_engine: &mut self.policy_engine,
                    resume_ping_needed: &mut resume_ping_needed,
                };
                if let Err(err) = self.job_handler.on_session_tick(&mut ctx) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }
            if std::mem::take(&mut resume_ping_needed)
                && let Err(err) = opened.session.send_ping(b"resume", driver.rng())
            {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
            if let Err(err) = self.flush_spooled_results(
                driver,
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                &mut flush_states,
            ) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }

            // Local policy enforcement continues on schedule while connected (`PR-94`, `PR-108`, `DF-50`),
            // and queued offline/online `policy.report` frames flush in sequence order when `policy.report.v1`
            // is negotiated (`PR-149`, `PR-173`, `PR-174`, `PR-177`).
            self.maybe_enforce_policy(driver, true);
            {
                let mut pol_ctx = PolicySessionCtx {
                    driver,
                    store: &mut self.store,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                    has_policy_report,
                    ack_timeout_ms: self.config.policy_report_ack_timeout_ms,
                };
                if let Err(err) = self.policy_engine.flush_reports(&mut pol_ctx, mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // Drive scheduled/daily inventory collection, chunked upload, and lost-ack retries (`IN-9`, `P1.6f`).
            {
                let mut inv_ctx = InventorySessionCtx {
                    driver,
                    store: &mut self.store,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                    has_inventory,
                    collect_interval_ms: self.config.inventory_collect_interval_ms,
                    full_refresh_interval_ms: self.config.inventory_full_refresh_interval_ms,
                    ack_timeout_ms: self.config.inventory_ack_timeout_ms,
                };
                if let Err(err) = self.inventory_engine.on_session_tick(&mut inv_ctx, mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // Drive bounded event-log polling and checkpoint uploads when `event-log.v1` is negotiated
            // (`PR-178`, `PR-179`, `AL-12`).
            {
                let mut ev_ctx = EventLogSessionCtx {
                    driver,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                    has_event_log,
                    rules: &self.config.event_log_rules,
                    poll_interval_ms: self.config.event_log_poll_interval_ms,
                    ack_timeout_ms: self.config.event_log_ack_timeout_ms,
                    scan_cap: self.config.event_log_scan_cap,
                };
                if let Err(err) = self.event_log_engine.on_session_tick(&mut ev_ctx, mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // Drive bounded running-process and RustDesk relay observation reporting when `remote-access.v1`
            // is negotiated (`PR-187` to `PR-190`, `AL-43`, `AL-44`).
            if let Err(err) = self.tick_remote_access(
                driver,
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                has_remote_access,
            ) {
                return SessionOutcome::Ended(err.to_connection_ending());
            }

            // Backup results, while `backup.v2` is in force (`BK-16`, `BK-17`).
            if let Some(device) = &backup_device {
                let mut backup_ctx = BackupSessionCtx {
                    driver,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                    device,
                };
                if let Err(err) = self.backup_engine.on_session_tick(&mut backup_ctx, mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // Scan for updates on schedule and send what changed (`WU-18`, `WU-98`, `PR-191` to `PR-193`).
            self.tick_patch(driver);
            self.tick_restart(driver, true);
            self.tick_update(driver, Some(&mut *transport), acknowledged_ms);
            if has_update
                && let Err(err) =
                    self.flush_update_reports(driver, opened.session.as_mut(), &opened.effective_limits, &mut send_seq)
            {
                return SessionOutcome::Ended(err.to_connection_ending());
            }
            // `UP-19`: what has waited for long enough is taken now.
            while let Some(framed) = self.held.next(&self.updates) {
                if let Some(ending) = self.handle_server_frame(
                    driver,
                    opened.session.as_mut(),
                    &opened.effective_limits,
                    &mut send_seq,
                    &mut errors_sent,
                    &mut pending_bye,
                    &mut flush_states,
                    connection_id,
                    has_start_grant,
                    has_signed_job,
                    kinds,
                    has_inventory,
                    has_policy_report,
                    has_protection_floor,
                    last_server_frame_mono_ms,
                    silence_limit_ms,
                    mono_now,
                    &mut resume_ping_needed,
                    framed,
                ) {
                    return SessionOutcome::Ended(ending);
                }
                if std::mem::take(&mut resume_ping_needed)
                    && let Err(err) = opened.session.send_ping(b"resume", driver.rng())
                {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }
            if uninstall_waits && !self.uninstall_has_to_wait() {
                uninstall_waits = false;
                if let Some((request_id, statement, seq)) = deferred_signed_uninstall.take() {
                    if !self.trust.allows_unsigned() {
                        if self.updates.holds_trust() {
                            driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
                            driver
                                .log()
                                .record(LogEvent::TrustRefused { what: "agent.uninstall", reason: "on_probation" });
                            if let Some(ending) = send_rate_checked_error(
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                mono_now,
                                seq,
                                ErrorFrame::NOT_ALLOWED,
                                "on_probation",
                                driver.rng(),
                            ) {
                                return SessionOutcome::Ended(ending);
                            }
                        } else {
                            let removal_res = with_own_identity(&self.store, driver, |own, driver| {
                                self.trust.consume_signed_removal(
                                    &request_id,
                                    statement.as_ref(),
                                    own,
                                    driver,
                                    &self.time_estimator,
                                )
                            });
                            match removal_res {
                                Ok(leave) => {
                                    let report_id = match generate_report_id(driver.rng()) {
                                        Ok(id) => id,
                                        Err(_) => {
                                            return SessionOutcome::Ended(ConnectionEnding::NetworkError);
                                        }
                                    };
                                    self.pending_remote_uninstall = Some(PendingRemoteUninstall {
                                        request_id,
                                        report_id,
                                        report_sent: false,
                                        leave: Some(leave),
                                    });
                                }
                                Err(refusal) => {
                                    driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
                                    driver.log().record(LogEvent::TrustRefused {
                                        what: "agent.uninstall",
                                        reason: refusal.reason(),
                                    });
                                    if let Some(ending) = send_rate_checked_error(
                                        opened.session.as_mut(),
                                        &opened.effective_limits,
                                        &mut send_seq,
                                        &mut errors_sent,
                                        mono_now,
                                        seq,
                                        ErrorFrame::NOT_ALLOWED,
                                        refusal.reason(),
                                        driver.rng(),
                                    ) {
                                        return SessionOutcome::Ended(ending);
                                    }
                                }
                            }
                        }
                    } else {
                        let report_id = match generate_report_id(driver.rng()) {
                            Ok(id) => id,
                            Err(_) => {
                                return SessionOutcome::Ended(ConnectionEnding::NetworkError);
                            }
                        };
                        self.pending_remote_uninstall =
                            Some(PendingRemoteUninstall { request_id, report_id, report_sent: false, leave: None });
                    }
                }
                if self.pending_remote_uninstall.is_some()
                    && let Some(outcome) = self.execute_remote_uninstall_report(
                        driver,
                        opened.session.as_mut(),
                        &opened.effective_limits,
                        &mut send_seq,
                        &mut recv_seq,
                    )
                {
                    return outcome;
                }
            }
            {
                let mut patch_ctx = PatchSessionCtx {
                    driver,
                    session: opened.session.as_mut(),
                    limits: &opened.effective_limits,
                    send_seq: &mut send_seq,
                    time_estimator: &self.time_estimator,
                    has_patch,
                    timing: self.config.patch,
                };
                if let Err(err) = self.patch_engine.flush(&mut patch_ctx, mono_now) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
            }

            // PR-69: check whether machine facts changed and resend `hello` at most once per minute.
            // Advance `last_hello_mono_ms` even when unchanged so OS capability probes never spin on every
            // 500 ms poll slice (`TM-41`, discovered during `P1.6h` Windows 11 idle baseline measurement).
            if mono_now.saturating_sub(last_hello_mono_ms) >= HELLO_RESEND_MIN_INTERVAL_MS {
                last_hello_mono_ms = mono_now;
                let current_hello = self.build_hello(driver);
                if current_hello != last_hello {
                    if let Err(err) = send_agent_frame(
                        opened.session.as_mut(),
                        &opened.effective_limits,
                        &mut send_seq,
                        None,
                        AgentFrame::Hello(Box::new(current_hello.clone())),
                        driver.rng(),
                    ) {
                        return SessionOutcome::Ended(err.to_connection_ending());
                    }
                    last_hello = current_hello;
                }
            }

            // PR-59, PR-60: send jittered heartbeat when due.
            if mono_now >= next_heartbeat_mono_ms {
                let hb = self.build_heartbeat(driver, &opened.effective_limits, send_seq);
                if let Err(err) = send_agent_frame(
                    opened.session.as_mut(),
                    &opened.effective_limits,
                    &mut send_seq,
                    None,
                    AgentFrame::Heartbeat(hb),
                    driver.rng(),
                ) {
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
                next_heartbeat_mono_ms = schedule_next_heartbeat(mono_now, interval_s, driver.rng());
            }

            // Compute next wake bound so timers, heartbeats, jobs, enforcement, and silence checks stay accurate.
            let silence_due = last_server_frame_mono_ms.saturating_add(silence_limit_ms);
            let mut next_wake = next_heartbeat_mono_ms.min(silence_due);
            if !self.pending_orphan_withdrawals.is_empty() {
                next_wake = next_wake.min(self.next_orphan_withdrawal_mono_ms);
            }
            for retry_at in flush_states.values().filter_map(|s| s.read_retry_after_mono_ms) {
                next_wake = next_wake.min(retry_at);
            }
            if let Some(pol_wake) = self.policy_engine.next_wake_mono_ms(
                mono_now,
                &self.store,
                has_policy_report,
                self.config.policy_report_ack_timeout_ms,
            ) {
                next_wake = next_wake.min(pol_wake);
            }
            if let Some(terminal_wake) = self.terminals.next_wake_mono_ms(mono_now) {
                next_wake = next_wake.min(terminal_wake);
            }
            let est_now = self.time_estimator.estimate_ms(mono_now);
            if let Some(job_wake) = self.job_handler.next_wake_mono_ms(mono_now, est_now, &self.store) {
                next_wake = next_wake.min(job_wake);
            }
            if let Some(inv_wake) = self.inventory_engine.next_wake_mono_ms(
                mono_now,
                &self.store,
                has_inventory,
                self.config.inventory_ack_timeout_ms,
            ) {
                next_wake = next_wake.min(inv_wake);
            }
            if let Some(ev_wake) = self.event_log_engine.next_wake_mono_ms(
                mono_now,
                has_event_log,
                !self.config.event_log_rules.is_empty(),
                self.config.event_log_poll_interval_ms,
                self.config.event_log_ack_timeout_ms,
            ) {
                next_wake = next_wake.min(ev_wake);
            }
            if let Some(ra_wake) = self.remote_access_engine.next_wake_mono_ms(
                mono_now,
                has_remote_access,
                self.config.remote_access_poll_interval_ms,
                self.config.remote_access_change_check_interval_ms,
                self.config.remote_access_ack_timeout_ms,
            ) {
                next_wake = next_wake.min(ra_wake);
            }
            if backup_device.is_some() {
                next_wake = next_wake.min(self.backup_engine.next_wake_mono_ms(mono_now));
            }
            if driver.patch_backend().is_some() {
                next_wake = next_wake.min(self.patch_engine.next_wake_mono_ms(mono_now, has_patch, &self.config.patch));
            }
            let wait_ms = next_wake.saturating_sub(mono_now).clamp(1, self.config.poll_slice_ms.max(1));

            match opened.session.recv_timeout(Duration::from_millis(wait_ms), driver.rng()) {
                Ok(ChannelEvent::Timeout) => {}
                Ok(ChannelEvent::Closed { code, .. }) => {
                    if code == Some(close::REVOKED) {
                        return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::REVOKED));
                    }
                    if let Some(bye) = pending_bye.take() {
                        return SessionOutcome::Ended(ConnectionEnding::Bye {
                            reason: bye.reason,
                            retry_after_s: u64::from(bye.retry_after_s),
                        });
                    }
                    return SessionOutcome::Ended(ConnectionEnding::CloseCode(code.unwrap_or(1006)));
                }
                Err(err) => {
                    if let Some(bye) = pending_bye.take() {
                        return SessionOutcome::Ended(ConnectionEnding::Bye {
                            reason: bye.reason,
                            retry_after_s: u64::from(bye.retry_after_s),
                        });
                    }
                    return SessionOutcome::Ended(err.to_connection_ending());
                }
                Ok(ChannelEvent::Text(bytes)) => {
                    let frame_mono = driver.mono_clock().now_ms();
                    // Check for machine resume while blocked in `recv_timeout` BEFORE acting on any buffered
                    // frame (`PR-53`, `PR-64`, `PR-146`, `TM-52`, `DF-50`).
                    if driver.take_resume_event() {
                        self.policy_engine.on_immediate_event(frame_mono);
                        match self.time_estimator.on_resume(frame_mono) {
                            ResumeOutcome::UncertainMustResync(reason) => {
                                if reason == ClockInvalidReason::UncertainResume {
                                    driver.log().record(LogEvent::UncertainResume);
                                }
                                let _ = opened.session.send_close(close::GOING_AWAY, "going away", driver.rng());
                                return SessionOutcome::Ended(ConnectionEnding::Timeout);
                            }
                            ResumeOutcome::Kept { .. } => {
                                if let Err(err) = opened.session.send_ping(b"resume", driver.rng()) {
                                    return SessionOutcome::Ended(err.to_connection_ending());
                                }
                            }
                            ResumeOutcome::NotSynchronized => {}
                        }
                    }
                    // PR-62: if two heartbeat intervals elapsed before this frame arrived, close `4408`
                    // instead of reviving a dead connection.
                    if frame_mono.saturating_sub(last_server_frame_mono_ms) >= silence_limit_ms {
                        let _ = opened.session.send_close(close::TIMEOUT, "timeout", driver.rng());
                        return SessionOutcome::Ended(ConnectionEnding::Timeout);
                    }
                    // `TM-10`, `protocol.md §16`: enforce 50/s sustained, 128 burst server-to-agent frame cap.
                    if !inbound_frame_rate.admit(frame_mono) {
                        let _ = opened.session.send_close(close::RATE_LIMITED, "rate limited", driver.rng());
                        return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::RATE_LIMITED));
                    }
                    match decode_server_frame(&bytes, &opened.effective_limits) {
                        Err(FrameError::TooLarge) => {
                            let _ = opened.session.send_close(close::TOO_LARGE, "too large", driver.rng());
                            return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::TOO_LARGE));
                        }
                        Err(FrameError::Protocol) => {
                            let _ = opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                            return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
                        }
                        Err(FrameError::UnknownType { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
                            }
                            last_server_frame_mono_ms = frame_mono;
                            if let Some(ending) = send_rate_checked_error(
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                frame_mono,
                                seq,
                                ErrorFrame::UNKNOWN_TYPE,
                                "unknown frame type",
                                driver.rng(),
                            ) {
                                return SessionOutcome::Ended(ending);
                            }
                        }
                        Err(FrameError::Invalid { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
                            }
                            last_server_frame_mono_ms = frame_mono;
                            // PR-117: never answer an `error` frame (even a malformed one) with an `error` frame.
                            if is_raw_error_frame(&bytes, opened.effective_limits.frame_bytes_to_agent) {
                                continue;
                            }
                            if let Some(ending) = send_rate_checked_error(
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                frame_mono,
                                seq,
                                ErrorFrame::INVALID,
                                "invalid frame",
                                driver.rng(),
                            ) {
                                return SessionOutcome::Ended(ending);
                            }
                        }
                        Err(FrameError::OfferRefused { seq, job_id, reason }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
                            }
                            last_server_frame_mono_ms = frame_mono;
                            // PR-74, rule 1: if this job_id is already known in the journal or spool, answer `duplicate`.
                            let known_state = self
                                .job_handler
                                .lookup_known_job(&self.store, &job_id)
                                .or_else(|| self.store.spooled_result(&job_id).map(|e| e.result.state));
                            let ack = match known_state {
                                Some(state) => JobAck::Duplicate { job_id: job_id.clone(), state },
                                None => JobAck::Refused { job_id: job_id.clone(), reason },
                            };
                            if let Err(err) = send_agent_frame(
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                None,
                                AgentFrame::JobAck(ack),
                                driver.rng(),
                            ) {
                                return SessionOutcome::Ended(err.to_connection_ending());
                            }
                            if known_state.is_some() {
                                let mut ctx = JobSessionCtx {
                                    driver,
                                    store: &mut self.store,
                                    session: opened.session.as_mut(),
                                    limits: &opened.effective_limits,
                                    send_seq: &mut send_seq,
                                    flush_states: &mut flush_states,
                                    time_estimator: &mut self.time_estimator,
                                    connection_id,
                                    has_start_grant,
                                    last_server_frame_mono_ms,
                                    silence_limit_ms,
                                    trust: &mut self.trust,
                                    policy_engine: &mut self.policy_engine,
                                    resume_ping_needed: &mut resume_ping_needed,
                                };
                                if let Err(err) = self.job_handler.on_known_offer(&job_id, None, &mut ctx) {
                                    return SessionOutcome::Ended(err.to_connection_ending());
                                }
                                if std::mem::take(&mut resume_ping_needed)
                                    && let Err(err) = opened.session.send_ping(b"resume", driver.rng())
                                {
                                    return SessionOutcome::Ended(err.to_connection_ending());
                                }
                                if let Err(err) = self.flush_spooled_results(
                                    driver,
                                    opened.session.as_mut(),
                                    &opened.effective_limits,
                                    &mut send_seq,
                                    &mut flush_states,
                                ) {
                                    return SessionOutcome::Ended(err.to_connection_ending());
                                }
                            }
                        }
                        Ok(framed) => {
                            if recv_seq.accept(framed.seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return SessionOutcome::Ended(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
                            }
                            last_server_frame_mono_ms = frame_mono;

                            // PR-122: frames of an unnegotiated feature are answered with `error` `not_allowed`.
                            if let Some(feat) = framed.frame.feature()
                                && !negotiated_features.contains(feat)
                            {
                                if let Some(ending) = send_rate_checked_error(
                                    opened.session.as_mut(),
                                    &opened.effective_limits,
                                    &mut send_seq,
                                    &mut errors_sent,
                                    frame_mono,
                                    framed.seq,
                                    ErrorFrame::NOT_ALLOWED,
                                    "feature not negotiated",
                                    driver.rng(),
                                ) {
                                    return SessionOutcome::Ended(ending);
                                }
                                continue;
                            }

                            // PR-183 to PR-185, PR-274: remote operator-initiated uninstall command on a negotiated
                            // `uninstall.v1` channel.
                            if let ServerFrame::AgentUninstall(cmd) = framed.frame {
                                let existing_same = self
                                    .pending_remote_uninstall
                                    .as_ref()
                                    .is_some_and(|existing| existing.request_id == cmd.request_id);
                                if !self.trust.allows_unsigned() {
                                    // `UP-19`, `SI-56` item 2, `PF-9`: refuse signed `agent.uninstall` while an
                                    // update is on probation, restoring, checking, or handed over without writing
                                    // `trust.cache` format 3 or persisting `removal_in_progress`.
                                    if self.updates.holds_trust() {
                                        driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
                                        driver.log().record(LogEvent::TrustRefused {
                                            what: "agent.uninstall",
                                            reason: "on_probation",
                                        });
                                        if let Some(ending) = send_rate_checked_error(
                                            opened.session.as_mut(),
                                            &opened.effective_limits,
                                            &mut send_seq,
                                            &mut errors_sent,
                                            frame_mono,
                                            framed.seq,
                                            ErrorFrame::NOT_ALLOWED,
                                            "on_probation",
                                            driver.rng(),
                                        ) {
                                            return SessionOutcome::Ended(ending);
                                        }
                                        continue;
                                    }
                                    // End any open terminals before checking `uninstall_has_to_wait` (`RT-38`),
                                    // and check `uninstall_has_to_wait()` BEFORE consuming the signed removal so
                                    // `trust.cache` is never mutated while waiting (`PF-23`, `SI-56`).
                                    self.terminals.end_all(driver, TerminalEnd::Stopping);
                                    let already_consumed = existing_same
                                        && self.pending_remote_uninstall.as_ref().is_some_and(|e| e.leave.is_some());
                                    if self.uninstall_has_to_wait() {
                                        if !already_consumed {
                                            deferred_signed_uninstall =
                                                Some((cmd.request_id, cmd.statement, framed.seq));
                                        }
                                        uninstall_waits = true;
                                        continue;
                                    }
                                    // `PR-274`, `SI-62`, `SI-117.3`: in signed-script mode, require either an
                                    // already-consumed removal retry for this `request_id` or a valid signed
                                    // `remove_agent` statement; otherwise answer `error` `not_allowed` (NEVER
                                    // `agent.uninstall_report`).
                                    if !already_consumed {
                                        let removal_res = with_own_identity(&self.store, driver, |own, driver| {
                                            self.trust.consume_signed_removal(
                                                &cmd.request_id,
                                                cmd.statement.as_ref(),
                                                own,
                                                driver,
                                                &self.time_estimator,
                                            )
                                        });
                                        let leave = match removal_res {
                                            Ok(leave) => leave,
                                            Err(refusal) => {
                                                driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
                                                driver.log().record(LogEvent::TrustRefused {
                                                    what: "agent.uninstall",
                                                    reason: refusal.reason(),
                                                });
                                                if let Some(ending) = send_rate_checked_error(
                                                    opened.session.as_mut(),
                                                    &opened.effective_limits,
                                                    &mut send_seq,
                                                    &mut errors_sent,
                                                    frame_mono,
                                                    framed.seq,
                                                    ErrorFrame::NOT_ALLOWED,
                                                    refusal.reason(),
                                                    driver.rng(),
                                                ) {
                                                    return SessionOutcome::Ended(ending);
                                                }
                                                continue;
                                            }
                                        };
                                        let report_id = match generate_report_id(driver.rng()) {
                                            Ok(id) => id,
                                            Err(_) => {
                                                return SessionOutcome::Ended(ConnectionEnding::NetworkError);
                                            }
                                        };
                                        self.pending_remote_uninstall = Some(PendingRemoteUninstall {
                                            request_id: cmd.request_id,
                                            report_id,
                                            report_sent: false,
                                            leave: Some(leave),
                                        });
                                    }
                                } else {
                                    let (report_id, report_sent, leave) = match self.pending_remote_uninstall.take() {
                                        Some(existing) if existing.request_id == cmd.request_id => {
                                            (existing.report_id, existing.report_sent, existing.leave)
                                        }
                                        _ => match generate_report_id(driver.rng()) {
                                            Ok(id) => (id, false, None),
                                            Err(_) => {
                                                return SessionOutcome::Ended(ConnectionEnding::NetworkError);
                                            }
                                        },
                                    };
                                    self.pending_remote_uninstall = Some(PendingRemoteUninstall {
                                        request_id: cmd.request_id,
                                        report_id,
                                        report_sent,
                                        leave,
                                    });
                                    // It does not wait for a terminal, and ends it (`RT-38`).
                                    self.terminals.end_all(driver, TerminalEnd::Stopping);
                                    if self.uninstall_has_to_wait() {
                                        uninstall_waits = true;
                                        continue;
                                    }
                                }
                                if let Some(outcome) = self.execute_remote_uninstall_report(
                                    driver,
                                    opened.session.as_mut(),
                                    &opened.effective_limits,
                                    &mut send_seq,
                                    &mut recv_seq,
                                ) {
                                    return outcome;
                                }
                                continue;
                            }

                            if matches!(framed.frame, ServerFrame::HeartbeatAck(_)) {
                                acknowledged_ms = Some(frame_mono);
                                self.updates.on_heartbeat_acknowledged(driver.awake_ms());
                            }
                            let Some(framed) = self.held.hold(framed, &self.updates) else { continue };
                            if let Some(ending) = self.handle_server_frame(
                                driver,
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                &mut pending_bye,
                                &mut flush_states,
                                connection_id,
                                has_start_grant,
                                has_signed_job,
                                kinds,
                                has_inventory,
                                has_policy_report,
                                has_protection_floor,
                                last_server_frame_mono_ms,
                                silence_limit_ms,
                                frame_mono,
                                &mut resume_ping_needed,
                                framed,
                            ) {
                                return SessionOutcome::Ended(ending);
                            }
                            if std::mem::take(&mut resume_ping_needed)
                                && let Err(err) = opened.session.send_ping(b"resume", driver.rng())
                            {
                                return SessionOutcome::Ended(err.to_connection_ending());
                            }
                        }
                    }
                }
            }
        }
    }

    fn execute_remote_uninstall_report(
        &mut self,
        driver: &mut dyn AgentDriver,
        session: &mut dyn ChannelSession,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
        recv_seq: &mut SeqCheck,
    ) -> Option<SessionOutcome> {
        let mut pending = self.pending_remote_uninstall.take()?;
        // `SI-62`, `SI-117`, `PR-274`: reuse the linear `UninstallLeave` minted by `consume_signed_removal` (or
        // stashed across a `MissingReceipt`), or mint one strictly while `allows_unsigned()` is `true`.
        let signed_removal_in_progress = self.trust.resume_removal_in_progress().as_ref() == Some(&pending.request_id);
        let leave = match pending.leave.take() {
            Some(existing) if pending.report_sent || signed_removal_in_progress => existing,
            _ => match self.trust.uninstall_leave() {
                Some(minted) => minted,
                None => {
                    driver.log().record(LogEvent::UnsignedRefused { what: "uninstall" });
                    return None;
                }
            },
        };
        let request_id = pending.request_id.clone();
        let report_id = pending.report_id.clone();
        let actor = driver.uninstall_actor();
        let outcome = send_report_and_wait_ack(
            driver,
            session,
            limits,
            send_seq,
            recv_seq,
            &self.time_estimator,
            SendUninstallReportArgs {
                report_id: report_id.clone(),
                source: UninstallSource::RemoteOperator,
                request_id: Some(request_id.clone()),
                mechanism: UninstallMechanism::ServiceCommand,
                actor,
                fallback_wall_ms: None,
                receipt_timeout_ms: self.config.uninstall_receipt_timeout_ms,
                poll_slice_ms: self.config.poll_slice_ms,
                stop_on_shutdown: true,
            },
        );
        let send_failed = matches!(
            &outcome,
            UninstallReportOutcome::MissingReceipt { reason: UninstallMissingReceiptReason::SendFailed, .. }
        );
        pending.report_sent |= !send_failed;
        match outcome {
            UninstallReportOutcome::Confirmed { report_id, .. } => {
                driver.processes().kill_all();
                match driver.begin_remote_uninstall(&request_id, leave) {
                    LocalUninstallAction::Initiated => {
                        driver.log().record(LogEvent::RemoteUninstallInitiated {
                            request_id: request_id.clone(),
                            report_id: report_id.clone(),
                        });
                    }
                    LocalUninstallAction::NotSupported | LocalUninstallAction::Failed(_) => {
                        driver.log().record(LogEvent::RemoteUninstallFailed {
                            request_id: request_id.clone(),
                            report_id: report_id.clone(),
                        });
                    }
                }
                Some(SessionOutcome::RemoteUninstalled { request_id, report_id })
            }
            UninstallReportOutcome::Rejected { .. } => {
                drop(leave);
                None
            }
            UninstallReportOutcome::MissingReceipt { reason, .. } => {
                if !self.trust.allows_unsigned() && !signed_removal_in_progress {
                    // `SI-62`: a removal from before the PC joined is told once more, and then it is over.
                    drop(leave);
                } else if send_failed && !signed_removal_in_progress {
                    // `SI-117`: drop the freshly minted token immediately when nothing left the wire.
                    drop(leave);
                    self.pending_remote_uninstall = Some(pending);
                } else {
                    // Report left the wire without an ack, or signed removal is already durable in `trust.cache`:
                    // stash the linear token inside `PendingRemoteUninstall` for reconnect retry (`SI-62`, `SI-117`,
                    // `PR-274`).
                    pending.leave = Some(leave);
                    self.pending_remote_uninstall = Some(pending);
                }
                let ending = match reason {
                    UninstallMissingReceiptReason::ConnectFailed(e) => e,
                    UninstallMissingReceiptReason::ClosedBeforeAck(Some(code)) => ConnectionEnding::CloseCode(code),
                    UninstallMissingReceiptReason::ClosedBeforeAck(None) => ConnectionEnding::CloseCode(1006),
                    UninstallMissingReceiptReason::ProtocolError => ConnectionEnding::CloseCode(close::PROTOCOL_ERROR),
                    UninstallMissingReceiptReason::ShutdownRequested => ConnectionEnding::CloseCode(close::GOING_AWAY),
                    UninstallMissingReceiptReason::TimedOut
                    | UninstallMissingReceiptReason::SendFailed
                    | UninstallMissingReceiptReason::ServerError => ConnectionEnding::Timeout,
                };
                Some(SessionOutcome::Ended(ending))
            }
            UninstallReportOutcome::UnsupportedByServer | UninstallReportOutcome::NotEnrolled => {
                drop(leave);
                None
            }
        }
    }

    #[expect(clippy::too_many_arguments, reason = "internal session frame dispatch sharing loop state")]
    fn handle_server_frame(
        &mut self,
        driver: &mut dyn AgentDriver,
        session: &mut dyn ChannelSession,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
        errors_sent: &mut VecDeque<u64>,
        pending_bye: &mut Option<Bye>,
        flush_states: &mut BTreeMap<Id, JobFlushState>,
        connection_id: u64,
        has_start_grant: bool,
        has_signed_job: bool,
        kinds: Requests,
        has_inventory: bool,
        has_policy_report: bool,
        has_protection_floor: bool,
        last_server_frame_mono_ms: u64,
        silence_limit_ms: u64,
        frame_mono_ms: u64,
        resume_ping_needed: &mut bool,
        framed: Framed<ServerFrame>,
    ) -> Option<ConnectionEnding> {
        match framed.frame {
            ServerFrame::TerminalOpen(_)
            | ServerFrame::TerminalInput(_)
            | ServerFrame::TerminalResize(_)
            | ServerFrame::TerminalLease(_)
            | ServerFrame::TerminalClose(_) => {
                let facts = OpeningFacts {
                    stopping: driver.is_shutdown_requested() || self.pending_remote_uninstall.is_some(),
                    machine_busy: self.machine_is_held(),
                };
                let leave = self.trust.terminal_leave();
                let mut ctx =
                    TerminalSessionCtx { driver, session, limits, send_seq, time_estimator: &self.time_estimator };
                let done = self.terminals.on_frame(&mut ctx, facts, leave, framed, frame_mono_ms);
                done.err().map(|err| err.to_connection_ending())
            }
            ServerFrame::HeartbeatAck(ack) => {
                match self.time_estimator.on_heartbeat_ack(ack.server_time_ms, frame_mono_ms) {
                    HeartbeatTimeOutcome::Advanced { .. } | HeartbeatTimeOutcome::HeldNonDecreasing { .. } => {
                        self.inventory_engine.on_heartbeat(self.time_estimator);
                        None
                    }
                    HeartbeatTimeOutcome::BackwardJump { delta_ms, .. } => {
                        driver.log().record(LogEvent::ClockBackwardJump { delta_ms });
                        let _ = session.send_close(close::GOING_AWAY, "going away", driver.rng());
                        Some(ConnectionEnding::ClockBackwardJump)
                    }
                    HeartbeatTimeOutcome::MustResync(_) => {
                        let _ = session.send_close(close::GOING_AWAY, "going away", driver.rng());
                        Some(ConnectionEnding::ClockBackwardJump)
                    }
                }
            }
            ServerFrame::PolicySet(policy_set) => {
                let supported = driver.policy_schemas();
                let max_bytes = usize::try_from(limits.policy_bytes).unwrap_or(ownrmm_proto::limits::POLICY_BYTES);
                match validate_policy_set(&policy_set, self.store.identity().device_id(), &supported, max_bytes) {
                    Err(reason) => {
                        driver.log().record(LogEvent::PolicyRefused { sha256: policy_set.sha256, reason });
                        let ack = PolicyAck::rejected(policy_set.sha256, reason);
                        send_agent_frame(session, limits, send_seq, None, AgentFrame::PolicyAck(ack), driver.rng())
                            .err()
                            .map(|e| e.to_connection_ending())
                    }
                    Ok(verified) => {
                        let sha256 = verified.sha256;
                        let version = verified.version;
                        let is_dup = self.store.policy().is_some_and(|cur| cur.sha256 == sha256)
                            && !self.policy_engine.is_corrupt_cache_report_pending();
                        // PR-94, P2.4: a duplicate `policy.set` carrying the exact verified `sha256` already
                        // persisted locally (and no per-PC `statement`) causes no repeated cache write and no
                        // repeated enforcement cycle; still acknowledge idempotently so the server updates
                        // `reported_policy_sha256`. When `statement` is present (`PF-26`), always judge & commit.
                        if is_dup && policy_set.statement.is_none() {
                            let ack = PolicyAck::accepted(sha256);
                            return send_agent_frame(
                                session,
                                limits,
                                send_seq,
                                None,
                                AgentFrame::PolicyAck(ack),
                                driver.rng(),
                            )
                            .err()
                            .map(|e| e.to_connection_ending());
                        }
                        // `PF-2`–`PF-7`, `PF-14`, `PF-26`, `PR-270.4`, `PR-272`, `PR-273`: judge against the
                        // protection floor and commit ledger + new floor in `trust.cache` BEFORE `save_policy`.
                        let floor_res = with_own_identity(&self.store, driver, |own, driver| {
                            self.trust.judge_and_commit_policy(
                                &verified.compiled,
                                policy_set.statement.as_ref(),
                                own,
                                driver,
                                &self.time_estimator,
                            )
                        });
                        let floor_accepted = match floor_res {
                            Ok(accepted) => {
                                self.policy_engine.set_floor_active(self.trust.is_floor_engaged());
                                accepted
                            }
                            Err(refusal) => {
                                if !refusal.weakened_settings.is_empty() || refusal.weakened_count > 0 {
                                    driver.log_policy_refusal(&refusal.weakened_settings, refusal.weakened_count);
                                }
                                if self.store.policy().is_none() && self.trust.is_floor_engaged() {
                                    // `PF-3`: fresh enrollment refusing a policy holds Defender to its floor.
                                    self.policy_engine.on_floor_refused_without_policy(frame_mono_ms);
                                }
                                let (log_reason, ack) = if has_protection_floor {
                                    (
                                        PolicyRefusal::BelowFloor,
                                        PolicyAck::below_floor(
                                            sha256,
                                            refusal.weakened_settings,
                                            Some(refusal.weakened_count),
                                            refusal.check,
                                            refusal.detail,
                                        ),
                                    )
                                } else {
                                    // `PR-270` item 4: degrade cleanly when server did not negotiate the feature.
                                    (PolicyRefusal::Invalid, PolicyAck::rejected(sha256, PolicyRefusal::Invalid))
                                };
                                driver.log().record(LogEvent::PolicyRefused { sha256, reason: log_reason });
                                return send_agent_frame(
                                    session,
                                    limits,
                                    send_seq,
                                    None,
                                    AgentFrame::PolicyAck(ack),
                                    driver.rng(),
                                )
                                .err()
                                .map(|e| e.to_connection_ending());
                            }
                        };
                        if is_dup {
                            if floor_accepted.is_some_and(|a| !a.raised.is_empty()) {
                                self.policy_engine.on_immediate_event(frame_mono_ms);
                            }
                            let ack = PolicyAck::accepted(sha256);
                            return send_agent_frame(
                                session,
                                limits,
                                send_seq,
                                None,
                                AgentFrame::PolicyAck(ack),
                                driver.rng(),
                            )
                            .err()
                            .map(|e| e.to_connection_ending());
                        }
                        let save_res = if let Some(policy_cache) = driver.policy_cache() {
                            self.store.save_policy_with_custody(policy_cache, verified, driver.rng())
                        } else {
                            let fallback = StoragePolicyCache(driver.storage());
                            self.store.save_policy_with_custody(&fallback, verified, driver.rng())
                        };
                        match save_res {
                            Ok(()) => {
                                driver.log().record(LogEvent::PolicyAccepted { sha256, version });
                                // Schedule immediate enforcement of the newly verified policy (`PR-94`, `DF-50`).
                                self.policy_engine.on_policy_accepted(frame_mono_ms);
                                let ack = PolicyAck::accepted(sha256);
                                send_agent_frame(
                                    session,
                                    limits,
                                    send_seq,
                                    None,
                                    AgentFrame::PolicyAck(ack),
                                    driver.rng(),
                                )
                                .err()
                                .map(|e| e.to_connection_ending())
                            }
                            Err(err) => {
                                // TM-19, PR-94, PR-95: cache write failed; keep last verified policy intact and
                                // return `error` `internal` (neither false `accepted: true` nor permanent refusal).
                                if let StoreError::Storage(se) = err {
                                    driver.log().record(LogEvent::StoreFailure { area: "policy", error: se });
                                }
                                send_rate_checked_error(
                                    session,
                                    limits,
                                    send_seq,
                                    errors_sent,
                                    frame_mono_ms,
                                    framed.seq,
                                    ErrorFrame::INTERNAL,
                                    "policy cache write failed",
                                    driver.rng(),
                                )
                            }
                        }
                    }
                }
            }
            ServerFrame::JobOffer(offer) => {
                let reminder_received = match &offer {
                    JobOffer::Reminder(rem) => Some(rem.received),
                    JobOffer::Full(_) | JobOffer::Signed(_) | JobOffer::Install(_) | JobOffer::Restart(_) => None,
                };
                let (ack, is_known_dup) =
                    self.evaluate_job_offer(driver, offer, limits, has_start_grant, kinds, frame_mono_ms, flush_states);
                let ack = if has_signed_job { ack } else { without_the_feature(ack) };
                let job_id_for_known = match &ack {
                    JobAck::Duplicate { job_id, .. } if is_known_dup => Some(job_id.clone()),
                    _ => None,
                };
                if let Err(err) =
                    send_agent_frame(session, limits, send_seq, None, AgentFrame::JobAck(ack), driver.rng())
                {
                    return Some(err.to_connection_ending());
                }
                if let Some(known_id) = job_id_for_known {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) = self.job_handler.on_known_offer(&known_id, reminder_received, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::JobOutputAck(output_ack) => {
                {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) =
                        self.job_handler.on_job_output_ack(&output_ack.job_id, output_ack.received, &mut ctx)
                    {
                        return Some(err.to_connection_ending());
                    }
                }
                if let Some(spooled) = self.store.spooled_result(&output_ack.job_id) {
                    let kept = spooled.result.output_kept_bytes;
                    let st = flush_states.entry(output_ack.job_id.clone()).or_default();
                    let clamped = output_ack.received.min(kept);
                    let matched_boundary = st.in_flight_ends.iter().any(|&end| end == clamped);
                    while let Some(&front) = st.in_flight_ends.front() {
                        if front <= clamped {
                            let _ = st.in_flight_ends.pop_front();
                        } else {
                            break;
                        }
                    }
                    if clamped > st.acked_offset {
                        st.acked_offset = clamped;
                    }
                    if st.acked_offset > st.sent_offset {
                        st.sent_offset = st.acked_offset;
                    } else if clamped < st.sent_offset && !matched_boundary {
                        // PR-87: server rejected an overlapping lower-offset piece and replied with its
                        // current total; rewind `sent_offset` to `clamped` so the missing tail retransmits.
                        st.sent_offset = clamped;
                        st.in_flight_ends.clear();
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::JobResultAck(job_ref) => {
                match self.store.acknowledge_result(driver.storage(), &job_ref.job_id, driver.rng()) {
                    Ok(_) => {
                        flush_states.remove(&job_ref.job_id);
                    }
                    Err(StoreError::Storage(se)) => {
                        driver.log().record(LogEvent::StoreFailure { area: "spool", error: se });
                    }
                    Err(_) => {}
                }
                let server_now_ms = self.time_estimator.estimate_ms(frame_mono_ms);
                self.job_handler.on_job_result_ack(&job_ref.job_id, server_now_ms, driver, &mut self.store);
                None
            }
            ServerFrame::JobCancel(job_ref) => {
                {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) = self.job_handler.on_job_cancel(&job_ref.job_id, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::JobStartGrant(grant) => {
                {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) = self.job_handler.on_job_start_grant(grant, framed.re, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::JobStartRefusal(refusal) => {
                {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) = self.job_handler.on_job_start_refusal(refusal, framed.re, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::UpdateOffer(offer) => {
                let own = Own { version: self.config.agent_version, trusted: &self.config.release_keys };
                self.updates.on_offer(&offer.manifest, own, driver);
                self.flush_update_reports(driver, session, limits, send_seq).err().map(|e| e.to_connection_ending())
            }
            ServerFrame::Bye(bye) => {
                *pending_bye = Some(bye);
                None
            }
            ServerFrame::Error(err) => {
                // PR-117: an `error` frame is never answered with an `error` frame.
                // PR-154: `not_allowed` matching a bound `job.start_request` is treated as `ended`.
                let code = err.code.clone();
                driver.log().record(LogEvent::ServerError { code: err.code, re: framed.re });
                self.inventory_engine.on_server_error(framed.re, frame_mono_ms);
                self.policy_engine.on_server_error(driver, &mut self.store, &code, framed.re, frame_mono_ms);
                self.event_log_engine.on_server_error(&code, framed.re);
                self.remote_access_engine.on_server_error(&code, framed.re);
                self.backup_engine.on_server_error(&code, framed.re);
                self.patch_engine.on_server_error(driver, &code, framed.re);
                {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    if let Err(err) = self.job_handler.on_server_error(&code, framed.re, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::InventoryAck(ack) => {
                let mut inv_ctx = InventorySessionCtx {
                    driver,
                    store: &mut self.store,
                    session,
                    limits,
                    send_seq,
                    time_estimator: &self.time_estimator,
                    has_inventory,
                    collect_interval_ms: self.config.inventory_collect_interval_ms,
                    full_refresh_interval_ms: self.config.inventory_full_refresh_interval_ms,
                    ack_timeout_ms: self.config.inventory_ack_timeout_ms,
                };
                self.inventory_engine
                    .on_inventory_ack(&mut inv_ctx, ack, framed.re, frame_mono_ms)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::PolicyReportAck(ack) => {
                let mut pol_ctx = PolicySessionCtx {
                    driver,
                    store: &mut self.store,
                    session,
                    limits,
                    send_seq,
                    time_estimator: &self.time_estimator,
                    has_policy_report,
                    ack_timeout_ms: self.config.policy_report_ack_timeout_ms,
                };
                self.policy_engine
                    .on_policy_report_ack(&mut pol_ctx, ack, framed.re, frame_mono_ms)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::EventLogReportAck(ack) => {
                self.event_log_engine.on_report_ack(&ack, framed.re);
                None
            }
            ServerFrame::RemoteAccessReportAck(ack) => {
                self.remote_access_engine.on_report_ack(&ack, framed.re);
                None
            }
            ServerFrame::BackupReportAck(ack) => {
                self.backup_engine.on_report_ack(&ack);
                None
            }
            ServerFrame::PatchReportAck(ack) => {
                self.patch_engine.on_report_ack(driver, &self.time_estimator, &ack, frame_mono_ms);
                None
            }
            frame @ (ServerFrame::TrustKeys(_)
            | ServerFrame::TrustChange(_)
            | ServerFrame::TrustWithdraw(_)
            | ServerFrame::TrustExceptions(_)) => {
                let (ack, withdrawn) = self.take_trust_frame(driver, frame);
                if let Err(err) = send_agent_frame(
                    session,
                    limits,
                    send_seq,
                    Some(framed.seq),
                    AgentFrame::TrustAck(ack),
                    driver.rng(),
                ) {
                    return Some(err.to_connection_ending());
                }
                for job_id in withdrawn {
                    let mut ctx = JobSessionCtx {
                        driver,
                        store: &mut self.store,
                        session,
                        limits,
                        send_seq,
                        flush_states,
                        time_estimator: &mut self.time_estimator,
                        connection_id,
                        has_start_grant,
                        last_server_frame_mono_ms,
                        silence_limit_ms,
                        trust: &mut self.trust,
                        policy_engine: &mut self.policy_engine,
                        resume_ping_needed,
                    };
                    // `SI-63`: whatever has that identifier ends as a cancelled job does.
                    if let Err(err) = self.job_handler.on_job_cancel(&job_id, &mut ctx) {
                        return Some(err.to_connection_ending());
                    }
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            // `AgentUninstall` is handled directly in `run_authenticated_session` above.
            ServerFrame::AgentUninstall(_) | ServerFrame::AgentUninstallAck(_) => None,
        }
    }

    /// The same questions in the same order for a request to install updates or to restart (`PR-74`, `PR-230`, `PR-231`,
    /// `PR-300`). Nothing is judged here: that is for the moment in which it would do something (`WU-141`, `WU-172`).
    fn evaluate_request(
        &mut self,
        driver: &mut dyn AgentDriver,
        offer: Requested,
        limits: &EffectiveLimits,
        is_in_force: bool,
        frame_mono_ms: u64,
        flush_states: &mut BTreeMap<Id, JobFlushState>,
    ) -> (JobAck, bool) {
        let job_id = match &offer {
            Requested::Install(offer) => offer.job_id.clone(),
            Requested::Restart(offer) => offer.job_id.clone(),
        };
        if let Some(state) = self.job_handler.lookup_known_job(&self.store, &job_id) {
            return (JobAck::Duplicate { job_id, state }, true);
        }
        // The journal can be lost while the result still waits (`PR-74`, rule 1).
        if let Some(entry) = self.store.spooled_result(&job_id) {
            let state = entry.result.state;
            flush_states.entry(job_id.clone()).or_default().result_sent = false;
            return (JobAck::Duplicate { job_id, state }, false);
        }
        let refused = |reason| (JobAck::Refused { job_id: job_id.clone(), reason }, false);
        if !is_in_force || driver.patch_backend().is_none() {
            return refused(AckReason::Unsupported);
        }
        // PR-53, PR-146: without an idea of the server's time no work is taken.
        let Some(server_now_ms) = self.time_estimator.estimate_ms(frame_mono_ms) else {
            return refused(AckReason::Busy);
        };
        let times = match &offer {
            Requested::Install(offer) => offer.check_times(server_now_ms),
            Requested::Restart(offer) => offer.check_times(server_now_ms),
        };
        if let Err(reason) = times {
            return refused(reason);
        }
        // `UP-12`, `UP-19`: as for a script. At `committed` it is taken and does not ask for its start (`WU-144`): a refusal
        // would hold the scripts behind it up as well.
        if self.updates.holds_work() {
            return refused(AckReason::Busy);
        }
        let (handler, store) = (&mut self.job_handler, &mut self.store);
        let ack = match offer {
            Requested::Install(offer) => handler.on_install_offer(offer, server_now_ms, limits, driver, store),
            Requested::Restart(offer) => handler.on_restart_offer(offer, server_now_ms, limits, driver, store),
        };
        (ack, false)
    }

    #[expect(clippy::too_many_arguments, reason = "what the connection carries, beside the offer")]
    fn evaluate_job_offer(
        &mut self,
        driver: &mut dyn AgentDriver,
        offer: JobOffer,
        limits: &EffectiveLimits,
        has_start_grant: bool,
        kinds: Requests,
        frame_mono_ms: u64,
        flush_states: &mut BTreeMap<Id, JobFlushState>,
    ) -> (JobAck, bool) {
        let (full, signature) = match offer {
            JobOffer::Install(offer) => {
                return self.evaluate_request(
                    driver,
                    Requested::Install(*offer),
                    limits,
                    has_start_grant && kinds.installs,
                    frame_mono_ms,
                    flush_states,
                );
            }
            JobOffer::Restart(offer) => {
                return self.evaluate_request(
                    driver,
                    Requested::Restart(*offer),
                    limits,
                    has_start_grant && kinds.restarts,
                    frame_mono_ms,
                    flush_states,
                );
            }
            JobOffer::Full(full) => (*full, None),
            JobOffer::Signed(signed) => (signed.offer, Some(signed.signature)),
            JobOffer::Reminder(rem) => {
                return if let Some(state) = self.job_handler.lookup_known_job(&self.store, &rem.job_id) {
                    (JobAck::Duplicate { job_id: rem.job_id, state }, true)
                } else if let Some(entry) = self.store.spooled_result(&rem.job_id) {
                    let kept = entry.result.output_kept_bytes;
                    let acked = rem.received.min(kept);
                    flush_states.insert(
                        rem.job_id.clone(),
                        JobFlushState {
                            sent_offset: acked,
                            acked_offset: acked,
                            result_sent: false,
                            in_flight_ends: VecDeque::new(),
                            read_retry_after_mono_ms: None,
                        },
                    );
                    (JobAck::Duplicate { job_id: rem.job_id, state: entry.result.state }, false)
                } else {
                    (JobAck::Refused { job_id: rem.job_id, reason: AckReason::Unknown }, false)
                };
            }
        };
        // PR-74, rule 1: known job in journal or spool returns duplicate and triggers result resend.
        if let Some(state) = self.job_handler.lookup_known_job(&self.store, &full.job_id) {
            return (JobAck::Duplicate { job_id: full.job_id, state }, true);
        }
        if let Some(entry) = self.store.spooled_result(&full.job_id) {
            flush_states.entry(full.job_id.clone()).or_default().result_sent = false;
            return (JobAck::Duplicate { job_id: full.job_id, state: entry.result.state }, false);
        }

        // PR-74, rule 3: ending reasons (`expired`, `unsupported`, `invalid`) ALWAYS precede queueing reasons (`busy`,
        // `journal_full`). Check clock-free ending reasons before checking clock availability.
        // PR-149: no full offer accepted unless `job.start-grant` is negotiated.
        if !has_start_grant {
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Unsupported }, false);
        }
        let os_family = driver.os_info().family;
        if let Err(reason) = full.script.check_for(os_family) {
            return (JobAck::Refused { job_id: full.job_id, reason }, false);
        }
        if has_reserved_env(&full.script.env, driver.reserved_env_names(), os_family == OsFamily::Windows) {
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Invalid }, false);
        }
        if !driver.supports_interpreter(full.script.interpreter) {
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Unsupported }, false);
        }
        let server_now_ms = self.time_estimator.estimate_ms(frame_mono_ms);
        if let Some(server_now_ms) = server_now_ms
            && let Err(reason) = full.check_times(server_now_ms)
        {
            return (JobAck::Refused { job_id: full.job_id, reason }, false);
        }

        // F012: before judging or accepting an offer, flush any pending orphan `params.bin` withdrawals;
        // if this job ID's orphan `params.bin` is still transiently unreadable, refuse `Busy` so the new
        // offer cannot overwrite it before its prior statement is withdrawn.
        if !self.pending_orphan_withdrawals.is_empty() {
            self.retry_orphan_withdrawals(driver, frame_mono_ms, true);
            if self.pending_orphan_withdrawals.contains(&full.job_id) {
                return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Busy }, false);
            }
        }

        // `SI-29`, `SI-67`: in signed-script mode an operator signed exactly this, or it goes no further.
        let asked = Asked {
            offer: &full,
            statement: signature.as_ref().map(|signature| &signature.statement),
            salt: signature.as_ref().and_then(|signature| signature.salt.as_ref()),
            accepted: None,
        };
        let judged = with_own_identity(&self.store, driver, |own, driver| {
            self.trust.judge(&asked, None, own, driver, &self.time_estimator)
        });
        let takes_back = match judged {
            Ok(takes_back) => takes_back,
            Err(refusal) => {
                driver.log().record(LogEvent::TrustRefused { what: "script", reason: refusal.reason() });
                let passes = refusal.outcome().is_none();
                return (JobAck::Unauthorized { job_id: full.job_id, passes, check: refusal.into() }, false);
            }
        };
        let signed = signature.map(|signature| KeptSignature { signature, takes_back });

        // PR-53, PR-146: without a valid server-time estimate, refuse to start or accept work.
        let Some(server_now_ms) = server_now_ms else {
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Busy }, false);
        };

        // PR-76, PR-140: enforce maximum held unfinished jobs (`Busy`) before spool-capacity checks (`JournalFull`), so a
        // full held-job window is retried on next result instead of waiting 5 min.
        let active_count = self.job_handler.active_job_count(&self.store);
        let max_held = usize::try_from(limits.jobs_held).unwrap_or(4).min(4);
        // `UP-12`, `UP-19`: from the quiet moment before an update until it is over no job is taken.
        if active_count >= max_held || self.updates.holds_work() {
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::Busy }, false);
        }

        // P1.5c backpressure: reserve worst-case metadata + capped output bytes so the agent rejects new work BEFORE it
        // could ever need to discard any unacknowledged result!
        let output_cap = usize::try_from(full.output_cap_bytes.min(limits.output_cap_bytes)).unwrap_or(usize::MAX);
        let required_bytes = MIN_RESULT_RESERVATION_BYTES.saturating_add(output_cap);
        let active_bytes = self.job_handler.active_reserved_bytes(&self.store);
        if !self.store.can_accept_new_work_with_reserved(active_count, active_bytes, required_bytes) {
            driver
                .log()
                .record(LogEvent::SpoolFull { entries: self.store.spool_len(), bytes: self.store.spool_bytes() });
            return (JobAck::Refused { job_id: full.job_id, reason: AckReason::JournalFull }, false);
        }

        (self.job_handler.on_offer_checked(full, signed, server_now_ms, limits, driver, &mut self.store), false)
    }

    fn flush_spooled_results(
        &self,
        driver: &dyn AgentDriver,
        session: &mut dyn ChannelSession,
        limits: &EffectiveLimits,
        send_seq: &mut u64,
        flush_states: &mut BTreeMap<Id, JobFlushState>,
    ) -> Result<(), TransportError> {
        let piece_cap = usize::try_from(limits.output_piece_bytes).unwrap_or(16_384).max(1);
        let window_cap = limits.output_window_bytes.max(1);
        let mono_now = driver.mono_clock().now_ms();

        let entries: Vec<_> = self.store.spooled_results_fifo().into_iter().cloned().collect();
        for entry in entries {
            let job_id = &entry.result.job_id;
            let state = flush_states.entry(job_id.clone()).or_default();
            let kept = entry.result.output_kept_bytes;

            if kept > 0 && state.acked_offset < kept {
                if state.read_retry_after_mono_ms.is_some_and(|retry_at| mono_now < retry_at) {
                    continue;
                }
                match self.store.read_spooled_output(driver.storage(), job_id) {
                    Ok(chunks) => {
                        state.read_retry_after_mono_ms = None;
                        send_output_window(
                            session,
                            limits,
                            send_seq,
                            job_id,
                            &chunks,
                            state,
                            piece_cap,
                            window_cap,
                            driver.rng(),
                        )?;
                    }
                    Err(err) if err.is_permanent_output_read_error() => {
                        state.read_retry_after_mono_ms = None;
                        // PR-148: if spool file is permanently missing/corrupt/mismatched, waive output
                        // precondition so result still reaches the server.
                        state.acked_offset = kept;
                        state.sent_offset = kept;
                    }
                    Err(StoreError::Storage(se)) => {
                        // F606: transient read failure must NOT mark output delivered; log, keep state
                        // unchanged, and retry after bounded backoff (`PR-85`, `PR-129`).
                        driver.log().record(LogEvent::StoreFailure { area: "spool", error: se });
                        state.read_retry_after_mono_ms = Some(mono_now.saturating_add(SPOOL_READ_RETRY_MS));
                        continue;
                    }
                    Err(_) => {
                        state.read_retry_after_mono_ms = Some(mono_now.saturating_add(SPOOL_READ_RETRY_MS));
                        continue;
                    }
                }
            }

            if state.acked_offset >= kept && !state.result_sent {
                send_agent_frame(session, limits, send_seq, None, AgentFrame::JobResult(entry.result), driver.rng())?;
                state.result_sent = true;
            }
        }
        Ok(())
    }

    fn build_hello(&self, driver: &dyn AgentDriver) -> Hello {
        Hello {
            hostname: driver.hostname(),
            os: driver.os_info(),
            agent: AgentInfo { version: self.config.agent_version, target: driver.agent_target() },
            timezone: driver.timezone(),
            boot_time_ms: driver.boot_time_ms(),
            policy_sha256: self.store.policy_sha256(),
            policy_schemas: driver.policy_schemas(),
            journal_id: self.store.journal_id().clone(),
            capabilities: driver.capabilities(),
            features: self.config.features.clone(),
        }
    }

    fn build_heartbeat(&self, driver: &dyn AgentDriver, limits: &EffectiveLimits, seq: u64) -> Heartbeat {
        const MAX_JSON_U64: u64 = MAX_INT as u64;
        let t = driver.telemetry();
        let mem_total_kib = t.mem_total_kib.min(MAX_JSON_U64);
        let mem_used_kib = t.mem_used_kib.min(mem_total_kib);
        let mut disks: Vec<Disk> = t
            .disks
            .into_iter()
            .filter(|d| !d.mount.is_empty() && d.mount.len() <= 128)
            .map(|mut d| {
                d.total_kib = d.total_kib.min(MAX_JSON_U64);
                d.free_kib = d.free_kib.min(d.total_kib);
                d
            })
            .collect();
        // H01-04: keep drive roots ahead of deep folder mounts while preserving relative order, then
        // trim trailing disks until the encoded frame fits within `limits.heartbeat_bytes` (`PR-59`, `PR-60`).
        disks.sort_by_key(|d| !is_drive_root_mount(&d.mount));
        disks.truncate(16);

        let mut hb = Heartbeat {
            time_ms: driver.wall_clock().unix_ms().min(MAX_JSON_U64),
            uptime_s: t.uptime_s.min(MAX_JSON_U64),
            cpu_permille: t.cpu_permille.min(1000),
            mem_total_kib,
            mem_used_kib,
            disks,
            policy_sha256: self.store.policy_sha256(),
            pending_reboot: t.pending_reboot,
            jobs_running: self.job_handler.jobs_running(),
        };
        while !hb.disks.is_empty()
            && (Framed { seq, re: None, frame: AgentFrame::Heartbeat(hb.clone()) }).encode(limits).is_err()
        {
            let _ = hb.disks.pop();
        }
        hb
    }
}

/// Bounded retry backoff for transient `output.spool` read errors (`F606`).
const SPOOL_READ_RETRY_MS: u64 = 5_000;
/// Bounded retry backoff for transiently unreadable orphan `params.bin` files after journal loss (`F012`).
const ORPHAN_WITHDRAWAL_RETRY_MS: u64 = 30_000;

/// Returns `true` for an ordinary drive root (`C:\`, `D:/`, `C:`, `/`) as opposed to a deep folder mount.
fn is_drive_root_mount(mount: &str) -> bool {
    if mount == "/" {
        return true;
    }
    let b = mount.as_bytes();
    (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':')
        || (b.len() == 3 && b[0].is_ascii_alphabetic() && b[1] == b':' && (b[2] == b'\\' || b[2] == b'/'))
}

fn load_or_finish_active_key(
    driver: &dyn AgentDriver,
    expected_public_key: &[u8; 32],
) -> Result<Option<[u8; 32]>, crate::os::StorageError> {
    if let Some(active_seed) = driver.keys().load_seed(KeySlot::Active)? {
        let key = SigningKey::from_seed(KeyFamily::Device, &active_seed);
        if key.public_key().to_bytes() == *expected_public_key {
            return Ok(Some(active_seed));
        }
    }
    // Crash-safe two-phase promotion recovery: if identity.cache committed before Active key was written,
    // KeySlot::Pending still holds the matching seed. Complete the promotion now.
    if let Some(pending_seed) = driver.keys().load_seed(KeySlot::Pending)? {
        let key = SigningKey::from_seed(KeyFamily::Device, &pending_seed);
        if key.public_key().to_bytes() == *expected_public_key {
            driver.keys().store_seed(KeySlot::Active, &pending_seed)?;
            let _ = driver.keys().erase_seed(KeySlot::Pending);
            return Ok(Some(pending_seed));
        }
    }
    Ok(None)
}

fn is_raw_error_frame(bytes: &[u8], max_len: u64) -> bool {
    let cap = usize::try_from(max_len).unwrap_or(usize::MAX);
    matches!(
        ownrmm_proto::json::parse(bytes, cap),
        Ok(ownrmm_proto::json::Value::Object(map))
            if matches!(map.get("t"), Some(ownrmm_proto::json::Value::Str(t)) if t == "error")
    )
}

fn has_reserved_env(env: &BTreeMap<String, String>, reserved: &[&str], case_insensitive: bool) -> bool {
    for key in env.keys() {
        if ownrmm_proto::job::is_reserved_env_name(key) {
            return true;
        }
        for &res in reserved {
            let clash = if case_insensitive { key.eq_ignore_ascii_case(res) } else { key == res };
            if clash {
                return true;
            }
        }
    }
    false
}

fn schedule_first_heartbeat(mono_now: u64, interval_s: u32, probation: bool, rng: &dyn RandomSource) -> u64 {
    if probation {
        return mono_now;
    }
    let interval_ms = u64::from(interval_s).saturating_mul(1_000).max(1);
    let delay = rng.uniform_u64(1, interval_ms).unwrap_or(interval_ms / 2);
    mono_now.saturating_add(delay)
}

fn schedule_next_heartbeat(mono_now: u64, interval_s: u32, rng: &dyn RandomSource) -> u64 {
    let interval_ms = u64::from(interval_s).saturating_mul(1_000).max(1);
    let jitter = interval_ms / 10;
    let min_ms = interval_ms.saturating_sub(jitter).max(1);
    let max_ms = interval_ms.saturating_add(jitter);
    let delay = rng.uniform_u64(min_ms, max_ms).unwrap_or(interval_ms);
    mono_now.saturating_add(delay)
}

pub(crate) fn send_agent_frame(
    session: &mut dyn ChannelSession,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    re: Option<u64>,
    frame: AgentFrame,
    rng: &dyn RandomSource,
) -> Result<(), TransportError> {
    let seq = *send_seq;
    let encoded = Framed { seq, re, frame }.encode(limits).map_err(|_| TransportError::ProtocolEncode)?;
    session.send_text(&encoded, rng)?;
    *send_seq = seq.saturating_add(1);
    Ok(())
}

#[expect(clippy::too_many_arguments, reason = "sends bounded error frame with 10/min rate check")]
fn send_rate_checked_error(
    session: &mut dyn ChannelSession,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    errors_sent: &mut VecDeque<u64>,
    now_mono_ms: u64,
    re_seq: u64,
    code: &str,
    message: &str,
    rng: &dyn RandomSource,
) -> Option<ConnectionEnding> {
    while let Some(&oldest) = errors_sent.front() {
        if now_mono_ms.saturating_sub(oldest) >= ERROR_WINDOW_MS {
            let _ = errors_sent.pop_front();
        } else {
            break;
        }
    }
    if errors_sent.len() >= MAX_ERRORS_PER_MINUTE {
        let _ = session.send_close(close::PROTOCOL_ERROR, "protocol error", rng);
        return Some(ConnectionEnding::CloseCode(close::PROTOCOL_ERROR));
    }
    errors_sent.push_back(now_mono_ms);
    let err_frame = ErrorFrame { code: code.to_owned(), message: message.to_owned() };
    send_agent_frame(session, limits, send_seq, Some(re_seq), AgentFrame::Error(err_frame), rng)
        .err()
        .map(|e| e.to_connection_ending())
}

#[expect(clippy::too_many_arguments, reason = "streams bounded PR-86/PR-88 output pieces from spool")]
fn send_output_window(
    session: &mut dyn ChannelSession,
    limits: &EffectiveLimits,
    send_seq: &mut u64,
    job_id: &Id,
    chunks: &[crate::store::SpooledOutputChunk],
    state: &mut JobFlushState,
    piece_cap: usize,
    window_cap: u64,
    rng: &dyn RandomSource,
) -> Result<(), TransportError> {
    let mut cursor: u64 = 0;
    for chunk in chunks {
        let chunk_len = chunk.data.len() as u64;
        let chunk_end = cursor.saturating_add(chunk_len);
        if chunk_end <= state.sent_offset {
            cursor = chunk_end;
            continue;
        }
        let mut local_start = usize::try_from(state.sent_offset.saturating_sub(cursor)).unwrap_or(chunk.data.len());
        while local_start < chunk.data.len() {
            let in_flight = state.sent_offset.saturating_sub(state.acked_offset);
            if in_flight >= window_cap {
                return Ok(());
            }
            let room = usize::try_from(window_cap - in_flight).unwrap_or(piece_cap);
            let take = (chunk.data.len() - local_start).min(piece_cap).min(room);
            if take == 0 {
                return Ok(());
            }
            let piece = chunk.data[local_start..local_start + take].to_vec();
            let frame = AgentFrame::JobOutput(JobOutput {
                job_id: job_id.clone(),
                stream: chunk.stream,
                offset: state.sent_offset,
                data: Bytes(piece),
            });
            send_agent_frame(session, limits, send_seq, None, frame, rng)?;
            state.sent_offset = state.sent_offset.saturating_add(take as u64);
            state.in_flight_ends.push_back(state.sent_offset);
            local_start += take;
        }
        cursor = chunk_end;
    }
    Ok(())
}
