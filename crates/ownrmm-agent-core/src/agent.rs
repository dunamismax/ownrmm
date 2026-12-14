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
use std::time::{Duration, Instant};

use ownrmm_proto::channel::{
    AgentFrame, AgentInfo, Bye, ErrorFrame, FrameError, Framed, Heartbeat, Hello, PolicyAck, SeqCheck, ServerFrame,
    UpdateState, UpdateStatus, Welcome, close, decode_server_frame,
};
use ownrmm_proto::encoding::{Bytes, Id, OsFamily, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollmentToken};
use ownrmm_proto::job::{
    AckReason, FullOffer, JobAck, JobOffer, JobOutput, START_GRANT_FEATURE, StartGrant, StartRefusal,
    start_grant_negotiated,
};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::EffectiveLimits;
use ownrmm_proto::manifest::{trusted_release_keys, verify_manifest};
use ownrmm_proto::sign::{KeyFamily, SigningKey};

use crate::clock::{
    ClockInvalidReason, HeartbeatTimeOutcome, MonotonicClock, RandomSource, ResumeOutcome, ServerTimeEstimator,
};
use crate::os::{AgentDriver, KeySlot, LogEvent};
use crate::retry::{ConnectionEnding, EnrollRetryDecision, ReconnectBackoff};
use crate::store::{
    AgentStore, IdentityState, MIN_RESULT_RESERVATION_BYTES, PendingAttempt, SpoolLimits, StoreError,
    validate_policy_set,
};
use crate::transport::{EnrollResult, TlsStream, TransportConfig, TransportError, enroll, open_channel};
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
/// Default poll slice while waiting for incoming frames or shutdown (100 ms).
pub const DEFAULT_POLL_SLICE_MS: u64 = 100;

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
}

/// Live TLS 1.3 [`ChannelTransport`] backed by [`crate::transport`].
#[derive(Debug, Clone)]
pub struct LiveTransport {
    config: TransportConfig,
}

impl LiveTransport {
    /// Creates a live transport using `config`.
    #[must_use]
    pub fn new(config: TransportConfig) -> Self {
        Self { config }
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
}

impl ChannelSession for LiveChannelSession {
    fn send_text(&mut self, text: &[u8], rng: &dyn RandomSource) -> Result<(), TransportError> {
        let deadline = Instant::now().checked_add(self.write_timeout).unwrap_or_else(Instant::now);
        self.ws.send_text_until(text, Some(deadline), rng).map_err(TransportError::WebSocket)
    }

    fn recv_timeout(&mut self, timeout: Duration, rng: &dyn RandomSource) -> Result<ChannelEvent, TransportError> {
        let clamped = timeout.max(Duration::from_millis(1)).min(Duration::from_secs(60));
        let deadline = Instant::now().checked_add(clamped).unwrap_or_else(Instant::now);
        match self.ws.recv_until(Some(deadline), rng) {
            Ok(WsMessage::Text(bytes)) => Ok(ChannelEvent::Text(bytes)),
            Ok(WsMessage::Closed { code, reason }) => Ok(ChannelEvent::Closed { code, reason }),
            Err(WsError::Timeout) => Ok(ChannelEvent::Timeout),
            Err(err) => Err(TransportError::WebSocket(err)),
        }
    }

    fn send_close(&mut self, code: u16, reason: &str, rng: &dyn RandomSource) -> Result<(), TransportError> {
        let deadline = Instant::now().checked_add(self.write_timeout).unwrap_or_else(Instant::now);
        self.ws.send_close_until(code, reason, Some(deadline), rng).map_err(TransportError::WebSocket)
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
        let channel = open_channel(&self.config, signing_key, device_id, agent_version, mono_clock, time_estimator)?;
        Ok(OpenedChannel {
            session: Box::new(LiveChannelSession { ws: channel.ws, write_timeout: self.config.timeouts.headers }),
            welcome: channel.welcome,
            effective_limits: channel.effective_limits,
        })
    }
}

/// Extension point for job offer acceptance and execution (`P1.5d` plugs the durable journal and start grant
/// engine in here).
///
/// [`AgentLoop`] performs protocol-level checks (spool duplicates, `PR-146` time checks, `PR-149` start-grant
/// feature check, `PR-135`/`PR-150` validation, interpreter support, and spool-full backpressure) before
/// calling [`Self::on_valid_offer`].
pub trait JobOfferHandler: fmt::Debug {
    /// Handles a validated full job offer when the spool has room.
    fn on_valid_offer(&mut self, offer: FullOffer, server_now_ms: u64) -> JobAck;

    /// Handles `job.cancel` (`PR-82`, `PR-156`).
    fn on_cancel(&mut self, _job_id: &Id) {}

    /// Handles `job.start_grant` (`PR-153`).
    fn on_start_grant(&mut self, _grant: StartGrant, _re: u64, _server_now_ms: u64) {}

    /// Handles `job.start_refusal` (`PR-154`).
    fn on_start_refusal(&mut self, _refusal: StartRefusal, _re: u64) {}

    /// Called when the server revokes the device (`4403`, `PR-112`).
    fn on_revoked(&mut self) {}

    /// Number of currently running jobs reported in `heartbeat` (`PR-60`).
    fn jobs_running(&self) -> u32 {
        0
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
    /// Maximum receive poll slice in milliseconds before checking timers and shutdown.
    pub poll_slice_ms: u64,
    /// Protocol features advertised by this agent in `hello` (`PR-122`, `PR-149`).
    pub features: Vec<String>,
    /// Whether the agent is in post-update probation (`PR-59`, `PR-151`: immediate first heartbeat).
    pub probation_mode: bool,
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
            poll_slice_ms: DEFAULT_POLL_SLICE_MS,
            features: vec![START_GRANT_FEATURE.to_owned()],
            probation_mode: false,
        }
    }
}

/// Outcome of one iteration of [`AgentLoop::step`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LoopStep {
    /// Clean shutdown was requested by the driver.
    Shutdown,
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

#[derive(Debug, Default, Clone, Copy)]
struct JobFlushState {
    sent_offset: u64,
    acked_offset: u64,
    result_sent: bool,
}

/// The core OwnRMM agent state machine and loop.
#[derive(Debug)]
pub struct AgentLoop<H = DeferringJobHandler> {
    config: AgentLoopConfig,
    store: AgentStore,
    time_estimator: ServerTimeEstimator,
    backoff: ReconnectBackoff,
    job_handler: H,
    next_enforce_mono_ms: u64,
    enforced_count: u64,
}

impl AgentLoop<DeferringJobHandler> {
    /// Initializes an [`AgentLoop`] with the default [`DeferringJobHandler`], opening the durable store from
    /// `driver.storage()`.
    ///
    /// # Errors
    ///
    /// Returns [`StoreError`] if generating a fresh `journal_id` fails.
    pub fn open(config: AgentLoopConfig, driver: &dyn AgentDriver) -> Result<Self, StoreError> {
        Self::open_with_handler(config, driver, DeferringJobHandler)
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
        config: AgentLoopConfig,
        driver: &dyn AgentDriver,
        job_handler: H,
    ) -> Result<Self, StoreError> {
        let schemas = driver.policy_schemas();
        let (store, report) = AgentStore::open(driver.storage(), &schemas, config.spool_limits, driver.rng())?;
        driver.log().record(LogEvent::StoreLoaded {
            has_policy: store.policy().is_some(),
            spooled_results: store.spool_len(),
            stale_temps_removed: report.stale_temps_removed,
            policy_corrupt: report.policy_corrupt,
            spool_corrupt: report.spool_corrupt,
        });
        Ok(Self {
            config,
            store,
            time_estimator: ServerTimeEstimator::new(),
            backoff: ReconnectBackoff::new(),
            job_handler,
            next_enforce_mono_ms: 0,
            enforced_count: 0,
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
        self.enforced_count
    }

    /// Runs the agent loop until `driver.is_shutdown_requested()` becomes `true`.
    pub fn run(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) {
        while !driver.is_shutdown_requested() {
            if matches!(self.step(driver, transport), LoopStep::Shutdown) {
                break;
            }
        }
        driver.processes().kill_all();
    }

    /// Executes one top-level lifecycle iteration (enrollment attempt or channel session + backoff).
    pub fn step(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
        if driver.is_shutdown_requested() {
            driver.processes().kill_all();
            return LoopStep::Shutdown;
        }

        // Handle any pending resume event before starting work (`PR-53`, `PR-146`).
        if driver.take_resume_event() {
            let mono = driver.mono_clock().now_ms();
            if matches!(
                self.time_estimator.on_resume(mono),
                ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume)
            ) {
                driver.log().record(LogEvent::UncertainResume);
            }
        }

        // Run local enforcement of any verified cached policy before dialing (`PR-108`, `TM-19`).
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
        let Some(policy) = self.store.policy().cloned() else {
            // PR-93: An agent that holds no policy enforces none.
            return;
        };
        let mono_now = driver.mono_clock().now_ms();
        if mono_now < self.next_enforce_mono_ms {
            return;
        }
        let _report = driver.enforce_policy(&policy);
        self.enforced_count = self.enforced_count.saturating_add(1);
        driver.log().record(LogEvent::PolicyEnforced { sha256: policy.sha256, online });
        let interval = self.config.enforce_interval_ms.max(1);
        self.next_enforce_mono_ms = mono_now.saturating_add(interval);
    }

    /// Waits for `total_wait_ms` while continuing offline policy enforcement on schedule (`PR-108`, `PR-112`)
    /// and waking promptly on shutdown.
    fn wait_offline_enforcing(&mut self, driver: &mut dyn AgentDriver, total_wait_ms: u64) {
        let start = driver.mono_clock().now_ms();
        let target = start.saturating_add(total_wait_ms);
        loop {
            if driver.is_shutdown_requested() {
                return;
            }
            self.maybe_enforce_policy(driver, false);
            let now = driver.mono_clock().now_ms();
            if now >= target {
                return;
            }
            let remaining = target.saturating_sub(now);
            let slice = if self.store.policy().is_some() {
                let until_enforce = self.next_enforce_mono_ms.saturating_sub(now).max(1);
                remaining.min(until_enforce)
            } else {
                remaining
            };
            driver.wait_ms(slice.max(1));
        }
    }

    fn step_enrollment(&mut self, driver: &mut dyn AgentDriver, transport: &mut dyn ChannelTransport) -> LoopStep {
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
                    self.store.clear_for_new_device(driver.storage(), &resp.device_id, driver.rng());
                }
                driver.erase_enrollment_token();
                self.backoff.reset();
                driver.log().record(LogEvent::Enrolled { device_id: resp.device_id.clone() });
                LoopStep::Enrolled(resp.device_id)
            }
            Ok(EnrollResult::Refused) => {
                // PR-40, PR-133: 403 enrollment_refused is final for this token; erase token and pending key.
                // Preserve any prior revoked Enrolled identity so PR-112 hourly checks still work.
                driver.erase_enrollment_token();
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
                let wait_ms =
                    self.backoff.next_wait_ms(&ending, driver.mono_clock().now_ms(), driver.rng()).unwrap_or(60_000);
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
            Err(err) => {
                driver.log().record(LogEvent::StoreFailure { area: "identity", error: err });
                let ending = ConnectionEnding::NetworkError;
                let wait_ms =
                    self.backoff.next_wait_ms(&ending, driver.mono_clock().now_ms(), driver.rng()).unwrap_or(5_000);
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
        };
        let signing_key = SigningKey::from_seed(KeyFamily::Device, &seed);

        let opened = match transport.open_channel(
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
                if matches!(ending, ConnectionEnding::CloseCode(close::REVOKED)) {
                    self.handle_revoked(driver);
                }
                let wait_ms =
                    self.backoff.next_wait_ms(&ending, driver.mono_clock().now_ms(), driver.rng()).unwrap_or(5_000);
                driver.log().record(LogEvent::ChannelEnded { ending, wait_ms });
                self.wait_offline_enforcing(driver, wait_ms);
                return LoopStep::SessionEnded { ending, wait_ms };
            }
        };

        // PR-105: record authentication timestamp so backoff resets after 60 s authenticated.
        let auth_mono_ms = driver.mono_clock().now_ms();
        self.backoff.note_authenticated(auth_mono_ms);
        driver.log().record(LogEvent::ChannelAuthenticated {
            session_id: opened.welcome.session_id.clone(),
            heartbeat_interval_s: opened.welcome.heartbeat_interval_s,
        });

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

        let ending = self.run_authenticated_session(driver, opened, auth_mono_ms);
        if driver.is_shutdown_requested() {
            driver.processes().kill_all();
            return LoopStep::Shutdown;
        }
        if matches!(ending, ConnectionEnding::CloseCode(close::REVOKED)) {
            self.handle_revoked(driver);
        }

        let wait_ms = self.backoff.next_wait_ms(&ending, driver.mono_clock().now_ms(), driver.rng()).unwrap_or(5_000);
        driver.log().record(LogEvent::ChannelEnded { ending, wait_ms });
        self.wait_offline_enforcing(driver, wait_ms);
        LoopStep::SessionEnded { ending, wait_ms }
    }

    fn handle_revoked(&mut self, driver: &mut dyn AgentDriver) {
        // PR-112: kill running processes, notify job handler, mark revoked, KEEP last verified policy!
        driver.processes().kill_all();
        self.job_handler.on_revoked();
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
        mut opened: OpenedChannel,
        auth_mono_ms: u64,
    ) -> ConnectionEnding {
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
            return err.to_connection_ending();
        }

        // Schedule first heartbeat (`PR-59`, `PR-151`). A candidate in probation sends its first heartbeat
        // immediately after `hello`, BEFORE flushing spooled results, so a large spool cannot delay probation.
        let interval_s = opened.welcome.heartbeat_interval_s;
        let silence_limit_ms = u64::from(interval_s).saturating_mul(2_000);
        let mut next_heartbeat_mono_ms = if self.config.probation_mode {
            let hb = self.build_heartbeat(driver);
            if let Err(err) = send_agent_frame(
                opened.session.as_mut(),
                &opened.effective_limits,
                &mut send_seq,
                None,
                AgentFrame::Heartbeat(hb),
                driver.rng(),
            ) {
                return err.to_connection_ending();
            }
            schedule_next_heartbeat(auth_mono_ms, interval_s, driver.rng())
        } else {
            schedule_first_heartbeat(auth_mono_ms, interval_s, false, driver.rng())
        };

        // Flush any unacknowledged results from the offline spool (`PR-80`, `PR-129`).
        if let Err(err) = self.flush_spooled_results(
            driver,
            opened.session.as_mut(),
            &opened.effective_limits,
            &mut send_seq,
            &mut flush_states,
        ) {
            return err.to_connection_ending();
        }

        loop {
            if driver.is_shutdown_requested() {
                let _ = opened.session.send_close(close::GOING_AWAY, "going away", driver.rng());
                return ConnectionEnding::CloseCode(close::GOING_AWAY);
            }

            let mono_now = driver.mono_clock().now_ms();

            // Check machine resume (`PR-53`, `PR-146`, `TM-52`).
            if driver.take_resume_event()
                && let ResumeOutcome::UncertainMustResync(reason) = self.time_estimator.on_resume(mono_now)
            {
                if reason == ClockInvalidReason::UncertainResume {
                    driver.log().record(LogEvent::UncertainResume);
                }
                let _ = opened.session.send_close(close::GOING_AWAY, "going away", driver.rng());
                return ConnectionEnding::Timeout;
            }

            // PR-62: silence for two heartbeat intervals means the connection is dead.
            if mono_now.saturating_sub(last_server_frame_mono_ms) >= silence_limit_ms {
                let _ = opened.session.send_close(close::TIMEOUT, "timeout", driver.rng());
                return ConnectionEnding::Timeout;
            }

            // Local policy enforcement continues on schedule while connected (`PR-94`, `PR-108`).
            self.maybe_enforce_policy(driver, true);

            // PR-69: resend `hello` if machine facts changed, at most once per minute.
            if mono_now.saturating_sub(last_hello_mono_ms) >= HELLO_RESEND_MIN_INTERVAL_MS {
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
                        return err.to_connection_ending();
                    }
                    last_hello = current_hello;
                    last_hello_mono_ms = mono_now;
                }
            }

            // PR-59, PR-60: send jittered heartbeat when due.
            if mono_now >= next_heartbeat_mono_ms {
                let hb = self.build_heartbeat(driver);
                if let Err(err) = send_agent_frame(
                    opened.session.as_mut(),
                    &opened.effective_limits,
                    &mut send_seq,
                    None,
                    AgentFrame::Heartbeat(hb),
                    driver.rng(),
                ) {
                    return err.to_connection_ending();
                }
                next_heartbeat_mono_ms = schedule_next_heartbeat(mono_now, interval_s, driver.rng());
            }

            // Compute next wake bound so timers, heartbeats, enforcement, and silence checks stay accurate.
            let silence_due = last_server_frame_mono_ms.saturating_add(silence_limit_ms);
            let mut next_wake = next_heartbeat_mono_ms.min(silence_due);
            if self.store.policy().is_some() {
                next_wake = next_wake.min(self.next_enforce_mono_ms);
            }
            let wait_ms = next_wake.saturating_sub(mono_now).clamp(1, self.config.poll_slice_ms.max(1));

            match opened.session.recv_timeout(Duration::from_millis(wait_ms), driver.rng()) {
                Ok(ChannelEvent::Timeout) => {}
                Ok(ChannelEvent::Closed { code, .. }) => {
                    if code == Some(close::REVOKED) {
                        return ConnectionEnding::CloseCode(close::REVOKED);
                    }
                    if let Some(bye) = pending_bye.take() {
                        return ConnectionEnding::Bye {
                            reason: bye.reason,
                            retry_after_s: u64::from(bye.retry_after_s),
                        };
                    }
                    return ConnectionEnding::CloseCode(code.unwrap_or(1006));
                }
                Err(err) => {
                    if let Some(bye) = pending_bye.take() {
                        return ConnectionEnding::Bye {
                            reason: bye.reason,
                            retry_after_s: u64::from(bye.retry_after_s),
                        };
                    }
                    return err.to_connection_ending();
                }
                Ok(ChannelEvent::Text(bytes)) => {
                    let frame_mono = driver.mono_clock().now_ms();
                    match decode_server_frame(&bytes, &opened.effective_limits) {
                        Err(FrameError::TooLarge) => {
                            let _ = opened.session.send_close(close::TOO_LARGE, "too large", driver.rng());
                            return ConnectionEnding::CloseCode(close::TOO_LARGE);
                        }
                        Err(FrameError::Protocol) => {
                            let _ = opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                            return ConnectionEnding::CloseCode(close::PROTOCOL_ERROR);
                        }
                        Err(FrameError::UnknownType { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return ConnectionEnding::CloseCode(close::PROTOCOL_ERROR);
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
                                return ending;
                            }
                        }
                        Err(FrameError::Invalid { seq }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return ConnectionEnding::CloseCode(close::PROTOCOL_ERROR);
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
                                return ending;
                            }
                        }
                        Err(FrameError::OfferRefused { seq, job_id, reason }) => {
                            if recv_seq.accept(seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return ConnectionEnding::CloseCode(close::PROTOCOL_ERROR);
                            }
                            last_server_frame_mono_ms = frame_mono;
                            // PR-74, rule 1: if this job_id is already known in the spool, answer `duplicate`.
                            let ack = if let Some(entry) = self.store.spooled_result(&job_id) {
                                JobAck::Duplicate { job_id, state: entry.result.state }
                            } else {
                                JobAck::Refused { job_id, reason }
                            };
                            if let Err(err) = send_agent_frame(
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                None,
                                AgentFrame::JobAck(ack),
                                driver.rng(),
                            ) {
                                return err.to_connection_ending();
                            }
                        }
                        Ok(framed) => {
                            if recv_seq.accept(framed.seq).is_err() {
                                let _ =
                                    opened.session.send_close(close::PROTOCOL_ERROR, "protocol error", driver.rng());
                                return ConnectionEnding::CloseCode(close::PROTOCOL_ERROR);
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
                                    return ending;
                                }
                                continue;
                            }

                            if let Some(ending) = self.handle_server_frame(
                                driver,
                                opened.session.as_mut(),
                                &opened.effective_limits,
                                &mut send_seq,
                                &mut errors_sent,
                                &mut pending_bye,
                                &mut flush_states,
                                has_start_grant,
                                frame_mono,
                                framed,
                            ) {
                                return ending;
                            }
                        }
                    }
                }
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
        has_start_grant: bool,
        frame_mono_ms: u64,
        framed: Framed<ServerFrame>,
    ) -> Option<ConnectionEnding> {
        match framed.frame {
            ServerFrame::HeartbeatAck(ack) => {
                match self.time_estimator.on_heartbeat_ack(ack.server_time_ms, frame_mono_ms) {
                    HeartbeatTimeOutcome::Advanced { .. } | HeartbeatTimeOutcome::HeldNonDecreasing { .. } => None,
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
                        let ack = PolicyAck { sha256: policy_set.sha256, accepted: false, reason: Some(reason) };
                        send_agent_frame(session, limits, send_seq, None, AgentFrame::PolicyAck(ack), driver.rng())
                            .err()
                            .map(|e| e.to_connection_ending())
                    }
                    Ok(verified) => {
                        let sha256 = verified.sha256;
                        let version = verified.version;
                        match self.store.save_policy(driver.storage(), verified, driver.rng()) {
                            Ok(()) => {
                                driver.log().record(LogEvent::PolicyAccepted { sha256, version });
                                // Schedule immediate enforcement of the newly verified policy.
                                self.next_enforce_mono_ms = 0;
                                let ack = PolicyAck { sha256, accepted: true, reason: None };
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
                let ack = self.evaluate_job_offer(driver, offer, has_start_grant, frame_mono_ms, flush_states);
                if let Err(err) =
                    send_agent_frame(session, limits, send_seq, None, AgentFrame::JobAck(ack), driver.rng())
                {
                    return Some(err.to_connection_ending());
                }
                self.flush_spooled_results(driver, session, limits, send_seq, flush_states)
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::JobOutputAck(output_ack) => {
                if let Some(spooled) = self.store.spooled_result(&output_ack.job_id) {
                    let kept = spooled.result.output_kept_bytes;
                    let st = flush_states.entry(output_ack.job_id.clone()).or_default();
                    let clamped = output_ack.received.min(kept);
                    if clamped > st.acked_offset {
                        st.acked_offset = clamped;
                    }
                    if st.acked_offset > st.sent_offset {
                        st.sent_offset = st.acked_offset;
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
                None
            }
            ServerFrame::JobCancel(job_ref) => {
                self.job_handler.on_cancel(&job_ref.job_id);
                None
            }
            ServerFrame::JobStartGrant(grant) => {
                if let (Some(re), Some(now_ms)) = (framed.re, self.time_estimator.estimate_ms(frame_mono_ms)) {
                    self.job_handler.on_start_grant(grant, re, now_ms);
                }
                None
            }
            ServerFrame::JobStartRefusal(refusal) => {
                if let Some(re) = framed.re {
                    self.job_handler.on_start_refusal(refusal, re);
                }
                None
            }
            ServerFrame::UpdateOffer(offer) => {
                let trusted = trusted_release_keys();
                let target = driver.agent_target();
                let status = match verify_manifest(&offer.manifest, &trusted, self.config.agent_version, &target) {
                    Ok(manifest) => UpdateStatus {
                        version: manifest.version,
                        state: UpdateState::Refused,
                        reason: Some("updater_not_enabled".to_owned()),
                    },
                    Err(err) => UpdateStatus {
                        // PR-24: never trust or reflect unverified payload fields.
                        version: Version::new(0, 0, 0),
                        state: UpdateState::Refused,
                        reason: Some(err.reason().to_owned()),
                    },
                };
                send_agent_frame(session, limits, send_seq, None, AgentFrame::UpdateStatus(status), driver.rng())
                    .err()
                    .map(|e| e.to_connection_ending())
            }
            ServerFrame::Bye(bye) => {
                *pending_bye = Some(bye);
                None
            }
            ServerFrame::Error(err) => {
                // PR-117: an `error` frame is never answered with an `error` frame.
                driver.log().record(LogEvent::ServerError { code: err.code, re: framed.re });
                None
            }
            ServerFrame::InventoryAck(_) => None,
        }
    }

    fn evaluate_job_offer(
        &mut self,
        driver: &dyn AgentDriver,
        offer: JobOffer,
        has_start_grant: bool,
        frame_mono_ms: u64,
        flush_states: &mut BTreeMap<Id, JobFlushState>,
    ) -> JobAck {
        match offer {
            JobOffer::Reminder(rem) => {
                if let Some(entry) = self.store.spooled_result(&rem.job_id) {
                    let kept = entry.result.output_kept_bytes;
                    let acked = rem.received.min(kept);
                    flush_states.insert(
                        rem.job_id.clone(),
                        JobFlushState { sent_offset: acked, acked_offset: acked, result_sent: false },
                    );
                    JobAck::Duplicate { job_id: rem.job_id, state: entry.result.state }
                } else {
                    JobAck::Refused { job_id: rem.job_id, reason: AckReason::Unknown }
                }
            }
            JobOffer::Full(full) => {
                // PR-74, rule 1: known job in spool returns duplicate and triggers result resend.
                if let Some(entry) = self.store.spooled_result(&full.job_id) {
                    flush_states.entry(full.job_id.clone()).or_default().result_sent = false;
                    return JobAck::Duplicate { job_id: full.job_id, state: entry.result.state };
                }

                // PR-74, rule 3: ending reasons (`expired`, `unsupported`, `invalid`) ALWAYS precede queueing
                // reasons (`busy`, `journal_full`). Check clock-free ending reasons before checking clock
                // availability (`Busy`).
                // PR-149: no full offer accepted unless `job.start-grant` is negotiated.
                if !has_start_grant {
                    return JobAck::Refused { job_id: full.job_id, reason: AckReason::Unsupported };
                }
                let os_family = driver.os_info().family;
                if let Err(reason) = full.script.check_for(os_family) {
                    return JobAck::Refused { job_id: full.job_id, reason };
                }
                if has_reserved_env(&full.script.env, driver.reserved_env_names(), os_family == OsFamily::Windows) {
                    return JobAck::Refused { job_id: full.job_id, reason: AckReason::Invalid };
                }
                if !driver.supports_interpreter(full.script.interpreter) {
                    return JobAck::Refused { job_id: full.job_id, reason: AckReason::Unsupported };
                }
                // PR-53, PR-146: without a valid server-time estimate, refuse to start or accept work.
                let Some(server_now_ms) = self.time_estimator.estimate_ms(frame_mono_ms) else {
                    return JobAck::Refused { job_id: full.job_id, reason: AckReason::Busy };
                };
                if let Err(reason) = full.check_times(server_now_ms) {
                    return JobAck::Refused { job_id: full.job_id, reason };
                }

                // P1.5c backpressure: reserve worst-case metadata + capped output bytes so the agent rejects
                // new work BEFORE it could ever need to discard any unacknowledged result!
                let output_cap = usize::try_from(full.output_cap_bytes).unwrap_or(usize::MAX);
                let required_bytes = MIN_RESULT_RESERVATION_BYTES.saturating_add(output_cap);
                if !self.store.can_accept_new_work(required_bytes) {
                    driver.log().record(LogEvent::SpoolFull {
                        entries: self.store.spool_len(),
                        bytes: self.store.spool_bytes(),
                    });
                    return JobAck::Refused { job_id: full.job_id, reason: AckReason::JournalFull };
                }

                self.job_handler.on_valid_offer(*full, server_now_ms)
            }
        }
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

        let entries: Vec<_> = self.store.spooled_results_fifo().into_iter().cloned().collect();
        for entry in entries {
            let job_id = &entry.result.job_id;
            let state = flush_states.entry(job_id.clone()).or_default();
            let kept = entry.result.output_kept_bytes;

            if kept > 0 && state.acked_offset < kept {
                match self.store.read_spooled_output(driver.storage(), job_id) {
                    Ok(chunks) => {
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
                    Err(_) => {
                        // PR-148: if spool file is missing/unreadable, waive output precondition so result
                        // still reaches the server.
                        state.acked_offset = kept;
                        state.sent_offset = kept;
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

    fn build_heartbeat(&self, driver: &dyn AgentDriver) -> Heartbeat {
        const MAX_JSON_U64: u64 = MAX_INT as u64;
        let t = driver.telemetry();
        Heartbeat {
            time_ms: driver.wall_clock().unix_ms().min(MAX_JSON_U64),
            uptime_s: t.uptime_s,
            cpu_permille: t.cpu_permille.min(1000),
            mem_total_kib: t.mem_total_kib,
            mem_used_kib: t.mem_used_kib,
            disks: t.disks.into_iter().take(16).collect(),
            policy_sha256: self.store.policy_sha256(),
            pending_reboot: t.pending_reboot,
            jobs_running: self.job_handler.jobs_running(),
        }
    }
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

fn send_agent_frame(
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
            local_start += take;
        }
        cursor = chunk_end;
    }
    Ok(())
}
