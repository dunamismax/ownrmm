//! Reconnection backoff, close-code handling, and metered-network policy
//! (`PR-40`, `PR-104` to `PR-108`, `PR-112`, `TM-41`, `Q-47`, `Q-262`).

use ownrmm_proto::channel::ByeReason;

use crate::clock::{RandomError, RandomSource};
use crate::tls::TlsFailureCause;

/// First reconnect wait lower bound: 1 second (`PR-104`).
pub const FIRST_WAIT_MIN_MS: u64 = 1_000;
/// First reconnect wait upper bound: 30 seconds (`PR-104`).
pub const FIRST_WAIT_MAX_MS: u64 = 30_000;
/// Initial exponential ceiling after the first wait: 60 seconds (`PR-104`).
pub const INITIAL_CEILING_MS: u64 = 60_000;
/// Maximum exponential ceiling: 15 minutes (`PR-104`).
pub const MAX_CEILING_MS: u64 = 15 * 60 * 1_000;
/// Authenticated duration required before resetting the backoff ceiling: 60 seconds (`PR-105`).
pub const STABLE_SESSION_MS: u64 = 60_000;
/// Maximum server-supplied `retry_after_s` honored by the agent: 1 hour (`PR-106`, `PR-107`).
pub const MAX_RETRY_AFTER_S: u64 = 3_600;
/// Default wait when `4429` or HTTP `429` omits a valid `retry-after`: 60 seconds (`PR-107`).
pub const DEFAULT_RATE_LIMIT_RETRY_S: u64 = 60;
/// Revoked (`4403`) reconnect window lower bound: 50 minutes (`PR-107`: 1 hour ± 10 minutes).
pub const REVOKED_WAIT_MIN_MS: u64 = 50 * 60 * 1_000;
/// Revoked (`4403`) reconnect window upper bound: 70 minutes (`PR-107`: 1 hour ± 10 minutes).
pub const REVOKED_WAIT_MAX_MS: u64 = 70 * 60 * 1_000;
/// Unsupported protocol (`PR-42`) reconnect window lower bound: 5 hours (`PR-107`: 6 hours ± 1 hour).
pub const UNSUPPORTED_PROTOCOL_MIN_MS: u64 = 5 * 60 * 60 * 1_000;
/// Unsupported protocol (`PR-42`) reconnect window upper bound: 7 hours (`PR-107`: 6 hours ± 1 hour).
pub const UNSUPPORTED_PROTOCOL_MAX_MS: u64 = 7 * 60 * 60 * 1_000;

/// The shortest wait between two attempts on probation (`UP-19`).
pub const PROBATION_WAIT_MIN_MS: u64 = 2_000;
/// The longest one.
pub const PROBATION_WAIT_MAX_MS: u64 = 10_000;

/// Parses an HTTP `Retry-After` header value per `PR-106`.
///
/// The agent reads ONLY a non-negative base-10 integer number of seconds (with optional HTTP whitespace)
/// and ignores HTTP-date or any other form, clamping values above [`MAX_RETRY_AFTER_S`] to 3,600 seconds.
#[must_use]
pub fn parse_retry_after_s(header_value: &str) -> Option<u64> {
    let trimmed = header_value.trim_matches(|c| c == ' ' || c == '\t');
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let seconds = trimmed.parse::<u64>().unwrap_or(MAX_RETRY_AFTER_S);
    Some(seconds.min(MAX_RETRY_AFTER_S))
}

/// How a connection attempt or authenticated session ended (`PR-106`, `PR-107`, `PR-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConnectionEnding {
    /// DNS failure, TCP connect/reset/EOF, or proxy transport error.
    NetworkError,
    /// TLS handshake or certificate/pin verification failure (`PR-109`).
    TlsFailure(TlsFailureCause),
    /// Step timeout (`PR-127` or `PR-131`) or silent channel (`PR-62`).
    Timeout,
    /// Server reported a backward clock jump exceeding tolerance (`PR-146`).
    ClockBackwardJump,
    /// Network intercepted the connection with a captive portal HTML page or redirect (`Q-47`).
    CaptivePortal,
    /// Configured HTTP proxy demanded credentials (`407`, `PR-6`).
    ProxyAuthRequired,
    /// Server sent a `bye` frame before closing (`PR-106`).
    Bye {
        /// Server-stated reason.
        reason: ByeReason,
        /// Server-stated delay in seconds (0..=3600).
        retry_after_s: u64,
    },
    /// WebSocket closed with a specific RFC 6455 / `PR-118` close code (and no preceding `bye`).
    CloseCode(u16),
    /// HTTP upgrade answered with a non-101 status (`429`, `502`, `503`, etc.).
    HttpStatus {
        /// HTTP status code.
        status: u16,
        /// Parsed `Retry-After` seconds if present and valid under `PR-106`.
        retry_after_s: Option<u64>,
    },
    /// Server answered `400` `unsupported_protocol` (`PR-42`).
    UnsupportedProtocol,
}

/// Action to take after an enrollment HTTP attempt (`PR-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollRetryDecision {
    /// Enrollment succeeded; store `device_id` atomically and erase the token (`PR-40`, `PR-133`).
    Enrolled,
    /// `403 enrollment_refused`: final for this token. Stop, erase the token, and wait for a new one (`PR-40`).
    StopTokenRefused,
    /// Retry the same token with the same pending key after waiting this many milliseconds (`PR-40`, `PR-133`).
    RetryAfterMs(u64),
}

/// Stateful exponential-backoff scheduler implementing `PR-104` through `PR-107`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ReconnectBackoff {
    /// Next PR-104 ceiling: `None` means the next wait is the initial `[1s, 30s]` window;
    /// `Some(c)` means the next wait is uniform in `[c / 2, c]` and then doubles up to [`MAX_CEILING_MS`].
    next_ceiling_ms: Option<u64>,
    /// Monotonic timestamp when the current connection received `welcome` (`PR-105`).
    authenticated_at_mono_ms: Option<u64>,
    /// An update is on probation, which is over in 90 seconds (`UP-19`).
    on_probation: bool,
}

impl ReconnectBackoff {
    /// Starts a fresh backoff schedule at the initial `[1s, 30s]` window.
    #[must_use]
    pub const fn new() -> Self {
        Self { next_ceiling_ms: None, authenticated_at_mono_ms: None, on_probation: false }
    }

    /// On probation the agent's own part of every wait is 2 to 10 seconds, in place of `PR-104` (`UP-19`). A wait that the
    /// server stated still holds.
    pub const fn set_on_probation(&mut self, on_probation: bool) {
        self.on_probation = on_probation;
    }

    /// Records that a connection reached `welcome` at `mono_now_ms` (`PR-105`).
    pub fn note_authenticated(&mut self, mono_now_ms: u64) {
        self.authenticated_at_mono_ms = Some(mono_now_ms);
    }

    /// Resets the schedule explicitly (for example after a clean manual restart).
    pub fn reset(&mut self) {
        self.next_ceiling_ms = None;
        self.authenticated_at_mono_ms = None;
    }

    /// Computes the next wait in milliseconds after a connection attempt or session ends (`PR-104` to `PR-107`).
    ///
    /// `job_running` says whether a job's process is running now. If so, the agent's own part of the wait is at
    /// most [`INITIAL_CEILING_MS`], so that a revoked agent that missed its `4403` learns of it soon (`P1.11`). A
    /// wait the server stated, `4401`, `4403` and an unsupported protocol keep theirs (`PR-195`).
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the random source fails.
    pub fn next_wait_ms(
        &mut self,
        ending: &ConnectionEnding,
        mono_now_ms: u64,
        job_running: bool,
        rng: &dyn RandomSource,
    ) -> Result<u64, RandomError> {
        // PR-105: reset ceiling only if the connection stayed authenticated for at least 60 seconds.
        if let Some(auth_ms) = self.authenticated_at_mono_ms.take()
            && mono_now_ms.saturating_sub(auth_ms) >= STABLE_SESSION_MS
        {
            self.next_ceiling_ms = None;
        }

        match *ending {
            ConnectionEnding::CloseCode(4403) => rng.uniform_u64(REVOKED_WAIT_MIN_MS, REVOKED_WAIT_MAX_MS),
            ConnectionEnding::UnsupportedProtocol => {
                rng.uniform_u64(UNSUPPORTED_PROTOCOL_MIN_MS, UNSUPPORTED_PROTOCOL_MAX_MS)
            }
            ConnectionEnding::CloseCode(4401) => {
                // PR-107: 4401 starts PR-104 at the 15-minute ceiling.
                if !self.on_probation {
                    self.next_ceiling_ms = Some(MAX_CEILING_MS);
                }
                self.next_pr104_wait_ms(false, rng)
            }
            ConnectionEnding::Bye { reason, retry_after_s } => {
                let base_ms = retry_after_s.min(MAX_RETRY_AFTER_S).saturating_mul(1_000);
                let extra_ms = match reason {
                    ByeReason::RateLimited => self.next_pr104_wait_ms(job_running, rng)?,
                    ByeReason::Restart | ByeReason::Shutdown | ByeReason::Replaced => {
                        // PR-106: wait retry_after_s plus the first wait of PR-104. If the server keeps
                        // dropping us before STABLE_SESSION_MS, next_pr104_wait_ms still starts at [1s, 30s]
                        // on a clean restart and backs off if it flaps.
                        self.next_pr104_wait_ms(job_running, rng)?
                    }
                };
                Ok(base_ms.saturating_add(extra_ms))
            }
            ConnectionEnding::CloseCode(4429) => {
                let base_ms = DEFAULT_RATE_LIMIT_RETRY_S.saturating_mul(1_000);
                let extra_ms = self.next_pr104_wait_ms(job_running, rng)?;
                Ok(base_ms.saturating_add(extra_ms))
            }
            ConnectionEnding::HttpStatus { status: 429, retry_after_s } => {
                let wait_s = retry_after_s.unwrap_or(DEFAULT_RATE_LIMIT_RETRY_S).min(MAX_RETRY_AFTER_S);
                let base_ms = wait_s.saturating_mul(1_000);
                let extra_ms = self.next_pr104_wait_ms(job_running, rng)?;
                Ok(base_ms.saturating_add(extra_ms))
            }
            ConnectionEnding::NetworkError
            | ConnectionEnding::TlsFailure(_)
            | ConnectionEnding::Timeout
            | ConnectionEnding::ClockBackwardJump
            | ConnectionEnding::CaptivePortal
            | ConnectionEnding::ProxyAuthRequired
            | ConnectionEnding::CloseCode(_)
            | ConnectionEnding::HttpStatus { .. } => self.next_pr104_wait_ms(job_running, rng),
        }
    }

    /// Evaluates an enrollment failure (`PR-40`) and returns whether to stop or wait.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the random source fails.
    pub fn on_enroll_failure(
        &mut self,
        status: Option<u16>,
        retry_after_s: Option<u64>,
        rng: &dyn RandomSource,
    ) -> Result<EnrollRetryDecision, RandomError> {
        match status {
            Some(403) => Ok(EnrollRetryDecision::StopTokenRefused),
            Some(429) => {
                let wait_s = retry_after_s.unwrap_or(DEFAULT_RATE_LIMIT_RETRY_S).min(MAX_RETRY_AFTER_S);
                let wait_ms = wait_s.saturating_mul(1_000).saturating_add(self.next_pr104_wait_ms(false, rng)?);
                Ok(EnrollRetryDecision::RetryAfterMs(wait_ms))
            }
            _ => Ok(EnrollRetryDecision::RetryAfterMs(self.next_pr104_wait_ms(false, rng)?)),
        }
    }

    /// Current ceiling that will govern the next PR-104 wait, or `None` if at the initial `[1s, 30s]` stage.
    #[must_use]
    pub const fn next_ceiling_ms(&self) -> Option<u64> {
        self.next_ceiling_ms
    }

    fn next_pr104_wait_ms(&mut self, job_running: bool, rng: &dyn RandomSource) -> Result<u64, RandomError> {
        if self.on_probation {
            // The schedule stays where it is, for the time after the update.
            return rng.uniform_u64(PROBATION_WAIT_MIN_MS, PROBATION_WAIT_MAX_MS);
        }
        match self.next_ceiling_ms {
            None => {
                self.next_ceiling_ms = Some(INITIAL_CEILING_MS);
                rng.uniform_u64(FIRST_WAIT_MIN_MS, FIRST_WAIT_MAX_MS)
            }
            // A shortened wait leaves the ceiling where it was: the normal waits go on from there afterwards.
            Some(_) if job_running => rng.uniform_u64(INITIAL_CEILING_MS / 2, INITIAL_CEILING_MS),
            Some(ceiling) => {
                let clamped = ceiling.clamp(INITIAL_CEILING_MS, MAX_CEILING_MS);
                let next = clamped.saturating_mul(2).min(MAX_CEILING_MS);
                self.next_ceiling_ms = Some(next);
                rng.uniform_u64(clamped / 2, clamped)
            }
        }
    }
}

impl Default for ReconnectBackoff {
    fn default() -> Self {
        Self::new()
    }
}

/// Whether the active network connection is metered (`Q-47`, `Q-262`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum MeteredState {
    /// Normal unmetered link (Ethernet, unmetered Wi-Fi).
    #[default]
    Unmetered,
    /// Metered link (cellular, hotspot, metered Wi-Fi): defer bulk transfers and generic installs (`Q-47`);
    /// cached Windows update installs (`Q-262`) and agent releases (`Q-170`) are not deferred by cost alone.
    Metered,
}

/// Kind of agent activity gated by metered-network policy (`Q-47`, `Q-262`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum NetworkActivity {
    /// Control channel connection and handshake.
    ControlChannel,
    /// Bounded heartbeats (`PR-59`, `PR-60`).
    Heartbeat,
    /// Uploading job results and bounded output for jobs already run.
    JobResult,
    /// Local enforcement of the cached policy (`PR-108`, `TM-19`).
    PolicyEnforcement,
    /// Bulk download. A release of the agent itself is none: it goes over every connection (`Q-170`).
    BulkTransfer,
    /// Applying a generic software/OS update install (`Q-47`, `P3.2`).
    UpdateInstall,
    /// Starting or continuing an install of an already downloaded Windows update (`WU-45`, `Q-262`).
    ///
    /// This classification describes network cost alone and cannot authorize installation: `WU-41`,
    /// `WU-117` and `WU-118` still govern whether an update may install.
    CachedWindowsUpdateInstall,
}

/// Why an activity was deferred rather than started (`Q-47`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DeferralReason {
    /// The active network is metered (`Q-47`).
    MeteredNetwork,
    /// The agent holds no valid server-time estimate (`PR-53`, `PR-146`, `Q-47`).
    TimeUnsynchronized,
}

impl std::fmt::Display for DeferralReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::MeteredNetwork => f.write_str("deferred: active network is metered"),
            Self::TimeUnsynchronized => f.write_str("deferred: server time estimate must be refreshed"),
        }
    }
}

/// Policy decision for a [`NetworkActivity`] under `Q-47` and `Q-262`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ActivityDecision {
    /// Proceed normally.
    Allow,
    /// Defer and report the reason without looping.
    Defer(DeferralReason),
}

/// Decides whether `activity` may proceed on a network with `metered` state (`Q-47`, `Q-262`).
///
/// Protection, bounded heartbeats, control channel, job results and cached Windows update installs are not
/// deferred by metered cost; bulk transfers and generic update installs are deferred and reported. This
/// decision describes network cost alone and cannot authorize installation.
#[must_use]
pub const fn decide_activity(metered: MeteredState, activity: NetworkActivity) -> ActivityDecision {
    match (metered, activity) {
        (MeteredState::Metered, NetworkActivity::BulkTransfer | NetworkActivity::UpdateInstall) => {
            ActivityDecision::Defer(DeferralReason::MeteredNetwork)
        }
        (
            MeteredState::Unmetered,
            NetworkActivity::ControlChannel
            | NetworkActivity::Heartbeat
            | NetworkActivity::JobResult
            | NetworkActivity::PolicyEnforcement
            | NetworkActivity::CachedWindowsUpdateInstall
            | NetworkActivity::BulkTransfer
            | NetworkActivity::UpdateInstall,
        )
        | (
            MeteredState::Metered,
            NetworkActivity::ControlChannel
            | NetworkActivity::Heartbeat
            | NetworkActivity::JobResult
            | NetworkActivity::PolicyEnforcement
            | NetworkActivity::CachedWindowsUpdateInstall,
        ) => ActivityDecision::Allow,
    }
}
