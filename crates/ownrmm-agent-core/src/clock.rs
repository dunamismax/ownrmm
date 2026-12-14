//! Clocks, randomness, and the server-time estimator (`PR-53`, `PR-146`, `TM-52`, `Q-47`).
//!
//! Every protocol decision that compares against a server timestamp (`PR-74`, `PR-78`, `PR-81`, `PR-146`)
//! uses [`ServerTimeEstimator`], anchored on `welcome` and refreshed monotonically from `heartbeat.ack` using
//! a [`MonotonicClock`] that the user cannot set. The endpoint's [`WallClock`] is never used for those
//! decisions; it is used only by TLS certificate validity checks (via [`WallClockTimeProvider`]) and for
//! informational diagnostic timestamps sent to the server.

use std::fmt;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use ownrmm_proto::job::{self, AckReason, FullOffer};
use ownrmm_proto::json::MAX_INT;
use rustls::pki_types::UnixTime;
use rustls::time_provider::TimeProvider;

/// Maximum backward lag (in milliseconds) tolerated on a `heartbeat.ack` before treating the server clock
/// as having jumped backward (`PR-146`: 60 seconds).
///
/// Within one connection the estimate never moves backward: a `server_time_ms` behind the estimate by at
/// most this tolerance keeps the estimate unchanged, while anything strictly further behind invalidates the
/// estimate and forces a reconnect to resynchronize on the next `welcome`.
pub const BACKWARD_JUMP_TOLERANCE_MS: u64 = 60_000;

/// A monotonic clock that the machine's user cannot set (`PR-53`).
pub trait MonotonicClock: fmt::Debug + Send + Sync {
    /// Elapsed milliseconds from an arbitrary monotonic epoch.
    fn now_ms(&self) -> u64;

    /// Whether this clock keeps advancing while the machine is suspended/sleeping (`PR-53`, `PR-146`).
    ///
    /// When `false`, [`ServerTimeEstimator::on_resume`] discards the current estimate so the agent
    /// suspends new work until it resynchronizes on a fresh `welcome`.
    fn counts_sleep(&self) -> bool;
}

/// Standard-library monotonic clock backed by [`Instant`].
///
/// Because [`Instant`] is not guaranteed across all operating systems to advance during system sleep,
/// this fallback honestly reports [`MonotonicClock::counts_sleep`] as `false` (fail-safe under `PR-53`).
/// Platform backends under `ownrmm-agent/src/os/` provide sleep-counting clocks once verified on the OS.
#[derive(Debug)]
pub struct StdMonotonicClock {
    origin: Instant,
}

impl StdMonotonicClock {
    /// Starts a monotonic clock anchored at the current instant.
    #[must_use]
    pub fn new() -> Self {
        Self { origin: Instant::now() }
    }
}

impl Default for StdMonotonicClock {
    fn default() -> Self {
        Self::new()
    }
}

impl MonotonicClock for StdMonotonicClock {
    fn now_ms(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX)
    }

    fn counts_sleep(&self) -> bool {
        false
    }
}

/// The machine's wall clock, used solely for TLS certificate validity checks and informational diagnostics.
///
/// Never used for job expiry, grant freshness, or retry timing (`PR-53`, `PR-146`).
pub trait WallClock: fmt::Debug + Send + Sync {
    /// Current Unix time in milliseconds since `1970-01-01T00:00:00Z`.
    fn unix_ms(&self) -> u64;
}

/// System wall clock backed by [`SystemTime::now`].
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemWallClock;

impl WallClock for SystemWallClock {
    fn unix_ms(&self) -> u64 {
        SystemTime::now().duration_since(UNIX_EPOCH).ok().and_then(|d| u64::try_from(d.as_millis()).ok()).unwrap_or(0)
    }
}

/// Adapts a [`WallClock`] to rustls's [`TimeProvider`] so TLS certificate validity dates can be verified
/// deterministically against a simulated or system wall clock (`R-7`, `PR-109`).
#[derive(Debug, Clone)]
pub struct WallClockTimeProvider {
    clock: Arc<dyn WallClock>,
}

impl WallClockTimeProvider {
    /// Wraps `clock` as a rustls [`TimeProvider`].
    #[must_use]
    pub fn new(clock: Arc<dyn WallClock>) -> Self {
        Self { clock }
    }
}

impl TimeProvider for WallClockTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        Some(UnixTime::since_unix_epoch(Duration::from_millis(self.clock.unix_ms())))
    }
}

/// Failure drawing cryptographic random bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RandomError;

impl fmt::Display for RandomError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("cryptographic random source failed")
    }
}

impl std::error::Error for RandomError {}

/// Source of random bytes for WebSocket keys/masks and jittered backoff (`PR-104`, RFC 6455).
pub trait RandomSource: fmt::Debug + Send + Sync {
    /// Fills `dest` with random bytes.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the underlying random generator fails.
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError>;

    /// Draws an unbiased uniformly distributed `u64` in `[min_inclusive, max_inclusive]`.
    ///
    /// # Errors
    ///
    /// Returns [`RandomError`] if the underlying random generator fails.
    fn uniform_u64(&self, min_inclusive: u64, max_inclusive: u64) -> Result<u64, RandomError> {
        if min_inclusive >= max_inclusive {
            return Ok(min_inclusive);
        }
        let span = max_inclusive - min_inclusive;
        if span == u64::MAX {
            let mut buf = [0u8; 8];
            self.fill_bytes(&mut buf)?;
            return Ok(u64::from_le_bytes(buf));
        }
        let range = span + 1;
        // Rejection threshold eliminates modulo bias: accept values in [0, limit), which is an exact
        // multiple of `range`. Cap retries so a faulty/stuck RandomSource fails cleanly instead of looping.
        let limit = u64::MAX - (u64::MAX % range);
        let mut buf = [0u8; 8];
        for _ in 0..128 {
            self.fill_bytes(&mut buf)?;
            let sample = u64::from_le_bytes(buf);
            if sample < limit {
                return Ok(min_inclusive + (sample % range));
            }
        }
        Err(RandomError)
    }
}

/// Cryptographic random source backed by the agent's TLS provider (`aws-lc-rs`, `D-28`).
#[derive(Debug, Default, Clone, Copy)]
pub struct OsRandom;

impl RandomSource for OsRandom {
    fn fill_bytes(&self, dest: &mut [u8]) -> Result<(), RandomError> {
        rustls::crypto::aws_lc_rs::default_provider().secure_random.fill(dest).map_err(|_| RandomError)
    }
}

/// Why [`ServerTimeEstimator`] currently holds no trusted estimate (`PR-53`, `PR-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockInvalidReason {
    /// No `welcome` has established server time yet.
    NotSynchronized,
    /// A `heartbeat.ack` reported a server time more than [`BACKWARD_JUMP_TOLERANCE_MS`] behind the
    /// estimate (`PR-146`). The connection must close and resynchronize on a fresh `welcome`.
    BackwardJump {
        /// Server timestamp reported in `heartbeat.ack`.
        server_ms: u64,
        /// Agent's estimate at the moment the ack arrived.
        estimate_ms: u64,
        /// How far behind the estimate the server timestamp fell (`estimate_ms - server_ms`).
        delta_ms: u64,
    },
    /// The machine resumed from sleep on a platform whose monotonic clock does not count sleep (`PR-53`).
    UncertainResume,
    /// The monotonic clock returned a timestamp earlier than its anchor (defensive fail-safe).
    MonotonicRegression,
    /// A server timestamp was zero, exceeded `MAX_INT`, or overflowed the protocol range (`PR-11`, `PR-15`).
    InvalidTimestamp,
}

impl fmt::Display for ClockInvalidReason {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::NotSynchronized => f.write_str("server time not yet synchronized"),
            Self::BackwardJump { delta_ms, .. } => {
                write!(f, "server time jumped backward by {delta_ms} ms beyond tolerance")
            }
            Self::UncertainResume => f.write_str("machine resumed with uncertain elapsed sleep time"),
            Self::MonotonicRegression => f.write_str("monotonic clock moved backward"),
            Self::InvalidTimestamp => f.write_str("server timestamp is outside protocol range"),
        }
    }
}

/// Error returned when a server timestamp cannot establish a valid estimate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClockError {
    /// The timestamp is zero or exceeds the protocol's I-JSON integer ceiling (`PR-11`, `PR-15`).
    InvalidTimestamp,
    /// No valid server-time estimate is currently available (`PR-53`, `PR-146`).
    EstimateUnavailable(ClockInvalidReason),
}

impl fmt::Display for ClockError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidTimestamp => f.write_str("server timestamp is outside protocol range"),
            Self::EstimateUnavailable(reason) => write!(f, "server time estimate unavailable: {reason}"),
        }
    }
}

impl std::error::Error for ClockError {}

/// Outcome of refreshing [`ServerTimeEstimator`] from a `heartbeat.ack` (`PR-53`, `PR-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HeartbeatTimeOutcome {
    /// The server timestamp was at or ahead of the estimate; the anchor advanced.
    Advanced {
        /// New estimate in milliseconds.
        estimate_ms: u64,
    },
    /// The server timestamp lagged the estimate within [`BACKWARD_JUMP_TOLERANCE_MS`]; the estimate did
    /// not move backward (`PR-146`).
    HeldNonDecreasing {
        /// Current non-decreasing estimate in milliseconds.
        estimate_ms: u64,
        /// How far behind the estimate the ack timestamp was.
        server_behind_ms: u64,
    },
    /// The server timestamp lagged the estimate by more than [`BACKWARD_JUMP_TOLERANCE_MS`].
    ///
    /// The estimate has been discarded. The caller must start no new work, close the connection, and
    /// reconnect under `PR-104` to take server time from the next `welcome`.
    BackwardJump {
        /// Server timestamp from `heartbeat.ack`.
        server_ms: u64,
        /// Estimate before invalidation.
        estimate_ms: u64,
        /// `estimate_ms - server_ms`.
        delta_ms: u64,
    },
    /// No valid estimate was held (or the monotonic clock regressed); caller must resynchronize.
    MustResync(ClockInvalidReason),
}

/// Outcome of notifying [`ServerTimeEstimator`] that the machine resumed from sleep/suspend (`PR-53`, `PR-146`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResumeOutcome {
    /// The monotonic clock counts sleep, so the estimate remains valid across suspend.
    Kept {
        /// Current estimate at `mono_now_ms`.
        estimate_ms: u64,
    },
    /// The monotonic clock does not count sleep (or regressed); the estimate was discarded and new work
    /// must remain suspended until resynchronization on a fresh `welcome`.
    UncertainMustResync(ClockInvalidReason),
    /// No estimate was held before suspend.
    NotSynchronized,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum EstimatorState {
    Valid { base_server_ms: u64, base_mono_ms: u64, counts_sleep: bool },
    Invalid(ClockInvalidReason),
}

/// Monotonic server-time estimator (`PR-53`, `PR-146`, `TM-52`).
///
/// Anchored from `welcome.server_time_ms` and refreshed from `heartbeat.ack.server_time_ms`.
/// Independent of the operating system's wall clock: wall-clock jumps never alter its output.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServerTimeEstimator {
    state: EstimatorState,
    backward_jump_tolerance_ms: u64,
}

impl ServerTimeEstimator {
    /// Creates an unsynchronized estimator with `PR-146`'s default 60-second backward-jump tolerance.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            state: EstimatorState::Invalid(ClockInvalidReason::NotSynchronized),
            backward_jump_tolerance_ms: BACKWARD_JUMP_TOLERANCE_MS,
        }
    }

    /// Creates an unsynchronized estimator with an explicit backward-jump tolerance (for tests).
    #[must_use]
    pub const fn with_tolerance_ms(backward_jump_tolerance_ms: u64) -> Self {
        Self { state: EstimatorState::Invalid(ClockInvalidReason::NotSynchronized), backward_jump_tolerance_ms }
    }

    /// The configured backward-jump tolerance in milliseconds.
    #[must_use]
    pub const fn backward_jump_tolerance_ms(&self) -> u64 {
        self.backward_jump_tolerance_ms
    }

    /// Establishes server time from a `welcome` frame (`PR-53`).
    ///
    /// # Errors
    ///
    /// Returns [`ClockError::InvalidTimestamp`] if `server_time_ms` is `0` or exceeds `MAX_INT`.
    pub fn on_welcome(&mut self, server_time_ms: u64, mono_now_ms: u64, counts_sleep: bool) -> Result<u64, ClockError> {
        if !valid_server_timestamp(server_time_ms) {
            self.state = EstimatorState::Invalid(ClockInvalidReason::NotSynchronized);
            return Err(ClockError::InvalidTimestamp);
        }
        self.state = EstimatorState::Valid { base_server_ms: server_time_ms, base_mono_ms: mono_now_ms, counts_sleep };
        Ok(server_time_ms)
    }

    /// Refreshes the estimate from a `heartbeat.ack` (`PR-53`, `PR-146`).
    ///
    /// Never moves the estimate backward within one connection. If `server_time_ms` is more than
    /// `backward_jump_tolerance_ms` behind the current estimate, discards the estimate and returns
    /// [`HeartbeatTimeOutcome::BackwardJump`].
    pub fn on_heartbeat_ack(&mut self, server_time_ms: u64, mono_now_ms: u64) -> HeartbeatTimeOutcome {
        let EstimatorState::Valid { base_server_ms, base_mono_ms, counts_sleep } = self.state else {
            let EstimatorState::Invalid(reason) = self.state else {
                return HeartbeatTimeOutcome::MustResync(ClockInvalidReason::NotSynchronized);
            };
            return HeartbeatTimeOutcome::MustResync(reason);
        };

        let Some(elapsed) = mono_now_ms.checked_sub(base_mono_ms) else {
            self.state = EstimatorState::Invalid(ClockInvalidReason::MonotonicRegression);
            return HeartbeatTimeOutcome::MustResync(ClockInvalidReason::MonotonicRegression);
        };
        let Some(estimate) = base_server_ms.checked_add(elapsed).filter(|&ts| valid_server_timestamp(ts)) else {
            self.state = EstimatorState::Invalid(ClockInvalidReason::NotSynchronized);
            return HeartbeatTimeOutcome::MustResync(ClockInvalidReason::NotSynchronized);
        };

        if !valid_server_timestamp(server_time_ms) {
            self.state = EstimatorState::Invalid(ClockInvalidReason::InvalidTimestamp);
            return HeartbeatTimeOutcome::MustResync(ClockInvalidReason::InvalidTimestamp);
        }

        if server_time_ms >= estimate {
            self.state =
                EstimatorState::Valid { base_server_ms: server_time_ms, base_mono_ms: mono_now_ms, counts_sleep };
            HeartbeatTimeOutcome::Advanced { estimate_ms: server_time_ms }
        } else {
            let behind = estimate - server_time_ms;
            if behind > self.backward_jump_tolerance_ms {
                let reason = ClockInvalidReason::BackwardJump {
                    server_ms: server_time_ms,
                    estimate_ms: estimate,
                    delta_ms: behind,
                };
                self.state = EstimatorState::Invalid(reason);
                HeartbeatTimeOutcome::BackwardJump {
                    server_ms: server_time_ms,
                    estimate_ms: estimate,
                    delta_ms: behind,
                }
            } else {
                // PR-146: within one connection the estimate never moves backward.
                self.state =
                    EstimatorState::Valid { base_server_ms: estimate, base_mono_ms: mono_now_ms, counts_sleep };
                HeartbeatTimeOutcome::HeldNonDecreasing { estimate_ms: estimate, server_behind_ms: behind }
            }
        }
    }

    /// Notifies the estimator that the machine resumed from sleep or hibernate (`PR-53`, `PR-146`).
    pub fn on_resume(&mut self, mono_now_ms: u64) -> ResumeOutcome {
        match self.state {
            EstimatorState::Invalid(ClockInvalidReason::NotSynchronized) => ResumeOutcome::NotSynchronized,
            EstimatorState::Invalid(reason) => ResumeOutcome::UncertainMustResync(reason),
            EstimatorState::Valid { counts_sleep: false, .. } => {
                self.state = EstimatorState::Invalid(ClockInvalidReason::UncertainResume);
                ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume)
            }
            EstimatorState::Valid { base_server_ms, base_mono_ms, counts_sleep: true } => {
                let Some(elapsed) = mono_now_ms.checked_sub(base_mono_ms) else {
                    self.state = EstimatorState::Invalid(ClockInvalidReason::MonotonicRegression);
                    return ResumeOutcome::UncertainMustResync(ClockInvalidReason::MonotonicRegression);
                };
                let Some(estimate) = base_server_ms.checked_add(elapsed).filter(|&ts| valid_server_timestamp(ts))
                else {
                    self.state = EstimatorState::Invalid(ClockInvalidReason::UncertainResume);
                    return ResumeOutcome::UncertainMustResync(ClockInvalidReason::UncertainResume);
                };
                ResumeOutcome::Kept { estimate_ms: estimate }
            }
        }
    }

    /// Explicitly discards the estimate as uncertain (for example after an unexpected time-source reset).
    pub fn invalidate_uncertain(&mut self) {
        self.state = EstimatorState::Invalid(ClockInvalidReason::UncertainResume);
    }

    /// Returns the current server-time estimate in milliseconds, or `None` when no valid estimate is held.
    #[must_use]
    pub fn estimate_ms(&self, mono_now_ms: u64) -> Option<u64> {
        let EstimatorState::Valid { base_server_ms, base_mono_ms, .. } = self.state else {
            return None;
        };
        let elapsed = mono_now_ms.checked_sub(base_mono_ms)?;
        base_server_ms.checked_add(elapsed).filter(|&ts| valid_server_timestamp(ts))
    }

    /// Whether the agent holds a valid server-time estimate and may evaluate time-bound work (`PR-146`, `Q-47`).
    #[must_use]
    pub fn can_accept_new_work(&self, mono_now_ms: u64) -> bool {
        self.estimate_ms(mono_now_ms).is_some()
    }

    /// If the estimate is currently invalid, returns the reason.
    #[must_use]
    pub const fn invalid_reason(&self) -> Option<ClockInvalidReason> {
        match self.state {
            EstimatorState::Valid { .. } => None,
            EstimatorState::Invalid(reason) => Some(reason),
        }
    }

    /// Checks a `job.offer`'s timestamps using `ownrmm-proto`'s single authority (`PR-74`, `PR-146`).
    ///
    /// # Errors
    ///
    /// Returns [`ClockError::EstimateUnavailable`] when the agent holds no valid server-time estimate.
    pub fn check_offer_times(&self, mono_now_ms: u64, offer: &FullOffer) -> Result<Result<(), AckReason>, ClockError> {
        let now_ms = self.estimate_ms(mono_now_ms).ok_or_else(|| {
            let reason = match self.state {
                EstimatorState::Invalid(r) => r,
                EstimatorState::Valid { base_mono_ms, .. } if mono_now_ms < base_mono_ms => {
                    ClockInvalidReason::MonotonicRegression
                }
                EstimatorState::Valid { .. } => ClockInvalidReason::InvalidTimestamp,
            };
            ClockError::EstimateUnavailable(reason)
        })?;
        Ok(offer.check_times(now_ms))
    }

    /// Judges whether `expires_ms` has been reached using `ownrmm_proto::job::expired_at` (`PR-146`).
    ///
    /// Returns `None` when no valid estimate is held ("An agent with no estimate makes no such decision",
    /// `PR-53`).
    #[must_use]
    pub fn is_expired(&self, mono_now_ms: u64, expires_ms: u64) -> Option<bool> {
        let now_ms = self.estimate_ms(mono_now_ms)?;
        Some(job::expired_at(expires_ms, now_ms))
    }
}

impl Default for ServerTimeEstimator {
    fn default() -> Self {
        Self::new()
    }
}

const fn valid_server_timestamp(ts_ms: u64) -> bool {
    const MAX_U64: u64 = MAX_INT as u64;
    ts_ms > 0 && ts_ms <= MAX_U64
}
