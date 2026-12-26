//! A restart that an operator asks for: `docs/spec/protocol.md`, `PR-300` to `PR-302`, and `docs/spec/patching.md`, `WU-93`
//! and `WU-172` to `WU-179`.
//!
//! A request says which job it is, how long it lives and what to do about somebody who is away. **It has no member that
//! shortens or skips the notice, and none with a text.**

use serde::{Deserialize, Serialize};

use crate::encoding::{Id, is_name, require};
use crate::error::DecodeError;
use crate::job::{AckReason, expired_at};
use crate::limits::JOB_LIFE_LAG_MS;
use crate::policy::AwaySessions;

/// The feature by which a job restarts the machine (`PR-300`). It depends on `job.start-grant`. No agent that ships
/// announces it before `P3.2d5`.
pub const RESTART_FEATURE: &str = "restart.v1";
/// The kind of such a job.
pub(crate) const KIND_RESTART: &str = "restart";
/// The longest life of a request: 24 hours.
pub const RESTART_LIFE_MS: u64 = 86_400_000;
/// How many requests an agent takes up in 24 hours (`WU-176`).
pub const MAX_RESTARTS_A_DAY: u8 = 4;
/// The longest `reason` or `blocked`.
const MAX_REASON_BYTES: usize = 48;

/// Whether both sides announced [`RESTART_FEATURE`].
#[must_use]
pub fn restart_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == RESTART_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// A request to restart the machine (`PR-300`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RestartOffer {
    /// The job.
    pub job_id: Id,
    /// When the server created it.
    pub created_ms: u64,
    /// When it ends: after `created_ms`, and at most [`RESTART_LIFE_MS`] after it. Windows is not asked from then on.
    pub expires_ms: u64,
    /// What a person who is signed in and away does to it (`WU-77`).
    pub away_sessions: AwaySessions,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct RestartOfferWire {
    job_id: Id,
    kind: String,
    created_ms: u64,
    expires_ms: u64,
    away_sessions: String,
}

impl From<&RestartOffer> for RestartOfferWire {
    fn from(offer: &RestartOffer) -> Self {
        Self {
            job_id: offer.job_id.clone(),
            kind: KIND_RESTART.to_owned(),
            created_ms: offer.created_ms,
            expires_ms: offer.expires_ms,
            away_sessions: offer.away_sessions.as_str().to_owned(),
        }
    }
}

impl TryFrom<RestartOfferWire> for RestartOffer {
    type Error = DecodeError;

    fn try_from(wire: RestartOfferWire) -> Result<Self, DecodeError> {
        let away_sessions = AwaySessions::parse(&wire.away_sessions)?;
        Ok(Self { job_id: wire.job_id, created_ms: wire.created_ms, expires_ms: wire.expires_ms, away_sessions })
    }
}

impl RestartOffer {
    /// Checks the limits that need no clock.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`].
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.life_is_valid())
    }

    const fn life_is_valid(&self) -> bool {
        matches!(self.expires_ms.checked_sub(self.created_ms), Some(life) if life >= 1 && life <= RESTART_LIFE_MS)
    }

    /// The checks that need the server's time, as for a script (`PR-74`, `PR-146`), with this kind's own life.
    ///
    /// # Errors
    ///
    /// [`AckReason::Expired`] at or past `expires_ms`, and [`AckReason::Invalid`] for a life that is too long.
    pub const fn check_times(&self, server_now_ms: u64) -> Result<(), AckReason> {
        if expired_at(self.expires_ms, server_now_ms) {
            return Err(AckReason::Expired);
        }
        if !self.life_is_valid() || self.expires_ms - server_now_ms > RESTART_LIFE_MS + JOB_LIFE_LAG_MS {
            return Err(AckReason::Invalid);
        }
        Ok(())
    }
}

/// Why a request restarted nothing (`PR-302`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestartReason {
    /// A policy says that OwnRMM only observes here.
    Observe,
    /// No policy for Windows Update reaches this machine (`Q-240`).
    NoPolicy,
    /// Something else manages updates on this machine, or nobody can tell.
    ManagedElsewhere,
    /// The policy says something of the notice that this agent does not know (`WU-54`).
    UnknownSetting,
    /// As many requests as a day has room for were taken up (`WU-176`).
    TooMany,
    /// It was cancelled.
    Cancelled,
    /// It ended before anything came of it.
    OutOfTime,
    /// The notice of the policy is as long as the longest life of a request, or longer (`WU-174`).
    NoticeTooLong,
}

/// How much more than the notice a request needs, so that anything can stand in its way for a while.
const NOTICE_SPARE_MS: u64 = 3_600_000;

/// Whether a request can live long enough for a notice of this many minutes.
#[must_use]
pub const fn notice_fits(minutes: u64) -> bool {
    minutes.saturating_mul(60_000).saturating_add(NOTICE_SPARE_MS) <= RESTART_LIFE_MS
}

impl RestartReason {
    /// Every reason.
    pub const ALL: [Self; 8] = [
        Self::Observe,
        Self::NoPolicy,
        Self::ManagedElsewhere,
        Self::UnknownSetting,
        Self::TooMany,
        Self::Cancelled,
        Self::OutOfTime,
        Self::NoticeTooLong,
    ];

    /// Its name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::NoPolicy => "no_policy",
            Self::ManagedElsewhere => "managed_elsewhere",
            Self::UnknownSetting => "unknown_setting",
            Self::TooMany => "too_many",
            Self::Cancelled => "cancelled",
            Self::OutOfTime => "out_of_time",
            Self::NoticeTooLong => "notice_too_long",
        }
    }
}

/// What was in the way of a request when it ended (`PR-302`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum RestartBlocked {
    /// Windows may still finish or take back an update (`WU-175`).
    Settling,
    /// The present boot has no name (`WU-114`).
    BootUnnamed,
    /// A script, a terminal, an install, a removal or the agent's own update runs.
    WorkRunning,
    /// Windows installs something, or does not say.
    WindowsBusy,
    /// Somebody who is signed in is away.
    SessionAway,
    /// Somebody asked for more time.
    Snoozed,
    /// A notice could not be shown or was lost.
    NoticeFailed,
    /// Windows refused the call.
    RestartRefused,
    /// A whole notice no longer fitted before the end.
    TooLittleTime,
}

impl RestartBlocked {
    /// Every one.
    pub const ALL: [Self; 9] = [
        Self::Settling,
        Self::BootUnnamed,
        Self::WorkRunning,
        Self::WindowsBusy,
        Self::SessionAway,
        Self::Snoozed,
        Self::NoticeFailed,
        Self::RestartRefused,
        Self::TooLittleTime,
    ];

    /// Its name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Settling => "settling",
            Self::BootUnnamed => "boot_unnamed",
            Self::WorkRunning => "work_running",
            Self::WindowsBusy => "windows_busy",
            Self::SessionAway => "session_away",
            Self::Snoozed => "snoozed",
            Self::NoticeFailed => "notice_failed",
            Self::RestartRefused => "restart_refused",
            Self::TooLittleTime => "too_little_time",
        }
    }
}

/// What a request came to (`PR-302`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "RestartEndWire", into = "RestartEndWire")]
pub enum RestartEnd {
    /// Windows accepted, and the machine has booted since.
    Restarted,
    /// Windows was asked, or was about to be, and for 10 minutes nobody saw the machine boot. It may still do it.
    NotObserved,
    /// Windows was not asked, or refused each time.
    NotRestarted {
        /// Why: the name of a [`RestartReason`], or one that a newer agent knows.
        reason: String,
        /// What was in the way last, for `out_of_time`: the name of a [`RestartBlocked`], or a newer one.
        blocked: Option<String>,
        /// Windows' last refusal of the call.
        error: Option<u32>,
    },
}

impl RestartEnd {
    /// Nothing was restarted, for this reason.
    #[must_use]
    pub fn not_restarted(reason: RestartReason) -> Self {
        Self::NotRestarted { reason: reason.as_str().to_owned(), blocked: None, error: None }
    }

    /// Whether it can stand in a result.
    pub(crate) fn is_valid(&self) -> bool {
        match self {
            Self::Restarted | Self::NotObserved => true,
            Self::NotRestarted { reason, blocked, .. } => {
                is_reason(reason)
                    && blocked
                        .as_ref()
                        .is_none_or(|text| is_reason(text) && reason == RestartReason::OutOfTime.as_str())
            }
        }
    }
}

fn is_reason(text: &str) -> bool {
    is_name(text, MAX_REASON_BYTES, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

#[derive(Serialize, Deserialize)]
struct RestartEndWire {
    result: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocked: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    error: Option<u32>,
}

impl From<RestartEnd> for RestartEndWire {
    fn from(end: RestartEnd) -> Self {
        let plain = |result: &str| Self { result: result.to_owned(), reason: None, blocked: None, error: None };
        match end {
            RestartEnd::Restarted => plain("restarted"),
            RestartEnd::NotObserved => plain("not_observed"),
            RestartEnd::NotRestarted { reason, blocked, error } => {
                Self { reason: Some(reason), blocked, error, ..plain("not_restarted") }
            }
        }
    }
}

impl TryFrom<RestartEndWire> for RestartEnd {
    type Error = DecodeError;

    fn try_from(wire: RestartEndWire) -> Result<Self, DecodeError> {
        let end = match (wire.result.as_str(), wire.reason, wire.blocked, wire.error) {
            ("restarted", None, None, None) => Self::Restarted,
            ("not_observed", None, None, None) => Self::NotObserved,
            ("not_restarted", Some(reason), blocked, error) => Self::NotRestarted { reason, blocked, error },
            _ => return Err(DecodeError::Invalid),
        };
        if end.is_valid() { Ok(end) } else { Err(DecodeError::Invalid) }
    }
}

/// The end of a request as it is stored (`MT-260`), read back with the checks of a frame.
pub mod stored {
    use super::RestartEnd;
    use crate::error::DecodeError;
    use crate::json;

    /// More than the longest one takes.
    const MAX_BYTES: usize = 1_024;

    /// Writes it as a JSON object.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for one that no result can have.
    pub fn write_end(end: &RestartEnd) -> Result<String, DecodeError> {
        if !end.is_valid() {
            return Err(DecodeError::Invalid);
        }
        serde_json::to_string(end).map_err(|_| DecodeError::Invalid)
    }

    /// Reads it from a JSON object.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything but the end of a request.
    pub fn read_end(text: &str) -> Result<RestartEnd, DecodeError> {
        json::decode(text.as_bytes(), MAX_BYTES)
    }
}
