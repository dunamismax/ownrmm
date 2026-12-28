//! What the channel carries about a PC's trust (`docs/spec/protocol.md`, `PR-200` to `PR-202`).
//!
//! The server only carries what somebody else has signed, so every body from it holds an envelope and nothing beside it.

use serde::{Deserialize, Serialize};

use super::Refusal;
use super::protection::EXCEPTIONS_BYTES;
use super::trust::{Reported, TrustReport};
use crate::encoding::{is_name, require};
use crate::error::DecodeError;
use crate::job::AgentJobState;
use crate::json::{self, MAX_INT, Value};
use crate::sign::{Envelope, Purpose};

/// The feature that every `trust.*` frame belongs to (`PR-200`).
pub const SIGNED_MODE_FEATURE: &str = "signed-mode.v1";
/// The feature that protection-floor enforcement and `trust.exceptions` belong to (`PR-270`).
pub const PROTECTION_FLOOR_FEATURE: &str = "protection-floor.v1";
/// The most names in what a PC enforces (`PR-202`).
pub const ENFORCED_NAMES: usize = 8;

/// Whether both peers announced [`SIGNED_MODE_FEATURE`].
#[must_use]
pub fn signed_mode_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == SIGNED_MODE_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Whether both peers announced [`PROTECTION_FLOOR_FEATURE`].
#[must_use]
pub fn protection_floor_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == PROTECTION_FLOOR_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// `trust.keys`: the tenant's list of operators' keys, as the root key signed it (`PR-201`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustKeys {
    /// Judged by `SI-13`.
    pub key_list: Envelope,
}

/// `trust.exceptions`: the tenant's signed exceptions list (`PR-271`, `PF-13`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustExceptions {
    /// Judged by `PF-18`. Purpose `ownrmm.v1.protection`, `kind = "tenant"`, max 128 KiB.
    pub exceptions_list: Envelope,
}

impl TrustExceptions {
    /// Checks envelope purpose, key hint, and payload size limit (`PR-271`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if the envelope is not a bounded `ownrmm.v1.protection` envelope.
    pub fn validate(&self) -> Result<(), DecodeError> {
        super::check_envelope(&self.exceptions_list, Purpose::Protection, EXCEPTIONS_BYTES)
            .map_err(|_| DecodeError::Invalid)
    }

    /// Reads `trust.exceptions` from a parsed [`Value`], refusing explicit `null` (`PR-57`, `PR-271`).
    ///
    /// # Errors
    ///
    /// [`DecodeError`] if the frame is not an object, has explicit `null`, or has a malformed envelope.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        refuse_null(&value, &["exceptions_list"])?;
        if let Value::Object(members) = &value
            && let Some(env) = members.get("exceptions_list")
        {
            refuse_null(env, &["purpose", "key_id", "payload", "signature"])?;
        }
        let frame: Self = json::from_value(value)?;
        frame.validate()?;
        Ok(frame)
    }

    /// Writes `trust.exceptions` as a strict [`Value`] object (`PR-271`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if validation or conversion fails.
    pub fn to_value(&self) -> Result<Value, DecodeError> {
        self.validate()?;
        let value = serde_json::to_value(self).map_err(|_| DecodeError::Invalid)?;
        json::from_serde(&value)
    }
}

/// `trust.change`: a `leave` or a `replace_root` (`PR-201`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustChangeFrame {
    /// Judged by `SI-7`.
    pub change: Envelope,
}

/// `trust.withdraw`: a statement that an operator takes back (`PR-201`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustWithdraw {
    /// Judged by `SI-21`.
    pub withdrawal: Envelope,
}

/// Why a PC did not take what it was sent (`PR-201`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustRefusal {
    /// It holds no anchor.
    NotInMode,
    /// It is in the mode and cannot read its record.
    NoRecord,
    /// It could not write its record, so nothing has changed.
    NotStored,
    /// An agent update is on probation (`PR-271`, `UP-19`, `PF-9`).
    OnProbation,
    /// A check said no.
    Check(Refusal),
}

impl TrustRefusal {
    /// The reason's name on the wire.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NotInMode => "not_in_mode",
            Self::NoRecord => "no_record",
            Self::NotStored => "not_stored",
            Self::OnProbation => "on_probation",
            Self::Check(refusal) => refusal.reason(),
        }
    }

    /// What becomes of a job that is refused for this reason before it has a process (`SI-41`). `None` when the reason can
    /// pass.
    #[must_use]
    pub const fn outcome(self) -> Option<AgentJobState> {
        match self {
            Self::NotInMode | Self::NoRecord | Self::NotStored | Self::OnProbation => None,
            Self::Check(refusal) => refusal.outcome(),
        }
    }
}

/// `trust.ack`: what the PC did with one of the three (`PR-201`). It travels with `re`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustAck {
    /// Whether it is in force on the PC now.
    pub accepted: bool,
    /// Why not: a name of 1 to 32 characters.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// The clock or the member that the reason is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl TrustAck {
    /// The answer to a frame that did what it said, or did not.
    #[must_use]
    pub fn of(outcome: Result<(), TrustRefusal>) -> Self {
        let refusal = outcome.err();
        let detail = match refusal {
            Some(TrustRefusal::Check(refusal)) => refusal.detail(),
            _ => None,
        };
        Self {
            accepted: refusal.is_none(),
            reason: refusal.map(|refusal| refusal.reason().to_owned()),
            detail: detail.map(str::to_owned),
        }
    }

    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        let named = |text: &Option<String>| {
            text.as_ref().is_none_or(|text| is_name(text, 32, |byte| byte.is_ascii_lowercase() || byte == b'_'))
        };
        require(self.accepted == self.reason.is_none())?;
        require(self.detail.is_none() || self.reason.is_some())?;
        require(named(&self.reason) && named(&self.detail))
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, DecodeError> {
        refuse_null(&value, &["accepted", "reason", "detail"])?;
        json::from_value(value)
    }
}

/// The state a PC says it is in (`PR-202`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TrustState {
    /// It holds no anchor.
    None,
    /// It is in the mode and cannot read its record. It runs nothing.
    Unreadable,
    /// It holds an anchor.
    Anchor,
}

impl TrustState {
    /// Its name on the wire and in the database.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Unreadable => "unreadable",
            Self::Anchor => "anchor",
        }
    }

    /// Reads [`Self::as_str`].
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        [Self::None, Self::Unreadable, Self::Anchor].into_iter().find(|state| state.as_str() == text)
    }
}

/// `trust.report`: what a PC says about the mode (`PR-202`, `SI-38`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustReportFrame {
    /// Its state.
    pub state: TrustState,
    /// What it trusts, exactly when the state is [`TrustState::Anchor`].
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anchor: Option<TrustReport>,
    /// The highest serial of a trust change it has accepted, or 0. Absent when it cannot read its record.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub change_serial: Option<u64>,
}

impl TrustReportFrame {
    /// What the server counts this PC as, together with its own facts (`super::containment`).
    #[must_use]
    pub fn reported(&self) -> Reported<'_> {
        match (self.state, &self.anchor) {
            (TrustState::None, _) => Reported::NoAnchor,
            (TrustState::Anchor, Some(anchor)) => Reported::Anchor(anchor),
            (TrustState::Unreadable | TrustState::Anchor, _) => Reported::NoRecord,
        }
    }

    /// The rules of `PR-202`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when a member is missing, out of place or out of range.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let max = MAX_INT.unsigned_abs();
        require(self.anchor.is_some() == (self.state == TrustState::Anchor))?;
        require(self.change_serial.is_none() == (self.state == TrustState::Unreadable))?;
        require(self.change_serial.is_none_or(|serial| serial <= max))?;
        let Some(anchor) = &self.anchor else { return Ok(()) };
        require(anchor.list_serial.is_some() == anchor.list_expires_ms.is_some())?;
        require(anchor.list_serial.is_none_or(|serial| (1..=max).contains(&serial)))?;
        require(anchor.list_expires_ms.is_none_or(|expires_ms| expires_ms <= max) && anchor.mark_ms <= max)?;
        let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-';
        require(anchor.enforces.len() <= ENFORCED_NAMES)?;
        require(anchor.enforces.iter().all(|name| is_name(name, 32, allowed)))?;
        require(anchor.enforces.windows(2).all(|pair| matches!(pair, [first, second] if first < second)))
    }

    pub(crate) fn from_value(value: Value) -> Result<Self, DecodeError> {
        refuse_null(&value, &["state", "anchor", "change_serial"])?;
        if let Value::Object(members) = &value
            && let Some(anchor) = members.get("anchor")
        {
            refuse_null(anchor, &["tenant_id", "root", "list_serial", "list_expires_ms", "mark_ms", "enforces"])?;
        }
        json::from_value(value)
    }
}

/// serde reads a `null` for an optional member as absent. Here it is a mistake (`PR-202`).
fn refuse_null(value: &Value, known: &[&str]) -> Result<(), DecodeError> {
    let Value::Object(members) = value else { return Err(DecodeError::NotAnObject) };
    require(!known.iter().any(|name| matches!(members.get(*name), Some(Value::Null))))
}
