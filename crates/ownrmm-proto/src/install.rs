//! Windows updates that an operator asks for by name: `docs/spec/protocol.md`, `PR-230` to `PR-232`, and
//! `docs/spec/patching.md`, `WU-92` and `WU-140` to `WU-147`.
//!
//! A request names updates and nothing else. What it may do is judged on the device, by the device's own policy.

use serde::{Deserialize, Serialize};

use crate::encoding::{Id, is_name, require};
use crate::error::DecodeError;
use crate::job::{AckReason, expired_at};
use crate::limits::JOB_LIFE_LAG_MS;
use crate::patch::UpdateIdentity;

/// The feature by which a job installs named updates (`PR-230`). It depends on `job.start-grant`. No agent that ships
/// announces it before `P3.2d`.
pub const INSTALL_FEATURE: &str = "install-updates.v1";
/// The kind of such a job.
pub(crate) const KIND_INSTALL: &str = "install_updates";
/// Most updates in one request (`WU-92`).
pub const MAX_INSTALL_UPDATES: usize = 64;
/// The longest life of a request: 24 hours (`WU-92`).
pub const INSTALL_LIFE_MS: u64 = 86_400_000;
/// The longest `reason` or `blocked`.
const MAX_REASON_BYTES: usize = 48;

/// Whether both sides announced [`INSTALL_FEATURE`].
#[must_use]
pub fn install_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == INSTALL_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// One update by name, as it is written in a frame, a request and a stored row.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct NameWire {
    update_id: Id,
    revision: u32,
}

/// Whether these are names that a request can have: 1 to [`MAX_INSTALL_UPDATES`], ascending, none twice.
#[must_use]
pub fn are_install_names(updates: &[UpdateIdentity]) -> bool {
    (1..=MAX_INSTALL_UPDATES).contains(&updates.len())
        && updates.windows(2).all(|pair| matches!(pair, [first, second] if first < second))
}

/// Writes and reads a list of names (`PR-230`).
pub mod names {
    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    use super::NameWire;
    use crate::patch::UpdateIdentity;

    /// Writes the names.
    ///
    /// # Errors
    ///
    /// Whatever the serializer answers.
    pub fn serialize<S: Serializer>(updates: &[UpdateIdentity], serializer: S) -> Result<S::Ok, S::Error> {
        let name =
            |update: &UpdateIdentity| NameWire { update_id: update.update_id().clone(), revision: update.revision() };
        updates.iter().map(name).collect::<Vec<_>>().serialize(serializer)
    }

    /// Reads the names. Their number and their order are [`super::are_install_names`]'s to judge.
    ///
    /// # Errors
    ///
    /// For a name that is none.
    pub fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Vec<UpdateIdentity>, D::Error> {
        Vec::<NameWire>::deserialize(deserializer)?
            .into_iter()
            .map(|name| UpdateIdentity::new(name.update_id, name.revision))
            .collect::<Result<_, _>>()
            .map_err(|_| serde::de::Error::custom("not the name of an update"))
    }
}

/// A request to install named updates (`PR-230`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOffer {
    /// The job.
    pub job_id: Id,
    /// When the server created it.
    pub created_ms: u64,
    /// When it ends: after `created_ms`, and at most [`INSTALL_LIFE_MS`] after it. Nothing begins for it from then on.
    pub expires_ms: u64,
    /// Which updates. 1 to [`MAX_INSTALL_UPDATES`], ascending, none twice.
    pub updates: Vec<UpdateIdentity>,
}

#[derive(Serialize, Deserialize)]
pub(crate) struct InstallOfferWire {
    job_id: Id,
    kind: String,
    created_ms: u64,
    expires_ms: u64,
    #[serde(with = "names")]
    updates: Vec<UpdateIdentity>,
}

impl From<&InstallOffer> for InstallOfferWire {
    fn from(offer: &InstallOffer) -> Self {
        Self {
            job_id: offer.job_id.clone(),
            kind: KIND_INSTALL.to_owned(),
            created_ms: offer.created_ms,
            expires_ms: offer.expires_ms,
            updates: offer.updates.clone(),
        }
    }
}

impl From<InstallOfferWire> for InstallOffer {
    fn from(wire: InstallOfferWire) -> Self {
        Self { job_id: wire.job_id, created_ms: wire.created_ms, expires_ms: wire.expires_ms, updates: wire.updates }
    }
}

impl InstallOffer {
    /// Checks the limits that need no clock.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`].
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.life_is_valid() && are_install_names(&self.updates))
    }

    const fn life_is_valid(&self) -> bool {
        matches!(self.expires_ms.checked_sub(self.created_ms), Some(life) if life >= 1 && life <= INSTALL_LIFE_MS)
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
        if !self.life_is_valid() || self.expires_ms - server_now_ms > INSTALL_LIFE_MS + JOB_LIFE_LAG_MS {
            return Err(AckReason::Invalid);
        }
        Ok(())
    }
}

/// Why nothing was tried for a name (`WU-141` to `WU-143`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InstallReason {
    /// The policy does not say that OwnRMM installs here, or there is none.
    Observe,
    /// Something else manages updates on this machine, or nobody can tell.
    ManagedElsewhere,
    /// Windows' update interface is missing.
    WuaUnavailable,
    /// An operation of it hangs.
    WuaStuck,
    /// The policy has a value that this agent does not know and needs.
    UnknownSetting,
    /// The newest scan does not offer exactly this revision.
    NotOffered,
    /// OwnRMM never installs it: a beta, a feature update, or of an unknown kind.
    Excluded,
    /// A hold, or something about it could not be read.
    Held,
    /// A decline.
    Declined,
    /// Another update stands for it.
    Superseded,
    /// The machine has to restart first, which this job never does.
    RestartFirst,
    /// A person has to do something first (`WU-42`).
    NeedsAttention,
    /// The system drive has too little room.
    LowDisk,
    /// The request ended before this one could begin.
    OutOfTime,
    /// The request was cancelled before this one could begin.
    Cancelled,
}

impl InstallReason {
    /// Every reason.
    pub const ALL: [Self; 15] = [
        Self::Observe,
        Self::ManagedElsewhere,
        Self::WuaUnavailable,
        Self::WuaStuck,
        Self::UnknownSetting,
        Self::NotOffered,
        Self::Excluded,
        Self::Held,
        Self::Declined,
        Self::Superseded,
        Self::RestartFirst,
        Self::NeedsAttention,
        Self::LowDisk,
        Self::OutOfTime,
        Self::Cancelled,
    ];

    /// Its name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Observe => "observe",
            Self::ManagedElsewhere => "managed_elsewhere",
            Self::WuaUnavailable => "wua_unavailable",
            Self::WuaStuck => "wua_stuck",
            Self::UnknownSetting => "unknown_setting",
            Self::NotOffered => "not_offered",
            Self::Excluded => "excluded",
            Self::Held => "held",
            Self::Declined => "declined",
            Self::Superseded => "superseded",
            Self::RestartFirst => "restart_first",
            Self::NeedsAttention => "needs_attention",
            Self::LowDisk => "low_disk",
            Self::OutOfTime => "out_of_time",
            Self::Cancelled => "cancelled",
        }
    }
}

/// What a request came to for one name (`PR-232`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallEnd {
    /// A download or an install began. This is its outcome (`WU-38`), and a report says what became of it.
    Began(Id),
    /// Nothing was tried.
    NotTried {
        /// Why: the name of an [`InstallReason`], or one that a newer agent knows.
        reason: String,
        /// What was in the way last, for `out_of_time`: a `blocked` of `PR-192`.
        blocked: Option<String>,
    },
}

/// A name and what the request came to for it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "InstallAnswerWire", into = "InstallAnswerWire")]
pub struct InstallAnswer {
    /// The name.
    pub update: UpdateIdentity,
    /// What it came to.
    pub end: InstallEnd,
}

#[derive(Serialize, Deserialize)]
struct InstallAnswerWire {
    update_id: Id,
    revision: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    outcome_id: Option<Id>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    blocked: Option<String>,
}

impl From<InstallAnswer> for InstallAnswerWire {
    fn from(answer: InstallAnswer) -> Self {
        let (outcome_id, reason, blocked) = match answer.end {
            InstallEnd::Began(outcome_id) => (Some(outcome_id), None, None),
            InstallEnd::NotTried { reason, blocked } => (None, Some(reason), blocked),
        };
        let (update_id, revision) = (answer.update.update_id().clone(), answer.update.revision());
        Self { update_id, revision, outcome_id, reason, blocked }
    }
}

impl TryFrom<InstallAnswerWire> for InstallAnswer {
    type Error = DecodeError;

    fn try_from(wire: InstallAnswerWire) -> Result<Self, Self::Error> {
        let named = |text: &String| is_reason(text);
        let end = match (wire.outcome_id, wire.reason, wire.blocked) {
            (Some(outcome_id), None, None) => InstallEnd::Began(outcome_id),
            (None, Some(reason), blocked) if named(&reason) && blocked.as_ref().is_none_or(named) => {
                InstallEnd::NotTried { reason, blocked }
            }
            _ => return Err(DecodeError::Invalid),
        };
        Ok(Self { update: UpdateIdentity::new(wire.update_id, wire.revision)?, end })
    }
}

fn is_reason(text: &str) -> bool {
    is_name(text, MAX_REASON_BYTES, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_')
}

/// Whether these answers can stand in a result: as many as a request can have, ascending, none twice, with reasons that
/// have the form of one.
pub(crate) fn are_answers(answers: &[InstallAnswer]) -> bool {
    let has_form = |answer: &InstallAnswer| match &answer.end {
        InstallEnd::Began(_) => true,
        InstallEnd::NotTried { reason, blocked } => {
            is_reason(reason)
                && blocked.as_ref().is_none_or(|text| is_reason(text) && reason == InstallReason::OutOfTime.as_str())
        }
    };
    (1..=MAX_INSTALL_UPDATES).contains(&answers.len())
        && answers.windows(2).all(|pair| matches!(pair, [first, second] if first.update < second.update))
        && answers.iter().all(has_form)
}

/// Names and answers as they are stored (`MT-195`), read back with the checks of a frame.
pub mod stored {
    use serde::{Deserialize, Serialize};

    use super::{InstallAnswer, are_answers, are_install_names, names};
    use crate::error::DecodeError;
    use crate::json;
    use crate::patch::UpdateIdentity;

    /// More than 64 rows of either can take.
    const MAX_BYTES: usize = 32 * 1024;

    #[derive(Serialize, Deserialize)]
    struct Names {
        #[serde(with = "names")]
        v: Vec<UpdateIdentity>,
    }

    #[derive(Serialize, Deserialize)]
    struct Answers {
        v: Vec<InstallAnswer>,
    }

    fn array_of(whole: &serde_json::Value) -> Result<String, DecodeError> {
        whole.get("v").map(ToString::to_string).ok_or(DecodeError::Invalid)
    }

    /// Writes names as a JSON array.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for names that no request can have.
    pub fn write_names(updates: &[UpdateIdentity]) -> Result<String, DecodeError> {
        if !are_install_names(updates) {
            return Err(DecodeError::Invalid);
        }
        array_of(&serde_json::to_value(Names { v: updates.to_vec() }).map_err(|_| DecodeError::Invalid)?)
    }

    /// Reads names from a JSON array.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything but the names of a request.
    pub fn read_names(text: &str) -> Result<Vec<UpdateIdentity>, DecodeError> {
        let read: Names = json::decode(format!("{{\"v\":{text}}}").as_bytes(), MAX_BYTES)?;
        if are_install_names(&read.v) { Ok(read.v) } else { Err(DecodeError::Invalid) }
    }

    /// Writes answers as a JSON array.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for answers that no result can have.
    pub fn write_answers(answers: &[InstallAnswer]) -> Result<String, DecodeError> {
        if !are_answers(answers) {
            return Err(DecodeError::Invalid);
        }
        array_of(&serde_json::to_value(Answers { v: answers.to_vec() }).map_err(|_| DecodeError::Invalid)?)
    }

    /// Reads answers from a JSON array.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything but the answers of a result.
    pub fn read_answers(text: &str) -> Result<Vec<InstallAnswer>, DecodeError> {
        let read: Answers = json::decode(format!("{{\"v\":{text}}}").as_bytes(), MAX_BYTES)?;
        if are_answers(&read.v) { Ok(read.v) } else { Err(DecodeError::Invalid) }
    }
}
