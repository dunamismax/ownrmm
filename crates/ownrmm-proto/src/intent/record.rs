//! The form in which a PC keeps what it trusts (`docs/spec/signed-intent.md`, `SI-9`, `SI-56`), and what was signed for a
//! job that waits (`SI-66`).
//!
//! The agent does the reading, the writing and the judging. This is only the text, so that nothing in it can be read in
//! two ways and a later member is never dropped in silence.

use std::fmt;

use serde::{Deserialize, Serialize};

use super::ledger::Over;
use super::script::SecretSalt;
use super::trust::TrustAnchor;
use super::{Ledger, SIGNED_OFFER_BYTES};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, MAX_INT, Value};
use crate::sign::Envelope;

/// The largest record, with room for what `P4.7b` adds to it (`SI-56`, item 2).
pub const TRUST_RECORD_BYTES: usize = 2 * 1024 * 1024;

/// The largest [`KeptStatement`]: a statement with its salt, and 64 names of 128 characters.
pub const KEPT_STATEMENT_BYTES: usize = SIGNED_OFFER_BYTES + 16 * 1024;

/// What an agent keeps with a job that it accepted with a statement (`SI-66`): what was signed, and what its journal does
/// not keep as it was offered. It is as secret as the parameters beside it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeptStatement {
    /// The statement, as it came.
    pub statement: Envelope,
    /// Its salt, if one came.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<SecretSalt>,
    /// The names of the secret parameters.
    pub secret_env: Vec<String>,
    /// The output limit, before the agent lowered it.
    pub output_cap_bytes: u64,
    /// What the job uses up should it end without a process, once the check has passed (`SI-22`, `SI-71`). For a rule it
    /// is also the run that was fixed for this job (`SI-79`, item 1).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub takes_back: Option<Over>,
}

impl fmt::Debug for KeptStatement {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeptStatement")
            .field("statement_bytes", &self.statement.payload.0.len())
            .field("has_salt", &self.salt.is_some())
            .field("secret_env", &self.secret_env)
            .field("output_cap_bytes", &self.output_cap_bytes)
            .field("takes_back", &self.takes_back)
            .finish()
    }
}

/// The format of a record that knows no rule. An agent from before `P4.6d1` reads it.
const FORMAT: u32 = 1;
/// The format of one that does (`SI-82`, item 4). A later one holds members that this version must not lose.
const FORMAT_WITH_RULES: u32 = 2;

/// What a PC keeps of its trust. It is in signed-script mode exactly when it holds an anchor.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StoredTrust {
    /// The anchor in force, or `None` when the PC has left the mode.
    pub anchor: Option<TrustAnchor>,
    /// The key list as it came. It is verified again whenever it is read.
    pub key_list: Option<Envelope>,
    /// The highest serial of a trust change that was accepted, or 0.
    pub change_serial: u64,
    /// The signed floor when this was written.
    pub floor_ms: u64,
    /// The statements that were used or taken back, and the mark.
    pub ledger: Ledger,
}

#[derive(Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum State {
    InMode,
    Left,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Wire {
    format: u32,
    state: State,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    anchor: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    key_list: Option<Envelope>,
    change_serial: u64,
    floor_ms: u64,
    ledger: Ledger,
}

impl StoredTrust {
    /// Reads a record.
    ///
    /// # Errors
    ///
    /// [`DecodeError`] for another format, a member this version does not know, or a value out of place.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self, DecodeError> {
        let value = json::parse(bytes, TRUST_RECORD_BYTES)?;
        // serde reads a `null` for an optional member as absent.
        if matches!(&value, Value::Object(members) if members.values().any(|member| *member == Value::Null)) {
            return Err(DecodeError::Invalid);
        }
        let wire: Wire = json::from_value(value)?;
        let anchor = match (wire.state, wire.anchor) {
            (State::InMode, Some(line)) => Some(TrustAnchor::parse(&line)?),
            (State::Left, None) => None,
            _ => return Err(DecodeError::Invalid),
        };
        let format = if wire.ledger.rules().is_empty() { FORMAT } else { FORMAT_WITH_RULES };
        if wire.format != format || wire.change_serial > MAX_INT.unsigned_abs() {
            return Err(DecodeError::Invalid);
        }
        Ok(Self {
            anchor,
            key_list: wire.key_list,
            change_serial: wire.change_serial,
            floor_ms: wire.floor_ms,
            ledger: wire.ledger,
        })
    }

    /// Writes a record in its canonical form.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it could not be read back.
    pub fn to_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let wire = Wire {
            format: if self.ledger.rules().is_empty() { FORMAT } else { FORMAT_WITH_RULES },
            state: if self.anchor.is_some() { State::InMode } else { State::Left },
            anchor: self.anchor.as_ref().map(ToString::to_string),
            key_list: self.key_list.clone(),
            change_serial: self.change_serial,
            floor_ms: self.floor_ms.min(MAX_INT.unsigned_abs()),
            ledger: self.ledger.clone(),
        };
        let value = serde_json::to_value(&wire).map_err(|_| EncodeError(DecodeError::Invalid))?;
        let bytes = json::to_canonical(&json::from_serde(&value).map_err(EncodeError)?);
        json::parse(&bytes, TRUST_RECORD_BYTES).map_err(EncodeError)?;
        Ok(bytes)
    }
}
