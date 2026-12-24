//! The form in which a PC keeps what it trusts (`docs/spec/signed-intent.md`, `SI-9`, `SI-56`).
//!
//! The agent does the reading, the writing and the judging. This is only the text, so that nothing in it can be read in
//! two ways and a later member is never dropped in silence.

use serde::{Deserialize, Serialize};

use super::Ledger;
use super::trust::TrustAnchor;
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, MAX_INT, Value};
use crate::sign::Envelope;

/// The largest record, with room for what `P4.7b` adds to it (`SI-56`, item 2).
pub const TRUST_RECORD_BYTES: usize = 2 * 1024 * 1024;

/// The one format of this version. A later one holds members that this version must not lose.
const FORMAT: u32 = 1;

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
        if wire.format != FORMAT || wire.change_serial > MAX_INT.unsigned_abs() {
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
            format: FORMAT,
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
