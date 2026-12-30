//! Trust changes on their way from the root holder to the PCs (`SI-90` to `SI-99`; `MT-173`, `MT-174`): the file of PCs
//! that the console offers, and the file of signed changes that the tool writes.
//!
//! The first is the server's word whole, and the tool believes none of it. The second is what the root key signed. The
//! server reads it to know what it stores, and a PC judges each change by itself (`super::check_trust_change`).

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use super::script::Target;
use super::trust::{NewRoot, TrustChange};
use super::{Refusal, SMALL_STATEMENT_BYTES, check_envelope, open_with};
use crate::encoding::{Id, require};
use crate::error::{DecodeError, EncodeError};
use crate::json;
use crate::limits::KIB;
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose};

/// The PCs of the file that the console offers (`SI-91`).
pub const TRUST_PCS: usize = 10_000;
/// That file.
pub const TRUST_PCS_FILE_BYTES: usize = 4 * 1024 * KIB;
/// The PCs of one act (`SI-92`).
pub const TRUST_CHANGES: usize = 500;
/// The file of signed changes (`SI-96`). It fits a request to the server's operator listener.
pub const TRUST_CHANGES_FILE_BYTES: usize = 480 * KIB;
/// One change's envelope as text, as the server keeps it (`MT-173`).
pub const TRUST_CHANGE_TEXT_BYTES: usize = 8 * KIB;

/// One PC of the file that the console offers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPc {
    /// The PC: its identifier, its key and its name.
    pub target: Target,
    /// The name of its site.
    pub site: String,
    /// The `key_id` of the root key that the PC says it trusts.
    pub root_key_id: String,
}

/// The PCs whose trust could be changed, by the server's word (`SI-91`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TrustPcsFile {
    /// `1`.
    pub format: u32,
    /// The tenant.
    pub tenant_id: Id,
    /// When the server made it, by its clock.
    pub made_ms: u64,
    /// The PCs.
    pub pcs: Vec<TrustPc>,
}

impl TrustPcsFile {
    /// The file's text.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it would be too large: names and sites can be long.
    pub fn to_text(&self) -> Result<String, EncodeError> {
        text(json::encode(self, TRUST_PCS_FILE_BYTES)?)
    }

    /// Reads the file. That a member is well formed says nothing about whether it is true.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when it is not in its form, or an identifier or a key is in it twice.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let file: Self =
            json::decode(text.trim_ascii().as_bytes(), TRUST_PCS_FILE_BYTES).map_err(|_| Refusal::Malformed)?;
        if file.format != 1 {
            return Err(Refusal::Unsupported);
        }
        if file.pcs.len() > TRUST_PCS {
            return Err(Refusal::Malformed);
        }
        let (mut devices, mut keys) = (BTreeSet::new(), BTreeSet::new());
        let once = file.pcs.iter().all(|pc| {
            pc.target.is_valid()
                && PublicKey::from_bytes(KeyFamily::Device, &pc.target.device_key.0).is_ok()
                && devices.insert(&pc.target.device_id)
                && keys.insert(pc.target.device_key.0)
        });
        if once { Ok(file) } else { Err(Refusal::Malformed) }
    }
}

fn text(bytes: Vec<u8>) -> Result<String, EncodeError> {
    String::from_utf8(bytes).map_err(|_| EncodeError(DecodeError::Invalid))
}

/// One change of a [`TrustChangesFile`], as it was signed and as it reads.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedTrustChange {
    /// What was signed.
    pub envelope: Envelope,
    /// What it says. **Nothing has verified it** before [`Self::is_signed_by`] said yes.
    pub change: TrustChange,
}

impl SignedTrustChange {
    /// Reads an envelope without asking who signed it.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when it holds no trust change in its one form.
    pub fn read(envelope: Envelope) -> Result<Self, Refusal> {
        check_envelope(&envelope, Purpose::TrustChange, SMALL_STATEMENT_BYTES)?;
        let payload = envelope.unverified_payload(Purpose::TrustChange).map_err(|_| Refusal::Malformed)?;
        let change = TrustChange::from_payload(payload)?;
        Ok(Self { envelope, change })
    }

    /// Whether this root key signed it.
    #[must_use]
    pub fn is_signed_by(&self, root: &PublicKey) -> bool {
        open_with(&self.envelope, Purpose::TrustChange, std::iter::once(root)).is_ok()
    }
}

/// The changes of one act of the root holder (`SI-96`): one tenant, kind, serial, end and new root key, for each PC once.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustChangesFile {
    /// The first of them. All others differ from it in the PC alone.
    first: TrustChange,
    changes: Vec<SignedTrustChange>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustChangesWire {
    format: u32,
    tenant_id: Id,
    changes: Vec<Envelope>,
}

impl TrustChangesFile {
    /// A file with these changes.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when they are not one act, or none or too many.
    pub fn new(changes: Vec<SignedTrustChange>) -> Result<Self, Refusal> {
        let first = changes.first().ok_or(Refusal::Malformed)?;
        let act = |signed: &SignedTrustChange| {
            let TrustChange { tenant_id, target: _, serial, signed_ms, expires_ms, new_root } = &signed.change;
            (tenant_id.clone(), *serial, *signed_ms, *expires_ms, new_root.clone(), signed.envelope.key_id.clone())
        };
        let (whole, mut devices) = (act(first), BTreeSet::new());
        let one_act =
            changes.iter().all(|signed| act(signed) == whole && devices.insert(signed.change.target.device_id.clone()));
        if one_act && changes.len() <= TRUST_CHANGES {
            Ok(Self { first: first.change.clone(), changes })
        } else {
            Err(Refusal::Malformed)
        }
    }

    /// Reads the file. Who signed it is for the caller to ask, for each change.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: [`Refusal::Malformed`] for a text that is no such file.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let wire: TrustChangesWire =
            json::decode(text.trim_ascii().as_bytes(), TRUST_CHANGES_FILE_BYTES).map_err(|_| Refusal::Malformed)?;
        if wire.format != 1 {
            return Err(Refusal::Unsupported);
        }
        if wire.changes.len() > TRUST_CHANGES {
            return Err(Refusal::Malformed);
        }
        let file = Self::new(wire.changes.into_iter().map(SignedTrustChange::read).collect::<Result<_, _>>()?)?;
        if *file.tenant_id() == wire.tenant_id { Ok(file) } else { Err(Refusal::WrongTenant) }
    }

    /// The file's text.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it would be too large: 500 PCs whose names are all far longer than Windows allows.
    pub fn to_text(&self) -> Result<String, EncodeError> {
        let wire = TrustChangesWire {
            format: 1,
            tenant_id: self.tenant_id().clone(),
            changes: self.changes.iter().map(|signed| signed.envelope.clone()).collect(),
        };
        text(json::encode(&wire, TRUST_CHANGES_FILE_BYTES)?)
    }

    /// The changes, at least one.
    #[must_use]
    pub fn changes(&self) -> &[SignedTrustChange] {
        &self.changes
    }

    /// Takes the changes out.
    #[must_use]
    pub fn into_changes(self) -> Vec<SignedTrustChange> {
        self.changes
    }

    /// The tenant of all of them.
    #[must_use]
    pub const fn tenant_id(&self) -> &Id {
        &self.first.tenant_id
    }

    /// Their serial.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.first.serial
    }

    /// When they were signed.
    #[must_use]
    pub const fn signed_ms(&self) -> u64 {
        self.first.signed_ms
    }

    /// When they end.
    #[must_use]
    pub const fn expires_ms(&self) -> u64 {
        self.first.expires_ms
    }

    /// The new root key, or `None` for a `leave`.
    #[must_use]
    pub const fn new_root(&self) -> Option<&NewRoot> {
        self.first.new_root.as_ref()
    }
}

/// Reads a stored envelope, as `MT-173` keeps it.
///
/// # Errors
///
/// [`DecodeError`] for a text that is none.
pub fn stored_trust_change(text: &str) -> Result<Envelope, DecodeError> {
    require(text.len() <= TRUST_CHANGE_TEXT_BYTES)?;
    json::decode(text.as_bytes(), TRUST_CHANGE_TEXT_BYTES)
}
