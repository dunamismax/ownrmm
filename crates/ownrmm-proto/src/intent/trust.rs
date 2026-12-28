//! Who a PC trusts, how that changes, and what it says about it (`SI-4` to `SI-14`, `SI-38`, `SI-40`).

use std::collections::BTreeSet;
use std::fmt;

use serde::{Deserialize, Serialize};

use super::protection::{EXCEPTIONS_BYTES, PcStatement, TenantExceptions};
use super::script::{Pc, Target};
use super::{
    Clocks, KEY_LIST_BYTES, KEY_LIST_ENTRIES, KEY_LIST_LIFE_MS, Refusal, SMALL_STATEMENT_BYTES, STATEMENT_LIFE_MS,
    body, check_envelope, life_is_valid, line_check, open_with, read_payload, take_kind, write_payload,
};
use crate::encoding::{FixedBytes, Id, Sha256Hex, b64_decode, b64_encode, is_name, require};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, MAX_INT, Value};
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};

/// The use that lets a key sign statements about scripts, and the name of the check a PC reports (`SI-12`, `SI-38`).
pub const USE_SCRIPT: &str = "script";

const ANCHOR_PREFIX: &str = "ownrmm-trust-v1";
const OPERATOR_PREFIX: &str = "ownrmm-operator-v1";

fn is_serial(serial: u64) -> bool {
    (1..=MAX_INT.unsigned_abs()).contains(&serial)
}

fn key_from_b64(family: KeyFamily, text: &str) -> Option<PublicKey> {
    let bytes = <[u8; 32]>::try_from(b64_decode(text, 32).ok()?).ok()?;
    PublicKey::from_bytes(family, &bytes).ok()
}

/// What a PC in signed-script mode trusts (`SI-4`). It is given on the PC itself and never by the server.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustAnchor {
    tenant_id: Id,
    root: PublicKey,
    min_list_serial: u64,
}

impl TrustAnchor {
    /// An anchor.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when the key is not a tenant root key or the serial is not 1 to 2^53 − 1.
    pub fn new(tenant_id: Id, root: PublicKey, min_list_serial: u64) -> Result<Self, DecodeError> {
        require(root.family() == KeyFamily::TenantRoot && is_serial(min_list_serial))?;
        Ok(Self { tenant_id, root, min_list_serial })
    }

    /// The tenant.
    #[must_use]
    pub const fn tenant_id(&self) -> &Id {
        &self.tenant_id
    }

    /// The tenant's root public key.
    #[must_use]
    pub const fn root(&self) -> &PublicKey {
        &self.root
    }

    /// The lowest serial of a key list that may be accepted.
    #[must_use]
    pub const fn min_list_serial(&self) -> u64 {
        self.min_list_serial
    }

    /// Reads the one line that the signing tool gives for an install (`SI-6`). It must never have come from the
    /// server: whoever chooses this line chooses who may run code.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything but the exact form, a wrong check included.
    pub fn parse(line: &str) -> Result<Self, DecodeError> {
        let mut parts = line.split('.');
        let (Some(ANCHOR_PREFIX), Some(tenant), Some(root), Some(serial), Some(_), None) =
            (parts.next(), parts.next(), parts.next(), parts.next(), parts.next(), parts.next())
        else {
            return Err(DecodeError::Invalid);
        };
        let root = key_from_b64(KeyFamily::TenantRoot, root).ok_or(DecodeError::Invalid)?;
        let serial = serial.parse().map_err(|_| DecodeError::Invalid)?;
        let anchor = Self::new(Id::parse(tenant)?, root, serial)?;
        // Writing it again settles everything else: the check, a sign or a zero in front of the serial.
        require(anchor.to_string() == line)?;
        Ok(anchor)
    }
}

impl fmt::Display for TrustAnchor {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let root = b64_encode(&self.root.to_bytes());
        let line = format!("{ANCHOR_PREFIX}.{}.{root}.{}", self.tenant_id, self.min_list_serial);
        write!(f, "{line}.{}", line_check(&line))
    }
}

/// The one line in which an operator hands over their public key, by a way that does not pass through the server
/// (`SI-40`).
#[must_use]
pub fn operator_key_line(key: &PublicKey) -> String {
    let line = format!("{OPERATOR_PREFIX}.{}", b64_encode(&key.to_bytes()));
    let check = line_check(&line);
    format!("{line}.{check}")
}

/// Reads [`operator_key_line`].
///
/// # Errors
///
/// [`DecodeError::Invalid`] for anything but the exact form, a wrong check included.
pub fn operator_key_from_line(line: &str) -> Result<PublicKey, DecodeError> {
    let mut parts = line.split('.');
    let (Some(OPERATOR_PREFIX), Some(key), Some(_), None) = (parts.next(), parts.next(), parts.next(), parts.next())
    else {
        return Err(DecodeError::Invalid);
    };
    let key = key_from_b64(KeyFamily::Operator, key).ok_or(DecodeError::Invalid)?;
    require(operator_key_line(&key) == line)?;
    Ok(key)
}

/// One entry of a key list, as it is written (`SI-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct KeyEntry {
    /// The public key, base64url.
    pub key: String,
    /// Whose it is: 1 to 128 bytes with no control character. Shown, never judged.
    pub name: String,
    /// What it may do: 1 to 8 names in ascending order.
    pub uses: Vec<String>,
}

impl KeyEntry {
    /// An entry for a key that may sign statements about scripts.
    #[must_use]
    pub fn for_scripts(key: &PublicKey, name: &str) -> Self {
        Self { key: b64_encode(&key.to_bytes()), name: name.to_owned(), uses: vec![USE_SCRIPT.to_owned()] }
    }
}

/// A key list before it is signed (`SI-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct KeyListDraft {
    /// The tenant.
    pub tenant_id: Id,
    /// Higher than that of every list before it.
    pub serial: u64,
    /// When it is signed, by the signer's clock.
    pub signed_ms: u64,
    /// When it ends: at most 400 days later.
    pub expires_ms: u64,
    /// At most 256 entries.
    pub keys: Vec<KeyEntry>,
}

impl KeyListDraft {
    /// Signs it with the tenant root key, as the holder's tool does.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not a tenant root key, or a PC would refuse the list.
    pub fn sign(&self, root: &SigningKey) -> Result<Envelope, EncodeError> {
        let payload = write_payload(self, None, KEY_LIST_BYTES)?;
        // The reader's rules are the only copy of them.
        KeyList::from_payload(&payload, &root.public_key()).map_err(|_| EncodeError(DecodeError::Invalid))?;
        Envelope::seal(root, Purpose::OperatorKeys, &root.public_key().key_id(), payload)
            .map_err(|_| EncodeError(DecodeError::Invalid))
    }
}

/// A key list that a tenant root key signed, as a PC holds it. Only [`KeyList::read`] and [`KeyList::accept`] make
/// one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyList {
    root: PublicKey,
    tenant_id: Id,
    serial: u64,
    signed_ms: u64,
    expires_ms: u64,
    /// The keys with the use `script`, and their names.
    script: Vec<(PublicKey, String)>,
    payload_sha256: Sha256Hex,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyListWire {
    tenant_id: Id,
    serial: u64,
    signed_ms: u64,
    expires_ms: u64,
}

impl KeyList {
    /// Reads a list from the PC's own disk, and verifies it again (`SI-9`). It asks nothing about the time.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when the anchor's root key did not sign it, it is not in its form, it is for another tenant,
    /// or its serial is below the anchor's lowest. The PC then holds no list.
    pub fn read(envelope: &Envelope, anchor: &TrustAnchor) -> Result<Self, Refusal> {
        check_envelope(envelope, Purpose::OperatorKeys, KEY_LIST_BYTES)?;
        let opened = open_with(envelope, Purpose::OperatorKeys, std::iter::once(anchor.root()))?;
        let list = Self::from_payload(opened.bytes, anchor.root())?;
        if list.tenant_id != *anchor.tenant_id() {
            return Err(Refusal::WrongTenant);
        }
        if list.serial < anchor.min_list_serial() {
            return Err(Refusal::StaleSerial);
        }
        Ok(list)
    }

    /// Judges a list the server sent (`SI-13`): the list to hold from now on, or `None` when it is the one the PC
    /// holds already.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first check that failed. The PC keeps the list it holds.
    pub fn accept(
        envelope: &Envelope,
        anchor: &TrustAnchor,
        held: Option<&Self>,
        clocks: &Clocks,
    ) -> Result<Option<Self>, Refusal> {
        let list = Self::read(envelope, anchor)?;
        if let Some(held) = held.filter(|held| held.is_under(anchor)) {
            if list.serial == held.serial && list.payload_sha256 == held.payload_sha256 {
                return Ok(None);
            }
            if list.serial <= held.serial {
                return Err(Refusal::StaleSerial);
            }
        }
        clocks.check_times(list.signed_ms, list.expires_ms)?;
        Ok(Some(list))
    }

    /// The tenant.
    #[must_use]
    pub const fn tenant_id(&self) -> &Id {
        &self.tenant_id
    }

    /// The list's number.
    #[must_use]
    pub const fn serial(&self) -> u64 {
        self.serial
    }

    /// When it was signed.
    #[must_use]
    pub const fn signed_ms(&self) -> u64 {
        self.signed_ms
    }

    /// When it ends.
    #[must_use]
    pub const fn expires_ms(&self) -> u64 {
        self.expires_ms
    }

    /// Each key that may sign statements about scripts, with the name the root holder gave it.
    pub fn signers(&self) -> impl Iterator<Item = (&PublicKey, &str)> {
        self.script.iter().map(|(key, name)| (key, name.as_str()))
    }

    /// The key with this `key_id` that may sign statements about scripts. No two keys of a list share one.
    #[must_use]
    pub fn script_key(&self, key_id: &str) -> Option<&PublicKey> {
        self.script_keys().find(|key| key.key_id() == key_id)
    }

    /// Verifies a tenant exceptions list (`kind = "tenant"`) against the script keys on this list for this list's
    /// tenant, whatever the time (`MT-285` item 1, `PF-13`).
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first check that failed.
    pub fn protection_exceptions(&self, envelope: &Envelope) -> Result<TenantExceptions, Refusal> {
        check_envelope(envelope, Purpose::Protection, EXCEPTIONS_BYTES)?;
        let opened = open_with(envelope, Purpose::Protection, self.script_keys())?;
        let list = TenantExceptions::from_payload(opened.bytes)?;
        if list.tenant_id != *self.tenant_id() {
            return Err(Refusal::WrongTenant);
        }
        Ok(list)
    }

    /// Verifies a protection statement for one PC (`pc` or `remove_agent`) against the script keys on this list for
    /// this list's tenant, whatever the time (`MT-284` item 1). Rejects `kind = "tenant"`.
    ///
    /// # Errors
    ///
    /// The [`Refusal`] of the first check that failed.
    pub fn protection_statement(&self, envelope: &Envelope) -> Result<PcStatement, Refusal> {
        check_envelope(envelope, Purpose::Protection, EXCEPTIONS_BYTES)?;
        let opened = open_with(envelope, Purpose::Protection, self.script_keys())?;
        let statement = PcStatement::from_payload(opened.bytes)?;
        if statement.tenant_id != *self.tenant_id() {
            return Err(Refusal::WrongTenant);
        }
        Ok(statement)
    }

    /// Whether `anchor` is the one whose root key signed this list, for the same tenant.
    pub(super) fn is_under(&self, anchor: &TrustAnchor) -> bool {
        self.root == *anchor.root() && self.tenant_id == *anchor.tenant_id() && self.serial >= anchor.min_list_serial()
    }

    pub(super) fn script_keys(&self) -> impl Iterator<Item = &PublicKey> {
        self.script.iter().map(|(key, _)| key)
    }

    pub(super) fn name_of(&self, key_id: &str) -> &str {
        self.script.iter().find(|(key, _)| key.key_id() == key_id).map_or("", |(_, name)| name)
    }

    /// Reads a payload whose signature by `root` was verified.
    pub(crate) fn from_payload(bytes: &[u8], root: &PublicKey) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, KEY_LIST_BYTES, &[])?;
        let Some(Value::Array(entries)) = members.remove("keys") else { return Err(Refusal::Malformed) };
        let wire: KeyListWire = body(members)?;
        if !is_serial(wire.serial)
            || !life_is_valid(wire.signed_ms, wire.expires_ms, KEY_LIST_LIFE_MS)
            || entries.len() > KEY_LIST_ENTRIES
        {
            return Err(Refusal::Malformed);
        }
        let mut seen = BTreeSet::from([b64_encode(&root.to_bytes())]);
        let mut script = Vec::new();
        for entry in entries {
            if let Some((key, name)) = read_entry(entry, &mut seen)? {
                // `key_id` is 16 characters: two keys that share one would leave the signer's name in doubt.
                if script.iter().any(|(other, _): &(PublicKey, String)| other.key_id() == key.key_id()) {
                    return Err(Refusal::Malformed);
                }
                script.push((key, name));
            }
        }
        Ok(Self {
            root: *root,
            tenant_id: wire.tenant_id,
            serial: wire.serial,
            signed_ms: wire.signed_ms,
            expires_ms: wire.expires_ms,
            script,
            payload_sha256: Sha256Hex::of(bytes),
        })
    }
}

/// Reads one entry (`SI-12`). `None` for an entry with no use this version knows, which is skipped whole.
fn read_entry(entry: Value, seen: &mut BTreeSet<String>) -> Result<Option<(PublicKey, String)>, Refusal> {
    let Value::Object(members) = &entry else { return Err(Refusal::Malformed) };
    if let Some(Value::Str(key)) = members.get("key")
        && !seen.insert(key.clone())
    {
        return Err(Refusal::Malformed);
    }
    let for_scripts = matches!(members.get("uses"), Some(Value::Array(uses))
        if uses.iter().any(|name| *name == Value::Str(USE_SCRIPT.to_owned())));
    if !for_scripts {
        return Ok(None);
    }
    let KeyEntry { key, name, uses } = json::from_value(entry).map_err(|_| Refusal::Malformed)?;
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-';
    if !(1..=8).contains(&uses.len())
        || !uses.iter().all(|name| is_name(name, 32, allowed))
        || !uses.windows(2).all(|pair| matches!(pair, [first, second] if first < second))
        || !(1..=128).contains(&name.len())
        || name.chars().any(char::is_control)
    {
        return Err(Refusal::Malformed);
    }
    let key = key_from_b64(KeyFamily::Operator, &key).ok_or(Refusal::Malformed)?;
    Ok(Some((key, name)))
}

/// The root key a PC trusts after a trust change (`SI-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewRoot {
    /// The new root public key, of the same tenant.
    pub root: PublicKey,
    /// The lowest serial of a list it signs.
    pub min_list_serial: u64,
}

/// A change of trust on one PC, signed by the root key that the PC trusts now (`SI-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustChange {
    /// The tenant.
    pub tenant_id: Id,
    /// The one PC.
    pub target: Target,
    /// Higher than that of every trust change the PC has accepted.
    pub serial: u64,
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// When it ends.
    pub expires_ms: u64,
    /// The root key the PC trusts from now on (`replace_root`), or `None` when it leaves the mode (`leave`).
    pub new_root: Option<NewRoot>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NewRootWire {
    root: FixedBytes<32>,
    min_list_serial: u64,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct TrustChangeWire {
    tenant_id: Id,
    target: Target,
    serial: u64,
    signed_ms: u64,
    expires_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    new_root: Option<NewRootWire>,
}

impl TrustChange {
    /// Signs it with the root key that the PC trusts now, as the holder's tool does.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not a tenant root key, or a PC would refuse the form.
    pub fn sign(&self, root: &SigningKey) -> Result<Envelope, EncodeError> {
        let payload = self.to_payload()?;
        Self::from_payload(&payload).map_err(|_| EncodeError(DecodeError::Invalid))?;
        Envelope::seal(root, Purpose::TrustChange, &root.public_key().key_id(), payload)
            .map_err(|_| EncodeError(DecodeError::Invalid))
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        let kind = if self.new_root.is_some() { "replace_root" } else { "leave" };
        let new_root = self
            .new_root
            .as_ref()
            .map(|new| NewRootWire { root: FixedBytes(new.root.to_bytes()), min_list_serial: new.min_list_serial });
        let wire = TrustChangeWire {
            tenant_id: self.tenant_id.clone(),
            target: self.target.clone(),
            serial: self.serial,
            signed_ms: self.signed_ms,
            expires_ms: self.expires_ms,
            new_root,
        };
        write_payload(&wire, Some(kind), SMALL_STATEMENT_BYTES)
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, SMALL_STATEMENT_BYTES, &["leave", "replace_root"])?;
        let kind = take_kind(&mut members)?;
        let wire: TrustChangeWire = body(members)?;
        let new_root = match (kind.as_str(), wire.new_root) {
            ("leave", None) => None,
            ("replace_root", Some(new)) if is_serial(new.min_list_serial) => Some(NewRoot {
                root: PublicKey::from_bytes(KeyFamily::TenantRoot, &new.root.0).map_err(|_| Refusal::Malformed)?,
                min_list_serial: new.min_list_serial,
            }),
            _ => return Err(Refusal::Malformed),
        };
        let valid = is_serial(wire.serial)
            && wire.target.is_valid()
            && life_is_valid(wire.signed_ms, wire.expires_ms, STATEMENT_LIFE_MS);
        if !valid {
            return Err(Refusal::Malformed);
        }
        let change = Self {
            tenant_id: wire.tenant_id,
            target: wire.target,
            serial: wire.serial,
            signed_ms: wire.signed_ms,
            expires_ms: wire.expires_ms,
            new_root,
        };
        super::in_one_form(bytes, change.to_payload())?;
        Ok(change)
    }

    /// The anchor in force after it, or `None` when the PC leaves the mode.
    #[must_use]
    pub fn anchor_after(&self) -> Option<TrustAnchor> {
        self.new_root.as_ref().map(|new| TrustAnchor {
            tenant_id: self.tenant_id.clone(),
            root: new.root,
            min_list_serial: new.min_list_serial,
        })
    }
}

/// Judges a trust change that the server carried to this PC (`SI-7`). `highest_serial` is that of the last one the
/// PC accepted, or 0.
///
/// # Errors
///
/// The [`Refusal`] of the first check that failed. Nothing changes on the PC.
pub fn check_trust_change(envelope: &Envelope, pc: &Pc<'_>, highest_serial: u64) -> Result<TrustChange, Refusal> {
    check_envelope(envelope, Purpose::TrustChange, SMALL_STATEMENT_BYTES)?;
    let opened = open_with(envelope, Purpose::TrustChange, std::iter::once(pc.anchor.root()))?;
    let change = TrustChange::from_payload(opened.bytes)?;
    if change.tenant_id != *pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    change.target.check(pc)?;
    pc.clocks.check_times(change.signed_ms, change.expires_ms)?;
    if change.signed_ms <= pc.ledger.mark_ms() {
        return Err(Refusal::TooOld);
    }
    if change.serial <= highest_serial {
        return Err(Refusal::StaleSerial);
    }
    Ok(change)
}

/// How far ahead of the server's time a mark may be before it looks like a wrong clock (`SI-38`): an hour.
const MARK_LOOKS_WRONG_MS: u64 = 60 * 60 * 1000;

/// What a PC in the mode says about itself (`SI-38`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustReport {
    /// The tenant its anchor names.
    pub tenant_id: Id,
    /// The root public key in force.
    pub root: FixedBytes<32>,
    /// The serial of its key list, if it holds one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_serial: Option<u64>,
    /// When that list ends.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub list_expires_ms: Option<u64>,
    /// What was signed at or before this time it refuses (`SI-5`), or 0.
    pub mark_ms: u64,
    /// The names of what it enforces: [`USE_SCRIPT`] for the check of a script.
    pub enforces: Vec<String>,
}

/// What a PC has reported about the mode.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Reported<'a> {
    /// Nothing: its agent is too old, or it never connected.
    Nothing,
    /// That it holds no anchor.
    NoAnchor,
    /// That it is in the mode and cannot read what it trusts (`SI-9`).
    NoRecord,
    /// That it holds one.
    Anchor(&'a TrustReport),
}

/// How a PC is counted and shown (`SI-38`). Only [`Self::Contained`] is ever counted as protected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub enum Containment {
    /// It reported nothing about the mode.
    Unknown,
    /// It holds no anchor.
    NotInMode,
    /// It is in the mode and cannot read what it trusts, or its mark is far ahead. Nothing new runs there until somebody
    /// starts a new record on the PC.
    NeedsRepair,
    /// It trusts another root key or another tenant than this tenant has.
    OtherAnchor,
    /// It holds the anchor and does not check scripts.
    NotEnforcing,
    /// It holds the anchor and no key list that is good now. It runs nothing.
    NoKeyList,
    /// It runs only what an operator of this tenant signed.
    Contained,
}

/// Which of them a PC is, from what it reported and never from the tenant's setting. The first that fits decides.
#[must_use]
pub fn containment(tenant_id: &Id, root: Option<&PublicKey>, reported: Reported<'_>, now_ms: u64) -> Containment {
    let report = match reported {
        Reported::Nothing => return Containment::Unknown,
        Reported::NoAnchor => return Containment::NotInMode,
        Reported::NoRecord => return Containment::NeedsRepair,
        Reported::Anchor(report) => report,
    };
    // Joining sets the mark 20 minutes ahead. Further ahead, a clock was wrong, and nothing that is signed counts there.
    if report.mark_ms > now_ms.saturating_add(MARK_LOOKS_WRONG_MS) {
        Containment::NeedsRepair
    } else if report.tenant_id != *tenant_id || root.is_none_or(|root| root.to_bytes() != report.root.0) {
        Containment::OtherAnchor
    } else if !report.enforces.iter().any(|name| name == USE_SCRIPT) {
        Containment::NotEnforcing
    } else if report.list_serial.is_none() || report.list_expires_ms.is_none_or(|expires_ms| now_ms >= expires_ms) {
        Containment::NoKeyList
    } else {
        Containment::Contained
    }
}
