//! What an operator signs so that a PC accepts less protection or a removal of its agent
//! (`docs/spec/protection-floor.md`, `PF-13` to `PF-25`, with `PF-24` withdrawn).
//!
//! Which setting an [`Exception`] covers is decided in `ownrmm_policy::floor`, which knows every policy value: here an
//! item is only read and never judged.

use serde::{Deserialize, Serialize};

use super::ledger::Ledger;
use super::request::{CodeText, RequestProblem};
use super::script::{Pc, Target};
use super::trust::KeyList;
use super::{
    Field, KEY_LIST_LIFE_MS, Opened, Refusal, SMALL_STATEMENT_BYTES, STATEMENT_LIFE_MS, body, check_envelope,
    life_is_valid, open_with, read_payload, take_kind, write_payload,
};
use crate::encoding::{Id, Sha256Hex, is_name, require};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, Value};
use crate::limits::KIB;
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};

/// The name of the check that a PC with a floor reports, beside [`super::trust::USE_SCRIPT`] (`PF-22`).
pub const ENFORCES_PROTECTION: &str = "protection";
/// The payload of a tenant's exceptions list, or of the exceptions for one PC (`PF-13`, `PF-14`).
pub const EXCEPTIONS_BYTES: usize = 128 * KIB;
/// The items in one of them.
pub const EXCEPTION_ITEMS: usize = 1024;
/// The longest life of a tenant's exceptions list, and the latest end of an item: 400 days.
pub const EXCEPTIONS_LIFE_MS: u64 = KEY_LIST_LIFE_MS;
/// Most setting names carried in `weakened_settings` or `raised_settings` (`PR-273`, `PR-275`).
pub const MAX_FLOOR_SETTING_NAMES: usize = 32;

/// Validates `weakened_settings` or `raised_settings`: at most 32 names, strictly ascending (unique), each 1..=128
/// ASCII characters from `[a-z0-9_.-]` (`PR-273`, `PR-275`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] if the list exceeds bounds, is unsorted, has duplicates, or has a bad name.
pub fn validate_floor_setting_names(names: &[String]) -> Result<(), DecodeError> {
    let allowed = |byte: u8| byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.');
    require(names.len() <= MAX_FLOOR_SETTING_NAMES)?;
    require(names.iter().all(|name| is_name(name, 128, allowed)))?;
    require(names.windows(2).all(|pair| matches!(pair, [first, second] if first < second)))
}

const KIND_TENANT: &str = "tenant";
const KIND_PC: &str = "pc";
const KIND_REMOVE: &str = "remove_agent";
const KINDS: [&str; 3] = [KIND_TENANT, KIND_PC, KIND_REMOVE];

/// One item: a setting may be as low as `value` (`PF-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// The policy family.
    pub family: String,
    /// A name of `protection-floor.md`, section 3.
    pub setting: String,
    /// What it may be lowered to: a string, an integer, or an object for the update plan. For a list, one member.
    #[serde(with = "wire_value")]
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "unknown"))]
    pub value: Value,
    /// When it ends by itself, if it does (`PF-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
}

/// [`Value`] in a typed body. What is read here came out of [`json::parse`], and what is written goes through it.
pub(super) mod wire_value {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    use super::{Value, json};

    pub(in crate::intent) fn serialize<S: Serializer>(value: &Value, serializer: S) -> Result<S::Ok, S::Error> {
        serde_json::Value::from(value.clone()).serialize(serializer)
    }

    pub(in crate::intent) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        json::from_serde(&value).map_err(|_| D::Error::custom("not a value of the protocol"))
    }
}

impl Exception {
    /// Whether this item has valid family, setting, and value form (independent of any signing timestamp, `PF-13`).
    #[must_use]
    pub fn is_valid_form(&self) -> bool {
        let named = |text: &str| {
            is_name(text, 128, |byte| {
                byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'_' | b'-' | b'.')
            })
        };
        let value = match &self.value {
            Value::Str(text) => (1..=512).contains(&text.len()) && !text.chars().any(char::is_control),
            Value::Int(_) | Value::Object(_) => true,
            Value::Null | Value::Bool(_) | Value::Array(_) => false,
        };
        named(&self.family) && named(&self.setting) && value
    }

    /// Whether this item is valid when signed at `signed_ms` (`PF-13`, `PF-16`).
    #[must_use]
    pub fn is_valid(&self, signed_ms: u64) -> bool {
        self.is_valid_form()
            && self.until_ms.is_none_or(|until_ms| life_is_valid(signed_ms, until_ms, EXCEPTIONS_LIFE_MS))
    }

    /// The order of the items is that of their canonical bytes (`PF-15`).
    fn canonical(&self) -> Option<Vec<u8>> {
        let value = json::from_serde(&serde_json::to_value(self).ok()?).ok()?;
        Some(json::to_canonical(&value))
    }
}

/// Puts items into the one order in which they can be signed, each once (`PF-15`).
#[must_use]
pub fn in_order(mut items: Vec<Exception>) -> Vec<Exception> {
    items.sort_by_cached_key(Exception::canonical);
    items.dedup();
    items
}

fn items_are_valid(items: &[Exception], signed_ms: u64) -> bool {
    if items.len() > EXCEPTION_ITEMS || !items.iter().all(|item| item.is_valid(signed_ms)) {
        return false;
    }
    let bytes: Vec<_> = items.iter().map(Exception::canonical).collect();
    bytes.iter().all(Option::is_some) && bytes.is_sorted_by(|first, second| first < second)
}

fn sign(payload: Vec<u8>, key: &SigningKey) -> Result<Envelope, EncodeError> {
    Envelope::seal(key, Purpose::Protection, &key.public_key().key_id(), payload)
        .map_err(|_| EncodeError(DecodeError::Invalid))
}

/// What every PC of a tenant may have below its floor (`PF-13`). The newest list replaces the older one whole.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TenantExceptions {
    /// The tenant.
    pub tenant_id: Id,
    /// When it was signed, by the signer's clock. A later one is a newer list.
    pub signed_ms: u64,
    /// Until when it can be used: at most 400 days later.
    pub expires_ms: u64,
    /// [`in_order`], at most 1,024.
    pub exceptions: Vec<Exception>,
}

impl TenantExceptions {
    /// Signs it, as the operator's tool does.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not an operator's or a PC would refuse the form.
    pub fn sign(&self, key: &SigningKey) -> Result<Envelope, EncodeError> {
        require(self.is_valid())?;
        sign(self.to_payload()?, key)
    }

    fn is_valid(&self) -> bool {
        life_is_valid(self.signed_ms, self.expires_ms, EXCEPTIONS_LIFE_MS)
            && items_are_valid(&self.exceptions, self.signed_ms)
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        write_payload(self, Some(KIND_TENANT), EXCEPTIONS_BYTES)
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, EXCEPTIONS_BYTES, &KINDS)?;
        if take_kind(&mut members)? != KIND_TENANT {
            return Err(Refusal::Mismatch(Field::Kind));
        }
        let list: Self = body(members)?;
        if !list.is_valid() {
            return Err(Refusal::Malformed);
        }
        super::in_one_form(bytes, list.to_payload())?;
        Ok(list)
    }

    /// Decodes a `kind = "tenant"` envelope payload **without** verifying its signature.
    ///
    /// Strictly for `SI-118` item 2 (`UnknownSigner`, after a previous signer key was removed from the key list) and
    /// read-only status inspection (`MT-286`) where signature validity is reported separately. Never trust the
    /// returned items as an authorization!
    ///
    /// # Errors
    ///
    /// [`Refusal`] if the envelope purpose, size, format, kind, or canonical payload form is invalid.
    pub fn decode_unverified_envelope(envelope: &Envelope) -> Result<Self, Refusal> {
        check_envelope(envelope, Purpose::Protection, EXCEPTIONS_BYTES)?;
        Self::from_payload(&envelope.payload.0)
    }
}

/// Which exceptions list a PC has accepted last. It is kept in the record, also when the list itself has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewestList {
    signed_ms: u64,
    payload_sha256: Sha256Hex,
}

/// What an operator allows on one PC, once (`PF-14`, `PF-23`; `PF-24` withdrawn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcAct {
    /// Its next policy may be this much below the floor: 1 to 1,024 items, [`in_order`].
    Exceptions(Vec<Exception>),
    /// Its agent may be removed.
    RemoveAgent,
}

/// A statement for one PC (`PF-14`, `PF-23`; `PF-24` withdrawn).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcStatement {
    /// The tenant.
    pub tenant_id: Id,
    /// The one PC.
    pub target: Target,
    /// For a removal the `request_id`.
    pub statement_id: Id,
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// When it ends.
    pub expires_ms: u64,
    /// What it allows.
    pub act: PcAct,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PcWire {
    tenant_id: Id,
    target: Target,
    statement_id: Id,
    signed_ms: u64,
    expires_ms: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    exceptions: Option<Vec<Exception>>,
}

impl PcStatement {
    /// Signs it, as the operator's tool does.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not an operator's or a PC would refuse the form.
    pub fn sign(&self, key: &SigningKey) -> Result<Envelope, EncodeError> {
        require(self.is_valid())?;
        sign(self.to_payload()?, key)
    }

    fn is_valid(&self) -> bool {
        let (longest_ms, act) = match &self.act {
            PcAct::Exceptions(items) => {
                (STATEMENT_LIFE_MS, !items.is_empty() && items_are_valid(items, self.signed_ms))
            }
            PcAct::RemoveAgent => (STATEMENT_LIFE_MS, true),
        };
        act && self.target.is_valid() && life_is_valid(self.signed_ms, self.expires_ms, longest_ms)
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        let (kind, max_bytes, exceptions) = match &self.act {
            PcAct::Exceptions(items) => (KIND_PC, EXCEPTIONS_BYTES, Some(items.clone())),
            PcAct::RemoveAgent => (KIND_REMOVE, SMALL_STATEMENT_BYTES, None),
        };
        let wire = PcWire {
            tenant_id: self.tenant_id.clone(),
            target: self.target.clone(),
            statement_id: self.statement_id.clone(),
            signed_ms: self.signed_ms,
            expires_ms: self.expires_ms,
            exceptions,
        };
        write_payload(&wire, Some(kind), max_bytes)
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, EXCEPTIONS_BYTES, &KINDS)?;
        let kind = take_kind(&mut members)?;
        if kind == KIND_TENANT {
            return Err(Refusal::Mismatch(Field::Kind));
        }
        if kind != KIND_PC && bytes.len() > SMALL_STATEMENT_BYTES {
            return Err(Refusal::Malformed);
        }
        let wire: PcWire = body(members)?;
        let act = match (kind.as_str(), wire.exceptions) {
            (KIND_PC, Some(items)) => PcAct::Exceptions(items),
            (KIND_REMOVE, None) => PcAct::RemoveAgent,
            _ => return Err(Refusal::Malformed),
        };
        let statement = Self {
            tenant_id: wire.tenant_id,
            target: wire.target,
            statement_id: wire.statement_id,
            signed_ms: wire.signed_ms,
            expires_ms: wire.expires_ms,
            act,
        };
        if !statement.is_valid() {
            return Err(Refusal::Malformed);
        }
        super::in_one_form(bytes, statement.to_payload())?;
        Ok(statement)
    }
}

/// `PF-18` up to the signature: a key list that is good now, and one of its keys.
fn open<'e, 'p>(envelope: Option<&'e Envelope>, pc: &Pc<'p>) -> Result<(Opened<'e>, &'p KeyList), Refusal> {
    let keys = pc.keys_in_force()?;
    let envelope = envelope.ok_or(Refusal::Unsigned)?;
    check_envelope(envelope, Purpose::Protection, EXCEPTIONS_BYTES)?;
    Ok((open_with(envelope, Purpose::Protection, keys.script_keys())?, keys))
}

/// Judges a tenant's exceptions list (`PF-18`): when it arrives, and again each time a policy needs it. `newest` is
/// what this gave for the last list that was accepted. The mark is not asked: a permission that stands is no run.
///
/// # Errors
///
/// The [`Refusal`] of the first check that failed. The list then covers nothing, and a stored one stays stored.
pub fn check_tenant_exceptions(
    envelope: &Envelope,
    pc: &Pc<'_>,
    newest: Option<&NewestList>,
) -> Result<(TenantExceptions, NewestList), Refusal> {
    let (opened, _) = open(Some(envelope), pc)?;
    let list = TenantExceptions::from_payload(opened.bytes)?;
    if list.tenant_id != *pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    pc.clocks.check_times(list.signed_ms, list.expires_ms)?;
    let this = NewestList { signed_ms: list.signed_ms, payload_sha256: opened.sha256 };
    if newest.is_some_and(|newest| this.signed_ms <= newest.signed_ms && this != *newest) {
        return Err(Refusal::StaleSerial);
    }
    Ok((list, this))
}

/// A statement that an operator signed for this PC and that was never used. **It allows nothing yet:**
/// [`Ledger::use_statement`] uses it up first (`PF-25`). Only the checks here make one, and it cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct Unused {
    statement: PcStatement,
    signer: String,
}

impl Unused {
    /// What was signed.
    #[must_use]
    pub const fn statement(&self) -> &PcStatement {
        &self.statement
    }

    /// The signer's name on the key list, for a report.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    /// The items, when it allows a weaker policy. They count for the policy it is judged with, and the caller uses it
    /// up when that policy is accepted (`PF-14`).
    #[must_use]
    pub fn exceptions(&self) -> &[Exception] {
        match &self.statement.act {
            PcAct::Exceptions(items) => items,
            PcAct::RemoveAgent => &[],
        }
    }
}

/// Leave to do what one statement allows (`PF-25`). Only [`Ledger::use_statement`] gives it, and it cannot be copied.
/// The caller waits until the ledger is durable before it acts.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "the statement is used up"]
pub struct MayAct(PcStatement);

impl MayAct {
    /// What may be done.
    #[must_use]
    pub const fn statement(&self) -> &PcStatement {
        &self.0
    }
}

fn check_statement(envelope: Option<&Envelope>, pc: &Pc<'_>) -> Result<Unused, Refusal> {
    let (opened, keys) = open(envelope, pc)?;
    let statement = PcStatement::from_payload(opened.bytes)?;
    if statement.tenant_id != *pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    statement.target.check(pc)?;
    pc.clocks.check_times(statement.signed_ms, statement.expires_ms)?;
    pc.ledger.check(&statement.statement_id, statement.signed_ms, &opened.sha256, None)?;
    let signer = envelope.map_or("", |envelope| keys.name_of(&envelope.key_id)).to_owned();
    Ok(Unused { statement, signer })
}

/// Judges the exceptions for this one PC (`PF-14`, `PF-18`).
///
/// # Errors
///
/// The [`Refusal`] of the first check that failed, and [`Refusal::Mismatch`] for a statement of another kind.
pub fn check_pc_exceptions(envelope: &Envelope, pc: &Pc<'_>) -> Result<Unused, Refusal> {
    let unused = check_statement(Some(envelope), pc)?;
    match unused.statement.act {
        PcAct::Exceptions(_) => Ok(unused),
        PcAct::RemoveAgent => Err(Refusal::Mismatch(Field::Kind)),
    }
}

/// Judges a removal of the agent that the server asks for with `request_id` (`PF-23`).
///
/// # Errors
///
/// As [`check_pc_exceptions`], [`Refusal::Unsigned`] without a statement, and [`Refusal::Mismatch`] when the request is
/// not the signed one.
pub fn check_removal(envelope: Option<&Envelope>, request_id: &Id, pc: &Pc<'_>) -> Result<Unused, Refusal> {
    let unused = check_statement(envelope, pc)?;
    match unused.statement.act {
        PcAct::RemoveAgent if unused.statement.statement_id == *request_id => Ok(unused),
        PcAct::RemoveAgent => Err(Refusal::Mismatch(Field::RequestId)),
        PcAct::Exceptions(_) => Err(Refusal::Mismatch(Field::Kind)),
    }
}

impl Ledger {
    /// Uses up a statement of [`PcStatement`] (`PF-14`, `PF-25`).
    ///
    /// # Errors
    ///
    /// As [`Ledger::use_once`]. Nothing may be done then.
    pub fn use_statement(&mut self, unused: Unused) -> Result<MayAct, Refusal> {
        let statement = unused.statement;
        self.write(&statement.statement_id, statement.signed_ms, statement.expires_ms)?;
        Ok(MayAct(statement))
    }
}

/// What a protection signing request asks an operator to sign (`MT-288`, `SI-118`–`SI-120`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ProtectionSigningAct {
    /// Replace the tenant's protection exceptions list (`PF-13`, `PF-17`, `SI-118`).
    TenantExceptions {
        /// Currently stored `kind = "tenant"` envelope on the server, if any (verified by the tool against `key_list`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        current_exceptions: Option<Envelope>,
        /// Full desired exceptions list for the tenant.
        desired_exceptions: Vec<Exception>,
    },
    /// Sign a single-use per-PC policy exception statement (`PF-14`, `SI-119`).
    PcException {
        /// Target PC identity (`SI-15`, verified via `SI-111`–`SI-114`).
        target: Target,
        /// Site name as reported by the server (untrusted; labelled as the server's word).
        site: String,
        /// Unique statement identifier (`PF-14`).
        statement_id: Id,
        /// Lowercase hex SHA-256 of the compiled policy this statement is bound to.
        policy_sha256: Sha256Hex,
        /// One or more exception items (`1..=1,024`).
        exceptions: Vec<Exception>,
        /// Statement expiration timestamp (ms, within `STATEMENT_LIFE_MS`).
        expires_ms: u64,
    },
    /// Sign a remote agent removal statement (`PF-23`, `SI-120`).
    RemoveAgent {
        /// Target PC identity (`SI-15`, verified via `SI-111`–`SI-114`).
        target: Target,
        /// Site name as reported by the server (untrusted; labelled as the server's word).
        site: String,
        /// The `device_uninstall_requests.id` (`statement_id` of `remove_agent`, distinct from `request_id`).
        uninstall_request_id: Id,
        /// Statement expiration timestamp (ms, within `STATEMENT_LIFE_MS`).
        expires_ms: u64,
    },
}

/// A protection signing request delivered by `POST /api/v1/signing/open` or read from an offline file
/// (`MT-288`, `SI-118`–`SI-120`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProtectionSigningRequest {
    /// In-memory signing request identifier (`Entry.id`, always fresh).
    pub request_id: Id,
    /// Tenant identifier.
    pub tenant_id: Id,
    /// Server wall clock when opened or exported (ms).
    pub server_ms: u64,
    /// Tenant's `KeyList` envelope (verified by the tool against its local `TrustAnchor`).
    pub key_list: Envelope,
    /// The specific protection act being signed.
    pub protection_act: ProtectionSigningAct,
}

impl ProtectionSigningRequest {
    /// Pre-display structural and bound validation at `now_ms` (`SI-118`–`SI-120`).
    ///
    /// # Errors
    ///
    /// The first [`RequestProblem`] found.
    pub fn check(&self, now_ms: u64) -> Result<(), RequestProblem> {
        match &self.protection_act {
            ProtectionSigningAct::TenantExceptions { current_exceptions: _, desired_exceptions } => {
                if desired_exceptions.len() > EXCEPTION_ITEMS {
                    return Err(RequestProblem::Form);
                }
                if !desired_exceptions.iter().all(|item| item.is_valid(now_ms)) {
                    return Err(RequestProblem::Form);
                }
                let probe = TenantExceptions {
                    tenant_id: self.tenant_id.clone(),
                    signed_ms: now_ms,
                    expires_ms: now_ms.saturating_add(EXCEPTIONS_LIFE_MS),
                    exceptions: in_order(desired_exceptions.clone()),
                };
                if !probe.is_valid() || probe.to_payload().is_err() {
                    return Err(RequestProblem::Form);
                }
            }
            ProtectionSigningAct::PcException {
                target,
                site: _,
                statement_id,
                policy_sha256: _,
                exceptions,
                expires_ms,
            } => {
                if !target.is_valid() || PublicKey::from_bytes(KeyFamily::Device, &target.device_key.0).is_err() {
                    return Err(RequestProblem::Form);
                }
                if !(1..=EXCEPTION_ITEMS).contains(&exceptions.len()) {
                    return Err(RequestProblem::Form);
                }
                if *expires_ms <= now_ms {
                    return Err(RequestProblem::Ended);
                }
                if *expires_ms > now_ms.saturating_add(STATEMENT_LIFE_MS) {
                    return Err(RequestProblem::TooLong);
                }
                if !exceptions.iter().all(|item| item.is_valid(now_ms)) {
                    return Err(RequestProblem::Form);
                }
                let probe = PcStatement {
                    tenant_id: self.tenant_id.clone(),
                    target: target.clone(),
                    statement_id: statement_id.clone(),
                    signed_ms: now_ms,
                    expires_ms: *expires_ms,
                    act: PcAct::Exceptions(in_order(exceptions.clone())),
                };
                if !probe.is_valid() || probe.to_payload().is_err() {
                    return Err(RequestProblem::Form);
                }
            }
            ProtectionSigningAct::RemoveAgent { target, site: _, uninstall_request_id, expires_ms } => {
                if !target.is_valid() || PublicKey::from_bytes(KeyFamily::Device, &target.device_key.0).is_err() {
                    return Err(RequestProblem::Form);
                }
                if *expires_ms <= now_ms {
                    return Err(RequestProblem::Ended);
                }
                if *expires_ms > now_ms.saturating_add(STATEMENT_LIFE_MS) {
                    return Err(RequestProblem::TooLong);
                }
                let probe = PcStatement {
                    tenant_id: self.tenant_id.clone(),
                    target: target.clone(),
                    statement_id: uninstall_request_id.clone(),
                    signed_ms: now_ms,
                    expires_ms: *expires_ms,
                    act: PcAct::RemoveAgent,
                };
                if !probe.is_valid() || probe.to_payload().is_err() {
                    return Err(RequestProblem::Form);
                }
            }
        }
        Ok(())
    }
}

/// Hand-in body for `POST /api/v1/signing/submit-protection` (`MT-288` item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedProtectionRequest {
    /// The 8-character console code.
    pub code: CodeText,
    /// The in-memory signing request identifier.
    pub request_id: Id,
    /// The signed `ownrmm.v1.protection` envelope (`kind = "tenant"`, `"pc"`, or `"remove_agent"`).
    pub envelope: Envelope,
}
