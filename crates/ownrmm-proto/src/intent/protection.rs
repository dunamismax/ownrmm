//! What an operator signs so that a PC accepts less protection, a removal of its agent or a restart
//! (`docs/spec/protection-floor.md`, `PF-13` to `PF-25`).
//!
//! **No agent calls this yet.** `P4.7b` does. Which setting an [`Exception`] covers is decided in
//! `ownrmm_policy::floor`, which knows every policy value: here an item is only read and never judged.

use serde::{Deserialize, Serialize};

use super::ledger::Ledger;
use super::script::{Pc, Target};
use super::trust::KeyList;
use super::{
    Field, KEY_LIST_LIFE_MS, Opened, Refusal, SIGNER_CLOCK_MS, SMALL_STATEMENT_BYTES, STATEMENT_LIFE_MS, body,
    check_envelope, life_is_valid, open_with, read_payload, take_kind, write_payload,
};
use crate::encoding::{Id, Sha256Hex, is_name, require};
use crate::error::{DecodeError, EncodeError};
use crate::json::{self, Value};
use crate::limits::KIB;
use crate::sign::{Envelope, Purpose, SigningKey};

/// The name of the check that a PC with a floor reports, beside [`super::trust::USE_SCRIPT`] (`PF-22`).
pub const ENFORCES_PROTECTION: &str = "protection";
/// The payload of a tenant's exceptions list, or of the exceptions for one PC (`PF-13`, `PF-14`).
pub const EXCEPTIONS_BYTES: usize = 128 * KIB;
/// The items in one of them.
pub const EXCEPTION_ITEMS: usize = 1024;
/// The longest life of a tenant's exceptions list, and the latest end of an item: 400 days.
pub const EXCEPTIONS_LIFE_MS: u64 = KEY_LIST_LIFE_MS;
/// The longest life of a signed restart: the 24 hours of its job (`WU-93`), and a signer's clock (`PF-24`).
pub const RESTART_LIFE_MS: u64 = 24 * 60 * 60 * 1000 + SIGNER_CLOCK_MS;

const KIND_TENANT: &str = "tenant";
const KIND_PC: &str = "pc";
const KIND_REMOVE: &str = "remove_agent";
const KIND_RESTART: &str = "restart";
const KINDS: [&str; 4] = [KIND_TENANT, KIND_PC, KIND_REMOVE, KIND_RESTART];

/// One item: a setting may be as low as `value` (`PF-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    /// The policy family.
    pub family: String,
    /// A name of `protection-floor.md`, section 3.
    pub setting: String,
    /// What it may be lowered to: a string, an integer, or an object for the update plan. For a list, one member.
    #[serde(with = "wire_value")]
    pub value: Value,
    /// When it ends by itself, if it does (`PF-16`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub until_ms: Option<u64>,
}

/// [`Value`] in a typed body. What is read here came out of [`json::parse`], and what is written goes through it.
mod wire_value {
    use serde::{Deserialize, Deserializer, Serialize, Serializer, de::Error as _};

    use super::{Value, json};

    pub(super) fn serialize<S: Serializer>(value: &Value, serializer: S) -> Result<S::Ok, S::Error> {
        serde_json::Value::from(value.clone()).serialize(serializer)
    }

    pub(super) fn deserialize<'de, D: Deserializer<'de>>(deserializer: D) -> Result<Value, D::Error> {
        let value = serde_json::Value::deserialize(deserializer)?;
        json::from_serde(&value).map_err(|_| D::Error::custom("not a value of the protocol"))
    }
}

impl Exception {
    fn is_valid(&self, signed_ms: u64) -> bool {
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
        named(&self.family)
            && named(&self.setting)
            && value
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
}

/// Which exceptions list a PC has accepted last. It is kept in the record, also when the list itself has ended.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NewestList {
    signed_ms: u64,
    payload_sha256: Sha256Hex,
}

/// Whether people who are signed in and away are waited for (`WU-77`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AwaySessions {
    /// Nobody is restarted while somebody is away.
    Wait,
    /// Their notice counts like any other.
    AfterNotice,
}

/// What an operator allows on one PC, once (`PF-14`, `PF-23`, `PF-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PcAct {
    /// Its next policy may be this much below the floor: 1 to 1,024 items, [`in_order`].
    Exceptions(Vec<Exception>),
    /// Its agent may be removed.
    RemoveAgent,
    /// It may be restarted.
    Restart {
        /// As the operator chose for this one request (`WU-93`).
        away_sessions: AwaySessions,
    },
}

/// A statement for one PC (`PF-14`, `PF-23`, `PF-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PcStatement {
    /// The tenant.
    pub tenant_id: Id,
    /// The one PC.
    pub target: Target,
    /// For a removal the `request_id`, for a restart the `job_id`.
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    away_sessions: Option<AwaySessions>,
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
            PcAct::Restart { away_sessions: _ } => (RESTART_LIFE_MS, true),
        };
        act && self.target.is_valid() && life_is_valid(self.signed_ms, self.expires_ms, longest_ms)
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        let (kind, max_bytes, exceptions, away_sessions) = match &self.act {
            PcAct::Exceptions(items) => (KIND_PC, EXCEPTIONS_BYTES, Some(items.clone()), None),
            PcAct::RemoveAgent => (KIND_REMOVE, SMALL_STATEMENT_BYTES, None, None),
            PcAct::Restart { away_sessions } => (KIND_RESTART, SMALL_STATEMENT_BYTES, None, Some(*away_sessions)),
        };
        let wire = PcWire {
            tenant_id: self.tenant_id.clone(),
            target: self.target.clone(),
            statement_id: self.statement_id.clone(),
            signed_ms: self.signed_ms,
            expires_ms: self.expires_ms,
            exceptions,
            away_sessions,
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
        let act = match (kind.as_str(), wire.exceptions, wire.away_sessions) {
            (KIND_PC, Some(items), None) => PcAct::Exceptions(items),
            (KIND_REMOVE, None, None) => PcAct::RemoveAgent,
            (KIND_RESTART, None, Some(away_sessions)) => PcAct::Restart { away_sessions },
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
            PcAct::RemoveAgent | PcAct::Restart { .. } => &[],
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
        PcAct::RemoveAgent | PcAct::Restart { .. } => Err(Refusal::Mismatch(Field::Kind)),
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
        PcAct::Exceptions(_) | PcAct::Restart { .. } => Err(Refusal::Mismatch(Field::Kind)),
    }
}

/// The restart that the server asks for, as it was sent (`WU-93`).
#[derive(Debug, Clone, Copy)]
pub struct RestartAsked<'a> {
    /// The job.
    pub job_id: &'a Id,
    /// The job's end.
    pub expires_ms: u64,
    /// What it says about people who are away.
    pub away_sessions: AwaySessions,
}

/// Judges a restart that the server asks for (`PF-24`).
///
/// # Errors
///
/// As [`check_removal`].
pub fn check_restart(envelope: Option<&Envelope>, asked: &RestartAsked<'_>, pc: &Pc<'_>) -> Result<Unused, Refusal> {
    let unused = check_statement(envelope, pc)?;
    // Taking the value apart makes a member that is added later, and not compared here, an error.
    let RestartAsked { job_id, expires_ms, away_sessions } = asked;
    let PcAct::Restart { away_sessions: signed } = unused.statement.act else {
        return Err(Refusal::Mismatch(Field::Kind));
    };
    let compared = [
        (unused.statement.statement_id == **job_id, Field::JobId),
        (unused.statement.expires_ms == *expires_ms, Field::ExpiresMs),
        (signed == *away_sessions, Field::AwaySessions),
    ];
    match compared.into_iter().find(|(same, _)| !same) {
        Some((_, field)) => Err(Refusal::Mismatch(field)),
        None => Ok(unused),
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
