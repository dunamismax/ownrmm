//! Signed-script mode: what an operator signs, and how a PC checks it (`docs/spec/signed-intent.md`, `SI-n`).
//!
//! The agent keeps its trust with this module, and creates a process in the mode only with what [`check_start`] returns
//! (`SI-70`). The signing tool and the server use [`request`].
//!
//! Everything here is judged against an attacker who holds the server (`SI-1`). So nothing takes the server's
//! word for a fact it could lie about: the caller passes in what the PC knows by itself, as a [`Pc`].
//!
//! - [`trust`]: the anchor a PC is given, the list of operator keys, a change of trust, and what a PC reports.
//! - [`script`]: the statement for one run of one script, its withdrawal, and the check.
//! - [`rule`]: the statement for a rule, which runs many times, and the times of a schedule.
//! - [`ledger`]: which statements were used, and what ran of each rule.
//! - [`protection`]: what lets a PC accept less protection or a removal of its agent (`PF-n`, `PF-24` withdrawn).
//! - [`record`]: the form in which a PC keeps all of it.
//! - [`changes`]: trust changes on their way from the root holder to the PCs.
//! - [`frames`]: what the channel carries about a PC's trust.
//! - [`agent_state`]: what the agent says on its own PC, for the signing tool there.
//! - [`request`]: a run that waits for its signatures, between the server and the signing tool.
//! - [`rule_request`]: a rule that does.

use std::collections::BTreeMap;

use serde::Serialize;
use serde::de::DeserializeOwned;

use crate::encoding::Sha256Hex;
use crate::error::{DecodeError, EncodeError};
use crate::job::AgentJobState;
use crate::json::{self, Value};
use crate::limits::{JOB_LIFE_MS, KIB};
use crate::sign::{Envelope, KeyFamily, PublicKey, Purpose, SignatureError};

pub mod agent_state;
pub mod changes;
pub mod frames;
pub mod ledger;
pub mod protection;
pub mod record;
pub mod request;
pub mod rule;
pub mod rule_request;
pub mod script;
pub mod trust;
pub mod withdrawals;

pub use agent_state::{AGENT_SERVICE, AGENT_STATE_KEY, AGENT_STATE_VALUE, AgentState};
pub use changes::{
    SignedTrustChange, TRUST_CHANGE_TEXT_BYTES, TRUST_CHANGES, TRUST_CHANGES_FILE_BYTES, TRUST_PCS,
    TRUST_PCS_FILE_BYTES, TrustChangesFile, TrustPc, TrustPcsFile, stored_trust_change,
};
pub use frames::{
    PROTECTION_FLOOR_FEATURE, SIGNED_MODE_FEATURE, TrustAck, TrustChangeFrame, TrustExceptions, TrustKeys,
    TrustRefusal, TrustReportFrame, TrustState, TrustWithdraw, protection_floor_negotiated, signed_mode_negotiated,
};
pub use ledger::{Ledger, Over, Started};
pub use protection::{
    ENFORCES_PROTECTION, EXCEPTION_ITEMS, EXCEPTIONS_BYTES, EXCEPTIONS_LIFE_MS, Exception, MAX_FLOOR_SETTING_NAMES,
    MayAct, NewestList, PcAct, PcStatement, ProtectionSigningAct, ProtectionSigningRequest, SignedProtectionRequest,
    TenantExceptions, Unused, check_pc_exceptions, check_removal, check_tenant_exceptions,
    validate_floor_setting_names,
};
pub use record::{
    KEPT_STATEMENT_BYTES, KeptStatement, StoredEntry, StoredFloor, StoredOne, StoredTrust, TRUST_RECORD_BYTES,
};
pub use request::{
    AcceptedStatement, CodeText, KEY_LIST_FILE_BYTES, KeyListFile, OpenSigningRequest, RequestProblem,
    SIGNED_REQUEST_BYTES, SIGNING_REQUEST_BYTES, SIGNING_TARGETS, SecretAsked, SendWithdrawals, SignedRequest,
    SigningCode, SigningRequest, SigningTarget, TargetSignature,
};
pub use rule::{RULE_LIFE_MS, Ran, RuleRun, RuleStatement, RuleTimes, SignedTrigger, UtcOffset, WithdrawnRule};
pub use rule_request::{
    AcceptedRuleStatement, OpenedRequest, RULE_SIGNING_TARGETS, RulePc, RuleSigningRequest, SignedRuleRequest,
};
pub use script::{
    Action, Allowed, Asked, Authorized, DevicePinCode, MayStart, PIN_CODE_CANONICAL_BYTES, Pc, ScriptStatement,
    SecretSalt, SignedStatement, TakenBack, Target, Withdrawal, Withdrawn, check_script, check_start, check_withdrawal,
};
pub use trust::{
    Containment, KeyEntry, KeyList, KeyListDraft, NewRoot, Reported, TrustAnchor, TrustChange, TrustReport,
    check_trust_change, containment, operator_key_from_line, operator_key_line,
};
pub use withdrawals::{
    CALLED_BYTES, OfferedStatement, STATEMENTS, STATEMENTS_FILE_BYTES, SignedWithdrawal, StatementsFile,
    WITHDRAWAL_TEXT_BYTES, WITHDRAWALS, WITHDRAWALS_FILE_BYTES, WithdrawalsFile, rule_signed_ms, stored_withdrawal,
};

/// The payload of a statement about a script (`SI-15`).
pub const STATEMENT_BYTES: usize = 32 * KIB;
/// What a job's statement and its salt take in a `job.offer` at most (`PR-203`, item 5).
pub const SIGNED_OFFER_BYTES: usize = 48 * KIB + 128;
/// The payload of a withdrawal (`SI-21`) or a trust change (`SI-7`).
pub const SMALL_STATEMENT_BYTES: usize = 4 * KIB;
/// The payload of a key list (`SI-11`).
pub const KEY_LIST_BYTES: usize = 128 * KIB;
/// The keys in one list (`SI-11`).
pub const KEY_LIST_ENTRIES: usize = 256;
/// The longest life of a key list: 400 days (`SI-11`).
pub const KEY_LIST_LIFE_MS: u64 = 400 * 24 * 60 * 60 * 1000;
/// How far ahead of the server's time a signature's own time may be, and how far a signer's clock may be behind
/// the server's when a statement is given the longest life: 10 minutes (`SI-17`, `SI-25`).
pub const SIGNER_CLOCK_MS: u64 = 10 * 60 * 1000;
/// How far ahead of the machine's wall clock a signature's own time may be: 24 hours (`SI-25`).
pub const WALL_CLOCK_MS: u64 = 24 * 60 * 60 * 1000;
/// The longest life of a statement: a job's 30 days, and the 10 minutes of [`SIGNER_CLOCK_MS`] (`SI-17`).
pub const STATEMENT_LIFE_MS: u64 = JOB_LIFE_MS + SIGNER_CLOCK_MS;

/// The one format of every payload here (`SI-19`).
const FORMAT: i64 = 1;

/// Which of the three clocks said that something is over (`SI-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Clock {
    /// The signed floor: the one clock the server cannot move.
    SignedFloor,
    /// The server's time, as the agent estimates it (`PR-53`).
    Server,
    /// The machine's own wall clock.
    Wall,
}

impl Clock {
    /// Its name in a report.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::SignedFloor => "signed_floor",
            Self::Server => "server",
            Self::Wall => "wall",
        }
    }
}

/// The three clocks at one moment (`SI-23`). Each can only say no.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Clocks {
    /// [`SignedFloor::at`] now.
    pub signed_floor_ms: u64,
    /// The estimate of `PR-53`, or `None` when there is none.
    pub server_ms: Option<u64>,
    /// The machine's wall clock.
    pub wall_ms: u64,
}

impl Clocks {
    /// The first clock that has reached `expires_ms`. At the limit itself, the time is up (`PR-157`).
    #[must_use]
    pub fn over(&self, expires_ms: u64) -> Option<Clock> {
        if self.signed_floor_ms >= expires_ms {
            Some(Clock::SignedFloor)
        } else if self.server_ms.is_some_and(|now| now >= expires_ms) {
            Some(Clock::Server)
        } else if self.wall_ms >= expires_ms {
            Some(Clock::Wall)
        } else {
            None
        }
    }

    /// `SI-25`: refuses what was signed too far ahead of either clock. Without a server time nothing is judged.
    fn check_signed(&self, signed_ms: u64) -> Result<(), Refusal> {
        let server_ms = self.server_ms.ok_or(Refusal::NoTime)?;
        let ahead = signed_ms > server_ms.saturating_add(SIGNER_CLOCK_MS)
            || signed_ms > self.wall_ms.saturating_add(WALL_CLOCK_MS);
        if ahead { Err(Refusal::SignedInFuture) } else { Ok(()) }
    }

    /// `SI-25` and then the end, by all three clocks (`SI-23`).
    fn check_times(&self, signed_ms: u64, expires_ms: u64) -> Result<(), Refusal> {
        self.check_signed(signed_ms)?;
        self.over(expires_ms).map_or(Ok(()), |clock| Err(Refusal::Expired(clock)))
    }
}

/// The signed floor (`SI-23`, `SI-24`): the earliest that the time can be, from signed times and the time that
/// has passed since. `now_ms` is always the clock of `PR-53`, which no user can set and which counts sleep.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SignedFloor {
    floor_ms: u64,
    as_of_ms: u64,
}

impl SignedFloor {
    /// The floor as it was last saved, or 0 on a PC that has never accepted anything.
    #[must_use]
    pub const fn restore(saved_ms: u64, now_ms: u64) -> Self {
        Self { floor_ms: saved_ms, as_of_ms: now_ms }
    }

    /// The floor now, and the value to save. Time that passes is counted at 999 parts in 1,000, so that a clock
    /// that runs fast never carries the floor ahead of the true time.
    #[must_use]
    pub const fn at(&self, now_ms: u64) -> u64 {
        let passed = now_ms.saturating_sub(self.as_of_ms);
        // Never more than `passed`, and no product that could wrap.
        let counted = passed - passed.div_ceil(1000);
        self.floor_ms.saturating_add(counted)
    }

    /// Something signed at `signed_ms` was accepted. The floor never goes back.
    pub fn accept(&mut self, signed_ms: u64, now_ms: u64) {
        if signed_ms > self.at(now_ms) {
            *self = Self { floor_ms: signed_ms, as_of_ms: now_ms };
        }
    }
}

/// The member of an offer or a request that is not what was signed (`SI-30`, row 16; `PF-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[allow(missing_docs, reason = "each is the member it is named after")]
pub enum Field {
    JobId,
    ExpiresMs,
    Interpreter,
    Body,
    Args,
    Env,
    SecretEnv,
    Stdin,
    TimeoutS,
    OutputCapBytes,
    Kind,
    RequestId,
}

impl Field {
    /// The member's name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::JobId => "job_id",
            Self::ExpiresMs => "expires_ms",
            Self::Interpreter => "interpreter",
            Self::Body => "body",
            Self::Args => "args",
            Self::Env => "env",
            Self::SecretEnv => "secret_env",
            Self::Stdin => "stdin",
            Self::TimeoutS => "timeout_s",
            Self::OutputCapBytes => "output_cap_bytes",
            Self::Kind => "kind",
            Self::RequestId => "request_id",
        }
    }
}

/// Why something signed, or something that should have been, was refused (`SI-30`). It names no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum Refusal {
    /// The PC holds no key list that its root key signed.
    NoKeyList,
    /// The PC has no estimate of the server's time.
    NoTime,
    /// The key list has ended.
    KeyListExpired(Clock),
    /// The offer carries no statement.
    Unsigned,
    /// The envelope or the payload is not in the one form of `SI-20`, or breaks a limit.
    Malformed,
    /// No key on the list with the use `script` has the envelope's `key_id`.
    UnknownSigner,
    /// The signature does not verify.
    BadSignature,
    /// A format or a kind this version does not know (`SI-19`).
    Unsupported,
    /// It is for another tenant.
    WrongTenant,
    /// It is for another PC.
    WrongDevice,
    /// This PC has another name than the operator was shown (`SI-31`), or none it can read.
    WrongHostname,
    /// It was signed by a clock that is far ahead (`SI-25`).
    SignedInFuture,
    /// It has ended.
    Expired(Clock),
    /// It was used.
    AlreadyUsed,
    /// An operator took it back.
    Withdrawn,
    /// It was signed at or before the mark (`SI-5`, `SI-27`).
    TooOld,
    /// The offer is not what was signed.
    Mismatch(Field),
    /// The PC knows a newer statement for this rule (`SI-82`).
    Superseded,
    /// An update of the agent is on probation, and the older one could not read what a rule's run writes (`SI-82`).
    OnProbation,
    /// The server's time and the PC's own clock are too far apart to say when a rule may run (`SI-81`).
    ClocksDiffer,
    /// The PC remembers as many rules as it can (`SI-82`).
    NoRoom,
    /// The rule may not run at this time (`SI-79`).
    OutsideTimes,
    /// Not yet, but soon: one of the two clocks has not reached the time (`SI-81`), or the mark is ahead (`SI-83`).
    NotYet,
    /// It has run as often as it may for now (`SI-80`).
    TooOften,
    /// A key list or a trust change whose serial is not the next one (`SI-7`, `SI-13`), or an exceptions list that is
    /// not later than the last one (`PF-13`).
    StaleSerial,
}

impl Refusal {
    /// The reason's name.
    #[must_use]
    pub const fn reason(self) -> &'static str {
        match self {
            Self::NoKeyList => "no_key_list",
            Self::NoTime => "no_time",
            Self::KeyListExpired(_) => "key_list_expired",
            Self::Unsigned => "unsigned",
            Self::Malformed => "malformed",
            Self::UnknownSigner => "unknown_signer",
            Self::BadSignature => "bad_signature",
            Self::Unsupported => "unsupported",
            Self::WrongTenant => "wrong_tenant",
            Self::WrongDevice => "wrong_device",
            Self::WrongHostname => "wrong_hostname",
            Self::SignedInFuture => "signed_in_future",
            Self::Expired(_) => "expired",
            Self::AlreadyUsed => "already_used",
            Self::Withdrawn => "withdrawn",
            Self::TooOld => "too_old",
            Self::Mismatch(_) => "mismatch",
            Self::Superseded => "superseded",
            Self::OnProbation => "on_probation",
            Self::ClocksDiffer => "clocks_differ",
            Self::NoRoom => "no_room",
            Self::OutsideTimes => "outside_times",
            Self::NotYet => "not_yet",
            Self::TooOften => "too_often",
            Self::StaleSerial => "stale_serial",
        }
    }

    /// The clock or the member the reason is about, if it is about one.
    #[must_use]
    pub const fn detail(self) -> Option<&'static str> {
        match self {
            Self::KeyListExpired(clock) | Self::Expired(clock) => Some(clock.as_str()),
            Self::Mismatch(field) => Some(field.as_str()),
            _ => None,
        }
    }

    /// What becomes of a job that was accepted and is then refused for this reason, before a process exists
    /// (`SI-41`). `None` when the reason can pass: the job waits, and its own end bounds the wait.
    #[must_use]
    pub const fn outcome(self) -> Option<AgentJobState> {
        match self {
            Self::NoKeyList
            | Self::NoTime
            | Self::KeyListExpired(_)
            | Self::OnProbation
            | Self::ClocksDiffer
            | Self::NotYet
            | Self::TooOften => None,
            Self::Expired(_) | Self::OutsideTimes => Some(AgentJobState::Expired),
            Self::Withdrawn => Some(AgentJobState::Cancelled),
            Self::AlreadyUsed => Some(AgentJobState::Interrupted),
            Self::Unsigned
            | Self::Malformed
            | Self::UnknownSigner
            | Self::BadSignature
            | Self::Unsupported
            | Self::WrongTenant
            | Self::WrongDevice
            | Self::WrongHostname
            | Self::SignedInFuture
            | Self::TooOld
            | Self::Mismatch(_)
            | Self::Superseded
            | Self::NoRoom
            | Self::StaleSerial => Some(AgentJobState::FailedToStart),
        }
    }
}

/// A verified payload and the hash of its bytes.
struct Opened<'e> {
    bytes: &'e [u8],
    sha256: Sha256Hex,
}

/// Row 5 of `SI-30`: the purpose, the `key_id` and the size, before any arithmetic.
pub(crate) fn check_envelope(envelope: &Envelope, purpose: Purpose, max_bytes: usize) -> Result<(), Refusal> {
    let payload = envelope.unverified_payload(purpose).map_err(|_| Refusal::Malformed)?;
    if payload.len() > max_bytes { Err(Refusal::Malformed) } else { Ok(()) }
}

/// Verifies a checked envelope against the first of `keys` that signed it. `key_id` only chooses which to try.
fn open_with<'e, 'k>(
    envelope: &'e Envelope,
    purpose: Purpose,
    keys: impl Iterator<Item = &'k PublicKey>,
) -> Result<Opened<'e>, Refusal> {
    let mut refusal = Refusal::UnknownSigner;
    for key in keys.filter(|key| key.key_id() == envelope.key_id) {
        match envelope.open(purpose, key) {
            Ok(bytes) => return Ok(Opened { bytes, sha256: Sha256Hex::of(bytes) }),
            Err(SignatureError::BadSignature) => refusal = Refusal::BadSignature,
            Err(_) => refusal = Refusal::Malformed,
        }
    }
    Err(refusal)
}

fn holds_null(value: &Value) -> bool {
    match value {
        Value::Null => true,
        Value::Array(items) => items.iter().any(holds_null),
        Value::Object(members) => members.values().any(holds_null),
        Value::Bool(_) | Value::Int(_) | Value::Str(_) => false,
    }
}

/// Reads a payload in its one form (`SI-20`) and gives its members without `format`. `kinds` are the kinds this
/// version knows for this purpose, and empty where a payload has none.
fn read_payload(bytes: &[u8], max_bytes: usize, kinds: &[&str]) -> Result<BTreeMap<String, Value>, Refusal> {
    let value = json::parse(bytes, max_bytes).map_err(|_| Refusal::Malformed)?;
    // Row 8 of `SI-30` comes before row 9: a later format or kind may be written in another way.
    let Value::Object(members) = &value else { return Err(Refusal::Malformed) };
    match members.get("format") {
        Some(Value::Int(FORMAT)) => {}
        Some(Value::Int(_)) => return Err(Refusal::Unsupported),
        _ => return Err(Refusal::Malformed),
    }
    if !kinds.is_empty() {
        match members.get("kind") {
            Some(Value::Str(kind)) if kinds.contains(&kind.as_str()) => {}
            Some(Value::Str(_)) => return Err(Refusal::Unsupported),
            _ => return Err(Refusal::Malformed),
        }
    }
    if json::to_canonical(&value) != bytes || holds_null(&value) {
        return Err(Refusal::Malformed);
    }
    let Value::Object(mut members) = value else { return Err(Refusal::Malformed) };
    members.remove("format");
    Ok(members)
}

/// Takes the `kind` out of a payload's members.
fn take_kind(members: &mut BTreeMap<String, Value>) -> Result<String, Refusal> {
    match members.remove("kind") {
        Some(Value::Str(kind)) => Ok(kind),
        _ => Err(Refusal::Malformed),
    }
}

/// Builds a typed body from the members that are left. Every body refuses a member it does not know (`SI-19`).
fn body<T: DeserializeOwned>(members: BTreeMap<String, Value>) -> Result<T, Refusal> {
    json::from_value(Value::Object(members)).map_err(|_| Refusal::Malformed)
}

/// Writes a body as a payload in its one form, with its `format` and, where it has one, its `kind`.
fn write_payload<T: Serialize>(body: &T, kind: Option<&str>, max_bytes: usize) -> Result<Vec<u8>, EncodeError> {
    let invalid = |_| EncodeError(DecodeError::Invalid);
    let value = json::from_serde(&serde_json::to_value(body).map_err(|_| EncodeError(DecodeError::Invalid))?);
    let Value::Object(mut members) = value.map_err(invalid)? else { return Err(EncodeError(DecodeError::Invalid)) };
    members.insert("format".to_owned(), Value::Int(FORMAT));
    if let Some(kind) = kind {
        members.insert("kind".to_owned(), Value::Str(kind.to_owned()));
    }
    let bytes = json::to_canonical(&Value::Object(members));
    json::parse(&bytes, max_bytes)?;
    Ok(bytes)
}

/// `SI-20`: what was read, written again, gives the same bytes. `read_payload` has seen to the canonical form. This sees to
/// what a type can be read from in two ways, as a struct can be read from an array.
fn in_one_form(bytes: &[u8], written: Result<Vec<u8>, EncodeError>) -> Result<(), Refusal> {
    if written.is_ok_and(|written| written == bytes) { Ok(()) } else { Err(Refusal::Malformed) }
}

/// `expires_ms` is after `signed_ms` and at most `longest_ms` after it.
fn life_is_valid(signed_ms: u64, expires_ms: u64, longest_ms: u64) -> bool {
    expires_ms.checked_sub(signed_ms).is_some_and(|life| (1..=longest_ms).contains(&life))
}

/// The first 8 characters of the hexadecimal SHA-256 of `text` (`SI-6`). It catches a slip of the hand.
fn line_check(text: &str) -> String {
    let mut check = Sha256Hex::of(text.as_bytes()).to_string();
    check.truncate(8);
    check
}

/// Hands `data` to every reader of a signed payload, as if its signature had been verified, and to the readers of
/// the two lines a person copies. What a reader accepts has one form (`SI-20`), so writing it again gives `data`.
pub(crate) fn fuzz(data: &[u8]) {
    let root = PublicKey::from_bytes(KeyFamily::TenantRoot, &FUZZ_ROOT);
    if let Ok(statement) = SignedStatement::from_payload(data) {
        assert_eq!(statement.to_payload().as_deref(), Ok(data), "a statement has one form");
    }
    if let Ok(withdrawal) = Withdrawal::from_payload(data) {
        assert_eq!(withdrawal.to_payload().as_deref(), Ok(data), "a withdrawal has one form");
    }
    if let Ok(change) = TrustChange::from_payload(data) {
        assert_eq!(change.to_payload().as_deref(), Ok(data), "a trust change has one form");
    }
    if let Ok(list) = TenantExceptions::from_payload(data) {
        assert_eq!(list.to_payload().as_deref(), Ok(data), "an exceptions list has one form");
    }
    if let Ok(statement) = PcStatement::from_payload(data) {
        assert_eq!(statement.to_payload().as_deref(), Ok(data), "a statement for one PC has one form");
    }
    if let Ok(root) = root
        && let Ok(list) = KeyList::from_payload(data, &root)
    {
        assert!(list.script_keys().all(|key| *key != root && key.family() == KeyFamily::Operator));
        assert!(list.script_keys().count() <= KEY_LIST_ENTRIES);
    }
    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(anchor) = TrustAnchor::parse(text) {
            assert_eq!(anchor.to_string(), text, "a trust line has one form");
        }
        if let Ok(key) = operator_key_from_line(text) {
            assert_eq!(operator_key_line(&key), text, "an operator's line has one form");
        }
        if let Ok(code) = SigningCode::parse(text) {
            assert_eq!(SigningCode::parse(&code.shown()), Ok(code), "a code reads as it is shown");
        }
        if let Ok(pin) = DevicePinCode::parse_input(text) {
            let canonical = pin.canonical();
            assert_eq!(DevicePinCode::parse_canonical(&canonical), Ok(pin), "a pin reads as it is shown");
            assert_eq!(DevicePinCode::parse_input(&canonical), Ok(pin));
        }
        if let Ok(pin) = DevicePinCode::parse_canonical(text) {
            assert_eq!(pin.canonical(), text, "canonical pin has one form");
        }
        let _ = KeyListFile::parse(text);
        if let Ok(file) = TrustPcsFile::parse(text) {
            assert!(file.pcs.len() <= TRUST_PCS && file.pcs.iter().all(|pc| pc.target.is_valid()));
        }
        if let Ok(file) = TrustChangesFile::parse(text) {
            assert!((1..=TRUST_CHANGES).contains(&file.changes().len()));
            assert!(file.changes().iter().all(|signed| signed.change.serial == file.serial()));
        }
        if let Ok(file) = WithdrawalsFile::parse(text) {
            assert!((1..=WITHDRAWALS).contains(&file.withdrawals().len()));
            assert!(file.withdrawals().iter().all(|signed| signed.withdrawal.signed_ms == file.signed_ms()));
        }
        if let Ok(file) = StatementsFile::parse(text) {
            assert!(file.statements.len() <= STATEMENTS);
        }
    }
    match OpenedRequest::read(data, SIGNING_REQUEST_BYTES) {
        Ok(OpenedRequest::Run(request)) if request.check(request.server_ms).is_ok() => {
            assert!((1..=SIGNING_TARGETS).contains(&request.targets.len()));
        }
        Ok(OpenedRequest::Rule(request)) if request.check(request.server_ms).is_ok() => {
            assert!(request.pcs.is_none_or(|pcs| (1..=RULE_SIGNING_TARGETS).contains(&pcs.len())));
        }
        Ok(OpenedRequest::Protection(request)) if request.check(request.server_ms).is_ok() => {}
        _ => {}
    }
    let _ = json::decode::<SignedRequest>(data, SIGNED_REQUEST_BYTES);
    let _ = json::decode::<SignedRuleRequest>(data, SIGNED_REQUEST_BYTES);
    let _ = json::decode::<SignedProtectionRequest>(data, SIGNED_REQUEST_BYTES);
    if let Ok(stored) = StoredTrust::from_bytes(data) {
        let again = stored.to_bytes().and_then(|bytes| StoredTrust::from_bytes(&bytes).map_err(EncodeError));
        assert_eq!(again, Ok(stored), "a record reads as it was written");
    }
    if let Ok(ledger) = serde_json::from_slice::<Ledger>(data) {
        assert!(ledger.len() <= ledger::LEDGER_ENTRIES);
    }
}

/// Some public key, for [`fuzz`]: that of RFC 8032's first test.
const FUZZ_ROOT: [u8; 32] = [
    0xd7, 0x5a, 0x98, 0x01, 0x82, 0xb1, 0x0a, 0xb7, 0xd5, 0x4b, 0xfe, 0xd3, 0xc9, 0x64, 0x07, 0x3a, 0x0e, 0xe1, 0x72,
    0xf3, 0xda, 0xa6, 0x23, 0x25, 0xaf, 0x02, 0x1a, 0x68, 0xf7, 0x07, 0x51, 0x1a,
];
