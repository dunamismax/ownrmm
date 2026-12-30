//! The statement for one run of one script, its withdrawal, and the check of every statement about a script (`SI-15` to
//! `SI-31`, `SI-84`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ledger::{Ledger, Over, Started};
use super::request::CODE_ALPHABET;
use super::rule::{KIND_RULE, RuleRun, RuleStatement, WithdrawnRule};
use super::trust::{KeyList, TrustAnchor};
use super::{
    Clocks, Field, Refusal, SIGNER_CLOCK_MS, SMALL_STATEMENT_BYTES, STATEMENT_BYTES, STATEMENT_LIFE_MS, body,
    check_envelope, life_is_valid, open_with, read_payload, take_kind, write_payload,
};
use crate::encoding::{Bytes, FixedBytes, Id, Sha256Hex, require};
use crate::error::{DecodeError, EncodeError};
use crate::job::{FullOffer, Interpreter, Script, is_valid_env_name};
use crate::limits::OUTPUT_CAP_BYTES;
use crate::sign::{Envelope, PublicKey, Purpose, SigningKey};

/// The `kind` of a statement for one run (`SI-15`).
const KIND_ONCE: &str = "once";

/// The PC a statement is for (`SI-15`, `SI-31`). The server chooses the identifier, the PC made the key, and the
/// operator read the name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Target {
    /// The device.
    pub device_id: Id,
    /// The device's own public key (`D-11`). A PC that was reinstalled has another one, whatever identifier it gets.
    pub device_key: FixedBytes<32>,
    /// The name it had when the operator chose it, as it reported it: 1 to 255 bytes.
    pub hostname: String,
}

/// Length of a [`DevicePinCode`] in Crockford Base32 characters (`SI-111`: 80 bits = 16 chars).
const PIN_CODE_CHARS: usize = 16;
/// Canonical display length of a [`DevicePinCode`]: `XXXX-XXXX-XXXX-XXXX`.
pub const PIN_CODE_CANONICAL_BYTES: usize = 19;
/// Maximum input length accepted by [`DevicePinCode::parse_input`] (`SI-111`, item 3).
const PIN_CODE_INPUT_MAX_BYTES: usize = 64;

/// A PC's deterministic 80-bit out-of-band verification code (`SI-111`, `Q-244`).
///
/// Derived solely from `(tenant_id, device_key)` so a compromised server has zero free bits to grind a birthday
/// collision across `PR-133` enrollments. Formatted as four groups of four uppercase characters from the `SI-45`
/// Crockford Base32 alphabet (`XXXX-XXXX-XXXX-XXXX`).
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct DevicePinCode([u8; PIN_CODE_CHARS]);

impl fmt::Debug for DevicePinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DevicePinCode(..)")
    }
}

impl fmt::Display for DevicePinCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.canonical())
    }
}

impl DevicePinCode {
    /// Derives the verification code from `tenant_id` and the raw 32-byte Ed25519 `device_key` (`SI-111`, item 1).
    ///
    /// Preimage: `ownrmm.v1.device-pin\0 || tenant_id || \0 || device_key`.
    #[must_use]
    pub fn derive(tenant_id: &Id, device_key: &[u8; 32]) -> Self {
        let mut hash = Sha256::new();
        hash.update(b"ownrmm.v1.device-pin\0");
        hash.update(tenant_id.as_str().as_bytes());
        hash.update([0]);
        hash.update(device_key);
        let digest = hash.finalize();
        let mut chars = [b'0'; PIN_CODE_CHARS];
        let (chunks, _) = digest[..10].as_chunks::<5>();
        for (half, chunk) in chunks.iter().enumerate() {
            let bits = chunk.iter().fold(0_u64, |acc, byte| (acc << 8) | u64::from(*byte));
            for position in 0..8 {
                let index = usize::try_from((bits >> (35 - 5 * position)) & 0x1f).unwrap_or(0);
                if let (Some(slot), Some(letter)) = (chars.get_mut(half * 8 + position), CODE_ALPHABET.get(index)) {
                    *slot = *letter;
                }
            }
        }
        Self(chars)
    }

    /// Parses a verification code typed by a person (`SI-111`, item 3): either case, ignores `-` and ASCII space,
    /// maps `O` to `0` and `I`/`L` to `1`, rejects input longer than 64 bytes or holding any other character, and
    /// requires exactly 16 alphabet characters.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for any input that does not satisfy `SI-111`, item 3.
    pub fn parse_input(text: &str) -> Result<Self, DecodeError> {
        require(text.len() <= PIN_CODE_INPUT_MAX_BYTES)?;
        let mut chars = [b'0'; PIN_CODE_CHARS];
        let mut len = 0_usize;
        for letter in text.chars().filter(|letter| !matches!(letter, '-' | ' ')) {
            let letter = match letter.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            let byte = u8::try_from(letter).map_err(|_| DecodeError::Invalid)?;
            require(CODE_ALPHABET.contains(&byte))?;
            let slot = chars.get_mut(len).ok_or(DecodeError::Invalid)?;
            *slot = byte;
            len += 1;
        }
        require(len == PIN_CODE_CHARS)?;
        Ok(Self(chars))
    }

    /// Parses a strict canonical 19-byte uppercase `XXXX-XXXX-XXXX-XXXX` code stored on disk (`SI-112`, item 1):
    /// rejects lowercase, spaces, missing hyphens, and `I`/`L`/`O`/`U`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `text` is not in strict canonical form.
    pub fn parse_canonical(text: &str) -> Result<Self, DecodeError> {
        let bytes = text.as_bytes();
        require(bytes.len() == PIN_CODE_CANONICAL_BYTES)?;
        require(bytes.get(4) == Some(&b'-') && bytes.get(9) == Some(&b'-') && bytes.get(14) == Some(&b'-'))?;
        let mut chars = [b'0'; PIN_CODE_CHARS];
        let mut out = 0_usize;
        for group_start in [0_usize, 5, 10, 15] {
            for offset in 0..4 {
                let byte = *bytes.get(group_start + offset).ok_or(DecodeError::Invalid)?;
                require(CODE_ALPHABET.contains(&byte))?;
                let slot = chars.get_mut(out).ok_or(DecodeError::Invalid)?;
                *slot = byte;
                out += 1;
            }
        }
        Ok(Self(chars))
    }

    /// The canonical uppercase grouped form: `XXXX-XXXX-XXXX-XXXX`.
    #[must_use]
    pub fn canonical(&self) -> String {
        let mut out = String::with_capacity(PIN_CODE_CANONICAL_BYTES);
        for (index, byte) in self.0.iter().enumerate() {
            if index > 0 && index % 4 == 0 {
                out.push('-');
            }
            out.push(char::from(*byte));
        }
        out
    }

    /// Constant-time comparison against another [`DevicePinCode`] (`SI-113`, item 4).
    #[must_use]
    pub fn ct_eq(&self, other: &Self) -> bool {
        let mut diff = 0_u8;
        for (a, b) in self.0.iter().zip(&other.0) {
            diff |= a ^ b;
        }
        std::hint::black_box(diff) == 0
    }
}

impl Target {
    /// The deterministic out-of-band verification code for this PC in `tenant_id` (`SI-111`, `Q-244`).
    #[must_use]
    pub fn pin_code(&self, tenant_id: &Id) -> DevicePinCode {
        DevicePinCode::derive(tenant_id, &self.device_key.0)
    }

    pub(super) fn is_valid(&self) -> bool {
        (1..=255).contains(&self.hostname.len())
    }

    /// Rows 11 and 12 of `SI-30`.
    pub(super) fn check(&self, pc: &Pc<'_>) -> Result<(), Refusal> {
        if self.device_id != *pc.device_id || self.device_key.0 != pc.device_key.to_bytes() {
            return Err(Refusal::WrongDevice);
        }
        if pc.hostname != Some(self.hostname.as_str()) {
            return Err(Refusal::WrongHostname);
        }
        Ok(())
    }
}

/// The salt of a statement's secret parameters: 32 bytes from a cryptographic random source, made by the signing
/// tool for one statement (`SI-18`).
///
/// It is as secret as the values it covers. It travels beside the statement and never in it, and is erased with
/// them.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct SecretSalt(pub FixedBytes<32>);

impl fmt::Debug for SecretSalt {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretSalt(32 bytes)")
    }
}

impl SecretSalt {
    /// Overwrites the 32 salt bytes in place (`TM-50`, `SI-18`). Also run automatically on [`Drop`].
    pub fn wipe(&mut self) {
        crate::wipe_bytes(&mut self.0.0);
    }

    /// The commitment to one secret parameter. A name holds no zero byte, so no two pairs of a name and a value
    /// give the same input.
    #[must_use]
    pub fn commit(&self, name: &str, value: &str) -> Sha256Hex {
        let mut hash = Sha256::new();
        hash.update(b"ownrmm.v1.secret-commitment\0");
        hash.update(self.0.0);
        hash.update(name.as_bytes());
        hash.update([0]);
        hash.update(value.as_bytes());
        Sha256Hex(hash.finalize().into())
    }
}

impl Drop for SecretSalt {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Everything that decides what a script's process does, how long and how much it may do it (`SI-16`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Action {
    /// Which interpreter runs it.
    pub interpreter: Interpreter,
    /// SHA-256 of the script's text.
    pub body_sha256: Sha256Hex,
    /// SHA-256 of each argument, in order.
    pub args: Vec<Sha256Hex>,
    /// Each public parameter, with the SHA-256 of its value.
    pub env: BTreeMap<String, Sha256Hex>,
    /// Each secret parameter, with its commitment ([`SecretSalt::commit`]).
    pub secret_env: BTreeMap<String, Sha256Hex>,
    /// SHA-256 of the standard input, when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin_sha256: Option<Sha256Hex>,
    /// 1 to 86,400 seconds.
    pub timeout_s: u32,
    /// 0 to 262,144 bytes of output are kept.
    pub output_cap_bytes: u64,
}

impl Action {
    /// What a script with these limits is. The signing tool calls it on what it showed, and the PC on what it was
    /// offered. The two agree only if nothing changed on the way.
    ///
    /// Every hash is worked out from the value itself. What the script says its own hash is does not count.
    ///
    /// # Errors
    ///
    /// [`Refusal::Mismatch`] with [`Field::SecretEnv`] when the script has a secret parameter and there is no salt,
    /// or names a secret that is not among its parameters.
    pub fn of(
        script: &Script,
        timeout_s: u32,
        output_cap_bytes: u64,
        salt: Option<&SecretSalt>,
    ) -> Result<Self, Refusal> {
        // Taking the value apart makes a member that is added later, and not bound here, an error.
        let Script { interpreter, body, body_sha256: _, args, env: parameters, stdin, secret_env: secrets } = script;
        let mut env = BTreeMap::new();
        let mut secret_env = BTreeMap::new();
        for (name, value) in parameters {
            if secrets.contains(name) {
                let salt = salt.ok_or(Refusal::Mismatch(Field::SecretEnv))?;
                secret_env.insert(name.clone(), salt.commit(name, value));
            } else {
                env.insert(name.clone(), Sha256Hex::of(value.as_bytes()));
            }
        }
        if secrets.iter().any(|name| !parameters.contains_key(name)) {
            return Err(Refusal::Mismatch(Field::SecretEnv));
        }
        Ok(Self {
            interpreter: *interpreter,
            body_sha256: Sha256Hex::of(body.as_bytes()),
            args: args.iter().map(|arg| Sha256Hex::of(arg.as_bytes())).collect(),
            env,
            secret_env,
            stdin_sha256: stdin.as_ref().map(|stdin| Sha256Hex::of(&stdin.0)),
            timeout_s,
            output_cap_bytes,
        })
    }

    /// The same action for the next PC of one request: only the commitments to the secrets differ, by their salt. The
    /// script is not hashed again, which for 100 PCs and a long script is most of the work.
    ///
    /// # Errors
    ///
    /// [`Refusal::Mismatch`] with [`Field::SecretEnv`] when the script has a secret parameter and there is no salt.
    pub fn with_salt(&self, script: &Script, salt: Option<&SecretSalt>) -> Result<Self, Refusal> {
        let mut action = self.clone();
        for (name, commitment) in &mut action.secret_env {
            let (Some(value), Some(salt)) = (script.env.get(name), salt) else {
                return Err(Refusal::Mismatch(Field::SecretEnv));
            };
            *commitment = salt.commit(name, value);
        }
        Ok(action)
    }

    pub(super) fn is_valid(&self) -> bool {
        self.args.len() <= 64
            && self.env.len() + self.secret_env.len() <= 64
            && self.env.keys().chain(self.secret_env.keys()).all(|name| is_valid_env_name(name))
            && self.env.keys().all(|name| !self.secret_env.contains_key(name))
            && (1..=86_400).contains(&self.timeout_s)
            && self.output_cap_bytes <= OUTPUT_CAP_BYTES
    }

    /// Whether what is offered is what was signed.
    pub(super) fn covers(&self, offered: &Self) -> Result<(), Refusal> {
        self.first_difference(offered).map_or(Ok(()), |field| Err(Refusal::Mismatch(field)))
    }

    /// The first member in which `offered` is not what was signed.
    fn first_difference(&self, offered: &Self) -> Option<Field> {
        // Taking the value apart makes a member that is added later, and not compared here, an error.
        let Self { interpreter, body_sha256, args, env, secret_env, stdin_sha256, timeout_s, output_cap_bytes } = self;
        let compared = [
            (*interpreter == offered.interpreter, Field::Interpreter),
            (*body_sha256 == offered.body_sha256, Field::Body),
            (*args == offered.args, Field::Args),
            (*env == offered.env, Field::Env),
            (*secret_env == offered.secret_env, Field::SecretEnv),
            (*stdin_sha256 == offered.stdin_sha256, Field::Stdin),
            (*timeout_s == offered.timeout_s, Field::TimeoutS),
            (*output_cap_bytes == offered.output_cap_bytes, Field::OutputCapBytes),
        ];
        compared.into_iter().find_map(|(same, field)| (!same).then_some(field))
    }
}

/// An operator allows one run of one script on one PC (`SI-15`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScriptStatement {
    /// The tenant.
    pub tenant_id: Id,
    /// The one PC.
    pub target: Target,
    /// The job's `job_id`.
    pub statement_id: Id,
    /// When it was signed, by the signer's clock.
    pub signed_ms: u64,
    /// The job's `expires_ms`.
    pub expires_ms: u64,
    /// What runs.
    pub action: Action,
}

impl ScriptStatement {
    /// Signs it, as the operator's tool does. The server never holds the key.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not an operator's or the statement breaks a rule of `SI-15` to `SI-17`.
    pub fn sign(&self, key: &SigningKey) -> Result<Envelope, EncodeError> {
        seal(key, self.is_valid(), || self.to_payload())
    }

    /// This statement with a signature that was made somewhere else, as the server puts the two together again
    /// (`SI-50`, item 3).
    ///
    /// # Errors
    ///
    /// [`Refusal::Malformed`] when no such statement can be signed, and [`Refusal::BadSignature`] when the signature
    /// is not `key`'s over exactly this statement.
    pub fn with_signature(&self, key: &PublicKey, signature: &FixedBytes<64>) -> Result<Envelope, Refusal> {
        attach(key, signature, self.is_valid(), || self.to_payload())
    }

    /// Row 16 of `SI-30`: whether an offer is what was signed.
    ///
    /// # Errors
    ///
    /// [`Refusal::Mismatch`] with the first member that differs.
    pub fn covers(&self, offer: &FullOffer, salt: Option<&SecretSalt>) -> Result<(), Refusal> {
        // Taking the value apart makes a member that is added later, and not compared here, an error.
        let FullOffer { job_id, created_ms: _, expires_ms, timeout_s, output_cap_bytes, script } = offer;
        if self.statement_id != *job_id {
            return Err(Refusal::Mismatch(Field::JobId));
        }
        if self.expires_ms != *expires_ms {
            return Err(Refusal::Mismatch(Field::ExpiresMs));
        }
        let offered = Action::of(script, *timeout_s, *output_cap_bytes, salt)?;
        self.covers_action(&offered)
    }

    /// The part of row 16 of `SI-30` that is about what runs.
    ///
    /// # Errors
    ///
    /// [`Refusal::Mismatch`] with the first member that differs.
    pub fn covers_action(&self, offered: &Action) -> Result<(), Refusal> {
        self.action.covers(offered)
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        write_payload(self, Some(KIND_ONCE), STATEMENT_BYTES)
    }

    fn is_valid(&self) -> bool {
        self.target.is_valid()
            && life_is_valid(self.signed_ms, self.expires_ms, STATEMENT_LIFE_MS)
            && self.action.is_valid()
    }
}

/// Signs the payload of a statement about a script.
pub(super) fn seal(
    key: &SigningKey,
    is_valid: bool,
    payload: impl FnOnce() -> Result<Vec<u8>, EncodeError>,
) -> Result<Envelope, EncodeError> {
    require(is_valid)?;
    Envelope::seal(key, Purpose::Script, &key.public_key().key_id(), payload()?)
        .map_err(|_| EncodeError(DecodeError::Invalid))
}

/// Puts the payload of a statement about a script together with a signature that was made somewhere else.
pub(super) fn attach(
    key: &PublicKey,
    signature: &FixedBytes<64>,
    is_valid: bool,
    payload: impl FnOnce() -> Result<Vec<u8>, EncodeError>,
) -> Result<Envelope, Refusal> {
    if !is_valid {
        return Err(Refusal::Malformed);
    }
    let envelope = Envelope {
        purpose: Purpose::Script.as_str().to_owned(),
        key_id: key.key_id(),
        payload: Bytes(payload().map_err(|_| Refusal::Malformed)?),
        signature: *signature,
    };
    envelope.open(Purpose::Script, key).map_err(|_| Refusal::BadSignature)?;
    Ok(envelope)
}

/// A statement about a script: for one run, or for a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SignedStatement {
    /// `kind` `once` (`SI-15`).
    Once(ScriptStatement),
    /// `kind` `rule` (`SI-76`).
    Rule(RuleStatement),
}

impl SignedStatement {
    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        match self {
            Self::Once(statement) => statement.to_payload(),
            Self::Rule(statement) => statement.to_payload(),
        }
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, STATEMENT_BYTES, &[KIND_ONCE, KIND_RULE])?;
        let statement =
            if take_kind(&mut members)? == KIND_RULE { Self::Rule(body(members)?) } else { Self::Once(body(members)?) };
        let is_valid = match &statement {
            Self::Once(statement) => statement.is_valid(),
            Self::Rule(statement) => statement.is_valid(),
        };
        if !is_valid {
            return Err(Refusal::Malformed);
        }
        super::in_one_form(bytes, statement.to_payload())?;
        Ok(statement)
    }
}

/// The statement a withdrawal is about, copied from that statement itself (`SI-21`). A PC keeps it with each job it
/// accepts, so that a `job.cancel` can still be written to the ledger when the key list has changed (`SI-22`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawn {
    /// Its identifier.
    pub statement_id: Id,
    /// When it was signed.
    pub signed_ms: u64,
    /// When it ends.
    pub expires_ms: u64,
}

impl From<&ScriptStatement> for Withdrawn {
    fn from(statement: &ScriptStatement) -> Self {
        Self {
            statement_id: statement.statement_id.clone(),
            signed_ms: statement.signed_ms,
            expires_ms: statement.expires_ms,
        }
    }
}

/// What a withdrawal takes back: a statement for one run (`SI-21`), or a rule's (`SI-86`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum TakenBack {
    /// One statement.
    Once(Withdrawn),
    /// A rule's statement and every older one.
    Rule(WithdrawnRule),
}

/// An operator takes a statement back (`SI-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    /// The tenant.
    pub tenant_id: Id,
    /// The PC the statement was for. It carries no name: a renamed PC still accepts it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_id: Option<Id>,
    /// Or `true`: every PC of the tenant, also one that joins later (`SI-100`). For a rule only.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub every_pc: Option<bool>,
    /// When the withdrawal was signed, by the signer's clock.
    pub signed_ms: u64,
    /// What it takes back.
    pub withdrawn: TakenBack,
}

impl Withdrawal {
    /// Signs it, as the operator's tool does.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when the key is not an operator's or the withdrawn statement's life is not a valid one.
    pub fn sign(&self, key: &SigningKey) -> Result<Envelope, EncodeError> {
        require(self.is_valid())?;
        Envelope::seal(key, Purpose::Withdrawal, &key.public_key().key_id(), self.to_payload()?)
            .map_err(|_| EncodeError(DecodeError::Invalid))
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        write_payload(self, None, SMALL_STATEMENT_BYTES)
    }

    fn is_valid(&self) -> bool {
        let is_past = |signed_ms: u64| signed_ms <= self.signed_ms.saturating_add(SIGNER_CLOCK_MS);
        match (&self.device_id, self.every_pc, &self.withdrawn) {
            // Two operators' clocks may differ. A time far ahead would fill a ledger for good, or bar a rule.
            (Some(_), None, TakenBack::Once(once)) => {
                life_is_valid(once.signed_ms, once.expires_ms, STATEMENT_LIFE_MS) && is_past(once.signed_ms)
            }
            (Some(_), None, TakenBack::Rule(rule)) | (None, Some(true), TakenBack::Rule(rule)) => {
                is_past(rule.signed_ms)
            }
            _ => false,
        }
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let withdrawal: Self = body(read_payload(bytes, SMALL_STATEMENT_BYTES, &[])?)?;
        if !withdrawal.is_valid() {
            return Err(Refusal::Malformed);
        }
        super::in_one_form(bytes, withdrawal.to_payload())?;
        Ok(withdrawal)
    }
}

/// What a PC in the mode knows by itself, at the moment of a check. Nothing in it is the server's word but
/// [`Clocks::server_ms`], which can only refuse.
#[derive(Debug, Clone, Copy)]
pub struct Pc<'a> {
    /// The root key in force (`SI-9`).
    pub anchor: &'a TrustAnchor,
    /// The key list it holds, if it holds one.
    pub keys: Option<&'a KeyList>,
    /// The statements it has used, and what it has run of each rule.
    pub ledger: &'a Ledger,
    /// The three clocks, now.
    pub clocks: Clocks,
    /// The identifier it was given when it enrolled.
    pub device_id: &'a Id,
    /// The public half of the key it made when it enrolled.
    pub device_key: &'a PublicKey,
    /// Its name now, byte for byte as it reports it in `hello`, or `None` when it cannot read it.
    pub hostname: Option<&'a str>,
    /// An update of the agent is on probation: no rule runs meanwhile (`SI-82`, item 4).
    pub on_probation: bool,
}

impl<'a> Pc<'a> {
    /// The key list, if the root key in force signed it.
    fn list_in_force(&self) -> Result<&'a KeyList, Refusal> {
        self.keys.filter(|keys| keys.is_under(self.anchor)).ok_or(Refusal::NoKeyList)
    }

    /// Rows 1 to 3 of `SI-30` alone: whether anything can be judged now. What they refuse can pass (`SI-41`), and none of
    /// them looks at the job, so a job that waits need not be read (`SI-68`).
    ///
    /// # Errors
    ///
    /// [`Refusal::NoKeyList`], [`Refusal::NoTime`] or [`Refusal::KeyListExpired`].
    pub fn can_judge(&self) -> Result<(), Refusal> {
        self.keys_in_force().map(|_| ())
    }

    /// Rows 1 to 3 of `SI-30`: a key list, a time, and that the list has not ended.
    pub(super) fn keys_in_force(&self) -> Result<&'a KeyList, Refusal> {
        let keys = self.list_in_force()?;
        if self.clocks.server_ms.is_none() {
            return Err(Refusal::NoTime);
        }
        self.clocks.over(keys.expires_ms()).map_or(Ok(keys), |clock| Err(Refusal::KeyListExpired(clock)))
    }
}

/// What the server asks a PC to run, as it was sent.
#[derive(Debug, Clone, Copy)]
pub struct Asked<'a> {
    /// The offer, before any limit was lowered (`SI-29`).
    pub offer: &'a FullOffer,
    /// The statement that came with it, if one did.
    pub statement: Option<&'a Envelope>,
    /// The salt of its secret parameters, if one came.
    pub salt: Option<&'a SecretSalt>,
    /// The run of a rule that was fixed when the PC accepted the job (`SI-79`, item 1). `None` at the offer.
    pub accepted: Option<&'a RuleRun>,
}

/// A script that an operator signed for this PC, and that was never used (`SI-32`). **It is not leave to create a
/// process:** [`Ledger::use_once`] uses it up first, and [`check_start`] gives that leave. Only [`check_script`] makes
/// one, and it cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct Authorized {
    allowed: Allowed,
    payload_sha256: Sha256Hex,
    signer: String,
}

impl Authorized {
    /// What was signed.
    #[must_use]
    pub const fn allowed(&self) -> &Allowed {
        &self.allowed
    }

    /// The signer's name on the key list, for a report.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    pub(super) fn into_parts(self) -> (Allowed, Sha256Hex) {
        (self.allowed, self.payload_sha256)
    }
}

/// What a check allows: the one run of a statement, or one run of a rule.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Allowed {
    /// The run of this statement (`SI-15`).
    Once(ScriptStatement),
    /// This run of a rule, under this statement (`SI-76`).
    Rule(RuleStatement, RuleRun),
}

impl Allowed {
    /// When its statement was signed, by the signer's clock.
    #[must_use]
    pub const fn signed_ms(&self) -> u64 {
        match self {
            Self::Once(statement) => statement.signed_ms,
            Self::Rule(statement, _) => statement.signed_ms,
        }
    }

    /// What is used up should the job end without a process (`SI-71`, `SI-86`).
    #[must_use]
    pub fn over(&self) -> Over {
        match self {
            Self::Once(statement) => Over::Statement(Withdrawn::from(statement)),
            Self::Rule(_, run) => Over::Run(run.clone()),
        }
    }
}

/// Leave to create the process of one statement now (`SI-32`). Only [`check_start`] gives it, for a start that is in the
/// ledger, and it cannot be copied. It is good for this moment alone: the caller awaits nothing between it and the
/// process (`SI-29`), which the type cannot enforce.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "it is good only for the process that is created next"]
pub struct MayStart(Allowed);

impl MayStart {
    /// What may start.
    #[must_use]
    pub const fn allowed(&self) -> &Allowed {
        &self.0
    }
}

/// Decides whether an operator signed what a PC in the mode was asked to run (`SI-30`), row by row. The first row that
/// fails is the answer.
///
/// It is called at the offer, before a start is asked for, and before the ledger is written, always with what the PC
/// knows at that moment (`SI-29`).
///
/// # Errors
///
/// The [`Refusal`] of the first row that failed. [`Refusal::outcome`] says what becomes of the job.
pub fn check_script(asked: &Asked<'_>, pc: &Pc<'_>) -> Result<Authorized, Refusal> {
    check(asked, pc, None)
}

/// Makes the same check again for a start that is in the ledger already, and allows the one entry it made (`SI-28`,
/// item 1). The caller has waited until the ledger and the journal are durable.
///
/// # Errors
///
/// As [`check_script`].
pub fn check_start(asked: &Asked<'_>, pc: &Pc<'_>, started: &Started) -> Result<MayStart, Refusal> {
    check(asked, pc, Some(started)).map(|authorized| MayStart(authorized.allowed))
}

fn check(asked: &Asked<'_>, pc: &Pc<'_>, started: Option<&Started>) -> Result<Authorized, Refusal> {
    // Rows 1 to 3.
    let keys = pc.keys_in_force()?;
    // Rows 4 to 7.
    let envelope = asked.statement.ok_or(Refusal::Unsigned)?;
    check_envelope(envelope, Purpose::Script, STATEMENT_BYTES)?;
    let opened = open_with(envelope, Purpose::Script, keys.script_keys())?;
    // Rows 8 and 9.
    let statement = SignedStatement::from_payload(opened.bytes)?;
    let (tenant_id, target, signed_ms, expires_ms) = match &statement {
        SignedStatement::Once(once) => (&once.tenant_id, Some(&once.target), once.signed_ms, once.expires_ms),
        SignedStatement::Rule(rule) => (&rule.tenant_id, rule.target.as_ref(), rule.signed_ms, rule.expires_ms),
    };
    // Rows 10 to 12.
    if tenant_id != pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    // A rule without one says in so many words that it is for every PC (`SI-76`).
    if let Some(target) = target {
        target.check(pc)?;
    }
    // Rows 13 and 14.
    pc.clocks.check_times(signed_ms, expires_ms)?;
    let allowed = match statement {
        SignedStatement::Once(once) => {
            // Rows 15 and 16.
            pc.ledger.check(&once.statement_id, once.signed_ms, &opened.sha256, started)?;
            once.covers(asked.offer, asked.salt)?;
            Allowed::Once(once)
        }
        SignedStatement::Rule(rule) => {
            // Rows 15 to 18 of `SI-84`.
            rule.covers(asked)?;
            let recorded =
                started.map(|started| started.run_of(&opened.sha256).ok_or(Refusal::AlreadyUsed)).transpose()?;
            let run = rule.run_now(pc, asked.accepted, recorded)?;
            Allowed::Rule(rule, run)
        }
    };
    let signer = keys.name_of(&envelope.key_id).to_owned();
    Ok(Authorized { allowed, payload_sha256: opened.sha256, signer })
}

/// Checks a withdrawal (`SI-21`). The caller hands what it returns to [`Ledger::withdraw`], and ends the script if
/// it is running. The end of the key list is not asked for: a withdrawal can only stop something.
///
/// # Errors
///
/// The [`Refusal`] of the first check that failed.
pub fn check_withdrawal(envelope: &Envelope, pc: &Pc<'_>) -> Result<Withdrawal, Refusal> {
    let keys = pc.list_in_force()?;
    check_envelope(envelope, Purpose::Withdrawal, SMALL_STATEMENT_BYTES)?;
    let opened = open_with(envelope, Purpose::Withdrawal, keys.script_keys())?;
    let withdrawal = Withdrawal::from_payload(opened.bytes)?;
    if withdrawal.tenant_id != *pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    if withdrawal.device_id.as_ref().is_some_and(|device_id| device_id != pc.device_id) {
        return Err(Refusal::WrongDevice);
    }
    pc.clocks.check_signed(withdrawal.signed_ms)?;
    Ok(withdrawal)
}
