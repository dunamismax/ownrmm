//! The statement for one run of one script, its withdrawal, and the check (`SI-15` to `SI-31`).

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::ledger::{Ledger, Started};
use super::trust::{KeyList, TrustAnchor};
use super::{
    Clocks, Field, Refusal, SMALL_STATEMENT_BYTES, STATEMENT_BYTES, STATEMENT_LIFE_MS, body, check_envelope,
    life_is_valid, open_with, read_payload, take_kind, write_payload,
};
use crate::encoding::{Bytes, FixedBytes, Id, Sha256Hex, require};
use crate::error::{DecodeError, EncodeError};
use crate::job::{FullOffer, Interpreter, Script, is_valid_env_name};
use crate::limits::OUTPUT_CAP_BYTES;
use crate::sign::{Envelope, PublicKey, Purpose, SigningKey};

/// The one `kind` of this version (`SI-15`).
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

impl Target {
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

    fn is_valid(&self) -> bool {
        self.args.len() <= 64
            && self.env.len() + self.secret_env.len() <= 64
            && self.env.keys().chain(self.secret_env.keys()).all(|name| is_valid_env_name(name))
            && self.env.keys().all(|name| !self.secret_env.contains_key(name))
            && (1..=86_400).contains(&self.timeout_s)
            && self.output_cap_bytes <= OUTPUT_CAP_BYTES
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
        require(self.is_valid())?;
        Envelope::seal(key, Purpose::Script, &key.public_key().key_id(), self.to_payload()?)
            .map_err(|_| EncodeError(DecodeError::Invalid))
    }

    /// This statement with a signature that was made somewhere else, as the server puts the two together again
    /// (`SI-50`, item 3).
    ///
    /// # Errors
    ///
    /// [`Refusal::Malformed`] when no such statement can be signed, and [`Refusal::BadSignature`] when the signature
    /// is not `key`'s over exactly this statement.
    pub fn with_signature(&self, key: &PublicKey, signature: &FixedBytes<64>) -> Result<Envelope, Refusal> {
        if !self.is_valid() {
            return Err(Refusal::Malformed);
        }
        let envelope = Envelope {
            purpose: Purpose::Script.as_str().to_owned(),
            key_id: key.key_id(),
            payload: Bytes(self.to_payload().map_err(|_| Refusal::Malformed)?),
            signature: *signature,
        };
        envelope.open(Purpose::Script, key).map_err(|_| Refusal::BadSignature)?;
        Ok(envelope)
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
        self.action.first_difference(offered).map_or(Ok(()), |field| Err(Refusal::Mismatch(field)))
    }

    pub(crate) fn to_payload(&self) -> Result<Vec<u8>, EncodeError> {
        write_payload(self, Some(KIND_ONCE), STATEMENT_BYTES)
    }

    fn is_valid(&self) -> bool {
        self.target.is_valid()
            && life_is_valid(self.signed_ms, self.expires_ms, STATEMENT_LIFE_MS)
            && self.action.is_valid()
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let mut members = read_payload(bytes, STATEMENT_BYTES, &[KIND_ONCE])?;
        take_kind(&mut members)?;
        let statement: Self = body(members)?;
        if statement.is_valid() { Ok(statement) } else { Err(Refusal::Malformed) }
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

/// An operator takes a statement back (`SI-21`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Withdrawal {
    /// The tenant.
    pub tenant_id: Id,
    /// The PC the statement was for. It carries no name: a renamed PC still accepts it.
    pub device_id: Id,
    /// When the withdrawal was signed, by the signer's clock.
    pub signed_ms: u64,
    /// What it takes back.
    pub withdrawn: Withdrawn,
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
        life_is_valid(self.withdrawn.signed_ms, self.withdrawn.expires_ms, STATEMENT_LIFE_MS)
    }

    /// Reads a payload whose signature was verified.
    pub(crate) fn from_payload(bytes: &[u8]) -> Result<Self, Refusal> {
        let withdrawal: Self = body(read_payload(bytes, SMALL_STATEMENT_BYTES, &[])?)?;
        if withdrawal.is_valid() { Ok(withdrawal) } else { Err(Refusal::Malformed) }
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
    /// The statements it has used.
    pub ledger: &'a Ledger,
    /// The three clocks, now.
    pub clocks: Clocks,
    /// The identifier it was given when it enrolled.
    pub device_id: &'a Id,
    /// The public half of the key it made when it enrolled.
    pub device_key: &'a PublicKey,
    /// Its name now, byte for byte as it reports it in `hello`, or `None` when it cannot read it.
    pub hostname: Option<&'a str>,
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
}

/// A script that an operator signed for this PC, and that was never used (`SI-32`). **It is not leave to create a
/// process:** [`Ledger::use_once`] uses it up first, and [`check_start`] gives that leave. Only [`check_script`] makes
/// one, and it cannot be copied.
#[derive(Debug, PartialEq, Eq)]
pub struct Authorized {
    statement: ScriptStatement,
    payload_sha256: Sha256Hex,
    signer: String,
}

impl Authorized {
    /// What was signed.
    #[must_use]
    pub const fn statement(&self) -> &ScriptStatement {
        &self.statement
    }

    /// The signer's name on the key list, for a report.
    #[must_use]
    pub fn signer(&self) -> &str {
        &self.signer
    }

    pub(super) fn into_parts(self) -> (ScriptStatement, Sha256Hex) {
        (self.statement, self.payload_sha256)
    }
}

/// Leave to create the process of one statement now (`SI-32`). Only [`check_start`] gives it, for a start that is in the
/// ledger, and it cannot be copied. It is good for this moment alone: the caller awaits nothing between it and the
/// process (`SI-29`), which the type cannot enforce.
#[derive(Debug, PartialEq, Eq)]
#[must_use = "it is good only for the process that is created next"]
pub struct MayStart(ScriptStatement);

impl MayStart {
    /// What may start.
    #[must_use]
    pub const fn statement(&self) -> &ScriptStatement {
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
    check(asked, pc, Some(started)).map(|authorized| MayStart(authorized.statement))
}

fn check(asked: &Asked<'_>, pc: &Pc<'_>, started: Option<&Started>) -> Result<Authorized, Refusal> {
    // Rows 1 to 3.
    let keys = pc.keys_in_force()?;
    // Rows 4 to 7.
    let envelope = asked.statement.ok_or(Refusal::Unsigned)?;
    check_envelope(envelope, Purpose::Script, STATEMENT_BYTES)?;
    let opened = open_with(envelope, Purpose::Script, keys.script_keys())?;
    // Rows 8 and 9.
    let statement = ScriptStatement::from_payload(opened.bytes)?;
    // Rows 10 to 12.
    if statement.tenant_id != *pc.anchor.tenant_id() {
        return Err(Refusal::WrongTenant);
    }
    statement.target.check(pc)?;
    // Rows 13 and 14.
    pc.clocks.check_times(statement.signed_ms, statement.expires_ms)?;
    // Row 15.
    pc.ledger.check(&statement.statement_id, statement.signed_ms, &opened.sha256, started)?;
    // Row 16.
    statement.covers(asked.offer, asked.salt)?;
    let signer = keys.name_of(&envelope.key_id).to_owned();
    Ok(Authorized { statement, payload_sha256: opened.sha256, signer })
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
    if withdrawal.device_id != *pc.device_id {
        return Err(Refusal::WrongDevice);
    }
    pc.clocks.check_signed(withdrawal.signed_ms)?;
    Ok(withdrawal)
}
