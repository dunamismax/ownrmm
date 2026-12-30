//! A run that waits for its signatures, as the server hands it to the signing tool and takes it back (`SI-45` to
//! `SI-52`, `MT-164`).
//!
//! The tool believes nothing in a [`SigningRequest`]: it checks the form ([`SigningRequest::check`]), shows every member,
//! and makes the statements from the same value ([`SigningRequest::sign`]). The server makes the same statements from
//! its own copy, and compares ([`SigningRequest::accept`]). Both use this one piece of code, so the two agree about what
//! a statement for a request is.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};

use super::script::{Action, ScriptStatement, SecretSalt, Target};
use super::trust::{KeyList, TrustAnchor};
use super::{Field, Refusal, STATEMENT_LIFE_MS};
use crate::encoding::{Bytes, FixedBytes, Id, OsFamily, Sha256Hex, require};
use crate::error::{DecodeError, EncodeError};
use crate::job::{FullOffer, Interpreter, Script, interpreter_supports_os, is_reserved_env_name, is_valid_env_name};
use crate::json;
use crate::limits::{JOB_LIFE_MS, KIB};
use crate::sign::{Envelope, KeyFamily, PublicKey, SigningKey};

/// The PCs of one request (`SI-49`).
pub const SIGNING_TARGETS: usize = 100;
/// A request as the tool reads it: a script of 256 KiB can grow sixfold in JSON, and a rule can have 1,000 PCs whose names
/// and sites do.
pub const SIGNING_REQUEST_BYTES: usize = 4 * 1024 * KIB;
/// What the tool sends back: 100 signatures and salts with the secrets, or 1,000 signatures of a rule.
pub const SIGNED_REQUEST_BYTES: usize = 512 * KIB;
/// The file in which a key list travels (`SI-52`).
pub const KEY_LIST_FILE_BYTES: usize = 256 * KIB;

/// The letters and digits of a code: no `I`, `L`, `O` or `U`, which are mistaken for others or spell words.
pub(super) const CODE_ALPHABET: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const CODE_CHARACTERS: usize = 8;

/// The code that brings a tool to its request (`SI-45`): 40 random bits as 8 letters and digits.
#[derive(Clone, PartialEq, Eq)]
pub struct SigningCode(String);

impl fmt::Debug for SigningCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SigningCode(..)")
    }
}

impl Drop for SigningCode {
    fn drop(&mut self) {
        crate::wipe_string(&mut self.0);
    }
}

impl SigningCode {
    /// A code from 5 random bytes that the caller drew.
    #[must_use]
    pub fn from_random(bytes: [u8; 5]) -> Self {
        let bits = bytes.iter().fold(0_u64, |bits, byte| (bits << 8) | u64::from(*byte));
        let letter = |position: usize| {
            let index = usize::try_from((bits >> (35 - 5 * position)) & 0x1f).unwrap_or(0);
            char::from(CODE_ALPHABET.get(index).copied().unwrap_or(b'0'))
        };
        Self((0..CODE_CHARACTERS).map(letter).collect())
    }

    /// Reads a code as a person types it: in either case, with or without the dash or spaces, and with the letters
    /// that a code never holds read as the digits they look like.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for anything else.
    pub fn parse(text: &str) -> Result<Self, DecodeError> {
        require(text.len() <= 32)?;
        let mut code = String::with_capacity(CODE_CHARACTERS);
        for letter in text.chars().filter(|letter| !matches!(letter, '-' | ' ')) {
            let letter = match letter.to_ascii_uppercase() {
                'O' => '0',
                'I' | 'L' => '1',
                other => other,
            };
            require(u8::try_from(letter).is_ok_and(|byte| CODE_ALPHABET.contains(&byte)))?;
            code.push(letter);
        }
        require(code.len() == CODE_CHARACTERS)?;
        Ok(Self(code))
    }

    /// The code as the console shows it: `K7QF-2MXD`.
    #[must_use]
    pub fn shown(&self) -> String {
        let (first, second) = self.0.split_at(CODE_CHARACTERS / 2);
        format!("{first}-{second}")
    }

    /// What the server keeps of it.
    #[must_use]
    pub fn sha256(&self) -> Sha256Hex {
        Sha256Hex::of(self.0.as_bytes())
    }
}

/// What the tool sends to fetch a request (`MT-164`, item 3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OpenSigningRequest {
    /// The code, as it was typed or shown.
    pub code: CodeText,
}

/// `POST /api/v1/signing/withdraw` (`MT-211`): what an operator took back, from the tool.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SendWithdrawals {
    /// The code that the console shows for this (`MT-210`).
    pub code: CodeText,
    /// The text of the file that the tool wrote (`SI-103`).
    pub file: String,
}

/// The text of a code on its way. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct CodeText(pub String);

impl fmt::Debug for CodeText {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("CodeText(..)")
    }
}

impl Drop for CodeText {
    fn drop(&mut self) {
        crate::wipe_string(&mut self.0);
    }
}

/// A secret parameter that the tool asks its operator for (`SI-48`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretAsked {
    /// Its name.
    pub name: String,
    /// Whether the script needs it. One that is not needed may be left empty.
    pub required: bool,
}

/// One PC of a request.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningTarget {
    /// The job that will run there, and the statement's identifier (`SI-15`).
    pub job_id: Id,
    /// The PC.
    pub target: Target,
    /// The name of its site, by the server's word.
    pub site: String,
}

/// A run that waits for its signatures. Every member is the server's word, and the tool shows every one that decides
/// what is signed.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SigningRequest {
    /// The request.
    pub request_id: Id,
    /// The tenant (`SI-44`).
    pub tenant_id: Id,
    /// The server's clock when it answered.
    pub server_ms: u64,
    /// When the jobs end.
    pub expires_ms: u64,
    /// Which interpreter runs the script.
    pub interpreter: Interpreter,
    /// The script's text.
    pub body: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its public parameters.
    pub env: BTreeMap<String, String>,
    /// Its standard input.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Bytes>,
    /// Its secret parameters, by name, in ascending order.
    pub secrets: Vec<SecretAsked>,
    /// 1 to 86,400 seconds.
    pub timeout_s: u32,
    /// 0 to 262,144 bytes of output are kept.
    pub output_cap_bytes: u64,
    /// The PCs: 1 to 100.
    pub targets: Vec<SigningTarget>,
    /// The tenant's key list, as the server has it. The tool uses it to tell its operator early what a PC would refuse.
    pub key_list: Envelope,
}

impl fmt::Debug for SigningRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PR-144, item 4: names and sizes, never a value.
        f.debug_struct("SigningRequest")
            .field("request_id", &self.request_id)
            .field("tenant_id", &self.tenant_id)
            .field("body_bytes", &self.body.len())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("secrets", &self.secrets)
            .field("targets", &self.targets.len())
            .finish_non_exhaustive()
    }
}

/// Why the tool does not sign a request, or the server does not take what came back. It names no value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
#[non_exhaustive]
pub enum RequestProblem {
    /// A PC, a device key or a job is named twice.
    RepeatedTarget,
    /// It names no PC, or more than [`SIGNING_TARGETS`].
    TargetCount,
    /// It has ended, by the clock that asked.
    Ended,
    /// It ends more than 30 days ahead.
    TooLong,
    /// The script, a parameter or a limit is one that an agent refuses.
    Form,
    /// A schedule has no time before the signature ends.
    NoSlot,
    /// The secrets are not the ones that were asked for.
    Secrets,
    /// The signatures are not one for each PC of this request.
    Signatures,
    /// A signature does not fit the statement that this request makes.
    Mismatch,
    /// The key is not on the list, or the list is not one that a PC would use.
    Signer(Refusal),
}

/// The signatures of one request, as the tool hands them in (`SI-50`, item 3).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedRequest {
    /// The code.
    pub code: CodeText,
    /// The request.
    pub request_id: Id,
    /// The signing key's short name (`PR-97`). It selects a key and proves nothing.
    pub key_id: String,
    /// When the statements were signed, by the signer's clock: one time for all.
    pub signed_ms: u64,
    /// One for each PC, in the request's order.
    pub signatures: Vec<TargetSignature>,
    /// The secret parameters that the operator typed.
    pub secrets: BTreeMap<String, String>,
}

impl fmt::Debug for SignedRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SignedRequest")
            .field("request_id", &self.request_id)
            .field("key_id", &self.key_id)
            .field("signatures", &self.signatures.len())
            .field("secrets", &self.secrets.keys().collect::<Vec<_>>())
            .finish_non_exhaustive()
    }
}

impl SignedRequest {
    /// Overwrites the signing code, secret parameter values, and target salts in place (`TM-50`, `SI-18`).
    /// Also run automatically on [`Drop`].
    pub fn wipe(&mut self) {
        crate::wipe_string(&mut self.code.0);
        for value in self.secrets.values_mut() {
            crate::wipe_string(value);
        }
        for target in &mut self.signatures {
            if let Some(salt) = &mut target.salt {
                salt.wipe();
            }
        }
    }
}

impl Drop for SignedRequest {
    fn drop(&mut self) {
        self.wipe();
    }
}

/// Drops a temporary [`Script`] while wiping any secret values copied into `script.env` (`TM-50`, `SI-18`).
struct WipedScript(Script);

impl Drop for WipedScript {
    fn drop(&mut self) {
        self.0.wipe_secrets();
    }
}

/// Drops a temporary [`FullOffer`] while wiping any secret values copied into `offer.script.env` (`TM-50`, `SI-18`).
struct WipedOffer(FullOffer);

impl Drop for WipedOffer {
    fn drop(&mut self) {
        self.0.script.wipe_secrets();
    }
}

/// Drops a secret parameter map while wiping every value on early error return (`TM-50`, `SI-18`).
struct WipedSecrets(BTreeMap<String, String>);

impl Drop for WipedSecrets {
    fn drop(&mut self) {
        for value in self.0.values_mut() {
            crate::wipe_string(value);
        }
    }
}

/// The signature for one PC.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TargetSignature {
    /// The job.
    pub job_id: Id,
    /// The signature over the statement for it.
    pub signature: FixedBytes<64>,
    /// The salt of its secret parameters, when there are any (`SI-18`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub salt: Option<SecretSalt>,
}

/// One statement that the server has checked and keeps with its job (`SI-51`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AcceptedStatement {
    /// What was signed.
    pub statement: ScriptStatement,
    /// The statement as it will travel.
    pub envelope: Envelope,
    /// The salt of its secrets.
    pub salt: Option<SecretSalt>,
}

impl AcceptedStatement {
    /// Whether a job that ends at `expires_ms` and runs `script` is exactly what was signed: row 16 of `SI-30`, which the
    /// PC checks again. `action` is [`Action::of`] for the same script and any salt.
    ///
    /// # Errors
    ///
    /// [`Refusal::Mismatch`] with the first member that differs.
    pub fn covers(&self, expires_ms: u64, script: &Script, action: &Action) -> Result<(), Refusal> {
        if self.statement.expires_ms != expires_ms {
            return Err(Refusal::Mismatch(Field::ExpiresMs));
        }
        self.statement.covers_action(&action.with_salt(script, self.salt.as_ref())?)
    }
}

impl SigningRequest {
    /// The checks of `SI-49`, item 1, by the clock of whoever asks.
    ///
    /// # Errors
    ///
    /// The first [`RequestProblem`] found.
    pub fn check(&self, now_ms: u64) -> Result<(), RequestProblem> {
        if !(1..=SIGNING_TARGETS).contains(&self.targets.len()) {
            return Err(RequestProblem::TargetCount);
        }
        let mut jobs = BTreeSet::new();
        let mut devices = BTreeSet::new();
        let mut keys = BTreeSet::new();
        for SigningTarget { job_id, target, site: _ } in &self.targets {
            if !jobs.insert(job_id) || !devices.insert(&target.device_id) || !keys.insert(target.device_key.0) {
                return Err(RequestProblem::RepeatedTarget);
            }
            if !target.is_valid() || PublicKey::from_bytes(KeyFamily::Device, &target.device_key.0).is_err() {
                return Err(RequestProblem::Form);
            }
        }
        if self.expires_ms <= now_ms {
            return Err(RequestProblem::Ended);
        }
        if self.expires_ms - now_ms > STATEMENT_LIFE_MS {
            return Err(RequestProblem::TooLong);
        }
        let ascending = self.secrets.windows(2).all(|pair| matches!(pair, [a, b] if a.name < b.name));
        let names = || self.env.keys().chain(self.secrets.iter().map(|secret| &secret.name));
        if !ascending
            || self.secrets.iter().any(|secret| self.env.contains_key(&secret.name))
            || !names().all(|name| is_valid_env_name(name) && !is_reserved_env_name(name))
        {
            return Err(RequestProblem::Form);
        }
        // With every secret there and empty: the form of what will run, whatever is typed.
        let secrets = self.secrets.iter().map(|secret| (secret.name.clone(), String::new())).collect();
        self.check_script(&self.script(&secrets))
    }

    fn check_script(&self, script: &Script) -> Result<(), RequestProblem> {
        let offer = WipedOffer(FullOffer {
            job_id: self.request_id.clone(),
            created_ms: self.expires_ms.saturating_sub(JOB_LIFE_MS),
            expires_ms: self.expires_ms,
            timeout_s: self.timeout_s,
            output_cap_bytes: self.output_cap_bytes,
            script: script.clone(),
        });
        let on_windows = interpreter_supports_os(self.interpreter, OsFamily::Windows);
        if offer.0.validate().is_err() || (on_windows && script.check_for(OsFamily::Windows).is_err()) {
            return Err(RequestProblem::Form);
        }
        Ok(())
    }

    /// The script with these secrets, as an agent would be offered it.
    fn script(&self, secrets: &BTreeMap<String, String>) -> Script {
        let mut script = Script::new(self.interpreter, self.body.clone());
        script.args.clone_from(&self.args);
        script.env.clone_from(&self.env);
        script.env.extend(secrets.iter().map(|(name, value)| (name.clone(), value.clone())));
        script.stdin.clone_from(&self.stdin);
        script.secret_env = secrets.keys().cloned().collect();
        script
    }

    /// Whether these are secrets that were asked for, with every required one.
    fn check_secrets(&self, secrets: &BTreeMap<String, String>) -> Result<(), RequestProblem> {
        let asked: BTreeSet<&str> = self.secrets.iter().map(|secret| secret.name.as_str()).collect();
        let known = secrets.keys().all(|name| asked.contains(name.as_str()));
        let complete = self.secrets.iter().all(|secret| !secret.required || secrets.contains_key(&secret.name));
        if known && complete { Ok(()) } else { Err(RequestProblem::Secrets) }
    }

    /// The statements of this request (`SI-15`, `SI-16`): one for each PC, all signed at `signed_ms`.
    fn statements(
        &self,
        signed_ms: u64,
        secrets: &BTreeMap<String, String>,
        salts: &[Option<&SecretSalt>],
    ) -> Result<Vec<ScriptStatement>, RequestProblem> {
        self.check(signed_ms)?;
        self.check_secrets(secrets)?;
        let script = WipedScript(self.script(secrets));
        self.check_script(&script.0)?;
        if salts.len() != self.targets.len() {
            return Err(RequestProblem::Signatures);
        }
        let mut statements = Vec::with_capacity(self.targets.len());
        if salts.iter().any(|salt| salt.is_some() == secrets.is_empty()) {
            return Err(RequestProblem::Signatures);
        }
        let first = salts.first().copied().flatten();
        let of_first =
            Action::of(&script.0, self.timeout_s, self.output_cap_bytes, first).map_err(|_| RequestProblem::Form)?;
        for (target, salt) in self.targets.iter().zip(salts) {
            let action = of_first.with_salt(&script.0, *salt).map_err(|_| RequestProblem::Form)?;
            statements.push(ScriptStatement {
                tenant_id: self.tenant_id.clone(),
                target: target.target.clone(),
                statement_id: target.job_id.clone(),
                signed_ms,
                expires_ms: self.expires_ms,
                action,
            });
        }
        Ok(statements)
    }

    /// Signs the request, one statement for each PC (`SI-50`). The tool calls it with what it has shown to its end.
    /// `salts` are fresh random bytes, one for each PC, and are used only when there is a secret.
    ///
    /// # Errors
    ///
    /// A [`RequestProblem`] when the request breaks a check of `SI-49`, the secrets are not the ones asked for, or the
    /// key is not an operator's.
    pub fn sign(
        &self,
        key: &SigningKey,
        code: &SigningCode,
        signed_ms: u64,
        secrets: BTreeMap<String, String>,
        salts: &[SecretSalt],
    ) -> Result<SignedRequest, RequestProblem> {
        let mut secrets = WipedSecrets(secrets);
        if salts.len() != self.targets.len() {
            return Err(RequestProblem::Signatures);
        }
        let used: Vec<Option<&SecretSalt>> = salts.iter().map(|salt| (!secrets.0.is_empty()).then_some(salt)).collect();
        let statements = self.statements(signed_ms, &secrets.0, &used)?;
        let mut signatures = Vec::with_capacity(statements.len());
        for (statement, salt) in statements.iter().zip(used) {
            let envelope = statement.sign(key).map_err(|_| RequestProblem::Form)?;
            signatures.push(TargetSignature {
                job_id: statement.statement_id.clone(),
                signature: envelope.signature,
                salt: salt.cloned(),
            });
        }
        Ok(SignedRequest {
            code: CodeText(code.shown()),
            request_id: self.request_id.clone(),
            key_id: key.public_key().key_id(),
            signed_ms,
            signatures,
            secrets: std::mem::take(&mut secrets.0),
        })
    }

    /// Makes the statements again from the server's own copy of the request, and takes the signatures only if every
    /// one fits (`SI-50`, item 3; `MT-164`, item 4).
    ///
    /// # Errors
    ///
    /// A [`RequestProblem`]; nothing is taken.
    pub fn accept(&self, signed: &SignedRequest, keys: &KeyList) -> Result<Vec<AcceptedStatement>, RequestProblem> {
        if signed.request_id != self.request_id {
            return Err(RequestProblem::Mismatch);
        }
        let key = keys.script_key(&signed.key_id).ok_or(RequestProblem::Signer(Refusal::UnknownSigner))?;
        let in_order = signed.signatures.len() == self.targets.len()
            && signed.signatures.iter().zip(&self.targets).all(|(given, target)| given.job_id == target.job_id);
        if !in_order {
            return Err(RequestProblem::Signatures);
        }
        let salts: Vec<Option<&SecretSalt>> = signed.signatures.iter().map(|given| given.salt.as_ref()).collect();
        let statements = self.statements(signed.signed_ms, &signed.secrets, &salts)?;
        let mut accepted = Vec::with_capacity(statements.len());
        for (statement, given) in statements.into_iter().zip(&signed.signatures) {
            let envelope = statement.with_signature(key, &given.signature).map_err(|_| RequestProblem::Mismatch)?;
            accepted.push(AcceptedStatement { statement, envelope, salt: given.salt.clone() });
        }
        Ok(accepted)
    }
}

/// The file in which a root holder's list travels to the server and back (`SI-52`). Nothing in it is secret.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeyListFile {
    /// The trust line, with this list's serial as its lowest.
    pub anchor: TrustAnchor,
    /// The list, as the root key signed it.
    pub envelope: Envelope,
    /// The list, verified.
    pub list: KeyList,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct KeyListFileWire {
    format: u32,
    trust: String,
    key_list: Envelope,
}

impl KeyListFile {
    /// A file for a list that `anchor`'s root key signed.
    ///
    /// # Errors
    ///
    /// A [`Refusal`] when the list is not one a PC with this anchor would read, or the anchor's lowest serial is not
    /// the list's own.
    pub fn new(anchor: TrustAnchor, envelope: Envelope) -> Result<Self, Refusal> {
        let list = KeyList::read(&envelope, &anchor)?;
        if list.serial() != anchor.min_list_serial() {
            return Err(Refusal::StaleSerial);
        }
        Ok(Self { anchor, envelope, list })
    }

    /// Reads the file. Whether the trust line is the right one is for the caller to judge.
    ///
    /// # Errors
    ///
    /// A [`Refusal`]: [`Refusal::Malformed`] for a text that is no such file.
    pub fn parse(text: &str) -> Result<Self, Refusal> {
        let wire: KeyListFileWire =
            json::decode(text.trim_ascii().as_bytes(), KEY_LIST_FILE_BYTES).map_err(|_| Refusal::Malformed)?;
        if wire.format != 1 {
            return Err(Refusal::Unsupported);
        }
        let anchor = TrustAnchor::parse(&wire.trust).map_err(|_| Refusal::Malformed)?;
        Self::new(anchor, wire.key_list)
    }

    /// The file's text.
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when it would be too large, which a list within its limits never is.
    pub fn to_text(&self) -> Result<String, EncodeError> {
        let wire = KeyListFileWire { format: 1, trust: self.anchor.to_string(), key_list: self.envelope.clone() };
        let bytes = json::encode(&wire, KEY_LIST_FILE_BYTES)?;
        String::from_utf8(bytes).map_err(|_| EncodeError(DecodeError::Invalid))
    }
}
