//! Jobs and their output: `docs/spec/protocol.md`, sections 10 and 11.

use std::collections::BTreeMap;
use std::fmt;

use serde::{Deserialize, Serialize};

use crate::encoding::{Bytes, FixedBytes, Id, OsFamily, Sha256Hex, is_name, require};
use crate::error::DecodeError;
use crate::install::{InstallAnswer, InstallOffer, InstallOfferWire, KIND_INSTALL, are_answers};
use crate::intent::{Refusal, SecretSalt, TrustRefusal};
use crate::json::{self, Value};
use crate::limits::{
    JOB_LIFE_LAG_MS, JOB_LIFE_MS, OUTPUT_CAP_BYTES, OUTPUT_PIECE_BYTES, SCRIPT_BODY_BYTES, SCRIPT_STDIN_BYTES,
    START_ANSWER_MS,
};
use crate::restart::{KIND_RESTART, RestartEnd, RestartOffer, RestartOfferWire};
use crate::sign::Envelope;

/// Whether a job that expires at `expires_ms` is expired at `now_ms` (PR-146). At `expires_ms` itself it is,
/// on both sides: the last instant of a job's life is the millisecond before.
///
/// `now_ms` is the server's own clock on the server and the estimate of PR-53 on the agent, never a
/// machine's wall clock. Every decision that compares a time with a job's expiry goes through this function:
/// dispatch, acceptance, a start grant, a start, and the removal of a journal entry (PR-81).
#[must_use]
pub const fn expired_at(expires_ms: u64, now_ms: u64) -> bool {
    now_ms >= expires_ms
}

/// The interpreters of v1 (PR-71). Which program each one is on a machine is PR-138.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Interpreter {
    /// Windows PowerShell 5.1.
    Powershell,
    /// `cmd.exe`.
    Cmd,
    /// `bash`.
    Bash,
    /// `sh`.
    Sh,
    /// `zsh`.
    Zsh,
    /// `python3`.
    Python3,
    /// `osascript`.
    Osascript,
}

/// Whether `name` is a syntactically valid script environment variable name (PR-71):
/// 1 to 128 ASCII letters, digits or underscores, not starting with a digit.
#[must_use]
pub fn is_valid_env_name(name: &str) -> bool {
    is_name(name, 128, |byte| byte.is_ascii_alphanumeric() || byte == b'_')
        && !name.starts_with(|first: char| first.is_ascii_digit())
}

/// Exact environment variable names reserved by PR-150 across Windows, macOS and Linux backends
/// (compared case-insensitively after ASCII uppercasing). Covers interpreter, search, loader,
/// profile, temporary-directory and service settings.
pub const RESERVED_ENV_NAMES: &[&str] = &[
    // Search & interpreter
    "PATH",
    "PATHEXT",
    "NODEFAULTCURRENTDIRECTORYINEXEPATH",
    "COMSPEC",
    "SHELL",
    "ENV",
    "BASH_ENV",
    "SHELLOPTS",
    "PS4",
    "CDPATH",
    "IFS",
    "FPATH",
    "ZDOTDIR",
    "PSMODULEPATH",
    "PSEXECUTIONPOLICYPREFERENCE",
    "PROMPT",
    // Profile & user/home
    "HOME",
    "USER",
    "LOGNAME",
    "USERNAME",
    "USERPROFILE",
    "HOMEDRIVE",
    "HOMEPATH",
    "APPDATA",
    "LOCALAPPDATA",
    "ALLUSERSPROFILE",
    "PUBLIC",
    "PROGRAMDATA",
    "PROGRAMFILES",
    "PROGRAMW6432",
    "COMMONPROGRAMFILES",
    "COMMONPROGRAMW6432",
    "USERDOMAIN",
    "COMPUTERNAME",
    "LOGONSERVER",
    // Temporary directory
    "TEMP",
    "TMP",
    "TMPDIR",
    // System, loader, glibc, TLS & proxy service settings
    "SYSTEMROOT",
    "SYSTEMDRIVE",
    "WINDIR",
    "OS",
    "NUMBER_OF_PROCESSORS",
    "PROCESSOR_ARCHITECTURE",
    "PROCESSOR_IDENTIFIER",
    "PROCESSOR_LEVEL",
    "PROCESSOR_REVISION",
    "DRIVERDATA",
    "GCONV_PATH",
    "LOCPATH",
    "NLSPATH",
    "HOSTALIASES",
    "RES_OPTIONS",
    "TZDIR",
    "OPENSSL_CONF",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "ALL_PROXY",
];

/// Environment variable name prefixes reserved by PR-150 (compared case-insensitively after ASCII uppercasing).
pub const RESERVED_ENV_PREFIXES: &[&str] = &[
    "LD_",
    "DYLD_",
    "PYTHON",
    "PSMODULE",
    "POWERSHELL_",
    "COR_",
    "CORECLR_",
    "COMPLUS_",
    "DOTNET_",
    "BASH_",
    "OWNRMM_",
];

/// Whether `name` is reserved by PR-150 and must be refused when saving a script or queueing a job.
#[must_use]
pub fn is_reserved_env_name(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    RESERVED_ENV_NAMES.iter().any(|reserved| *reserved == upper)
        || RESERVED_ENV_PREFIXES.iter().any(|prefix| upper.starts_with(prefix))
}

/// Whether `interpreter` is supported on `os` (PR-71, PR-135, PR-138).
#[must_use]
pub const fn interpreter_supports_os(interpreter: Interpreter, os: OsFamily) -> bool {
    match interpreter {
        Interpreter::Powershell | Interpreter::Cmd => matches!(os, OsFamily::Windows),
        Interpreter::Osascript => matches!(os, OsFamily::Macos),
        Interpreter::Bash | Interpreter::Sh | Interpreter::Zsh | Interpreter::Python3 => {
            matches!(os, OsFamily::Linux | OsFamily::Macos)
        }
    }
}

/// Whether any two environment variable names collide after ASCII case folding (PR-135, PR-150).
#[must_use]
pub fn has_case_insensitive_env_collision<'a>(names: impl IntoIterator<Item = &'a str>) -> bool {
    let mut folded: Vec<String> = names.into_iter().map(str::to_ascii_lowercase).collect();
    folded.sort_unstable();
    folded.windows(2).any(|pair| matches!(pair, [first, second] if first == second))
}

/// The `script` object of a job offer (PR-71, PR-144).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Script {
    /// Which interpreter runs it.
    pub interpreter: Interpreter,
    /// The script's text: at most 262,144 bytes, with no NUL character.
    pub body: String,
    /// SHA-256 of the UTF-8 bytes of `body`.
    pub body_sha256: Sha256Hex,
    /// At most 64 arguments of at most 4,096 bytes each, at most 16,384 bytes together.
    pub args: Vec<String>,
    /// At most 64 environment variables.
    pub env: BTreeMap<String, String>,
    /// Optional bytes for the script's standard input: at most 65,536.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stdin: Option<Bytes>,
    /// The names of the members of `env` whose values are secret, in ascending order (PR-144).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secret_env: Vec<String>,
}

impl fmt::Debug for Script {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // PR-144, item 4: no value of `args`, `env` or `stdin` is ever written to a log, so `Debug` shows
        // names and sizes and never a value.
        f.debug_struct("Script")
            .field("interpreter", &self.interpreter)
            .field("body_sha256", &self.body_sha256)
            .field("body_bytes", &self.body.len())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("stdin_bytes", &self.stdin.as_ref().map(|stdin| stdin.0.len()))
            .field("secret_env", &self.secret_env)
            .finish()
    }
}

impl Script {
    /// A script with its hash worked out, no arguments, no environment and no input.
    #[must_use]
    pub fn new(interpreter: Interpreter, body: String) -> Self {
        let body_sha256 = Sha256Hex::of(body.as_bytes());
        Self {
            interpreter,
            body,
            body_sha256,
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            secret_env: Vec::new(),
        }
    }

    /// Overwrites every secret environment parameter named in `secret_env` in place (`TM-50`, `SI-18`).
    pub fn wipe_secrets(&mut self) {
        for name in &self.secret_env {
            if let Some(value) = self.env.get_mut(name) {
                crate::wipe_string(value);
            }
        }
    }

    /// Checks every limit of PR-71 and PR-144 that does not depend on the machine.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`], which an agent answers with `job.ack` and the reason `invalid`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.body.len() <= SCRIPT_BODY_BYTES && !self.body.contains('\0'))?;
        require(self.body_sha256 == Sha256Hex::of(self.body.as_bytes()))?;
        require(self.args.len() <= 64)?;
        require(self.args.iter().all(|arg| arg.len() <= 4096 && !arg.contains('\0')))?;
        require(self.args.iter().map(String::len).sum::<usize>() <= 16_384)?;
        require(self.env.len() <= 64)?;
        for (name, value) in &self.env {
            require(is_name(name, 128, |byte| byte.is_ascii_alphanumeric() || byte == b'_'))?;
            require(!name.starts_with(|first: char| first.is_ascii_digit()))?;
            require(value.len() <= 4096 && !value.contains('\0'))?;
        }
        require(self.stdin.as_ref().is_none_or(|stdin| stdin.0.len() <= SCRIPT_STDIN_BYTES))?;
        // PR-144, item 2: ascending order gives "no name twice" for free.
        require(self.secret_env.len() <= 64)?;
        require(self.secret_env.windows(2).all(|pair| matches!(pair, [first, second] if first < second)))?;
        require(self.secret_env.iter().all(|name| self.env.contains_key(name)))
    }

    /// The rules that hold on Windows alone (PR-135): `powershell` and `cmd` take no arguments, and no two
    /// environment names differ only in case.
    ///
    /// # Errors
    ///
    /// [`AckReason::Invalid`].
    pub fn check_for(&self, os: OsFamily) -> Result<(), AckReason> {
        if os != OsFamily::Windows {
            return Ok(());
        }
        if matches!(self.interpreter, Interpreter::Powershell | Interpreter::Cmd) && !self.args.is_empty() {
            return Err(AckReason::Invalid);
        }
        let mut folded: Vec<String> = self.env.keys().map(|name| name.to_ascii_lowercase()).collect();
        folded.sort_unstable();
        if folded.windows(2).any(|pair| matches!(pair, [first, second] if first == second)) {
            return Err(AckReason::Invalid);
        }
        Ok(())
    }
}

/// A job to run (PR-70).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FullOffer {
    /// The job.
    pub job_id: Id,
    /// When the server created it.
    pub created_ms: u64,
    /// When it expires: after `created_ms`, and at most 30 days after it (PR-146).
    pub expires_ms: u64,
    /// 1 to 86,400 seconds.
    pub timeout_s: u32,
    /// 0 to 262,144 bytes of output are kept.
    pub output_cap_bytes: u64,
    /// What to run.
    pub script: Script,
}

/// A reminder of a job the agent has acknowledged (PR-136). It carries no script.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Reminder {
    /// The job.
    pub job_id: Id,
    /// When it expires.
    pub expires_ms: u64,
    /// How many output bytes the server has stored for it.
    pub received: u64,
}

/// What an operator signed for one job, as it travels beside the job (`PR-203`).
#[derive(Clone, PartialEq, Eq)]
pub struct JobSignature {
    /// The statement (`SI-15`). Nothing in it is believed before `intent::check_script` has judged it.
    pub statement: Envelope,
    /// The salt of its secret parameters, when it has any (`SI-18`).
    pub salt: Option<SecretSalt>,
}

impl fmt::Debug for JobSignature {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("JobSignature")
            .field("statement_bytes", &self.statement.payload.0.len())
            .field("has_salt", &self.salt.is_some())
            .finish()
    }
}

/// A job to run that an operator signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SignedOffer {
    /// The job.
    pub offer: FullOffer,
    /// What was signed.
    pub signature: JobSignature,
}

/// `job.offer`: a job to run, or a reminder of one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobOffer {
    /// The whole job. Sent only until the job is acknowledged (PR-75).
    Full(Box<FullOffer>),
    /// The whole job with its statement, of the feature [`SIGNED_JOB_FEATURE`] (`PR-203`).
    Signed(Box<SignedOffer>),
    /// A request to install named updates, of the feature `install-updates.v1` (`PR-230`).
    Install(Box<InstallOffer>),
    /// A request to restart the machine, of the feature `restart.v1` (`PR-300`).
    Restart(Box<RestartOffer>),
    /// A reminder. The agent never starts a job from one.
    Reminder(Reminder),
}

/// Why an offer cannot be used, and the job it was for when that could be read (PR-12).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OfferProblem {
    /// The offer's `job_id`, when it is a well-formed identifier. With it, the answer is a `job.ack`; without
    /// it, an `error` frame.
    pub job_id: Option<Id>,
    /// `unsupported` for a kind or an interpreter this version does not know, `invalid` for everything else.
    pub reason: AckReason,
}

#[derive(Serialize, Deserialize)]
struct FullOfferWire {
    job_id: Id,
    kind: String,
    created_ms: u64,
    expires_ms: u64,
    timeout_s: u32,
    #[serde(default = "default_output_cap")]
    output_cap_bytes: u64,
    script: Script,
}

const fn default_output_cap() -> u64 {
    OUTPUT_CAP_BYTES
}

#[derive(Serialize)]
struct ReminderWire<'a> {
    #[serde(flatten)]
    reminder: &'a Reminder,
    #[serde(rename = "reminder")]
    flag: bool,
}

const KIND_SCRIPT: &str = "script";

impl FullOffer {
    /// Checks the limits of PR-70, PR-71, PR-144 and PR-146 that need no clock and no machine.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`].
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=86_400).contains(&self.timeout_s))?;
        require(self.output_cap_bytes <= OUTPUT_CAP_BYTES)?;
        require(self.life_is_valid())?;
        self.script.validate()
    }

    /// PR-146: `0 < expires_ms - created_ms <= 2,592,000,000`, without overflow. The life a job was given
    /// is judged whatever is left of it, so an offer that arrives late is refused as it would have been on
    /// the day it was made.
    const fn life_is_valid(&self) -> bool {
        match self.expires_ms.checked_sub(self.created_ms) {
            Some(life) => life >= 1 && life <= JOB_LIFE_MS,
            None => false,
        }
    }

    /// The checks of PR-74, rule 3, and PR-146 that need the server's time, which the caller passes in
    /// (PR-53).
    ///
    /// # Errors
    ///
    /// [`AckReason::Expired`] when the server's time is at or past `expires_ms`. [`AckReason::Invalid`] when
    /// the job was given a life of more than 30 days, or `expires_ms` is more than 30 days and 60 seconds
    /// after the server's time: the 60 seconds are for an estimate that lags the server's clock, and the
    /// life a job was given has no such allowance, because both of its times are the server's.
    pub const fn check_times(&self, server_now_ms: u64) -> Result<(), AckReason> {
        if expired_at(self.expires_ms, server_now_ms) {
            return Err(AckReason::Expired);
        }
        // `expires_ms` is above `server_now_ms` here, so the difference cannot wrap.
        if !self.life_is_valid() || self.expires_ms - server_now_ms > JOB_LIFE_MS + JOB_LIFE_LAG_MS {
            return Err(AckReason::Invalid);
        }
        Ok(())
    }
}

/// What a signed offer has beside the members of [`FullOfferWire`].
#[derive(Deserialize)]
struct SignatureWire {
    statement: Envelope,
    #[serde(default)]
    salt: Option<SecretSalt>,
}

fn full_offer_to_json(offer: &FullOffer) -> Result<serde_json::Value, DecodeError> {
    serde_json::to_value(FullOfferWire {
        job_id: offer.job_id.clone(),
        kind: KIND_SCRIPT.to_owned(),
        created_ms: offer.created_ms,
        expires_ms: offer.expires_ms,
        timeout_s: offer.timeout_s,
        output_cap_bytes: offer.output_cap_bytes,
        script: offer.script.clone(),
    })
    .map_err(|_| DecodeError::Invalid)
}

impl JobOffer {
    /// The job the offer is for.
    #[must_use]
    pub fn job_id(&self) -> &Id {
        match self {
            Self::Full(offer) => &offer.job_id,
            Self::Signed(signed) => &signed.offer.job_id,
            Self::Install(offer) => &offer.job_id,
            Self::Restart(offer) => &offer.job_id,
            Self::Reminder(reminder) => &reminder.job_id,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Full(offer) => offer.validate(),
            Self::Signed(signed) => signed.offer.validate(),
            Self::Install(offer) => offer.validate(),
            Self::Restart(offer) => offer.validate(),
            Self::Reminder(_) => Ok(()),
        }
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        match self {
            Self::Full(offer) => full_offer_to_json(offer),
            Self::Signed(signed) => {
                let member = |value: serde_json::Result<serde_json::Value>| value.map_err(|_| DecodeError::Invalid);
                let mut value = full_offer_to_json(&signed.offer)?;
                let members = value.as_object_mut().ok_or(DecodeError::Invalid)?;
                members.insert("statement".to_owned(), member(serde_json::to_value(&signed.signature.statement))?);
                if let Some(salt) = &signed.signature.salt {
                    members.insert("salt".to_owned(), member(serde_json::to_value(salt))?);
                }
                Ok(value)
            }
            Self::Install(offer) => {
                serde_json::to_value(InstallOfferWire::from(offer.as_ref())).map_err(|_| DecodeError::Invalid)
            }
            Self::Restart(offer) => {
                serde_json::to_value(RestartOfferWire::from(offer.as_ref())).map_err(|_| DecodeError::Invalid)
            }
            Self::Reminder(reminder) => {
                serde_json::to_value(ReminderWire { reminder, flag: true }).map_err(|_| DecodeError::Invalid)
            }
        }
    }

    /// Reads an offer from a frame's members.
    ///
    /// An offer the agent cannot use is still an offer for a job: where its `job_id` can be read the problem
    /// carries it, so the answer is a `job.ack` that tells the server which job was refused (PR-12).
    pub(crate) fn from_value(value: Value) -> Result<Self, OfferProblem> {
        let Value::Object(members) = &value else {
            return Err(OfferProblem { job_id: None, reason: AckReason::Invalid });
        };
        let job_id = match members.get("job_id") {
            Some(Value::Str(text)) => Id::parse(text).ok(),
            _ => None,
        };
        let problem = |reason| OfferProblem { job_id: job_id.clone(), reason };
        if job_id.is_none() {
            return Err(problem(AckReason::Invalid));
        }
        match members.get("reminder") {
            None | Some(Value::Bool(false)) => {}
            Some(Value::Bool(true)) => {
                // A reminder carries no script (PR-136), and nothing that was signed (PR-203).
                if ["script", "statement", "salt"].iter().any(|name| members.contains_key(*name)) {
                    return Err(problem(AckReason::Invalid));
                }
                return json::from_value(value).map(Self::Reminder).map_err(|_| problem(AckReason::Invalid));
            }
            Some(_) => return Err(problem(AckReason::Invalid)),
        }
        match members.get("kind") {
            Some(Value::Str(kind)) if kind == KIND_SCRIPT => {}
            Some(Value::Str(kind)) if kind == KIND_INSTALL => {
                // PR-230, item 3: nothing of a script, and nothing that was signed.
                let foreign = ["script", "statement", "salt", "timeout_s", "output_cap_bytes"];
                if foreign.iter().any(|name| members.contains_key(*name)) {
                    return Err(problem(AckReason::Invalid));
                }
                let wire: InstallOfferWire = json::from_value(value).map_err(|_| problem(AckReason::Invalid))?;
                let offer = InstallOffer::from(wire);
                offer.validate().map_err(|_| problem(AckReason::Invalid))?;
                return Ok(Self::Install(Box::new(offer)));
            }
            Some(Value::Str(kind)) if kind == KIND_RESTART => {
                // PR-300, item 1: nothing of a script or an install, and nothing that was signed.
                let foreign = ["script", "statement", "salt", "timeout_s", "output_cap_bytes", "updates"];
                if foreign.iter().any(|name| members.contains_key(*name)) {
                    return Err(problem(AckReason::Invalid));
                }
                let wire: RestartOfferWire = json::from_value(value).map_err(|_| problem(AckReason::Invalid))?;
                let offer = RestartOffer::try_from(wire).map_err(|_| problem(AckReason::Invalid))?;
                offer.validate().map_err(|_| problem(AckReason::Invalid))?;
                return Ok(Self::Restart(Box::new(offer)));
            }
            Some(Value::Str(_)) => return Err(problem(AckReason::Unsupported)),
            _ => return Err(problem(AckReason::Invalid)),
        }
        if let Some(Value::Object(script)) = members.get("script")
            && let Some(Value::Str(interpreter)) = script.get("interpreter")
            && json::from_value::<Interpreter>(Value::Str(interpreter.clone())).is_err()
        {
            return Err(problem(AckReason::Unsupported));
        }
        // PR-203, item 4: serde would read a `null` as absent, and a salt alone as nothing.
        let member = |name: &str| members.get(name).map(|value| *value != Value::Null);
        let signature = match (member("statement"), member("salt")) {
            (None, None) => None,
            (Some(true), None | Some(true)) => {
                let wire: SignatureWire = json::from_value(value.clone()).map_err(|_| problem(AckReason::Invalid))?;
                Some(JobSignature { statement: wire.statement, salt: wire.salt })
            }
            _ => return Err(problem(AckReason::Invalid)),
        };
        let wire: FullOfferWire = json::from_value(value).map_err(|_| problem(AckReason::Invalid))?;
        let offer = FullOffer {
            job_id: wire.job_id,
            created_ms: wire.created_ms,
            expires_ms: wire.expires_ms,
            timeout_s: wire.timeout_s,
            output_cap_bytes: wire.output_cap_bytes,
            script: wire.script,
        };
        offer.validate().map_err(|_| problem(AckReason::Invalid))?;
        Ok(match signature {
            None => Self::Full(Box::new(offer)),
            Some(signature) => Self::Signed(Box::new(SignedOffer { offer, signature })),
        })
    }
}

/// Why an agent refused an offer (PR-74). What the check of a signature refused is a [`JobAck::Unauthorized`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AckReason {
    /// A reminder for a job that is not in the journal.
    Unknown,
    /// The server's time is at or past `expires_ms`.
    Expired,
    /// The kind or the interpreter is not available on this machine, or the connection does not carry the
    /// start grant (PR-149).
    Unsupported,
    /// A limit is broken.
    Invalid,
    /// The agent already holds four jobs (PR-76).
    Busy,
    /// The journal holds 4,096 entries (PR-81).
    JournalFull,
}

/// A job's state on the agent (PR-77).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AgentJobState {
    /// In the journal, not started.
    Accepted,
    /// The process exists.
    Running,
    /// The process exited.
    Finished,
    /// It ran past `timeout_s`.
    TimedOut,
    /// The server withdrew it: by `job.cancel`, by closing with `4403` (PR-112), or by refusing its start as
    /// cancelled or ended (PR-154).
    Cancelled,
    /// The interpreter could not be started.
    FailedToStart,
    /// The agent or the machine stopped while it ran, or its one start grant is spent and this journal
    /// cannot say what became of it (PR-154). Nobody knows how far it got.
    Interrupted,
    /// It was accepted, and `expires_ms` was reached before it could start.
    Expired,
}

impl AgentJobState {
    /// Whether the job has ended.
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Accepted | Self::Running)
    }
}

/// Why the check of a signature refused a job, by name (`PR-204`, `PR-205`): a reason of `SI-30`, or one of
/// [`TrustRefusal`]. The reader takes any name of the form, so a later reason needs no feature.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckRefusal {
    /// The reason.
    pub reason: String,
    /// The clock or the member that it is about.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
}

impl From<TrustRefusal> for CheckRefusal {
    fn from(refusal: TrustRefusal) -> Self {
        let detail = match refusal {
            TrustRefusal::Check(refusal) => refusal.detail(),
            TrustRefusal::NotInMode | TrustRefusal::NoRecord | TrustRefusal::NotStored | TrustRefusal::OnProbation => {
                None
            }
        };
        Self { reason: refusal.reason().to_owned(), detail: detail.map(str::to_owned) }
    }
}

impl From<Refusal> for CheckRefusal {
    fn from(refusal: Refusal) -> Self {
        TrustRefusal::Check(refusal).into()
    }
}

impl CheckRefusal {
    fn is_valid(&self) -> bool {
        let named = |text: &str| is_name(text, 32, |byte| byte.is_ascii_lowercase() || byte == b'_');
        named(&self.reason) && self.detail.as_deref().is_none_or(named)
    }
}

/// `job.ack`: the agent's one answer to an offer (PR-74).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(try_from = "JobAckWire", into = "JobAckWire")]
pub enum JobAck {
    /// Rule 4: written to the journal; the agent may start it.
    Accepted {
        /// The job.
        job_id: Id,
    },
    /// Rule 1: already in the journal, in this state. It is not started again.
    Duplicate {
        /// The job.
        job_id: Id,
        /// Its state in the journal.
        state: AgentJobState,
    },
    /// Rules 2 and 3: not taken.
    Refused {
        /// The job.
        job_id: Id,
        /// Why.
        reason: AckReason,
    },
    /// Not taken, because the check of its signature said no (`PR-204`). Only a PC in signed-script mode answers so, and
    /// only on a connection with [`SIGNED_JOB_FEATURE`].
    Unauthorized {
        /// The job.
        job_id: Id,
        /// Whether the reason can pass by itself: the job then stays queued on the server.
        passes: bool,
        /// Why.
        check: CheckRefusal,
    },
}

/// The `reason` of a `job.ack`: one of PR-74, or one of PR-204, which has a `check` beside it.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
enum WireReason {
    Plain(AckReason),
    Checked(CheckedReason),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum CheckedReason {
    Unauthorized,
    NotReady,
}

#[derive(Serialize, Deserialize)]
struct JobAckWire {
    job_id: Id,
    accepted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    duplicate: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state: Option<AgentJobState>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    reason: Option<WireReason>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    check: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    detail: Option<String>,
}

impl TryFrom<JobAckWire> for JobAck {
    type Error = &'static str;

    fn try_from(wire: JobAckWire) -> Result<Self, Self::Error> {
        let refused = "not a job.ack of PR-74";
        let check = match (wire.check, wire.detail) {
            (None, None) => None,
            (Some(reason), detail) => Some(CheckRefusal { reason, detail }),
            (None, Some(_)) => return Err(refused),
        };
        match (wire.accepted, wire.duplicate.unwrap_or(false), wire.state, wire.reason, check) {
            (true, false, None, None, None) => Ok(Self::Accepted { job_id: wire.job_id }),
            (true, true, Some(state), None, None) => Ok(Self::Duplicate { job_id: wire.job_id, state }),
            (false, false, None, Some(WireReason::Plain(reason)), None) => {
                Ok(Self::Refused { job_id: wire.job_id, reason })
            }
            (false, false, None, Some(WireReason::Checked(reason)), Some(check)) => {
                Ok(Self::Unauthorized { job_id: wire.job_id, passes: reason == CheckedReason::NotReady, check })
            }
            _ => Err(refused),
        }
    }
}

impl From<JobAck> for JobAckWire {
    fn from(ack: JobAck) -> Self {
        let wire = |job_id, accepted| Self {
            job_id,
            accepted,
            duplicate: None,
            state: None,
            reason: None,
            check: None,
            detail: None,
        };
        match ack {
            JobAck::Accepted { job_id } => wire(job_id, true),
            JobAck::Duplicate { job_id, state } => {
                Self { duplicate: Some(true), state: Some(state), ..wire(job_id, true) }
            }
            JobAck::Refused { job_id, reason } => {
                Self { reason: Some(WireReason::Plain(reason)), ..wire(job_id, false) }
            }
            JobAck::Unauthorized { job_id, passes, check } => {
                let reason = if passes { CheckedReason::NotReady } else { CheckedReason::Unauthorized };
                Self {
                    reason: Some(WireReason::Checked(reason)),
                    check: Some(check.reason),
                    detail: check.detail,
                    ..wire(job_id, false)
                }
            }
        }
    }
}

impl JobAck {
    /// The job it is about.
    #[must_use]
    pub const fn job_id(&self) -> &Id {
        match self {
            Self::Accepted { job_id }
            | Self::Duplicate { job_id, .. }
            | Self::Refused { job_id, .. }
            | Self::Unauthorized { job_id, .. } => job_id,
        }
    }

    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Unauthorized { check, .. } => require(check.is_valid()),
            Self::Accepted { .. } | Self::Duplicate { .. } | Self::Refused { .. } => Ok(()),
        }
    }
}

/// `job.status`: a job started (PR-79).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobStatus {
    /// The job.
    pub job_id: Id,
    /// Always `running`.
    pub state: AgentJobState,
    /// When the process started, by the agent's clock.
    pub started_ms: u64,
}

impl JobStatus {
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        require(self.state == AgentJobState::Running)
    }
}

/// Which of the child's two streams a piece of output came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "lowercase")]
pub enum Stream {
    /// Standard output.
    Stdout,
    /// Standard error.
    Stderr,
}

/// `job.output`: a piece of output (PR-86).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutput {
    /// The job.
    pub job_id: Id,
    /// Which stream.
    pub stream: Stream,
    /// The number of kept bytes before this piece.
    pub offset: u64,
    /// 1 to 16,384 bytes.
    pub data: Bytes,
}

impl JobOutput {
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        require((1..=OUTPUT_PIECE_BYTES).contains(&self.data.0.len()))?;
        let end = self.offset.checked_add(self.data.0.len() as u64).ok_or(DecodeError::Invalid)?;
        require(end <= OUTPUT_CAP_BYTES)
    }
}

/// `job.output_ack`: how much output is stored (PR-87).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobOutputAck {
    /// The job.
    pub job_id: Id,
    /// The bytes stored so far.
    pub received: u64,
}

/// `job.result`: how a job ended (PR-79).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobResult {
    /// The job.
    pub job_id: Id,
    /// A final state.
    pub state: AgentJobState,
    /// −2,147,483,648 to 4,294,967,295, or `None` when there is none.
    pub exit_code: Option<i64>,
    /// When it started, or `None` if it never did.
    pub started_ms: Option<u64>,
    /// When it ended.
    pub finished_ms: u64,
    /// How many bytes of output the job produced in all.
    pub output_bytes: u64,
    /// How many of them the agent kept, up to the cap.
    pub output_kept_bytes: u64,
    /// SHA-256 of the kept bytes.
    pub output_sha256: Sha256Hex,
    /// Why the check of the signature ended the job before it started, if that did (`PR-205`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub check: Option<CheckRefusal>,
    /// What a request to install named updates came to, one answer for each name (`PR-232`). Only for a job of that kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub updates: Option<Vec<InstallAnswer>>,
    /// What a request to restart the machine came to (`PR-302`). Only for a job of that kind.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub restart: Option<RestartEnd>,
}

impl JobResult {
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        require(self.state.is_final())?;
        require(self.check.as_ref().is_none_or(|check| check.is_valid() && self.started_ms.is_none()))?;
        require(self.updates.as_ref().is_none_or(|updates| are_answers(updates) && self.check.is_none()))?;
        let is_alone = self.updates.is_none() && self.check.is_none();
        require(self.restart.as_ref().is_none_or(|end| end.is_valid() && is_alone))?;
        require(self.exit_code.is_none_or(|code| (-2_147_483_648..=4_294_967_295).contains(&code)))?;
        require(self.output_kept_bytes <= self.output_bytes && self.output_kept_bytes <= OUTPUT_CAP_BYTES)
    }
}

/// `job.result_ack` and `job.cancel`: a frame that names a job and nothing else (PR-80, PR-82).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct JobRef {
    /// The job.
    pub job_id: Id,
}

// ---------------------------------------------------------------------------------------------------------
// The start grant (PR-147, PR-153 to PR-155)
// ---------------------------------------------------------------------------------------------------------

/// The feature that carries the start grant (PR-153). An agent lists it in `hello` and a server in
/// `welcome`; its three frames travel only on a connection where both did (PR-122).
pub const START_GRANT_FEATURE: &str = "job.start-grant";

/// Whether a connection carries the start grant: both sides announced [`START_GRANT_FEATURE`] (PR-122,
/// PR-149). Without it a server sends no full offer and an agent answers one with `unsupported`.
#[must_use]
pub fn start_grant_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == START_GRANT_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// The feature by which a signed job travels with its statement (`PR-203`). An agent announces it whether or not its PC
/// is in signed-script mode: it reads the statement, and checks it if the PC is.
pub const SIGNED_JOB_FEATURE: &str = "signed-job.v1";

/// Whether both sides announced [`SIGNED_JOB_FEATURE`].
#[must_use]
pub fn signed_job_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == SIGNED_JOB_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Whether an answer read at `now_ms` is in time for the `job.start_request` sent at `sent_ms`, both on the
/// clock of PR-53 (PR-153). An answer exactly 30 seconds old is too late, as every limit of time denies at
/// equality, and so is one that the clock says came before its request.
#[must_use]
pub const fn start_answer_in_time(sent_ms: u64, now_ms: u64) -> bool {
    match now_ms.checked_sub(sent_ms) {
        Some(waited) => waited < START_ANSWER_MS,
        None => false,
    }
}

/// The nonce of one attempt to start one job: 32 bytes from a cryptographic random source, made by the
/// agent for that job in that process and kept in memory alone (PR-147, PR-153).
///
/// Whoever holds it can resume the job's one grant, so `Debug` never shows it (PR-144), and the server
/// stores [`StartNonce::sha256`] and not the nonce.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(transparent)]
pub struct StartNonce(pub FixedBytes<32>);

impl StartNonce {
    /// SHA-256 of the 32 bytes: what the server's durable record of a grant holds, and what it compares a
    /// later request with.
    #[must_use]
    pub fn sha256(&self) -> Sha256Hex {
        Sha256Hex::of(&self.0.0)
    }
}

impl fmt::Debug for StartNonce {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("StartNonce(32 bytes)")
    }
}

/// `job.start_request`: the agent asks to start a job it holds as `accepted` and could start at once, or
/// asks again with the same nonce after a reconnect or an answer that did not come in time (PR-153).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRequest {
    /// The job.
    pub job_id: Id,
    /// This attempt's nonce.
    pub nonce: StartNonce,
}

/// `job.start_grant`: the job's one grant, for the attempt that holds this nonce (PR-153). It travels with
/// `re`, and is used only on the connection and for the request it answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartGrant {
    /// The job.
    pub job_id: Id,
    /// The request's nonce, unchanged.
    pub nonce: StartNonce,
}

/// Why the server refused a start (PR-154), by the first that applies in this order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StartRefusalReason {
    /// A grant is recorded for the job under another nonce, or the server has seen the job start, under any
    /// nonce or none.
    AlreadyGranted,
    /// A cancellation is recorded for the job.
    Cancelled,
    /// The server's clock is at or past `expires_ms`.
    Expired,
    /// The job has another final state on the server, or a result.
    Ended,
}

impl StartRefusalReason {
    /// The final state of a job whose start was refused for this reason (PR-154). The agent never starts
    /// it, and reports this state with no `started_ms`.
    #[must_use]
    pub const fn outcome(self) -> AgentJobState {
        match self {
            Self::AlreadyGranted => AgentJobState::Interrupted,
            Self::Cancelled | Self::Ended => AgentJobState::Cancelled,
            Self::Expired => AgentJobState::Expired,
        }
    }
}

/// `job.start_refusal`: the job must not start (PR-154). It travels with `re`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StartRefusal {
    /// The job.
    pub job_id: Id,
    /// Why.
    pub reason: StartRefusalReason,
}

/// What the server holds about a job when it judges a `job.start_request` for it, read under the locks of
/// PR-153, item 3. The job is one the server offered to this device and does not hold as `queued`; any other
/// is answered with `error` and `not_allowed` before this is asked (PR-128).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StartFacts {
    /// The SHA-256 of the nonce the job's grant is recorded under, if a grant is recorded.
    pub granted_under: Option<Sha256Hex>,
    /// Whether the server has seen the job start: it accepted a `job.status` or a `job.output` for it, or
    /// holds a result of it whose `started_ms` is not `null`. A `job.ack` marked `duplicate` is no such
    /// sight (PR-83).
    pub start_seen: bool,
    /// Whether a cancellation is recorded for the job, before its grant or after it (PR-156).
    pub cancel_recorded: bool,
    /// Whether the job's state is `expired`.
    pub expired_recorded: bool,
    /// The job's `expires_ms`.
    pub expires_ms: u64,
    /// Whether the job has any final state other than `cancelled` and `expired`, or holds a result.
    pub ended: bool,
}

/// The server's answer to a `job.start_request` (PR-153, PR-154).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StartVerdict {
    /// No grant is recorded: record this one, with the rest of PR-153, item 3, and send `job.start_grant`
    /// once that has committed.
    Grant,
    /// A grant is recorded under this nonce: record nothing, and send the same `job.start_grant` again.
    GrantAgain,
    /// Send `job.start_refusal` with this reason, and record nothing.
    Refuse(StartRefusalReason),
}

/// Judges a `job.start_request` by the first reason of PR-154 that applies, in that rule's order.
///
/// `server_now_ms` is the server's own clock, read after the job's row is locked (PR-146).
#[must_use]
pub fn judge_start(facts: &StartFacts, nonce: &StartNonce, server_now_ms: u64) -> StartVerdict {
    let asked_under = nonce.sha256();
    let under_another = facts.granted_under.as_ref().is_some_and(|recorded| *recorded != asked_under);
    if under_another || facts.start_seen {
        return StartVerdict::Refuse(StartRefusalReason::AlreadyGranted);
    }
    if facts.cancel_recorded {
        return StartVerdict::Refuse(StartRefusalReason::Cancelled);
    }
    if facts.expired_recorded || expired_at(facts.expires_ms, server_now_ms) {
        return StartVerdict::Refuse(StartRefusalReason::Expired);
    }
    if facts.ended {
        return StartVerdict::Refuse(StartRefusalReason::Ended);
    }
    if facts.granted_under.is_some() { StartVerdict::GrantAgain } else { StartVerdict::Grant }
}
