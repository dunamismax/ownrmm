//! Jobs, the jobs table as a queue (MT-42), start grants (PR-147, PR-153 to PR-156), secret custody
//! (PR-144, TM-50), output storage (PR-86, PR-87, PR-129) and restore reconciliation (PR-148, Q-56).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::alert::{AlertKind, alert_event_id};
use ownrmm_proto::audit::{AuditActor, AuditChain, AuditEntry};
use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex, hex_encode, sha256};
use ownrmm_proto::install::{InstallAnswer, InstallOffer, stored};
use ownrmm_proto::intent::{SIGNED_OFFER_BYTES, SecretSalt};
use ownrmm_proto::job::{
    AckReason, AgentJobState, CheckRefusal, FullOffer, Interpreter, JobAck, JobOutput, JobResult, JobSignature,
    JobStatus, Reminder, Script, StartFacts, StartGrant, StartRefusal, StartRequest, StartVerdict, Stream, expired_at,
    is_reserved_env_name, judge_start,
};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{JOB_LIFE_MS, OUTPUT_CAP_BYTES, OUTPUT_PIECE_BYTES, SCRIPT_BODY_BYTES, SCRIPT_STDIN_BYTES};
use ownrmm_proto::patch::UpdateIdentity;
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::{self, RestartEnd, RestartOffer};
use sqlx::types::Uuid;

use crate::audit::AuditRecord;
use crate::authority::{Hold, Place};
use crate::convert;
use crate::credentials::{CredentialError, Sealed, SealedPlace, SealingKeys};
use crate::error::{Error, ErrorKind};
use crate::install_jobs::{answers_value, names_value};
use crate::restart_jobs::end_value;
use crate::scope::TenantTx;
use crate::signing::JobSignatures;

/// Maximum jobs one device may hold across `sent`, `acknowledged`, `granted` and `running` (PR-76, PR-145, MT-42).
pub const DEVICE_MAX_ACTIVE_JOBS: u32 = 4;

/// Default page size for listing a tenant's jobs (`GET /api/v1/tenants/{tenant_id}/jobs`).
pub const JOBS_PAGE: u32 = 100;

/// Maximum rows returned by one call to [`TenantTx::device_reconnect_cancels_and_reminders_page`]
/// (`MT-23`, `MT-99.9`, `PR-136`, `Q-56`).
pub const RECONNECT_PAGE: u32 = 200;

/// Maximum unexpired `sent` full offers returned by [`TenantTx::device_reconnect_sent_offers`].
pub const RECONNECT_SENT_OFFERS_LIMIT: u32 = 64;

/// Maximum claim passes per [`TenantTx::claim_jobs_for`] call before returning to the caller (`PR-145`, `PR-148`).
pub const CLAIM_UNREADABLE_MAX_PASSES: usize = 64;

/// Temporary per-job retry backoff (5 minutes) applied when a queued job's sealed secret cannot be opened during claim
/// (`PR-145`, `PR-148`, `PR-157`).
const UNREADABLE_SECRET_RETRY_MS: i64 = 300_000;

/// Maximum `job_output` chunks returned by one call to [`TenantTx::job_output`] (PR-90).
pub const JOB_OUTPUT_PAGE: u32 = 1_000;

/// Conservative parameter budget constant retained for callers; `validate_new_job` enforces the exact
/// MT-91 65,536-byte canonical [`AuditEntry::canonical_bytes`] ceiling via [`worst_case_result_audit_bytes`].
pub const MAX_JOB_AUDIT_PARAMS_BYTES: usize = 60 * 1024;

/// Computes the exact canonical byte length of the largest possible `job.result_corrected` audit entry
/// that [`TenantTx::record_job_result`] could ever write for a job with these parameters (`MT-91`: at most
/// 65,536 bytes; never truncated).
///
/// # Errors
///
/// [`ErrorKind::Invalid`] when the canonical entry exceeds 65,536 bytes or cannot be canonically encoded.
pub fn worst_case_result_audit_bytes(
    tenant_id: &Id,
    job_id: &Id,
    device_id: &Id,
    args: &[String],
    env: &BTreeMap<String, String>,
    secret_env: &[String],
) -> Result<usize, Error> {
    let max_hash = "0".repeat(64);
    let args_val = Value::Array(args.iter().cloned().map(Value::Str).collect());
    let env_val = Value::Object(env.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect());
    let secret_env_val = Value::Array(secret_env.iter().cloned().map(Value::Str).collect());
    let detail = BTreeMap::from([
        ("agent_output_bytes".to_owned(), Value::Int(MAX_INT)),
        ("agent_output_kept_bytes".to_owned(), Value::Int(MAX_INT)),
        ("agent_output_sha256".to_owned(), Value::Str(max_hash.clone())),
        ("args".to_owned(), args_val),
        ("body_sha256".to_owned(), Value::Str(max_hash.clone())),
        ("check".to_owned(), Value::Str("x".repeat(32))),
        ("check_detail".to_owned(), Value::Str("x".repeat(32))),
        ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
        ("env".to_owned(), env_val),
        ("exit_code".to_owned(), Value::Int(-2_147_483_648)),
        ("output_bytes".to_owned(), Value::Int(MAX_INT)),
        ("output_kept_bytes".to_owned(), Value::Int(MAX_INT)),
        ("output_mismatch".to_owned(), Value::Bool(true)),
        ("output_sha256".to_owned(), Value::Str(max_hash)),
        ("replaced_server_state".to_owned(), Value::Str("acknowledged".to_owned())),
        ("result_omitted_observed_start".to_owned(), Value::Bool(true)),
        ("secret_env".to_owned(), secret_env_val),
        ("state".to_owned(), Value::Str("failed_to_start".to_owned())),
        ("without_grant".to_owned(), Value::Bool(true)),
    ]);
    let entry = AuditEntry {
        chain: AuditChain::Tenant(tenant_id.clone()),
        seq: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        time_ms: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        actor: AuditActor::Device(device_id.clone()),
        action: "job.result_corrected".to_owned(),
        target: Some(("job".to_owned(), Some(job_id.clone()))),
        detail,
    };
    entry.canonical_bytes().map(|bytes| bytes.len()).map_err(|_| {
        Error::new(ErrorKind::Invalid, "a job's canonical audit payload exceeds MT-91's 65,536-byte limit")
    })
}

/// Adds why the check of a signature refused a job to its audit entry (`MT-167`). Both are names, and no values.
fn note_check(detail: &mut BTreeMap<String, Value>, check: &CheckRefusal) {
    detail.insert("check".to_owned(), Value::Str(check.reason.clone()));
    if let Some(about) = &check.detail {
        detail.insert("check_detail".to_owned(), Value::Str(about.clone()));
    }
}

/// Maximum sealed secret envelope size enforced by `jobs_secret_sealed`.
const MAX_SEALED_SECRET_BYTES: usize = 524_288;

/// Where a job is (PR-77, PR-139, PR-155).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum JobState {
    /// Waiting for its device.
    Queued,
    /// Offered to its device, and not yet acknowledged.
    Sent,
    /// The agent accepted it (PR-75), with no start grant recorded.
    Acknowledged,
    /// A single-use start grant is recorded (PR-153, PR-155).
    Granted,
    /// The agent says its process started (or sent output).
    Running,
    /// The process exited.
    Finished,
    /// It ran past its timeout.
    TimedOut,
    /// It was cancelled.
    Cancelled,
    /// The interpreter could not be started.
    FailedToStart,
    /// The agent or the machine stopped while it ran, or its grant was spent on an older journal.
    Interrupted,
    /// No grant was recorded by its expiry, or it could not start in time.
    Expired,
    /// The agent refused it as unsupported or invalid.
    Refused,
    /// It was offered and the agent no longer knows of it, 30 days passed after expiry, or a restore ended it.
    Lost,
    /// Its device was revoked (or tenant archived) before it had a result.
    Revoked,
}

impl JobState {
    /// The state's name, as it is stored.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Queued => "queued",
            Self::Sent => "sent",
            Self::Acknowledged => "acknowledged",
            Self::Granted => "granted",
            Self::Running => "running",
            Self::Finished => "finished",
            Self::TimedOut => "timed_out",
            Self::Cancelled => "cancelled",
            Self::FailedToStart => "failed_to_start",
            Self::Interrupted => "interrupted",
            Self::Expired => "expired",
            Self::Refused => "refused",
            Self::Lost => "lost",
            Self::Revoked => "revoked",
        }
    }

    /// Whether this state is final (PR-77, PR-139, PR-155).
    #[must_use]
    pub const fn is_final(self) -> bool {
        !matches!(self, Self::Queued | Self::Sent | Self::Acknowledged | Self::Granted | Self::Running)
    }

    /// Whether a job in this state occupies one of its device's four slots (MT-42, PR-145, PR-155).
    #[must_use]
    pub const fn holds_slot(self) -> bool {
        matches!(self, Self::Sent | Self::Acknowledged | Self::Granted | Self::Running)
    }

    /// Maps an agent's final state (PR-77) to the server's [`JobState`], returning `None` for non-final states.
    #[must_use]
    pub const fn from_agent_final(state: AgentJobState) -> Option<Self> {
        match state {
            AgentJobState::Accepted | AgentJobState::Running => None,
            AgentJobState::Finished => Some(Self::Finished),
            AgentJobState::TimedOut => Some(Self::TimedOut),
            AgentJobState::Cancelled => Some(Self::Cancelled),
            AgentJobState::FailedToStart => Some(Self::FailedToStart),
            AgentJobState::Interrupted => Some(Self::Interrupted),
            AgentJobState::Expired => Some(Self::Expired),
        }
    }

    pub(crate) fn parse(text: &str) -> Result<Self, Error> {
        Ok(match text {
            "queued" => Self::Queued,
            "sent" => Self::Sent,
            "acknowledged" => Self::Acknowledged,
            "granted" => Self::Granted,
            "running" => Self::Running,
            "finished" => Self::Finished,
            "timed_out" => Self::TimedOut,
            "cancelled" => Self::Cancelled,
            "failed_to_start" => Self::FailedToStart,
            "interrupted" => Self::Interrupted,
            "expired" => Self::Expired,
            "refused" => Self::Refused,
            "lost" => Self::Lost,
            "revoked" => Self::Revoked,
            _ => return Err(Error::new(ErrorKind::Invalid, "a stored job state is not known")),
        })
    }
}

pub(crate) const fn interpreter_name(interpreter: Interpreter) -> &'static str {
    match interpreter {
        Interpreter::Powershell => "powershell",
        Interpreter::Cmd => "cmd",
        Interpreter::Bash => "bash",
        Interpreter::Sh => "sh",
        Interpreter::Zsh => "zsh",
        Interpreter::Python3 => "python3",
        Interpreter::Osascript => "osascript",
    }
}

pub(crate) fn parse_interpreter(text: &str) -> Result<Interpreter, Error> {
    match text {
        "powershell" => Ok(Interpreter::Powershell),
        "cmd" => Ok(Interpreter::Cmd),
        "bash" => Ok(Interpreter::Bash),
        "sh" => Ok(Interpreter::Sh),
        "zsh" => Ok(Interpreter::Zsh),
        "python3" => Ok(Interpreter::Python3),
        "osascript" => Ok(Interpreter::Osascript),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored interpreter is not known")),
    }
}

fn parse_stream(text: &str) -> Result<Stream, Error> {
    match text {
        "stdout" => Ok(Stream::Stdout),
        "stderr" => Ok(Stream::Stderr),
        _ => Err(Error::new(ErrorKind::Invalid, "a stored output stream is not known")),
    }
}

const fn stream_name(stream: Stream) -> &'static str {
    match stream {
        Stream::Stdout => "stdout",
        Stream::Stderr => "stderr",
    }
}

fn is_valid_env_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 128
        && !name.starts_with(|first: char| first.is_ascii_digit())
        && name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
}

/// Whether `secret_env` encodes within [`MAX_SEALED_SECRET_BYTES`] after canonical JSON escaping and AEAD
/// envelope overhead (24-byte nonce + 16-byte Poly1305 tag). Lets callers reject oversized secret payloads
/// with `400 BadRequest` before sealing (PR-144).
#[must_use]
pub fn secret_env_fits_sealed_bound(secret_env: &BTreeMap<String, String>) -> bool {
    const AEAD_OVERHEAD_BYTES: usize = 24 + 16;
    if secret_env.is_empty() {
        return true;
    }
    if secret_env.len() > 64 {
        return false;
    }
    let mut object = BTreeMap::new();
    for (name, value) in secret_env {
        if !is_valid_env_name(name) || is_reserved_env_name(name) || value.len() > 4096 || value.contains('\0') {
            return false;
        }
        object.insert(name.clone(), Value::Str(value.clone()));
    }
    let mut plaintext = json::to_canonical(&Value::Object(object));
    let fits = plaintext.len().saturating_add(AEAD_OVERHEAD_BYTES) <= MAX_SEALED_SECRET_BYTES;
    plaintext.fill(0);
    fits
}

/// Seals a job's secret environment parameter values bound to `jobs.secret_env_sealed` and `job_id`
/// (PR-144, TM-50). The plaintext is encoded as canonical JSON and encrypted with XChaCha20-Poly1305.
///
/// # Errors
///
/// [`CredentialError::Sealed`] when `secret_env` is empty, has an invalid name or value, exceeds the sealed
/// envelope bound, or the cipher refuses.
pub fn seal_job_secret_env(
    keys: &SealingKeys,
    job_id: &Id,
    nonce: [u8; 24],
    secret_env: &BTreeMap<String, String>,
) -> Result<Sealed, CredentialError> {
    if secret_env.is_empty() || secret_env.len() > 64 {
        return Err(CredentialError::Sealed);
    }
    let mut object = BTreeMap::new();
    for (name, value) in secret_env {
        if !is_valid_env_name(name) || is_reserved_env_name(name) || value.len() > 4096 || value.contains('\0') {
            return Err(CredentialError::Sealed);
        }
        object.insert(name.clone(), Value::Str(value.clone()));
    }
    let mut plaintext = json::to_canonical(&Value::Object(object));
    let sealed_res = keys.seal(SealedPlace::JobSecretEnv, job_id, nonce, &plaintext);
    plaintext.fill(0);
    let sealed = sealed_res?;
    if sealed.bytes.len() > MAX_SEALED_SECRET_BYTES {
        return Err(CredentialError::Sealed);
    }
    Ok(sealed)
}

/// Opens a job's sealed secret environment parameter values (PR-144, TM-50), verifying the AEAD binding to
/// `jobs.secret_env_sealed` and `job_id` and parsing the payload with `ownrmm_proto::json`.
///
/// # Errors
///
/// [`CredentialError::Sealed`] when the key version is absent, the tag fails, or the payload is malformed.
pub fn open_job_secret_env(
    keys: &SealingKeys,
    job_id: &Id,
    sealed: &Sealed,
) -> Result<BTreeMap<String, String>, CredentialError> {
    let plaintext = keys.open(SealedPlace::JobSecretEnv, job_id, sealed)?;
    let value = json::parse(&plaintext, MAX_SEALED_SECRET_BYTES).map_err(|_| CredentialError::Sealed)?;
    let Value::Object(members) = value else {
        return Err(CredentialError::Sealed);
    };
    if members.is_empty() || members.len() > 64 {
        return Err(CredentialError::Sealed);
    }
    let mut out = BTreeMap::new();
    for (name, val) in members {
        let Value::Str(text) = val else {
            return Err(CredentialError::Sealed);
        };
        if !is_valid_env_name(&name) || text.len() > 4096 || text.contains('\0') {
            return Err(CredentialError::Sealed);
        }
        out.insert(name, text);
    }
    Ok(out)
}

/// One stored piece of a job's output (PR-86, PR-87).
///
/// `Debug` omits the raw `data` bytes because script output may hold personal or clinical data (Q-11).
#[derive(Clone, PartialEq, Eq)]
pub struct JobOutputChunk {
    /// Its identifier.
    pub id: Id,
    /// Byte offset of the first byte of `data` in the job's kept output.
    pub offset_bytes: u64,
    /// Which stream produced this piece.
    pub stream: Stream,
    /// Raw output bytes (data from an endpoint, never markup, PR-91).
    pub data: Vec<u8>,
    /// When the server received and stored this piece (milliseconds since epoch, PR-15).
    pub received_ms: u64,
}

impl std::fmt::Debug for JobOutputChunk {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("JobOutputChunk")
            .field("id", &self.id)
            .field("offset_bytes", &self.offset_bytes)
            .field("stream", &self.stream)
            .field("data_bytes", &self.data.len())
            .field("received_ms", &self.received_ms)
            .finish()
    }
}

/// A job to queue. Its script is copied into the job, so a later edit of a library changes nothing here.
///
/// `Debug` shows names and sizes only: a script's text, arguments, environment, stdin and sealed secret
/// values can hold what must not reach a log (PR-144).
#[derive(Clone, PartialEq, Eq)]
pub struct NewJob {
    /// Its identifier, which the server has just made.
    pub id: Id,
    /// The device of this tenant it is for.
    pub device: Id,
    /// The operator it runs for. Every job has an author.
    pub author: Id,
    /// The version of this tenant's library script it came from, if it did (MT-15).
    pub tenant_script_version: Option<Id>,
    /// The version of a global library script it came from, if it did. Never both.
    pub global_script_version: Option<Id>,
    /// The interpreter.
    pub interpreter: Interpreter,
    /// The script's text.
    pub body: String,
    /// Its arguments.
    pub args: Vec<String>,
    /// Its public environment. No secret value goes here (PR-144).
    pub env: BTreeMap<String, String>,
    /// Optional standard input bytes (at most 65,536, PR-71).
    pub stdin: Option<Vec<u8>>,
    /// Sorted names of secret environment parameters whose values are in `secret_env_sealed` (PR-144).
    pub secret_env: Vec<String>,
    /// Sealed values of `secret_env`, present if and only if `secret_env` is non-empty (PR-144, TM-50).
    pub secret_env_sealed: Option<Sealed>,
    /// How long it may run.
    pub timeout_s: u32,
    /// How much output is kept.
    pub output_cap_bytes: u32,
    /// When it was made.
    pub created_ms: u64,
    /// When it stops being offered.
    pub expires_ms: u64,
    /// Operator request idempotency key (PR-158). Present if and only if `request_fingerprint` is present.
    pub request_id: Option<Id>,
    /// SHA-256 of canonical non-secret request fields (PR-158; never includes secret values, TM-50).
    pub request_fingerprint: Option<[u8; 32]>,
}

impl std::fmt::Debug for NewJob {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("NewJob")
            .field("id", &self.id)
            .field("device", &self.device)
            .field("author", &self.author)
            .field("interpreter", &self.interpreter)
            .field("body_bytes", &self.body.len())
            .field("args", &self.args.len())
            .field("env", &self.env.keys().collect::<Vec<_>>())
            .field("stdin_bytes", &self.stdin.as_ref().map(Vec::len))
            .field("secret_env", &self.secret_env)
            .field("has_secret_env_sealed", &self.secret_env_sealed.is_some())
            .field("request_id", &self.request_id)
            .finish_non_exhaustive()
    }
}

/// The rule a job comes from, and the time it was set off (MT-146).
#[derive(Debug, Clone, Copy)]
pub(crate) struct RuleOrigin {
    pub(crate) rule: Uuid,
    pub(crate) occurrence: Uuid,
}

/// A job, as far as the queue is concerned.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Job {
    /// Its identifier.
    pub id: Id,
    /// Its device.
    pub device: Id,
    /// Where it is.
    pub state: JobState,
    /// When it was made.
    pub created_ms: u64,
    /// When it stops being offered.
    pub expires_ms: u64,
}

/// Full non-secret persisted metadata of one job row (PR-139, PR-153 to PR-158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JobRecord {
    /// Its identifier.
    pub id: Id,
    /// Its device.
    pub device: Id,
    /// Author operator.
    pub author: Id,
    /// Tenant library version, if any.
    pub tenant_script_version: Option<Id>,
    /// Global library version, if any.
    pub global_script_version: Option<Id>,
    /// Request idempotency key, if any (PR-158).
    pub request_id: Option<Id>,
    /// The rule that made it, if one did (`MT-155`, item 9).
    pub rule: Option<Id>,
    /// Current state.
    pub state: JobState,
    /// The updates that it installs by name, if it is such a job (`MT-195`). It has then nothing that only a script has.
    pub updates: Option<Vec<UpdateIdentity>>,
    /// What the device says became of each of them.
    pub update_results: Option<Vec<InstallAnswer>>,
    /// What becomes of somebody who is away, if it is a request to restart (`MT-260`). It has nothing of the other kinds.
    pub away_sessions: Option<AwaySessions>,
    /// What the device says came of it.
    pub restart_result: Option<RestartEnd>,
    /// Interpreter, for a script.
    pub interpreter: Option<Interpreter>,
    /// SHA-256 of the script body, for a script.
    pub body_sha256: Option<[u8; 32]>,
    /// Declared secret parameter names (PR-144).
    pub secret_env: Vec<String>,
    /// Whether `secret_env_sealed` is currently non-null (never exposes bytes, TM-50).
    pub has_sealed_secret: bool,
    /// Key version of `secret_env_sealed`, if present.
    pub secret_key_version: Option<u32>,
    /// Timeout in seconds, for a script.
    pub timeout_s: Option<u32>,
    /// Output cap in bytes.
    pub output_cap_bytes: u32,
    /// Creation timestamp (ms).
    pub created_ms: u64,
    /// Expiry timestamp (ms).
    pub expires_ms: u64,
    /// When offered, if sent.
    pub sent_ms: Option<u64>,
    /// When acknowledged (PR-75).
    pub acknowledged_ms: Option<u64>,
    /// When the start grant was durably recorded (PR-153).
    pub granted_ms: Option<u64>,
    /// SHA-256 of the start grant nonce (PR-153).
    pub start_nonce_sha256: Option<[u8; 32]>,
    /// When the process started (never erased by a later null `started_ms`, PR-154).
    pub started_ms: Option<u64>,
    /// When the job reached a final state on the server.
    pub finished_ms: Option<u64>,
    /// Operator who requested cancellation, if any (PR-156).
    pub cancelled_by: Option<Id>,
    /// When cancellation was requested (PR-156).
    pub cancelled_ms: Option<u64>,
    /// When cancellation was resolved (PR-148, PR-156).
    pub cancel_resolved_ms: Option<u64>,
    /// When the agent's `job.result` was recorded (PR-80, PR-83).
    pub result_received_ms: Option<u64>,
    /// When restore quarantine ended this job as `lost` (PR-148, Q-56).
    pub restore_lost_ms: Option<u64>,
    /// Whether a reminder is still owed after a restore (PR-148).
    pub restore_reconcile_needed: bool,
    /// Exit code reported by the agent.
    pub exit_code: Option<i64>,
    /// Refusal reason when `state == JobState::Refused`.
    pub refusal_reason: Option<String>,
    /// Why the check of its signature ended it, by the device's word (`MT-167`).
    pub check: Option<CheckRefusal>,
    /// Total output bytes produced by the job.
    pub output_bytes: Option<u64>,
    /// Stored output bytes on the server.
    pub output_kept_bytes: u64,
    /// Server-computed SHA-256 of stored output bytes (PR-129).
    pub output_sha256: Option<[u8; 32]>,
    /// Agent-reported SHA-256 of kept output bytes.
    pub agent_output_sha256: Option<[u8; 32]>,
    /// Whether the server's stored output count or hash disagreed with the agent's (PR-129).
    pub output_mismatch: bool,
    /// Short 16-hex identifier of the signing operator key, if this script job was signed (`MT-279`).
    pub signed_key_id: Option<String>,
}

/// Result of [`TenantTx::enqueue_job_request`] (PR-158).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnqueueRequestOutcome {
    /// New jobs created for this `request_id`.
    Created(Vec<Id>),
    /// Exact repeat of an earlier request by the same operator in this tenant: no jobs created, no audit entry.
    Duplicate(Vec<Id>),
    /// Same `request_id` reused with a different request payload (`409 conflict`).
    Conflict,
    /// The tenant requires a signature, and these jobs have none (`MT-166`, item 4). Nothing was made.
    SignatureRequired,
}

/// One claimed job assembled into a wire [`FullOffer`] ready to send after commit (PR-70, PR-155).
///
/// The `Debug` of `Script` and of `JobSignature` show no value, so `ClaimedOffer`'s never leaks one (PR-144).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedOffer {
    /// The job identifier.
    pub job_id: Id,
    /// The full wire offer (including opened secret values in `script.env` and their names in `script.secret_env`).
    pub offer: FullOffer,
    /// What an operator signed for it, for an agent that reads it (`PR-203`).
    pub signature: Option<JobSignature>,
}

/// Which requests an agent carries out itself, beside scripts, as its last `hello` said (`MT-195`, `MT-260`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct TakenRequests {
    /// It installs updates by name.
    pub installs: bool,
    /// It restarts the machine.
    pub restarts: bool,
}

/// Result of [`TenantTx::claim_queued_jobs`] (MT-42, PR-145, PR-148).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ClaimedJobs {
    /// Jobs durably transitioned from `queued` to `sent` and ready to send once the transaction commits.
    pub claimed: Vec<ClaimedOffer>,
    /// Requests to install updates, taken in the same way (`MT-196`).
    pub installs: Vec<InstallOffer>,
    /// Requests to restart, likewise (`MT-260`).
    pub restarts: Vec<RestartOffer>,
    /// Jobs whose sealed secret values could not be opened: left `queued`, never offered, never consuming a
    /// slot, so the caller can raise an alert and let them expire under PR-84 (PR-148).
    pub unreadable: Vec<Id>,
}

/// Keyset cursor for [`TenantTx::device_reconnect_cancels_and_reminders_page`] ordered by `(created_at, id)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectCursor {
    created_us: i64,
    id: Uuid,
}

/// One bounded narrow page of owed cancels and reminders returned by
/// [`TenantTx::device_reconnect_cancels_and_reminders_page`] (`MT-23`, `MT-99.9`, `PR-136`, `PR-156`, `Q-56`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectRemindersPage {
    /// Jobs in this page with an unresolved cancellation (`job.cancel` owed in Phase 1).
    pub owed_cancels: Vec<Id>,
    /// Reminders owed in Phase 2 (active jobs, unresolved cancels, restore-lost jobs, unsigned scripts in
    /// signed-only mode, and `sent` install/restart jobs downgraded because the connection cannot take full offers).
    pub reminders: Vec<Reminder>,
    /// Cursor to pass for the next page, or `None` when this page reached the end.
    pub next_cursor: Option<ReconnectCursor>,
}

/// Bounded full offers for unexpired, uncancelled `sent` jobs returned by
/// [`TenantTx::device_reconnect_sent_offers`] (`PR-75`, `PR-145`, `PR-148`, `PR-156`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectSentOffers {
    /// Unexpired, uncancelled `sent` script jobs ready to re-offer in full.
    pub sent_offers: Vec<ClaimedOffer>,
    /// Unexpired, uncancelled `sent` install-updates requests ready to re-offer in full.
    pub sent_installs: Vec<InstallOffer>,
    /// Unexpired, uncancelled `sent` restart requests ready to re-offer in full.
    pub sent_restarts: Vec<RestartOffer>,
    /// `sent` jobs whose sealed secret values could not be opened and are withheld (`PR-148`).
    pub unreadable_sent: Vec<Id>,
}

/// Work to deliver to a device immediately after `hello`, in PR-156 item 4 order:
/// owed cancels first, then reminders, then re-offers of still-unacknowledged `sent` jobs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReconnectWork {
    /// Jobs with an unresolved cancellation (`job.cancel` owed before reminders, PR-82, PR-156).
    pub owed_cancels: Vec<Id>,
    /// Active jobs, unresolved cancels, and unresolved restore-lost jobs (PR-136, PR-148, PR-156).
    pub reminders: Vec<Reminder>,
    /// Unexpired, uncancelled `sent` jobs ready to re-offer in full (PR-75, PR-145). In a tenant that requires signatures, one
    /// without is among the reminders instead (`MT-166`, item 5).
    pub sent_offers: Vec<ClaimedOffer>,
    /// The same for requests to install updates. For an agent without the feature each is a reminder instead (`PR-230`,
    /// item 4), which the caller writes.
    pub sent_installs: Vec<InstallOffer>,
    /// The same for requests to restart (`PR-300`, item 2).
    pub sent_restarts: Vec<RestartOffer>,
    /// `sent` jobs whose sealed secret values could not be opened and are withheld (PR-148).
    pub unreadable_sent: Vec<Id>,
}

/// Result of [`TenantTx::record_job_ack`] (PR-74, PR-75, PR-83, PR-128, PR-136, PR-139, PR-148).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobAckOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// The job does not belong to this device or was never offered (`not_allowed`, PR-128).
    NotAllowed,
    /// `sent` moved to `acknowledged`.
    Acknowledged,
    /// Already acknowledged or beyond (no backward movement, PR-83, PR-155).
    Unchanged,
    /// `sent` returned to `queued` on `busy`, `journal_full` or `not_ready` with secrets preserved (PR-76, PR-144, PR-204).
    Requeued,
    /// `sent` ended as `expired`.
    Expired,
    /// `sent` ended as `refused` (`unsupported` or `invalid`).
    Refused {
        /// Why the agent refused it.
        reason: AckReason,
    },
    /// `sent` ended as `refused`, because the check of its signature said no (`PR-204`).
    Unauthorized,
    /// Non-final job ended as `lost` on reminder `unknown` (PR-136).
    Lost,
    /// Already-final job had its pending cancel or restore reconciliation resolved by `unknown`.
    Resolved,
    /// Agent reported a final state in a `duplicate` ack (PR-83).
    Finalized {
        /// The resulting final state.
        state: JobState,
        /// Previous server-side final state replaced by the agent's account, if any.
        replaced_server_state: Option<JobState>,
    },
}

/// Result of [`TenantTx::request_job_start`] (PR-147, PR-153, PR-154).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StartGrantOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// The job does not belong to this device or is `queued` / never offered (`not_allowed`, PR-128, PR-154).
    NotAllowed,
    /// A new single-use grant was durably recorded; send after commit.
    Granted(StartGrant),
    /// Existing grant matched the same nonce; nothing new written; send after commit.
    GrantedAgain(StartGrant),
    /// Refused per `judge_start`; nothing changed in the database.
    Refused(StartRefusal),
    /// Not now: the device has not confirmed the policy that is in force for it, and what it would install is judged by that
    /// policy (`WU-145`). The agent asks again.
    NotReady,
}

/// Result of [`TenantTx::record_job_status`] (PR-79, PR-154, PR-155).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobStatusOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// The job does not belong to this device or was never offered (`not_allowed`, PR-128).
    NotAllowed,
    /// The status was accepted.
    Accepted {
        /// `true` when no start grant was recorded for this job (PR-154).
        without_grant: bool,
    },
}

/// Result of [`TenantTx::append_job_output`] (PR-86, PR-87, PR-128, PR-129).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobOutputOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// Job is unknown, foreign, never offered, revoked, or already holds a result (`not_allowed`, PR-128, PR-129).
    NotAllowed,
    /// Offset is ahead of stored bytes, piece length is out of range, or piece exceeds `output_cap_bytes` (PR-87).
    Invalid,
    /// Offset is below stored bytes: nothing stored; answer `job.output_ack` with `received` (PR-87).
    Duplicate {
        /// Total kept bytes stored so far.
        received: u64,
    },
    /// Piece stored contiguously at `offset`; answer `job.output_ack` with `received`.
    Stored {
        /// New total kept bytes stored.
        received: u64,
        /// `true` when no start grant was recorded for this job (PR-154).
        without_grant: bool,
    },
}

/// Result of [`TenantTx::record_job_result`] (PR-79, PR-80, PR-83, PR-129, PR-148, PR-154).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JobResultOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// Job does not exist or belongs to another device (PR-80: send `job.result_ack`, count error limit).
    IgnoredForeign,
    /// Job was never offered to this device (PR-148: send `job.result_ack`, no change).
    IgnoredNeverOffered,
    /// Job already holds a result from the agent (PR-80, PR-83: send `job.result_ack`, no change).
    IgnoredAlreadyHasResult,
    /// Job is in a state that cannot be replaced (`revoked` or `refused`, PR-148).
    IgnoredNotEligible {
        /// The unchanged state.
        state: JobState,
    },
    /// Agent result durably stored and audited in the same transaction.
    Recorded {
        /// Final state recorded.
        state: JobState,
        /// Previous server-side final state replaced by the agent's account, if any (PR-83).
        replaced_server_state: Option<JobState>,
        /// Server-computed SHA-256 of the stored output bytes (PR-129).
        output_sha256: [u8; 32],
        /// Whether stored output count or hash disagreed with the agent's report (PR-129).
        output_mismatch: bool,
        /// Whether the job started with no recorded grant (PR-154).
        started_without_grant: bool,
        /// Whether the result carried `started_ms: None` despite an earlier observed start (PR-154).
        result_omitted_observed_start: bool,
    },
}

/// Result of [`TenantTx::cancel_job`] (PR-82, PR-148, PR-156).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CancelJobOutcome {
    /// No such job in this tenant.
    NotFound,
    /// Job already has a final state or a recorded result (PR-156 item 3: no change, no audit entry).
    AlreadyFinal {
        /// The existing final state.
        state: JobState,
        /// Whether a cancellation was already recorded.
        cancel_already_recorded: bool,
    },
    /// Cancellation was already recorded on this granted/running job (idempotent no-op).
    AlreadyRequested {
        /// Current non-final state (`granted` or `running`).
        state: JobState,
        /// Whether `job.cancel` is still owed.
        cancel_owed: bool,
    },
    /// Cancelled immediately before any grant (PR-156 item 1: final `cancelled`, slot freed, secrets erased).
    CancelledBeforeGrant {
        /// The job's device.
        device_id: Id,
        /// `true` if the job had been `sent` or `acknowledged` so `job.cancel` + reminder is owed.
        cancel_owed: bool,
    },
    /// Cancellation recorded after grant (PR-156 item 2: state stays `granted` or `running`, `job.cancel` owed).
    CancelRequestedAfterGrant {
        /// The job's device.
        device_id: Id,
        /// Current state (`granted` or `running`).
        state: JobState,
    },
}

/// Result of [`TenantTx::reconcile_due_job`] (PR-84, PR-139, PR-148, PR-156 item 7).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JobSweepOutcome {
    /// Not due under the job's lock at `now_ms` (already granted <30d, not yet expired, or already final).
    NotDue,
    /// Ungranted job reached `expires_ms`: ended as `expired` and secrets erased (PR-84, PR-156).
    Expired,
    /// Granted/running job reached 30 days past `expires_ms` with no result: ended as `lost` (PR-139, PR-148).
    LostAfterThirtyDays,
}

/// Result of [`TenantTx::record_journal_id`] (PR-137, PR-139).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JournalIdOutcome {
    /// The device is missing or revoked (`4403`).
    DeviceRevoked,
    /// First `journal_id` stored for this device.
    Initialized,
    /// Reported `journal_id` matches the stored one.
    Unchanged,
    /// Reported `journal_id` changed; all offered unfinished jobs of this device were ended as `lost`.
    Changed {
        /// Previously stored `journal_id`.
        previous: Id,
        /// Number of offered jobs ended as `lost`.
        jobs_lost: u64,
    },
}

struct JobRecordRow {
    id: Uuid,
    device_id: Uuid,
    author_operator_id: Uuid,
    tenant_script_version_id: Option<Uuid>,
    global_script_version_id: Option<Uuid>,
    request_id: Option<Uuid>,
    rule_id: Option<Uuid>,
    state: String,
    updates_json: Option<String>,
    away_sessions: Option<String>,
    restart_json: Option<String>,
    results_json: Option<String>,
    interpreter: Option<String>,
    body_sha256: Option<Vec<u8>>,
    secret_env: Vec<String>,
    has_sealed_secret: bool,
    secret_key_version: Option<i32>,
    timeout_s: Option<i32>,
    output_cap_bytes: i32,
    created_ms: i64,
    expires_ms: i64,
    sent_ms: Option<i64>,
    acknowledged_ms: Option<i64>,
    granted_ms: Option<i64>,
    start_nonce_sha256: Option<Vec<u8>>,
    started_ms: Option<i64>,
    finished_ms: Option<i64>,
    cancelled_by: Option<Uuid>,
    cancelled_ms: Option<i64>,
    cancel_resolved_ms: Option<i64>,
    result_received_ms: Option<i64>,
    restore_lost_ms: Option<i64>,
    restore_reconcile_needed: bool,
    exit_code: Option<i64>,
    refusal_reason: Option<String>,
    check_reason: Option<String>,
    check_detail: Option<String>,
    output_bytes: Option<i64>,
    output_kept_bytes: i64,
    output_sha256: Option<Vec<u8>>,
    agent_output_sha256: Option<Vec<u8>>,
    output_mismatch: bool,
    signed_key_id: Option<String>,
}

fn build_job_record(r: JobRecordRow) -> Result<JobRecord, Error> {
    Ok(JobRecord {
        id: convert::id(r.id),
        device: convert::id(r.device_id),
        author: convert::id(r.author_operator_id),
        tenant_script_version: r.tenant_script_version_id.map(convert::id),
        global_script_version: r.global_script_version_id.map(convert::id),
        request_id: r.request_id.map(convert::id),
        rule: r.rule_id.map(convert::id),
        state: JobState::parse(&r.state)?,
        updates: r.updates_json.as_deref().map(read_names).transpose()?,
        update_results: r.results_json.as_deref().map(read_answers).transpose()?,
        away_sessions: r.away_sessions.as_deref().map(read_away).transpose()?,
        restart_result: r.restart_json.as_deref().map(read_end).transpose()?,
        interpreter: r.interpreter.as_deref().map(parse_interpreter).transpose()?,
        body_sha256: bytes32(r.body_sha256, "a stored body_sha256 is not 32 bytes")?,
        secret_env: r.secret_env,
        has_sealed_secret: r.has_sealed_secret,
        secret_key_version: r
            .secret_key_version
            .map(|v| u32::try_from(v).map_err(|_| Error::new(ErrorKind::Invalid, "negative key version")))
            .transpose()?,
        timeout_s: r
            .timeout_s
            .map(|timeout_s| u32::try_from(timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "negative timeout")))
            .transpose()?,
        output_cap_bytes: u32::try_from(r.output_cap_bytes)
            .map_err(|_| Error::new(ErrorKind::Invalid, "negative output cap"))?,
        created_ms: convert::unsigned(r.created_ms)?,
        expires_ms: convert::unsigned(r.expires_ms)?,
        sent_ms: r.sent_ms.map(convert::unsigned).transpose()?,
        acknowledged_ms: r.acknowledged_ms.map(convert::unsigned).transpose()?,
        granted_ms: r.granted_ms.map(convert::unsigned).transpose()?,
        start_nonce_sha256: bytes32(r.start_nonce_sha256, "a stored start_nonce_sha256 is not 32 bytes")?,
        started_ms: r.started_ms.map(convert::unsigned).transpose()?,
        finished_ms: r.finished_ms.map(convert::unsigned).transpose()?,
        cancelled_by: r.cancelled_by.map(convert::id),
        cancelled_ms: r.cancelled_ms.map(convert::unsigned).transpose()?,
        cancel_resolved_ms: r.cancel_resolved_ms.map(convert::unsigned).transpose()?,
        result_received_ms: r.result_received_ms.map(convert::unsigned).transpose()?,
        restore_lost_ms: r.restore_lost_ms.map(convert::unsigned).transpose()?,
        restore_reconcile_needed: r.restore_reconcile_needed,
        exit_code: r.exit_code,
        refusal_reason: r.refusal_reason,
        check: r.check_reason.map(|reason| CheckRefusal { reason, detail: r.check_detail }),
        output_bytes: r.output_bytes.map(convert::unsigned).transpose()?,
        output_kept_bytes: convert::unsigned(r.output_kept_bytes)?,
        output_sha256: bytes32(r.output_sha256, "a stored output_sha256 is not 32 bytes")?,
        agent_output_sha256: bytes32(r.agent_output_sha256, "a stored agent_output_sha256 is not 32 bytes")?,
        output_mismatch: r.output_mismatch,
        signed_key_id: r.signed_key_id,
    })
}

/// Internal locked row read for single-job transitions.
struct LockedJobRow {
    state: JobState,
    /// The names, for a job that installs updates (`MT-195`).
    updates: Option<Vec<UpdateIdentity>>,
    /// What becomes of somebody who is away, for a request to restart (`MT-260`).
    away_sessions: Option<AwaySessions>,
    body_sha256: Option<[u8; 32]>,
    args_json: String,
    env_json: String,
    secret_env: Vec<String>,
    output_cap_bytes: u64,
    expires_ms: u64,
    sent_ms: Option<u64>,
    start_nonce_sha256: Option<[u8; 32]>,
    started_ms: Option<u64>,
    cancelled_ms: Option<u64>,
    cancel_resolved_ms: Option<u64>,
    agent_finalized_ms: Option<u64>,
    result_received_ms: Option<u64>,
    restore_lost_ms: Option<u64>,
    output_kept_bytes: u64,
}

struct ReconnectNarrowRow {
    id: Uuid,
    state: String,
    kind: String,
    has_statement: bool,
    signed_only: bool,
    created_us: i64,
    expires_ms: i64,
    cancelled: bool,
    cancel_resolved: bool,
    restore_reconcile_needed: bool,
    output_kept_bytes: i64,
}

impl LockedJobRow {
    fn was_offered(&self) -> bool {
        self.state != JobState::Queued && (self.sent_ms.is_some() || self.restore_lost_ms.is_some())
    }

    fn start_seen(&self) -> bool {
        self.started_ms.is_some() || self.output_kept_bytes > 0 || self.state == JobState::Running
    }
}

fn bytes32(bytes: Option<Vec<u8>>, label: &'static str) -> Result<Option<[u8; 32]>, Error> {
    bytes.map(|raw| <[u8; 32]>::try_from(raw).map_err(|_| Error::new(ErrorKind::Invalid, label))).transpose()
}

fn bytes32_req(raw: Vec<u8>, label: &'static str) -> Result<[u8; 32], Error> {
    <[u8; 32]>::try_from(raw).map_err(|_| Error::new(ErrorKind::Invalid, label))
}

fn parse_args_json_value(text: &str) -> Result<Value, Error> {
    let wrapped = format!("{{\"v\":{text}}}");
    let val = json::parse(wrapped.as_bytes(), 65_536 + 16)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored job args are not valid JSON"))?;
    let Value::Object(mut members) = val else {
        return Err(Error::new(ErrorKind::Invalid, "stored job args wrapper is not an object"));
    };
    let Some(args @ Value::Array(_)) = members.remove("v") else {
        return Err(Error::new(ErrorKind::Invalid, "stored job args are not an array"));
    };
    Ok(args)
}

fn parse_args_json(text: &str) -> Result<Vec<String>, Error> {
    let Value::Array(items) = parse_args_json_value(text)? else {
        return Err(Error::new(ErrorKind::Invalid, "stored job args are not an array"));
    };
    items
        .into_iter()
        .map(|item| match item {
            Value::Str(s) => Ok(s),
            _ => Err(Error::new(ErrorKind::Invalid, "stored job arg is not a string")),
        })
        .collect()
}

fn parse_env_json(text: &str) -> Result<BTreeMap<String, String>, Error> {
    let val = json::parse(text.as_bytes(), 524_288)
        .map_err(|_| Error::new(ErrorKind::Invalid, "stored job env is not valid JSON"))?;
    let Value::Object(members) = val else {
        return Err(Error::new(ErrorKind::Invalid, "stored job env is not an object"));
    };
    members
        .into_iter()
        .map(|(k, v)| match v {
            Value::Str(s) => Ok((k, s)),
            _ => Err(Error::new(ErrorKind::Invalid, "stored job env value is not a string")),
        })
        .collect()
}

struct OfferRow {
    id: Id,
    interpreter: Option<String>,
    body: Option<String>,
    body_sha256: Option<Vec<u8>>,
    args_json: String,
    env_json: String,
    stdin: Option<Vec<u8>>,
    secret_env: Vec<String>,
    secret_env_sealed: Option<Vec<u8>>,
    secret_key_version: Option<i32>,
    statement: Option<String>,
    statement_salt_sealed: Option<Vec<u8>>,
    timeout_s: Option<i32>,
    output_cap_bytes: i32,
    created_ms: i64,
    expires_ms: i64,
}

/// The statement and the salt of a job that was signed (`MT-167`). `Err(())` when what is stored cannot be read or opened:
/// the job is then withheld like one whose secret cannot be opened (`PR-148`).
fn read_signature(row: &OfferRow, keys: &SealingKeys) -> Result<Option<JobSignature>, ()> {
    let Some(text) = &row.statement else {
        return if row.statement_salt_sealed.is_some() { Err(()) } else { Ok(None) };
    };
    let statement = json::decode(text.as_bytes(), SIGNED_OFFER_BYTES).map_err(|_| ())?;
    let salt = match (&row.statement_salt_sealed, row.secret_env.is_empty()) {
        (None, true) => None,
        (Some(bytes), false) => {
            let key_version = row.secret_key_version.and_then(|version| u32::try_from(version).ok()).ok_or(())?;
            let sealed = Sealed { key_version, bytes: bytes.clone() };
            let opened = keys.open(SealedPlace::JobStatementSalt, &row.id, &sealed).map_err(|_| ())?;
            Some(SecretSalt(FixedBytes(<[u8; 32]>::try_from(&opened[..]).map_err(|_| ())?)))
        }
        (None, false) | (Some(_), true) => return Err(()),
    };
    Ok(Some(JobSignature { statement, salt }))
}

/// The offer of a job that installs updates by name (`PR-230`).
fn install_offer(job_id: Id, created_ms: i64, expires_ms: i64, updates_json: &str) -> Result<InstallOffer, Error> {
    let (created_ms, expires_ms) = (convert::unsigned(created_ms)?, convert::unsigned(expires_ms)?);
    Ok(InstallOffer { job_id, created_ms, expires_ms, updates: read_names(updates_json)? })
}

pub(crate) fn read_names(text: &str) -> Result<Vec<UpdateIdentity>, Error> {
    stored::read_names(text).map_err(|_| Error::new(ErrorKind::Invalid, "stored names of updates are not valid"))
}

/// The offer of a request to restart (`PR-300`).
fn restart_offer(job_id: Id, created_ms: i64, expires_ms: i64, away: &str) -> Result<RestartOffer, Error> {
    let (created_ms, expires_ms) = (convert::unsigned(created_ms)?, convert::unsigned(expires_ms)?);
    Ok(RestartOffer { job_id, created_ms, expires_ms, away_sessions: read_away(away)? })
}

fn read_away(text: &str) -> Result<AwaySessions, Error> {
    AwaySessions::parse(text).map_err(|_| Error::new(ErrorKind::Invalid, "a stored word about people is unknown"))
}

fn read_end(text: &str) -> Result<RestartEnd, Error> {
    restart::stored::read_end(text)
        .map_err(|_| Error::new(ErrorKind::Invalid, "a stored end of a restart is not valid"))
}

fn read_answers(text: &str) -> Result<Vec<InstallAnswer>, Error> {
    stored::read_answers(text).map_err(|_| Error::new(ErrorKind::Invalid, "stored answers of an install are not valid"))
}

fn assemble_offer(mut row: OfferRow, keys: &SealingKeys) -> Result<Option<ClaimedOffer>, Error> {
    // The database lets no script be without these (`MT-195`).
    let (Some(interpreter), Some(body), Some(body_sha256), Some(timeout_s)) =
        (row.interpreter.take(), row.body.take(), row.body_sha256.take(), row.timeout_s)
    else {
        return Err(Error::new(ErrorKind::Invalid, "a stored job has no script"));
    };
    let mut env = parse_env_json(&row.env_json)?;
    let Ok(signature) = read_signature(&row, keys) else {
        return Ok(None);
    };
    if !row.secret_env.is_empty() {
        let (Some(bytes), Some(version)) = (row.secret_env_sealed, row.secret_key_version) else {
            return Ok(None);
        };
        let Ok(key_version) = u32::try_from(version) else {
            return Ok(None);
        };
        let sealed = Sealed { key_version, bytes };
        let Ok(opened) = open_job_secret_env(keys, &row.id, &sealed) else {
            return Ok(None);
        };
        // Every declared secret name must match the opened secret map exactly and never collide with public env.
        if opened.len() != row.secret_env.len()
            || !row.secret_env.iter().all(|name| opened.contains_key(name) && !env.contains_key(name))
        {
            return Ok(None);
        }
        env.extend(opened);
    } else if row.secret_env_sealed.is_some() {
        return Ok(None);
    }

    let script = Script {
        interpreter: parse_interpreter(&interpreter)?,
        body,
        body_sha256: Sha256Hex(bytes32_req(body_sha256, "a stored body_sha256 is not 32 bytes")?),
        args: parse_args_json(&row.args_json)?,
        env,
        stdin: row.stdin.map(Bytes),
        secret_env: row.secret_env,
    };
    let timeout_s =
        u32::try_from(timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "a stored timeout is negative"))?;
    let output_cap_bytes = convert::unsigned(i64::from(row.output_cap_bytes))?;
    let offer = FullOffer {
        job_id: row.id.clone(),
        created_ms: convert::unsigned(row.created_ms)?,
        expires_ms: convert::unsigned(row.expires_ms)?,
        timeout_s,
        output_cap_bytes,
        script,
    };
    Ok(Some(ClaimedOffer { job_id: row.id, offer, signature }))
}

struct ValidatedNewJob<'a> {
    args: String,
    env: String,
    secret_key_version: Option<i32>,
    secret_env_sealed: Option<&'a [u8]>,
}

fn validate_new_job<'a>(tenant_id: &Id, job: &'a NewJob) -> Result<ValidatedNewJob<'a>, Error> {
    if job.body.len() > SCRIPT_BODY_BYTES || job.body.contains('\0') {
        return Err(Error::new(ErrorKind::Invalid, "a job body is too large or holds a NUL"));
    }
    if job.args.len() > 64
        || job.args.iter().any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || job.args.iter().map(String::len).sum::<usize>() > 16_384
    {
        return Err(Error::new(ErrorKind::Invalid, "a job's arguments break PR-71 limits"));
    }
    if job.env.len() + job.secret_env.len() > 64 {
        return Err(Error::new(ErrorKind::Invalid, "a job has more than 64 environment entries"));
    }
    for (name, value) in &job.env {
        if !is_valid_env_name(name) || is_reserved_env_name(name) || value.len() > 4096 || value.contains('\0') {
            return Err(Error::new(ErrorKind::Invalid, "a job's environment entry breaks PR-71/PR-150 limits"));
        }
    }
    if job.stdin.as_ref().is_some_and(|s| s.len() > SCRIPT_STDIN_BYTES) {
        return Err(Error::new(ErrorKind::Invalid, "a job's stdin exceeds 65,536 bytes"));
    }
    if job.secret_env.len() > 64
        || !job.secret_env.windows(2).all(|pair| matches!(pair, [a, b] if a < b))
        || !job
            .secret_env
            .iter()
            .all(|name| is_valid_env_name(name) && !is_reserved_env_name(name) && !job.env.contains_key(name))
    {
        return Err(Error::new(ErrorKind::Invalid, "a job's secret_env breaks PR-144/PR-150 rules"));
    }
    if job.secret_env.is_empty() != job.secret_env_sealed.is_none() {
        return Err(Error::new(ErrorKind::Invalid, "secret_env and secret_env_sealed must appear together"));
    }
    if job.request_id.is_some() != job.request_fingerprint.is_some() {
        return Err(Error::new(ErrorKind::Invalid, "request_id and request_fingerprint must appear together"));
    }
    let Some(life) = job.expires_ms.checked_sub(job.created_ms) else {
        return Err(Error::new(ErrorKind::Check, "a job's expiry must be after its creation"));
    };
    if life == 0 || life > JOB_LIFE_MS {
        return Err(Error::new(ErrorKind::Check, "a job's life must be between 1 ms and 30 days"));
    }

    let text = |value: Value| {
        String::from_utf8(json::to_canonical(&value))
            .map_err(|_| Error::new(ErrorKind::Invalid, "a job's parameters are not text"))
    };
    let args = text(Value::Array(job.args.iter().cloned().map(Value::Str).collect()))?;
    let env =
        text(Value::Object(job.env.iter().map(|(name, value)| (name.clone(), Value::Str(value.clone()))).collect()))?;
    let _ = worst_case_result_audit_bytes(tenant_id, &job.id, &job.device, &job.args, &job.env, &job.secret_env)?;
    let (key_version, sealed_bytes) = match &job.secret_env_sealed {
        Some(sealed) => {
            if sealed.bytes.len() > MAX_SEALED_SECRET_BYTES {
                return Err(Error::new(ErrorKind::Invalid, "a sealed secret exceeds 524,288 bytes"));
            }
            let version = i32::try_from(sealed.key_version)
                .ok()
                .filter(|v| *v >= 1)
                .ok_or_else(|| Error::new(ErrorKind::Invalid, "a sealing key version is out of range"))?;
            (Some(version), Some(sealed.bytes.as_slice()))
        }
        None => (None, None),
    };
    Ok(ValidatedNewJob { args, env, secret_key_version: key_version, secret_env_sealed: sealed_bytes })
}

impl TenantTx {
    /// Locks one device row exclusively at place 11 and reports whether it exists and is active (not revoked).
    async fn lock_active_device(&mut self, device_uuid: Uuid) -> Result<bool, Error> {
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.is_some_and(|r| !r.revoked))
    }

    /// Locks one device row exclusively at place 11 and reports whether it exists and is eligible to claim new
    /// queued jobs (neither revoked nor confirmed `agent_removed`, `MT-139.1`, `PR-186`).
    async fn lock_active_unremoved_device(&mut self, device_uuid: Uuid) -> Result<bool, Error> {
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT revoked_at IS NOT NULL AS "revoked!",
                      agent_removed_at IS NOT NULL AS "agent_removed!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        Ok(row.is_some_and(|r| !r.revoked && !r.agent_removed))
    }

    /// Locks one job row exclusively at place 12 for a known `device_uuid` (after place 8 and place 11).
    async fn lock_job_for_device(&mut self, device_uuid: Uuid, job_uuid: Uuid) -> Result<Option<LockedJobRow>, Error> {
        self.held.take(Place::Job, job_uuid, Hold::Exclusive)?;
        let row = sqlx::query!(
            r#"SELECT state, body_sha256,
                      updates::text AS updates_json,
                      away_sessions,
                      args::text AS "args_json!",
                      env::text AS "env_json!",
                      secret_env,
                      output_cap_bytes,
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms?",
                      start_nonce_sha256,
                      (extract(epoch FROM started_at) * 1000)::bigint AS "started_ms?",
                      (extract(epoch FROM cancelled_at) * 1000)::bigint AS "cancelled_ms?",
                      (extract(epoch FROM cancel_resolved_at) * 1000)::bigint AS "cancel_resolved_ms?",
                      (extract(epoch FROM agent_finalized_at) * 1000)::bigint AS "agent_finalized_ms?",
                      (extract(epoch FROM result_received_at) * 1000)::bigint AS "result_received_ms?",
                      (extract(epoch FROM restore_lost_at) * 1000)::bigint AS "restore_lost_ms?",
                      output_kept_bytes
               FROM app.jobs
               WHERE tenant_id = $1 AND id = $2 AND device_id = $3
               FOR NO KEY UPDATE"#,
            self.tenant,
            job_uuid,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|r| {
            Ok(LockedJobRow {
                state: JobState::parse(&r.state)?,
                updates: r.updates_json.as_deref().map(read_names).transpose()?,
                away_sessions: r.away_sessions.as_deref().map(read_away).transpose()?,
                body_sha256: bytes32(r.body_sha256, "a stored body_sha256 is not 32 bytes")?,
                args_json: r.args_json,
                env_json: r.env_json,
                secret_env: r.secret_env,
                output_cap_bytes: convert::unsigned(i64::from(r.output_cap_bytes))?,
                expires_ms: convert::unsigned(r.expires_ms)?,
                sent_ms: r.sent_ms.map(convert::unsigned).transpose()?,
                start_nonce_sha256: bytes32(r.start_nonce_sha256, "a stored start_nonce_sha256 is not 32 bytes")?,
                started_ms: r.started_ms.map(convert::unsigned).transpose()?,
                cancelled_ms: r.cancelled_ms.map(convert::unsigned).transpose()?,
                cancel_resolved_ms: r.cancel_resolved_ms.map(convert::unsigned).transpose()?,
                agent_finalized_ms: r.agent_finalized_ms.map(convert::unsigned).transpose()?,
                result_received_ms: r.result_received_ms.map(convert::unsigned).transpose()?,
                restore_lost_ms: r.restore_lost_ms.map(convert::unsigned).transpose()?,
                output_kept_bytes: convert::unsigned(r.output_kept_bytes)?,
            })
        })
        .transpose()
    }

    /// Queues one job. The caller records it with [`TenantTx::audit`].
    ///
    /// Requires the tenant row held at least shared (place 8) and no audit chain head held yet (MT-95,
    /// MT-97). A job's insert is the transaction's own row and has no turn in [`crate::authority::Held`]
    /// (MT-99), so it may run after locking a script version at place 13.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or an audit head is already held,
    /// [`ErrorKind::ForeignKey`] when the device or the script version is not this tenant's,
    /// [`ErrorKind::Check`] when a value breaks one of the table's limits, [`ErrorKind::Unique`] when
    /// `(tenant_id, author_operator_id, request_id, device_id)` collides, [`ErrorKind::Invalid`] when a
    /// parameter breaks PR-71/PR-72/PR-144 or MT-91 audit headroom, or another database error.
    pub async fn enqueue_job(&mut self, job: &NewJob) -> Result<(), Error> {
        if self.signed_script_mode().await? {
            return Err(Error::new(ErrorKind::Invalid, "the tenant requires a signature and the job has none"));
        }
        self.insert_job(job, None, sha256(job.body.as_bytes())).await
    }

    /// [`TenantTx::enqueue_job`], and the rule and the occurrence the job comes from, if it does (MT-146).
    /// `body_sha256` is the hash of `job.body`: whoever makes many jobs of one script works it out once.
    pub(crate) async fn insert_job(
        &mut self,
        job: &NewJob,
        origin: Option<RuleOrigin>,
        body_sha256: [u8; 32],
    ) -> Result<(), Error> {
        debug_assert_eq!(body_sha256, sha256(job.body.as_bytes()), "the hash is another script's");
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_before_heads()?;
        let ValidatedNewJob { args, env, secret_key_version, secret_env_sealed } =
            validate_new_job(&self.tenant_id, job)?;
        sqlx::query!(
            "INSERT INTO app.jobs
                 (id, tenant_id, device_id, tenant_script_version_id, global_script_version_id, author_operator_id,
                  interpreter, body, body_sha256, args, env, stdin, secret_env, secret_env_sealed,
                  secret_key_version, timeout_s, output_cap_bytes, created_at, expires_at,
                  request_id, request_fingerprint, rule_id, rule_occurrence_id)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text::jsonb, $11::text::jsonb, $12, $13, $14, $15,
                     $16, $17,
                     'epoch'::timestamptz + $18::bigint * interval '1 millisecond',
                     'epoch'::timestamptz + $19::bigint * interval '1 millisecond',
                     $20, $21, $22, $23)",
            convert::uuid(&job.id)?,
            self.tenant,
            convert::uuid(&job.device)?,
            job.tenant_script_version.as_ref().map(convert::uuid).transpose()?,
            job.global_script_version.as_ref().map(convert::uuid).transpose()?,
            convert::uuid(&job.author)?,
            interpreter_name(job.interpreter),
            job.body,
            &body_sha256[..],
            args,
            env,
            job.stdin.as_deref(),
            &job.secret_env[..],
            secret_env_sealed,
            secret_key_version,
            i32::try_from(job.timeout_s).map_err(|_| Error::new(ErrorKind::Invalid, "a timeout is out of range"))?,
            i32::try_from(job.output_cap_bytes)
                .map_err(|_| Error::new(ErrorKind::Invalid, "an output cap is out of range"))?,
            convert::ms(job.created_ms)?,
            convert::ms(job.expires_ms)?,
            job.request_id.as_ref().map(convert::uuid).transpose()?,
            job.request_fingerprint.as_ref().map(|fp| &fp[..]),
            origin.map(|origin| origin.rule),
            origin.map(|origin| origin.occurrence),
        )
        .execute(&mut *self.tx)
        .await?;
        // PR-145, MT-23: transactional wakeup hint delivered by PostgreSQL only if and after this
        // transaction commits; identical (channel, payload) notifications in one transaction are coalesced.
        sqlx::query!("SELECT pg_notify($1, $2)", crate::listen::JOB_WAKE_CHANNEL, job.device.as_str())
            .execute(&mut *self.tx)
            .await?;
        Ok(())
    }

    /// Checks whether `(tenant_id, author, request_id)` already exists under `(Operator Exclusive, Tenant Shared)`
    /// (PR-158, MT-99), allowing callers to short-circuit replay/conflict before generating per-device jobs or
    /// sealing secrets.
    ///
    /// Returns `Ok(None)` if no jobs exist yet for this request key, `Ok(Some(EnqueueRequestOutcome::Duplicate(_)))`
    /// if the existing rows match `request_fingerprint` and `device_ids`, or `Ok(Some(EnqueueRequestOutcome::Conflict))`
    /// otherwise.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing, [`ErrorKind::Invalid`] for invalid/duplicate device IDs,
    /// or a database error.
    pub async fn find_job_request(
        &mut self,
        author: &Id,
        request_id: &Id,
        request_fingerprint: [u8; 32],
        device_ids: &[Id],
    ) -> Result<Option<EnqueueRequestOutcome>, Error> {
        let author_uuid = convert::uuid(author)?;
        self.held.require_exclusive(Place::Operator, author_uuid)?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_before_heads()?;
        let request_uuid = convert::uuid(request_id)?;
        let mut target_devices = BTreeSet::new();
        for device in device_ids {
            if !target_devices.insert(convert::uuid(device)?) {
                return Err(Error::new(ErrorKind::Invalid, "a job request names one device twice"));
            }
        }
        let existing = sqlx::query!(
            "SELECT id, device_id, request_fingerprint
             FROM app.jobs
             WHERE tenant_id = $1 AND author_operator_id = $2 AND request_id = $3
             ORDER BY device_id, id",
            self.tenant,
            author_uuid,
            request_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        if existing.is_empty() {
            return Ok(None);
        }
        let existing_devices: BTreeSet<Uuid> = existing.iter().map(|row| row.device_id).collect();
        let fingerprints_match =
            existing.iter().all(|row| row.request_fingerprint.as_deref() == Some(&request_fingerprint[..]));
        if fingerprints_match && existing_devices == target_devices {
            let ids = existing.into_iter().map(|row| convert::id(row.id)).collect();
            Ok(Some(EnqueueRequestOutcome::Duplicate(ids)))
        } else {
            Ok(Some(EnqueueRequestOutcome::Conflict))
        }
    }

    /// Idempotently queues one operator request's batch of jobs keyed by `(tenant_id, author, request_id)`
    /// (PR-158, MT-99).
    ///
    /// Requires `author`'s operator row held exclusively (place 2, via [`TenantTx::lock_actor`]) and the
    /// tenant's row held at least shared (place 8), with no audit head held yet, so two copies of the same
    /// request never race on `(tenant_id, author, request_id)` — even for disjoint device sets (PR-158, MT-99).
    ///
    /// - If `(tenant_id, author, request_id)` already exists with the same `request_fingerprint` and exact
    ///   target device set: creates nothing, writes no audit entry, returns [`EnqueueRequestOutcome::Duplicate`].
    /// - If it exists with a different fingerprint or device set: returns [`EnqueueRequestOutcome::Conflict`].
    /// - Otherwise inserts every job and returns [`EnqueueRequestOutcome::Created`].
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the operator or tenant row is not held properly or an audit head is
    /// already held, [`ErrorKind::Invalid`] for an empty or inconsistent batch, or a database error.
    pub async fn enqueue_job_request(
        &mut self,
        author: &Id,
        request_id: &Id,
        request_fingerprint: [u8; 32],
        jobs: &[NewJob],
    ) -> Result<EnqueueRequestOutcome, Error> {
        self.enqueue_signed_job_request(author, request_id, request_fingerprint, jobs, None).await
    }

    /// [`TenantTx::enqueue_job_request`] for a signed run: each job is stored with its statement, or none is
    /// (`MT-164`, items 5 and 7). `signatures` holds one for each of `jobs`.
    ///
    /// # Errors
    ///
    /// As [`TenantTx::enqueue_job_request`], and [`ErrorKind::Invalid`] when a job has no signature or one that does
    /// not go with it.
    pub async fn enqueue_signed_job_request(
        &mut self,
        author: &Id,
        request_id: &Id,
        request_fingerprint: [u8; 32],
        jobs: &[NewJob],
        signatures: Option<&JobSignatures>,
    ) -> Result<EnqueueRequestOutcome, Error> {
        let author_uuid = convert::uuid(author)?;
        self.held.require_exclusive(Place::Operator, author_uuid)?;
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_before_heads()?;
        if jobs.is_empty() {
            return Err(Error::new(ErrorKind::Invalid, "a job request must target at least one device"));
        }
        let request_uuid = convert::uuid(request_id)?;

        let mut target_devices = BTreeSet::new();
        for job in jobs {
            if job.author != *author
                || job.request_id.as_ref() != Some(request_id)
                || job.request_fingerprint != Some(request_fingerprint)
            {
                return Err(Error::new(ErrorKind::Invalid, "a batch job disagrees with the request key"));
            }
            if !target_devices.insert(convert::uuid(&job.device)?) {
                return Err(Error::new(ErrorKind::Invalid, "a job request names one device twice"));
            }
        }

        let existing = sqlx::query!(
            "SELECT id, device_id, request_fingerprint
             FROM app.jobs
             WHERE tenant_id = $1 AND author_operator_id = $2 AND request_id = $3
             ORDER BY device_id, id",
            self.tenant,
            author_uuid,
            request_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        if !existing.is_empty() {
            let existing_devices: BTreeSet<Uuid> = existing.iter().map(|row| row.device_id).collect();
            let fingerprints_match =
                existing.iter().all(|row| row.request_fingerprint.as_deref() == Some(&request_fingerprint[..]));
            if fingerprints_match && existing_devices == target_devices {
                let ids = existing.into_iter().map(|row| convert::id(row.id)).collect();
                return Ok(EnqueueRequestOutcome::Duplicate(ids));
            }
            return Ok(EnqueueRequestOutcome::Conflict);
        }
        if signatures.is_none() && self.signed_script_mode().await? {
            return Ok(EnqueueRequestOutcome::SignatureRequired);
        }

        let mut created = Vec::with_capacity(jobs.len());
        // One script for however many devices, as a rule: its text is hashed again only when it is another one.
        let mut hashed: Option<(&str, [u8; 32])> = None;
        for job in jobs {
            let body_sha256 = match hashed {
                Some((body, hash)) if body == job.body => hash,
                _ => sha256(job.body.as_bytes()),
            };
            hashed = Some((&job.body, body_sha256));
            self.insert_job(job, None, body_sha256).await?;
            if let Some(signatures) = signatures {
                let signature = signatures
                    .get(&job.id)
                    .ok_or_else(|| Error::new(ErrorKind::Invalid, "a job of a signed request has no signature"))?;
                self.store_job_signature(&job.id, signature).await?;
            }
            created.push(job.id.clone());
        }
        Ok(EnqueueRequestOutcome::Created(created))
    }

    /// Takes up to `limit` queued jobs of one device that have not expired, bounded so total active slots
    /// across `sent`, `acknowledged`, `granted` and `running` never exceed 4 (MT-42, MT-93, MT-95, PR-76,
    /// PR-145, PR-148, PR-155).
    ///
    /// Requires the tenant row held at least shared (place 8). Locks the device row exclusively (place 11)
    /// to serialize claims for that device across transactions, locks claimed jobs `FOR NO KEY UPDATE SKIP
    /// LOCKED` in a materialized CTE (place 12), and opens any sealed secret parameters with `keys`. Any job
    /// whose sealed secret cannot be opened is reverted to `queued` inside this same transaction, never
    /// offered, never consumes a slot, and is returned in [`ClaimedJobs::unreadable`].
    ///
    /// The caller MUST commit this transaction before writing any returned full offer to the wire (PR-155).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or locks are out of order, or a database error.
    pub async fn claim_queued_jobs(
        &mut self,
        device: &Id,
        limit: u32,
        now_ms: u64,
        keys: &SealingKeys,
    ) -> Result<ClaimedJobs, Error> {
        self.claim_jobs_for(device, limit, now_ms, keys, TakenRequests::default()).await
    }

    /// [`TenantTx::claim_queued_jobs`], with the requests of each kind too that the connection `takes`. One for an agent
    /// that does not stays `queued`, and so does one while another request of either kind holds a place: a device carries them out one at a
    /// time, and scripts would find no place beside several that wait (`MT-196`).
    ///
    /// # Errors
    ///
    /// As [`TenantTx::claim_queued_jobs`].
    pub async fn claim_jobs_for(
        &mut self,
        device: &Id,
        limit: u32,
        now_ms: u64,
        keys: &SealingKeys,
        takes: TakenRequests,
    ) -> Result<ClaimedJobs, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        self.held.check_batch(Place::Job)?;
        if limit == 0 {
            return Ok(ClaimedJobs {
                claimed: Vec::new(),
                installs: Vec::new(),
                restarts: Vec::new(),
                unreadable: Vec::new(),
            });
        }
        if !self.lock_active_unremoved_device(device_uuid).await? {
            return Ok(ClaimedJobs {
                claimed: Vec::new(),
                installs: Vec::new(),
                restarts: Vec::new(),
                unreadable: Vec::new(),
            });
        }

        let occupied = sqlx::query_scalar!(
            r#"SELECT count(*) AS "count!"
               FROM app.jobs
               WHERE tenant_id = $1 AND device_id = $2
                 AND state IN ('sent', 'acknowledged', 'granted', 'running')"#,
            self.tenant,
            device_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        let occupied = u32::try_from(occupied).unwrap_or(DEVICE_MAX_ACTIVE_JOBS);
        let target = DEVICE_MAX_ACTIVE_JOBS.saturating_sub(occupied).min(limit);
        if target == 0 {
            return Ok(ClaimedJobs {
                claimed: Vec::new(),
                installs: Vec::new(),
                restarts: Vec::new(),
                unreadable: Vec::new(),
            });
        }

        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        let now = convert::ms(now_ms)?;
        // `MT-166`, item 5: read under the tenant's row, which whoever turns it on holds exclusively.
        let signed_only = self.signed_script_mode().await?;

        let mut claimed_offers: Vec<(i64, Uuid, ClaimedOffer)> = Vec::new();
        let mut installs: Vec<InstallOffer> = Vec::new();
        let mut restarts: Vec<RestartOffer> = Vec::new();
        let mut unreadable: Vec<Id> = Vec::new();
        let mut skip_ids: Vec<Uuid> = Vec::new();

        // In the normal case (every secret opens) this runs once. If a queued job holds an unreadable sealed
        // secret (PR-148), we revert it to `queued` with a 5-minute `secret_retry_after` backoff inside this
        // transaction and continue filling remaining slots so unreadable jobs never starve eligible jobs behind
        // them across bounded calls (PR-145, PR-157).
        for _ in 0..CLAIM_UNREADABLE_MAX_PASSES {
            let taken = claimed_offers.len().saturating_add(installs.len()).saturating_add(restarts.len());
            let remaining = target.saturating_sub(u32::try_from(taken).unwrap_or(target));
            if remaining == 0 {
                break;
            }
            let rows = sqlx::query!(
                r#"WITH claimed AS MATERIALIZED (
                       SELECT q.id
                       FROM app.jobs AS q
                       WHERE q.tenant_id = $1
                         AND q.device_id = $2
                         AND q.state = 'queued'
                         AND q.cancelled_at IS NULL
                         AND q.expires_at > 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                         AND (q.secret_retry_after IS NULL
                              OR q.secret_retry_after <= 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
                         AND NOT (q.id = ANY($5))
                         AND CASE q.kind
                                 WHEN 'script' THEN q.statement IS NOT NULL OR NOT $6::boolean
                                 ELSE CASE q.kind WHEN 'restart' THEN $8::boolean ELSE $7::boolean END AND NOT EXISTS (
                                     SELECT 1
                                     FROM app.jobs AS o
                                     WHERE o.tenant_id = $1
                                       AND o.device_id = $2
                                       AND o.kind <> 'script'
                                       AND CASE o.state
                                               WHEN 'queued' THEN
                                                   o.cancelled_at IS NULL
                                                   AND o.expires_at
                                                       > 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'
                                                   AND (o.created_at, o.id) < (q.created_at, q.id)
                                               ELSE o.state IN ('sent', 'acknowledged', 'granted', 'running')
                                           END
                                 )
                             END
                       ORDER BY q.created_at, q.id
                       LIMIT $3
                       FOR NO KEY UPDATE SKIP LOCKED
                   )
                   UPDATE app.jobs AS j
                   SET state = 'sent',
                       sent_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                       secret_retry_after = NULL
                   FROM claimed
                   WHERE j.tenant_id = $1 AND j.id = claimed.id
                   RETURNING j.id,
                             j.updates::text AS updates_json,
                             j.away_sessions,
                             j.interpreter,
                             j.body,
                             j.body_sha256,
                             j.args::text AS "args_json!",
                             j.env::text AS "env_json!",
                             j.stdin,
                             j.secret_env,
                             j.secret_env_sealed,
                             j.secret_key_version,
                             j.statement,
                             j.statement_salt_sealed,
                             j.timeout_s,
                             j.output_cap_bytes,
                             (extract(epoch FROM j.created_at) * 1000)::bigint AS "created_ms!",
                             (extract(epoch FROM j.created_at) * 1000000)::bigint AS "created_us!",
                             (extract(epoch FROM j.expires_at) * 1000)::bigint AS "expires_ms!""#,
                self.tenant,
                device_uuid,
                i64::from(remaining),
                now,
                &skip_ids,
                signed_only,
                takes.installs,
                takes.restarts,
            )
            .fetch_all(&mut *self.tx)
            .await?;

            if rows.is_empty() {
                break;
            }

            let mut reverted_any = false;
            for row in rows {
                let job_id = convert::id(row.id);
                if let Some(updates) = &row.updates_json {
                    installs.push(install_offer(job_id, row.created_ms, row.expires_ms, updates)?);
                    continue;
                }
                if let Some(away) = &row.away_sessions {
                    restarts.push(restart_offer(job_id, row.created_ms, row.expires_ms, away)?);
                    continue;
                }
                let assembled = assemble_offer(
                    OfferRow {
                        id: job_id.clone(),
                        interpreter: row.interpreter,
                        body: row.body,
                        body_sha256: row.body_sha256,
                        args_json: row.args_json,
                        env_json: row.env_json,
                        stdin: row.stdin,
                        secret_env: row.secret_env,
                        secret_env_sealed: row.secret_env_sealed,
                        secret_key_version: row.secret_key_version,
                        statement: row.statement,
                        statement_salt_sealed: row.statement_salt_sealed,
                        timeout_s: row.timeout_s,
                        output_cap_bytes: row.output_cap_bytes,
                        created_ms: row.created_ms,
                        expires_ms: row.expires_ms,
                    },
                    keys,
                )?;
                match assembled {
                    Some(offer) => claimed_offers.push((row.created_us, row.id, offer)),
                    None => {
                        // PR-145, PR-148, PR-157: never offer a job whose sealed secret cannot be opened; revert
                        // to queued with a 5-minute `secret_retry_after` backoff inside this transaction so it
                        // consumes no slot, stops starving readable jobs behind it, and still expires under PR-84.
                        let retry_after = now.saturating_add(UNREADABLE_SECRET_RETRY_MS);
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET state = 'queued',
                                 sent_at = NULL,
                                 secret_retry_after = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            row.id,
                            retry_after,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        skip_ids.push(row.id);
                        unreadable.push(job_id);
                        reverted_any = true;
                    }
                }
            }
            if !reverted_any {
                break;
            }
        }

        claimed_offers.sort_by_key(|(created_us, id, _)| (*created_us, *id));
        let claimed = claimed_offers.into_iter().map(|(_, _, offer)| offer).collect();
        installs.sort_by(|a, b| (a.created_ms, &a.job_id).cmp(&(b.created_ms, &b.job_id)));
        restarts.sort_by(|a, b| (a.created_ms, &a.job_id).cmp(&(b.created_ms, &b.job_id)));
        Ok(ClaimedJobs { claimed, installs, restarts, unreadable })
    }

    /// Records a deduplicated high-severity `job_secret_unreadable` alert for a job whose sealed secret
    /// cannot be opened (PR-148). Takes `Place::Alert` at place 13 by `dedup_key` (so it may run right
    /// after [`TenantTx::claim_queued_jobs`] at place 12 in the same transaction; if a claim surfaces
    /// multiple unreadable jobs, record one alert per transaction so `Place::Alert` key ordering holds).
    ///
    /// Returns `true` when a new open alert was created, `false` when an open alert already existed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or locks are out of order, or a database error.
    pub async fn record_unreadable_secret_alert(
        &mut self,
        alert_id: &Id,
        device: &Id,
        job: &Id,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Alert)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let device_uuid = convert::uuid(device)?;
        let dedup_key = format!("job_secret_unreadable:{job}");
        let detail = String::from_utf8(json::to_canonical(&Value::Object(BTreeMap::from([(
            "job_id".to_owned(),
            Value::Str(job.as_str().to_owned()),
        )]))))
        .map_err(|_| Error::new(ErrorKind::Invalid, "an alert detail is not UTF-8"))?;
        let now = convert::ms(now_ms)?;
        let open_event_id = alert_event_id(&self.tenant_id, alert_id, 1);
        let open_event_uuid = convert::uuid(&open_event_id)?;

        let row = sqlx::query!(
            r#"INSERT INTO app.alerts
                   (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                    occurrences, opened_at, last_seen_at, notify_due_at, last_event_seq, last_event_id)
               VALUES ($1, $2,
                       (SELECT d.site_id FROM app.devices AS d WHERE d.tenant_id = $2 AND d.id = $3),
                       $3, 'job_secret_unreadable', 'high', $4, 'open',
                       'Job sealed secret could not be opened', $5::text::jsonb,
                       1,
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       1, $7)
               ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved'
               DO UPDATE SET
                   occurrences = CASE
                       WHEN app.alerts.occurrences < 2147483647 THEN app.alerts.occurrences + 1
                       ELSE 2147483647
                   END,
                   last_seen_at = EXCLUDED.last_seen_at
               RETURNING id, (xmax = 0) AS "opened!""#,
            alert_uuid,
            self.tenant,
            device_uuid,
            dedup_key,
            detail,
            now,
            open_event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        self.held.take(Place::Alert, row.id, Hold::Exclusive)?;
        if row.opened {
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, 1, 'opened', 'open', 'high', false, false,
                         'system', NULL, $4::text::jsonb,
                         'epoch'::timestamptz + $5::bigint * interval '1 millisecond', true)",
                open_event_uuid,
                self.tenant,
                row.id,
                detail,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            self.note_opened_alert(AlertKind::JobSecretUnreadable, Some(device), row.id, open_event_id, now_ms);
        }
        Ok(row.opened)
    }

    /// Records a deduplicated high-severity `device_journal_full` alert when an agent refuses an offer with
    /// `journal_full` (PR-81). Takes `Place::Alert` at place 13 by `dedup_key`, so it may run right after
    /// [`TenantTx::record_job_ack`] (place 12) in the same transaction.
    ///
    /// Returns `true` when a new open alert was created, `false` when an open alert already existed.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held or locks are out of order, or a database error.
    pub async fn record_journal_full_alert(
        &mut self,
        alert_id: &Id,
        device: &Id,
        job: &Id,
        now_ms: u64,
    ) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Alert)?;
        let alert_uuid = convert::uuid(alert_id)?;
        let device_uuid = convert::uuid(device)?;
        let dedup_key = format!("device_journal_full:{device}");
        let detail = String::from_utf8(json::to_canonical(&Value::Object(BTreeMap::from([
            ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
            ("job_id".to_owned(), Value::Str(job.as_str().to_owned())),
        ]))))
        .map_err(|_| Error::new(ErrorKind::Invalid, "an alert detail is not UTF-8"))?;
        let now = convert::ms(now_ms)?;
        let open_event_id = alert_event_id(&self.tenant_id, alert_id, 1);
        let open_event_uuid = convert::uuid(&open_event_id)?;

        let row = sqlx::query!(
            r#"INSERT INTO app.alerts
                   (id, tenant_id, site_id, device_id, kind, severity, dedup_key, state, title, detail,
                    occurrences, opened_at, last_seen_at, notify_due_at, last_event_seq, last_event_id)
               VALUES ($1, $2,
                       (SELECT d.site_id FROM app.devices AS d WHERE d.tenant_id = $2 AND d.id = $3),
                       $3, 'device_journal_full', 'high', $4, 'open',
                       'Agent job journal is full', $5::text::jsonb,
                       1,
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       'epoch'::timestamptz + $6::bigint * interval '1 millisecond',
                       1, $7)
               ON CONFLICT (tenant_id, dedup_key) WHERE state <> 'resolved'
               DO UPDATE SET
                   occurrences = CASE
                       WHEN app.alerts.occurrences < 2147483647 THEN app.alerts.occurrences + 1
                       ELSE 2147483647
                   END,
                   last_seen_at = EXCLUDED.last_seen_at,
                   detail = EXCLUDED.detail
               RETURNING id, (xmax = 0) AS "opened!""#,
            alert_uuid,
            self.tenant,
            device_uuid,
            dedup_key,
            detail,
            now,
            open_event_uuid,
        )
        .fetch_one(&mut *self.tx)
        .await?;
        self.held.take(Place::Alert, row.id, Hold::Exclusive)?;
        if row.opened {
            sqlx::query!(
                "INSERT INTO app.alert_events
                     (id, tenant_id, alert_id, seq, event_kind, state_after, severity, flapping, suppressed,
                      actor_kind, actor_id, detail, occurred_at, notify_eligible)
                 VALUES ($1, $2, $3, 1, 'opened', 'open', 'high', false, false,
                         'system', NULL, $4::text::jsonb,
                         'epoch'::timestamptz + $5::bigint * interval '1 millisecond', true)",
                open_event_uuid,
                self.tenant,
                row.id,
                detail,
                now,
            )
            .execute(&mut *self.tx)
            .await?;
            self.note_opened_alert(AlertKind::DeviceJournalFull, Some(device), row.id, open_event_id, now_ms);
        }
        Ok(row.opened)
    }

    /// Returns the subset of `connected_devices` in this tenant that currently have at least one eligible
    /// unexpired, uncancelled `queued` job AND fewer than 4 active slots (`sent`, `acknowledged`, `granted`,
    /// `running`), in a single read-only statement over `jobs_queue` (PR-145, MT-42).
    ///
    /// Designed for `begin_read` (takes no locks). Returns an empty list if the tenant is archived or if
    /// `connected_devices` is empty.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if any device identifier is malformed, or a database error.
    pub async fn devices_with_eligible_queued_jobs(
        &mut self,
        connected_devices: &[Id],
        now_ms: u64,
    ) -> Result<Vec<Id>, Error> {
        if connected_devices.is_empty() {
            return Ok(Vec::new());
        }
        let mut uuids = Vec::with_capacity(connected_devices.len());
        for id in connected_devices {
            uuids.push(convert::uuid(id)?);
        }
        let now = convert::ms(now_ms)?;
        let rows = sqlx::query_scalar!(
            r#"SELECT q.device_id AS "device_id!"
               FROM (
                   SELECT DISTINCT j.device_id
                   FROM app.jobs AS j
                   JOIN app.tenants AS t ON t.id = j.tenant_id
                   JOIN app.devices AS d ON d.tenant_id = j.tenant_id AND d.id = j.device_id
                   WHERE j.tenant_id = $1
                     AND t.archived_at IS NULL
                     AND d.revoked_at IS NULL
                     AND d.agent_removed_at IS NULL
                     AND j.state = 'queued'
                     AND j.cancelled_at IS NULL
                     AND j.expires_at > 'epoch'::timestamptz + $2::bigint * interval '1 millisecond'
                     AND (j.secret_retry_after IS NULL
                          OR j.secret_retry_after <= 'epoch'::timestamptz + $2::bigint * interval '1 millisecond')
                     AND j.device_id = ANY($3)
                     AND CASE j.kind
                             WHEN 'install_updates' THEN d.agent_installs
                             WHEN 'restart' THEN d.agent_restarts
                             ELSE j.statement IS NOT NULL OR EXISTS (
                                 SELECT 1 FROM app.tenant_settings AS s
                                 WHERE s.tenant_id = $1 AND NOT s.signed_script_mode
                             )
                         END
               ) AS q
               WHERE (
                   SELECT count(*)
                   FROM app.jobs AS a
                   WHERE a.tenant_id = $1
                     AND a.device_id = q.device_id
                     AND a.state IN ('sent', 'acknowledged', 'granted', 'running')
               ) < 4
               ORDER BY q.device_id"#,
            self.tenant,
            now,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        Ok(rows.into_iter().map(convert::id).collect())
    }

    /// Reads one bounded, narrow page of owed cancels and reminders after `hello` (`MT-23`, `MT-99.9`,
    /// `PR-136`, `PR-148`, `PR-149`, `PR-156`, `PR-230`, `PR-300`, `Q-56`), ordered by `(created_at, id)`.
    ///
    /// Selects no script bodies, arguments, environment maps, stdin, sealed secrets, statements, update lists,
    /// or restart options. Any uncancelled, unexpired `sent` install/restart job that this connection cannot
    /// receive as a full offer (`!takes_full.installs` / `!takes_full.restarts`, including when `job.start-grant`
    /// is absent or the server is quarantined) is returned as a kind-free [`Reminder`] so it is emitted in
    /// Phase 2 strictly before Phase 3 full offers.
    ///
    /// Designed for `begin_read` (takes no locks).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_reconnect_cancels_and_reminders_page(
        &mut self,
        device: &Id,
        now_ms: u64,
        takes_full: TakenRequests,
        after: Option<&ReconnectCursor>,
        limit: u32,
    ) -> Result<ReconnectRemindersPage, Error> {
        if limit == 0 {
            return Ok(ReconnectRemindersPage { owed_cancels: Vec::new(), reminders: Vec::new(), next_cursor: None });
        }
        let device_uuid = convert::uuid(device)?;
        let page_size = limit.min(RECONNECT_PAGE);
        let fetch_limit = i64::from(page_size) + 1;

        let mut rows = match after {
            None => {
                sqlx::query_as!(
                    ReconnectNarrowRow,
                    r#"SELECT id, state, kind,
                              statement IS NOT NULL AS "has_statement!",
                              NOT EXISTS (
                                  SELECT 1 FROM app.tenant_settings AS s
                                  WHERE s.tenant_id = $1 AND NOT s.signed_script_mode
                              ) AS "signed_only!",
                              (extract(epoch FROM created_at) * 1000000)::bigint AS "created_us!",
                              (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                              cancelled_at IS NOT NULL AS "cancelled!",
                              cancel_resolved_at IS NOT NULL AS "cancel_resolved!",
                              restore_reconcile_needed,
                              output_kept_bytes
                       FROM app.jobs
                       WHERE tenant_id = $1 AND device_id = $2
                         AND (
                             state IN ('sent', 'acknowledged', 'granted', 'running')
                             OR (cancelled_at IS NOT NULL AND cancel_resolved_at IS NULL)
                             OR restore_reconcile_needed
                         )
                       ORDER BY created_at ASC, id ASC
                       LIMIT $3"#,
                    self.tenant,
                    device_uuid,
                    fetch_limit,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            Some(cursor) => {
                sqlx::query_as!(
                    ReconnectNarrowRow,
                    r#"SELECT id, state, kind,
                              statement IS NOT NULL AS "has_statement!",
                              NOT EXISTS (
                                  SELECT 1 FROM app.tenant_settings AS s
                                  WHERE s.tenant_id = $1 AND NOT s.signed_script_mode
                              ) AS "signed_only!",
                              (extract(epoch FROM created_at) * 1000000)::bigint AS "created_us!",
                              (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                              cancelled_at IS NOT NULL AS "cancelled!",
                              cancel_resolved_at IS NOT NULL AS "cancel_resolved!",
                              restore_reconcile_needed,
                              output_kept_bytes
                       FROM app.jobs
                       WHERE tenant_id = $1 AND device_id = $2
                         AND (
                             state IN ('sent', 'acknowledged', 'granted', 'running')
                             OR (cancelled_at IS NOT NULL AND cancel_resolved_at IS NULL)
                             OR restore_reconcile_needed
                         )
                         AND (created_at, id) > ('epoch'::timestamptz + $3::bigint * interval '1 microsecond', $4)
                       ORDER BY created_at ASC, id ASC
                       LIMIT $5"#,
                    self.tenant,
                    device_uuid,
                    cursor.created_us,
                    cursor.id,
                    fetch_limit,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
        };

        let cap = usize::try_from(page_size).unwrap_or(usize::MAX);
        let has_more = rows.len() > cap;
        if has_more {
            rows.truncate(cap);
        }
        let next_cursor = if has_more {
            rows.last().map(|last| ReconnectCursor { created_us: last.created_us, id: last.id })
        } else {
            None
        };

        let mut owed_cancels = Vec::new();
        let mut reminders = Vec::new();
        for row in rows {
            let job_id = convert::id(row.id);
            let state = JobState::parse(&row.state)?;
            let expires_ms = convert::unsigned(row.expires_ms)?;
            let received = convert::unsigned(row.output_kept_bytes)?;
            let cancel_owed = row.cancelled && !row.cancel_resolved;

            if cancel_owed {
                owed_cancels.push(job_id.clone());
            }
            // `MT-166`, item 5: an unsigned script in signed-only mode is not offered again and must not hold a slot.
            let not_offered_script =
                state == JobState::Sent && row.kind == "script" && row.signed_only && !row.has_statement;
            // `PR-230.4`, `PR-300.2`, `PR-149`, `PR-156.4`: an unexpired, uncancelled `sent` install or restart job
            // that cannot be sent as a full offer on this connection is emitted as a kind-free reminder in Phase 2.
            let downgraded_request = state == JobState::Sent
                && !row.cancelled
                && !expired_at(expires_ms, now_ms)
                && match row.kind.as_str() {
                    "install_updates" => !takes_full.installs,
                    "restart" => !takes_full.restarts,
                    _ => false,
                };
            if matches!(state, JobState::Acknowledged | JobState::Granted | JobState::Running)
                || cancel_owed
                || row.restore_reconcile_needed
                || not_offered_script
                || downgraded_request
            {
                reminders.push(Reminder { job_id, expires_ms, received });
            }
        }

        Ok(ReconnectRemindersPage { owed_cancels, reminders, next_cursor })
    }

    /// Reads the bounded set of unexpired, uncancelled `sent` jobs eligible for Phase 3 full offers on reconnect
    /// (`PR-75`, `PR-145`, `PR-148`, `PR-156`, `MT-23`).
    ///
    /// Selects full payload columns ONLY for eligible `sent` rows (at most [`RECONNECT_SENT_OFFERS_LIMIT`],
    /// never loading bodies for `queued`, `acknowledged`, `granted`, `running`, cancelled, or restore-quarantined
    /// rows). Any `sent` job whose sealed secret cannot be opened is withheld and returned in
    /// [`ReconnectSentOffers::unreadable_sent`].
    ///
    /// Designed for `begin_read` (takes no locks).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_reconnect_sent_offers(
        &mut self,
        device: &Id,
        now_ms: u64,
        takes_full: TakenRequests,
        keys: &SealingKeys,
    ) -> Result<ReconnectSentOffers, Error> {
        let device_uuid = convert::uuid(device)?;
        let now = convert::ms(now_ms)?;
        let rows = sqlx::query!(
            r#"SELECT id, updates::text AS updates_json, away_sessions, interpreter, body, body_sha256,
                      args::text AS "args_json!",
                      env::text AS "env_json!",
                      stdin, secret_env, secret_env_sealed, secret_key_version, statement, statement_salt_sealed,
                      timeout_s, output_cap_bytes,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!"
               FROM app.jobs
               WHERE tenant_id = $1
                 AND device_id = $2
                 AND state = 'sent'
                 AND cancelled_at IS NULL
                 AND expires_at > 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'
                 AND CASE kind
                         WHEN 'script' THEN statement IS NOT NULL OR EXISTS (
                             SELECT 1 FROM app.tenant_settings AS s
                             WHERE s.tenant_id = $1 AND NOT s.signed_script_mode
                         )
                         WHEN 'install_updates' THEN $4::boolean
                         WHEN 'restart' THEN $5::boolean
                         ELSE false
                     END
               ORDER BY created_at ASC, id ASC
               LIMIT $6"#,
            self.tenant,
            device_uuid,
            now,
            takes_full.installs,
            takes_full.restarts,
            i64::from(RECONNECT_SENT_OFFERS_LIMIT),
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let mut sent_offers = Vec::new();
        let mut sent_installs = Vec::new();
        let mut sent_restarts = Vec::new();
        let mut unreadable_sent = Vec::new();

        for row in rows {
            let expires_ms = convert::unsigned(row.expires_ms)?;
            if expired_at(expires_ms, now_ms) {
                continue;
            }
            let job_id = convert::id(row.id);
            if let Some(updates) = &row.updates_json {
                sent_installs.push(install_offer(job_id, row.created_ms, row.expires_ms, updates)?);
                continue;
            }
            if let Some(away) = &row.away_sessions {
                sent_restarts.push(restart_offer(job_id, row.created_ms, row.expires_ms, away)?);
                continue;
            }
            match assemble_offer(
                OfferRow {
                    id: job_id.clone(),
                    interpreter: row.interpreter,
                    body: row.body,
                    body_sha256: row.body_sha256,
                    args_json: row.args_json,
                    env_json: row.env_json,
                    stdin: row.stdin,
                    secret_env: row.secret_env,
                    secret_env_sealed: row.secret_env_sealed,
                    secret_key_version: row.secret_key_version,
                    statement: row.statement,
                    statement_salt_sealed: row.statement_salt_sealed,
                    timeout_s: row.timeout_s,
                    output_cap_bytes: row.output_cap_bytes,
                    created_ms: row.created_ms,
                    expires_ms: row.expires_ms,
                },
                keys,
            )? {
                Some(offer) => sent_offers.push(offer),
                None => unreadable_sent.push(job_id),
            }
        }

        Ok(ReconnectSentOffers { sent_offers, sent_installs, sent_restarts, unreadable_sent })
    }

    /// Reads the work owed to one device after `hello` in PR-156 item 4 order: owed `job.cancel` frames
    /// first, then reminders (PR-136, PR-148), then unexpired uncancelled `sent` full offers (PR-75).
    ///
    /// Implemented over [`TenantTx::device_reconnect_cancels_and_reminders_page`] and
    /// [`TenantTx::device_reconnect_sent_offers`] so full payloads are only loaded for eligible `sent` rows.
    /// Production channel replay calls the paged methods directly to drop the read transaction between pages.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn device_reconnect_work(
        &mut self,
        device: &Id,
        now_ms: u64,
        keys: &SealingKeys,
    ) -> Result<ReconnectWork, Error> {
        let takes_full = TakenRequests { installs: true, restarts: true };
        let mut owed_cancels = Vec::new();
        let mut reminders = Vec::new();
        let mut cursor = None;
        loop {
            let page = self
                .device_reconnect_cancels_and_reminders_page(
                    device,
                    now_ms,
                    takes_full,
                    cursor.as_ref(),
                    RECONNECT_PAGE,
                )
                .await?;
            owed_cancels.extend(page.owed_cancels);
            reminders.extend(page.reminders);
            match page.next_cursor {
                Some(next) => cursor = Some(next),
                None => break,
            }
        }
        let offers = self.device_reconnect_sent_offers(device, now_ms, takes_full, keys).await?;
        Ok(ReconnectWork {
            owed_cancels,
            reminders,
            sent_offers: offers.sent_offers,
            sent_installs: offers.sent_installs,
            sent_restarts: offers.sent_restarts,
            unreadable_sent: offers.unreadable_sent,
        })
    }

    /// Records a `job.ack` from `device` under `(Tenant Shared, Device Exclusive, Job Exclusive)`
    /// (PR-74, PR-75, PR-83, PR-128, PR-136, PR-139, PR-144, PR-148, PR-155, PR-156).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn record_job_ack(&mut self, device: &Id, ack: &JobAck, now_ms: u64) -> Result<JobAckOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        if !self.lock_active_device(device_uuid).await? {
            return Ok(JobAckOutcome::DeviceRevoked);
        }
        let job_id = ack.job_id();
        let job_uuid = convert::uuid(job_id)?;
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(JobAckOutcome::NotAllowed);
        };
        if !row.was_offered() {
            return Ok(JobAckOutcome::NotAllowed);
        }
        let now = convert::ms(now_ms)?;

        match ack {
            JobAck::Accepted { .. } => {
                // PR-75, PR-144 item 3: acknowledge and erase secrets; never move backward from granted/running/final.
                if row.state == JobState::Sent {
                    sqlx::query!(
                        "UPDATE app.jobs
                         SET state = 'acknowledged',
                             check_reason = NULL,
                             check_detail = NULL,
                             acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                             secret_env_sealed = NULL,
                             secret_key_version = NULL
                         WHERE tenant_id = $1 AND id = $2",
                        self.tenant,
                        job_uuid,
                        now,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                    Ok(JobAckOutcome::Acknowledged)
                } else {
                    sqlx::query!(
                        "UPDATE app.jobs
                         SET acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                             secret_env_sealed = NULL,
                             secret_key_version = NULL
                         WHERE tenant_id = $1 AND id = $2
                           AND (acknowledged_at IS NULL OR secret_env_sealed IS NOT NULL)",
                        self.tenant,
                        job_uuid,
                        now,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                    Ok(JobAckOutcome::Unchanged)
                }
            }
            JobAck::Duplicate { state: agent_state, .. } => {
                if !agent_state.is_final() {
                    // PR-83: non-final duplicate (`accepted` or `running`) acknowledges `sent` and changes
                    // nothing else (never moves backward, never moves out of final, never resolves cancel/restore).
                    if row.state == JobState::Sent {
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET state = 'acknowledged',
                                 check_reason = NULL,
                                 check_detail = NULL,
                                 acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                                 secret_env_sealed = NULL,
                                 secret_key_version = NULL
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            job_uuid,
                            now,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        Ok(JobAckOutcome::Acknowledged)
                    } else {
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET secret_env_sealed = NULL,
                                 secret_key_version = NULL
                             WHERE tenant_id = $1 AND id = $2 AND secret_env_sealed IS NOT NULL",
                            self.tenant,
                            job_uuid,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        Ok(JobAckOutcome::Unchanged)
                    }
                } else {
                    // PR-83, PR-148: final duplicate ack. Eligible for offered non-final jobs and server
                    // final states (`lost`, `expired`, `cancelled`), never for `revoked`, `refused`, or a
                    // job that already holds an agent result.
                    let Some(new_state) = JobState::from_agent_final(*agent_state) else {
                        return Ok(JobAckOutcome::Unchanged);
                    };
                    if row.result_received_ms.is_some()
                        || matches!(row.state, JobState::Revoked | JobState::Refused | JobState::Queued)
                    {
                        return Ok(JobAckOutcome::Unchanged);
                    }
                    let replaced = matches!(row.state, JobState::Lost | JobState::Expired | JobState::Cancelled)
                        .then_some(row.state)
                        .filter(|_| row.agent_finalized_ms.is_none());
                    sqlx::query!(
                        "UPDATE app.jobs
                         SET state = $3,
                             check_reason = NULL,
                             check_detail = NULL,
                             acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                             finished_at = coalesce(finished_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                             agent_finalized_at = coalesce(agent_finalized_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                             secret_env_sealed = NULL,
                             secret_key_version = NULL,
                             lease_until = NULL,
                             cancel_resolved_at = CASE
                                 WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
                                 ELSE NULL
                             END,
                             restore_reconcile_needed = false
                         WHERE tenant_id = $1 AND id = $2",
                        self.tenant,
                        job_uuid,
                        new_state.as_str(),
                        now,
                    )
                    .execute(&mut *self.tx)
                    .await?;
                    if let Some(prev) = replaced {
                        self.audit(AuditRecord {
                            time_ms: now_ms,
                            actor: AuditActor::Device(device.clone()),
                            action: "job.state_corrected".to_owned(),
                            target: Some(("job".to_owned(), Some(job_id.clone()))),
                            detail: BTreeMap::from([
                                ("agent_state".to_owned(), Value::Str(new_state.as_str().to_owned())),
                                ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                                ("previous_state".to_owned(), Value::Str(prev.as_str().to_owned())),
                                ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                                ("source".to_owned(), Value::Str("job.ack".to_owned())),
                            ]),
                        });
                    }
                    Ok(JobAckOutcome::Finalized { state: new_state, replaced_server_state: replaced })
                }
            }
            JobAck::Refused { reason, .. } => match reason {
                AckReason::Unknown => {
                    // PR-74 rule 2, PR-136, PR-148: reminder for a job not in the agent's journal.
                    if !row.state.is_final() {
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET state = 'lost',
                                 check_reason = NULL,
                                 check_detail = NULL,
                                 finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                                 secret_env_sealed = NULL,
                                 secret_key_version = NULL,
                                 lease_until = NULL,
                                 cancel_resolved_at = CASE
                                     WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                                     ELSE NULL
                                 END,
                                 restore_reconcile_needed = false
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            job_uuid,
                            now,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        self.audit(AuditRecord {
                            time_ms: now_ms,
                            actor: AuditActor::Device(device.clone()),
                            action: "job.lost".to_owned(),
                            target: Some(("job".to_owned(), Some(job_id.clone()))),
                            detail: BTreeMap::from([
                                ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                                ("previous_state".to_owned(), Value::Str(row.state.as_str().to_owned())),
                                ("reason".to_owned(), Value::Str("unknown".to_owned())),
                                ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                            ]),
                        });
                        Ok(JobAckOutcome::Lost)
                    } else {
                        // Already final (e.g. cancelled before grant, or restore-lost): keep state, resolve cancel/restore.
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET secret_env_sealed = NULL,
                                 secret_key_version = NULL,
                                 cancel_resolved_at = CASE
                                     WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                                     ELSE NULL
                                 END,
                                 restore_reconcile_needed = false
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            job_uuid,
                            now,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        Ok(JobAckOutcome::Resolved)
                    }
                }
                AckReason::Busy | AckReason::JournalFull => self.put_job_back(&row, job_uuid, None).await,
                AckReason::Expired => {
                    if row.state == JobState::Sent {
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET state = 'expired',
                                 check_reason = NULL,
                                 check_detail = NULL,
                                 finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                                 secret_env_sealed = NULL,
                                 secret_key_version = NULL,
                                 lease_until = NULL,
                                 cancel_resolved_at = CASE
                                     WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                                     ELSE NULL
                                 END
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            job_uuid,
                            now,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        self.audit(AuditRecord {
                            time_ms: now_ms,
                            actor: AuditActor::Device(device.clone()),
                            action: "job.expired".to_owned(),
                            target: Some(("job".to_owned(), Some(job_id.clone()))),
                            detail: BTreeMap::from([
                                ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                                ("previous_state".to_owned(), Value::Str("sent".to_owned())),
                                ("reason".to_owned(), Value::Str("agent_refused_expired".to_owned())),
                                ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                            ]),
                        });
                        Ok(JobAckOutcome::Expired)
                    } else {
                        Ok(JobAckOutcome::Unchanged)
                    }
                }
                AckReason::Unsupported | AckReason::Invalid => {
                    if row.state == JobState::Sent {
                        let reason_str =
                            if matches!(reason, AckReason::Unsupported) { "unsupported" } else { "invalid" };
                        sqlx::query!(
                            "UPDATE app.jobs
                             SET state = 'refused',
                                 check_reason = NULL,
                                 check_detail = NULL,
                                 refusal_reason = $3,
                                 finished_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                                 secret_env_sealed = NULL,
                                 secret_key_version = NULL,
                                 lease_until = NULL,
                                 cancel_resolved_at = CASE
                                     WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
                                     ELSE NULL
                                 END
                             WHERE tenant_id = $1 AND id = $2",
                            self.tenant,
                            job_uuid,
                            reason_str,
                            now,
                        )
                        .execute(&mut *self.tx)
                        .await?;
                        self.audit(AuditRecord {
                            time_ms: now_ms,
                            actor: AuditActor::Device(device.clone()),
                            action: "job.refused".to_owned(),
                            target: Some(("job".to_owned(), Some(job_id.clone()))),
                            detail: BTreeMap::from([
                                ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                                ("reason".to_owned(), Value::Str(reason_str.to_owned())),
                                ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                            ]),
                        });
                        Ok(JobAckOutcome::Refused { reason: *reason })
                    } else {
                        Ok(JobAckOutcome::Unchanged)
                    }
                }
            },
            // MT-172: a reason that can pass says why the job waits, until it is accepted.
            JobAck::Unauthorized { passes: true, check, .. } => self.put_job_back(&row, job_uuid, Some(check)).await,
            JobAck::Unauthorized { passes: false, check, .. } => {
                if row.state != JobState::Sent {
                    return Ok(JobAckOutcome::Unchanged);
                }
                sqlx::query!(
                    "UPDATE app.jobs
                     SET state = 'refused',
                         refusal_reason = 'unauthorized',
                         check_reason = $4,
                         check_detail = $5,
                         finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         secret_env_sealed = NULL,
                         secret_key_version = NULL,
                         lease_until = NULL,
                         cancel_resolved_at = CASE
                             WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                             ELSE NULL
                         END
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    job_uuid,
                    now,
                    check.reason,
                    check.detail,
                )
                .execute(&mut *self.tx)
                .await?;
                let mut detail = BTreeMap::from([
                    ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                    ("reason".to_owned(), Value::Str("unauthorized".to_owned())),
                    ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                ]);
                note_check(&mut detail, check);
                self.audit(AuditRecord {
                    time_ms: now_ms,
                    actor: AuditActor::Device(device.clone()),
                    action: "job.refused".to_owned(),
                    target: Some(("job".to_owned(), Some(job_id.clone()))),
                    detail,
                });
                Ok(JobAckOutcome::Unauthorized)
            }
        }
    }

    /// Puts a job back that its device did not take now: `sent` to `queued`, and erases nothing (PR-76, PR-139, PR-144,
    /// PR-155, PR-204). `check` is why the check of its signature has to wait, if that is the reason (MT-172).
    async fn put_job_back(
        &mut self,
        row: &LockedJobRow,
        job: Uuid,
        check: Option<&CheckRefusal>,
    ) -> Result<JobAckOutcome, Error> {
        if row.state != JobState::Sent || row.cancelled_ms.is_some() {
            return Ok(JobAckOutcome::Unchanged);
        }
        sqlx::query!(
            "UPDATE app.jobs
             SET state = 'queued', sent_at = NULL, check_reason = $3, check_detail = $4
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job,
            check.map(|check| check.reason.as_str()),
            check.and_then(|check| check.detail.as_deref()),
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(JobAckOutcome::Requeued)
    }

    /// Judges and durably persists a `job.start_request` under `(Tenant Shared, Device Exclusive, Job Exclusive)`
    /// using [`ownrmm_proto::job::judge_start`] (PR-147, PR-153, PR-154, PR-155, PR-156).
    ///
    /// The caller MUST commit this transaction before sending [`StartGrant`] on the wire (PR-153 item 3).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn request_job_start(
        &mut self,
        device: &Id,
        request: &StartRequest,
        now_ms: u64,
    ) -> Result<StartGrantOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        if !self.lock_active_device(device_uuid).await? {
            return Ok(StartGrantOutcome::DeviceRevoked);
        }
        let job_uuid = convert::uuid(&request.job_id)?;
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(StartGrantOutcome::NotAllowed);
        };
        if row.state == JobState::Queued || !row.was_offered() {
            return Ok(StartGrantOutcome::NotAllowed);
        }

        let facts = StartFacts {
            granted_under: row.start_nonce_sha256.map(Sha256Hex),
            start_seen: row.start_seen(),
            cancel_recorded: row.cancelled_ms.is_some() || row.state == JobState::Cancelled,
            expired_recorded: row.state == JobState::Expired,
            expires_ms: row.expires_ms,
            ended: (row.state.is_final() && !matches!(row.state, JobState::Cancelled | JobState::Expired))
                || row.result_received_ms.is_some(),
        };

        let verdict = judge_start(&facts, &request.nonce, now_ms);
        // `WU-145`, `MT-197`, item 5: also before a grant is repeated, as long as nothing says that the job started.
        let would_start = matches!(verdict, StartVerdict::Grant | StartVerdict::GrantAgain);
        let is_request = row.updates.is_some() || row.away_sessions.is_some();
        if would_start && is_request && !self.has_confirmed_its_policy(device_uuid).await? {
            return Ok(StartGrantOutcome::NotReady);
        }
        match verdict {
            StartVerdict::Grant => {
                let nonce_hash = request.nonce.sha256();
                let now = convert::ms(now_ms)?;
                sqlx::query!(
                    "UPDATE app.jobs
                     SET state = 'granted',
                         check_reason = NULL,
                         check_detail = NULL,
                         start_nonce_sha256 = $3,
                         granted_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                         acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                         secret_env_sealed = NULL,
                         secret_key_version = NULL,
                         lease_until = NULL
                     WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    job_uuid,
                    &nonce_hash.0[..],
                    now,
                )
                .execute(&mut *self.tx)
                .await?;
                Ok(StartGrantOutcome::Granted(StartGrant { job_id: request.job_id.clone(), nonce: request.nonce }))
            }
            StartVerdict::GrantAgain => {
                Ok(StartGrantOutcome::GrantedAgain(StartGrant { job_id: request.job_id.clone(), nonce: request.nonce }))
            }
            StartVerdict::Refuse(reason) => {
                // PR-154: a refusal changes nothing in the job's record.
                Ok(StartGrantOutcome::Refused(StartRefusal { job_id: request.job_id.clone(), reason }))
            }
        }
    }

    /// Records a `job.status` (`running`) frame from `device` (PR-75, PR-79, PR-128, PR-144, PR-154, PR-155).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if `status.state != AgentJobState::Running`, [`ErrorKind::LockOrder`] when locks
    /// are missing or out of order, or a database error.
    pub async fn record_job_status(
        &mut self,
        device: &Id,
        status: &JobStatus,
        now_ms: u64,
    ) -> Result<JobStatusOutcome, Error> {
        if status.state != AgentJobState::Running {
            return Err(Error::new(ErrorKind::Invalid, "job.status must carry state running"));
        }
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        if !self.lock_active_device(device_uuid).await? {
            return Ok(JobStatusOutcome::DeviceRevoked);
        }
        let job_uuid = convert::uuid(&status.job_id)?;
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(JobStatusOutcome::NotAllowed);
        };
        if !row.was_offered() || matches!(row.state, JobState::Revoked | JobState::Refused) {
            return Ok(JobStatusOutcome::NotAllowed);
        }
        let now = convert::ms(now_ms)?;
        let started = convert::ms(status.started_ms)?;
        let without_grant = row.start_nonce_sha256.is_none();

        if !row.state.is_final() {
            sqlx::query!(
                "UPDATE app.jobs
                 SET state = 'running',
                     check_reason = NULL,
                     check_detail = NULL,
                     acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                     started_at = coalesce(started_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                     secret_env_sealed = NULL,
                     secret_key_version = NULL,
                     lease_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                now,
                started,
            )
            .execute(&mut *self.tx)
            .await?;
        } else if row.result_received_ms.is_none() {
            // Never move out of a final state (PR-155), but still record observed start and erase any secret
            // so `start_seen` holds for PR-154 and `started_at` is kept when a late result arrives.
            sqlx::query!(
                "UPDATE app.jobs
                 SET acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond'),
                     started_at = coalesce(started_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                     secret_env_sealed = NULL,
                     secret_key_version = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                now,
                started,
            )
            .execute(&mut *self.tx)
            .await?;
        }

        Ok(JobStatusOutcome::Accepted { without_grant })
    }

    /// Appends one `job.output` chunk from `device` under `(Tenant Shared, Device Exclusive, Job Exclusive)`
    /// (PR-75, PR-86, PR-87, PR-128, PR-129, PR-144, PR-154, PR-155).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn append_job_output(
        &mut self,
        device: &Id,
        chunk_id: &Id,
        output: &JobOutput,
        now_ms: u64,
    ) -> Result<JobOutputOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        if !self.lock_active_device(device_uuid).await? {
            return Ok(JobOutputOutcome::DeviceRevoked);
        }
        let job_uuid = convert::uuid(&output.job_id)?;
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(JobOutputOutcome::NotAllowed);
        };
        if !row.was_offered()
            || matches!(row.state, JobState::Revoked | JobState::Refused)
            || row.result_received_ms.is_some()
        {
            return Ok(JobOutputOutcome::NotAllowed);
        }

        let len = output.data.0.len();
        if len == 0 || len > OUTPUT_PIECE_BYTES {
            return Ok(JobOutputOutcome::Invalid);
        }
        // PR-87: check cap overflow before lower-offset duplicate handling so a piece that would pass the
        // cap is always `Invalid` regardless of offset.
        let Some(new_total) = output.offset.checked_add(len as u64) else {
            return Ok(JobOutputOutcome::Invalid);
        };
        if new_total > row.output_cap_bytes || new_total > OUTPUT_CAP_BYTES {
            return Ok(JobOutputOutcome::Invalid);
        }
        if output.offset < row.output_kept_bytes {
            // PR-87: lower offset answers with current total and stores nothing; still erase any secret (PR-144).
            sqlx::query!(
                "UPDATE app.jobs
                 SET secret_env_sealed = NULL, secret_key_version = NULL
                 WHERE tenant_id = $1 AND id = $2 AND secret_env_sealed IS NOT NULL",
                self.tenant,
                job_uuid,
            )
            .execute(&mut *self.tx)
            .await?;
            return Ok(JobOutputOutcome::Duplicate { received: row.output_kept_bytes });
        }
        if output.offset > row.output_kept_bytes {
            return Ok(JobOutputOutcome::Invalid);
        }

        let now = convert::ms(now_ms)?;
        let offset = convert::ms(output.offset)?;
        let new_total_i64 = convert::ms(new_total)?;

        sqlx::query!(
            "INSERT INTO app.job_output (id, tenant_id, job_id, offset_bytes, stream, data, received_at)
             VALUES ($1, $2, $3, $4, $5, $6, 'epoch'::timestamptz + $7::bigint * interval '1 millisecond')",
            convert::uuid(chunk_id)?,
            self.tenant,
            job_uuid,
            offset,
            stream_name(output.stream),
            output.data.0.as_slice(),
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        sqlx::query!(
            "UPDATE app.jobs
             SET output_kept_bytes = $3,
                 state = CASE WHEN state IN ('sent', 'acknowledged', 'granted') THEN 'running' ELSE state END,
                 check_reason = NULL,
                 check_detail = NULL,
                 acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job_uuid,
            new_total_i64,
            now,
        )
        .execute(&mut *self.tx)
        .await?;

        Ok(JobOutputOutcome::Stored { received: new_total, without_grant: row.start_nonce_sha256.is_none() })
    }

    /// Stores a `job.result` from `device`, computes the server's own SHA-256 over the stored `job_output`
    /// chunks (PR-129), erases any sealed secret (PR-144), resolves any pending cancel or restore
    /// reconciliation (PR-148), and queues the audit entry in the same transaction (D-15, TM-50, PR-80, PR-83,
    /// PR-154, PR-156).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::Invalid`] if `result` breaks PR-79 bounds, [`ErrorKind::LockOrder`] when locks are
    /// missing or out of order, or a database error.
    pub async fn record_job_result(
        &mut self,
        device: &Id,
        result: &JobResult,
        now_ms: u64,
    ) -> Result<JobResultOutcome, Error> {
        let Some(new_state) = JobState::from_agent_final(result.state) else {
            return Err(Error::new(ErrorKind::Invalid, "job.result must carry a final state"));
        };
        if result.exit_code.is_some_and(|code| !(-2_147_483_648..=4_294_967_295).contains(&code))
            || result.output_kept_bytes > result.output_bytes
            || result.output_kept_bytes > OUTPUT_CAP_BYTES
        {
            return Err(Error::new(ErrorKind::Invalid, "job.result breaks PR-79 limits"));
        }

        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        if !self.lock_active_device(device_uuid).await? {
            return Ok(JobResultOutcome::DeviceRevoked);
        }
        let job_uuid = convert::uuid(&result.job_id)?;
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(JobResultOutcome::IgnoredForeign);
        };
        if !row.was_offered() {
            return Ok(JobResultOutcome::IgnoredNeverOffered);
        }
        if row.result_received_ms.is_some() {
            return Ok(JobResultOutcome::IgnoredAlreadyHasResult);
        }
        if matches!(row.state, JobState::Revoked | JobState::Refused) {
            return Ok(JobResultOutcome::IgnoredNotEligible { state: row.state });
        }

        // PR-232, item 2: answers count only for a job that has just these names.
        let named = |answers: &[InstallAnswer]| {
            row.updates.as_ref().is_some_and(|names| answers.iter().map(|answer| &answer.update).eq(names))
        };
        let answers = result.updates.as_deref().filter(|answers| named(answers));
        let updates_mismatch = result.updates.is_some() && answers.is_none();
        // `PR-302`, item 2: only a job of that kind has an end of a restart.
        let end = result.restart.as_ref().filter(|_| row.away_sessions.is_some());
        let end_json = end.map(restart::stored::write_end).transpose();
        let end_json = end_json.map_err(|_| Error::new(ErrorKind::Invalid, "no result can have this end"))?;
        let answers_json = answers.map(stored::write_answers).transpose();
        let answers_json = answers_json.map_err(|_| Error::new(ErrorKind::Invalid, "job.result breaks PR-232"))?;

        // PR-129: compute the server's own hash over all stored chunks in offset order.
        let chunks = sqlx::query!(
            "SELECT offset_bytes, data
             FROM app.job_output
             WHERE tenant_id = $1 AND job_id = $2
             ORDER BY offset_bytes ASC",
            self.tenant,
            job_uuid,
        )
        .fetch_all(&mut *self.tx)
        .await?;

        let cap = usize::try_from(row.output_kept_bytes).unwrap_or(0);
        let mut assembled = Vec::with_capacity(cap);
        let mut expected_offset = 0u64;
        let mut contiguous = true;
        for chunk in chunks {
            let chunk_offset = convert::unsigned(chunk.offset_bytes)?;
            if chunk_offset != expected_offset {
                contiguous = false;
            }
            assembled.extend_from_slice(&chunk.data);
            expected_offset = chunk_offset.saturating_add(chunk.data.len() as u64);
        }
        let stored_kept_bytes = assembled.len() as u64;
        let server_output_sha256 = sha256(&assembled);
        let agent_output_sha256 = result.output_sha256.0;
        let output_mismatch = !contiguous
            || stored_kept_bytes != row.output_kept_bytes
            || stored_kept_bytes != result.output_kept_bytes
            || server_output_sha256 != agent_output_sha256
            || result.output_bytes < row.output_kept_bytes;
        // Maintain jobs_output_counts CHECK (`output_bytes >= output_kept_bytes`) even if a hostile agent
        // reports a smaller `output_bytes` than the bytes it already sent.
        let stored_output_bytes = result.output_bytes.max(row.output_kept_bytes);

        let replaced_server_state = matches!(row.state, JobState::Lost | JobState::Expired | JobState::Cancelled)
            .then_some(row.state)
            .filter(|_| row.agent_finalized_ms.is_none());
        let result_omitted_observed_start = row.started_ms.is_some() && result.started_ms.is_none();
        let started_without_grant =
            row.start_nonce_sha256.is_none() && (row.start_seen() || result.started_ms.is_some());

        let now = convert::ms(now_ms)?;
        let result_started = result.started_ms.map(convert::ms).transpose()?;
        // PR-205: no reason for a refusal beside a job that was seen to start.
        let check = result.check.as_ref().filter(|_| !row.start_seen() && result.started_ms.is_none());
        sqlx::query!(
            "UPDATE app.jobs
             SET state = $3,
                 acknowledged_at = coalesce(acknowledged_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                 started_at = coalesce(started_at, CASE WHEN $5::bigint IS NOT NULL THEN 'epoch'::timestamptz + $5::bigint * interval '1 millisecond' ELSE NULL END),
                 finished_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 agent_finalized_at = coalesce(agent_finalized_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond'),
                 exit_code = $6,
                 output_bytes = $7,
                 output_sha256 = $8,
                 agent_output_sha256 = $9,
                 output_mismatch = $10,
                 check_reason = $11,
                 check_detail = $12,
                 update_results = $13::text::jsonb,
                 restart_result = $14::text::jsonb,
                 result_received_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL,
                 cancel_resolved_at = CASE
                     WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $4::bigint * interval '1 millisecond')
                     ELSE NULL
                 END,
                 restore_reconcile_needed = false
             WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job_uuid,
            new_state.as_str(),
            now,
            result_started,
            result.exit_code,
            convert::ms(stored_output_bytes)?,
            &server_output_sha256[..],
            &agent_output_sha256[..],
            output_mismatch,
            check.map(|check| check.reason.as_str()),
            check.and_then(|check| check.detail.as_deref()),
            answers_json,
            end_json,
        )
        .execute(&mut *self.tx)
        .await?;

        // Build D-15 / PR-129 / PR-144 item 5 / TM-50 audit entry: public parameters and secret_env NAMES
        // only (never a secret value or hash of one), server-computed output_sha256, and any correction flags.
        let mut detail = BTreeMap::from([
            ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
            ("exit_code".to_owned(), result.exit_code.map_or(Value::Null, Value::Int)),
            ("output_bytes".to_owned(), Value::Int(convert::ms(stored_output_bytes)?)),
            ("output_kept_bytes".to_owned(), Value::Int(convert::ms(stored_kept_bytes)?)),
            ("output_mismatch".to_owned(), Value::Bool(output_mismatch)),
            ("output_sha256".to_owned(), Value::Str(hex_encode(&server_output_sha256))),
            ("state".to_owned(), Value::Str(new_state.as_str().to_owned())),
        ]);
        if let Some(names) = &row.updates {
            detail.insert("kind".to_owned(), Value::Str("install_updates".to_owned()));
            detail.insert("updates".to_owned(), answers.map_or_else(|| names_value(names), answers_value));
        } else if let Some(away) = row.away_sessions {
            detail.insert("kind".to_owned(), Value::Str("restart".to_owned()));
            detail.insert("away_sessions".to_owned(), Value::Str(away.as_str().to_owned()));
            detail.insert("restart".to_owned(), end.map_or(Value::Null, end_value));
        } else {
            let env_val = json::parse(row.env_json.as_bytes(), 524_288)
                .map_err(|_| Error::new(ErrorKind::Invalid, "stored job env is not valid JSON"))?;
            let hash = row.body_sha256.map_or(Value::Null, |hash| Value::Str(hex_encode(&hash)));
            detail.insert("args".to_owned(), parse_args_json_value(&row.args_json)?);
            detail.insert("body_sha256".to_owned(), hash);
            detail.insert("env".to_owned(), env_val);
            let secret_env = row.secret_env.iter().cloned().map(Value::Str).collect();
            detail.insert("secret_env".to_owned(), Value::Array(secret_env));
        }
        if updates_mismatch {
            detail.insert("updates_mismatch".to_owned(), Value::Bool(true));
        }
        if result.restart.is_some() && end.is_none() {
            detail.insert("restart_mismatch".to_owned(), Value::Bool(true));
        }
        if let Some(check) = check {
            note_check(&mut detail, check);
        }
        if output_mismatch {
            if result.output_bytes != stored_output_bytes {
                detail.insert("agent_output_bytes".to_owned(), Value::Int(convert::ms(result.output_bytes)?));
            }
            detail.insert("agent_output_kept_bytes".to_owned(), Value::Int(convert::ms(result.output_kept_bytes)?));
            detail.insert("agent_output_sha256".to_owned(), Value::Str(hex_encode(&agent_output_sha256)));
        }
        if let Some(prev) = replaced_server_state {
            detail.insert("replaced_server_state".to_owned(), Value::Str(prev.as_str().to_owned()));
        }
        if started_without_grant {
            detail.insert("without_grant".to_owned(), Value::Bool(true));
        }
        if result_omitted_observed_start {
            detail.insert("result_omitted_observed_start".to_owned(), Value::Bool(true));
        }

        let action = if replaced_server_state.is_some() { "job.result_corrected" } else { "job.result" };
        self.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Device(device.clone()),
            action: action.to_owned(),
            target: Some(("job".to_owned(), Some(result.job_id.clone()))),
            detail,
        });

        Ok(JobResultOutcome::Recorded {
            state: new_state,
            replaced_server_state,
            output_sha256: server_output_sha256,
            output_mismatch,
            started_without_grant,
            result_omitted_observed_start,
        })
    }

    /// Cancels a job on behalf of `by_operator` under `(Tenant Shared, Device Exclusive, Job Exclusive)`
    /// (PR-82, PR-139, PR-144, PR-148, PR-156).
    ///
    /// - Before any grant (`queued`, `sent`, `acknowledged`): moves immediately to final `cancelled`, frees
    ///   the device slot, erases any sealed secret, and writes `job.cancel`. For `queued`, marks the cancel
    ///   resolved immediately; for `sent`/`acknowledged`, leaves `cancel_resolved_at` null so `job.cancel` +
    ///   reminder is owed.
    /// - After a grant (`granted`, `running`): records `cancelled_by` and `cancelled_at`, leaves `state` and
    ///   slot untouched until the agent resolves it, and writes `job.cancel`.
    /// - Already final or holding a result: changes nothing and writes no audit entry (PR-156 item 3).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn cancel_job(&mut self, job: &Id, by_operator: &Id, now_ms: u64) -> Result<CancelJobOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Device)?;
        let job_uuid = convert::uuid(job)?;

        // `jobs.device_id` is immutable: read it unlocked so we can lock Device (place 11) before Job (place 12).
        let Some(device_uuid) = sqlx::query_scalar!(
            "SELECT device_id FROM app.jobs WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(CancelJobOutcome::NotFound);
        };

        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        sqlx::query!(
            "SELECT id FROM app.devices WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        self.cancel_job_of(device_uuid, job_uuid, by_operator, now_ms).await
    }

    /// The rest of [`TenantTx::cancel_job`], for a job of a device whose row is held.
    pub(crate) async fn cancel_job_of(
        &mut self,
        device_uuid: Uuid,
        job_uuid: Uuid,
        by_operator: &Id,
        now_ms: u64,
    ) -> Result<CancelJobOutcome, Error> {
        self.held.require_exclusive(Place::Device, device_uuid)?;
        let operator_uuid = convert::uuid(by_operator)?;
        let job = &convert::id(job_uuid);
        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(CancelJobOutcome::NotFound);
        };
        let device_id = convert::id(device_uuid);

        if row.state.is_final() || row.result_received_ms.is_some() {
            return Ok(CancelJobOutcome::AlreadyFinal {
                state: row.state,
                cancel_already_recorded: row.cancelled_ms.is_some(),
            });
        }
        if row.cancelled_ms.is_some() {
            return Ok(CancelJobOutcome::AlreadyRequested {
                state: row.state,
                cancel_owed: row.cancel_resolved_ms.is_none(),
            });
        }

        let now = convert::ms(now_ms)?;
        let has_grant_or_start = row.start_nonce_sha256.is_some()
            || row.start_seen()
            || matches!(row.state, JobState::Granted | JobState::Running);

        if !has_grant_or_start {
            // PR-156 item 1: before any grant, end immediately as `cancelled` and erase secrets.
            let cancel_owed = row.state != JobState::Queued;
            let resolved_at = if cancel_owed { None } else { Some(now) };
            sqlx::query!(
                "UPDATE app.jobs
                 SET state = 'cancelled',
                     cancelled_by = $3,
                     cancelled_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     cancel_resolved_at = CASE WHEN $5::bigint IS NOT NULL THEN 'epoch'::timestamptz + $5::bigint * interval '1 millisecond' ELSE NULL END,
                     finished_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     secret_env_sealed = NULL,
                     secret_key_version = NULL,
                     lease_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                operator_uuid,
                now,
                resolved_at,
            )
            .execute(&mut *self.tx)
            .await?;

            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(by_operator.clone()),
                action: "job.cancel".to_owned(),
                target: Some(("job".to_owned(), Some(job.clone()))),
                detail: BTreeMap::from([
                    ("cancel_owed".to_owned(), Value::Bool(cancel_owed)),
                    ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
                    ("outcome".to_owned(), Value::Str("cancelled".to_owned())),
                    ("previous_state".to_owned(), Value::Str(row.state.as_str().to_owned())),
                    ("secret_env".to_owned(), Value::Array(row.secret_env.iter().cloned().map(Value::Str).collect())),
                ]),
            });

            Ok(CancelJobOutcome::CancelledBeforeGrant { device_id, cancel_owed })
        } else {
            // PR-156 item 2: after a grant, record cancellation intent and keep state until agent resolves.
            sqlx::query!(
                "UPDATE app.jobs
                 SET cancelled_by = $3,
                     cancelled_at = 'epoch'::timestamptz + $4::bigint * interval '1 millisecond',
                     secret_env_sealed = NULL,
                     secret_key_version = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                operator_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;

            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(by_operator.clone()),
                action: "job.cancel".to_owned(),
                target: Some(("job".to_owned(), Some(job.clone()))),
                detail: BTreeMap::from([
                    ("cancel_owed".to_owned(), Value::Bool(true)),
                    ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
                    ("outcome".to_owned(), Value::Str("cancel_requested".to_owned())),
                    ("previous_state".to_owned(), Value::Str(row.state.as_str().to_owned())),
                    ("secret_env".to_owned(), Value::Array(row.secret_env.iter().cloned().map(Value::Str).collect())),
                ]),
            });

            Ok(CancelJobOutcome::CancelRequestedAfterGrant { device_id, state: row.state })
        }
    }

    /// Reconciles one job claimed by `due_job_expiry` under `(Tenant Shared, Device Exclusive, Job Exclusive)`
    /// (MT-41, MT-95, PR-84, PR-139, PR-144, PR-146, PR-148, PR-156 item 7).
    ///
    /// Judges expiry again under the job's lock using `ownrmm_proto::job::expired_at`:
    /// - Any ungranted job (`queued`, `sent`, `acknowledged` with no recorded grant and no observed start) at
    ///   or past `expires_ms` becomes `expired`, erases any sealed secret, and queues `job.expired`.
    /// - Any granted or running job at or past `expires_ms + 30 days` with no result becomes `lost`, resolves
    ///   any pending cancel, erases any sealed secret, and queues `job.lost`.
    /// - Otherwise changes nothing (`JobSweepOutcome::NotDue`).
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn reconcile_due_job(&mut self, job: &Id, now_ms: u64) -> Result<JobSweepOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Device)?;
        let job_uuid = convert::uuid(job)?;

        let Some(device_uuid) = sqlx::query_scalar!(
            "SELECT device_id FROM app.jobs WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(JobSweepOutcome::NotDue);
        };

        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        sqlx::query!(
            "SELECT id FROM app.devices WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;

        let Some(row) = self.lock_job_for_device(device_uuid, job_uuid).await? else {
            return Ok(JobSweepOutcome::NotDue);
        };
        let device_id = convert::id(device_uuid);
        let now = convert::ms(now_ms)?;

        if matches!(row.state, JobState::Queued | JobState::Sent | JobState::Acknowledged)
            && row.start_nonce_sha256.is_none()
            && !row.start_seen()
            && expired_at(row.expires_ms, now_ms)
        {
            sqlx::query!(
                "UPDATE app.jobs
                 SET state = 'expired',
                     finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     secret_env_sealed = NULL,
                     secret_key_version = NULL,
                     lease_until = NULL
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;

            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "job.expired".to_owned(),
                target: Some(("job".to_owned(), Some(job.clone()))),
                detail: BTreeMap::from([
                    ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
                    ("previous_state".to_owned(), Value::Str(row.state.as_str().to_owned())),
                    ("secret_env".to_owned(), Value::Array(row.secret_env.iter().cloned().map(Value::Str).collect())),
                ]),
            });

            return Ok(JobSweepOutcome::Expired);
        }

        if matches!(row.state, JobState::Granted | JobState::Running)
            && row.result_received_ms.is_none()
            && row.expires_ms.checked_add(JOB_LIFE_MS).is_some_and(|at| now_ms >= at)
        {
            sqlx::query!(
                "UPDATE app.jobs
                 SET state = 'lost',
                     finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                     secret_env_sealed = NULL,
                     secret_key_version = NULL,
                     lease_until = NULL,
                     cancel_resolved_at = CASE
                         WHEN cancelled_at IS NOT NULL THEN coalesce(cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                         ELSE NULL
                     END,
                     restore_reconcile_needed = false
                 WHERE tenant_id = $1 AND id = $2",
                self.tenant,
                job_uuid,
                now,
            )
            .execute(&mut *self.tx)
            .await?;

            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "job.lost".to_owned(),
                target: Some(("job".to_owned(), Some(job.clone()))),
                detail: BTreeMap::from([
                    ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
                    ("previous_state".to_owned(), Value::Str(row.state.as_str().to_owned())),
                    ("reason".to_owned(), Value::Str("thirty_days_past_expiry".to_owned())),
                    ("secret_env".to_owned(), secret_env_value(&row.secret_env)),
                ]),
            });

            return Ok(JobSweepOutcome::LostAfterThirtyDays);
        }

        Ok(JobSweepOutcome::NotDue)
    }

    /// Convenience wrapper over [`TenantTx::reconcile_due_job`] returning `true` when an ungranted job was
    /// ended as `expired` (PR-84, PR-144, PR-156).
    ///
    /// # Errors
    ///
    /// What [`TenantTx::reconcile_due_job`] returns.
    pub async fn expire_job(&mut self, job: &Id, now_ms: u64) -> Result<bool, Error> {
        Ok(matches!(self.reconcile_due_job(job, now_ms).await?, JobSweepOutcome::Expired))
    }

    /// Emergency secret-erasure fallback (PR-144, TM-50, PR-156): clears `secret_env_sealed` and
    /// `secret_key_version` on one job without changing `state` and without writing an audit entry, so a
    /// caller whose audited transition transaction failed on `commit()` (e.g., audit write failure) can still
    /// guarantee the sealed secret is erased immediately from `app.jobs`.
    ///
    /// Requires the tenant row held at least shared (place 8); locks the device row exclusively (place 11)
    /// and the job row exclusively (place 12) in MT-95 / PR-156 order.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn erase_job_secret(&mut self, job: &Id) -> Result<bool, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        self.held.check_unknown_key(Place::Device)?;
        let job_uuid = convert::uuid(job)?;
        let Some(device_uuid) = sqlx::query_scalar!(
            "SELECT device_id FROM app.jobs WHERE tenant_id = $1 AND id = $2",
            self.tenant,
            job_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?
        else {
            return Ok(false);
        };
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;
        sqlx::query_scalar!(
            "SELECT id FROM app.devices WHERE tenant_id = $1 AND id = $2 FOR NO KEY UPDATE",
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        self.held.take(Place::Job, job_uuid, Hold::Exclusive)?;
        let done = sqlx::query!(
            "UPDATE app.jobs
             SET secret_env_sealed = NULL, secret_key_version = NULL
             WHERE tenant_id = $1 AND id = $2 AND secret_env_sealed IS NOT NULL",
            self.tenant,
            job_uuid,
        )
        .execute(&mut *self.tx)
        .await?;
        Ok(done.rows_affected() == 1)
    }

    /// Records the `journal_id` reported in `hello` (PR-137, PR-139, PR-144, PR-155).
    ///
    /// When the `journal_id` differs from the previously recorded one, marks every offered unfinished job of
    /// that device (`sent`, `acknowledged`, `granted`, `running`) as `lost` in ascending `id` order, erases
    /// their sealed secrets, leaves `queued` jobs untouched, and queues `device.journal_changed`.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when locks are missing or out of order, or a database error.
    pub async fn record_journal_id(
        &mut self,
        device: &Id,
        journal_id: &Id,
        now_ms: u64,
    ) -> Result<JournalIdOutcome, Error> {
        self.held.require_held(Place::Tenant, self.tenant, Hold::Shared)?;
        let device_uuid = convert::uuid(device)?;
        let journal_uuid = convert::uuid(journal_id)?;
        self.held.check_batch(Place::Job)?;
        self.held.take(Place::Device, device_uuid, Hold::Exclusive)?;

        let row = sqlx::query!(
            r#"SELECT journal_id, revoked_at IS NOT NULL AS "revoked!"
               FROM app.devices
               WHERE tenant_id = $1 AND id = $2
               FOR NO KEY UPDATE"#,
            self.tenant,
            device_uuid,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        let Some(row) = row else {
            return Ok(JournalIdOutcome::DeviceRevoked);
        };
        if row.revoked {
            return Ok(JournalIdOutcome::DeviceRevoked);
        }

        match row.journal_id {
            None => {
                sqlx::query!(
                    "UPDATE app.devices SET journal_id = $3 WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    journal_uuid,
                )
                .execute(&mut *self.tx)
                .await?;
                Ok(JournalIdOutcome::Initialized)
            }
            Some(prev) if prev == journal_uuid => Ok(JournalIdOutcome::Unchanged),
            Some(prev) => {
                sqlx::query!(
                    "UPDATE app.devices SET journal_id = $3 WHERE tenant_id = $1 AND id = $2",
                    self.tenant,
                    device_uuid,
                    journal_uuid,
                )
                .execute(&mut *self.tx)
                .await?;

                self.held.take_batch(Place::Job, Hold::Exclusive)?;
                let now = convert::ms(now_ms)?;
                let jobs_lost = sqlx::query!(
                    "WITH targets AS MATERIALIZED (
                         SELECT j.id
                         FROM app.jobs AS j
                         WHERE j.tenant_id = $1 AND j.device_id = $2
                           AND j.state IN ('sent', 'acknowledged', 'granted', 'running')
                         ORDER BY j.id
                         FOR NO KEY UPDATE OF j
                     )
                     UPDATE app.jobs AS j
                     SET state = 'lost',
                         finished_at = 'epoch'::timestamptz + $3::bigint * interval '1 millisecond',
                         secret_env_sealed = NULL,
                         secret_key_version = NULL,
                         lease_until = NULL,
                         cancel_resolved_at = CASE
                             WHEN j.cancelled_at IS NOT NULL THEN coalesce(j.cancel_resolved_at, 'epoch'::timestamptz + $3::bigint * interval '1 millisecond')
                             ELSE NULL
                         END,
                         restore_reconcile_needed = false
                     FROM targets
                     WHERE j.tenant_id = $1 AND j.id = targets.id",
                    self.tenant,
                    device_uuid,
                    now,
                )
                .execute(&mut *self.tx)
                .await?
                .rows_affected();

                let previous = convert::id(prev);
                self.audit(AuditRecord {
                    time_ms: now_ms,
                    actor: AuditActor::Device(device.clone()),
                    action: "device.journal_changed".to_owned(),
                    target: Some(("device".to_owned(), Some(device.clone()))),
                    detail: BTreeMap::from([
                        ("jobs_lost".to_owned(), Value::Int(convert::ms(jobs_lost)?)),
                        ("new_journal_id".to_owned(), Value::Str(journal_id.as_str().to_owned())),
                        ("previous_journal_id".to_owned(), Value::Str(previous.as_str().to_owned())),
                    ]),
                });

                Ok(JournalIdOutcome::Changed { previous, jobs_lost })
            }
        }
    }

    /// Ends every unfinished job of this tenant (`queued`, `sent`, `acknowledged`, `granted`, `running`) as
    /// `lost`, erases every sealed secret, and marks each for reminder reconciliation after a database
    /// restore (PR-139, PR-148, Q-56, TM-53).
    ///
    /// Requires the tenant row held exclusively (place 8). Returns how many jobs were ended.
    ///
    /// # Errors
    ///
    /// [`ErrorKind::LockOrder`] when the tenant row is not held exclusively or locks are out of order, or a
    /// database error.
    pub async fn quarantine_restored_jobs(&mut self, now_ms: u64) -> Result<u64, Error> {
        self.held.require_exclusive(Place::Tenant, self.tenant)?;
        self.held.take_batch(Place::Job, Hold::Exclusive)?;
        let now = convert::ms(now_ms)?;
        let ended = sqlx::query!(
            "WITH targets AS MATERIALIZED (
                 SELECT j.id
                 FROM app.jobs AS j
                 WHERE j.tenant_id = $1
                   AND j.state IN ('queued', 'sent', 'acknowledged', 'granted', 'running')
                 ORDER BY j.id
                 FOR NO KEY UPDATE OF j
             )
             UPDATE app.jobs AS j
             SET state = 'lost',
                 finished_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_lost_at = 'epoch'::timestamptz + $2::bigint * interval '1 millisecond',
                 restore_reconcile_needed = true,
                 secret_env_sealed = NULL,
                 secret_key_version = NULL,
                 lease_until = NULL
             FROM targets
             WHERE j.tenant_id = $1 AND j.id = targets.id",
            self.tenant,
            now,
        )
        .execute(&mut *self.tx)
        .await?
        .rows_affected();

        if ended > 0 {
            self.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::System,
                action: "job.restore_quarantined".to_owned(),
                target: Some(("tenant".to_owned(), Some(self.tenant_id.clone()))),
                detail: BTreeMap::from([("jobs_lost".to_owned(), Value::Int(convert::ms(ended)?))]),
            });
        }

        Ok(ended)
    }

    /// One job of this tenant, or `None`: an identifier of another tenant's job finds nothing.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job(&mut self, id: &Id) -> Result<Option<Job>, Error> {
        let row = sqlx::query!(
            r#"SELECT device_id, state,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!"
               FROM app.jobs
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(id)?
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(|row| {
            Ok(Job {
                id: id.clone(),
                device: convert::id(row.device_id),
                state: JobState::parse(&row.state)?,
                created_ms: convert::unsigned(row.created_ms)?,
                expires_ms: convert::unsigned(row.expires_ms)?,
            })
        })
        .transpose()
    }

    /// Full non-secret persisted metadata of one job of this tenant, or `None`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job_record(&mut self, id: &Id) -> Result<Option<JobRecord>, Error> {
        let row = sqlx::query_as!(
            JobRecordRow,
            r#"SELECT id, device_id, author_operator_id, tenant_script_version_id, global_script_version_id,
                      request_id, rule_id, state, updates::text AS updates_json, update_results::text AS results_json,
                      away_sessions, restart_result::text AS restart_json,
                              interpreter, body_sha256, secret_env,
                      secret_env_sealed IS NOT NULL AS "has_sealed_secret!",
                      secret_key_version,
                      timeout_s, output_cap_bytes,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms?",
                      (extract(epoch FROM acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                      (extract(epoch FROM granted_at) * 1000)::bigint AS "granted_ms?",
                      start_nonce_sha256,
                      (extract(epoch FROM started_at) * 1000)::bigint AS "started_ms?",
                      (extract(epoch FROM finished_at) * 1000)::bigint AS "finished_ms?",
                      cancelled_by,
                      (extract(epoch FROM cancelled_at) * 1000)::bigint AS "cancelled_ms?",
                      (extract(epoch FROM cancel_resolved_at) * 1000)::bigint AS "cancel_resolved_ms?",
                      (extract(epoch FROM result_received_at) * 1000)::bigint AS "result_received_ms?",
                      (extract(epoch FROM restore_lost_at) * 1000)::bigint AS "restore_lost_ms?",
                      restore_reconcile_needed,
                      exit_code, refusal_reason, check_reason, check_detail, output_bytes, output_kept_bytes,
                      output_sha256, agent_output_sha256, output_mismatch, signed_key_id
               FROM app.jobs
               WHERE tenant_id = $1 AND id = $2"#,
            self.tenant,
            convert::uuid(id)?,
        )
        .fetch_optional(&mut *self.tx)
        .await?;
        row.map(build_job_record).transpose()
    }

    /// Reads full non-secret metadata for a batch of job IDs in this tenant, ordered `(device_id ASC, id ASC)`.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job_records_by_ids(&mut self, ids: &[Id]) -> Result<Vec<JobRecord>, Error> {
        if ids.is_empty() {
            return Ok(Vec::new());
        }
        let uuids: Vec<Uuid> = ids.iter().map(convert::uuid).collect::<Result<Vec<_>, _>>()?;
        let rows = sqlx::query_as!(
            JobRecordRow,
            r#"SELECT id, device_id, author_operator_id, tenant_script_version_id, global_script_version_id,
                      request_id, rule_id, state, updates::text AS updates_json, update_results::text AS results_json,
                      away_sessions, restart_result::text AS restart_json,
                              interpreter, body_sha256, secret_env,
                      secret_env_sealed IS NOT NULL AS "has_sealed_secret!",
                      secret_key_version,
                      timeout_s, output_cap_bytes,
                      (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                      (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                      (extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms?",
                      (extract(epoch FROM acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                      (extract(epoch FROM granted_at) * 1000)::bigint AS "granted_ms?",
                      start_nonce_sha256,
                      (extract(epoch FROM started_at) * 1000)::bigint AS "started_ms?",
                      (extract(epoch FROM finished_at) * 1000)::bigint AS "finished_ms?",
                      cancelled_by,
                      (extract(epoch FROM cancelled_at) * 1000)::bigint AS "cancelled_ms?",
                      (extract(epoch FROM cancel_resolved_at) * 1000)::bigint AS "cancel_resolved_ms?",
                      (extract(epoch FROM result_received_at) * 1000)::bigint AS "result_received_ms?",
                      (extract(epoch FROM restore_lost_at) * 1000)::bigint AS "restore_lost_ms?",
                      restore_reconcile_needed,
                      exit_code, refusal_reason, check_reason, check_detail, output_bytes, output_kept_bytes,
                      output_sha256, agent_output_sha256, output_mismatch, signed_key_id
               FROM app.jobs
               WHERE tenant_id = $1 AND id = ANY($2)
               ORDER BY device_id ASC, id ASC"#,
            self.tenant,
            &uuids,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter().map(build_job_record).collect()
    }

    /// Lists up to `limit` (at most 200) jobs of this tenant ordered `(created_at DESC, id DESC)`, optionally
    /// filtered by `device_id` and paginated after `after` job ID. Unknown or foreign `after` yields an empty
    /// page.
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn jobs_page(
        &mut self,
        device_id: Option<&Id>,
        after: Option<&Id>,
        limit: u32,
    ) -> Result<Vec<JobRecord>, Error> {
        let device_uuid = device_id.map(convert::uuid).transpose()?;
        let capped = i64::from(limit.min(200));
        let rows = match after {
            None => {
                sqlx::query_as!(
                    JobRecordRow,
                    r#"SELECT id, device_id, author_operator_id, tenant_script_version_id, global_script_version_id,
                              request_id, rule_id, state, updates::text AS updates_json, update_results::text AS results_json,
                      away_sessions, restart_result::text AS restart_json,
                              interpreter, body_sha256, secret_env,
                              secret_env_sealed IS NOT NULL AS "has_sealed_secret!",
                              secret_key_version,
                              timeout_s, output_cap_bytes,
                              (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                              (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                              (extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms?",
                              (extract(epoch FROM acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                              (extract(epoch FROM granted_at) * 1000)::bigint AS "granted_ms?",
                              start_nonce_sha256,
                              (extract(epoch FROM started_at) * 1000)::bigint AS "started_ms?",
                              (extract(epoch FROM finished_at) * 1000)::bigint AS "finished_ms?",
                              cancelled_by,
                              (extract(epoch FROM cancelled_at) * 1000)::bigint AS "cancelled_ms?",
                              (extract(epoch FROM cancel_resolved_at) * 1000)::bigint AS "cancel_resolved_ms?",
                              (extract(epoch FROM result_received_at) * 1000)::bigint AS "result_received_ms?",
                              (extract(epoch FROM restore_lost_at) * 1000)::bigint AS "restore_lost_ms?",
                              restore_reconcile_needed,
                              exit_code, refusal_reason, check_reason, check_detail, output_bytes, output_kept_bytes,
                              output_sha256, agent_output_sha256, output_mismatch, signed_key_id
                       FROM app.jobs
                       WHERE tenant_id = $1 AND ($2::uuid IS NULL OR device_id = $2)
                       ORDER BY created_at DESC, id DESC
                       LIMIT $3"#,
                    self.tenant,
                    device_uuid,
                    capped,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
            Some(after_id) => {
                let after_uuid = convert::uuid(after_id)?;
                let cursor_created = sqlx::query_scalar!(
                    r#"SELECT (extract(epoch FROM created_at) * 1000000)::bigint AS "created_us!"
                       FROM app.jobs
                       WHERE tenant_id = $1 AND id = $2"#,
                    self.tenant,
                    after_uuid,
                )
                .fetch_optional(&mut *self.tx)
                .await?;
                let Some(cursor_us) = cursor_created else {
                    return Ok(Vec::new());
                };
                sqlx::query_as!(
                    JobRecordRow,
                    r#"SELECT id, device_id, author_operator_id, tenant_script_version_id, global_script_version_id,
                              request_id, rule_id, state, updates::text AS updates_json, update_results::text AS results_json,
                      away_sessions, restart_result::text AS restart_json,
                              interpreter, body_sha256, secret_env,
                              secret_env_sealed IS NOT NULL AS "has_sealed_secret!",
                              secret_key_version,
                              timeout_s, output_cap_bytes,
                              (extract(epoch FROM created_at) * 1000)::bigint AS "created_ms!",
                              (extract(epoch FROM expires_at) * 1000)::bigint AS "expires_ms!",
                              (extract(epoch FROM sent_at) * 1000)::bigint AS "sent_ms?",
                              (extract(epoch FROM acknowledged_at) * 1000)::bigint AS "acknowledged_ms?",
                              (extract(epoch FROM granted_at) * 1000)::bigint AS "granted_ms?",
                              start_nonce_sha256,
                              (extract(epoch FROM started_at) * 1000)::bigint AS "started_ms?",
                              (extract(epoch FROM finished_at) * 1000)::bigint AS "finished_ms?",
                              cancelled_by,
                              (extract(epoch FROM cancelled_at) * 1000)::bigint AS "cancelled_ms?",
                              (extract(epoch FROM cancel_resolved_at) * 1000)::bigint AS "cancel_resolved_ms?",
                              (extract(epoch FROM result_received_at) * 1000)::bigint AS "result_received_ms?",
                              (extract(epoch FROM restore_lost_at) * 1000)::bigint AS "restore_lost_ms?",
                              restore_reconcile_needed,
                              exit_code, refusal_reason, check_reason, check_detail, output_bytes, output_kept_bytes,
                              output_sha256, agent_output_sha256, output_mismatch, signed_key_id
                       FROM app.jobs
                       WHERE tenant_id = $1
                         AND ($2::uuid IS NULL OR device_id = $2)
                         AND (created_at, id) < ('epoch'::timestamptz + $3::bigint * interval '1 microsecond', $4)
                       ORDER BY created_at DESC, id DESC
                       LIMIT $5"#,
                    self.tenant,
                    device_uuid,
                    cursor_us,
                    after_uuid,
                    capped,
                )
                .fetch_all(&mut *self.tx)
                .await?
            }
        };
        rows.into_iter().map(build_job_record).collect()
    }

    /// Reads a job's stored output chunks starting at or after `from_offset`, in ascending offset order,
    /// bounded by `limit` (at most [`JOB_OUTPUT_PAGE`] chunks per call) (PR-86, PR-90).
    ///
    /// Works in both read-write and read-only (`begin_read`, archived tenant) transactions. Returns an empty
    /// vector when the job has no stored output, belongs to another tenant, or its output has expired past
    /// retention. A missing settings row also yields no chunks. PostgreSQL's transaction time sets the
    /// cutoff before pagination (Q-11, Q-249, MT-111).
    ///
    /// # Errors
    ///
    /// A database error.
    pub async fn job_output(&mut self, job: &Id, from_offset: u64, limit: u32) -> Result<Vec<JobOutputChunk>, Error> {
        if limit == 0 || from_offset > 262_144 {
            return Ok(Vec::new());
        }
        let offset = i64::try_from(from_offset)
            .map_err(|_| Error::new(ErrorKind::Invalid, "an output offset is out of range"))?;
        let capped = i64::from(limit.min(JOB_OUTPUT_PAGE));
        let rows = sqlx::query!(
            r#"SELECT id, offset_bytes, stream, data,
                      (extract(epoch FROM received_at) * 1000)::bigint AS "received_ms!"
               FROM app.job_output
               WHERE tenant_id = $1 AND job_id = $2 AND offset_bytes >= $3
                 AND received_at > (
                     SELECT now() - make_interval(hours => output_retention_days * 24)
                     FROM app.tenant_settings WHERE tenant_id = $1
                 )
               ORDER BY offset_bytes ASC
               LIMIT $4"#,
            self.tenant,
            convert::uuid(job)?,
            offset,
            capped,
        )
        .fetch_all(&mut *self.tx)
        .await?;
        rows.into_iter()
            .map(|row| {
                Ok(JobOutputChunk {
                    id: convert::id(row.id),
                    offset_bytes: convert::unsigned(row.offset_bytes)?,
                    stream: parse_stream(&row.stream)?,
                    data: row.data,
                    received_ms: convert::unsigned(row.received_ms)?,
                })
            })
            .collect()
    }
}

/// Encodes declared `secret_env` parameter names only (never values or digests) for per-job audit records
/// (`Q-29`, `D-15`, `TM-50`, `PR-144` item 5).
fn secret_env_value(names: &[String]) -> Value {
    Value::Array(names.iter().cloned().map(Value::Str).collect())
}
