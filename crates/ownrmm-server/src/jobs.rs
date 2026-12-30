//! Tenant job creation, inspection, cancellation and stored output API:
//! `/api/v1/tenants/{tenant_id}/jobs` (`P1.4d`; TM-15, TM-35, TM-50; PR-70 to PR-90, PR-129, PR-135,
//! PR-139, PR-144 to PR-150, PR-155, PR-156, PR-158; MT-70, MT-71, MT-88, MT-91, MT-95, MT-99).
//!
//! - `POST /api/v1/tenants/{tenant_id}/jobs` runs a pinned version from the tenant or global library.
//!   Locks target devices in ascending ID order at place 11 and the script version exclusively at place 13
//!   (MT-95, MT-99), reads live `approved_for_technicians` under the lock, and re-judges unapproved versions
//!   against `Action::RunAdHocScript` (blocking technicians with `403 permission_denied` and requiring fresh
//!   step-up from admins with `403 step_up_required`, MT-71 / MT-99).
//! - `POST /api/v1/tenants/{tenant_id}/jobs/ad-hoc` sits behind `Action::RunAdHocScript` (`super_admin` and
//!   `tenant_admin`, always requiring fresh step-up, D-14).
//! - Both run routes enforce PR-150 reserved env rejection, PR-135 Windows rules, PR-144 / TM-50 secret
//!   sealing, PR-158 `request_id` idempotency, and MT-91's exact 65,536-byte canonical audit payload ceiling
//!   with zero truncation before any job is queued.

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, CancelJobOutcome, EnqueueRequestOutcome, ErrorKind, Hold, JobOutputChunk, JobRecord, JobSignatures,
    JobState as DbJobState, LockedRunDevice, NewJob, Role, ScriptVersionRecord, SealedSignature, TenantTx,
    seal_job_secret_env, seal_statement_salt, secret_env_fits_sealed_bound, worst_case_result_audit_bytes,
};
use ownrmm_proto::api::JobRestart;
use ownrmm_proto::api::{
    CancelJobResponse, CreatedJobs, EmptyRequest, Interpreter, JOB_REQUEST_BYTES, JobInfo, JobKind, JobOutputPage,
    JobOutputPiece, JobState, JobSummary, JobUpdate, JobUpdateOutcome, OsFamily, Page, ResolvedParameters,
    RunAdHocScriptRequest, RunLibraryScriptRequest, SMALL_REQUEST_BYTES, ScriptLibrary, ScriptParameter,
    has_case_insensitive_env_collision, interpreter_supports_os, is_reserved_env_name, is_valid_env_name,
    resolve_library_parameters,
};
use ownrmm_proto::audit::{AuditActor, AuditChain, AuditEntry};
use ownrmm_proto::channel::{Framed, ServerFrame};
use ownrmm_proto::encoding::{Bytes, Id, Sha256Hex, b64_decode, b64_encode, hex_encode, sha256};
use ownrmm_proto::install::{InstallAnswer, InstallEnd};
use ownrmm_proto::intent::{AcceptedStatement, Action as SignedAction, SIGNED_OFFER_BYTES, SecretAsked};
use ownrmm_proto::job::{FullOffer, JobOffer, JobRef, Reminder, Script};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{EffectiveLimits, JOB_LIFE_MS, OUTPUT_CAP_BYTES, SCRIPT_BODY_BYTES, SCRIPT_STDIN_BYTES};
use ownrmm_proto::patch::UpdateIdentity;
use ownrmm_proto::policy::AwaySessions;
use ownrmm_proto::restart::RestartEnd;
use zeroize::Zeroize;

use crate::access::{Change, Cleared, Granted};
use crate::authz::{Action, Condition, Facts};
use crate::entropy::{new_id, random_bytes};
use crate::library::parse_stored_parameters;
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::signing::Signers;
use crate::state::{AppState, Listener, Shared};

/// The name of the path parameter that names a job.
pub const JOB_PARAMETER: &str = "job_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == JOB_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

pub(crate) const fn map_job_state(state: DbJobState) -> JobState {
    match state {
        DbJobState::Queued => JobState::Queued,
        DbJobState::Sent => JobState::Sent,
        DbJobState::Acknowledged => JobState::Acknowledged,
        DbJobState::Granted => JobState::Granted,
        DbJobState::Running => JobState::Running,
        DbJobState::Finished => JobState::Finished,
        DbJobState::TimedOut => JobState::TimedOut,
        DbJobState::Cancelled => JobState::Cancelled,
        DbJobState::FailedToStart => JobState::FailedToStart,
        DbJobState::Interrupted => JobState::Interrupted,
        DbJobState::Expired => JobState::Expired,
        DbJobState::Refused => JobState::Refused,
        DbJobState::Lost => JobState::Lost,
        DbJobState::Revoked => JobState::Revoked,
    }
}

const fn interpreter_str(interpreter: Interpreter) -> &'static str {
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

const fn library_str(library: ScriptLibrary) -> &'static str {
    match library {
        ScriptLibrary::Global => "global",
        ScriptLibrary::Tenant => "tenant",
    }
}

pub(crate) fn job_summary(rec: &JobRecord, signers: &Signers) -> JobSummary {
    let signed_signer = rec.signed_key_id.as_deref().and_then(|key_id| signers.name_of(key_id)).map(str::to_owned);
    JobSummary {
        id: rec.id.clone(),
        device_id: rec.device.clone(),
        author_operator_id: rec.author.clone(),
        tenant_script_version_id: rec.tenant_script_version.clone(),
        global_script_version_id: rec.global_script_version.clone(),
        request_id: rec.request_id.clone(),
        rule_id: rec.rule.clone(),
        state: map_job_state(rec.state),
        kind: match (&rec.updates, rec.away_sessions) {
            (Some(_), _) => JobKind::InstallUpdates,
            (None, Some(_)) => JobKind::Restart,
            (None, None) => JobKind::Script,
        },
        restart: rec.away_sessions.map(|away| job_restart(away, rec.restart_result.as_ref())),
        updates: rec.updates.as_deref().map(|names| job_updates(names, rec.update_results.as_deref())),
        interpreter: rec.interpreter,
        body_sha256: rec.body_sha256.as_ref().map(|hash| hex_encode(hash)),
        timeout_s: rec.timeout_s,
        output_cap_bytes: rec.output_cap_bytes,
        created_ms: rec.created_ms,
        expires_ms: rec.expires_ms,
        started_ms: rec.started_ms,
        finished_ms: rec.finished_ms,
        cancelled_ms: rec.cancelled_ms,
        exit_code: rec.exit_code,
        output_kept_bytes: rec.output_kept_bytes,
        output_sha256: rec.output_sha256.as_ref().map(|h| hex_encode(h)),
        output_mismatch: rec.output_mismatch,
        signed_key_id: rec.signed_key_id.clone(),
        signed_signer,
    }
}

/// What a request to restart says, and what the device said came of it (`MT-264`).
fn job_restart(away: AwaySessions, end: Option<&RestartEnd>) -> JobRestart {
    let plain = |result: Option<&str>| JobRestart {
        away_sessions: away.as_str().to_owned(),
        result: result.map(str::to_owned),
        reason: None,
        blocked: None,
        error: None,
    };
    match end {
        None => plain(None),
        Some(RestartEnd::Restarted) => plain(Some("restarted")),
        Some(RestartEnd::NotObserved) => plain(Some("not_observed")),
        Some(RestartEnd::NotRestarted { reason, blocked, error }) => JobRestart {
            reason: Some(reason.clone()),
            blocked: blocked.clone(),
            error: *error,
            ..plain(Some("not_restarted"))
        },
    }
}

/// The names of a request to install updates, each with what the device said became of it.
fn job_updates(names: &[UpdateIdentity], answers: Option<&[InstallAnswer]>) -> Vec<JobUpdate> {
    let row = |name: &UpdateIdentity| {
        let answer = answers.and_then(|answers| answers.iter().find(|answer| answer.update == *name));
        let (outcome_id, reason, blocked) = match answer.map(|answer| &answer.end) {
            None => (None, None, None),
            Some(InstallEnd::Began(outcome_id)) => (Some(outcome_id.clone()), None, None),
            Some(InstallEnd::NotTried { reason, blocked }) => (None, Some(reason.clone()), blocked.clone()),
        };
        JobUpdate {
            update_id: name.update_id().clone(),
            revision: name.revision(),
            outcome_id,
            reason,
            blocked,
            outcome: None,
        }
    };
    names.iter().map(row).collect()
}

fn job_info(rec: JobRecord, signers: &Signers) -> JobInfo {
    let summary = job_summary(&rec, signers);
    JobInfo {
        summary,
        secret_env: rec.secret_env,
        sent_ms: rec.sent_ms,
        acknowledged_ms: rec.acknowledged_ms,
        granted_ms: rec.granted_ms,
        cancelled_by: rec.cancelled_by,
        cancel_resolved_ms: rec.cancel_resolved_ms,
        result_received_ms: rec.result_received_ms,
        restore_lost_ms: rec.restore_lost_ms,
        refusal_reason: rec.refusal_reason,
        check_reason: rec.check.as_ref().map(|check| check.reason.clone()),
        check_detail: rec.check.and_then(|check| check.detail),
        output_bytes: rec.output_bytes,
        agent_output_sha256: rec.agent_output_sha256.as_ref().map(|h| hex_encode(h)),
    }
}

pub(crate) fn job_output_piece(chunk: JobOutputChunk) -> JobOutputPiece {
    JobOutputPiece {
        id: chunk.id,
        offset_bytes: chunk.offset_bytes,
        stream: chunk.stream,
        data_b64: b64_encode(&chunk.data),
        received_ms: chunk.received_ms,
    }
}

/// Validates a target device list: non-empty, bounded by `Bounds::job_devices_max`, and without duplicates.
fn validate_device_ids(device_ids: &[Id], max_devices: usize) -> Result<(), Refusal> {
    if device_ids.is_empty() || device_ids.len() > max_devices {
        return Err(Refusal::BadRequest);
    }
    let mut seen = BTreeSet::new();
    for id in device_ids {
        if !seen.insert(id.as_str()) {
            return Err(Refusal::BadRequest);
        }
    }
    Ok(())
}

/// Resolves and validates `expires_in_s` into milliseconds against `Bounds`.
fn resolve_expiry_ms(expires_in_s: Option<u64>, state: &Shared) -> Result<u64, Refusal> {
    let min_s = state.bounds.job_expiry_least.as_secs();
    let max_s = state.bounds.job_expiry_most.as_secs();
    let secs = match expires_in_s {
        None => state.bounds.job_expiry_default.as_secs(),
        Some(value) if (min_s..=max_s).contains(&value) => value,
        Some(_) => return Err(Refusal::BadRequest),
    };
    let ms = secs.checked_mul(1_000).ok_or(Refusal::BadRequest)?;
    if ms == 0 || ms > JOB_LIFE_MS {
        return Err(Refusal::BadRequest);
    }
    Ok(ms)
}

/// Verifies that one `job.create` canonical audit entry (evaluated at worst-case `seq`/`time_ms`) AND the
/// job's worst-case `job.result_corrected` canonical audit entry BOTH stay within MT-91's exact 65,536-byte
/// ceiling without truncation.
fn verify_job_audit_bounds(
    tenant_id: &Id,
    device_id: &Id,
    args: &[String],
    public_env: &BTreeMap<String, String>,
    secret_env: &[String],
    create_record: &AuditRecord,
) -> Result<(), Refusal> {
    let entry = AuditEntry {
        chain: AuditChain::Tenant(tenant_id.clone()),
        seq: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        time_ms: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        actor: create_record.actor.clone(),
        action: create_record.action.clone(),
        target: create_record.target.clone(),
        detail: create_record.detail.clone(),
    };
    entry.canonical_bytes().map_err(|_| Refusal::BadRequest)?;
    let placeholder_job = Id::from_bytes([0; 16]);
    worst_case_result_audit_bytes(tenant_id, &placeholder_job, device_id, args, public_env, secret_env)
        .map_err(|_| Refusal::BadRequest)?;
    Ok(())
}

/// RAII guard wiping secret environment values on drop (`TM-50`, `SI-18`, `SI-51`).
struct ZeroizingScript(Script);

impl Drop for ZeroizingScript {
    fn drop(&mut self) {
        for name in &self.0.secret_env {
            if let Some(value) = self.0.env.get_mut(name) {
                value.zeroize();
            }
        }
    }
}

/// RAII guard wiping secret values in a temporary `BTreeMap` on drop (`TM-50`, `SI-51`).
struct ZeroizingSecretMap(BTreeMap<String, String>);

impl Drop for ZeroizingSecretMap {
    fn drop(&mut self) {
        self.0.values_mut().for_each(Zeroize::zeroize);
    }
}

/// RAII guard wiping `ResolvedParameters::secret_values` on drop (`TM-50`, `SI-18`, `SI-51`).
pub(crate) struct ZeroizingResolved(ResolvedParameters);

impl ZeroizingResolved {
    fn new(inner: ResolvedParameters) -> Self {
        Self(inner)
    }
}

impl std::ops::Deref for ZeroizingResolved {
    type Target = ResolvedParameters;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl std::ops::DerefMut for ZeroizingResolved {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.0
    }
}

impl Drop for ZeroizingResolved {
    fn drop(&mut self) {
        self.0.secret_values.values_mut().for_each(Zeroize::zeroize);
    }
}

/// Verifies that the complete wire `FullOffer` (including opened secret values) fits within the configured
/// agent frame ceiling (PR-70) and passes `FullOffer::validate()`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn verify_offer_wire_bounds(
    created_ms: u64,
    expires_ms: u64,
    timeout_s: u32,
    output_cap_bytes: u32,
    interpreter: Interpreter,
    body: &str,
    args: &[String],
    public_env: &BTreeMap<String, String>,
    secret_values: &BTreeMap<String, String>,
    secret_env: &[String],
    stdin: Option<&[u8]>,
    frame_limit_bytes: usize,
) -> Result<(), Refusal> {
    struct ZeroizingFramed(Framed<ServerFrame>);
    impl Drop for ZeroizingFramed {
        fn drop(&mut self) {
            if let ServerFrame::JobOffer(JobOffer::Full(offer)) = &mut self.0.frame {
                for name in &offer.script.secret_env {
                    if let Some(value) = offer.script.env.get_mut(name) {
                        value.zeroize();
                    }
                }
            }
        }
    }

    let mut env = public_env.clone();
    env.extend(secret_values.iter().map(|(k, v)| (k.clone(), v.clone())));
    let offer = FullOffer {
        job_id: Id::from_bytes([0; 16]),
        created_ms,
        expires_ms,
        timeout_s,
        output_cap_bytes: u64::from(output_cap_bytes),
        script: Script {
            interpreter,
            body: body.to_owned(),
            body_sha256: Sha256Hex::of(body.as_bytes()),
            args: args.to_vec(),
            env,
            stdin: stdin.map(|raw| Bytes(raw.to_vec())),
            secret_env: secret_env.to_vec(),
        },
    };
    let limits = EffectiveLimits {
        frame_bytes_to_agent: u64::try_from(frame_limit_bytes).unwrap_or(u64::MAX),
        ..EffectiveLimits::BUILT_IN
    };
    let framed = ZeroizingFramed(Framed {
        seq: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        re: None,
        frame: ServerFrame::JobOffer(JobOffer::Full(Box::new(offer))),
    });
    let mut encoded = framed.0.encode(&limits).map_err(|_| Refusal::BadRequest)?;
    encoded.zeroize();
    Ok(())
}

/// Whether the offer of a rule's job fits a frame to the agent (`PR-70`; `MT-148`, item 4). A rule's job has
/// no argument, no secret and no standard input (`MT-151`), and lives for `life_s` at most.
pub(crate) fn rule_offer_fits(
    version: &ScriptVersionRecord,
    env: &BTreeMap<String, String>,
    now_ms: u64,
    life_s: u32,
    frame_limit_bytes: usize,
) -> bool {
    verify_offer_wire_bounds(
        now_ms,
        now_ms.saturating_add(u64::from(life_s) * 1_000),
        version.timeout_s,
        version.output_cap_bytes,
        version.interpreter,
        &version.body,
        &[],
        env,
        &BTreeMap::new(),
        &[],
        None,
        frame_limit_bytes,
    )
    .is_ok()
}

fn opt_u64_value(value: Option<u64>) -> Result<Value, Refusal> {
    match value {
        None => Ok(Value::Null),
        Some(n) => i64::try_from(n).map(Value::Int).map_err(|_| Refusal::BadRequest),
    }
}

/// Computes the PR-158 request fingerprint for a library run, covering every non-secret field member for
/// member and excluding secret values (TM-50).
fn fingerprint_library_run(
    req: &RunLibraryScriptRequest,
    public_env: &BTreeMap<String, String>,
    secret_env: &[String],
) -> Result<[u8; 32], Refusal> {
    let devices = Value::Array(req.device_ids.iter().map(|id| Value::Str(id.as_str().to_owned())).collect());
    let public_params = Value::Object(
        public_env
            .iter()
            .filter(|(k, _)| req.parameters.contains_key(*k))
            .map(|(k, v)| (k.clone(), Value::Str(v.clone())))
            .collect(),
    );
    let secret_names = Value::Array(
        secret_env.iter().filter(|k| req.parameters.contains_key(*k)).map(|k| Value::Str(k.clone())).collect(),
    );
    let payload = Value::Object(BTreeMap::from([
        ("device_ids".to_owned(), devices),
        ("expires_in_s".to_owned(), opt_u64_value(req.expires_in_s)?),
        ("kind".to_owned(), Value::Str("library".to_owned())),
        ("library".to_owned(), Value::Str(library_str(req.library).to_owned())),
        ("output_cap_bytes".to_owned(), opt_u64_value(req.output_cap_bytes.map(u64::from))?),
        ("public_parameters".to_owned(), public_params),
        ("script_version_id".to_owned(), Value::Str(req.script_version_id.as_str().to_owned())),
        ("secret_parameter_names".to_owned(), secret_names),
        ("timeout_s".to_owned(), opt_u64_value(req.timeout_s.map(u64::from))?),
    ]));
    Ok(sha256(&json::to_canonical(&payload)))
}

/// Computes the PR-158 request fingerprint for an ad-hoc run, excluding secret values (TM-50).
fn fingerprint_ad_hoc_run(
    req: &RunAdHocScriptRequest,
    public_env: &BTreeMap<String, String>,
    secret_env: &[String],
    stdin_bytes: Option<&[u8]>,
) -> Result<[u8; 32], Refusal> {
    let devices = Value::Array(req.device_ids.iter().map(|id| Value::Str(id.as_str().to_owned())).collect());
    let args = Value::Array(req.args.iter().cloned().map(Value::Str).collect());
    let env_val = Value::Object(public_env.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect());
    let secret_names = Value::Array(secret_env.iter().cloned().map(Value::Str).collect());
    let stdin_hash = stdin_bytes.map_or(Value::Null, |raw| Value::Str(hex_encode(&sha256(raw))));
    let payload = Value::Object(BTreeMap::from([
        ("args".to_owned(), args),
        ("body_sha256".to_owned(), Value::Str(hex_encode(&sha256(req.body.as_bytes())))),
        ("device_ids".to_owned(), devices),
        ("expires_in_s".to_owned(), opt_u64_value(req.expires_in_s)?),
        ("interpreter".to_owned(), Value::Str(interpreter_str(req.interpreter).to_owned())),
        ("kind".to_owned(), Value::Str("ad_hoc".to_owned())),
        ("output_cap_bytes".to_owned(), Value::Int(i64::from(req.output_cap_bytes))),
        ("public_env".to_owned(), env_val),
        ("secret_env".to_owned(), secret_names),
        ("stdin_sha256".to_owned(), stdin_hash),
        ("timeout_s".to_owned(), Value::Int(i64::from(req.timeout_s))),
    ]));
    Ok(sha256(&json::to_canonical(&payload)))
}

/// Determines whether a technician could have started `job`: must reference a tenant or global script
/// version that is approved for technicians (MT-70, MT-88).
pub(crate) async fn technician_could_start_job(tx: &mut TenantTx, job: &JobRecord) -> Result<bool, ownrmm_db::Error> {
    // MT-198, MT-262: whoever may decide about an update may ask for one, and a technician may restart a PC (MT-69).
    if job.updates.is_some() || job.away_sessions.is_some() {
        return Ok(true);
    }
    if let Some(version_id) = &job.tenant_script_version {
        return Ok(tx.tenant_script_version(version_id).await?.is_some_and(|v| v.approved_for_technicians));
    }
    if let Some(version_id) = &job.global_script_version {
        return Ok(tx.global_script_version(version_id).await?.is_some_and(|v| v.approved_for_technicians));
    }
    Ok(false)
}

/// `POST /api/v1/tenants/{tenant_id}/jobs`: runs a pinned version from the tenant or global script library
/// on one or more devices of this tenant (`MT-70`, `MT-71`, `MT-91`, `MT-95`, `MT-99`, `PR-135`, `PR-144`,
/// `PR-150`, `PR-158`).
pub async fn run_library(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_run_library(&state.0, granted, request_body).await)
}

async fn try_run_library(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: RunLibraryScriptRequest = respond::read_json(request_body, JOB_REQUEST_BYTES).await?;
    let plan = plan_library_run(state, &cleared, &request, RunSecrets::Given, None).await?;
    let jobs = queue_run(state, plan, None, || ()).await?;
    Ok(respond::body(StatusCode::CREATED, &CreatedJobs { request_id: request.request_id, jobs }))
}

/// What a library run says about its secret parameters.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum RunSecrets {
    /// Their values are among the request's parameters.
    Given,
    /// Their values are typed into the signing tool later, and the request may hold none (`SI-48`).
    Later,
}

/// Where the text of a run comes from.
pub(crate) enum RunSource {
    /// A version of a library.
    Library { library: ScriptLibrary, version_id: Id, script_id: Id, number: u32 },
    /// The request itself.
    AdHoc,
}

/// A run that was judged under its locks, which it still holds, and has made nothing yet.
pub(crate) struct RunPlan {
    pub(crate) change: Change<TenantTx>,
    actor: Id,
    tenant_id: Id,
    request_id: Id,
    device_ids: Vec<Id>,
    fingerprint: [u8; 32],
    devices: Vec<LockedRunDevice>,
    source: RunSource,
    pub(crate) interpreter: Interpreter,
    pub(crate) body: String,
    /// Worked out once, for however many devices.
    body_sha256: [u8; 32],
    pub(crate) args: Vec<String>,
    pub(crate) stdin: Option<Vec<u8>>,
    /// The parameters that a library's version declares.
    pub(crate) declared: Vec<ScriptParameter>,
    /// Their values. Without the secret ones for [`RunSecrets::Later`]. Wiped on drop (`TM-50`).
    pub(crate) resolved: ZeroizingResolved,
    /// The secrets that the signing tool has to ask for, in the order of their names.
    pub(crate) asked: Vec<SecretAsked>,
    pub(crate) timeout_s: u32,
    pub(crate) output_cap_bytes: u32,
    pub(crate) expires_ms: u64,
}

/// The secrets that a run will have at least, for the bounds: the ones whose values are here, or, when they come later, the
/// ones that have to come, each with the shortest value there is. So a run that could never be made is not signed first.
fn secrets_at_least(
    secrets: RunSecrets,
    given: &BTreeMap<String, String>,
    asked: &[SecretAsked],
) -> BTreeMap<String, String> {
    match secrets {
        RunSecrets::Given => given.clone(),
        RunSecrets::Later => {
            asked.iter().filter(|secret| secret.required).map(|secret| (secret.name.clone(), "x".to_owned())).collect()
        }
    }
}

/// The end of a run: `signed_end_ms` for one that has its signatures, and otherwise what was asked for.
fn run_ends_ms(now_ms: u64, life_ms: u64, signed_end_ms: Option<u64>) -> Result<u64, Refusal> {
    match signed_end_ms {
        None => now_ms.checked_add(life_ms).ok_or(Refusal::BadRequest),
        Some(end_ms) if end_ms > now_ms => Ok(end_ms),
        Some(_) => Err(Refusal::Signing(SigningProblem::Stale)),
    }
}

/// What a frame to the agent may hold beside a statement and its salt (`PR-203`, item 5).
fn frame_for_offer(state: &Shared, secrets: RunSecrets, signed_end_ms: Option<u64>) -> usize {
    let will_be_signed = secrets == RunSecrets::Later || signed_end_ms.is_some();
    state.bounds.channel_frame_bytes_to_agent.saturating_sub(if will_be_signed { SIGNED_OFFER_BYTES } else { 0 })
}

/// Refuses a run for a device that is not there, was archived, or has lost its agent.
fn check_run_devices(locked: &[LockedRunDevice], wanted: usize) -> Result<(), Refusal> {
    if locked.len() != wanted {
        return Err(Refusal::NotFound);
    }
    if locked.iter().any(|dev| dev.revoked) {
        return Err(Refusal::Conflict);
    }
    if locked.iter().any(|dev| dev.agent_removed) {
        return Err(Refusal::DeviceAgentRemoved);
    }
    Ok(())
}

/// Judges a run of a library version under every lock that it needs (`MT-70`, `MT-71`, `MT-95`, `MT-99`). `POST /jobs`,
/// a signing request that is prepared and one that is run all go through here (`MT-164`). `signed_end_ms` is the end
/// that was signed, for a run that has its signatures.
pub(crate) async fn plan_library_run(
    state: &Shared,
    cleared: &Cleared,
    request: &RunLibraryScriptRequest,
    secrets: RunSecrets,
    signed_end_ms: Option<u64>,
) -> Result<RunPlan, Refusal> {
    validate_device_ids(&request.device_ids, state.bounds.job_devices_max)?;
    if let Some(timeout_s) = request.timeout_s
        && !(1..=86_400).contains(&timeout_s)
    {
        return Err(Refusal::BadRequest);
    }
    if let Some(cap) = request.output_cap_bytes
        && u64::from(cap) > OUTPUT_CAP_BYTES
    {
        return Err(Refusal::BadRequest);
    }
    let expiry_delta_ms = resolve_expiry_ms(request.expires_in_s, state)?;

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    // Place 11: lock target devices exclusively in ascending ID order before place 13 version lock (MT-95, MT-99).
    let locked_devices = change.tx.lock_devices_for_run(&request.device_ids).await.map_err(failed)?;

    // Place 13: lock script version exclusively and read live approval + parent archive status (MT-99).
    let version = match request.library {
        ScriptLibrary::Tenant => {
            change.tx.lock_tenant_script_version(&request.script_version_id).await.map_err(failed)?
        }
        ScriptLibrary::Global => {
            change.tx.lock_global_script_version(&request.script_version_id).await.map_err(failed)?
        }
    }
    .ok_or(Refusal::NotFound)?;

    // MT-71, MT-99: an unapproved library version is judged by `Action::RunAdHocScript` (refusing technicians
    // with `403 permission_denied` and requiring fresh step-up from admins, rechecked again at commit).
    // Checked BEFORE `enqueue_job_request` and before device/archive conflicts so an unapproved version never
    // leaks device/archive state or succeeds on repeat after approval withdrawal (PR-158).
    if !version.approved_for_technicians {
        change.rejudge(Action::RunAdHocScript, Facts::none(), state)?;
    }

    check_run_devices(&locked_devices, request.device_ids.len())?;
    if version.script_archived_ms.is_some() {
        return Err(Refusal::Conflict);
    }

    // Verify every target device's OS family matches the version's allowed OS families and interpreter.
    let mut target_includes_windows = false;
    for dev in &locked_devices {
        let Some(os) = dev.os_family else {
            return Err(Refusal::BadRequest);
        };
        if !version.os_families.contains(&os) || !interpreter_supports_os(version.interpreter, os) {
            return Err(Refusal::BadRequest);
        }
        if os == OsFamily::Windows {
            target_includes_windows = true;
        }
    }

    let declared = parse_stored_parameters(&version.parameters)?;
    let resolved = ZeroizingResolved::new(
        match secrets {
            RunSecrets::Given => resolve_library_parameters(&declared, &request.parameters, target_includes_windows),
            // Without the secret ones a value for one of them is a parameter that nobody declared, and is refused.
            RunSecrets::Later => {
                let public: Vec<ScriptParameter> = declared.iter().filter(|param| !param.secret).cloned().collect();
                resolve_library_parameters(&public, &request.parameters, target_includes_windows)
            }
        }
        .map_err(|_| Refusal::BadRequest)?,
    );

    let timeout_s = request.timeout_s.unwrap_or(version.timeout_s);
    let output_cap_bytes = request.output_cap_bytes.unwrap_or(version.output_cap_bytes);
    if !(1..=86_400).contains(&timeout_s) || u64::from(output_cap_bytes) > OUTPUT_CAP_BYTES {
        return Err(Refusal::BadRequest);
    }
    let expires_ms = run_ends_ms(now_ms, expiry_delta_ms, signed_end_ms)?;

    // Reject oversized secret payloads (3x canonical escape expansion) with 400 before sealing, and check wire
    // & MT-91 audit bounds once for the batch (every UUID is identically 36 ASCII bytes).
    if !secret_env_fits_sealed_bound(&resolved.secret_values) {
        return Err(Refusal::BadRequest);
    }
    let mut asked: Vec<SecretAsked> = declared
        .iter()
        .filter(|parameter| parameter.secret)
        .map(|parameter| SecretAsked { name: parameter.name.clone(), required: parameter.required })
        .collect();
    asked.sort_by(|a, b| a.name.cmp(&b.name));
    let at_least = ZeroizingSecretMap(secrets_at_least(secrets, &resolved.secret_values, &asked));
    let names: Vec<String> = at_least.0.keys().cloned().collect();
    verify_offer_wire_bounds(
        now_ms,
        expires_ms,
        timeout_s,
        output_cap_bytes,
        version.interpreter,
        &version.body,
        &[],
        &resolved.public_env,
        &at_least.0,
        &names,
        None,
        frame_for_offer(state, secrets, signed_end_ms),
    )?;
    let fingerprint = fingerprint_library_run(request, &resolved.public_env, &resolved.secret_env)?;
    let plan = RunPlan {
        fingerprint,
        request_id: request.request_id.clone(),
        device_ids: request.device_ids.clone(),
        source: RunSource::Library {
            library: request.library,
            version_id: version.id,
            script_id: version.script_id,
            number: version.version,
        },
        interpreter: version.interpreter,
        body: version.body,
        body_sha256: version.body_sha256,
        args: Vec::new(),
        stdin: None,
        change,
        actor,
        tenant_id,
        devices: locked_devices,
        declared,
        resolved,
        asked,
        timeout_s,
        output_cap_bytes,
        expires_ms,
    };
    plan.check_audit(&names, secrets, signed_end_ms)?;
    Ok(plan)
}

/// Judges the run of a one-off script (`MT-70`, `MT-71`; `D-14`, `PR-71`, `PR-135`, `PR-144`, `PR-150`): for
/// `POST /jobs/ad-hoc`, for a signing request that is prepared and for one that is run (`MT-168`). With
/// [`RunSecrets::Later`] the request names its secrets and has no value for any of them.
pub(crate) async fn plan_ad_hoc_run(
    state: &Shared,
    cleared: &Cleared,
    request: &RunAdHocScriptRequest,
    secrets: RunSecrets,
    signed_end_ms: Option<u64>,
) -> Result<RunPlan, Refusal> {
    validate_device_ids(&request.device_ids, state.bounds.job_devices_max)?;
    if request.body.len() > SCRIPT_BODY_BYTES || request.body.contains('\0') {
        return Err(Refusal::BadRequest);
    }
    if !(1..=86_400).contains(&request.timeout_s) || u64::from(request.output_cap_bytes) > OUTPUT_CAP_BYTES {
        return Err(Refusal::BadRequest);
    }
    let expiry_delta_ms = resolve_expiry_ms(request.expires_in_s, state)?;

    // Validate PR-71 args.
    if request.args.len() > 64
        || request.args.iter().any(|arg| arg.len() > 4096 || arg.contains('\0'))
        || request.args.iter().map(String::len).sum::<usize>() > 16_384
    {
        return Err(Refusal::BadRequest);
    }
    // PR-71, PR-150: every name, those of the secrets included, and every value that is there. PR-144: the secret names
    // are distinct. They are in `env` when their values are given, and none of them is when they come later.
    let secret_set: BTreeSet<&String> = request.secret_env.iter().collect();
    let names: BTreeSet<&String> = request.env.keys().chain(&request.secret_env).collect();
    let given = secrets == RunSecrets::Given;
    if secret_set.len() != request.secret_env.len()
        || secret_set.iter().any(|name| request.env.contains_key(*name) != given)
        || names.len() > 64
        || names.iter().any(|name| !is_valid_env_name(name) || is_reserved_env_name(name))
        || request.env.values().any(|value| value.len() > 4096 || value.contains('\0'))
    {
        return Err(Refusal::BadRequest);
    }
    let collide = has_case_insensitive_env_collision(names.iter().map(|name| name.as_str()));
    let (secret_values, public_env): (BTreeMap<_, _>, BTreeMap<_, _>) = request
        .env
        .iter()
        .map(|(name, value)| (name.clone(), value.clone()))
        .partition(|(name, _)| secret_set.contains(name));
    let resolved = ZeroizingResolved::new(ResolvedParameters {
        secret_env: secret_values.keys().cloned().collect(),
        public_env,
        secret_values,
    });

    // Validate optional stdin (unpadded base64url, <= 65,536 decoded bytes, PR-71).
    let stdin = match request.stdin.as_deref() {
        None => None,
        Some(encoded) => Some(b64_decode(encoded, SCRIPT_STDIN_BYTES).map_err(|_| Refusal::BadRequest)?),
    };

    // PR-135: Windows interpreters never accept positional args or case-colliding env names.
    if matches!(request.interpreter, Interpreter::Powershell | Interpreter::Cmd)
        && (!request.args.is_empty() || collide)
    {
        return Err(Refusal::BadRequest);
    }

    // Reject oversized secret payloads (3x canonical escape expansion) and oversized wire offers BEFORE taking DB locks.
    if !secret_env_fits_sealed_bound(&resolved.secret_values) {
        return Err(Refusal::BadRequest);
    }
    // Whoever names a secret needs it: there is no declaration that could say otherwise.
    let asked: Vec<SecretAsked> =
        secret_set.iter().map(|name| SecretAsked { name: (*name).clone(), required: true }).collect();
    let at_least = ZeroizingSecretMap(secrets_at_least(secrets, &resolved.secret_values, &asked));
    let names: Vec<String> = at_least.0.keys().cloned().collect();
    let max_ms = u64::try_from(MAX_INT).unwrap_or(u64::MAX);
    verify_offer_wire_bounds(
        max_ms.saturating_sub(JOB_LIFE_MS),
        max_ms,
        request.timeout_s,
        request.output_cap_bytes,
        request.interpreter,
        &request.body,
        &request.args,
        &resolved.public_env,
        &at_least.0,
        &names,
        stdin.as_deref(),
        frame_for_offer(state, secrets, signed_end_ms),
    )?;
    let fingerprint = fingerprint_ad_hoc_run(request, &resolved.public_env, &resolved.secret_env, stdin.as_deref())?;

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    // MT-168: the route that runs a signed request is behind the row for library runs. This one decides.
    change.rejudge(Action::RunAdHocScript, Facts::none(), state)?;

    // Place 11: lock target devices exclusively in ascending ID order (MT-95).
    let devices = change.tx.lock_devices_for_run(&request.device_ids).await.map_err(failed)?;
    check_run_devices(&devices, request.device_ids.len())?;
    for dev in &devices {
        let Some(os) = dev.os_family else {
            return Err(Refusal::BadRequest);
        };
        if !interpreter_supports_os(request.interpreter, os) || (os == OsFamily::Windows && collide) {
            return Err(Refusal::BadRequest);
        }
    }

    let expires_ms = run_ends_ms(change.now_ms, expiry_delta_ms, signed_end_ms)?;
    let plan = RunPlan {
        change,
        actor,
        tenant_id,
        request_id: request.request_id.clone(),
        device_ids: request.device_ids.clone(),
        fingerprint,
        devices,
        source: RunSource::AdHoc,
        interpreter: request.interpreter,
        body: request.body.clone(),
        body_sha256: sha256(request.body.as_bytes()),
        args: request.args.clone(),
        stdin,
        declared: Vec::new(),
        resolved,
        asked,
        timeout_s: request.timeout_s,
        output_cap_bytes: request.output_cap_bytes,
        expires_ms,
    };
    plan.check_audit(&names, secrets, signed_end_ms)?;
    Ok(plan)
}

impl RunPlan {
    /// Whether the audit entries of these jobs fit (MT-91), with at least these secrets.
    fn check_audit(&self, names: &[String], secrets: RunSecrets, signed_end_ms: Option<u64>) -> Result<(), Refusal> {
        let will_be_signed = secrets == RunSecrets::Later || signed_end_ms.is_some();
        let device_id = &self.devices.first().ok_or(Refusal::BadRequest)?.id;
        let mut sample =
            self.audit(Id::from_bytes([0; 16]), device_id, will_be_signed.then_some("0000000000000000"))?;
        sample.detail.insert("secret_env".to_owned(), Value::Array(names.iter().cloned().map(Value::Str).collect()));
        verify_job_audit_bounds(&self.tenant_id, device_id, &self.args, &self.resolved.public_env, names, &sample)
    }

    /// The `job.create` entry of one job. `signed_by` is the `key_id` of the key that signed it (`SI-51`, item 3).
    fn audit(&self, job_id: Id, device_id: &Id, signed_by: Option<&str>) -> Result<AuditRecord, Refusal> {
        let resolved = &self.resolved;
        let env = resolved.public_env.iter().map(|(k, v)| (k.clone(), Value::Str(v.clone()))).collect();
        let secret_env = resolved.secret_env.iter().cloned().map(Value::Str).collect();
        let expires_ms = i64::try_from(self.expires_ms).map_err(|_| Refusal::BadRequest)?;
        let mut detail = BTreeMap::from([
            ("args".to_owned(), Value::Array(self.args.iter().cloned().map(Value::Str).collect())),
            ("body_sha256".to_owned(), Value::Str(hex_encode(&self.body_sha256))),
            ("device_id".to_owned(), Value::Str(device_id.as_str().to_owned())),
            ("env".to_owned(), Value::Object(env)),
            ("expires_ms".to_owned(), Value::Int(expires_ms)),
            ("interpreter".to_owned(), Value::Str(interpreter_str(self.interpreter).to_owned())),
            ("output_cap_bytes".to_owned(), Value::Int(i64::from(self.output_cap_bytes))),
            ("request_id".to_owned(), Value::Str(self.request_id.as_str().to_owned())),
            ("secret_env".to_owned(), Value::Array(secret_env)),
            ("timeout_s".to_owned(), Value::Int(i64::from(self.timeout_s))),
        ]);
        match &self.source {
            RunSource::AdHoc => {
                detail.insert("ad_hoc".to_owned(), Value::Bool(true));
            }
            RunSource::Library { library, version_id, script_id, number } => detail.extend([
                ("library".to_owned(), Value::Str(library_str(*library).to_owned())),
                ("script_id".to_owned(), Value::Str(script_id.as_str().to_owned())),
                ("script_version".to_owned(), Value::Int(i64::from(*number))),
                ("script_version_id".to_owned(), Value::Str(version_id.as_str().to_owned())),
            ]),
        }
        if let Some(key_id) = signed_by {
            detail.insert("signed_by".to_owned(), Value::Str(key_id.to_owned()));
        }
        Ok(AuditRecord {
            time_ms: self.change.now_ms,
            actor: AuditActor::Operator(self.actor.clone()),
            action: "job.create".to_owned(),
            target: Some(("job".to_owned(), Some(job_id))),
            detail,
        })
    }

    /// The script that a PC would be offered for each of these jobs, secrets included.
    fn script(&self) -> ZeroizingScript {
        let mut script = Script::new(self.interpreter, self.body.clone());
        script.args.clone_from(&self.args);
        script.stdin = self.stdin.clone().map(Bytes);
        script.env.clone_from(&self.resolved.public_env);
        script.env.extend(self.resolved.secret_values.iter().map(|(name, value)| (name.clone(), value.clone())));
        script.secret_env.clone_from(&self.resolved.secret_env);
        ZeroizingScript(script)
    }
}

/// Makes the jobs of a plan and commits them, or finds the ones that the same request made before (PR-158). With
/// `signed`, each job takes the identifier that was signed for its device, is compared once more with what was signed
/// (`MT-164`, item 5), and is stored with its statement. `on_commit` runs in the commit's own step, so it runs whenever
/// the jobs are made, also for a client that has gone by then.
pub(crate) async fn queue_run(
    state: &Shared,
    mut plan: RunPlan,
    signed: Option<&[AcceptedStatement]>,
    on_commit: impl FnOnce() + Send + 'static,
) -> Result<Vec<JobSummary>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let stale = Refusal::Signing(SigningProblem::Stale);
    let fingerprint = plan.fingerprint;
    let now_ms = plan.change.now_ms;

    // Short-circuit PR-158 replay or conflict before cloning bodies or sealing per-device secrets.
    let existing = plan
        .change
        .tx
        .find_job_request(&plan.actor, &plan.request_id, fingerprint, &plan.device_ids)
        .await
        .map_err(failed)?;
    let job_ids = match existing {
        Some(EnqueueRequestOutcome::Conflict) => return Err(Refusal::Conflict),
        Some(EnqueueRequestOutcome::Duplicate(ids)) => ids,
        Some(EnqueueRequestOutcome::Created(_) | EnqueueRequestOutcome::SignatureRequired) => {
            return Err(Refusal::Internal);
        }
        None => {
            let mut new_jobs = Vec::with_capacity(plan.devices.len());
            let mut audit_records = Vec::with_capacity(plan.devices.len());
            let mut signatures = JobSignatures::new();
            let script = plan.script();
            // The hash of the script's text is worked out once, for however many devices.
            let action = match signed.and_then(<[AcceptedStatement]>::first) {
                None => None,
                Some(one) => Some(
                    SignedAction::of(&script.0, plan.timeout_s, u64::from(plan.output_cap_bytes), one.salt.as_ref())
                        .map_err(|_| stale)?,
                ),
            };
            for dev in &plan.devices {
                let accepted = match signed {
                    None => None,
                    Some(accepted) => {
                        Some(accepted.iter().find(|one| one.statement.target.device_id == dev.id).ok_or(stale)?)
                    }
                };
                let job_id = match accepted {
                    None => new_id().map_err(|_| Refusal::Internal)?,
                    Some(accepted) => accepted.statement.statement_id.clone(),
                };
                let sealed = if plan.resolved.secret_values.is_empty() {
                    None
                } else {
                    let nonce: [u8; 24] = random_bytes().map_err(|_| Refusal::Internal)?;
                    Some(
                        seal_job_secret_env(&state.sealing_keys, &job_id, nonce, &plan.resolved.secret_values)
                            .map_err(|_| Refusal::Internal)?,
                    )
                };
                if let (Some(accepted), Some(action)) = (accepted, &action) {
                    accepted.covers(plan.expires_ms, &script.0, action).map_err(|_| stale)?;
                    signatures.insert(job_id.clone(), job_signature(state, &job_id, accepted)?);
                }
                let (tenant_script_version, global_script_version) = match &plan.source {
                    RunSource::Library { library: ScriptLibrary::Tenant, version_id, .. } => {
                        (Some(version_id.clone()), None)
                    }
                    RunSource::Library { library: ScriptLibrary::Global, version_id, .. } => {
                        (None, Some(version_id.clone()))
                    }
                    RunSource::AdHoc => (None, None),
                };
                new_jobs.push(NewJob {
                    id: job_id.clone(),
                    device: dev.id.clone(),
                    author: plan.actor.clone(),
                    tenant_script_version,
                    global_script_version,
                    interpreter: plan.interpreter,
                    body: plan.body.clone(),
                    args: plan.args.clone(),
                    env: plan.resolved.public_env.clone(),
                    stdin: plan.stdin.clone(),
                    secret_env: plan.resolved.secret_env.clone(),
                    secret_env_sealed: sealed,
                    timeout_s: plan.timeout_s,
                    output_cap_bytes: plan.output_cap_bytes,
                    created_ms: now_ms,
                    expires_ms: plan.expires_ms,
                    request_id: Some(plan.request_id.clone()),
                    request_fingerprint: Some(fingerprint),
                });
                let signed_by = accepted.map(|accepted| accepted.envelope.key_id.as_str());
                audit_records.push(plan.audit(job_id, &dev.id, signed_by)?);
            }

            let outcome = match plan
                .change
                .tx
                .enqueue_signed_job_request(
                    &plan.actor,
                    &plan.request_id,
                    fingerprint,
                    &new_jobs,
                    signed.is_some().then_some(&signatures),
                )
                .await
            {
                Ok(outcome) => outcome,
                Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Check) => {
                    return Err(Refusal::BadRequest);
                }
                Err(error) => return Err(failed(error)),
            };
            match outcome {
                EnqueueRequestOutcome::Conflict => return Err(Refusal::Conflict),
                EnqueueRequestOutcome::SignatureRequired => {
                    return Err(Refusal::Signing(SigningProblem::Required));
                }
                EnqueueRequestOutcome::Duplicate(ids) => ids,
                EnqueueRequestOutcome::Created(ids) => {
                    for record in audit_records {
                        plan.change.tx.audit(record);
                    }
                    ids
                }
            }
        }
    };

    let records = plan.change.tx.job_records_by_ids(&job_ids).await.map_err(failed)?;
    let signers = Signers::read(state, &mut plan.change.tx).await?;
    plan.change.commit_then(state, on_commit).await?;
    Ok(records.iter().map(|rec| job_summary(rec, &signers)).collect())
}

/// What is stored beside a signed job: the statement's envelope, its key ID, and its salt, sealed (`SI-51`, `MT-279`).
fn job_signature(state: &Shared, job_id: &Id, accepted: &AcceptedStatement) -> Result<SealedSignature, Refusal> {
    let salt_sealed = match &accepted.salt {
        None => None,
        Some(salt) => {
            let nonce: [u8; 24] = random_bytes().map_err(|_| Refusal::Internal)?;
            Some(seal_statement_salt(&state.sealing_keys, job_id, nonce, &salt.0.0).map_err(|_| Refusal::Internal)?)
        }
    };
    let statement = serde_json::to_string(&accepted.envelope).map_err(|_| Refusal::Internal)?;
    Ok(SealedSignature { signed_key_id: accepted.envelope.key_id.clone(), statement, salt_sealed })
}

/// `POST /api/v1/tenants/{tenant_id}/jobs/ad-hoc`: runs an ad-hoc script on one or more devices of this
/// tenant (`Action::RunAdHocScript`, `super_admin` and `tenant_admin`, always requiring fresh step-up,
/// D-14, PR-135, PR-144, PR-150, PR-158, MT-91).
pub async fn run_ad_hoc(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_run_ad_hoc(&state.0, granted, request_body).await)
}

async fn try_run_ad_hoc(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: RunAdHocScriptRequest = respond::read_json(request_body, JOB_REQUEST_BYTES).await?;
    let plan = plan_ad_hoc_run(state, &cleared, &request, RunSecrets::Given, None).await?;
    let jobs = queue_run(state, plan, None, || ()).await?;
    Ok(respond::body(StatusCode::CREATED, &CreatedJobs { request_id: request.request_id, jobs }))
}

#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ListQuery {
    device_id: Option<Id>,
    after: Option<Id>,
}

fn parse_list_query(query: Option<&str>) -> Result<ListQuery, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(ListQuery::default());
    };
    let mut parsed = ListQuery::default();
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "device_id" => {
                if parsed.device_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.device_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.after = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// `GET /api/v1/tenants/{tenant_id}/jobs`: paginated list of jobs in this tenant ordered newest first
/// (`Action::SeeJobs`, any role in the tenant; never exposes secrets or output bytes, MT-88).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.jobs_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.jobs_page(query.device_id.as_ref(), query.after.as_ref(), page).await.map_err(failed)?;
    let signers = Signers::read(state, &mut reading.tx).await?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<JobSummary> = found.iter().map(|rec| job_summary(rec, &signers)).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}`: full non-secret metadata for one job of this tenant
/// (`Action::SeeJobs`, any role in the tenant; never exposes secret values or script output, MT-88, TM-50).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let job_id = named(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.job_record(&job_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let signers = Signers::read(state, &mut reading.tx).await?;
    let begun = match &found.update_results {
        Some(answers) => reading.tx.begun_outcomes(&found.device, answers).await.map_err(failed)?,
        None => BTreeMap::new(),
    };
    let mut shown = job_info(found, &signers);
    for update in shown.summary.updates.iter_mut().flatten() {
        let name = UpdateIdentity::new(update.update_id.clone(), update.revision).ok();
        update.outcome = name.and_then(|name| begun.get(&name)).map(|outcome| JobUpdateOutcome {
            operation: outcome.operation,
            state: outcome.state,
            hresult: outcome.hresult,
            changed_ms: outcome.changed_ms,
        });
    }
    Ok(respond::body(StatusCode::OK, &shown))
}

/// `POST /api/v1/tenants/{tenant_id}/jobs/{job_id}/cancel`: cancels a job (`Action::CancelJob`, PR-82,
/// PR-148, PR-156). Technicians may cancel only jobs they could have started (approved library versions).
pub async fn cancel(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_cancel(&state.0, granted, &parameters, request_body).await)
}

async fn try_cancel(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let job_id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    // Fast-fail for immutable ad-hoc jobs before taking Place 11/12 locks; for library jobs, verify live
    // approval under an exclusive Place 13 lock AFTER Place 11/12 (`cancel_job`) and BEFORE Place 14 (`commit`)
    // so concurrent approval withdrawal cannot race with technician cancellation (MT-95, MT-99).
    let technician_version_ref = if change.role() == Role::Technician {
        let existing = change.tx.job_record(&job_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
        match (existing.tenant_script_version, existing.global_script_version) {
            (Some(vid), None) => Some((ScriptLibrary::Tenant, vid)),
            (None, Some(vid)) => Some((ScriptLibrary::Global, vid)),
            (None, None) if existing.updates.is_some() || existing.away_sessions.is_some() => None,
            _ => return Err(Refusal::PermissionDenied),
        }
    } else {
        None
    };

    let outcome = change.tx.cancel_job(&job_id, &actor, now_ms).await.map_err(failed)?;
    let (cancel_owed, changed, slot_freed) = match outcome {
        CancelJobOutcome::NotFound => return Err(Refusal::NotFound),
        CancelJobOutcome::AlreadyFinal { .. } => (false, false, false),
        CancelJobOutcome::AlreadyRequested { cancel_owed, .. } => (cancel_owed, false, false),
        CancelJobOutcome::CancelledBeforeGrant { cancel_owed, .. } => (cancel_owed, true, cancel_owed),
        CancelJobOutcome::CancelRequestedAfterGrant { .. } => (true, true, false),
    };

    // Place 13: lock script version exclusively and confirm it is still approved for technicians before commit.
    // Dropping `change` on `Err(PermissionDenied)` rolls back `cancel_job` and its queued audit entry.
    if let Some((lib, version_id)) = technician_version_ref {
        let version = match lib {
            ScriptLibrary::Tenant => change.tx.lock_tenant_script_version(&version_id).await.map_err(failed)?,
            ScriptLibrary::Global => change.tx.lock_global_script_version(&version_id).await.map_err(failed)?,
        };
        if !version.is_some_and(|v| v.approved_for_technicians) {
            return Err(Refusal::PermissionDenied);
        }
    }

    let updated = change.tx.job_record(&job_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let signers = Signers::read(state, &mut change.tx).await?;
    let channels = state.channels.clone();
    let output_hub = state.output_hub.clone();
    let tenant_for_stream = cleared.scope()?.tenant().clone();
    let device_for_wire = updated.device.clone();
    let job_for_wire = updated.id.clone();
    let expires_ms = updated.expires_ms;
    let received = updated.output_kept_bytes;
    let now_final = updated.state.is_final();
    change
        .commit_then(state, move || {
            // PR-156 item 4: send owed `job.cancel` followed by its reminder in the commit step if the
            // device is connected; non-blocking and guaranteed to run even if the HTTP client drops mid-commit.
            if cancel_owed {
                let _ = channels
                    .send_frame(&device_for_wire, ServerFrame::JobCancel(JobRef { job_id: job_for_wire.clone() }));
                let _ = channels.send_frame(
                    &device_for_wire,
                    ServerFrame::JobOffer(JobOffer::Reminder(Reminder {
                        job_id: job_for_wire.clone(),
                        expires_ms,
                        received,
                    })),
                );
            }
            // PR-156 item 1 / PR-145: cancelling a `sent`/`acknowledged` job before grant frees one
            // of the device's 4 slots immediately, so wake it for the next queued job (respecting any
            // active `busy` or `journal_full` backoff per PR-76/PR-145).
            if slot_freed {
                let _ = channels.wake_device(&device_for_wire);
            }
            if now_final {
                output_hub.notify_job_ended(&tenant_for_stream, &job_for_wire);
            }
        })
        .await?;
    Ok(respond::body(StatusCode::OK, &CancelJobResponse { job: job_info(updated, &signers), cancel_owed, changed }))
}

pub(crate) fn parse_from_offset(query: Option<&str>) -> Result<u64, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(0);
    };
    let raw = query.strip_prefix("from_offset=").ok_or(Refusal::BadRequest)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::BadRequest);
    }
    let offset: u64 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if offset > OUTPUT_CAP_BYTES {
        return Err(Refusal::BadRequest);
    }
    Ok(offset)
}

/// `GET /api/v1/tenants/{tenant_id}/jobs/{job_id}/output`: reads stored output chunks starting at
/// `?from_offset=<u64>` (`Action::ReadJobOutput`, MT-88, PR-90). Refuses `auditor` (`403`), and refuses
/// `technician` (`403`) unless a technician could have started the job (`Condition::JobATechnicianCouldStart`).
pub async fn output(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_output(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_output(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let job_id = named(parameters)?;
    let from_offset = parse_from_offset(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.job_output_page;
    let mut reading = granted.begin_tenant_read(state).await?;
    let job = reading.tx.job_record(&job_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let facts = if reading.role == Role::Technician {
        if technician_could_start_job(&mut reading.tx, &job).await.map_err(failed)? {
            Facts::none().holds(Condition::JobATechnicianCouldStart)
        } else {
            Facts::none()
        }
    } else {
        Facts::none()
    };
    reading.confirm(facts, state)?;
    let chunks = reading.tx.job_output(&job_id, from_offset, page).await.map_err(failed)?;
    let full = chunks.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_offset = chunks
        .last()
        .filter(|_| full)
        .and_then(|last| last.offset_bytes.checked_add(u64::try_from(last.data.len()).ok()?));
    let items: Vec<JobOutputPiece> = chunks.into_iter().map(job_output_piece).collect();
    Ok(respond::body(StatusCode::OK, &JobOutputPage { job_id, items, next_offset }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strict_jobs_and_output_query_parsers_reject_malformed_and_unknown_params() {
        let id = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        let parsed_id = Id::parse(id).expect("uuid");
        assert_eq!(parse_list_query(None), Ok(ListQuery::default()));
        assert_eq!(parse_list_query(Some("")), Ok(ListQuery::default()));
        assert_eq!(
            parse_list_query(Some(&format!("device_id={id}&after={id}"))),
            Ok(ListQuery { device_id: Some(parsed_id.clone()), after: Some(parsed_id) })
        );
        for bad in [
            "device_id=".to_owned(),
            "after=not-a-uuid".to_owned(),
            format!("device_id={id}&device_id={id}"),
            format!("after={id}&after={id}"),
            "unknown=1".to_owned(),
            "after".to_owned(),
        ] {
            assert_eq!(parse_list_query(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }

        assert_eq!(parse_from_offset(None), Ok(0));
        assert_eq!(parse_from_offset(Some("")), Ok(0));
        assert_eq!(parse_from_offset(Some("from_offset=0")), Ok(0));
        assert_eq!(parse_from_offset(Some("from_offset=262144")), Ok(262_144));
        for bad in
            ["from_offset=", "from_offset=-1", "from_offset=262145", "from_offset=+1", "offset=0", "from_offset=0&x=1"]
        {
            assert_eq!(parse_from_offset(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
