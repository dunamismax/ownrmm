//! Tenant and global script library API (`P1.4d`, `P1.4l`; MT-70, MT-71, MT-88, MT-95, MT-98, MT-99,
//! PR-71, PR-135, PR-144, PR-150).
//!
//! - Tenant library (`/api/v1/tenants/{tenant_id}/scripts`): creating scripts, adding versions, setting
//!   technician approval and archiving sit behind `Action::EditTenantLibrary` (`super_admin` and
//!   `tenant_admin`, step-up always, MT-71) and audit to the tenant chain. Reading sits behind
//!   `Action::ReadScriptText`: `super_admin` and `tenant_admin` see every version, `technician` sees only
//!   approved versions (`Condition::ScriptApprovedForTechnicians`), and `auditor` is refused (`403`).
//! - Global library (`/api/v1/scripts`): creating scripts, adding versions, setting technician approval
//!   and archiving sit behind `Action::EditGlobalLibraryAndPolicy` with `GlobalScriptOrWeakerPolicy`
//!   (`super_admin` alone, step-up always, MT-71) and audit to the platform chain (MT-45). Reading sits
//!   behind `Access::Session` and resolves the operator's effective `Action::ReadScriptText` role on one
//!   `REPEATABLE READ, READ ONLY` `PlatformTx` snapshot (`super_admin` ignores tenant roles per MT-66;
//!   non-`super_admin` resolves highest active tenant role via `app.x_operator_tenants`, MT-37):
//!   `super_admin` and `tenant_admin` see every version, `technician` sees only approved versions, and
//!   `auditor`-only or zero-active-tenant operators are refused (`403 permission_denied`).

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    ApprovalChange, AuditRecord, ErrorKind, Hold, NewScript, NewScriptVersion, OwedCancel, PlatformTx, Role,
    ScriptApprovalResult, ScriptRecord, ScriptVersionRecord,
};
use ownrmm_proto::api::{
    CreateScriptRequest, CreateScriptVersionRequest, CreatedScript, EmptyRequest, Interpreter, OsFamily, Page,
    ParameterType, SCRIPT_REQUEST_BYTES, SMALL_REQUEST_BYTES, ScriptInfo, ScriptLibrary, ScriptParameter,
    ScriptVersionInfo, SetScriptApprovalRequest, validate_script_os_families, validate_script_parameters,
};
use ownrmm_proto::audit::{AuditActor, AuditChain, AuditEntry};
use ownrmm_proto::channel::{Framed, ServerFrame};
use ownrmm_proto::encoding::{Id, b64_decode, b64_encode, hex_encode};
use ownrmm_proto::intent::SIGNED_OFFER_BYTES;
use ownrmm_proto::job::{FullOffer, JobOffer, JobRef, Reminder, Script};
use ownrmm_proto::json::{self, MAX_INT, Value};
use ownrmm_proto::limits::{EffectiveLimits, JOB_LIFE_MS, OUTPUT_CAP_BYTES, SCRIPT_BODY_BYTES};

use crate::access::Granted;
use crate::authz::{Action, Condition, Facts, Grant, Verdict, decide};
use crate::entropy::new_id;
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};
use crate::stream::StreamRevocation;
use crate::tenants::is_entity_name;

/// The name of the path parameter that names a script.
pub const SCRIPT_PARAMETER: &str = "script_id";

/// The name of the path parameter that names a script version.
pub const VERSION_PARAMETER: &str = "version_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named_script(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == SCRIPT_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn named_version(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == VERSION_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// Strict `?after=<cursor>` parser for script names: unpadded base64url of 1 to 128 UTF-8 bytes with no
/// control characters (matching `sites.rs`, MT-103).
fn after_of(query: Option<&str>) -> Result<Option<String>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    if cursor.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let bytes = b64_decode(cursor, 128).map_err(|_| Refusal::BadRequest)?;
    if bytes.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let name = String::from_utf8(bytes).map_err(|_| Refusal::BadRequest)?;
    if name.chars().any(char::is_control) {
        return Err(Refusal::BadRequest);
    }
    Ok(Some(name))
}

fn before_version_of(query: Option<&str>) -> Result<Option<u32>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    let raw = query.strip_prefix("before=").ok_or(Refusal::BadRequest)?;
    if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(Refusal::BadRequest);
    }
    let version: u32 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if version == 0 || i32::try_from(version).is_err() {
        return Err(Refusal::BadRequest);
    }
    Ok(Some(version))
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

const fn os_family_str(os: OsFamily) -> &'static str {
    match os {
        OsFamily::Windows => "windows",
        OsFamily::Macos => "macos",
        OsFamily::Linux => "linux",
    }
}

/// Decodes a stored parameter definition array from `ownrmm-db` into typed [`ScriptParameter`] values.
///
/// # Errors
///
/// [`Refusal::Internal`] if persisted parameter JSON is corrupted.
pub(crate) fn parse_stored_parameters(values: &[Value]) -> Result<Vec<ScriptParameter>, Refusal> {
    values.iter().map(|val| json::from_value::<ScriptParameter>(val.clone()).map_err(|_| Refusal::Internal)).collect()
}

/// Encodes validated [`ScriptParameter`] definitions into `ownrmm_proto::json::Value` items for storage.
fn serialize_parameters(parameters: &[ScriptParameter]) -> Result<Vec<Value>, Refusal> {
    let mut out = Vec::with_capacity(parameters.len());
    for param in parameters {
        let bytes = json::encode(param, 16 * 1024).map_err(|_| Refusal::BadRequest)?;
        let value = json::parse(&bytes, 16 * 1024).map_err(|_| Refusal::BadRequest)?;
        out.push(value);
    }
    let total = json::to_canonical(&Value::Array(out.clone())).len();
    if total > 262_144 {
        return Err(Refusal::BadRequest);
    }
    Ok(out)
}

/// Validates script version fields against PR-71, PR-135, PR-138, PR-144 and PR-150 before persistence,
/// including confirming the encoded offer (with worst-case timestamps and declared parameter overhead) fits
/// inside the configured agent frame bound (PR-71).
pub(crate) fn validate_version_input(
    interpreter: Interpreter,
    body: &str,
    parameters: &[ScriptParameter],
    os_families: &[OsFamily],
    timeout_s: u32,
    output_cap_bytes: u32,
    frame_limit_bytes: usize,
) -> Result<Vec<Value>, Refusal> {
    if body.len() > SCRIPT_BODY_BYTES || body.contains('\0') {
        return Err(Refusal::BadRequest);
    }
    if !(1..=86_400).contains(&timeout_s) || u64::from(output_cap_bytes) > OUTPUT_CAP_BYTES {
        return Err(Refusal::BadRequest);
    }
    validate_script_os_families(interpreter, os_families).map_err(|_| Refusal::BadRequest)?;
    validate_script_parameters(parameters, os_families).map_err(|_| Refusal::BadRequest)?;

    // PR-71: the server stores no script whose offer, once encoded, could pass the agent frame limit.
    // Probe with worst-case 16-digit timestamps and declared parameter defaults / minimal required values.
    let mut script = Script::new(interpreter, body.to_owned());
    for param in parameters {
        let sample = if let Some(def) = &param.default {
            Some(def.clone())
        } else if param.required {
            Some(match param.kind {
                ParameterType::String => String::new(),
                ParameterType::Integer => param.min.or(param.max).unwrap_or(0).to_string(),
                ParameterType::Boolean => "false".to_owned(),
                ParameterType::Choice => param.choices.as_ref().and_then(|c| c.first()).cloned().unwrap_or_default(),
            })
        } else {
            None
        };
        if let Some(val) = sample {
            script.env.insert(param.name.clone(), val);
            if param.secret {
                script.secret_env.push(param.name.clone());
            }
        }
    }
    script.secret_env.sort();
    let max_ms = u64::try_from(MAX_INT).unwrap_or(u64::MAX);
    let probe_offer = FullOffer {
        job_id: Id::from_bytes([0; 16]),
        created_ms: max_ms.saturating_sub(JOB_LIFE_MS),
        expires_ms: max_ms,
        timeout_s,
        output_cap_bytes: u64::from(output_cap_bytes),
        script,
    };
    // `PR-203`, item 5: whoever runs it may have to sign it, and the statement travels in the same frame.
    let frame_limit_bytes = frame_limit_bytes.saturating_sub(SIGNED_OFFER_BYTES);
    let limits = EffectiveLimits {
        frame_bytes_to_agent: u64::try_from(frame_limit_bytes).unwrap_or(u64::MAX),
        ..EffectiveLimits::BUILT_IN
    };
    let framed = Framed { seq: max_ms, re: None, frame: ServerFrame::JobOffer(JobOffer::Full(Box::new(probe_offer))) };
    framed.encode(&limits).map_err(|_| Refusal::BadRequest)?;

    serialize_parameters(parameters)
}

pub(crate) fn check_tenant_audit_fits(tenant_id: &Id, record: &AuditRecord) -> Result<(), Refusal> {
    let entry = AuditEntry {
        chain: AuditChain::Tenant(tenant_id.clone()),
        seq: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        time_ms: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        actor: record.actor.clone(),
        action: record.action.clone(),
        target: record.target.clone(),
        detail: record.detail.clone(),
    };
    entry.canonical_bytes().map(|_| ()).map_err(|_| Refusal::BadRequest)
}

fn check_platform_audit_fits(record: &AuditRecord) -> Result<(), Refusal> {
    let entry = AuditEntry {
        chain: AuditChain::Platform,
        seq: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        time_ms: u64::try_from(MAX_INT).unwrap_or(u64::MAX),
        actor: record.actor.clone(),
        action: record.action.clone(),
        target: record.target.clone(),
        detail: record.detail.clone(),
    };
    entry.canonical_bytes().map(|_| ()).map_err(|_| Refusal::BadRequest)
}

fn approval_audit_record(
    action: &str,
    target_kind: &str,
    actor: Id,
    now_ms: u64,
    change: &ApprovalChange,
) -> Result<AuditRecord, Refusal> {
    let version = &change.version;
    let mut detail = BTreeMap::from([
        ("approved_for_technicians".to_owned(), Value::Bool(version.approved_for_technicians)),
        ("body_sha256".to_owned(), Value::Str(hex_encode(&version.body_sha256))),
        ("script_id".to_owned(), Value::Str(version.script_id.as_str().to_owned())),
        ("version".to_owned(), Value::Int(i64::from(version.version))),
    ]);
    if !version.approved_for_technicians {
        // MT-99, item 11: the withdrawal's one entry stands for every cancel it made.
        let cancelled = i64::try_from(change.jobs.cancelled).map_err(|_| Refusal::Internal)?;
        detail.insert("jobs_cancelled".to_owned(), Value::Int(cancelled));
    }
    Ok(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: action.to_owned(),
        target: Some((target_kind.to_owned(), Some(version.id.clone()))),
        detail,
    })
}

/// What follows once a withdrawal has committed, for the commit's own task: it waits for nothing.
///
/// A technician may no longer read the output of the version's jobs (MT-88, MT-112). Every other stream of
/// one looks again, since its job may have ended. A device that had been offered a cancelled job is told, if it
/// is connected, with the job's reminder after it (PR-156, item 4), and has a free slot (PR-145).
fn after_withdrawal(state: &Shared, library: ScriptLibrary, change: &ApprovalChange) -> impl FnOnce() + Send + use<> {
    let withdrawn = change.changed && !change.version.approved_for_technicians;
    let (output_hub, channels) = (state.output_hub.clone(), state.channels.clone());
    let (version, owed) = (change.version.id.clone(), change.jobs.owed.clone());
    move || {
        if !withdrawn {
            return;
        }
        output_hub.revoke_script_version_technicians(library, &version, StreamRevocation::PermissionDenied);
        output_hub.notify_script_version_jobs_ended(library, &version);
        for device in owed.chunk_by(|one, next| one.device == next.device) {
            for OwedCancel { device, job, expires_ms, received } in device {
                let _ = channels.send_frame(device, ServerFrame::JobCancel(JobRef { job_id: job.clone() }));
                let reminder = Reminder { job_id: job.clone(), expires_ms: *expires_ms, received: *received };
                let _ = channels.send_frame(device, ServerFrame::JobOffer(JobOffer::Reminder(reminder)));
            }
            if let Some(owed) = device.first() {
                let _ = channels.wake_device(&owed.device);
            }
        }
    }
}

pub(crate) fn script_info(library: ScriptLibrary, record: ScriptRecord) -> ScriptInfo {
    ScriptInfo {
        id: record.id,
        library,
        name: record.name,
        description: record.description,
        created_by: record.created_by,
        created_ms: record.created_ms,
        archived_ms: record.archived_ms,
    }
}

pub(crate) fn script_version_info(
    library: ScriptLibrary,
    record: ScriptVersionRecord,
) -> Result<ScriptVersionInfo, Refusal> {
    let parameters = parse_stored_parameters(&record.parameters)?;
    Ok(ScriptVersionInfo {
        id: record.id,
        script_id: record.script_id,
        library,
        version: record.version,
        interpreter: record.interpreter,
        body: record.body,
        body_sha256: hex_encode(&record.body_sha256),
        parameters,
        os_families: record.os_families,
        timeout_s: record.timeout_s,
        output_cap_bytes: record.output_cap_bytes,
        approved_for_technicians: record.approved_for_technicians,
        approved_by: record.approved_by,
        approved_ms: record.approved_ms,
        created_by: record.created_by,
        created_ms: record.created_ms,
    })
}

/// `GET /api/v1/tenants/{tenant_id}/scripts`: paginated list of scripts in this tenant's library ordered by
/// `name ASC`. Metadata only (never exposes unapproved script text); `auditor` is refused (`403`).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::ScriptApprovedForTechnicians))?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.scripts_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.tenant_scripts_page(after.as_deref(), page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| b64_encode(last.name.as_bytes()));
    let items: Vec<ScriptInfo> = found.into_iter().map(|row| script_info(ScriptLibrary::Tenant, row)).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/scripts/{script_id}`: metadata for one script in this tenant's library.
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::ScriptApprovedForTechnicians))?;
    let script_id = named_script(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.tenant_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &script_info(ScriptLibrary::Tenant, found)))
}

/// `POST /api/v1/tenants/{tenant_id}/scripts`: creates a script and its initial unapproved version 1 in this
/// tenant's library (`Action::EditTenantLibrary`, step-up always, MT-70, MT-71, PR-150).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: CreateScriptRequest = respond::read_json(request_body, SCRIPT_REQUEST_BYTES).await?;
    if !is_entity_name(&request.name) || request.description.len() > 2048 || request.description.contains('\0') {
        return Err(Refusal::BadRequest);
    }
    let stored_params = validate_version_input(
        request.interpreter,
        &request.body,
        &request.parameters,
        &request.os_families,
        request.timeout_s,
        request.output_cap_bytes,
        state.bounds.channel_frame_bytes_to_agent,
    )?;

    let script_id = new_id().map_err(|_| Refusal::Internal)?;
    let version_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let param_names: Vec<Value> = request.parameters.iter().map(|p| Value::Str(p.name.clone())).collect();
    let os_names: Vec<Value> = request.os_families.iter().map(|&os| Value::Str(os_family_str(os).to_owned())).collect();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let (script_rec, version_rec) = match change
        .tx
        .create_tenant_script(
            &NewScript {
                id: script_id.clone(),
                name: request.name,
                description: request.description,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
            &NewScriptVersion {
                id: version_id.clone(),
                interpreter: request.interpreter,
                body: request.body,
                parameters: stored_params,
                os_families: request.os_families,
                timeout_s: request.timeout_s,
                output_cap_bytes: request.output_cap_bytes,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
        )
        .await
    {
        Ok(pair) => pair,
        Err(error) if error.kind() == ErrorKind::Unique => return Err(Refusal::Conflict),
        Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Check) => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    let audit = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tenant_script.create".to_owned(),
        target: Some(("tenant_script".to_owned(), Some(script_rec.id.clone()))),
        detail: BTreeMap::from([
            ("body_sha256".to_owned(), Value::Str(hex_encode(&version_rec.body_sha256))),
            ("interpreter".to_owned(), Value::Str(interpreter_str(version_rec.interpreter).to_owned())),
            ("name".to_owned(), Value::Str(script_rec.name.clone())),
            ("os_families".to_owned(), Value::Array(os_names)),
            ("output_cap_bytes".to_owned(), Value::Int(i64::from(version_rec.output_cap_bytes))),
            ("parameter_names".to_owned(), Value::Array(param_names)),
            ("timeout_s".to_owned(), Value::Int(i64::from(version_rec.timeout_s))),
            ("version".to_owned(), Value::Int(i64::from(version_rec.version))),
            ("version_id".to_owned(), Value::Str(version_rec.id.as_str().to_owned())),
        ]),
    };
    check_tenant_audit_fits(&tenant_id, &audit)?;
    change.tx.audit(audit);
    change.commit(state).await?;

    let created = CreatedScript {
        script: script_info(ScriptLibrary::Tenant, script_rec),
        version: script_version_info(ScriptLibrary::Tenant, version_rec)?,
    };
    Ok(respond::body(StatusCode::CREATED, &created))
}

/// `GET /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions`: paginated list of versions of one tenant
/// script, newest first (`?before=<version>`). A `technician` sees only versions approved for technicians,
/// filtered in SQL so unapproved bodies are never loaded (MT-70).
pub async fn list_versions(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_list_versions(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_list_versions(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::ScriptApprovedForTechnicians))?;
    let script_id = named_script(parameters)?;
    let before = before_version_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.script_versions_page;
    let mut reading = cleared.tenant_read(state).await?;
    let _ = reading.tx.tenant_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let only_approved = reading.role == Role::Technician;
    let versions =
        reading.tx.tenant_script_versions_page(&script_id, only_approved, before, page).await.map_err(failed)?;
    let full = versions.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = versions.last().filter(|_| full).map(|last| last.version.to_string());
    let items: Vec<ScriptVersionInfo> =
        versions.into_iter().map(|v| script_version_info(ScriptLibrary::Tenant, v)).collect::<Result<_, _>>()?;
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `POST /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions`: adds a new unapproved version to an
/// active script in this tenant's library (`Action::EditTenantLibrary`, step-up always, MT-70, MT-71).
pub async fn create_version(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_create_version(&state.0, granted, &parameters, request_body).await)
}

async fn try_create_version(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let script_id = named_script(parameters)?;
    let request: CreateScriptVersionRequest = respond::read_json(request_body, SCRIPT_REQUEST_BYTES).await?;
    let stored_params = validate_version_input(
        request.interpreter,
        &request.body,
        &request.parameters,
        &request.os_families,
        request.timeout_s,
        request.output_cap_bytes,
        state.bounds.channel_frame_bytes_to_agent,
    )?;

    let version_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let param_names: Vec<Value> = request.parameters.iter().map(|p| Value::Str(p.name.clone())).collect();
    let os_names: Vec<Value> = request.os_families.iter().map(|&os| Value::Str(os_family_str(os).to_owned())).collect();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let version_rec = match change
        .tx
        .create_tenant_script_version(
            &script_id,
            &NewScriptVersion {
                id: version_id,
                interpreter: request.interpreter,
                body: request.body,
                parameters: stored_params,
                os_families: request.os_families,
                timeout_s: request.timeout_s,
                output_cap_bytes: request.output_cap_bytes,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
        )
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            let parent = change.tx.tenant_script(&script_id).await.map_err(failed)?;
            return Err(if parent.is_some_and(|s| s.archived_ms.is_some()) {
                Refusal::Conflict
            } else {
                Refusal::NotFound
            });
        }
        Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Check) => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    let audit = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "tenant_script_version.create".to_owned(),
        target: Some(("tenant_script_version".to_owned(), Some(version_rec.id.clone()))),
        detail: BTreeMap::from([
            ("body_sha256".to_owned(), Value::Str(hex_encode(&version_rec.body_sha256))),
            ("interpreter".to_owned(), Value::Str(interpreter_str(version_rec.interpreter).to_owned())),
            ("os_families".to_owned(), Value::Array(os_names)),
            ("output_cap_bytes".to_owned(), Value::Int(i64::from(version_rec.output_cap_bytes))),
            ("parameter_names".to_owned(), Value::Array(param_names)),
            ("script_id".to_owned(), Value::Str(version_rec.script_id.as_str().to_owned())),
            ("timeout_s".to_owned(), Value::Int(i64::from(version_rec.timeout_s))),
            ("version".to_owned(), Value::Int(i64::from(version_rec.version))),
        ]),
    };
    check_tenant_audit_fits(&tenant_id, &audit)?;
    change.tx.audit(audit);
    change.commit(state).await?;

    let info = script_version_info(ScriptLibrary::Tenant, version_rec)?;
    Ok(respond::body(StatusCode::CREATED, &info))
}

/// `GET /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}`: reads one script version's
/// full text and parameter schema (`Action::ReadScriptText`). Enforces `Condition::ScriptApprovedForTechnicians`
/// on the same snapshot so a `technician` gets `403 permission_denied` for an unapproved version (MT-70, MT-95).
pub async fn show_version(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show_version(&state.0, granted, &parameters).await)
}

async fn try_show_version(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let script_id = named_script(parameters)?;
    let version_id = named_version(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = granted.begin_tenant_read(state).await?;
    let version = reading.tx.tenant_script_version(&version_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if version.script_id != script_id {
        return Err(Refusal::NotFound);
    }
    let facts = if version.approved_for_technicians {
        Facts::none().holds(Condition::ScriptApprovedForTechnicians)
    } else {
        Facts::none()
    };
    reading.confirm(facts, state)?;
    let info = script_version_info(ScriptLibrary::Tenant, version)?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/tenants/{tenant_id}/scripts/{script_id}/archive`: archives a script in this tenant's
/// library (`Action::EditTenantLibrary`, step-up always, MT-71, MT-72). Repeating on an already-archived
/// script returns `200` with no audit entry.
pub async fn archive(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_archive(&state.0, granted, &parameters, request_body).await)
}

async fn try_archive(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let script_id = named_script(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let newly_archived =
        change.tx.archive_tenant_script(&script_id, now_ms).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let script_rec = change.tx.tenant_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if newly_archived {
        change.tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor),
            action: "tenant_script.archive".to_owned(),
            target: Some(("tenant_script".to_owned(), Some(script_rec.id.clone()))),
            detail: BTreeMap::from([("name".to_owned(), Value::Str(script_rec.name.clone()))]),
        });
    }
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &script_info(ScriptLibrary::Tenant, script_rec)))
}

/// `PUT /api/v1/tenants/{tenant_id}/scripts/{script_id}/versions/{version_id}/approval`: approves or
/// withdraws technician approval on a version of this tenant's library (`Action::EditTenantLibrary`,
/// step-up always, MT-70, MT-71, MT-72, MT-95, MT-99).
///
/// Approving a version of an archived script is refused with `409 conflict`, while withdrawing approval
/// remains allowed so admins can cut off technician read/output access on historical versions. Repeating the
/// existing approval state returns `200` with zero audit entries (MT-72). Withdrawing approval also cancels
/// every job made from the version that has no start grant yet, in the same transaction (MT-99, Q-88).
pub async fn set_approval(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_set_approval(&state.0, granted, &parameters, request_body).await)
}

async fn try_set_approval(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let script_id = named_script(parameters)?;
    let version_id = named_version(parameters)?;
    let request: SetScriptApprovalRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let approval = match change
        .tx
        .set_tenant_script_version_approval_for_script(
            &script_id,
            &version_id,
            request.approved_for_technicians,
            &actor,
            now_ms,
        )
        .await
        .map_err(failed)?
    {
        ScriptApprovalResult::NotFound => return Err(Refusal::NotFound),
        ScriptApprovalResult::ScriptArchived => return Err(Refusal::Conflict),
        ScriptApprovalResult::Applied(approval) => *approval,
    };
    if approval.changed {
        let action = if request.approved_for_technicians {
            "tenant_script_version.approve"
        } else {
            "tenant_script_version.unapprove"
        };
        change.tx.audit(approval_audit_record(action, "tenant_script_version", actor, now_ms, &approval)?);
    }
    change.commit_then(state, after_withdrawal(state, ScriptLibrary::Tenant, &approval)).await?;
    let info = script_version_info(ScriptLibrary::Tenant, approval.version)?;
    Ok(respond::body(StatusCode::OK, &info))
}

// --------------------------------------------------------------------------------------- Global script library

/// Opens a single `REPEATABLE READ, READ ONLY` `PlatformTx` snapshot and resolves the operator's effective
/// role for `Action::ReadScriptText` on the global script library (MT-37, MT-66, MT-70, MT-95):
///
/// - `super_admin` -> [`Role::SuperAdmin`] (ignoring any tenant roles, MT-66).
/// - Non-`super_admin` -> highest role across active (non-archived) assigned tenants via
///   `app.x_operator_tenants` (`TenantAdmin` > `Technician` > `Auditor`; zero active tenants -> `Auditor`).
async fn begin_global_script_read(state: &Shared, signed: &Signed) -> Result<(PlatformTx, Role), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let (mut tx, session) = signed.read_session(state).await?;
    let role = if session.operator.is_super_admin {
        Role::SuperAdmin
    } else {
        let tenants = tx.operator_tenants(&session.operator.id).await.map_err(failed)?;
        if tenants.iter().any(|t| t.role == Role::TenantAdmin) {
            Role::TenantAdmin
        } else if tenants.iter().any(|t| t.role == Role::Technician) {
            Role::Technician
        } else {
            Role::Auditor
        }
    };
    Ok((tx, role))
}

/// `GET /api/v1/scripts`: paginated list of scripts in the global library ordered by `name ASC`.
/// Metadata only (never exposes unapproved script text); `auditor`-only and zero-active-tenant operators
/// are refused (`403 permission_denied`). Never renews the session (`GET`, Q-45).
pub async fn global_list(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_global_list(&state.0, signed, request.uri().query()).await)
}

async fn try_global_list(state: &Shared, signed: Signed, query: Option<&str>) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let (mut tx, role) = begin_global_script_read(state, &signed).await?;
    if !matches!(
        decide(Action::ReadScriptText, role, Facts::none().holds(Condition::ScriptApprovedForTechnicians)),
        Verdict::Allowed { step_up: false }
    ) {
        return Err(Refusal::PermissionDenied);
    }
    let after = after_of(query)?;
    let page = state.bounds.scripts_page;
    let found = tx.global_scripts_page(after.as_deref(), page).await.map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| b64_encode(last.name.as_bytes()));
    let items: Vec<ScriptInfo> = found.into_iter().map(|row| script_info(ScriptLibrary::Global, row)).collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/scripts/{script_id}`: metadata for one script in the global library.
pub async fn global_show(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    parameters: RawPathParams,
) -> Response {
    answer(try_global_show(&state.0, signed, &parameters).await)
}

async fn try_global_show(state: &Shared, signed: Signed, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let (mut tx, role) = begin_global_script_read(state, &signed).await?;
    if !matches!(
        decide(Action::ReadScriptText, role, Facts::none().holds(Condition::ScriptApprovedForTechnicians)),
        Verdict::Allowed { step_up: false }
    ) {
        return Err(Refusal::PermissionDenied);
    }
    let script_id = named_script(parameters)?;
    let found = tx.global_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &script_info(ScriptLibrary::Global, found)))
}

/// `POST /api/v1/scripts`: creates a global script and its initial unapproved version 1
/// (`Action::EditGlobalLibraryAndPolicy`, `super_admin` alone, step-up always, MT-45, MT-70, MT-71, PR-150).
pub async fn global_create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_global_create(&state.0, granted, request_body).await)
}

async fn try_global_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::GlobalScriptOrWeakerPolicy))?;
    let request: CreateScriptRequest = respond::read_json(request_body, SCRIPT_REQUEST_BYTES).await?;
    if !is_entity_name(&request.name) || request.description.len() > 2048 || request.description.contains('\0') {
        return Err(Refusal::BadRequest);
    }
    let stored_params = validate_version_input(
        request.interpreter,
        &request.body,
        &request.parameters,
        &request.os_families,
        request.timeout_s,
        request.output_cap_bytes,
        state.bounds.channel_frame_bytes_to_agent,
    )?;

    let script_id = new_id().map_err(|_| Refusal::Internal)?;
    let version_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let param_names: Vec<Value> = request.parameters.iter().map(|p| Value::Str(p.name.clone())).collect();
    let os_names: Vec<Value> = request.os_families.iter().map(|&os| Value::Str(os_family_str(os).to_owned())).collect();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let (script_rec, version_rec) = match change
        .tx
        .create_global_script(
            &NewScript {
                id: script_id.clone(),
                name: request.name,
                description: request.description,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
            &NewScriptVersion {
                id: version_id.clone(),
                interpreter: request.interpreter,
                body: request.body,
                parameters: stored_params,
                os_families: request.os_families,
                timeout_s: request.timeout_s,
                output_cap_bytes: request.output_cap_bytes,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
        )
        .await
    {
        Ok(pair) => pair,
        Err(error) if error.kind() == ErrorKind::Unique => return Err(Refusal::Conflict),
        Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Check) => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    let audit = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "global_script.create".to_owned(),
        target: Some(("global_script".to_owned(), Some(script_rec.id.clone()))),
        detail: BTreeMap::from([
            ("body_sha256".to_owned(), Value::Str(hex_encode(&version_rec.body_sha256))),
            ("interpreter".to_owned(), Value::Str(interpreter_str(version_rec.interpreter).to_owned())),
            ("name".to_owned(), Value::Str(script_rec.name.clone())),
            ("os_families".to_owned(), Value::Array(os_names)),
            ("output_cap_bytes".to_owned(), Value::Int(i64::from(version_rec.output_cap_bytes))),
            ("parameter_names".to_owned(), Value::Array(param_names)),
            ("timeout_s".to_owned(), Value::Int(i64::from(version_rec.timeout_s))),
            ("version".to_owned(), Value::Int(i64::from(version_rec.version))),
            ("version_id".to_owned(), Value::Str(version_rec.id.as_str().to_owned())),
        ]),
    };
    check_platform_audit_fits(&audit)?;
    change.tx.audit(audit);
    change.commit(state).await?;

    let created = CreatedScript {
        script: script_info(ScriptLibrary::Global, script_rec),
        version: script_version_info(ScriptLibrary::Global, version_rec)?,
    };
    Ok(respond::body(StatusCode::CREATED, &created))
}

/// `GET /api/v1/scripts/{script_id}/versions`: paginated list of versions of one global script, newest
/// first (`?before=<version>`). A `technician` sees only versions approved for technicians, filtered in
/// SQL so unapproved bodies are never loaded (MT-70).
pub async fn global_list_versions(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_global_list_versions(&state.0, signed, &parameters, request.uri().query()).await)
}

async fn try_global_list_versions(
    state: &Shared,
    signed: Signed,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let (mut tx, role) = begin_global_script_read(state, &signed).await?;
    if !matches!(
        decide(Action::ReadScriptText, role, Facts::none().holds(Condition::ScriptApprovedForTechnicians)),
        Verdict::Allowed { step_up: false }
    ) {
        return Err(Refusal::PermissionDenied);
    }
    let script_id = named_script(parameters)?;
    let before = before_version_of(query)?;
    let page = state.bounds.script_versions_page;
    let _ = tx.global_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let only_approved = role == Role::Technician;
    let versions = tx.global_script_versions_page(&script_id, only_approved, before, page).await.map_err(failed)?;
    let full = versions.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = versions.last().filter(|_| full).map(|last| last.version.to_string());
    let items: Vec<ScriptVersionInfo> =
        versions.into_iter().map(|v| script_version_info(ScriptLibrary::Global, v)).collect::<Result<_, _>>()?;
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `POST /api/v1/scripts/{script_id}/versions`: adds a new unapproved version to an active global script
/// (`Action::EditGlobalLibraryAndPolicy`, `super_admin` alone, step-up always, MT-45, MT-70, MT-71).
pub async fn global_create_version(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_global_create_version(&state.0, granted, &parameters, request_body).await)
}

async fn try_global_create_version(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::GlobalScriptOrWeakerPolicy))?;
    let script_id = named_script(parameters)?;
    let request: CreateScriptVersionRequest = respond::read_json(request_body, SCRIPT_REQUEST_BYTES).await?;
    let stored_params = validate_version_input(
        request.interpreter,
        &request.body,
        &request.parameters,
        &request.os_families,
        request.timeout_s,
        request.output_cap_bytes,
        state.bounds.channel_frame_bytes_to_agent,
    )?;

    let version_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let param_names: Vec<Value> = request.parameters.iter().map(|p| Value::Str(p.name.clone())).collect();
    let os_names: Vec<Value> = request.os_families.iter().map(|&os| Value::Str(os_family_str(os).to_owned())).collect();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let version_rec = match change
        .tx
        .create_global_script_version(
            &script_id,
            &NewScriptVersion {
                id: version_id,
                interpreter: request.interpreter,
                body: request.body,
                parameters: stored_params,
                os_families: request.os_families,
                timeout_s: request.timeout_s,
                output_cap_bytes: request.output_cap_bytes,
                created_by: actor.clone(),
                created_ms: now_ms,
            },
        )
        .await
    {
        Ok(Some(rec)) => rec,
        Ok(None) => {
            let parent = change.tx.global_script(&script_id).await.map_err(failed)?;
            return Err(if parent.is_some_and(|s| s.archived_ms.is_some()) {
                Refusal::Conflict
            } else {
                Refusal::NotFound
            });
        }
        Err(error) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Check) => return Err(Refusal::BadRequest),
        Err(error) => return Err(failed(error)),
    };

    let audit = AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "global_script_version.create".to_owned(),
        target: Some(("global_script_version".to_owned(), Some(version_rec.id.clone()))),
        detail: BTreeMap::from([
            ("body_sha256".to_owned(), Value::Str(hex_encode(&version_rec.body_sha256))),
            ("interpreter".to_owned(), Value::Str(interpreter_str(version_rec.interpreter).to_owned())),
            ("os_families".to_owned(), Value::Array(os_names)),
            ("output_cap_bytes".to_owned(), Value::Int(i64::from(version_rec.output_cap_bytes))),
            ("parameter_names".to_owned(), Value::Array(param_names)),
            ("script_id".to_owned(), Value::Str(version_rec.script_id.as_str().to_owned())),
            ("timeout_s".to_owned(), Value::Int(i64::from(version_rec.timeout_s))),
            ("version".to_owned(), Value::Int(i64::from(version_rec.version))),
        ]),
    };
    check_platform_audit_fits(&audit)?;
    change.tx.audit(audit);
    change.commit(state).await?;

    let info = script_version_info(ScriptLibrary::Global, version_rec)?;
    Ok(respond::body(StatusCode::CREATED, &info))
}

/// `GET /api/v1/scripts/{script_id}/versions/{version_id}`: reads one global script version's full text
/// and parameter schema. Enforces `Condition::ScriptApprovedForTechnicians` on the same snapshot so a
/// `technician` gets `403 permission_denied` for an unapproved version and an `auditor`-only or
/// zero-active-tenant operator is refused before probing target IDs (MT-70, MT-95).
pub async fn global_show_version(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    parameters: RawPathParams,
) -> Response {
    answer(try_global_show_version(&state.0, signed, &parameters).await)
}

async fn try_global_show_version(
    state: &Shared,
    signed: Signed,
    parameters: &RawPathParams,
) -> Result<Response, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let (mut tx, role) = begin_global_script_read(state, &signed).await?;
    if Action::ReadScriptText.row().grant(role) == Grant::No {
        return Err(Refusal::PermissionDenied);
    }
    let script_id = named_script(parameters)?;
    let version_id = named_version(parameters)?;
    let version = tx.global_script_version(&version_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if version.script_id != script_id {
        return Err(Refusal::NotFound);
    }
    let facts = if version.approved_for_technicians {
        Facts::none().holds(Condition::ScriptApprovedForTechnicians)
    } else {
        Facts::none()
    };
    if !matches!(decide(Action::ReadScriptText, role, facts), Verdict::Allowed { step_up: false }) {
        return Err(Refusal::PermissionDenied);
    }
    let info = script_version_info(ScriptLibrary::Global, version)?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `PUT /api/v1/scripts/{script_id}/versions/{version_id}/approval`: approves or withdraws technician
/// approval on a version of the global library (`Action::EditGlobalLibraryAndPolicy`, `super_admin` alone,
/// step-up always, MT-45, MT-70, MT-71, MT-72, MT-95, MT-99). Withdrawing it also cancels every job made from
/// the version that has no start grant yet, in every tenant and in the same transaction (MT-99, item 10).
pub async fn global_set_approval(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_global_set_approval(&state.0, granted, &parameters, request_body).await)
}

async fn try_global_set_approval(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::GlobalScriptOrWeakerPolicy))?;
    let script_id = named_script(parameters)?;
    let version_id = named_version(parameters)?;
    let request: SetScriptApprovalRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let approval = match change
        .tx
        .set_global_script_version_approval_for_script(
            &script_id,
            &version_id,
            request.approved_for_technicians,
            &actor,
            now_ms,
        )
        .await
        .map_err(failed)?
    {
        ScriptApprovalResult::NotFound => return Err(Refusal::NotFound),
        ScriptApprovalResult::ScriptArchived => return Err(Refusal::Conflict),
        ScriptApprovalResult::Applied(approval) => *approval,
    };
    if approval.changed {
        let action = if request.approved_for_technicians {
            "global_script_version.approve"
        } else {
            "global_script_version.unapprove"
        };
        change.tx.audit(approval_audit_record(action, "global_script_version", actor, now_ms, &approval)?);
    }
    change.commit_then(state, after_withdrawal(state, ScriptLibrary::Global, &approval)).await?;
    let info = script_version_info(ScriptLibrary::Global, approval.version)?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/scripts/{script_id}/archive`: archives a script in the global library
/// (`Action::EditGlobalLibraryAndPolicy`, `super_admin` alone, step-up always, MT-45, MT-71, MT-72).
/// Repeating on an already-archived script returns `200` with no audit entry.
pub async fn global_archive(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_global_archive(&state.0, granted, &parameters, request_body).await)
}

async fn try_global_archive(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::GlobalScriptOrWeakerPolicy))?;
    let script_id = named_script(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let newly_archived =
        change.tx.archive_global_script(&script_id, now_ms).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let script_rec = change.tx.global_script(&script_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if newly_archived {
        change.tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(actor),
            action: "global_script.archive".to_owned(),
            target: Some(("global_script".to_owned(), Some(script_rec.id.clone()))),
            detail: BTreeMap::from([("name".to_owned(), Value::Str(script_rec.name.clone()))]),
        });
    }
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &script_info(ScriptLibrary::Global, script_rec)))
}
