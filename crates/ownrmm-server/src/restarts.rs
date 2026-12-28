//! Restarting one device because an operator asks for it: `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/restart`
//! (`docs/spec/multi-tenancy.md`, `MT-261` to `MT-264`; `docs/spec/patching.md`, `WU-93`, `WU-172`).
//!
//! **Nothing here shortens or skips the notice.** What is refused here is refused for the operator's sake: the device judges
//! the request again, by what it holds itself, and only that counts.

use std::collections::BTreeMap;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, CompiledPolicyRow, EnqueueRequestOutcome, ErrorKind, Hold, NewRestartJob, StoredPatchReport,
};
use ownrmm_policy::UpdateSettings;
use ownrmm_proto::api::{RestartDeviceRequest, RestartDeviceResponse, SMALL_REQUEST_BYTES};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, sha256};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::UpdateManager;
use ownrmm_proto::policy::{AwaySessions, WINDOWS_UPDATE_FAMILY};
use ownrmm_proto::restart::{RESTART_LIFE_MS, RestartReason, notice_fits};

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::entropy::new_id;
use crate::installs::{document_in_force, family_in_force, updates_of};
use crate::jobs::job_summary;
use crate::policy_api::DEVICE_PARAMETER;
use crate::respond::{self, Refusal, UpdateProblem};
use crate::session::database_refusal;
use crate::signing::Signers;
use crate::state::{AppState, Listener, Shared};

/// How long a request lives if the operator does not say (`MT-261`), and the least and the most that they can say.
const DEFAULT_LIFE_S: u64 = 14_400;
/// How much longer than the notice it lives, if that is more.
const NOTICE_SPARE_S: u64 = 3_600;
const LIFE_S: std::ops::RangeInclusive<u64> = 900..=86_400;

/// Why a device would refuse a request to restart now (`MT-261`, item 3; `Q-240`), by the policy that is in force for it
/// and its last report.
pub(crate) fn refusal(
    device: &Id,
    compiled: Option<&CompiledPolicyRow>,
    stored: Option<&StoredPatchReport>,
    now_ms: u64,
) -> Option<RestartReason> {
    let compiled = compiled?;
    let Some(document) = document_in_force(device, Some(compiled)) else {
        return Some(RestartReason::UnknownSetting);
    };
    let has_policy = document.has_policy_for(WINDOWS_UPDATE_FAMILY);
    let notice = match updates_of(&document) {
        Some(family) => {
            let settings = UpdateSettings::of(Some(&family));
            if has_policy && !settings.enforce {
                return Some(RestartReason::Observe);
            }
            settings.restarts.notice
        }
        None => Some(UpdateSettings::builtin_notice()),
    };
    // The manager itself: `control` says first that Windows Update is off or hangs, which hides this.
    let manager = stored.map(|stored| stored.report.manager);
    if manager.is_some_and(|manager| matches!(manager, UpdateManager::Elsewhere | UpdateManager::Unknown)) {
        return Some(RestartReason::ManagedElsewhere);
    }
    match notice {
        None => return Some(RestartReason::UnknownSetting),
        Some(notice) if !notice_fits(notice.minutes) => return Some(RestartReason::NoticeTooLong),
        Some(_) => {}
    }
    // What a report of yesterday counted is over by now (`WU-176`).
    let is_recent = |stored: &&StoredPatchReport| now_ms.saturating_sub(stored.received_at_ms) < RESTART_LIFE_MS;
    let left = stored.filter(is_recent).and_then(|stored| stored.report.restarts_left);
    (left == Some(0)).then_some(RestartReason::TooMany)
}

/// How long a request lives if nobody says: 4 hours, or an hour more than the notice if that is longer (`MT-261`, `Q-240`).
fn default_life_s(device: &Id, compiled: Option<&CompiledPolicyRow>) -> u64 {
    let notice = family_in_force(device, compiled).map_or_else(
        || Some(UpdateSettings::builtin_notice()),
        |family| UpdateSettings::of(Some(&family)).restarts.notice,
    );
    let notice_s = notice.map_or(0, |notice| notice.minutes.saturating_mul(60));
    notice_s.saturating_add(NOTICE_SPARE_S).max(DEFAULT_LIFE_S).min(*LIFE_S.end())
}

/// What makes two requests the same (`MT-261`, item 1; `PR-158`).
fn fingerprint(device: &Id, away: AwaySessions, expires_in_s: Option<u64>) -> Result<[u8; 32], Refusal> {
    let expires = match expires_in_s {
        None => Value::Null,
        Some(seconds) => Value::Int(i64::try_from(seconds).map_err(|_| Refusal::BadRequest)?),
    };
    let payload = Value::Object(BTreeMap::from([
        ("away_sessions".to_owned(), Value::Str(away.as_str().to_owned())),
        ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
        ("expires_in_s".to_owned(), expires),
        ("kind".to_owned(), Value::Str("restart".to_owned())),
    ]));
    Ok(sha256(&json::to_canonical(&payload)))
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/restart` (`MT-261`).
pub async fn restart(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    let made = try_restart(&state.0, granted, &parameters, request_body).await;
    made.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

async fn try_restart(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let request: RestartDeviceRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let away = request.away_sessions.as_deref().map_or(Ok(AwaySessions::Wait), AwaySessions::parse);
    let away = away.map_err(|_| Refusal::BadRequest)?;
    // `Q-239`: fresh step-up is required only when `away_sessions` is `after_notice` (`MT-261`).
    let facts = match away {
        AwaySessions::AfterNotice => Facts::none().holds(Condition::RestartInterruptsAway),
        AwaySessions::Wait => Facts::none().rules_out(Condition::RestartInterruptsAway),
    };
    let cleared = granted.confirm(facts)?;
    let device = parameters.iter().find(|(name, _)| *name == DEVICE_PARAMETER).map(|(_, value)| Id::parse(value));
    let device = device.and_then(Result::ok).ok_or(Refusal::NotFound)?;
    if request.expires_in_s.is_some_and(|life_s| !LIFE_S.contains(&life_s)) {
        return Err(Refusal::BadRequest);
    }
    let fingerprint = fingerprint(&device, away, request.expires_in_s)?;
    let author = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let devices = change.tx.lock_devices_for_run(std::slice::from_ref(&device)).await.map_err(failed)?;
    let locked = devices.first().ok_or(Refusal::NotFound)?;

    // A repeat is answered before anything is judged again: things may stand otherwise by now, and the job is there.
    let targets = std::slice::from_ref(&device);
    let found = change.tx.find_job_request(&author, &request.request_id, fingerprint, targets).await.map_err(failed)?;
    let ids = match found {
        Some(EnqueueRequestOutcome::Duplicate(ids)) => ids,
        Some(_) => return Err(Refusal::Conflict),
        None => {
            if locked.revoked {
                return Err(Refusal::Conflict);
            }
            if locked.agent_removed {
                return Err(Refusal::DeviceAgentRemoved);
            }
            if change.tx.device_restarts(&device).await.map_err(failed)? != Some(true) {
                return Err(Refusal::Update(UpdateProblem::RestartUnsupported));
            }
            if change.tx.has_open_restart(&device, now_ms).await.map_err(failed)? {
                return Err(Refusal::Update(UpdateProblem::RestartOpen));
            }
            let report = match change.tx.device_patch_report(&device).await {
                // Nobody can say what a report that cannot be read says. The device judges by itself.
                Err(error) if error.kind() == ErrorKind::Invalid => None,
                stored => stored.map_err(failed)?,
            };
            let delivery = change.tx.device_policy_delivery_state(&device).await.map_err(failed)?;
            let compiled = delivery.and_then(|delivery| delivery.compiled);
            if refusal(&device, compiled.as_ref(), report.as_ref(), now_ms).is_some() {
                return Err(Refusal::Update(UpdateProblem::RestartRefused));
            }
            let life_s = request.expires_in_s.unwrap_or_else(|| default_life_s(&device, compiled.as_ref()));
            let job = NewRestartJob {
                id: new_id().map_err(|_| Refusal::Internal)?,
                device: device.clone(),
                author: author.clone(),
                away_sessions: away,
                created_ms: now_ms,
                expires_ms: now_ms.checked_add(life_s * 1_000).ok_or(Refusal::BadRequest)?,
                request_id: request.request_id.clone(),
                request_fingerprint: fingerprint,
            };
            let EnqueueRequestOutcome::Created(ids) = change.tx.enqueue_restart_request(&job).await.map_err(failed)?
            else {
                return Err(Refusal::Internal);
            };
            let expires_ms = i64::try_from(job.expires_ms).map_err(|_| Refusal::BadRequest)?;
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(author),
                action: "job.create".to_owned(),
                target: Some(("job".to_owned(), Some(job.id))),
                detail: BTreeMap::from([
                    ("away_sessions".to_owned(), Value::Str(away.as_str().to_owned())),
                    ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                    ("expires_ms".to_owned(), Value::Int(expires_ms)),
                    ("kind".to_owned(), Value::Str("restart".to_owned())),
                    ("request_id".to_owned(), Value::Str(request.request_id.as_str().to_owned())),
                ]),
            });
            ids
        }
    };
    let records = change.tx.job_records_by_ids(&ids).await.map_err(failed)?;
    change.commit(state).await?;
    let signers = Signers::default();
    let job = records.first().map(|rec| job_summary(rec, &signers)).ok_or(Refusal::Internal)?;
    Ok(respond::body(StatusCode::CREATED, &RestartDeviceResponse { job }))
}
