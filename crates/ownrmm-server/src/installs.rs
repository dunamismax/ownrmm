//! Installing Windows updates on one device by name: `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/updates/install`
//! (`docs/spec/multi-tenancy.md`, `MT-197`; `docs/spec/patching.md`, `WU-92`, `WU-145`).
//!
//! What is refused here is refused for the operator's sake. The device judges the request again, by what it holds itself,
//! and only that counts (`WU-140`).

use std::collections::{BTreeMap, BTreeSet};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{AuditRecord, CompiledPolicyRow, EnqueueRequestOutcome, ErrorKind, Hold, NewInstallJob, names_value};
use ownrmm_policy::{Evidence, NameVerdict, Offer, RequestFacts, UpdateSettings, judge_names};
use ownrmm_proto::api::{
    IncompleteReason, InstallUpdatesRequest, InstallUpdatesResponse, PatchDecision, SMALL_REQUEST_BYTES,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, Sha256Hex, sha256};
use ownrmm_proto::install::{InstallReason, are_install_names};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::{HeldReason, PatchControl, PatchReport, UpdateIdentity};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, CompiledWindowsUpdateSettings, DEFENDER_FAMILY, DEFENDER_SCHEMA_V1_0,
    WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0,
};

use crate::access::Granted;
use crate::authz::Facts;
use crate::entropy::new_id;
use crate::jobs::job_summary;
use crate::policy_api::DEVICE_PARAMETER;
use crate::respond::{self, Refusal, UpdateProblem};
use crate::session::database_refusal;
use crate::signing::Signers;
use crate::state::{AppState, Listener, Shared};

/// How long a request lives if the operator does not say (`MT-197`), and the least and the most that they can say.
const DEFAULT_LIFE_S: u64 = 14_400;
const LIFE_S: std::ops::RangeInclusive<u64> = 300..=86_400;

/// What the policy that is in force for a device says about updates. One without this family, or one that cannot be read,
/// only observes (`WU-53`).
pub(crate) fn settings_in_force(device: &Id, compiled: Option<&CompiledPolicyRow>) -> UpdateSettings {
    UpdateSettings::of(family_in_force(device, compiled).as_ref())
}

/// The settings of this family in the policy that is in force for a device, if it has one that this server can read.
pub(crate) fn family_in_force(
    device: &Id,
    compiled: Option<&CompiledPolicyRow>,
) -> Option<CompiledWindowsUpdateSettings> {
    updates_of(&document_in_force(device, compiled)?)
}

/// What a compiled policy says about Windows updates.
pub(crate) fn updates_of(document: &CompiledPolicyDocument) -> Option<CompiledWindowsUpdateSettings> {
    let family = document.families.get(WINDOWS_UPDATE_FAMILY)?;
    family.as_windows_update().map(|(_, settings)| settings.clone())
}

/// The policy that is in force for a device, if this server can read it.
pub(crate) fn document_in_force(device: &Id, compiled: Option<&CompiledPolicyRow>) -> Option<CompiledPolicyDocument> {
    let families = BTreeMap::from([
        (DEFENDER_FAMILY.to_owned(), DEFENDER_SCHEMA_V1_0.major),
        (WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major),
    ]);
    let stored = compiled?;
    let hash = Sha256Hex(stored.sha256);
    CompiledPolicyDocument::decode_canonical_bytes(&stored.document, &hash, device, &families).ok()
}

/// Which updates of a device's last report a request to install would be refused for, and why (`WU-141`), by the policy that
/// is in force. What only the device can know, such as a restart that is due, is not among it.
pub(crate) fn refusals(
    report: &PatchReport,
    settings: &UpdateSettings,
    now_ms: u64,
) -> BTreeMap<UpdateIdentity, InstallReason> {
    let names = report.snapshot.iter().flat_map(|snapshot| snapshot.updates.iter().map(|one| one.identity.clone()));
    judge(&names.collect::<Vec<_>>(), report, settings, now_ms)
}

fn judge(
    names: &[UpdateIdentity],
    report: &PatchReport,
    settings: &UpdateSettings,
    now_ms: u64,
) -> BTreeMap<UpdateIdentity, InstallReason> {
    let snapshot = report.snapshot.as_ref();
    let was_unreadable = snapshot.is_some_and(|snapshot| snapshot.incomplete.contains(&IncompleteReason::Unreadable));
    let offered: Vec<Offer<'_>> = snapshot
        .iter()
        .flat_map(|snapshot| &snapshot.updates)
        .map(|update| Offer { update, unreadable: was_unreadable && update.decision == PatchDecision::Held })
        .collect();
    let evidence = Evidence {
        offered: &offered,
        source: report.source.kind,
        replaces: &BTreeMap::new(),
        verified: &BTreeSet::new(),
        unsettled: &BTreeSet::new(),
        now_ms: Some(now_ms),
    };
    let evidence =
        Evidence { source: snapshot.map_or(report.source.kind, |snapshot| snapshot.source.kind), ..evidence };
    let facts = RequestFacts {
        settings,
        manager: report.manager,
        interface: match report.control {
            PatchControl::Held(HeldReason::WuaStuck) => Some(InstallReason::WuaStuck),
            PatchControl::Held(HeldReason::WuaUnavailable) => Some(InstallReason::WuaUnavailable),
            _ => None,
        },
        evidence: Some(&evidence),
        waiting_for_restart: &BTreeSet::new(),
        restart_first: false,
    };
    let refused = |(name, verdict)| match verdict {
        NameVerdict::Refused(reason) => Some((name, reason)),
        NameVerdict::May | NameVerdict::NotYet => None,
    };
    judge_names(names, &facts).into_iter().filter_map(refused).collect()
}

/// The names of a request in their order, or what is wrong with it (`WU-92`).
fn read_names(request: &InstallUpdatesRequest) -> Result<Vec<UpdateIdentity>, Refusal> {
    let read = request.updates.iter().map(|name| UpdateIdentity::new(name.update_id.clone(), name.revision));
    let mut names = read.collect::<Result<Vec<_>, _>>().map_err(|_| Refusal::BadRequest)?;
    names.sort();
    if are_install_names(&names) { Ok(names) } else { Err(Refusal::BadRequest) }
}

/// What makes two requests the same (`MT-197`, item 1; `PR-158`).
fn fingerprint(device: &Id, names: &[UpdateIdentity], expires_in_s: Option<u64>) -> Result<[u8; 32], Refusal> {
    let expires = match expires_in_s {
        None => Value::Null,
        Some(seconds) => Value::Int(i64::try_from(seconds).map_err(|_| Refusal::BadRequest)?),
    };
    let payload = Value::Object(BTreeMap::from([
        ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
        ("expires_in_s".to_owned(), expires),
        ("kind".to_owned(), Value::Str("install_updates".to_owned())),
        ("updates".to_owned(), names_value(names)),
    ]));
    Ok(sha256(&json::to_canonical(&payload)))
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/updates/install` (`MT-197`).
pub async fn install(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    let made = try_install(&state.0, granted, &parameters, request_body).await;
    made.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

async fn try_install(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device = parameters.iter().find(|(name, _)| *name == DEVICE_PARAMETER).map(|(_, value)| Id::parse(value));
    let device = device.and_then(Result::ok).ok_or(Refusal::NotFound)?;
    let request: InstallUpdatesRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let names = read_names(&request)?;
    let life_s = request.expires_in_s.unwrap_or(DEFAULT_LIFE_S);
    if !LIFE_S.contains(&life_s) {
        return Err(Refusal::BadRequest);
    }
    let fingerprint = fingerprint(&device, &names, request.expires_in_s)?;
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
            if change.tx.device_installs(&device).await.map_err(failed)? != Some(true) {
                return Err(Refusal::Update(UpdateProblem::InstallUnsupported));
            }
            let report = match change.tx.device_patch_report(&device).await {
                // Nobody can say what a report that cannot be read offers.
                Err(error) if error.kind() == ErrorKind::Invalid => None,
                stored => stored.map_err(failed)?,
            };
            let delivery = change.tx.device_policy_delivery_state(&device).await.map_err(failed)?;
            let settings = settings_in_force(&device, delivery.and_then(|delivery| delivery.compiled).as_ref());
            let is_refused = report.is_none_or(|stored| !judge(&names, &stored.report, &settings, now_ms).is_empty());
            if is_refused {
                return Err(Refusal::Update(UpdateProblem::InstallRefused));
            }
            let job = NewInstallJob {
                id: new_id().map_err(|_| Refusal::Internal)?,
                device: device.clone(),
                author: author.clone(),
                updates: names.clone(),
                created_ms: now_ms,
                expires_ms: now_ms.checked_add(life_s * 1_000).ok_or(Refusal::BadRequest)?,
                request_id: request.request_id.clone(),
                request_fingerprint: fingerprint,
            };
            let EnqueueRequestOutcome::Created(ids) = change.tx.enqueue_install_request(&job).await.map_err(failed)?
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
                    ("device_id".to_owned(), Value::Str(device.as_str().to_owned())),
                    ("expires_ms".to_owned(), Value::Int(expires_ms)),
                    ("kind".to_owned(), Value::Str("install_updates".to_owned())),
                    ("request_id".to_owned(), Value::Str(request.request_id.as_str().to_owned())),
                    ("updates".to_owned(), names_value(&names)),
                ]),
            });
            ids
        }
    };
    let records = change.tx.job_records_by_ids(&ids).await.map_err(failed)?;
    change.commit(state).await?;
    let signers = Signers::default();
    let job = records.first().map(|rec| job_summary(rec, &signers)).ok_or(Refusal::Internal)?;
    Ok(respond::body(StatusCode::CREATED, &InstallUpdatesResponse { job }))
}
