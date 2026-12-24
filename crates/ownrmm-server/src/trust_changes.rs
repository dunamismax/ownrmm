//! Trust changes that a root holder signed, on their way to the PCs (`docs/spec/multi-tenancy.md`, `MT-173` to `MT-175`;
//! `docs/spec/signed-intent.md`, section 23).
//!
//! The server carries them and decides nothing: each PC judges its own by `SI-7`. What is checked here spares the root
//! holder a refusal that comes days later, and protects nobody.

use std::collections::{BTreeMap, HashMap};
use std::sync::Arc;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, CarriedOut, EndedTrustChange, Hold, NewTrustChange, StoredTrustChange, StoredTrustReport,
    TenantSigning, TrustChangeAct, TrustChangeDevice, has_its_list,
};
use ownrmm_proto::api::{
    EmptyRequest, JOB_REQUEST_BYTES, SMALL_REQUEST_BYTES, StoreTrustChangesRequest, StoredTrustChanges,
    TrustChangeInfo, TrustChangeKind, TrustChangeLeftOut, TrustChangeLeftOutReason as LeftOut, TrustChangeRemoval,
    TrustChangeState, TrustChangesPage, TrustPcsDownload,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    Reported, SIGNER_CLOCK_MS, SignedTrustChange, TRUST_PCS, TrustChange, TrustChangesFile, TrustPc, TrustPcsFile,
};
use ownrmm_proto::json::Value;
use ownrmm_proto::sign::{KeyFamily, PublicKey};

use crate::access::Granted;
use crate::authz::{Condition, Facts};
use crate::devices::DEVICE_PARAMETER;
use crate::entropy::new_id;
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};

/// The changes of one page (`MT-175`, item 1).
const PAGE: usize = 100;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn no_query(query: Option<&str>) -> Result<(), Refusal> {
    if query.is_none_or(str::is_empty) { Ok(()) } else { Err(Refusal::BadRequest) }
}

fn number(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn root_key(bytes: &[u8; 32]) -> Option<PublicKey> {
    PublicKey::from_bytes(KeyFamily::TenantRoot, bytes).ok()
}

/// `GET /api/v1/tenants/{tenant_id}/trust-changes/pcs`: the file of PCs for the root holder's tool (`MT-174`, item 1).
pub async fn pcs(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_pcs(&state.0, granted, request.uri().query()).await)
}

async fn try_pcs(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    no_query(query)?;
    let tenant_id = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let limit = u32::try_from(TRUST_PCS).unwrap_or(u32::MAX).saturating_add(1);
    let found = reading.tx.trust_change_pcs(limit).await.map_err(|error| database_refusal(state, &error))?;
    drop(reading);
    let too_many = Refusal::Signing(SigningProblem::TooManyPcs);
    if found.len() > TRUST_PCS {
        return Err(too_many);
    }
    // A PC can report 32 bytes that are no key. No root key signs for it, so it is of no use in the file.
    let pcs: Vec<TrustPc> = found
        .into_iter()
        .filter_map(|pc| {
            Some(TrustPc { target: pc.target, site: pc.site_name, root_key_id: root_key(&pc.root_key)?.key_id() })
        })
        .collect();
    let count = u32::try_from(pcs.len()).unwrap_or(u32::MAX);
    let file = TrustPcsFile { format: 1, tenant_id, made_ms: state.wall.now_ms(), pcs };
    let file = file.to_text().map_err(|_| too_many)?;
    Ok(respond::body(StatusCode::OK, &TrustPcsDownload { file, pcs: count }))
}

/// `GET /api/v1/tenants/{tenant_id}/trust-changes`: how far the changes have come (`MT-175`, item 1).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

/// The state to keep, and the last device of the page before.
fn list_query(query: Option<&str>) -> Result<(Option<TrustChangeState>, Option<Id>), Refusal> {
    let (mut only, mut after) = (None, None);
    for pair in query.unwrap_or_default().split('&').filter(|pair| !pair.is_empty()) {
        match pair.split_once('=') {
            Some(("state", value)) if only.is_none() => {
                only = Some(
                    serde_json::from_value(serde_json::Value::String(value.to_owned()))
                        .map_err(|_| Refusal::BadRequest)?,
                );
            }
            Some(("after", value)) if after.is_none() => {
                after = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok((only, after))
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let (only, after) = list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let tenant = cleared.scope()?.tenant().clone();
    let mut reading = cleared.tenant_read(state).await?;
    let signing = reading.tx.tenant_signing().await.map_err(failed)?.and_then(|settings| settings.signing);
    let found = reading.tx.trust_changes().await.map_err(failed)?;
    drop(reading);

    let now_ms = state.wall.now_ms();
    let mut page = TrustChangesPage::default();
    let mut skipping = after.is_some();
    for one in found {
        let info = change_info(
            &tenant,
            signing.as_ref(),
            (one.device_id, one.hostname, Some(one.site_name)),
            one.change,
            one.report.as_ref(),
            now_ms,
        );
        let count = match info.state {
            TrustChangeState::CarriedOut => &mut page.carried_out,
            TrustChangeState::Refused => &mut page.refused,
            TrustChangeState::Ended => &mut page.ended,
            TrustChangeState::Overtaken => &mut page.overtaken,
            TrustChangeState::HeldBack => &mut page.held_back,
            TrustChangeState::Waiting => &mut page.waiting,
        };
        *count = count.saturating_add(1);
        if skipping {
            skipping = after.as_ref() != Some(&info.device_id);
        } else if only.is_none_or(|only| only == info.state) {
            if page.items.len() < PAGE {
                page.items.push(info);
            } else {
                page.next_cursor = page.items.last().map(|last| last.device_id.clone());
            }
        }
    }
    if skipping {
        // The device that the page before ended with is gone, or its change is. The caller starts again.
        return Err(Refusal::NotFound);
    }
    Ok(respond::body(StatusCode::OK, &page))
}

/// A change as the console is told of it. It names no key and holds no statement.
pub(crate) fn change_info(
    tenant: &Id,
    signing: Option<&TenantSigning>,
    (device_id, hostname, site_name): (Id, String, Option<String>),
    change: StoredTrustChange,
    report: Option<&StoredTrustReport>,
    now_ms: u64,
) -> TrustChangeInfo {
    TrustChangeInfo {
        device_id,
        hostname,
        site_name,
        kind: change.act.kind,
        state: change.state(tenant, signing, report.map(|stored| &stored.report), now_ms),
        signed_ms: change.act.signed_ms,
        stored_ms: change.stored_ms,
        sent_ms: change.sent_ms,
        expires_ms: change.act.expires_ms,
        done_ms: change.done_ms,
        reason: change.reason,
        detail: change.detail,
    }
}

/// `POST /api/v1/tenants/{tenant_id}/trust-changes`: stores what the root holder signed (`MT-174`, items 2 to 4).
pub async fn store(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_store(&state.0, granted, query.as_deref(), request.into_body()).await)
}

async fn try_store(state: &Shared, granted: Granted, query: Option<&str>, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let request: StoreTrustChangesRequest = respond::read_json(body, JOB_REQUEST_BYTES).await?;
    let not_a_file = Refusal::Signing(SigningProblem::ChangesFile);
    let file = TrustChangesFile::parse(&request.file).map_err(|_| not_a_file)?;
    let tenant = cleared.scope()?.tenant().clone();
    let actor = cleared.operator().id.clone();
    if *file.tenant_id() != tenant {
        return Err(not_a_file);
    }
    let kind = if file.new_root().is_some() { TrustChangeKind::ReplaceRoot } else { TrustChangeKind::Leave };
    let (serial, signed_ms, expires_ms) = (file.serial(), file.signed_ms(), file.expires_ms());
    let new_root = file.new_root().map(|new| (new.root.to_bytes(), new.min_list_serial));
    let mut signed: HashMap<Id, SignedTrustChange> =
        file.into_changes().into_iter().map(|one| (one.change.target.device_id.clone(), one)).collect();
    let mut devices: Vec<Id> = signed.keys().cloned().collect();
    devices.sort_unstable();

    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    if expires_ms <= now_ms || signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(Refusal::Signing(SigningProblem::ChangesTime));
    }
    let signing = change.tx.tenant_signing().await.map_err(failed)?.and_then(|settings| settings.signing);
    if !has_its_list(new_root, signing.as_ref(), now_ms) {
        return Err(Refusal::Signing(SigningProblem::NewRootFirst));
    }
    let found = change.tx.lock_devices_for_trust_changes(&devices).await.map_err(failed)?;

    let mut left_out: Vec<TrustChangeLeftOut> = Vec::new();
    let mut removals = Vec::new();
    // The PCs of one file can trust one root key alone, since one key signed it. It is the one that they reported.
    let mut act: Option<TrustChangeAct> = None;
    let (mut rows, mut kept): (Vec<NewTrustChange>, u32) = (Vec::new(), 0);
    for device in &found {
        let Some(one) = signed.remove(&device.target.device_id) else { continue };
        match judge(&tenant, device, &one, (kind, new_root)) {
            Err(reason) => left_out.push(left(&one, reason)),
            Ok((root_key, statement, waits_already)) => {
                if kind == TrustChangeKind::Leave && device.removal_waits {
                    let (device_id, hostname) = (device.target.device_id.clone(), device.target.hostname.clone());
                    removals.push(TrustChangeRemoval { device_id, hostname });
                }
                act.get_or_insert(TrustChangeAct { kind, serial, signed_ms, expires_ms, root_key, new_root });
                if waits_already {
                    kept = kept.saturating_add(1);
                } else {
                    let row_id = new_id().map_err(|_| Refusal::Internal)?;
                    rows.push(NewTrustChange { row_id, device_id: device.target.device_id.clone(), statement });
                }
            }
        }
    }
    left_out.extend(signed.values().map(|one| left(one, LeftOut::NoSuchPc)));
    left_out.sort_by(|one, other| (&one.hostname, &one.device_id).cmp(&(&other.hostname, &other.device_id)));

    if let Some(act) = act {
        change.tx.store_trust_changes(&act, &rows, &actor, now_ms).await.map_err(failed)?;
        for row in &rows {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor.clone()),
                action: "device.trust_change_store".to_owned(),
                target: Some(("device".to_owned(), Some(row.device_id.clone()))),
                detail: act_detail(&act),
            });
        }
    }
    let stored = u32::try_from(rows.len()).unwrap_or(u32::MAX).saturating_add(kept);
    // PR-207: every connected PC that a change waits for is sent it now, whether or not this request is still there.
    let (channels, woken) = (Arc::clone(&state.channels), tenant);
    change.commit_then(state, move || channels.wake_trust_of_tenant(&woken)).await?;
    Ok(respond::body(StatusCode::OK, &StoredTrustChanges { kind, expires_ms, stored, left_out, removals }))
}

fn act_detail(act: &TrustChangeAct) -> BTreeMap<String, Value> {
    let key_id = |bytes: &[u8; 32]| root_key(bytes).map_or(Value::Null, |key| Value::Str(key.key_id()));
    let mut detail = BTreeMap::from([
        ("expires_ms".to_owned(), number(act.expires_ms)),
        ("kind".to_owned(), Value::Str(act.kind.as_str().to_owned())),
        ("root_key_id".to_owned(), key_id(&act.root_key)),
        ("serial".to_owned(), number(act.serial)),
    ]);
    if let Some((new, _)) = &act.new_root {
        detail.insert("new_root_key_id".to_owned(), key_id(new));
    }
    detail
}

fn left(one: &SignedTrustChange, reason: LeftOut) -> TrustChangeLeftOut {
    let target = &one.change.target;
    TrustChangeLeftOut { device_id: target.device_id.clone(), hostname: target.hostname.clone(), reason }
}

/// Judges one PC's change by what the server knows of that PC (`MT-174`, item 3): the root key that signed it, its text, and
/// whether that very change waits already.
fn judge(
    tenant: &Id,
    device: &TrustChangeDevice,
    one: &SignedTrustChange,
    (kind, new_root): (TrustChangeKind, Option<([u8; 32], u64)>),
) -> Result<([u8; 32], String, bool), LeftOut> {
    let signed = &one.change;
    if signed.target.device_key != device.target.device_key {
        return Err(LeftOut::WrongDevice);
    }
    let report = device.report.as_ref().map(|stored| &stored.report);
    let anchor = match report.map(|report| report.reported()) {
        None | Some(Reported::Nothing | Reported::NoAnchor) => return Err(LeftOut::NotInMode),
        Some(Reported::NoRecord) => return Err(LeftOut::NoRecord),
        Some(Reported::Anchor(anchor)) => anchor,
    };
    let root = root_key(&anchor.root.0).filter(|root| anchor.tenant_id == *tenant && one.is_signed_by(root));
    let root = root.ok_or(LeftOut::OtherRoot)?;
    if signed.signed_ms <= anchor.mark_ms {
        return Err(LeftOut::TooOld);
    }
    let text = serde_json::to_string(&one.envelope).map_err(|_| LeftOut::StaleSerial)?;
    let accepted = report.and_then(|report| report.change_serial).unwrap_or(0);
    let mut waits_already = false;
    if let Some(stored) = &device.change {
        waits_already = stored.statement.as_ref() == Some(&text);
        // The very same act that this PC refused may be given again: its name may be the signed one now.
        let TrustChange { serial, signed_ms, expires_ms, .. } = *signed;
        let same = TrustChangeAct { kind, serial, signed_ms, expires_ms, root_key: root.to_bytes(), new_root };
        let again = stored.statement.is_none() && stored.act == same;
        if stored.act.serial >= signed.serial && !waits_already && !again {
            return Err(LeftOut::StaleSerial);
        }
    }
    if signed.serial <= accepted {
        return Err(LeftOut::StaleSerial);
    }
    if signed.target.hostname != device.target.hostname {
        return Err(LeftOut::WrongHostname);
    }
    Ok((root.to_bytes(), text, waits_already))
}

/// `POST /api/v1/tenants/{tenant_id}/trust-changes/{device_id}/cancel`: takes a change off this server (`MT-174`, item 5).
pub async fn cancel(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_cancel(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_cancel(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().holds(Condition::LoosensTenantSetting))?;
    no_query(query)?;
    let device_id = parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)?;
    let _: EmptyRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let found = change.tx.lock_devices_for_trust_changes(std::slice::from_ref(&device_id)).await.map_err(failed)?;
    let stored = found.into_iter().next().and_then(|device| device.change).ok_or(Refusal::NotFound)?;
    if stored.done_ms.is_some() {
        return Err(Refusal::Conflict);
    }
    change.tx.drop_trust_change(&device_id).await.map_err(failed)?;
    let now_ms = change.now_ms;
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "device.trust_change_cancel".to_owned(),
        target: Some(("device".to_owned(), Some(device_id))),
        detail: act_detail(&stored.act),
    });
    change.commit(state).await?;
    Ok(respond::no_content())
}

/// The entry for a change that a PC says it has carried out (`MT-175`, item 3).
pub(crate) fn carried_out_entry(device_id: &Id, done: CarriedOut, now_ms: u64) -> AuditRecord {
    let kind = done.kind.map_or(Value::Null, |kind| Value::Str(kind.as_str().to_owned()));
    entry(device_id, "device.trust_change_done", now_ms, [("kind", kind), ("serial", number(done.serial))])
}

/// The entry for a change that a PC refused for good (`MT-175`, item 4). The reason is the PC's own word, a name.
pub(crate) fn refused_entry(device_id: &Id, ended: EndedTrustChange, reason: &str, now_ms: u64) -> AuditRecord {
    let detail = [
        ("kind", Value::Str(ended.kind.as_str().to_owned())),
        ("reason", Value::Str(reason.to_owned())),
        ("serial", number(ended.serial)),
    ];
    entry(device_id, "device.trust_change_refused", now_ms, detail)
}

fn entry<const N: usize>(device_id: &Id, action: &str, time_ms: u64, detail: [(&str, Value); N]) -> AuditRecord {
    AuditRecord {
        time_ms,
        actor: AuditActor::Device(device_id.clone()),
        action: action.to_owned(),
        target: Some(("device".to_owned(), Some(device_id.clone()))),
        detail: detail.into_iter().map(|(name, value)| (name.to_owned(), value)).collect(),
    }
}
