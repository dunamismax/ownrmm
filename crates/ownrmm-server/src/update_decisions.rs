//! Approving, holding and declining Windows updates, for one tenant and for all of them, and the exceptions beside them
//! (`docs/spec/multi-tenancy.md`, `MT-183` to `MT-187`, `MT-189`; `docs/spec/patching.md`, `WU-59` to `WU-62`, `WU-94` to
//! `WU-97`, `WU-121` to `WU-129`).
//!
//! A preview and a commit judge in the same order and with the same code. A commit does it again under its locks, and takes
//! nothing from the preview but the two versions that it must send back.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    ActiveDevicePolicyInput, AuditRecord, EndedDecision, Hold, NewDecision, PolicyTarget, RecordClosingException,
    SetDecision, SetPatchLatencyTargets, StoredDecision, StoredPatchLatencyTargets, SuperAdminView, TargetedDecision,
    TenantPolicies, TenantTx, UpdateException,
};
use ownrmm_policy::{DecisionEffect, DecisionLayer, OuterEffect, effect_of_deciding, effect_of_withdrawing};
use ownrmm_proto::api::{
    ApiPolicyTarget, CreateUpdateExceptionRequest, DecideGlobalUpdateRequest, DecideUpdateRequest,
    EndedUpdateDecisionInfo, GlobalUpdateDecisionPreviewResponse, GlobalUpdateDecisionResponse,
    GlobalUpdateDecisionWithdrawalResponse, Page, PatchLatencyTargetsResponse, PolicyLevel,
    PreviewGlobalUpdateDecisionRequest, PreviewUpdateDecisionRequest, SMALL_REQUEST_BYTES,
    SetPatchLatencyTargetsRequest, UpdateDecisionEnd, UpdateDecisionInfo, UpdateDecisionKind,
    UpdateDecisionPreviewResponse, UpdateDecisionResponse, UpdateDecisionWithdrawalResponse, UpdateExceptionInfo,
    UpdateOuterEffect, WithdrawGlobalUpdateDecisionRequest, WithdrawUpdateDecisionRequest, is_update_reason,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::json::Value;
use ownrmm_proto::policy::{ApprovalLimit, UpdateDecision, UpdateKey};
use tokio::sync::OwnedSemaphorePermit;

use crate::access::{Change as ChangeInFlight, Cleared, Granted};
use crate::authz::{Action, Condition, Facts, Verdict, decide as judge_row};
use crate::entropy::new_id;
use crate::policy_api::{
    audit_target_fields, from_api_target, load_global, persist_delivery_compiles, reached, read_levels, to_api_target,
    wake_devices,
};
use crate::policy_change::{Change, Judged, Kind, ProtectionPreviewInput};
use crate::policy_input::{GlobalLevel, Spot, TenantLevels};
use crate::respond::{self, Refusal, UpdateProblem};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::turns::Turn;
use crate::update_effect::{
    Beginning, Limits, Scene, Tally, add_effect, add_limits, beside, is_reported, limit_fields, proposed,
};

/// Path parameter naming a decision.
pub const DECISION_PARAMETER: &str = "decision_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

// ------------------------------------------------------------------- what a request says

fn read_key(text: &str) -> Result<UpdateKey, Refusal> {
    UpdateKey::parse(text).map_err(|_| Refusal::BadRequest)
}

fn read_reason(text: String) -> Result<String, Refusal> {
    if is_update_reason(&text) { Ok(text) } else { Err(Refusal::Update(UpdateProblem::Reason)) }
}

fn decision_id(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == DECISION_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// Reads a decision. `None` is an approval without a limit, which only a preview may ask about (`WU-129`).
fn read_decision(
    kind: UpdateDecisionKind,
    key: &UpdateKey,
    through_revision: Option<u32>,
    released_through_ms: Option<u64>,
) -> Result<Option<UpdateDecision>, Refusal> {
    let limit = match (through_revision, released_through_ms) {
        (None, None) => None,
        (Some(revision), None) => Some(ApprovalLimit::ThroughRevision(revision)),
        (None, Some(at_ms)) => Some(ApprovalLimit::ReleasedThroughMs(at_ms)),
        (Some(_), Some(_)) => return Err(Refusal::Update(UpdateProblem::Limit)),
    };
    let decision = match (kind, limit) {
        (UpdateDecisionKind::Approve, None) => return Ok(None),
        (UpdateDecisionKind::Approve, Some(limit)) => UpdateDecision::Approve(limit),
        (UpdateDecisionKind::Hold, None) => UpdateDecision::Hold,
        (UpdateDecisionKind::Decline, None) => UpdateDecision::Decline,
        (UpdateDecisionKind::Hold | UpdateDecisionKind::Decline, Some(_)) => {
            return Err(Refusal::Update(UpdateProblem::Limit));
        }
    };
    if decision.fits(key) { Ok(Some(decision)) } else { Err(Refusal::Update(UpdateProblem::Limit)) }
}

const fn limit_of(decision: UpdateDecision) -> Option<ApprovalLimit> {
    match decision {
        UpdateDecision::Approve(limit) => Some(limit),
        UpdateDecision::Hold | UpdateDecision::Decline => None,
    }
}

const fn kind_of(decision: UpdateDecision) -> UpdateDecisionKind {
    match decision {
        UpdateDecision::Approve(_) => UpdateDecisionKind::Approve,
        UpdateDecision::Hold => UpdateDecisionKind::Hold,
        UpdateDecision::Decline => UpdateDecisionKind::Decline,
    }
}

/// A place among the previews that run (`MT-187`), held to the end of one.
struct PreviewPlace {
    _of_all: Option<OwnedSemaphorePermit>,
    _place: OwnedSemaphorePermit,
    _turn: Turn,
}

/// Waits for a place among the previews, first behind the operator's own and then behind the others. The caller holds no
/// connection and no turn of a change. Nobody can fill the queue for everybody: one operator has one preview that runs and a
/// few that wait, at most `bounds.update_previews_waiting` wait altogether across both per-operator turns and semaphore
/// places (`MT-187`), and a look at every tenant leaves the other places free.
async fn preview_place(state: &Shared, operator: &Id, is_of_all: bool) -> Result<PreviewPlace, Refusal> {
    let since = tokio::time::Instant::now();
    // Per-operator 429 is checked before aggregate 503 inside `preview_turns.take`.
    let turn = state.preview_turns.take(operator).await?;
    let mut of_all = if is_of_all { Arc::clone(&state.update_preview_of_all).try_acquire_owned().ok() } else { None };
    let need_of_all = is_of_all && of_all.is_none();
    if !need_of_all && let Ok(place) = Arc::clone(&state.update_previews).try_acquire_owned() {
        return Ok(PreviewPlace { _of_all: of_all, _place: place, _turn: turn });
    }
    // We must wait for a running place: reserve 1 slot in the shared aggregate wait cap (`MT-187`)
    // without double-counting (the operator's `preview_turns` wait already ended when `turn` was acquired).
    let _wait = state.preview_turns.reserve_wait()?;
    let mut stopping = state.preview_turns.subscribe_stop();
    let deadline = since + state.bounds.turn_wait;
    let places = async {
        if need_of_all {
            of_all = Some(Arc::clone(&state.update_preview_of_all).acquire_owned().await?);
        }
        let place = Arc::clone(&state.update_previews).acquire_owned().await?;
        Ok::<_, tokio::sync::AcquireError>((of_all, place))
    };
    tokio::pin!(places);
    let got = tokio::select! {
        biased;
        _ = stopping.wait_for(|stopping| *stopping) => None,
        () = tokio::time::sleep_until(deadline) => {
            state.preview_turns.note_wait_timeout();
            None
        }
        res = &mut places => Some(res),
    };
    let (of_all, place) = match got {
        Some(Ok((of_all, place))) => {
            if *stopping.borrow() {
                return Err(Refusal::Unavailable);
            }
            if tokio::time::Instant::now() >= deadline {
                state.preview_turns.note_wait_timeout();
                return Err(Refusal::Unavailable);
            }
            (of_all, place)
        }
        Some(Err(_)) | None => return Err(Refusal::Unavailable),
    };
    // `_wait` drops here as the caller transitions from waiting to running.
    Ok(PreviewPlace { _of_all: of_all, _place: place, _turn: turn })
}

/// The query of a list: whether the history is asked for, and the last row of the page before.
#[derive(Debug, Default, PartialEq, Eq)]
struct ListQuery {
    ended: bool,
    after: Option<(u64, Id)>,
}

/// Reads `ended=true` and `after=<ms>.<id>`, each at most once.
fn read_list_query(query: Option<&str>, may_ask_for_ended: bool) -> Result<ListQuery, Refusal> {
    let mut read = ListQuery::default();
    for part in query.filter(|query| !query.is_empty()).into_iter().flat_map(|query| query.split('&')) {
        match part.split_once('=') {
            Some(("ended", "true")) if may_ask_for_ended && !read.ended => read.ended = true,
            Some(("after", cursor)) if read.after.is_none() => {
                let (at_ms, id) = cursor.split_once('.').ok_or(Refusal::BadRequest)?;
                read.after = Some((read_ms(at_ms)?, Id::parse(id).map_err(|_| Refusal::BadRequest)?));
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(read)
}

/// Reads a time of a cursor, written in one way.
pub(crate) fn read_ms(text: &str) -> Result<u64, Refusal> {
    let at_ms: u64 = text.parse().map_err(|_| Refusal::BadRequest)?;
    let is_canonical =
        at_ms.to_string() == text && i64::try_from(at_ms).is_ok_and(|ms| ms <= ownrmm_proto::json::MAX_INT);
    if is_canonical { Ok(at_ms) } else { Err(Refusal::BadRequest) }
}

fn page<R, T: serde::Serialize>(
    rows: Vec<R>,
    limit: u32,
    cursor: impl Fn(&R) -> (u64, &Id),
    info: impl Fn(R) -> T,
) -> Response {
    let is_full = rows.len() >= usize::try_from(limit).unwrap_or(usize::MAX);
    let next_cursor = rows.last().filter(|_| is_full).map(|last| {
        let (at_ms, id) = cursor(last);
        format!("{at_ms}.{id}")
    });
    respond::body(StatusCode::OK, &Page { items: rows.into_iter().map(info).collect::<Vec<T>>(), next_cursor })
}

// ------------------------------------------------------------------- what an answer says

fn decision_info(target: Option<&PolicyTarget>, stored: &StoredDecision) -> UpdateDecisionInfo {
    let (through_revision, released_through_ms) = limit_fields(limit_of(stored.decision));
    UpdateDecisionInfo {
        id: stored.id.clone(),
        key: stored.key.to_string(),
        target: target.map(to_api_target),
        decision: kind_of(stored.decision),
        through_revision,
        released_through_ms,
        locked: stored.locked,
        reason: stored.reason.clone(),
        version: stored.version,
        decided_by: stored.decided_by.clone(),
        decided_ms: stored.decided_ms,
    }
}

fn level_named(text: &str) -> PolicyLevel {
    match text {
        "site" => PolicyLevel::Site,
        "ring" => PolicyLevel::Ring,
        "tag" => PolicyLevel::Tag,
        "device" => PolicyLevel::Device,
        // A constraint of the database allows nothing else.
        _ => PolicyLevel::Tenant,
    }
}

fn ended_info(ended: EndedDecision) -> EndedUpdateDecisionInfo {
    let decision = ended.decision;
    let (through_revision, released_through_ms) = limit_fields(limit_of(decision.decision));
    EndedUpdateDecisionInfo {
        id: decision.id,
        key: decision.key.to_string(),
        level: ended.level.as_deref().map_or(PolicyLevel::Global, level_named),
        target: ended.target,
        decision: kind_of(decision.decision),
        through_revision,
        released_through_ms,
        locked: decision.locked,
        reason: decision.reason,
        version: decision.version,
        decided_by: decision.decided_by,
        decided_ms: decision.decided_ms,
        ended: match ended.ended {
            ownrmm_db::DecisionEnd::Withdrawn => UpdateDecisionEnd::Withdrawn,
            ownrmm_db::DecisionEnd::Replaced => UpdateDecisionEnd::Replaced,
            ownrmm_db::DecisionEnd::TargetDeleted => UpdateDecisionEnd::TargetDeleted,
        },
        ended_by: ended.ended_by,
        ended_ms: ended.ended_ms,
        ended_reason: ended.ended_reason,
    }
}

const fn outer_info(outer: OuterEffect) -> UpdateOuterEffect {
    match outer {
        OuterEffect::Widens => UpdateOuterEffect::Widens,
        OuterEffect::Narrows => UpdateOuterEffect::Narrows,
        OuterEffect::Same => UpdateOuterEffect::Same,
    }
}

fn int(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

/// A decision in an audit entry: what it says, its limit and its lock.
fn audited(decision: Option<&StoredDecision>) -> Value {
    let Some(stored) = decision else { return Value::Null };
    let mut members = BTreeMap::from([
        ("decision".to_owned(), Value::Str(stored.decision.as_str().to_owned())),
        ("locked".to_owned(), Value::Bool(stored.locked)),
    ]);
    match limit_of(stored.decision) {
        Some(ApprovalLimit::ThroughRevision(revision)) => {
            members.insert("through_revision".to_owned(), int(u64::from(revision)));
        }
        Some(ApprovalLimit::ReleasedThroughMs(at_ms)) => {
            members.insert("released_through_ms".to_owned(), int(at_ms));
        }
        None => {}
    }
    Value::Object(members)
}

/// What every entry about a decision says (`MT-185`).
fn audit_detail(
    key: &UpdateKey,
    reason: &str,
    before: Option<&StoredDecision>,
    after: Option<&StoredDecision>,
) -> BTreeMap<String, Value> {
    let locked = after.or(before).is_some_and(|decision| decision.locked);
    let mut detail = BTreeMap::from([
        ("key".to_owned(), Value::Str(key.to_string())),
        ("locked".to_owned(), Value::Bool(locked)),
        ("reason".to_owned(), Value::Str(reason.to_owned())),
        ("before".to_owned(), audited(before)),
        ("after".to_owned(), audited(after)),
    ]);
    if let Some(after) = after {
        detail.insert("version".to_owned(), int(after.version));
    }
    detail
}

// ------------------------------------------------------------------- judging in a tenant

/// What a tenant has, as one snapshot or as a commit's locks show it.
struct Ground {
    global: GlobalLevel,
    revision: u64,
    rows: TenantPolicies,
    levels: TenantLevels,
}

impl Ground {
    async fn load(tx: &mut TenantTx, tenant: &Id, state: &Shared) -> Result<Self, Refusal> {
        let global = load_global(tx, state).await?;
        let loaded = tx.load_tenant_policies().await;
        let (revision, rows) = loaded.map_err(|error| database_refusal(state, &error))?;
        let levels = read_levels(tenant, &rows)?;
        Ok(Self { global, revision, rows, levels })
    }

    fn in_force(&self, target: &PolicyTarget, key: &UpdateKey) -> Option<&StoredDecision> {
        let found = self.rows.decisions.iter().find(|made| made.target == *target && made.decision.key == *key);
        found.map(|made| &made.decision)
    }

    fn by_id(&self, id: &Id) -> Result<&TargetedDecision, Refusal> {
        self.rows.decisions.iter().find(|made| made.decision.id == *id).ok_or(Refusal::NotFound)
    }
}

/// A change of one decision.
struct Deciding {
    target: PolicyTarget,
    key: UpdateKey,
    /// The one that is there now.
    before: Option<StoredDecision>,
    /// The one that takes its place. `None` for a withdrawal.
    after: Option<StoredDecision>,
}

impl Deciding {
    fn levels_after(&self, levels: &TenantLevels) -> TenantLevels {
        let mut after = levels.clone();
        match (&self.after, &self.before) {
            (Some(made), _) => after.decide(&self.target, made),
            (None, Some(gone)) => after.withdraw(&self.target, &gone.id),
            (None, None) => {}
        }
        after
    }

    /// What it does to what the wider levels say (`WU-96`). They are those that hold the whole target.
    async fn outer(&self, tx: &mut TenantTx, ground: &Ground, state: &Shared) -> Result<DecisionEffect, Refusal> {
        let none = DecisionEffect { outer: None, refused_by: None };
        let spot = match &self.target {
            PolicyTarget::Device(device) => {
                let place = tx.read_device_placement(device).await.map_err(|error| database_refusal(state, &error))?;
                let Some(place) = place else { return Ok(none) };
                Spot {
                    device: device.clone(),
                    site: Some(place.site_id),
                    ring: Some(place.ring),
                    tags: place.tags.into_iter().map(|tag| tag.id).collect(),
                }
            }
            target => {
                let mut spot = Spot { device: Id::from_bytes([0; 16]), site: None, ring: None, tags: Vec::new() };
                match target {
                    PolicyTarget::Site(site) => spot.site = Some(site.clone()),
                    PolicyTarget::Ring(ring) => spot.ring = Some(*ring),
                    PolicyTarget::Tag(tag) => spot.tags.push(tag.clone()),
                    PolicyTarget::Tenant | PolicyTarget::Device(_) => {}
                }
                spot
            }
        };
        let own = |levels: &TenantLevels, id: &Id| {
            let heard = levels.heard(&ground.global, &spot, &self.key, None);
            heard.into_iter().find(|layer| layer.source.decision_id == *id)
        };
        let wider = ground.levels.heard(&ground.global, &spot, &self.key, Some(&self.target));
        let wider: Vec<&DecisionLayer> = wider.iter().collect();
        Ok(match (&self.after, &self.before) {
            (Some(made), _) => {
                own(&self.levels_after(&ground.levels), &made.id).map_or(none, |made| effect_of_deciding(&wider, &made))
            }
            (None, Some(gone)) => {
                own(&ground.levels, &gone.id).map_or(none, |gone| effect_of_withdrawing(&wider, &gone))
            }
            (None, None) => none,
        })
    }

    /// Compiles every device that it reaches (`MT-186`), and refuses what a bound refuses (`WU-126`).
    async fn judge(
        &self,
        ground: &Ground,
        devices: Vec<ActiveDevicePolicyInput>,
        tags: BTreeMap<Id, Vec<Id>>,
        is_preview: bool,
        protection: Option<ProtectionPreviewInput>,
        state: &Shared,
    ) -> Result<Judged, Refusal> {
        // Where nobody stands, only a bound can speak, and none does about a withdrawal.
        let (kind, targets) = match &self.after {
            Some(_) => (Kind::Updates, vec![self.target.clone()]),
            None => (Kind::Withdrawal, Vec::new()),
        };
        let change = Change {
            kind,
            global: ground.global.clone(),
            before: ground.levels.clone(),
            after: self.levels_after(&ground.levels),
            devices,
            tags,
            moved: None,
            targets,
            is_preview,
        };
        change.judge_with_protection(state, protection).await.map_err(|refusal| match refusal {
            Refusal::Conflict => Refusal::Update(UpdateProblem::NoRoom),
            other => other,
        })
    }

    fn is_in_force(&self) -> bool {
        match (&self.before, &self.after) {
            (Some(before), Some(after)) => before.decision == after.decision && before.locked == after.locked,
            _ => false,
        }
    }

    /// Whether whoever does it must be allowed to edit a policy too (`WU-123`).
    fn binds_other_levels(&self) -> bool {
        [&self.before, &self.after].into_iter().flatten().any(|decision| decision.locked)
    }
}

/// `404` for a target that this tenant does not have, and `409` for a device that is revoked (`MT-183`).
async fn check_target(tx: &mut TenantTx, target: &PolicyTarget, state: &Shared) -> Result<(), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let is_there = match target {
        PolicyTarget::Tenant | PolicyTarget::Ring(_) => true,
        PolicyTarget::Site(site) => tx.site_exists(site).await.map_err(failed)?,
        PolicyTarget::Tag(tag) => tx.tag_by_id(tag).await.map_err(failed)?.is_some(),
        PolicyTarget::Device(device) => match tx.device_revoked_status(device).await.map_err(failed)? {
            Some(true) => return Err(Refusal::DeviceRevoked),
            found => found.is_some(),
        },
    };
    if is_there { Ok(()) } else { Err(Refusal::NotFound) }
}

/// The row "Create, edit or assign a policy". A decision never weakens Defender and never begins or stops patching.
fn policy_facts() -> Facts {
    Facts::none().rules_out(Condition::WeakensDefender)
}

fn ids_of(devices: &[ActiveDevicePolicyInput]) -> Vec<Id> {
    devices.iter().map(|device| device.device_id.clone()).collect()
}

fn scene(
    ground: &Ground,
    deciding: &Deciding,
    devices: &[ActiveDevicePolicyInput],
    tags: &BTreeMap<Id, Vec<Id>>,
    state: &Shared,
) -> Scene {
    Scene {
        before: (ground.global.clone(), ground.levels.clone()),
        after: (ground.global.clone(), deciding.levels_after(&ground.levels)),
        devices: devices.iter().map(|device| (device.device_id.clone(), device.clone())).collect(),
        tags: tags.clone(),
        key: deciding.key.clone(),
        target: Some(deciding.target.clone()),
        made: deciding.after.as_ref().map(|made| made.id.clone()),
        builtins: state.builtins.clone(),
    }
}

/// A decision that nobody has stored yet.
fn made(
    key: &UpdateKey,
    decision: UpdateDecision,
    locked: bool,
    reason: &str,
    before: Option<&StoredDecision>,
    by: &Id,
    now_ms: u64,
) -> Result<StoredDecision, Refusal> {
    Ok(StoredDecision {
        id: new_id().map_err(|_| Refusal::Internal)?,
        key: key.clone(),
        decision,
        locked,
        reason: reason.to_owned(),
        version: before.map_or(1, |before| before.version + 1),
        decided_by: by.clone(),
        decided_ms: now_ms,
    })
}

// ------------------------------------------------------------------- the routes of a tenant

/// `GET /api/v1/tenants/{tenant_id}/update-decisions` (`MT-183`).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = read_list_query(query, true)?;
    let after = query.after.as_ref().map(|(at_ms, id)| (*at_ms, id));
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit = state.bounds.update_rows_page;
    let mut reading = cleared.tenant_read(state).await?;
    if query.ended {
        let rows = reading.tx.ended_update_decisions(after, limit).await.map_err(failed)?;
        return Ok(page(rows, limit, |row| (row.ended_ms, &row.decision.id), ended_info));
    }
    let mut rows = reading.tx.update_decisions().await.map_err(failed)?;
    let place = |row: &TargetedDecision| (row.decision.decided_ms, row.decision.id.clone());
    rows.sort_by_key(|row| std::cmp::Reverse(place(row)));
    rows.retain(|row| query.after.as_ref().is_none_or(|after| place(row) < *after));
    rows.truncate(usize::try_from(limit).unwrap_or(usize::MAX));
    Ok(page(
        rows,
        limit,
        |row| (row.decision.decided_ms, &row.decision.id),
        |row| decision_info(Some(&row.target), &row.decision),
    ))
}

/// `POST /api/v1/tenants/{tenant_id}/update-decisions/preview` (`WU-95`, `WU-125`).
pub async fn preview(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_preview(&state.0, granted, request_body).await)
}

async fn try_preview(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: PreviewUpdateDecisionRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let (by, now_ms) = (cleared.operator().id.clone(), state.wall.now_ms());
    let tenant = cleared.scope()?.tenant().clone();
    // The limits do not depend on the database, so what is wrong with a request is said first, as at the commit.
    let asked = match &request {
        PreviewUpdateDecisionRequest::Decide { key, decision, through_revision, released_through_ms, .. } => {
            let key = read_key(key)?;
            let decision = read_decision(*decision, &key, *through_revision, *released_through_ms)?;
            Some((key, decision))
        }
        PreviewUpdateDecisionRequest::Withdraw { .. } => None,
    };
    let _place = preview_place(state, &by, false).await?;
    let mut reading = cleared.tenant_read(state).await?;
    if reading.tenant_archived {
        return Err(Refusal::Conflict);
    }
    let ground = Ground::load(&mut reading.tx, &tenant, state).await?;

    let mut deciding = match &request {
        PreviewUpdateDecisionRequest::Decide { target, .. } => {
            let (target, (key, _)) = (from_api_target(target), asked.clone().ok_or(Refusal::Internal)?);
            check_target(&mut reading.tx, &target, state).await?;
            let before = ground.in_force(&target, &key).cloned();
            Deciding { target, key, before, after: None }
        }
        PreviewUpdateDecisionRequest::Withdraw { decision_id } => {
            let TargetedDecision { target, decision } = ground.by_id(decision_id)?.clone();
            Deciding { target, key: decision.key.clone(), before: Some(decision), after: None }
        }
    };
    let wants_lock = matches!(request, PreviewUpdateDecisionRequest::Decide { locked: true, .. });
    if (wants_lock || deciding.binds_other_levels())
        && judge_row(Action::EditPolicy, reading.role, policy_facts()) == Verdict::Denied
    {
        return Err(Refusal::PermissionDenied);
    }

    let targets = [deciding.target.clone()];
    let (devices, tags) = reached(&mut reading.tx, &targets, true, state).await?;
    let mut limits = Limits::new();
    if let (Some((_, decision)), PreviewUpdateDecisionRequest::Decide { locked, .. }) = (&asked, &request) {
        let mut decision = *decision;
        if decision.is_none_or(|decision| limit_of(decision).is_some()) {
            limits = add_limits(&mut reading.tx, &ids_of(&devices), &deciding.key, limits, now_ms, state).await?;
            decision = decision.or_else(|| proposed(&limits).map(UpdateDecision::Approve));
        }
        if let Some(decision) = decision {
            deciding.after = Some(made(&deciding.key, decision, *locked, "", deciding.before.as_ref(), &by, now_ms)?);
            let is_gone = limit_of(decision).is_some_and(|limit| !limits.contains_key(&limit));
            if is_gone && !deciding.is_in_force() {
                return Err(Refusal::Update(UpdateProblem::NotReported));
            }
            let is_full = ground.rows.decisions.len() >= count(state.bounds.update_decisions_per_tenant);
            if is_full && deciding.before.is_none() {
                return Err(Refusal::Update(UpdateProblem::Full));
            }
        }
    }

    // An approval that no device allows changes nothing: its preview says who was asked, and that there is no limit.
    let changes_anything = deciding.after.is_some() || asked.is_none();
    let stage = if changes_anything {
        scene(&ground, &deciding, &devices, &tags, state)
    } else {
        Scene {
            after: (ground.global.clone(), ground.levels.clone()),
            ..scene(&ground, &deciding, &devices, &tags, state)
        }
    };
    let tally = add_effect(Arc::new(stage), &mut reading.tx, Tally::default(), now_ms, state).await?;
    let device_ids = ids_of(&devices);
    let protection_input =
        crate::protection::load_preview_input(&mut reading.tx, &tenant, &device_ids, now_ms, state).await?;
    let (mut judged, mut outer) = (Judged::default(), DecisionEffect { outer: None, refused_by: None });
    if changes_anything && !deciding.is_in_force() {
        outer = deciding.outer(&mut reading.tx, &ground, state).await?;
        drop(reading);
        judged = deciding.judge(&ground, devices, tags, true, Some(protection_input), state).await?;
    } else {
        judged.protection = ownrmm_proto::api::PolicyProtectionPreview {
            signed_script_mode: protection_input.signed_script_mode,
            exceptions_list_valid: protection_input.exceptions_list_valid,
            ..ownrmm_proto::api::PolicyProtectionPreview::default()
        };
    }
    let judged_limit = deciding.after.as_ref().and_then(|made| limit_of(made.decision));
    let (through_revision, released_through_ms) = limit_fields(judged_limit);
    Ok(respond::body(
        StatusCode::OK,
        &UpdateDecisionPreviewResponse {
            tenant_revision: ground.revision,
            global_version: ground.global.global_policy_version,
            decision: deciding.before.as_ref().map(|before| decision_info(Some(&deciding.target), before)),
            is_in_force: deciding.is_in_force(),
            through_revision,
            released_through_ms,
            outer_effect: outer.outer.map(outer_info),
            refused_by: outer.refused_by,
            effect: tally.into_effect(&limits, state),
            changed_device_count: judged.changed_device_count,
            kept_device_count: judged.kept_device_count,
            protection: judged.protection,
        },
    ))
}

fn count(bound: u32) -> usize {
    usize::try_from(bound).unwrap_or(usize::MAX)
}

/// `POST /api/v1/tenants/{tenant_id}/update-decisions` (`MT-184`).
pub async fn decide(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_decide(&state.0, granted, request_body).await)
}

async fn try_decide(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: DecideUpdateRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let key = read_key(&request.key)?;
    let decision = read_decision(request.decision, &key, request.through_revision, request.released_through_ms)?
        .ok_or(Refusal::Update(UpdateProblem::Limit))?;
    let reason = read_reason(request.reason)?;
    let target = from_api_target(&request.target);
    let (by, tenant) = (cleared.operator().id.clone(), cleared.scope()?.tenant().clone());
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    check_target(&mut change.tx, &target, state).await?;
    let ground = Ground::load(&mut change.tx, &tenant, state).await?;
    let before = ground.in_force(&target, &key).cloned();
    let after = made(&key, decision, request.locked, &reason, before.as_ref(), &by, now_ms)?;
    let deciding = Deciding { target, key, before, after: Some(after.clone()) };
    if deciding.binds_other_levels() {
        change.rejudge(Action::EditPolicy, policy_facts(), state)?;
    }
    if (request.base_tenant_revision, request.base_global_version)
        != (ground.revision, ground.global.global_policy_version)
    {
        return Err(Refusal::Conflict);
    }
    if let (true, Some(before)) = (deciding.is_in_force(), &deciding.before) {
        let decision = decision_info(Some(&deciding.target), before);
        change.commit(state).await?;
        return Ok(respond::body(
            StatusCode::OK,
            &UpdateDecisionResponse {
                decision,
                changed: false,
                tenant_revision: ground.revision,
                outer_effect: None,
                refused_by: None,
                compiled_devices: 0,
                kept_devices: 0,
                changed_devices: 0,
            },
        ));
    }

    let (devices, tags) = reached(&mut change.tx, std::slice::from_ref(&deciding.target), false, state).await?;
    if let Some(limit) = limit_of(decision)
        && !is_reported(&mut change.tx, &ids_of(&devices), &deciding.key, limit, now_ms, state).await?
    {
        return Err(Refusal::Update(UpdateProblem::NotReported));
    }
    let most = state.bounds.update_decisions_per_tenant;
    if deciding.before.is_none() && ground.rows.decisions.len() >= count(most) {
        return Err(Refusal::Update(UpdateProblem::Full));
    }
    let judged = deciding.judge(&ground, devices, tags, false, None, state).await?;
    let outer = deciding.outer(&mut change.tx, &ground, state).await?;
    let new = NewDecision {
        id: &after.id,
        key: &deciding.key,
        decision,
        locked: after.locked,
        reason: &reason,
        by: &by,
        now_ms,
    };
    let version = match change.tx.set_update_decision(&deciding.target, &new, most).await.map_err(failed)? {
        SetDecision::Set { version, .. } => version,
        SetDecision::LimitReached => return Err(Refusal::Update(UpdateProblem::Full)),
    };
    // The devices' policies name the version, and were compiled with this one.
    if version != after.version {
        return Err(Refusal::Internal);
    }
    let done = finish(change, &ground, &deciding, &reason, outer, judged, state).await?;
    Ok(respond::body(
        StatusCode::OK,
        &UpdateDecisionResponse {
            decision: decision_info(Some(&deciding.target), &after),
            changed: true,
            tenant_revision: done.revision,
            outer_effect: outer.outer.map(outer_info),
            refused_by: outer.refused_by,
            compiled_devices: done.compiled,
            kept_devices: done.kept,
            changed_devices: done.changed,
        },
    ))
}

/// `POST /api/v1/tenants/{tenant_id}/update-decisions/{decision_id}/withdraw` (`MT-184`, `WU-124`).
pub async fn withdraw(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_withdraw(&state.0, granted, &parameters, request_body).await)
}

async fn try_withdraw(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let id = decision_id(parameters)?;
    let request: WithdrawUpdateDecisionRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let reason = read_reason(request.reason)?;
    let (by, tenant) = (cleared.operator().id.clone(), cleared.scope()?.tenant().clone());
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    let ground = Ground::load(&mut change.tx, &tenant, state).await?;
    let TargetedDecision { target, decision } = ground.by_id(&id)?.clone();
    let deciding = Deciding { target, key: decision.key.clone(), before: Some(decision), after: None };
    if deciding.binds_other_levels() {
        change.rejudge(Action::EditPolicy, policy_facts(), state)?;
    }
    if (request.base_tenant_revision, request.base_global_version)
        != (ground.revision, ground.global.global_policy_version)
    {
        return Err(Refusal::Conflict);
    }
    let (devices, tags) = reached(&mut change.tx, std::slice::from_ref(&deciding.target), false, state).await?;
    let judged = deciding.judge(&ground, devices, tags, false, None, state).await?;
    let outer = deciding.outer(&mut change.tx, &ground, state).await?;
    let gone = change.tx.withdraw_update_decision(&id, &reason, &by, now_ms).await.map_err(failed)?;
    gone.ok_or(Refusal::NotFound)?;
    let done = finish(change, &ground, &deciding, &reason, outer, judged, state).await?;
    Ok(respond::body(
        StatusCode::OK,
        &UpdateDecisionWithdrawalResponse {
            tenant_revision: done.revision,
            outer_effect: outer.outer.map(outer_info),
            compiled_devices: done.compiled,
            kept_devices: done.kept,
            changed_devices: done.changed,
        },
    ))
}

struct Done {
    revision: u64,
    compiled: u64,
    kept: u64,
    changed: u64,
}

/// Raises the tenant's revision, stores the compiled policies, writes the entry and commits.
async fn finish(
    mut change: ChangeInFlight<TenantTx>,
    ground: &Ground,
    deciding: &Deciding,
    reason: &str,
    outer: DecisionEffect,
    judged: Judged,
    state: &Shared,
) -> Result<Done, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let now_ms = change.now_ms;
    let revision = change.tx.bump_tenant_policy_revision().await.map_err(failed)?;
    let kept = judged.kept_device_count;
    let (compiled, changed_ids, _) =
        persist_delivery_compiles(&mut change.tx, judged.delivery_compiles, &ground.global, now_ms, state).await?;
    let changed = u64::try_from(changed_ids.len()).unwrap_or(u64::MAX);

    let mut detail = audit_detail(&deciding.key, reason, deciding.before.as_ref(), deciding.after.as_ref());
    let (level, target) = audit_target_fields(&deciding.target);
    detail.insert("level".to_owned(), Value::Str(level.to_owned()));
    detail.insert("target".to_owned(), target);
    detail.insert("compiled_devices".to_owned(), int(compiled));
    detail.insert("kept_devices".to_owned(), int(kept));
    detail.insert("changed_devices".to_owned(), int(changed));
    if let Some(outer) = outer.outer {
        detail.insert("outer_effect".to_owned(), Value::Str(outer.as_str().to_owned()));
    }
    if let Some(level) = outer.refused_by {
        detail.insert("refused_by".to_owned(), Value::Str(level.as_str().to_owned()));
    }
    let (action, decision) = match (&deciding.after, &deciding.before) {
        (Some(made), _) => ("update_decision.set", made),
        (None, Some(gone)) => ("update_decision.withdraw", gone),
        (None, None) => return Err(Refusal::Internal),
    };
    let actor = AuditActor::Operator(change.session().operator.id.clone());
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor,
        action: action.to_owned(),
        target: Some(("update_decision".to_owned(), Some(decision.id.clone()))),
        detail,
    });
    let channels = state.channels.clone();
    change.commit_then_or_uncertain(state, move || wake_devices(&channels, &changed_ids)).await?;
    Ok(Done { revision, compiled, kept, changed })
}

// ------------------------------------------------------------------- exceptions

/// `GET /api/v1/tenants/{tenant_id}/update-exceptions` (`WU-107`).
pub async fn list_exceptions(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_list_exceptions(&state.0, granted, request.uri().query()).await)
}

fn exception_info(exception: UpdateException) -> UpdateExceptionInfo {
    UpdateExceptionInfo {
        id: exception.id,
        key: exception.key.to_string(),
        level: level_named(&exception.level),
        target_id: exception.target,
        reason: exception.reason,
        recorded_by: exception.recorded_by,
        recorded_ms: exception.recorded_ms,
        closes_missing: exception.closes_missing,
    }
}

fn targets_response(t: StoredPatchLatencyTargets) -> PatchLatencyTargetsResponse {
    PatchLatencyTargetsResponse {
        critical_days: t.critical_days,
        important_days: t.important_days,
        moderate_days: t.moderate_days,
        low_days: t.low_days,
        not_rated_days: t.not_rated_days,
    }
}

fn targets_audit_value(t: StoredPatchLatencyTargets) -> Value {
    let opt = |v: Option<u16>| v.map_or(Value::Null, |d| Value::Int(i64::from(d)));
    Value::Object(BTreeMap::from([
        ("critical_days".to_owned(), opt(t.critical_days)),
        ("important_days".to_owned(), opt(t.important_days)),
        ("low_days".to_owned(), opt(t.low_days)),
        ("moderate_days".to_owned(), opt(t.moderate_days)),
        ("not_rated_days".to_owned(), opt(t.not_rated_days)),
    ]))
}

/// `GET /api/v1/tenants/{tenant_id}/patch-targets` (`WU-106`, `Q-125`, `MT-290`).
pub async fn get_patch_targets(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_get_patch_targets(&state.0, granted, request.uri().query()).await)
}

async fn try_get_patch_targets(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let mut reading = cleared.tenant_read(state).await?;
    let targets = reading.tx.patch_latency_targets().await.map_err(|error| database_refusal(state, &error))?;
    Ok(respond::body(StatusCode::OK, &targets_response(targets)))
}

/// `PUT /api/v1/tenants/{tenant_id}/patch-targets` (`WU-106`, `Q-125`, `MT-290`).
pub async fn set_patch_targets(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_set_patch_targets(&state.0, granted, request).await)
}

async fn try_set_patch_targets(state: &Shared, granted: Granted, request: Request) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none().rules_out(Condition::LoosensTenantSetting))?;
    if request.uri().query().is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let body: SetPatchLatencyTargetsRequest = respond::read_json(request.into_body(), SMALL_REQUEST_BYTES).await?;
    let desired = StoredPatchLatencyTargets {
        critical_days: body.critical_days,
        important_days: body.important_days,
        moderate_days: body.moderate_days,
        low_days: body.low_days,
        not_rated_days: body.not_rated_days,
    };
    if !desired.is_valid() {
        return Err(Refusal::BadRequest);
    }
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    match change.tx.set_patch_latency_targets(desired, now_ms).await.map_err(failed)? {
        SetPatchLatencyTargets::NotFound => Err(Refusal::NotFound),
        SetPatchLatencyTargets::Unchanged(current) => {
            change.commit(state).await?;
            Ok(respond::body(StatusCode::OK, &targets_response(current)))
        }
        SetPatchLatencyTargets::Updated { before, after } => {
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "tenant.patch_targets_update".to_owned(),
                target: Some(("tenant".to_owned(), Some(tenant_id))),
                detail: BTreeMap::from([
                    ("before".to_owned(), targets_audit_value(before)),
                    ("after".to_owned(), targets_audit_value(after)),
                ]),
            });
            change.commit(state).await?;
            Ok(respond::body(StatusCode::OK, &targets_response(after)))
        }
    }
}

async fn try_list_exceptions(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = read_list_query(query, false)?;
    let after = query.after.as_ref().map(|(at_ms, id)| (*at_ms, id));
    let limit = state.bounds.update_rows_page;
    let mut reading = cleared.tenant_read(state).await?;
    let rows = reading.tx.update_exceptions(after, limit).await.map_err(|error| database_refusal(state, &error))?;
    Ok(page(rows, limit, |row| (row.recorded_ms, &row.id), exception_info))
}

/// `POST /api/v1/tenants/{tenant_id}/update-exceptions` (`WU-107`, `WU-128`).
pub async fn create_exception(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create_exception(&state.0, granted, request_body).await)
}

async fn try_create_exception(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: CreateUpdateExceptionRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let key = read_key(&request.key)?;
    let reason = read_reason(request.reason)?;
    let target = from_api_target(&request.target);
    let target_id = match &request.target {
        ApiPolicyTarget::Tenant {} => None,
        ApiPolicyTarget::Site { site_id } => Some(site_id.clone()),
        ApiPolicyTarget::Device { device_id } => Some(device_id.clone()),
        ApiPolicyTarget::Ring { .. } | ApiPolicyTarget::Tag { .. } => return Err(Refusal::BadRequest),
    };
    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let now_ms = change.now_ms;
    match check_target(&mut change.tx, &target, state).await {
        // What a revoked device missed still counts as evidence.
        Ok(()) | Err(Refusal::DeviceRevoked) => {}
        Err(refusal) => return Err(refusal),
    }
    let (level, audited_target) = audit_target_fields(&target);
    let close_missing = request.close_missing.unwrap_or(false);
    let exception = UpdateException {
        id: new_id().map_err(|_| Refusal::Internal)?,
        level: level.to_owned(),
        target: target_id,
        key,
        reason,
        recorded_by: actor.clone(),
        recorded_ms: now_ms,
        closes_missing: close_missing,
    };
    let most = state.bounds.update_exceptions_per_tenant;
    let mut detail = BTreeMap::from([
        ("key".to_owned(), Value::Str(exception.key.to_string())),
        ("level".to_owned(), Value::Str(level.to_owned())),
        ("target".to_owned(), audited_target),
        ("reason".to_owned(), Value::Str(exception.reason.clone())),
    ]);
    if close_missing {
        match change.tx.record_closing_update_exception(&exception, most).await.map_err(failed)? {
            RecordClosingException::Closed { closed_count } => {
                detail.insert("closes_missing".to_owned(), Value::Bool(true));
                detail.insert(
                    "closed_evidence_count".to_owned(),
                    Value::Int(i64::try_from(closed_count).unwrap_or(i64::MAX)),
                );
            }
            RecordClosingException::NothingToClose => return Err(Refusal::Conflict),
            RecordClosingException::LimitReached => return Err(Refusal::Update(UpdateProblem::ExceptionsFull)),
        }
    } else if !change.tx.record_update_exception(&exception, most).await.map_err(failed)? {
        return Err(Refusal::Update(UpdateProblem::ExceptionsFull));
    }
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(actor),
        action: "update_exception.create".to_owned(),
        target: Some(("update_exception".to_owned(), Some(exception.id.clone()))),
        detail,
    });
    change.commit(state).await?;
    Ok(respond::body(StatusCode::CREATED, &exception_info(exception)))
}

// ------------------------------------------------------------------- decisions for every tenant

/// The row "Edit the global script library and the global policy". A decision is neither a script nor a weaker Defender, so
/// it asks for no fresh proof (`MT-183`).
fn global_facts() -> Facts {
    Facts::none().rules_out(Condition::GlobalScriptOrWeakerPolicy)
}

/// `GET /api/v1/update-decisions/global` (`MT-183`).
pub async fn list_global(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_list_global(&state.0, granted, request.uri().query()).await)
}

async fn try_list_global(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(global_facts())?;
    let query = read_list_query(query, true)?;
    let after = query.after.as_ref().map(|(at_ms, id)| (*at_ms, id));
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit = state.bounds.update_rows_page;
    let mut reading = cleared.platform_read(state).await?;
    if query.ended {
        let rows = reading.tx.ended_global_update_decisions(after, limit).await.map_err(failed)?;
        return Ok(page(rows, limit, |row| (row.ended_ms, &row.decision.id), ended_info));
    }
    let mut rows = reading.tx.global_update_decisions().await.map_err(failed)?;
    let place = |row: &StoredDecision| (row.decided_ms, row.id.clone());
    rows.sort_by_key(|row| std::cmp::Reverse(place(row)));
    rows.retain(|row| query.after.as_ref().is_none_or(|after| place(row) < *after));
    rows.truncate(count(limit));
    Ok(page(rows, limit, |row| (row.decided_ms, &row.id), |row| decision_info(None, &row)))
}

/// A change of a decision for every tenant.
struct GlobalDeciding {
    key: UpdateKey,
    before: Option<StoredDecision>,
    after: Option<StoredDecision>,
}

impl GlobalDeciding {
    fn is_in_force(&self) -> bool {
        match (&self.before, &self.after) {
            (Some(before), Some(after)) => before.decision == after.decision && before.locked == after.locked,
            _ => false,
        }
    }

    /// The scene in one tenant.
    fn scene(
        &self,
        global: GlobalLevel,
        levels: TenantLevels,
        devices: Vec<ActiveDevicePolicyInput>,
        tags: BTreeMap<Id, Vec<Id>>,
        state: &Shared,
    ) -> Scene {
        let mut after = global.clone();
        match (&self.after, &self.before) {
            (Some(made), _) => after.decide(made),
            (None, Some(gone)) => after.withdraw(&gone.id),
            (None, None) => {}
        }
        Scene {
            before: (global, levels.clone()),
            after: (after, levels),
            devices: devices.into_iter().map(|device| (device.device_id.clone(), device)).collect(),
            tags,
            key: self.key.clone(),
            target: None,
            made: self.after.as_ref().map(|made| made.id.clone()),
            builtins: state.builtins.clone(),
        }
    }
}

/// How far a walk over the tenants came.
struct Walked {
    tenants: u64,
    has_more: bool,
}

/// What a walk does with each tenant.
enum Step {
    /// Collects the limits that an approval for this key can have.
    Limits(UpdateKey, Limits),
    /// Looks for a device that reports this limit for this key.
    Reported(UpdateKey, ApprovalLimit, bool),
    /// Counts what the decision does.
    Effect(Box<GlobalDeciding>, Tally),
    /// Counts what another agent would begin with.
    Begins(Beginning),
}

/// Reads one tenant after another, within the bounds of `MT-187`. Each has a snapshot of its own, on which the operator is
/// judged again. A decision for every tenant that was made since `global_version` ends the walk: what it counted would be
/// neither before nor after it.
async fn walk(
    cleared: &Cleared,
    tenants: &[Id],
    global_version: u64,
    mut step: Step,
    now_ms: u64,
    state: &Shared,
) -> Result<(Step, Walked), Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut walked = Walked { tenants: 0, has_more: false };
    let mut room = state.bounds.update_preview_devices;
    for tenant in tenants {
        if room == 0 {
            walked.has_more = true;
            break;
        }
        let Some(mut tx) = cleared.read_in(state, tenant).await? else { continue };
        let global = load_global(&mut tx, state).await?;
        if global.global_policy_version != global_version {
            return Err(Refusal::Conflict);
        }
        let (devices, more) =
            tx.read_active_devices_for_targets_limited(&[PolicyTarget::Tenant], room).await.map_err(failed)?;
        walked.has_more |= more;
        room -= devices.len();
        walked.tenants += 1;
        let ids = ids_of(&devices);
        step = match step {
            Step::Limits(key, limits) => {
                let limits = add_limits(&mut tx, &ids, &key, limits, now_ms, state).await?;
                Step::Limits(key, limits)
            }
            Step::Reported(key, limit, _) => {
                let is_there = is_reported(&mut tx, &ids, &key, limit, now_ms, state).await?;
                let step = Step::Reported(key, limit, is_there);
                if is_there {
                    return Ok((step, walked));
                }
                step
            }
            Step::Effect(deciding, mut tally) => {
                let (_, rows) = tx.load_tenant_policies().await.map_err(failed)?;
                match TenantLevels::read(tenant, &rows) {
                    Ok(levels) => {
                        let tags = tx.device_tags_for_devices(&ids).await.map_err(failed)?;
                        let scene = Arc::new(deciding.scene(global, levels, devices, tags, state));
                        tally = add_effect(scene, &mut tx, tally, now_ms, state).await?;
                    }
                    // Nothing can be said about its devices, and it stops nothing (`WU-125`).
                    Err(_) => tally.add_unreadable(&devices),
                }
                Step::Effect(deciding, tally)
            }
            Step::Begins(mut beginning) => {
                let (_, rows) = tx.load_tenant_policies().await.map_err(failed)?;
                let tags = tx.device_tags_for_devices(&ids).await.map_err(failed)?;
                let tenant = tenant.clone();
                let look = move || {
                    let levels = TenantLevels::read(&tenant, &rows).ok();
                    beginning.add(&global, levels.as_ref(), &devices, &tags);
                    beginning
                };
                Step::Begins(beside(state, look).await?)
            }
        };
    }
    Ok((step, walked))
}

/// How long the look before a rollout waits for a place. The rest of its answer is there already.
const BEGINS_WAIT: std::time::Duration = std::time::Duration::from_secs(5);

/// What the policies of these PCs begin with, once their agent acts on them (`UP-44`). The caller has recorded the look at
/// every tenant (`MT-94`), and holds no transaction.
pub(crate) async fn what_begins(cleared: &Cleared, pcs: BTreeSet<Id>, state: &Shared) -> Result<Beginning, Refusal> {
    if pcs.is_empty() {
        return Ok(Beginning::default());
    }
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.platform_read(state).await?;
    let version = reading.tx.global_policy_version().await.map_err(failed)?;
    let (tenants, _) = reading.tx.tenants_to_read(&by, state.bounds.update_preview_tenants).await.map_err(failed)?;
    drop(reading);
    let place = tokio::time::timeout(BEGINS_WAIT, preview_place(state, &by, true)).await;
    let _place = place.map_err(|_| Refusal::Unavailable)??;
    let step = Step::Begins(Beginning::of(pcs));
    let (step, _) = walk(cleared, &tenants, version, step, state.wall.now_ms(), state).await?;
    let Step::Begins(beginning) = step else { return Err(Refusal::Internal) };
    Ok(beginning)
}

/// `POST /api/v1/update-decisions/global/preview` (`WU-125`).
pub async fn preview_global(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_preview_global(&state.0, granted, request_body).await)
}

async fn try_preview_global(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(global_facts())?;
    let request: PreviewGlobalUpdateDecisionRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let asked = match &request {
        PreviewGlobalUpdateDecisionRequest::Decide { key, decision, through_revision, released_through_ms, locked } => {
            let key = read_key(key)?;
            let decision = read_decision(*decision, &key, *through_revision, *released_through_ms)?;
            Some((key, decision, *locked))
        }
        PreviewGlobalUpdateDecisionRequest::Withdraw { .. } => None,
    };

    // A look at every tenant is recorded once an hour (`MT-94`), in a transaction of its own that ends before the first
    // tenant is read.
    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let version = change.tx.global_policy_version().await.map_err(failed)?;
    let in_force = change.tx.global_update_decisions().await.map_err(failed)?;
    let mut deciding = match (&request, &asked) {
        (PreviewGlobalUpdateDecisionRequest::Withdraw { decision_id }, _) => {
            let before = in_force.iter().find(|made| made.id == *decision_id).cloned().ok_or(Refusal::NotFound)?;
            GlobalDeciding { key: before.key.clone(), before: Some(before), after: None }
        }
        (PreviewGlobalUpdateDecisionRequest::Decide { .. }, Some((key, ..))) => {
            let before = in_force.iter().find(|made| made.key == *key).cloned();
            GlobalDeciding { key: key.clone(), before, after: None }
        }
        (PreviewGlobalUpdateDecisionRequest::Decide { .. }, None) => return Err(Refusal::Internal),
    };
    let is_full = deciding.before.is_none() && in_force.len() >= count(state.bounds.global_update_decisions);
    let most = state.bounds.update_preview_tenants;
    let (tenants, has_more_tenants) = change.tx.tenants_to_read(&by, most).await.map_err(failed)?;
    change.tx.note_update_decisions_view(&view, now_ms).await.map_err(failed)?;
    change.commit(state).await?;
    let _place = preview_place(state, &by, true).await?;

    let mut limits = Limits::new();
    let gone = deciding.before.clone();
    if let Some((_, decision, locked)) = asked {
        // Until the limit is known, nothing is decided and nothing withdrawn.
        deciding.before = None;
        let mut decision = decision;
        if decision.is_none_or(|decision| limit_of(decision).is_some()) {
            let step = Step::Limits(deciding.key.clone(), limits);
            let (step, _) = walk(&cleared, &tenants, version, step, now_ms, state).await?;
            let Step::Limits(_, read) = step else { return Err(Refusal::Internal) };
            limits = read;
            decision = decision.or_else(|| proposed(&limits).map(UpdateDecision::Approve));
        }
        if let Some(decision) = decision {
            deciding.before = gone.clone();
            deciding.after = Some(made(&deciding.key, decision, locked, "", gone.as_ref(), &by, now_ms)?);
            let is_gone = limit_of(decision).is_some_and(|limit| !limits.contains_key(&limit));
            if is_gone && !deciding.is_in_force() {
                return Err(Refusal::Update(UpdateProblem::NotReported));
            }
            if is_full {
                return Err(Refusal::Update(UpdateProblem::Full));
            }
        }
    }
    let is_in_force = deciding.is_in_force();
    let judged_limit = deciding.after.as_ref().and_then(|made| limit_of(made.decision));
    let step = Step::Effect(Box::new(deciding), Tally::default());
    let (step, walked) = walk(&cleared, &tenants, version, step, now_ms, state).await?;
    let Step::Effect(_, tally) = step else { return Err(Refusal::Internal) };
    let (through_revision, released_through_ms) = limit_fields(judged_limit);
    Ok(respond::body(
        StatusCode::OK,
        &GlobalUpdateDecisionPreviewResponse {
            global_version: version,
            decision: gone.as_ref().map(|before| decision_info(None, before)),
            is_in_force,
            through_revision,
            released_through_ms,
            effect: tally.into_effect(&limits, state),
            tenant_count: walked.tenants,
            has_more_tenants: has_more_tenants || walked.has_more,
        },
    ))
}

/// `POST /api/v1/update-decisions/global` (`MT-184`).
pub async fn decide_global(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_decide_global(&state.0, granted, request_body).await)
}

async fn try_decide_global(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(global_facts())?;
    let request: DecideGlobalUpdateRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let key = read_key(&request.key)?;
    let decision = read_decision(request.decision, &key, request.through_revision, request.released_through_ms)?
        .ok_or(Refusal::Update(UpdateProblem::Limit))?;
    let reason = read_reason(request.reason)?;
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    // What devices reported is read before the transaction (`MT-184`): it can only make the server refuse.
    let mut is_known = true;
    if let Some(limit) = limit_of(decision) {
        let mut reading = cleared.platform_read(state).await?;
        let version = reading.tx.global_policy_version().await.map_err(failed)?;
        let in_force = reading.tx.global_update_decisions().await.map_err(failed)?;
        let most = state.bounds.update_preview_tenants;
        let (tenants, _) = reading.tx.tenants_to_read(&by, most).await.map_err(failed)?;
        drop(reading);
        if version != request.base_global_version {
            return Err(Refusal::Conflict);
        }
        // What is in force already needs no report (`WU-124`).
        let is_same =
            |made: &StoredDecision| made.key == key && made.decision == decision && made.locked == request.locked;
        if !in_force.iter().any(is_same) {
            let _place = preview_place(state, &by, true).await?;
            let step = Step::Reported(key.clone(), limit, false);
            let (step, _) = walk(&cleared, &tenants, version, step, state.wall.now_ms(), state).await?;
            is_known = matches!(step, Step::Reported(_, _, true));
        }
    }

    let mut change = cleared.platform_change_under_state(state).await?;
    let now_ms = change.now_ms;
    let version = change.tx.global_policy_version().await.map_err(failed)?;
    let in_force = change.tx.global_update_decisions().await.map_err(failed)?;
    let before = in_force.into_iter().find(|made| made.key == key);
    let after = made(&key, decision, request.locked, &reason, before.as_ref(), &by, now_ms)?;
    let deciding = GlobalDeciding { key, before, after: Some(after.clone()) };
    if request.base_global_version != version {
        return Err(Refusal::Conflict);
    }
    if let (true, Some(before)) = (deciding.is_in_force(), &deciding.before) {
        let decision = decision_info(None, before);
        change.commit(state).await?;
        let answer = GlobalUpdateDecisionResponse { decision, changed: false, global_version: version };
        return Ok(respond::body(StatusCode::OK, &answer));
    }
    if !is_known {
        return Err(Refusal::Update(UpdateProblem::NotReported));
    }
    let new = NewDecision {
        id: &after.id,
        key: &deciding.key,
        decision,
        locked: after.locked,
        reason: &reason,
        by: &by,
        now_ms,
    };
    let most = state.bounds.global_update_decisions;
    let (set, global_version) = change.tx.set_global_update_decision(&new, most).await.map_err(failed)?;
    if set == SetDecision::LimitReached {
        return Err(Refusal::Update(UpdateProblem::Full));
    }
    let mut detail = audit_detail(&deciding.key, &reason, deciding.before.as_ref(), deciding.after.as_ref());
    detail.insert("global_policy_version".to_owned(), int(global_version));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(by),
        action: "global_update_decision.set".to_owned(),
        target: Some(("global_update_decision".to_owned(), Some(after.id.clone()))),
        detail,
    });
    let recompiler = state.recompiler.clone();
    change.commit_then_or_uncertain(state, move || recompiler.request_sweep()).await?;
    let answer = GlobalUpdateDecisionResponse { decision: decision_info(None, &after), changed: true, global_version };
    Ok(respond::body(StatusCode::OK, &answer))
}

/// `POST /api/v1/update-decisions/global/{decision_id}/withdraw` (`MT-184`).
pub async fn withdraw_global(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_withdraw_global(&state.0, granted, &parameters, request_body).await)
}

async fn try_withdraw_global(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(global_facts())?;
    let id = decision_id(parameters)?;
    let request: WithdrawGlobalUpdateDecisionRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let reason = read_reason(request.reason)?;
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.platform_change_under_state(state).await?;
    let now_ms = change.now_ms;
    let version = change.tx.global_policy_version().await.map_err(failed)?;
    let gone = change.tx.withdraw_global_update_decision(&id, &reason, &by, now_ms).await.map_err(failed)?;
    // Whether the decision exists is said first, as in a tenant. A refusal rolls the withdrawal back.
    let (gone, global_version) = gone.ok_or(Refusal::NotFound)?;
    if request.base_global_version != version {
        return Err(Refusal::Conflict);
    }
    let mut detail = audit_detail(&gone.key, &reason, Some(&gone), None);
    detail.insert("global_policy_version".to_owned(), int(global_version));
    change.tx.audit(AuditRecord {
        time_ms: now_ms,
        actor: AuditActor::Operator(by),
        action: "global_update_decision.withdraw".to_owned(),
        target: Some(("global_update_decision".to_owned(), Some(gone.id))),
        detail,
    });
    let recompiler = state.recompiler.clone();
    change.commit_then_or_uncertain(state, move || recompiler.request_sweep()).await?;
    Ok(respond::body(StatusCode::OK, &GlobalUpdateDecisionWithdrawalResponse { global_version }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_183_a_list_goes_on_after_a_row_that_is_named_in_one_way() {
        let id = Id::parse("0f0f0f0f-0000-4000-8000-00000000000a").expect("an identifier");
        let read = |query: &str| read_list_query(Some(query), true);
        assert_eq!(read_list_query(None, true), Ok(ListQuery::default()));
        assert_eq!(read(""), Ok(ListQuery::default()));
        assert_eq!(read("ended=true"), Ok(ListQuery { ended: true, after: None }));
        let after = format!("after=17.{id}");
        assert_eq!(read(&after), Ok(ListQuery { ended: false, after: Some((17, id.clone())) }));
        assert_eq!(read(&format!("{after}&ended=true")), Ok(ListQuery { ended: true, after: Some((17, id.clone())) }));
        for bad in [
            "ended=false".to_owned(),
            "ended=true&ended=true".to_owned(),
            format!("{after}&{after}"),
            format!("after=017.{id}"),
            format!("after=+1.{id}"),
            format!("after=9007199254740992.{id}"),
            format!("after={id}"),
            "after=17.x".to_owned(),
            "before=1".to_owned(),
        ] {
            assert_eq!(read(&bad), Err(Refusal::BadRequest), "{bad}");
        }
        assert_eq!(read_list_query(Some("ended=true"), false), Err(Refusal::BadRequest));
    }

    #[test]
    fn wu_62_an_approval_has_the_limit_of_its_key_and_nothing_else_has_one() {
        use UpdateDecisionKind::{Approve, Decline, Hold};
        let (kb, update) = (UpdateKey::Kb(5), read_key("update:0f0f0f0f-0000-4000-8000-00000000000a").expect("a key"));
        let limit = Err(Refusal::Update(UpdateProblem::Limit));
        assert_eq!(read_decision(Approve, &kb, None, None), Ok(None));
        let by_date = UpdateDecision::Approve(ApprovalLimit::ReleasedThroughMs(7));
        assert_eq!(read_decision(Approve, &kb, None, Some(7)), Ok(Some(by_date)));
        let by_revision = UpdateDecision::Approve(ApprovalLimit::ThroughRevision(7));
        assert_eq!(read_decision(Approve, &update, Some(7), None), Ok(Some(by_revision)));
        assert_eq!(read_decision(Approve, &kb, Some(7), None), limit);
        assert_eq!(read_decision(Approve, &update, None, Some(7)), limit);
        assert_eq!(read_decision(Approve, &update, Some(7), Some(7)), limit);
        assert_eq!(read_decision(Approve, &update, Some(u32::MAX), None), limit);
        for (kind, decision) in [(Hold, UpdateDecision::Hold), (Decline, UpdateDecision::Decline)] {
            assert_eq!(read_decision(kind, &kb, None, None), Ok(Some(decision)));
            assert_eq!(read_decision(kind, &kb, None, Some(7)), limit);
            assert_eq!(read_decision(kind, &update, Some(7), None), limit);
        }
    }
}
