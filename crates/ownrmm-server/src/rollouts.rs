//! The routes of the rollouts of the agent's releases (`docs/spec/multi-tenancy.md`, `MT-193`, `MT-194`;
//! `docs/spec/self-update.md`, `UP-32` to `UP-41`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::sync::atomic::Ordering;

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AsidePc, AuditRecord, ErrorKind, ListedTarget, NewRollout, PassedOver, ROLLOUT_ASIDE_MAX, ROLLOUTS_PAGE, Rollout,
    RolloutProgram, RolloutReach, RolloutState, SetAside, StartedRollout, SuperAdminView, Tally, TargetFilter,
    TargetState,
};
use ownrmm_proto::api::rollouts::{
    AgentReleaseInfo, AgentReleasesResponse, AgentRolloutAsidePc, AgentRolloutBegins, AgentRolloutCount,
    AgentRolloutInfo, AgentRolloutPassedOver, AgentRolloutPreviewResponse, AgentRolloutReachRing, AgentRolloutResponse,
    AgentRolloutRing, AgentRolloutStartedResponse, AgentRolloutState, AgentRolloutTargetInfo, AgentUpdateOutcomeInfo,
    DeviceAgentUpdateResponse, DeviceRolloutInfo, PreviewAgentRolloutRequest, ROLLOUT_WAITING_HOURS_MAX,
    RolloutPassedOver, RolloutTargetState, SetAgentRolloutAsideRequest, StartAgentRolloutRequest,
};
use ownrmm_proto::api::{EmptyRequest, Page, SMALL_REQUEST_BYTES, is_update_reason};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::{Id, Version};
use ownrmm_proto::json::Value;
use ownrmm_proto::limits::KIB;

use crate::access::{Cleared, Granted};
use crate::authz::{Condition, Facts};
use crate::devices::DEVICE_PARAMETER;
use crate::entropy::new_id;
use crate::respond::{self, Refusal, RolloutProblem};
use crate::session::database_refusal;
use crate::state::{AppState, Listener, Shared};
use crate::update_decisions::what_begins;

/// Path parameter naming a rollout.
pub const ROLLOUT_PARAMETER: &str = "rollout_id";

/// The largest request that sets PCs aside: 100 of them, and a reason.
const ASIDE_REQUEST_BYTES: usize = 64 * KIB;

const HOUR_MS: u64 = 60 * 60 * 1_000;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// Whatever holds a rollout back, and every read, needs no fresh proof (`UP-40`).
fn holds_back() -> Facts {
    Facts::none().rules_out(Condition::MovesRolloutOn)
}

fn moves_on() -> Facts {
    Facts::none().holds(Condition::MovesRolloutOn)
}

fn named(parameters: &RawPathParams, name: &str) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(parameter, _)| *parameter == name)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn read_reason(text: String) -> Result<String, Refusal> {
    if is_update_reason(&text) { Ok(text) } else { Err(Refusal::Rollout(RolloutProblem::Reason)) }
}

// ------------------------------------------------------------------- what the database says, in the API's words

const fn state_info(state: RolloutState) -> AgentRolloutState {
    match state {
        RolloutState::Running => AgentRolloutState::Running,
        RolloutState::Paused => AgentRolloutState::Paused,
        RolloutState::Finished => AgentRolloutState::Finished,
        RolloutState::Ended => AgentRolloutState::Ended,
    }
}

const fn target_info(state: TargetState) -> RolloutTargetState {
    match state {
        TargetState::Waiting => RolloutTargetState::Waiting,
        TargetState::Offered => RolloutTargetState::Offered,
        TargetState::Installed => RolloutTargetState::Installed,
        TargetState::Failed => RolloutTargetState::Failed,
        TargetState::Refused => RolloutTargetState::Refused,
        TargetState::Missing => RolloutTargetState::Missing,
        TargetState::RolledBack => RolloutTargetState::RolledBack,
        TargetState::WentBack => RolloutTargetState::WentBack,
        TargetState::PassedOver => RolloutTargetState::PassedOver,
    }
}

const fn target_named(state: RolloutTargetState) -> TargetState {
    match state {
        RolloutTargetState::Waiting => TargetState::Waiting,
        RolloutTargetState::Offered => TargetState::Offered,
        RolloutTargetState::Installed => TargetState::Installed,
        RolloutTargetState::Failed => TargetState::Failed,
        RolloutTargetState::Refused => TargetState::Refused,
        RolloutTargetState::Missing => TargetState::Missing,
        RolloutTargetState::RolledBack => TargetState::RolledBack,
        RolloutTargetState::WentBack => TargetState::WentBack,
        RolloutTargetState::PassedOver => TargetState::PassedOver,
    }
}

const fn passed_over_info(why: PassedOver) -> RolloutPassedOver {
    match why {
        PassedOver::Newer => RolloutPassedOver::Newer,
        PassedOver::TooOld => RolloutPassedOver::TooOld,
        PassedOver::NoProgram => RolloutPassedOver::NoProgram,
        PassedOver::ByHand => RolloutPassedOver::ByHand,
    }
}

fn rollout_info(rollout: &Rollout) -> AgentRolloutInfo {
    AgentRolloutInfo {
        id: rollout.id.clone(),
        version: rollout.version.to_string(),
        state: state_info(rollout.state),
        waiting_hours: u32::try_from(rollout.waiting_ms / HOUR_MS).unwrap_or(ROLLOUT_WAITING_HOURS_MAX),
        reason: rollout.reason.clone(),
        started_by: rollout.started_by.clone(),
        started_ms: rollout.started_ms,
        changed_by: rollout.changed_by.clone(),
        changed_ms: rollout.changed_ms,
    }
}

fn reach_info(reach: &RolloutReach) -> AgentRolloutPreviewResponse {
    let ring = |ring| AgentRolloutReachRing {
        ring,
        waiting: reach.of(ring, TargetState::Waiting),
        installed: reach.of(ring, TargetState::Installed),
        rolled_back: reach.of(ring, TargetState::RolledBack),
    };
    let passed_over =
        reach.passed_over.iter().map(|(why, pcs)| AgentRolloutPassedOver { reason: passed_over_info(*why), pcs: *pcs });
    AgentRolloutPreviewResponse {
        rings: RolloutReach::rings().map(ring).to_vec(),
        passed_over: passed_over.collect(),
        has_canary: reach.has_canary(),
        begins: None,
    }
}

fn detail_info(rollout: &Rollout, tally: &Tally, state: &Shared) -> AgentRolloutResponse {
    let ring = |ring| {
        let of_ring = || tally.0.iter().filter(move |some| some.ring == ring);
        // Whether an offer can still come is the server's own business, so what differs in that alone is one number.
        let mut counts = BTreeMap::<_, u64>::new();
        for some in of_ring() {
            let alike = (target_info(some.state), some.has_passed, some.is_set_aside);
            *counts.entry(alike).or_default() += some.pcs;
        }
        AgentRolloutRing {
            ring,
            opened_ms: match ring {
                ownrmm_proto::api::DeviceRing::Canary => Some(rollout.started_ms),
                ownrmm_proto::api::DeviceRing::Standard => rollout.standard_opened_ms,
                ownrmm_proto::api::DeviceRing::Critical => rollout.critical_opened_ms,
            },
            counts: counts
                .into_iter()
                .map(|((state, has_passed, is_set_aside), pcs)| AgentRolloutCount {
                    state,
                    has_passed,
                    is_set_aside,
                    pcs,
                })
                .collect(),
            blocking: of_ring().filter(|some| some.blocks()).map(|some| some.pcs).sum(),
        }
    };
    let canary = ownrmm_proto::api::DeviceRing::Canary;
    AgentRolloutResponse {
        rollout: rollout_info(rollout),
        rings: RolloutReach::rings().map(ring).to_vec(),
        is_stopped: tally.is_stopped(),
        is_proven: tally.0.iter().any(|some| some.ring == canary && some.has_passed && some.pcs > 0),
        is_program_missing: rollout.programs.values().any(|program| state.releases.find(&program.sha256).is_none()),
    }
}

fn listed_info(row: ListedTarget) -> AgentRolloutTargetInfo {
    let is_blocking = row.counts && !row.has_passed && row.aside.is_none() && row.state != TargetState::PassedOver;
    let (aside_by, aside_ms, aside_reason) = match row.aside {
        Some((by, at_ms, reason)) => (Some(by), Some(at_ms), Some(reason)),
        None => (None, None, None),
    };
    AgentRolloutTargetInfo {
        tenant_id: row.tenant,
        tenant_name: row.tenant_name,
        device_id: row.device,
        hostname: row.hostname,
        agent_version: row.agent_version,
        last_seen_ms: row.last_seen_ms,
        ring: row.ring,
        state: target_info(row.state),
        reason: row.reason,
        offers: u32::from(row.offers),
        offered_ms: row.offered_ms,
        installed_ms: row.installed_ms,
        has_passed: row.has_passed,
        is_gone: row.is_gone,
        is_blocking,
        aside_by,
        aside_ms,
        aside_reason,
    }
}

// ------------------------------------------------------------------- the releases

/// The programs of one version in the store, or the answer that there are none.
fn programs_of(state: &Shared, version: &str) -> Result<(Version, BTreeMap<String, RolloutProgram>), Refusal> {
    let version = Version::parse(version).map_err(|_| Refusal::BadRequest)?;
    let releases = if state.releases.can_serve() { state.releases.all() } else { Vec::new() };
    let of_version = releases.iter().map(|release| release.manifest()).filter(|manifest| manifest.version == version);
    let programs: BTreeMap<_, _> = of_version
        .map(|manifest| {
            let program = RolloutProgram { sha256: manifest.sha256, min_version: manifest.min_version };
            (manifest.target_triple.clone(), program)
        })
        .collect();
    if programs.is_empty() { Err(Refusal::Rollout(RolloutProblem::NoRelease)) } else { Ok((version, programs)) }
}

/// `GET /api/v1/agent-releases` (`MT-193`).
pub async fn releases(State(state): State<AppState>, Extension(granted): Extension<Granted>) -> Response {
    answer(try_releases(&state.0, granted).await)
}

async fn try_releases(state: &Shared, granted: Granted) -> Result<Response, Refusal> {
    let cleared = granted.confirm(holds_back())?;
    drop(cleared.platform_read(state).await?);
    let mut by_version = BTreeMap::<Version, AgentReleaseInfo>::new();
    for release in state.releases.all() {
        let manifest = release.manifest();
        let info = by_version.entry(manifest.version).or_insert_with(|| AgentReleaseInfo {
            version: manifest.version.to_string(),
            targets: Vec::new(),
            min_version: manifest.min_version.to_string(),
        });
        info.targets.push(manifest.target_triple.clone());
        info.targets.sort_unstable();
        // Two programs of one version can ask for different ones: the higher is what every PC needs.
        if Version::parse(&info.min_version).is_ok_and(|least| least < manifest.min_version) {
            info.min_version = manifest.min_version.to_string();
        }
    }
    let releases = by_version.into_values().rev().collect();
    Ok(respond::body(StatusCode::OK, &AgentReleasesResponse { can_serve: state.releases.can_serve(), releases }))
}

// ------------------------------------------------------------------- the rollouts

/// Reads `after`, the time and the identifier of the last row that the caller has.
fn read_after(query: Option<&str>) -> Result<Option<(u64, Id)>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else { return Ok(None) };
    let (at_ms, id) = query.strip_prefix("after=").and_then(|text| text.split_once('.')).ok_or(Refusal::BadRequest)?;
    Ok(Some((crate::update_decisions::read_ms(at_ms)?, Id::parse(id).map_err(|_| Refusal::BadRequest)?)))
}

/// `GET /api/v1/agent-rollouts` (`MT-193`).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(holds_back())?;
    let after = read_after(query)?;
    let mut reading = cleared.platform_read(state).await?;
    let after = after.as_ref().map(|(at_ms, id)| (*at_ms, id));
    let mut rows =
        reading.tx.rollouts(after, ROLLOUTS_PAGE + 1).await.map_err(|error| database_refusal(state, &error))?;
    let has_more = rows.len() > usize::try_from(ROLLOUTS_PAGE).unwrap_or(usize::MAX);
    rows.truncate(usize::try_from(ROLLOUTS_PAGE).unwrap_or(usize::MAX));
    let last = rows.last().filter(|_| has_more);
    let next_cursor = last.map(|row| format!("{}.{}", row.started_ms, row.id));
    Ok(respond::body(StatusCode::OK, &Page { items: rows.iter().map(rollout_info).collect::<Vec<_>>(), next_cursor }))
}

/// Notes that this operator looks across tenants, once for a session and an hour (`MT-94`).
async fn note_view(cleared: &Cleared, state: &Shared) -> Result<(), Refusal> {
    let mut change = cleared.platform_change(state).await?;
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let noted = change.tx.note_rollout_view(&view, change.now_ms).await;
    noted.map_err(|error| database_refusal(state, &error))?;
    change.commit(state).await
}

/// `POST /api/v1/agent-rollouts/preview` (`MT-193`).
pub async fn preview(State(state): State<AppState>, Extension(granted): Extension<Granted>, body: Body) -> Response {
    answer(try_preview(&state.0, granted, body).await)
}

async fn try_preview(state: &Shared, granted: Granted, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(holds_back())?;
    let request: PreviewAgentRolloutRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let (version, programs) = programs_of(state, &request.version)?;
    let by = cleared.operator().id.clone();
    note_view(&cleared, state).await?;
    let mut reading = cleared.platform_read(state).await?;
    let reach = reading.tx.rollout_reach(&by, version, &programs).await;
    let reach = reach.map_err(|error| database_refusal(state, &error))?;
    drop(reading);
    let mut answer = reach_info(&reach);
    let all = u64::try_from(reach.waiting.len()).unwrap_or(u64::MAX);
    answer.begins = Some(match what_begins(&cleared, reach.waiting, state).await {
        Ok(begins) => {
            AgentRolloutBegins { install: begins.install, restart: begins.restart, not_known: begins.not_known() }
        }
        // Other looks have the place, a policy for every tenant has changed meanwhile, or this server cannot read one. That
        // holds up no rollout, and whatever went wrong inside is in the log.
        Err(Refusal::Unavailable | Refusal::Conflict | Refusal::RateLimited { .. } | Refusal::Internal) => {
            AgentRolloutBegins { install: 0, restart: 0, not_known: all }
        }
        Err(refusal) => return Err(refusal),
    });
    Ok(respond::body(StatusCode::OK, &answer))
}

/// `POST /api/v1/agent-rollouts` (`UP-32`, `MT-193`).
pub async fn start(State(state): State<AppState>, Extension(granted): Extension<Granted>, body: Body) -> Response {
    answer(try_start(&state.0, granted, body).await)
}

async fn try_start(state: &Arc<Shared>, granted: Granted, body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(moves_on())?;
    let request: StartAgentRolloutRequest = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    if request.waiting_hours > ROLLOUT_WAITING_HOURS_MAX {
        return Err(Refusal::BadRequest);
    }
    let reason = read_reason(request.reason)?;
    let (version, programs) = programs_of(state, &request.version)?;
    let by = cleared.operator().id.clone();
    let id = new_id().map_err(|_| Refusal::Internal)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.platform_change_under_state(state).await?;
    let now_ms = change.now_ms;
    let new = NewRollout {
        id: &id,
        version,
        programs: &programs,
        waiting_ms: u64::from(request.waiting_hours) * HOUR_MS,
        reason: &reason,
        by: &by,
        now_ms,
    };
    let started = change.tx.start_rollout(&new, &state.bounds.rollout_times, &mut || new_id().ok()).await;
    let reach = match started.map_err(failed)? {
        StartedRollout::Started(reach) => reach,
        StartedRollout::AnotherIsOpen => return Err(Refusal::Rollout(RolloutProblem::Open)),
        StartedRollout::NoCanary => return Err(Refusal::Rollout(RolloutProblem::NoCanary)),
    };
    let rollout = change.tx.rollout(&id).await.map_err(failed)?.ok_or(Refusal::Internal)?;
    let reach = reach_info(&reach);
    let targets: u64 = reach.rings.iter().map(|ring| ring.waiting + ring.installed + ring.rolled_back).sum();
    let passed_over: u64 = reach.passed_over.iter().map(|some| some.pcs).sum();
    let detail = BTreeMap::from([
        ("passed_over".to_owned(), int(passed_over)),
        ("reason".to_owned(), Value::Str(reason)),
        ("targets".to_owned(), int(targets)),
        ("version".to_owned(), Value::Str(version.to_string())),
        ("waiting_hours".to_owned(), Value::Int(i64::from(request.waiting_hours))),
    ]);
    change.tx.audit(entry("agent_rollout.start", &by, &id, now_ms, detail));
    let bump = Arc::clone(state);
    change
        .commit_then(state, move || {
            bump.rollout_epoch.fetch_add(1, Ordering::Release);
        })
        .await?;
    Ok(respond::body(StatusCode::CREATED, &AgentRolloutStartedResponse { rollout: rollout_info(&rollout), reach }))
}

fn int(value: u64) -> Value {
    Value::Int(i64::try_from(value).unwrap_or(i64::MAX))
}

fn entry(action: &str, by: &Id, rollout: &Id, time_ms: u64, detail: BTreeMap<String, Value>) -> AuditRecord {
    AuditRecord {
        time_ms,
        actor: AuditActor::Operator(by.clone()),
        action: action.to_owned(),
        target: Some(("agent_rollout".to_owned(), Some(rollout.clone()))),
        detail,
    }
}

/// `GET /api/v1/agent-rollouts/{rollout_id}` (`MT-193`).
pub async fn detail(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_detail(&state.0, granted, &parameters).await)
}

async fn try_detail(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(holds_back())?;
    let id = named(parameters, ROLLOUT_PARAMETER)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let by = cleared.operator().id.clone();
    let mut reading = cleared.platform_read(state).await?;
    let found = reading.tx.rollout(&id).await.map_err(failed)?;
    drop(reading);
    let rollout = found.ok_or(Refusal::NotFound)?;
    note_view(&cleared, state).await?;
    let mut reading = cleared.platform_read(state).await?;
    let now_ms = state.wall.now_ms();
    let tally = reading.tx.sa_rollout_tally(&by, &id, &state.bounds.rollout_times, now_ms).await.map_err(failed)?;
    Ok(respond::body(StatusCode::OK, &detail_info(&rollout, &tally, state)))
}

/// `POST /api/v1/agent-rollouts/{rollout_id}/pause` (`UP-40`).
pub async fn pause(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    body: Body,
) -> Response {
    answer(try_set_state(&state.0, granted, &parameters, body, RolloutState::Paused).await)
}

/// `POST /api/v1/agent-rollouts/{rollout_id}/resume` (`UP-40`).
pub async fn resume(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    body: Body,
) -> Response {
    answer(try_set_state(&state.0, granted, &parameters, body, RolloutState::Running).await)
}

/// `POST /api/v1/agent-rollouts/{rollout_id}/end` (`UP-40`).
pub async fn end(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    body: Body,
) -> Response {
    answer(try_set_state(&state.0, granted, &parameters, body, RolloutState::Ended).await)
}

async fn try_set_state(
    state: &Arc<Shared>,
    granted: Granted,
    parameters: &RawPathParams,
    body: Body,
    to: RolloutState,
) -> Result<Response, Refusal> {
    let (facts, action) = match to {
        RolloutState::Running => (moves_on(), "agent_rollout.resume"),
        RolloutState::Paused => (holds_back(), "agent_rollout.pause"),
        RolloutState::Ended => (holds_back(), "agent_rollout.end"),
        RolloutState::Finished => return Err(Refusal::Internal),
    };
    let cleared = granted.confirm(facts)?;
    let id = named(parameters, ROLLOUT_PARAMETER)?;
    let EmptyRequest {} = respond::read_json(body, SMALL_REQUEST_BYTES).await?;
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let rollout = change.tx.lock_rollout(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    // One that is over stays so, and asking twice for the same changes nothing.
    if !rollout.state.is_open() && rollout.state != to {
        return Err(Refusal::Conflict);
    }
    let resumed = rollout.state != to && to == RolloutState::Running;
    if rollout.state != to {
        change.tx.set_rollout_state(&id, to, Some(&by), now_ms).await.map_err(failed)?;
        let detail = BTreeMap::from([("version".to_owned(), Value::Str(rollout.version.to_string()))]);
        change.tx.audit(entry(action, &by, &id, now_ms, detail));
    }
    let after = change.tx.rollout(&id).await.map_err(failed)?.ok_or(Refusal::Internal)?;
    if resumed {
        let bump = Arc::clone(state);
        change
            .commit_then(state, move || {
                bump.rollout_epoch.fetch_add(1, Ordering::Release);
            })
            .await?;
    } else {
        change.commit(state).await?;
    }
    Ok(respond::body(StatusCode::OK, &rollout_info(&after)))
}

// ------------------------------------------------------------------- the PCs of one

/// What `GET .../targets` was asked for.
#[derive(Debug, Default, PartialEq, Eq)]
struct TargetsQuery {
    is_blocking: bool,
    state: Option<TargetState>,
    after: Option<(Id, Id)>,
}

fn read_targets_query(query: Option<&str>) -> Result<TargetsQuery, Refusal> {
    let mut read = TargetsQuery::default();
    let mut seen = BTreeSet::new();
    for pair in query.unwrap_or_default().split('&').filter(|pair| !pair.is_empty()) {
        let (name, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if !seen.insert(name) {
            return Err(Refusal::BadRequest);
        }
        match name {
            "blocking" if value == "true" => read.is_blocking = true,
            "state" => read.state = Some(TargetState::parse(value).ok_or(Refusal::BadRequest)?),
            "after" => {
                let (tenant, device) = value.split_once('.').ok_or(Refusal::BadRequest)?;
                let id = |text| Id::parse(text).map_err(|_| Refusal::BadRequest);
                read.after = Some((id(tenant)?, id(device)?));
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(read)
}

/// `GET /api/v1/agent-rollouts/{rollout_id}/targets` (`MT-193`): a view across tenants, which is noted once an hour (`MT-94`).
pub async fn targets(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_targets(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_targets(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(holds_back())?;
    let id = named(parameters, ROLLOUT_PARAMETER)?;
    let query = read_targets_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.platform_change(state).await?;
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    if change.tx.rollout(&id).await.map_err(failed)?.is_none() {
        change.tx.rolled_back().await;
        return Err(Refusal::NotFound);
    }
    let filter = TargetFilter {
        is_blocking: query.is_blocking,
        state: query.state,
        after: query.after.as_ref().map(|(tenant, device)| (tenant, device)),
    };
    let (times, now_ms) = (&state.bounds.rollout_times, change.now_ms);
    let rows = match change.tx.rollout_targets(&view, &id, filter, times, now_ms, ROLLOUTS_PAGE).await {
        Ok(rows) => rows,
        Err(error) if error.kind() == ErrorKind::Denied => return Err(Refusal::PermissionDenied),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;
    let is_full = rows.len() == usize::try_from(ROLLOUTS_PAGE).unwrap_or(usize::MAX);
    let last = rows.last().filter(|_| is_full);
    let next_cursor = last.map(|row| format!("{}.{}", row.tenant, row.device));
    Ok(respond::body(StatusCode::OK, &Page { items: rows.into_iter().map(listed_info).collect(), next_cursor }))
}

/// `POST /api/v1/agent-rollouts/{rollout_id}/set-aside` (`UP-35`, `MT-193`).
pub async fn set_aside(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    body: Body,
) -> Response {
    answer(try_set_aside(&state.0, granted, &parameters, body).await)
}

fn read_pcs(asked: Vec<AgentRolloutAsidePc>) -> Result<Vec<AsidePc>, Refusal> {
    let each: BTreeSet<&Id> = asked.iter().map(|pc| &pc.device_id).collect();
    if asked.is_empty() || asked.len() > ROLLOUT_ASIDE_MAX || each.len() != asked.len() {
        return Err(Refusal::BadRequest);
    }
    let read = |pc: AgentRolloutAsidePc| AsidePc {
        tenant: pc.tenant_id,
        device: pc.device_id,
        state: target_named(pc.state),
        cause: pc.state_reason,
    };
    Ok(asked.into_iter().map(read).collect())
}

async fn try_set_aside(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(moves_on())?;
    let id = named(parameters, ROLLOUT_PARAMETER)?;
    let request: SetAgentRolloutAsideRequest = respond::read_json(body, ASIDE_REQUEST_BYTES).await?;
    let reason = read_reason(request.reason)?;
    let pcs = read_pcs(request.pcs)?;
    let by = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.platform_change(state).await?;
    let now_ms = change.now_ms;
    let rollout = change.tx.lock_rollout(&id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    if !rollout.state.is_open() {
        return Err(Refusal::Conflict);
    }
    let times = &state.bounds.rollout_times;
    match change.tx.set_pcs_aside(&id, &pcs, &reason, &by, times, now_ms).await.map_err(failed)? {
        SetAside::Done => {}
        SetAside::Unknown => return Err(Refusal::NotFound),
        SetAside::Changed => return Err(Refusal::Conflict),
    }
    record_aside(&mut change.tx, &rollout, &pcs, &reason, &by, now_ms, state)?;
    let tally = change.tx.sa_rollout_tally(&by, &id, times, now_ms).await.map_err(failed)?;
    let answer = detail_info(&rollout, &tally, state);
    change.commit(state).await?;
    Ok(respond::body(StatusCode::OK, &answer))
}

/// One entry for each tenant, with its own PCs, and one for the platform with their number (`MT-46`, `MT-193`).
fn record_aside(
    tx: &mut ownrmm_db::PlatformTx,
    rollout: &Rollout,
    pcs: &[AsidePc],
    reason: &str,
    by: &Id,
    now_ms: u64,
    state: &Shared,
) -> Result<(), Refusal> {
    let mut by_tenant = BTreeMap::<&Id, Vec<Value>>::new();
    for pc in pcs {
        let words = [Some(pc.device.as_str()), Some(pc.state.as_str()), pc.cause.as_deref()];
        let words: Vec<&str> = words.into_iter().flatten().collect();
        by_tenant.entry(&pc.tenant).or_default().push(Value::Str(words.join(" ")));
    }
    let detail = |rest: (&str, Value)| {
        BTreeMap::from([
            ("reason".to_owned(), Value::Str(reason.to_owned())),
            ("version".to_owned(), Value::Str(rollout.version.to_string())),
            (rest.0.to_owned(), rest.1),
        ])
    };
    let action = "agent_rollout.set_aside";
    let count = int(u64::try_from(pcs.len()).unwrap_or(u64::MAX));
    tx.audit(entry(action, by, &rollout.id, now_ms, detail(("pcs", count))));
    for (tenant, pcs) in by_tenant {
        let record = entry(action, by, &rollout.id, now_ms, detail(("pcs", Value::Array(pcs))));
        tx.audit_aside(tenant, record).map_err(|error| database_refusal(state, &error))?;
    }
    Ok(())
}

// ------------------------------------------------------------------- one PC, for its tenant

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}/agent-update` (`MT-194`).
pub async fn of_device(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_of_device(&state.0, granted, &parameters).await)
}

async fn try_of_device(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared: Cleared = granted.confirm(Facts::none())?;
    let device = named(parameters, DEVICE_PARAMETER)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let (agent_version, speaks) = reading.tx.agent_of(&device).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let known = reading.tx.device_update(&device).await.map_err(failed)?;
    let (times, now_ms) = (&state.bounds.rollout_times, state.wall.now_ms());
    let last = reading.tx.last_rollout_of(&device, times, now_ms).await.map_err(failed)?;
    let rollout = last.map(|(version, rollout_state, ring, target)| DeviceRolloutInfo {
        version: version.to_string(),
        rollout_state: state_info(rollout_state),
        ring,
        state: target_info(target.state),
        reason: target.reason,
        offers: u32::from(target.offers),
    });
    let outcome = known.outcome.map(|outcome| AgentUpdateOutcomeInfo {
        state: outcome.status.state,
        version: outcome.status.version.to_string(),
        reason: outcome.status.reason,
        reported_ms: outcome.reported_at_ms,
    });
    let answer = DeviceAgentUpdateResponse {
        agent_version,
        needs_package: speaks.map(|speaks| !speaks),
        outcome,
        barred_version: known.barred.map(|barred| barred.to_string()),
        rollout,
    };
    Ok(respond::body(StatusCode::OK, &answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_193_a_query_is_read_in_one_way() {
        let id = Id::parse("0f0f0f0f-0000-4000-8000-00000000000a").expect("an identifier");
        assert_eq!(read_targets_query(None), Ok(TargetsQuery::default()));
        let all = read_targets_query(Some(&format!("blocking=true&state=failed&after={id}.{id}")));
        let expected =
            TargetsQuery { is_blocking: true, state: Some(TargetState::Failed), after: Some((id.clone(), id.clone())) };
        assert_eq!(all, Ok(expected));
        for bad in
            ["blocking=false", "blocking=true&blocking=true", "state=stale", "state=", "after=x", "ring=canary", "x"]
        {
            assert_eq!(read_targets_query(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
        assert_eq!(read_after(Some(&format!("after=17.{id}"))), Ok(Some((17, id))));
        for bad in ["after=17", "after=017.x", "before=1", "after=1.x"] {
            assert_eq!(read_after(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }

    #[test]
    fn up_35_pcs_are_named_one_by_one_and_once() {
        let id = |n: u8| Id::from_bytes([n; 16]);
        let pc = |n: u8| AgentRolloutAsidePc {
            tenant_id: id(1),
            device_id: id(n),
            state: RolloutTargetState::Missing,
            state_reason: None,
        };
        assert!(read_pcs(vec![pc(1), pc(2)]).is_ok());
        assert_eq!(read_pcs(Vec::new()), Err(Refusal::BadRequest));
        assert_eq!(read_pcs(vec![pc(1), pc(1)]), Err(Refusal::BadRequest));
        assert!(read_pcs((0..100).map(pc).collect()).is_ok());
        assert_eq!(read_pcs((0..101).map(pc).collect()), Err(Refusal::BadRequest));
    }
}
