//! Operator alert API routes (`P2.6c`; `docs/spec/alerting.md`, `AL-2`, `AL-9`, `AL-19`, `AL-20`;
//! `docs/spec/multi-tenancy.md`, `MT-44`, `MT-65`, `MT-72`, `MT-94`, `MT-95`, `MT-131`, `MT-133`, `MT-134`).
//!
//! Five operator routes:
//! - `GET /api/v1/fleet/alerts` (`Access::Session`): fleet-wide incidents across active authorized tenants
//!   (`super_admin` via `PlatformTx::sa_list_alerts` + hourly deduplicated `super_admin.view` `view: "alerts"`;
//!   non-`super_admin` via sequential `TenantScope` reads under `Action::SeeDevices`, bounded by `fleet_max_tenants`).
//! - `GET /api/v1/tenants/{tenant_id}/alerts` (`Action::SeeDevices`): tenant incident list + exact status totals
//!   on one `REPEATABLE READ, READ ONLY` snapshot (supports archived tenants for `super_admin`).
//! - `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}` (`Action::SeeDevices`): full incident detail,
//!   up to 100 inline immutable events (`seq DESC`), and up to 200 inline site-offline members.
//! - `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members` (`Action::SeeDevices`): paginated site-offline
//!   member listing (`active_only`, `<0|1>:<offline_since_ms>:<device_id>` cursor, `limit <= 200`).
//! - `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge` (`Action::AcknowledgeAlert`): transitions
//!   `open -> acknowledged`, appends an immutable `acknowledged` event with deterministic `alert_event_id`, and
//!   writes `alert.acknowledge` to the tenant audit chain in the same transaction (`409` on already acknowledged
//!   or already resolved, never mutating).

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::{self, SaAlertsQuery};
use ownrmm_db::{AcknowledgeOutcome, ErrorKind, Hold, SuperAdminView, TenantAlertFilter, TenantScope};
use ownrmm_proto::alert::{
    AlertCursor, AlertEffectiveStatus, AlertSeverity, AlertState, SiteOfflineMemberCursor, is_valid_alert_kind,
};
use ownrmm_proto::api::{
    AcknowledgeAlertRequest, AlertDeliveryInfo, AlertDeliveryListResponse, AlertListResponse, AlertStatusCounts,
    AlertSummary,
};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::limits::KIB;

use crate::access::Granted;
use crate::authz::{Action, Facts, Verdict, decide};
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};

/// Path parameter naming the incident on alert routes (`AL-20`).
pub const ALERT_PARAMETER: &str = "alert_id";

/// Maximum request body accepted on `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge` (`AL-9`).
pub const ALERT_ACK_REQUEST_BYTES: usize = 4 * KIB;

/// Default page size for `GET /api/v1/fleet/alerts` and `GET /api/v1/tenants/{tenant_id}/alerts` (`MT-134`).
pub const ALERTS_PAGE_DEFAULT: u32 = 100;

/// Maximum decoded UTF-8 bytes allowed for a composite cursor query value (`<flag>:<ms>:<uuid>` is `<= 55` B).
const MAX_CURSOR_BYTES: usize = 128;

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

fn named_alert(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == ALERT_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        b'A'..=b'F' => Some(byte - b'A' + 10),
        _ => None,
    }
}

/// Strictly percent-decodes a composite cursor query value (`:` may arrive raw or as `%3A` from
/// `URLSearchParams`), rejecting malformed escapes, control bytes, non-UTF-8, or oversized strings (`AL-2`).
pub(crate) fn decode_cursor_param(raw: &str) -> Result<String, Refusal> {
    let bytes = raw.as_bytes();
    let mut decoded = Vec::with_capacity(bytes.len().min(MAX_CURSOR_BYTES + 1));
    let mut idx = 0;
    while idx < bytes.len() {
        match bytes[idx] {
            b'%' => {
                let hi = bytes.get(idx + 1).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                let lo = bytes.get(idx + 2).copied().and_then(hex_nibble).ok_or(Refusal::BadRequest)?;
                decoded.push((hi << 4) | lo);
                idx += 3;
            }
            other => {
                decoded.push(other);
                idx += 1;
            }
        }
        if decoded.len() > MAX_CURSOR_BYTES {
            return Err(Refusal::BadRequest);
        }
    }
    if decoded.is_empty() {
        return Err(Refusal::BadRequest);
    }
    let text = String::from_utf8(decoded).map_err(|_| Refusal::BadRequest)?;
    if text.chars().any(char::is_control) {
        return Err(Refusal::BadRequest);
    }
    Ok(text)
}

/// Strict `PR-17` positive integer parser for `limit` (`[1-9][0-9]*` in `1..=max_limit`).
pub(crate) fn parse_limit(raw: &str, max_limit: u32) -> Result<u32, Refusal> {
    let bytes = raw.as_bytes();
    if bytes.is_empty() || bytes[0] == b'0' || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(Refusal::BadRequest);
    }
    let parsed: u32 = raw.parse().map_err(|_| Refusal::BadRequest)?;
    if parsed == 0 || parsed > max_limit {
        return Err(Refusal::BadRequest);
    }
    Ok(parsed)
}

fn parse_bool_strict(raw: &str) -> Result<bool, Refusal> {
    match raw {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Refusal::BadRequest),
    }
}

/// Parsed query parameters for `GET /api/v1/fleet/alerts` and `GET /api/v1/tenants/{tenant_id}/alerts`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct AlertsQuery {
    tenant_id: Option<Id>,
    site_id: Option<Id>,
    device_id: Option<Id>,
    state: Option<AlertState>,
    status: Option<AlertEffectiveStatus>,
    severity: Option<AlertSeverity>,
    kind: Option<String>,
    after: Option<AlertCursor>,
    limit: u32,
}

fn parse_alerts_query(
    query: Option<&str>,
    allow_tenant_id: bool,
    default_limit: u32,
    max_limit: u32,
) -> Result<AlertsQuery, Refusal> {
    let mut parsed = AlertsQuery {
        tenant_id: None,
        site_id: None,
        device_id: None,
        state: None,
        status: None,
        severity: None,
        kind: None,
        after: None,
        limit: default_limit.clamp(1, max_limit),
    };
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(parsed);
    };
    let mut saw_limit = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "tenant_id" if allow_tenant_id => {
                if parsed.tenant_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.tenant_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "site_id" => {
                if parsed.site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "device_id" => {
                if parsed.device_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.device_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "state" => {
                if parsed.state.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.state = Some(AlertState::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "status" => {
                if parsed.status.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.status = Some(AlertEffectiveStatus::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "severity" => {
                if parsed.severity.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.severity = Some(AlertSeverity::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "kind" => {
                if parsed.kind.is_some() || !is_valid_alert_kind(value) {
                    return Err(Refusal::BadRequest);
                }
                parsed.kind = Some(value.to_owned());
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                let decoded = decode_cursor_param(value)?;
                parsed.after = Some(AlertCursor::parse(&decoded).map_err(|_| Refusal::BadRequest)?);
            }
            "limit" => {
                if saw_limit {
                    return Err(Refusal::BadRequest);
                }
                saw_limit = true;
                parsed.limit = parse_limit(value, max_limit)?;
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

/// Parsed query parameters for `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members`.
#[derive(Debug, Clone, PartialEq, Eq)]
struct MembersQuery {
    active_only: bool,
    after: Option<SiteOfflineMemberCursor>,
    limit: u32,
}

fn parse_members_query(query: Option<&str>, default_limit: u32, max_limit: u32) -> Result<MembersQuery, Refusal> {
    let mut parsed = MembersQuery { active_only: false, after: None, limit: default_limit.clamp(1, max_limit) };
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(parsed);
    };
    let mut saw_active_only = false;
    let mut saw_limit = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "active_only" => {
                if saw_active_only {
                    return Err(Refusal::BadRequest);
                }
                saw_active_only = true;
                parsed.active_only = parse_bool_strict(value)?;
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                let decoded = decode_cursor_param(value)?;
                parsed.after = Some(SiteOfflineMemberCursor::parse(&decoded).map_err(|_| Refusal::BadRequest)?);
            }
            "limit" => {
                if saw_limit {
                    return Err(Refusal::BadRequest);
                }
                saw_limit = true;
                parsed.limit = parse_limit(value, max_limit)?;
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(parsed)
}

fn add_totals(dst: &mut AlertStatusCounts, src: AlertStatusCounts) {
    dst.open = dst.open.saturating_add(src.open);
    dst.acknowledged = dst.acknowledged.saturating_add(src.acknowledged);
    dst.suppressed = dst.suppressed.saturating_add(src.suppressed);
    dst.resolved = dst.resolved.saturating_add(src.resolved);
}

/// `GET /api/v1/fleet/alerts` (`Access::Session`, `AL-19`, `AL-20`, `MT-44`, `MT-94`, `MT-133`, `MT-134`).
pub async fn fleet_list(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_fleet_list(&state.0, signed, request.uri().query()).await)
}

/// Executes the `super_admin` cross-tenant alert list under the actor's turn and locked operator/session rows
/// (`MT-44`, `MT-94`, `MT-95`, `MT-133`). Returns `Ok(None)` if demoted under the lock.
async fn super_admin_fleet_alerts(
    state: &Shared,
    signed: &Signed,
    query: &AlertsQuery,
) -> Result<Option<Response>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let sa_query = SaAlertsQuery {
        tenant_id: query.tenant_id.as_ref(),
        site_id: query.site_id.as_ref(),
        device_id: query.device_id.as_ref(),
        state: query.state,
        status: query.status,
        severity: query.severity,
        kind: query.kind.as_deref(),
        after: query.after.as_ref(),
        limit: query.limit,
    };

    let found = match change.tx.sa_list_alerts(&view, &sa_query, change.now_ms).await {
        Ok(Some(page)) => page,
        Ok(None) => {
            // Unknown/archived tenant_id or mismatched site_id/device_id: roll back cleanly with 0 audit entries (MT-94).
            change.tx.rolled_back().await;
            return Err(Refusal::NotFound);
        }
        Err(error) if error.kind() == ErrorKind::Denied => return Err(Refusal::PermissionDenied),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;
    Ok(Some(respond::body(StatusCode::OK, &found)))
}

#[expect(clippy::too_many_lines, reason = "sequential multi-tenant merge with exact MT-65/MT-95/MT-134 session checks")]
async fn try_fleet_list(state: &Shared, signed: Signed, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let query = parse_alerts_query(raw_query, true, state.bounds.alerts_page, state.bounds.alerts_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let limit_usize = usize::try_from(query.limit).unwrap_or(usize::MAX);

    if signed.session.operator.is_super_admin
        && let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await?
    {
        return Ok(response);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let all_tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if all_tenants.len() > state.bounds.fleet_max_tenants {
        // Re-judge session first so `401` takes precedence and a concurrently promoted `super_admin` ignores
        // legacy tenant roles (`MT-66`, `MT-95`, `MT-134`).
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await?
        {
            return Ok(response);
        }
        return Err(Refusal::Conflict);
    }

    if all_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await?
        {
            return Ok(response);
        }
        if query.tenant_id.is_some() || query.site_id.is_some() || query.device_id.is_some() {
            return Err(Refusal::NotFound);
        }
        return Ok(respond::body(
            StatusCode::OK,
            &AlertListResponse { alerts: Vec::new(), next_cursor: None, totals: AlertStatusCounts::default() },
        ));
    }

    let target_tenants: Vec<_> = match &query.tenant_id {
        Some(wanted) => all_tenants.into_iter().filter(|t| &t.tenant == wanted).collect(),
        None => all_tenants,
    };
    if target_tenants.is_empty() {
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await?
        {
            return Ok(response);
        }
        return Err(Refusal::NotFound);
    }

    let limits = signed.limits();
    let mut totals = AlertStatusCounts::default();
    let mut merged: Vec<AlertSummary> = Vec::new();
    let mut any_tenant_has_more = false;
    let mut matched_scope = false;

    for op_tenant in target_tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await?
            {
                return Ok(response);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, state.wall.now_ms()) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(response) = super_admin_fleet_alerts(state, &signed, &query).await? {
                return Ok(response);
            }
            continue;
        }
        let Some(tenant) = tx.tenant().await.map_err(failed)? else {
            continue;
        };
        if tenant.archived {
            continue;
        }
        let Some(role) = tx.operator_role(&operator_id).await.map_err(failed)? else {
            continue;
        };
        if !matches!(decide(Action::SeeDevices, role, Facts::none()), Verdict::Allowed { step_up: false }) {
            continue;
        }

        // Validate explicit site_id / device_id scope in parity with `app.x_sa_alert_totals` (`MT-133`).
        if let Some(site_id) = &query.site_id
            && tx.site(site_id).await.map_err(failed)?.is_none()
        {
            drop(tx);
            continue;
        }
        if let Some(device_id) = &query.device_id {
            let Some(device) = tx.device(device_id).await.map_err(failed)? else {
                drop(tx);
                continue;
            };
            if let Some(site_id) = &query.site_id
                && &device.site != site_id
            {
                drop(tx);
                continue;
            }
        }
        matched_scope = true;

        let filter = TenantAlertFilter {
            site_id: query.site_id.as_ref(),
            device_id: query.device_id.as_ref(),
            state: query.state,
            status: query.status,
            severity: query.severity,
            kind: query.kind.as_deref(),
            after: query.after.as_ref(),
            limit: query.limit,
        };
        let page = tx.list_alerts(&filter).await.map_err(failed)?;
        drop(tx);

        add_totals(&mut totals, page.totals);
        if page.next_cursor.is_some() {
            any_tenant_has_more = true;
        }
        merged.extend(page.alerts);
    }

    if (query.tenant_id.is_some() || query.site_id.is_some() || query.device_id.is_some()) && !matched_scope {
        return Err(Refusal::NotFound);
    }

    merged.sort_by(|a, b| b.opened_ms.cmp(&a.opened_ms).then_with(|| b.id.cmp(&a.id)));
    let has_more = merged.len() > limit_usize || any_tenant_has_more;
    merged.truncate(limit_usize);
    let next_cursor = if has_more {
        merged.last().map(|last| AlertCursor { opened_ms: last.opened_ms, id: last.id.clone() }.format())
    } else {
        None
    };

    Ok(respond::body(StatusCode::OK, &AlertListResponse { alerts: merged, next_cursor, totals }))
}

/// `GET /api/v1/tenants/{tenant_id}/alerts` (`Action::SeeDevices`, `AL-19`, `AL-20`, `MT-134`).
pub async fn tenant_list(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_tenant_list(&state.0, granted, request.uri().query()).await)
}

async fn try_tenant_list(state: &Shared, granted: Granted, raw_query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_alerts_query(raw_query, false, state.bounds.alerts_page, state.bounds.alerts_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let filter = TenantAlertFilter {
        site_id: query.site_id.as_ref(),
        device_id: query.device_id.as_ref(),
        state: query.state,
        status: query.status,
        severity: query.severity,
        kind: query.kind.as_deref(),
        after: query.after.as_ref(),
        limit: query.limit,
    };
    let page = reading.tx.list_alerts(&filter).await.map_err(failed)?;
    Ok(respond::body(StatusCode::OK, &page))
}

/// `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}` (`Action::SeeDevices`, `AL-19`, `AL-20`).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_show(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_show(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    if raw_query.is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let alert_id = named_alert(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let detail = reading.tx.alert_detail(&alert_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &detail))
}

/// `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/members` (`Action::SeeDevices`, `AL-19`, `AL-20`, `MT-134`).
pub async fn members(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_members(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_members(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    raw_query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_members_query(
        raw_query,
        state.bounds.site_offline_members_page_max,
        state.bounds.site_offline_members_page_max,
    )?;
    let alert_id = named_alert(parameters)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let page = reading
        .tx
        .list_site_offline_members(&alert_id, query.active_only, query.after.as_ref(), query.limit)
        .await
        .map_err(failed)?
        .ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &page))
}

/// `POST /api/v1/tenants/{tenant_id}/alerts/{alert_id}/acknowledge` (`Action::AcknowledgeAlert`, `AL-9`,
/// `AL-19`, `AL-20`, `MT-72`, `MT-95`, `MT-131`).
pub async fn acknowledge(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_acknowledge(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_acknowledge(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    raw_query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    if raw_query.is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let alert_id = named_alert(parameters)?;
    let body: AcknowledgeAlertRequest = respond::read_json(request_body, ALERT_ACK_REQUEST_BYTES).await?;
    body.validate().map_err(|_| Refusal::BadRequest)?;

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    match change.tx.acknowledge_alert(&actor, &alert_id, body.note.as_deref(), now_ms).await.map_err(failed)? {
        AcknowledgeOutcome::Acknowledged(response) => {
            change.commit(state).await?;
            Ok(respond::body(StatusCode::OK, &response))
        }
        AcknowledgeOutcome::AlreadyAcknowledged(_) => {
            change.tx.rolled_back().await;
            Err(Refusal::AlertAlreadyAcknowledged)
        }
        AcknowledgeOutcome::AlreadyResolved(_) => {
            change.tx.rolled_back().await;
            Err(Refusal::AlertAlreadyResolved)
        }
        AcknowledgeOutcome::NotFound => {
            change.tx.rolled_back().await;
            Err(Refusal::NotFound)
        }
    }
}

fn parse_deliveries_query(query: Option<&str>, default_limit: u32, max_limit: u32) -> Result<u32, Refusal> {
    let Some(query) = query.filter(|q| !q.is_empty()) else {
        return Ok(default_limit.clamp(1, max_limit));
    };
    let mut limit = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "limit" => {
                if limit.is_some() {
                    return Err(Refusal::BadRequest);
                }
                limit = Some(parse_limit(value, max_limit)?);
            }
            _ => return Err(Refusal::BadRequest),
        }
    }
    Ok(limit.unwrap_or_else(|| default_limit.clamp(1, max_limit)))
}

/// `GET /api/v1/tenants/{tenant_id}/alerts/{alert_id}/deliveries` (`Action::SeeDevices`, `AL-32`, `AL-33`, `MT-138`).
pub async fn deliveries(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    answer(try_deliveries(&state.0, granted, &parameters, request.uri().query()).await)
}

async fn try_deliveries(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let alert_id = named_alert(parameters)?;
    let limit =
        parse_deliveries_query(query, state.bounds.alert_deliveries_page, state.bounds.alert_deliveries_page_max)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut reading = cleared.tenant_read(state).await?;
    let page =
        reading.tx.list_alert_deliveries_for_alert(&alert_id, limit).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let items: Vec<AlertDeliveryInfo> = page
        .deliveries
        .into_iter()
        .map(|row| AlertDeliveryInfo {
            id: row.delivery.id,
            alert_id: row.delivery.alert_id,
            alert_event_id: row.delivery.alert_event_id,
            alert_route_id: row.delivery.alert_route_id,
            route_name: row.route_name,
            channel: row.channel,
            status: row.delivery.status,
            attempt_count: row.delivery.attempt_count,
            max_attempts: row.delivery.max_attempts,
            rate_limit_deferrals: row.delivery.rate_limit_deferrals,
            next_attempt_ms: row.delivery.next_attempt_at_ms,
            last_http_status: row.delivery.last_http_status,
            last_error_code: row.delivery.last_error_code,
            last_error_summary: row.delivery.last_error_summary,
            created_ms: row.delivery.created_ms,
            updated_ms: row.delivery.updated_ms,
            completed_ms: row.delivery.completed_ms,
        })
        .collect();
    Ok(respond::body(StatusCode::OK, &AlertDeliveryListResponse { deliveries: items, truncated: page.truncated }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn al_19_mt_134_alerts_query_parser_handles_raw_and_encoded_cursors_and_rejects_bad_inputs() {
        let tenant = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f1";
        let site = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f2";
        let device = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f3";
        let alert = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f4";

        let empty = parse_alerts_query(None, true, 100, 200).expect("empty query");
        assert_eq!(empty.limit, 100);
        assert!(empty.tenant_id.is_none());

        let raw = format!(
            "tenant_id={tenant}&site_id={site}&device_id={device}&state=open&status=suppressed&severity=high&kind=disk_space&after=1800000000000:{alert}&limit=25"
        );
        let parsed = parse_alerts_query(Some(&raw), true, 100, 200).expect("valid fleet query");
        assert_eq!(parsed.tenant_id, Some(Id::parse(tenant).expect("tenant")));
        assert_eq!(parsed.site_id, Some(Id::parse(site).expect("site")));
        assert_eq!(parsed.device_id, Some(Id::parse(device).expect("device")));
        assert_eq!(parsed.state, Some(AlertState::Open));
        assert_eq!(parsed.status, Some(AlertEffectiveStatus::Suppressed));
        assert_eq!(parsed.severity, Some(AlertSeverity::High));
        assert_eq!(parsed.kind.as_deref(), Some("disk_space"));
        assert_eq!(parsed.after, Some(AlertCursor { opened_ms: 1_800_000_000_000, id: Id::parse(alert).expect("id") }));
        assert_eq!(parsed.limit, 25);

        // Encoded `%3A` cursor as emitted by URLSearchParams.
        let encoded = format!("after=1800000000000%3A{alert}&limit=200");
        let parsed_enc = parse_alerts_query(Some(&encoded), false, 100, 200).expect("encoded cursor");
        assert_eq!(parsed_enc.after, parsed.after);
        assert_eq!(parsed_enc.limit, 200);

        // `tenant_id` is forbidden on tenant-scoped route.
        assert_eq!(parse_alerts_query(Some(&format!("tenant_id={tenant}")), false, 100, 200), Err(Refusal::BadRequest));

        for bad in [
            "state=",
            "state=suppressed",
            "status=flapping",
            "severity=medium",
            "kind=BadKind",
            "kind=1invalid",
            "limit=0",
            "limit=01",
            "limit=201",
            "limit=-1",
            "limit=abc",
            "limit=10&limit=20",
            "after=10:not-a-uuid",
            "after=10%3G0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f4",
            "after=10%00:0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f4",
            "extra=1",
            "bare",
        ] {
            assert_eq!(parse_alerts_query(Some(bad), true, 100, 200), Err(Refusal::BadRequest), "must reject {bad}");
        }
    }

    #[test]
    fn al_19_mt_134_members_query_parser_handles_raw_and_encoded_cursors_and_rejects_bad_inputs() {
        let dev = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        let q =
            parse_members_query(Some(&format!("active_only=true&after=0%3A1800000000000%3A{dev}&limit=50")), 200, 200)
                .expect("valid members query");
        assert!(q.active_only);
        assert_eq!(
            q.after,
            Some(SiteOfflineMemberCursor {
                active: true,
                offline_since_ms: 1_800_000_000_000,
                device_id: Id::parse(dev).expect("dev"),
            })
        );
        assert_eq!(q.limit, 50);

        for bad in [
            "active_only=1",
            "active_only=TRUE",
            "active_only=true&active_only=false",
            "limit=0",
            "limit=201",
            "after=2:10:0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9",
            "after=0%3A10%3Abad",
            "extra=1",
        ] {
            assert_eq!(parse_members_query(Some(bad), 200, 200), Err(Refusal::BadRequest), "must reject {bad}");
        }
    }
}
