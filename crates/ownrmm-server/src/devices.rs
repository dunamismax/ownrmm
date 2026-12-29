//! Devices of a tenant: `/api/v1/tenants/{tenant_id}/devices` (`P1.3f` revocation; `P1.3` listing and
//! detail; PR-110, PR-111, PR-160, MT-100 to MT-106).
//!
//! Revoking a device sits behind `Action::RevokeDevice` (`super_admin` and `tenant_admin`, always requiring
//! fresh step-up, D-14 / MT-71). In one transaction it marks the device revoked, clears `connected`, ends all
//! unfinished jobs as `revoked` (erasing sealed secrets and leases), and writes one `device.revoke` entry in
//! the tenant's audit chain (or no entry if already revoked, MT-72). Immediately after commit it signals
//! [`crate::registry::ChannelRegistry::revoke_device`] so any live or superseded WebSocket connection closes
//! at once with `4403` (PR-110, PR-160).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex, PoisonError};

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::{
    AuditRecord, DeviceDetail, DeviceSummaryRow, Hold, RequestUninstallOutcome, RevokedDevice, UninstallHistoryFilter,
};
use ownrmm_proto::api::{
    DeviceInfo, DeviceRing, DeviceSummary, DeviceUninstallRequestResponse, EmptyRequest, Page, SMALL_REQUEST_BYTES,
    UninstallDeviceRequest,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::channel::{Capability, ServerFrame};
use ownrmm_proto::encoding::{Id, hex_encode};
use ownrmm_proto::intent::{PROTECTION_FLOOR_FEATURE, PcAct, SIGNER_CLOCK_MS};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::limits::FRAME_BYTES_TO_SERVER;
use ownrmm_proto::uninstall::{AgentUninstall, UNINSTALL_FEATURE, UninstallHistoryCursor, UninstallSource};

use crate::access::{Cleared, Granted};
use crate::alerts::{decode_cursor_param, parse_limit};
use crate::authz::{Action, Facts};
use crate::backups::device_backup_summary_from_snapshot;
use crate::entropy::new_id;
use crate::remote_access::device_remote_access_summary;
use crate::respond::{self, Refusal, SigningProblem};
use crate::session::database_refusal;
use crate::signing::list_in_force;
use crate::state::{AppState, Listener, Shared};
use crate::terminal_registry::Withdrawal;

/// The name of the path parameter that names a device.
pub const DEVICE_PARAMETER: &str = "device_id";

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// The device a route's path names. A malformed identifier is `404 not_found`, matching an unknown or
/// foreign-tenant device (MT-65, MT-102).
fn named(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == DEVICE_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

pub(crate) fn parse_ring(ring: &str) -> Result<DeviceRing, Refusal> {
    match ring {
        "canary" => Ok(DeviceRing::Canary),
        "standard" => Ok(DeviceRing::Standard),
        "critical" => Ok(DeviceRing::Critical),
        _ => Err(Refusal::Internal),
    }
}

/// Strict query boolean parser: accepts only `"true"` or `"false"` (MT-103).
pub(crate) fn parse_bool(value: &str) -> Result<bool, Refusal> {
    match value {
        "true" => Ok(true),
        "false" => Ok(false),
        _ => Err(Refusal::BadRequest),
    }
}

/// Parsed query parameters of `GET /api/v1/tenants/{tenant_id}/devices` (MT-103).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct ListQuery {
    site_id: Option<Id>,
    include_revoked: bool,
    after: Option<Id>,
}

/// Strict query parser: accepts any subset of `site_id=<uuid>`, `include_revoked=true|false` and
/// `after=<uuid>`, in any order, rejecting unknown, repeated, empty or malformed parameters with `400`
/// (MT-103).
fn parse_list_query(query: Option<&str>) -> Result<ListQuery, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(ListQuery::default());
    };
    let mut parsed = ListQuery::default();
    let mut saw_include_revoked = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
            "site_id" => {
                if parsed.site_id.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.site_id = Some(Id::parse(value).map_err(|_| Refusal::BadRequest)?);
            }
            "include_revoked" => {
                if saw_include_revoked {
                    return Err(Refusal::BadRequest);
                }
                saw_include_revoked = true;
                parsed.include_revoked = parse_bool(value)?;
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

fn device_summary(row: DeviceSummaryRow) -> Result<DeviceSummary, Refusal> {
    let ring = parse_ring(&row.ring)?;
    Ok(DeviceSummary {
        id: row.id,
        site_id: row.site,
        hostname: row.hostname,
        os_family: row.os_family,
        os_version: row.os_version,
        arch: row.arch,
        agent_version: row.agent_version,
        ring,
        connected: row.connected,
        enrolled_ms: row.enrolled_ms,
        last_seen_ms: row.last_seen_ms,
        revoked_ms: row.revoked_ms,
        agent_removed_ms: row.agent_removed_ms,
    })
}

pub(crate) fn device_info(detail: DeviceDetail) -> Result<DeviceInfo, Refusal> {
    let ring = parse_ring(&detail.summary.ring)?;
    let capabilities: BTreeMap<String, Capability> =
        json::decode(detail.capabilities_json.as_bytes(), FRAME_BYTES_TO_SERVER).map_err(|_| Refusal::Internal)?;
    let reported_policy_sha256 = detail.reported_policy_sha256.map(|bytes| hex_encode(&bytes));
    Ok(DeviceInfo {
        id: detail.summary.id,
        site_id: detail.summary.site,
        hostname: detail.summary.hostname,
        os_family: detail.summary.os_family,
        os_version: detail.summary.os_version,
        arch: detail.summary.arch,
        agent_version: detail.summary.agent_version,
        ring,
        connected: detail.summary.connected,
        enrolled_ms: detail.summary.enrolled_ms,
        last_seen_ms: detail.summary.last_seen_ms,
        revoked_ms: detail.summary.revoked_ms,
        agent_removed_ms: detail.summary.agent_removed_ms,
        terminal_tree_left_ms: detail.terminal_tree_left_ms,
        enrollment_token_id: detail.enrollment_token,
        capabilities,
        reported_policy_sha256,
        last_protocol_version: detail.last_protocol_version,
        agent_removal: detail.agent_removal,
        pending_uninstall_request: detail.pending_uninstall_request,
        remote_access: None,
        backup: None,
    })
}

/// `GET /api/v1/tenants/{tenant_id}/devices`: paginated list of a tenant's devices ordered
/// `(hostname ASC NULLS LAST, id ASC)`, optionally filtered by `site_id` and `include_revoked` (MT-100,
/// MT-102, MT-103, MT-104). Reads on one `REPEATABLE READ, READ ONLY` snapshot and never renews the session
/// (Q-45).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let query = parse_list_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.devices_page;
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading
        .tx
        .devices_page(query.site_id.as_ref(), query.include_revoked, query.after.as_ref(), page)
        .await
        .map_err(failed)?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.id.as_str().to_owned());
    let items: Vec<DeviceSummary> = found.into_iter().map(device_summary).collect::<Result<_, _>>()?;
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `GET /api/v1/tenants/{tenant_id}/devices/{device_id}`: full metadata for one device of this tenant
/// (MT-100, MT-102). Reads on one `REPEATABLE READ, READ ONLY` snapshot and never renews the session (Q-45).
pub async fn show(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
) -> Response {
    answer(try_show(&state.0, granted, &parameters).await)
}

async fn try_show(state: &Shared, granted: Granted, parameters: &RawPathParams) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named(parameters)?;
    let info = read_device(state, &cleared, &device_id).await?;
    Ok(respond::body(StatusCode::OK, &info))
}

pub(crate) async fn read_device(state: &Shared, cleared: &Cleared, device_id: &Id) -> Result<DeviceInfo, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let found = reading.tx.device_detail(device_id).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let mut info = device_info(found)?;
    if let Some(obs) = reading.tx.device_remote_access_observation(device_id).await.map_err(failed)? {
        let policy = reading.tx.tenant_remote_access_policy().await.map_err(failed)?;
        let tenant_relay = policy.as_ref().and_then(|p| p.rustdesk_relay.as_ref());
        // MT-271: the address at which somebody knocks is for whoever may, and for a PC that is still the tenant's.
        let is_there = !reading.tenant_archived && info.revoked_ms.is_none() && info.agent_removed_ms.is_none();
        let may_start = is_there && reading.could(Action::StartRustDesk);
        info.remote_access = Some(device_remote_access_summary(&obs, tenant_relay, may_start, state.wall.now_ms()));
    }
    if let Some(backup_snap) = reading.tx.load_device_backup_detail(device_id).await.map_err(failed)? {
        info.backup = Some(device_backup_summary_from_snapshot(&backup_snap, state.wall.now_ms()));
    }
    Ok(info)
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/revoke`: permanently revokes a device, ends its
/// unfinished jobs as `revoked` (erasing sealed secrets), writes `device.revoke` on first revocation, and
/// closes any live or superseded agent channel at once with `4403` (PR-110, PR-111, PR-160, MT-71, MT-100,
/// MT-102, MT-105, MT-106).
pub async fn revoke(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request_body: Body,
) -> Response {
    answer(try_revoke(&state.0, granted, &parameters, request_body).await)
}

async fn try_revoke(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let device_id = named(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;

    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;
    let mut newly_revoked = false;
    let detail = match change.tx.revoke_device(&device_id, now_ms).await.map_err(failed)? {
        RevokedDevice::Revoked { device, jobs_revoked } => {
            newly_revoked = true;
            change.tx.audit(AuditRecord {
                time_ms: now_ms,
                actor: AuditActor::Operator(actor),
                action: "device.revoke".to_owned(),
                target: Some(("device".to_owned(), Some(device.summary.id.clone()))),
                detail: BTreeMap::from([
                    ("jobs_revoked".to_owned(), Value::Int(i64::try_from(jobs_revoked).unwrap_or(i64::MAX))),
                    ("site_id".to_owned(), Value::Str(device.summary.site.as_str().to_owned())),
                ]),
            });
            device
        }
        RevokedDevice::AlreadyRevoked(device) => device,
        RevokedDevice::NotFound => return Err(Refusal::NotFound),
    };
    let channels = state.channels.clone();
    let output_hub = state.output_hub.clone();
    let site_offline = state.site_offline.clone();
    let close_tenant = tenant_id.clone();
    let close_device = detail.summary.id.clone();
    let terminals =
        state.terminals.announce(Withdrawal::Device { tenant: tenant_id.clone(), device: detail.summary.id.clone() });
    // Run channel closure inside the commit task immediately on COMMIT so an operator disconnect mid-commit
    // can never leave a revoked device's live or superseded channel open (PR-110, PR-160, TM-6, MT-102).
    change
        .commit_then(state, move || {
            // The terminals first, so that their end is the revocation and not a lost connection (MT-159, item 9).
            terminals.carried_out();
            let _ = channels.revoke_device(&close_tenant, &close_device);
            output_hub.notify_device_jobs_ended(&close_tenant, &close_device);
            if newly_revoked {
                site_offline.request_sweep();
            }
        })
        .await?;
    let info = device_info(detail)?;
    Ok(respond::body(StatusCode::OK, &info))
}

/// `POST /api/v1/tenants/{tenant_id}/devices/{device_id}/uninstall`: requests remote agent uninstall behind
/// `Action::UninstallAgent` (`super_admin` and `tenant_admin`, step-up always, `D-14`, `PR-182` to `PR-185`,
/// `MT-139` to `MT-141`).
///
/// Creates one `pending` row in `app.device_uninstall_requests` and writes one `device.uninstall_request`
/// audit entry (or returns an existing `pending` row idempotently with `already_pending: true` and `0` audit
/// entries). Never marks `devices.agent_removed_at` or opens an `agent_removed` alert until the agent returns
/// a durable authenticated `agent.uninstall_report`. Immediately after PostgreSQL commits (`commit_then`),
/// pushes `agent.uninstall` onto the live channel if the device is connected post-`hello` with `uninstall.v1`
/// negotiated and the server is not in restore quarantine (`TM-53`), and records `dispatched_at` best-effort.
pub async fn uninstall(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    parameters: RawPathParams,
    request: Request,
) -> Response {
    let query = request.uri().query().map(str::to_owned);
    answer(try_uninstall(&state.0, granted, &parameters, query.as_deref(), request.into_body()).await)
}

async fn try_uninstall(
    state: &Shared,
    granted: Granted,
    parameters: &RawPathParams,
    query: Option<&str>,
    request_body: Body,
) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    if query.is_some_and(|q| !q.is_empty()) {
        return Err(Refusal::BadRequest);
    }
    let device_id = named(parameters)?;
    let req: UninstallDeviceRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let resp = commit_uninstall(state, &cleared, &device_id, req.statement, false, |_| ()).await?;
    Ok(respond::body(StatusCode::OK, &resp))
}

/// Commits an operator-initiated remote uninstall request (with optional verified `remove_agent` statement) and
/// pushes `agent.uninstall` post-commit (`MT-140`, `MT-283`, `MT-288`).
pub(crate) async fn commit_uninstall(
    state: &Shared,
    cleared: &crate::access::Cleared,
    device_id: &Id,
    raw_statement: Option<ownrmm_proto::sign::Envelope>,
    check_taken_back: bool,
    on_commit: impl FnOnce(DeviceUninstallRequestResponse) + Send + 'static,
) -> Result<DeviceUninstallRequestResponse, Refusal> {
    let raw_statement_json =
        raw_statement.as_ref().map(serde_json::to_string).transpose().map_err(|_| Refusal::Internal)?;

    let fallback_request_id = new_id().map_err(|_| Refusal::Internal)?;
    let actor = cleared.operator().id.clone();
    let tenant_id = cleared.scope()?.tenant().clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);

    let mut change = cleared.tenant_change(state, Hold::Shared).await?;
    let now_ms = change.now_ms;

    // MT-283: verify optional signed `remove_agent` statement before storing.
    let (request_id, verified_statement, stmt_audit_meta) =
        if let (Some(envelope), Some(stmt_json)) = (&raw_statement, raw_statement_json.as_deref()) {
            let settings = change.tx.tenant_signing().await.map_err(failed)?;
            let (list, _) = list_in_force(&tenant_id, settings, now_ms)?;
            let stmt = list.protection_statement(envelope).map_err(|refusal| match refusal {
                ownrmm_proto::intent::Refusal::UnknownSigner => Refusal::Signing(SigningProblem::KeyUnknown),
                ownrmm_proto::intent::Refusal::NoKeyList | ownrmm_proto::intent::Refusal::KeyListExpired(_) => {
                    Refusal::Signing(SigningProblem::NoKeyList)
                }
                _ => Refusal::Signing(SigningProblem::Mismatch),
            })?;
            if !matches!(stmt.act, PcAct::RemoveAgent) {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
            if stmt.signed_ms > now_ms.saturating_add(SIGNER_CLOCK_MS) || stmt.expires_ms <= now_ms {
                return Err(Refusal::Signing(SigningProblem::Clock));
            }
            if check_taken_back
                && change.tx.any_taken_back(std::slice::from_ref(&stmt.statement_id)).await.map_err(failed)?
            {
                return Err(Refusal::Signing(SigningProblem::Stale));
            }
            let device = change
                .tx
                .signing_devices(std::slice::from_ref(device_id))
                .await
                .map_err(failed)?
                .into_iter()
                .next()
                .ok_or(Refusal::NotFound)?;
            if stmt.target.device_id != device.id
                || stmt.target.device_key.0 != device.public_key
                || stmt.target.hostname != device.hostname
            {
                return Err(Refusal::Signing(SigningProblem::Mismatch));
            }
            let meta = (envelope.key_id.clone(), stmt.signed_ms, stmt.expires_ms);
            (stmt.statement_id.clone(), Some((stmt.statement_id, stmt_json)), Some(meta))
        } else {
            (fallback_request_id, None, None)
        };

    let (info, already_pending) = match change
        .tx
        .request_device_uninstall_with_statement(
            &request_id,
            device_id,
            &actor,
            verified_statement.as_ref().map(|(id, json)| (id, *json)),
            now_ms,
        )
        .await
        .map_err(failed)?
    {
        RequestUninstallOutcome::Created(info) => (info, false),
        RequestUninstallOutcome::AlreadyPending(info) => (info, true),
        RequestUninstallOutcome::StatementAttached(info) => {
            if let Some((key_id, signed_ms, expires_ms)) = stmt_audit_meta {
                let num = |v: u64| Value::Int(i64::try_from(v).unwrap_or(i64::MAX));
                change.tx.audit(AuditRecord {
                    time_ms: now_ms,
                    actor: AuditActor::Operator(actor),
                    action: "device.uninstall_statement_attach".to_owned(),
                    target: Some(("device".to_owned(), Some(device_id.clone()))),
                    detail: BTreeMap::from([
                        ("expires_ms".to_owned(), num(expires_ms)),
                        ("key_id".to_owned(), Value::Str(key_id)),
                        ("request_id".to_owned(), Value::Str(info.id.as_str().to_owned())),
                        ("signed_ms".to_owned(), num(signed_ms)),
                    ]),
                });
            }
            (info, true)
        }
        RequestUninstallOutcome::DeviceRevoked => return Err(Refusal::DeviceRevoked),
        RequestUninstallOutcome::DeviceAlreadyRemoved => return Err(Refusal::DeviceAlreadyRemoved),
        RequestUninstallOutcome::NotFound => return Err(Refusal::NotFound),
        RequestUninstallOutcome::StatementConflict => return Err(Refusal::Conflict),
    };

    let channels = state.channels.clone();
    let scheduler = state.scheduler.clone();
    let push_tenant = tenant_id.clone();
    let push_device = device_id.clone();
    let push_req_id = info.id.clone();
    let push_req_ms = info.requested_at_ms;
    let push_statement = raw_statement;
    let info_for_hook = info.clone();
    let dispatch_outcome = Arc::new(Mutex::new((false, None, false)));
    let dispatch_outcome_hook = dispatch_outcome.clone();

    change
        .commit_then(state, move || {
            let result = match channels.connection_info(&push_device) {
                Some(conn) if conn.tenant_id == push_tenant => {
                    if conn.hello_received {
                        let supports = conn.negotiated_features.contains(UNINSTALL_FEATURE);
                        let pf = conn.negotiated_features.contains(PROTECTION_FLOOR_FEATURE);
                        let dispatched = if supports && !scheduler.is_quarantined() {
                            channels
                                .send_frame(
                                    &push_device,
                                    ServerFrame::AgentUninstall(AgentUninstall {
                                        request_id: push_req_id,
                                        requested_at_ms: push_req_ms,
                                        // MT-283 item 2: attach statement only when protection-floor.v1 is negotiated.
                                        statement: if pf { push_statement } else { None },
                                    }),
                                )
                                .is_ok()
                        } else {
                            false
                        };
                        (true, Some(supports), dispatched)
                    } else {
                        (true, None, false)
                    }
                }
                _ => (false, None, false),
            };
            *dispatch_outcome_hook.lock().unwrap_or_else(PoisonError::into_inner) = result;
            on_commit(DeviceUninstallRequestResponse {
                request: info_for_hook,
                already_pending,
                dispatched: result.2,
                device_connected: result.0,
                agent_supports_uninstall: result.1,
            });
        })
        .await?;

    let (device_connected, agent_supports_uninstall, dispatched) =
        *dispatch_outcome.lock().unwrap_or_else(PoisonError::into_inner);

    // `channel.rs` is the sole writer of `dispatched_at` once `agent.uninstall` is actually written onto the
    // wire (`MT-140.2`, `MT-141.1`, `PR-183`).
    Ok(DeviceUninstallRequestResponse {
        request: info,
        already_pending,
        dispatched,
        device_connected,
        agent_supports_uninstall,
    })
}

/// Strict query parser for `GET /api/v1/tenants/{tenant_id}/uninstall-history` (`MT-141.2`).
fn parse_uninstall_history_query(
    query: Option<&str>,
    default_limit: u32,
    max_limit: u32,
) -> Result<UninstallHistoryFilter, Refusal> {
    let mut parsed = UninstallHistoryFilter {
        site_id: None,
        device_id: None,
        source: None,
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
            "source" => {
                if parsed.source.is_some() {
                    return Err(Refusal::BadRequest);
                }
                parsed.source = Some(UninstallSource::parse(value).ok_or(Refusal::BadRequest)?);
            }
            "after" => {
                if parsed.after.is_some() {
                    return Err(Refusal::BadRequest);
                }
                let decoded = decode_cursor_param(value)?;
                parsed.after = Some(UninstallHistoryCursor::parse(&decoded).map_err(|_| Refusal::BadRequest)?);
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

/// `GET /api/v1/tenants/{tenant_id}/uninstall-history`: paginated read of immutable confirmed agent removals
/// ordered by `(confirmed_at DESC, id DESC)` (`MT-139.3`, `MT-141.2`). Reads on one `REPEATABLE READ, READ
/// ONLY` snapshot and never renews the session (`Q-45`).
pub async fn uninstall_history(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request: Request,
) -> Response {
    answer(try_uninstall_history(&state.0, granted, request.uri().query()).await)
}

async fn try_uninstall_history(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let filter = parse_uninstall_history_query(
        query,
        state.bounds.uninstall_history_page,
        state.bounds.uninstall_history_page_max,
    )?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let page = reading.tx.list_uninstall_history(&filter).await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    Ok(respond::body(StatusCode::OK, &page))
}

#[cfg(test)]
mod tests {
    use ownrmm_db::DeviceSummaryRow;
    use ownrmm_proto::encoding::{Arch, OsFamily};

    use super::*;

    fn sample_detail(ring: &str, capabilities_json: &str, policy_sha256: Option<[u8; 32]>) -> DeviceDetail {
        DeviceDetail {
            summary: DeviceSummaryRow {
                id: Id::from_bytes([1; 16]),
                site: Id::from_bytes([2; 16]),
                hostname: Some("lab-win11".to_owned()),
                os_family: Some(OsFamily::Windows),
                os_version: Some("24H2".to_owned()),
                arch: Some(Arch::X86_64),
                agent_version: Some("0.1.0".to_owned()),
                ring: ring.to_owned(),
                connected: false,
                enrolled_ms: 1_700_000_000_000,
                last_seen_ms: Some(1_700_000_060_000),
                revoked_ms: Some(1_700_000_120_000),
                agent_removed_ms: None,
            },
            enrollment_token: Some(Id::from_bytes([3; 16])),
            capabilities_json: capabilities_json.to_owned(),
            reported_policy_sha256: policy_sha256,
            last_protocol_version: Some(1),
            agent_removal: None,
            pending_uninstall_request: None,
            terminal_tree_left_ms: None,
        }
    }

    #[test]
    fn parse_ring_accepts_only_known_rings() {
        assert_eq!(parse_ring("canary"), Ok(DeviceRing::Canary));
        assert_eq!(parse_ring("standard"), Ok(DeviceRing::Standard));
        assert_eq!(parse_ring("critical"), Ok(DeviceRing::Critical));
        assert_eq!(parse_ring("other"), Err(Refusal::Internal));
    }

    #[test]
    fn device_info_converts_capabilities_policy_hash_rings_and_rejects_malformed_json() {
        let caps = r#"{"conpty":{"available":true,"value":"10.0.26100"},"tpm":{"available":false,"detail":"absent"}}"#;
        let policy_hash = [0xab; 32];
        let info = device_info(sample_detail("canary", caps, Some(policy_hash))).expect("DeviceInfo");
        assert_eq!(info.ring, DeviceRing::Canary);
        assert!(!info.connected);
        assert_eq!(info.revoked_ms, Some(1_700_000_120_000));
        assert_eq!(info.reported_policy_sha256.as_deref(), Some("ab".repeat(32).as_str()));
        assert_eq!(info.capabilities.len(), 2);
        assert_eq!(
            info.capabilities.get("conpty"),
            Some(&Capability { available: true, value: Some("10.0.26100".to_owned()), detail: None })
        );
        assert_eq!(
            info.capabilities.get("tpm"),
            Some(&Capability { available: false, value: None, detail: Some("absent".to_owned()) })
        );

        let critical = device_info(sample_detail("critical", "{}", None)).expect("critical");
        assert_eq!(critical.ring, DeviceRing::Critical);
        assert!(critical.capabilities.is_empty());
        assert_eq!(critical.reported_policy_sha256, None);

        assert_eq!(device_info(sample_detail("standard", "not-json", None)), Err(Refusal::Internal));
        assert_eq!(device_info(sample_detail("unknown", "{}", None)), Err(Refusal::Internal));
    }

    #[test]
    fn mt_103_devices_query_accepts_only_valid_non_repeating_site_id_include_revoked_and_after() {
        let site = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        let after = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let site_id = Id::parse(site).expect("site id");
        let after_id = Id::parse(after).expect("after id");

        assert_eq!(parse_list_query(None), Ok(ListQuery::default()));
        assert_eq!(parse_list_query(Some("")), Ok(ListQuery::default()));
        assert_eq!(
            parse_list_query(Some(&format!("site_id={site}&include_revoked=true&after={after}"))),
            Ok(ListQuery { site_id: Some(site_id.clone()), include_revoked: true, after: Some(after_id.clone()) })
        );
        assert_eq!(
            parse_list_query(Some(&format!("after={after}&include_revoked=false&site_id={site}"))),
            Ok(ListQuery { site_id: Some(site_id), include_revoked: false, after: Some(after_id) })
        );

        for bad in [
            "site_id=".to_owned(),
            "include_revoked=".to_owned(),
            "include_revoked=1".to_owned(),
            "include_revoked=TRUE".to_owned(),
            "include_revoked=yes".to_owned(),
            "after=".to_owned(),
            "site_id=not-a-uuid".to_owned(),
            format!("site_id={}", site.to_uppercase()),
            format!("after={}", after.to_uppercase()),
            "include_revoked=true&include_revoked=false".to_owned(),
            format!("site_id={site}&site_id={site}"),
            format!("after={after}&after={after}"),
            format!("site_id={site}&extra=1"),
            format!("&site_id={site}"),
            format!("site_id={site}&"),
            "bare".to_owned(),
        ] {
            assert_eq!(parse_list_query(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }

    #[test]
    fn mt_141_uninstall_history_query_validates_filters_encoded_cursor_and_strict_limit() {
        let site = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        let device = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let rec = "2a3b4c5d-6e7f-4071-8293-a4b5c6d7e8f1";
        let site_id = Id::parse(site).expect("site id");
        let device_id = Id::parse(device).expect("device id");
        let rec_id = Id::parse(rec).expect("record id");

        assert_eq!(
            parse_uninstall_history_query(None, 100, 200),
            Ok(UninstallHistoryFilter { site_id: None, device_id: None, source: None, after: None, limit: 100 })
        );
        assert_eq!(
            parse_uninstall_history_query(
                Some(&format!("site_id={site}&device_id={device}&source=local&after=1700000000000%3A{rec}&limit=25")),
                100,
                200,
            ),
            Ok(UninstallHistoryFilter {
                site_id: Some(site_id.clone()),
                device_id: Some(device_id.clone()),
                source: Some(UninstallSource::Local),
                after: Some(UninstallHistoryCursor { confirmed_ms: 1_700_000_000_000, id: rec_id.clone() }),
                limit: 25,
            })
        );
        assert_eq!(
            parse_uninstall_history_query(
                Some(&format!("source=remote_operator&after=1700000000000:{rec}&limit=200")),
                100,
                200,
            ),
            Ok(UninstallHistoryFilter {
                site_id: None,
                device_id: None,
                source: Some(UninstallSource::RemoteOperator),
                after: Some(UninstallHistoryCursor { confirmed_ms: 1_700_000_000_000, id: rec_id }),
                limit: 200,
            })
        );

        for bad in [
            "site_id=".to_owned(),
            "device_id=".to_owned(),
            "source=".to_owned(),
            "source=operator".to_owned(),
            "after=".to_owned(),
            "after=bad".to_owned(),
            format!("after=01:{rec}"),
            format!("after=1700000000000%3G{rec}"),
            "limit=0".to_owned(),
            "limit=01".to_owned(),
            "limit=201".to_owned(),
            "limit=-1".to_owned(),
            format!("site_id={site}&site_id={site}"),
            format!("device_id={device}&device_id={device}"),
            "source=local&source=remote_operator".to_owned(),
            "limit=10&limit=20".to_owned(),
            "extra=1".to_owned(),
            "bare".to_owned(),
        ] {
            assert_eq!(parse_uninstall_history_query(Some(&bad), 100, 200), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
