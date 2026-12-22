//! Fleet view across active tenants: `GET /api/v1/fleet/devices` (`MT-44`, `MT-94`, `MT-95`, `MT-100`,
//! `MT-102` to `MT-106`, `Q-95`, `P1.3`).
//!
//! `GET /api/v1/fleet/devices` sits behind `Access::Session` (any signed-in operator, never renewing the
//! session per Q-45) and branches on the operator's authority:
//!
//! - **`super_admin`:** takes the actor's turn and locks the operator (place 2) and session (place 3) rows,
//!   reads across every active (non-archived) tenant via `PlatformTx::sa_devices` (`app.x_sa_devices`,
//!   recording `sa_view_uses` at place 7 and at most one `super_admin.view` entry with `view: "devices"` per
//!   `(session, UTC hour)`), re-judges the session after locking the platform audit head, and commits.
//! - **Non-`super_admin`:** never calls an `x_sa_*` function and writes zero audit entries. Lists active
//!   assigned tenants via `app.x_operator_tenants` (MT-37, excluding archived tenants), refuses with
//!   `409 conflict` if assigned to more than `Bounds::fleet_max_tenants` (`50`, Q-95, after re-judging the
//!   session so an ended session still gets `401`), re-judges the session on a `PlatformTx::begin_read`
//!   snapshot when assigned to zero active tenants (MT-100), and otherwise opens one `REPEATABLE READ,
//!   READ ONLY` `TenantScope` transaction per assigned tenant sequentially on one connection at a time,
//!   re-judging the session and `Action::SeeDevices` on each snapshot (aborting with `401` if the session
//!   ended, skipping any tenant archived or role-revoked meanwhile), and merges one page ordered by
//!   `device_id ASC`.

use axum::Extension;
use axum::extract::{Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::cross_tenant::{self, FleetDevice};
use ownrmm_db::{ErrorKind, SuperAdminView, TenantScope};
use ownrmm_proto::api::{FleetDeviceInfo, Page};
use ownrmm_proto::encoding::Id;

use crate::authz::{Action, Facts, Verdict, decide};
use crate::devices::{parse_bool, parse_ring};
use crate::respond::{self, Refusal};
use crate::session::{Signed, database_refusal};
use crate::state::{AppState, Listener, Shared};

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// Parsed query parameters of `GET /api/v1/fleet/devices` (MT-103).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct FleetQuery {
    include_revoked: bool,
    after: Option<Id>,
}

/// Strict query parser: accepts any subset of `include_revoked=true|false` and `after=<device_id>`, in
/// either order, rejecting unknown, repeated, empty or malformed parameters with `400` (MT-103).
fn parse_fleet_query(query: Option<&str>) -> Result<FleetQuery, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(FleetQuery::default());
    };
    let mut parsed = FleetQuery::default();
    let mut saw_include_revoked = false;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').ok_or(Refusal::BadRequest)?;
        if value.is_empty() {
            return Err(Refusal::BadRequest);
        }
        match key {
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

fn fleet_device_info(row: FleetDevice) -> Result<FleetDeviceInfo, Refusal> {
    let ring = parse_ring(&row.ring)?;
    Ok(FleetDeviceInfo {
        tenant_id: row.tenant,
        tenant_name: row.tenant_name,
        device_id: row.device,
        site_id: row.site,
        hostname: row.hostname,
        ring,
        connected: row.connected,
        last_seen_ms: row.last_seen_ms,
        revoked: row.revoked,
        agent_removed_ms: row.agent_removed_ms,
    })
}

/// `GET /api/v1/fleet/devices`: paginated fleet view across active tenants ordered by `device_id ASC`
/// (MT-44, MT-94, MT-95, MT-100, MT-102 to MT-106). Never renews the session (`GET`, Q-45).
pub async fn devices(
    State(state): State<AppState>,
    Extension(signed): Extension<Signed>,
    request: Request,
) -> Response {
    answer(try_devices(&state.0, signed, request.uri().query()).await)
}

/// Executes the `super_admin` cross-tenant fleet query under the actor's turn and locked operator/session
/// rows (`MT-44`, `MT-94`, `MT-95`, `MT-105`). Returns `Ok(None)` if the operator is no longer a `super_admin`
/// under the lock (after releasing the transaction and turn), so the caller can fall back to the
/// non-`super_admin` path.
async fn super_admin_fleet(
    state: &Shared,
    signed: &Signed,
    query: &FleetQuery,
    page: u32,
) -> Result<Option<Response>, Refusal> {
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page_usize = usize::try_from(page).unwrap_or(usize::MAX);
    let mut change = signed.change(state).await?;
    if !change.session().operator.is_super_admin {
        change.tx.rolled_back().await;
        return Ok(None);
    }
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let now_ms = change.now_ms;
    let found = match change.tx.sa_devices(&view, query.include_revoked, query.after.as_ref(), page, now_ms).await {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::Denied => return Err(Refusal::PermissionDenied),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;
    let full = found.len() >= page_usize;
    let next_cursor = found.last().filter(|_| full).map(|last| last.device.as_str().to_owned());
    let items: Vec<FleetDeviceInfo> = found.into_iter().map(fleet_device_info).collect::<Result<_, _>>()?;
    Ok(Some(respond::body(StatusCode::OK, &Page { items, next_cursor })))
}

async fn try_devices(state: &Shared, signed: Signed, query: Option<&str>) -> Result<Response, Refusal> {
    let query = parse_fleet_query(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.fleet_page;
    let page_usize = usize::try_from(page).unwrap_or(usize::MAX);

    if signed.session.operator.is_super_admin
        && let Some(response) = super_admin_fleet(state, &signed, &query, page).await?
    {
        return Ok(response);
    }

    let operator_id = signed.session.operator.id.clone();
    let session_id = signed.session.id.clone();
    let tenants = cross_tenant::operator_tenants(&state.db, &operator_id).await.map_err(failed)?;

    if tenants.len() > state.bounds.fleet_max_tenants {
        // Re-judge session on a read snapshot first so an ended session gets `401` and a concurrently
        // promoted `super_admin` ignores legacy tenant roles (MT-66, MT-95, Q-95).
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet(state, &signed, &query, page).await?
        {
            return Ok(response);
        }
        return Err(Refusal::Conflict);
    }

    if tenants.is_empty() {
        // MT-100: zero active tenants still re-judges the session on a `PlatformTx::begin_read` snapshot.
        let (tx, session) = signed.read_session(state).await?;
        drop(tx);
        if session.operator.is_super_admin
            && let Some(response) = super_admin_fleet(state, &signed, &query, page).await?
        {
            return Ok(response);
        }
        return Ok(respond::body(StatusCode::OK, &Page::<FleetDeviceInfo> { items: Vec::new(), next_cursor: None }));
    }

    let limits = signed.limits();
    let mut merged: Vec<FleetDevice> = Vec::new();

    for op_tenant in tenants {
        let scope = TenantScope::for_operator(&state.db, &operator_id, &op_tenant.tenant).await.map_err(failed)?;
        let Some(scope) = scope.filter(|s| !s.is_read_only()) else {
            // Either the tenant was archived/role removed OR the operator was disabled mid-loop: re-judge
            // the session on a read snapshot immediately so an ended session or disabled operator always
            // aborts with `401` and never returns a partial fleet (MT-95, MT-66).
            let (tx, session) = signed.read_session(state).await?;
            drop(tx);
            if session.operator.is_super_admin
                && let Some(response) = super_admin_fleet(state, &signed, &query, page).await?
            {
                return Ok(response);
            }
            continue;
        };
        let mut tx = scope.begin_read(&state.db).await.map_err(failed)?;
        let session =
            tx.read_actor(&operator_id, &session_id).await.map_err(failed)?.ok_or(Refusal::Unauthenticated)?;
        let now_ms = state.wall.now_ms();
        if !limits.is_live(session.created_ms, session.last_seen_ms, session.expires_ms, now_ms) {
            return Err(Refusal::Unauthenticated);
        }
        if session.operator.is_super_admin {
            drop(tx);
            if let Some(response) = super_admin_fleet(state, &signed, &query, page).await? {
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
        let rows = tx.fleet_devices_page(query.include_revoked, query.after.as_ref(), page).await.map_err(failed)?;
        // Drop the read transaction before opening the next tenant's, keeping strictly one connection at a time.
        drop(tx);
        merged.extend(rows);
    }

    merged.sort_by(|a, b| a.device.cmp(&b.device));
    let full = merged.len() >= page_usize;
    merged.truncate(page_usize);
    let next_cursor = merged.last().filter(|_| full).map(|last| last.device.as_str().to_owned());
    let items: Vec<FleetDeviceInfo> = merged.into_iter().map(fleet_device_info).collect::<Result<_, _>>()?;
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mt_103_fleet_query_accepts_only_valid_non_repeating_include_revoked_and_after() {
        let after = "1a2b3c4d-5e6f-4071-8293-a4b5c6d7e8f0";
        let after_id = Id::parse(after).expect("after id");

        assert_eq!(parse_fleet_query(None), Ok(FleetQuery::default()));
        assert_eq!(parse_fleet_query(Some("")), Ok(FleetQuery::default()));
        assert_eq!(
            parse_fleet_query(Some("include_revoked=true")),
            Ok(FleetQuery { include_revoked: true, after: None })
        );
        assert_eq!(
            parse_fleet_query(Some(&format!("after={after}"))),
            Ok(FleetQuery { include_revoked: false, after: Some(after_id.clone()) })
        );
        assert_eq!(
            parse_fleet_query(Some(&format!("include_revoked=true&after={after}"))),
            Ok(FleetQuery { include_revoked: true, after: Some(after_id.clone()) })
        );
        assert_eq!(
            parse_fleet_query(Some(&format!("after={after}&include_revoked=false"))),
            Ok(FleetQuery { include_revoked: false, after: Some(after_id) })
        );

        for bad in [
            "include_revoked=".to_owned(),
            "include_revoked=1".to_owned(),
            "include_revoked=TRUE".to_owned(),
            "after=".to_owned(),
            "after=not-a-uuid".to_owned(),
            format!("after={}", after.to_uppercase()),
            "include_revoked=true&include_revoked=false".to_owned(),
            format!("after={after}&after={after}"),
            "site_id=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9".to_owned(),
            format!("&after={after}"),
            format!("after={after}&"),
            "bare".to_owned(),
        ] {
            assert_eq!(parse_fleet_query(Some(&bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }
}
