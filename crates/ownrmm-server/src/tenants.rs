//! Tenants and who may open them: `/api/v1/tenants`.

use axum::Extension;
use axum::body::Body;
use axum::extract::{RawPathParams, Request, State};
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::platform::normalize_email;
use ownrmm_db::{ArchiveOutcome, AuditRecord, ErrorKind, Hold, Role, SuperAdminView, TenantScope};
use ownrmm_proto::api::{
    self, ArchivedTenant, CreateTenantRequest, EmptyRequest, Page, SMALL_REQUEST_BYTES, SetTenantRoleRequest,
    TenantInfo, TenantSummary,
};
use ownrmm_proto::audit::AuditActor;
use ownrmm_proto::encoding::Id;

use crate::access::{Granted, TENANT_PARAMETER};
use crate::authz::{Condition, Facts};
use crate::entropy::new_id;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::signin::detail;
use crate::state::{AppState, Listener, Shared};
use crate::stream::StreamRevocation;
use crate::terminal_registry::Withdrawal;

/// A role as the API names it.
pub(crate) fn api_role(role: Role) -> api::Role {
    match role {
        Role::SuperAdmin => api::Role::SuperAdmin,
        Role::TenantAdmin => api::Role::TenantAdmin,
        Role::Technician => api::Role::Technician,
        Role::Auditor => api::Role::Auditor,
    }
}

/// A role a tenant gives, or `None` for `super_admin`, which no tenant gives (MT-5).
fn tenant_role(role: api::Role) -> Option<Role> {
    match role {
        api::Role::SuperAdmin => None,
        api::Role::TenantAdmin => Some(Role::TenantAdmin),
        api::Role::Technician => Some(Role::Technician),
        api::Role::Auditor => Some(Role::Auditor),
    }
}

fn answer(result: Result<Response, Refusal>) -> Response {
    result.unwrap_or_else(|refusal| refusal.response(Listener::Operator))
}

/// A tenant's or site's name: 1 to 128 UTF-8 bytes, with no control character and no whitespace at either
/// end (MT-102).
pub(crate) fn is_entity_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.trim() == name && !name.chars().any(char::is_control)
}

/// The tenant a page starts after: `?after=<tenant_id>`, or `None` for the start (MT-103).
fn after_of(query: Option<&str>) -> Result<Option<Id>, Refusal> {
    let Some(query) = query.filter(|query| !query.is_empty()) else {
        return Ok(None);
    };
    let cursor = query.strip_prefix("after=").ok_or(Refusal::BadRequest)?;
    Id::parse(cursor).map(Some).map_err(|_| Refusal::BadRequest)
}

/// `GET /api/v1/tenants`: a `super_admin`'s paginated list of all tenants, ordered `(name ASC, id ASC)`
/// (MT-44, MT-100, MT-102, MT-103, MT-105, MT-106).
///
/// May record `sa_view_uses` and one `super_admin.view` entry per UTC hour per session, so it takes the
/// actor's turn and locked operator and session rows while never renewing the session (Q-45, MT-95).
pub async fn list(State(state): State<AppState>, Extension(granted): Extension<Granted>, request: Request) -> Response {
    answer(try_list(&state.0, granted, request.uri().query()).await)
}

async fn try_list(state: &Shared, granted: Granted, query: Option<&str>) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let after = after_of(query)?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let page = state.bounds.tenants_page;
    let mut change = cleared.platform_change(state).await?;
    let view = SuperAdminView::from_locked_session(change.session()).ok_or(Refusal::PermissionDenied)?;
    let now_ms = change.now_ms;
    let found = match change.tx.sa_tenants(&view, after.as_ref(), page, now_ms).await {
        Ok(found) => found,
        Err(error) if error.kind() == ErrorKind::Denied => return Err(Refusal::PermissionDenied),
        Err(error) => return Err(failed(error)),
    };
    change.commit(state).await?;
    let full = found.len() >= usize::try_from(page).unwrap_or(usize::MAX);
    let next_cursor = found.last().filter(|_| full).map(|last| last.tenant.as_str().to_owned());
    let items: Vec<TenantSummary> = found
        .into_iter()
        .map(|row| TenantSummary {
            id: row.tenant,
            name: row.name,
            archived: row.archived,
            sites: row.sites,
            devices: row.devices,
            signed_script_mode: row.signed_script_mode,
        })
        .collect();
    Ok(respond::body(StatusCode::OK, &Page { items, next_cursor }))
}

/// `POST /api/v1/tenants`: a `super_admin` creates a tenant (MT-43, MT-277).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let request: CreateTenantRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let signed_script_mode = request.signed_script_mode.unwrap_or(true);
    let facts = if signed_script_mode {
        Facts::none().rules_out(Condition::CreatesTenantWithoutSignedMode)
    } else {
        Facts::none().holds(Condition::CreatesTenantWithoutSignedMode)
    };
    let cleared = granted.confirm(facts)?;
    if !is_entity_name(&request.name) {
        return Err(Refusal::BadRequest);
    }
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let operator = cleared.operator().id.clone();
    // The table already said this operator is a super_admin; the database layer asks for its own proof.
    let view = SuperAdminView::for_session(&state.db, &operator, cleared.session_id()).await.map_err(failed)?;
    let Some(view) = view else {
        // No proof: since the gate let the request through, the session has ended or the operator is no
        // `super_admin` any more. Which of the two it is, is answered as the gate would answer it now: a
        // demotion through the console ends the operator's sessions, and that is `401` (MT-95, OA-23).
        cleared.platform_read(state).await?;
        return Err(Refusal::PermissionDenied);
    };
    let tenant = new_id().map_err(|_| Refusal::Internal)?;
    let scope = TenantScope::for_new_tenant(&view, &tenant).map_err(failed)?;
    let mut change = cleared.tenant_creation(state, &scope).await?;
    let created =
        change.tx.create_tenant(&request.name, signed_script_mode, &operator, change.now_ms).await.map_err(failed)?;
    change.commit(state).await?;
    let info = TenantInfo {
        id: created.id,
        name: created.name,
        archived: created.archived,
        role: api::Role::SuperAdmin,
        signed_script_mode: created.signed_script_mode,
    };
    Ok(respond::body(StatusCode::CREATED, &info))
}

/// `GET /api/v1/tenants/{tenant_id}`: the tenant, for anyone who holds a role in it.
pub async fn show(State(state): State<AppState>, Extension(granted): Extension<Granted>) -> Response {
    answer(try_show(&state.0, granted).await)
}

async fn try_show(state: &Shared, granted: Granted) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut reading = cleared.tenant_read(state).await?;
    let tenant = reading.tx.tenant().await.map_err(failed)?.ok_or(Refusal::NotFound)?;
    let info = TenantInfo {
        id: tenant.id,
        name: tenant.name,
        archived: tenant.archived,
        role: api_role(reading.role),
        signed_script_mode: tenant.signed_script_mode,
    };
    Ok(respond::body(StatusCode::OK, &info))
}

/// `PUT /api/v1/tenants/{tenant_id}/roles`: gives an operator a role in the tenant, or takes it away.
///
/// The operator is named by exact e-mail address, and the answer is `204` whether or not anyone signs in
/// with it, so the list of operators cannot be probed from inside a tenant (MT-87). A change is one audit
/// entry in the tenant's chain; a request that changes nothing writes none (MT-72).
pub async fn set_role(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_set_role(&state.0, granted, request_body).await)
}

async fn try_set_role(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: SetTenantRoleRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    let email = normalize_email(&request.email).ok_or(Refusal::BadRequest)?;
    let role = match request.role {
        Some(role) => Some(tenant_role(role).ok_or(Refusal::BadRequest)?),
        None => None,
    };
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let by = cleared.operator().id.clone();
    // The tenant's row is held exclusively: a change of anyone's role here waits for every change in flight
    // in the tenant, whose authority may rest on that role, and each change after it sees it (MT-95). An
    // archived tenant's roles stay as they were and are ignored (MT-7): that is `409` here.
    let mut change = cleared.tenant_change(state, Hold::Exclusive).await?;
    let (tx, now_ms) = (&mut change.tx, change.now_ms);
    let Some(operator) = tx.active_operator_by_email(&email).await.map_err(failed)? else {
        return Ok(respond::no_content());
    };
    let name = |role: Role| role.tenant_role_name().unwrap_or("super_admin");
    let made = match role {
        Some(role) => {
            let row = new_id().map_err(|_| Refusal::Internal)?;
            let held = match tx.set_operator_role(&row, &operator, role, &by, now_ms).await {
                Ok(held) => held,
                // The operator was removed between the lookup and here: the same answer as nobody.
                Err(error) if error.kind() == ErrorKind::ForeignKey => return Ok(respond::no_content()),
                Err(error) => return Err(failed(error)),
            };
            (held != Some(role)).then(|| ("tenant.role_give", name(role), held.map(name)))
        }
        None => tx
            .remove_operator_role(&operator)
            .await
            .map_err(failed)?
            .map(|held| ("tenant.role_remove", name(held), None)),
    };
    let should_revoke_streams = made.is_some() && !matches!(role, Some(Role::TenantAdmin));
    let output_hub = state.output_hub.clone();
    let tenant_for_streams = cleared.scope()?.tenant().clone();
    let operator_for_streams = operator.clone();
    let terminals = should_revoke_streams.then(|| {
        let (tenant, operator) = (tenant_for_streams.clone(), operator.clone());
        state.terminals.announce(Withdrawal::Role { tenant, operator })
    });
    if let Some((action, role, previous)) = made {
        let mut pairs = vec![("role", role)];
        if let Some(previous) = previous {
            pairs.push(("previous", previous));
        }
        tx.audit(AuditRecord {
            time_ms: now_ms,
            actor: AuditActor::Operator(by),
            action: action.to_owned(),
            target: Some(("operator".to_owned(), Some(operator))),
            detail: detail(&pairs),
        });
    }
    change
        .commit_then(state, move || {
            if let Some(terminals) = terminals {
                terminals.carried_out();
                output_hub.revoke_tenant_non_super_admin(
                    &tenant_for_streams,
                    &operator_for_streams,
                    StreamRevocation::PermissionDenied,
                );
            }
        })
        .await?;
    Ok(respond::no_content())
}

fn named_tenant(parameters: &RawPathParams) -> Result<Id, Refusal> {
    parameters
        .iter()
        .find(|(name, _)| *name == TENANT_PARAMETER)
        .and_then(|(_, value)| Id::parse(value).ok())
        .ok_or(Refusal::NotFound)
}

/// `POST /api/v1/tenants/{tenant_id}/archive`: irreversibly archives a tenant (`super_admin` alone, always
/// requiring fresh step-up; MT-7, MT-97, MT-100, MT-102, MT-105, MT-106).
///
/// In one transaction under the tenant's exclusive lock, revokes every enrollment token and device (clearing
/// `connected`), ends every unfinished job as `revoked` (erasing sealed secrets and leases), clears pending
/// alert deliveries, and writes one counting `tenant.archive` audit entry in both the tenant and platform
/// chains. Immediately after commit, closes every live and superseded agent channel of the tenant with
/// `4403`.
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
    let tenant_id = named_tenant(parameters)?;
    let _: EmptyRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;

    let actor = cleared.operator().id.clone();
    let failed = |error: ownrmm_db::Error| database_refusal(state, &error);
    let mut change = cleared.tenant_archive(state, &tenant_id).await?;
    let counts = match change.tx.archive_tenant(&actor, change.now_ms).await.map_err(failed)? {
        ArchiveOutcome::Archived(counts) => counts,
        ArchiveOutcome::AlreadyArchived => return Err(Refusal::Conflict),
        ArchiveOutcome::NotFound => return Err(Refusal::NotFound),
    };
    let channels = state.channels.clone();
    let output_hub = state.output_hub.clone();
    let close_tenant = tenant_id.clone();
    let terminals = state.terminals.announce(Withdrawal::Tenant(tenant_id.clone()));
    // Run channel and stream closure inside the commit task immediately on COMMIT so an operator disconnect
    // mid-commit can never archive a tenant while leaving live channels or streams open (MT-97, MT-112, PR-110).
    change
        .commit_then(state, move || {
            // The terminals first, so that their end is the archive and not a lost connection (MT-159, item 9).
            terminals.carried_out();
            let _ = channels.revoke_tenant(&close_tenant);
            output_hub.revoke_tenant(&close_tenant, StreamRevocation::PermissionDenied);
        })
        .await?;
    let info = TenantInfo {
        id: counts.tenant.id,
        name: counts.tenant.name,
        archived: counts.tenant.archived,
        role: api::Role::SuperAdmin,
        signed_script_mode: counts.tenant.signed_script_mode,
    };
    let answer = ArchivedTenant {
        tenant: info,
        tokens_revoked: counts.tokens_revoked,
        devices_revoked: counts.devices_revoked,
        jobs_revoked: counts.jobs_revoked,
    };
    Ok(respond::body(StatusCode::OK, &answer))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenants_name_is_bounded_plain_text() {
        for good in ["Clinic", "Ærø Tandklinik", "a", &"n".repeat(128)] {
            assert!(is_entity_name(good), "{good:?}");
        }
        for bad in ["", " Clinic", "Clinic ", "Cli\nnic", "Cli\u{0}nic", "\t", &"n".repeat(129)] {
            assert!(!is_entity_name(bad), "{bad:?}");
        }
    }

    #[test]
    fn mt_103_tenants_page_cursor_is_strictly_one_canonical_uuid() {
        let id = "0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9";
        assert_eq!(after_of(None), Ok(None));
        assert_eq!(after_of(Some("")), Ok(None));
        assert_eq!(after_of(Some(&format!("after={id}"))), Ok(Some(Id::parse(id).expect("a UUID"))));
        for bad in [
            "after=",
            "after=not-a-uuid",
            "after=0A1B2C3D-4E5F-4071-8293-A4B5C6D7E8F9",
            "before=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9",
            "after=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9&extra=1",
            "after=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9&after=0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9",
        ] {
            assert_eq!(after_of(Some(bad)), Err(Refusal::BadRequest), "{bad}");
        }
    }

    #[test]
    fn mt_5_super_admin_is_not_a_role_a_tenant_gives() {
        assert_eq!(tenant_role(api::Role::SuperAdmin), None);
        for role in [Role::TenantAdmin, Role::Technician, Role::Auditor] {
            assert_eq!(tenant_role(api_role(role)), Some(role));
        }
        assert_eq!(api_role(Role::SuperAdmin), api::Role::SuperAdmin);
    }
}
