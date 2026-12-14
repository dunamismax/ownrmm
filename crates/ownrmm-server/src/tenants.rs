//! Tenants and who may open them: `/api/v1/tenants`.

use axum::Extension;
use axum::body::Body;
use axum::extract::State;
use axum::http::StatusCode;
use axum::response::Response;
use ownrmm_db::platform::normalize_email;
use ownrmm_db::{AuditRecord, ErrorKind, Hold, Role, SuperAdminView, TenantScope};
use ownrmm_proto::api::{self, CreateTenantRequest, SMALL_REQUEST_BYTES, SetTenantRoleRequest, TenantInfo};
use ownrmm_proto::audit::AuditActor;

use crate::access::Granted;
use crate::authz::Facts;
use crate::entropy::new_id;
use crate::respond::{self, Refusal};
use crate::session::database_refusal;
use crate::signin::detail;
use crate::state::{AppState, Listener, Shared};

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

/// A tenant's name: 1 to 128 bytes, with no control character and no space at either end.
fn is_tenant_name(name: &str) -> bool {
    (1..=128).contains(&name.len()) && name.trim() == name && !name.chars().any(char::is_control)
}

/// `POST /api/v1/tenants`: a `super_admin` creates a tenant (MT-43).
pub async fn create(
    State(state): State<AppState>,
    Extension(granted): Extension<Granted>,
    request_body: Body,
) -> Response {
    answer(try_create(&state.0, granted, request_body).await)
}

async fn try_create(state: &Shared, granted: Granted, request_body: Body) -> Result<Response, Refusal> {
    let cleared = granted.confirm(Facts::none())?;
    let request: CreateTenantRequest = respond::read_json(request_body, SMALL_REQUEST_BYTES).await?;
    if !is_tenant_name(&request.name) {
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
    change.tx.create_tenant(&request.name, &operator, change.now_ms).await.map_err(failed)?;
    change.commit(state).await?;
    let info = TenantInfo { id: tenant, name: request.name, archived: false, role: api::Role::SuperAdmin };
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
    let info = TenantInfo { id: tenant.id, name: tenant.name, archived: tenant.archived, role: api_role(reading.role) };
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
    change.commit(state).await?;
    Ok(respond::no_content())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_tenants_name_is_bounded_plain_text() {
        for good in ["Clinic", "Ærø Tandklinik", "a", &"n".repeat(128)] {
            assert!(is_tenant_name(good), "{good:?}");
        }
        for bad in ["", " Clinic", "Clinic ", "Cli\nnic", "Cli\u{0}nic", "\t", &"n".repeat(129)] {
            assert!(!is_tenant_name(bad), "{bad:?}");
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
