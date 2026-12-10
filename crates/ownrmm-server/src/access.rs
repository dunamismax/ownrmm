//! What stands between a route and its handler: the session, the tenant, and the permission table (MT-64).
//!
//! Every route names an [`Access`] in the route table, and `gate` enforces it before the handler runs:
//!
//! - [`Access::Open`]: no operator session is asked for. `GET /healthz` and the sign-in itself, and every
//!   agent route, which authenticates a device in its own way.
//! - [`Access::Session`]: any signed-in operator, acting on their own session.
//! - [`Access::Action`]: one row of the permission table. The gate finds the session, opens the tenant the
//!   path names (or answers `404`, MT-65), and refuses a role the row says no to and a session without the
//!   step-up the row always demands. What the row makes depend on the request, the handler settles with
//!   [`Granted::confirm`], which is also the only way it gets at the operator and the tenant.
//!
//! A handler cannot skip the gate: its arguments are the values the gate made.

use axum::RequestExt;
use axum::extract::{RawPathParams, Request};
use axum::middleware::Next;
use axum::response::Response;
use ownrmm_db::platform::Operator;
use ownrmm_db::{Role, TenantScope};
use ownrmm_proto::encoding::Id;

use crate::authz::{Action, Facts, Grant, Section, StepUp, Verdict, decide, role_outside_a_tenant};
use crate::respond::Refusal;
use crate::session::{Signed, authenticate, database_refusal};
use crate::state::{AppState, Listener};

/// The name of the path parameter that names a route's tenant.
pub const TENANT_PARAMETER: &str = "tenant_id";

/// What a route asks of whoever calls it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Access {
    /// No operator session.
    Open,
    /// A signed-in operator.
    Session,
    /// A signed-in operator whom the permission table lets do this.
    Action(Action),
}

/// A request the gate let through for an [`Access::Action`] route, before the handler has said what the
/// row's conditions are for this request.
#[derive(Debug, Clone)]
pub struct Granted {
    signed: Signed,
    action: Action,
    role: Role,
    scope: Option<TenantScope>,
}

/// A request that may go ahead: who is asking, as what, and in which tenant.
#[derive(Debug, Clone)]
pub struct Cleared {
    /// The session and its operator.
    pub signed: Signed,
    /// The role the operator was judged by.
    pub role: Role,
    scope: Option<TenantScope>,
}

impl Granted {
    /// Settles the parts of the row that depend on the request, with what the handler established.
    ///
    /// # Errors
    ///
    /// [`Refusal::PermissionDenied`] when the role may act only under a condition that does not hold, and
    /// [`Refusal::StepUpRequired`] when the action needs a fresh proof this session does not have.
    pub fn confirm(self, facts: Facts) -> Result<Cleared, Refusal> {
        match decide(self.action, self.role, facts) {
            Verdict::Denied => Err(Refusal::PermissionDenied),
            Verdict::Allowed { step_up: true } if !self.signed.has_fresh_step_up() => Err(Refusal::StepUpRequired),
            Verdict::Allowed { .. } => Ok(Cleared { signed: self.signed, role: self.role, scope: self.scope }),
        }
    }
}

impl Cleared {
    /// The operator.
    #[must_use]
    pub fn operator(&self) -> &Operator {
        &self.signed.session.operator
    }

    /// The session's identifier.
    #[must_use]
    pub fn session_id(&self) -> &Id {
        &self.signed.session.id
    }

    /// The tenant the route's path named, which the operator may open.
    ///
    /// # Errors
    ///
    /// [`Refusal::Internal`] for a route whose action is not a tenant's: a mistake in the route table, which
    /// a test of the table refuses.
    pub fn scope(&self) -> Result<&TenantScope, Refusal> {
        self.scope.as_ref().ok_or(Refusal::Internal)
    }
}

/// Authorises a signed-in operator for one action, as far as it can be done before the handler runs.
///
/// # Errors
///
/// [`Refusal::NotFound`] when the action is a tenant's and the operator may not open `tenant` (MT-65);
/// [`Refusal::PermissionDenied`] when the role's cell is a plain no; [`Refusal::StepUpRequired`] when the row
/// always demands a proof and the session has none that is fresh.
pub(crate) async fn authorize(
    state: &AppState,
    signed: Signed,
    action: Action,
    tenant: Option<&str>,
) -> Result<Granted, Refusal> {
    let row = action.row();
    let (role, scope) = match row.section {
        Section::Tenant => {
            // A tenant that does not exist, one the operator holds no role in and an identifier that is not
            // one are the same answer, so that nothing confirms a tenant exists.
            let tenant = tenant.and_then(|text| Id::parse(text).ok()).ok_or(Refusal::NotFound)?;
            let scope = TenantScope::for_operator(&state.0.db, &signed.session.operator.id, &tenant)
                .await
                .map_err(|error| database_refusal(&state.0, &error))?
                .ok_or(Refusal::NotFound)?;
            (scope.role().ok_or(Refusal::Internal)?, Some(scope))
        }
        Section::Platform | Section::OwnAccount => {
            (role_outside_a_tenant(signed.session.operator.is_super_admin), None)
        }
    };
    if row.grant(role) == Grant::No {
        return Err(Refusal::PermissionDenied);
    }
    if row.step_up == StepUp::Always && !signed.has_fresh_step_up() {
        return Err(Refusal::StepUpRequired);
    }
    Ok(Granted { signed, action, role, scope })
}

/// The gate of one route. It runs inside the router, after the request guard, and puts what it found in the
/// request's extensions: a [`Signed`] for [`Access::Session`], a [`Granted`] for [`Access::Action`].
pub(crate) async fn gate(access: Access, mut request: Request, next: Next) -> Response {
    let refuse = |refusal: Refusal| refusal.response(Listener::Operator);
    if access == Access::Open {
        return next.run(request).await;
    }
    // The request guard puts the state there for every request it admits.
    let Some(state) = request.extensions().get::<AppState>().cloned() else {
        return refuse(Refusal::Internal);
    };
    let signed = match authenticate(&state.0, request.headers()).await {
        Ok(signed) => signed,
        Err(refusal) => return refuse(refusal),
    };
    match access {
        Access::Open => {}
        Access::Session => {
            request.extensions_mut().insert(signed);
        }
        Access::Action(action) => {
            let tenant = match request.extract_parts::<RawPathParams>().await {
                Ok(parameters) => {
                    parameters.iter().find(|(name, _)| *name == TENANT_PARAMETER).map(|(_, value)| value.to_owned())
                }
                Err(_) => None,
            };
            match authorize(&state, signed, action, tenant.as_deref()).await {
                Ok(granted) => {
                    request.extensions_mut().insert(granted);
                }
                Err(refusal) => return refuse(refusal),
            }
        }
    }
    next.run(request).await
}
