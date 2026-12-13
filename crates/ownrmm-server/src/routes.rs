//! Every route the server has, in two tables: one for each listener (D-16).
//!
//! A route exists because it is in [`agent_routes`] or [`operator_routes`], and for no other reason: each
//! listener's router is built from its table and from nothing else. The tests read the same tables, so a
//! route added here is at once among those that are asked for on the other listener and must answer `404`
//! there (TM-12).
//!
//! The agent origin has `/v1/agent/*` and nothing else (PR-7); the operator API has `/healthz` and, from
//! `P1.2`, `/api/*`. A unit test holds both tables to that.

use std::fmt;

use axum::handler::Handler;
use axum::http::Method;
use axum::middleware::from_fn;
use axum::routing::{MethodFilter, MethodRouter, on};

use crate::access::{Access, gate};
use crate::authz::Action;
use crate::state::AppState;
use crate::{account, audit_log, health, signin, tenants};

/// The methods a route may take.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Verb {
    /// Reads. Also answers `HEAD`.
    Get,
    /// Creates, or does.
    Post,
    /// Replaces.
    Put,
    /// Changes.
    Patch,
    /// Removes.
    Delete,
}

impl Verb {
    /// The HTTP method.
    #[must_use]
    pub fn method(self) -> Method {
        match self {
            Self::Get => Method::GET,
            Self::Post => Method::POST,
            Self::Put => Method::PUT,
            Self::Patch => Method::PATCH,
            Self::Delete => Method::DELETE,
        }
    }

    fn filter(self) -> MethodFilter {
        match self {
            Self::Get => MethodFilter::GET,
            Self::Post => MethodFilter::POST,
            Self::Put => MethodFilter::PUT,
            Self::Patch => MethodFilter::PATCH,
            Self::Delete => MethodFilter::DELETE,
        }
    }
}

/// One route: a method, a path template, what it asks of its caller, and what answers it.
pub struct Route {
    /// The method.
    pub verb: Verb,
    /// The path, in axum's template form: `/api/v1/tenants/{tenant_id}`.
    pub path: &'static str,
    /// What the route asks of whoever calls it (MT-64). The gate that enforces it is part of the route.
    pub access: Access,
    pub(crate) handler: MethodRouter<AppState>,
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route")
            .field("verb", &self.verb)
            .field("path", &self.path)
            .field("access", &self.access)
            .finish_non_exhaustive()
    }
}

/// A route. The handler is registered for `verb` and for no other method, so a table's row cannot say one
/// method while the router serves another, and behind the gate for `access`, so a row cannot name one
/// permission while the handler is reached under another.
pub(crate) fn route<H, T>(verb: Verb, path: &'static str, access: Access, handler: H) -> Route
where
    H: Handler<T, AppState>,
    T: 'static,
{
    let gated = on(verb.filter(), handler).layer(from_fn(move |request, next| gate(access, request, next)));
    Route { verb, path, access, handler: gated }
}

/// The agent API's routes. Enrollment and the channel arrive with `P1.3`, and release downloads with `P4.5`.
#[must_use]
pub fn agent_routes() -> Vec<Route> {
    Vec::new()
}

/// The operator API's routes.
#[must_use]
pub fn operator_routes() -> Vec<Route> {
    use Access::{Open, Session};
    let action = Access::Action;
    vec![
        route(Verb::Get, "/healthz", Open, health::healthz),
        // Signing in, and the operator's own session.
        route(Verb::Post, "/api/v1/session", Open, signin::sign_in),
        route(Verb::Get, "/api/v1/session", Session, signin::show),
        route(Verb::Delete, "/api/v1/session", Session, signin::sign_out),
        route(Verb::Post, "/api/v1/session/activity", Session, signin::activity),
        route(Verb::Post, "/api/v1/session/step-up", Session, signin::step_up),
        // The operator's own credentials.
        route(Verb::Put, "/api/v1/account/password", action(Action::ChangeOwnCredentials), account::change_password),
        // Tenants and who may open them.
        route(Verb::Post, "/api/v1/tenants", action(Action::CreateTenant), tenants::create),
        route(Verb::Get, "/api/v1/tenants/{tenant_id}", action(Action::SeeDevices), tenants::show),
        route(Verb::Put, "/api/v1/tenants/{tenant_id}/roles", action(Action::ManageTenantRoles), tenants::set_role),
        // The audit chains.
        route(Verb::Get, "/api/v1/tenants/{tenant_id}/audit", action(Action::ReadTenantAudit), audit_log::tenant),
        route(Verb::Get, "/api/v1/audit", action(Action::ReadAcrossTenants), audit_log::platform),
    ]
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;

    #[test]
    fn tm_12_the_two_tables_share_no_route_and_each_keeps_to_its_own_paths() {
        let agent: Vec<_> = agent_routes().iter().map(|route| (route.verb, route.path)).collect();
        let operator: Vec<_> = operator_routes().iter().map(|route| (route.verb, route.path)).collect();

        // PR-7: everything under the agent origin is under `/v1/agent/`.
        for (_, path) in &agent {
            assert!(path.starts_with("/v1/agent/"), "{path} is not an agent path");
        }
        // The operator API is `/healthz` and `/api/`, and never anything an agent could be routed to.
        for (_, path) in &operator {
            assert!(*path == "/healthz" || path.starts_with("/api/"), "{path} is not an operator path");
            assert!(!path.starts_with("/v1/agent"), "{path} is an agent path on the operator listener");
        }
        // No path is in both tables, under any method.
        let agent_paths: BTreeSet<_> = agent.iter().map(|(_, path)| *path).collect();
        let operator_paths: BTreeSet<_> = operator.iter().map(|(_, path)| *path).collect();
        assert!(agent_paths.is_disjoint(&operator_paths));
        // No row is repeated: axum would refuse to build the router, when the server starts.
        for table in [&agent, &operator] {
            let unique: BTreeSet<_> = table.iter().collect();
            assert_eq!(unique.len(), table.len(), "a route is listed twice");
        }
        assert!(operator.contains(&(Verb::Get, "/healthz")));
    }

    #[test]
    fn mt_64_every_route_names_what_it_asks_and_a_tenants_action_names_its_tenant() {
        use crate::access::TENANT_PARAMETER;
        use crate::authz::Section;

        // An agent authenticates as a device, in its route's own way: no agent route asks for an operator.
        assert!(agent_routes().iter().all(|route| route.access == Access::Open));
        let tenant_segment = format!("/{{{TENANT_PARAMETER}}}");
        for route in operator_routes() {
            let names_a_tenant = route.path.contains(&tenant_segment);
            match route.access {
                // The only routes that need no session: the health check and the sign-in itself.
                Access::Open => assert!(
                    matches!((route.verb, route.path), (Verb::Get, "/healthz") | (Verb::Post, "/api/v1/session")),
                    "{route:?} is open"
                ),
                Access::Session => assert!(route.path.starts_with("/api/v1/session"), "{route:?}"),
                // A row of the tenant's part of the table acts in the tenant its path names, and a row of the
                // platform's part or of the operator's own account names none.
                Access::Action(action) => {
                    assert_eq!(action.section() == Section::Tenant, names_a_tenant, "{route:?}");
                }
            }
            if names_a_tenant {
                assert!(matches!(route.access, Access::Action(_)), "{route:?} names a tenant and checks no role");
            }
        }
    }

    #[test]
    fn every_verb_is_its_own_method() {
        let verbs = [Verb::Get, Verb::Post, Verb::Put, Verb::Patch, Verb::Delete];
        let methods: BTreeSet<_> = verbs.iter().map(|verb| verb.method().to_string()).collect();
        assert_eq!(methods.len(), verbs.len());
        for verb in verbs {
            assert_eq!(verb.filter(), MethodFilter::try_from(verb.method()).expect("a filter"));
        }
    }
}
