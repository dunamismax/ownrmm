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
use axum::routing::{MethodFilter, MethodRouter, on};

use crate::health;
use crate::state::AppState;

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

/// One route: a method, a path template, and what answers it.
pub struct Route {
    /// The method.
    pub verb: Verb,
    /// The path, in axum's template form: `/api/v1/devices/{device_id}`.
    pub path: &'static str,
    pub(crate) handler: MethodRouter<AppState>,
}

impl fmt::Debug for Route {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Route").field("verb", &self.verb).field("path", &self.path).finish_non_exhaustive()
    }
}

/// A route. The handler is registered for `verb` and for no other method, so a table's row cannot say one
/// method while the router serves another.
pub(crate) fn route<H, T>(verb: Verb, path: &'static str, handler: H) -> Route
where
    H: Handler<T, AppState>,
    T: 'static,
{
    Route { verb, path, handler: on(verb.filter(), handler) }
}

/// The agent API's routes. Enrollment and the channel arrive with `P1.3`, and release downloads with `P4.5`.
#[must_use]
pub fn agent_routes() -> Vec<Route> {
    Vec::new()
}

/// The operator API's routes.
#[must_use]
pub fn operator_routes() -> Vec<Route> {
    vec![route(Verb::Get, "/healthz", health::healthz)]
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
    fn every_verb_is_its_own_method() {
        let verbs = [Verb::Get, Verb::Post, Verb::Put, Verb::Patch, Verb::Delete];
        let methods: BTreeSet<_> = verbs.iter().map(|verb| verb.method().to_string()).collect();
        assert_eq!(methods.len(), verbs.len());
        for verb in verbs {
            assert_eq!(verb.filter(), MethodFilter::try_from(verb.method()).expect("a filter"));
        }
    }
}
