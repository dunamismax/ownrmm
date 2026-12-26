//! The OwnRMM server: the agent API and the operator API, each on its own listener (D-16).
//!
//! `P1.1` built the skeleton every route stands on, and its security baseline:
//!
//! - [`config`]: settings from the environment, with no secret in an error or in `Debug` output.
//! - [`listener`]: HTTP/1.1 on a loopback port, with a cap on connections and a timeout on headers.
//! - [`room`]: the bound on how many connections may be held at one stage: before a request's headers, while
//!   its body arrives, and in an upgrade that is not complete (`P1.2g`).
//! - [`guard`]: what every request passes before a handler sees it (the proxy's mark, the client address,
//!   the rate limit, `Origin`, the body's size) and the headers every response leaves with.
//! - [`routes`]: every route, in one table for each listener, each with what it asks of its caller.
//! - [`ratelimit`] and [`client`]: limits keyed by a salted hash of the client address.
//! - [`health`]: `GET /healthz`.
//! - [`serve`]: start-up and a graceful shutdown.
//! - [`log`]: one JSON object on a line for each event.
//! - [`entropy`]: the clocks and the random source, and nothing else reads either.
//!
//! `P1.2a` built operators on it:
//!
//! - [`authz`]: the permission table of the spec, as data, and the one function that decides.
//! - [`access`]: the gate between a route and its handler: the session, the tenant, the table.
//! - [`session`] and [`password`]: the session token and its cookie, and password hashing off the runtime.
//! - [`signin`], [`account`], [`tenants`] and [`audit_log`]: the handlers.
//!
//! `P1.2q` put a turn in front of every change: `turns` gives each operator one, taken before a change asks
//! the pool for its connection and held until its transaction has ended.
//!
//! `P1.2o` built the management of operators: [`operators`], the routes a `super_admin` creates, changes,
//! disables and recovers an operator with; [`setup`], the open routes a setup token's holder sets their own
//! credentials with; and [`ceremony`], the cookie and the options a ceremony's two requests share.
//!
//! `P1.3c` built the tenant list, site and enrollment-token APIs: [`tenants::list`], [`sites`] and
//! [`enrollment_tokens`]. `P1.3d` added device enrollment on the agent listener: [`enroll`]. `P1.3e` added
//! the authenticated agent WebSocket channel: [`ws`], [`registry`] and [`channel`]. `P1.3f` added device
//! revocation and tenant archive: [`devices::revoke`] and [`tenants::archive`]. `P1.3` added device listing
//! and detail ([`devices::list`], [`devices::show`]), the fleet view ([`fleet`]), and batched presence
//! flushing ([`presence`]). `P1.4d` added the tenant script library ([`library`]) and job creation, listing,
//! cancellation and output APIs ([`jobs`]).
//!
//! `docs/security.md` states each rule and number in one place. The server holds no SQL: it reaches the
//! database through `ownrmm-db`, and reads every message from a peer with `ownrmm-proto`.

// What ships is a release build (`deploy/update.sh`), and none of those can have the door of the terminals open before `P4.3`
// opens it for everybody (`RT-45`). `scripts/check-workspace.sh` keeps the feature out of the defaults and out of `deploy/`.
#[cfg(all(feature = "dev-terminals", not(debug_assertions)))]
compile_error!("dev-terminals is for the browser tests and a lab: a release build does not open terminals (RT-45)");

pub mod access;
pub mod account;
pub mod alert_routes;
pub mod alerts;
pub mod audit_log;
pub mod authz;
pub mod ceremony;
pub mod channel;
pub mod cli;
pub mod client;
pub mod compliance;
pub mod config;
pub mod delivery;
pub mod devices;
pub mod discord;
pub mod enroll;
pub mod enrollment_tokens;
pub mod entropy;
pub mod fleet;
pub mod guard;
pub mod headers;
pub mod health;
pub mod installs;
pub mod inventory;
pub mod jobs;
pub mod library;
pub mod listener;
pub mod log;
pub mod metrics_ingest;
pub mod metrics_maintenance;
pub mod monitor_worker;
pub mod ntfy;
pub mod operators;
pub mod outbound;
pub mod password;
pub mod policy;
pub mod policy_api;
mod policy_change;
mod policy_input;
pub mod presence;
pub mod pushover;
pub mod ratelimit;
pub mod recompiler;
pub mod registry;
pub mod releases;
pub mod remote_access;
pub mod respond;
pub mod restarts;
pub mod rollout_worker;
pub mod rollouts;
pub mod room;
pub mod routes;
pub mod rule_worker;
pub mod rules;
pub mod scheduler;
pub mod serve;
pub mod session;
pub mod setup;
pub mod signature_withdrawals;
pub mod signed_mode;
pub mod signin;
pub mod signing;
pub mod signing_rules;
pub mod sites;
pub mod slack;
pub mod smtp;
pub mod state;
pub mod stream;
pub mod tenants;
mod terminal_policy;
mod terminal_registry;
mod terminal_route;
mod terminal_sweep;
pub mod terminals;
pub mod trust_changes;
pub(crate) mod turns;
pub mod update_decisions;
mod update_effect;
pub mod update_views;
pub mod ws;

#[cfg(test)]
mod tests;
