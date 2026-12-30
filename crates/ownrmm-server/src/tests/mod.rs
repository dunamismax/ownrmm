//! Tests that start the server on real sockets and ask it as the reverse proxy would, and as nothing but the
//! reverse proxy may.
//!
//! Each test starts its own server on two ports the system chose. Most need no database: their server is
//! given a connection string that nothing answers, which is itself the case `GET /healthz` must report. The
//! tests in `health` that need a real one get a throwaway database from `ownrmm-db`'s harness.

mod alert_defender_lab;
mod alert_discord;
mod alert_ntfy;
mod alert_pushover;
mod alert_slack;
mod alert_smtp;
mod alert_webhooks;
mod alerts;
pub(crate) mod authenticator;
mod authority;
mod backup_monitors;
mod backup_reports;
mod baseline;
mod channel;
pub(crate) mod client;
mod compliance;
mod defender_alerts;
mod devices_fleet_presence;
mod dispatch_recover;
mod enroll;
mod event_log_alerts;
mod exports;
mod factors;
mod health;
mod incident_recovery;
mod installs;
mod inventory;
mod jobs_integration;
mod library_and_jobs;
mod lifecycle;
mod lifetime;
mod load_calibration;
mod local_admin_alerts;
mod metrics_ingest;
mod metrics_maintenance;
mod operators;
mod outbound_delivery;
mod output_stream;
mod passkeys;
mod patch_compliance;
mod patch_maintenance_silence;
mod patch_reports;
mod pending_reboot_alerts;
mod permissions;
pub(crate) mod pki;
mod policy;
mod policy_authoring;
mod policy_recompile;
mod protection_floor;
mod releases;
mod remote_access;
mod remote_access_alerts;
mod restarts;
mod revoke_archive;
mod rollouts;
mod rule_routes;
mod rules;
mod secure_boot_alerts;
mod service_alerts;
mod service_metrics;
mod signature_withdrawals;
mod signed_by_default;
mod signed_jobs;
mod signed_mode;
mod signed_rules;
mod signin;
mod signing;
mod sites_tokens;
mod terminal_authority;
mod terminal_channel;
mod trust_changes;
mod turns;
mod uninstall;
mod update_decisions;
mod update_policies;
mod update_status;
mod upgrade;
mod withdrawal_codes;
pub(crate) mod world;

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use crate::config::{Config, Secret};
use crate::log::{Captured, Log};
use crate::routes::{self, Route};
use crate::serve::{Running, start_with_routes};
use crate::state::{Bounds, Listener};

use client::{Reply, Request, request};

pub(crate) const AGENT_MARK: &str = "test-agent-mark-0123456789abcdef0123456789";
pub(crate) const OPERATOR_MARK: &str = "test-operator-mark-0123456789abcdef01234567";
pub(crate) const ORIGIN: &str = "https://rmm.example.test";
pub(crate) const AGENT_ORIGIN: &str = "rmm-agent.example.test";
/// One sealing key, version 1: 32 bytes of 0x5a.
pub(crate) const SEALING_KEYS: &str = "1:5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a";
/// A client address from a range reserved for documentation.
pub(crate) const CLIENT: &str = "203.0.113.7";
/// A connection string nothing answers: port 1 on loopback refuses every connection.
pub(crate) const NO_DATABASE: &str = "postgres://nobody:not-a-real-password@127.0.0.1:1/ownrmm";

pub(crate) fn any_port() -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], 0))
}

/// The pool a test's server has unless the test asks for another.
pub(crate) const POOL: u32 = 4;

pub(crate) fn config(database_url: &str, pool_size: u32) -> Config {
    config_at(ORIGIN, database_url, pool_size)
}

/// [`config`], for a server whose console is at another origin.
pub(crate) fn config_at(origin: &str, database_url: &str, pool_size: u32) -> Config {
    Config {
        database_url: Secret::new(database_url.to_owned()),
        pool_size,
        agent_listen: any_port(),
        operator_listen: any_port(),
        metrics_listen: None,
        agent_proxy_secret: Secret::new(AGENT_MARK.to_owned()),
        operator_proxy_secret: Secret::new(OPERATOR_MARK.to_owned()),
        operator_origin: origin.to_owned(),
        agent_origin: AGENT_ORIGIN.to_owned(),
        sealing_keys: ownrmm_db::credentials::SealingKeys::parse(SEALING_KEYS).expect("sealing keys"),
        state_dir: None,
        release_dir: None,
        release_keys: Vec::new(),
    }
}

/// Production's bounds, with the waits a test would otherwise sit through made short.
pub(crate) fn quick_bounds() -> Bounds {
    Bounds {
        health_timeout: Duration::from_millis(300),
        metrics_probe_timeout: Duration::from_millis(300),
        drain_timeout: Duration::from_secs(5),
        channel_close_timeout: Duration::from_secs(1),
        // Production's parameters take 64 MiB and, unoptimised, seconds: a test of the server is not a test of
        // Argon2, which `ownrmm-db` tests at its real cost.
        password_params: ownrmm_db::credentials::PasswordParams { memory_kib: 64, passes: 1, lanes: 1 },
        ..Bounds::default()
    }
}

/// [`quick_bounds`], with room for a test that signs many operators in from one address: the limits on
/// sign-in and step-up have a test of their own.
pub(crate) fn roomy_bounds() -> Bounds {
    let roomy = crate::ratelimit::Rule { limit: 100_000, window_ms: 60_000 };
    Bounds {
        sign_in_client: roomy,
        sign_in_ceremonies: roomy,
        sign_in_account: roomy,
        step_up_attempts: roomy,
        ..quick_bounds()
    }
}

/// A server a test started, and everything it logged.
pub(crate) struct TestServer {
    pub(crate) running: Running,
    pub(crate) log: Arc<Captured>,
}

impl TestServer {
    pub(crate) async fn start(bounds: Bounds) -> Self {
        Self::start_with(bounds, NO_DATABASE, Vec::new()).await
    }

    /// Starts a server with the real route tables and, on the operator listener, a test's own routes besides.
    pub(crate) async fn start_with(bounds: Bounds, database_url: &str, extra_operator_routes: Vec<Route>) -> Self {
        Self::start_on_both(bounds, database_url, Vec::new(), extra_operator_routes).await
    }

    /// Starts a server with the real route tables and, on each listener, a test's own routes besides.
    pub(crate) async fn start_on_both(
        bounds: Bounds,
        database_url: &str,
        extra_agent_routes: Vec<Route>,
        extra_operator_routes: Vec<Route>,
    ) -> Self {
        Self::start_sized(bounds, database_url, POOL, extra_agent_routes, extra_operator_routes).await
    }

    /// [`TestServer::start_on_both`], with a pool of `pool_size` connections: for a test that parks several
    /// requests in their transactions at once, each of which holds one.
    pub(crate) async fn start_sized(
        bounds: Bounds,
        database_url: &str,
        pool_size: u32,
        extra_agent_routes: Vec<Route>,
        extra_operator_routes: Vec<Route>,
    ) -> Self {
        let config = config(database_url, pool_size);
        Self::start_configured(&config, bounds, extra_agent_routes, extra_operator_routes).await
    }

    /// Starts a server with a configuration of the test's own, and the real route tables with the test's
    /// routes besides.
    pub(crate) async fn start_configured(
        config: &Config,
        bounds: Bounds,
        extra_agent_routes: Vec<Route>,
        extra_operator_routes: Vec<Route>,
    ) -> Self {
        let (log, captured) = Log::captured();
        let mut agent_routes = routes::agent_routes();
        agent_routes.extend(extra_agent_routes);
        let mut operator_routes = routes::operator_routes();
        operator_routes.extend(extra_operator_routes);
        let running =
            start_with_routes(config, bounds, log, agent_routes, operator_routes).await.expect("the server starts");
        Self { running, log: captured }
    }

    pub(crate) fn address(&self, listener: Listener) -> SocketAddr {
        match listener {
            Listener::Agent => self.running.agent,
            Listener::Operator => self.running.operator,
        }
    }

    /// Sends a request to a listener exactly as given.
    pub(crate) async fn send(&self, listener: Listener, request: &Request) -> Reply {
        client::send(self.address(listener), request).await
    }

    /// Sends a request to a listener as the proxy would: with that listener's mark and a client address.
    pub(crate) async fn via_proxy(&self, listener: Listener, request: Request) -> Reply {
        self.send(listener, &request.mark(mark_of(listener)).from(CLIENT)).await
    }

    /// The log's lines for one event.
    pub(crate) fn logged(&self, event: &str) -> Vec<serde_json::Value> {
        self.log
            .lines()
            .iter()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).expect("every log line is one JSON object"))
            .filter(|line| line["event"] == event)
            .collect()
    }

    pub(crate) async fn stop(self) -> bool {
        self.running.stop().await
    }
}

pub(crate) fn mark_of(listener: Listener) -> &'static str {
    match listener {
        Listener::Agent => AGENT_MARK,
        Listener::Operator => OPERATOR_MARK,
    }
}

pub(crate) const BOTH: [Listener; 2] = [Listener::Agent, Listener::Operator];

/// A `GET` as the proxy would send it.
pub(crate) fn get(path: &str) -> Request {
    request("GET", path)
}

/// The `error` member of a refusal's body, on either listener.
pub(crate) fn error_code(reply: &Reply) -> String {
    let body: serde_json::Value = serde_json::from_slice(&reply.body).expect("a JSON body");
    body["error"].as_str().expect("an error code").to_owned()
}

/// Every response carries the security headers, each exactly once, and is never stored.
pub(crate) fn assert_baseline_headers(reply: &Reply) {
    for (name, value) in crate::headers::SECURITY_HEADERS {
        assert_eq!(reply.all(name), [value], "{name} on a {}", reply.status);
    }
    assert_eq!(reply.all("cache-control"), ["no-store"], "cache-control on a {}", reply.status);
}
