//! What every request handler shares.

use std::fmt;
use std::sync::Arc;
use std::sync::atomic::AtomicU64;
use std::time::Duration;

use ownrmm_db::Db;
use ownrmm_proto::limits::{ENROLL_REQUEST_BYTES, KIB};

use crate::client::{ProxyMark, Salt};
use crate::config::Config;
use crate::entropy::Clock;
use crate::log::Log;
use crate::ratelimit::{Limiter, Rule};

/// Which of the two listeners a request arrived on (D-16).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Listener {
    /// The agent API: `/v1/agent/*` and nothing else.
    Agent,
    /// The operator API.
    Operator,
}

impl Listener {
    /// The listener's name in a log line.
    #[must_use]
    pub fn name(self) -> &'static str {
        match self {
            Self::Agent => "agent",
            Self::Operator => "operator",
        }
    }
}

/// The server's own bounds: every number that is not a setting of the host's. The defaults are production's,
/// and `docs/security.md` lists them; a test lowers one to reach it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Bounds {
    /// Requests to the operator API from one client address.
    pub operator_requests: Rule,
    /// The most keys one rate limit remembers.
    pub limiter_keys: usize,
    /// The largest body any request to the agent listener may declare.
    pub agent_body_bytes: usize,
    /// The largest body any request to the operator listener may declare.
    pub operator_body_bytes: usize,
    /// The largest body a route reads unless it sets its own limit.
    pub route_body_bytes: usize,
    /// The most connections open at once on the agent listener.
    pub agent_connections: usize,
    /// The most connections open at once on the operator listener.
    pub operator_connections: usize,
    /// How long a connection may take to send a request's headers, or sit idle between requests.
    pub header_timeout: Duration,
    /// How long `GET /healthz` waits for the database before it answers `503`.
    pub health_timeout: Duration,
    /// How long a shutdown waits for requests in flight.
    pub drain_timeout: Duration,
}

impl Default for Bounds {
    fn default() -> Self {
        Self {
            operator_requests: Rule::OPERATOR_REQUESTS,
            limiter_keys: 65_536,
            // The only body an agent sends outside the channel is an enrollment (PR-7, section 16).
            agent_body_bytes: ENROLL_REQUEST_BYTES,
            operator_body_bytes: 512 * KIB,
            route_body_bytes: 64 * KIB,
            agent_connections: 8_192,
            operator_connections: 512,
            header_timeout: Duration::from_secs(60),
            health_timeout: Duration::from_secs(2),
            drain_timeout: Duration::from_secs(10),
        }
    }
}

/// The commit this build was made from: `OWNRMM_REVISION` in the build's environment, when it is 7 to 40
/// lower-case hex characters, and `unknown` otherwise. A deploy builds from an archive with no `.git`, so the
/// deploy script passes the commit in.
#[must_use]
pub fn build_revision() -> &'static str {
    revision_or_unknown(option_env!("OWNRMM_REVISION"))
}

fn revision_or_unknown(given: Option<&'static str>) -> &'static str {
    match given {
        Some(revision)
            if (7..=40).contains(&revision.len())
                && revision.bytes().all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)) =>
        {
            revision
        }
        _ => "unknown",
    }
}

pub(crate) struct Shared {
    pub(crate) db: Db,
    pub(crate) log: Log,
    pub(crate) clock: Clock,
    pub(crate) salt: Salt,
    pub(crate) bounds: Bounds,
    pub(crate) revision: &'static str,
    pub(crate) operator_origin: String,
    pub(crate) agent_mark: ProxyMark,
    pub(crate) operator_mark: ProxyMark,
    pub(crate) operator_requests: Limiter,
    /// Requests without the proxy's mark since the last log line about them, for each listener.
    pub(crate) unmarked: [AtomicU64; 2],
    /// When the last log line about unmarked requests was written, on the monotonic clock.
    pub(crate) unmarked_logged_ms: AtomicU64,
}

/// The state every handler is given. Cloning it is cheap.
#[derive(Clone)]
pub struct AppState(pub(crate) Arc<Shared>);

impl fmt::Debug for AppState {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("AppState").field("revision", &self.0.revision).finish_non_exhaustive()
    }
}

impl AppState {
    /// The state for one running server. `salt` is 32 random bytes made for this process.
    #[must_use]
    pub fn new(config: &Config, bounds: Bounds, db: Db, log: Log, salt: Salt) -> Self {
        Self(Arc::new(Shared {
            db,
            log,
            clock: Clock::start(),
            bounds,
            revision: build_revision(),
            operator_origin: config.operator_origin.clone(),
            agent_mark: ProxyMark::new(&salt, config.agent_proxy_secret.expose()),
            operator_mark: ProxyMark::new(&salt, config.operator_proxy_secret.expose()),
            operator_requests: Limiter::new(bounds.operator_requests, bounds.limiter_keys),
            unmarked: [AtomicU64::new(0), AtomicU64::new(0)],
            unmarked_logged_ms: AtomicU64::new(0),
            salt,
        }))
    }

    pub(crate) fn mark(&self, listener: Listener) -> &ProxyMark {
        match listener {
            Listener::Agent => &self.0.agent_mark,
            Listener::Operator => &self.0.operator_mark,
        }
    }

    pub(crate) fn body_ceiling(&self, listener: Listener) -> usize {
        match listener {
            Listener::Agent => self.0.bounds.agent_body_bytes,
            Listener::Operator => self.0.bounds.operator_body_bytes,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_revision_is_a_commit_id_or_unknown() {
        assert_eq!(revision_or_unknown(Some("32bf0a9")), "32bf0a9");
        assert_eq!(
            revision_or_unknown(Some("32bf0a9c0ffee32bf0a9c0ffee32bf0a9c0ffee0")),
            "32bf0a9c0ffee32bf0a9c0ffee32bf0a9c0ffee0"
        );
        for bad in [None, Some(""), Some("32bf0a"), Some("32BF0A9"), Some("main"), Some("32bf0a9\n"), Some("v1.0.0")] {
            assert_eq!(revision_or_unknown(bad), "unknown", "{bad:?}");
        }
        let too_long: &'static str = "0123456789abcdef0123456789abcdef012345678";
        assert_eq!(revision_or_unknown(Some(too_long)), "unknown");
    }

    #[test]
    fn the_default_bounds_are_the_documented_ones() {
        let bounds = Bounds::default();
        assert_eq!(bounds.operator_requests, Rule { limit: 600, window_ms: 60_000 });
        assert_eq!(bounds.agent_body_bytes, 8 * 1024);
        assert_eq!(bounds.operator_body_bytes, 512 * 1024);
        assert_eq!(bounds.route_body_bytes, 64 * 1024);
        assert!(bounds.route_body_bytes <= bounds.operator_body_bytes);
    }
}
