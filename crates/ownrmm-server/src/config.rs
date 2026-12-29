//! The server's settings, read from its environment.
//!
//! Every setting is an environment variable, because two of them are secrets and a command line is readable
//! by every local account. On the owner's host they come from a root-only file that the unit names
//! (AGENTS.md section 10). No error and no `Debug` output here shows a value: an error names the variable and
//! says what is wrong with it.

use std::fmt;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::time::Duration;

use ownrmm_db::credentials::SealingKeys;
use ownrmm_db::{DEFAULT_MIGRATE_LOCK_TIMEOUT, MIGRATE_LOCK_TIMEOUT_MAX_MS, MIGRATE_LOCK_TIMEOUT_MIN_MS};
use ownrmm_proto::manifest::trusted_release_keys;
use ownrmm_proto::sign::PublicKey;

/// The web role's connection string. A secret.
pub const DATABASE_URL: &str = "OWNRMM_DATABASE_URL";
/// The migration role's connection string, for `ownrmm-server migrate`. A secret.
pub const MIGRATION_DATABASE_URL: &str = "OWNRMM_MIGRATION_DATABASE_URL";
/// Optional PostgreSQL `lock_timeout` in milliseconds for `ownrmm-server migrate` (`100` to `300000`,
/// default `5000`; `TM-56`, `P1.9c`).
pub const MIGRATE_LOCK_TIMEOUT_MS: &str = "OWNRMM_MIGRATE_LOCK_TIMEOUT_MS";
/// The most connections the pool may hold: 1 to [`ownrmm_db::MAX_POOL_CONNECTIONS`]. Optional.
pub const DATABASE_POOL: &str = "OWNRMM_DATABASE_POOL";
/// Where the agent API listens: a loopback address and a port.
pub const AGENT_LISTEN: &str = "OWNRMM_AGENT_LISTEN";
/// Where the operator API listens: a loopback address and a port.
pub const OPERATOR_LISTEN: &str = "OWNRMM_OPERATOR_LISTEN";
/// Optional loopback-only Prometheus metrics listener address (`TM-47`, `MT-315`, `P6.3b`).
/// Bound strictly in `ServerMode::Active` (validated but never bound in `ServerMode::Candidate`).
pub const METRICS_LISTEN_ADDR: &str = "OWNRMM_METRICS_LISTEN_ADDR";
/// The mark the reverse proxy adds to a request for the agent listener (TM-48). A secret.
pub const AGENT_PROXY_SECRET: &str = "OWNRMM_AGENT_PROXY_SECRET";
/// The mark the reverse proxy adds to a request for the operator listener (TM-48). A secret.
pub const OPERATOR_PROXY_SECRET: &str = "OWNRMM_OPERATOR_PROXY_SECRET";
/// The operator origin, as a browser writes it in `Origin`: `https://host` or `https://host:port` (TM-27).
pub const OPERATOR_ORIGIN: &str = "OWNRMM_OPERATOR_ORIGIN";
/// The agent origin's lowercase DNS hostname, as agents sign in `audience` (PR-1, PR-31, PR-33, PR-47, D-16).
pub const AGENT_ORIGIN: &str = "OWNRMM_AGENT_ORIGIN";

/// The keys that seal what the database must give back (a TOTP seed): `version:key` entries separated by
/// commas, each key 32 bytes as 64 lower-case hexadecimal characters. A secret.
pub const SEALING_KEYS: &str = "OWNRMM_SEALING_KEYS";

/// Optional local state directory kept outside PostgreSQL for the TM-53 platform audit watermark and
/// quarantine latch (`audit-watermark.json`, `quarantine.json`; e.g. `/var/lib/ownrmm-server`).
pub const STATE_DIR: &str = "OWNRMM_STATE_DIR";

/// Optional release store: the folder with the agent's signed releases (`PR-210`). The server only reads it.
pub const RELEASE_DIR: &str = "OWNRMM_RELEASE_DIR";

/// The fewest and the most bytes a proxy mark may have.
pub const PROXY_SECRET_BYTES: std::ops::RangeInclusive<usize> = 32..=128;

/// A value that must not be printed. Its `Debug` shows nothing of it.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret(String);

impl Secret {
    /// Wraps a value.
    #[must_use]
    pub fn new(value: String) -> Self {
        Self(value)
    }

    /// The value, for the one place that uses it.
    #[must_use]
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Secret(..)")
    }
}

/// A setting that is missing or not usable. It names the variable and never shows its value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConfigError {
    /// The environment variable.
    pub variable: &'static str,
    /// What is wrong with it.
    pub problem: &'static str,
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} {}", self.variable, self.problem)
    }
}

impl std::error::Error for ConfigError {}

/// What `ownrmm-server serve` needs to start.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The web role's connection string.
    pub database_url: Secret,
    /// The most connections the pool may hold.
    pub pool_size: u32,
    /// Where the agent API listens.
    pub agent_listen: SocketAddr,
    /// Where the operator API listens.
    pub operator_listen: SocketAddr,
    /// Optional loopback-only Prometheus metrics listener (`MT-315`, `TM-47`).
    pub metrics_listen: Option<SocketAddr>,
    /// The proxy's mark for the agent listener.
    pub agent_proxy_secret: Secret,
    /// The proxy's mark for the operator listener.
    pub operator_proxy_secret: Secret,
    /// The one `Origin` an unsafe request to the operator API may carry.
    pub operator_origin: String,
    /// The agent origin's lowercase DNS hostname, matched against signed `audience` claims (PR-33, PR-47).
    pub agent_origin: String,
    /// The keys of the sealed columns. Their `Debug` shows versions and no key.
    pub sealing_keys: SealingKeys,
    /// Optional out-of-database state directory for TM-53 rewind detection and quarantine.
    pub state_dir: Option<PathBuf>,
    /// Optional folder with the agent's signed releases (`PR-210`). Without one the server serves none.
    pub release_dir: Option<PathBuf>,
    /// The release keys that tell what in it is a release: those that are compiled in, and no setting (`PR-98`).
    pub release_keys: Vec<PublicKey>,
}

/// An optional folder: absolute, and with no control character.
fn folder(lookup: &impl Fn(&str) -> Option<String>, variable: &'static str) -> Result<Option<PathBuf>, ConfigError> {
    let Some(text) = lookup(variable) else { return Ok(None) };
    let path = PathBuf::from(&text);
    if text.is_empty() || text.chars().any(char::is_control) || !path.is_absolute() {
        return Err(ConfigError { variable, problem: "must be an absolute directory path with no control character" });
    }
    Ok(Some(path))
}

fn required(lookup: &impl Fn(&str) -> Option<String>, variable: &'static str) -> Result<String, ConfigError> {
    match lookup(variable) {
        Some(value) if !value.is_empty() => Ok(value),
        _ => Err(ConfigError { variable, problem: "is not set" }),
    }
}

fn listen(lookup: &impl Fn(&str) -> Option<String>, variable: &'static str) -> Result<SocketAddr, ConfigError> {
    let address: SocketAddr = required(lookup, variable)?
        .parse()
        .map_err(|_| ConfigError { variable, problem: "must be an IP address and a port, such as 127.0.0.1:4331" })?;
    if !address.ip().is_loopback() {
        // TM-47: the server is reached through the reverse proxy on the same host and from nowhere else.
        return Err(ConfigError {
            variable,
            problem: "must be a loopback address: the server listens on loopback only",
        });
    }
    Ok(address)
}

fn optional_listen(
    lookup: &impl Fn(&str) -> Option<String>,
    variable: &'static str,
) -> Result<Option<SocketAddr>, ConfigError> {
    let Some(raw) = lookup(variable) else {
        return Ok(None);
    };
    if raw.is_empty() {
        return Err(ConfigError {
            variable,
            problem: "must be unset or a loopback IP address and port, such as 127.0.0.1:4343",
        });
    }
    let address: SocketAddr = raw
        .parse()
        .map_err(|_| ConfigError { variable, problem: "must be an IP address and a port, such as 127.0.0.1:4343" })?;
    if !address.ip().is_loopback() {
        // TM-47: the metrics listener is strictly loopback-only and never exposed externally.
        return Err(ConfigError {
            variable,
            problem: "must be a loopback address: the server listens on loopback only",
        });
    }
    Ok(Some(address))
}

fn proxy_secret(lookup: &impl Fn(&str) -> Option<String>, variable: &'static str) -> Result<Secret, ConfigError> {
    let value = required(lookup, variable)?;
    // Visible ASCII with no space: a value every proxy can put in a header unchanged.
    if !PROXY_SECRET_BYTES.contains(&value.len()) || !value.bytes().all(|byte| byte.is_ascii_graphic()) {
        return Err(ConfigError { variable, problem: "must be 32 to 128 visible ASCII characters, with no space" });
    }
    Ok(Secret(value))
}

/// Whether `origin` is what a browser sends in `Origin` for a page of the console: a scheme, a host and
/// perhaps a port, in lower case, with nothing after. `http` is allowed for a loopback host alone, for
/// development; a real operator origin is `https`.
#[must_use]
pub fn is_origin(origin: &str) -> bool {
    let (rest, secure) = match (origin.strip_prefix("https://"), origin.strip_prefix("http://")) {
        (Some(rest), _) => (rest, true),
        (None, Some(rest)) => (rest, false),
        (None, None) => return false,
    };
    let (host, port) = match rest.split_once(':') {
        Some((host, port)) => (host, Some(port)),
        None => (rest, None),
    };
    let host_is_valid = !host.is_empty()
        && host.len() <= 253
        && !host.starts_with(['.', '-'])
        && !host.ends_with(['.', '-'])
        && host.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'.' || byte == b'-');
    let port_is_valid = port.is_none_or(|port| {
        !port.is_empty()
            && !port.starts_with('0')
            && port.bytes().all(|byte| byte.is_ascii_digit())
            && port.parse::<u16>().is_ok()
    });
    host_is_valid && port_is_valid && (secure || host == "localhost" || host == "127.0.0.1")
}

/// Extracts the host portion of a validated operator origin (`https://host[:port]` or `http://host[:port]`).
fn operator_origin_host(origin: &str) -> Option<&str> {
    let rest = origin.strip_prefix("https://").or_else(|| origin.strip_prefix("http://"))?;
    Some(rest.split_once(':').map_or(rest, |(host, _)| host))
}

/// Whether `host` is a valid agent origin hostname: 1 to 253 bytes of lowercase ASCII DNS labels, with no
/// scheme, port, path, trailing dot, IP literal, or numeric/hex final label (PR-1, PR-31, PR-33; matches
/// `ownrmm-agent-core`'s `AgentOrigin` / `rustls-pki-types` `DnsName` check).
#[must_use]
pub fn is_agent_origin(host: &str) -> bool {
    if host.is_empty() || host.len() > 253 {
        return false;
    }
    let Some(last) = host.rsplit('.').next() else {
        return false;
    };
    if last.bytes().all(|byte| byte.is_ascii_digit())
        || last.strip_prefix("0x").is_some_and(|hex| hex.bytes().all(|byte| byte.is_ascii_hexdigit()))
    {
        return false;
    }
    host.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    })
}

/// Reads [`MIGRATE_LOCK_TIMEOUT_MS`] for `ownrmm-server migrate`, defaulting to
/// [`DEFAULT_MIGRATE_LOCK_TIMEOUT`] (5 seconds).
///
/// # Errors
///
/// [`ConfigError`] naming [`MIGRATE_LOCK_TIMEOUT_MS`] when set to anything outside `100..=300000`.
pub fn parse_migrate_lock_timeout(lookup: impl Fn(&str) -> Option<String>) -> Result<Duration, ConfigError> {
    match lookup(MIGRATE_LOCK_TIMEOUT_MS) {
        None => Ok(DEFAULT_MIGRATE_LOCK_TIMEOUT),
        Some(text) => match text.parse::<u64>() {
            Ok(ms) if (MIGRATE_LOCK_TIMEOUT_MIN_MS..=MIGRATE_LOCK_TIMEOUT_MAX_MS).contains(&ms) => {
                Ok(Duration::from_millis(ms))
            }
            _ => Err(ConfigError {
                variable: MIGRATE_LOCK_TIMEOUT_MS,
                problem: "must be a number of milliseconds from 100 to 300000",
            }),
        },
    }
}

impl Config {
    /// Reads the settings through `lookup`, which answers for one variable's name as `std::env::var` does,
    /// assuming active server mode.
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] found.
    pub fn from_lookup(lookup: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        Self::from_lookup_for_mode(lookup, crate::state::ServerMode::Active)
    }

    /// Reads the settings through `lookup` for an explicit [`crate::state::ServerMode`].
    ///
    /// In `ServerMode::Candidate`, `OWNRMM_METRICS_LISTEN_ADDR` is still validated for syntax and loopback
    /// enforcement (`TM-47`) so misconfiguration is caught before stopping the incumbent, while port-collision
    /// checks against candidate ephemeral ports are skipped because candidate mode never binds the metrics
    /// listener (`MT-315.2`, `TM-56`).
    ///
    /// # Errors
    ///
    /// The first [`ConfigError`] found.
    pub fn from_lookup_for_mode(
        lookup: impl Fn(&str) -> Option<String>,
        mode: crate::state::ServerMode,
    ) -> Result<Self, ConfigError> {
        let database_url_raw = required(&lookup, DATABASE_URL)?;
        if ownrmm_db::validate_database_url(&database_url_raw).is_err() {
            return Err(ConfigError {
                variable: DATABASE_URL,
                problem: "must be a valid PostgreSQL connection string",
            });
        }
        let database_url = Secret(database_url_raw);
        let pool_size = match lookup(DATABASE_POOL) {
            None => ownrmm_db::MAX_POOL_CONNECTIONS,
            Some(text) => match text.parse::<u32>() {
                Ok(size) if (1..=ownrmm_db::MAX_POOL_CONNECTIONS).contains(&size) => size,
                // Q-15: the host gives the web role 12 connections, and the pool stays inside that.
                _ => return Err(ConfigError { variable: DATABASE_POOL, problem: "must be a number from 1 to 10" }),
            },
        };
        let agent_listen = listen(&lookup, AGENT_LISTEN)?;
        let operator_listen = listen(&lookup, OPERATOR_LISTEN)?;
        if agent_listen == operator_listen && agent_listen.port() != 0 {
            return Err(ConfigError { variable: OPERATOR_LISTEN, problem: "must differ from OWNRMM_AGENT_LISTEN" });
        }
        let metrics_listen = optional_listen(&lookup, METRICS_LISTEN_ADDR)?;
        if mode == crate::state::ServerMode::Active
            && let Some(metrics) = metrics_listen
            && metrics.port() != 0
            && (metrics == agent_listen || metrics == operator_listen)
        {
            return Err(ConfigError {
                variable: METRICS_LISTEN_ADDR,
                problem: "must differ from OWNRMM_AGENT_LISTEN and OWNRMM_OPERATOR_LISTEN",
            });
        }
        let agent_proxy_secret = proxy_secret(&lookup, AGENT_PROXY_SECRET)?;
        let operator_proxy_secret = proxy_secret(&lookup, OPERATOR_PROXY_SECRET)?;
        if agent_proxy_secret == operator_proxy_secret {
            // Two marks, so that a proxy route for the agent hostname that is pointed at the operator
            // listener by mistake is refused there (D-16).
            return Err(ConfigError {
                variable: OPERATOR_PROXY_SECRET,
                problem: "must differ from OWNRMM_AGENT_PROXY_SECRET",
            });
        }
        let operator_origin = required(&lookup, OPERATOR_ORIGIN)?;
        if !is_origin(&operator_origin) {
            return Err(ConfigError {
                variable: OPERATOR_ORIGIN,
                problem: "must be an origin in lower case, such as https://rmm.example.com, with no path",
            });
        }
        let agent_origin = required(&lookup, AGENT_ORIGIN)?;
        if !is_agent_origin(&agent_origin) {
            return Err(ConfigError {
                variable: AGENT_ORIGIN,
                problem: "must be a lowercase DNS hostname, such as rmm-agent.example.com, with no scheme or port",
            });
        }
        if operator_origin_host(&operator_origin) == Some(agent_origin.as_str()) {
            // D-16: agents and operators reach separate hostnames.
            return Err(ConfigError {
                variable: AGENT_ORIGIN,
                problem: "must differ from OWNRMM_OPERATOR_ORIGIN's host",
            });
        }
        let sealing_keys = SealingKeys::parse(&required(&lookup, SEALING_KEYS)?).map_err(|_| ConfigError {
            variable: SEALING_KEYS,
            problem: "must be version:key entries separated by commas: a number from 1, a colon, and 32 bytes \
                      as 64 lower-case hexadecimal characters",
        })?;
        let state_dir = folder(&lookup, STATE_DIR)?;
        let release_dir = folder(&lookup, RELEASE_DIR)?;
        Ok(Self {
            database_url,
            pool_size,
            agent_listen,
            operator_listen,
            metrics_listen,
            agent_proxy_secret,
            operator_proxy_secret,
            operator_origin,
            agent_origin,
            sealing_keys,
            state_dir,
            release_dir,
            release_keys: trusted_release_keys(),
        })
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use super::*;

    const AGENT_MARK: &str = "agent-mark-0123456789abcdef0123456789";
    const OPERATOR_MARK: &str = "operator-mark-0123456789abcdef012345";
    const URL: &str = "postgres://ownrmm_web:hunter2hunter2@localhost/ownrmm";

    fn complete() -> BTreeMap<&'static str, String> {
        BTreeMap::from([
            (DATABASE_URL, URL.to_owned()),
            (AGENT_LISTEN, "127.0.0.1:4331".to_owned()),
            (OPERATOR_LISTEN, "127.0.0.1:4332".to_owned()),
            (AGENT_PROXY_SECRET, AGENT_MARK.to_owned()),
            (OPERATOR_PROXY_SECRET, OPERATOR_MARK.to_owned()),
            (OPERATOR_ORIGIN, "https://rmm.example.com".to_owned()),
            (AGENT_ORIGIN, "rmm-agent.example.com".to_owned()),
            (SEALING_KEYS, format!("1:{}", "5a".repeat(32))),
        ])
    }

    fn read(settings: &BTreeMap<&'static str, String>) -> Result<Config, ConfigError> {
        Config::from_lookup(|name| settings.get(name).cloned())
    }

    fn with(variable: &'static str, value: &str) -> Result<Config, ConfigError> {
        let mut settings = complete();
        settings.insert(variable, value.to_owned());
        read(&settings)
    }

    #[test]
    fn a_complete_environment_is_read() {
        let config = read(&complete()).expect("a config");
        assert_eq!(config.pool_size, 10);
        assert_eq!(config.agent_listen.port(), 4331);
        assert_eq!(config.operator_listen.port(), 4332);
        assert_eq!(config.operator_origin, "https://rmm.example.com");
        assert_eq!(config.agent_origin, "rmm-agent.example.com");
        assert_eq!(config.database_url.expose(), URL);
    }

    #[test]
    fn every_required_variable_is_required_and_named() {
        for variable in [
            DATABASE_URL,
            AGENT_LISTEN,
            OPERATOR_LISTEN,
            AGENT_PROXY_SECRET,
            OPERATOR_PROXY_SECRET,
            OPERATOR_ORIGIN,
            AGENT_ORIGIN,
            SEALING_KEYS,
        ] {
            let mut settings = complete();
            settings.remove(variable);
            assert_eq!(read(&settings), Err(ConfigError { variable, problem: "is not set" }));
            assert_eq!(with(variable, "").map(|_| ()), Err(ConfigError { variable, problem: "is not set" }));
        }
    }

    #[test]
    fn tm_34_the_sealing_keys_are_read_strictly_and_never_shown() {
        let key = "5a".repeat(32);
        let config = with(SEALING_KEYS, &format!("2:{},1:{key}", "6b".repeat(32))).expect("a config");
        assert_eq!(config.sealing_keys.current_version(), 2);
        let shown = format!("{config:?}");
        assert!(!shown.contains("5a5a") && !shown.contains("6b6b"), "{shown}");
        for bad in [key.as_str(), "1:", "0:5a", &format!("1:{}", "5A".repeat(32)), &format!("1:{key},1:{key}")] {
            let error = with(SEALING_KEYS, bad).expect_err("refused");
            assert_eq!(error.variable, SEALING_KEYS);
            // The error says what is wrong and holds nothing of the value.
            assert!(!error.to_string().contains("5a5a") && !error.to_string().contains("5A5A"), "{error}");
        }
    }

    #[test]
    fn tm_47_a_listener_is_on_loopback_or_the_server_does_not_start() {
        for address in ["0.0.0.0:4331", "192.168.1.10:4331", "[::]:4331", "203.0.113.5:443"] {
            let error = with(AGENT_LISTEN, address).expect_err("refused");
            assert_eq!(error.variable, AGENT_LISTEN);
            assert!(error.problem.contains("loopback"), "{error}");
            assert_eq!(with(OPERATOR_LISTEN, address).expect_err("refused").variable, OPERATOR_LISTEN);
        }
        for address in ["localhost:4331", "127.0.0.1", "4331", "unix:/run/ownrmm.sock"] {
            assert!(with(AGENT_LISTEN, address).expect_err("refused").problem.contains("IP address and a port"));
        }
        assert!(with(AGENT_LISTEN, "[::1]:4331").is_ok());
        // The two listeners are two ports; port 0 asks the system for any free one, twice.
        assert_eq!(with(OPERATOR_LISTEN, "127.0.0.1:4331").expect_err("refused").variable, OPERATOR_LISTEN);
        let mut settings = complete();
        settings.insert(AGENT_LISTEN, "127.0.0.1:0".to_owned());
        settings.insert(OPERATOR_LISTEN, "127.0.0.1:0".to_owned());
        assert!(read(&settings).is_ok());
    }

    #[test]
    fn tm_48_the_two_proxy_marks_are_long_header_safe_and_different() {
        for bad in ["short", &"x".repeat(31), &"x".repeat(129), &format!("{} {}", "x".repeat(20), "y".repeat(20))] {
            assert_eq!(with(AGENT_PROXY_SECRET, bad).expect_err("refused").variable, AGENT_PROXY_SECRET);
        }
        let not_ascii = format!("{}é", "x".repeat(40));
        assert_eq!(with(OPERATOR_PROXY_SECRET, &not_ascii).expect_err("refused").variable, OPERATOR_PROXY_SECRET);
        let same = with(OPERATOR_PROXY_SECRET, AGENT_MARK).expect_err("refused");
        assert!(same.problem.contains("must differ"), "{same}");
        assert!(with(AGENT_PROXY_SECRET, &"x".repeat(32)).is_ok());
        assert!(with(AGENT_PROXY_SECRET, &"x".repeat(128)).is_ok());
    }

    #[test]
    fn the_pool_stays_inside_the_hosts_limit() {
        assert_eq!(with(DATABASE_POOL, "4").expect("a config").pool_size, 4);
        for bad in ["0", "11", "20", "-1", "ten", ""] {
            assert_eq!(with(DATABASE_POOL, bad).expect_err("refused").variable, DATABASE_POOL);
        }
    }

    #[test]
    fn tm_27_the_operator_origin_is_exactly_what_a_browser_sends() {
        for good in [
            "https://rmm.example.com",
            "https://rmm.example.com:8443",
            "http://localhost:4197",
            "http://127.0.0.1:4197",
            "https://10.0.0.5",
        ] {
            assert!(is_origin(good), "{good}");
        }
        for bad in [
            "rmm.example.com",
            "https://rmm.example.com/",
            "https://rmm.example.com/console",
            "https://RMM.example.com",
            "https://user@rmm.example.com",
            "https://rmm.example.com:",
            "https://rmm.example.com:0443",
            "https://rmm.example.com:99999",
            "https://rmm.example.com?x=1",
            "https://",
            "https://.example.com",
            "https://rmm.example.com.",
            "http://rmm.example.com",
            "ftp://rmm.example.com",
            "null",
            "",
        ] {
            assert!(!is_origin(bad), "{bad}");
        }
        assert_eq!(with(OPERATOR_ORIGIN, "http://rmm.example.com").expect_err("refused").variable, OPERATOR_ORIGIN);
    }

    #[test]
    fn pr_31_d_16_the_agent_origin_is_a_lowercase_hostname_distinct_from_the_operator_origin() {
        for good in ["rmm-agent.example.com", "agent.localhost", "localhost", "a1.b2-c3.example"] {
            assert!(is_agent_origin(good), "{good}");
        }
        let too_long = format!("{}.example", "a".repeat(250));
        let label_too_long = format!("{}.example", "a".repeat(64));
        for bad in [
            "",
            "https://rmm-agent.example.com",
            "rmm-agent.example.com:443",
            "rmm-agent.example.com/",
            "RMM-AGENT.example.com",
            "127.0.0.1",
            "127.1",
            "0177.0.0.1",
            "0x7f000001",
            "example.123",
            "123",
            "999.999.999.999",
            "10.0.0.5",
            "[::1]",
            ".example.com",
            "example.com.",
            "a..b",
            "-a.example.com",
            "a-.example.com",
            "a b.example.com",
            &too_long,
            &label_too_long,
        ] {
            assert!(!is_agent_origin(bad), "{bad}");
            assert_eq!(with(AGENT_ORIGIN, bad).expect_err("refused").variable, AGENT_ORIGIN, "{bad}");
        }
        // D-16: the agent hostname cannot be the operator hostname.
        let same = with(AGENT_ORIGIN, "rmm.example.com").expect_err("refused");
        assert_eq!(same.variable, AGENT_ORIGIN);
        assert!(same.problem.contains("must differ"), "{same}");
    }

    #[test]
    fn no_error_and_no_debug_output_shows_a_secret() {
        let config = read(&complete()).expect("a config");
        let shown = format!("{config:?}");
        for secret in [URL, "hunter2", AGENT_MARK, OPERATOR_MARK] {
            assert!(!shown.contains(secret), "{shown}");
        }
        let error = with(AGENT_PROXY_SECRET, "too short to be a mark").expect_err("refused");
        assert!(!format!("{error} {error:?}").contains("too short to be a mark"));
    }

    #[test]
    fn tm_53_state_dir_must_be_an_absolute_path_when_set() {
        assert_eq!(read(&complete()).expect("default").state_dir, None);
        for bad in ["", "relative/state", "state\n/dir"] {
            assert_eq!(with(STATE_DIR, bad).expect_err("refused").variable, STATE_DIR, "{bad:?}");
        }
        let abs = std::env::temp_dir();
        let abs_str = abs.to_str().expect("utf8");
        assert_eq!(with(STATE_DIR, abs_str).expect("abs").state_dir, Some(abs));
    }

    #[test]
    fn pr_210_the_release_store_is_an_absolute_path_and_no_setting_brings_a_key() {
        let config = read(&complete()).expect("default");
        assert_eq!((config.release_dir, config.release_keys), (None, trusted_release_keys()));
        for bad in ["", "releases", "../releases", "releases\n/dir"] {
            assert_eq!(with(RELEASE_DIR, bad).expect_err("refused").variable, RELEASE_DIR, "{bad:?}");
        }
        let folder = std::env::temp_dir();
        let config = with(RELEASE_DIR, folder.to_str().expect("utf8")).expect("a folder");
        assert_eq!((config.release_dir, config.state_dir), (Some(folder), None));
    }

    #[test]
    fn tm_47_mt_315_metrics_listener_is_optional_strictly_loopback_and_distinct() {
        // Default unset -> None.
        assert_eq!(read(&complete()).expect("default").metrics_listen, None);

        // Non-loopback and malformed values refused, naming the variable and never the value.
        for bad in [
            "",
            "0.0.0.0:9999",
            "192.168.1.10:9999",
            "[::]:9999",
            "203.0.113.5:9999",
            "localhost:9999",
            "127.0.0.2",
            "9999",
        ] {
            let err = with(METRICS_LISTEN_ADDR, bad).expect_err("refused");
            assert_eq!(err.variable, METRICS_LISTEN_ADDR, "{bad:?}");
            if !bad.is_empty() {
                assert!(!err.to_string().contains(bad), "{err}");
            }
        }

        // Valid IPv4, IPv6 loopback, and port 0 accepted.
        assert_eq!(
            with(METRICS_LISTEN_ADDR, "127.0.0.1:4343").expect("v4").metrics_listen,
            Some("127.0.0.1:4343".parse().expect("addr"))
        );
        assert_eq!(
            with(METRICS_LISTEN_ADDR, "[::1]:4343").expect("v6").metrics_listen,
            Some("[::1]:4343".parse().expect("addr"))
        );
        assert!(with(METRICS_LISTEN_ADDR, "127.0.0.1:0").is_ok());

        // Collision with agent or operator listener refused in Active mode, allowed in Candidate mode.
        assert_eq!(
            with(METRICS_LISTEN_ADDR, "127.0.0.1:4331").expect_err("collides agent").variable,
            METRICS_LISTEN_ADDR
        );
        assert_eq!(
            with(METRICS_LISTEN_ADDR, "127.0.0.1:4332").expect_err("collides operator").variable,
            METRICS_LISTEN_ADDR
        );
        let mut colliding = complete();
        colliding.insert(METRICS_LISTEN_ADDR, "127.0.0.1:4331".to_owned());
        assert!(
            Config::from_lookup_for_mode(|k| colliding.get(k).cloned(), crate::state::ServerMode::Candidate).is_ok()
        );
        // Candidate mode STILL rejects non-loopback metrics addresses!
        let mut bad_candidate = complete();
        bad_candidate.insert(METRICS_LISTEN_ADDR, "0.0.0.0:4343".to_owned());
        assert_eq!(
            Config::from_lookup_for_mode(|k| bad_candidate.get(k).cloned(), crate::state::ServerMode::Candidate)
                .expect_err("non-loopback refused in candidate")
                .variable,
            METRICS_LISTEN_ADDR
        );
    }

    #[test]
    fn tm_56_migrate_lock_timeout_defaults_to_5s_and_validates_range() {
        assert_eq!(parse_migrate_lock_timeout(|_| None).expect("default"), DEFAULT_MIGRATE_LOCK_TIMEOUT);
        assert_eq!(
            parse_migrate_lock_timeout(|k| (k == MIGRATE_LOCK_TIMEOUT_MS).then(|| "250".to_owned())).expect("250ms"),
            Duration::from_millis(250)
        );
        for bad in ["", "0", "99", "300001", "-1", "5s"] {
            let err = parse_migrate_lock_timeout(|k| (k == MIGRATE_LOCK_TIMEOUT_MS).then(|| bad.to_owned()))
                .expect_err("refused");
            assert_eq!(err.variable, MIGRATE_LOCK_TIMEOUT_MS, "{bad:?}");
        }
    }
}
