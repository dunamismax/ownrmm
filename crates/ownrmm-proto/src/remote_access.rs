//! Bounded remote-access observation frames, canonical RustDesk relay identity normalization,
//! and pure `RustDesk2.toml` parsing (`docs/spec/protocol.md`, `PR-187` to `PR-190`;
//! `docs/spec/alerting.md`, `AL-43`, `AL-44`; `docs/spec/multi-tenancy.md`, `MT-143` to `MT-145`).
//!
//! Pure and deterministic: no clock, no I/O, no randomness. Running process observations carry
//! strictly executable basenames — never command lines or full paths (`TM-34`, `IN-12`, `AL-2`).

use core::net::{IpAddr, Ipv6Addr};
use std::collections::BTreeMap;
use std::str::FromStr;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::encoding::{Id, require};
use crate::error::DecodeError;
use crate::inventory::{InventoryTimeSource, ObservationStatus};
use crate::json::{self, MAX_INT, Value};

/// Optional protocol v1 feature carrying bounded running-process basenames and RustDesk relay
/// observations (`PR-122`, `PR-187`).
pub const REMOTE_ACCESS_FEATURE: &str = "remote-access.v1";

/// Maximum distinct running-process executable basenames carried in one `remote_access.report` (`PR-188`).
pub const MAX_RUNNING_PROCESS_EXECUTABLES: usize = 512;

/// Maximum UTF-8 byte length of one running-process executable basename (`PR-188`).
pub const MAX_PROCESS_EXECUTABLE_BYTES: usize = 128;

/// Maximum allowlisted catalog product IDs per tenant (`MT-143`, `MT-145`).
pub const MAX_ALLOWED_REMOTE_ACCESS_PRODUCTS: usize = 64;

/// Default RustDesk `hbbs` ID/rendezvous server port (`PR-190.1`).
pub const RUSTDESK_DEFAULT_PORT: u16 = 21116;

/// Default RustDesk `hbbr` relay server port (`PR-190.1`).
pub const RUSTDESK_DEFAULT_RELAY_PORT: u16 = 21117;

/// Maximum ASCII byte length of a normalized RustDesk server or relay host (`PR-188`, `PR-190`).
pub const RUSTDESK_HOST_MAX_BYTES: usize = 253;

/// Maximum ASCII byte length of a RustDesk server public key (`id_ed25519.pub`, `PR-188`, `PR-190`).
pub const RUSTDESK_PUBLIC_KEY_MAX_BYTES: usize = 128;

/// Maximum UTF-8 byte length of an endpoint-reported RustDesk service version (`PR-188`).
pub const RUSTDESK_SERVICE_VERSION_MAX_BYTES: usize = 64;

/// Maximum UTF-8 byte size accepted by [`parse_rustdesk_toml`] (`PR-190.5`).
pub const RUSTDESK_TOML_MAX_BYTES: usize = 65_536;

/// Default agent poll interval for `remote_access.report` (`5 min`, `PR-188`).
pub const DEFAULT_REMOTE_ACCESS_POLL_INTERVAL_MS: u64 = 300_000;

/// Freshness horizon for `running_processes` and `rustdesk` relay observations (`2 × 1.1 × 5 min` = `660 s`,
/// `AL-43.3`, `AL-44.1`, `Q-50`).
pub const REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS: u64 = 660_000;

/// Alias of [`REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS`] for `P4.1a` RustDesk relay identity checks (`AL-44.1`).
pub const RUSTDESK_RELAY_STALE_AFTER_MS: u64 = REMOTE_ACCESS_OBSERVATION_STALE_AFTER_MS;

/// Domain-separation tag for deterministic remote-access policy digests (`AL-43.5`).
const POLICY_DIGEST_TAG: &[u8] = b"ownrmm.v1.ra_policy_key\0";

const MAX_INT_U64: u64 = MAX_INT as u64;

/// Whether a connection carries `remote-access.v1`: both peers announced [`REMOTE_ACCESS_FEATURE`]
/// (`PR-122`, `PR-187`).
#[must_use]
pub fn remote_access_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == REMOTE_ACCESS_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// Normalizes a RustDesk server or relay host to its canonical lowercase DNS hostname or canonical
/// IPv4/IPv6 string (`PR-190.2`).
///
/// Checks `IpAddr::from_str` **before** stripping a trailing DNS dot so `"192.0.2.1."` is rejected as an
/// all-numeric DNS final label.
///
/// # Errors
///
/// [`DecodeError::Invalid`] if `raw` is empty, oversized, contains invalid syntax, or fails RFC 1123/IP validation.
pub fn normalize_rustdesk_host(raw: &str) -> Result<String, DecodeError> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() || trimmed.len() > RUSTDESK_HOST_MAX_BYTES + 1 {
        return Err(DecodeError::Invalid);
    }
    if trimmed.bytes().any(|b| b <= 0x20 || b >= 0x7f) {
        return Err(DecodeError::Invalid);
    }
    if let Ok(ip) = IpAddr::from_str(trimmed) {
        let canonical = ip.to_string();
        if canonical.len() <= RUSTDESK_HOST_MAX_BYTES {
            return Ok(canonical);
        }
        return Err(DecodeError::Invalid);
    }

    let without_dot = trimmed.strip_suffix('.').unwrap_or(trimmed);
    if without_dot.is_empty() || without_dot.len() > RUSTDESK_HOST_MAX_BYTES {
        return Err(DecodeError::Invalid);
    }
    let lowered = without_dot.to_ascii_lowercase();
    let mut last_label: &str = "";
    for label in lowered.split('.') {
        if label.is_empty() || label.len() > 63 {
            return Err(DecodeError::Invalid);
        }
        let bytes = label.as_bytes();
        if bytes.first() == Some(&b'-') || bytes.last() == Some(&b'-') {
            return Err(DecodeError::Invalid);
        }
        if !bytes.iter().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-') {
            return Err(DecodeError::Invalid);
        }
        last_label = label;
    }
    // Reject all-numeric final labels (e.g. "192.0.2.1." or "127.0.0.999" or "127.0x1"-adjacent numeric TLDs).
    if last_label.bytes().all(|b| b.is_ascii_digit()) {
        return Err(DecodeError::Invalid);
    }
    Ok(lowered)
}

/// Returns `true` iff `host` is already in canonical `PR-190.2` form (`normalize_rustdesk_host(host) == Ok(host)`).
#[must_use]
pub fn is_canonical_rustdesk_host(host: &str) -> bool {
    normalize_rustdesk_host(host).is_ok_and(|normalized| normalized == host)
}

/// Parses a strict ASCII port number in `1..=65535` with zero leading zeros (`PR-190.3`).
fn parse_strict_port(raw: &str) -> Result<u16, DecodeError> {
    if raw.is_empty() || raw.len() > 5 {
        return Err(DecodeError::Invalid);
    }
    let bytes = raw.as_bytes();
    if bytes.first() == Some(&b'0') || !bytes.iter().all(u8::is_ascii_digit) {
        return Err(DecodeError::Invalid);
    }
    let port = raw.parse::<u16>().map_err(|_| DecodeError::Invalid)?;
    require(port >= 1)?;
    Ok(port)
}

/// Parses a RustDesk endpoint string (`<host>`, `<host>:<port>`, `[<ipv6>]`, `[<ipv6>]:<port>`, or bare `<ipv6>`)
/// into `(canonical_host, port, had_explicit_port)` (`PR-190.3`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] on malformed syntax, bracketed non-IPv6, invalid host, or out-of-range port.
pub fn parse_rustdesk_endpoint(raw: &str, default_port: u16) -> Result<(String, u16, bool), DecodeError> {
    require(default_port >= 1)?;
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() || trimmed.len() > RUSTDESK_HOST_MAX_BYTES + 16 {
        return Err(DecodeError::Invalid);
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let close = rest.find(']').ok_or(DecodeError::Invalid)?;
        let inside = &rest[..close];
        let after = &rest[close + 1..];
        let ip = Ipv6Addr::from_str(inside).map_err(|_| DecodeError::Invalid)?;
        let (port, explicit) = if after.is_empty() {
            (default_port, false)
        } else if let Some(port_str) = after.strip_prefix(':') {
            (parse_strict_port(port_str)?, true)
        } else {
            return Err(DecodeError::Invalid);
        };
        return Ok((ip.to_string(), port, explicit));
    }

    let colon_count = trimmed.bytes().filter(|&b| b == b':').count();
    if colon_count >= 2 {
        let ip = Ipv6Addr::from_str(trimmed).map_err(|_| DecodeError::Invalid)?;
        return Ok((ip.to_string(), default_port, false));
    }
    if colon_count == 1 {
        let (host_part, port_part) = trimmed.split_once(':').ok_or(DecodeError::Invalid)?;
        if host_part.is_empty() || port_part.is_empty() {
            return Err(DecodeError::Invalid);
        }
        let host = normalize_rustdesk_host(host_part)?;
        let port = parse_strict_port(port_part)?;
        return Ok((host, port, true));
    }

    let host = normalize_rustdesk_host(trimmed)?;
    Ok((host, default_port, false))
}

/// Validates a stored/wire RustDesk server public key (`1..=128` ASCII `[A-Za-z0-9+/=_-]`, trimmed, `PR-190.4`).
#[must_use]
pub fn validate_rustdesk_public_key(key: &str) -> bool {
    !key.is_empty()
        && key.len() <= RUSTDESK_PUBLIC_KEY_MAX_BYTES
        && key.trim() == key
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'_' | b'-'))
}

/// Validates a canonical RustDesk client ID (`6..=16` ASCII digits, `PR-188`, `P4.1a`).
#[must_use]
pub fn is_valid_rustdesk_client_id(id: &str) -> bool {
    (6..=16).contains(&id.len()) && id.bytes().all(|b| b.is_ascii_digit())
}

/// Canonical scheme prefix for one-click RustDesk launch URIs (`MT-273`, `P4.1b`).
pub const RUSTDESK_LAUNCH_URI_PREFIX: &str = "rustdesk://";

/// Formats a canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`), preserving leading zeros (`MT-273`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] if `id` is not a canonical `6..=16` ASCII-digit RustDesk client ID.
pub fn format_rustdesk_launch_uri(id: &str) -> Result<String, DecodeError> {
    require(is_valid_rustdesk_client_id(id))?;
    let mut uri = String::with_capacity(RUSTDESK_LAUNCH_URI_PREFIX.len() + id.len());
    uri.push_str(RUSTDESK_LAUNCH_URI_PREFIX);
    uri.push_str(id);
    Ok(uri)
}

/// Parses a strict raw-ASCII canonical RustDesk launch URI (`^rustdesk://[0-9]{6,16}$`), preserving leading
/// zeros and rejecting uppercase or other schemes, userinfo (`@`), ports (`:`), paths (`/`), queries (`?`),
/// fragments (`#`), percent-encoding (`%`), backslashes (`\`), whitespace, control characters, and non-ASCII
/// digits (`MT-273`).
///
/// # Errors
///
/// [`DecodeError::Invalid`] if `uri` does not strictly match `^rustdesk://[0-9]{6,16}$`.
pub fn parse_rustdesk_launch_uri(uri: &str) -> Result<&str, DecodeError> {
    let rest = uri.strip_prefix(RUSTDESK_LAUNCH_URI_PREFIX).ok_or(DecodeError::Invalid)?;
    require(is_valid_rustdesk_client_id(rest))?;
    Ok(rest)
}

/// Validates a bounded RustDesk service version string (`1..=64` UTF-8 bytes, trimmed, no control chars, `PR-188`).
#[must_use]
pub fn is_valid_rustdesk_service_version(version: &str) -> bool {
    !version.is_empty()
        && version.len() <= RUSTDESK_SERVICE_VERSION_MAX_BYTES
        && version.trim() == version
        && !version.chars().any(char::is_control)
}

/// Validates one wire running-process executable basename (`PR-188`):
/// `1..=128` UTF-8 bytes, trimmed, already ASCII-lowercased, zero control chars, zero `/`, `\`, or `:`,
/// and never `"."` or `".."`.
#[must_use]
pub fn is_valid_process_executable(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_PROCESS_EXECUTABLE_BYTES {
        return false;
    }
    if name == "." || name == ".." || name.trim() != name {
        return false;
    }
    if name.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':') || ch.is_ascii_uppercase()) {
        return false;
    }
    true
}

/// Sanitizes an endpoint executable path or filename into a wire-safe lowercased executable basename
/// (`PR-188`, `AL-43.1`).
///
/// Trims ASCII whitespace, strips one matching pair of outer `"`, rejects empty strings or directory paths
/// ending in `\` or `/`, extracts the substring after the last `\` or `/`, rejects empty / `"."` / `".."` /
/// `:` / control characters / oversized names, and returns ASCII lowercase.
#[must_use]
pub fn sanitize_process_executable(raw: &str) -> Option<String> {
    let trimmed = raw.trim_matches(|c: char| c.is_ascii_whitespace());
    if trimmed.is_empty() {
        return None;
    }
    let unquoted = if trimmed.len() >= 2 && trimmed.starts_with('"') && trimmed.ends_with('"') {
        &trimmed[1..trimmed.len() - 1]
    } else {
        trimmed
    };
    if unquoted.is_empty() || unquoted.ends_with('\\') || unquoted.ends_with('/') {
        return None;
    }
    let base = match unquoted.rfind(['\\', '/']) {
        Some(idx) => &unquoted[idx + 1..],
        None => unquoted,
    };
    let base = base.trim();
    if base.is_empty() || base == "." || base == ".." || base.len() > MAX_PROCESS_EXECUTABLE_BYTES {
        return None;
    }
    if base.chars().any(|ch| ch.is_control() || matches!(ch, '/' | '\\' | ':')) {
        return None;
    }
    let lowered = base.to_ascii_lowercase();
    if is_valid_process_executable(&lowered) { Some(lowered) } else { None }
}

/// Configured tenant RustDesk relay identity (`D-19`, `PR-190`, `AL-44`, `MT-143`, `MT-145`).
///
/// `public_key` is the non-secret server public key (`id_ed25519.pub`) distributed to every client.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(deny_unknown_fields)]
pub struct RustDeskRelayConfig {
    /// Canonical lowercased DNS hostname or canonical IPv4/IPv6 literal (`1..=253` ASCII bytes).
    pub host: String,
    /// RustDesk `hbbs` port (`1..=65535`; default UI value is `21116`).
    pub port: u16,
    /// Non-secret RustDesk server public key (`1..=128` ASCII `[A-Za-z0-9+/=_-]`).
    pub public_key: String,
}

impl RustDeskRelayConfig {
    /// Validates and normalizes `host`, `port`, and `public_key` (`PR-190`, `MT-145.2`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field is empty, malformed, or out of range.
    pub fn normalize(&self) -> Result<Self, DecodeError> {
        let host = normalize_rustdesk_host(&self.host)?;
        require(self.port >= 1)?;
        require(validate_rustdesk_public_key(&self.public_key))?;
        Ok(Self { host, port: self.port, public_key: self.public_key.clone() })
    }

    /// Validates that this config is already strictly canonical (`is_canonical_rustdesk_host`, `port >= 1`,
    /// valid trimmed `public_key`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if non-canonical or invalid.
    pub fn validate_canonical(&self) -> Result<(), DecodeError> {
        require(is_canonical_rustdesk_host(&self.host))?;
        require(self.port >= 1)?;
        require(validate_rustdesk_public_key(&self.public_key))
    }
}

/// Computes the deterministic 16-hex digest of a tenant's normalized remote-access policy for collision-free
/// `ra:policy:<updated_ms>:<policy_sha16>` monitor observation keys (`AL-43.5`).
#[must_use]
pub fn remote_access_policy_digest_hex16(
    allowed_products: &[String],
    rustdesk_relay: Option<&RustDeskRelayConfig>,
) -> String {
    let mut sorted_allowed: Vec<String> = allowed_products.to_vec();
    sorted_allowed.sort();
    sorted_allowed.dedup();

    let mut root = BTreeMap::new();
    root.insert("allowed_products".to_owned(), Value::Array(sorted_allowed.into_iter().map(Value::Str).collect()));
    match rustdesk_relay {
        Some(relay) => {
            let mut relay_map = BTreeMap::new();
            relay_map.insert("host".to_owned(), Value::Str(relay.host.clone()));
            relay_map.insert("port".to_owned(), Value::Int(i64::from(relay.port)));
            relay_map.insert("public_key".to_owned(), Value::Str(relay.public_key.clone()));
            root.insert("rustdesk_relay".to_owned(), Value::Object(relay_map));
        }
        None => {
            root.insert("rustdesk_relay".to_owned(), Value::Null);
        }
    }
    let canonical = json::to_canonical(&Value::Object(root));
    let mut hasher = Sha256::new();
    hasher.update(POLICY_DIGEST_TAG);
    hasher.update(&canonical);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(16);
    for byte in &digest[..8] {
        use std::fmt::Write as _;
        let _ = write!(out, "{byte:02x}");
    }
    out
}

/// Observed status of local RustDesk relay configuration on an endpoint (`PR-188`, `AL-44`, `P4.1a`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RustDeskObservationStatus {
    /// Confirmed no RustDesk configuration file exists in inspected locations.
    NotInstalled,
    /// Configuration file(s) parsed cleanly with an explicit custom server and public key.
    Configured,
    /// Configuration file exists without a custom server or public key (using public RustDesk servers).
    Unconfigured,
    /// Conflicting configuration files or conflicting server/relay ports inside `RustDesk2.toml`.
    Ambiguous,
    /// Configuration file could not be read due to OS permission or I/O failure.
    Unreadable,
    /// Configuration file exceeded size bounds or failed TOML/host/key parsing.
    ParseError,
    /// Collector could not inspect RustDesk configuration on this OS or encountered a transient OS error.
    Unavailable,
}

impl RustDeskObservationStatus {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotInstalled => "not_installed",
            Self::Configured => "configured",
            Self::Unconfigured => "unconfigured",
            Self::Ambiguous => "ambiguous",
            Self::Unreadable => "unreadable",
            Self::ParseError => "parse_error",
            Self::Unavailable => "unavailable",
        }
    }

    /// Parses a wire or database status string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "not_installed" => Some(Self::NotInstalled),
            "configured" => Some(Self::Configured),
            "unconfigured" => Some(Self::Unconfigured),
            "ambiguous" => Some(Self::Ambiguous),
            "unreadable" => Some(Self::Unreadable),
            "parse_error" => Some(Self::ParseError),
            "unavailable" => Some(Self::Unavailable),
            _ => None,
        }
    }
}

/// What the service control manager says of the service `RustDesk` (`PR-311`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RustDeskServiceState {
    /// There is no such service.
    NotRegistered,
    /// It runs.
    Running,
    /// It does not run.
    Stopped,
    /// It is starting.
    StartPending,
    /// It is stopping.
    StopPending,
    /// It is paused.
    Paused,
    /// Nobody could tell, or a word that this version does not know.
    Unknown,
}

impl RustDeskServiceState {
    /// Every state.
    pub const ALL: [Self; 7] = [
        Self::NotRegistered,
        Self::Running,
        Self::Stopped,
        Self::StartPending,
        Self::StopPending,
        Self::Paused,
        Self::Unknown,
    ];

    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NotRegistered => "not_registered",
            Self::Running => "running",
            Self::Stopped => "stopped",
            Self::StartPending => "start_pending",
            Self::StopPending => "stop_pending",
            Self::Paused => "paused",
            Self::Unknown => "unknown",
        }
    }

    /// Reads the word. One that is not known here is [`Self::Unknown`].
    #[must_use]
    pub fn read(word: &str) -> Self {
        Self::ALL.into_iter().find(|state| state.as_str() == word).unwrap_or(Self::Unknown)
    }
}

/// Why a RustDesk that is there has no ID in the report (`PR-312`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RustDeskIdProblem {
    /// No service names a program that could be asked.
    NoService,
    /// The program is not one that only the system can change, so it was not started.
    NotTrusted,
    /// It did not answer as it should, or a word that this version does not know.
    NoAnswer,
    /// It answered with something else than 6 to 16 digits.
    NotCanonical,
}

impl RustDeskIdProblem {
    /// Every problem.
    pub const ALL: [Self; 4] = [Self::NoService, Self::NotTrusted, Self::NoAnswer, Self::NotCanonical];

    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::NoService => "no_service",
            Self::NotTrusted => "not_trusted",
            Self::NoAnswer => "no_answer",
            Self::NotCanonical => "not_canonical",
        }
    }

    /// Reads the word. One that is not known here is [`Self::NoAnswer`].
    #[must_use]
    pub fn read(word: &str) -> Self {
        Self::ALL.into_iter().find(|problem| problem.as_str() == word).unwrap_or(Self::NoAnswer)
    }
}

/// Which Windows/OS configuration location supplied the observed RustDesk configuration (`PR-188`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RustDeskConfigSource {
    /// `C:\Windows\ServiceProfiles\LocalService\AppData\Roaming\RustDesk\config\RustDesk2.toml`.
    LocalService,
    /// `C:\Windows\System32\config\systemprofile\AppData\Roaming\RustDesk\config\RustDesk2.toml`.
    SystemProfile,
    /// An interactive user profile `AppData\Roaming\RustDesk\config\RustDesk2.toml`.
    UserProfile,
    /// Two or more configuration files were present and agreed identically.
    MultipleConsistent,
    /// Multiple non-identical files or an unspecified configuration source.
    Unknown,
}

impl RustDeskConfigSource {
    /// Wire and database string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::LocalService => "local_service",
            Self::SystemProfile => "system_profile",
            Self::UserProfile => "user_profile",
            Self::MultipleConsistent => "multiple_consistent",
            Self::Unknown => "unknown",
        }
    }

    /// Parses a wire or database source string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "local_service" => Some(Self::LocalService),
            "system_profile" => Some(Self::SystemProfile),
            "user_profile" => Some(Self::UserProfile),
            "multiple_consistent" => Some(Self::MultipleConsistent),
            "unknown" => Some(Self::Unknown),
            _ => None,
        }
    }
}

/// Flat machine-readable verdict code for RustDesk relay identity verification (`AL-44.3`, `MT-145.3`, `P4.1a`).
///
/// Only [`Self::TrustedMatch`] grants the `D-19` default exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum RustDeskRelayVerdictCode {
    /// Fresh observation confirmed configured host, port, optional relay host, and public key match tenant config.
    TrustedMatch,
    /// Tenant has no configured RustDesk relay identity.
    NoTenantRelayConfigured,
    /// Device has never reported a RustDesk relay observation.
    ObservationMissing,
    /// Latest RustDesk relay observation is stale or too far in the future.
    ObservationStale,
    /// Observed RustDesk status is unknown, unconfigured, ambiguous, unreadable, parse error, or unavailable.
    RelayUnknown,
    /// Observed `server_host` or explicit `relay_host` differs from tenant's configured `host`.
    HostMismatch,
    /// Observed `server_port` differs from tenant's configured `port`.
    PortMismatch,
    /// Observed `public_key` differs from tenant's configured `public_key`.
    KeyMismatch,
}

impl RustDeskRelayVerdictCode {
    /// Wire and alert-detail string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::TrustedMatch => "trusted_match",
            Self::NoTenantRelayConfigured => "no_tenant_relay_configured",
            Self::ObservationMissing => "observation_missing",
            Self::ObservationStale => "observation_stale",
            Self::RelayUnknown => "relay_unknown",
            Self::HostMismatch => "host_mismatch",
            Self::PortMismatch => "port_mismatch",
            Self::KeyMismatch => "key_mismatch",
        }
    }

    /// Parses a wire verdict code string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "trusted_match" => Some(Self::TrustedMatch),
            "no_tenant_relay_configured" => Some(Self::NoTenantRelayConfigured),
            "observation_missing" => Some(Self::ObservationMissing),
            "observation_stale" => Some(Self::ObservationStale),
            "relay_unknown" => Some(Self::RelayUnknown),
            "host_mismatch" => Some(Self::HostMismatch),
            "port_mismatch" => Some(Self::PortMismatch),
            "key_mismatch" => Some(Self::KeyMismatch),
            _ => None,
        }
    }

    /// Returns `true` strictly for [`Self::TrustedMatch`].
    #[must_use]
    pub const fn is_trusted(self) -> bool {
        matches!(self, Self::TrustedMatch)
    }
}

/// Bounded running-process executable basename observation (`PR-188`).
///
/// Carries strictly executable basenames — never raw command lines or arguments (`TM-34`, `IN-12`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedProcesses {
    /// Collection status (`ok`, `partial`, `not_applicable`, `access_denied`, `unavailable`).
    pub status: ObservationStatus,
    /// At most `512` unique, sorted ASCII-lowercased executable basenames (`[]` on non-readable statuses).
    pub executables: Vec<String>,
}

impl ObservedProcesses {
    /// Validates `ObservedProcesses` bounds, sorting, uniqueness, and status invariants (`PR-188`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.executables.len() <= MAX_RUNNING_PROCESS_EXECUTABLES)?;
        if matches!(
            self.status,
            ObservationStatus::NotApplicable | ObservationStatus::AccessDenied | ObservationStatus::Unavailable
        ) {
            require(self.executables.is_empty())?;
            return Ok(());
        }
        let mut prev: Option<&str> = None;
        for exe in &self.executables {
            require(is_valid_process_executable(exe))?;
            if let Some(p) = prev {
                require(p < exe.as_str())?;
            }
            prev = Some(exe.as_str());
        }
        Ok(())
    }

    /// Decodes from a parsed JSON [`Value`], ignoring unknown members (`PR-12`, `PR-121`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on structural or validation failure.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut members) = value else {
            return Err(DecodeError::Invalid);
        };
        let status = take_required_str(&mut members, "status")
            .and_then(|s| parse_observation_status(&s).ok_or(DecodeError::Invalid))?;
        let executables_val = members.remove("executables").ok_or(DecodeError::Invalid)?;
        let Value::Array(items) = executables_val else {
            return Err(DecodeError::Invalid);
        };
        require(items.len() <= MAX_RUNNING_PROCESS_EXECUTABLES)?;
        let mut executables = Vec::with_capacity(items.len());
        for item in items {
            let Value::Str(s) = item else {
                return Err(DecodeError::Invalid);
            };
            executables.push(s);
        }
        let out = Self { status, executables };
        out.validate()?;
        Ok(out)
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("status".to_owned(), serde_json::Value::String(observation_status_str(self.status).to_owned()));
        map.insert(
            "executables".to_owned(),
            serde_json::Value::Array(self.executables.iter().cloned().map(serde_json::Value::String).collect()),
        );
        Ok(serde_json::Value::Object(map))
    }
}

/// Structured local RustDesk configuration observation (`PR-188`, `PR-190`, `AL-44`, reused by `P4.1a`).
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ObservedRustDeskState {
    /// Observed configuration status.
    pub status: RustDeskObservationStatus,
    /// Canonical lowercased `custom-rendezvous-server` host (present iff `status == Configured`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_host: Option<String>,
    /// Observed `custom-rendezvous-server` port (`1..=65535`; present iff `status == Configured`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub server_port: Option<u16>,
    /// Optional canonical lowercased explicit `relay-server` host (allowed only when `status == Configured`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_host: Option<String>,
    /// Non-secret server public key (`id_ed25519.pub`; present iff `status == Configured`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub public_key: Option<String>,
    /// Configuration location that supplied this observation (forbidden on `NotInstalled` / `Unavailable`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_source: Option<RustDeskConfigSource>,
    /// The RustDesk ID of this PC (`6..=16` ASCII digits, `PR-312`; forbidden on `NotInstalled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id: Option<String>,
    /// The version of the service's program (`PR-311`; forbidden on `NotInstalled`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_version: Option<String>,
    /// What the service does (`PR-311`). `None` from an agent before `P4.1a`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_state: Option<RustDeskServiceState>,
    /// Why there is no `client_id` (`PR-312`; forbidden beside one).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_id_problem: Option<RustDeskIdProblem>,
}

/// The ID is said to be there and is not said (`MT-271`).
impl std::fmt::Debug for ObservedRustDeskState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("ObservedRustDeskState")
            .field("status", &self.status)
            .field("server_host", &self.server_host)
            .field("server_port", &self.server_port)
            .field("relay_host", &self.relay_host)
            .field("public_key", &self.public_key)
            .field("config_source", &self.config_source)
            .field("has_client_id", &self.client_id.is_some())
            .field("service_version", &self.service_version)
            .field("service_state", &self.service_state)
            .field("client_id_problem", &self.client_id_problem)
            .finish()
    }
}

impl ObservedRustDeskState {
    /// An observation that says only this.
    #[must_use]
    pub const fn bare(status: RustDeskObservationStatus, config_source: Option<RustDeskConfigSource>) -> Self {
        Self {
            status,
            server_host: None,
            server_port: None,
            relay_host: None,
            public_key: None,
            config_source,
            client_id: None,
            service_version: None,
            service_state: None,
            client_id_problem: None,
        }
    }

    /// Builds a clean `NotInstalled` observation.
    #[must_use]
    pub const fn not_installed() -> Self {
        Self::bare(RustDeskObservationStatus::NotInstalled, None)
    }

    /// Builds a clean `Unavailable` observation.
    #[must_use]
    pub const fn unavailable() -> Self {
        Self::bare(RustDeskObservationStatus::Unavailable, None)
    }

    /// Validates all cross-field invariants and canonical wire forms (`PR-188`, `PR-190`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field is invalid or violates status cross-field rules.
    pub fn validate(&self) -> Result<(), DecodeError> {
        match self.status {
            RustDeskObservationStatus::Configured => {
                let host = self.server_host.as_deref().ok_or(DecodeError::Invalid)?;
                let port = self.server_port.ok_or(DecodeError::Invalid)?;
                let key = self.public_key.as_deref().ok_or(DecodeError::Invalid)?;
                require(is_canonical_rustdesk_host(host))?;
                require(port >= 1)?;
                require(validate_rustdesk_public_key(key))?;
                if let Some(relay_host) = self.relay_host.as_deref() {
                    require(is_canonical_rustdesk_host(relay_host))?;
                }
            }
            _ => {
                require(
                    self.server_host.is_none()
                        && self.server_port.is_none()
                        && self.relay_host.is_none()
                        && self.public_key.is_none(),
                )?;
            }
        }

        if matches!(self.status, RustDeskObservationStatus::NotInstalled | RustDeskObservationStatus::Unavailable) {
            require(self.config_source.is_none())?;
        }
        if self.status == RustDeskObservationStatus::NotInstalled {
            require(self.client_id.is_none() && self.service_version.is_none())?;
        }
        if let Some(client_id) = self.client_id.as_deref() {
            require(is_valid_rustdesk_client_id(client_id) && self.client_id_problem.is_none())?;
        }
        if let Some(version) = self.service_version.as_deref() {
            require(is_valid_rustdesk_service_version(version))?;
        }
        Ok(())
    }

    /// Decodes from a parsed JSON [`Value`], ignoring unknown members and refusing explicit `null` for
    /// known optional members (`PR-12`, `PR-121`, `PR-188`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on structural or validation failure.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut members) = value else {
            return Err(DecodeError::Invalid);
        };
        let status = take_required_str(&mut members, "status")
            .and_then(|s| RustDeskObservationStatus::parse(&s).ok_or(DecodeError::Invalid))?;
        let server_host = take_optional_str(&mut members, "server_host")?;
        let server_port = match members.remove("server_port") {
            None => None,
            Some(Value::Int(n)) if (1..=i64::from(u16::MAX)).contains(&n) => {
                Some(u16::try_from(n).map_err(|_| DecodeError::Invalid)?)
            }
            Some(_) => return Err(DecodeError::Invalid),
        };
        let relay_host = take_optional_str(&mut members, "relay_host")?;
        let public_key = take_optional_str(&mut members, "public_key")?;
        let config_source = match take_optional_str(&mut members, "config_source")? {
            None => None,
            Some(s) => Some(RustDeskConfigSource::parse(&s).ok_or(DecodeError::Invalid)?),
        };
        let client_id = take_optional_str(&mut members, "client_id")?;
        let service_version = take_optional_str(&mut members, "service_version")?;
        let service_state = take_optional_str(&mut members, "service_state")?;
        let client_id_problem = take_optional_str(&mut members, "client_id_problem")?;
        let out = Self {
            status,
            server_host,
            server_port,
            relay_host,
            public_key,
            config_source,
            client_id,
            service_version,
            service_state: service_state.as_deref().map(RustDeskServiceState::read),
            client_id_problem: client_id_problem.as_deref().map(RustDeskIdProblem::read),
        };
        out.validate()?;
        Ok(out)
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("status".to_owned(), serde_json::Value::String(self.status.as_str().to_owned()));
        if let Some(host) = &self.server_host {
            map.insert("server_host".to_owned(), serde_json::Value::String(host.clone()));
        }
        if let Some(port) = self.server_port {
            map.insert("server_port".to_owned(), serde_json::Value::Number(serde_json::Number::from(port)));
        }
        if let Some(relay_host) = &self.relay_host {
            map.insert("relay_host".to_owned(), serde_json::Value::String(relay_host.clone()));
        }
        if let Some(key) = &self.public_key {
            map.insert("public_key".to_owned(), serde_json::Value::String(key.clone()));
        }
        if let Some(source) = self.config_source {
            map.insert("config_source".to_owned(), serde_json::Value::String(source.as_str().to_owned()));
        }
        if let Some(client_id) = &self.client_id {
            map.insert("client_id".to_owned(), serde_json::Value::String(client_id.clone()));
        }
        if let Some(version) = &self.service_version {
            map.insert("service_version".to_owned(), serde_json::Value::String(version.clone()));
        }
        if let Some(state) = self.service_state {
            map.insert("service_state".to_owned(), serde_json::Value::String(state.as_str().to_owned()));
        }
        if let Some(problem) = self.client_id_problem {
            map.insert("client_id_problem".to_owned(), serde_json::Value::String(problem.as_str().to_owned()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

/// Agent → Server bounded remote-access observation frame (`remote_access.report`, `PR-188`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAccessReport {
    /// Unique identifier for this report (`PR-16`), preserved across retries until acknowledged.
    pub report_id: Id,
    /// Strictly positive per-process monotonic sequence number (`1..=(2^53 - 1)`).
    pub sequence: u64,
    /// Endpoint collection timestamp (`0..=(2^53 - 1)`, `PR-15`).
    pub collected_at_ms: u64,
    /// Whether `collected_at_ms` used `server_estimate` (`PR-53`) or `device_wall_clock`.
    pub time_source: InventoryTimeSource,
    /// Bounded running-process executable basenames (never raw command lines).
    pub processes: ObservedProcesses,
    /// Structured local RustDesk relay configuration observation.
    pub rustdesk: ObservedRustDeskState,
}

impl RemoteAccessReport {
    /// Validates every field and nested invariant (`PR-188`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if any field is out of range or structurally invalid.
    pub fn validate(&self) -> Result<(), DecodeError> {
        require((1..=MAX_INT_U64).contains(&self.sequence))?;
        require(self.collected_at_ms <= MAX_INT_U64)?;
        self.processes.validate()?;
        self.rustdesk.validate()
    }

    /// Decodes from a parsed JSON [`Value`], ignoring unknown members (`PR-12`, `PR-121`, `PR-188`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on structural or validation failure.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut members) = value else {
            return Err(DecodeError::Invalid);
        };
        let report_id = take_required_str(&mut members, "report_id").and_then(|s| Id::parse(&s))?;
        let sequence = take_required_u64(&mut members, "sequence")?;
        let collected_at_ms = take_required_u64(&mut members, "collected_at_ms")?;
        let time_source = take_required_str(&mut members, "time_source")
            .and_then(|s| parse_time_source(&s).ok_or(DecodeError::Invalid))?;
        let processes_val = members.remove("processes").ok_or(DecodeError::Invalid)?;
        let processes = ObservedProcesses::from_value(processes_val)?;
        let rustdesk_val = members.remove("rustdesk").ok_or(DecodeError::Invalid)?;
        let rustdesk = ObservedRustDeskState::from_value(rustdesk_val)?;
        let out = Self { report_id, sequence, collected_at_ms, time_source, processes, rustdesk };
        out.validate()?;
        Ok(out)
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("sequence".to_owned(), serde_json::Value::Number(serde_json::Number::from(self.sequence)));
        map.insert(
            "collected_at_ms".to_owned(),
            serde_json::Value::Number(serde_json::Number::from(self.collected_at_ms)),
        );
        map.insert("time_source".to_owned(), serde_json::Value::String(time_source_str(self.time_source).to_owned()));
        map.insert("processes".to_owned(), self.processes.to_json()?);
        map.insert("rustdesk".to_owned(), self.rustdesk.to_json()?);
        Ok(serde_json::Value::Object(map))
    }
}

/// Server acknowledgment status for `remote_access.report_ack` (`PR-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAccessReportAckStatus {
    /// Report persisted and evaluated atomically.
    Accepted,
    /// Matching `report_id` was already committed previously.
    Duplicate,
    /// Server refused the report for a closed reason (`archived_tenant` or reserved `invalid_report`).
    Rejected,
}

impl RemoteAccessReportAckStatus {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Accepted => "accepted",
            Self::Duplicate => "duplicate",
            Self::Rejected => "rejected",
        }
    }

    /// Parses a wire ack status string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "accepted" => Some(Self::Accepted),
            "duplicate" => Some(Self::Duplicate),
            "rejected" => Some(Self::Rejected),
            _ => None,
        }
    }
}

/// Closed rejection reason on `remote_access.report_ack` (`PR-189`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RemoteAccessReportRejectReason {
    /// Owning tenant is archived (`MT-7`).
    ArchivedTenant,
    /// Reserved for future server-side semantic rejection (`PR-189`).
    InvalidReport,
}

impl RemoteAccessReportRejectReason {
    /// Wire string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ArchivedTenant => "archived_tenant",
            Self::InvalidReport => "invalid_report",
        }
    }

    /// Parses a wire rejection reason string.
    #[must_use]
    pub fn parse(value: &str) -> Option<Self> {
        match value {
            "archived_tenant" => Some(Self::ArchivedTenant),
            "invalid_report" => Some(Self::InvalidReport),
            _ => None,
        }
    }
}

/// Server → Agent reply acknowledging a `remote_access.report` frame (`PR-189`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RemoteAccessReportAck {
    /// Report identifier echoed from `remote_access.report`.
    pub report_id: Id,
    /// Outcome status.
    pub status: RemoteAccessReportAckStatus,
    /// Rejection reason (required iff `status == Rejected`, forbidden otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<RemoteAccessReportRejectReason>,
}

impl RemoteAccessReportAck {
    /// Validates cross-field `status`/`reason` invariants (`PR-189`).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] if `reason` is missing on `Rejected` or present on `Accepted`/`Duplicate`.
    pub fn validate(&self) -> Result<(), DecodeError> {
        match self.status {
            RemoteAccessReportAckStatus::Rejected => require(self.reason.is_some()),
            RemoteAccessReportAckStatus::Accepted | RemoteAccessReportAckStatus::Duplicate => {
                require(self.reason.is_none())
            }
        }
    }

    /// Decodes from a parsed JSON [`Value`], ignoring unknown members and refusing explicit `null` for `reason`.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] on structural or validation failure.
    pub fn from_value(value: Value) -> Result<Self, DecodeError> {
        let Value::Object(mut members) = value else {
            return Err(DecodeError::Invalid);
        };
        let report_id = take_required_str(&mut members, "report_id").and_then(|s| Id::parse(&s))?;
        let status = take_required_str(&mut members, "status")
            .and_then(|s| RemoteAccessReportAckStatus::parse(&s).ok_or(DecodeError::Invalid))?;
        let reason = match take_optional_str(&mut members, "reason")? {
            None => None,
            Some(s) => Some(RemoteAccessReportRejectReason::parse(&s).ok_or(DecodeError::Invalid)?),
        };
        let out = Self { report_id, status, reason };
        out.validate()?;
        Ok(out)
    }

    pub(crate) fn to_json(&self) -> Result<serde_json::Value, DecodeError> {
        self.validate()?;
        let mut map = serde_json::Map::new();
        map.insert("report_id".to_owned(), serde_json::Value::String(self.report_id.as_str().to_owned()));
        map.insert("status".to_owned(), serde_json::Value::String(self.status.as_str().to_owned()));
        if let Some(reason) = self.reason {
            map.insert("reason".to_owned(), serde_json::Value::String(reason.as_str().to_owned()));
        }
        Ok(serde_json::Value::Object(map))
    }
}

// ---------------------------------------------------------------------------------------------------------
// Pure RustDesk2.toml parser and multi-file merger (PR-190.5)
// ---------------------------------------------------------------------------------------------------------

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum TomlSection {
    TopLevel,
    Options,
    Other,
}

fn parse_toml_string_value(rhs: &str) -> Result<String, DecodeError> {
    let trimmed = rhs.trim_start_matches([' ', '\t']);
    let Some(first) = trimmed.as_bytes().first().copied() else {
        return Err(DecodeError::Invalid);
    };
    if first == b'\'' {
        // Single-quoted literal string: zero backslash escaping; '#' inside quotes is literal.
        let rest = &trimmed[1..];
        let close = rest.find('\'').ok_or(DecodeError::Invalid)?;
        let val = &rest[..close];
        let trailing = rest[close + 1..].trim_start_matches([' ', '\t']);
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(DecodeError::Invalid);
        }
        return Ok(val.to_owned());
    }
    if first == b'"' {
        // Double-quoted basic string: handle \\ and \" cleanly; reject unknown/unterminated escapes.
        let mut out = String::new();
        let mut chars = trimmed[1..].char_indices();
        let mut close_byte: Option<usize> = None;
        while let Some((idx, ch)) = chars.next() {
            match ch {
                '"' => {
                    close_byte = Some(idx);
                    break;
                }
                '\\' => {
                    let (_, esc) = chars.next().ok_or(DecodeError::Invalid)?;
                    match esc {
                        '\\' => out.push('\\'),
                        '"' => out.push('"'),
                        'n' => out.push('\n'),
                        'r' => out.push('\r'),
                        't' => out.push('\t'),
                        _ => return Err(DecodeError::Invalid),
                    }
                }
                c if c.is_control() && c != '\t' => return Err(DecodeError::Invalid),
                c => out.push(c),
            }
        }
        let close = close_byte.ok_or(DecodeError::Invalid)?;
        let trailing = trimmed[1 + close + 1..].trim_start_matches([' ', '\t']);
        if !trailing.is_empty() && !trailing.starts_with('#') {
            return Err(DecodeError::Invalid);
        }
        return Ok(out);
    }
    Err(DecodeError::Invalid)
}

fn strip_toml_line_comment(line: &str) -> &str {
    // Strip trailing comment only on lines with no string quotes (section headers / bare lines).
    match line.find('#') {
        Some(idx) => &line[..idx],
        None => line,
    }
}

fn parse_error_state(source: RustDeskConfigSource) -> ObservedRustDeskState {
    ObservedRustDeskState::bare(RustDeskObservationStatus::ParseError, Some(source))
}

fn unconfigured_state(source: RustDeskConfigSource) -> ObservedRustDeskState {
    ObservedRustDeskState::bare(RustDeskObservationStatus::Unconfigured, Some(source))
}

fn ambiguous_state(source: RustDeskConfigSource) -> ObservedRustDeskState {
    ObservedRustDeskState::bare(RustDeskObservationStatus::Ambiguous, Some(source))
}

/// Pure, bounded `RustDesk2.toml` parser shared by `P2.6` and `P4.1a` (`PR-190.5`).
///
/// Fails closed on oversized input (`> 64 KiB`), malformed TOML, duplicate `[options]` headers or tracked
/// keys, dotted `options.*` keys, missing `custom-rendezvous-server` or `key`, conflicting top-level
/// `rendezvous_server`, or unexpected explicit `relay-server` ports.
#[must_use]
pub fn parse_rustdesk_toml(input: &str, source: RustDeskConfigSource) -> ObservedRustDeskState {
    if input.len() > RUSTDESK_TOML_MAX_BYTES {
        return parse_error_state(source);
    }
    let body = input.strip_prefix('\u{feff}').unwrap_or(input);
    let mut section = TomlSection::TopLevel;
    let mut seen_options_header = false;

    let mut top_rendezvous: Option<String> = None;
    let mut custom_rendezvous: Option<String> = None;
    let mut relay_server: Option<String> = None;
    let mut key: Option<String> = None;

    for raw_line in body.split('\n') {
        let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
        let trimmed = line.trim_matches([' ', '\t']);
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        if trimmed.starts_with('[') {
            let header_part = strip_toml_line_comment(trimmed).trim_matches([' ', '\t']);
            if !header_part.ends_with(']') || header_part.starts_with("[[") {
                return parse_error_state(source);
            }
            let name = header_part[1..header_part.len() - 1].trim_matches([' ', '\t']);
            if name.is_empty() || name.contains('[') || name.contains(']') {
                return parse_error_state(source);
            }
            if name == "options" {
                if seen_options_header {
                    return parse_error_state(source);
                }
                seen_options_header = true;
                section = TomlSection::Options;
            } else {
                section = TomlSection::Other;
            }
            continue;
        }

        let Some((lhs, rhs)) = trimmed.split_once('=') else {
            return parse_error_state(source);
        };
        let key_name = lhs.trim_matches([' ', '\t']);
        if key_name.is_empty() {
            return parse_error_state(source);
        }
        // Reject dotted `options.*` keys cleanly as ParseError (PR-190.5).
        if key_name.starts_with("options.")
            || key_name.starts_with("'options'.")
            || key_name.starts_with("\"options\".")
        {
            return parse_error_state(source);
        }

        match (section, key_name) {
            (TomlSection::TopLevel, "rendezvous_server") => {
                if top_rendezvous.is_some() {
                    return parse_error_state(source);
                }
                let Ok(val) = parse_toml_string_value(rhs) else {
                    return parse_error_state(source);
                };
                top_rendezvous = Some(val);
            }
            (TomlSection::Options, "custom-rendezvous-server") => {
                if custom_rendezvous.is_some() {
                    return parse_error_state(source);
                }
                let Ok(val) = parse_toml_string_value(rhs) else {
                    return parse_error_state(source);
                };
                custom_rendezvous = Some(val);
            }
            (TomlSection::Options, "relay-server") => {
                if relay_server.is_some() {
                    return parse_error_state(source);
                }
                let Ok(val) = parse_toml_string_value(rhs) else {
                    return parse_error_state(source);
                };
                relay_server = Some(val);
            }
            (TomlSection::Options, "key") => {
                if key.is_some() {
                    return parse_error_state(source);
                }
                let Ok(val) = parse_toml_string_value(rhs) else {
                    return parse_error_state(source);
                };
                key = Some(val);
            }
            _ => {
                // Unrelated key (e.g. nat_type, serial, api-server, other sections): ignore safely.
            }
        }
    }

    let custom_str = custom_rendezvous.as_deref().map(str::trim).unwrap_or("");
    let key_str = key.as_deref().map(str::trim).unwrap_or("");
    if custom_str.is_empty() || key_str.is_empty() {
        return unconfigured_state(source);
    }

    let Ok((server_host, server_port, _)) = parse_rustdesk_endpoint(custom_str, RUSTDESK_DEFAULT_PORT) else {
        return parse_error_state(source);
    };
    if !validate_rustdesk_public_key(key_str) {
        return parse_error_state(source);
    }

    if let Some(top_raw) = top_rendezvous.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let Ok((top_host, top_port, _)) = parse_rustdesk_endpoint(top_raw, RUSTDESK_DEFAULT_PORT) else {
            return parse_error_state(source);
        };
        if top_host != server_host || top_port != server_port {
            return ambiguous_state(source);
        }
    }

    let relay_host = if let Some(relay_raw) = relay_server.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        let Ok((parsed_relay_host, parsed_relay_port, had_explicit_port)) =
            parse_rustdesk_endpoint(relay_raw, RUSTDESK_DEFAULT_RELAY_PORT)
        else {
            return parse_error_state(source);
        };
        if had_explicit_port
            && parsed_relay_port != RUSTDESK_DEFAULT_RELAY_PORT
            && server_port.checked_add(1) != Some(parsed_relay_port)
        {
            return ambiguous_state(source);
        }
        Some(parsed_relay_host)
    } else {
        None
    };

    ObservedRustDeskState {
        status: RustDeskObservationStatus::Configured,
        server_host: Some(server_host),
        server_port: Some(server_port),
        relay_host,
        public_key: Some(key_str.to_owned()),
        config_source: Some(source),
        client_id: None,
        service_version: None,
        service_state: None,
        client_id_problem: None,
    }
}

/// Combines observations from multiple RustDesk configuration file paths (`PR-190.5`).
///
/// Ignores **strictly** absent files ([`RustDeskObservationStatus::NotInstalled`]). Any existing file —
/// including a 0-byte or unconfigured file ([`RustDeskObservationStatus::Unconfigured`]) — participates in
/// the merge and forces [`RustDeskObservationStatus::Ambiguous`] against any `Configured` file.
///
/// It says nothing about the ID or the service: neither comes from a file (`PR-310`).
#[must_use]
pub fn merge_rustdesk_observations(observations: &[ObservedRustDeskState]) -> ObservedRustDeskState {
    let present: Vec<&ObservedRustDeskState> =
        observations.iter().filter(|obs| obs.status != RustDeskObservationStatus::NotInstalled).collect();
    if present.is_empty() {
        return ObservedRustDeskState::not_installed();
    }

    let any_configured = present.iter().any(|o| o.status == RustDeskObservationStatus::Configured);
    if any_configured {
        let all_configured = present.iter().all(|o| o.status == RustDeskObservationStatus::Configured);
        if all_configured {
            let first = present[0];
            let all_identical = present.iter().all(|o| {
                o.server_host == first.server_host
                    && o.server_port == first.server_port
                    && o.relay_host == first.relay_host
                    && o.public_key == first.public_key
            });
            if all_identical {
                return ObservedRustDeskState {
                    status: RustDeskObservationStatus::Configured,
                    server_host: first.server_host.clone(),
                    server_port: first.server_port,
                    relay_host: first.relay_host.clone(),
                    public_key: first.public_key.clone(),
                    config_source: if present.len() == 1 {
                        first.config_source
                    } else {
                        Some(RustDeskConfigSource::MultipleConsistent)
                    },
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                };
            }
        }
        return ObservedRustDeskState::bare(RustDeskObservationStatus::Ambiguous, Some(RustDeskConfigSource::Unknown));
    }

    // Zero Configured entries: strict deterministic precedence Ambiguous > ParseError > Unreadable > Unconfigured > Unavailable.
    let rank = |status: RustDeskObservationStatus| -> u8 {
        match status {
            RustDeskObservationStatus::Ambiguous => 5,
            RustDeskObservationStatus::ParseError => 4,
            RustDeskObservationStatus::Unreadable => 3,
            RustDeskObservationStatus::Unconfigured => 2,
            RustDeskObservationStatus::Unavailable => 1,
            RustDeskObservationStatus::NotInstalled | RustDeskObservationStatus::Configured => 0,
        }
    };
    let winner = present.iter().copied().max_by_key(|o| rank(o.status)).unwrap_or(present[0]);
    let status = winner.status;
    let config_source = if status == RustDeskObservationStatus::Unavailable {
        None
    } else if present.len() == 1 {
        present[0].config_source
    } else {
        Some(RustDeskConfigSource::Unknown)
    };
    ObservedRustDeskState::bare(status, config_source)
}

// ---------------------------------------------------------------------------------------------------------
// Internal Value helpers
// ---------------------------------------------------------------------------------------------------------

fn take_required_str(members: &mut BTreeMap<String, Value>, key: &str) -> Result<String, DecodeError> {
    match members.remove(key) {
        Some(Value::Str(s)) => Ok(s),
        _ => Err(DecodeError::Invalid),
    }
}

fn take_optional_str(members: &mut BTreeMap<String, Value>, key: &str) -> Result<Option<String>, DecodeError> {
    match members.remove(key) {
        None => Ok(None),
        Some(Value::Str(s)) => Ok(Some(s)),
        // Refuse explicit null for known optional members (PR-121, PR-188, PR-189).
        Some(_) => Err(DecodeError::Invalid),
    }
}

fn take_required_u64(members: &mut BTreeMap<String, Value>, key: &str) -> Result<u64, DecodeError> {
    match members.remove(key) {
        Some(Value::Int(n)) if n >= 0 => Ok(n.unsigned_abs()),
        _ => Err(DecodeError::Invalid),
    }
}

fn parse_observation_status(value: &str) -> Option<ObservationStatus> {
    match value {
        "ok" => Some(ObservationStatus::Ok),
        "partial" => Some(ObservationStatus::Partial),
        "not_applicable" => Some(ObservationStatus::NotApplicable),
        "access_denied" => Some(ObservationStatus::AccessDenied),
        "unavailable" => Some(ObservationStatus::Unavailable),
        _ => None,
    }
}

const fn observation_status_str(status: ObservationStatus) -> &'static str {
    match status {
        ObservationStatus::Ok => "ok",
        ObservationStatus::Partial => "partial",
        ObservationStatus::NotApplicable => "not_applicable",
        ObservationStatus::AccessDenied => "access_denied",
        ObservationStatus::Unavailable => "unavailable",
    }
}

fn parse_time_source(value: &str) -> Option<InventoryTimeSource> {
    match value {
        "server_estimate" => Some(InventoryTimeSource::ServerEstimate),
        "device_wall_clock" => Some(InventoryTimeSource::DeviceWallClock),
        _ => None,
    }
}

const fn time_source_str(source: InventoryTimeSource) -> &'static str {
    match source {
        InventoryTimeSource::ServerEstimate => "server_estimate",
        InventoryTimeSource::DeviceWallClock => "device_wall_clock",
    }
}
