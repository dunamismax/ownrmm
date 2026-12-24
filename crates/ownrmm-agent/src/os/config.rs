//! Strict agent service configuration parser and canonical encoder (`TM-39`, `PR-1`, `PR-3`, `PR-4`).
//!
//! Reads and writes `config.json` through `ownrmm_proto::json` (the workspace's single strict JSON parser,
//! `AGENTS.md` section 8). Never stores an enrollment token or device private key (`PR-8`, `D-11`).

use std::collections::BTreeMap;
use std::fmt;
#[cfg(feature = "dev-ca")]
use std::net::SocketAddr;
#[cfg(feature = "dev-ca")]
use std::path::PathBuf;

use ownrmm_agent_core::tls::TlsPinSet;
use ownrmm_agent_core::transport::{AgentOrigin, HttpProxy};
use ownrmm_agent_core::trust::TrustText;
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::json::{self, Value};

/// Maximum accepted size of `config.json` (`16 KiB`).
pub const MAX_CONFIG_BYTES: usize = 16 * 1024;

/// Supported `config.json` format version.
const CONFIG_FORMAT_VERSION: i64 = 1;

/// Validated service configuration persisted in `%ProgramData%\OwnRMM\config.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceConfig {
    /// Agent endpoint origin (`PR-1`).
    pub origin: AgentOrigin,
    /// Optional 0..=4 SPKI SHA-256 pins (`PR-4`).
    pub pins: TlsPinSet,
    /// Optional unauthenticated HTTP `CONNECT` proxy (`PR-3`).
    pub proxy: Option<HttpProxy>,
    /// What was said about signed-script mode when the agent was installed (`SI-9`, `SI-59`). An agent that does not know
    /// this member refuses the whole configuration, and so does not run unsigned scripts on a PC that is in the mode.
    pub trust: TrustText,
    /// Optional development CA path (compiled only with `dev-ca`; never in release builds, `PR-3`).
    #[cfg(feature = "dev-ca")]
    pub dev_ca_path: Option<PathBuf>,
    /// Optional loopback connect override (compiled only with `dev-ca`; never in release builds).
    #[cfg(feature = "dev-ca")]
    pub connect_addr: Option<SocketAddr>,
}

/// Failure parsing or encoding [`ServiceConfig`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigError {
    /// Configuration file exceeded [`MAX_CONFIG_BYTES`].
    TooLarge,
    /// Configuration bytes are not valid strict JSON (`ownrmm_proto::json`).
    InvalidJson,
    /// Unsupported or missing `format` field.
    UnsupportedFormat,
    /// Unknown or disallowed member name (including `dev-ca`-only keys in release builds).
    UnknownField(String),
    /// A required field is missing or invalid.
    InvalidField {
        /// Field name.
        field: &'static str,
        /// Fixed diagnostic reason (never echoes secret values).
        reason: &'static str,
    },
}

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge => write!(f, "config file exceeds {MAX_CONFIG_BYTES} bytes"),
            Self::InvalidJson => f.write_str("config file is not valid strict JSON"),
            Self::UnsupportedFormat => f.write_str("unsupported config format version"),
            Self::UnknownField(name) => write!(f, "unknown or disallowed config field: {name}"),
            Self::InvalidField { field, reason } => write!(f, "invalid config field `{field}`: {reason}"),
        }
    }
}

impl std::error::Error for ConfigError {}

impl ServiceConfig {
    /// Parses `raw` bytes as a strict `config.json` document.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `raw` exceeds [`MAX_CONFIG_BYTES`], fails strict JSON parsing, contains
    /// unknown fields, or fails any field constraint.
    pub fn parse_bytes(raw: &[u8]) -> Result<Self, ConfigError> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        let value = json::parse(raw, MAX_CONFIG_BYTES).map_err(|_| ConfigError::InvalidJson)?;
        let Value::Object(members) = value else {
            return Err(ConfigError::InvalidJson);
        };

        // Refuse unknown fields explicitly so typos or release-disallowed dev-ca keys fail closed.
        for key in members.keys() {
            let allowed = match key.as_str() {
                "format" | "origin_host" | "pins" | "proxy" | "trust" | "allow_unsigned_scripts" => true,
                #[cfg(feature = "dev-ca")]
                "origin_port" | "dev_ca_path" | "connect_addr" => true,
                _ => false,
            };
            if !allowed {
                return Err(ConfigError::UnknownField(key.clone()));
            }
        }

        match members.get("format") {
            Some(Value::Int(v)) if *v == CONFIG_FORMAT_VERSION => {}
            _ => return Err(ConfigError::UnsupportedFormat),
        }

        let origin_host = match members.get("origin_host") {
            Some(Value::Str(host)) => host.as_str(),
            _ => return Err(ConfigError::InvalidField { field: "origin_host", reason: "must be a hostname string" }),
        };

        #[cfg(feature = "dev-ca")]
        let origin_port: Option<u16> = match members.get("origin_port") {
            None | Some(Value::Null) => None,
            Some(Value::Int(p)) if (1..=65_535).contains(p) => Some(
                u16::try_from(*p)
                    .map_err(|_| ConfigError::InvalidField { field: "origin_port", reason: "port out of range" })?,
            ),
            _ => return Err(ConfigError::InvalidField { field: "origin_port", reason: "must be 1..=65535" }),
        };

        #[cfg(feature = "dev-ca")]
        let origin = match origin_port {
            Some(port) => AgentOrigin::with_port(origin_host, port),
            None => AgentOrigin::new(origin_host),
        }
        .map_err(|_| ConfigError::InvalidField { field: "origin_host", reason: "invalid agent origin" })?;

        #[cfg(not(feature = "dev-ca"))]
        let origin = AgentOrigin::new(origin_host)
            .map_err(|_| ConfigError::InvalidField { field: "origin_host", reason: "invalid agent origin" })?;

        let mut pin_list = Vec::new();
        if let Some(val) = members.get("pins") {
            let Value::Array(items) = val else {
                return Err(ConfigError::InvalidField { field: "pins", reason: "must be an array of hex strings" });
            };
            if items.len() > 4 {
                return Err(ConfigError::InvalidField { field: "pins", reason: "at most 4 pins are allowed" });
            }
            for item in items {
                let Value::Str(hex) = item else {
                    return Err(ConfigError::InvalidField { field: "pins", reason: "each pin must be a string" });
                };
                let pin = Sha256Hex::parse(hex).map_err(|_| ConfigError::InvalidField {
                    field: "pins",
                    reason: "each pin must be 64 lowercase hex characters",
                })?;
                pin_list.push(pin);
            }
        }
        let pins = TlsPinSet::new(pin_list)
            .map_err(|_| ConfigError::InvalidField { field: "pins", reason: "invalid or duplicate pin set" })?;

        let proxy = match members.get("proxy") {
            None | Some(Value::Null) => None,
            Some(Value::Str(spec)) => {
                let (host, port_s) = spec.rsplit_once(':').ok_or(ConfigError::InvalidField {
                    field: "proxy",
                    reason: "must be formatted as <host>:<port>",
                })?;
                let port: u16 = port_s.parse().map_err(|_| ConfigError::InvalidField {
                    field: "proxy",
                    reason: "port must be a valid TCP port",
                })?;
                let parsed = HttpProxy::new(host, port)
                    .map_err(|_| ConfigError::InvalidField { field: "proxy", reason: "invalid proxy host or port" })?;
                Some(parsed)
            }
            _ => return Err(ConfigError::InvalidField { field: "proxy", reason: "must be a string or null" }),
        };

        // A trust text is never refused here: that one is there says that the PC is in the mode, and what it says is judged
        // where it is used. With both, the stricter one counts.
        let trust = match (members.get("trust"), members.get("allow_unsigned_scripts")) {
            (Some(Value::Str(line)), _) => TrustText::Line(line.clone()),
            (Some(_), _) => TrustText::Line(String::new()),
            (None, Some(Value::Bool(true))) => TrustText::Unsigned,
            (None, _) => TrustText::Absent,
        };

        #[cfg(feature = "dev-ca")]
        let dev_ca_path = match members.get("dev_ca_path") {
            None | Some(Value::Null) => None,
            Some(Value::Str(path)) if !path.is_empty() => Some(PathBuf::from(path)),
            _ => return Err(ConfigError::InvalidField { field: "dev_ca_path", reason: "must be a non-empty path" }),
        };

        #[cfg(feature = "dev-ca")]
        let connect_addr = match members.get("connect_addr") {
            None | Some(Value::Null) => None,
            Some(Value::Str(spec)) => {
                let addr: SocketAddr = spec.parse().map_err(|_| ConfigError::InvalidField {
                    field: "connect_addr",
                    reason: "must be a valid <ip>:<port>",
                })?;
                if !addr.ip().is_loopback() {
                    return Err(ConfigError::InvalidField {
                        field: "connect_addr",
                        reason: "must be a loopback address",
                    });
                }
                Some(addr)
            }
            _ => return Err(ConfigError::InvalidField { field: "connect_addr", reason: "must be a string or null" }),
        };

        Ok(Self {
            origin,
            pins,
            proxy,
            trust,
            #[cfg(feature = "dev-ca")]
            dev_ca_path,
            #[cfg(feature = "dev-ca")]
            connect_addr,
        })
    }

    /// Encodes this configuration as canonical JSON bytes.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError::TooLarge`] if the encoded document exceeds [`MAX_CONFIG_BYTES`].
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, ConfigError> {
        let mut obj = BTreeMap::new();
        obj.insert("format".to_owned(), Value::Int(CONFIG_FORMAT_VERSION));
        obj.insert("origin_host".to_owned(), Value::Str(self.origin.host().to_owned()));
        if !self.pins.is_empty() {
            let pin_vals = self.pins.as_slice().iter().map(|p| Value::Str(p.to_string())).collect();
            obj.insert("pins".to_owned(), Value::Array(pin_vals));
        }
        if let Some(proxy) = &self.proxy {
            obj.insert("proxy".to_owned(), Value::Str(format!("{}:{}", proxy.host(), proxy.port())));
        }
        match &self.trust {
            TrustText::Absent => {}
            TrustText::Unsigned => {
                obj.insert("allow_unsigned_scripts".to_owned(), Value::Bool(true));
            }
            TrustText::Line(line) => {
                obj.insert("trust".to_owned(), Value::Str(line.clone()));
            }
        }
        #[cfg(feature = "dev-ca")]
        {
            if self.origin.port() != 443 {
                obj.insert("origin_port".to_owned(), Value::Int(i64::from(self.origin.port())));
            }
            if let Some(ca_path) = &self.dev_ca_path {
                let Some(text) = ca_path.to_str() else {
                    return Err(ConfigError::InvalidField { field: "dev_ca_path", reason: "must be valid UTF-8" });
                };
                obj.insert("dev_ca_path".to_owned(), Value::Str(text.to_owned()));
            }
            if let Some(addr) = self.connect_addr {
                obj.insert("connect_addr".to_owned(), Value::Str(addr.to_string()));
            }
        }
        let bytes = json::to_canonical(&Value::Object(obj));
        if bytes.len() > MAX_CONFIG_BYTES {
            return Err(ConfigError::TooLarge);
        }
        Ok(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn config_round_trips_canonical_json() {
        let pin = Sha256Hex::parse("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef").unwrap();
        let cfg = ServiceConfig {
            origin: AgentOrigin::new("agent.example.test").unwrap(),
            pins: TlsPinSet::new(vec![pin]).unwrap(),
            proxy: Some(HttpProxy::new("127.0.0.1", 8080).unwrap()),
            trust: TrustText::Line("ownrmm-trust-v1.x".to_owned()),
            #[cfg(feature = "dev-ca")]
            dev_ca_path: None,
            #[cfg(feature = "dev-ca")]
            connect_addr: None,
        };
        let raw = cfg.to_canonical_bytes().unwrap();
        let parsed = ServiceConfig::parse_bytes(&raw).unwrap();
        assert_eq!(parsed, cfg);
    }

    #[test]
    fn si_9_a_doubt_about_the_trust_text_counts_as_one_that_is_there() {
        let read = |members: &str| {
            let raw = format!(r#"{{"format":1,"origin_host":"agent.example.test"{members}}}"#);
            ServiceConfig::parse_bytes(raw.as_bytes()).unwrap().trust
        };
        assert_eq!(read(""), TrustText::Absent);
        assert_eq!(read(r#","allow_unsigned_scripts":true"#), TrustText::Unsigned);
        assert_eq!(read(r#","allow_unsigned_scripts":false"#), TrustText::Absent);
        assert_eq!(read(r#","allow_unsigned_scripts":true,"trust":"x""#), TrustText::Line("x".to_owned()));
        assert_eq!(read(r#","trust":null"#), TrustText::Line(String::new()));
    }

    #[test]
    fn config_rejects_unknown_fields_tokens_and_bad_format() {
        // Must never accept enrollment_token inside config.json (PR-8, PR-133).
        let with_token = br#"{"format":1,"origin_host":"agent.example.test","enrollment_token":"secret"}"#;
        assert!(matches!(ServiceConfig::parse_bytes(with_token), Err(ConfigError::UnknownField(_))));

        // Reject unsupported format version.
        let bad_fmt = br#"{"format":2,"origin_host":"agent.example.test"}"#;
        assert_eq!(ServiceConfig::parse_bytes(bad_fmt), Err(ConfigError::UnsupportedFormat));

        // Reject duplicate keys (strict parser).
        let dup = br#"{"format":1,"origin_host":"agent.example.test","origin_host":"other.test"}"#;
        assert_eq!(ServiceConfig::parse_bytes(dup), Err(ConfigError::InvalidJson));

        // Reject uppercase origin.
        let upper = br#"{"format":1,"origin_host":"AGENT.EXAMPLE.TEST"}"#;
        assert!(matches!(
            ServiceConfig::parse_bytes(upper),
            Err(ConfigError::InvalidField { field: "origin_host", .. })
        ));

        // Reject oversized config.
        let huge = vec![b' '; MAX_CONFIG_BYTES + 1];
        assert_eq!(ServiceConfig::parse_bytes(&huge), Err(ConfigError::TooLarge));
    }

    #[cfg(not(feature = "dev-ca"))]
    #[test]
    fn pr_1_pr_3_release_config_rejects_dev_ca_fields() {
        for raw in [
            br#"{"format":1,"origin_host":"agent.example.test","origin_port":8443}"#.as_slice(),
            br#"{"format":1,"origin_host":"agent.example.test","dev_ca_path":"C:\\ca.der"}"#.as_slice(),
            br#"{"format":1,"origin_host":"agent.example.test","connect_addr":"127.0.0.1:8443"}"#.as_slice(),
        ] {
            assert!(matches!(ServiceConfig::parse_bytes(raw), Err(ConfigError::UnknownField(_))));
        }
    }
}
