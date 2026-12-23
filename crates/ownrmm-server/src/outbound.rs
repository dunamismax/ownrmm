//! SSRF-hardened outbound destination validation, checked TCP/TLS dialer, and constrained HTTP/1.1 client
//! (`P2.6d`; `docs/spec/alerting.md`, `AL-22` to `AL-28`; `docs/spec/threat-model.md`, `TM-34`, `TM-38`).
//!
//! Every operator-configured outbound network call — both synchronous test-sends and asynchronous real
//! deliveries (webhooks and the other alert channels of `P2.6e`; after 1.0 also Backblaze B2 checks in
//! `P11.5` and OIDC discovery/JWKS/token requests in `P5.4`) — goes through [`OutboundClient`].
//!
//! Security guarantees:
//! - Strictly validates URL length, scheme (`https` only), zero userinfo/credentials (`@`), canonical host
//!   syntax (blocking mixed-base/octal/hex/decimal `inet_aton` forms and local/internal DNS suffixes), and
//!   explicit port allowlists (`AL-23`).
//! - Blocks every private, loopback, link-local, cloud-metadata, RFC 1918, CGNAT/tailnet (`100.64.0.0/10`),
//!   ULA (`fc00::/7`), IPv4-mapped IPv6 (`::ffff:0:0/96`), NAT64, 6to4, Teredo, documentation, benchmarking,
//!   multicast, broadcast, and reserved address (`AL-24`, `TM-38`).
//! - Resolves DNS freshly per attempt, validates **every** returned A and AAAA address fail-closed before
//!   opening any socket, and connects directly to the checked [`SocketAddr`] (defeating DNS rebinding, `AL-25`).
//! - Refuses all HTTP `3xx` redirects fail-closed before reading any body (`AL-26.1`), ignores every proxy
//!   environment variable (`HTTP_PROXY`/`HTTPS_PROXY`/`ALL_PROXY`/`NO_PROXY`, `AL-26.2`), sends zero ambient
//!   credentials or cookies (`AL-26.3`), verifies TLS 1.2/1.3 strictly against compiled-in `webpki-roots`
//!   using server `Wall` time (`AL-27.1`), and enforces strict timeouts and request/response byte ceilings
//!   (`AL-27.2`, `AL-27.3`).
//! - Every error uses a closed fixed vocabulary containing zero URLs, hosts, IPs, headers, bodies, secrets,
//!   or proxy settings (`AL-28`).

use std::collections::HashSet;
use std::fmt;
use std::future::Future;
use std::io;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::pin::Pin;
use std::sync::Arc;
use std::time::Duration;

use ownrmm_proto::limits::KIB;
use rustls::pki_types::{IpAddr as PkiIpAddr, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{ClientConfig, ClientConnection, RootCertStore};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::time::Instant;

use crate::entropy::Wall;

/// Maximum URL length accepted for outbound HTTP destinations (`AL-23.1`).
pub const OUTBOUND_URL_MAX_BYTES: usize = 2_048;

/// Maximum DNS hostname length (`RFC 1035`, `AL-23.4`).
pub const OUTBOUND_HOST_MAX_BYTES: usize = 253;

/// Default HTTPS destination port allowlist (`AL-23.5`).
pub const DEFAULT_OUTBOUND_HTTPS_PORTS: &[u16] = &[443, 8443];

/// Default DNS resolution timeout (`AL-25.1`, `AL-27.2`).
pub const DEFAULT_OUTBOUND_DNS_TIMEOUT: Duration = Duration::from_secs(5);

/// Maximum DNS addresses accepted from a single lookup before failing closed (`AL-25.1`).
pub const DEFAULT_OUTBOUND_DNS_MAX_ADDRESSES: usize = 64;

/// Maximum validated `SocketAddr` connect attempts per request (`AL-25.3`).
pub const DEFAULT_OUTBOUND_MAX_CONNECT_ATTEMPTS: usize = 3;

/// Default TCP connect timeout per validated address (`AL-27.2`).
pub const DEFAULT_OUTBOUND_CONNECT_TIMEOUT: Duration = Duration::from_secs(5);

/// Default TLS handshake timeout (`AL-27.2`).
pub const DEFAULT_OUTBOUND_TLS_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default per-read timeout for response headers and body (`AL-27.2`).
pub const DEFAULT_OUTBOUND_READ_TIMEOUT: Duration = Duration::from_secs(10);

/// Default hard end-to-end total request timeout (`AL-27.2`).
pub const DEFAULT_OUTBOUND_TOTAL_TIMEOUT: Duration = Duration::from_secs(15);

/// Default outbound request body byte ceiling (`64 KiB`, `AL-27.3`).
pub const DEFAULT_OUTBOUND_REQUEST_BODY_MAX: usize = 64 * KIB;

/// Default outbound response headers byte ceiling (`16 KiB`, `AL-27.3`).
pub const DEFAULT_OUTBOUND_RESPONSE_HEADERS_MAX: usize = 16 * KIB;

/// Default outbound response body byte ceiling (`64 KiB`, `AL-27.3`).
pub const DEFAULT_OUTBOUND_RESPONSE_BODY_MAX: usize = 64 * KIB;

/// Hard upper bound for per-request response body overrides (`512 KiB`, `AL-27.3` for `P11.5`/`P5.4`).
pub const OUTBOUND_RESPONSE_BODY_HARD_MAX: usize = 512 * KIB;

/// Extra raw wire-byte allowance above the decoded body limit for chunked framing and trailers (`AL-27.3`).
const CHUNKED_WIRE_OVERHEAD_MAX: usize = 16 * KIB;

/// Maximum `1xx` informational responses skipped before failing closed (`AL-27.3`).
const MAX_INFORMATIONAL_RESPONSES: usize = 2;

/// Maximum caller-supplied HTTP headers (`AL-26.3`).
const MAX_CALLER_HEADERS: usize = 32;

/// Maximum length of a single caller-supplied header name (`AL-26.3`).
const MAX_CALLER_HEADER_NAME_BYTES: usize = 128;

/// Maximum length of a single caller-supplied header value (`AL-26.3`).
const MAX_CALLER_HEADER_VALUE_BYTES: usize = 4 * KIB;

/// Maximum total byte size of all caller-supplied headers (`AL-26.3`).
const MAX_CALLER_HEADERS_TOTAL_BYTES: usize = 16 * KIB;

/// Fixed User-Agent sent on outbound HTTP requests (`AL-30.2`).
pub const OUTBOUND_USER_AGENT: &str = "ownrmm-server/1";

/// Reserved local/internal DNS suffixes refused before resolution (`AL-23.4`).
const BLOCKED_DNS_SUFFIXES: &[&str] = &[".localhost", ".local", ".localdomain", ".internal", ".home.arpa", ".arpa"];

/// Caller header names forbidden case-insensitively (`AL-26.3`).
const FORBIDDEN_CALLER_HEADERS: &[&str] = &[
    "host",
    "connection",
    "keep-alive",
    "content-length",
    "transfer-encoding",
    "proxy-authorization",
    "proxy-connection",
    "te",
    "trailer",
    "upgrade",
    "expect",
];

/// Closed fixed-vocabulary error classification for outbound transport (`AL-28`, `AL-29.4`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum OutboundErrorKind {
    /// Malformed URL, disallowed scheme, invalid host syntax, or invalid caller header.
    InvalidDestination,
    /// URL authority carried `@` userinfo / credentials (`TM-34`, `AL-23.3`).
    CredentialsInUrl,
    /// Destination port, hostname suffix, or resolved IP address is blocked (`TM-38`, `AL-24`).
    DestinationBlocked,
    /// DNS resolution timed out, returned an error, or returned zero addresses.
    DnsFailed,
    /// TCP connection refused, reset, or unreachable.
    ConnectFailed,
    /// TCP connection timed out.
    ConnectTimeout,
    /// TLS certificate chain, trust anchor, expiry, or hostname/IP SAN verification failed.
    TlsCertificateInvalid,
    /// Non-certificate TLS handshake failure (EOF, reset, protocol alert).
    TlsHandshakeFailed,
    /// Outbound request body exceeded `outbound_request_body_max` (rejected before DNS/connect).
    RequestPayloadTooLarge,
    /// Writing the HTTP request to the TLS stream failed.
    RequestWriteFailed,
    /// Reading response headers or body exceeded `outbound_read_timeout`.
    ReadTimeout,
    /// End-to-end request exceeded `outbound_total_timeout`.
    TotalTimeout,
    /// Receiver responded with an HTTP `3xx` redirect, which is refused fail-closed (`AL-26.1`).
    RedirectRefused,
    /// Receiver response headers exceeded `outbound_response_headers_max`.
    ResponseHeadersTooLarge,
    /// Receiver response body (or declared `Content-Length` / chunked framing) exceeded ceiling.
    ResponsePayloadTooLarge,
    /// Malformed HTTP response, conflicting framing headers, or unexpected `1xx` response.
    HttpProtocolError,
    /// Receiver returned HTTP `408 Request Timeout`.
    HttpTimeout,
    /// Receiver returned HTTP `429 Too Many Requests`.
    HttpRateLimited,
    /// Receiver returned non-retryable HTTP `4xx` (`400..=499` other than `408`/`429`).
    HttpClientError,
    /// Receiver returned HTTP `5xx` (`500..=599`).
    HttpServerError,
    /// SMTP server did not advertise `STARTTLS` or permanently rejected `STARTTLS` (`AL-41.3`, `AL-41.5`).
    SmtpStarttlsUnavailable,
    /// SMTP authentication failed or no supported mechanism (`PLAIN`/`LOGIN`) was advertised (`AL-41.3`, `AL-41.5`).
    SmtpAuthFailed,
    /// SMTP server returned a transient `4xx` negative completion reply (`AL-41.5`, retryable).
    SmtpTransientError,
    /// SMTP server returned a permanent `5xx` negative completion reply (`AL-41.5`).
    SmtpPermanentError,
    /// SMTP server returned a malformed, oversized, or unexpected protocol response (`AL-41.3`, `AL-41.5`).
    SmtpProtocolError,
}

impl OutboundErrorKind {
    /// Fixed database/diagnostic error code (`^[a-z][a-z0-9_]{0,63}$`, `AL-28`, `AL-29.4`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::InvalidDestination => "invalid_destination",
            Self::CredentialsInUrl => "credentials_in_url",
            Self::DestinationBlocked => "destination_blocked",
            Self::DnsFailed => "dns_failed",
            Self::ConnectFailed => "connect_failed",
            Self::ConnectTimeout => "connect_timeout",
            Self::TlsCertificateInvalid => "tls_certificate_invalid",
            Self::TlsHandshakeFailed => "tls_handshake_failed",
            Self::RequestPayloadTooLarge => "request_payload_too_large",
            Self::RequestWriteFailed => "request_write_failed",
            Self::ReadTimeout => "read_timeout",
            Self::TotalTimeout => "total_timeout",
            Self::RedirectRefused => "redirect_refused",
            Self::ResponseHeadersTooLarge => "response_headers_too_large",
            Self::ResponsePayloadTooLarge => "response_payload_too_large",
            Self::HttpProtocolError => "http_protocol_error",
            Self::HttpTimeout => "http_timeout",
            Self::HttpRateLimited => "http_rate_limited",
            Self::HttpClientError => "http_client_error",
            Self::HttpServerError => "http_server_error",
            Self::SmtpStarttlsUnavailable => "smtp_starttls_unavailable",
            Self::SmtpAuthFailed => "smtp_auth_failed",
            Self::SmtpTransientError => "smtp_transient_error",
            Self::SmtpPermanentError => "smtp_permanent_error",
            Self::SmtpProtocolError => "smtp_protocol_error",
        }
    }

    /// Static redacted operator-safe summary (`AL-28`).
    #[must_use]
    pub const fn summary(self) -> &'static str {
        match self {
            Self::InvalidDestination => "outbound destination is invalid",
            Self::CredentialsInUrl => "credentials in outbound destination URL are not allowed",
            Self::DestinationBlocked => "outbound destination is blocked by network policy",
            Self::DnsFailed => "outbound destination name resolution failed",
            Self::ConnectFailed => "outbound connection failed",
            Self::ConnectTimeout => "outbound connection timed out",
            Self::TlsCertificateInvalid => "outbound TLS certificate verification failed",
            Self::TlsHandshakeFailed => "outbound TLS handshake failed",
            Self::RequestPayloadTooLarge => "outbound request payload exceeds size limit",
            Self::RequestWriteFailed => "outbound request write failed",
            Self::ReadTimeout => "outbound response read timed out",
            Self::TotalTimeout => "outbound request exceeded total timeout",
            Self::RedirectRefused => "outbound HTTP redirects are not allowed",
            Self::ResponseHeadersTooLarge => "outbound response headers exceed size limit",
            Self::ResponsePayloadTooLarge => "outbound response payload exceeds size limit",
            Self::HttpProtocolError => "outbound endpoint returned an invalid HTTP response",
            Self::HttpTimeout => "outbound endpoint returned HTTP 408 timeout",
            Self::HttpRateLimited => "outbound endpoint returned HTTP 429 rate limit",
            Self::HttpClientError => "outbound endpoint rejected the request",
            Self::HttpServerError => "outbound endpoint returned a server error",
            Self::SmtpStarttlsUnavailable => "SMTP server does not support STARTTLS",
            Self::SmtpAuthFailed => "SMTP authentication failed",
            Self::SmtpTransientError => "SMTP server returned a temporary error",
            Self::SmtpPermanentError => "SMTP server rejected the message",
            Self::SmtpProtocolError => "SMTP server returned an invalid protocol response",
        }
    }

    /// Whether this failure is transient and eligible for bounded retry (`AL-29.4`).
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        matches!(
            self,
            Self::DnsFailed
                | Self::ConnectFailed
                | Self::ConnectTimeout
                | Self::TlsHandshakeFailed
                | Self::RequestWriteFailed
                | Self::ReadTimeout
                | Self::TotalTimeout
                | Self::HttpTimeout
                | Self::HttpRateLimited
                | Self::HttpServerError
                | Self::SmtpTransientError
        )
    }
}

/// Strictly redacted outbound transport error (`AL-28`).
///
/// Holds zero strings from URLs, hosts, IP addresses, headers, bodies, secrets, or proxy settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundError {
    /// Closed fixed error classification.
    pub kind: OutboundErrorKind,
    /// Optional HTTP status code returned by the remote endpoint.
    pub http_status: Option<u16>,
    /// Optional `Retry-After` delay (ms) parsed strictly from an HTTP `429` response.
    pub retry_after_ms: Option<u64>,
}

impl OutboundError {
    /// Creates an error with no HTTP status.
    #[must_use]
    pub const fn of(kind: OutboundErrorKind) -> Self {
        Self { kind, http_status: None, retry_after_ms: None }
    }

    /// Creates an error with an HTTP status code.
    #[must_use]
    pub const fn with_status(kind: OutboundErrorKind, status: u16) -> Self {
        Self { kind, http_status: Some(status), retry_after_ms: None }
    }

    /// Fixed error code (`AL-28`).
    #[must_use]
    pub const fn code(self) -> &'static str {
        self.kind.code()
    }

    /// Static redacted diagnostic summary (`AL-28`).
    #[must_use]
    pub const fn summary(self) -> &'static str {
        self.kind.summary()
    }

    /// Whether this error is transient (`AL-29.4`).
    #[must_use]
    pub const fn is_retryable(self) -> bool {
        self.kind.is_retryable()
    }
}

impl fmt::Display for OutboundError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.http_status {
            Some(status) => write!(f, "{} (HTTP {status})", self.kind.summary()),
            None => f.write_str(self.kind.summary()),
        }
    }
}

impl std::error::Error for OutboundError {}

/// Outbound HTTP method (`AL-22`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OutboundMethod {
    /// `GET` (no request body).
    Get,
    /// `POST`.
    Post,
}

impl OutboundMethod {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Get => "GET",
            Self::Post => "POST",
        }
    }
}

/// One validated caller-supplied HTTP header (`AL-26.3`, `AL-28`, `PR-144`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundHeader {
    name: String,
    value: String,
    secret: bool,
}

impl OutboundHeader {
    /// Constructs a non-secret header (e.g., `Content-Type`).
    #[must_use]
    pub fn plain(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: name.into(), value: value.into(), secret: false }
    }

    /// Constructs a secret header whose value is redacted in `Debug` (`PR-144`, `AL-28`).
    #[must_use]
    pub fn secret(name: impl Into<String>, value: impl Into<String>) -> Self {
        Self { name: name.into(), value: value.into(), secret: true }
    }

    /// Header name.
    #[must_use]
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Header value.
    #[must_use]
    pub fn value(&self) -> &str {
        &self.value
    }
}

impl Drop for OutboundHeader {
    fn drop(&mut self) {
        if self.secret {
            let mut bytes = std::mem::take(&mut self.value).into_bytes();
            bytes.fill(0);
        }
    }
}

impl fmt::Debug for OutboundHeader {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.secret {
            f.debug_struct("OutboundHeader")
                .field("name", &self.name)
                .field("value", &format!("<redacted {} B>", self.value.len()))
                .finish()
        } else {
            f.debug_struct("OutboundHeader").field("name", &self.name).field("value", &self.value).finish()
        }
    }
}

/// Validated outbound request (`AL-22`, `AL-26`, `AL-27`).
#[derive(Clone)]
pub struct OutboundHttpRequest {
    /// HTTP method (`GET` or `POST`).
    pub method: OutboundMethod,
    /// Raw destination URL (validated by [`parse_https_url`]).
    pub url: String,
    /// Explicit caller headers (validated by `AL-26.3`; secret headers redact in `Debug`).
    pub headers: Vec<OutboundHeader>,
    /// Request body bytes (checked against `outbound_request_body_max` before DNS/connect).
    pub body: Vec<u8>,
    /// Optional per-request response body ceiling override (clamped to [`OUTBOUND_RESPONSE_BODY_HARD_MAX`]).
    pub max_response_body_bytes: Option<usize>,
}

impl Drop for OutboundHttpRequest {
    fn drop(&mut self) {
        // Zeroize destination URL (may hold bearer webhook tokens, `AL-37.2`, `TM-34`) and request body
        // (may hold channel credentials such as Pushover `token`/`user`, `AL-40.2`, `TM-34`).
        let mut bytes = std::mem::take(&mut self.url).into_bytes();
        bytes.fill(0);
        self.body.fill(0);
        self.body.clear();
    }
}

impl fmt::Debug for OutboundHttpRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Never print URL or body in Debug (`AL-28`, `TM-34`).
        f.debug_struct("OutboundHttpRequest")
            .field("method", &self.method)
            .field("url_bytes", &self.url.len())
            .field("headers", &self.headers)
            .field("body_bytes", &self.body.len())
            .field("max_response_body_bytes", &self.max_response_body_bytes)
            .finish()
    }
}

/// Successful HTTP `2xx` outbound response (`AL-27.3`, `AL-29.4`).
#[derive(Clone, PartialEq, Eq)]
pub struct OutboundHttpResponse {
    /// HTTP status code (`200..=299`).
    pub status: u16,
    /// Bounded response body bytes (`<= max_response_body_bytes`).
    pub body: Vec<u8>,
}

impl fmt::Debug for OutboundHttpResponse {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Omit raw body bytes in Debug (`AL-28`).
        f.debug_struct("OutboundHttpResponse")
            .field("status", &self.status)
            .field("body_bytes", &self.body.len())
            .finish()
    }
}

/// Validated target host: either a lowercase multi-label DNS name or an already-allowed literal IP (`AL-23.4`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ValidatedHost {
    /// Lowercase ASCII multi-label DNS hostname (never a local/internal suffix or numeric TLD).
    Dns(String),
    /// Public IPv4 or IPv6 literal that already passed [`check_allowed_ip`].
    Ip(IpAddr),
}

impl ValidatedHost {
    /// Formats the HTTP/1.1 `Host` header value for `port` (`AL-25.4`).
    #[must_use]
    pub fn host_header(&self, port: u16, default_port: u16) -> String {
        match self {
            Self::Dns(name) => {
                if port == default_port {
                    name.clone()
                } else {
                    format!("{name}:{port}")
                }
            }
            Self::Ip(IpAddr::V4(v4)) => {
                if port == default_port {
                    v4.to_string()
                } else {
                    format!("{v4}:{port}")
                }
            }
            Self::Ip(IpAddr::V6(v6)) => {
                if port == default_port {
                    format!("[{v6}]")
                } else {
                    format!("[{v6}]:{port}")
                }
            }
        }
    }

    /// Builds the rustls [`ServerName`] for strict TLS peer verification (`AL-25.4`):
    /// `ServerName::DnsName` for DNS hostnames (sending SNI), `ServerName::IpAddress` for IP literals
    /// (verifying IP SAN with no RFC 6066 SNI extension).
    ///
    /// # Errors
    ///
    /// [`OutboundErrorKind::InvalidDestination`] if the DNS name is rejected by `rustls-pki-types`.
    pub fn tls_server_name(&self) -> Result<ServerName<'static>, OutboundError> {
        match self {
            Self::Dns(name) => {
                ServerName::try_from(name.clone()).map_err(|_| OutboundError::of(OutboundErrorKind::InvalidDestination))
            }
            Self::Ip(IpAddr::V4(v4)) => Ok(ServerName::IpAddress(PkiIpAddr::V4(v4.octets().into()))),
            Self::Ip(IpAddr::V6(v6)) => Ok(ServerName::IpAddress(PkiIpAddr::V6((*v6).into()))),
        }
    }
}

/// Strictly validated HTTPS destination URL (`AL-23`).
#[derive(Clone, PartialEq, Eq)]
pub struct ValidatedHttpsUrl {
    /// Validated destination host.
    pub host: ValidatedHost,
    /// Validated destination port (guaranteed present in `allowed_ports`).
    pub port: u16,
    /// Normalized path and optional query beginning with `/` (visible ASCII only, no `#`).
    pub path_and_query: String,
}

impl Drop for ValidatedHttpsUrl {
    fn drop(&mut self) {
        // Zeroize normalized path/query (may hold bearer webhook tokens, `AL-37.2`, `TM-34`).
        let mut bytes = std::mem::take(&mut self.path_and_query).into_bytes();
        bytes.fill(0);
    }
}

impl fmt::Debug for ValidatedHttpsUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ValidatedHttpsUrl")
            .field("port", &self.port)
            .field("path_len", &self.path_and_query.len())
            .finish_non_exhaustive()
    }
}

/// Checks whether `ip` is permitted by OwnRMM's outbound network policy (`AL-24`, `TM-38`).
///
/// There is no production knob to disable this check. Every IPv4 private, loopback, link-local/metadata,
/// CGNAT/tailnet (`100.64.0.0/10`), multicast, broadcast, documentation, benchmarking, or reserved address
/// is refused; every IPv6 address outside Global Unicast `2000::/3` (including `::`, `::1`, `::ffff:0:0/96`,
/// NAT64, `fc00::/7` ULA/Tailscale, `fe80::/10` link-local, `ff00::/8` multicast) and every excluded prefix
/// inside `2000::/3` (`2001::/23`, `2001:db8::/32`, `2002::/16`, `3fff::/20`) is refused.
///
/// # Errors
///
/// [`OutboundErrorKind::DestinationBlocked`] if `ip` is disallowed.
pub fn check_allowed_ip(ip: IpAddr) -> Result<(), OutboundError> {
    let allowed = match ip {
        IpAddr::V4(v4) => is_allowed_ipv4(v4),
        IpAddr::V6(v6) => is_allowed_ipv6(v6),
    };
    if allowed { Ok(()) } else { Err(OutboundError::of(OutboundErrorKind::DestinationBlocked)) }
}

const fn is_allowed_ipv4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _d] = v4.octets();
    if a == 0 {
        return false; // 0.0.0.0/8 unspecified / this network
    }
    if a == 10 {
        return false; // 10.0.0.0/8 RFC 1918
    }
    if a == 100 && b >= 64 && b <= 127 {
        return false; // 100.64.0.0/10 CGNAT / Tailscale tailnet
    }
    if a == 127 {
        return false; // 127.0.0.0/8 loopback
    }
    if a == 169 && b == 254 {
        return false; // 169.254.0.0/16 link-local & cloud metadata
    }
    if a == 172 && b >= 16 && b <= 31 {
        return false; // 172.16.0.0/12 RFC 1918
    }
    if a == 192 && b == 0 && c == 0 {
        return false; // 192.0.0.0/24 IETF protocol assignments
    }
    if a == 192 && b == 0 && c == 2 {
        return false; // 192.0.2.0/24 TEST-NET-1
    }
    if a == 192 && b == 88 && c == 99 {
        return false; // 192.88.99.0/24 6to4 relay anycast
    }
    if a == 192 && b == 168 {
        return false; // 192.168.0.0/16 RFC 1918
    }
    if a == 198 && (b == 18 || b == 19) {
        return false; // 198.18.0.0/15 benchmarking
    }
    if a == 198 && b == 51 && c == 100 {
        return false; // 198.51.100.0/24 TEST-NET-2
    }
    if a == 203 && b == 0 && c == 113 {
        return false; // 203.0.113.0/24 TEST-NET-3
    }
    if a >= 224 {
        return false; // 224.0.0.0/4 multicast + 240.0.0.0/4 reserved & broadcast 255.255.255.255
    }
    true
}

const fn is_allowed_ipv6(v6: Ipv6Addr) -> bool {
    let segs = v6.segments();
    // Global Unicast allowlist: 2000::/3 (`AL-24.2`).
    // Automatically rejects ::/128, ::1/128, ::ffff:0:0/96, ::ffff:0:0:0/96, ::a.b.c.d,
    // 64:ff9b::/96, 64:ff9b:1::/48, 100::/64, fc00::/7 (ULA/Tailscale), fe80::/10, fec0::/10, ff00::/8.
    if (segs[0] & 0xe000) != 0x2000 {
        return false;
    }
    // 2001::/23 (IETF protocol assignments, Teredo 2001::/32, benchmarking 2001:2::/48, ORCHID).
    if segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0x0000 {
        return false;
    }
    // 2001:db8::/32 (RFC 3849 documentation).
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return false;
    }
    // 2002::/16 (RFC 3056 6to4 embedding IPv4).
    if segs[0] == 0x2002 {
        return false;
    }
    // 3fff::/20 (RFC 9637 documentation).
    if segs[0] == 0x3fff && (segs[1] & 0xf000) == 0x0000 {
        return false;
    }
    true
}

/// Parses a strict canonical dotted-quad IPv4 literal (no leading zeros on multi-digit octets).
fn parse_canonical_ipv4(host: &str) -> Option<Ipv4Addr> {
    let mut parts = host.split('.');
    let mut octets = [0u8; 4];
    for slot in &mut octets {
        let part = parts.next()?;
        if part.is_empty() || part.len() > 3 || !part.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        if part.len() > 1 && part.starts_with('0') {
            return None;
        }
        *slot = part.parse::<u8>().ok()?;
    }
    if parts.next().is_some() {
        return None;
    }
    Some(Ipv4Addr::from(octets))
}

/// Validates a host string (unbracketed DNS/IPv4 or bracketed `[ipv6]` / unbracketed IPv6) under `AL-23.4`.
///
/// # Errors
///
/// [`OutboundErrorKind::InvalidDestination`] or [`OutboundErrorKind::DestinationBlocked`].
pub fn validate_target_host(raw_host: &str) -> Result<ValidatedHost, OutboundError> {
    if raw_host.is_empty() || raw_host.len() > OUTBOUND_HOST_MAX_BYTES || !raw_host.is_ascii() {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    if raw_host.bytes().any(|b| b <= 0x20 || b == 0x7f || b == b'%' || b == b'\\') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }

    if let Some(ipv4) = parse_canonical_ipv4(raw_host) {
        check_allowed_ip(IpAddr::V4(ipv4))?;
        return Ok(ValidatedHost::Ip(IpAddr::V4(ipv4)));
    }

    if raw_host.contains(':') {
        // Unbracketed IPv6 only reaches here via direct host validators (not URL authority); reject zone IDs.
        let ipv6 =
            raw_host.parse::<Ipv6Addr>().map_err(|_| OutboundError::of(OutboundErrorKind::InvalidDestination))?;
        check_allowed_ip(IpAddr::V6(ipv6))?;
        return Ok(ValidatedHost::Ip(IpAddr::V6(ipv6)));
    }

    let lower = raw_host.to_ascii_lowercase();
    if lower == "localhost" {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }
    if lower.starts_with('.') || lower.ends_with('.') || lower.contains("..") {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }

    let labels: Vec<&str> = lower.split('.').collect();
    if labels.len() < 2 {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    for label in &labels {
        if label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-') {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        if !label.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-') {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
    }

    // Final (TLD) label must not start with an ASCII digit (`AL-23.4`): blocks decimal, octal, shorthand,
    // and mixed-base hex `inet_aton` forms such as `127.0x1`, `0x7f.0x1`, `0177.0.0.1`, `127.1`.
    let tld = labels.last().copied().unwrap_or("");
    if tld.as_bytes().first().is_some_and(u8::is_ascii_digit) {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }

    if BLOCKED_DNS_SUFFIXES.iter().any(|suffix| lower.ends_with(suffix)) {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }

    Ok(ValidatedHost::Dns(lower))
}

fn parse_strict_port(raw: &str) -> Result<u16, OutboundError> {
    if raw.is_empty() || raw.starts_with('0') || !raw.bytes().all(|b| b.is_ascii_digit()) {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    let port = raw.parse::<u16>().map_err(|_| OutboundError::of(OutboundErrorKind::InvalidDestination))?;
    if port == 0 {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    Ok(port)
}

/// Strictly parses and validates an outbound `https://` URL (`AL-23`, `AL-24`, `TM-34`, `TM-38`).
///
/// # Errors
///
/// [`OutboundErrorKind::InvalidDestination`], [`OutboundErrorKind::CredentialsInUrl`], or
/// [`OutboundErrorKind::DestinationBlocked`].
pub fn parse_https_url(raw: &str, allowed_ports: &[u16]) -> Result<ValidatedHttpsUrl, OutboundError> {
    if raw.is_empty() || raw.len() > OUTBOUND_URL_MAX_BYTES {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    if raw.bytes().any(|b| b <= 0x20 || b >= 0x7f || b == b'#') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    let Some(rest) = raw.strip_prefix("https://") else {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    };

    // Authority ends strictly at the first `/`, `?`, or end-of-string (`AL-23.3`, `AL-23.6`).
    let (authority, path_and_query) = match rest.find(['/', '?']) {
        Some(idx) => {
            let (auth, tail) = rest.split_at(idx);
            let normalized = if tail.starts_with('?') { format!("/{tail}") } else { tail.to_owned() };
            (auth, normalized)
        }
        None => (rest, "/".to_owned()),
    };

    if authority.is_empty() || authority.contains('\\') {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    if authority.contains('@') {
        return Err(OutboundError::of(OutboundErrorKind::CredentialsInUrl));
    }

    let (host, port) = if let Some(after_open) = authority.strip_prefix('[') {
        let Some((inside, after_close)) = after_open.split_once(']') else {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        };
        if inside.is_empty() || inside.contains('%') {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        let ipv6 = inside.parse::<Ipv6Addr>().map_err(|_| OutboundError::of(OutboundErrorKind::InvalidDestination))?;
        check_allowed_ip(IpAddr::V6(ipv6))?;
        let port = if after_close.is_empty() {
            443
        } else if let Some(port_str) = after_close.strip_prefix(':') {
            parse_strict_port(port_str)?
        } else {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        };
        (ValidatedHost::Ip(IpAddr::V6(ipv6)), port)
    } else if let Some((host_part, port_part)) = authority.split_once(':') {
        if port_part.contains(':') {
            // Unbracketed IPv6 literal or duplicate colon.
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        let port = parse_strict_port(port_part)?;
        let host = validate_target_host(host_part)?;
        (host, port)
    } else {
        let host = validate_target_host(authority)?;
        (host, 443)
    };

    if !allowed_ports.contains(&port) {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }

    Ok(ValidatedHttpsUrl { host, port, path_and_query })
}

/// Validates every resolved IP address fail-closed, deduplicates, and interleaves IPv6/IPv4 (`AL-25`).
///
/// # Errors
///
/// [`OutboundErrorKind::DnsFailed`] when `ips` is empty, or [`OutboundErrorKind::DestinationBlocked`] when
/// `ips.len() > max_addresses` or **any** address fails [`check_allowed_ip`].
pub fn validate_and_interleave_ips(
    ips: Vec<IpAddr>,
    port: u16,
    max_addresses: usize,
) -> Result<Vec<SocketAddr>, OutboundError> {
    if ips.is_empty() {
        return Err(OutboundError::of(OutboundErrorKind::DnsFailed));
    }
    if ips.len() > max_addresses {
        return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
    }
    // All-or-nothing check across EVERY returned address (`AL-25.2`).
    for ip in &ips {
        check_allowed_ip(*ip)?;
    }

    let mut seen = HashSet::with_capacity(ips.len());
    let mut v6 = Vec::new();
    let mut v4 = Vec::new();
    for ip in ips {
        if seen.insert(ip) {
            match ip {
                IpAddr::V6(_) => v6.push(SocketAddr::new(ip, port)),
                IpAddr::V4(_) => v4.push(SocketAddr::new(ip, port)),
            }
        }
    }

    // Interleave IPv6 and IPv4 so IPv4-only hosts are never starved by 3+ leading AAAA records (`AL-25.3`).
    let mut ordered = Vec::with_capacity(v6.len() + v4.len());
    let mut i6 = v6.into_iter();
    let mut i4 = v4.into_iter();
    loop {
        let a = i6.next();
        let b = i4.next();
        if a.is_none() && b.is_none() {
            break;
        }
        if let Some(addr) = a {
            ordered.push(addr);
        }
        if let Some(addr) = b {
            ordered.push(addr);
        }
    }
    Ok(ordered)
}

fn is_http_tchar(b: u8) -> bool {
    matches!(b, b'!' | b'#' | b'$' | b'%' | b'&' | b'\'' | b'*' | b'+' | b'-' | b'.' | b'^' | b'_' | b'`' | b'|' | b'~')
        || b.is_ascii_alphanumeric()
}

fn validate_caller_headers(headers: &[OutboundHeader]) -> Result<(), OutboundError> {
    if headers.len() > MAX_CALLER_HEADERS {
        return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
    }
    let mut total_bytes: usize = 0;
    for header in headers {
        let name = header.name.as_bytes();
        let value = header.value.as_bytes();
        if name.is_empty() || name.len() > MAX_CALLER_HEADER_NAME_BYTES || !name.iter().copied().all(is_http_tchar) {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        if value.len() > MAX_CALLER_HEADER_VALUE_BYTES
            || !value.iter().copied().all(|b| b == b'\t' || (0x20..=0x7e).contains(&b))
        {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        let lower = header.name.to_ascii_lowercase();
        if FORBIDDEN_CALLER_HEADERS.contains(&lower.as_str()) {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
        total_bytes = total_bytes.saturating_add(name.len()).saturating_add(value.len()).saturating_add(4);
        if total_bytes > MAX_CALLER_HEADERS_TOTAL_BYTES {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }
    }
    Ok(())
}

/// Boxed future returned by [`DnsResolver`] and [`TcpDialer`].
pub type BoxFuture<'a, T> = Pin<Box<dyn Future<Output = T> + Send + 'a>>;

/// Asynchronous DNS resolver abstraction (`AL-25`).
///
/// Production uses [`SystemDnsResolver`] (`tokio::net::lookup_host`); tests inject deterministic resolvers
/// to test multi-address answers, IPv6 records, and DNS rebinding without network access.
pub trait DnsResolver: fmt::Debug + Send + Sync {
    /// Resolves `host` to all A/AAAA IP addresses (fresh per call, zero cross-attempt caching).
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>>;
}

/// Production OS DNS resolver backed by `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsResolver;

impl DnsResolver for SystemDnsResolver {
    fn resolve<'a>(&'a self, host: &'a str, port: u16) -> BoxFuture<'a, Result<Vec<IpAddr>, io::Error>> {
        Box::pin(async move {
            let addrs = tokio::net::lookup_host((host, port)).await?;
            Ok(addrs.map(|sa| sa.ip()).collect())
        })
    }
}

/// Asynchronous TCP dialer accepting **only** an already-validated [`SocketAddr`] (`AL-25.3`).
pub trait TcpDialer: fmt::Debug + Send + Sync {
    /// Opens a TCP connection directly to `addr` without performing any DNS resolution.
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>>;
}

/// Production TCP dialer connecting strictly to the checked [`SocketAddr`] (`AL-25.3`).
#[derive(Debug, Default)]
pub struct DirectTcpDialer;

impl TcpDialer for DirectTcpDialer {
    fn connect(&self, addr: SocketAddr) -> BoxFuture<'_, Result<TcpStream, io::Error>> {
        Box::pin(async move { TcpStream::connect(addr).await })
    }
}

/// Adapts the server's deterministic [`Wall`] clock to rustls's [`TimeProvider`] (`AL-27.1`).
#[derive(Debug)]
struct WallTimeProvider {
    wall: Wall,
}

impl TimeProvider for WallTimeProvider {
    fn current_time(&self) -> Option<UnixTime> {
        let ms = self.wall.now_ms();
        Some(UnixTime::since_unix_epoch(Duration::from_millis(ms)))
    }
}

/// Builds the production rustls [`ClientConfig`] (`AL-27.1`): TLS 1.2 + TLS 1.3 via `aws-lc-rs`,
/// compiled-in Mozilla roots (`webpki-roots`), strict certificate/SAN verification, server `Wall` clock.
#[must_use]
pub fn production_tls_config(wall: Wall) -> Arc<ClientConfig> {
    let roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_tls_config(roots, wall)
}

/// Builds a rustls [`ClientConfig`] with a custom [`RootCertStore`] for hermetic TLS tests while keeping
/// full chain, expiry, SAN, and protocol-version verification intact.
#[cfg(test)]
pub(crate) fn test_tls_config(roots: RootCertStore, wall: Wall) -> Arc<ClientConfig> {
    build_tls_config(roots, wall)
}

fn build_tls_config(roots: RootCertStore, wall: Wall) -> Arc<ClientConfig> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let time = Arc::new(WallTimeProvider { wall });
    // TLS 1.3 and TLS 1.2 are built into `ownrmm-server`'s rustls (`AL-27.1`).
    #[expect(clippy::expect_used, reason = "aws-lc-rs always supports TLS 1.3 and TLS 1.2 when compiled with tls12")]
    let cfg = ClientConfig::builder_with_details(provider, time)
        .with_protocol_versions(&[&rustls::version::TLS13, &rustls::version::TLS12])
        .expect("aws-lc-rs supports TLS 1.3 and TLS 1.2")
        .with_root_certificates(roots)
        .with_no_client_auth();
    Arc::new(cfg)
}

/// Bounds controlling [`OutboundClient`] timeouts, ceilings, and ports (`AL-23` to `AL-27`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct OutboundBounds {
    /// Allowed HTTPS destination ports (`AL-23.5`, default `&[443, 8443]`).
    pub https_ports: &'static [u16],
    /// DNS lookup timeout (`AL-25.1`, default 5 s).
    pub dns_timeout: Duration,
    /// Maximum DNS addresses accepted per lookup (`AL-25.1`, default 64).
    pub dns_max_addresses: usize,
    /// Maximum validated addresses tried for TCP connect (`AL-25.3`, default 3).
    pub max_connect_attempts: usize,
    /// TCP connect timeout per validated address (`AL-27.2`, default 5 s).
    pub connect_timeout: Duration,
    /// TLS handshake timeout (`AL-27.2`, default 5 s).
    pub tls_handshake_timeout: Duration,
    /// Per-read timeout for HTTP response headers/body (`AL-27.2`, default 10 s).
    pub read_timeout: Duration,
    /// Hard total end-to-end request timeout (`AL-27.2`, default 15 s).
    pub total_timeout: Duration,
    /// Maximum outbound request body size in bytes (`AL-27.3`, default 64 KiB).
    pub request_body_max: usize,
    /// Maximum outbound response headers size in bytes (`AL-27.3`, default 16 KiB).
    pub response_headers_max: usize,
    /// Default maximum outbound response body size in bytes (`AL-27.3`, default 64 KiB).
    pub response_body_max: usize,
}

impl Default for OutboundBounds {
    fn default() -> Self {
        Self {
            https_ports: DEFAULT_OUTBOUND_HTTPS_PORTS,
            dns_timeout: DEFAULT_OUTBOUND_DNS_TIMEOUT,
            dns_max_addresses: DEFAULT_OUTBOUND_DNS_MAX_ADDRESSES,
            max_connect_attempts: DEFAULT_OUTBOUND_MAX_CONNECT_ATTEMPTS,
            connect_timeout: DEFAULT_OUTBOUND_CONNECT_TIMEOUT,
            tls_handshake_timeout: DEFAULT_OUTBOUND_TLS_HANDSHAKE_TIMEOUT,
            read_timeout: DEFAULT_OUTBOUND_READ_TIMEOUT,
            total_timeout: DEFAULT_OUTBOUND_TOTAL_TIMEOUT,
            request_body_max: DEFAULT_OUTBOUND_REQUEST_BODY_MAX,
            response_headers_max: DEFAULT_OUTBOUND_RESPONSE_HEADERS_MAX,
            response_body_max: DEFAULT_OUTBOUND_RESPONSE_BODY_MAX,
        }
    }
}

/// Safe, zero-`unsafe` async TLS 1.2/1.3 channel over a checked [`TcpStream`] (`AL-27.1`).
pub struct TlsChannel<S> {
    io: S,
    conn: ClientConnection,
    eof: bool,
}

impl<S> fmt::Debug for TlsChannel<S> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TlsChannel").field("eof", &self.eof).finish_non_exhaustive()
    }
}

fn classify_tls_error(err: &rustls::Error) -> OutboundError {
    match err {
        rustls::Error::InvalidCertificate(_) | rustls::Error::UnsupportedNameType => {
            OutboundError::of(OutboundErrorKind::TlsCertificateInvalid)
        }
        _ => OutboundError::of(OutboundErrorKind::TlsHandshakeFailed),
    }
}

pub(crate) fn remaining_budget(
    deadline: Instant,
    step_timeout: Duration,
    step_err: OutboundErrorKind,
) -> Result<(Duration, OutboundErrorKind), OutboundError> {
    let total_left = deadline.saturating_duration_since(Instant::now());
    if total_left.is_zero() {
        return Err(OutboundError::of(OutboundErrorKind::TotalTimeout));
    }
    if total_left <= step_timeout {
        Ok((total_left, OutboundErrorKind::TotalTimeout))
    } else {
        Ok((step_timeout, step_err))
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> TlsChannel<S> {
    /// Completes the TLS handshake within `handshake_timeout` and `total_deadline`.
    async fn handshake(
        mut io: S,
        tls_config: Arc<ClientConfig>,
        server_name: ServerName<'static>,
        handshake_timeout: Duration,
        total_deadline: Instant,
    ) -> Result<Self, OutboundError> {
        let mut conn = ClientConnection::new(tls_config, server_name).map_err(|err| classify_tls_error(&err))?;
        let hs_deadline = (Instant::now() + handshake_timeout).min(total_deadline);
        let mut raw_buf = [0u8; 8 * KIB];

        while conn.is_handshaking() {
            while conn.wants_write() {
                let mut out = Vec::with_capacity(4 * KIB);
                conn.write_tls(&mut out).map_err(|_| OutboundError::of(OutboundErrorKind::TlsHandshakeFailed))?;
                if !out.is_empty() {
                    let wait = hs_deadline.saturating_duration_since(Instant::now());
                    if wait.is_zero() {
                        let kind = if Instant::now() >= total_deadline {
                            OutboundErrorKind::TotalTimeout
                        } else {
                            OutboundErrorKind::TlsHandshakeFailed
                        };
                        return Err(OutboundError::of(kind));
                    }
                    match tokio::time::timeout(wait, io.write_all(&out)).await {
                        Ok(Ok(())) => {}
                        Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::TlsHandshakeFailed)),
                        Err(_) => {
                            let kind = if Instant::now() >= total_deadline {
                                OutboundErrorKind::TotalTimeout
                            } else {
                                OutboundErrorKind::TlsHandshakeFailed
                            };
                            return Err(OutboundError::of(kind));
                        }
                    }
                }
            }
            if !conn.is_handshaking() {
                break;
            }
            if conn.wants_read() {
                let wait = hs_deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    let kind = if Instant::now() >= total_deadline {
                        OutboundErrorKind::TotalTimeout
                    } else {
                        OutboundErrorKind::TlsHandshakeFailed
                    };
                    return Err(OutboundError::of(kind));
                }
                let n = match tokio::time::timeout(wait, io.read(&mut raw_buf)).await {
                    Ok(Ok(0)) => return Err(OutboundError::of(OutboundErrorKind::TlsHandshakeFailed)),
                    Ok(Ok(n)) => n,
                    Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::TlsHandshakeFailed)),
                    Err(_) => {
                        let kind = if Instant::now() >= total_deadline {
                            OutboundErrorKind::TotalTimeout
                        } else {
                            OutboundErrorKind::TlsHandshakeFailed
                        };
                        return Err(OutboundError::of(kind));
                    }
                };
                let mut slice = &raw_buf[..n];
                while !slice.is_empty() {
                    conn.read_tls(&mut slice).map_err(|_| OutboundError::of(OutboundErrorKind::TlsHandshakeFailed))?;
                    if let Err(err) = conn.process_new_packets() {
                        // Best-effort flush fatal TLS alert before returning classified error.
                        let mut alert_out = Vec::new();
                        let _ = conn.write_tls(&mut alert_out);
                        if !alert_out.is_empty() {
                            let _ = tokio::time::timeout(Duration::from_millis(100), io.write_all(&alert_out)).await;
                        }
                        return Err(classify_tls_error(&err));
                    }
                }
            }
        }

        // Flush any trailing handshake flights (e.g. client Finished).
        while conn.wants_write() {
            let mut out = Vec::with_capacity(4 * KIB);
            conn.write_tls(&mut out).map_err(|_| OutboundError::of(OutboundErrorKind::TlsHandshakeFailed))?;
            if !out.is_empty() {
                let wait = hs_deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    let kind = if Instant::now() >= total_deadline {
                        OutboundErrorKind::TotalTimeout
                    } else {
                        OutboundErrorKind::TlsHandshakeFailed
                    };
                    return Err(OutboundError::of(kind));
                }
                match tokio::time::timeout(wait, io.write_all(&out)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::TlsHandshakeFailed)),
                    Err(_) => {
                        let kind = if Instant::now() >= total_deadline {
                            OutboundErrorKind::TotalTimeout
                        } else {
                            OutboundErrorKind::TlsHandshakeFailed
                        };
                        return Err(OutboundError::of(kind));
                    }
                }
            }
        }

        Ok(Self { io, conn, eof: false })
    }

    /// Encrypts and writes all plaintext bytes to the underlying stream within `total_deadline`.
    pub async fn write_all_plaintext(&mut self, data: &[u8], total_deadline: Instant) -> Result<(), OutboundError> {
        use std::io::Write as _;
        let mut offset = 0;
        while offset < data.len() {
            let written = self
                .conn
                .writer()
                .write(&data[offset..])
                .map_err(|_| OutboundError::of(OutboundErrorKind::RequestWriteFailed))?;
            if written == 0 {
                return Err(OutboundError::of(OutboundErrorKind::RequestWriteFailed));
            }
            offset += written;
            self.flush_tls(total_deadline).await?;
        }
        self.flush_tls(total_deadline).await
    }

    async fn flush_tls(&mut self, total_deadline: Instant) -> Result<(), OutboundError> {
        while self.conn.wants_write() {
            let mut out = Vec::with_capacity(4 * KIB);
            self.conn.write_tls(&mut out).map_err(|_| OutboundError::of(OutboundErrorKind::RequestWriteFailed))?;
            if !out.is_empty() {
                let wait = total_deadline.saturating_duration_since(Instant::now());
                if wait.is_zero() {
                    return Err(OutboundError::of(OutboundErrorKind::TotalTimeout));
                }
                match tokio::time::timeout(wait, self.io.write_all(&out)).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::RequestWriteFailed)),
                    Err(_) => return Err(OutboundError::of(OutboundErrorKind::TotalTimeout)),
                }
            }
        }
        Ok(())
    }

    /// Reads decrypted plaintext bytes into `dest` (`Ok(0)` on clean EOF), classifying TLS/socket read
    /// failures as [`OutboundErrorKind::HttpProtocolError`].
    pub async fn read_plaintext(
        &mut self,
        dest: &mut [u8],
        read_timeout: Duration,
        total_deadline: Instant,
    ) -> Result<usize, OutboundError> {
        self.read_plaintext_with_error(dest, read_timeout, total_deadline, OutboundErrorKind::HttpProtocolError).await
    }

    /// Reads decrypted plaintext bytes into `dest` (`Ok(0)` on clean EOF), classifying TLS/socket read
    /// failures with caller-specified `protocol_err` (`AL-41.5`).
    pub async fn read_plaintext_with_error(
        &mut self,
        dest: &mut [u8],
        read_timeout: Duration,
        total_deadline: Instant,
        protocol_err: OutboundErrorKind,
    ) -> Result<usize, OutboundError> {
        use std::io::Read as _;
        let mut raw_buf = [0u8; 8 * KIB];
        loop {
            match self.conn.reader().read(dest) {
                Ok(n) if n > 0 => return Ok(n),
                Ok(_) => {
                    if self.eof {
                        return Ok(0);
                    }
                }
                Err(err) if err.kind() == io::ErrorKind::WouldBlock => {}
                Err(err) if err.kind() == io::ErrorKind::UnexpectedEof => {
                    self.eof = true;
                    return Ok(0);
                }
                Err(_) => return Err(OutboundError::of(protocol_err)),
            }

            if self.eof {
                return Ok(0);
            }

            let (wait, timeout_kind) = remaining_budget(total_deadline, read_timeout, OutboundErrorKind::ReadTimeout)?;
            let n = match tokio::time::timeout(wait, self.io.read(&mut raw_buf)).await {
                Ok(Ok(0)) => {
                    self.eof = true;
                    // Drain any already-buffered plaintext before returning EOF.
                    match self.conn.reader().read(dest) {
                        Ok(k) => return Ok(k),
                        Err(_) => return Ok(0),
                    }
                }
                Ok(Ok(n)) => n,
                Ok(Err(_)) => return Err(OutboundError::of(protocol_err)),
                Err(_) => return Err(OutboundError::of(timeout_kind)),
            };

            let mut slice = &raw_buf[..n];
            while !slice.is_empty() {
                self.conn.read_tls(&mut slice).map_err(|_| OutboundError::of(protocol_err))?;
                let state = self.conn.process_new_packets().map_err(|_| OutboundError::of(protocol_err))?;
                if state.peer_has_closed() {
                    self.eof = true;
                }
            }
        }
    }

    /// Sends best-effort TLS `close_notify` and shuts down the socket.
    pub async fn close_gracefully(mut self) {
        self.conn.send_close_notify();
        let mut out = Vec::new();
        if self.conn.write_tls(&mut out).is_ok() && !out.is_empty() {
            let _ = tokio::time::timeout(Duration::from_millis(100), self.io.write_all(&out)).await;
        }
        let _ = tokio::time::timeout(Duration::from_millis(100), self.io.shutdown()).await;
    }
}

/// Shared constrained outbound client and validated TCP/TLS dialer (`AL-22` to `AL-28`, `TM-38`).
pub struct OutboundClient {
    bounds: OutboundBounds,
    resolver: Arc<dyn DnsResolver>,
    dialer: Arc<dyn TcpDialer>,
    tls_config: Arc<ClientConfig>,
}

impl fmt::Debug for OutboundClient {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("OutboundClient").field("bounds", &self.bounds).finish_non_exhaustive()
    }
}

impl OutboundClient {
    /// Builds the production constrained outbound client (`SystemDnsResolver`, `DirectTcpDialer`,
    /// `webpki-roots` TLS 1.2+1.3, `Wall` clock).
    #[must_use]
    pub fn production(bounds: OutboundBounds, wall: Wall) -> Self {
        Self {
            bounds,
            resolver: Arc::new(SystemDnsResolver),
            dialer: Arc::new(DirectTcpDialer),
            tls_config: production_tls_config(wall),
        }
    }

    /// Test-only constructor injecting custom DNS resolver, TCP dialer, and/or TLS root store while running
    /// the exact unmodified production `AL-23`/`AL-24`/`AL-25`/`AL-26`/`AL-27` validation pipeline.
    #[cfg(test)]
    pub(crate) fn for_tests(
        bounds: OutboundBounds,
        resolver: Arc<dyn DnsResolver>,
        dialer: Arc<dyn TcpDialer>,
        tls_config: Arc<ClientConfig>,
    ) -> Self {
        Self { bounds, resolver, dialer, tls_config }
    }

    /// Returns this client's configured bounds.
    #[must_use]
    pub const fn bounds(&self) -> OutboundBounds {
        self.bounds
    }

    /// Resolves `host` (if DNS), validates **every** returned IP against [`check_allowed_ip`], and connects
    /// strictly to a checked [`SocketAddr`] within `total_deadline` (`AL-22`, `AL-24`, `AL-25`).
    ///
    /// Used by the HTTPS and SMTP (`P2.6e`, ports `465`/`587`) transports.
    ///
    /// # Errors
    ///
    /// [`OutboundError`] on disallowed port/IP, DNS error, or connect failure/timeout.
    pub async fn dial_checked_tcp(
        &self,
        host: &ValidatedHost,
        port: u16,
        allowed_ports: &[u16],
        total_deadline: Instant,
    ) -> Result<(TcpStream, SocketAddr), OutboundError> {
        if !allowed_ports.contains(&port) {
            return Err(OutboundError::of(OutboundErrorKind::DestinationBlocked));
        }

        let candidates = match host {
            ValidatedHost::Ip(ip) => {
                check_allowed_ip(*ip)?;
                vec![SocketAddr::new(*ip, port)]
            }
            ValidatedHost::Dns(name) => {
                let (wait, timeout_kind) =
                    remaining_budget(total_deadline, self.bounds.dns_timeout, OutboundErrorKind::DnsFailed)?;
                let ips = match tokio::time::timeout(wait, self.resolver.resolve(name, port)).await {
                    Ok(Ok(ips)) => ips,
                    Ok(Err(_)) => return Err(OutboundError::of(OutboundErrorKind::DnsFailed)),
                    Err(_) => return Err(OutboundError::of(timeout_kind)),
                };
                validate_and_interleave_ips(ips, port, self.bounds.dns_max_addresses)?
            }
        };

        let mut last_err = OutboundError::of(OutboundErrorKind::ConnectFailed);
        for addr in candidates.into_iter().take(self.bounds.max_connect_attempts.max(1)) {
            let (wait, timeout_kind) =
                remaining_budget(total_deadline, self.bounds.connect_timeout, OutboundErrorKind::ConnectTimeout)?;
            match tokio::time::timeout(wait, self.dialer.connect(addr)).await {
                Ok(Ok(stream)) => {
                    let _ = stream.set_nodelay(true);
                    return Ok((stream, addr));
                }
                Ok(Err(_)) => {
                    last_err = OutboundError::of(OutboundErrorKind::ConnectFailed);
                }
                Err(_) => {
                    last_err = OutboundError::of(timeout_kind);
                    if timeout_kind == OutboundErrorKind::TotalTimeout {
                        return Err(last_err);
                    }
                }
            }
        }
        Err(last_err)
    }

    /// Upgrades an already-connected checked [`TcpStream`] to strict TLS 1.2/1.3 using `host`'s validated
    /// SNI/IP SAN identity and this client's pinned CA store (`AL-27.1`, `AL-41.3` STARTTLS).
    ///
    /// # Errors
    ///
    /// [`OutboundError`] on TLS certificate verification failure, handshake failure, or timeout.
    pub async fn upgrade_checked_tls(
        &self,
        stream: TcpStream,
        host: &ValidatedHost,
        total_deadline: Instant,
    ) -> Result<TlsChannel<TcpStream>, OutboundError> {
        let server_name = host.tls_server_name()?;
        TlsChannel::handshake(
            stream,
            Arc::clone(&self.tls_config),
            server_name,
            self.bounds.tls_handshake_timeout,
            total_deadline,
        )
        .await
    }

    /// Opens a checked TCP connection and completes strict TLS 1.2/1.3 handshake (`AL-22`, `AL-25`, `AL-27.1`).
    ///
    /// Never falls back to another IP after TLS handshake begins (`AL-25.3`).
    ///
    /// # Errors
    ///
    /// [`OutboundError`] on destination block, DNS/TCP failure, or TLS verification/handshake failure.
    pub async fn dial_checked_tls(
        &self,
        host: &ValidatedHost,
        port: u16,
        allowed_ports: &[u16],
        total_deadline: Instant,
    ) -> Result<(TlsChannel<TcpStream>, SocketAddr), OutboundError> {
        let (stream, addr) = self.dial_checked_tcp(host, port, allowed_ports, total_deadline).await?;
        let tls = self.upgrade_checked_tls(stream, host, total_deadline).await?;
        Ok((tls, addr))
    }

    /// Executes one constrained HTTP/1.1 request over TLS (`AL-22` to `AL-28`).
    ///
    /// # Errors
    ///
    /// Redacted [`OutboundError`] for every refusal, timeout, redirect, payload ceiling, TLS error, or
    /// non-`2xx` HTTP status.
    pub async fn send_http(&self, req: &OutboundHttpRequest) -> Result<OutboundHttpResponse, OutboundError> {
        // 1. Validate caller headers and request body ceiling BEFORE any DNS or network I/O (`AL-26.3`, `AL-27.3`).
        validate_caller_headers(&req.headers)?;
        if req.body.len() > self.bounds.request_body_max {
            return Err(OutboundError::of(OutboundErrorKind::RequestPayloadTooLarge));
        }
        if req.method == OutboundMethod::Get && !req.body.is_empty() {
            return Err(OutboundError::of(OutboundErrorKind::InvalidDestination));
        }

        // 2. Strictly parse and validate destination URL (`AL-23`, `AL-24`).
        let parsed = parse_https_url(&req.url, self.bounds.https_ports)?;
        let response_body_max =
            req.max_response_body_bytes.unwrap_or(self.bounds.response_body_max).min(OUTBOUND_RESPONSE_BODY_HARD_MAX);

        let total_deadline = Instant::now() + self.bounds.total_timeout;

        // 3. Resolve DNS, check ALL returned IPs, connect directly to checked SocketAddr, complete strict TLS.
        let (mut tls, _checked_addr) =
            self.dial_checked_tls(&parsed.host, parsed.port, self.bounds.https_ports, total_deadline).await?;

        // 4. Write HTTP/1.1 request (`Connection: close`, validated Host, zero implicit proxies/cookies).
        //    Wrap serialized request head in a zeroizing guard so bearer tokens in request paths or secret
        //    headers are wiped on normal return, `?` error returns, and shutdown cancellation (`AL-37.2`).
        let wire_head = ZeroizingString(build_http1_request_head(req, &parsed));
        tls.write_all_plaintext(wire_head.0.as_bytes(), total_deadline).await?;
        drop(wire_head);
        if !req.body.is_empty() {
            tls.write_all_plaintext(&req.body, total_deadline).await?;
        }

        // 5. Read bounded HTTP/1.1 response head & body.
        let result = read_http1_response(
            &mut tls,
            self.bounds.read_timeout,
            total_deadline,
            self.bounds.response_headers_max,
            response_body_max,
        )
        .await;
        tls.close_gracefully().await;
        result
    }
}

/// Zeroizing wrapper for serialized HTTP request head buffers (`AL-37.2`, `TM-34`).
struct ZeroizingString(String);

impl Drop for ZeroizingString {
    fn drop(&mut self) {
        let mut bytes = std::mem::take(&mut self.0).into_bytes();
        bytes.fill(0);
    }
}

fn build_http1_request_head(req: &OutboundHttpRequest, parsed: &ValidatedHttpsUrl) -> String {
    let host_header = parsed.host.host_header(parsed.port, 443);
    let mut head = String::with_capacity(256 + parsed.path_and_query.len());
    head.push_str(req.method.as_str());
    head.push(' ');
    head.push_str(&parsed.path_and_query);
    head.push_str(" HTTP/1.1\r\nHost: ");
    head.push_str(&host_header);
    head.push_str("\r\nConnection: close\r\n");
    let has_user_agent = req.headers.iter().any(|h| h.name.eq_ignore_ascii_case("user-agent"));
    if !has_user_agent {
        head.push_str("User-Agent: ");
        head.push_str(OUTBOUND_USER_AGENT);
        head.push_str("\r\n");
    }
    if req.method == OutboundMethod::Post {
        head.push_str("Content-Length: ");
        head.push_str(&req.body.len().to_string());
        head.push_str("\r\n");
    }
    for header in &req.headers {
        head.push_str(&header.name);
        head.push_str(": ");
        head.push_str(&header.value);
        head.push_str("\r\n");
    }
    head.push_str("\r\n");
    head
}

/// Strictly parses an HTTP `Retry-After` integer-seconds header (`AL-29.4`).
/// Ignores HTTP-date values, negative values, leading junk, and `0`; saturates overflow.
pub(crate) fn parse_retry_after_seconds_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let secs = trimmed.parse::<u64>().unwrap_or(u64::MAX);
    if secs == 0 {
        return None;
    }
    Some(secs.saturating_mul(1_000))
}

struct ParsedResponseHead {
    status: u16,
    content_length: Option<u64>,
    chunked: bool,
    retry_after_ms: Option<u64>,
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n").map(|pos| pos + 4)
}

fn parse_response_head(head_bytes: &[u8]) -> Result<ParsedResponseHead, OutboundError> {
    let text = std::str::from_utf8(head_bytes).map_err(|_| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;
    let trimmed =
        text.strip_suffix("\r\n\r\n").ok_or_else(|| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;
    let mut lines = trimmed.split("\r\n");
    let status_line = lines.next().ok_or_else(|| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;

    // Expect `HTTP/1.1 200 ...` or `HTTP/1.0 200 ...`.
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or_else(|| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;
    if rest.len() < 3 || !rest.as_bytes()[..3].iter().all(u8::is_ascii_digit) {
        return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
    }
    if rest.len() > 3 && rest.as_bytes()[3] != b' ' {
        return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
    }
    let status: u16 = rest[..3].parse().map_err(|_| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;
    if !(100..=599).contains(&status) {
        return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
    }

    let mut content_length: Option<u64> = None;
    let mut chunked = false;
    let mut retry_after_ms: Option<u64> = None;

    for line in lines {
        let Some((raw_name, raw_val)) = line.split_once(':') else {
            return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
        };
        if raw_name.is_empty() || !raw_name.bytes().all(is_http_tchar) {
            return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
        }
        let val = raw_val.trim();
        if raw_name.eq_ignore_ascii_case("content-length") {
            if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
            }
            let len = val.parse::<u64>().map_err(|_| OutboundError::of(OutboundErrorKind::HttpProtocolError))?;
            if let Some(prev) = content_length
                && prev != len
            {
                return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
            }
            content_length = Some(len);
        } else if raw_name.eq_ignore_ascii_case("transfer-encoding") {
            let lower = val.to_ascii_lowercase();
            if lower == "chunked" {
                chunked = true;
            } else {
                return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
            }
        } else if raw_name.eq_ignore_ascii_case("retry-after") && retry_after_ms.is_none() {
            retry_after_ms = parse_retry_after_seconds_ms(val);
        }
    }

    if chunked && content_length.is_some() {
        return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
    }

    Ok(ParsedResponseHead { status, content_length, chunked, retry_after_ms })
}

async fn read_http1_response<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsChannel<S>,
    read_timeout: Duration,
    total_deadline: Instant,
    max_headers_bytes: usize,
    max_body_bytes: usize,
) -> Result<OutboundHttpResponse, OutboundError> {
    let mut buf = Vec::with_capacity(4 * KIB);
    let mut total_header_bytes_consumed: usize = 0;
    let mut informational_count: usize = 0;
    let mut tmp = [0u8; 4 * KIB];

    let head = loop {
        if let Some(end_idx) = find_header_end(&buf) {
            total_header_bytes_consumed = total_header_bytes_consumed.saturating_add(end_idx);
            if total_header_bytes_consumed > max_headers_bytes {
                return Err(OutboundError::of(OutboundErrorKind::ResponseHeadersTooLarge));
            }
            let parsed = parse_response_head(&buf[..end_idx])?;
            buf.drain(..end_idx);
            if (100..=199).contains(&parsed.status) {
                // Reject 101 Switching Protocols or > 2 informational responses (`AL-27.3`).
                if parsed.status == 101 || informational_count >= MAX_INFORMATIONAL_RESPONSES {
                    return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
                }
                informational_count += 1;
                continue;
            }
            break parsed;
        }
        if total_header_bytes_consumed.saturating_add(buf.len()) >= max_headers_bytes {
            return Err(OutboundError::of(OutboundErrorKind::ResponseHeadersTooLarge));
        }
        let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
        if n == 0 {
            return Err(OutboundError::of(OutboundErrorKind::HttpProtocolError));
        }
        buf.extend_from_slice(&tmp[..n]);
        // Account for bytes buffered toward response headers (excluding bytes that may belong to body after \r\n\r\n).
        let accounted = match find_header_end(&buf) {
            Some(end_idx) => total_header_bytes_consumed.saturating_add(end_idx),
            None => total_header_bytes_consumed.saturating_add(buf.len()),
        };
        if accounted > max_headers_bytes {
            return Err(OutboundError::of(OutboundErrorKind::ResponseHeadersTooLarge));
        }
    };

    // Refuse ALL 3xx redirects immediately BEFORE checking Content-Length or reading body (`AL-26.1`).
    if (300..=399).contains(&head.status) {
        return Err(OutboundError::with_status(OutboundErrorKind::RedirectRefused, head.status));
    }

    // Check declared Content-Length before reading body (`AL-27.3`).
    if let Some(cl) = head.content_length
        && cl > u64::try_from(max_body_bytes).unwrap_or(u64::MAX)
    {
        return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, head.status));
    }

    let body = if head.status == 204 {
        Vec::new()
    } else if head.chunked {
        read_chunked_body(tls, buf, read_timeout, total_deadline, max_body_bytes, head.status).await?
    } else if let Some(cl) = head.content_length {
        let want = usize::try_from(cl)
            .map_err(|_| OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, head.status))?;
        read_exact_bounded_body(tls, buf, want, read_timeout, total_deadline, head.status).await?
    } else {
        read_eof_bounded_body(tls, buf, max_body_bytes, read_timeout, total_deadline, head.status).await?
    };

    match head.status {
        200..=299 => Ok(OutboundHttpResponse { status: head.status, body }),
        408 => Err(OutboundError::with_status(OutboundErrorKind::HttpTimeout, head.status)),
        429 => Err(OutboundError {
            kind: OutboundErrorKind::HttpRateLimited,
            http_status: Some(head.status),
            retry_after_ms: head.retry_after_ms,
        }),
        400..=499 => Err(OutboundError::with_status(OutboundErrorKind::HttpClientError, head.status)),
        500..=599 => Err(OutboundError::with_status(OutboundErrorKind::HttpServerError, head.status)),
        _ => Err(OutboundError::of(OutboundErrorKind::HttpProtocolError)),
    }
}

async fn read_exact_bounded_body<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsChannel<S>,
    mut buf: Vec<u8>,
    want: usize,
    read_timeout: Duration,
    total_deadline: Instant,
    status: u16,
) -> Result<Vec<u8>, OutboundError> {
    if buf.len() > want {
        buf.truncate(want);
        return Ok(buf);
    }
    let mut tmp = [0u8; 4 * KIB];
    while buf.len() < want {
        let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
        if n == 0 {
            return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
        }
        let take = (want - buf.len()).min(n);
        buf.extend_from_slice(&tmp[..take]);
    }
    Ok(buf)
}

async fn read_eof_bounded_body<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsChannel<S>,
    mut buf: Vec<u8>,
    max_body_bytes: usize,
    read_timeout: Duration,
    total_deadline: Instant,
    status: u16,
) -> Result<Vec<u8>, OutboundError> {
    if buf.len() > max_body_bytes {
        return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
    }
    let mut tmp = [0u8; 4 * KIB];
    loop {
        let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
        if n == 0 {
            return Ok(buf);
        }
        if buf.len().saturating_add(n) > max_body_bytes {
            return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
        }
        buf.extend_from_slice(&tmp[..n]);
    }
}

async fn read_chunked_body<S: AsyncRead + AsyncWrite + Unpin>(
    tls: &mut TlsChannel<S>,
    mut raw: Vec<u8>,
    read_timeout: Duration,
    total_deadline: Instant,
    max_body_bytes: usize,
    status: u16,
) -> Result<Vec<u8>, OutboundError> {
    let raw_wire_limit = max_body_bytes.saturating_add(CHUNKED_WIRE_OVERHEAD_MAX);
    let mut raw_wire_read: usize = raw.len();
    if raw_wire_read > raw_wire_limit {
        return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
    }

    let mut decoded = Vec::new();
    let mut tmp = [0u8; 4 * KIB];

    loop {
        // Read chunk size line terminated by `\r\n`.
        let line_end = loop {
            if let Some(pos) = raw.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
            if n == 0 {
                return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
            }
            raw_wire_read = raw_wire_read.saturating_add(n);
            if raw_wire_read > raw_wire_limit {
                return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
            }
            raw.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&raw[..line_end])
            .map_err(|_| OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status))?;
        let hex_part = size_line.split(';').next().unwrap_or("").trim();
        if hex_part.is_empty() || hex_part.len() > 16 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
        }
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status))?;
        raw.drain(..line_end + 2);

        if chunk_len == 0 {
            // Drain optional trailers up to empty line `\r\n` within `raw_wire_limit` (`AL-27.3`).
            loop {
                if raw.starts_with(b"\r\n") {
                    return Ok(decoded);
                }
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    let _ = pos;
                    return Ok(decoded);
                }
                let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
                if n == 0 {
                    return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
                }
                raw_wire_read = raw_wire_read.saturating_add(n);
                if raw_wire_read > raw_wire_limit {
                    return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
                }
                raw.extend_from_slice(&tmp[..n]);
            }
        }

        if decoded.len().saturating_add(chunk_len) > max_body_bytes {
            return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
        }

        let need = chunk_len.saturating_add(2);
        while raw.len() < need {
            let n = tls.read_plaintext(&mut tmp, read_timeout, total_deadline).await?;
            if n == 0 {
                return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
            }
            raw_wire_read = raw_wire_read.saturating_add(n);
            if raw_wire_read > raw_wire_limit {
                return Err(OutboundError::with_status(OutboundErrorKind::ResponsePayloadTooLarge, status));
            }
            raw.extend_from_slice(&tmp[..n]);
        }
        if &raw[chunk_len..need] != b"\r\n" {
            return Err(OutboundError::with_status(OutboundErrorKind::HttpProtocolError, status));
        }
        decoded.extend_from_slice(&raw[..chunk_len]);
        raw.drain(..need);
    }
}
