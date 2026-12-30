//! Outbound TLS 1.3 transport: fresh DNS resolution, optional HTTP `CONNECT` proxy, strict HTTP/1.1 client,
//! enrollment, release download, and authenticated channel handshake (`PR-1` to `PR-9`, `PR-30`, `PR-38` to
//! `PR-46`, `PR-50`, `PR-53`, `PR-101`, `PR-106`, `PR-109`, `PR-126`, `PR-127`, `PR-131`, `TM-8`, `R-7`,
//! `Q-47`).
//!
//! There is no plaintext path in any build, no redirect following, no cookie or credential forwarding, and
//! no fallback to any other trust store.

use std::cell::Cell;
use std::fmt;
use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpStream, ToSocketAddrs};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_proto::channel::{Auth, Challenge, SUBPROTOCOL_V1, Welcome};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, ErrorBody, build_enroll_request};
use ownrmm_proto::json::MAX_INT;
use ownrmm_proto::limits::{ENROLL_RESPONSE_BYTES, EffectiveLimits, HANDSHAKE_FRAME_BYTES, RELEASE_FILE_BYTES};
use ownrmm_proto::sign::SigningKey;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use sha2::{Digest, Sha256};

use crate::clock::{
    ClockError, MonotonicClock, OsRandom, RandomSource, ServerTimeEstimator, SystemWallClock, WallClock,
    WallClockTimeProvider,
};
use crate::retry::{ConnectionEnding, parse_retry_after_s};
use crate::tls::{TlsConfigError, TlsFailureCause, TlsPinSet, TlsTrust, build_client_config, classify_io_tls_error};
use crate::ws::{DeadlineIo, WsError, WsMessage, WsStream, compute_accept_key, make_client_key};

/// Standard HTTPS port required by `PR-1`.
pub const AGENT_PORT: u16 = 443;

/// Maximum total size of an HTTP/1.1 response header block (status line + headers + `\r\n\r\n`).
const MAX_HTTP_HEADER_BYTES: usize = 16 * 1024;

/// Maximum number of HTTP/1.1 response headers accepted.
const MAX_HTTP_HEADERS: usize = 64;

/// Maximum size of one chunked-encoding length line.
const MAX_CHUNK_LINE_BYTES: usize = 64;

/// Upper cap for any configured timeout to prevent `Instant::now() + timeout` overflow.
const MAX_DEADLINE_DURATION: Duration = Duration::from_secs(24 * 60 * 60);

fn deadline_after(timeout: Duration) -> Instant {
    let clamped = timeout.min(MAX_DEADLINE_DURATION);
    Instant::now().checked_add(clamped).unwrap_or_else(Instant::now)
}

/// Why a transport configuration was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransportConfigError {
    /// Origin hostname is empty, uppercase, >253 bytes, or not a valid DNS name (`PR-1`, `PR-31`).
    InvalidOrigin,
    /// Proxy hostname is invalid, carries credentials/scheme/path, or has port 0 (`PR-6`, `PR-8`).
    InvalidProxy,
    /// TLS configuration error.
    Tls(TlsConfigError),
}

impl fmt::Display for TransportConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidOrigin => f.write_str("agent origin must be a valid lowercase DNS hostname"),
            Self::InvalidProxy => f.write_str("HTTP proxy must be a valid host and non-zero port without credentials"),
            Self::Tls(err) => err.fmt(f),
        }
    }
}

impl std::error::Error for TransportConfigError {}

impl From<TlsConfigError> for TransportConfigError {
    fn from(err: TlsConfigError) -> Self {
        Self::Tls(err)
    }
}

/// Configured agent origin (`PR-1`, `PR-31`).
///
/// In release builds [`AgentOrigin::new`] fixes the port to 443 (`PR-1`). Tests and `dev-ca` builds may
/// specify a custom port via [`AgentOrigin::with_port`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AgentOrigin {
    host: String,
    port: u16,
}

impl AgentOrigin {
    /// Validates a lowercase DNS hostname for port 443 (`PR-1`).
    ///
    /// # Errors
    ///
    /// Returns [`TransportConfigError::InvalidOrigin`] if `host` is invalid, uppercase, an IP literal, or
    /// exceeds 253 bytes.
    pub fn new(host: &str) -> Result<Self, TransportConfigError> {
        Self::validate_host(host)?;
        Ok(Self { host: host.to_owned(), port: AGENT_PORT })
    }

    /// Validates a lowercase DNS hostname with a custom port (tests and `dev-ca` lab builds only).
    ///
    /// # Errors
    ///
    /// Returns [`TransportConfigError::InvalidOrigin`] if `host` is invalid or `port == 0`.
    #[cfg(any(test, feature = "dev-ca"))]
    pub fn with_port(host: &str, port: u16) -> Result<Self, TransportConfigError> {
        if port == 0 {
            return Err(TransportConfigError::InvalidOrigin);
        }
        Self::validate_host(host)?;
        Ok(Self { host: host.to_owned(), port })
    }

    fn validate_host(host: &str) -> Result<(), TransportConfigError> {
        if host.is_empty() || host.len() > 253 {
            return Err(TransportConfigError::InvalidOrigin);
        }
        if host.bytes().any(|b| b.is_ascii_uppercase() || b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err(TransportConfigError::InvalidOrigin);
        }
        if host.contains([':', '/', '@', '?', '#']) {
            return Err(TransportConfigError::InvalidOrigin);
        }
        match ServerName::try_from(host) {
            Ok(ServerName::DnsName(_)) => Ok(()),
            _ => Err(TransportConfigError::InvalidOrigin),
        }
    }

    /// Configured lowercase hostname.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Configured TCP port (always 443 in release builds).
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }

    /// Value for the HTTP `Host` header (`<host>` on port 443, `<host>:<port>` otherwise).
    #[must_use]
    pub fn host_header(&self) -> String {
        if self.port == AGENT_PORT { self.host.clone() } else { format!("{}:{}", self.host, self.port) }
    }

    /// Authority form `<host>:<port>` for HTTP `CONNECT` (`PR-6`).
    #[must_use]
    pub fn authority(&self) -> String {
        format!("{}:{}", self.host, self.port)
    }

    fn server_name(&self) -> Result<ServerName<'static>, TransportConfigError> {
        ServerName::try_from(self.host.clone()).map_err(|_| TransportConfigError::InvalidOrigin)
    }
}

/// Optional unauthenticated HTTP `CONNECT` proxy (`PR-6`, `PR-8`).
///
/// Version 1 supports only unauthenticated HTTP proxies: no username or password is stored or forwarded.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HttpProxy {
    host: String,
    port: u16,
}

impl HttpProxy {
    /// Creates an HTTP proxy endpoint after rejecting embedded credentials, schemes, paths, or port 0.
    ///
    /// # Errors
    ///
    /// Returns [`TransportConfigError::InvalidProxy`] if `host` or `port` is invalid.
    pub fn new(host: &str, port: u16) -> Result<Self, TransportConfigError> {
        if host.is_empty() || host.len() > 253 || port == 0 {
            return Err(TransportConfigError::InvalidProxy);
        }
        if host.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace()) {
            return Err(TransportConfigError::InvalidProxy);
        }
        if host.contains(['/', '@', '?', '#']) {
            return Err(TransportConfigError::InvalidProxy);
        }
        Ok(Self { host: host.to_owned(), port })
    }

    /// Proxy hostname or IP literal.
    #[must_use]
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Proxy TCP port.
    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

/// Time limits enforced on every agent connection attempt (`PR-127`, `PR-131`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportTimeouts {
    /// TCP connect deadline (default 30 s, `PR-131`).
    pub connect: Duration,
    /// TLS 1.3 handshake deadline (default 30 s, `PR-131`).
    pub tls: Duration,
    /// HTTP response headers deadline (default 30 s, `PR-131`).
    pub headers: Duration,
    /// Idle read timeout while streaming an HTTP response body (default 60 s, `PR-131`).
    pub body_idle: Duration,
    /// Handshake frame deadline for `challenge` and `welcome` (default 10 s, `PR-127`).
    pub handshake_frame: Duration,
}

impl TransportTimeouts {
    /// Protocol defaults (`PR-127`, `PR-131`).
    pub const PROTOCOL_DEFAULTS: Self = Self {
        connect: Duration::from_secs(30),
        tls: Duration::from_secs(30),
        headers: Duration::from_secs(30),
        body_idle: Duration::from_secs(60),
        handshake_frame: Duration::from_secs(10),
    };

    /// The same for an agent on probation: a step may take 15 seconds, so that several attempts fit into its 90 (`UP-19`).
    #[must_use]
    pub fn on_probation(self) -> Self {
        const STEP: Duration = Duration::from_secs(15);
        Self { connect: self.connect.min(STEP), tls: self.tls.min(STEP), headers: self.headers.min(STEP), ..self }
    }
}

impl Default for TransportTimeouts {
    fn default() -> Self {
        Self::PROTOCOL_DEFAULTS
    }
}

/// Pluggable DNS resolver called fresh on every connection attempt (`PR-5`).
pub trait Resolver: fmt::Debug + Send + Sync {
    /// Resolves `host:port` to candidate socket addresses without caching across attempts.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if name resolution fails.
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>>;
}

/// System DNS resolver backed by [`ToSocketAddrs`], queried fresh on every attempt (`PR-5`).
#[derive(Debug, Default, Clone, Copy)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve(&self, host: &str, port: u16) -> io::Result<Vec<SocketAddr>> {
        let addrs: Vec<SocketAddr> = (host, port).to_socket_addrs()?.collect();
        if addrs.is_empty() {
            return Err(io::Error::new(io::ErrorKind::AddrNotAvailable, "DNS returned no addresses"));
        }
        Ok(addrs)
    }
}

/// Complete transport configuration for an agent.
#[derive(Debug, Clone)]
pub struct TransportConfig {
    /// Agent origin hostname and port (`PR-1`).
    pub origin: AgentOrigin,
    /// Root CA trust configuration (`PR-3`).
    pub trust: TlsTrust,
    /// Optional leaf SPKI SHA-256 pins (`PR-4`).
    pub pins: TlsPinSet,
    /// Optional unauthenticated HTTP `CONNECT` proxy (`PR-6`).
    pub proxy: Option<HttpProxy>,
    /// Per-step timeouts (`PR-127`, `PR-131`).
    pub timeouts: TransportTimeouts,
    /// Wall clock used for TLS certificate validity checks and diagnostic timestamps.
    pub wall_clock: Arc<dyn WallClock>,
    /// DNS resolver invoked fresh on every attempt (`PR-5`).
    pub resolver: Arc<dyn Resolver>,
    /// Random source for WebSocket keys and frame masking.
    pub rng: Arc<dyn RandomSource>,
}

impl TransportConfig {
    /// Creates a production configuration for `origin` using compiled-in Mozilla roots, no proxy, and
    /// protocol default timeouts (`PR-1` to `PR-7`, `PR-131`).
    #[must_use]
    pub fn new(origin: AgentOrigin) -> Self {
        Self {
            origin,
            trust: TlsTrust::MozillaRoots,
            pins: TlsPinSet::empty(),
            proxy: None,
            timeouts: TransportTimeouts::PROTOCOL_DEFAULTS,
            wall_clock: Arc::new(SystemWallClock),
            resolver: Arc::new(SystemResolver),
            rng: Arc::new(OsRandom),
        }
    }

    fn build_tls(&self) -> Result<Arc<ClientConfig>, TransportConfigError> {
        let time_provider = Arc::new(WallClockTimeProvider::new(Arc::clone(&self.wall_clock)));
        Ok(build_client_config(&self.trust, &self.pins, Some(time_provider))?)
    }
}

/// Stage that timed out under `PR-127` or `PR-131`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TimeoutStage {
    /// TCP connection establishment (`PR-131`).
    TcpConnect,
    /// HTTP proxy `CONNECT` tunnel negotiation (`PR-131`).
    ProxyConnect,
    /// TLS 1.3 handshake (`PR-131`).
    TlsHandshake,
    /// HTTP response headers (`PR-131`).
    HttpHeaders,
    /// HTTP response body idle timeout (`PR-131`).
    HttpBodyIdle,
    /// Waiting for `challenge` or `welcome` during channel handshake (`PR-127`).
    ChannelHandshake,
}

/// Step interrupted while opening a channel. The diagnostic alone cannot identify it (UP-18).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ChannelStep {
    /// Establishing a verified TLS connection, including any proxy tunnel.
    Connection,
    /// Upgrading the connection and accepting the server's welcome.
    Handshake,
    /// Preparing the accepted channel for use.
    Setup,
}

/// Typed transport error, carrying only safe fixed-vocabulary diagnostics (`PR-8`, `PR-109`, `R-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TransportError {
    /// Invalid configuration.
    Config(TransportConfigError),
    /// DNS resolution returned an error or no addresses (`PR-5`).
    DnsFailed,
    /// TCP connection or socket I/O failed, before or after TLS.
    TcpFailed(io::ErrorKind),
    /// Configured HTTP proxy demanded authentication (`407`, `PR-6`). Never retries with credentials.
    ProxyAuthRequired,
    /// Configured HTTP proxy refused the `CONNECT` tunnel with another status.
    ProxyRejected {
        /// HTTP status code returned by the proxy.
        status: u16,
    },
    /// TLS 1.3 handshake or certificate/pin verification failed (`PR-109`, `R-7`, `TM-8`).
    Tls(TlsFailureCause),
    /// A step exceeded its `PR-127` or `PR-131` deadline.
    Timeout(TimeoutStage),
    /// Server or middlebox answered with an HTTP redirect, which the agent never follows (`PR-7`).
    RedirectRefused {
        /// HTTP 3xx status code.
        status: u16,
    },
    /// Network answered with an HTML page (captive portal), which the agent never authenticates to (`Q-47`).
    CaptivePortal {
        /// HTTP status code.
        status: u16,
    },
    /// Response carried a disallowed `Content-Encoding` (`PR-7`).
    UnsupportedContentEncoding,
    /// Response headers or framing were malformed or exceeded safety bounds.
    MalformedHttp,
    /// Response body exceeded its protocol limit (`PR-101`, `PR-131`).
    BodyTooLarge,
    /// Server answered `429` with optional parsed `Retry-After` seconds (`PR-106`, `PR-107`). For a release also `503`
    /// (`PR-211`).
    RateLimited {
        /// Parsed `Retry-After` delay in seconds (0..=3600), if valid.
        retry_after_s: Option<u64>,
    },
    /// Server answered `400` `unsupported_protocol` on `/v1/agent/channel` (`PR-42`).
    UnsupportedProtocol,
    /// Server answered with an unexpected HTTP status code.
    UnexpectedHttpStatus {
        /// HTTP status code.
        status: u16,
    },
    /// WebSocket upgrade headers failed RFC 6455 or `PR-42`/`PR-126` validation.
    InvalidUpgrade,
    /// WebSocket framing or protocol error.
    WebSocket(WsError),
    /// Server closed the channel during handshake (`4401`, `4403`, `4408`, `4409`, `4429`, etc.).
    ChannelClosed {
        /// WebSocket close code, if provided.
        code: Option<u16>,
    },
    /// Protocol frame or response body failed strict `ownrmm-proto` validation.
    ProtocolDecode,
    /// Protocol frame or request failed encoding.
    ProtocolEncode,
    /// Server timestamp in `welcome` was invalid (`PR-53`).
    InvalidServerTime(ClockError),
    /// The release file ended before it had the size of the verified manifest (`PR-101`).
    ReleaseSizeMismatch,
    /// The SHA-256 of the release file did not match the verified manifest (`PR-101`).
    ReleaseIntegrityMismatch,
    /// Whoever asked for a download waits for it no longer (`UP-7`).
    GivenUp,
    /// Local sink write failed while streaming a release download.
    SinkIo(io::ErrorKind),
}

impl TransportError {
    /// Maps this transport failure to its [`ConnectionEnding`] for `PR-107` backoff calculation.
    #[must_use]
    pub const fn to_connection_ending(&self) -> ConnectionEnding {
        match *self {
            Self::Tls(cause) => ConnectionEnding::TlsFailure(cause),
            Self::Timeout(_) | Self::WebSocket(WsError::Timeout) => ConnectionEnding::Timeout,
            Self::WebSocket(WsError::RateLimited) => {
                ConnectionEnding::CloseCode(ownrmm_proto::channel::close::RATE_LIMITED)
            }
            Self::ProxyAuthRequired => ConnectionEnding::ProxyAuthRequired,
            Self::CaptivePortal { .. } | Self::RedirectRefused { .. } => ConnectionEnding::CaptivePortal,
            Self::UnsupportedProtocol => ConnectionEnding::UnsupportedProtocol,
            Self::RateLimited { retry_after_s } => ConnectionEnding::HttpStatus { status: 429, retry_after_s },
            Self::UnexpectedHttpStatus { status } => ConnectionEnding::HttpStatus { status, retry_after_s: None },
            Self::ChannelClosed { code: Some(c) } => ConnectionEnding::CloseCode(c),
            Self::ChannelClosed { code: None } => ConnectionEnding::CloseCode(1006),
            Self::Config(_)
            | Self::DnsFailed
            | Self::TcpFailed(_)
            | Self::ProxyRejected { .. }
            | Self::UnsupportedContentEncoding
            | Self::MalformedHttp
            | Self::BodyTooLarge
            | Self::InvalidUpgrade
            | Self::WebSocket(_)
            | Self::ProtocolDecode
            | Self::ProtocolEncode
            | Self::InvalidServerTime(_)
            | Self::ReleaseSizeMismatch
            | Self::ReleaseIntegrityMismatch
            | Self::GivenUp
            | Self::SinkIo(_) => ConnectionEnding::NetworkError,
        }
    }
}

impl fmt::Display for TransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Config(e) => write!(f, "transport configuration error: {e}"),
            Self::DnsFailed => f.write_str("DNS resolution failed for target host"),
            Self::TcpFailed(kind) => write!(f, "TCP connection failed ({kind:?})"),
            Self::ProxyAuthRequired => {
                f.write_str("HTTP proxy requested authentication (407); v1 never forwards proxy credentials")
            }
            Self::ProxyRejected { status } => write!(f, "HTTP proxy rejected CONNECT tunnel with status {status}"),
            Self::Tls(cause) => cause.fmt(f),
            Self::Timeout(stage) => write!(f, "transport timed out during {stage:?}"),
            Self::RedirectRefused { status } => write!(f, "HTTP redirect ({status}) refused"),
            Self::CaptivePortal { status } => write!(f, "captive portal HTML response ({status}) detected"),
            Self::UnsupportedContentEncoding => f.write_str("response used disallowed Content-Encoding"),
            Self::MalformedHttp => f.write_str("malformed or oversized HTTP/1.1 response"),
            Self::BodyTooLarge => f.write_str("HTTP response body exceeded protocol limit"),
            Self::RateLimited { .. } => f.write_str("the server has no room for the request (429 or 503)"),
            Self::UnsupportedProtocol => f.write_str("server does not support agent protocol v1"),
            Self::UnexpectedHttpStatus { status } => write!(f, "unexpected HTTP status {status}"),
            Self::InvalidUpgrade => f.write_str("invalid WebSocket upgrade response"),
            Self::WebSocket(err) => err.fmt(f),
            Self::ChannelClosed { code: Some(c) } => write!(f, "server closed channel with code {c}"),
            Self::ChannelClosed { code: None } => f.write_str("server closed channel without close code"),
            Self::ProtocolDecode => f.write_str("protocol message failed validation"),
            Self::ProtocolEncode => f.write_str("protocol message failed encoding"),
            Self::InvalidServerTime(err) => err.fmt(f),
            Self::ReleaseSizeMismatch => f.write_str("downloaded release size mismatch"),
            Self::ReleaseIntegrityMismatch => f.write_str("downloaded release SHA-256 mismatch"),
            Self::GivenUp => f.write_str("the download was given up"),
            Self::SinkIo(kind) => write!(f, "local output write failed ({kind:?})"),
        }
    }
}

impl std::error::Error for TransportError {}

/// Outcome of `POST /v1/agent/enroll` (`PR-38`, `PR-39`, `PR-40`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EnrollResult {
    /// Enrollment succeeded (`200`).
    Enrolled(EnrollResponse),
    /// `403 enrollment_refused`: final for this token (`PR-39`, `PR-40`).
    Refused,
    /// `429`: rate-limited with optional parsed `Retry-After` seconds (`PR-39`, `PR-106`).
    RateLimited {
        /// Parsed `Retry-After` seconds, if present and valid.
        retry_after_s: Option<u64>,
    },
    /// Retryable server/request error (`408`, `5xx`, `400`, `413`, non-OwnRMM `403`, etc.).
    RetryableStatus {
        /// HTTP status code.
        status: u16,
    },
}

/// A live TLS 1.3 stream over a TCP socket (direct or inside an HTTP `CONNECT` tunnel).
#[derive(Debug)]
struct PrefixedTcp {
    prefix: Vec<u8>,
    pos: usize,
    tcp: TcpStream,
    /// The connection is over in both directions; only bytes that already arrived can still be read.
    over: Cell<bool>,
    /// Outgoing bytes are dropped instead of sent.
    discard_writes: bool,
}

impl PrefixedTcp {
    fn new(tcp: TcpStream, prefix: Vec<u8>) -> Self {
        Self { prefix, pos: 0, tcp, over: Cell::new(false), discard_writes: false }
    }

    fn set_deadlines(&self, timeout: Option<Duration>) -> io::Result<()> {
        if self.over.get() {
            return Ok(());
        }
        match self.tcp.set_read_timeout(timeout).and_then(|()| self.tcp.set_write_timeout(timeout)) {
            // macOS refuses a timeout (`EINVAL`) once a connection is closed in both directions, although
            // bytes that arrived before that are still waiting. They can be the server's close frame, so this
            // is no error yet: whatever is left is read without waiting, and then the read reports the end.
            Err(err) if err.kind() == io::ErrorKind::InvalidInput && timeout != Some(Duration::ZERO) => {
                self.tcp.set_nonblocking(true)?;
                self.over.set(true);
                Ok(())
            }
            res => res,
        }
    }

    /// With the connection over, "would block" means that nothing is left and nothing will come.
    fn end_if_over(&self, err: io::Error) -> io::Error {
        if self.over.get() && err.kind() == io::ErrorKind::WouldBlock {
            io::ErrorKind::ConnectionAborted.into()
        } else {
            err
        }
    }

    fn peer_addr(&self) -> io::Result<SocketAddr> {
        self.tcp.peer_addr()
    }
}

impl Read for PrefixedTcp {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.prefix.len() {
                self.prefix.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        self.tcp.read(buf).map_err(|err| self.end_if_over(err))
    }
}

impl Write for PrefixedTcp {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.discard_writes {
            return Ok(buf.len());
        }
        self.tcp.write(buf).map_err(|err| self.end_if_over(err))
    }

    fn flush(&mut self) -> io::Result<()> {
        self.tcp.flush()
    }
}

/// An established TLS 1.3 connection to the agent origin (never plaintext, `PR-2`).
#[derive(Debug)]
pub struct TlsStream {
    inner: StreamOwned<ClientConnection, PrefixedTcp>,
    peer_addr: SocketAddr,
}

impl TlsStream {
    /// The socket address connected to (the server's address, or the proxy's address if tunneled).
    #[must_use]
    pub const fn peer_addr(&self) -> SocketAddr {
        self.peer_addr
    }

    /// Adjusts read and write deadlines on the underlying TCP socket.
    ///
    /// # Errors
    ///
    /// Returns [`io::Error`] if setting socket timeouts fails.
    pub fn set_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.inner.sock.set_deadlines(timeout)
    }

    /// Drops everything still to be sent, now and later. After a failed write, rustls tries that write again
    /// before every read and fails there, so without this nothing the peer had sent could be read any more.
    pub(crate) const fn discard_writes(&mut self) {
        self.inner.sock.discard_writes = true;
    }
}

impl Read for TlsStream {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.inner.read(buf)
    }
}

impl Write for TlsStream {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}

impl DeadlineIo for TlsStream {
    fn set_io_timeout(&self, timeout: Option<Duration>) -> io::Result<()> {
        self.set_timeout(timeout)
    }
}

/// An authenticated agent channel ready for `hello` and protocol frames (`PR-44` to `PR-50`).
#[derive(Debug)]
pub struct AuthenticatedChannel {
    /// Bounded RFC 6455 WebSocket over TLS 1.3 (socket timeouts cleared; use `recv_until` for deadlines).
    pub ws: WsStream<TlsStream>,
    /// The `welcome` frame received from the server (`PR-50`).
    pub welcome: Welcome,
    /// Effective limits in force on this connection (`PR-140`).
    pub effective_limits: EffectiveLimits,
    /// Socket address this connection dialed.
    pub peer_addr: SocketAddr,
}

/// Opens a verified TLS 1.3 connection to `config.origin`, resolving DNS fresh (`PR-5`) and optionally
/// tunneling via `config.proxy` (`PR-6`).
///
/// # Errors
///
/// Returns [`TransportError`] with an honest [`TlsFailureCause`] on TLS failure (`PR-109`, `R-7`).
pub fn connect_tls(config: &TransportConfig) -> Result<TlsStream, TransportError> {
    let tls_config = config.build_tls().map_err(TransportError::Config)?;
    let server_name = config.origin.server_name().map_err(TransportError::Config)?;

    let (prefixed_tcp, peer_addr) = if let Some(proxy) = &config.proxy {
        let tcp = connect_tcp_fresh(config.resolver.as_ref(), proxy.host(), proxy.port(), config.timeouts.connect)?;
        let peer = tcp.peer_addr().map_err(|e| TransportError::TcpFailed(e.kind()))?;
        let leftover = establish_proxy_tunnel(&tcp, &config.origin, config.timeouts.headers)?;
        (PrefixedTcp::new(tcp, leftover), peer)
    } else {
        let tcp = connect_tcp_fresh(
            config.resolver.as_ref(),
            config.origin.host(),
            config.origin.port(),
            config.timeouts.connect,
        )?;
        let peer = tcp.peer_addr().map_err(|e| TransportError::TcpFailed(e.kind()))?;
        (PrefixedTcp::new(tcp, Vec::new()), peer)
    };

    let mut conn = ClientConnection::new(tls_config, server_name)
        .map_err(|_| TransportError::Tls(TlsFailureCause::HandshakeFailed))?;
    let mut sock = prefixed_tcp;

    let deadline = deadline_after(config.timeouts.tls);
    while conn.is_handshaking() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(TimeoutStage::TlsHandshake));
        }
        sock.set_deadlines(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        match conn.complete_io(&mut sock) {
            Ok(_) => {}
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if let Some(cause) = classify_io_tls_error(&err) {
                    return Err(TransportError::Tls(cause));
                }
                if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    return Err(TransportError::Timeout(TimeoutStage::TlsHandshake));
                }
                return Err(TransportError::Tls(TlsFailureCause::HandshakeFailed));
            }
        }
    }

    // Confirm negotiated protocol version is TLS 1.3 (defense in depth for PR-2).
    if conn.protocol_version() != Some(rustls::ProtocolVersion::TLSv1_3) {
        return Err(TransportError::Tls(TlsFailureCause::ProtocolVersion));
    }

    let peer_addr = sock.peer_addr().unwrap_or(peer_addr);
    Ok(TlsStream { inner: StreamOwned::new(conn, sock), peer_addr })
}

/// Sends `POST /v1/agent/enroll` over TLS 1.3 and reads the bounded answer (`PR-30`, `PR-38` to `PR-40`,
/// `PR-131`).
///
/// # Errors
///
/// Returns [`TransportError`] on network, TLS, proxy, captive portal, redirect, timeout, or decode failure.
pub fn enroll(
    config: &TransportConfig,
    signing_key: &SigningKey,
    token: &EnrollmentToken,
    facts: EnrollFacts,
) -> Result<EnrollResult, TransportError> {
    let body = build_enroll_request(signing_key, token, facts).map_err(|_| TransportError::ProtocolEncode)?;
    let mut stream = connect_tls(config)?;

    let request = format!(
        "POST /v1/agent/enroll HTTP/1.1\r\nHost: {}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        config.origin.host_header(),
        body.len()
    );
    let write_deadline = deadline_after(config.timeouts.headers);
    write_all_until(&mut stream, request.as_bytes(), write_deadline, TimeoutStage::HttpHeaders)?;
    write_all_until(&mut stream, &body, write_deadline, TimeoutStage::HttpHeaders)?;
    flush_until(&mut stream, write_deadline, TimeoutStage::HttpHeaders)?;

    let (head, leftover) = read_http_head(&mut stream, config.timeouts.headers)?;
    validate_common_http_response(&head)?;

    // Check HTML captive portal before reading body so >4 KiB login pages classify as CaptivePortal, not BodyTooLarge.
    if head.is_html_content_type() {
        return Err(TransportError::CaptivePortal { status: head.status });
    }
    if head.status == 429 {
        let retry_after_s = head.header("retry-after").and_then(parse_retry_after_s);
        return Ok(EnrollResult::RateLimited { retry_after_s });
    }

    let resp_body =
        read_http_body(&mut stream, &head, leftover, ENROLL_RESPONSE_BYTES, config.timeouts.body_idle, || false)?;

    if looks_like_html(&head, &resp_body) {
        return Err(TransportError::CaptivePortal { status: head.status });
    }

    match head.status {
        200 => {
            let parsed = EnrollResponse::decode(&resp_body).map_err(|_| TransportError::ProtocolDecode)?;
            Ok(EnrollResult::Enrolled(parsed))
        }
        403 => {
            // PR-39, PR-40, PR-133: only an OwnRMM `enrollment_refused` JSON body permanently retires the
            // token; a plain-text proxy/WAF 403 stays retryable so a valid token is not wiped spuriously.
            if ErrorBody::decode(&resp_body).is_ok_and(|e| e.error == ErrorBody::ENROLLMENT_REFUSED) {
                Ok(EnrollResult::Refused)
            } else {
                Ok(EnrollResult::RetryableStatus { status: 403 })
            }
        }
        status => Ok(EnrollResult::RetryableStatus { status }),
    }
}

/// Streams `GET /v1/agent/releases/<sha256>` into `sink`, enforcing the exact size cap, the 60-second idle timeout
/// (`PR-131`), and exact SHA-256 integrity (`PR-101`). It asks nothing about a metered connection: a release of the agent
/// goes over every one (`Q-170`).
///
/// Callers must pass a temporary/staging writer for `sink` and discard it whenever this function returns
/// `Err(...)` (`PR-130`): bytes are streamed before the final digest check completes.
///
/// `gives_up` is asked before connecting and between chunks.
///
/// # Errors
///
/// Returns [`TransportError::GivenUp`] when `gives_up` said so, [`TransportError::BodyTooLarge`] or
/// [`TransportError::ReleaseSizeMismatch`] for another size, [`TransportError::ReleaseIntegrityMismatch`] for another
/// SHA-256, or another [`TransportError`].
pub fn download_release<W, F>(
    config: &TransportConfig,
    expected_sha256: &Sha256Hex,
    expected_size_bytes: u64,
    mut sink: W,
    mut gives_up: F,
) -> Result<u64, TransportError>
where
    W: Write,
    F: FnMut() -> bool,
{
    if gives_up() {
        return Err(TransportError::GivenUp);
    }
    if expected_size_bytes > RELEASE_FILE_BYTES {
        return Err(TransportError::BodyTooLarge);
    }

    let mut stream = connect_tls(config)?;
    let path = format!("/v1/agent/releases/{expected_sha256}");
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {}\r\nAccept-Encoding: identity\r\nConnection: close\r\n\r\n",
        config.origin.host_header()
    );
    let write_deadline = deadline_after(config.timeouts.headers);
    write_all_until(&mut stream, request.as_bytes(), write_deadline, TimeoutStage::HttpHeaders)?;
    flush_until(&mut stream, write_deadline, TimeoutStage::HttpHeaders)?;

    let (head, leftover) = read_http_head(&mut stream, config.timeouts.headers)?;
    validate_common_http_response(&head)?;

    if head.is_html_content_type() {
        return Err(TransportError::CaptivePortal { status: head.status });
    }
    if matches!(head.status, 429 | 503) {
        let retry_after_s = head.header("retry-after").and_then(parse_retry_after_s);
        return Err(TransportError::RateLimited { retry_after_s });
    }
    if head.status != 200 {
        return Err(TransportError::UnexpectedHttpStatus { status: head.status });
    }

    let mut hasher = Sha256::new();
    let mut written: u64 = 0;

    stream_http_body(
        &mut stream,
        &head,
        leftover,
        expected_size_bytes,
        config.timeouts.body_idle,
        gives_up,
        |chunk| {
            hasher.update(chunk);
            sink.write_all(chunk).map_err(|e| TransportError::SinkIo(e.kind()))?;
            written = written.saturating_add(chunk.len() as u64);
            Ok(())
        },
    )?;

    if written != expected_size_bytes {
        return Err(TransportError::ReleaseSizeMismatch);
    }
    let digest: [u8; 32] = hasher.finalize().into();
    if Sha256Hex(digest) != *expected_sha256 {
        return Err(TransportError::ReleaseIntegrityMismatch);
    }
    Ok(written)
}

/// Opens `GET /v1/agent/channel` over TLS 1.3, completes the WebSocket upgrade (`PR-42`, `PR-126`) and
/// the Ed25519 challenge-response handshake (`PR-43` to `PR-50`, `PR-127`), and anchors `time_estimator`
/// from `welcome.server_time_ms` (`PR-53`).
///
/// Clears the handshake socket timeout before returning [`AuthenticatedChannel`] so callers can apply
/// `PR-62` liveness deadlines cleanly via [`WsStream::recv_until`].
///
/// # Errors
///
/// Returns [`TransportError`] on network, TLS, proxy, captive portal, upgrade, handshake, close, or clock
/// failure.
pub fn open_channel(
    config: &TransportConfig,
    signing_key: &SigningKey,
    device_id: &Id,
    agent_version: Version,
    mono_clock: &dyn MonotonicClock,
    time_estimator: &mut ServerTimeEstimator,
) -> Result<AuthenticatedChannel, TransportError> {
    open_channel_with_progress(config, signing_key, device_id, agent_version, mono_clock, time_estimator)
        .map_err(|(_, error)| error)
}

/// Both the live and simulated transport record where an attempt stopped (UP-18).
pub(crate) fn channel_attempt<T, W, C>(
    tls: Result<T, TransportError>,
    accept_welcome: impl FnOnce(T) -> Result<W, TransportError>,
    finish: impl FnOnce(W) -> Result<C, TransportError>,
) -> Result<C, (ChannelStep, TransportError)> {
    let stream = tls.map_err(|error| (ChannelStep::Connection, error))?;
    let accepted = accept_welcome(stream).map_err(|error| (ChannelStep::Handshake, error))?;
    finish(accepted).map_err(|error| (ChannelStep::Setup, error))
}

pub(crate) fn open_channel_with_progress(
    config: &TransportConfig,
    signing_key: &SigningKey,
    device_id: &Id,
    agent_version: Version,
    mono_clock: &dyn MonotonicClock,
    time_estimator: &mut ServerTimeEstimator,
) -> Result<AuthenticatedChannel, (ChannelStep, TransportError)> {
    channel_attempt(
        connect_tls(config),
        |stream| accept_welcome(stream, config, signing_key, device_id, agent_version, mono_clock, time_estimator),
        |mut channel| {
            channel.ws.stream_mut().set_timeout(None).map_err(|e| TransportError::TcpFailed(e.kind()))?;
            Ok(channel)
        },
    )
}

fn accept_welcome(
    mut stream: TlsStream,
    config: &TransportConfig,
    signing_key: &SigningKey,
    device_id: &Id,
    agent_version: Version,
    mono_clock: &dyn MonotonicClock,
    time_estimator: &mut ServerTimeEstimator,
) -> Result<AuthenticatedChannel, TransportError> {
    let peer_addr = stream.peer_addr();

    let client_key = make_client_key(config.rng.as_ref()).map_err(|_| TransportError::WebSocket(WsError::Random))?;
    let expected_accept = compute_accept_key(&client_key);

    // PR-7, PR-42, PR-126: HTTP/1.1 upgrade, v1 subprotocol, no extensions, no cookies/auth.
    let request = format!(
        "GET /v1/agent/channel HTTP/1.1\r\nHost: {}\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: {client_key}\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Protocol: {SUBPROTOCOL_V1}\r\n\r\n",
        config.origin.host_header()
    );
    let write_deadline = deadline_after(config.timeouts.headers);
    write_all_until(&mut stream, request.as_bytes(), write_deadline, TimeoutStage::HttpHeaders)?;
    flush_until(&mut stream, write_deadline, TimeoutStage::HttpHeaders)?;

    let (head, leftover) = read_http_head(&mut stream, config.timeouts.headers)?;
    validate_common_http_response(&head)?;

    if head.status != 101 {
        if head.is_html_content_type() {
            return Err(TransportError::CaptivePortal { status: head.status });
        }
        if head.status == 429 {
            let retry_after_s = head.header("retry-after").and_then(parse_retry_after_s);
            return Err(TransportError::RateLimited { retry_after_s });
        }
        let body =
            read_http_body(&mut stream, &head, leftover, ENROLL_RESPONSE_BYTES, config.timeouts.body_idle, || false)?;
        if looks_like_html(&head, &body) {
            return Err(TransportError::CaptivePortal { status: head.status });
        }
        if head.status == 400
            && let Ok(err_body) = ErrorBody::decode(&body)
            && err_body.error == ErrorBody::UNSUPPORTED_PROTOCOL
        {
            return Err(TransportError::UnsupportedProtocol);
        }
        return Err(TransportError::UnexpectedHttpStatus { status: head.status });
    }

    // Validate 101 Switching Protocols response headers strictly (RFC 6455, PR-42, PR-126).
    let upgrade_ok = head.single_header("upgrade").is_some_and(|v| v.trim().eq_ignore_ascii_case("websocket"));
    let conn_ok =
        head.header_values("connection").any(|v| v.split(',').any(|tok| tok.trim().eq_ignore_ascii_case("upgrade")));
    let accept_ok = head.single_header("sec-websocket-accept").is_some_and(|v| v.trim() == expected_accept);
    let proto_ok = head.single_header("sec-websocket-protocol").is_some_and(|v| v.trim() == SUBPROTOCOL_V1);
    let has_extensions = head.header("sec-websocket-extensions").is_some();

    if !upgrade_ok || !conn_ok || !accept_ok || !proto_ok || has_extensions {
        return Err(TransportError::InvalidUpgrade);
    }

    // PR-43, PR-127: 4 KiB handshake frame limit and strict overall 10 s deadline per handshake step.
    let mut ws = WsStream::new(stream, leftover, HANDSHAKE_FRAME_BYTES, HANDSHAKE_FRAME_BYTES);

    // Step 1: read `challenge` within one overall deadline (PR-44, PR-127).
    let challenge_deadline = deadline_after(config.timeouts.handshake_frame);
    let challenge_bytes = match ws.recv_until(Some(challenge_deadline), config.rng.as_ref()) {
        Ok(WsMessage::Text(bytes)) => bytes,
        Ok(WsMessage::Closed { code, .. }) => return Err(TransportError::ChannelClosed { code }),
        Err(WsError::Timeout) => return Err(TransportError::Timeout(TimeoutStage::ChannelHandshake)),
        Err(err) => return Err(TransportError::WebSocket(err)),
    };
    let challenge = Challenge::decode(&challenge_bytes).map_err(|_| {
        let _ = ws.send_close(4400, "protocol error", config.rng.as_ref());
        TransportError::ProtocolDecode
    })?;

    // Step 2: build and send `auth` (PR-45, PR-46); clamp diagnostic wall clock to I-JSON MAX_INT.
    const MAX_JSON_U64: u64 = MAX_INT as u64;
    let auth_bytes = Auth::build(
        signing_key,
        device_id,
        &challenge,
        config.origin.host(),
        agent_version,
        config.wall_clock.unix_ms().min(MAX_JSON_U64),
    )
    .map_err(|_| TransportError::ProtocolEncode)?;
    let welcome_deadline = deadline_after(config.timeouts.handshake_frame);
    ws.send_text_until(&auth_bytes, Some(welcome_deadline), config.rng.as_ref()).map_err(|err| match err {
        WsError::Timeout => TransportError::Timeout(TimeoutStage::ChannelHandshake),
        other => TransportError::WebSocket(other),
    })?;

    // Step 3: read `welcome` within one overall deadline (PR-50, PR-127).
    let welcome_bytes = match ws.recv_until(Some(welcome_deadline), config.rng.as_ref()) {
        Ok(WsMessage::Text(bytes)) => bytes,
        Ok(WsMessage::Closed { code, .. }) => return Err(TransportError::ChannelClosed { code }),
        Err(WsError::Timeout) => return Err(TransportError::Timeout(TimeoutStage::ChannelHandshake)),
        Err(err) => return Err(TransportError::WebSocket(err)),
    };
    let welcome = Welcome::decode(&welcome_bytes).map_err(|_| {
        let _ = ws.send_close(4400, "protocol error", config.rng.as_ref());
        TransportError::ProtocolDecode
    })?;

    // PR-53: anchor server time estimator from welcome.server_time_ms.
    time_estimator
        .on_welcome(welcome.server_time_ms, mono_clock.now_ms(), mono_clock.counts_sleep())
        .map_err(TransportError::InvalidServerTime)?;

    // PR-140: apply effective limits (never higher than built-in maxima).
    let effective_limits = welcome.limits.effective();
    let max_recv = usize::try_from(effective_limits.frame_bytes_to_agent).unwrap_or(HANDSHAKE_FRAME_BYTES);
    let max_send = usize::try_from(effective_limits.frame_bytes_to_server).unwrap_or(HANDSHAKE_FRAME_BYTES);
    ws.set_limits(max_recv, max_send);

    Ok(AuthenticatedChannel { ws, welcome, effective_limits, peer_addr })
}

// ---------------------------------------------------------------------------------------------------------
// Low-level TCP, CONNECT proxy, and HTTP/1.1 helpers
// ---------------------------------------------------------------------------------------------------------

fn connect_tcp_fresh(
    resolver: &dyn Resolver,
    host: &str,
    port: u16,
    timeout: Duration,
) -> Result<TcpStream, TransportError> {
    let addrs = resolver.resolve(host, port).map_err(|_| TransportError::DnsFailed)?;
    if addrs.is_empty() {
        return Err(TransportError::DnsFailed);
    }

    let deadline = deadline_after(timeout);
    let mut last_err: Option<io::Error> = None;

    for (idx, addr) in addrs.iter().enumerate() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(TimeoutStage::TcpConnect));
        }
        let left_count = u32::try_from(addrs.len() - idx).unwrap_or(u32::MAX);
        // Share remaining budget fairly across candidate addresses so a dead first IP cannot starve later IPs.
        let per_addr =
            remaining.checked_div(left_count).unwrap_or(remaining).max(Duration::from_millis(50)).min(remaining);
        match TcpStream::connect_timeout(addr, per_addr) {
            Ok(tcp) => {
                let _ = tcp.set_nodelay(true);
                return Ok(tcp);
            }
            Err(err) => {
                last_err = Some(err);
            }
        }
    }

    match last_err {
        Some(err) if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
            Err(TransportError::Timeout(TimeoutStage::TcpConnect))
        }
        Some(err) => Err(TransportError::TcpFailed(err.kind())),
        None => Err(TransportError::DnsFailed),
    }
}

fn establish_proxy_tunnel(
    mut tcp: &TcpStream,
    origin: &AgentOrigin,
    timeout: Duration,
) -> Result<Vec<u8>, TransportError> {
    let authority = origin.authority();
    // PR-6, PR-8: send CONNECT with Host only; no Proxy-Authorization, Authorization, or Cookie.
    let req = format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n");

    let deadline = deadline_after(timeout);
    let mut written = 0usize;
    let bytes = req.as_bytes();
    while written < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(TimeoutStage::ProxyConnect));
        }
        tcp.set_write_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        match tcp.write(&bytes[written..]) {
            Ok(0) => return Err(TransportError::TcpFailed(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                return Err(TransportError::Timeout(TimeoutStage::ProxyConnect));
            }
            Err(e) => return Err(TransportError::TcpFailed(e.kind())),
        }
    }
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(TimeoutStage::ProxyConnect));
        }
        tcp.set_write_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        match tcp.flush() {
            Ok(()) => break,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) => {
                return Err(TransportError::Timeout(TimeoutStage::ProxyConnect));
            }
            Err(e) => return Err(TransportError::TcpFailed(e.kind())),
        }
    }

    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(TransportError::Timeout(TimeoutStage::ProxyConnect));
    }
    let (head, leftover) = read_http_head_raw(tcp, remaining, TimeoutStage::ProxyConnect)?;
    match head.status {
        200 => {
            if head.is_html_content_type() {
                return Err(TransportError::CaptivePortal { status: 200 });
            }
            Ok(leftover)
        }
        407 => Err(TransportError::ProxyAuthRequired),
        301 | 302 | 303 | 307 | 308 => Err(TransportError::RedirectRefused { status: head.status }),
        status => {
            if head.is_html_content_type() {
                return Err(TransportError::CaptivePortal { status });
            }
            Err(TransportError::ProxyRejected { status })
        }
    }
}

#[derive(Debug)]
struct HttpResponseHead {
    status: u16,
    headers: Vec<(String, String)>,
}

impl HttpResponseHead {
    fn header(&self, lower_name: &str) -> Option<&str> {
        self.headers.iter().find(|(k, _)| k == lower_name).map(|(_, v)| v.as_str())
    }

    fn single_header(&self, lower_name: &str) -> Option<&str> {
        let mut iter = self.header_values(lower_name);
        let first = iter.next()?;
        if iter.next().is_some() { None } else { Some(first) }
    }

    fn header_values<'a>(&'a self, lower_name: &str) -> impl Iterator<Item = &'a str> {
        self.headers.iter().filter(move |(k, _)| k == lower_name).map(|(_, v)| v.as_str())
    }

    fn is_html_content_type(&self) -> bool {
        self.header("content-type").is_some_and(|v| {
            let media = v.split(';').next().unwrap_or("").trim();
            media.eq_ignore_ascii_case("text/html") || media.eq_ignore_ascii_case("application/xhtml+xml")
        })
    }
}

fn validate_common_http_response(head: &HttpResponseHead) -> Result<(), TransportError> {
    // PR-7: never follow redirects.
    if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
        return Err(TransportError::RedirectRefused { status: head.status });
    }
    // PR-7: accept no content encoding.
    for val in head.header_values("content-encoding") {
        if !val.trim().eq_ignore_ascii_case("identity") {
            return Err(TransportError::UnsupportedContentEncoding);
        }
    }
    Ok(())
}

fn looks_like_html(head: &HttpResponseHead, body: &[u8]) -> bool {
    if head.is_html_content_type() {
        return true;
    }
    let trimmed = body.iter().skip_while(|b| b.is_ascii_whitespace()).take(16).copied().collect::<Vec<u8>>();
    let lower = trimmed.to_ascii_lowercase();
    lower.starts_with(b"<!doctype html") || lower.starts_with(b"<html")
}

fn write_all_until(
    stream: &mut TlsStream,
    bytes: &[u8],
    deadline: Instant,
    stage: TimeoutStage,
) -> Result<(), TransportError> {
    let mut written = 0usize;
    while written < bytes.len() {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(stage));
        }
        stream.set_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        match stream.write(&bytes[written..]) {
            Ok(0) => return Err(TransportError::TcpFailed(io::ErrorKind::WriteZero)),
            Ok(n) => written += n,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if let Some(cause) = classify_io_tls_error(&e) {
                    return Err(TransportError::Tls(cause));
                }
                if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    return Err(TransportError::Timeout(stage));
                }
                return Err(TransportError::TcpFailed(e.kind()));
            }
        }
    }
    Ok(())
}

fn flush_until(stream: &mut TlsStream, deadline: Instant, stage: TimeoutStage) -> Result<(), TransportError> {
    loop {
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(stage));
        }
        stream.set_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        match stream.flush() {
            Ok(()) => return Ok(()),
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if let Some(cause) = classify_io_tls_error(&e) {
                    return Err(TransportError::Tls(cause));
                }
                if matches!(e.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    return Err(TransportError::Timeout(stage));
                }
                return Err(TransportError::TcpFailed(e.kind()));
            }
        }
    }
}

fn read_http_head(stream: &mut TlsStream, timeout: Duration) -> Result<(HttpResponseHead, Vec<u8>), TransportError> {
    let deadline = deadline_after(timeout);
    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0u8; 512];

    loop {
        if let Some(end) = find_header_end(&buf) {
            let head = parse_http_head(&buf[..end])?;
            let leftover = buf[end + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(TransportError::MalformedHttp);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(TimeoutStage::HttpHeaders));
        }
        stream.set_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        let space = (MAX_HTTP_HEADER_BYTES - buf.len()).min(scratch.len());
        match stream.read(&mut scratch[..space]) {
            Ok(0) => return Err(TransportError::MalformedHttp),
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if let Some(cause) = classify_io_tls_error(&err) {
                    return Err(TransportError::Tls(cause));
                }
                if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    return Err(TransportError::Timeout(TimeoutStage::HttpHeaders));
                }
                return Err(TransportError::TcpFailed(err.kind()));
            }
        }
    }
}

fn read_http_head_raw(
    mut tcp: &TcpStream,
    timeout: Duration,
    stage: TimeoutStage,
) -> Result<(HttpResponseHead, Vec<u8>), TransportError> {
    let deadline = deadline_after(timeout);
    let mut buf = Vec::with_capacity(512);
    let mut scratch = [0u8; 512];

    loop {
        if let Some(end) = find_header_end(&buf) {
            let head = parse_http_head(&buf[..end])?;
            let leftover = buf[end + 4..].to_vec();
            return Ok((head, leftover));
        }
        if buf.len() >= MAX_HTTP_HEADER_BYTES {
            return Err(TransportError::MalformedHttp);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(TransportError::Timeout(stage));
        }
        tcp.set_read_timeout(Some(remaining)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
        let space = (MAX_HTTP_HEADER_BYTES - buf.len()).min(scratch.len());
        match tcp.read(&mut scratch[..space]) {
            Ok(0) => return Err(TransportError::MalformedHttp),
            Ok(n) => buf.extend_from_slice(&scratch[..n]),
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => {
                if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                    return Err(TransportError::Timeout(stage));
                }
                return Err(TransportError::TcpFailed(err.kind()));
            }
        }
    }
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

fn has_forbidden_http_chars(s: &str) -> bool {
    s.bytes().any(|b| b == b'\r' || b == b'\n' || b == 0)
}

fn parse_http_head(raw: &[u8]) -> Result<HttpResponseHead, TransportError> {
    let text = std::str::from_utf8(raw).map_err(|_| TransportError::MalformedHttp)?;
    let mut lines = text.split("\r\n");
    let status_line = lines.next().ok_or(TransportError::MalformedHttp)?;
    if has_forbidden_http_chars(status_line) {
        return Err(TransportError::MalformedHttp);
    }
    // Expect "HTTP/1.1 <code>..." (accept HTTP/1.0 from legacy proxies on CONNECT too).
    let rest = status_line
        .strip_prefix("HTTP/1.1 ")
        .or_else(|| status_line.strip_prefix("HTTP/1.0 "))
        .ok_or(TransportError::MalformedHttp)?;
    let code_str = rest.get(..3).ok_or(TransportError::MalformedHttp)?;
    if !code_str.bytes().all(|b| b.is_ascii_digit()) {
        return Err(TransportError::MalformedHttp);
    }
    if rest.len() > 3 && !rest.as_bytes().get(3).is_some_and(|&b| b == b' ') {
        return Err(TransportError::MalformedHttp);
    }
    let status: u16 = code_str.parse().map_err(|_| TransportError::MalformedHttp)?;
    if !(100..=599).contains(&status) {
        return Err(TransportError::MalformedHttp);
    }

    let mut headers = Vec::new();
    for line in lines {
        if headers.len() >= MAX_HTTP_HEADERS {
            return Err(TransportError::MalformedHttp);
        }
        if has_forbidden_http_chars(line) {
            return Err(TransportError::MalformedHttp);
        }
        let (name, value) = line.split_once(':').ok_or(TransportError::MalformedHttp)?;
        if name.is_empty() || name.bytes().any(|b| b.is_ascii_whitespace() || b.is_ascii_control()) {
            return Err(TransportError::MalformedHttp);
        }
        headers.push((name.to_ascii_lowercase(), value.trim().to_owned()));
    }

    Ok(HttpResponseHead { status, headers })
}

fn read_http_body<F>(
    stream: &mut TlsStream,
    head: &HttpResponseHead,
    leftover: Vec<u8>,
    max_bytes: usize,
    idle_timeout: Duration,
    cancel: F,
) -> Result<Vec<u8>, TransportError>
where
    F: FnMut() -> bool,
{
    let mut out = Vec::new();
    stream_http_body(stream, head, leftover, max_bytes as u64, idle_timeout, cancel, |chunk| {
        out.extend_from_slice(chunk);
        Ok(())
    })?;
    Ok(out)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BodyFraming {
    Chunked,
    ContentLength(u64),
    CloseDelimited,
}

fn determine_body_framing(head: &HttpResponseHead) -> Result<BodyFraming, TransportError> {
    let te_values: Vec<&str> = head.header_values("transfer-encoding").collect();
    let cl_values: Vec<&str> = head.header_values("content-length").collect();

    if !te_values.is_empty() && !cl_values.is_empty() {
        // Reject Transfer-Encoding + Content-Length ambiguity (RFC 9112 §6.3).
        return Err(TransportError::MalformedHttp);
    }

    // RFC 9112 §6.3: 1xx, 204, and 304 responses carry no message body.
    if matches!(head.status, 100..=199 | 204 | 304) {
        return Ok(BodyFraming::ContentLength(0));
    }

    if !te_values.is_empty() {
        if te_values.len() == 1 && te_values[0].trim().eq_ignore_ascii_case("chunked") {
            return Ok(BodyFraming::Chunked);
        }
        return Err(TransportError::MalformedHttp);
    }

    if !cl_values.is_empty() {
        let mut parsed: Option<u64> = None;
        for raw in cl_values {
            let trimmed = raw.trim();
            if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
                return Err(TransportError::MalformedHttp);
            }
            let len: u64 = trimmed.parse().map_err(|_| TransportError::MalformedHttp)?;
            if let Some(prev) = parsed
                && prev != len
            {
                return Err(TransportError::MalformedHttp);
            }
            parsed = Some(len);
        }
        return Ok(BodyFraming::ContentLength(parsed.unwrap_or(0)));
    }

    Ok(BodyFraming::CloseDelimited)
}

struct BodyReader<'a> {
    stream: &'a mut TlsStream,
    buf: Vec<u8>,
    pos: usize,
    idle_timeout: Duration,
}

impl<'a> BodyReader<'a> {
    fn new(stream: &'a mut TlsStream, leftover: Vec<u8>, idle_timeout: Duration) -> Self {
        Self { stream, buf: leftover, pos: 0, idle_timeout }
    }

    fn fill_buf(&mut self) -> Result<usize, TransportError> {
        if self.pos < self.buf.len() {
            return Ok(self.buf.len() - self.pos);
        }
        self.buf.clear();
        self.pos = 0;
        let mut tmp = [0u8; 4096];
        loop {
            self.stream.set_timeout(Some(self.idle_timeout)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
            match self.stream.read(&mut tmp) {
                Ok(n) => {
                    self.buf.extend_from_slice(&tmp[..n]);
                    return Ok(n);
                }
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    if let Some(cause) = classify_io_tls_error(&err) {
                        return Err(TransportError::Tls(cause));
                    }
                    if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                        return Err(TransportError::Timeout(TimeoutStage::HttpBodyIdle));
                    }
                    return Err(TransportError::TcpFailed(err.kind()));
                }
            }
        }
    }

    fn read_more(&mut self, dst: &mut [u8]) -> Result<usize, TransportError> {
        if self.pos < self.buf.len() {
            let avail = &self.buf[self.pos..];
            let n = avail.len().min(dst.len());
            dst[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            if self.pos == self.buf.len() {
                self.buf.clear();
                self.pos = 0;
            }
            return Ok(n);
        }
        loop {
            self.stream.set_timeout(Some(self.idle_timeout)).map_err(|e| TransportError::TcpFailed(e.kind()))?;
            match self.stream.read(dst) {
                Ok(n) => return Ok(n),
                Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
                Err(err) => {
                    if let Some(cause) = classify_io_tls_error(&err) {
                        return Err(TransportError::Tls(cause));
                    }
                    if matches!(err.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock) {
                        return Err(TransportError::Timeout(TimeoutStage::HttpBodyIdle));
                    }
                    return Err(TransportError::TcpFailed(err.kind()));
                }
            }
        }
    }

    fn read_line(&mut self, max_len: usize) -> Result<Vec<u8>, TransportError> {
        let mut line = Vec::new();
        loop {
            if self.pos == self.buf.len() && self.fill_buf()? == 0 {
                return Err(TransportError::MalformedHttp);
            }
            let avail = &self.buf[self.pos..];
            if let Some(nl) = avail.iter().position(|&b| b == b'\n') {
                let take = nl + 1;
                if line.len().saturating_add(take) > max_len + 2 {
                    return Err(TransportError::MalformedHttp);
                }
                line.extend_from_slice(&avail[..take]);
                self.pos += take;
                if self.pos == self.buf.len() {
                    self.buf.clear();
                    self.pos = 0;
                }
                if !line.ends_with(b"\r\n") {
                    return Err(TransportError::MalformedHttp);
                }
                line.truncate(line.len() - 2);
                if line.len() > max_len {
                    return Err(TransportError::MalformedHttp);
                }
                return Ok(line);
            }
            if line.len().saturating_add(avail.len()) > max_len + 2 {
                return Err(TransportError::MalformedHttp);
            }
            line.extend_from_slice(avail);
            self.buf.clear();
            self.pos = 0;
        }
    }

    fn read_exact_bytes(&mut self, mut dst: &mut [u8]) -> Result<(), TransportError> {
        while !dst.is_empty() {
            let n = self.read_more(dst)?;
            if n == 0 {
                return Err(TransportError::MalformedHttp);
            }
            dst = &mut dst[n..];
        }
        Ok(())
    }
}

fn stream_http_body<F, C>(
    stream: &mut TlsStream,
    head: &HttpResponseHead,
    leftover: Vec<u8>,
    max_bytes: u64,
    idle_timeout: Duration,
    mut gives_up: F,
    mut on_chunk: C,
) -> Result<(), TransportError>
where
    F: FnMut() -> bool,
    C: FnMut(&[u8]) -> Result<(), TransportError>,
{
    let framing = determine_body_framing(head)?;
    let mut reader = BodyReader::new(stream, leftover, idle_timeout);
    let mut scratch = [0u8; 8192];
    let mut total: u64 = 0;

    match framing {
        BodyFraming::ContentLength(declared) => {
            if declared > max_bytes {
                return Err(TransportError::BodyTooLarge);
            }
            let mut remaining = declared;
            while remaining > 0 {
                if gives_up() {
                    return Err(TransportError::GivenUp);
                }
                let want = usize::try_from(remaining.min(scratch.len() as u64)).unwrap_or(scratch.len());
                let n = reader.read_more(&mut scratch[..want])?;
                if n == 0 {
                    return Err(TransportError::MalformedHttp);
                }
                on_chunk(&scratch[..n])?;
                remaining -= n as u64;
            }
        }
        BodyFraming::Chunked => loop {
            if gives_up() {
                return Err(TransportError::GivenUp);
            }
            let size_line = reader.read_line(MAX_CHUNK_LINE_BYTES)?;
            let size_text = std::str::from_utf8(&size_line).map_err(|_| TransportError::MalformedHttp)?;
            let hex_part = size_text.split(';').next().unwrap_or("").trim();
            if hex_part.is_empty() || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
                return Err(TransportError::MalformedHttp);
            }
            let chunk_len = u64::from_str_radix(hex_part, 16).map_err(|_| TransportError::MalformedHttp)?;
            if chunk_len == 0 {
                // Consume trailer lines bounded by both header count and cumulative byte budget.
                let mut trailers = 0usize;
                let mut trailer_bytes = 0usize;
                loop {
                    let line = reader.read_line(MAX_HTTP_HEADER_BYTES)?;
                    if line.is_empty() {
                        return Ok(());
                    }
                    trailers += 1;
                    trailer_bytes = trailer_bytes.saturating_add(line.len() + 2);
                    if trailers > MAX_HTTP_HEADERS || trailer_bytes > MAX_HTTP_HEADER_BYTES {
                        return Err(TransportError::MalformedHttp);
                    }
                }
            }
            total = total.checked_add(chunk_len).ok_or(TransportError::BodyTooLarge)?;
            if total > max_bytes {
                return Err(TransportError::BodyTooLarge);
            }
            let mut left = chunk_len;
            while left > 0 {
                if gives_up() {
                    return Err(TransportError::GivenUp);
                }
                let want = usize::try_from(left.min(scratch.len() as u64)).unwrap_or(scratch.len());
                let n = reader.read_more(&mut scratch[..want])?;
                if n == 0 {
                    return Err(TransportError::MalformedHttp);
                }
                on_chunk(&scratch[..n])?;
                left -= n as u64;
            }
            let mut crlf = [0u8; 2];
            reader.read_exact_bytes(&mut crlf)?;
            if crlf != *b"\r\n" {
                return Err(TransportError::MalformedHttp);
            }
        },
        BodyFraming::CloseDelimited => loop {
            if gives_up() {
                return Err(TransportError::GivenUp);
            }
            let n = reader.read_more(&mut scratch)?;
            if n == 0 {
                break;
            }
            total = total.checked_add(n as u64).ok_or(TransportError::BodyTooLarge)?;
            if total > max_bytes {
                return Err(TransportError::BodyTooLarge);
            }
            on_chunk(&scratch[..n])?;
        },
    }

    Ok(())
}

/// Exposed for tests that verify direct rustls error classification without a socket.
#[cfg(test)]
pub(crate) fn _classify_direct(err: &rustls::Error) -> TlsFailureCause {
    crate::tls::classify_tls_error(err)
}
