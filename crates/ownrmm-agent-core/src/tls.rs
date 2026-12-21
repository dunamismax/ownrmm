//! The agent's TLS 1.3 configuration, compiled-in Mozilla roots, optional SPKI pinning, and honest failure
//! diagnostics (`PR-2`, `PR-3`, `PR-4`, `PR-109`, `TM-8`, `R-7`, `D-10`, `D-28`).
//!
//! Every connection uses rustls with `aws-lc-rs`, TLS 1.3 alone, and never consults the operating system's
//! TLS stack or trust store. A development certificate authority can be supplied only in tests or when the
//! `dev-ca` build feature is enabled (never in release builds, `PR-3`).

use std::fmt;
use std::io;
use std::sync::Arc;

use ownrmm_proto::encoding::Sha256Hex;
use rustls::client::WebPkiServerVerifier;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::crypto::CryptoProvider;
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::time_provider::TimeProvider;
use rustls::{
    AlertDescription, CertificateError, ClientConfig, ClientConnection, DigitallySignedStruct, Error as RustlsError,
    InvalidMessage, OtherError, PeerIncompatible, RootCertStore, SignatureScheme,
};

/// The crypto provider's name, as its crate is called (`D-28`).
pub const PROVIDER: &str = "aws-lc-rs";

/// Maximum number of SPKI SHA-256 pins an agent may be configured with (`PR-4`).
pub const MAX_PINS: usize = 4;

/// A name under the top-level domain that RFC 6761 reserves and no resolver answers for. The probe needs a
/// name to put in its hello, and never looks one up.
const PROBE_NAME: &str = "agent.invalid";

pub(crate) fn provider() -> CryptoProvider {
    // Defense in depth for PR-2: strip any TLS 1.2 cipher suites even when Cargo workspace
    // feature unification enables `rustls/tls12` for another workspace member (`ownrmm-server`).
    let mut crypto = rustls::crypto::aws_lc_rs::default_provider();
    crypto.cipher_suites.retain(|suite| suite.tls13().is_some());
    crypto
}

/// Why the `P1.5a` probe could not produce its first bytes. It names the stage and carries nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// The provider has no cipher suite for TLS 1.3.
    Versions,
    /// The connection could not be made: the provider could not draw its random bytes or its key share.
    Connection,
    /// The connection had nothing to send.
    Hello,
}

impl fmt::Display for ProbeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Versions => "the provider has no cipher suite for TLS 1.3",
            Self::Connection => "the provider could not start a connection",
            Self::Hello => "the connection had nothing to send",
        })
    }
}

impl std::error::Error for ProbeError {}

/// Why a TLS configuration could not be constructed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsConfigError {
    /// More than [`MAX_PINS`] pins were provided (`PR-4`).
    TooManyPins,
    /// A pin string was not 64 lowercase hexadecimal characters (`PR-4`, `PR-14`).
    InvalidPin,
    /// No trust anchors were available in the root store.
    EmptyRoots,
    /// A provided development CA certificate was not valid DER.
    InvalidRootCertificate,
    /// The crypto provider could not build a TLS 1.3 verifier or configuration.
    Provider,
}

impl fmt::Display for TlsConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::TooManyPins => "at most four server public-key pins are allowed",
            Self::InvalidPin => "pin must be 64 lowercase hexadecimal characters",
            Self::EmptyRoots => "TLS root store has no trust anchors",
            Self::InvalidRootCertificate => "development CA certificate is invalid",
            Self::Provider => "failed to initialize TLS 1.3 client configuration",
        })
    }
}

impl std::error::Error for TlsConfigError {}

/// Compiled-in Mozilla root certificates (`PR-3`, `D-10`), from pinned `webpki-roots`.
#[must_use]
pub fn mozilla_roots() -> RootCertStore {
    RootCertStore { roots: webpki_roots::TLS_SERVER_ROOTS.to_vec() }
}

/// Which root certificates the agent trusts (`PR-3`).
///
/// Release builds can only construct [`TlsTrust::MozillaRoots`]. Development CA roots exist solely under
/// `#[cfg(any(test, feature = "dev-ca"))]`.
#[derive(Debug, Clone)]
pub enum TlsTrust {
    /// The compiled-in Mozilla CA root program (`webpki-roots`).
    MozillaRoots,
    /// Explicit development CA root certificates (DER-encoded), for tests and `dev-ca` lab builds only.
    #[cfg(any(test, feature = "dev-ca"))]
    DevRoots(Vec<CertificateDer<'static>>),
}

impl TlsTrust {
    /// Constructs a development trust store from DER-encoded CA certificates (`PR-3`, `dev-ca` feature or
    /// tests only).
    #[cfg(any(test, feature = "dev-ca"))]
    #[must_use]
    pub fn from_dev_der(certs_der: Vec<Vec<u8>>) -> Self {
        Self::DevRoots(certs_der.into_iter().map(CertificateDer::from).collect())
    }

    fn to_root_store(&self) -> Result<RootCertStore, TlsConfigError> {
        match self {
            Self::MozillaRoots => {
                let store = mozilla_roots();
                if store.is_empty() {
                    return Err(TlsConfigError::EmptyRoots);
                }
                Ok(store)
            }
            #[cfg(any(test, feature = "dev-ca"))]
            Self::DevRoots(certs) => {
                if certs.is_empty() {
                    return Err(TlsConfigError::EmptyRoots);
                }
                let mut store = RootCertStore::empty();
                for cert in certs {
                    store.add(cert.clone()).map_err(|_| TlsConfigError::InvalidRootCertificate)?;
                }
                Ok(store)
            }
        }
    }
}

/// Validated set of 0 to 4 leaf-certificate SPKI SHA-256 pins (`PR-4`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TlsPinSet {
    pins: Vec<Sha256Hex>,
}

impl TlsPinSet {
    /// No pins configured (verify against compiled-in roots alone, `PR-3`).
    #[must_use]
    pub const fn empty() -> Self {
        Self { pins: Vec::new() }
    }

    /// Builds a pin set from up to [`MAX_PINS`] SHA-256 digests.
    ///
    /// # Errors
    ///
    /// Returns [`TlsConfigError::TooManyPins`] if more than four pins are supplied.
    pub fn new(pins: Vec<Sha256Hex>) -> Result<Self, TlsConfigError> {
        if pins.len() > MAX_PINS {
            return Err(TlsConfigError::TooManyPins);
        }
        Ok(Self { pins })
    }

    /// Parses up to [`MAX_PINS`] 64-character lowercase hexadecimal SPKI SHA-256 pins (`PR-4`).
    ///
    /// # Errors
    ///
    /// Returns [`TlsConfigError::TooManyPins`] or [`TlsConfigError::InvalidPin`].
    pub fn parse_hex<I, S>(hex_pins: I) -> Result<Self, TlsConfigError>
    where
        I: IntoIterator<Item = S>,
        S: AsRef<str>,
    {
        let mut pins = Vec::new();
        for item in hex_pins {
            if pins.len() >= MAX_PINS {
                return Err(TlsConfigError::TooManyPins);
            }
            let parsed = Sha256Hex::parse(item.as_ref()).map_err(|_| TlsConfigError::InvalidPin)?;
            pins.push(parsed);
        }
        Ok(Self { pins })
    }

    /// Whether no pins are configured.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pins.is_empty()
    }

    /// Number of configured pins (`0..=4`).
    #[must_use]
    pub fn len(&self) -> usize {
        self.pins.len()
    }

    /// Configured pins.
    #[must_use]
    pub fn as_slice(&self) -> &[Sha256Hex] {
        &self.pins
    }

    /// Whether `leaf_spki_sha256` matches at least one configured pin.
    #[must_use]
    pub fn matches(&self, leaf_spki_sha256: &Sha256Hex) -> bool {
        self.pins.iter().any(|pin| pin == leaf_spki_sha256)
    }
}

/// Specific proved check that failed during a TLS 1.3 handshake (`PR-109`, `R-7`, `TM-8`).
///
/// Every variant names only what the TLS stack actually verified and failed, and never asserts an unproved
/// external root cause (for example, an unknown issuer logs "possible TLS-inspecting proxy or untrusted CA",
/// and an expired or not-yet-valid certificate logs that validity dates failed without claiming whether the
/// local clock or the server certificate is at fault).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsFailureCause {
    /// Validity dates check failed: verification time is after the certificate's `notAfter` (`PR-109`).
    CertificateExpired,
    /// Validity dates check failed: verification time is before the certificate's `notBefore` (`PR-109`).
    CertificateNotYetValid,
    /// Issuer check failed: certificate chain does not terminate in any compiled-in root (`PR-109`, `PR-6`).
    UnknownIssuer,
    /// Server name check failed: certificate subject names do not match the configured agent origin (`PR-109`).
    NameMismatch,
    /// Pin check failed: certificate chain passed `PR-3`, but leaf SPKI SHA-256 matched no configured pin (`PR-4`, `PR-109`).
    PinMismatch,
    /// Protocol version negotiation failed: peer does not support TLS 1.3 (`PR-2`, `TM-8`).
    ProtocolVersion,
    /// Another certificate verification check failed (signature, encoding, purpose, revocation, etc.).
    CertificateInvalid,
    /// Handshake failed before or outside certificate verification (alert, non-TLS bytes, reset, or EOF).
    HandshakeFailed,
}

impl TlsFailureCause {
    /// Fixed machine-readable code for structured logs (`AGENTS.md`, section 8).
    #[must_use]
    pub const fn code(self) -> &'static str {
        match self {
            Self::CertificateExpired => "tls_certificate_expired",
            Self::CertificateNotYetValid => "tls_certificate_not_yet_valid",
            Self::UnknownIssuer => "tls_unknown_issuer",
            Self::NameMismatch => "tls_name_mismatch",
            Self::PinMismatch => "tls_pin_mismatch",
            Self::ProtocolVersion => "tls_protocol_version",
            Self::CertificateInvalid => "tls_certificate_invalid",
            Self::HandshakeFailed => "tls_handshake_failed",
        }
    }

    /// Honest local diagnostic message naming only the check that failed (`PR-109`, `R-7`).
    #[must_use]
    pub const fn diagnostic(self) -> &'static str {
        match self {
            Self::CertificateExpired => {
                "TLS certificate validity dates check failed (certificate is expired for the current clock; verify local clock and server certificate)"
            }
            Self::CertificateNotYetValid => {
                "TLS certificate validity dates check failed (certificate is not yet valid for the current clock; verify local clock and server certificate)"
            }
            Self::UnknownIssuer => {
                "TLS certificate issuer check failed (untrusted root; possible TLS-inspecting proxy or untrusted CA)"
            }
            Self::NameMismatch => {
                "TLS certificate name check failed (certificate does not match configured agent origin)"
            }
            Self::PinMismatch => {
                "TLS pin check failed (server certificate public key does not match any configured pin)"
            }
            Self::ProtocolVersion => "TLS version check failed (peer does not support TLS 1.3)",
            Self::CertificateInvalid => "TLS certificate verification failed",
            Self::HandshakeFailed => "TLS handshake failed (peer reset, non-TLS response, or protocol alert)",
        }
    }
}

impl fmt::Display for TlsFailureCause {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.diagnostic())
    }
}

/// Sentinel error wrapped inside [`rustls::OtherError`] when `PR-4` SPKI pinning fails after `PR-3` succeeds.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct PinMismatchError;

impl fmt::Display for PinMismatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("server certificate SPKI SHA-256 did not match any configured pin")
    }
}

impl std::error::Error for PinMismatchError {}

/// Classifies a [`rustls::Error`] into an honest [`TlsFailureCause`] (`PR-109`, `R-7`).
#[must_use]
pub fn classify_tls_error(err: &RustlsError) -> TlsFailureCause {
    match err {
        RustlsError::InvalidCertificate(cert_err) => match cert_err {
            CertificateError::Expired | CertificateError::ExpiredContext { .. } => TlsFailureCause::CertificateExpired,
            CertificateError::NotValidYet | CertificateError::NotValidYetContext { .. } => {
                TlsFailureCause::CertificateNotYetValid
            }
            CertificateError::UnknownIssuer => TlsFailureCause::UnknownIssuer,
            CertificateError::NotValidForName | CertificateError::NotValidForNameContext { .. } => {
                TlsFailureCause::NameMismatch
            }
            CertificateError::Other(other) if other.0.downcast_ref::<PinMismatchError>().is_some() => {
                TlsFailureCause::PinMismatch
            }
            _ => TlsFailureCause::CertificateInvalid,
        },
        RustlsError::Other(other) if other.0.downcast_ref::<PinMismatchError>().is_some() => {
            TlsFailureCause::PinMismatch
        }
        RustlsError::AlertReceived(AlertDescription::ProtocolVersion)
        | RustlsError::InvalidMessage(InvalidMessage::UnknownProtocolVersion)
        | RustlsError::PeerIncompatible(
            PeerIncompatible::ServerDoesNotSupportTls12Or13
            | PeerIncompatible::ServerTlsVersionIsDisabledByOurConfig
            | PeerIncompatible::Tls12NotOffered
            | PeerIncompatible::Tls12NotOfferedOrEnabled
            | PeerIncompatible::SupportedVersionsExtensionRequired,
        ) => TlsFailureCause::ProtocolVersion,
        RustlsError::InappropriateHandshakeMessage { .. }
        | RustlsError::InvalidMessage(_)
        | RustlsError::AlertReceived(_)
        | RustlsError::InappropriateMessage { .. }
        | RustlsError::PeerIncompatible(_)
        | RustlsError::PeerMisbehaved(_)
        | RustlsError::DecryptError
        | RustlsError::EncryptError
        | RustlsError::FailedToGetCurrentTime
        | RustlsError::FailedToGetRandomBytes
        | RustlsError::HandshakeNotComplete
        | RustlsError::PeerSentOversizedRecord
        | RustlsError::NoApplicationProtocol
        | RustlsError::BadMaxFragmentSize
        | RustlsError::General(_)
        | RustlsError::Other(_)
        | _ => TlsFailureCause::HandshakeFailed,
    }
}

/// Extracts a [`TlsFailureCause`] from an [`io::Error`] if it wraps a [`rustls::Error`].
#[must_use]
pub fn classify_io_tls_error(err: &io::Error) -> Option<TlsFailureCause> {
    err.get_ref().and_then(|inner| inner.downcast_ref::<RustlsError>()).map(classify_tls_error)
}

/// Why a leaf certificate's `SubjectPublicKeyInfo` could not be extracted.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SpkiError {
    /// DER structure is truncated, malformed, or uses non-canonical encoding.
    MalformedDer,
}

impl fmt::Display for SpkiError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("malformed X.509 DER certificate")
    }
}

impl std::error::Error for SpkiError {}

/// Extracts the exact DER-encoded `SubjectPublicKeyInfo` TLV bytes from a DER-encoded X.509 certificate
/// (`PR-4`, RFC 5280 §4.1).
///
/// # Errors
///
/// Returns [`SpkiError::MalformedDer`] if `cert_der` is truncated, has unexpected tags, or uses non-canonical
/// DER length encodings.
pub fn extract_spki_der(cert_der: &[u8]) -> Result<&[u8], SpkiError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_body, cert_rest) = read_tlv(cert_der, 0x30)?;
    if !cert_rest.is_empty() {
        return Err(SpkiError::MalformedDer);
    }
    // TBSCertificate ::= SEQUENCE { ... }
    let (mut tbs, sig_and_val) = read_tlv(cert_body, 0x30)?;
    // Validate Certificate trailing signatureAlgorithm (SEQUENCE) and signatureValue (BIT STRING).
    let (_sig_alg, after_sig_alg) = read_tlv(sig_and_val, 0x30)?;
    let (_sig_val, trailing) = read_tlv(after_sig_alg, 0x03)?;
    if !trailing.is_empty() {
        return Err(SpkiError::MalformedDer);
    }

    // Optional version [0] EXPLICIT Version DEFAULT v1 (constructed context-specific tag 0xA0)
    if tbs.first() == Some(&0xA0) {
        let (_ver_body, rest) = read_tlv(tbs, 0xA0)?;
        tbs = rest;
    }

    // serialNumber INTEGER (0x02)
    let (_, rest) = read_tlv(tbs, 0x02)?;
    // signature AlgorithmIdentifier SEQUENCE (0x30)
    let (_, rest) = read_tlv(rest, 0x30)?;
    // issuer Name SEQUENCE (0x30)
    let (_, rest) = read_tlv(rest, 0x30)?;
    // validity Validity SEQUENCE (0x30)
    let (_, rest) = read_tlv(rest, 0x30)?;
    // subject Name SEQUENCE (0x30)
    let (_, rest) = read_tlv(rest, 0x30)?;
    // subjectPublicKeyInfo SubjectPublicKeyInfo SEQUENCE (0x30) -- keep full TLV!
    let (spki_tlv, _extensions) = read_tlv_with_header(rest, 0x30)?;
    // Validate SubjectPublicKeyInfo ::= SEQUENCE { algorithm AlgorithmIdentifier, subjectPublicKey BIT STRING }
    let (spki_body, _) = read_tlv(spki_tlv, 0x30)?;
    let (_alg, after_alg) = read_tlv(spki_body, 0x30)?;
    let (_key_bits, spki_tail) = read_tlv(after_alg, 0x03)?;
    if !spki_tail.is_empty() {
        return Err(SpkiError::MalformedDer);
    }
    Ok(spki_tlv)
}

/// Computes the `PR-4` SPKI pin (`SHA-256` of the leaf certificate's DER-encoded `SubjectPublicKeyInfo`).
///
/// # Errors
///
/// Returns [`SpkiError::MalformedDer`] if `cert_der` is not a valid X.509 certificate.
pub fn cert_spki_sha256(cert_der: &[u8]) -> Result<Sha256Hex, SpkiError> {
    let spki = extract_spki_der(cert_der)?;
    Ok(Sha256Hex::of(spki))
}

fn read_tlv(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), SpkiError> {
    let (full, rest) = read_tlv_with_header(input, expected_tag)?;
    let header_len = full.len() - read_length(full.get(1..).ok_or(SpkiError::MalformedDer)?)?.0;
    let body = full.get(header_len..).ok_or(SpkiError::MalformedDer)?;
    Ok((body, rest))
}

fn read_tlv_with_header(input: &[u8], expected_tag: u8) -> Result<(&[u8], &[u8]), SpkiError> {
    let &tag = input.first().ok_or(SpkiError::MalformedDer)?;
    if tag != expected_tag {
        return Err(SpkiError::MalformedDer);
    }
    let after_tag = input.get(1..).ok_or(SpkiError::MalformedDer)?;
    let (len, len_bytes) = read_length(after_tag)?;
    let total = 1usize.checked_add(len_bytes).and_then(|n| n.checked_add(len)).ok_or(SpkiError::MalformedDer)?;
    let tlv = input.get(..total).ok_or(SpkiError::MalformedDer)?;
    let rest = input.get(total..).ok_or(SpkiError::MalformedDer)?;
    Ok((tlv, rest))
}

fn read_length(input: &[u8]) -> Result<(usize, usize), SpkiError> {
    let &first = input.first().ok_or(SpkiError::MalformedDer)?;
    if first < 0x80 {
        return Ok((usize::from(first), 1));
    }
    if first == 0x80 {
        // Indefinite length is forbidden in DER.
        return Err(SpkiError::MalformedDer);
    }
    let count = usize::from(first & 0x7f);
    if count == 0 || count > 4 {
        return Err(SpkiError::MalformedDer);
    }
    let bytes = input.get(1..1 + count).ok_or(SpkiError::MalformedDer)?;
    // Reject non-canonical leading zero byte in long-form length.
    if bytes.first() == Some(&0) {
        return Err(SpkiError::MalformedDer);
    }
    let mut len = 0usize;
    for &b in bytes {
        len = (len << 8) | usize::from(b);
    }
    // Reject long-form encoding for values < 128.
    if len < 0x80 {
        return Err(SpkiError::MalformedDer);
    }
    Ok((len, 1 + count))
}

/// Wraps rustls's standard `WebPkiServerVerifier` to enforce `PR-3` in full AND `PR-4` SPKI pinning.
#[derive(Debug)]
struct PinnedServerVerifier {
    inner: Arc<WebPkiServerVerifier>,
    pins: TlsPinSet,
}

impl ServerCertVerifier for PinnedServerVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        intermediates: &[CertificateDer<'_>],
        server_name: &ServerName<'_>,
        ocsp_response: &[u8],
        now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        // PR-4: PR-3 still applies in full first.
        let verified = self.inner.verify_server_cert(end_entity, intermediates, server_name, ocsp_response, now)?;

        if !self.pins.is_empty() {
            let leaf_pin = cert_spki_sha256(end_entity.as_ref())
                .map_err(|_| RustlsError::InvalidCertificate(CertificateError::BadEncoding))?;
            if !self.pins.matches(&leaf_pin) {
                return Err(RustlsError::InvalidCertificate(CertificateError::Other(OtherError(Arc::new(
                    PinMismatchError,
                )))));
            }
        }

        Ok(verified)
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        Err(RustlsError::General("TLS 1.2 is disabled (PR-2)".to_owned()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        self.inner.verify_tls13_signature(message, cert, dss)
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.inner.supported_verify_schemes()
    }
}

/// Builds the TLS 1.3 [`ClientConfig`] for an agent connection (`PR-2`, `PR-3`, `PR-4`, `D-10`, `D-28`).
///
/// - Protocol versions: TLS 1.3 alone.
/// - Crypto provider: `aws-lc-rs` named explicitly, never taken from process global state.
/// - Trust store: compiled-in Mozilla roots (or explicit `DevRoots` under tests/`dev-ca`).
/// - Pins: if non-empty, leaf SPKI SHA-256 must match one pin in addition to full `PR-3` verification.
/// - Time provider: optional wall-clock source for certificate validity checks (`RealTime` when `None`).
///
/// # Errors
///
/// Returns [`TlsConfigError`] if the root store is empty/invalid or the provider fails.
pub fn build_client_config(
    trust: &TlsTrust,
    pins: &TlsPinSet,
    time_provider: Option<Arc<dyn TimeProvider>>,
) -> Result<Arc<ClientConfig>, TlsConfigError> {
    let crypto = Arc::new(provider());
    let roots = Arc::new(trust.to_root_store()?);

    let builder = match time_provider {
        Some(tp) => ClientConfig::builder_with_details(Arc::clone(&crypto), tp),
        None => ClientConfig::builder_with_provider(Arc::clone(&crypto)),
    };
    let builder = builder.with_protocol_versions(&[&rustls::version::TLS13]).map_err(|_| TlsConfigError::Provider)?;

    let config = if pins.is_empty() {
        builder.with_root_certificates(roots).with_no_client_auth()
    } else {
        let inner =
            WebPkiServerVerifier::builder_with_provider(roots, crypto).build().map_err(|_| TlsConfigError::Provider)?;
        let verifier = Arc::new(PinnedServerVerifier { inner, pins: pins.clone() });
        builder.dangerous().with_custom_certificate_verifier(verifier).with_no_client_auth()
    };

    Ok(Arc::new(config))
}

/// The probe configuration for `P1.5a`: TLS 1.3 alone with an empty root store that trusts nothing.
fn probe_client_config() -> Result<ClientConfig, ProbeError> {
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ProbeError::Versions)?
        .with_root_certificates(RootCertStore::empty())
        .with_no_client_auth())
}

/// The bytes a connection would send first: one TLS record that holds a ClientHello. Making it draws the
/// hello's random bytes and a key share from the provider, so it fails on a machine where the provider
/// cannot run. Nothing is sent anywhere.
///
/// # Errors
///
/// A [`ProbeError`] that names the stage that failed.
pub fn client_hello() -> Result<Vec<u8>, ProbeError> {
    let config = probe_client_config()?;
    let name = ServerName::try_from(PROBE_NAME).map_err(|_| ProbeError::Connection)?;
    let mut connection = ClientConnection::new(Arc::new(config), name).map_err(|_| ProbeError::Connection)?;
    let mut hello = Vec::new();
    match connection.write_tls(&mut hello) {
        Ok(written) if written > 0 => Ok(hello),
        _ => Err(ProbeError::Hello),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The `supported_versions` extension (RFC 8446, section 4.2.1) as a client that offers TLS 1.3 and
    /// nothing else writes it: type 43, three bytes of data, a list of two bytes, `0x0304`.
    const ONLY_TLS13: [u8; 7] = [0x00, 0x2b, 0x00, 0x03, 0x02, 0x03, 0x04];

    fn holds(haystack: &[u8], needle: &[u8]) -> bool {
        haystack.windows(needle.len()).any(|window| window == needle)
    }

    /// PR-2: the agent offers TLS 1.3 and no earlier version.
    #[test]
    fn pr_2_the_agent_offers_tls_1_3_and_nothing_earlier() {
        let crypto = provider();
        assert!(!crypto.cipher_suites.is_empty());
        assert!(crypto.cipher_suites.iter().all(|suite| suite.tls13().is_some()));

        let hello = client_hello().expect("the provider makes a hello");
        // A handshake record (type 22) whose first message is a ClientHello (type 1).
        assert_eq!(hello[0], 22);
        assert_eq!(hello[5], 1);
        assert!(holds(&hello, &ONLY_TLS13), "the hello offers something other than TLS 1.3 alone");
        assert!(holds(&hello, PROBE_NAME.as_bytes()));
    }

    /// The provider's random source works on this machine: two hellos never share their random bytes.
    #[test]
    fn every_hello_is_drawn_afresh() {
        let first = client_hello().expect("the provider makes a hello");
        let second = client_hello().expect("the provider makes a hello");
        // The 32 random bytes follow the record header (5 bytes), the message header (4) and the legacy
        // version (2).
        assert_ne!(first[11..43], second[11..43]);
    }

    /// PR-3: the compiled-in Mozilla root store is populated and builds a TLS 1.3 client config.
    #[test]
    fn pr_3_mozilla_roots_are_compiled_in() {
        let roots = mozilla_roots();
        assert!(roots.len() >= 100, "expected Mozilla root store to hold >= 100 CAs, found {}", roots.len());
        let cfg = build_client_config(&TlsTrust::MozillaRoots, &TlsPinSet::empty(), None)
            .expect("Mozilla roots build TLS 1.3 client config");
        let name = ServerName::try_from("agent.invalid").expect("valid server name");
        let mut conn = ClientConnection::new(cfg, name).expect("connection initializes");
        let mut hello = Vec::new();
        let written = conn.write_tls(&mut hello).expect("writes ClientHello");
        assert!(written > 1_400, "expected post-quantum hybrid ClientHello (>1400 bytes), got {written}");
    }

    /// PR-4: pin set bounds (0..=4 lowercase hex SHA-256 digests).
    #[test]
    fn pr_4_pin_set_enforces_count_and_format() {
        let a = "0000000000000000000000000000000000000000000000000000000000000001";
        let b = "0000000000000000000000000000000000000000000000000000000000000002";
        let c = "0000000000000000000000000000000000000000000000000000000000000003";
        let d = "0000000000000000000000000000000000000000000000000000000000000004";
        let e = "0000000000000000000000000000000000000000000000000000000000000005";

        assert!(TlsPinSet::parse_hex([a, b, c, d]).is_ok());
        assert_eq!(TlsPinSet::parse_hex([a, b, c, d, e]), Err(TlsConfigError::TooManyPins));
        assert_eq!(
            TlsPinSet::parse_hex(["000000000000000000000000000000000000000000000000000000000000000A"]),
            Err(TlsConfigError::InvalidPin)
        );
        assert_eq!(TlsPinSet::parse_hex(["not-hex"]), Err(TlsConfigError::InvalidPin));
    }

    /// Malformed DER never panics and returns MalformedDer.
    #[test]
    fn extract_spki_rejects_malformed_der() {
        assert_eq!(extract_spki_der(&[]), Err(SpkiError::MalformedDer));
        assert_eq!(extract_spki_der(&[0x30, 0x80, 0x00, 0x00]), Err(SpkiError::MalformedDer)); // indefinite
        assert_eq!(extract_spki_der(&[0x30, 0x81, 0x05, 0, 0, 0, 0, 0]), Err(SpkiError::MalformedDer)); // non-canonical
        assert_eq!(extract_spki_der(&[0x30, 0x82, 0x00, 0x80]), Err(SpkiError::MalformedDer)); // leading zero
    }
}
