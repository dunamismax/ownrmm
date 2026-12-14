//! The agent's TLS, as far as `P1.5a` takes it: the client configuration every connection starts from, and
//! the first bytes a connection made from it would send.
//!
//! Nothing here opens a socket. The transport is `P1.5b`; this module exists so that the agent really links
//! its TLS and its crypto provider, and so that every runner that builds the agent also runs both once.
//! What it fixes already is what no later step may loosen (PR-2, D-10): TLS 1.3 alone, the provider named
//! in the code and never taken from a process-wide default, and a server verified against the roots it is
//! given and nothing else. The probe's root store is empty, so its configuration trusts no server at all.
//!
//! The provider is aws-lc-rs. The owner chose it over ring on 2026-12-13, from builds of both on every
//! target; `licenses/agent-dependencies.md` has what was measured.

use std::sync::Arc;

use rustls::crypto::CryptoProvider;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, ClientConnection, RootCertStore};

/// The crypto provider's name, as its crate is called.
pub const PROVIDER: &str = "aws-lc-rs";

/// A name under the top-level domain that RFC 6761 reserves and no resolver answers for. The probe needs a
/// name to put in its hello, and never looks one up.
const PROBE_NAME: &str = "agent.invalid";

fn provider() -> CryptoProvider {
    rustls::crypto::aws_lc_rs::default_provider()
}

/// Why the provider could not produce its first bytes. It names the stage and carries nothing else.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// The provider has no cipher suite for TLS 1.3.
    Versions,
    /// The connection could not be made: the provider could not draw its random bytes or its key share.
    Connection,
    /// The connection had nothing to send.
    Hello,
}

impl std::fmt::Display for ProbeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Versions => "the provider has no cipher suite for TLS 1.3",
            Self::Connection => "the provider could not start a connection",
            Self::Hello => "the connection had nothing to send",
        })
    }
}

impl std::error::Error for ProbeError {}

/// The client configuration every connection of the agent starts from: TLS 1.3 alone, the agent's own
/// provider, and a server certificate verified against `roots` and nothing else.
fn client_config(roots: RootCertStore) -> Result<ClientConfig, ProbeError> {
    Ok(ClientConfig::builder_with_provider(Arc::new(provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|_| ProbeError::Versions)?
        .with_root_certificates(roots)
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
    let config = client_config(RootCertStore::empty())?;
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
}
