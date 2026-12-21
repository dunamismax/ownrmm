//! Minimal Ed25519 X.509 v3 certificate & PKCS#8 generator for hermetic `ownrmm-server` outbound TLS tests.
//!
//! Uses only `ed25519-dalek` and `rustls` (already pinned in the workspace) so TLS 1.2 and TLS 1.3 tests
//! require zero extra crates or external OpenSSL tooling.

use std::net::IpAddr;
use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};
use rustls::{RootCertStore, ServerConfig};

/// OID 1.3.101.112 (Ed25519) wrapped in AlgorithmIdentifier SEQUENCE.
const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// A generated test Certificate Authority.
#[derive(Debug)]
pub(crate) struct TestCa {
    key: SigningKey,
    cn: String,
    pub(crate) cert_der: CertificateDer<'static>,
}

/// A generated leaf server certificate and PKCS#8 private key.
#[derive(Debug)]
pub(crate) struct TestServerCert {
    pub(crate) cert_der: CertificateDer<'static>,
    pub(crate) ca_der: CertificateDer<'static>,
    pub(crate) key_pkcs8: Vec<u8>,
}

impl TestCa {
    pub(crate) fn generate(seed: [u8; 32], cn: &str) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let pub_bytes = key.verifying_key().to_bytes();
        let spki = encode_ed25519_spki(&pub_bytes);
        let name = encode_cn_name(cn);
        // Valid 2020-01-01 .. 2035-01-01
        let validity = encode_validity("200101000000Z", "350101000000Z");

        // BasicConstraints (cA=TRUE, critical) + KeyUsage (keyCertSign | cRLSign, critical)
        let bc = encode_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[&[0x01, 0x01, 0xff]]));
        let ku = encode_extension(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06]);
        let exts = der_explicit(0xa3, &der_seq(&[&bc, &ku]));

        let tbs = der_seq(&[
            &der_explicit(0xa0, &[0x02, 0x01, 0x02]),
            &[0x02, 0x01, 0x01],
            ED25519_ALG_ID,
            &name,
            &validity,
            &name,
            &spki,
            &exts,
        ]);

        let sig = key.sign(&tbs).to_bytes();
        let sig_bits = der_bit_string(&sig);
        let cert = der_seq(&[&tbs, ED25519_ALG_ID, &sig_bits]);

        Self { key, cn: cn.to_owned(), cert_der: CertificateDer::from(cert) }
    }

    pub(crate) fn root_store(&self) -> RootCertStore {
        let mut store = RootCertStore::empty();
        store.add(self.cert_der.clone()).expect("add test CA");
        store
    }

    pub(crate) fn issue_server_cert(
        &self,
        leaf_seed: [u8; 32],
        dns_names: &[&str],
        ip_addrs: &[IpAddr],
        not_before_utc: &str,
        not_after_utc: &str,
    ) -> TestServerCert {
        let leaf_key = SigningKey::from_bytes(&leaf_seed);
        let pub_bytes = leaf_key.verifying_key().to_bytes();
        let spki = encode_ed25519_spki(&pub_bytes);
        let issuer = encode_cn_name(&self.cn);
        let subject = encode_cn_name(dns_names.first().copied().unwrap_or("server.invalid"));
        let validity = encode_validity(not_before_utc, not_after_utc);

        let bc = encode_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[]));
        let ku = encode_extension(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x07, 0x80]);
        let eku = encode_extension(
            &[0x55, 0x1d, 0x25],
            false,
            &der_seq(&[&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]]),
        );

        let mut san_entries: Vec<Vec<u8>> = Vec::new();
        for name in dns_names {
            // [2] IMPLICIT IA5String (dNSName)
            san_entries.push(der_tlv(0x82, name.as_bytes()));
        }
        for ip in ip_addrs {
            // [7] IMPLICIT OCTET STRING (iPAddress)
            match ip {
                IpAddr::V4(v4) => san_entries.push(der_tlv(0x87, &v4.octets())),
                IpAddr::V6(v6) => san_entries.push(der_tlv(0x87, &v6.octets())),
            }
        }
        let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
        let san = encode_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&san_refs));

        let exts = der_explicit(0xa3, &der_seq(&[&bc, &ku, &eku, &san]));

        let tbs = der_seq(&[
            &der_explicit(0xa0, &[0x02, 0x01, 0x02]),
            &[0x02, 0x01, 0x02],
            ED25519_ALG_ID,
            &issuer,
            &validity,
            &subject,
            &spki,
            &exts,
        ]);

        let sig = self.key.sign(&tbs).to_bytes();
        let sig_bits = der_bit_string(&sig);
        let cert = der_seq(&[&tbs, ED25519_ALG_ID, &sig_bits]);
        let key_pkcs8 = encode_ed25519_pkcs8(&leaf_seed);

        TestServerCert { cert_der: CertificateDer::from(cert), ca_der: self.cert_der.clone(), key_pkcs8 }
    }
}

impl TestServerCert {
    pub(crate) fn server_config_tls13(&self) -> Arc<ServerConfig> {
        self.server_config_with_versions(&[&rustls::version::TLS13])
    }

    pub(crate) fn server_config_tls12(&self) -> Arc<ServerConfig> {
        self.server_config_with_versions(&[&rustls::version::TLS12])
    }

    fn server_config_with_versions(&self, versions: &[&'static rustls::SupportedProtocolVersion]) -> Arc<ServerConfig> {
        let chain = vec![self.cert_der.clone(), self.ca_der.clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()));
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(versions)
            .expect("TLS version supported")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("valid Ed25519 test server cert");
        Arc::new(cfg)
    }
}

fn encode_ed25519_spki(pub_bytes: &[u8; 32]) -> Vec<u8> {
    let bits = der_bit_string(pub_bytes);
    der_seq(&[ED25519_ALG_ID, &bits])
}

fn encode_ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    let inner_seed = der_tlv(0x04, seed);
    let priv_octet = der_tlv(0x04, &inner_seed);
    der_seq(&[&[0x02, 0x01, 0x00], ED25519_ALG_ID, &priv_octet])
}

fn encode_cn_name(cn: &str) -> Vec<u8> {
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
    let val = der_tlv(0x0c, cn.as_bytes());
    let atv = der_seq(&[&oid_cn, &val]);
    let rdn = der_tlv(0x31, &atv);
    der_seq(&[&rdn])
}

fn encode_validity(not_before_utc: &str, not_after_utc: &str) -> Vec<u8> {
    let nb = der_tlv(0x17, not_before_utc.as_bytes());
    let na = der_tlv(0x17, not_after_utc.as_bytes());
    der_seq(&[&nb, &na])
}

fn encode_extension(oid_bytes: &[u8], critical: bool, value: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, oid_bytes);
    let oct = der_tlv(0x04, value);
    if critical { der_seq(&[&oid, &[0x01, 0x01, 0xff], &oct]) } else { der_seq(&[&oid, &oct]) }
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_explicit(tag: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(tag, inner)
}

fn der_seq(items: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for item in items {
        body.extend_from_slice(item);
    }
    der_tlv(0x30, &body)
}

fn der_tlv(tag: u8, value: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(2 + value.len());
    out.push(tag);
    if value.len() < 128 {
        out.push(u8::try_from(value.len()).expect("len < 128"));
    } else if value.len() <= 0xff {
        out.push(0x81);
        out.push(u8::try_from(value.len()).expect("len <= 255"));
    } else {
        out.push(0x82);
        let len_u16 = u16::try_from(value.len()).expect("len <= 65535");
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(value);
    out
}
