//! Minimal Ed25519 X.509 v3 certificate & PKCS#8 generator for `ownrmm-agent-core` TLS 1.3 tests.
//!
//! Uses only `ed25519-dalek` (already in the agent's dependency tree via `ownrmm-proto`) so tests need no
//! extra certificate-generation crates.

use std::sync::Arc;

use ed25519_dalek::{Signer, SigningKey};
use ownrmm_proto::encoding::Sha256Hex;
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

use crate::tls::{self, cert_spki_sha256};

/// OID 1.3.101.112 (Ed25519) wrapped in AlgorithmIdentifier SEQUENCE.
const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

/// A generated test Certificate Authority.
#[derive(Debug)]
pub struct TestCa {
    pub key: SigningKey,
    pub cn: String,
    pub cert_der: CertificateDer<'static>,
}

/// A generated leaf server certificate and its PKCS#8 private key.
#[derive(Debug)]
pub struct TestServerCert {
    pub cert_der: CertificateDer<'static>,
    pub ca_der: CertificateDer<'static>,
    pub key_pkcs8: Vec<u8>,
    pub spki_pin: Sha256Hex,
}

impl TestCa {
    pub fn generate(seed: [u8; 32], cn: &str) -> Self {
        let key = SigningKey::from_bytes(&seed);
        let pub_bytes = key.verifying_key().to_bytes();
        let spki = encode_ed25519_spki(&pub_bytes);
        let name = encode_cn_name(cn);
        // Valid 2020-01-01 .. 2035-01-01
        let validity = encode_validity("200101000000Z", "350101000000Z");

        // Extensions: BasicConstraints (cA=TRUE, critical) + KeyUsage (keyCertSign | cRLSign, critical)
        let bc = encode_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[&[0x01, 0x01, 0xff]]));
        let ku = encode_extension(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x01, 0x06]);
        let exts = der_explicit(0xa3, &der_seq(&[&bc, &ku]));

        let tbs = der_seq(&[
            &der_explicit(0xa0, &[0x02, 0x01, 0x02]), // v3
            &[0x02, 0x01, 0x01],                      // serial = 1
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

    pub fn issue_server_cert(
        &self,
        leaf_seed: [u8; 32],
        dns_names: &[&str],
        not_before_utc: &str,
        not_after_utc: &str,
    ) -> TestServerCert {
        let leaf_key = SigningKey::from_bytes(&leaf_seed);
        let pub_bytes = leaf_key.verifying_key().to_bytes();
        let spki = encode_ed25519_spki(&pub_bytes);
        let issuer = encode_cn_name(&self.cn);
        let subject = encode_cn_name(dns_names.first().copied().unwrap_or("server.invalid"));
        let validity = encode_validity(not_before_utc, not_after_utc);

        // BasicConstraints (cA=FALSE, critical)
        let bc = encode_extension(&[0x55, 0x1d, 0x13], true, &der_seq(&[]));
        // KeyUsage (digitalSignature, critical): bit 0 = 0x80, 7 unused bits
        let ku = encode_extension(&[0x55, 0x1d, 0x0f], true, &[0x03, 0x02, 0x07, 0x80]);
        // ExtKeyUsage: id-kp-serverAuth (1.3.6.1.5.5.7.3.1)
        let eku = encode_extension(
            &[0x55, 0x1d, 0x25],
            false,
            &der_seq(&[&[0x06, 0x08, 0x2b, 0x06, 0x01, 0x05, 0x05, 0x07, 0x03, 0x01]]),
        );
        // SubjectAltName: SEQUENCE of [2] IMPLICIT IA5String (tag 0x82)
        let san_entries: Vec<Vec<u8>> = dns_names.iter().map(|n| der_tlv(0x82, n.as_bytes())).collect();
        let san_refs: Vec<&[u8]> = san_entries.iter().map(Vec::as_slice).collect();
        let san = encode_extension(&[0x55, 0x1d, 0x11], false, &der_seq(&san_refs));

        let exts = der_explicit(0xa3, &der_seq(&[&bc, &ku, &eku, &san]));

        let tbs = der_seq(&[
            &der_explicit(0xa0, &[0x02, 0x01, 0x02]), // v3
            &[0x02, 0x01, 0x02],                      // serial = 2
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
        let spki_pin = cert_spki_sha256(&cert).expect("generated cert has valid SPKI");
        assert_eq!(spki_pin, Sha256Hex::of(&spki), "extracted SPKI must match exact encoded SPKI");

        let key_pkcs8 = encode_ed25519_pkcs8(&leaf_seed);
        TestServerCert { cert_der: CertificateDer::from(cert), ca_der: self.cert_der.clone(), key_pkcs8, spki_pin }
    }
}

impl TestServerCert {
    pub fn server_config(&self) -> Arc<ServerConfig> {
        let chain = vec![self.cert_der.clone(), self.ca_der.clone()];
        let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(self.key_pkcs8.clone()));
        let cfg = ServerConfig::builder_with_provider(Arc::new(tls::provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3 supported")
            .with_no_client_auth()
            .with_single_cert(chain, key)
            .expect("valid Ed25519 test server cert and key");
        Arc::new(cfg)
    }
}

fn encode_ed25519_spki(pub_bytes: &[u8; 32]) -> Vec<u8> {
    let bits = der_bit_string(pub_bytes);
    der_seq(&[ED25519_ALG_ID, &bits])
}

fn encode_ed25519_pkcs8(seed: &[u8; 32]) -> Vec<u8> {
    // RFC 8410 §7: PrivateKeyInfo ::= SEQUENCE { INTEGER 0, AlgorithmIdentifier, OCTET STRING { OCTET STRING seed } }
    let inner_seed = der_tlv(0x04, seed);
    let priv_octet = der_tlv(0x04, &inner_seed);
    der_seq(&[&[0x02, 0x01, 0x00], ED25519_ALG_ID, &priv_octet])
}

fn encode_cn_name(cn: &str) -> Vec<u8> {
    // Name ::= SEQUENCE { SET { SEQUENCE { OID 2.5.4.3 (CN), UTF8String cn } } }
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

fn encode_extension(oid_bytes: &[u8], critical: bool, value_der: &[u8]) -> Vec<u8> {
    let oid = der_tlv(0x06, oid_bytes);
    let val = der_tlv(0x04, value_der);
    if critical { der_seq(&[&oid, &[0x01, 0x01, 0xff], &val]) } else { der_seq(&[&oid, &val]) }
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_explicit(tag: u8, inner: &[u8]) -> Vec<u8> {
    der_tlv(tag, inner)
}

fn der_bit_string(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00); // 0 unused bits
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(1 + 5 + body.len());
    out.push(tag);
    if body.len() < 0x80 {
        #[expect(clippy::cast_possible_truncation, reason = "body.len() < 128")]
        out.push(body.len() as u8);
    } else if body.len() <= 0xff {
        out.push(0x81);
        #[expect(clippy::cast_possible_truncation, reason = "body.len() <= 255")]
        out.push(body.len() as u8);
    } else {
        let len_u16 = u16::try_from(body.len()).expect("test DER element fits in u16");
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}
