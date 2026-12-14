//! Integration test verifying `PR-1` and `PR-3` from outside the crate's `#[cfg(test)]` internals:
//! without the `dev-ca` build feature, `ownrmm-agent-core` trusts only compiled-in Mozilla roots,
//! enforces TCP port 443, and rejects a real development-CA TLS 1.3 server as `UnknownIssuer`.

#![expect(clippy::expect_used, reason = "integration test helpers")]

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::thread;
use std::time::Duration;

use ed25519_dalek::{Signer, SigningKey};
use ownrmm_agent_core::tls::{TlsFailureCause, TlsPinSet, TlsTrust, build_client_config};
use ownrmm_agent_core::transport::{
    AgentOrigin, HttpProxy, TransportConfig, TransportConfigError, TransportError, connect_tls,
};
use rustls::ServerConfig;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer};

const ED25519_ALG_ID: &[u8] = &[0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70];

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
        let len_u16 = u16::try_from(body.len()).expect("fits u16");
        out.push(0x82);
        out.extend_from_slice(&len_u16.to_be_bytes());
    }
    out.extend_from_slice(body);
    out
}

fn der_seq(parts: &[&[u8]]) -> Vec<u8> {
    let mut body = Vec::new();
    for p in parts {
        body.extend_from_slice(p);
    }
    der_tlv(0x30, &body)
}

fn der_bits(bytes: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(1 + bytes.len());
    body.push(0x00);
    body.extend_from_slice(bytes);
    der_tlv(0x03, &body)
}

fn self_signed_dev_cert(dns_name: &str) -> (CertificateDer<'static>, Vec<u8>) {
    let seed = [0x42u8; 32];
    let key = SigningKey::from_bytes(&seed);
    let spki = der_seq(&[ED25519_ALG_ID, &der_bits(&key.verifying_key().to_bytes())]);
    let oid_cn = [0x06, 0x03, 0x55, 0x04, 0x03];
    let name = der_seq(&[&der_tlv(0x31, &der_seq(&[&oid_cn, &der_tlv(0x0c, dns_name.as_bytes())]))]);
    let validity = der_seq(&[&der_tlv(0x17, b"200101000000Z"), &der_tlv(0x17, b"350101000000Z")]);
    let san = der_seq(&[
        &der_tlv(0x06, &[0x55, 0x1d, 0x11]),
        &der_tlv(0x04, &der_seq(&[&der_tlv(0x82, dns_name.as_bytes())])),
    ]);
    let exts = der_tlv(0xa3, &der_seq(&[&san]));
    let tbs = der_seq(&[
        &der_tlv(0xa0, &[0x02, 0x01, 0x02]),
        &[0x02, 0x01, 0x01],
        ED25519_ALG_ID,
        &name,
        &validity,
        &name,
        &spki,
        &exts,
    ]);
    let sig = key.sign(&tbs).to_bytes();
    let cert = der_seq(&[&tbs, ED25519_ALG_ID, &der_bits(&sig)]);
    let pkcs8 = der_seq(&[&[0x02, 0x01, 0x00], ED25519_ALG_ID, &der_tlv(0x04, &der_tlv(0x04, &seed))]);
    (CertificateDer::from(cert), pkcs8)
}

#[test]
fn pr_1_pr_3_release_api_enforces_port_443_and_rejects_dev_ca_with_mozilla_roots() {
    let origin = AgentOrigin::new("agent.example.test").expect("valid lowercase origin");
    assert_eq!(origin.port(), 443);
    assert_eq!(AgentOrigin::new("AGENT.EXAMPLE.TEST"), Err(TransportConfigError::InvalidOrigin));
    assert_eq!(AgentOrigin::new("127.0.0.1"), Err(TransportConfigError::InvalidOrigin));
    assert_eq!(HttpProxy::new("user:pass@proxy.invalid", 8080), Err(TransportConfigError::InvalidProxy));

    let cfg = TransportConfig::new(origin);

    // Compile-time proof (PR-3): without `dev-ca`, `TlsTrust` has ONLY `MozillaRoots`.
    #[cfg(not(feature = "dev-ca"))]
    match cfg.trust {
        TlsTrust::MozillaRoots => {}
    }
    #[cfg(feature = "dev-ca")]
    assert!(matches!(cfg.trust, TlsTrust::MozillaRoots));

    let _tls = build_client_config(&cfg.trust, &TlsPinSet::empty(), None).expect("Mozilla roots config builds");

    // End-to-end runtime proof (PR-3): tunnel over a loopback CONNECT proxy to a real TLS 1.3 server
    // presenting a self-signed dev CA certificate. The release Mozilla-roots configuration MUST refuse it
    // with `UnknownIssuer`.
    let (dev_cert, dev_key) = self_signed_dev_cert("agent.example.test");
    let server_cfg = Arc::new(
        ServerConfig::builder_with_provider(Arc::new(rustls::crypto::aws_lc_rs::default_provider()))
            .with_protocol_versions(&[&rustls::version::TLS13])
            .expect("TLS 1.3")
            .with_no_client_auth()
            .with_single_cert(vec![dev_cert], PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(dev_key)))
            .expect("server cert"),
    );

    let listener = TcpListener::bind("127.0.0.1:0").expect("bind");
    let proxy_addr = listener.local_addr().expect("addr");
    let handle = thread::spawn(move || {
        let (mut tcp, _) = listener.accept().expect("accept");
        let _ = tcp.set_read_timeout(Some(Duration::from_secs(3)));
        let _ = tcp.set_write_timeout(Some(Duration::from_secs(3)));
        let mut req_buf = Vec::new();
        let mut tmp = [0u8; 256];
        while !req_buf.windows(4).any(|w| w == b"\r\n\r\n") {
            let n = tcp.read(&mut tmp).expect("read CONNECT");
            if n == 0 {
                return;
            }
            req_buf.extend_from_slice(&tmp[..n]);
        }
        assert!(String::from_utf8_lossy(&req_buf).starts_with("CONNECT agent.example.test:443 HTTP/1.1\r\n"));
        tcp.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n").expect("200");
        tcp.flush().expect("flush");

        let mut conn = rustls::ServerConnection::new(server_cfg).expect("server conn");
        while conn.is_handshaking() {
            if conn.complete_io(&mut tcp).is_err() {
                break;
            }
        }
    });

    let mut proxy_cfg = cfg;
    proxy_cfg.proxy = Some(HttpProxy::new("127.0.0.1", proxy_addr.port()).expect("proxy"));
    proxy_cfg.timeouts.connect = Duration::from_secs(2);
    proxy_cfg.timeouts.headers = Duration::from_secs(2);
    proxy_cfg.timeouts.tls = Duration::from_secs(2);

    let err = connect_tls(&proxy_cfg).expect_err("dev CA must be refused under Mozilla roots");
    assert_eq!(err, TransportError::Tls(TlsFailureCause::UnknownIssuer));
    handle.join().expect("server thread");

    // Verify connecting directly to a live loopback proxy that sends nothing still hits ProxyConnect timeout.
    let l2 = TcpListener::bind("127.0.0.1:0").expect("bind");
    let a2 = l2.local_addr().expect("addr");
    let h2 = thread::spawn(move || {
        if let Ok((_tcp, _)) = l2.accept() {
            thread::sleep(Duration::from_millis(200));
        }
    });
    let mut silent_cfg = TransportConfig::new(AgentOrigin::new("agent.example.test").expect("origin"));
    silent_cfg.proxy = Some(HttpProxy::new("127.0.0.1", a2.port()).expect("proxy"));
    silent_cfg.timeouts.headers = Duration::from_millis(60);
    let err2 = connect_tls(&silent_cfg).expect_err("silent proxy times out");
    assert!(matches!(err2, TransportError::Timeout(_)));
    let _ = TcpStream::connect(a2);
    h2.join().expect("h2");
}
