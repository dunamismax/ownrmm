//! One entry point that hands the same bytes to every decoder in the crate.
//!
//! The fuzz target under `fuzz/` calls it, and so does a property test that runs on every `cargo test`, so
//! every decoder meets arbitrary bytes in CI as well as under the fuzzer. A decoder may refuse anything; it
//! may not panic, and whatever it accepts must encode and decode again to the same value.

use crate::channel::{Auth, Challenge, Welcome, decode_agent_frame, decode_server_frame};
use crate::encoding::{Id, Sha256Hex, Version, b64_decode, b64_encode};
use crate::enroll::{EnrollResponse, EnrollmentToken, ErrorBody, verify_enroll_request};
use crate::json;
use crate::limits::{ENROLL_REQUEST_BYTES, EffectiveLimits, FRAME_BYTES_TO_AGENT};
use crate::manifest::verify_manifest;
use crate::sign::{Envelope, KeyFamily, PublicKey, SigningKey};

/// Hands `data` to every decoder.
///
/// # Panics
///
/// When a decoder accepts bytes that do not survive its own encoder. That is the bug this function exists to
/// find; no input makes a decoder itself panic.
pub fn decode_everything(data: &[u8]) {
    let limits = EffectiveLimits::BUILT_IN;

    if let Ok(value) = json::parse(data, FRAME_BYTES_TO_AGENT) {
        let canonical = json::to_canonical(&value);
        assert_eq!(json::parse(&canonical, usize::MAX).as_ref(), Ok(&value), "the canonical form reads back");
    }

    if let Ok(framed) = decode_agent_frame(data, &limits) {
        let bytes = framed.encode(&limits);
        assert_eq!(
            bytes.map(|bytes| decode_agent_frame(&bytes, &limits)),
            Ok(Ok(framed)),
            "an agent frame round-trips"
        );
    }
    if let Ok(framed) = decode_server_frame(data, &limits) {
        let bytes = framed.encode(&limits);
        assert_eq!(
            bytes.map(|bytes| decode_server_frame(&bytes, &limits)),
            Ok(Ok(framed)),
            "a server frame round-trips"
        );
    }

    if let Ok(challenge) = Challenge::decode(data) {
        assert_eq!(challenge.encode().map(|bytes| Challenge::decode(&bytes)), Ok(Ok(challenge)));
    }
    if let Ok(welcome) = Welcome::decode(data) {
        assert_eq!(welcome.encode().map(|bytes| Welcome::decode(&bytes)), Ok(Ok(welcome)));
    }
    if let Ok(auth) = Auth::decode(data) {
        let _ = auth.claimed_device();
        // Every key this could be checked against refuses it, unless the fuzzer forged a signature.
        let key = SigningKey::from_seed(KeyFamily::Device, &[7; 32]).public_key();
        let nonce = crate::encoding::FixedBytes([0; 32]);
        let expected =
            crate::channel::HandshakeExpectation { nonce: &nonce, audience: "rmm-agent.example", protocol: 1 };
        assert!(auth.verify(&key, &expected).is_err(), "a handshake nobody signed must not verify");
    }

    let _ = verify_enroll_request(data, "rmm-agent.example");
    if let Ok(response) = EnrollResponse::decode(data) {
        assert_eq!(response.encode().map(|bytes| EnrollResponse::decode(&bytes)), Ok(Ok(response)));
    }
    if let Ok(body) = ErrorBody::decode(data) {
        assert_eq!(body.encode().map(|bytes| ErrorBody::decode(&bytes)), Ok(Ok(body)));
    }

    if let Ok(envelope) = json::decode::<Envelope>(data, ENROLL_REQUEST_BYTES) {
        let release = SigningKey::from_seed(KeyFamily::Release, &[9; 32]).public_key();
        let version = Version::new(0, 0, 0);
        assert!(
            verify_manifest(&envelope, &[release], version, "x86_64-pc-windows-msvc").is_err(),
            "a manifest nobody signed must not verify"
        );
    }

    if let Ok(text) = std::str::from_utf8(data) {
        if let Ok(bytes) = b64_decode(text, 1 << 20) {
            assert_eq!(b64_encode(&bytes), text, "base64url has one encoding");
        }
        if let Ok(id) = Id::parse(text) {
            assert_eq!(id.as_str(), text);
        }
        if let Ok(version) = Version::parse(text) {
            assert_eq!(version.to_string(), text);
        }
        if let Ok(digest) = Sha256Hex::parse(text) {
            assert_eq!(digest.to_string(), text);
        }
        if let Ok(token) = EnrollmentToken::parse(text) {
            assert_eq!(token.expose(), text);
        }
    }
    if let Ok(bytes) = <[u8; 32]>::try_from(data) {
        let _ = PublicKey::from_bytes(KeyFamily::Device, &bytes);
    }
}
