//! One entry point that hands the same bytes to every decoder in the crate.
//!
//! The fuzz target under `fuzz/` calls it, and so does a property test that runs on every `cargo test`, so
//! every decoder meets arbitrary bytes in CI as well as under the fuzzer. A decoder may refuse anything; it
//! may not panic, and whatever it accepts must encode and decode again to the same value.

use crate::api::{
    AssignPolicyRequest, CreatePolicyRequest, CreateTagRequest, CredentialJson, PASSKEY_REQUEST_BYTES,
    POLICY_REQUEST_BYTES, PasskeyAlgorithm, PolicyPreviewRequest, PreviewGlobalPolicyRequest, SMALL_REQUEST_BYTES,
    UpdateDevicePlacementRequest, UpdateGlobalPolicyRequest, UpdatePolicyRequest, UpdateTagRequest,
    UpdateTenantRemoteAccessPolicyRequest,
};
use crate::backup::{BackupReport, BackupReportAck, error_text, job_name};
use crate::channel::{Auth, Challenge, Welcome, decode_agent_frame, decode_server_frame};
use crate::encoding::{Id, Sha256Hex, Version, b64_decode, b64_encode};
use crate::enroll::{EnrollResponse, EnrollmentToken, ErrorBody, verify_enroll_request};
use crate::intent;
use crate::inventory::{InventorySection, decode_canonical_section};
use crate::json;
use crate::limits::{ENROLL_REQUEST_BYTES, EffectiveLimits, FRAME_BYTES_TO_AGENT};
use crate::manifest::verify_manifest;
use crate::patch::{PatchReport, PatchReportAck, clean_title, parse_kb};
use crate::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DefenderPolicyDocument, WINDOWS_UPDATE_FAMILY, WindowsUpdatePolicyDocument,
};
use crate::remote_access::{
    RUSTDESK_DEFAULT_PORT, RustDeskConfigSource, normalize_rustdesk_host, parse_rustdesk_endpoint, parse_rustdesk_toml,
};
use crate::sign::{Envelope, KeyFamily, PublicKey, SigningKey};
use crate::terminal::{
    TerminalClosed, TerminalInput, TerminalLeaseFrame, TerminalOpen, TerminalOutput, TerminalRef, TerminalRefused,
    TerminalResize, is_terminal_answer,
};
use crate::uninstall::UninstallHistoryCursor;
use crate::update::{SelfCheckAnswer, UpdateRecord};
use crate::webauthn::{
    AssertionResponse, AttestationObject, AuthenticatorData, ClientData, CoseKey, EcdsaSignature, Expect, Reason,
    RegistrationResponse, Statement,
};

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

    if let Ok(value) = json::parse(data, FRAME_BYTES_TO_AGENT) {
        if let Ok(report) = PatchReport::from_value(value.clone()) {
            assert_eq!(report.to_value().map(PatchReport::from_value), Ok(Ok(report)), "a patch report round-trips");
        }
        if let Ok(ack) = PatchReportAck::from_value(value) {
            assert_eq!(ack.to_value().map(PatchReportAck::from_value), Ok(Ok(ack)), "its answer round-trips");
        }
    }
    let text = String::from_utf8_lossy(data);
    let cleaned = error_text(&text);
    assert_eq!(error_text(&cleaned), cleaned, "cleaning an error text twice changes nothing");
    let _ = job_name(&text);
    if let Ok(mut report) = json::decode::<BackupReport>(data, FRAME_BYTES_TO_AGENT) {
        report.clean_again();
        if report.validate().is_ok() {
            let again = json::encode(&report, usize::MAX).map(|bytes| json::decode(&bytes, usize::MAX));
            assert_eq!(again, Ok(Ok(report)), "a backup report round-trips");
        }
    }
    let _ = json::decode::<BackupReportAck>(data, FRAME_BYTES_TO_AGENT).map(|ack| ack.validate());
    if let Ok(value) = json::parse(data, FRAME_BYTES_TO_AGENT) {
        macro_rules! round_trips {
            ($($body:ident),*) => {$(
                if let Ok(body) = $body::from_value(value.clone()) {
                    let again = json::encode(&body, FRAME_BYTES_TO_AGENT)
                        .map(|bytes| json::parse(&bytes, FRAME_BYTES_TO_AGENT).and_then($body::from_value));
                    assert_eq!(again, Ok(Ok(body)), "a terminal frame's body round-trips");
                }
            )*};
        }
        round_trips!(
            TerminalOpen,
            TerminalRef,
            TerminalRefused,
            TerminalInput,
            TerminalLeaseFrame,
            TerminalResize,
            TerminalOutput,
            TerminalClosed
        );
    }
    if let Ok(record) = UpdateRecord::from_bytes(data) {
        assert_eq!(record.to_bytes().map(|bytes| UpdateRecord::from_bytes(&bytes)), Ok(Ok(record)), "it round-trips");
    }
    if let Ok(answer) = SelfCheckAnswer::from_bytes(data) {
        assert_eq!(
            answer.to_bytes().map(|bytes| SelfCheckAnswer::from_bytes(&bytes)),
            Ok(Ok(answer)),
            "it round-trips"
        );
    }
    let _ = is_terminal_answer(data);
    if let Ok(text) = std::str::from_utf8(data) {
        let title = clean_title(text);
        assert_eq!(clean_title(&title).trim(), title.trim(), "a clean title stays as it is");
        let _ = parse_kb(text);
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
        if let Ok(cursor) = UninstallHistoryCursor::parse(text) {
            assert_eq!(cursor.encode(), text, "uninstall history cursor has one canonical encoding");
        }
        if let Ok(host) = normalize_rustdesk_host(text) {
            assert_eq!(normalize_rustdesk_host(&host).as_deref(), Ok(host.as_str()), "normalized host is idempotent");
        }
        if let Ok((host, port, _)) = parse_rustdesk_endpoint(text, RUSTDESK_DEFAULT_PORT) {
            assert_eq!(normalize_rustdesk_host(&host).as_deref(), Ok(host.as_str()));
            assert!(port >= 1);
        }
        let parsed_toml = parse_rustdesk_toml(text, RustDeskConfigSource::LocalService);
        assert_eq!(parsed_toml.validate(), Ok(()), "parsed RustDesk2.toml always produces a valid wire state");
    }
    if let Ok(bytes) = <[u8; 32]>::try_from(data) {
        let _ = PublicKey::from_bytes(KeyFamily::Device, &bytes);
    }

    webauthn(data);
    intent::fuzz(data);

    for section in InventorySection::ALL {
        if let Ok(parsed) = decode_canonical_section(section, data) {
            let encoded = parsed.canonical_bytes();
            assert_eq!(encoded.as_deref(), Ok(data), "a canonical inventory section round-trips");
        }
    }

    if let Ok(source) = DefenderPolicyDocument::decode(data) {
        assert_eq!(source.validate(), Ok(()), "a decoded Defender source policy validates");
        assert_eq!(
            source.encode_canonical().map(|bytes| DefenderPolicyDocument::decode(&bytes)),
            Ok(Ok(source)),
            "a Defender source policy round-trips"
        );
    }

    if let Ok(source) = WindowsUpdatePolicyDocument::decode(data) {
        assert_eq!(source.validate(), Ok(()), "a decoded Windows Update source policy validates");
        assert_eq!(
            source.encode_canonical().map(|bytes| WindowsUpdatePolicyDocument::decode(&bytes)),
            Ok(Ok(source)),
            "a Windows Update source policy round-trips"
        );
    }

    // Exercise compiled policy decoding (`PR-93`, `PR-171`) with both a fixed device ID and the document's own
    // `device_id` (if valid JSON), so the fuzzer reaches Steps 4-6 as well as rejecting mismatched devices.
    let supported =
        std::collections::BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16), (WINDOWS_UPDATE_FAMILY.to_owned(), 1)]);
    let digest = Sha256Hex::of(data);
    let fixed_device = Id::from_bytes([1; 16]);
    if let Ok(compiled) = CompiledPolicyDocument::decode_canonical_bytes(data, &digest, &fixed_device, &supported) {
        assert_eq!(compiled.encode_canonical().as_deref(), Ok(data), "a compiled policy document round-trips");
    }
    if let Ok(json::Value::Object(map)) = json::parse(data, crate::limits::POLICY_BYTES)
        && let Some(json::Value::Str(dev_str)) = map.get("device_id")
        && let Ok(doc_device) = Id::parse(dev_str)
        && let Ok(compiled) = CompiledPolicyDocument::decode_canonical_bytes(data, &digest, &doc_device, &supported)
    {
        assert_eq!(compiled.encode_canonical().as_deref(), Ok(data), "a compiled policy document round-trips");
    }

    // Exercise P2.5a operator API policy/tag/placement/preview request decoders (`MT-118`).
    if let Ok(req) = json::decode::<CreatePolicyRequest>(data, POLICY_REQUEST_BYTES) {
        let _ = DefenderPolicyDocument::from_serde_value(&req.document);
    }
    if let Ok(req) = json::decode::<UpdatePolicyRequest>(data, POLICY_REQUEST_BYTES) {
        let _ = DefenderPolicyDocument::from_serde_value(&req.document);
    }
    if let Ok(req) = json::decode::<PolicyPreviewRequest>(data, POLICY_REQUEST_BYTES)
        && let PolicyPreviewRequest::UpdatePolicy { ref document, .. } = req
    {
        let _ = DefenderPolicyDocument::from_serde_value(document);
    }
    if let Ok(req) = json::decode::<PreviewGlobalPolicyRequest>(data, POLICY_REQUEST_BYTES) {
        let _ = DefenderPolicyDocument::from_serde_value(&req.document);
    }
    if let Ok(req) = json::decode::<UpdateGlobalPolicyRequest>(data, POLICY_REQUEST_BYTES) {
        let _ = DefenderPolicyDocument::from_serde_value(&req.document);
    }
    let _ = json::decode::<AssignPolicyRequest>(data, SMALL_REQUEST_BYTES);
    let _ = json::decode::<CreateTagRequest>(data, SMALL_REQUEST_BYTES);
    let _ = json::decode::<UpdateTagRequest>(data, SMALL_REQUEST_BYTES);
    let _ = json::decode::<UpdateDevicePlacementRequest>(data, SMALL_REQUEST_BYTES);
    let _ = json::decode::<UpdateTenantRemoteAccessPolicyRequest>(data, SMALL_REQUEST_BYTES);
}

/// Hands `data` to every reader of a WebAuthn response (OA-8): as each binary part by itself, and as the
/// request's `credential`, whose parts then go to the same readers.
fn webauthn(data: &[u8]) {
    let no_outputs = serde_json::Map::new();
    cose_key(data);
    authenticator_data(data, &no_outputs);
    attestation_object(data, &no_outputs);
    let _ = ClientData::read(data);
    ecdsa_signature(data);

    let Ok(credential) = json::decode::<CredentialJson>(data, PASSKEY_REQUEST_BYTES) else { return };
    if let Ok(response) = AssertionResponse::read(&credential) {
        assert!((1..=1023).contains(&response.raw_id().len()), "a credential id is within OA-46's size");
        assert!(response.client_data_json().len() <= 1024);
        assert!((37..=256).contains(&response.authenticator_data().len()));
        assert!((1..=512).contains(&response.signature().len()));
        assert!(response.user_handle().is_none_or(|handle| handle.len() <= 64));
        let _ = ClientData::read(response.client_data_json());
        authenticator_data(response.authenticator_data(), response.client_extension_results());
        ecdsa_signature(response.signature());
    }
    if let Ok(response) = RegistrationResponse::read(&credential) {
        assert!((1..=1023).contains(&response.raw_id().len()));
        assert!(response.client_data_json().len() <= 1024);
        assert!((1..=4096).contains(&response.attestation_object().len()));
        let _ = ClientData::read(response.client_data_json());
        attestation_object(response.attestation_object(), response.client_extension_results());
    }
}

/// A signature that is read has exactly one encoding: the bytes it was read from.
fn ecdsa_signature(bytes: &[u8]) {
    if let Ok(signature) = EcdsaSignature::read(bytes) {
        assert_eq!(signature.to_der(), bytes, "an accepted signature has one encoding");
        assert!(signature.r() != &[0; 32] && signature.s() != &[0; 32], "neither integer is zero");
    }
}

/// A key that is read has exactly one encoding: the bytes it was read from.
fn cose_key(bytes: &[u8]) {
    if let Ok(key) = CoseKey::read(bytes) {
        assert_eq!(key.to_bytes(), bytes, "an accepted key has one encoding");
        match &key {
            CoseKey::Es256 { .. } => assert_eq!(key.algorithm(), PasskeyAlgorithm::Es256),
            CoseKey::Rs256 { n } => assert!((256..=512).contains(&n.len()), "a modulus of 2,048 to 4,096 bits"),
        }
    }
}

/// Reads authenticator data both ways, for the relying party its own first 32 bytes name, so that a reader
/// is not stopped at the hash.
fn authenticator_data(bytes: &[u8], client_outputs: &serde_json::Map<String, serde_json::Value>) {
    let Some(hash) = bytes.first_chunk::<32>() else {
        assert_eq!(AuthenticatorData::read(bytes, &[0; 32], Expect::Assertion).err(), Some(Reason::Encoding));
        return;
    };
    let assertion = AuthenticatorData::read(bytes, hash, Expect::Assertion);
    if let Ok(read) = &assertion {
        assert!(read.attested().is_none(), "an assertion has no attested data");
        assert!(!read.backup_state() || read.backup_eligible(), "backed up means eligible");
        let _ = read.check_extensions(client_outputs);
    }

    // The credential id that the data itself names, where it names one: after the counter come 16 bytes of
    // AAGUID and two of length.
    let raw_id = bytes
        .get(53..55)
        .and_then(|length| <[u8; 2]>::try_from(length).ok())
        .and_then(|length| bytes.get(55..55usize.saturating_add(usize::from(u16::from_be_bytes(length)))))
        .unwrap_or_default();
    let registration = AuthenticatorData::read(bytes, hash, Expect::Registration { raw_id });
    if let Ok(read) = &registration {
        let attested = read.attested();
        assert_eq!(attested.map(|attested| attested.credential_id()), Some(raw_id));
        assert!((1..=1023).contains(&raw_id.len()), "a credential id is within OA-63's size");
        if let Some(attested) = attested {
            cose_key(attested.public_key());
        }
        let _ = read.check_extensions(client_outputs);
        // Another id than the attested one is refused, whatever else is right.
        assert_eq!(
            AuthenticatorData::read(bytes, hash, Expect::Registration { raw_id: &[] }).err(),
            Some(Reason::Encoding)
        );
    }
    assert!(!(assertion.is_ok() && registration.is_ok()), "the AT flag is set or it is clear");
}

fn attestation_object(bytes: &[u8], client_outputs: &serde_json::Map<String, serde_json::Value>) {
    let Ok(object) = AttestationObject::read(bytes) else { return };
    authenticator_data(object.authenticator_data(), client_outputs);
    let es256 = object.statement(PasskeyAlgorithm::Es256);
    let rs256 = object.statement(PasskeyAlgorithm::Rs256);
    // A statement with a signature names one algorithm, so it fits at most one kind of key.
    assert!(
        !matches!((es256, rs256), (Ok(Statement::SelfSigned(_)), Ok(Statement::SelfSigned(_)))),
        "a self attestation is for one algorithm"
    );
}
