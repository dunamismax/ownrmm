//! The readers of a WebAuthn response (`docs/spec/operator-accounts.md`, OA-8), run over every fixture of
//! that document's section 9.
//!
//! The readers are not the verifier: they judge what a response's own bytes settle, and the verifier in
//! `ownrmm_db::credentials` judges the rest and is tested against every case's `expect` there (OA-83). Here
//! every input of the 34 accepted cases is read whole, and every case that is refused for a reason the
//! readers decide is refused by them for that reason: no case that is refused with `encoding` is read
//! without that error. The spec's last section says which reasons are the readers' to decide.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "every function in this file is test code; clippy's own exemption reaches only #[test] functions, not their helpers"
)]

use std::collections::BTreeMap;

use ownrmm_proto::api::{CredentialJson, PasskeyAlgorithm};
use ownrmm_proto::encoding::{b64_decode, b64_encode, hex_encode};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::webauthn::{
    AssertionResponse, AttestationObject, AuthenticatorData, ClientData, CoseKey, EcdsaSignature, Expect, Reason,
    RegistrationResponse, Statement, rp_id_hash,
};
use proptest::prelude::*;

const FIXTURES: &str = include_str!("../fixtures/webauthn/cases.json");

/// The reasons the readers decide alone: every case that expects one is refused by a reader.
const READERS: [Reason; 7] = [
    Reason::Encoding,
    Reason::RpId,
    Reason::Flags,
    Reason::UserPresence,
    Reason::UserVerification,
    Reason::Extension,
    Reason::Algorithm,
];

/// The cases whose reason the readers and the verifier share, and that are the verifier's: an eligibility
/// that is not the record's (OA-53), a point that is not on the curve (OA-65), a self attestation whose
/// signature does not verify (OA-66), and every signature that is well formed and does not verify, with
/// every RS256 signature, whose form is judged against its key's modulus (OA-57).
const THE_VERIFIERS: [&str; 17] = [
    "assert_backup_eligibility_gained",
    "assert_backup_eligibility_lost",
    "register_es256_point_not_on_curve",
    "register_packed_bad_signature",
    "assert_es256_signature_bit_flipped",
    "assert_es256_signed_by_another_key",
    "assert_es256_signature_over_other_data",
    "assert_es256_signature_without_client_data_hash",
    "assert_rs256_signature_bit_flipped",
    "assert_rs256_signature_one_byte_longer",
    "assert_rs256_signature_one_byte_shorter",
    "assert_rs256_signature_is_the_modulus",
    "assert_rs256_digest_info_without_null",
    "assert_rs256_short_padding_and_trailing_bytes",
    "assert_rs256_sha1_digest_info",
    "assert_rs256_signed_by_another_key",
    "confirm_badly_signed",
];

fn fixtures() -> BTreeMap<String, Value> {
    match json::parse(FIXTURES.as_bytes(), 1 << 20).expect("cases.json is JSON under the protocol's rules") {
        Value::Object(members) => members,
        other => panic!("cases.json is not an object: {other:?}"),
    }
}

fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    match value {
        Value::Object(members) => members.get(name).unwrap_or_else(|| panic!("no member {name}")),
        other => panic!("not an object: {other:?}"),
    }
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    match member(value, name) {
        Value::Str(text) => text,
        other => panic!("{name} is not text: {other:?}"),
    }
}

fn int(value: &Value, name: &str) -> i64 {
    match member(value, name) {
        Value::Int(number) => *number,
        other => panic!("{name} is not an integer: {other:?}"),
    }
}

fn boolean(value: &Value, name: &str) -> bool {
    match member(value, name) {
        Value::Bool(flag) => *flag,
        other => panic!("{name} is not a boolean: {other:?}"),
    }
}

fn items<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    match member(value, name) {
        Value::Array(items) => items,
        other => panic!("{name} is not an array: {other:?}"),
    }
}

fn cases(fixtures: &BTreeMap<String, Value>) -> &[Value] {
    match fixtures.get("cases") {
        Some(Value::Array(cases)) => cases,
        other => panic!("cases is not an array: {other:?}"),
    }
}

fn reason(word: &str) -> Reason {
    Reason::ALL.into_iter().find(|reason| reason.as_str() == word).unwrap_or_else(|| panic!("{word} is no reason"))
}

fn credential(case: &Value) -> CredentialJson {
    json::from_value(member(case, "response").clone()).expect("a response is a JSON object")
}

/// The stored key an assertion would be checked with: the ceremony's candidate when it has the response's
/// credential id, or else whichever operator's passkey has it. Only the reader needs it here; whose it is,
/// and whether it may be used, is the verifier's to judge.
fn stored_key(case: &Value) -> Option<Vec<u8>> {
    let raw_id = match member(member(case, "response"), "rawId") {
        Value::Str(raw_id) => raw_id.as_str(),
        _ => return None,
    };
    let named = |passkey: &&Value| text(passkey, "id") == raw_id;
    let candidate = match member(case, "ceremony_record") {
        Value::Null => None,
        record => Some(member(record, "candidate")).filter(|candidate| **candidate != Value::Null),
    };
    let stored = candidate
        .filter(named)
        .or_else(|| items(case, "operators").iter().flat_map(|operator| items(operator, "passkeys")).find(named))?;
    Some(b64_decode(text(stored, "public_key"), 2048).expect("a stored key is base64url"))
}

/// What the readers alone make of a case: everything they read, in the order the verifier calls them. An
/// ES256 signature is read where the verifier reads it, once the key says which algorithm it is.
#[derive(Debug, PartialEq, Eq)]
struct Read {
    credential_id: Vec<u8>,
    sign_count: u32,
    backup_eligible: bool,
    backup_state: bool,
    /// The key that was read: the attested one, or the stored one the response names.
    key: Option<Vec<u8>>,
    algorithm: Option<PasskeyAlgorithm>,
    client_data: (String, String, String, bool),
    self_signed: bool,
}

fn read(case: &Value, rp_id_hash: &[u8; 32]) -> Result<Read, Reason> {
    let credential = credential(case);
    if text(case, "ceremony") == "registration" {
        let response = RegistrationResponse::read(&credential)?;
        let client = ClientData::read(response.client_data_json())?;
        let object = AttestationObject::read(response.attestation_object())?;
        let data = AuthenticatorData::read(
            object.authenticator_data(),
            rp_id_hash,
            Expect::Registration { raw_id: response.raw_id() },
        )?;
        let attested = data.attested().expect("a registration's data has attested data");
        let key = CoseKey::read(attested.public_key())?;
        assert_eq!(key.to_bytes(), attested.public_key(), "an accepted key has one encoding");
        data.check_extensions(response.client_extension_results())?;
        let statement = object.statement(key.algorithm())?;
        // A self attestation is a signature by the new key, read as any other; its fault is `attestation`.
        if let (Statement::SelfSigned(signature), CoseKey::Es256 { .. }) = (statement, &key) {
            EcdsaSignature::read(signature).map_err(|_| Reason::Attestation)?;
        }
        Ok(Read {
            credential_id: attested.credential_id().to_vec(),
            sign_count: data.sign_count(),
            backup_eligible: data.backup_eligible(),
            backup_state: data.backup_state(),
            key: Some(attested.public_key().to_vec()),
            algorithm: Some(key.algorithm()),
            client_data: (client.kind().into(), client.challenge().into(), client.origin().into(), client.framed()),
            self_signed: matches!(statement, Statement::SelfSigned(_)),
        })
    } else {
        let response = AssertionResponse::read(&credential)?;
        let client = ClientData::read(response.client_data_json())?;
        let data = AuthenticatorData::read(response.authenticator_data(), rp_id_hash, Expect::Assertion)?;
        data.check_extensions(response.client_extension_results())?;
        let stored = stored_key(case);
        let key = stored.as_deref().map(CoseKey::read).transpose()?;
        if let (Some(key), Some(stored)) = (&key, &stored) {
            assert_eq!(&key.to_bytes(), stored, "an accepted key has one encoding");
        }
        if let Some(CoseKey::Es256 { .. }) = key {
            let signature = EcdsaSignature::read(response.signature())?;
            assert_eq!(signature.to_der(), response.signature(), "an accepted signature has one encoding");
        }
        Ok(Read {
            credential_id: response.raw_id().to_vec(),
            sign_count: data.sign_count(),
            backup_eligible: data.backup_eligible(),
            backup_state: data.backup_state(),
            key: stored,
            algorithm: key.map(|key| key.algorithm()),
            client_data: (client.kind().into(), client.challenge().into(), client.origin().into(), client.framed()),
            self_signed: false,
        })
    }
}

#[test]
fn oa_8_the_readers_read_every_accepted_case_whole_and_refuse_each_case_that_is_theirs() {
    let fixtures = fixtures();
    let relying_party = fixtures.get("relying_party").expect("a relying party");
    let hash = rp_id_hash(text(relying_party, "id"));
    let origin = text(relying_party, "origin");

    let mut refused: BTreeMap<Reason, u32> = BTreeMap::new();
    let (mut accepted, mut read_and_left_to_the_verifier) = (0, 0);
    for case in cases(&fixtures) {
        let name = text(case, "name");
        let expect = text(case, "expect");
        let got = read(case, &hash);

        if expect != "accept" {
            let expect = reason(expect);
            let shared = matches!(expect, Reason::BackupFlags | Reason::Key | Reason::Attestation | Reason::Signature);
            let theirs = READERS.contains(&expect) || (shared && !THE_VERIFIERS.contains(&name));
            if theirs {
                assert_eq!(got.as_ref().err(), Some(&expect), "{name}: the readers decide {expect}");
                *refused.entry(expect).or_default() += 1;
            } else {
                // A case that is refused for something the server holds, or for a signature, has nothing
                // wrong that a reader can see. One exception proves an order: a case with two faults whose
                // first is the verifier's is read without error too.
                assert!(got.is_ok(), "{name}: expected {expect}, and a reader refused it: {got:?}");
                read_and_left_to_the_verifier += 1;
            }
            continue;
        }

        // An accepted case: everything is read, and what is read is what the case says is recorded.
        accepted += 1;
        let got = got.unwrap_or_else(|reason| panic!("{name}: an accepted case is refused: {reason}"));
        let record = member(case, "accepted");
        assert_eq!(b64_encode(&got.credential_id), text(record, "credential_id"), "{name}");
        assert_eq!(i64::from(got.sign_count), int(record, "sign_count"), "{name}");
        assert_eq!(got.backup_state, boolean(record, "backup_state"), "{name}");
        let registering = text(case, "ceremony") == "registration";
        if registering {
            assert_eq!(got.backup_eligible, boolean(record, "backup_eligible"), "{name}");
            assert_eq!(got.key.as_deref().map(b64_encode).as_deref(), Some(text(record, "public_key")), "{name}");
            assert_eq!(got.algorithm.map(PasskeyAlgorithm::cose), Some(int(record, "algorithm")), "{name}");
        } else {
            assert!(got.algorithm.is_some(), "{name}: an accepted assertion names a stored key that is read");
        }
        assert_eq!(got.self_signed, name.contains("packed_self"), "{name}");
        // OA-48, OA-49 and OA-62 are the verifier's to compare. What it will compare was read.
        let kind = if registering { "webauthn.create" } else { "webauthn.get" };
        let challenge = text(member(case, "ceremony_record"), "challenge");
        assert_eq!(got.client_data, (kind.to_owned(), challenge.to_owned(), origin.to_owned(), false), "{name}");
    }

    assert_eq!(accepted, 34);
    // 96 cases are refused by a reader, and 77 for something only the verifier can know.
    let counts: Vec<(&str, u32)> = refused.iter().map(|(reason, count)| (reason.as_str(), *count)).collect();
    assert_eq!(
        counts,
        [
            ("encoding", 34),
            ("rp_id", 4),
            ("flags", 5),
            ("user_presence", 2),
            ("user_verification", 4),
            ("backup_flags", 2),
            ("extension", 5),
            ("algorithm", 6),
            ("key", 19),
            ("signature", 6),
            ("attestation", 9),
        ]
    );
    assert_eq!(read_and_left_to_the_verifier, 77);
    assert_eq!(accepted + 96 + read_and_left_to_the_verifier, 207);
}

#[test]
fn oa_56_every_stored_key_of_the_fixtures_is_read_as_a_new_one_is() {
    // A stored key is read by the reader that reads a new one, so a key the fixtures refuse at registration
    // is refused at use for the same reason. Every key the file stores is read here, whoever's it is.
    let fixtures = fixtures();
    let (mut read, mut refused) = (0, BTreeMap::new());
    for case in cases(&fixtures) {
        let record = member(case, "ceremony_record");
        let candidate = (*record != Value::Null).then(|| member(record, "candidate")).filter(|c| **c != Value::Null);
        let stored = items(case, "operators").iter().flat_map(|operator| items(operator, "passkeys"));
        for passkey in stored.chain(candidate) {
            let bytes = b64_decode(text(passkey, "public_key"), 2048).expect("base64url");
            match CoseKey::read(&bytes) {
                Ok(key) => {
                    assert_eq!(key.to_bytes(), bytes);
                    read += 1;
                }
                Err(reason) => {
                    refused.insert(text(case, "name"), reason);
                }
            }
        }
    }
    assert!(read > 100, "{read} stored keys were read");
    assert_eq!(
        refused.into_iter().collect::<Vec<_>>(),
        [("assert_stored_key_eddsa", Reason::Algorithm), ("assert_stored_key_not_cbor", Reason::Key)]
    );
}

/// One valid example of everything a reader reads, by name: the fuzzer's seeds, and what the property test
/// below starts from.
fn seeds() -> &'static [(&'static str, Vec<u8>)] {
    static SEEDS: std::sync::LazyLock<Vec<(&'static str, Vec<u8>)>> = std::sync::LazyLock::new(make_seeds);
    &SEEDS
}

fn make_seeds() -> Vec<(&'static str, Vec<u8>)> {
    let fixtures = fixtures();
    let case = |name: &str| {
        cases(&fixtures).iter().find(|case| text(case, "name") == name).unwrap_or_else(|| panic!("no case {name}"))
    };
    let inner = |name: &str, member_name: &str| {
        let response = member(member(case(name), "response"), "response");
        b64_decode(text(response, member_name), 8192).expect("base64url")
    };
    let object = |name: &str| inner(name, "attestationObject");
    let authenticator_data = |name: &str| {
        let bytes = object(name);
        AttestationObject::read(&bytes).expect("an attestation object").authenticator_data().to_vec()
    };
    let key = |name: &str| stored_key(case(name)).expect("a stored key");
    vec![
        ("assertion", json::to_canonical(member(case("assert_es256_sign_in"), "response"))),
        ("registration", json::to_canonical(member(case("register_with_every_member_to_json_writes"), "response"))),
        ("registration-rs256", json::to_canonical(member(case("register_rs256_packed_self"), "response"))),
        ("client-data", inner("assert_es256_sign_in", "clientDataJSON")),
        ("authenticator-data", inner("assert_es256_synced_passkey", "authenticatorData")),
        ("attested-data", authenticator_data("register_es256_none")),
        ("attested-data-with-extension", authenticator_data("register_with_cred_protect")),
        ("attestation-none", object("register_es256_none")),
        ("attestation-self", object("register_es256_packed_self")),
        ("cose-es256", key("assert_es256_sign_in")),
        ("cose-rs256", key("assert_rs256_sign_in")),
        ("es256-signature", inner("assert_es256_sign_in", "signature")),
        ("es256-signature-high-s", inner("assert_es256_high_s", "signature")),
    ]
}

/// Prints the seeds of the WebAuthn readers for the fuzzer, one `WEBAUTHN-SEED name hex` line each.
/// CONTRIBUTING.md has the command that writes the files under `fuzz/seeds/`.
#[test]
#[ignore = "prints the fuzz seeds of the WebAuthn readers; run it with --ignored --nocapture after changing a reader"]
fn print_the_webauthn_fuzz_seeds() {
    for (name, bytes) in seeds() {
        println!("WEBAUTHN-SEED {name} {}", hex_encode(bytes));
    }
}

#[test]
fn oa_8_every_seed_is_read_by_its_reader() {
    // A seed that its own reader refuses starts the fuzzer nowhere.
    let fixtures = fixtures();
    let hash = rp_id_hash(text(fixtures.get("relying_party").expect("a relying party"), "id"));
    for (name, bytes) in seeds() {
        let read = match *name {
            "assertion" => AssertionResponse::read(&json::decode(bytes, 1 << 16).expect("JSON")).is_ok(),
            "registration" | "registration-rs256" => {
                RegistrationResponse::read(&json::decode(bytes, 1 << 16).expect("JSON")).is_ok()
            }
            "client-data" => ClientData::read(bytes).is_ok(),
            "authenticator-data" => AuthenticatorData::read(bytes, &hash, Expect::Assertion).is_ok(),
            "attested-data" | "attested-data-with-extension" => {
                // The id the data names is at a fixed place: after 37 bytes, 16 of AAGUID and 2 of length.
                let length = usize::from(u16::from_be_bytes([bytes[53], bytes[54]]));
                AuthenticatorData::read(bytes, &hash, Expect::Registration { raw_id: &bytes[55..55 + length] }).is_ok()
            }
            "attestation-none" | "attestation-self" => AttestationObject::read(bytes).is_ok(),
            "cose-es256" | "cose-rs256" => CoseKey::read(bytes).is_ok(),
            "es256-signature" | "es256-signature-high-s" => EcdsaSignature::read(bytes).is_ok(),
            other => panic!("a seed nobody reads: {other}"),
        };
        assert!(read, "{name}");
        ownrmm_proto::fuzz::decode_everything(bytes);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    /// The fuzz target's function over real responses with a few bytes changed, inserted or removed: what
    /// arbitrary bytes almost never reach. A reader may refuse anything; it may not panic, and a key it
    /// accepts has one encoding.
    #[test]
    fn oa_8_no_reader_panics_on_a_real_response_with_bytes_changed(
        which in any::<prop::sample::Index>(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0..3u8), 1..5),
    ) {
        let (_, mut bytes) = which.get(seeds()).clone();
        for (index, byte, kind) in &edits {
            if bytes.is_empty() {
                break;
            }
            let at = index.index(bytes.len());
            match kind {
                0 => bytes[at] = *byte,
                1 => bytes.insert(at, *byte),
                _ => { bytes.remove(at); }
            }
        }
        ownrmm_proto::fuzz::decode_everything(&bytes);
    }

    /// The same, inside the request: one binary member of a real `credential` is changed and encoded again,
    /// so the change reaches the reader of that member and is not stopped at the base64url.
    #[test]
    fn oa_8_no_reader_panics_on_a_response_whose_member_was_changed(
        registering in any::<bool>(),
        member_index in any::<prop::sample::Index>(),
        edits in prop::collection::vec((any::<prop::sample::Index>(), any::<u8>(), 0..3u8), 1..5),
    ) {
        let wanted = if registering { "registration" } else { "assertion" };
        let (_, seed) = seeds().iter().find(|(name, _)| *name == wanted).expect("a seed");
        let Value::Object(mut outer) = json::parse(seed, 1 << 16).expect("JSON") else { panic!("an object") };
        let Some(Value::Object(response)) = outer.get_mut("response") else { panic!("a response") };
        let binary: Vec<String> = response
            .iter()
            .filter(|(_, value)| matches!(value, Value::Str(text) if b64_decode(text, 8192).is_ok()))
            .map(|(name, _)| name.clone())
            .collect();
        let name = member_index.get(&binary);
        let Some(Value::Str(encoded)) = response.get(name) else { panic!("text") };
        let mut bytes = b64_decode(encoded, 8192).expect("base64url");
        for (index, byte, kind) in &edits {
            if bytes.is_empty() {
                break;
            }
            let at = index.index(bytes.len());
            match kind {
                0 => bytes[at] = *byte,
                1 => bytes.insert(at, *byte),
                _ => { bytes.remove(at); }
            }
        }
        response.insert(name.clone(), Value::Str(b64_encode(&bytes)));
        ownrmm_proto::fuzz::decode_everything(&json::to_canonical(&Value::Object(outer)));
    }
}
