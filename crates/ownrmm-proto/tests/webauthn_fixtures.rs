//! The WebAuthn fixtures of `docs/spec/operator-accounts.md`, section 9, held to what that document says of
//! them. This is not the verifier: `fixtures/webauthn/check.mjs` decides every case, the readers are run
//! over every case in `webauthn_readers.rs`, and the verifier in `ownrmm_db::credentials` is tested against
//! every case there (OA-83). These tests keep the file whole, keep its reasons the spec's closed list, and
//! prove the one claim about this crate that the spec made before the readers existed: that
//! `ownrmm_proto::json` reads the client data of every accepted case and refuses the four that are not JSON
//! as the protocol's section 3 has it.

#![expect(
    clippy::expect_used,
    clippy::panic,
    reason = "every function in this file is test code; clippy's own exemption reaches only #[test] functions, not their helpers"
)]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::{b64_decode, sha256};
use ownrmm_proto::json::{self, Value};

const FIXTURES: &str = include_str!("../fixtures/webauthn/cases.json");

/// OA-44's closed list of reasons, and `accept`.
const OUTCOMES: [&str; 25] = [
    "accept",
    "algorithm",
    "attestation",
    "backup_flags",
    "ceremony",
    "challenge",
    "counter",
    "cross_origin",
    "disabled",
    "duplicate_credential",
    "encoding",
    "extension",
    "flags",
    "key",
    "limit",
    "origin",
    "ownership",
    "rp_id",
    "setup",
    "signature",
    "type",
    "unknown_credential",
    "user_handle",
    "user_presence",
    "user_verification",
];

/// The highest rule number of the spec.
const LAST_RULE: u32 = 92;

fn fixtures() -> BTreeMap<String, Value> {
    // The one parser reads the file itself: no member twice, integers only, sixteen levels at most.
    match json::parse(FIXTURES.as_bytes(), 1 << 20)
        .expect("cases.json is JSON under the rules of protocol.md, section 3")
    {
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

fn cases(fixtures: &BTreeMap<String, Value>) -> &[Value] {
    match fixtures.get("cases") {
        Some(Value::Array(cases)) => cases,
        other => panic!("cases is not an array: {other:?}"),
    }
}

#[test]
fn oa_80_the_fixtures_are_whole_and_their_reasons_are_the_specs_list() {
    let fixtures = fixtures();
    assert_eq!(fixtures.get("v"), Some(&Value::Int(1)));
    let cases = cases(&fixtures);
    // OA-80 says how many there are. A case added or lost changes this number and that sentence together.
    assert_eq!(cases.len(), 207);

    let mut names = BTreeSet::new();
    let mut used = BTreeSet::new();
    for case in cases {
        let name = text(case, "name");
        assert!(names.insert(name), "two cases are named {name}");
        let expect = text(case, "expect");
        assert!(OUTCOMES.contains(&expect), "{name} expects {expect}, which OA-44 does not list");
        used.insert(expect);
        assert!(matches!(text(case, "ceremony"), "assertion" | "registration"), "{name}");
        assert!(!text(case, "why").is_empty(), "{name} does not say why");

        // Every case names the rules it proves, and each is a rule the spec has.
        let Value::Array(rules) = member(case, "rules") else { panic!("{name} has no rules") };
        assert!(!rules.is_empty(), "{name} names no rule");
        for rule in rules {
            let Value::Str(rule) = rule else { panic!("{name} has a rule that is not text") };
            let number: u32 = rule
                .strip_prefix("OA-")
                .and_then(|digits| digits.parse().ok())
                .unwrap_or_else(|| panic!("{name}: {rule}"));
            assert!((1..=LAST_RULE).contains(&number), "{name} names {rule}, which the spec does not have");
        }

        // What is recorded is stated exactly when a case is accepted, and never otherwise.
        let Value::Object(members) = case else { panic!("{name} is not an object") };
        assert_eq!(members.contains_key("accepted"), expect == "accept", "{name}");
    }
    // A reason with no case is a rule with no proof.
    assert_eq!(used.into_iter().collect::<Vec<_>>(), OUTCOMES);
    let Some(Value::Array(listed)) = fixtures.get("outcomes") else { panic!("no outcomes") };
    assert_eq!(listed.to_vec(), OUTCOMES.map(|o| Value::Str(o.to_owned())));
}

#[test]
fn oa_47_the_one_parser_reads_accepted_client_data_and_refuses_what_is_not_json() {
    let fixtures = fixtures();
    let relying_party = fixtures.get("relying_party").expect("a relying party");
    let rp_id_hash = sha256(text(relying_party, "id").as_bytes());
    let origin = text(relying_party, "origin");

    let mut accepted = 0;
    let mut refused = BTreeSet::new();
    for case in cases(&fixtures) {
        let name = text(case, "name");
        let response = member(member(case, "response"), "response");
        let Ok(client_data) = b64_decode(text(response, "clientDataJSON"), 2048) else {
            panic!("{name}: clientDataJSON is not base64url")
        };
        let parsed = json::parse(&client_data, 1024);

        if text(case, "expect") != "accept" {
            // A duplicate member, a byte order mark, a number with a fraction and text that stops half-way are
            // refused by the parser itself (OA-47), and so is the one case whose client data is over its size
            // (OA-46).
            if parsed.is_err() {
                refused.insert(name);
            }
            continue;
        }
        accepted += 1;
        let client_data = parsed.unwrap_or_else(|error| panic!("{name}: the client data is refused: {error:?}"));

        // OA-48 and OA-62: the type of the ceremony, the stored challenge as text, the exact origin.
        let wanted = if text(case, "ceremony") == "registration" { "webauthn.create" } else { "webauthn.get" };
        assert_eq!(text(&client_data, "type"), wanted, "{name}");
        assert_eq!(text(&client_data, "challenge"), text(member(case, "ceremony_record"), "challenge"), "{name}");
        assert_eq!(text(&client_data, "origin"), origin, "{name}");
        let challenge = b64_decode(text(&client_data, "challenge"), 32).expect("a challenge");
        assert_eq!(challenge.len(), 32, "{name}: OA-15");

        // OA-50 and OA-52, for an assertion: the RP ID's hash, user presence and user verification.
        if text(case, "ceremony") == "assertion" {
            let data = b64_decode(text(response, "authenticatorData"), 256).expect("authenticator data");
            assert_eq!(data.len(), 37, "{name}: OA-51");
            assert_eq!(data.get(..32), Some(rp_id_hash.as_slice()), "{name}");
            assert_eq!(data.get(32).map(|flags| flags & 0b0000_0101), Some(0b0000_0101), "{name}");
        }
    }
    assert_eq!(accepted, 34);
    assert_eq!(
        refused.into_iter().collect::<Vec<_>>(),
        [
            "assert_client_data_duplicate_member",
            "assert_client_data_not_json",
            "assert_client_data_too_long",
            "assert_client_data_with_byte_order_mark",
            "assert_client_data_with_fraction",
        ]
    );
}
