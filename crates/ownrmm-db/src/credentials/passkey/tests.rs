//! The verifier against every fixture of `docs/spec/operator-accounts.md`, section 9, through its two public
//! functions (OA-83), and the cases that hold OA-56 and OA-57 whatever a library accepts by itself (OA-86).
//!
//! A case says what the server holds and what arrives. [`Held::of`] does what the server does before it
//! calls the verifier: it judges the setup token with the function the routes use, finds the ceremony as
//! the statement that consumes one finds it (by its purpose and its binding, unconsumed), and looks the
//! operator and the credential up by what the reader reads from the response. The verifier is then given
//! plain values, as a route gives them, and must return the case's `expect` exactly.

use std::collections::BTreeMap;

use ownrmm_proto::encoding::b64_decode;
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::webauthn::{AttestationObject, CoseKey, EcdsaSignature};

use super::*;
use crate::platform::{CeremonyBinding, CeremonyPurpose, SetupToken, judge_setup_token};

const FIXTURES: &str = include_str!("../../../../ownrmm-proto/fixtures/webauthn/cases.json");

/// OA-67's ten.
const LIMIT: u32 = 10;

// ----------------------------------------------------------------------------------------------- the fixtures

fn fixtures() -> &'static BTreeMap<String, Value> {
    static FILE: std::sync::LazyLock<BTreeMap<String, Value>> = std::sync::LazyLock::new(|| {
        match json::parse(FIXTURES.as_bytes(), 1 << 20).expect("cases.json is JSON under the protocol's rules") {
            Value::Object(members) => members,
            other => panic!("cases.json is not an object: {other:?}"),
        }
    });
    &FILE
}

fn cases() -> &'static [Value] {
    match fixtures().get("cases") {
        Some(Value::Array(cases)) => cases,
        other => panic!("cases is not an array: {other:?}"),
    }
}

fn case(name: &str) -> &'static Value {
    cases().iter().find(|case| text(case, "name") == name).unwrap_or_else(|| panic!("no case {name}"))
}

fn get<'a>(value: &'a Value, name: &str) -> Option<&'a Value> {
    match value {
        Value::Object(members) => members.get(name).filter(|member| **member != Value::Null),
        other => panic!("not an object: {other:?}"),
    }
}

fn member<'a>(value: &'a Value, name: &str) -> &'a Value {
    get(value, name).unwrap_or_else(|| panic!("no member {name}"))
}

fn text<'a>(value: &'a Value, name: &str) -> &'a str {
    match member(value, name) {
        Value::Str(text) => text,
        other => panic!("{name} is not text: {other:?}"),
    }
}

fn maybe_text<'a>(value: &'a Value, name: &str) -> Option<&'a str> {
    get(value, name).map(|member| match member {
        Value::Str(text) => text.as_str(),
        other => panic!("{name} is not text: {other:?}"),
    })
}

fn number(value: &Value, name: &str) -> u64 {
    match member(value, name) {
        Value::Int(number) => u64::try_from(*number).expect("not negative"),
        other => panic!("{name} is not an integer: {other:?}"),
    }
}

fn count(value: &Value, name: &str) -> u32 {
    u32::try_from(number(value, name)).expect("a counter")
}

fn flag(value: &Value, name: &str) -> bool {
    match get(value, name) {
        Some(Value::Bool(flag)) => *flag,
        other => panic!("{name} is not a boolean: {other:?}"),
    }
}

fn items<'a>(value: &'a Value, name: &str) -> &'a [Value] {
    match get(value, name) {
        Some(Value::Array(items)) => items,
        None => &[],
        other => panic!("{name} is not an array: {other:?}"),
    }
}

fn bytes(value: &Value, name: &str) -> Vec<u8> {
    b64_decode(text(value, name), 8192).expect("base64url")
}

fn reason(word: &str) -> Reason {
    Reason::ALL.into_iter().find(|reason| reason.as_str() == word).unwrap_or_else(|| panic!("{word} is no reason"))
}

/// An identifier made from a label, as the fixtures make theirs from labels.
fn id_of(label: &[u8]) -> Id {
    Id::from_bytes(*sha256(label).first_chunk::<16>().expect("32 bytes"))
}

// --------------------------------------------------------------------------------- what the server would hold

/// What the verifier records for a case it accepts, as the fixture's `accepted` says it.
#[derive(Debug, Clone, PartialEq, Eq)]
enum Recorded {
    Assertion {
        operator: Id,
        credential_id: Vec<u8>,
        sign_count: u32,
        backup_state: bool,
        confirmed: bool,
    },
    Registration {
        operator: Id,
        credential_id: Vec<u8>,
        public_key: Vec<u8>,
        algorithm: i64,
        sign_count: u32,
        backup_eligible: bool,
        backup_state: bool,
    },
}

/// Everything the server holds for one case, as plain values, and the request's `credential`.
#[derive(Debug, Clone)]
struct Held {
    registering: bool,
    purpose: String,
    now_ms: u64,
    setup: Option<Result<(), SetupRefusal>>,
    ceremony: Option<ConsumedCeremony>,
    /// The operator the route knows before the response is read: the session's or the setup token's.
    route_operator: Option<(Id, bool)>,
    /// Every operator: the identifier, which is the user handle, and whether disabled.
    operators: BTreeMap<String, (Id, bool)>,
    /// Every stored passkey, whoever's it is.
    passkeys: Vec<Passkey>,
    /// The request's `credential`, as the JSON it arrived as.
    credential: Value,
}

impl Held {
    fn of(case: &Value) -> Self {
        let now_ms = number(case, "now_ms");
        let presented = member(case, "presented");
        let purpose = text(presented, "purpose").to_owned();

        let mut operators = BTreeMap::new();
        let mut passkeys = Vec::new();
        for operator in items(case, "operators") {
            let handle: [u8; 16] = bytes(operator, "user_handle").try_into().expect("a user handle is 16 bytes");
            let id = Id::from_bytes(handle);
            for passkey in items(operator, "passkeys") {
                let credential_id = bytes(passkey, "id");
                passkeys.push(Passkey {
                    id: id_of(&credential_id),
                    operator: id.clone(),
                    credential_id,
                    public_key: bytes(passkey, "public_key"),
                    sign_count: count(passkey, "sign_count"),
                    backup_eligible: flag(passkey, "backup_eligible"),
                    backup_state: flag(passkey, "backup_state"),
                    label: "a passkey".to_owned(),
                    created_ms: 0,
                    last_used_ms: None,
                });
            }
            operators.insert(text(operator, "name").to_owned(), (id, flag(operator, "disabled")));
        }
        let operator_named = |name: &str| operators.get(name).cloned().unwrap_or_else(|| panic!("no operator {name}"));

        // The setup token the request carries, judged as the routes judge one.
        let token = maybe_text(presented, "setup_token").map(|name| {
            items(case, "setup_tokens").iter().find(|token| text(token, "name") == name).map(|token| {
                let (operator, operator_disabled) = operator_named(text(token, "operator"));
                SetupToken {
                    id: id_of(name.as_bytes()),
                    operator,
                    issued_ms: number(token, "issued_ms"),
                    expires_ms: number(token, "expires_ms"),
                    spent: flag(token, "spent"),
                    replaced: flag(token, "replaced"),
                    operator_disabled,
                }
            })
        });
        let setup = token.as_ref().map(|found| judge_setup_token(found.as_ref(), now_ms));

        // The session the request carries, and so the operator the route knows.
        let session_operator = maybe_text(presented, "session")
            .and_then(|name| items(case, "sessions").iter().find(|session| text(session, "name") == name));
        let route_operator = session_operator
            .map(|session| operator_named(text(session, "operator")))
            .or_else(|| token.clone().flatten().map(|token| (token.operator, token.operator_disabled)));

        // The ceremony, found as the statement that consumes one finds it: by its purpose, its browser,
        // its session, its operator and its setup token, and unconsumed (OA-12, OA-14). Its lifetime is
        // left to the verifier, which judges it again after the last lock.
        let ceremony = get(case, "ceremony_record").filter(|record| {
            let same = |name: &str| maybe_text(record, name) == maybe_text(presented, name);
            let bound_operator = maybe_text(record, "operator").map(|name| operator_named(name).0);
            !flag(record, "consumed")
                && same("purpose")
                && same("browser")
                && same("session")
                && same("setup_token")
                && bound_operator == route_operator.clone().map(|(id, _)| id)
        });
        let ceremony = ceremony.map(|record| ConsumedCeremony {
            id: id_of(b"the ceremony"),
            purpose: CeremonyPurpose::ALL
                .into_iter()
                .find(|purpose| purpose.as_str() == text(record, "purpose"))
                .expect("one of OA-11's purposes"),
            // What the request is bound to, which the statement has just matched with the row.
            binding: match (maybe_text(presented, "session"), token.clone().flatten(), &route_operator) {
                (Some(session), _, Some((operator, _))) => {
                    CeremonyBinding::Session { session: id_of(session.as_bytes()), operator: operator.clone() }
                }
                (None, Some(token), _) => {
                    CeremonyBinding::SetupToken { setup_token: token.id, operator: token.operator }
                }
                _ => CeremonyBinding::Browser,
            },
            challenge: Some(bytes(record, "challenge").try_into().expect("a challenge is 32 bytes")),
            begun_ms: number(record, "issued_ms"),
            expires_ms: number(record, "expires_ms"),
            carries: match get(record, "candidate") {
                None => CeremonyCarries::Nothing,
                Some(candidate) => CeremonyCarries::Candidate(Candidate {
                    credential_id: bytes(candidate, "id"),
                    public_key: bytes(candidate, "public_key"),
                    sign_count: count(candidate, "sign_count"),
                    backup_eligible: flag(candidate, "backup_eligible"),
                    backup_state: flag(candidate, "backup_state"),
                    label: "a new passkey".to_owned(),
                }),
            },
        });

        Self {
            registering: text(case, "ceremony") == "registration",
            purpose,
            now_ms,
            setup,
            ceremony,
            route_operator,
            operators,
            passkeys,
            credential: member(case, "response").clone(),
        }
    }

    /// The `credential` as the request's type holds it.
    fn credential(&self) -> CredentialJson {
        json::from_value(self.credential.clone()).expect("a response is a JSON object")
    }

    /// The `response` object inside the `credential`.
    fn response(&mut self) -> &mut BTreeMap<String, Value> {
        match &mut self.credential {
            Value::Object(outer) => match outer.get_mut("response") {
                Some(Value::Object(response)) => response,
                _ => panic!("no response"),
            },
            _ => panic!("the credential is not an object"),
        }
    }

    /// Replaces one binary member of the response's `response` object.
    fn with_member(mut self, name: &str, value: &[u8]) -> Self {
        self.response().insert(name.to_owned(), Value::Str(b64_encode(value)));
        self
    }

    /// One binary member of the response's `response` object, decoded.
    fn member(&self, name: &str) -> Vec<u8> {
        bytes(member(&self.credential, "response"), name)
    }

    /// Calls the verifier as a route would, and says what it recorded.
    fn judge(&self, world: &World) -> Result<Recorded, Reason> {
        // The lookups a route makes with what the reader reads from the response (OA-55), before anything
        // is judged: the operator the user handle names, and the record the credential id names.
        let credential = self.credential();
        let read = AssertionResponse::read(&credential).ok();
        let raw_id = match get(&self.credential, "rawId") {
            Some(Value::Str(raw_id)) => b64_decode(raw_id, 1023).unwrap_or_default(),
            _ => Vec::new(),
        };
        let record = self.passkeys.iter().find(|passkey| passkey.credential_id == raw_id);
        // A route that knows no operator is refused before the verifier is asked whose credential it is:
        // any operator stands in.
        let nobody = (id_of(b"nobody"), false);
        let route_operator = self.route_operator.as_ref().unwrap_or(&nobody);
        let room = PasskeyRoom {
            credential_id_taken: record.is_some(),
            passkeys: u32::try_from(
                self.passkeys.iter().filter(|passkey| passkey.operator == route_operator.0).count(),
            )
            .expect("a few passkeys"),
            limit: LIMIT,
        };

        if self.registering {
            let check = RegistrationCheck {
                relying_party: &world.relying_party,
                now_ms: self.now_ms,
                setup: self.setup,
                ceremony: self.ceremony.as_ref(),
                operator: &route_operator.0,
                room,
            };
            let before = verifications();
            let verified = verify_registration(&check, &credential);
            assert!(verifications() - before <= 1, "a registration checks at most its own attestation");
            return verified.map(|verified| {
                let candidate = verified.candidate("a label".to_owned());
                assert_eq!(candidate.credential_id, verified.credential_id());
                assert_eq!(candidate.label, "a label");
                Recorded::Registration {
                    operator: verified.operator().clone(),
                    credential_id: candidate.credential_id,
                    public_key: candidate.public_key,
                    algorithm: verified.algorithm().cose(),
                    sign_count: candidate.sign_count,
                    backup_eligible: candidate.backup_eligible,
                    backup_state: candidate.backup_state,
                }
            });
        }

        let whose = match self.purpose.as_str() {
            "sign_in" => {
                let named = read
                    .as_ref()
                    .and_then(|read| read.user_handle())
                    .and_then(|handle| <[u8; 16]>::try_from(handle).ok())
                    .map(Id::from_bytes);
                let operator = self.operators.values().find(|(id, _)| Some(id) == named.as_ref());
                Asserting::SignIn { operator: operator.map(facts), credential: record }
            }
            "step_up" => Asserting::StepUp { operator: facts(route_operator), credential: record },
            _ => Asserting::Confirming { operator: facts(route_operator), room },
        };
        let check = AssertionCheck {
            relying_party: &world.relying_party,
            now_ms: self.now_ms,
            setup: self.setup,
            ceremony: self.ceremony.as_ref(),
            whose,
            decoy: &world.decoy,
        };
        let before = verifications();
        let verified = verify_assertion(&check, &credential);
        // OA-42: one verification for every attempt that is judged, whatever ends it.
        assert_eq!(verifications() - before, 1, "exactly one signature verification is computed");
        verified.map(|verified| {
            let stored = verified.confirmed(id_of(b"a new passkey"), self.now_ms);
            match (&stored, verified.passkey()) {
                (None, Some(passkey)) => assert_eq!(Some(passkey), record.map(|record| &record.id)),
                (Some(new), None) => {
                    assert_eq!(&new.operator, verified.operator());
                    assert_eq!(new.credential_id, verified.credential_id());
                    assert_eq!((new.sign_count, new.backup_state), (verified.sign_count(), verified.backup_state()));
                    assert_eq!(new.created_ms, self.now_ms);
                }
                other => panic!("a verified assertion is by a stored passkey or by a candidate: {other:?}"),
            }
            Recorded::Assertion {
                operator: verified.operator().clone(),
                credential_id: verified.credential_id().to_vec(),
                sign_count: verified.sign_count(),
                backup_state: verified.backup_state(),
                confirmed: stored.is_some(),
            }
        })
    }

    /// What the case says is recorded when it is accepted.
    fn expected(&self, accepted: &Value) -> Recorded {
        let operator = self.operators.get(text(accepted, "operator")).expect("an operator").0.clone();
        if self.registering {
            Recorded::Registration {
                operator,
                credential_id: bytes(accepted, "credential_id"),
                public_key: bytes(accepted, "public_key"),
                algorithm: match member(accepted, "algorithm") {
                    Value::Int(algorithm) => *algorithm,
                    other => panic!("an algorithm is a number: {other:?}"),
                },
                sign_count: count(accepted, "sign_count"),
                backup_eligible: flag(accepted, "backup_eligible"),
                backup_state: flag(accepted, "backup_state"),
            }
        } else {
            Recorded::Assertion {
                operator,
                credential_id: bytes(accepted, "credential_id"),
                sign_count: count(accepted, "sign_count"),
                backup_state: flag(accepted, "backup_state"),
                confirmed: get(accepted, "confirmed").is_some_and(|confirmed| *confirmed == Value::Bool(true)),
            }
        }
    }
}

fn facts(operator: &(Id, bool)) -> PasskeyOperator<'_> {
    PasskeyOperator { id: &operator.0, disabled: operator.1 }
}

/// What is fixed when the server starts.
struct World {
    relying_party: RelyingParty,
    decoy: Decoy,
}

fn world() -> World {
    let relying_party = fixtures().get("relying_party").expect("a relying party");
    let world = World {
        relying_party: RelyingParty::of_origin(text(relying_party, "origin")).expect("the origin has an RP ID"),
        decoy: Decoy::new(&[7; 32]),
    };
    // OA-3: the RP ID is the origin's host, exactly, which is the one the fixtures were made for.
    assert_eq!(world.relying_party.rp_id_hash, rp_id_hash(text(relying_party, "id")));
    world
}

fn accepted_cases() -> Vec<&'static Value> {
    cases().iter().filter(|case| text(case, "expect") == "accept").collect()
}

/// `bytes` with one bit changed in the byte at `at`: a different bit from one byte to the next.
fn flipped(bytes: &[u8], at: usize) -> Vec<u8> {
    let mut changed = bytes.to_vec();
    changed[at] ^= 1 << (at % 8);
    changed
}

/// Where `needle` begins in `haystack`.
fn position(haystack: &[u8], needle: &[u8]) -> usize {
    haystack.windows(needle.len()).position(|window| window == needle).expect("the part is in the whole")
}

// ------------------------------------------------------------------------------------------------- every case

#[test]
fn oa_83_every_case_gets_its_expect_exactly_through_the_public_functions() {
    let world = world();
    let mut met: BTreeMap<&str, u32> = BTreeMap::new();
    for case in cases() {
        let name = text(case, "name");
        let expect = text(case, "expect");
        let held = Held::of(case);
        let got = held.judge(&world);
        if expect == "accept" {
            assert_eq!(got, Ok(held.expected(member(case, "accepted"))), "{name}");
        } else {
            assert_eq!(got, Err(reason(expect)), "{name}: expected {expect}");
        }
        *met.entry(expect).or_default() += 1;
    }
    assert_eq!(cases().len(), 207);
    assert_eq!(met.get("accept"), Some(&34));
    // Every reason of OA-44 is met by at least one case, and no other word is.
    let mut reasons: Vec<&str> = Reason::ALL.iter().map(|reason| reason.as_str()).collect();
    reasons.push("accept");
    reasons.sort_unstable();
    assert_eq!(met.keys().copied().collect::<Vec<_>>(), reasons);
    // The 19 signatures that must not verify and the 20 keys that must not be accepted are among the 173.
    assert_eq!((met.get("signature"), met.get("key")), (Some(&19), Some(&20)));
    assert_eq!(met.values().sum::<u32>() - 34, 173);
}

#[test]
fn oa_83_the_order_of_the_checks_is_the_rules_when_a_case_has_two_faults() {
    let world = world();
    // The file's own: an expired ceremony and a bad signature is `ceremony`.
    assert_eq!(Held::of(case("assert_expired_and_badly_signed")).judge(&world), Err(Reason::Ceremony));

    // Faults added one before another to an accepted sign-in, each earlier in OA-44's order than the last:
    // the answer is always the earliest.
    let good = Held::of(case("assert_es256_sign_in"));
    assert!(good.judge(&world).is_ok());
    let signature = good.member("signature");
    let mut held = good.clone().with_member("signature", &flipped(&signature, signature.len() - 1));
    assert_eq!(held.judge(&world), Err(Reason::Signature));

    // OA-53's second check comes before the signature, and OA-56 before it.
    held.passkeys[0].backup_eligible = true;
    assert_eq!(held.judge(&world), Err(Reason::BackupFlags));
    let key = std::mem::replace(&mut held.passkeys[0].public_key, vec![0xa1, 0x03, 0x27]);
    assert_eq!(held.judge(&world), Err(Reason::Algorithm));
    held.passkeys[0].public_key = vec![0xff];
    assert_eq!(held.judge(&world), Err(Reason::Key));
    // OA-55: disabled, then ownership, then an unknown credential, then no user handle.
    held.operators.get_mut("ada").expect("ada").1 = true;
    assert_eq!(held.judge(&world), Err(Reason::Disabled));
    held.passkeys[0].operator = held.operators.get("grace").expect("grace").0.clone();
    assert_eq!(held.judge(&world), Err(Reason::Ownership));
    let passkey = held.passkeys.remove(0);
    assert_eq!(held.judge(&world), Err(Reason::UnknownCredential));
    let handle = held.response().remove("userHandle");
    assert_eq!(held.judge(&world), Err(Reason::UserHandle));
    // OA-54 before OA-55, and OA-53's first check, OA-52, OA-51 and OA-50 before it.
    let Value::Object(outer) = &mut held.credential else { panic!("an object") };
    outer.insert(
        "clientExtensionResults".to_owned(),
        Value::Object(BTreeMap::from([("appid".to_owned(), Value::Bool(true))])),
    );
    assert_eq!(held.judge(&world), Err(Reason::Extension));
    let data = held.member("authenticatorData");
    let with_flags = |flags: u8| {
        let mut changed = data.clone();
        changed[32] = flags;
        changed
    };
    held = held.with_member("authenticatorData", &with_flags(0x15));
    assert_eq!(held.judge(&world), Err(Reason::BackupFlags));
    held = held.with_member("authenticatorData", &with_flags(0x11));
    assert_eq!(held.judge(&world), Err(Reason::UserVerification));
    held = held.with_member("authenticatorData", &with_flags(0x10));
    assert_eq!(held.judge(&world), Err(Reason::UserPresence));
    held = held.with_member("authenticatorData", &with_flags(0x12));
    assert_eq!(held.judge(&world), Err(Reason::Flags));
    let mut other_party = with_flags(0x12);
    other_party[0] ^= 1;
    held = held.with_member("authenticatorData", &other_party);
    assert_eq!(held.judge(&world), Err(Reason::RpId));
    // OA-49, then OA-48 backwards: the origin, the challenge, the type.
    let challenge = b64_encode(&held.ceremony.as_ref().expect("a ceremony").challenge.expect("a challenge"));
    let client_data = |kind: &str, challenge: &str, origin: &str, framed: bool| {
        format!(r#"{{"type":"{kind}","challenge":"{challenge}","origin":"{origin}","crossOrigin":{framed}}}"#)
    };
    let origin = "https://console.ownrmm.test";
    held = held.with_member("clientDataJSON", client_data("webauthn.get", &challenge, origin, true).as_bytes());
    assert_eq!(held.judge(&world), Err(Reason::CrossOrigin));
    held =
        held.with_member("clientDataJSON", client_data("webauthn.get", &challenge, "https://x.test", true).as_bytes());
    assert_eq!(held.judge(&world), Err(Reason::Origin));
    held = held.with_member("clientDataJSON", client_data("webauthn.get", "AAAA", "https://x.test", true).as_bytes());
    assert_eq!(held.judge(&world), Err(Reason::Challenge));
    held =
        held.with_member("clientDataJSON", client_data("webauthn.create", "AAAA", "https://x.test", true).as_bytes());
    assert_eq!(held.judge(&world), Err(Reason::Type));
    // OA-47 and OA-46: `encoding`, before anything inside is compared.
    held = held.with_member("clientDataJSON", b"{");
    assert_eq!(held.judge(&world), Err(Reason::Encoding));
    // OA-45: the ceremony before anything inside `credential`, and the setup token before the ceremony.
    held.now_ms = held.ceremony.as_ref().expect("a ceremony").expires_ms;
    assert_eq!(held.judge(&world), Err(Reason::Ceremony));
    held.setup = Some(Err(SetupRefusal::Disabled));
    assert_eq!(held.judge(&world), Err(Reason::Disabled));
    held.setup = Some(Err(SetupRefusal::Expired));
    assert_eq!(held.judge(&world), Err(Reason::Setup));

    // What was taken away is what was there: the untouched case is still accepted.
    let _ = (key, passkey, handle);
    assert!(good.judge(&world).is_ok());
}

#[test]
fn oa_13_the_ceremonys_lifetime_is_judged_again_and_what_it_carries_is_its_purposes() {
    let world = world();
    let good = Held::of(case("assert_es256_sign_in"));
    let (begun, expires) = {
        let ceremony = good.ceremony.as_ref().expect("a ceremony");
        (ceremony.begun_ms, ceremony.expires_ms)
    };
    let at = |now_ms: u64| Held { now_ms, ..good.clone() }.judge(&world).map(|_| ());
    // A limit denies at equality, and a ceremony dated after the clock is refused (OA-9).
    assert_eq!(at(begun), Ok(()));
    assert_eq!(at(expires - 1), Ok(()));
    assert_eq!(at(expires), Err(Reason::Ceremony));
    assert_eq!(at(expires + 1), Err(Reason::Ceremony));
    assert_eq!(at(begun - 1), Err(Reason::Ceremony));
    assert_eq!(at(0), Err(Reason::Ceremony));
    assert_eq!(at(u64::MAX), Err(Reason::Ceremony));

    // No ceremony, one with no challenge, and one that carries what another purpose carries.
    let with = |change: &dyn Fn(&mut Held)| {
        let mut held = good.clone();
        change(&mut held);
        held.judge(&world).map(|_| ())
    };
    assert_eq!(with(&|held| held.ceremony = None), Err(Reason::Ceremony));
    assert_eq!(with(&|held| held.ceremony.as_mut().expect("a ceremony").challenge = None), Err(Reason::Ceremony));
    let candidate = match &Held::of(case("confirm_es256")).ceremony.expect("a ceremony").carries {
        CeremonyCarries::Candidate(candidate) => candidate.clone(),
        other => panic!("a confirmation's ceremony carries a candidate: {other:?}"),
    };
    assert_eq!(
        with(
            &|held| held.ceremony.as_mut().expect("a ceremony").carries = CeremonyCarries::Candidate(candidate.clone())
        ),
        Err(Reason::Ceremony)
    );
    for confirming in ["confirm_es256", "confirm_setup_es256"] {
        let mut held = Held::of(case(confirming));
        assert!(held.judge(&world).is_ok(), "{confirming}");
        held.ceremony.as_mut().expect("a ceremony").carries = CeremonyCarries::Nothing;
        assert_eq!(held.judge(&world), Err(Reason::Ceremony), "{confirming}");
    }
    for registering in ["register_es256_none", "register_setup_es256"] {
        let mut held = Held::of(case(registering));
        assert!(held.judge(&world).is_ok(), "{registering}");
        held.ceremony.as_mut().expect("a ceremony").carries = CeremonyCarries::Candidate(candidate.clone());
        assert_eq!(held.judge(&world), Err(Reason::Ceremony), "{registering}");
        held.ceremony = None;
        assert_eq!(held.judge(&world), Err(Reason::Ceremony), "{registering}");
    }
}

#[test]
fn oa_11_a_ceremony_is_verified_only_as_what_it_was_consumed_as() {
    // The statement that consumes a ceremony finds it by its purpose and its binding, and the verifier is
    // told both. A ceremony that was consumed as one thing verifies nothing else, whoever hands it over.
    let world = world();
    let refused = |name: &str, change: &dyn Fn(&mut Held)| {
        let mut held = Held::of(case(name));
        assert!(held.judge(&world).is_ok(), "{name}");
        change(&mut held);
        assert_eq!(held.judge(&world), Err(Reason::Ceremony), "{name}");
    };
    fn ceremony(held: &mut Held) -> &mut ConsumedCeremony {
        held.ceremony.as_mut().expect("a ceremony")
    }
    let grace = Held::of(case("assert_es256_sign_in")).operators.get("grace").expect("grace").0.clone();
    let rebound = |binding: &CeremonyBinding, operator: &Id| match binding {
        CeremonyBinding::Browser => CeremonyBinding::Browser,
        CeremonyBinding::Session { session, .. } => {
            CeremonyBinding::Session { session: session.clone(), operator: operator.clone() }
        }
        CeremonyBinding::SetupToken { setup_token, .. } => {
            CeremonyBinding::SetupToken { setup_token: setup_token.clone(), operator: operator.clone() }
        }
    };

    // A step-up's ceremony, and a registration's, do not sign in; a sign-in's does not step up or confirm.
    for purpose in CeremonyPurpose::ALL {
        if purpose != CeremonyPurpose::SignIn {
            refused("assert_es256_sign_in", &|held| ceremony(held).purpose = purpose);
        }
        if purpose != CeremonyPurpose::StepUp {
            refused("assert_es256_step_up", &|held| ceremony(held).purpose = purpose);
        }
        if !matches!(purpose, CeremonyPurpose::PasskeyConfirm | CeremonyPurpose::SetupConfirm) {
            refused("confirm_es256", &|held| ceremony(held).purpose = purpose);
        }
        if !matches!(purpose, CeremonyPurpose::PasskeyRegister | CeremonyPurpose::SetupRegister) {
            refused("register_es256_none", &|held| ceremony(held).purpose = purpose);
        }
    }
    // A ceremony bound to another operator than the route's, or to none.
    for name in
        ["assert_es256_step_up", "confirm_es256", "confirm_setup_es256", "register_es256_none", "register_setup_es256"]
    {
        refused(name, &|held| ceremony(held).binding = rebound(&ceremony(held).binding.clone(), &grace));
        refused(name, &|held| ceremony(held).binding = CeremonyBinding::Browser);
    }
    // A ceremony is bound to a setup token exactly when the route judged one.
    for name in ["confirm_setup_es256", "register_setup_es256"] {
        refused(name, &|held| held.setup = None);
    }
    for name in ["assert_es256_sign_in", "assert_es256_step_up", "confirm_es256", "register_es256_none"] {
        refused(name, &|held| held.setup = Some(Ok(())));
    }
}

#[test]
fn oa_3_the_rp_id_is_the_origins_host_and_an_address_has_none() {
    let hash = |origin: &str| RelyingParty::of_origin(origin).map(|relying_party| relying_party.rp_id_hash);
    assert_eq!(hash("https://console.ownrmm.test"), Some(rp_id_hash("console.ownrmm.test")));
    assert_eq!(hash("https://console.ownrmm.test:8443"), Some(rp_id_hash("console.ownrmm.test")));
    assert_eq!(hash("http://localhost:4197"), Some(rp_id_hash("localhost")));
    assert_eq!(hash("https://rmm.example-site.test"), Some(rp_id_hash("rmm.example-site.test")));
    // An IP address is not a domain, and what is not an origin of a host and a port has no RP ID either.
    for origin in [
        "https://127.0.0.1",
        "https://127.0.0.1:4197",
        "https://[::1]",
        "https://[::1]:4197",
        "https://console.ownrmm.test/",
        "https://console.ownrmm.test:8443/",
        "https://Console.ownrmm.test",
        "https://user@console.ownrmm.test",
        "https://console.ownrmm.test:port",
        "https://",
        "https://:443",
        "ftp://console.ownrmm.test",
        "console.ownrmm.test",
        "",
    ] {
        assert_eq!(hash(origin), None, "{origin}");
    }
    // The origin a response must name is the whole text, the port included.
    let with_port = RelyingParty::of_origin("https://console.ownrmm.test:8443").expect("an RP ID");
    assert_eq!(with_port.origin, "https://console.ownrmm.test:8443");
}

#[test]
fn oa_55_what_the_caller_looked_up_is_compared_with_the_response_again() {
    // A route looks the operator up by the user handle and the record by the credential id. The verifier
    // does not take its word that they match the response it is given.
    let world = world();
    let held = Held::of(case("assert_es256_sign_in"));
    let ada = held.operators.get("ada").expect("ada").clone();
    let grace = held.operators.get("grace").expect("grace").clone();
    let passkey = held.passkeys[0].clone();
    let sign_in = |operator: Option<&(Id, bool)>, credential: Option<&Passkey>| {
        let check = AssertionCheck {
            relying_party: &world.relying_party,
            now_ms: held.now_ms,
            setup: None,
            ceremony: held.ceremony.as_ref(),
            whose: Asserting::SignIn {
                operator: operator.map(|(id, disabled)| PasskeyOperator { id, disabled: *disabled }),
                credential,
            },
            decoy: &world.decoy,
        };
        verify_assertion(&check, &held.credential()).map(|verified| verified.operator().clone())
    };
    assert_eq!(sign_in(Some(&ada), Some(&passkey)), Ok(ada.0.clone()));
    // Another operator than the handle names, though the record is hers: nobody was named.
    let graces = Passkey { operator: grace.0.clone(), ..passkey.clone() };
    assert_eq!(sign_in(Some(&grace), Some(&graces)), Err(Reason::UnknownCredential));
    assert_eq!(sign_in(None, Some(&passkey)), Err(Reason::UnknownCredential));
    assert_eq!(sign_in(Some(&ada), None), Err(Reason::UnknownCredential));
    // A record whose credential id is not the response's.
    let another = Passkey { credential_id: vec![1, 2, 3], ..passkey.clone() };
    assert_eq!(sign_in(Some(&ada), Some(&another)), Err(Reason::UnknownCredential));
    // The handle's operator and the record's are two: `ownership`.
    assert_eq!(sign_in(Some(&ada), Some(&graces)), Err(Reason::Ownership));
    assert_eq!(sign_in(Some(&(ada.0.clone(), true)), Some(&passkey)), Err(Reason::Disabled));

    // A user handle that is not 16 bytes names nobody, empty included.
    for handle in [&[][..], &[1; 15], &[1; 17]] {
        let changed = held.clone().with_member("userHandle", handle);
        assert_eq!(changed.judge(&world), Err(Reason::UnknownCredential), "{} bytes", handle.len());
    }
    // Stepping up and confirming, a handle that is present must be the operator's, empty included.
    for name in ["assert_es256_step_up_with_own_user_handle", "confirm_with_own_user_handle"] {
        let held = Held::of(case(name));
        assert!(held.judge(&world).is_ok(), "{name}");
        assert_eq!(held.clone().with_member("userHandle", &[]).judge(&world), Err(Reason::UserHandle), "{name}");
        assert_eq!(held.with_member("userHandle", &[9; 16]).judge(&world), Err(Reason::UserHandle), "{name}");
    }
}

#[test]
fn oa_67_a_duplicate_is_judged_before_the_limit_and_the_limit_denies_at_equality() {
    let world = world();
    let held = Held::of(case("register_es256_none"));
    let with = |room: PasskeyRoom| {
        let check = RegistrationCheck {
            relying_party: &world.relying_party,
            now_ms: held.now_ms,
            setup: None,
            ceremony: held.ceremony.as_ref(),
            operator: &held.route_operator.as_ref().expect("a session's operator").0,
            room,
        };
        verify_registration(&check, &held.credential()).map(|_| ())
    };
    let room = |credential_id_taken, passkeys| PasskeyRoom { credential_id_taken, passkeys, limit: LIMIT };
    assert_eq!(with(room(false, 0)), Ok(()));
    assert_eq!(with(room(false, 9)), Ok(()));
    assert_eq!(with(room(false, 10)), Err(Reason::Limit));
    assert_eq!(with(room(false, 11)), Err(Reason::Limit));
    assert_eq!(with(room(true, 0)), Err(Reason::DuplicateCredential));
    assert_eq!(with(room(true, 10)), Err(Reason::DuplicateCredential));
    assert_eq!(with(PasskeyRoom { credential_id_taken: false, passkeys: 0, limit: 0 }), Err(Reason::Limit));
}

// -------------------------------------------------------------------------------------- copies that are changed

/// Runs `work` for each item on its own thread: the verifier is pure, and a few thousand unoptimised
/// verifications are quicker side by side.
fn each<T: Sync>(items: &[T], work: impl Fn(&T) + Sync) {
    std::thread::scope(|scope| {
        for item in items {
            scope.spawn(|| work(item));
        }
    });
}

#[test]
fn oa_57_no_copy_of_a_signed_response_with_one_bit_changed_is_accepted() {
    // The 20 accepted assertions and the 2 self attestations are signed. One bit is changed in every byte
    // of the signature, then of the authenticator data, then of the client data, and no changed copy is
    // accepted.
    let accepted = accepted_cases();
    let signed: Vec<&&Value> = accepted
        .iter()
        .filter(|case| text(case, "ceremony") == "assertion" || text(case, "name").contains("packed_self"))
        .collect();
    assert_eq!(signed.len(), 22);
    let copies = std::sync::atomic::AtomicUsize::new(0);
    each(&signed, |case| {
        let world = world();
        let name = text(case, "name");
        let held = Held::of(case);
        assert!(held.judge(&world).is_ok(), "{name}");
        // In a registration the signature and the authenticator data are inside the attestation object.
        let members: &[&str] = if held.registering {
            &["attestationObject", "clientDataJSON"]
        } else {
            &["signature", "authenticatorData", "clientDataJSON"]
        };
        for member in members {
            let whole = held.member(member);
            for at in 0..whole.len() {
                let changed = held.clone().with_member(member, &flipped(&whole, at));
                let got = changed.judge(&world);
                assert!(got.is_err(), "{name}: accepted with byte {at} of {member} changed: {got:?}");
                copies.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            }
        }
    });
    // One copy for every byte of every signed part of the 22, and none of them was accepted.
    assert_eq!(copies.into_inner(), 7886);
}

#[test]
fn oa_68_nothing_signs_a_registration_without_attestation_and_what_it_must_say_is_still_held() {
    // The 12 accepted registrations with no attestation carry no signature: OA-68's second gesture is what
    // proves possession. A changed bit in what the server compares is refused all the same: the RP ID's
    // hash, the challenge, the origin and the type.
    let accepted = accepted_cases();
    let unsigned: Vec<&&Value> = accepted
        .iter()
        .filter(|case| text(case, "ceremony") == "registration" && !text(case, "name").contains("packed_self"))
        .collect();
    assert_eq!(unsigned.len(), 12);
    each(&unsigned, |case| {
        let world = world();
        let name = text(case, "name");
        let held = Held::of(case);
        let unchanged = held.judge(&world).unwrap_or_else(|reason| panic!("{name}: {reason}"));

        let object = held.member("attestationObject");
        let data_at = {
            let read = AttestationObject::read(&object).expect("an attestation object");
            position(&object, read.authenticator_data())
        };
        for at in data_at..data_at + 32 {
            let changed = held.clone().with_member("attestationObject", &flipped(&object, at));
            assert_eq!(changed.judge(&world), Err(Reason::RpId), "{name}: byte {at}");
        }
        let client_data = held.member("clientDataJSON");
        let challenge = b64_encode(&held.ceremony.as_ref().expect("a ceremony").challenge.expect("a challenge"));
        for (part, reason) in [
            ("webauthn.create", Reason::Type),
            (challenge.as_str(), Reason::Challenge),
            ("https://console.ownrmm.test", Reason::Origin),
        ] {
            let start = position(&client_data, part.as_bytes());
            for at in start..start + part.len() {
                let changed = held.clone().with_member("clientDataJSON", &flipped(&client_data, at));
                let got = changed.judge(&world);
                // A changed character can end the text or stop being text: then the client data is not
                // JSON. Otherwise it is another value.
                assert!(got == Err(reason) || got == Err(Reason::Encoding), "{name}: byte {at} of {part}: {got:?}");
            }
        }

        // Nothing signs the counter: with its last bit changed the response is accepted, as another record.
        let changed = held.clone().with_member("attestationObject", &flipped(&object, data_at + 36));
        let other = changed.judge(&world).unwrap_or_else(|reason| panic!("{name}: {reason}"));
        assert_ne!(other, unchanged, "{name}");
    });
}

// ----------------------------------------------------------------------------- OA-57, whatever a library accepts

/// `SEQUENCE { INTEGER r, INTEGER s }` with the two integers' contents as given, however wrong.
fn der(r: &[u8], s: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    for value in [r, s] {
        body.push(0x02);
        body.push(u8::try_from(value.len()).expect("short"));
        body.extend_from_slice(value);
    }
    let mut out = vec![0x30, u8::try_from(body.len()).expect("short")];
    out.extend_from_slice(&body);
    out
}

/// An integer's shortest contents: no leading zero byte but the one that keeps the sign bit clear.
fn minimal(value: &[u8; 32]) -> Vec<u8> {
    let significant: Vec<u8> = value.iter().copied().skip_while(|byte| *byte == 0).collect();
    if significant.first().is_none_or(|first| first & 0x80 != 0) {
        [&[0][..], &significant].concat()
    } else {
        significant
    }
}

/// P-256's group order.
const ORDER: [u8; 32] = [
    0xff, 0xff, 0xff, 0xff, 0x00, 0x00, 0x00, 0x00, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xbc, 0xe6, 0xfa,
    0xad, 0xa7, 0x17, 0x9e, 0x84, 0xf3, 0xb9, 0xca, 0xc2, 0xfc, 0x63, 0x25, 0x51,
];

/// `a - b` for big-endian numbers of one length, with `a >= b`.
fn minus(a: &[u8], b: &[u8]) -> Vec<u8> {
    let mut out = vec![0; a.len()];
    let mut borrow = 0i16;
    for at in (0..a.len()).rev() {
        let difference = i16::from(a[at]) - i16::from(b[at]) - borrow;
        borrow = i16::from(difference < 0);
        out[at] = u8::try_from(difference.rem_euclid(256)).expect("a byte");
    }
    assert_eq!(borrow, 0, "a is not below b");
    out
}

/// `a + b` for big-endian numbers of one length, or `None` when the sum needs another byte.
fn plus(a: &[u8], b: &[u8]) -> Option<Vec<u8>> {
    let mut out = vec![0; a.len()];
    let mut carry = 0u16;
    for at in (0..a.len()).rev() {
        let sum = u16::from(a[at]) + u16::from(b[at]) + carry;
        carry = sum >> 8;
        out[at] = u8::try_from(sum & 0xff).expect("a byte");
    }
    (carry == 0).then_some(out)
}

#[test]
fn oa_57_an_es256_signature_is_strict_der_with_both_integers_in_range() {
    let world = world();
    for name in ["assert_es256_sign_in", "assert_es256_high_s", "assert_es256_low_s", "confirm_es256"] {
        let held = Held::of(case(name));
        let recorded = held.judge(&world).unwrap_or_else(|reason| panic!("{name}: {reason}"));
        let good = held.member("signature");
        let signature = EcdsaSignature::read(&good).expect("an accepted signature is strict DER");
        let (r, s) = (minimal(signature.r()), minimal(signature.s()));
        assert_eq!(der(&r, &s), good, "{name}: the test's own DER is the signature's");
        let refused = |what: &str, signature: &[u8]| {
            let got = held.clone().with_member("signature", signature).judge(&world);
            assert_eq!(got, Err(Reason::Signature), "{name}: {what}");
        };

        // The 64 raw bytes that COSE itself uses.
        refused("raw", &[&signature.r()[..], &signature.s()[..]].concat());
        // An integer that is not minimal: a zero byte in front of each in turn, and of both.
        let padded = |value: &[u8]| [&[0][..], value].concat();
        refused("r with a zero byte in front", &der(&padded(&r), &s));
        refused("s with a zero byte in front", &der(&r, &padded(&s)));
        refused("both with a zero byte in front", &der(&padded(&r), &padded(&s)));
        // The 32 bytes of each with the sign bit left as it falls: a negative number when it is set, and
        // not minimal when the value is short.
        if signature.r()[0] & 0x80 != 0 {
            refused("r read as negative", &der(signature.r(), &s));
        }
        if signature.s()[0] & 0x80 != 0 {
            refused("s read as negative", &der(&r, signature.s()));
        }
        // Bytes after the signature: after the sequence, and inside it.
        refused("a byte after the sequence", &[&good[..], &[0]].concat());
        let mut inside = [&good[..], &[0]].concat();
        inside[1] += 1;
        refused("a byte inside the sequence, after s", &inside);
        // The sequence's length in the long form, and a length that is not the body's.
        refused("the long form", &[&[0x30, 0x81, good[1]][..], &good[2..]].concat());
        let mut short = good.clone();
        short[1] -= 1;
        refused("a length that is one short", &short);
        // r or s of zero, and of the group's order.
        let order = padded(&ORDER);
        refused("r of zero", &der(&[0], &s));
        refused("s of zero", &der(&r, &[0]));
        refused("r of nothing", &der(&[], &s));
        refused("r of n", &der(&order, &s));
        refused("s of n", &der(&r, &order));
        // r + n names the same number modulo n, and is refused where it fits in 32 bytes.
        if let Some(sum) = plus(signature.r(), &ORDER) {
            refused("r + n", &der(&minimal(&sum.try_into().expect("32 bytes")), &s));
        }
        // An empty signature and one byte.
        refused("the sequence's tag alone", &[0x30]);

        // Either of the two valid s values is accepted: n - s verifies as s does (OA-57).
        let other_s: [u8; 32] = minus(&ORDER, signature.s()).try_into().expect("32 bytes");
        let other = held.clone().with_member("signature", &der(&r, &minimal(&other_s)));
        assert_eq!(other.judge(&world), Ok(recorded), "{name}: n - s");
    }
}

/// The SHA-256 `DigestInfo` without its `NULL` parameters: two bytes shorter, and wrong (OA-57).
const DIGEST_INFO_WITHOUT_NULL: [u8; 17] =
    [0x30, 0x2f, 0x30, 0x0b, 0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01, 0x04, 0x20];

/// The private key of the fixtures' `rs256_3482`, which is the product of two Mersenne primes (exponents
/// 1279 and 2203): test material with factors anyone can name, as the fixtures' README says.
fn rs256_3482() -> rsa::PrivateKey {
    // Every number at one width, wider than the modulus, so that no product wraps.
    const WIDTH: u32 = 4096;
    let number = |bytes: &[u8]| rsa::BoxedUint::from_be_slice(bytes, WIDTH).expect("fits 4,096 bits");
    let mersenne = |exponent: usize| {
        let mut bytes = vec![0xff; exponent.div_ceil(8)];
        bytes[0] = 0xff >> (bytes.len() * 8 - exponent);
        number(&bytes)
    };
    let (p, q, one, e) = (mersenne(1279), mersenne(2203), number(&[1]), number(&[1, 0, 1]));
    let n = p.wrapping_mul(&q);
    // The private exponent: the inverse of e modulo (p - 1)(q - 1).
    let phi = p.wrapping_sub(&one).wrapping_mul(q.wrapping_sub(&one));
    let d = e.invert_mod(&phi.to_nz().into_option().expect("not zero")).into_option().expect("e has an inverse");
    // The two primes are of unequal size, which the library takes only when it is told so.
    rsa::PrivateKey::from_components_with_wide_primes(n, rsa::BoxedUint::from(65_537_u64), d, vec![p, q])
        .expect("two primes make a key")
}

#[test]
fn oa_57_an_rs256_signature_is_as_long_as_the_modulus_below_it_and_opens_to_the_whole_encoded_message() {
    let world = world();
    for name in ["assert_rs256_sign_in", "assert_rs256_3482_bit_key", "confirm_rs256"] {
        let held = Held::of(case(name));
        assert!(held.judge(&world).is_ok(), "{name}");
        let good = held.member("signature");
        let stored = match &held.ceremony.as_ref().expect("a ceremony").carries {
            CeremonyCarries::Candidate(candidate) => candidate.public_key.clone(),
            _ => held.passkeys[0].public_key.clone(),
        };
        let Ok(CoseKey::Rs256 { n }) = CoseKey::read(&stored) else { panic!("{name}: an RS256 key") };
        assert_eq!(good.len(), n.len(), "{name}");
        let refused = |what: &str, signature: &[u8]| {
            let got = held.clone().with_member("signature", signature).judge(&world);
            assert_eq!(got, Err(Reason::Signature), "{name}: {what}");
        };
        // Longer and shorter than the modulus: the same number with a zero byte in front, which a verifier
        // that reads a number would accept, and the signature without its first or its last byte.
        refused("a zero byte in front", &[&[0][..], &good].concat());
        refused("without its first byte", &good[1..]);
        refused("without its last byte", &good[..good.len() - 1]);
        // Not below the modulus: the modulus, the largest number of its length, and the signature plus the
        // modulus, which is the same number modulo n, where that fits the length.
        refused("the modulus", &n);
        refused("all ones", &vec![0xff; n.len()]);
        if let Some(sum) = plus(&good, &n) {
            refused("the signature plus the modulus", &sum);
        } else {
            assert_ne!(name, "assert_rs256_3482_bit_key", "a 3,482-bit modulus leaves room in 436 bytes");
        }
        refused("zero", &vec![0; n.len()]);
    }

    // Signatures this test makes itself, with the fixtures' own 3,482-bit key, over what the accepted
    // assertion signs. Each opens, under the public key, to an encoded message that is wrong in one way.
    let held = Held::of(case("assert_rs256_3482_bit_key"));
    let key = rs256_3482();
    let hash = sha256(&signed_bytes(&held.member("authenticatorData"), &held.member("clientDataJSON")));
    let judge = |signature: &[u8]| held.clone().with_member("signature", signature).judge(&world).map(|_| ());
    // What follows `00 01 FF … FF 00`, signed as it is given.
    let sign =
        |after_the_padding: &[u8]| key.sign(rsa::Pkcs1v15Sign::new_unprefixed(), after_the_padding).expect("signs");
    // The right encoded message is the fixture's own signature, so the test's key is the fixture's key and
    // its signing is RSASSA-PKCS1-v1_5.
    let right = sign(&[&SHA256_DIGEST_INFO[..], &hash].concat());
    assert_eq!(right, held.member("signature"));
    assert_eq!(judge(&right), Ok(()));
    let size = right.len();

    // A `DigestInfo` without `NULL`.
    assert_eq!(judge(&sign(&[&DIGEST_INFO_WITHOUT_NULL[..], &hash].concat())), Err(Reason::Signature));
    // Short padding, with bytes after the hash that fill the rest: eight bytes of FF, the right
    // `DigestInfo`, the right hash, and then anything.
    let filler = vec![0xa5; size - 3 - 8 - SHA256_DIGEST_INFO.len() - hash.len()];
    assert_eq!(judge(&sign(&[&SHA256_DIGEST_INFO[..], &hash, &filler].concat())), Err(Reason::Signature));
    // One byte after the hash, and one byte before the `DigestInfo`.
    assert_eq!(judge(&sign(&[&SHA256_DIGEST_INFO[..], &hash, &[0]].concat())), Err(Reason::Signature));
    assert_eq!(judge(&sign(&[&[0][..], &SHA256_DIGEST_INFO, &hash].concat())), Err(Reason::Signature));
    // The hash with no `DigestInfo` at all, the hash of other data, and a `DigestInfo` that names SHA-1.
    assert_eq!(judge(&sign(&hash)), Err(Reason::Signature));
    assert_eq!(judge(&sign(&[&SHA256_DIGEST_INFO[..], &sha256(b"other data")].concat())), Err(Reason::Signature));
    let sha1 = [0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b, 0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14];
    assert_eq!(judge(&sign(&[&sha1[..], &hash[..20]].concat())), Err(Reason::Signature));
}

// ---------------------------------------------------------------------------------------------- OA-56 and OA-42

#[test]
fn oa_56_a_stored_key_that_registration_refuses_is_refused_at_use_and_never_panics() {
    let world = world();
    let good = Held::of(case("assert_es256_sign_in"));
    let with_key = |key: &[u8]| {
        let mut held = good.clone();
        held.passkeys[0].public_key = key.to_vec();
        held.judge(&world)
    };

    // Every key the fixtures refuse at registration, taken from where it sits in the authenticator data
    // (after 37 bytes, the AAGUID, and the credential id with its length) and stored as it is.
    let mut tried = BTreeMap::new();
    for case in cases() {
        let expect = text(case, "expect");
        if text(case, "ceremony") != "registration" || !matches!(expect, "key" | "algorithm") {
            continue;
        }
        let name = text(case, "name");
        let object = Held::of(case).member("attestationObject");
        let data = AttestationObject::read(&object).expect("the object is whole").authenticator_data().to_vec();
        let id_length = usize::from(u16::from_be_bytes([data[53], data[54]]));
        let key = &data[55 + id_length..];
        assert_eq!(with_key(key), Err(reason(expect)), "{name}");
        *tried.entry(expect).or_insert(0) += 1;
    }
    assert_eq!(tried, BTreeMap::from([("algorithm", 5), ("key", 19)]));

    // The two the fixtures store, and bytes that are no key at all.
    assert_eq!(Held::of(case("assert_stored_key_eddsa")).judge(&world), Err(Reason::Algorithm));
    assert_eq!(Held::of(case("assert_stored_key_not_cbor")).judge(&world), Err(Reason::Key));
    for key in [&[][..], &[0x00], &[0xff; 1024], &[0xa0], &[0xa5, 0x01], &[0xbf, 0xff]] {
        assert_eq!(with_key(key), Err(Reason::Key), "{} bytes", key.len());
    }
    // An RS256 key where an ES256 one signed, and the other ES256 key: the key is read, and the signature
    // is not its.
    let rs256 = Held::of(case("assert_rs256_sign_in")).passkeys[0].public_key.clone();
    assert_eq!(with_key(&rs256), Err(Reason::Signature));
    let other = cases()
        .iter()
        .flat_map(|case| Held::of(case).passkeys)
        .map(|passkey| passkey.public_key)
        .find(|key| matches!(CoseKey::read(key), Ok(CoseKey::Es256 { .. })) && *key != good.passkeys[0].public_key)
        .expect("the fixtures have two ES256 keys");
    assert_eq!(with_key(&other), Err(Reason::Signature));
}

#[test]
fn oa_42_the_decoy_spends_one_verification_and_gives_nothing_back() {
    let decoy = Decoy::new(&[1; 32]);
    let before = verifications();
    let () = decoy.spend();
    assert_eq!(verifications() - before, 1);
    // Any 32 bytes make one, all zeros and all ones included.
    for seed in [[0; 32], [0xff; 32]] {
        let before = verifications();
        Decoy::new(&seed).spend();
        assert_eq!(verifications() - before, 1);
    }
    // Every assertion of the fixtures costs exactly one verification, whatever ends it: `Held::judge`
    // asserts it for each of the 207 cases and for every changed copy in this file.
}

#[test]
fn pr_144_no_debug_output_shows_a_key_a_credential_or_a_signature() {
    let world = world();
    let assertion = Held::of(case("confirm_es256"));
    let Ok(Recorded::Assertion { credential_id, .. }) = assertion.judge(&world) else { panic!("accepted") };
    let check = AssertionCheck {
        relying_party: &world.relying_party,
        now_ms: assertion.now_ms,
        setup: assertion.setup,
        ceremony: assertion.ceremony.as_ref(),
        whose: Asserting::Confirming {
            operator: PasskeyOperator {
                id: &assertion.route_operator.as_ref().expect("an operator").0,
                disabled: false,
            },
            room: PasskeyRoom { credential_id_taken: false, passkeys: 0, limit: LIMIT },
        },
        decoy: &world.decoy,
    };
    let verified = verify_assertion(&check, &assertion.credential()).expect("accepted");
    let shown = format!("{verified:?} {check:?}");
    assert!(shown.starts_with("VerifiedAssertion { operator: Id("), "{shown}");
    assert!(shown.contains(&format!("credential_id_len: {}", credential_id.len())), "{shown}");
    assert!(shown.contains("confirms_a_candidate: true") && shown.contains("decoy: Decoy"), "{shown}");
    for secret in [b64_encode(&credential_id), ownrmm_proto::encoding::hex_encode(&credential_id)] {
        assert!(!shown.contains(&secret), "{shown}");
    }

    let registration = Held::of(case("register_es256_packed_self"));
    let check = RegistrationCheck {
        relying_party: &world.relying_party,
        now_ms: registration.now_ms,
        setup: None,
        ceremony: registration.ceremony.as_ref(),
        operator: &registration.route_operator.as_ref().expect("an operator").0,
        room: PasskeyRoom { credential_id_taken: false, passkeys: 0, limit: LIMIT },
    };
    let verified = verify_registration(&check, &registration.credential()).expect("accepted");
    let shown = format!("{verified:?}");
    assert!(shown.contains("public_key_len: 77, algorithm: Es256"), "{shown}");
    let candidate = verified.candidate(String::new());
    for secret in [b64_encode(&candidate.public_key), b64_encode(&candidate.credential_id)] {
        assert!(!shown.contains(&secret), "{shown}");
    }
}
