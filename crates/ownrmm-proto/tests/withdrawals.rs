//! What an operator takes back, on its way to the PCs (`SI-100` to `SI-104`; `MT-176`, `MT-177`). The verdicts on single
//! withdrawals are in `intent.rs`.
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::*;
use ownrmm_proto::sign::{Envelope, KeyFamily, Purpose, SigningKey};
use serde_json::Value as Json;

const VECTORS: &str = include_str!("../fixtures/intent/vectors.json");
const NOW: u64 = 1_800_000_000_000;
const DAY: u64 = 24 * 60 * 60 * 1000;

fn operator(byte: u8) -> SigningKey {
    SigningKey::from_seed(KeyFamily::Operator, &[byte; 32])
}

fn id(number: u16) -> Id {
    let mut bytes = [7; 16];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    Id::from_bytes(bytes)
}

/// Takes back what was signed for the PC with this number.
fn once(number: u16) -> Withdrawal {
    Withdrawal {
        tenant_id: id(9_000),
        device_id: Some(id(number)),
        every_pc: None,
        signed_ms: NOW,
        withdrawn: TakenBack::Once(Withdrawn {
            statement_id: id(number + 1_000),
            signed_ms: NOW - DAY,
            expires_ms: NOW + DAY,
        }),
    }
}

fn rule(number: u16) -> Withdrawal {
    let withdrawn = TakenBack::Rule(WithdrawnRule { rule_id: id(number), signed_ms: NOW - DAY });
    Withdrawal { device_id: None, every_pc: Some(true), withdrawn, ..once(1) }
}

fn signed(withdrawal: &Withdrawal, by: u8) -> SignedWithdrawal {
    SignedWithdrawal::read(withdrawal.sign(&operator(by)).expect("a withdrawal")).expect("reads")
}

#[test]
fn si_100_only_a_rule_is_taken_back_on_every_pc() {
    assert!(rule(1).sign(&operator(1)).is_ok());
    assert!(Withdrawal { device_id: Some(id(1)), every_pc: None, ..rule(1) }.sign(&operator(1)).is_ok());
    for bad in [
        Withdrawal { every_pc: Some(false), ..rule(1) },
        Withdrawal { every_pc: None, ..rule(1) },
        Withdrawal { device_id: Some(id(1)), ..rule(1) },
        Withdrawal { device_id: None, every_pc: Some(true), ..once(1) },
    ] {
        assert!(bad.sign(&operator(1)).is_err(), "{bad:?}");
    }
}

#[test]
fn si_103_a_file_of_withdrawals_is_one_act_and_reads_as_it_was_written() {
    let file = WithdrawalsFile::new((1..=3).map(|number| signed(&once(number), 1)).collect()).expect("one act");
    let text = file.to_text().expect("a text");
    assert_eq!(WithdrawalsFile::parse(&text), Ok(file.clone()));
    assert_eq!(WithdrawalsFile::parse(&format!("{text}\r\n")), Ok(file.clone()));
    assert_eq!((file.signed_ms(), file.key_id()), (NOW, operator(1).public_key().key_id().as_str()));
    assert!(file.withdrawals().iter().all(|one| one.is_signed_by(&operator(1).public_key())));
    assert!(!file.withdrawals().iter().any(|one| one.is_signed_by(&operator(2).public_key())));

    for (what, other, by) in [
        ("another tenant", Withdrawal { tenant_id: id(1), ..once(2) }, 1),
        ("another time", Withdrawal { signed_ms: NOW + 1, ..once(2) }, 1),
        ("the same again", once(1), 1),
        ("another signer", once(2), 2),
    ] {
        assert!(WithdrawalsFile::new(vec![signed(&once(1), 1), signed(&other, by)]).is_err(), "{what}");
    }
    assert!(WithdrawalsFile::new(vec![signed(&rule(1), 1), signed(&rule(2), 1)]).is_ok(), "two rules");
    assert!(WithdrawalsFile::new(Vec::new()).is_err(), "none");
    let for_one = Withdrawal { device_id: Some(id(1)), every_pc: None, ..rule(1) };
    assert!(WithdrawalsFile::new(vec![signed(&for_one, 1)]).is_err(), "a rule for one PC would leave the others");

    let other = text.replace(&id(9_000).to_string(), &id(1).to_string());
    assert_eq!(WithdrawalsFile::parse(&other), Err(Refusal::WrongTenant));
    assert_eq!(WithdrawalsFile::parse(&text.replace("\"format\":1", "\"format\":2")), Err(Refusal::Unsupported));
    for bad in ["", "{}", &text.replacen('{', "{\"more\":1,", 1)] {
        assert!(WithdrawalsFile::parse(bad).is_err(), "{bad}");
    }
    // A trust change or a script in it is no withdrawal.
    let vectors: Json = serde_json::from_str(VECTORS).expect("JSON");
    let script: Envelope = serde_json::from_value(vectors["cases"][0]["envelope"].clone()).expect("an envelope");
    assert_eq!(SignedWithdrawal::read(script), Err(Refusal::Malformed));
}

#[test]
fn si_103_the_largest_act_fits_the_file_and_one_more_does_not() {
    let most = WithdrawalsFile::new((1..=500).map(|number| signed(&once(number), 1)).collect()).expect("500");
    assert!(most.to_text().is_ok_and(|text| WithdrawalsFile::parse(&text).is_ok()));
    assert!(WithdrawalsFile::new((1..=501).map(|number| signed(&once(number), 1)).collect()).is_err());
}

/// The statement, the rule, the list and its anchor of the vectors.
fn vectors() -> (Vec<Envelope>, KeyList, Envelope) {
    let vectors: Json = serde_json::from_str(VECTORS).expect("JSON");
    let of = |check: &str, name: &str| -> Envelope {
        let cases = vectors["cases"].as_array().expect("cases");
        let case = cases.iter().find(|case| case["check"] == check && case["name"] == name).expect(name);
        serde_json::from_value(case["envelope"].clone()).expect("an envelope")
    };
    let anchor = TrustAnchor::parse(vectors["trust_line"].as_str().expect("a line")).expect("an anchor");
    let list: Envelope = serde_json::from_value(vectors["pc"]["list"].clone()).expect("a list");
    let keys = KeyList::read(&list, &anchor).expect("a list");
    (vec![of("script", "what was signed"), of("withdrawal", "a withdrawal")], keys, list)
}

fn vectors_hostname() -> String {
    let vectors: Json = serde_json::from_str(VECTORS).expect("JSON");
    vectors["statement"]["target"]["hostname"].as_str().expect("a name").to_owned()
}

#[test]
fn si_101_a_statement_is_read_only_when_a_key_on_the_list_signed_it() {
    let (envelopes, keys, _) = vectors();
    let (statement, signer) = keys.statement(&envelopes[0]).expect("a statement");
    assert_eq!(signer, "Alice");
    let SignedStatement::Once(once) = statement else { panic!("a run") };
    assert_eq!(once.target.hostname, vectors_hostname());

    // The same statement by somebody else, also under a name that is on the list, for another tenant, and what is none.
    let mallory = SigningKey::from_seed(KeyFamily::Operator, &[99; 32]);
    let stranger = once.sign(&mallory).expect("signs");
    assert_eq!(keys.statement(&stranger), Err(Refusal::UnknownSigner));
    let claimed = Envelope { key_id: envelopes[0].key_id.clone(), ..stranger };
    assert_eq!(keys.statement(&claimed), Err(Refusal::BadSignature));
    assert_eq!(keys.statement(&envelopes[1]), Err(Refusal::Malformed));
    let seed = ownrmm_proto::encoding::Sha256Hex::of(b"ownrmm test key, protects nothing: operator Alice");
    let alice = SigningKey::from_seed(KeyFamily::Operator, &seed.0);
    let elsewhere = ScriptStatement { tenant_id: id(1), ..once }.sign(&alice).expect("signs");
    assert_eq!(keys.statement(&elsewhere), Err(Refusal::WrongTenant));
}

#[test]
fn si_101_the_file_of_statements_reads_as_it_was_written_and_is_bounded() {
    let (envelopes, _, key_list) = vectors();
    let one = OfferedStatement { statement: envelopes[0].clone(), called: "Clean up".to_owned() };
    let file = StatementsFile { format: 1, tenant_id: id(1), made_ms: NOW, key_list, statements: vec![one.clone()] };
    let text = file.to_text().expect("a text");
    assert_eq!(StatementsFile::parse(&text), Ok(file.clone()));
    assert_eq!(StatementsFile::parse(&text.replacen("\"format\":1", "\"format\":2", 1)), Err(Refusal::Unsupported));
    assert!(StatementsFile::parse(&text.replacen('{', "{\"more\":1,", 1)).is_err());
    let with =
        |statements| StatementsFile { statements, ..file.clone() }.to_text().map(|text| StatementsFile::parse(&text));
    assert!(
        with(vec![OfferedStatement { called: "x".repeat(CALLED_BYTES + 1), ..one.clone() }]).expect("a text").is_err()
    );
    assert!(with(Vec::new()).expect("a text").is_ok());
    // Two thousand of this size fit, and one more is refused also where it would fit.
    assert!(with(vec![one.clone(); STATEMENTS]).expect("a text").is_ok());
    assert!(with(vec![one; STATEMENTS + 1]).expect("a text").is_err());
}

/// The fuzz target's first inputs.
#[test]
fn si_103_the_fuzz_seeds_go_through_the_readers() {
    let every = include_bytes!("../fuzz/seeds/intent-withdrawal-every-pc.json");
    let withdrawals = include_bytes!("../fuzz/seeds/intent-withdrawals-file.json");
    let statements = include_bytes!("../fuzz/seeds/intent-statements-file.json");
    assert!(std::str::from_utf8(withdrawals).is_ok_and(|text| WithdrawalsFile::parse(text).is_ok()));
    assert!(std::str::from_utf8(statements).is_ok_and(|text| StatementsFile::parse(text).is_ok()));
    for seed in [&every[..], withdrawals, statements] {
        ownrmm_proto::fuzz::decode_everything(seed);
    }
}

#[test]
#[ignore = "prints the three fuzz seeds"]
fn print_the_seeds() {
    let payload = rule(1).sign(&operator(1)).expect("signs");
    let payload = payload.unverified_payload(Purpose::Withdrawal).expect("a payload").to_vec();
    println!("SEED {}", String::from_utf8(payload).expect("text"));
    let file = WithdrawalsFile::new(vec![signed(&once(1), 1), signed(&once(2), 1)]).expect("one act");
    println!("SEED {}", file.to_text().expect("a file"));
    let (envelopes, _, key_list) = vectors();
    let one = OfferedStatement { statement: envelopes[0].clone(), called: "Clean up".to_owned() };
    let file = StatementsFile { format: 1, tenant_id: id(1), made_ms: NOW, key_list, statements: vec![one] };
    println!("SEED {}", file.to_text().expect("a file"));
}
