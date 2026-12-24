//! What an operator signs and how a PC checks it (`docs/spec/signed-intent.md`, `SI-n`).
//!
//! The vectors in `fixtures/intent/vectors.json` were written by `make.mjs`, which shares no code with this crate.
#![expect(clippy::expect_used, reason = "helpers build fixed, valid values")]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::encoding::{Bytes, FixedBytes, Id, Sha256Hex};
use ownrmm_proto::intent::protection::{EXCEPTION_ITEMS, EXCEPTIONS_BYTES, in_order};
use ownrmm_proto::intent::*;
use ownrmm_proto::job::{AgentJobState, FullOffer, Interpreter, Script};
use ownrmm_proto::json;
use ownrmm_proto::limits::FRAME_BYTES_TO_AGENT;
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey, Purpose, SigningKey};
use proptest::prelude::*;
use serde::Deserialize;
use serde_json::Value as Json;

const VECTORS: &str = include_str!("../fixtures/intent/vectors.json");
const MINUTE: u64 = 60_000;
const DAY: u64 = 24 * 60 * MINUTE;

#[derive(Deserialize)]
struct Seeds {
    root: Sha256Hex,
    other_root: Sha256Hex,
    alice: Sha256Hex,
}

#[derive(Deserialize)]
struct PcWire {
    device_id: Id,
    device_key: FixedBytes<32>,
    hostname: Option<String>,
    list: Option<Envelope>,
    signed_floor_ms: u64,
    server_ms: Option<u64>,
    wall_ms: u64,
    mark_ms: u64,
}

#[derive(Deserialize)]
struct OfferWire {
    job_id: Id,
    created_ms: u64,
    expires_ms: u64,
    timeout_s: u32,
    output_cap_bytes: u64,
    script: Script,
}

/// A PC as the vectors describe it, which owns what [`Pc`] borrows.
struct Machine {
    anchor: TrustAnchor,
    keys: Option<KeyList>,
    ledger: Ledger,
    clocks: Clocks,
    device_id: Id,
    device_key: PublicKey,
    hostname: Option<String>,
}

impl Machine {
    /// The PC of the vectors, with some members changed.
    fn new(vectors: &Json, change: Option<&Json>) -> Self {
        let mut pc = vectors["pc"].clone();
        if let Some(Json::Object(change)) = change {
            pc.as_object_mut().expect("an object").extend(change.clone());
        }
        let pc: PcWire = from(&pc);
        let anchor = TrustAnchor::parse(vectors["trust_line"].as_str().expect("text")).expect("a trust line");
        let mut ledger = Ledger::default();
        if let Some(joined_ms) = pc.mark_ms.checked_sub(20 * MINUTE) {
            ledger.join_at(joined_ms);
        }
        assert_eq!(ledger.mark_ms(), pc.mark_ms, "SI-5: 20 minutes ahead of the wall clock");
        Self {
            keys: pc.list.map(|list| KeyList::read(&list, &anchor).expect("the vectors' list")),
            anchor,
            ledger,
            clocks: Clocks { signed_floor_ms: pc.signed_floor_ms, server_ms: pc.server_ms, wall_ms: pc.wall_ms },
            device_id: pc.device_id,
            device_key: PublicKey::from_bytes(KeyFamily::Device, &pc.device_key.0).expect("a key"),
            hostname: pc.hostname,
        }
    }

    fn pc(&self) -> Pc<'_> {
        Pc {
            anchor: &self.anchor,
            keys: self.keys.as_ref(),
            ledger: &self.ledger,
            clocks: self.clocks,
            device_id: &self.device_id,
            device_key: &self.device_key,
            hostname: self.hostname.as_deref(),
            on_probation: false,
        }
    }
}

fn from<T: serde::de::DeserializeOwned>(value: &Json) -> T {
    serde_json::from_value(value.clone()).expect("the vectors hold valid values")
}

fn vectors() -> Json {
    serde_json::from_str(VECTORS).expect("vectors.json is JSON")
}

fn offer(value: &Json) -> FullOffer {
    let OfferWire { job_id, created_ms, expires_ms, timeout_s, output_cap_bytes, script } = from(value);
    FullOffer { job_id, created_ms, expires_ms, timeout_s, output_cap_bytes, script }
}

fn key(family: KeyFamily, seed: Sha256Hex) -> SigningKey {
    SigningKey::from_seed(family, &seed.0)
}

fn alice(vectors: &Json) -> SigningKey {
    key(KeyFamily::Operator, from::<Seeds>(&vectors["seeds"]).alice)
}

fn root(vectors: &Json) -> SigningKey {
    key(KeyFamily::TenantRoot, from::<Seeds>(&vectors["seeds"]).root)
}

/// The statement of the vectors, built by this crate from the offer, as the signing tool would.
fn statement(vectors: &Json) -> ScriptStatement {
    let offer = offer(&vectors["offer"]);
    let salt: SecretSalt = from(&vectors["salt"]);
    ScriptStatement {
        tenant_id: from(&vectors["statement"]["tenant_id"]),
        target: from(&vectors["statement"]["target"]),
        statement_id: offer.job_id.clone(),
        signed_ms: from(&vectors["statement"]["signed_ms"]),
        expires_ms: offer.expires_ms,
        action: Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, Some(&salt)).expect("an action"),
    }
}

fn answer(refusal: Refusal) -> String {
    refusal.detail().map_or_else(|| refusal.reason().to_owned(), |detail| format!("{}:{detail}", refusal.reason()))
}

/// Everything a script's check needs, for the vectors' own script.
struct Run {
    machine: Machine,
    offer: FullOffer,
    envelope: Envelope,
    salt: SecretSalt,
}

impl Run {
    fn new() -> Self {
        let vectors = vectors();
        Self {
            machine: Machine::new(&vectors, None),
            offer: offer(&vectors["offer"]),
            envelope: statement(&vectors).sign(&alice(&vectors)).expect("signs"),
            salt: from(&vectors["salt"]),
        }
    }

    fn asked(&self) -> Asked<'_> {
        Asked { offer: &self.offer, statement: Some(&self.envelope), salt: Some(&self.salt), accepted: None }
    }

    fn check(&self) -> Result<Authorized, Refusal> {
        check_script(&self.asked(), &self.machine.pc())
    }

    fn check_again(&self, started: &Started) -> Result<MayStart, Refusal> {
        check_start(&self.asked(), &self.machine.pc(), started)
    }
}

#[test]
fn si_30_every_vector_gets_the_answer_that_the_other_implementation_wrote() {
    let vectors = vectors();
    let mut answers: BTreeMap<String, usize> = BTreeMap::new();
    for case in vectors["cases"].as_array().expect("cases") {
        let name = format!("{}: {}", case["check"], case["name"]);
        let machine = Machine::new(&vectors, case.get("pc"));
        let envelope: Option<Envelope> = from(&case["envelope"]);
        let got = match case["check"].as_str().expect("text") {
            "script" => {
                let offer = offer(case.get("offer").unwrap_or(&vectors["offer"]));
                let salt: Option<SecretSalt> = from(case.get("salt").unwrap_or(&vectors["salt"]));
                let asked = Asked { offer: &offer, statement: envelope.as_ref(), salt: salt.as_ref(), accepted: None };
                check_script(&asked, &machine.pc()).map(|_| "ok")
            }
            "key_list" => {
                let held: Option<Envelope> = from(&case["held"]);
                let held = held.map(|held| KeyList::read(&held, &machine.anchor).expect("a list"));
                let envelope = envelope.expect("an envelope");
                KeyList::accept(&envelope, &machine.anchor, held.as_ref(), &machine.clocks)
                    .map(|list| if list.is_some() { "ok" } else { "same" })
            }
            "withdrawal" => check_withdrawal(&envelope.expect("an envelope"), &machine.pc()).map(|_| "ok"),
            "trust_change" => {
                let highest = case["highest_serial"].as_u64().expect("a number");
                check_trust_change(&envelope.expect("an envelope"), &machine.pc(), highest).map(|_| "ok")
            }
            "exceptions" => {
                let newest: Option<Envelope> = from(&case["newest"]);
                let first = Machine::new(&vectors, None);
                let newest = newest.map(|list| check_tenant_exceptions(&list, &first.pc(), None).expect("a list").1);
                check_tenant_exceptions(&envelope.expect("an envelope"), &machine.pc(), newest.as_ref()).map(|_| "ok")
            }
            "pc_statement" => {
                let asked = &case["asked"];
                match asked["do"].as_str().expect("text") {
                    "exceptions" => check_pc_exceptions(&envelope.expect("an envelope"), &machine.pc()),
                    "remove" => check_removal(envelope.as_ref(), &from(&asked["request_id"]), &machine.pc()),
                    "restart" => {
                        let asked = RestartAsked {
                            job_id: &from(&asked["job_id"]),
                            expires_ms: from(&asked["expires_ms"]),
                            away_sessions: from(&asked["away_sessions"]),
                        };
                        check_restart(envelope.as_ref(), &asked, &machine.pc())
                    }
                    other => panic!("nothing to do: {other}"),
                }
                .map(|_| "ok")
            }
            other => panic!("no such check: {other}"),
        };
        let got = got.map_or_else(answer, str::to_owned);
        assert_eq!(got, case["expect"].as_str().expect("text"), "{name}");
        *answers.entry(got).or_default() += 1;
    }
    assert_eq!(answers.values().sum::<usize>(), 303);
    // Every reason that does not need a used statement, and every bound member, is among them.
    let reasons: BTreeSet<&str> = answers.keys().map(|answer| answer.split(':').next().unwrap_or(answer)).collect();
    for reason in [
        "no_key_list",
        "no_time",
        "key_list_expired",
        "unsigned",
        "malformed",
        "unknown_signer",
        "bad_signature",
        "unsupported",
        "wrong_tenant",
        "wrong_device",
        "wrong_hostname",
        "signed_in_future",
        "expired",
        "too_old",
        "mismatch",
        "stale_serial",
        "outside_times",
        "not_yet",
        "clocks_differ",
    ] {
        assert!(reasons.contains(reason), "no vector is refused as {reason}");
    }
    for member in [
        "job_id",
        "expires_ms",
        "interpreter",
        "body",
        "args",
        "env",
        "secret_env",
        "stdin",
        "timeout_s",
        "output_cap_bytes",
        "kind",
        "request_id",
        "away_sessions",
    ] {
        assert!(answers.contains_key(&format!("mismatch:{member}")), "no vector changes {member} alone");
    }
}

#[test]
fn si_20_this_crate_writes_and_signs_the_same_bytes_as_the_other_implementation() {
    let vectors = vectors();
    let (root, alice) = (root(&vectors), alice(&vectors));
    let case = |check: &str, name: &str| -> Envelope {
        let cases = vectors["cases"].as_array().expect("cases");
        let case = cases.iter().find(|case| case["check"] == check && case["name"] == name).expect("the case");
        from(&case["envelope"])
    };
    assert_eq!(statement(&vectors).sign(&alice).expect("signs"), case("script", "what was signed"));

    let taken_back = Withdrawal {
        tenant_id: from(&vectors["withdrawal"]["tenant_id"]),
        device_id: Some(from(&vectors["withdrawal"]["device_id"])),
        every_pc: None,
        signed_ms: from(&vectors["withdrawal"]["signed_ms"]),
        withdrawn: TakenBack::Once(Withdrawn::from(&statement(&vectors))),
    };
    assert_eq!(taken_back.sign(&alice).expect("signs"), case("withdrawal", "a withdrawal"));

    let mut change = TrustChange {
        tenant_id: from(&vectors["leave"]["tenant_id"]),
        target: from(&vectors["leave"]["target"]),
        serial: 3,
        signed_ms: from(&vectors["leave"]["signed_ms"]),
        expires_ms: from(&vectors["leave"]["expires_ms"]),
        new_root: None,
    };
    assert_eq!(change.sign(&root).expect("signs"), case("trust_change", "leave"));
    assert_eq!(change.anchor_after(), None);
    let other = key(KeyFamily::TenantRoot, from::<Seeds>(&vectors["seeds"]).other_root);
    change.new_root = Some(NewRoot { root: other.public_key(), min_list_serial: 1 });
    assert_eq!(change.sign(&root).expect("signs"), case("trust_change", "another root key"));
    let after = TrustAnchor::new(change.tenant_id.clone(), other.public_key(), 1).expect("an anchor");
    assert_eq!(change.anchor_after(), Some(after));

    // The vectors' list holds an entry that this version cannot write, so a plain one goes through both ways.
    let draft = draft(&vectors, vec![KeyEntry::for_scripts(&alice.public_key(), "Alice")]);
    let machine = Machine::new(&vectors, None);
    let list = KeyList::read(&draft.sign(&root).expect("signs"), &machine.anchor).expect("a list");
    assert_eq!((list.serial(), list.signed_ms(), list.expires_ms()), (8, draft.signed_ms, draft.expires_ms));
}

fn draft(vectors: &Json, keys: Vec<KeyEntry>) -> KeyListDraft {
    KeyListDraft {
        tenant_id: from(&vectors["list"]["tenant_id"]),
        serial: 8,
        signed_ms: from(&vectors["list"]["signed_ms"]),
        expires_ms: from(&vectors["list"]["expires_ms"]),
        keys,
    }
}

#[test]
fn si_6_the_trust_line_reads_back_and_a_slip_is_caught() {
    let vectors = vectors();
    let line = vectors["trust_line"].as_str().expect("text");
    let anchor = TrustAnchor::parse(line).expect("a trust line");
    assert_eq!(anchor.to_string(), line);
    assert_eq!(anchor.root(), &root(&vectors).public_key());
    assert_eq!(anchor.min_list_serial(), 5);
    // Every single character changed to another, and the line cut or padded anywhere, is refused.
    for at in 0..line.len() {
        for other in ["0", "1", "a", "B", "-", "_", ".", " "] {
            let changed = format!("{}{other}{}", &line[..at], &line[at + 1..]);
            assert!(changed == line || TrustAnchor::parse(&changed).is_err(), "{changed}");
        }
        assert!(TrustAnchor::parse(&line[..at]).is_err());
    }
    for bad in [format!("{line}\n"), format!(" {line}"), format!("{line}.x"), line.to_uppercase()] {
        assert!(TrustAnchor::parse(&bad).is_err(), "{bad}");
    }
    // A right check does not make a second spelling of the serial right.
    let start = line.rsplit_once(".5.").expect("the serial").0;
    for serial in ["05", "+5", "0", "9007199254740992", ""] {
        let text = format!("{start}.{serial}");
        let check = Sha256Hex::of(text.as_bytes()).to_string();
        assert!(TrustAnchor::parse(&format!("{text}.{}", &check[..8])).is_err(), "{serial}");
    }
    let operator = alice(&vectors).public_key();
    assert!(TrustAnchor::new(anchor.tenant_id().clone(), operator, 1).is_err(), "an operator key is no root key");
}

#[test]
fn si_40_an_operators_key_is_handed_over_as_one_line_of_its_own_kind() {
    let vectors = vectors();
    let line = vectors["operator_line"].as_str().expect("text");
    let alice = alice(&vectors).public_key();
    assert_eq!(operator_key_line(&alice), line);
    assert_eq!(operator_key_from_line(line), Ok(alice));
    assert!(operator_key_from_line(&line.replace("operator", "trust")).is_err());
    assert!(operator_key_from_line(vectors["trust_line"].as_str().expect("text")).is_err());
    assert!(operator_key_from_line(&line[..line.len() - 1]).is_err());
}

#[test]
fn si_18_a_commitment_binds_the_salt_the_name_and_the_value_and_a_salt_never_shows_itself() {
    let salt = SecretSalt(FixedBytes([1; 32]));
    let commitment = salt.commit("PIN", "1234");
    assert_eq!(commitment, salt.commit("PIN", "1234"));
    assert_ne!(commitment, salt.commit("PIN", "1235"));
    assert_ne!(commitment, salt.commit("PIN2", "1234"), "the same value under two names does not show");
    assert_ne!(salt.commit("PIN", "2X"), salt.commit("PIN2", "X"), "the name ends where it ends");
    assert_ne!(commitment, SecretSalt(FixedBytes([2; 32])).commit("PIN", "1234"));
    assert_ne!(commitment, Sha256Hex::of(b"1234"));
    assert_eq!(format!("{salt:?}"), "SecretSalt(32 bytes)");

    // Neither the value, nor a hash of it alone, nor the salt is in what is signed.
    let run = Run::new();
    let payload = String::from_utf8(run.envelope.payload.0.clone()).expect("text");
    let salt = serde_json::to_string(&run.salt).expect("JSON");
    for hidden in ["1234", &Sha256Hex::of(b"1234").to_string(), salt.trim_matches('"')] {
        assert!(!payload.contains(hidden));
    }
}

#[test]
fn si_23_each_clock_can_only_refuse() {
    // Whatever two clocks say, one that has reached the end refuses. Reaching it means equality.
    let mut run = Run::new();
    let end = run.offer.expires_ms;
    let good = run.machine.clocks;
    for (over, clock) in [
        (Clocks { signed_floor_ms: end, ..good }, Clock::SignedFloor),
        (Clocks { server_ms: Some(end), ..good }, Clock::Server),
        (Clocks { wall_ms: end, ..good }, Clock::Wall),
    ] {
        run.machine.clocks = over;
        assert_eq!(run.check(), Err(Refusal::Expired(clock)));
    }
    // A floor and a wall clock far behind permit nothing that the server's time refuses, and the reverse.
    run.machine.clocks = Clocks { signed_floor_ms: 0, server_ms: Some(end + 1), wall_ms: good.wall_ms };
    assert_eq!(run.check(), Err(Refusal::Expired(Clock::Server)));
    run.machine.clocks = Clocks { signed_floor_ms: end + 1, server_ms: Some(good.wall_ms), wall_ms: good.wall_ms };
    assert_eq!(run.check(), Err(Refusal::Expired(Clock::SignedFloor)));
}

#[test]
fn si_24_the_floor_never_goes_back_and_never_overtakes_the_clock_it_counts_with() {
    let mut floor = SignedFloor::restore(1_000 * DAY, 50);
    assert_eq!(floor.at(50), 1_000 * DAY);
    assert_eq!(floor.at(0), 1_000 * DAY, "a clock that went back takes nothing away");
    // A year on a clock that is 100 parts in a million fast.
    let year = 365 * DAY;
    let fast = 50 + year + year / 10_000;
    assert!(floor.at(fast) <= 1_000 * DAY + year);
    assert!(floor.at(fast) > 1_000 * DAY + year - DAY, "it still counts");
    // Something older changes nothing. Something newer moves it.
    let before = floor.at(fast);
    floor.accept(before - 1, fast);
    assert_eq!(floor.at(fast), before);
    floor.accept(before + 5, fast);
    assert_eq!(floor.at(fast), before + 5);
    assert_eq!(floor.at(fast + 1_000), before + 5 + 999);
    // Saved and restored at every step, it falls behind and never runs ahead.
    let mut saved = 0;
    for step in 0..1_000_u64 {
        saved = SignedFloor::restore(saved, step * 7).at((step + 1) * 7);
    }
    assert!(saved <= 7_000);
    assert_eq!(SignedFloor::restore(u64::MAX, 0).at(u64::MAX), u64::MAX, "no wrap");
}

#[test]
fn si_26_a_used_statement_never_starts_anything_again() {
    let mut run = Run::new();
    let authorized = run.check().expect("the first time");
    assert_eq!(authorized.signer(), "Alice");
    assert_eq!(authorized.allowed(), &Allowed::Once(statement(&vectors())));
    let started = run.machine.ledger.use_once(authorized).expect("written");
    assert_eq!(run.check(), Err(Refusal::AlreadyUsed));

    // The ledger survives a restart, and its record survives the disk.
    let saved = serde_json::to_vec(&run.machine.ledger).expect("JSON");
    run.machine.ledger = serde_json::from_slice(&saved).expect("a ledger");
    assert_eq!(run.check(), Err(Refusal::AlreadyUsed));

    // `SI-28`, item 1: the same start may be checked again, also after a connection was lost.
    assert!(run.check_again(&started).is_ok());
    assert!(run.check_again(&started).is_ok());

    // Two checks that both passed before the ledger was written give one start.
    let mut run = Run::new();
    let (first, second) = (run.check().expect("authorized"), run.check().expect("authorized"));
    let started = run.machine.ledger.use_once(first).expect("written");
    assert_eq!(run.machine.ledger.use_once(second), Err(Refusal::AlreadyUsed));
    // A ledger that does not hold the start gives no leave to create a process (`SI-32`).
    run.machine.ledger = Ledger::default();
    assert_eq!(run.check_again(&started), Err(Refusal::TooOld));
}

#[test]
fn si_28_another_statement_under_the_same_identifier_is_not_the_same_start() {
    let vectors = vectors();
    let mut run = Run::new();
    let authorized = run.check().expect("authorized");
    let started = run.machine.ledger.use_once(authorized).expect("written");
    // The server gives another signed script the identifier that was used.
    let mut other = statement(&vectors);
    run.offer.script = Script::new(Interpreter::Powershell, "Get-Date".to_owned());
    other.action = Action::of(&run.offer.script, run.offer.timeout_s, run.offer.output_cap_bytes, None).expect("ok");
    run.envelope = other.sign(&alice(&vectors)).expect("signs");
    assert_eq!(run.check_again(&started), Err(Refusal::AlreadyUsed));
}

#[test]
fn si_32_one_jobs_start_gives_no_leave_to_another() {
    let vectors = vectors();
    let (mut first, mut second) = (Run::new(), Run::new());
    let mut other = statement(&vectors);
    other.statement_id = Id::from_bytes([6; 16]);
    second.offer.job_id = other.statement_id.clone();
    second.envelope = other.sign(&alice(&vectors)).expect("signs");

    // Two jobs run at once (`PR-76`). Only the first is in the ledger.
    let authorized = first.check().expect("authorized");
    let started = first.machine.ledger.use_once(authorized).expect("written");
    second.machine.ledger = first.machine.ledger.clone();
    assert_eq!(second.check_again(&started), Err(Refusal::TooOld));
    let authorized = second.check().expect("authorized");
    let second_started = second.machine.ledger.use_once(authorized).expect("written");
    first.machine.ledger = second.machine.ledger.clone();
    assert_eq!(second.check_again(&started), Err(Refusal::AlreadyUsed));
    assert_eq!(first.check_again(&second_started), Err(Refusal::AlreadyUsed));
    assert_eq!(second.check_again(&second_started).expect("its own").allowed(), &Allowed::Once(other));
    assert_eq!(first.check_again(&started).expect("its own").allowed(), &Allowed::Once(statement(&vectors)));
}

#[test]
fn si_9_a_new_record_beside_a_readable_one_still_remembers_what_was_used() {
    // A signer's clock was 23 hours ahead, and a hostile server agreed with it (`SI-24`).
    let vectors = vectors();
    let mut run = Run::new();
    let ahead = 23 * 60 * MINUTE;
    let mut early = statement(&vectors);
    early.signed_ms += ahead;
    early.expires_ms += ahead;
    run.offer.expires_ms = early.expires_ms;
    run.envelope = early.sign(&alice(&vectors)).expect("signs");
    run.machine.clocks.server_ms = Some(early.signed_ms);
    run.machine.clocks.signed_floor_ms = early.signed_ms;
    let authorized = run.check().expect("authorized");
    drop(run.machine.ledger.use_once(authorized).expect("written"));

    let wall_ms = run.machine.clocks.wall_ms;
    run.machine.ledger = run.machine.ledger.clone().into_new_record(wall_ms);
    run.machine.clocks.signed_floor_ms = 0;
    assert_eq!(run.machine.ledger.mark_ms(), wall_ms + 20 * MINUTE);
    assert!(early.signed_ms > run.machine.ledger.mark_ms(), "the mark alone would not have stopped it");
    assert_eq!(run.check(), Err(Refusal::AlreadyUsed));

    // A mark that a wrong clock put in the future is what a new record cures.
    run.machine.ledger.join_at(wall_ms + 400 * DAY);
    run.machine.ledger = run.machine.ledger.clone().into_new_record(wall_ms);
    assert_eq!(run.machine.ledger.mark_ms(), wall_ms + 20 * MINUTE);
}

#[test]
fn si_29_what_changed_while_a_job_waited_is_seen_by_the_next_check() {
    let vectors = vectors();
    let mut run = Run::new();
    let authorized = run.check().expect("authorized");
    let started = run.machine.ledger.use_once(authorized).expect("written");

    // The end is reached between the two checks of `PR-153`, item 4.
    let clocks = run.machine.clocks;
    run.machine.clocks.wall_ms = run.offer.expires_ms;
    assert_eq!(run.check_again(&started), Err(Refusal::Expired(Clock::Wall)));
    run.machine.clocks = clocks;

    // A withdrawal between them.
    let ledger = run.machine.ledger.clone();
    run.machine.ledger.withdraw(&Withdrawn::from(&statement(&vectors)));
    assert_eq!(run.check_again(&started), Err(Refusal::Withdrawn));
    run.machine.ledger = ledger;

    // A new list without the signer (`SI-14`).
    let nobody = draft(&vectors, Vec::new()).sign(&root(&vectors)).expect("signs");
    let held = run.machine.keys.clone();
    let accepted = KeyList::accept(&nobody, &run.machine.anchor, held.as_ref(), &run.machine.clocks);
    run.machine.keys = accepted.expect("a newer list");
    assert_eq!(run.check_again(&started), Err(Refusal::UnknownSigner));
    run.machine.keys = held;

    // Another root key: the list of the old one counts for nothing (`SI-8`, `SI-9`).
    let other = key(KeyFamily::TenantRoot, from::<Seeds>(&vectors["seeds"]).other_root).public_key();
    let anchor = run.machine.anchor.clone();
    run.machine.anchor = TrustAnchor::new(anchor.tenant_id().clone(), other, 1).expect("an anchor");
    assert_eq!(run.check_again(&started), Err(Refusal::NoKeyList));
    // So does a list below the lowest serial of an anchor that was given again.
    run.machine.anchor = TrustAnchor::new(anchor.tenant_id().clone(), *anchor.root(), 8).expect("an anchor");
    assert_eq!(run.check_again(&started), Err(Refusal::NoKeyList));
    // And a list for another tenant, should one root key ever have served two (`SI-4`).
    run.machine.anchor = TrustAnchor::new(Id::from_bytes([2; 16]), *anchor.root(), 1).expect("an anchor");
    assert_eq!(run.check_again(&started), Err(Refusal::NoKeyList));
    run.machine.anchor = anchor;
    assert!(run.check_again(&started).is_ok());
}

/// A withdrawn statement numbered `n`, signed at `signed_ms` and good for a day.
fn numbered(n: u64, signed_ms: u64) -> Withdrawn {
    let mut id = [0; 16];
    id[8..].copy_from_slice(&n.to_be_bytes());
    Withdrawn { statement_id: Id::from_bytes(id), signed_ms, expires_ms: signed_ms + DAY }
}

#[test]
fn si_27_only_the_signed_floor_makes_the_ledger_forget_and_a_full_one_forgets_nothing_that_could_run() {
    let mut run = Run::new();
    let authorized = run.check().expect("authorized");
    drop(run.machine.ledger.use_once(authorized).expect("written"));
    run.machine.ledger.forget_ended(run.offer.expires_ms - 1);
    assert_eq!(run.check(), Err(Refusal::AlreadyUsed));
    run.machine.ledger.forget_ended(run.offer.expires_ms + DAY - 1);
    assert_eq!(run.machine.ledger.len(), 1, "the floor can be a day ahead");
    run.machine.ledger.forget_ended(run.offer.expires_ms + DAY);
    assert!(run.machine.ledger.is_empty());
    // It is forgotten only because the floor itself refuses it from now on.
    run.machine.clocks.signed_floor_ms = run.offer.expires_ms;
    assert_eq!(run.check(), Err(Refusal::Expired(Clock::SignedFloor)));

    // A full ledger: the entry signed first goes, and the mark takes its place.
    let mut run = Run::new();
    let signed_ms = statement(&vectors()).signed_ms;
    let authorized = run.check().expect("authorized");
    drop(run.machine.ledger.use_once(authorized).expect("written"));
    for n in 0..1_023 {
        run.machine.ledger.withdraw(&numbered(n, signed_ms + 1 + n));
    }
    assert_eq!((run.machine.ledger.len(), run.machine.ledger.mark_ms()), (1_024, 0));
    run.machine.ledger.withdraw(&numbered(5_000, signed_ms + 5_000));
    assert_eq!((run.machine.ledger.len(), run.machine.ledger.mark_ms()), (1_024, signed_ms));
    assert_eq!(run.check(), Err(Refusal::TooOld), "dropped, and still refused");

    // A script older than everything in a full ledger does not start, and nothing changes.
    let mut run = Run::new();
    for n in 0..1_024 {
        run.machine.ledger.withdraw(&numbered(n, signed_ms + n));
    }
    let authorized = run.check().expect("the check has nothing against it");
    let before = run.machine.ledger.clone();
    assert_eq!(run.machine.ledger.use_once(authorized), Err(Refusal::TooOld));
    assert_eq!(run.machine.ledger, before);
    // A withdrawal that old is remembered by the mark.
    let mut older = numbered(9_999, signed_ms - 1);
    older.statement_id = run.offer.job_id.clone();
    run.machine.ledger.withdraw(&older);
    assert_eq!((run.machine.ledger.len(), run.machine.ledger.mark_ms()), (1_024, signed_ms - 1));

    // A record with more entries than a ledger holds is not one.
    let mut record = serde_json::to_value(&run.machine.ledger).expect("JSON");
    let one = record["entries"].as_object().expect("entries").values().next().expect("one").clone();
    record["entries"].as_object_mut().expect("entries").insert(numbered(1 << 40, 0).statement_id.to_string(), one);
    assert!(serde_json::from_value::<Ledger>(record).is_err());
}

#[test]
fn si_26_a_second_statement_under_a_used_identifier_cannot_shorten_what_is_remembered() {
    let mut run = Run::new();
    let authorized = run.check().expect("authorized");
    drop(run.machine.ledger.use_once(authorized).expect("written"));
    let mut shorter = Withdrawn::from(&statement(&vectors()));
    shorter.expires_ms = shorter.signed_ms + 1;
    shorter.signed_ms -= 10;
    run.machine.ledger.withdraw(&shorter);
    run.machine.ledger.forget_ended(run.offer.expires_ms - 1);
    assert_eq!(run.check(), Err(Refusal::Withdrawn));
    // The mark of a later joining goes up and never down (`SI-5`).
    run.machine.ledger.join_at(9);
    run.machine.ledger.join_at(3);
    assert_eq!(run.machine.ledger.mark_ms(), 9 + 20 * MINUTE);
}

#[test]
fn si_41_only_what_can_pass_leaves_a_job_waiting() {
    for refusal in [Refusal::NoKeyList, Refusal::NoTime, Refusal::KeyListExpired(Clock::Wall)] {
        assert_eq!(refusal.outcome(), None, "{refusal:?}");
    }
    assert_eq!(Refusal::Expired(Clock::Server).outcome(), Some(AgentJobState::Expired));
    assert_eq!(Refusal::Withdrawn.outcome(), Some(AgentJobState::Cancelled));
    assert_eq!(Refusal::AlreadyUsed.outcome(), Some(AgentJobState::Interrupted));
    for refusal in [Refusal::Unsigned, Refusal::UnknownSigner, Refusal::Mismatch(Field::Body), Refusal::TooOld] {
        assert_eq!(refusal.outcome(), Some(AgentJobState::FailedToStart), "{refusal:?}");
    }
}

#[test]
fn si_38_only_a_pc_that_says_it_checks_scripts_under_this_tenants_key_counts_as_contained() {
    let vectors = vectors();
    let machine = Machine::new(&vectors, None);
    let tenant = machine.anchor.tenant_id();
    let root = Some(machine.anchor.root());
    let good = TrustReport {
        tenant_id: tenant.clone(),
        root: FixedBytes(machine.anchor.root().to_bytes()),
        list_serial: Some(7),
        list_expires_ms: Some(1_000),
        mark_ms: 0,
        enforces: vec!["policy".to_owned(), "script".to_owned()],
    };
    let state = |report: &TrustReport, now_ms| containment(tenant, root, Reported::Anchor(report), now_ms);
    assert_eq!(state(&good, 999), Containment::Contained);
    assert_eq!(state(&good, 1_000), Containment::NoKeyList, "the list has ended");
    assert_eq!(state(&TrustReport { list_serial: None, ..good.clone() }, 0), Containment::NoKeyList);
    assert_eq!(state(&TrustReport { list_expires_ms: None, ..good.clone() }, 0), Containment::NoKeyList);
    // A mark is 20 minutes ahead after a join. An hour ahead, the PC's clock was wrong.
    let hour = 60 * MINUTE;
    assert_eq!(state(&TrustReport { mark_ms: hour, ..good.clone() }, 0), Containment::Contained);
    assert_eq!(state(&TrustReport { mark_ms: hour + 1, ..good.clone() }, 0), Containment::NeedsRepair);
    let half = TrustReport { enforces: vec!["policy".to_owned()], ..good.clone() };
    assert_eq!(state(&half, 0), Containment::NotEnforcing);
    let other = TrustReport { root: FixedBytes([9; 32]), ..good.clone() };
    assert_eq!(state(&other, 0), Containment::OtherAnchor);
    let moved = TrustReport { tenant_id: Id::from_bytes([1; 16]), ..good.clone() };
    assert_eq!(state(&moved, 0), Containment::OtherAnchor);
    // The tenant's own setting is not asked for, and a tenant with no root key has nobody contained.
    assert_eq!(containment(tenant, None, Reported::Anchor(&good), 0), Containment::OtherAnchor);
    for root in [root, None] {
        assert_eq!(containment(tenant, root, Reported::Nothing, 0), Containment::Unknown);
        assert_eq!(containment(tenant, root, Reported::NoAnchor, 0), Containment::NotInMode);
        assert_eq!(containment(tenant, root, Reported::NoRecord, 0), Containment::NeedsRepair);
    }
    let wire = serde_json::to_vec(&good).expect("JSON");
    assert_eq!(json::decode::<TrustReport>(&wire, 4096), Ok(good));
}

#[test]
fn si_15_the_largest_statement_and_a_full_list_fit_and_one_more_does_not() {
    let vectors = vectors();
    let mut run = Run::new();
    // 64 parameters with the longest names, 64 arguments, and a hostname that needs six characters for each byte.
    let mut script = Script::new(Interpreter::Powershell, "x".repeat(262_144));
    script.args = vec![String::new(); 64];
    script.env = (0..64).map(|n| (format!("{n:_>128}"), "v".to_owned())).collect();
    script.secret_env = script.env.keys().take(32).cloned().collect();
    script.stdin = Some(Bytes(vec![0; 65_536]));
    script.validate().expect("within the limits of PR-71");
    run.offer.script = script;
    let mut largest = statement(&vectors);
    largest.target.hostname = "\u{1}".repeat(255);
    largest.action = Action::of(&run.offer.script, 86_400, 262_144, Some(&run.salt)).expect("an action");
    let envelope = largest.sign(&alice(&vectors)).expect("signs");
    assert!(envelope.payload.0.len() > 16 * 1024, "{} bytes", envelope.payload.0.len());
    let beside = json::encode(&envelope, FRAME_BYTES_TO_AGENT).expect("encodes").len();
    assert!(beside < 48 * 1024, "it leaves room for the job in one frame: {beside} bytes");

    let mut over = largest.clone();
    over.action.env.insert("ONE_MORE".to_owned(), Sha256Hex::of(b""));
    assert!(over.sign(&alice(&vectors)).is_err());
    let mut over = largest.clone();
    over.action.args.push(Sha256Hex::of(b""));
    assert!(over.sign(&alice(&vectors)).is_err());
    let mut over = largest;
    over.target.hostname.push('x');
    assert!(over.sign(&alice(&vectors)).is_err());

    // 256 keys with the longest names.
    let entry = |n: u16| {
        let mut seed = [0; 32];
        seed[..2].copy_from_slice(&n.to_be_bytes());
        let mut entry =
            KeyEntry::for_scripts(&SigningKey::from_seed(KeyFamily::Operator, &seed).public_key(), &"\"".repeat(128));
        entry.uses.insert(0, "a".repeat(32));
        entry
    };
    let full = draft(&vectors, (0..256).map(entry).collect());
    let signed = full.sign(&root(&vectors)).expect("signs");
    assert!(signed.payload.0.len() > 64 * 1024, "{} bytes", signed.payload.0.len());
    assert!(draft(&vectors, (0..257).map(entry).collect()).sign(&root(&vectors)).is_err());
}

#[test]
fn si_15_a_payload_over_its_limit_is_refused_before_its_signature_is_looked_at() {
    let vectors = vectors();
    let mut run = Run::new();
    let size = |envelope: &mut Envelope, bytes: usize| envelope.payload.0.resize(bytes, b' ');
    size(&mut run.envelope, 32 * 1024);
    assert_eq!(run.check().map(|_| ()), Err(Refusal::BadSignature));
    size(&mut run.envelope, 32 * 1024 + 1);
    assert_eq!(run.check().map(|_| ()), Err(Refusal::Malformed));

    let mut list = draft(&vectors, Vec::new()).sign(&root(&vectors)).expect("signs");
    size(&mut list, 128 * 1024);
    assert_eq!(KeyList::read(&list, &run.machine.anchor), Err(Refusal::BadSignature));
    size(&mut list, 128 * 1024 + 1);
    assert_eq!(KeyList::read(&list, &run.machine.anchor), Err(Refusal::Malformed));

    let named = |check: &str| -> Envelope {
        let cases = vectors["cases"].as_array().expect("cases");
        from(&cases.iter().find(|case| case["check"] == check).expect("a case")["envelope"])
    };
    let (mut change, mut taken_back) = (named("trust_change"), named("withdrawal"));
    for (bytes, refusal) in [(4 * 1024, Refusal::BadSignature), (4 * 1024 + 1, Refusal::Malformed)] {
        size(&mut change, bytes);
        size(&mut taken_back, bytes);
        assert_eq!(check_trust_change(&change, &run.machine.pc(), 0), Err(refusal));
        assert_eq!(check_withdrawal(&taken_back, &run.machine.pc()), Err(refusal));
    }
}

#[test]
fn pr_26_neither_kind_of_key_signs_for_the_other() {
    let vectors = vectors();
    let (root, alice) = (root(&vectors), alice(&vectors));
    assert!(statement(&vectors).sign(&root).is_err());
    assert!(draft(&vectors, Vec::new()).sign(&alice).is_err());
    let families: Vec<KeyFamily> =
        [Purpose::Script, Purpose::Withdrawal, Purpose::Protection, Purpose::OperatorKeys, Purpose::TrustChange]
            .map(Purpose::family)
            .into();
    use KeyFamily::{Operator, TenantRoot};
    assert_eq!(families, [Operator, Operator, Operator, TenantRoot, TenantRoot]);
    assert!(exceptions(&vectors).sign(&root).is_err());
    assert!(removal(&vectors).sign(&root).is_err());
    // The same bytes as a device's key are no operator's key.
    let device = PublicKey::from_bytes(KeyFamily::Device, &alice.public_key().to_bytes()).expect("a key");
    assert_ne!(device, alice.public_key());
}

/// The tenant's list of the vectors.
fn exceptions(vectors: &Json) -> TenantExceptions {
    let list = &vectors["exceptions"];
    TenantExceptions {
        tenant_id: from(&list["tenant_id"]),
        signed_ms: from(&list["signed_ms"]),
        expires_ms: from(&list["expires_ms"]),
        exceptions: from(&list["exceptions"]),
    }
}

/// One statement of the vectors for the one PC.
fn pc_statement(payload: &Json, act: PcAct) -> PcStatement {
    PcStatement {
        tenant_id: from(&payload["tenant_id"]),
        target: from(&payload["target"]),
        statement_id: from(&payload["statement_id"]),
        signed_ms: from(&payload["signed_ms"]),
        expires_ms: from(&payload["expires_ms"]),
        act,
    }
}

fn removal(vectors: &Json) -> PcStatement {
    pc_statement(&vectors["removal"], PcAct::RemoveAgent)
}

#[test]
fn pf_13_pf_14_this_crate_writes_and_signs_the_same_bytes_as_the_other_implementation() {
    let vectors = vectors();
    let alice = alice(&vectors);
    let case = |check: &str, name: &str| -> Envelope {
        let cases = vectors["cases"].as_array().expect("cases");
        let case = cases.iter().find(|case| case["check"] == check && case["name"] == name).expect("the case");
        from(&case["envelope"])
    };
    let list = exceptions(&vectors);
    assert_eq!(list.sign(&alice).expect("signs"), case("exceptions", "a first list"));
    // The items are the same in whatever order they were chosen, and each is there once.
    let mut twice: Vec<Exception> = list.exceptions.iter().rev().cloned().collect();
    twice.extend(list.exceptions.clone());
    assert_eq!(in_order(twice), list.exceptions);

    let lower = PcAct::Exceptions(from(&vectors["pc_exceptions"]["exceptions"]));
    let lower = pc_statement(&vectors["pc_exceptions"], lower);
    assert_eq!(lower.sign(&alice).expect("signs"), case("pc_statement", "exceptions for one PC"));
    assert_eq!(removal(&vectors).sign(&alice).expect("signs"), case("pc_statement", "a removal"));
    let restart = pc_statement(&vectors["restart"], PcAct::Restart { away_sessions: AwaySessions::Wait });
    assert_eq!(restart.sign(&alice).expect("signs"), case("pc_statement", "a restart"));
}

#[test]
fn pf_13_a_full_list_fits_and_one_more_item_does_not() {
    let vectors = vectors();
    let alice = alice(&vectors);
    let item = |n: usize| Exception {
        family: "defender".to_owned(),
        setting: "exclusion_paths".to_owned(),
        value: json::Value::Str(format!(r"C:\Clinic\{n}")),
        until_ms: None,
    };
    let list = |count: usize| TenantExceptions {
        exceptions: in_order((0..count).map(item).collect()),
        ..exceptions(&vectors)
    };
    let full = list(EXCEPTION_ITEMS).sign(&alice).expect("signs");
    assert!(full.payload.0.len() < EXCEPTIONS_BYTES);
    assert!(json::encode(&full, FRAME_BYTES_TO_AGENT / 2).is_ok(), "the key list and this fit into one frame");
    assert!(list(EXCEPTION_ITEMS + 1).sign(&alice).is_err());
    // 300 items of the longest text pass the count and not the size.
    let long = |n: usize| Exception { value: json::Value::Str(format!("{n:0512}")), ..item(n) };
    let big = TenantExceptions { exceptions: in_order((0..300).map(long).collect()), ..exceptions(&vectors) };
    assert!(big.sign(&alice).is_err());
}

#[test]
fn pf_14_pf_25_a_statement_for_one_pc_is_used_once_and_can_be_withdrawn() {
    let vectors = vectors();
    let alice = alice(&vectors);
    let statement = removal(&vectors);
    let envelope = statement.sign(&alice).expect("signs");
    let request = statement.statement_id.clone();

    let mut machine = Machine::new(&vectors, None);
    let first = check_removal(Some(&envelope), &request, &machine.pc()).expect("signed");
    assert_eq!(first.signer(), "Alice");
    assert!(first.exceptions().is_empty(), "a removal lowers nothing");
    // Two checks before the first use: only one of them can be used.
    let second = check_removal(Some(&envelope), &request, &machine.pc()).expect("not used yet");
    let leave = machine.ledger.use_statement(first).expect("the first use");
    assert_eq!(leave.statement(), &statement);
    assert_eq!(machine.ledger.use_statement(second), Err(Refusal::AlreadyUsed));
    assert_eq!(check_removal(Some(&envelope), &request, &machine.pc()), Err(Refusal::AlreadyUsed));
    // A used identifier starts no script either.
    let run = Run::new();
    assert_eq!(check_script(&run.asked(), &machine.pc()), Err(Refusal::AlreadyUsed));

    let mut machine = Machine::new(&vectors, None);
    let unused = check_removal(Some(&envelope), &request, &machine.pc()).expect("signed");
    machine.ledger.withdraw(&Withdrawn {
        statement_id: request.clone(),
        signed_ms: statement.signed_ms,
        expires_ms: statement.expires_ms,
    });
    assert_eq!(machine.ledger.use_statement(unused), Err(Refusal::Withdrawn));
    assert_eq!(check_removal(Some(&envelope), &request, &machine.pc()), Err(Refusal::Withdrawn));

    // The mark that a new record sets while a statement waits is seen when it is used.
    let mut machine = Machine::new(&vectors, None);
    let unused = check_removal(Some(&envelope), &request, &machine.pc()).expect("signed");
    machine.ledger.join_at(machine.clocks.wall_ms);
    assert_eq!(machine.ledger.use_statement(unused), Err(Refusal::TooOld));
}

/// The fuzz target's first inputs reach the readers, and what they accept has one form.
#[test]
fn si_20_the_fuzz_seeds_go_through_every_reader() {
    let seeds: [&[u8]; 11] = [
        include_bytes!("../fuzz/seeds/intent-statement.json"),
        include_bytes!("../fuzz/seeds/intent-withdrawal.json"),
        include_bytes!("../fuzz/seeds/intent-leave.json"),
        include_bytes!("../fuzz/seeds/intent-replace-root.json"),
        include_bytes!("../fuzz/seeds/intent-key-list.json"),
        include_bytes!("../fuzz/seeds/intent-trust-line.txt"),
        include_bytes!("../fuzz/seeds/intent-operator-line.txt"),
        include_bytes!("../fuzz/seeds/intent-ledger.json"),
        include_bytes!("../fuzz/seeds/intent-exceptions.json"),
        include_bytes!("../fuzz/seeds/intent-removal.json"),
        include_bytes!("../fuzz/seeds/intent-restart.json"),
    ];
    for seed in seeds {
        ownrmm_proto::fuzz::decode_everything(seed);
    }
    assert_eq!(seeds[0], Run::new().envelope.payload.0, "the seed is the vectors' statement");
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// One changed bit anywhere in a signed list, removal or in their signatures, and nothing is allowed.
    #[test]
    fn pf_18_no_changed_bit_allows_anything(at in any::<prop::sample::Index>(), bit in 0..8u8, list in any::<bool>()) {
        let vectors = vectors();
        let machine = Machine::new(&vectors, None);
        let alice = alice(&vectors);
        let removal = removal(&vectors);
        let mut envelope = if list { exceptions(&vectors).sign(&alice) } else { removal.sign(&alice) }.expect("signs");
        let length = envelope.payload.0.len();
        let at = at.index(length + 64);
        if at < length { envelope.payload.0[at] ^= 1 << bit } else { envelope.signature.0[at - length] ^= 1 << bit }
        if list {
            prop_assert_eq!(check_tenant_exceptions(&envelope, &machine.pc(), None), Err(Refusal::BadSignature));
        } else {
            let got = check_removal(Some(&envelope), &removal.statement_id, &machine.pc());
            prop_assert_eq!(got, Err(Refusal::BadSignature));
        }
    }

    /// One changed bit anywhere in what was signed, or in the signature, and nothing starts.
    #[test]
    fn si_30_no_changed_bit_starts_a_script(at in any::<prop::sample::Index>(), bit in 0..8u8) {
        let mut run = Run::new();
        let payload = run.envelope.payload.0.len();
        let at = at.index(payload + 64);
        if at < payload {
            run.envelope.payload.0[at] ^= 1 << bit;
        } else {
            run.envelope.signature.0[at - payload] ^= 1 << bit;
        }
        prop_assert_eq!(run.check(), Err(Refusal::BadSignature));
    }

    /// Whatever the server says the time is, and however far the floor has come, a used statement stays used.
    #[test]
    fn si_1_no_server_time_brings_a_script_back(
        server in 0..3 * DAY,
        floor in 0..3 * DAY,
        wall in 0..2 * DAY,
    ) {
        let mut run = Run::new();
        let signed_ms = statement(&vectors()).signed_ms;
        let authorized = run.check().expect("authorized");
        drop(run.machine.ledger.use_once(authorized).expect("written"));
        run.machine.ledger.forget_ended(signed_ms + floor);
        run.machine.clocks =
            Clocks { signed_floor_ms: signed_ms + floor, server_ms: Some(signed_ms + server), wall_ms: signed_ms + wall };
        let answer = run.check();
        let in_time = signed_ms + server.max(floor).max(wall) < run.offer.expires_ms;
        prop_assert_eq!(matches!(answer, Err(Refusal::AlreadyUsed)), in_time);
        prop_assert_eq!(matches!(answer, Err(Refusal::Expired(_))), !in_time);
    }
}
