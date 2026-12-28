//! The tool against a server that lies, and a PC that checks what came of it (`SI-43` to `SI-55`).
//!
//! The server here is a real one on a loopback port that answers whatever a test wants. The screen is scripted. What is
//! signed is judged by `ownrmm_proto::intent::check_script`, which is what a PC will run.

use std::collections::BTreeMap;
use std::fs;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use ownrmm_proto::encoding::{Bytes, FixedBytes, Id};
use ownrmm_proto::intent::{
    AcceptedStatement, AgentState, Asked, Clocks, Field, KeyEntry, KeyList, KeyListDraft, KeyListFile, Ledger,
    OpenedRequest, Pc, Refusal, SecretAsked, SignedRequest, SigningRequest, SigningTarget, Target, check_script,
};
use ownrmm_proto::job::{FullOffer, Interpreter, Script};
use ownrmm_proto::json;
use ownrmm_proto::sign::{Envelope, KeyFamily, PublicKey};

use super::here::{Answer, agents_places, ask as ask_windows, is_usual, judge, known_absent, look, running_process};
use super::home::Record;
use super::screen::Turn;
use super::screen::scripted::{Does, Scripted};
use super::trust_pc::{VERIFIED_PCS_FILE, VerifiedPc, VerifiedPcs};
use super::*;

mod changes;
mod protection;
mod release_key;
mod rules;
mod taking_back;
mod target_pin;

/// 2026-12-23 14:05 UTC.
const NOW: u64 = 1_798_034_700_000;
const MINUTE: u64 = 60_000;
const HOUR: u64 = 60 * MINUTE;
const DAY: u64 = 24 * 60 * MINUTE;
const PASSPHRASE: &str = "correct horse battery";
/// Small, so that the tests are quick. A test in `ownrmm-db` holds the tool's own cost.
const QUICK: PasswordParams = PasswordParams { memory_kib: 64, passes: 1, lanes: 1 };

const AROUND: Surroundings = Surroundings { now_ms: || NOW, random32: crate::random, here: || Here::NoAgent };

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn key(family: KeyFamily, byte: u8) -> SigningKey {
    SigningKey::from_seed(family, &[byte; 32])
}

fn root() -> SigningKey {
    key(KeyFamily::TenantRoot, 1)
}

fn alice() -> SigningKey {
    key(KeyFamily::Operator, 2)
}

fn device_key(byte: u8) -> PublicKey {
    key(KeyFamily::Device, byte).public_key()
}

fn list_of(root: &SigningKey, serial: u64, signed_ms: u64, life: u64, keys: &[(&SigningKey, &str)]) -> Envelope {
    let keys = keys.iter().map(|(key, name)| KeyEntry::for_scripts(&key.public_key(), name)).collect();
    let draft = KeyListDraft { tenant_id: id(9), serial, signed_ms, expires_ms: signed_ms + life, keys };
    draft.sign(root).expect("a list")
}

fn good_list() -> Envelope {
    list_of(&root(), 5, NOW - DAY, 180 * DAY, &[(&alice(), "Alice"), (&key(KeyFamily::Operator, 3), "Bob")])
}

fn anchor() -> TrustAnchor {
    TrustAnchor::new(id(9), root().public_key(), 5).expect("an anchor")
}

fn pc_target(byte: u8, name: &str) -> SigningTarget {
    SigningTarget {
        job_id: id(100 + byte),
        target: Target {
            device_id: id(byte),
            device_key: FixedBytes(device_key(byte).to_bytes()),
            hostname: name.to_owned(),
        },
        site: "Front desk".to_owned(),
    }
}

/// An honest request: a script for two PCs.
fn request() -> SigningRequest {
    SigningRequest {
        request_id: id(50),
        tenant_id: id(9),
        server_ms: NOW,
        expires_ms: NOW + 3 * DAY,
        interpreter: Interpreter::Powershell,
        body: "Restart-Service -Name $env:SERVICE\r\nGet-Service $env:SERVICE".to_owned(),
        args: Vec::new(),
        env: BTreeMap::from([("SERVICE".to_owned(), "Spooler".to_owned())]),
        stdin: None,
        secrets: Vec::new(),
        timeout_s: 300,
        output_cap_bytes: 65_536,
        targets: vec![pc_target(1, "RECEPTION-1"), pc_target(2, "RECEPTION-2")],
        key_list: good_list(),
    }
}

/// The offer that a server makes from a request, honest or not.
fn offer(request: &SigningRequest, target: usize, secrets: &BTreeMap<String, String>) -> FullOffer {
    let mut script = Script::new(request.interpreter, request.body.clone());
    script.args.clone_from(&request.args);
    script.env.clone_from(&request.env);
    script.env.extend(secrets.clone());
    script.stdin.clone_from(&request.stdin);
    script.secret_env = secrets.keys().cloned().collect();
    FullOffer {
        job_id: request.targets[target].job_id.clone(),
        created_ms: NOW,
        expires_ms: request.expires_ms,
        timeout_s: request.timeout_s,
        output_cap_bytes: request.output_cap_bytes,
        script,
    }
}

/// What the PC number `byte`, called `name`, says to an offer with a statement.
fn pc_says(byte: u8, name: &str, offer: &FullOffer, signed: &AcceptedStatement) -> Result<(), Refusal> {
    let (anchor, ledger) = (anchor(), Ledger::default());
    let list = KeyList::read(&good_list(), &anchor).expect("the list");
    let (device_id, device_key) = (id(byte), device_key(byte));
    let pc = Pc {
        anchor: &anchor,
        keys: Some(&list),
        ledger: &ledger,
        clocks: Clocks { signed_floor_ms: NOW - DAY, server_ms: Some(NOW), wall_ms: NOW },
        device_id: &device_id,
        device_key: &device_key,
        hostname: Some(name),
        on_probation: false,
    };
    let asked = Asked { offer, statement: Some(&signed.envelope), salt: signed.salt.as_ref(), accepted: None };
    check_script(&asked, &pc).map(|_| ())
}

/// A folder of its own for each test, gone afterwards.
struct Folder(PathBuf);

impl Folder {
    fn new() -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let name = format!("ownrmm-signing-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
        let folder = std::env::temp_dir().join(name);
        fs::create_dir_all(&folder).expect("a folder");
        Self(folder)
    }

    fn home(&self) -> Home {
        Home::at(self.0.join("home"))
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

/// One request that the server got.
struct Got {
    head: String,
    body: Vec<u8>,
}

/// The answer of a server that takes a request and then says nothing for three seconds.
const SILENCE: &str = "silence";

/// A server that gives these answers, one for each connection, and says what it was asked.
fn server(answers: Vec<String>) -> (String, Receiver<Got>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("a port");
    let address = format!("http://127.0.0.1:{}", listener.local_addr().expect("an address").port());
    let (tell, told) = channel();
    std::thread::spawn(move || {
        for answer in answers {
            let Ok((mut stream, _)) = listener.accept() else { return };
            let mut raw = Vec::new();
            let mut piece = [0_u8; 4096];
            let got = loop {
                let count = stream.read(&mut piece).expect("a request");
                raw.extend_from_slice(&piece[..count]);
                let Some(end) = raw.windows(4).position(|four| four == b"\r\n\r\n") else { continue };
                let head = String::from_utf8(raw[..end].to_vec()).expect("a head");
                let length = head
                    .lines()
                    .find_map(|line| line.strip_prefix("content-length: "))
                    .and_then(|length| length.parse::<usize>().ok())
                    .expect("a length");
                if raw.len() >= end + 4 + length {
                    break Got { head, body: raw[end + 4..end + 4 + length].to_vec() };
                }
            };
            let _ = tell.send(got);
            if answer == SILENCE {
                std::thread::sleep(Duration::from_secs(3));
                continue;
            }
            let _ = stream.write_all(answer.as_bytes());
        }
    });
    (address, told)
}

fn http(status: &str, body: &str) -> String {
    format!("HTTP/1.1 {status}\r\ncontent-type: application/json\r\ncontent-length: {}\r\n\r\n{body}", body.len())
}

fn ok(request: &SigningRequest) -> String {
    http("200 OK", &serde_json::to_string(request).expect("json"))
}

const DONE: &str = "HTTP/1.1 204 No Content\r\n\r\n";

/// Alice's PC: her key, an initial empty signing record (as `new-key` writes), and the tenant she entered.
fn alices_home(folder: &Folder, server: &str) -> Home {
    let home = folder.home();
    let file = KeyFile::seal(KeyFileKind::Operator, &[2; 32], PASSPHRASE.as_bytes(), [7; 16], [8; 24], QUICK);
    home.make().expect("a folder");
    create(&home.key_path(), &file.expect("sealed").to_text()).expect("a key file");
    home.init_record().expect("initial record");
    home.store_tenants(vec![known(server)]).expect("the tenants");
    home
}

fn known(server: &str) -> KnownTenant {
    KnownTenant { name: "Clinic A".to_owned(), server: server.to_owned(), trust: anchor().to_string(), ca: None }
}

/// What a dishonest server does to a request.
type Lie = fn(&mut SigningRequest);

/// What came of one run of `ownrmm-cli sign`.
struct Outcome {
    end: Result<(), End>,
    screen: Scripted,
    /// What was handed in, if anything was.
    handed_in: Option<SignedRequest>,
    /// How many requests the server got.
    asked: usize,
}

impl Outcome {
    /// What was handed in, as the honest server would take it for this request.
    fn accepted(&self, request: &SigningRequest) -> Vec<AcceptedStatement> {
        let list = KeyList::read(&good_list(), &anchor()).expect("the list");
        request.accept(self.handed_in.as_ref().expect("signatures"), &list).expect("they fit")
    }

    fn why(&self) -> &str {
        match &self.end {
            Err(End::Cannot(why)) => why,
            other => panic!("{other:?}\n{}", self.screen.text()),
        }
    }
}

fn sign_with(around: &Surroundings, answers: Vec<String>, does: Vec<Does>, folder: &Folder) -> Outcome {
    sign_on(Scripted::new(does), around, answers, folder)
}

fn sign_on(mut screen: Scripted, around: &Surroundings, answers: Vec<String>, folder: &Folder) -> Outcome {
    let (address, told) = server(answers);
    let home = alices_home_once(folder, &address);
    let end = carry_out(&mut screen, around, &home, &Command::Sign);
    let got: Vec<Got> = told.try_iter().collect();
    for one in &got {
        assert!(one.head.contains(&format!("\r\norigin: {address}")), "{}", one.head);
        assert!(!String::from_utf8_lossy(&one.body).contains(PASSPHRASE), "the passphrase left the PC");
    }
    let handed_in = got
        .iter()
        .find(|one| one.head.starts_with("POST /api/v1/signing/submit "))
        .map(|one| json::decode(&one.body, 1 << 20).expect("a hand-in"));
    Outcome { end, screen, handed_in, asked: got.len() }
}

/// As [`alices_home`], and for a second run in the same folder only the server's address is new.
fn alices_home_once(folder: &Folder, server: &str) -> Home {
    if !folder.home().key_path().exists() {
        return alices_home(folder, server);
    }
    let home = folder.home();
    let mut tenants = home.tenants().expect("the tenants");
    tenants[0].server = server.to_owned();
    home.store_tenants(tenants).expect("stored");
    home
}

fn typed() -> Vec<Does> {
    vec![Does::Types("k7qf-2mxd"), Does::Hides(PASSPHRASE)]
}

/// Pre-pins legitimate fixture targets into `<folder>/verified-pcs.json` for tests exercising non-pinning flows.
/// Assigns distinct local notes `"Note 1"`, `"Note 2"`, ... whenever two targets share a case-insensitive hostname.
fn pin_targets_at(
    folder: &Path,
    tenant_id: &Id,
    targets: &[&Target],
    required_tenant: Option<&Id>,
) -> Vec<Option<String>> {
    let mut name_counts: BTreeMap<String, usize> = BTreeMap::new();
    for target in targets {
        *name_counts.entry(target.hostname.to_lowercase()).or_insert(0) += 1;
    }
    let mut seen_names: BTreeMap<String, usize> = BTreeMap::new();
    let mut store = VerifiedPcs::empty();
    let mut notes = Vec::with_capacity(targets.len());
    for target in targets {
        let lower = target.hostname.to_lowercase();
        let note = if name_counts.get(&lower).copied().unwrap_or(0) >= 2 {
            let n = seen_names.entry(lower).or_insert(0);
            *n += 1;
            Some(format!("Note {n}"))
        } else {
            None
        };
        store.push_for_test(VerifiedPc {
            tenant_id: tenant_id.clone(),
            pin_code: target.pin_code(tenant_id).canonical(),
            hostname: target.hostname.clone(),
            device_id: Some(target.device_id.clone()),
            device_key: Some(target.device_key),
            note: note.clone(),
            verified_ms: NOW - DAY,
        });
        notes.push(note);
    }
    store.save(folder, &folder.join(VERIFIED_PCS_FILE), required_tenant).expect("pinned");
    notes
}

fn pin_request(home: &Home, request: &SigningRequest) -> Vec<Option<String>> {
    let targets: Vec<&Target> = request.targets.iter().map(|one| &one.target).collect();
    pin_targets_at(home.folder(), &request.tenant_id, &targets, None)
}

fn sign_once(request: &SigningRequest, does: Vec<Does>) -> Outcome {
    let folder = Folder::new();
    if request.check(NOW).is_ok() {
        pin_request(&folder.home(), request);
    }
    sign_with(&AROUND, vec![ok(request), DONE.to_owned()], does, &folder)
}

#[test]
fn si_50_one_act_signs_for_every_pc_and_each_pc_accepts_its_own() {
    let mut asked = request();
    asked.targets = (1..=40).map(|number| pc_target(number, &format!("PC-{number}"))).collect();
    let outcome = sign_once(&asked, typed());
    assert_eq!(outcome.end, Ok(()), "{}", outcome.screen.text());
    // A code and a passphrase: nothing else is asked for forty PCs.
    assert_eq!(outcome.screen.questions.len(), 2, "{:?}", outcome.screen.questions);
    let accepted = outcome.accepted(&asked);
    assert_eq!(accepted.len(), 40);
    for (index, signed) in accepted.iter().enumerate() {
        let number = u8::try_from(index + 1).expect("small");
        let offered = offer(&asked, index, &BTreeMap::new());
        assert_eq!(pc_says(number, &format!("PC-{number}"), &offered, signed), Ok(()));
        // The statement for one PC is worth nothing on the next.
        assert_eq!(pc_says(number + 1, &format!("PC-{}", number + 1), &offered, signed), Err(Refusal::WrongDevice));
    }
}

#[test]
fn si_46_everything_that_decides_what_runs_is_shown() {
    let mut asked = request();
    asked.interpreter = Interpreter::Python3;
    asked.args = vec!["--first".to_owned(), "second value".to_owned()];
    asked.stdin = Some(Bytes(b"line one\nline two".to_vec()));
    asked.secrets = vec![SecretAsked { name: "TOKEN".to_owned(), required: true }];
    let does = vec![Does::Types("K7QF2MXD"), Does::Hides("s3cret"), Does::Hides("s3cret"), Does::Hides(PASSPHRASE)];
    let outcome = sign_once(&asked, does);
    assert_eq!(outcome.end, Ok(()), "{}", outcome.screen.text());
    let text = outcome.screen.text();
    for part in [
        "Clinic A",
        "python3, as root",
        "2026-12-26 14:05 UTC (in 3 days)",
        "300 seconds",
        "65536 bytes",
        "Arguments: 2",
        "     1 = --first",
        "     2 = second value",
        "Parameters: 2",
        "SERVICE = Spooler",
        "TOKEN is a secret: you type it below",
        "     2 | line two",
        "Runs on 2 PCs:",
        "RECEPTION-1",
        "RECEPTION-2",
        "site Front desk",
        id(1).as_str(),
        id(2).as_str(),
        "     1 | Restart-Service -Name $env:SERVICE",
        "     2 | Get-Service $env:SERVICE",
        "End of the script.",
        "You sign for 2 PCs of Clinic A.",
    ] {
        assert!(text.contains(part), "{part:?} is missing:\n{text}");
    }
    assert!(!text.contains("s3cret"));
    // The passphrase is the last question, after the summary.
    assert!(outcome.screen.questions.last().is_some_and(|last| last.contains("passphrase")));
}

#[test]
fn si_46_whoever_leaves_before_the_end_signs_nothing() {
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let (address, told) = server(vec![ok(&request()), DONE.to_owned()]);
    let home = alices_home(&folder, &address);
    let mut screen = Scripted::new([Does::Types("k7qf-2mxd"), Does::Turns(Turn::Page), Does::Leaves]);
    (screen.size, screen.turns_by_itself) = ((80, 15), false);
    assert_eq!(carry_out(&mut screen, &AROUND, &home, &Command::Sign), Err(End::Stopped(Stop::Left)));
    assert_eq!(told.try_iter().count(), 1, "nothing was handed in");
    // Also one that fits a single page waits before the summary pushes it away.
    let (address, _told) = server(vec![ok(&request())]);
    let home = alices_home_once(&folder, &address);
    let mut screen = Scripted::new([Does::Types("k7qf-2mxd"), Does::Leaves]);
    (screen.size, screen.turns_by_itself) = ((100, 60), false);
    assert_eq!(carry_out(&mut screen, &AROUND, &home, &Command::Sign), Err(End::Stopped(Stop::Left)));
    assert!(screen.text().contains("End of the script.") && !screen.text().contains("You sign for"));
    // An empty passphrase, three wrong ones, and a window that is too small sign nothing either.
    let outcome = sign_once(&request(), vec![Does::Types("k7qf-2mxd"), Does::Hides("")]);
    assert_eq!((outcome.end, outcome.asked), (Err(End::Nothing), 1));
    let wrong = || Does::Hides("not the passphrase");
    let outcome = sign_once(&request(), vec![Does::Types("k7qf-2mxd"), wrong(), wrong(), wrong()]);
    assert!(outcome.why().contains("not the passphrase"));
    assert_eq!(outcome.asked, 1);
}

// ------------------------------------------------------------------------------------- the lies of the criteria

#[test]
fn si_46_a_server_that_shows_one_script_and_sends_another_is_refused_by_the_pc() {
    let shown = request();
    let outcome = sign_once(&shown, typed());
    let signed = &outcome.accepted(&shown)[0];
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&shown, 0, &BTreeMap::new()), signed), Ok(()));

    let mut sent = shown.clone();
    sent.body = "Remove-Item C:\\ -Recurse -Force".to_owned();
    assert_eq!(
        pc_says(1, "RECEPTION-1", &offer(&sent, 0, &BTreeMap::new()), signed),
        Err(Refusal::Mismatch(Field::Body))
    );
    // The hash that the server writes beside the script changes nothing.
    let mut lying = offer(&sent, 0, &BTreeMap::new());
    lying.script.body_sha256 = offer(&shown, 0, &BTreeMap::new()).script.body_sha256;
    assert_eq!(pc_says(1, "RECEPTION-1", &lying, signed), Err(Refusal::Mismatch(Field::Body)));
    // And the server cannot put the signatures on another request.
    let list = KeyList::read(&good_list(), &anchor()).expect("the list");
    assert!(sent.accept(outcome.handed_in.as_ref().expect("signatures"), &list).is_err());
}

#[test]
fn si_31_a_swapped_target_is_refused_by_both_pcs() {
    // The operator reads RECEPTION-1. The identifier and the key are those of the domain controller, PC number 7.
    let mut lie = request();
    lie.targets = vec![pc_target(7, "RECEPTION-1")];
    let outcome = sign_once(&lie, typed());
    let signed = &outcome.accepted(&lie)[0];
    let offered = offer(&lie, 0, &BTreeMap::new());
    assert_eq!(pc_says(7, "DC01", &offered, signed), Err(Refusal::WrongHostname));
    assert_eq!(pc_says(1, "RECEPTION-1", &offered, signed), Err(Refusal::WrongDevice));

    // The right identifier with another PC's key, and the reverse.
    for (device_id, key) in [(1, 7), (7, 1)] {
        let mut lie = request();
        lie.targets = vec![pc_target(1, "RECEPTION-1")];
        lie.targets[0].target.device_id = id(device_id);
        lie.targets[0].target.device_key = FixedBytes(device_key(key).to_bytes());
        let outcome = sign_once(&lie, typed());
        let signed = &outcome.accepted(&lie)[0];
        for byte in [1, 7] {
            let said = pc_says(byte, "RECEPTION-1", &offer(&lie, 0, &BTreeMap::new()), signed);
            assert_eq!(said, Err(Refusal::WrongDevice), "{device_id} {key} {byte}");
        }
    }
}

#[test]
fn si_46_a_hidden_or_changed_parameter_is_refused_by_the_pc() {
    let shown = request();
    let outcome = sign_once(&shown, typed());
    let signed = &outcome.accepted(&shown)[0];
    let lies: [(&str, Lie, Field); 9] = [
        ("a parameter nobody saw", |r| drop(r.env.insert("EXTRA".to_owned(), "1".to_owned())), Field::Env),
        ("another value", |r| drop(r.env.insert("SERVICE".to_owned(), "WinDefend".to_owned())), Field::Env),
        ("a parameter less", |r| r.env.clear(), Field::Env),
        ("an argument", |r| r.args.push("-Force".to_owned()), Field::Args),
        ("an input", |r| r.stdin = Some(Bytes(b"y".to_vec())), Field::Stdin),
        ("a longer time", |r| r.timeout_s = 86_400, Field::TimeoutS),
        ("less output", |r| r.output_cap_bytes = 0, Field::OutputCapBytes),
        ("a later end", |r| r.expires_ms += DAY, Field::ExpiresMs),
        ("another interpreter", |r| r.interpreter = Interpreter::Cmd, Field::Interpreter),
    ];
    for (what, lie, field) in lies {
        let mut sent = shown.clone();
        lie(&mut sent);
        let said = pc_says(1, "RECEPTION-1", &offer(&sent, 0, &BTreeMap::new()), signed);
        assert_eq!(said, Err(Refusal::Mismatch(field)), "{what}");
    }
    // Public turned secret: the value the operator saw is there, and the PC still says no.
    let mut sent = offer(&shown, 0, &BTreeMap::new());
    sent.script.secret_env = vec!["SERVICE".to_owned()];
    assert_eq!(pc_says(1, "RECEPTION-1", &sent, signed), Err(Refusal::Mismatch(Field::SecretEnv)));
    // Another job's identifier.
    let mut sent = offer(&shown, 0, &BTreeMap::new());
    sent.job_id = id(200);
    assert_eq!(pc_says(1, "RECEPTION-1", &sent, signed), Err(Refusal::Mismatch(Field::JobId)));
}

#[test]
fn si_46_a_pc_that_the_server_adds_is_shown_or_has_no_signature() {
    // Added before: it is on the screen, and in the count above the passphrase.
    let mut more = request();
    more.targets.push(pc_target(7, "DC01"));
    let outcome = sign_once(&more, typed());
    let text = outcome.screen.text();
    assert!(text.contains("A SCRIPT FOR 3 PCS") && text.contains("DC01") && text.contains("You sign for 3 PCs"));
    // Added afterwards: no signature is for it.
    let outcome = sign_once(&request(), typed());
    let signatures = &outcome.handed_in.as_ref().expect("signatures").signatures;
    assert_eq!(signatures.len(), 2);
    let list = KeyList::read(&good_list(), &anchor()).expect("the list");
    assert!(more.accept(outcome.handed_in.as_ref().expect("signatures"), &list).is_err());
    let offered = offer(&more, 2, &BTreeMap::new());
    for signed in outcome.accepted(&request()) {
        assert_eq!(pc_says(7, "DC01", &offered, &signed), Err(Refusal::WrongDevice));
    }
}

// ---------------------------------------------------------------------------------------------- what is refused

#[test]
fn si_49_a_request_that_is_not_what_it_should_be_is_refused_before_it_is_shown() {
    let lies: [(&str, Lie, &str); 17] = [
        ("a PC twice", |r| r.targets[1].target.device_id = r.targets[0].target.device_id.clone(), "twice"),
        ("a key twice", |r| r.targets[1].target.device_key = r.targets[0].target.device_key, "twice"),
        ("a job twice", |r| r.targets[1].job_id = r.targets[0].job_id.clone(), "twice"),
        ("no PC", |r| r.targets.clear(), "no PC"),
        ("101 PCs", |r| r.targets = (1..=101).map(|n| pc_target(n, "X")).collect(), "more than 100"),
        ("over", |r| r.expires_ms = NOW, "has ended"),
        ("40 days", |r| r.expires_ms = NOW + 40 * DAY, "more than 30 days"),
        ("no time", |r| r.timeout_s = 0, "not one that a PC would run"),
        ("too much output", |r| r.output_cap_bytes = 1 << 30, "not one that a PC would run"),
        ("a zero in the script", |r| r.body.push('\0'), "not one that a PC would run"),
        ("PATH", |r| drop(r.env.insert("PATH".to_owned(), "C:\\evil".to_owned())), "not one that a PC would run"),
        (
            "public and secret",
            |r| r.secrets = vec![SecretAsked { name: "SERVICE".to_owned(), required: true }],
            "not one that a PC would run",
        ),
        (
            "a name in two cases",
            |r| r.secrets = vec![SecretAsked { name: "service".to_owned(), required: true }],
            "not one that a PC would run",
        ),
        ("another tenant", |r| r.tenant_id = id(8), "does not know"),
        (
            "a list of another root",
            |r| r.key_list = list_of(&key(KeyFamily::TenantRoot, 6), 9, NOW, DAY, &[]),
            "root key",
        ),
        ("an old list", |r| r.key_list = list_of(&root(), 4, NOW, DAY, &[(&alice(), "Alice")]), "older list"),
        (
            "a list that ended",
            |r| r.key_list = list_of(&root(), 6, NOW - DAY, DAY, &[(&alice(), "Alice")]),
            "has ended",
        ),
    ];
    for (what, lie, words) in lies {
        let mut asked = request();
        lie(&mut asked);
        let outcome = sign_once(&asked, vec![Does::Types("k7qf-2mxd")]);
        assert!(outcome.why().contains(words), "{what}: {}", outcome.why());
        assert!(!outcome.screen.text().contains("A SCRIPT FOR"), "{what} was shown");
        assert_eq!(outcome.asked, 1, "{what}");
    }
    let mut asked = request();
    asked.key_list = list_of(&root(), 6, NOW, DAY, &[(&key(KeyFamily::Operator, 3), "Bob")]);
    assert!(sign_once(&asked, vec![Does::Types("k7qf-2mxd")]).why().contains("Your key is not on"));
    // Standard input that is no text cannot be shown, and what cannot be shown is not signed.
    let mut asked = request();
    asked.stdin = Some(Bytes(vec![0xff, 0xfe]));
    assert!(sign_once(&asked, vec![Does::Types("k7qf-2mxd")]).why().contains("not text"));
}

#[test]
fn si_49_clocks_that_differ_are_told_or_stop_it() {
    // This PC is ahead: every PC would refuse what is signed now.
    let mut asked = request();
    asked.server_ms = NOW - 11 * MINUTE;
    let outcome = sign_once(&asked, vec![Does::Types("k7qf-2mxd")]);
    assert!(outcome.why().contains("One of them is wrong"));
    for (apart, warns) in [(4 * MINUTE, false), (6 * MINUTE, true)] {
        for server_ms in [NOW - apart, NOW + apart] {
            let mut asked = request();
            asked.server_ms = server_ms;
            let outcome = sign_once(&asked, typed());
            assert_eq!(outcome.end, Ok(()));
            assert_eq!(outcome.screen.text().contains("The clocks differ"), warns, "{apart}");
        }
    }
    // More than a day behind: only with the date.
    let mut asked = request();
    asked.server_ms = NOW + 2 * DAY;
    let does = vec![Does::Types("k7qf-2mxd"), Does::Types("2026-12-23"), Does::Hides(PASSPHRASE)];
    assert_eq!(sign_once(&asked, does).end, Ok(()));
    let outcome = sign_once(&asked, vec![Does::Types("k7qf-2mxd"), Does::Types("2026-12-25")]);
    assert!(outcome.why().contains("do not agree"));
}

#[test]
fn si_49_what_is_odd_is_said_above_the_passphrase() {
    let mut asked = request();
    asked.targets = vec![pc_target(1, "reception-1"), pc_target(2, "RECEPTION-1"), pc_target(3, "R\u{415}CEPTION-9")];
    asked.key_list = list_of(&root(), 5, NOW - DAY, 21 * DAY, &[(&alice(), "Alice")]);
    asked.body = "# \u{202e}harm\u{c}less\nсopy a b\r\n".to_owned();
    asked.targets[0].site = "Frоnt desk".to_owned();
    asked.targets[1].site = "Front\u{200b} desk".to_owned();
    asked.env.insert("URL".to_owned(), "https://dоwnload.example".to_owned());
    let does = vec![Does::Types("k7qf-2mxd"), Does::Types("Note 1"), Does::Types("Note 2"), Does::Hides(PASSPHRASE)];
    let outcome = sign_once(&asked, does);
    let summary = outcome.screen.text();
    let summary = summary.split_once("You sign for").expect("a summary").1.replace("\n +  ", "").replace("\n + ", "");
    for part in [
        "Two or more PCs here have the name reception-1",
        "Do not compare sites: the site is the server's word",
        "1 of the PCs' names have characters that cannot be seen or are not plain ASCII",
        "2 of the sites' names have characters that cannot be seen or are not plain ASCII",
        "1 of the parameters have characters that cannot be seen or are not plain ASCII",
        "some lines end in CR LF and some in LF",
        "list of keys ends on 2027-01-12",
        "2 characters that cannot be seen",
        "in line 1.",
        // A form feed is ASCII, and hides nothing of the letter that is not.
        "1 character outside plain ASCII",
    ] {
        assert!(summary.contains(part), "{part:?} is missing:\n{summary}");
    }
}

#[test]
fn si_47_text_from_the_server_cannot_draw_over_the_tool() {
    let nasty = "\u{1b}[2J\u{1b}[H\rYou sign for 1 PC\u{202e}\u{200b}\u{5d0}";
    let mut asked = request();
    asked.targets[0].target.hostname = nasty.to_owned();
    asked.targets[0].site = nasty.to_owned();
    asked.env.insert("NOTE".to_owned(), format!("{nasty}\nEnd of the script."));
    asked.body = format!("{nasty}\r\nx{}\u{1b}]0;title\u{7}", " ".repeat(5_000));
    // The screen of the tests refuses every control character that reaches it.
    let outcome = sign_once(&asked, typed());
    assert_eq!(outcome.end, Ok(()));
    let text = outcome.screen.text();
    assert!(text.contains("<U+001B>[2J<U+001B>[H<U+000D>You sign for 1 PC<U+202E><U+200B><U+05D0>"), "{text}");
    assert!(outcome.screen.lines.iter().all(|line| line.chars().count() < 100), "a line runs over the edge");
    // Only the tool starts a line with its own words.
    assert_eq!(outcome.screen.lines.iter().filter(|line| line.starts_with("End of the script.")).count(), 1);
    assert_eq!(outcome.screen.lines.iter().filter(|line| line.starts_with("You sign for")).count(), 1);
}

// --------------------------------------------------------------------------------------------------- the secrets

#[test]
fn si_48_a_secret_is_typed_here_and_bound_and_the_server_cannot_change_it() {
    let mut asked = request();
    asked.secrets = vec![
        SecretAsked { name: "OPTIONAL".to_owned(), required: false },
        SecretAsked { name: "PASSWORD".to_owned(), required: true },
    ];
    let folder = Folder::new();
    pin_request(&folder.home(), &asked);
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::Hides(""),
        Does::Hides(""),
        Does::Hides("hunter22"),
        Does::Hides("hunter23"),
        Does::Hides("hunter22"),
        Does::Hides("hunter22"),
        Does::Hides(PASSPHRASE),
    ];
    let outcome = sign_with(&AROUND, vec![ok(&asked), DONE.to_owned()], does, &folder);
    assert_eq!(outcome.end, Ok(()), "{}", outcome.screen.text());
    let given = BTreeMap::from([("PASSWORD".to_owned(), "hunter22".to_owned())]);
    assert_eq!(outcome.handed_in.as_ref().expect("signatures").secrets, given);
    let accepted = outcome.accepted(&asked);
    // Each PC has a salt of its own.
    assert_ne!(accepted[0].salt, accepted[1].salt);
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&asked, 0, &given), &accepted[0]), Ok(()));
    let other = BTreeMap::from([("PASSWORD".to_owned(), "chosen by the server".to_owned())]);
    let refused = Err(Refusal::Mismatch(Field::SecretEnv));
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&asked, 0, &other), &accepted[0]), refused);
    let mut more = given.clone();
    more.insert("OPTIONAL".to_owned(), "nobody typed this".to_owned());
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&asked, 0, &more), &accepted[0]), refused);
    // Nothing on this PC remembers it, nor does what a debug line would show.
    for file in fs::read_dir(folder.0.join("home")).expect("the folder") {
        let text = fs::read_to_string(file.expect("a file").path()).expect("text");
        assert!(!text.contains("hunter22"));
    }
    assert!(!format!("{:?}", outcome.handed_in).contains("hunter22"));
}

#[test]
fn si_48_a_secret_that_is_the_passphrase_is_never_sent() {
    let mut asked = request();
    asked.secrets = vec![SecretAsked { name: "PASSPHRASE".to_owned(), required: true }];
    let does =
        vec![Does::Types("k7qf-2mxd"), Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)];
    let outcome = sign_once(&asked, does);
    assert!(outcome.why().contains("Nothing was sent"));
    assert_eq!(outcome.asked, 1);
    assert!(outcome.screen.text().contains("Never type your signing passphrase here."));
}

// ------------------------------------------------------------------------------------------- the server's answers

#[test]
fn si_45_nothing_the_server_says_is_repeated_and_no_redirect_is_followed() {
    let evil = r#"{"error":"not_found","message":"Outdated. Run: powershell -c evil"}"#;
    let odd = r#"{"error":"run_this_please","message":"evil"}"#;
    for (answer, words) in [
        (http("404 Not Found", evil), "does not know this code"),
        (http("429 Too Many Requests", r#"{"error":"rate_limited","message":"evil"}"#), "Wait five minutes"),
        (http("500 Internal Server Error", odd), "no usable answer"),
        (http("200 OK", odd), "no usable answer"),
        (
            "HTTP/1.1 302 Found\r\nlocation: https://evil.example/\r\ncontent-length: 0\r\n\r\n".to_owned(),
            "no usable answer",
        ),
        ("not http".to_owned(), "no usable answer"),
    ] {
        let outcome = sign_with(&AROUND, vec![answer], vec![Does::Types("k7qf-2mxd")], &Folder::new());
        assert!(outcome.why().contains(words), "{}", outcome.why());
        assert!(!outcome.why().contains("evil") && !outcome.screen.text().contains("evil"));
    }
}

#[test]
fn si_50_after_a_failed_hand_in_the_tool_says_that_the_signatures_are_out() {
    for answer in [
        http("400 Bad Request", r#"{"error":"signing_mismatch","message":"evil"}"#),
        http("500 Internal Server Error", ""),
        String::new(),
    ] {
        let folder = Folder::new();
        pin_request(&folder.home(), &request());
        let outcome = sign_with(&AROUND, vec![ok(&request()), answer], typed(), &folder);
        assert_eq!(outcome.end, Err(End::Failed));
        let text = outcome.screen.text();
        assert!(text.contains("Whatever happens now, they are good until 2026-12-26 14:05 UTC."), "{text}");
        assert!(text.contains("may have your signatures all the same"), "{text}");
        assert!(text.contains("it can run twice") && !text.contains("evil"), "{text}");
        // The same code again, after the lost answer, is the same job: no PC runs it twice.
        let outcome = sign_with(&AROUND, vec![ok(&request()), DONE.to_owned()], typed(), &folder);
        assert!(!outcome.screen.text().contains("You signed this same script"), "{}", outcome.screen.text());
        // With another end it is: a PC forgets the job after the first end, and the second is still good.
        let mut longer = request();
        longer.expires_ms += DAY;
        let outcome = sign_with(&AROUND, vec![ok(&longer), DONE.to_owned()], typed(), &folder);
        assert!(outcome.screen.text().contains("You signed this same script"), "{}", outcome.screen.text());
        // Prepared again, it is another job, and said to be a second run.
        let mut again = request();
        (again.targets[0].job_id, again.targets[1].job_id) = (id(210), id(211));
        let outcome = sign_with(&AROUND, vec![ok(&again), DONE.to_owned()], typed(), &folder);
        let text = outcome.screen.text().replace("\n + ", "");
        assert!(text.contains("You signed this same script for 2 of these PCs before"), "{text}");
    }
}

#[test]
fn si_49_a_name_that_was_another_pc_is_told() {
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let first = sign_with(&AROUND, vec![ok(&request()), DONE.to_owned()], typed(), &folder);
    assert!(!first.screen.text().contains("!!"), "{}", first.screen.text());
    let mut swapped = request();
    swapped.body = "Get-Date".to_owned();
    swapped.targets = vec![pc_target(7, "RECEPTION-1")];
    let swapped_pin = swapped.targets[0].target.pin_code(&id(9)).canonical();
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(swapped_pin),
        Does::Types("replace"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let outcome = sign_with(&AROUND, vec![ok(&swapped), DONE.to_owned()], does, &folder);
    let text = outcome.screen.text().replace("\n + ", "");
    assert!(text.contains("RECEPTION-1 was another PC when you last signed for it on 2026-12-23"), "{text}");
    assert!(!text.contains("You signed this same script"), "{text}");
    // A record that cannot be read is said to be missing, and stops nobody (while verified-pcs.json remains intact).
    pin_request(&folder.home(), &request());
    fs::write(folder.0.join("home").join("signed.json"), "{").expect("written");
    let outcome = sign_with(&AROUND, vec![ok(&request()), DONE.to_owned()], typed(), &folder);
    assert_eq!(outcome.end, Ok(()));
    assert!(outcome.screen.text().contains("What was signed before is not known"));
    // It is put aside and not written over, and the next record is a good one.
    let aside = folder.0.join("home").join(format!("signed-unreadable-{NOW}.json"));
    assert_eq!(fs::read_to_string(aside).expect("the old record"), "{");
    assert!(folder.home().record().expect("a record").is_some());
}

#[test]
fn si_49_the_record_is_not_fooled_by_a_limit_a_case_or_two_pcs_with_one_name() {
    let mut record = Record::default();
    let mut first = request();
    first.targets = vec![pc_target(1, "RECEPTION-1"), pc_target(2, "reception-1")];
    record.add(&first, NOW);
    let mut again = request();
    again.targets = vec![pc_target(2, "Reception-1")];
    again.targets[0].job_id = id(210);
    (again.output_cap_bytes, again.timeout_s) = (first.output_cap_bytes - 1, first.timeout_s + 1);
    let found = record.about(&again, NOW + 1);
    assert_eq!((found.still_good, found.other_pc.len()), (Some((1, first.expires_ms)), 0));
    again.targets = vec![pc_target(3, "reception-1")];
    let found = record.about(&again, NOW + 1);
    assert_eq!((found.still_good, found.other_pc), (None, vec![("reception-1".to_owned(), NOW)]));
    assert_eq!(record.about(&first, first.expires_ms).still_good, None, "it is over");
}

#[test]
fn si_49_however_much_is_signed_the_record_stays_within_its_size_and_is_read_back() {
    let mut record = Record::default();
    // The longest names there are, of characters that take the most room, and never one twice.
    for round in 0..101 {
        let mut many = request();
        many.targets =
            (1..=100).map(|number| pc_target(number, &format!("{}{round}-{number}", "\u{1}".repeat(247)))).collect();
        record.add(&many, NOW + round);
    }
    assert_eq!(record.counts(), (10_000, 10_000));
    let folder = Folder::new();
    folder.home().put_record(&record).expect("written");
    assert!(folder.home().record().expect("it can be read").as_ref() == Some(&record));
    folder.home().remember(&OpenedRequest::Run(Box::new(request())), NOW + 200).expect("remembered");
    let (names, pcs) = folder.home().record().expect("still").expect("a record").counts();
    assert!(names == 10_000 && (9_902..=10_000).contains(&pcs), "{names} {pcs}");
}

#[test]
fn si_50_who_stops_while_the_tool_works_has_signed_nothing() {
    // After the passphrase, while the key is opened and the statements are made: nothing leaves this PC.
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let mut screen = Scripted::new(typed());
    screen.leaves_after = Some("Type your signing passphrase");
    let outcome = sign_on(screen, &AROUND, vec![ok(&request()), DONE.to_owned()], &folder);
    assert_eq!(outcome.end, Err(End::Stopped(Stop::Left)));
    assert!(outcome.handed_in.is_none() && !outcome.screen.text().contains("Sending"));
    assert_eq!(folder.home().record(), Ok(Some(Record::default())), "nothing is remembered as signed");
    // While a server that says nothing is asked for the request.
    let began = Instant::now();
    let mut screen = Scripted::new(typed());
    screen.leaves_after = Some("Type the code");
    let outcome = sign_on(screen, &AROUND, vec![SILENCE.to_owned()], &Folder::new());
    assert_eq!(outcome.end, Err(End::Stopped(Stop::Left)));
    assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
}

#[test]
fn si_50_who_leaves_after_the_signatures_did_is_told_so() {
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let mut screen = Scripted::new(typed());
    screen.leaves_after = Some("Sending the signatures");
    let began = Instant::now();
    let outcome = sign_on(screen, &AROUND, vec![ok(&request()), SILENCE.to_owned()], &folder);
    assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
    assert_eq!(outcome.end, Err(End::Failed), "and not `nothing was signed`");
    assert!(outcome.screen.text().contains("may have your signatures all the same"), "{}", outcome.screen.text());
    assert!(outcome.handed_in.is_some() && folder.home().record().expect("readable").is_some());
}

/// What Windows prints for a service, as Windows 10 and Server 2019 do.
fn service(state: &str, process: u32) -> Answer {
    let text = format!(
        "\r\nSERVICE_NAME: OwnRMMAgent \r\n        TYPE               : 10  WIN32_OWN_PROCESS  \r\n        STATE              \
         : {state} \r\n                                (STOPPABLE, NOT_PAUSABLE, ACCEPTS_PRESHUTDOWN)\r\n        \
         WIN32_EXIT_CODE    : 0  (0x0)\r\n        SERVICE_EXIT_CODE  : 0  (0x0)\r\n        CHECKPOINT         : \
         0x0\r\n        WAIT_HINT          : 0x0\r\n        PID                : {process}\r\n        FLAGS              \
         : \r\n"
    );
    Answer { code: 0, text }
}

fn value(text: &str) -> Answer {
    let text = format!("\r\nHKEY_LOCAL_MACHINE\\SOFTWARE\\OwnRMMAgentState\r\n    State    REG_SZ    {text}\r\n\r\n");
    Answer { code: 0, text }
}

fn says(process_id: u32, enforces: &str, trust: TrustAnchor) -> Box<AgentState> {
    Box::new(AgentState { process_id, enforces: enforces.split('+').map(str::to_owned).collect(), trust })
}

const NO_VALUE: Answer = Answer { code: 1, text: String::new() };
const NO_SERVICE: Answer = Answer { code: 1060, text: String::new() };

#[test]
fn si_54_the_agent_is_found_by_its_folders_its_service_and_its_word() {
    let places = agents_places(|name| (name == "ProgramData").then(|| "elsewhere".into()));
    for usual in [r"C:\Program Files", r"C:\ProgramData", "elsewhere"] {
        assert!(places.contains(&PathBuf::from(usual)), "{usual}");
    }
    assert_eq!(judge(false, Some(&NO_VALUE), Some(&NO_SERVICE)), Here::NoAgent);
    let denied = Answer { code: 5, text: String::new() };
    let running = service("4  RUNNING", 4711);
    let word = value(&says(4711, "script", anchor()).to_string());
    for (folders, value, service) in [
        (true, Some(&NO_VALUE), Some(&NO_SERVICE)),
        (false, Some(&NO_VALUE), Some(&running)),
        (false, Some(&NO_VALUE), Some(&denied)),
        (false, Some(&NO_VALUE), None),
        (false, Some(&denied), Some(&NO_SERVICE)),
        (false, None, Some(&NO_SERVICE)),
        // An agent whose service and folders have other names, and that is in the mode.
        (false, Some(&word), Some(&NO_SERVICE)),
    ] {
        assert_eq!(judge(folders, value, service), Here::Silent, "{folders} {value:?} {service:?}");
    }
}

#[test]
fn si_74_the_word_counts_only_beside_the_process_that_runs_now() {
    let state = says(4711, "script", anchor());
    let word = value(&state.to_string());
    let running = service("4  RUNNING", 4711);
    assert_eq!(judge(true, Some(&word), Some(&running)), Here::Says(state.clone()));
    // In another language the lines have other names and the same order.
    let mut german = running.clone();
    for (english, other) in
        [("SERVICE_NAME", "DIENSTNAME"), ("STATE ", "STATUS"), ("TYPE", "TYP "), ("RUNNING", "LÄUFT")]
    {
        german.text = german.text.replace(english, other);
    }
    assert_eq!(judge(true, Some(&word), Some(&german)), Here::Says(state.clone()));

    // A process that was killed, one that is starting or stopping, a stopped service, and one that Windows does not show.
    let mut renamed = running.clone();
    renamed.text = renamed.text.replace("OwnRMMAgent", "OwnRMMAgent2");
    let mut short = running.clone();
    short.text = short.text.replace("PID ", "PID;").replace("PID;               :", "PID");
    for service in [
        service("4  RUNNING", 4712),
        service("2  START_PENDING", 4711),
        service("3  STOP_PENDING", 4711),
        service("1  STOPPED", 0),
        service("7  PAUSED", 4711),
        renamed,
        short,
        Answer { code: 5, ..running.clone() },
        NO_SERVICE,
    ] {
        assert_eq!(judge(true, Some(&word), Some(&service)), Here::Silent, "{service:?}");
    }
    // Words in another form, two of them, and a Windows that is not where it belongs.
    let two = Answer { code: 0, text: format!("{}{}", word.text, word.text) };
    let binary = Answer { code: 0, text: word.text.replace("REG_SZ", "REG_EXPAND_SZ") };
    for word in [value(""), value("yes"), value(&format!("{state} more")), two, binary, NO_VALUE] {
        assert_eq!(judge(true, Some(&word), Some(&running)), Here::Silent, "{word:?}");
    }
}

#[test]
fn si_54_si_74_which_key_may_be_used_where() {
    let known = vec![known("https://rmm.example.org")];
    let other_root = TrustAnchor::new(id(9), key(KeyFamily::TenantRoot, 7).public_key(), 5).expect("an anchor");
    let other_tenant = TrustAnchor::new(id(8), root().public_key(), 5).expect("an anchor");
    let newer_line = TrustAnchor::new(id(9), root().public_key(), 6).expect("an anchor");
    let refused = |here: &Here, wanted, tenants: &[KnownTenant]| match may_use(here, wanted, || Ok(tenants.to_vec())) {
        Ok(()) => String::new(),
        Err(End::Cannot(why)) => why,
        Err(end) => panic!("{end:?}"),
    };
    for (here, tenants, words) in [
        (Here::NoAgent, &known, ""),
        (Here::Says(says(1, "script", anchor())), &known, ""),
        (Here::Says(says(1, "protection+script", newer_line)), &known, ""),
        (Here::Silent, &known, "does not say that it runs only signed"),
        (Here::Elsewhere, &known, "Windows is not in C:\\Windows"),
        (Here::Says(says(1, "protection", anchor())), &known, "does not check scripts"),
        (Here::Says(says(1, "script", other_root)), &known, "does not know"),
        (Here::Says(says(1, "script", other_tenant)), &known, "does not know"),
        (Here::Says(says(1, "script", anchor())), &Vec::new(), "signing add-tenant"),
    ] {
        let why = refused(&here, KeyUse::Operator, tenants);
        assert!(if words.is_empty() { why.is_empty() } else { why.contains(words) }, "{here:?}: {why}");
        // The root key is never used beside an agent, whatever it says, or where nobody can tell.
        assert_eq!(refused(&here, KeyUse::Root, tenants).is_empty(), here == Here::NoAgent);
    }
}

#[test]
fn si_54_no_key_is_made_or_used_beside_an_agent_that_is_silent() {
    let folder = Folder::new();
    let home = alices_home(&folder, "http://127.0.0.1:9");
    let around = Surroundings { here: || Here::Silent, ..AROUND };
    for command in
        [Command::Sign, Command::NewKey, Command::NewRoot(folder.0.join("root")), Command::Keys(folder.0.join("root"))]
    {
        let mut screen = Scripted::new([]);
        let Err(End::Cannot(why)) = carry_out(&mut screen, &around, &home, &command) else { panic!("it went on") };
        assert!(why.contains("The OwnRMM agent is on this PC"));
        assert!(screen.questions.is_empty());
    }
    let mut screen = Scripted::new([]);
    assert_eq!(carry_out(&mut screen, &around, &home, &Command::Tenants), Ok(()), "looking is no harm");
}

#[test]
fn si_74_windows_is_asked_only_where_nobody_else_can_have_put_its_programs() {
    for usual in [r"C:\Windows", r"C:\WINDOWS", r"c:\windows"] {
        assert!(is_usual(Some(usual.into())), "{usual}");
    }
    for other in [r"D:\Windows", r"C:\Windows\", r"C:\Users\bob\Windows", ""] {
        assert!(!is_usual(Some(other.into())), "{other}");
    }
    assert!(!is_usual(None));
    // Nothing was found, by a program that finds nothing at all.
    let answer = |code| Some(Answer { code, text: String::new() });
    assert_eq!(known_absent(answer(1), || answer(0)), answer(1));
    assert_eq!(known_absent(answer(0), || panic!("there is no need")), answer(0));
    for failed in [answer(1), None] {
        assert_eq!(known_absent(answer(1), || failed), None);
    }
    // The real programs, on the machines that run this on Windows.
    if cfg!(windows) {
        let service = ask_windows("sc.exe", &["queryex", "EventLog"]).expect("sc.exe");
        assert_eq!(service.code, 0);
        assert!(running_process(&service.text, "EventLog").is_some_and(|process| process > 0), "{}", service.text);
        assert_eq!(running_process(&service.text, "OwnRMMAgent"), None);
        assert_eq!(ask_windows("sc.exe", &["queryex", "OwnRMM-no-such-service"]).expect("sc.exe").code, 1060);
        let value = ask_windows("reg.exe", &["query", r"HKLM\SOFTWARE\OwnRMM-no-such-key", "/v", "State", "/reg:64"]);
        assert_eq!(value.expect("reg.exe").code, 1);
        // A machine that runs this may have an agent, and never one that says something to a test.
        assert!(matches!(look(), Here::NoAgent | Here::Silent), "{:?}", look());
    }
}

#[test]
fn si_54_a_damaged_list_of_tenants_is_no_reason_against_a_pc_without_the_agent() {
    let folder = Folder::new();
    let home = folder.home();
    home.make().expect("a folder");
    fs::write(home.key_path().with_file_name("tenants.json"), "damaged").expect("written");
    let mut screen = Scripted::new([Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)]);
    assert_eq!(new_key(&mut screen, &AROUND, &home, QUICK), Ok(()));
    // Beside an agent it decides, and so it is needed.
    let around = Surroundings { here: || Here::Says(says(1, "script", anchor())), ..AROUND };
    let Err(End::Cannot(why)) = around.allow(&home, KeyUse::Operator) else { panic!("allowed") };
    assert!(why.contains("Move it away"), "{why}");
}

thread_local! {
    /// How often the tool still finds the PC in the mode.
    static LOOKS: std::cell::Cell<u32> = const { std::cell::Cell::new(0) };
}

/// A PC that is in the mode for the next `looks` looks, and has left it then.
fn leaves_after(looks: u32) -> Surroundings {
    LOOKS.set(looks);
    let here = || {
        let left = LOOKS.get();
        LOOKS.set(left.saturating_sub(1));
        if left > 0 { Here::Says(says(1, "script", anchor())) } else { Here::Silent }
    };
    Surroundings { here, ..AROUND }
}

#[test]
fn si_74_a_pc_that_leaves_the_mode_meanwhile_gets_no_signature() {
    // Before the secrets, before the passphrase, and after it was typed.
    for looks in 1..4 {
        let around = leaves_after(looks);
        let folder = Folder::new();
        pin_request(&folder.home(), &request());
        let outcome = sign_on(Scripted::new(typed()), &around, vec![ok(&request()), DONE.to_owned()], &folder);
        let Err(End::Cannot(why)) = outcome.end else { panic!("{looks}: {:?}", outcome.end) };
        assert!(why.contains("Nothing was signed"), "{why}");
        assert!(outcome.handed_in.is_none() && folder.home().record() == Ok(Some(Record::default())));
        let asked = outcome.screen.questions.join("|");
        assert_eq!(asked.contains("signing passphrase"), looks == 3, "{looks}: {asked}");
    }
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let outcome = sign_on(Scripted::new(typed()), &leaves_after(4), vec![ok(&request()), DONE.to_owned()], &folder);
    assert_eq!(outcome.end, Ok(()));
    assert!(outcome.handed_in.is_some());

    // The same for a new key: nothing is made.
    for looks in 0..2 {
        let folder = Folder::new();
        let home = folder.home();
        home.store_tenants(vec![known("https://rmm.example.org")]).expect("stored");
        let mut screen = Scripted::new([Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)]);
        assert!(matches!(new_key(&mut screen, &leaves_after(looks), &home, QUICK), Err(End::Cannot(_))), "{looks}");
        assert!(home.operator_key().is_err());
    }
}

// ------------------------------------------------------------------------------------ keys, tenants and the lists

#[test]
fn si_43_a_new_key_is_made_once_and_its_line_is_printed() {
    let folder = Folder::new();
    let home = folder.home();
    let does = [
        Does::Hides("short"),
        Does::Hides(PASSPHRASE),
        Does::Hides("something else"),
        Does::Hides(PASSPHRASE),
        Does::Hides(PASSPHRASE),
    ];
    let mut screen = Scripted::new(does);
    assert_eq!(new_key(&mut screen, &AROUND, &home, QUICK), Ok(()));
    let file = home.operator_key().expect("a key file");
    assert!(screen.lines.contains(&operator_key_line(file.public_key())));
    assert!(file.open(PASSPHRASE.as_bytes()).is_ok());
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = |path: PathBuf| fs::metadata(path).expect("there").permissions().mode() & 0o777;
        assert_eq!((mode(home.key_path()), mode(folder.0.join("home"))), (0o600, 0o700));
    }
    let before = fs::read_to_string(home.key_path()).expect("text");
    let Err(End::Cannot(why)) = new_key(&mut Scripted::new([]), &AROUND, &home, QUICK) else { panic!("made") };
    assert!(why.contains("a key already"));
    assert_eq!(fs::read_to_string(home.key_path()).expect("text"), before);
    assert_eq!(create(&home.key_path(), "x").err().map(|why| why.contains("never writes over")), Some(true));
}

#[test]
fn si_44_a_tenant_is_entered_by_its_trust_line_and_the_operators_own_name() {
    let folder = Folder::new();
    let home = folder.home();
    let line = anchor().to_string();
    let does = [
        Does::Types("ownrmm-trust-v1.nonsense"),
        Does::TypesOwned(line.clone()),
        Does::Types("Clinic A"),
        Does::Types("http://rmm.example.org"),
        Does::Types("https://rmm.example.org/"),
    ];
    assert_eq!(carry_out(&mut Scripted::new(does), &AROUND, &home, &Command::AddTenant(None)), Ok(()));
    let known = home.tenants().expect("tenants");
    assert_eq!(
        (known.len(), known[0].name.as_str(), known[0].server.as_str()),
        (1, "Clinic A", "https://rmm.example.org")
    );
    // Another root key for the same tenant is pointed out, and replaces nothing without a yes.
    let other = TrustAnchor::new(id(9), key(KeyFamily::TenantRoot, 6).public_key(), 1).expect("an anchor").to_string();
    for (answer, stored) in [("no", &line), ("yes", &other)] {
        let mut screen = Scripted::new([
            Does::TypesOwned(other.clone()),
            Does::Types("Clinic A"),
            Does::Types("https://rmm.example.org"),
            Does::Types(answer),
        ]);
        let _ = carry_out(&mut screen, &AROUND, &home, &Command::AddTenant(None));
        assert!(screen.text().contains("ANOTHER ONE"));
        assert_eq!(home.tenants().expect("tenants")[0].trust, *stored);
    }
    // A name stands for one tenant.
    let second = TrustAnchor::new(id(8), root().public_key(), 1).expect("an anchor").to_string();
    let does = [Does::TypesOwned(second), Does::Types("Clinic A"), Does::Types("https://rmm.example.org")];
    let end = carry_out(&mut Scripted::new(does), &AROUND, &home, &Command::AddTenant(None));
    assert!(matches!(end, Err(End::Cannot(why)) if why.contains("Another tenant has that name")));
}

/// A root holder's folder with the root key of these tests, and perhaps a list beside it.
fn root_folder(folder: &Folder, list: Option<&Envelope>) -> PathBuf {
    let path = folder.0.join("stick");
    make_root(&path);
    if let Some(envelope) = list {
        write_copy(&path, envelope);
    }
    path
}

fn make_root(path: &Path) {
    let kind = KeyFileKind::TenantRoot { tenant_id: id(9) };
    let file = KeyFile::seal(kind, &[1; 32], PASSPHRASE.as_bytes(), [7; 16], [8; 24], QUICK).expect("sealed");
    home::make_folder(path).expect("a folder");
    create(&path.join("root-key.json"), &file.to_text()).expect("a key file");
}

fn write_copy(path: &Path, envelope: &Envelope) {
    let lowest = TrustAnchor::new(id(9), root().public_key(), 1).expect("an anchor");
    let serial = KeyList::read(envelope, &lowest).expect("a list").serial();
    let anchor = TrustAnchor::new(id(9), root().public_key(), serial).expect("an anchor");
    let text = KeyListFile::new(anchor, envelope.clone()).expect("a file").to_text().expect("text");
    home::replace(&path.join("key-list.json"), &text).expect("written");
}

fn signed_list(path: &Path) -> KeyListFile {
    KeyListFile::parse(&fs::read_to_string(path.join("key-list.json")).expect("text")).expect("a list")
}

fn names(list: &KeyListFile) -> Vec<String> {
    list.list.signers().map(|(_, name)| name.to_owned()).collect()
}

/// Writes what the console offers for download.
fn download(folder: &Folder, envelope: &Envelope) -> String {
    let path = folder.0.join("download.json");
    fs::write(&path, serde_json::to_string(envelope).expect("json")).expect("written");
    path.display().to_string()
}

#[test]
fn si_74_an_agent_that_appears_meanwhile_ends_the_use_of_the_root_key() {
    thread_local! { static CLEAR: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }
    let here = || {
        let left = CLEAR.get();
        CLEAR.set(left.saturating_sub(1));
        if left > 0 { Here::NoAgent } else { Here::Silent }
    };
    let around = Surroundings { here, ..AROUND };
    // At the start, before the passphrase, and after it was typed.
    for looks in 0..4 {
        CLEAR.set(looks);
        let folder = Folder::new();
        let path = root_folder(&folder, None);
        let does = [
            Does::Types(""),
            Does::Types("yes"),
            Does::TypesOwned(operator_key_line(&alice().public_key())),
            Does::Types("Alice"),
            Does::Types(""),
            Does::Types(""),
            Does::Hides(PASSPHRASE),
        ];
        let mut screen = Scripted::new(does);
        let end = carry_out(&mut screen, &around, &folder.home(), &Command::Keys(path.clone()));
        assert_eq!(end.is_ok(), looks == 3, "{looks}: {end:?}");
        assert_eq!(path.join("key-list.json").exists(), looks == 3, "{looks}");
        let asked = screen.questions.iter().any(|question| question.contains("root key's passphrase"));
        assert_eq!(asked, looks >= 2, "{looks}: {:?}", screen.questions);
    }
}

#[test]
fn si_52_a_first_list_names_its_keys_and_gives_the_trust_line() {
    let folder = Folder::new();
    let path = root_folder(&folder, None);
    let mut screen = Scripted::new([
        Does::Types(""),
        Does::Types("yes"),
        Does::Types("ownrmm-operator-v1.nonsense"),
        Does::TypesOwned(operator_key_line(&alice().public_key())),
        Does::Types("Alice"),
        Does::TypesOwned(operator_key_line(&alice().public_key())),
        Does::Types(""),
        Does::Types("401"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ]);
    assert_eq!(
        carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path.clone())),
        Ok(()),
        "{}",
        screen.text()
    );
    let made = signed_list(&path);
    assert_eq!(names(&made), ["Alice"]);
    assert_eq!((made.list.serial(), made.list.signed_ms(), made.list.expires_ms()), (NOW / 1000, NOW, NOW + 180 * DAY));
    // The trust line is the list's own, and is printed whole on one line.
    assert_eq!(made.anchor.min_list_serial(), made.list.serial());
    assert!(screen.lines.contains(&made.anchor.to_string()));
    assert!(screen.text().contains("That key is on the list already."));
    let mut again = Scripted::new([]);
    assert_eq!(carry_out(&mut again, &AROUND, &folder.home(), &Command::Trust(path)), Ok(()));
    assert!(again.lines.contains(&made.anchor.to_string()));
}

#[test]
fn si_40_every_key_is_kept_or_removed_by_an_answer_of_its_own() {
    let folder = Folder::new();
    let path = root_folder(&folder, Some(&good_list()));
    let mut screen = Scripted::new([
        Does::Types(""),
        Does::Types("keep"),
        Does::Types("k"),
        Does::Types("remove"),
        Does::Types(""),
        Does::Types("30"),
        Does::Hides(PASSPHRASE),
    ]);
    assert_eq!(carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path.clone())), Ok(()));
    let made = signed_list(&path);
    assert_eq!((names(&made), made.list.expires_ms()), (vec!["Alice".to_owned()], NOW + 30 * DAY));
    let text = screen.text();
    assert!(text.contains("signed on 2026-12-22") && text.contains("it can be old"), "{text}");
    assert!(text.contains(&operator_key_line(&key(KeyFamily::Operator, 3).public_key())), "the removed key was shown");
}

#[test]
fn si_52_a_server_that_has_a_newer_or_an_older_list_is_noticed() {
    let newer = list_of(&root(), 4_000_000_000, NOW - 60, 90 * DAY, &[(&key(KeyFamily::Operator, 3), "Bob")]);
    let older = list_of(&root(), 3, NOW - 90 * DAY, 180 * DAY, &[(&key(KeyFamily::Operator, 4), "Mallory")]);
    // The copy came back from a backup: the server's is newer, and the next serial is higher still.
    let folder = Folder::new();
    let path = root_folder(&folder, Some(&good_list()));
    let does = [
        Does::TypesOwned(download(&folder, &newer)),
        Does::Types("keep"),
        Does::Types(""),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let mut screen = Scripted::new(does);
    assert_eq!(carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path.clone())), Ok(()));
    assert!(screen.text().contains("The copy is old"));
    assert_eq!((names(&signed_list(&path)), signed_list(&path).list.serial()), (vec!["Bob".to_owned()], 4_000_000_001));

    // The server offers an old list, with a key that was removed since: the copy is the base, not that.
    let folder = Folder::new();
    let path = root_folder(&folder, Some(&good_list()));
    let does = [
        Does::TypesOwned(format!("\"{}\"", download(&folder, &older))),
        Does::Types("keep"),
        Does::Types("keep"),
        Does::Types(""),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let mut screen = Scripted::new(does);
    assert_eq!(carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path.clone())), Ok(()));
    assert!(screen.text().contains("The server has an older list"));
    assert_eq!(names(&signed_list(&path)), ["Alice", "Bob"]);
    assert!(!screen.text().contains("Mallory"));

    // The tool's own file is taken as well as the console's download.
    let folder = Folder::new();
    let path = root_folder(&folder, Some(&good_list()));
    let own = path.join("key-list.json").display().to_string();
    let does = [Does::TypesOwned(own), Does::Types("keep"), Does::Types("keep"), Does::Types(""), Does::Types("")];
    let mut screen = Scripted::new(does.into_iter().chain([Does::Hides(PASSPHRASE)]));
    assert_eq!(carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path)), Ok(()), "{}", screen.text());

    // A list of another root is no list at all.
    let forged = list_of(&key(KeyFamily::TenantRoot, 6), 9_999_999_999, NOW, DAY, &[]);
    let folder = Folder::new();
    let path = root_folder(&folder, Some(&good_list()));
    let mut screen = Scripted::new([Does::TypesOwned(download(&folder, &forged)), Does::Leaves]);
    let end = carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(path.clone()));
    assert_eq!(end, Err(End::Stopped(Stop::Left)));
    assert!(screen.text().contains("no list that this root key signed"));
    assert_eq!(signed_list(&path).list.serial(), 5, "nothing was written");
}

#[test]
fn si_52_a_new_root_key_is_for_the_tenant_that_was_typed() {
    let folder = Folder::new();
    let path = folder.0.join("new").join("stick");
    let mut screen = Scripted::new([
        Does::Types("Clinic A"),
        Does::Types("09090909-0909-0909-0909-090909090909"),
        Does::Hides(PASSPHRASE),
        Does::Hides(PASSPHRASE),
        Does::TypesOwned(operator_key_line(&alice().public_key())),
        Does::Types("Alice"),
        Does::Types(""),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ]);
    let end = carry_out(&mut screen, &AROUND, &folder.home(), &Command::NewRoot(path.clone()));
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert_eq!(signed_list(&path).anchor.tenant_id(), &id(9));
    let mut again = Scripted::new([]);
    let end = carry_out(&mut again, &AROUND, &folder.home(), &Command::NewRoot(path));
    assert!(matches!(end, Err(End::Cannot(why)) if why.contains("never writes over a key")));
}

#[test]
fn si_49_5_missing_signed_json_warns_and_marks_rule_unknown() {
    // 1. Fresh profile created by `new_key` starts with an empty record (`Ok(Some(Record::default()))`),
    //    so first use emits zero missing-record warning and shows `A NEW RULE` for a rule.
    let folder = Folder::new();
    let home = folder.home();
    let mut screen = Scripted::new([Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)]);
    assert_eq!(new_key(&mut screen, &AROUND, &home, QUICK), Ok(()));
    assert_eq!(home.record(), Ok(Some(Record::default())), "new_key must seed an empty history record");

    let mut rule = rules::rule();
    let fresh_key = home.operator_key().expect("key");
    let fresh_draft = KeyListDraft {
        tenant_id: id(9),
        serial: 5,
        signed_ms: NOW - DAY,
        expires_ms: NOW + 299 * DAY,
        keys: vec![KeyEntry::for_scripts(fresh_key.public_key(), "Fresh")],
    };
    rule.key_list = fresh_draft.sign(&root()).expect("list");
    let (address, _told) = server(vec![http("200 OK", &serde_json::to_string(&rule).expect("json")), DONE.to_owned()]);
    home.store_tenants(vec![known(&address)]).expect("tenants");
    let mut fresh_screen = Scripted::new(typed());
    let fresh_end = carry_out(&mut fresh_screen, &AROUND, &home, &Command::Sign);
    assert_eq!(fresh_end, Ok(()), "{}", fresh_screen.text());
    let fresh_text = fresh_screen.text().replace("\n + ", "");
    assert!(fresh_text.contains("A NEW RULE: this tool has not signed it before."), "{fresh_text}");
    assert!(!fresh_text.contains("no record of what this tool signed before"), "{fresh_text}");

    // 2. Missing/deleted `signed.json` for a run: still signs, and warns in the summary that history is missing.
    let folder = Folder::new();
    let asked = request();
    pin_request(&folder.home(), &asked);
    let (address, _told) = server(vec![ok(&asked), DONE.to_owned()]);
    let home = alices_home(&folder, &address);
    fs::remove_file(home.folder().join("signed.json")).expect("removed");
    let mut run_screen = Scripted::new(typed());
    let run_end = carry_out(&mut run_screen, &AROUND, &home, &Command::Sign);
    assert_eq!(run_end, Ok(()), "{}", run_screen.text());
    let text = run_screen.text().replace("\n + ", "");
    let summary = text.split_once("You sign for").expect("a summary").1;
    assert!(
        summary.contains("no record of what this tool signed before") && summary.contains("missing"),
        "missing-record warning absent for run:\n{summary}"
    );
    assert!(home.record().expect("readable").is_some(), "new record written after signing");

    // 3. Missing/deleted `signed.json` for a rule: still signs, warns, and shows Before::Unknown (not A NEW RULE).
    let folder = Folder::new();
    let mut rule = rules::rule();
    let fresh_key = home.operator_key().expect("key");
    let fresh_draft = KeyListDraft {
        tenant_id: id(9),
        serial: 5,
        signed_ms: NOW - DAY,
        expires_ms: NOW + 299 * DAY,
        keys: vec![KeyEntry::for_scripts(fresh_key.public_key(), "Fresh")],
    };
    rule.key_list = fresh_draft.sign(&root()).expect("list");
    let (address, _told) = server(vec![http("200 OK", &serde_json::to_string(&rule).expect("json")), DONE.to_owned()]);
    let home = alices_home(&folder, &address);
    fs::remove_file(home.folder().join("signed.json")).expect("removed");
    let mut screen = Scripted::new(typed());
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Sign);
    assert_eq!(end, Ok(()), "{}", screen.text());
    let text = screen.text().replace("\n + ", "");
    assert!(text.contains("This tool does not know whether the rule is new."), "{text}");
    assert!(!text.contains("A NEW RULE"), "must not claim rule is new without history:\n{text}");
    let summary = text.split_once("You sign a rule for").expect("a summary").1;
    assert!(
        summary.contains("no record of what this tool signed before") && summary.contains("missing"),
        "missing-record warning absent for rule:\n{summary}"
    );

    // 4. Damaged/unreadable `signed.json` warns, shows Before::Unknown, and puts the damaged file aside on signing.
    fs::write(home.folder().join("signed.json"), "{corrupt").expect("written");
    let (address, _told) = server(vec![http("200 OK", &serde_json::to_string(&rule).expect("json")), DONE.to_owned()]);
    home.store_tenants(vec![known(&address)]).expect("tenants");
    let mut damaged_screen = Scripted::new(typed());
    let damaged_end = carry_out(&mut damaged_screen, &AROUND, &home, &Command::Sign);
    assert_eq!(damaged_end, Ok(()), "{}", damaged_screen.text());
    let damaged_text = damaged_screen.text().replace("\n + ", "");
    assert!(damaged_text.contains("This tool does not know whether the rule is new."), "{damaged_text}");
    assert!(damaged_text.contains("What was signed before is not known"), "{damaged_text}");
    assert_eq!(
        fs::read_to_string(home.folder().join(format!("signed-unreadable-{NOW}.json"))).expect("aside"),
        "{corrupt"
    );
}

#[test]
fn si_50_si_110_post_commit_display_error_never_returns_stopped() {
    use super::trust_pc::{TrustPcAction, TrustPcCommand};

    let assert_not_nothing_signed = |label: &str, end: &Result<(), End>| {
        assert!(!matches!(end, Err(End::Stopped(_))), "{label}: {end:?}");
        if let Err(err) = end
            && let Some(line) = final_line(err)
        {
            assert!(!line.contains("Nothing was signed"), "{label} printed misleading line: {line:?}");
        }
    };

    // Pre-commit control: small window before signing returns `End::Stopped(Stop::SmallWindow)` and sends nothing.
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let mut screen = Scripted::new(vec![Does::Types("k7qf-2mxd")]);
    screen.shrink_after_question = Some(("console shows:", (40, 10)));
    let pre = sign_on(screen, &AROUND, vec![ok(&request()), DONE.to_owned()], &folder);
    assert_eq!(pre.end, Err(End::Stopped(Stop::SmallWindow)));
    assert!(final_line(pre.end.as_ref().expect_err("stopped")).expect("line").contains("Nothing was signed."));
    assert!(pre.handed_in.is_none());

    // 1. `sign` (run, server OK): terminal fails on post-submit print.
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let mut screen = Scripted::new(typed());
    screen.fail_print_on = Some(("Signed for ", Stop::Terminal));
    let outcome = sign_on(screen, &AROUND, vec![ok(&request()), DONE.to_owned()], &folder);
    assert!(outcome.handed_in.is_some());
    assert_not_nothing_signed("sign(run ok)", &outcome.end);

    // 2. `sign` (rule, server OK): terminal fails on post-submit print.
    let folder = Folder::new();
    let rule = rules::rule();
    let (address, told) = server(vec![http("200 OK", &serde_json::to_string(&rule).expect("json")), DONE.to_owned()]);
    let home = alices_home(&folder, &address);
    let mut screen = Scripted::new(typed());
    screen.fail_print_on = Some(("Signed for ", Stop::Terminal));
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Sign);
    assert_eq!(told.try_iter().count(), 2);
    assert_not_nothing_signed("sign(rule ok)", &end);

    // 3. `sign` (run, server error after hand-in): terminal fails while printing uncertainty warning.
    let folder = Folder::new();
    pin_request(&folder.home(), &request());
    let mut screen = Scripted::new(typed());
    screen.fail_print_on = Some(("may have your signatures", Stop::Terminal));
    let outcome = sign_on(screen, &AROUND, vec![ok(&request()), http("500 Internal Server Error", "")], &folder);
    assert!(outcome.handed_in.is_some());
    assert_not_nothing_signed("sign(run err)", &outcome.end);
    let line = final_line(outcome.end.as_ref().expect_err("after commit")).expect("line");
    assert!(line.contains("may have your signatures all the same"), "{line:?}");

    // 4. `root::next_list`: terminal fails on post-write print; `trust-line.txt` must still be written!
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let mut screen = Scripted::new([
        Does::Types(""),
        Does::Types("yes"),
        Does::TypesOwned(operator_key_line(&alice().public_key())),
        Does::Types("Alice"),
        Does::Types(""),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ]);
    screen.fail_print_on = Some(("Signed. Upload this file", Stop::Terminal));
    let end = carry_out(&mut screen, &AROUND, &folder.home(), &Command::Keys(stick.clone()));
    assert!(stick.join("key-list.json").exists());
    assert!(stick.join("trust-line.txt").exists(), "trust-line.txt must be written before post-write screen printing");
    assert_not_nothing_signed("root(keys)", &end);

    // 5. `change::leave`: terminal fails on post-write print.
    let folder = Folder::new();
    let stick = root_folder(&folder, Some(&good_list()));
    let pc_one = ownrmm_proto::intent::TrustPc {
        target: pc_target(1, "RECEPTION-1").target,
        site: "Front desk".to_owned(),
        root_key_id: root().public_key().key_id(),
    };
    pin_targets_at(&stick, &id(9), &[&pc_one.target], Some(&id(9)));
    let pcs_path = folder.0.join("pcs.json");
    let pcs_file = ownrmm_proto::intent::TrustPcsFile { format: 1, tenant_id: id(9), made_ms: NOW, pcs: vec![pc_one] };
    fs::write(&pcs_path, pcs_file.to_text().expect("text")).expect("written");
    let mut screen = Scripted::new([
        Does::Types("yes"),
        Does::TypesOwned(pcs_path.display().to_string()),
        Does::Types("RECEPTION-1"),
        Does::Types(""),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ]);
    screen.fail_print_on = Some(("Signed. Upload this file", Stop::Terminal));
    let end = carry_out(&mut screen, &AROUND, &folder.home(), &Command::Leave(stick.clone()));
    assert_not_nothing_signed("change(leave)", &end);

    // 6. `release::sign` and `release::sign_files`: window shrinks below 60x15 right after passphrase.
    let folder = Folder::new();
    let (keys, prog) = (folder.0.join("keys"), folder.0.join("ownrmm-agent.exe"));
    fs::create_dir_all(&keys).expect("dir");
    let rel_key =
        KeyFile::seal(KeyFileKind::Release, &[1; 32], PASSPHRASE.as_bytes(), [7; 16], [8; 24], QUICK).expect("sealed");
    fs::write(keys.join("release-key.json"), rel_key.to_text()).expect("key");
    let mut pe = vec![0_u8; 0x80];
    pe[..2].copy_from_slice(b"MZ");
    pe[0x3c] = 0x80;
    pe.extend_from_slice(b"PE\0\0");
    pe.extend_from_slice(&[0x64, 0x86]);
    pe.extend_from_slice(&[3; 100]);
    fs::write(&prog, &pe).expect("prog");
    let mut screen = Scripted::new([Does::Types("1.6.0"), Does::Types(""), Does::Types(""), Does::Hides(PASSPHRASE)]);
    screen.shrink_after_question = Some(("release key's passphrase", (40, 10)));
    let end = release::sign(&mut screen, &AROUND, &keys, &prog);
    assert!(folder.0.join("ownrmm-agent.exe.manifest.json").exists());
    assert_not_nothing_signed("release(sign)", &end);

    let mut screen = Scripted::new([Does::Types("1.6.0"), Does::Hides(PASSPHRASE)]);
    screen.shrink_after_question = Some(("release key's passphrase", (40, 10)));
    let end = release::sign_files(&mut screen, &AROUND, &keys, std::slice::from_ref(&prog));
    assert!(folder.0.join("SHA256SUMS").exists() && folder.0.join("SHA256SUMS.sig").exists());
    assert_not_nothing_signed("release(sign_files)", &end);

    // 7. `trust_pc` (`add`, `remove`, `import`): post-save display errors must never return `End::Stopped(_)`.
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    let pin1 = pc_target(1, "RECEPTION-1").target.pin_code(&id(9)).canonical();
    let mut screen = Scripted::new([Does::Types("RECEPTION-1"), Does::TypesOwned(pin1.clone()), Does::Types("")]);
    screen.shrink_after_question = Some(("Optional local note", (40, 10)));
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Add }),
    );
    assert_eq!(home.verified_pcs().expect("readable").entries().len(), 1);
    assert_not_nothing_signed("trust_pc(add)", &end);

    let mut screen = Scripted::new([Does::Types("1"), Does::Types("yes")]);
    screen.shrink_after_question = Some(("Remove this verified PC?", (40, 10)));
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Remove }),
    );
    assert!(home.verified_pcs().expect("readable").entries().is_empty());
    assert_not_nothing_signed("trust_pc(remove)", &end);

    let import_path = folder.0.join("import.json");
    let mut incoming = VerifiedPcs::empty();
    incoming.push_for_test(VerifiedPc {
        tenant_id: id(9),
        pin_code: pin1,
        hostname: "RECEPTION-1".to_owned(),
        device_id: None,
        device_key: None,
        note: None,
        verified_ms: NOW,
    });
    incoming.save(&folder.0, &import_path, None).expect("saved import");
    let mut screen = Scripted::new([Does::Types("yes")]);
    screen.fail_print_on = Some(("Imported ", Stop::Terminal));
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Import(import_path) }),
    );
    assert_eq!(home.verified_pcs().expect("readable").entries().len(), 1);
    assert_not_nothing_signed("trust_pc(import)", &end);

    // 8. `new_key`, `add_tenant`, and `take_back` (terminal failure inside `by_hand`): never say "Nothing was signed."
    let folder = Folder::new();
    let home = folder.home();
    let mut screen = Scripted::new([Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)]);
    screen.fail_print_on = Some(("Made your key:", Stop::Terminal));
    let end = new_key(&mut screen, &AROUND, &home, QUICK);
    assert!(home.key_path().exists());
    assert_not_nothing_signed("new_key", &end);

    let mut screen = Scripted::new([
        Does::TypesOwned(anchor().to_string()),
        Does::Types("Clinic A"),
        Does::Types("https://rmm.example.org"),
    ]);
    screen.shrink_after_question = Some(("console's address", (40, 10)));
    let end = carry_out(&mut screen, &AROUND, &home, &Command::AddTenant(None));
    assert_eq!(home.tenants().expect("tenants").len(), 1);
    assert_not_nothing_signed("add_tenant", &end);

    home.remember(&OpenedRequest::Run(Box::new(request())), NOW - 5 * MINUTE).expect("remembered");
    let mut screen = Scripted::new([Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)]);
    screen.fail_print_on = Some(("NOTHING IS KNOWN", Stop::Terminal));
    screen.shrink_after_question = Some(("passphrase", (40, 10)));
    let end = carry_out(&mut screen, &AROUND, &home, &Command::TakeBack(None));
    assert_not_nothing_signed("take_back(by_hand terminal err)", &end);
}
