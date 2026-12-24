//! `signing take-back` (`SI-100` to `SI-106`), judged by the check and the ledger that a PC uses, and against a file from a
//! server that lies.

use std::cell::Cell;

use ownrmm_proto::intent::{
    Action, OfferedStatement, RuleStatement, ScriptStatement, SignedTrigger, StatementsFile, TakenBack, Withdrawal,
    WithdrawalsFile, Withdrawn, check_withdrawal,
};

use super::super::home::{Good, What};
use super::*;

thread_local! {
    /// What this test's clock says.
    static CLOCK: Cell<u64> = const { Cell::new(NOW) };
}

fn around() -> Surroundings {
    Surroundings { now_ms: || CLOCK.get(), ..AROUND }
}

/// Alice's PC, where she has signed [`request`] and nothing else, five minutes ago.
fn signed_before(folder: &Folder) -> Home {
    let home = alices_home(folder, "https://rmm.example.org");
    home.remember(&OpenedRequest::Run(Box::new(request())), NOW - 5 * MINUTE).expect("remembered");
    home
}

fn run(folder: &Folder, does: Vec<Does>, file: Option<PathBuf>) -> (Scripted, Result<(), End>) {
    let mut screen = Scripted::new(does);
    let end = carry_out(&mut screen, &around(), &folder.home(), &Command::TakeBack(file));
    (screen, end)
}

/// The files that the command wrote, the oldest first.
fn written(folder: &Folder) -> Vec<WithdrawalsFile> {
    let entries = fs::read_dir(folder.0.join("home")).expect("a folder").map(|entry| entry.expect("an entry").path());
    let mut paths: Vec<_> = entries.filter(|path| path.to_string_lossy().contains("taken-back-")).collect();
    paths.sort();
    paths
        .iter()
        .map(|path| WithdrawalsFile::parse(&fs::read_to_string(path).expect("a text")).expect("one act"))
        .collect()
}

/// What the PC number `byte` says to a withdrawal, and takes into its ledger.
fn on(byte: u8, envelope: &Envelope, ledger: &mut Ledger) -> Result<Withdrawal, Refusal> {
    let anchor = anchor();
    let list = KeyList::read(&good_list(), &anchor).expect("the list");
    let (device_id, device_key) = (id(byte), device_key(byte));
    let before = ledger.clone();
    let pc = Pc {
        anchor: &anchor,
        keys: Some(&list),
        ledger: &before,
        clocks: Clocks { signed_floor_ms: NOW - DAY, server_ms: Some(NOW), wall_ms: NOW },
        device_id: &device_id,
        device_key: &device_key,
        hostname: Some("RENAMED"),
        on_probation: false,
    };
    let withdrawal = check_withdrawal(envelope, &pc)?;
    ledger.take_back(&withdrawal.withdrawn)?;
    Ok(withdrawal)
}

/// The text with the lines that the tool broke put together.
fn whole(screen: &Scripted) -> String {
    let mut joined = String::new();
    for line in &screen.lines {
        match line.trim_start().strip_prefix("+ ") {
            Some(rest) => joined.push_str(rest),
            None => {
                joined.push('\n');
                joined.push_str(line);
            }
        }
    }
    joined
}

fn contains(screen: &Scripted, parts: &[&str]) {
    let text = whole(screen);
    for part in parts {
        assert!(text.contains(part), "{part:?} is missing:\n{text}");
    }
}

fn cannot(end: &Result<(), End>, part: &str) {
    assert!(matches!(end, Err(End::Cannot(why)) if why.contains(part)), "{end:?} without {part}");
}

fn statement(target: usize, signed_ms: u64, expires_ms: u64) -> ScriptStatement {
    let request = request();
    let offer = offer(&request, target, &BTreeMap::new());
    ScriptStatement {
        tenant_id: id(9),
        target: request.targets[target].target.clone(),
        statement_id: offer.job_id.clone(),
        signed_ms,
        expires_ms,
        action: Action::of(&offer.script, offer.timeout_s, offer.output_cap_bytes, None).expect("an action"),
    }
}

fn rule_statement(rule: u8, signed_ms: u64) -> RuleStatement {
    let once = statement(0, signed_ms, NOW + DAY);
    RuleStatement {
        tenant_id: id(9),
        rule_id: id(rule),
        target: Some(once.target),
        every_pc: None,
        signed_ms,
        expires_ms: signed_ms + 90 * DAY,
        trigger: SignedTrigger::Alert { alert_kind: "disk_space".to_owned(), gap_s: 300, runs_per_day: 5 },
        action: once.action,
    }
}

/// A file from the console, honest or not.
fn offered(folder: &Folder, key_list: Envelope, statements: Vec<(Envelope, &str)>) -> PathBuf {
    let statements = statements
        .into_iter()
        .map(|(statement, called)| OfferedStatement { statement, called: called.to_owned() })
        .collect();
    let file = StatementsFile { format: 1, tenant_id: id(9), made_ms: NOW, key_list, statements };
    let path = folder.0.join("signed-statements.json");
    fs::write(&path, file.to_text().expect("a text")).expect("written");
    path
}

#[test]
fn si_21_si_101_a_run_is_taken_back_from_the_record_and_each_pc_takes_its_own() {
    let folder = Folder::new();
    signed_before(&folder);
    let does =
        vec![Does::Types("yes"), Does::Types("2"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let (screen, end) = run(&folder, does, None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    let hash = ownrmm_proto::encoding::Sha256Hex::of(request().body.as_bytes()).to_string();
    contains(
        &screen,
        &[
            "This PC's clock says 2026-12-23 14:05 UTC",
            "signed 2026-12-23 14:00 UTC, good until 2026-12-26 14:05 UTC",
            "a script for 2 PCs: RECEPTION-1, RECEPTION-2",
            "Clinic A",
            &hash,
            "There is no such number.",
            "TAKE BACK A SCRIPT FOR 2 PCS",
            "It counts on a PC only once that PC has it.",
            "can run there until 2026-12-26 14:05 UTC",
            "It undoes nothing",
            "Nothing is stopped yet: upload this file",
        ],
    );
    assert!(!whole(&screen).contains("server calls it"), "nothing here is the server's word");
    let files = written(&folder);
    let [file] = files.as_slice() else { panic!("{files:?}") };
    assert_eq!(
        (file.tenant_id(), file.signed_ms(), file.key_id()),
        (&id(9), NOW, alice().public_key().key_id().as_str())
    );
    assert_eq!(file.withdrawals().len(), 2);
    for (at, signed) in file.withdrawals().iter().enumerate() {
        let (own, other) = if at == 0 { (1, 2) } else { (2, 1) };
        let mut ledger = Ledger::default();
        assert_eq!(on(other, &signed.envelope, &mut ledger), Err(Refusal::WrongDevice));
        assert_eq!(ledger, Ledger::default());
        let taken = on(own, &signed.envelope, &mut ledger).expect("its own");
        let withdrawn =
            Withdrawn { statement_id: id(100 + own), signed_ms: NOW - 5 * MINUTE, expires_ms: NOW + 3 * DAY };
        assert_eq!(taken.withdrawn, TakenBack::Once(withdrawn));
        assert_eq!(ledger.taken_back(), 1);
    }

    // It is listed again, with what became of it. Taken back once more, for one PC, it is another file.
    CLOCK.set(NOW + MINUTE);
    let does = vec![
        Does::Types("yes"),
        Does::Types("1"),
        Does::Types("RECEPTION-9"),
        Does::Types("reception-2"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let (screen, end) = run(&folder, does, None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &["You took it back on 2026-12-23 14:05 UTC.", "not signed for a PC with that name", "FOR 1 PC"]);
    let files = written(&folder);
    assert_eq!(files.len(), 2);
    assert_eq!(files[1].withdrawals()[0].withdrawal.device_id, Some(id(2)));
    assert_eq!(files[1].withdrawals().len(), 1);
}

#[test]
fn si_102_whoever_stops_or_has_no_passphrase_takes_nothing_back() {
    let begins = || vec![Does::Types("yes"), Does::Types("1"), Does::Types("all")];
    let wrong = || Does::Hides("wrong one here");
    for rest in [vec![Does::Hides("")], vec![Does::Leaves], vec![wrong(), wrong(), wrong()]] {
        let folder = Folder::new();
        signed_before(&folder);
        let mut does = begins();
        does.extend(rest);
        let (screen, end) = run(&folder, does, None);
        assert!(end.is_err(), "{}", screen.text());
        assert!(written(&folder).is_empty());
        assert!(!screen.text().contains("Signed."));
        let record = folder.home().record().expect("read").expect("a record");
        assert!(!format!("{:?}", record.still_good(NOW)).contains("taken_back_ms: Some"));
    }
    for does in [
        vec![Does::Types("no")],
        vec![Does::Types("yes"), Does::Types("")],
        vec![Does::Types("yes"), Does::Types("1"), Does::Types("")],
    ] {
        let folder = Folder::new();
        signed_before(&folder);
        assert!(run(&folder, does, None).1.is_err());
        assert!(written(&folder).is_empty());
    }
}

#[test]
fn si_54_si_74_the_place_is_judged_as_for_signing() {
    let folder = Folder::new();
    signed_before(&folder);
    let silent = Surroundings { here: || Here::Silent, ..around() };
    let mut screen = Scripted::new(Vec::new());
    let end = carry_out(&mut screen, &silent, &folder.home(), &Command::TakeBack(None));
    assert!(matches!(end, Err(End::Cannot(_))), "{end:?}");
    // It asks again before the passphrase and before the key is opened.
    for looks in [1, 2] {
        let mut screen =
            Scripted::new(vec![Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)]);
        let end = carry_out(&mut screen, &leaves_after(looks), &folder.home(), &Command::TakeBack(None));
        assert!(matches!(end, Err(End::Cannot(_))), "{looks}: {end:?}");
        assert!(written(&folder).is_empty());
    }
}

#[test]
fn si_100_a_rule_is_taken_back_until_now_on_every_pc() {
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    let request = super::rules::rule();
    home.remember(&OpenedRequest::Rule(Box::new(request.clone())), NOW - DAY).expect("remembered");
    // With a clock that was put back meanwhile, and a shorter life: the later time and the later end count.
    let shorter = ownrmm_proto::intent::RuleSigningRequest { signature_ends_ms: NOW + 10 * DAY, ..request };
    home.remember(&OpenedRequest::Rule(Box::new(shorter)), NOW - 2 * DAY).expect("remembered");
    let record = home.record().expect("read").expect("a record");
    let [good] = record.still_good(NOW + 20 * DAY).try_into().expect("still one");
    assert_eq!((good.signed_ms, good.ends_ms), (NOW - DAY, NOW + 180 * DAY));

    let (screen, end) = run(&folder, vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)], None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(
        &screen,
        &[
            "a rule, which runs at set times",
            "Nightly cleanup",
            "TAKE BACK A RULE, ON EVERY PC OF THE TENANT",
            "You take back EVERYTHING that was signed for this rule until now",
            "a rule on every PC of Clinic A",
        ],
    );
    let files = written(&folder);
    let [signed] = files[0].withdrawals() else { panic!("one for all PCs") };
    assert_eq!((signed.withdrawal.device_id.as_ref(), signed.withdrawal.every_pc), (None, Some(true)));
    for byte in [1, 2, 77] {
        let mut ledger = Ledger::default();
        on(byte, &signed.envelope, &mut ledger).expect("every PC takes it");
        assert_eq!(ledger.rules().taken_back().collect::<Vec<_>>(), [(&id(60), NOW)]);
    }
    let record = folder.home().record().expect("read").expect("a record");
    assert_eq!(record.still_good(NOW)[0].taken_back_ms, Some(NOW));
}

#[test]
fn si_101_a_file_counts_only_for_what_somebody_on_the_list_signed() {
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let (bob, mallory) = (key(KeyFamily::Operator, 3), key(KeyFamily::Operator, 66));
    let bobs = |target| statement(target, NOW - HOUR, NOW + DAY).sign(&bob).expect("signs");
    let file = offered(
        &folder,
        good_list(),
        vec![
            (statement(0, NOW, NOW + DAY).sign(&mallory).expect("signs"), "Made up"),
            (bobs(0), "Harmless \u{202e}\u{1b}[2J"),
            (bobs(1), "Harmless \u{202e}\u{1b}[2J"),
            (bobs(1), "Harmless \u{202e}\u{1b}[2J"),
            (statement(0, NOW - 2 * DAY, NOW).sign(&bob).expect("signs"), "Over"),
        ],
    );
    let does =
        vec![Does::Types("yes"), Does::Types("2"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let (screen, end) = run(&folder, does, Some(file));
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(
        &screen,
        &[
            "It may leave something out",
            "nobody on the tenant's list signed them: 1.",
            "because they have ended: 1.",
            "server calls it Harmless <U+202E><U+001B>[2J",
            "signed by       Bob",
            "a script for 2 PCs: RECEPTION-1, RECEPTION-2",
        ],
    );
    assert!(!screen.text().contains("Made up"));
    let files = written(&folder);
    assert_eq!(files[0].withdrawals().len(), 2, "one that is there twice is taken back once");
    for signed in files[0].withdrawals() {
        // Alice takes back what Bob signed.
        assert!(signed.is_signed_by(&alice().public_key()));
        let TakenBack::Once(once) = &signed.withdrawal.withdrawn else { panic!("a run") };
        assert_eq!((once.signed_ms, once.expires_ms), (NOW - HOUR, NOW + DAY));
    }
}

#[test]
fn si_101_of_two_statements_with_one_identifier_the_later_times_count() {
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let (short, long) = (statement(0, NOW - HOUR, NOW + DAY), statement(0, NOW - 2 * HOUR, NOW + 20 * DAY));
    let file = offered(
        &folder,
        good_list(),
        vec![(short.sign(&alice()).expect("signs"), "a"), (long.sign(&alice()).expect("signs"), "a")],
    );
    let (screen, end) = run(&folder, vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)], Some(file));
    assert_eq!(end, Ok(()), "{}", screen.text());
    let files = written(&folder);
    let TakenBack::Once(once) = &files[0].withdrawals()[0].withdrawal.withdrawn else { panic!("a run") };
    assert_eq!((once.signed_ms, once.expires_ms), (NOW - HOUR, NOW + 20 * DAY));
}

#[test]
fn si_100_a_server_that_shows_an_old_statement_of_a_rule_gains_nothing() {
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let old = rule_statement(60, NOW - 80 * DAY);
    let file = offered(&folder, good_list(), vec![(old.sign(&alice()).expect("signs"), "Nightly cleanup")]);
    let (screen, end) = run(&folder, vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)], Some(file));
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &["when there is an alert", "is for RECEPTION-1. There can be more for other PCs."]);
    let mut ledger = Ledger::default();
    on(2, &written(&folder)[0].withdrawals()[0].envelope, &mut ledger).expect("taken");
    assert_eq!(
        ledger.rules().taken_back().collect::<Vec<_>>(),
        [(&id(60), NOW)],
        "until now, and not until the old one"
    );
}

#[test]
fn si_101_a_file_that_is_not_what_it_should_be_is_refused() {
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let good = || vec![(statement(0, NOW - HOUR, NOW + DAY).sign(&alice()).expect("signs"), "a")];
    let other_root = key(KeyFamily::TenantRoot, 9);
    let theirs = list_of(&other_root, 6, NOW - DAY, DAY * 90, &[(&alice(), "Alice")]);
    let older = list_of(&root(), 4, NOW - DAY, DAY * 90, &[(&alice(), "Alice")]);
    let yes = || vec![Does::Types("yes")];
    let file = offered(&folder, theirs, good());
    cannot(&run(&folder, yes(), Some(file)).1, "was not signed by the root key you trust");
    let file = offered(&folder, older, good());
    cannot(&run(&folder, yes(), Some(file)).1, "older than your trust line asks for");
    let file = offered(&folder, good_list(), Vec::new());
    cannot(&run(&folder, yes(), Some(file.clone())).1, "Nothing in that file is still good");
    let text = fs::read_to_string(&file).expect("a text").replace(&id(9).to_string(), &id(8).to_string());
    fs::write(&file, text).expect("written");
    cannot(&run(&folder, yes(), Some(file.clone())).1, "for a tenant that this tool does not know");
    fs::write(&file, "{}").expect("written");
    cannot(&run(&folder, yes(), Some(file)).1, "no file of what is signed");
    cannot(&run(&folder, yes(), Some(folder.0.join("nothing.json"))).1, "There is no such file");
    assert!(written(&folder).is_empty());
}

#[test]
fn si_102_a_clock_that_is_wrong_signs_nothing() {
    // The script was signed later than this PC's clock says it is now.
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    home.remember(&OpenedRequest::Run(Box::new(request())), NOW + 11 * MINUTE).expect("remembered");
    let does = || vec![Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    cannot(&run(&folder, does(), None).1, "this has not come yet");
    // The clock jumps while somebody reads.
    let jumps = Surroundings {
        now_ms: || {
            CLOCK.set(CLOCK.get() + 4 * HOUR);
            CLOCK.get()
        },
        ..AROUND
    };
    let folder = Folder::new();
    signed_before(&folder);
    let mut screen = Scripted::new(does());
    let end = carry_out(&mut screen, &jumps, &folder.home(), &Command::TakeBack(None));
    assert_eq!(end, Ok(()), "four hours are within the time to read: {}", screen.text());
    let far = Surroundings {
        now_ms: || {
            CLOCK.set(CLOCK.get() + 7 * HOUR);
            CLOCK.get()
        },
        ..AROUND
    };
    let folder = Folder::new();
    signed_before(&folder);
    let mut screen = Scripted::new(does());
    let end = carry_out(&mut screen, &far, &folder.home(), &Command::TakeBack(None));
    cannot(&end, "Look at the clock and start again");
    assert!(written(&folder).is_empty());
}

#[test]
fn si_101_a_record_that_is_missing_or_damaged_leads_to_the_file() {
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    cannot(&run(&folder, vec![Does::Types("yes")], None).1, "signing take-back <that file>");
    fs::write(folder.0.join("home").join("signed.json"), "damaged").expect("written");
    cannot(&run(&folder, vec![Does::Types("yes")], None).1, "What was signed before is not known");
    // With a file it goes on, and leaves the damaged record where it is.
    let file =
        offered(&folder, good_list(), vec![(statement(0, NOW - HOUR, NOW + DAY).sign(&alice()).expect("signs"), "a")]);
    let (screen, end) = run(&folder, vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)], Some(file));
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &["could not remember that you took it back"]);
    assert!(home.record().is_err());
    assert_eq!(written(&folder).len(), 1);
}

#[test]
fn si_103_what_was_taken_back_is_still_warned_of() {
    let folder = Folder::new();
    signed_before(&folder);
    let does = vec![Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    assert_eq!(run(&folder, does, None).1, Ok(()));
    // The same script once more, as another job.
    let mut again = request();
    for target in &mut again.targets {
        target.job_id = id(target.job_id.to_bytes()[0] + 50);
    }
    let seen = sign_with(&AROUND, vec![ok(&again), DONE.to_owned()], typed(), &folder);
    contains(
        &seen.screen,
        &["You signed this same script for 2 of these PCs before", "You took that signature back for 2 of them."],
    );
}

#[test]
fn si_103_what_was_taken_back_on_one_pc_is_not_called_taken_back_on_all() {
    let folder = Folder::new();
    signed_before(&folder);
    let does = || {
        vec![Does::Types("yes"), Does::Types("1"), Does::Types("RECEPTION-1"), Does::Types(""), Does::Hides(PASSPHRASE)]
    };
    let (screen, end) = run(&folder, does(), None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(!whole(&screen).contains("You took it back"));
    CLOCK.set(NOW + MINUTE);
    let (screen, end) = run(&folder, does(), None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    // In the list it is one of two, and once that one is chosen, all of it.
    contains(&screen, &["14:05 UTC, for 1 of 2 PCs. You can", "14:05 UTC. You can"]);
    let mut again = request();
    for target in &mut again.targets {
        target.job_id = id(target.job_id.to_bytes()[0] + 50);
    }
    let seen = sign_with(&AROUND, vec![ok(&again), DONE.to_owned()], typed(), &folder);
    contains(&seen.screen, &["for 2 of these PCs before", "You took that signature back for 1 of them."]);
}

#[test]
fn si_101_the_record_joins_and_marks_only_what_is_one() {
    let mut record = super::super::home::Record::default();
    let of = |tenant: u8, expires_ms: u64| SigningRequest { tenant_id: id(tenant), expires_ms, ..request() };
    // One job that was signed twice: its later times count for both.
    record.add(&of(9, NOW + 5 * DAY), NOW - 2 * HOUR);
    record.add(&of(9, NOW + DAY), NOW - HOUR);
    // The same identifiers in another tenant.
    record.add(&of(8, NOW + DAY), NOW - HOUR);
    let goods = record.still_good(NOW);
    let runs = |good: &Good| match &good.what {
        What::Run(pcs) => pcs.clone(),
        What::Rule { .. } => panic!("a run"),
    };
    let here: Vec<&Good> = goods.iter().filter(|good| good.tenant_id == id(9)).collect();
    assert_eq!(here.len(), 2);
    for pc in here.iter().flat_map(|good| runs(good)) {
        assert_eq!((pc.statement.signed_ms, pc.statement.expires_ms), (NOW - HOUR, NOW + 5 * DAY));
    }
    // Only this PC, and only in this tenant.
    let first = runs(here[0])[..1].to_vec();
    record.take_back(&id(9), &What::Run(first), NOW);
    for good in record.still_good(NOW) {
        let back: Vec<Option<u64>> = runs(&good).iter().map(|pc| pc.taken_back_ms).collect();
        assert_eq!(back, if good.tenant_id == id(9) { [Some(NOW), None] } else { [None, None] });
    }
    // What has ended is gone, and what has not is not.
    assert_eq!(record.still_good(NOW + 2 * DAY).len(), 1);

    let rule = |tenant: u8| ownrmm_proto::intent::RuleSigningRequest { tenant_id: id(tenant), ..super::rules::rule() };
    let mut record = super::super::home::Record::default();
    record.add_rule(&rule(9), NOW - HOUR);
    record.add_rule(&rule(8), NOW - HOUR);
    let what = record.still_good(NOW)[0].what.clone();
    record.take_back(&id(9), &what, NOW);
    let back = |record: &super::super::home::Record, tenant: u8| {
        let goods = record.still_good(NOW);
        goods.iter().find(|good| good.tenant_id == id(tenant)).and_then(|good| good.taken_back_ms)
    };
    assert_eq!((back(&record, 9), back(&record, 8)), (Some(NOW), None));
    // Signed anew, it is taken back no more.
    record.add_rule(&rule(9), NOW + 1);
    assert_eq!(back(&record, 9), None);
}

#[test]
fn si_103_a_rule_that_was_taken_back_is_said_so_beside_a_similar_one() {
    let mut record = super::super::home::Record::default();
    record.add_rule(&super::rules::rule(), NOW - HOUR);
    let similar = ownrmm_proto::intent::RuleSigningRequest { rule_id: id(61), ..super::rules::rule() };
    let warned =
        |record: &super::super::home::Record| super::super::rule::remembered(record, &similar, NOW).1.join(" ");
    assert!(warned(&record).contains("both can run") && !warned(&record).contains("You took it back"));
    record.take_back(&id(9), &record.still_good(NOW)[0].what.clone(), NOW);
    assert!(warned(&record).contains("You took it back, which counts only on a PC that has got the withdrawal."));
}

#[test]
fn si_101_statements_that_differ_in_the_signer_the_name_or_the_script_are_different_acts() {
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let bob = key(KeyFamily::Operator, 3);
    let one = |target| statement(target, NOW - HOUR, NOW + DAY);
    let mut other_script = one(1);
    other_script.action.body_sha256 = ownrmm_proto::encoding::Sha256Hex::of(b"another");
    let by = |statement: ScriptStatement, key: &SigningKey| statement.sign(key).expect("signs");
    for second in [(by(one(1), &bob), "a"), (by(one(1), &alice()), "b"), (by(other_script, &alice()), "a")] {
        let file = offered(&folder, good_list(), vec![(by(one(0), &alice()), "a"), second]);
        let (screen, end) = run(&folder, vec![Does::Types("yes"), Does::Types("")], Some(file));
        assert_eq!(end, Err(End::Nothing));
        assert_eq!(whole(&screen).matches("a script for 1 PC:").count(), 2, "{}", screen.text());
    }
}

#[test]
fn si_100_the_latest_time_that_is_known_counts_when_a_clock_was_ahead() {
    // The record knows of a signature five minutes from now, and the file shows an old one.
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    let ahead = NOW + 5 * MINUTE;
    home.remember(&OpenedRequest::Rule(Box::new(super::rules::rule())), ahead).expect("remembered");
    let old = rule_statement(60, NOW - 80 * DAY).sign(&alice()).expect("signs");
    let until = |files: &[WithdrawalsFile]| match &files[files.len() - 1].withdrawals()[0].withdrawal.withdrawn {
        TakenBack::Rule(rule) => rule.signed_ms,
        TakenBack::Once(_) => panic!("a rule"),
    };
    let does = || vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)];
    let file = offered(&folder, good_list(), vec![(old, "Nightly cleanup")]);
    assert_eq!(run(&folder, does(), Some(file)).1, Ok(()));
    assert_eq!(until(&written(&folder)), ahead);
    // The same when only the statement says it.
    let folder = Folder::new();
    alices_home(&folder, "https://rmm.example.org");
    let new = rule_statement(60, ahead).sign(&alice()).expect("signs");
    let file = offered(&folder, good_list(), vec![(new, "Nightly cleanup")]);
    assert_eq!(run(&folder, does(), Some(file)).1, Ok(()));
    assert_eq!(until(&written(&folder)), ahead);
}

#[test]
fn si_103_a_record_of_an_older_tool_can_be_read_and_taken_back_from() {
    let folder = Folder::new();
    let home = signed_before(&folder);
    let path = folder.0.join("home").join("signed.json");
    let mut json: serde_json::Value = serde_json::from_str(&fs::read_to_string(&path).expect("a text")).expect("JSON");
    json["acts"][0].as_object_mut().expect("an act").remove("script").expect("it is kept now");
    fs::write(&path, json.to_string()).expect("written");
    assert!(home.record().is_ok());
    let does = vec![Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let (screen, end) = run(&folder, does, None);
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(!screen.text().contains("SHA-256"));
}
