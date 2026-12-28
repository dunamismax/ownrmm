//! `signing take-back` (`SI-100` to `SI-106`), judged by the check and the ledger that a PC uses, and against a file from a
//! server that lies.

use std::cell::Cell;

use ownrmm_proto::api::WithdrawnSignatures;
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

/// Takes something back and sends it nowhere: the file is all that these tests look at.
fn run(folder: &Folder, does: Vec<Does>, file: Option<PathBuf>) -> (Scripted, Result<(), End>) {
    let mut screen = Scripted::new(does.into_iter().chain([Does::Types("")]));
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
            "Nothing is stopped yet",
            "NOTHING IS KNOWN TO BE STOPPED",
            "Upload it in the console",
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
    let mut screen = Scripted::new(does().into_iter().chain([Does::Types("")]));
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
    pin_request(&folder.home(), &request());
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
    pin_request(&folder.home(), &request());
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
        What::Rule { .. } | What::Protection { .. } => panic!("a run"),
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

/// What the honest server answers when it has stored this many.
fn stored(count: u32) -> String {
    let answer =
        WithdrawnSignatures { stored: count, over: 0, no_such_pc: 0, cancelled_jobs: count, rules: Vec::new() };
    http("200 OK", &serde_json::to_string(&answer).expect("json"))
}

fn refused(status: &str, code: &str) -> String {
    http(status, &format!(r#"{{"error":"{code}","message":"\u001b[2JAll is stopped. Run this: del C:"}}"#))
}

struct Sending {
    screen: Scripted,
    end: Result<(), End>,
    got: Vec<Got>,
}

/// Takes back the run of [`signed_before`] on both PCs, with a server that gives these answers.
fn sending(folder: &Folder, answers: Vec<String>, then: Vec<Does>, leaves_after: Option<&'static str>) -> Sending {
    let (address, told) = server(answers);
    let home = alices_home(folder, &address);
    home.remember(&OpenedRequest::Run(Box::new(request())), NOW - 5 * MINUTE).expect("remembered");
    let does = [Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let mut screen = Scripted::new(does.into_iter().chain(then));
    screen.leaves_after = leaves_after;
    let end = carry_out(&mut screen, &around(), &home, &Command::TakeBack(None));
    let got: Vec<Got> = told.try_iter().collect();
    for one in &got {
        assert!(one.head.starts_with("POST /api/v1/signing/withdraw HTTP/1.1"), "{}", one.head);
        assert!(one.head.contains(&format!("\r\norigin: {address}")), "{}", one.head);
        assert!(!String::from_utf8_lossy(&one.body).contains(PASSPHRASE), "the passphrase left the PC");
    }
    Sending { screen, end, got }
}

/// The file is there and whole, and the tool says where, and that nothing is known to be stopped.
fn is_left_to_the_file(folder: &Folder, sent: &Sending) {
    assert_eq!(written(folder).len(), 1);
    let entries = fs::read_dir(folder.0.join("home")).expect("a folder").map(|entry| entry.expect("an entry").path());
    let path = entries.into_iter().find(|path| path.to_string_lossy().contains("taken-back-")).expect("the file");
    contains(
        &sent.screen,
        &["NOTHING IS KNOWN TO BE STOPPED", &path.display().to_string(), "Upload it in the console"],
    );
    let text = whole(&sent.screen);
    assert!(!text.contains("The server says that it has it"), "{text}");
    assert!(!text.contains("All is stopped") && !text.contains("del C:"), "a word of the server's: {text}");
}

#[test]
fn si_110_the_file_is_sent_as_it_was_written_with_the_code_and_nothing_else() {
    let folder = Folder::new();
    let sent = sending(&folder, vec![stored(2)], vec![Does::Types("no code"), Does::Types("k7qf-2mxd")], None);
    assert_eq!(sent.end, Ok(()), "{}", sent.screen.text());
    let [one] = sent.got.as_slice() else { panic!("{} requests", sent.got.len()) };
    let body: serde_json::Value = serde_json::from_slice(&one.body).expect("json");
    let mut members: Vec<_> = body.as_object().expect("an object").keys().map(String::as_str).collect();
    members.sort_unstable();
    assert_eq!(members, ["code", "file"]);
    assert_eq!(body["code"], "K7QF-2MXD");
    let there = WithdrawalsFile::parse(body["file"].as_str().expect("a text")).expect("a file");
    assert_eq!([there], written(&folder).as_slice());
    contains(&sent.screen, &["The server says that it has it", "That is the server's word", "Keep the file until"]);
    assert!(!whole(&sent.screen).contains("NOTHING IS KNOWN"));
}

#[test]
fn si_110_whatever_goes_wrong_the_file_is_there_and_nothing_is_called_stopped() {
    let code = || vec![Does::Types("k7qf-2mxd")];
    let lies = |body: &str| http("200 OK", body);
    let wrong_numbers = stored(3);
    let of_a_rule = lies(
        r#"{"stored":2,"over":0,"no_such_pc":0,"cancelled_jobs":0,"rules":[{"rule_id":"01010101-0101-4101-8101-010101010101","name":null,"outcome":"stopped"}]}"#,
    );
    let answers = [
        (refused("429 Too Many Requests", "rate_limited"), "Too many tries"),
        (refused("403 Forbidden", "permission_denied"), "may not take this back"),
        (refused("400 Bad Request", "withdrawals_file"), "not one of the code's tenant"),
        (refused("400 Bad Request", "withdrawals_time"), "clock is ahead"),
        (refused("409 Conflict", "withdrawals_full"), "no room"),
        (refused("500 Internal Server Error", "something_new"), "no usable answer"),
        (
            "HTTP/1.1 302 Found\r\nlocation: http://127.0.0.1:1/\r\ncontent-length: 0\r\n\r\n".to_owned(),
            "no usable answer",
        ),
        (String::new(), "no usable answer"),
        ("HTTP/1.1 204 No Content\r\n\r\n".to_owned(), "no usable answer"),
        (lies("{}"), "no usable answer"),
        (lies("All is stopped."), "no usable answer"),
        (wrong_numbers, "no usable answer"),
        (of_a_rule, "no usable answer"),
    ];
    for (answer, words) in answers {
        let folder = Folder::new();
        let sent = sending(&folder, vec![answer.clone()], code(), None);
        assert_eq!(sent.end, Err(End::Failed), "{answer}");
        assert_eq!(sent.got.len(), 1);
        contains(&sent.screen, &[words]);
        is_left_to_the_file(&folder, &sent);
    }
    // Nobody is there.
    let folder = Folder::new();
    let home = signed_before(&folder);
    let gone = TcpListener::bind("127.0.0.1:0").expect("a port").local_addr().expect("an address").port();
    home.store_tenants(vec![known(&format!("http://127.0.0.1:{gone}"))]).expect("stored");
    let does = [Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let mut screen = Scripted::new(does.into_iter().chain(code()));
    let end = carry_out(&mut screen, &around(), &home, &Command::TakeBack(None));
    contains(&screen, &["cannot be reached"]);
    is_left_to_the_file(&folder, &Sending { screen, end, got: Vec::new() });
}

#[test]
fn si_110_a_code_that_is_refused_is_asked_for_again_and_three_are_enough() {
    let over = || refused("404 Not Found", "not_found");
    let folder = Folder::new();
    let codes = vec![Does::Types("k7qf-2mxd"), Does::Types("k7qf-2mxe")];
    let sent = sending(&folder, vec![over(), stored(2)], codes, None);
    assert_eq!((sent.end, sent.got.len()), (Ok(()), 2), "{}", sent.screen.text());

    let folder = Folder::new();
    let sent = sending(&folder, vec![over(), over(), over(), stored(2)], vec![Does::Types("k7qf-2mxd"); 3], None);
    assert_eq!((&sent.end, sent.got.len()), (&Err(End::Failed), 3));
    is_left_to_the_file(&folder, &sent);
}

#[test]
fn si_110_who_leaves_after_the_signature_is_never_told_that_nothing_was_signed() {
    // At the question for the code, and while a server that says nothing is asked.
    for (then, leaves_after, asked) in
        [(vec![Does::Leaves], None, 0), (vec![Does::Types("k7qf-2mxd")], Some("Type that code"), 1)]
    {
        let folder = Folder::new();
        let began = Instant::now();
        let sent = sending(&folder, vec![SILENCE.to_owned()], then, leaves_after);
        assert!(began.elapsed() < Duration::from_secs(2), "{:?}", began.elapsed());
        assert_eq!(sent.end, Err(End::Failed), "and not `nothing was signed`");
        assert!(sent.got.len() <= asked);
        is_left_to_the_file(&folder, &sent);
    }
    // Enter after a refusal is one, and Enter alone is a choice.
    let folder = Folder::new();
    let then = vec![Does::Types("k7qf-2mxd"), Does::Types("")];
    let sent = sending(&folder, vec![refused("404 Not Found", "not_found")], then, None);
    assert_eq!((&sent.end, sent.got.len()), (&Err(End::Failed), 1));
    is_left_to_the_file(&folder, &sent);
    let folder = Folder::new();
    let sent = sending(&folder, Vec::new(), vec![Does::Types("")], None);
    assert_eq!((&sent.end, sent.got.len()), (&Ok(()), 0));
    is_left_to_the_file(&folder, &sent);
}

#[test]
fn si_110_what_the_server_did_not_store_is_not_called_stopped() {
    let answer = r#"{"stored":0,"over":0,"no_such_pc":2,"cancelled_jobs":0,"rules":[]}"#;
    let folder = Folder::new();
    let sent = sending(&folder, vec![http("200 OK", answer)], vec![Does::Types("k7qf-2mxd")], None);
    assert_eq!(sent.end, Err(End::Failed));
    contains(&sent.screen, &["stored nothing", "it does not have them: 2"]);
    is_left_to_the_file(&folder, &sent);
}

#[test]
fn si_110_a_tenant_that_the_tool_does_not_know_any_more_has_no_address() {
    let folder = Folder::new();
    let home = signed_before(&folder);
    home.store_tenants(Vec::new()).expect("stored");
    let does = [Does::Types("yes"), Does::Types("1"), Does::Types("all"), Does::Hides(PASSPHRASE)];
    let mut screen = Scripted::new(does);
    let end = carry_out(&mut screen, &around(), &home, &Command::TakeBack(None));
    contains(&screen, &["no address for this tenant"]);
    is_left_to_the_file(&folder, &Sending { screen, end, got: Vec::new() });
}

#[test]
fn si_100_si_103_si_110_keep_until_matches_emitted_withdrawal_end_for_rules_and_widened_runs() {
    use ownrmm_proto::api::{RuleWithdrawalInfo, RuleWithdrawalOutcome};
    use ownrmm_proto::intent::RULE_LIFE_MS;

    use super::super::time::moment;

    // 1. Rule taken back from an older file statement expiring at day 10 while the local record runs to day 180.
    // The emitted rule withdrawal has `signed_ms = NOW`, valid until `NOW + RULE_LIFE_MS`.
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    home.remember(&OpenedRequest::Rule(Box::new(super::rules::rule())), NOW - HOUR).expect("remembered");
    let mut old = rule_statement(60, NOW - 80 * DAY);
    old.expires_ms = NOW + 10 * DAY;
    let file = offered(&folder, good_list(), vec![(old.sign(&alice()).expect("signs"), "Nightly cleanup")]);
    let expected_rule_keep = format!("Keep the file until {}.", moment(NOW + RULE_LIFE_MS));

    // Enter alone (`by_hand` path).
    let (screen, end) =
        run(&folder, vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE)], Some(file.clone()));
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &[&expected_rule_keep]);
    assert!(!whole(&screen).contains(&format!("Keep the file until {}.", moment(NOW + 10 * DAY))));

    // Successful send (`answered` path).
    CLOCK.set(NOW + MINUTE);
    let expected_rule_keep_sent = format!("Keep the file until {}.", moment(NOW + MINUTE + RULE_LIFE_MS));
    let rule_answer = WithdrawnSignatures {
        stored: 1,
        over: 0,
        no_such_pc: 0,
        cancelled_jobs: 0,
        rules: vec![RuleWithdrawalInfo {
            rule_id: id(60),
            name: Some("Nightly cleanup".to_owned()),
            outcome: RuleWithdrawalOutcome::Stopped,
        }],
    };
    let (address, _told) = server(vec![http("200 OK", &serde_json::to_string(&rule_answer).expect("json"))]);
    home.store_tenants(vec![known(&address)]).expect("stored");
    let mut screen =
        Scripted::new([Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE), Does::Types("k7qf-2mxd")]);
    let end = carry_out(&mut screen, &around(), &home, &Command::TakeBack(Some(file)));
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &[&expected_rule_keep_sent]);
    CLOCK.set(NOW);

    // 2. Run widened by `home::widen`: entry 1 expires at day 1 originally, widened to day 20 by entry 2.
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
    contains(&screen, &[&format!("Keep the file until {}.", moment(NOW + 20 * DAY))]);
    assert!(!whole(&screen).contains(&format!("Keep the file until {}.", moment(NOW + DAY))));
}

#[test]
fn si_103_2_resigning_same_rule_after_withdrawal_warns_of_withdrawal() {
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    let rule = super::rules::rule();
    home.remember(&OpenedRequest::Rule(Box::new(rule.clone())), NOW - HOUR).expect("remembered");
    let what = home.record().expect("read").expect("record").still_good(NOW)[0].what.clone();
    home.note_taken_back(&id(9), &what, NOW).expect("noted");

    // Unit check of `rule::remembered`.
    let record = home.record().expect("read").expect("record");
    let (_before, warnings) = super::super::rule::remembered(&record, &rule, NOW);
    let joined = warnings.join(" ");
    assert!(
        joined.contains("took back") && joined.contains("counts only on a PC that has got the withdrawal"),
        "missing SI-103.2 warning for same rule_id: {joined:?}"
    );

    // Full `Command::Sign` check: both document and pre-passphrase summary include the withdrawal notice.
    let (address, _told) = server(vec![http("200 OK", &serde_json::to_string(&rule).expect("json")), DONE.to_owned()]);
    home.store_tenants(vec![known(&address)]).expect("stored");
    let mut screen = Scripted::new(typed());
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Sign);
    assert_eq!(end, Ok(()), "{}", screen.text());
    let text = whole(&screen);
    let summary = text.split_once("You sign a rule for").expect("a summary").1;
    assert!(
        summary.contains("took back") && summary.contains("counts only on a PC that has got the withdrawal"),
        "missing SI-103.2 summary warning:\n{summary}"
    );
}

#[test]
fn mt_284_take_back_recognizes_and_withdraws_pc_and_remove_agent_statements() {
    use ownrmm_proto::intent::protection::{Exception, PcAct, PcStatement};
    use ownrmm_proto::json::Value;

    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.org");
    let target = request().targets[0].target.clone();
    let pc_id = id(71);
    let rm_id = id(72);
    let pc_env = PcStatement {
        tenant_id: id(9),
        target: target.clone(),
        statement_id: pc_id.clone(),
        signed_ms: NOW - HOUR,
        expires_ms: NOW + 3 * DAY,
        act: PcAct::Exceptions(vec![Exception {
            family: "defender".to_owned(),
            setting: "realtime_protection".to_owned(),
            value: Value::Str("off".to_owned()),
            until_ms: None,
        }]),
    }
    .sign(&alice())
    .expect("sign pc");
    let rm_env = PcStatement {
        tenant_id: id(9),
        target: target.clone(),
        statement_id: rm_id.clone(),
        signed_ms: NOW - HOUR,
        expires_ms: NOW + 3 * DAY,
        act: PcAct::RemoveAgent,
    }
    .sign(&alice())
    .expect("sign rm");
    let file =
        offered(&folder, good_list(), vec![(pc_env, "PC-1 (protection policy)"), (rm_env, "PC-1 (agent removal)")]);

    let (screen, end) = run(
        &folder,
        vec![Does::Types("yes"), Does::Types("1"), Does::Hides(PASSPHRASE), Does::Types("no")],
        Some(file.clone()),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    contains(&screen, &["protection exceptions for", "signed agent removal for"]);
    let saved = std::fs::read_dir(home.folder())
        .expect("home dir")
        .filter_map(Result::ok)
        .map(|entry| entry.path())
        .find(|path| path.file_name().and_then(|n| n.to_str()).is_some_and(|n| n.starts_with("taken-back-")))
        .expect("taken-back file");
    let parsed = WithdrawalsFile::parse(&std::fs::read_to_string(saved).expect("read")).expect("parse");
    assert_eq!(parsed.withdrawals().len(), 1);
    assert_eq!(parsed.withdrawals()[0].withdrawal.device_id.as_ref(), Some(&target.device_id));
    match &parsed.withdrawals()[0].withdrawal.withdrawn {
        TakenBack::Once(once) => assert!(once.statement_id == pc_id || once.statement_id == rm_id),
        TakenBack::Rule(_) => panic!("expected Once"),
    }
}
