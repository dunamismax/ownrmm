//! `signing leave` and `signing replace-root` (`SI-90` to `SI-99`), judged by the check that a PC uses.

use ownrmm_proto::intent::{
    SignedTrustChange, TRUST_CHANGES, TrustChange, TrustChangesFile, TrustPc, TrustPcsFile, check_trust_change,
};

use super::super::time::moment;
use super::*;

/// The new root key, in a folder of its own, and what its passphrase is.
const NEW_PASSPHRASE: &str = "another good passphrase";

fn new_root() -> SigningKey {
    key(KeyFamily::TenantRoot, 21)
}

fn pc(number: u16, name: &str) -> TrustPc {
    let mut bytes = [number.to_be_bytes()[1]; 32];
    bytes[..2].copy_from_slice(&number.to_be_bytes());
    let mut device_id = [0x40; 16];
    device_id[..2].copy_from_slice(&number.to_be_bytes());
    TrustPc {
        target: Target {
            device_id: Id::from_bytes(device_id),
            device_key: FixedBytes(SigningKey::from_seed(KeyFamily::Device, &bytes).public_key().to_bytes()),
            hostname: name.to_owned(),
        },
        site: "Front desk".to_owned(),
        root_key_id: root().public_key().key_id(),
    }
}

/// The file that a server offers, honest or not, and its path.
fn offered(folder: &Folder, pcs: &[TrustPc]) -> String {
    write_offer(folder, &TrustPcsFile { format: 1, tenant_id: id(9), made_ms: NOW, pcs: pcs.to_vec() })
}

fn write_offer(folder: &Folder, file: &TrustPcsFile) -> String {
    let path = folder.0.join("pcs.json");
    fs::write(&path, file.to_text().expect("a text")).expect("written");
    path.display().to_string()
}

/// The changes in the folder, by the file's serial.
fn written(stick: &Path) -> Vec<TrustChangesFile> {
    let mut files: Vec<_> = fs::read_dir(stick)
        .expect("a folder")
        .map(|entry| entry.expect("an entry").path())
        .filter(|path| path.to_string_lossy().contains("trust-changes-"))
        .map(|path| TrustChangesFile::parse(&fs::read_to_string(path).expect("a text")).expect("one act"))
        .collect();
    files.sort_by_key(TrustChangesFile::serial);
    files
}

/// What the PC says to a change: `SI-7`, with nothing accepted before.
fn on(pc: &TrustPc, change: &SignedTrustChange, highest: u64) -> Result<TrustChange, Refusal> {
    let anchor = anchor();
    let ledger = Ledger::default();
    let device_key = PublicKey::from_bytes(KeyFamily::Device, &pc.target.device_key.0).expect("a key");
    let judge = Pc {
        anchor: &anchor,
        keys: None,
        ledger: &ledger,
        clocks: Clocks { signed_floor_ms: 0, server_ms: Some(NOW), wall_ms: NOW },
        device_id: &pc.target.device_id,
        device_key: &device_key,
        hostname: Some(&pc.target.hostname),
        on_probation: false,
    };
    check_trust_change(&change.envelope, &judge, highest)
}

/// What was shown, with the lines that the tool broke put together again.
fn whole(screen: &Scripted) -> String {
    screen.text().replace("\n+ ", "")
}

/// The answers before the first PC is named.
fn begins(offer: String) -> Vec<Does> {
    vec![Does::Types("yes"), Does::TypesOwned(offer)]
}

fn leave(folder: &Folder, stick: &Path, does: Vec<Does>) -> (Scripted, Result<(), End>) {
    with(folder, does, &Command::Leave(stick.to_path_buf()), &AROUND)
}

fn with(folder: &Folder, does: Vec<Does>, command: &Command, around: &Surroundings) -> (Scripted, Result<(), End>) {
    let mut screen = Scripted::new(does);
    let end = carry_out(&mut screen, around, &folder.home(), command);
    (screen, end)
}

fn cannot(end: &Result<(), End>, part: &str) {
    assert!(matches!(end, Err(End::Cannot(why)) if why.contains(part)), "{end:?} without {part}");
}

/// A folder with the new root key and its first list.
fn new_folder(folder: &Folder, list: Option<&Envelope>) -> PathBuf {
    let path = folder.0.join("new stick");
    let kind = KeyFileKind::TenantRoot { tenant_id: id(9) };
    let file = KeyFile::seal(kind, &[21; 32], NEW_PASSPHRASE.as_bytes(), [5; 16], [6; 24], QUICK).expect("sealed");
    home::make_folder(&path).expect("a folder");
    create(&path.join("root-key.json"), &file.to_text()).expect("a key file");
    if let Some(envelope) = list {
        let anchor = TrustAnchor::new(id(9), new_root().public_key(), 40).expect("an anchor");
        let text = KeyListFile::new(anchor, envelope.clone()).expect("a file").to_text().expect("text");
        create(&path.join("key-list.json"), &text).expect("a list");
    }
    path
}

fn new_list(life: u64) -> Envelope {
    list_of(&new_root(), 40, NOW - DAY, life, &[(&alice(), "Alice")])
}

fn pin_stick_pcs(stick: &Path, pcs: &[TrustPc]) -> Vec<Option<String>> {
    let targets: Vec<&Target> = pcs.iter().map(|pc| &pc.target).collect();
    let tenant = id(9);
    pin_targets_at(stick, &tenant, &targets, Some(&tenant))
}

#[test]
fn si_92_si_93_a_leave_is_signed_for_the_pcs_that_were_named_and_no_other() {
    let folder = Folder::new();
    let stick = root_folder(&folder, Some(&good_list()));
    let pcs = [pc(1, "RECEPTION-1"), pc(2, "RECEPTION-2"), pc(3, "SERVER-1")];
    pin_stick_pcs(&stick, &pcs);
    let mut does = begins(offered(&folder, &pcs));
    does.extend([
        Does::Types("server-9"),
        Does::Types("reception-1"),
        Does::Types("RECEPTION-1"),
        Does::TypesOwned(pcs[2].target.device_id.to_string()),
        Does::Types(""),
        Does::Types("31"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert_eq!(screen.turns, 1, "it waits after the last PC, though everything fits in the window");
    let files = written(&stick);
    let [file] = files.as_slice() else { panic!("one file: {}", files.len()) };
    assert_eq!((file.serial(), file.signed_ms(), file.expires_ms()), (NOW / 1000, NOW, NOW + 7 * DAY));
    assert!(file.new_root().is_none());
    let names: Vec<_> = file.changes().iter().map(|one| one.change.target.hostname.as_str()).collect();
    assert_eq!(names, ["RECEPTION-1", "SERVER-1"]);
    // PR-143: each is for one PC, once.
    for (at, change) in file.changes().iter().enumerate() {
        for (number, pc) in pcs.iter().enumerate() {
            let taken = on(pc, change, 0);
            if number == [0, 2][at] {
                assert_eq!(taken.expect("its own").new_root, None);
                assert_eq!(on(pc, change, file.serial()), Err(Refusal::StaleSerial));
            } else {
                assert_eq!(taken, Err(Refusal::WrongDevice));
            }
        }
    }
    let text = screen.text();
    for shown in [
        "RECEPTION-2",
        "2 PCS LEAVE SIGNED-SCRIPT MODE",
        "each PC runs whatever its server sends, signed or not",
        "whoever controls the server can run ANYTHING on them, as SYSTEM, without a signature",
        "No PC in the file has that name",
        "That one is chosen already",
        "Names and sites are what the server says",
        &moment(NOW + 7 * DAY),
        &pcs[2].target.device_id.to_string(),
    ] {
        assert!(text.contains(shown), "{shown} is not in {text}");
    }
    // What will happen to each PC stands below the title, and the consequence right above the passphrase.
    let title = text.find("2 PCS LEAVE").expect("the title");
    let last = text.rfind("run ANYTHING").expect("the consequence");
    let named = text[title..].find("SERVER-1").expect("named") + title;
    assert!(title < named && named < last);
    assert!(!text[title..].contains("RECEPTION-2"), "a PC that was not chosen is not among them");
}

#[test]
fn si_91_what_a_lying_file_of_pcs_leads_to() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let sign_all = |offer: String| {
        let mut does = begins(offer);
        does.extend([Does::Types("all"), Does::Types("1"), Does::Hides(PASSPHRASE)]);
        let (screen, end) = leave(&folder, &stick, does);
        assert_eq!(end, Ok(()), "{}", screen.text());
        let file = written(&stick).pop().expect("a file");
        (screen, file)
    };
    let (reception, server) = (pc(1, "RECEPTION-1"), pc(2, "SERVER-1"));

    // The names of two PCs are swapped: each refuses.
    let mut swapped = [reception.clone(), server.clone()];
    swapped[0].target.hostname = "SERVER-1".to_owned();
    swapped[1].target.hostname = "RECEPTION-1".to_owned();
    pin_stick_pcs(&stick, &swapped);
    let (_, file) = sign_all(offered(&folder, &swapped));
    assert_eq!(on(&reception, &file.changes()[0], 0), Err(Refusal::WrongHostname));
    assert_eq!(on(&server, &file.changes()[1], 0), Err(Refusal::WrongHostname));

    // Another PC's key beside the right name and identifier: neither takes it.
    let mut other_key = reception.clone();
    other_key.target.device_key = server.target.device_key;
    pin_stick_pcs(&stick, std::slice::from_ref(&other_key));
    let (_, file) = sign_all(offered(&folder, &[other_key]));
    for pc in [&reception, &server] {
        assert_eq!(on(pc, &file.changes()[0], 0), Err(Refusal::WrongDevice));
    }

    // Names that are not what they look like are shown as what they are, and counted.
    let odd = [pc(1, "RECEPTION-1\u{202e}"), pc(2, "SERVER-\u{456}")];
    pin_stick_pcs(&stick, &odd);
    let (screen, _) = sign_all(offered(&folder, &odd));
    assert!(screen.text().contains("RECEPTION-1<U+202E>"));
    assert!(whole(&screen).contains("2 of the PCs' names have characters that cannot be seen or are not plain ASCII"));

    // A PC that trusts another root key, by the server's word, is named and left out.
    let mut moved = server.clone();
    moved.root_key_id = new_root().public_key().key_id();
    pin_stick_pcs(&stick, &[reception.clone(), moved.clone()]);
    let mut does = begins(offered(&folder, &[reception.clone(), moved.clone()]));
    does.extend([Does::Types("SERVER-1"), Does::Types("all"), Does::Types(""), Does::Hides(PASSPHRASE)]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()));
    assert!(screen.text().contains("Left out, because they trust another root key: 1 PC."));
    assert!(screen.text().contains("That PC trusts another root key, says the server."));
    let named = whole(&screen);
    let (_, left_out) = named.split_once("Left out, because").expect("the PCs that are left out");
    assert!(left_out.contains("PC   SERVER-1"), "it is named");
    assert_eq!(written(&stick).pop().expect("a file").changes().len(), 1);
    let (_, end) = leave(&folder, &stick, begins(offered(&folder, &[moved])));
    cannot(&end, "No PC in this file trusts this root key");

    // Files that are none, or another tenant's, or have a PC twice, are not read. The tool asks again.
    let before = written(&stick).len();
    let file = |edit: fn(&mut TrustPcsFile)| {
        let pcs = vec![pc(1, "RECEPTION-1"), pc(2, "SERVER-1")];
        let mut file = TrustPcsFile { format: 1, tenant_id: id(9), made_ms: NOW, pcs };
        edit(&mut file);
        write_offer(&folder, &file)
    };
    type Edit = fn(&mut TrustPcsFile);
    let bad: [(&str, Edit); 3] = [
        ("another tenant", |file| file.tenant_id = id(8)),
        ("something in it is twice", |file| file.pcs[1].target.device_key = file.pcs[0].target.device_key),
        ("something in it is twice", |file| file.pcs[1].target.device_id = file.pcs[0].target.device_id.clone()),
    ];
    for (why, edit) in bad {
        let mut does = begins(file(edit));
        does.extend([Does::Types("nothing-here.json"), Does::Types("")]);
        let (screen, end) = leave(&folder, &stick, does);
        assert_eq!(end, Err(End::Nothing));
        assert!(screen.text().contains(why) && screen.text().contains("There is no such file"), "{}", screen.text());
    }
    assert_eq!(written(&stick).len(), before);
}

#[test]
fn si_92_two_pcs_with_one_name_are_told_apart_by_the_holder() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let mut second = pc(2, "reception-1");
    second.site = "Second floor".to_owned();
    let pcs = [pc(1, "RECEPTION-1"), second];
    pin_stick_pcs(&stick, &pcs);
    let mut does = begins(offered(&folder, &pcs));
    does.extend([
        Does::Types("RECEPTION-1"),
        Does::TypesOwned(pcs[1].target.device_id.to_string()),
        Does::Types(""),
        Does::Types(""),
        Does::Types("Note 2"),
        Does::Hides(PASSPHRASE),
    ]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()));
    assert!(screen.text().contains("2 PCs have that name"));
    let file = written(&stick).pop().expect("a file");
    assert_eq!(file.changes().len(), 1);
    assert!(on(&pcs[1], &file.changes()[0], 0).is_ok());
    // With `all` both are signed for, and the tool says so.
    let mut does = begins(offered(&folder, &pcs));
    does.extend([
        Does::Types("all"),
        Does::Types(""),
        Does::Types("Note 1"),
        Does::Types("Note 2"),
        Does::Hides(PASSPHRASE),
    ]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()));
    assert!(whole(&screen).contains("More than one PC has the name reception-1. Compare the identifiers."));
    // And that one of them has a leave already.
    assert!(whole(&screen).contains("reception-1: on 2026-12-23 you signed that it should LEAVE signed-script mode."));
    assert!(whole(&screen).contains("1 earlier change for these PCs is still good."), "{}", screen.text());
}

#[test]
fn si_94_the_serial_comes_from_the_clock_and_the_holders_own_files_and_never_from_the_server() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let pcs = [pc(1, "RECEPTION-1")];
    pin_stick_pcs(&stick, &pcs);
    let again = || {
        let mut does = begins(offered(&folder, &pcs));
        does.extend([Does::Types("all"), Does::Types(""), Does::Hides(PASSPHRASE)]);
        leave(&folder, &stick, does)
    };
    // Three within one second of the clock: each is higher than the one before.
    for count in 1..=3_u64 {
        assert_eq!(again().1, Ok(()));
        assert_eq!(written(&stick).last().map(TrustChangesFile::serial), Some(NOW / 1000 + count - 1));
    }
    // What somebody else has put there, a server's download for one, is named and does not count.
    let planted = |by: &SigningKey, serial: u64, signed_ms: u64| {
        let change = TrustChange {
            tenant_id: id(9),
            target: pcs[0].target.clone(),
            serial,
            signed_ms,
            expires_ms: signed_ms + DAY,
            new_root: None,
        };
        let signed = SignedTrustChange::read(change.sign(by).expect("signed")).expect("a change");
        TrustChangesFile::new(vec![signed]).expect("a file").to_text().expect("a text")
    };
    let path = stick.join("trust-changes-9.json");
    // One change that the holder signed beside one that somebody altered.
    let mixed = {
        let good =
            TrustChangesFile::parse(&planted(&root(), NOW / 1000 + 300, NOW)).expect("a file").changes()[0].clone();
        let mut other = good.change.clone();
        other.target = pc(2, "SERVER-1").target;
        let mut bad = SignedTrustChange::read(other.sign(&root()).expect("signed")).expect("a change");
        bad.envelope.signature.0[0] ^= 1;
        TrustChangesFile::new(vec![good, bad]).expect("one act").to_text().expect("a text")
    };
    for foreign in [planted(&new_root(), (1 << 53) - 1, NOW), "{}".to_owned(), mixed] {
        fs::write(&path, foreign).expect("written");
        let (screen, end) = again();
        assert_eq!(end, Ok(()));
        assert!(screen.text().contains("trust-changes-9.json holds no changes that this root key signed"));
        fs::remove_file(&path).expect("removed");
    }
    assert_eq!(written(&stick).last().map(TrustChangesFile::serial), Some(NOW / 1000 + 5));

    // One of the holder's own from a clock that was ahead stops the tool: its serial would shut out every right one.
    fs::write(&path, planted(&root(), NOW / 1000 + 601, NOW + 601_000)).expect("written");
    let (_, end) = again();
    cannot(&end, "trust-changes-9.json was signed when this PC's clock said");
    fs::write(&path, planted(&root(), NOW / 1000 + 600, NOW + 600_000)).expect("written");
    assert_eq!(again().1, Ok(()), "ten minutes is what a PC allows");
    assert_eq!(written(&stick).last().map(TrustChangesFile::serial), Some(NOW / 1000 + 601));
}

#[test]
fn si_94_nothing_is_signed_with_a_clock_that_nobody_confirmed() {
    let folder = Folder::new();
    let stick = root_folder(&folder, Some(&good_list()));
    let (screen, end) = leave(&folder, &stick, vec![Does::Types("no")]);
    cannot(&end, "Set this PC's clock right first");
    assert!(screen.text().contains("This PC's clock says 2026-12-23"));
    // The list beside the key is a second witness, and what the server says about the time is a warning.
    let around = Surroundings { now_ms: || NOW - 2 * DAY, ..AROUND };
    let command = Command::Leave(stick.clone());
    let (_, end) = with(&folder, vec![Does::Types("yes")], &command, &around);
    cannot(&end, "this PC's clock says that this has not come yet");
    let around = Surroundings { now_ms: || NOW - 6 * MINUTE, ..AROUND };
    let target_pc = pc(1, "RECEPTION-1");
    pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
    let mut does = begins(offered(&folder, &[target_pc]));
    does.extend([Does::Types("all"), Does::Types(""), Does::Hides("")]);
    let (screen, end) = with(&folder, does, &command, &around);
    assert_eq!(end, Err(End::Nothing), "an empty passphrase signs nothing");
    assert!(whole(&screen).contains("which is later than this PC's clock says now"));
    assert!(written(&stick).is_empty());
}

#[test]
fn si_90_si_95_a_new_root_key_is_the_holders_own_and_can_be_used() {
    let folder = Folder::new();
    let stick = root_folder(&folder, Some(&good_list()));
    let new = new_folder(&folder, Some(&new_list(90 * DAY)));
    let pcs = [pc(1, "RECEPTION-1"), pc(2, "SERVER-1")];
    pin_stick_pcs(&stick, &pcs);
    let command = Command::ReplaceRoot(stick.clone(), new);
    let does = vec![
        Does::Types("yes"),
        Does::Hides(NEW_PASSPHRASE),
        Does::TypesOwned(offered(&folder, &pcs)),
        Does::Types("all"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let (screen, end) = with(&folder, does, &command, &AROUND);
    assert_eq!(end, Ok(()), "{}", screen.text());
    let file = written(&stick).pop().expect("a file");
    assert_eq!(file.expires_ms(), NOW + 30 * DAY, "a laptop in a drawer still gets it");
    let taken = on(&pcs[1], &file.changes()[1], 0).expect("its own");
    // The PC then trusts the new key, takes its first list, and none of the old one's.
    let after = taken.anchor_after().expect("an anchor");
    assert_eq!((after.root(), after.min_list_serial()), (&new_root().public_key(), 40));
    let clocks = Clocks { signed_floor_ms: 0, server_ms: Some(NOW), wall_ms: NOW };
    assert!(KeyList::accept(&new_list(90 * DAY), &after, None, &clocks).is_ok_and(|list| list.is_some()));
    assert!(KeyList::accept(&good_list(), &after, None, &clocks).is_err());
    let text = screen.text();
    for shown in [
        "A NEW ROOT KEY FOR 2 PCS",
        &new_root().public_key().key_id(),
        &root().public_key().key_id(),
        "may sign      Alice",
        "Keep the old root key until every PC has changed",
        "runs no script until it has the new key's list",
    ] {
        assert!(text.contains(shown), "{shown} is not in {text}");
    }

    // The old passphrase does not open the new key, and without the right one nothing is even shown.
    let does = vec![Does::Types("yes"), Does::Hides(PASSPHRASE), Does::Hides("x"), Does::Hides("y")];
    let (screen, end) = with(&folder, does, &command, &AROUND);
    cannot(&end, "That is not the passphrase of this key");
    assert!(!screen.text().contains("RECEPTION-1"));
    let (_, end) = with(&folder, Vec::new(), &Command::ReplaceRoot(stick.clone(), stick.clone()), &AROUND);
    cannot(&end, "the same root key");
    assert_eq!(written(&stick).len(), 1);
}

#[test]
fn si_95_a_new_root_key_needs_a_list_that_is_good_and_its_own_tenant() {
    for (list, why) in [(None, "There is no list of the new root key"), (Some(new_list(DAY)), "list ended on")] {
        let folder = Folder::new();
        let stick = root_folder(&folder, None);
        let new = new_folder(&folder, list.as_ref());
        let does = list.iter().map(|_| Does::Types("yes")).collect();
        let (_, end) = with(&folder, does, &Command::ReplaceRoot(stick, new), &AROUND);
        cannot(&end, why);
    }
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let other = folder.0.join("other tenant");
    let kind = KeyFileKind::TenantRoot { tenant_id: id(8) };
    let file = KeyFile::seal(kind, &[21; 32], NEW_PASSPHRASE.as_bytes(), [5; 16], [6; 24], QUICK).expect("sealed");
    home::make_folder(&other).expect("a folder");
    create(&other.join("root-key.json"), &file.to_text()).expect("a key file");
    let (_, end) = with(&folder, Vec::new(), &Command::ReplaceRoot(stick, other), &AROUND);
    cannot(&end, "is for another tenant");
    // Nobody on the list: allowed, and said in capitals.
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let nobody = list_of(&new_root(), 40, NOW - DAY, 90 * DAY, &[]);
    let new = new_folder(&folder, Some(&nobody));
    let target_pc = pc(1, "RECEPTION-1");
    pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
    let does = vec![
        Does::Types("yes"),
        Does::Hides(NEW_PASSPHRASE),
        Does::TypesOwned(offered(&folder, &[target_pc])),
        Does::Types("all"),
        Does::Types("1"),
        Does::Hides(PASSPHRASE),
    ];
    let (screen, end) = with(&folder, does, &Command::ReplaceRoot(stick, new), &AROUND);
    assert_eq!(end, Ok(()));
    assert!(screen.text().contains("! NOBODY is on the new key's list."));
}

#[test]
fn si_92_all_takes_the_next_ones_when_there_are_more_than_one_act_holds() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let many: Vec<TrustPc> =
        (0..=TRUST_CHANGES).map(|n| pc(u16::try_from(n).expect("small"), &format!("PC-{n}"))).collect();
    pin_stick_pcs(&stick, &many);
    let offer = offered(&folder, &many);
    for (what, count) in [("the first", TRUST_CHANGES), ("the last one, and others again", TRUST_CHANGES)] {
        let mut does = begins(offer.clone());
        does.extend([Does::Types("all"), Does::Types(""), Does::Hides(PASSPHRASE)]);
        let (screen, end) = leave(&folder, &stick, does);
        assert_eq!(end, Ok(()), "{what}");
        assert!(screen.text().contains("1 PC more do not fit") || screen.text().contains("do not fit"), "{what}");
        assert_eq!(written(&stick).last().map(|file| file.changes().len()), Some(count), "{what}");
    }
    let [first, second] = &written(&stick)[..] else { panic!("two files") };
    let has = |file: &TrustChangesFile, pc: &TrustPc| {
        file.changes().iter().any(|one| one.change.target.device_id == pc.target.device_id)
    };
    assert!(!has(first, &many[TRUST_CHANGES]) && has(second, &many[TRUST_CHANGES]));
}

#[test]
fn si_90_no_root_key_is_used_beside_an_agent_or_when_somebody_stops() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let around = Surroundings { here: || Here::Silent, ..AROUND };
    for command in [Command::Leave(stick.clone()), Command::ReplaceRoot(stick.clone(), stick.clone())] {
        let (screen, end) = with(&folder, Vec::new(), &command, &around);
        assert!(matches!(end, Err(End::Cannot(_))) && screen.questions.is_empty(), "{end:?}");
    }
    // Leaving at any question signs nothing.
    let answers = |count: usize| {
        let mut does = begins(offered(&folder, &[pc(1, "RECEPTION-1")]));
        does.extend([Does::Types("all"), Does::Types("")]);
        does.truncate(count);
        does.push(Does::Leaves);
        does
    };
    for count in 0..=4 {
        let (_, end) = leave(&folder, &stick, answers(count));
        assert_eq!(end, Err(End::Stopped(Stop::Left)), "{count}");
    }
    assert!(written(&stick).is_empty());
    let read = |arguments: &[&str]| Command::read(arguments).is_some();
    assert!(read(&["signing", "leave", "x"]) && read(&["signing", "replace-root", "x", "y"]));
    assert!(
        !read(&["signing", "leave"])
            && !read(&["signing", "replace-root", "x"])
            && !read(&["signing", "leave", "x", "y"])
    );
}

#[test]
fn si_92_a_namesake_that_the_server_hides_behind_another_root_key_is_shown() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    // Both are really called RECEPTION-1. The holder means the first, and the server says that it trusts another key.
    let mut meant = pc(1, "RECEPTION-1");
    meant.root_key_id = new_root().public_key().key_id();
    let other = pc(2, "RECEPTION-1");
    pin_stick_pcs(&stick, &[meant.clone(), other.clone()]);
    let mut does = begins(offered(&folder, &[meant.clone(), other.clone()]));
    does.extend([Does::Types("reception-1"), Does::TypesOwned(meant.target.device_id.to_string()), Does::Types("")]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Err(End::Nothing));
    assert!(screen.text().contains("2 PCs have that name"));
    assert!(screen.text().contains("That PC trusts another root key, says the server."));
    // Whoever names the other one by its identifier is told of the first.
    let mut does = begins(offered(&folder, &[meant, other.clone()]));
    does.extend([
        Does::TypesOwned(other.target.device_id.to_string()),
        Does::Types(""),
        Does::Types(""),
        Does::Types("Note 2"),
        Does::Hides(PASSPHRASE),
    ]);
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()));
    assert!(whole(&screen).contains("More than one PC has the name reception-1."));
}

#[test]
fn si_93_what_comes_of_it_stands_above_the_passphrase_whatever_there_is_to_warn_of() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    // 250 names, each for two PCs, with a letter that is not Latin in every one.
    let many: Vec<TrustPc> = (0..500).map(|n| pc(n, &format!("PC-{}\u{456}", n / 2))).collect();
    let notes = pin_stick_pcs(&stick, &many);
    let mut does = begins(offered(&folder, &many));
    does.extend([Does::Types("all"), Does::Types("")]);
    for note in notes {
        does.push(Does::TypesOwned(note.expect("shared note")));
    }
    does.push(Does::Hides(PASSPHRASE));
    let (screen, end) = leave(&folder, &stick, does);
    assert_eq!(end, Ok(()));
    let signed = screen.lines.iter().position(|line| line.starts_with("Signed. Upload")).expect("signed");
    let last: Vec<_> = screen.lines[..signed].iter().rev().take(12).map(String::as_str).collect();
    let last = last.into_iter().rev().collect::<Vec<_>>().join("\n");
    for shown in ["250 of these names stand for more than one PC.", "500 PCs LEAVE signed-script mode.", "run ANYTHING"]
    {
        assert!(last.contains(shown), "{shown} is not in {last}");
    }
    let (warned, comes) = last.split_once("500 PCs LEAVE").expect("the count");
    assert!(warned.contains("! ") && !comes.contains("! "), "no warning stands below what comes of it: {last}");
}

#[test]
fn si_96_what_a_browser_has_put_into_the_folder_neither_stops_the_tool_nor_reaches_the_terminal() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let target_pc = pc(1, "RECEPTION-1");
    pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
    let run = || {
        let mut does = begins(offered(&folder, std::slice::from_ref(&target_pc)));
        does.extend([Does::Types("all"), Does::Types("0"), Does::Types("1"), Does::Hides(PASSPHRASE)]);
        leave(&folder, &stick, does)
    };
    // Windows allows no Esc in a name. U+009B begins the same commands to a terminal, and U+202E turns the text around.
    let hostile = stick.join("trust-changes-\u{9b}2J\u{202e}x.json");
    fs::write(&hostile, [0xff, 0xfe]).expect("written");
    fs::create_dir(stick.join("trust-changes-folder.json")).expect("a folder");
    let (screen, end) = run();
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(screen.text().contains("trust-changes-<U+009B>2J<U+202E>x.json holds no changes"));
    assert!(!screen.text().contains(['\u{9b}', '\u{202e}']));
    // A file with the name that the next one would get is never written over.
    fs::remove_file(&hostile).expect("removed");
    fs::remove_file(stick.join(format!("trust-changes-{}.json", NOW / 1000))).expect("removed");
    fs::write(stick.join(format!("trust-changes-{}.json", NOW / 1000)), "mine").expect("written");
    let (_, end) = run();
    cannot(&end, "is there already, and this tool never writes over it");
    let kept = fs::read_to_string(stick.join(format!("trust-changes-{}.json", NOW / 1000)));
    assert_eq!(kept.expect("a text"), "mine");
}

#[test]
fn si_96_an_earlier_change_that_has_ended_is_not_warned_of() {
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let target_pc = pc(1, "RECEPTION-1");
    pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
    let run = |now_ms: fn() -> u64| {
        let mut does = begins(offered(&folder, std::slice::from_ref(&target_pc)));
        does.extend([Does::Types("all"), Does::Types("1"), Does::Hides(PASSPHRASE)]);
        with(&folder, does, &Command::Leave(stick.clone()), &Surroundings { now_ms, ..AROUND })
    };
    assert_eq!(run(|| NOW).1, Ok(()));
    let (screen, end) = run(|| NOW + DAY - 1);
    assert_eq!(end, Ok(()));
    assert!(whole(&screen).contains("1 earlier change for these PCs is still good."));
    let (screen, end) = run(|| NOW + 2 * DAY);
    assert_eq!(end, Ok(()));
    assert!(!whole(&screen).contains("still good"), "{}", screen.text());
}

#[test]
fn si_94_the_time_that_is_signed_is_the_one_that_was_confirmed() {
    thread_local! { static READ: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }
    let folder = Folder::new();
    let stick = root_folder(&folder, None);
    let target_pc = pc(1, "RECEPTION-1");
    pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
    let run = |now_ms: fn() -> u64| {
        READ.set(0);
        let mut does = begins(offered(&folder, std::slice::from_ref(&target_pc)));
        does.extend([Does::Types("all"), Does::Types("1"), Does::Hides(PASSPHRASE)]);
        with(&folder, does, &Command::Leave(stick.clone()), &Surroundings { now_ms, ..AROUND })
    };
    // The third look at the clock is the one that counts for the signature.
    let (_, end) = run(|| {
        READ.set(READ.get() + 1);
        if READ.get() > 2 { NOW + 365 * DAY } else { NOW }
    });
    cannot(&end, "You said that it was 2026-12-23");
    let (_, end) = run(|| {
        READ.set(READ.get() + 1);
        if READ.get() > 2 { NOW - MINUTE } else { NOW }
    });
    cannot(&end, "You said that it was 2026-12-23");
    assert!(written(&stick).is_empty());
    let (screen, end) = run(|| {
        READ.set(READ.get() + 1);
        if READ.get() > 2 { NOW + 60 * MINUTE } else { NOW }
    });
    assert_eq!(end, Ok(()), "somebody read for an hour");
    assert_eq!(written(&stick)[0].signed_ms(), NOW + 60 * MINUTE);
    assert!(screen.text().contains(&format!("Signed on       {}", moment(NOW + 60 * MINUTE))));
}

#[test]
fn si_95_the_new_folders_list_is_by_the_new_key_and_not_from_the_future() {
    for (list, why) in [
        // The old root key's own list, put where the new one's belongs.
        (list_of(&root(), 40, NOW - DAY, 90 * DAY, &[(&alice(), "Alice")]), "There is no list of the new root key"),
        (list_of(&new_root(), 40, NOW + 200 * DAY, 90 * DAY, &[(&alice(), "Alice")]), "this has not come yet"),
    ] {
        let folder = Folder::new();
        let stick = root_folder(&folder, None);
        let new = new_folder(&folder, None);
        let by = if why.contains("no list") { root() } else { new_root() };
        let anchor = TrustAnchor::new(id(9), by.public_key(), 40).expect("an anchor");
        let text = KeyListFile::new(anchor, list).expect("a file").to_text().expect("text");
        create(&new.join("key-list.json"), &text).expect("a list");
        let (_, end) = with(&folder, vec![Does::Types("yes")], &Command::ReplaceRoot(stick, new), &AROUND);
        cannot(&end, why);
    }
}

#[test]
fn si_74_an_agent_that_appears_meanwhile_ends_the_signing_of_a_change() {
    thread_local! { static CLEAR: std::cell::Cell<u32> = const { std::cell::Cell::new(0) }; }
    let here = || {
        let left = CLEAR.get();
        CLEAR.set(left.saturating_sub(1));
        if left > 0 { Here::NoAgent } else { Here::Silent }
    };
    let around = Surroundings { here, ..AROUND };
    // At the start; before and after the new key's passphrase; before and after the old one's.
    for looks in 0..=5 {
        CLEAR.set(looks);
        let folder = Folder::new();
        let stick = root_folder(&folder, None);
        let new = new_folder(&folder, Some(&new_list(90 * DAY)));
        let target_pc = pc(1, "RECEPTION-1");
        pin_stick_pcs(&stick, std::slice::from_ref(&target_pc));
        let does = vec![
            Does::Types("yes"),
            Does::Hides(NEW_PASSPHRASE),
            Does::TypesOwned(offered(&folder, &[target_pc])),
            Does::Types("all"),
            Does::Types(""),
            Does::Hides(PASSPHRASE),
        ];
        let (screen, end) = with(&folder, does, &Command::ReplaceRoot(stick.clone(), new), &around);
        assert_eq!(end.is_ok(), looks == 5, "{looks}: {end:?}");
        assert_eq!(written(&stick).len(), usize::from(looks == 5), "{looks}");
        let asked = screen.questions.iter().filter(|question| question.contains("passphrase")).count();
        assert_eq!(asked, [0, 0, 1, 1, 2, 2][usize::try_from(looks).expect("small")], "{looks}");
    }
}
