//! Tests of what the package's actions decide and change (`P4.4b1`), on a simulated folder.

use std::collections::BTreeMap;

use ownrmm_agent_core::sim::{FaultRule, SimulatedRandom, SimulatedStorage, WriteFault};
use ownrmm_agent_core::store::{AgentStore, SpoolLimits};
use ownrmm_agent_core::trust::mark_of;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::sign::{KeyFamily, SigningKey};

use super::*;

const HOST: &str = "agent.example.test";
const WILL_ENROLL: Configured = Configured { kept_identity: false, in_mode: false };
const KEPT_IDENTITY: Configured = Configured { kept_identity: true, in_mode: false };
const NOW: u64 = 1_760_000_000_000;

struct Pc {
    storage: SimulatedStorage,
    rng: SimulatedRandom,
}

impl Pc {
    fn new() -> Self {
        Self { storage: SimulatedStorage::new(), rng: SimulatedRandom::new(9) }
    }

    fn enroll(&self, revoked: bool) {
        let (mut store, _) =
            AgentStore::open(&self.storage, &BTreeMap::new(), SpoolLimits::default(), &self.rng).unwrap();
        let identity = IdentityState::Enrolled {
            device_id: Id::from_bytes([3; 16]),
            public_key: [4; 32],
            revoked,
            pending_reenroll: None,
        };
        store.save_identity(&self.storage, identity, &self.rng).unwrap();
        remove(&self.storage, ENROLL_TOKEN_FILE_NAME).unwrap();
    }

    fn configure(&self, request: &SetupRequest, token: Option<u8>) -> Result<Configured, Refusal> {
        self.configure_with(request, token.map(|byte| format!("{}\n{ALLOW_UNSIGNED}", token_text(byte))).as_deref())
    }

    fn configure_with(&self, request: &SetupRequest, input: Option<&str>) -> Result<Configured, Refusal> {
        let input = input.map(|text| parse_enroll_input(text.as_bytes()).unwrap());
        configure(&self.storage, &self.rng, request, input, NOW, &|keep| clear_simulated(&self.storage, keep), None)
    }

    /// While an update of the agent is not over. `note` tells its recovery service.
    fn configure_beside(
        &self,
        request: &SetupRequest,
        input: Option<&str>,
        note: &dyn Fn() -> Result<(), Refusal>,
    ) -> Result<Configured, Refusal> {
        let input = input.map(|text| parse_enroll_input(text.as_bytes()).unwrap());
        let clear = |keep: &[&str]| clear_simulated(&self.storage, keep);
        configure(&self.storage, &self.rng, request, input, NOW, &clear, Some(note))
    }

    /// What the agent finds when it starts.
    fn trust(&self) -> Trust {
        let text = self.get(CONFIG_FILE_NAME).map(|raw| ServiceConfig::parse_bytes(raw.as_bytes()).unwrap().trust);
        Trust::read(&self.storage, &text.unwrap_or_default(), 0)
    }

    fn mark(&self) -> Option<u64> {
        self.trust().record().filter(|record| record.anchor().is_some()).map(TrustRecord::mark_ms)
    }

    fn undo(&self) {
        undo(&self.storage, &self.rng).unwrap();
    }

    fn get(&self, name: &str) -> Option<String> {
        read(&self.storage, name, 4_096).unwrap().map(|raw| String::from_utf8(raw).unwrap())
    }

    fn host(&self) -> Option<String> {
        self.get(CONFIG_FILE_NAME)
            .map(|raw| ServiceConfig::parse_bytes(raw.as_bytes()).unwrap().origin.host().to_owned())
    }

    fn names(&self) -> Vec<String> {
        self.storage.list_dir("").unwrap()
    }
}

fn token_text(byte: u8) -> String {
    EnrollmentToken::from_random(&[byte; 32]).expose().to_owned()
}

fn server(host: &str) -> SetupRequest {
    SetupRequest { server: host.to_owned(), ..SetupRequest::default() }
}

fn repair() -> SetupRequest {
    SetupRequest { finished_before: true, ..SetupRequest::default() }
}

fn words(text: &[&str]) -> Vec<String> {
    text.iter().map(|word| (*word).to_owned()).collect()
}

fn configure_words(server: &str, input: &str, image: &str) -> Vec<String> {
    words(&[
        "configure",
        "--repair",
        "0",
        "--older",
        "",
        "--server",
        server,
        "--proxy",
        "",
        "--pins",
        "",
        "--input",
        input,
        "--image",
        image,
        "--version",
        "0.1.0",
    ])
}

#[test]
fn pk_10_options_are_taken_once_in_order_and_in_full() {
    let image = Sha256Hex::of(b"x").to_string();
    let good = configure_words(HOST, r"C:\in put\x", &image);
    let Ok(MsiStep::Configure { request, .. }) = parse_step(&good) else { panic!("refused") };
    assert_eq!((request.server.as_str(), request.input.as_str()), (HOST, r"C:\in put\x"));

    // What `SERVERHOST=a" --input "C:\other` turns the command line into, and what a last backslash does.
    let mut added = good.clone();
    added.splice(7..7, words(&["--input", r"C:\other"]));
    let mut replaced = good.clone();
    replaced[7] = "--input".to_owned();
    let mut quote = good.clone();
    quote[12] = r#"C:\x" --version"#.to_owned();
    for bad in [
        added,
        replaced,
        quote,
        good[..15].to_vec(),
        words(&["configure"]),
        words(&["undo"]),
        words(&["undo", "--stop", "2"]),
        words(&["start", "x"]),
        words(&["finish-console-removal"]),
        words(&["other"]),
        vec![],
    ] {
        assert_eq!(parse_step(&bad), Err(Refusal::Arguments), "{bad:?}");
    }
    assert_eq!(parse_step(&configure_words(HOST, "", "not a digest")), Err(Refusal::Arguments));
}

#[test]
fn pk_11_a_repair_takes_no_value() {
    let image = Sha256Hex::of(b"x").to_string();
    let mut args = configure_words("", "", &image);
    args[2] = "1".to_owned();
    assert!(matches!(parse_step(&args), Ok(MsiStep::Configure { request, .. }) if request.finished_before));
    for value in [4, 6, 8, 10, 12] {
        let mut args = args.clone();
        args[value] = HOST.to_owned();
        assert_eq!(parse_step(&args), Err(Refusal::Arguments), "{}", args[value - 1]);
    }
    args[2] = "2".to_owned();
    assert_eq!(parse_step(&args), Err(Refusal::Arguments));
}

/// A trust line of the root key made from `seed`.
fn trust_line(seed: u8, lowest: u64) -> String {
    let root = SigningKey::from_seed(KeyFamily::TenantRoot, &[seed; 32]).public_key();
    TrustAnchor::new(Id::from_bytes([5; 16]), root, lowest).unwrap().to_string()
}

#[test]
fn pk_7_input_holds_a_token_and_a_word_about_trust_and_nothing_unknown() {
    let (token, line) = (token_text(1), trust_line(1, 1));
    for good in [token.clone(), format!("{token}\r\n"), format!("\u{feff}\r\n  {token}  \n\n")] {
        let input = parse_enroll_input(good.as_bytes()).unwrap();
        assert_eq!((input.token.unwrap().expose(), input.trust), (token.as_str(), Asked::Nothing));
    }
    let both = parse_enroll_input(format!("{line}\r\n{token}\r\n").as_bytes()).unwrap();
    assert!(both.token.is_some() && matches!(both.trust, Asked::Join(anchor) if anchor.to_string() == line));
    assert!(parse_enroll_input(line.as_bytes()).unwrap().token.is_none(), "an enrolled PC needs no token to join");
    assert_eq!(parse_enroll_input(format!("{token}\n{ALLOW_UNSIGNED}").as_bytes()).unwrap().trust, Asked::Unsigned);
    let long = format!("{token}\n{}", " ".repeat(MAX_ENROLL_INPUT_BYTES));
    for bad in [
        "",
        "\n",
        ALLOW_UNSIGNED,
        "ownrmm-enroll-v1.short",
        &format!("{token}\n{token}"),
        &format!("{token}\nother"),
        &long,
        // Two answers to one question, and a trust line with a slip in it: neither is ever skipped.
        &format!("{token}\n{line}\n{line}"),
        &format!("{token}\n{line}\n{ALLOW_UNSIGNED}"),
        &format!("{token}\n{}x", &line[..line.len() - 1]),
        &format!("{token}\nownrmm-trust-v1."),
        &format!("{token}\n{ALLOW_UNSIGNED}s"),
    ] {
        assert_eq!(parse_enroll_input(bad.as_bytes()), Err(Refusal::InputInvalid), "{bad:?}");
    }
    assert_eq!(parse_enroll_input(&[0xff, 0xfe, 0x6f, 0x00]), Err(Refusal::InputInvalid));
}

#[test]
fn pk_24_a_first_install_says_one_or_the_other_or_changes_nothing() {
    let pc = Pc::new();
    assert_eq!(pc.configure_with(&server(HOST), Some(&token_text(1))), Err(Refusal::TrustMissing));
    assert!(pc.names().is_empty(), "{:?}", pc.names());

    // Without the mode: the choice is kept, so that a PC that has not enrolled yet is not asked again.
    assert_eq!(pc.configure(&server(HOST), Some(1)), Ok(WILL_ENROLL));
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.trust(), Trust::Out(None));
    assert_eq!(pc.configure_with(&server(HOST), Some(&token_text(2))), Ok(WILL_ENROLL));
    assert_eq!(pc.configure(&repair(), None), Ok(WILL_ENROLL));

    // A trust line that comes later takes the place of the choice. The PC has no key yet, so there is no mark.
    let input = format!("{}\n{}", token_text(1), trust_line(1, 4));
    let joined = Configured { in_mode: true, ..WILL_ENROLL };
    assert_eq!(pc.configure_with(&server(HOST), Some(&input)), Ok(joined));
    assert_eq!(pc.mark(), Some(0));
    drop_undo(&pc.storage).unwrap();
    // From then on nothing that an installation says takes it out, another server's name included.
    for request in [repair(), server(HOST), server("other.example.test")] {
        assert_eq!(pc.configure(&request, Some(1)), Ok(joined), "{request:?}");
        assert_eq!(pc.mark(), Some(0));
    }
}

#[test]
fn pk_26_beside_an_update_the_note_comes_after_the_undo_record_and_before_any_other_change() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    let proxied = SetupRequest { proxy: "proxy.example.test:3128".to_owned(), ..server(HOST) };
    let before = pc.get(CONFIG_FILE_NAME);
    // It cannot be written: the installation stops, and there is nothing to take back.
    let full = || Err(Refusal::UpdateOpen);
    assert_eq!(pc.configure_beside(&proxied, None, &full), Err(Refusal::UpdateOpen));
    assert_eq!(pc.get(CONFIG_FILE_NAME), before);
    pc.undo();
    assert_eq!(pc.get(CONFIG_FILE_NAME), before);
    let seen = std::cell::Cell::new(false);
    let note = || {
        assert!(pc.get(UNDO_RECORD).is_some(), "there is a way back already");
        assert_eq!(pc.get(CONFIG_FILE_NAME), before, "and nothing has changed");
        seen.set(true);
        Ok(())
    };
    assert_eq!(pc.configure_beside(&proxied, None, &note), Ok(KEPT_IDENTITY));
    assert!(seen.get() && pc.get(CONFIG_FILE_NAME) != before);
    // What is refused leaves no note.
    let never = || -> Result<(), Refusal> { panic!("a refused installation says nothing") };
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.configure_beside(&server("other.example.test"), None, &never), Err(Refusal::OtherServer));
}

#[test]
fn pk_24_pk_26_nothing_makes_a_pc_join_the_mode_beside_an_update() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    let input = format!("{}\n{}", token_text(1), trust_line(1, 1));
    let before = pc.names();
    let refused = pc.configure_beside(&server(HOST), Some(&input), &|| Ok(()));
    assert_eq!((refused, pc.names()), (Err(Refusal::UpdateOpen), before));
    // Once it has joined, the same input changes nothing, and one command still does for every PC.
    pc.configure_with(&server(HOST), Some(&input)).unwrap();
    drop_undo(&pc.storage).unwrap();
    let joined = Configured { kept_identity: true, in_mode: true };
    assert_eq!(pc.configure_beside(&server(HOST), Some(&input), &|| Ok(())), Ok(joined));
}

#[test]
fn pk_24_one_command_for_every_pc() {
    let (line, other) = (trust_line(1, 1), trust_line(2, 1));
    let input = |line: &str| format!("{}\n{line}", token_text(1));
    let joined = Configured { kept_identity: true, in_mode: true };
    let enrolled = || {
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        drop_undo(&pc.storage).unwrap();
        pc.enroll(false);
        pc
    };
    // Enrolled, outside the mode: it stays so until a trust line says otherwise, and then joins with the mark.
    let pc = enrolled();
    assert_eq!(pc.configure_with(&server(HOST), Some(&token_text(1))), Ok(KEPT_IDENTITY));
    assert_eq!(pc.configure_with(&server(HOST), Some(&input(&line))), Ok(joined));
    assert_eq!(pc.mark(), Some(mark_of(NOW)));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);
    drop_undo(&pc.storage).unwrap();
    // In the mode under the same root key: nothing changes, whatever the lowest serial.
    let before = pc.storage.raw_file(TRUST_RECORD_PATH);
    for text in [line.clone(), trust_line(1, 9), ALLOW_UNSIGNED.to_owned()] {
        assert_eq!(pc.configure_with(&server(HOST), Some(&input(&text))), Ok(joined), "{text}");
        assert_eq!(pc.storage.raw_file(TRUST_RECORD_PATH), before);
    }
    // Under another one, and beside a record that cannot be read: refused, and an installation that says nothing goes on.
    assert_eq!(pc.configure_with(&server(HOST), Some(&input(&other))), Err(Refusal::OtherTrust));
    pc.storage.overwrite_raw(TRUST_RECORD_PATH, b"damaged".to_vec());
    assert_eq!(pc.configure_with(&server(HOST), Some(&input(&line))), Err(Refusal::OtherTrust));
    assert_eq!(pc.configure(&repair(), None), Ok(joined));
    assert_eq!(pc.storage.raw_file(TRUST_RECORD_PATH), Some(b"damaged".to_vec()));

    // It left the mode and joins again: it remembers what it knew.
    let pc = enrolled();
    pc.configure_with(&server(HOST), Some(&input(&line))).unwrap();
    drop_undo(&pc.storage).unwrap();
    let record = TrustRecord::read(&pc.storage, 0).unwrap().unwrap().left();
    record.write(&pc.storage, &pc.rng, 0).unwrap();
    assert_eq!(pc.configure_with(&server(HOST), Some(&input(&other))), Ok(joined));
    pc.undo();
    assert!(matches!(pc.trust(), Trust::Out(Some(record)) if record.mark_ms() == mark_of(NOW)));

    // A removal that was not finished takes the old trust with it.
    let pc = enrolled();
    pc.configure_with(&server(HOST), Some(&input(&line))).unwrap();
    drop_undo(&pc.storage).unwrap();
    write_atomic(&pc.storage, REMOVAL_MARK, b"", &pc.rng).unwrap();
    assert_eq!(pc.configure_with(&server(HOST), Some(&token_text(2))), Err(Refusal::TrustMissing));
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(WILL_ENROLL));
    assert_eq!(pc.trust(), Trust::Out(None));
}

#[test]
fn pk_24_a_join_is_undone_with_its_installation_until_the_server_has_accepted_it() {
    let input = format!("{}\n{}", token_text(1), trust_line(1, 1));
    for (enrolled, accepted) in [(false, false), (true, false), (true, true)] {
        let pc = Pc::new();
        if enrolled {
            pc.configure(&server(HOST), Some(1)).unwrap();
            drop_undo(&pc.storage).unwrap();
            pc.enroll(false);
        }
        let before = pc.names();
        assert!(pc.configure_with(&server(HOST), Some(&input)).unwrap().in_mode);
        if accepted {
            keep_join(&pc.storage, &pc.rng).unwrap();
        }
        // The power went, and Windows takes the installation back much later.
        pc.undo();
        assert_eq!(matches!(pc.trust(), Trust::In(_)), accepted, "{enrolled} {accepted}");
        if accepted {
            assert!(pc.get(CONFIG_FILE_NAME).unwrap().contains("ownrmm-trust-v1."), "an older agent does not start");
        } else {
            assert_eq!(pc.names(), before);
        }
        keep_join(&pc.storage, &pc.rng).unwrap();
        assert!(!pc.names().contains(&UNDO_DIR.to_owned()), "without an installation there is nothing to note");
    }
}

#[test]
fn pk_24_what_an_administrator_changed_since_survives_a_late_rollback() {
    let anchor = TrustAnchor::parse(&trust_line(1, 1)).unwrap();
    // What the service does for `trust join` (`SI-9`, item 4), with an installation that waits for its end.
    let join_here = |pc: &Pc| {
        settle_trust(&pc.storage, &pc.rng).unwrap();
        let mut config = ServiceConfig::parse_bytes(pc.get(CONFIG_FILE_NAME).unwrap().as_bytes()).unwrap();
        config.trust = TrustText::Line(anchor.to_string());
        write_config(&pc.storage, &pc.rng, &config).unwrap();
        TrustRecord::joining(anchor.clone(), None, Some(NOW), 0).write(&pc.storage, &pc.rng, 0).unwrap();
    };
    for enrolled in [true, false] {
        // An installation that had nothing to do with the mode, and whose commit action never ran.
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        drop_undo(&pc.storage).unwrap();
        if enrolled {
            pc.enroll(false);
        }
        pc.configure(&repair(), None).unwrap();
        let token = pc.get(ENROLL_TOKEN_FILE_NAME);
        join_here(&pc);
        pc.undo();
        assert!(matches!(pc.trust(), Trust::In(_)), "enrolled {enrolled}");
        assert!(pc.get(CONFIG_FILE_NAME).unwrap().contains("ownrmm-trust-v1."), "an older agent does not start");
        assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), token, "a PC that has not enrolled yet keeps its token");
    }

    // A note that outlived its installation says nothing about the next one.
    for word in [JOIN_NEW, JOIN_LEFT, JOIN_KEPT] {
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        drop_undo(&pc.storage).unwrap();
        pc.enroll(false);
        join_here(&pc);
        pc.storage.ensure_dir(UNDO_DIR).unwrap();
        write_atomic(&pc.storage, UNDO_JOIN, word.as_bytes(), &pc.rng).unwrap();
        let proxied = SetupRequest { proxy: "proxy.example.test:1".to_owned(), ..server(HOST) };
        pc.configure(&proxied, None).unwrap();
        pc.undo();
        assert!(matches!(pc.trust(), Trust::In(_)), "{word}");
        assert!(!pc.get(CONFIG_FILE_NAME).unwrap().contains("proxy"), "{word}: the rest is undone");
    }
}

#[test]
fn pk_24_a_join_that_is_cut_at_any_write_can_be_undone_or_done_again() {
    let input = format!("{}\n{}", token_text(1), trust_line(1, 1));
    for enrolled in [false, true] {
        for path in [UNDO_RECORD, UNDO_JOIN, CONFIG_FILE_NAME, TRUST_RECORD_PATH, ENROLL_TOKEN_FILE_NAME] {
            if enrolled && path == ENROLL_TOKEN_FILE_NAME {
                continue;
            }
            for undone in [false, true] {
                let what = format!("{path}, enrolled {enrolled}, undone {undone}");
                let pc = Pc::new();
                if enrolled {
                    pc.configure(&server(HOST), Some(1)).unwrap();
                    drop_undo(&pc.storage).unwrap();
                    pc.enroll(false);
                }
                let before = pc.names();
                pc.storage.inject_fault(FaultRule::once(path, WriteFault::CreateTemp(StorageError::NoSpace)));
                assert_eq!(pc.configure_with(&server(HOST), Some(&input)), Err(Refusal::Storage), "{what}");
                // Either it is where it was, or it is in the mode. It never forgets that somebody meant to protect it.
                let named = pc.get(CONFIG_FILE_NAME).is_some_and(|raw| raw.contains("ownrmm-trust-v1."));
                assert_eq!(named, !matches!(pc.trust(), Trust::Out(_)), "{what}");
                if undone {
                    pc.undo();
                    assert_eq!((pc.names(), pc.trust()), (before, Trust::Out(None)), "{what}");
                }
                let done = pc.configure_with(&server(HOST), Some(&input)).unwrap();
                assert!(done.in_mode && matches!(pc.trust(), Trust::In(_)), "{what}");
                assert!(!enrolled || pc.mark() == Some(mark_of(NOW)), "{what}");
            }
        }
    }
}

#[test]
fn pk_14_an_input_that_an_installation_still_needs_is_not_left_over() {
    let read = |text: String| parse_enroll_input(text.as_bytes()).unwrap();
    let anchor = |seed| TrustAnchor::parse(&trust_line(seed, 1)).unwrap();
    let plain = read(token_text(1));
    let joins = read(format!("{}\n{}", token_text(1), trust_line(1, 7)));
    assert!(is_left_over(&plain, None) && is_left_over(&plain, Some(&anchor(1))));
    assert!(is_left_over(&joins, Some(&anchor(1))));
    assert!(!is_left_over(&joins, None) && !is_left_over(&joins, Some(&anchor(2))));
}

#[cfg(not(feature = "dev-ca"))]
#[test]
fn pr_3_a_release_build_takes_no_lab_line() {
    let text = format!("{}\nlab-port=8443", token_text(1));
    assert_eq!(parse_enroll_input(text.as_bytes()), Err(Refusal::InputInvalid));
}

#[test]
fn pk_8_input_path_is_full_local_and_on_the_windows_drive() {
    assert_eq!(check_input_path(r"C:\ProgramData\OwnRMM\enroll.input", 'c'), Ok(()));
    for bad in [
        "",
        "enroll.input",
        r"D:\enroll.input",
        r"\\server\share\x",
        r"\\?\C:\x",
        r"\\.\pipe\x",
        r"C:\a\..\b",
        r"C:\a:b",
        "C:/a",
        r"C:x",
        r"\a\b",
        "C:\\a\nb",
    ] {
        assert_eq!(check_input_path(bad, 'C'), Err(Refusal::InputNotProtected), "{bad}");
    }
}

#[test]
fn pk_13_first_install_needs_a_server_and_a_token() {
    let pc = Pc::new();
    assert_eq!(pc.configure(&server(""), Some(1)), Err(Refusal::ServerMissing));
    assert_eq!(pc.configure(&server(HOST), None), Err(Refusal::InputMissing));
    for bad in ["Agent.Example.Test", "https://agent.example.test", "agent.example.test:443", "a b"] {
        assert_eq!(pc.configure(&server(bad), Some(1)), Err(Refusal::SettingsInvalid), "{bad}");
    }
    assert!(pc.names().is_empty(), "a refusal changes nothing: {:?}", pc.names());

    assert_eq!(pc.configure(&server(HOST), Some(1)), Ok(WILL_ENROLL));
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
    assert_eq!((pc.host().as_deref(), pc.get(ENROLL_TOKEN_FILE_NAME)), (Some(HOST), Some(token_text(1))));
}

#[test]
fn pk_13_proxy_and_pins_are_read_strictly_and_kept_by_an_upgrade() {
    let pc = Pc::new();
    let pin = Sha256Hex::of(b"key").to_string();
    let mut request = SetupRequest { proxy: "proxy.example.test:3128".into(), pins: pin.clone(), ..server(HOST) };
    pc.configure(&request, Some(1)).unwrap();
    let before = pc.get(CONFIG_FILE_NAME).unwrap();
    assert!(before.contains(&pin) && before.contains("proxy.example.test:3128"));
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    assert_eq!(pc.configure(&server(""), None), Ok(KEPT_IDENTITY));
    assert_eq!(pc.get(CONFIG_FILE_NAME), Some(before));
    for bad in ["proxy", "proxy:", "proxy:0", "user:pw@proxy:1", "proxy:99999"] {
        request.proxy = bad.to_owned();
        assert_eq!(pc.configure(&request, None), Err(Refusal::SettingsInvalid), "{bad}");
    }
    request.proxy.clear();
    let many = (0..5u8).map(|byte| Sha256Hex::of(&[byte]).to_string()).collect::<Vec<_>>().join(",");
    for bad in ["zz", &format!("{pin},"), &pin.to_uppercase(), &many] {
        request.pins = bad.to_owned();
        assert_eq!(pc.configure(&request, None), Err(Refusal::SettingsInvalid), "{bad}");
    }
}

#[test]
fn pk_13_an_enrolled_pc_keeps_its_identity_and_uses_no_token() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    let identity = pc.get(IDENTITY_CACHE_PATH);
    // The same command that is sent to new PCs, with a new token.
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(KEPT_IDENTITY));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);
    assert_eq!(pc.configure(&server("other.example.test"), Some(2)), Err(Refusal::OtherServer));
    assert_eq!((pc.get(IDENTITY_CACHE_PATH), pc.host().as_deref()), (identity, Some(HOST)));
}

#[test]
fn pk_13_a_revoked_pc_takes_a_new_token_for_the_same_server() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.enroll(true);
    assert_eq!(pc.configure(&server(HOST), None), Ok(KEPT_IDENTITY));
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(KEPT_IDENTITY));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
}

#[test]
fn pk_13_a_waiting_token_is_never_used_for_another_server() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.configure(&repair(), None), Ok(WILL_ENROLL), "the PC was offline until now");
    assert_eq!(pc.configure(&server("other.example.test"), None), Err(Refusal::InputMissing));
    assert_eq!(pc.configure(&server("other.example.test"), Some(2)), Ok(WILL_ENROLL));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
}

#[test]
fn pk_15_undo_puts_back_exactly_what_was_there() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.undo();
    assert!(pc.names().is_empty(), "{:?}", pc.names());

    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    let before = pc.get(CONFIG_FILE_NAME);
    pc.configure(&server("other.example.test"), Some(2)).unwrap();
    pc.undo();
    assert_eq!((pc.get(CONFIG_FILE_NAME), pc.get(ENROLL_TOKEN_FILE_NAME)), (before, Some(token_text(1))));
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
    pc.undo();
    assert_eq!(pc.names().len(), 2, "undo without a record does nothing");
}

#[test]
fn pk_15_undo_keeps_an_identity_that_came_in_between() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.enroll(false);
    pc.undo();
    assert_eq!(pc.host().as_deref(), Some(HOST));
    assert_eq!(pc.configure(&server(HOST), Some(1)), Ok(KEPT_IDENTITY), "the next try goes on with it");
}

#[test]
fn pk_15_after_a_cut_the_next_try_still_knows_the_way_back() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    // The power goes here. The next try succeeds or fails.
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.undo();
    assert!(pc.names().is_empty(), "{:?}", pc.names());
    // Cut after the last step and before the commit action: a repair does not take that for an unfinished install.
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.configure(&repair(), None).unwrap();
    pc.undo();
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
    // The same for an upgrade of a product that Windows has on record.
    begin_undo(&pc.storage, &pc.rng, false).unwrap();
    let upgrade = SetupRequest { finished_before: true, proxy: "proxy.example.test:1".into(), ..server(HOST) };
    pc.configure(&upgrade, None).unwrap();
    pc.undo();
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
}

#[test]
fn pk_15_a_write_that_fails_anywhere_can_be_undone() {
    for path in [UNDO_CONFIG, UNDO_TOKEN, UNDO_RECORD, CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME] {
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        drop_undo(&pc.storage).unwrap();
        let before = pc.get(CONFIG_FILE_NAME);
        pc.storage.inject_fault(FaultRule::once(path, WriteFault::CreateTemp(StorageError::NoSpace)));
        assert_eq!(pc.configure(&server("other.example.test"), Some(2)), Err(Refusal::Storage), "{path}");
        pc.undo();
        assert_eq!((pc.get(CONFIG_FILE_NAME), pc.get(ENROLL_TOKEN_FILE_NAME)), (before, Some(token_text(1))), "{path}");
    }
}

#[test]
fn pk_18_only_our_own_scheduled_renames_are_dropped() {
    let folder = r"C:\Program Files\OwnRMM";
    let raw = |names: &[&str]| -> Vec<u16> {
        names.iter().flat_map(|name| name.encode_utf16().chain([0])).chain([0]).collect()
    };
    let exe = r"\??\C:\PROGRAM FILES\OwnRMM\ownrmm-agent.exe";
    let (other, target) = (r"\??\C:\Windows\Temp\a.tmp", r"!\??\C:\Windows\a.dll");
    let near = r"*1\??\C:\Program Files\OwnRMM Other\x";
    let mixed = raw(&[
        r"*1\??\C:\Program Files\OwnRMM\TBM1.tmp",
        "",
        other,
        target,
        near,
        "",
        exe,
        "",
        r"*1\??\C:\Program Files\OwnRMM\TBM2.tmp",
        &format!("*1{exe}"),
        other,
        "",
    ]);
    assert_eq!(drop_scheduled(&mixed, folder, &[]), Some(raw(&[other, target, near, "", other, ""])));
    assert_eq!(drop_scheduled(&raw(&[exe, ""]), folder, &[]), Some(Vec::new()));
    assert_eq!(drop_scheduled(&raw(&[other, target, near, ""]), folder, &[]), None);
    // Cut short or empty: nothing is lost and nothing is made up.
    assert_eq!(drop_scheduled(&[], folder, &[]), None);
    assert_eq!(drop_scheduled(&[0], folder, &[]), None);
    assert_eq!(drop_scheduled(&"no end".encode_utf16().collect::<Vec<_>>(), folder, &[]), None);
}

#[test]
fn pk_18_the_way_back_is_found_and_kept() {
    let folder = r"C:\Program Files\OwnRMM";
    let exe = r"C:\Program Files\OwnRMM\ownrmm-agent.exe";
    let raw = |names: &[&str]| -> Vec<u16> {
        names.iter().flat_map(|name| name.encode_utf16().chain([0])).chain([0]).collect()
    };
    let place = r"*1\??\C:\PROGRAM FILES\OwnRMM\ownrmm-agent.exe";
    let delete = r"\??\C:\Program Files\OwnRMM\ownrmm-agent.exe";
    let (first, second) = (r"\??\C:\Program Files\OwnRMM\TBM1.tmp", r"\??\C:\Program Files\OwnRMM\TBM2.tmp");
    let path = |name: &str| name.replace(r"\??\", "");
    let other = r"\??\C:\Windows\Temp\a.tmp";
    // As Windows Installer leaves it: the new program goes twice, then the old one comes. It renames over nothing, so the
    // deletion before it has to stay.
    let left = raw(&[delete, "", delete, "", first, place]);
    let way_back = raw(&[place, "", first, place]);
    assert_eq!(scheduled_for(&left, exe), [path(first)]);
    assert_eq!(drop_scheduled(&left, folder, &[path(first)]), Some(way_back.clone()));
    assert_eq!(drop_scheduled(&way_back, folder, &[path(first)]), None, "nothing is added twice");
    // A second installation that fails adds more. What it adds would undo the first way back.
    let twice = raw(&[place, "", first, place, other, "", delete, "", second, place]);
    assert_eq!(scheduled_for(&twice, exe), [path(first), path(second)]);
    let expected = raw(&[place, "", first, place, other, ""]);
    assert_eq!(drop_scheduled(&twice, folder, &[path(first).to_lowercase()]), Some(expected));
    let both = raw(&[place, "", first, place, other, "", place, "", second, place]);
    assert_eq!(drop_scheduled(&twice, folder, &[path(first), path(second)]), Some(both));
    // A deletion of that file is no way back, and what is somewhere else is not ours.
    assert_eq!(drop_scheduled(&raw(&[first, ""]), folder, &[path(first)]), Some(Vec::new()));
    let elsewhere = [r"\??\C:\Users\Public\x.exe", place, r"\??\C:\Program Files\OwnRMM\sub\x.exe", place, first, ""];
    assert!(scheduled_for(&raw(&elsewhere), exe).is_empty());
    assert!(scheduled_for(&[], exe).is_empty());
    assert!(scheduled_for(&"no end".encode_utf16().collect::<Vec<_>>(), exe).is_empty());
}

#[test]
fn pk_10_the_rollback_actions_take_their_options_and_nothing_else() {
    let words = |line: &str| line.split(' ').map(str::to_owned).collect::<Vec<_>>();
    let image = Sha256Hex::of(b"program");
    let digest = image.to_string();
    assert_eq!(parse_step(&words(&format!("make-room --image {digest}"))), Ok(MsiStep::MakeRoom { image }));
    let undo = |stop: &str, older: &str| {
        parse_step(&["undo", "--stop", stop, "--older", older, "--image", &digest].map(str::to_owned))
    };
    assert_eq!(undo("0", ""), Ok(MsiStep::Undo { stop: false, alone: false, image }));
    assert_eq!(undo("1", ""), Ok(MsiStep::Undo { stop: true, alone: true, image }));
    assert_eq!(
        undo("1", "{11111111-2222-3333-4444-555555555555}"),
        Ok(MsiStep::Undo { stop: true, alone: false, image })
    );
    for (stop, older) in [("0", "x"), ("2", ""), ("", ""), ("1", "a\" --stop \"0")] {
        assert_eq!(undo(stop, older), Err(Refusal::Arguments), "{stop} {older}");
    }
    for bad in ["make-room", "make-room --image x", "undo --stop 1"] {
        assert_eq!(parse_step(&words(bad)), Err(Refusal::Arguments), "{bad}");
    }
}

#[test]
fn pk_19_a_removal_that_was_cut_off_leaves_no_identity_to_come_back() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    write_atomic(&pc.storage, "keys/device.active", b"key", &pc.rng).unwrap();
    write_atomic(&pc.storage, ENROLL_INPUT_FILE_NAME, b"input", &pc.rng).unwrap();
    write_atomic(&pc.storage, REMOVAL_MARK, b"", &pc.rng).unwrap();
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(WILL_ENROLL));
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_INPUT_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
}

/// An enrolled PC whose removal was asked for by the console and is not finished.
fn half_removed() -> Pc {
    let pc = Pc::new();
    let request = SetupRequest { proxy: "proxy.example.test:3128".into(), ..server(HOST) };
    pc.configure(&request, Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    pc.enroll(false);
    write_atomic(&pc.storage, REMOVAL_MARK, b"", &pc.rng).unwrap();
    pc
}

#[test]
fn pk_13_pk_22_a_refusal_during_a_removal_changes_nothing() {
    for (request, token, refusal) in [
        // The same package again is a repair: it names no server, and the old token is no use.
        (repair(), None, Refusal::InputMissing),
        (server(HOST), None, Refusal::InputMissing),
        (server("a b"), Some(2), Refusal::SettingsInvalid),
    ] {
        let pc = half_removed();
        let before = (pc.names(), pc.get(CONFIG_FILE_NAME), pc.get(IDENTITY_CACHE_PATH));
        assert_eq!(pc.configure(&request, token), Err(refusal));
        pc.undo();
        assert_eq!((pc.names(), pc.get(CONFIG_FILE_NAME), pc.get(IDENTITY_CACHE_PATH)), before, "{refusal:?}");
    }
}

#[test]
fn pk_13_a_repair_during_a_removal_knows_its_server_and_a_named_server_starts_afresh() {
    let pc = half_removed();
    let before = pc.get(CONFIG_FILE_NAME);
    assert_eq!(pc.configure(&repair(), Some(2)), Ok(WILL_ENROLL));
    assert_eq!((pc.get(CONFIG_FILE_NAME), pc.get(IDENTITY_CACHE_PATH)), (before, None));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
    assert!(!exists(&pc.storage, REMOVAL_MARK).unwrap());

    // The identity is finished, so another server is no reason to refuse, and the old proxy is not taken along.
    for host in [HOST, "other.example.test"] {
        let pc = half_removed();
        assert_eq!(pc.configure(&server(host), Some(2)), Ok(WILL_ENROLL));
        assert_eq!(pc.host().as_deref(), Some(host));
        assert!(!pc.get(CONFIG_FILE_NAME).unwrap().contains("proxy.example.test"));
    }

    // Nobody needs the old configuration when a server is named, so a damaged one stops nothing.
    let pc = half_removed();
    write_atomic(&pc.storage, CONFIG_FILE_NAME, b"{", &pc.rng).unwrap();
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(WILL_ENROLL));
}

#[test]
fn pk_13_an_install_during_a_removal_can_be_cut_at_any_write() {
    let pins = SetupRequest { pins: Sha256Hex::of(b"k").to_string(), ..server(HOST) };
    for damaged in [false, true] {
        for path in [CONFIG_FILE_NAME, UNDO_CONFIG, UNDO_RECORD, ENROLL_TOKEN_FILE_NAME, "nothing"] {
            // The power goes there, or the rollback runs. The next try is the same again, or a repair with no server.
            for (rolled_back, next) in [(false, &pins), (true, &pins), (false, &repair()), (true, &repair())] {
                let what = format!("{path}, damaged {damaged}, rolled back {rolled_back}, {next:?}");
                let pc = half_removed();
                if damaged {
                    write_atomic(&pc.storage, CONFIG_FILE_NAME, b"{", &pc.rng).unwrap();
                }
                pc.storage.inject_fault(FaultRule::once(path, WriteFault::CreateTemp(StorageError::NoSpace)));
                let first = pc.configure(&pins, Some(2));
                let fine = path == "nothing";
                assert_eq!(first, if fine { Ok(WILL_ENROLL) } else { Err(Refusal::Storage) }, "{what}");
                if rolled_back {
                    pc.undo();
                }
                assert_eq!(pc.get(IDENTITY_CACHE_PATH), None, "{what}");
                if damaged && path == CONFIG_FILE_NAME && next.server.is_empty() {
                    // Nothing says which server is meant, and the mark is still there.
                    assert_eq!(pc.configure(next, Some(3)), Err(Refusal::SettingsInvalid), "{what}");
                    assert_eq!(pc.configure(&pins, Some(3)), Ok(WILL_ENROLL), "{what}");
                    continue;
                }
                assert_eq!(pc.configure(next, Some(3)), Ok(WILL_ENROLL), "{what}");
                assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(3)), "{what}");
                // The proxy and the pins of the finished device are gone, once a server has been named and written.
                let old = pc.get(CONFIG_FILE_NAME).unwrap().contains("proxy.example.test");
                assert_eq!(old, path == CONFIG_FILE_NAME && next.server.is_empty(), "{what}");
            }
        }
    }
}

#[test]
fn pk_13_what_cannot_be_erased_leaves_the_mark_and_the_server() {
    let pc = half_removed();
    let held = |_: &[&str]| Err(Refusal::Storage);
    let input = parse_enroll_input(format!("{}\n{ALLOW_UNSIGNED}", token_text(2)).as_bytes()).unwrap();
    assert_eq!(configure(&pc.storage, &pc.rng, &repair(), Some(input), NOW, &held, None), Err(Refusal::Storage));
    pc.undo();
    assert!(exists(&pc.storage, REMOVAL_MARK).unwrap());
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None, "no token is written while the mark is there");
    assert_eq!(pc.configure(&repair(), Some(2)), Ok(WILL_ENROLL));

    // The clean-up finished in the middle: the mark went, and not by our hand. So may the rest.
    let pc = half_removed();
    let gone = |_: &[&str]| remove(&pc.storage, REMOVAL_MARK);
    let input = parse_enroll_input(format!("{}\n{ALLOW_UNSIGNED}", token_text(2)).as_bytes()).unwrap();
    assert_eq!(configure(&pc.storage, &pc.rng, &repair(), Some(input), NOW, &gone, None), Err(Refusal::Storage));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);
}

#[test]
fn pk_23_refusals_say_what_to_do_and_repeat_nothing() {
    // The self-check compares the numbers and the texts. No text has room for a value: each is fixed.
    self_check_portable().unwrap();
    assert_eq!(
        Refusal::ALL.map(Refusal::code),
        [110, 111, 112, 113, 114, 115, 117, 118, 119, 120, 121, 122, 123, 124, 125, 126, 127, 130, 131]
    );
}

/// A folder in which other programs have files open: each change fails so many times, with this error.
#[derive(Debug)]
struct Held<'a> {
    storage: &'a SimulatedStorage,
    error: StorageError,
    times: u32,
    asked: std::sync::Mutex<std::collections::BTreeMap<String, u32>>,
}

impl<'a> Held<'a> {
    fn new(storage: &'a SimulatedStorage, error: StorageError, times: u32) -> Self {
        Self { storage, error, times, asked: std::sync::Mutex::default() }
    }

    fn fails(&self, what: &str, name: &str) -> Result<(), StorageError> {
        let mut asked = self.asked.lock().unwrap();
        let count = asked.entry(format!("{what} {name}")).or_default();
        *count += 1;
        if *count > self.times { Ok(()) } else { Err(self.error) }
    }

    fn asked(&self, what: &str) -> u32 {
        self.asked.lock().unwrap().get(what).copied().unwrap_or(0)
    }
}

impl Storage for Held<'_> {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.storage.ensure_dir(dir)
    }
    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        self.storage.read_file(path, max_bytes)
    }
    fn create_temp(&self, path: &str) -> Result<Box<dyn ownrmm_agent_core::os::TempWriteHandle>, StorageError> {
        self.storage.create_temp(path)
    }
    fn replace_file(&self, temp: &str, target: &str) -> Result<(), StorageError> {
        self.fails("replace", target)?;
        self.storage.replace_file(temp, target)
    }
    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.storage.sync_dir(dir)
    }
    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        self.fails("delete", path)?;
        self.storage.remove_file(path)
    }
    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.fails("delete", dir)?;
        self.storage.remove_dir(dir)
    }
    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        self.storage.list_dir(dir)
    }
}

#[test]
fn pk_15_a_scanner_that_has_the_undo_record_open_only_delays() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    let held = Held::new(&pc.storage, StorageError::InterruptedReplace, 3);
    drop_undo(&held).unwrap();
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME]);
    assert_eq!((held.asked("delete setup-undo/record"), held.asked("delete setup-undo")), (4, 4));

    // The same for a rollback, which also writes.
    let before = pc.get(CONFIG_FILE_NAME);
    pc.configure(&server("other.example.test"), Some(2)).unwrap();
    let held = Held::new(&pc.storage, StorageError::InterruptedReplace, 3);
    undo(&held, &pc.rng).unwrap();
    assert_eq!((pc.get(CONFIG_FILE_NAME), pc.get(ENROLL_TOKEN_FILE_NAME)), (before, Some(token_text(1))));
    assert_eq!(pc.names(), [CONFIG_FILE_NAME, ENROLL_TOKEN_FILE_NAME], "nor a file that a try left");
    assert_eq!(held.asked("replace config.json"), 4);
}

#[test]
fn pk_15_nothing_but_a_file_in_use_is_tried_again() {
    for error in [StorageError::PermissionDenied, StorageError::NoSpace, StorageError::Io(std::io::ErrorKind::Other)] {
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        let held = Held::new(&pc.storage, error, 1);
        assert_eq!(drop_undo(&held), Err(error), "it says why");
        assert_eq!(held.asked("delete setup-undo/record"), 1, "{error:?} was tried again");
        assert_eq!(write(&held, CONFIG_FILE_NAME, b"x", &pc.rng), Err(Refusal::Storage));
        assert_eq!(held.asked("replace config.json"), 1, "{error:?} was tried again");
    }
}

#[test]
fn pk_21_patience_ends_by_the_clock() {
    // One that has run out still tries once: what was in the way may just have ended.
    let patience = Patience { until: Instant::now() };
    let mut tries = 0;
    let mut act = || {
        tries += 1;
        Err::<(), ()>(())
    };
    assert_eq!(patience.repeat(|()| true, &mut act), Err(()));
    assert_eq!(tries, 1);
}

/// The upgrade code that `build.ps1` writes, turned round as Windows Installer does it: the first three parts as a whole, the
/// rest in pairs.
#[test]
fn pk_38_the_products_are_looked_up_under_the_package_s_upgrade_code() {
    let parts: Vec<&str> = "870CF0AA-9599-4626-90F3-B62EA66927A6".split('-').collect();
    let whole = |part: &str| part.chars().rev().collect::<String>();
    let pairs = |part: &str| part.as_bytes().chunks(2).flat_map(|p| [p[1] as char, p[0] as char]).collect::<String>();
    let turned = [whole(parts[0]), whole(parts[1]), whole(parts[2]), pairs(parts[3]), pairs(parts[4])].concat();
    assert_eq!(RELATED_PRODUCTS.rsplit('\\').next(), Some(turned.as_str()));
}

#[test]
fn pk_38_only_the_programs_own_folder_is_a_source() {
    let folder = r"C:\Program Files\OwnRMM";
    let want = (r"n;1;C:\Program Files\OwnRMM\".to_owned(), r"C:\Program Files\OwnRMM\".to_owned());
    assert_eq!(only_source(folder), want);
    assert_eq!(only_source(&format!(r"{folder}\")), want);
    let code = "CD54715C2C9CE6383B0CBD820529A994";
    let (list, installed) = product_keys(code).expect("the keys of a product");
    assert_eq!(list, r"SOFTWARE\Classes\Installer\Products\CD54715C2C9CE6383B0CBD820529A994\SourceList");
    assert!(installed.ends_with(r"\S-1-5-18\Products\CD54715C2C9CE6383B0CBD820529A994\InstallProperties"));
    for bad in ["", "CD54", r"..\..\..\..\..\..\..\..\..\..\..\", &code.to_lowercase(), &format!("{code}0")] {
        assert_eq!(product_keys(bad), None, "{bad}");
    }
}

/// Simulated HKLM fallback removal marker for portable `Q-266` / `PK-13` tests.
struct FakeFallbackMark {
    marked: std::cell::Cell<bool>,
    read_error: std::cell::Cell<bool>,
    clear_error: std::cell::Cell<bool>,
    clear_calls: std::cell::Cell<usize>,
}

impl FakeFallbackMark {
    fn new(marked: bool) -> Self {
        Self {
            marked: std::cell::Cell::new(marked),
            read_error: std::cell::Cell::new(false),
            clear_error: std::cell::Cell::new(false),
            clear_calls: std::cell::Cell::new(0),
        }
    }
}

impl FallbackRemovalMark for FakeFallbackMark {
    fn is_marked(&self) -> Result<bool, Refusal> {
        if self.read_error.get() {
            return Err(Refusal::Storage);
        }
        Ok(self.marked.get())
    }

    fn clear(&self) -> Result<(), Refusal> {
        self.clear_calls.set(self.clear_calls.get() + 1);
        if self.clear_error.get() {
            return Err(Refusal::Storage);
        }
        self.marked.set(false);
        Ok(())
    }
}

/// Storage wrapper that fails reads of `REMOVAL_MARK` to prove fail-closed disk checks (`Q-266`, `PK-13`).
#[derive(Debug)]
struct UnreadableMarkStorage<'a>(&'a SimulatedStorage);

impl Storage for UnreadableMarkStorage<'_> {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.0.ensure_dir(dir)
    }
    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        if path == REMOVAL_MARK {
            return Err(StorageError::PermissionDenied);
        }
        self.0.read_file(path, max_bytes)
    }
    fn create_temp(&self, path: &str) -> Result<Box<dyn ownrmm_agent_core::os::TempWriteHandle>, StorageError> {
        self.0.create_temp(path)
    }
    fn replace_file(&self, temp: &str, target: &str) -> Result<(), StorageError> {
        self.0.replace_file(temp, target)
    }
    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.0.sync_dir(dir)
    }
    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        self.0.remove_file(path)
    }
    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        self.0.remove_dir(dir)
    }
    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        self.0.list_dir(dir)
    }
}

#[test]
fn q266_pk_13_unfinished_removal_combines_disk_and_fallback_and_fails_closed_on_read_error() {
    let pc = Pc::new();
    let fallback = FakeFallbackMark::new(false);

    // Neither marked
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Ok(false));

    // Fallback mark only
    fallback.marked.set(true);
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Ok(true));

    // Both marked
    write_atomic(&pc.storage, REMOVAL_MARK, b"", &pc.rng).unwrap();
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Ok(true));

    // Disk mark only
    fallback.marked.set(false);
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Ok(true));

    // Registry/fallback check error fails closed even when disk mark is present or absent
    fallback.read_error.set(true);
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Err(Refusal::Storage));
    remove(&pc.storage, REMOVAL_MARK).unwrap();
    assert_eq!(has_unfinished_removal(&pc.storage, &fallback), Err(Refusal::Storage));
    fallback.read_error.set(false);

    // Disk check error fails closed even when fallback mark is present or absent
    let unreadable = UnreadableMarkStorage(&pc.storage);
    assert_eq!(has_unfinished_removal(&unreadable, &fallback), Err(Refusal::Storage));
    fallback.marked.set(true);
    assert_eq!(has_unfinished_removal(&unreadable, &fallback), Err(Refusal::Storage));
}

#[test]
fn pk_13_pk_25_6_up_3_unfinished_removal_with_live_identity_keys_and_update_trust_cache() {
    use ownrmm_agent_core::update::handover::lowest_for_package;
    use ownrmm_agent_core::update::{UPDATE_RECORD_PATH, read_record, write_record};
    use ownrmm_proto::encoding::Version;
    use ownrmm_proto::update::{Outcome, RollbackReason, UpdateRecord};

    // Test both disk-mark-only and HKLM-fallback-mark-only (plus both) scenarios.
    for (disk_mark, fallback_mark) in [(true, false), (false, true), (true, true)] {
        let pc = Pc::new();
        pc.configure(&server(HOST), Some(1)).unwrap();
        drop_undo(&pc.storage).unwrap();
        pc.enroll(false);
        write_atomic(&pc.storage, "keys/device.active", b"secret-key", &pc.rng).unwrap();

        // Populate `update-trust.cache` with a higher proven version, a barred version, and a retired key.
        let mut record = UpdateRecord::default();
        let higher = Version::new(9, 0, 0);
        let barred = Version::new(9, 1, 0);
        record.prove(higher);
        record.bar(barred);
        record.retire(&["0123456789abcdef".to_owned()]).unwrap();
        record.end(&Id::from_bytes([7; 16]), barred, Outcome::RolledBack(RollbackReason::Exited));
        write_record(&pc.storage, &pc.rng, &record).unwrap();

        if disk_mark {
            write_atomic(&pc.storage, REMOVAL_MARK, b"", &pc.rng).unwrap();
        }
        let fallback = FakeFallbackMark::new(fallback_mark);
        let snapshot_identity = pc.storage.raw_file(IDENTITY_CACHE_PATH);
        let snapshot_key = pc.storage.raw_file("keys/device.active");
        let snapshot_trust = pc.storage.raw_file(UPDATE_RECORD_PATH);
        assert!(snapshot_identity.is_some() && snapshot_key.is_some() && snapshot_trust.is_some());

        // 1. Refusal (missing token): never activates old identity; leaves markers, identity, keys, update-trust intact.
        let clear = |keep: &[&str]| clear_simulated(&pc.storage, keep);
        assert_eq!(
            configure_with_fallback(&pc.storage, &pc.rng, &server(HOST), None, NOW, &clear, None, &fallback),
            Err(Refusal::InputMissing),
            "disk={disk_mark} fallback={fallback_mark}"
        );
        assert_eq!(exists(&pc.storage, REMOVAL_MARK).unwrap(), disk_mark);
        assert_eq!(fallback.marked.get(), fallback_mark);
        assert_eq!(fallback.clear_calls.get(), 0);
        assert_eq!(pc.storage.raw_file(IDENTITY_CACHE_PATH), snapshot_identity);
        assert_eq!(pc.storage.raw_file("keys/device.active"), snapshot_key);
        assert_eq!(pc.storage.raw_file(UPDATE_RECORD_PATH), snapshot_trust);

        // 2. Refusal (`clear` failing on unconfirmed PK-27 recovery): leaves markers and retained files untouched.
        let input = parse_enroll_input(format!("{}\n{ALLOW_UNSIGNED}", token_text(2)).as_bytes()).unwrap();
        let unconfirmed = |_: &[&str]| Err(Refusal::Storage);
        assert_eq!(
            configure_with_fallback(
                &pc.storage,
                &pc.rng,
                &server(HOST),
                Some(input.clone()),
                NOW,
                &unconfirmed,
                None,
                &fallback,
            ),
            Err(Refusal::Storage),
            "disk={disk_mark} fallback={fallback_mark}"
        );
        assert_eq!(exists(&pc.storage, REMOVAL_MARK).unwrap(), disk_mark);
        assert_eq!(fallback.marked.get(), fallback_mark);
        assert_eq!(fallback.clear_calls.get(), 0);
        assert_eq!(pc.storage.raw_file(IDENTITY_CACHE_PATH), snapshot_identity);
        assert_eq!(pc.storage.raw_file("keys/device.active"), snapshot_key);
        assert_eq!(pc.storage.raw_file(UPDATE_RECORD_PATH), snapshot_trust);
        assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);

        // 3. Valid fresh install: wipes old state + update-trust.cache, writes new config, clears markers only AFTER
        //    wipe, writes new token, and imposes no prior bar/proven-version constraint.
        let wiped_before_fallback_clear = std::cell::Cell::new(false);
        let clear_checking = |keep: &[&str]| {
            assert_eq!(fallback.clear_calls.get(), 0, "fallback marker must not clear before wipe");
            clear_simulated(&pc.storage, keep)?;
            wiped_before_fallback_clear.set(true);
            Ok(())
        };
        let done = configure_with_fallback(
            &pc.storage,
            &pc.rng,
            &server(HOST),
            Some(input),
            NOW,
            &clear_checking,
            None,
            &fallback,
        )
        .unwrap();
        assert_eq!(done, WILL_ENROLL);
        assert!(wiped_before_fallback_clear.get());
        assert!(!exists(&pc.storage, REMOVAL_MARK).unwrap());
        assert!(!fallback.marked.get());
        assert_eq!(fallback.clear_calls.get(), usize::from(fallback_mark));
        assert_eq!(pc.storage.raw_file(IDENTITY_CACHE_PATH), None);
        assert_eq!(pc.storage.raw_file("keys/device.active"), None);
        assert_eq!(read_record(&pc.storage), Ok(None));
        assert_eq!(lowest_for_package(&pc.storage, None), Ok(None));
        assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
    }
}

/// In-memory file and service harness for portable `F586` (`PK-18.6`) [`restore_kept_program`] tests.
struct FakeKeptOps {
    files: BTreeMap<PathBuf, Vec<u8>>,
    unreadable: std::collections::BTreeSet<PathBuf>,
    fail_renames: std::collections::BTreeSet<(PathBuf, PathBuf)>,
    stopped: usize,
    started: usize,
}

impl FakeKeptOps {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            unreadable: std::collections::BTreeSet::new(),
            fail_renames: std::collections::BTreeSet::new(),
            stopped: 0,
            started: 0,
        }
    }

    /// Models `undo_removal`'s `settle` + `start_and_watch` behavior around [`restore_kept_program`].
    fn run_undo_removal(&mut self, exe: &Path, kept: &Path, aside: &Path) -> Result<KeptRestore, Refusal> {
        let outcome = restore_kept_program(exe, kept, aside, self);
        let mut keep: Vec<PathBuf> = vec![exe.to_path_buf()];
        if let KeptRestore::Unresolved { preserve } = &outcome {
            keep.extend(preserve.iter().cloned());
        }
        // `settle` deletes every file in the folder not in `keep`.
        self.files.retain(|path, _| keep.contains(path));
        match &outcome {
            KeptRestore::Restored => {
                self.started += 1;
                Ok(outcome)
            }
            KeptRestore::None | KeptRestore::Identical => Ok(outcome),
            KeptRestore::Unresolved { .. } => Err(Refusal::Service),
        }
    }
}

impl KeptRestoreOps for FakeKeptOps {
    fn exists(&self, path: &Path) -> bool {
        self.files.contains_key(path)
    }

    fn read_program(&self, path: &Path) -> Option<Vec<u8>> {
        if self.unreadable.contains(path) {
            return None;
        }
        self.files.get(path).cloned()
    }

    fn stop_service(&mut self) {
        self.stopped += 1;
    }

    fn rename(&mut self, from: &Path, to: &Path) -> bool {
        if self.fail_renames.contains(&(from.to_path_buf(), to.to_path_buf())) {
            return false;
        }
        let Some(bytes) = self.files.remove(from) else {
            return false;
        };
        self.files.insert(to.to_path_buf(), bytes);
        true
    }
}

#[test]
fn f586_pk_18_6_kept_restore_preserves_intervening_program_on_every_failure_and_recovers() {
    let exe = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.exe");
    let kept = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.exe.kept");
    let aside = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.exe.undone");

    // 1. No .kept file -> None, cleans normally, does not start service.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"old-exe".to_vec());
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::None));
    assert_eq!((ops.stopped, ops.started), (0, 0));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"old-exe"[..]));

    // 2. Identical .kept == exe -> Identical, settle deletes .kept, does not restart service.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"same-exe".to_vec());
    ops.files.insert(kept.clone(), b"same-exe".to_vec());
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Identical));
    assert_eq!((ops.stopped, ops.started), (0, 0));
    assert!(!ops.files.contains_key(&kept), "identical .kept is cleaned up");
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"same-exe"[..]));

    // 3. Successful restore (.kept != exe) -> Restored, settle removes .undone, starts service.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!((ops.stopped, ops.started), (1, 1));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert!(!ops.files.contains_key(&kept) && !ops.files.contains_key(&aside));

    // 4. Read failure on .kept -> Unresolved preserving .kept, does NOT delete .kept or start wrong exe; retry recovers.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    ops.unreadable.insert(kept.clone());
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Err(Refusal::Service));
    assert_eq!((ops.stopped, ops.started), (0, 0));
    assert_eq!(ops.files.get(&kept).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    ops.unreadable.clear();
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert_eq!(ops.started, 1);

    // 5. Read failure on exe -> Unresolved preserving .kept, does NOT treat as identical or start wrong exe; retry recovers.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    ops.unreadable.insert(exe.clone());
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Err(Refusal::Service));
    assert_eq!((ops.stopped, ops.started), (0, 0));
    assert_eq!(ops.files.get(&kept).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    ops.unreadable.clear();
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));

    // 6. First rename failure (exe -> aside) -> Unresolved preserving .kept, does NOT start wrong exe; retry recovers.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    ops.fail_renames.insert((exe.clone(), aside.clone()));
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Err(Refusal::Service));
    assert_eq!((ops.stopped, ops.started), (1, 0));
    assert_eq!(ops.files.get(&kept).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"reverted-exe"[..]));
    ops.fail_renames.clear();
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));

    // 7. Second rename failure (kept -> exe), undo (aside -> exe) succeeds -> Unresolved preserving .kept, no start.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    ops.fail_renames.insert((kept.clone(), exe.clone()));
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Err(Refusal::Service));
    assert_eq!((ops.stopped, ops.started), (1, 0));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"reverted-exe"[..]));
    assert_eq!(ops.files.get(&kept).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert!(!ops.files.contains_key(&aside));
    ops.fail_renames.clear();
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));

    // 8. Second rename failure (kept -> exe) AND undo failure (aside -> exe) -> Unresolved preserving BOTH .kept & .undone.
    let mut ops = FakeKeptOps::new();
    ops.files.insert(exe.clone(), b"reverted-exe".to_vec());
    ops.files.insert(kept.clone(), b"intervening-exe".to_vec());
    ops.fail_renames.insert((kept.clone(), exe.clone()));
    ops.fail_renames.insert((aside.clone(), exe.clone()));
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Err(Refusal::Service));
    assert_eq!((ops.stopped, ops.started), (1, 0));
    assert!(!ops.files.contains_key(&exe));
    assert_eq!(ops.files.get(&kept).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert_eq!(ops.files.get(&aside).map(Vec::as_slice), Some(&b"reverted-exe"[..]));
    // Subsequent recovery retry once obstruction clears moves .kept onto exe and cleans up .undone!
    ops.fail_renames.clear();
    assert_eq!(ops.run_undo_removal(&exe, &kept, &aside), Ok(KeptRestore::Restored));
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"intervening-exe"[..]));
    assert!(!ops.files.contains_key(&kept) && !ops.files.contains_key(&aside));
    assert_eq!(ops.started, 1);
}

struct FakeRollbackOps {
    files: BTreeMap<PathBuf, Vec<u8>>,
    unreadable: std::collections::BTreeSet<PathBuf>,
    held_exe: bool,
    fail_stage: std::collections::BTreeSet<PathBuf>,
    fail_custody: std::collections::BTreeSet<PathBuf>,
    stopped: usize,
    rename_wait_calls: Vec<bool>,
}

impl FakeRollbackOps {
    fn new() -> Self {
        Self {
            files: BTreeMap::new(),
            unreadable: std::collections::BTreeSet::new(),
            held_exe: false,
            fail_stage: std::collections::BTreeSet::new(),
            fail_custody: std::collections::BTreeSet::new(),
            stopped: 0,
            rename_wait_calls: Vec::new(),
        }
    }
}

impl RollbackRestoreOps for FakeRollbackOps {
    fn read_program(&self, path: &Path) -> Option<Vec<u8>> {
        if self.unreadable.contains(path) {
            return None;
        }
        self.files.get(path).cloned()
    }

    fn stop_service(&mut self) {
        self.stopped += 1;
    }

    fn rename_exe_aside(&mut self, exe: &Path, aside: &Path, wait_for_unlock: bool) -> bool {
        self.rename_wait_calls.push(wait_for_unlock);
        if self.held_exe {
            return false;
        }
        let Some(bytes) = self.files.remove(exe) else { return false };
        self.files.insert(aside.to_path_buf(), bytes);
        true
    }

    fn stage_program(&mut self, dest: &Path, bytes: &[u8]) -> bool {
        if self.fail_stage.contains(dest) {
            return false;
        }
        self.files.insert(dest.to_path_buf(), bytes.to_vec());
        true
    }

    fn rename_into_place(&mut self, from: &Path, to: &Path) -> bool {
        let Some(bytes) = self.files.remove(from) else { return false };
        self.files.insert(to.to_path_buf(), bytes);
        true
    }

    fn verify_existing_copy(&self, path: &Path, want: Sha256Hex) -> bool {
        !self.fail_custody.contains(path) && self.files.get(path).is_some_and(|bytes| Sha256Hex::of(bytes) == want)
    }
}

#[test]
fn q246_pk_10_pk_17_pk_18_parse_new_and_legacy_rollback_steps() {
    let hash = Sha256Hex::of(b"pkg").to_string();
    let s = |xs: &[&str]| xs.iter().map(|x| (*x).to_owned()).collect::<Vec<_>>();

    // Legacy `undo-removal` and new `undo-removal --before-stop 1` both parse strictly.
    assert_eq!(parse_step(&s(&["undo-removal"])), Ok(MsiStep::UndoRemoval { before_stop: false }));
    assert_eq!(parse_step(&s(&["undo-removal", "--before-stop", "1"])), Ok(MsiStep::UndoRemoval { before_stop: true }));
    assert_eq!(parse_step(&s(&["undo-removal", "--before-stop", "0"])), Err(Refusal::Arguments));
    assert_eq!(parse_step(&s(&["undo-removal", "--extra", "1"])), Err(Refusal::Arguments));

    // `drop-repair-schedule --image <sha256>` parses strictly and rejects malformed/extra args.
    assert_eq!(
        parse_step(&s(&["drop-repair-schedule", "--image", &hash])),
        Ok(MsiStep::DropRepairSchedule { image: Sha256Hex::of(b"pkg") })
    );
    assert_eq!(parse_step(&s(&["drop-repair-schedule"])), Err(Refusal::Arguments));
    assert_eq!(parse_step(&s(&["drop-repair-schedule", "--image", "not-a-hash"])), Err(Refusal::Arguments));
}

#[test]
fn q246_pk_12_pk_18_service_command_classification_and_way_back_validation() {
    let canonical = r"C:\Program Files\OwnRMM\ownrmm-agent.exe";
    let rollback = format!(r"C:\Program Files\OwnRMM\{ROLLBACK_PROGRAM_FILE}");

    assert_eq!(
        classify_service_command(&format!("\"{canonical}\" service"), canonical, false),
        Some(ServiceProgramTarget { kind: ServiceProgramKind::Canonical, state_dir: None })
    );
    assert_eq!(
        classify_service_command(&format!("\"{rollback}\" service"), canonical, false),
        Some(ServiceProgramTarget { kind: ServiceProgramKind::Rollback, state_dir: None })
    );
    // MSI service path rejects `--state-dir` when `allow_state_dir == false`, accepts when `true`.
    let with_state = format!("\"{rollback}\" service --state-dir \"C:\\ProgramData\\OwnRMM\"");
    assert_eq!(classify_service_command(&with_state, canonical, false), None);
    assert_eq!(
        classify_service_command(&with_state, canonical, true),
        Some(ServiceProgramTarget {
            kind: ServiceProgramKind::Rollback,
            state_dir: Some(r"C:\ProgramData\OwnRMM".to_owned()),
        })
    );
    // Rejects other folders, other filenames, unquoted paths, and stray flags.
    assert_eq!(
        classify_service_command("\"C:\\Program Files\\Other\\ownrmm-agent.exe\" service", canonical, true),
        None
    );
    assert_eq!(classify_service_command("\"C:\\Program Files\\OwnRMM\\other.exe\" service", canonical, true), None);
    assert_eq!(classify_service_command(&format!("{rollback} service"), canonical, true), None);

    // Way-back filename validation rejects traversal, separators, drive colons, and control chars.
    assert_eq!(parse_way_back_name("TB12AB.tmp\r\n"), Some("TB12AB.tmp"));
    for bad in ["", "   ", ".", "..", r"..\evil.exe", "sub/file.tmp", "C:file.tmp", "a\"b", "a\0b", "a*b"] {
        assert_eq!(parse_way_back_name(bad), None, "{bad:?}");
    }
    let long = "a".repeat(256);
    assert_eq!(parse_way_back_name(&long), None);
}

#[test]
fn q246_pk_18_pk_21_pending_detection_and_removal_rename_dropping() {
    let encode = |pairs: &[(&str, &str)]| -> Vec<u16> {
        let mut out = Vec::new();
        for (a, b) in pairs {
            out.extend(a.encode_utf16());
            out.push(0);
            out.extend(b.encode_utf16());
            out.push(0);
        }
        if !out.is_empty() {
            out.push(0);
        }
        out
    };
    let folder = r"C:\Program Files\OwnRMM";
    let exe = r"C:\Program Files\OwnRMM\ownrmm-agent.exe";
    let way_back = r"C:\Program Files\OwnRMM\TB1.tmp";
    let other_from = r"\??\C:\Other\a.tmp";
    let other_to = r"\??\C:\Other\b.exe";

    // Deletion-only entry for `exe` MUST be detected by `has_scheduled_for_program` (unlike `scheduled_for`).
    let del_only = encode(&[(r"\??\C:\Program Files\OwnRMM\ownrmm-agent.exe", "")]);
    assert!(scheduled_for(&del_only, exe).is_empty());
    assert!(has_scheduled_for_program(&del_only, exe));

    // Rename onto `exe` MUST also be detected.
    let rename_pair = encode(&[
        (other_from, other_to),
        (r"\??\C:\Program Files\OwnRMM\ownrmm-agent.exe", ""),
        (r"\??\C:\Program Files\OwnRMM\TB1.tmp", r"!??\ignored"),
        (r"\??\C:\Program Files\OwnRMM\TB1.tmp", r"\??\C:\Program Files\OwnRMM\ownrmm-agent.exe"),
    ]);
    assert!(has_scheduled_for_program(&rename_pair, exe));
    assert!(!has_scheduled_for_program(&encode(&[(other_from, other_to)]), exe));

    // `drop_scheduled_renames` during removal drops ALL renames inside `folder` (preventing reboot resurrection)
    // while keeping unrelated entries and preserving `exe -> ""` only when `keep_delete_for == Some(exe)`.
    let kept_with_delete = drop_scheduled_renames(&rename_pair, folder, Some(exe)).expect("changed");
    assert_eq!(
        kept_with_delete,
        encode(&[(other_from, other_to), (r"\??\C:\Program Files\OwnRMM\ownrmm-agent.exe", "")])
    );
    let kept_clean = drop_scheduled_renames(&rename_pair, folder, None).expect("changed");
    assert_eq!(kept_clean, encode(&[(other_from, other_to)]));
    // Unchanged when nothing in `folder` is present.
    assert_eq!(drop_scheduled_renames(&encode(&[(other_from, other_to)]), folder, None), None);
    let _ = way_back;
}

#[test]
fn q246_pk_17_pk_18_restore_waiting_program_covers_in_place_immediate_rollback_and_fallbacks() {
    let exe = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.exe");
    let way_back = PathBuf::from(r"C:\Program Files\OwnRMM\TB1234.tmp");
    let aside = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.exe.undone");
    let rollback_exe = PathBuf::from(r"C:\Program Files\OwnRMM\ownrmm-agent.rollback.exe");

    // 1. Replacement held open beyond PK-28 -> stages `ownrmm-agent.rollback.exe` and leaves `way_back` intact.
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"new-replacement".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    ops.held_exe = true;
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, false, &mut ops),
        RollbackRestore::RunningRollbackCopy { way_back: way_back.clone(), rollback_exe: rollback_exe.clone() }
    );
    assert_eq!(ops.rename_wait_calls, vec![false]);
    assert_eq!(ops.files.get(&rollback_exe).map(Vec::as_slice), Some(&b"old-previous"[..]));
    assert_eq!(ops.files.get(&way_back).map(Vec::as_slice), Some(&b"old-previous"[..]), "way_back stays intact");
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"new-replacement"[..]));

    // 2. Repeated failed upgrade while held reuses already-verified `ownrmm-agent.rollback.exe` even if staging would fail.
    ops.fail_stage.insert(rollback_exe.clone());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, false, &mut ops),
        RollbackRestore::RunningRollbackCopy { way_back: way_back.clone(), rollback_exe: rollback_exe.clone() }
    );

    // 3. Staging failure (e.g. disk full) with no valid existing rollback copy -> FallbackDeferred keeping `way_back`.
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"new-replacement".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    ops.held_exe = true;
    ops.fail_stage.insert(rollback_exe.clone());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, true, &mut ops),
        RollbackRestore::FallbackDeferred { way_back: way_back.clone() }
    );
    assert_eq!(ops.rename_wait_calls, vec![true]);
    assert_eq!(ops.files.get(&way_back).map(Vec::as_slice), Some(&b"old-previous"[..]));

    // 4. Unreadable `way_back` -> FallbackDeferred without touching `exe`.
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"new-replacement".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    ops.unreadable.insert(way_back.clone());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, true, &mut ops),
        RollbackRestore::FallbackDeferred { way_back: way_back.clone() }
    );
    assert_eq!(ops.stopped, 0);

    // 5. `exe` already matches `way_back` -> AlreadyCanonical.
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"old-previous".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, true, &mut ops),
        RollbackRestore::AlreadyCanonical
    );

    // 6. Unlocked `exe` (e.g. repair stopped during file copying with brief hold, or unlocked retry) ->
    //    crash-safe in-place copy onto `exe`, leaving `way_back` untouched until caller clears pending renames!
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"new-replacement".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, true, &mut ops),
        RollbackRestore::RestoredInPlace
    );
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"old-previous"[..]));
    assert_eq!(
        ops.files.get(&way_back).map(Vec::as_slice),
        Some(&b"old-previous"[..]),
        "way_back must remain intact until PendingFileRenameOperations is cleared"
    );

    // 7. In-place staging failure (e.g. disk full after moving `exe -> aside`) reverts `aside -> exe` and falls back
    //    to reusing a verified `rollback_exe` if present (or FallbackDeferred otherwise).
    let mut ops = FakeRollbackOps::new();
    ops.files.insert(exe.clone(), b"new-replacement".to_vec());
    ops.files.insert(way_back.clone(), b"old-previous".to_vec());
    ops.files.insert(rollback_exe.clone(), b"old-previous".to_vec());
    ops.fail_stage.insert(exe.clone());
    ops.fail_stage.insert(rollback_exe.clone());
    assert_eq!(
        restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, false, &mut ops),
        RollbackRestore::RunningRollbackCopy { way_back: way_back.clone(), rollback_exe: rollback_exe.clone() }
    );
    assert_eq!(ops.files.get(&exe).map(Vec::as_slice), Some(&b"new-replacement"[..]), "aside reverted to exe");
    assert!(!ops.files.contains_key(&aside));
}
