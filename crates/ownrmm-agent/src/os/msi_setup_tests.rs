//! Tests of what the package's actions decide and change (`P4.4b1`), on a simulated folder.

use std::collections::BTreeMap;

use ownrmm_agent_core::sim::{FaultRule, SimulatedRandom, SimulatedStorage, WriteFault};
use ownrmm_agent_core::store::{AgentStore, SpoolLimits};
use ownrmm_proto::encoding::Id;

use super::*;

const HOST: &str = "agent.example.test";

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
        let input = token.map(|byte| parse_enroll_input(token_text(byte).as_bytes()).unwrap());
        configure(&self.storage, &self.rng, request, input, &|keep| clear_simulated(&self.storage, keep))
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

#[test]
fn pk_7_input_holds_one_token_and_nothing_unknown() {
    let token = token_text(1);
    for good in [token.clone(), format!("{token}\r\n"), format!("\u{feff}\r\n  {token}  \n\n")] {
        assert_eq!(parse_enroll_input(good.as_bytes()).unwrap().token.expose(), token);
    }
    let long = format!("{token}\n{}", " ".repeat(MAX_ENROLL_INPUT_BYTES));
    for bad in ["", "\n", "ownrmm-enroll-v1.short", &format!("{token}\n{token}"), &format!("{token}\nother"), &long] {
        assert_eq!(parse_enroll_input(bad.as_bytes()), Err(Refusal::InputInvalid), "{bad:?}");
    }
    assert_eq!(parse_enroll_input(&[0xff, 0xfe, 0x6f, 0x00]), Err(Refusal::InputInvalid));
}

#[test]
fn pk_7_input_with_a_trust_text_is_refused_and_never_skipped() {
    let token = token_text(1);
    for text in [format!("{token}\nownrmm-trust-v1.a.b.1.c"), format!("ownrmm-trust-v1.\n{token}")] {
        assert_eq!(parse_enroll_input(text.as_bytes()), Err(Refusal::TrustNotSupported));
    }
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

    assert_eq!(pc.configure(&server(HOST), Some(1)), Ok(Configured::WillEnroll));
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
    assert_eq!(pc.configure(&server(""), None), Ok(Configured::KeptIdentity));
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
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(Configured::KeptIdentity));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);
    assert_eq!(pc.configure(&server("other.example.test"), Some(2)), Err(Refusal::OtherServer));
    assert_eq!((pc.get(IDENTITY_CACHE_PATH), pc.host().as_deref()), (identity, Some(HOST)));
}

#[test]
fn pk_13_a_revoked_pc_takes_a_new_token_for_the_same_server() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    pc.enroll(true);
    assert_eq!(pc.configure(&server(HOST), None), Ok(Configured::KeptIdentity));
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(Configured::KeptIdentity));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
}

#[test]
fn pk_13_a_waiting_token_is_never_used_for_another_server() {
    let pc = Pc::new();
    pc.configure(&server(HOST), Some(1)).unwrap();
    drop_undo(&pc.storage).unwrap();
    assert_eq!(pc.configure(&repair(), None), Ok(Configured::WillEnroll), "the PC was offline until now");
    assert_eq!(pc.configure(&server("other.example.test"), None), Err(Refusal::InputMissing));
    assert_eq!(pc.configure(&server("other.example.test"), Some(2)), Ok(Configured::WillEnroll));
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
    assert_eq!(pc.configure(&server(HOST), Some(1)), Ok(Configured::KeptIdentity), "the next try goes on with it");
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
    assert_eq!(drop_scheduled(&mixed, folder), Some(raw(&[other, target, near, "", other, ""])));
    assert_eq!(drop_scheduled(&raw(&[exe, ""]), folder), Some(Vec::new()));
    assert_eq!(drop_scheduled(&raw(&[other, target, near, ""]), folder), None);
    // Cut short or empty: nothing is lost and nothing is made up.
    assert_eq!(drop_scheduled(&[], folder), None);
    assert_eq!(drop_scheduled(&[0], folder), None);
    assert_eq!(drop_scheduled(&"no end".encode_utf16().collect::<Vec<_>>(), folder), None);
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
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(Configured::WillEnroll));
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
    assert_eq!(pc.configure(&repair(), Some(2)), Ok(Configured::WillEnroll));
    assert_eq!((pc.get(CONFIG_FILE_NAME), pc.get(IDENTITY_CACHE_PATH)), (before, None));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), Some(token_text(2)));
    assert!(!exists(&pc.storage, REMOVAL_MARK).unwrap());

    // The identity is finished, so another server is no reason to refuse, and the old proxy is not taken along.
    for host in [HOST, "other.example.test"] {
        let pc = half_removed();
        assert_eq!(pc.configure(&server(host), Some(2)), Ok(Configured::WillEnroll));
        assert_eq!(pc.host().as_deref(), Some(host));
        assert!(!pc.get(CONFIG_FILE_NAME).unwrap().contains("proxy.example.test"));
    }

    // Nobody needs the old configuration when a server is named, so a damaged one stops nothing.
    let pc = half_removed();
    write_atomic(&pc.storage, CONFIG_FILE_NAME, b"{", &pc.rng).unwrap();
    assert_eq!(pc.configure(&server(HOST), Some(2)), Ok(Configured::WillEnroll));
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
                assert_eq!(first, if fine { Ok(Configured::WillEnroll) } else { Err(Refusal::Storage) }, "{what}");
                if rolled_back {
                    pc.undo();
                }
                assert_eq!(pc.get(IDENTITY_CACHE_PATH), None, "{what}");
                if damaged && path == CONFIG_FILE_NAME && next.server.is_empty() {
                    // Nothing says which server is meant, and the mark is still there.
                    assert_eq!(pc.configure(next, Some(3)), Err(Refusal::SettingsInvalid), "{what}");
                    assert_eq!(pc.configure(&pins, Some(3)), Ok(Configured::WillEnroll), "{what}");
                    continue;
                }
                assert_eq!(pc.configure(next, Some(3)), Ok(Configured::WillEnroll), "{what}");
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
    let input = parse_enroll_input(token_text(2).as_bytes()).unwrap();
    assert_eq!(configure(&pc.storage, &pc.rng, &repair(), Some(input), &held), Err(Refusal::Storage));
    pc.undo();
    assert!(exists(&pc.storage, REMOVAL_MARK).unwrap());
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None, "no token is written while the mark is there");
    assert_eq!(pc.configure(&repair(), Some(2)), Ok(Configured::WillEnroll));

    // The clean-up finished in the middle: the mark went, and not by our hand. So may the rest.
    let pc = half_removed();
    let gone = |_: &[&str]| remove(&pc.storage, REMOVAL_MARK);
    let input = parse_enroll_input(token_text(2).as_bytes()).unwrap();
    assert_eq!(configure(&pc.storage, &pc.rng, &repair(), Some(input), &gone), Err(Refusal::Storage));
    assert_eq!(pc.get(ENROLL_TOKEN_FILE_NAME), None);
}

#[test]
fn pk_23_refusals_say_what_to_do_and_repeat_nothing() {
    // The self-check compares the numbers and the texts. No text has room for a value: each is fixed.
    self_check_portable().unwrap();
    assert_eq!(
        Refusal::ALL.map(Refusal::code),
        [110, 111, 112, 113, 114, 115, 116, 117, 118, 119, 120, 121, 122, 130, 131]
    );
}
