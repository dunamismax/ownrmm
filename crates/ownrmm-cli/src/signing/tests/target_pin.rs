//! Target verification against a hostile server swapping same-name PCs (`Q-244`, `SI-31`, `SI-49`, `SI-111` to
//! `SI-116`), including every Q-87 second-reading invariant (`M-1` to `M-3`, `m-1` to `m-4`).

use ownrmm_proto::intent::{DevicePinCode, RulePc, RuleSigningRequest, TrustChangesFile, TrustPc, TrustPcsFile};

use super::super::trust_pc::{
    TrustPcAction, TrustPcCommand, VERIFIED_PCS_FILE, VERIFIED_PCS_MAX_BYTES, VERIFIED_PCS_MAX_ENTRIES, VerifiedPc,
    VerifiedPcs,
};
use super::*;

fn trust_pc_fixture(byte: u8, name: &str, site: &str) -> TrustPc {
    TrustPc {
        target: Target {
            device_id: id(byte),
            device_key: FixedBytes(device_key(byte).to_bytes()),
            hostname: name.to_owned(),
        },
        site: site.to_owned(),
        root_key_id: root().public_key().key_id(),
    }
}

fn write_pcs_file(folder: &Folder, pcs: &[TrustPc]) -> String {
    let path = folder.0.join("pcs.json");
    let file = TrustPcsFile { format: 1, tenant_id: id(9), made_ms: NOW, pcs: pcs.to_vec() };
    fs::write(&path, file.to_text().expect("text")).expect("written");
    path.display().to_string()
}

fn root_changes(stick: &Path) -> Vec<TrustChangesFile> {
    fs::read_dir(stick)
        .expect("dir")
        .map(|entry| entry.expect("entry").path())
        .filter(|path| path.to_string_lossy().contains("trust-changes-"))
        .map(|path| TrustChangesFile::parse(&fs::read_to_string(path).expect("text")).expect("parsed"))
        .collect()
}

fn rule_for_pcs(pcs: Vec<RulePc>) -> RuleSigningRequest {
    let mut rule = super::rules::rule();
    rule.pcs = Some(pcs);
    rule.aimed_at = "the site Front desk".to_owned();
    rule
}

#[test]
fn q_244_si_113_first_use_same_name_swap_is_refused_and_never_leaks_expected_pin() {
    // PC A (byte 1) and PC B (byte 7) are both named RECEPTION-1 in tenant id(9).
    // The operator intends PC A and knows PC A's pin_code from `ownrmm-agent trust show` on PC A.
    // The hostile server substitutes PC B, forges PC A's site ("Front desk"), and hides PC A completely.
    let pc_a = pc_target(1, "RECEPTION-1");
    let pin_a = pc_a.target.pin_code(&id(9)).canonical();
    let mut swapped = request();
    swapped.targets = vec![pc_target(7, "RECEPTION-1")];
    swapped.targets[0].site = "Front desk".to_owned();
    let pin_b = swapped.targets[0].target.pin_code(&id(9)).canonical();
    assert_ne!(pin_a, pin_b);

    let folder = Folder::new();
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
    ];
    let outcome = sign_with(&AROUND, vec![ok(&swapped)], does, &folder);
    assert!(matches!(outcome.end, Err(End::Cannot(ref why)) if why.contains("Verification code did not match")));
    assert!(outcome.handed_in.is_none(), "zero statements signed");
    assert_eq!(outcome.asked, 1, "nothing submitted");
    // Expected pin_code of unverified PC B MUST NEVER appear on screen (`SI-111` item 4).
    assert!(!outcome.screen.text().contains(&pin_b), "unverified pin_code leaked:\n{}", outcome.screen.text());
    assert!(outcome.screen.text().contains("NOT VERIFIED YET"));
    assert!(outcome.screen.text().contains("server substituted another PC"));
    // Nothing was written to verified-pcs.json (`SI-113` item 6).
    assert!(folder.home().verified_pcs().expect("readable").entries().is_empty());

    // Positive control: honest request for PC A succeeds once operator types PC A's pin_code (with lenient formatting).
    let mut honest = request();
    honest.targets = vec![pc_a.clone()];
    let lenient_a = pin_a.to_ascii_lowercase().replace('-', " ").replace('0', "o").replace('1', "l");
    let does = vec![Does::Types("k7qf-2mxd"), Does::TypesOwned(lenient_a), Does::Types(""), Does::Hides(PASSPHRASE)];
    let ok_first = sign_with(&AROUND, vec![ok(&honest), DONE.to_owned()], does, &folder);
    assert_eq!(ok_first.end, Ok(()), "{}", ok_first.screen.text());
    assert!(!ok_first.screen.text().contains(&pin_a), "must not show expected pin before typing");
    let accepted = ok_first.accepted(&honest);
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&honest, 0, &BTreeMap::new()), &accepted[0]), Ok(()));
    // Swapped PC B refuses the statement signed for PC A (`SI-30` row 11).
    assert_eq!(
        pc_says(7, "RECEPTION-1", &offer(&honest, 0, &BTreeMap::new()), &accepted[0]),
        Err(Refusal::WrongDevice)
    );

    // Subsequent run for pinned PC A requires NO verification code prompt.
    let ok_second = sign_with(&AROUND, vec![ok(&honest), DONE.to_owned()], typed(), &folder);
    assert_eq!(ok_second.end, Ok(()), "{}", ok_second.screen.text());
    assert_eq!(ok_second.screen.questions.len(), 2, "{:?}", ok_second.screen.questions);
    assert!(ok_second.screen.text().contains(&pin_a), "verified PC shows its pinned code");

    // Subsequent hostile swap to PC B (same name RECEPTION-1) triggers hard conflict and refuses PC A's pin.
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a),
    ];
    let conflict = sign_with(&AROUND, vec![ok(&swapped)], does, &folder);
    assert!(matches!(conflict.end, Err(End::Cannot(_))));
    assert!(conflict.handed_in.is_none());
    assert!(conflict.screen.text().contains("CONFLICT: this name is already verified as another PC"));
    assert!(!conflict.screen.text().contains(&pin_b), "conflicting target pin_code leaked");
}

#[test]
fn q_244_si_113_si_114_two_phase_mixed_batch_and_hidden_shared_name_disambiguation() {
    // M-2: verified-pcs.json holds PC A ("RECEPTION-1", note: None).
    // A single request targets BOTH PC A (pinned, no note) and PC B ("RECEPTION-1", unpinned).
    let pc_a = pc_target(1, "RECEPTION-1");
    let pc_b = pc_target(2, "RECEPTION-1");
    let pin_a = pc_a.target.pin_code(&id(9)).canonical();
    let pin_b = pc_b.target.pin_code(&id(9)).canonical();

    let folder = Folder::new();
    pin_targets_at(folder.home().folder(), &id(9), &[&pc_a.target], None);

    let mut mixed = request();
    mixed.targets = vec![pc_a.clone(), pc_b.clone()];
    // Phase 1 processes PC B (HostnameConflict -> pin_b -> "another" -> note for PC A -> note for PC B).
    // Phase 2 disambiguates PC A using its newly assigned note "Clinic North", and skips re-confirming PC B!
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_b.clone()),
        Does::Types("another"),
        Does::Types("Clinic North"),
        // Try duplicate note (case-insensitive) first to prove SI-114 item 1 rejects it:
        Does::Types("clinic north"),
        Does::Types("Clinic South"),
        // Phase 2: only PC A needs confirmation (PC B was pin-verified in Phase 1).
        Does::Types("clinic north"),
        Does::Hides(PASSPHRASE),
    ];
    let outcome = sign_with(&AROUND, vec![ok(&mixed), DONE.to_owned()], does, &folder);
    assert_eq!(outcome.end, Ok(()), "{}", outcome.screen.text());
    assert!(outcome.screen.text().contains("already uses that local note"));
    assert!(outcome.screen.text().contains("Do not compare sites"));
    let accepted = outcome.accepted(&mixed);
    assert_eq!(accepted.len(), 2);
    assert_eq!(pc_says(1, "RECEPTION-1", &offer(&mixed, 0, &BTreeMap::new()), &accepted[0]), Ok(()));
    assert_eq!(pc_says(2, "RECEPTION-1", &offer(&mixed, 1, &BTreeMap::new()), &accepted[1]), Ok(()));

    // Now BOTH are pinned. Hostile server sends ONLY PC B (hiding PC A) and forges site = "Clinic North".
    let mut single_b = request();
    single_b.targets = vec![pc_b.clone()];
    single_b.targets[0].site = "Clinic North".to_owned();
    // Typing PC A's note ("Clinic North") fails 3 times -> signs nothing (m-4 3-try cap).
    let wrong_tries = vec![
        Does::Types("k7qf-2mxd"),
        Does::Types("Clinic North"),
        Does::Types("Clinic North"),
        Does::Types("Clinic North"),
    ];
    let refused = sign_with(&AROUND, vec![ok(&single_b)], wrong_tries, &folder);
    assert!(matches!(refused.end, Err(End::Cannot(ref why)) if why.contains("Shared-name PC was not confirmed")));
    assert!(refused.handed_in.is_none());
    assert!(refused.screen.text().contains("Clinic North"));
    assert!(refused.screen.text().contains("Clinic South"));
    assert!(refused.screen.text().contains("[THIS TARGET]"));

    // Confirming with PC B's own note ("Clinic South") or pin_b succeeds.
    let ok_note = sign_with(
        &AROUND,
        vec![ok(&single_b), DONE.to_owned()],
        vec![Does::Types("k7qf-2mxd"), Does::Types("Clinic South"), Does::Hides(PASSPHRASE)],
        &folder,
    );
    assert_eq!(ok_note.end, Ok(()), "{}", ok_note.screen.text());
    let ok_pin = sign_with(
        &AROUND,
        vec![ok(&single_b), DONE.to_owned()],
        vec![Does::Types("k7qf-2mxd"), Does::TypesOwned(pin_b), Does::Hides(PASSPHRASE)],
        &folder,
    );
    assert_eq!(ok_pin.end, Ok(()), "{}", ok_pin.screen.text());

    // Enter alone at disambiguation stops cleanly and signs nothing.
    let stopped = sign_with(&AROUND, vec![ok(&single_b)], vec![Does::Types("k7qf-2mxd"), Does::Types("")], &folder);
    assert_eq!(stopped.end, Err(End::Nothing));
    assert!(stopped.handed_in.is_none());
    let _ = pin_a;
}

#[test]
fn q_244_si_113_compound_conflicts_and_replace_among_multiple_same_name_pcs() {
    let pc_1 = pc_target(1, "OLD-NAME");
    let pc_2 = pc_target(2, "RECEPTION-1");
    let folder = Folder::new();
    pin_targets_at(folder.home().folder(), &id(9), &[&pc_1.target, &pc_2.target], None);

    // M-2 compound conflict 1: device_id matches Entry 1 while device_key matches Entry 2 -> refused outright.
    let mut split = request();
    split.targets = vec![SigningTarget {
        job_id: id(201),
        target: Target {
            device_id: pc_1.target.device_id.clone(),
            device_key: pc_2.target.device_key,
            hostname: "RECEPTION-1".to_owned(),
        },
        site: "Front desk".to_owned(),
    }];
    let out = sign_with(&AROUND, vec![ok(&split)], vec![Does::Types("k7qf-2mxd")], &folder);
    assert!(matches!(out.end, Err(End::Cannot(ref why)) if why.contains("conflicts with verified-pcs.json")));
    assert!(out.handed_in.is_none());

    // M-1 + SI-113 item 5 bullet 2: device_key matches Entry 1 (same pin_code) with a different device_id -> refused outright.
    let mut wrong_id = request();
    wrong_id.targets = vec![SigningTarget {
        job_id: id(202),
        target: Target { device_id: id(77), device_key: pc_1.target.device_key, hostname: "OLD-NAME".to_owned() },
        site: "Front desk".to_owned(),
    }];
    let out = sign_with(&AROUND, vec![ok(&wrong_id)], vec![Does::Types("k7qf-2mxd")], &folder);
    assert!(matches!(out.end, Err(End::Cannot(ref why)) if why.contains("conflicts with verified-pcs.json")));
    assert!(out.handed_in.is_none());

    // M-2 compound conflict 2: device_id matches Entry 1 (OLD-NAME) with new device_key (byte 9) AND hostname
    // matches Entry 2 (RECEPTION-1, note: None). Must verify pin_code, confirm replace, AND enforce SI-114 item 1
    // distinct non-empty notes across Entry 2 and the replacement so verified-pcs.json stays valid!
    let mut compound = request();
    compound.targets = vec![SigningTarget {
        job_id: id(203),
        target: Target {
            device_id: pc_1.target.device_id.clone(),
            device_key: FixedBytes(device_key(9).to_bytes()),
            hostname: "RECEPTION-1".to_owned(),
        },
        site: "Front desk".to_owned(),
    }];
    let pin_9 = compound.targets[0].target.pin_code(&id(9)).canonical();
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_9.clone()),
        Does::Types("yes"),
        Does::Types("Desk A"),
        Does::Types("Desk B"),
        Does::Hides(PASSPHRASE),
    ];
    let out = sign_with(&AROUND, vec![ok(&compound), DONE.to_owned()], does, &folder);
    assert_eq!(out.end, Ok(()), "{}", out.screen.text());
    let reloaded = folder.home().verified_pcs().expect("store must remain valid after compound replacement");
    assert_eq!(reloaded.entries().len(), 2);

    // M-2 replace among 2+ existing same-name entries: now Desk B (index 0, byte 9) and Desk A (index 1, byte 2) are
    // both RECEPTION-1. A new PC (byte 10) arrives as RECEPTION-1; operator chooses replace -> selects #2 (Desk A) ->
    // tries colliding note "desk b" (refused) -> enters distinct note "Desk C".
    let mut third = request();
    third.targets = vec![pc_target(10, "RECEPTION-1")];
    let pin_10 = third.targets[0].target.pin_code(&id(9)).canonical();
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_10.clone()),
        Does::Types("replace"),
        Does::Types("2"),
        // Try colliding with remaining Desk B first, then distinct Desk C:
        Does::Types("desk b"),
        Does::Types("Desk C"),
        Does::Hides(PASSPHRASE),
    ];
    let out = sign_with(&AROUND, vec![ok(&third), DONE.to_owned()], does, &folder);
    assert_eq!(out.end, Ok(()), "{}", out.screen.text());
    let reloaded = folder.home().verified_pcs().expect("valid after selective replace");
    assert_eq!(reloaded.entries().len(), 2);
    assert!(reloaded.entries().iter().any(|e| e.pin_code == pin_9 && e.note.as_deref() == Some("Desk B")));
    assert!(reloaded.entries().iter().any(|e| e.pin_code == pin_10 && e.note.as_deref() == Some("Desk C")));
}

#[test]
fn q_244_si_113_rename_requires_confirmation_and_distinct_notes_on_collision() {
    let pc_1 = pc_target(1, "RECEPTION-1");
    let pc_2 = pc_target(2, "RECEPTION-2");
    let folder = Folder::new();
    pin_targets_at(folder.home().folder(), &id(9), &[&pc_1.target, &pc_2.target], None);

    // PC 1 renamed to RECEPTION-2 (which collides with PC 2!). Declining stops and signs nothing.
    let mut renamed = request();
    renamed.targets = vec![pc_target(1, "RECEPTION-2")];
    let declined = sign_with(&AROUND, vec![ok(&renamed)], vec![Does::Types("k7qf-2mxd"), Does::Types("no")], &folder);
    assert_eq!(declined.end, Err(End::Nothing));
    assert!(declined.handed_in.is_none());

    // Confirming rename enforces distinct notes for PC 2 (existing) and PC 1 (renamed), then Phase 2 confirms PC 1!
    let does = vec![
        Does::Types("k7qf-2mxd"),
        Does::Types("yes"),
        Does::Types("Old Two"),
        Does::Types("Renamed One"),
        // Phase 2 confirmation (PC 1 did not enter pin_code in Phase 1, only confirmed rename):
        Does::Types("Renamed One"),
        Does::Hides(PASSPHRASE),
    ];
    let confirmed = sign_with(&AROUND, vec![ok(&renamed), DONE.to_owned()], does, &folder);
    assert_eq!(confirmed.end, Ok(()), "{}", confirmed.screen.text());
    let store = folder.home().verified_pcs().expect("valid store after rename");
    assert_eq!(store.entries().len(), 2);
}

#[test]
fn q_244_si_112_verified_pcs_fails_closed_on_all_corrupt_and_unsafe_inputs() {
    let folder = Folder::new();
    let home = folder.home();
    home.make().expect("home");
    let path = home.verified_pcs_path();
    let valid_pin = pc_target(1, "RECEPTION-1").target.pin_code(&id(9)).canonical();
    let valid_key_b64 = serde_json::to_string(&FixedBytes(device_key(1).to_bytes())).expect("b64");
    let valid_key2_b64 = serde_json::to_string(&FixedBytes(device_key(2).to_bytes())).expect("b64");
    let valid_pin2 = pc_target(2, "RECEPTION-2").target.pin_code(&id(9)).canonical();
    // Invalid PR-20 Ed25519 key (32 bytes of 0xff is not a valid compressed Edwards Y point or low-order; test with all-zero point which is small-order and rejected by PR-20).
    let bad_key_b64 = serde_json::to_string(&FixedBytes([0_u8; 32])).expect("b64");
    let bad_key_pin = DevicePinCode::derive(&id(9), &[0_u8; 32]).canonical();

    let bad_files: Vec<(&str, String)> = vec![
        ("corrupt json", "{".to_owned()),
        ("wrong format", r#"{"format":2,"pcs":[]}"#.to_owned()),
        ("unknown top field", r#"{"format":1,"pcs":[],"extra":1}"#.to_owned()),
        (
            "lowercase pin_code (m-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{}","hostname":"A","verified_ms":1}}]}}"#,
                id(9),
                valid_pin.to_ascii_lowercase()
            ),
        ),
        (
            "no-hyphen pin_code (m-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{}","hostname":"A","verified_ms":1}}]}}"#,
                id(9),
                valid_pin.replace('-', "")
            ),
        ),
        (
            "O in pin_code (m-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"0000-0000-0000-000O","hostname":"A","verified_ms":1}}]}}"#,
                id(9)
            ),
        ),
        (
            "empty hostname (m-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"","verified_ms":1}}]}}"#,
                id(9)
            ),
        ),
        (
            "whitespace-only note (M-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","note":"   ","verified_ms":1}}]}}"#,
                id(9)
            ),
        ),
        (
            "leading/trailing space note (M-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","note":" Clinic ","verified_ms":1}}]}}"#,
                id(9)
            ),
        ),
        (
            "control char in note (M-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","note":"a\nb","verified_ms":1}}]}}"#,
                id(9)
            ),
        ),
        (
            "only device_id without device_key",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","device_id":"{}","verified_ms":1}}]}}"#,
                id(9),
                id(1)
            ),
        ),
        (
            "pin_code mismatch with device_key",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin2}","hostname":"A","device_id":"{}","device_key":{valid_key_b64},"verified_ms":1}}]}}"#,
                id(9),
                id(1)
            ),
        ),
        (
            "invalid PR-20 device_key (m-3)",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{bad_key_pin}","hostname":"A","device_id":"{}","device_key":{bad_key_b64},"verified_ms":1}}]}}"#,
                id(9),
                id(1)
            ),
        ),
        (
            "duplicate pin_code",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","verified_ms":1}},{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"B","verified_ms":1}}]}}"#,
                id(9),
                id(9)
            ),
        ),
        (
            "shared hostname without notes",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","device_id":"{}","device_key":{valid_key_b64},"verified_ms":1}},{{"tenant_id":"{}","pin_code":"{valid_pin2}","hostname":"a","device_id":"{}","device_key":{valid_key2_b64},"verified_ms":1}}]}}"#,
                id(9),
                id(1),
                id(9),
                id(2)
            ),
        ),
        (
            "shared hostname with case-insensitively equal notes",
            format!(
                r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","note":"North","verified_ms":1}},{{"tenant_id":"{}","pin_code":"{valid_pin2}","hostname":"a","note":"north","verified_ms":1}}]}}"#,
                id(9),
                id(9)
            ),
        ),
    ];

    for (label, content) in bad_files {
        fs::write(&path, content).expect("write");
        assert!(home.verified_pcs().is_err(), "{label} must fail closed");
        // Verify `sign` refuses BEFORE showing the script!
        let outcome = sign_with(&AROUND, vec![ok(&request())], vec![Does::Types("k7qf-2mxd")], &folder);
        assert!(matches!(outcome.end, Err(End::Cannot(_))), "{label}: {:?}", outcome.end);
        assert!(!outcome.screen.text().contains("A SCRIPT FOR"), "{label}: showed script despite corrupt store");
        assert!(outcome.handed_in.is_none());
    }

    // Oversized (> 4 MiB) file fails closed before buffering.
    fs::write(&path, vec![b' '; VERIFIED_PCS_MAX_BYTES + 1]).expect("big");
    assert!(home.verified_pcs().is_err());
    fs::remove_file(&path).expect("rm");

    // Directory at verified-pcs.json fails closed (`m-3`).
    fs::create_dir(&path).expect("dir");
    assert!(home.verified_pcs().is_err());
    fs::remove_dir(&path).expect("rmdir");

    // Symlink at verified-pcs.json fails closed (`m-3`).
    #[cfg(unix)]
    {
        let real = folder.0.join("real.json");
        fs::write(&real, r#"{"format":1,"pcs":[]}"#).expect("real");
        std::os::unix::fs::symlink(&real, &path).expect("symlink");
        assert!(home.verified_pcs().is_err(), "symlink must fail closed");
        fs::remove_file(&path).expect("unlink");
    }

    // Root folder verified-pcs.json fails closed on foreign tenant (`m-2`) AND before new root passphrase (`m-4`)!
    let stick = root_folder(&folder, Some(&good_list()));
    let foreign = format!(
        r#"{{"format":1,"pcs":[{{"tenant_id":"{}","pin_code":"{valid_pin}","hostname":"A","verified_ms":1}}]}}"#,
        id(8)
    );
    fs::write(stick.join(VERIFIED_PCS_FILE), foreign).expect("foreign");
    assert!(VerifiedPcs::load(&stick.join(VERIFIED_PCS_FILE), Some(&id(9))).is_err());
    let new_stick = folder.0.join("new-stick");
    home::make_folder(&new_stick).expect("dir");
    let mut screen = Scripted::new([]);
    let end = carry_out(&mut screen, &AROUND, &folder.home(), &Command::ReplaceRoot(stick.clone(), new_stick));
    assert!(matches!(end, Err(End::Cannot(_))), "replace-root must fail closed early: {end:?}");
    assert!(screen.questions.is_empty(), "must refuse before asking clock or passphrase: {:?}", screen.questions);
}

#[test]
fn q_244_si_87_si_115_named_rule_and_trust_change_refuse_same_name_swap() {
    // Named-PC rule: hostile server swaps RECEPTION-1 (byte 1 -> byte 7).
    let pc_a = pc_target(1, "RECEPTION-1");
    let pin_a = pc_a.target.pin_code(&id(9)).canonical();
    let swapped_rule =
        rule_for_pcs(vec![RulePc { target: pc_target(7, "RECEPTION-1").target, site: "Front desk".to_owned() }]);
    let folder = Folder::new();
    let body = http("200 OK", &serde_json::to_string(&swapped_rule).expect("json"));
    let (address, told) = server(vec![body]);
    let home = alices_home(&folder, &address);
    let mut screen = Scripted::new([
        Does::Types("k7qf-2mxd"),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
    ]);
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Sign);
    assert!(matches!(end, Err(End::Cannot(_))));
    assert_eq!(told.try_iter().count(), 1, "nothing submitted for swapped rule");

    // `signing leave` with `all`: hostile pcs.json swaps RECEPTION-1 (byte 1 -> byte 7).
    let stick = root_folder(&folder, Some(&good_list()));
    let swapped_pc = trust_pc_fixture(7, "RECEPTION-1", "Front desk");
    let pcs_path = write_pcs_file(&folder, &[swapped_pc]);
    let mut screen = Scripted::new([
        Does::Types("yes"),
        Does::TypesOwned(pcs_path),
        Does::Types("all"),
        Does::Types("7"),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a.clone()),
        Does::TypesOwned(pin_a),
    ]);
    let end = carry_out(&mut screen, &AROUND, &home, &Command::Leave(stick.clone()));
    assert!(matches!(end, Err(End::Cannot(_))));
    assert!(root_changes(&stick).is_empty(), "zero trust-change files written on swap");
}

#[test]
fn q_244_si_116_trust_pc_add_list_remove_and_import_operator_and_root() {
    let folder = Folder::new();
    let home = alices_home(&folder, "https://rmm.example.test");
    let pc_1 = pc_target(1, "RECEPTION-1");
    let pc_2 = pc_target(2, "RECEPTION-1");
    let pin_1 = pc_1.target.pin_code(&id(9)).canonical();
    let pin_2 = pc_2.target.pin_code(&id(9)).canonical();

    // Command parser checks (`SI-116`).
    assert!(Command::read(&["signing", "trust-pc"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "list"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "remove"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "import", "a.json"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "--root", "r", "import", "a.json"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "import", "a.json", "--root", "r"]).is_some());
    assert!(Command::read(&["signing", "trust-pc", "--root"]).is_none());
    assert!(Command::read(&["signing", "trust-pc", "import"]).is_none());

    // 1. Add PC 1 offline (pre-pinned unbound) via `signing trust-pc`.
    let mut screen = Scripted::new([Does::Types("RECEPTION-1"), Does::TypesOwned(pin_1.clone()), Does::Types("")]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Add }),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    let store = home.verified_pcs().expect("loaded");
    assert_eq!(store.entries().len(), 1);
    assert!(store.entries()[0].device_id.is_none() && store.entries()[0].device_key.is_none());

    // First `sign` for pre-pinned PC 1 binds (device_id, device_key) atomically without asking for pin_code!
    let mut honest_1 = request();
    honest_1.targets = vec![pc_1.clone()];
    let outcome = sign_with(&AROUND, vec![ok(&honest_1), DONE.to_owned()], typed(), &folder);
    assert_eq!(outcome.end, Ok(()), "{}", outcome.screen.text());
    assert_eq!(outcome.screen.questions.len(), 2, "pre-pinned PC needs no pin prompt");
    let store = home.verified_pcs().expect("bound");
    assert_eq!(store.entries()[0].device_id.as_ref(), Some(&pc_1.target.device_id));
    assert_eq!(store.entries()[0].device_key, Some(pc_1.target.device_key));

    // 2. List shows PC 1.
    let mut screen = Scripted::new([]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::List }),
    );
    assert_eq!(end, Ok(()));
    assert!(screen.text().contains("RECEPTION-1") && screen.text().contains(&pin_1));

    // 3. Remove PC 1 by pin_code, then re-add as unbound to test import enrichment (`m-2`).
    let mut screen = Scripted::new([Does::TypesOwned(pin_1.clone()), Does::Types("yes")]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Remove }),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(home.verified_pcs().expect("empty").entries().is_empty());

    // Pre-pin PC 1 unbound again with note "North".
    let mut screen = Scripted::new([Does::Types("RECEPTION-1"), Does::TypesOwned(pin_1.clone()), Does::Types("North")]);
    assert_eq!(
        carry_out(
            &mut screen,
            &AROUND,
            &home,
            &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Add })
        ),
        Ok(())
    );

    // 4. Import file with PC 1 (bound, enriches unbound!) + PC 2 (new, note "South") + foreign tenant id(8).
    let pc_foreign = pc_target(3, "OTHER-TENANT-PC");
    let mut import_store = VerifiedPcs::empty();
    import_store.push_for_test(VerifiedPc {
        tenant_id: id(9),
        pin_code: pin_1.clone(),
        hostname: "RECEPTION-1".to_owned(),
        device_id: Some(pc_1.target.device_id.clone()),
        device_key: Some(pc_1.target.device_key),
        note: Some("North".to_owned()),
        verified_ms: NOW,
    });
    import_store.push_for_test(VerifiedPc {
        tenant_id: id(9),
        pin_code: pin_2.clone(),
        hostname: "RECEPTION-1".to_owned(),
        device_id: Some(pc_2.target.device_id.clone()),
        device_key: Some(pc_2.target.device_key),
        note: Some("South".to_owned()),
        verified_ms: NOW,
    });
    import_store.push_for_test(VerifiedPc {
        tenant_id: id(8),
        pin_code: pc_foreign.target.pin_code(&id(8)).canonical(),
        hostname: "OTHER-TENANT-PC".to_owned(),
        device_id: Some(pc_foreign.target.device_id.clone()),
        device_key: Some(pc_foreign.target.device_key),
        note: None,
        verified_ms: NOW,
    });
    let multi_path = folder.0.join("multi-import.json");
    import_store.save(&folder.0, &multi_path, None).expect("import file");

    // Operator mode refuses unknown tenant id(8) and tells operator to run `add-tenant` first (`m-2`).
    let mut screen = Scripted::new([]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Import(multi_path.clone()) }),
    );
    assert!(matches!(end, Err(End::Cannot(ref why)) if why.contains("add-tenant")));

    // Root mode (`--root <folder>`) filters out foreign tenant id(8) with a count and imports tenant id(9) (`m-2`)!
    let stick = root_folder(&folder, Some(&good_list()));
    let mut screen = Scripted::new([Does::Types("yes")]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand {
            root: Some(stick.clone()),
            action: TrustPcAction::Import(multi_path.clone()),
        }),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(screen.text().contains("Skipped 1 entry for other tenants"));
    assert!(screen.text().contains("NEVER from the OwnRMM server"));
    let root_store = VerifiedPcs::load(&stick.join(VERIFIED_PCS_FILE), Some(&id(9))).expect("root store");
    assert_eq!(root_store.entries().len(), 2);

    // Re-importing into root folder is idempotent (`m-2`).
    let mut screen = Scripted::new([]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: Some(stick.clone()), action: TrustPcAction::Import(multi_path) }),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(screen.text().contains("already present. Nothing changed"));

    // Single-tenant import into operator home enriches unbound PC 1 and adds PC 2!
    let mut single_import = VerifiedPcs::empty();
    for entry in root_store.entries() {
        single_import.push_for_test(entry.clone());
    }
    let single_path = folder.0.join("single-import.json");
    single_import.save(&folder.0, &single_path, None).expect("single import");
    let mut screen = Scripted::new([Does::Types("yes")]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: None, action: TrustPcAction::Import(single_path) }),
    );
    assert_eq!(end, Ok(()), "{}", screen.text());
    assert!(screen.text().contains("1 new, 1 enriched, 0 unchanged"));
    let op_store = home.verified_pcs().expect("enriched");
    assert_eq!(op_store.entries().len(), 2);
    assert_eq!(op_store.entries()[0].device_id.as_ref(), Some(&pc_1.target.device_id));

    // Root mode refuses when zero entries match the root folder's tenant (`m-2`).
    let mut foreign_only = VerifiedPcs::empty();
    foreign_only.push_for_test(VerifiedPc {
        tenant_id: id(8),
        pin_code: pc_foreign.target.pin_code(&id(8)).canonical(),
        hostname: "OTHER-TENANT-PC".to_owned(),
        device_id: None,
        device_key: None,
        note: None,
        verified_ms: NOW,
    });
    let foreign_path = folder.0.join("foreign-only.json");
    foreign_only.save(&folder.0, &foreign_path, None).expect("foreign");
    let mut screen = Scripted::new([]);
    let end = carry_out(
        &mut screen,
        &AROUND,
        &home,
        &Command::TrustPc(TrustPcCommand { root: Some(stick), action: TrustPcAction::Import(foreign_path) }),
    );
    assert!(matches!(end, Err(End::Cannot(ref why)) if why.contains("No entries")));

    // 10,000-entry cap validation (`SI-112` item 3).
    let mut too_many = Vec::with_capacity(VERIFIED_PCS_MAX_ENTRIES + 1);
    for n in 0..=VERIFIED_PCS_MAX_ENTRIES {
        let mut key_bytes = [0_u8; 32];
        key_bytes[..8].copy_from_slice(&(n as u64).to_be_bytes());
        too_many.push(VerifiedPc {
            tenant_id: id(9),
            pin_code: DevicePinCode::derive(&id(9), &key_bytes).canonical(),
            hostname: format!("PC-{n}"),
            device_id: None,
            device_key: None,
            note: None,
            verified_ms: NOW,
        });
    }
    assert!(VerifiedPcs::validate(too_many, None).is_err(), "10,001 entries must fail closed");
}
