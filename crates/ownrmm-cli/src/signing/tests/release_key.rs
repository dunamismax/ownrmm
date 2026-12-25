//! The release key (`PR-97` to `PR-99`, `UP-4`). Its seeds are throwaway: the owner's keys never come near a test (D-12).

use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::manifest::{ReleaseManifest, verify_manifest};

use super::*;

const X64: &str = "x86_64-pc-windows-msvc";

fn release_file(byte: u8) -> KeyFile {
    KeyFile::seal(KeyFileKind::Release, &[byte; 32], PASSPHRASE.as_bytes(), [7; 16], [8; 24], QUICK).expect("sealed")
}

/// A folder with a release key, and a program.
fn with_key(program: &[u8]) -> (Folder, PathBuf, PathBuf) {
    let folder = Folder::new();
    let (keys, path) = (folder.0.join("keys"), folder.0.join("ownrmm-agent.exe"));
    fs::create_dir_all(&keys).expect("a folder");
    fs::write(keys.join("release-key.json"), release_file(1).to_text()).expect("a key");
    fs::write(&path, program).expect("a program");
    (folder, keys, path)
}

/// The header of a Windows program for this machine type, and something after it.
fn program(machine: [u8; 2]) -> Vec<u8> {
    let mut program = vec![0_u8; 0x80];
    program[..2].copy_from_slice(b"MZ");
    program[0x3c] = 0x80;
    program.extend_from_slice(b"PE\0\0");
    program.extend_from_slice(&machine);
    program.extend_from_slice(&[3; 100]);
    program
}

fn sign(keys: &std::path::Path, path: &std::path::Path, does: &[Does]) -> (Result<(), End>, Scripted) {
    let mut screen = Scripted::new(does.iter().cloned());
    let end = release::sign(&mut screen, &AROUND, keys, path);
    assert!(screen.does.is_empty() || end.is_err(), "a question was not asked\n{}", screen.text());
    (end, screen)
}

fn manifest_beside(path: &std::path::Path) -> Option<Envelope> {
    let text = fs::read(path.with_file_name("ownrmm-agent.exe.manifest.json")).ok()?;
    Some(json::decode(text.trim_ascii(), 16 * 1024).expect("an envelope"))
}

#[test]
fn pr_99_a_release_is_signed_as_it_was_shown_and_an_agent_takes_it() {
    let bytes = program([0x64, 0x86]);
    let (_folder, keys, path) = with_key(&bytes);
    let does = [
        Does::Types("one"),
        Does::Types("1.6.0"),
        Does::Types("1.6.0"),
        Does::Types("1.2.0"),
        Does::Types("ABCDEF0123456789"),
        Does::Types("ffff000000000001"),
        Does::Types("0000000000000001"),
        Does::Types("ffff000000000001"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let (end, screen) = sign(&keys, &path, &does);
    assert_eq!(end, Ok(()), "{}", screen.text());
    let public = key(KeyFamily::Release, 1).public_key();
    let envelope = manifest_beside(&path).expect("a manifest");
    let signed = verify_manifest(&envelope, &[public], Version::new(1, 2, 0), X64).expect("an agent takes it");
    let expected = ReleaseManifest {
        format: 1,
        version: Version::new(1, 6, 0),
        target_triple: X64.to_owned(),
        sha256: Sha256Hex::of(&bytes),
        size_bytes: bytes.len() as u64,
        min_version: Version::new(1, 2, 0),
        created_ms: NOW,
        retired_keys: vec!["0000000000000001".to_owned(), "ffff000000000001".to_owned()],
    };
    assert_eq!(signed, expected);
    let shown = screen.text();
    for text in ["1.6.0", X64, &expected.sha256.to_string(), "from version 1.2.0", "0000000000000001", &public.key_id()]
    {
        assert!(shown.contains(text), "{text} was not shown\n{shown}");
    }
    // Nothing is written over, not even by the same release.
    let (again, _) = sign(&keys, &path, &does);
    assert!(matches!(again, Err(End::Cannot(problem)) if problem.contains("never writes over")));
}

#[test]
fn up_4_the_tool_retires_no_key_that_it_signs_with() {
    let (_folder, keys, path) = with_key(&program([0x64, 0xaa]));
    let own = key(KeyFamily::Release, 1).public_key().key_id();
    let does = [
        Does::Types("1.6.0"),
        Does::Types(""),
        Does::TypesOwned(own.clone()),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let (end, screen) = sign(&keys, &path, &does);
    assert_eq!(end, Ok(()));
    assert!(screen.text().contains("Only the other key can retire it"));
    let envelope = manifest_beside(&path).expect("a manifest");
    let public = key(KeyFamily::Release, 1).public_key();
    let signed = verify_manifest(&envelope, &[public], Version::new(0, 0, 0), "aarch64-pc-windows-msvc").expect("good");
    assert!(signed.retired_keys.is_empty());
}

#[test]
fn pr_99_nothing_is_signed_without_the_passphrase_or_for_a_file_that_is_no_agent() {
    let (_folder, keys, path) = with_key(&program([0x64, 0x86]));
    let asked = [Does::Types("1.6.0"), Does::Types(""), Does::Types("")];
    let ends = |last: &[Does]| sign(&keys, &path, &[&asked, last].concat()).0;
    assert_eq!(ends(&[Does::Hides("")]), Err(End::Nothing));
    let wrong =
        [Does::Hides("not the passphrase"), Does::Hides("not the passphrase"), Does::Hides("not the passphrase")];
    assert!(matches!(ends(&wrong), Err(End::Cannot(_))));
    assert_eq!(manifest_beside(&path), None);

    let truncated = program([0x64, 0x86])[..0x84].to_vec();
    let far = {
        let mut far = program([0x64, 0x86]);
        far[0x3c..0x40].copy_from_slice(&[0xff; 4]);
        far
    };
    for bad in [Vec::new(), b"MZ".to_vec(), b"#!/bin/sh\n".to_vec(), program([0x4c, 0x01]), truncated, far] {
        fs::write(&path, &bad).expect("a file");
        assert!(
            matches!(sign(&keys, &path, &[]).0, Err(End::Cannot(problem)) if problem.contains("no Windows program"))
        );
    }
    let large = fs::File::create(&path).expect("a file");
    large.set_len(ownrmm_proto::limits::RELEASE_FILE_BYTES + 1).expect("a size");
    assert!(matches!(sign(&keys, &path, &[]).0, Err(End::Cannot(problem)) if problem.contains("larger")));
    assert_eq!(manifest_beside(&path), None);
}

#[test]
fn pr_98_a_program_that_trusts_the_development_key_is_not_signed_for_release() {
    let mut bytes = program([0x64, 0x86]);
    bytes.extend_from_slice(ownrmm_proto::manifest::DEV_RELEASE_KEY_NOTICE.as_bytes());
    bytes.push(0);
    let (_folder, keys, path) = with_key(&bytes);
    let (end, screen) = sign(&keys, &path, &[]);
    assert!(matches!(end, Err(End::Cannot(problem)) if problem.contains("not for release")));
    assert!(screen.questions.is_empty());
    assert_eq!(manifest_beside(&path), None);
}

#[test]
fn up_4_a_tool_that_cannot_compare_a_retired_key_says_so() {
    let (_folder, keys, path) = with_key(&program([0x64, 0x86]));
    let does = [
        Does::Types("1.6.0"),
        Does::Types(""),
        Does::Types("0000000000000001"),
        Does::Types(""),
        Does::Hides(PASSPHRASE),
    ];
    let (end, screen) = sign(&keys, &path, &does);
    assert_eq!(end, Ok(()));
    // `RELEASE_PUBLIC_KEYS` is empty until the owner has keys. From then on the tool marks an unknown one.
    let shown = screen.text();
    let holds_keys = !ownrmm_proto::manifest::trusted_release_keys().is_empty();
    assert_eq!(shown.contains("0000000000000001 (NOT a key that this tool knows"), holds_keys, "{shown}");
    assert_eq!(shown.contains("it cannot tell a mistyped one"), !holds_keys, "{shown}");
}

#[test]
fn pr_98_a_key_of_one_kind_is_refused_where_another_is_asked_for() {
    let folder = Folder::new();
    let (release_name, root_name) = (folder.0.join("release-key.json"), folder.0.join("root-key.json"));
    let root_file = KeyFile::seal(
        KeyFileKind::TenantRoot { tenant_id: id(9) },
        &[1; 32],
        PASSPHRASE.as_bytes(),
        [7; 16],
        [8; 24],
        QUICK,
    )
    .expect("sealed");
    let program_path = folder.0.join("ownrmm-agent.exe");
    fs::write(&program_path, program([0x64, 0x86])).expect("a program");

    // A tenant's root key, and an operator's, where the release key belongs.
    let operator =
        KeyFile::seal(KeyFileKind::Operator, &[1; 32], PASSPHRASE.as_bytes(), [7; 16], [8; 24], QUICK).expect("sealed");
    for other in [&root_file, &operator] {
        fs::write(&release_name, other.to_text()).expect("a key");
        let (end, screen) = sign(&folder.0, &program_path, &[]);
        assert!(matches!(end, Err(End::Cannot(problem)) if problem.contains("not a release key")));
        assert!(screen.questions.is_empty(), "no passphrase was asked for");
        assert!(release::show_key(&mut Scripted::new([]), &folder.0).is_err());
    }
    // The release key where the root key belongs.
    fs::write(&root_name, release_file(1).to_text()).expect("a key");
    assert!(matches!(root::root_file(&folder.0), Err(End::Cannot(problem)) if problem.contains("not a root key")));
    // And where an operator's key belongs.
    let home = folder.home();
    home.make().expect("a folder");
    fs::write(home.key_path(), release_file(1).to_text()).expect("a key");
    assert!(home.operator_key().is_err());
}

#[test]
fn pr_98_a_new_release_key_is_made_once_and_shows_only_its_public_half() {
    let folder = Folder::new();
    let keys = folder.0.join("keys");
    let mut screen = Scripted::new([Does::Hides(PASSPHRASE), Does::Hides(PASSPHRASE)]);
    release::new_key(&mut screen, &AROUND, &keys, QUICK).expect("made");
    let text = fs::read_to_string(keys.join("release-key.json")).expect("a file");
    let file = KeyFile::parse(&text).expect("a key file");
    assert_eq!(file.kind(), &KeyFileKind::Release);
    assert!(file.open(PASSPHRASE.as_bytes()).is_ok());
    assert!(screen.text().contains(&file.public_key().key_id()));
    let again = release::new_key(&mut Scripted::new([]), &AROUND, &keys, QUICK);
    assert!(matches!(again, Err(End::Cannot(problem)) if problem.contains("never writes over a key")));
    assert_eq!(fs::read_to_string(keys.join("release-key.json")).expect("a file"), text);
}

#[test]
fn pr_99_a_release_key_is_never_used_on_a_pc_with_the_agent() {
    let (_folder, keys, path) = with_key(&program([0x64, 0x86]));
    for here in [Here::Silent, Here::Elsewhere] {
        assert!(may_use(&here, KeyUse::Release, || Ok(Vec::new())).is_err(), "{here:?}");
    }
    assert!(may_use(&Here::NoAgent, KeyUse::Release, || Ok(Vec::new())).is_ok());
    // The agent arrives between the question and the passphrase.
    let around = Surroundings { here: || Here::Silent, ..AROUND };
    let mut screen = Scripted::new([Does::Types("1.6.0"), Does::Types(""), Does::Types("")]);
    let end = release::sign(&mut screen, &around, &keys, &path);
    assert!(matches!(end, Err(End::Cannot(problem)) if problem.contains("never used on such a PC")));
    assert_eq!(manifest_beside(&path), None);
    for command in [&["release", "new-key", "x"][..], &["release", "sign", "x", "y"][..]] {
        assert_eq!(Command::read(command).expect("a command").key_use(), Some(KeyUse::Release));
    }
}
