//! What the owner does with a release key (`PR-97` to `PR-99`; Q-9, Q-27): make one, and sign a new version of the agent.
//!
//! It runs on a machine that is offline. Nothing here asks a network, a server or a database, and nothing here gives a
//! signature away: the manifest is a file beside the program.

use std::fs::File;
use std::io::Read as _;
use std::path::{Path, PathBuf};

use ownrmm_db::credentials::{KeyFile, KeyFileKind, PasswordParams};
use ownrmm_proto::encoding::{Sha256Hex, Version, b64_encode};
use ownrmm_proto::json;
use ownrmm_proto::limits::RELEASE_FILE_BYTES;
use ownrmm_proto::manifest::{
    DEV_RELEASE_KEY_ID, DEV_RELEASE_KEY_NOTICE, ReleaseManifest, is_key_id, sign_manifest, trusted_release_keys,
    verify_manifest,
};
use ownrmm_proto::update::MANIFEST_RETIRED_KEYS;

use super::here::{KeyUse, may_use};
use super::home::{create, make_folder, read};
use super::screen::{Screen, ask, show, show_and_wait};
use super::text::Row;
use super::time::moment;
use super::{End, Surroundings, new_key_file, open_key};

/// The largest manifest file: the envelope around 4 KiB.
const MANIFEST_FILE_BYTES: usize = 16 * 1024;

fn key_path(folder: &Path) -> PathBuf {
    folder.join("release-key.json")
}

fn still_allowed(around: &Surroundings) -> Result<(), End> {
    may_use(&(around.here)(), KeyUse::Release, || Ok(Vec::new()))
}

fn key_file(folder: &Path) -> Result<KeyFile, End> {
    let path = key_path(folder);
    let text = read(&path)?.ok_or_else(|| format!("There is no release key in {}.", folder.display()))?;
    let file = KeyFile::parse(&text).map_err(|_| format!("{} is not a key file.", path.display()))?;
    match file.kind() {
        KeyFileKind::Release => Ok(file),
        KeyFileKind::Operator | KeyFileKind::TenantRoot { .. } => {
            Err(format!("{} holds another kind of key and not a release key.", path.display()).into())
        }
    }
}

/// `ownrmm-cli release new-key <folder>`.
pub fn new_key(
    screen: &mut dyn Screen,
    around: &Surroundings,
    folder: &Path,
    params: PasswordParams,
) -> Result<(), End> {
    let path = key_path(folder);
    if read(&path)?.is_some() {
        return Err(format!("{} is there already, and this tool never writes over a key.", path.display()).into());
    }
    screen.print("This makes a release key. Whoever has it and the server can replace every agent.")?;
    screen.print("Make it on a machine that is offline, and keep the folder off every server and repository.")?;
    let file = new_key_file(screen, around, KeyFileKind::Release, params, &|| still_allowed(around))?;
    make_folder(folder)?;
    create(&path, &file.to_text())?;
    screen.print(&format!("Made the release key: {}", path.display()))?;
    screen.print("Keep a copy of that file in another place.")?;
    print_public_half(screen, &file)
}

/// `ownrmm-cli release show-key <folder>`.
pub fn show_key(screen: &mut dyn Screen, folder: &Path) -> Result<(), End> {
    print_public_half(screen, &key_file(folder)?)
}

fn print_public_half(screen: &mut dyn Screen, file: &KeyFile) -> Result<(), End> {
    let key = file.public_key();
    screen.print("Its public half, which goes into the agent. It is no secret.")?;
    screen.print(&format!("  Public key  {}", b64_encode(&key.to_bytes())))?;
    screen.print(&format!("  Identifier  {}", key.key_id()))?;
    Ok(())
}

/// The target of a Windows program, read from its own header, or `None` for anything else. The layout is Microsoft's
/// "PE Format": four bytes at 0x3c give the place of the signature `PE\0\0`, and the machine type follows it.
fn target_of(program: &[u8]) -> Option<&'static str> {
    let four = |at: usize| <[u8; 4]>::try_from(program.get(at..at.checked_add(4)?)?).ok();
    if program.get(..2)? != b"MZ" {
        return None;
    }
    let signature = usize::try_from(u32::from_le_bytes(four(0x3c)?)).ok()?;
    if &four(signature)? != b"PE\0\0" {
        return None;
    }
    let machine = signature.checked_add(4)?;
    match program.get(machine..machine.checked_add(2)?)? {
        [0x64, 0x86] => Some("x86_64-pc-windows-msvc"),
        [0x64, 0xaa] => Some("aarch64-pc-windows-msvc"),
        _ => None,
    }
}

/// Reads the program, and never more of it than a release may have.
fn read_program(path: &Path) -> Result<Vec<u8>, End> {
    let problem = |error: std::io::Error| format!("{} cannot be read: {}.", path.display(), error.kind());
    let mut program = Vec::new();
    File::open(path).and_then(|file| file.take(RELEASE_FILE_BYTES + 1).read_to_end(&mut program)).map_err(problem)?;
    if program.len() as u64 > RELEASE_FILE_BYTES {
        return Err(format!("{} is larger than an agent may be ({RELEASE_FILE_BYTES} bytes).", path.display()).into());
    }
    Ok(program)
}

fn ask_version(screen: &mut dyn Screen, question: &str, if_empty: Option<Version>) -> Result<Version, End> {
    loop {
        let answer = ask(screen, question)?;
        if let Some(version) = if_empty.filter(|_| answer.is_empty()) {
            return Ok(version);
        }
        match Version::parse(&answer) {
            Ok(version) => return Ok(version),
            Err(_) => screen.print("That is no version. It looks like 1.4.0.")?,
        }
    }
}

fn ask_retired(screen: &mut dyn Screen, own: &str) -> Result<Vec<String>, End> {
    let mut retired: Vec<String> = Vec::new();
    while retired.len() < MANIFEST_RETIRED_KEYS {
        let key = ask(screen, "The identifier of a release key that this version retires (Enter alone: no more): ")?;
        if key.is_empty() {
            break;
        }
        if !is_key_id(&key) {
            screen.print("That is no key's identifier. It has 16 characters from 0-9 and a-f.")?;
        } else if key == own {
            // `UP-4`: at least one key always stays good.
            screen.print("That is the key you are about to sign with. Only the other key can retire it.")?;
        } else if let Err(place) = retired.binary_search(&key) {
            retired.insert(place, key);
        }
    }
    Ok(retired)
}

/// `ownrmm-cli release sign <folder> <agent program>`.
pub fn sign(screen: &mut dyn Screen, around: &Surroundings, folder: &Path, program_path: &Path) -> Result<(), End> {
    let file = key_file(folder)?;
    let own = file.public_key().key_id();
    let mut manifest_path = program_path.as_os_str().to_owned();
    manifest_path.push(".manifest.json");
    let manifest_path = PathBuf::from(manifest_path);
    if manifest_path.exists() {
        return Err(format!("{} is there already, and this tool never writes over it.", manifest_path.display()).into());
    }
    let program = read_program(program_path)?;
    let target = target_of(&program)
        .ok_or_else(|| format!("{} is no Windows program for x64 or ARM64.", program_path.display()))?;

    // The seed of that key is public. A program that trusts it is for a lab, and nothing but that key itself signs it.
    let holds_notice = || {
        let notice = DEV_RELEASE_KEY_NOTICE.as_bytes();
        program.windows(notice.len()).any(|piece| piece == notice)
    };
    if own != DEV_RELEASE_KEY_ID && holds_notice() {
        return Err(format!(
            "{} trusts the development release key, which anybody can sign with. It is not for release. Nothing was signed.",
            program_path.display()
        )
        .into());
    }

    let version = ask_version(screen, "The version of this program: ", None)?;
    let min_version = loop {
        let question = "The oldest version that may update straight to it (Enter alone: any): ";
        let oldest = ask_version(screen, question, Some(Version::new(0, 0, 0)))?;
        if oldest < version {
            break oldest;
        }
        screen.print("It has to be lower than the version of this program.")?;
    };
    let retired_keys = ask_retired(screen, &own)?;
    let manifest = ReleaseManifest {
        format: 1,
        version,
        target_triple: target.to_owned(),
        sha256: Sha256Hex::of(&program),
        size_bytes: program.len() as u64,
        min_version,
        created_ms: (around.now_ms)(),
        retired_keys,
    };
    drop(program);
    show_and_wait(screen, &document(&manifest, program_path, &own))?;
    let question = "Type the release key's passphrase to sign this release (Enter alone: stop): ";
    let Some(key) = open_key(screen, &file, question, &|| still_allowed(around))? else {
        return Err(End::Nothing);
    };
    let envelope = sign_manifest(&key, &manifest).map_err(|_| "The release cannot be signed as it is.")?;
    drop(key);
    // What an agent will say to it, before anybody else sees it.
    if verify_manifest(&envelope, &[*file.public_key()], min_version, target).as_ref() != Ok(&manifest) {
        return Err("The manifest does not verify. Nothing was written.".into());
    }
    let bytes = json::encode(&envelope, MANIFEST_FILE_BYTES).map_err(|_| "The manifest cannot be written.")?;
    let text = String::from_utf8(bytes).map_err(|_| "The manifest cannot be written.")?;
    create(&manifest_path, &text)?;
    show(screen, &[Row::after("Signed: ", manifest_path.display().to_string())])?;
    screen.print("It is no secret, and good from any server. A signed version cannot be called back.")?;
    Ok(())
}

/// A word beside a key that this tool's own build does not trust. A mistyped key would retire nothing, and nobody would notice.
fn known(key_id: &str) -> &'static str {
    let held = trusted_release_keys();
    // A build without any key has nothing to compare with, and says so once.
    let is_known = held.is_empty() || held.iter().any(|key| key.key_id() == key_id);
    if is_known { "" } else { " (NOT a key that this tool knows: compare every character)" }
}

/// Everything that is signed.
fn document(manifest: &ReleaseManifest, program: &Path, signer: &str) -> Vec<Row> {
    // A new member does not compile until it is shown.
    let ReleaseManifest {
        format: _,
        version,
        target_triple,
        sha256,
        size_bytes,
        min_version,
        created_ms,
        retired_keys,
    } = manifest;
    let mut rows = vec![
        Row::own(""),
        Row::own("The release, whole:"),
        Row::after("  Program     ", program.display().to_string()),
        Row::own(format!("  Version     {version}")),
        Row::own(format!("  Built for   {target_triple}")),
        Row::own(format!("  Size        {size_bytes} bytes")),
        Row::own(format!("  SHA-256     {sha256}")),
        Row::own(format!("  Taken by    agents from version {min_version} on")),
        Row::own(format!("  Signed at   {}", moment(*created_ms))),
        Row::own(format!("  Signed with {signer}{}", known(signer))),
    ];
    if retired_keys.is_empty() {
        rows.push(Row::own("  Retires     no key"));
    }
    for key in retired_keys {
        rows.push(Row::own(format!("  RETIRES     {key}{}", known(key))));
        rows.push(Row::own("              for good, on every PC that installs this"));
    }
    if trusted_release_keys().is_empty() {
        rows.push(Row::own(
            "This tool holds no release key, so it cannot tell a mistyped one: compare every character.",
        ));
    }
    rows.push(Row::own(""));
    rows.push(Row::own(
        "The program does not say its version here: compare the version and the SHA-256 with your build.",
    ));
    rows.push(Row::own(format!("An agent that has installed {version} never goes to a lower version.")));
    rows
}
