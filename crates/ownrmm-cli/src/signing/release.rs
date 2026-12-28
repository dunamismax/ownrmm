//! What the owner does with a release key (`PR-97` to `PR-99`, `UP-42`; Q-9, Q-27, Q-177): make one, try a copy of it, sign a
//! new version of the agent, and sign the list of the files that people download.
//!
//! It runs on a machine that is offline. Nothing here asks a network, a server or a database, and nothing here gives a
//! signature away: each is a file beside what was signed.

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
use ownrmm_proto::release_files::{
    LIST_NAME, LISTED_FILES, SIGNATURE_ENDING, is_listed_name, list_text, sign_list, signer_line,
};
use ownrmm_proto::update::MANIFEST_RETIRED_KEYS;

use super::here::{KeyUse, may_use};
use super::home::{create, make_folder, read};
use super::screen::{Screen, Stop, ask, show, show_and_wait};
use super::text::Row;
use super::time::moment;
use super::{End, Surroundings, after_commit, new_key_file, open_key};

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
    after_commit(
        screen
            .print(&format!("Made the release key: {}", path.display()))
            .and_then(|()| screen.print("Keep a copy of that file in another place."))
            .and_then(|()| print_public_half(screen, &file)),
        || format!("Made the release key: {}. The terminal could not show the rest.", path.display()),
    )
}

/// `ownrmm-cli release show-key <folder>`.
pub fn show_key(screen: &mut dyn Screen, folder: &Path) -> Result<(), End> {
    print_public_half(screen, &key_file(folder)?)?;
    Ok(())
}

/// `ownrmm-cli release check-key <folder>`: whether this copy of the key and this passphrase still are a key. It signs
/// nothing.
pub fn check_key(screen: &mut dyn Screen, around: &Surroundings, folder: &Path) -> Result<(), End> {
    let file = key_file(folder)?;
    screen.print("A copy that is damaged and a wrong passphrase look the same here.")?;
    let question = "Type the release key's passphrase to try this copy (Enter alone: stop): ";
    // Whatever opens also fits the public half that the file names, which the agents hold: `KeyFile::open`.
    if open_key(screen, &file, question, &|| still_allowed(around))?.is_none() {
        return Err(End::Nothing);
    }
    screen.print("This copy is good, and so is the passphrase. Nothing was signed.")?;
    print_public_half(screen, &file)?;
    Ok(())
}

fn print_public_half(screen: &mut dyn Screen, file: &KeyFile) -> Result<(), Stop> {
    let key = file.public_key();
    screen.print("Its public half, which goes into the agent. It is no secret.")?;
    screen.print(&format!("  Public key  {}", b64_encode(&key.to_bytes())))?;
    screen.print(&format!("  Identifier  {}", key.key_id()))?;
    screen.print("The same key in a line for ssh-keygen, with which people check a download:")?;
    screen.print(&signer_line(key))?;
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

/// Reads a file of the release, and never more of it than an agent may have.
fn read_program(path: &Path) -> Result<Vec<u8>, End> {
    let problem = |error: std::io::Error| format!("{} cannot be read: {}.", path.display(), error.kind());
    let mut program = Vec::new();
    File::open(path).and_then(|file| file.take(RELEASE_FILE_BYTES + 1).read_to_end(&mut program)).map_err(problem)?;
    if program.len() as u64 > RELEASE_FILE_BYTES {
        return Err(format!(
            "{} is larger than a file of a release may be ({RELEASE_FILE_BYTES} bytes).",
            path.display()
        )
        .into());
    }
    Ok(program)
}

/// The seed of the development key is public. A program that trusts it is for a lab, and nothing but that key itself signs it.
fn refuse_lab_program(path: &Path, program: &[u8], own: &str) -> Result<(), End> {
    let notice = DEV_RELEASE_KEY_NOTICE.as_bytes();
    if own != DEV_RELEASE_KEY_ID && program.windows(notice.len()).any(|piece| piece == notice) {
        return Err(format!(
            "{} trusts the development release key, which anybody can sign with. It is not for release. Nothing was signed.",
            path.display()
        )
        .into());
    }
    Ok(())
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

    refuse_lab_program(program_path, &program, &own)?;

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
    after_commit(
        show(screen, &[Row::after("Signed: ", manifest_path.display().to_string())]).and_then(|()| {
            screen.print("It is no secret, and good from any server. A signed version cannot be called back.")
        }),
        || format!("Signed: {}. The terminal could not show the rest.", manifest_path.display()),
    )
}

/// `ownrmm-cli release sign-files <folder> <file>...`: the list of what people download, with its SHA-256 sums (`UP-42`).
pub fn sign_files(screen: &mut dyn Screen, around: &Surroundings, folder: &Path, paths: &[PathBuf]) -> Result<(), End> {
    let file = key_file(folder)?;
    let own = file.public_key().key_id();
    let beside = paths.first().and_then(|path| path.parent()).ok_or("Name the files of the release.")?;
    if paths.iter().any(|path| path.parent() != Some(beside)) {
        return Err("The files have to lie in one folder, where the list is written too.".into());
    }
    let list_path = beside.join(LIST_NAME);
    let signature_path = beside.join(format!("{LIST_NAME}{SIGNATURE_ENDING}"));
    for path in [&list_path, &signature_path] {
        if path.exists() {
            return Err(format!("{} is there already, and this tool never writes over it.", path.display()).into());
        }
    }
    if paths.len() > LISTED_FILES {
        return Err(format!("A list has {LISTED_FILES} files at most.").into());
    }
    let mut files = Vec::with_capacity(paths.len());
    for path in paths {
        let name = path.file_name().and_then(|name| name.to_str()).filter(|name| is_listed_name(name));
        let name = name.ok_or_else(|| {
            format!(
                "{} cannot stand in the list: its name has to be of letters, digits, '.', '-' and '_'.",
                path.display()
            )
        })?;
        let bytes = read_program(path)?;
        // This tool itself holds the notice as text, because it looks for it.
        if name != "ownrmm-cli.exe" {
            refuse_lab_program(path, &bytes, &own)?;
        }
        files.push((name.to_owned(), Sha256Hex::of(&bytes)));
    }
    let version = ask_version(screen, "The version of this release: ", None)?;
    let list = list_text(version, &files).map_err(|_| "A file was named twice. Nothing was signed.")?;

    let mut rows = vec![Row::own(""), Row::own("The list, whole:")];
    rows.extend(list.lines().map(|line| Row::own(format!("  {line}"))));
    rows.push(Row::own(""));
    rows.push(Row::own(format!("  The list's own SHA-256  {}", Sha256Hex::of(list.as_bytes()))));
    rows.push(Row::own(format!("  Signed with             {own}{}", known(&own))));
    rows.push(Row::own(""));
    rows.push(Row::own("Whoever checks a download believes this list. Its own SHA-256 is the one that the comparison"));
    rows.push(Row::own("of the builds named: compare all of it. It stands for every line above."));
    show_and_wait(screen, &rows)?;
    let question = "Type the release key's passphrase to sign this list (Enter alone: stop): ";
    let Some(key) = open_key(screen, &file, question, &|| still_allowed(around))? else {
        return Err(End::Nothing);
    };
    let signature = sign_list(&key, &list).map_err(|_| "The list cannot be signed as it is.")?;
    drop(key);
    // `create` ends each file with the line break that both texts have already.
    create(&list_path, list.trim_end())?;
    create(&signature_path, signature.trim_end())?;
    after_commit(
        show(screen, &[Row::after("Signed: ", list_path.display().to_string())])
            .and_then(|()| show(screen, &[Row::after("Its signature: ", signature_path.display().to_string())]))
            .and_then(|()| screen.print("Neither is a secret. Publish both beside the files.")),
        || {
            format!(
                "Signed: {} and {}. The terminal could not show the rest.",
                list_path.display(),
                signature_path.display()
            )
        },
    )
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
