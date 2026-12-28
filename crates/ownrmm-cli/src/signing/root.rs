//! What whoever holds a tenant's root key does with it: make it, and sign the list of operators' keys (`SI-6`, `SI-40`,
//! `SI-52`). None of it needs a network.

use std::path::{Path, PathBuf};

use ownrmm_db::credentials::{KEY_FILE_PARAMS, KeyFile, KeyFileKind};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    KEY_LIST_ENTRIES, KEY_LIST_FILE_BYTES, KeyEntry, KeyList, KeyListDraft, KeyListFile, TrustAnchor,
    operator_key_from_line, operator_key_line,
};
use ownrmm_proto::json;
use ownrmm_proto::sign::{Envelope, PublicKey};

use super::here::{KeyUse, may_use};
use super::home::{create, make_folder, read, replace};
use super::screen::{Screen, Stop, agrees, ask, show};
use super::text::{Row, one_line};
use super::time::date;
use super::{End, Surroundings, after_commit, new_key_file, open_key};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// The life the tool proposes, and the longest a PC accepts (`Q-141`), in days.
const LIFE_DAYS: u64 = 180;
const LONGEST_DAYS: u64 = 400;

fn key_path(folder: &Path) -> PathBuf {
    folder.join("root-key.json")
}

/// The last list that was signed. It is the file for the upload as well, so the tool never knows less than it gave
/// away (`SI-52`, item 5).
pub fn list_path(folder: &Path) -> PathBuf {
    folder.join("key-list.json")
}

/// `ownrmm-cli signing new-root <folder>`: makes a tenant's root key, and its first list.
pub fn new_root(screen: &mut dyn Screen, around: &Surroundings, folder: &Path) -> Result<(), End> {
    let path = key_path(folder);
    if read(&path)?.is_some() {
        return Err(format!(
            "{} is there already, and this tool never writes over a key. To sign a list with it, use: ownrmm-cli \
             signing keys {}",
            path.display(),
            folder.display()
        )
        .into());
    }
    screen.print("This makes the root key of one tenant. Keep its folder offline, for example on a USB stick.")?;
    let tenant_id = loop {
        match Id::parse(&ask(screen, "The tenant's identifier, from the console (Scripts, Signing keys): ")?) {
            Ok(id) => break id,
            Err(_) => screen.print("That is no identifier. It looks like 0a1b2c3d-4e5f-4071-8293-a4b5c6d7e8f9.")?,
        }
    };
    let file = new_key_file(
        screen,
        around,
        KeyFileKind::TenantRoot { tenant_id: tenant_id.clone() },
        KEY_FILE_PARAMS,
        &|| still_allowed(around),
    )?;
    make_folder(folder)?;
    create(&path, &file.to_text())?;
    screen.print(&format!("Made the root key for tenant {tenant_id}: {}", path.display()))?;
    screen.print("Now the first list of keys that may sign scripts.")?;
    sign_list(screen, around, folder, &file, None, Vec::new())
}

/// Whether this PC is still one without the agent (`SI-74`, items 4 and 6).
pub fn still_allowed(around: &Surroundings) -> Result<(), End> {
    may_use(&(around.here)(), KeyUse::Root, || Ok(Vec::new()))
}

/// The root key in this folder, still sealed, and its tenant.
pub fn root_file(folder: &Path) -> Result<(KeyFile, Id), End> {
    let path = key_path(folder);
    let text = read(&path)?.ok_or_else(|| format!("There is no root key in {}.", folder.display()))?;
    let file = KeyFile::parse(&text).map_err(|_| format!("{} is not a key file.", path.display()))?;
    match file.kind().clone() {
        KeyFileKind::TenantRoot { tenant_id } => Ok((file, tenant_id)),
        KeyFileKind::Operator => Err(format!("{} holds an operator's key and not a root key.", path.display()).into()),
        KeyFileKind::Release => Err(format!("{} holds a release key and not a root key.", path.display()).into()),
    }
}

/// A list this root key signed for this tenant, whatever its serial.
pub fn own_list(file: &KeyFile, tenant_id: &Id, envelope: &Envelope) -> Option<KeyList> {
    let anchor = TrustAnchor::new(tenant_id.clone(), *file.public_key(), 1).ok()?;
    KeyList::read(envelope, &anchor).ok()
}

/// `ownrmm-cli signing keys <folder>`: signs the next list.
pub fn next_list(screen: &mut dyn Screen, around: &Surroundings, folder: &Path) -> Result<(), End> {
    let (file, tenant_id) = root_file(folder)?;
    screen.print(&format!("The root key for tenant {tenant_id}."))?;
    let path = list_path(folder);
    let copy = match read(&path)? {
        None => None,
        Some(text) => {
            let list = KeyListFile::parse(&text)
                .ok()
                .and_then(|found| own_list(&file, &tenant_id, &found.envelope))
                .ok_or_else(|| format!("{} is not a list that this root key signed.", path.display()))?;
            Some(list)
        }
    };
    let server = loop {
        let answer = ask(screen, "The list downloaded from the console, as a file (Enter alone: none): ")?;
        if answer.is_empty() {
            break None;
        }
        // A path that was dragged into the window comes with quotes.
        let answer = answer.trim_matches(['"', '\'']);
        let envelope = match read(Path::new(answer)) {
            // The console's download, or the file that this tool wrote. The trust line in the latter is not looked at.
            Ok(Some(text)) => json::decode::<Envelope>(text.trim_ascii().as_bytes(), KEY_LIST_FILE_BYTES)
                .ok()
                .or_else(|| KeyListFile::parse(&text).ok().map(|file| file.envelope)),
            Ok(None) => None,
            Err(problem) => {
                screen.print(&problem)?;
                None
            }
        };
        match envelope.and_then(|envelope| own_list(&file, &tenant_id, &envelope)) {
            Some(list) => break Some(list),
            None => screen.print("That is no list that this root key signed for this tenant.")?,
        }
    };

    let known = copy.iter().chain(&server).map(KeyList::serial).max();
    let base = match (copy, server) {
        (Some(copy), Some(server)) if server.serial() > copy.serial() => {
            screen.print("The server has a newer list than the copy beside this key. The copy is old. Starting from the server's.")?;
            Some(server)
        }
        (Some(copy), Some(server)) => {
            if server.serial() < copy.serial() {
                screen.print(
                    "The server has an older list than the copy beside this key. Upload the new one when it is signed.",
                )?;
            } else {
                // It can be the very same file, and both can be old.
                screen.print("That file and the copy beside this key are the same list. If it came from a backup and not from the console just now, it can be old.")?;
            }
            Some(copy)
        }
        (Some(copy), None) => {
            screen.print("Starting from the copy beside this key. If it came from a backup, it can be old.")?;
            Some(copy)
        }
        (None, Some(server)) => {
            screen
                .print("There is no copy beside this key. Starting from the server's list, which can be an old one.")?;
            Some(server)
        }
        (None, None) => {
            if !agrees(screen, "There is no list to start from. Is this the first list for this tenant?")? {
                return Err("Download the list from the console and start again.".into());
            }
            None
        }
    };
    let mut entries = Vec::new();
    if let Some(base) = &base {
        screen.print(&format!(
            "That list was signed on {} and ends on {}.",
            date(base.signed_ms()),
            date(base.expires_ms())
        ))?;
        screen.print("Say for each key on it whether it stays.")?;
        for (key, name) in base.signers() {
            print_key(screen, key, name)?;
            loop {
                match ask(screen, "Type keep or remove: ")?.to_ascii_lowercase().as_str() {
                    "keep" => {
                        entries.push(KeyEntry::for_scripts(key, name));
                        break;
                    }
                    "remove" => break,
                    _ => {}
                }
            }
        }
    }
    sign_list(screen, around, folder, &file, known, entries)
}

fn print_key(screen: &mut dyn Screen, key: &PublicKey, name: &str) -> Result<(), End> {
    show(screen, &[Row::after("  Name ", name), Row::after("  Key  ", operator_key_line(key))])?;
    Ok(())
}

/// Adds keys, shows the whole list, signs it and writes it down.
fn sign_list(
    screen: &mut dyn Screen,
    around: &Surroundings,
    folder: &Path,
    file: &KeyFile,
    known_serial: Option<u64>,
    mut entries: Vec<KeyEntry>,
) -> Result<(), End> {
    let KeyFileKind::TenantRoot { tenant_id } = file.kind().clone() else {
        return Err("This is not a root key.".into());
    };
    screen.print("")?;
    screen.print("Add keys. Take each line from its operator, in person or by a way that is not this server.")?;
    while entries.len() < KEY_LIST_ENTRIES {
        let line = ask(screen, "An operator's line, ownrmm-operator-v1... (Enter alone: no more): ")?;
        if line.is_empty() {
            break;
        }
        let Ok(key) = operator_key_from_line(&line) else {
            screen.print("That is no operator's line, or a character of it is wrong.")?;
            continue;
        };
        if entries.iter().any(|entry| entry.key == KeyEntry::for_scripts(&key, "x").key) {
            screen.print("That key is on the list already.")?;
            continue;
        }
        let name = loop {
            let name = ask(screen, "Whose key is it? ")?;
            if (1..=128).contains(&name.len()) {
                break name;
            }
        };
        entries.push(KeyEntry::for_scripts(&key, &name));
    }
    let days = loop {
        let answer =
            ask(screen, &format!("Days until this list ends (Enter alone: {LIFE_DAYS}, at most {LONGEST_DAYS}): "))?;
        if answer.is_empty() {
            break LIFE_DAYS;
        }
        if let Some(days) = answer.parse().ok().filter(|days| (1..=LONGEST_DAYS).contains(days)) {
            break days;
        }
    };

    let now_ms = (around.now_ms)();
    // `SI-52`, item 4: higher than every serial that is known, and than any that a lost copy could have had.
    let serial = known_serial.map_or(1, |known| known.saturating_add(1)).max(now_ms / 1000);
    let draft = KeyListDraft {
        tenant_id: tenant_id.clone(),
        serial,
        signed_ms: now_ms,
        expires_ms: now_ms.saturating_add(days * DAY_MS),
        keys: entries,
    };
    let mut rows = vec![
        Row::own(""),
        Row::own("The new list, whole:"),
        Row::own(format!("  Tenant {tenant_id}")),
        Row::own(format!("  Ends on {} ({days} days)", date(draft.expires_ms))),
        Row::own(format!("  Keys: {}", draft.keys.len())),
    ];
    for entry in &draft.keys {
        rows.push(Row::after("  Name ", entry.name.clone()));
        let key = operator_line_of(entry).ok_or("A key on the list cannot be read.")?;
        rows.push(Row::after("  Key  ", key));
    }
    rows.push(Row::own("Each of them can sign any script for any PC of this tenant."));
    if draft.keys.is_empty() {
        rows.push(Row::own("NOBODY can sign with this list. PCs in signed-script mode then run no script."));
    }
    show(screen, &rows)?;
    let question = "Type the root key's passphrase to sign this list (Enter alone: stop): ";
    let Some(root) = open_key(screen, file, question, &|| still_allowed(around))? else {
        return Err(End::Nothing);
    };
    let envelope = draft.sign(&root).map_err(|_| "The list cannot be signed as it is.")?;
    drop(root);
    let anchor =
        TrustAnchor::new(tenant_id, *file.public_key(), serial).map_err(|_| "The trust line cannot be made.")?;
    let made = KeyListFile::new(anchor, envelope).map_err(|_| "The list does not verify.")?;
    let path = list_path(folder);
    replace(&path, &made.to_text().map_err(|_| "The list cannot be written.")?)?;
    // Write trust-line.txt BEFORE any fallible post-write screen printing so a display failure
    // cannot skip writing it or falsely claim nothing was signed.
    // The line is longer than many windows are wide, and a line that a window cut in two cannot be copied whole.
    let line_path = folder.join("trust-line.txt");
    replace(&line_path, &made.anchor.to_string())?;
    after_commit(
        screen
            .print(&format!("Signed. Upload this file in the console (Scripts, Signing keys): {}", path.display()))
            .and_then(|()| screen.print(""))
            .and_then(|()| print_trust(screen, &made.anchor))
            .and_then(|()| screen.print(&format!("It is also in {}", line_path.display()))),
        || {
            format!(
                "Signed: {}. The trust line is in {}. The terminal could not show the rest.",
                path.display(),
                line_path.display()
            )
        },
    )
}

fn operator_line_of(entry: &KeyEntry) -> Option<String> {
    use ownrmm_proto::sign::KeyFamily;
    let bytes = <[u8; 32]>::try_from(ownrmm_proto::encoding::b64_decode(&entry.key, 32).ok()?).ok()?;
    PublicKey::from_bytes(KeyFamily::Operator, &bytes).ok().map(|key| operator_key_line(&key))
}

fn print_trust(screen: &mut dyn Screen, anchor: &TrustAnchor) -> Result<(), Stop> {
    screen.print("The trust line of this tenant. Each operator enters it in this tool.")?;
    screen.print("Hand it over yourself. Never take it from a server.")?;
    // On one line, however wide: it is copied, and it is ASCII that this tool made.
    screen.print(&one_line(&anchor.to_string()))?;
    Ok(())
}

/// `ownrmm-cli signing trust <folder>`: prints the trust line of the list beside the root key again.
pub fn trust(screen: &mut dyn Screen, folder: &Path) -> Result<(), End> {
    let (file, tenant_id) = root_file(folder)?;
    let text = read(&list_path(folder))?.ok_or("There is no list beside this root key yet. Sign one first.")?;
    let found = KeyListFile::parse(&text).ok().filter(|found| own_list(&file, &tenant_id, &found.envelope).is_some());
    let found = found.ok_or("The list beside this root key was not signed by it.")?;
    print_trust(screen, &found.anchor)?;
    Ok(())
}
