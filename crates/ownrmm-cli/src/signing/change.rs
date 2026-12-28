//! What whoever holds the root key signs to change what a PC trusts, from far away (`SI-90` to `SI-99`): a `leave`, or a
//! `replace_root`. None of it needs a network. The file of PCs comes from the server, and nothing in it is believed: it is
//! shown, and the PCs are named by whoever sits here.

use std::fs;
use std::path::{Path, PathBuf};

use ownrmm_db::credentials::KeyFile;
use ownrmm_proto::encoding::Id;
use ownrmm_proto::intent::{
    KeyList, KeyListFile, NewRoot, SIGNER_CLOCK_MS, SignedTrustChange, TRUST_CHANGES, TrustChange, TrustChangesFile,
    TrustPc, TrustPcsFile,
};
use ownrmm_proto::sign::PublicKey;

use super::home::{Problem, create, read, repeated_names, same_name};
use super::root::{list_path, own_list, root_file, still_allowed};
use super::screen::{Screen, agrees, ask, show, show_and_wait};
use super::sign::{field, line, odd_values, pcs};
use super::text::{Row, one_line};
use super::time::{date, moment};
use super::trust_pc::{VERIFIED_PCS_FILE, VerifiedPcs, pc_rows_with_status, verify_targets};
use super::{End, Surroundings, after_commit, open_key};

const DAY_MS: u64 = 24 * 60 * 60 * 1000;
/// The longest life of a trust change that the tool offers, in days (`SI-94`, item 2).
const LONGEST_DAYS: u64 = 30;
/// What it proposes for a `leave`, which is a present to whoever has the server until it ends (`Q-162`).
const LEAVE_DAYS: u64 = 7;
/// How long somebody may take from saying that the clock is right to signing. A clock that has jumped shows as more.
const READING_MS: u64 = 6 * 60 * 60 * 1000;
/// How far this PC's clock may be behind the server's before the tool says so.
const BEHIND_MS: u64 = 5 * 60 * 1000;

/// What is signed for the PCs.
enum Act {
    Leave,
    Replace { new: Box<NewRoot>, list: Box<KeyList> },
}

impl Act {
    /// What it does to one PC, in a few words.
    const fn of_change(change: &TrustChange) -> &'static str {
        if change.new_root.is_some() { "trust another root key" } else { "LEAVE signed-script mode" }
    }
}

/// `ownrmm-cli signing leave <folder>`: takes PCs out of signed-script mode.
pub fn leave(screen: &mut dyn Screen, around: &Surroundings, folder: &Path) -> Result<(), End> {
    let (file, tenant_id) = opened(screen, folder)?;
    // `SI-115`: load `<folder>/verified-pcs.json` fail-closed before showing `pcs.json`.
    let verified_pcs = VerifiedPcs::load(&folder.join(VERIFIED_PCS_FILE), Some(&tenant_id))?;
    let confirmed_ms = right_time(screen, around, WRONG_TIME)?;
    sign(screen, around, folder, (&file, &tenant_id, confirmed_ms), &Act::Leave, verified_pcs)
}

/// `ownrmm-cli signing replace-root <folder> <new folder>`: gives PCs another root key.
pub fn replace_root(screen: &mut dyn Screen, around: &Surroundings, folder: &Path, new: &Path) -> Result<(), End> {
    let (file, tenant_id) = opened(screen, folder)?;
    // `SI-115`: load `<folder>/verified-pcs.json` fail-closed before asking for the new root passphrase or `pcs.json`.
    let verified_pcs = VerifiedPcs::load(&folder.join(VERIFIED_PCS_FILE), Some(&tenant_id))?;
    let (new_file, new_tenant) = root_file(new)?;
    if new_tenant != tenant_id {
        return Err(format!("The key in {} is for another tenant, {new_tenant}.", new.display()).into());
    }
    if new_file.public_key() == file.public_key() {
        return Err("The two folders hold the same root key. Make a new one with: ownrmm-cli signing new-root".into());
    }
    let list = read(&list_path(new))?
        .and_then(|text| KeyListFile::parse(&text).ok())
        .and_then(|found| own_list(&new_file, &tenant_id, &found.envelope))
        .ok_or_else(|| {
            format!(
                "There is no list of the new root key in {}. Sign one first: ownrmm-cli signing keys <that folder>",
                new.display()
            )
        })?;
    let now_ms = right_time(screen, around, WRONG_TIME)?;
    signed_by_now(&list, now_ms)?;
    if list.expires_ms() <= now_ms {
        return Err(
            format!("The new root key's list ended on {}. Sign a new one first.", date(list.expires_ms())).into()
        );
    }
    // `SI-95`: a file that somebody put there is no key of the holder's, and a key without its passphrase is of no use.
    let question = "The passphrase of the NEW root key, to see that it can be used (Enter alone: stop): ";
    if open_key(screen, &new_file, question, &|| still_allowed(around))?.is_none() {
        return Err(End::Nothing);
    }
    let new = NewRoot { root: *new_file.public_key(), min_list_serial: list.serial() };
    sign(
        screen,
        around,
        folder,
        (&file, &tenant_id, now_ms),
        &Act::Replace { new: Box::new(new), list: Box::new(list) },
        verified_pcs,
    )
}

fn opened(screen: &mut dyn Screen, folder: &Path) -> Result<(KeyFile, Id), End> {
    let (file, tenant_id) = root_file(folder)?;
    screen.print(&format!("The root key {} for tenant {tenant_id}.", file.public_key().key_id()))?;
    Ok((file, tenant_id))
}

const WRONG_TIME: &str =
    "Set this PC's clock right first. A change that is signed with a wrong clock can be used at a wrong time.";

/// Shows this PC's time, and goes on only when somebody says that it is right (`SI-94`, item 3). `otherwise` says what to do.
pub fn right_time(screen: &mut dyn Screen, around: &Surroundings, otherwise: &str) -> Result<u64, End> {
    let now_ms = (around.now_ms)();
    screen.print(&format!("This PC's clock says {}. The tool has nothing to compare it with.", moment(now_ms)))?;
    if agrees(screen, "Is that the right time?")? { Ok(now_ms) } else { Err(otherwise.into()) }
}

/// Whether the clock still says what somebody said yes to: a time within the hours that a person may read.
pub fn still_that_time(confirmed_ms: u64, now_ms: u64) -> Result<(), End> {
    if now_ms < confirmed_ms || now_ms > confirmed_ms.saturating_add(READING_MS) {
        return Err(format!(
            "You said that it was {}, and this PC's clock now says {}. Look at the clock and start again. Nothing was signed.",
            moment(confirmed_ms),
            moment(now_ms)
        )
        .into());
    }
    Ok(())
}

/// A list beside a root key is a second witness of the time (`SI-94`, item 3).
fn signed_by_now(list: &KeyList, now_ms: u64) -> Result<(), End> {
    if list.signed_ms() > now_ms.saturating_add(SIGNER_CLOCK_MS) {
        return Err(format!(
            "A list beside a root key was signed on {}, and this PC's clock says that this has not come yet. One of the two \
             times is wrong. Set the clock right, or sign that list again.",
            moment(list.signed_ms())
        )
        .into());
    }
    Ok(())
}

/// The changes that this root key has signed before, as the folder has them (`SI-96`).
struct Earlier {
    files: Vec<(PathBuf, TrustChangesFile)>,
}

impl Earlier {
    fn read(screen: &mut dyn Screen, folder: &Path, own: &PublicKey, tenant_id: &Id) -> Result<Self, End> {
        let entries =
            fs::read_dir(folder).map_err(|error| format!("{} cannot be read: {}.", folder.display(), error.kind()))?;
        let mut paths: Vec<PathBuf> = entries
            .filter_map(|entry| Some(entry.ok()?.path()))
            .filter(|path| {
                let name = path.file_name().and_then(|name| name.to_str()).unwrap_or_default();
                name.starts_with(FILE_START) && name.ends_with(FILE_END)
            })
            .collect();
        paths.sort_unstable();
        let mut files = Vec::new();
        for path in paths {
            // What cannot be read is no file of this tool's either: a browser can have put it there.
            let text = read(&path).ok().flatten();
            let found = text.and_then(|text| TrustChangesFile::parse(&text).ok()).filter(|file| {
                file.tenant_id() == tenant_id && file.changes().iter().all(|change| change.is_signed_by(own))
            });
            match found {
                Some(file) => files.push((path, file)),
                None => {
                    let name = one_line(&path.display().to_string());
                    screen.print(&format!("{name} holds no changes that this root key signed. It is left aside."))?;
                }
            }
        }
        Ok(Self { files })
    }

    /// The serial of the next act (`SI-94`, item 1): the clock's seconds, and higher than every one before.
    fn next_serial(&self, now_ms: u64) -> Result<u64, Problem> {
        let highest = self.files.iter().max_by_key(|(_, file)| file.serial());
        let Some((path, file)) = highest else { return Ok(now_ms / 1000) };
        if file.serial() > now_ms.saturating_add(SIGNER_CLOCK_MS) / 1000 {
            return Err(format!(
                "{} was signed when this PC's clock said {}, which has not come yet. One of the two times is wrong. If the \
                 clock is right now, move that file to another folder and start again. Nothing was signed.",
                one_line(&path.display().to_string()),
                moment(file.signed_ms())
            ));
        }
        Ok(file.serial().saturating_add(1).max(now_ms / 1000))
    }

    /// The changes for this PC that are still good.
    fn good_for<'a>(&'a self, pc: &'a TrustPc, now_ms: u64) -> impl Iterator<Item = &'a TrustChange> {
        self.files
            .iter()
            .filter(move |(_, file)| file.expires_ms() > now_ms)
            .flat_map(|(_, file)| file.changes())
            .map(|signed| &signed.change)
            .filter(|change| change.target.device_key == pc.target.device_key)
    }
}

const FILE_START: &str = "trust-changes-";
const FILE_END: &str = ".json";

/// Asks for the file of PCs until there is one that can be read (`SI-91`).
fn ask_pcs(screen: &mut dyn Screen, tenant_id: &Id) -> Result<TrustPcsFile, End> {
    screen.print("The console makes a file of the PCs (Scripts, Signing keys, Change what PCs trust).")?;
    loop {
        let answer = ask(screen, "That file (Enter alone: stop): ")?;
        if answer.is_empty() {
            return Err(End::Nothing);
        }
        // A path that was dragged into the window comes with quotes.
        let text = match read(Path::new(answer.trim_matches(['"', '\'']))) {
            Ok(text) => text,
            Err(problem) => {
                screen.print(&problem)?;
                continue;
            }
        };
        match text.map(|text| TrustPcsFile::parse(&text)) {
            None => screen.print("There is no such file.")?,
            Some(Ok(file)) if file.tenant_id == *tenant_id => return Ok(file),
            Some(Ok(_)) => screen.print("That file is for another tenant than this root key.")?,
            Some(Err(_)) => screen.print("That is no file of PCs, or something in it is twice.")?,
        }
    }
}

/// Lets whoever sits here name the PCs (`SI-92`). `all` takes those without an earlier change first.
fn choose(
    screen: &mut dyn Screen,
    tenant_id: &Id,
    known: &[TrustPc],
    left_out: &[TrustPc],
    verified_pcs: &VerifiedPcs,
    earlier: &Earlier,
    now_ms: u64,
) -> Result<Vec<TrustPc>, End> {
    screen.print(&format!("Name the PCs, one at a time. At most {TRUST_CHANGES} in one go."))?;
    let mut chosen: Vec<TrustPc> = Vec::new();
    while chosen.len() < TRUST_CHANGES {
        let answer = ask(screen, "A PC's name or its identifier, or all (Enter alone: no more): ")?;
        if answer.is_empty() {
            break;
        }
        if answer.eq_ignore_ascii_case("all") {
            let mut rest: Vec<&TrustPc> = known.iter().filter(|pc| !chosen.contains(pc)).collect();
            rest.sort_by_key(|pc| earlier.good_for(pc, now_ms).next().is_some());
            let room = TRUST_CHANGES - chosen.len();
            let left = rest.len().saturating_sub(room);
            chosen.extend(rest.into_iter().take(room).cloned());
            if left > 0 {
                screen.print(&format!(
                    "{} more do not fit. When this is signed, start again with the same file, and say all once more.",
                    pcs(left)
                ))?;
            }
            break;
        }
        let is_meant =
            |pc: &&TrustPc| pc.target.device_id.as_str() == answer || same_name(&pc.target.hostname, &answer);
        // Over the whole file: the server says which root key a PC trusts, and could so hide the one that is meant.
        let found: Vec<&TrustPc> = known.iter().chain(left_out).filter(is_meant).collect();
        match found.as_slice() {
            [] => screen.print("No PC in the file has that name. Look at the list again, or make a new file.")?,
            [one] if left_out.contains(one) => {
                screen.print("That PC trusts another root key, says the server. This key can sign nothing for it.")?;
            }
            [one] if chosen.contains(one) => screen.print("That one is chosen already.")?,
            [one] => {
                chosen.push((*one).clone());
                show(screen, &[Row::after("Chosen: ", one.target.hostname.clone())])?;
            }
            several => {
                screen.print(&format!("{} have that name:", pcs(several.len())))?;
                let rows: Vec<Row> = several
                    .iter()
                    .flat_map(|pc| pc_rows_with_status(&pc.target, &pc.site, verified_pcs, tenant_id))
                    .collect();
                show(screen, &rows)?;
                screen.print(
                    "Type the identifier of the one that you mean. Do not rely on the site or the console: the site",
                )?;
                screen.print(
                    "is only the server's word. On the PC itself, ownrmm-agent trust show prints its identifier and Pin code.",
                )?;
            }
        }
    }
    Ok(chosen)
}

fn ask_days(screen: &mut dyn Screen, act: &Act) -> Result<u64, End> {
    let proposed = match act {
        Act::Leave => LEAVE_DAYS,
        Act::Replace { .. } => LONGEST_DAYS,
    };
    screen.print("A PC that is off gets the change when it comes back, if that is before the change ends.")?;
    loop {
        let question = format!("Days until it ends (Enter alone: {proposed}, at most {LONGEST_DAYS}): ");
        let answer = ask(screen, &question)?;
        if answer.is_empty() {
            return Ok(proposed);
        }
        if let Some(days) = answer.parse().ok().filter(|days| (1..=LONGEST_DAYS).contains(days)) {
            return Ok(days);
        }
    }
}

/// Everything that the two commands do alike: the PCs, what is shown, the passphrase and the file.
fn sign(
    screen: &mut dyn Screen,
    around: &Surroundings,
    folder: &Path,
    (file, tenant_id, confirmed_ms): (&KeyFile, &Id, u64),
    act: &Act,
    mut verified_pcs: VerifiedPcs,
) -> Result<(), End> {
    let own = file.public_key();
    let now_ms = (around.now_ms)();
    let earlier = Earlier::read(screen, folder, own, tenant_id)?;
    earlier.next_serial(now_ms)?;
    let newest_list = read(&list_path(folder))?
        .and_then(|text| KeyListFile::parse(&text).ok())
        .and_then(|found| own_list(file, tenant_id, &found.envelope));
    if let Some(list) = &newest_list {
        signed_by_now(list, now_ms)?;
    }

    let offered = ask_pcs(screen, tenant_id)?;
    let mut warnings = Vec::new();
    if now_ms.saturating_add(BEHIND_MS) < offered.made_ms {
        warnings.push(format!(
            "The server's clock said {} when it made the file of PCs, which is later than this PC's clock says now.",
            moment(offered.made_ms)
        ));
    }
    let (known, left_out): (Vec<TrustPc>, Vec<TrustPc>) =
        offered.pcs.into_iter().partition(|pc| pc.root_key_id == own.key_id());
    let mut rows =
        vec![Row::own(""), Row::own("What the server says. Each PC checks its own name, key and identifier:")];
    rows.push(Row::own(format!("{} trust this root key.", pcs(known.len()))));
    rows.extend(known.iter().flat_map(|pc| pc_rows_with_status(&pc.target, &pc.site, &verified_pcs, tenant_id)));
    if !left_out.is_empty() {
        rows.push(Row::own(format!("Left out, because they trust another root key: {}.", pcs(left_out.len()))));
        rows.extend(left_out.iter().flat_map(|pc| pc_rows_with_status(&pc.target, &pc.site, &verified_pcs, tenant_id)));
    }
    show(screen, &rows)?;
    if known.is_empty() {
        return Err("No PC in this file trusts this root key. Nothing was signed.".into());
    }

    let chosen = choose(screen, tenant_id, &known, &left_out, &verified_pcs, &earlier, now_ms)?;
    if chosen.is_empty() {
        return Err(End::Nothing);
    }
    let days = ask_days(screen, act)?;

    // The time of the signature is that of now, and not of when somebody began to read.
    let now_ms = (around.now_ms)();
    still_that_time(confirmed_ms, now_ms)?;
    let serial = earlier.next_serial(now_ms)?;
    let expires_ms = now_ms.saturating_add(days * DAY_MS);
    warnings.extend(warn_of_names(&chosen, known.iter().chain(&left_out)));
    let before = warn_of_earlier(&chosen, &earlier, now_ms);
    let mut rows = document(tenant_id, own, act, &chosen, &verified_pcs, (now_ms, expires_ms));
    rows.extend(before.iter().flat_map(|text| [Row::own(""), Row::after("! ", text.clone())]));
    show_and_wait(screen, &rows)?;
    // `SI-115`: verify every chosen target against `<folder>/verified-pcs.json` before asking for the passphrase.
    let chosen_targets: Vec<(&ownrmm_proto::intent::Target, &str)> =
        chosen.iter().map(|pc| (&pc.target, pc.site.as_str())).collect();
    verify_targets(
        screen,
        around,
        &mut verified_pcs,
        folder,
        &folder.join(VERIFIED_PCS_FILE),
        Some(tenant_id),
        tenant_id,
        &chosen_targets,
    )?;
    show(screen, &summary(act, chosen.len(), expires_ms, &warnings, before.len()))?;

    let question = match act {
        Act::Leave => "Type the root key's passphrase to let these PCs LEAVE signed-script mode (Enter alone: stop): ",
        Act::Replace { .. } => "Type the OLD root key's passphrase to sign this (Enter alone: stop): ",
    };
    let Some(root) = open_key(screen, file, question, &|| still_allowed(around))? else {
        return Err(End::Nothing);
    };
    let new_root = match act {
        Act::Leave => None,
        Act::Replace { new, .. } => Some(NewRoot::clone(new)),
    };
    let signed = chosen.iter().map(|pc| {
        let change = TrustChange {
            tenant_id: tenant_id.clone(),
            target: pc.target.clone(),
            serial,
            signed_ms: now_ms,
            expires_ms,
            new_root: new_root.clone(),
        };
        change.sign(&root).ok().and_then(|envelope| SignedTrustChange::read(envelope).ok())
    });
    let signed: Option<Vec<SignedTrustChange>> = signed.collect();
    drop(root);
    let text = signed
        .and_then(|signed| TrustChangesFile::new(signed).ok())
        .and_then(|made| made.to_text().ok())
        .ok_or("This does not fit in one file. Choose fewer PCs.")?;
    let path = folder.join(format!("{FILE_START}{serial}{FILE_END}"));
    create(&path, &text)?;
    after_commit(
        screen
            .print(&format!(
                "Signed. Upload this file in the console, where the file of PCs came from: {}",
                path.display()
            ))
            .and_then(|()| {
                screen.print("Whatever the server answers, it then has these changes and can use them until they end.")
            })
            .and_then(|()| {
                screen.print(
                    "Keep the file in this folder: the tool remembers by it what was signed. If you do not upload it, delete it.",
                )
            }),
        || format!("Signed: {}. The terminal could not show the rest.", path.display()),
    )
}

/// Everything that is signed (`SI-93`).
fn document(
    tenant_id: &Id,
    own: &PublicKey,
    act: &Act,
    chosen: &[TrustPc],
    verified_pcs: &VerifiedPcs,
    (now_ms, expires_ms): (u64, u64),
) -> Vec<Row> {
    let count = pcs(chosen.len()).to_uppercase();
    let title = match act {
        Act::Leave => format!("{count} LEAVE SIGNED-SCRIPT MODE"),
        Act::Replace { .. } => format!("A NEW ROOT KEY FOR {count}"),
    };
    let mut rows = vec![Row::own(""), line(), Row::own(title), line()];
    rows.push(field("Tenant", tenant_id.to_string()));
    rows.push(field("Signed by", format!("the root key {}, which these PCs trust now", own.key_id())));
    match act {
        Act::Leave => {
            rows.push(field("What happens", "each PC runs whatever its server sends, signed or not".to_owned()));
        }
        Act::Replace { new, list } => {
            rows.push(field("New root key", new.root.key_id()));
            rows.push(field("Its list", format!("number {}, ends on {}", list.serial(), date(list.expires_ms()))));
            for (key, name) in list.signers() {
                rows.push(Row::after("  may sign      ", format!("{name} (key {})", key.key_id())));
            }
        }
    }
    rows.push(field("Signed on", moment(now_ms)));
    rows.push(field("Good until", moment(expires_ms)));
    rows.push(Row::own(""));
    rows.push(Row::own("The PCs. Names and sites are what the server says. A PC with another name, key or identifier"));
    rows.push(Row::own("refuses."));
    rows.extend(chosen.iter().flat_map(|pc| pc_rows_with_status(&pc.target, &pc.site, verified_pcs, tenant_id)));
    rows
}

/// How many names that occur more than once are said one by one.
const NAMES_SAID: usize = 3;

/// What there is to say of the names: those that another PC of the whole file has too, and what is odd in them.
fn warn_of_names<'a>(chosen: &[TrustPc], all: impl Iterator<Item = &'a TrustPc>) -> Vec<String> {
    let mut twice = repeated_names(all.map(|pc| &pc.target));
    twice.retain(|name| chosen.iter().any(|pc| same_name(&pc.target.hostname, name)));
    let mut warnings: Vec<String> = if twice.len() > NAMES_SAID {
        vec![format!("{} of these names stand for more than one PC. Compare the identifiers.", twice.len())]
    } else {
        let one = |name: &String| format!("More than one PC has the name {}. Compare the identifiers.", one_line(name));
        twice.iter().map(one).collect()
    };
    warnings.extend(odd_values(&[
        ("of the PCs' names", chosen.iter().map(|pc| &pc.target.hostname).collect()),
        ("of the sites' names", chosen.iter().map(|pc| &pc.site).collect()),
    ]));
    warnings
}

/// `SI-96`, item 2: a line for each earlier change that is still good for a PC that was chosen.
fn warn_of_earlier(chosen: &[TrustPc], earlier: &Earlier, now_ms: u64) -> Vec<String> {
    let mut warnings = Vec::new();
    for pc in chosen {
        for change in earlier.good_for(pc, now_ms) {
            warnings.push(format!(
                "{}: on {} you signed that it should {}. That is good until {}.",
                one_line(&pc.target.hostname),
                date(change.signed_ms),
                Act::of_change(change),
                moment(change.expires_ms)
            ));
        }
    }
    warnings
}

/// The last thing before the passphrase (`SI-93`).
fn summary(act: &Act, count: usize, expires_ms: u64, warnings: &[String], earlier: usize) -> Vec<Row> {
    // The warnings first: whatever their number, what is signed and what comes of it stand right above the passphrase.
    let mut rows = vec![Row::own(""), line()];
    rows.extend(warnings.iter().map(|text| Row::after("! ", text.clone())));
    let says: Vec<String> = match act {
        Act::Leave => vec![
            format!("{} LEAVE signed-script mode.", pcs(count)),
            "From then on whoever controls the server can run ANYTHING on them, as SYSTEM, without a signature."
                .to_owned(),
            format!(
                "Whoever controls the server can also keep this until {} and use it when they like. Nothing takes it back \
                 before that, but a later change that the PC has carried out, or a new record on the PC itself.",
                moment(expires_ms)
            ),
            "Sign it only while you trust the server.".to_owned(),
        ],
        Act::Replace { new, list } => {
            let mut says = vec![
                format!("{} will trust the root key {} and nothing of the old one.", pcs(count), new.root.key_id()),
                "Each of them runs no script until it has the new key's list. Upload that list first.".to_owned(),
                format!("It is good until {}. Keep the old root key until every PC has changed.", moment(expires_ms)),
            ];
            if list.signers().next().is_none() {
                says.push("! NOBODY is on the new key's list. These PCs then run no script at all.".to_owned());
            }
            says
        }
    };
    if earlier > 0 {
        rows.push(Row::after(
            "! ",
            format!(
                "{} still good. Until a PC has carried one out, the server can choose which of them it gets.",
                if earlier == 1 {
                    "1 earlier change for these PCs is".to_owned()
                } else {
                    format!("{earlier} earlier changes for these PCs are")
                }
            ),
        ));
    }
    rows.extend(says.into_iter().map(|text| Row::after("", text)));
    rows.push(line());
    rows
}
