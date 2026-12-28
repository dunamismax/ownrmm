//! The signing tool: what lets an operator, and not the server, say what runs on a PC (`docs/spec/signed-intent.md`,
//! section 15; `docs/signing.md` is the guide).
//!
//! The server is assumed to be hostile. The key, the trust line and the act of signing come from whoever sits at this
//! PC. Everything else comes from the server, is untrusted text, and is shown before it is signed.
//!
//! - [`text`] makes text safe to look at, [`screen`] shows and asks, [`https`] talks to the server.
//! - [`here`] says whether a private key may be used on this PC at all.
//! - [`home`] is what is kept on this PC. [`sign`] is the daily act, and [`rule`] what it shows of a
//!   rule. [`take_back`] takes back what was signed. [`root`] is what the root key does, and [`change`] how it changes
//!   what a PC trusts.
//! - [`release`] is apart from all of that: the owner's release key, which signs new versions of the agent and the list of
//!   its files. It needs no network and no server.

mod change;
mod here;
mod home;
mod https;
mod protection;
mod release;
mod root;
mod rule;
mod screen;
mod sign;
mod take_back;
mod text;
mod time;
mod trust_pc;

#[cfg(test)]
mod tests;

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ownrmm_db::credentials::{KEY_FILE_PARAMS, KeyFile, KeyFileKind, PASSWORD_BYTES, PasswordParams};
use ownrmm_proto::intent::{TrustAnchor, operator_key_line};
use ownrmm_proto::sign::SigningKey;

use here::{Here, KeyUse, may_use};
use home::{Home, KnownTenant, create, read};
use https::{Address, is_ca};
use screen::{Screen, Stop, Terminal, agrees, ask, ask_hidden, go_on, show};
use text::{Row, one_line};
use trust_pc::{TrustPcAction, TrustPcCommand};
use zeroize::Zeroizing;

/// What the tool takes from the system. The tests give their own.
pub struct Surroundings {
    /// The wall clock.
    pub now_ms: fn() -> u64,
    /// Bytes from the system's cryptographic random source.
    pub random32: fn() -> Option<[u8; 32]>,
    /// What is found on this PC (`SI-54`, `SI-74`).
    pub here: fn() -> Here,
}

impl Surroundings {
    /// Looks at this PC now, and refuses the use of a private key unless it is a place for one (`SI-74`, item 4).
    fn allow(&self, home: &Home, wanted: KeyUse) -> Result<(), End> {
        may_use(&(self.here)(), wanted, || Ok(home.tenants()?))
    }
}

/// How a command ended when it did not do what it was asked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum End {
    /// It was stopped at the keyboard, or by the terminal.
    Stopped(Stop),
    /// Whoever sits there chose to do nothing.
    Nothing,
    /// It failed, and has said why already.
    Failed,
    /// It cannot be done, in the tool's own words.
    Cannot(String),
    /// The write or network hand-in already happened, but the terminal could not show the rest (`SI-50`, `SI-110`).
    AfterCommit(String),
}

/// Runs post-commit display calls without letting a terminal or window-size [`Stop`] escape into [`End::Stopped`],
/// which would contradict the completed action by printing `"Nothing was signed."`.
pub(super) fn after_commit(result: Result<(), Stop>, fallback: impl FnOnce() -> String) -> Result<(), End> {
    match result {
        Ok(()) => Ok(()),
        Err(_) => Err(End::AfterCommit(fallback())),
    }
}

/// The final line printed after the terminal is restored, if any.
pub(super) fn final_line(end: &End) -> Option<String> {
    match end {
        End::Failed => None,
        End::Nothing | End::Stopped(Stop::Left) => Some("Stopped. Nothing was signed.".to_owned()),
        End::Stopped(Stop::SmallWindow) => Some(format!(
            "This window is too small to show everything. Make it at least {} columns wide and {} lines high. \
             Nothing was signed.",
            screen::LEAST_COLUMNS,
            screen::LEAST_ROWS
        )),
        End::Stopped(Stop::Terminal) => Some("The terminal did not answer. Nothing was signed.".to_owned()),
        End::Cannot(problem) | End::AfterCommit(problem) => Some(problem.clone()),
    }
}

impl From<Stop> for End {
    fn from(stop: Stop) -> Self {
        Self::Stopped(stop)
    }
}

impl From<String> for End {
    fn from(problem: String) -> Self {
        Self::Cannot(problem)
    }
}

impl From<&str> for End {
    fn from(problem: &str) -> Self {
        Self::Cannot(problem.to_owned())
    }
}

/// The commands, as they were typed.
pub enum Command {
    /// `sign`
    Sign,
    /// `signing new-key`
    NewKey,
    /// `signing take-back [<file of statements>]`
    TakeBack(Option<PathBuf>),
    /// `signing exceptions [<file>]` (`SI-118`)
    Exceptions(Option<PathBuf>),
    /// `signing pc-exception [<file>]` (`SI-119`)
    PcException(Option<PathBuf>),
    /// `signing remove-agent [<file>]` (`SI-120`)
    RemoveAgent(Option<PathBuf>),
    /// `signing show-key`
    ShowKey,
    /// `signing add-tenant [--ca <file>]`
    AddTenant(Option<PathBuf>),
    /// `signing tenants`
    Tenants,
    /// `signing new-root <folder>`
    NewRoot(PathBuf),
    /// `signing keys <folder>`
    Keys(PathBuf),
    /// `signing trust <folder>`
    Trust(PathBuf),
    /// `signing leave <folder>`
    Leave(PathBuf),
    /// `signing replace-root <folder> <new folder>`
    ReplaceRoot(PathBuf, PathBuf),
    /// `signing trust-pc [list|remove|import <file>] [--root <folder>]`
    TrustPc(TrustPcCommand),
    /// `release new-key <folder>`
    NewReleaseKey(PathBuf),
    /// `release show-key <folder>`
    ShowReleaseKey(PathBuf),
    /// `release check-key <folder>`
    CheckReleaseKey(PathBuf),
    /// `release sign <folder> <file>`
    SignRelease(PathBuf, PathBuf),
    /// `release sign-files <folder> <file>...`
    SignReleaseFiles(PathBuf, Vec<PathBuf>),
}

impl Command {
    /// Reads the arguments after the program's name, or `None` when they are no command of this tool.
    pub fn read(arguments: &[&str]) -> Option<Self> {
        let folder = |text: &str| PathBuf::from(text);
        Some(match arguments {
            ["sign"] => Self::Sign,
            ["signing", "new-key"] => Self::NewKey,
            ["signing", "take-back"] => Self::TakeBack(None),
            ["signing", "take-back", file] => Self::TakeBack(Some(folder(file))),
            ["signing", "exceptions"] => Self::Exceptions(None),
            ["signing", "exceptions", file] => Self::Exceptions(Some(folder(file))),
            ["signing", "pc-exception"] => Self::PcException(None),
            ["signing", "pc-exception", file] => Self::PcException(Some(folder(file))),
            ["signing", "remove-agent"] => Self::RemoveAgent(None),
            ["signing", "remove-agent", file] => Self::RemoveAgent(Some(folder(file))),
            ["signing", "show-key"] => Self::ShowKey,
            ["signing", "add-tenant"] => Self::AddTenant(None),
            ["signing", "add-tenant", "--ca", file] => Self::AddTenant(Some(folder(file))),
            ["signing", "tenants"] => Self::Tenants,
            ["signing", "new-root", path] => Self::NewRoot(folder(path)),
            ["signing", "keys", path] => Self::Keys(folder(path)),
            ["signing", "trust", path] => Self::Trust(folder(path)),
            ["signing", "leave", path] => Self::Leave(folder(path)),
            ["signing", "replace-root", path, new] => Self::ReplaceRoot(folder(path), folder(new)),
            ["signing", "trust-pc", rest @ ..] => Self::TrustPc(parse_trust_pc(rest)?),
            ["release", "new-key", path] => Self::NewReleaseKey(folder(path)),
            ["release", "show-key", path] => Self::ShowReleaseKey(folder(path)),
            ["release", "check-key", path] => Self::CheckReleaseKey(folder(path)),
            ["release", "sign-files", path, files @ ..] if !files.is_empty() => {
                Self::SignReleaseFiles(folder(path), files.iter().map(|file| folder(file)).collect())
            }
            ["release", "sign", path, file] => Self::SignRelease(folder(path), folder(file)),
            _ => return None,
        })
    }

    /// The private key that it makes or uses, if it does.
    const fn key_use(&self) -> Option<KeyUse> {
        match self {
            Self::Sign
            | Self::NewKey
            | Self::TakeBack(_)
            | Self::Exceptions(_)
            | Self::PcException(_)
            | Self::RemoveAgent(_) => Some(KeyUse::Operator),
            Self::NewRoot(_) | Self::Keys(_) | Self::Leave(_) | Self::ReplaceRoot(..) => Some(KeyUse::Root),
            Self::NewReleaseKey(_) | Self::CheckReleaseKey(_) | Self::SignRelease(..) | Self::SignReleaseFiles(..) => {
                Some(KeyUse::Release)
            }
            Self::ShowKey
            | Self::AddTenant(_)
            | Self::Tenants
            | Self::Trust(_)
            | Self::TrustPc(_)
            | Self::ShowReleaseKey(_) => None,
        }
    }
}

fn parse_trust_pc(arguments: &[&str]) -> Option<TrustPcCommand> {
    let mut root: Option<PathBuf> = None;
    let mut rest: Vec<&str> = Vec::new();
    let mut index = 0;
    while index < arguments.len() {
        if arguments[index] == "--root" {
            if root.is_some() {
                return None;
            }
            let folder = *arguments.get(index + 1)?;
            if folder.is_empty() {
                return None;
            }
            root = Some(PathBuf::from(folder));
            index += 2;
        } else {
            rest.push(arguments[index]);
            index += 1;
        }
    }
    let action = match rest.as_slice() {
        [] => TrustPcAction::Add,
        ["list"] => TrustPcAction::List,
        ["remove"] => TrustPcAction::Remove,
        ["import", file] if !file.is_empty() => TrustPcAction::Import(PathBuf::from(*file)),
        _ => return None,
    };
    Some(TrustPcCommand { root, action })
}

/// Runs a command in the terminal this program was started in.
pub fn run(command: &Command) -> ExitCode {
    let around = Surroundings { now_ms: crate::now_ms, random32: crate::random, here: here::look };
    let Some(home) = Home::of_account() else {
        eprintln!("ownrmm-cli: this account has no folder of its own to keep a key in");
        return ExitCode::from(2);
    };
    let Some(mut terminal) = Terminal::new() else {
        // `SI-50`, item 1: a tool whose answers come from a file would sign whatever arrives.
        eprintln!("ownrmm-cli: run this in a terminal window, with nothing redirected");
        return ExitCode::from(2);
    };
    let end = carry_out(&mut terminal, &around, &home, command);
    // The terminal is itself again before the last words.
    drop(terminal);
    match end {
        Ok(()) => ExitCode::SUCCESS,
        Err(end) => {
            if let Some(line) = final_line(&end) {
                println!("{line}");
            }
            ExitCode::from(1)
        }
    }
}

fn carry_out(screen: &mut dyn Screen, around: &Surroundings, home: &Home, command: &Command) -> Result<(), End> {
    if let Some(wanted) = command.key_use() {
        around.allow(home, wanted)?;
    }
    match command {
        Command::Sign => sign::sign(screen, around, home),
        Command::NewKey => new_key(screen, around, home, KEY_FILE_PARAMS),
        Command::TakeBack(file) => take_back::take_back(screen, around, home, file.as_deref()),
        Command::Exceptions(file) => protection::exceptions(screen, around, home, file.as_deref()),
        Command::PcException(file) => protection::pc_exception(screen, around, home, file.as_deref()),
        Command::RemoveAgent(file) => protection::remove_agent(screen, around, home, file.as_deref()),
        Command::ShowKey => show_key(screen, home),
        Command::AddTenant(ca) => add_tenant(screen, home, ca.as_deref()),
        Command::Tenants => show_tenants(screen, home),
        Command::NewRoot(folder) => root::new_root(screen, around, folder),
        Command::Keys(folder) => root::next_list(screen, around, folder),
        Command::Trust(folder) => root::trust(screen, folder),
        Command::Leave(folder) => change::leave(screen, around, folder),
        Command::ReplaceRoot(folder, new) => change::replace_root(screen, around, folder, new),
        Command::TrustPc(command) => trust_pc::run(screen, around, home, command),
        Command::NewReleaseKey(folder) => release::new_key(screen, around, folder, KEY_FILE_PARAMS),
        Command::ShowReleaseKey(folder) => release::show_key(screen, folder),
        Command::CheckReleaseKey(folder) => release::check_key(screen, around, folder),
        Command::SignRelease(folder, file) => release::sign(screen, around, folder, file),
        Command::SignReleaseFiles(folder, files) => release::sign_files(screen, around, folder, files),
    }
}

/// Makes a key of this kind and seals it under a passphrase that is typed twice (`SI-43`).
///
/// `still` is asked before the passphrase is, and before the key is made: the PC may have changed meanwhile.
fn new_key_file(
    screen: &mut dyn Screen,
    around: &Surroundings,
    kind: KeyFileKind,
    params: PasswordParams,
    still: &dyn Fn() -> Result<(), End>,
) -> Result<KeyFile, End> {
    still()?;
    screen.print("Choose a passphrase of at least 12 characters. Four or five random words are good.")?;
    screen.print("It cannot be reset. Without it the key is worth nothing.")?;
    let passphrase = loop {
        let passphrase = ask_hidden(screen, "Passphrase: ")?;
        if !PASSWORD_BYTES.contains(&passphrase.len()) {
            screen.print("It needs 12 to 128 characters.")?;
        } else if ask_hidden(screen, "The same once more: ")? == passphrase {
            break passphrase;
        } else {
            screen.print("The two are not the same.")?;
        }
    };
    still()?;
    let random = || (around.random32)().ok_or("The system gave no random bytes.");
    let seed = Zeroizing::new(random()?);
    let (mut salt, mut nonce) = ([0_u8; 16], [0_u8; 24]);
    salt.copy_from_slice(&random()?[..16]);
    nonce.copy_from_slice(&random()?[..24]);
    let file = KeyFile::seal(kind, &seed, passphrase.as_bytes(), salt, nonce, params)
        .map_err(|_| "The key cannot be sealed. This PC may be short of memory.")?;
    go_on(screen)?;
    Ok(file)
}

/// Asks for a key's passphrase, three times at most. `None` when nothing was typed. `still` is asked before the passphrase
/// is, and before the key is opened with it (`SI-74`, item 4).
fn open_key(
    screen: &mut dyn Screen,
    file: &KeyFile,
    question: &str,
    still: &dyn Fn() -> Result<(), End>,
) -> Result<Option<SigningKey>, End> {
    for left in (0..3).rev() {
        still()?;
        let passphrase = ask_hidden(screen, question)?;
        if passphrase.is_empty() {
            return Ok(None);
        }
        still()?;
        if let Ok(key) = file.open(passphrase.as_bytes()) {
            go_on(screen)?;
            return Ok(Some(key));
        }
        if left > 0 {
            screen.print("That is not the passphrase of this key.")?;
        }
    }
    Err("That is not the passphrase of this key. Nothing was signed.".into())
}

fn new_key(screen: &mut dyn Screen, around: &Surroundings, home: &Home, params: PasswordParams) -> Result<(), End> {
    let path = home.key_path();
    if read(&path)?.is_some() {
        return Err(
            format!("There is a key already: {}. Move it away first if you want a new one.", path.display()).into()
        );
    }
    let still = || around.allow(home, KeyUse::Operator);
    let file = new_key_file(screen, around, KeyFileKind::Operator, params, &still)?;
    home.make()?;
    create(&path, &file.to_text())?;
    // Seed an empty signing history if none exists yet so a fresh profile is distinct from a missing record (`SI-49.5`).
    if let Err(problem) = home.init_record() {
        let _ = screen.print(&format!("Note: this tool could not start its signing record. {problem}"));
    }
    after_commit(
        screen
            .print(&format!("Made your key: {}", path.display()))
            .and_then(|()| screen.print("Keep a copy of that file somewhere safe."))
            .and_then(|()| screen.print(""))
            .and_then(|()| print_own_line(screen, &file)),
        || format!("Made your key: {}. The terminal could not show the rest.", path.display()),
    )
}

fn print_own_line(screen: &mut dyn Screen, file: &KeyFile) -> Result<(), Stop> {
    screen.print("Your line, for whoever holds the tenant's root key. It is no secret.")?;
    screen.print("Hand it over yourself, or by a message from an account they trust. Not through OwnRMM.")?;
    screen.print(&operator_key_line(file.public_key()))?;
    screen.print(&format!("The console lists this key with the number {}.", file.public_key().key_id()))?;
    Ok(())
}

fn show_key(screen: &mut dyn Screen, home: &Home) -> Result<(), End> {
    let file = home.operator_key()?;
    screen.print(&format!("Your key file: {}", home.key_path().display()))?;
    print_own_line(screen, &file)?;
    Ok(())
}

/// Enters a tenant: the operator's own name for it, the server's address and the trust line (`SI-44`).
fn add_tenant(screen: &mut dyn Screen, home: &Home, ca: Option<&Path>) -> Result<(), End> {
    let ca = match ca {
        None => None,
        Some(path) => {
            let text = read(path)?.ok_or_else(|| format!("{} is not there.", path.display()))?;
            if !is_ca(&text) {
                return Err(
                    format!("{} holds no certificate that can be read. It has to be PEM.", path.display()).into()
                );
            }
            Some(text)
        }
    };
    let mut tenants = home.tenants()?;
    let trust = loop {
        let line = ask(screen, "The trust line, from whoever holds the root key (ownrmm-trust-v1...): ")?;
        match TrustAnchor::parse(&line) {
            Ok(anchor) => break anchor,
            Err(_) => screen.print("That is no trust line, or a character of it is wrong.")?,
        }
    };
    let name = loop {
        let name = ask(screen, "What you want to call this tenant: ")?;
        if (1..=128).contains(&name.len()) {
            break name;
        }
    };
    let server = loop {
        match Address::parse(&ask(screen, "The console's address, like https://rmm.example.org: ")?) {
            Some(address) => break address.to_string(),
            None => screen.print("That is no such address. It starts with https:// and has nothing after the name.")?,
        }
    };
    if tenants.iter().any(|tenant| {
        tenant.name == name && tenant.anchor().is_some_and(|anchor| anchor.tenant_id() != trust.tenant_id())
    }) {
        return Err("Another tenant has that name here. Choose one that tells them apart.".into());
    }
    let same =
        tenants.iter().position(|tenant| tenant.anchor().is_some_and(|anchor| anchor.tenant_id() == trust.tenant_id()));
    if let Some(index) = same {
        let old = tenants.remove(index);
        let other_root = old.anchor().is_some_and(|anchor| anchor.root() != trust.root());
        show(screen, &[Row::after("This tenant is here already, as ", old.name)])?;
        if other_root {
            screen.print(
                "Its root key is ANOTHER ONE than before. Ask whoever holds it, in person, whether that is right.",
            )?;
        }
        if !agrees(screen, "Put the new entry in its place?")? {
            return Err(End::Nothing);
        }
    }
    tenants.push(KnownTenant { name: name.clone(), server, trust: trust.to_string(), ca });
    home.store_tenants(tenants)?;
    after_commit(
        show(screen, &[Row::after("Entered ", name.clone())])
            .and_then(|()| screen.print("The address was not tried. The first script shows whether it is right.")),
        || format!("Entered {}. The terminal could not show the rest.", one_line(&name)),
    )
}

fn show_tenants(screen: &mut dyn Screen, home: &Home) -> Result<(), End> {
    let tenants = home.tenants()?;
    if tenants.is_empty() {
        screen.print("No tenant is entered yet.")?;
    }
    for tenant in tenants {
        show(screen, &[Row::after("Tenant ", tenant.name), Row::after("Server ", tenant.server)])?;
        screen.print(&one_line(&tenant.trust))?;
    }
    Ok(())
}
