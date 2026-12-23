//! The signing tool: what lets an operator, and not the server, say what runs on a PC (`docs/spec/signed-intent.md`,
//! section 15; `docs/signing.md` is the guide).
//!
//! The server is assumed to be hostile. The key, the trust line and the act of signing come from whoever sits at this
//! PC. Everything else comes from the server, is untrusted text, and is shown before it is signed.
//!
//! - [`text`] makes text safe to look at, [`screen`] shows and asks, [`https`] talks to the server.
//! - [`home`] is what is kept on this PC. [`sign`] is the daily act. [`root`] is what the root key does.

mod home;
mod https;
mod root;
mod screen;
mod sign;
mod text;
mod time;

#[cfg(test)]
mod tests;

use std::ffi::OsString;
use std::path::{Path, PathBuf};
use std::process::ExitCode;

use ownrmm_db::credentials::{KEY_FILE_PARAMS, KeyFile, KeyFileKind, PASSWORD_BYTES, PasswordParams};
use ownrmm_proto::intent::{TrustAnchor, operator_key_line};
use ownrmm_proto::sign::SigningKey;

use home::{Home, KnownTenant, create, read};
use https::{Address, is_ca};
use screen::{Screen, Stop, Terminal, agrees, ask, ask_hidden, go_on, show};
use text::{Row, one_line};
use zeroize::Zeroizing;

/// What the tool takes from the system. The tests give their own.
pub struct Surroundings {
    /// The wall clock.
    pub now_ms: fn() -> u64,
    /// Bytes from the system's cryptographic random source.
    pub random32: fn() -> Option<[u8; 32]>,
    /// Whether the OwnRMM agent is installed on this PC (`SI-54`).
    pub managed: fn() -> bool,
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
}

impl Command {
    /// Reads the arguments after the program's name, or `None` when they are no command of this tool.
    pub fn read(arguments: &[&str]) -> Option<Self> {
        let folder = |text: &str| PathBuf::from(text);
        Some(match arguments {
            ["sign"] => Self::Sign,
            ["signing", "new-key"] => Self::NewKey,
            ["signing", "show-key"] => Self::ShowKey,
            ["signing", "add-tenant"] => Self::AddTenant(None),
            ["signing", "add-tenant", "--ca", file] => Self::AddTenant(Some(folder(file))),
            ["signing", "tenants"] => Self::Tenants,
            ["signing", "new-root", path] => Self::NewRoot(folder(path)),
            ["signing", "keys", path] => Self::Keys(folder(path)),
            ["signing", "trust", path] => Self::Trust(folder(path)),
            _ => return None,
        })
    }

    /// Whether it makes or uses a private key.
    const fn uses_a_key(&self) -> bool {
        matches!(self, Self::Sign | Self::NewKey | Self::NewRoot(_) | Self::Keys(_))
    }
}

/// What `sc query` ends with for a service that does not exist.
const NO_SUCH_SERVICE: i32 = 1060;

/// Whether the agent is installed here: its program or its state where an install puts them, or its service. It is a
/// sign for an honest PC. On one that a server has already misused, nothing that runs there can be believed, and an
/// install that was given another folder, another state folder and another service name at once is not found (`Q-149`).
fn agent_is_installed() -> bool {
    if !cfg!(windows) {
        return false;
    }
    let system = |name: &str| std::env::var_os(name);
    is_traced(&agents_places(system), || {
        // `sc query` ends with 0 for a service that exists, whatever its state.
        let program = system("SystemRoot").map_or_else(|| PathBuf::from(r"C:\Windows"), PathBuf::from);
        std::process::Command::new(program.join("System32").join("sc.exe"))
            .args(["query", "OwnRMMAgent"])
            .stdin(std::process::Stdio::null())
            .output()
            .ok()
            .and_then(|answer| answer.status.code())
    })
}

/// The folders that an install puts a folder of its own in: where Windows says they are, and where they usually are.
fn agents_places(system: impl Fn(&str) -> Option<OsString>) -> Vec<PathBuf> {
    let mut places = vec![PathBuf::from(r"C:\Program Files"), PathBuf::from(r"C:\ProgramData")];
    places.extend(["ProgramFiles", "ProgramW6432", "ProgramData"].into_iter().filter_map(system).map(PathBuf::from));
    places
}

/// Whether the agent left a trace. A service that cannot be asked about may be there.
fn is_traced(places: &[PathBuf], service: impl FnOnce() -> Option<i32>) -> bool {
    places.iter().any(|place| place.join("OwnRMM").exists()) || service() != Some(NO_SUCH_SERVICE)
}

/// Runs a command in the terminal this program was started in.
pub fn run(command: &Command) -> ExitCode {
    let around = Surroundings { now_ms: crate::now_ms, random32: crate::random, managed: agent_is_installed };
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
            match end {
                End::Failed => {}
                End::Nothing | End::Stopped(Stop::Left) => println!("Stopped. Nothing was signed."),
                End::Stopped(Stop::SmallWindow) => println!(
                    "This window is too small to show everything. Make it at least {} columns wide and {} lines high. \
                     Nothing was signed.",
                    screen::LEAST_COLUMNS,
                    screen::LEAST_ROWS
                ),
                End::Stopped(Stop::Terminal) => println!("The terminal did not answer. Nothing was signed."),
                End::Cannot(problem) => println!("{problem}"),
            }
            ExitCode::from(1)
        }
    }
}

fn carry_out(screen: &mut dyn Screen, around: &Surroundings, home: &Home, command: &Command) -> Result<(), End> {
    if command.uses_a_key() && (around.managed)() {
        return Err(
            "The OwnRMM agent is installed on this PC. A server that has been taken over can run its own code \
                    here, and would take your key. Use a PC that OwnRMM does not manage."
                .into(),
        );
    }
    match command {
        Command::Sign => sign::sign(screen, around, home),
        Command::NewKey => new_key(screen, around, home, KEY_FILE_PARAMS),
        Command::ShowKey => show_key(screen, home),
        Command::AddTenant(ca) => add_tenant(screen, home, ca.as_deref()),
        Command::Tenants => show_tenants(screen, home),
        Command::NewRoot(folder) => root::new_root(screen, around, folder),
        Command::Keys(folder) => root::next_list(screen, around, folder),
        Command::Trust(folder) => root::trust(screen, folder),
    }
}

/// Makes a key of this kind and seals it under a passphrase that is typed twice (`SI-43`).
fn new_key_file(
    screen: &mut dyn Screen,
    around: &Surroundings,
    kind: KeyFileKind,
    params: PasswordParams,
) -> Result<KeyFile, End> {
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

/// Asks for a key's passphrase, three times at most. `None` when nothing was typed.
fn open_key(screen: &mut dyn Screen, file: &KeyFile, question: &str) -> Result<Option<SigningKey>, End> {
    for left in (0..3).rev() {
        let passphrase = ask_hidden(screen, question)?;
        if passphrase.is_empty() {
            return Ok(None);
        }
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
    let file = new_key_file(screen, around, KeyFileKind::Operator, params)?;
    home.make()?;
    create(&path, &file.to_text())?;
    screen.print(&format!("Made your key: {}", path.display()))?;
    screen.print("Keep a copy of that file somewhere safe.")?;
    screen.print("")?;
    print_own_line(screen, &file)
}

fn print_own_line(screen: &mut dyn Screen, file: &KeyFile) -> Result<(), End> {
    screen.print("Your line, for whoever holds the tenant's root key. It is no secret.")?;
    screen.print("Hand it over yourself, or by a message from an account they trust. Not through OwnRMM.")?;
    screen.print(&operator_key_line(file.public_key()))?;
    screen.print(&format!("The console lists this key with the number {}.", file.public_key().key_id()))?;
    Ok(())
}

fn show_key(screen: &mut dyn Screen, home: &Home) -> Result<(), End> {
    let file = home.operator_key()?;
    screen.print(&format!("Your key file: {}", home.key_path().display()))?;
    print_own_line(screen, &file)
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
    show(screen, &[Row::after("Entered ", name)])?;
    screen.print("The address was not tried. The first script shows whether it is right.")?;
    Ok(())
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
