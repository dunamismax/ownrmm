//! What the Windows Installer package's actions decide and change (`P4.4b1`, `PK-6` to `PK-22`).
//!
//! The package runs this program as `LocalSystem`, so every option, file and folder it is given counts as hostile. This
//! part has no `unsafe` and no Windows call: it reads the options, reads the input, decides, and changes the state
//! folder through [`Storage`]. `os/windows/msi.rs` does the rest. No message here repeats what it was given.

use std::fmt;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{Storage, StorageError};
use ownrmm_agent_core::store::{IDENTITY_CACHE_PATH, IdentityState, read_identity_state, write_atomic};
use ownrmm_agent_core::tls::TlsPinSet;
use ownrmm_agent_core::transport::{AgentOrigin, HttpProxy};
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::enroll::EnrollmentToken;

use super::config::{MAX_CONFIG_BYTES, ServiceConfig};
use super::service_path::validate_windows_local_path;

/// The one-time input's fixed place inside the state folder (`PK-7`, Q-146).
pub const ENROLL_INPUT_FILE_NAME: &str = "enroll.input";
/// The largest input that is read (`PK-7`).
pub const MAX_ENROLL_INPUT_BYTES: usize = 1_024;
/// The service's own protected copy of the token (`PR-133`, `TM-39`).
pub const ENROLL_TOKEN_FILE_NAME: &str = "enroll.token";
/// The service's configuration.
pub const CONFIG_FILE_NAME: &str = "config.json";
/// There while a removal is past the point of no return: the identity beside it is finished (`PK-19`).
pub const REMOVAL_MARK: &str = "removal.pending";
/// Proves that the state folder is ours (`PK-9`). `os/windows/own_folder.rs` writes and reads it.
pub const PROOF_FILE_NAME: &str = "folder.id";
/// Holds the copy of the program that finishes a removal, inside the program's own folder (`PK-19`). A standard user may
/// make folders in `C:\ProgramData`, and what is run from here runs as `LocalSystem`.
pub const REMOVAL_DIR: &str = "removal";

const UNDO_DIR: &str = "setup-undo";
const UNDO_CONFIG: &str = "setup-undo/config.json";
const UNDO_TOKEN: &str = "setup-undo/enroll.token";
/// Written last, so that a folder without it says that nothing has been changed yet.
const UNDO_RECORD: &str = "setup-undo/record";
const MAX_TOKEN_BYTES: usize = 1_024;

const TOKEN_LINE: &str = "ownrmm-enroll-v1.";
const TRUST_LINE: &str = "ownrmm-trust-v1.";

/// Why an action of the package stopped, or what it has to warn about (`PK-23`).
///
/// The number is the event's in the Application log and the program's exit code.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// An option is unknown, missing, out of place or given twice, or the caller is not `LocalSystem`.
    Arguments = 110,
    /// The program that runs is not the one the package carries.
    WrongProgram = 111,
    /// The state folder was made, or can be changed, by somebody other than `SYSTEM` and Administrators.
    FolderNotProtected = 112,
    /// A first enrollment needs a token and there is none.
    InputMissing = 113,
    /// The input can be read or changed by somebody else, or is in a place where that could happen.
    InputNotProtected = 114,
    /// The input is not what `PK-7` describes.
    InputInvalid = 115,
    /// The input asks for signed-script mode, which this version cannot hold yet.
    TrustNotSupported = 116,
    /// No server was named and none is configured.
    ServerMissing = 117,
    /// The server, the proxy or the pins are not well formed, or the configuration on the disk is not.
    SettingsInvalid = 118,
    /// This PC is enrolled with another server.
    OtherServer = 119,
    /// The state folder could not be read or written.
    Storage = 120,
    /// The service is not registered as it has to be.
    Service = 121,
    /// The service was started and did not keep running.
    NotStarting = 122,
    /// The input was used and could not be erased.
    InputNotErased = 130,
    /// The agent was removed and something of it is left.
    RemovalIncomplete = 131,
}

impl Refusal {
    /// All of them.
    const ALL: [Self; 15] = [
        Self::Arguments,
        Self::WrongProgram,
        Self::FolderNotProtected,
        Self::InputMissing,
        Self::InputNotProtected,
        Self::InputInvalid,
        Self::TrustNotSupported,
        Self::ServerMissing,
        Self::SettingsInvalid,
        Self::OtherServer,
        Self::Storage,
        Self::Service,
        Self::NotStarting,
        Self::InputNotErased,
        Self::RemovalIncomplete,
    ];

    /// The event number and exit code.
    #[must_use]
    pub const fn code(self) -> u8 {
        self as u8
    }
}

impl fmt::Display for Refusal {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Arguments => {
                "Setup was started with options it does not take. Install, repair or remove the agent with msiexec."
            }
            Self::WrongProgram => {
                "The program on the disk is not the one in the package, so nothing was changed. Another program may be holding ownrmm-agent.exe open. Close it, or restart the PC, and install again."
            }
            Self::FolderNotProtected => {
                r"C:\ProgramData\OwnRMM was not made by OwnRMM, or somebody other than SYSTEM and Administrators can change it. Such a folder is not used, whoever owns it. Remove the agent if it is installed (msiexec /x), check what is in the folder, delete it, and install again."
            }
            Self::InputMissing => {
                r"This PC is not enrolled and there is no enrollment token. Write one to C:\ProgramData\OwnRMM\enroll.input, or name another file with ENROLLFILE, and install again."
            }
            Self::InputNotProtected => {
                "The enrollment input can be read or changed by others, or is not on the Windows drive. Only SYSTEM and Administrators may be on its access list, with nothing inherited. Treat its token as known: revoke it and write a new one."
            }
            Self::InputInvalid => {
                "The enrollment input is not valid. It holds one line with the enrollment token and nothing else."
            }
            Self::TrustNotSupported => {
                "The enrollment input asks for signed-script mode, which this version of the agent does not have. Nothing was installed."
            }
            Self::ServerMissing => {
                "No server was named and none is configured. Install with SERVERHOST set to the server's agent host name. If Windows lists the agent already, remove it first (msiexec /x), because a repair takes no settings."
            }
            Self::SettingsInvalid => {
                "SERVERHOST, SERVERPROXY, SERVERPINS or the configuration on this PC is not valid. SERVERHOST is a host name in lower case, without https:// and without a port."
            }
            Self::OtherServer => {
                r"This PC is enrolled with another server. Remove the agent first (msiexec /x), then install it for the new server with a new token. If no agent is installed, delete C:\ProgramData\OwnRMM instead."
            }
            Self::Storage => {
                r"Setup could not read, write or clear C:\ProgramData\OwnRMM. Another program may have a file in it open, or the disk is full. Install again. If that does not help, remove the agent (msiexec /x), check what is left in the folder, and delete it."
            }
            Self::Service => {
                "The OwnRMMAgent service is not registered as it has to be. Remove the agent and install it again."
            }
            Self::NotStarting => {
                r"The agent did not start, so setup has put back what was there before. Look in C:\ProgramData\OwnRMM\logs and in the System log."
            }
            Self::InputNotErased => {
                "The agent is installed, but its enrollment input could not be erased. Delete that file."
            }
            Self::RemovalIncomplete => {
                r"The agent was removed, but not everything in C:\ProgramData\OwnRMM could be deleted. Delete that folder."
            }
        })
    }
}

impl From<StorageError> for Refusal {
    fn from(_: StorageError) -> Self {
        Self::Storage
    }
}

/// One action of the package (`PK-12` to `PK-22`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsiStep {
    /// Check, decide, and write the configuration and the token's copy.
    Configure {
        /// What the installation was given.
        request: SetupRequest,
        /// The SHA-256 of the program in the package.
        image: Sha256Hex,
        /// The version the package says it holds.
        version: String,
    },
    /// Put back what `Configure` changed.
    Undo {
        /// Stop the service first: `Start` may have started the program that is taken away now.
        stop: bool,
    },
    /// Start the service and see that it keeps running.
    Start,
    /// Erase the input after everything has succeeded.
    Commit {
        /// Another place for the input, or empty.
        input: String,
    },
    /// Put a copy of the program where it outlives the removal.
    PrepareRemoval,
    /// Protect the restored program and service as `Configure` does.
    UndoRemoval,
    /// Report the removal and erase the state folder.
    FinishRemoval {
        /// The account that asked for the removal, as Windows Installer gives it.
        user_sid: String,
    },
    /// Erase the state folder of an agent that the unsigned scripts installed and the console removed (`PK-22`). No
    /// package runs this.
    FinishConsoleRemoval {
        /// The state folder, which the scripts let an administrator choose.
        state_dir: String,
    },
}

/// The values of the package's properties, as text. Empty means not given.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SetupRequest {
    /// `SERVERHOST`.
    pub server: String,
    /// `SERVERPROXY`.
    pub proxy: String,
    /// `SERVERPINS`.
    pub pins: String,
    /// `ENROLLFILE`.
    pub input: String,
    /// Windows has a finished installation on record: this repairs it, and everything above is empty (`PK-11`), or this
    /// is an upgrade of it.
    pub finished_before: bool,
}

/// Reads an action's options (`PK-10`).
///
/// The package passes each option once, in one order, also when it is empty. Anything else is refused, so a quotation
/// mark inside a property cannot add, replace or swallow an option.
///
/// # Errors
///
/// [`Refusal::Arguments`], whatever is wrong.
pub fn parse_step(args: &[String]) -> Result<MsiStep, Refusal> {
    let (step, rest) = args.split_first().ok_or(Refusal::Arguments)?;
    match step.as_str() {
        "configure" => {
            let [repair, older, server, proxy, pins, input, image, version] = options(
                rest,
                ["--repair", "--older", "--server", "--proxy", "--pins", "--input", "--image", "--version"],
            )?;
            let finished_before = match repair.as_str() {
                "0" => !older.is_empty(),
                "1" if [&older, &server, &proxy, &pins, &input].iter().all(|value| value.is_empty()) => true,
                _ => return Err(Refusal::Arguments),
            };
            Ok(MsiStep::Configure {
                request: SetupRequest { server, proxy, pins, input, finished_before },
                image: Sha256Hex::parse(&image).map_err(|_| Refusal::Arguments)?,
                version,
            })
        }
        "undo" => match options(rest, ["--stop"])?.map(|value| value.parse::<u8>()) {
            [Ok(stop @ 0..=1)] => Ok(MsiStep::Undo { stop: stop == 1 }),
            _ => Err(Refusal::Arguments),
        },
        "start" => options(rest, []).map(|[]| MsiStep::Start),
        "commit" => options(rest, ["--input"]).map(|[input]| MsiStep::Commit { input }),
        "prepare-removal" => options(rest, []).map(|[]| MsiStep::PrepareRemoval),
        "undo-removal" => options(rest, []).map(|[]| MsiStep::UndoRemoval),
        "finish-removal" => options(rest, ["--user"]).map(|[user_sid]| MsiStep::FinishRemoval { user_sid }),
        "finish-console-removal" => {
            options(rest, ["--state-dir"]).map(|[state_dir]| MsiStep::FinishConsoleRemoval { state_dir })
        }
        _ => Err(Refusal::Arguments),
    }
}

fn options<const N: usize>(args: &[String], names: [&str; N]) -> Result<[String; N], Refusal> {
    if args.len() != N * 2 {
        return Err(Refusal::Arguments);
    }
    let mut values = [const { String::new() }; N];
    for (([given, text], name), value) in args.as_chunks::<2>().0.iter().zip(names).zip(&mut values) {
        if given != name || text.contains('"') {
            return Err(Refusal::Arguments);
        }
        value.clone_from(text);
    }
    Ok(values)
}

/// Takes the renames and deletions inside `folder` out of what Windows does at its next restart (`PK-18`).
///
/// When another program holds a file open, Windows Installer leaves its replacement for the restart, and does not take
/// that back when a later installation succeeds. The restart would then put an old program in the place of the new one.
/// `raw` is the registry value `PendingFileRenameOperations`: pairs of strings, each ended by a zero, where an empty
/// second string means a deletion. Gives the new value, empty if nothing is left, or `None` if there is nothing to do.
#[must_use]
pub fn drop_scheduled(raw: &[u16], folder: &str) -> Option<Vec<u16>> {
    let folder = format!("{}\\", folder.trim_end_matches('\\')).to_lowercase();
    // `\??\C:\x`, with `!` or `*1` before it when it replaces a file.
    let inside = |name: &[u16]| {
        let name = String::from_utf16_lossy(name);
        name.split_once(r"\??\").is_some_and(|(_, path)| path.to_lowercase().starts_with(&folder))
    };
    let mut names = raw.split(|unit| *unit == 0);
    let mut kept = Vec::new();
    let mut dropped = false;
    while let (Some(from), Some(to)) = (names.next(), names.next()) {
        if from.is_empty() {
            break;
        }
        if inside(from) || inside(to) {
            dropped = true;
            continue;
        }
        for name in [from, to] {
            kept.extend_from_slice(name);
            kept.push(0);
        }
    }
    if !kept.is_empty() {
        kept.push(0);
    }
    dropped.then_some(kept)
}

/// Checks the text of `ENROLLFILE` before anything opens it (`PK-8`): a full path on the drive Windows is on.
///
/// # Errors
///
/// [`Refusal::InputNotProtected`].
pub fn check_input_path(path: &str, system_drive: char) -> Result<(), Refusal> {
    validate_windows_local_path(path).map_err(|_| Refusal::InputNotProtected)?;
    if path.chars().next().is_some_and(|drive| drive.eq_ignore_ascii_case(&system_drive)) {
        Ok(())
    } else {
        Err(Refusal::InputNotProtected)
    }
}

/// What the input holds (`PK-7`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnrollInput {
    /// The enrollment token.
    pub token: EnrollmentToken,
    /// How a lab build reaches a lab server.
    #[cfg(feature = "dev-ca")]
    pub lab: LabRoute,
}

/// How a lab build reaches a lab server. A release build refuses these lines like any other it does not know.
#[cfg(feature = "dev-ca")]
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct LabRoute {
    port: Option<u16>,
    ca_path: Option<std::path::PathBuf>,
    connect: Option<std::net::SocketAddr>,
}

#[cfg(feature = "dev-ca")]
impl LabRoute {
    fn read(&mut self, line: &str) -> Option<()> {
        let (name, value) = line.split_once('=')?;
        match name {
            "lab-port" => self.port = Some(value.parse().ok()?),
            "lab-ca" => self.ca_path = Some(value.into()),
            "lab-connect" => self.connect = Some(value.parse().ok()?),
            _ => return None,
        }
        Some(())
    }
}

/// Reads the input (`PK-7`).
///
/// # Errors
///
/// [`Refusal::InputInvalid`], or [`Refusal::TrustNotSupported`] if it holds a trust text (`SI-6`): an agent that
/// skipped that line would run unsigned scripts on a PC that somebody meant to protect.
pub fn parse_enroll_input(raw: &[u8]) -> Result<EnrollInput, Refusal> {
    if raw.len() > MAX_ENROLL_INPUT_BYTES {
        return Err(Refusal::InputInvalid);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Refusal::InputInvalid)?;
    let mut token = None;
    #[cfg(feature = "dev-ca")]
    let mut lab = LabRoute::default();
    let lines = text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|line| !line.is_empty());
    for line in lines {
        if line.starts_with(TRUST_LINE) {
            return Err(Refusal::TrustNotSupported);
        }
        if line.starts_with(TOKEN_LINE) && token.is_none() {
            token = Some(EnrollmentToken::parse(line).map_err(|_| Refusal::InputInvalid)?);
            continue;
        }
        #[cfg(feature = "dev-ca")]
        if lab.read(line).is_some() {
            continue;
        }
        return Err(Refusal::InputInvalid);
    }
    Ok(EnrollInput {
        token: token.ok_or(Refusal::InputInvalid)?,
        #[cfg(feature = "dev-ca")]
        lab,
    })
}

/// What `Configure` did, for the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Configured {
    /// The PC will enroll with the token it was given.
    WillEnroll,
    /// The PC was enrolled already and stays the same device.
    KeptIdentity,
}

/// Decides and writes (`PK-12`, `PK-13`, `PK-15`). Until it has decided, it changes nothing.
///
/// `clear` deletes everything in the state folder but the names it is given. It is used when a removal was not finished.
///
/// # Errors
///
/// The [`Refusal`] that applies. The caller runs [`undo`] after any failure, which Windows Installer does as well.
pub fn configure(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    request: &SetupRequest,
    input: Option<EnrollInput>,
    clear: &dyn Fn(&[&str]) -> Result<(), Refusal>,
) -> Result<Configured, Refusal> {
    // An undo record that a finished installation left leads back to before that installation. Nobody wants to go there.
    if request.finished_before {
        drop_undo(storage)?;
    }
    // The server has been told that this device is gone, or is about to be (PK-19). It cannot come back.
    let removed = exists(storage, REMOVAL_MARK)?;
    let old = match read(storage, CONFIG_FILE_NAME, MAX_CONFIG_BYTES)? {
        // A finished device says only which server a repair means.
        Some(_) if removed && !request.server.is_empty() => None,
        Some(raw) => Some(ServiceConfig::parse_bytes(&raw).map_err(|_| Refusal::SettingsInvalid)?),
        None => None,
    };
    let identity = if removed { IdentityState::Unenrolled } else { read_identity_state(storage)? };
    let enrolled = identity.device_id().is_some();
    let new = settings(request, old.as_ref(), input.as_ref())?;
    let same_server = old.as_ref().is_some_and(|old| old.origin.host() == new.origin.host());
    if enrolled && !same_server {
        return Err(Refusal::OtherServer);
    }
    // PR-133: a device that has not been told it is revoked does not use a token.
    let token = if identity.is_active_enrolled() { None } else { input.map(|input| input.token) };
    let waiting = !removed && same_server && exists(storage, ENROLL_TOKEN_FILE_NAME)?;
    if !enrolled && token.is_none() && !waiting {
        return Err(Refusal::InputMissing);
    }

    if removed {
        // The clean-up of a console's removal may still be at work, and deletes until the mark is gone. It also holds the
        // mark open meanwhile. So the token is not written before the mark is gone, and it has to be gone by our own hand.
        // The configuration is there all the while: a repair after a cut needs its server. It is the new one already, or
        // a rollback would bring back the proxy and the pins of a device that is finished.
        drop_undo(storage)?;
        clear(&[ENROLL_INPUT_FILE_NAME, REMOVAL_MARK, CONFIG_FILE_NAME, PROOF_FILE_NAME])?;
        write_config(storage, rng, &new)?;
        take_away(storage, REMOVAL_MARK).map_err(|_| Refusal::Storage)?;
    }
    begin_undo(storage, rng, enrolled)?;
    if !removed && old.as_ref() != Some(&new) {
        write_config(storage, rng, &new)?;
    }
    if let Some(token) = token {
        write_atomic(storage, ENROLL_TOKEN_FILE_NAME, token.expose().as_bytes(), rng).map_err(|_| Refusal::Storage)?;
    }
    Ok(if enrolled { Configured::KeptIdentity } else { Configured::WillEnroll })
}

fn write_config(storage: &dyn Storage, rng: &dyn RandomSource, config: &ServiceConfig) -> Result<(), Refusal> {
    let raw = config.to_canonical_bytes().map_err(|_| Refusal::SettingsInvalid)?;
    write_atomic(storage, CONFIG_FILE_NAME, &raw, rng).map_err(|_| Refusal::Storage)
}

/// The configuration to run with: what was given, and for the rest what is there.
fn settings(
    request: &SetupRequest,
    old: Option<&ServiceConfig>,
    input: Option<&EnrollInput>,
) -> Result<ServiceConfig, Refusal> {
    let bad = |_| Refusal::SettingsInvalid;
    let mut new = match (request.server.as_str(), old) {
        ("", None) => return Err(Refusal::ServerMissing),
        ("", Some(old)) => old.clone(),
        (server, Some(old)) if server == old.origin.host() => old.clone(),
        // Another server: nothing of the old configuration is meant for it.
        (server, _) => ServiceConfig {
            origin: AgentOrigin::new(server).map_err(|_| Refusal::SettingsInvalid)?,
            pins: TlsPinSet::empty(),
            proxy: None,
            #[cfg(feature = "dev-ca")]
            dev_ca_path: None,
            #[cfg(feature = "dev-ca")]
            connect_addr: None,
        },
    };
    if !request.proxy.is_empty() {
        let (host, port) = request.proxy.rsplit_once(':').ok_or(Refusal::SettingsInvalid)?;
        let port = port.parse::<u16>().map_err(|_| Refusal::SettingsInvalid)?;
        new.proxy = Some(HttpProxy::new(host, port).map_err(|_| Refusal::SettingsInvalid)?);
    }
    if !request.pins.is_empty() {
        let pins = request.pins.split(',').map(|pin| Sha256Hex::parse(pin.trim())).collect::<Result<Vec<_>, _>>();
        new.pins = TlsPinSet::new(pins.map_err(bad)?).map_err(|_| Refusal::SettingsInvalid)?;
    }
    #[cfg(feature = "dev-ca")]
    if let Some(EnrollInput { lab, .. }) = input {
        if let Some(port) = lab.port {
            new.origin = AgentOrigin::with_port(new.origin.host(), port).map_err(|_| Refusal::SettingsInvalid)?;
        }
        new.dev_ca_path = lab.ca_path.clone().or(new.dev_ca_path);
        new.connect_addr = lab.connect.or(new.connect_addr);
    }
    #[cfg(not(feature = "dev-ca"))]
    let _ = input;
    Ok(new)
}

fn begin_undo(storage: &dyn Storage, rng: &dyn RandomSource, enrolled: bool) -> Result<(), Refusal> {
    // An installation that was cut off left its record. That is still the way back to where things were.
    if exists(storage, UNDO_RECORD)? {
        return Ok(());
    }
    storage.ensure_dir(UNDO_DIR)?;
    let mut record = String::from("ownrmm-setup-undo-v1\n");
    for (name, copy, limit) in
        [(CONFIG_FILE_NAME, UNDO_CONFIG, MAX_CONFIG_BYTES), (ENROLL_TOKEN_FILE_NAME, UNDO_TOKEN, MAX_TOKEN_BYTES)]
    {
        if let Some(bytes) = read(storage, name, limit)? {
            write_atomic(storage, copy, &bytes, rng).map_err(|_| Refusal::Storage)?;
            record.push_str(name);
            record.push('\n');
        }
    }
    if enrolled {
        record.push_str(IDENTITY_CACHE_PATH);
        record.push('\n');
    }
    write_atomic(storage, UNDO_RECORD, record.as_bytes(), rng).map_err(|_| Refusal::Storage)
}

/// Puts back what an unfinished [`configure`] changed (`PK-15`). Does nothing if there is none.
///
/// # Errors
///
/// [`Refusal::Storage`]. What is left can be undone again.
pub fn undo(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), Refusal> {
    if let Some(record) = read(storage, UNDO_RECORD, 256)? {
        let record = String::from_utf8(record).map_err(|_| Refusal::Storage)?;
        let had = |name: &str| record.lines().any(|line| line == name);
        // The new agent may have started and enrolled before the installation failed. Then the device is real on the
        // server, and the configuration that belongs to it stays, so that the next try goes on with it.
        let enrolled_since = !had(IDENTITY_CACHE_PATH) && read_identity_state(storage)?.device_id().is_some();
        for (name, copy, limit) in
            [(CONFIG_FILE_NAME, UNDO_CONFIG, MAX_CONFIG_BYTES), (ENROLL_TOKEN_FILE_NAME, UNDO_TOKEN, MAX_TOKEN_BYTES)]
        {
            if enrolled_since {
                if name == ENROLL_TOKEN_FILE_NAME {
                    remove(storage, name)?;
                }
            } else if had(name) {
                let bytes = read(storage, copy, limit)?.ok_or(Refusal::Storage)?;
                write_atomic(storage, name, &bytes, rng).map_err(|_| Refusal::Storage)?;
            } else {
                remove(storage, name)?;
            }
        }
    }
    drop_undo(storage)
}

/// Forgets the undo record: the installation has succeeded.
///
/// # Errors
///
/// [`Refusal::Storage`].
pub fn drop_undo(storage: &dyn Storage) -> Result<(), Refusal> {
    // The record goes first. Without it, the copies beside it mean nothing.
    for name in [UNDO_RECORD, UNDO_TOKEN, UNDO_CONFIG] {
        remove(storage, name)?;
    }
    match storage.remove_dir(UNDO_DIR) {
        Ok(()) | Err(StorageError::NotFound) => Ok(()),
        Err(_) => Err(Refusal::Storage),
    }
}

/// Deletes everything in a simulated state folder but `keep`. The real one can hold links and read-only files.
fn clear_simulated(storage: &dyn Storage, keep: &[&str]) -> Result<(), Refusal> {
    for name in storage.list_dir("")? {
        if !keep.contains(&name.as_str()) && storage.remove_file(&name).is_err() {
            storage.remove_dir(&name)?;
        }
    }
    Ok(())
}

/// Reads a file that a running agent may have open at this moment.
fn read_file(storage: &dyn Storage, name: &str, limit: usize) -> Result<Vec<u8>, StorageError> {
    for _ in 0..20 {
        match storage.read_file(name, limit) {
            Err(StorageError::InterruptedReplace) => thread::sleep(Duration::from_millis(50)),
            result => return result,
        }
    }
    storage.read_file(name, limit)
}

fn read(storage: &dyn Storage, name: &str, limit: usize) -> Result<Option<Vec<u8>>, Refusal> {
    match read_file(storage, name, limit) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(StorageError::NotFound) => Ok(None),
        Err(_) => Err(Refusal::Storage),
    }
}

fn exists(storage: &dyn Storage, name: &str) -> Result<bool, Refusal> {
    match read_file(storage, name, 0) {
        Ok(_) | Err(StorageError::TooLarge) => Ok(true),
        Err(StorageError::NotFound) => Ok(false),
        Err(_) => Err(Refusal::Storage),
    }
}

/// Sees to it that a file is gone.
fn remove(storage: &dyn Storage, name: &str) -> Result<(), Refusal> {
    match take_away(storage, name) {
        Ok(()) | Err(StorageError::NotFound) => Ok(()),
        Err(_) => Err(Refusal::Storage),
    }
}

/// Deletes a file that something may have open at this moment. It is an error if somebody else has deleted it.
fn take_away(storage: &dyn Storage, name: &str) -> Result<(), StorageError> {
    for _ in 0..20 {
        match storage.remove_file(name) {
            Err(StorageError::InterruptedReplace) => thread::sleep(Duration::from_millis(50)),
            result => return result,
        }
    }
    storage.remove_file(name)
}

/// Runs an installation, its rollback and its success against a simulated folder (`ownrmm-agent self-check`).
///
/// # Errors
///
/// What went wrong.
pub fn self_check_portable() -> Result<(), String> {
    use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};

    let storage = SimulatedStorage::new();
    let rng = SimulatedRandom::new(1);
    let token = EnrollmentToken::from_random(&[7; 32]);
    let image = Sha256Hex::of(b"").to_string();
    let args = [
        "configure",
        "--repair",
        "0",
        "--older",
        "",
        "--server",
        "self-check.invalid",
        "--proxy",
        "",
        "--pins",
        "",
        "--input",
        "",
        "--image",
        &image,
        "--version",
        "0",
    ]
    .map(str::to_owned);
    let Ok(MsiStep::Configure { request, .. }) = parse_step(&args) else {
        return Err("setup options self-check failed".to_owned());
    };
    let run = || -> Result<bool, Refusal> {
        check_input_path(r"C:\ProgramData\OwnRMM\enroll.input", 'C')?;
        let input = parse_enroll_input(token.expose().as_bytes())?;
        let clear = |keep: &[&str]| clear_simulated(&storage, keep);
        configure(&storage, &rng, &request, Some(input.clone()), &clear)?;
        undo(&storage, &rng)?;
        let undone = !exists(&storage, ENROLL_TOKEN_FILE_NAME)? && !exists(&storage, CONFIG_FILE_NAME)?;
        let done = configure(&storage, &rng, &request, Some(input), &clear)?;
        drop_undo(&storage)?;
        Ok(undone && done == Configured::WillEnroll && exists(&storage, ENROLL_TOKEN_FILE_NAME)?)
    };
    // Windows Installer gives these numbers and texts to the event log, one for each refusal.
    let codes: std::collections::BTreeSet<u8> = Refusal::ALL.iter().map(|refusal| refusal.code()).collect();
    if codes.len() != Refusal::ALL.len() || Refusal::ALL.iter().any(|refusal| !refusal.to_string().ends_with('.')) {
        return Err("setup refusals self-check failed".to_owned());
    }
    let removal: Vec<u16> = format!(r"\??\C:\OwnRMM\{REMOVAL_DIR}").encode_utf16().chain([0, 0, 0]).collect();
    if drop_scheduled(&removal, r"C:\OwnRMM") != Some(Vec::new()) {
        return Err("setup scheduled-renames self-check failed".to_owned());
    }
    match run() {
        Ok(true) => Ok(()),
        Ok(false) => Err("setup self-check left the wrong files".to_owned()),
        Err(refusal) => Err(format!("setup self-check failed: {refusal}")),
    }
}

#[cfg(test)]
#[path = "msi_setup_tests.rs"]
mod tests;
