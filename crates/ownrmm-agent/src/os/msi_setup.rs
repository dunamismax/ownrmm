//! What the Windows Installer package's actions decide and change (`P4.4b1`, `PK-6` to `PK-22`).
//!
//! The package runs this program as `LocalSystem`, so every option, file and folder it is given counts as hostile. This
//! part has no `unsafe` and no Windows call: it reads the options, reads the input, decides, and changes the state
//! folder through [`Storage`]. `os/windows/msi.rs` does the rest. No message here repeats what it was given.

use std::fmt;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::RandomSource;
use ownrmm_agent_core::os::{Storage, StorageError};
use ownrmm_agent_core::sim::SimulatedStorage;
use ownrmm_agent_core::store::{IDENTITY_CACHE_PATH, IdentityState, StoreError, read_identity_state, write_atomic};
use ownrmm_agent_core::tls::TlsPinSet;
use ownrmm_agent_core::transport::{AgentOrigin, HttpProxy};
use ownrmm_agent_core::trust::{FLOOR_ENGAGED_PATH, TRUST_RECORD_PATH, Trust, TrustRecord, TrustText, same_trust};
use ownrmm_proto::encoding::Sha256Hex;
use ownrmm_proto::enroll::EnrollmentToken;
use ownrmm_proto::intent::TrustAnchor;

use super::config::{MAX_CONFIG_BYTES, ServiceConfig};
use super::recovery_command::PROGRAM_FILE;
use super::service_path::{validate_windows_local_path, verify_quoted_service_command};

/// Protected copy of the previous program run by `OwnRMMAgent` when a failed upgrade or repair cannot replace a held
/// `ownrmm-agent.exe` immediately (`PK-17`, `PK-18`, `Q-246`).
pub const ROLLBACK_PROGRAM_FILE: &str = "ownrmm-agent.rollback.exe";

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
/// How to take back that this installation put the PC in signed-script mode (`PK-24`, item 2). It holds one of the words
/// below.
const UNDO_JOIN: &str = "setup-undo/joined";
/// There was no record before: this one goes.
const JOIN_NEW: &str = "new";
/// The record said that the PC had left the mode: it says so again.
const JOIN_LEFT: &str = "left";
/// The server has accepted the agent in the mode since. Nothing takes it out any more.
const JOIN_KEPT: &str = "kept";
const MAX_TOKEN_BYTES: usize = 1_024;

const TOKEN_LINE: &str = "ownrmm-enroll-v1.";
const TRUST_LINE: &str = "ownrmm-trust-v1.";
/// Says that this PC may run scripts that nobody signed (`SI-59`).
pub const ALLOW_UNSIGNED: &str = "ownrmm-allow-unsigned-scripts";

/// Where Windows keeps which products share the package's upgrade code. It writes the code there with each part turned
/// round: `{870CF0AA-9599-4626-90F3-B62EA66927A6}`.
pub const RELATED_PRODUCTS: &str = r"SOFTWARE\Classes\Installer\UpgradeCodes\AA0FC07899596264093F6BE26A96726A";

/// Two keys of a product (`PK-38`): the one that says where Windows got its package from, and the one that is there only
/// if the product is installed and not merely announced. `None` if `product` is not a code as Windows writes it there: 32
/// upper-case hexadecimal digits.
#[must_use]
pub fn product_keys(product: &str) -> Option<(String, String)> {
    let is_code = product.len() == 32 && product.bytes().all(|b| b.is_ascii_digit() || (b'A'..=b'F').contains(&b));
    is_code.then(|| {
        (
            format!(r"SOFTWARE\Classes\Installer\Products\{product}\SourceList"),
            format!(
                r"SOFTWARE\Microsoft\Windows\CurrentVersion\Installer\UserData\S-1-5-18\Products\{product}\InstallProperties"
            ),
        )
    })
}

/// What the source list says when it names `folder` alone: the only network source, and the source that was used last,
/// which is number 1 of the network sources (`n;1;`).
#[must_use]
pub fn only_source(folder: &str) -> (String, String) {
    let folder = format!("{}\\", folder.trim_end_matches('\\'));
    (format!("n;1;{folder}"), folder)
}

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
    /// A first enrollment names neither a trust text nor the choice to go without (`SI-59`). 116 was used before.
    TrustMissing = 123,
    /// The input names another trust than the one in force, or the one in force cannot be read (`PK-24`).
    OtherTrust = 124,
    /// The agent on this PC has already been a newer version, or is becoming one (`PK-25`).
    Older = 125,
    /// What the PC remembers of its agent's versions cannot be read (`PK-25`).
    RecordUnreadable = 126,
    /// An update of the agent is not over, and this does not go beside it (`PK-26`).
    UpdateOpen = 127,
    /// The input was used and could not be erased.
    InputNotErased = 130,
    /// The agent was removed and something of it is left.
    RemovalIncomplete = 131,
}

impl Refusal {
    /// All of them.
    const ALL: [Self; 19] = [
        Self::Arguments,
        Self::WrongProgram,
        Self::FolderNotProtected,
        Self::InputMissing,
        Self::InputNotProtected,
        Self::InputInvalid,
        Self::ServerMissing,
        Self::SettingsInvalid,
        Self::OtherServer,
        Self::Storage,
        Self::Service,
        Self::NotStarting,
        Self::TrustMissing,
        Self::OtherTrust,
        Self::Older,
        Self::RecordUnreadable,
        Self::UpdateOpen,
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
                "The enrollment input is not valid. It holds one line with the enrollment token, and one with the trust line of the tenant or the words ownrmm-allow-unsigned-scripts."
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
            Self::TrustMissing => {
                "The enrollment input does not say whether this PC runs only signed scripts. Add the tenant's trust line, which comes from the signing tool and never from the server. Or add the words ownrmm-allow-unsigned-scripts: then whoever controls the server can run anything on this PC."
            }
            Self::OtherTrust => {
                r"This PC is in signed-script mode already, and trusts another root key than the one in the enrollment input, or cannot read what it trusts. Setup does not change that. Run ownrmm-agent.exe trust show in C:\Program Files\OwnRMM, and trust new-record with the right trust line."
            }
            Self::Older => {
                "This package is older than the agent on this PC, which replaces its own program, so it was not installed. Use a package of the version named here or a later one. To go back to an older version, remove the agent first (msiexec /x)."
            }
            Self::RecordUnreadable => {
                r"Setup cannot tell which version of the agent has worked on this PC: C:\ProgramData\OwnRMM\update-trust.cache is damaged. Run ownrmm-agent.exe updates new-record in C:\Program Files\OwnRMM, and install again."
            }
            Self::UpdateOpen => {
                r"The agent is replacing its own program. A PC does not join signed-script mode meanwhile, and nothing is installed if the disk has no room for a note about it. Run ownrmm-agent.exe updates show in C:\Program Files\OwnRMM. If it speaks of a quarantine, install without a trust line, and let the PC join afterwards. Otherwise wait until no update is open, and install again."
            }
            Self::InputNotErased => {
                "The agent is installed, but its enrollment input could not be erased. Delete that file."
            }
            Self::RemovalIncomplete => {
                r"The agent was removed, but not everything could be deleted. Delete C:\ProgramData\OwnRMM and C:\Program Files\OwnRMM Update."
            }
        })
    }
}

/// How long setup tries again what another program is in the way of (`PK-15`, `PK-19`, `PK-21`).
const PATIENCE: Duration = Duration::from_secs(20);
/// Short, because a scanner that is followed by the next one leaves only a moment in between.
const PAUSE: Duration = Duration::from_millis(2);

/// Up to 20 seconds, from now on, for what a virus scanner, a backup or a program that is just ending has open.
#[derive(Debug, Clone, Copy)]
pub struct Patience {
    until: Instant,
}

impl Patience {
    /// Begins now.
    #[must_use]
    pub fn new() -> Self {
        Self { until: Instant::now() + PATIENCE }
    }

    /// Does something again as long as it fails for that reason and there is time. Any other failure ends it at once.
    ///
    /// # Errors
    ///
    /// The last failure.
    pub fn repeat<T, E>(&self, in_use: impl Fn(&E) -> bool, mut act: impl FnMut() -> Result<T, E>) -> Result<T, E> {
        loop {
            match act() {
                Err(err) if in_use(&err) && Instant::now() < self.until => thread::sleep(PAUSE),
                result => return result,
            }
        }
    }
}

impl Default for Patience {
    fn default() -> Self {
        Self::new()
    }
}

fn is_in_use(err: &StorageError) -> bool {
    *err == StorageError::InterruptedReplace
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
        /// No older package is there, so no other rollback action looks after what Windows has scheduled (`PK-18`).
        alone: bool,
        /// The SHA-256 of the program in the package.
        image: Sha256Hex,
    },
    /// Move the program that is taken away out of the place where the old one comes back.
    MakeRoom {
        /// The SHA-256 of the program in the package.
        image: Sha256Hex,
    },
    /// Drop a repair package's own pending rename right after `InstallFiles` rolls back, without moving
    /// `ownrmm-agent.exe` away (`PK-18`, item 2).
    DropRepairSchedule {
        /// The SHA-256 of the program in the package.
        image: Sha256Hex,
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
    /// Protect the restored program and service as `Configure` does (`PK-17`, `PK-18`, `Q-246`).
    UndoRemoval {
        /// True when invoked by a package that sequences `UndoRemoval` after `StopServices` (so on rollback it runs
        /// before `StopServices` restarts the service). False for legacy packages whose `StopServices` already rolled
        /// back first.
        before_stop: bool,
    },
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
        "undo" => {
            let [stop, older, image] = options(rest, ["--stop", "--older", "--image"])?;
            let image = Sha256Hex::parse(&image).map_err(|_| Refusal::Arguments)?;
            match stop.as_str() {
                "0" if older.is_empty() => Ok(MsiStep::Undo { stop: false, alone: false, image }),
                "1" => Ok(MsiStep::Undo { stop: true, alone: older.is_empty(), image }),
                _ => Err(Refusal::Arguments),
            }
        }
        "make-room" => {
            let [image] = options(rest, ["--image"])?;
            Ok(MsiStep::MakeRoom { image: Sha256Hex::parse(&image).map_err(|_| Refusal::Arguments)? })
        }
        "drop-repair-schedule" => {
            let [image] = options(rest, ["--image"])?;
            Ok(MsiStep::DropRepairSchedule { image: Sha256Hex::parse(&image).map_err(|_| Refusal::Arguments)? })
        }
        "start" => options(rest, []).map(|[]| MsiStep::Start),
        "commit" => options(rest, ["--input"]).map(|[input]| MsiStep::Commit { input }),
        "prepare-removal" => options(rest, []).map(|[]| MsiStep::PrepareRemoval),
        "undo-removal" => {
            if rest.is_empty() {
                Ok(MsiStep::UndoRemoval { before_stop: false })
            } else {
                let [flag] = options(rest, ["--before-stop"])?;
                match flag.as_str() {
                    "1" => Ok(MsiStep::UndoRemoval { before_stop: true }),
                    _ => Err(Refusal::Arguments),
                }
            }
        }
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

/// The path in a name of `PendingFileRenameOperations`: `\??\C:\x`, with `!` or `*1` before it when it replaces a file.
fn plain(name: &[u16]) -> Option<String> {
    String::from_utf16_lossy(name).split_once(r"\??\").map(|(_, path)| path.to_owned())
}

/// Takes the renames and deletions inside `folder` out of what Windows does at its next restart (`PK-18`).
///
/// When another program holds a file open, Windows Installer leaves its replacement for the restart, and does not take
/// that back when a later installation succeeds. The restart would then put an old program in the place of the new one.
/// `raw` is the registry value `PendingFileRenameOperations`: pairs of strings, each ended by a zero, where an empty
/// second string means a deletion. Gives the new value, empty if nothing is left, or `None` if there is nothing to do.
///
/// An exchange that puts one of the files `keep` in another file's place stays, with the deletion of that other file right
/// before it: Windows renames over nothing that is still there. Whatever else is said about the folder would undo it.
#[must_use]
pub fn drop_scheduled(raw: &[u16], folder: &str, keep: &[String]) -> Option<Vec<u16>> {
    let folder = format!("{}\\", folder.trim_end_matches('\\')).to_lowercase();
    let inside = |name: &[u16]| plain(name).is_some_and(|path| path.to_lowercase().starts_with(&folder));
    let mut names = raw.split(|unit| *unit == 0);
    let mut kept: Vec<[&[u16]; 2]> = Vec::new();
    let mut found: Vec<[&[u16]; 2]> = Vec::new();
    while let (Some(from), Some(to)) = (names.next(), names.next()) {
        if from.is_empty() {
            break;
        }
        found.push([from, to]);
        let is_kept =
            !to.is_empty() && plain(from).is_some_and(|from| keep.iter().any(|path| path.eq_ignore_ascii_case(&from)));
        if is_kept {
            kept.push([to, &[]]);
        }
        if is_kept || !(inside(from) || inside(to)) {
            kept.push([from, to]);
        }
    }
    if kept == found {
        return None;
    }
    let mut new: Vec<u16> = Vec::new();
    for name in kept.into_iter().flatten() {
        new.extend_from_slice(name);
        new.push(0);
    }
    if !new.is_empty() {
        new.push(0);
    }
    Some(new)
}

/// The files that Windows puts in the place of `program` at its next restart, in its order (`PK-18`). Only those beside the
/// program count.
#[must_use]
pub fn scheduled_for(raw: &[u16], program: &str) -> Vec<String> {
    let Some((folder, _)) = program.rsplit_once('\\') else { return Vec::new() };
    let mut names = raw.split(|unit| *unit == 0);
    let mut files = Vec::new();
    while let (Some(from), Some(to)) = (names.next(), names.next()) {
        if from.is_empty() {
            break;
        }
        let (Some(from), Some(to)) = (plain(from), plain(to)) else { continue };
        let beside = from.rsplit_once('\\').is_some_and(|(beside, _)| beside.eq_ignore_ascii_case(folder));
        if beside && to.eq_ignore_ascii_case(program) {
            files.push(from);
        }
    }
    files
}

/// Whether any `PendingFileRenameOperations` / `PendingFileRenameOperations2` entry references `program` as either
/// source (`from`, including deletion-only entries where `to` is empty) or destination (`to`) (`PK-18`, item 3).
#[must_use]
pub fn has_scheduled_for_program(raw: &[u16], program: &str) -> bool {
    let mut names = raw.split(|unit| *unit == 0);
    while let (Some(from), Some(to)) = (names.next(), names.next()) {
        if from.is_empty() {
            break;
        }
        if plain(from).is_some_and(|path| path.eq_ignore_ascii_case(program))
            || (!to.is_empty() && plain(to).is_some_and(|path| path.eq_ignore_ascii_case(program)))
        {
            return true;
        }
    }
    false
}

/// Drops all scheduled renames (`to != ""`) touching `folder` during final removal (`PK-18` item 3, `PK-19`, `PK-21`),
/// while preserving a deletion-only entry (`to == ""`) for `keep_delete_for` when that file still awaits reboot
/// deletion under exit 3010.
#[must_use]
pub fn drop_scheduled_renames(raw: &[u16], folder: &str, keep_delete_for: Option<&str>) -> Option<Vec<u16>> {
    let folder = format!("{}\\", folder.trim_end_matches('\\')).to_lowercase();
    let inside = |name: &[u16]| plain(name).is_some_and(|path| path.to_lowercase().starts_with(&folder));
    let mut names = raw.split(|unit| *unit == 0);
    let mut kept: Vec<[&[u16]; 2]> = Vec::new();
    let mut found: Vec<[&[u16]; 2]> = Vec::new();
    while let (Some(from), Some(to)) = (names.next(), names.next()) {
        if from.is_empty() {
            break;
        }
        found.push([from, to]);
        if !(inside(from) || inside(to)) {
            kept.push([from, to]);
            continue;
        }
        let keep_delete = to.is_empty()
            && keep_delete_for.is_some_and(|target| plain(from).is_some_and(|path| path.eq_ignore_ascii_case(target)));
        if keep_delete {
            kept.push([from, to]);
        }
    }
    if kept == found {
        return None;
    }
    let mut new: Vec<u16> = Vec::new();
    for name in kept.into_iter().flatten() {
        new.extend_from_slice(name);
        new.push(0);
    }
    if !new.is_empty() {
        new.push(0);
    }
    Some(new)
}

/// Validates the plain single file name stored inside `ownrmm-agent.exe.back` (`PK-18`, item 5).
///
/// Rejects empty strings, lengths above 255 bytes, path separators, drive colons, control characters, and `.` / `..`.
#[must_use]
pub fn parse_way_back_name(raw: &str) -> Option<&str> {
    let name = raw.trim();
    if name.is_empty()
        || name.len() > 255
        || matches!(name, "." | "..")
        || name.chars().any(|ch| ch.is_control() || matches!(ch, '\\' | '/' | ':' | '"' | '*' | '?' | '<' | '>' | '|'))
    {
        return None;
    }
    Some(name)
}

/// Which of the two fixed binaries in `C:\Program Files\OwnRMM` an SCM `lpBinaryPathName` targets (`PK-12`, `PK-18`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ServiceProgramKind {
    /// Canonical `ownrmm-agent.exe`.
    Canonical,
    /// Immediate-rollback executable `ownrmm-agent.rollback.exe`.
    Rollback,
}

/// Parsed, verified OwnRMM service target inside the canonical program folder (`PK-12`, `PK-18`, `TM-39`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceProgramTarget {
    /// Whether SCM targets `ownrmm-agent.exe` or `ownrmm-agent.rollback.exe`.
    pub kind: ServiceProgramKind,
    /// Optional `--state-dir` value (always `None` when `allow_state_dir == false`).
    pub state_dir: Option<String>,
}

/// Verifies that an SCM `lpBinaryPathName` is strictly quoted (`TM-39`) and targets either `ownrmm-agent.exe` or
/// `ownrmm-agent.rollback.exe` inside the exact same directory as `canonical_exe` (`PK-12`, `PK-18`).
#[must_use]
pub fn classify_service_command(cmd: &str, canonical_exe: &str, allow_state_dir: bool) -> Option<ServiceProgramTarget> {
    let parsed = verify_quoted_service_command(cmd.trim_end()).ok()?;
    if !allow_state_dir && parsed.state_dir.is_some() {
        return None;
    }
    let (want_dir, _) = canonical_exe.rsplit_once('\\')?;
    let (got_dir, got_file) = parsed.exe_path.rsplit_once('\\')?;
    if !got_dir.eq_ignore_ascii_case(want_dir) {
        return None;
    }
    let kind = if got_file.eq_ignore_ascii_case(PROGRAM_FILE) {
        ServiceProgramKind::Canonical
    } else if got_file.eq_ignore_ascii_case(ROLLBACK_PROGRAM_FILE) {
        ServiceProgramKind::Rollback
    } else {
        return None;
    };
    Some(ServiceProgramTarget { kind, state_dir: parsed.state_dir })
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
    /// The enrollment token. It can be missing only beside a trust line: an enrolled PC needs none to join.
    pub token: Option<EnrollmentToken>,
    /// What it says about signed-script mode.
    pub trust: Asked,
    /// How a lab build reaches a lab server.
    #[cfg(feature = "dev-ca")]
    pub lab: LabRoute,
}

/// What an installation is told about signed-script mode (`PK-24`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum Asked {
    /// Nothing.
    #[default]
    Nothing,
    /// To go without it.
    Unsigned,
    /// To trust this.
    Join(Box<TrustAnchor>),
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
/// [`Refusal::InputInvalid`] for anything that is not exactly one of the lines it can hold. A trust line that is wrong is
/// never skipped: the PC would run unsigned scripts although somebody meant to protect it.
pub fn parse_enroll_input(raw: &[u8]) -> Result<EnrollInput, Refusal> {
    let invalid = |_| Refusal::InputInvalid;
    if raw.len() > MAX_ENROLL_INPUT_BYTES {
        return Err(Refusal::InputInvalid);
    }
    let text = std::str::from_utf8(raw).map_err(|_| Refusal::InputInvalid)?;
    let mut token = None;
    let mut trust = Asked::Nothing;
    #[cfg(feature = "dev-ca")]
    let mut lab = LabRoute::default();
    let lines = text.trim_start_matches('\u{feff}').lines().map(str::trim).filter(|line| !line.is_empty());
    for line in lines {
        if line.starts_with(TRUST_LINE) && trust == Asked::Nothing {
            trust = Asked::Join(Box::new(TrustAnchor::parse(line).map_err(invalid)?));
            continue;
        }
        if line == ALLOW_UNSIGNED && trust == Asked::Nothing {
            trust = Asked::Unsigned;
            continue;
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
    if token.is_none() && !matches!(trust, Asked::Join(_)) {
        return Err(Refusal::InputInvalid);
    }
    Ok(EnrollInput {
        token,
        trust,
        #[cfg(feature = "dev-ca")]
        lab,
    })
}

/// What an installation does about signed-script mode (`PK-24`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TrustPlan {
    /// What the configuration says afterwards.
    pub text: TrustText,
    /// The record to write, when the PC joins.
    join: Option<TrustRecord>,
    /// What an undo does about that record.
    undo: &'static str,
    /// Whether the PC is in the mode afterwards.
    pub in_mode: bool,
}

/// Decides it, from what is on the PC and what was asked. It changes nothing.
///
/// # Errors
///
/// [`Refusal::TrustMissing`] for a first enrollment that says neither, and [`Refusal::OtherTrust`] for a trust text that
/// is not the one in force, or beside a record that cannot be read.
pub fn plan_trust(
    storage: &dyn Storage,
    text: &TrustText,
    enrolled: bool,
    asked: &Asked,
    wall_ms: u64,
) -> Result<TrustPlan, Refusal> {
    // Nothing here depends on the monotonic clock: the record is read and written in one moment.
    let trust = Trust::read(storage, text, 0);
    let nothing = |text: &TrustText, in_mode| TrustPlan { text: text.clone(), join: None, undo: JOIN_NEW, in_mode };
    let in_mode = !matches!(trust, Trust::Out(_));
    let Asked::Join(anchor) = asked else {
        if in_mode || enrolled || matches!(trust, Trust::Out(Some(_))) || *text != TrustText::Absent {
            return Ok(nothing(text, in_mode));
        }
        return match asked {
            Asked::Unsigned => Ok(nothing(&TrustText::Unsigned, false)),
            _ => Err(Refusal::TrustMissing),
        };
    };
    let (before, mark, undo) = match trust {
        Trust::In(record) if record.anchor().is_some_and(|held| same_trust(held, anchor)) => {
            return Ok(nothing(text, true));
        }
        // A join that was cut off (`SI-9`, item 4). It is not known what ran in between.
        Trust::Unreadable(Some(begun)) if same_trust(&begun, anchor) => (None, true, JOIN_NEW),
        Trust::In(_) | Trust::Unreadable(_) => return Err(Refusal::OtherTrust),
        // A PC that has neither makes its key now, and every statement names that key (`SI-5`).
        Trust::Out(None) => (None, enrolled, JOIN_NEW),
        Trust::Out(Some(record)) => (Some(*record), true, JOIN_LEFT),
    };
    Ok(TrustPlan {
        text: TrustText::Line(anchor.to_string()),
        join: Some(TrustRecord::joining(anchor.as_ref().clone(), before, mark.then_some(wall_ms), 0)),
        undo,
        in_mode: true,
    })
}

impl TrustPlan {
    /// Writes the record, after the configuration (`SI-9`, item 4). The service is stopped.
    ///
    /// # Errors
    ///
    /// [`Refusal::Storage`].
    pub fn carry_out(&self, storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), Refusal> {
        self.join
            .as_ref()
            .map_or(Ok(()), |record| written(storage, TRUST_RECORD_PATH, || record.write(storage, rng, 0)))
    }
}

/// The server has accepted the agent in signed-script mode: a rollback that comes later does not take the PC out of it
/// (`PK-24`, item 2). Does nothing when no installation that made the PC join waits for its end.
///
/// # Errors
///
/// [`Refusal::Storage`]. It is tried again at the next connection.
pub fn keep_join(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), Refusal> {
    match read(storage, UNDO_JOIN, 16)? {
        Some(word) if word != JOIN_KEPT.as_bytes() => {
            write_atomic(storage, UNDO_JOIN, JOIN_KEPT.as_bytes(), rng).map_err(|_| Refusal::Storage)
        }
        _ => Ok(()),
    }
}

/// An administrator is about to change what this PC trusts, on the PC. An installation that waits for its end must not
/// take that back when Windows undoes it later (`PK-24`, item 2). Does nothing when none waits.
///
/// # Errors
///
/// [`Refusal::Storage`]. Then nothing may be changed.
pub fn settle_trust(storage: &dyn Storage, rng: &dyn RandomSource) -> Result<(), Refusal> {
    if !exists(storage, UNDO_RECORD)? {
        return Ok(());
    }
    write_atomic(storage, UNDO_JOIN, JOIN_KEPT.as_bytes(), rng).map_err(|_| Refusal::Storage)
}

/// Whether the agent may erase an input that was left over (`PK-14`). One with a trust line that is not in force may be
/// there for an installation that is still to come.
#[must_use]
pub fn is_left_over(input: &EnrollInput, in_force: Option<&TrustAnchor>) -> bool {
    match &input.trust {
        Asked::Join(anchor) => in_force.is_some_and(|held| same_trust(held, anchor)),
        Asked::Nothing | Asked::Unsigned => true,
    }
}

/// What `Configure` did, for the event log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Configured {
    /// The PC was enrolled already and stays the same device. Otherwise it will enroll with the token it was given.
    pub kept_identity: bool,
    /// The PC is in signed-script mode.
    pub in_mode: bool,
}

/// Secondary removal marker (on Windows, `HKLM\SOFTWARE\OwnRMM Removal`, `Q-266`).
pub trait FallbackRemovalMark {
    /// Whether the fallback removal marker exists for the state folder. Must fail closed on read error.
    ///
    /// # Errors
    ///
    /// [`Refusal::Storage`] if the fallback marker store cannot be read.
    fn is_marked(&self) -> Result<bool, Refusal>;

    /// Clears the fallback removal marker only after state wipe completes.
    ///
    /// # Errors
    ///
    /// [`Refusal::Storage`] if the fallback marker cannot be cleared.
    fn clear(&self) -> Result<(), Refusal>;
}

/// No fallback removal marker (for tests that only exercise disk `removal.pending`).
#[derive(Debug, Default, Clone, Copy)]
pub struct NoFallbackMark;

impl FallbackRemovalMark for NoFallbackMark {
    fn is_marked(&self) -> Result<bool, Refusal> {
        Ok(false)
    }

    fn clear(&self) -> Result<(), Refusal> {
        Ok(())
    }
}

/// Outcome of restoring an intervening program saved aside during rollback (`PK-18`, item 6; `F586`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KeptRestore {
    /// No `.kept` file existed.
    None,
    /// `.kept` and the installed `exe` were both readable and byte-identical; `.kept` may be cleaned up.
    Identical,
    /// `.kept` replaced `exe` cleanly; `.undone` may be cleaned up and the service started.
    Restored,
    /// Reading or renaming failed; `preserve` lists every file that must remain protected and never be deleted
    /// by `settle`, and the service must not be started on the wrong program.
    Unresolved {
        /// Files that `settle` must preserve and protect (always `.kept`, plus `.undone` if `exe` was moved
        /// aside and undoing that move also failed).
        preserve: Vec<PathBuf>,
    },
}

/// Portable file and service hooks for [`restore_kept_program`] (`PK-18`, item 6; `F586`).
pub trait KeptRestoreOps {
    /// Whether `path` exists.
    fn exists(&self, path: &Path) -> bool;
    /// Reads `path`, returning `None` if it cannot be read.
    fn read_program(&self, path: &Path) -> Option<Vec<u8>>;
    /// Stops the agent service before moving `exe`.
    fn stop_service(&mut self);
    /// Renames `from` to `to`, returning whether the rename succeeded.
    fn rename(&mut self, from: &Path, to: &Path) -> bool;
}

/// Decides and executes restoration of an intervening program saved aside in `kept` (`PK-18`, item 6; `F586`).
///
/// Never treats an unreadable `kept` or `exe` as identical, never drops `kept` (or `aside` when undo also
/// fails) on failure, and never reports [`KeptRestore::Restored`] unless `kept` is actually moved onto `exe`.
pub fn restore_kept_program(exe: &Path, kept: &Path, aside: &Path, ops: &mut impl KeptRestoreOps) -> KeptRestore {
    if !ops.exists(kept) {
        return KeptRestore::None;
    }
    let Some(kept_bytes) = ops.read_program(kept) else {
        return KeptRestore::Unresolved { preserve: vec![kept.to_path_buf()] };
    };
    if ops.exists(exe) {
        let Some(exe_bytes) = ops.read_program(exe) else {
            return KeptRestore::Unresolved { preserve: vec![kept.to_path_buf()] };
        };
        if exe_bytes == kept_bytes {
            return KeptRestore::Identical;
        }
        ops.stop_service();
        if !ops.rename(exe, aside) {
            return KeptRestore::Unresolved { preserve: vec![kept.to_path_buf()] };
        }
        if ops.rename(kept, exe) {
            return KeptRestore::Restored;
        }
        if ops.rename(aside, exe) {
            KeptRestore::Unresolved { preserve: vec![kept.to_path_buf()] }
        } else {
            KeptRestore::Unresolved { preserve: vec![kept.to_path_buf(), aside.to_path_buf()] }
        }
    } else {
        // Recovery retry after an earlier attempt moved `exe` to `aside` and failed both `kept -> exe` and undo.
        ops.stop_service();
        if ops.rename(kept, exe) {
            KeptRestore::Restored
        } else {
            let mut preserve = vec![kept.to_path_buf()];
            if ops.exists(aside) {
                preserve.push(aside.to_path_buf());
            }
            KeptRestore::Unresolved { preserve }
        }
    }
}

/// Outcome of immediate rollback recovery when Windows Installer left the previous program waiting for restart
/// (`PK-17`, `PK-18` items 2–3, `Q-246`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RollbackRestore {
    /// Canonical `exe` already matches `way_back`; pending renames and rollback leftovers may be cleared.
    AlreadyCanonical,
    /// `exe` was unlocked and replaced in place by a verified copy of `way_back` (with `way_back` itself still intact
    /// until the caller retargets SCM and clears `PendingFileRenameOperations` first).
    RestoredInPlace,
    /// `exe` stayed held open; `rollback_exe` holds a custody- and hash-verified copy of `way_back` ready for immediate
    /// service execution while keeping `way_back`, `.back`, and scheduled delete+rename intact.
    RunningRollbackCopy {
        /// The `PendingFileRenameOperations` source file (`way_back`) to keep protected.
        way_back: PathBuf,
        /// The protected rollback executable (`ownrmm-agent.rollback.exe`) staged for immediate service execution.
        rollback_exe: PathBuf,
    },
    /// Staging or reading failed (for example disk full or unreadable `way_back`); preserve the `PK-18` deferred
    /// fallback (`way_back`, `.back`, scheduled delete+rename, event 104).
    FallbackDeferred {
        /// The `PendingFileRenameOperations` source file (`way_back`) to keep protected.
        way_back: PathBuf,
    },
}

/// Portable file and service hooks for [`restore_waiting_program`] (`PK-17`, `PK-18` items 2–3, `Q-246`).
pub trait RollbackRestoreOps {
    /// Reads a non-reparse regular program file, returning `None` if unreadable or not a plain file.
    fn read_program(&self, path: &Path) -> Option<Vec<u8>>;
    /// Stops the agent service before moving or replacing binaries.
    fn stop_service(&mut self);
    /// Moves `exe` aside to `aside`. When `wait_for_unlock` is true, retries up to `PK-28` (20 s); when false, tries
    /// once immediately.
    fn rename_exe_aside(&mut self, exe: &Path, aside: &Path, wait_for_unlock: bool) -> bool;
    /// Atomically stages `bytes` onto `dest` (same-directory no-follow temp file, sync, `SDDL_PROGRAM_FILE`, rename,
    /// and post-rename custody + SHA-256 read-back verification).
    fn stage_program(&mut self, dest: &Path, bytes: &[u8]) -> bool;
    /// Moves `from` onto `to` (used to restore `aside` back onto `exe` if in-place staging fails).
    fn rename_into_place(&mut self, from: &Path, to: &Path) -> bool;
    /// Checks whether an existing `path` already passes no-follow custody checks and matches `want`.
    fn verify_existing_copy(&self, path: &Path, want: Sha256Hex) -> bool;
}

/// Crash-safe immediate rollback recovery (`PK-17`, `PK-18` items 2–3, `Q-246`).
///
/// 1. Never deletes or moves `way_back` itself (so a power cut before clearing `PendingFileRenameOperations` leaves
///    `way_back` intact for SMSS at the next boot).
/// 2. If `exe` is unlocked, copies `way_back` atomically onto `exe` (reverting `aside -> exe` on copy failure).
/// 3. If `exe` stays held open against deletion/rename, stages (or reuses a verified matching) `rollback_exe` so
///    `OwnRMMAgent` can start the previous agent immediately while preserving the `PK-18` deferred fallback.
pub fn restore_waiting_program(
    exe: &Path,
    way_back: &Path,
    aside: &Path,
    rollback_exe: &Path,
    wait_for_unlock: bool,
    ops: &mut impl RollbackRestoreOps,
) -> RollbackRestore {
    let Some(way_back_bytes) = ops.read_program(way_back) else {
        return RollbackRestore::FallbackDeferred { way_back: way_back.to_path_buf() };
    };
    let want_hash = Sha256Hex::of(&way_back_bytes);
    if ops.read_program(exe).is_some_and(|exe_bytes| Sha256Hex::of(&exe_bytes) == want_hash) {
        return RollbackRestore::AlreadyCanonical;
    }

    ops.stop_service();
    if ops.rename_exe_aside(exe, aside, wait_for_unlock) {
        if ops.stage_program(exe, &way_back_bytes) {
            return RollbackRestore::RestoredInPlace;
        }
        // Staging onto `exe` failed (e.g. disk full): try to put `aside` back so `exe` is not missing, then fall
        // through to immediate rollback (which may still reuse an already-staged matching `rollback_exe`).
        let _ = ops.rename_into_place(aside, exe);
    }

    if ops.verify_existing_copy(rollback_exe, want_hash) || ops.stage_program(rollback_exe, &way_back_bytes) {
        RollbackRestore::RunningRollbackCopy {
            way_back: way_back.to_path_buf(),
            rollback_exe: rollback_exe.to_path_buf(),
        }
    } else {
        RollbackRestore::FallbackDeferred { way_back: way_back.to_path_buf() }
    }
}

/// Decides and writes (`PK-12`, `PK-13`, `PK-15`). Until it has decided, it changes nothing.
///
/// `clear` deletes everything in the state folder but the names it is given, and what is left of an update. It is used when a
/// removal was not finished. `note` is there while an update of the agent is not over, and tells its recovery service of this
/// installation (`PK-26`).
///
/// # Errors
///
/// The [`Refusal`] that applies. The caller runs [`undo`] after any failure, which Windows Installer does as well.
pub fn configure(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    request: &SetupRequest,
    input: Option<EnrollInput>,
    wall_ms: u64,
    clear: &dyn Fn(&[&str]) -> Result<(), Refusal>,
    note: Option<&dyn Fn() -> Result<(), Refusal>>,
) -> Result<Configured, Refusal> {
    configure_with_fallback(storage, rng, request, input, wall_ms, clear, note, &NoFallbackMark)
}

/// Variant of [`configure`] checking and clearing both disk `removal.pending` and a fallback removal marker
/// (`PK-13`, `Q-266`).
///
/// # Errors
///
/// The [`Refusal`] that applies. If either removal-marker check cannot be read, fails closed with [`Refusal::Storage`]
/// without modifying state.
#[allow(clippy::too_many_arguments)]
pub fn configure_with_fallback(
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    request: &SetupRequest,
    input: Option<EnrollInput>,
    wall_ms: u64,
    clear: &dyn Fn(&[&str]) -> Result<(), Refusal>,
    note: Option<&dyn Fn() -> Result<(), Refusal>>,
    fallback: &dyn FallbackRemovalMark,
) -> Result<Configured, Refusal> {
    // An undo record that a finished installation left leads back to before that installation. Nobody wants to go there.
    if request.finished_before {
        drop_undo(storage)?;
    }
    // The server has been told that this device is gone, or is about to be (PK-19, Q-266). It cannot come back.
    // Evaluate both disk and fallback checks before combining so an unreadable check on either side fails closed.
    let on_disk = exists(storage, REMOVAL_MARK)?;
    let in_fallback = fallback.is_marked()?;
    let removed = on_disk || in_fallback;
    let old = match read(storage, CONFIG_FILE_NAME, MAX_CONFIG_BYTES)? {
        // A finished device says only which server a repair means.
        Some(_) if removed && !request.server.is_empty() => None,
        Some(raw) => Some(ServiceConfig::parse_bytes(&raw).map_err(|_| Refusal::SettingsInvalid)?),
        None => None,
    };
    let identity = if removed { IdentityState::Unenrolled } else { read_identity_state(storage)? };
    let enrolled = identity.device_id().is_some();
    let mut new = settings(request, old.as_ref(), input.as_ref())?;
    let same_server = old.as_ref().is_some_and(|old| old.origin.host() == new.origin.host());
    if enrolled && !same_server {
        return Err(Refusal::OtherServer);
    }
    let asked = input.as_ref().map(|input| input.trust.clone()).unwrap_or_default();
    // PR-133: a device that has not been told it is revoked does not use a token.
    let token = if identity.is_active_enrolled() { None } else { input.and_then(|input| input.token) };
    let waiting = !removed && same_server && exists(storage, ENROLL_TOKEN_FILE_NAME)?;
    if !enrolled && token.is_none() && !waiting {
        return Err(Refusal::InputMissing);
    }
    // What is left of a removed agent is erased below, its record with everything else (PK-24, item 3).
    let nothing_there = SimulatedStorage::new();
    let (place, text) =
        if removed { (&nothing_there as &dyn Storage, &TrustText::Absent) } else { (storage, &new.trust) };
    let plan = plan_trust(place, text, enrolled, &asked, wall_ms)?;
    new.trust.clone_from(&plan.text);
    // SI-10: an older program would not start with it, and may be on its way back.
    if note.is_some() && plan.join.is_some() {
        return Err(Refusal::UpdateOpen);
    }

    if removed {
        // The clean-up of a console's removal may still be at work, and deletes until the mark is gone. It also holds the
        // mark open meanwhile. So the token is not written before the mark is gone, and it has to be gone by our own hand.
        // The configuration is there all the while: a repair after a cut needs its server. It is the new one already, or
        // a rollback would bring back the proxy and the pins of a device that is finished.
        drop_undo(storage)?;
        clear(&[ENROLL_INPUT_FILE_NAME, REMOVAL_MARK, CONFIG_FILE_NAME, PROOF_FILE_NAME])?;
        write_config(storage, rng, &new)?;
        if on_disk {
            take_away(storage, REMOVAL_MARK).map_err(|_| Refusal::Storage)?;
        }
        if in_fallback {
            fallback.clear()?;
        }
    }
    begin_undo(storage, rng, enrolled)?;
    if let Some(note) = note {
        note()?;
    }
    if plan.join.is_some() {
        write(storage, UNDO_JOIN, plan.undo.as_bytes(), rng)?;
    }
    if !removed && old.as_ref() != Some(&new) {
        write_config(storage, rng, &new)?;
    }
    plan.carry_out(storage, rng)?;
    if let Some(token) = token {
        write(storage, ENROLL_TOKEN_FILE_NAME, token.expose().as_bytes(), rng)?;
    }
    Ok(Configured { kept_identity: enrolled, in_mode: plan.in_mode })
}

/// Whether an unfinished removal is marked either on disk (`removal.pending`) or in the fallback removal marker
/// (`Q-266`, `PK-13`).
///
/// Evaluates both checks and fails closed if either cannot be read.
///
/// # Errors
///
/// [`Refusal::Storage`].
pub fn has_unfinished_removal(storage: &dyn Storage, fallback: &dyn FallbackRemovalMark) -> Result<bool, Refusal> {
    let on_disk = exists(storage, REMOVAL_MARK)?;
    let in_fallback = fallback.is_marked()?;
    Ok(on_disk || in_fallback)
}

fn write_config(storage: &dyn Storage, rng: &dyn RandomSource, config: &ServiceConfig) -> Result<(), Refusal> {
    let raw = config.to_canonical_bytes().map_err(|_| Refusal::SettingsInvalid)?;
    write(storage, CONFIG_FILE_NAME, &raw, rng)
}

/// Writes a file that something may have open at this moment, the old one or the new one.
///
/// # Errors
///
/// [`Refusal::Storage`].
pub fn write(storage: &dyn Storage, name: &str, bytes: &[u8], rng: &dyn RandomSource) -> Result<(), Refusal> {
    written(storage, name, || write_atomic(storage, name, bytes, rng))
}

fn written(
    storage: &dyn Storage,
    name: &str,
    mut write: impl FnMut() -> Result<(), StoreError>,
) -> Result<(), Refusal> {
    let in_use = |err: &StoreError| matches!(err, StoreError::Storage(err) if is_in_use(err));
    let patience = Patience::new();
    let mut tries = 0;
    let result = patience.repeat(in_use, || {
        tries += 1;
        write()
    });
    if result.is_err() || tries > 1 {
        // A try that failed can leave its new file, if that was open too. It can hold the token.
        let (dir, file) = name.rsplit_once('/').unwrap_or(("", name));
        let left = storage.list_dir(dir).unwrap_or_default();
        for left in left.iter().filter(|left| left.starts_with(&format!("{file}.tmp."))) {
            let path = if dir.is_empty() { left.clone() } else { format!("{dir}/{left}") };
            let _ = patience.repeat(is_in_use, || storage.remove_file(&path));
        }
    }
    result.map_err(|_| Refusal::Storage)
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
            // Whom the PC trusts has nothing to do with the server's name.
            trust: old.map(|old| old.trust.clone()).unwrap_or_default(),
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
    // Left by one that was cut off while it was being forgotten. It says nothing about this one.
    remove(storage, UNDO_JOIN)?;
    let mut record = String::from("ownrmm-setup-undo-v1\n");
    for (name, copy, limit) in
        [(CONFIG_FILE_NAME, UNDO_CONFIG, MAX_CONFIG_BYTES), (ENROLL_TOKEN_FILE_NAME, UNDO_TOKEN, MAX_TOKEN_BYTES)]
    {
        if let Some(bytes) = read(storage, name, limit)? {
            write(storage, copy, &bytes, rng)?;
            record.push_str(name);
            record.push('\n');
        }
    }
    if enrolled {
        record.push_str(IDENTITY_CACHE_PATH);
        record.push('\n');
    }
    write(storage, UNDO_RECORD, record.as_bytes(), rng)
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
        // server, and the configuration that belongs to it stays, so that the next try goes on with it. The same goes for
        // a PC that the server has accepted in signed-script mode since (PK-24, item 2).
        let joined = read(storage, UNDO_JOIN, 16)?;
        let enrolled = read_identity_state(storage)?.device_id().is_some();
        let settled = !had(IDENTITY_CACHE_PATH) && enrolled || joined.as_deref() == Some(JOIN_KEPT.as_bytes());
        // The record goes before the configuration: a cut in between leaves a PC that runs nothing.
        match joined.as_deref() {
            _ if settled => {}
            Some(word) if word == JOIN_NEW.as_bytes() => {
                remove(storage, TRUST_RECORD_PATH)?;
                remove(storage, FLOOR_ENGAGED_PATH)?;
            }
            Some(word) if word == JOIN_LEFT.as_bytes() => {
                if let Ok(Some(record)) = TrustRecord::read(storage, 0) {
                    let record = record.left();
                    written(storage, TRUST_RECORD_PATH, || record.write(storage, rng, 0))?;
                }
            }
            Some(_) => return Err(Refusal::Storage),
            None => {}
        }
        for (name, copy, limit) in
            [(CONFIG_FILE_NAME, UNDO_CONFIG, MAX_CONFIG_BYTES), (ENROLL_TOKEN_FILE_NAME, UNDO_TOKEN, MAX_TOKEN_BYTES)]
        {
            if settled {
                // A device has no use for a token. A PC that is not enrolled still needs the one it has.
                if name == ENROLL_TOKEN_FILE_NAME && enrolled {
                    remove(storage, name)?;
                }
            } else if had(name) {
                let bytes = read(storage, copy, limit)?.ok_or(Refusal::Storage)?;
                write(storage, name, &bytes, rng)?;
            } else {
                remove(storage, name)?;
            }
        }
    }
    drop_undo(storage).map_err(Refusal::from)
}

/// Forgets the undo record: the installation has succeeded.
///
/// # Errors
///
/// Why some of it is still there. `InterruptedReplace` if another program had it open all the while.
pub fn drop_undo(storage: &dyn Storage) -> Result<(), StorageError> {
    // The record goes first. Without it, the copies beside it mean nothing.
    let patience = Patience::new();
    let gone = |result| match result {
        Err(StorageError::NotFound) => Ok(()),
        result => result,
    };
    for name in [UNDO_RECORD, UNDO_JOIN, UNDO_TOKEN, UNDO_CONFIG] {
        gone(patience.repeat(is_in_use, || storage.remove_file(name)))?;
    }
    // A file that was just deleted can keep its name, and the folder with it, as long as something has it open.
    gone(patience.repeat(is_in_use, || storage.remove_dir(UNDO_DIR)))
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
    Patience::new().repeat(is_in_use, || storage.remove_file(name))
}

/// Runs an installation, its rollback and its success against a simulated folder (`ownrmm-agent self-check`).
///
/// # Errors
///
/// What went wrong.
pub fn self_check_portable() -> Result<(), String> {
    use ownrmm_agent_core::sim::SimulatedRandom;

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
        let input = parse_enroll_input(format!("{}\n{ALLOW_UNSIGNED}", token.expose()).as_bytes())?;
        let clear = |keep: &[&str]| clear_simulated(&storage, keep);
        configure(&storage, &rng, &request, Some(input.clone()), 0, &clear, None)?;
        undo(&storage, &rng)?;
        let undone = !exists(&storage, ENROLL_TOKEN_FILE_NAME)? && !exists(&storage, CONFIG_FILE_NAME)?;
        let done = configure(&storage, &rng, &request, Some(input.clone()), 0, &clear, None)?;
        let unmarked = !has_unfinished_removal(&storage, &NoFallbackMark)?;
        settle_trust(&storage, &rng)?;
        keep_join(&storage, &rng)?;
        drop_undo(&storage)?;
        Ok(undone
            && unmarked
            && !done.kept_identity
            && !done.in_mode
            && is_left_over(&input, None)
            && exists(&storage, ENROLL_TOKEN_FILE_NAME)?)
    };
    struct EmptyKeptOps;
    impl KeptRestoreOps for EmptyKeptOps {
        fn exists(&self, _: &Path) -> bool {
            false
        }
        fn read_program(&self, _: &Path) -> Option<Vec<u8>> {
            None
        }
        fn stop_service(&mut self) {}
        fn rename(&mut self, _: &Path, _: &Path) -> bool {
            false
        }
    }
    if restore_kept_program(Path::new("a.exe"), Path::new("a.exe.kept"), Path::new("a.exe.undone"), &mut EmptyKeptOps)
        != KeptRestore::None
    {
        return Err("setup kept-restore self-check failed".to_owned());
    }
    struct EmptyRollbackOps;
    impl RollbackRestoreOps for EmptyRollbackOps {
        fn read_program(&self, _: &Path) -> Option<Vec<u8>> {
            None
        }
        fn stop_service(&mut self) {}
        fn rename_exe_aside(&mut self, _: &Path, _: &Path, _: bool) -> bool {
            false
        }
        fn stage_program(&mut self, _: &Path, _: &[u8]) -> bool {
            false
        }
        fn rename_into_place(&mut self, _: &Path, _: &Path) -> bool {
            false
        }
        fn verify_existing_copy(&self, _: &Path, _: Sha256Hex) -> bool {
            false
        }
    }
    let expected_fallback = RollbackRestore::FallbackDeferred { way_back: PathBuf::from("b.tmp") };
    if restore_waiting_program(
        Path::new("a.exe"),
        Path::new("b.tmp"),
        Path::new("a.exe.undone"),
        Path::new(ROLLBACK_PROGRAM_FILE),
        false,
        &mut EmptyRollbackOps,
    ) != expected_fallback
    {
        return Err("setup rollback-restore self-check failed".to_owned());
    }
    // Windows Installer gives these numbers and texts to the event log, one for each refusal.
    let codes: std::collections::BTreeSet<u8> = Refusal::ALL.iter().map(|refusal| refusal.code()).collect();
    if codes.len() != Refusal::ALL.len() || Refusal::ALL.iter().any(|refusal| !refusal.to_string().ends_with('.')) {
        return Err("setup refusals self-check failed".to_owned());
    }
    let code = RELATED_PRODUCTS.rsplit('\\').next().unwrap_or_default();
    if product_keys(code).is_none() || only_source(r"C:\OwnRMM").0 != r"n;1;C:\OwnRMM\" {
        return Err("setup sources self-check failed".to_owned());
    }
    let removal: Vec<u16> = format!(r"\??\C:\OwnRMM\{REMOVAL_DIR}").encode_utf16().chain([0, 0, 0]).collect();
    let way_back: Vec<u16> = "C:\\OwnRMM\\a.exe\0\0C:\\OwnRMM\\b.tmp\0C:\\OwnRMM\\a.exe\0\0"
        .replace("C:", r"\??\C:")
        .encode_utf16()
        .collect();
    let old = scheduled_for(&way_back, r"C:\OwnRMM\a.exe");
    if drop_scheduled(&removal, r"C:\OwnRMM", &[]) != Some(Vec::new())
        || old != [r"C:\OwnRMM\b.tmp"]
        || drop_scheduled(&way_back, r"C:\OwnRMM", &old).is_some()
        || !has_scheduled_for_program(&way_back, r"C:\OwnRMM\a.exe")
        || drop_scheduled_renames(&way_back, r"C:\OwnRMM", Some(r"C:\OwnRMM\a.exe")).is_none()
        || parse_way_back_name("TB1.tmp") != Some("TB1.tmp")
        || parse_way_back_name(r"..\a.exe").is_some()
        || classify_service_command(
            &format!("\"C:\\OwnRMM\\{ROLLBACK_PROGRAM_FILE}\" service"),
            r"C:\OwnRMM\ownrmm-agent.exe",
            false,
        ) != Some(ServiceProgramTarget { kind: ServiceProgramKind::Rollback, state_dir: None })
    {
        return Err("setup scheduled-renames self-check failed".to_owned());
    }
    match run() {
        Ok(true) => Ok(()),
        Ok(false) => Err("setup self-check left the wrong files".to_owned()),
        Err(refusal) => Err(format!("setup self-check failed: {refusal}")),
    }
}

/// The three `keep` lists used by `finish_console_removal` so `config.json` is strictly deleted before
/// `trust.cache` regardless of `fs::read_dir` order (`PF-23`, item 1; `PR-274`, item 4).
#[cfg(any(windows, test))]
#[must_use]
pub const fn removal_keep_passes() -> [&'static [&'static str]; 3] {
    [
        &[REMOVAL_MARK, PROOF_FILE_NAME, CONFIG_FILE_NAME, TRUST_RECORD_PATH, FLOOR_ENGAGED_PATH],
        &[REMOVAL_MARK, PROOF_FILE_NAME, TRUST_RECORD_PATH, FLOOR_ENGAGED_PATH],
        &[REMOVAL_MARK, PROOF_FILE_NAME],
    ]
}

/// Executes [`removal_keep_passes`] in order, stopping immediately on the first error so a failure in pass 1 or 2
/// leaves `trust.cache` intact (`PF-23`, item 1; `PR-274`, item 4).
///
/// # Errors
///
/// The first error returned by `clear_pass`.
#[cfg(any(windows, test))]
pub fn clear_state_three_pass<E>(mut clear_pass: impl FnMut(&[&str]) -> Result<(), E>) -> Result<(), E> {
    for keep in removal_keep_passes() {
        clear_pass(keep)?;
    }
    Ok(())
}

#[cfg(test)]
#[path = "msi_setup_tests.rs"]
mod tests;
