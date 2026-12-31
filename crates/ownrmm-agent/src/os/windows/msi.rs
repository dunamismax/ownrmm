//! The Windows side of the installer package's actions (`P4.4b1`, `PK-8` to `PK-23`).
//!
//! Windows Installer runs these as `LocalSystem`. [`msi_setup`] decides and writes. This checks who owns what, through
//! open handles, and touches the input, the program's folder, the service and the event log.

#![expect(unsafe_code, reason = "Win32 file, service and event log calls live under crates/ownrmm-agent/src/os/")]

use std::cell::Cell;
use std::ffi::OsStr;
use std::fmt;
use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::{Duration, Instant, SystemTime};

use ownrmm_agent_core::clock::{OsRandom, RandomSource as _, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody, KeySlot, PolicyCacheCustody, Storage, StorageError};
use ownrmm_agent_core::store::{IDENTITY_CACHE_PATH, StoreError, read_identity_state_strict};
use ownrmm_agent_core::update::handover::{AbolishOutcome, abolish, beside, delete_leftovers, lowest_for_package};
use ownrmm_agent_core::update::recovery::{AgentService, Place};
use ownrmm_agent_core::update::transaction::{NOTE_FILE, PackageNote};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::uninstall::{DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallMechanism};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_READ, GENERIC_WRITE,
    GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_BEGIN, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
    FILE_WRITE_ATTRIBUTES, FileBasicInfo, FlushFileBuffers, OPEN_EXISTING, READ_CONTROL, ReadFile,
    SetFileInformationByHandle, SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};

use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, REG_EXPAND_SZ, RegDeleteKeyValueW, RegSetKeyValueW};

use super::acl::{
    AclPolicy, CustodyError, SDDL_PROGRAM_DIR, apply_protected_dacl, handle_is_directory, handle_is_reparse_point,
    is_current_process_local_system, map_win32_error, open_no_follow, verify_ancestors, verify_handle_custody,
    verify_path_custody,
};
use super::deleting::{Stuck, delete_by_handle, error_code, remove, why};
use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero, to_wide_null};
use super::own_folder;
use super::process::windows_system_directory;
use super::recovery::{WindowsPlace, is_registered};
use super::registry::{enum_hklm_value_names, hklm_key_exists, rewrite_hklm_multi_sz};
use super::removal_mark::{self, WindowsFallbackMark};
use super::service::{
    DEFAULT_STATE_DIR, disable_service_for_fail_closed, query_service_config, retarget_and_tune_registered_service,
    retarget_service_preserving_state_dir, start_and_watch, stop_service, tune_registered_service,
};
use super::storage::WindowsStorage;
use super::uninstall::{report_local_uninstall_as_system, windows_actor_from_sid};
use super::update::{installer_at_work, update_is_there};
use crate::os::DEFAULT_SERVICE_NAME;
use crate::os::msi_setup::{
    self, ENROLL_INPUT_FILE_NAME, ENROLL_TOKEN_FILE_NAME, EnrollInput, KeptRestore, KeptRestoreOps,
    MAX_ENROLL_INPUT_BYTES, MsiStep, PROOF_FILE_NAME, Patience, REMOVAL_DIR, REMOVAL_MARK, ROLLBACK_PROGRAM_FILE,
    Refusal, RollbackRestore, RollbackRestoreOps, ServiceProgramKind, SetupRequest, classify_service_command,
    parse_way_back_name,
};
use crate::os::recovery_command::{PROGRAM_FILE, update_folder};

/// The event source that the package registers (`PK-23`).
const EVENT_SOURCE: &str = "OwnRMM";
const EVENT_INSTALLED: u32 = 100;
const EVENT_KEPT: u32 = 101;
const EVENT_REMOVED: u32 = 102;
const EVENT_REMOVED_OFFLINE: u32 = 103;
const EVENT_WAITS_FOR_RESTART: u32 = 104;
/// A policy was refused by the protection floor (`PF-3`). Disjoint from setup (100–104), [`Refusal`] (110–131), and
/// recovery (140–141).
pub(super) const EVENT_POLICY_REFUSED: u32 = 150;
/// What `ownrmm-agent.exe` is called while it waits for its deletion. The clean-up script knows the name too.
const REMOVED_EXTENSION: &str = "exe.removed";
/// What the program of a failed upgrade or repair is called until the last rollback action deletes it.
const UNDONE_EXTENSION: &str = "exe.undone";
/// The program that somebody has put in place since, while the installation that is taken back now was cut off (`PK-18`, item 6).
const KEPT_EXTENSION: &str = "exe.kept";
/// Says between two rollback actions that the program in place is the old one. The last one deletes it.
const STAYS_EXTENSION: &str = "exe.stays";
/// Holds the name of the file that is the way back after a failed installation (`PK-18`), as long as there is one.
const WAY_BACK_EXTENSION: &str = "exe.back";
/// Short-lived marker written when `make_room` exhausts `PK-28` on a held replacement so later rollback steps try once
/// without repeating the 20-second wait (`PK-18`, item 2).
const HELD_EXTENSION: &str = "exe.held";
/// Maximum age for [`HELD_EXTENSION`] before it is treated as stale from an earlier cut-off rollback.
const HELD_MAX_AGE: Duration = Duration::from_secs(60);

/// The copy of the program that finishes a removal, in [`REMOVAL_DIR`]. The package's last action deletes it by this name.
const REMOVAL_PROGRAM: &str = "ownrmm-agent.exe";
/// Third-party software notices shipped beside `ownrmm-agent.exe` (`P5.6`, `PK-1`).
pub(super) const NOTICES_FILE: &str = "THIRD-PARTY-NOTICES.txt";

/// Where Windows keeps what it renames and deletes at its next restart.
const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const SCHEDULED: &str = "PendingFileRenameOperations";
const SCHEDULED2: &str = "PendingFileRenameOperations2";

/// Protects the program itself. Every user may run it.
pub(super) const SDDL_PROGRAM_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)";

/// A refusal, and for something that could not be deleted what stood in the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stopped {
    refusal: Refusal,
    stuck: Option<Stuck>,
    /// The version that a package needs to have here (`PK-25`).
    needed: Option<Version>,
}

impl Stopped {
    fn by(refusal: Refusal, stuck: impl Into<Stuck>) -> Self {
        Self { refusal, stuck: Some(stuck.into()), needed: None }
    }
}

impl From<Refusal> for Stopped {
    fn from(refusal: Refusal) -> Self {
        Self { refusal, stuck: None, needed: None }
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal.fmt(f)?;
        self.needed.map_or(Ok(()), |needed| write!(f, " This PC needs version {needed}."))?;
        self.stuck.map_or(Ok(()), |stuck| write!(f, " {stuck}"))
    }
}

/// Runs one action. What went wrong is written to the event log, because Windows Installer shows only that something did.
///
/// # Errors
///
/// The exit code: the event's number.
pub fn run(step: Result<MsiStep, Refusal>, version: Version) -> Result<(), u8> {
    let outcome = step.map_err(Stopped::from).and_then(|step| {
        if !is_current_process_local_system().unwrap_or(false) {
            return Err(Refusal::Arguments.into());
        }
        match step {
            MsiStep::Configure { request, image, version: package } => configure(&request, image, &package, version),
            MsiStep::Undo { stop, alone, image } => undo(stop, alone, image),
            MsiStep::MakeRoom { image } => {
                make_room(image);
                Ok(())
            }
            MsiStep::DropRepairSchedule { image } => {
                drop_repair_schedule(image);
                Ok(())
            }
            MsiStep::Start => start(),
            MsiStep::Commit { input } => commit(&input),
            MsiStep::PrepareRemoval => prepare_removal(),
            MsiStep::UndoRemoval { before_stop } => undo_removal(before_stop),
            MsiStep::FinishRemoval { user_sid } => finish_removal(&user_sid, version),
            MsiStep::FinishConsoleRemoval { state_dir } => {
                let exe = std::env::current_exe().map_err(|_| Refusal::RemovalIncomplete)?;
                finish_console_removal(Path::new(&state_dir), &exe)
            }
        }
    });
    outcome.map_err(|stopped| {
        let refusal = stopped.refusal;
        let kind = match refusal {
            Refusal::InputNotErased | Refusal::RemovalIncomplete => EVENTLOG_WARNING_TYPE,
            _ => EVENTLOG_ERROR_TYPE,
        };
        log_event(kind, u32::from(refusal.code()), &stopped.to_string());
        eprintln!("error: {stopped}");
        refusal.code()
    })
}

fn configure(request: &SetupRequest, image: Sha256Hex, package: &str, version: Version) -> Result<(), Stopped> {
    // Windows can skip the commit action of an installation that it calls finished. Its undo record goes before anything
    // here can refuse, or the rollback would go back to before that installation (PK-15).
    if request.finished_before
        && let Ok(Some(storage)) = existing_state()
    {
        drop_undo(&storage)?;
    }

    // Windows Installer may have left the old program in place until the next restart (PK-18).
    let exe = std::env::current_exe().map_err(|_| Refusal::WrongProgram)?;
    let bytes = fs::read(&exe).map_err(|_| Refusal::WrongProgram)?;
    if Sha256Hex::of(&bytes) != image || version.to_string() != package {
        return Err(Refusal::WrongProgram.into());
    }
    drop(bytes);

    let root = Path::new(DEFAULT_STATE_DIR);
    let storage = open_state(root)?;
    let input = match open_input(&input_path(&request.input)?, false)? {
        Some((_, mut raw)) => {
            let input = msi_setup::parse_enroll_input(&raw);
            secure_zero(&mut raw);
            Some(input?)
        }
        None => None,
    };
    // What a removal has left says nothing about the next agent (PK-13, PK-25 item 6, Q-266).
    let fallback_mark = WindowsFallbackMark::new(root);
    let is_removed = msi_setup::has_unfinished_removal(&storage, &fallback_mark)?;
    let mut place = if is_removed { None } else { place_of_update(&exe)? };
    let beside = place.as_ref().and_then(|place| beside(place));
    if !is_removed {
        let lowest = lowest_for_package(&storage, place.as_ref().map(|place| place as &dyn Place)).map_err(|err| {
            // One that is too large is as damaged as any other.
            let later = matches!(&err, StoreError::Storage(why) if *why != StorageError::TooLarge);
            if later { Refusal::Storage } else { Refusal::RecordUnreadable }
        })?;
        if let Some(needed) = lowest.filter(|lowest| version < *lowest) {
            return Err(Stopped { needed: Some(needed), ..Refusal::Older.into() });
        }
    }
    let write_note = || {
        let (Some(place), Some(beside)) = (&place, &beside) else { return Ok(()) };
        PackageNote::begin(PackageNote::read(place.updates()), beside.id.clone(), image)
            .write(place.updates(), &OsRandom)
            .map_err(|_| Refusal::UpdateOpen)
    };
    let stuck = Cell::new(None);
    let clear = |keep: &[&str]| {
        clear_update(&exe, Some(DEFAULT_SERVICE_NAME))
            .map_err(ClearUpdateError::stuck)
            .and_then(|()| {
                // Explicitly zero DPAPI seeds and cached policy before wiping delayed-erasure state (`PK-13`, `Q-261`).
                erase_dpapi_custody(root);
                Patience::new().repeat(Stuck::in_use, || clear_state(root, keep))
            })
            .map_err(|why| {
                stuck.set(Some(why));
                Refusal::Storage
            })
    };
    let done = own_folder::inside(root, || {
        let note = beside.is_some().then_some(&write_note as &dyn Fn() -> Result<(), Refusal>);
        msi_setup::configure_with_fallback(
            &storage,
            &OsRandom,
            request,
            input,
            SystemWallClock.unix_ms(),
            &clear,
            note,
            &fallback_mark,
        )
    })
    .map_err(|stuck| Stopped::by(Refusal::Storage, stuck))?
    .map_err(|refusal| Stopped { stuck: stuck.get(), ..refusal.into() })?;

    // A quarantine has disabled the service. The recovery service does it again if this installation is taken back.
    if beside.is_some()
        && let Some(place) = &mut place
        && matches!(place.agent(), AgentService::There { disabled: true, .. })
    {
        place.enable_agent(true);
    }

    // Drop any stale `.held` marker from a prior cut-off rollback, and spare both the way back of an earlier
    // installation and any existing `ownrmm-agent.rollback.exe` on disk until `Start` succeeds (`PK-12`, `PK-18`).
    clear_held(&exe);
    let keep_scheduled = spared(&exe, image);
    let mut keep_files = keep_scheduled.clone();
    let rollback_exe = exe.with_file_name(ROLLBACK_PROGRAM_FILE);
    if rollback_exe.is_file() {
        keep_files.push(rollback_exe);
    }
    protect_program_with_files(&exe, &keep_scheduled, &keep_files)?;
    let mode = if done.in_mode {
        "This PC is in signed-script mode."
    } else {
        "This PC is not in signed-script mode: it runs whatever its server sends."
    };
    let (event, text) = if done.kept_identity {
        (EVENT_KEPT, "Setup has kept this PC's identity.")
    } else {
        (EVENT_INSTALLED, "Setup has configured the agent. It enrolls when it starts.")
    };
    log_event(EVENTLOG_INFORMATION_TYPE, event, &format!("{text} {mode}"));
    Ok(())
}

/// What there is of an update of the program that is installed here, open or not. `None` if there is nothing.
fn place_of_update(exe: &Path) -> Result<Option<WindowsPlace>, Refusal> {
    if !update_is_there(exe, DEFAULT_SERVICE_NAME) {
        return Ok(None);
    }
    let folder = update_folder(exe).ok_or(Refusal::Storage)?;
    WindowsPlace::open(exe, &folder, DEFAULT_SERVICE_NAME, Path::new(DEFAULT_STATE_DIR), None)
        .map(Some)
        .map_err(|_| Refusal::Storage)
}

/// Whether the recovery service has disabled the agent's (`UP-23`).
fn is_disabled_beside_update(exe: &Path) -> bool {
    place_of_update(exe).ok().flatten().is_some_and(|place| {
        beside(&place).is_some() && matches!(place.agent(), AgentService::There { disabled: true, .. })
    })
}

/// Why [`clear_update`] did not finish (`PK-27`, `PK-28`, `Q-261`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum ClearUpdateError {
    /// Recovery stop or deregistration could not be confirmed; key/identity erasure must be delayed (`Q-261`).
    RecoveryUnconfirmed(Stuck),
    /// Both `PK-27` confirmations succeeded, so ordinary key/identity erasure proceeds, but update leftovers remain.
    LeftoversRemain(Stuck),
}

impl ClearUpdateError {
    const fn stuck(self) -> Stuck {
        match self {
            Self::RecoveryUnconfirmed(stuck) | Self::LeftoversRemain(stuck) => stuck,
        }
    }
}

/// Clears away what an update has left, and with the agent's `service` also one that is not over (`PK-27`).
fn clear_update(program: &Path, service: Option<&str>) -> Result<(), ClearUpdateError> {
    let Some(folder) = update_folder(program) else { return Ok(()) };
    if !folder.exists() && service.is_none_or(|service| !is_registered(service)) {
        return Ok(());
    }
    Patience::new().repeat(
        |err: &ClearUpdateError| err.stuck().in_use(),
        || {
            let outcome = match service {
                Some(service) => match WindowsPlace::to_clear(program, &folder, service) {
                    Some(mut place) => abolish(&mut place),
                    None if is_registered(service) => AbolishOutcome::RecoveryUnconfirmed,
                    None => {
                        if WindowsStorage::for_admin_dir(folder.clone()).is_ok_and(|updates| delete_leftovers(&updates))
                        {
                            AbolishOutcome::Cleared
                        } else {
                            AbolishOutcome::LeftoversRemain
                        }
                    }
                },
                None => {
                    if WindowsStorage::for_admin_dir(folder.clone()).is_ok_and(|updates| delete_leftovers(&updates)) {
                        AbolishOutcome::Cleared
                    } else {
                        AbolishOutcome::LeftoversRemain
                    }
                }
            };
            match outcome {
                AbolishOutcome::Cleared => {
                    // Goes only if nothing else is in it.
                    remove(&folder)
                        .map(drop)
                        .or_else(|stuck| if stuck == Stuck::NotEmpty { Ok(()) } else { Err(stuck) })
                        .map_err(ClearUpdateError::LeftoversRemain)
                }
                AbolishOutcome::LeftoversRemain => {
                    // A file may just be releasing. Each try asks Windows several things.
                    thread::sleep(Duration::from_millis(100));
                    Err(ClearUpdateError::LeftoversRemain(Stuck::InUse))
                }
                AbolishOutcome::RecoveryUnconfirmed => {
                    // The recovery process may just be ending.
                    thread::sleep(Duration::from_millis(100));
                    Err(ClearUpdateError::RecoveryUnconfirmed(Stuck::InUse))
                }
            }
        },
    )
}

/// Zeroes and unlinks `SYSTEM`-only DPAPI device keys and cached policy when `keys/` is present.
fn erase_dpapi_custody(root: &Path) {
    let keys_dir = root.join("keys");
    if !keys_dir.exists() {
        return;
    }
    let patience = Patience::new();
    let in_use = |err: &StorageError| *err == StorageError::InterruptedReplace;
    if let Ok(keys) = WindowsDpapiKeyCustody::for_service(keys_dir) {
        let _ = patience.repeat(in_use, || keys.erase_seed(KeySlot::Active));
        let _ = patience.repeat(in_use, || keys.erase_seed(KeySlot::Pending));
        let _ = patience.repeat(in_use, || keys.erase_policy_record());
    }
}

fn protect_files(exe: &Path) -> Result<(), Refusal> {
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    apply_protected_dacl(dir, SDDL_PROGRAM_DIR).map_err(|_| Refusal::Service)?;
    apply_protected_dacl(exe, SDDL_PROGRAM_FILE).map_err(|_| Refusal::Service)?;
    let notices = dir.join(NOTICES_FILE);
    if is_regular_file_no_follow(&notices) {
        apply_protected_dacl(&notices, SDDL_PROGRAM_FILE).map_err(|_| Refusal::Service)?;
    }
    verify_path_custody(exe, AclPolicy::ProgramBinary, true).map_err(|_| Refusal::Service)
}

/// Protects the installed program and its folder, sets the service's restart rules, and forgets what an earlier
/// installation left for the next restart (`PK-12`, `PK-18`). `keep_scheduled` files stay in both
/// `PendingFileRenameOperations` and the folder; `keep_files` stay on disk only (never kept in pending renames).
fn protect_program_with_files(exe: &Path, keep_scheduled: &[PathBuf], keep_files: &[PathBuf]) -> Result<(), Refusal> {
    protect_files(exe)?;
    for program in keep_scheduled.iter().chain(keep_files.iter()) {
        let _ = apply_protected_dacl(program, SDDL_PROGRAM_FILE);
    }
    settle_with_schedule(exe, keep_scheduled, keep_files)?;
    tune_registered_service(DEFAULT_SERVICE_NAME, exe).map_err(|_| Refusal::Service)
}

/// Forgets what is scheduled for the program's folder, and deletes everything in it but the program. Both spare `keep`.
#[cfg_attr(not(test), expect(dead_code, reason = "used by msi_tests"))]
fn settle(exe: &Path, keep: &[PathBuf]) -> Result<(), Refusal> {
    settle_with_schedule(exe, keep, keep)
}

/// Forgets scheduled renames outside `keep_scheduled`, and deletes files in `exe`'s folder outside `exe`,
/// a regular `THIRD-PARTY-NOTICES.txt`, `keep_scheduled`, `keep_files`, and a valid `ownrmm-agent.exe.back` pointing
/// at a file in `keep_scheduled`.
fn settle_with_schedule(exe: &Path, keep_scheduled: &[PathBuf], keep_files: &[PathBuf]) -> Result<(), Refusal> {
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    forget_scheduled(dir, keep_scheduled)?;
    let record = exe.with_extension(WAY_BACK_EXTENSION);
    let recorded = recorded(exe).filter(|file| keep_scheduled.contains(file)).map(|_| record.as_path());
    let notices = dir.join(NOTICES_FILE);
    let regular_notices = is_regular_file_no_follow(&notices).then_some(notices.as_path());
    let names: Vec<&str> = keep_scheduled
        .iter()
        .chain(keep_files.iter())
        .map(PathBuf::as_path)
        .chain([exe])
        .chain(regular_notices)
        .chain(recorded)
        .filter_map(|path| path.file_name()?.to_str())
        .collect();
    // What is held open all the while stays. Nothing runs it.
    let _ = Patience::new().repeat(Stuck::in_use, || clear_folder(dir, &names));
    Ok(())
}

pub(super) fn forget_scheduled(dir: &Path, keep: &[PathBuf]) -> Result<(), Refusal> {
    let dir = dir.to_str().ok_or(Refusal::Service)?;
    let keep: Vec<String> = keep.iter().filter_map(|path| path.to_str().map(str::to_owned)).collect();
    for name in [SCHEDULED, SCHEDULED2] {
        rewrite_hklm_multi_sz(SESSION_MANAGER, name, |raw| msi_setup::drop_scheduled(raw, dir, &keep))
            .map_err(|_| Refusal::Service)?;
    }
    Ok(())
}

/// Whether either `PendingFileRenameOperations` or `PendingFileRenameOperations2` has any entry (rename or deletion)
/// referencing `program` (`PK-18`, item 3). Fails closed (`Err`) on registry read error.
pub(super) fn has_any_pending_for(program: &Path) -> Result<bool, Refusal> {
    let program = program.to_str().ok_or(Refusal::Service)?;
    let found = Cell::new(false);
    for name in [SCHEDULED, SCHEDULED2] {
        rewrite_hklm_multi_sz(SESSION_MANAGER, name, |raw| {
            if msi_setup::has_scheduled_for_program(raw, program) {
                found.set(true);
            }
            None
        })
        .map_err(|_| Refusal::Service)?;
    }
    Ok(found.get())
}

/// Drops all scheduled renames (`to != ""`) inside `program_dir` from both pending-rename values during removal
/// (`PK-18` item 3, `PK-19`, `PK-21`), preserving a deletion-only entry for `ownrmm-agent.exe` only if it still exists
/// on disk awaiting reboot deletion (exit 3010).
fn drop_scheduled_renames_on_removal(program_dir: Option<&Path>) {
    let Some(dir) = program_dir else { return };
    let Some(dir_str) = dir.to_str() else { return };
    let exe = dir.join(PROGRAM_FILE);
    let keep_delete = fs::symlink_metadata(&exe).is_ok().then(|| exe.to_string_lossy().into_owned());
    for name in [SCHEDULED, SCHEDULED2] {
        let _ = rewrite_hklm_multi_sz(SESSION_MANAGER, name, |raw| {
            msi_setup::drop_scheduled_renames(raw, dir_str, keep_delete.as_deref())
        });
    }
}

/// Brief patience window when `OwnRMMAgent` starts up and cleans a leftover `ownrmm-agent.exe.undone` that a
/// just-exiting `UndoRemoval` process may still be unmapping (`PK-18`, item 2).
pub(super) const STARTUP_UNDONE_WAIT: Duration = Duration::from_secs(2);

/// Deletes a regular non-reparse file without following links, retrying briefly while another process (such as a
/// just-exiting `UndoRemoval` custom action) finishes unmapping it (`PK-18`, items 2–3).
///
/// Refuses reparse points and directories with [`Stuck::NotOurs`] without deleting or following them.
fn remove_regular_file_briefly(path: &Path, wait: Duration) -> Result<bool, Stuck> {
    let deadline = Instant::now() + wait;
    loop {
        let attempt = match open_no_follow(path, DELETE | FILE_READ_ATTRIBUTES) {
            Err(CustodyError::NotFound) => Ok(false),
            Err(CustodyError::PermissionDenied) => Err(why(path, ERROR_ACCESS_DENIED)),
            Err(err) => Err(err.into()),
            Ok(open) => {
                if handle_is_reparse_point(open.raw()) != Ok(false) || handle_is_directory(open.raw()) != Ok(false) {
                    Err(Stuck::NotOurs)
                } else {
                    let deleted = delete_by_handle(&open);
                    drop(open);
                    match deleted {
                        Ok(()) => match fs::symlink_metadata(path) {
                            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(true),
                            _ => Err(Stuck::InUse),
                        },
                        Err(Stuck::Refused(code)) => Err(why(path, code)),
                        Err(stuck) => Err(stuck),
                    }
                }
            }
        };
        match attempt {
            Ok(removed) => return Ok(removed),
            Err(stuck) if stuck.in_use() && Instant::now() < deadline => {
                thread::sleep(Duration::from_millis(25));
            }
            Err(stuck) => return Err(stuck),
        }
    }
}

/// Removes canonical-mode rollback leftovers beside `exe_path` (`PK-18`, items 2–3):
/// - Removes `ownrmm-agent.exe.undone` (with brief retry `undone_wait`) whenever `ownrmm-agent.exe.kept` is absent,
///   including while Windows Installer still holds `_MSIExecute` during `StopServices` rollback.
/// - Removes `ownrmm-agent.rollback.exe` and `ownrmm-agent.exe.back` only once `installer_busy` is `false`.
/// - Refuses any reparse point or directory (leaving it untouched and returning `false`).
///
/// Callers must already have confirmed canonical `exe_path`, zero pending renames for `exe_path`, and that SCM
/// targets canonical `ownrmm-agent.exe`.
fn clean_canonical_leftovers(exe_path: &Path, installer_busy: bool, undone_wait: Duration) -> bool {
    let rollback = exe_path.with_file_name(ROLLBACK_PROGRAM_FILE);
    let back = exe_path.with_extension(WAY_BACK_EXTENSION);
    let undone = exe_path.with_extension(UNDONE_EXTENSION);
    let kept = exe_path.with_extension(KEPT_EXTENSION);

    let mut all_clean = true;

    let has_undone = match fs::symlink_metadata(&undone) {
        Ok(_) => true,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => false,
        Err(_) => {
            all_clean = false;
            false
        }
    };
    if has_undone {
        let kept_absent = matches!(fs::symlink_metadata(&kept), Err(err) if err.kind() == std::io::ErrorKind::NotFound);
        if kept_absent {
            if remove_regular_file_briefly(&undone, undone_wait).is_err() {
                all_clean = false;
            }
        } else {
            all_clean = false;
        }
    }

    let has_rollback = fs::symlink_metadata(&rollback).is_ok();
    let has_back = fs::symlink_metadata(&back).is_ok();
    if has_rollback || has_back {
        if installer_busy {
            all_clean = false;
        } else {
            if has_rollback && remove_regular_file_briefly(&rollback, Duration::ZERO).is_err() {
                all_clean = false;
            }
            if has_back && remove_regular_file_briefly(&back, Duration::ZERO).is_err() {
                all_clean = false;
            }
        }
    }

    all_clean
}

/// Reconciles `OwnRMMAgent`'s SCM `lpBinaryPathName` and cleans up leftover rollback files (`PK-18`, items 2–3):
/// - When running from `ownrmm-agent.rollback.exe`, once Windows Installer is idle, no pending rename/deletion
///   references `ownrmm-agent.exe`, and `ownrmm-agent.exe` passes custody checks with the exact same SHA-256 as the
///   running rollback binary, retargets SCM back to `ownrmm-agent.exe` and removes `ownrmm-agent.exe.back`.
/// - When running from `ownrmm-agent.exe`, once SCM confirms `OwnRMMAgent` targets `ownrmm-agent.exe` and no pending
///   rename/deletion references `ownrmm-agent.exe`, removes leftover regular non-reparse `ownrmm-agent.exe.undone`
///   (when `ownrmm-agent.exe.kept` is absent, even while `StopServices` rollback holds `_MSIExecute`) and, once
///   Windows Installer is idle, `ownrmm-agent.rollback.exe` and `ownrmm-agent.exe.back`.
///
/// Returns `true` when reconciliation is complete (no further periodic retry needed in this process).
pub(super) fn reconcile_service_program(service_name: &str, exe_path: &Path, undone_wait: Duration) -> bool {
    let Some(file_name) = exe_path.file_name().and_then(OsStr::to_str) else { return true };
    if file_name.eq_ignore_ascii_case(ROLLBACK_PROGRAM_FILE) {
        let canonical = exe_path.with_file_name(PROGRAM_FILE);
        if installer_at_work() || !matches!(has_any_pending_for(&canonical), Ok(false)) {
            return false;
        }
        if verify_path_custody(&canonical, AclPolicy::ProgramBinary, true).is_err() {
            return false;
        }
        let (Some(running), Some(restored)) = (read_program_no_follow(exe_path), read_program_no_follow(&canonical))
        else {
            return false;
        };
        if Sha256Hex::of(&running) != Sha256Hex::of(&restored) {
            return false;
        }
        if retarget_service_preserving_state_dir(service_name, &canonical, &canonical).is_ok() {
            let _ = remove_regular_file_briefly(&canonical.with_extension(WAY_BACK_EXTENSION), Duration::ZERO);
            return true;
        }
        return false;
    }
    if file_name.eq_ignore_ascii_case(PROGRAM_FILE) {
        let rollback = exe_path.with_file_name(ROLLBACK_PROGRAM_FILE);
        let back = exe_path.with_extension(WAY_BACK_EXTENSION);
        let undone = exe_path.with_extension(UNDONE_EXTENSION);
        let not_found =
            |path: &Path| matches!(fs::symlink_metadata(path), Err(err) if err.kind() == std::io::ErrorKind::NotFound);
        if not_found(&rollback) && not_found(&back) && not_found(&undone) {
            return true;
        }
        if !matches!(has_any_pending_for(exe_path), Ok(false)) {
            return false;
        }
        let Some(canonical_str) = exe_path.to_str() else { return true };
        let targets_canonical = query_service_config(service_name).is_ok_and(|info| {
            classify_service_command(&info.binary_path_name, canonical_str, true)
                .is_some_and(|target| target.kind == ServiceProgramKind::Canonical)
        });
        if !targets_canonical {
            return false;
        }
        return clean_canonical_leftovers(exe_path, installer_at_work(), undone_wait);
    }
    true
}

/// Makes Windows forget the folder that the package came from (`PK-38`).
///
/// A repair by product code takes the package from there again, runs its program as `LocalSystem`, and compares nothing but
/// codes that anybody can copy. Whoever can make that folder again would choose the program. So the list names the
/// program's own folder alone, where only administrators can write and where no package is. Such a repair then ends without
/// having changed anything. One that names a package takes that one.
///
/// Discs go too: Windows looks on every one that is in the PC, and any user can mount an image. A package that is only
/// announced keeps its folder, because it is still to be installed from there.
///
/// # Errors
///
/// [`Refusal::Service`] if Windows does not let us change the list. No product on record is no error.
pub(super) fn forget_source() -> Result<(), Refusal> {
    /// Far more than there can be: one, or two for a moment.
    const MANY: usize = 64;
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    let folder = exe.parent().and_then(Path::to_str).ok_or(Refusal::Service)?;
    let (last, only) = msi_setup::only_source(folder);
    let products = enum_hklm_value_names(msi_setup::RELATED_PRODUCTS, MANY).map_err(|_| Refusal::Service)?;
    for (list, installed) in products.unwrap_or_default().iter().filter_map(|code| msi_setup::product_keys(code)) {
        let is_there = |key: &str| hklm_key_exists(key).map_err(|_| Refusal::Service);
        if !is_there(&list)? || !is_there(&installed)? {
            continue;
        }
        let [net, media, url] = ["Net", "Media", "URL"].map(|kind| format!(r"{list}\{kind}"));
        write_source(&net, "1", &only)?;
        write_source(&list, "LastUsedSource", &last)?;
        for (key, keep) in [(&net, Some("1")), (&media, None), (&url, None)] {
            for name in enum_hklm_value_names(key, MANY).map_err(|_| Refusal::Service)?.unwrap_or_default() {
                if Some(name.as_str()) != keep {
                    delete_source(key, &name)?;
                }
            }
        }
    }
    Ok(())
}

fn write_source(key: &str, name: &str, text: &str) -> Result<(), Refusal> {
    let wide = |text: &str| to_wide_null(text).map_err(|_| Refusal::Service);
    let (key, name, text) = (wide(key)?, wide(name)?, wide(text)?);
    let size = u32::try_from(text.len() * 2).map_err(|_| Refusal::Service)?;
    // SAFETY: all three texts are NUL-terminated and `text` is valid for `size` bytes. A key that is missing is made.
    let code = unsafe {
        RegSetKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr(), REG_EXPAND_SZ, text.as_ptr().cast(), size)
    };
    if code == ERROR_SUCCESS { Ok(()) } else { Err(Refusal::Service) }
}

fn delete_source(key: &str, name: &str) -> Result<(), Refusal> {
    let wide = |text: &str| to_wide_null(text).map_err(|_| Refusal::Service);
    let (key, name) = (wide(key)?, wide(name)?);
    // SAFETY: both texts are NUL-terminated.
    let code = unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr()) };
    if code == ERROR_SUCCESS || code == ERROR_FILE_NOT_FOUND { Ok(()) } else { Err(Refusal::Service) }
}

/// Starts the service. After that nothing needs the way back of an earlier installation any more, and the next restart
/// must not go it.
fn start() -> Result<(), Stopped> {
    forget_source()?;
    start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    settle_with_schedule(&exe, &[], &[])?;
    // While an update is not over the recovery service moves programs too. If it has moved one over ours, this is another.
    if let Some(place) = place_of_update(&exe)?
        && let Some(note) = PackageNote::read(place.updates())
        && !note.finished
        && is_program(&exe, note.program) != Some(true)
    {
        return Err(Refusal::WrongProgram.into());
    }
    Ok(())
}

/// The programs that Windows has left beside this one to take its place at the next restart, in its order, across both
/// `PendingFileRenameOperations` and `PendingFileRenameOperations2`.
fn waiting(exe: &Path) -> Vec<PathBuf> {
    let mut all: Vec<String> = Vec::new();
    let Some(program) = exe.to_str() else { return Vec::new() };
    for value in [SCHEDULED, SCHEDULED2] {
        let found = Cell::new(Vec::new());
        let _ = rewrite_hklm_multi_sz(SESSION_MANAGER, value, |raw| {
            found.set(msi_setup::scheduled_for(raw, program));
            None
        });
        for item in found.take() {
            if !all.iter().any(|seen| seen.eq_ignore_ascii_case(&item)) {
                all.push(item);
            }
        }
    }
    all.into_iter().map(PathBuf::from).collect()
}

/// The way back that the last rollback action has recorded, validated as a plain single file name (`PK-18`, item 5).
fn recorded(exe: &Path) -> Option<PathBuf> {
    let raw = read_program_no_follow(&exe.with_extension(WAY_BACK_EXTENSION))?;
    let text = std::str::from_utf8(&raw).ok()?;
    let name = parse_way_back_name(text)?;
    Some(exe.with_file_name(name))
}

/// What waits for the restart: the package's own program, which Windows could not put in place, and the way back of an
/// earlier installation, which is any other program. That can be the package's program too, when somebody repairs the old
/// version after a failed upgrade. So a recorded one is the way back whatever it is.
fn waiting_for(exe: &Path, image: Sha256Hex) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let recorded = recorded(exe);
    waiting(exe)
        .into_iter()
        .filter(|file| is_regular_file_no_follow(file))
        .partition(|file| recorded.as_ref() != Some(file) && is_program(file, image) == Some(true))
}

/// Whether `path` exists as a regular non-reparse file.
pub(super) fn is_regular_file_no_follow(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|meta| meta.is_file())
}

/// What the configure action leaves alone of what waits for the restart (`PK-18`): the way back of an earlier installation,
/// which is any program but the package's. The package's own too, if the program in place is the same: that is how the
/// rollback sees that Windows has never replaced it. One that cannot be read may be the only good program.
fn spared(exe: &Path, image: Sha256Hex) -> Vec<PathBuf> {
    let (package, mut files) = waiting_for(exe, image);
    if is_program(exe, image) == Some(true) {
        files.extend(package);
    }
    files
}

/// Whether this file is the program with that SHA-256. `None` if it cannot be read.
fn is_program(path: &Path, image: Sha256Hex) -> Option<bool> {
    read_program_no_follow(path).map(|bytes| Sha256Hex::of(&bytes) == image)
}

/// Reads a regular non-reparse program file that something may have open for itself alone for a moment (`PK-18`).
fn read_program_no_follow(path: &Path) -> Option<Vec<u8>> {
    if !is_regular_file_no_follow(path) {
        return None;
    }
    let in_use = |err: &std::io::Error| error_code(err) == ERROR_SHARING_VIOLATION;
    Patience::new()
        .repeat(in_use, || {
            let mut options = OpenOptions::new();
            options
                .read(true)
                .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
            let mut file = options.open(path)?;
            let mut bytes = Vec::new();
            file.read_to_end(&mut bytes)?;
            Ok(bytes)
        })
        .ok()
}

/// Reads a program that something may have open for itself alone for a moment.
fn read_program(path: &Path) -> Option<Vec<u8>> {
    read_program_no_follow(path)
}

/// Atomically stages `bytes` onto `dest` via a same-directory no-follow temporary file, syncing it, applying
/// `SDDL_PROGRAM_FILE`, renaming into place (deleting any existing `dest` with POSIX delete semantics under `PK-28`),
/// and verifying custody + SHA-256 read-back (`PK-18`, items 2–3).
fn stage_program_atomic(dest: &Path, bytes: &[u8]) -> Result<(), Stuck> {
    let Some(dir) = dest.parent() else { return Err(Stuck::NotOurs) };
    let mut rand = [0u8; 8];
    if OsRandom.fill_bytes(&mut rand).is_err() {
        return Err(Stuck::Refused(0));
    }
    let mut suffix = String::with_capacity(16);
    for byte in rand {
        let _ = fmt::Write::write_fmt(&mut suffix, format_args!("{byte:02x}"));
    }
    let tmp = dir.join(format!("ownrmm-stage.{suffix}.tmp"));
    let written = OpenOptions::new()
        .write(true)
        .create_new(true)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(&tmp)
        .and_then(|mut file| file.write_all(bytes).and_then(|()| file.sync_all()))
        .map_err(|err| Stuck::Refused(error_code(&err)));
    if let Err(err) = written {
        let _ = remove(&tmp);
        return Err(err);
    }
    if apply_protected_dacl(&tmp, SDDL_PROGRAM_FILE).is_err() {
        let _ = remove(&tmp);
        return Err(Stuck::NotOurs);
    }
    if fs::symlink_metadata(dest).is_ok()
        && let Err(err) = Patience::new().repeat(Stuck::in_use, || remove(dest))
    {
        let _ = remove(&tmp);
        return Err(err);
    }
    if let Err(err) = set_aside(&tmp, dest) {
        let _ = remove(&tmp);
        return Err(err);
    }
    if apply_protected_dacl(dest, SDDL_PROGRAM_FILE).is_err()
        || verify_path_custody(dest, AclPolicy::ProgramBinary, true).is_err()
    {
        return Err(Stuck::NotOurs);
    }
    let want = Sha256Hex::of(bytes);
    if read_program_no_follow(dest).is_some_and(|got| Sha256Hex::of(&got) == want) {
        Ok(())
    } else {
        Err(Stuck::Refused(0))
    }
}

/// Writes the plain way-back file name into `ownrmm-agent.exe.back` atomically with `Patience` retry and
/// `SDDL_PROGRAM_FILE` (`PK-18`, items 3 & 5).
fn write_way_back_record(exe: &Path, name: &str) -> Result<(), Stuck> {
    let Some(name) = parse_way_back_name(name) else { return Err(Stuck::NotOurs) };
    stage_program_atomic(&exe.with_extension(WAY_BACK_EXTENSION), name.as_bytes())
}

/// Whether a fresh `ownrmm-agent.exe.held` marker (< 60 s old) says `make_room` already exhausted `PK-28` during this
/// rollback (`PK-18`, item 2). When `expect_image` is `Some`, the marker's SHA-256 must also match.
fn fresh_held(exe: &Path, expect_image: Option<Sha256Hex>) -> bool {
    let held = exe.with_extension(HELD_EXTENSION);
    let Ok(meta) = fs::symlink_metadata(&held) else { return false };
    if !meta.is_file() {
        return false;
    }
    let Ok(modified) = meta.modified() else { return false };
    let Ok(age) = SystemTime::now().duration_since(modified) else { return false };
    if age >= HELD_MAX_AGE {
        return false;
    }
    let Some(raw) = read_program_no_follow(&held) else { return false };
    let Ok(text) = std::str::from_utf8(&raw) else { return false };
    let Ok(recorded_image) = Sha256Hex::parse(text.trim()) else { return false };
    expect_image.is_none_or(|want| recorded_image == want)
}

fn write_held(exe: &Path, image: Sha256Hex) {
    let held = exe.with_extension(HELD_EXTENSION);
    let text = image.to_string();
    let _ = stage_program_atomic(&held, text.as_bytes());
}

fn clear_held(exe: &Path) {
    let _ = remove(&exe.with_extension(HELD_EXTENSION));
}

/// Drops a repair package's own pending rename right after `InstallFiles` rolls back, without moving `ownrmm-agent.exe`
/// away (`PK-18`, item 2). Prevents an interrupted repair whose pre-repair binary was held open from leaving the
/// repairing package's older binary in `PendingFileRenameOperations` for `UndoRemoval` to mistake as a way back.
fn drop_repair_schedule(image: Sha256Hex) {
    let _ = stop_service(DEFAULT_SERVICE_NAME);
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let (_, earlier) = waiting_for(&exe, image);
    let _ = forget_scheduled(dir, &earlier);
}

/// Runs in a rollback before Windows Installer puts the old program back, and moves the new one out of its way (`PK-18`).
///
/// Where something has the new program open and lets nobody delete it, Windows tries for a moment only. It then leaves the
/// old one beside it until the next restart, and starts the service with the new one. Under another name the new program
/// is in nobody's way. The last rollback action deletes it.
fn make_room(image: Sha256Hex) {
    // A repair may have started it. Windows starts the service again if it ran before.
    let _ = stop_service(DEFAULT_SERVICE_NAME);
    let Ok(exe) = std::env::current_exe() else { return };
    let Some(dir) = exe.parent() else { return };
    let (package, earlier) = waiting_for(&exe, image);
    // The package's exchange is for the installation that is taken back. The way back of an earlier one stays.
    let _ = forget_scheduled(dir, &earlier);
    // If the package's program still waits beside this one, Windows has never replaced this one. Then nothing would come
    // back in its place. An upgrade runs this twice, and the second time that program is gone.
    let stays = exe.with_extension(STAYS_EXTENSION);
    if !package.is_empty() {
        let _ = fs::write(&stays, b"");
    }
    if !package.is_empty() || stays.exists() {
        return;
    }
    if is_program(&exe, image) != Some(true) {
        keep_program(&exe);
        return;
    }
    let aside = exe.with_extension(UNDONE_EXTENSION);
    let moved = if fresh_held(&exe, Some(image)) { set_aside_once(&exe, &aside) } else { set_aside(&exe, &aside) };
    if moved.is_ok() {
        clear_held(&exe);
        // The restart rules may have started it again meanwhile.
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    } else {
        write_held(&exe, image);
        // If `UndoRemoval` later falls back to deferred-only recovery, keep `exe` protected.
        let _ = protect_files(&exe);
    }
}

/// Lays a copy of the program in place aside. Windows takes back an installation that was cut off when the next one of anything
/// runs, which can be days later, and puts back what it had saved. Whoever has replaced the program meanwhile knew more: the
/// recovery service, or the agent itself.
fn keep_program(exe: &Path) {
    let kept = exe.with_extension(KEPT_EXTENSION);
    // This runs twice in an upgrade. The second time Windows may have put its own back already.
    if kept.exists() {
        return;
    }
    let copied = read_program(exe).is_some_and(|bytes| {
        fs::File::create(&kept).and_then(|mut file| file.write_all(&bytes).and_then(|()| file.sync_all())).is_ok()
    });
    if !copied {
        let _ = fs::remove_file(&kept);
    }
}

struct WindowsKeptOps;

impl KeptRestoreOps for WindowsKeptOps {
    fn exists(&self, path: &Path) -> bool {
        path.exists()
    }

    fn read_program(&self, path: &Path) -> Option<Vec<u8>> {
        read_program(path)
    }

    fn stop_service(&mut self) {
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    }

    fn rename(&mut self, from: &Path, to: &Path) -> bool {
        set_aside(from, to).is_ok()
    }
}

/// Puts back the program that [`keep_program`] has laid aside (`PK-18`, item 6; `F586`).
///
/// Never drops `.kept` (or `.undone` when undo also fails) on read/rename failure and never reports
/// [`KeptRestore::Restored`] unless `.kept` was actually moved onto `exe`.
fn put_kept_back(exe: &Path) -> KeptRestore {
    let (kept, aside) = (exe.with_extension(KEPT_EXTENSION), exe.with_extension(UNDONE_EXTENSION));
    let mut ops = WindowsKeptOps;
    msi_setup::restore_kept_program(exe, &kept, &aside, &mut ops)
}

/// Gives a program, which may be running, another name, trying once immediately.
fn set_aside_once(exe: &Path, aside: &Path) -> Result<(), Stuck> {
    fs::rename(exe, aside).map_err(|err| match error_code(&err) {
        // The program may run, so only this error says that somebody else has it open.
        ERROR_SHARING_VIOLATION => Stuck::InUse,
        code if aside.exists() => why(aside, code),
        code => Stuck::Refused(code),
    })
}

/// Gives a program, which may be running, another name. Nothing keeps that name for it.
pub(super) fn set_aside(exe: &Path, aside: &Path) -> Result<(), Stuck> {
    Patience::new().repeat(Stuck::in_use, || set_aside_once(exe, aside))
}

struct WindowsRollbackOps;

impl RollbackRestoreOps for WindowsRollbackOps {
    fn read_program(&self, path: &Path) -> Option<Vec<u8>> {
        read_program_no_follow(path)
    }

    fn stop_service(&mut self) {
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    }

    fn rename_exe_aside(&mut self, exe: &Path, aside: &Path, wait_for_unlock: bool) -> bool {
        if fs::symlink_metadata(aside).is_ok() {
            let _ = remove(aside);
        }
        let outcome = if wait_for_unlock { set_aside(exe, aside) } else { set_aside_once(exe, aside) };
        outcome.is_ok()
    }

    fn stage_program(&mut self, dest: &Path, bytes: &[u8]) -> bool {
        stage_program_atomic(dest, bytes).is_ok()
    }

    fn rename_into_place(&mut self, from: &Path, to: &Path) -> bool {
        set_aside(from, to).is_ok()
    }

    fn verify_existing_copy(&self, path: &Path, want: Sha256Hex) -> bool {
        if !is_regular_file_no_follow(path) {
            return false;
        }
        let _ = apply_protected_dacl(path, SDDL_PROGRAM_FILE);
        verify_path_custody(path, AclPolicy::ProgramBinary, true).is_ok()
            && read_program_no_follow(path).is_some_and(|got| Sha256Hex::of(&got) == want)
    }
}

fn undo(stop: bool, alone: bool, image: Sha256Hex) -> Result<(), Stopped> {
    if stop {
        // Its program could not be taken away while it runs. It may not be there, or not be running.
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    }
    let exe = std::env::current_exe().map_err(|_| Refusal::Service);
    // The recovery service goes by what is in place then, as if this installation had never been (PK-26).
    if let Ok(exe) = &exe
        && let Ok(Some(place)) = place_of_update(exe)
    {
        take_note_back(&place);
    }
    let state = existing_state().and_then(|storage| {
        let Some(storage) = storage else { return Ok(()) };
        own_folder::inside(storage.root(), || msi_setup::undo(&storage, &OsRandom)).map_err(|_| Refusal::Storage)??;
        // Goes only if nothing else is in it, which is when this installation made it.
        let _ = Patience::new().repeat(Stuck::in_use, || own_folder::delete(storage.root()));
        Ok(())
    });
    if !alone {
        // `make_room` comes next.
        return Ok(state?);
    }
    // Nothing else does it when there was no older package. It has nothing to do with the state folder, so it is done
    // whatever became of that (PK-18).
    let exe = exe?;
    let (_, earlier) = waiting_for(&exe, image);
    Ok(state.and(forget_scheduled(exe.parent().ok_or(Refusal::Service)?, &earlier))?)
}

/// Leaves the note as it was before this installation. One that was refused has written none.
fn take_note_back(place: &WindowsPlace) {
    let Some(note) = PackageNote::read(place.updates()) else { return };
    match note.taken_back() {
        Some(earlier) => {
            let _ = earlier.write(place.updates(), &OsRandom);
        }
        None => {
            let in_use = |err: &StorageError| *err == StorageError::InterruptedReplace;
            let _ = Patience::new().repeat(in_use, || place.updates().remove_file(NOTE_FILE));
        }
    }
}

/// Says that the installation has succeeded: from now on the recovery service takes its program for the one that stays
/// (`PK-26`). If this cannot be written, the update ends as if there had been no installation.
fn finish_note() -> Result<(), Refusal> {
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    let Some(place) = place_of_update(&exe)? else { return Ok(()) };
    let Some(note) = PackageNote::read(place.updates()) else { return Ok(()) };
    PackageNote { finished: true, ..note }.write(place.updates(), &OsRandom).map_err(|_| Refusal::UpdateOpen)
}

/// Forgets the undo record, in the folder that is checked and held meanwhile (`PK-9`, `PK-15`).
fn drop_undo(storage: &WindowsStorage) -> Result<(), Stopped> {
    own_folder::inside(storage.root(), || msi_setup::drop_undo(storage).map_err(Stuck::from))
        .and_then(|dropped| dropped)
        .map_err(|stuck| Stopped::by(Refusal::Storage, stuck))
}

fn commit(input: &str) -> Result<(), Stopped> {
    let noted = finish_note();
    // The record first: erasing may wait for somebody who has the input open. One does not stop the other.
    let dropped = existing_state()
        .map_err(Stopped::from)
        .and_then(|storage| storage.map_or(Ok(()), |storage| drop_undo(&storage)));
    erase_input(&input_path(input)?, &|_| true)?;
    dropped.and(noted.map_err(Stopped::from))
}

/// Opens the state folder, or creates it. Never takes over one that somebody else made (`PK-9`).
fn open_state(root: &Path) -> Result<WindowsStorage, Refusal> {
    WindowsStorage::for_service(root.to_path_buf()).map_err(custody)
}

/// The state folder if there is one.
fn existing_state() -> Result<Option<WindowsStorage>, Refusal> {
    WindowsStorage::existing(PathBuf::from(DEFAULT_STATE_DIR)).map_err(custody)
}

fn custody(err: CustodyError) -> Refusal {
    match err {
        CustodyError::Win32(_) | CustodyError::SharingViolation | CustodyError::DeletePending => Refusal::Storage,
        _ => Refusal::FolderNotProtected,
    }
}

fn input_path(given: &str) -> Result<PathBuf, Refusal> {
    if given.is_empty() {
        return Ok(Path::new(DEFAULT_STATE_DIR).join(ENROLL_INPUT_FILE_NAME));
    }
    let system = windows_system_directory().map_err(|_| Refusal::Storage)?;
    msi_setup::check_input_path(given, system.chars().next().unwrap_or('C'))?;
    Ok(PathBuf::from(given))
}

/// Opens the input, checks through that one handle whose it is, and reads it (`PK-8`). `None` if there is no such file.
///
/// While the handle is open nobody can write to the file, and with `erase` nobody else can open it at all.
pub(super) fn open_input(path: &Path, erase: bool) -> Result<Option<(OwnedHandle, Vec<u8>)>, Refusal> {
    open_protected_input(path, erase, true)
}

/// Native deployment must never change attributes on a file before proving it belongs to this job.
pub(super) fn open_protected_input(
    path: &Path,
    erase: bool,
    clear_readonly: bool,
) -> Result<Option<(OwnedHandle, Vec<u8>)>, Refusal> {
    match verify_ancestors(path, true) {
        Ok(()) => {}
        Err(CustodyError::NotFound) => return Ok(None),
        Err(_) => return Err(Refusal::InputNotProtected),
    }
    if erase && clear_readonly {
        allow_writing(path);
    }
    let wide = path_to_wide_null(path).map_err(|_| Refusal::InputNotProtected)?;
    let (access, share, flags) = if erase {
        (GENERIC_READ | GENERIC_WRITE | DELETE | READ_CONTROL, 0, FILE_FLAG_WRITE_THROUGH)
    } else {
        (GENERIC_READ | READ_CONTROL, FILE_SHARE_READ, 0)
    };
    // SAFETY: `wide` is NUL-terminated. `FILE_FLAG_OPEN_REPARSE_POINT` opens a link itself, not what it names.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            share,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | flags,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: thread-local error code.
        return match map_win32_error(unsafe { GetLastError() }) {
            CustodyError::NotFound => Ok(None),
            CustodyError::PermissionDenied => Err(Refusal::InputNotProtected),
            _ => Err(Refusal::Storage),
        };
    }
    let handle = OwnedHandle::new(raw).ok_or(Refusal::Storage)?;
    verify_handle_custody(handle.raw(), AclPolicy::ProtectedState).map_err(|_| Refusal::InputNotProtected)?;
    if handle_is_directory(handle.raw()).unwrap_or(true) {
        return Err(Refusal::InputNotProtected);
    }

    let mut bytes = vec![0u8; MAX_ENROLL_INPUT_BYTES + 1];
    let mut length = 0usize;
    loop {
        let rest = &mut bytes[length..];
        let mut got: u32 = 0;
        // SAFETY: `handle` is open for reading and `rest` is valid for its own length, which is at most 1,025.
        let ok = unsafe {
            ReadFile(handle.raw(), rest.as_mut_ptr(), u32::try_from(rest.len()).unwrap_or(0), &mut got, ptr::null_mut())
        };
        if ok == 0 {
            secure_zero(&mut bytes);
            return Err(Refusal::Storage);
        }
        length += got as usize;
        if got == 0 {
            break;
        }
    }
    if length > MAX_ENROLL_INPUT_BYTES {
        secure_zero(&mut bytes);
        return Err(Refusal::InputInvalid);
    }
    bytes.truncate(length);
    Ok(Some((handle, bytes)))
}

/// Clears the read-only attribute of a file that is protected as the input has to be. Without that it cannot be erased.
fn allow_writing(path: &Path) {
    let Ok(handle) = open_no_follow(path, READ_CONTROL | FILE_WRITE_ATTRIBUTES) else { return };
    if verify_handle_custody(handle.raw(), AclPolicy::ProtectedState).is_err() {
        return;
    }
    // Zero leaves a time as it is.
    let info = FILE_BASIC_INFO { FileAttributes: FILE_ATTRIBUTE_NORMAL, ..FILE_BASIC_INFO::default() };
    // SAFETY: `handle` is open for writing attributes, and `info` is the structure that `FileBasicInfo` names.
    unsafe {
        SetFileInformationByHandle(
            handle.raw(),
            FileBasicInfo,
            (&raw const info).cast(),
            u32::try_from(size_of::<FILE_BASIC_INFO>()).unwrap_or(0),
        );
    }
}

/// Overwrites and deletes the input through one handle (`PK-14`). Touches no file that is not an enrollment input, and
/// leaves one that `may_go` says no to.
pub(super) fn erase_input(path: &Path, may_go: &dyn Fn(&EnrollInput) -> bool) -> Result<(), Refusal> {
    // A virus scanner or a backup may be reading it at this moment.
    let mut tries = 0;
    let (handle, mut raw) = loop {
        match open_input(path, true) {
            Ok(Some(open)) => break open,
            Ok(None) => return Ok(()),
            Err(Refusal::Storage) if tries < 20 => {
                tries += 1;
                thread::sleep(Duration::from_millis(250));
            }
            Err(_) => return Err(Refusal::InputNotErased),
        }
    };
    let input = msi_setup::parse_enroll_input(&raw);
    secure_zero(&mut raw);
    match input {
        Ok(input) if may_go(&input) => {}
        Ok(_) => return Ok(()),
        Err(_) => return Err(Refusal::InputNotErased),
    }
    erase_verified(handle, raw.len())
}

/// Both callers have verified the file on this exclusive handle.
pub(super) fn erase_verified(handle: OwnedHandle, size: usize) -> Result<(), Refusal> {
    if size > MAX_ENROLL_INPUT_BYTES {
        return Err(Refusal::InputNotErased);
    }
    let raw = [0u8; MAX_ENROLL_INPUT_BYTES];
    let length = u32::try_from(size).map_err(|_| Refusal::InputNotErased)?;
    let mut written: u32 = 0;
    // SAFETY: `handle` is open for writing, and `raw` is valid for `length` bytes.
    let written = unsafe {
        SetFilePointerEx(handle.raw(), 0, ptr::null_mut(), FILE_BEGIN) != 0
            && WriteFile(handle.raw(), raw.as_ptr(), length, &mut written, ptr::null_mut()) != 0
            && written == length
            && FlushFileBuffers(handle.raw()) != 0
    };
    if written && delete_by_handle(&handle).is_ok() { Ok(()) } else { Err(Refusal::InputNotErased) }
}

/// Puts a copy of this program where it is still there after Windows Installer has deleted the installed one (`PK-19`).
///
/// The place is inside the program's folder. What is there runs as `LocalSystem` later, and nobody else can put it there.
fn prepare_removal() -> Result<(), Stopped> {
    let exe = std::env::current_exe().map_err(|_| Refusal::Storage)?;
    let bytes = fs::read(&exe).map_err(|_| Refusal::Storage)?;
    let folder = exe.parent().ok_or(Refusal::Storage)?.join(REMOVAL_DIR);
    let storage = WindowsStorage::for_admin_dir(folder).map_err(|_| Refusal::Storage)?;
    // Not under another name first: a scanner that opens the new file would be in the way of the second name, and without
    // the copy nothing erases the identity. Nobody runs it before the removal has succeeded, and half a copy is none.
    match Patience::new()
        .repeat(|err| *err == StorageError::InterruptedReplace, || storage.remove_file(REMOVAL_PROGRAM))
    {
        Ok(()) | Err(StorageError::NotFound) => {}
        Err(err) => return Err(Stopped::by(Refusal::Storage, err)),
    }
    let failed = |_| Refusal::Storage;
    let mut copy = storage.create_temp(REMOVAL_PROGRAM).map_err(failed)?;
    let mut rest = bytes.as_slice();
    while !rest.is_empty() {
        let written = copy.write_chunk(rest).map_err(failed)?;
        rest = rest.get(written..).filter(|_| written > 0).ok_or(Refusal::Storage)?;
    }
    Ok(copy.sync_data().map_err(failed)?)
}

fn undo_removal(before_stop: bool) -> Result<(), Stopped> {
    // Windows Installer puts the program, its folder and the service back, without their protection and restart rules.
    // The copy that `prepare_removal` made goes with everything else in the folder that is not the program.
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    let already_waited = fresh_held(&exe, None);
    clear_held(&exe);
    let quarantined = is_disabled_beside_update(&exe);

    // `PK-18`, item 6: legitimate intervening updates saved in `.kept` always take precedence over any stale
    // `PendingFileRenameOperations` way back from the cut-off installation.
    let kept_outcome = put_kept_back(&exe);
    match kept_outcome {
        KeptRestore::Identical => {
            if let Err(refusal) = protect_program_with_files(&exe, &[], &[])
                && !quarantined
            {
                return Err(refusal.into());
            }
            return Ok(());
        }
        KeptRestore::Restored => {
            // `put_kept_back` moved our own running image `exe` -> `.undone`: clear everything else with `PK-28`
            // patience, try deleting `.undone` once (succeeds if not self-mapped), and let `OwnRMMAgent`'s startup
            // reconciliation remove `.undone` after this action exits.
            let aside = exe.with_extension(UNDONE_EXTENSION);
            if let Err(refusal) = protect_program_with_files(&exe, &[], std::slice::from_ref(&aside))
                && !quarantined
            {
                return Err(refusal.into());
            }
            let _ = remove(&aside);
            if !quarantined {
                // Windows has started the other one, or none if none ran when that installation began.
                start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
            }
            return Ok(());
        }
        KeptRestore::Unresolved { preserve } => {
            // Never stage `ownrmm-agent.rollback.exe` from (or keep/record) a stale pre-cutoff pending rename, and
            // disable `OwnRMMAgent` before failing closed so `StopServices` rollback cannot start the wrong binary.
            let _ = apply_protected_dacl(dir, SDDL_PROGRAM_DIR);
            for path in &preserve {
                let _ = apply_protected_dacl(path, SDDL_PROGRAM_FILE);
            }
            let _ = settle_with_schedule(&exe, &[], &preserve);
            let _ = stop_service(DEFAULT_SERVICE_NAME);
            let _ = disable_service_for_fail_closed(DEFAULT_SERVICE_NAME);
            return Err(Refusal::Service.into());
        }
        KeptRestore::None => {}
    }

    // Check whether Windows Installer left a distinct previous program waiting for restart (`PK-18`, items 2–5).
    let here = read_program_no_follow(&exe);
    let mut old = waiting(&exe);
    // One that cannot be read counts: leaving it costs a restart, deleting it could cost the only good program. Of two the
    // first is what was there before the first failure.
    old.retain(|file| {
        is_regular_file_no_follow(file)
            && read_program_no_follow(file).is_none_or(|bytes| here.as_ref() != Some(&bytes))
    });
    old.truncate(1);

    let Some(way_back) = old.first().cloned() else {
        if let Err(refusal) = protect_program_with_files(&exe, &[], &[])
            && !quarantined
        {
            return Err(refusal.into());
        }
        return Ok(());
    };

    let aside = exe.with_extension(UNDONE_EXTENSION);
    let rollback_exe = exe.with_file_name(ROLLBACK_PROGRAM_FILE);
    let mut ops = WindowsRollbackOps;
    match msi_setup::restore_waiting_program(&exe, &way_back, &aside, &rollback_exe, !already_waited, &mut ops) {
        RollbackRestore::AlreadyCanonical => {
            // Crash-safe order (`PK-18`, item 2): `exe` already holds the verified copy, so retarget/tune SCM first,
            // then clear both pending-rename values, and only after that delete `way_back` and rollback leftovers.
            protect_files(&exe)?;
            if !quarantined {
                retarget_and_tune_registered_service(DEFAULT_SERVICE_NAME, &exe, &exe).map_err(|_| Refusal::Service)?;
            }
            settle_with_schedule(&exe, &[], &[])?;
            if !before_stop && !quarantined {
                start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
            }
            Ok(())
        }
        RollbackRestore::RestoredInPlace => {
            // Crash-safe order (`PK-18`, item 2): `restore_waiting_program` renamed our own running image `exe` ->
            // `.undone` and staged the verified copy onto `exe`. Retarget/tune SCM and clear pending renames first,
            // delete all other rollback leftovers with `PK-28` patience, try removing `.undone` once without burning
            // 20 s on our own mapped image, and let `OwnRMMAgent`'s startup reconciliation remove `.undone` right
            // after this custom action exits and before `StopServices` rollback reports `SERVICE_RUNNING`.
            protect_files(&exe)?;
            if !quarantined {
                retarget_and_tune_registered_service(DEFAULT_SERVICE_NAME, &exe, &exe).map_err(|_| Refusal::Service)?;
            }
            settle_with_schedule(&exe, &[], std::slice::from_ref(&aside))?;
            let _ = remove(&aside);
            if !before_stop && !quarantined {
                start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
            }
            Ok(())
        }
        RollbackRestore::RunningRollbackCopy { way_back, rollback_exe } => {
            let _ = apply_protected_dacl(dir, SDDL_PROGRAM_DIR);
            let _ = apply_protected_dacl(&way_back, SDDL_PROGRAM_FILE);
            let _ = apply_protected_dacl(&rollback_exe, SDDL_PROGRAM_FILE);
            let _ = apply_protected_dacl(&exe, SDDL_PROGRAM_FILE);
            if let Some(name) = way_back.file_name().and_then(OsStr::to_str) {
                let _ = write_way_back_record(&exe, name);
            }
            let retargeted = if quarantined {
                true
            } else {
                retarget_and_tune_registered_service(DEFAULT_SERVICE_NAME, &exe, &rollback_exe).is_ok()
            };
            if retargeted {
                settle_with_schedule(&exe, std::slice::from_ref(&way_back), &[way_back.clone(), rollback_exe])?;
                log_event(
                    EVENTLOG_WARNING_TYPE,
                    EVENT_WAITS_FOR_RESTART,
                    "The installation was taken back, but another program kept ownrmm-agent.exe open. The previous \
                     agent is running immediately from its protected rollback copy, and Windows puts ownrmm-agent.exe \
                     back at the next restart. Restart this PC, or install again.",
                );
                if !before_stop && !quarantined {
                    start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
                }
                Ok(())
            } else {
                preserve_deferred_fallback(&exe, dir, &way_back, &rollback_exe, quarantined);
                Ok(())
            }
        }
        RollbackRestore::FallbackDeferred { way_back } => {
            preserve_deferred_fallback(&exe, dir, &way_back, &rollback_exe, quarantined);
            Ok(())
        }
    }
}

/// Preserves the `PK-18` deferred fallback (protected way back, `.back` record, scheduled delete+rename, and any
/// `ownrmm-agent.rollback.exe` that SCM still targets) and writes warning event 104 (`Q-246`).
fn preserve_deferred_fallback(exe: &Path, dir: &Path, way_back: &Path, rollback_exe: &Path, quarantined: bool) {
    let _ = apply_protected_dacl(dir, SDDL_PROGRAM_DIR);
    let _ = apply_protected_dacl(way_back, SDDL_PROGRAM_FILE);
    let _ = apply_protected_dacl(exe, SDDL_PROGRAM_FILE);
    let mut keep_files = vec![way_back.to_path_buf()];
    let scm_on_rollback = exe.to_str().is_some_and(|canonical_str| {
        query_service_config(DEFAULT_SERVICE_NAME).is_ok_and(|info| {
            classify_service_command(&info.binary_path_name, canonical_str, true)
                .is_some_and(|target| target.kind == ServiceProgramKind::Rollback)
        })
    });
    if scm_on_rollback && is_regular_file_no_follow(rollback_exe) {
        let _ = apply_protected_dacl(rollback_exe, SDDL_PROGRAM_FILE);
        keep_files.push(rollback_exe.to_path_buf());
    }
    if let Some(name) = way_back.file_name().and_then(OsStr::to_str) {
        let _ = write_way_back_record(exe, name);
    }
    let _ = settle_with_schedule(exe, &[way_back.to_path_buf()], &keep_files);
    if !quarantined {
        let target = if scm_on_rollback { rollback_exe } else { exe };
        let _ = retarget_and_tune_registered_service(DEFAULT_SERVICE_NAME, exe, target);
    }
    log_event(
        EVENTLOG_WARNING_TYPE,
        EVENT_WAITS_FOR_RESTART,
        "The installation was taken back, but another program kept ownrmm-agent.exe open and the protected rollback \
         copy could not be started. Windows puts the old program back at the next restart. Restart this PC, or install \
         again.",
    );
}

/// Runs from the copy, after the service and the installed program are gone for good (`PK-19`, `PK-21`, `PK-27`).
fn finish_removal(user_sid: &str, version: Version) -> Result<(), Stopped> {
    // 1. Release any Windows Update hold FIRST, before any key erasure or PK-27 delay (`WU-162`, `Q-263`).
    //    Bounded to 30 s and preserves the `WU-163` fallback on value-delete failure.
    let _ = super::hold::release_for_good();

    let exe = std::env::current_exe().map_err(|_| Refusal::RemovalIncomplete)?;
    let program_dir = exe.parent().and_then(Path::parent);
    let default_root = Path::new(DEFAULT_STATE_DIR);

    // 2. Open the PK-9 verified state folder.
    let storage = match existing_state() {
        Ok(Some(storage)) => storage,
        Ok(None) => {
            // Verified state folder is already absent: confirm PK-27 + update cleanup, and only if both succeed
            // clear any leftover HKLM fallback removal marker and `HKLM\SOFTWARE\OwnRMM Folders` entry (`PK-19`, `Q-266`).
            let cleared = program_dir
                .map_or(Ok(()), |program| clear_update(&program.join(PROGRAM_FILE), Some(DEFAULT_SERVICE_NAME)));
            clean_program_dir_non_removal(program_dir);
            if let Err(err) = cleared {
                return Err(Stopped::by(Refusal::RemovalIncomplete, err.stuck()));
            }
            let fallback_cleared = removal_mark::clear_fallback_mark(default_root);
            own_folder::forget(default_root);
            return fallback_cleared.map_err(|stuck| Stopped::by(Refusal::RemovalIncomplete, stuck));
        }
        // Untrusted state folder (`PK-9`): never delete inside it; still attempt update cleanup and report incomplete.
        Err(_) => {
            let _ = program_dir
                .map_or(Ok(()), |program| clear_update(&program.join(PROGRAM_FILE), Some(DEFAULT_SERVICE_NAME)));
            clean_program_dir_non_removal(program_dir);
            return Err(Refusal::RemovalIncomplete.into());
        }
    };

    let root = storage.root().to_path_buf();

    // 3. Check/write removal markers (disk first, HKLM fallback on disk failure, `Q-266`) and attempt local `msi`
    //    report (`Q-259`, `PR-185.7`, `F589`). Neither marker confirms anything on the server.
    let disk_mark_exists = matches!(storage.read_file(REMOVAL_MARK, 0), Ok(_) | Err(StorageError::TooLarge));
    let has_disk_mark =
        if disk_mark_exists { true } else { msi_setup::write(&storage, REMOVAL_MARK, b"", &OsRandom).is_ok() };
    if !has_disk_mark {
        let _ = removal_mark::write_fallback_mark(&root);
    }

    let told = match read_identity_state_strict(&storage) {
        Ok(Some(identity)) if identity.device_id().is_some() => {
            // Retry `msi` report whenever an active device key still remains (including a retry after PK-27-delayed
            // local removal); skip reporting without claiming confirmation when keys were already erased by console
            // removal (`PK-22`).
            let has_active_key = WindowsDpapiKeyCustody::for_reading(root.join("keys")).has_seed(KeySlot::Active);
            if has_active_key {
                let report = report_local_uninstall_as_system(
                    &root,
                    UninstallMechanism::Msi,
                    windows_actor_from_sid(user_sid),
                    DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
                    version,
                );
                if report.is_ok_and(|status| status.confirmed_at_ms.is_some()) {
                    Told::Confirmed
                } else {
                    Told::Unconfirmed
                }
            } else {
                Told::Unknown
            }
        }
        Ok(None | Some(_)) => Told::NeverEnrolled,
        // Corrupt or oversized `identity.cache` is never classified as `NeverEnrolled` (`F589`).
        Err(_) => Told::Unknown,
    };

    // 4. Confirm both PK-27 recovery stop and deregistration before erasing any keys, identity, or state (`Q-261`).
    let cleared =
        program_dir.map_or(Ok(()), |program| clear_update(&program.join(PROGRAM_FILE), Some(DEFAULT_SERVICE_NAME)));
    if let Err(ClearUpdateError::RecoveryUnconfirmed(stuck)) = cleared {
        // Delay erasure (`Q-261`): keep DPAPI keys, identity, state folder, and removal markers intact and protected.
        let _ = own_folder::verify(&root);
        clean_program_dir_non_removal(program_dir);
        return Err(Stopped::by(Refusal::RemovalIncomplete, stuck));
    }

    // 5. Both PK-27 conditions hold (`Ok(())` or `LeftoversRemain`): ordinary key and state erasure proceeds
    //    immediately (`PK-27`, `PK-28`).
    erase_dpapi_custody(&root);
    let patience = Patience::new();
    let in_use = |err: &StorageError| *err == StorageError::InterruptedReplace;
    let _ = own_folder::inside(&root, || {
        for name in [IDENTITY_CACHE_PATH, ENROLL_TOKEN_FILE_NAME] {
            let _ = patience.repeat(in_use, || storage.remove_file(name));
        }
    });
    let folder_erased = erase_folder(&root);
    clean_program_dir_non_removal(program_dir);

    // Clear any HKLM fallback removal marker ONLY after clean state and update erasure complete (`PK-21`, `Q-266`).
    let fallback_cleared =
        if folder_erased.is_ok() && cleared.is_ok() { removal_mark::clear_fallback_mark(&root) } else { Ok(()) };

    // Incomplete cleanup logs ONLY Warning event 131, never clean-removal event 102 or offline-removal event 103
    // (`PK-21`, `Q-261`, `Q-266`).
    if let Err(stuck) = folder_erased {
        return Err(Stopped::by(Refusal::RemovalIncomplete, stuck));
    }
    if let Err(stuck) = fallback_cleared {
        return Err(Stopped::by(Refusal::RemovalIncomplete, stuck));
    }
    if let Err(ClearUpdateError::LeftoversRemain(stuck)) = cleared {
        return Err(Stopped::by(Refusal::RemovalIncomplete, stuck));
    }

    match told {
        Told::Confirmed => {
            log_event(EVENTLOG_INFORMATION_TYPE, EVENT_REMOVED, "The agent was removed and the server confirmed it.");
        }
        Told::NeverEnrolled => log_event(
            EVENTLOG_INFORMATION_TYPE,
            EVENT_REMOVED,
            "The agent was removed. It had not enrolled, so there was no server to tell.",
        ),
        Told::Unconfirmed | Told::Unknown => log_event(
            EVENTLOG_WARNING_TYPE,
            EVENT_REMOVED_OFFLINE,
            "The agent was removed, but confirmation from the server was not received. Check the console to see whether \
             the server recorded the removal.",
        ),
    }
    Ok(())
}

/// Clears non-`removal` files left in `C:\Program Files\OwnRMM` when the folder passes custody checks, and drops any
/// scheduled renames inside that folder so reboot cannot resurrect `ownrmm-agent.exe` (`PK-18` item 3, `PK-21`).
fn clean_program_dir_non_removal(program_dir: Option<&Path>) {
    if let Some(program) = program_dir
        && verify_path_custody(program, AclPolicy::ProgramBinary, true).is_ok()
    {
        let _ = Patience::new().repeat(Stuck::in_use, || clear_folder(program, &[REMOVAL_DIR]));
    }
    drop_scheduled_renames_on_removal(program_dir);
}

/// What local removal knows about the server's record (`PR-185.7`, `F589`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Told {
    /// Server receipt was received confirming removal.
    Confirmed,
    /// Local report was attempted but no confirming receipt arrived; server state is uncertain.
    Unconfirmed,
    /// `identity.cache` was genuinely absent or unenrolled/pending.
    NeverEnrolled,
    /// Identity was damaged/unreadable or keys were already cleared before this run; server state is unknown.
    Unknown,
}

/// Deletes the state folder and everything in it. The mark goes last: while it is there, nobody takes what is left for a
/// device.
pub(super) fn erase_folder(root: &Path) -> Result<(), Stuck> {
    let patience = Patience::new();
    let erased =
        patience.repeat(Stuck::in_use, || clear_state(root, &[REMOVAL_MARK, PROOF_FILE_NAME])).and_then(|()| {
            patience.repeat(Stuck::in_use, || {
                clear_state(root, &[PROOF_FILE_NAME])?;
                // Everything else has just been deleted. A name that is still there waits for whoever has the file open.
                own_folder::delete(root).map_err(|stuck| if stuck == Stuck::NotEmpty { Stuck::InUse } else { stuck })
            })
        });
    // Somebody else was faster. What is left is the registry's record of it.
    if erased.is_err() && fs::symlink_metadata(root).is_err_and(|err| err.kind() == std::io::ErrorKind::NotFound) {
        own_folder::forget(root);
        return Ok(());
    }
    erased
}

/// Erases the state folder after the console removed an agent that the unsigned scripts installed (`PK-22`), and gives the
/// program `exe`, which may be running, the name under which the worker deletes it.
///
/// The mark is held open all the while, so no installation can take it away in the middle: one that comes later finds no
/// mark and no folder, and one that came earlier has taken it already, and nothing is deleted.
pub(super) fn finish_console_removal(root: &Path, exe: &Path) -> Result<(), Stopped> {
    let incomplete = |stuck: Stuck| Stopped::by(Refusal::RemovalIncomplete, stuck);
    // Any user can make a folder of that name in `C:\ProgramData` once ours is gone.
    own_folder::verify(root).map_err(|_| Refusal::RemovalIncomplete)?;
    let mark = hold(&root.join(REMOVAL_MARK)).map_err(incomplete)?;
    // The console's removal has waited until an update was over (UP-19). Its files may still be there.
    clear_update(exe, None).map_err(|err| incomplete(err.stuck()))?;
    // If it does not all go, the mark stays: whoever comes next knows that this identity is finished.
    // Three passes guarantee `config.json` is deleted before `trust.cache` regardless of `fs::read_dir` order
    // (`PF-23`, item 1; `PR-274`, item 4).
    msi_setup::clear_state_three_pass(|keep| Patience::new().repeat(Stuck::in_use, || clear_state(root, keep)))
        .map_err(incomplete)?;
    // Once the mark is gone the scripts may install again, under the program's own name.
    let notices = exe.with_file_name(NOTICES_FILE);
    if is_regular_file_no_follow(&notices) {
        let _ = Patience::new().repeat(Stuck::in_use, || remove(&notices));
    }
    set_aside(exe, &exe.with_extension(REMOVED_EXTENSION)).map_err(incomplete)?;
    delete_by_handle(&mark).map_err(incomplete)?;
    drop(mark);
    // Clear any HKLM fallback removal marker ONLY after clean state erasure completes (`PK-22`, `Q-266`).
    removal_mark::clear_fallback_mark(root).map_err(incomplete)?;
    // An installation that has begun by now has put something into the folder. Then it stays, and stays ours. The mark is
    // still there for a moment if a scanner has it open.
    let _ = Patience::new().repeat(Stuck::in_use, || match own_folder::delete(root) {
        Err(Stuck::NotEmpty) if fs::symlink_metadata(root.join(REMOVAL_MARK)).is_ok() => Err(Stuck::InUse),
        result => result,
    });
    Ok(())
}

/// Opens a protected file for deleting. Until the handle is closed nobody else can delete or change it.
fn hold(path: &Path) -> Result<OwnedHandle, Stuck> {
    let wide = path_to_wide_null(path).map_err(|_| Stuck::NotOurs)?;
    Patience::new().repeat(Stuck::in_use, || {
        // SAFETY: `wide` is NUL-terminated. `FILE_FLAG_OPEN_REPARSE_POINT` opens a link itself, not what it names.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | DELETE | READ_CONTROL,
                FILE_SHARE_READ,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            return Err(why(path, unsafe { GetLastError() }));
        }
        OwnedHandle::new(raw).ok_or(Stuck::Refused(0))
    })
}

/// Clears the state folder, which is checked and held in its place meanwhile (`PK-9`).
fn clear_state(root: &Path, keep: &[&str]) -> Result<(), Stuck> {
    own_folder::inside(root, || clear_folder(root, keep))?
}

/// Deletes what is in a protected folder but `keep`, without following a link. What cannot go does not stop the rest.
///
/// # Errors
///
/// Why something is still there. If only a program that has it open is in the way, it can be tried again.
pub(super) fn clear_folder(root: &Path, keep: &[&str]) -> Result<(), Stuck> {
    let refused = |err: std::io::Error| Stuck::Refused(error_code(&err));
    let entries = match fs::read_dir(root) {
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        entries => entries.map_err(refused)?,
    };
    let mut result = Ok(());
    for entry in entries {
        let deleted = match entry {
            Ok(entry) if entry.file_name().to_str().is_some_and(|name| keep.contains(&name)) => continue,
            Ok(entry) => delete_entry(&entry.path()),
            Err(err) => Err(refused(err)),
        };
        // The one that does not pass counts.
        if let Err(stuck) = deleted
            && (result.is_ok() || !stuck.in_use())
        {
            result = Err(stuck);
        }
    }
    result
}

/// Deletes one entry of a folder that nobody but `SYSTEM` and Administrators can change.
///
/// A folder inside it can still be somebody else's, who made it before ours was protected. They could change it for a
/// link at any moment, so such a folder is not entered: it goes if it is empty, and stays if it is not.
fn delete_entry(path: &Path) -> Result<(), Stuck> {
    let (is_dir, ours) = match open_no_follow(path, READ_CONTROL) {
        Ok(handle) => match verify_handle_custody(handle.raw(), AclPolicy::AncestorDirectory) {
            Err(CustodyError::DeletePending) => return Err(Stuck::InUse),
            // Also says no to a link. Here a list may be inherited.
            custody => (handle_is_directory(handle.raw())?, custody.is_ok()),
        },
        Err(CustodyError::NotFound) => return Ok(()),
        // An administrator may delete the folder of the keys and may not look at it.
        Err(_) => match fs::symlink_metadata(path) {
            Ok(metadata) => (metadata.is_dir(), false),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(err) => return Err(why(path, error_code(&err))),
        },
    };
    if !is_dir {
        return remove(path).map(drop);
    }
    // This deletes a link itself.
    let Err(stuck) = remove(path) else { return Ok(()) };
    if !ours {
        return Err(if stuck == Stuck::NotEmpty { Stuck::NotOurs } else { stuck });
    }
    clear_folder(path, &[])?;
    // Everything in it has just been deleted. A name that is still there waits for whoever has the file open.
    remove(path).map(drop).map_err(|stuck| if stuck == Stuck::NotEmpty { Stuck::InUse } else { stuck })
}

/// Writes why the service did not start to the Application log.
pub(super) fn log_refusal(refusal: Refusal) {
    log_event(EVENTLOG_ERROR_TYPE, u32::from(refusal.code()), &refusal.to_string());
}

/// Writes one event to the Application log. Setup does not fail for a log that cannot be written.
pub(super) fn log_event(kind: REPORT_EVENT_TYPE, id: u32, message: &str) {
    let (Ok(source), Ok(text)) = (to_wide_null(EVENT_SOURCE), to_wide_null(message)) else { return };
    // SAFETY: `source` is NUL-terminated and a null server name means this machine.
    let log = unsafe { RegisterEventSourceW(ptr::null(), source.as_ptr()) };
    if log.is_null() {
        return;
    }
    let strings = [text.as_ptr()];
    // SAFETY: `log` is open, and `strings` holds the one NUL-terminated string that is announced.
    unsafe {
        ReportEventW(log, kind, 0, id, ptr::null_mut(), 1, 0, strings.as_ptr(), ptr::null());
        DeregisterEventSource(log);
    }
}

#[cfg(test)]
#[path = "msi_tests.rs"]
mod tests;
