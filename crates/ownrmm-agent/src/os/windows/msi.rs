//! The Windows side of the installer package's actions (`P4.4b1`, `PK-8` to `PK-23`).
//!
//! Windows Installer runs these as `LocalSystem`. [`msi_setup`] decides and writes. This checks who owns what, through
//! open handles, and touches the input, the program's folder, the service and the event log.

#![expect(unsafe_code, reason = "Win32 file, service and event log calls live under crates/ownrmm-agent/src/os/")]

use std::cell::Cell;
use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody, KeySlot, PolicyCacheCustody, Storage, StorageError};
use ownrmm_agent_core::store::{IDENTITY_CACHE_PATH, read_identity_state};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::uninstall::{DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallMechanism};
use windows_sys::Win32::Foundation::{
    ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_ATTRIBUTE_NORMAL, FILE_BASIC_INFO, FILE_BEGIN, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ, FILE_WRITE_ATTRIBUTES, FileBasicInfo, FlushFileBuffers, OPEN_EXISTING,
    READ_CONTROL, ReadFile, SetFileInformationByHandle, SetFilePointerEx, WriteFile,
};
use windows_sys::Win32::System::EventLog::{
    DeregisterEventSource, EVENTLOG_ERROR_TYPE, EVENTLOG_INFORMATION_TYPE, EVENTLOG_WARNING_TYPE, REPORT_EVENT_TYPE,
    RegisterEventSourceW, ReportEventW,
};

use super::acl::{
    AclPolicy, CustodyError, SDDL_PROGRAM_DIR, apply_protected_dacl, handle_is_directory,
    is_current_process_local_system, map_win32_error, open_no_follow, verify_ancestors, verify_handle_custody,
    verify_path_custody,
};
use super::deleting::{Stuck, delete_by_handle, error_code, remove, why};
use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero, to_wide_null};
use super::own_folder;
use super::process::windows_system_directory;
use super::registry::rewrite_hklm_multi_sz;
use super::service::{DEFAULT_STATE_DIR, start_and_watch, stop_service, tune_registered_service};
use super::storage::WindowsStorage;
use super::uninstall::{report_local_uninstall_as_system, windows_actor_from_sid};
use crate::os::DEFAULT_SERVICE_NAME;
use crate::os::msi_setup::{
    self, ENROLL_INPUT_FILE_NAME, ENROLL_TOKEN_FILE_NAME, EnrollInput, MAX_ENROLL_INPUT_BYTES, MsiStep,
    PROOF_FILE_NAME, Patience, REMOVAL_DIR, REMOVAL_MARK, Refusal, SetupRequest,
};

/// The event source that the package registers (`PK-23`).
const EVENT_SOURCE: &str = "OwnRMM";
const EVENT_INSTALLED: u32 = 100;
const EVENT_KEPT: u32 = 101;
const EVENT_REMOVED: u32 = 102;
const EVENT_REMOVED_OFFLINE: u32 = 103;
const EVENT_WAITS_FOR_RESTART: u32 = 104;
/// What `ownrmm-agent.exe` is called while it waits for its deletion. The clean-up script knows the name too.
const REMOVED_EXTENSION: &str = "exe.removed";
/// What the program of a failed upgrade or repair is called until the last rollback action deletes it.
const UNDONE_EXTENSION: &str = "exe.undone";
/// Says between two rollback actions that the program in place is the old one. The last one deletes it.
const STAYS_EXTENSION: &str = "exe.stays";
/// Holds the name of the file that is the way back after a failed installation (`PK-18`), as long as there is one.
const WAY_BACK_EXTENSION: &str = "exe.back";

/// The copy of the program that finishes a removal, in [`REMOVAL_DIR`]. The package's last action deletes it by this name.
const REMOVAL_PROGRAM: &str = "ownrmm-agent.exe";

/// Where Windows keeps what it renames and deletes at its next restart.
const SESSION_MANAGER: &str = r"SYSTEM\CurrentControlSet\Control\Session Manager";
const SCHEDULED: &str = "PendingFileRenameOperations";

/// Protects the program itself. Every user may run it.
pub(super) const SDDL_PROGRAM_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)";

/// A refusal, and for something that could not be deleted what stood in the way.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) struct Stopped {
    refusal: Refusal,
    stuck: Option<Stuck>,
}

impl Stopped {
    fn by(refusal: Refusal, stuck: impl Into<Stuck>) -> Self {
        Self { refusal, stuck: Some(stuck.into()) }
    }
}

impl From<Refusal> for Stopped {
    fn from(refusal: Refusal) -> Self {
        Self { refusal, stuck: None }
    }
}

impl fmt::Display for Stopped {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.refusal.fmt(f)?;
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
            MsiStep::Start => start(),
            MsiStep::Commit { input } => commit(&input),
            MsiStep::PrepareRemoval => prepare_removal(),
            MsiStep::UndoRemoval => undo_removal(),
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
    let stuck = Cell::new(None);
    let clear = |keep: &[&str]| {
        Patience::new().repeat(Stuck::in_use, || clear_state(root, keep)).map_err(|why| {
            stuck.set(Some(why));
            Refusal::Storage
        })
    };
    let done = own_folder::inside(root, || {
        msi_setup::configure(&storage, &OsRandom, request, input, SystemWallClock.unix_ms(), &clear)
    })
    .map_err(|stuck| Stopped::by(Refusal::Storage, stuck))?
    .map_err(|refusal| Stopped { refusal, stuck: stuck.get() })?;

    // The way back of an earlier installation stays until this one has started its program.
    protect_program(&exe, &spared(&exe, image))?;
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

fn protect_files(exe: &Path) -> Result<(), Refusal> {
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    apply_protected_dacl(dir, SDDL_PROGRAM_DIR).map_err(|_| Refusal::Service)?;
    apply_protected_dacl(exe, SDDL_PROGRAM_FILE).map_err(|_| Refusal::Service)?;
    verify_path_custody(exe, AclPolicy::ProgramBinary, true).map_err(|_| Refusal::Service)
}

/// Protects the installed program and its folder, sets the service's restart rules, and forgets what an earlier
/// installation left for the next restart (`PK-12`, `PK-18`). The programs `keep` stay, protected like this one.
fn protect_program(exe: &Path, keep: &[PathBuf]) -> Result<(), Refusal> {
    protect_files(exe)?;
    for program in keep {
        let _ = apply_protected_dacl(program, SDDL_PROGRAM_FILE);
    }
    settle(exe, keep)?;
    tune_registered_service(DEFAULT_SERVICE_NAME, exe).map_err(|_| Refusal::Service)
}

/// Forgets what is scheduled for the program's folder, and deletes everything in it but the program. Both spare `keep`.
fn settle(exe: &Path, keep: &[PathBuf]) -> Result<(), Refusal> {
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    forget_scheduled(dir, keep)?;
    let record = exe.with_extension(WAY_BACK_EXTENSION);
    let recorded = recorded(exe).filter(|file| keep.contains(file)).map(|_| record.as_path());
    let names: Vec<&str> = keep
        .iter()
        .map(PathBuf::as_path)
        .chain([exe])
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
    for name in [SCHEDULED, "PendingFileRenameOperations2"] {
        rewrite_hklm_multi_sz(SESSION_MANAGER, name, |raw| msi_setup::drop_scheduled(raw, dir, &keep))
            .map_err(|_| Refusal::Service)?;
    }
    Ok(())
}

/// Starts the service. After that nothing needs the way back of an earlier installation any more, and the next restart
/// must not go it.
fn start() -> Result<(), Stopped> {
    start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting)?;
    Ok(settle(&std::env::current_exe().map_err(|_| Refusal::Service)?, &[])?)
}

/// The programs that Windows has left beside this one to take its place at the next restart, in its order.
fn waiting(exe: &Path) -> Vec<PathBuf> {
    let found = Cell::new(Vec::new());
    let Some(program) = exe.to_str() else { return Vec::new() };
    let _ = rewrite_hklm_multi_sz(SESSION_MANAGER, SCHEDULED, |raw| {
        found.set(msi_setup::scheduled_for(raw, program));
        None
    });
    found.take().into_iter().map(PathBuf::from).collect()
}

/// The way back that the last rollback action has recorded. Only an administrator can write there.
fn recorded(exe: &Path) -> Option<PathBuf> {
    let name = fs::read_to_string(exe.with_extension(WAY_BACK_EXTENSION)).ok()?;
    Some(exe.with_file_name(name))
}

/// What waits for the restart: the package's own program, which Windows could not put in place, and the way back of an
/// earlier installation, which is any other program. That can be the package's program too, when somebody repairs the old
/// version after a failed upgrade. So a recorded one is the way back whatever it is.
fn waiting_for(exe: &Path, image: Sha256Hex) -> (Vec<PathBuf>, Vec<PathBuf>) {
    let recorded = recorded(exe);
    waiting(exe)
        .into_iter()
        .filter(|file| file.is_file())
        .partition(|file| recorded.as_ref() != Some(file) && is_program(file, image) == Some(true))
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
    read_program(path).map(|bytes| Sha256Hex::of(&bytes) == image)
}

/// Reads a program that something may have open for itself alone for a moment.
fn read_program(path: &Path) -> Option<Vec<u8>> {
    let in_use = |err: &std::io::Error| error_code(err) == ERROR_SHARING_VIOLATION;
    Patience::new().repeat(in_use, || fs::read(path)).ok()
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
    if !package.is_empty() || stays.exists() || is_program(&exe, image) != Some(true) {
        return;
    }
    if set_aside(&exe, &exe.with_extension(UNDONE_EXTENSION)).is_ok() {
        // The restart rules may have started it again meanwhile.
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    } else {
        // Then Windows starts the service with this one. If the configure action never ran, nobody has protected it yet,
        // and the agent refuses to run from a program that others may change.
        let _ = protect_files(&exe);
    }
}

/// Gives a program, which may be running, another name. Nothing keeps that name for it.
pub(super) fn set_aside(exe: &Path, aside: &Path) -> Result<(), Stuck> {
    Patience::new().repeat(Stuck::in_use, || {
        fs::rename(exe, aside).map_err(|err| match error_code(&err) {
            // The program may run, so only this error says that somebody else has it open.
            ERROR_SHARING_VIOLATION => Stuck::InUse,
            code if aside.exists() => why(aside, code),
            code => Stuck::Refused(code),
        })
    })
}

fn undo(stop: bool, alone: bool, image: Sha256Hex) -> Result<(), Stopped> {
    if stop {
        // Its program could not be taken away while it runs. It may not be there, or not be running.
        let _ = stop_service(DEFAULT_SERVICE_NAME);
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
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    let (_, earlier) = waiting_for(&exe, image);
    Ok(state.and(forget_scheduled(exe.parent().ok_or(Refusal::Service)?, &earlier))?)
}

/// Forgets the undo record, in the folder that is checked and held meanwhile (`PK-9`, `PK-15`).
fn drop_undo(storage: &WindowsStorage) -> Result<(), Stopped> {
    own_folder::inside(storage.root(), || msi_setup::drop_undo(storage).map_err(Stuck::from))
        .and_then(|dropped| dropped)
        .map_err(|stuck| Stopped::by(Refusal::Storage, stuck))
}

fn commit(input: &str) -> Result<(), Stopped> {
    // The record first: erasing may wait for somebody who has the input open. One does not stop the other.
    let dropped = existing_state()
        .map_err(Stopped::from)
        .and_then(|storage| storage.map_or(Ok(()), |storage| drop_undo(&storage)));
    erase_input(&input_path(input)?, &|_| true)?;
    dropped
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
    match verify_ancestors(path, true) {
        Ok(()) => {}
        Err(CustodyError::NotFound) => return Ok(None),
        Err(_) => return Err(Refusal::InputNotProtected),
    }
    if erase {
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
    let length = u32::try_from(raw.len()).map_err(|_| Refusal::InputNotErased)?;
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

fn undo_removal() -> Result<(), Stopped> {
    // Windows Installer puts the program, its folder and the service back, without their protection and restart rules.
    // The copy that `prepare_removal` made goes with everything else in the folder that is not the program.
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    // Windows could not put the old program back, and will at the next restart. Without that file and that entry the
    // program of the failed installation would stay for good, also one that does not start (PK-18).
    let here = read_program(&exe);
    let mut old = waiting(&exe);
    // One that cannot be read counts: leaving it costs a restart, deleting it could cost the only good program. Of two the
    // first is what was there before the first failure.
    old.retain(|file| file.is_file() && read_program(file).is_none_or(|bytes| here.as_ref() != Some(&bytes)));
    old.truncate(1);
    protect_program(&exe, &old)?;
    if let Some(name) = old.first().and_then(|old| old.file_name()?.to_str()) {
        let _ = fs::write(exe.with_extension(WAY_BACK_EXTENSION), name);
        log_event(
            EVENTLOG_WARNING_TYPE,
            EVENT_WAITS_FOR_RESTART,
            "The installation was taken back, but another program kept the agent's new program open. Windows puts the old \
             one back at the next restart. Restart this PC, or install again.",
        );
    }
    Ok(())
}

/// Runs from the copy, after the service and the installed program are gone for good (`PK-19`).
fn finish_removal(user_sid: &str, version: Version) -> Result<(), Stopped> {
    let erased = erase_state(user_sid, version);
    // Windows Installer leaves files that were held open once. They may be free by now. Not this program: it runs. What is
    // held open longer goes at the next restart, and msiexec says so (PK-21).
    let exe = std::env::current_exe().map_err(|_| Refusal::RemovalIncomplete)?;
    if let Some(program) = exe.parent().and_then(Path::parent)
        && verify_path_custody(program, AclPolicy::ProgramBinary, true).is_ok()
    {
        let _ = Patience::new().repeat(Stuck::in_use, || clear_folder(program, &[REMOVAL_DIR]));
    }
    match erased? {
        Some(true) => {
            log_event(EVENTLOG_INFORMATION_TYPE, EVENT_REMOVED, "The agent was removed and the server knows.")
        }
        Some(false) => log_event(
            EVENTLOG_WARNING_TYPE,
            EVENT_REMOVED_OFFLINE,
            "The agent was removed. The server did not confirm it and shows this PC as offline.",
        ),
        None => {}
    }
    Ok(())
}

/// Reports the removal and erases the state folder. Says whether the server has confirmed it, or `None` if there is none.
fn erase_state(user_sid: &str, version: Version) -> Result<Option<bool>, Stopped> {
    let storage = match existing_state() {
        Ok(Some(storage)) => storage,
        Ok(None) => return Ok(None),
        // Nothing is deleted as `LocalSystem` in a folder that somebody else can change.
        Err(_) => return Err(Refusal::RemovalIncomplete.into()),
    };
    let root = storage.root().to_path_buf();
    let mut confirmed = true;
    // The mark is there already when the server asked for the removal: it knows.
    if storage.read_file(REMOVAL_MARK, 0).is_err() {
        // Without it, as on a full disk, only a removal that is cut off is worse. The keys and the identity still go.
        let _ = msi_setup::write(&storage, REMOVAL_MARK, b"", &OsRandom);
        // An identity that cannot be read cannot report. It is erased all the same.
        if read_identity_state(&storage).map_or(true, |identity| identity.device_id().is_some()) {
            let report = report_local_uninstall_as_system(
                &root,
                UninstallMechanism::Msi,
                windows_actor_from_sid(user_sid),
                DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS,
                version,
            );
            confirmed = report.is_ok_and(|status| status.confirmed_at_ms.is_some());
        }
    }
    // A scanner that has a file open, or an agent whose process is just ending, only makes this slower (PK-21).
    let patience = Patience::new();
    let in_use = |err: &StorageError| *err == StorageError::InterruptedReplace;
    if let Ok(keys) = WindowsDpapiKeyCustody::for_service(root.join("keys")) {
        // One that cannot be overwritten is deleted below like everything else.
        let _ = patience.repeat(in_use, || keys.erase_seed(KeySlot::Active));
        let _ = patience.repeat(in_use, || keys.erase_seed(KeySlot::Pending));
        let _ = patience.repeat(in_use, || keys.erase_policy_record());
    }
    // By name, so that something else that cannot be deleted does not end the wait for these two.
    let _ = own_folder::inside(&root, || {
        for name in [IDENTITY_CACHE_PATH, ENROLL_TOKEN_FILE_NAME] {
            let _ = patience.repeat(in_use, || storage.remove_file(name));
        }
    });
    erase_folder(&root).map_err(|stuck| Stopped::by(Refusal::RemovalIncomplete, stuck))?;
    Ok(Some(confirmed))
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
    // If it does not all go, the mark stays: whoever comes next knows that this identity is finished.
    Patience::new()
        .repeat(Stuck::in_use, || clear_state(root, &[REMOVAL_MARK, PROOF_FILE_NAME]))
        .map_err(incomplete)?;
    // Once the mark is gone the scripts may install again, under the program's own name.
    set_aside(exe, &exe.with_extension(REMOVED_EXTENSION)).map_err(incomplete)?;
    delete_by_handle(&mark).map_err(incomplete)?;
    drop(mark);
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
