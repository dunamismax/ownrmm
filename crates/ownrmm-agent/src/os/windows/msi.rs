//! The Windows side of the installer package's actions (`P4.4b1`, `PK-8` to `PK-23`).
//!
//! Windows Installer runs these as `LocalSystem`. [`msi_setup`] decides and writes. This checks who owns what, through
//! open handles, and touches the input, the program's folder, the service and the event log.

#![expect(unsafe_code, reason = "Win32 file, service and event log calls live under crates/ownrmm-agent/src/os/")]

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody, KeySlot, PolicyCacheCustody, Storage};
use ownrmm_agent_core::store::{read_identity_state, write_atomic};
use ownrmm_proto::encoding::{Sha256Hex, Version};
use ownrmm_proto::uninstall::{DEFAULT_UNINSTALL_RECEIPT_TIMEOUT_MS, UninstallMechanism};
use windows_sys::Win32::Foundation::{GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE};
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
    self, ENROLL_INPUT_FILE_NAME, EnrollInput, MAX_ENROLL_INPUT_BYTES, MsiStep, PROOF_FILE_NAME, REMOVAL_DIR,
    REMOVAL_MARK, Refusal, SetupRequest,
};

/// The event source that the package registers (`PK-23`).
const EVENT_SOURCE: &str = "OwnRMM";
const EVENT_INSTALLED: u32 = 100;
const EVENT_KEPT: u32 = 101;
const EVENT_REMOVED: u32 = 102;
const EVENT_REMOVED_OFFLINE: u32 = 103;
/// What `ownrmm-agent.exe` is called while it waits for its deletion. The clean-up script knows the name too.
const REMOVED_EXTENSION: &str = "exe.removed";

/// Protects the program itself. Every user may run it.
const SDDL_PROGRAM_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;GRGX;;;BU)";

/// Runs one action. What went wrong is written to the event log, because Windows Installer shows only that something did.
///
/// # Errors
///
/// The exit code: the event's number.
pub fn run(step: Result<MsiStep, Refusal>, version: Version) -> Result<(), u8> {
    let outcome = step.and_then(|step| {
        if !is_current_process_local_system().unwrap_or(false) {
            return Err(Refusal::Arguments);
        }
        match step {
            MsiStep::Configure { request, image, version: package } => configure(&request, image, &package, version),
            MsiStep::Undo { stop } => undo(stop),
            MsiStep::Start => start_and_watch(DEFAULT_SERVICE_NAME).map_err(|_| Refusal::NotStarting),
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
    outcome.map_err(|refusal| {
        let kind = match refusal {
            Refusal::InputNotErased | Refusal::RemovalIncomplete => EVENTLOG_WARNING_TYPE,
            _ => EVENTLOG_ERROR_TYPE,
        };
        log_event(kind, u32::from(refusal.code()), &refusal.to_string());
        eprintln!("error: {refusal}");
        refusal.code()
    })
}

fn configure(request: &SetupRequest, image: Sha256Hex, package: &str, version: Version) -> Result<(), Refusal> {
    // Windows can skip the commit action of an installation that it calls finished. Its undo record goes before anything
    // here can refuse, or the rollback would go back to before that installation (PK-15).
    if request.finished_before
        && let Ok(Some(storage)) = existing_state()
    {
        msi_setup::drop_undo(&storage)?;
    }

    // Windows Installer may have left the old program in place until the next restart (PK-18).
    let exe = std::env::current_exe().map_err(|_| Refusal::WrongProgram)?;
    let bytes = fs::read(&exe).map_err(|_| Refusal::WrongProgram)?;
    if Sha256Hex::of(&bytes) != image || version.to_string() != package {
        return Err(Refusal::WrongProgram);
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
    let clear = |keep: &[&str]| if clear_folder(root, keep) { Ok(()) } else { Err(Refusal::Storage) };
    let done = msi_setup::configure(&storage, &OsRandom, request, input, SystemWallClock.unix_ms(), &clear)?;

    protect_program(&exe)?;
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

/// Protects the installed program and its folder, sets the service's restart rules, and forgets what an earlier
/// installation left for the next restart (`PK-12`, `PK-18`).
fn protect_program(exe: &Path) -> Result<(), Refusal> {
    let dir = exe.parent().ok_or(Refusal::WrongProgram)?;
    apply_protected_dacl(dir, SDDL_PROGRAM_DIR).map_err(|_| Refusal::Service)?;
    apply_protected_dacl(exe, SDDL_PROGRAM_FILE).map_err(|_| Refusal::Service)?;
    verify_path_custody(exe, AclPolicy::ProgramBinary, true).map_err(|_| Refusal::Service)?;
    forget_scheduled(dir)?;
    // What is still held open stays. Nothing runs it.
    let _ = exe.file_name().and_then(|name| name.to_str()).map(|name| clear_folder(dir, &[name]));
    tune_registered_service(DEFAULT_SERVICE_NAME, exe).map_err(|_| Refusal::Service)
}

pub(super) fn forget_scheduled(dir: &Path) -> Result<(), Refusal> {
    let dir = dir.to_str().ok_or(Refusal::Service)?;
    for name in ["PendingFileRenameOperations", "PendingFileRenameOperations2"] {
        rewrite_hklm_multi_sz(r"SYSTEM\CurrentControlSet\Control\Session Manager", name, |raw| {
            msi_setup::drop_scheduled(raw, dir)
        })
        .map_err(|_| Refusal::Service)?;
    }
    Ok(())
}

fn undo(stop: bool) -> Result<(), Refusal> {
    if stop {
        // Its program could not be taken away while it runs. It may not be there, or not be running.
        let _ = stop_service(DEFAULT_SERVICE_NAME);
    }
    let state = existing_state().and_then(|storage| {
        let Some(storage) = storage else { return Ok(()) };
        msi_setup::undo(&storage, &OsRandom)?;
        // Goes only if nothing else is in it, which is when this installation made it.
        own_folder::delete(storage.root());
        Ok(())
    });
    // Nothing else does it when there was no older package. It has nothing to do with the state folder, so it is done
    // whatever became of that (PK-18).
    let exe = std::env::current_exe().map_err(|_| Refusal::Service)?;
    state.and(forget_scheduled(exe.parent().ok_or(Refusal::Service)?))
}

fn commit(input: &str) -> Result<(), Refusal> {
    // The record first: erasing may wait for somebody who has the input open. One does not stop the other.
    let dropped = existing_state().and_then(|storage| storage.map_or(Ok(()), |storage| msi_setup::drop_undo(&storage)));
    erase_input(&input_path(input)?, &|_| true).and(dropped)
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
    if written && own_folder::delete_by_handle(&handle) { Ok(()) } else { Err(Refusal::InputNotErased) }
}

/// Puts a copy of this program where it is still there after Windows Installer has deleted the installed one (`PK-19`).
///
/// The place is inside the program's folder. What is there runs as `LocalSystem` later, and nobody else can put it there.
fn prepare_removal() -> Result<(), Refusal> {
    let exe = std::env::current_exe().map_err(|_| Refusal::Storage)?;
    let bytes = fs::read(&exe).map_err(|_| Refusal::Storage)?;
    let folder = exe.parent().ok_or(Refusal::Storage)?.join(REMOVAL_DIR);
    let storage = WindowsStorage::for_admin_dir(folder).map_err(|_| Refusal::Storage)?;
    write_atomic(&storage, "ownrmm-agent.exe", &bytes, &OsRandom).map_err(|_| Refusal::Storage)
}

fn undo_removal() -> Result<(), Refusal> {
    // Windows Installer puts the program, its folder and the service back, without their protection and restart rules.
    // The copy that `prepare_removal` made goes with everything else in the folder that is not the program.
    protect_program(&std::env::current_exe().map_err(|_| Refusal::Service)?)
}

/// Runs from the copy, after the service and the installed program are gone for good (`PK-19`).
fn finish_removal(user_sid: &str, version: Version) -> Result<(), Refusal> {
    // Windows Installer leaves files that were held open once. They may be free by now. Not this program: it runs.
    let exe = std::env::current_exe().map_err(|_| Refusal::RemovalIncomplete)?;
    if let Some(program) = exe.parent().and_then(Path::parent)
        && verify_path_custody(program, AclPolicy::ProgramBinary, true).is_ok()
    {
        clear_folder(program, &[REMOVAL_DIR]);
    }

    let storage = match existing_state() {
        Ok(Some(storage)) => storage,
        Ok(None) => return Ok(()),
        // Nothing is deleted as `LocalSystem` in a folder that somebody else can change.
        Err(_) => return Err(Refusal::RemovalIncomplete),
    };
    let root = storage.root().to_path_buf();
    let mut confirmed = true;
    // The mark is there already when the server asked for the removal: it knows.
    if storage.read_file(REMOVAL_MARK, 0).is_err() {
        // Without it, as on a full disk, only a removal that is cut off is worse. The keys and the identity still go.
        let _ = write_atomic(&storage, REMOVAL_MARK, b"", &OsRandom);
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
    if let Ok(keys) = WindowsDpapiKeyCustody::for_service(root.join("keys")) {
        let _ = keys.erase_seed(KeySlot::Active);
        let _ = keys.erase_seed(KeySlot::Pending);
        let _ = keys.erase_policy_record();
    }
    // The mark goes last. While it is there, nobody takes what is left for a device.
    if !clear_folder(&root, &[REMOVAL_MARK, PROOF_FILE_NAME])
        || !clear_folder(&root, &[PROOF_FILE_NAME])
        || !own_folder::delete(&root)
    {
        return Err(Refusal::RemovalIncomplete);
    }
    if confirmed {
        log_event(EVENTLOG_INFORMATION_TYPE, EVENT_REMOVED, "The agent was removed and the server knows.");
    } else {
        log_event(
            EVENTLOG_WARNING_TYPE,
            EVENT_REMOVED_OFFLINE,
            "The agent was removed. The server did not confirm it and shows this PC as offline.",
        );
    }
    Ok(())
}

/// Erases the state folder after the console removed an agent that the unsigned scripts installed (`PK-22`), and gives the
/// program `exe`, which may be running, the name under which the worker deletes it.
///
/// The mark is held open all the while, so no installation can take it away in the middle: one that comes later finds no
/// mark and no folder, and one that came earlier has taken it already, and nothing is deleted.
pub(super) fn finish_console_removal(root: &Path, exe: &Path) -> Result<(), Refusal> {
    let incomplete = |_| Refusal::RemovalIncomplete;
    // Any user can make a folder of that name in `C:\ProgramData` once ours is gone.
    own_folder::verify(root).map_err(incomplete)?;
    let mark = hold(&root.join(REMOVAL_MARK))?;
    // If it does not all go, the mark stays: whoever comes next knows that this identity is finished.
    if !for_a_while(|| clear_folder(root, &[REMOVAL_MARK, PROOF_FILE_NAME])) {
        return Err(Refusal::RemovalIncomplete);
    }
    // Once the mark is gone the scripts may install again, under the program's own name.
    let aside = exe.with_extension(REMOVED_EXTENSION);
    if fs::rename(exe, aside).is_err() || !own_folder::delete_by_handle(&mark) {
        return Err(Refusal::RemovalIncomplete);
    }
    drop(mark);
    // An installation that has begun by now has put something into the folder. Then it stays, and stays ours. The mark is
    // still there for a moment if a scanner has it open.
    let taken = || {
        fs::read_dir(root).is_ok_and(|entries| {
            entries.flatten().any(|entry| entry.file_name() != PROOF_FILE_NAME && entry.file_name() != REMOVAL_MARK)
        })
    };
    for_a_while(|| own_folder::delete(root) || !root.exists() || taken());
    Ok(())
}

/// Opens a protected file for deleting. Until the handle is closed nobody else can delete or change it.
fn hold(path: &Path) -> Result<OwnedHandle, Refusal> {
    let wide = path_to_wide_null(path).map_err(|_| Refusal::RemovalIncomplete)?;
    let mut held = None;
    for_a_while(|| {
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
        if raw != INVALID_HANDLE_VALUE {
            held = OwnedHandle::new(raw);
            return true;
        }
        // SAFETY: thread-local error code.
        matches!(map_win32_error(unsafe { GetLastError() }), CustodyError::NotFound)
    });
    held.ok_or(Refusal::RemovalIncomplete)
}

/// Repeats what a virus scanner or a backup may be in the way of, for up to 7.5 seconds.
fn for_a_while(mut done: impl FnMut() -> bool) -> bool {
    (0..25).any(|_| {
        done() || {
            thread::sleep(Duration::from_millis(300));
            false
        }
    })
}

/// Deletes what is in a protected folder but `keep`, without following a link. Says whether everything went.
pub(super) fn clear_folder(root: &Path, keep: &[&str]) -> bool {
    let Ok(entries) = fs::read_dir(root) else { return false };
    let mut all = true;
    for entry in entries {
        let Ok(entry) = entry else {
            all = false;
            continue;
        };
        if entry.file_name().to_str().is_some_and(|name| keep.contains(&name)) {
            continue;
        }
        all &= delete_entry(&entry.path()).is_ok();
    }
    all
}

/// Deletes one entry of a folder that nobody but `SYSTEM` and Administrators can change.
///
/// A folder inside it can still be somebody else's, who made it before ours was protected. They could change it for a
/// link at any moment, so such a folder is not entered: it goes if it is empty, and stays if it is not.
fn delete_entry(path: &Path) -> io::Result<()> {
    let other = || io::Error::from(io::ErrorKind::Other);
    let (is_dir, ours) = match open_no_follow(path, READ_CONTROL) {
        Ok(handle) => (
            handle_is_directory(handle.raw()).map_err(|_| other())?,
            // Also says no to a link. Here a list may be inherited.
            verify_handle_custody(handle.raw(), AclPolicy::AncestorDirectory).is_ok(),
        ),
        Err(CustodyError::NotFound) => return Ok(()),
        // An administrator may delete the folder of the keys and may not look at it.
        Err(_) => (fs::symlink_metadata(path)?.is_dir(), false),
    };
    if !is_dir {
        return remove_even_read_only(path, |path| fs::remove_file(path));
    }
    // This deletes a link itself.
    if fs::remove_dir(path).is_ok() {
        return Ok(());
    }
    if !ours || !clear_folder(path, &[]) {
        return Err(other());
    }
    remove_even_read_only(path, |path| fs::remove_dir(path))
}

fn remove_even_read_only(path: &Path, remove: impl Fn(&Path) -> io::Result<()>) -> io::Result<()> {
    remove(path).or_else(|_| {
        let mut permissions = fs::symlink_metadata(path)?.permissions();
        #[expect(clippy::permissions_set_readonly_false, reason = "it is about Unix, and the file is deleted next")]
        permissions.set_readonly(false);
        fs::set_permissions(path, permissions)?;
        remove(path)
    })
}

/// Writes why the service did not start to the Application log.
pub(super) fn log_refusal(refusal: Refusal) {
    log_event(EVENTLOG_ERROR_TYPE, u32::from(refusal.code()), &refusal.to_string());
}

/// Writes one event to the Application log. Setup does not fail for a log that cannot be written.
fn log_event(kind: REPORT_EVENT_TYPE, id: u32, message: &str) {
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
