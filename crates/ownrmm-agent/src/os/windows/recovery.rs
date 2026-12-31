//! The recovery service on Windows (`docs/spec/self-update.md`, `UP-10` to `UP-25`): the service `OwnRMMRecovery`, how it is
//! registered, and what the agent and it do to files, services and processes.
//!
//! What happens in which order is `ownrmm_agent_core::update::recovery`'s to say. Here is one call for each thing, and none
//! of them waits for long.

#![expect(unsafe_code, reason = "Win32 calls for services, processes and files live under crates/ownrmm-agent/src/os/")]

use std::ffi::c_void;
use std::fs;
use std::io::{self, Read as _};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, PoisonError, mpsc};
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::{OsRandom, RandomSource};
use ownrmm_agent_core::os::{Storage, StorageError};
use ownrmm_agent_core::update::recovery::{
    AgentService, Doing, EarlyPlace, End, File, Hashed, MANY_STARTS, Notice, Place, Registration, ServiceRun,
    run_service_start,
};
use ownrmm_agent_core::update::transaction::{CANDIDATE_FILE, OWN_FILE, Order, Process, SECOND_FILE};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::limits::RELEASE_FILE_BYTES;
use ownrmm_proto::update::UpdateFailure;
use windows_sys::Win32::Foundation::{
    ERROR_CALL_NOT_IMPLEMENTED, ERROR_FILE_NOT_FOUND, ERROR_INVALID_PARAMETER, ERROR_PATH_NOT_FOUND,
    ERROR_SERVICE_ALREADY_RUNNING, ERROR_SERVICE_DOES_NOT_EXIST, ERROR_SERVICE_MARKED_FOR_DELETE, ERROR_SUCCESS,
    FILETIME, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE, NO_ERROR, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_READ_ATTRIBUTES, FILE_RENAME_INFO,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FileRenameInfoEx, FlushFileBuffers,
    MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, SYNCHRONIZE,
    SetFileInformationByHandle,
};
use windows_sys::Win32::System::EventLog::EVENTLOG_ERROR_TYPE;
use windows_sys::Win32::System::Registry::{HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, RegFlushKey, RegOpenKeyExW};
use windows_sys::Win32::System::Services::{
    ChangeServiceConfig2W, ChangeServiceConfigW, ControlService, CreateServiceW, DeleteService, OpenSCManagerW,
    OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatusEx, RegisterServiceCtrlHandlerExW,
    SC_ACTION, SC_ACTION_RESTART, SC_MANAGER_CONNECT, SC_MANAGER_CREATE_SERVICE, SC_STATUS_PROCESS_INFO,
    SERVICE_ACCEPT_PRESHUTDOWN, SERVICE_ACCEPT_SHUTDOWN, SERVICE_ALL_ACCESS, SERVICE_AUTO_START, SERVICE_CHANGE_CONFIG,
    SERVICE_CONFIG_DESCRIPTION, SERVICE_CONFIG_FAILURE_ACTIONS, SERVICE_CONTROL_INTERROGATE,
    SERVICE_CONTROL_PRESHUTDOWN, SERVICE_CONTROL_SHUTDOWN, SERVICE_CONTROL_STOP, SERVICE_DESCRIPTIONW,
    SERVICE_DISABLED, SERVICE_ERROR_NORMAL, SERVICE_FAILURE_ACTIONSW, SERVICE_NO_CHANGE, SERVICE_QUERY_CONFIG,
    SERVICE_QUERY_STATUS, SERVICE_RUNNING, SERVICE_START, SERVICE_START_PENDING, SERVICE_START_TYPE, SERVICE_STATUS,
    SERVICE_STATUS_HANDLE, SERVICE_STATUS_PROCESS, SERVICE_STOP, SERVICE_STOP_PENDING, SERVICE_STOPPED,
    SERVICE_TABLE_ENTRYW, SERVICE_WIN32_OWN_PROCESS, SetServiceObjectSecurity, SetServiceStatus,
    StartServiceCtrlDispatcherW, StartServiceW,
};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::{
    FILE_RENAME_FLAG_POSIX_SEMANTICS, FILE_RENAME_FLAG_REPLACE_IF_EXISTS,
};

use super::acl::{AclPolicy, CustodyError, OwnedSecurityDescriptor, apply_protected_dacl, verify_path_custody};
use super::deleting;
use super::driver::ServiceSignal;
use super::handle::{OwnedHandle, OwnedScHandle, path_to_wide_null, to_wide_null, wide_ptr_to_string};
use super::msi::{
    NOTICES_FILE, SDDL_PROGRAM_FILE, clear_folder, forget_scheduled, is_regular_file_no_follow, log_event,
};
use super::registry::{OwnedHkey, read_hklm_string};
use super::service::{retarget_service_preserving_state_dir, wake_service};
use super::state_value;
use super::storage::WindowsStorage;
use super::update::{awake_ms, installer_at_work};
use crate::os::msi_setup::{ServiceProgramKind, classify_service_command};
use crate::os::recovery_command::{RecoveryCommand, program_beside, recovery_service_name, update_folder};

/// Lets only `SYSTEM` and Administrators read the program while an update is open (`UP-15`).
const SDDL_CLOSED_FILE: &str = "O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)";
/// Nobody else has any right to the recovery service (`UP-11`).
const SDDL_SERVICE: &str = "D:P(A;;GA;;;SY)(A;;GA;;;BA)";
/// Windows starts it again after 1, 5 and then always 10 seconds.
const RESTART_DELAYS_MS: [u32; 3] = [1_000, 5_000, 10_000];
const DISPLAY_NAME: &str = "OwnRMM Agent Update Recovery";
const DESCRIPTION: &str = "Replaces the OwnRMM agent's program during an update and puts the old one back if the new one does not work. It removes itself.";
/// Keys that a restart empties, by the transaction and by the agent's service.
const BOOT_MARK_KEY: &str = r"SOFTWARE\OwnRMM Update Boot ";
const LIFE_KEY: &str = r"SOFTWARE\OwnRMM Update Life ";
/// The value that [`state_value`] writes in a key.
const KEY_VALUE: &str = ownrmm_proto::intent::AGENT_STATE_VALUE;
/// The starts of the last 10 minutes count (`UP-11`).
const START_WINDOW_MS: u64 = 10 * 60_000;
/// Opening a program can wait for whoever has it open, for as long as they like. Nobody waits longer than this.
const OPEN_WAIT: Duration = Duration::from_secs(10);
/// The number of the event of a quarantine (`UP-23`).
const EVENT_QUARANTINED: u32 = 140;
/// The number of the event when the volatile life key cannot be read or written (`UP-11`, `UP-16`).
const EVENT_LIFE_KEY_ERROR: u32 = 141;

fn life_key_for(service: &str) -> String {
    format!("{LIFE_KEY}{service}")
}

fn parse_life(text: &str, now_ms: u64) -> (Option<u64>, Vec<u64>) {
    let (alive, starts) = text.split_once(';').unwrap_or_default();
    // What is later than now is from before a restart, or not ours.
    let time = |text: &str| text.parse::<u64>().ok().filter(|time| *time <= now_ms);
    (time(alive), starts.split(' ').filter_map(time).collect())
}

fn format_life(alive: Option<u64>, starts: &[u64]) -> String {
    let alive = alive.map(|time| time.to_string()).unwrap_or_default();
    let starts: Vec<String> = starts.iter().map(u64::to_string).collect();
    format!("{alive};{}", starts.join(" "))
}

fn record_start_in_window(starts: &mut Vec<u64>, now_ms: u64) -> u32 {
    starts.retain(|start| now_ms.saturating_sub(*start) < START_WINDOW_MS);
    starts.push(now_ms);
    // More than the service ever asks for are not kept.
    let older = starts.len().saturating_sub(16);
    starts.drain(..older);
    u32::try_from(starts.len()).unwrap_or(u32::MAX)
}

fn read_life(key: &str, now_ms: u64) -> Result<(Option<u64>, Vec<u64>), String> {
    match read_hklm_string(key, KEY_VALUE) {
        Ok(Some(text)) => Ok(parse_life(&text, now_ms)),
        Ok(None) => Ok((None, Vec::new())),
        Err(error) => Err(format!("read_hklm_string failed: {error:?}")),
    }
}

fn write_life(key: &str, alive: Option<u64>, starts: &[u64]) -> Result<(), StorageError> {
    state_value::say_in(key, &format_life(alive, starts))
}

fn count_start_in_key(key: &str, now_ms: u64) -> Result<u32, String> {
    let (alive, mut starts) = read_life(key, now_ms)?;
    let count = record_start_in_window(&mut starts, now_ms);
    write_life(key, alive, &starts).map_err(|error| format!("write_life failed: {error}"))?;
    Ok(count)
}

/// The PC, from the update folder.
#[derive(Debug)]
pub(super) struct WindowsPlace {
    program: PathBuf,
    state: WindowsStorage,
    updates: WindowsStorage,
    /// The agent's service.
    service: String,
    /// The recovery service's own, or `None` for the agent.
    signal: Option<Arc<ServiceSignal>>,
}

fn last_error() -> u32 {
    // SAFETY: the thread's own error code.
    unsafe { GetLastError() }
}

fn as_storage(code: u32) -> StorageError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => StorageError::NotFound,
        windows_sys::Win32::Foundation::ERROR_DISK_FULL => StorageError::NoSpace,
        windows_sys::Win32::Foundation::ERROR_ACCESS_DENIED => StorageError::PermissionDenied,
        windows_sys::Win32::Foundation::ERROR_SHARING_VIOLATION => StorageError::InterruptedReplace,
        _ => StorageError::Io(std::io::ErrorKind::Other),
    }
}

/// Opens a file, and a link itself instead of what it names.
fn open_file(path: &Path, access: u32, share: u32, flags: u32) -> Result<OwnedHandle, u32> {
    let wide = path_to_wide_null(path).map_err(|_| ERROR_INVALID_PARAMETER)?;
    // SAFETY: `wide` ends with a zero. The handle is not inherited, and `OwnedHandle` closes it.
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
        return Err(last_error());
    }
    OwnedHandle::new(raw).ok_or(ERROR_INVALID_PARAMETER)
}

/// Reads a program (bounded to `RELEASE_FILE_BYTES`) and gives its SHA-256. A link is none.
pub(super) fn hash_program(path: &Path) -> Hashed {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Hashed::Nothing,
        Ok(metadata) if !metadata.is_file() || metadata.len() > RELEASE_FILE_BYTES => {
            return Hashed::Is(Sha256Hex([0; 32]));
        }
        _ => {}
    }
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut options = fs::OpenOptions::new();
    options
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    let mut bytes = Vec::new();
    match options.open(path).and_then(|file| file.take(RELEASE_FILE_BYTES.saturating_add(1)).read_to_end(&mut bytes)) {
        Ok(_) if u64::try_from(bytes.len()).unwrap_or(u64::MAX) > RELEASE_FILE_BYTES => Hashed::Is(Sha256Hex([0; 32])),
        Ok(_) => Hashed::Is(Sha256Hex::of(&bytes)),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Hashed::Nothing,
        Err(_) => Hashed::Unreadable,
    }
}

/// Does something with a file on a thread. Whoever has it open can make Windows wait for them, and nobody here must. While one
/// thread still waits for a file, no other is sent after it.
pub(super) fn within_time<T: Send + 'static>(path: &Path, act: impl FnOnce() -> T + Send + 'static) -> Option<T> {
    static WAITING: Mutex<Vec<PathBuf>> = Mutex::new(Vec::new());
    let waiting = || WAITING.lock().unwrap_or_else(PoisonError::into_inner);
    let path = path.to_path_buf();
    {
        let mut waiting = waiting();
        if waiting.contains(&path) {
            return None;
        }
        waiting.push(path.clone());
    }
    let (say, hear) = mpsc::channel();
    let done = path.clone();
    let started = thread::Builder::new().spawn(move || {
        let result = act();
        WAITING.lock().unwrap_or_else(PoisonError::into_inner).retain(|path| *path != done);
        let _ = say.send(result);
    });
    if started.is_err() {
        waiting().retain(|waits| *waits != path);
        return None;
    }
    hear.recv_timeout(OPEN_WAIT).ok()
}

/// [`hash_program`], and nobody waits for whoever has it open.
pub(super) fn hash_in_time(path: &Path) -> Hashed {
    let program = path.to_path_buf();
    within_time(path, move || hash_program(&program)).unwrap_or(Hashed::Unreadable)
}

/// Puts what is known of a file or a folder on the disk.
fn flush(path: &Path, flags: u32) {
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    if let Ok(handle) = open_file(path, GENERIC_WRITE, share, flags) {
        // SAFETY: `handle` is open for writing.
        unsafe { FlushFileBuffers(handle.raw()) };
    }
}

/// Moves a file onto another one. Windows' own call first, which is on the disk when it returns. It replaces nothing that
/// somebody has open. The other one does, if they let others delete it (`W-3`).
fn move_over(from: &Path, onto: &Path) -> Result<(), u32> {
    let wide = |path: &Path| path_to_wide_null(path).map_err(|_| ERROR_INVALID_PARAMETER);
    let (from_wide, onto_wide) = (wide(from)?, wide(onto)?);
    // SAFETY: both paths end with a zero.
    let moved = unsafe {
        MoveFileExW(from_wide.as_ptr(), onto_wide.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
    };
    if moved != 0 {
        return Ok(());
    }
    let code = last_error();
    if matches!(code, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) {
        return Err(code);
    }
    let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
    let source = open_file(from, DELETE | SYNCHRONIZE | FILE_READ_ATTRIBUTES, share, FILE_FLAG_WRITE_THROUGH)?;
    // The structure ends with the first letter of the name. The name follows it.
    let name = onto_wide.strip_suffix(&[0]).unwrap_or(&onto_wide);
    let bytes = size_of::<FILE_RENAME_INFO>() + name.len() * 2;
    let mut buffer = vec![0_u64; bytes.div_ceil(8)];
    let info = buffer.as_mut_ptr().cast::<FILE_RENAME_INFO>();
    // SAFETY: `buffer` is aligned for the structure and has room for it and for the whole name behind it. `source` is open for
    // deleting, which a rename needs.
    let renamed = unsafe {
        (*info).Anonymous.Flags = FILE_RENAME_FLAG_REPLACE_IF_EXISTS | FILE_RENAME_FLAG_POSIX_SEMANTICS;
        (*info).FileNameLength = u32::try_from(name.len() * 2).unwrap_or(0);
        ptr::copy_nonoverlapping(name.as_ptr(), (&raw mut (*info).FileName).cast::<u16>(), name.len());
        SetFileInformationByHandle(
            source.raw(),
            FileRenameInfoEx,
            info.cast::<c_void>(),
            u32::try_from(bytes).unwrap_or(0),
        )
    };
    if renamed == 0 { Err(last_error()) } else { Ok(()) }
}

// ---- Services ----

/// An open service, and the manager that it was opened by.
struct Service {
    _manager: OwnedScHandle,
    handle: OwnedScHandle,
}

fn open_manager(access: u32) -> Result<OwnedScHandle, u32> {
    // SAFETY: null names mean this machine and its active database.
    OwnedScHandle::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), access) }).ok_or_else(last_error)
}

fn open_service(name: &str, access: u32) -> Result<Service, u32> {
    let manager = open_manager(SC_MANAGER_CONNECT)?;
    let wide = to_wide_null(name).map_err(|_| ERROR_INVALID_PARAMETER)?;
    // SAFETY: `manager` is open and `wide` ends with a zero.
    let raw = unsafe { OpenServiceW(manager.raw(), wide.as_ptr(), access) };
    let handle = OwnedScHandle::new(raw).ok_or_else(last_error)?;
    Ok(Service { _manager: manager, handle })
}

/// Query only, without retaining a service handle across a Windows Installer transaction (PK-44).
pub(super) fn service_status(name: &str) -> Result<SERVICE_STATUS_PROCESS, u32> {
    open_service(name, SERVICE_QUERY_STATUS)?.status()
}

impl Service {
    fn status(&self) -> Result<SERVICE_STATUS_PROCESS, u32> {
        let mut status = SERVICE_STATUS_PROCESS::default();
        let mut needed = 0;
        // SAFETY: `status` is the structure that `SC_STATUS_PROCESS_INFO` names, with its own size.
        let ok = unsafe {
            QueryServiceStatusEx(
                self.handle.raw(),
                SC_STATUS_PROCESS_INFO,
                (&raw mut status).cast(),
                size_of::<SERVICE_STATUS_PROCESS>() as u32,
                &mut needed,
            )
        };
        if ok == 0 { Err(last_error()) } else { Ok(status) }
    }

    /// Its command line and its start type.
    fn config(&self) -> Result<(String, SERVICE_START_TYPE), u32> {
        let mut needed = 0;
        // SAFETY: asks only for the size.
        unsafe { QueryServiceConfigW(self.handle.raw(), ptr::null_mut(), 0, &mut needed) };
        let min_words = size_of::<QUERY_SERVICE_CONFIGW>().div_ceil(size_of::<u64>());
        let mut buffer = vec![0_u64; (needed as usize).div_ceil(size_of::<u64>()).max(min_words)];
        let buf_bytes = buffer.len().saturating_mul(size_of::<u64>());
        if buf_bytes < size_of::<QUERY_SERVICE_CONFIGW>() {
            return Err(ERROR_INVALID_PARAMETER);
        }
        let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
        let size = u32::try_from(buf_bytes).unwrap_or(0);
        // SAFETY: `buffer` is 8-byte aligned (>= `align_of::<QUERY_SERVICE_CONFIGW>()`) and has `size` bytes
        // (>= `size_of::<QUERY_SERVICE_CONFIGW>()`).
        if unsafe { QueryServiceConfigW(self.handle.raw(), config, size, &mut needed) } == 0 {
            return Err(last_error());
        }
        // SAFETY: Windows has filled the structure, and its text lies in the same buffer.
        let (line, start_type) =
            unsafe { (wide_ptr_to_string((*config).lpBinaryPathName, 32_768), (*config).dwStartType) };
        Ok((line.unwrap_or_default(), start_type))
    }

    fn change(&self, start_type: SERVICE_START_TYPE, command_line: Option<&[u16]>) -> bool {
        let line = command_line.map_or(ptr::null(), <[u16]>::as_ptr);
        // SAFETY: the handle may change the configuration, and `line` is null or ends with a zero.
        unsafe {
            ChangeServiceConfigW(
                self.handle.raw(),
                SERVICE_NO_CHANGE,
                start_type,
                SERVICE_NO_CHANGE,
                line,
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            ) != 0
        }
    }

    /// Asks Windows to start it.
    ///
    /// # Errors
    ///
    /// Why it does not run and does not begin to: [`io::ErrorKind::PermissionDenied`] if Windows does not allow its program.
    fn start(&self) -> io::Result<()> {
        // SAFETY: the handle may start the service. There are no arguments.
        let started = unsafe { StartServiceW(self.handle.raw(), 0, ptr::null()) } != 0;
        // Windows also says that a service runs already while it is stopping, and does not start it afterwards (`W-13`).
        let code = last_error();
        let runs = started
            || (code == ERROR_SERVICE_ALREADY_RUNNING
                && self.status().is_ok_and(|status| status.dwCurrentState != SERVICE_STOP_PENDING));
        if runs { Ok(()) } else { Err(super::update::name_a_ban(io::Error::from_raw_os_error(code as i32))) }
    }
}

// ---- Processes ----

fn open_process(pid: u32, access: u32) -> Result<(OwnedHandle, Process), u32> {
    // SAFETY: the handle is not inherited, and `OwnedHandle` closes it.
    let raw = unsafe { OpenProcess(access | PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) };
    let handle = OwnedHandle::new(raw).ok_or_else(last_error)?;
    let mut times = [FILETIME::default(); 4];
    let [created, exited, kernel, user] = &mut times;
    // SAFETY: the handle may be asked, and all four are valid for the call.
    if unsafe { GetProcessTimes(handle.raw(), created, exited, kernel, user) } == 0 {
        return Err(last_error());
    }
    let created = u64::from(created.dwHighDateTime) << 32 | u64::from(created.dwLowDateTime);
    Ok((handle, Process { pid, created }))
}

/// The process with this number, if there is one now.
pub(super) fn process(pid: u32) -> Option<Process> {
    open_process(pid, 0).ok().map(|(_, process)| process)
}

fn has_ended(handle: &OwnedHandle, wait_ms: u32) -> bool {
    // SAFETY: the handle may be waited for.
    unsafe { WaitForSingleObject(handle.raw(), wait_ms) != WAIT_TIMEOUT }
}

fn end(process: Process) {
    if let Ok((handle, same)) = open_process(process.pid, PROCESS_TERMINATE | PROCESS_SYNCHRONIZE)
        && same == process
    {
        // SAFETY: the handle may end the process, and it is the one that is meant.
        unsafe { TerminateProcess(handle.raw(), 1) };
        has_ended(&handle, 5_000);
    }
}

/// Puts the list of services on the disk. By itself Windows does that at intervals (`W-7`).
fn flush_services() {
    let Ok(name) = to_wide_null(r"SYSTEM\CurrentControlSet\Services") else { return };
    let mut raw = ptr::null_mut();
    // SAFETY: `name` ends with a zero, and `OwnedHkey` closes the key.
    if unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, name.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut raw) }
        == ERROR_SUCCESS
    {
        let key = OwnedHkey::new(raw);
        // SAFETY: the key is open.
        unsafe { RegFlushKey(key.raw()) };
    }
}

/// Whether there is a recovery service beside this agent's service. In doubt there is.
pub(super) fn is_registered(agent_service: &str) -> bool {
    !matches!(
        open_service(&recovery_service_name(agent_service), SERVICE_QUERY_CONFIG),
        Err(ERROR_SERVICE_DOES_NOT_EXIST)
    )
}

/// The agent is neither installed nor removed by a command while it replaces its own program (`PK-26`, item 6).
///
/// # Errors
///
/// What to do.
pub(super) fn refuse_beside_update(agent_service: &str, program: &Path) -> Result<(), String> {
    // An entry without its program is only waiting for its deletion.
    let is_there = |folder: PathBuf| folder.join(OWN_FILE).exists();
    if !is_registered(agent_service) || !update_folder(program).is_some_and(is_there) {
        return Ok(());
    }
    Err("an update of the agent is not over. Wait until `ownrmm-agent updates show` names no open update, and try again. In \
         a quarantine, install the agent's package (msiexec /i)"
        .to_owned())
}

impl WindowsPlace {
    /// For the program that lies here, the agent's service and its state folder.
    ///
    /// # Errors
    ///
    /// A text. Nothing can be said about an update then.
    pub(super) fn open(
        program: &Path,
        folder: &Path,
        service: &str,
        state_dir: &Path,
        signal: Option<Arc<ServiceSignal>>,
    ) -> Result<Self, String> {
        let state = WindowsStorage::existing(state_dir.to_path_buf()).map_err(|error| error.to_string())?;
        Ok(Self {
            program: program.to_path_buf(),
            state: state.ok_or("there is no state folder")?,
            updates: WindowsStorage::for_admin_dir(folder.to_path_buf()).map_err(|error| error.to_string())?,
            service: service.to_owned(),
            signal,
        })
    }

    /// To clear an update away, also where there is no state folder any more. The state is not looked at for that.
    pub(super) fn to_clear(program: &Path, folder: &Path, service: &str) -> Option<Self> {
        let open = || WindowsStorage::for_admin_dir(folder.to_path_buf()).ok();
        Some(Self {
            program: program.to_path_buf(),
            state: open()?,
            updates: open()?,
            service: service.to_owned(),
            signal: None,
        })
    }

    fn path(&self, file: File) -> PathBuf {
        match file {
            File::Installed => self.program.clone(),
            File::Candidate => self.updates.root().join(CANDIDATE_FILE),
            File::Second => self.updates.root().join(SECOND_FILE),
            File::Own => self.updates.root().join(OWN_FILE),
        }
    }

    fn recovery(&self) -> String {
        recovery_service_name(&self.service)
    }

    fn life_key(&self) -> String {
        life_key_for(&self.service)
    }

    /// The last sign of life and the starts, as `alive;start start ...`.
    fn life(&self) -> Result<(Option<u64>, Vec<u64>), String> {
        read_life(&self.life_key(), self.awake_ms())
    }

    fn write_life(&self, alive: Option<u64>, starts: &[u64]) -> Result<(), StorageError> {
        write_life(&self.life_key(), alive, starts)
    }

    fn command(&self, order: &Order) -> RecoveryCommand {
        RecoveryCommand {
            service: self.service.clone(),
            state_dir: self.state.root().to_path_buf(),
            order: order.clone(),
        }
    }

    /// Makes the entry disabled, and gives it its access list and its restart rules (`UP-11`).
    fn create(&self, line: &[u16]) -> Result<Service, u32> {
        let manager = open_manager(SC_MANAGER_CONNECT | SC_MANAGER_CREATE_SERVICE)?;
        let wide = |text: &str| to_wide_null(text).map_err(|_| ERROR_INVALID_PARAMETER);
        let (name, display_name) = (wide(&self.recovery())?, wide(DISPLAY_NAME)?);
        // SAFETY: every text ends with a zero, and a null account is `LocalSystem`.
        let raw = unsafe {
            CreateServiceW(
                manager.raw(),
                name.as_ptr(),
                display_name.as_ptr(),
                SERVICE_ALL_ACCESS,
                SERVICE_WIN32_OWN_PROCESS,
                SERVICE_DISABLED,
                SERVICE_ERROR_NORMAL,
                line.as_ptr(),
                ptr::null(),
                ptr::null_mut(),
                ptr::null(),
                ptr::null(),
                ptr::null(),
            )
        };
        let handle = OwnedScHandle::new(raw).ok_or_else(last_error)?;
        Ok(Service { _manager: manager, handle })
    }

    /// The access list, the restart rules and the text. The first two are needed.
    fn configure(service: &Service) -> bool {
        let Ok(descriptor) = OwnedSecurityDescriptor::from_sddl(SDDL_SERVICE) else { return false };
        let mut actions = RESTART_DELAYS_MS.map(|delay| SC_ACTION { Type: SC_ACTION_RESTART, Delay: delay });
        let rules = SERVICE_FAILURE_ACTIONSW {
            dwResetPeriod: 86_400,
            lpRebootMsg: ptr::null_mut(),
            lpCommand: ptr::null_mut(),
            cActions: actions.len() as u32,
            lpsaActions: actions.as_mut_ptr(),
        };
        let what = DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
        let handle = service.handle.raw();
        // SAFETY: the handle has every right. The descriptor, the rules and the text outlive the calls.
        unsafe {
            if let Ok(mut text) = to_wide_null(DESCRIPTION) {
                let description = SERVICE_DESCRIPTIONW { lpDescription: text.as_mut_ptr() };
                ChangeServiceConfig2W(handle, SERVICE_CONFIG_DESCRIPTION, (&raw const description).cast());
            }
            SetServiceObjectSecurity(handle, what, descriptor.security_attributes().lpSecurityDescriptor) != 0
                && ChangeServiceConfig2W(handle, SERVICE_CONFIG_FAILURE_ACTIONS, (&raw const rules).cast()) != 0
        }
    }

    /// Ends the process of the recovery service, whichever it is.
    fn end_recovery_process(service: &Service) -> bool {
        let Ok(status) = service.status() else { return false };
        // A service never ends itself here: only the agent asks for this.
        if status.dwProcessId != 0
            && let Some(process) = process(status.dwProcessId)
        {
            end(process);
        }
        // The manager of the services hears of the end a moment later.
        (0..50).any(|_| {
            let is_stopped = service.status().is_ok_and(|status| status.dwCurrentState == SERVICE_STOPPED);
            if !is_stopped {
                thread::sleep(Duration::from_millis(100));
            }
            is_stopped
        })
    }
}

impl Place for WindowsPlace {
    fn state(&self) -> &dyn Storage {
        &self.state
    }

    fn updates(&self) -> &dyn Storage {
        &self.updates
    }

    fn rng(&self) -> &dyn RandomSource {
        &OsRandom
    }

    fn awake_ms(&self) -> u64 {
        awake_ms().unwrap_or_default()
    }

    fn pause(&mut self, ms: u64) {
        match &self.signal {
            Some(signal) => signal.wait_ms(ms),
            None => thread::sleep(Duration::from_millis(ms)),
        }
    }

    fn is_shutting_down(&self) -> bool {
        self.signal.as_ref().is_some_and(|signal| signal.is_shutdown_requested())
    }

    fn hash(&self, file: File) -> Hashed {
        hash_in_time(&self.path(file))
    }

    fn exchange(&mut self, from: File) -> Result<(), StorageError> {
        let (from, onto) = (self.path(from), self.program.clone());
        // Nothing that somebody else could change is ever put there (`TM-40`).
        verify_path_custody(&from, AclPolicy::ProtectedState, true).map_err(|error| match error {
            CustodyError::NotFound => StorageError::NotFound,
            _ => StorageError::PermissionDenied,
        })?;
        let moved = within_time(&self.program, move || {
            move_over(&from, &onto).map(|()| {
                flush(&onto, 0);
                for folder in [onto.parent(), from.parent()].into_iter().flatten() {
                    flush(folder, windows_sys::Win32::Storage::FileSystem::FILE_FLAG_BACKUP_SEMANTICS);
                }
            })
        });
        let outcome = moved.unwrap_or(Err(ERROR_INVALID_PARAMETER)).map_err(as_storage);
        if outcome.is_ok() {
            let _ = ensure_agent_not_on_rollback(&self.service, &self.program);
        }
        outcome
    }

    fn copy(&mut self, from: File, to: File) -> Result<(), StorageError> {
        let to = if to == File::Own { OWN_FILE } else { SECOND_FILE };
        copy_program(&self.path(from), &self.updates, to)
    }

    fn discard(&mut self, file: File) {
        let _ = deleting::remove(&self.path(file));
    }

    fn close_program(&mut self) -> Result<(), StorageError> {
        let path = self.program.clone();
        let closed = within_time(&self.program, move || {
            apply_protected_dacl(&path, SDDL_CLOSED_FILE).map_err(|_| StorageError::PermissionDenied)?;
            // Windows refuses this if somebody has it open and does not let others read or delete it. They would be in the way.
            // Whoever does is not: the rename passes them (`W-13`).
            let share = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
            open_file(&path, GENERIC_READ | DELETE, share, 0).map(drop).map_err(as_storage)
        });
        closed.unwrap_or(Err(StorageError::InterruptedReplace))
    }

    fn protect(&mut self) -> bool {
        apply_protected_dacl(&self.program, SDDL_PROGRAM_FILE).is_ok()
    }

    fn drop_scheduled(&mut self) -> bool {
        let Some(folder) = self.program.parent() else { return false };
        let is_dropped = forget_scheduled(folder, &[]).is_ok();
        // What a failed installation left beside the program is worth nothing without its entry. An installation that still
        // goes on needs its own. Keep a regular non-reparse `THIRD-PARTY-NOTICES.txt` (`P5.6`, `PK-1`).
        if is_dropped
            && !installer_at_work()
            && let Some(name) = self.program.file_name().and_then(|name| name.to_str())
        {
            let notices = folder.join(NOTICES_FILE);
            let mut keep = vec![name];
            if is_regular_file_no_follow(&notices) {
                keep.push(NOTICES_FILE);
            }
            let _ = clear_folder(folder, &keep);
        }
        is_dropped
    }

    fn agent(&self) -> AgentService {
        let service = match open_service(&self.service, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) {
            Ok(service) => service,
            Err(ERROR_SERVICE_DOES_NOT_EXIST) => return AgentService::Gone,
            Err(_) => return AgentService::Unknown,
        };
        let (Ok(status), Ok((_, start_type))) = (service.status(), service.config()) else {
            return AgentService::Unknown;
        };
        AgentService::There {
            doing: match status.dwCurrentState {
                SERVICE_STOPPED => Doing::Stopped,
                SERVICE_START_PENDING => Doing::Starting,
                SERVICE_STOP_PENDING => Doing::Stopping,
                _ => Doing::Running,
            },
            process: Some(status.dwProcessId).filter(|pid| *pid != 0).and_then(process),
            disabled: start_type == SERVICE_DISABLED,
        }
    }

    fn stop_agent(&mut self) {
        if let Ok(service) = open_service(&self.service, SERVICE_STOP) {
            let mut status = SERVICE_STATUS::default();
            // SAFETY: the handle may stop the service, and `status` is valid.
            unsafe { ControlService(service.handle.raw(), SERVICE_CONTROL_STOP, &mut status) };
        }
    }

    fn start_agent(&mut self) -> bool {
        if !ensure_agent_not_on_rollback(&self.service, &self.program) {
            return false;
        }
        open_service(&self.service, SERVICE_START | SERVICE_QUERY_STATUS).is_ok_and(|service| service.start().is_ok())
    }

    fn enable_agent(&mut self, enabled: bool) -> bool {
        let start_type = if enabled { SERVICE_AUTO_START } else { SERVICE_DISABLED };
        let changed =
            open_service(&self.service, SERVICE_CHANGE_CONFIG).is_ok_and(|service| service.change(start_type, None));
        flush_services();
        changed
    }

    fn wake_agent(&mut self) {
        let _ = wake_service(&self.service);
    }

    fn runs(&self, process: Process) -> bool {
        match open_process(process.pid, PROCESS_SYNCHRONIZE) {
            Ok((handle, same)) => same == process && !has_ended(&handle, 0),
            // There is no process with that number.
            Err(ERROR_INVALID_PARAMETER) => false,
            Err(_) => true,
        }
    }

    fn end_process(&mut self, process: Process) {
        end(process);
    }

    fn installer_at_work(&self) -> bool {
        installer_at_work()
    }

    fn has_boot_mark(&self, id: &Id) -> bool {
        super::registry::hklm_key_exists(&format!("{BOOT_MARK_KEY}{}", id.as_str())).unwrap_or(false)
    }

    fn give_sign_of_life(&mut self) {
        let now_ms = self.awake_ms();
        match self.life() {
            Ok((_, starts)) => {
                if let Err(error) = self.write_life(Some(now_ms), &starts) {
                    log_event(
                        EVENTLOG_ERROR_TYPE,
                        EVENT_LIFE_KEY_ERROR,
                        &format!("OwnRMMRecovery could not write its sign of life to HKLM: {error}"),
                    );
                }
            }
            Err(error) => log_event(
                EVENTLOG_ERROR_TYPE,
                EVENT_LIFE_KEY_ERROR,
                &format!("OwnRMMRecovery could not read its sign of life key from HKLM: {error}"),
            ),
        }
    }

    fn last_sign_of_life(&self) -> Option<u64> {
        self.life().ok().and_then(|(alive, _)| alive)
    }

    fn count_start(&mut self) -> u32 {
        match count_start_in_key(&self.life_key(), self.awake_ms()) {
            Ok(count) => count,
            Err(error) => {
                log_event(
                    EVENTLOG_ERROR_TYPE,
                    EVENT_LIFE_KEY_ERROR,
                    &format!(
                        "OwnRMMRecovery could not persist its start count in HKLM ({error}); resting to avoid a restart loop."
                    ),
                );
                MANY_STARTS
            }
        }
    }

    fn make_boot_mark(&mut self, id: &Id) -> bool {
        let key = format!("{BOOT_MARK_KEY}{}", id.as_str());
        state_value::say_in(&key, "").is_ok() && self.has_boot_mark(id)
    }

    fn registration(&self) -> Registration {
        let line = match open_service(&self.recovery(), SERVICE_QUERY_CONFIG) {
            Ok(service) => service.config().map(|(line, _)| line),
            Err(ERROR_SERVICE_DOES_NOT_EXIST) => return Registration::Nothing,
            Err(code) => Err(code),
        };
        let folder = self.updates.root().to_str().unwrap_or_default();
        Registration::There(
            line.ok().and_then(|line| RecoveryCommand::parse(&line, folder)).map(|command| command.order),
        )
    }

    fn register(&mut self, order: &Order) -> Result<(), UpdateFailure> {
        let folder = self.updates.root().to_str().unwrap_or_default();
        let Ok(line) = self.command(order).format(folder) else { return Err(UpdateFailure::NotPrepared) };
        let Ok(line_wide) = to_wide_null(&line) else { return Err(UpdateFailure::NotPrepared) };
        let service = match open_service(&self.recovery(), SERVICE_ALL_ACCESS) {
            Ok(service) => service,
            Err(ERROR_SERVICE_DOES_NOT_EXIST) => match self.create(&line_wide) {
                Ok(service) => service,
                Err(_) => return Err(UpdateFailure::NotPrepared),
            },
            Err(_) => return Err(UpdateFailure::NotPrepared),
        };
        let is_ready = Self::configure(&service)
            && service.change(SERVICE_AUTO_START, Some(&line_wide))
            && service
                .config()
                .is_ok_and(|(registered, start_type)| registered == line && start_type == SERVICE_AUTO_START);
        flush_services();
        if !is_ready {
            return Err(UpdateFailure::NotPrepared);
        }
        service.start().map_err(|error| match error.kind() {
            io::ErrorKind::PermissionDenied => UpdateFailure::NotAllowed,
            _ => UpdateFailure::NotPrepared,
        })
    }

    fn start_recovery(&mut self) {
        // On a thread of its own: Windows can take half a minute to say that a service did not start.
        static ASKING: AtomicBool = AtomicBool::new(false);
        if ASKING.swap(true, Ordering::SeqCst) {
            return;
        }
        let name = self.recovery();
        let started = thread::Builder::new().spawn(move || {
            let access = SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG | SERVICE_START;
            if let Ok(service) = open_service(&name, access)
                && service.status().is_ok_and(|status| status.dwCurrentState == SERVICE_STOPPED)
                && service.config().is_ok_and(|(_, start_type)| start_type == SERVICE_AUTO_START)
            {
                let _ = service.start();
            }
            ASKING.store(false, Ordering::SeqCst);
        });
        if started.is_err() {
            ASKING.store(false, Ordering::SeqCst);
        }
    }

    fn end_recovery(&mut self) -> bool {
        match open_service(&self.recovery(), SERVICE_QUERY_STATUS | SERVICE_CHANGE_CONFIG) {
            Ok(service) => {
                // Disabled first, or Windows would start it again.
                (service.change(SERVICE_DISABLED, None) || last_error() == ERROR_SERVICE_MARKED_FOR_DELETE)
                    && Self::end_recovery_process(&service)
            }
            Err(code) => code == ERROR_SERVICE_DOES_NOT_EXIST,
        }
    }

    fn deregister(&mut self) -> bool {
        if let Registration::There(Some(order)) = self.registration() {
            state_value::delete_key(&format!("{BOOT_MARK_KEY}{}", order.transaction.as_str()));
        }
        let is_gone = match open_service(&self.recovery(), DELETE) {
            Ok(service) => {
                // SAFETY: the handle may delete the service.
                unsafe { DeleteService(service.handle.raw()) != 0 || GetLastError() == ERROR_SERVICE_MARKED_FOR_DELETE }
            }
            Err(code) => code == ERROR_SERVICE_DOES_NOT_EXIST,
        };
        state_value::delete_key(&self.life_key());
        flush_services();
        is_gone
    }

    fn notice(&mut self, notice: Notice) {
        match notice {
            Notice::Quarantined => log_event(
                EVENTLOG_ERROR_TYPE,
                EVENT_QUARANTINED,
                "The program of the OwnRMM agent is damaged, and so is every copy of it. The agent's service was disabled, so \
                 that Windows does not start a file that nobody can vouch for. Install the agent's package again.",
            ),
        }
    }
}

/// Copies a program into the update folder in bounded 64 KiB chunks (capped at `RELEASE_FILE_BYTES`), in the
/// place of what is there, and puts it on the disk.
pub(super) fn copy_program(from: &Path, updates: &WindowsStorage, name: &str) -> Result<(), StorageError> {
    use std::os::windows::fs::OpenOptionsExt as _;
    let mut src = fs::OpenOptions::new()
        .read(true)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(from)
        .map_err(|error| match error.kind() {
            std::io::ErrorKind::NotFound => StorageError::NotFound,
            kind => StorageError::Io(kind),
        })?;
    let meta = src.metadata().map_err(|error| StorageError::Io(error.kind()))?;
    if !meta.is_file() || meta.len() > RELEASE_FILE_BYTES {
        return Err(StorageError::Io(std::io::ErrorKind::InvalidData));
    }
    match updates.remove_file(name) {
        Ok(()) | Err(StorageError::NotFound) => {}
        Err(error) => return Err(error),
    }
    let written = updates.create_temp(name).and_then(|mut file| {
        let mut buf = [0u8; 64 * 1024];
        let mut total: u64 = 0;
        loop {
            let read_n = src.read(&mut buf).map_err(|error| StorageError::Io(error.kind()))?;
            if read_n == 0 {
                break;
            }
            total = total.saturating_add(u64::try_from(read_n).unwrap_or(u64::MAX));
            if total > RELEASE_FILE_BYTES {
                return Err(StorageError::Io(std::io::ErrorKind::InvalidData));
            }
            let mut rest = &buf[..read_n];
            while !rest.is_empty() {
                let count = file.write_chunk(rest)?;
                rest =
                    rest.get(count..).filter(|_| count > 0).ok_or(StorageError::Io(std::io::ErrorKind::WriteZero))?;
            }
        }
        file.sync_data()
    });
    if written.is_err() {
        let _ = updates.remove_file(name);
    }
    written
}

// ---- The service ----

static COMMAND: OnceLock<RecoveryCommand> = OnceLock::new();

/// `ownrmm-agent recover ...`, as Windows starts the recovery service. Nobody else can: it has to be a service.
///
/// # Errors
///
/// A text, when the options are not ours or Windows did not start it as a service.
pub fn run_service(args: &[String]) -> Result<(), String> {
    let command = RecoveryCommand::from_args(args).ok_or("`recover` is started by Windows only")?;
    let mut name = to_wide_null(&recovery_service_name(&command.service)).map_err(str::to_owned)?;
    COMMAND.set(command).map_err(|_| "it runs already")?;
    let table = [
        SERVICE_TABLE_ENTRYW { lpServiceName: name.as_mut_ptr(), lpServiceProc: Some(service_main) },
        SERVICE_TABLE_ENTRYW { lpServiceName: ptr::null_mut(), lpServiceProc: None },
    ];
    // SAFETY: the table ends with an empty entry and outlives the call, which returns when the service has ended.
    if unsafe { StartServiceCtrlDispatcherW(table.as_ptr()) } == 0 {
        return Err(format!("StartServiceCtrlDispatcherW failed with Win32 error {}", last_error()));
    }
    Ok(())
}

unsafe extern "system" fn on_control(control: u32, _type: u32, _data: *mut c_void, context: *mut c_void) -> u32 {
    match control {
        // Both words of a shutdown. A stop request is not taken (`UP-11`).
        SERVICE_CONTROL_SHUTDOWN | SERVICE_CONTROL_PRESHUTDOWN => {
            // SAFETY: `context` is the signal that `service_main` keeps for as long as the process lives.
            unsafe { &*context.cast::<ServiceSignal>() }.request_os_shutdown();
            NO_ERROR
        }
        SERVICE_CONTROL_INTERROGATE => NO_ERROR,
        _ => ERROR_CALL_NOT_IMPLEMENTED,
    }
}

fn report(handle: SERVICE_STATUS_HANDLE, state: u32) {
    let status = SERVICE_STATUS {
        dwServiceType: SERVICE_WIN32_OWN_PROCESS,
        dwCurrentState: state,
        dwControlsAccepted: if state == SERVICE_RUNNING {
            SERVICE_ACCEPT_SHUTDOWN | SERVICE_ACCEPT_PRESHUTDOWN
        } else {
            0
        },
        ..SERVICE_STATUS::default()
    };
    // SAFETY: `handle` is the one that Windows gave this service.
    unsafe { SetServiceStatus(handle, &status) };
}

unsafe extern "system" fn service_main(_count: u32, _args: *mut windows_sys::core::PWSTR) {
    let (Some(command), Ok(signal)) = (COMMAND.get(), ServiceSignal::new()) else { fail() };
    let signal = Arc::new(signal);
    let Ok(name) = to_wide_null(&recovery_service_name(&command.service)) else { fail() };
    // SAFETY: `name` ends with a zero. The signal is never given back, so it outlives every call of the handler.
    let handle = unsafe {
        RegisterServiceCtrlHandlerExW(name.as_ptr(), Some(on_control), Arc::into_raw(Arc::clone(&signal)).cast())
    };
    if handle.is_null() {
        fail();
    }
    report(handle, SERVICE_RUNNING);
    if recover(command, signal).is_err() {
        fail();
    }
    report(handle, SERVICE_STOPPED);
}

/// Ends without a word to Windows. That is what makes it start the service again (`W-5`).
fn fail() -> ! {
    std::process::exit(1)
}

struct WindowsEarlyPlace<'a> {
    service: &'a str,
    order: &'a Order,
    program: Option<PathBuf>,
    signal: Arc<ServiceSignal>,
}

impl EarlyPlace for WindowsEarlyPlace<'_> {
    fn awake_ms(&self) -> u64 {
        awake_ms().unwrap_or_default()
    }

    fn pause(&mut self, ms: u64) {
        self.signal.wait_ms(ms);
    }

    fn is_shutting_down(&self) -> bool {
        self.signal.is_shutdown_requested()
    }

    fn count_start(&mut self) -> Option<u32> {
        let key = life_key_for(self.service);
        match count_start_in_key(&key, self.awake_ms()) {
            Ok(starts) => Some(starts),
            Err(error) => {
                log_event(
                    EVENTLOG_ERROR_TYPE,
                    EVENT_LIFE_KEY_ERROR,
                    &format!(
                        "OwnRMMRecovery could not persist its start count in HKLM ({error}); resting to avoid a restart loop."
                    ),
                );
                None
            }
        }
    }

    fn start_matching_agent(&mut self) {
        let Some(program) = self.program.as_deref() else { return };
        let hash = hash_in_time(program);
        if [self.order.predecessor, self.order.candidate].iter().any(|good| hash == Hashed::Is(*good))
            && ensure_agent_not_on_rollback(self.service, program)
            && let Ok(service) = open_service(self.service, SERVICE_START | SERVICE_QUERY_STATUS)
        {
            let _ = service.start();
        }
    }
}

/// If `service_name` currently points at `ownrmm-agent.rollback.exe` inside `canonical_program`'s folder, retargets
/// SCM back to `canonical_program` (`ownrmm-agent.exe`) before starting the service (`PK-18` item 3, `PK-26`).
/// Fails closed (`false`) if SCM config cannot be read or if retargeting fails so a barred candidate is never started.
fn ensure_agent_not_on_rollback(service_name: &str, canonical_program: &Path) -> bool {
    let Some(canonical_str) = canonical_program.to_str() else { return false };
    let Ok(service) = open_service(service_name, SERVICE_QUERY_CONFIG) else { return false };
    let Ok((line, _)) = service.config() else { return false };
    let on_rollback = classify_service_command(&line, canonical_str, true)
        .is_some_and(|target| target.kind == ServiceProgramKind::Rollback);
    if !on_rollback {
        return true;
    }
    retarget_service_preserving_state_dir(service_name, canonical_program, canonical_program).is_ok()
}

fn resolve_update_paths() -> Result<(PathBuf, PathBuf), String> {
    let own = std::env::current_exe().map_err(|error| error.to_string())?;
    verify_path_custody(&own, AclPolicy::ProtectedState, true).map_err(|error| error.to_string())?;
    let folder = own.parent().ok_or("this program lies in no folder")?.to_path_buf();
    let program = program_beside(&folder).ok_or("this is not an update folder")?;
    Ok((program, folder))
}

fn recover(command: &RecoveryCommand, signal: Arc<ServiceSignal>) -> Result<End, String> {
    let fallback_program = std::env::current_exe().ok().and_then(|own| own.parent().and_then(program_beside));
    let mut early = WindowsEarlyPlace {
        service: &command.service,
        order: &command.order,
        program: fallback_program,
        signal: Arc::clone(&signal),
    };
    match run_service_start(&mut early, &command.order, || {
        let (program, folder) = resolve_update_paths()?;
        WindowsPlace::open(&program, &folder, &command.service, &command.state_dir, Some(Arc::clone(&signal)))
    }) {
        ServiceRun::Ran(end) => Ok(end),
        ServiceRun::OpenFailed { shut_down: true, .. } => Ok(End::ShutDown),
        ServiceRun::OpenFailed { error, shut_down: false, .. } => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use std::process::{Command, Stdio};
    use std::sync::atomic::AtomicU32;

    use ownrmm_agent_core::update::handover::{clean_up, phase_of, tend};
    use ownrmm_agent_core::update::transaction::{ProgramInfo, Transaction};
    use ownrmm_proto::encoding::Version;
    use ownrmm_proto::update::{Outcome, Phase, RollbackReason, TransactionState, UpdateRecord};

    use super::super::acl::{SDDL_PROGRAM_DIR, create_protected_dir, is_current_process_local_system};
    use super::super::inspect::verify_non_admin_denied;
    use super::super::own_folder;
    use super::super::process::windows_system_directory;
    use super::super::tests::handle_activity_shared;
    use super::*;
    use crate::os::recovery_command::update_folder;

    /// An agent's folders where users cannot make one. All of it is gone afterwards.
    struct Pc {
        folder: PathBuf,
        place: WindowsPlace,
    }

    impl Pc {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!("OwnRMM-rec-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let folder = PathBuf::from(r"C:\Program Files").join(&name);
            assert!(create_protected_dir(&folder, SDDL_PROGRAM_DIR).expect("this test runs as an administrator"));
            let program = folder.join("ownrmm-agent.exe");
            fs::write(&program, b"old").expect("a program");
            apply_protected_dacl(&program, SDDL_PROGRAM_FILE).expect("a list");
            let state = folder.join("state");
            own_folder::claim(&state).expect("a state folder");
            let updates = update_folder(&program).expect("a folder");
            let place = WindowsPlace::open(&program, &updates, &name, &state, None).expect("a place");
            Self { folder, place }
        }

        fn lay(&self, name: &str, bytes: &[u8]) {
            let _ = self.place.updates.remove_file(name);
            let mut file = self.place.updates.create_temp(name).expect("a file");
            assert_eq!(file.write_chunk(bytes).expect("written"), bytes.len());
            file.sync_data().expect("on the disk");
        }

        fn order(&self) -> Order {
            Order {
                transaction: Id::from_bytes([u8::try_from(std::process::id() % 251).expect("small"); 16]),
                version: Version::new(1, 6, 0),
                predecessor: Sha256Hex::of(b"old"),
                candidate: Sha256Hex::of(b"new"),
            }
        }
    }

    impl Drop for Pc {
        fn drop(&mut self) {
            self.place.deregister();
            own_folder::forget(&self.folder.join("state"));
            let _ = fs::remove_dir_all(self.place.updates.root());
            let _ = fs::remove_dir_all(&self.folder);
        }
    }

    fn hold(path: &Path, share: u32) -> OwnedHandle {
        open_file(path, GENERIC_READ, share, 0).expect("open")
    }

    #[test]
    fn up_15_a_reader_that_lets_others_delete_does_not_hold_an_exchange_up_and_another_one_does() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let program = pc.place.program.clone();
        assert_eq!(pc.place.exchange(File::Candidate), Err(StorageError::NotFound));
        pc.lay(CANDIDATE_FILE, b"new");
        // Nobody can be in the way of an exchange that nobody could have opened the program for.
        let stubborn = hold(&program, FILE_SHARE_READ);
        assert_eq!(pc.place.close_program(), Err(StorageError::InterruptedReplace), "somebody has it open");
        assert!(pc.place.exchange(File::Candidate).is_err());
        assert_eq!(pc.place.hash(File::Installed), Hashed::Is(Sha256Hex::of(b"old")));
        assert_eq!(pc.place.hash(File::Candidate), Hashed::Is(Sha256Hex::of(b"new")));
        drop(stubborn);
        let unfair = hold(&program, FILE_SHARE_DELETE);
        assert_eq!(pc.place.close_program(), Err(StorageError::InterruptedReplace), "nobody else could read it");
        drop(unfair);
        let scanner = hold(&program, FILE_SHARE_READ | FILE_SHARE_DELETE);
        assert_eq!(pc.place.close_program(), Ok(()), "it is in nobody's way");
        drop(scanner);
        let reads = GENERIC_READ;
        let is_system = is_current_process_local_system().expect("a user");
        assert!(is_system || verify_non_admin_denied(&program, reads).expect("asked"), "no user opens it from now on");
        let scanner = hold(&program, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE);
        assert_eq!(pc.place.exchange(File::Candidate), Ok(()));
        assert_eq!(pc.place.hash(File::Installed), Hashed::Is(Sha256Hex::of(b"new")));
        assert_eq!(pc.place.hash(File::Candidate), Hashed::Nothing);
        drop(scanner);
        assert!(is_system || verify_non_admin_denied(&program, reads).expect("asked"), "the list comes with the file");
        assert!(pc.place.protect());
        assert!(is_system || !verify_non_admin_denied(&program, reads).expect("asked"), "and users read it again");
        verify_path_custody(&program, AclPolicy::ProgramBinary, true).expect("the agent starts from it");
    }

    #[test]
    fn up_15_a_program_that_runs_is_not_replaced_and_one_that_has_ended_is() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let ping = PathBuf::from(windows_system_directory().expect("a folder")).join("ping.exe");
        fs::write(&pc.place.program, fs::read(ping).expect("a program")).expect("written");
        let before = pc.place.hash(File::Installed);
        pc.lay(CANDIDATE_FILE, b"new");
        let mut child = Command::new(&pc.place.program)
            .args(["-n", "60", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .spawn()
            .expect("it runs");
        let process = process(child.id()).expect("a process");
        assert!(pc.place.runs(process));
        assert!(!pc.place.runs(Process { created: process.created + 1, ..process }), "a number is used again");
        assert!(pc.place.exchange(File::Candidate).is_err());
        assert_eq!(pc.place.hash(File::Installed), before);
        pc.place.end_process(Process { created: process.created + 1, ..process });
        assert!(pc.place.runs(process), "another one is meant");
        pc.place.end_process(process);
        assert!(!pc.place.runs(process));
        let _ = child.wait();
        // Windows can hold the file for a moment longer.
        let is_moved = (0..100).any(|_| {
            thread::sleep(Duration::from_millis(50));
            pc.place.exchange(File::Candidate).is_ok()
        });
        assert!(is_moved);
        assert_eq!(pc.place.hash(File::Installed), Hashed::Is(Sha256Hex::of(b"new")));
    }

    #[test]
    fn up_11_the_service_is_registered_as_it_is_read_back_and_users_have_no_right_to_it() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let order = pc.order();
        assert_eq!(pc.place.registration(), Registration::Nothing);
        assert!(pc.place.end_recovery() && pc.place.deregister(), "nothing is there to end or to delete");
        // There is no program to start, so it is registered and does not run.
        assert!(pc.place.register(&order).is_err());
        assert_eq!(pc.place.registration(), Registration::There(Some(order.clone())));
        let service = open_service(&pc.place.recovery(), SERVICE_ALL_ACCESS).expect("open");
        assert_eq!(service.config().expect("asked").1, SERVICE_AUTO_START, "it starts with Windows");
        drop(service);
        let text = Command::new("sc.exe").args(["sdshow", &pc.place.recovery()]).output().expect("sc.exe").stdout;
        let text = String::from_utf8_lossy(&text);
        assert!(text.contains(";;;SY)") && text.contains(";;;BA)"), "{text}");
        assert_eq!(text.matches("(A;").count(), 2, "{text}");
        assert!(pc.place.end_recovery());
        let service = open_service(&pc.place.recovery(), SERVICE_ALL_ACCESS).expect("open");
        assert_eq!(service.config().expect("asked").1, SERVICE_DISABLED, "Windows starts it never again");
        // Another line is not one of ours, and is never taken for an order.
        let odd = to_wide_null(r#""C:\Windows\System32\ping.exe" recover"#).expect("text");
        assert!(service.change(SERVICE_NO_CHANGE, Some(&odd)));
        drop(service);
        assert_eq!(pc.place.registration(), Registration::There(None));
        assert!(pc.place.register(&order).is_err(), "an entry that is there is changed and not made anew");
        assert_eq!(pc.place.registration(), Registration::There(Some(order)));
        assert!(pc.place.deregister());
        assert_eq!(pc.place.registration(), Registration::Nothing);
    }

    #[test]
    fn up_16_the_boot_mark_and_the_sign_of_life_are_in_keys_that_a_restart_empties() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let order = pc.order();
        assert!(!pc.place.has_boot_mark(&order.transaction));
        assert!(pc.place.make_boot_mark(&order.transaction));
        assert!(pc.place.has_boot_mark(&order.transaction));
        assert_eq!(pc.place.last_sign_of_life(), None);
        assert_eq!((pc.place.count_start(), pc.place.count_start()), (1, 2));
        pc.place.give_sign_of_life();
        let life_ms = pc.place.last_sign_of_life().expect("a sign");
        assert!(pc.place.awake_ms().saturating_sub(life_ms) < 60_000);
        assert_eq!(pc.place.count_start(), 3, "neither forgets the other");
        assert_eq!(pc.place.last_sign_of_life(), Some(life_ms));
        pc.place.write_life(Some(u64::MAX), &[u64::MAX]).expect("written");
        assert_eq!((pc.place.last_sign_of_life(), pc.place.count_start()), (None, 1), "later than now is none");
        // Only a volatile key can hold a volatile one, and a key that lasts cannot be made below it.
        for key in [format!("{BOOT_MARK_KEY}{}", order.transaction.as_str()), pc.place.life_key()] {
            let below = to_wide_null(&format!("{key}\\x")).expect("text");
            let mut raw = ptr::null_mut();
            // SAFETY: `below` ends with a zero, and nothing is made if Windows says what this test expects.
            let code = unsafe {
                windows_sys::Win32::System::Registry::RegCreateKeyExW(
                    HKEY_LOCAL_MACHINE,
                    below.as_ptr(),
                    0,
                    ptr::null(),
                    windows_sys::Win32::System::Registry::REG_OPTION_NON_VOLATILE,
                    KEY_READ | KEY_WOW64_64KEY,
                    ptr::null(),
                    &mut raw,
                    ptr::null_mut(),
                )
            };
            assert_eq!(code, windows_sys::Win32::Foundation::ERROR_CHILD_MUST_BE_VOLATILE, "{key}");
        }
        let _ = pc.place.register(&order);
        assert!(pc.place.deregister());
        assert!(!pc.place.has_boot_mark(&order.transaction), "both go with the registration");
        assert_eq!(pc.place.last_sign_of_life(), None);
    }

    #[test]
    fn up_24_up_26_an_open_update_is_seen_and_cleaned_away_only_when_it_is_over() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let order = pc.order();
        let (old, new) = (order.predecessor, order.candidate);
        assert_eq!(phase_of(&pc.place, old), Phase::NoUpdate);
        let program = |sha256| ProgramInfo { version: Version::new(1, 5, 0), sha256, size_bytes: 3 };
        let transaction = Transaction {
            id: order.transaction.clone(),
            state: TransactionState::Probation,
            predecessor: program(old),
            candidate: ProgramInfo { version: order.version, ..program(new) },
            writer: process(std::process::id()).expect("this process"),
            prepared_ms: pc.place.awake_ms(),
            record: UpdateRecord::default(),
            began_ms: Some(pc.place.awake_ms()),
            started: None,
            outcome: None,
            waited_ms: 0,
            takeovers: 0,
            disabled: false,
        };
        transaction.write(pc.place.updates(), &OsRandom).expect("written");
        pc.lay(SECOND_FILE, b"old");
        let _ = pc.place.register(&order);
        assert_eq!((phase_of(&pc.place, old), phase_of(&pc.place, new)), (Phase::Beside, Phase::Probation));
        assert!(!clean_up(&mut pc.place, new));
        let since_ms = pc.place.awake_ms();
        tend(&mut pc.place, new, since_ms);
        assert_eq!(phase_of(&pc.place, new), Phase::Probation, "not before 10 minutes");
        let mut record = UpdateRecord::default();
        record.end(&order.transaction, order.version, Outcome::RolledBack(RollbackReason::TimeoutConnect));
        ownrmm_agent_core::update::write_record(pc.place.state(), &OsRandom, &record).expect("written");
        assert_eq!(phase_of(&pc.place, new), Phase::NoUpdate);
        assert!(clean_up(&mut pc.place, old));
        assert_eq!(pc.place.registration(), Registration::Nothing);
        assert_eq!(fs::read_dir(pc.place.updates.root()).expect("a folder").count(), 0);
    }

    #[test]
    fn up_10_a_copy_is_whole_and_only_for_administrators() {
        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        copy_program(&pc.place.program, &pc.place.updates, OWN_FILE).expect("copied");
        assert_eq!(pc.place.copy(File::Own, File::Second), Ok(()));
        for file in [File::Own, File::Second] {
            assert_eq!(pc.place.hash(file), Hashed::Is(Sha256Hex::of(b"old")));
            verify_path_custody(&pc.place.path(file), AclPolicy::ProtectedState, true).expect("ours alone");
        }
        pc.place.discard(File::Second);
        assert_eq!(pc.place.hash(File::Second), Hashed::Nothing);
        assert_eq!(pc.place.copy(File::Second, File::Own), Err(StorageError::NotFound));
        assert_eq!(pc.place.hash(File::Own), Hashed::Is(Sha256Hex::of(b"old")), "a copy of nothing replaces nothing");
    }

    #[test]
    fn f590_up_11_up_16_life_key_parse_format_and_window_counting() {
        let now_ms = 20 * 60_000;
        let text = format_life(Some(now_ms - 5_000), &[now_ms - START_WINDOW_MS, now_ms - 1_000, now_ms + 1]);
        let (alive, mut starts) = parse_life(&text, now_ms);
        assert_eq!(alive, Some(now_ms - 5_000));
        // Future timestamp is ignored as stale/from another boot.
        assert_eq!(starts, vec![now_ms - START_WINDOW_MS, now_ms - 1_000]);
        // Exact START_WINDOW_MS boundary is pruned; current start is added -> 2 starts in window.
        assert_eq!(record_start_in_window(&mut starts, now_ms), 2);
        assert_eq!(starts, vec![now_ms - 1_000, now_ms]);
        // Reaching MANY_STARTS (5) within 10 minutes.
        assert_eq!(record_start_in_window(&mut starts, now_ms + 1_000), 3);
        assert_eq!(record_start_in_window(&mut starts, now_ms + 2_000), 4);
        assert_eq!(record_start_in_window(&mut starts, now_ms + 3_000), MANY_STARTS);
        // Bounded to 16 entries.
        for i in 4..25 {
            let _ = record_start_in_window(&mut starts, now_ms + i * 1_000);
        }
        assert_eq!(starts.len(), 16);
    }

    #[test]
    fn f590_up_11_up_16_early_place_counts_before_open_and_wakes_on_shutdown() {
        struct LifeKeyGuard(String);
        impl Drop for LifeKeyGuard {
            fn drop(&mut self) {
                state_value::delete_key(&self.0);
            }
        }

        let _guard = handle_activity_shared();
        let service = format!("OwnRMM-f590-{}", std::process::id());
        let key = life_key_for(&service);
        state_value::delete_key(&key);
        let _cleanup = LifeKeyGuard(key.clone());

        let order = Order {
            transaction: Id::from_bytes([0x59; 16]),
            version: Version::new(1, 6, 0),
            predecessor: Sha256Hex::of(b"old"),
            candidate: Sha256Hex::of(b"new"),
        };

        // Starts 1–4 with early open failure count in HKLM and return promptly without resting.
        for expected in 1..MANY_STARTS {
            let signal = Arc::new(ServiceSignal::new().expect("signal"));
            let mut early = WindowsEarlyPlace { service: &service, order: &order, program: None, signal };
            let res = run_service_start(&mut early, &order, || Err::<WindowsPlace, _>("open failed"));
            assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: false, shut_down: false });
            let (alive, starts) = read_life(&key, awake_ms().expect("awake")).expect("readable");
            assert_eq!(alive, None, "early failure gives no sign of life");
            assert_eq!(starts.len(), expected as usize);
        }

        // Start 5 enters the 11-minute rest, gives no sign of life, and wakes promptly on OS shutdown.
        let signal = Arc::new(ServiceSignal::new().expect("signal"));
        let signal_bg = Arc::clone(&signal);
        let waker = thread::spawn(move || {
            thread::sleep(Duration::from_millis(60));
            signal_bg.request_os_shutdown();
        });
        let started = std::time::Instant::now();
        let mut early = WindowsEarlyPlace { service: &service, order: &order, program: None, signal };
        let res = run_service_start(&mut early, &order, || Err::<WindowsPlace, _>("open failed"));
        let elapsed = started.elapsed();
        waker.join().expect("waker");

        assert_eq!(res, ServiceRun::OpenFailed { error: "open failed", rested: true, shut_down: true });
        assert!(elapsed < Duration::from_secs(5), "early rest must wake promptly on OS shutdown, took {elapsed:?}");
        let (alive, starts) = read_life(&key, awake_ms().expect("awake")).expect("readable");
        assert_eq!(alive, None, "early rest must never write a sign of life");
        assert_eq!(starts.len(), MANY_STARTS as usize);
    }

    #[test]
    fn p5_6_pk_1_drop_scheduled_preserves_regular_notices_and_removes_stray_or_symlink_notices() {
        use std::os::windows::fs::symlink_file;

        let _guard = handle_activity_shared();
        let mut pc = Pc::new();
        let notices = pc.folder.join(NOTICES_FILE);
        let stray = pc.folder.join("TB9999.tmp");
        fs::write(&notices, b"OwnRMM third-party notices\n").expect("write notices");
        apply_protected_dacl(&notices, SDDL_PROGRAM_FILE).expect("protect notices");
        fs::write(&stray, b"stray").expect("write stray");

        assert!(pc.place.drop_scheduled());
        assert!(pc.place.program.is_file(), "program must survive drop_scheduled");
        assert_eq!(
            fs::read_to_string(&notices).expect("regular notices must survive drop_scheduled"),
            "OwnRMM third-party notices\n"
        );
        assert!(!stray.exists(), "stray leftover must be removed by drop_scheduled");

        // Replace `THIRD-PARTY-NOTICES.txt` with a symlink to an external file: `drop_scheduled` must remove the
        // symlink itself without following it or touching the target.
        fs::remove_file(&notices).expect("remove regular notices");
        let outside = Pc::new();
        let target = outside.folder.join("keep.txt");
        fs::write(&target, b"untouched").expect("write target");
        symlink_file(&target, &notices).expect("symlink notices");

        assert!(pc.place.drop_scheduled());
        assert!(pc.place.program.is_file(), "program must survive symlink cleanup");
        assert!(fs::symlink_metadata(&notices).is_err(), "symlink notices must be removed");
        assert_eq!(fs::read_to_string(&target).expect("target untouched"), "untouched");
    }
}
