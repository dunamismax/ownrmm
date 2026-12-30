//! The agent's side of its own update on Windows (`docs/spec/self-update.md`, `UP-8` to `UP-13`, `UP-24`, `UP-26`): the update
//! folder, the candidate's file, its self-check, the copies of this program, the hand-over, and the commands about the update
//! record. The recovery service is `recovery.rs`.

#![expect(unsafe_code, reason = "Win32 calls for free space, awake time and the installer's mutex live under src/os/")]

use std::ffi::{OsStr, c_void};
use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::mem::{self, size_of};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody as _, KeySlot, Storage, StorageError, TempWriteHandle};
use ownrmm_agent_core::uninstall::generate_report_id;
use ownrmm_agent_core::update::handover::{
    Predecessor, beside, clean_up, hand_over, known_transaction, open_transaction, phase_of, tend,
};
use ownrmm_agent_core::update::recovery::{AgentService, Hashed, Place as _};
use ownrmm_agent_core::update::transaction::{CANDIDATE_FILE, HealthMark, OWN_FILE, Process, ProgramInfo, SECOND_FILE};
use ownrmm_agent_core::update::{
    CandidateFile, NewRecordRequest, Stage, UpdateBackend, can_read_within, knows, read_record, unreadable_state,
    write_record,
};
use ownrmm_proto::encoding::{Id, Sha256Hex, Version};
use ownrmm_proto::manifest::{ReleaseManifest, trusted_release_keys};
use ownrmm_proto::update::{Phase, SELF_CHECK_BYTES, SelfCheckAnswer, UpdateFailure, UpdateRecord};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DISABLED_BY_POLICY, ERROR_ACCESS_DISABLED_NO_SAFER_UI_BY_POLICY, ERROR_FILE_NOT_FOUND,
    ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION, ERROR_SYSTEM_INTEGRITY_REPUTATION_DANGEROUS_EXT,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_EXPLICIT_DENY_FILE, ERROR_SYSTEM_INTEGRITY_REPUTATION_MALICIOUS,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_OFFLINE, ERROR_SYSTEM_INTEGRITY_REPUTATION_PUA,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_UNATTAINABLE, ERROR_SYSTEM_INTEGRITY_REPUTATION_UNFRIENDLY_FILE,
    ERROR_VIRUS_DELETED, ERROR_VIRUS_INFECTED, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE_FLAG_INHERIT,
    SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetDiskFreeSpaceExW, ReadFile, SYNCHRONIZE,
};
use windows_sys::Win32::System::JobObjects::{AssignProcessToJobObject, TerminateJobObject};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, OpenMutexW, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, WaitForSingleObject,
};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

use super::acl::{AclPolicy, is_shared_windows_root, verify_path_custody};
use super::deleting;
use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, path_to_wide_null, to_wide_null};
use super::process::{
    ProcThreadAttributeList, SPAWN_LOCK, create_anonymous_pipe, create_contained_job, open_nul,
    windows_system_directory,
};
use super::recovery::{WindowsPlace, copy_program, hash_in_time, is_registered, process};
use super::service::{query_service_config, query_service_current_state, wake_service};
use super::storage::WindowsStorage;
use super::uninstall::resolve_state_dir;
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::msi_setup::{ROLLBACK_PROGRAM_FILE, classify_service_command};
use crate::os::recovery_command::{PROGRAM_FILE, update_folder};
use crate::os::service_path::verify_quoted_service_command;
use crate::os::update_local;

/// What has to stay free beside the programs (`UP-6`).
const SPARE_BYTES: u64 = 64 * 1024 * 1024;
/// Windows Installer holds it while it processes an installation (`W-8`).
const INSTALLER_MUTEX: &str = r"Global\_MSIExecute";
/// How long a command waits for the service.
const ANSWER_WAIT: Duration = Duration::from_secs(120);

/// Time that nobody can set and that stands still while the PC sleeps (`W-9`).
pub(super) fn awake_ms() -> Option<u64> {
    let mut ticks = 0_u64;
    // SAFETY: `ticks` is a valid out-pointer for the whole call.
    let ok = unsafe { QueryUnbiasedInterruptTime(&mut ticks) };
    // It counts in units of 100 nanoseconds.
    (ok != 0).then_some(ticks / 10_000)
}

/// Whether Windows Installer is at work (`W-8`).
pub(super) fn installer_at_work() -> bool {
    let Ok(name) = to_wide_null(INSTALLER_MUTEX) else { return true };
    // SAFETY: `name` ends with a zero. The handle is closed when `OwnedHandle` is dropped.
    let raw = unsafe { OpenMutexW(SYNCHRONIZE, 0, name.as_ptr()) };
    // SAFETY: the thread's own error code, read right after the call.
    let code = unsafe { GetLastError() };
    // One that is there and cannot be opened is there.
    OwnedHandle::new(raw).is_some() || code != ERROR_FILE_NOT_FOUND
}

fn as_io(error: StorageError) -> io::Error {
    match error {
        StorageError::NoSpace => io::ErrorKind::StorageFull.into(),
        StorageError::PermissionDenied => io::ErrorKind::PermissionDenied.into(),
        StorageError::NotFound => io::ErrorKind::NotFound.into(),
        StorageError::Io(kind) => kind.into(),
        _ => io::ErrorKind::Other.into(),
    }
}

/// The candidate's file. Nobody else can open it while it is written.
#[derive(Debug)]
struct Candidate {
    handle: Box<dyn TempWriteHandle>,
    path: PathBuf,
}

impl Write for Candidate {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        self.handle.write_chunk(bytes).map_err(as_io)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.handle.sync_data().map_err(as_io)
    }
}

impl CandidateFile for Candidate {
    fn close_and_reopen(mut self: Box<Self>) -> io::Result<Box<dyn Read + Send>> {
        self.flush()?;
        let path = self.path.clone();
        drop(self);
        // Nobody writes to it or deletes it while it is read.
        let mut options = OpenOptions::new();
        options.read(true).share_mode(FILE_SHARE_READ).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        Ok(Box::new(options.open(path)?))
    }
}

/// Quotes one argument using Windows `CommandLineToArgvW` / Rust `std::process::Command` rules:
/// only wraps in `"..."` when `force_quote` is true, or when the argument is empty or contains
/// `' '`, `'\t'`, or `'"'`. Rejects embedded NULs.
fn quote_windows_arg(arg: &OsStr, force_quote: bool, out: &mut Vec<u16>) -> io::Result<()> {
    let mut units = Vec::new();
    let mut needs_quotes = force_quote;
    for unit in arg.encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "argument contains an embedded NUL"));
        }
        if unit == u16::from(b' ') || unit == u16::from(b'\t') || unit == u16::from(b'"') {
            needs_quotes = true;
        }
        units.push(unit);
    }
    if units.is_empty() {
        needs_quotes = true;
    }
    if !needs_quotes {
        out.extend_from_slice(&units);
        return Ok(());
    }
    out.push(u16::from(b'"'));
    let mut backslashes = 0usize;
    for unit in units {
        if unit == u16::from(b'\\') {
            backslashes += 1;
        } else if unit == u16::from(b'"') {
            for _ in 0..(backslashes * 2 + 1) {
                out.push(u16::from(b'\\'));
            }
            out.push(u16::from(b'"'));
            backslashes = 0;
        } else {
            for _ in 0..backslashes {
                out.push(u16::from(b'\\'));
            }
            out.push(unit);
            backslashes = 0;
        }
    }
    for _ in 0..(backslashes * 2) {
        out.push(u16::from(b'\\'));
    }
    out.push(u16::from(b'"'));
    Ok(())
}

fn build_self_check_cmd_line(exe: &Path, args: &[&OsStr]) -> io::Result<Vec<u16>> {
    let mut wide = Vec::new();
    quote_windows_arg(exe.as_os_str(), true, &mut wide)?;
    for arg in args {
        wide.push(u16::from(b' '));
        quote_windows_arg(arg, false, &mut wide)?;
    }
    wide.push(0);
    Ok(wide)
}

fn build_system_root_env(windows: &Path) -> io::Result<Vec<u16>> {
    let mut wide: Vec<u16> = "SystemRoot=".encode_utf16().collect();
    for unit in windows.as_os_str().encode_wide() {
        if unit == 0 {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, "SystemRoot contains an embedded NUL"));
        }
        wide.push(unit);
    }
    wide.push(0);
    wide.push(0);
    Ok(wide)
}

fn terminate_and_close_job(job: &Mutex<Option<OwnedHandle>>) {
    let taken = job.lock().unwrap_or_else(PoisonError::into_inner).take();
    if let Some(handle) = taken {
        // SAFETY: `handle` is an exclusively taken valid Win32 Job Object handle. `TerminateJobObject` initiates
        // asynchronous termination of every process in the tree without waiting on the caller, and dropping
        // `handle` closes it (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`).
        unsafe {
            let _ = TerminateJobObject(handle.raw(), 1);
        }
        drop(handle);
    }
}

fn run_self_check_worker(
    stdout_read: OwnedHandle,
    process: OwnedHandle,
    job: &Mutex<Option<OwnedHandle>>,
    cancel: &AtomicBool,
) -> io::Result<Vec<u8>> {
    // One byte more than an answer may have, so that a longer one is refused and not cut.
    let max_bytes = SELF_CHECK_BYTES + 1;
    let mut printed = Vec::new();
    let mut buf = [0u8; 4096];
    while printed.len() < max_bytes {
        if cancel.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        let want = (max_bytes - printed.len()).min(buf.len());
        let mut read_n: u32 = 0;
        // SAFETY: `stdout_read` is exclusively owned by this worker thread; `buf[..want]` is writable.
        let ok = unsafe {
            ReadFile(
                stdout_read.raw(),
                buf.as_mut_ptr(),
                u32::try_from(want).unwrap_or(0),
                &mut read_n,
                ptr::null_mut(),
            )
        };
        if ok == 0 || read_n == 0 {
            break;
        }
        printed.extend_from_slice(&buf[..read_n as usize]);
    }
    drop(stdout_read);
    if cancel.load(Ordering::SeqCst) {
        return Err(io::ErrorKind::TimedOut.into());
    }
    if printed.len() >= max_bytes {
        terminate_and_close_job(job);
        return Err(io::ErrorKind::InvalidData.into());
    }
    // Wait for the primary child to exit, checking `cancel` periodically so a child that closed stdout
    // without exiting still responds promptly to cancellation.
    loop {
        if cancel.load(Ordering::SeqCst) {
            return Err(io::ErrorKind::TimedOut.into());
        }
        // SAFETY: `process` is exclusively owned by this worker thread.
        if unsafe { WaitForSingleObject(process.raw(), 50) } == WAIT_OBJECT_0 {
            break;
        }
    }
    let mut exit_code: u32 = 1;
    // SAFETY: `process` has exited and `exit_code` is a valid out-pointer.
    let ok = unsafe { GetExitCodeProcess(process.raw(), &mut exit_code) };
    drop(process);
    if ok == 0 || exit_code != 0 {
        return Err(io::ErrorKind::Other.into());
    }
    Ok(printed)
}

/// A candidate that runs its self-check inside a Win32 Job Object supervised by one dedicated worker thread (`UP-9`).
///
/// Neither [`Self::poll`] nor [`Self::cancel_now`] (or [`Drop`]) ever blocks waiting for child exit or thread join on
/// the agent loop thread.
#[derive(Debug)]
struct Checking {
    answer: mpsc::Receiver<io::Result<Vec<u8>>>,
    cancel: Arc<AtomicBool>,
    job: Arc<Mutex<Option<OwnedHandle>>>,
}

impl Checking {
    fn spawn(exe: &Path, args: &[&OsStr], cwd: &Path, system_root: &Path) -> io::Result<Self> {
        let app_wide = path_to_wide_null(exe).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let mut cmd_wide = build_self_check_cmd_line(exe, args)?;
        let cwd_wide = path_to_wide_null(cwd).map_err(|error| io::Error::new(io::ErrorKind::InvalidInput, error))?;
        let env_block = build_system_root_env(system_root)?;

        let job = create_contained_job().map_err(|_| io::Error::other("CreateJobObjectW failed"))?;
        let (stdout_read, stdout_write) = create_anonymous_pipe().map_err(|_| io::Error::other("CreatePipe failed"))?;
        let stdin_nul = open_nul(GENERIC_READ).map_err(|_| io::Error::other("open NUL stdin failed"))?;
        let stderr_nul = open_nul(GENERIC_WRITE).map_err(|_| io::Error::other("open NUL stderr failed"))?;

        // SAFETY: `PROCESS_INFORMATION` is a POD struct initialized by `CreateProcessW`.
        let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };
        let create_err = {
            let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
            let child_handles = [stdin_nul.raw(), stdout_write.raw(), stderr_nul.raw()];
            for &h in &child_handles {
                // SAFETY: `h` is a valid freshly-created pipe or `\Device\Null` handle owned here.
                if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
                    // SAFETY: thread-local error code read right after the failing call.
                    let code = unsafe { GetLastError() };
                    return Err(io::Error::from_raw_os_error(code as i32));
                }
            }
            let mut attr_list = ProcThreadAttributeList::new_handle_list(&child_handles)
                .map_err(|_| io::Error::other("InitializeProcThreadAttributeList failed"))?;
            // SAFETY: `STARTUPINFOEXW` is a POD struct whose `cb` is set before `CreateProcessW`.
            let mut si: STARTUPINFOEXW = unsafe { mem::zeroed() };
            si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = stdin_nul.raw();
            si.StartupInfo.hStdOutput = stdout_write.raw();
            si.StartupInfo.hStdError = stderr_nul.raw();
            si.lpAttributeList = attr_list.as_mut_ptr();

            let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
            // SAFETY:
            // - `app_wide`, `cwd_wide` are NUL-terminated UTF-16; `cmd_wide` is mutable NUL-terminated UTF-16.
            // - `env_block` is double-NUL-terminated UTF-16 matching `CREATE_UNICODE_ENVIRONMENT`.
            // - `si` has `cb = size_of::<STARTUPINFOEXW>()` and `child_handles` outlives the call.
            let ok = unsafe {
                CreateProcessW(
                    app_wide.as_ptr(),
                    cmd_wide.as_mut_ptr(),
                    ptr::null(),
                    ptr::null(),
                    1,
                    flags,
                    env_block.as_ptr().cast::<c_void>(),
                    cwd_wide.as_ptr(),
                    &si.StartupInfo,
                    &mut pi,
                )
            };
            // SAFETY: thread-local error code read immediately before dropping handles.
            let err = (ok == 0).then(|| unsafe { GetLastError() });
            drop(attr_list);
            drop(stdin_nul);
            drop(stdout_write);
            drop(stderr_nul);
            err
        };
        if let Some(code) = create_err {
            return Err(name_a_ban(io::Error::from_raw_os_error(code as i32)));
        }

        let process_handle = OwnedHandle::new(pi.hProcess).ok_or_else(|| io::Error::other("missing hProcess"))?;
        let Some(thread_handle) = OwnedHandle::new(pi.hThread) else {
            // SAFETY: terminate suspended process if `hThread` was unexpectedly null.
            unsafe {
                let _ = TerminateProcess(process_handle.raw(), 1);
            }
            return Err(io::Error::other("missing hThread"));
        };

        // Assign the suspended child to the Job Object before it executes a single instruction.
        // SAFETY: `job` and `process_handle` are valid Win32 handles.
        if unsafe { AssignProcessToJobObject(job.raw(), process_handle.raw()) } == 0 {
            // SAFETY: capture error before terminating the suspended child.
            let code = unsafe { GetLastError() };
            // SAFETY: `process_handle` is a valid suspended process handle.
            unsafe {
                let _ = TerminateProcess(process_handle.raw(), 1);
            }
            return Err(io::Error::from_raw_os_error(code as i32));
        }

        let job = Arc::new(Mutex::new(Some(job)));
        let cancel = Arc::new(AtomicBool::new(false));
        let (tx, rx) = mpsc::channel();
        let worker_job = Arc::clone(&job);
        let worker_cancel = Arc::clone(&cancel);
        let spawned = thread::Builder::new().spawn(move || {
            let outcome = run_self_check_worker(stdout_read, process_handle, &worker_job, &worker_cancel);
            terminate_and_close_job(&worker_job);
            if !worker_cancel.load(Ordering::SeqCst) {
                let _ = tx.send(outcome);
            }
        });
        if let Err(error) = spawned {
            cancel.store(true, Ordering::SeqCst);
            terminate_and_close_job(&job);
            return Err(error);
        }

        // SAFETY: `thread_handle` is the suspended primary thread of the job-assigned child process.
        if unsafe { ResumeThread(thread_handle.raw()) } == u32::MAX {
            // SAFETY: thread-local error code read right after the failing call.
            let code = unsafe { GetLastError() };
            cancel.store(true, Ordering::SeqCst);
            terminate_and_close_job(&job);
            return Err(io::Error::from_raw_os_error(code as i32));
        }
        drop(thread_handle);

        Ok(Self { answer: rx, cancel, job })
    }

    /// Strictly non-blocking check for the self-check result (`UP-9`).
    fn poll(&self) -> Option<io::Result<Vec<u8>>> {
        match self.answer.try_recv() {
            Ok(result) => Some(result),
            Err(mpsc::TryRecvError::Empty) => None,
            Err(mpsc::TryRecvError::Disconnected) => Some(Err(io::ErrorKind::Other.into())),
        }
    }

    /// Immediately cancels and terminates the Job Object tree without waiting on the caller's thread (`UP-9`).
    fn cancel_now(&self) {
        self.cancel.store(true, Ordering::SeqCst);
        terminate_and_close_job(&self.job);
    }
}

impl Drop for Checking {
    fn drop(&mut self) {
        self.cancel_now();
    }
}

/// Whether there is anything of an update, open or not. Without that the update folder is not made.
pub(super) fn update_is_there(program: &Path, service: &str) -> bool {
    update_folder(program).is_some_and(|folder| folder.exists()) || is_registered(service)
}

/// The agent's own update on Windows.
#[derive(Debug)]
pub(super) struct WindowsUpdates {
    program: PathBuf,
    folder: PathBuf,
    state_dir: PathBuf,
    /// The agent's service.
    service: String,
    version: Version,
    /// The SHA-256 of the program that runs, taken when it started (`UP-10`), and its size.
    own: Sha256Hex,
    own_bytes: u64,
    /// This process, and since when it runs in awake time.
    process: Process,
    since_ms: u64,
    checking: Option<Checking>,
    copies: Option<JoinHandle<Result<(), UpdateFailure>>>,
}

impl WindowsUpdates {
    /// For the service whose program lies here. It is read once, when the agent starts.
    pub(super) fn new(program: PathBuf, state_dir: PathBuf, service: String, version: Version) -> Option<Self> {
        let folder = update_folder(&program)?;
        // `PK-9`, `TM-39`, `TM-40`: refuse self-update if the sibling update folder would sit directly under a
        // shared OS root (`C:\`, `C:\ProgramData`) where standard users can pre-create directories.
        if folder.parent().is_none_or(is_shared_windows_root) {
            return None;
        }
        let mut own = Hashed::Unreadable;
        // A scanner may have it open for a moment.
        can_read_within(|| {
            own = hash_in_time(&program);
            matches!(own, Hashed::Is(_))
        });
        let Hashed::Is(own) = own else { return None };
        Some(Self {
            own,
            own_bytes: fs::metadata(&program).ok()?.len(),
            process: process(std::process::id())?,
            since_ms: awake_ms()?,
            program,
            folder,
            state_dir,
            service,
            version,
            checking: None,
            copies: None,
        })
    }

    /// Canonical program path in the agent folder: maps `ownrmm-agent.rollback.exe` back to `ownrmm-agent.exe` while
    /// keeping custom test binary names unchanged (`PK-18`, item 3).
    fn canonical_program(&self) -> PathBuf {
        if self
            .program
            .file_name()
            .and_then(OsStr::to_str)
            .is_some_and(|n| n.eq_ignore_ascii_case(ROLLBACK_PROGRAM_FILE))
        {
            self.program.with_file_name(PROGRAM_FILE)
        } else {
            self.program.clone()
        }
    }

    fn place(&self) -> Result<WindowsPlace, String> {
        let canonical = self.canonical_program();
        WindowsPlace::open(&canonical, &self.folder, &self.service, &self.state_dir, None)
    }

    fn is_there(&self) -> bool {
        update_is_there(&self.program, &self.service)
    }

    /// What this agent is beside an update (`UP-26`). Whoever cannot tell may be a candidate.
    pub(super) fn phase(&self) -> Phase {
        if !self.is_there() {
            return Phase::NoUpdate;
        }
        self.place().map_or(Phase::Probation, |place| phase_of(&place, self.own))
    }

    fn storage(&self) -> io::Result<WindowsStorage> {
        WindowsStorage::for_admin_dir(self.folder.clone()).map_err(|error| io::Error::other(error.to_string()))
    }
}

impl UpdateBackend for WindowsUpdates {
    fn has_room(&self, candidate_bytes: u64) -> bool {
        let Ok(own) = fs::metadata(&self.program) else { return false };
        let needed = candidate_bytes.saturating_add(own.len().saturating_mul(2)).saturating_add(SPARE_BYTES);
        // The folder itself may not be there yet.
        let Some(beside) = self.folder.parent() else { return false };
        let wide: Vec<u16> = beside.as_os_str().encode_wide().chain([0]).collect();
        let mut free = 0_u64;
        // SAFETY: `wide` ends with a zero, `free` is a valid out-pointer, and the other two may be null.
        let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free, std::ptr::null_mut(), std::ptr::null_mut()) };
        ok != 0 && free >= needed
    }

    fn create_candidate(&mut self) -> io::Result<Box<dyn CandidateFile>> {
        let storage = self.storage()?;
        match storage.remove_file(CANDIDATE_FILE) {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(error) => return Err(as_io(error)),
        }
        let handle = storage.create_temp(CANDIDATE_FILE).map_err(as_io)?;
        Ok(Box::new(Candidate { handle, path: self.folder.join(CANDIDATE_FILE) }))
    }

    fn discard(&mut self) -> bool {
        self.stop_self_check();
        if self.copies.take_if(|copies| copies.is_finished()).is_none() && self.copies.is_some() {
            return false;
        }
        if !self.is_there() {
            return true;
        }
        let Ok(mut place) = self.place() else { return false };
        if !clean_up(&mut place, self.own) {
            return false;
        }
        // Goes only if nothing else is in it.
        let _ = deleting::remove(&self.folder);
        true
    }

    fn installer_at_work(&self) -> bool {
        installer_at_work()
    }

    fn start_copies(&mut self) {
        let (program, updates, own) = (self.program.clone(), self.storage(), self.own);
        self.copies = Some(thread::spawn(move || {
            let updates = updates.map_err(|_| UpdateFailure::NotPrepared)?;
            for name in [OWN_FILE, SECOND_FILE] {
                copy_program(&program, &updates, name).map_err(|error| match error {
                    StorageError::NoSpace => UpdateFailure::DiskFull,
                    _ => UpdateFailure::NotPrepared,
                })?;
                if hash_in_time(&updates.root().join(name)) != Hashed::Is(own) {
                    return Err(UpdateFailure::NotPrepared);
                }
            }
            Ok(())
        }));
    }

    fn poll_copies(&mut self) -> Option<Result<(), UpdateFailure>> {
        let Some(copies) = self.copies.take_if(|copies| copies.is_finished()) else {
            return self.copies.is_none().then_some(Err(UpdateFailure::NotPrepared));
        };
        Some(copies.join().unwrap_or(Err(UpdateFailure::NotPrepared)))
    }

    fn known_transaction(&self) -> Option<Id> {
        self.is_there().then(|| self.place().ok()).flatten().and_then(|place| known_transaction(&place))
    }

    fn write_health(&mut self, stage: Stage, at_ms: u64) -> bool {
        let Ok(place) = self.place() else { return false };
        let Some(id) = known_transaction(&place) else { return false };
        HealthMark { id, process: self.process, stage, at_ms }.write(place.updates(), &OsRandom).is_ok()
    }

    fn tend(&mut self) {
        if let Ok(mut place) = self.place() {
            tend(&mut place, self.own, self.since_ms);
        }
    }

    fn start_self_check(&mut self) -> io::Result<()> {
        self.stop_self_check();
        let system = windows_system_directory().map_err(|error| io::Error::other(error.to_string()))?;
        let windows = Path::new(&system).parent().map(Path::to_path_buf).unwrap_or_default();
        // Fixed arguments, nothing from the server, and no environment but what Windows itself needs.
        let exe = self.folder.join(CANDIDATE_FILE);
        // `PK-9`, `TM-39`: re-verify candidate binary custody immediately before spawning as `SYSTEM`.
        verify_path_custody(&exe, AclPolicy::ProtectedState, true)
            .map_err(|error| io::Error::other(error.to_string()))?;
        let args = [OsStr::new("update-check"), OsStr::new("--state-dir"), self.state_dir.as_os_str()];
        self.checking = Some(Checking::spawn(&exe, &args, Path::new(&system), &windows)?);
        Ok(())
    }

    fn poll_self_check(&mut self) -> Option<io::Result<Vec<u8>>> {
        let Some(checking) = &self.checking else {
            return Some(Err(io::ErrorKind::NotFound.into()));
        };
        let outcome = checking.poll()?;
        self.checking = None;
        Some(outcome)
    }

    fn stop_self_check(&mut self) {
        if let Some(checking) = self.checking.take() {
            checking.cancel_now();
        }
    }

    fn unreadable_here(&mut self) -> Vec<String> {
        // If the folder itself cannot be opened, nothing is excused.
        cannot_read(&self.state_dir).unwrap_or_default()
    }

    fn hand_over(&mut self, manifest: &ReleaseManifest) -> Result<(), UpdateFailure> {
        let unprepared = |_| UpdateFailure::NotPrepared;
        // What the agent's service starts has to be what is exchanged (`UP-12`, item 4; `PK-18`, item 3).
        // Accept `ownrmm-agent.exe` or `ownrmm-agent.rollback.exe` in the same folder, and fail closed if any
        // `PendingFileRenameOperations` / `PendingFileRenameOperations2` entry still references canonical
        // `ownrmm-agent.exe` so `OwnRMMRecovery` never drops a pending deferred way back before swapping.
        let canonical = self.canonical_program();
        let registered = query_service_config(&self.service).map_err(unprepared)?;
        let parsed =
            verify_quoted_service_command(&registered.binary_path_name).map_err(|_| UpdateFailure::NotPrepared)?;
        let matches_program =
            self.program.to_str().is_some_and(|program| program.eq_ignore_ascii_case(&parsed.exe_path))
                || canonical
                    .to_str()
                    .is_some_and(|c| classify_service_command(&registered.binary_path_name, c, true).is_some());
        if !matches_program {
            return Err(UpdateFailure::NotPrepared);
        }
        if !matches!(super::msi::has_any_pending_for(&canonical), Ok(false)) {
            return Err(UpdateFailure::NotPrepared);
        }
        let mut place = self.place().map_err(unprepared)?;
        let id = generate_report_id(&OsRandom).map_err(|_| UpdateFailure::NotPrepared)?;
        let program = ProgramInfo { version: self.version, sha256: self.own, size_bytes: self.own_bytes };
        hand_over(&mut place, id, manifest, &Predecessor { program, process: self.process })
    }
}

impl Drop for WindowsUpdates {
    fn drop(&mut self) {
        self.stop_self_check();
    }
}

/// The state files that are there and that this program cannot read. It opens everything for reading only.
fn cannot_read(state_dir: &Path) -> Result<Vec<String>, String> {
    let storage = WindowsStorage::existing(state_dir.to_path_buf())
        .map_err(|error| error.to_string())?
        .ok_or_else(|| "there is no state folder".to_owned())?;
    let keys = WindowsDpapiKeyCustody::for_reading(state_dir.join("keys"));
    let mut unreadable = unreadable_state(&storage, Some(&keys), &super::driver::policy_schemas());
    let config =
        || storage.read_file("config.json", MAX_CONFIG_BYTES).is_ok_and(|raw| ServiceConfig::parse_bytes(&raw).is_ok());
    if !can_read_within(config) {
        unreadable.push("configuration".to_owned());
    }
    if !can_read_within(|| matches!(keys.load_seed(KeySlot::Active), Ok(Some(_)))) {
        unreadable.push("key".to_owned());
    }
    Ok(unreadable)
}

/// `ownrmm-agent update-check`: what the candidate answers in its self-check (`UP-9`).
///
/// # Errors
///
/// A text. Whoever started the check takes it as a refusal.
pub fn self_check(state_dir: &Path, version: Version, target: &str) -> Result<String, String> {
    let answer = SelfCheckAnswer {
        version,
        target_triple: target.to_owned(),
        knows: knows(),
        unreadable: cannot_read(state_dir)?,
        release_keys: trusted_release_keys().iter().map(|key| key.key_id()).collect(),
    };
    let bytes = answer.to_bytes().map_err(|error| error.to_string())?;
    String::from_utf8(bytes).map_err(|error| error.to_string())
}

fn open(state_dir: &Path) -> Result<WindowsStorage, String> {
    match WindowsStorage::existing(state_dir.to_path_buf()) {
        Ok(Some(storage)) => Ok(storage),
        Ok(None) => Err("the OwnRMM agent is not installed on this PC".to_owned()),
        Err(error) => Err(format!("the agent's folder cannot be opened: {error}. Run this as an administrator")),
    }
}

/// `ownrmm-agent updates show`.
///
/// # Errors
///
/// A text for the administrator.
pub fn show(service_name: &str, state_dir: Option<&Path>, version: Version) -> Result<String, String> {
    let storage = open(&resolve_state_dir(service_name, state_dir))?;
    let keys: Vec<String> = trusted_release_keys().iter().map(|key| key.key_id()).collect();
    let open = place_of(service_name, state_dir).ok().and_then(|place| open_transaction(&place));
    Ok(update_local::describe(&storage, version, &keys, open.as_ref()))
}

/// The update folder of the agent that is installed here.
fn place_of(service_name: &str, state_dir: Option<&Path>) -> Result<WindowsPlace, String> {
    let registered = query_service_config(service_name)?;
    let parsed = verify_quoted_service_command(&registered.binary_path_name).map_err(|error| error.to_string())?;
    let mut program = PathBuf::from(parsed.exe_path);
    if program.file_name().and_then(OsStr::to_str).is_some_and(|n| n.eq_ignore_ascii_case(ROLLBACK_PROGRAM_FILE)) {
        program = program.with_file_name(PROGRAM_FILE);
    }
    let folder = update_folder(&program).filter(|folder| folder.exists()).ok_or("there is no update folder")?;
    WindowsPlace::open(&program, &folder, service_name, &resolve_state_dir(service_name, state_dir), None)
}

/// `ownrmm-agent updates new-record`.
///
/// # Errors
///
/// A text for the administrator.
pub fn new_record(service_name: &str, state_dir: Option<&Path>, retired_keys: Vec<String>) -> Result<String, String> {
    let storage = open(&resolve_state_dir(service_name, state_dir))?;
    // In quarantine the agent's service is disabled, so nobody else can (`UP-3`). Both records may be damaged then.
    if let Ok(place) = place_of(service_name, state_dir)
        && matches!(place.agent(), AgentService::There { disabled: true, .. })
        && beside(&place).is_some_and(|open| open.candidate.is_none())
        && !matches!(read_record(&storage), Ok(Some(_)))
    {
        // The damaged program's version has proved nothing, and the package of an older one may be the cure (`PK-25`).
        let record = UpdateRecord::started_anew(&retired_keys, Version::new(0, 0, 0), None)
            .map_err(|_| "at most 32 keys can be named, each by its identifier".to_owned())?;
        write_record(&storage, &OsRandom, &record).map_err(|error| error.to_string())?;
        return Ok(
            "There is a new update record. Install the agent's package again: this PC is in quarantine.".to_owned()
        );
    }
    if !matches!(query_service_current_state(service_name), Ok(SERVICE_RUNNING | SERVICE_START_PENDING)) {
        return Err("the agent is not running. Start it first: ownrmm-agent start".to_owned());
    }
    let request_id = generate_report_id(&OsRandom).map_err(|error| error.to_string())?;
    let request = NewRecordRequest { request_id, retired_keys };
    update_local::leave_request(&storage, &OsRandom, &request, SystemWallClock.unix_ms())?;
    let deadline = Instant::now() + ANSWER_WAIT;
    let mut wake_again = Instant::now();
    while Instant::now() < deadline {
        // A service that is still starting cannot be woken yet. It also looks by itself when it has started.
        if Instant::now() >= wake_again {
            let _ = wake_service(service_name);
            wake_again = Instant::now() + Duration::from_secs(5);
        }
        if let Some(outcome) = update_local::take_answer(&storage, &request.request_id) {
            return update_local::in_words(outcome).map(str::to_owned);
        }
        thread::sleep(Duration::from_millis(200));
    }
    if update_local::take_back(&storage, &request.request_id) {
        return Err("the agent did not answer in two minutes. Nothing was changed.".to_owned());
    }
    // It may have answered in this very moment.
    update_local::take_answer(&storage, &request.request_id).map_or_else(
        || Err("the agent took the request and did not answer. Run: ownrmm-agent updates show".to_owned()),
        |outcome| update_local::in_words(outcome).map(str::to_owned),
    )
}

/// The ways in which Windows says that a program may not run here: a software restriction policy or AppLocker, App Control
/// and Smart App Control, and a virus scanner. Rust has a name for a plain `ERROR_ACCESS_DENIED` alone.
const BANS: [u32; 12] = [
    ERROR_ACCESS_DISABLED_BY_POLICY,
    ERROR_ACCESS_DISABLED_NO_SAFER_UI_BY_POLICY,
    ERROR_SYSTEM_INTEGRITY_POLICY_VIOLATION,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_DANGEROUS_EXT,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_EXPLICIT_DENY_FILE,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_MALICIOUS,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_OFFLINE,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_PUA,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_UNATTAINABLE,
    ERROR_SYSTEM_INTEGRITY_REPUTATION_UNFRIENDLY_FILE,
    ERROR_VIRUS_INFECTED,
    ERROR_VIRUS_DELETED,
];

/// Gives such a way the kind [`io::ErrorKind::PermissionDenied`].
pub(super) fn name_a_ban(error: io::Error) -> io::Error {
    let code = error.raw_os_error().and_then(|code| u32::try_from(code).ok());
    if code.is_some_and(|code| BANS.contains(&code)) { io::ErrorKind::PermissionDenied.into() } else { error }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use ownrmm_agent_core::sim::SimulatedRandom;

    use super::super::acl::{
        AclPolicy, SDDL_PROGRAM_DIR, create_protected_dir, is_current_process_local_system, verify_path_custody,
    };
    use super::super::inspect::verify_non_admin_denied;
    use super::super::own_folder;
    use super::super::tests::handle_activity_shared;
    use super::*;

    #[test]
    fn up_9_a_program_that_windows_does_not_allow_has_a_name_of_its_own() {
        let kind = |code: u32| name_a_ban(io::Error::from_raw_os_error(code as i32)).kind();
        // Smart App Control and App Control, AppLocker, a virus scanner, and a plain refusal.
        for code in [4551, 4556, 1260, 225, 5] {
            assert_eq!(kind(code), io::ErrorKind::PermissionDenied, "{code}");
        }
        // The file is gone, or is no program for this PC.
        for code in [2, 193, 216] {
            assert_ne!(kind(code), io::ErrorKind::PermissionDenied, "{code}");
        }
    }

    /// A program folder of its own, where users cannot make one, and the update folder beside it. Both are gone afterwards.
    struct Place(PathBuf);

    impl Place {
        fn new() -> Self {
            static NEXT: AtomicU32 = AtomicU32::new(0);
            let name = format!("OwnRMM-test-{}-{}", std::process::id(), NEXT.fetch_add(1, Ordering::Relaxed));
            let folder = PathBuf::from(r"C:\Program Files").join(name);
            // As the installer leaves it. A plain new folder belongs on CI's runners to the one administrator who runs
            // the test and not to the group, and nothing of the agent's is made below such a folder (`TM-39`).
            assert!(create_protected_dir(&folder, SDDL_PROGRAM_DIR).expect("this test runs as an administrator"));
            fs::write(folder.join("ownrmm-agent.exe"), b"the program that runs").expect("a program");
            Self(folder)
        }

        fn updates(&self) -> WindowsUpdates {
            // A place in which nothing can be read of an update would count as one that is open.
            let state = self.0.join("state");
            own_folder::claim(&state).expect("a state folder");
            let service = format!("OwnRMM-test-{}", std::process::id());
            WindowsUpdates::new(self.0.join("ownrmm-agent.exe"), state, service, Version::new(1, 0, 0))
                .expect("a program")
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let mut beside = self.0.as_os_str().to_owned();
            beside.push(" Update");
            let _ = fs::remove_dir_all(beside);
            own_folder::forget(&self.0.join("state"));
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn up_8_the_candidate_lies_where_only_system_and_administrators_reach_it() {
        let _guard = handle_activity_shared();
        let place = Place::new();
        let mut updates = place.updates();
        assert_eq!(updates.folder.parent(), place.0.parent(), "beside the program's folder, not in it");
        assert!(updates.discard());
        assert!(!updates.folder.exists(), "nothing is made before there is something to put there");
        let mut file = updates.create_candidate().expect("a file");
        file.write_all(b"the candidate").expect("written");
        let path = updates.folder.join(CANDIDATE_FILE);
        assert!(fs::read(&path).is_err(), "nobody else opens it while it is written");
        let mut read = Vec::new();
        file.close_and_reopen().expect("a file").read_to_end(&mut read).expect("read");
        assert_eq!(read, b"the candidate");
        for path in [&updates.folder, &path] {
            verify_path_custody(path, AclPolicy::ProtectedState, true).expect("SYSTEM and Administrators alone");
            let reads = windows_sys::Win32::Foundation::GENERIC_READ;
            // The token of a user is made from this process's own, and one that is made from `SYSTEM`'s can still read.
            if !is_current_process_local_system().expect("a user") {
                assert!(verify_non_admin_denied(path, reads).expect("asked"), "UP-10: a user cannot even open it");
            }
        }
        // The next one takes its place, and does not go on where it ended.
        let mut file = updates.create_candidate().expect("a file");
        file.write_all(b"2").expect("written");
        assert!(!updates.discard(), "a download that was given up still holds it");
        assert!(updates.create_candidate().is_err());
        drop(file);
        assert_eq!(fs::read(&path).expect("read"), b"2");
        assert!(updates.discard());
        assert!(!path.exists());
    }

    #[test]
    fn up_6_up_13_room_the_installer_and_the_awake_clock_are_read_from_windows() {
        let _guard = handle_activity_shared();
        let place = Place::new();
        let updates = place.updates();
        assert!(updates.has_room(0));
        assert!(!updates.has_room(u64::MAX / 2));
        fs::remove_file(place.0.join("ownrmm-agent.exe")).expect("removed");
        assert!(!updates.has_room(0), "in doubt there is none");
        let before = awake_ms().expect("a time");
        thread::sleep(Duration::from_millis(60));
        let passed = awake_ms().expect("a time") - before;
        assert!((40..5_000).contains(&passed), "{passed}");
    }

    #[test]
    fn up_9_a_candidate_that_is_no_program_or_ends_with_an_error_is_a_refusal() {
        let _guard = handle_activity_shared();
        let place = Place::new();
        let mut updates = place.updates();
        assert!(updates.poll_self_check().expect("an answer").is_err(), "none was started");
        assert!(updates.start_self_check().is_err(), "there is no candidate");
        let mut file = updates.create_candidate().expect("a file");
        file.write_all(b"MZ is not enough").expect("written");
        drop(file.close_and_reopen().expect("a file"));
        assert!(updates.start_self_check().is_err());
        // Windows' own programs stand in for a candidate. They do not know the arguments, and end with an error.
        for program in ["where.exe", "ping.exe"] {
            let program = PathBuf::from(windows_system_directory().expect("a folder")).join(program);
            let mut file = updates.create_candidate().expect("a file");
            file.write_all(&fs::read(program).expect("a program")).expect("written");
            drop(file.close_and_reopen().expect("a file"));
            updates.start_self_check().expect("started");
            let deadline = Instant::now() + Duration::from_secs(30);
            let answer = loop {
                match updates.poll_self_check() {
                    Some(answer) => break Some(answer),
                    None if Instant::now() >= deadline => break None,
                    None => thread::sleep(Duration::from_millis(50)),
                }
            };
            assert!(answer.expect("it ends").is_err(), "it did not end well");
        }
        assert!(updates.discard());
        assert!(!updates.folder.join(CANDIDATE_FILE).exists(), "a program that has ended can be deleted");
    }

    /// Needs a user whose DPAPI keys are there: `SYSTEM`, or CI's administrator. Over SSH with a key it fails.
    #[test]
    fn up_9_the_running_agent_can_store_a_policy_while_a_candidate_reads_the_old_one() {
        use ownrmm_agent_core::os::PolicyCacheCustody as _;
        let _guard = handle_activity_shared();
        let folder = std::env::temp_dir().join(format!("ownrmm-up9-{}", std::process::id()));
        let keys = WindowsDpapiKeyCustody::for_current_user_test(folder.clone()).expect("a folder");
        keys.store_policy_record(b"old", &OsRandom).expect("stored");
        let open = || {
            // Exactly the sharing that `read_protected_file` asks for.
            let sharing = FILE_SHARE_READ | windows_sys::Win32::Storage::FileSystem::FILE_SHARE_DELETE;
            OpenOptions::new().read(true).share_mode(sharing).open(keys.policy_cache_path()).expect("open")
        };
        // Windows replaces nothing while it is being read. A reader that is done in a moment is waited for.
        let reader = open();
        let reads = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            drop(reader);
        });
        let replaced = keys.store_policy_record(b"new", &OsRandom);
        reads.join().expect("the reader");
        let now = keys.load_policy_record(1_000);
        // One that does not end costs the new policy and never the old one. The server sends it again.
        let reader = open();
        let refused = keys.store_policy_record(b"newer", &OsRandom);
        drop(reader);
        let still = keys.load_policy_record(1_000);
        let files = fs::read_dir(&folder).expect("a folder").count();
        let _ = fs::remove_dir_all(folder);
        replaced.expect("it was tried again");
        assert_eq!(now.expect("read").as_deref(), Some(&b"new"[..]));
        assert_eq!(refused, Err(StorageError::InterruptedReplace));
        assert_eq!(still.expect("read").as_deref(), Some(&b"new"[..]));
        assert_eq!(files, 1, "nothing is left beside it");
    }

    #[test]
    fn up_3_a_request_for_a_new_record_reaches_the_service_through_the_real_folder() {
        let _guard = handle_activity_shared();
        let place = Place::new();
        let storage = WindowsStorage::for_admin_dir(place.0.join("state")).expect("a folder");
        let rng = SimulatedRandom::new(1);
        let request_id = generate_report_id(&rng).expect("an identifier");
        let request = NewRecordRequest { request_id, retired_keys: vec!["0123456789abcdef".to_owned()] };
        update_local::leave_request(&storage, &rng, &request, 1_000).expect("written");
        assert_eq!(update_local::take_request(&storage, 1_000), Some(request));
        assert_eq!(update_local::take_request(&storage, 1_000), None);
    }

    #[test]
    fn f462_up_9_windows_arg_quoting_handles_spaces_quotes_and_trailing_backslashes() {
        let render = |exe: &Path, args: &[&OsStr]| -> String {
            let wide = build_self_check_cmd_line(exe, args).expect("quoted");
            assert_eq!(wide.last(), Some(&0));
            String::from_utf16(&wide[..wide.len() - 1]).expect("utf16")
        };

        // Simple flags remain unquoted while spaced/quoted/empty/trailing-backslash-with-space args are quoted.
        let exe = Path::new(r"C:\Program Files\OwnRMM Update\candidate.exe");
        assert_eq!(
            render(
                exe,
                &[
                    OsStr::new("update-check"),
                    OsStr::new("--state-dir"),
                    OsStr::new(r"C:\ProgramData\OwnRMM\"),
                    OsStr::new(r"C:\Program Files\OwnRMM\"),
                    OsStr::new(r#"say "hi""#),
                    OsStr::new(""),
                ],
            ),
            r#""C:\Program Files\OwnRMM Update\candidate.exe" update-check --state-dir C:\ProgramData\OwnRMM\ "C:\Program Files\OwnRMM\\" "say \"hi\"" """#
        );

        // `cmd.exe /D /S /C "<script>"` keeps switches unquoted so `cmd.exe` parses them cleanly.
        assert_eq!(
            render(
                Path::new(r"C:\Windows\System32\cmd.exe"),
                &[
                    OsStr::new("/D"),
                    OsStr::new("/S"),
                    OsStr::new("/C"),
                    OsStr::new(r"start /B %SystemRoot%\System32\ping.exe -n 60 127.0.0.1 2> grandchild.lock"),
                ],
            ),
            r#""C:\Windows\System32\cmd.exe" /D /S /C "start /B %SystemRoot%\System32\ping.exe -n 60 127.0.0.1 2> grandchild.lock""#
        );

        let env = build_system_root_env(Path::new(r"C:\Windows")).expect("env");
        assert_eq!(env.get(env.len() - 2..), Some(&[0, 0][..]));
        assert!(build_self_check_cmd_line(Path::new("bad\0exe"), &[]).is_err());
        assert!(build_self_check_cmd_line(exe, &[OsStr::new("bad\0arg")]).is_err());
        assert!(build_system_root_env(Path::new("C:\\Win\0dows")).is_err());
    }

    #[test]
    fn f462_up_9_grandchild_holding_stdout_never_blocks_poll_or_stop_and_terminates_job_tree() {
        let _guard = handle_activity_shared();
        let place = Place::new();
        let system = windows_system_directory().expect("system directory");
        let windows = Path::new(&system).parent().map(Path::to_path_buf).unwrap_or_default();
        let cmd_exe = PathBuf::from(&system).join("cmd.exe");
        let lock_path = place.0.join("grandchild.lock");

        // Primary `cmd.exe /D /S /C` spawns a 60-second `ping.exe` grandchild inheriting stdout (our pipe) AND holding
        // `grandchild.lock` open in `place.0` (cwd), then `cmd.exe` itself exits immediately.
        let script = r"start /B %SystemRoot%\System32\ping.exe -n 60 127.0.0.1 2> grandchild.lock";
        let args = [OsStr::new("/D"), OsStr::new("/S"), OsStr::new("/C"), OsStr::new(script)];
        let checking = Checking::spawn(&cmd_exe, &args, &place.0, &windows).expect("spawned in job object");

        // Wait briefly until the grandchild has created and holds `grandchild.lock`.
        let appeared = Instant::now() + Duration::from_secs(10);
        while !lock_path.exists() && Instant::now() < appeared {
            thread::sleep(Duration::from_millis(25));
        }
        assert!(lock_path.exists(), "grandchild must start and open lock file");

        // `poll()` must return `None` immediately without blocking in `JoinHandle::join()` even though the
        // primary `cmd.exe` has exited while the grandchild still holds stdout open.
        let poll_start = Instant::now();
        assert!(checking.poll().is_none(), "pending while grandchild holds stdout open");
        assert!(
            poll_start.elapsed() < Duration::from_secs(2),
            "poll() must be strictly non-blocking, took {:?}",
            poll_start.elapsed()
        );

        // `cancel_now()` (used by `stop_self_check()` and `Drop`) must return immediately without waiting for
        // the 60-second grandchild to finish, and must terminate the Job Object tree so `grandchild.lock` unlocks.
        let stop_start = Instant::now();
        checking.cancel_now();
        let stop_elapsed = stop_start.elapsed();
        assert!(
            stop_elapsed < Duration::from_secs(5),
            "stop_self_check() must return promptly without waiting for 60s grandchild, took {stop_elapsed:?}"
        );

        let removed_deadline = Instant::now() + Duration::from_secs(10);
        let removed = loop {
            if fs::remove_file(&lock_path).is_ok() {
                break true;
            }
            if Instant::now() >= removed_deadline {
                break false;
            }
            thread::sleep(Duration::from_millis(25));
        };
        assert!(removed, "Job Object termination must kill the 60s grandchild and release grandchild.lock");
    }
}
