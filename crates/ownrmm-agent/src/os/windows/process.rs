//! Windows Session 0 contained script runner (`P1.6g`, `TM-15`, `TM-16`, `TM-39`, `TM-40`, `TM-49`, `TM-50`,
//! `PR-71` to `PR-85`, `PR-135`, `PR-138`, `PR-141`, `PR-144`, `PR-146`, `PR-150`).
//!
//! Guarantees:
//! - Starts Windows PowerShell 5.1 and `cmd.exe` strictly from fixed absolute paths derived from
//!   `GetSystemDirectoryW` after verifying custody (`AclPolicy::SystemBinary`) of the binary and every
//!   ancestor directory — never searching `PATH` or `ComSpec`.
//! - Builds an explicit, minimal, sorted UTF-16 environment block (`CREATE_UNICODE_ENVIRONMENT`) with
//!   data-only script parameters (never spliced into argv), rejecting `PR-150` reserved names and
//!   case-insensitive collisions, and zeroizing the UTF-16 block immediately after `CreateProcessW`.
//! - Assigns every spawned process (`CREATE_SUSPENDED` -> `AssignProcessToJobObject` -> `ResumeThread`) to
//!   a Win32 Job Object configured with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, so timeout (`GetTickCount64`,
//!   which counts sleep per `PR-146`), cancellation, SCM stop, or agent crash terminates the entire process
//!   tree including detached descendants holding pipes open.
//! - Uses `STARTUPINFOEXW` + `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` so ONLY `[stdin, stdout, stderr]` handles
//!   are inherited by the child process — zero leaked agent/custody/key handles.
//! - Drains stdout and stderr concurrently on dedicated threads with memory strictly bounded to
//!   `output_cap_bytes`, discarding and counting excess bytes past the cap so noisy scripts never deadlock
//!   on a full Windows pipe.

#![expect(
    unsafe_code,
    reason = "Win32 Job Objects, CreateProcessW, anonymous pipes, and attribute lists live under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Condvar, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::MonotonicClock;
use ownrmm_agent_core::os::{
    ProcessError, ProcessExit, ProcessHandle, ProcessRunner, ProcessSpec, Storage, validate_relative_path,
};
use ownrmm_agent_core::store::SpooledOutputChunk;
use ownrmm_proto::job::{Interpreter, Stream};
use ownrmm_proto::limits::OUTPUT_CAP_BYTES;
use windows_sys::Win32::Foundation::{
    ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    INVALID_HANDLE_VALUE, SetHandleInformation, WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Security::SECURITY_ATTRIBUTES;
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_ALWAYS, CreateFileW, DeleteFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_READ,
    FILE_SHARE_WRITE, FlushFileBuffers, OPEN_EXISTING, READ_CONTROL, ReadFile, WriteFile,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOBOBJECT_BASIC_PROCESS_ID_LIST,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicProcessIdList, JobObjectExtendedLimitInformation,
    QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameNetBIOS, GetComputerNameExW, GetSystemDirectoryW, GetSystemInfo, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_HANDLE_LIST, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW,
    TerminateProcess, UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::acl::{
    AclPolicy, CustodyError, OwnedSecurityDescriptor, SDDL_STATE_DIR, SDDL_SYSTEM_ONLY_KEY, ensure_protected_dir,
    handle_is_directory, handle_is_reparse_point, is_current_process_local_system, map_win32_error, open_no_follow,
    verify_ancestors, verify_handle_custody, verify_path_custody,
};
use super::driver::WindowsMonotonicClock;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero, secure_zero_u16, to_wide_null};
use super::storage::WindowsStorage;
use crate::os::process_env::{
    build_unicode_environment_block, build_windows_base_env, fixed_interpreter_path, format_cmd_command_line,
    format_powershell_command_line, prepare_staged_script_bytes, validate_windows_process_params,
};

/// Pipe buffer size hint (64 KiB) for anonymous stdout/stderr/stdin pipes.
const PIPE_BUFFER_BYTES: u32 = 65_536;

/// Reader chunk size per `ReadFile` call.
const PIPE_READ_CHUNK_BYTES: usize = 8_192;

/// Natural pipe-EOF grace window after the primary child process exits before terminating any lingering
/// descendants holding stdout/stderr handles open (`TM-16`).
const POST_EXIT_PIPE_EOF_GRACE: Duration = Duration::from_millis(250);

/// Maximum time spent waiting for Win32 Job Object processes to finish tearing down after `TerminateJobObject`.
const JOB_TERMINATE_WAIT_LIMIT: Duration = Duration::from_secs(5);

/// Maximum number of recently killed process output buffers retained for a trailing `drain_output` call.
const MAX_REAPED_OUTPUT_BUFFERS: usize = 8;

/// Process-wide critical section serializing `HANDLE_FLAG_INHERIT` toggling and `CreateProcessW` so
/// concurrent jobs (`PR-76`, up to 2 running) never race handle inheritance state.
pub(super) static SPAWN_LOCK: Mutex<()> = Mutex::new(());

#[cfg(target_arch = "aarch64")]
const WINDOWS_PROCESSOR_ARCH: &str = "ARM64";
#[cfg(not(target_arch = "aarch64"))]
const WINDOWS_PROCESSOR_ARCH: &str = "AMD64";

/// Returns Windows's own system directory via `GetSystemDirectoryW` (e.g. `C:\Windows\System32`), never
/// consulting `PATH`, `SystemRoot`, or `ComSpec` (`PR-138`, `TM-49`).
pub fn windows_system_directory() -> Result<String, CustodyError> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `buf` is a writable UTF-16 buffer of length `buf.len()`.
    let len = unsafe { GetSystemDirectoryW(buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(512)) };
    if len == 0 || (len as usize) >= buf.len() {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    let text = String::from_utf16(&buf[..len as usize]).map_err(|_| CustodyError::InvalidPath)?;
    if text.is_empty() {
        return Err(CustodyError::InvalidPath);
    }
    Ok(text)
}

/// Resolves and custody-verifies the fixed absolute interpreter path for `interpreter` (`PR-138`, `TM-49`).
///
/// Rejects unsupported interpreters, reparse points on the executable or any ancestor directory, and any
/// executable or ancestor writable by a non-administrator.
pub fn resolve_trusted_interpreter(interpreter: Interpreter) -> Result<PathBuf, ProcessError> {
    let sys_dir = windows_system_directory().map_err(|_| ProcessError::InterpreterUnavailable)?;
    let fixed = fixed_interpreter_path(&sys_dir, interpreter).map_err(|_| ProcessError::InterpreterUnavailable)?;
    let path = PathBuf::from(fixed);

    // Verify every ancestor directory above the interpreter executable (no reparse points, admin/OS only).
    verify_ancestors(&path, true).map_err(|_| ProcessError::InterpreterUnavailable)?;

    // Open executable directly without following reparse points and verify owner/DACL on the handle.
    let handle = open_no_follow(&path, READ_CONTROL).map_err(|_| ProcessError::InterpreterUnavailable)?;
    if handle_is_directory(handle.raw()).unwrap_or(true) {
        return Err(ProcessError::InterpreterUnavailable);
    }
    verify_handle_custody(handle.raw(), AclPolicy::SystemBinary).map_err(|_| ProcessError::InterpreterUnavailable)?;
    Ok(path)
}

fn read_netbios_computer_name() -> String {
    let mut len: u32 = 128;
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has length `len`.
    let ok = unsafe { GetComputerNameExW(ComputerNameNetBIOS, buf.as_mut_ptr(), &mut len) };
    if ok != 0 && len > 0 {
        let name = String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]);
        let trimmed = name.trim();
        if !trimmed.is_empty() {
            return trimmed.to_owned();
        }
    }
    "WINDOWS".to_owned()
}

fn read_processor_count() -> u32 {
    let mut info: SYSTEM_INFO = unsafe { mem::zeroed() };
    // SAFETY: `info` is a valid `SYSTEM_INFO` output struct.
    unsafe {
        GetSystemInfo(&mut info);
    }
    info.dwNumberOfProcessors.max(1)
}

/// The fixed environment of `PR-150` on this PC, with these folders.
pub(super) fn base_environment(
    system: &str,
    temp: &str,
    profile: &str,
) -> Result<BTreeMap<String, String>, crate::os::process_env::ProcessEnvError> {
    let (computer, count) = (read_netbios_computer_name(), read_processor_count());
    build_windows_base_env(system, &computer, temp, profile, WINDOWS_PROCESSOR_ARCH, count)
}

/// RAII wrapper around a Win32 `PROC_THREAD_ATTRIBUTE_LIST` containing `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
pub(super) struct ProcThreadAttributeList {
    backing: Vec<usize>,
    initialized: bool,
}

impl ProcThreadAttributeList {
    /// Builds a 1-entry attribute list pinning inheritable handles strictly to `handles`.
    ///
    /// SAFETY contract for caller: `handles` MUST remain pinned at the same memory address until
    /// `CreateProcessW` returns (Win32 stores the pointer inside the attribute list).
    pub(super) fn new_handle_list(handles: &[HANDLE]) -> Result<Self, ProcessError> {
        let mut bytes_needed: usize = 0;
        // SAFETY: size query with null attribute list pointer.
        let _ = unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut bytes_needed) };
        if bytes_needed == 0 {
            return Err(ProcessError::SpawnFailed);
        }
        let words = bytes_needed.div_ceil(size_of::<usize>());
        let mut backing = vec![0usize; words];
        let list_ptr = backing.as_mut_ptr().cast::<c_void>() as LPPROC_THREAD_ATTRIBUTE_LIST;

        // SAFETY: `backing` is pointer-aligned and at least `bytes_needed` bytes long.
        if unsafe { InitializeProcThreadAttributeList(list_ptr, 1, 0, &mut bytes_needed) } == 0 {
            return Err(ProcessError::SpawnFailed);
        }

        let mut this = Self { backing, initialized: true };
        // SAFETY: `this.as_mut_ptr()` is initialized; `handles` slice is valid for `size_of_val(handles)` bytes.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                this.as_mut_ptr(),
                0,
                PROC_THREAD_ATTRIBUTE_HANDLE_LIST as usize,
                handles.as_ptr().cast::<c_void>(),
                mem::size_of_val(handles),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        if ok == 0 {
            return Err(ProcessError::SpawnFailed);
        }
        Ok(this)
    }

    pub(super) fn as_mut_ptr(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.backing.as_mut_ptr().cast::<c_void>() as LPPROC_THREAD_ATTRIBUTE_LIST
    }
}

impl Drop for ProcThreadAttributeList {
    fn drop(&mut self) {
        if self.initialized {
            // SAFETY: `self.backing` is still alive and was initialized by `InitializeProcThreadAttributeList`.
            unsafe {
                DeleteProcThreadAttributeList(self.as_mut_ptr());
            }
            self.initialized = false;
        }
    }
}

/// Shared bounded live-output buffer drained concurrently by the stdout and stderr reader threads (`PR-85`).
#[derive(Debug)]
struct OutputState {
    cap_bytes: u64,
    kept_bytes: u64,
    pending_chunks: Vec<SpooledOutputChunk>,
    pending_discarded: u64,
    stdout_eof: bool,
    stderr_eof: bool,
}

#[derive(Debug)]
struct OutputChannel {
    state: Mutex<OutputState>,
    eof_cv: Condvar,
}

impl OutputChannel {
    fn new(cap_bytes: u64) -> Self {
        Self {
            state: Mutex::new(OutputState {
                cap_bytes: cap_bytes.min(OUTPUT_CAP_BYTES),
                kept_bytes: 0,
                pending_chunks: Vec::new(),
                pending_discarded: 0,
                stdout_eof: false,
                stderr_eof: false,
            }),
            eof_cv: Condvar::new(),
        }
    }

    fn push_bytes(&self, stream: Stream, data: &[u8]) {
        if data.is_empty() {
            return;
        }
        let Ok(mut guard) = self.state.lock() else {
            return;
        };
        let remaining = guard.cap_bytes.saturating_sub(guard.kept_bytes);
        let take = usize::try_from(remaining).unwrap_or(data.len()).min(data.len());
        if take > 0 {
            let slice = &data[..take];
            guard.kept_bytes = guard.kept_bytes.saturating_add(take as u64);
            if let Some(last) = guard.pending_chunks.last_mut()
                && last.stream == stream
            {
                last.data.extend_from_slice(slice);
            } else {
                guard.pending_chunks.push(SpooledOutputChunk { stream, data: slice.to_vec() });
            }
        }
        let dropped = data.len().saturating_sub(take) as u64;
        if dropped > 0 {
            guard.pending_discarded = guard.pending_discarded.saturating_add(dropped);
        }
    }

    fn mark_eof(&self, stream: Stream) {
        if let Ok(mut guard) = self.state.lock() {
            match stream {
                Stream::Stdout => guard.stdout_eof = true,
                Stream::Stderr => guard.stderr_eof = true,
            }
            if guard.stdout_eof && guard.stderr_eof {
                self.eof_cv.notify_all();
            }
        }
    }

    fn wait_for_both_eof(&self, timeout: Duration) -> bool {
        let Ok(mut guard) = self.state.lock() else {
            return true;
        };
        let deadline = Instant::now() + timeout;
        while !(guard.stdout_eof && guard.stderr_eof) {
            let Some(rem) = deadline.checked_duration_since(Instant::now()) else {
                return false;
            };
            match self.eof_cv.wait_timeout(guard, rem) {
                Ok((next, res)) => {
                    guard = next;
                    if res.timed_out() {
                        return guard.stdout_eof && guard.stderr_eof;
                    }
                }
                Err(_) => return true,
            }
        }
        true
    }

    fn drain_chunks(&self) -> Vec<SpooledOutputChunk> {
        let Ok(mut guard) = self.state.lock() else {
            return Vec::new();
        };
        mem::take(&mut guard.pending_chunks)
    }

    fn drain_discarded(&self) -> u64 {
        let Ok(mut guard) = self.state.lock() else {
            return 0;
        };
        mem::take(&mut guard.pending_discarded)
    }

    fn has_unread(&self) -> bool {
        let Ok(guard) = self.state.lock() else {
            return false;
        };
        !guard.pending_chunks.is_empty() || guard.pending_discarded > 0
    }
}

pub(super) fn create_anonymous_pipe() -> Result<(OwnedHandle, OwnedHandle), ProcessError> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        // Non-inheritable by default (`TM-16`); ONLY the chosen child end is marked inheritable inside `SPAWN_LOCK`.
        bInheritHandle: 0,
    };
    let mut read_raw: HANDLE = ptr::null_mut();
    let mut write_raw: HANDLE = ptr::null_mut();
    // SAFETY: `read_raw`, `write_raw`, and `sa` are valid pointers.
    if unsafe { CreatePipe(&mut read_raw, &mut write_raw, &sa, PIPE_BUFFER_BYTES) } == 0 {
        return Err(ProcessError::SpawnFailed);
    }
    let read_h = OwnedHandle::new(read_raw).ok_or(ProcessError::SpawnFailed)?;
    let write_h = OwnedHandle::new(write_raw).ok_or(ProcessError::SpawnFailed)?;
    Ok((read_h, write_h))
}

fn open_nul_read() -> Result<OwnedHandle, ProcessError> {
    open_nul(GENERIC_READ)
}

pub(super) fn open_nul(access: u32) -> Result<OwnedHandle, ProcessError> {
    let wide = to_wide_null(r"\\.\NUL").map_err(|_| ProcessError::SpawnFailed)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: opens `\Device\Null` with a handle that is not inheritable at first.
    let raw = unsafe {
        CreateFileW(wide.as_ptr(), access, FILE_SHARE_READ | FILE_SHARE_WRITE, &sa, OPEN_EXISTING, 0, ptr::null_mut())
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(ProcessError::SpawnFailed);
    }
    OwnedHandle::new(raw).ok_or(ProcessError::SpawnFailed)
}

pub(super) fn create_contained_job() -> Result<OwnedHandle, ProcessError> {
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: creates an unnamed, non-inheritable Win32 Job Object.
    let raw = unsafe { CreateJobObjectW(&sa, ptr::null()) };
    let job = OwnedHandle::new(raw).ok_or(ProcessError::SpawnFailed)?;

    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    // SAFETY: `job` is a valid Job Object handle and `limits` matches `JobObjectExtendedLimitInformation`.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            (&limits as *const JOBOBJECT_EXTENDED_LIMIT_INFORMATION).cast::<c_void>(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        )
    };
    if ok == 0 {
        return Err(ProcessError::SpawnFailed);
    }
    Ok(job)
}

/// Returns the number of live processes currently assigned to `job`.
pub(crate) fn job_active_process_count(job: HANDLE) -> u32 {
    // Allocate space for header + up to 64 process IDs.
    let bytes = size_of::<JOBOBJECT_BASIC_PROCESS_ID_LIST>().saturating_add(64 * size_of::<usize>());
    let words = bytes.div_ceil(size_of::<usize>());
    let mut buf = vec![0usize; words];
    let mut ret_len: u32 = 0;
    // SAFETY: `buf` is aligned for `JOBOBJECT_BASIC_PROCESS_ID_LIST` and sized to `words * size_of::<usize>()`.
    let ok = unsafe {
        QueryInformationJobObject(
            job,
            JobObjectBasicProcessIdList,
            buf.as_mut_ptr().cast::<c_void>(),
            u32::try_from(words * size_of::<usize>()).unwrap_or(u32::MAX),
            &mut ret_len,
        )
    };
    if ok != 0 {
        // SAFETY: `buf` holds a populated `JOBOBJECT_BASIC_PROCESS_ID_LIST`.
        let list = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
        return list.NumberOfAssignedProcesses;
    }
    // SAFETY: thread-local error code.
    let code = unsafe { GetLastError() };
    if code == ERROR_MORE_DATA || code == ERROR_INSUFFICIENT_BUFFER {
        // SAFETY: even on `ERROR_MORE_DATA`, Windows populates `NumberOfAssignedProcesses`.
        let list = unsafe { &*(buf.as_ptr().cast::<JOBOBJECT_BASIC_PROCESS_ID_LIST>()) };
        return list.NumberOfAssignedProcesses.max(1);
    }
    0
}

pub(super) fn terminate_job_and_wait(job: HANDLE, process: HANDLE) {
    // SAFETY: `job` is an open Job Object handle; kills primary child and every descendant in the tree.
    unsafe {
        let _ = TerminateJobObject(job, 1);
    }
    let deadline = Instant::now() + JOB_TERMINATE_WAIT_LIMIT;
    loop {
        // SAFETY: `process` is an open process handle.
        let primary_done = unsafe { WaitForSingleObject(process, 0) } == WAIT_OBJECT_0;
        let remaining = job_active_process_count(job);
        if primary_done && remaining == 0 {
            break;
        }
        if Instant::now() >= deadline {
            break;
        }
        thread::sleep(Duration::from_millis(10));
    }
}

fn spawn_pipe_reader(read_handle: OwnedHandle, stream: Stream, output: Arc<OutputChannel>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut buf = [0u8; PIPE_READ_CHUNK_BYTES];
        loop {
            let mut read_n: u32 = 0;
            // SAFETY: `read_handle` is exclusively owned by this thread; `buf` is valid for `buf.len()` bytes.
            let ok = unsafe {
                ReadFile(
                    read_handle.raw(),
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(0),
                    &mut read_n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: thread-local error code (`ERROR_BROKEN_PIPE` is normal pipe EOF).
                let _code = unsafe { GetLastError() };
                break;
            }
            if read_n == 0 {
                break;
            }
            output.push_bytes(stream, &buf[..read_n as usize]);
        }
        output.mark_eof(stream);
        drop(read_handle);
    })
}

fn spawn_stdin_writer(write_handle: OwnedHandle, mut data: Vec<u8>) -> JoinHandle<()> {
    thread::spawn(move || {
        let mut offset = 0usize;
        while offset < data.len() {
            let remaining = &data[offset..];
            let chunk = remaining.len().min(PIPE_READ_CHUNK_BYTES);
            let mut written: u32 = 0;
            // SAFETY: `write_handle` is exclusively owned by this thread.
            let ok = unsafe {
                WriteFile(
                    write_handle.raw(),
                    remaining.as_ptr(),
                    u32::try_from(chunk).unwrap_or(0),
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // `ERROR_BROKEN_PIPE` / `ERROR_NO_DATA` when child exits without consuming all stdin.
                break;
            }
            if written == 0 {
                break;
            }
            offset = offset.saturating_add(written as usize);
        }
        secure_zero(&mut data);
        drop(write_handle);
    })
}

fn write_protected_staged_script(path: &Path, bytes: &[u8], sddl: &str, policy: AclPolicy) -> Result<(), ProcessError> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl).map_err(|_| ProcessError::SpawnFailed)?;
    let sa = sd.security_attributes();
    let wide = path_to_wide_null(path).map_err(|_| ProcessError::SpawnFailed)?;

    // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` prevents symlink/junction redirection; `sa` enforces the
    // protected DACL (`SYSTEM`-only when running as `LocalSystem`, `PR-138`) with `bInheritHandle = 0`.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_WRITE | READ_CONTROL,
            0,
            &sa,
            CREATE_ALWAYS,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(ProcessError::SpawnFailed);
    }
    let handle = OwnedHandle::new(raw).ok_or(ProcessError::SpawnFailed)?;
    verify_handle_custody(handle.raw(), policy).map_err(|_| ProcessError::SpawnFailed)?;

    let mut written_total = 0usize;
    while written_total < bytes.len() {
        let slice = &bytes[written_total..];
        let to_write = u32::try_from(slice.len()).unwrap_or(u32::MAX);
        let mut written: u32 = 0;
        // SAFETY: `handle` is open for write and `slice` is valid.
        let ok = unsafe { WriteFile(handle.raw(), slice.as_ptr(), to_write, &mut written, ptr::null_mut()) };
        if ok == 0 || written == 0 {
            drop(handle);
            // SAFETY: `wide` is NUL-terminated and was just created with `FILE_FLAG_OPEN_REPARSE_POINT`.
            unsafe {
                let _ = DeleteFileW(wide.as_ptr());
            }
            return Err(ProcessError::SpawnFailed);
        }
        written_total = written_total.saturating_add(written as usize);
    }
    // SAFETY: flush staged script bytes to disk before launching interpreter.
    if unsafe { FlushFileBuffers(handle.raw()) } == 0 {
        drop(handle);
        // SAFETY: `wide` is NUL-terminated and was just created with `FILE_FLAG_OPEN_REPARSE_POINT`.
        unsafe {
            let _ = DeleteFileW(wide.as_ptr());
        }
        return Err(ProcessError::SpawnFailed);
    }
    Ok(())
}

fn remove_staged_artifacts(staged_script: &Path, job_temp_dir: &Path) {
    if let Ok(wide) = path_to_wide_null(staged_script)
        && let Ok(h) = open_no_follow(staged_script, 0)
    {
        let is_rp = handle_is_reparse_point(h.raw()).unwrap_or(true);
        drop(h);
        if !is_rp {
            // SAFETY: `wide` is NUL-terminated and verified not a reparse point.
            unsafe {
                let _ = DeleteFileW(wide.as_ptr());
            }
        }
    }
    let _ = remove_dir_tree_no_follow(job_temp_dir);
}

fn remove_dir_tree_no_follow(dir: &Path) -> Result<(), ()> {
    let h = open_no_follow(dir, 0).map_err(|_| ())?;
    if handle_is_reparse_point(h.raw()).unwrap_or(true) {
        return Err(());
    }
    if !handle_is_directory(h.raw()).unwrap_or(false) {
        return Err(());
    }
    drop(h);
    if let Ok(entries) = std::fs::read_dir(dir) {
        for entry in entries.flatten() {
            let child = entry.path();
            if let Ok(ch) = open_no_follow(&child, 0) {
                let is_rp = handle_is_reparse_point(ch.raw()).unwrap_or(true);
                let is_dir = handle_is_directory(ch.raw()).unwrap_or(false);
                drop(ch);
                if is_rp {
                    let _ = if is_dir { std::fs::remove_dir(&child) } else { std::fs::remove_file(&child) };
                } else if is_dir {
                    let _ = remove_dir_tree_no_follow(&child);
                } else if let Ok(wide) = path_to_wide_null(&child) {
                    // SAFETY: verified not a reparse point.
                    unsafe {
                        let _ = DeleteFileW(wide.as_ptr());
                    }
                }
            }
        }
    }
    let _ = std::fs::remove_dir(dir);
    Ok(())
}

struct ManagedProcess {
    pid: u32,
    job: Option<OwnedHandle>,
    process: Option<OwnedHandle>,
    started_mono_ms: u64,
    timeout_ms: u64,
    output: Arc<OutputChannel>,
    stdout_thread: Option<JoinHandle<()>>,
    stderr_thread: Option<JoinHandle<()>>,
    stdin_thread: Option<JoinHandle<()>>,
    staged_script_path: PathBuf,
    job_temp_dir: PathBuf,
    pending_exit: Option<ProcessExit>,
}

impl fmt::Debug for ManagedProcess {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ManagedProcess")
            .field("pid", &self.pid)
            .field("started_mono_ms", &self.started_mono_ms)
            .field("timeout_ms", &self.timeout_ms)
            .field("pending_exit", &self.pending_exit)
            .finish()
    }
}

impl ManagedProcess {
    fn finalize(&mut self, exit: ProcessExit, force_kill: bool) {
        if self.pending_exit.is_some() {
            return;
        }
        if !force_kill {
            // Give normal exiting scripts a brief grace window to flush their pipe buffers to EOF
            // before terminating any lingering descendant process still holding a pipe handle open.
            let _ = self.output.wait_for_both_eof(POST_EXIT_PIPE_EOF_GRACE);
        }
        if let (Some(job), Some(proc_h)) = (self.job.as_ref(), self.process.as_ref()) {
            terminate_job_and_wait(job.raw(), proc_h.raw());
        } else if let Some(job) = self.job.as_ref() {
            // SAFETY: valid job handle.
            unsafe {
                let _ = TerminateJobObject(job.raw(), 1);
            }
        }
        if let Some(t) = self.stdin_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.stdout_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.stderr_thread.take() {
            let _ = t.join();
        }
        self.process.take();
        self.job.take();
        remove_staged_artifacts(&self.staged_script_path, &self.job_temp_dir);
        self.pending_exit = Some(exit);
    }
}

impl Drop for ManagedProcess {
    fn drop(&mut self) {
        self.finalize(ProcessExit::Killed, true);
    }
}

/// Production Windows Session 0 [`ProcessRunner`] (`P1.6g`).
pub struct WindowsProcessRunner {
    storage: WindowsStorage,
    check_ancestors_admin_only: bool,
    mono: WindowsMonotonicClock,
    next_handle: u64,
    processes: BTreeMap<ProcessHandle, ManagedProcess>,
    reaped_outputs: BTreeMap<ProcessHandle, Arc<OutputChannel>>,
}

impl fmt::Debug for WindowsProcessRunner {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsProcessRunner")
            .field("storage_root", &self.storage.root())
            .field("active_processes", &self.processes.len())
            .finish()
    }
}

impl WindowsProcessRunner {
    /// Creates a production [`WindowsProcessRunner`] backed by custody-verified service `storage`.
    #[must_use]
    pub fn for_service(storage: WindowsStorage) -> Self {
        Self {
            storage,
            check_ancestors_admin_only: true,
            mono: WindowsMonotonicClock,
            next_handle: 1,
            processes: BTreeMap::new(),
            reaped_outputs: BTreeMap::new(),
        }
    }

    /// Creates a test/lab runner scoped to a directory whose ancestors may live under `%TEMP%` while still
    /// enforcing strict reparse-point checks, protected DACLs, fixed system interpreter paths, Job Object
    /// containment, and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`.
    #[must_use]
    pub fn for_dir(storage: WindowsStorage, check_ancestors_admin_only: bool) -> Self {
        Self {
            storage,
            check_ancestors_admin_only,
            mono: WindowsMonotonicClock,
            next_handle: 1,
            processes: BTreeMap::new(),
            reaped_outputs: BTreeMap::new(),
        }
    }

    /// Returns the OS process ID of an active child handle (for lab & unit verification).
    #[must_use]
    pub fn child_pid(&self, handle: ProcessHandle) -> Option<u32> {
        self.processes.get(&handle).map(|p| p.pid)
    }

    fn resolve_job_dir_and_stage_paths(&self, spec: &ProcessSpec) -> Result<(PathBuf, PathBuf, PathBuf), ProcessError> {
        let segments = validate_relative_path(&spec.script_rel_path).map_err(|_| ProcessError::MissingInputFile)?;
        let mut job_dir = self.storage.root().to_path_buf();
        for &seg in segments.iter().take(segments.len().saturating_sub(1)) {
            job_dir.push(seg);
        }
        verify_path_custody(&job_dir, AclPolicy::ProtectedState, self.check_ancestors_admin_only)
            .map_err(|_| ProcessError::MissingInputFile)?;

        let ext = match spec.interpreter {
            Interpreter::Powershell => "run.ps1",
            Interpreter::Cmd => "run.cmd",
            _ => return Err(ProcessError::InterpreterUnavailable),
        };
        let staged_script_path = job_dir.join(ext);
        let job_temp_dir = job_dir.join("tmp");
        Ok((job_dir, staged_script_path, job_temp_dir))
    }

    fn retain_reaped_output(&mut self, handle: ProcessHandle, output: Arc<OutputChannel>) {
        if !output.has_unread() {
            return;
        }
        while self.reaped_outputs.len() >= MAX_REAPED_OUTPUT_BUFFERS {
            let Some(oldest) = self.reaped_outputs.keys().next().copied() else {
                break;
            };
            self.reaped_outputs.remove(&oldest);
        }
        self.reaped_outputs.insert(handle, output);
    }
}

impl ProcessRunner for WindowsProcessRunner {
    fn spawn(&mut self, spec: ProcessSpec) -> Result<ProcessHandle, ProcessError> {
        // 1. Resolve and custody-verify the fixed system interpreter executable (`PR-138`, `TM-49`).
        let interp_path = resolve_trusted_interpreter(spec.interpreter)?;
        let interp_str = interp_path.to_str().ok_or(ProcessError::InterpreterUnavailable)?;
        let sys_dir = windows_system_directory().map_err(|_| ProcessError::InterpreterUnavailable)?;

        // 2. The text that was judged, and not a file that could have changed since (`SI-65`).
        let staged_bytes = prepare_staged_script_bytes(spec.interpreter, spec.body.as_bytes())
            .map_err(|_| ProcessError::MissingInputFile)?;

        // 3. Prepare job working dir, protected `tmp/` dir, and staged `.ps1`/`.cmd` script file (`PR-135`, `PR-138`).
        let (job_dir, staged_script_path, job_temp_dir) = self.resolve_job_dir_and_stage_paths(&spec)?;
        ensure_protected_dir(&job_temp_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, self.check_ancestors_admin_only)
            .map_err(|_| ProcessError::SpawnFailed)?;

        let running_as_system = is_current_process_local_system().unwrap_or(false);
        let (script_sddl, script_policy) = if running_as_system {
            // PR-138: under LocalSystem, staged script file is readable by SYSTEM alone.
            (SDDL_SYSTEM_ONLY_KEY, AclPolicy::SystemOnlyKey)
        } else {
            (SDDL_STATE_DIR, AclPolicy::ProtectedState)
        };
        if let Err(err) = write_protected_staged_script(&staged_script_path, &staged_bytes, script_sddl, script_policy)
        {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(err);
        }

        // 4. Build controlled base environment & validate data-only parameters (`PR-135`, `PR-138`, `PR-150`).
        let staged_str = staged_script_path.to_str().ok_or_else(|| {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;
        let job_temp_str = job_temp_dir.to_str().ok_or_else(|| {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;
        let user_profile = if running_as_system {
            format!(r"{}\config\systemprofile", sys_dir.trim_end_matches('\\'))
        } else {
            let _ = std::fs::create_dir_all(job_temp_dir.join("AppData").join("Local"));
            let _ = std::fs::create_dir_all(job_temp_dir.join("AppData").join("Roaming"));
            job_temp_str.to_owned()
        };

        let base_env = base_environment(&sys_dir, job_temp_str, &user_profile).map_err(|_| {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;

        if validate_windows_process_params(spec.interpreter, &spec.args, &spec.env, &base_env).is_err() {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        }

        let mut env_block = build_unicode_environment_block(&base_env, &spec.env).map_err(|_| {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;

        let cmd_line = match spec.interpreter {
            Interpreter::Powershell => format_powershell_command_line(interp_str, staged_str),
            Interpreter::Cmd => format_cmd_command_line(interp_str, staged_str),
            _ => Err(crate::os::process_env::ProcessEnvError::UnsupportedInterpreter),
        }
        .map_err(|_| {
            secure_zero_u16(&mut env_block);
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;

        let app_wide = path_to_wide_null(&interp_path).map_err(|_| {
            secure_zero_u16(&mut env_block);
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;
        let mut cmd_wide = to_wide_null(&cmd_line).map_err(|_| {
            secure_zero_u16(&mut env_block);
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;
        let cwd_wide = path_to_wide_null(&job_dir).map_err(|_| {
            secure_zero_u16(&mut env_block);
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            ProcessError::SpawnFailed
        })?;

        // 5. Create Job Object + stdout/stderr/stdin pipes (`TM-16`, `PR-85`, `PR-141`).
        let job = match create_contained_job() {
            Ok(j) => j,
            Err(err) => {
                secure_zero_u16(&mut env_block);
                remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                return Err(err);
            }
        };

        let (stdout_read, stdout_write) = match create_anonymous_pipe() {
            Ok(p) => p,
            Err(err) => {
                secure_zero_u16(&mut env_block);
                remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                return Err(err);
            }
        };
        let (stderr_read, stderr_write) = match create_anonymous_pipe() {
            Ok(p) => p,
            Err(err) => {
                secure_zero_u16(&mut env_block);
                remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                return Err(err);
            }
        };
        let (stdin_write_opt, child_stdin) = match spec.stdin {
            Some(bytes) => {
                let (r, w) = match create_anonymous_pipe() {
                    Ok(p) => p,
                    Err(err) => {
                        secure_zero_u16(&mut env_block);
                        remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                        return Err(err);
                    }
                };
                (Some((w, bytes)), r)
            }
            None => {
                let nul = match open_nul_read() {
                    Ok(h) => h,
                    Err(err) => {
                        secure_zero_u16(&mut env_block);
                        remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                        return Err(err);
                    }
                };
                (None, nul)
            }
        };

        // 6. Spawn suspended with `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` containing ONLY `[stdin, stdout, stderr]`.
        let mut pi: PROCESS_INFORMATION = unsafe { mem::zeroed() };
        let spawn_result = {
            let _spawn_guard = SPAWN_LOCK.lock().map_err(|_| {
                secure_zero_u16(&mut env_block);
                remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                ProcessError::SpawnFailed
            })?;

            let child_handles = [child_stdin.raw(), stdout_write.raw(), stderr_write.raw()];
            for &h in &child_handles {
                // SAFETY: `h` is a valid freshly-created pipe or `\Device\Null` handle owned by us.
                if unsafe { SetHandleInformation(h, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
                    secure_zero_u16(&mut env_block);
                    remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                    return Err(ProcessError::SpawnFailed);
                }
            }

            let mut attr_list = match ProcThreadAttributeList::new_handle_list(&child_handles) {
                Ok(list) => list,
                Err(err) => {
                    secure_zero_u16(&mut env_block);
                    remove_staged_artifacts(&staged_script_path, &job_temp_dir);
                    return Err(err);
                }
            };

            let mut si: STARTUPINFOEXW = unsafe { mem::zeroed() };
            si.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
            si.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
            si.StartupInfo.hStdInput = child_stdin.raw();
            si.StartupInfo.hStdOutput = stdout_write.raw();
            si.StartupInfo.hStdError = stderr_write.raw();
            si.lpAttributeList = attr_list.as_mut_ptr();

            let flags = CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;

            // SAFETY:
            // - `app_wide` and `cwd_wide` are NUL-terminated UTF-16 paths; `cmd_wide` is mutable NUL-terminated UTF-16.
            // - `env_block` is a sorted double-NUL-terminated UTF-16 block matching `CREATE_UNICODE_ENVIRONMENT`.
            // - `si` has `cb = size_of::<STARTUPINFOEXW>()` matching `EXTENDED_STARTUPINFO_PRESENT`, and
            //   `child_handles` remains live on stack for the entire `CreateProcessW` call.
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

            // Erase the UTF-16 environment block immediately after CreateProcessW returns (`PR-144`).
            secure_zero_u16(&mut env_block);
            // Drop attribute list and child-side pipe handles before releasing `SPAWN_LOCK`.
            drop(attr_list);
            drop(child_stdin);
            drop(stdout_write);
            drop(stderr_write);
            ok
        };

        if spawn_result == 0 {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        }

        let Some(process_handle) = OwnedHandle::new(pi.hProcess) else {
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        };
        let Some(thread_handle) = OwnedHandle::new(pi.hThread) else {
            // SAFETY: terminate process if thread handle was unexpectedly null.
            unsafe {
                let _ = TerminateProcess(process_handle.raw(), 1);
            }
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        };

        // 7. Assign suspended process to Job Object BEFORE running a single instruction (`TM-16`, `PR-141`).
        // SAFETY: `job` and `process_handle` are valid Win32 handles.
        if unsafe { AssignProcessToJobObject(job.raw(), process_handle.raw()) } == 0 {
            // SAFETY: kill suspended process immediately on assignment failure.
            unsafe {
                let _ = TerminateProcess(process_handle.raw(), 1);
            }
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        }

        // 8. Start concurrent stdout/stderr drain threads + optional stdin writer, then resume main thread!
        let output = Arc::new(OutputChannel::new(spec.output_cap_bytes));
        let stdout_thread = spawn_pipe_reader(stdout_read, Stream::Stdout, Arc::clone(&output));
        let stderr_thread = spawn_pipe_reader(stderr_read, Stream::Stderr, Arc::clone(&output));
        let stdin_thread = stdin_write_opt.map(|(w, bytes)| spawn_stdin_writer(w, bytes));

        // SAFETY: `thread_handle` is the suspended primary thread of the newly assigned job process.
        if unsafe { ResumeThread(thread_handle.raw()) } == u32::MAX {
            terminate_job_and_wait(job.raw(), process_handle.raw());
            if let Some(t) = stdin_thread {
                let _ = t.join();
            }
            let _ = stdout_thread.join();
            let _ = stderr_thread.join();
            remove_staged_artifacts(&staged_script_path, &job_temp_dir);
            return Err(ProcessError::SpawnFailed);
        }
        drop(thread_handle);

        let started_mono_ms = self.mono.now_ms();
        let timeout_ms = u64::from(spec.timeout_s.max(1)).saturating_mul(1_000);
        let handle = ProcessHandle(self.next_handle);
        self.next_handle = self.next_handle.saturating_add(1).max(1);

        self.processes.insert(
            handle,
            ManagedProcess {
                pid: pi.dwProcessId,
                job: Some(job),
                process: Some(process_handle),
                started_mono_ms,
                timeout_ms,
                output,
                stdout_thread: Some(stdout_thread),
                stderr_thread: Some(stderr_thread),
                stdin_thread,
                staged_script_path,
                job_temp_dir,
                pending_exit: None,
            },
        );

        Ok(handle)
    }

    fn drain_output(&mut self, handle: ProcessHandle) -> Result<Vec<SpooledOutputChunk>, ProcessError> {
        if let Some(proc) = self.processes.get(&handle) {
            return Ok(proc.output.drain_chunks());
        }
        if let Some(output) = self.reaped_outputs.get(&handle) {
            let chunks = output.drain_chunks();
            if !output.has_unread() {
                self.reaped_outputs.remove(&handle);
            }
            return Ok(chunks);
        }
        Err(ProcessError::UnknownHandle)
    }

    fn drain_discarded_bytes(&mut self, handle: ProcessHandle) -> u64 {
        if let Some(proc) = self.processes.get(&handle) {
            return proc.output.drain_discarded();
        }
        if let Some(output) = self.reaped_outputs.get(&handle) {
            let discarded = output.drain_discarded();
            if !output.has_unread() {
                self.reaped_outputs.remove(&handle);
            }
            return discarded;
        }
        0
    }

    fn try_wait(&mut self, handle: ProcessHandle) -> Result<Option<ProcessExit>, ProcessError> {
        let ready_exit = {
            let Some(proc) = self.processes.get_mut(&handle) else {
                return Err(ProcessError::UnknownHandle);
            };

            if let Some(exit) = proc.pending_exit.clone() {
                if proc.output.has_unread() {
                    return Ok(None);
                }
                Some(exit)
            } else {
                // Enforce sleep-counting monotonic timeout (`GetTickCount64`, `PR-146`, `PR-157`).
                let mono_now = self.mono.now_ms();
                if mono_now >= proc.started_mono_ms.saturating_add(proc.timeout_ms) {
                    proc.finalize(ProcessExit::TimedOut, true);
                    if proc.output.has_unread() {
                        return Ok(None);
                    }
                    Some(ProcessExit::TimedOut)
                } else {
                    let Some(proc_h) = proc.process.as_ref() else {
                        return Err(ProcessError::UnknownHandle);
                    };
                    // SAFETY: non-blocking wait on valid process handle.
                    let wait_rc = unsafe { WaitForSingleObject(proc_h.raw(), 0) };
                    if wait_rc == WAIT_TIMEOUT {
                        None
                    } else if wait_rc == WAIT_OBJECT_0 {
                        let mut raw_code: u32 = 0;
                        // SAFETY: `proc_h` has signaled exit; read its 32-bit exit code (`PR-79`).
                        let _ = unsafe { GetExitCodeProcess(proc_h.raw(), &mut raw_code) };
                        let exit = ProcessExit::Exited(i64::from(raw_code));
                        proc.finalize(exit.clone(), false);
                        if proc.output.has_unread() {
                            return Ok(None);
                        }
                        Some(exit)
                    } else {
                        proc.finalize(ProcessExit::Killed, true);
                        if proc.output.has_unread() {
                            return Ok(None);
                        }
                        Some(ProcessExit::Killed)
                    }
                }
            }
        };

        if let Some(exit) = ready_exit {
            let _ = self.processes.remove(&handle);
            Ok(Some(exit))
        } else {
            Ok(None)
        }
    }

    fn kill_tree(&mut self, handle: ProcessHandle) -> Result<(), ProcessError> {
        let Some(mut proc) = self.processes.remove(&handle) else {
            return Err(ProcessError::UnknownHandle);
        };
        proc.finalize(ProcessExit::Killed, true);
        let output = Arc::clone(&proc.output);
        drop(proc);
        self.retain_reaped_output(handle, output);
        Ok(())
    }

    fn kill_all(&mut self) {
        let handles: Vec<ProcessHandle> = self.processes.keys().copied().collect();
        for h in handles {
            if let Some(mut proc) = self.processes.remove(&h) {
                proc.finalize(ProcessExit::Killed, true);
            }
        }
        self.reaped_outputs.clear();
    }
}

impl Drop for WindowsProcessRunner {
    fn drop(&mut self) {
        self.kill_all();
    }
}

// ---------------------------------------------------------------------------------------------------------
// Built-in Live Verification Harness (`ownrmm-agent verify-scripts`) for Real LocalSystem Session 0 Lab Proofs
// ---------------------------------------------------------------------------------------------------------

/// Structured secret-free summary returned by [`verify_scripts`] (`P1.6g`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ScriptVerifyReport {
    /// Whether the current process ran as `NT AUTHORITY\SYSTEM`.
    pub running_as_system: bool,
    /// Current Windows session ID (`0` when running as a service or Session 0 scheduled task).
    pub session_id: u32,
    /// Verified PowerShell 5.1 absolute path.
    pub powershell_path: String,
    /// Verified `cmd.exe` absolute path.
    pub cmd_path: String,
    /// Number of verification checks passed.
    pub checks_passed: u32,
    /// Active Win32 handle count before running the verification suite.
    pub handles_before: u32,
    /// Active Win32 handle count after running the verification suite.
    pub handles_after: u32,
}

struct VerifyJobInput<'a> {
    label: &'a str,
    interpreter: Interpreter,
    body: &'a str,
    env: BTreeMap<String, String>,
    stdin: Option<Vec<u8>>,
    timeout_s: u32,
    output_cap_bytes: u64,
}

fn run_script_to_completion(
    runner: &mut WindowsProcessRunner,
    storage: &WindowsStorage,
    input: VerifyJobInput<'_>,
) -> Result<(ProcessExit, Vec<SpooledOutputChunk>, u64, u32), String> {
    let job_label = input.label;
    let rel_dir = format!("jobs/{job_label}");
    let rel_script = format!("{rel_dir}/script");
    storage.ensure_dir(&rel_dir).map_err(|e| format!("ensure_dir({rel_dir}) failed: {e}"))?;
    ownrmm_agent_core::store::write_atomic(
        storage,
        &rel_script,
        input.body.as_bytes(),
        &ownrmm_agent_core::clock::OsRandom,
    )
    .map_err(|e| format!("write_atomic({rel_script}) failed: {e}"))?;

    let spec = ProcessSpec {
        job_id: ownrmm_proto::encoding::Id::from_bytes([1u8; 16]),
        interpreter: input.interpreter,
        script_rel_path: rel_script.clone(),
        body: input.body.to_owned(),
        args: Vec::new(),
        env: input.env,
        stdin: input.stdin,
        timeout_s: input.timeout_s,
        output_cap_bytes: input.output_cap_bytes,
    };

    let handle = runner.spawn(spec).map_err(|e| format!("spawn({job_label}) failed: {e}"))?;
    let pid = runner.child_pid(handle).unwrap_or(0);
    let mut chunks = Vec::new();
    let mut discarded = 0u64;
    let deadline = Instant::now() + Duration::from_secs(u64::from(input.timeout_s).saturating_add(15));

    let exit = loop {
        chunks.extend(runner.drain_output(handle).map_err(|e| format!("drain_output({job_label}) failed: {e}"))?);
        discarded = discarded.saturating_add(runner.drain_discarded_bytes(handle));
        if let Some(ex) = runner.try_wait(handle).map_err(|e| format!("try_wait({job_label}) failed: {e}"))? {
            if let Ok(tail) = runner.drain_output(handle) {
                chunks.extend(tail);
            }
            discarded = discarded.saturating_add(runner.drain_discarded_bytes(handle));
            break ex;
        }
        if Instant::now() >= deadline {
            let _ = runner.kill_tree(handle);
            return Err(format!("timed out waiting for verification job `{job_label}`"));
        }
        thread::sleep(Duration::from_millis(15));
    };

    // Confirm staged script & tmp dir were cleaned up automatically by WindowsProcessRunner.
    let job_dir_path = storage.root().join("jobs").join(job_label);
    if job_dir_path.join("run.ps1").exists()
        || job_dir_path.join("run.cmd").exists()
        || job_dir_path.join("tmp").exists()
    {
        return Err(format!("staged script or tmp directory lingered after `{job_label}`"));
    }
    let _ = storage.remove_file(&rel_script);
    let _ = storage.remove_dir(&rel_dir);
    Ok((exit, chunks, discarded, pid))
}

fn collect_stdout_utf8(chunks: &[SpooledOutputChunk]) -> String {
    let mut bytes = Vec::new();
    for c in chunks {
        if c.stream == Stream::Stdout {
            bytes.extend_from_slice(&c.data);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn collect_stderr_utf8(chunks: &[SpooledOutputChunk]) -> String {
    let mut bytes = Vec::new();
    for c in chunks {
        if c.stream == Stream::Stderr {
            bytes.extend_from_slice(&c.data);
        }
    }
    String::from_utf8_lossy(&bytes).into_owned()
}

fn collect_all_kept_bytes(chunks: &[SpooledOutputChunk]) -> u64 {
    chunks.iter().fold(0u64, |acc, c| acc.saturating_add(c.data.len() as u64))
}

/// Runs the built-in Session 0 Windows script-runner verification suite (`P1.6g`) against real
/// `powershell.exe` 5.1 and `cmd.exe` inside a custody-verified `state_dir`.
///
/// Takes zero user-supplied scripts or secrets. Verifies Session 0 / `LocalSystem`, fixed interpreter paths
/// under `PATH` poisoning (`TM-49`), Unicode/empty/shell-metacharacter env round-trip (`TM-15`, `PR-135`),
/// `PR-150` reserved-name rejection, stdin delivery, dual-pipe flood past cap without deadlock (`PR-85`),
/// descendant holding pipe open (`TM-16`), `GetTickCount64` timeout process-tree kill (`PR-146`), explicit
/// `kill_tree` stop, zero inherited extra handles (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`), zero leftover files,
/// and zero listening ports (`TM-9`).
pub fn verify_scripts(
    state_dir: &Path,
    require_session_0: bool,
    check_ancestors_admin_only: bool,
) -> Result<ScriptVerifyReport, String> {
    let running_as_system = is_current_process_local_system().map_err(|e| format!("token check failed: {e}"))?;
    let session_id =
        super::inspect::process_session_id(super::inspect::current_pid()).map_err(|e| format!("session check: {e}"))?;
    if require_session_0 && (session_id != 0 || !running_as_system) {
        return Err(format!(
            "expected Session 0 LocalSystem, got session_id={session_id} running_as_system={running_as_system}"
        ));
    }

    let ps_path =
        resolve_trusted_interpreter(Interpreter::Powershell).map_err(|e| format!("PowerShell 5.1 unavailable: {e}"))?;
    let cmd_path = resolve_trusted_interpreter(Interpreter::Cmd).map_err(|e| format!("cmd.exe unavailable: {e}"))?;

    if !WindowsMonotonicClock.counts_sleep() {
        return Err("WindowsMonotonicClock must report counts_sleep() == true (PR-146)".to_owned());
    }

    ensure_protected_dir(state_dir, SDDL_STATE_DIR, AclPolicy::ProtectedState, check_ancestors_admin_only)
        .map_err(|e| format!("failed to secure verify-scripts state_dir: {e}"))?;
    let storage = if check_ancestors_admin_only {
        WindowsStorage::for_admin_dir(state_dir.to_path_buf())
    } else {
        WindowsStorage::for_dir_unchecked_ancestors(state_dir.to_path_buf())
    }
    .map_err(|e| format!("failed to open WindowsStorage: {e}"))?;

    let mut runner = WindowsProcessRunner::for_dir(storage.clone(), check_ancestors_admin_only);
    let handles_before = super::inspect::current_process_handle_count().map_err(|e| format!("handle count: {e}"))?;
    let mut checks_passed = 0u32;

    // 1. PowerShell 5.1: identity, Session ID, Unicode, empty value, shell metacharacters, stdin, exit code.
    {
        let mut env = BTreeMap::new();
        let unicode_val = "café-日本語-Ω-Δ";
        let meta_val = r#"& | > < ^ % ! $ ( ) ; ` ' " $(calc) %COMSPEC% & echo PWNED"#;
        env.insert("P_UNICODE".to_owned(), unicode_val.to_owned());
        env.insert("P_EMPTY".to_owned(), String::new());
        env.insert("P_META".to_owned(), meta_val.to_owned());

        let ps_body = r#"
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$u_b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($env:P_UNICODE))
$m_b64 = [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($env:P_META))
$e_len = $env:P_EMPTY.Length
$sid = (Get-Process -Id $PID).SessionId
$who = [Security.Principal.WindowsIdentity]::GetCurrent().Name
$in_text = [Console]::In.ReadToEnd()
Write-Output "WHO=$who"
Write-Output "SID=$sid"
Write-Output "UNI=$u_b64"
Write-Output "META=$m_b64"
Write-Output "EMPTY_LEN=$e_len"
Write-Output "STDIN=$in_text"
Write-Output "EXE=$((Get-Process -Id $PID).Path)"
exit 42
"#;
        let (exit, chunks, discarded, child_pid) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v1-ps-data",
                interpreter: Interpreter::Powershell,
                body: ps_body,
                env,
                stdin: Some(b"hello-from-stdin-123".to_vec()),
                timeout_s: 30,
                output_cap_bytes: 65_536,
            },
        )?;
        if exit != ProcessExit::Exited(42) || discarded != 0 {
            let stdout = collect_stdout_utf8(&chunks);
            let stderr = collect_stderr_utf8(&chunks);
            return Err(format!(
                "v1-ps-data unexpected exit={exit:?} discarded={discarded} pid={child_pid} stdout={stdout:?} stderr={stderr:?}"
            ));
        }
        if super::inspect::is_pid_alive(child_pid) {
            return Err(format!("v1-ps-data child PID {child_pid} still alive"));
        }
        let stdout = collect_stdout_utf8(&chunks);
        let want_uni = format!("UNI={}", std_base64_encode(unicode_val.as_bytes()));
        let want_meta = format!("META={}", std_base64_encode(meta_val.as_bytes()));
        if !stdout.contains(&want_uni)
            || !stdout.contains(&want_meta)
            || !stdout.contains("EMPTY_LEN=0")
            || !stdout.contains("STDIN=hello-from-stdin-123")
            || !stdout.contains(&format!("SID={session_id}"))
            || !stdout.to_ascii_lowercase().contains(&ps_path.to_string_lossy().to_ascii_lowercase())
        {
            return Err(format!("v1-ps-data output assertion failed: {stdout}"));
        }
        if running_as_system && !stdout.to_ascii_lowercase().contains(r"who=nt authority\system") {
            return Err(format!("v1-ps-data expected NT AUTHORITY\\SYSTEM, got: {stdout}"));
        }
        checks_passed += 1;
    }

    // 2. CMD: fixed absolute path, /d /q (no command echo), empty value, metacharacters as data, exit code.
    {
        let mut env = BTreeMap::new();
        env.insert("C_EMPTY".to_owned(), String::new());
        env.insert("C_META".to_owned(), r#"safe & echo INJECTED | > < ^ %COMSPEC%"#.to_owned());
        env.insert("C_SECRET_PROBE".to_owned(), "NEVER_ECHO_THIS_CMD_TOKEN".to_owned());
        let cmd_body = "setlocal EnableDelayedExpansion\n\
echo EMPTY=[!C_EMPTY!]\n\
echo META=[!C_META!]\n\
if \"!C_SECRET_PROBE!\"==\"NEVER_ECHO_THIS_CMD_TOKEN\" echo SECRET_MATCH=OK\n\
exit /b 37\n";
        let (exit, chunks, discarded, child_pid) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v2-cmd-data",
                interpreter: Interpreter::Cmd,
                body: cmd_body,
                env,
                stdin: None,
                timeout_s: 30,
                output_cap_bytes: 65_536,
            },
        )?;
        if exit != ProcessExit::Exited(37) || discarded != 0 {
            let stdout = collect_stdout_utf8(&chunks);
            let stderr = collect_stderr_utf8(&chunks);
            return Err(format!(
                "v2-cmd-data unexpected exit={exit:?} discarded={discarded} pid={child_pid} stdout={stdout:?} stderr={stderr:?}"
            ));
        }
        if super::inspect::is_pid_alive(child_pid) {
            return Err(format!("v2-cmd-data child PID {child_pid} still alive"));
        }
        let stdout = collect_stdout_utf8(&chunks);
        if !stdout.contains("EMPTY=[]")
            || !stdout.contains(r#"META=[safe & echo INJECTED | > < ^ %COMSPEC%]"#)
            || !stdout.contains("SECRET_MATCH=OK")
            || stdout.contains("NEVER_ECHO_THIS_CMD_TOKEN")
        {
            return Err(format!("v2-cmd-data output assertion failed: {stdout}"));
        }
        checks_passed += 1;
    }

    // 3. TM-49 PATH poisoning + PR-135/PR-150 rejection.
    {
        struct PathRestoreGuard(Option<std::ffi::OsString>);
        impl Drop for PathRestoreGuard {
            fn drop(&mut self) {
                // SAFETY: `verify-scripts` runs single-threaded outside the process runner helper threads.
                unsafe {
                    match &self.0 {
                        Some(orig) => std::env::set_var("PATH", orig),
                        None => std::env::remove_var("PATH"),
                    }
                }
            }
        }

        let poison_dir = state_dir.join("poison-path-test");
        let _ = std::fs::create_dir_all(&poison_dir);
        let fake_ps = poison_dir.join("powershell.exe");
        let fake_cmd = poison_dir.join("cmd.exe");
        let _ = std::fs::write(&fake_ps, b"NOT_AN_EXE");
        let _ = std::fs::write(&fake_cmd, b"NOT_AN_EXE");

        let orig_path = std::env::var_os("PATH");
        let mut poisoned_path = poison_dir.as_os_str().to_os_string();
        if let Some(ref existing) = orig_path {
            poisoned_path.push(";");
            poisoned_path.push(existing);
        }
        // SAFETY: `verify-scripts` is single-threaded here; restored unconditionally by `PathRestoreGuard`.
        unsafe {
            std::env::set_var("PATH", &poisoned_path);
        }
        let _restore = PathRestoreGuard(orig_path);

        // Run BOTH PowerShell 5.1 and CMD while `poison_dir` is FIRST on our own process `PATH`.
        let (ps_exit, ps_chunks, _, _) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v3-tm49-ps",
                interpreter: Interpreter::Powershell,
                body: "Write-Output \"PATH=$env:PATH\"\nWrite-Output \"EXE=$((Get-Process -Id $PID).Path)\"\n",
                env: BTreeMap::new(),
                stdin: None,
                timeout_s: 30,
                output_cap_bytes: 65_536,
            },
        )?;
        let (cmd_exit, cmd_chunks, _, _) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v3-tm49-cmd",
                interpreter: Interpreter::Cmd,
                body: "echo PATH=%PATH%\necho COMSPEC=%COMSPEC%\n",
                env: BTreeMap::new(),
                stdin: None,
                timeout_s: 30,
                output_cap_bytes: 65_536,
            },
        )?;
        drop(_restore);
        let _ = std::fs::remove_dir_all(&poison_dir);

        if ps_exit != ProcessExit::Exited(0) || cmd_exit != ProcessExit::Exited(0) {
            return Err(format!(
                "v3-tm49 failed: ps={ps_exit:?} ps_out={:?} ps_err={:?} cmd={cmd_exit:?} cmd_out={:?} cmd_err={:?}",
                collect_stdout_utf8(&ps_chunks),
                collect_stderr_utf8(&ps_chunks),
                collect_stdout_utf8(&cmd_chunks),
                collect_stderr_utf8(&cmd_chunks),
            ));
        }
        let ps_out = collect_stdout_utf8(&ps_chunks);
        let cmd_out = collect_stdout_utf8(&cmd_chunks);
        if ps_out.to_ascii_lowercase().contains("poison-path-test")
            || cmd_out.to_ascii_lowercase().contains("poison-path-test")
            || !ps_out.to_ascii_lowercase().contains(&ps_path.to_string_lossy().to_ascii_lowercase())
            || !cmd_out.to_ascii_lowercase().contains(&cmd_path.to_string_lossy().to_ascii_lowercase())
        {
            return Err(format!("v3-tm49 PATH poisoning leak: ps={ps_out} cmd={cmd_out}"));
        }

        // Verify PR-135 non-empty args and PR-150 reserved env name are refused by WindowsProcessRunner.
        let rel_dir = "jobs/v3-reject";
        let rel_script = "jobs/v3-reject/script";
        storage.ensure_dir(rel_dir).map_err(|e| format!("ensure_dir: {e}"))?;
        ownrmm_agent_core::store::write_atomic(
            &storage,
            rel_script,
            b"Write-Output hi\n",
            &ownrmm_agent_core::clock::OsRandom,
        )
        .map_err(|e| format!("write_atomic: {e}"))?;

        let bad_args = ProcessSpec {
            job_id: ownrmm_proto::encoding::Id::from_bytes([2u8; 16]),
            interpreter: Interpreter::Powershell,
            script_rel_path: rel_script.to_owned(),
            body: "Write-Output hi\n".to_owned(),
            args: vec!["--forbid".to_owned()],
            env: BTreeMap::new(),
            stdin: None,
            timeout_s: 10,
            output_cap_bytes: 1024,
        };
        if runner.spawn(bad_args).is_ok() {
            return Err("PR-135 failure: runner accepted non-empty args for PowerShell".to_owned());
        }
        let mut bad_env = BTreeMap::new();
        bad_env.insert("COR_ENABLE_PROFILING".to_owned(), "1".to_owned());
        let bad_reserved = ProcessSpec {
            job_id: ownrmm_proto::encoding::Id::from_bytes([3u8; 16]),
            interpreter: Interpreter::Cmd,
            script_rel_path: rel_script.to_owned(),
            body: "Write-Output hi\n".to_owned(),
            args: Vec::new(),
            env: bad_env,
            stdin: None,
            timeout_s: 10,
            output_cap_bytes: 1024,
        };
        if runner.spawn(bad_reserved).is_ok() {
            return Err("PR-150 failure: runner accepted reserved COR_ENABLE_PROFILING".to_owned());
        }
        let _ = storage.remove_file(rel_script);
        let _ = storage.remove_dir(rel_dir);
        checks_passed += 1;
    }

    // 4. Dual-pipe flood past output_cap_bytes without deadlock (`PR-85`, `TM-16`).
    {
        let flood_body = r#"
$line = ('A' * 1020) + "`n"
$errLine = ('E' * 1020) + "`n"
$out = [Console]::Out
$err = [Console]::Error
for ($i = 0; $i -lt 128; $i++) {
    $out.Write($line)
    $err.Write($errLine)
}
$out.Flush()
$err.Flush()
exit 0
"#;
        let cap = 4_096u64;
        let (exit, chunks, discarded, _) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v4-dual-flood",
                interpreter: Interpreter::Powershell,
                body: flood_body,
                env: BTreeMap::new(),
                stdin: None,
                timeout_s: 30,
                output_cap_bytes: cap,
            },
        )?;
        let kept = collect_all_kept_bytes(&chunks);
        let total = kept.saturating_add(discarded);
        if exit != ProcessExit::Exited(0) || kept != cap || total < 250_000 {
            return Err(format!("v4-dual-flood failed: exit={exit:?} kept={kept} discarded={discarded} total={total}"));
        }
        checks_passed += 1;
    }

    // 5. Descendant holding stdout/stderr pipe open after primary script exits (`TM-16`).
    {
        let desc_body = r#"
$p = Start-Process -FilePath "$env:ComSpec" -ArgumentList '/d /c ping -n 91 127.0.0.1 >nul' -NoNewWindow -PassThru
Write-Output "GRANDCHILD_PID=$($p.Id)"
exit 0
"#;
        let started = Instant::now();
        let (exit, chunks, _, child_pid) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v5-descendant-pipe",
                interpreter: Interpreter::Powershell,
                body: desc_body,
                env: BTreeMap::new(),
                stdin: None,
                timeout_s: 45,
                output_cap_bytes: 65_536,
            },
        )?;
        let elapsed = started.elapsed();
        let stdout = collect_stdout_utf8(&chunks);
        let gpid = parse_tagged_pid(&stdout, "GRANDCHILD_PID=")
            .ok_or_else(|| format!("v5-descendant-pipe missing GRANDCHILD_PID in: {stdout}"))?;
        if exit != ProcessExit::Exited(0) || elapsed > Duration::from_secs(40) {
            return Err(format!("v5-descendant-pipe failed: exit={exit:?} elapsed={elapsed:?}"));
        }
        if super::inspect::is_pid_alive(child_pid) || super::inspect::is_pid_alive(gpid) {
            return Err(format!("v5-descendant-pipe process survived: child={child_pid} grandchild={gpid}"));
        }
        checks_passed += 1;
    }

    // 6. Timeout process-tree kill on `GetTickCount64` (`PR-146`, `TM-16`).
    {
        let timeout_body = r#"
$p = Start-Process -FilePath "$env:ComSpec" -ArgumentList '/d /c ping -n 60 127.0.0.1 >nul' -NoNewWindow -PassThru
Write-Output "TIMEOUT_GPID=$($p.Id)"
[Console]::Out.Flush()
Start-Sleep -Seconds 60
"#;
        let started = Instant::now();
        let (exit, chunks, _, child_pid) = run_script_to_completion(
            &mut runner,
            &storage,
            VerifyJobInput {
                label: "v6-timeout-tree",
                interpreter: Interpreter::Powershell,
                body: timeout_body,
                env: BTreeMap::new(),
                stdin: None,
                timeout_s: 3,
                output_cap_bytes: 65_536,
            },
        )?;
        let elapsed = started.elapsed();
        let stdout = collect_stdout_utf8(&chunks);
        let gpid = parse_tagged_pid(&stdout, "TIMEOUT_GPID=");
        if exit != ProcessExit::TimedOut || elapsed > Duration::from_secs(20) {
            return Err(format!("v6-timeout-tree failed: exit={exit:?} elapsed={elapsed:?}"));
        }
        if super::inspect::is_pid_alive(child_pid) || gpid.is_some_and(super::inspect::is_pid_alive) {
            return Err(format!("v6-timeout-tree process survived: child={child_pid} grandchild={gpid:?}"));
        }
        checks_passed += 1;
    }

    // 7. Explicit stop (`kill_tree`) + zero leaked inherited handles (`PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, `TM-16`).
    {
        let canary_path = state_dir.join("canary-no-inherit.lock");
        let canary_wide = path_to_wide_null(&canary_path).map_err(|e| e.to_owned())?;
        // Open canary handle with NO sharing and explicitly mark it INHERITABLE in the parent!
        // If `CreateProcessW` failed to restrict inheritance via `PROC_THREAD_ATTRIBUTE_HANDLE_LIST`, the child
        // would inherit this handle and keep `canary-no-inherit.lock` locked after parent drops its handle!
        let canary_raw = unsafe {
            CreateFileW(
                canary_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                CREATE_ALWAYS,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let canary_handle =
            OwnedHandle::new(canary_raw).ok_or_else(|| "failed to create canary lock file".to_owned())?;
        // SAFETY: deliberately mark canary handle inheritable to prove PROC_THREAD_ATTRIBUTE_HANDLE_LIST blocks it.
        if unsafe { SetHandleInformation(canary_handle.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return Err("SetHandleInformation on canary failed".to_owned());
        }

        let rel_dir = "jobs/v7-kill-and-handles";
        let rel_script = "jobs/v7-kill-and-handles/script";
        storage.ensure_dir(rel_dir).map_err(|e| format!("ensure_dir: {e}"))?;
        let kill_body = r#"
$p = Start-Process -FilePath "$env:ComSpec" -ArgumentList '/d /c ping -n 60 127.0.0.1 >nul' -NoNewWindow -PassThru
Write-Output "STOP_GPID=$($p.Id)"
[Console]::Out.Flush()
Start-Sleep -Seconds 60
"#;
        ownrmm_agent_core::store::write_atomic(
            &storage,
            rel_script,
            kill_body.as_bytes(),
            &ownrmm_agent_core::clock::OsRandom,
        )
        .map_err(|e| format!("write_atomic: {e}"))?;

        let spec = ProcessSpec {
            job_id: ownrmm_proto::encoding::Id::from_bytes([7u8; 16]),
            interpreter: Interpreter::Powershell,
            script_rel_path: rel_script.to_owned(),
            body: kill_body.to_owned(),
            args: Vec::new(),
            env: BTreeMap::new(),
            stdin: None,
            timeout_s: 45,
            output_cap_bytes: 65_536,
        };
        let h = runner.spawn(spec).map_err(|e| format!("v7 spawn failed: {e}"))?;
        let child_pid = runner.child_pid(h).unwrap_or(0);

        // Drop parent's canary handle while child is STILL RUNNING and immediately try exclusive open + delete!
        drop(canary_handle);
        let exclusive_raw = unsafe {
            CreateFileW(
                canary_wide.as_ptr(),
                GENERIC_READ | GENERIC_WRITE,
                0,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        let Some(exclusive_h) = OwnedHandle::new(exclusive_raw) else {
            let _ = runner.kill_tree(h);
            return Err(format!(
                "HANDLE LEAK DETECTED: child inherited canary handle (CreateFileW exclusive failed with Win32 error {})",
                unsafe { GetLastError() }
            ));
        };
        drop(exclusive_h);
        if unsafe { DeleteFileW(canary_wide.as_ptr()) } == 0 {
            let _ = runner.kill_tree(h);
            return Err(format!("HANDLE LEAK DETECTED: DeleteFileW on canary failed with Win32 error {}", unsafe {
                GetLastError()
            }));
        }

        // Wait until grandchild PID is printed, then explicitly kill_tree!
        let wait_deadline = Instant::now() + Duration::from_secs(35);
        let mut collected = Vec::new();
        let mut stop_gpid = None;
        while Instant::now() < wait_deadline {
            if let Ok(c) = runner.drain_output(h) {
                collected.extend(c);
            }
            let text = collect_stdout_utf8(&collected);
            if let Some(id) = parse_tagged_pid(&text, "STOP_GPID=") {
                stop_gpid = Some(id);
                break;
            }
            thread::sleep(Duration::from_millis(25));
        }
        runner.kill_tree(h).map_err(|e| format!("v7 kill_tree failed: {e}"))?;
        let _ = runner.drain_output(h);
        let Some(stop_gpid) = stop_gpid else {
            return Err(format!(
                "v7 kill_tree missing STOP_GPID before kill (stdout={:?}, stderr={:?})",
                collect_stdout_utf8(&collected),
                collect_stderr_utf8(&collected)
            ));
        };
        if super::inspect::is_pid_alive(child_pid) || super::inspect::is_pid_alive(stop_gpid) {
            return Err(format!("v7 kill_tree process survived: child={child_pid} grandchild={stop_gpid}"));
        }
        let _ = storage.remove_file(rel_script);
        let _ = storage.remove_dir(rel_dir);
        checks_passed += 1;
    }

    // 8. Zero listening ports (`TM-9`) and handle count stability.
    let ports = super::inspect::process_listening_ports(super::inspect::current_pid())
        .map_err(|e| format!("listening ports check: {e}"))?;
    if !ports.is_empty() {
        return Err(format!("unexpected listening ports after verify-scripts: {ports:?}"));
    }
    let handles_after = super::inspect::current_process_handle_count().map_err(|e| format!("handle count: {e}"))?;
    checks_passed += 1;

    Ok(ScriptVerifyReport {
        running_as_system,
        session_id,
        powershell_path: ps_path.to_string_lossy().into_owned(),
        cmd_path: cmd_path.to_string_lossy().into_owned(),
        checks_passed,
        handles_before,
        handles_after,
    })
}

fn parse_tagged_pid(text: &str, prefix: &str) -> Option<u32> {
    for line in text.lines() {
        if let Some(rest) = line.trim().strip_prefix(prefix)
            && let Ok(pid) = rest.trim().parse::<u32>()
            && pid > 0
        {
            return Some(pid);
        }
    }
    None
}

fn std_base64_encode(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 { u32::from(chunk[1]) } else { 0 };
        let b2 = if chunk.len() > 2 { u32::from(chunk[2]) } else { 0 };
        let n = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((n >> 18) & 0x3f) as usize] as char);
        out.push(TABLE[((n >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(TABLE[((n >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(TABLE[(n & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}
