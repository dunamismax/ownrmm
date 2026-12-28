//! Interactive terminals through ConPTY (`docs/spec/terminal.md`, `RT-29` to `RT-36`, `RT-52`, `RT-64`; `P4.3b2`, `Q-205`).
//!
//! On Windows 10 and Windows Server 2019, `ClosePseudoConsole` leaves one handle to the ended `conhost.exe` inside the
//! calling process until that process exits (`Q-205`). Rather than closing unidentified handles or branching by Windows
//! version (`D-9`), every terminal runs `CreatePseudoConsole`, `ResizePseudoConsole`, `CreateProcessW` for the shell, and
//! `ClosePseudoConsole` inside a short-lived `ownrmm-agent.exe terminal-host` helper process (`RT-64`). All terminal I/O
//! pipes connect directly between the agent service and `conhost.exe`; when the helper exits at the end of teardown, Windows
//! destroys its handle table and the agent's handle count returns to exact baseline.
//!
//! Three Job Objects hold the terminal (`JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE`, no breakaway or UI limits): `helper_job`
//! encloses the helper and all nested jobs (`host_job` with the 128 MiB memory cap on `conhost.exe`, and `shell_job` on the
//! shell tree). The helper never receives a handle to `helper_job`, so a killed agent leaves nothing behind. The threads,
//! buffers and teardown order live in [`ownrmm_agent_core::terminal`].

#![expect(unsafe_code, reason = "ConPTY, Job Objects and CreateProcessW live under crates/ownrmm-agent/src/os/")]

use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ffi::c_void;
use std::fs;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{MonotonicClock as _, OsRandom, RandomSource as _};
use ownrmm_agent_core::terminal::{NotStarted, Pty, PtyExit, PtyHost};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::terminal::{TerminalShell, TerminalSize};
use windows_sys::Win32::Foundation::{
    DUPLICATE_SAME_ACCESS, DuplicateHandle, HANDLE, HANDLE_FLAG_INHERIT, INVALID_HANDLE_VALUE, SetHandleInformation,
    WAIT_OBJECT_0, WAIT_TIMEOUT,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_TYPE_PIPE, GetFileType, READ_CONTROL, ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{
    COORD, ClosePseudoConsole, CreatePseudoConsole, GetStdHandle, HPCON, ResizePseudoConsole, STD_INPUT_HANDLE,
    SetStdHandle,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, IsProcessInJob, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOB_OBJECT_LIMIT_PROCESS_MEMORY, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
    JobObjectBasicAccountingInformation, JobObjectExtendedLimitInformation, QueryInformationJobObject,
    SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::{CreatePipe, PeekNamedPipe};
use windows_sys::Win32::System::Threading::{
    CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, GetCurrentProcessId, GetExitCodeProcess, INFINITE,
    InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST, OpenProcess, PROC_THREAD_ATTRIBUTE_HANDLE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SET_QUOTA, PROCESS_SYNCHRONIZE, PROCESS_TERMINATE, ResumeThread,
    STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess, UpdateProcThreadAttribute, WaitForMultipleObjects,
    WaitForSingleObject,
};

use super::acl::{
    AclPolicy, SDDL_STATE_DIR, ensure_protected_dir, handle_is_directory, handle_is_reparse_point,
    is_current_process_local_system, open_no_follow, verify_path_custody,
};
use super::deleting;
use super::driver::WindowsMonotonicClock;
use super::handle::{OwnedHandle, path_to_wide_null, secure_zero_u16, to_wide_null};
use super::process::{SPAWN_LOCK, base_environment, resolve_trusted_interpreter, windows_system_directory};
use crate::os::process_env::{build_unicode_environment_block, format_terminal_command_line, terminal_environment};
use crate::os::terminal_ipc::{
    BatchAction, HOST_COMMAND_BYTES, HostCommand, REQ_PIPE_BUFFER_BYTES, START_HEADER_BYTES, START_REPLY_BYTES,
    StartReply, StartRequest, coalesce_commands, format_helper_command_line, validate_received_handles,
};

/// The folder under the agent's state that holds one folder for each terminal (`RT-32`).
const FOLDER: &str = "terminals";
/// Most memory of one console host. It keeps all input that the shell does not read, without a limit of its own (`RT-52`).
const HOST_MEMORY_BYTES: usize = 128 * 1024 * 1024;
/// The program that Windows starts for a pseudoconsole.
const HOST_NAME: &str = "conhost.exe";
/// How often, and with what pause, the folder of a terminal is tried to be deleted. A virus scanner may look at it.
const DELETE_TRIES: u32 = 20;
const DELETE_PAUSE: Duration = Duration::from_millis(50);
/// Maximum time the parent waits for a failed startup's helper process and job to finish exiting (`RT-64`, item 4).
const STARTUP_CLEANUP_WAIT: Duration = Duration::from_secs(5);
/// Maximum number of `PeekNamedPipe` drain iterations per command batch in the helper (`64 * 64 = 4096` frames).
const MAX_DRAIN_ROUNDS: usize = 64;
/// Exit code Windows' `conhost.exe` delivers to attached console shells when its `HPCON` closes (`STATUS_CONTROL_C_EXIT`).
const STATUS_CONTROL_C_EXIT: u32 = 0xC000_013A;
/// Poll slice used when confirming whether the helper is also exiting after the shell exits (`RT-64`, item 4).
const HELPER_EXIT_CHECK_SLICE: Duration = Duration::from_millis(50);
/// Maximum grace wait when the shell exited with `STATUS_CONTROL_C_EXIT`: if the helper was killed externally, its
/// `HPCON` closes during kernel teardown and `conhost.exe` can terminate the shell moments before the helper's own
/// process object becomes signaled.
const HELPER_EXIT_CHECK_CTRL_C: Duration = Duration::from_millis(1_000);

/// How [`ConPtyHost`] invokes the `terminal-host` helper (`RT-64`, item 5).
#[derive(Debug, Clone)]
enum HelperInvocation {
    /// Production service mode: `current_exe()` with `["terminal-host"]`.
    Production,
    /// Unit-test mode (`cargo test`): `current_exe()` is `libtest`, so invoke the ignored trampoline test.
    #[cfg(test)]
    TestTrampoline,
    /// Explicit binary path (for testing the real `ownrmm-agent.exe terminal-host` entry point).
    #[cfg(test)]
    Binary(PathBuf),
}

/// Windows' pseudo-terminals.
#[derive(Debug)]
pub struct ConPtyHost {
    /// The agent's state folder.
    root: PathBuf,
    /// Whether every folder above (and the helper binary) has to be writable by administrators only. A test's folder is under `%TEMP%`.
    is_strict: bool,
    invocation: HelperInvocation,
}

impl ConPtyHost {
    /// For the service, with its state folder.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf(), is_strict: true, invocation: HelperInvocation::Production }
    }

    /// Deletes what a process that was killed has left behind (`RT-32`, `RT-36`). Only the service calls it, before it opens
    /// a terminal: another process of the agent would delete the folders of terminals that are open. It lists them here and
    /// now, and deletes them on a thread, because an operator can have left any amount of files there.
    pub fn clear_leftovers(root: &Path) -> Option<thread::JoinHandle<()>> {
        let all = root.join(FOLDER);
        if !is_folder(&all) {
            // Nothing, or something that we did not make. A link is taken away, and what it names is left alone.
            let _ = deleting::remove(&all);
            return None;
        }
        let left: Vec<PathBuf> = fs::read_dir(&all).ok()?.flatten().map(|entry| entry.path()).collect();
        let work = move || left.iter().for_each(|path| delete_tree(path));
        thread::Builder::new().name("ownrmm-pty-old".to_owned()).spawn(work).ok()
    }

    fn make_folder(&self) -> Option<Folder> {
        let mut random = [0; 8];
        OsRandom.fill_bytes(&mut random).ok()?;
        let name: String = random.iter().map(|byte| format!("{byte:02x}")).collect();
        let all = self.root.join(FOLDER);
        ensure_protected_dir(&all, SDDL_STATE_DIR, AclPolicy::ProtectedState, self.is_strict).ok()?;
        let folder = Folder { path: all.join(name), is_done: AtomicBool::new(false) };
        ensure_protected_dir(&folder.path, SDDL_STATE_DIR, AclPolicy::ProtectedState, self.is_strict).ok()?;
        Some(folder)
    }

    fn helper_command(&self) -> Option<(PathBuf, String)> {
        let (exe, args): (PathBuf, &[&str]) = match &self.invocation {
            HelperInvocation::Production => (std::env::current_exe().ok()?, &["terminal-host"]),
            #[cfg(test)]
            HelperInvocation::TestTrampoline => (
                std::env::current_exe().ok()?,
                &[
                    "--ignored",
                    "--exact",
                    "os::windows::terminal::tests::rt_64_terminal_host_trampoline",
                    "--test-threads=1",
                ],
            ),
            #[cfg(test)]
            HelperInvocation::Binary(path) => (path.clone(), &["terminal-host"]),
        };
        if self.is_strict {
            verify_path_custody(&exe, AclPolicy::ProgramBinary, true).ok()?;
        }
        let line = format_helper_command_line(exe.to_str()?, args).ok()?;
        Some((exe, line))
    }

    fn start_shell(&self, shell: TerminalShell, size: TerminalSize) -> Option<ConPty> {
        // Pre-validate interpreter, system directory, folder, and command line before spawning any helper (`RT-29`).
        let interpreter = match shell {
            TerminalShell::Powershell => Interpreter::Powershell,
            TerminalShell::Cmd => Interpreter::Cmd,
        };
        let program = resolve_trusted_interpreter(interpreter).ok()?;
        let system = windows_system_directory().ok()?;
        let folder = self.make_folder()?;
        let folder_text = folder.path.to_str()?;
        let _ = format_terminal_command_line(program.to_str()?, shell, folder_text).ok()?;

        let (helper_exe, helper_line) = self.helper_command()?;
        let is_system = is_current_process_local_system().unwrap_or(false);
        let profile = if is_system { format!(r"{system}\config\systemprofile") } else { folder_text.to_owned() };
        let helper_env = base_environment(&system, folder_text, &profile).ok()?;
        let mut helper_env_block = build_unicode_environment_block(&helper_env, &BTreeMap::new()).ok()?;

        let helper_job = make_job(None)?;
        let shell_job = make_job(None)?;
        let host_job = make_job(Some(HOST_MEMORY_BYTES))?;

        let (their_input, input) = pipe(0)?;
        let (output, their_output) = pipe(0)?;
        let (helper_req_read, req_write) = pipe(REQ_PIPE_BUFFER_BYTES)?;
        let (resp_read, helper_resp_write) = pipe(0)?;

        // Spawn helper suspended inside `helper_job`, inheriting ONLY `helper_req_read` via `SPAWN_LOCK` (`RT-64`, item 2).
        let spawned = spawn_helper_suspended(
            &helper_exe,
            &helper_line,
            &system,
            &mut helper_env_block,
            &helper_job,
            helper_req_read,
        );
        secure_zero_u16(&mut helper_env_block);
        let (helper_process, helper_thread) = spawned?;

        // Any failure from here forward terminates all three jobs and waits for the helper and job to empty (`RT-64`, item 4).
        let guard = StartupGuard::new(helper_process, helper_job, shell_job, host_job);

        let dup = |src: &OwnedHandle| duplicate_to_child(src.raw(), guard.helper_raw());
        let dup_resp_write = dup(&helper_resp_write)?;
        let dup_their_input = dup(&their_input)?;
        let dup_their_output = dup(&their_output)?;
        let dup_shell_job = dup(guard.shell_job_ref())?;
        let dup_host_job = dup(guard.host_job_ref())?;

        // Close our copies of the child's pipe ends BEFORE resuming so EOF signals immediately if helper dies (`RT-64`, item 3).
        drop(helper_resp_write);
        drop(their_input);
        drop(their_output);

        // Resume helper BEFORE writing `Start` so startup cannot deadlock on the pipe buffer (`RT-64`, item 3).
        // SAFETY: `helper_thread` is the suspended primary thread of the newly spawned helper.
        let resumed = unsafe { ResumeThread(helper_thread.raw()) };
        drop(helper_thread);
        if resumed == u32::MAX {
            return None;
        }

        let start_req = StartRequest {
            shell,
            size,
            resp_write: dup_resp_write,
            their_input: dup_their_input,
            their_output: dup_their_output,
            shell_job: dup_shell_job,
            host_job: dup_host_job,
            folder: folder_text.to_owned(),
        };
        let encoded_start = start_req.encode()?;
        if !write_all_handle(req_write.raw(), &encoded_start) {
            drop(req_write);
            drop(resp_read);
            drop(output);
            drop(input);
            return None;
        }

        let mut reply_buf = [0u8; START_REPLY_BYTES];
        let got_reply = read_exact_handle(resp_read.raw(), &mut reply_buf);
        // Close the one-shot startup response pipe immediately (`RT-64`, item 3).
        drop(resp_read);
        if !got_reply {
            drop(req_write);
            drop(output);
            drop(input);
            return None;
        }

        let StartReply::Started { shell_pid } = StartReply::decode(&reply_buf)? else {
            drop(req_write);
            drop(output);
            drop(input);
            return None;
        };

        // Open the shell and prove it belongs to our `shell_job` while the helper still holds its handle (`RT-64`, item 3).
        // SAFETY: takes no pointers; handle cannot be inherited.
        let shell_process = OwnedHandle::new(unsafe {
            OpenProcess(PROCESS_SYNCHRONIZE | PROCESS_QUERY_LIMITED_INFORMATION, 0, shell_pid)
        });
        let Some(shell_process) = shell_process else {
            drop(req_write);
            drop(output);
            drop(input);
            return None;
        };
        let mut in_job: i32 = 0;
        // SAFETY: both handles are open, and `in_job` is a valid out-pointer.
        let checked = unsafe { IsProcessInJob(shell_process.raw(), guard.shell_job_ref().raw(), &mut in_job) };
        if checked == 0 || in_job == 0 {
            drop(shell_process);
            drop(req_write);
            drop(output);
            drop(input);
            return None;
        }

        let (helper, helper_job, shell_job, host_job) = guard.disarm()?;
        Some(ConPty {
            shell_job,
            output,
            control: Mutex::new(Some(req_write)),
            helper,
            host_job,
            helper_job,
            input,
            process: shell_process,
            ending: AtomicBool::new(false),
            folder,
        })
    }
}

impl PtyHost for ConPtyHost {
    type Pty = ConPty;

    fn start(&self, shell: TerminalShell, size: TerminalSize) -> Result<ConPty, NotStarted> {
        self.start_shell(shell, size).ok_or(NotStarted)
    }

    fn now_ms(&self) -> u64 {
        WindowsMonotonicClock.now_ms()
    }

    fn awake_ms(&self) -> u64 {
        super::update::awake_ms().unwrap_or_else(|| self.now_ms())
    }
}

/// Spawns the helper process suspended inside `helper_job`, moving `req_read` into `SPAWN_LOCK` so it is marked
/// inheritable and unconditionally closed before `SPAWN_LOCK` is released on every path (`RT-64`, item 2).
fn spawn_helper_suspended(
    exe: &Path,
    command_line: &str,
    system_dir: &str,
    env_block: &mut [u16],
    helper_job: &OwnedHandle,
    req_read: OwnedHandle,
) -> Option<(OwnedHandle, OwnedHandle)> {
    let path = path_to_wide_null(exe).ok()?;
    let mut line = to_wide_null(command_line).ok()?;
    let directory = to_wide_null(system_dir).ok()?;

    let _spawn_guard = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    // `req_read` is owned inside this scope and dropped explicitly before `_spawn_guard` drops.
    let result = (|| {
        // SAFETY: `req_read` is a freshly created pipe handle owned exclusively by this scope.
        if unsafe { SetHandleInformation(req_read.raw(), HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
            return None;
        }
        let mut attributes = Attributes::new(2)?;
        let inherit_handles: [HANDLE; 1] = [req_read.raw()];
        // SAFETY: `inherit_handles` stays live until after `CreateProcessW` returns.
        unsafe {
            attributes.set(PROC_THREAD_ATTRIBUTE_HANDLE_LIST, inherit_handles.as_ptr().cast(), size_of::<HANDLE>())
        }?;
        let jobs: [HANDLE; 1] = [helper_job.raw()];
        // SAFETY: `jobs` stays live until after `CreateProcessW` returns.
        unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs.as_ptr().cast(), size_of::<HANDLE>()) }?;

        // SAFETY: plain structures for which zeros are valid.
        let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) =
            unsafe { (mem::zeroed(), mem::zeroed()) };
        startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).ok()?;
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.StartupInfo.hStdInput = req_read.raw();
        startup.StartupInfo.hStdOutput = ptr::null_mut();
        startup.StartupInfo.hStdError = ptr::null_mut();
        startup.lpAttributeList = attributes.raw();

        let flags = CREATE_SUSPENDED | DETACHED_PROCESS | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT;
        // SAFETY: every pointer is valid for the call, strings and env block are NUL-terminated, `line` is mutable,
        // and `PROC_THREAD_ATTRIBUTE_HANDLE_LIST` restricts inheritance strictly to `req_read`.
        let ok = unsafe {
            CreateProcessW(
                path.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                flags,
                env_block.as_ptr().cast(),
                directory.as_ptr(),
                &startup.StartupInfo,
                &mut started,
            )
        };
        drop(attributes);
        let (process, thread) = (OwnedHandle::new(started.hProcess), OwnedHandle::new(started.hThread));
        if ok == 0 {
            return None;
        }
        match (process, thread) {
            (Some(process), Some(thread)) => Some((process, thread)),
            (Some(process), None) => {
                // SAFETY: `process` is our suspended child; terminate if thread handle was unexpectedly null.
                unsafe {
                    let _ = TerminateProcess(process.raw(), 1);
                }
                None
            }
            _ => None,
        }
    })();
    drop(req_read);
    result
}

/// Unified RAII cleanup guard covering every parent-side failure branch after `CreateProcessW(helper)` (`RT-64`, item 4).
struct StartupGuard {
    handles: Option<(OwnedHandle, OwnedHandle, OwnedHandle, OwnedHandle)>,
}

impl StartupGuard {
    fn new(helper: OwnedHandle, helper_job: OwnedHandle, shell_job: OwnedHandle, host_job: OwnedHandle) -> Self {
        Self { handles: Some((helper, helper_job, shell_job, host_job)) }
    }

    fn helper_raw(&self) -> HANDLE {
        self.handles.as_ref().map_or(ptr::null_mut(), |(helper, _, _, _)| helper.raw())
    }

    fn shell_job_ref(&self) -> &OwnedHandle {
        // Only called before `disarm()`; `disarm()` consumes `self`.
        match self.handles.as_ref() {
            Some((_, _, shell_job, _)) => shell_job,
            None => unreachable!("StartupGuard accessed after disarm"),
        }
    }

    fn host_job_ref(&self) -> &OwnedHandle {
        match self.handles.as_ref() {
            Some((_, _, _, host_job)) => host_job,
            None => unreachable!("StartupGuard accessed after disarm"),
        }
    }

    fn disarm(mut self) -> Option<(OwnedHandle, OwnedHandle, OwnedHandle, OwnedHandle)> {
        self.handles.take()
    }
}

impl Drop for StartupGuard {
    fn drop(&mut self) {
        let Some((helper, helper_job, shell_job, host_job)) = self.handles.take() else {
            return;
        };
        terminate(&shell_job);
        terminate(&host_job);
        terminate(&helper_job);
        let deadline = Instant::now() + STARTUP_CLEANUP_WAIT;
        let wait_ms = u32::try_from(STARTUP_CLEANUP_WAIT.as_millis()).unwrap_or(5_000);
        // SAFETY: `helper` is a valid process handle owned here.
        let _ = unsafe { WaitForSingleObject(helper.raw(), wait_ms) };
        while !is_empty(&helper_job) && Instant::now() < deadline {
            thread::sleep(Duration::from_millis(5));
        }
        drop(shell_job);
        drop(host_job);
        drop(helper_job);
        drop(helper);
    }
}

/// Duplicates `source` into `target_process` non-inheritably with the same access rights (`RT-64`, item 2).
fn duplicate_to_child(source: HANDLE, target_process: HANDLE) -> Option<u64> {
    let mut duplicated: HANDLE = ptr::null_mut();
    // SAFETY: `source` is an open handle of this process, `target_process` is open with `PROCESS_DUP_HANDLE`
    // (full access from `CreateProcessW`), and `bInheritHandle = 0` keeps the duplicated handle non-inheritable.
    let ok = unsafe {
        DuplicateHandle(GetCurrentProcess(), source, target_process, &mut duplicated, 0, 0, DUPLICATE_SAME_ACCESS)
    };
    (ok != 0 && !duplicated.is_null()).then(|| duplicated.addr() as u64)
}

/// Entry point for the short-lived `ownrmm-agent.exe terminal-host` helper process (`RT-64`).
///
/// Returns `true` on clean teardown and `false` on any argument, handle, validation, or startup failure.
#[must_use]
pub fn run_host(args: &[String]) -> bool {
    if !args.is_empty() {
        return false;
    }
    let Some(req_read) = take_control_stdin_pipe() else {
        return false;
    };
    let Some(req) = read_start_request(&req_read) else {
        return false;
    };
    let received_raw = [req.resp_write, req.their_input, req.their_output, req.shell_job, req.host_job];
    if !validate_received_handles(req_read.raw().addr() as u64, received_raw) {
        return false;
    }

    let raw_to_handle = |value: u64| -> Option<OwnedHandle> {
        let addr = usize::try_from(value).ok()?;
        OwnedHandle::new(ptr::with_exposed_provenance_mut(addr))
    };
    let (Some(resp_write), Some(their_input), Some(their_output), Some(shell_job), Some(host_job)) = (
        raw_to_handle(req.resp_write),
        raw_to_handle(req.their_input),
        raw_to_handle(req.their_output),
        raw_to_handle(req.shell_job),
        raw_to_handle(req.host_job),
    ) else {
        return false;
    };

    if !is_pipe_handle(resp_write.raw()) || !is_pipe_handle(their_input.raw()) || !is_pipe_handle(their_output.raw()) {
        return false;
    }

    let started = helper_start_shell(&req, their_input, their_output, shell_job, host_job);
    let Some((hpcon, shell_process, shell_pid)) = started else {
        let _ = write_all_handle(resp_write.raw(), &StartReply::Failed.encode());
        drop(resp_write);
        return false;
    };

    let sent_reply = write_all_handle(resp_write.raw(), &StartReply::Started { shell_pid }.encode());
    // Immediately close the one-shot startup response pipe (`RT-64`, item 3).
    drop(resp_write);
    if !sent_reply {
        drop(shell_process);
        return false;
    }

    // Command loop: coalesce queued resizes and exit immediately on `Close`, EOF, or malformed frames (`RT-64`, item 3).
    loop {
        match read_command_batch(&req_read) {
            Some(BatchAction::Resize(size)) => {
                // SAFETY: `hpcon` is open and owned exclusively by this single-threaded helper.
                unsafe { ResizePseudoConsole(hpcon, coord(size)) };
            }
            Some(BatchAction::None) => {}
            Some(BatchAction::Close) | None => break,
        }
    }

    // Close our shell process handle before `ClosePseudoConsole`, then close the pseudoconsole and exit so Windows
    // destroys this helper's handle table (including the `conhost.exe` handle leaked by Win10/Server 2019, `RT-64`).
    drop(shell_process);
    // SAFETY: `hpcon` is open and closed exactly once here.
    unsafe { ClosePseudoConsole(hpcon) };
    drop(req_read);
    true
}

/// Validates and claims `STD_INPUT_HANDLE` as the helper's non-inheritable control pipe (`RT-64`, item 3).
fn take_control_stdin_pipe() -> Option<OwnedHandle> {
    // SAFETY: reads this process's standard input handle.
    let raw = unsafe { GetStdHandle(STD_INPUT_HANDLE) };
    if raw.is_null() || raw == INVALID_HANDLE_VALUE || !is_pipe_handle(raw) {
        return None;
    }
    // Strip `HANDLE_FLAG_INHERIT` before doing anything else so neither `conhost.exe` nor the shell can inherit it.
    // SAFETY: `raw` is a valid pipe handle of this process.
    if unsafe { SetHandleInformation(raw, HANDLE_FLAG_INHERIT, 0) } == 0 {
        return None;
    }
    // Clear `STD_INPUT_HANDLE` so nothing else in the helper can touch it.
    // SAFETY: null clears the standard input slot.
    let _ = unsafe { SetStdHandle(STD_INPUT_HANDLE, ptr::null_mut()) };
    OwnedHandle::new(raw)
}

fn is_pipe_handle(raw: HANDLE) -> bool {
    // SAFETY: `GetFileType` safely returns `FILE_TYPE_UNKNOWN` for non-file/invalid handles.
    unsafe { GetFileType(raw) == FILE_TYPE_PIPE }
}

fn read_start_request(req_read: &OwnedHandle) -> Option<StartRequest> {
    let mut header_bytes = [0u8; START_HEADER_BYTES];
    if !read_exact_handle(req_read.raw(), &mut header_bytes) {
        return None;
    }
    let (header, folder_len) = StartRequest::decode_header(&header_bytes)?;
    let mut folder_bytes = vec![0u8; folder_len];
    if !read_exact_handle(req_read.raw(), &mut folder_bytes) {
        return None;
    }
    StartRequest::from_parts(header, &folder_bytes)
}

/// Starts the pseudoconsole, assigns its `conhost.exe` to `host_job`, and spawns the shell in `shell_job` (`RT-64`, item 2).
///
/// Never calls `ClosePseudoConsole` on error (nobody is draining `output` during startup); the parent's [`StartupGuard`]
/// kills `helper_job`, `host_job`, and `shell_job` immediately when startup fails (`RT-64`, item 4).
fn helper_start_shell(
    req: &StartRequest,
    their_input: OwnedHandle,
    their_output: OwnedHandle,
    shell_job: OwnedHandle,
    host_job: OwnedHandle,
) -> Option<(HPCON, OwnedHandle, u32)> {
    let folder_path = Path::new(&req.folder);
    let folder_handle = open_no_follow(folder_path, READ_CONTROL).ok()?;
    if handle_is_reparse_point(folder_handle.raw()).unwrap_or(true)
        || !handle_is_directory(folder_handle.raw()).unwrap_or(false)
    {
        return None;
    }
    drop(folder_handle);

    let interpreter = match req.shell {
        TerminalShell::Powershell => Interpreter::Powershell,
        TerminalShell::Cmd => Interpreter::Cmd,
    };
    let program = resolve_trusted_interpreter(interpreter).ok()?;
    let system = windows_system_directory().ok()?;
    let line = format_terminal_command_line(program.to_str()?, req.shell, &req.folder).ok()?;
    let is_system = is_current_process_local_system().unwrap_or(false);
    let profile = if is_system { format!(r"{system}\config\systemprofile") } else { req.folder.clone() };
    let environment = terminal_environment(base_environment(&system, &req.folder, &profile).ok()?, &req.folder);
    let mut block = build_unicode_environment_block(&environment, &BTreeMap::new()).ok()?;
    let (path, mut line_w) = (path_to_wide_null(&program).ok()?, to_wide_null(&line).ok()?);
    let directory = to_wide_null(&system).ok()?;

    let before = direct_hosts()?;
    let mut hpcon: HPCON = 0;
    // SAFETY: both pipe handles are open and `hpcon` is a valid out-pointer.
    let result = unsafe { CreatePseudoConsole(coord(req.size), their_input.raw(), their_output.raw(), 0, &mut hpcon) };
    if result != 0 {
        secure_zero_u16(&mut block);
        return None;
    }

    // Put this helper's newly created `conhost.exe` child into `host_job` (`RT-52`, item 2).
    if hold_host(&host_job, &before).is_none() {
        secure_zero_u16(&mut block);
        return None;
    }
    // Helper drops `host_job` immediately; parent retains ownership (`RT-64`, item 2).
    drop(host_job);

    let mut attributes = Attributes::new(2)?;
    // SAFETY: `hpcon` lives past `CreateProcessW`.
    unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, hpcon as *const c_void, size_of::<HPCON>()) }?;
    let jobs: [HANDLE; 1] = [shell_job.raw()];
    // SAFETY: `jobs` lives until after `CreateProcessW`.
    unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs.as_ptr().cast(), size_of::<HANDLE>()) }?;

    // SAFETY: plain structures for which zeros are valid.
    let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) = unsafe { (mem::zeroed(), mem::zeroed()) };
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).ok()?;
    // Named as none so the shell never writes past the pseudoconsole (`RT-31`).
    startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    startup.lpAttributeList = attributes.raw();
    // SAFETY: every pointer is valid for the call, strings and block are NUL-terminated, `line_w` is mutable,
    // and no handle is inherited (`bInheritHandles = 0`).
    let ok = unsafe {
        CreateProcessW(
            path.as_ptr(),
            line_w.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
            block.as_ptr().cast(),
            directory.as_ptr(),
            &startup.StartupInfo,
            &mut started,
        )
    };
    secure_zero_u16(&mut block);
    drop(attributes);
    // Close our copies of the pseudoconsole pipe ends, `shell_job`, and the shell's thread handle (`RT-64`, item 2).
    drop(their_input);
    drop(their_output);
    drop(shell_job);
    let (process, thread) = (OwnedHandle::new(started.hProcess), OwnedHandle::new(started.hThread));
    drop(thread);
    let process = process.filter(|_| ok != 0 && started.dwProcessId != 0)?;
    Some((hpcon, process, started.dwProcessId))
}

/// Reads at least one 5-byte command frame and drains any immediately queued complete frames (`RT-64`, item 3).
fn read_command_batch(req_read: &OwnedHandle) -> Option<BatchAction> {
    let mut first = [0u8; HOST_COMMAND_BYTES];
    if !read_exact_handle(req_read.raw(), &mut first) {
        return None;
    }
    let mut action = coalesce_commands(&first);
    if action == BatchAction::Close {
        return Some(BatchAction::Close);
    }
    let mut buf = [0u8; HOST_COMMAND_BYTES * 64];
    for _ in 0..MAX_DRAIN_ROUNDS {
        let mut avail: u32 = 0;
        // SAFETY: `req_read` is an open pipe handle and `avail` is a valid out-pointer.
        let ok =
            unsafe { PeekNamedPipe(req_read.raw(), ptr::null_mut(), 0, ptr::null_mut(), &mut avail, ptr::null_mut()) };
        if ok == 0 {
            return Some(BatchAction::Close);
        }
        let whole = (avail as usize).min(buf.len()) / HOST_COMMAND_BYTES * HOST_COMMAND_BYTES;
        if whole == 0 {
            break;
        }
        if !read_exact_handle(req_read.raw(), &mut buf[..whole]) {
            return Some(BatchAction::Close);
        }
        match coalesce_commands(&buf[..whole]) {
            BatchAction::Close => return Some(BatchAction::Close),
            BatchAction::Resize(size) => action = BatchAction::Resize(size),
            BatchAction::None => {}
        }
    }
    Some(action)
}

fn write_all_handle(handle: HANDLE, mut bytes: &[u8]) -> bool {
    while !bytes.is_empty() {
        let most = u32::try_from(bytes.len()).unwrap_or(u32::MAX);
        let mut written = 0;
        // SAFETY: `handle` is open for writing and `bytes` has at least `most` bytes.
        let ok = unsafe { WriteFile(handle, bytes.as_ptr(), most, &mut written, ptr::null_mut()) };
        if ok == 0 || written == 0 {
            return false;
        }
        bytes = &bytes[written as usize..];
    }
    true
}

fn read_exact_handle(handle: HANDLE, mut buf: &mut [u8]) -> bool {
    while !buf.is_empty() {
        let most = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        let mut count = 0;
        // SAFETY: `handle` is open for reading and `buf` has room for `most` bytes.
        let ok = unsafe { ReadFile(handle, buf.as_mut_ptr(), most, &mut count, ptr::null_mut()) };
        if ok == 0 || count == 0 {
            return false;
        }
        buf = &mut buf[count as usize..];
    }
    true
}

/// The folder of one terminal: `TEMP`, `APPDATA` and the name for a history that is never written (`RT-32`, `RT-41`).
struct Folder {
    path: PathBuf,
    /// It was deleted as far as that is possible, and is not tried again.
    is_done: AtomicBool,
}

impl Folder {
    fn delete(&self) {
        for _ in 0..DELETE_TRIES {
            delete_tree(&self.path);
            if fs::symlink_metadata(&self.path).is_err() {
                break;
            }
            thread::sleep(DELETE_PAUSE);
        }
        self.is_done.store(true, Ordering::SeqCst);
    }
}

impl Drop for Folder {
    fn drop(&mut self) {
        // For a start that failed. A terminal that ran has done it after it closed, on that thread and not on the loop.
        if !self.is_done.load(Ordering::SeqCst) {
            delete_tree(&self.path);
        }
    }
}

/// Whether this is a folder itself, and not a link to one.
fn is_folder(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|facts| facts.file_type().is_dir())
}

/// Deletes a folder with everything in it, as far as that is possible: read-only files, long paths and links. **A link is
/// deleted itself and never followed, also when it stands in place of the folder:** whoever works in a terminal can put one
/// there, and this runs as `LocalSystem`. It keeps its own list, because a folder can lie deeper than a thread's stack.
fn delete_tree(root: &Path) {
    let Ok(root) =
        fs::canonicalize(root.parent().unwrap_or(root)).map(|parent| parent.join(root.file_name().unwrap_or_default()))
    else {
        return;
    };
    let (mut open, mut seen) = (vec![root], BTreeSet::new());
    while let Some(folder) = open.pop() {
        // The second time everything below it was looked at. And what is no folder has nothing below it.
        if !is_folder(&folder) || !seen.insert(folder.clone()) {
            let _ = deleting::remove(&folder);
            continue;
        }
        open.push(folder.clone());
        for entry in fs::read_dir(&folder).into_iter().flatten().flatten() {
            if entry.file_type().is_ok_and(|kind| kind.is_dir()) {
                open.push(entry.path());
            } else {
                let _ = deleting::remove(&entry.path());
            }
        }
    }
}

/// A job that ends with the last handle to it, and that nothing can leave.
fn make_job(memory_bytes: Option<usize>) -> Option<OwnedHandle> {
    // SAFETY: no name, no inheritance, the default access list.
    let job = OwnedHandle::new(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) })?;
    // SAFETY: a plain structure for which zeros are valid.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
    if let Some(bytes) = memory_bytes {
        limits.BasicLimitInformation.LimitFlags |= JOB_OBJECT_LIMIT_PROCESS_MEMORY;
        limits.ProcessMemoryLimit = bytes;
    }
    // SAFETY: the structure belongs to the class that is named, and has its size.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).ok()?,
        )
    };
    (ok != 0).then_some(job)
}

/// Whether nothing runs in the job any more. `false` if Windows does not say.
fn is_empty(job: &OwnedHandle) -> bool {
    // SAFETY: a plain structure for which zeros are valid.
    let mut facts: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: the structure belongs to the class that is named, and has its size.
    let ok = unsafe {
        QueryInformationJobObject(
            job.raw(),
            JobObjectBasicAccountingInformation,
            ptr::from_mut(&mut facts).cast(),
            u32::try_from(size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>()).unwrap_or(0),
            ptr::null_mut(),
        )
    };
    ok != 0 && facts.ActiveProcesses == 0
}

fn terminate(job: &OwnedHandle) {
    // SAFETY: the job is ours, and holds nothing but the processes of one terminal.
    unsafe { TerminateJobObject(job.raw(), 1) };
}

/// A pipe that no process inherits: the end to read from and the end to write to.
fn pipe(buffer_bytes: u32) -> Option<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: both out-pointers are valid. Without attributes neither handle can be inherited.
    let ok = unsafe { CreatePipe(&mut read, &mut write, ptr::null(), buffer_bytes) };
    let ends = (OwnedHandle::new(read), OwnedHandle::new(write));
    if let ((Some(read), Some(write)), true) = (ends, ok != 0) { Some((read, write)) } else { None }
}

/// The console hosts that are direct children of this process (used inside `terminal-host` and the Windows control).
fn direct_hosts() -> Option<Vec<u32>> {
    // SAFETY: takes no pointers.
    let raw = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let snapshot = OwnedHandle::new(raw).filter(|it| it.raw() != INVALID_HANDLE_VALUE)?;
    // SAFETY: takes nothing and cannot fail.
    let own = unsafe { GetCurrentProcessId() };
    // SAFETY: a plain structure for which zeros are valid.
    let mut entry: PROCESSENTRY32W = unsafe { mem::zeroed() };
    entry.dwSize = u32::try_from(size_of::<PROCESSENTRY32W>()).ok()?;
    let mut found = Vec::new();
    // SAFETY: `entry` has its size set and lives through every call.
    let mut is_there = unsafe { Process32FirstW(snapshot.raw(), &mut entry) } != 0;
    while is_there {
        let name: Vec<u16> = entry.szExeFile.iter().copied().take_while(|unit| *unit != 0).collect();
        if entry.th32ParentProcessID == own && String::from_utf16_lossy(&name).eq_ignore_ascii_case(HOST_NAME) {
            found.push(entry.th32ProcessID);
        }
        // SAFETY: as above.
        is_there = unsafe { Process32NextW(snapshot.raw(), &mut entry) } != 0;
    }
    Some(found)
}

/// Puts the single `conhost.exe` child that was not there `before` into `host_job` (`RT-52`, item 2).
fn hold_host(host_job: &OwnedHandle, before: &[u32]) -> Option<()> {
    let new = |all: Vec<u32>| all.into_iter().filter(|id| !before.contains(id)).collect::<Vec<_>>();
    let [id] = new(direct_hosts()?)[..] else { return None };
    // SAFETY: takes no pointers.
    let process = OwnedHandle::new(unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, id) })?;
    // While the handle is open nobody else can get this number. So if it is still there, it is the host.
    if new(direct_hosts()?) != [id] {
        return None;
    }
    // SAFETY: both handles are open.
    if unsafe { AssignProcessToJobObject(host_job.raw(), process.raw()) } == 0 {
        // SAFETY: the handle is open, and the process is the host of this console.
        unsafe { TerminateProcess(process.raw(), 1) };
        return None;
    }
    Some(())
}

fn coord(size: TerminalSize) -> COORD {
    let side = |cells: u16| i16::try_from(cells).unwrap_or(i16::MAX);
    COORD { X: side(size.cols()), Y: side(size.rows()) }
}

/// What a new process is told beyond its start information.
struct Attributes(Vec<usize>);

impl Attributes {
    fn new(count: u32) -> Option<Self> {
        let mut bytes = 0;
        // SAFETY: only asks for the size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), count, 0, &mut bytes) };
        let mut list = vec![0_usize; bytes.div_ceil(size_of::<usize>()).max(1)];
        // SAFETY: `list` is aligned and has the size that Windows asked for.
        let ok = unsafe { InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), count, 0, &mut bytes) };
        (ok != 0).then_some(Self(list))
    }

    fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.0.as_mut_ptr().cast()
    }

    /// # Safety
    ///
    /// `value` has to be what this attribute takes, and has to live until the process was created.
    unsafe fn set(&mut self, attribute: u32, value: *const c_void, bytes: usize) -> Option<()> {
        let attribute = usize::try_from(attribute).ok()?;
        // SAFETY: the list is initialized, and the caller answers for the value.
        let ok =
            unsafe { UpdateProcThreadAttribute(self.raw(), 0, attribute, value, bytes, ptr::null_mut(), ptr::null()) };
        (ok != 0).then_some(())
    }
}

impl Drop for Attributes {
    fn drop(&mut self) {
        // SAFETY: the list was initialized in `new`, and this is the only place that deletes it.
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

/// One terminal. Drop order terminates and releases jobs and pipes before `folder` (`RT-64`, item 4).
pub struct ConPty {
    shell_job: OwnedHandle,
    output: OwnedHandle,
    control: Mutex<Option<OwnedHandle>>,
    helper: OwnedHandle,
    host_job: OwnedHandle,
    helper_job: OwnedHandle,
    input: OwnedHandle,
    process: OwnedHandle,
    ending: AtomicBool,
    folder: Folder,
}

impl ConPty {
    /// Confirms whether `self.helper` has exited or is finishing kernel teardown right as `self.process` exited
    /// (`RT-64`, item 4). During a normal shell exit, `terminal-host` remains blocked on `req_read` until `close()`.
    fn helper_exited_unexpectedly(&self, ctrl_c_exit: bool) -> bool {
        let budget = if self.ending.load(Ordering::Acquire) {
            Duration::ZERO
        } else if ctrl_c_exit {
            HELPER_EXIT_CHECK_CTRL_C
        } else {
            HELPER_EXIT_CHECK_SLICE
        };
        let deadline = Instant::now() + budget;
        loop {
            let remaining = deadline.saturating_duration_since(Instant::now());
            let wait_ms = if self.ending.load(Ordering::Acquire) || remaining.is_zero() {
                0
            } else {
                u32::try_from(remaining.min(HELPER_EXIT_CHECK_SLICE).as_millis()).unwrap_or(50).max(1)
            };
            // SAFETY: `self.helper` is open for `SYNCHRONIZE`.
            match unsafe { WaitForSingleObject(self.helper.raw(), wait_ms) } {
                WAIT_TIMEOUT => {
                    if wait_ms == 0 || self.ending.load(Ordering::Acquire) || Instant::now() >= deadline {
                        return false;
                    }
                }
                // `WAIT_OBJECT_0` (helper exited) or `WAIT_FAILED`: fail closed as unexpected helper exit.
                _ => return true,
            }
        }
    }
}

impl Drop for ConPty {
    fn drop(&mut self) {
        // Ensure every process and pipe is closed before `folder` drops on any abnormal teardown (`RT-64`, item 4).
        let _ = self.control.lock().unwrap_or_else(PoisonError::into_inner).take();
        terminate(&self.shell_job);
        terminate(&self.host_job);
        terminate(&self.helper_job);
    }
}

impl std::fmt::Debug for ConPty {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("ConPty")
    }
}

impl Pty for ConPty {
    fn read(&self, buffer: &mut [u8]) -> usize {
        let (mut count, most) = (0, u32::try_from(buffer.len()).unwrap_or(u32::MAX));
        // SAFETY: `buffer` has room for `most` bytes, and only one thread reads.
        let ok = unsafe { ReadFile(self.output.raw(), buffer.as_mut_ptr(), most, &mut count, ptr::null_mut()) };
        if ok == 0 { 0 } else { count as usize }
    }

    fn write(&self, bytes: &[u8]) -> usize {
        let (mut count, most) = (0, u32::try_from(bytes.len()).unwrap_or(u32::MAX));
        // SAFETY: `bytes` holds `most` bytes, and only one thread writes.
        let ok = unsafe { WriteFile(self.input.raw(), bytes.as_ptr(), most, &mut count, ptr::null_mut()) };
        if ok == 0 { 0 } else { count as usize }
    }

    fn resize(&self, size: TerminalSize) {
        let guard = self.control.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ref pipe) = *guard {
            let _ = write_all_handle(pipe.raw(), &HostCommand::Resize(size).encode());
        }
    }

    fn wait_for_exit(&self, most: Duration) -> Option<PtyExit> {
        let ms = u32::try_from(most.as_millis()).unwrap_or(1_000);
        // Check `helper` at index 0 so a simultaneous helper crash and shell exit always resolves to `Failed` (`RT-64`).
        let handles = [self.helper.raw(), self.process.raw()];
        // SAFETY: both process handles are open for `SYNCHRONIZE`.
        match unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, ms) } {
            WAIT_TIMEOUT => None,
            // Helper exited unexpectedly (`WAIT_OBJECT_0`) or `WAIT_FAILED`: end `host_job` and fail (`RT-64`, item 4).
            x if x != WAIT_OBJECT_0 + 1 => {
                terminate(&self.host_job);
                Some(PtyExit::Failed)
            }
            _ => {
                let mut code = 0;
                // SAFETY: `self.process` is open and `code` is a valid out-pointer.
                let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
                if self.helper_exited_unexpectedly(ok != 0 && code == STATUS_CONTROL_C_EXIT) {
                    terminate(&self.host_job);
                    return Some(PtyExit::Failed);
                }
                Some(PtyExit::Exited((ok != 0).then_some(i64::from(code))))
            }
        }
    }

    fn end_tree(&self) {
        self.ending.store(true, Ordering::Release);
        terminate(&self.shell_job);
    }

    fn tree_has_ended(&self) -> bool {
        is_empty(&self.shell_job)
    }

    fn close(&self) {
        // Take `req_write` and release the control mutex BEFORE waiting on the helper (`RT-64`, item 4).
        let req_write = self.control.lock().unwrap_or_else(PoisonError::into_inner).take();
        if let Some(pipe) = req_write {
            let sent = write_all_handle(pipe.raw(), &HostCommand::Close.encode());
            drop(pipe);
            if !sent {
                // Helper already exited; end `host_job` immediately rather than waiting 3 seconds (`RT-64`, item 4).
                terminate(&self.host_job);
            }
        }
        // SAFETY: `self.helper` is open for `SYNCHRONIZE`. If `ClosePseudoConsole` hangs past 3 s, `end_host` kills
        // `helper_job` and unblocks this wait.
        let _ = unsafe { WaitForSingleObject(self.helper.raw(), INFINITE) };
    }

    fn end_host(&self) {
        terminate(&self.host_job);
        terminate(&self.helper_job);
    }

    fn host_has_ended(&self) -> bool {
        is_empty(&self.host_job) && is_empty(&self.helper_job)
    }

    fn clean_up(&self) {
        self.folder.delete();
    }
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
pub(super) mod tests;
