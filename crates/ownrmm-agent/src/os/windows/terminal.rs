//! Interactive terminals through ConPTY (`docs/spec/terminal.md`, `RT-29` to `RT-36`, `RT-52`; `P4.3b2`).
//!
//! Two jobs hold what a terminal consists of. The shell is created inside the first, so that everything it starts belongs
//! to it. The console host, which Windows starts as the agent's own child, is put into the second, which also bounds its
//! memory. Both end with the last handle to them, so a killed agent leaves nothing behind. The threads, the buffers and the
//! order of a teardown are in [`ownrmm_agent_core::terminal`].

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
use std::time::Duration;

use ownrmm_agent_core::clock::{MonotonicClock as _, OsRandom, RandomSource as _};
use ownrmm_agent_core::terminal::{NotStarted, Pty, PtyHost};
use ownrmm_proto::job::Interpreter;
use ownrmm_proto::terminal::{TerminalShell, TerminalSize};
use windows_sys::Win32::Foundation::{HANDLE, INVALID_HANDLE_VALUE, WAIT_TIMEOUT};
use windows_sys::Win32::Storage::FileSystem::{ReadFile, WriteFile};
use windows_sys::Win32::System::Console::{COORD, ClosePseudoConsole, CreatePseudoConsole, HPCON, ResizePseudoConsole};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::JobObjects::{
    AssignProcessToJobObject, CreateJobObjectW, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, JOB_OBJECT_LIMIT_PROCESS_MEMORY,
    JOBOBJECT_BASIC_ACCOUNTING_INFORMATION, JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectBasicAccountingInformation,
    JobObjectExtendedLimitInformation, QueryInformationJobObject, SetInformationJobObject, TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::CreatePipe;
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessW, DeleteProcThreadAttributeList, EXTENDED_STARTUPINFO_PRESENT,
    GetCurrentProcessId, GetExitCodeProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    OpenProcess, PROC_THREAD_ATTRIBUTE_JOB_LIST, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, PROCESS_INFORMATION,
    PROCESS_SET_QUOTA, PROCESS_TERMINATE, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::acl::{AclPolicy, SDDL_STATE_DIR, ensure_protected_dir, is_current_process_local_system};
use super::deleting;
use super::driver::WindowsMonotonicClock;
use super::handle::{OwnedHandle, path_to_wide_null, to_wide_null};
use super::process::{base_environment, resolve_trusted_interpreter, windows_system_directory};
use crate::os::process_env::{build_unicode_environment_block, format_terminal_command_line, terminal_environment};

/// The folder under the agent's state that holds one folder for each terminal (`RT-32`).
const FOLDER: &str = "terminals";
/// Most memory of one console host. It keeps all input that the shell does not read, without a limit of its own (`RT-52`).
const HOST_MEMORY_BYTES: usize = 128 * 1024 * 1024;
/// The program that Windows starts for a pseudoconsole.
const HOST_NAME: &str = "conhost.exe";
/// How often, and with what pause, the folder of a terminal is tried to be deleted. A virus scanner may look at it.
const DELETE_TRIES: u32 = 20;
const DELETE_PAUSE: Duration = Duration::from_millis(50);

/// One start at a time: a new console host is found by comparing the children before and after.
static STARTS: Mutex<()> = Mutex::new(());

/// Windows' pseudo-terminals.
#[derive(Debug)]
pub struct ConPtyHost {
    /// The agent's state folder.
    root: PathBuf,
    /// Whether every folder above has to be writable by administrators only. A test's folder is under `%TEMP%`.
    is_strict: bool,
}

impl ConPtyHost {
    /// For the service, with its state folder.
    #[must_use]
    pub fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf(), is_strict: true }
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

    fn start_shell(&self, shell: TerminalShell, size: TerminalSize) -> Option<ConPty> {
        let interpreter = match shell {
            TerminalShell::Powershell => Interpreter::Powershell,
            TerminalShell::Cmd => Interpreter::Cmd,
        };
        let program = resolve_trusted_interpreter(interpreter).ok()?;
        let system = windows_system_directory().ok()?;
        let folder = self.make_folder()?;
        let folder_text = folder.path.to_str()?;
        let line = format_terminal_command_line(program.to_str()?, shell, folder_text).ok()?;
        // Only `LocalSystem` has the profile that belongs to the system. A test runs as somebody else.
        let is_system = is_current_process_local_system().unwrap_or(false);
        let profile = if is_system { format!(r"{system}\config\systemprofile") } else { folder_text.to_owned() };
        let environment = terminal_environment(base_environment(&system, folder_text, &profile).ok()?, folder_text);
        let block = build_unicode_environment_block(&environment, &BTreeMap::new()).ok()?;
        let (path, mut line) = (path_to_wide_null(&program).ok()?, to_wide_null(&line).ok()?);
        let directory = to_wide_null(&system).ok()?;

        let job = make_job(None)?;
        let (console, input, output, their_ends) = Console::open(size)?;
        let mut attributes = Attributes::new(2)?;
        // SAFETY: the value is the pseudoconsole itself, which lives longer than the list.
        unsafe {
            attributes.set(PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console.raw()? as *const c_void, size_of::<HPCON>())
        }?;
        let jobs: [HANDLE; 1] = [job.raw()];
        // SAFETY: `jobs` lives until after `CreateProcessW`.
        unsafe { attributes.set(PROC_THREAD_ATTRIBUTE_JOB_LIST, jobs.as_ptr().cast(), size_of::<HANDLE>()) }?;

        // SAFETY: plain structures for which zeros are valid.
        let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) =
            unsafe { (mem::zeroed(), mem::zeroed()) };
        startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).ok()?;
        // Named as none. Without this a shell gets the agent's own handles if those are redirected, and prints past the
        // pseudoconsole (section 11, item 5).
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        startup.lpAttributeList = attributes.raw();
        // SAFETY: every pointer is valid for the call, the strings and the block end with zeros, `line` can be written to, and
        // no handle is inherited.
        let ok = unsafe {
            CreateProcessW(
                path.as_ptr(),
                line.as_mut_ptr(),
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
        drop(attributes);
        // The host has its own copies. The pipe breaks only when nobody else holds these.
        drop(their_ends);
        let (process, thread) = (OwnedHandle::new(started.hProcess), OwnedHandle::new(started.hThread));
        drop(thread);
        let process = process.filter(|_| ok != 0)?;
        Some(ConPty { job, output, console, input, process, folder })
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
fn pipe() -> Option<(OwnedHandle, OwnedHandle)> {
    let (mut read, mut write): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: both out-pointers are valid. Without attributes neither handle can be inherited.
    let ok = unsafe { CreatePipe(&mut read, &mut write, ptr::null(), 0) };
    let ends = (OwnedHandle::new(read), OwnedHandle::new(write));
    if let ((Some(read), Some(write)), true) = (ends, ok != 0) { Some((read, write)) } else { None }
}

/// The console hosts that are children of this process.
fn hosts() -> Option<Vec<u32>> {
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

/// A pseudoconsole and the job of its host.
struct Console {
    /// `None` once it is closed. Nobody may use the handle after that, so a resize and the close keep each other out.
    handle: Mutex<Option<HPCON>>,
    host: OwnedHandle,
}

type Opened = (Console, OwnedHandle, OwnedHandle, (OwnedHandle, OwnedHandle));

impl Console {
    /// Gives the console, our end of its input, our end of its output, and the two ends that are the host's.
    fn open(size: TerminalSize) -> Option<Opened> {
        let host = make_job(Some(HOST_MEMORY_BYTES))?;
        let (their_input, input) = pipe()?;
        let (output, their_output) = pipe()?;
        let one_at_a_time = STARTS.lock().unwrap_or_else(PoisonError::into_inner);
        let before = hosts()?;
        let mut handle: HPCON = 0;
        // SAFETY: both handles are open, and `handle` is a valid out-pointer.
        let result = unsafe { CreatePseudoConsole(coord(size), their_input.raw(), their_output.raw(), 0, &mut handle) };
        if result != 0 {
            return None;
        }
        let console = Self { handle: Mutex::new(Some(handle)), host };
        // Fails closed: a host that is not in its job would have no bound for its memory.
        if console.hold_host(&before).is_none() {
            // The close waits for a host that may wait for somebody to read. With the pipe broken it does not. If it hangs all
            // the same, it holds up this start alone.
            drop(one_at_a_time);
            drop(output);
            drop(console);
            return None;
        }
        drop(one_at_a_time);
        Some((console, input, output, (their_input, their_output)))
    }

    /// Puts the host that was not there `before` into its job.
    fn hold_host(&self, before: &[u32]) -> Option<()> {
        let new = |all: Vec<u32>| all.into_iter().filter(|id| !before.contains(id)).collect::<Vec<_>>();
        let [id] = new(hosts()?)[..] else { return None };
        // SAFETY: takes no pointers.
        let process = OwnedHandle::new(unsafe { OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, 0, id) })?;
        // While the handle is open nobody else can get this number. So if it is still there, it is the host.
        if new(hosts()?) != [id] {
            return None;
        }
        // SAFETY: both handles are open.
        if unsafe { AssignProcessToJobObject(self.host.raw(), process.raw()) } == 0 {
            // SAFETY: the handle is open, and the process is the host of this console.
            unsafe { TerminateProcess(process.raw(), 1) };
            return None;
        }
        Some(())
    }

    fn handle(&self) -> std::sync::MutexGuard<'_, Option<HPCON>> {
        self.handle.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn raw(&self) -> Option<HPCON> {
        *self.handle()
    }

    fn close(&self) {
        let mut handle = self.handle();
        if let Some(raw) = handle.take() {
            // SAFETY: it was open, and the lock keeps everybody else away until it is closed.
            unsafe { ClosePseudoConsole(raw) };
        }
    }
}

impl Drop for Console {
    fn drop(&mut self) {
        // Only a start that failed comes here with an open one. Its host has nobody to serve, and a close would wait for it.
        terminate(&self.host);
        self.close();
    }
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

/// One terminal. What stands first is dropped first: the job, which ends the tree, and our end of the output, without which
/// a close can wait for ever.
pub struct ConPty {
    job: OwnedHandle,
    output: OwnedHandle,
    console: Console,
    input: OwnedHandle,
    process: OwnedHandle,
    folder: Folder,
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
        let handle = self.console.handle();
        if let Some(raw) = *handle {
            // SAFETY: it is open, and the lock keeps the close away. A size that Windows refuses changes nothing.
            unsafe { ResizePseudoConsole(raw, coord(size)) };
        }
    }

    fn wait_for_exit(&self, most: Duration) -> Option<Option<i64>> {
        let ms = u32::try_from(most.as_millis()).unwrap_or(1_000);
        // SAFETY: the handle is open.
        if unsafe { WaitForSingleObject(self.process.raw(), ms) } == WAIT_TIMEOUT {
            return None;
        }
        let mut code = 0;
        // SAFETY: the handle is open, and `code` is a valid out-pointer.
        let ok = unsafe { GetExitCodeProcess(self.process.raw(), &mut code) };
        Some((ok != 0).then_some(i64::from(code)))
    }

    fn end_tree(&self) {
        terminate(&self.job);
    }

    fn tree_has_ended(&self) -> bool {
        is_empty(&self.job)
    }

    fn close(&self) {
        self.console.close();
    }

    fn end_host(&self) {
        terminate(&self.console.host);
    }

    fn host_has_ended(&self) -> bool {
        is_empty(&self.console.host)
    }

    fn clean_up(&self) {
        self.folder.delete();
    }
}

#[cfg(test)]
#[path = "terminal_tests.rs"]
pub(super) mod tests;
