//! Asks the installed RustDesk for its ID (`docs/spec/protocol.md`, `PR-312`; `P4.1a`, `Q-243`).
//!
//! When it is asked, and what counts as an answer, is decided in `os/rustdesk_id.rs`. Here the program is checked and started:
//! with the rights of `LocalService` and without any of its privileges, in a job that ends whatever it starts, with a fixed
//! environment and one fixed argument. It inherits its own output and `NUL`, and nothing else.

#![expect(
    unsafe_code,
    reason = "Win32 signature, token and process FFI live exclusively under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::fmt;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;
use std::sync::{Arc, Mutex, PoisonError};
use std::thread;
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{MonotonicClock, RandomSource, SystemWallClock, WallClock};
use ownrmm_agent_core::os::Storage;
use ownrmm_agent_core::store::{RUSTDESK_ID_CACHE_PATH, write_atomic};
use ownrmm_proto::remote_access::RustDeskIdProblem;
use windows_sys::Win32::Foundation::{
    ERROR_PIPE_BUSY, FreeLibrary, GENERIC_ALL, GENERIC_READ, GENERIC_WRITE, GetLastError, HANDLE, HANDLE_FLAG_INHERIT,
    HMODULE, HWND, SetHandleInformation, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::WinTrust::{
    WINTRUST_ACTION_GENERIC_VERIFY_V2, WINTRUST_DATA, WINTRUST_DATA_0, WINTRUST_FILE_INFO,
    WTD_CACHE_ONLY_URL_RETRIEVAL, WTD_CHOICE_FILE, WTD_DISABLE_MD2_MD4, WTD_REVOCATION_CHECK_NONE, WTD_REVOKE_NONE,
    WTD_STATEACTION_CLOSE, WTD_STATEACTION_VERIFY, WTD_UI_NONE,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, CreateRestrictedToken, DACL_SECURITY_INFORMATION, DISABLE_MAX_PRIVILEGE,
    GetAce, LOGON32_LOGON_SERVICE, LOGON32_PROVIDER_DEFAULT, LogonUserW, OWNER_SECURITY_INFORMATION, PSID,
    SID_AND_ATTRIBUTES, SetTokenInformation, TOKEN_MANDATORY_LABEL, TokenIntegrityLevel, WinBuiltinAdministratorsSid,
    WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_CREATE_PIPE_INSTANCE, FILE_READ_ATTRIBUTES, OPEN_EXISTING, READ_CONTROL, ReadFile,
    SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::JobObjects::AssignProcessToJobObject;
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Pipes::{GetNamedPipeServerProcessId, PIPE_NOWAIT, SetNamedPipeHandleState};
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE, SE_GROUP_INTEGRITY};
use windows_sys::Win32::System::Threading::{
    CREATE_NO_WINDOW, CREATE_SUSPENDED, CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, EXTENDED_STARTUPINFO_PRESENT,
    GetExitCodeProcess, PROCESS_INFORMATION, ResumeThread, STARTF_USESTDHANDLES, STARTUPINFOEXW, TerminateProcess,
    WaitForSingleObject,
};
use windows_sys::core::GUID;

use super::super::process_env::build_unicode_environment_block;
use super::super::remote_access_parse::RUSTDESK_CONFIG_DIR_SEGMENTS;
use super::super::rustdesk_id::{
    ANSWER_MS, ARGUMENT, ASKS_FOR_THE_ID, AskTicket, Ids, MAX_ANSWER_BYTES, Said, read_answer,
};
#[cfg(test)]
use super::super::rustdesk_service::Program;
use super::super::rustdesk_service::RustDeskService;
use super::acl::{AclPolicy, SidBuf, handle_is_directory, open_no_follow, verify_handle_custody};
use super::handle::{OwnedHandle, OwnedLocalAlloc, path_to_wide_null, to_wide_null};
use super::process::{
    ProcThreadAttributeList, SPAWN_LOCK, base_environment, create_anonymous_pipe, create_contained_job, open_nul,
    terminate_job_and_wait, windows_system_directory,
};
use super::remote_access::windows_directory;
use super::rustdesk::hold;

/// Low integrity: it can read what `LocalService` can, and write only where every such program can.
const LOW_INTEGRITY: &str = "S-1-16-4096";
/// Where the running RustDesk answers its own program, as an installed one shows it.
const PIPE: &str = r"\\.\pipe\RustDesk\query";
/// Whoever has one of these rights can answer on the pipe themselves: add an instance (the same bit as adding to a file),
/// change who may do that, or do anything.
const PIPE_IS_THEIRS: u32 = FILE_CREATE_PIPE_INSTANCE | WRITE_DAC | WRITE_OWNER | DELETE | GENERIC_ALL | GENERIC_WRITE;
/// An installation has a few hundred files.
const MAX_FILES_BESIDE: usize = 4_096;
const MAX_FOLDERS_DEEP: usize = 8;
/// How often a pipe that is busy with somebody else is tried again, a tenth of a second apart.
const PIPE_TRIES: u32 = 10;
/// How often its output is looked at.
const LOOK_MS: u64 = 25;

/// Knows the ID of the RustDesk on this PC, persists non-secret `rustdesk-id.cache` across restarts (`PR-312.6`,
/// `Q-243`, `Q-265`), and asks for it when it is time.
pub(super) struct IdOfRustDesk {
    ids: Arc<Mutex<Ids>>,
    storage: Arc<dyn Storage>,
    rng: Arc<dyn RandomSource>,
    boot_id: Option<String>,
}

/// Never prints cached `client_id` values (`MT-271`).
impl fmt::Debug for IdOfRustDesk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ids_guard = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        f.debug_struct("IdOfRustDesk")
            .field("ids", &*ids_guard)
            .field("has_boot_id", &self.boot_id.is_some())
            .finish_non_exhaustive()
    }
}

impl IdOfRustDesk {
    /// Opens `rustdesk-id.cache` from `storage` at agent startup (`PR-312.6`, `Q-265`).
    #[must_use]
    pub(super) fn open(
        storage: Arc<dyn Storage>,
        rng: Arc<dyn RandomSource>,
        boot_id: Option<String>,
        now_awake_ms: u64,
        now_wall_ms: u64,
    ) -> Self {
        let ids = Ids::open(storage.as_ref(), boot_id.as_deref(), now_awake_ms, now_wall_ms);
        Self { ids: Arc::new(Mutex::new(ids)), storage, rng, boot_id }
    }

    /// What is known of the ID now. If it is time, the program is checked and asked beside this, and a later call
    /// has the answer.
    pub(super) fn say(&self, service: &RustDeskService, now_awake_ms: u64, now_wall_ms: u64) -> Option<Said> {
        if !ASKS_FOR_THE_ID {
            return None;
        }
        let mut ids = self.ids.lock().unwrap_or_else(PoisonError::into_inner);
        if let Some(ask) = ids.due(service, self.boot_id.as_deref(), now_awake_ms, now_wall_ms) {
            let answers = Arc::clone(&self.ids);
            let storage = Arc::clone(&self.storage);
            let rng = Arc::clone(&self.rng);
            let boot_id = self.boot_id.clone();
            let asked = ask.clone();
            let started = thread::Builder::new().name("rustdesk-id".to_owned()).spawn(move || {
                run_ask_worker(&answers, storage.as_ref(), rng.as_ref(), boot_id, &asked);
            });
            if started.is_err() {
                ids.not_ready(&ask, now_awake_ms);
            }
        }
        ids.say(service)
    }
}

fn current_awake_ms() -> u64 {
    super::update::awake_ms().unwrap_or_else(|| super::driver::WindowsMonotonicClock.now_ms())
}

/// Verifies readiness and item-2 trust/signature, commits the pre-launch `rustdesk-id.cache` record atomically
/// before spawning `rustdesk.exe`, and updates `rustdesk-id.cache` once it finishes (`PR-312.2`, `PR-312.6`).
fn run_ask_worker(
    answers: &Arc<Mutex<Ids>>,
    storage: &dyn Storage,
    rng: &dyn RandomSource,
    boot_id: Option<String>,
    asked: &AskTicket,
) {
    // 1. Pre-launch readiness (`PR-312`, item 2): without the service's own file or trusted pipe, do not launch
    //    and do not write a 6-hour hold (`PR-312.6`).
    let Some(server) = has_id_file().then(|| who_answers(PIPE)).flatten() else {
        let now_awake = current_awake_ms();
        answers.lock().unwrap_or_else(PoisonError::into_inner).not_ready(asked, now_awake);
        return;
    };

    // 2. Hold the executable open and verify custody + signature before the pre-launch write (`PR-312.2`, `PR-312.6`).
    let path = Path::new(&asked.program.path);
    let Some(file) = hold(path).filter(|(_, stamp)| *stamp == asked.program.stamp).map(|(file, _)| file) else {
        let now_awake = current_awake_ms();
        answers.lock().unwrap_or_else(PoisonError::into_inner).not_trusted(asked, now_awake);
        return;
    };
    if !(path.parent().is_some_and(all_beside_is_the_systems) && is_signed(&file, path)) {
        drop(file);
        let now_awake = current_awake_ms();
        answers.lock().unwrap_or_else(PoisonError::into_inner).not_trusted(asked, now_awake);
        return;
    }

    // 3. Pre-launch atomic cache write BEFORE spawning `rustdesk.exe` (`PR-312.6`, `Q-265`).
    let pre_awake = current_awake_ms();
    let pre_wall = SystemWallClock.unix_ms();
    let prepared = {
        let ids = answers.lock().unwrap_or_else(PoisonError::into_inner);
        ids.prepare_pre_launch(asked, boot_id, pre_awake, pre_wall)
    };
    let pre_launch = match prepared {
        Ok(Some(pre)) => pre,
        Ok(None) => {
            drop(file);
            return;
        }
        Err(_) => {
            drop(file);
            let fail_awake = current_awake_ms();
            answers.lock().unwrap_or_else(PoisonError::into_inner).pre_launch_write_failed(asked, fail_awake);
            return;
        }
    };
    if write_atomic(storage, RUSTDESK_ID_CACHE_PATH, &pre_launch.sealed_bytes, rng).is_err() {
        drop(file);
        let fail_awake = current_awake_ms();
        answers.lock().unwrap_or_else(PoisonError::into_inner).pre_launch_write_failed(asked, fail_awake);
        return;
    }
    let still_current = {
        let mut ids = answers.lock().unwrap_or_else(PoisonError::into_inner);
        ids.mark_launched(asked, pre_launch.last_asked.clone())
    };
    if !still_current {
        drop(file);
        return;
    }

    // 4. Spawn `rustdesk.exe --get-id` while `file` remains held open, then re-verify the pipe server PID.
    let answer = run(path, ARGUMENT);
    drop(file);
    let still = who_answers(PIPE) == Some(server);
    let said = match answer.filter(|_| still) {
        Some((code, written)) => read_answer(code, &written),
        None => Err(RustDeskIdProblem::NoAnswer),
    };

    // 5. Atomically update `rustdesk-id.cache` with the finished outcome.
    let post_bytes = {
        let mut ids = answers.lock().unwrap_or_else(PoisonError::into_inner);
        ids.finish_launched(asked, said, pre_launch.last_asked)
    };
    if let Some(bytes) = post_bytes {
        let _ = write_atomic(storage, RUSTDESK_ID_CACHE_PATH, &bytes, rng);
    }
}

/// Checks the program and asks it, while `server` answers on RustDesk's pipe. Takes up to [`ANSWER_MS`].
#[cfg(test)]
fn ask(program: &Program, server: u32) -> Said {
    let path = Path::new(&program.path);
    // Nobody can write to the file, replace it or rename a folder above it while this handle is open.
    let held = hold(path).filter(|(_, stamp)| *stamp == program.stamp).map(|(file, _)| file);
    let file = held.ok_or(RustDeskIdProblem::NotTrusted)?;
    if !(path.parent().is_some_and(all_beside_is_the_systems) && is_signed(&file, path)) {
        return Err(RustDeskIdProblem::NotTrusted);
    }
    let answer = run(path, ARGUMENT);
    drop(file);
    // The same process as before: in between nobody else had the name.
    let still = who_answers(PIPE) == Some(server);
    let (code, written) = answer.filter(|_| still).ok_or(RustDeskIdProblem::NoAnswer)?;
    read_answer(code, &written)
}

/// Whether the service has written the file with its ID. Nothing of the file is read: it holds a password and a private key.
fn has_id_file() -> bool {
    let Some(windows) = windows_directory() else { return false };
    let mut path = windows.join("ServiceProfiles").join("LocalService");
    path.extend(RUSTDESK_CONFIG_DIR_SEGMENTS);
    path.push("RustDesk.toml");
    std::fs::symlink_metadata(path).is_ok_and(|file| file.is_file() && file.len() > 0)
}

/// The process that answers on the pipe, if nobody but the system and administrators can be that.
///
/// The program asks the running RustDesk over this pipe before it reads the file. Whoever takes the name first could answer
/// with a foreign ID.
fn who_answers(name: &str) -> Option<u32> {
    let name = to_wide_null(name).ok()?;
    let open = || {
        // SAFETY: `name` ends with a zero. Whoever is at the other end may not act as the one who opens it.
        OwnedHandle::new(unsafe {
            CreateFileW(
                name.as_ptr(),
                READ_CONTROL | FILE_READ_ATTRIBUTES,
                0,
                ptr::null(),
                OPEN_EXISTING,
                SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
                ptr::null_mut(),
            )
        })
    };
    let mut tries = PIPE_TRIES;
    let pipe = loop {
        match open() {
            Some(pipe) => break pipe,
            // SAFETY: reads the error of this thread.
            None if unsafe { GetLastError() } != ERROR_PIPE_BUSY || tries == 0 => return None,
            None => thread::sleep(Duration::from_millis(100)),
        }
        tries -= 1;
    };
    let (mut owner, mut list, mut all): (PSID, *mut ACL, *mut c_void) =
        (ptr::null_mut(), ptr::null_mut(), ptr::null_mut());
    // SAFETY: the pipe is open with the right to read who may do what, and `all` is freed below.
    let error = unsafe {
        GetSecurityInfo(
            pipe.raw(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            &mut list,
            ptr::null_mut(),
            &mut all,
        )
    };
    let _all = OwnedLocalAlloc::new(all)?;
    if error != 0 || owner.is_null() || list.is_null() {
        return None;
    }
    let trusted = [SidBuf::well_known(WinLocalSystemSid).ok()?, SidBuf::well_known(WinBuiltinAdministratorsSid).ok()?];
    if !trusted.iter().any(|sid| sid.equals(owner)) {
        return None;
    }
    // SAFETY: `list` is a valid list inside `all`.
    for index in 0..unsafe { (*list).AceCount } {
        let mut entry: *mut c_void = ptr::null_mut();
        // SAFETY: the index is below the number of entries.
        if unsafe { GetAce(list, u32::from(index), &mut entry) } == 0 || entry.is_null() {
            return None;
        }
        // SAFETY: every entry begins with this header.
        let kind = u32::from(unsafe { *entry.cast::<ACE_HEADER>() }.AceType);
        if kind == ACCESS_DENIED_ACE_TYPE {
            continue;
        }
        if kind != ACCESS_ALLOWED_ACE_TYPE {
            return None;
        }
        // SAFETY: the kind says that it has this form, with the SID beginning at its last member.
        let (rights, who) = unsafe {
            let entry = entry.cast::<ACCESS_ALLOWED_ACE>();
            ((*entry).Mask, (&raw mut (*entry).SidStart).cast::<c_void>())
        };
        if rights & PIPE_IS_THEIRS != 0 && !trusted.iter().any(|sid| sid.equals(who)) {
            return None;
        }
    }
    let mut process = 0;
    // SAFETY: the pipe is open, and `process` is written to.
    let ok = unsafe { GetNamedPipeServerProcessId(pipe.raw(), &mut process) };
    (ok != 0 && process != 0).then_some(process)
}

/// Whether nobody but the system and administrators can change anything in the program's folder: a program loads libraries
/// from there. No link counts as one that nobody can change.
fn all_beside_is_the_systems(folder: &Path) -> bool {
    let mut folders = vec![(folder.to_path_buf(), 0)];
    let mut files = 0;
    while let Some((folder, depth)) = folders.pop() {
        let Ok(entries) = std::fs::read_dir(&folder) else { return false };
        for entry in entries {
            files += 1;
            let Ok(path) = entry.map(|entry| entry.path()) else { return false };
            let Ok(handle) = open_no_follow(&path, READ_CONTROL) else { return false };
            let is_trusted = verify_handle_custody(handle.raw(), AclPolicy::InstalledProgram).is_ok();
            let Ok(is_folder) = handle_is_directory(handle.raw()) else { return false };
            if !is_trusted || files > MAX_FILES_BESIDE || (is_folder && depth == MAX_FOLDERS_DEEP) {
                return false;
            }
            if is_folder {
                folders.push((path, depth + 1));
            }
        }
    }
    true
}

struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: it was loaded by `LoadLibraryExW`, and nothing of it is used any more.
        unsafe { FreeLibrary(self.0) };
    }
}

type Verify = unsafe extern "system" fn(HWND, *mut GUID, *mut c_void) -> i32;

/// Whether the open file has a signature that Windows takes for valid. It asks nobody on the network, also not whether a
/// certificate was revoked.
fn is_signed(file: &OwnedHandle, path: &Path) -> bool {
    let (Ok(name), Ok(path)) = (to_wide_null("wintrust.dll"), path_to_wide_null(path)) else { return false };
    // SAFETY: `name` ends with a zero, and the flag allows no folder but `System32` (`TM-39`).
    let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return false;
    }
    let library = Library(module);
    // SAFETY: the name ends with a zero.
    let Some(verify) = (unsafe { GetProcAddress(library.0, c"WinVerifyTrust".as_ptr().cast()) }) else { return false };
    // SAFETY: the function has had this form since Windows XP.
    let verify = unsafe { mem::transmute::<unsafe extern "system" fn() -> isize, Verify>(verify) };
    let mut subject = WINTRUST_FILE_INFO {
        cbStruct: u32::try_from(size_of::<WINTRUST_FILE_INFO>()).unwrap_or(0),
        pcwszFilePath: path.as_ptr(),
        hFile: file.raw(),
        pgKnownSubject: ptr::null_mut(),
    };
    let mut data = WINTRUST_DATA {
        cbStruct: u32::try_from(size_of::<WINTRUST_DATA>()).unwrap_or(0),
        dwUIChoice: WTD_UI_NONE,
        fdwRevocationChecks: WTD_REVOKE_NONE,
        dwUnionChoice: WTD_CHOICE_FILE,
        Anonymous: WINTRUST_DATA_0 { pFile: &mut subject },
        dwStateAction: WTD_STATEACTION_VERIFY,
        dwProvFlags: WTD_CACHE_ONLY_URL_RETRIEVAL | WTD_REVOCATION_CHECK_NONE | WTD_DISABLE_MD2_MD4,
        ..WINTRUST_DATA::default()
    };
    let mut action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    // `INVALID_HANDLE_VALUE` for the window: there is no user to ask.
    let nobody: HWND = ptr::without_provenance_mut(usize::MAX);
    // SAFETY: the structures are complete and live on this frame, as do the path and the open file they point at.
    let answer = unsafe { verify(nobody, &mut action, (&raw mut data).cast()) };
    data.dwStateAction = WTD_STATEACTION_CLOSE;
    // SAFETY: as above. This frees what the first call kept in `data`.
    unsafe { verify(nobody, &mut action, (&raw mut data).cast()) };
    answer == 0
}

/// `LocalService` without a privilege and with low integrity.
fn least_rights() -> Option<OwnedHandle> {
    let (name, domain) = (to_wide_null("LocalService").ok()?, to_wide_null("NT AUTHORITY").ok()?);
    let mut token: HANDLE = ptr::null_mut();
    // SAFETY: the names end with a zero. This account has no password.
    let ok = unsafe {
        LogonUserW(
            name.as_ptr(),
            domain.as_ptr(),
            ptr::null(),
            LOGON32_LOGON_SERVICE,
            LOGON32_PROVIDER_DEFAULT,
            &mut token,
        )
    };
    let token = if ok == 0 { None } else { OwnedHandle::new(token) }?;
    let mut limited: HANDLE = ptr::null_mut();
    // SAFETY: `token` is a primary token with every right, and only its privileges are taken away.
    let ok = unsafe {
        CreateRestrictedToken(
            token.raw(),
            DISABLE_MAX_PRIVILEGE,
            0,
            ptr::null(),
            0,
            ptr::null(),
            0,
            ptr::null(),
            &mut limited,
        )
    };
    let limited = if ok == 0 { None } else { OwnedHandle::new(limited) }?;
    let low = SidBuf::from_string(LOW_INTEGRITY).ok()?;
    let label = TOKEN_MANDATORY_LABEL {
        Label: SID_AND_ATTRIBUTES { Sid: low.as_psid(), Attributes: SE_GROUP_INTEGRITY.cast_unsigned() },
    };
    // SAFETY: the label points at a SID that lives longer than the call, and its size is that of the structure.
    let ok = unsafe {
        SetTokenInformation(
            limited.raw(),
            TokenIntegrityLevel,
            ptr::from_ref(&label).cast(),
            u32::try_from(size_of::<TOKEN_MANDATORY_LABEL>()).unwrap_or(0),
        )
    };
    (ok != 0).then_some(limited)
}

/// Starts `program argument` with the least rights and gives its exit code and what it wrote, a little more than is allowed
/// at the most. `None` if it did not start, did not end in time or wrote too much.
fn run(program: &Path, argument: &str) -> Option<(u32, Vec<u8>)> {
    let token = least_rights()?;
    run_as(&token, program, argument)
}

fn run_as(token: &OwnedHandle, program: &Path, argument: &str) -> Option<(u32, Vec<u8>)> {
    let system = windows_system_directory().ok()?;
    let profile: PathBuf = windows_directory()?.join("ServiceProfiles").join("LocalService");
    let temp = profile.join("AppData").join("Local").join("Temp");
    let environment = base_environment(&system, temp.to_str()?, profile.to_str()?).ok()?;
    let environment = build_unicode_environment_block(&environment, &BTreeMap::new()).ok()?;
    let mut line = to_wide_null(&format!("\"{}\" {argument}", program.to_str()?)).ok()?;
    let (path, folder) = (path_to_wide_null(program).ok()?, to_wide_null(&system).ok()?);
    // Without a name Windows gives it a desktop of its own account. Ours it could not open.
    let mut desktop = [0_u16];
    let job = create_contained_job().ok()?;
    let (read, write) = create_anonymous_pipe().ok()?;
    let (nothing, nowhere) = (open_nul(GENERIC_READ).ok()?, open_nul(GENERIC_WRITE).ok()?);
    // SAFETY: our own end of the pipe, and a valid mode: a read answers at once, whatever is there.
    if unsafe { SetNamedPipeHandleState(read.raw(), &PIPE_NOWAIT, ptr::null(), ptr::null()) } == 0 {
        return None;
    }
    // SAFETY: plain structures for which zeros are valid.
    let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) = unsafe { (mem::zeroed(), mem::zeroed()) };
    let ok = {
        let _one_at_a_time = SPAWN_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
        let theirs = [nothing.raw(), write.raw(), nowhere.raw()];
        for handle in theirs {
            // SAFETY: each is our own open handle, and it is closed before the lock is given back.
            if unsafe { SetHandleInformation(handle, HANDLE_FLAG_INHERIT, HANDLE_FLAG_INHERIT) } == 0 {
                return None;
            }
        }
        let mut only_these = ProcThreadAttributeList::new_handle_list(&theirs).ok()?;
        startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
        startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        startup.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
        [startup.StartupInfo.hStdInput, startup.StartupInfo.hStdOutput, startup.StartupInfo.hStdError] = theirs;
        startup.lpAttributeList = only_these.as_mut_ptr();
        // SAFETY: every pointer is valid for the call, the strings and the block end with zeros, `line` can be written to, and
        // only the three handles in the list are inherited.
        let ok = unsafe {
            CreateProcessAsUserW(
                token.raw(),
                path.as_ptr(),
                line.as_mut_ptr(),
                ptr::null(),
                ptr::null(),
                1,
                CREATE_SUSPENDED | CREATE_NO_WINDOW | CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT,
                environment.as_ptr().cast(),
                folder.as_ptr(),
                &startup.StartupInfo,
                &mut started,
            )
        };
        drop((only_these, nothing, write, nowhere));
        ok
    };
    let handles = (OwnedHandle::new(started.hProcess), OwnedHandle::new(started.hThread));
    let (true, (Some(process), Some(thread))) = (ok != 0, handles) else { return None };
    // SAFETY: both are ours and open. The process has not run a single instruction yet.
    if unsafe { AssignProcessToJobObject(job.raw(), process.raw()) } == 0 {
        // SAFETY: as above.
        unsafe { TerminateProcess(process.raw(), 1) };
        return None;
    }
    // SAFETY: the first thread of the process, which waits for this.
    let runs = unsafe { ResumeThread(thread.raw()) } != u32::MAX;
    let written = if runs { listen(&read, &process) } else { None };
    // Whatever it started ends here as well.
    let mut code = u32::MAX;
    // SAFETY: the process is open, and `code` is written to.
    let has_code = written.is_some() && unsafe { GetExitCodeProcess(process.raw(), &mut code) } != 0;
    terminate_job_and_wait(job.raw(), process.raw());
    written.filter(|_| has_code).map(|written| (code, written))
}

/// Reads until the process has ended. `None` if it takes longer than [`ANSWER_MS`] or writes more than is allowed.
fn listen(pipe: &OwnedHandle, process: &OwnedHandle) -> Option<Vec<u8>> {
    let deadline = Instant::now() + Duration::from_millis(ANSWER_MS);
    let mut written = Vec::new();
    loop {
        // First whether it has ended, then what is there: what it wrote before its end is all in the pipe by then.
        // SAFETY: the process is open, and this does not wait.
        let has_ended = unsafe { WaitForSingleObject(process.raw(), 0) } == WAIT_OBJECT_0;
        loop {
            let (mut buffer, mut count) = ([0_u8; 256], 0);
            // SAFETY: `buffer` has room for its 256 bytes. Our end of the pipe never waits.
            let ok = unsafe { ReadFile(pipe.raw(), buffer.as_mut_ptr(), 256, &mut count, ptr::null_mut()) };
            // Nothing there now, or nobody writes any more: its end is waited for in both cases.
            if ok == 0 || count == 0 {
                break;
            }
            written.extend_from_slice(buffer.get(..count as usize)?);
            if written.len() > MAX_ANSWER_BYTES {
                return None;
            }
        }
        if has_ended {
            return Some(written);
        }
        if Instant::now() >= deadline {
            return None;
        }
        thread::sleep(Duration::from_millis(LOOK_MS));
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Security::SetFileSecurityW;
    use windows_sys::Win32::Storage::FileSystem::PIPE_ACCESS_DUPLEX;
    use windows_sys::Win32::System::Pipes::CreateNamedPipeW;

    use super::super::acl::{
        AclViolation, CustodyError, OwnedSecurityDescriptor, SDDL_PROGRAM_DIR, SDDL_STATE_DIR, apply_protected_dacl,
        create_protected_dir,
    };
    use super::super::rustdesk::look;
    use super::*;

    const SYSTEM32: &str = r"C:\Windows\System32";

    fn said_by(program: &str, argument: &str) -> Option<(u32, String)> {
        let (code, written) = run(&Path::new(SYSTEM32).join(program), argument)?;
        Some((code, String::from_utf8_lossy(&written).into_owned()))
    }

    #[test]
    fn pr_312_a_program_without_a_signature_is_not_signed() {
        let path = std::env::current_exe().expect("this program");
        let file = open_no_follow(&path, GENERIC_READ).expect("opened");
        assert!(!is_signed(&file, &path));
    }

    #[test]
    fn pr_312_a_folder_counts_with_everything_in_it() {
        check_folder(true);
        check_folder(false);
    }

    fn check_folder(extra_grant: bool) {
        let icacls = |path: &Path, change: &[&str]| {
            let icacls = Path::new(SYSTEM32).join("icacls.exe");
            let done = std::process::Command::new(icacls).arg(path).args(change).output().expect("icacls runs");
            assert!(done.status.success(), "{change:?}");
        };
        let scratch = std::env::temp_dir().join(format!("ownrmm-rustdesk-beside-{}", std::process::id()));
        assert!(create_protected_dir(&scratch, SDDL_STATE_DIR).expect("private scratch folder"));
        let folder = scratch.join("program");
        let child = folder.join("data");
        let library = child.join("a.dll");
        std::fs::create_dir(&folder).expect("new folder");
        std::fs::create_dir(&child).expect("new child");
        std::fs::write(&library, b"x").expect("a file");
        let custody = |path: &Path| {
            open_no_follow(path, READ_CONTROL)
                .and_then(|handle| verify_handle_custody(handle.raw(), AclPolicy::InstalledProgram))
        };
        let writable = Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed));
        if extra_grant {
            // An explicit right for Guests to write attributes also reaches the children.
            icacls(&folder, &["/grant", "*S-1-5-32-546:(OI)(CI)(WA)"]);
            icacls(&folder, &["/setowner", "*S-1-5-32-544", "/T"]);
            assert_eq!(custody(&folder), writable);
        }
        // Replace the whole list. Removing inherited grants leaves explicit rights for other accounts.
        apply_protected_dacl(&folder, SDDL_PROGRAM_DIR).expect("program folder");
        for path in [&child, &library] {
            icacls(path, &["/reset"]);
        }
        icacls(&folder, &["/setowner", "*S-1-5-32-544", "/T"]);
        let check_trusted = |stage: &str| {
            let trusted = all_beside_is_the_systems(&folder);
            if !trusted {
                // Report what Windows sees in the fixture, without paths, account names or access lists.
                for (part, path) in [("root", &folder), ("child", &child), ("library", &library)] {
                    let check = open_no_follow(path, READ_CONTROL).map(|handle| {
                        (
                            verify_handle_custody(handle.raw(), AclPolicy::InstalledProgram),
                            handle_is_directory(handle.raw()),
                        )
                    });
                    eprintln!("{stage} {part} open (custody, directory) = {check:?}");
                    if path != &library {
                        let entries = std::fs::read_dir(path)
                            .and_then(|entries| entries.take(2).try_fold(0, |n, e| e.map(|_| n + 1)))
                            .map_err(|error| error.raw_os_error());
                        eprintln!("{stage} {part} entries (up to two) = {entries:?}");
                    }
                }
            }
            (trusted, [&folder, &child, &library].map(|path| custody(path)))
        };
        let (before, initial) = check_trusted("before");
        // One file, two folders down, that every user may change.
        icacls(&library, &["/grant", "*S-1-5-32-545:(M)"]);
        let after = all_beside_is_the_systems(&folder);
        let modified = (custody(&child), custody(&library));
        // A grant of another kind, here under a condition, can be one for everybody.
        icacls(&library, &["/reset"]);
        let (again, restored) = check_trusted("again");
        let security = OwnedSecurityDescriptor::from_sddl(
            r#"D:(A;;FA;;;BA)(A;;FA;;;SY)(XA;;FA;;;BU;(WIN://SYSAPPID Contains "x"))"#,
        )
        .expect("a list");
        let name = path_to_wide_null(&library).expect("a name");
        // SAFETY: the name ends with a zero, and the list is a valid one.
        let ok = unsafe {
            SetFileSecurityW(
                name.as_ptr(),
                DACL_SECURITY_INFORMATION,
                security.security_attributes().lpSecurityDescriptor,
            )
        };
        assert_ne!(ok, 0);
        let conditional = all_beside_is_the_systems(&folder);
        let unusual = (custody(&child), custody(&library));
        std::fs::remove_dir_all(&scratch).expect("cleaned up");
        assert_eq!((before, after, again, conditional), (true, false, true, false));
        assert!(!all_beside_is_the_systems(&folder), "no such folder");
        assert_eq!(initial, [Ok(()); 3]);
        assert_eq!(modified, (Ok(()), writable));
        assert_eq!(restored, [Ok(()); 3]);
        assert_eq!(unusual, (Ok(()), Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess))));
    }

    #[test]
    fn pr_312_a_pipe_counts_only_if_nobody_else_can_answer_on_it() {
        let name = format!(r"\\.\pipe\ownrmm-rustdesk-{}", std::process::id());
        let wide = to_wide_null(&name).expect("a name");
        assert!(who_answers(&name).is_none(), "nobody has made it yet");
        for (list, counts) in [
            // As the installed RustDesk has it.
            ("O:BAD:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;0x12008b;;;WD)", true),
            // Everybody may add an instance, change the list, or take the pipe.
            ("O:BAD:P(A;;FA;;;BA)(A;;0x12008f;;;WD)", false),
            ("O:BAD:P(A;;FA;;;BA)(A;;0x16008b;;;WD)", false),
            ("O:BAD:P(A;;FA;;;BA)(A;;0x1a008b;;;WD)", false),
            ("O:BAD:P(A;;FA;;;BA)(A;;FA;;;IU)(A;;0x12008b;;;WD)", false),
            // A grant under a condition.
            (r#"O:BAD:P(A;;FA;;;BA)(XA;;FA;;;WD;(WIN://SYSAPPID Contains "x"))(A;;0x12008b;;;WD)"#, false),
        ] {
            let security = OwnedSecurityDescriptor::from_sddl(list).expect("a list");
            // SAFETY: the name ends with a zero, and the list lives longer than the call.
            let server = OwnedHandle::new(unsafe {
                CreateNamedPipeW(
                    wide.as_ptr(),
                    PIPE_ACCESS_DUPLEX,
                    0,
                    255,
                    512,
                    512,
                    0,
                    &security.security_attributes(),
                )
            })
            .expect("a pipe");
            assert_eq!(who_answers(&name), counts.then(std::process::id), "{list}");
            drop(server);
        }
    }

    #[test]
    #[ignore = "needs SYSTEM: only it can start a program as LocalService"]
    fn pr_312_the_program_has_hardly_any_right_and_is_ended() {
        assert!(std::env::var_os("OWNRMM_PROOF").is_some(), "set it to anything: the program must not see it");
        let (code, user) = said_by("whoami.exe", "/user").expect("it runs");
        assert!(code == 0 && user.contains("S-1-5-19"), "{user}");
        let (_, rights) = said_by("whoami.exe", "/priv").expect("it runs");
        // The one right that every account has: to go through folders that it may not list.
        let names: Vec<_> =
            rights.lines().filter_map(|line| line.split(' ').next()).filter(|n| n.starts_with("Se")).collect();
        assert_eq!(names, ["SeChangeNotifyPrivilege"], "{rights}");
        let own = r"C:\Windows\ServiceProfiles\LocalService\ownrmm-test.txt";
        let (_, denied) =
            said_by("cmd.exe", &format!("/c (echo x > {own}) 2>nul && echo written || echo refused")).expect("it runs");
        assert_eq!(denied.trim(), "refused");
        // It knows nothing of the agent's own environment.
        let (_, names) = said_by("cmd.exe", "/c echo [%OWNRMM_PROOF%] [%PSModulePath%] [%TEMP%]").expect("it runs");
        let folder = Path::new(SYSTEM32).join(r"WindowsPowerShell\v1.0\Modules");
        let temp = r"C:\Windows\ServiceProfiles\LocalService\AppData\Local\Temp";
        let expected = format!("[%OWNRMM_PROOF%] [{}] [{temp}]", folder.display());
        assert!(names.trim().eq_ignore_ascii_case(&expected), "{names}");

        assert_eq!(said_by("cmd.exe", "/c exit 3"), Some((3, String::new())));
        assert_eq!(said_by("cmd.exe", r"/c dir C:\Windows\System32"), None);
        let started = Instant::now();
        assert_eq!(said_by("ping.exe", "-n 60 127.0.0.1"), None);
        assert!((ANSWER_MS..ANSWER_MS + 5_000).contains(&u64::try_from(started.elapsed().as_millis()).expect("short")));
        // What it leaves behind ends with it.
        let started = Instant::now();
        assert!(said_by("cmd.exe", "/c start /b ping.exe -n 61 127.0.0.1 >nul").is_some());
        assert!(started.elapsed() < Duration::from_secs(5));
    }

    #[test]
    #[ignore = "needs SYSTEM and an installed RustDesk"]
    fn pr_312_the_installed_rustdesk_is_asked() {
        let service = look();
        let program = service.program.clone().expect("a trusted program");
        let path = Path::new(&program.path);
        let (file, stamp) = hold(path).expect("held");
        assert_eq!(stamp, program.stamp);
        assert!(all_beside_is_the_systems(path.parent().expect("a folder")), "the folder");
        assert!(is_signed(&file, path), "the signature");
        assert!(has_id_file(), "the service's file");
        // Nobody can take its place now.
        assert!(std::fs::rename(path, path.with_extension("old")).is_err());
        assert!(std::fs::rename(path.parent().expect("a folder"), r"C:\Program Files\RustDesk-moved").is_err());
        drop(file);
        let started = Instant::now();
        let said = ask(&program, who_answers(PIPE).expect("the pipe"));
        // The ID itself is never written, also not here.
        println!(
            "version {:?}, digits {:?}, {} ms",
            service.version,
            said.as_ref().map(String::len),
            started.elapsed().as_millis()
        );
        assert!(said.is_ok(), "{:?}", said.err());
    }

    #[test]
    fn pr_312_6_q_265_id_of_rustdesk_open_reuses_persisted_cache_and_redacts_debug() {
        use ownrmm_agent_core::sim::{SimulatedRandom, SimulatedStorage};
        use ownrmm_proto::remote_access::RustDeskServiceState;

        use super::super::super::rustdesk_id::{ASK_AGAIN_MS, MIN_RUNNING_MS};

        let storage = Arc::new(SimulatedStorage::new());
        let rng = Arc::new(SimulatedRandom::new(77));
        let boot_id = Some("windows-boot-test-1".to_owned());
        let wall = 1_760_000_000_000_u64;
        let program = Program { path: r"C:\Program Files\RustDesk\RustDesk.exe".to_owned(), stamp: [9, 8, 7, 6] };
        let service = RustDeskService {
            state: RustDeskServiceState::Running,
            version: Some([1, 5, 5, 0]),
            program: Some(program.clone()),
        };

        // Seed a committed launch outcome into `rustdesk-id.cache` as a prior agent lifetime would have written.
        let mut prior = Ids::open(storage.as_ref(), boot_id.as_deref(), 0, wall);
        assert_eq!(prior.due(&service, boot_id.as_deref(), 0, wall), None);
        let due_prog =
            prior.due(&service, boot_id.as_deref(), MIN_RUNNING_MS, wall + MIN_RUNNING_MS).expect("prior due");
        let last = prior
            .commit_pre_launch(
                &due_prog,
                storage.as_ref(),
                rng.as_ref(),
                boot_id.clone(),
                MIN_RUNNING_MS,
                wall + MIN_RUNNING_MS,
            )
            .expect("pre-launch write")
            .expect("still current");
        prior.heard_and_persist(&due_prog, Ok("123456789".to_owned()), last, storage.as_ref(), rng.as_ref());
        drop(prior);

        // New IdOfRustDesk lifetime on the same boot immediately reuses the cached ID without launching,
        // even across a forward wall-clock jump, and never reveals the ID in Debug (`MT-271`).
        let reopened = IdOfRustDesk::open(
            Arc::clone(&storage) as Arc<dyn Storage>,
            Arc::clone(&rng) as Arc<dyn RandomSource>,
            boot_id,
            120_000,
            wall + 24 * 60 * 60 * 1_000,
        );
        assert!(!format!("{reopened:?}").contains("123456789"));
        assert_eq!(reopened.say(&service, 120_000, wall + 24 * 60 * 60 * 1_000), Some(Ok("123456789".to_owned())));
        assert_eq!(
            reopened.say(&service, MIN_RUNNING_MS + ASK_AGAIN_MS - 1, wall + 24 * 60 * 60 * 1_000),
            Some(Ok("123456789".to_owned()))
        );
    }
}
