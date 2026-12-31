//! The service's side of a notice before a restart (`docs/spec/patching.md`, `WU-85`, `WU-88`, `WU-130`, `WU-131`; `P3.2c`):
//! who is signed in, the agent's own program in their session as them, and the one pipe handle that it gets.
//!
//! Everything here runs on the one thread of [`NoticeThread`](ownrmm_agent_core::notice::NoticeThread). The process
//! belongs to the user, who can do anything to it. So nothing is ever copied out of it into the service, and nothing here
//! waits for it.

#![expect(unsafe_code, reason = "Win32 sessions, tokens, processes and pipes live under crates/ownrmm-agent/src/os/")]

use std::cell::Cell;
use std::ffi::c_void;
use std::mem::{self, size_of};
use std::path::{Path, PathBuf};
use std::ptr;

use ownrmm_agent_core::clock::{OsRandom, RandomSource as _};
use ownrmm_agent_core::notice::{Desk, Heard, Logon, NoStart, NoticeFault, NoticeId, Person, handle_description};
use windows_sys::Win32::Foundation::{
    DuplicateHandle, ERROR_FILE_NOT_FOUND, ERROR_NO_DATA, ERROR_NO_TOKEN, GetLastError, HANDLE, LUID, WAIT_OBJECT_0,
};
use windows_sys::Win32::Security::{
    CreateRestrictedToken, DISABLE_MAX_PRIVILEGE, GetTokenInformation, TOKEN_INFORMATION_CLASS, TOKEN_STATISTICS,
    TokenSessionId, TokenStatistics, WinLocalServiceSid, WinLocalSystemSid, WinNetworkServiceSid,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_WRITE_DATA, ReadFile};
use windows_sys::Win32::System::Environment::{CreateEnvironmentBlock, DestroyEnvironmentBlock};
use windows_sys::Win32::System::JobObjects::{
    CreateJobObjectW, JOB_OBJECT_LIMIT_ACTIVE_PROCESS, JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
    JOBOBJECT_EXTENDED_LIMIT_INFORMATION, JobObjectExtendedLimitInformation, SetInformationJobObject,
    TerminateJobObject,
};
use windows_sys::Win32::System::Pipes::{CreatePipe, PIPE_NOWAIT, SetNamedPipeHandleState};
use windows_sys::Win32::System::RemoteDesktop::{
    WTS_CURRENT_SERVER_HANDLE, WTS_SESSION_INFOW, WTS_SESSIONSTATE_UNLOCK, WTSActive, WTSEnumerateSessionsW,
    WTSFreeMemory, WTSINFOEXW, WTSListen, WTSQuerySessionInformationW, WTSQueryUserToken, WTSSessionInfoEx,
};
use windows_sys::Win32::System::Threading::{
    CREATE_UNICODE_ENVIRONMENT, CreateProcessAsUserW, DETACHED_PROCESS, DeleteProcThreadAttributeList,
    EXTENDED_STARTUPINFO_PRESENT, GetCurrentProcess, InitializeProcThreadAttributeList, LPPROC_THREAD_ATTRIBUTE_LIST,
    PROC_THREAD_ATTRIBUTE_JOB_LIST, PROCESS_INFORMATION, STARTUPINFOEXW, STARTUPINFOW, SetThreadDescription,
    UpdateProcThreadAttribute, WaitForSingleObject,
};

use super::acl::SidBuf;
use super::handle::{OwnedHandle, path_to_wide_null, to_wide_null};
use super::process::windows_system_directory;
use super::update::awake_ms;

/// Room for a few messages of 24 bytes. The user's process waits in its own write when it is full.
const PIPE_BYTES: u32 = 256;

/// What the service has of one process.
pub(super) struct Notice {
    /// Ends the process when it is closed, also when the service dies.
    job: OwnedHandle,
    process: OwnedHandle,
    /// The main thread, whose description tells the process its handle (`WU-86`).
    thread: OwnedHandle,
    /// The server end of the pipe, until the notice is ended.
    pipe: Option<OwnedHandle>,
    description: Vec<u16>,
}

/// The sessions of this PC.
pub(super) struct WindowsDesk {
    /// The program that shows the notice: this one.
    program: Option<PathBuf>,
    /// The last time that the clock gave.
    awake_ms: Cell<u64>,
}

impl WindowsDesk {
    pub(super) fn new() -> Self {
        Self { program: std::env::current_exe().ok(), awake_ms: Cell::new(0) }
    }
}

fn last_error() -> u32 {
    // SAFETY: the thread's own error code.
    unsafe { GetLastError() }
}

/// Reads a value of fixed size from a token.
fn token_value<T: Copy>(token: &OwnedHandle, class: TOKEN_INFORMATION_CLASS) -> Option<T> {
    let bytes = u32::try_from(size_of::<T>()).ok()?;
    // SAFETY: the callers ask for `TOKEN_STATISTICS` and `u32`, plain values for which zeros are valid.
    let mut value: T = unsafe { mem::zeroed() };
    let mut returned = 0;
    // SAFETY: `value` has room for `bytes` bytes, and the token is open for queries.
    let ok = unsafe {
        GetTokenInformation(token.raw(), class, ptr::from_mut(&mut value).cast::<c_void>(), bytes, &mut returned)
    };
    (ok != 0 && returned == bytes).then_some(value)
}

/// The logon that a token belongs to (`WU-131`).
fn logon_id(token: &OwnedHandle) -> Option<u64> {
    let LUID { LowPart, HighPart } = token_value::<TOKEN_STATISTICS>(token, TokenStatistics)?.AuthenticationId;
    Some(u64::from(HighPart.cast_unsigned()) << 32 | u64::from(LowPart))
}

/// Whether a token is that of a person, and not of Windows or one of its services.
fn is_person(token: &OwnedHandle) -> bool {
    let Ok(user) = SidBuf::user_of(token.raw()) else { return false };
    [WinLocalSystemSid, WinLocalServiceSid, WinNetworkServiceSid]
        .into_iter()
        .all(|known| SidBuf::well_known(known).is_ok_and(|sid| !sid.equals(user.as_psid())))
}

/// The token of whoever is signed in to a session, or the error of Windows.
fn user_token(session: u32) -> Result<OwnedHandle, u32> {
    let mut raw: HANDLE = ptr::null_mut();
    // SAFETY: `raw` is a valid out-pointer, and the handle is owned below.
    if unsafe { WTSQueryUserToken(session, &mut raw) } == 0 {
        return Err(last_error());
    }
    OwnedHandle::new(raw).ok_or(0)
}

/// What Windows says of a session beside its token.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SessionState {
    has_user_name: bool,
    is_active: bool,
    flags: u32,
}

fn session_state(session: u32) -> Option<SessionState> {
    let mut raw: *mut u16 = ptr::null_mut();
    let mut bytes = 0;
    // SAFETY: both out-pointers are valid. Windows allocates the answer, which is freed below.
    let ok = unsafe {
        WTSQuerySessionInformationW(WTS_CURRENT_SERVER_HANDLE, session, WTSSessionInfoEx, &mut raw, &mut bytes)
    };
    if ok == 0 || raw.is_null() {
        return None;
    }
    // SAFETY: the answer is read only if it is long enough, and unaligned.
    let answer =
        (bytes as usize >= size_of::<WTSINFOEXW>()).then(|| unsafe { ptr::read_unaligned(raw.cast::<WTSINFOEXW>()) });
    // SAFETY: Windows allocated it for this call.
    unsafe { WTSFreeMemory(raw.cast::<c_void>()) };
    let answer = answer.filter(|answer| answer.Level == 1)?;
    // SAFETY: level 1 says which member of the union is there.
    let level1 = unsafe { answer.Data.WTSInfoExLevel1 };
    Some(SessionState {
        has_user_name: level1.UserName.first().is_some_and(|unit| *unit != 0),
        is_active: level1.SessionState == WTSActive,
        flags: level1.SessionFlags.cast_unsigned(),
    })
}

/// Who is in a session, by the rules of `WU-131`. An error says that the sessions have to be listed again.
fn who_is_there(
    session: u32,
    token: Result<Option<u64>, u32>,
    state: Option<SessionState>,
) -> Result<Option<Person>, ()> {
    // Locked, disconnected and unknown are all *away* (`WU-77`).
    let is_away = !state.is_some_and(|state| state.is_active && state.flags == WTS_SESSIONSTATE_UNLOCK);
    let unreachable = Person { logon: Logon { session, id: 0 }, is_away, is_reachable: false };
    match token {
        Ok(Some(id)) => Ok(Some(Person { logon: Logon { session, id }, is_away, is_reachable: true })),
        Ok(None) => Ok(Some(unreachable)),
        // Nobody, if both say so. During a sign-in the name can be there before the token is.
        Err(ERROR_NO_TOKEN) if state.is_some_and(|state| !state.has_user_name) => Ok(None),
        // The session went while we asked.
        Err(ERROR_FILE_NOT_FOUND) => Err(()),
        Err(_) => Ok(Some(unreachable)),
    }
}

/// The sessions that can have a user: not that of the services, and not a listener.
fn sessions() -> Option<Vec<u32>> {
    let mut raw: *mut WTS_SESSION_INFOW = ptr::null_mut();
    let mut count = 0;
    // SAFETY: both out-pointers are valid. Windows allocates the list, which is freed below.
    let ok = unsafe { WTSEnumerateSessionsW(WTS_CURRENT_SERVER_HANDLE, 0, 1, &mut raw, &mut count) };
    if ok == 0 || raw.is_null() {
        return None;
    }
    // SAFETY: Windows wrote `count` entries, and they are copied before the list is freed.
    let entries = unsafe { std::slice::from_raw_parts(raw, count as usize) };
    let ids = entries.iter().filter(|entry| entry.State != WTSListen && entry.SessionId != 0);
    let ids = ids.map(|entry| entry.SessionId).collect();
    // SAFETY: Windows allocated it for this call.
    unsafe { WTSFreeMemory(raw.cast::<c_void>()) };
    Some(ids)
}

/// The user's own environment (`WU-85`, item 2).
struct Environment(*mut c_void);

impl Environment {
    fn of(token: &OwnedHandle) -> Option<Self> {
        let mut block = ptr::null_mut();
        // SAFETY: `block` is a valid out-pointer. Nothing is inherited from the service.
        let ok = unsafe { CreateEnvironmentBlock(&mut block, token.raw(), 0) };
        (ok != 0 && !block.is_null()).then_some(Self(block))
    }
}

impl Drop for Environment {
    fn drop(&mut self) {
        // SAFETY: it was made by `CreateEnvironmentBlock` and is freed once.
        unsafe { DestroyEnvironmentBlock(self.0) };
    }
}

/// An attribute list that puts the new process in one job from its first moment (`WU-85`, item 4).
pub(super) struct InJob {
    list: Vec<usize>,
    /// The list points at this.
    _job: Box<HANDLE>,
}

impl InJob {
    pub(super) fn new(job: &OwnedHandle) -> Option<Self> {
        let mut bytes = 0;
        // SAFETY: only asks for the size.
        unsafe { InitializeProcThreadAttributeList(ptr::null_mut(), 1, 0, &mut bytes) };
        let mut list = vec![0_usize; bytes.div_ceil(size_of::<usize>()).max(1)];
        // SAFETY: `list` is aligned and has the size that Windows asked for.
        if unsafe { InitializeProcThreadAttributeList(list.as_mut_ptr().cast(), 1, 0, &mut bytes) } == 0 {
            return None;
        }
        let mut this = Self { list, _job: Box::new(job.raw()) };
        let handle: *const HANDLE = &raw const *this._job;
        // SAFETY: the list is initialized, and what it points at lives as long as it does.
        let ok = unsafe {
            UpdateProcThreadAttribute(
                this.raw(),
                0,
                PROC_THREAD_ATTRIBUTE_JOB_LIST as usize,
                handle.cast::<c_void>(),
                size_of::<HANDLE>(),
                ptr::null_mut(),
                ptr::null(),
            )
        };
        (ok != 0).then_some(this)
    }

    pub(super) fn raw(&mut self) -> LPPROC_THREAD_ATTRIBUTE_LIST {
        self.list.as_mut_ptr().cast()
    }
}

impl Drop for InJob {
    fn drop(&mut self) {
        // SAFETY: the list was initialized in `new`, and this is the only place that deletes it.
        unsafe { DeleteProcThreadAttributeList(self.raw()) };
    }
}

/// A job for one process, which ends with the last handle to it.
fn job_for_one() -> Option<OwnedHandle> {
    // SAFETY: no name, no inheritance, the default access list.
    let job = OwnedHandle::new(unsafe { CreateJobObjectW(ptr::null(), ptr::null()) })?;
    // SAFETY: a plain structure for which zeros are valid.
    let mut limits: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = unsafe { mem::zeroed() };
    limits.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE | JOB_OBJECT_LIMIT_ACTIVE_PROCESS;
    limits.BasicLimitInformation.ActiveProcessLimit = 1;
    // SAFETY: the structure belongs to the class that is named, and has its size.
    let ok = unsafe {
        SetInformationJobObject(
            job.raw(),
            JobObjectExtendedLimitInformation,
            ptr::from_ref(&limits).cast::<c_void>(),
            u32::try_from(size_of::<JOBOBJECT_EXTENDED_LIMIT_INFORMATION>()).unwrap_or(0),
        )
    };
    (ok != 0).then_some(job)
}

/// Makes the pipe, keeps its server end and gives `process` the other one, for writing alone (`WU-130`). Gives the end that
/// stays, and the value of the handle over there.
pub(super) fn hand_over_pipe(process: HANDLE) -> Option<(OwnedHandle, u64)> {
    let (mut read, mut write): (HANDLE, HANDLE) = (ptr::null_mut(), ptr::null_mut());
    // SAFETY: both out-pointers are valid. Without attributes neither handle can be inherited.
    if unsafe { CreatePipe(&mut read, &mut write, ptr::null(), PIPE_BYTES) } == 0 {
        return None;
    }
    let (read, write) = (OwnedHandle::new(read)?, OwnedHandle::new(write)?);
    // `WU-88`: a read of ours answers at once, whatever is there. A look before the read would not be enough: it also counts
    // the bytes of a write that still waits for room, and whoever made that write can take it back before we read.
    // SAFETY: our own end of the pipe, and a valid mode.
    if unsafe { SetNamedPipeHandleState(read.raw(), &PIPE_NOWAIT, ptr::null(), ptr::null()) } == 0 {
        return None;
    }
    let mut theirs: HANDLE = ptr::null_mut();
    // SAFETY: `write` is ours and open, `process` is open with every right, and `theirs` is a value in that process.
    let ok = unsafe { DuplicateHandle(GetCurrentProcess(), write.raw(), process, &mut theirs, FILE_WRITE_DATA, 0, 0) };
    // Our own copy of their end goes here, so that the pipe breaks when nobody over there holds it any more.
    (ok != 0 && !theirs.is_null()).then(|| (read, theirs.addr() as u64))
}

/// Starts `program` as the user of `token`, in the session of that token.
fn start_as(token: &OwnedHandle, program: &Path, argument: &str) -> Result<Notice, NoticeFault> {
    let quoted = || Some(format!("\"{}\" notice {argument}", program.to_str()?));
    let prepared = (|| {
        let mut limited: HANDLE = ptr::null_mut();
        // SAFETY: `token` is a primary token with every right, and nothing but its privileges is taken away.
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
        let job = job_for_one()?;
        let in_job = InJob::new(&job)?;
        Some((
            limited,
            Environment::of(token)?,
            job,
            in_job,
            path_to_wide_null(program).ok()?,
            to_wide_null(&quoted()?).ok()?,
            to_wide_null(&windows_system_directory().ok()?).ok()?,
            to_wide_null(r"winsta0\default").ok()?,
        ))
    })();
    let Some((limited, environment, job, mut in_job, path, mut line, directory, mut desktop)) = prepared else {
        return Err(NoticeFault::NotStarted);
    };
    // SAFETY: plain structures for which zeros are valid.
    let (mut startup, mut started): (STARTUPINFOEXW, PROCESS_INFORMATION) = unsafe { (mem::zeroed(), mem::zeroed()) };
    startup.StartupInfo.cb = u32::try_from(size_of::<STARTUPINFOEXW>()).unwrap_or(0);
    startup.StartupInfo.lpDesktop = desktop.as_mut_ptr();
    startup.lpAttributeList = in_job.raw();
    // SAFETY: every pointer is valid for the call, the strings end with a zero, `line` can be written to, and no handle is
    // inherited.
    let ok = unsafe {
        CreateProcessAsUserW(
            limited.raw(),
            path.as_ptr(),
            line.as_mut_ptr(),
            ptr::null(),
            ptr::null(),
            0,
            CREATE_UNICODE_ENVIRONMENT | DETACHED_PROCESS | EXTENDED_STARTUPINFO_PRESENT,
            environment.0,
            directory.as_ptr(),
            ptr::from_ref(&startup).cast::<STARTUPINFOW>(),
            &mut started,
        )
    };
    let handles = (OwnedHandle::new(started.hProcess), OwnedHandle::new(started.hThread));
    let (true, (Some(process), Some(thread))) = (ok != 0, handles) else { return Err(NoticeFault::NotStarted) };
    // Without a pipe the notice has failed, and its process is ended and waited for like any other (`WU-134`).
    let (pipe, theirs) = hand_over_pipe(process.raw()).unzip();
    let description =
        theirs.and_then(|theirs| to_wide_null(&handle_description(theirs)).ok()).unwrap_or_else(|| vec![0]);
    Ok(Notice { job, process, thread, pipe, description })
}

impl Desk for WindowsDesk {
    type Notice = Notice;

    fn awake_ms(&self) -> u64 {
        // Without a clock no time passes. Then nothing is fresh for long, and so nothing restarts.
        self.awake_ms.set(awake_ms().unwrap_or(self.awake_ms.get()));
        self.awake_ms.get()
    }

    fn new_id(&mut self) -> Option<NoticeId> {
        let mut id = [0; 16];
        OsRandom.fill_bytes(&mut id).ok().map(|()| NoticeId(id))
    }

    fn people(&mut self) -> Option<Vec<Person>> {
        let mut people = Vec::new();
        for session in sessions()? {
            let token = user_token(session).map(|token| logon_id(&token).filter(|id| *id != 0 && is_person(&token)));
            people.extend(who_is_there(session, token, session_state(session)).ok()?);
        }
        Some(people)
    }

    fn start(&mut self, who: Logon, argument: &str) -> Result<Notice, NoStart> {
        let failed = NoStart::Failed(NoticeFault::NotStarted);
        let program = self.program.as_ref().ok_or(failed)?;
        let token = match user_token(who.session) {
            Ok(token) => token,
            Err(ERROR_NO_TOKEN | ERROR_FILE_NOT_FOUND) => return Err(NoStart::Gone),
            Err(_) => return Err(NoStart::Failed(NoticeFault::Unreachable)),
        };
        // Somebody else may have signed in since the sessions were listed.
        if logon_id(&token) != Some(who.id) {
            return Err(NoStart::Gone);
        }
        if token_value::<u32>(&token, TokenSessionId) != Some(who.session) || !is_person(&token) {
            return Err(failed);
        }
        start_as(&token, program, argument).map_err(NoStart::Failed)
    }

    fn point(&mut self, notice: &mut Notice) {
        // SAFETY: the thread's handle has every right, and the text ends with a zero. If it fails, the process never learns
        // its handle, and the notice fails in time.
        let _ = unsafe { SetThreadDescription(notice.thread.raw(), notice.description.as_ptr()) };
    }

    fn listen(&mut self, notice: &mut Notice, buffer: &mut [u8]) -> Heard {
        let Some(pipe) = &notice.pipe else { return Heard::Broken };
        let count = u32::try_from(buffer.len()).unwrap_or(0);
        let mut read = 0;
        // SAFETY: `buffer` has room for `count` bytes. Our end of the pipe never waits (`hand_over_pipe`).
        let ok = unsafe { ReadFile(pipe.raw(), buffer.as_mut_ptr(), count, &mut read, ptr::null_mut()) };
        match (ok != 0, read) {
            (true, 0) => Heard::Nothing,
            (true, read) => Heard::Bytes(read as usize),
            (false, _) if last_error() == ERROR_NO_DATA => Heard::Nothing,
            (false, _) => Heard::Broken,
        }
    }

    fn has_ended(&mut self, notice: &mut Notice) -> bool {
        // SAFETY: the handle is open, and this does not wait.
        unsafe { WaitForSingleObject(notice.process.raw(), 0) == WAIT_OBJECT_0 }
    }

    fn end(&mut self, notice: &mut Notice) {
        notice.pipe = None;
        // SAFETY: our own job, which holds this one process.
        unsafe { TerminateJobObject(notice.job.raw(), 0) };
    }
}

#[cfg(test)]
mod tests {
    use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD, GetHandleInformation};
    use windows_sys::Win32::Storage::FileSystem::{WRITE_DAC, WriteFile};
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use windows_sys::Win32::System::RemoteDesktop::{WTS_SESSIONSTATE_LOCK, WTS_SESSIONSTATE_UNKNOWN};

    use std::os::windows::io::AsRawHandle as _;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
    use std::time::{Duration, Instant};
    use windows_sys::Win32::System::IO::CancelSynchronousIo;

    use super::super::tests::handle_activity_shared;
    use super::*;

    const HERE: SessionState = SessionState { has_user_name: true, is_active: true, flags: WTS_SESSIONSTATE_UNLOCK };

    #[test]
    fn wu_131_in_doubt_somebody_is_there_and_away() {
        let person =
            |id, is_away, is_reachable| Ok(Some(Person { logon: Logon { session: 3, id }, is_away, is_reachable }));
        let who = |token, state| who_is_there(3, token, state);
        assert_eq!(who(Ok(Some(9)), Some(HERE)), person(9, false, true));
        for state in [
            None,
            Some(SessionState { is_active: false, ..HERE }),
            Some(SessionState { flags: WTS_SESSIONSTATE_LOCK, ..HERE }),
            Some(SessionState { flags: WTS_SESSIONSTATE_UNKNOWN, ..HERE }),
        ] {
            assert_eq!(who(Ok(Some(9)), state), person(9, true, true), "{state:?}");
        }
        // Nobody, only if the token and the name both say so.
        let no_name = SessionState { has_user_name: false, ..HERE };
        assert_eq!(who(Err(ERROR_NO_TOKEN), Some(no_name)), Ok(None));
        assert_eq!(who(Err(ERROR_NO_TOKEN), Some(HERE)), person(0, false, false), "a sign-in is under way");
        assert_eq!(who(Err(ERROR_NO_TOKEN), None), person(0, true, false));
        for error in [0, ERROR_ACCESS_DENIED, ERROR_PRIVILEGE_NOT_HELD] {
            assert_eq!(who(Err(error), Some(no_name)), person(0, false, false), "error {error}");
        }
        assert_eq!(who(Ok(None), Some(HERE)), person(0, false, false), "a token that is no person's");
        assert_eq!(who(Err(ERROR_FILE_NOT_FOUND), None), Err(()), "it went while we asked");
    }

    #[test]
    fn wu_130_the_handle_writes_and_does_nothing_else() {
        let _handles = handle_activity_shared();
        // SAFETY: a pseudo-handle to this process, which stands in for the user's.
        let this = unsafe { GetCurrentProcess() };
        let (ours, theirs) = hand_over_pipe(this).expect("a pipe");
        let theirs = OwnedHandle::new(ptr::with_exposed_provenance_mut(theirs as usize)).expect("a handle");
        let (mut buffer, mut count, mut flags) = ([0_u8; 24], 0, u32::MAX);
        let denied = |ok: i32, what: &str| {
            let error = last_error();
            assert!(ok == 0 && error == ERROR_ACCESS_DENIED, "{what}: {ok}, error {error}");
        };
        // SAFETY: every pointer is valid for its call, and both handles are open.
        unsafe {
            denied(ReadFile(theirs.raw(), buffer.as_mut_ptr(), 24, &mut count, ptr::null_mut()), "read");
            let none = ptr::null_mut();
            denied(PeekNamedPipe(theirs.raw(), none, 0, ptr::null_mut(), &mut count, ptr::null_mut()), "look");
            denied(SetNamedPipeHandleState(theirs.raw(), &PIPE_NOWAIT, ptr::null(), ptr::null()), "change the mode");
            for access in [FILE_WRITE_DATA | WRITE_DAC, 0x8000_0000, 0x4000_0000] {
                let mut more = ptr::null_mut();
                denied(DuplicateHandle(this, theirs.raw(), this, &mut more, access, 0, 0), "get more rights");
            }
            assert_ne!(GetHandleInformation(theirs.raw(), &mut flags), 0);
            assert_eq!(flags, 0, "it can be inherited");
            assert_ne!(WriteFile(theirs.raw(), [7_u8; 24].as_ptr(), 24, &mut count, ptr::null_mut()), 0);
        }
        let mut desk = WindowsDesk::new();
        let mut notice = stand_in(ours);
        assert_eq!(desk.listen(&mut notice, &mut buffer[..10]), Heard::Bytes(10));
        assert_eq!(desk.listen(&mut notice, &mut buffer), Heard::Bytes(14));
        assert_eq!(desk.listen(&mut notice, &mut buffer), Heard::Nothing);
        // `WU-88`: the service holds no copy of the other end, so the pipe breaks with the last of theirs. What was
        // written before that is still read.
        // SAFETY: as above.
        assert_ne!(unsafe { WriteFile(theirs.raw(), [7_u8; 3].as_ptr(), 3, &mut count, ptr::null_mut()) }, 0);
        drop(theirs);
        assert_eq!(desk.listen(&mut notice, &mut buffer), Heard::Bytes(3));
        assert_eq!(desk.listen(&mut notice, &mut buffer), Heard::Broken);
        assert!(!desk.has_ended(&mut notice));
    }

    /// Somebody writes more than the pipe holds, so that the write waits, and takes it back at the worst moment.
    ///
    /// How long a look takes says nothing: a busy machine keeps any thread from running for seconds, this one too. So the
    /// writer writes again only after two more looks have come back. A look that waits for that next write then never comes
    /// back, and every other one does, however late.
    #[test]
    fn wu_88_no_read_waits_for_a_write_that_is_taken_back() {
        const NEVER: Duration = Duration::from_secs(60);
        let _handles = handle_activity_shared();
        // SAFETY: a pseudo-handle to this process.
        let (ours, theirs) = hand_over_pipe(unsafe { GetCurrentProcess() }).expect("a pipe");
        let theirs = OwnedHandle::new(ptr::with_exposed_provenance_mut(theirs as usize)).expect("a handle");
        let is_over = Arc::new(AtomicBool::new(false));
        let (looks, writes) = (Arc::new(AtomicU64::new(0)), Arc::new(AtomicU64::new(0)));
        let reader = std::thread::spawn({
            let (is_over, looks) = (Arc::clone(&is_over), Arc::clone(&looks));
            move || {
                let (mut desk, mut notice, mut buffer) = (WindowsDesk::new(), stand_in(ours), [0_u8; 256]);
                while !is_over.load(Ordering::SeqCst) && desk.listen(&mut notice, &mut buffer) != Heard::Broken {
                    looks.fetch_add(1, Ordering::SeqCst);
                }
                // Their two threads can wait for each other for good (seen on Windows 11). Our end goes here, and the broken
                // pipe sets them free.
            }
        });
        let writer = std::thread::spawn({
            let (is_over, looks, writes) = (Arc::clone(&is_over), Arc::clone(&looks), Arc::clone(&writes));
            move || {
                let bytes = vec![7_u8; 1024 * 1024];
                while !is_over.load(Ordering::SeqCst) {
                    let mut count = 0;
                    // SAFETY: this thread owns the handle, and the bytes are there.
                    unsafe { WriteFile(theirs.raw(), bytes.as_ptr(), 1024 * 1024, &mut count, ptr::null_mut()) };
                    writes.fetch_add(1, Ordering::SeqCst);
                    // The look that was under way, and one more.
                    let enough = looks.load(Ordering::SeqCst) + 2;
                    while looks.load(Ordering::SeqCst) < enough && !is_over.load(Ordering::SeqCst) {
                        std::thread::yield_now();
                    }
                }
                // The other end goes here, which also sets a look free that waits.
            }
        });
        let canceller = std::thread::spawn(move || {
            while !writer.is_finished() {
                // SAFETY: the handle of the writer's thread, which is open until it is joined below.
                unsafe { CancelSynchronousIo(writer.as_raw_handle()) };
                std::thread::yield_now();
            }
            writer.join().expect("the writer");
        });
        let (begin, mut last) = (Instant::now(), (0, Instant::now()));
        let hangs = loop {
            std::thread::sleep(Duration::from_millis(20));
            let now = looks.load(Ordering::SeqCst);
            if now == last.0 {
                if last.1.elapsed() > NEVER {
                    break true;
                }
                continue;
            }
            // It ends well only here, where a look has just come back.
            last = (now, Instant::now());
            let (passed, writes) = (begin.elapsed(), writes.load(Ordering::SeqCst));
            if passed > Duration::from_secs(3) && (writes >= 500 || passed > NEVER) {
                break false;
            }
        };
        is_over.store(true, Ordering::SeqCst);
        canceller.join().expect("the canceller");
        reader.join().expect("the reader");
        let (looks, writes) = (looks.load(Ordering::SeqCst), writes.load(Ordering::SeqCst));
        println!("{looks} looks, {writes} writes taken back");
        assert!(!hangs, "after {looks} looks and {writes} writes a look did not come back");
        assert!(writes > 0);
    }

    /// A notice whose process is this one, and whose job is empty.
    fn stand_in(pipe: OwnedHandle) -> Notice {
        let copy = |handle: HANDLE| {
            let mut out = ptr::null_mut();
            // SAFETY: pseudo-handles of this process and thread, and a valid out-pointer.
            unsafe { DuplicateHandle(GetCurrentProcess(), handle, GetCurrentProcess(), &mut out, 0, 0, 2) };
            OwnedHandle::new(out).expect("a copy")
        };
        // SAFETY: a pseudo-handle.
        let this = unsafe { GetCurrentProcess() };
        Notice {
            job: job_for_one().expect("a job"),
            process: copy(this),
            thread: copy(this),
            pipe: Some(pipe),
            description: vec![0],
        }
    }

    #[test]
    fn wu_84_without_its_service_the_program_shows_nothing() {
        for args in [&[][..], &["x".to_owned()][..], &["x".to_owned(), "y".to_owned()][..]] {
            assert!(!super::super::run_notice(args));
        }
    }
}
