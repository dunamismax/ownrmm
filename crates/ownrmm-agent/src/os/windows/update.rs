//! The Windows side of the agent's own update, up to the hand-over (`docs/spec/self-update.md`, `UP-8`, `UP-9`): the update
//! folder, the candidate's file, its self-check, and the commands about the update record.
//!
//! The swap and the recovery service are `P4.5c`. Until then [`UpdateBackend::hand_over`] refuses, and only a build with the
//! development release key has a backend at all.

#![expect(unsafe_code, reason = "Win32 calls for free space, awake time and the installer's mutex live under src/os/")]

use std::fs::{self, OpenOptions};
use std::io::{self, Read, Write};
use std::os::windows::ffi::OsStrExt as _;
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::process::CommandExt as _;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use ownrmm_agent_core::clock::{OsRandom, SystemWallClock, WallClock};
use ownrmm_agent_core::os::{KeyCustody as _, KeySlot, Storage, StorageError, TempWriteHandle};
use ownrmm_agent_core::uninstall::generate_report_id;
use ownrmm_agent_core::update::{
    CandidateFile, NewRecordRequest, UpdateBackend, can_read_within, knows, unreadable_state,
};
use ownrmm_proto::encoding::Version;
use ownrmm_proto::manifest::{ReleaseManifest, trusted_release_keys};
use ownrmm_proto::update::{SELF_CHECK_BYTES, SelfCheckAnswer, UpdateFailure};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, GetLastError};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetDiskFreeSpaceExW, SYNCHRONIZE,
};
use windows_sys::Win32::System::Services::{SERVICE_RUNNING, SERVICE_START_PENDING};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, OpenMutexW};
use windows_sys::Win32::System::WindowsProgramming::QueryUnbiasedInterruptTime;

use super::dpapi::WindowsDpapiKeyCustody;
use super::handle::{OwnedHandle, to_wide_null};
use super::process::windows_system_directory;
use super::service::{query_service_current_state, wake_service};
use super::storage::WindowsStorage;
use super::uninstall::resolve_state_dir;
use crate::os::config::{MAX_CONFIG_BYTES, ServiceConfig};
use crate::os::update_local;

/// The candidate's fixed name in the update folder (`UP-8`).
const CANDIDATE: &str = "candidate.exe";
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

/// The update folder: beside the program's folder, because the package empties that one (`PK-12`).
fn update_folder(program: &Path) -> Option<PathBuf> {
    let folder = program.parent()?;
    let mut name = folder.file_name()?.to_owned();
    name.push(" Update");
    Some(folder.parent()?.join(name))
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

/// A candidate that runs its self-check.
#[derive(Debug)]
struct Checking {
    child: Child,
    printed: Option<JoinHandle<io::Result<Vec<u8>>>>,
}

/// The agent's own update on Windows.
#[derive(Debug)]
pub(super) struct WindowsUpdates {
    program: PathBuf,
    folder: PathBuf,
    state_dir: PathBuf,
    checking: Option<Checking>,
}

impl WindowsUpdates {
    /// For the service whose program lies here.
    pub(super) fn new(program: PathBuf, state_dir: PathBuf) -> Option<Self> {
        let folder = update_folder(&program)?;
        Some(Self { program, folder, state_dir, checking: None })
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
        match storage.remove_file(CANDIDATE) {
            Ok(()) | Err(StorageError::NotFound) => {}
            Err(error) => return Err(as_io(error)),
        }
        let handle = storage.create_temp(CANDIDATE).map_err(as_io)?;
        Ok(Box::new(Candidate { handle, path: self.folder.join(CANDIDATE) }))
    }

    fn discard(&mut self) -> bool {
        self.stop_self_check();
        if !self.folder.exists() {
            return true;
        }
        self.storage()
            .is_ok_and(|storage| matches!(storage.remove_file(CANDIDATE), Ok(()) | Err(StorageError::NotFound)))
    }

    fn installer_at_work(&self) -> bool {
        let Ok(name) = to_wide_null(INSTALLER_MUTEX) else { return true };
        // SAFETY: `name` ends with a zero. The handle is closed when `OwnedHandle` is dropped.
        let raw = unsafe { OpenMutexW(SYNCHRONIZE, 0, name.as_ptr()) };
        // SAFETY: the thread's own error code, read right after the call.
        let code = unsafe { GetLastError() };
        // One that is there and cannot be opened is there.
        OwnedHandle::new(raw).is_some() || code != ERROR_FILE_NOT_FOUND
    }

    fn start_self_check(&mut self) -> io::Result<()> {
        self.stop_self_check();
        let system = windows_system_directory().map_err(|error| io::Error::other(error.to_string()))?;
        let windows = Path::new(&system).parent().map(Path::to_path_buf).unwrap_or_default();
        // Fixed arguments, nothing from the server, and no environment but what Windows itself needs.
        let mut child = Command::new(self.folder.join(CANDIDATE))
            .arg("update-check")
            .arg("--state-dir")
            .arg(&self.state_dir)
            .env_clear()
            .env("SystemRoot", windows)
            .current_dir(&system)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .creation_flags(CREATE_NO_WINDOW)
            .spawn()?;
        let printed = child.stdout.take().map(|stdout| {
            thread::spawn(move || {
                let mut printed = Vec::new();
                // One byte more than an answer may have, so that a longer one is refused and not cut.
                stdout.take(SELF_CHECK_BYTES as u64 + 1).read_to_end(&mut printed)?;
                Ok(printed)
            })
        });
        self.checking = Some(Checking { child, printed });
        Ok(())
    }

    fn poll_self_check(&mut self) -> Option<io::Result<Vec<u8>>> {
        let Some(checking) = &mut self.checking else { return Some(Err(io::ErrorKind::NotFound.into())) };
        let status = match checking.child.try_wait() {
            Ok(None) => return None,
            Ok(Some(status)) => status,
            Err(error) => {
                self.stop_self_check();
                return Some(Err(error));
            }
        };
        let printed = self.checking.take().and_then(|checking| checking.printed);
        if !status.success() {
            return Some(Err(io::ErrorKind::Other.into()));
        }
        // The process has ended, so its end of the pipe is closed.
        let read = printed.map(JoinHandle::join);
        Some(match read {
            Some(Ok(printed)) => printed,
            _ => Err(io::ErrorKind::Other.into()),
        })
    }

    fn stop_self_check(&mut self) {
        if let Some(mut checking) = self.checking.take() {
            let _ = checking.child.kill();
            let _ = checking.child.wait();
        }
    }

    fn unreadable_here(&mut self) -> Vec<String> {
        // If the folder itself cannot be opened, nothing is excused.
        cannot_read(&self.state_dir).unwrap_or_default()
    }

    fn hand_over(&mut self, _manifest: &ReleaseManifest) -> Result<(), UpdateFailure> {
        // `P4.5c` lays the copies and the transaction record ready here, and starts the recovery service.
        Err(UpdateFailure::NotPrepared)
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
    Ok(update_local::describe(&storage, version, &keys))
}

/// `ownrmm-agent updates new-record`.
///
/// # Errors
///
/// A text for the administrator.
pub fn new_record(service_name: &str, state_dir: Option<&Path>, retired_keys: Vec<String>) -> Result<String, String> {
    let storage = open(&resolve_state_dir(service_name, state_dir))?;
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

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};

    use ownrmm_agent_core::sim::SimulatedRandom;

    use super::super::acl::{
        AclPolicy, SDDL_PROGRAM_DIR, create_protected_dir, is_current_process_local_system, verify_path_custody,
    };
    use super::super::inspect::verify_non_admin_denied;
    use super::super::tests::handle_activity_shared;
    use super::*;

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
            WindowsUpdates::new(self.0.join("ownrmm-agent.exe"), self.0.join("state")).expect("a folder")
        }
    }

    impl Drop for Place {
        fn drop(&mut self) {
            let mut beside = self.0.as_os_str().to_owned();
            beside.push(" Update");
            let _ = fs::remove_dir_all(beside);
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
        let path = updates.folder.join(CANDIDATE);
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
        assert!(!updates.folder.join(CANDIDATE).exists(), "a program that has ended can be deleted");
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
}
