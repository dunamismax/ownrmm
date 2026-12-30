//! The service `RustDesk` and the version of its program, on Windows (`docs/spec/protocol.md`, `PR-311`; `P4.1a`).
//!
//! What counts is decided in `os/rustdesk_service.rs`. Nothing is started here, and no file of RustDesk's configuration is
//! opened.

#![expect(unsafe_code, reason = "Win32 service and version FFI live exclusively under crates/ownrmm-agent/src/os/")]

use std::ffi::c_void;
use std::mem::size_of;
use std::path::Path;
use std::ptr;

use ownrmm_proto::remote_access::RustDeskServiceState;
use windows_sys::Win32::Foundation::{ERROR_SERVICE_DOES_NOT_EXIST, FreeLibrary, GENERIC_READ, GetLastError, HMODULE};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_SHARE_READ, GetDriveTypeW,
    GetFileInformationByHandle, OPEN_EXISTING, READ_CONTROL, VS_FIXEDFILEINFO,
};
use windows_sys::Win32::System::LibraryLoader::{GetProcAddress, LOAD_LIBRARY_SEARCH_SYSTEM32, LoadLibraryExW};
use windows_sys::Win32::System::Services::{
    OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW, QueryServiceConfigW, QueryServiceStatus, SC_MANAGER_CONNECT,
    SERVICE_CONTINUE_PENDING, SERVICE_PAUSE_PENDING, SERVICE_PAUSED, SERVICE_QUERY_CONFIG, SERVICE_QUERY_STATUS,
    SERVICE_RUNNING, SERVICE_START_PENDING, SERVICE_STATUS, SERVICE_STOP_PENDING, SERVICE_STOPPED,
};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;
use windows_sys::core::PCWSTR;

use super::super::rustdesk_service::{Program, RustDeskService, SERVICE_NAME, program_of, version_parts};
use super::acl::{AclPolicy, open_no_follow, verify_ancestors, verify_handle_custody};
use super::handle::{OwnedHandle, OwnedScHandle, path_to_wide_null, to_wide_null, wide_ptr_to_string};

/// No version resource is near this.
const MAX_VERSION_BYTES: u32 = 256 * 1024;
/// `VS_FIXEDFILEINFO` says that it is one.
const FIXED_INFO_SIGNATURE: u32 = 0xFEEF_04BD;

/// What Windows says of the service now.
#[must_use]
pub fn look() -> RustDeskService {
    look_at(SERVICE_NAME)
}

fn look_at(name: &str) -> RustDeskService {
    let service = match open(name) {
        Ok(service) => service,
        Err(ERROR_SERVICE_DOES_NOT_EXIST) => return RustDeskService::only(RustDeskServiceState::NotRegistered),
        Err(_) => return RustDeskService::only(RustDeskServiceState::Unknown),
    };
    let program = config(&service).and_then(|(line, account)| program_of(&line, &account)).and_then(|path| {
        let (_file, stamp) = hold(Path::new(&path))?;
        Some(Program { path, stamp })
    });
    let version = program.as_ref().and_then(|program| file_version(&program.path));
    RustDeskService { state: state(&service), version, program }
}

fn last_error() -> u32 {
    // SAFETY: reads the error of this thread.
    unsafe { GetLastError() }
}

fn open(name: &str) -> Result<OwnedScHandle, u32> {
    // SAFETY: null names mean this machine and its active database.
    let manager = OwnedScHandle::new(unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT) })
        .ok_or_else(last_error)?;
    let wide = to_wide_null(name).map_err(|_| ERROR_SERVICE_DOES_NOT_EXIST)?;
    // SAFETY: `manager` is open and `wide` ends with a zero. The service stays open without the manager.
    let raw = unsafe { OpenServiceW(manager.raw(), wide.as_ptr(), SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG) };
    OwnedScHandle::new(raw).ok_or_else(last_error)
}

fn state(service: &OwnedScHandle) -> RustDeskServiceState {
    let mut status = SERVICE_STATUS::default();
    // SAFETY: `service` is open for its status, and `status` is the structure that the call fills.
    if unsafe { QueryServiceStatus(service.raw(), &mut status) } == 0 {
        return RustDeskServiceState::Unknown;
    }
    match status.dwCurrentState {
        SERVICE_RUNNING => RustDeskServiceState::Running,
        SERVICE_STOPPED => RustDeskServiceState::Stopped,
        SERVICE_START_PENDING | SERVICE_CONTINUE_PENDING => RustDeskServiceState::StartPending,
        SERVICE_STOP_PENDING => RustDeskServiceState::StopPending,
        SERVICE_PAUSED | SERVICE_PAUSE_PENDING => RustDeskServiceState::Paused,
        _ => RustDeskServiceState::Unknown,
    }
}

/// Its command line, and the account it runs as.
fn config(service: &OwnedScHandle) -> Option<(String, String)> {
    let mut needed = 0;
    // SAFETY: asks only for the size.
    unsafe { QueryServiceConfigW(service.raw(), ptr::null_mut(), 0, &mut needed) };
    let min_words = size_of::<QUERY_SERVICE_CONFIGW>().div_ceil(size_of::<u64>());
    // Windows names 8 KiB as the most.
    let mut buffer = vec![0_u64; (needed.min(8 * 1024) as usize).div_ceil(size_of::<u64>()).max(min_words)];
    let buf_bytes = buffer.len().saturating_mul(size_of::<u64>());
    if buf_bytes < size_of::<QUERY_SERVICE_CONFIGW>() {
        return None;
    }
    let config = buffer.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>();
    let size = u32::try_from(buf_bytes).ok()?;
    // SAFETY: `buffer` is 8-byte aligned (>= `align_of::<QUERY_SERVICE_CONFIGW>()`) and has `size` bytes
    // (>= `size_of::<QUERY_SERVICE_CONFIGW>()`).
    if unsafe { QueryServiceConfigW(service.raw(), config, size, &mut needed) } == 0 {
        return None;
    }
    // SAFETY: Windows has filled the structure, and its texts lie in the same buffer.
    unsafe {
        Some((
            wide_ptr_to_string((*config).lpBinaryPathName, 4_096)?,
            wide_ptr_to_string((*config).lpServiceStartName, 512)?,
        ))
    }
}

/// Opens the file if it lies on a drive of this PC, and neither it nor a folder above it can be changed by anybody but the
/// system and administrators (`PR-311`, item 3). While the handle is open, nobody can write to the file or put another one in
/// its place. Gives what tells it from another file as well.
pub(super) fn hold(program: &Path) -> Option<(OwnedHandle, [u64; 4])> {
    let drive = to_wide_null(program.to_str()?.get(..3)?).ok()?;
    // SAFETY: `drive` ends with a zero. A drive letter can stand for a folder on the network.
    if unsafe { GetDriveTypeW(drive.as_ptr()) } != DRIVE_FIXED {
        return None;
    }
    let path = path_to_wide_null(program).ok()?;
    // SAFETY: `path` ends with a zero. A link is opened itself, and refused below.
    let file = OwnedHandle::new(unsafe {
        CreateFileW(
            path.as_ptr(),
            GENERIC_READ | READ_CONTROL,
            FILE_SHARE_READ,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT,
            ptr::null_mut(),
        )
    })?;
    // The folders are looked at while the file is held: none of them can be renamed any more.
    let is_the_systems = verify_handle_custody(file.raw(), AclPolicy::InstalledProgram).is_ok()
        && verify_ancestors(program, true).is_ok()
        // Its own folder more strictly: in the root of a drive and in `ProgramData` every user may add a library.
        && open_no_follow(program.parent()?, READ_CONTROL)
            .is_ok_and(|folder| verify_handle_custody(folder.raw(), AclPolicy::InstalledProgram).is_ok());
    if !is_the_systems {
        return None;
    }
    let mut info = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: the file is open, and `info` is the structure that the call fills.
    if unsafe { GetFileInformationByHandle(file.raw(), &mut info) } == 0 {
        return None;
    }
    let both = |high: u32, low: u32| (u64::from(high) << 32) | u64::from(low);
    let changed = info.ftLastWriteTime;
    let stamp = [
        u64::from(info.dwVolumeSerialNumber),
        both(info.nFileIndexHigh, info.nFileIndexLow),
        both(info.nFileSizeHigh, info.nFileSizeLow),
        both(changed.dwHighDateTime, changed.dwLowDateTime),
    ];
    Some((file, stamp))
}

/// A library of Windows' own folder, and from nowhere else: `version.dll` is one that is put beside programs to be loaded by
/// them (`TM-39`).
struct Library(HMODULE);

impl Drop for Library {
    fn drop(&mut self) {
        // SAFETY: it was loaded by `LoadLibraryExW`, and nothing of it is used any more.
        unsafe { FreeLibrary(self.0) };
    }
}

type InfoSize = unsafe extern "system" fn(PCWSTR, *mut u32) -> u32;
type Info = unsafe extern "system" fn(PCWSTR, u32, u32, *mut c_void) -> i32;
type Query = unsafe extern "system" fn(*const c_void, PCWSTR, *mut *mut c_void, *mut u32) -> i32;

/// The numbers in the fixed part of the program's version resource. No text of it is read.
fn file_version(program: &str) -> Option<[u16; 4]> {
    let name = to_wide_null("version.dll").ok()?;
    // SAFETY: `name` ends with a zero, and the flag allows no folder but `System32`.
    let module = unsafe { LoadLibraryExW(name.as_ptr(), ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) };
    if module.is_null() {
        return None;
    }
    let library = Library(module);
    // SAFETY: the names end with a zero, and the three functions have had these forms since Windows 2000.
    let (info_size, info, query) = unsafe {
        (
            std::mem::transmute::<unsafe extern "system" fn() -> isize, InfoSize>(GetProcAddress(
                library.0,
                c"GetFileVersionInfoSizeW".as_ptr().cast(),
            )?),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Info>(GetProcAddress(
                library.0,
                c"GetFileVersionInfoW".as_ptr().cast(),
            )?),
            std::mem::transmute::<unsafe extern "system" fn() -> isize, Query>(GetProcAddress(
                library.0,
                c"VerQueryValueW".as_ptr().cast(),
            )?),
        )
    };
    let (path, root) = (to_wide_null(program).ok()?, to_wide_null(r"\").ok()?);
    let mut unused = 0;
    // SAFETY: `path` ends with a zero and `unused` is written to.
    let size = unsafe { info_size(path.as_ptr(), &mut unused) };
    if size == 0 || size > MAX_VERSION_BYTES {
        return None;
    }
    let mut block = vec![0_u64; (size as usize).div_ceil(8)];
    // SAFETY: `block` has at least `size` bytes.
    if unsafe { info(path.as_ptr(), 0, size, block.as_mut_ptr().cast()) } == 0 {
        return None;
    }
    let (mut value, mut length): (*mut c_void, u32) = (ptr::null_mut(), 0);
    // SAFETY: `block` was filled by the call above, and `root` ends with a zero. The answer points into `block`.
    let found = unsafe { query(block.as_ptr().cast(), root.as_ptr(), &mut value, &mut length) };
    if found == 0 || value.is_null() || (length as usize) < size_of::<VS_FIXEDFILEINFO>() {
        return None;
    }
    // SAFETY: Windows says that `length` bytes are there, which is enough. They may lie at any address.
    let fixed = unsafe { ptr::read_unaligned(value.cast::<VS_FIXEDFILEINFO>()) };
    (fixed.dwSignature == FIXED_INFO_SIGNATURE).then(|| version_parts(fixed.dwFileVersionMS, fixed.dwFileVersionLS))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pr_311_a_service_that_is_not_there_is_said_to_be_missing() {
        let said = look_at("OwnRMM no such service");
        assert_eq!(said, RustDeskService::only(RustDeskServiceState::NotRegistered));
    }

    #[test]
    fn pr_311_the_state_of_a_real_service_is_read() {
        // Windows' own event log always runs. Its account is not SYSTEM, so its program is not looked at.
        let said = look_at("EventLog");
        assert_eq!(said, RustDeskService::only(RustDeskServiceState::Running));
    }

    #[test]
    fn pr_311_the_version_of_a_program_that_only_the_system_can_change() {
        let program = r"C:\Windows\System32\svchost.exe";
        assert!(hold(Path::new(program)).is_some());
        let version = file_version(program).expect("Windows' own programs have a version");
        // The build of Windows. The two numbers before it Windows tells to a test program as 6.2, for its own files alone.
        assert!(version[2] > 10_000, "{version:?}");
        assert_eq!(file_version(r"C:\Windows\win.ini"), None);
        assert_eq!(file_version(r"C:\Windows\System32\no such program.exe"), None);
    }

    #[test]
    fn pr_311_a_program_in_a_folder_to_which_every_user_may_add_is_not_trusted() {
        // Every user may put a file into `ProgramData`. The program itself is one that only administrators can change.
        let program = Path::new(r"C:\ProgramData").join(format!("ownrmm-rustdesk-{}.exe", std::process::id()));
        std::fs::copy(r"C:\Windows\System32\svchost.exe", &program).expect("a copy");
        let icacls = |change: &[&str]| {
            let icacls = r"C:\Windows\System32\icacls.exe";
            assert!(
                std::process::Command::new(icacls).arg(&program).args(change).output().expect("runs").status.success()
            );
        };
        icacls(&["/inheritance:r", "/grant:r", "*S-1-5-32-544:F", "*S-1-5-18:F"]);
        icacls(&["/setowner", "*S-1-5-32-544"]);
        let file = open_no_follow(&program, READ_CONTROL).expect("opened");
        let alone = verify_handle_custody(file.raw(), AclPolicy::InstalledProgram).is_ok();
        drop(file);
        let is_trusted = hold(&program).is_some();
        std::fs::remove_file(&program).expect("cleaned up");
        assert_eq!((alone, is_trusted), (true, false));
    }

    #[test]
    fn pr_311_a_program_in_a_users_folder_is_not_trusted() {
        let folder = std::env::temp_dir().join(format!("ownrmm-rustdesk-{}", std::process::id()));
        std::fs::create_dir_all(&folder).expect("a folder");
        let program = folder.join("RustDesk.exe");
        std::fs::copy(r"C:\Windows\System32\svchost.exe", &program).expect("a copy");
        let is_trusted = hold(&program).is_some();
        std::fs::remove_dir_all(&folder).expect("cleaned up");
        assert!(!is_trusted);
    }
}
