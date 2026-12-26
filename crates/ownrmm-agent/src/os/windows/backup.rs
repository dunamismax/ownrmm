//! Where Duplicati's databases are on Windows, and how they are opened (`docs/spec/backup-monitoring.md`, `BK-2`,
//! `BK-3`).
//!
//! The agent is `SYSTEM`, and the folders can belong to a user. So every part of a path is opened relative to the open
//! folder above it, by its bare name, and never as a path again. A link that somebody puts there in between has nothing
//! to lead astray: no name is looked up twice.

#![expect(unsafe_code, reason = "Win32 and NT file calls live under crates/ownrmm-agent/src/os/")]

use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::mem::size_of;
use std::os::windows::io::FromRawHandle as _;
use std::path::{Component, Path, PathBuf};
use std::ptr;

use ownrmm_agent_core::backup::sqlite::{Folder, ReadAt};
use ownrmm_agent_core::backup::{BackupMachine, FoundFolder};
use ownrmm_proto::backup::{BackupPlace, BackupUnknown};
use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_REPARSE_POINT,
    FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_SUCCESS, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_ACCESS_DENIED,
    STATUS_DELETE_PENDING, STATUS_NO_SUCH_FILE, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OPLOCK_BREAK_IN_PROGRESS, STATUS_SHARING_VIOLATION, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_FILE_OBJECT};
use windows_sys::Win32::Security::{
    OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_READ_ATTRIBUTES, FILE_READ_DATA,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_TRAVERSE, FILE_TYPE_DISK, GetDriveTypeW,
    GetFileInformationByHandle, GetFileType, OPEN_EXISTING, READ_CONTROL, SYNCHRONIZE,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

use super::acl::{SidBuf, handle_is_reparse_point};
use super::handle::{OwnedHandle, OwnedLocalAlloc, to_wide_null};
use super::registry::{enum_hklm_subkeys, read_hklm_string};
use super::remote_access::{PROFILE_LIST_SUBKEY, windows_directory};
use crate::os::inventory_net_accounts_parse::is_user_profile_sid;
use crate::os::inventory_software_services_parse::expand_and_validate_profile_dir;

const SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;
/// The name of Duplicati's data folder in each place (S-1).
const DATA_FOLDER: &str = "Duplicati";
/// The folder of its programs (S-6).
const PROGRAM_FOLDER: &str = "Duplicati 2";
/// Most profiles that are looked at (`BK-2`).
const MAX_PROFILES: usize = 64;

/// What opening a name came to.
#[derive(Debug)]
enum Opened {
    There(OwnedHandle),
    NotThere,
    Refused(BackupUnknown),
}

/// Opens one name in an open folder, and no link. `name` is a single name: it is never taken apart.
fn open_in(folder: &OwnedHandle, name: &str, access: u32, kind: u32) -> Opened {
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    // A name with a colon would be a stream of another file, and one with a backslash a path.
    let is_name = !name.is_empty() && name != "." && name != ".." && !name.contains(['\\', '/', ':', '\0']);
    let Some(bytes) = u16::try_from(wide.len() * 2).ok().filter(|_| is_name) else {
        return Opened::Refused(BackupUnknown::Unavailable);
    };
    let unicode = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: wide.as_mut_ptr() };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
        RootDirectory: folder.raw(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: ptr::null(),
    };
    let mut raw: HANDLE = ptr::null_mut();
    let mut answer = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes`, the name that it points to and `folder` live until the call returns, and `raw` and `answer`
    // are valid for writing. The call opens what exists and creates nothing. `FILE_SYNCHRONOUS_IO_NONALERT` with
    // `SYNCHRONIZE` makes the handle one that `ReadFile` waits on.
    let status: NTSTATUS = unsafe {
        NtCreateFile(
            &mut raw,
            access | SYNCHRONIZE,
            &attributes,
            &mut answer,
            ptr::null(),
            0,
            SHARE_ALL,
            FILE_OPEN,
            kind | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
            ptr::null(),
            0,
        )
    };
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE | STATUS_DELETE_PENDING => {
            return Opened::NotThere;
        }
        STATUS_ACCESS_DENIED => return Opened::Refused(BackupUnknown::AccessDenied),
        STATUS_SHARING_VIOLATION => return Opened::Refused(BackupUnknown::Busy),
        status if status < 0 => return Opened::Refused(BackupUnknown::Unavailable),
        _ => {}
    }
    let Some(handle) = OwnedHandle::new(raw) else { return Opened::Refused(BackupUnknown::Unavailable) };
    // Somebody holds the file and is asked to let go. A read would wait until they do, which can be never.
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        return Opened::Refused(BackupUnknown::Busy);
    }
    match handle_is_reparse_point(handle.raw()) {
        Ok(false) => Opened::There(handle),
        Ok(true) => Opened::Refused(BackupUnknown::UntrustedPlace),
        Err(_) => Opened::Refused(BackupUnknown::Unavailable),
    }
}

/// Opens a folder that is one of a kind on each PC, such as the root of a drive.
fn open_root(drive: &str) -> Option<OwnedHandle> {
    let plain = to_wide_null(&format!("{drive}\\")).ok()?;
    // SAFETY: `plain` ends with a zero.
    if unsafe { GetDriveTypeW(plain.as_ptr()) } != DRIVE_FIXED {
        return None;
    }
    let wide = to_wide_null(&format!("\\\\?\\{drive}\\")).ok()?;
    // SAFETY: `wide` ends with a zero, and the call opens an existing folder for nothing but looking up names in it.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE { None } else { OwnedHandle::new(raw) }
}

const FOLDER_ACCESS: u32 = FILE_TRAVERSE | FILE_READ_ATTRIBUTES | READ_CONTROL;

/// Opens the folder that a path names, from its drive down. A path is one of the machine's own words (`BK-2`).
fn open_folder(path: &Path) -> Opened {
    let mut parts = path.components();
    let (Some(Component::Prefix(drive)), Some(Component::RootDir)) = (parts.next(), parts.next()) else {
        return Opened::Refused(BackupUnknown::Unavailable);
    };
    let drive = drive.as_os_str().to_string_lossy();
    if !matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic()) {
        return Opened::Refused(BackupUnknown::Unavailable);
    }
    let Some(mut folder) = open_root(&drive) else { return Opened::Refused(BackupUnknown::Unavailable) };
    for part in parts {
        let Component::Normal(name) = part else { return Opened::Refused(BackupUnknown::Unavailable) };
        let Some(name) = name.to_str() else { return Opened::Refused(BackupUnknown::Unavailable) };
        folder = match open_in(&folder, name, FOLDER_ACCESS, FILE_DIRECTORY_FILE) {
            Opened::There(next) => next,
            other => return other,
        };
    }
    Opened::There(folder)
}

/// Whether `SYSTEM` or Administrators own a folder or a file (`BK-3`).
pub(super) fn is_the_machines(handle: HANDLE) -> bool {
    let mut owner: PSID = ptr::null_mut();
    let mut raw: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: the caller has `handle` open with `READ_CONTROL`, and what the call allocates is freed by `OwnedLocalAlloc`.
    let code = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            ptr::null_mut(),
            ptr::null_mut(),
            ptr::null_mut(),
            &mut raw,
        )
    };
    // `owner` points into this, so it has to live until the end.
    let descriptor = OwnedLocalAlloc::new(raw);
    if code != ERROR_SUCCESS || descriptor.is_none() || owner.is_null() {
        return false;
    }
    [WinLocalSystemSid, WinBuiltinAdministratorsSid]
        .into_iter()
        .any(|kind| SidBuf::well_known(kind).is_ok_and(|sid| sid.equals(owner)))
}

/// An open folder whose files are opened by their bare names.
struct DataFolder {
    folder: OwnedHandle,
    /// Every user may put a file into some of the machine's folders. So each file has to belong to the machine too.
    of_the_machine: bool,
}

/// Whether a file has other names. One of them could be in a folder of somebody else.
fn has_other_names(file: &OwnedHandle) -> bool {
    let mut about = BY_HANDLE_FILE_INFORMATION::default();
    // SAFETY: `file` is open, and `about` is valid for writing.
    let ok = unsafe { GetFileInformationByHandle(file.raw(), &mut about) };
    ok == 0 || about.nNumberOfLinks > 1
}

impl Folder for DataFolder {
    fn open(&self, name: &str) -> Result<Option<Box<dyn ReadAt>>, BackupUnknown> {
        let access = FILE_READ_DATA | FILE_READ_ATTRIBUTES | READ_CONTROL;
        let handle = match open_in(&self.folder, name, access, FILE_NON_DIRECTORY_FILE) {
            Opened::There(handle) => handle,
            Opened::NotThere => return Ok(None),
            Opened::Refused(why) => return Err(why),
        };
        // SAFETY: `handle` is open.
        if unsafe { GetFileType(handle.raw()) } != FILE_TYPE_DISK {
            return Err(BackupUnknown::Unavailable);
        }
        if has_other_names(&handle) || (self.of_the_machine && !is_the_machines(handle.raw())) {
            return Err(BackupUnknown::UntrustedPlace);
        }
        let raw = handle.raw();
        std::mem::forget(handle);
        // SAFETY: `raw` is an open file handle that nobody else closes from here on, because its owner was forgotten.
        Ok(Some(Box::new(unsafe { File::from_raw_handle(raw) })))
    }
}

/// The folder for a place, if it is there. `Err` says that nobody can tell.
fn found(place: BackupPlace, parent: &Path) -> Result<Option<FoundFolder>, BackupUnknown> {
    let parent_folder = match open_folder(parent) {
        Opened::There(folder) => folder,
        Opened::NotThere => return Ok(None),
        Opened::Refused(why) => return Err(why),
    };
    let folder: Result<Box<dyn Folder>, _> =
        match open_in(&parent_folder, DATA_FOLDER, FOLDER_ACCESS, FILE_DIRECTORY_FILE) {
            Opened::There(folder) => {
                let of_the_machine = matches!(place, BackupPlace::ProgramData | BackupPlace::SystemProfile);
                if of_the_machine && !is_the_machines(folder.raw()) {
                    Err(BackupUnknown::UntrustedPlace)
                } else {
                    Ok(Box::new(DataFolder { folder, of_the_machine }))
                }
            }
            Opened::NotThere => return Ok(None),
            Opened::Refused(why) => Err(why),
        };
    Ok(Some(FoundFolder { place, path: parent.join(DATA_FOLDER).to_string_lossy().into_owned(), folder }))
}

/// A folder that the registry names for the whole machine.
fn machine_folder(key: &str, value: &str) -> Option<PathBuf> {
    let raw = read_hklm_string(key, value).ok()??;
    expand_and_validate_profile_dir(&raw, |name| env::var(name).ok()).map(PathBuf::from)
}

/// Windows.
#[derive(Debug, Clone, Copy)]
pub struct WindowsBackupMachine;

impl BackupMachine for WindowsBackupMachine {
    fn program_present(&self) -> bool {
        machine_folder(r"SOFTWARE\Microsoft\Windows\CurrentVersion", "ProgramFilesDir")
            .is_some_and(|programs| matches!(open_folder(&programs.join(PROGRAM_FOLDER)), Opened::There(_)))
    }

    fn folders(&self) -> (Vec<FoundFolder>, bool) {
        let mut incomplete = false;
        let mut places = Vec::new();
        match machine_folder(PROFILE_LIST_SUBKEY, "ProgramData") {
            Some(folder) => places.push((BackupPlace::ProgramData, folder)),
            None => incomplete = true,
        }
        match windows_directory() {
            Some(windows) => {
                let folder = windows.join(r"System32\config\systemprofile\AppData\Local");
                places.push((BackupPlace::SystemProfile, folder));
            }
            None => incomplete = true,
        }
        // One more than are looked at, to see that there are more.
        let mut profiles =
            enum_hklm_subkeys(PROFILE_LIST_SUBKEY, 4 * MAX_PROFILES).ok().flatten().unwrap_or_else(|| {
                incomplete = true;
                Vec::new()
            });
        profiles.retain(|sid| is_user_profile_sid(sid));
        incomplete |= profiles.len() > MAX_PROFILES;
        let mut seen = BTreeSet::new();
        for sid in profiles.iter().take(MAX_PROFILES) {
            let Some(profile) = machine_folder(&format!("{PROFILE_LIST_SUBKEY}\\{sid}"), "ProfileImagePath") else {
                incomplete = true;
                continue;
            };
            if seen.insert(profile.to_string_lossy().to_lowercase()) {
                places.push((BackupPlace::UserLocal, profile.join(r"AppData\Local")));
                places.push((BackupPlace::UserRoaming, profile.join(r"AppData\Roaming")));
            }
        }
        let mut folders = Vec::new();
        for (place, parent) in places {
            match found(place, &parent) {
                Ok(folder) => folders.extend(folder),
                Err(_) => incomplete = true,
            }
        }
        (folders, incomplete)
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::windows::fs::OpenOptionsExt as _;
    use std::process::Command;

    use ownrmm_agent_core::backup::duplicati::read_jobs;
    use ownrmm_agent_core::backup::sqlite::Pace;

    use super::super::tests::handle_activity_shared;
    use super::*;

    struct Free;

    impl Pace for Free {
        fn is_over(&self) -> bool {
            false
        }
        fn pause(&self) {}
    }

    struct Scratch(PathBuf);

    impl Scratch {
        fn new(name: &str) -> Self {
            let folder = env::temp_dir().join(format!("ownrmm-backup-{name}-{}", std::process::id()));
            let _ = fs::remove_dir_all(&folder);
            fs::create_dir_all(folder.join(DATA_FOLDER)).expect("a folder");
            // The short form of a user's name is not what the registry says either.
            let real = fs::canonicalize(&folder).expect("its path").to_string_lossy().replace(r"\\?\", "");
            let from = Path::new(env!("CARGO_MANIFEST_DIR")).join("../ownrmm-agent-core/fixtures/duplicati");
            for file in ["Duplicati-server.sqlite", "GOODGOOD.sqlite"] {
                fs::copy(from.join(file), Path::new(&real).join(DATA_FOLDER).join(file)).expect("a fixture");
            }
            Self(PathBuf::from(real))
        }

        fn data(&self) -> PathBuf {
            self.0.join(DATA_FOLDER)
        }

        fn jobs(&self) -> Result<usize, BackupUnknown> {
            let folder = found(BackupPlace::UserLocal, &self.0)?.ok_or(BackupUnknown::ResultMissing)?.folder?;
            Ok(read_jobs(&*folder, &Free)?.map_or(0, |jobs| jobs.jobs.len()))
        }
    }

    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    fn junction(link: &Path, target: &Path) {
        let made =
            Command::new(r"C:\Windows\System32\cmd.exe").args(["/c", "mklink", "/J"]).arg(link).arg(target).output();
        assert!(made.expect("cmd.exe").status.success(), "a junction needs no rights");
    }

    #[test]
    fn bk_3_a_database_is_read_while_another_program_has_it_open() {
        let _shared = handle_activity_shared();
        let scratch = Scratch::new("open");
        assert_eq!(scratch.jobs(), Ok(5));
        // As SQLite opens it: for reading and writing, and shared for both.
        let path = scratch.data().join("Duplicati-server.sqlite");
        let writer =
            fs::OpenOptions::new().read(true).write(true).share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE).open(&path);
        let writer = writer.expect("open");
        assert_eq!(scratch.jobs(), Ok(5));
        drop(writer);
        // A handle of ours is in nobody's way: the file can be replaced and deleted meanwhile.
        let folder = found(BackupPlace::UserLocal, &scratch.0).expect("looked").expect("there").folder.expect("read");
        let ours = folder.open("Duplicati-server.sqlite").expect("open").expect("there");
        fs::remove_file(&path).expect("deleted");
        assert!(ours.size().is_ok());
        drop(ours);
        assert_eq!(scratch.jobs(), Ok(0), "no database, no jobs");
        // Nobody else may read it.
        fs::copy(scratch.data().join("GOODGOOD.sqlite"), &path).expect("a file");
        let alone = fs::OpenOptions::new().read(true).share_mode(0).open(&path).expect("open");
        assert_eq!(scratch.jobs(), Err(BackupUnknown::Busy));
        drop(alone);
    }

    #[test]
    fn bk_3_no_link_is_followed_wherever_it_is() {
        let _shared = handle_activity_shared();
        let real = Scratch::new("real");
        let bait = Scratch::new("bait");
        fs::remove_dir_all(bait.data()).expect("empty");
        junction(&bait.data(), &real.data());
        assert_eq!(bait.jobs(), Err(BackupUnknown::UntrustedPlace), "the data folder is a junction");
        fs::remove_dir(bait.data()).expect("the link");
        // A link further up. Then nobody can tell what is below it.
        let above = bait.0.join("up");
        junction(&above, &real.0);
        assert!(matches!(open_folder(&above.join(DATA_FOLDER)), Opened::Refused(BackupUnknown::UntrustedPlace)));
        fs::remove_dir(&above).expect("the link");
        // A folder in the place of a file.
        fs::create_dir_all(bait.data().join("Duplicati-server.sqlite")).expect("a folder");
        assert_eq!(bait.jobs(), Err(BackupUnknown::Unavailable));
    }

    #[test]
    fn bk_3_only_a_bare_name_opens() {
        let _shared = handle_activity_shared();
        let scratch = Scratch::new("names");
        let folder = found(BackupPlace::UserLocal, &scratch.0).expect("looked").expect("there").folder.expect("read");
        assert!(folder.open("GOODGOOD.sqlite").is_ok_and(|file| file.is_some()));
        assert!(folder.open("goodgood.SQLITE").is_ok_and(|file| file.is_some()), "as Windows sees names");
        assert!(folder.open("other.sqlite").is_ok_and(|file| file.is_none()));
        for name in ["", ".", "..", r"..\x", r"C:\x", "GOODGOOD.sqlite:s", "GOODGOOD.sqlite::$DATA", "a/b", "a\0"] {
            assert_eq!(folder.open(name).err(), Some(BackupUnknown::Unavailable), "{name:?}");
        }
        for path in [r"\\localhost\c$\Windows", r"\\?\C:\Windows", r"C:Windows", "Windows", r"C:\Windows\..\Windows"] {
            assert!(matches!(open_folder(Path::new(path)), Opened::Refused(_)), "{path}");
        }
        assert!(matches!(open_folder(Path::new(r"C:\Windows\System32")), Opened::There(_)));
        assert!(matches!(open_folder(Path::new(r"C:\Windows\not there\x")), Opened::NotThere));
    }

    #[test]
    fn bk_3_a_folder_of_the_machine_belongs_to_the_machine() {
        let _shared = handle_activity_shared();
        let Opened::There(system) = open_folder(Path::new(r"C:\Windows\System32\config")) else { panic!("System32") };
        // TrustedInstaller owns the most of Windows, and is neither of the two.
        let Opened::There(windows) = open_folder(Path::new(r"C:\Windows")) else { panic!("Windows") };
        assert!(!is_the_machines(windows.raw()));
        drop(system);
        let scratch = Scratch::new("owner");
        let owner = |sid: &str| {
            let done =
                Command::new(r"C:\Windows\System32\icacls.exe").arg(scratch.data()).args(["/setowner", sid]).output();
            done.expect("icacls").status.success()
        };
        let of = |place| found(place, &scratch.0).expect("looked").expect("there").folder.err();
        assert!(owner("*S-1-5-32-544"), "the tests run as an administrator");
        assert_eq!(of(BackupPlace::ProgramData), None);
        // A made-up account of this machine's own kind: the group of users.
        assert!(owner("*S-1-5-32-545"));
        assert_eq!(of(BackupPlace::ProgramData), Some(BackupUnknown::UntrustedPlace));
        assert_eq!(of(BackupPlace::SystemProfile), Some(BackupUnknown::UntrustedPlace));
        assert_eq!(of(BackupPlace::UserLocal), None, "a user's folder belongs to the user");
        assert!(owner("*S-1-5-32-544"));
    }

    #[test]
    fn bk_3_a_file_of_a_user_in_a_folder_of_the_machine_is_not_believed() {
        let _shared = handle_activity_shared();
        let scratch = Scratch::new("files");
        let set_owner = |path: &Path, sid: &str| {
            let done = Command::new(r"C:\Windows\System32\icacls.exe").arg(path).args(["/setowner", sid]).output();
            assert!(done.expect("icacls").status.success(), "the tests run as an administrator");
        };
        const ADMINISTRATORS: &str = "*S-1-5-32-544";
        const USERS: &str = "*S-1-5-32-545";
        let log = scratch.data().join("GOODGOOD.sqlite-wal");
        fs::write(&log, b"planted").expect("a file");
        set_owner(&scratch.data(), ADMINISTRATORS);
        for file in ["Duplicati-server.sqlite", "GOODGOOD.sqlite"] {
            set_owner(&scratch.data().join(file), ADMINISTRATORS);
        }
        set_owner(&log, USERS);
        let open = |place, name: &str| {
            let folder = found(place, &scratch.0).expect("looked").expect("there").folder.expect("read");
            folder.open(name).map(|file| file.is_some())
        };
        assert_eq!(open(BackupPlace::ProgramData, "GOODGOOD.sqlite"), Ok(true));
        assert_eq!(open(BackupPlace::ProgramData, "GOODGOOD.sqlite-wal"), Err(BackupUnknown::UntrustedPlace));
        assert_eq!(open(BackupPlace::UserLocal, "GOODGOOD.sqlite-wal"), Ok(true), "a user's own files are the user's");
        fs::hard_link(scratch.data().join("GOODGOOD.sqlite"), scratch.0.join("second")).expect("a second name");
        assert_eq!(open(BackupPlace::UserLocal, "GOODGOOD.sqlite"), Err(BackupUnknown::UntrustedPlace));
        set_owner(&log, ADMINISTRATORS);
    }

    #[test]
    fn bk_2_the_places_of_this_pc_are_found_without_an_error() {
        let _shared = handle_activity_shared();
        let machine = WindowsBackupMachine;
        let _ = machine.program_present();
        let (folders, _) = machine.folders();
        for folder in &folders {
            assert!(folder.path.ends_with(DATA_FOLDER));
        }
        assert!(machine_folder(PROFILE_LIST_SUBKEY, "ProgramData").is_some());
    }
}
