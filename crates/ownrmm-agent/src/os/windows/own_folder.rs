//! The proof that the state folder is ours (`PK-9`, `TM-39`).
//!
//! Owner and access list do not prove it. A standard user has folders in their own profile that Administrators own. They
//! can move one to `C:\ProgramData\OwnRMM`, set exactly the list that we would set, and keep a handle with which they
//! change it back later. So whoever makes the folder writes a random value into it, and the hash of that value into the
//! part of the registry that only administrators can write to. Without the two the folder is somebody else's, whatever
//! else it looks like. The value and not the folder's number on the disk, which an upgrade of Windows can change.

#![expect(unsafe_code, reason = "Win32 folder and registry calls live under crates/ownrmm-agent/src/os/")]

use std::fs::{self, OpenOptions};
use std::io::{Read as _, Write as _};
use std::os::windows::fs::OpenOptionsExt as _;
use std::os::windows::io::AsRawHandle as _;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::{OsRandom, RandomSource};
use ownrmm_proto::encoding::Sha256Hex;
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_SUCCESS, GetLastError, HANDLE, INVALID_HANDLE_VALUE};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_LIST_DIRECTORY,
    FILE_SHARE_READ, FILE_SHARE_WRITE, GetFinalPathNameByHandleW, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    READ_CONTROL,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE, REG_SZ, RegCreateKeyExW,
    RegDeleteKeyValueW, RegDeleteTreeW, RegFlushKey, RegSetValueExW,
};

use super::acl::{
    AclPolicy, AclViolation, CustodyError, SDDL_STATE_DIR, create_protected_dir, ensure_protected_dir,
    handle_is_reparse_point, map_win32_error, verify_ancestors, verify_handle_custody, verify_path_custody,
};
use super::deleting::{Stuck, delete_by_handle, error_code, why};
use super::handle::{OwnedHandle, path_to_wide_null, to_wide_null};
use super::registry::{OwnedHkey, enum_hklm_value_names, read_hklm_string};
use crate::os::msi_setup::PROOF_FILE_NAME;

/// Holds one value for each folder, named by its path in lower case. `installer/windows/msi/write-input.ps1` and
/// `uninstall.ps1` know it and the file's name too.
const FOLDERS_KEY: &str = r"SOFTWARE\OwnRMM Folders";
/// 32 random bytes, in hexadecimal.
const PROOF_BYTES: usize = 64;
/// How long a virus scanner or another of our programs may be in the way.
const TRIES: u32 = 20;
const PAUSE: Duration = Duration::from_millis(50);

const NOT_OURS: CustodyError = CustodyError::InvalidAcl(AclViolation::NotOurs);

/// Makes the state folder, or checks that the one that is there is ours, and protects it.
///
/// # Errors
///
/// A folder with something in it that is not ours is refused and left as it is.
pub fn claim(root: &Path) -> Result<(), CustodyError> {
    verify_ancestors(root, true)?;
    match verify(root) {
        Err(CustodyError::NotFound) => make(root),
        // An administrator may have put a link there. It is not followed, and it is not for us to delete.
        Err(CustodyError::ReparsePoint) => Err(CustodyError::ReparsePoint),
        // An empty one is of use to nobody. So is one that was made and not recorded, because the power went in between.
        Err(_) if hold(root, DELETE).is_ok_and(|folder| remove_unused(&folder, root) == Ok(())) => make(root),
        result => result,
    }
}

/// Checks that the folder is there and ours. If an administrator has opened it up, it is protected again.
pub fn verify(root: &Path) -> Result<(), CustodyError> {
    verify_ancestors(root, true)?;
    // Not for deleting: a command prompt that stands in the folder would be in the way, and the agent would not start.
    let folder = hold(root, 0)?;
    let opened_up = match verify_handle_custody(folder.raw(), AclPolicy::AncestorDirectory) {
        Ok(()) => false,
        Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed)) => true,
        Err(err) => return Err(err),
    };
    if !is_proven(&folder, root).unwrap_or(false) {
        return Err(NOT_OURS);
    }
    if opened_up || verify_path_custody(root, AclPolicy::ProtectedState, true).is_err() {
        ensure_protected_dir(root, SDDL_STATE_DIR, AclPolicy::ProtectedState, true)?;
    }
    drop(folder);
    Ok(())
}

/// Deletes a folder of ours that holds nothing but its proof. One that an installation has begun to use stays ours.
///
/// # Errors
///
/// Why it is still there. It is still ours then.
pub(super) fn delete(root: &Path) -> Result<(), Stuck> {
    let folder = hold(root, DELETE)?;
    if !is_proven(&folder, root)? {
        return Err(Stuck::NotOurs);
    }
    let removed = remove_unused(&folder, root);
    if removed.is_ok() {
        forget(root);
    } else if !root.join(PROOF_FILE_NAME).exists() {
        // Something came into it at the last moment. Only we can write there, and it is held: so it is still ours.
        let _ = write_proof(root).and_then(|proof| record(root, &proof));
    }
    removed
}

/// Does something in the folder while it is open, so that it stays where it is and stays ours. Checked each time: between
/// two tries somebody could have deleted ours, and any user could have put a link in its place.
///
/// # Errors
///
/// Why nothing was done.
pub(super) fn inside<T>(root: &Path, act: impl FnOnce() -> T) -> Result<T, Stuck> {
    let folder = hold(root, 0)?;
    if !is_proven(&folder, root)? {
        return Err(Stuck::NotOurs);
    }
    let result = act();
    drop(folder);
    Ok(result)
}

/// Opens the folder, or a link that is in its place, so that it stays where it is. While this is open nobody can move it
/// away and put another one there, and nobody has it open who could.
fn hold(root: &Path, more: u32) -> Result<OwnedHandle, CustodyError> {
    let mut tries = 0;
    loop {
        match open(root, more | READ_CONTROL | FILE_LIST_DIRECTORY) {
            Err(CustodyError::SharingViolation) if tries < TRIES => {
                tries += 1;
                thread::sleep(PAUSE);
            }
            Ok(folder) if handle_is_reparse_point(folder.raw())? => return Err(CustodyError::ReparsePoint),
            result => return result,
        }
    }
}

fn is_proven(folder: &OwnedHandle, root: &Path) -> Result<bool, Stuck> {
    let recorded = value_name(root).ok().and_then(|name| read_hklm_string(FOLDERS_KEY, &name).ok().flatten());
    let (Some(recorded), Some(proof)) = (recorded, read_proof(folder, root)?) else { return Ok(false) };
    Ok(proof.len() == PROOF_BYTES && Sha256Hex::of(&proof).to_string() == recorded)
}

/// Removes the folder that is held if there is nothing in it but a proof. That is the one file this can ever delete, and
/// it deletes both through their handles, so it cannot be led anywhere else.
fn remove_unused(folder: &OwnedHandle, root: &Path) -> Result<(), Stuck> {
    let entries = fs::read_dir(root).map_err(|err| Stuck::Refused(error_code(&err)))?;
    let mut proof = false;
    for entry in entries {
        if !entry.is_ok_and(|entry| entry.file_name() == PROOF_FILE_NAME) {
            return Err(Stuck::NotEmpty);
        }
        proof = true;
    }
    if proof {
        let path = root.join(PROOF_FILE_NAME);
        let file = open(&path, DELETE).map_err(|err| match err {
            CustodyError::PermissionDenied => why(&path, ERROR_ACCESS_DENIED),
            err => err.into(),
        })?;
        if !is_inside(folder, file.raw()) {
            return Err(Stuck::NotOurs);
        }
        delete_by_handle(&file)?;
    }
    delete_by_handle(folder)
}

/// Whether an open file is the proof in the open folder. The folder can be turned into a link while it is open, and the
/// file's name would then lead somewhere else.
fn is_inside(folder: &OwnedHandle, file: HANDLE) -> bool {
    final_path(folder.raw()).is_some_and(|path| final_path(file) == Some(format!("{path}\\{PROOF_FILE_NAME}")))
}

/// Where the thing that is open is now, with all links resolved.
pub(super) fn final_path(handle: HANDLE) -> Option<String> {
    let mut path = [0u16; 1024];
    // SAFETY: `handle` is open and `path` is valid for its length.
    let length = unsafe { GetFinalPathNameByHandleW(handle, path.as_mut_ptr(), 1024, 0) };
    path.get(..usize::try_from(length).ok()?).filter(|path| !path.is_empty()).map(String::from_utf16_lossy)
}

/// The proof, or `None` if there is none in the folder.
fn read_proof(folder: &OwnedHandle, root: &Path) -> Result<Option<Vec<u8>>, Stuck> {
    let path = root.join(PROOF_FILE_NAME);
    let mut tries = 0;
    let file = loop {
        let mut options = OpenOptions::new();
        match options.read(true).custom_flags(FILE_FLAG_OPEN_REPARSE_POINT).open(&path) {
            Ok(file) => break file,
            // Something may have it open for a moment. That does not make the folder somebody else's.
            Err(err) if err.kind() != std::io::ErrorKind::NotFound && tries < TRIES => {
                tries += 1;
                thread::sleep(PAUSE);
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(why(&path, error_code(&err))),
        }
    };
    let refused = |err: std::io::Error| Stuck::Refused(error_code(&err));
    if !file.metadata().map_err(refused)?.is_file() || !is_inside(folder, file.as_raw_handle().cast()) {
        return Ok(None);
    }
    let mut proof = Vec::new();
    file.take(PROOF_BYTES as u64 + 1).read_to_end(&mut proof).map_err(refused)?;
    Ok(Some(proof))
}

/// Opens a file or a folder, and a link itself. Others may read and write meanwhile, and not delete or rename it.
fn open(path: &Path, access: u32) -> Result<OwnedHandle, CustodyError> {
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;
    // SAFETY: `wide` is NUL-terminated. The flags open a folder, and a link itself instead of what it names.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            access,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    OwnedHandle::new(raw).ok_or(CustodyError::Win32(0))
}

/// Forgets a folder that is gone.
pub fn forget(root: &Path) {
    let (Ok(name), Ok(key)) = (value_name(root), to_wide_null(FOLDERS_KEY)) else { return };
    let Ok(name) = to_wide_null(&name) else { return };
    // SAFETY: both names are NUL-terminated.
    unsafe { RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, key.as_ptr(), name.as_ptr()) };
    if enum_hklm_value_names(FOLDERS_KEY, 1).is_ok_and(|names| names.is_some_and(|names| names.is_empty())) {
        // SAFETY: the name is NUL-terminated, and the key is ours and empty.
        unsafe { RegDeleteTreeW(HKEY_LOCAL_MACHINE, key.as_ptr()) };
    }
    if let Ok(Some(software)) = super::registry::open_hklm_readonly("SOFTWARE") {
        // SAFETY: `software` is a valid opened `HKEY`.
        unsafe {
            let _ = RegFlushKey(software.raw());
        }
    }
}

/// Makes the folder under a name that nobody can guess, with its proof, moves it into its place, which fails if somebody
/// was faster, and records it last. So there is never a folder of ours with half a proof, or a second one that the record
/// would fit.
pub(super) fn make(root: &Path) -> Result<(), CustodyError> {
    let mut name = root.as_os_str().to_owned();
    name.push(format!(".{}", random_hex()?));
    let new = PathBuf::from(name);
    if !create_protected_dir(&new, SDDL_STATE_DIR)? {
        return Err(NOT_OURS);
    }
    let made = write_proof(&new).and_then(|proof| {
        move_into_place(&new, root)?;
        // Two installations at once: the other one may have taken this for a folder that was cut off, and made its own.
        let folder = hold(root, 0)?;
        let ours = matches!(read_proof(&folder, root), Ok(Some(there)) if there == proof.as_bytes());
        if ours { record(root, &proof) } else { Err(NOT_OURS) }
    });
    if made.is_err()
        && let Ok(folder) = hold(&new, DELETE)
    {
        let _ = remove_unused(&folder, &new);
    }
    made
}

/// Fails if there is anything at the new place. A folder cannot be moved while a virus scanner reads the file in it.
fn move_into_place(new: &Path, root: &Path) -> Result<(), CustodyError> {
    let (Ok(from), Ok(to)) = (path_to_wide_null(new), path_to_wide_null(root)) else {
        return Err(CustodyError::InvalidPath);
    };
    let mut tries = 0;
    loop {
        // SAFETY: both names are NUL-terminated.
        if unsafe { MoveFileExW(from.as_ptr(), to.as_ptr(), MOVEFILE_WRITE_THROUGH) } != 0 {
            return Ok(());
        }
        // SAFETY: thread-local error code.
        let error = map_win32_error(unsafe { GetLastError() });
        tries += 1;
        if tries > TRIES || fs::symlink_metadata(root).is_ok() {
            return Err(error);
        }
        thread::sleep(PAUSE);
    }
}

fn random_hex() -> Result<String, CustodyError> {
    let mut random = [0u8; PROOF_BYTES / 2];
    OsRandom.fill_bytes(&mut random).map_err(|_| CustodyError::Win32(1))?;
    Ok(random.iter().map(|byte| format!("{byte:02x}")).collect())
}

/// Writes a new proof into a folder that nobody else can write to. It gets the folder's own list.
fn write_proof(folder: &Path) -> Result<String, CustodyError> {
    let proof = random_hex()?;
    let write = || {
        let mut file = OpenOptions::new().write(true).create_new(true).open(folder.join(PROOF_FILE_NAME))?;
        file.write_all(proof.as_bytes())?;
        file.sync_all()
    };
    let mut tries = 0;
    // An old one that was just deleted stays for a moment if something has it open.
    while let Err(err) = write() {
        tries += 1;
        if tries > TRIES || err.kind() != std::io::ErrorKind::PermissionDenied {
            return Err(CustodyError::PermissionDenied);
        }
        thread::sleep(PAUSE);
    }
    Ok(proof)
}

fn record(root: &Path, proof: &str) -> Result<(), CustodyError> {
    let hash = to_wide_null(&Sha256Hex::of(proof.as_bytes()).to_string()).map_err(|_| CustodyError::InvalidPath)?;
    let key_name = to_wide_null(FOLDERS_KEY).map_err(|_| CustodyError::InvalidPath)?;
    let name = to_wide_null(&value_name(root)?).map_err(|_| CustodyError::InvalidPath)?;
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key_name` is NUL-terminated and `raw` receives a handle that `OwnedHkey` closes.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_name.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_SET_VALUE | KEY_WOW64_64KEY,
            ptr::null(),
            &mut raw,
            ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(map_win32_error(code));
    }
    let key = OwnedHkey::new(raw);
    let size = u32::try_from(hash.len() * 2).map_err(|_| CustodyError::InvalidPath)?;
    // SAFETY: `key` is open for writing, `name` is NUL-terminated, and `hash` is valid for `size` bytes with its zero.
    let code = unsafe { RegSetValueExW(key.raw(), name.as_ptr(), 0, REG_SZ, hash.as_ptr().cast(), size) };
    if code != ERROR_SUCCESS {
        return Err(map_win32_error(code));
    }
    // Windows writes the registry to the disk when it likes. After a power cut the folder would be there without it.
    // SAFETY: `key` is open.
    unsafe { RegFlushKey(key.raw()) };
    Ok(())
}

fn value_name(root: &Path) -> Result<String, CustodyError> {
    Ok(root.to_str().ok_or(CustodyError::InvalidPath)?.trim_end_matches('\\').to_lowercase())
}
