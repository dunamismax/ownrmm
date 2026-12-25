//! Deleting what another program may have open at this moment (`PK-15`, `PK-19`, `PK-21`).
//!
//! A virus scanner, a backup or an indexer opens a file for a moment, and a program can still run for a moment after its
//! service has stopped. Windows then refuses to delete the file, or keeps its name until the last one has closed it. That
//! passes, so it is tried again. Every other refusal stays what it is however often one asks.

#![expect(unsafe_code, reason = "Win32 file calls live under crates/ownrmm-agent/src/os/")]

use std::fmt;
use std::io;
use std::path::Path;
use std::ptr;

use ownrmm_agent_core::os::StorageError;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_DIR_NOT_EMPTY, ERROR_DISK_FULL, ERROR_FILE_NOT_FOUND,
    ERROR_LOCK_VIOLATION, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, ERROR_USER_MAPPED_FILE, GetLastError,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, DELETE, FILE_DISPOSITION_FLAG_DELETE, FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    FILE_DISPOSITION_FLAG_POSIX_SEMANTICS, FILE_DISPOSITION_INFO, FILE_DISPOSITION_INFO_EX, FILE_FLAG_BACKUP_SEMANTICS,
    FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_DATA, FileDispositionInfo, FileDispositionInfoEx, GetFileAttributesW,
    INVALID_FILE_ATTRIBUTES, OPEN_EXISTING, SetFileInformationByHandle,
};

use super::acl::{CustodyError, handle_is_delete_pending, open_no_follow};
use super::handle::{OwnedHandle, path_to_wide_null};

/// Why something is still there.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Stuck {
    /// A program has it open or runs it. It may be free in a moment.
    InUse,
    /// The folder has something in it that is not to be deleted.
    NotEmpty,
    /// Somebody else made it or can change it, so it is not for us to delete.
    NotOurs,
    /// Windows refused, with this error.
    Refused(u32),
}

impl Stuck {
    pub(super) fn in_use(&self) -> bool {
        *self == Self::InUse
    }
}

impl fmt::Display for Stuck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InUse => f.write_str("Another program kept something in it open."),
            Self::NotEmpty => f.write_str("Something new came into it."),
            Self::NotOurs => f.write_str("Something in it belongs to somebody else or can be changed by others."),
            Self::Refused(0) => f.write_str("Windows refused to delete something in it."),
            Self::Refused(code) => write!(f, "Windows refused to delete something in it (error {code})."),
        }
    }
}

impl From<StorageError> for Stuck {
    fn from(err: StorageError) -> Self {
        match err {
            StorageError::InterruptedReplace => Self::InUse,
            StorageError::PermissionDenied => Self::Refused(ERROR_ACCESS_DENIED),
            StorageError::NoSpace => Self::Refused(ERROR_DISK_FULL),
            _ => Self::Refused(0),
        }
    }
}

impl From<Stuck> for StorageError {
    fn from(stuck: Stuck) -> Self {
        match stuck {
            Stuck::InUse => Self::InterruptedReplace,
            Stuck::NotEmpty => Self::Io(io::ErrorKind::DirectoryNotEmpty),
            Stuck::NotOurs | Stuck::Refused(ERROR_ACCESS_DENIED) => Self::PermissionDenied,
            Stuck::Refused(_) => Self::Io(io::ErrorKind::Other),
        }
    }
}

impl From<CustodyError> for Stuck {
    fn from(err: CustodyError) -> Self {
        match err {
            CustodyError::SharingViolation | CustodyError::DeletePending => Self::InUse,
            CustodyError::PermissionDenied => Self::Refused(ERROR_ACCESS_DENIED),
            CustodyError::Win32(code) => Self::Refused(code),
            CustodyError::NotFound => Self::Refused(ERROR_FILE_NOT_FOUND),
            _ => Self::NotOurs,
        }
    }
}

/// What stood in the way when Windows answered with this error.
///
/// "Access denied" is also what it says about a file that waits for its deletion and about a program that runs. The
/// first cannot even be asked for its attributes. The second cannot be opened for writing, because it is in use. Nor can a
/// file be opened for oneself alone that anything else has open. One that is gone by now was the first kind: the next try
/// finds nothing.
pub(super) fn why(path: &Path, code: u32) -> Stuck {
    let in_use = match code {
        ERROR_SHARING_VIOLATION | ERROR_LOCK_VIOLATION | ERROR_DELETE_PENDING | ERROR_USER_MAPPED_FILE => true,
        ERROR_ACCESS_DENIED => matches!(name(path), Name::Going | Name::Gone) || is_open(path),
        _ => false,
    };
    if in_use { Stuck::InUse } else { Stuck::Refused(code) }
}

/// Whether a program runs from this file, or has it open for anything but its attributes.
fn is_open(path: &Path) -> bool {
    let Ok(wide) = path_to_wide_null(path) else { return false };
    // SAFETY: `wide` is NUL-terminated. The flags open a folder, and a link itself instead of what it names. Nothing is
    // written, and the handle is closed at once.
    unsafe {
        let raw = CreateFileW(
            wide.as_ptr(),
            FILE_WRITE_DATA,
            0,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS,
            ptr::null_mut(),
        );
        if raw == INVALID_HANDLE_VALUE {
            return GetLastError() == ERROR_SHARING_VIOLATION;
        }
        drop(OwnedHandle::new(raw));
        false
    }
}

#[derive(PartialEq, Eq)]
enum Name {
    There,
    /// It is only there until the last program has closed what it names.
    Going,
    Gone,
}

fn name(path: &Path) -> Name {
    let Ok(wide) = path_to_wide_null(path) else { return Name::There };
    // SAFETY: `wide` is NUL-terminated. The second call reads the thread's own error code.
    let (attributes, code) = unsafe { (GetFileAttributesW(wide.as_ptr()), GetLastError()) };
    match (attributes, code) {
        (INVALID_FILE_ATTRIBUTES, ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND) => Name::Gone,
        (INVALID_FILE_ATTRIBUTES, ERROR_ACCESS_DENIED | ERROR_DELETE_PENDING) => Name::Going,
        _ if open_no_follow(path, 0).is_ok_and(|open| handle_is_delete_pending(open.raw()).unwrap_or(false)) => {
            Name::Going
        }
        _ => Name::There,
    }
}

/// Deletes a file, a link itself, or an empty folder, also a read-only one. Says whether there was one.
pub(super) fn remove(path: &Path) -> Result<bool, Stuck> {
    let mut stuck = Stuck::InUse;
    // What refuses can be a program that has ended before it could be found. What still refuses the next time has another
    // reason.
    for _ in 0..3 {
        stuck = match open_no_follow(path, DELETE) {
            Err(CustodyError::NotFound) => return Ok(false),
            Err(CustodyError::PermissionDenied) => why(path, ERROR_ACCESS_DENIED),
            Err(err) => err.into(),
            Ok(open) => match delete_by_handle(&open) {
                Ok(()) => {
                    drop(open);
                    return if name(path) == Name::Going { Err(Stuck::InUse) } else { Ok(true) };
                }
                Err(Stuck::Refused(code)) => {
                    drop(open);
                    why(path, code)
                }
                Err(stuck) => stuck,
            },
        };
        if !matches!(stuck, Stuck::Refused(_)) {
            break;
        }
    }
    Err(stuck)
}

pub(super) fn error_code(err: &io::Error) -> u32 {
    err.raw_os_error().and_then(|code| u32::try_from(code).ok()).unwrap_or(0)
}

/// Deletes what is open for deleting, once the handle is closed. A folder has to be empty.
///
/// The name goes with this handle, also when a scanner that lets others delete still has it open. A file system that
/// cannot do that keeps the name until the last one has closed it.
pub(super) fn delete_by_handle(handle: &OwnedHandle) -> Result<(), Stuck> {
    let at_once = FILE_DISPOSITION_INFO_EX {
        Flags: FILE_DISPOSITION_FLAG_DELETE
            | FILE_DISPOSITION_FLAG_POSIX_SEMANTICS
            | FILE_DISPOSITION_FLAG_IGNORE_READONLY_ATTRIBUTE,
    };
    let when_closed = FILE_DISPOSITION_INFO { DeleteFile: true };
    // SAFETY: `handle` is open for deleting, and each structure is the one that its class names.
    let code = unsafe {
        if SetFileInformationByHandle(
            handle.raw(),
            FileDispositionInfoEx,
            (&raw const at_once).cast(),
            size_of::<FILE_DISPOSITION_INFO_EX>() as u32,
        ) != 0
            || SetFileInformationByHandle(
                handle.raw(),
                FileDispositionInfo,
                (&raw const when_closed).cast(),
                size_of::<FILE_DISPOSITION_INFO>() as u32,
            ) != 0
        {
            return Ok(());
        }
        GetLastError()
    };
    Err(match code {
        ERROR_DIR_NOT_EMPTY => Stuck::NotEmpty,
        ERROR_SHARING_VIOLATION | ERROR_DELETE_PENDING | ERROR_USER_MAPPED_FILE => Stuck::InUse,
        code => Stuck::Refused(code),
    })
}
