//! Protected Windows [`Storage`] implementation (`TM-39`, `TM-40`, `P1.6c`).
//!
//! Enforces:
//! - Protected `SYSTEM` + `Administrators` DACL (`SDDL_STATE_DIR`) on every directory and file created.
//! - Zero reparse-point traversal (`FILE_FLAG_OPEN_REPARSE_POINT` on every file and directory open, plus
//!   ancestor walk).
//! - Non-inheritable handles (`bInheritHandle = 0`, `TM-16`).
//! - Atomic replacement via `MoveFileExW(MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)` after
//!   `FlushFileBuffers`.
//! - Safe bounded retry and clean error classification when a target file is marked pending deletion
//!   (`ERROR_DELETE_PENDING` / `ERROR_ACCESS_DENIED` / `ERROR_SHARING_VIOLATION` / `DeletePending`).

#![expect(unsafe_code, reason = "Win32 protected file I/O and atomic replace live under crates/ownrmm-agent/src/os/")]

use std::fmt;
use std::fs;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::os::{Storage, StorageError, TempWriteHandle, validate_relative_dir, validate_relative_path};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_DISK_FULL, ERROR_FILE_NOT_FOUND, ERROR_HANDLE_DISK_FULL,
    ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH,
    FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FlushFileBuffers, MOVEFILE_REPLACE_EXISTING,
    MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING, READ_CONTROL, ReadFile, WriteFile,
};

use super::acl::{
    AclPolicy, CustodyError, OwnedSecurityDescriptor, SDDL_STATE_DIR, ensure_own_protected_dir, ensure_protected_dir,
    handle_is_delete_pending, handle_is_directory, handle_is_reparse_point, open_no_follow, verify_handle_custody,
    verify_path_custody,
};
use super::deleting::{self, Stuck};
use super::handle::{OwnedHandle, path_to_wide_null};
use super::own_folder;

/// Bounded retry schedule when encountering transient sharing violations or pending-deletion states.
pub(super) const TRANSIENT_RETRY_DELAYS_MS: [u64; 4] = [10, 20, 30, 40];

fn map_win32_to_storage(code: u32) -> StorageError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => StorageError::NotFound,
        ERROR_DISK_FULL | ERROR_HANDLE_DISK_FULL => StorageError::NoSpace,
        ERROR_ACCESS_DENIED => StorageError::PermissionDenied,
        ERROR_DELETE_PENDING | ERROR_SHARING_VIOLATION => StorageError::InterruptedReplace,
        _ => StorageError::Io(std::io::ErrorKind::Other),
    }
}

fn map_custody_to_storage(err: CustodyError) -> StorageError {
    match err {
        CustodyError::NotFound => StorageError::NotFound,
        CustodyError::ReparsePoint
        | CustodyError::InvalidAcl(_)
        | CustodyError::WritableNonAdminAncestor
        | CustodyError::PermissionDenied => StorageError::PermissionDenied,
        CustodyError::DeletePending | CustodyError::SharingViolation => StorageError::InterruptedReplace,
        CustodyError::InvalidPath => StorageError::InvalidPath,
        CustodyError::Win32(code) => map_win32_to_storage(code),
    }
}

/// Whether a program has this file open, or it waits for its deletion. A file that is not there is in nobody's way.
fn in_the_way(path: &Path, code: u32) -> bool {
    fs::symlink_metadata(path).map_or_else(|err| err.kind() != std::io::ErrorKind::NotFound, |_| true)
        && deleting::why(path, code).in_use()
}

/// Opens what is about to be deleted, and a link itself. What a program has open at this moment is `InterruptedReplace`: it
/// can be tried again.
fn open_for_deletion(path: &Path, access: u32) -> Result<OwnedHandle, StorageError> {
    open_no_follow(path, access).map_err(|err| match err {
        CustodyError::PermissionDenied => deleting::why(path, ERROR_ACCESS_DENIED).into(),
        err => map_custody_to_storage(err),
    })
}

/// Protected Windows filesystem [`Storage`] rooted at a custody-verified directory (`TM-39`, `TM-40`).
#[derive(Debug, Clone)]
pub struct WindowsStorage {
    root: PathBuf,
    sddl: String,
    policy: AclPolicy,
    check_ancestors_admin_only: bool,
}

impl WindowsStorage {
    /// Opens or creates a protected state storage directory for the `LocalSystem` Windows service.
    ///
    /// Rejects any reparse point or non-admin-writable ancestor directory (`TM-39`), and a directory that has no proof of
    /// being ours (`PK-9`).
    ///
    /// # Errors
    ///
    /// Returns [`CustodyError`] if creation or custody verification fails.
    pub fn for_service(root: PathBuf) -> Result<Self, CustodyError> {
        own_folder::claim(&root)?;
        Ok(Self::checked(root))
    }

    /// The state folder if there is one.
    pub fn existing(root: PathBuf) -> Result<Option<Self>, CustodyError> {
        match own_folder::verify(&root) {
            Ok(()) => Ok(Some(Self::checked(root))),
            Err(CustodyError::NotFound) => Ok(None),
            Err(err) => Err(err),
        }
    }

    /// Opens or creates a protected directory in a place where standard users cannot make one, or a lab's own.
    pub fn for_admin_dir(root: PathBuf) -> Result<Self, CustodyError> {
        ensure_own_protected_dir(&root, SDDL_STATE_DIR, AclPolicy::ProtectedState)?;
        Ok(Self::checked(root))
    }

    fn checked(root: PathBuf) -> Self {
        Self {
            root,
            sddl: SDDL_STATE_DIR.to_owned(),
            policy: AclPolicy::ProtectedState,
            check_ancestors_admin_only: true,
        }
    }

    /// Opens or creates a protected directory whose ancestors are not required to be admin-only (used for
    /// `%TEMP%`-rooted tests and `verify-scripts --allow-temp-ancestors`), while still enforcing reparse-point
    /// refusal and strict protected DACLs on `root` and every entry inside it.
    pub fn for_dir_unchecked_ancestors(root: PathBuf) -> Result<Self, CustodyError> {
        ensure_protected_dir(&root, SDDL_STATE_DIR, AclPolicy::ProtectedState, false)?;
        Ok(Self {
            root,
            sddl: SDDL_STATE_DIR.to_owned(),
            policy: AclPolicy::ProtectedState,
            check_ancestors_admin_only: false,
        })
    }

    /// Test-only constructor scoped to a temporary test directory.
    #[cfg(test)]
    pub fn for_test_dir(root: PathBuf) -> Result<Self, CustodyError> {
        Self::for_dir_unchecked_ancestors(root)
    }

    /// Root directory of this storage.
    #[must_use]
    pub fn root(&self) -> &Path {
        &self.root
    }

    fn verify_root(&self) -> Result<(), StorageError> {
        verify_path_custody(&self.root, self.policy, self.check_ancestors_admin_only).map_err(map_custody_to_storage)
    }

    /// Resolves `rel` under `self.root`, verifying that every existing intermediate component inside `root`
    /// is neither a reparse point nor weakened in its ACL.
    fn resolve_and_verify_parents(&self, segments: &[&str]) -> Result<PathBuf, StorageError> {
        self.verify_root()?;
        let mut cur = self.root.clone();
        let parent_len = segments.len().saturating_sub(1);
        for &seg in segments.iter().take(parent_len) {
            cur.push(seg);
            match open_no_follow(&cur, READ_CONTROL) {
                Ok(h) => {
                    verify_handle_custody(h.raw(), self.policy).map_err(map_custody_to_storage)?;
                    if !handle_is_directory(h.raw()).map_err(map_custody_to_storage)? {
                        return Err(StorageError::InvalidPath);
                    }
                }
                Err(CustodyError::NotFound) => {}
                Err(err) => return Err(map_custody_to_storage(err)),
            }
        }
        if let Some(&last) = segments.last() {
            cur.push(last);
        }
        Ok(cur)
    }
}

struct WindowsTempHandle {
    handle: OwnedHandle,
}

impl fmt::Debug for WindowsTempHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsTempHandle").finish()
    }
}

impl TempWriteHandle for WindowsTempHandle {
    fn write_chunk(&mut self, data: &[u8]) -> Result<usize, StorageError> {
        if data.is_empty() {
            return Ok(0);
        }
        let mut written: u32 = 0;
        let to_write = u32::try_from(data.len()).unwrap_or(u32::MAX);
        // SAFETY: `self.handle` is open for `GENERIC_WRITE` and `data` is valid for `to_write` bytes.
        let ok = unsafe { WriteFile(self.handle.raw(), data.as_ptr(), to_write, &mut written, ptr::null_mut()) };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_to_storage(unsafe { GetLastError() }));
        }
        Ok(written as usize)
    }

    fn sync_data(&mut self) -> Result<(), StorageError> {
        // SAFETY: `self.handle` is open for write; flushes data and metadata to disk before atomic replace.
        if unsafe { FlushFileBuffers(self.handle.raw()) } == 0 {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            return match map_win32_to_storage(code) {
                StorageError::NoSpace => Err(StorageError::NoSpace),
                _ => Err(StorageError::SyncFailed),
            };
        }
        Ok(())
    }
}

impl Storage for WindowsStorage {
    fn ensure_dir(&self, dir: &str) -> Result<(), StorageError> {
        let segments = validate_relative_dir(dir)?;
        self.verify_root()?;
        let mut cur = self.root.clone();
        for seg in segments {
            cur.push(seg);
            ensure_protected_dir(&cur, &self.sddl, self.policy, self.check_ancestors_admin_only)
                .map_err(map_custody_to_storage)?;
        }
        Ok(())
    }

    fn read_file(&self, path: &str, max_bytes: usize) -> Result<Vec<u8>, StorageError> {
        let segments = validate_relative_path(path)?;
        let full = self.resolve_and_verify_parents(&segments)?;
        let wide = path_to_wide_null(&full).map_err(|_| StorageError::InvalidPath)?;

        // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` refuses following symlinks/junctions; `READ_CONTROL` lets
        // us verify ownership, DACL, reparse attribute, and `DeletePending` directly on the open handle.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            return Err(map_win32_to_storage(unsafe { GetLastError() }));
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::PermissionDenied)?;
        verify_handle_custody(handle.raw(), self.policy).map_err(map_custody_to_storage)?;
        if handle_is_directory(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::InvalidPath);
        }

        let mut out = Vec::new();
        let mut buf = [0u8; 8192];
        loop {
            let mut read_n: u32 = 0;
            // SAFETY: `handle` is open for read and `buf` is valid for `buf.len()` bytes.
            let ok = unsafe {
                ReadFile(
                    handle.raw(),
                    buf.as_mut_ptr(),
                    u32::try_from(buf.len()).unwrap_or(0),
                    &mut read_n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                // SAFETY: thread-local error code.
                return Err(map_win32_to_storage(unsafe { GetLastError() }));
            }
            if read_n == 0 {
                break;
            }
            if out.len().saturating_add(read_n as usize) > max_bytes {
                return Err(StorageError::TooLarge);
            }
            out.extend_from_slice(&buf[..read_n as usize]);
        }
        Ok(out)
    }

    fn create_temp(&self, temp_path: &str) -> Result<Box<dyn TempWriteHandle>, StorageError> {
        let segments = validate_relative_path(temp_path)?;
        let full = self.resolve_and_verify_parents(&segments)?;
        let sd = OwnedSecurityDescriptor::from_sddl(&self.sddl).map_err(map_custody_to_storage)?;
        let sa = sd.security_attributes();
        let wide = path_to_wide_null(&full).map_err(|_| StorageError::InvalidPath)?;

        // SAFETY: `wide` is NUL-terminated and `sa` carries `bInheritHandle = 0` + protected DACL.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL,
                0,
                &sa,
                CREATE_NEW,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            return Err(map_win32_to_storage(unsafe { GetLastError() }));
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::PermissionDenied)?;
        verify_handle_custody(handle.raw(), self.policy).map_err(map_custody_to_storage)?;
        Ok(Box::new(WindowsTempHandle { handle }))
    }

    fn replace_file(&self, temp_path: &str, target_path: &str) -> Result<(), StorageError> {
        let src_segs = validate_relative_path(temp_path)?;
        let dst_segs = validate_relative_path(target_path)?;
        let src = self.resolve_and_verify_parents(&src_segs)?;
        let dst = self.resolve_and_verify_parents(&dst_segs)?;

        // Verify source is not a reparse point and has valid custody before moving.
        let src_h = open_no_follow(&src, READ_CONTROL).map_err(map_custody_to_storage)?;
        verify_handle_custody(src_h.raw(), self.policy).map_err(map_custody_to_storage)?;
        drop(src_h);

        // If target already exists, verify it is not a reparse point (and detect pending deletion explicitly).
        match open_no_follow(&dst, READ_CONTROL) {
            Ok(dst_h) => {
                if handle_is_reparse_point(dst_h.raw()).map_err(map_custody_to_storage)? {
                    return Err(StorageError::PermissionDenied);
                }
                if handle_is_delete_pending(dst_h.raw()).map_err(map_custody_to_storage)? {
                    return Err(StorageError::InterruptedReplace);
                }
            }
            Err(CustodyError::NotFound) => {}
            Err(CustodyError::DeletePending) => return Err(StorageError::InterruptedReplace),
            Err(CustodyError::ReparsePoint) => return Err(StorageError::PermissionDenied),
            Err(CustodyError::PermissionDenied) => {
                // On Windows, opening a file that is already in a delete-pending state returns
                // ERROR_ACCESS_DENIED (5) even for its owner; let the bounded MoveFileExW retry loop below
                // surface `InterruptedReplace` cleanly if the pending-delete handle does not close in time.
            }
            Err(err) => return Err(map_custody_to_storage(err)),
        }

        let src_wide = path_to_wide_null(&src).map_err(|_| StorageError::InvalidPath)?;
        let dst_wide = path_to_wide_null(&dst).map_err(|_| StorageError::InvalidPath)?;

        let mut delays = TRANSIENT_RETRY_DELAYS_MS.iter().copied();
        let mut missed = 0;
        loop {
            // SAFETY: both paths are NUL-terminated UTF-16 paths verified inside the protected state root.
            let ok = unsafe {
                MoveFileExW(src_wide.as_ptr(), dst_wide.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
            };
            if ok != 0 {
                return Ok(());
            }
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if !matches!(code, ERROR_ACCESS_DENIED | ERROR_SHARING_VIOLATION | ERROR_DELETE_PENDING) {
                return Err(map_win32_to_storage(code));
            }
            if let Some(delay_ms) = delays.next() {
                thread::sleep(Duration::from_millis(delay_ms));
                continue;
            }
            // Setup goes on trying when it is told that something is in use, so no other failure may be called that. What
            // was in the way may have gone before it could be found, so one look is not enough to say so.
            if in_the_way(&dst, code) || in_the_way(&src, code) {
                return Err(StorageError::InterruptedReplace);
            }
            missed += 1;
            if missed == 3 {
                return Err(map_win32_to_storage(code));
            }
        }
    }

    fn sync_dir(&self, dir: &str) -> Result<(), StorageError> {
        let segments = validate_relative_dir(dir)?;
        let full = if segments.is_empty() {
            self.verify_root()?;
            self.root.clone()
        } else {
            let p = self.resolve_and_verify_parents(&segments)?;
            verify_path_custody(&p, self.policy, self.check_ancestors_admin_only).map_err(map_custody_to_storage)?;
            p
        };
        let wide = path_to_wide_null(&full).map_err(|_| StorageError::InvalidPath)?;
        // SAFETY: `FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT` opens the directory itself.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            // Windows permits `FlushFileBuffers` on a directory handle only when the caller holds
            // volume/directory write permission (e.g. `SYSTEM` / elevated NTFS). `MOVEFILE_WRITE_THROUGH`
            // already flushed the rename metadata on `replace_file`; accept `ERROR_ACCESS_DENIED` here only
            // if the directory custody check above already succeeded.
            if code == ERROR_ACCESS_DENIED {
                return Ok(());
            }
            return Err(map_win32_to_storage(code));
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::SyncFailed)?;
        if handle_is_reparse_point(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::PermissionDenied);
        }
        // SAFETY: `handle` is an open directory handle.
        if unsafe { FlushFileBuffers(handle.raw()) } == 0 {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code != ERROR_ACCESS_DENIED {
                return Err(StorageError::SyncFailed);
            }
        }
        Ok(())
    }

    fn remove_file(&self, path: &str) -> Result<(), StorageError> {
        let segments = validate_relative_path(path)?;
        let full = self.resolve_and_verify_parents(&segments)?;
        // Refuse removing through a reparse point.
        let handle = open_for_deletion(&full, 0)?;
        if handle_is_reparse_point(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::PermissionDenied);
        }
        drop(handle);

        // Somebody else may have deleted it since.
        if deleting::remove(&full)? { Ok(()) } else { Err(StorageError::NotFound) }
    }

    fn remove_dir(&self, dir: &str) -> Result<(), StorageError> {
        let segments = validate_relative_path(dir)?;
        let full = self.resolve_and_verify_parents(&segments)?;
        let handle = open_for_deletion(&full, READ_CONTROL)?;
        if handle_is_reparse_point(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::PermissionDenied);
        }
        if !handle_is_directory(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::InvalidPath);
        }
        drop(handle);
        // Remove entries iteratively without traversing any child reparse point.
        remove_dir_no_follow(&full)
    }

    fn list_dir(&self, dir: &str) -> Result<Vec<String>, StorageError> {
        let segments = validate_relative_dir(dir)?;
        let full = if segments.is_empty() {
            self.verify_root()?;
            self.root.clone()
        } else {
            let p = self.resolve_and_verify_parents(&segments)?;
            match open_no_follow(&p, READ_CONTROL) {
                Ok(h) => {
                    verify_handle_custody(h.raw(), self.policy).map_err(map_custody_to_storage)?;
                }
                Err(CustodyError::NotFound) => return Ok(Vec::new()),
                Err(err) => return Err(map_custody_to_storage(err)),
            }
            p
        };

        let entries = match fs::read_dir(&full) {
            Ok(iter) => iter,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => return Err(StorageError::Io(err.kind())),
        };
        let mut names = Vec::new();
        for entry in entries {
            let entry = entry.map_err(|e| StorageError::Io(e.kind()))?;
            if let Some(name) = entry.file_name().to_str() {
                names.push(name.to_owned());
            }
        }
        names.sort();
        Ok(names)
    }
}

fn remove_dir_no_follow(dir: &Path) -> Result<(), StorageError> {
    let entries = fs::read_dir(dir).map_err(|e| match e.kind() {
        std::io::ErrorKind::NotFound => StorageError::NotFound,
        std::io::ErrorKind::PermissionDenied => StorageError::PermissionDenied,
        kind => StorageError::Io(kind),
    })?;
    for entry in entries {
        let entry = entry.map_err(|e| StorageError::Io(e.kind()))?;
        let child = entry.path();
        let h = match open_for_deletion(&child, 0) {
            Err(StorageError::NotFound) => continue,
            open => open?,
        };
        let is_rp = handle_is_reparse_point(h.raw()).map_err(map_custody_to_storage)?;
        let is_dir = handle_is_directory(h.raw()).map_err(map_custody_to_storage)?;
        drop(h);
        if is_rp {
            return Err(StorageError::PermissionDenied);
        }
        if is_dir {
            remove_dir_no_follow(&child)?;
        } else {
            deleting::remove(&child)?;
        }
    }
    match deleting::remove(dir) {
        Ok(true) => Ok(()),
        Ok(false) => Err(StorageError::NotFound),
        // Everything in it has just been deleted. A name stays as long as something has the file open.
        Err(Stuck::NotEmpty) => Err(StorageError::InterruptedReplace),
        Err(stuck) => Err(stuck.into()),
    }
}
