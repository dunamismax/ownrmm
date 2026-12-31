//! Windows ACL, ownership, reparse-point, and delete-pending custody enforcement (`TM-39`, `TM-40`, `P1.6c`).
//!
//! Security boundaries enforced here:
//! - Program, configuration, and state directories/files are writable only by `SYSTEM` and
//!   `BUILTIN\Administrators` (never by standard users or `Everyone`).
//! - Device private key directories and files are readable and writable by `SYSTEM` alone (`D-11`).
//! - Reparse points (NTFS symlinks, directory junctions, mount points) are rejected on both targets and
//!   every ancestor directory (`FILE_FLAG_OPEN_REPARSE_POINT`).
//! - Security descriptors are inspected on the already-opened file/directory handle (`GetSecurityInfo`) to
//!   eliminate path-based TOCTOU races.
//! - Files marked pending deletion (`FILE_STANDARD_INFO.DeletePending`) are detected explicitly.

#![expect(
    unsafe_code,
    reason = "Win32 security descriptor, ACL, and handle inspection live under crates/ownrmm-agent/src/os/"
)]

use std::ffi::c_void;
use std::fmt;
use std::mem::{self, size_of};
use std::path::{Component, Path, PathBuf, Prefix};
use std::ptr;

use windows_sys::Wdk::Foundation::OBJECT_ATTRIBUTES;
use windows_sys::Wdk::Storage::FileSystem::{
    FILE_COMPLETE_IF_OPLOCKED, FILE_DIRECTORY_FILE, FILE_NON_DIRECTORY_FILE, FILE_OPEN, FILE_OPEN_FOR_BACKUP_INTENT,
    FILE_OPEN_REPARSE_POINT, FILE_SYNCHRONOUS_IO_NONALERT, NtCreateFile,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_FILE_NOT_FOUND, ERROR_NOT_ALL_ASSIGNED, ERROR_PATH_NOT_FOUND,
    ERROR_SHARING_VIOLATION, ERROR_SUCCESS, GENERIC_ALL, GENERIC_WRITE, GetLastError, HANDLE, INVALID_HANDLE_VALUE,
    LUID, NTSTATUS, OBJ_CASE_INSENSITIVE, STATUS_ACCESS_DENIED, STATUS_DELETE_PENDING, STATUS_FILE_IS_A_DIRECTORY,
    STATUS_NO_SUCH_FILE, STATUS_NOT_A_DIRECTORY, STATUS_OBJECT_NAME_NOT_FOUND, STATUS_OBJECT_PATH_NOT_FOUND,
    STATUS_OPLOCK_BREAK_IN_PROGRESS, STATUS_SHARING_VIOLATION, UNICODE_STRING,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, ConvertStringSidToSidW, GetSecurityInfo, SE_FILE_OBJECT,
    SetSecurityInfo,
};
use windows_sys::Win32::Security::{
    ACCESS_ALLOWED_ACE, ACE_HEADER, ACL, ACL_SIZE_INFORMATION, AclSizeInformation, AdjustTokenPrivileges,
    CreateWellKnownSid, DACL_SECURITY_INFORMATION, EqualSid, GetAce, GetAclInformation, GetSecurityDescriptorControl,
    GetTokenInformation, ImpersonateSelf, IsValidSecurityDescriptor, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW,
    OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID, RevertToSelf,
    SE_BACKUP_NAME, SE_DACL_PROTECTED, SE_PRIVILEGE_ENABLED, SECURITY_ATTRIBUTES, SECURITY_MAX_SID_SIZE,
    SECURITY_QUALITY_OF_SERVICE, SECURITY_STATIC_TRACKING, SecurityAnonymous, SecurityImpersonation,
    TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY, TOKEN_USER, TokenUser, WELL_KNOWN_SID_TYPE,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateDirectoryW, CreateFileW, DELETE, FILE_APPEND_DATA, FILE_ATTRIBUTE_DIRECTORY,
    FILE_ATTRIBUTE_REPARSE_POINT, FILE_DELETE_CHILD, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT,
    FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FILE_TRAVERSE,
    FILE_TYPE_DISK, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA, FileStandardInfo, GetDriveTypeW,
    GetFileInformationByHandle, GetFileInformationByHandleEx, GetFileType, OPEN_EXISTING, READ_CONTROL,
    SECURITY_ANONYMOUS, SECURITY_SQOS_PRESENT, SYNCHRONIZE, WRITE_DAC, WRITE_OWNER,
};
use windows_sys::Win32::System::IO::IO_STATUS_BLOCK;
use windows_sys::Win32::System::SystemServices::{ACCESS_ALLOWED_ACE_TYPE, ACCESS_DENIED_ACE_TYPE};
use windows_sys::Win32::System::Threading::{GetCurrentProcess, GetCurrentThread, OpenProcessToken, OpenThreadToken};
use windows_sys::Win32::System::WindowsProgramming::DRIVE_FIXED;

/// `INHERIT_ONLY_ACE` flag (`0x08` in WinNT `ACE_HEADER.AceFlags`): an ACE with this bit set does NOT apply
/// to the directory itself, only to children that inherit from it (such as `C:\`'s `(OI)(CI)(IO)(M)` ACE for
/// `Authenticated Users`).
const INHERIT_ONLY_ACE_FLAG: u8 = 0x08;

/// Access mask covering destructive or ACL-altering rights on shared OS roots (`C:\`, `C:\ProgramData`),
/// where Windows allows standard users to create unrelated sibling folders (`FILE_APPEND_DATA`/`FILE_WRITE_DATA`)
/// but never delete/rename/alter protected subdirectories owned by `SYSTEM`/`Administrators`.
const SHARED_ROOT_FORBIDDEN_MASK: u32 = DELETE | FILE_DELETE_CHILD | WRITE_DAC | WRITE_OWNER | GENERIC_ALL;

use super::handle::{OwnedHandle, OwnedLocalAlloc, path_to_wide_null, to_wide_null};

/// SDDL for the agent program directory: Owner `BUILTIN\Administrators`, `SYSTEM` + `Administrators`
/// Full Control, `Users` Read+Execute only, protected DACL (`TM-39`).
pub const SDDL_PROGRAM_DIR: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;GRGX;;;BU)";

/// SDDL for protected state, config, cache, spool, jobs, and logs: Owner `BUILTIN\Administrators`,
/// `SYSTEM` + `Administrators` Full Control only, protected DACL (`TM-39`).
///
/// Explicit `O:BA` ensures newly created files and directories are owned by `BUILTIN\Administrators`
/// even when an administrator process has its personal user SID as `TokenOwner` (for example on Windows
/// Server or hosts with UAC disabled).
pub const SDDL_STATE_DIR: &str = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";

/// SDDL for the device private key directory and DPAPI key files in `LocalSystem` service mode:
/// Owner `SYSTEM`, `SYSTEM` Full Control only, protected DACL (`D-11`, `TM-39`).
///
/// Explicit `O:SY` is required because `LocalSystem`'s default `TokenOwner` is `BUILTIN\Administrators`.
pub const SDDL_SYSTEM_ONLY_KEY: &str = "O:SYD:P(A;OICI;FA;;;SY)";

/// SDDL for creating the `SYSTEM`-only `keys` directory during `install` by an Administrator:
/// Owner `BUILTIN\Administrators` (assignable by any Administrator without `SeRestorePrivilege`),
/// `SYSTEM` Full Control only, protected DACL (`D-11`, `TM-39`). When the `LocalSystem` service starts,
/// [`ensure_system_owned_key_dir`] verifies `Owner` is `SYSTEM` or `Administrators` and upgrades it to `SYSTEM`.
const SDDL_SYSTEM_ONLY_KEY_INSTALL: &str = "O:BAD:P(A;OICI;FA;;;SY)";

/// SDDL revision 1 constant (`SDDL_REVISION_1`).
const SDDL_REVISION_1: u32 = 1;

/// Well-known TrustedInstaller service SID (owns `C:\Program Files` and `C:\Windows\System32` on Windows).
const TRUSTED_INSTALLER_SID: &str = "S-1-5-80-956008885-3418522649-1831038044-1853292631-2271478464";

/// Access mask covering every permission that allows writing, appending, modifying attributes/ACLs/ownership,
/// or deleting a file or child entry.
const WRITE_OR_MODIFY_MASK: u32 = FILE_WRITE_DATA
    | FILE_APPEND_DATA
    | FILE_WRITE_EA
    | FILE_WRITE_ATTRIBUTES
    | DELETE
    | FILE_DELETE_CHILD
    | WRITE_DAC
    | WRITE_OWNER
    | GENERIC_WRITE
    | GENERIC_ALL;

/// Specific reason an ACL custody check failed (`TM-39`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclViolation {
    /// Security descriptor is invalid or has a NULL DACL (which grants `Everyone` full control).
    NullDacl,
    /// DACL is not protected (`SE_DACL_PROTECTED` absent), allowing inherited permissive ACEs.
    UnprotectedDacl,
    /// Owner SID is not an authorized principal (`SYSTEM`, `Administrators`, or `TrustedInstaller` for system ancestors).
    UntrustedOwner,
    /// A non-admin principal holds a write, delete, modify, `WRITE_DAC`, or `WRITE_OWNER` ACE.
    NonAdminWriteAllowed,
    /// A principal other than `SYSTEM` (and `Administrators` for non-key state) holds access where forbidden.
    UnauthorizedPrincipalAccess,
    /// DACL has zero ACEs (denies even `SYSTEM`).
    EmptyDacl,
    /// The folder has no proof that setup or the agent made it (`PK-9`).
    NotOurs,
}

impl fmt::Display for AclViolation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::NullDacl => "security descriptor has a NULL DACL (world-writable)",
            Self::UnprotectedDacl => "DACL is not protected against inheritance",
            Self::UntrustedOwner => "owner SID is not SYSTEM or Administrators",
            Self::NotOurs => "the folder was not made by OwnRMM: check what is in it, and delete it",
            Self::NonAdminWriteAllowed => "non-administrator principal has write or modify access",
            Self::UnauthorizedPrincipalAccess => "unauthorized principal has access to protected state or key",
            Self::EmptyDacl => "DACL is empty",
        })
    }
}

/// Custody verification policy applied to a file or directory handle (`TM-39`, `D-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AclPolicy {
    /// Well-known Windows shared root ancestor (`C:\` or `C:\ProgramData`): owner may be `SYSTEM`,
    /// `Administrators`, or `TrustedInstaller`; inherit-only ACEs are ignored (OwnRMM paths have protected
    /// DACLs); no non-admin may hold `DELETE`, `FILE_DELETE_CHILD`, `WRITE_DAC`, `WRITE_OWNER`, or `GENERIC_ALL`.
    SharedOsRootAncestor,
    /// Non-root ancestor directory (e.g., `C:\Program Files`, `C:\Program Files\OwnRMM`, or any custom parent):
    /// owner may be `SYSTEM`, `Administrators`, or `TrustedInstaller`; inherit-only ACEs are ignored; no
    /// non-admin principal may have any write, append, delete, or ACL-modification access (`TM-39`).
    AncestorDirectory,
    /// Built-in Windows system executable (e.g., `System32\cmd.exe`, `WindowsPowerShell\v1.0\powershell.exe`):
    /// owner must be `SYSTEM`, `Administrators`, or `TrustedInstaller`; DACL may inherit from `System32`
    /// (`SE_DACL_PROTECTED` not required); no non-admin principal may have any write/modify access (`PR-138`, `TM-49`).
    SystemBinary,
    /// Another maker's program that the agent starts, and everything in its folder (`PR-312`): like [`Self::SystemBinary`], and
    /// an entry of a kind that is neither a plain grant nor a plain denial is refused.
    InstalledProgram,
    /// Agent program binary and program directory: protected DACL, owner `SYSTEM` or `Administrators`,
    /// no non-admin write/modify access (standard users may have read/execute).
    ProgramBinary,
    /// Agent config, state, cache, spool, jobs, and logs: protected DACL, owner `SYSTEM` or `Administrators`,
    /// ONLY `SYSTEM` and `Administrators` may have any `ACCESS_ALLOWED_ACE`.
    ProtectedState,
    /// Device private key directory and DPAPI key files (`LocalSystem` service): protected DACL, owner `SYSTEM`,
    /// ONLY `SYSTEM` may have any `ACCESS_ALLOWED_ACE` (neither `Administrators` nor `Users` may read or write).
    SystemOnlyKey,
    /// Test-only custody policy for CI runners executing as an Administrator user rather than `LocalSystem`:
    /// protected DACL, owner is the current process user SID, ONLY the current process user SID and `SYSTEM`
    /// may have any `ACCESS_ALLOWED_ACE`.
    #[cfg(test)]
    CurrentUserOnlyForTest,
}

/// Error returned by Windows custody checks and protected filesystem helpers.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CustodyError {
    /// Target or an ancestor component is an NTFS reparse point (symlink, junction, or mount point).
    ReparsePoint,
    /// Target or ancestor failed ACL or ownership verification.
    InvalidAcl(AclViolation),
    /// An ancestor directory is writable by a standard user (`TM-39`).
    WritableNonAdminAncestor,
    /// File is marked pending deletion (`FILE_STANDARD_INFO.DeletePending` or `ERROR_DELETE_PENDING`).
    DeletePending,
    /// File or directory does not exist.
    NotFound,
    /// Access denied by Windows.
    PermissionDenied,
    /// Sharing violation on an open file.
    SharingViolation,
    /// Path is empty, relative, contains NUL, or otherwise invalid.
    InvalidPath,
    /// Win32 API failed with the given error code.
    Win32(u32),
}

impl fmt::Display for CustodyError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match *self {
            Self::ReparsePoint => f.write_str("reparse point (symlink or junction) refused"),
            Self::InvalidAcl(v) => write!(f, "invalid ACL: {v}"),
            Self::WritableNonAdminAncestor => f.write_str("ancestor directory is writable by a non-administrator"),
            Self::DeletePending => f.write_str("file is pending deletion"),
            Self::NotFound => f.write_str("path not found"),
            Self::PermissionDenied => f.write_str("access denied"),
            Self::SharingViolation => f.write_str("sharing violation"),
            Self::InvalidPath => f.write_str("invalid Windows path"),
            Self::Win32(code) => write!(f, "Win32 error {code}"),
        }
    }
}

impl std::error::Error for CustodyError {}

/// Maps a Win32 error code (`GetLastError` / `WIN32_ERROR`) to [`CustodyError`].
#[must_use]
pub fn map_win32_error(code: u32) -> CustodyError {
    match code {
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => CustodyError::NotFound,
        ERROR_ACCESS_DENIED => CustodyError::PermissionDenied,
        ERROR_DELETE_PENDING => CustodyError::DeletePending,
        ERROR_SHARING_VIOLATION => CustodyError::SharingViolation,
        other => CustodyError::Win32(other),
    }
}

/// Owned byte buffer holding a valid binary Windows SID.
#[derive(Debug, Clone)]
pub struct SidBuf(Vec<u8>);

impl SidBuf {
    /// Constructs a well-known SID via `CreateWellKnownSid` (independent of OS display language).
    pub fn well_known(kind: WELL_KNOWN_SID_TYPE) -> Result<Self, CustodyError> {
        let mut size = SECURITY_MAX_SID_SIZE;
        let mut buf = vec![0u8; size as usize];
        // SAFETY: `buf` has capacity `SECURITY_MAX_SID_SIZE` and `size` is passed as an in/out length.
        let ok = unsafe { CreateWellKnownSid(kind, ptr::null_mut(), buf.as_mut_ptr().cast::<c_void>(), &mut size) };
        if ok == 0 {
            // SAFETY: `GetLastError` is thread-safe and reads the calling thread's last Win32 error.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        buf.truncate(size as usize);
        Ok(Self(buf))
    }

    /// Parses a canonical SID string (such as `TRUSTED_INSTALLER_SID`) via `ConvertStringSidToSidW`.
    pub fn from_string(sid_str: &str) -> Result<Self, CustodyError> {
        let wide = to_wide_null(sid_str).map_err(|_| CustodyError::InvalidPath)?;
        let mut raw_sid: PSID = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `raw_sid` receives a `LocalAlloc` SID freed by `OwnedLocalAlloc`.
        let ok = unsafe { ConvertStringSidToSidW(wide.as_ptr(), &mut raw_sid) };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let guard = OwnedLocalAlloc::new(raw_sid).ok_or(CustodyError::Win32(0))?;
        // SAFETY: `raw_sid` is a valid binary SID; `GetLengthSid` returns its exact byte length.
        let len = unsafe { windows_sys::Win32::Security::GetLengthSid(guard.as_ptr()) } as usize;
        if len == 0 || len > SECURITY_MAX_SID_SIZE as usize {
            return Err(CustodyError::Win32(0));
        }
        // SAFETY: `guard.as_ptr()` is valid for `len` bytes.
        let bytes = unsafe { std::slice::from_raw_parts(guard.as_ptr().cast::<u8>(), len) }.to_vec();
        Ok(Self(bytes))
    }

    /// Reads the current process token's user SID (`OpenProcessToken` + `GetTokenInformation(TokenUser)`).
    pub fn current_process_user() -> Result<Self, CustodyError> {
        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentProcess()` returns a pseudo-handle; `raw_token` receives a real handle wrapped below.
        let ok = unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut raw_token) };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let token = OwnedHandle::new(raw_token).ok_or(CustodyError::Win32(0))?;
        Self::user_of(token.raw())
    }

    /// Reads a token's user SID (`GetTokenInformation(TokenUser)`). The token has to be open for queries.
    pub fn user_of(token: HANDLE) -> Result<Self, CustodyError> {
        let mut needed: u32 = 0;
        // SAFETY: size query with null buffer and zero length.
        let _ = unsafe { GetTokenInformation(token, TokenUser, ptr::null_mut(), 0, &mut needed) };
        if needed == 0 || needed > 64 * 1024 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let min_words = size_of::<TOKEN_USER>().div_ceil(size_of::<u64>());
        let words = (needed as usize).div_ceil(size_of::<u64>()).max(min_words);
        let mut buf = vec![0u64; words];
        let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
        let buf_bytes_u32 = u32::try_from(buf_bytes).map_err(|_| CustodyError::Win32(0))?;
        let mut returned: u32 = 0;
        // SAFETY: `buf` is 8-byte aligned and holds `buf_bytes` bytes (>= `size_of::<TOKEN_USER>()`) for
        // `TOKEN_USER` + trailing SID.
        let ok = unsafe {
            GetTokenInformation(token, TokenUser, buf.as_mut_ptr().cast::<c_void>(), buf_bytes_u32, &mut returned)
        };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        if (returned as usize) < size_of::<TOKEN_USER>() || buf_bytes < size_of::<TOKEN_USER>() {
            return Err(CustodyError::Win32(0));
        }
        // SAFETY: `buf` is 8-byte aligned (>= `align_of::<TOKEN_USER>()`) and holds a valid `TOKEN_USER`.
        let user_sid = unsafe { (*(buf.as_ptr().cast::<TOKEN_USER>())).User.Sid };
        if user_sid.is_null() {
            return Err(CustodyError::Win32(0));
        }
        // SAFETY: `user_sid` points inside `buf` to a valid SID.
        let len = unsafe { windows_sys::Win32::Security::GetLengthSid(user_sid) } as usize;
        if len == 0 || len > SECURITY_MAX_SID_SIZE as usize {
            return Err(CustodyError::Win32(0));
        }
        // SAFETY: `user_sid` is readable for `len` bytes inside `buf`.
        let bytes = unsafe { std::slice::from_raw_parts(user_sid.cast::<u8>(), len) }.to_vec();
        Ok(Self(bytes))
    }

    /// Compares this SID with a raw Win32 `PSID` using `EqualSid`.
    #[must_use]
    pub fn equals(&self, other: PSID) -> bool {
        if other.is_null() {
            return false;
        }
        // SAFETY: both pointers refer to valid binary SIDs (`self.0` was built by Win32 SID APIs).
        unsafe { EqualSid(self.0.as_ptr().cast_mut().cast::<c_void>(), other) != 0 }
    }

    /// Returns this SID as a raw `PSID` borrowed for the lifetime of `self`.
    #[must_use]
    pub fn as_psid(&self) -> PSID {
        self.0.as_ptr().cast_mut().cast::<c_void>()
    }
}

/// Owned Windows security descriptor built from an SDDL string.
#[derive(Debug)]
pub struct OwnedSecurityDescriptor {
    alloc: OwnedLocalAlloc,
}

impl OwnedSecurityDescriptor {
    /// Parses an SDDL string via `ConvertStringSecurityDescriptorToSecurityDescriptorW`.
    pub fn from_sddl(sddl: &str) -> Result<Self, CustodyError> {
        let wide = to_wide_null(sddl).map_err(|_| CustodyError::InvalidPath)?;
        let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `wide` is NUL-terminated; `raw_sd` receives a `LocalAlloc` descriptor freed by `OwnedLocalAlloc`.
        let ok = unsafe {
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                wide.as_ptr(),
                SDDL_REVISION_1,
                &mut raw_sd,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        let alloc = OwnedLocalAlloc::new(raw_sd).ok_or(CustodyError::Win32(0))?;
        Ok(Self { alloc })
    }

    /// Builds a `SECURITY_ATTRIBUTES` struct referencing this descriptor, with `bInheritHandle = 0` (`TM-16`).
    #[must_use]
    pub fn security_attributes(&self) -> SECURITY_ATTRIBUTES {
        SECURITY_ATTRIBUTES {
            nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
            lpSecurityDescriptor: self.alloc.as_ptr(),
            bInheritHandle: 0,
        }
    }

    /// Extracts the DACL pointer from this descriptor (borrowed for the lifetime of `self`).
    pub fn dacl_ptr(&self) -> Result<*mut ACL, CustodyError> {
        let mut present: i32 = 0;
        let mut defaulted: i32 = 0;
        let mut dacl: *mut ACL = ptr::null_mut();
        // SAFETY: `self.alloc.as_ptr()` is a valid security descriptor owned by `self`.
        let ok = unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorDacl(
                self.alloc.as_ptr(),
                &mut present,
                &mut dacl,
                &mut defaulted,
            )
        };
        if ok == 0 || present == 0 || dacl.is_null() {
            return Err(CustodyError::InvalidAcl(AclViolation::NullDacl));
        }
        Ok(dacl)
    }

    /// Extracts the explicit owner SID pointer from this descriptor (`O:...`), if present, borrowed for the
    /// lifetime of `self`.
    pub fn owner_psid(&self) -> Result<Option<PSID>, CustodyError> {
        let mut defaulted: i32 = 0;
        let mut owner: PSID = ptr::null_mut();
        // SAFETY: `self.alloc.as_ptr()` is a valid security descriptor owned by `self`.
        let ok = unsafe {
            windows_sys::Win32::Security::GetSecurityDescriptorOwner(self.alloc.as_ptr(), &mut owner, &mut defaulted)
        };
        if ok == 0 {
            // SAFETY: thread-local error code.
            return Err(map_win32_error(unsafe { GetLastError() }));
        }
        if owner.is_null() { Ok(None) } else { Ok(Some(owner)) }
    }
}

/// Returns `true` if the open handle is a reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`).
pub fn handle_is_reparse_point(handle: HANDLE) -> Result<bool, CustodyError> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `handle` is an open file/directory handle and `info` is a valid output buffer.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    Ok((info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0)
}

/// Returns `true` if the open handle refers to a file or directory marked pending deletion.
pub fn handle_is_delete_pending(handle: HANDLE) -> Result<bool, CustodyError> {
    let mut std_info: FILE_STANDARD_INFO = unsafe { mem::zeroed() };
    // SAFETY: `handle` is open and `std_info` matches `FileStandardInfo`.
    let ok = unsafe {
        GetFileInformationByHandleEx(
            handle,
            FileStandardInfo,
            (&mut std_info as *mut FILE_STANDARD_INFO).cast::<c_void>(),
            u32::try_from(size_of::<FILE_STANDARD_INFO>()).unwrap_or(0),
        )
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    Ok(std_info.DeletePending)
}

/// Returns `true` if the open handle refers to a directory (`FILE_ATTRIBUTE_DIRECTORY`).
pub fn handle_is_directory(handle: HANDLE) -> Result<bool, CustodyError> {
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `handle` is open and `info` is valid.
    let ok = unsafe { GetFileInformationByHandle(handle, &mut info) };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    Ok((info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0)
}

/// Opens an existing file or directory WITHOUT following reparse points, requesting `desired_access`
/// (`READ_CONTROL` for ACL inspection, or `WRITE_DAC | READ_CONTROL` for applying a DACL), with
/// `SECURITY_ANONYMOUS` SQOS so `SYSTEM` never offers an impersonation token on unexpected endpoints (`TM-39`).
pub fn open_no_follow(path: &Path, desired_access: u32) -> Result<OwnedHandle, CustodyError> {
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;
    let sa = SECURITY_ATTRIBUTES {
        nLength: u32::try_from(size_of::<SECURITY_ATTRIBUTES>()).unwrap_or(0),
        lpSecurityDescriptor: ptr::null_mut(),
        bInheritHandle: 0,
    };
    // SAFETY: `wide` is NUL-terminated; `FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS` opens
    // files or directories directly without traversing symlinks or junctions, and `SECURITY_ANONYMOUS` prevents
    // `SYSTEM` token impersonation.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            desired_access,
            FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
            &sa,
            OPEN_EXISTING,
            FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    OwnedHandle::new(raw).ok_or(CustodyError::Win32(0))
}

/// Failure opening a user-owned or shared-root file component-by-component via `NtCreateFile` (`TM-39`, `TM-40`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RelativeOpenError {
    NotFound,
    ReparsePoint,
    Oplocked,
    AccessDenied,
    SharingViolation,
    NotRegularFile,
    Hardlinked,
    InvalidPath,
    NtStatus(NTSTATUS),
}

const RELATIVE_SHARE_ALL: u32 = FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE;

fn open_fixed_drive_root(drive: &str) -> Result<OwnedHandle, RelativeOpenError> {
    if !matches!(drive.as_bytes(), [letter, b':'] if letter.is_ascii_alphabetic()) {
        return Err(RelativeOpenError::InvalidPath);
    }
    let plain = to_wide_null(&format!("{drive}\\")).map_err(|_| RelativeOpenError::InvalidPath)?;
    // SAFETY: `plain` is NUL-terminated.
    if unsafe { GetDriveTypeW(plain.as_ptr()) } != DRIVE_FIXED {
        return Err(RelativeOpenError::InvalidPath);
    }
    let wide = to_wide_null(&format!("\\\\?\\{drive}\\")).map_err(|_| RelativeOpenError::InvalidPath)?;
    // SAFETY: `wide` is NUL-terminated; opens the fixed drive root with `SECURITY_ANONYMOUS` for traversal only.
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            FILE_TRAVERSE | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            RELATIVE_SHARE_ALL,
            ptr::null(),
            OPEN_EXISTING,
            FILE_FLAG_BACKUP_SEMANTICS | SECURITY_SQOS_PRESENT | SECURITY_ANONYMOUS,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(RelativeOpenError::InvalidPath);
    }
    OwnedHandle::new(raw).ok_or(RelativeOpenError::InvalidPath)
}

/// Opens a single path component relative to an already-verified parent directory handle via `NtCreateFile`,
/// using `FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED` and `SecurityAnonymous` SQOS (`TM-39`, `TM-40`).
fn open_relative_component(
    parent: &OwnedHandle,
    name: &str,
    desired_access: u32,
    create_options: u32,
) -> Result<OwnedHandle, RelativeOpenError> {
    let valid_name = !name.is_empty() && name != "." && name != ".." && !name.contains(['\\', '/', ':', '\0']);
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let Some(bytes) = u16::try_from(wide.len().saturating_mul(2)).ok().filter(|_| valid_name) else {
        return Err(RelativeOpenError::InvalidPath);
    };
    let unicode = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: wide.as_mut_ptr() };
    let sqos = SECURITY_QUALITY_OF_SERVICE {
        Length: u32::try_from(size_of::<SECURITY_QUALITY_OF_SERVICE>()).unwrap_or(0),
        ImpersonationLevel: SecurityAnonymous,
        ContextTrackingMode: u8::from(SECURITY_STATIC_TRACKING),
        EffectiveOnly: true,
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
        RootDirectory: parent.raw(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: &raw const sqos,
    };
    let mut raw: HANDLE = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // SAFETY: `attributes`, `unicode`, `wide`, `sqos`, and `parent` remain valid for the duration of
    // `NtCreateFile`; `raw` and `status_block` are valid out-pointers. `FILE_OPEN` opens existing objects only.
    let status: NTSTATUS = unsafe {
        NtCreateFile(
            &mut raw,
            desired_access | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            ptr::null(),
            0,
            RELATIVE_SHARE_ALL,
            FILE_OPEN,
            create_options | FILE_OPEN_REPARSE_POINT | FILE_SYNCHRONOUS_IO_NONALERT | FILE_COMPLETE_IF_OPLOCKED,
            ptr::null(),
            0,
        )
    };
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE | STATUS_DELETE_PENDING => {
            return Err(RelativeOpenError::NotFound);
        }
        STATUS_ACCESS_DENIED => return Err(RelativeOpenError::AccessDenied),
        STATUS_SHARING_VIOLATION => return Err(RelativeOpenError::SharingViolation),
        STATUS_FILE_IS_A_DIRECTORY | STATUS_NOT_A_DIRECTORY => return Err(RelativeOpenError::NotRegularFile),
        s if s < 0 => return Err(RelativeOpenError::NtStatus(s)),
        _ => {}
    }
    let Some(handle) = OwnedHandle::new(raw) else {
        return Err(RelativeOpenError::NtStatus(status));
    };
    // `FILE_COMPLETE_IF_OPLOCKED`: an unprivileged owner holding an oplock must never stall `SYSTEM`.
    if status == STATUS_OPLOCK_BREAK_IN_PROGRESS {
        return Err(RelativeOpenError::Oplocked);
    }
    match handle_is_reparse_point(handle.raw()) {
        Ok(false) => {}
        Ok(true) => return Err(RelativeOpenError::ReparsePoint),
        Err(_) => return Err(RelativeOpenError::InvalidPath),
    }
    match handle_is_delete_pending(handle.raw()) {
        Ok(false) => Ok(handle),
        Ok(true) => Err(RelativeOpenError::NotFound),
        Err(_) => Err(RelativeOpenError::InvalidPath),
    }
}

fn open_dir_walk_no_follow(base_dir: &Path, extra_segments: &[&str]) -> Result<OwnedHandle, RelativeOpenError> {
    let mut parts = base_dir.components();
    let (Some(Component::Prefix(prefix)), Some(Component::RootDir)) = (parts.next(), parts.next()) else {
        return Err(RelativeOpenError::InvalidPath);
    };
    let drive_raw = prefix.as_os_str().to_string_lossy();
    let drive = drive_raw.strip_prefix(r"\\?\").unwrap_or(&drive_raw);
    let mut dir = open_fixed_drive_root(drive)?;
    for part in parts {
        let Component::Normal(seg) = part else {
            return Err(RelativeOpenError::InvalidPath);
        };
        let Some(name) = seg.to_str() else {
            return Err(RelativeOpenError::InvalidPath);
        };
        dir = open_relative_component(&dir, name, FILE_TRAVERSE | FILE_READ_ATTRIBUTES, FILE_DIRECTORY_FILE)?;
    }
    for &seg in extra_segments {
        dir = open_relative_component(&dir, seg, FILE_TRAVERSE | FILE_READ_ATTRIBUTES, FILE_DIRECTORY_FILE)?;
    }
    Ok(dir)
}

/// Thread-scoped RAII guard that impersonates the process token on the current thread ONLY, enables
/// `SeBackupPrivilege` on that thread token, and calls `RevertToSelf()` deterministically on drop (`TM-39`, `WU-166`).
///
/// Never modifies the process token, preventing privilege races or inheritance by child script processes.
/// When the calling token does not hold `SeBackupPrivilege` (for example in an unprivileged developer test),
/// reverts immediately and falls back cleanly without panicking.
#[derive(Debug)]
pub(super) struct ThreadBackupPrivilege {
    impersonating: bool,
    enabled: bool,
}

impl ThreadBackupPrivilege {
    pub(super) fn try_enable() -> Self {
        // SAFETY: `ImpersonateSelf` assigns an impersonation copy of the process token to the current thread.
        if unsafe { ImpersonateSelf(SecurityImpersonation) } == 0 {
            return Self { impersonating: false, enabled: false };
        }
        let mut guard = Self { impersonating: true, enabled: false };

        let mut raw_token: HANDLE = ptr::null_mut();
        // SAFETY: `GetCurrentThread()` returns the pseudo-handle for this thread; `OpenAsSelf = 1`.
        let opened =
            unsafe { OpenThreadToken(GetCurrentThread(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, 1, &mut raw_token) };
        if opened == 0 {
            drop(guard);
            return Self { impersonating: false, enabled: false };
        }
        let Some(token) = OwnedHandle::new(raw_token) else {
            drop(guard);
            return Self { impersonating: false, enabled: false };
        };

        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: `SE_BACKUP_NAME` is a static NUL-terminated UTF-16 constant; `luid` is a valid out-pointer.
        if unsafe { LookupPrivilegeValueW(ptr::null(), SE_BACKUP_NAME, &mut luid) } == 0 {
            drop(token);
            drop(guard);
            return Self { impersonating: false, enabled: false };
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        // SAFETY: `token` is a valid thread token opened with `TOKEN_ADJUST_PRIVILEGES`; `tp` holds 1 entry.
        let adjusted = unsafe { AdjustTokenPrivileges(token.raw(), 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) };
        if adjusted != 0 {
            // SAFETY: `AdjustTokenPrivileges` returns non-zero even on `ERROR_NOT_ALL_ASSIGNED`; check `GetLastError`.
            let err = unsafe { GetLastError() };
            if err == ERROR_SUCCESS && err != ERROR_NOT_ALL_ASSIGNED {
                guard.enabled = true;
            }
        }
        drop(token);
        if !guard.enabled {
            drop(guard);
            return Self { impersonating: false, enabled: false };
        }
        guard
    }

    #[cfg(test)]
    pub(super) fn is_enabled(&self) -> bool {
        self.enabled
    }
}

impl Drop for ThreadBackupPrivilege {
    fn drop(&mut self) {
        if self.impersonating {
            // SAFETY: paired with `ImpersonateSelf` on this thread; discards the thread impersonation token.
            unsafe {
                let _ = RevertToSelf();
            }
            self.impersonating = false;
            self.enabled = false;
        }
    }
}

/// Safely opens a regular, non-reparse, single-link (`nNumberOfLinks == 1`) disk file beneath a user-owned or
/// shared directory by walking every component strictly via `NtCreateFile` + `OBJECT_ATTRIBUTES.RootDirectory`
/// with `FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED` and `SecurityAnonymous` SQOS (`TM-39`, `TM-40`).
///
/// When `extra_file_options` includes `FILE_OPEN_FOR_BACKUP_INTENT`, enables `SeBackupPrivilege` strictly on a
/// thread-scoped impersonation token for the leaf open so backup-intent reads bypass user-stripped DACLs.
///
/// Eliminates both full-path junction -> `\RPC Control` TOCTOU redirection and unprivileged oplock freezes.
pub fn open_user_file_no_follow(
    base_dir: &Path,
    extra_dir_segments: &[&str],
    file_name: &str,
    desired_access: u32,
    extra_file_options: u32,
) -> Result<OwnedHandle, RelativeOpenError> {
    let dir = open_dir_walk_no_follow(base_dir, extra_dir_segments)?;
    let _backup_priv =
        ((extra_file_options & FILE_OPEN_FOR_BACKUP_INTENT) != 0).then(ThreadBackupPrivilege::try_enable);
    let file = open_relative_component(
        &dir,
        file_name,
        desired_access | FILE_READ_ATTRIBUTES,
        FILE_NON_DIRECTORY_FILE | extra_file_options,
    )?;
    drop(_backup_priv);
    // SAFETY: `file` is a valid opened handle.
    if unsafe { GetFileType(file.raw()) } != FILE_TYPE_DISK {
        return Err(RelativeOpenError::NotRegularFile);
    }
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `file` is an open file handle and `info` is a valid output buffer.
    if unsafe { GetFileInformationByHandle(file.raw(), &mut info) } == 0 {
        return Err(RelativeOpenError::InvalidPath);
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
        return Err(RelativeOpenError::ReparsePoint);
    }
    if (info.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) != 0 {
        return Err(RelativeOpenError::NotRegularFile);
    }
    if info.nNumberOfLinks > 1 {
        return Err(RelativeOpenError::Hardlinked);
    }
    Ok(file)
}

/// Opens metadata (`READ_CONTROL | FILE_READ_ATTRIBUTES`) on an existing file, directory, or reparse point
/// relative to `base_dir` via `NtCreateFile` + `FILE_OPEN_FOR_BACKUP_INTENT` (with thread-scoped
/// `SeBackupPrivilege`), never triggering oplock breaks and never following symlinks or junctions
/// (`TM-39`, `WU-166`).
pub fn open_user_path_metadata_no_follow(base_dir: &Path, name: &str) -> Result<OwnedHandle, RelativeOpenError> {
    let dir = open_dir_walk_no_follow(base_dir, &[])?;
    let valid_name = !name.is_empty() && name != "." && name != ".." && !name.contains(['\\', '/', ':', '\0']);
    let mut wide: Vec<u16> = name.encode_utf16().collect();
    let Some(bytes) = u16::try_from(wide.len().saturating_mul(2)).ok().filter(|_| valid_name) else {
        return Err(RelativeOpenError::InvalidPath);
    };
    let unicode = UNICODE_STRING { Length: bytes, MaximumLength: bytes, Buffer: wide.as_mut_ptr() };
    let sqos = SECURITY_QUALITY_OF_SERVICE {
        Length: u32::try_from(size_of::<SECURITY_QUALITY_OF_SERVICE>()).unwrap_or(0),
        ImpersonationLevel: SecurityAnonymous,
        ContextTrackingMode: u8::from(SECURITY_STATIC_TRACKING),
        EffectiveOnly: true,
    };
    let attributes = OBJECT_ATTRIBUTES {
        Length: u32::try_from(size_of::<OBJECT_ATTRIBUTES>()).unwrap_or(0),
        RootDirectory: dir.raw(),
        ObjectName: &unicode,
        Attributes: OBJ_CASE_INSENSITIVE,
        SecurityDescriptor: ptr::null(),
        SecurityQualityOfService: &raw const sqos,
    };
    let mut raw: HANDLE = ptr::null_mut();
    let mut status_block = IO_STATUS_BLOCK::default();
    // Enable `SeBackupPrivilege` strictly on a thread impersonation token for this metadata-only open so
    // `FILE_OPEN_FOR_BACKUP_INTENT` bypasses user-stripped / deny-`SYSTEM` DACLs (`TM-39`, `WU-166`).
    let _backup_priv = ThreadBackupPrivilege::try_enable();
    // SAFETY: metadata-only open (`READ_CONTROL | FILE_READ_ATTRIBUTES`) with `FILE_OPEN_FOR_BACKUP_INTENT`
    // and `FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED` never blocks on oplocks and opens directories,
    // reparse points, and DACL-stripped files so caller can inspect ownership safely.
    let status: NTSTATUS = unsafe {
        NtCreateFile(
            &mut raw,
            READ_CONTROL | FILE_READ_ATTRIBUTES | SYNCHRONIZE,
            &attributes,
            &mut status_block,
            ptr::null(),
            0,
            RELATIVE_SHARE_ALL,
            FILE_OPEN,
            FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED | FILE_OPEN_FOR_BACKUP_INTENT,
            ptr::null(),
            0,
        )
    };
    drop(_backup_priv);
    match status {
        STATUS_OBJECT_NAME_NOT_FOUND | STATUS_OBJECT_PATH_NOT_FOUND | STATUS_NO_SUCH_FILE | STATUS_DELETE_PENDING => {
            Err(RelativeOpenError::NotFound)
        }
        STATUS_ACCESS_DENIED => Err(RelativeOpenError::AccessDenied),
        s if s < 0 => Err(RelativeOpenError::NtStatus(s)),
        _ => OwnedHandle::new(raw).ok_or(RelativeOpenError::NtStatus(status)),
    }
}

/// Verifies an already-opened handle against `policy`:
/// 1. Refuses any reparse point (`FILE_ATTRIBUTE_REPARSE_POINT`).
/// 2. Refuses any file/directory marked pending deletion (`DeletePending`).
/// 3. Reads owner + DACL directly from `handle` (`GetSecurityInfo`) and verifies ownership, DACL protection,
///    and every `ACCESS_ALLOWED_ACE` against `policy`.
pub fn verify_handle_custody(handle: HANDLE, policy: AclPolicy) -> Result<(), CustodyError> {
    if handle_is_reparse_point(handle)? {
        return Err(CustodyError::ReparsePoint);
    }
    if handle_is_delete_pending(handle)? {
        return Err(CustodyError::DeletePending);
    }

    let mut owner_sid: PSID = ptr::null_mut();
    let mut dacl: *mut ACL = ptr::null_mut();
    let mut raw_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
    // SAFETY: `handle` is open with at least `READ_CONTROL`; `raw_sd` is freed by `OwnedLocalAlloc`.
    let err = unsafe {
        GetSecurityInfo(
            handle,
            SE_FILE_OBJECT,
            OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
            &mut owner_sid,
            ptr::null_mut(),
            &mut dacl,
            ptr::null_mut(),
            &mut raw_sd,
        )
    };
    if err != ERROR_SUCCESS {
        return Err(map_win32_error(err));
    }
    let sd_guard = OwnedLocalAlloc::new(raw_sd).ok_or(CustodyError::InvalidAcl(AclViolation::NullDacl))?;

    // SAFETY: `sd_guard.as_ptr()` was returned by `GetSecurityInfo`.
    if unsafe { IsValidSecurityDescriptor(sd_guard.as_ptr()) } == 0 {
        return Err(CustodyError::InvalidAcl(AclViolation::NullDacl));
    }
    if dacl.is_null() {
        return Err(CustodyError::InvalidAcl(AclViolation::NullDacl));
    }

    // Check `SE_DACL_PROTECTED` on all OwnRMM-owned policies (system ancestors and built-in OS binaries
    // under `C:\Windows\System32` inherit from their OS parents and need not set `SE_DACL_PROTECTED`).
    if !matches!(
        policy,
        AclPolicy::AncestorDirectory
            | AclPolicy::SharedOsRootAncestor
            | AclPolicy::SystemBinary
            | AclPolicy::InstalledProgram
    ) {
        let mut control: u16 = 0;
        let mut revision: u32 = 0;
        // SAFETY: `sd_guard.as_ptr()` is a valid security descriptor.
        let ok = unsafe { GetSecurityDescriptorControl(sd_guard.as_ptr(), &mut control, &mut revision) };
        if ok == 0 || (control & SE_DACL_PROTECTED) == 0 {
            return Err(CustodyError::InvalidAcl(AclViolation::UnprotectedDacl));
        }
    }

    let system_sid = SidBuf::well_known(WinLocalSystemSid)?;
    let admins_sid = SidBuf::well_known(WinBuiltinAdministratorsSid)?;
    let trusted_installer_sid = SidBuf::from_string(TRUSTED_INSTALLER_SID)?;
    #[cfg(test)]
    let current_user_sid =
        if matches!(policy, AclPolicy::CurrentUserOnlyForTest) { Some(SidBuf::current_process_user()?) } else { None };

    // Verify owner SID.
    let owner_ok = match policy {
        AclPolicy::SharedOsRootAncestor
        | AclPolicy::AncestorDirectory
        | AclPolicy::SystemBinary
        | AclPolicy::InstalledProgram => {
            system_sid.equals(owner_sid) || admins_sid.equals(owner_sid) || trusted_installer_sid.equals(owner_sid)
        }
        AclPolicy::ProgramBinary | AclPolicy::ProtectedState => {
            system_sid.equals(owner_sid) || admins_sid.equals(owner_sid)
        }
        AclPolicy::SystemOnlyKey => system_sid.equals(owner_sid),
        #[cfg(test)]
        AclPolicy::CurrentUserOnlyForTest => {
            // Elevated Windows Administrator processes default `TokenOwner` to `BUILTIN\Administrators`
            // even when the DACL grants access exclusively to `SYSTEM` and the current user SID.
            current_user_sid.as_ref().is_some_and(|u| u.equals(owner_sid))
                || system_sid.equals(owner_sid)
                || admins_sid.equals(owner_sid)
        }
    };
    if !owner_ok {
        return Err(CustodyError::InvalidAcl(AclViolation::UntrustedOwner));
    }

    // Inspect every ACE in the DACL.
    let mut acl_size: ACL_SIZE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `dacl` is non-null and valid inside `sd_guard`.
    let ok = unsafe {
        GetAclInformation(
            dacl,
            (&mut acl_size as *mut ACL_SIZE_INFORMATION).cast::<c_void>(),
            u32::try_from(size_of::<ACL_SIZE_INFORMATION>()).unwrap_or(0),
            AclSizeInformation,
        )
    };
    if ok == 0 {
        return Err(CustodyError::InvalidAcl(AclViolation::NullDacl));
    }
    if acl_size.AceCount == 0 {
        return Err(CustodyError::InvalidAcl(AclViolation::EmptyDacl));
    }

    for idx in 0..acl_size.AceCount {
        let mut ace_ptr: *mut c_void = ptr::null_mut();
        // SAFETY: `idx < acl_size.AceCount` and `dacl` is valid.
        if unsafe { GetAce(dacl, idx, &mut ace_ptr) } == 0 || ace_ptr.is_null() {
            return Err(CustodyError::InvalidAcl(AclViolation::NullDacl));
        }
        // SAFETY: every ACE begins with an `ACE_HEADER`.
        let header = unsafe { *(ace_ptr.cast::<ACE_HEADER>()) };
        if u32::from(header.AceType) != ACCESS_ALLOWED_ACE_TYPE {
            // Other types can allow access too, under a condition. OwnRMM never writes one on what is its own.
            if u32::from(header.AceType) != ACCESS_DENIED_ACE_TYPE
                && !matches!(
                    policy,
                    AclPolicy::SharedOsRootAncestor | AclPolicy::AncestorDirectory | AclPolicy::SystemBinary
                )
            {
                return Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess));
            }
            continue;
        }
        let is_inherit_only = (header.AceFlags & INHERIT_ONLY_ACE_FLAG) != 0;
        // On OS ancestor directories and system binaries, `INHERIT_ONLY_ACE` entries do not apply to the object
        // itself and cannot propagate into OwnRMM's `SE_DACL_PROTECTED` directories.
        if is_inherit_only
            && matches!(
                policy,
                AclPolicy::SharedOsRootAncestor
                    | AclPolicy::AncestorDirectory
                    | AclPolicy::SystemBinary
                    | AclPolicy::InstalledProgram
            )
        {
            continue;
        }
        // SAFETY: `AceType == ACCESS_ALLOWED_ACE_TYPE` guarantees an `ACCESS_ALLOWED_ACE` layout with the
        // trustee SID starting at the address of `SidStart`.
        let allowed_ace = unsafe { &*(ace_ptr.cast::<ACCESS_ALLOWED_ACE>()) };
        let mask = allowed_ace.Mask;
        let ace_sid: PSID = (&raw const allowed_ace.SidStart).cast_mut().cast::<c_void>();

        let is_system = system_sid.equals(ace_sid);
        let is_admins = admins_sid.equals(ace_sid);
        let is_trusted_installer = trusted_installer_sid.equals(ace_sid);

        match policy {
            AclPolicy::SharedOsRootAncestor => {
                if !(is_system || is_admins || is_trusted_installer) && (mask & SHARED_ROOT_FORBIDDEN_MASK) != 0 {
                    return Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed));
                }
            }
            AclPolicy::AncestorDirectory | AclPolicy::SystemBinary | AclPolicy::InstalledProgram => {
                if !(is_system || is_admins || is_trusted_installer) && (mask & WRITE_OR_MODIFY_MASK) != 0 {
                    return Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed));
                }
            }
            AclPolicy::ProgramBinary => {
                if !(is_system || is_admins) && (mask & WRITE_OR_MODIFY_MASK) != 0 {
                    return Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed));
                }
            }
            AclPolicy::ProtectedState => {
                if !(is_system || is_admins) {
                    if (mask & WRITE_OR_MODIFY_MASK) != 0 {
                        return Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed));
                    }
                    return Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess));
                }
            }
            AclPolicy::SystemOnlyKey => {
                if !is_system {
                    return Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess));
                }
            }
            #[cfg(test)]
            AclPolicy::CurrentUserOnlyForTest => {
                let is_current = current_user_sid.as_ref().is_some_and(|u| u.equals(ace_sid));
                if !(is_system || is_current) {
                    return Err(CustodyError::InvalidAcl(AclViolation::UnauthorizedPrincipalAccess));
                }
            }
        }
    }

    Ok(())
}

/// Walks every existing ancestor component of `path` from the drive root downward, rejecting any reparse
/// point (symlink/junction/mount point) and, when `require_admin_only_ancestors` is `true`, refusing any
/// ancestor directory writable by a non-administrator (`TM-39`).
pub fn verify_ancestors(path: &Path, require_admin_only_ancestors: bool) -> Result<(), CustodyError> {
    if !path.is_absolute() {
        return Err(CustodyError::InvalidPath);
    }
    let mut prefix = PathBuf::new();
    let components: Vec<Component<'_>> = path.components().collect();
    if components.is_empty() {
        return Err(CustodyError::InvalidPath);
    }

    // Walk every ancestor strictly above the leaf (the leaf itself is verified with its own policy).
    let ancestor_count = components.len().saturating_sub(1);
    for comp in components.into_iter().take(ancestor_count) {
        match comp {
            Component::Prefix(_) => {
                prefix.push(comp.as_os_str());
                // Wait until we have both drive prefix and root dir (`C:\` or `\\?\C:\`) before opening.
                continue;
            }
            Component::RootDir => {
                prefix.push(comp.as_os_str());
            }
            Component::Normal(seg) => {
                prefix.push(seg);
            }
            Component::CurDir | Component::ParentDir => {
                return Err(CustodyError::InvalidPath);
            }
        }

        let handle = match open_no_follow(&prefix, READ_CONTROL) {
            Ok(h) => h,
            Err(CustodyError::NotFound) => {
                // Ancestor doesn't exist yet (e.g. during initial install before parent creation).
                continue;
            }
            Err(err) => return Err(err),
        };

        if handle_is_reparse_point(handle.raw())? {
            return Err(CustodyError::ReparsePoint);
        }
        if require_admin_only_ancestors {
            let ancestor_policy = if is_shared_windows_root(&prefix) {
                AclPolicy::SharedOsRootAncestor
            } else {
                AclPolicy::AncestorDirectory
            };
            match verify_handle_custody(handle.raw(), ancestor_policy) {
                Ok(()) => {}
                Err(CustodyError::ReparsePoint) => return Err(CustodyError::ReparsePoint),
                Err(CustodyError::InvalidAcl(_)) => return Err(CustodyError::WritableNonAdminAncestor),
                Err(err) => return Err(err),
            }
        }
    }
    Ok(())
}

/// Returns `true` for a Windows drive root (`X:\`) or its standard shared `%ProgramData%` directory
/// (`X:\ProgramData`), where Windows grants standard users append-only creation of unrelated sibling folders
/// without granting delete/rename/ACL rights over protected OwnRMM subdirectories.
///
/// Inspects normalized `path.components()` directly so separator variants (`/`, duplicate `\\`, trailing
/// separators, `\\?\` verbatim prefixes) always agree with [`verify_ancestors`].
pub(super) fn is_shared_windows_root(path: &Path) -> bool {
    let mut components = path.components();
    let Some(Component::Prefix(prefix)) = components.next() else {
        return false;
    };
    if !matches!(prefix.kind(), Prefix::Disk(_) | Prefix::VerbatimDisk(_)) {
        return false;
    }
    if !matches!(components.next(), Some(Component::RootDir)) {
        return false;
    }
    match (components.next(), components.next()) {
        (None, None) => true,
        (Some(Component::Normal(seg)), None) => seg.to_str().is_some_and(|s| s.eq_ignore_ascii_case("ProgramData")),
        _ => false,
    }
}

/// Ensures `path` is owned by `SYSTEM` and carries `SDDL_SYSTEM_ONLY_KEY` (`D:P(A;OICI;FA;;;SY)`).
///
/// Called by the `LocalSystem` service when opening `keys/`: if `install` (running as an Administrator)
/// initially created `keys/` with `Owner = BUILTIN\Administrators` and `DACL = SYSTEM-only`, this atomically
/// upgrades the owner to `SYSTEM` after confirming the existing owner is already `SYSTEM` or `Administrators`
/// (refusing any directory owned by a standard user or any reparse point).
pub fn ensure_system_owned_key_dir(path: &Path) -> Result<(), CustodyError> {
    verify_ancestors(path, true)?;
    let sd = OwnedSecurityDescriptor::from_sddl(SDDL_SYSTEM_ONLY_KEY)?;
    let sa = sd.security_attributes();
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;

    // SAFETY: `wide` is NUL-terminated and `sa` references `sd`.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            return Err(map_win32_error(code));
        }
        let h = open_no_follow(path, WRITE_OWNER | WRITE_DAC | READ_CONTROL)?;
        if handle_is_reparse_point(h.raw())? {
            return Err(CustodyError::ReparsePoint);
        }
        if !handle_is_directory(h.raw())? {
            return Err(CustodyError::InvalidPath);
        }
        // Confirm existing owner is already SYSTEM or Administrators before taking ownership.
        let mut cur_owner: PSID = ptr::null_mut();
        let mut cur_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
        // SAFETY: `h` has `READ_CONTROL`; `cur_sd` is freed by `OwnedLocalAlloc`.
        let err = unsafe {
            GetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION,
                &mut cur_owner,
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
                &mut cur_sd,
            )
        };
        if err != ERROR_SUCCESS {
            return Err(map_win32_error(err));
        }
        let _sd_guard = OwnedLocalAlloc::new(cur_sd).ok_or(CustodyError::InvalidAcl(AclViolation::NullDacl))?;
        let system_sid = SidBuf::well_known(WinLocalSystemSid)?;
        let admins_sid = SidBuf::well_known(WinBuiltinAdministratorsSid)?;
        if !(system_sid.equals(cur_owner) || admins_sid.equals(cur_owner)) {
            return Err(CustodyError::InvalidAcl(AclViolation::UntrustedOwner));
        }
        let dacl = sd.dacl_ptr()?;
        // SAFETY: `h` has `WRITE_OWNER | WRITE_DAC`; sets owner to `SYSTEM` and protected `SYSTEM`-only DACL.
        let set_err = unsafe {
            SetSecurityInfo(
                h.raw(),
                SE_FILE_OBJECT,
                OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                system_sid.as_psid(),
                ptr::null_mut(),
                dacl,
                ptr::null_mut(),
            )
        };
        if set_err != ERROR_SUCCESS {
            return Err(map_win32_error(set_err));
        }
    }

    verify_path_custody(path, AclPolicy::SystemOnlyKey, true)
}

/// Verifies both ancestors and the target path against `policy` without following reparse points (`TM-39`).
pub fn verify_path_custody(
    path: &Path,
    policy: AclPolicy,
    check_ancestors_admin_only: bool,
) -> Result<(), CustodyError> {
    verify_ancestors(path, check_ancestors_admin_only)?;
    let handle = open_no_follow(path, READ_CONTROL)?;
    verify_handle_custody(handle.raw(), policy)
}

/// Applies the protected DACL (and explicit owner SID, when `O:...` is present in `sddl`) to an existing
/// non-reparse file or directory by handle (no path-based TOCTOU).
pub fn apply_protected_dacl(path: &Path, sddl: &str) -> Result<(), CustodyError> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let dacl = sd.dacl_ptr()?;
    let desired_owner = sd.owner_psid()?;

    if let Some(owner_sid) = desired_owner {
        match open_no_follow(path, WRITE_OWNER | WRITE_DAC | READ_CONTROL) {
            Ok(handle) => {
                if handle_is_reparse_point(handle.raw())? {
                    return Err(CustodyError::ReparsePoint);
                }
                // SAFETY: `handle` is open with `WRITE_OWNER | WRITE_DAC`; `owner_sid` and `dacl` live in `sd`.
                let err = unsafe {
                    SetSecurityInfo(
                        handle.raw(),
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        owner_sid,
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    )
                };
                if err != ERROR_SUCCESS {
                    return Err(map_win32_error(err));
                }
                return Ok(());
            }
            Err(CustodyError::PermissionDenied) => {
                // An object's existing owner implicitly holds `READ_CONTROL | WRITE_DAC` even when the DACL
                // strips `WRITE_OWNER`. If the owner already matches `owner_sid`, update the protected DACL only.
                let handle = open_no_follow(path, WRITE_DAC | READ_CONTROL)?;
                if handle_is_reparse_point(handle.raw())? {
                    return Err(CustodyError::ReparsePoint);
                }
                let mut cur_owner: PSID = ptr::null_mut();
                let mut cur_sd: PSECURITY_DESCRIPTOR = ptr::null_mut();
                // SAFETY: `handle` has `READ_CONTROL`; `cur_sd` is freed by `OwnedLocalAlloc`.
                let gerr = unsafe {
                    GetSecurityInfo(
                        handle.raw(),
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION,
                        &mut cur_owner,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        &mut cur_sd,
                    )
                };
                if gerr != ERROR_SUCCESS {
                    return Err(map_win32_error(gerr));
                }
                let _cur_guard =
                    OwnedLocalAlloc::new(cur_sd).ok_or(CustodyError::InvalidAcl(AclViolation::NullDacl))?;
                // SAFETY: both `cur_owner` and `owner_sid` are valid binary SIDs if non-null.
                if cur_owner.is_null() || unsafe { EqualSid(cur_owner, owner_sid) } == 0 {
                    return Err(CustodyError::PermissionDenied);
                }
                // SAFETY: `handle` is open with `WRITE_DAC` and `dacl` lives inside `sd`.
                let err = unsafe {
                    SetSecurityInfo(
                        handle.raw(),
                        SE_FILE_OBJECT,
                        DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    )
                };
                if err != ERROR_SUCCESS {
                    return Err(map_win32_error(err));
                }
                return Ok(());
            }
            Err(err) => return Err(err),
        }
    }

    let handle = open_no_follow(path, WRITE_DAC | READ_CONTROL)?;
    if handle_is_reparse_point(handle.raw())? {
        return Err(CustodyError::ReparsePoint);
    }
    // SAFETY: `handle` is open with `WRITE_DAC` and `dacl` points to a valid ACL inside `sd`.
    let err = unsafe {
        SetSecurityInfo(
            handle.raw(),
            SE_FILE_OBJECT,
            DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
            ptr::null_mut(),
            ptr::null_mut(),
            dacl,
            ptr::null_mut(),
        )
    };
    if err != ERROR_SUCCESS {
        return Err(map_win32_error(err));
    }
    Ok(())
}

/// Creates a directory atomically with the protected SDDL security descriptor, or hardens and verifies it
/// if it already exists (`TM-39`, `TM-40`). Refuses reparse points at both ancestors and target.
pub fn ensure_protected_dir(
    path: &Path,
    sddl: &str,
    policy: AclPolicy,
    check_ancestors_admin_only: bool,
) -> Result<(), CustodyError> {
    verify_ancestors(path, check_ancestors_admin_only)?;
    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.security_attributes();
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;

    // SAFETY: `wide` is NUL-terminated and `sa` references `sd`, which outlives `CreateDirectoryW`.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            return Err(map_win32_error(code));
        }
        // Directory already exists: refuse reparse point, verify it's a directory, then harden its DACL.
        let check_handle = open_no_follow(path, READ_CONTROL)?;
        if handle_is_reparse_point(check_handle.raw())? {
            return Err(CustodyError::ReparsePoint);
        }
        if !handle_is_directory(check_handle.raw())? {
            return Err(CustodyError::InvalidPath);
        }
        drop(check_handle);
        apply_protected_dacl(path, sddl)?;
    }

    // Final verification directly on an opened handle (when caller has READ_CONTROL; note that an
    // Administrator applying SDDL_SYSTEM_ONLY_KEY removes their own READ_CONTROL, which is handled cleanly
    // by `ensure_system_only_dir_for_install` below).
    verify_path_custody(path, policy, check_ancestors_admin_only)
}

/// Creates a protected directory, or protects one that `SYSTEM` or Administrators own (`PK-9`).
///
/// Only for a place where standard users cannot make folders, or inside a folder that is ours. Rejects any path
/// whose immediate parent is a shared OS root (`C:\`, `C:\ProgramData`) where standard users can plant or move
/// folders; use [`super::own_folder`] there (`PK-9`, `TM-39`, `TM-40`).
pub fn ensure_own_protected_dir(path: &Path, sddl: &str, policy: AclPolicy) -> Result<(), CustodyError> {
    if path.parent().is_none_or(is_shared_windows_root) {
        return Err(CustodyError::WritableNonAdminAncestor);
    }
    let handle = match open_no_follow(path, READ_CONTROL) {
        Ok(handle) => handle,
        Err(CustodyError::NotFound) => return create_or_verify_protected_dir(path, sddl, policy),
        Err(err) => return Err(err),
    };
    match verify_handle_custody(handle.raw(), AclPolicy::AncestorDirectory) {
        // An administrator has loosened the list of a folder that is ours.
        Ok(()) | Err(CustodyError::InvalidAcl(AclViolation::NonAdminWriteAllowed)) => {}
        Err(err) => return Err(err),
    }
    drop(handle);
    ensure_protected_dir(path, sddl, policy, true)
}

/// Creates a protected directory in one call. Says `false` if there is something of that name already.
pub fn create_protected_dir(path: &Path, sddl: &str) -> Result<bool, CustodyError> {
    let sd = OwnedSecurityDescriptor::from_sddl(sddl)?;
    let sa = sd.security_attributes();
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;
    // SAFETY: `wide` is NUL-terminated and `sa` references `sd`, which outlives the call.
    if unsafe { CreateDirectoryW(wide.as_ptr(), &sa) } != 0 {
        return Ok(true);
    }
    // SAFETY: thread-local error code.
    match unsafe { GetLastError() } {
        windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS => Ok(false),
        code => Err(map_win32_error(code)),
    }
}

/// Creates a protected directory, or checks the one that is there and changes nothing about it (`PK-9`).
///
/// [`ensure_protected_dir`] would take over a directory that somebody else made, with whatever they put inside.
pub fn create_or_verify_protected_dir(path: &Path, sddl: &str, policy: AclPolicy) -> Result<(), CustodyError> {
    verify_ancestors(path, true)?;
    create_protected_dir(path, sddl)?;
    let handle = open_no_follow(path, READ_CONTROL)?;
    if !handle_is_directory(handle.raw())? {
        return Err(CustodyError::InvalidPath);
    }
    verify_handle_custody(handle.raw(), policy)
}

/// Creates or hardens the `SYSTEM`-only `keys` directory during installation by an Administrator:
/// assigns `Owner = BUILTIN\Administrators` and `DACL = D:P(A;OICI;FA;;;SY)` (`SDDL_SYSTEM_ONLY_KEY_INSTALL`).
/// Once `D:P(A;OICI;FA;;;SY)` is applied, `Administrators` lose normal open access until the `LocalSystem`
/// service opens it and upgrades ownership to `SYSTEM` in [`ensure_system_owned_key_dir`].
pub fn ensure_system_only_dir_for_install(path: &Path, check_ancestors_admin_only: bool) -> Result<(), CustodyError> {
    verify_ancestors(path, check_ancestors_admin_only)?;
    let sd = OwnedSecurityDescriptor::from_sddl(SDDL_SYSTEM_ONLY_KEY_INSTALL)?;
    let sa = sd.security_attributes();
    let wide = path_to_wide_null(path).map_err(|_| CustodyError::InvalidPath)?;

    // SAFETY: `wide` is NUL-terminated and `sa` references `sd`.
    let created = unsafe { CreateDirectoryW(wide.as_ptr(), &sa) };
    if created == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        if code != windows_sys::Win32::Foundation::ERROR_ALREADY_EXISTS {
            return Err(map_win32_error(code));
        }
        // If already locked down to SYSTEM-only, an Administrator gets ERROR_ACCESS_DENIED on open, which
        // confirms it cannot be opened without SYSTEM; if openable (e.g. freshly created), verify non-reparse
        // and apply `Owner = Administrators` + `SYSTEM`-only protected DACL now.
        match open_no_follow(path, WRITE_OWNER | WRITE_DAC | READ_CONTROL) {
            Ok(h) => {
                if handle_is_reparse_point(h.raw())? {
                    return Err(CustodyError::ReparsePoint);
                }
                if !handle_is_directory(h.raw())? {
                    return Err(CustodyError::InvalidPath);
                }
                let admins_sid = SidBuf::well_known(WinBuiltinAdministratorsSid)?;
                let dacl = sd.dacl_ptr()?;
                // SAFETY: `h` has `WRITE_OWNER | WRITE_DAC`; `admins_sid` and `dacl` are valid.
                let err = unsafe {
                    SetSecurityInfo(
                        h.raw(),
                        SE_FILE_OBJECT,
                        OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                        admins_sid.as_psid(),
                        ptr::null_mut(),
                        dacl,
                        ptr::null_mut(),
                    )
                };
                if err != ERROR_SUCCESS {
                    return Err(map_win32_error(err));
                }
            }
            Err(CustodyError::PermissionDenied) => {
                // Already locked down to SYSTEM-only; still verify via `0` (metadata-only) access that it is
                // not a reparse point!
                let meta = open_no_follow(path, 0)?;
                if handle_is_reparse_point(meta.raw())? {
                    return Err(CustodyError::ReparsePoint);
                }
                if !handle_is_directory(meta.raw())? {
                    return Err(CustodyError::InvalidPath);
                }
            }
            Err(err) => return Err(err),
        }
    }
    Ok(())
}

/// Returns `true` if the current process token user SID is `NT AUTHORITY\SYSTEM` (`WinLocalSystemSid`).
pub fn is_current_process_local_system() -> Result<bool, CustodyError> {
    let user = SidBuf::current_process_user()?;
    let system = SidBuf::well_known(WinLocalSystemSid)?;
    Ok(system.equals(user.as_psid()))
}

/// Builds a test-only SDDL granting Full Control strictly to `SYSTEM` and the current process user SID.
#[cfg(test)]
pub fn current_user_only_sddl() -> Result<String, CustodyError> {
    let sid = SidBuf::current_process_user()?;
    let mut raw_str: *mut u16 = ptr::null_mut();
    // SAFETY: `sid.as_psid()` is a valid binary SID; `raw_str` is freed via `OwnedLocalAlloc`.
    let ok =
        unsafe { windows_sys::Win32::Security::Authorization::ConvertSidToStringSidW(sid.as_psid(), &mut raw_str) };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(map_win32_error(unsafe { GetLastError() }));
    }
    let guard = OwnedLocalAlloc::new(raw_str.cast::<c_void>()).ok_or(CustodyError::Win32(0))?;
    // SAFETY: `raw_str` is a valid NUL-terminated UTF-16 SID string.
    let sid_text = unsafe { super::handle::wide_ptr_to_string(guard.as_ptr().cast::<u16>(), 256) }
        .ok_or(CustodyError::Win32(0))?;
    Ok(format!("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;{sid_text})"))
}
