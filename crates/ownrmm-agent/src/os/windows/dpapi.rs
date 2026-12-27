//! DPAPI-protected Ed25519 device private key custody on Windows (`D-11`, `TM-1`, `TM-39`, `P1.6c`).
//!
//! Each device key seed (`KeySlot::Active`, `KeySlot::Pending`) is encrypted via Win32 `CryptProtectData`
//! scoped to the running `LocalSystem` account (`CRYPTPROTECT_UI_FORBIDDEN`, NEVER `CRYPTPROTECT_LOCAL_MACHINE`)
//! with slot-specific domain-separation entropy, and persisted atomically inside a `SYSTEM`-only directory
//! (`D:P(A;OICI;FA;;;SY)`). Plaintext key material is wiped with volatile zeroization before freeing.

#![expect(unsafe_code, reason = "Win32 DPAPI and atomic protected key file I/O live under crates/ownrmm-agent/src/os/")]

use std::ffi::c_void;
use std::fmt;
use std::path::{Path, PathBuf};
use std::ptr;
use std::thread;
use std::time::Duration;

use ownrmm_agent_core::clock::{OsRandom, RandomSource};
use ownrmm_agent_core::os::{KeyCustody, KeySlot, PolicyCacheCustody, StorageError};
use ownrmm_proto::encoding::hex_encode;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_DELETE_PENDING, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SHARING_VIOLATION,
    GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Security::Cryptography::{
    CRYPT_INTEGER_BLOB, CRYPTPROTECT_UI_FORBIDDEN, CryptProtectData, CryptUnprotectData,
};
use windows_sys::Win32::Storage::FileSystem::{
    CREATE_NEW, CreateFileW, DeleteFileW, FILE_FLAG_OPEN_REPARSE_POINT, FILE_FLAG_WRITE_THROUGH, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FlushFileBuffers, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW, OPEN_EXISTING,
    READ_CONTROL, ReadFile, WriteFile,
};

#[cfg(test)]
use super::acl::ensure_protected_dir;
use super::acl::{
    AclPolicy, CustodyError, OwnedSecurityDescriptor, SDDL_SYSTEM_ONLY_KEY, ensure_system_owned_key_dir,
    handle_is_reparse_point, verify_ancestors, verify_handle_custody,
};
use super::handle::{OwnedHandle, OwnedLocalAlloc, OwnedSecretLocalAlloc, path_to_wide_null, secure_zero};
use super::storage::TRANSIENT_RETRY_DELAYS_MS;

/// Maximum DPAPI ciphertext blob size accepted for a 32-byte Ed25519 seed (`16 KiB`).
const MAX_DPAPI_BLOB_BYTES: usize = 16 * 1024;
/// Maximum DPAPI ciphertext blob size accepted for a sealed policy cache record (`1.5 MiB` headroom over 1 MiB
/// `MAX_POLICY_RECORD_BYTES`, `DF-55`, `PR-92`).
const MAX_POLICY_DPAPI_BLOB_BYTES: usize = 1536 * 1024;

/// Slot-specific domain-separation entropy so Pending, Active, and Policy Cache DPAPI blobs cannot be substituted.
const ENTROPY_ACTIVE: &[u8] = b"ownrmm.v1.device-key.active\0";
const ENTROPY_PENDING: &[u8] = b"ownrmm.v1.device-key.pending\0";
const ENTROPY_POLICY_CACHE: &[u8] = b"ownrmm.v1.policy-cache\0";
const POLICY_CACHE_FILENAME: &str = "policy.cache.dpapi";

fn slot_filename(slot: KeySlot) -> &'static str {
    match slot {
        KeySlot::Active => "device.active.dpapi",
        KeySlot::Pending => "device.pending.dpapi",
    }
}

fn slot_entropy(slot: KeySlot) -> &'static [u8] {
    match slot {
        KeySlot::Active => ENTROPY_ACTIVE,
        KeySlot::Pending => ENTROPY_PENDING,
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
        CustodyError::Win32(_) => StorageError::Io(std::io::ErrorKind::Other),
    }
}

/// DPAPI-backed implementation of [`KeyCustody`] for Windows (`D-11`, `TM-1`, `TM-39`, `P1.6c`).
///
/// `Debug` prints only the directory path and policy mode; it never reveals key bytes.
pub struct WindowsDpapiKeyCustody {
    keys_dir: PathBuf,
    sddl: String,
    policy: AclPolicy,
    check_ancestors_admin_only: bool,
}

impl fmt::Debug for WindowsDpapiKeyCustody {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WindowsDpapiKeyCustody")
            .field("keys_dir", &self.keys_dir)
            .field("policy", &self.policy)
            .finish()
    }
}

impl WindowsDpapiKeyCustody {
    /// Opens or creates a `SYSTEM`-only DPAPI key custody directory for the `LocalSystem` Windows service.
    ///
    /// # Errors
    ///
    /// Returns [`CustodyError`] if any ancestor or the directory is a reparse point, writable by a standard
    /// user, or fails `AclPolicy::SystemOnlyKey`.
    pub fn for_service(keys_dir: PathBuf) -> Result<Self, CustodyError> {
        ensure_system_owned_key_dir(&keys_dir)?;
        Ok(Self {
            keys_dir,
            sddl: SDDL_SYSTEM_ONLY_KEY.to_owned(),
            policy: AclPolicy::SystemOnlyKey,
            check_ancestors_admin_only: true,
        })
    }

    /// The same directory for reading only: nothing is made, and nothing about it is changed (`UP-9`). Each file is checked
    /// when it is read.
    #[must_use]
    pub fn for_reading(keys_dir: PathBuf) -> Self {
        Self {
            keys_dir,
            sddl: SDDL_SYSTEM_ONLY_KEY.to_owned(),
            policy: AclPolicy::SystemOnlyKey,
            check_ancestors_admin_only: true,
        }
    }

    /// Returns whether a custody-verified DPAPI seed blob is currently present for `slot` without decrypting it.
    #[must_use]
    pub fn has_seed(&self, slot: KeySlot) -> bool {
        matches!(self.read_protected_file(&self.slot_path(slot), MAX_DPAPI_BLOB_BYTES), Ok(Some(_)))
    }

    /// Test-only constructor scoped to the current elevated user on CI Windows runners (where `cargo test`
    /// runs as an Administrator user rather than `LocalSystem`). Exercises the exact same `CryptProtectData`,
    /// `CryptUnprotectData`, atomic replace, reparse-point checks, and protected DACL checks.
    #[cfg(test)]
    pub fn for_current_user_test(keys_dir: PathBuf) -> Result<Self, CustodyError> {
        let sddl = super::acl::current_user_only_sddl()?;
        ensure_protected_dir(&keys_dir, &sddl, AclPolicy::CurrentUserOnlyForTest, false)?;
        Ok(Self { keys_dir, sddl, policy: AclPolicy::CurrentUserOnlyForTest, check_ancestors_admin_only: false })
    }

    /// Directory holding the protected DPAPI key and policy cache files.
    #[must_use]
    pub fn keys_dir(&self) -> &Path {
        &self.keys_dir
    }

    /// Full path to the DPAPI-protected compiled policy cache file (`DF-55`).
    #[must_use]
    pub fn policy_cache_path(&self) -> PathBuf {
        self.keys_dir.join(POLICY_CACHE_FILENAME)
    }

    fn slot_path(&self, slot: KeySlot) -> PathBuf {
        self.keys_dir.join(slot_filename(slot))
    }

    /// Verifies the keys directory itself has not been swapped for a reparse point or weakened ACL.
    fn verify_dir(&self) -> Result<(), StorageError> {
        super::acl::verify_path_custody(&self.keys_dir, self.policy, self.check_ancestors_admin_only)
            .map_err(map_custody_to_storage)
    }

    fn read_protected_file(&self, path: &Path, max_blob_bytes: usize) -> Result<Option<Vec<u8>>, StorageError> {
        self.verify_dir()?;
        let wide = path_to_wide_null(path).map_err(|_| StorageError::InvalidPath)?;

        // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` prevents traversing any symlink/reparse point; `READ_CONTROL`
        // allows immediate handle-based ACL verification before reading a single byte.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_READ | READ_CONTROL,
                // With `FILE_SHARE_DELETE` the running agent can put a new file in its place meanwhile (`UP-9`).
                FILE_SHARE_READ | FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            return match code {
                ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
                ERROR_ACCESS_DENIED => Err(StorageError::PermissionDenied),
                ERROR_DELETE_PENDING | ERROR_SHARING_VIOLATION => Err(StorageError::InterruptedReplace),
                _ => Err(StorageError::Io(std::io::ErrorKind::Other)),
            };
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::PermissionDenied)?;
        verify_handle_custody(handle.raw(), self.policy).map_err(map_custody_to_storage)?;

        let mut blob = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let mut read_n: u32 = 0;
            // SAFETY: `handle` is open for `GENERIC_READ` and `chunk` is valid for `chunk.len()` bytes.
            let ok = unsafe {
                ReadFile(
                    handle.raw(),
                    chunk.as_mut_ptr(),
                    u32::try_from(chunk.len()).unwrap_or(0),
                    &mut read_n,
                    ptr::null_mut(),
                )
            };
            if ok == 0 {
                return Err(StorageError::Io(std::io::ErrorKind::Other));
            }
            if read_n == 0 {
                break;
            }
            if blob.len().saturating_add(read_n as usize) > max_blob_bytes {
                return Err(StorageError::TooLarge);
            }
            blob.extend_from_slice(&chunk[..read_n as usize]);
        }
        Ok(Some(blob))
    }

    fn write_protected_file(
        &self,
        filename: &str,
        dst_path: &Path,
        protected: &[u8],
        rng: &dyn RandomSource,
    ) -> Result<(), StorageError> {
        self.verify_dir()?;
        let sd = OwnedSecurityDescriptor::from_sddl(&self.sddl).map_err(map_custody_to_storage)?;
        let sa = sd.security_attributes();

        let mut suffix = [0u8; 8];
        rng.fill_bytes(&mut suffix).map_err(|_| StorageError::Io(std::io::ErrorKind::Other))?;
        let tmp_path = self.keys_dir.join(format!("{filename}.tmp.{}", hex_encode(&suffix)));
        let tmp_wide = path_to_wide_null(&tmp_path).map_err(|_| StorageError::InvalidPath)?;
        let dst_wide = path_to_wide_null(dst_path).map_err(|_| StorageError::InvalidPath)?;

        // Create temporary file directly with SYSTEM-only (or test user-only) protected DACL at creation time!
        // SAFETY: `tmp_wide` is NUL-terminated and `sa` references `sd`.
        let raw = unsafe {
            CreateFileW(
                tmp_wide.as_ptr(),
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
            let code = unsafe { GetLastError() };
            return Err(map_custody_to_storage(super::acl::map_win32_error(code)));
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::PermissionDenied)?;
        verify_handle_custody(handle.raw(), self.policy).map_err(map_custody_to_storage)?;

        let mut offset = 0usize;
        while offset < protected.len() {
            let mut written: u32 = 0;
            let remaining = &protected[offset..];
            // SAFETY: `handle` is open for write and `remaining` is valid.
            let ok = unsafe {
                WriteFile(
                    handle.raw(),
                    remaining.as_ptr(),
                    u32::try_from(remaining.len()).unwrap_or(u32::MAX),
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                drop(handle);
                // SAFETY: best-effort cleanup of temp file.
                unsafe {
                    let _ = DeleteFileW(tmp_wide.as_ptr());
                }
                return Err(StorageError::ShortWrite { expected: protected.len(), written: offset });
            }
            offset += written as usize;
        }

        // SAFETY: flush ciphertext to durable media before atomic replace.
        let flushed = unsafe { FlushFileBuffers(handle.raw()) };
        drop(handle);
        if flushed == 0 {
            // SAFETY: best-effort cleanup of temp file.
            unsafe {
                let _ = DeleteFileW(tmp_wide.as_ptr());
            }
            return Err(StorageError::SyncFailed);
        }

        // Verify target (if present) is not a reparse point before atomic replace.
        if let Ok(existing) = super::acl::open_no_follow(dst_path, 0) {
            let is_rp = handle_is_reparse_point(existing.raw()).map_err(map_custody_to_storage)?;
            drop(existing);
            if is_rp {
                // SAFETY: clean up temp file on refusal.
                unsafe {
                    let _ = DeleteFileW(tmp_wide.as_ptr());
                }
                return Err(StorageError::PermissionDenied);
            }
        }

        // Windows replaces no file that somebody reads at this moment, whatever the reader shares (`W-2`): a candidate that
        // checks itself, or a scanner. So it is tried again for a moment, as `WindowsStorage::replace_file` does.
        let mut delays = TRANSIENT_RETRY_DELAYS_MS.iter().copied();
        let moved = loop {
            // SAFETY: `tmp_wide` and `dst_wide` are valid NUL-terminated paths in the same directory.
            let moved = unsafe {
                MoveFileExW(tmp_wide.as_ptr(), dst_wide.as_ptr(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)
            };
            match delays.next() {
                Some(delay_ms) if moved == 0 => thread::sleep(Duration::from_millis(delay_ms)),
                _ => break moved,
            }
        };
        if moved == 0 {
            // SAFETY: clean up temp file on failed replace.
            unsafe {
                let _ = DeleteFileW(tmp_wide.as_ptr());
            }
            return Err(StorageError::InterruptedReplace);
        }

        Ok(())
    }

    fn erase_protected_file(&self, path: &Path) -> Result<(), StorageError> {
        self.verify_dir()?;
        verify_ancestors(path, self.check_ancestors_admin_only).map_err(map_custody_to_storage)?;

        let wide = path_to_wide_null(path).map_err(|_| StorageError::InvalidPath)?;
        // SAFETY: `FILE_FLAG_OPEN_REPARSE_POINT` prevents following a symlink on erase.
        let raw = unsafe {
            CreateFileW(
                wide.as_ptr(),
                GENERIC_WRITE | READ_CONTROL,
                FILE_SHARE_DELETE,
                ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OPEN_REPARSE_POINT | FILE_FLAG_WRITE_THROUGH,
                ptr::null_mut(),
            )
        };
        if raw == INVALID_HANDLE_VALUE {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                return Ok(());
            }
            return Err(map_custody_to_storage(super::acl::map_win32_error(code)));
        }
        let handle = OwnedHandle::new(raw).ok_or(StorageError::PermissionDenied)?;
        if handle_is_reparse_point(handle.raw()).map_err(map_custody_to_storage)? {
            return Err(StorageError::PermissionDenied);
        }
        let mut zeroes = [0u8; 512];
        let mut written: u32 = 0;
        // SAFETY: overwrite prefix of blob before unlinking.
        let _ = unsafe { WriteFile(handle.raw(), zeroes.as_ptr(), 512, &mut written, ptr::null_mut()) };
        let _ = unsafe { FlushFileBuffers(handle.raw()) };
        secure_zero(&mut zeroes);
        drop(handle);

        // SAFETY: `wide` is NUL-terminated.
        if unsafe { DeleteFileW(wide.as_ptr()) } == 0 {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code != ERROR_FILE_NOT_FOUND && code != ERROR_PATH_NOT_FOUND {
                return Err(map_custody_to_storage(super::acl::map_win32_error(code)));
            }
        }
        Ok(())
    }
}

/// Encrypts `plaintext` using current-account DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`, never `LOCAL_MACHINE`)
/// with domain-separated `entropy`, capped to `MAX_DPAPI_BLOB_BYTES` (for device key seeds).
pub fn dpapi_protect(plaintext: &[u8], entropy: &[u8]) -> Result<Vec<u8>, StorageError> {
    dpapi_protect_bounded(plaintext, entropy, MAX_DPAPI_BLOB_BYTES)
}

/// Encrypts `plaintext` using current-account DPAPI (`CRYPTPROTECT_UI_FORBIDDEN`, never `LOCAL_MACHINE`)
/// with domain-separated `entropy`, rejecting ciphertext exceeding `max_blob_bytes`.
pub fn dpapi_protect_bounded(plaintext: &[u8], entropy: &[u8], max_blob_bytes: usize) -> Result<Vec<u8>, StorageError> {
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(plaintext.len()).map_err(|_| StorageError::TooLarge)?,
        pbData: plaintext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| StorageError::InvalidPath)?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };

    // SAFETY: `in_blob` and `entropy_blob` reference valid slices for the duration of the call; `out_blob`
    // receives a `LocalAlloc` buffer wrapped immediately in `OwnedLocalAlloc`.
    let ok = unsafe {
        CryptProtectData(
            &in_blob,
            ptr::null(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(StorageError::PermissionDenied);
    }
    let guard = OwnedLocalAlloc::new(out_blob.pbData.cast::<c_void>()).ok_or(StorageError::PermissionDenied)?;
    let len = out_blob.cbData as usize;
    if len == 0 || len > max_blob_bytes {
        return Err(StorageError::TooLarge);
    }
    // SAFETY: `guard.as_ptr()` is valid for `len` bytes.
    let protected = unsafe { std::slice::from_raw_parts(guard.as_ptr().cast::<u8>(), len) }.to_vec();
    Ok(protected)
}

/// Decrypts `ciphertext` using current-account DPAPI with domain-separated `entropy`, returning an
/// [`OwnedSecretLocalAlloc`] that zeroes plaintext memory before calling `LocalFree` (16 KiB cap for keys).
pub fn dpapi_unprotect(ciphertext: &[u8], entropy: &[u8]) -> Result<OwnedSecretLocalAlloc, StorageError> {
    dpapi_unprotect_bounded(ciphertext, entropy, MAX_DPAPI_BLOB_BYTES)
}

/// Decrypts `ciphertext` using current-account DPAPI with domain-separated `entropy`, rejecting blobs larger
/// than `max_blob_bytes`.
pub fn dpapi_unprotect_bounded(
    ciphertext: &[u8],
    entropy: &[u8],
    max_blob_bytes: usize,
) -> Result<OwnedSecretLocalAlloc, StorageError> {
    if ciphertext.is_empty() || ciphertext.len() > max_blob_bytes {
        return Err(StorageError::TooLarge);
    }
    let in_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(ciphertext.len()).map_err(|_| StorageError::TooLarge)?,
        pbData: ciphertext.as_ptr().cast_mut(),
    };
    let entropy_blob = CRYPT_INTEGER_BLOB {
        cbData: u32::try_from(entropy.len()).map_err(|_| StorageError::InvalidPath)?,
        pbData: entropy.as_ptr().cast_mut(),
    };
    let mut out_blob = CRYPT_INTEGER_BLOB { cbData: 0, pbData: ptr::null_mut() };

    // SAFETY: `in_blob` and `entropy_blob` are valid for the call; `out_blob.pbData` is freed and zeroized
    // by `OwnedSecretLocalAlloc`.
    let ok = unsafe {
        CryptUnprotectData(
            &in_blob,
            ptr::null_mut(),
            &entropy_blob,
            ptr::null(),
            ptr::null(),
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut out_blob,
        )
    };
    if ok == 0 {
        return Err(StorageError::PermissionDenied);
    }
    OwnedSecretLocalAlloc::new(out_blob.pbData, out_blob.cbData as usize).ok_or(StorageError::PermissionDenied)
}

impl KeyCustody for WindowsDpapiKeyCustody {
    fn load_seed(&self, slot: KeySlot) -> Result<Option<[u8; 32]>, StorageError> {
        let Some(blob) = self.read_protected_file(&self.slot_path(slot), MAX_DPAPI_BLOB_BYTES)? else {
            return Ok(None);
        };
        let secret = dpapi_unprotect(&blob, slot_entropy(slot))?;
        let plain = secret.as_slice();
        if plain.len() != 32 {
            return Err(StorageError::PermissionDenied);
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(plain);
        Ok(Some(seed))
    }

    fn store_seed(&self, slot: KeySlot, seed: &[u8; 32]) -> Result<(), StorageError> {
        let protected = dpapi_protect(seed, slot_entropy(slot))?;
        self.write_protected_file(slot_filename(slot), &self.slot_path(slot), &protected, &OsRandom)
    }

    fn erase_seed(&self, slot: KeySlot) -> Result<(), StorageError> {
        self.erase_protected_file(&self.slot_path(slot))
    }
}

impl PolicyCacheCustody for WindowsDpapiKeyCustody {
    fn load_policy_record(&self, max_bytes: usize) -> Result<Option<Vec<u8>>, StorageError> {
        let Some(blob) = self.read_protected_file(&self.policy_cache_path(), MAX_POLICY_DPAPI_BLOB_BYTES)? else {
            return Ok(None);
        };
        let plain = dpapi_unprotect_bounded(&blob, ENTROPY_POLICY_CACHE, MAX_POLICY_DPAPI_BLOB_BYTES)?;
        let bytes = plain.as_slice();
        if bytes.len() > max_bytes {
            return Err(StorageError::TooLarge);
        }
        Ok(Some(bytes.to_vec()))
    }

    fn store_policy_record(&self, record: &[u8], rng: &dyn RandomSource) -> Result<(), StorageError> {
        if record.is_empty() || record.len() > MAX_POLICY_DPAPI_BLOB_BYTES {
            return Err(StorageError::TooLarge);
        }
        let protected = dpapi_protect_bounded(record, ENTROPY_POLICY_CACHE, MAX_POLICY_DPAPI_BLOB_BYTES)?;
        self.write_protected_file(POLICY_CACHE_FILENAME, &self.policy_cache_path(), &protected, rng)
    }

    fn erase_policy_record(&self) -> Result<(), StorageError> {
        self.erase_protected_file(&self.policy_cache_path())
    }
}
