//! Non-volatile HKLM fallback removal marker (`HKLM\SOFTWARE\OwnRMM Removal`, `Q-266`, `PK-13`, `PK-19`, `PK-21`,
//! `PK-22`).
//!
//! When `removal.pending` cannot be written on disk (for example on a full data volume or an obstructed path), setup
//! and console removal record the unfinished removal under `HKLM\SOFTWARE\OwnRMM Removal` in the 64-bit registry view,
//! keyed by the normalized lowercase state directory path without trailing `\` (matching `HKLM\SOFTWARE\OwnRMM Folders`
//! in `own_folder.rs`). Readers check value existence fail-closed regardless of value type or data.

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::path::{Path, PathBuf};
use std::ptr;

use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_QUERY_VALUE, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPTION_NON_VOLATILE,
    REG_SZ, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW, RegFlushKey, RegOpenKeyExW, RegSetKeySecurity,
    RegSetValueExW,
};

use super::acl::OwnedSecurityDescriptor;
use super::deleting::Stuck;
use super::handle::to_wide_null;
use super::registry::{OwnedHkey, RegReadError, enum_key_value_names, hklm_value_exists, open_hklm_readonly};
use crate::os::msi_setup::{FallbackRemovalMark, Refusal};

/// Registry key holding one value per state folder with an unfinished removal (`Q-266`).
pub(super) const REMOVAL_KEY: &str = r"SOFTWARE\OwnRMM Removal";
/// `REG_SZ` value data written for a pending fallback removal marker.
const PENDING_VALUE: &str = "pending";
/// Owner Administrators, `SYSTEM` and Administrators full access, inheritance disabled (no access for ordinary users).
const REMOVAL_KEY_SDDL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)";

/// [`FallbackRemovalMark`] backed by `HKLM\SOFTWARE\OwnRMM Removal` for one state folder (`Q-266`).
#[derive(Debug, Clone)]
pub(super) struct WindowsFallbackMark {
    root: PathBuf,
}

impl WindowsFallbackMark {
    #[must_use]
    pub(super) fn new(root: &Path) -> Self {
        Self { root: root.to_path_buf() }
    }
}

impl FallbackRemovalMark for WindowsFallbackMark {
    fn is_marked(&self) -> Result<bool, Refusal> {
        has_fallback_mark(&self.root).map_err(|_| Refusal::Storage)
    }

    fn clear(&self) -> Result<(), Refusal> {
        clear_fallback_mark(&self.root).map_err(|_| Refusal::Storage)
    }
}

/// Normalizes a state folder path to the lowercase value name without trailing `\` (matching `own_folder.rs`).
pub(super) fn normalized_value_name(root: &Path) -> Result<String, RegReadError> {
    let text = root.to_str().ok_or(RegReadError::InvalidName)?;
    let trimmed = text.trim_end_matches('\\');
    if trimmed.is_empty() {
        return Err(RegReadError::InvalidName);
    }
    Ok(trimmed.to_lowercase())
}

/// Writes the non-volatile HKLM fallback removal marker for `root` and flushes it to disk (`Q-266`).
pub(super) fn write_fallback_mark(root: &Path) -> Result<(), Stuck> {
    write_in(REMOVAL_KEY, root)
}

/// Checks whether a fallback removal marker value exists for `root`, failing closed on any registry read error (`Q-266`).
pub(super) fn has_fallback_mark(root: &Path) -> Result<bool, RegReadError> {
    has_in(REMOVAL_KEY, root)
}

/// Clears the HKLM fallback removal marker value for `root`, flushes to disk, and removes the empty key when no values
/// remain (`Q-266`, `PK-21`).
pub(super) fn clear_fallback_mark(root: &Path) -> Result<(), Stuck> {
    clear_in(REMOVAL_KEY, root)
}

pub(super) fn write_in(key_path: &str, root: &Path) -> Result<(), Stuck> {
    let name = normalized_value_name(root).map_err(reg_err_to_stuck)?;
    let key = open_protected_non_volatile(key_path)?;
    let name_w = to_wide_null(&name).map_err(|_| Stuck::Refused(0))?;
    let data_w = to_wide_null(PENDING_VALUE).map_err(|_| Stuck::Refused(0))?;
    let size = u32::try_from(data_w.len() * 2).map_err(|_| Stuck::Refused(0))?;
    // SAFETY: `key` is open for writing, `name_w` is NUL-terminated, and `data_w` is valid for `size` bytes.
    let code = unsafe { RegSetValueExW(key.raw(), name_w.as_ptr(), 0, REG_SZ, data_w.as_ptr().cast(), size) };
    if code != ERROR_SUCCESS {
        return Err(Stuck::Refused(code));
    }
    // SAFETY: `key` is open; flush so a power cut cannot lose the marker.
    let flush = unsafe { RegFlushKey(key.raw()) };
    if flush != ERROR_SUCCESS {
        return Err(Stuck::Refused(flush));
    }
    Ok(())
}

pub(super) fn has_in(key_path: &str, root: &Path) -> Result<bool, RegReadError> {
    let name = normalized_value_name(root)?;
    hklm_value_exists(key_path, &name)
}

pub(super) fn clear_in(key_path: &str, root: &Path) -> Result<(), Stuck> {
    let name = normalized_value_name(root).map_err(reg_err_to_stuck)?;
    let key_w = to_wide_null(key_path).map_err(|_| Stuck::Refused(0))?;
    let name_w = to_wide_null(&name).map_err(|_| Stuck::Refused(0))?;
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key_w` is NUL-terminated and `raw` receives a handle owned by `OwnedHkey`.
    let code = unsafe {
        RegOpenKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            KEY_SET_VALUE | KEY_QUERY_VALUE | KEY_WOW64_64KEY,
            &mut raw,
        )
    };
    match code {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(()),
        other => return Err(Stuck::Refused(other)),
    }
    let key = OwnedHkey::new(raw);
    // SAFETY: `key` is open for `KEY_SET_VALUE` and `name_w` is NUL-terminated.
    let del_val = unsafe { RegDeleteValueW(key.raw(), name_w.as_ptr()) };
    if del_val != ERROR_SUCCESS && del_val != ERROR_FILE_NOT_FOUND {
        return Err(Stuck::Refused(del_val));
    }
    // SAFETY: `key` is open; flush after clearing so a power cut cannot resurrect the marker.
    let flush = unsafe { RegFlushKey(key.raw()) };
    if flush != ERROR_SUCCESS {
        return Err(Stuck::Refused(flush));
    }
    let remaining = enum_key_value_names(&key, 1).map_err(reg_err_to_stuck)?;
    if remaining.is_empty() {
        drop(key);
        // SAFETY: `key_w` is NUL-terminated and the key has no remaining values.
        let del_key = unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, key_w.as_ptr(), KEY_WOW64_64KEY, 0) };
        if del_key != ERROR_SUCCESS && del_key != ERROR_FILE_NOT_FOUND && del_key != ERROR_PATH_NOT_FOUND {
            return Err(Stuck::Refused(del_key));
        }
        if let Ok(Some(software)) = open_hklm_readonly("SOFTWARE") {
            // SAFETY: `software` is a valid opened `HKEY`.
            unsafe {
                let _ = RegFlushKey(software.raw());
            }
        }
    }
    Ok(())
}

/// Opens or creates `key_path` as non-volatile in the 64-bit HKLM view and always re-applies the protected
/// `SYSTEM`+`Administrators` DACL (owner Administrators, inheritance disabled) via `RegSetKeySecurity`.
fn open_protected_non_volatile(key_path: &str) -> Result<OwnedHkey, Stuck> {
    let key_w = to_wide_null(key_path).map_err(|_| Stuck::Refused(0))?;
    let descriptor = OwnedSecurityDescriptor::from_sddl(REMOVAL_KEY_SDDL).map_err(Stuck::from)?;
    let attributes = descriptor.security_attributes();
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key_w` is NUL-terminated, `attributes` points to `descriptor` which outlives the call, and `raw`
    // receives a handle closed by `OwnedHkey`.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            key_w.as_ptr(),
            0,
            ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &attributes,
            &mut raw,
            ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(Stuck::Refused(code));
    }
    let key = OwnedHkey::new(raw);
    let info = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: `key` is open with `KEY_ALL_ACCESS` and `lpSecurityDescriptor` is valid for the call.
    let sec_code = unsafe { RegSetKeySecurity(key.raw(), info, attributes.lpSecurityDescriptor) };
    if sec_code != ERROR_SUCCESS {
        return Err(Stuck::Refused(sec_code));
    }
    Ok(key)
}

const fn reg_err_to_stuck(err: RegReadError) -> Stuck {
    match err {
        RegReadError::AccessDenied => Stuck::Refused(ERROR_ACCESS_DENIED),
        RegReadError::Win32(code) => Stuck::Refused(code),
        RegReadError::InvalidName | RegReadError::TooLarge => Stuck::Refused(0),
    }
}
