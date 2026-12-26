//! What the service says about signed-script mode to whoever asks on this PC (`docs/spec/signed-intent.md`, `SI-74`): one
//! value in the registry that everybody can read and only `SYSTEM` and Administrators can write.
//!
//! The signing tool reads it with Windows' own `reg.exe`. It is worth something only beside the process that Windows
//! names for the running service, so a value that was left behind says nothing.

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::ptr;

use ownrmm_agent_core::os::StorageError;
use ownrmm_agent_core::trust::ENFORCES;
use ownrmm_proto::intent::{AGENT_STATE_KEY, AGENT_STATE_VALUE, AgentState, TrustAnchor};
use windows_sys::Win32::Foundation::{ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, PROTECTED_DACL_SECURITY_INFORMATION,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_ALL_ACCESS, KEY_SET_VALUE, KEY_WOW64_64KEY, REG_OPEN_CREATE_OPTIONS,
    REG_OPTION_NON_VOLATILE, REG_OPTION_VOLATILE, REG_SZ, RegCreateKeyExW, RegDeleteKeyExW, RegDeleteValueW,
    RegOpenKeyExW, RegSetKeySecurity, RegSetValueExW,
};

use super::acl::{OwnedSecurityDescriptor, map_win32_error};
use super::handle::to_wide_null;
use super::registry::OwnedHkey;

/// Owner Administrators, `SYSTEM` and Administrators all, users read. Nothing is inherited.
const KEY_SDDL: &str = "O:BAD:P(A;;KA;;;SY)(A;;KA;;;BA)(A;;KR;;;BU)";

fn failure(code: u32) -> StorageError {
    match map_win32_error(code) {
        super::acl::CustodyError::PermissionDenied => StorageError::PermissionDenied,
        _ => StorageError::Io(std::io::ErrorKind::Other),
    }
}

fn wide(text: &str) -> Result<Vec<u16>, StorageError> {
    to_wide_null(text).map_err(|_| StorageError::Io(std::io::ErrorKind::InvalidInput))
}

/// Says that this process enforces what this version enforces, under `trust`.
///
/// # Errors
///
/// A [`StorageError`]. Then no word of this process is there, or an older one of it that says the same.
pub fn say(trust: &TrustAnchor) -> Result<(), StorageError> {
    let state = AgentState {
        process_id: std::process::id(),
        enforces: ENFORCES.iter().map(|name| (*name).to_owned()).collect(),
        trust: trust.clone(),
    };
    say_in(AGENT_STATE_KEY, &state.to_string())
}

pub(super) fn say_in(key: &str, text: &str) -> Result<(), StorageError> {
    write(&open_protected(key, REG_OPTION_VOLATILE)?, AGENT_STATE_VALUE, text)
}

/// Writes a text that is still there after a restart, under a key with the same protection (`WU-171`).
pub(super) fn write_kept(key: &str, name: &str, text: &str) -> Result<(), StorageError> {
    write(&open_protected(key, REG_OPTION_NON_VOLATILE)?, name, text)
}

/// Takes the word back, whoever gave it.
///
/// # Errors
///
/// A [`StorageError`] when it is still there.
pub fn take_back() -> Result<(), StorageError> {
    take_back_in(AGENT_STATE_KEY)
}

/// [`take_back`], and no key is left either. For the end of the service.
pub fn forget() {
    let _ = take_back();
    delete_key(AGENT_STATE_KEY);
}

pub(super) fn delete_key(key: &str) {
    if let Ok(key) = wide(key) {
        // SAFETY: `key` is NUL-terminated.
        unsafe { RegDeleteKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), KEY_WOW64_64KEY, 0) };
    }
}

pub(super) fn take_back_in(key: &str) -> Result<(), StorageError> {
    let (key, name) = (wide(key)?, wide(AGENT_STATE_VALUE)?);
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key` is NUL-terminated and `raw` receives a handle that `OwnedHkey` closes.
    let code = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut raw) };
    match code {
        ERROR_SUCCESS => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(()),
        other => return Err(failure(other)),
    }
    let key = OwnedHkey::new(raw);
    // SAFETY: `key` is open for writing and `name` is NUL-terminated.
    match unsafe { RegDeleteValueW(key.raw(), name.as_ptr()) } {
        ERROR_SUCCESS | ERROR_FILE_NOT_FOUND => Ok(()),
        // A value that says nothing is as good as none.
        _ => write(&key, AGENT_STATE_VALUE, ""),
    }
}

/// Opens a key, or makes it with these `options`. What is there already is protected again: whoever made
/// it may have left it open.
fn open_protected(key: &str, options: REG_OPEN_CREATE_OPTIONS) -> Result<OwnedHkey, StorageError> {
    let name = wide(key)?;
    let denied = |_| StorageError::Io(std::io::ErrorKind::Other);
    let descriptor = OwnedSecurityDescriptor::from_sddl(KEY_SDDL).map_err(denied)?;
    let attributes = descriptor.security_attributes();
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `name` is NUL-terminated, `attributes` points at `descriptor`, which outlives the call, and `raw` receives
    // a handle that `OwnedHkey` closes.
    let code = unsafe {
        RegCreateKeyExW(
            HKEY_LOCAL_MACHINE,
            name.as_ptr(),
            0,
            ptr::null(),
            options,
            KEY_ALL_ACCESS | KEY_WOW64_64KEY,
            &attributes,
            &mut raw,
            ptr::null_mut(),
        )
    };
    if code != ERROR_SUCCESS {
        return Err(failure(code));
    }
    let key = OwnedHkey::new(raw);
    let what = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION;
    // SAFETY: `key` is open with every right, and the descriptor is valid for the call.
    let code = unsafe { RegSetKeySecurity(key.raw(), what, attributes.lpSecurityDescriptor) };
    if code == ERROR_SUCCESS { Ok(key) } else { Err(failure(code)) }
}

fn write(key: &OwnedHkey, name: &str, text: &str) -> Result<(), StorageError> {
    let (name, text) = (wide(name)?, wide(text)?);
    let size = u32::try_from(text.len() * 2).map_err(|_| StorageError::Io(std::io::ErrorKind::InvalidInput))?;
    // SAFETY: `key` is open for writing, `name` is NUL-terminated, and `text` is valid for `size` bytes with its zero.
    let code = unsafe { RegSetValueExW(key.raw(), name.as_ptr(), 0, REG_SZ, text.as_ptr().cast(), size) };
    if code == ERROR_SUCCESS { Ok(()) } else { Err(failure(code)) }
}
