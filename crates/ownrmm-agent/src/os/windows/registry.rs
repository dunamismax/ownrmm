//! Safe, RAII read-only Windows Registry access (`HKLM`, 64-bit view `KEY_WOW64_64KEY`) for `P1.6d`
//! inventory collection (`IN-1`, `IN-3`).
//!
//! Every `HKEY` is owned by [`OwnedHkey`] and closed deterministically on drop. Missing keys and values
//! return `Ok(None)` / `Ok(false)` while `ERROR_ACCESS_DENIED` returns `Err(RegReadError::AccessDenied)` so
//! callers can distinguish absent facts from denied observations (`IN-3`).

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_PATH_NOT_FOUND, ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, KEY_READ, KEY_WOW64_64KEY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
    REG_VALUE_TYPE, RegCloseKey, RegOpenKeyExW, RegQueryValueExW,
};

use super::handle::to_wide_null;

/// Maximum byte size accepted for a single `REG_SZ` / `REG_EXPAND_SZ` registry value (`64 KiB`).
const MAX_REG_STRING_BYTES: u32 = 64 * 1024;

/// Maximum byte size accepted for a `REG_MULTI_SZ` registry value (`256 KiB`).
const MAX_REG_MULTI_SZ_BYTES: u32 = 256 * 1024;

/// Error returned when reading from the Windows Registry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RegReadError {
    /// Registry ACL denied read access (`ERROR_ACCESS_DENIED`).
    AccessDenied,
    /// Invalid key or value name (embedded NUL).
    InvalidName,
    /// Value exceeded the bounded read cap.
    TooLarge,
    /// Other Win32 error code.
    Win32(u32),
}

/// Owned Win32 `HKEY` closed via `RegCloseKey` on drop.
#[derive(Debug)]
pub struct OwnedHkey(HKEY);

impl OwnedHkey {
    /// Raw `HKEY` handle.
    #[must_use]
    pub fn raw(&self) -> HKEY {
        self.0
    }
}

impl Drop for OwnedHkey {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` is an exclusively owned opened registry key handle.
            unsafe {
                let _ = RegCloseKey(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

/// Opens an `HKEY_LOCAL_MACHINE` subkey read-only in the 64-bit registry view (`KEY_READ | KEY_WOW64_64KEY`).
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn open_hklm_readonly(subkey: &str) -> Result<Option<OwnedHkey>, RegReadError> {
    let wide = to_wide_null(subkey).map_err(|_| RegReadError::InvalidName)?;
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `wide` is NUL-terminated UTF-16; `hkey` receives the opened handle on `ERROR_SUCCESS`.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, wide.as_ptr(), 0, KEY_READ | KEY_WOW64_64KEY, &mut hkey) };
    match rc {
        ERROR_SUCCESS => Ok(Some(OwnedHkey(hkey))),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        ERROR_ACCESS_DENIED => Err(RegReadError::AccessDenied),
        other => Err(RegReadError::Win32(other)),
    }
}

/// Checks whether an `HKEY_LOCAL_MACHINE` subkey exists.
pub fn hklm_key_exists(subkey: &str) -> Result<bool, RegReadError> {
    Ok(open_hklm_readonly(subkey)?.is_some())
}

fn query_raw_value(
    hkey: &OwnedHkey,
    value_name: &str,
    max_bytes: u32,
) -> Result<Option<(REG_VALUE_TYPE, Vec<u8>)>, RegReadError> {
    let wide_name = to_wide_null(value_name).map_err(|_| RegReadError::InvalidName)?;
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;

    // First query: obtain exact byte length and value type.
    // SAFETY: `hkey` is a valid opened registry key; `wide_name` is NUL-terminated.
    let rc = unsafe {
        RegQueryValueExW(hkey.raw(), wide_name.as_ptr(), ptr::null(), &mut val_type, ptr::null_mut(), &mut size)
    };
    match rc {
        ERROR_SUCCESS | ERROR_MORE_DATA => {}
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => return Ok(None),
        ERROR_ACCESS_DENIED => return Err(RegReadError::AccessDenied),
        other => return Err(RegReadError::Win32(other)),
    }
    if size > max_bytes {
        return Err(RegReadError::TooLarge);
    }
    if size == 0 {
        return Ok(Some((val_type, Vec::new())));
    }

    let mut buf = vec![0u8; size as usize];
    let mut actual_size = size;
    // SAFETY: `buf` has capacity `actual_size` bytes.
    let rc2 = unsafe {
        RegQueryValueExW(hkey.raw(), wide_name.as_ptr(), ptr::null(), &mut val_type, buf.as_mut_ptr(), &mut actual_size)
    };
    match rc2 {
        ERROR_SUCCESS => {
            buf.truncate((actual_size as usize).min(buf.len()));
            Ok(Some((val_type, buf)))
        }
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        ERROR_ACCESS_DENIED => Err(RegReadError::AccessDenied),
        other => Err(RegReadError::Win32(other)),
    }
}

fn decode_utf16_le_bytes(bytes: &[u8]) -> Vec<u16> {
    bytes.as_chunks::<2>().0.iter().map(|&pair| u16::from_le_bytes(pair)).collect()
}

/// Reads a `REG_SZ` or `REG_EXPAND_SZ` value from an `HKLM` subkey.
///
/// Returns `Ok(None)` if the key or value is absent, or if the value has a different registry type.
pub fn read_hklm_string(subkey: &str, value_name: &str) -> Result<Option<String>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    let Some((val_type, bytes)) = query_raw_value(&hkey, value_name, MAX_REG_STRING_BYTES)? else {
        return Ok(None);
    };
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return Ok(None);
    }
    let units = decode_utf16_le_bytes(&bytes);
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    Ok(Some(String::from_utf16_lossy(&units[..end])))
}

/// Reads a `REG_DWORD` value from an `HKLM` subkey.
///
/// Returns `Ok(None)` if the key or value is absent or not `REG_DWORD`.
pub fn read_hklm_u32(subkey: &str, value_name: &str) -> Result<Option<u32>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    let Some((val_type, bytes)) = query_raw_value(&hkey, value_name, 16)? else {
        return Ok(None);
    };
    if val_type != REG_DWORD || bytes.len() < 4 {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])))
}

/// Reads a `REG_MULTI_SZ` value from an `HKLM` subkey, returning all non-empty entries.
///
/// Returns `Ok(None)` if the key or value is absent or not `REG_MULTI_SZ`.
pub fn read_hklm_multi_sz(subkey: &str, value_name: &str) -> Result<Option<Vec<String>>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    let Some((val_type, bytes)) = query_raw_value(&hkey, value_name, MAX_REG_MULTI_SZ_BYTES)? else {
        return Ok(None);
    };
    if val_type != REG_MULTI_SZ {
        return Ok(None);
    }
    let units = decode_utf16_le_bytes(&bytes);
    let mut entries = Vec::new();
    for slice in units.split(|&u| u == 0) {
        if !slice.is_empty() {
            entries.push(String::from_utf16_lossy(slice));
        }
    }
    Ok(Some(entries))
}
