//! Safe, RAII Windows Registry access (`HKLM`, 64-bit view `KEY_WOW64_64KEY`) for `P1.6d`
//! inventory collection (`IN-1`, `IN-3`).
//!
//! Every `HKEY` is owned by [`OwnedHkey`] and closed deterministically on drop. Missing keys and values
//! return `Ok(None)` / `Ok(false)` while `ERROR_ACCESS_DENIED` returns `Err(RegReadError::AccessDenied)` so
//! callers can distinguish absent facts from denied observations (`IN-3`).
//!
//! One function writes: [`rewrite_hklm_multi_sz`], for the installer package's actions (`PK-18`).

#![expect(unsafe_code, reason = "Win32 Registry FFI wrappers live exclusively under crates/ownrmm-agent/src/os/")]

use std::ptr;

use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_BUSY, ERROR_FILE_NOT_FOUND, ERROR_MORE_DATA, ERROR_NO_MORE_ITEMS, ERROR_PATH_NOT_FOUND,
    ERROR_SUCCESS,
};
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_LOCAL_MACHINE, HKEY_USERS, KEY_READ, KEY_SET_VALUE, KEY_WOW64_32KEY, KEY_WOW64_64KEY, REG_DWORD,
    REG_EXPAND_SZ, REG_MULTI_SZ, REG_QWORD, REG_SZ, REG_VALUE_TYPE, RegCloseKey, RegDeleteValueW, RegEnumKeyExW,
    RegEnumValueW, RegOpenKeyExW, RegQueryValueExW, RegSetValueExW,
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
    /// Takes over a key that was just opened.
    pub(super) fn new(raw: HKEY) -> Self {
        Self(raw)
    }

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

fn open_root_subkey_readonly(root: HKEY, subkey: &str, wow64_flags: u32) -> Result<Option<OwnedHkey>, RegReadError> {
    let wide = to_wide_null(subkey).map_err(|_| RegReadError::InvalidName)?;
    let mut hkey: HKEY = ptr::null_mut();
    // SAFETY: `root` is a valid predefined or opened registry key; `wide` is NUL-terminated UTF-16.
    let rc = unsafe { RegOpenKeyExW(root, wide.as_ptr(), 0, KEY_READ | wow64_flags, &mut hkey) };
    match rc {
        ERROR_SUCCESS => Ok(Some(OwnedHkey(hkey))),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(None),
        ERROR_ACCESS_DENIED => Err(RegReadError::AccessDenied),
        other => Err(RegReadError::Win32(other)),
    }
}

/// Opens an `HKEY_LOCAL_MACHINE` subkey read-only in the 64-bit registry view (`KEY_READ | KEY_WOW64_64KEY`).
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn open_hklm_readonly(subkey: &str) -> Result<Option<OwnedHkey>, RegReadError> {
    open_root_subkey_readonly(HKEY_LOCAL_MACHINE, subkey, KEY_WOW64_64KEY)
}

/// Opens an `HKEY_LOCAL_MACHINE` subkey read-only in the 32-bit WOW64 registry view (`KEY_READ | KEY_WOW64_32KEY`).
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn open_hklm_readonly_32(subkey: &str) -> Result<Option<OwnedHkey>, RegReadError> {
    open_root_subkey_readonly(HKEY_LOCAL_MACHINE, subkey, KEY_WOW64_32KEY)
}

/// Opens an `HKEY_USERS` subkey read-only (`KEY_READ | KEY_WOW64_64KEY`).
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn open_hku_readonly(subkey: &str) -> Result<Option<OwnedHkey>, RegReadError> {
    open_root_subkey_readonly(HKEY_USERS, subkey, KEY_WOW64_64KEY)
}

/// Opens a direct or nested subkey relative to an already-opened [`OwnedHkey`] read-only.
pub fn open_subkey_readonly(parent: &OwnedHkey, subkey: &str) -> Result<Option<OwnedHkey>, RegReadError> {
    open_root_subkey_readonly(parent.raw(), subkey, 0)
}

/// Checks whether an `HKEY_LOCAL_MACHINE` subkey exists.
pub fn hklm_key_exists(subkey: &str) -> Result<bool, RegReadError> {
    Ok(open_hklm_readonly(subkey)?.is_some())
}

pub(super) fn query_raw_value(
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

/// Reads a `REG_SZ` or `REG_EXPAND_SZ` value from an already-opened [`OwnedHkey`].
///
/// Returns `Ok(None)` if the value is absent or has a different registry type.
pub fn read_key_string(hkey: &OwnedHkey, value_name: &str) -> Result<Option<String>, RegReadError> {
    let Some((val_type, bytes)) = query_raw_value(hkey, value_name, MAX_REG_STRING_BYTES)? else {
        return Ok(None);
    };
    if val_type != REG_SZ && val_type != REG_EXPAND_SZ {
        return Ok(None);
    }
    let units = decode_utf16_le_bytes(&bytes);
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    Ok(Some(String::from_utf16_lossy(&units[..end])))
}

/// Reads a `REG_SZ` or `REG_EXPAND_SZ` value from an `HKLM` subkey.
///
/// Returns `Ok(None)` if the key or value is absent, or if the value has a different registry type.
pub fn read_hklm_string(subkey: &str, value_name: &str) -> Result<Option<String>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    read_key_string(&hkey, value_name)
}

/// Reads a `REG_DWORD` value from an already-opened [`OwnedHkey`].
///
/// Returns `Ok(None)` if the value is absent or not `REG_DWORD`.
pub fn read_key_u32(hkey: &OwnedHkey, value_name: &str) -> Result<Option<u32>, RegReadError> {
    let Some((val_type, bytes)) = query_raw_value(hkey, value_name, 16)? else {
        return Ok(None);
    };
    if val_type != REG_DWORD || bytes.len() < 4 {
        return Ok(None);
    }
    Ok(Some(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]])))
}

/// Reads a `REG_DWORD` value from an `HKLM` subkey.
///
/// Returns `Ok(None)` if the key or value is absent or not `REG_DWORD`.
pub fn read_hklm_u32(subkey: &str, value_name: &str) -> Result<Option<u32>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    read_key_u32(&hkey, value_name)
}

/// Reads a `REG_QWORD` value from an already-opened [`OwnedHkey`].
///
/// Returns `Ok(None)` if the value is absent or not `REG_QWORD`.
pub fn read_key_u64(hkey: &OwnedHkey, value_name: &str) -> Result<Option<u64>, RegReadError> {
    let Some((val_type, bytes)) = query_raw_value(hkey, value_name, 16)? else {
        return Ok(None);
    };
    if val_type != REG_QWORD || bytes.len() < 8 {
        return Ok(None);
    }
    Ok(Some(u64::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7]])))
}

/// Reads a `REG_QWORD` value from an `HKLM` subkey.
///
/// Returns `Ok(None)` if the key or value is absent or not `REG_QWORD`.
pub fn read_hklm_u64(subkey: &str, value_name: &str) -> Result<Option<u64>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    read_key_u64(&hkey, value_name)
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

/// Rewrites a `REG_MULTI_SZ` value of an `HKLM` subkey. `change` gets the raw text with its zeros and gives the new one,
/// empty to delete the value, or `None` to leave everything as it is.
///
/// Windows has no lock for such a value. So it is read again right before it is written, and `change` starts over when
/// another program has written it meanwhile.
pub fn rewrite_hklm_multi_sz(
    subkey: &str,
    value_name: &str,
    mut change: impl FnMut(&[u16]) -> Option<Vec<u16>>,
) -> Result<(), RegReadError> {
    /// Large updates of Windows schedule thousands of files.
    const MAX_BYTES: u32 = 8 * 1024 * 1024;
    let Some(hkey) = open_hklm_readonly(subkey)? else { return Ok(()) };
    let mut tries = 0;
    let new = loop {
        let Some((REG_MULTI_SZ, bytes)) = query_raw_value(&hkey, value_name, MAX_BYTES)? else { return Ok(()) };
        let Some(new) = change(&decode_utf16_le_bytes(&bytes)) else { return Ok(()) };
        if query_raw_value(&hkey, value_name, MAX_BYTES)?.is_some_and(|(_, now)| now == bytes) {
            break new;
        }
        tries += 1;
        if tries == 5 {
            return Err(RegReadError::Win32(ERROR_BUSY));
        }
    };

    let key = to_wide_null(subkey).map_err(|_| RegReadError::InvalidName)?;
    let name = to_wide_null(value_name).map_err(|_| RegReadError::InvalidName)?;
    let mut raw: HKEY = ptr::null_mut();
    // SAFETY: `key` is NUL-terminated and `raw` receives a handle that `OwnedHkey` closes.
    let rc = unsafe { RegOpenKeyExW(HKEY_LOCAL_MACHINE, key.as_ptr(), 0, KEY_SET_VALUE | KEY_WOW64_64KEY, &mut raw) };
    if rc != ERROR_SUCCESS {
        return Err(RegReadError::Win32(rc));
    }
    let writable = OwnedHkey(raw);
    let rc = if new.is_empty() {
        // SAFETY: `writable` is open and `name` is NUL-terminated.
        unsafe { RegDeleteValueW(writable.raw(), name.as_ptr()) }
    } else {
        let size = u32::try_from(new.len() * 2).map_err(|_| RegReadError::TooLarge)?;
        // SAFETY: `writable` is open, `name` is NUL-terminated, and `new` is valid for `size` bytes.
        unsafe { RegSetValueExW(writable.raw(), name.as_ptr(), 0, REG_MULTI_SZ, new.as_ptr().cast(), size) }
    };
    if rc == ERROR_SUCCESS { Ok(()) } else { Err(RegReadError::Win32(rc)) }
}

/// Bounded direct subkey enumeration result (`IN-3`, `F120`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EnumeratedSubkeys {
    /// Direct subkey names read, at most `max_keys`.
    pub names: Vec<String>,
    /// `true` when at least one additional subkey existed beyond `max_keys` or `RegEnumKeyExW`
    /// returned `ERROR_MORE_DATA` for a subkey name that did not fit the buffer.
    pub truncated: bool,
}

fn enum_raw_hkey_subkeys_checked(raw: HKEY, max_keys: usize) -> Result<EnumeratedSubkeys, RegReadError> {
    let mut names = Vec::new();
    let mut truncated = false;
    // Registry key names are at most 255 UTF-16 code units + NUL (Microsoft Registry Element Size Limits).
    let mut name_buf = [0u16; 260];
    // Probe `idx == max_keys` so hitting the exact cap vs cap + 1 is distinguished without silent drops (`F120`).
    for idx in 0..=max_keys {
        let Ok(win_idx) = u32::try_from(idx) else {
            truncated = true;
            break;
        };
        let mut name_len = u32::try_from(name_buf.len()).unwrap_or(260);
        // SAFETY: `raw` is a valid predefined or opened registry key; `name_buf` holds `name_len` UTF-16 units.
        let rc = unsafe {
            RegEnumKeyExW(
                raw,
                win_idx,
                name_buf.as_mut_ptr(),
                &mut name_len,
                ptr::null(),
                ptr::null_mut(),
                ptr::null_mut(),
                ptr::null_mut(),
            )
        };
        match rc {
            ERROR_SUCCESS => {
                if idx == max_keys {
                    truncated = true;
                    break;
                }
                let len = (name_len as usize).min(name_buf.len());
                names.push(String::from_utf16_lossy(&name_buf[..len]));
            }
            ERROR_NO_MORE_ITEMS => break,
            ERROR_MORE_DATA => {
                truncated = true;
                if idx == max_keys {
                    break;
                }
            }
            ERROR_ACCESS_DENIED => return Err(RegReadError::AccessDenied),
            other => return Err(RegReadError::Win32(other)),
        }
    }
    Ok(EnumeratedSubkeys { names, truncated })
}

/// Enumerates direct subkey names under an already-opened [`OwnedHkey`], bounded to at most `max_keys` and
/// reporting whether enumeration was truncated (`IN-3`, `F120`).
pub fn enum_key_subkeys_checked(hkey: &OwnedHkey, max_keys: usize) -> Result<EnumeratedSubkeys, RegReadError> {
    enum_raw_hkey_subkeys_checked(hkey.raw(), max_keys)
}

/// Enumerates direct top-level subkey names under `HKEY_USERS` (loaded user hives), bounded to at most
/// `max_keys` and reporting whether enumeration was truncated (`IN-3`, `F120`).
pub fn enum_hku_subkeys_checked(max_keys: usize) -> Result<EnumeratedSubkeys, RegReadError> {
    enum_raw_hkey_subkeys_checked(HKEY_USERS, max_keys)
}

/// Checks whether a named registry value (of any type) exists directly under an already-opened [`OwnedHkey`].
///
/// Used by `DF-40` Group Policy ownership detection so empty policy keys never trigger false positives.
pub fn key_value_exists(hkey: &OwnedHkey, value_name: &str) -> Result<bool, RegReadError> {
    let wide_name = to_wide_null(value_name).map_err(|_| RegReadError::InvalidName)?;
    let mut val_type: REG_VALUE_TYPE = 0;
    let mut size: u32 = 0;
    // SAFETY: `hkey` is a valid opened registry key; `wide_name` is NUL-terminated. Passing null `lpData`
    // queries only existence, type, and byte length without copying value bytes.
    let rc = unsafe {
        RegQueryValueExW(hkey.raw(), wide_name.as_ptr(), ptr::null(), &mut val_type, ptr::null_mut(), &mut size)
    };
    match rc {
        ERROR_SUCCESS | ERROR_MORE_DATA => Ok(true),
        ERROR_FILE_NOT_FOUND | ERROR_PATH_NOT_FOUND => Ok(false),
        ERROR_ACCESS_DENIED => Err(RegReadError::AccessDenied),
        other => Err(RegReadError::Win32(other)),
    }
}

/// Checks whether a named registry value exists under an `HKLM` subkey (`KEY_READ | KEY_WOW64_64KEY`).
pub fn hklm_value_exists(subkey: &str, value_name: &str) -> Result<bool, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(false);
    };
    key_value_exists(&hkey, value_name)
}

/// Maximum UTF-16 code units allocated for a single registry value name when enumerating (e.g. GPO exclusion
/// paths stored as value names under `Exclusions\Paths`, `DF-40`).
const MAX_ENUM_VALUE_NAME_UNITS: usize = 4_096;

/// Enumerates all non-empty value names directly under an already-opened [`OwnedHkey`], bounded to at most
/// `max_values` entries (`DF-40`, `DF-59`).
pub fn enum_key_value_names(hkey: &OwnedHkey, max_values: usize) -> Result<Vec<String>, RegReadError> {
    let mut out = Vec::new();
    let mut name_buf = vec![0u16; 512];
    for idx in 0..max_values {
        let mut attempt_buf_len = name_buf.len();
        loop {
            if name_buf.len() < attempt_buf_len {
                name_buf.resize(attempt_buf_len, 0);
            }
            let mut name_len = u32::try_from(name_buf.len()).unwrap_or(u32::MAX);
            // SAFETY: `hkey` is a valid opened registry key; `name_buf` holds `name_len` UTF-16 code units.
            // Passing null `lpData` / `lpcbData` enumerates value names only without copying value data.
            let rc = unsafe {
                RegEnumValueW(
                    hkey.raw(),
                    u32::try_from(idx).unwrap_or(u32::MAX),
                    name_buf.as_mut_ptr(),
                    &mut name_len,
                    ptr::null(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                    ptr::null_mut(),
                )
            };
            match rc {
                ERROR_SUCCESS => {
                    let len = (name_len as usize).min(name_buf.len());
                    if len > 0 {
                        out.push(String::from_utf16_lossy(&name_buf[..len]));
                    }
                    break;
                }
                ERROR_NO_MORE_ITEMS => return Ok(out),
                ERROR_MORE_DATA => {
                    if attempt_buf_len >= MAX_ENUM_VALUE_NAME_UNITS {
                        break;
                    }
                    attempt_buf_len = (attempt_buf_len * 2).min(MAX_ENUM_VALUE_NAME_UNITS);
                }
                ERROR_ACCESS_DENIED => return Err(RegReadError::AccessDenied),
                other => return Err(RegReadError::Win32(other)),
            }
        }
    }
    Ok(out)
}

/// Enumerates all non-empty value names under an `HKLM` subkey (`KEY_READ | KEY_WOW64_64KEY`), bounded to at
/// most `max_values` entries. Returns `Ok(None)` when the key does not exist.
pub fn enum_hklm_value_names(subkey: &str, max_values: usize) -> Result<Option<Vec<String>>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    enum_key_value_names(&hkey, max_values).map(Some)
}

/// Enumerates all `(name, string_value)` `REG_SZ` / `REG_EXPAND_SZ` pairs under an `HKLM` subkey
/// (`KEY_READ | KEY_WOW64_64KEY`), bounded to at most `max_values` entries (`DF-40`, `Q-105`).
///
/// Returns `Ok(None)` when the key does not exist; non-string values under the key are skipped.
pub fn enum_hklm_string_values(subkey: &str, max_values: usize) -> Result<Option<Vec<(String, String)>>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    let names = enum_key_value_names(&hkey, max_values)?;
    let mut pairs = Vec::with_capacity(names.len());
    for name in names {
        if let Ok(Some(val)) = read_key_string(&hkey, &name) {
            pairs.push((name, val));
        }
    }
    Ok(Some(pairs))
}

/// Enumerates direct subkey names under an `HKLM` subkey (`KEY_READ | KEY_WOW64_64KEY`), bounded to at
/// most `max_keys` entries and reporting whether enumeration was truncated (`IN-3`, `F120`).
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn enum_hklm_subkeys_checked(subkey: &str, max_keys: usize) -> Result<Option<EnumeratedSubkeys>, RegReadError> {
    let Some(hkey) = open_hklm_readonly(subkey)? else {
        return Ok(None);
    };
    enum_key_subkeys_checked(&hkey, max_keys).map(Some)
}

/// Enumerates direct subkey names under an `HKLM` subkey (`KEY_READ | KEY_WOW64_64KEY`), bounded to at
/// most `max_keys` entries.
///
/// Returns `Ok(None)` when the key does not exist and `Err(RegReadError::AccessDenied)` when denied.
pub fn enum_hklm_subkeys(subkey: &str, max_keys: usize) -> Result<Option<Vec<String>>, RegReadError> {
    enum_hklm_subkeys_checked(subkey, max_keys).map(|opt| opt.map(|res| res.names))
}
