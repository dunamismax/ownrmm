//! Windows native `software` and `services` inventory collectors (`P1.6d` Session 3, `D-20`, `IN-1` to
//! `IN-15`, `TM-34`, `TM-39`, `TM-40`).
//!
//! - `software`: scans 64-bit (`KEY_WOW64_64KEY`) and 32-bit (`KEY_WOW64_32KEY`) machine `Uninstall` registry
//!   keys, loaded per-user hives under `HKEY_USERS\<SID>`, and unloaded user profiles from `ProfileList`
//!   by opening each `NTUSER.DAT` read-only with `FILE_FLAG_OPEN_REPARSE_POINT` (never following symlinks or
//!   junctions, never modifying user files, and never mounting a hive into the live OS registry namespace)
//!   and parsing it with the zero-`unsafe` offline `regf` parser.
//! - `services`: enumerates Win32 services via `OpenSCManagerW` + `EnumServicesStatusExW`, queries start type,
//!   delayed-autostart flag, logon account, and executable path via `QueryServiceConfigW` /
//!   `QueryServiceConfig2W` (with read-only `HKLM\SYSTEM\CurrentControlSet\Services\<name>` fallback when a
//!   protected/PPL service denies `SERVICE_QUERY_CONFIG`), strips all command-line arguments from
//!   `executable_path` (`IN-12`), and omits volatile PIDs and counters (`IN-1`).

#![expect(
    unsafe_code,
    reason = "Win32 Registry, SCM, SystemInformation, and handle-based FileSystem FFI calls live exclusively under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeSet;
use std::env;
use std::mem::{self, size_of};
use std::path::{Component, Path, PathBuf};
use std::ptr;

use ownrmm_proto::inventory::{
    ObservationStatus, Observed, ServiceInfo, ServiceStartType, ServicesInventory, SoftwareArch, SoftwareInventory,
    SoftwarePackage, SoftwareScope, UnloadedProfilesSummary,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS, GENERIC_READ, GetLastError, HANDLE,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_BEGIN, FILE_TYPE_DISK, GetFileSizeEx, GetFileType, GetFinalPathNameByHandleW, ReadFile, SetFilePointerEx,
};
use windows_sys::Win32::System::Services::{
    ENUM_SERVICE_STATUS_PROCESSW, EnumServicesStatusExW, OpenSCManagerW, OpenServiceW, QUERY_SERVICE_CONFIGW,
    QueryServiceConfig2W, QueryServiceConfigW, SC_ENUM_PROCESS_INFO, SC_MANAGER_CONNECT, SC_MANAGER_ENUMERATE_SERVICE,
    SERVICE_AUTO_START, SERVICE_CONFIG_DELAYED_AUTO_START_INFO, SERVICE_DELAYED_AUTO_START_INFO, SERVICE_QUERY_CONFIG,
    SERVICE_STATE_ALL, SERVICE_WIN32,
};
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_ARCHITECTURE_INTEL,
    SYSTEM_INFO,
};

use super::acl::{
    CustodyError, handle_is_delete_pending, handle_is_directory, handle_is_reparse_point, open_no_follow,
};
use super::handle::{OwnedHandle, OwnedScHandle, to_wide_null, wide_ptr_to_string};
use super::inventory_net_accounts::lookup_account_name_by_sid_str;
use super::registry::{
    OwnedHkey, RegReadError, enum_hklm_subkeys, enum_hku_subkeys, enum_key_subkeys, open_hklm_readonly,
    open_hklm_readonly_32, open_hku_readonly, open_subkey_readonly, read_hklm_string, read_key_string, read_key_u32,
};
use crate::os::inventory_net_accounts_parse::is_user_profile_sid;
use crate::os::inventory_parse::{sanitize_opt_text, sanitize_text};
use crate::os::inventory_software_services_parse::{
    HiveError, HiveReadAt, MAX_HIVE_FILE_BYTES, MAX_UNINSTALL_SUBKEYS_PER_KEY, MIN_HIVE_FILE_BYTES, RawUninstallEntry,
    UnloadedProfileScanCounts, cap_and_finalize_services, cap_and_finalize_software, classify_service_start_type,
    classify_service_state, expand_and_validate_profile_dir, extract_service_executable_path,
    normalize_uninstall_entry, parse_offline_hive_uninstall_entries,
};

/// Maximum user profile SIDs inspected in `HKEY_USERS` or `ProfileList`.
const MAX_USER_PROFILES: usize = 256;
/// Maximum buffer allocated for `EnumServicesStatusExW` (`4 MiB`).
const MAX_SCM_ENUM_BUFFER_BYTES: usize = 4 * 1024 * 1024;
/// Maximum `EnumServicesStatusExW` pagination rounds.
const MAX_SCM_ENUM_ROUNDS: usize = 64;
/// Maximum buffer allocated for a single `QueryServiceConfigW` call (`64 KiB`).
const MAX_SERVICE_CONFIG_BYTES: usize = 64 * 1024;

/// Uninstall registry subkey relative to `HKLM` (`KEY_WOW64_64KEY` / `KEY_WOW64_32KEY`).
const UNINSTALL_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall";
/// Per-user Uninstall registry subkey relative to `HKEY_USERS\<SID>`.
const USER_UNINSTALL_SUBKEY: &str = r"Software\Microsoft\Windows\CurrentVersion\Uninstall";
/// Per-user 32-bit Uninstall subkey relative to `HKEY_USERS\<SID>`.
const USER_WOW64_UNINSTALL_SUBKEY: &str = r"Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall";
/// Windows `ProfileList` registry key.
const PROFILE_LIST_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Specific failure inspecting an unloaded user profile's `NTUSER.DAT`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum UnloadedProfileError {
    /// OS denied read access to the profile directory or `NTUSER.DAT`.
    AccessDenied,
    /// Profile directory, an ancestor, or `NTUSER.DAT` was a reparse point / symlink / junction (`TM-39`).
    ReparsePoint,
    /// Profile directory or `NTUSER.DAT` did not exist.
    NotFound,
    /// `NTUSER.DAT` failed hive validation, checksum, bounds, or I/O.
    Unreadable(HiveError),
    /// Invalid or unsafe path (UNC, traversal, non-disk handle, or TOCTOU mismatch).
    InvalidPath,
}

// ---------------------------------------------------------------------------------------------------------
// Section 4: `software` (machine 64/32-bit + loaded HKU + unloaded NTUSER.DAT)
// ---------------------------------------------------------------------------------------------------------

fn native_software_arch() -> SoftwareArch {
    // SAFETY: `SYSTEM_INFO` is a plain C struct populated by `GetNativeSystemInfo`.
    let mut info: SYSTEM_INFO = unsafe { mem::zeroed() };
    // SAFETY: `info` is a valid writable `SYSTEM_INFO`.
    unsafe {
        GetNativeSystemInfo(&mut info);
    }
    // SAFETY: `Anonymous.Anonymous.wProcessorArchitecture` is the standard architecture field of `SYSTEM_INFO`.
    let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    match arch {
        PROCESSOR_ARCHITECTURE_AMD64 => SoftwareArch::X86_64,
        PROCESSOR_ARCHITECTURE_ARM64 => SoftwareArch::Aarch64,
        PROCESSOR_ARCHITECTURE_INTEL => SoftwareArch::X86,
        _ => SoftwareArch::Unknown,
    }
}

fn format_account_name_for_sid(sid: &str) -> Option<String> {
    let (domain, user) = lookup_account_name_by_sid_str(sid)?;
    let combined = match domain {
        Some(dom) if !dom.is_empty() => format!("{dom}\\{user}"),
        _ => user,
    };
    sanitize_opt_text(Some(&combined), 128)
}

fn read_uninstall_subkey(parent: &OwnedHkey, name: &str) -> Result<Option<RawUninstallEntry>, RegReadError> {
    let Some(sub) = open_subkey_readonly(parent, name)? else {
        return Ok(None);
    };
    // Read only the 8 non-secret Uninstall metadata values (`IN-12`).
    let display_name = read_key_string(&sub, "DisplayName").ok().flatten();
    if display_name.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Ok(None);
    }
    Ok(Some(RawUninstallEntry {
        display_name,
        display_version: read_key_string(&sub, "DisplayVersion").ok().flatten(),
        publisher: read_key_string(&sub, "Publisher").ok().flatten(),
        install_date: read_key_string(&sub, "InstallDate").ok().flatten(),
        system_component: read_key_u32(&sub, "SystemComponent").ok().flatten(),
        parent_key_name: read_key_string(&sub, "ParentKeyName").ok().flatten(),
        release_type: read_key_string(&sub, "ReleaseType").ok().flatten(),
        windows_installer: read_key_u32(&sub, "WindowsInstaller").ok().flatten(),
    }))
}

fn scan_uninstall_key(
    root: &OwnedHkey,
    scope: SoftwareScope,
    arch: SoftwareArch,
    account_name: Option<&str>,
    account_sid: Option<&str>,
    out: &mut Vec<SoftwarePackage>,
) -> Result<u32, RegReadError> {
    let subkeys = enum_key_subkeys(root, MAX_UNINSTALL_SUBKEYS_PER_KEY)?;
    let mut denied_subkeys = 0u32;
    for sub_name in subkeys {
        match read_uninstall_subkey(root, &sub_name) {
            Ok(Some(raw)) => {
                if let Some(pkg) = normalize_uninstall_entry(&raw, scope, arch, account_name, account_sid) {
                    out.push(pkg);
                }
            }
            Ok(None) => {}
            Err(RegReadError::AccessDenied) => {
                denied_subkeys = denied_subkeys.saturating_add(1);
            }
            Err(_) => {}
        }
    }
    Ok(denied_subkeys)
}

fn get_final_path_name(handle: HANDLE) -> Result<String, UnloadedProfileError> {
    // 0 == FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is an open Win32 file/directory handle; `buf` holds `buf.len()` UTF-16 units.
    let len =
        unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(512), 0) };
    if len == 0 {
        return Err(UnloadedProfileError::InvalidPath);
    }
    let final_len = if (len as usize) >= buf.len() {
        let needed = (len as usize).saturating_add(1);
        if needed > 8_192 {
            return Err(UnloadedProfileError::InvalidPath);
        }
        buf.resize(needed, 0);
        // SAFETY: `buf` now has capacity `needed`.
        let len2 =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(0), 0) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return Err(UnloadedProfileError::InvalidPath);
        }
        len2 as usize
    } else {
        len as usize
    };
    Ok(String::from_utf16_lossy(&buf[..final_len]))
}

struct HandleHiveReader<'a>(&'a OwnedHandle);

impl HiveReadAt for HandleHiveReader<'_> {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), HiveError> {
        let pos = i64::try_from(offset).map_err(|_| HiveError::Corrupt)?;
        // SAFETY: `self.0` is an open read-only disk file handle.
        let seek_ok = unsafe { SetFilePointerEx(self.0.raw(), pos, ptr::null_mut(), FILE_BEGIN) };
        if seek_ok == 0 {
            return Err(HiveError::Io);
        }
        let mut filled = 0usize;
        while filled < buf.len() {
            let remaining = buf.len() - filled;
            let to_read = u32::try_from(remaining.min(64 * 1024)).unwrap_or(64 * 1024);
            let mut got: u32 = 0;
            // SAFETY: `buf[filled..filled + to_read]` is valid writable memory.
            let ok = unsafe { ReadFile(self.0.raw(), buf[filled..].as_mut_ptr(), to_read, &mut got, ptr::null_mut()) };
            if ok == 0 {
                return Err(HiveError::Io);
            }
            if got == 0 {
                return Err(HiveError::Corrupt);
            }
            filled += got as usize;
        }
        Ok(())
    }
}

fn map_custody_err(err: CustodyError) -> UnloadedProfileError {
    match err {
        CustodyError::PermissionDenied => UnloadedProfileError::AccessDenied,
        CustodyError::ReparsePoint => UnloadedProfileError::ReparsePoint,
        CustodyError::NotFound => UnloadedProfileError::NotFound,
        CustodyError::InvalidPath | CustodyError::DeletePending => UnloadedProfileError::InvalidPath,
        CustodyError::SharingViolation
        | CustodyError::InvalidAcl(_)
        | CustodyError::WritableNonAdminAncestor
        | CustodyError::Win32(_) => UnloadedProfileError::Unreadable(HiveError::Io),
    }
}

/// Safely opens and parses an unloaded user profile's `NTUSER.DAT` read-only without mounting the hive or
/// following symlinks/junctions (`P1.6d`, `TM-39`, `IN-12`).
///
/// Security checks performed before reading a single byte:
/// 1. Validates `profile_dir` is a local absolute drive path with no traversal segments.
/// 2. Opens every ancestor directory from `<drive>:\` through `profile_dir` with
///    `FILE_FLAG_OPEN_REPARSE_POINT`, rejecting any symlink, junction, or mount point.
/// 3. Opens `<profile_dir>\NTUSER.DAT` read-only with `FILE_FLAG_OPEN_REPARSE_POINT` and verifies on the
///    opened handle that it is a regular disk file (`FILE_TYPE_DISK`), not a reparse point, not a directory,
///    and not pending deletion.
/// 4. Compares `GetFinalPathNameByHandleW` of the opened `NTUSER.DAT` handle against the opened
///    `profile_dir` handle to eliminate TOCTOU directory-swap races.
pub(crate) fn inspect_unloaded_profile_dir(
    profile_dir: &Path,
) -> Result<Vec<(SoftwareArch, RawUninstallEntry)>, UnloadedProfileError> {
    // 1. Validate components and walk every directory component without following reparse points.
    let mut current = PathBuf::new();
    let mut saw_prefix = false;
    let mut saw_root = false;
    let mut last_dir_handle: Option<OwnedHandle> = None;

    for comp in profile_dir.components() {
        match comp {
            Component::Prefix(prefix) => {
                let s = prefix.as_os_str().to_string_lossy();
                let b = s.as_bytes();
                if b.len() != 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
                    return Err(UnloadedProfileError::InvalidPath);
                }
                saw_prefix = true;
                current.push(comp.as_os_str());
            }
            Component::RootDir => {
                saw_root = true;
                current.push(comp.as_os_str());
                let h = open_no_follow(&current, 0).map_err(map_custody_err)?;
                if handle_is_reparse_point(h.raw()).map_err(map_custody_err)? {
                    return Err(UnloadedProfileError::ReparsePoint);
                }
                if !handle_is_directory(h.raw()).map_err(map_custody_err)? {
                    return Err(UnloadedProfileError::InvalidPath);
                }
                last_dir_handle = Some(h);
            }
            Component::Normal(part) => {
                if !saw_prefix || !saw_root {
                    return Err(UnloadedProfileError::InvalidPath);
                }
                current.push(part);
                let h = open_no_follow(&current, 0).map_err(map_custody_err)?;
                if handle_is_reparse_point(h.raw()).map_err(map_custody_err)? {
                    return Err(UnloadedProfileError::ReparsePoint);
                }
                if !handle_is_directory(h.raw()).map_err(map_custody_err)? {
                    return Err(UnloadedProfileError::InvalidPath);
                }
                if handle_is_delete_pending(h.raw()).map_err(map_custody_err)? {
                    return Err(UnloadedProfileError::InvalidPath);
                }
                last_dir_handle = Some(h);
            }
            Component::CurDir | Component::ParentDir => return Err(UnloadedProfileError::InvalidPath),
        }
    }

    let Some(dir_handle) = last_dir_handle else {
        return Err(UnloadedProfileError::InvalidPath);
    };
    let final_dir = get_final_path_name(dir_handle.raw())?;

    // 2. Open `NTUSER.DAT` directly without following reparse points.
    let ntuser_path = current.join("NTUSER.DAT");
    let file_handle = open_no_follow(&ntuser_path, GENERIC_READ).map_err(map_custody_err)?;

    // 3. Verify file type, non-reparse-point, non-directory, non-delete-pending, and final path match.
    // SAFETY: `file_handle` is a valid opened handle.
    let file_type = unsafe { GetFileType(file_handle.raw()) };
    if file_type != FILE_TYPE_DISK {
        return Err(UnloadedProfileError::InvalidPath);
    }
    if handle_is_reparse_point(file_handle.raw()).map_err(map_custody_err)? {
        return Err(UnloadedProfileError::ReparsePoint);
    }
    if handle_is_directory(file_handle.raw()).map_err(map_custody_err)? {
        return Err(UnloadedProfileError::InvalidPath);
    }
    if handle_is_delete_pending(file_handle.raw()).map_err(map_custody_err)? {
        return Err(UnloadedProfileError::InvalidPath);
    }

    let final_file = get_final_path_name(file_handle.raw())?;
    let expected_file = format!("{}\\NTUSER.DAT", final_dir.trim_end_matches('\\'));
    if !final_file.eq_ignore_ascii_case(&expected_file) {
        return Err(UnloadedProfileError::ReparsePoint);
    }

    // 4. Query bounded file length and parse offline `regf` Uninstall keys through the verified handle.
    let mut raw_size: i64 = 0;
    // SAFETY: `file_handle` is a valid disk file handle; `raw_size` receives the 64-bit byte length.
    if unsafe { GetFileSizeEx(file_handle.raw(), &mut raw_size) } == 0 || raw_size < 0 {
        return Err(UnloadedProfileError::Unreadable(HiveError::Io));
    }
    let file_len = u64::try_from(raw_size).map_err(|_| UnloadedProfileError::Unreadable(HiveError::Corrupt))?;
    if file_len < MIN_HIVE_FILE_BYTES {
        return Err(UnloadedProfileError::Unreadable(HiveError::TooSmall));
    }
    if file_len > MAX_HIVE_FILE_BYTES {
        return Err(UnloadedProfileError::Unreadable(HiveError::TooLarge));
    }

    let mut reader = HandleHiveReader(&file_handle);
    parse_offline_hive_uninstall_entries(&mut reader, file_len).map_err(UnloadedProfileError::Unreadable)
}

/// Collects the `software` inventory section (`P1.6d` Session 3, `IN-1`, `IN-3`, `IN-12`, `IN-14`).
#[must_use]
pub fn collect_software_inventory() -> SoftwareInventory {
    let native_arch = native_software_arch();
    let mut packages: Vec<SoftwarePackage> = Vec::new();
    let mut partial_notes: Vec<String> = Vec::new();

    // 1. Machine-wide Uninstall keys (64-bit native view + 32-bit WOW64 view).
    let mut hklm_64_ok = false;
    let mut hklm_64_denied = false;
    let mut hklm_32_ok = false;
    let mut hklm_32_denied = false;

    match open_hklm_readonly(UNINSTALL_SUBKEY) {
        Ok(Some(key)) => {
            hklm_64_ok = true;
            match scan_uninstall_key(&key, SoftwareScope::Machine, native_arch, None, None, &mut packages) {
                Ok(0) => {}
                Ok(denied) => partial_notes.push(format!("{denied} 64-bit Uninstall subkey(s) access denied")),
                Err(RegReadError::AccessDenied) => {
                    hklm_64_ok = false;
                    hklm_64_denied = true;
                    partial_notes.push("HKLM 64-bit Uninstall enumeration access denied".to_owned());
                }
                Err(err) => {
                    hklm_64_ok = false;
                    partial_notes.push(format!("HKLM 64-bit Uninstall enumeration failed ({err:?})"));
                }
            }
        }
        Ok(None) => {
            hklm_64_ok = true;
        }
        Err(RegReadError::AccessDenied) => {
            hklm_64_denied = true;
            partial_notes.push("HKLM 64-bit Uninstall key access denied".to_owned());
        }
        Err(err) => {
            partial_notes.push(format!("HKLM 64-bit Uninstall key read failed ({err:?})"));
        }
    }

    if native_arch != SoftwareArch::X86 {
        match open_hklm_readonly_32(UNINSTALL_SUBKEY) {
            Ok(Some(key)) => {
                hklm_32_ok = true;
                match scan_uninstall_key(&key, SoftwareScope::Machine, SoftwareArch::X86, None, None, &mut packages) {
                    Ok(0) => {}
                    Ok(denied) => partial_notes.push(format!("{denied} 32-bit Uninstall subkey(s) access denied")),
                    Err(RegReadError::AccessDenied) => {
                        hklm_32_ok = false;
                        hklm_32_denied = true;
                        partial_notes.push("HKLM 32-bit Uninstall enumeration access denied".to_owned());
                    }
                    Err(err) => {
                        hklm_32_ok = false;
                        partial_notes.push(format!("HKLM 32-bit Uninstall enumeration failed ({err:?})"));
                    }
                }
            }
            Ok(None) => {
                hklm_32_ok = true;
            }
            Err(RegReadError::AccessDenied) => {
                hklm_32_denied = true;
                partial_notes.push("HKLM 32-bit Uninstall key access denied".to_owned());
            }
            Err(err) => {
                partial_notes.push(format!("HKLM 32-bit Uninstall key read failed ({err:?})"));
            }
        }
    } else {
        hklm_32_ok = hklm_64_ok;
        hklm_32_denied = hklm_64_denied;
    }

    // 2. Loaded per-user profiles under `HKEY_USERS\<SID>`.
    let mut loaded_sids: BTreeSet<String> = BTreeSet::new();
    let mut hku_ok = false;
    match enum_hku_subkeys(MAX_USER_PROFILES) {
        Ok(subkeys) => {
            hku_ok = true;
            let mut hku_denied_users = 0u32;
            for sid in subkeys {
                if !is_user_profile_sid(&sid) {
                    continue;
                }
                loaded_sids.insert(sid.to_ascii_uppercase());
                let account_name = format_account_name_for_sid(&sid);

                let std_path = format!("{sid}\\{USER_UNINSTALL_SUBKEY}");
                match open_hku_readonly(&std_path) {
                    Ok(Some(key)) => {
                        if let Err(RegReadError::AccessDenied) = scan_uninstall_key(
                            &key,
                            SoftwareScope::User,
                            SoftwareArch::Unknown,
                            account_name.as_deref(),
                            Some(&sid),
                            &mut packages,
                        ) {
                            hku_denied_users = hku_denied_users.saturating_add(1);
                        }
                    }
                    Ok(None) => {}
                    Err(RegReadError::AccessDenied) => {
                        hku_denied_users = hku_denied_users.saturating_add(1);
                    }
                    Err(_) => {}
                }

                let wow_path = format!("{sid}\\{USER_WOW64_UNINSTALL_SUBKEY}");
                if let Ok(Some(key)) = open_hku_readonly(&wow_path) {
                    let _ = scan_uninstall_key(
                        &key,
                        SoftwareScope::User,
                        SoftwareArch::X86,
                        account_name.as_deref(),
                        Some(&sid),
                        &mut packages,
                    );
                }
            }
            if hku_denied_users > 0 {
                partial_notes.push(format!("{hku_denied_users} loaded user hive(s) access denied"));
            }
        }
        Err(RegReadError::AccessDenied) => {
            partial_notes.push("HKEY_USERS enumeration access denied".to_owned());
        }
        Err(err) => {
            partial_notes.push(format!("HKEY_USERS enumeration failed ({err:?})"));
        }
    }

    // 3. Unloaded per-user profiles from `ProfileList` via safe read-only offline `regf` inspection.
    let unloaded_profiles = match enum_hklm_subkeys(PROFILE_LIST_SUBKEY, MAX_USER_PROFILES) {
        Ok(Some(profile_sids)) => {
            let mut counts = UnloadedProfileScanCounts::default();
            for sid in profile_sids {
                if !is_user_profile_sid(&sid) || loaded_sids.contains(&sid.to_ascii_uppercase()) {
                    continue;
                }
                let profile_key = format!("{PROFILE_LIST_SUBKEY}\\{sid}");
                let raw_path = match read_hklm_string(&profile_key, "ProfileImagePath") {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(RegReadError::AccessDenied) => {
                        counts.access_denied = counts.access_denied.saturating_add(1);
                        continue;
                    }
                    Err(_) => {
                        counts.unavailable = counts.unavailable.saturating_add(1);
                        continue;
                    }
                };
                let Some(expanded_dir) = expand_and_validate_profile_dir(&raw_path, |name| env::var(name).ok()) else {
                    counts.unavailable = counts.unavailable.saturating_add(1);
                    continue;
                };
                match inspect_unloaded_profile_dir(Path::new(&expanded_dir)) {
                    Ok(entries) => {
                        let account_name = format_account_name_for_sid(&sid);
                        for (arch, raw) in entries {
                            if let Some(pkg) = normalize_uninstall_entry(
                                &raw,
                                SoftwareScope::User,
                                arch,
                                account_name.as_deref(),
                                Some(&sid),
                            ) {
                                packages.push(pkg);
                            }
                        }
                        counts.scanned = counts.scanned.saturating_add(1);
                    }
                    Err(UnloadedProfileError::AccessDenied) => {
                        counts.access_denied = counts.access_denied.saturating_add(1);
                    }
                    Err(UnloadedProfileError::ReparsePoint) => {
                        counts.reparse_rejected = counts.reparse_rejected.saturating_add(1);
                    }
                    Err(
                        UnloadedProfileError::NotFound
                        | UnloadedProfileError::Unreadable(_)
                        | UnloadedProfileError::InvalidPath,
                    ) => {
                        counts.unavailable = counts.unavailable.saturating_add(1);
                    }
                }
            }
            counts.into_summary()
        }
        Ok(None) => {
            UnloadedProfilesSummary { status: ObservationStatus::Ok, scanned_count: 0, failed_count: 0, detail: None }
        }
        Err(RegReadError::AccessDenied) => UnloadedProfilesSummary {
            status: ObservationStatus::AccessDenied,
            scanned_count: 0,
            failed_count: 0,
            detail: Some("ProfileList registry key access denied".to_owned()),
        },
        Err(err) => UnloadedProfilesSummary {
            status: ObservationStatus::Unavailable,
            scanned_count: 0,
            failed_count: 0,
            detail: Some(sanitize_text(&format!("ProfileList registry read failed ({err:?})"), 256)),
        },
    };

    // If every primary source failed and no packages were collected, return explicit AccessDenied/Unavailable.
    if !hklm_64_ok && !hklm_32_ok && !hku_ok && packages.is_empty() {
        let packages_obs = if hklm_64_denied && hklm_32_denied {
            Observed::access_denied(Some(sanitize_text(&partial_notes.join("; "), 256)))
        } else {
            Observed::unavailable(Some(sanitize_text(&partial_notes.join("; "), 256)))
        };
        return SoftwareInventory { packages: packages_obs, unloaded_profiles };
    }

    cap_and_finalize_software(packages, &partial_notes, unloaded_profiles)
}

// ---------------------------------------------------------------------------------------------------------
// Section 5: `services` (SCM Win32 APIs + Registry fallback for PPL services + `IN-12` arg stripping)
// ---------------------------------------------------------------------------------------------------------

struct ServiceConfigFields {
    start_type: ServiceStartType,
    account: Option<String>,
    executable_path: Option<String>,
}

fn query_service_config_from_registry(service_name: &str) -> Result<ServiceConfigFields, RegReadError> {
    let subkey = format!(r"SYSTEM\CurrentControlSet\Services\{service_name}");
    let Some(hkey) = open_hklm_readonly(&subkey)? else {
        return Err(RegReadError::Win32(2));
    };
    let start_raw = read_key_u32(&hkey, "Start")?;
    let delayed = read_key_u32(&hkey, "DelayedAutostart").ok().flatten().unwrap_or(0) != 0;
    let start_type = start_raw.map_or(ServiceStartType::Unknown, |v| classify_service_start_type(v, delayed));
    let account = read_key_string(&hkey, "ObjectName").ok().flatten().and_then(|s| sanitize_opt_text(Some(&s), 128));
    let executable_path =
        read_key_string(&hkey, "ImagePath").ok().flatten().and_then(|s| extract_service_executable_path(&s));
    Ok(ServiceConfigFields { start_type, account, executable_path })
}

fn query_service_delayed_autostart(svc: &OwnedScHandle) -> bool {
    let mut info = SERVICE_DELAYED_AUTO_START_INFO { fDelayedAutostart: 0 };
    let mut needed: u32 = 0;
    // SAFETY: `svc` is an open `SC_HANDLE` with `SERVICE_QUERY_CONFIG`; `info` matches `SERVICE_DELAYED_AUTO_START_INFO`.
    let ok = unsafe {
        QueryServiceConfig2W(
            svc.raw(),
            SERVICE_CONFIG_DELAYED_AUTO_START_INFO,
            (&mut info as *mut SERVICE_DELAYED_AUTO_START_INFO).cast::<u8>(),
            u32::try_from(size_of::<SERVICE_DELAYED_AUTO_START_INFO>()).unwrap_or(4),
            &mut needed,
        )
    };
    ok != 0 && info.fDelayedAutostart != 0
}

fn query_service_config(scm: &OwnedScHandle, service_name: &str) -> Result<ServiceConfigFields, u32> {
    let Ok(wide_name) = to_wide_null(service_name) else {
        return Err(87); // ERROR_INVALID_PARAMETER
    };
    // SAFETY: `scm` is open; `wide_name` is NUL-terminated UTF-16.
    let raw_svc = unsafe { OpenServiceW(scm.raw(), wide_name.as_ptr(), SERVICE_QUERY_CONFIG) };
    let Some(svc) = OwnedScHandle::new(raw_svc) else {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    };

    let mut needed: u32 = 0;
    // SAFETY: size probe for `QueryServiceConfigW`.
    let _ = unsafe { QueryServiceConfigW(svc.raw(), ptr::null_mut(), 0, &mut needed) };
    // SAFETY: thread-local error code.
    let err = unsafe { GetLastError() };
    if err != ERROR_INSUFFICIENT_BUFFER || needed == 0 || (needed as usize) > MAX_SERVICE_CONFIG_BYTES {
        return Err(err);
    }

    let mut buf = vec![0u8; needed as usize];
    let mut needed2: u32 = 0;
    // SAFETY: `buf` has length `needed` bytes for `QUERY_SERVICE_CONFIGW` + trailing strings.
    let ok = unsafe {
        QueryServiceConfigW(svc.raw(), buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(), needed, &mut needed2)
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }
    if buf.len() < size_of::<QUERY_SERVICE_CONFIGW>() {
        return Err(ERROR_INSUFFICIENT_BUFFER);
    }

    // SAFETY: `buf` holds an initialized `QUERY_SERVICE_CONFIGW` populated by Win32.
    let cfg = unsafe { &*(buf.as_ptr().cast::<QUERY_SERVICE_CONFIGW>()) };
    let delayed = if cfg.dwStartType == SERVICE_AUTO_START { query_service_delayed_autostart(&svc) } else { false };
    let start_type = classify_service_start_type(cfg.dwStartType, delayed);

    // SAFETY: `lpServiceStartName` and `lpBinaryPathName` are NUL-terminated UTF-16 pointers inside `buf` (or null).
    // Win32 `QueryServiceConfigW` never returns service logon passwords (`IN-12`).
    let account =
        unsafe { wide_ptr_to_string(cfg.lpServiceStartName, 256) }.and_then(|s| sanitize_opt_text(Some(&s), 128));
    // `IN-12`: strip all command-line arguments from `lpBinaryPathName` so flags/credentials are never collected.
    let executable_path =
        unsafe { wide_ptr_to_string(cfg.lpBinaryPathName, 4_096) }.and_then(|s| extract_service_executable_path(&s));

    Ok(ServiceConfigFields { start_type, account, executable_path })
}

/// Collects the `services` inventory section (`P1.6d` Session 3, `IN-1`, `IN-3`, `IN-12`, `IN-14`).
#[must_use]
pub fn collect_services_inventory() -> ServicesInventory {
    // SAFETY: read-only SCM handle with connect + enumerate rights only.
    let raw_scm =
        unsafe { OpenSCManagerW(ptr::null(), ptr::null(), SC_MANAGER_CONNECT | SC_MANAGER_ENUMERATE_SERVICE) };
    let Some(scm) = OwnedScHandle::new(raw_scm) else {
        // SAFETY: thread-local error code.
        let err = unsafe { GetLastError() };
        let obs = if err == ERROR_ACCESS_DENIED {
            Observed::access_denied(Some("OpenSCManagerW: access denied".to_owned()))
        } else {
            Observed::unavailable(Some(format!("OpenSCManagerW failed (win32 {err})")))
        };
        return ServicesInventory { services: obs };
    };

    let mut services: Vec<ServiceInfo> = Vec::new();
    let mut buf: Vec<u8> = vec![0u8; 64 * 1024];
    let mut resume_handle: u32 = 0;
    let mut partial_notes: Vec<String> = Vec::new();
    let mut denied_config_count = 0u32;

    for round in 0..MAX_SCM_ENUM_ROUNDS {
        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let buf_len_u32 = u32::try_from(buf.len()).unwrap_or(u32::MAX);

        // SAFETY: `scm` is open; `buf` holds `buf_len_u32` writable bytes for `ENUM_SERVICE_STATUS_PROCESSW`.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.raw(),
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr(),
                buf_len_u32,
                &mut bytes_needed,
                &mut services_returned,
                &mut resume_handle,
                ptr::null(),
            )
        };
        let err = if ok == 0 {
            // SAFETY: thread-local error code.
            unsafe { GetLastError() }
        } else {
            ERROR_SUCCESS
        };

        if ok == 0 && err != ERROR_MORE_DATA {
            if round == 0 && services.is_empty() {
                let obs = if err == ERROR_ACCESS_DENIED {
                    Observed::access_denied(Some("EnumServicesStatusExW: access denied".to_owned()))
                } else {
                    Observed::unavailable(Some(format!("EnumServicesStatusExW failed (win32 {err})")))
                };
                return ServicesInventory { services: obs };
            }
            partial_notes.push(format!("EnumServicesStatusExW stopped on round {round} (win32 {err})"));
            break;
        }

        if services_returned > 0 {
            let max_fit = buf.len() / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let count = (services_returned as usize).min(max_fit);
            // SAFETY: `EnumServicesStatusExW` wrote `count` initialized `ENUM_SERVICE_STATUS_PROCESSW` structs.
            let entries =
                unsafe { std::slice::from_raw_parts(buf.as_ptr().cast::<ENUM_SERVICE_STATUS_PROCESSW>(), count) };

            for entry in entries {
                // SAFETY: `lpServiceName` and `lpDisplayName` point inside `buf` to NUL-terminated UTF-16 strings.
                let Some(name) = unsafe { wide_ptr_to_string(entry.lpServiceName, 512) }
                    .and_then(|s| sanitize_opt_text(Some(&s), 256))
                else {
                    continue;
                };
                let display_name = unsafe { wide_ptr_to_string(entry.lpDisplayName, 512) }
                    .map(|s| sanitize_text(&s, 256))
                    .unwrap_or_default();
                // Volatile `dwProcessId` and checkpoints are intentionally ignored (`IN-1`).
                let state = classify_service_state(entry.ServiceStatusProcess.dwCurrentState);

                let cfg = match query_service_config(&scm, &name) {
                    Ok(c) => c,
                    Err(_) => match query_service_config_from_registry(&name) {
                        Ok(c) => c,
                        Err(_) => {
                            denied_config_count = denied_config_count.saturating_add(1);
                            ServiceConfigFields {
                                start_type: ServiceStartType::Unknown,
                                account: None,
                                executable_path: None,
                            }
                        }
                    },
                };

                services.push(ServiceInfo {
                    name,
                    display_name,
                    state,
                    start_type: cfg.start_type,
                    account: cfg.account,
                    executable_path: cfg.executable_path,
                });
            }
        } else if err == ERROR_MORE_DATA {
            let next_size =
                (buf.len().saturating_add(bytes_needed as usize)).clamp(64 * 1024, MAX_SCM_ENUM_BUFFER_BYTES);
            if next_size <= buf.len() {
                partial_notes.push("EnumServicesStatusExW buffer reached 4 MiB safety cap".to_owned());
                break;
            }
            buf.resize(next_size, 0);
        }

        if ok != 0 {
            break;
        }
        if round + 1 == MAX_SCM_ENUM_ROUNDS {
            partial_notes.push("EnumServicesStatusExW reached pagination round limit".to_owned());
        }
    }

    if denied_config_count > 0 {
        partial_notes.push(format!("{denied_config_count} service(s) denied config read"));
    }

    let note = if partial_notes.is_empty() { None } else { Some(partial_notes.join("; ")) };
    ServicesInventory { services: cap_and_finalize_services(services, note) }
}
