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
use std::path::Path;
use std::ptr;

use ownrmm_proto::inventory::{
    ObservationStatus, Observed, ServiceInfo, ServiceStartType, ServicesInventory, SoftwareArch, SoftwareInventory,
    SoftwarePackage, SoftwareScope, UnloadedProfilesSummary,
};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_SUCCESS, GetLastError,
};
use windows_sys::Win32::Storage::FileSystem::{FILE_BEGIN, FILE_READ_DATA, GetFileSizeEx, ReadFile, SetFilePointerEx};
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

use super::acl::{RelativeOpenError, open_user_file_no_follow};
use super::handle::{OwnedHandle, OwnedScHandle, to_wide_null, wide_ptr_to_string};
use super::inventory_net_accounts::lookup_account_name_by_sid_str;
use super::registry::{
    OwnedHkey, RegReadError, enum_hklm_subkeys_checked, enum_hku_subkeys_checked, enum_key_subkeys_checked,
    open_hklm_readonly, open_hklm_readonly_32, open_hku_readonly, open_subkey_readonly, read_hklm_string,
    read_key_string, read_key_u32,
};
use crate::os::inventory_net_accounts_parse::is_user_profile_sid;
use crate::os::inventory_parse::{sanitize_opt_text, sanitize_text};
use crate::os::inventory_software_services_parse::{
    HiveError, HiveReadAt, LoadedProfileScanCounts, LoadedViewFailure, MAX_HIVE_FILE_BYTES,
    MAX_UNINSTALL_SUBKEYS_PER_KEY, MIN_HIVE_FILE_BYTES, ProfileImagePathRead, RawUninstallEntry,
    UninstallKeyScanSummary, UnloadedProfileScanCounts, cap_and_finalize_services, cap_and_finalize_software,
    classify_service_start_type, classify_service_state, extract_service_executable_path, normalize_uninstall_entry,
    parse_offline_hive_uninstall_entries,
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
    // Propagate `DisplayName` and filtering-value errors (`IN-3`, `F119`) while preserving `Ok(None)` for absent values.
    let display_name = read_key_string(&sub, "DisplayName")?;
    if display_name.as_deref().is_none_or(|s| s.trim().is_empty()) {
        return Ok(None);
    }
    let system_component = read_key_u32(&sub, "SystemComponent")?;
    let parent_key_name = read_key_string(&sub, "ParentKeyName")?;
    let release_type = read_key_string(&sub, "ReleaseType")?;
    Ok(Some(RawUninstallEntry {
        display_name,
        display_version: read_key_string(&sub, "DisplayVersion").ok().flatten(),
        publisher: read_key_string(&sub, "Publisher").ok().flatten(),
        install_date: read_key_string(&sub, "InstallDate").ok().flatten(),
        system_component,
        parent_key_name,
        release_type,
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
) -> Result<UninstallKeyScanSummary, RegReadError> {
    let enumerated = enum_key_subkeys_checked(root, MAX_UNINSTALL_SUBKEYS_PER_KEY)?;
    let mut summary = UninstallKeyScanSummary { truncated: enumerated.truncated, ..Default::default() };
    for sub_name in enumerated.names {
        match read_uninstall_subkey(root, &sub_name) {
            Ok(Some(raw)) => {
                if let Some(pkg) = normalize_uninstall_entry(&raw, scope, arch, account_name, account_sid) {
                    out.push(pkg);
                }
            }
            Ok(None) => {}
            Err(RegReadError::AccessDenied) => {
                summary.denied_subkeys = summary.denied_subkeys.saturating_add(1);
            }
            Err(_) => {
                summary.unreadable_subkeys = summary.unreadable_subkeys.saturating_add(1);
            }
        }
    }
    Ok(summary)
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

fn map_relative_open_err(err: RelativeOpenError) -> UnloadedProfileError {
    match err {
        RelativeOpenError::AccessDenied => UnloadedProfileError::AccessDenied,
        RelativeOpenError::ReparsePoint => UnloadedProfileError::ReparsePoint,
        RelativeOpenError::NotFound => UnloadedProfileError::NotFound,
        RelativeOpenError::InvalidPath | RelativeOpenError::NotRegularFile | RelativeOpenError::Hardlinked => {
            UnloadedProfileError::InvalidPath
        }
        RelativeOpenError::Oplocked | RelativeOpenError::SharingViolation | RelativeOpenError::NtStatus(_) => {
            UnloadedProfileError::Unreadable(HiveError::Io)
        }
    }
}

/// Safely opens and parses an unloaded user profile's `NTUSER.DAT` read-only without mounting the hive or
/// following symlinks/junctions (`P1.6d`, `TM-39`, `TM-40`, `IN-12`).
///
/// Uses `NtCreateFile` relative to each verified parent `RootDirectory` handle with
/// `FILE_OPEN_REPARSE_POINT | FILE_COMPLETE_IF_OPLOCKED`, `SecurityAnonymous` SQOS, `FILE_TYPE_DISK`, and
/// `nNumberOfLinks == 1` so a standard user cannot hang `ownrmm-inv` with an oplock or race a junction to
/// `\RPC Control`.
pub(crate) fn inspect_unloaded_profile_dir(
    profile_dir: &Path,
) -> Result<Vec<(SoftwareArch, RawUninstallEntry)>, UnloadedProfileError> {
    let file_handle =
        open_user_file_no_follow(profile_dir, &[], "NTUSER.DAT", FILE_READ_DATA, 0).map_err(map_relative_open_err)?;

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
                Ok(summary) => summary.append_notes("64-bit", &mut partial_notes),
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
                    Ok(summary) => summary.append_notes("32-bit", &mut partial_notes),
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
    match enum_hku_subkeys_checked(MAX_USER_PROFILES) {
        Ok(enumerated) => {
            hku_ok = true;
            let mut counts = LoadedProfileScanCounts::default();
            if enumerated.truncated {
                counts.record_hku_truncated();
            }
            for sid in enumerated.names {
                if !is_user_profile_sid(&sid) {
                    continue;
                }
                loaded_sids.insert(sid.to_ascii_uppercase());
                let account_name = format_account_name_for_sid(&sid);

                let mut scan_view = |path: &str, arch| {
                    let result = match open_hku_readonly(path) {
                        Ok(Some(key)) => scan_uninstall_key(
                            &key,
                            SoftwareScope::User,
                            arch,
                            account_name.as_deref(),
                            Some(&sid),
                            &mut packages,
                        )
                        .map(Some),
                        Ok(None) => Ok(None),
                        Err(err) => Err(err),
                    };
                    result.map_err(|err| match err {
                        RegReadError::AccessDenied => LoadedViewFailure::Denied,
                        _ => LoadedViewFailure::Unreadable,
                    })
                };
                let std_path = format!("{sid}\\{USER_UNINSTALL_SUBKEY}");
                let standard = scan_view(&std_path, SoftwareArch::Unknown);
                let wow_path = format!("{sid}\\{USER_WOW64_UNINSTALL_SUBKEY}");
                let wow = scan_view(&wow_path, SoftwareArch::X86);
                counts.record(standard, wow);
            }
            counts.append_notes(&mut partial_notes);
        }
        Err(RegReadError::AccessDenied) => {
            partial_notes.push("HKEY_USERS enumeration access denied".to_owned());
        }
        Err(err) => {
            partial_notes.push(format!("HKEY_USERS enumeration failed ({err:?})"));
        }
    }

    // 3. Unloaded per-user profiles from `ProfileList` via safe read-only offline `regf` inspection.
    let unloaded_profiles = match enum_hklm_subkeys_checked(PROFILE_LIST_SUBKEY, MAX_USER_PROFILES) {
        Ok(Some(enumerated)) => {
            let mut counts = UnloadedProfileScanCounts { list_truncated: enumerated.truncated, ..Default::default() };
            for sid in enumerated.names {
                if !is_user_profile_sid(&sid) || loaded_sids.contains(&sid.to_ascii_uppercase()) {
                    continue;
                }
                let profile_key = format!("{PROFILE_LIST_SUBKEY}\\{sid}");
                let path_read = match read_hklm_string(&profile_key, "ProfileImagePath") {
                    Ok(Some(p)) => ProfileImagePathRead::Present(p),
                    Ok(None) => ProfileImagePathRead::MissingOrWrongType,
                    Err(RegReadError::AccessDenied) => ProfileImagePathRead::AccessDenied,
                    Err(_) => ProfileImagePathRead::Unreadable,
                };
                let Some(expanded_dir) = counts.resolve_profile_dir(path_read, |name| env::var(name).ok()) else {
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

    let min_words = size_of::<QUERY_SERVICE_CONFIGW>().div_ceil(size_of::<u64>());
    let words = (needed as usize).div_ceil(size_of::<u64>()).max(min_words);
    let mut buf = vec![0u64; words];
    let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
    let buf_bytes_u32 = u32::try_from(buf_bytes).map_err(|_| ERROR_INSUFFICIENT_BUFFER)?;
    let mut needed2: u32 = 0;
    // SAFETY: `buf` is 8-byte aligned and holds `buf_bytes` bytes (>= `size_of::<QUERY_SERVICE_CONFIGW>()`) for
    // `QUERY_SERVICE_CONFIGW` + trailing strings.
    let ok = unsafe {
        QueryServiceConfigW(svc.raw(), buf.as_mut_ptr().cast::<QUERY_SERVICE_CONFIGW>(), buf_bytes_u32, &mut needed2)
    };
    if ok == 0 {
        // SAFETY: thread-local error code.
        return Err(unsafe { GetLastError() });
    }
    if buf_bytes < size_of::<QUERY_SERVICE_CONFIGW>() {
        return Err(ERROR_INSUFFICIENT_BUFFER);
    }

    // SAFETY: `buf` is 8-byte aligned (>= `align_of::<QUERY_SERVICE_CONFIGW>()`) and holds an initialized
    // `QUERY_SERVICE_CONFIGW` populated by Win32.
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
    let mut buf: Vec<u64> = vec![0u64; (64 * 1024) / size_of::<u64>()];
    let mut resume_handle: u32 = 0;
    let mut partial_notes: Vec<String> = Vec::new();
    let mut denied_config_count = 0u32;

    for round in 0..MAX_SCM_ENUM_ROUNDS {
        let mut bytes_needed: u32 = 0;
        let mut services_returned: u32 = 0;
        let buf_bytes = buf.len().saturating_mul(size_of::<u64>());
        let buf_len_u32 = u32::try_from(buf_bytes).unwrap_or(u32::MAX);

        // SAFETY: `scm` is open; `buf` is 8-byte aligned and holds `buf_len_u32` writable bytes for
        // `ENUM_SERVICE_STATUS_PROCESSW`.
        let ok = unsafe {
            EnumServicesStatusExW(
                scm.raw(),
                SC_ENUM_PROCESS_INFO,
                SERVICE_WIN32,
                SERVICE_STATE_ALL,
                buf.as_mut_ptr().cast::<u8>(),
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
            let max_fit = buf_bytes / size_of::<ENUM_SERVICE_STATUS_PROCESSW>();
            let count = (services_returned as usize).min(max_fit);
            // SAFETY: `buf` is 8-byte aligned (>= `align_of::<ENUM_SERVICE_STATUS_PROCESSW>()`) and
            // `EnumServicesStatusExW` wrote `count` initialized `ENUM_SERVICE_STATUS_PROCESSW` structs.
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
            let next_bytes =
                (buf_bytes.saturating_add(bytes_needed as usize)).clamp(64 * 1024, MAX_SCM_ENUM_BUFFER_BYTES);
            let next_words = next_bytes.div_ceil(size_of::<u64>());
            if next_words <= buf.len() {
                partial_notes.push("EnumServicesStatusExW buffer reached 4 MiB safety cap".to_owned());
                break;
            }
            buf.resize(next_words, 0);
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
