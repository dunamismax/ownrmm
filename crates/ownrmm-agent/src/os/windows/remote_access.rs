//! Windows remote-access observation collectors: bounded running-process observer and safe multi-profile
//! `RustDesk2.toml` relay identity reader (`PR-188`, `PR-190`, `D-19`, `TM-34`, `TM-39`, reused by `P4.1a`).
//!
//! Security invariants:
//! - Running-process collection records strictly executable basenames — never command lines or full paths
//!   (`PR-188`, `TM-34`).
//! - Reading RustDesk's configuration starts no program (the ID is asked for in `rustdesk_ask.rs`); every directory
//!   component and `RustDesk2.toml` itself is opened with `FILE_FLAG_OPEN_REPARSE_POINT`, verified as a
//!   regular disk file (`FILE_TYPE_DISK`) with `GetFinalPathNameByHandleW` TOCTOU verification, and read
//!   with a hard `64 KiB` (`RUSTDESK_TOML_MAX_BYTES`) cap before feeding into `ownrmm_proto::remote_access`.

#![expect(
    unsafe_code,
    reason = "Win32 file-custody, GetWindowsDirectoryW, and process-snapshot FFI live under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeSet;
use std::env;
use std::mem::size_of;
use std::path::{Component, Path, PathBuf};
use std::ptr;

use ownrmm_proto::inventory::ObservationStatus;
use ownrmm_proto::remote_access::{
    ObservedProcesses, ObservedRustDeskState, RUSTDESK_TOML_MAX_BYTES, RustDeskConfigSource,
};
use windows_sys::Win32::Foundation::{ERROR_ACCESS_DENIED, ERROR_NO_MORE_FILES, GENERIC_READ, GetLastError, HANDLE};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_TYPE_DISK, GetFileSizeEx, GetFileType, GetFinalPathNameByHandleW, ReadFile,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS,
};
use windows_sys::Win32::System::SystemInformation::GetWindowsDirectoryW;

use super::acl::{
    CustodyError, handle_is_delete_pending, handle_is_directory, handle_is_reparse_point, open_no_follow,
};
use super::handle::OwnedHandle;
use super::registry::{RegReadError, enum_hklm_subkeys, read_hklm_string};
use super::rustdesk_ask::IdOfRustDesk;
use crate::os::inventory_net_accounts_parse::is_user_profile_sid;
use crate::os::inventory_software_services_parse::expand_and_validate_profile_dir;
use crate::os::remote_access_parse::{
    MAX_RUSTDESK_USER_PROFILES, RUSTDESK_CONFIG_DIR_SEGMENTS, RUSTDESK_CONFIG_FILE_NAME, RustDeskFileRead,
    collect_rustdesk_from_candidates, interpret_rustdesk_file, normalize_os_running_processes,
};
use crate::os::rustdesk_service::with_service;

pub(super) const PROFILE_LIST_SUBKEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion\ProfileList";

/// Hard upper bound on Win32 Toolhelp process entries iterated per snapshot to prevent pathological loops.
const MAX_TOOLHELP_PROCESS_ENTRIES: usize = 65_536;

/// Collects bounded, deduplicated, sorted running-process executable basenames on Windows via the Win32
/// Toolhelp API (`CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)`, `Process32FirstW`, `Process32NextW`,
/// RAII `OwnedHandle` -> `CloseHandle`; `PR-188`, `TM-34`, `IN-12`).
///
/// Records strictly executable basenames from `PROCESSENTRY32W.szExeFile` — never process command lines
/// or full paths.
#[must_use]
pub fn collect_windows_running_processes() -> ObservedProcesses {
    // SAFETY: `TH32CS_SNAPPROCESS` with process ID `0` snapshots all processes in the system and returns
    // a fresh kernel handle (or `INVALID_HANDLE_VALUE` on failure), immediately owned by `OwnedHandle`.
    let raw_snapshot = unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) };
    let Some(snapshot) = OwnedHandle::new(raw_snapshot) else {
        // SAFETY: thread-local error code immediately after failed Win32 call.
        let code = unsafe { GetLastError() };
        let status =
            if code == ERROR_ACCESS_DENIED { ObservationStatus::AccessDenied } else { ObservationStatus::Unavailable };
        return normalize_os_running_processes(status, std::iter::empty::<&str>());
    };

    let Ok(entry_size) = u32::try_from(size_of::<PROCESSENTRY32W>()) else {
        return normalize_os_running_processes(ObservationStatus::Unavailable, std::iter::empty::<&str>());
    };
    let mut entry = PROCESSENTRY32W { dwSize: entry_size, ..Default::default() };

    // SAFETY: `snapshot` is a valid Toolhelp snapshot handle and `entry.dwSize` matches `size_of::<PROCESSENTRY32W>()`.
    if unsafe { Process32FirstW(snapshot.raw(), &mut entry) } == 0 {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        let status = match code {
            ERROR_NO_MORE_FILES => ObservationStatus::Ok,
            ERROR_ACCESS_DENIED => ObservationStatus::AccessDenied,
            _ => ObservationStatus::Unavailable,
        };
        return normalize_os_running_processes(status, std::iter::empty::<&str>());
    }

    let mut raw_names: Vec<String> = Vec::new();
    let mut status = ObservationStatus::Ok;
    let mut visited = 0usize;

    loop {
        let nul_pos = entry.szExeFile.iter().position(|&u| u == 0).unwrap_or(entry.szExeFile.len());
        if nul_pos > 0 {
            raw_names.push(String::from_utf16_lossy(&entry.szExeFile[..nul_pos]));
        }
        visited += 1;
        if visited >= MAX_TOOLHELP_PROCESS_ENTRIES {
            status = ObservationStatus::Partial;
            break;
        }
        entry.dwSize = entry_size;
        // SAFETY: `snapshot` is valid and `entry` is initialized with `dwSize`.
        if unsafe { Process32NextW(snapshot.raw(), &mut entry) } == 0 {
            // SAFETY: thread-local error code.
            let code = unsafe { GetLastError() };
            if code != ERROR_NO_MORE_FILES {
                status = ObservationStatus::Partial;
            }
            break;
        }
    }

    normalize_os_running_processes(status, raw_names)
}

/// Reads the Windows directory (e.g. `C:\Windows`) via `GetWindowsDirectoryW`, never trusting mutable
/// process environment variables (`PR-138`, `TM-39`).
pub(super) fn windows_directory() -> Option<PathBuf> {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` holds `buf.len()` UTF-16 code units.
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(260)) } as usize;
    if len == 0 {
        return None;
    }
    if len < buf.len() {
        return Some(PathBuf::from(String::from_utf16_lossy(&buf[..len])));
    }
    if len > 4_096 {
        return None;
    }
    let mut wide = vec![0u16; len.saturating_add(1)];
    // SAFETY: `wide` has capacity `len + 1`.
    let len2 = unsafe { GetWindowsDirectoryW(wide.as_mut_ptr(), u32::try_from(wide.len()).unwrap_or(0)) } as usize;
    if len2 == 0 || len2 >= wide.len() {
        return None;
    }
    Some(PathBuf::from(String::from_utf16_lossy(&wide[..len2])))
}

fn get_final_path_name(handle: HANDLE) -> Option<String> {
    let mut buf = vec![0u16; 512];
    // SAFETY: `handle` is an open Win32 file/directory handle; 0 == FILE_NAME_NORMALIZED | VOLUME_NAME_DOS.
    let len =
        unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(512), 0) };
    if len == 0 {
        return None;
    }
    let final_len = if (len as usize) >= buf.len() {
        let needed = (len as usize).saturating_add(1);
        if needed > 8_192 {
            return None;
        }
        buf.resize(needed, 0);
        // SAFETY: `buf` now has capacity `needed`.
        let len2 =
            unsafe { GetFinalPathNameByHandleW(handle, buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(0), 0) };
        if len2 == 0 || (len2 as usize) >= buf.len() {
            return None;
        }
        len2 as usize
    } else {
        len as usize
    };
    Some(String::from_utf16_lossy(&buf[..final_len]))
}

fn map_open_err(err: CustodyError) -> RustDeskFileRead {
    match err {
        CustodyError::NotFound => RustDeskFileRead::NotFound,
        CustodyError::ReparsePoint
        | CustodyError::PermissionDenied
        | CustodyError::InvalidPath
        | CustodyError::DeletePending
        | CustodyError::SharingViolation
        | CustodyError::InvalidAcl(_)
        | CustodyError::WritableNonAdminAncestor
        | CustodyError::Win32(_) => RustDeskFileRead::Unreadable,
    }
}

/// Safely reads `<profile_root>\AppData\Roaming\RustDesk\config\RustDesk2.toml` without following any
/// symlink, junction, or NTFS reparse point, verifying `FILE_TYPE_DISK`, final path identity against
/// TOCTOU swaps, and a strict `64 KiB` (`RUSTDESK_TOML_MAX_BYTES`) byte cap (`PR-190.5`, `TM-39`).
#[must_use]
pub(crate) fn read_windows_rustdesk_config(profile_root: &Path) -> RustDeskFileRead {
    let mut current = PathBuf::new();
    let mut saw_prefix = false;
    let mut saw_root = false;
    let mut last_dir_handle: Option<OwnedHandle> = None;

    // 1. Walk every component of `profile_root` without following reparse points.
    for comp in profile_root.components() {
        match comp {
            Component::Prefix(prefix) => {
                let s = prefix.as_os_str().to_string_lossy();
                let b = s.as_bytes();
                if b.len() != 2 || !b[0].is_ascii_alphabetic() || b[1] != b':' {
                    return RustDeskFileRead::Unreadable;
                }
                saw_prefix = true;
                current.push(comp.as_os_str());
            }
            Component::RootDir => {
                saw_root = true;
                current.push(comp.as_os_str());
                let h = match open_no_follow(&current, 0) {
                    Ok(h) => h,
                    Err(err) => return map_open_err(err),
                };
                if handle_is_reparse_point(h.raw()).unwrap_or(true) || !handle_is_directory(h.raw()).unwrap_or(false) {
                    return RustDeskFileRead::Unreadable;
                }
                last_dir_handle = Some(h);
            }
            Component::Normal(part) => {
                if !saw_prefix || !saw_root {
                    return RustDeskFileRead::Unreadable;
                }
                current.push(part);
                let h = match open_no_follow(&current, 0) {
                    Ok(h) => h,
                    Err(err) => return map_open_err(err),
                };
                if handle_is_reparse_point(h.raw()).unwrap_or(true)
                    || !handle_is_directory(h.raw()).unwrap_or(false)
                    || handle_is_delete_pending(h.raw()).unwrap_or(true)
                {
                    return RustDeskFileRead::Unreadable;
                }
                last_dir_handle = Some(h);
            }
            Component::CurDir | Component::ParentDir => return RustDeskFileRead::Unreadable,
        }
    }

    // 2. Walk `AppData\Roaming\RustDesk\config` without following reparse points.
    for seg in RUSTDESK_CONFIG_DIR_SEGMENTS {
        current.push(seg);
        let h = match open_no_follow(&current, 0) {
            Ok(h) => h,
            Err(err) => return map_open_err(err),
        };
        if handle_is_reparse_point(h.raw()).unwrap_or(true)
            || !handle_is_directory(h.raw()).unwrap_or(false)
            || handle_is_delete_pending(h.raw()).unwrap_or(true)
        {
            return RustDeskFileRead::Unreadable;
        }
        last_dir_handle = Some(h);
    }

    let Some(dir_handle) = last_dir_handle else {
        return RustDeskFileRead::Unreadable;
    };
    let Some(final_dir) = get_final_path_name(dir_handle.raw()) else {
        return RustDeskFileRead::Unreadable;
    };

    // 3. Open `RustDesk2.toml` with `FILE_FLAG_OPEN_REPARSE_POINT` and verify handle identity and type.
    let file_path = current.join(RUSTDESK_CONFIG_FILE_NAME);
    let file_handle = match open_no_follow(&file_path, GENERIC_READ) {
        Ok(h) => h,
        Err(err) => return map_open_err(err),
    };

    // SAFETY: `file_handle` is a valid opened Win32 handle.
    if unsafe { GetFileType(file_handle.raw()) } != FILE_TYPE_DISK {
        return RustDeskFileRead::Unreadable;
    }
    if handle_is_reparse_point(file_handle.raw()).unwrap_or(true)
        || handle_is_directory(file_handle.raw()).unwrap_or(true)
        || handle_is_delete_pending(file_handle.raw()).unwrap_or(true)
    {
        return RustDeskFileRead::Unreadable;
    }
    let Some(final_file) = get_final_path_name(file_handle.raw()) else {
        return RustDeskFileRead::Unreadable;
    };
    let expected_file = format!("{}\\{RUSTDESK_CONFIG_FILE_NAME}", final_dir.trim_end_matches('\\'));
    if !final_file.eq_ignore_ascii_case(&expected_file) {
        return RustDeskFileRead::Unreadable;
    }

    // 4. Enforce `64 KiB` (`RUSTDESK_TOML_MAX_BYTES`) cap via both `GetFileSizeEx` and bounded `ReadFile`.
    let mut raw_size: i64 = 0;
    // SAFETY: `file_handle` is a valid disk file handle; `raw_size` receives the 64-bit byte length.
    if unsafe { GetFileSizeEx(file_handle.raw(), &mut raw_size) } == 0 || raw_size < 0 {
        return RustDeskFileRead::Unreadable;
    }
    if u64::try_from(raw_size).is_ok_and(|n| n > RUSTDESK_TOML_MAX_BYTES as u64) {
        return RustDeskFileRead::TooLarge;
    }

    let cap = RUSTDESK_TOML_MAX_BYTES.saturating_add(1);
    let mut out = Vec::with_capacity(usize::try_from(raw_size).unwrap_or(0).min(RUSTDESK_TOML_MAX_BYTES));
    let mut buf = [0u8; 8192];
    loop {
        let mut got: u32 = 0;
        // SAFETY: `file_handle` is open for `GENERIC_READ` and `buf` is valid writable memory.
        let ok = unsafe {
            ReadFile(
                file_handle.raw(),
                buf.as_mut_ptr(),
                u32::try_from(buf.len()).unwrap_or(0),
                &mut got,
                ptr::null_mut(),
            )
        };
        if ok == 0 {
            return RustDeskFileRead::Unreadable;
        }
        if got == 0 {
            break;
        }
        let next_len = out.len().saturating_add(got as usize);
        if next_len > RUSTDESK_TOML_MAX_BYTES {
            return RustDeskFileRead::TooLarge;
        }
        out.extend_from_slice(&buf[..got as usize]);
        if out.len() >= cap {
            return RustDeskFileRead::TooLarge;
        }
    }

    RustDeskFileRead::Bytes(out)
}

/// Discovers and reads all standard Windows `RustDesk2.toml` locations (`LocalService`, `SYSTEM` profile,
/// and interactive user profiles enumerated from `HKLM\...\ProfileList`) and merges them deterministically
/// via `ownrmm_proto::remote_access::merge_rustdesk_observations` (`PR-190`, `docs/spec/remote-access-catalog.md` §4,
/// reused directly by `P4.1a`), and says what the service `RustDesk` does, which version it runs and which ID it has (`PR-311`,
/// `PR-312`).
#[must_use]
pub(super) fn collect_windows_rustdesk_state(
    ids: &IdOfRustDesk,
    now_awake_ms: u64,
    now_wall_ms: u64,
) -> ObservedRustDeskState {
    let mut candidates: Vec<(RustDeskConfigSource, PathBuf)> = Vec::new();
    let mut extra_observations: Vec<ObservedRustDeskState> = Vec::new();
    let mut seen_paths_lower: BTreeSet<String> = BTreeSet::new();

    if let Some(win_dir) = windows_directory() {
        let local_service_root = win_dir.join("ServiceProfiles").join("LocalService");
        seen_paths_lower.insert(local_service_root.to_string_lossy().to_ascii_lowercase());
        candidates.push((RustDeskConfigSource::LocalService, local_service_root));

        let system_profile_root = win_dir.join("System32").join("config").join("systemprofile");
        seen_paths_lower.insert(system_profile_root.to_string_lossy().to_ascii_lowercase());
        candidates.push((RustDeskConfigSource::SystemProfile, system_profile_root));
    } else {
        extra_observations.push(interpret_rustdesk_file(RustDeskConfigSource::Unknown, RustDeskFileRead::Unavailable));
    }

    match enum_hklm_subkeys(PROFILE_LIST_SUBKEY, MAX_RUSTDESK_USER_PROFILES) {
        Ok(Some(profile_sids)) => {
            for sid in profile_sids {
                if !is_user_profile_sid(&sid) {
                    continue;
                }
                let profile_key = format!("{PROFILE_LIST_SUBKEY}\\{sid}");
                let raw_path = match read_hklm_string(&profile_key, "ProfileImagePath") {
                    Ok(Some(p)) => p,
                    Ok(None) => continue,
                    Err(RegReadError::AccessDenied) => {
                        extra_observations.push(interpret_rustdesk_file(
                            RustDeskConfigSource::UserProfile,
                            RustDeskFileRead::Unreadable,
                        ));
                        continue;
                    }
                    Err(_) => {
                        extra_observations.push(ObservedRustDeskState::unavailable());
                        continue;
                    }
                };
                let Some(expanded_dir) = expand_and_validate_profile_dir(&raw_path, |name| env::var(name).ok()) else {
                    extra_observations
                        .push(interpret_rustdesk_file(RustDeskConfigSource::UserProfile, RustDeskFileRead::Unreadable));
                    continue;
                };
                let key_lower = expanded_dir.to_ascii_lowercase();
                if seen_paths_lower.insert(key_lower) {
                    candidates.push((RustDeskConfigSource::UserProfile, PathBuf::from(expanded_dir)));
                }
            }
        }
        Ok(None) => {}
        Err(RegReadError::AccessDenied) => {
            extra_observations
                .push(interpret_rustdesk_file(RustDeskConfigSource::UserProfile, RustDeskFileRead::Unreadable));
        }
        Err(_) => {
            extra_observations.push(ObservedRustDeskState::unavailable());
        }
    }

    let files = collect_rustdesk_from_candidates(&candidates, &extra_observations, read_windows_rustdesk_config);
    let service = super::rustdesk::look();
    let id = ids.say(&service, now_awake_ms, now_wall_ms);
    with_service(files, &service, id)
}
