//! Native Windows `readiness` inventory collector (`P1.6e`, `IN-1`, `IN-3` to `IN-8`, `IN-11`, `IN-12`).
//!
//! Collects three independent readiness evaluations using native Win32, Registry (`KEY_WOW64_64KEY`),
//! `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`, UEFI firmware variable `db` (under a thread-scoped
//! impersonation token, never mutating the process token), and bounded dedicated-thread WMI — zero
//! PowerShell processes spawned and zero secrets selected (`IN-12`).

#![expect(
    unsafe_code,
    reason = "Win32 storage IOCTL, thread-token privilege, CPU feature, and UEFI variable calls live exclusively under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{self, size_of};
use std::ptr;

use ownrmm_proto::inventory::{FirmwareInfo, FirmwareKind, HardwareInventory, Observed, ReadinessInventory, TriState};
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ENVVAR_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_MORE_DATA, ERROR_NOT_ALL_ASSIGNED,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, GetLastError, HANDLE, LUID,
};
use windows_sys::Win32::Security::{
    AdjustTokenPrivileges, ImpersonateSelf, LUID_AND_ATTRIBUTES, LookupPrivilegeValueW, RevertToSelf,
    SE_PRIVILEGE_ENABLED, SecurityImpersonation, TOKEN_ADJUST_PRIVILEGES, TOKEN_PRIVILEGES, TOKEN_QUERY,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_READ, FILE_SHARE_WRITE, GetDiskFreeSpaceExW, OPEN_EXISTING,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::SystemInformation::{
    GetNativeSystemInfo, GetWindowsDirectoryW, PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64, SYSTEM_INFO,
};
use windows_sys::Win32::System::Threading::{
    GetCurrentThread, IsProcessorFeaturePresent, OpenThreadToken, PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE,
};
use windows_sys::Win32::System::WindowsProgramming::GetFirmwareEnvironmentVariableW;

use super::handle::{OwnedHandle, to_wide_null};
use super::inventory::{
    collect_cpu_info, collect_firmware_info, collect_memory_info, collect_tpm_info, read_smbios_data,
};
use super::registry::{
    RegReadError, open_hklm_readonly, read_hklm_string, read_hklm_u32, read_hklm_u64, read_key_string, read_key_u32,
};
use super::wmi::{self, DEFAULT_WMI_TIMEOUT, WmiError};
use crate::os::inventory_parse::{sanitize_opt_text, sanitize_text};
use crate::os::inventory_readiness_parse::{
    EsuQueryOutcome, MAX_UEFI_DB_BYTES, RawEsuLicenseRow, SecureBootServicingProbe, SystemStorageProbe,
    UefiDbParseError, UefiDbProbeOutcome, Windows11HardwareInputs, WindowsOsIdentity, WindowsOsKind,
    classify_windows_os, esu_licensing_wql, evaluate_esu_readiness, evaluate_secure_boot_2023_readiness,
    evaluate_windows_11_readiness, parse_uefi_db_has_windows_ca_2023,
};

/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (`CTL_CODE('V', 0, METHOD_BUFFERED, FILE_ANY_ACCESS)`).
const IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS: u32 = 0x0056_0000;

/// Maximum disk extents read from `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (caps memory).
const MAX_VOLUME_DISK_EXTENTS: usize = 64;

/// UEFI `EFI_IMAGE_SECURITY_DATABASE_GUID` namespace for `db` / `dbx` (`UEFI Spec §32.6`).
const EFI_IMAGE_SECURITY_DATABASE_GUID: &str = "{d719b2cb-3d3a-4596-a3bc-dad00e67656f}";

/// Initial buffer size for reading UEFI variable `db` (`16 KiB`), grown up to [`MAX_UEFI_DB_BYTES`].
const INITIAL_UEFI_DB_BUF_BYTES: usize = 16 * 1024;

#[repr(C)]
#[derive(Clone, Copy)]
struct DiskExtent {
    disk_number: u32,
    _pad: u32,
    starting_offset: i64,
    extent_length: i64,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct VolumeDiskExtentsHeader {
    number_of_disk_extents: u32,
    _pad: u32,
}

/// Thread-scoped RAII guard that impersonates the process token on the current thread ONLY, enables
/// `SeSystemEnvironmentPrivilege` on that thread token, and calls `RevertToSelf()` deterministically on drop.
///
/// Never modifies the process token, preventing privilege races or inheritance by child script processes.
struct ThreadSystemEnvPrivilege {
    impersonating: bool,
    enabled: bool,
}

impl ThreadSystemEnvPrivilege {
    fn try_enable() -> Self {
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
            return guard;
        }
        let Some(token) = OwnedHandle::new(raw_token) else {
            return guard;
        };

        let Ok(priv_name) = to_wide_null("SeSystemEnvironmentPrivilege") else {
            return guard;
        };
        let mut luid = LUID { LowPart: 0, HighPart: 0 };
        // SAFETY: `priv_name` is NUL-terminated UTF-16; `luid` is a valid output struct.
        if unsafe { LookupPrivilegeValueW(ptr::null(), priv_name.as_ptr(), &mut luid) } == 0 {
            return guard;
        }

        let tp = TOKEN_PRIVILEGES {
            PrivilegeCount: 1,
            Privileges: [LUID_AND_ATTRIBUTES { Luid: luid, Attributes: SE_PRIVILEGE_ENABLED }],
        };
        // SAFETY: `token` is a valid thread token opened with `TOKEN_ADJUST_PRIVILEGES`.
        let adjusted = unsafe { AdjustTokenPrivileges(token.raw(), 0, &tp, 0, ptr::null_mut(), ptr::null_mut()) };
        if adjusted != 0 {
            // SAFETY: `AdjustTokenPrivileges` returns non-zero even on `ERROR_NOT_ALL_ASSIGNED`; check `GetLastError`.
            let err = unsafe { GetLastError() };
            if err == ERROR_SUCCESS && err != ERROR_NOT_ALL_ASSIGNED {
                guard.enabled = true;
            }
        }
        guard
    }
}

impl Drop for ThreadSystemEnvPrivilege {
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

/// Collects the native Windows `readiness` section (`P1.6e`, `IN-11`).
///
/// When `cached_hw` is provided (e.g. during `collect-inventory --section all`), reuses already-collected
/// TPM, firmware, CPU, memory, model, and disk sizes to avoid redundant SMBIOS/WMI queries.
#[must_use]
pub fn collect_readiness_inventory(cached_hw: Option<&HardwareInventory>) -> ReadinessInventory {
    let os_identity = read_windows_os_identity();
    let os_kind = classify_windows_os(&os_identity);

    let firmware: Observed<FirmwareInfo> = cached_hw.map(|h| h.firmware.clone()).unwrap_or_else(collect_firmware_info);

    let windows_11 = match os_kind {
        WindowsOsKind::Windows11Client | WindowsOsKind::WindowsServer => {
            // Non-applicable: avoid unnecessary TPM/SMBIOS/storage WMI queries.
            let dummy = Windows11HardwareInputs {
                os_kind,
                tpm: Observed::not_applicable(None),
                firmware: firmware.clone(),
                cpu: Observed::not_applicable(None),
                cpu_is_64_bit: None,
                intel_platform_id: None,
                arm_v81_atomics_api: None,
                arm_cp_4030: None,
                system_model: None,
                memory: Observed::not_applicable(None),
                storage: SystemStorageProbe::Unavailable { detail: String::new() },
            };
            evaluate_windows_11_readiness(&dummy)
        }
        WindowsOsKind::Windows10Client | WindowsOsKind::Windows10Ltsc | WindowsOsKind::WindowsClientUnknownBuild => {
            let smbios = if cached_hw.is_none() { read_smbios_data() } else { None };
            let tpm = cached_hw.map(|h| h.tpm.clone()).unwrap_or_else(collect_tpm_info);
            let mut cpu = cached_hw.map(|h| h.cpu.clone()).unwrap_or_else(|| collect_cpu_info(smbios.as_ref()));
            let memory = cached_hw.map(|h| h.memory.clone()).unwrap_or_else(|| collect_memory_info(smbios.as_ref()));
            let system_model = cached_hw
                .and_then(|h| h.model.value.clone())
                .or_else(|| smbios.as_ref().and_then(|s| s.model.clone()))
                .or_else(|| {
                    read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName")
                        .ok()
                        .flatten()
                        .and_then(|s| sanitize_opt_text(Some(&s), 128))
                });

            // Fill in CPU family/model/stepping from `GetNativeSystemInfo` if `CentralProcessor\0\Identifier`
            // omitted them, and verify native 64-bit architecture (`IN-11`).
            let (is_64_bit, sys_family, sys_model, sys_stepping) = read_native_cpu_ids();
            if let Some(cpu_val) = cpu.value.as_mut() {
                if cpu_val.family.is_none() {
                    cpu_val.family = sys_family;
                }
                if cpu_val.model_id.is_none() {
                    cpu_val.model_id = sys_model;
                }
                if cpu_val.stepping.is_none() {
                    cpu_val.stepping = sys_stepping;
                }
            }

            let intel_platform_id =
                read_hklm_u32(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "Platform Specific Field 1")
                    .ok()
                    .flatten();
            let arm_cp_4030 =
                read_hklm_u64(r"HARDWARE\DESCRIPTION\System\CentralProcessor\0", "CP 4030").ok().flatten();
            // SAFETY: `IsProcessorFeaturePresent` is a pure read-only kernel query.
            let arm_v81_atomics_api =
                Some(unsafe { IsProcessorFeaturePresent(PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE) } != 0);

            let storage = probe_system_storage(cached_hw);
            let inputs = Windows11HardwareInputs {
                os_kind,
                tpm,
                firmware: firmware.clone(),
                cpu,
                cpu_is_64_bit: Some(is_64_bit),
                intel_platform_id,
                arm_v81_atomics_api,
                arm_cp_4030,
                system_model,
                memory,
                storage,
            };
            evaluate_windows_11_readiness(&inputs)
        }
    };

    let esu = collect_esu_readiness(os_kind);
    let secure_boot_2023 = collect_secure_boot_2023_readiness(&firmware);

    ReadinessInventory { windows_11, esu, secure_boot_2023 }
}

// ---------------------------------------------------------------------------------------------------------
// OS identity & CPU helper probes
// ---------------------------------------------------------------------------------------------------------

fn read_windows_os_identity() -> WindowsOsIdentity {
    const CV_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let product_type =
        read_hklm_string(r"SYSTEM\CurrentControlSet\Control\ProductOptions", "ProductType").ok().flatten();
    let installation_type = read_hklm_string(CV_KEY, "InstallationType").ok().flatten();
    let product_name = read_hklm_string(CV_KEY, "ProductName").ok().flatten();
    let edition_id = read_hklm_string(CV_KEY, "EditionID").ok().flatten();
    let build_number = read_hklm_string(CV_KEY, "CurrentBuildNumber")
        .ok()
        .flatten()
        .or_else(|| read_hklm_string(CV_KEY, "CurrentBuild").ok().flatten())
        .and_then(|s| s.trim().parse::<u32>().ok());

    WindowsOsIdentity { product_type, installation_type, product_name, edition_id, build_number }
}

fn read_native_cpu_ids() -> (bool, Option<u32>, Option<u32>, Option<u32>) {
    // SAFETY: zero-initialized `SYSTEM_INFO` populated by `GetNativeSystemInfo`.
    let mut info: SYSTEM_INFO = unsafe { mem::zeroed() };
    unsafe {
        GetNativeSystemInfo(&mut info);
    }
    // SAFETY: reading union member `wProcessorArchitecture`.
    let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    let is_64_bit = matches!(arch, PROCESSOR_ARCHITECTURE_AMD64 | PROCESSOR_ARCHITECTURE_ARM64);
    let family = if info.wProcessorLevel > 0 { Some(u32::from(info.wProcessorLevel)) } else { None };
    let model =
        if info.wProcessorRevision != 0 { Some(u32::from((info.wProcessorRevision >> 8) & 0xFF)) } else { None };
    let stepping = if info.wProcessorRevision != 0 { Some(u32::from(info.wProcessorRevision & 0xFF)) } else { None };
    (is_64_bit, family, model, stepping)
}

// ---------------------------------------------------------------------------------------------------------
// System drive physical disk / volume storage probe
// ---------------------------------------------------------------------------------------------------------

/// Reads the Windows system drive letter (e.g. `"C:"`) from `GetWindowsDirectoryW` (never mutable env).
fn read_system_drive_prefix() -> Option<String> {
    let mut buf = [0u16; 260];
    // SAFETY: `buf` is a 260-element UTF-16 output buffer.
    let len = unsafe { GetWindowsDirectoryW(buf.as_mut_ptr(), u32::try_from(buf.len()).unwrap_or(260)) } as usize;
    if len < 2 || len > buf.len() {
        return None;
    }
    let dir = String::from_utf16_lossy(&buf[..len]);
    let mut chars = dir.chars();
    let letter = chars.next()?;
    let colon = chars.next()?;
    if letter.is_ascii_alphabetic() && colon == ':' { Some(format!("{}:", letter.to_ascii_uppercase())) } else { None }
}

fn read_volume_total_kib(drive_prefix: &str) -> Option<u64> {
    let root = format!(r"{drive_prefix}\");
    let wide = to_wide_null(&root).ok()?;
    let mut free_avail: u64 = 0;
    let mut total_bytes: u64 = 0;
    let mut total_free: u64 = 0;
    // SAFETY: `wide` is NUL-terminated UTF-16; output pointers are valid.
    let ok = unsafe { GetDiskFreeSpaceExW(wide.as_ptr(), &mut free_avail, &mut total_bytes, &mut total_free) };
    if ok != 0 && total_bytes > 0 { Some(total_bytes / 1024) } else { None }
}

/// Resolves the unique sorted physical disk numbers hosting `drive_prefix` (e.g. `"C:"`) via
/// `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS` (resizing on `ERROR_MORE_DATA` up to [`MAX_VOLUME_DISK_EXTENTS`]).
fn query_volume_disk_numbers(drive_prefix: &str) -> Result<Vec<u32>, String> {
    let device_path = format!(r"\\.\{drive_prefix}");
    let wide = to_wide_null(&device_path).map_err(|_| "invalid system drive device path".to_owned())?;
    // SAFETY: `dwDesiredAccess = 0` requests device metadata queries without raw read/write access.
    let raw_handle = unsafe {
        CreateFileW(
            wide.as_ptr(),
            0,
            FILE_SHARE_READ | FILE_SHARE_WRITE,
            ptr::null(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    let Some(handle) = OwnedHandle::new(raw_handle) else {
        // SAFETY: thread-local Win32 error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_ACCESS_DENIED {
            return Err("access denied opening system volume".to_owned());
        }
        return Err(format!("CreateFileW({device_path}) failed (Win32 error {code})"));
    };

    let mut capacity_extents: usize = 4;
    loop {
        let byte_len = size_of::<VolumeDiskExtentsHeader>() + capacity_extents * size_of::<DiskExtent>();
        let word_len = byte_len.div_ceil(size_of::<u64>());
        let mut backing = vec![0u64; word_len];
        let out_bytes = u32::try_from(word_len * size_of::<u64>()).unwrap_or(u32::MAX);
        let mut returned: u32 = 0;

        // SAFETY: `handle` is an owned volume handle; `backing` is 8-byte aligned and `out_bytes` long.
        let ok = unsafe {
            DeviceIoControl(
                handle.raw(),
                IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS,
                ptr::null(),
                0,
                backing.as_mut_ptr().cast::<c_void>(),
                out_bytes,
                &mut returned,
                ptr::null_mut(),
            )
        };
        if ok != 0 {
            let valid_bytes = (returned as usize).min(word_len * size_of::<u64>());
            if valid_bytes < size_of::<VolumeDiskExtentsHeader>() {
                return Err("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS returned truncated header".to_owned());
            }
            let base = backing.as_ptr().cast::<u8>();
            // SAFETY: `valid_bytes >= size_of::<VolumeDiskExtentsHeader>()` and `backing` is 8-byte aligned.
            let header = unsafe { *base.cast::<VolumeDiskExtentsHeader>() };
            let count = (header.number_of_disk_extents as usize).min(MAX_VOLUME_DISK_EXTENTS);
            let mut disks = Vec::with_capacity(count);
            for i in 0..count {
                let off = size_of::<VolumeDiskExtentsHeader>() + i * size_of::<DiskExtent>();
                if off + size_of::<DiskExtent>() > valid_bytes {
                    break;
                }
                // SAFETY: bounds checked and 8-byte aligned.
                let ext = unsafe { *base.add(off).cast::<DiskExtent>() };
                disks.push(ext.disk_number);
            }
            disks.sort_unstable();
            disks.dedup();
            return Ok(disks);
        }

        // SAFETY: thread-local Win32 error code.
        let code = unsafe { GetLastError() };
        if code == ERROR_MORE_DATA && capacity_extents < MAX_VOLUME_DISK_EXTENTS {
            let base = backing.as_ptr().cast::<u8>();
            // SAFETY: `backing` is at least `size_of::<VolumeDiskExtentsHeader>()`.
            let header = unsafe { *base.cast::<VolumeDiskExtentsHeader>() };
            let needed = (header.number_of_disk_extents as usize).clamp(capacity_extents + 1, MAX_VOLUME_DISK_EXTENTS);
            if needed == capacity_extents {
                return Err("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS exceeded extent cap".to_owned());
            }
            capacity_extents = needed;
            continue;
        }
        if code == ERROR_ACCESS_DENIED {
            return Err("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS access denied".to_owned());
        }
        return Err(format!("IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS failed (Win32 error {code})"));
    }
}

fn probe_system_storage(cached_hw: Option<&HardwareInventory>) -> SystemStorageProbe {
    let Some(drive_prefix) = read_system_drive_prefix() else {
        return SystemStorageProbe::Unavailable { detail: "could not determine Windows system drive".to_owned() };
    };

    match query_volume_disk_numbers(&drive_prefix) {
        Ok(disk_numbers) if !disk_numbers.is_empty() => {
            let mut known_sizes: BTreeMap<u32, u64> = BTreeMap::new();
            if let Some(disks) = cached_hw.and_then(|h| h.disks.value.as_ref()) {
                for d in disks {
                    if d.size_kib > 0 {
                        known_sizes.insert(d.disk_index, d.size_kib);
                    }
                }
            }

            // Prefer `MSFT_PhysicalDisk.Size` (exact capacity in bytes, matching `hardware.disks` and
            // avoiding `Win32_DiskDrive`'s CHS-rounded truncation that underreports 64/80 GiB disks by ~2 MiB).
            let missing_any = disk_numbers.iter().any(|n| !known_sizes.contains_key(n));
            if missing_any
                && let Ok(rows) = wmi::query_rows(
                    r"root\Microsoft\Windows\Storage",
                    "SELECT DeviceId, Size FROM MSFT_PhysicalDisk",
                    &["DeviceId", "Size"],
                    64,
                    DEFAULT_WMI_TIMEOUT,
                )
            {
                for row in rows {
                    if let (Some(id_str), Some(bytes)) = (row.get_str("DeviceId"), row.get_u64("Size"))
                        && let Ok(idx) = id_str.trim().parse::<u32>()
                        && bytes > 0
                    {
                        known_sizes.entry(idx).or_insert(bytes / 1024);
                    }
                }
            }

            let still_missing = disk_numbers.iter().any(|n| !known_sizes.contains_key(n));
            if still_missing
                && let Ok(rows) = wmi::query_rows(
                    r"root\cimv2",
                    "SELECT Index, Size FROM Win32_DiskDrive",
                    &["Index", "Size"],
                    64,
                    DEFAULT_WMI_TIMEOUT,
                )
            {
                for row in rows {
                    if let (Some(idx), Some(bytes)) = (row.get_u32("Index"), row.get_u64("Size"))
                        && bytes > 0
                    {
                        known_sizes.entry(idx).or_insert(bytes / 1024);
                    }
                }
            }

            let mut resolved: BTreeMap<u32, u64> = BTreeMap::new();
            let mut all_resolved = true;
            for n in &disk_numbers {
                if let Some(&kib) = known_sizes.get(n) {
                    resolved.insert(*n, kib);
                } else {
                    all_resolved = false;
                }
            }

            if all_resolved && !resolved.is_empty() {
                return SystemStorageProbe::PhysicalDisks { disk_sizes_kib: resolved };
            }

            if let Some(vol_kib) = read_volume_total_kib(&drive_prefix) {
                return SystemStorageProbe::VolumeFallback {
                    volume_total_kib: vol_kib,
                    extent_error: "backing physical disk size not found in Win32_DiskDrive".to_owned(),
                };
            }
            SystemStorageProbe::Unavailable {
                detail: "backing physical disk size and system volume size unavailable".to_owned(),
            }
        }
        Ok(_) => match read_volume_total_kib(&drive_prefix) {
            Some(vol_kib) => SystemStorageProbe::VolumeFallback {
                volume_total_kib: vol_kib,
                extent_error: "system volume reported zero disk extents".to_owned(),
            },
            None => SystemStorageProbe::Unavailable {
                detail: "system volume reported zero extents and GetDiskFreeSpaceExW failed".to_owned(),
            },
        },
        Err(err) => match read_volume_total_kib(&drive_prefix) {
            Some(vol_kib) => SystemStorageProbe::VolumeFallback { volume_total_kib: vol_kib, extent_error: err },
            None => SystemStorageProbe::Unavailable { detail: err },
        },
    }
}

// ---------------------------------------------------------------------------------------------------------
// Windows 10 ESU WMI collector (never selects PartialProductKey or any secret, IN-12)
// ---------------------------------------------------------------------------------------------------------

fn collect_esu_readiness(os_kind: WindowsOsKind) -> ownrmm_proto::inventory::EsuReadiness {
    if matches!(os_kind, WindowsOsKind::Windows11Client | WindowsOsKind::WindowsServer | WindowsOsKind::Windows10Ltsc) {
        return evaluate_esu_readiness(os_kind, &EsuQueryOutcome::Rows(Vec::new()));
    }

    let wql = esu_licensing_wql();
    let outcome = match wmi::query_rows(
        r"root\cimv2",
        &wql,
        &["ID", "Name", "Description", "LicenseStatus", "LicenseStatusReason", "ProductKeyChannel"],
        16,
        DEFAULT_WMI_TIMEOUT,
    ) {
        Ok(rows) => {
            let mapped: Vec<RawEsuLicenseRow> = rows
                .into_iter()
                .filter_map(|r| {
                    let id = r.get_str("ID")?.to_owned();
                    Some(RawEsuLicenseRow {
                        id,
                        license_status: r.get_u32("LicenseStatus"),
                        license_status_reason: r.get_u32("LicenseStatusReason"),
                        product_key_channel: r.get_str("ProductKeyChannel").map(str::to_owned),
                    })
                })
                .collect();
            EsuQueryOutcome::Rows(mapped)
        }
        Err(WmiError::AccessDenied) => {
            EsuQueryOutcome::AccessDenied(WmiError::AccessDenied.detail("SoftwareLicensingProduct ESU"))
        }
        Err(other) => EsuQueryOutcome::Unavailable(other.detail("SoftwareLicensingProduct ESU")),
    };

    evaluate_esu_readiness(os_kind, &outcome)
}

// ---------------------------------------------------------------------------------------------------------
// 2023 Secure Boot certificate collector (`db` UEFI variable + `SecureBoot\Servicing` registry)
// ---------------------------------------------------------------------------------------------------------

fn read_secure_boot_servicing_registry() -> SecureBootServicingProbe {
    const SERVICING_KEY: &str = r"SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing";
    match open_hklm_readonly(SERVICING_KEY) {
        Ok(Some(hkey)) => {
            let mut errors: Vec<String> = Vec::new();
            let uefi_ca_2023_status = match read_key_string(&hkey, "UEFICA2023Status") {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("UEFICA2023Status read error ({e:?})"));
                    None
                }
            };
            let uefi_ca_2023_error = match read_key_u32(&hkey, "UEFICA2023Error") {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("UEFICA2023Error read error ({e:?})"));
                    None
                }
            };
            let windows_uefi_ca_2023_capable = match read_key_u32(&hkey, "WindowsUEFICA2023Capable") {
                Ok(v) => v,
                Err(e) => {
                    errors.push(format!("WindowsUEFICA2023Capable read error ({e:?})"));
                    None
                }
            };
            let read_error = if errors.is_empty() { None } else { Some(sanitize_text(&errors.join("; "), 128)) };
            SecureBootServicingProbe {
                uefi_ca_2023_status,
                uefi_ca_2023_error,
                windows_uefi_ca_2023_capable,
                read_error,
            }
        }
        Ok(None) => SecureBootServicingProbe::default(),
        Err(RegReadError::AccessDenied) => SecureBootServicingProbe {
            read_error: Some("access denied reading SecureBoot\\Servicing registry key".to_owned()),
            ..SecureBootServicingProbe::default()
        },
        Err(other) => SecureBootServicingProbe {
            read_error: Some(format!("SecureBoot\\Servicing registry read failed ({other:?})")),
            ..SecureBootServicingProbe::default()
        },
    }
}

fn probe_uefi_db_variable() -> UefiDbProbeOutcome {
    let Ok(name) = to_wide_null("db") else {
        return UefiDbProbeOutcome::Unreadable { detail: "invalid UEFI variable name".to_owned() };
    };
    let Ok(guid) = to_wide_null(EFI_IMAGE_SECURITY_DATABASE_GUID) else {
        return UefiDbProbeOutcome::Unreadable { detail: "invalid UEFI GUID".to_owned() };
    };

    // Enable `SeSystemEnvironmentPrivilege` strictly on a thread impersonation token for the duration
    // of this call; RAII drop calls `RevertToSelf()` deterministically.
    let _priv_guard = ThreadSystemEnvPrivilege::try_enable();

    let mut cap = INITIAL_UEFI_DB_BUF_BYTES;
    loop {
        let mut buf = vec![0u8; cap];
        let buf_len = u32::try_from(buf.len()).unwrap_or(u32::MAX);
        // SAFETY: `name` and `guid` are NUL-terminated UTF-16; `buf` is valid for `buf_len` bytes.
        let written = unsafe {
            GetFirmwareEnvironmentVariableW(name.as_ptr(), guid.as_ptr(), buf.as_mut_ptr().cast::<c_void>(), buf_len)
        };
        if written > 0 {
            let actual = (written as usize).min(buf.len());
            return match parse_uefi_db_has_windows_ca_2023(&buf[..actual]) {
                Ok(has_windows_ca_2023) => UefiDbProbeOutcome::Parsed { has_windows_ca_2023 },
                Err(UefiDbParseError::TooLarge) => {
                    UefiDbProbeOutcome::Unreadable { detail: "UEFI db exceeded 256 KiB cap".to_owned() }
                }
                Err(UefiDbParseError::MalformedSignatureList) => {
                    UefiDbProbeOutcome::Unreadable { detail: "UEFI db EFI_SIGNATURE_LIST malformed".to_owned() }
                }
                Err(UefiDbParseError::MalformedCertificate) => {
                    UefiDbProbeOutcome::Unreadable { detail: "UEFI db X.509 certificate malformed".to_owned() }
                }
            };
        }

        // SAFETY: thread-local Win32 error code.
        let err = unsafe { GetLastError() };
        if err == ERROR_INSUFFICIENT_BUFFER && cap < MAX_UEFI_DB_BYTES {
            cap = (cap * 2).min(MAX_UEFI_DB_BYTES);
            continue;
        }
        return match err {
            ERROR_ENVVAR_NOT_FOUND => UefiDbProbeOutcome::NotFound,
            ERROR_PRIVILEGE_NOT_HELD | ERROR_ACCESS_DENIED => UefiDbProbeOutcome::Unreadable {
                detail: "SeSystemEnvironmentPrivilege not held for UEFI db read".to_owned(),
            },
            ERROR_INSUFFICIENT_BUFFER => {
                UefiDbProbeOutcome::Unreadable { detail: "UEFI db exceeded 256 KiB cap".to_owned() }
            }
            other => {
                UefiDbProbeOutcome::Unreadable { detail: format!("GetFirmwareEnvironmentVariableW(db) error {other}") }
            }
        };
    }
}

fn collect_secure_boot_2023_readiness(
    firmware: &Observed<FirmwareInfo>,
) -> ownrmm_proto::inventory::SecureBoot2023Readiness {
    let servicing = read_secure_boot_servicing_registry();

    let skip_db = firmware.value.as_ref().is_some_and(|fw| {
        fw.kind == FirmwareKind::Bios || matches!(fw.secure_boot_capable, TriState::No | TriState::NotApplicable)
    });
    let db_probe = if skip_db { UefiDbProbeOutcome::Skipped } else { probe_uefi_db_variable() };

    evaluate_secure_boot_2023_readiness(firmware, &db_probe, &servicing)
}
