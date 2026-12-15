//! Windows native `hardware` and `os` inventory collectors (`P1.6d` Session 1, `D-9`, `D-20`, `IN-1` to
//! `IN-15`, `PR-65` to `PR-68`).
//!
//! Uses native Win32, SMBIOS (`GetSystemFirmwareTable`), Registry (`KEY_WOW64_64KEY`), TPM Base Services
//! (`Tbsi_GetDeviceInfo`), NetAPI (`NetGetJoinInformation` / `NetGetAadJoinInformation`), and dedicated-thread
//! bounded COM/WMI (`wmi.rs`) — zero PowerShell processes spawned for collection, zero secret fields read
//! (`IN-12`), and explicit `Observed<T>` / `TriState` status on every denied or unavailable source (`IN-3`,
//! `IN-4`).

#![expect(
    unsafe_code,
    reason = "Win32 SMBIOS, CPU, memory, volume, firmware, TBS, NetAPI, and dynamic capability probes live under crates/ownrmm-agent/src/os/"
)]

use std::collections::BTreeMap;
use std::ffi::c_void;
use std::mem::{self, offset_of, size_of};
use std::ptr;

use ownrmm_proto::channel::{Capability, OsInfo, Timezone};
use ownrmm_proto::encoding::{Arch, OsFamily};
use ownrmm_proto::inventory::{
    BiosInfo, BitLockerVolume, CpuInfo, DirectoryJoin, FirmwareInfo, FirmwareKind, HardwareInventory, MAX_DISKS,
    MAX_VOLUMES, MemoryInfo, ObservationStatus, Observed, OsActivation, OsDetail, OsInventory, PendingReboot,
    PendingRebootReason, PhysicalDisk, SmartStatus, TpmInfo, TriState, VolumeInfo,
};
use ownrmm_proto::job::Interpreter;
use windows_sys::Win32::Foundation::{
    ERROR_ACCESS_DENIED, ERROR_ENVVAR_NOT_FOUND, ERROR_INSUFFICIENT_BUFFER, ERROR_NO_MORE_FILES,
    ERROR_PRIVILEGE_NOT_HELD, ERROR_SUCCESS, GetLastError, HANDLE, INVALID_HANDLE_VALUE, TBS_E_TPM_NOT_FOUND,
};
use windows_sys::Win32::NetworkManagement::NetManagement::{
    DSREG_DEVICE_JOIN, DSREG_JOIN_INFO, NETSETUP_JOIN_STATUS, NetApiBufferFree, NetFreeAadJoinInformation,
    NetGetAadJoinInformation, NetGetJoinInformation, NetSetupDomainName, NetSetupUnjoined, NetSetupWorkgroupName,
};
use windows_sys::Win32::Storage::FileSystem::{
    FindFirstVolumeW, FindNextVolumeW, FindVolumeClose, GetDiskFreeSpaceExW, GetDriveTypeW, GetVolumeInformationW,
    GetVolumePathNamesForVolumeNameW,
};
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::SystemInformation::{
    ComputerNameDnsDomain, ComputerNameDnsHostname, FIRMWARE_TYPE, FirmwareTypeBios, FirmwareTypeUefi, GROUP_AFFINITY,
    GetComputerNameExW, GetFirmwareType, GetLogicalProcessorInformationEx, GetNativeSystemInfo,
    GetPhysicallyInstalledSystemMemory, GetSystemFirmwareTable, GlobalMemoryStatusEx, MEMORYSTATUSEX,
    PROCESSOR_ARCHITECTURE_AMD64, PROCESSOR_ARCHITECTURE_ARM64, PROCESSOR_RELATIONSHIP, RSMB, RelationProcessorCore,
    SYSTEM_INFO, SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX,
};
use windows_sys::Win32::System::Time::{DYNAMIC_TIME_ZONE_INFORMATION, GetDynamicTimeZoneInformation};
use windows_sys::Win32::System::TpmBaseServices::{
    TBS_SUCCESS, TPM_DEVICE_INFO, TPM_VERSION_12, TPM_VERSION_20, Tbsi_GetDeviceInfo,
};
use windows_sys::Win32::System::WindowsProgramming::{DRIVE_FIXED, DRIVE_REMOVABLE, GetFirmwareEnvironmentVariableW};

use super::handle::{to_wide_null, wide_ptr_to_string};
use super::process::resolve_trusted_interpreter;
use super::registry::{RegReadError, hklm_key_exists, read_hklm_multi_sz, read_hklm_string, read_hklm_u32};
use super::wmi::{self, CLSID_UPDATE_SESSION, DEFAULT_WMI_TIMEOUT, RawBitLockerWmiVolume, WmiError};
use crate::os::inventory_parse::{
    MAX_SMBIOS_TABLE_BYTES, ProbeError, RawDomainJoin, RawLicenseRow, SmbiosData, absent_tpm_info,
    build_bitlocker_volume, build_windows_timezone, bus_type_name, cap_and_finalize_disks, cap_and_finalize_volumes,
    classify_disk_media_type, classify_smart_status, combine_directory_join, combine_pending_reboot,
    decode_tpm_manufacturer_id_u32, normalize_drive_letter_key, normalize_volume_guid_key, normalize_volume_mount,
    normalize_wear_percent, parse_bios_release_date_ms, parse_cpu_identifier, parse_smbios_table,
    parse_tpm_spec_version, sanitize_capabilities, sanitize_opt_text, sanitize_text, select_windows_activation,
    synthesize_windows_product_name, synthesize_windows_version,
};

#[cfg(target_arch = "aarch64")]
const COMPILED_WINDOWS_ARCH: Arch = Arch::Aarch64;
#[cfg(not(target_arch = "aarch64"))]
const COMPILED_WINDOWS_ARCH: Arch = Arch::X86_64;

/// Maximum volume enumeration iterations (guards against runaway volume lists).
const MAX_VOLUME_ENUM_ITERATIONS: usize = 512;

// ---------------------------------------------------------------------------------------------------------
// RAII guards for Win32 volume search & NetAPI allocations
// ---------------------------------------------------------------------------------------------------------

struct OwnedVolumeFindHandle(HANDLE);

impl OwnedVolumeFindHandle {
    fn new(raw: HANDLE) -> Option<Self> {
        if raw.is_null() || raw == INVALID_HANDLE_VALUE { None } else { Some(Self(raw)) }
    }

    fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for OwnedVolumeFindHandle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            // SAFETY: `self.0` was opened by `FindFirstVolumeW`.
            unsafe {
                let _ = FindVolumeClose(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedNetApiBuf(*mut u16);

impl Drop for OwnedNetApiBuf {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `NetGetJoinInformation`.
            unsafe {
                let _ = NetApiBufferFree(self.0.cast::<c_void>());
            }
            self.0 = ptr::null_mut();
        }
    }
}

struct OwnedAadJoinInfo(*mut DSREG_JOIN_INFO);

impl Drop for OwnedAadJoinInfo {
    fn drop(&mut self) {
        if !self.0.is_null() {
            // SAFETY: `self.0` was allocated by `NetGetAadJoinInformation`.
            unsafe {
                NetFreeAadJoinInformation(self.0);
            }
            self.0 = ptr::null_mut();
        }
    }
}

fn map_wmi_err_to_observed<T>(err: WmiError, context: &str) -> Observed<T> {
    let detail = Some(sanitize_text(&err.detail(context), 256));
    match err {
        WmiError::AccessDenied => Observed::access_denied(detail),
        WmiError::NotApplicable => Observed::not_applicable(detail),
        WmiError::TimedOut | WmiError::Unavailable(_) => Observed::unavailable(detail),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Public entry points (`hardware` + `os` + shared host facts)
// ---------------------------------------------------------------------------------------------------------

/// Collects the `hardware` and `os` sections together, reusing the BitLocker and TPM probe outcomes when
/// building the D-9 capability flags so redundant WMI calls are avoided.
#[must_use]
pub fn collect_hardware_and_os(boot_time_ms: u64) -> (HardwareInventory, OsInventory) {
    let (hw, bl_cap) = collect_hardware_with_bitlocker_cap();
    let os = collect_os_inventory_inner(boot_time_ms, Some(&hw), Some(bl_cap));
    (hw, os)
}

/// Collects the `hardware` inventory section (`P1.6d` Session 1, `IN-1`).
#[must_use]
pub fn collect_hardware_inventory() -> HardwareInventory {
    collect_hardware_with_bitlocker_cap().0
}

/// Collects the `os` inventory section (`P1.6d` Session 1, `IN-1`, `IN-4`, `D-9`, `PR-67`).
#[must_use]
pub fn collect_os_inventory(boot_time_ms: u64) -> OsInventory {
    collect_os_inventory_inner(boot_time_ms, None, None)
}

fn collect_hardware_with_bitlocker_cap() -> (HardwareInventory, Capability) {
    let smbios = read_smbios_data();

    let reg_bios_mfr = read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemManufacturer").ok().flatten();
    let reg_bios_model = read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "SystemProductName").ok().flatten();
    let reg_bios_vendor = read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVendor").ok().flatten();
    let reg_bios_ver = read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSVersion").ok().flatten();
    let reg_bios_date = read_hklm_string(r"HARDWARE\DESCRIPTION\System\BIOS", "BIOSReleaseDate").ok().flatten();

    let manufacturer = match smbios
        .as_ref()
        .and_then(|s| s.manufacturer.clone())
        .or_else(|| sanitize_opt_text(reg_bios_mfr.as_deref(), 128))
    {
        Some(v) => Observed::ok(v),
        None => Observed::unavailable(Some("SMBIOS and registry system manufacturer absent".to_owned())),
    };

    let model = match smbios
        .as_ref()
        .and_then(|s| s.model.clone())
        .or_else(|| sanitize_opt_text(reg_bios_model.as_deref(), 128))
    {
        Some(v) => Observed::ok(v),
        None => Observed::unavailable(Some("SMBIOS and registry system model absent".to_owned())),
    };

    let serial_number = match smbios.as_ref().and_then(|s| s.serial_number.clone()) {
        Some(v) => Observed::ok(v),
        None => match wmi::query_rows(
            r"root\cimv2",
            "SELECT SerialNumber FROM Win32_BIOS",
            &["SerialNumber"],
            1,
            DEFAULT_WMI_TIMEOUT,
        ) {
            Ok(rows) => match rows.first().and_then(|r| sanitize_opt_text(r.get_str("SerialNumber"), 128)) {
                Some(sn) => Observed::ok(sn),
                None => Observed::unavailable(Some("system serial number absent in SMBIOS and Win32_BIOS".to_owned())),
            },
            Err(err) => map_wmi_err_to_observed(err, "Win32_BIOS serial"),
        },
    };

    let bios = collect_bios_info(
        smbios.as_ref(),
        reg_bios_vendor.as_deref(),
        reg_bios_ver.as_deref(),
        reg_bios_date.as_deref(),
    );
    let cpu = collect_cpu_info(smbios.as_ref());
    let memory = collect_memory_info(smbios.as_ref());
    let disks = collect_physical_disks();
    let (volumes, bl_cap) = collect_volumes_and_bitlocker();
    let tpm = collect_tpm_info();
    let firmware = collect_firmware_info();

    let mut hw =
        HardwareInventory { manufacturer, model, serial_number, bios, cpu, memory, disks, volumes, tpm, firmware };
    hw.canonicalize();
    (hw, bl_cap)
}

// ---------------------------------------------------------------------------------------------------------
// SMBIOS, BIOS, CPU, Memory
// ---------------------------------------------------------------------------------------------------------

fn read_smbios_data() -> Option<SmbiosData> {
    // SAFETY: passing null buffer queries the required byte length of the raw SMBIOS table.
    let needed = unsafe { GetSystemFirmwareTable(RSMB, 0, ptr::null_mut(), 0) };
    if needed < 8 || (needed as usize) > MAX_SMBIOS_TABLE_BYTES {
        return None;
    }
    let mut buf = vec![0u8; needed as usize];
    // SAFETY: `buf` has exact length `needed`.
    let written = unsafe { GetSystemFirmwareTable(RSMB, 0, buf.as_mut_ptr(), needed) };
    if written < 8 || (written as usize) > buf.len() {
        return None;
    }
    buf.truncate(written as usize);
    parse_smbios_table(&buf)
}

fn collect_bios_info(
    smbios: Option<&SmbiosData>,
    reg_vendor: Option<&str>,
    reg_version: Option<&str>,
    reg_date: Option<&str>,
) -> Observed<BiosInfo> {
    let vendor = smbios.and_then(|s| s.bios_vendor.clone()).or_else(|| sanitize_opt_text(reg_vendor, 128));
    let version = smbios.and_then(|s| s.bios_version.clone()).or_else(|| sanitize_opt_text(reg_version, 128));
    let release_date_ms =
        smbios.and_then(|s| s.bios_release_date_ms).or_else(|| reg_date.and_then(parse_bios_release_date_ms));

    match (vendor, version) {
        (Some(v), Some(ver)) => Observed::ok(BiosInfo { vendor: v, version: ver, release_date_ms }),
        (Some(v), None) => Observed::partial(
            BiosInfo { vendor: v, version: String::new(), release_date_ms },
            Some("BIOS version absent".to_owned()),
        ),
        (None, Some(ver)) => Observed::partial(
            BiosInfo { vendor: String::new(), version: ver, release_date_ms },
            Some("BIOS vendor absent".to_owned()),
        ),
        (None, None) => Observed::unavailable(Some("BIOS information absent in SMBIOS and registry".to_owned())),
    }
}

/// Detects the machine's native processor architecture via `GetNativeSystemInfo`.
#[must_use]
pub fn read_native_arch() -> Arch {
    // SAFETY: zero-initialized `SYSTEM_INFO` populated by `GetNativeSystemInfo`.
    let mut info: SYSTEM_INFO = unsafe { mem::zeroed() };
    unsafe {
        GetNativeSystemInfo(&mut info);
    }
    // SAFETY: reading `Anonymous.wProcessorArchitecture` from populated `SYSTEM_INFO`.
    let arch = unsafe { info.Anonymous.Anonymous.wProcessorArchitecture };
    match arch {
        PROCESSOR_ARCHITECTURE_AMD64 => Arch::X86_64,
        PROCESSOR_ARCHITECTURE_ARM64 => Arch::Aarch64,
        _ => COMPILED_WINDOWS_ARCH,
    }
}

fn read_core_counts() -> Option<(u32, u32)> {
    let mut bytes_needed: u32 = 0;
    // SAFETY: size query with null output buffer.
    let ok = unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, ptr::null_mut(), &mut bytes_needed) };
    if ok != 0 || bytes_needed == 0 {
        return None;
    }
    // SAFETY: thread-local error code.
    if unsafe { GetLastError() } != ERROR_INSUFFICIENT_BUFFER {
        return None;
    }
    // Cap at 4 MiB as a safety guard against abnormal kernel responses.
    let cap_bytes = (bytes_needed as usize).min(4 * 1024 * 1024);
    let words = cap_bytes.div_ceil(size_of::<usize>());
    let mut backing = vec![0usize; words];
    let mut len = u32::try_from(words.saturating_mul(size_of::<usize>())).unwrap_or(bytes_needed);
    let buf_ptr = backing.as_mut_ptr().cast::<SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX>();

    // SAFETY: `backing` is pointer-aligned and `len` bytes long.
    if unsafe { GetLogicalProcessorInformationEx(RelationProcessorCore, buf_ptr, &mut len) } == 0 {
        return None;
    }

    let total_bytes = (len as usize).min(words.saturating_mul(size_of::<usize>()));
    let base_ptr = backing.as_ptr().cast::<u8>();
    let mut offset = 0usize;
    let mut physical_cores: u32 = 0;
    let mut logical_cores: u32 = 0;
    let min_header = offset_of!(SYSTEM_LOGICAL_PROCESSOR_INFORMATION_EX, Anonymous);
    let group_mask_offset = offset_of!(PROCESSOR_RELATIONSHIP, GroupMask);

    while offset.saturating_add(min_header) <= total_bytes {
        // SAFETY: `offset + min_header <= total_bytes`.
        let rel = unsafe { ptr::read_unaligned(base_ptr.add(offset).cast::<i32>()) };
        let entry_size = unsafe { ptr::read_unaligned(base_ptr.add(offset + 4).cast::<u32>()) } as usize;
        if entry_size < min_header || offset.saturating_add(entry_size) > total_bytes {
            break;
        }
        if rel == RelationProcessorCore {
            physical_cores = physical_cores.saturating_add(1);
            let proc_base = offset + min_header;
            let group_count_off = proc_base + offset_of!(PROCESSOR_RELATIONSHIP, GroupCount);
            if group_count_off + size_of::<u16>() <= offset + entry_size {
                // SAFETY: bounds checked above.
                let group_count = unsafe { ptr::read_unaligned(base_ptr.add(group_count_off).cast::<u16>()) } as usize;
                for g in 0..group_count {
                    let ga_off = proc_base + group_mask_offset + g.saturating_mul(size_of::<GROUP_AFFINITY>());
                    if ga_off + size_of::<GROUP_AFFINITY>() > offset + entry_size {
                        break;
                    }
                    // SAFETY: bounds checked above; `GROUP_AFFINITY` is `Copy`.
                    let ga = unsafe { ptr::read_unaligned(base_ptr.add(ga_off).cast::<GROUP_AFFINITY>()) };
                    logical_cores = logical_cores.saturating_add(ga.Mask.count_ones());
                }
            }
        }
        offset = offset.saturating_add(entry_size);
    }

    if physical_cores > 0 && logical_cores > 0 { Some((physical_cores, logical_cores)) } else { None }
}

fn collect_cpu_info(smbios: Option<&SmbiosData>) -> Observed<CpuInfo> {
    const CPU0_KEY: &str = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0";
    let arch = read_native_arch();

    let name_res = read_hklm_string(CPU0_KEY, "ProcessorNameString");
    if matches!(name_res, Err(RegReadError::AccessDenied)) {
        return Observed::access_denied(Some("access denied reading CentralProcessor registry key".to_owned()));
    }
    let identifier = read_hklm_string(CPU0_KEY, "Identifier").ok().flatten();
    let vendor = read_hklm_string(CPU0_KEY, "VendorIdentifier").ok().flatten();
    let reg_mhz = read_hklm_u32(CPU0_KEY, "~MHz").ok().flatten().filter(|&m| m > 0);

    let name = sanitize_opt_text(name_res.ok().flatten().as_deref(), 256)
        .or_else(|| sanitize_opt_text(identifier.as_deref(), 256))
        .unwrap_or_default();
    let manufacturer = sanitize_opt_text(vendor.as_deref(), 128).unwrap_or_default();
    let max_clock_mhz = reg_mhz.or_else(|| smbios.and_then(|s| s.cpu_max_clock_mhz));
    let (family, model_id, stepping) = identifier.as_deref().map(parse_cpu_identifier).unwrap_or((None, None, None));

    let (physical_cores, logical_cores) = match read_core_counts() {
        Some(counts) => counts,
        None => {
            // Fallback to `GetNativeSystemInfo().dwNumberOfProcessors`.
            let mut info: SYSTEM_INFO = unsafe { mem::zeroed() };
            unsafe {
                GetNativeSystemInfo(&mut info);
            }
            let logical = info.dwNumberOfProcessors.max(1);
            (logical, logical)
        }
    };

    if name.is_empty() && manufacturer.is_empty() {
        return Observed::partial(
            CpuInfo {
                name,
                manufacturer,
                arch,
                physical_cores,
                logical_cores,
                max_clock_mhz,
                family,
                model_id,
                stepping,
            },
            Some("CPU brand and vendor strings absent from registry".to_owned()),
        );
    }

    Observed::ok(CpuInfo {
        name,
        manufacturer,
        arch,
        physical_cores,
        logical_cores,
        max_clock_mhz,
        family,
        model_id,
        stepping,
    })
}

fn collect_memory_info(smbios: Option<&SmbiosData>) -> Observed<MemoryInfo> {
    let mut phys_kib: u64 = 0;
    // SAFETY: `phys_kib` is a valid output pointer.
    let got_phys = unsafe { GetPhysicallyInstalledSystemMemory(&mut phys_kib) } != 0 && phys_kib > 0;
    let total_kib = if got_phys {
        Some(phys_kib)
    } else {
        let mut ms: MEMORYSTATUSEX = unsafe { mem::zeroed() };
        ms.dwLength = u32::try_from(size_of::<MEMORYSTATUSEX>()).unwrap_or(0);
        // SAFETY: `dwLength` initialized to `size_of::<MEMORYSTATUSEX>()`.
        if unsafe { GlobalMemoryStatusEx(&mut ms) } != 0 && ms.ullTotalPhys > 0 {
            Some(ms.ullTotalPhys / 1024)
        } else {
            None
        }
    };

    let Some(total_kib) = total_kib else {
        return Observed::unavailable(Some("failed to query physical memory size".to_owned()));
    };
    Observed::ok(MemoryInfo {
        total_kib,
        slots_total: smbios.and_then(|s| s.memory_slots_total),
        slots_used: smbios.and_then(|s| s.memory_slots_used),
    })
}

// ---------------------------------------------------------------------------------------------------------
// Physical disks & SMART health
// ---------------------------------------------------------------------------------------------------------

fn collect_physical_disks() -> Observed<Vec<PhysicalDisk>> {
    // Optional predictive failure map from `root\wmi` (`MSStorageDriver_FailurePredictStatus`).
    // Absent or unsupported on virtual disks and non-admin callers; never fails collection on its own.
    let mut predict_by_instance: Vec<(String, bool)> = Vec::new();
    if let Ok(smart_rows) = wmi::query_rows(
        r"root\wmi",
        "SELECT InstanceName, PredictFailure FROM MSStorageDriver_FailurePredictStatus",
        &["InstanceName", "PredictFailure"],
        MAX_DISKS,
        DEFAULT_WMI_TIMEOUT,
    ) {
        for row in smart_rows {
            if let (Some(inst), Some(pred)) = (row.get_str("InstanceName"), row.get_bool("PredictFailure")) {
                predict_by_instance.push((inst.to_ascii_lowercase(), pred));
            }
        }
    }

    match wmi::query_storage_disks_and_wear(MAX_DISKS + 1, DEFAULT_WMI_TIMEOUT) {
        Ok(raw_disks) if !raw_disks.is_empty() => {
            let mut disks = Vec::with_capacity(raw_disks.len());
            for (fallback_idx, raw) in raw_disks.into_iter().enumerate() {
                let disk_index = raw
                    .device_id
                    .as_deref()
                    .and_then(|id| id.trim().parse::<u32>().ok())
                    .unwrap_or_else(|| u32::try_from(fallback_idx).unwrap_or(0));
                let device_id = sanitize_text(&format!(r"\\.\PHYSICALDRIVE{disk_index}"), 128);
                let model = sanitize_opt_text(raw.model.as_deref(), 128)
                    .or_else(|| sanitize_opt_text(raw.friendly_name.as_deref(), 128))
                    .unwrap_or_else(|| "Unknown Disk".to_owned());
                let serial_number = sanitize_opt_text(raw.serial_number.as_deref(), 128);
                let bus = raw.bus_type.unwrap_or(0);
                let interface_type = sanitize_text(bus_type_name(bus), 64);
                let media_type = classify_disk_media_type(bus, raw.media_type.unwrap_or(0), &model);
                let size_kib = raw.size_bytes.unwrap_or(0) / 1024;

                // Match `MSStorageDriver_FailurePredictStatus` if a disk's model/serial appears in `InstanceName`.
                let matched_predict = match_smart_predict(&predict_by_instance, &model, serial_number.as_deref());
                let (smart_status, smart_detail) =
                    classify_smart_status(media_type, raw.health_status, &raw.operational_status, matched_predict);

                disks.push(PhysicalDisk {
                    disk_index,
                    device_id,
                    model,
                    serial_number,
                    interface_type,
                    media_type,
                    size_kib,
                    smart_status,
                    smart_detail: sanitize_opt_text(smart_detail.as_deref(), 256),
                    wear_percent: normalize_wear_percent(raw.wear),
                });
            }
            cap_and_finalize_disks(disks, None)
        }
        Ok(_) => collect_disks_via_cimv2_fallback(None, &predict_by_instance),
        Err(err) => collect_disks_via_cimv2_fallback(Some(err), &predict_by_instance),
    }
}

fn match_smart_predict(entries: &[(String, bool)], model: &str, serial: Option<&str>) -> Option<bool> {
    if entries.is_empty() {
        return None;
    }
    if let Some(sn) = serial {
        let sn_low = sn.trim().to_ascii_lowercase();
        if sn_low.len() >= 4
            && let Some((_, pred)) = entries.iter().find(|(inst, _)| inst.contains(&sn_low))
        {
            return Some(*pred);
        }
    }
    let model_tok: String = model.split_whitespace().take(2).collect::<Vec<_>>().join("_").to_ascii_lowercase();
    if model_tok.len() >= 4
        && let Some((_, pred)) = entries.iter().find(|(inst, _)| inst.contains(&model_tok))
    {
        return Some(*pred);
    }
    None
}

fn collect_disks_via_cimv2_fallback(
    storage_err: Option<WmiError>,
    predict_by_instance: &[(String, bool)],
) -> Observed<Vec<PhysicalDisk>> {
    match wmi::query_rows(
        r"root\cimv2",
        "SELECT Index, DeviceID, Model, SerialNumber, InterfaceType, MediaType, Size, Status FROM Win32_DiskDrive",
        &["Index", "DeviceID", "Model", "SerialNumber", "InterfaceType", "MediaType", "Size", "Status"],
        MAX_DISKS + 1,
        DEFAULT_WMI_TIMEOUT,
    ) {
        Ok(rows) => {
            let mut disks = Vec::with_capacity(rows.len());
            for (fallback_idx, row) in rows.into_iter().enumerate() {
                let disk_index = row.get_u32("Index").unwrap_or_else(|| u32::try_from(fallback_idx).unwrap_or(0));
                let device_id = sanitize_opt_text(row.get_str("DeviceID"), 128)
                    .unwrap_or_else(|| format!(r"\\.\PHYSICALDRIVE{disk_index}"));
                let model = sanitize_opt_text(row.get_str("Model"), 128).unwrap_or_else(|| "Unknown Disk".to_owned());
                let serial_number = sanitize_opt_text(row.get_str("SerialNumber"), 128);
                let iface = sanitize_opt_text(row.get_str("InterfaceType"), 64).unwrap_or_else(|| "Unknown".to_owned());
                let raw_bus = match iface.to_ascii_uppercase().as_str() {
                    "SCSI" => 1,
                    "IDE" | "ATA" => 3,
                    "USB" => 7,
                    "NVME" => 17,
                    _ => 0,
                };
                let media_type = classify_disk_media_type(raw_bus, 0, &model);
                let size_kib = row.get_u64("Size").unwrap_or(0) / 1024;
                let matched_predict = match_smart_predict(predict_by_instance, &model, serial_number.as_deref());
                let (smart_status, smart_detail) = match matched_predict {
                    Some(true) => (SmartStatus::Failing, Some("SMART predictive failure reported".to_owned())),
                    Some(false) => (SmartStatus::Healthy, None),
                    None if media_type == ownrmm_proto::inventory::DiskMediaType::Virtual => {
                        (SmartStatus::Unsupported, Some("Virtual disk does not expose SMART telemetry".to_owned()))
                    }
                    None => (SmartStatus::Unknown, storage_err.map(|e| e.detail("Storage WMI"))),
                };
                disks.push(PhysicalDisk {
                    disk_index,
                    device_id,
                    model,
                    serial_number,
                    interface_type: iface,
                    media_type,
                    size_kib,
                    smart_status,
                    smart_detail: sanitize_opt_text(smart_detail.as_deref(), 256),
                    wear_percent: None,
                });
            }
            let partial_note = storage_err.map(|e| e.detail("MSFT_PhysicalDisk"));
            cap_and_finalize_disks(disks, partial_note)
        }
        Err(cim_err) => {
            if matches!(storage_err, Some(WmiError::AccessDenied)) || cim_err == WmiError::AccessDenied {
                Observed::access_denied(Some("access denied querying Windows storage and disk WMI classes".to_owned()))
            } else {
                map_wmi_err_to_observed(cim_err, "Win32_DiskDrive")
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Logical volumes & BitLocker state (never reads recovery keys or protectors, IN-12)
// ---------------------------------------------------------------------------------------------------------

fn collect_volumes_and_bitlocker() -> (Observed<Vec<VolumeInfo>>, Capability) {
    let bitlocker_res = wmi::query_bitlocker_volumes(MAX_VOLUMES, DEFAULT_WMI_TIMEOUT);
    let bl_cap = match &bitlocker_res {
        Ok(_) => Capability { available: true, value: None, detail: None },
        Err(err) => {
            Capability { available: false, value: None, detail: Some(sanitize_text(&err.detail("BitLocker WMI"), 256)) }
        }
    };

    let mut bl_by_drive: BTreeMap<String, &RawBitLockerWmiVolume> = BTreeMap::new();
    let mut bl_by_guid: BTreeMap<String, &RawBitLockerWmiVolume> = BTreeMap::new();
    if let Ok(ref rows) = bitlocker_res {
        for row in rows {
            if let Some(dl) = row.drive_letter.as_deref().and_then(normalize_drive_letter_key) {
                bl_by_drive.insert(dl, row);
            }
            if let Some(guid) = row.device_id.as_deref().and_then(normalize_volume_guid_key) {
                bl_by_guid.insert(guid, row);
            }
        }
    }

    let mut vol_name_buf = [0u16; 128];
    // SAFETY: `vol_name_buf` is valid for 128 UTF-16 units.
    let raw_find = unsafe { FindFirstVolumeW(vol_name_buf.as_mut_ptr(), vol_name_buf.len() as u32) };
    let Some(find_handle) = OwnedVolumeFindHandle::new(raw_find) else {
        // SAFETY: thread-local error code.
        let code = unsafe { GetLastError() };
        let obs = if code == ERROR_ACCESS_DENIED {
            Observed::access_denied(Some("FindFirstVolumeW access denied".to_owned()))
        } else {
            Observed::unavailable(Some(format!("FindFirstVolumeW failed (Win32 error {code})")))
        };
        return (obs, bl_cap);
    };

    let mut volumes: Vec<VolumeInfo> = Vec::new();
    let mut iterations = 0usize;

    loop {
        iterations += 1;
        let end = vol_name_buf.iter().position(|&u| u == 0).unwrap_or(vol_name_buf.len());
        let vol_guid = String::from_utf16_lossy(&vol_name_buf[..end]);

        if let Some(mounts) = read_volume_mount_paths(&vol_name_buf[..=end.min(vol_name_buf.len() - 1)]) {
            for raw_mount in mounts {
                let Some(mount) = normalize_volume_mount(&raw_mount) else {
                    continue;
                };
                let Ok(mount_wide) = to_wide_null(&mount) else {
                    continue;
                };
                // SAFETY: `mount_wide` is NUL-terminated.
                let drive_type = unsafe { GetDriveTypeW(mount_wide.as_ptr()) };
                if drive_type != DRIVE_FIXED && drive_type != DRIVE_REMOVABLE {
                    continue;
                }
                let mut free_avail: u64 = 0;
                let mut total_bytes: u64 = 0;
                let mut total_free: u64 = 0;
                // SAFETY: `mount_wide` is NUL-terminated and output pointers are valid.
                let got_size = unsafe {
                    GetDiskFreeSpaceExW(mount_wide.as_ptr(), &mut free_avail, &mut total_bytes, &mut total_free)
                } != 0;
                if !got_size {
                    continue; // e.g. empty card reader slot (`ERROR_NOT_READY`)
                }

                let mut fs_buf = [0u16; 64];
                // SAFETY: `mount_wide` is NUL-terminated and `fs_buf` holds 64 UTF-16 units.
                let got_fs = unsafe {
                    GetVolumeInformationW(
                        mount_wide.as_ptr(),
                        ptr::null_mut(),
                        0,
                        ptr::null_mut(),
                        ptr::null_mut(),
                        ptr::null_mut(),
                        fs_buf.as_mut_ptr(),
                        fs_buf.len() as u32,
                    )
                } != 0;
                let filesystem = if got_fs {
                    let fs_end = fs_buf.iter().position(|&u| u == 0).unwrap_or(fs_buf.len());
                    sanitize_opt_text(Some(&String::from_utf16_lossy(&fs_buf[..fs_end])), 64)
                } else {
                    None
                };

                let bitlocker: Observed<BitLockerVolume> = match &bitlocker_res {
                    Ok(_) => {
                        let matched = normalize_drive_letter_key(&mount)
                            .and_then(|k| bl_by_drive.get(&k).copied())
                            .or_else(|| normalize_volume_guid_key(&vol_guid).and_then(|k| bl_by_guid.get(&k).copied()));
                        match matched {
                            Some(raw_bl) => Observed::ok(build_bitlocker_volume(
                                raw_bl.conversion_status,
                                raw_bl.protection_status,
                                raw_bl.encryption_method,
                                raw_bl.encryption_percentage,
                                raw_bl.lock_status,
                            )),
                            None => Observed::not_applicable(Some("volume is not BitLocker-encryptable".to_owned())),
                        }
                    }
                    Err(err) => map_wmi_err_to_observed(*err, "BitLocker"),
                };

                volumes.push(VolumeInfo { mount, filesystem, total_kib: total_bytes / 1024, bitlocker });
            }
        }

        if iterations >= MAX_VOLUME_ENUM_ITERATIONS {
            break;
        }
        vol_name_buf.fill(0);
        // SAFETY: `find_handle` is valid and `vol_name_buf` is 128 UTF-16 units.
        let more = unsafe { FindNextVolumeW(find_handle.raw(), vol_name_buf.as_mut_ptr(), vol_name_buf.len() as u32) };
        if more == 0 {
            // SAFETY: thread-local error code; `ERROR_NO_MORE_FILES` is the normal end of enumeration.
            let _ = unsafe { GetLastError() == ERROR_NO_MORE_FILES };
            break;
        }
    }

    (cap_and_finalize_volumes(volumes, None), bl_cap)
}

fn read_volume_mount_paths(volume_guid_wide: &[u16]) -> Option<Vec<String>> {
    let mut needed: u32 = 0;
    // SAFETY: size query with null output buffer.
    let _ = unsafe { GetVolumePathNamesForVolumeNameW(volume_guid_wide.as_ptr(), ptr::null_mut(), 0, &mut needed) };
    if needed == 0 || needed > 65_536 {
        return None;
    }
    let mut buf = vec![0u16; needed as usize];
    let mut actual: u32 = 0;
    // SAFETY: `buf` has length `needed`.
    let ok =
        unsafe { GetVolumePathNamesForVolumeNameW(volume_guid_wide.as_ptr(), buf.as_mut_ptr(), needed, &mut actual) };
    if ok == 0 {
        return None;
    }
    let slice = &buf[..(actual as usize).min(buf.len())];
    let mut mounts = Vec::new();
    for part in slice.split(|&u| u == 0) {
        if !part.is_empty() {
            mounts.push(String::from_utf16_lossy(part));
        }
    }
    Some(mounts)
}

// ---------------------------------------------------------------------------------------------------------
// TPM & Firmware / Secure Boot
// ---------------------------------------------------------------------------------------------------------

enum TbsProbe {
    Present { spec_version: Option<String> },
    Absent,
    Failed(u32),
}

fn probe_tbs_device_info() -> TbsProbe {
    let mut info = TPM_DEVICE_INFO { structVersion: 1, tpmVersion: 0, tpmInterfaceType: 0, tpmImpRevision: 0 };
    // SAFETY: `info` is valid for `size_of::<TPM_DEVICE_INFO>()` bytes.
    let rc = unsafe {
        Tbsi_GetDeviceInfo(
            u32::try_from(size_of::<TPM_DEVICE_INFO>()).unwrap_or(16),
            ptr::addr_of_mut!(info).cast::<c_void>(),
        )
    };
    if rc == TBS_SUCCESS {
        let spec_version = match info.tpmVersion {
            TPM_VERSION_20 => Some("2.0".to_owned()),
            TPM_VERSION_12 => Some("1.2".to_owned()),
            _ => None,
        };
        TbsProbe::Present { spec_version }
    } else if rc == (TBS_E_TPM_NOT_FOUND as u32) {
        TbsProbe::Absent
    } else {
        TbsProbe::Failed(rc)
    }
}

fn collect_tpm_info() -> Observed<TpmInfo> {
    let tbs = probe_tbs_device_info();

    let wmi_res = wmi::query_rows(
        r"root\CIMV2\Security\MicrosoftTpm",
        "SELECT IsEnabled_InitialValue, IsActivated_InitialValue, IsOwned_InitialValue, SpecVersion, ManufacturerId, ManufacturerIdTxt, ManufacturerVersion, ManufacturerVersionFull20 FROM Win32_Tpm",
        &[
            "IsEnabled_InitialValue",
            "IsActivated_InitialValue",
            "IsOwned_InitialValue",
            "SpecVersion",
            "ManufacturerId",
            "ManufacturerIdTxt",
            "ManufacturerVersion",
            "ManufacturerVersionFull20",
        ],
        1,
        DEFAULT_WMI_TIMEOUT,
    );

    match (tbs, wmi_res) {
        (_, Ok(rows)) if !rows.is_empty() => {
            let row = &rows[0];
            let to_tri = |opt: Option<bool>| match opt {
                Some(true) => TriState::Yes,
                Some(false) => TriState::No,
                None => TriState::Unknown,
            };
            let spec_version =
                row.get_str("SpecVersion").and_then(parse_tpm_spec_version).or_else(|| match probe_tbs_device_info() {
                    TbsProbe::Present { spec_version } => spec_version,
                    _ => None,
                });
            let manufacturer_id = sanitize_opt_text(row.get_str("ManufacturerIdTxt"), 64)
                .or_else(|| row.get_u32("ManufacturerId").and_then(decode_tpm_manufacturer_id_u32));
            let firmware_version = sanitize_opt_text(row.get_str("ManufacturerVersionFull20"), 64)
                .or_else(|| sanitize_opt_text(row.get_str("ManufacturerVersion"), 64));

            Observed::ok(TpmInfo {
                present: true,
                enabled: to_tri(row.get_bool("IsEnabled_InitialValue")),
                activated: to_tri(row.get_bool("IsActivated_InitialValue")),
                owned: to_tri(row.get_bool("IsOwned_InitialValue")),
                spec_version,
                manufacturer_id,
                firmware_version,
            })
        }
        (TbsProbe::Absent, Ok(_)) | (TbsProbe::Absent, Err(WmiError::NotApplicable)) => Observed::ok(absent_tpm_info()),
        (TbsProbe::Absent, Err(_)) => {
            // TBS definitively reported `TBS_E_TPM_NOT_FOUND` (no TPM hardware present).
            Observed::ok(absent_tpm_info())
        }
        (TbsProbe::Present { spec_version }, Ok(_)) => Observed::partial(
            TpmInfo {
                present: true,
                enabled: TriState::Unknown,
                activated: TriState::Unknown,
                owned: TriState::Unknown,
                spec_version,
                manufacturer_id: None,
                firmware_version: None,
            },
            Some("TPM detected via TBS but Win32_Tpm returned no instance".to_owned()),
        ),
        (TbsProbe::Present { spec_version }, Err(err)) => Observed::partial(
            TpmInfo {
                present: true,
                enabled: TriState::Unknown,
                activated: TriState::Unknown,
                owned: TriState::Unknown,
                spec_version,
                manufacturer_id: None,
                firmware_version: None,
            },
            Some(sanitize_text(&err.detail("Win32_Tpm"), 256)),
        ),
        (TbsProbe::Failed(_), Ok(_)) => Observed::ok(absent_tpm_info()),
        (TbsProbe::Failed(rc), Err(err)) => {
            if err == WmiError::AccessDenied || rc == ERROR_ACCESS_DENIED {
                Observed::access_denied(Some("access denied querying TPM via TBS and Win32_Tpm".to_owned()))
            } else {
                Observed::unavailable(Some(sanitize_text(
                    &format!("TBS error 0x{rc:08x}; {}", err.detail("Win32_Tpm")),
                    256,
                )))
            }
        }
    }
}

fn collect_firmware_info() -> Observed<FirmwareInfo> {
    let mut fw_type: FIRMWARE_TYPE = 0;
    // SAFETY: `fw_type` is a valid output pointer.
    let ok = unsafe { GetFirmwareType(&mut fw_type) } != 0;
    let kind = if ok {
        if fw_type == FirmwareTypeUefi {
            FirmwareKind::Uefi
        } else if fw_type == FirmwareTypeBios {
            FirmwareKind::Bios
        } else {
            FirmwareKind::Unknown
        }
    } else {
        FirmwareKind::Unknown
    };

    if kind == FirmwareKind::Bios {
        return Observed::ok(FirmwareInfo {
            kind,
            secure_boot_capable: TriState::No,
            secure_boot_enabled: TriState::NotApplicable,
        });
    }

    if kind == FirmwareKind::Unknown {
        return Observed::partial(
            FirmwareInfo { kind, secure_boot_capable: TriState::Unknown, secure_boot_enabled: TriState::Unknown },
            Some("GetFirmwareType returned unknown firmware kind".to_owned()),
        );
    }

    // UEFI firmware: inspect `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State\UEFISecureBootEnabled`.
    match read_hklm_u32(r"SYSTEM\CurrentControlSet\Control\SecureBoot\State", "UEFISecureBootEnabled") {
        Ok(Some(1)) => Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        }),
        Ok(Some(0)) => Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::No,
        }),
        Ok(Some(_)) => Observed::partial(
            FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::Unknown,
            },
            Some("unexpected UEFISecureBootEnabled registry value".to_owned()),
        ),
        Ok(None) => {
            // Key/value absent: probe UEFI SecureBoot variable to distinguish non-capable firmware from privilege gap.
            match probe_uefi_secure_boot_var() {
                Ok(Some(enabled)) => Observed::ok(FirmwareInfo {
                    kind: FirmwareKind::Uefi,
                    secure_boot_capable: TriState::Yes,
                    secure_boot_enabled: if enabled { TriState::Yes } else { TriState::No },
                }),
                Ok(None) => Observed::ok(FirmwareInfo {
                    kind: FirmwareKind::Uefi,
                    secure_boot_capable: TriState::No,
                    secure_boot_enabled: TriState::NotApplicable,
                }),
                Err(note) => Observed::partial(
                    FirmwareInfo {
                        kind: FirmwareKind::Uefi,
                        secure_boot_capable: TriState::Unknown,
                        secure_boot_enabled: TriState::Unknown,
                    },
                    Some(note),
                ),
            }
        }
        Err(RegReadError::AccessDenied) => Observed::partial(
            FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Unknown,
                secure_boot_enabled: TriState::Unknown,
            },
            Some("access denied reading SecureBoot\\State registry key".to_owned()),
        ),
        Err(RegReadError::Win32(code)) => Observed::partial(
            FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Unknown,
                secure_boot_enabled: TriState::Unknown,
            },
            Some(format!("SecureBoot\\State registry read error {code}")),
        ),
        Err(_) => Observed::partial(
            FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Unknown,
                secure_boot_enabled: TriState::Unknown,
            },
            Some("SecureBoot\\State registry read failed".to_owned()),
        ),
    }
}

/// Probes the UEFI `SecureBoot` global variable (`{8be4df61-93ca-11d2-aa0d-00e098032b8c}`).
/// Returns `Ok(Some(bool))` if read, `Ok(None)` if firmware does not expose SecureBoot (`ERROR_ENVVAR_NOT_FOUND`),
/// or `Err(reason)` if privilege is lacking or another Win32 error occurred.
fn probe_uefi_secure_boot_var() -> Result<Option<bool>, String> {
    let name = to_wide_null("SecureBoot").map_err(|_| "invalid variable name".to_owned())?;
    let guid = to_wide_null("{8be4df61-93ca-11d2-aa0d-00e098032b8c}").map_err(|_| "invalid guid".to_owned())?;
    let mut val: u8 = 0;
    // SAFETY: `name` and `guid` are NUL-terminated; `val` is a 1-byte output buffer.
    let len = unsafe {
        GetFirmwareEnvironmentVariableW(name.as_ptr(), guid.as_ptr(), ptr::addr_of_mut!(val).cast::<c_void>(), 1)
    };
    if len > 0 {
        return Ok(Some(val != 0));
    }
    // SAFETY: thread-local error code.
    let err = unsafe { GetLastError() };
    if err == ERROR_ENVVAR_NOT_FOUND {
        Ok(None)
    } else if err == ERROR_PRIVILEGE_NOT_HELD || err == ERROR_ACCESS_DENIED {
        Err("SecureBoot registry absent and SeSystemEnvironmentPrivilege not held".to_owned())
    } else {
        Err(format!("GetFirmwareEnvironmentVariableW error {err}"))
    }
}

// ---------------------------------------------------------------------------------------------------------
// OS section: Hostname, OsDetail, Activation (IN-12), Directory Join, Pending Reboot, Timezone, Capabilities
// ---------------------------------------------------------------------------------------------------------

fn collect_os_inventory_inner(
    boot_time_ms: u64,
    cached_hw: Option<&HardwareInventory>,
    cached_bl_cap: Option<Capability>,
) -> OsInventory {
    let hostname = read_windows_hostname();
    let os = read_windows_os_detail();
    let activation = collect_os_activation();
    let join = collect_directory_join();
    let pending_reboot = collect_pending_reboot();
    let timezone = read_windows_timezone_detailed();
    let capabilities = probe_windows_capabilities(cached_hw, cached_bl_cap);

    let mut inv = OsInventory {
        hostname,
        os,
        activation,
        join,
        boot_time_ms: Observed::ok(boot_time_ms),
        pending_reboot,
        timezone,
        capabilities,
    };
    inv.canonicalize();
    inv
}

/// Reads the machine's DNS hostname via `GetComputerNameExW(ComputerNameDnsHostname)`.
#[must_use]
pub fn read_windows_hostname() -> String {
    let mut len: u32 = 256;
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has length `len`.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsHostname, buf.as_mut_ptr(), &mut len) };
    if ok != 0 && len > 0 {
        let trimmed = sanitize_text(&String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())]), 255);
        if !trimmed.is_empty() {
            return trimmed;
        }
    }
    "windows-host".to_owned()
}

/// Reads detailed Windows OS identity (name, version, display_version, build, UBR, edition, arch).
#[must_use]
pub fn read_windows_os_detail() -> OsDetail {
    const CV_KEY: &str = r"SOFTWARE\Microsoft\Windows NT\CurrentVersion";
    let arch = read_native_arch();

    let reg_product_name = read_hklm_string(CV_KEY, "ProductName").ok().flatten();
    let installation_type = read_hklm_string(CV_KEY, "InstallationType").ok().flatten();
    let reg_build = read_hklm_string(CV_KEY, "CurrentBuildNumber")
        .ok()
        .flatten()
        .or_else(|| read_hklm_string(CV_KEY, "CurrentBuild").ok().flatten());
    let ubr = read_hklm_u32(CV_KEY, "UBR").ok().flatten();
    let major = read_hklm_u32(CV_KEY, "CurrentMajorVersionNumber").ok().flatten();
    let minor = read_hklm_u32(CV_KEY, "CurrentMinorVersionNumber").ok().flatten();
    let display_version = read_hklm_string(CV_KEY, "DisplayVersion")
        .ok()
        .flatten()
        .or_else(|| read_hklm_string(CV_KEY, "ReleaseId").ok().flatten());
    let edition = read_hklm_string(CV_KEY, "EditionID").ok().flatten();

    // WMI `Win32_OperatingSystem.Caption` gives the authoritative Windows 11 / Server product name.
    let wmi_caption = wmi::query_rows(
        r"root\cimv2",
        "SELECT Caption FROM Win32_OperatingSystem",
        &["Caption"],
        1,
        DEFAULT_WMI_TIMEOUT,
    )
    .ok()
    .and_then(|rows| rows.first().and_then(|r| r.get_str("Caption").map(str::to_owned)));

    let build = sanitize_opt_text(reg_build.as_deref(), 128).unwrap_or_default();
    let build_num = build.parse::<u32>().ok();
    let name = synthesize_windows_product_name(
        wmi_caption.as_deref(),
        reg_product_name.as_deref(),
        installation_type.as_deref(),
        build_num,
    );
    let version = synthesize_windows_version(major, minor, &build);

    OsDetail {
        family: OsFamily::Windows,
        name,
        version,
        display_version: sanitize_opt_text(display_version.as_deref(), 64),
        build,
        ubr,
        edition: sanitize_opt_text(edition.as_deref(), 128).unwrap_or_default(),
        arch,
    }
}

/// Converts [`OsDetail`] into `hello.os` (`OsInfo`, `PR-65`).
#[must_use]
pub fn read_windows_hello_os_info() -> OsInfo {
    let detail = read_windows_os_detail();
    OsInfo {
        family: detail.family,
        name: detail.name,
        version: detail.version,
        build: detail.build,
        edition: detail.edition,
        arch: detail.arch,
    }
}

fn collect_os_activation() -> Observed<OsActivation> {
    // IN-12: NEVER select PartialProductKey, ProductKeyID, or DigitalProductId.
    const WINDOWS_APP_ID: &str = "55c92734-d682-4d71-98e3-d6ec3f16059f";
    let wql = format!(
        "SELECT Name, Description, LicenseStatus, ProductKeyChannel FROM SoftwareLicensingProduct WHERE ApplicationID = '{WINDOWS_APP_ID}'"
    );
    match wmi::query_rows(
        r"root\cimv2",
        &wql,
        &["Name", "Description", "LicenseStatus", "ProductKeyChannel"],
        64,
        DEFAULT_WMI_TIMEOUT,
    ) {
        Ok(rows) => {
            let mapped: Vec<RawLicenseRow> = rows
                .into_iter()
                .map(|r| RawLicenseRow {
                    name: r.get_str("Name").map(str::to_owned),
                    description: r.get_str("Description").map(str::to_owned),
                    license_status: r.get_u32("LicenseStatus"),
                    product_key_channel: r.get_str("ProductKeyChannel").map(str::to_owned),
                })
                .collect();
            match select_windows_activation(&mapped) {
                Some(act) => Observed::ok(act),
                None => Observed::unavailable(Some("no active Windows SoftwareLicensingProduct row found".to_owned())),
            }
        }
        Err(err) => map_wmi_err_to_observed(err, "SoftwareLicensingProduct"),
    }
}

fn read_dns_domain_name() -> Option<String> {
    let mut len: u32 = 256;
    let mut buf = vec![0u16; len as usize];
    // SAFETY: `buf` has length `len`.
    let ok = unsafe { GetComputerNameExW(ComputerNameDnsDomain, buf.as_mut_ptr(), &mut len) };
    if ok != 0 && len > 0 {
        sanitize_opt_text(Some(&String::from_utf16_lossy(&buf[..(len as usize).min(buf.len())])), 255)
    } else {
        None
    }
}

fn collect_directory_join() -> Observed<DirectoryJoin> {
    let mut name_ptr: *mut u16 = ptr::null_mut();
    let mut join_status: NETSETUP_JOIN_STATUS = 0;
    // SAFETY: `name_ptr` and `join_status` are valid output pointers; `name_ptr` freed by `OwnedNetApiBuf`.
    let net_rc = unsafe { NetGetJoinInformation(ptr::null(), &mut name_ptr, &mut join_status) };
    let _net_guard = OwnedNetApiBuf(name_ptr);

    let ad_join = if net_rc == ERROR_SUCCESS {
        // SAFETY: `name_ptr` is NUL-terminated UTF-16 allocated by `NetGetJoinInformation`.
        let name = unsafe { wide_ptr_to_string(name_ptr, 256) }.unwrap_or_default();
        if join_status == NetSetupDomainName {
            let full_domain = read_dns_domain_name().unwrap_or(name);
            Some(RawDomainJoin::Domain(full_domain))
        } else if join_status == NetSetupWorkgroupName {
            Some(RawDomainJoin::Workgroup(name))
        } else if join_status == NetSetupUnjoined {
            Some(RawDomainJoin::Unjoined)
        } else {
            Some(RawDomainJoin::Unknown)
        }
    } else {
        None
    };

    // Query Microsoft Entra ID device join (`NetGetAadJoinInformation`). Never read user email or certificates (IN-12).
    let mut aad_ptr: *mut DSREG_JOIN_INFO = ptr::null_mut();
    // SAFETY: `aad_ptr` receives optional heap struct freed by `OwnedAadJoinInfo`.
    let aad_hr = unsafe { NetGetAadJoinInformation(ptr::null(), &mut aad_ptr) };
    let _aad_guard = OwnedAadJoinInfo(aad_ptr);

    let (aad_joined, aad_tenant_id) = if aad_hr >= 0 && !aad_ptr.is_null() {
        // SAFETY: `aad_ptr` is non-null and valid until `_aad_guard` drops.
        let info = unsafe { &*aad_ptr };
        if info.joinType == DSREG_DEVICE_JOIN {
            // SAFETY: `pszTenantId` is null or NUL-terminated UTF-16 inside `DSREG_JOIN_INFO`.
            let tid = unsafe { wide_ptr_to_string(info.pszTenantId, 128) };
            (true, tid)
        } else {
            (false, None)
        }
    } else {
        (false, None)
    };

    if ad_join.is_none() && aad_hr < 0 {
        if net_rc == ERROR_ACCESS_DENIED {
            return Observed::access_denied(Some("NetGetJoinInformation access denied".to_owned()));
        }
        return Observed::unavailable(Some(format!(
            "NetGetJoinInformation failed ({net_rc}) and NetGetAadJoinInformation failed (0x{:08x})",
            aad_hr as u32
        )));
    }

    Observed::ok(combine_directory_join(ad_join, aad_joined, aad_tenant_id.as_deref()))
}

/// Probes all standard Windows pending-reboot indicators in `HKLM` (`P1.6d`, `IN-1`, `IN-3`).
#[must_use]
pub fn collect_pending_reboot() -> Observed<PendingReboot> {
    let map_reg_err = |err: RegReadError| match err {
        RegReadError::AccessDenied => ProbeError::AccessDenied,
        _ => ProbeError::Unavailable,
    };

    // 1. Component-Based Servicing (`RebootPending`, `RebootInProgress`, `PackagesPending`).
    let cbs = (|| -> Result<bool, ProbeError> {
        for sub in [
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootInProgress",
            r"SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\PackagesPending",
        ] {
            if hklm_key_exists(sub).map_err(map_reg_err)? {
                return Ok(true);
            }
        }
        Ok(false)
    })();

    // 2. Windows Update (`RebootRequired`).
    let wu = hklm_key_exists(r"SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired")
        .map_err(map_reg_err);

    // 3. Session Manager `PendingFileRenameOperations` (non-empty REG_MULTI_SZ).
    let file_rename =
        read_hklm_multi_sz(r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations")
            .map(|opt| opt.is_some_and(|v| !v.is_empty()))
            .map_err(map_reg_err);

    // 4. Pending computer rename (`ActiveComputerName` != `ComputerName`).
    let computer_rename = (|| -> Result<bool, ProbeError> {
        let active =
            read_hklm_string(r"SYSTEM\CurrentControlSet\Control\ComputerName\ActiveComputerName", "ComputerName")
                .map_err(map_reg_err)?;
        let pending = read_hklm_string(r"SYSTEM\CurrentControlSet\Control\ComputerName\ComputerName", "ComputerName")
            .map_err(map_reg_err)?;
        Ok(match (active, pending) {
            (Some(a), Some(p)) => !a.trim().eq_ignore_ascii_case(p.trim()),
            _ => false,
        })
    })();

    // 5. Pending domain join (`Netlogon\JoinDomain` or `AvoidSpnSet`).
    let domain_join = (|| -> Result<bool, ProbeError> {
        for sub in [
            r"SYSTEM\CurrentControlSet\Services\Netlogon\JoinDomain",
            r"SYSTEM\CurrentControlSet\Services\Netlogon\AvoidSpnSet",
        ] {
            if hklm_key_exists(sub).map_err(map_reg_err)? {
                return Ok(true);
            }
        }
        Ok(false)
    })();

    // 6. Other (`UpdateExeVolatile` != 0 or `PendingFileRenameOperations2` non-empty).
    let other = (|| -> Result<bool, ProbeError> {
        if read_hklm_u32(r"SOFTWARE\Microsoft\Updates", "UpdateExeVolatile")
            .map_err(map_reg_err)?
            .is_some_and(|v| v != 0)
        {
            return Ok(true);
        }
        let pfr2 =
            read_hklm_multi_sz(r"SYSTEM\CurrentControlSet\Control\Session Manager", "PendingFileRenameOperations2")
                .map_err(map_reg_err)?;
        Ok(pfr2.is_some_and(|v| !v.is_empty()))
    })();

    combine_pending_reboot(&[
        (PendingRebootReason::Cbs, cbs),
        (PendingRebootReason::WindowsUpdate, wu),
        (PendingRebootReason::FileRename, file_rename),
        (PendingRebootReason::ComputerRename, computer_rename),
        (PendingRebootReason::DomainJoin, domain_join),
        (PendingRebootReason::Other, other),
    ])
}

/// Reads the machine's current UTC offset and mapped IANA timezone via `GetDynamicTimeZoneInformation`.
#[must_use]
pub fn read_windows_timezone_detailed() -> Timezone {
    // SAFETY: zero-initialized `DYNAMIC_TIME_ZONE_INFORMATION` output buffer.
    let mut dtzi: DYNAMIC_TIME_ZONE_INFORMATION = unsafe { mem::zeroed() };
    // SAFETY: `dtzi` is a valid output buffer for `GetDynamicTimeZoneInformation`.
    let mode = unsafe { GetDynamicTimeZoneInformation(&mut dtzi) };
    let extra_bias: i64 = match mode {
        1 => i64::from(dtzi.StandardBias),
        2 => i64::from(dtzi.DaylightBias),
        _ => 0,
    };
    let total_min = i64::from(dtzi.Bias).saturating_add(extra_bias);
    let key_end = dtzi.TimeZoneKeyName.iter().position(|&u| u == 0).unwrap_or(dtzi.TimeZoneKeyName.len());
    let key_name = String::from_utf16_lossy(&dtzi.TimeZoneKeyName[..key_end]);
    build_windows_timezone(total_min, if key_name.is_empty() { None } else { Some(&key_name) })
}

// ---------------------------------------------------------------------------------------------------------
// D-9 / PR-67 capability probes
// ---------------------------------------------------------------------------------------------------------

/// Probes all seven D-9 / PR-67 Windows capability flags (`conpty`, `ps_version`, `defender_modern`,
/// `security_center2`, `wua_com`, `bitlocker`, `tpm`).
#[must_use]
pub fn probe_windows_capabilities(
    cached_hw: Option<&HardwareInventory>,
    cached_bl_cap: Option<Capability>,
) -> BTreeMap<String, Capability> {
    let mut caps = BTreeMap::new();

    // 1. `conpty`: runtime check for `CreatePseudoConsole` export in `kernel32.dll` (D-9).
    caps.insert("conpty".to_owned(), probe_conpty_capability());

    // 2. `ps_version`: trusted PowerShell 5.1 binary + registry engine version.
    caps.insert("ps_version".to_owned(), probe_powershell_capability());

    // 3. `defender_modern`: `root\Microsoft\Windows\Defender` WMI namespace.
    caps.insert(
        "defender_modern".to_owned(),
        probe_wmi_capability(
            r"root\Microsoft\Windows\Defender",
            "SELECT AMServiceEnabled FROM MSFT_MpComputerStatus",
            &["AMServiceEnabled"],
            "Defender WMI",
        ),
    );

    // 4. `security_center2`: `root\SecurityCenter2` (client Windows; not applicable on Windows Server).
    caps.insert(
        "security_center2".to_owned(),
        probe_wmi_capability(
            r"root\SecurityCenter2",
            "SELECT displayName FROM AntiVirusProduct",
            &["displayName"],
            "SecurityCenter2 WMI",
        ),
    );

    // 5. `wua_com`: Windows Update Agent `CLSID_UpdateSession` COM availability.
    caps.insert("wua_com".to_owned(), probe_wua_com_capability());

    // 6. `bitlocker`: reuse hardware BitLocker probe if available, otherwise probe namespace.
    let bl_cap = match cached_bl_cap {
        Some(c) => c,
        None => probe_wmi_capability(
            r"root\CIMV2\Security\MicrosoftVolumeEncryption",
            "SELECT DeviceID FROM Win32_EncryptableVolume",
            &["DeviceID"],
            "BitLocker WMI",
        ),
    };
    caps.insert("bitlocker".to_owned(), bl_cap);

    // 7. `tpm`: reuse hardware TPM observation if available, otherwise run `collect_tpm_info()` so
    // `collect_hardware_and_os` and standalone `collect_os_inventory` always produce identical output.
    let tpm_cap = match cached_hw.map(|h| &h.tpm) {
        Some(obs) => capability_from_tpm_observed(obs),
        None => capability_from_tpm_observed(&collect_tpm_info()),
    };
    caps.insert("tpm".to_owned(), tpm_cap);

    sanitize_capabilities(caps)
}

fn capability_from_tpm_observed(obs: &Observed<TpmInfo>) -> Capability {
    match (obs.status, &obs.value) {
        (ObservationStatus::Ok | ObservationStatus::Partial, Some(tpm)) if tpm.present => {
            Capability { available: true, value: tpm.spec_version.clone(), detail: None }
        }
        (ObservationStatus::Ok | ObservationStatus::Partial, Some(_)) => {
            Capability { available: false, value: None, detail: Some("no TPM device present".to_owned()) }
        }
        _ => Capability {
            available: false,
            value: None,
            detail: obs.detail.clone().or_else(|| Some("TPM state unavailable".to_owned())),
        },
    }
}

fn probe_conpty_capability() -> Capability {
    let Ok(kernel32) = to_wide_null("kernel32.dll") else {
        return Capability { available: false, value: None, detail: Some("kernel32 lookup failed".to_owned()) };
    };
    // SAFETY: `kernel32.dll` is always loaded in every Win32 process; `GetModuleHandleW` does not increment refcount.
    let hmod = unsafe { GetModuleHandleW(kernel32.as_ptr()) };
    if hmod.is_null() {
        return Capability { available: false, value: None, detail: Some("kernel32 handle unavailable".to_owned()) };
    }
    // SAFETY: NUL-terminated ASCII export name; checking pointer non-null proves ConPTY API presence.
    let proc = unsafe { GetProcAddress(hmod, c"CreatePseudoConsole".as_ptr().cast::<u8>()) };
    if proc.is_some() {
        Capability { available: true, value: None, detail: None }
    } else {
        Capability { available: false, value: None, detail: Some("CreatePseudoConsole export not present".to_owned()) }
    }
}

fn probe_powershell_capability() -> Capability {
    if resolve_trusted_interpreter(Interpreter::Powershell).is_err() {
        return Capability {
            available: false,
            value: None,
            detail: Some("Windows PowerShell 5.1 binary missing or failed custody check".to_owned()),
        };
    }
    let version = read_hklm_string(r"SOFTWARE\Microsoft\PowerShell\3\PowerShellEngine", "PowerShellVersion")
        .ok()
        .flatten()
        .or_else(|| {
            read_hklm_string(r"SOFTWARE\Microsoft\PowerShell\1\PowerShellEngine", "PowerShellVersion").ok().flatten()
        });
    Capability { available: true, value: sanitize_opt_text(version.as_deref(), 64), detail: None }
}

fn probe_wmi_capability(namespace: &str, wql: &str, props: &[&str], label: &str) -> Capability {
    match wmi::query_rows(namespace, wql, props, 1, DEFAULT_WMI_TIMEOUT) {
        Ok(_) => Capability { available: true, value: None, detail: None },
        Err(err) => Capability { available: false, value: None, detail: Some(sanitize_text(&err.detail(label), 256)) },
    }
}

fn probe_wua_com_capability() -> Capability {
    match wmi::probe_com_clsid_available(CLSID_UPDATE_SESSION, DEFAULT_WMI_TIMEOUT) {
        Ok(true) => Capability { available: true, value: None, detail: None },
        Ok(false) => Capability {
            available: false,
            value: None,
            detail: Some("WUA UpdateSession COM class not registered".to_owned()),
        },
        Err(err) => {
            Capability { available: false, value: None, detail: Some(sanitize_text(&err.detail("WUA COM"), 256)) }
        }
    }
}
