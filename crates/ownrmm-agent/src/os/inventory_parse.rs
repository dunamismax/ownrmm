//! Portable, zero-`unsafe` parsing, normalization, capping, and canonical hashing for the `hardware` and
//! `os` inventory sections (`P1.6d` Session 1, `IN-1` to `IN-15`, `PR-65` to `PR-68`, `D-9`, `D-20`).
//!
//! All binary/text decoding (SMBIOS tables, BIOS release dates, CPU identifiers, WMI storage/SMART/BitLocker/
//! TPM/licensing rows, pending-reboot probes, directory join state, Windows-to-IANA timezones, and bounds
//! enforcement) lives here so it compiles and is thoroughly unit-tested on every platform.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_proto::channel::{Capability, Timezone};
use ownrmm_proto::encoding::{Id, Sha256Hex};
use ownrmm_proto::inventory::{
    ActivationStatus, BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume,
    DirectoryJoin, DiskMediaType, HardwareInventory, INVENTORY_CHUNK_BYTES, INVENTORY_MAX_SECTION_BYTES,
    InventorySection, InventorySectionData, JoinKind, LicenseChannel, MAX_DISKS, MAX_VOLUMES, Observed, OsActivation,
    OsInventory, PendingReboot, PendingRebootReason, PhysicalDisk, SmartStatus, TpmInfo, TriState, VolumeInfo,
    decode_canonical_section, section_hash,
};

/// Maximum SMBIOS structures parsed from a firmware table (bounds malformed tables).
const MAX_SMBIOS_STRUCTURES: usize = 4_096;

/// Maximum raw SMBIOS table size accepted (`4 MiB`).
pub const MAX_SMBIOS_TABLE_BYTES: usize = 4 * 1024 * 1024;

/// Required D-9 / PR-67 capability keys reported in `os.capabilities` and `hello.capabilities`.
pub const D9_CAPABILITY_KEYS: [&str; 7] =
    ["bitlocker", "conpty", "defender_modern", "ps_version", "security_center2", "tpm", "wua_com"];

/// A canonicalized, validated, and hashed inventory section ready for chunking or inspection (`IN-5`..`IN-8`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FinalizedSection {
    /// Section identifier (`hardware`, `os`, etc.).
    pub section: InventorySection,
    /// Canonical JSON UTF-8 bytes (verified <= `INVENTORY_MAX_SECTION_BYTES`).
    pub canonical_bytes: Vec<u8>,
    /// Domain-separated SHA-256 hash (`IN-6`).
    pub section_sha256: Sha256Hex,
    /// Number of `INVENTORY_CHUNK_BYTES` (32 KiB) chunks required (`IN-8`).
    pub chunk_count: u16,
}

/// Canonicalizes, validates, encodes, round-trip verifies (`IN-7`), and hashes one inventory section.
///
/// # Errors
///
/// Returns a descriptive error string if validation, canonical encoding, size cap, or round-trip fails.
pub fn finalize_section(mut data: InventorySectionData) -> Result<FinalizedSection, String> {
    let section = data.section();
    data.canonicalize();
    data.validate().map_err(|e| format!("inventory `{}` failed schema validation: {e}", section.as_str()))?;
    let canonical_bytes = data
        .canonical_bytes()
        .map_err(|e| format!("inventory `{}` failed canonical encoding: {e}", section.as_str()))?;
    if canonical_bytes.is_empty() || canonical_bytes.len() > INVENTORY_MAX_SECTION_BYTES {
        return Err(format!(
            "inventory `{}` canonical size {} outside 1..={INVENTORY_MAX_SECTION_BYTES}",
            section.as_str(),
            canonical_bytes.len()
        ));
    }
    // Verify strict IN-7 round-trip before returning.
    let _verified = decode_canonical_section(section, &canonical_bytes)
        .map_err(|e| format!("inventory `{}` failed IN-7 canonical round-trip: {e}", section.as_str()))?;
    let section_sha256 = section_hash(section, &canonical_bytes);
    let chunks_usize = canonical_bytes.len().div_ceil(INVENTORY_CHUNK_BYTES);
    let chunk_count = u16::try_from(chunks_usize)
        .map_err(|_| format!("inventory `{}` chunk count overflowed u16", section.as_str()))?;
    Ok(FinalizedSection { section, canonical_bytes, section_sha256, chunk_count })
}

/// Strips NUL bytes, replaces ASCII control characters (`\r`, `\n`, `\t`) with spaces, trims outer
/// whitespace, and truncates safely on a UTF-8 character boundary to at most `max_bytes` bytes (`IN-2`).
#[must_use]
pub fn sanitize_text(raw: &str, max_bytes: usize) -> String {
    if max_bytes == 0 {
        return String::new();
    }
    let cleaned: String = raw
        .chars()
        .filter(|&c| c != '\0')
        .map(|c| match c {
            '\r' | '\n' | '\t' => ' ',
            other if other.is_control() => ' ',
            other => other,
        })
        .collect();
    let trimmed = cleaned.trim();
    truncate_utf8(trimmed, max_bytes).to_owned()
}

/// Sanitizes optional endpoint text, returning `None` when absent or empty after trimming (`IN-2`).
#[must_use]
pub fn sanitize_opt_text(raw: Option<&str>, max_bytes: usize) -> Option<String> {
    let text = raw?;
    let clean = sanitize_text(text, max_bytes);
    if clean.is_empty() { None } else { Some(clean) }
}

/// Truncates `s` to the longest valid UTF-8 prefix whose byte length is at most `max_bytes`.
#[must_use]
pub fn truncate_utf8(s: &str, max_bytes: usize) -> &str {
    if s.len() <= max_bytes {
        return s;
    }
    let mut end = max_bytes;
    while end > 0 && !s.is_char_boundary(end) {
        end -= 1;
    }
    &s[..end]
}

// ---------------------------------------------------------------------------------------------------------
// SMBIOS (DMTF DSP0134) raw table parser
// ---------------------------------------------------------------------------------------------------------

/// Parsed physical identity, BIOS release info, and memory slot counts extracted from SMBIOS (`RSMB`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SmbiosData {
    /// Type 1 System Manufacturer.
    pub manufacturer: Option<String>,
    /// Type 1 System Product Name.
    pub model: Option<String>,
    /// Type 1 System Serial Number.
    pub serial_number: Option<String>,
    /// Type 0 BIOS Vendor.
    pub bios_vendor: Option<String>,
    /// Type 0 BIOS Version.
    pub bios_version: Option<String>,
    /// Type 0 BIOS Release Date parsed as UTC midnight Unix ms (`PR-15`).
    pub bios_release_date_ms: Option<u64>,
    /// Sum of Type 16 Physical Memory Array `Number of Memory Devices` for System Memory (`Use == 0x03`).
    pub memory_slots_total: Option<u16>,
    /// Count of populated Type 17 Memory Devices (`Size != 0`) belonging to System Memory arrays.
    pub memory_slots_used: Option<u16>,
    /// Type 4 Processor max speed (MHz) fallback when registry `~MHz` is absent.
    pub cpu_max_clock_mhz: Option<u32>,
}

/// Parses a Windows `GetSystemFirmwareTable(RSMB, 0, ...)` `RawSMBIOSData` buffer.
///
/// Returns `None` if the buffer is shorter than the 8-byte `RawSMBIOSData` header or exceeds
/// [`MAX_SMBIOS_TABLE_BYTES`]. Malformed trailing records stop cleanly without panicking.
#[must_use]
pub fn parse_smbios_table(raw: &[u8]) -> Option<SmbiosData> {
    if raw.len() < 8 || raw.len() > MAX_SMBIOS_TABLE_BYTES {
        return None;
    }
    let declared_len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let table_end = 8usize.saturating_add(declared_len).min(raw.len());
    let table = &raw[8..table_end];

    let mut out = SmbiosData::default();
    let mut system_mem_array_handles: BTreeSet<u16> = BTreeSet::new();
    let mut slots_total_acc: u32 = 0;
    let mut saw_system_array = false;
    let mut populated_in_system_arrays: u32 = 0;
    let mut populated_any: u32 = 0;
    let mut saw_any_type17 = false;
    let mut type17_records: Vec<(u16, bool)> = Vec::new();

    let mut pos = 0usize;
    let mut count = 0usize;
    while pos + 4 <= table.len() && count < MAX_SMBIOS_STRUCTURES {
        count += 1;
        let struct_type = table[pos];
        let formatted_len = table[pos + 1] as usize;
        let handle = u16::from_le_bytes([table[pos + 2], table[pos + 3]]);
        if formatted_len < 4 || pos.saturating_add(formatted_len) > table.len() {
            break;
        }
        let formatted = &table[pos..pos + formatted_len];

        // Unformatted string-set follows the formatted section and ends with a double NUL (`0x00, 0x00`).
        let mut cursor = pos + formatted_len;
        let mut strings: Vec<&[u8]> = Vec::new();
        if cursor + 2 <= table.len() && table[cursor] == 0 && table[cursor + 1] == 0 {
            cursor += 2;
        } else {
            while cursor < table.len() {
                if table[cursor] == 0 {
                    cursor += 1;
                    break;
                }
                let start = cursor;
                while cursor < table.len() && table[cursor] != 0 {
                    cursor += 1;
                }
                strings.push(&table[start..cursor]);
                if cursor < table.len() {
                    cursor += 1; // skip string NUL terminator
                }
                if cursor < table.len() && table[cursor] == 0 {
                    cursor += 1; // skip double-NUL section terminator
                    break;
                }
            }
        }

        let str_at = |offset: usize, max_bytes: usize| -> Option<String> {
            let idx = *formatted.get(offset)? as usize;
            if idx == 0 {
                return None;
            }
            let bytes = *strings.get(idx - 1)?;
            let text = String::from_utf8_lossy(bytes);
            sanitize_opt_text(Some(&text), max_bytes)
        };

        match struct_type {
            // Type 0: BIOS Information (DMTF DSP0134 §7.1)
            0 => {
                if out.bios_vendor.is_none() {
                    out.bios_vendor = str_at(4, 128);
                }
                if out.bios_version.is_none() {
                    out.bios_version = str_at(5, 128);
                }
                if out.bios_release_date_ms.is_none()
                    && let Some(date_str) = str_at(8, 64)
                {
                    out.bios_release_date_ms = parse_bios_release_date_ms(&date_str);
                }
            }
            // Type 1: System Information (DMTF DSP0134 §7.2)
            1 => {
                if out.manufacturer.is_none() {
                    out.manufacturer = str_at(4, 128);
                }
                if out.model.is_none() {
                    out.model = str_at(5, 128);
                }
                if out.serial_number.is_none() {
                    out.serial_number = str_at(7, 128);
                }
            }
            // Type 4: Processor Information (DMTF DSP0134 §7.5)
            4 => {
                if out.cpu_max_clock_mhz.is_none() && formatted.len() >= 0x18 {
                    let max_mhz = u16::from_le_bytes([formatted[0x14], formatted[0x15]]);
                    let cur_mhz = u16::from_le_bytes([formatted[0x16], formatted[0x17]]);
                    let chosen = if max_mhz > 0 { max_mhz } else { cur_mhz };
                    if chosen > 0 {
                        out.cpu_max_clock_mhz = Some(u32::from(chosen));
                    }
                }
            }
            // Type 16: Physical Memory Array (DMTF DSP0134 §7.17)
            16 if formatted.len() >= 15 => {
                let mem_use = formatted[5];
                // 0x03 = System Memory
                if mem_use == 0x03 {
                    saw_system_array = true;
                    system_mem_array_handles.insert(handle);
                    let num_devices = u16::from_le_bytes([formatted[13], formatted[14]]);
                    slots_total_acc = slots_total_acc.saturating_add(u32::from(num_devices));
                }
            }
            // Type 17: Memory Device (DMTF DSP0134 §7.18)
            17 if formatted.len() >= 14 => {
                saw_any_type17 = true;
                let array_handle = u16::from_le_bytes([formatted[4], formatted[5]]);
                let size_word = u16::from_le_bytes([formatted[12], formatted[13]]);
                let populated = if size_word == 0 || size_word == 0xFFFF {
                    false
                } else if size_word == 0x7FFF {
                    // Extended size at offset 0x1C..0x20 (in MiB)
                    formatted.get(0x1C..0x20).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]) > 0).unwrap_or(true)
                } else {
                    true
                };
                type17_records.push((array_handle, populated));
            }
            // Type 127: End-of-Table
            127 => break,
            _ => {}
        }

        pos = cursor;
    }

    if saw_system_array && slots_total_acc > 0 {
        out.memory_slots_total = Some(u16::try_from(slots_total_acc).unwrap_or(u16::MAX));
    }
    if saw_any_type17 {
        for (array_handle, populated) in type17_records {
            if populated {
                populated_any = populated_any.saturating_add(1);
                if system_mem_array_handles.contains(&array_handle) {
                    populated_in_system_arrays = populated_in_system_arrays.saturating_add(1);
                }
            }
        }
        let used = if saw_system_array { populated_in_system_arrays } else { populated_any };
        out.memory_slots_used = Some(u16::try_from(used).unwrap_or(u16::MAX));
    }

    Some(out)
}

/// Parses an SMBIOS / Windows BIOS release date (`MM/DD/YYYY`, `MM/DD/YY`, or `YYYY-MM-DD`) into UTC
/// midnight Unix milliseconds (`PR-15`). Returns `None` for invalid dates or dates before 1970-01-01.
#[must_use]
pub fn parse_bios_release_date_ms(raw: &str) -> Option<u64> {
    let trimmed = raw.trim();
    let (year, month, day) = if let Some((m, rest)) = trimmed.split_once('/') {
        let (d, y) = rest.split_once('/')?;
        let month: u32 = m.trim().parse().ok()?;
        let day: u32 = d.trim().parse().ok()?;
        let y_trim = y.trim();
        let year: i32 = match y_trim.len() {
            4 => y_trim.parse().ok()?,
            2 => {
                let yy: i32 = y_trim.parse().ok()?;
                if yy <= 79 { 2000 + yy } else { 1900 + yy }
            }
            _ => return None,
        };
        (year, month, day)
    } else if let Some((y, rest)) = trimmed.split_once('-') {
        let (m, d) = rest.split_once('-')?;
        if y.trim().len() != 4 {
            return None;
        }
        let year: i32 = y.trim().parse().ok()?;
        let month: u32 = m.trim().parse().ok()?;
        let day: u32 = d.trim().parse().ok()?;
        (year, month, day)
    } else {
        return None;
    };

    civil_utc_midnight_ms(year, month, day)
}

/// Converts a validated Gregorian calendar date `(year, month, day)` to UTC midnight Unix milliseconds.
///
/// Rejects dates before `1970-01-01`, years past `9999`, or out-of-range months/days (including leap years).
#[must_use]
pub fn civil_utc_midnight_ms(year: i32, month: u32, day: u32) -> Option<u64> {
    if !(1970..=9999).contains(&year) || !(1..=12).contains(&month) {
        return None;
    }
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if is_leap => 29,
        2 => 28,
        _ => return None,
    };
    if day == 0 || day > max_day {
        return None;
    }
    // Howard Hinnant's civil-to-days algorithm (exact integer arithmetic, proleptic Gregorian calendar).
    let y = i64::from(year) - i64::from(month <= 2);
    let era = y.div_euclid(400);
    let yoe = y.rem_euclid(400);
    let m = i64::from(month);
    let doy = (153 * (m + if m > 2 { -3 } else { 9 }) + 2) / 5 + i64::from(day) - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    let days_since_epoch = era * 146_097 + doe - 719_468;
    if days_since_epoch < 0 {
        return None;
    }
    u64::try_from(days_since_epoch).ok()?.checked_mul(86_400_000)
}

// ---------------------------------------------------------------------------------------------------------
// CPU identifier parser
// ---------------------------------------------------------------------------------------------------------

/// Extracts `(family, model_id, stepping)` from Windows Registry `CentralProcessor\0\Identifier`.
///
/// Handles both x86/x64 strings (`"Intel64 Family 6 Model 154 Stepping 3"`, `"AMD64 Family 25 Model 97
/// Stepping 2"`) and ARM64 strings (`"ARMv8 (64-bit) Family 8 Model D05 Revision 1"`).
#[must_use]
pub fn parse_cpu_identifier(identifier: &str) -> (Option<u32>, Option<u32>, Option<u32>) {
    let tokens: Vec<&str> = identifier.split_whitespace().collect();
    let mut family = None;
    let mut model_id = None;
    let mut stepping = None;

    let parse_num = |tok: &str| -> Option<u32> {
        let stripped = tok.trim_end_matches([',', ';']);
        if stripped.is_empty() {
            return None;
        }
        if let Some(hex) = stripped.strip_prefix("0x").or_else(|| stripped.strip_prefix("0X")) {
            return u32::from_str_radix(hex, 16).ok();
        }
        if stripped.bytes().all(|b| b.is_ascii_digit()) {
            stripped.parse::<u32>().ok()
        } else if stripped.bytes().all(|b| b.is_ascii_hexdigit()) {
            u32::from_str_radix(stripped, 16).ok()
        } else {
            None
        }
    };

    for pair in tokens.windows(2) {
        let key = pair[0];
        let val = pair[1];
        if key.eq_ignore_ascii_case("Family") {
            family = parse_num(val);
        } else if key.eq_ignore_ascii_case("Model") {
            model_id = parse_num(val);
        } else if key.eq_ignore_ascii_case("Stepping") || key.eq_ignore_ascii_case("Revision") {
            stepping = parse_num(val);
        }
    }

    (family, model_id, stepping)
}

// ---------------------------------------------------------------------------------------------------------
// Physical disks & SMART mapping
// ---------------------------------------------------------------------------------------------------------

/// Maps `MSFT_PhysicalDisk.BusType` / `STORAGE_BUS_TYPE` numeric codes to canonical interface names.
#[must_use]
pub const fn bus_type_name(bus_type: u16) -> &'static str {
    match bus_type {
        1 => "SCSI",
        2 => "ATAPI",
        3 => "ATA",
        4 => "1394",
        5 => "SSA",
        6 => "Fibre Channel",
        7 => "USB",
        8 => "RAID",
        9 => "iSCSI",
        10 => "SAS",
        11 => "SATA",
        12 => "SD",
        13 => "MMC",
        14 | 15 => "Virtual",
        16 => "Storage Spaces",
        17 => "NVMe",
        18 => "SCM",
        19 => "UFS",
        _ => "Unknown",
    }
}

/// Classifies a Windows disk's media type from `MSFT_PhysicalDisk.BusType`, `MediaType`, and model string.
#[must_use]
pub fn classify_disk_media_type(bus_type: u16, media_type: u16, model: &str) -> DiskMediaType {
    // BusType 14 = Virtual, 15 = File Backed Virtual, 16 = Storage Spaces
    if matches!(bus_type, 14 | 15) {
        return DiskMediaType::Virtual;
    }
    // BusType 7 = USB, 12 = SD, 13 = MMC
    if matches!(bus_type, 7 | 12 | 13) {
        return DiskMediaType::Removable;
    }
    // BusType 17 = NVMe
    if bus_type == 17 {
        return DiskMediaType::Nvme;
    }
    // Detect virtual disks exposed over paravirtual SCSI/SATA/ATA buses (Hyper-V, VMware, QEMU, VirtIO).
    let lower = model.to_ascii_lowercase();
    if lower.contains("virtual disk")
        || lower.contains("virtual hd")
        || lower.contains("msft virtual")
        || lower.contains("vmware virtual")
        || lower.contains("qemu harddisk")
        || lower.contains("virtio")
        || lower.contains("vbox harddisk")
    {
        return DiskMediaType::Virtual;
    }
    // MSFT_PhysicalDisk.MediaType: 3 = HDD, 4 = SSD, 5 = SCM
    match media_type {
        3 => DiskMediaType::Hdd,
        4 | 5 => DiskMediaType::Ssd,
        _ => DiskMediaType::Unknown,
    }
}

/// Classifies stable SMART health status and optional stable warning text (never monotonic counters, IN-1).
#[must_use]
pub fn classify_smart_status(
    media_type: DiskMediaType,
    health_status: Option<u16>,
    operational_statuses: &[u16],
    predict_failure: Option<bool>,
) -> (SmartStatus, Option<String>) {
    // MSFT_PhysicalDisk.OperationalStatus codes (CIM_ManagedSystemElement):
    // 2 = OK, 3 = Degraded, 4 = Stressed, 5 = Predictive Failure, 6 = Error, 7 = Non-Recoverable Error
    let op_predictive_failure = operational_statuses.contains(&5);
    let op_error = operational_statuses.contains(&6) || operational_statuses.contains(&7);
    let op_degraded = operational_statuses.contains(&3) || operational_statuses.contains(&4);

    if predict_failure == Some(true) || op_predictive_failure {
        return (SmartStatus::Failing, Some("SMART predictive failure reported".to_owned()));
    }
    if health_status == Some(2) || op_error {
        return (SmartStatus::Failing, Some("Storage subsystem reports unhealthy disk".to_owned()));
    }
    if health_status == Some(1) || op_degraded {
        return (SmartStatus::Degraded, Some("Storage subsystem reports degraded disk".to_owned()));
    }
    if media_type == DiskMediaType::Virtual && predict_failure.is_none() {
        return (SmartStatus::Unsupported, Some("Virtual disk does not expose SMART telemetry".to_owned()));
    }
    if predict_failure == Some(false) || health_status == Some(0) {
        return (SmartStatus::Healthy, None);
    }
    (SmartStatus::Unknown, None)
}

/// Normalizes a raw SSD/NVMe wear percentage, dropping out-of-range sentinels such as `255`.
#[must_use]
pub fn normalize_wear_percent(raw: Option<u32>) -> Option<u8> {
    let val = raw?;
    if val <= 100 { u8::try_from(val).ok() } else { None }
}

/// Sorts, caps at [`MAX_DISKS`] (64), and wraps physical disks in [`Observed`] (`IN-3`, `IN-5`, `IN-14`).
#[must_use]
pub fn cap_and_finalize_disks(
    mut disks: Vec<PhysicalDisk>,
    partial_detail: Option<String>,
) -> Observed<Vec<PhysicalDisk>> {
    disks.sort_by(|a, b| {
        (
            a.disk_index,
            a.device_id.as_str(),
            a.serial_number.as_deref(),
            a.model.as_str(),
            a.interface_type.as_str(),
            a.media_type,
            a.size_kib,
            a.smart_status,
            a.smart_detail.as_deref(),
            a.wear_percent,
        )
            .cmp(&(
                b.disk_index,
                b.device_id.as_str(),
                b.serial_number.as_deref(),
                b.model.as_str(),
                b.interface_type.as_str(),
                b.media_type,
                b.size_kib,
                b.smart_status,
                b.smart_detail.as_deref(),
                b.wear_percent,
            ))
    });
    let truncated = disks.len() > MAX_DISKS;
    if truncated {
        disks.truncate(MAX_DISKS);
    }
    match (truncated, partial_detail) {
        (true, Some(detail)) => {
            Observed::partial(disks, sanitize_opt_text(Some(&format!("{detail}; truncated to {MAX_DISKS} disks")), 256))
        }
        (true, None) => Observed::partial(disks, Some(format!("truncated to {MAX_DISKS} physical disks"))),
        (false, Some(detail)) => Observed::partial(disks, sanitize_opt_text(Some(&detail), 256)),
        (false, None) => Observed::ok(disks),
    }
}

// ---------------------------------------------------------------------------------------------------------
// Volumes & BitLocker mapping (zero recovery key / protector fields ever, IN-12)
// ---------------------------------------------------------------------------------------------------------

/// Normalizes a Windows volume mount path (e.g. `"c:\\"` -> `"C:\\"`, trims and bounds to 1..=128 bytes).
#[must_use]
pub fn normalize_volume_mount(raw: &str) -> Option<String> {
    let clean = sanitize_text(raw, 128);
    if clean.is_empty() {
        return None;
    }
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let mut out = String::with_capacity(clean.len());
        out.push((bytes[0] as char).to_ascii_uppercase());
        out.push_str(&clean[1..]);
        return Some(out);
    }
    Some(clean)
}

/// Normalizes a Windows drive letter (`"C:"`, `"c:\\"`) to uppercase `"C:"` for BitLocker lookup.
#[must_use]
pub fn normalize_drive_letter_key(raw: &str) -> Option<String> {
    let clean = raw.trim();
    let bytes = clean.as_bytes();
    if bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':' {
        let rest = &clean[2..];
        if rest.is_empty() || rest == "\\" || rest == "/" {
            return Some(format!("{}:", (bytes[0] as char).to_ascii_uppercase()));
        }
    }
    None
}

/// Normalizes a Windows volume GUID path (`\\?\Volume{...}\`) to lowercase without a trailing backslash.
#[must_use]
pub fn normalize_volume_guid_key(raw: &str) -> Option<String> {
    let trimmed = raw.trim().trim_end_matches(['\\', '/']);
    if trimmed.is_empty() { None } else { Some(trimmed.to_ascii_lowercase()) }
}

/// Maps `Win32_EncryptableVolume.GetConversionStatus` `ConversionStatus` values.
#[must_use]
pub const fn map_bitlocker_conversion(raw: Option<u32>) -> BitLockerConversionStatus {
    match raw {
        Some(0) => BitLockerConversionStatus::FullyDecrypted,
        Some(1) => BitLockerConversionStatus::FullyEncrypted,
        Some(2) => BitLockerConversionStatus::EncryptionInProgress,
        Some(3) => BitLockerConversionStatus::DecryptionInProgress,
        Some(4) => BitLockerConversionStatus::EncryptionPaused,
        Some(5) => BitLockerConversionStatus::DecryptionPaused,
        _ => BitLockerConversionStatus::Unknown,
    }
}

/// Maps `Win32_EncryptableVolume.GetProtectionStatus` `ProtectionStatus` values.
#[must_use]
pub const fn map_bitlocker_protection(raw: Option<u32>) -> BitLockerProtectionStatus {
    match raw {
        Some(0) => BitLockerProtectionStatus::Off,
        Some(1) => BitLockerProtectionStatus::On,
        _ => BitLockerProtectionStatus::Unknown,
    }
}

/// Maps `Win32_EncryptableVolume.GetLockStatus` `LockStatus` values.
#[must_use]
pub const fn map_bitlocker_lock(raw: Option<u32>) -> BitLockerLockStatus {
    match raw {
        Some(0) => BitLockerLockStatus::Unlocked,
        Some(1) => BitLockerLockStatus::Locked,
        _ => BitLockerLockStatus::Unknown,
    }
}

/// Maps `Win32_EncryptableVolume.GetEncryptionMethod` `EncryptionMethod` codes to canonical names.
#[must_use]
pub fn map_bitlocker_encryption_method(raw: Option<u32>) -> Option<String> {
    let label = match raw? {
        0 => return None,
        1 => "Aes128WithDiffuser",
        2 => "Aes256WithDiffuser",
        3 => "Aes128",
        4 => "Aes256",
        5 => "HardwareEncryption",
        6 => "XtsAes128",
        7 => "XtsAes256",
        other => return Some(format!("Method{other}")),
    };
    Some(label.to_owned())
}

/// Builds a [`BitLockerVolume`] from raw `Win32_EncryptableVolume` method outputs (zero secrets, IN-12).
#[must_use]
pub fn build_bitlocker_volume(
    conversion_status: Option<u32>,
    protection_status: Option<u32>,
    encryption_method: Option<u32>,
    encryption_percentage: Option<u32>,
    lock_status: Option<u32>,
) -> BitLockerVolume {
    BitLockerVolume {
        conversion_status: map_bitlocker_conversion(conversion_status),
        protection_status: map_bitlocker_protection(protection_status),
        encryption_method: map_bitlocker_encryption_method(encryption_method),
        encryption_percentage: encryption_percentage.and_then(|p| if p <= 100 { u8::try_from(p).ok() } else { None }),
        lock_status: map_bitlocker_lock(lock_status),
    }
}

/// Deduplicates volumes by `mount` (`IN-5`), sorts by `mount`, caps at [`MAX_VOLUMES`] (64), and wraps in
/// [`Observed`] (`IN-3`, `IN-14`).
#[must_use]
pub fn cap_and_finalize_volumes(volumes: Vec<VolumeInfo>, partial_detail: Option<String>) -> Observed<Vec<VolumeInfo>> {
    let mut by_mount: BTreeMap<String, VolumeInfo> = BTreeMap::new();
    for vol in volumes {
        by_mount.entry(vol.mount.clone()).or_insert(vol);
    }
    let mut list: Vec<VolumeInfo> = by_mount.into_values().collect();
    let truncated = list.len() > MAX_VOLUMES;
    if truncated {
        list.truncate(MAX_VOLUMES);
    }
    match (truncated, partial_detail) {
        (true, Some(detail)) => Observed::partial(
            list,
            sanitize_opt_text(Some(&format!("{detail}; truncated to {MAX_VOLUMES} volumes")), 256),
        ),
        (true, None) => Observed::partial(list, Some(format!("truncated to {MAX_VOLUMES} logical volumes"))),
        (false, Some(detail)) => Observed::partial(list, sanitize_opt_text(Some(&detail), 256)),
        (false, None) => Observed::ok(list),
    }
}

// ---------------------------------------------------------------------------------------------------------
// TPM mapping (zero owner auth / key material, IN-12)
// ---------------------------------------------------------------------------------------------------------

/// Extracts the primary TPM specification version (`"2.0"`, `"1.2"`) from `Win32_Tpm.SpecVersion`
/// (e.g. `"2.0, 0, 1.38"` -> `"2.0"`).
#[must_use]
pub fn parse_tpm_spec_version(raw: &str) -> Option<String> {
    let first = raw.split(',').next().unwrap_or(raw);
    sanitize_opt_text(Some(first), 64)
}

/// Decodes a TCG 32-bit `ManufacturerId` (4 ASCII bytes big-endian, e.g. `0x4D534654` -> `"MSFT"`).
#[must_use]
pub fn decode_tpm_manufacturer_id_u32(id: u32) -> Option<String> {
    if id == 0 {
        return None;
    }
    let bytes = id.to_be_bytes();
    let ascii: String = bytes.iter().copied().filter(|&b| b != 0 && b.is_ascii_graphic()).map(char::from).collect();
    if ascii.is_empty() { Some(format!("0x{id:08x}")) } else { sanitize_opt_text(Some(&ascii), 64) }
}

/// Builds a canonical `TpmInfo` when no TPM device is present on the machine.
#[must_use]
pub fn absent_tpm_info() -> TpmInfo {
    TpmInfo {
        present: false,
        enabled: TriState::NotApplicable,
        activated: TriState::NotApplicable,
        owned: TriState::NotApplicable,
        spec_version: None,
        manufacturer_id: None,
        firmware_version: None,
    }
}

// ---------------------------------------------------------------------------------------------------------
// OS identity, activation (IN-12), directory join, pending reboot, timezone, and D-9 capabilities
// ---------------------------------------------------------------------------------------------------------

/// Synthesizes the Windows product name, preferring `Win32_OperatingSystem.Caption` and correcting
/// Windows 11's `"Windows 10 ..."` registry `ProductName` compatibility quirk when build >= 22000.
#[must_use]
pub fn synthesize_windows_product_name(
    wmi_caption: Option<&str>,
    reg_product_name: Option<&str>,
    installation_type: Option<&str>,
    build_number: Option<u32>,
) -> String {
    if let Some(caption) = sanitize_opt_text(wmi_caption, 128) {
        return caption;
    }
    if let Some(mut name) = sanitize_opt_text(reg_product_name, 128) {
        let is_client = installation_type.map(|t| t.trim().eq_ignore_ascii_case("Client")).unwrap_or(true);
        if is_client && build_number.is_some_and(|b| b >= 22_000) {
            if let Some(rest) = name.strip_prefix("Windows 10") {
                name = sanitize_text(&format!("Windows 11{rest}"), 128);
            } else if let Some(rest) = name.strip_prefix("Microsoft Windows 10") {
                name = sanitize_text(&format!("Microsoft Windows 11{rest}"), 128);
            }
        }
        return name;
    }
    "Windows".to_owned()
}

/// Formats the Windows OS version string (`"10.0.<build>"`).
#[must_use]
pub fn synthesize_windows_version(major: Option<u32>, minor: Option<u32>, build: &str) -> String {
    let maj = major.unwrap_or(10);
    let min = minor.unwrap_or(0);
    let clean_build = sanitize_text(build, 64);
    if clean_build.is_empty() {
        format!("{maj}.{min}")
    } else {
        sanitize_text(&format!("{maj}.{min}.{clean_build}"), 128)
    }
}

/// Microsoft Windows Software Licensing Application ID (`SoftwareLicensingProduct.ApplicationID`).
///
/// Used by `os.activation` (`P1.6d`) to query only Windows OS licensing rows while excluding Office and
/// unrelated licensing products (`IN-12`).
pub const WINDOWS_LICENSING_APP_ID: &str = "55c92734-d682-4d71-983e-d6ec3f16059f";

/// Builds the `IN-12`-safe WQL query for Windows OS activation rows (`P1.6d`).
///
/// Filters out dormant uninstalled SKU templates (`LicenseStatus == 0` with no `ProductKeyChannel`) on the
/// WMI provider side so hosts with more than 64 dormant SKU rows (e.g. Windows 10 Pro) never truncate the
/// active license row, and never selects `PartialProductKey`, `ProductKeyID`, or `DigitalProductId`.
#[must_use]
pub fn windows_activation_wql() -> String {
    format!(
        "SELECT Name, Description, LicenseStatus, ProductKeyChannel FROM SoftwareLicensingProduct \
         WHERE ApplicationID = '{WINDOWS_LICENSING_APP_ID}' AND (LicenseStatus <> 0 OR ProductKeyChannel IS NOT NULL)"
    )
}

/// Picks the object path to pass to `IWbemServices::ExecMethod` from a projected WMI row (`P1.6d`).
///
/// WMI projection queries (`SELECT <cols> ...`) leave `__PATH` as `VT_NULL` while populating `__RELPATH`,
/// so `__RELPATH` is preferred when non-empty and `__PATH` is used as fallback.
#[must_use]
pub fn select_wmi_method_object_path<'a>(relpath: Option<&'a str>, full_path: Option<&'a str>) -> Option<&'a str> {
    let clean = |s: &'a str| {
        let t = s.trim();
        if t.is_empty() { None } else { Some(t) }
    };
    relpath.and_then(clean).or_else(|| full_path.and_then(clean))
}

/// Non-secret row read from WMI `SoftwareLicensingProduct` (never includes product key fields, `IN-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawLicenseRow {
    /// Product name (e.g. `"Windows(R), Professional edition"`).
    pub name: Option<String>,
    /// Product licensing description (e.g. `"Windows(R) Operating System, RETAIL channel"`).
    pub description: Option<String>,
    /// Numeric `LicenseStatus` (`0..=6`).
    pub license_status: Option<u32>,
    /// `ProductKeyChannel` (e.g. `"Retail"`, `"OEM:DM"`, `"Volume:GVLK"`, `"Volume:MAK"`).
    pub product_key_channel: Option<String>,
}

/// Returns `true` if `text` contains a 5x5 Windows product-key pattern (`XXXXX-XXXXX-XXXXX-XXXXX-XXXXX`),
/// used as defense-in-depth so no key string can ever leave the agent (`IN-12`).
#[must_use]
pub fn contains_product_key_pattern(text: &str) -> bool {
    let bytes = text.as_bytes();
    if bytes.len() < 29 {
        return false;
    }
    for window in bytes.windows(29) {
        let is_key = window
            .iter()
            .enumerate()
            .all(|(idx, &b)| if matches!(idx, 5 | 11 | 17 | 23) { b == b'-' } else { b.is_ascii_alphanumeric() });
        if is_key {
            return true;
        }
    }
    false
}

/// Maps `SoftwareLicensingProduct.LicenseStatus` to [`ActivationStatus`].
#[must_use]
pub const fn map_activation_status(raw: Option<u32>) -> ActivationStatus {
    match raw {
        Some(0) => ActivationStatus::Unlicensed,
        Some(1) => ActivationStatus::Licensed,
        Some(2..=4) => ActivationStatus::Grace,
        Some(5) => ActivationStatus::Notification,
        Some(6) => ActivationStatus::ExtendedGrace,
        _ => ActivationStatus::Unknown,
    }
}

/// Maps `ProductKeyChannel` and/or `Description` channel labels to [`LicenseChannel`].
#[must_use]
pub fn map_license_channel(channel: Option<&str>, description: Option<&str>) -> LicenseChannel {
    let classify = |s: &str| -> Option<LicenseChannel> {
        let upper = s.to_ascii_uppercase();
        if upper.contains("SUBSCRIPTION") {
            Some(LicenseChannel::Subscription)
        } else if upper.contains("KMS") || upper.contains("GVLK") || upper.contains("VOLUME_KMS") {
            Some(LicenseChannel::VolumeKms)
        } else if upper.contains("MAK") || upper.contains("VOLUME_MAK") {
            Some(LicenseChannel::VolumeMak)
        } else if upper.contains("OEM") {
            Some(LicenseChannel::Oem)
        } else if upper.contains("RETAIL") {
            Some(LicenseChannel::Retail)
        } else {
            None
        }
    };

    channel.and_then(classify).or_else(|| description.and_then(classify)).unwrap_or(LicenseChannel::Unknown)
}

/// Selects the active Windows OS activation row from `SoftwareLicensingProduct` rows (`IN-12`).
///
/// Excludes ESU add-on rows (reported in `readiness.esu` under `P1.6e`) and dormant uninstalled SKUs
/// (`LicenseStatus == 0` with no `ProductKeyChannel`), and redacts any description matching a product-key
/// pattern as defense-in-depth.
#[must_use]
pub fn select_windows_activation(rows: &[RawLicenseRow]) -> Option<OsActivation> {
    let mut best: Option<(u8, &RawLicenseRow)> = None;

    for row in rows {
        let name_upper = row.name.as_deref().unwrap_or("").to_ascii_uppercase();
        let desc_upper = row.description.as_deref().unwrap_or("").to_ascii_uppercase();
        // Exclude Windows 10 ESU add-ons (belongs to `readiness.esu`, P1.6e).
        if name_upper.contains("ESU")
            || name_upper.contains("EXTENDED SECURITY UPDATES")
            || desc_upper.contains("EXTENDED SECURITY UPDATES")
        {
            continue;
        }
        let has_channel = sanitize_opt_text(row.product_key_channel.as_deref(), 64).is_some();
        let status = map_activation_status(row.license_status);
        // Dormant uninstalled Windows SKU templates have LicenseStatus == 0 and no ProductKeyChannel.
        if status == ActivationStatus::Unlicensed && !has_channel {
            continue;
        }
        let priority = match status {
            ActivationStatus::Licensed => 5,
            ActivationStatus::ExtendedGrace => 4,
            ActivationStatus::Grace => 3,
            ActivationStatus::Notification => 2,
            ActivationStatus::Unlicensed => 1,
            ActivationStatus::Unknown => 0,
        };
        if best.is_none_or(|(best_p, _)| priority > best_p) {
            best = Some((priority, row));
        }
    }

    let (_, chosen) = best?;
    let status = map_activation_status(chosen.license_status);
    let license_channel = map_license_channel(chosen.product_key_channel.as_deref(), chosen.description.as_deref());
    let raw_desc = chosen.name.as_deref().or(chosen.description.as_deref());
    let description = sanitize_opt_text(raw_desc, 128).filter(|d| !contains_product_key_pattern(d));

    Some(OsActivation { status, license_channel, description })
}

/// Raw result of querying Windows AD/Workgroup join state (`NetGetJoinInformation`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RawDomainJoin {
    /// Joined to a workgroup with the given name.
    Workgroup(String),
    /// Joined to an Active Directory domain (preferring full DNS domain name when available).
    Domain(String),
    /// Explicitly unjoined.
    Unjoined,
    /// Unknown status.
    Unknown,
}

/// Combines `NetGetJoinInformation` and `NetGetAadJoinInformation` into [`DirectoryJoin`].
#[must_use]
pub fn combine_directory_join(
    ad_join: Option<RawDomainJoin>,
    aad_device_joined: bool,
    aad_tenant_id_str: Option<&str>,
) -> DirectoryJoin {
    let entra_tenant_id =
        if aad_device_joined { aad_tenant_id_str.and_then(|s| Id::parse(s.trim()).ok()) } else { None };

    match (ad_join, aad_device_joined) {
        (Some(RawDomainJoin::Domain(dom)), true) => DirectoryJoin {
            kind: JoinKind::HybridEntraId,
            domain_name: sanitize_opt_text(Some(&dom), 255),
            entra_tenant_id,
            workgroup_name: None,
        },
        (Some(RawDomainJoin::Domain(dom)), false) => DirectoryJoin {
            kind: JoinKind::ActiveDirectory,
            domain_name: sanitize_opt_text(Some(&dom), 255),
            entra_tenant_id: None,
            workgroup_name: None,
        },
        (_, true) => {
            DirectoryJoin { kind: JoinKind::EntraId, domain_name: None, entra_tenant_id, workgroup_name: None }
        }
        (Some(RawDomainJoin::Workgroup(wg)), false) => DirectoryJoin {
            kind: JoinKind::Workgroup,
            domain_name: None,
            entra_tenant_id: None,
            workgroup_name: sanitize_opt_text(Some(&wg), 128),
        },
        _ => DirectoryJoin { kind: JoinKind::Unknown, domain_name: None, entra_tenant_id: None, workgroup_name: None },
    }
}

/// Error kind from probing one pending-reboot indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeError {
    /// Operating system returned `ERROR_ACCESS_DENIED`.
    AccessDenied,
    /// Probe failed for another reason (unavailable/error).
    Unavailable,
}

/// Combines independent pending-reboot probes into [`Observed<PendingReboot>`] (`IN-3`, `IN-5`).
#[must_use]
pub fn combine_pending_reboot(probes: &[(PendingRebootReason, Result<bool, ProbeError>)]) -> Observed<PendingReboot> {
    let mut reasons: Vec<PendingRebootReason> = Vec::new();
    let mut succeeded = 0usize;
    let mut denied = 0usize;
    let mut unavailable = 0usize;

    for &(reason, result) in probes {
        match result {
            Ok(true) => {
                succeeded += 1;
                reasons.push(reason);
            }
            Ok(false) => {
                succeeded += 1;
            }
            Err(ProbeError::AccessDenied) => {
                denied += 1;
            }
            Err(ProbeError::Unavailable) => {
                unavailable += 1;
            }
        }
    }

    reasons.sort();
    reasons.dedup();
    let value = PendingReboot { required: !reasons.is_empty(), reasons };

    if succeeded == 0 {
        if denied > 0 && unavailable == 0 {
            return Observed::access_denied(Some(
                "access denied reading pending-reboot registry indicators".to_owned(),
            ));
        }
        return Observed::unavailable(Some("failed to read pending-reboot registry indicators".to_owned()));
    }
    if denied > 0 || unavailable > 0 {
        let detail = format!("partial pending-reboot check: {denied} denied, {unavailable} unavailable");
        return Observed::partial(value, sanitize_opt_text(Some(&detail), 256));
    }
    Observed::ok(value)
}

/// Maps standard CLDR Windows `TimeZoneKeyName` values (`DYNAMIC_TIME_ZONE_INFORMATION.TimeZoneKeyName`)
/// to canonical IANA timezone names (`PR-65`). Returns `None` for unknown or custom zone names.
#[must_use]
pub fn windows_tz_to_iana(windows_key_name: &str) -> Option<&'static str> {
    match windows_key_name.trim() {
        "UTC" | "Coordinated Universal Time" => Some("Etc/UTC"),
        "GMT Standard Time" => Some("Europe/London"),
        "Greenwich Standard Time" => Some("Atlantic/Reykjavik"),
        "W. Europe Standard Time" => Some("Europe/Berlin"),
        "Central Europe Standard Time" => Some("Europe/Budapest"),
        "Romance Standard Time" => Some("Europe/Paris"),
        "Central European Standard Time" => Some("Europe/Warsaw"),
        "GTB Standard Time" => Some("Europe/Bucharest"),
        "E. Europe Standard Time" => Some("Europe/Chisinau"),
        "FLE Standard Time" => Some("Europe/Kyiv"),
        "Turkey Standard Time" => Some("Europe/Istanbul"),
        "Russian Standard Time" => Some("Europe/Moscow"),
        "Dateline Standard Time" => Some("Etc/GMT+12"),
        "UTC-11" => Some("Etc/GMT+11"),
        "Aleutian Standard Time" => Some("America/Adak"),
        "Hawaiian Standard Time" => Some("Pacific/Honolulu"),
        "Alaskan Standard Time" => Some("America/Anchorage"),
        "Pacific Standard Time" => Some("America/Los_Angeles"),
        "Pacific Standard Time (Mexico)" => Some("America/Tijuana"),
        "US Mountain Standard Time" => Some("America/Phoenix"),
        "Mountain Standard Time" => Some("America/Denver"),
        "Mountain Standard Time (Mexico)" => Some("America/Mazatlan"),
        "Central America Standard Time" => Some("America/Guatemala"),
        "Central Standard Time" => Some("America/Chicago"),
        "Central Standard Time (Mexico)" => Some("America/Mexico_City"),
        "Canada Central Standard Time" => Some("America/Regina"),
        "SA Pacific Standard Time" => Some("America/Bogota"),
        "Eastern Standard Time" => Some("America/New_York"),
        "Eastern Standard Time (Mexico)" => Some("America/Cancun"),
        "US Eastern Standard Time" => Some("America/Indiana/Indianapolis"),
        "Atlantic Standard Time" => Some("America/Halifax"),
        "Newfoundland Standard Time" => Some("America/St_Johns"),
        "E. South America Standard Time" => Some("America/Sao_Paulo"),
        "Argentina Standard Time" => Some("America/Buenos_Aires"),
        "SA Eastern Standard Time" => Some("America/Cayenne"),
        "Greenland Standard Time" => Some("America/Godthab"),
        "Azores Standard Time" => Some("Atlantic/Azores"),
        "Cape Verde Standard Time" => Some("Atlantic/Cape_Verde"),
        "Morocco Standard Time" => Some("Africa/Casablanca"),
        "W. Central Africa Standard Time" => Some("Africa/Lagos"),
        "South Africa Standard Time" => Some("Africa/Johannesburg"),
        "Egypt Standard Time" => Some("Africa/Cairo"),
        "Israel Standard Time" => Some("Asia/Jerusalem"),
        "Arab Standard Time" => Some("Asia/Riyadh"),
        "E. Africa Standard Time" => Some("Africa/Nairobi"),
        "Arabian Standard Time" => Some("Asia/Dubai"),
        "Pakistan Standard Time" => Some("Asia/Karachi"),
        "India Standard Time" => Some("Asia/Kolkata"),
        "Bangladesh Standard Time" => Some("Asia/Dhaka"),
        "SE Asia Standard Time" => Some("Asia/Bangkok"),
        "China Standard Time" => Some("Asia/Shanghai"),
        "Singapore Standard Time" => Some("Asia/Singapore"),
        "Taipei Standard Time" => Some("Asia/Taipei"),
        "W. Australia Standard Time" => Some("Australia/Perth"),
        "Tokyo Standard Time" => Some("Asia/Tokyo"),
        "Korea Standard Time" => Some("Asia/Seoul"),
        "Cen. Australia Standard Time" => Some("Australia/Adelaide"),
        "AUS Central Standard Time" => Some("Australia/Darwin"),
        "E. Australia Standard Time" => Some("Australia/Brisbane"),
        "AUS Eastern Standard Time" => Some("Australia/Sydney"),
        "Tasmania Standard Time" => Some("Australia/Hobart"),
        "New Zealand Standard Time" => Some("Pacific/Auckland"),
        "Fiji Standard Time" => Some("Pacific/Fiji"),
        "Tonga Standard Time" => Some("Pacific/Tongatapu"),
        "Samoa Standard Time" => Some("Pacific/Apia"),
        _ => None,
    }
}

/// Ensures every D-9 / PR-67 capability key is present and bounded (`value <= 64 B`, `detail <= 256 B`).
#[must_use]
pub fn sanitize_capabilities(mut raw: BTreeMap<String, Capability>) -> BTreeMap<String, Capability> {
    let mut out = BTreeMap::new();
    for key in D9_CAPABILITY_KEYS {
        let cap = raw.remove(key).unwrap_or(Capability {
            available: false,
            value: None,
            detail: Some("capability not probed".to_owned()),
        });
        out.insert(
            key.to_owned(),
            Capability {
                available: cap.available,
                value: sanitize_opt_text(cap.value.as_deref(), 64),
                detail: sanitize_opt_text(cap.detail.as_deref(), 256),
            },
        );
    }
    out
}

/// Validates and finalizes a `hardware` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_hardware_section(hw: HardwareInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Hardware(Box::new(hw)))
}

/// Validates and finalizes an `os` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_os_section(os: OsInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Os(Box::new(os)))
}

/// Constructs a canonical [`Timezone`] from Windows bias minutes and optional Windows timezone key name.
#[must_use]
pub fn build_windows_timezone(total_bias_min: i64, key_name: Option<&str>) -> Timezone {
    // Windows Bias is defined as `UTC = local + Bias` (minutes), so `utc_offset_s = -total_bias_min * 60`.
    let offset_s = total_bias_min.saturating_mul(-60).clamp(-86_400, 86_400);
    let iana = key_name.and_then(windows_tz_to_iana).map(str::to_owned);
    Timezone { iana, utc_offset_s: i32::try_from(offset_s).unwrap_or(0) }
}

#[cfg(test)]
mod tests {
    use ownrmm_proto::encoding::{Arch, OsFamily};
    use ownrmm_proto::inventory::{
        BiosInfo, CpuInfo, FirmwareInfo, FirmwareKind, MemoryInfo, ObservationStatus, OsDetail,
    };

    use super::*;

    fn build_smbios_struct(struct_type: u8, handle: u16, payload: &[u8], strings: &[&str]) -> Vec<u8> {
        let len = u8::try_from(4 + payload.len()).expect("short test struct");
        let mut out = Vec::new();
        out.push(struct_type);
        out.push(len);
        out.extend_from_slice(&handle.to_le_bytes());
        out.extend_from_slice(payload);
        if strings.is_empty() {
            out.extend_from_slice(&[0, 0]);
        } else {
            for s in strings {
                out.extend_from_slice(s.as_bytes());
                out.push(0);
            }
            out.push(0);
        }
        out
    }

    fn wrap_raw_smbios(structures: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8, 3, 2, 0];
        out.extend_from_slice(&u32::try_from(structures.len()).expect("len").to_le_bytes());
        out.extend_from_slice(structures);
        out
    }

    #[test]
    fn p1_6d_smbios_parser_decodes_type0_type1_type4_type16_type17_and_handles_truncation() {
        let mut body = Vec::new();
        // Type 0: vendor=1, version=2, start_seg=0, release_date=3
        body.extend(build_smbios_struct(0, 0x0000, &[1, 2, 0, 0, 3], &["American Megatrends", "F.42", "03/15/2024"]));
        // Type 1: manufacturer=1, product=2, version=0, serial=3
        body.extend(build_smbios_struct(1, 0x0001, &[1, 2, 0, 3], &["Dell Inc.", "OptiPlex 7010", "SN-123456"]));
        // Type 4: processor max speed 3600 MHz at offset 0x14..0x16 (payload starts at offset 4)
        let mut t4 = vec![0u8; 20];
        t4[16..18].copy_from_slice(&3600u16.to_le_bytes());
        body.extend(build_smbios_struct(4, 0x0004, &t4, &[]));
        // Type 16: system memory array handle 0x0010 with 4 slots (offset 5 = Use 0x03, offset 13..15 = 4)
        let mut t16 = vec![0u8; 11];
        t16[1] = 0x03; // Use = System Memory
        t16[9..11].copy_from_slice(&4u16.to_le_bytes());
        body.extend(build_smbios_struct(16, 0x0010, &t16, &[]));
        // Two populated Type 17 devices + two empty slots in array 0x0010, plus one populated in non-system array 0x0099
        let mut t17_pop = vec![0u8; 10];
        t17_pop[0..2].copy_from_slice(&0x0010u16.to_le_bytes());
        t17_pop[8..10].copy_from_slice(&16384u16.to_le_bytes()); // 16 GiB
        let mut t17_empty = vec![0u8; 10];
        t17_empty[0..2].copy_from_slice(&0x0010u16.to_le_bytes());
        let mut t17_other = vec![0u8; 10];
        t17_other[0..2].copy_from_slice(&0x0099u16.to_le_bytes());
        t17_other[8..10].copy_from_slice(&8192u16.to_le_bytes());
        body.extend(build_smbios_struct(17, 0x0011, &t17_pop, &[]));
        body.extend(build_smbios_struct(17, 0x0012, &t17_pop, &[]));
        body.extend(build_smbios_struct(17, 0x0013, &t17_empty, &[]));
        body.extend(build_smbios_struct(17, 0x0014, &t17_empty, &[]));
        body.extend(build_smbios_struct(17, 0x0015, &t17_other, &[]));
        // Type 127: End-of-table
        body.extend(build_smbios_struct(127, 0x007F, &[], &[]));

        let raw = wrap_raw_smbios(&body);
        let parsed = parse_smbios_table(&raw).expect("valid SMBIOS table");
        assert_eq!(parsed.manufacturer.as_deref(), Some("Dell Inc."));
        assert_eq!(parsed.model.as_deref(), Some("OptiPlex 7010"));
        assert_eq!(parsed.serial_number.as_deref(), Some("SN-123456"));
        assert_eq!(parsed.bios_vendor.as_deref(), Some("American Megatrends"));
        assert_eq!(parsed.bios_version.as_deref(), Some("F.42"));
        assert_eq!(parsed.bios_release_date_ms, civil_utc_midnight_ms(2024, 3, 15));
        assert_eq!(parsed.memory_slots_total, Some(4));
        assert_eq!(parsed.memory_slots_used, Some(2));
        assert_eq!(parsed.cpu_max_clock_mhz, Some(3600));

        // Short/corrupt tables fail safely without panicking.
        assert!(parse_smbios_table(&[]).is_none());
        assert!(parse_smbios_table(&[0u8; 7]).is_none());
        let corrupt = wrap_raw_smbios(&[1, 2, 0, 0]); // formatted_len < 4
        assert_eq!(parse_smbios_table(&corrupt), Some(SmbiosData::default()));
    }

    #[test]
    fn p1_6d_bios_release_date_handles_mmddyyyy_mmddyy_iso_and_leap_years() {
        assert_eq!(parse_bios_release_date_ms("01/01/1970"), Some(0));
        assert_eq!(parse_bios_release_date_ms("02/29/2024"), Some(1_709_164_800_000));
        assert_eq!(parse_bios_release_date_ms("02/29/2023"), None); // non-leap year rejected
        assert_eq!(parse_bios_release_date_ms("02/29/2000"), Some(951_782_400_000)); // century leap year
        assert_eq!(parse_bios_release_date_ms("12/15/26"), parse_bios_release_date_ms("2026-12-15"));
        assert_eq!(parse_bios_release_date_ms("06/01/99"), parse_bios_release_date_ms("1999-06-01"));
        assert_eq!(parse_bios_release_date_ms("12/31/1969"), None);
        assert_eq!(parse_bios_release_date_ms("13/01/2024"), None);
        assert_eq!(parse_bios_release_date_ms("not-a-date"), None);
    }

    #[test]
    fn p1_6d_cpu_identifier_parses_intel_amd_and_arm64() {
        assert_eq!(parse_cpu_identifier("Intel64 Family 6 Model 154 Stepping 3"), (Some(6), Some(154), Some(3)));
        assert_eq!(parse_cpu_identifier("AMD64 Family 25 Model 97 Stepping 2"), (Some(25), Some(97), Some(2)));
        assert_eq!(
            parse_cpu_identifier("ARMv8 (64-bit) Family 8 Model D05 Revision 1"),
            (Some(8), Some(0xD05), Some(1))
        );
        assert_eq!(parse_cpu_identifier("Unknown"), (None, None, None));
    }

    #[test]
    fn p1_6d_in_1_in_14_disks_and_volumes_enforce_caps_dedup_and_stable_smart() {
        // Virtual disk with no SMART predictive failure reports Unsupported (never volatile counters).
        assert_eq!(classify_disk_media_type(14, 0, "Msft Virtual Disk"), DiskMediaType::Virtual);
        assert_eq!(classify_disk_media_type(1, 0, "Msft Virtual Disk"), DiskMediaType::Virtual);
        assert_eq!(classify_disk_media_type(17, 4, "Samsung 990 PRO"), DiskMediaType::Nvme);
        assert_eq!(classify_disk_media_type(11, 3, "WDC WD40EFAX"), DiskMediaType::Hdd);
        assert_eq!(classify_disk_media_type(7, 0, "SanDisk Ultra"), DiskMediaType::Removable);

        let (st, detail) = classify_smart_status(DiskMediaType::Virtual, Some(0), &[2], None);
        assert_eq!(st, SmartStatus::Unsupported);
        assert!(detail.is_some());
        let (st, _) = classify_smart_status(DiskMediaType::Nvme, Some(0), &[2], Some(false));
        assert_eq!(st, SmartStatus::Healthy);
        let (st, _) = classify_smart_status(DiskMediaType::Nvme, Some(1), &[3], Some(false));
        assert_eq!(st, SmartStatus::Degraded);
        let (st, _) = classify_smart_status(DiskMediaType::Ssd, Some(0), &[5], None);
        assert_eq!(st, SmartStatus::Failing);
        assert_eq!(normalize_wear_percent(Some(42)), Some(42));
        assert_eq!(normalize_wear_percent(Some(255)), None);

        // Exceeding MAX_DISKS (64) truncates cleanly and reports ObservationStatus::Partial.
        let many_disks: Vec<PhysicalDisk> = (0..70u32)
            .map(|i| PhysicalDisk {
                disk_index: i,
                device_id: format!(r"\\.\PHYSICALDRIVE{i}"),
                model: "Test Disk".to_owned(),
                serial_number: None,
                interface_type: "NVMe".to_owned(),
                media_type: DiskMediaType::Nvme,
                size_kib: 1_048_576,
                smart_status: SmartStatus::Healthy,
                smart_detail: None,
                wear_percent: Some(5),
            })
            .collect();
        let capped = cap_and_finalize_disks(many_disks, None);
        assert_eq!(capped.status, ObservationStatus::Partial);
        assert_eq!(capped.value.as_ref().expect("disks").len(), MAX_DISKS);

        // Volumes deduplicate by mount and cap at MAX_VOLUMES (64).
        let many_vols: Vec<VolumeInfo> = (0..70usize)
            .map(|i| VolumeInfo {
                mount: format!(r"C:\mnt\vol{i:02}\"),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 102_400,
                bitlocker: Observed::not_applicable(Some("test".to_owned())),
            })
            .chain(std::iter::once(VolumeInfo {
                mount: r"C:\mnt\vol00\".to_owned(),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 102_400,
                bitlocker: Observed::not_applicable(None),
            }))
            .collect();
        let capped_vols = cap_and_finalize_volumes(many_vols, None);
        assert_eq!(capped_vols.status, ObservationStatus::Partial);
        assert_eq!(capped_vols.value.as_ref().expect("volumes").len(), MAX_VOLUMES);
    }

    #[test]
    fn p1_6d_in_12_activation_selects_active_os_excludes_esu_and_strips_product_keys() {
        let rows = vec![
            RawLicenseRow {
                name: Some("Windows(R), Enterprise edition".to_owned()),
                description: Some("Windows(R) Operating System, VOLUME_KMSCLIENT channel".to_owned()),
                license_status: Some(0),
                product_key_channel: None, // dormant uninstalled SKU
            },
            RawLicenseRow {
                name: Some("Windows 10 ESU Year 1".to_owned()),
                description: Some("Extended Security Updates Year 1".to_owned()),
                license_status: Some(1),
                product_key_channel: Some("Volume:MAK".to_owned()),
            },
            RawLicenseRow {
                name: Some("Windows(R), Professional edition".to_owned()),
                description: Some("Windows(R) Operating System, OEM_DM channel".to_owned()),
                license_status: Some(1),
                product_key_channel: Some("OEM:DM".to_owned()),
            },
        ];
        let act = select_windows_activation(&rows).expect("active OS row");
        assert_eq!(act.status, ActivationStatus::Licensed);
        assert_eq!(act.license_channel, LicenseChannel::Oem);
        assert_eq!(act.description.as_deref(), Some("Windows(R), Professional edition"));

        // IN-12 defense-in-depth: any description containing a 5x5 product key is dropped.
        assert!(contains_product_key_pattern("Key ABCDE-12345-FGHIJ-67890-KLMNO installed"));
        let leaky = vec![RawLicenseRow {
            name: Some("Win ABCDE-12345-FGHIJ-67890-KLMNO".to_owned()),
            description: None,
            license_status: Some(1),
            product_key_channel: Some("Retail".to_owned()),
        }];
        let safe = select_windows_activation(&leaky).expect("row");
        assert_eq!(safe.license_channel, LicenseChannel::Retail);
        assert_eq!(safe.description, None);
    }

    #[test]
    fn p1_6d_in_3_in_4_pending_reboot_and_directory_join_handle_denied_and_hybrid_states() {
        let hybrid = combine_directory_join(
            Some(RawDomainJoin::Domain("corp.example.test".to_owned())),
            true,
            Some("11111111-2222-3333-4444-555555555555"),
        );
        assert_eq!(hybrid.kind, JoinKind::HybridEntraId);
        assert_eq!(hybrid.domain_name.as_deref(), Some("corp.example.test"));
        assert!(hybrid.entra_tenant_id.is_some());
        assert_eq!(hybrid.workgroup_name, None);

        let all_denied = combine_pending_reboot(&[
            (PendingRebootReason::Cbs, Err(ProbeError::AccessDenied)),
            (PendingRebootReason::WindowsUpdate, Err(ProbeError::AccessDenied)),
        ]);
        assert_eq!(all_denied.status, ObservationStatus::AccessDenied);
        assert!(all_denied.value.is_none());

        let partial = combine_pending_reboot(&[
            (PendingRebootReason::WindowsUpdate, Ok(true)),
            (PendingRebootReason::Cbs, Ok(true)),
            (PendingRebootReason::FileRename, Err(ProbeError::AccessDenied)),
        ]);
        assert_eq!(partial.status, ObservationStatus::Partial);
        let val = partial.value.expect("partial reboot");
        assert!(val.required);
        assert_eq!(val.reasons, vec![PendingRebootReason::Cbs, PendingRebootReason::WindowsUpdate]);
    }

    #[test]
    fn p1_6d_in_5_in_6_in_7_hardware_and_os_sections_hash_independently_and_deterministically() {
        let hw = HardwareInventory {
            manufacturer: Observed::ok("Dell Inc.".to_owned()),
            model: Observed::ok("OptiPlex".to_owned()),
            serial_number: Observed::unavailable(Some("SMBIOS serial absent".to_owned())),
            bios: Observed::ok(BiosInfo {
                vendor: "Dell Inc.".to_owned(),
                version: "1.2.3".to_owned(),
                release_date_ms: parse_bios_release_date_ms("03/15/2024"),
            }),
            cpu: Observed::ok(CpuInfo {
                name: "Intel Core i5".to_owned(),
                manufacturer: "GenuineIntel".to_owned(),
                arch: Arch::X86_64,
                physical_cores: 6,
                logical_cores: 12,
                max_clock_mhz: Some(2500),
                family: Some(6),
                model_id: Some(154),
                stepping: Some(3),
            }),
            memory: Observed::ok(MemoryInfo { total_kib: 16_777_216, slots_total: Some(2), slots_used: Some(1) }),
            disks: Observed::access_denied(Some("non-admin storage query denied".to_owned())),
            volumes: Observed::ok(vec![VolumeInfo {
                mount: r"C:\".to_owned(),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 250_000_000,
                bitlocker: Observed::not_applicable(Some("BitLocker feature not installed".to_owned())),
            }]),
            tpm: Observed::ok(absent_tpm_info()),
            firmware: Observed::ok(FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::No,
            }),
        };
        let os = OsInventory {
            hostname: "lab-win11".to_owned(),
            os: OsDetail {
                family: OsFamily::Windows,
                name: synthesize_windows_product_name(None, Some("Windows 10 Pro"), Some("Client"), Some(26100)),
                version: synthesize_windows_version(Some(10), Some(0), "26100"),
                display_version: Some("24H2".to_owned()),
                build: "26100".to_owned(),
                ubr: Some(1742),
                edition: "Professional".to_owned(),
                arch: Arch::X86_64,
            },
            activation: Observed::unavailable(Some("sppsvc stopped".to_owned())),
            join: Observed::ok(combine_directory_join(
                Some(RawDomainJoin::Workgroup("WORKGROUP".to_owned())),
                false,
                None,
            )),
            boot_time_ms: Observed::ok(1_700_000_000_000),
            pending_reboot: Observed::ok(PendingReboot { required: false, reasons: Vec::new() }),
            timezone: build_windows_timezone(300, Some("Eastern Standard Time")),
            capabilities: sanitize_capabilities(BTreeMap::new()),
        };

        assert_eq!(os.os.name, "Windows 11 Pro");
        assert_eq!(os.timezone.iana.as_deref(), Some("America/New_York"));
        assert_eq!(os.timezone.utc_offset_s, -18_000);
        assert_eq!(os.capabilities.len(), 7);

        let f_hw_1 = finalize_hardware_section(hw.clone()).expect("finalize hardware");
        let f_hw_2 = finalize_hardware_section(hw).expect("finalize hardware repeat");
        let f_os_1 = finalize_os_section(os.clone()).expect("finalize os");
        let f_os_2 = finalize_os_section(os).expect("finalize os repeat");

        assert_eq!(f_hw_1.section_sha256, f_hw_2.section_sha256);
        assert_eq!(f_os_1.section_sha256, f_os_2.section_sha256);
        assert_ne!(f_hw_1.section_sha256, f_os_1.section_sha256);
        assert_eq!(f_hw_1.chunk_count, 1);
        assert_eq!(f_os_1.chunk_count, 1);
    }

    #[test]
    fn p1_6d_in_2_sanitize_text_strips_nul_and_truncates_on_utf8_boundary() {
        assert_eq!(sanitize_text("  hello\0\r\nworld\t ", 64), "hello  world");
        // Multi-byte UTF-8: '€' is 3 bytes.
        let euros = "€€€";
        assert_eq!(sanitize_text(euros, 5), "€");
        assert_eq!(sanitize_text(euros, 6), "€€");
        assert_eq!(sanitize_opt_text(Some(" \0\n "), 32), None);
    }

    #[test]
    fn p1_6d_bitlocker_tpm_bus_and_join_helpers_cover_all_variants_and_bounds() {
        assert_eq!(bus_type_name(1), "SCSI");
        assert_eq!(bus_type_name(11), "SATA");
        assert_eq!(bus_type_name(14), "Virtual");
        assert_eq!(bus_type_name(17), "NVMe");
        assert_eq!(bus_type_name(999), "Unknown");

        assert_eq!(normalize_volume_mount(r"c:\"), Some(r"C:\".to_owned()));
        assert_eq!(normalize_drive_letter_key(r"d:\"), Some("D:".to_owned()));
        assert_eq!(normalize_drive_letter_key(r"C:\mnt\data"), None);
        assert_eq!(normalize_volume_guid_key(r"\\?\Volume{ABCD}\"), Some(r"\\?\volume{abcd}".to_owned()));

        let bl = build_bitlocker_volume(Some(1), Some(1), Some(7), Some(100), Some(0));
        assert_eq!(bl.conversion_status, BitLockerConversionStatus::FullyEncrypted);
        assert_eq!(bl.protection_status, BitLockerProtectionStatus::On);
        assert_eq!(bl.encryption_method.as_deref(), Some("XtsAes256"));
        assert_eq!(bl.encryption_percentage, Some(100));
        assert_eq!(bl.lock_status, BitLockerLockStatus::Unlocked);
        let bl_out_of_range = build_bitlocker_volume(Some(99), Some(99), Some(0), Some(150), Some(99));
        assert_eq!(bl_out_of_range.conversion_status, BitLockerConversionStatus::Unknown);
        assert_eq!(bl_out_of_range.protection_status, BitLockerProtectionStatus::Unknown);
        assert_eq!(bl_out_of_range.encryption_method, None);
        assert_eq!(bl_out_of_range.encryption_percentage, None);
        assert_eq!(bl_out_of_range.lock_status, BitLockerLockStatus::Unknown);

        assert_eq!(parse_tpm_spec_version("2.0, 0, 1.38").as_deref(), Some("2.0"));
        assert_eq!(decode_tpm_manufacturer_id_u32(0x4D53_4654).as_deref(), Some("MSFT"));
        assert_eq!(decode_tpm_manufacturer_id_u32(0), None);

        let unjoined = combine_directory_join(Some(RawDomainJoin::Unjoined), false, None);
        assert_eq!(unjoined.kind, JoinKind::Unknown);
        let unknown = combine_directory_join(Some(RawDomainJoin::Unknown), false, None);
        assert_eq!(unknown.kind, JoinKind::Unknown);
        let entra_only = combine_directory_join(
            Some(RawDomainJoin::Workgroup("WORKGROUP".to_owned())),
            true,
            Some("11111111-2222-3333-4444-555555555555"),
        );
        assert_eq!(entra_only.kind, JoinKind::EntraId);
        assert!(entra_only.entra_tenant_id.is_some());

        let unavail = combine_pending_reboot(&[(PendingRebootReason::Cbs, Err(ProbeError::Unavailable))]);
        assert_eq!(unavail.status, ObservationStatus::Unavailable);
    }

    #[test]
    fn p1_6d_in_12_activation_wql_and_wmi_method_path_helpers() {
        // Exact Microsoft Windows Software Licensing Application ID (guards against hex transposition).
        assert_eq!(WINDOWS_LICENSING_APP_ID, "55c92734-d682-4d71-983e-d6ec3f16059f");
        let wql = windows_activation_wql();
        assert!(wql.contains("55c92734-d682-4d71-983e-d6ec3f16059f"));
        assert!(wql.contains("LicenseStatus <> 0 OR ProductKeyChannel IS NOT NULL"));
        // IN-12: never select any product-key property.
        for forbidden in ["PartialProductKey", "ProductKeyID", "DigitalProductId", "*"] {
            assert!(!wql.contains(forbidden), "activation WQL must not select {forbidden}: {wql}");
        }

        // WMI projection queries leave `__PATH` null while populating `__RELPATH`.
        assert_eq!(
            select_wmi_method_object_path(Some(r#"Win32_EncryptableVolume.DeviceID="\\?\Volume{1}\""#), None),
            Some(r#"Win32_EncryptableVolume.DeviceID="\\?\Volume{1}\""#)
        );
        assert_eq!(
            select_wmi_method_object_path(
                Some(r#"Win32_EncryptableVolume.DeviceID="rel""#),
                Some(r#"\\HOST\ns:Win32_EncryptableVolume.DeviceID="full""#),
            ),
            Some(r#"Win32_EncryptableVolume.DeviceID="rel""#)
        );
        assert_eq!(
            select_wmi_method_object_path(Some("   "), Some(r#"\\HOST\ns:Win32_EncryptableVolume.DeviceID="full""#)),
            Some(r#"\\HOST\ns:Win32_EncryptableVolume.DeviceID="full""#)
        );
        assert_eq!(select_wmi_method_object_path(None, None), None);
    }
}
