//! Portable, zero-`unsafe` parsing, offline `regf` hive reading, normalization, privacy stripping (`IN-12`),
//! capping (`IN-14`), and canonical hashing for the `software` and `services` inventory sections (`P1.6d`
//! Session 3, `IN-1` to `IN-15`, `D-20`).
//!
//! Keeping all Uninstall metadata filtering, offline `NTUSER.DAT` binary `regf` parsing, service executable
//! path extraction, and bounds enforcement here ensures every rule is thoroughly unit-tested on all hosts
//! without a single `unsafe` line.

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeSet;

use ownrmm_proto::inventory::{
    INVENTORY_MAX_SECTION_BYTES, InventorySectionData, MAX_PACKAGES, MAX_SERVICES, ObservationStatus, Observed,
    ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, SoftwareArch, SoftwareInventory, SoftwarePackage,
    SoftwareScope, SoftwareSource, UnloadedProfilesSummary,
};

use super::inventory_parse::{
    FinalizedSection, civil_utc_midnight_ms, finalize_section, sanitize_opt_text, sanitize_text, truncate_utf8,
};

/// Win32 `SERVICE_STATUS_CURRENT_STATE` constants (`winsvc.h`).
const WIN32_SERVICE_STOPPED: u32 = 1;
const WIN32_SERVICE_START_PENDING: u32 = 2;
const WIN32_SERVICE_STOP_PENDING: u32 = 3;
const WIN32_SERVICE_RUNNING: u32 = 4;
const WIN32_SERVICE_PAUSED: u32 = 7;

/// Win32 `SERVICE_*_START` constants (`winnt.h`).
const WIN32_SERVICE_BOOT_START: u32 = 0;
const WIN32_SERVICE_SYSTEM_START: u32 = 1;
const WIN32_SERVICE_AUTO_START: u32 = 2;
const WIN32_SERVICE_DEMAND_START: u32 = 3;
const WIN32_SERVICE_DISABLED: u32 = 4;

/// Win32 Registry value type codes (`winnt.h`).
const REG_SZ_TYPE: u32 = 1;
const REG_EXPAND_SZ_TYPE: u32 = 2;
const REG_DWORD_TYPE: u32 = 4;

/// Minimum valid Windows `regf` hive size (4 KiB base block).
pub const MIN_HIVE_FILE_BYTES: u64 = 4_096;
/// Maximum offline `NTUSER.DAT` file size accepted (`512 MiB`). We read only cells along Uninstall paths.
pub const MAX_HIVE_FILE_BYTES: u64 = 512 * 1024 * 1024;
/// Maximum cumulative bytes read from a single offline hive (`8 MiB`) to prevent hostile hive DoS.
const MAX_HIVE_TOTAL_BYTES_READ: usize = 8 * 1024 * 1024;
/// Maximum cells inspected in a single offline hive.
const MAX_HIVE_CELLS_READ: usize = 65_536;
/// Maximum size of a single allocated `regf` cell read (`256 KiB`).
const MAX_HIVE_CELL_BYTES: usize = 256 * 1024;
/// Maximum byte length of a single string value read from an offline hive (`64 KiB`).
const MAX_HIVE_VALUE_BYTES: usize = 64 * 1024;
/// Maximum recursion depth for `ri` (index root) subkey lists.
const MAX_HIVE_RI_DEPTH: usize = 4;
/// Maximum Uninstall subkeys inspected per registry path.
pub const MAX_UNINSTALL_SUBKEYS_PER_KEY: usize = 4_096;
/// Maximum values inspected per Uninstall subkey.
const MAX_VALUES_PER_SUBKEY: usize = 256;

/// `regf` `nk` flag indicating an ASCII/ISO-8859-1 compressed key name rather than UTF-16LE.
const NK_FLAG_COMP_NAME: u16 = 0x0020;
/// `regf` `vk` flag indicating an ASCII/ISO-8859-1 compressed value name rather than UTF-16LE.
const VK_FLAG_COMP_NAME: u16 = 0x0001;
/// `regf` sentinel for absent cell offset.
const REGF_OFFSET_NONE: u32 = 0xFFFF_FFFF;

/// Raw metadata read from one Windows `Uninstall\<subkey>` registry entry (`IN-12`: never reads uninstall
/// commands, install sources, or product keys).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct RawUninstallEntry {
    /// `DisplayName` (`REG_SZ` / `REG_EXPAND_SZ`).
    pub display_name: Option<String>,
    /// `DisplayVersion` (`REG_SZ` / `REG_EXPAND_SZ`).
    pub display_version: Option<String>,
    /// `Publisher` (`REG_SZ` / `REG_EXPAND_SZ`).
    pub publisher: Option<String>,
    /// `InstallDate` (`REG_SZ`, typically `YYYYMMDD`).
    pub install_date: Option<String>,
    /// `SystemComponent` (`REG_DWORD`; `1` hides internal system subcomponents).
    pub system_component: Option<u32>,
    /// `ParentKeyName` (`REG_SZ`; non-empty marks child update/patch entries).
    pub parent_key_name: Option<String>,
    /// `ReleaseType` (`REG_SZ`; `"Update"`, `"Hotfix"`, `"Security Update"`, `"Update Rollup"` skipped).
    pub release_type: Option<String>,
    /// `WindowsInstaller` (`REG_DWORD`; `1` marks MSI-backed packages).
    pub windows_installer: Option<u32>,
}

/// Parses a Windows `Uninstall\InstallDate` string into UTC midnight Unix milliseconds (`PR-15`).
///
/// Accepts `YYYYMMDD` (the standard MSI/Windows format), `YYYY-MM-DD`, `YYYY/MM/DD`, and `MM/DD/YYYY`.
/// Returns `None` for invalid or pre-1970 dates.
#[must_use]
pub fn parse_install_date_ms(raw: Option<&str>) -> Option<u64> {
    let trimmed = raw?.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() == 8 && trimmed.bytes().all(|b| b.is_ascii_digit()) {
        let year: i32 = trimmed[0..4].parse().ok()?;
        let month: u32 = trimmed[4..6].parse().ok()?;
        let day: u32 = trimmed[6..8].parse().ok()?;
        return civil_utc_midnight_ms(year, month, day);
    }
    if let Some((a, rest)) = trimmed.split_once('-') {
        let (b, c) = rest.split_once('-')?;
        if a.trim().len() == 4 {
            let year: i32 = a.trim().parse().ok()?;
            let month: u32 = b.trim().parse().ok()?;
            let day: u32 = c.trim().parse().ok()?;
            return civil_utc_midnight_ms(year, month, day);
        }
        return None;
    }
    if let Some((a, rest)) = trimmed.split_once('/') {
        let (b, c) = rest.split_once('/')?;
        let a = a.trim();
        let b = b.trim();
        let c = c.trim();
        if a.len() == 4 {
            let year: i32 = a.parse().ok()?;
            let month: u32 = b.parse().ok()?;
            let day: u32 = c.parse().ok()?;
            return civil_utc_midnight_ms(year, month, day);
        }
        if c.len() == 4 {
            let month: u32 = a.parse().ok()?;
            let day: u32 = b.parse().ok()?;
            let year: i32 = c.parse().ok()?;
            return civil_utc_midnight_ms(year, month, day);
        }
    }
    None
}

/// Normalizes and filters one Windows `Uninstall` registry entry into a [`SoftwarePackage`].
///
/// Follows Windows Programs & Features visibility rules: skips entries with no `DisplayName`,
/// `SystemComponent == 1`, non-empty `ParentKeyName`, or update/hotfix `ReleaseType`. Enforces `IN-1`
/// scope invariants (`account_name` and `account_sid` are always `None` when `scope != User`).
#[must_use]
pub fn normalize_uninstall_entry(
    raw: &RawUninstallEntry,
    scope: SoftwareScope,
    arch: SoftwareArch,
    account_name: Option<&str>,
    account_sid: Option<&str>,
) -> Option<SoftwarePackage> {
    if raw.system_component == Some(1) {
        return None;
    }
    if raw.parent_key_name.as_deref().is_some_and(|s| !s.trim().is_empty()) {
        return None;
    }
    if let Some(rel) = raw.release_type.as_deref() {
        let lower = rel.trim().to_ascii_lowercase();
        if matches!(lower.as_str(), "update" | "hotfix" | "security update" | "update rollup") {
            return None;
        }
    }

    let name = sanitize_opt_text(raw.display_name.as_deref(), 256)?;
    let version = raw.display_version.as_deref().map(|v| sanitize_text(v, 128)).unwrap_or_default();
    let publisher = sanitize_opt_text(raw.publisher.as_deref(), 256);
    let install_date_ms = parse_install_date_ms(raw.install_date.as_deref());
    let source = if raw.windows_installer == Some(1) { SoftwareSource::Msi } else { SoftwareSource::RegistryUninstall };

    let (clean_account_name, clean_account_sid) = if scope == SoftwareScope::User {
        (sanitize_opt_text(account_name, 128), sanitize_opt_text(account_sid, 128))
    } else {
        (None, None)
    };

    Some(SoftwarePackage {
        name,
        version,
        publisher,
        install_date_ms,
        scope,
        arch,
        source,
        account_name: clean_account_name,
        account_sid: clean_account_sid,
    })
}

/// Result of scanning one `Uninstall` registry key (`IN-3`, `F119`, `F120`).
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct UninstallKeyScanSummary {
    /// Child subkeys or required metadata values refused with `ERROR_ACCESS_DENIED`.
    pub denied_subkeys: u32,
    /// Child subkeys or required metadata values that failed with a non-denial read error.
    pub unreadable_subkeys: u32,
    /// Subkey enumeration hit the bounded cap (`MAX_UNINSTALL_SUBKEYS_PER_KEY`) or `ERROR_MORE_DATA`.
    pub truncated: bool,
}

impl UninstallKeyScanSummary {
    /// Appends PII-free partial diagnostic notes for any incomplete reads (`IN-3`, `IN-13`).
    pub fn append_notes(self, label: &str, notes: &mut Vec<String>) {
        if self.denied_subkeys > 0 {
            notes.push(format!("{} {label} Uninstall subkey(s) access denied", self.denied_subkeys));
        }
        if self.unreadable_subkeys > 0 {
            notes.push(format!("{} {label} Uninstall subkey(s) unreadable", self.unreadable_subkeys));
        }
        if self.truncated {
            notes.push(format!("{label} Uninstall subkey enumeration truncated"));
        }
    }
}

/// Opening or enumerating a loaded user view failed (IN-3).
pub(super) enum LoadedViewFailure {
    Denied,
    Unreadable,
}

/// None means an absent optional view. A completed scan reports its per-key summary.
pub(super) type LoadedViewResult = Result<Option<UninstallKeyScanSummary>, LoadedViewFailure>;

#[derive(Default)]
pub(super) struct LoadedProfileScanCounts {
    denied_views: u32,
    unreadable_views: u32,
    denied_children: u32,
    unreadable_children: u32,
    truncated_views: u32,
    hku_truncated: bool,
}

impl LoadedProfileScanCounts {
    pub(super) fn record(&mut self, standard: LoadedViewResult, wow: LoadedViewResult) {
        for view in [standard, wow] {
            match view {
                Ok(None) => {}
                Ok(Some(summary)) => {
                    self.denied_children = self.denied_children.saturating_add(summary.denied_subkeys);
                    self.unreadable_children = self.unreadable_children.saturating_add(summary.unreadable_subkeys);
                    if summary.truncated {
                        self.truncated_views = self.truncated_views.saturating_add(1);
                    }
                }
                Err(LoadedViewFailure::Denied) => self.denied_views = self.denied_views.saturating_add(1),
                Err(LoadedViewFailure::Unreadable) => self.unreadable_views = self.unreadable_views.saturating_add(1),
            }
        }
    }

    pub(super) fn record_hku_truncated(&mut self) {
        self.hku_truncated = true;
    }

    pub(super) fn append_notes(self, notes: &mut Vec<String>) {
        if self.denied_views > 0 {
            notes.push(format!("{} loaded user Uninstall view(s) access denied", self.denied_views));
        }
        if self.unreadable_views > 0 {
            notes.push(format!("{} loaded user Uninstall view(s) unreadable", self.unreadable_views));
        }
        if self.denied_children > 0 {
            notes.push(format!("{} loaded user Uninstall subkey(s) access denied", self.denied_children));
        }
        if self.unreadable_children > 0 {
            notes.push(format!("{} loaded user Uninstall subkey(s) unreadable", self.unreadable_children));
        }
        if self.truncated_views > 0 {
            notes.push(format!("{} loaded user Uninstall view(s) truncated", self.truncated_views));
        }
        if self.hku_truncated {
            notes.push("HKEY_USERS enumeration truncated".to_owned());
        }
    }
}

/// Outcome of reading a `ProfileList\<SID>\ProfileImagePath` value (`IN-3`, `F119`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProfileImagePathRead {
    /// String value was present (still subject to env expansion and local-drive validation).
    Present(String),
    /// Value was absent or had a non-string registry type (`REG_DWORD`, `REG_BINARY`, etc.).
    MissingOrWrongType,
    /// Registry ACL denied read access.
    AccessDenied,
    /// Non-denial registry read error.
    Unreadable,
}

/// Summary inputs for constructing a schema-valid [`UnloadedProfilesSummary`] (`IN-1`, `IN-3`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct UnloadedProfileScanCounts {
    /// Unloaded profiles successfully parsed.
    pub scanned: u32,
    /// Unloaded profiles denied access (`ERROR_ACCESS_DENIED`).
    pub access_denied: u32,
    /// Unloaded profiles rejected because the profile directory or `NTUSER.DAT` was a reparse point (`TM-39`).
    pub reparse_rejected: u32,
    /// Unloaded profiles whose `ProfileImagePath` was missing/wrong-type/invalid or whose `NTUSER.DAT` was
    /// missing, corrupt, oversized, truncated, or unreadable.
    pub unavailable: u32,
    /// `ProfileList` subkey enumeration hit the bounded cap or `ERROR_MORE_DATA`.
    pub list_truncated: bool,
}

impl UnloadedProfileScanCounts {
    /// Resolves a `ProfileList` `ProfileImagePath` read into a validated local profile directory or
    /// increments the appropriate failure count so an uninspected profile never silently disappears (`IN-3`).
    pub fn resolve_profile_dir<F>(&mut self, read: ProfileImagePathRead, lookup: F) -> Option<String>
    where
        F: Fn(&str) -> Option<String>,
    {
        match read {
            ProfileImagePathRead::Present(raw) => match expand_and_validate_profile_dir(&raw, lookup) {
                Some(dir) => Some(dir),
                None => {
                    self.unavailable = self.unavailable.saturating_add(1);
                    None
                }
            },
            ProfileImagePathRead::MissingOrWrongType | ProfileImagePathRead::Unreadable => {
                self.unavailable = self.unavailable.saturating_add(1);
                None
            }
            ProfileImagePathRead::AccessDenied => {
                self.access_denied = self.access_denied.saturating_add(1);
                None
            }
        }
    }

    /// Total unloaded profiles that failed inspection.
    #[must_use]
    pub const fn total_failed(&self) -> u32 {
        self.access_denied.saturating_add(self.reparse_rejected).saturating_add(self.unavailable)
    }

    /// Builds a valid [`UnloadedProfilesSummary`] enforcing every `SoftwareInventory::validate()` invariant
    /// with PII-free aggregate diagnostic text (`IN-13`).
    #[must_use]
    pub fn into_summary(self) -> UnloadedProfilesSummary {
        let failed = self.total_failed();
        if failed == 0 && !self.list_truncated {
            return UnloadedProfilesSummary {
                status: ObservationStatus::Ok,
                scanned_count: self.scanned,
                failed_count: 0,
                detail: None,
            };
        }

        let mut parts = Vec::new();
        if self.access_denied > 0 {
            parts.push(format!("{} access denied", self.access_denied));
        }
        if self.reparse_rejected > 0 {
            parts.push(format!("{} refused (reparse point)", self.reparse_rejected));
        }
        if self.unavailable > 0 {
            parts.push(format!("{} unavailable or unreadable", self.unavailable));
        }
        if self.list_truncated {
            parts.push("ProfileList enumeration truncated".to_owned());
        }
        let detail = Some(sanitize_text(&format!("unloaded user profiles: {}", parts.join(", ")), 256));

        let reported_failed = if self.list_truncated { failed.max(1) } else { failed };
        let status = if self.scanned > 0 {
            ObservationStatus::Partial
        } else if !self.list_truncated && self.access_denied == failed {
            ObservationStatus::AccessDenied
        } else {
            ObservationStatus::Unavailable
        };

        UnloadedProfilesSummary { status, scanned_count: self.scanned, failed_count: reported_failed, detail }
    }
}

/// Normalizes, deduplicates, sorts canonically, and enforces both `MAX_PACKAGES` (4,096, `IN-14`) and the
/// `INVENTORY_MAX_SECTION_BYTES` (1 MiB, `IN-8`) ceiling on `software`.
#[must_use]
pub fn cap_and_finalize_software(
    mut packages: Vec<SoftwarePackage>,
    partial_notes: &[String],
    unloaded_profiles: UnloadedProfilesSummary,
) -> SoftwareInventory {
    packages.retain_mut(|pkg| {
        pkg.name = sanitize_text(&pkg.name, 256);
        pkg.version = sanitize_text(&pkg.version, 128);
        pkg.publisher = sanitize_opt_text(pkg.publisher.as_deref(), 256);
        if pkg.scope == SoftwareScope::User {
            pkg.account_name = sanitize_opt_text(pkg.account_name.as_deref(), 128);
            pkg.account_sid = sanitize_opt_text(pkg.account_sid.as_deref(), 128);
        } else {
            pkg.account_name = None;
            pkg.account_sid = None;
        }
        !pkg.name.is_empty()
    });

    let mut inv = SoftwareInventory { packages: Observed::ok(packages), unloaded_profiles: unloaded_profiles.clone() };
    inv.canonicalize();
    let mut sorted = inv.packages.value.unwrap_or_default();
    sorted.dedup();

    let total_unique = sorted.len();
    let mut notes: Vec<String> = partial_notes.iter().filter_map(|n| sanitize_opt_text(Some(n), 256)).collect();

    if unloaded_profiles.status != ObservationStatus::Ok && unloaded_profiles.status != ObservationStatus::NotApplicable
    {
        if let Some(d) = &unloaded_profiles.detail {
            notes.push(d.clone());
        } else {
            notes.push("unloaded user profile inspection incomplete".to_owned());
        }
    }

    let mut truncated_count = false;
    if total_unique > MAX_PACKAGES {
        sorted.truncate(MAX_PACKAGES);
        truncated_count = true;
        notes.push(format!("software list capped at {MAX_PACKAGES} of {total_unique} (IN-14)"));
    }

    // Also guard against exceeding the 1 MiB canonical section ceiling (`IN-8`) even when count <= 4,096.
    let build_candidate =
        |list: &[SoftwarePackage], base_notes: &[String], extra_note: Option<&str>| -> SoftwareInventory {
            let mut all_notes = base_notes.to_vec();
            if let Some(n) = extra_note {
                all_notes.push(n.to_owned());
            }
            let observed = if all_notes.is_empty() {
                Observed::ok(list.to_vec())
            } else {
                Observed::partial(list.to_vec(), Some(sanitize_text(&all_notes.join("; "), 256)))
            };
            SoftwareInventory { packages: observed, unloaded_profiles: unloaded_profiles.clone() }
        };

    let initial = build_candidate(&sorted, &notes, None);
    let initial_bytes =
        InventorySectionData::Software(Box::new(initial)).canonical_bytes().map(|b| b.len()).unwrap_or(usize::MAX);

    if initial_bytes > INVENTORY_MAX_SECTION_BYTES {
        let mut lo = 0usize;
        let mut hi = sorted.len();
        let size_note = format!("software list trimmed to fit {INVENTORY_MAX_SECTION_BYTES}-byte section cap (IN-8)");
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let cand = build_candidate(&sorted[..mid], &notes, Some(&size_note));
            let len =
                InventorySectionData::Software(Box::new(cand)).canonical_bytes().map(|b| b.len()).unwrap_or(usize::MAX);
            if len <= INVENTORY_MAX_SECTION_BYTES {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        sorted.truncate(lo);
        notes.push(size_note);
    }

    let _ = truncated_count;
    build_candidate(&sorted, &notes, None)
}

/// Validates and finalizes a `software` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_software_section(software: SoftwareInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Software(Box::new(software)))
}

/// Expands `%VAR%` environment placeholders in a Windows `ProfileImagePath` using `lookup` and validates
/// that the resulting path is a safe local absolute drive path (`X:\...`, no UNC, no `..`, no ADS, no NUL).
#[must_use]
pub fn expand_and_validate_profile_dir<F>(raw: &str, lookup: F) -> Option<String>
where
    F: Fn(&str) -> Option<String>,
{
    let trimmed = raw.trim();
    if trimmed.is_empty() || trimmed.len() > 2_048 || trimmed.contains('\0') {
        return None;
    }

    let mut expanded = String::with_capacity(trimmed.len());
    let bytes = trimmed.as_bytes();
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%'
            && let Some(rel_end) = bytes[i + 1..].iter().position(|&b| b == b'%')
        {
            let name = &trimmed[i + 1..i + 1 + rel_end];
            if !name.is_empty()
                && name.len() <= 128
                && let Some(val) = lookup(name)
            {
                if expanded.len().saturating_add(val.len()) > 4_096 {
                    return None;
                }
                expanded.push_str(&val);
                i += rel_end + 2;
                continue;
            }
        }
        let ch = trimmed[i..].chars().next()?;
        if expanded.len().saturating_add(ch.len_utf8()) > 4_096 {
            return None;
        }
        expanded.push(ch);
        i += ch.len_utf8();
    }

    let cleaned = expanded.trim_end_matches('\\');
    let b = cleaned.as_bytes();
    // Require local absolute drive path (`X:\...`) — refuse UNC (`\\server\share`) or relative paths.
    if b.len() < 4 || !b[0].is_ascii_alphabetic() || b[1] != b':' || b[2] != b'\\' {
        return None;
    }
    if cleaned.contains('\0') || cleaned.contains('/') || cleaned[3..].contains(':') {
        return None;
    }
    for segment in cleaned[3..].split('\\') {
        if segment.is_empty() || segment == "." || segment == ".." {
            return None;
        }
    }
    Some(cleaned.to_owned())
}

// ---------------------------------------------------------------------------------------------------------
// Read-only offline Windows Registry Hive (`regf`) parser (zero `unsafe`)
// ---------------------------------------------------------------------------------------------------------

/// Failure reading or validating an offline Windows Registry hive (`NTUSER.DAT`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HiveError {
    /// File is smaller than the 4 KiB `regf` base block.
    TooSmall,
    /// File exceeds [`MAX_HIVE_FILE_BYTES`].
    TooLarge,
    /// Missing `regf` header magic.
    BadMagic,
    /// Base block XOR-32 header checksum mismatch.
    BadChecksum,
    /// Malformed, truncated, out-of-bounds, or cyclic hive structure.
    Corrupt,
    /// Hive exceeded read-byte or cell-count safety budgets.
    BudgetExceeded,
    /// Underlying read failure.
    Io,
}

/// Random-access read-only byte source for offline `regf` hive parsing.
pub trait HiveReadAt {
    /// Reads exactly `buf.len()` bytes starting at `offset`.
    ///
    /// # Errors
    ///
    /// Returns [`HiveError::Io`] or [`HiveError::Corrupt`] on short read or I/O error.
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), HiveError>;
}

impl HiveReadAt for &[u8] {
    fn read_at(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), HiveError> {
        let start = usize::try_from(offset).map_err(|_| HiveError::Corrupt)?;
        let end = start.checked_add(buf.len()).ok_or(HiveError::Corrupt)?;
        let slice = self.get(start..end).ok_or(HiveError::Corrupt)?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

/// Computes and verifies the Windows `regf` base block XOR-32 checksum (`header[0..508]` vs `header[508..512]`).
#[must_use]
pub fn verify_regf_base_block_checksum(header: &[u8; 4096]) -> bool {
    let mut xor: u32 = 0;
    for &chunk in header[..508].as_chunks::<4>().0 {
        xor ^= u32::from_le_bytes(chunk);
    }
    let expected = match xor {
        0xFFFF_FFFF => 0xFFFF_FFFE,
        0 => 1,
        other => other,
    };
    let stored = u32::from_le_bytes([header[508], header[509], header[510], header[511]]);
    stored == expected
}

struct BoundedHiveReader<'a> {
    inner: &'a mut dyn HiveReadAt,
    file_len: u64,
    bins_size: u64,
    bytes_read: usize,
    cells_read: usize,
}

impl<'a> BoundedHiveReader<'a> {
    fn read_exact_budgeted(&mut self, offset: u64, buf: &mut [u8]) -> Result<(), HiveError> {
        let end = offset.checked_add(buf.len() as u64).ok_or(HiveError::Corrupt)?;
        if end > self.file_len {
            return Err(HiveError::Corrupt);
        }
        let next_bytes = self.bytes_read.checked_add(buf.len()).ok_or(HiveError::BudgetExceeded)?;
        if next_bytes > MAX_HIVE_TOTAL_BYTES_READ {
            return Err(HiveError::BudgetExceeded);
        }
        self.inner.read_at(offset, buf)?;
        self.bytes_read = next_bytes;
        Ok(())
    }

    /// Reads an allocated cell payload (excluding the 4-byte leading `i32` cell size).
    fn read_cell(&mut self, rel_offset: u32, max_payload: usize) -> Result<Vec<u8>, HiveError> {
        if rel_offset == REGF_OFFSET_NONE || !rel_offset.is_multiple_of(8) {
            return Err(HiveError::Corrupt);
        }
        self.cells_read = self.cells_read.checked_add(1).ok_or(HiveError::BudgetExceeded)?;
        if self.cells_read > MAX_HIVE_CELLS_READ {
            return Err(HiveError::BudgetExceeded);
        }
        let rel = u64::from(rel_offset);
        if rel.checked_add(8).is_none_or(|e| e > self.bins_size) {
            return Err(HiveError::Corrupt);
        }
        let abs = MIN_HIVE_FILE_BYTES.checked_add(rel).ok_or(HiveError::Corrupt)?;
        let mut size_buf = [0u8; 4];
        self.read_exact_budgeted(abs, &mut size_buf)?;
        let raw_size = i32::from_le_bytes(size_buf);
        if raw_size >= 0 {
            // Unallocated / free cell.
            return Err(HiveError::Corrupt);
        }
        let total_size = usize::try_from(raw_size.unsigned_abs()).map_err(|_| HiveError::Corrupt)?;
        if !(8..=MAX_HIVE_CELL_BYTES).contains(&total_size) {
            return Err(HiveError::Corrupt);
        }
        if rel.checked_add(total_size as u64).is_none_or(|e| e > self.bins_size) {
            return Err(HiveError::Corrupt);
        }
        let payload_len = total_size - 4;
        let read_len = payload_len.min(max_payload);
        let mut payload = vec![0u8; read_len];
        self.read_exact_budgeted(abs + 4, &mut payload)?;
        Ok(payload)
    }
}

struct ParsedNk {
    name: String,
    num_subkeys: u32,
    subkeys_list_offset: u32,
    num_values: u32,
    values_list_offset: u32,
}

fn decode_hive_name(bytes: &[u8], compressed_latin1: bool) -> String {
    if compressed_latin1 {
        bytes.iter().map(|&b| char::from(b)).collect()
    } else {
        let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
        String::from_utf16_lossy(&units)
    }
}

fn read_nk(reader: &mut BoundedHiveReader<'_>, cell_offset: u32) -> Result<ParsedNk, HiveError> {
    // Key names are at most 255 UTF-16 code units (510 bytes) + 0x4C header; 2048 covers any valid `nk`.
    let cell = reader.read_cell(cell_offset, 2048)?;
    if cell.len() < 0x4C || &cell[0..2] != b"nk" {
        return Err(HiveError::Corrupt);
    }
    let flags = u16::from_le_bytes([cell[0x02], cell[0x03]]);
    let num_subkeys = u32::from_le_bytes([cell[0x14], cell[0x15], cell[0x16], cell[0x17]]);
    let subkeys_list_offset = u32::from_le_bytes([cell[0x1C], cell[0x1D], cell[0x1E], cell[0x1F]]);
    let num_values = u32::from_le_bytes([cell[0x24], cell[0x25], cell[0x26], cell[0x27]]);
    let values_list_offset = u32::from_le_bytes([cell[0x28], cell[0x29], cell[0x2A], cell[0x2B]]);
    let name_len = usize::from(u16::from_le_bytes([cell[0x48], cell[0x49]]));
    let name_end = 0x4Cusize.checked_add(name_len).ok_or(HiveError::Corrupt)?;
    let name_bytes = cell.get(0x4C..name_end).ok_or(HiveError::Corrupt)?;
    let name = decode_hive_name(name_bytes, (flags & NK_FLAG_COMP_NAME) != 0);
    Ok(ParsedNk { name, num_subkeys, subkeys_list_offset, num_values, values_list_offset })
}

fn collect_subkey_offsets(
    reader: &mut BoundedHiveReader<'_>,
    list_offset: u32,
    depth: usize,
    visited: &mut BTreeSet<u32>,
    out: &mut Vec<u32>,
    max_entries: usize,
) -> Result<(), HiveError> {
    if list_offset == REGF_OFFSET_NONE {
        return Ok(());
    }
    if depth > MAX_HIVE_RI_DEPTH || !visited.insert(list_offset) {
        return Err(HiveError::Corrupt);
    }
    let cell = reader.read_cell(list_offset, MAX_HIVE_CELL_BYTES)?;
    if cell.len() < 4 {
        return Err(HiveError::Corrupt);
    }
    let sig = &cell[0..2];
    let count = usize::from(u16::from_le_bytes([cell[2], cell[3]]));
    match sig {
        b"li" => {
            for i in 0..count {
                if out.len() >= max_entries {
                    return Err(HiveError::BudgetExceeded);
                }
                let off = 4 + i * 4;
                let Some(slice) = cell.get(off..off + 4) else {
                    return Err(HiveError::Corrupt);
                };
                out.push(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]));
            }
        }
        b"lf" | b"lh" => {
            for i in 0..count {
                if out.len() >= max_entries {
                    return Err(HiveError::BudgetExceeded);
                }
                let off = 4 + i * 8;
                let Some(slice) = cell.get(off..off + 4) else {
                    return Err(HiveError::Corrupt);
                };
                out.push(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]));
            }
        }
        b"ri" => {
            for i in 0..count {
                let off = 4 + i * 4;
                let Some(slice) = cell.get(off..off + 4) else {
                    return Err(HiveError::Corrupt);
                };
                let child_list = u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]);
                collect_subkey_offsets(reader, child_list, depth + 1, visited, out, max_entries)?;
            }
        }
        _ => return Err(HiveError::Corrupt),
    }
    Ok(())
}

fn find_child_nk(
    reader: &mut BoundedHiveReader<'_>,
    parent: &ParsedNk,
    target_name: &str,
) -> Result<Option<ParsedNk>, HiveError> {
    if parent.num_subkeys == 0 {
        return Ok(None);
    }
    if parent.subkeys_list_offset == REGF_OFFSET_NONE {
        return Err(HiveError::Corrupt);
    }
    let mut visited = BTreeSet::new();
    let mut offsets = Vec::new();
    let exceeded = match collect_subkey_offsets(
        reader,
        parent.subkeys_list_offset,
        0,
        &mut visited,
        &mut offsets,
        MAX_UNINSTALL_SUBKEYS_PER_KEY,
    ) {
        Ok(()) => false,
        Err(HiveError::BudgetExceeded) => true,
        Err(err) => return Err(err),
    };
    for off in offsets {
        let child = read_nk(reader, off)?;
        if child.name.eq_ignore_ascii_case(target_name) {
            return Ok(Some(child));
        }
    }
    if exceeded || (parent.num_subkeys as usize) > MAX_UNINSTALL_SUBKEYS_PER_KEY {
        return Err(HiveError::BudgetExceeded);
    }
    Ok(None)
}

fn read_vk_data_bytes(
    reader: &mut BoundedHiveReader<'_>,
    raw_data_size: u32,
    data_offset: u32,
) -> Result<Vec<u8>, HiveError> {
    let inline = (raw_data_size & 0x8000_0000) != 0;
    let len = (raw_data_size & 0x7FFF_FFFF) as usize;
    if len == 0 {
        return Ok(Vec::new());
    }
    if inline {
        if len > 4 {
            return Err(HiveError::Corrupt);
        }
        let bytes = data_offset.to_le_bytes();
        return Ok(bytes[..len].to_vec());
    }
    if len > MAX_HIVE_VALUE_BYTES {
        // Only the 8 Uninstall metadata fields reach `read_vk_data_bytes`; never silently drop an oversized one.
        return Err(HiveError::BudgetExceeded);
    }
    let cell = reader.read_cell(data_offset, len.max(16))?;
    // Handle `db` big-data cells for values > 16,344 bytes.
    if len > 16_344 && cell.len() >= 8 && &cell[0..2] == b"db" {
        let num_segments = usize::from(u16::from_le_bytes([cell[2], cell[3]]));
        let list_off = u32::from_le_bytes([cell[4], cell[5], cell[6], cell[7]]);
        if num_segments == 0 {
            return Err(HiveError::Corrupt);
        }
        if num_segments > 16 {
            return Err(HiveError::BudgetExceeded);
        }
        let list_cell = reader.read_cell(list_off, num_segments * 4)?;
        if list_cell.len() < num_segments * 4 {
            return Err(HiveError::Corrupt);
        }
        let mut combined = Vec::with_capacity(len);
        for i in 0..num_segments {
            let seg_off = u32::from_le_bytes([
                list_cell[i * 4],
                list_cell[i * 4 + 1],
                list_cell[i * 4 + 2],
                list_cell[i * 4 + 3],
            ]);
            let remaining = len.saturating_sub(combined.len());
            if remaining == 0 {
                break;
            }
            let seg_cell = reader.read_cell(seg_off, remaining)?;
            let take = remaining.min(seg_cell.len());
            combined.extend_from_slice(&seg_cell[..take]);
        }
        if combined.len() < len {
            return Err(HiveError::Corrupt);
        }
        return Ok(combined);
    }
    if cell.len() < len {
        return Err(HiveError::Corrupt);
    }
    Ok(cell[..len].to_vec())
}

fn decode_reg_utf16_string(bytes: &[u8]) -> String {
    let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&c| u16::from_le_bytes(c)).collect();
    let end = units.iter().position(|&u| u == 0).unwrap_or(units.len());
    String::from_utf16_lossy(&units[..end])
}

fn read_uninstall_subkey_entry(
    reader: &mut BoundedHiveReader<'_>,
    nk: &ParsedNk,
) -> Result<RawUninstallEntry, HiveError> {
    let mut entry = RawUninstallEntry::default();
    if nk.num_values == 0 {
        return Ok(entry);
    }
    if nk.values_list_offset == REGF_OFFSET_NONE {
        return Err(HiveError::Corrupt);
    }
    let count = usize::try_from(nk.num_values).map_err(|_| HiveError::BudgetExceeded)?;
    if count > MAX_VALUES_PER_SUBKEY {
        return Err(HiveError::BudgetExceeded);
    }
    let list_cell = reader.read_cell(nk.values_list_offset, count * 4)?;
    if list_cell.len() < count * 4 {
        return Err(HiveError::Corrupt);
    }

    for i in 0..count {
        let vk_off =
            u32::from_le_bytes([list_cell[i * 4], list_cell[i * 4 + 1], list_cell[i * 4 + 2], list_cell[i * 4 + 3]]);
        let vk = reader.read_cell(vk_off, MAX_HIVE_CELL_BYTES)?;
        if vk.len() < 0x14 || &vk[0..2] != b"vk" {
            return Err(HiveError::Corrupt);
        }
        let name_len = usize::from(u16::from_le_bytes([vk[0x02], vk[0x03]]));
        let raw_data_size = u32::from_le_bytes([vk[0x04], vk[0x05], vk[0x06], vk[0x07]]);
        let data_offset = u32::from_le_bytes([vk[0x08], vk[0x09], vk[0x0A], vk[0x0B]]);
        let data_type = u32::from_le_bytes([vk[0x0C], vk[0x0D], vk[0x0E], vk[0x0F]]);
        let flags = u16::from_le_bytes([vk[0x10], vk[0x11]]);
        let Some(name_bytes) = vk.get(0x14..0x14 + name_len) else {
            return Err(HiveError::Corrupt);
        };
        let val_name = decode_hive_name(name_bytes, (flags & VK_FLAG_COMP_NAME) != 0);

        // Only read the 8 non-secret Uninstall metadata values (`IN-12`).
        enum Field {
            DisplayName,
            DisplayVersion,
            Publisher,
            InstallDate,
            SystemComponent,
            ParentKeyName,
            ReleaseType,
            WindowsInstaller,
        }
        let field = if val_name.eq_ignore_ascii_case("DisplayName") {
            Field::DisplayName
        } else if val_name.eq_ignore_ascii_case("DisplayVersion") {
            Field::DisplayVersion
        } else if val_name.eq_ignore_ascii_case("Publisher") {
            Field::Publisher
        } else if val_name.eq_ignore_ascii_case("InstallDate") {
            Field::InstallDate
        } else if val_name.eq_ignore_ascii_case("SystemComponent") {
            Field::SystemComponent
        } else if val_name.eq_ignore_ascii_case("ParentKeyName") {
            Field::ParentKeyName
        } else if val_name.eq_ignore_ascii_case("ReleaseType") {
            Field::ReleaseType
        } else if val_name.eq_ignore_ascii_case("WindowsInstaller") {
            Field::WindowsInstaller
        } else {
            continue;
        };

        let data = read_vk_data_bytes(reader, raw_data_size, data_offset)?;

        match field {
            Field::DisplayName if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.display_name = Some(decode_reg_utf16_string(&data));
            }
            Field::DisplayVersion if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.display_version = Some(decode_reg_utf16_string(&data));
            }
            Field::Publisher if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.publisher = Some(decode_reg_utf16_string(&data));
            }
            Field::InstallDate if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.install_date = Some(decode_reg_utf16_string(&data));
            }
            Field::ParentKeyName if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.parent_key_name = Some(decode_reg_utf16_string(&data));
            }
            Field::ReleaseType if matches!(data_type, REG_SZ_TYPE | REG_EXPAND_SZ_TYPE) => {
                entry.release_type = Some(decode_reg_utf16_string(&data));
            }
            Field::SystemComponent if data_type == REG_DWORD_TYPE && data.len() >= 4 => {
                entry.system_component = Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
            }
            Field::WindowsInstaller if data_type == REG_DWORD_TYPE && data.len() >= 4 => {
                entry.windows_installer = Some(u32::from_le_bytes([data[0], data[1], data[2], data[3]]));
            }
            _ => {}
        }
    }

    Ok(entry)
}

/// Parses per-user `Uninstall` entries directly from a read-only offline Windows Registry hive (`NTUSER.DAT`)
/// without mounting it into the live OS registry namespace (`P1.6d`, `TM-39`, `IN-12`).
///
/// Inspects both `Software\Microsoft\Windows\CurrentVersion\Uninstall` (`SoftwareArch::Unknown`) and
/// `Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall` (`SoftwareArch::X86`).
///
/// # Errors
///
/// Returns [`HiveError`] if the file is not a valid `regf` hive, fails header checksum verification, has
/// corrupt structure, or exceeds safety read budgets.
pub fn parse_offline_hive_uninstall_entries(
    source: &mut dyn HiveReadAt,
    file_len: u64,
) -> Result<Vec<(SoftwareArch, RawUninstallEntry)>, HiveError> {
    if file_len < MIN_HIVE_FILE_BYTES {
        return Err(HiveError::TooSmall);
    }
    if file_len > MAX_HIVE_FILE_BYTES {
        return Err(HiveError::TooLarge);
    }

    let mut header = [0u8; 4096];
    source.read_at(0, &mut header)?;
    if &header[0..4] != b"regf" {
        return Err(HiveError::BadMagic);
    }
    if !verify_regf_base_block_checksum(&header) {
        return Err(HiveError::BadChecksum);
    }

    let root_cell_offset = u32::from_le_bytes([header[0x24], header[0x25], header[0x26], header[0x27]]);
    let declared_bins_size = u64::from(u32::from_le_bytes([header[0x28], header[0x29], header[0x2A], header[0x2B]]));
    let available_bins_size = file_len - MIN_HIVE_FILE_BYTES;
    let bins_size = declared_bins_size.min(available_bins_size);
    if bins_size < 0x60 {
        return Err(HiveError::Corrupt);
    }

    let mut reader = BoundedHiveReader { inner: source, file_len, bins_size, bytes_read: 4096, cells_read: 0 };

    let root = read_nk(&mut reader, root_cell_offset)?;
    let mut out = Vec::new();

    let paths: [(&[&str], SoftwareArch); 2] = [
        (&["Software", "Microsoft", "Windows", "CurrentVersion", "Uninstall"], SoftwareArch::Unknown),
        (&["Software", "Wow6432Node", "Microsoft", "Windows", "CurrentVersion", "Uninstall"], SoftwareArch::X86),
    ];

    for (segments, arch) in paths {
        let mut current = ParsedNk {
            name: root.name.clone(),
            num_subkeys: root.num_subkeys,
            subkeys_list_offset: root.subkeys_list_offset,
            num_values: root.num_values,
            values_list_offset: root.values_list_offset,
        };
        let mut found = true;
        for &seg in segments {
            match find_child_nk(&mut reader, &current, seg)? {
                Some(next) => current = next,
                None => {
                    found = false;
                    break;
                }
            }
        }
        if !found || current.num_subkeys == 0 {
            continue;
        }
        if current.subkeys_list_offset == REGF_OFFSET_NONE {
            return Err(HiveError::Corrupt);
        }
        if (current.num_subkeys as usize) > MAX_UNINSTALL_SUBKEYS_PER_KEY {
            return Err(HiveError::BudgetExceeded);
        }
        let mut visited = BTreeSet::new();
        let mut subkey_offsets = Vec::new();
        collect_subkey_offsets(
            &mut reader,
            current.subkeys_list_offset,
            0,
            &mut visited,
            &mut subkey_offsets,
            MAX_UNINSTALL_SUBKEYS_PER_KEY,
        )?;
        for off in subkey_offsets {
            let sub_nk = read_nk(&mut reader, off)?;
            let raw = read_uninstall_subkey_entry(&mut reader, &sub_nk)?;
            out.push((arch, raw));
        }
    }

    Ok(out)
}

// ---------------------------------------------------------------------------------------------------------
// Section 5: `services` parsers, `IN-12` executable path stripper, and capping
// ---------------------------------------------------------------------------------------------------------

/// Maps a Win32 `SERVICE_STATUS_CURRENT_STATE` value (`winsvc.h`) to [`ServiceState`].
#[must_use]
pub const fn classify_service_state(dw_current_state: u32) -> ServiceState {
    match dw_current_state {
        WIN32_SERVICE_RUNNING => ServiceState::Running,
        WIN32_SERVICE_STOPPED => ServiceState::Stopped,
        WIN32_SERVICE_START_PENDING => ServiceState::StartPending,
        WIN32_SERVICE_STOP_PENDING => ServiceState::StopPending,
        WIN32_SERVICE_PAUSED => ServiceState::Paused,
        _ => ServiceState::Unknown,
    }
}

/// Maps Win32 `dwStartType` + `SERVICE_DELAYED_AUTO_START_INFO.fDelayedAutostart` to [`ServiceStartType`].
#[must_use]
pub const fn classify_service_start_type(dw_start_type: u32, delayed_auto_start: bool) -> ServiceStartType {
    match dw_start_type {
        WIN32_SERVICE_AUTO_START if delayed_auto_start => ServiceStartType::AutoDelayed,
        WIN32_SERVICE_AUTO_START => ServiceStartType::Auto,
        WIN32_SERVICE_DEMAND_START => ServiceStartType::Manual,
        WIN32_SERVICE_DISABLED => ServiceStartType::Disabled,
        WIN32_SERVICE_BOOT_START => ServiceStartType::Boot,
        WIN32_SERVICE_SYSTEM_START => ServiceStartType::System,
        _ => ServiceStartType::Unknown,
    }
}

/// Inventory keeps only a path with a clear boundary (IN-12, Q-251).
#[must_use]
pub fn extract_service_executable_path(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    let path = if let Some(quoted) = trimmed.strip_prefix('"') {
        let (path, rest) = quoted.split_once('"')?;
        if !rest.is_empty() && !rest.starts_with(char::is_whitespace) {
            return None;
        }
        path
    } else {
        let mut words = trimmed.split_whitespace();
        let path = words.next()?;
        if path.contains('"') || !service_arguments_are_separate(words) {
            return None;
        }
        path
    };
    // Check the cleaned path before clipping, then the exact prefix the service row will retain.
    let mut cleaned = sanitize_opt_text(Some(path), path.len())?;
    if cleaned.ends_with(['\\', '/']) {
        return None;
    }
    cleaned.truncate(truncate_utf8(&cleaned, 512).trim_end().len());
    (!cleaned.ends_with(['\\', '/'])).then_some(cleaned)
}

fn quoted_or_drive_absolute(word: &str) -> bool {
    word.starts_with('"') || matches!(word.as_bytes(), [drive, b':', b'\\' | b'/', ..] if drive.is_ascii_alphabetic())
}

/// An executable suffix alone cannot distinguish a filename argument from a longer unquoted path.
fn service_arguments_are_separate(words: std::str::SplitWhitespace<'_>) -> bool {
    let mut saw_option = false;
    for word in words {
        if quoted_or_drive_absolute(word) {
            return true;
        }
        if let Some(option) = word.strip_prefix("--").or_else(|| word.strip_prefix(['-', '/'])) {
            let (name, value) = option.split_once(['=', ':']).unzip();
            let name = name.unwrap_or(option);
            if name.starts_with(char::is_alphanumeric)
                && name.chars().all(|c| c.is_alphanumeric() || matches!(c, '-' | '_'))
            {
                if word.starts_with('/') || value.is_some_and(quoted_or_drive_absolute) {
                    return true;
                }
                if value.is_some_and(|v| v.contains(['\\', '/'])) {
                    return false;
                }
                saw_option = true;
                continue;
            }
        }
        // A hyphenated word followed by a relative subpath may still be part of a directory name.
        if !saw_option || word.contains(['\\', '/']) {
            return false;
        }
    }
    true
}

/// Local candidate for the separate RustDesk program checks (PR-311).
/// This lookup accepts unquoted paths with spaces and must never supply inventory.
#[must_use]
pub(super) fn rustdesk_program_candidate(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }

    // Case 1: Quoted executable path `"..." [args...]`.
    if let Some(after_open) = trimmed.strip_prefix('"') {
        if let Some((quoted_exe, _args)) = after_open.split_once('"') {
            return sanitize_opt_text(Some(quoted_exe), 512);
        }
        // Unclosed quote: fail closed by falling through to unquoted boundary stripping.
        return extract_unquoted_executable_path(after_open);
    }

    extract_unquoted_executable_path(trimmed)
}

fn extract_unquoted_executable_path(s: &str) -> Option<String> {
    let trimmed = s.trim();
    if trimmed.is_empty() {
        return None;
    }

    const EXE_EXTENSIONS: [&str; 9] = [".exe", ".com", ".bat", ".cmd", ".sys", ".dll", ".scr", ".msc", ".ps1"];
    let lower = trimmed.to_ascii_lowercase();

    // Find the earliest executable extension that ends the string or is immediately followed by whitespace.
    let mut best_end: Option<usize> = None;
    for ext in EXE_EXTENSIONS {
        let mut search_from = 0usize;
        while let Some(rel_idx) = lower[search_from..].find(ext) {
            let end_idx = search_from + rel_idx + ext.len();
            let boundary_ok = match lower.as_bytes().get(end_idx) {
                None => true,
                Some(&b) => b.is_ascii_whitespace(),
            };
            if boundary_ok {
                best_end = Some(match best_end {
                    Some(prev) => prev.min(end_idx),
                    None => end_idx,
                });
                break;
            }
            search_from = end_idx;
        }
    }

    let extracted = if let Some(end_idx) = best_end {
        &trimmed[..end_idx]
    } else {
        // No recognizable executable extension: take only the first whitespace-delimited token.
        trimmed.split_whitespace().next().unwrap_or("")
    };

    sanitize_opt_text(Some(extracted), 512)
}

/// Normalizes, sorts canonically by `name`, enforces unique `name` (`IN-5`), and caps `services.services`
/// at `MAX_SERVICES` (2,048, `IN-14`) and `INVENTORY_MAX_SECTION_BYTES` (1 MiB, `IN-8`).
#[must_use]
pub fn cap_and_finalize_services(
    mut services: Vec<ServiceInfo>,
    partial_note: Option<String>,
) -> Observed<Vec<ServiceInfo>> {
    services.retain_mut(|svc| {
        svc.name = sanitize_text(&svc.name, 256);
        svc.display_name = sanitize_text(&svc.display_name, 256);
        svc.account = sanitize_opt_text(svc.account.as_deref(), 128);
        svc.executable_path = sanitize_opt_text(svc.executable_path.as_deref(), 512);
        !svc.name.is_empty()
    });

    let mut inv = ServicesInventory { services: Observed::ok(services) };
    inv.canonicalize();
    let mut sorted = inv.services.value.unwrap_or_default();
    sorted.dedup_by(|a, b| a.name == b.name);

    let total_unique = sorted.len();
    let mut notes = Vec::new();
    if let Some(note) = sanitize_opt_text(partial_note.as_deref(), 256) {
        notes.push(note);
    }

    if total_unique > MAX_SERVICES {
        sorted.truncate(MAX_SERVICES);
        notes.push(format!("service list capped at {MAX_SERVICES} of {total_unique} (IN-14)"));
    }

    let build_candidate =
        |list: &[ServiceInfo], base_notes: &[String], extra_note: Option<&str>| -> Observed<Vec<ServiceInfo>> {
            let mut all_notes = base_notes.to_vec();
            if let Some(n) = extra_note {
                all_notes.push(n.to_owned());
            }
            if all_notes.is_empty() {
                Observed::ok(list.to_vec())
            } else {
                Observed::partial(list.to_vec(), Some(sanitize_text(&all_notes.join("; "), 256)))
            }
        };

    let initial = build_candidate(&sorted, &notes, None);
    let initial_bytes = InventorySectionData::Services(Box::new(ServicesInventory { services: initial }))
        .canonical_bytes()
        .map(|b| b.len())
        .unwrap_or(usize::MAX);

    if initial_bytes > INVENTORY_MAX_SECTION_BYTES {
        let size_note = format!("service list trimmed to fit {INVENTORY_MAX_SECTION_BYTES}-byte section cap (IN-8)");
        let mut lo = 0usize;
        let mut hi = sorted.len();
        while lo < hi {
            let mid = lo + (hi - lo).div_ceil(2);
            let cand = build_candidate(&sorted[..mid], &notes, Some(&size_note));
            let len = InventorySectionData::Services(Box::new(ServicesInventory { services: cand }))
                .canonical_bytes()
                .map(|b| b.len())
                .unwrap_or(usize::MAX);
            if len <= INVENTORY_MAX_SECTION_BYTES {
                lo = mid;
            } else {
                hi = mid - 1;
            }
        }
        sorted.truncate(lo);
        notes.push(size_note);
    }

    build_candidate(&sorted, &notes, None)
}

/// Validates and finalizes a `services` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation or canonical encoding fails.
pub fn finalize_services_section(services: ServicesInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Services(Box::new(services)))
}

// ---------------------------------------------------------------------------------------------------------
// Test hive builder (shared between portable unit tests and native Windows file-handle tests)
// ---------------------------------------------------------------------------------------------------------

/// Builds a minimal, checksum-valid Windows Registry `regf` hive containing per-user `Uninstall` entries
/// under `Software\Microsoft\Windows\CurrentVersion\Uninstall` (and optionally `Wow6432Node`) for testing
/// offline unloaded-profile inspection without touching any real user profile.
#[cfg(test)]
pub(crate) fn build_test_regf_hive(
    uninstall_apps: &[(&str, RawUninstallEntry)],
    wow64_apps: &[(&str, RawUninstallEntry)],
) -> Vec<u8> {
    struct HiveBuilder {
        hbin: Vec<u8>,
    }

    impl HiveBuilder {
        fn new() -> Self {
            // 32-byte `hbin` header at offset 0 of bin data (file offset 0x1000).
            let mut hbin = vec![0u8; 0x20];
            hbin[0..4].copy_from_slice(b"hbin");
            // offset=0, size filled in finish()
            Self { hbin }
        }

        fn alloc_cell(&mut self, payload: &[u8]) -> u32 {
            let offset = self.hbin.len() as u32;
            let raw_total = 4 + payload.len();
            let aligned_total = (raw_total + 7) & !7;
            let neg_size = -(aligned_total as i32);
            self.hbin.extend_from_slice(&neg_size.to_le_bytes());
            self.hbin.extend_from_slice(payload);
            self.hbin.resize(self.hbin.len() + (aligned_total - raw_total), 0);
            offset
        }

        fn alloc_vk_sz(&mut self, name: &str, value: &str) -> u32 {
            let mut utf16_bytes = Vec::new();
            for u in value.encode_utf16() {
                utf16_bytes.extend_from_slice(&u.to_le_bytes());
            }
            utf16_bytes.extend_from_slice(&0u16.to_le_bytes());
            let data_off = self.alloc_cell(&utf16_bytes);
            self.alloc_vk_raw(name, REG_SZ_TYPE, utf16_bytes.len() as u32, data_off)
        }

        fn alloc_vk_dword(&mut self, name: &str, value: u32) -> u32 {
            // Inline 4-byte DWORD (`0x8000_0000 | 4`).
            self.alloc_vk_raw(name, REG_DWORD_TYPE, 0x8000_0004, value)
        }

        fn alloc_vk_raw(&mut self, name: &str, data_type: u32, raw_data_size: u32, data_offset: u32) -> u32 {
            let name_bytes = name.as_bytes();
            let mut buf = vec![0u8; 0x14 + name_bytes.len()];
            buf[0..2].copy_from_slice(b"vk");
            buf[2..4].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf[4..8].copy_from_slice(&raw_data_size.to_le_bytes());
            buf[8..12].copy_from_slice(&data_offset.to_le_bytes());
            buf[12..16].copy_from_slice(&data_type.to_le_bytes());
            buf[16..18].copy_from_slice(&VK_FLAG_COMP_NAME.to_le_bytes());
            buf[0x14..].copy_from_slice(name_bytes);
            self.alloc_cell(&buf)
        }

        fn alloc_value_list(&mut self, vk_offsets: &[u32]) -> u32 {
            let mut buf = Vec::with_capacity(vk_offsets.len() * 4);
            for &off in vk_offsets {
                buf.extend_from_slice(&off.to_le_bytes());
            }
            self.alloc_cell(&buf)
        }

        fn alloc_lh_list(&mut self, child_offsets: &[u32]) -> u32 {
            let mut buf = vec![0u8; 4 + child_offsets.len() * 8];
            buf[0..2].copy_from_slice(b"lh");
            buf[2..4].copy_from_slice(&(child_offsets.len() as u16).to_le_bytes());
            for (i, &off) in child_offsets.iter().enumerate() {
                buf[4 + i * 8..8 + i * 8].copy_from_slice(&off.to_le_bytes());
            }
            self.alloc_cell(&buf)
        }

        fn alloc_nk(&mut self, name: &str, subkeys: &[u32], values: &[u32]) -> u32 {
            let subkeys_off = if subkeys.is_empty() { REGF_OFFSET_NONE } else { self.alloc_lh_list(subkeys) };
            let values_off = if values.is_empty() { REGF_OFFSET_NONE } else { self.alloc_value_list(values) };
            let name_bytes = name.as_bytes();
            let mut buf = vec![0u8; 0x4C + name_bytes.len()];
            buf[0..2].copy_from_slice(b"nk");
            buf[2..4].copy_from_slice(&NK_FLAG_COMP_NAME.to_le_bytes());
            buf[0x14..0x18].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
            buf[0x1C..0x20].copy_from_slice(&subkeys_off.to_le_bytes());
            buf[0x24..0x28].copy_from_slice(&(values.len() as u32).to_le_bytes());
            buf[0x28..0x2C].copy_from_slice(&values_off.to_le_bytes());
            buf[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf[0x4C..].copy_from_slice(name_bytes);
            self.alloc_cell(&buf)
        }

        fn add_uninstall_subkeys(&mut self, apps: &[(&str, RawUninstallEntry)]) -> Vec<u32> {
            let mut subkeys = Vec::with_capacity(apps.len());
            for (key_name, entry) in apps {
                let mut vks = Vec::new();
                if let Some(v) = &entry.display_name {
                    vks.push(self.alloc_vk_sz("DisplayName", v));
                }
                if let Some(v) = &entry.display_version {
                    vks.push(self.alloc_vk_sz("DisplayVersion", v));
                }
                if let Some(v) = &entry.publisher {
                    vks.push(self.alloc_vk_sz("Publisher", v));
                }
                if let Some(v) = &entry.install_date {
                    vks.push(self.alloc_vk_sz("InstallDate", v));
                }
                if let Some(v) = entry.system_component {
                    vks.push(self.alloc_vk_dword("SystemComponent", v));
                }
                if let Some(v) = &entry.parent_key_name {
                    vks.push(self.alloc_vk_sz("ParentKeyName", v));
                }
                if let Some(v) = &entry.release_type {
                    vks.push(self.alloc_vk_sz("ReleaseType", v));
                }
                if let Some(v) = entry.windows_installer {
                    vks.push(self.alloc_vk_dword("WindowsInstaller", v));
                }
                // Deliberately include an unrelated secret-looking UninstallString to prove `IN-12` skips it.
                vks.push(self.alloc_vk_sz("UninstallString", r#""C:\app\uninst.exe" --secret=never_collected"#));
                subkeys.push(self.alloc_nk(key_name, &[], &vks));
            }
            subkeys
        }

        fn finish(mut self, root_off: u32) -> Vec<u8> {
            let aligned_bins = (self.hbin.len() + 4095) & !4095;
            self.hbin.resize(aligned_bins, 0);
            let bins_size = self.hbin.len() as u32;
            self.hbin[8..12].copy_from_slice(&bins_size.to_le_bytes());

            let mut header = [0u8; 4096];
            header[0..4].copy_from_slice(b"regf");
            header[4..8].copy_from_slice(&1u32.to_le_bytes()); // primary_sequence
            header[8..12].copy_from_slice(&1u32.to_le_bytes()); // secondary_sequence
            header[0x14..0x18].copy_from_slice(&1u32.to_le_bytes()); // major version
            header[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes()); // minor version
            header[0x24..0x28].copy_from_slice(&root_off.to_le_bytes());
            header[0x28..0x2C].copy_from_slice(&bins_size.to_le_bytes());

            let mut xor: u32 = 0;
            for &chunk in header[..508].as_chunks::<4>().0 {
                xor ^= u32::from_le_bytes(chunk);
            }
            let checksum = match xor {
                0xFFFF_FFFF => 0xFFFF_FFFE,
                0 => 1,
                other => other,
            };
            header[508..512].copy_from_slice(&checksum.to_le_bytes());

            let mut out = Vec::with_capacity(4096 + self.hbin.len());
            out.extend_from_slice(&header);
            out.extend_from_slice(&self.hbin);
            out
        }
    }

    let mut b = HiveBuilder::new();
    let std_apps = b.add_uninstall_subkeys(uninstall_apps);
    let uninstall_nk = b.alloc_nk("Uninstall", &std_apps, &[]);
    let cv_nk = b.alloc_nk("CurrentVersion", &[uninstall_nk], &[]);
    let win_nk = b.alloc_nk("Windows", &[cv_nk], &[]);
    let ms_nk = b.alloc_nk("Microsoft", &[win_nk], &[]);

    let mut software_children = vec![ms_nk];
    if !wow64_apps.is_empty() {
        let w_apps = b.add_uninstall_subkeys(wow64_apps);
        let w_uninst = b.alloc_nk("Uninstall", &w_apps, &[]);
        let w_cv = b.alloc_nk("CurrentVersion", &[w_uninst], &[]);
        let w_win = b.alloc_nk("Windows", &[w_cv], &[]);
        let w_ms = b.alloc_nk("Microsoft", &[w_win], &[]);
        let wow_nk = b.alloc_nk("Wow6432Node", &[w_ms], &[]);
        software_children.push(wow_nk);
    }

    let sw_nk = b.alloc_nk("Software", &software_children, &[]);
    let root_nk = b.alloc_nk("Cmi-CreateHive{test}", &[sw_nk], &[]);
    b.finish(root_nk)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn loaded_packages(
        standard: LoadedViewResult,
        wow: LoadedViewResult,
        packages: Vec<SoftwarePackage>,
        mut notes: Vec<String>,
    ) -> Observed<Vec<SoftwarePackage>> {
        let mut counts = LoadedProfileScanCounts::default();
        counts.record(standard, wow);
        counts.append_notes(&mut notes);
        cap_and_finalize_software(packages, &notes, UnloadedProfileScanCounts::default().into_summary()).packages
    }

    fn loaded_package(arch: SoftwareArch) -> SoftwarePackage {
        normalize_uninstall_entry(
            &RawUninstallEntry { display_name: Some("App 00000".to_owned()), ..Default::default() },
            SoftwareScope::User,
            arch,
            None,
            None,
        )
        .expect("readable user package")
    }

    fn assert_partial_with_package(standard: LoadedViewResult, wow: LoadedViewResult, arch: SoftwareArch) {
        let pkg = loaded_package(arch);
        let observed = loaded_packages(standard, wow, vec![pkg.clone()], vec![]);
        assert_eq!(observed.value, Some(vec![pkg]));
        assert_eq!(observed.status, ObservationStatus::Partial);
    }

    fn summary_denied(denied_subkeys: u32) -> UninstallKeyScanSummary {
        UninstallKeyScanSummary { denied_subkeys, ..Default::default() }
    }

    #[test]
    fn in_3_loaded_standard_denied_child_keeps_readable_package() {
        assert_partial_with_package(Ok(Some(summary_denied(1))), Ok(None), SoftwareArch::Unknown);
    }

    #[test]
    fn in_3_loaded_wow_denied_child_keeps_readable_package() {
        assert_partial_with_package(Ok(None), Ok(Some(summary_denied(1))), SoftwareArch::X86);
    }

    #[test]
    fn in_3_loaded_standard_denied_keeps_wow_package() {
        assert_partial_with_package(Err(LoadedViewFailure::Denied), Ok(Some(summary_denied(0))), SoftwareArch::X86);
    }

    #[test]
    fn in_3_loaded_wow_denied_keeps_standard_package() {
        assert_partial_with_package(Ok(Some(summary_denied(0))), Err(LoadedViewFailure::Denied), SoftwareArch::Unknown);
    }

    #[test]
    fn in_3_loaded_standard_unreadable_keeps_wow_package() {
        assert_partial_with_package(Err(LoadedViewFailure::Unreadable), Ok(Some(summary_denied(0))), SoftwareArch::X86);
    }

    #[test]
    fn in_3_loaded_wow_unreadable_keeps_standard_package() {
        assert_partial_with_package(
            Ok(Some(summary_denied(0))),
            Err(LoadedViewFailure::Unreadable),
            SoftwareArch::Unknown,
        );
    }

    #[test]
    fn in_3_loaded_clean_deduplicates_and_allows_absent_metadata() {
        let pkg = loaded_package(SoftwareArch::Unknown);
        assert!(pkg.version.is_empty());
        assert!(pkg.publisher.is_none());
        let observed = loaded_packages(Ok(Some(summary_denied(0))), Ok(None), vec![pkg.clone(), pkg.clone()], vec![]);
        assert_eq!(observed.status, ObservationStatus::Ok);
        assert_eq!(observed.value, Some(vec![pkg]));
    }

    #[test]
    fn in_3_loaded_clean_empty_is_observed_even_with_absent_views() {
        let clean = UninstallKeyScanSummary::default();
        for (standard, wow) in [(Some(clean), Some(clean)), (None, Some(clean)), (Some(clean), None), (None, None)] {
            let observed = loaded_packages(Ok(standard), Ok(wow), vec![], vec![]);
            assert_eq!(observed.status, ObservationStatus::Ok);
            assert_eq!(observed.value, Some(vec![]));
        }
    }

    #[test]
    fn in_3_loaded_clean_does_not_clear_prior_partial_observation() {
        let pkg = loaded_package(SoftwareArch::Unknown);
        let clean = UninstallKeyScanSummary::default();
        let observed =
            loaded_packages(Ok(Some(clean)), Ok(Some(clean)), vec![pkg.clone()], vec!["incomplete".to_owned()]);
        assert_eq!(observed.status, ObservationStatus::Partial);
        assert_eq!(observed.value, Some(vec![pkg]));
    }

    #[test]
    fn in_3_loaded_denied_children_with_no_readable_package_are_partial() {
        let observed = loaded_packages(Ok(Some(summary_denied(1))), Ok(Some(summary_denied(2))), vec![], vec![]);
        assert_eq!(observed.status, ObservationStatus::Partial);
        assert_eq!(observed.value, Some(vec![]));
        assert_eq!(observed.detail.as_deref(), Some("3 loaded user Uninstall subkey(s) access denied"));
    }

    #[test]
    fn in_3_loaded_multiple_profiles_keep_both_failures_and_a_later_success() {
        let mut counts = LoadedProfileScanCounts::default();
        counts.record(Err(LoadedViewFailure::Denied), Err(LoadedViewFailure::Unreadable));
        counts.record(Ok(Some(UninstallKeyScanSummary::default())), Ok(None));
        let mut notes = vec![];
        counts.append_notes(&mut notes);
        let pkg = loaded_package(SoftwareArch::Unknown);
        let observed =
            cap_and_finalize_software(vec![pkg.clone()], &notes, UnloadedProfileScanCounts::default().into_summary())
                .packages;
        assert_eq!(observed.status, ObservationStatus::Partial);
        assert_eq!(observed.value, Some(vec![pkg]));
        assert_eq!(
            observed.detail.as_deref(),
            Some("1 loaded user Uninstall view(s) access denied; 1 loaded user Uninstall view(s) unreadable")
        );
    }

    #[test]
    fn f119_in_3_uninstall_key_denied_unreadable_and_truncated_reads_report_partial_while_clean_reports_ok() {
        let pkg = normalize_uninstall_entry(
            &RawUninstallEntry { display_name: Some("Readable App".to_owned()), ..Default::default() },
            SoftwareScope::Machine,
            SoftwareArch::X86_64,
            None,
            None,
        )
        .expect("absent optional metadata control must normalize cleanly");
        assert!(pkg.version.is_empty());
        assert!(pkg.publisher.is_none());

        // Control: complete key summary produces `Ok`.
        let clean = UninstallKeyScanSummary::default();
        let mut clean_notes = Vec::new();
        clean.append_notes("64-bit", &mut clean_notes);
        let ok_sw = cap_and_finalize_software(
            vec![pkg.clone()],
            &clean_notes,
            UnloadedProfileScanCounts::default().into_summary(),
        );
        assert_eq!(ok_sw.packages.status, ObservationStatus::Ok);
        assert_eq!(ok_sw.packages.value, Some(vec![pkg.clone()]));

        // Non-denial subkey/value read error beside readable package -> `Partial`.
        let unreadable = UninstallKeyScanSummary { unreadable_subkeys: 2, ..Default::default() };
        let mut notes = Vec::new();
        unreadable.append_notes("64-bit", &mut notes);
        let sw_unreadable =
            cap_and_finalize_software(vec![pkg.clone()], &notes, UnloadedProfileScanCounts::default().into_summary());
        assert_eq!(sw_unreadable.packages.status, ObservationStatus::Partial);
        assert_eq!(sw_unreadable.packages.value, Some(vec![pkg.clone()]));
        assert_eq!(sw_unreadable.packages.detail.as_deref(), Some("2 64-bit Uninstall subkey(s) unreadable"));

        // Combined denied + unreadable + truncated across machine & loaded user views -> `Partial`.
        let combined = UninstallKeyScanSummary { denied_subkeys: 1, unreadable_subkeys: 1, truncated: true };
        let mut combo_notes = Vec::new();
        combined.append_notes("32-bit", &mut combo_notes);
        let mut loaded = LoadedProfileScanCounts::default();
        loaded.record(
            Ok(Some(UninstallKeyScanSummary { unreadable_subkeys: 1, truncated: true, ..Default::default() })),
            Ok(None),
        );
        loaded.record_hku_truncated();
        loaded.append_notes(&mut combo_notes);
        let sw_combo = cap_and_finalize_software(
            vec![pkg.clone()],
            &combo_notes,
            UnloadedProfileScanCounts::default().into_summary(),
        );
        assert_eq!(sw_combo.packages.status, ObservationStatus::Partial);
        let detail = sw_combo.packages.detail.as_deref().expect("partial detail");
        assert!(detail.contains("1 32-bit Uninstall subkey(s) access denied"), "{detail}");
        assert!(detail.contains("1 32-bit Uninstall subkey(s) unreadable"), "{detail}");
        assert!(detail.contains("32-bit Uninstall subkey enumeration truncated"), "{detail}");
        assert!(detail.contains("1 loaded user Uninstall subkey(s) unreadable"), "{detail}");
        assert!(detail.contains("1 loaded user Uninstall view(s) truncated"), "{detail}");
        assert!(detail.contains("HKEY_USERS enumeration truncated"), "{detail}");
        assert!(finalize_software_section(sw_combo).is_ok());
    }

    #[test]
    fn f119_in_3_missing_or_wrong_type_profile_image_path_and_truncated_profile_list_report_partial() {
        let lookup = |name: &str| match name.to_ascii_lowercase().as_str() {
            "systemdrive" => Some("C:".to_owned()),
            _ => None,
        };
        let mut counts = UnloadedProfileScanCounts::default();

        // Readable profile resolves cleanly.
        assert_eq!(
            counts.resolve_profile_dir(ProfileImagePathRead::Present(r"%SystemDrive%\Users\alice".to_owned()), lookup),
            Some(r"C:\Users\alice".to_owned())
        );
        counts.scanned = 1;

        // Missing or wrong-type `ProfileImagePath` increments `unavailable` beside readable profile.
        assert_eq!(counts.resolve_profile_dir(ProfileImagePathRead::MissingOrWrongType, lookup), None);
        assert_eq!(counts.unavailable, 1);

        let summary = counts.into_summary();
        assert_eq!(summary.status, ObservationStatus::Partial);
        assert_eq!(summary.scanned_count, 1);
        assert_eq!(summary.failed_count, 1);
        let sw = cap_and_finalize_software(vec![loaded_package(SoftwareArch::Unknown)], &[], summary);
        assert_eq!(sw.packages.status, ObservationStatus::Partial);
        assert!(finalize_software_section(sw).is_ok());

        // Truncated `ProfileList` even with zero scanned profiles produces `Unavailable` + `packages: Partial`.
        let trunc_summary = UnloadedProfileScanCounts { list_truncated: true, ..Default::default() }.into_summary();
        assert_eq!(trunc_summary.status, ObservationStatus::Unavailable);
        assert_eq!(trunc_summary.scanned_count, 0);
        assert_eq!(trunc_summary.failed_count, 1);
        assert!(trunc_summary.detail.as_deref().is_some_and(|d| d.contains("ProfileList enumeration truncated")));
        let sw_trunc = cap_and_finalize_software(vec![], &[], trunc_summary);
        assert_eq!(sw_trunc.packages.status, ObservationStatus::Partial);
        assert!(finalize_software_section(sw_trunc).is_ok());
    }

    #[test]
    fn p1_6d_software_uninstall_normalization_filters_hidden_updates_and_enforces_scope_invariants() {
        assert_eq!(parse_install_date_ms(Some("20261215")), civil_utc_midnight_ms(2026, 12, 15));
        assert_eq!(parse_install_date_ms(Some("2026-12-15")), civil_utc_midnight_ms(2026, 12, 15));
        assert_eq!(parse_install_date_ms(Some("12/15/2026")), civil_utc_midnight_ms(2026, 12, 15));
        assert_eq!(parse_install_date_ms(Some("2026/12/15")), civil_utc_midnight_ms(2026, 12, 15));
        assert_eq!(parse_install_date_ms(Some("not-a-date")), None);
        assert_eq!(parse_install_date_ms(Some("19691231")), None);

        // Machine MSI package strips any stray account fields (`IN-1`).
        let msi = normalize_uninstall_entry(
            &RawUninstallEntry {
                display_name: Some("  7-Zip 24.09 (x64)\0 ".to_owned()),
                display_version: Some("24.09.00.0".to_owned()),
                publisher: Some("Igor Pavlov".to_owned()),
                install_date: Some("20261201".to_owned()),
                windows_installer: Some(1),
                ..Default::default()
            },
            SoftwareScope::Machine,
            SoftwareArch::X86_64,
            Some(r"PC01\ignored"),
            Some("S-1-5-21-1-2-3-1001"),
        )
        .expect("valid machine MSI package");
        assert_eq!(msi.name, "7-Zip 24.09 (x64)");
        assert_eq!(msi.version, "24.09.00.0");
        assert_eq!(msi.source, SoftwareSource::Msi);
        assert_eq!(msi.account_name, None);
        assert_eq!(msi.account_sid, None);
        assert_eq!(msi.install_date_ms, civil_utc_midnight_ms(2026, 12, 1));

        // User-scope package retains account name + SID and allows empty version (`IN-1`).
        let user_pkg = normalize_uninstall_entry(
            &RawUninstallEntry {
                display_name: Some("Visual Studio Code (User)".to_owned()),
                display_version: None,
                publisher: Some("Microsoft Corporation".to_owned()),
                ..Default::default()
            },
            SoftwareScope::User,
            SoftwareArch::Unknown,
            Some(r"PC01\alice"),
            Some("S-1-5-21-1-2-3-1001"),
        )
        .expect("valid user package");
        assert_eq!(user_pkg.version, "");
        assert_eq!(user_pkg.source, SoftwareSource::RegistryUninstall);
        assert_eq!(user_pkg.account_name.as_deref(), Some(r"PC01\alice"));
        assert_eq!(user_pkg.account_sid.as_deref(), Some("S-1-5-21-1-2-3-1001"));

        // Hidden system components, child patch entries, updates/hotfixes, and nameless keys are skipped.
        assert_eq!(
            normalize_uninstall_entry(
                &RawUninstallEntry {
                    display_name: Some("Hidden".to_owned()),
                    system_component: Some(1),
                    ..Default::default()
                },
                SoftwareScope::Machine,
                SoftwareArch::X86_64,
                None,
                None,
            ),
            None
        );
        assert_eq!(
            normalize_uninstall_entry(
                &RawUninstallEntry {
                    display_name: Some("KB5001234".to_owned()),
                    parent_key_name: Some("ParentApp".to_owned()),
                    ..Default::default()
                },
                SoftwareScope::Machine,
                SoftwareArch::X86_64,
                None,
                None,
            ),
            None
        );
        assert_eq!(
            normalize_uninstall_entry(
                &RawUninstallEntry {
                    display_name: Some("Security Update".to_owned()),
                    release_type: Some("Security Update".to_owned()),
                    ..Default::default()
                },
                SoftwareScope::Machine,
                SoftwareArch::X86_64,
                None,
                None,
            ),
            None
        );
        assert_eq!(
            normalize_uninstall_entry(
                &RawUninstallEntry { display_name: Some("   ".to_owned()), ..Default::default() },
                SoftwareScope::Machine,
                SoftwareArch::X86_64,
                None,
                None,
            ),
            None
        );
    }

    #[test]
    fn p1_6d_offline_regf_hive_parser_reads_unloaded_user_uninstall_and_rejects_corrupt_hives() {
        let hive = build_test_regf_hive(
            &[
                (
                    "VSCodeUser",
                    RawUninstallEntry {
                        display_name: Some("Microsoft Visual Studio Code (User)".to_owned()),
                        display_version: Some("1.98.0".to_owned()),
                        publisher: Some("Microsoft Corporation".to_owned()),
                        install_date: Some("20261214".to_owned()),
                        windows_installer: Some(0),
                        ..Default::default()
                    },
                ),
                (
                    "HiddenHelper",
                    RawUninstallEntry {
                        display_name: Some("Internal Component".to_owned()),
                        system_component: Some(1),
                        ..Default::default()
                    },
                ),
            ],
            &[(
                "Old32Tool",
                RawUninstallEntry {
                    display_name: Some("Legacy 32-bit Utility".to_owned()),
                    display_version: Some("2.1".to_owned()),
                    windows_installer: Some(1),
                    ..Default::default()
                },
            )],
        );

        let mut slice: &[u8] = &hive;
        let parsed = parse_offline_hive_uninstall_entries(&mut slice, hive.len() as u64).expect("parse synthetic hive");
        assert_eq!(parsed.len(), 3);

        let pkgs: Vec<SoftwarePackage> = parsed
            .iter()
            .filter_map(|(arch, raw)| {
                normalize_uninstall_entry(
                    raw,
                    SoftwareScope::User,
                    *arch,
                    Some(r"PC01\unloaded"),
                    Some("S-1-5-21-100-200-300-1005"),
                )
            })
            .collect();
        assert_eq!(pkgs.len(), 2, "SystemComponent=1 must be filtered out");
        assert_eq!(pkgs[0].name, "Microsoft Visual Studio Code (User)");
        assert_eq!(pkgs[0].arch, SoftwareArch::Unknown);
        assert_eq!(pkgs[0].source, SoftwareSource::RegistryUninstall);
        assert_eq!(pkgs[1].name, "Legacy 32-bit Utility");
        assert_eq!(pkgs[1].arch, SoftwareArch::X86);
        assert_eq!(pkgs[1].source, SoftwareSource::Msi);

        // Corrupt magic, corrupt checksum, truncated file, and oversized declared length must all fail safely.
        let mut bad_magic = hive.clone();
        bad_magic[0..4].copy_from_slice(b"nope");
        let mut s: &[u8] = &bad_magic;
        assert_eq!(parse_offline_hive_uninstall_entries(&mut s, bad_magic.len() as u64), Err(HiveError::BadMagic));

        let mut bad_cksum = hive.clone();
        bad_cksum[508] ^= 0xFF;
        let mut s2: &[u8] = &bad_cksum;
        assert_eq!(parse_offline_hive_uninstall_entries(&mut s2, bad_cksum.len() as u64), Err(HiveError::BadChecksum));

        let mut tiny: &[u8] = &[0u8; 512];
        assert_eq!(parse_offline_hive_uninstall_entries(&mut tiny, 512), Err(HiveError::TooSmall));

        let mut dummy: &[u8] = &hive;
        assert_eq!(parse_offline_hive_uninstall_entries(&mut dummy, MAX_HIVE_FILE_BYTES + 1), Err(HiveError::TooLarge));
    }

    #[test]
    fn p1_6d_profile_dir_expansion_and_unloaded_profiles_summary_invariants() {
        let lookup = |name: &str| match name.to_ascii_lowercase().as_str() {
            "systemdrive" => Some("C:".to_owned()),
            "systemroot" => Some(r"C:\Windows".to_owned()),
            _ => None,
        };
        assert_eq!(
            expand_and_validate_profile_dir(r"%SystemDrive%\Users\alice\", lookup).as_deref(),
            Some(r"C:\Users\alice")
        );
        // Refuse UNC, traversal, alternate data stream, and relative paths (`TM-39`).
        assert_eq!(expand_and_validate_profile_dir(r"\\attacker\share\alice", lookup), None);
        assert_eq!(expand_and_validate_profile_dir(r"C:\Users\..\Windows", lookup), None);
        assert_eq!(expand_and_validate_profile_dir(r"C:\Users\alice:stream", lookup), None);
        assert_eq!(expand_and_validate_profile_dir(r"Users\alice", lookup), None);

        // UnloadedProfilesSummary status invariants (`IN-1`, `IN-3`).
        let ok = UnloadedProfileScanCounts { scanned: 2, ..Default::default() }.into_summary();
        assert_eq!(ok.status, ObservationStatus::Ok);
        assert_eq!(ok.scanned_count, 2);
        assert_eq!(ok.failed_count, 0);

        let partial = UnloadedProfileScanCounts {
            scanned: 1,
            access_denied: 1,
            reparse_rejected: 1,
            unavailable: 0,
            list_truncated: false,
        }
        .into_summary();
        assert_eq!(partial.status, ObservationStatus::Partial);
        assert_eq!(partial.scanned_count, 1);
        assert_eq!(partial.failed_count, 2);

        let denied = UnloadedProfileScanCounts { access_denied: 2, ..Default::default() }.into_summary();
        assert_eq!(denied.status, ObservationStatus::AccessDenied);
        assert_eq!(denied.scanned_count, 0);
        assert_eq!(denied.failed_count, 2);

        let unavail = UnloadedProfileScanCounts { reparse_rejected: 1, ..Default::default() }.into_summary();
        assert_eq!(unavail.status, ObservationStatus::Unavailable);
        assert_eq!(unavail.scanned_count, 0);
        assert_eq!(unavail.failed_count, 1);

        // Every summary state passes strict `SoftwareInventory::validate()`.
        for summary in [ok, partial, denied, unavail] {
            let inv = SoftwareInventory { packages: Observed::ok(Vec::new()), unloaded_profiles: summary };
            assert!(finalize_software_section(inv).is_ok());
        }
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_strips_all_arguments_and_credentials() {
        assert_eq!(
            extract_service_executable_path(r#""C:\Program Files\OwnRMM\ownrmm-agent.exe" service --token=SECRET123"#)
                .as_deref(),
            Some(r"C:\Program Files\OwnRMM\ownrmm-agent.exe")
        );
        assert_eq!(
            extract_service_executable_path(r"C:\WINDOWS\system32\svchost.exe -k netsvcs -p").as_deref(),
            Some(r"C:\WINDOWS\system32\svchost.exe")
        );
        assert_eq!(
            extract_service_executable_path(r"%SystemRoot%\System32\svchost.exe -k LocalServiceNetworkRestricted")
                .as_deref(),
            Some(r"%SystemRoot%\System32\svchost.exe")
        );
        // Q-251: an unquoted path with spaces cannot be distinguished from positional arguments.
        assert_eq!(
            extract_service_executable_path(
                r"C:\Program Files\Legacy Vendor\My Service.exe --password=hunter2 /api-key:topsecret"
            )
            .as_deref(),
            None
        );
        // Extensionless binary with secret arguments: splits at first whitespace.
        assert_eq!(
            extract_service_executable_path(r"C:\Tools\myservice --secret=abc").as_deref(),
            Some(r"C:\Tools\myservice")
        );
        // Q-251: a missing closing quote leaves the boundary unknown.
        assert_eq!(
            extract_service_executable_path(r#""C:\Program Files\Bad\svc.exe --password=leaked"#).as_deref(),
            None
        );
        assert_eq!(extract_service_executable_path("   "), None);

        // State and start-type classification.
        assert_eq!(classify_service_state(WIN32_SERVICE_RUNNING), ServiceState::Running);
        assert_eq!(classify_service_state(WIN32_SERVICE_STOPPED), ServiceState::Stopped);
        assert_eq!(classify_service_state(WIN32_SERVICE_START_PENDING), ServiceState::StartPending);
        assert_eq!(classify_service_state(WIN32_SERVICE_STOP_PENDING), ServiceState::StopPending);
        assert_eq!(classify_service_state(WIN32_SERVICE_PAUSED), ServiceState::Paused);
        assert_eq!(classify_service_state(99), ServiceState::Unknown);

        assert_eq!(classify_service_start_type(WIN32_SERVICE_AUTO_START, false), ServiceStartType::Auto);
        assert_eq!(classify_service_start_type(WIN32_SERVICE_AUTO_START, true), ServiceStartType::AutoDelayed);
        assert_eq!(classify_service_start_type(WIN32_SERVICE_DEMAND_START, false), ServiceStartType::Manual);
        assert_eq!(classify_service_start_type(WIN32_SERVICE_DISABLED, false), ServiceStartType::Disabled);
        assert_eq!(classify_service_start_type(WIN32_SERVICE_BOOT_START, false), ServiceStartType::Boot);
        assert_eq!(classify_service_start_type(WIN32_SERVICE_SYSTEM_START, false), ServiceStartType::System);
        assert_eq!(classify_service_start_type(99, false), ServiceStartType::Unknown);
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_ignores_a_filename_option_on_an_extensionless_service() {
        for description in [r"C:\Example\worker --input sample", r"C:\Example\worker --input sample.exe"] {
            assert_eq!(extract_service_executable_path(description).as_deref(), Some(r"C:\Example\worker"));
        }
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_keeps_only_a_delimited_name() {
        for (description, expected) in [
            ("  worker  ", "worker"),
            ("worker /input sample.exe", "worker"),
            ("worker\t-i sample.exe", "worker"),
            (r#"  "C:\Example Files\worker" sample.exe"#, r"C:\Example Files\worker"),
            (r#""C:\Example Files\worker.exe""#, r"C:\Example Files\worker.exe"),
        ] {
            assert_eq!(extract_service_executable_path(description).as_deref(), Some(expected));
        }
        for description in [
            "worker sample",
            "worker sample.exe",
            "worker.ExE sample.exe",
            r"C:\Example Files\worker.exe",
            r#""worker.exe"#,
            r#""worker.exe"more"#,
            r#"work"er.exe"#,
            r#""" input"#,
            r#""   " input"#,
        ] {
            assert_eq!(extract_service_executable_path(description), None);
        }
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_requires_a_boundary_independent_of_the_suffix() {
        for suffix in ["EXE", "Com", "BaT", "cMd", "SyS", "DlL", "sCr", "MsC", "Ps1"] {
            let name = format!("tool.{suffix}");
            for description in [name.clone(), format!(r#"{name} "draft.exe""#), format!(r"{name} R:\Data\draft.exe")] {
                assert_eq!(extract_service_executable_path(&description).as_deref(), Some(name.as_str()));
            }
            assert_eq!(extract_service_executable_path(&format!("{name} draft.exe")), None);
        }
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_omits_ambiguous_prefixes_but_keeps_quoted_names() {
        let names = [
            r"R:\Werk - Kopie\Tool.exe",
            r"R:\Werk -Kopie\Tool.exe",
            r"R:\Werk\ - Kopie\Tool.exe",
            r"R:\Werk.exe Kopie\Tool.exe",
            r"R:\Werk.exe Extra Kopie\Tool.exe",
            r"R:\Werk -Kopie Extra\Tool.exe",
            r"R:\Werk - Kopie.exe",
            r"R:\Werk -Kopie.exe",
            r"R:\Werk -Kopie/Tool.exe",
            r"R:\Werk.ExE - Kopie",
        ];
        for name in names {
            let quoted = format!(r#""{name}" /read"#);
            assert_eq!(extract_service_executable_path(&quoted).as_deref(), Some(name));
        }
        let paths = names.map(|name| extract_service_executable_path(&format!("{name} /read")));
        assert!(paths.iter().all(Option::is_none), "{paths:?}");
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_preserves_clear_arguments_and_omits_directories() {
        for (raw, path) in [
            (r"R:\Folder\Tool.exe -k group", r"R:\Folder\Tool.exe"),
            (r"R:\Folder\Tool -x note.exe", r"R:\Folder\Tool"),
            (r"R:\Folder\Tool -x R:\Data\sample.exe", r"R:\Folder\Tool"),
            (r"R:\Folder\Tool -x /input Data\sample.exe", r"R:\Folder\Tool"),
            (r#"R:\Folder\Tool -x "Data\sample.exe""#, r"R:\Folder\Tool"),
            (r"R:\Folder\Tool --input=sample.exe", r"R:\Folder\Tool"),
            (r"R:\Folder\Tool /input:sample.exe", r"R:\Folder\Tool"),
            (r#"R:\Folder\Tool.exe "sample file.exe""#, r"R:\Folder\Tool.exe"),
            (r"R:\Folder\Tool.exe R:\Data\sample.exe", r"R:\Folder\Tool.exe"),
        ] {
            assert_eq!(extract_service_executable_path(raw).as_deref(), Some(path));
        }
        for raw in [r"R:\Folder\", r"R:\Folder\ -k", r"R:\Folder/ /read", r#""R:\Folder\ " /read"#] {
            assert_eq!(extract_service_executable_path(raw), None);
        }
        let over_limit = format!(r"{}\worker", "a".repeat(511));
        assert!(over_limit.len() > 512);
        assert_eq!(extract_service_executable_path(&over_limit), None);
        let directory = format!("\"{}/\0\"", "a".repeat(512));
        assert!(directory.len() > 512);
        assert_eq!(extract_service_executable_path(&directory), None);
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_checks_relative_values_after_an_earlier_option() {
        assert_eq!(extract_service_executable_path(r"R:\Folder\Tool -x --input=Data\sample.exe"), None);
        assert_eq!(extract_service_executable_path(r"R:\Folder\Tool --input=R:Data\sample.exe"), None);
        assert_eq!(
            extract_service_executable_path(r#""R:\Folder\Tool -x --input=Data\sample.exe""#).as_deref(),
            Some(r"R:\Folder\Tool -x --input=Data\sample.exe")
        );
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_omits_relative_directories_in_attached_options() {
        let mut retained = Vec::new();
        for option in ["-Print=", "--Print=", "-Print:", "--Print:"] {
            for value in [r"Proof\studio.exe", r"Proof Set\studio.exe", r" Proof\studio.exe", "Proof/worker.exe"] {
                let path = format!(r"Z:\Art {option}{value}");
                let quoted = format!(r#""{path}" /show"#);
                assert_eq!(extract_service_executable_path(&quoted).as_deref(), Some(path.as_str()));
                if extract_service_executable_path(&format!("{path} /show")).is_some() {
                    retained.push(path);
                }
            }
        }
        for clear in [
            r#"R:\Folder\Tool -x --input="Data\sample.exe""#,
            r"R:\Folder\Tool -x --input=R:\Data\sample.exe",
            r"R:\Folder\Tool -x --input=R:/Data/sample.exe",
            r"R:\Folder\Tool -x --input:R:\Data\sample.exe",
            r#"R:\Folder\Tool -x --input:"Data\sample.exe""#,
            r"R:\Folder\Tool -x --input=sample.exe",
            r"R:\Folder\Tool -x /input=Data\sample.exe",
        ] {
            assert_eq!(extract_service_executable_path(clear).as_deref(), Some(r"R:\Folder\Tool"));
        }
        assert!(retained.is_empty(), "{retained:?}");
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_omits_directories_after_byte_limit_and_trimming() {
        let expected = ServiceInfo {
            name: "Example".to_owned(),
            display_name: "Example worker".to_owned(),
            state: ServiceState::Running,
            start_type: ServiceStartType::Manual,
            account: Some("ExampleAccount".to_owned()),
            executable_path: None,
        };
        let control = Observed::ok(vec![expected.clone()]);
        let absent = finalize_services_section(ServicesInventory { services: control.clone() }).expect("absent path");
        let mut failures = Vec::new();
        for component in ["山".repeat(169), "a".repeat(507)] {
            for separator in ['\\', '/'] {
                let dir = format!(r"Z:\{component}{separator}");
                assert_eq!(dir.len(), 511);
                let path = format!("{dir} worker.exe");
                assert!(path.len() > 512);
                let clear = format!(r#""{dir}worker.exe" /show"#);
                assert_eq!(extract_service_executable_path(&clear), Some(format!("{dir}w")));
                let split = format!(r#""{dir}山.exe" /show"#);
                assert_eq!(extract_service_executable_path(&split), None);
                let complete = format!(r"Z:\{}{separator}山", "a".repeat(505));
                assert_eq!(complete.len(), 512);
                assert_eq!(extract_service_executable_path(&format!("{complete}.exe")), Some(complete));
                let executable_path = extract_service_executable_path(&format!(r#""{path}" /show"#));
                let omitted = executable_path.is_none();
                let row = ServiceInfo { executable_path, ..expected.clone() };
                let services = cap_and_finalize_services(vec![row], None);
                let intact = services == control;
                let section = finalize_services_section(ServicesInventory { services }).expect("service inventory");
                if !omitted || !intact || section != absent {
                    failures.push((component.is_ascii(), separator, omitted, intact, section == absent));
                }
            }
        }
        assert!(failures.is_empty(), "{failures:?}");
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_keeps_filename_options_out_of_canonical_bytes() {
        let service = ServiceInfo {
            name: "Sample".to_owned(),
            display_name: "Sample worker".to_owned(),
            state: ServiceState::Stopped,
            start_type: ServiceStartType::Auto,
            account: None,
            executable_path: extract_service_executable_path(r"C:\Example\worker --input sample.exe"),
        };
        let services = cap_and_finalize_services(vec![service], None);
        let section = finalize_services_section(ServicesInventory { services }).expect("service inventory");
        let text = std::str::from_utf8(&section.canonical_bytes).expect("canonical JSON");
        assert!(text.contains(r#""executable_path":"C:\\Example\\worker""#));
        assert!(!text.contains("--input"));
        assert!(!text.contains("sample.exe"));
    }

    #[test]
    fn p1_6d_in_12_service_executable_path_omission_keeps_the_canonical_service_record() {
        let expected = ServiceInfo {
            name: "Example".to_owned(),
            display_name: "Example worker".to_owned(),
            state: ServiceState::Running,
            start_type: ServiceStartType::Manual,
            account: Some("ExampleAccount".to_owned()),
            executable_path: None,
        };
        for description in ["worker sample.exe", r"R:\Folder\Tool -x --input=Data\sample.exe"] {
            let actual =
                ServiceInfo { executable_path: extract_service_executable_path(description), ..expected.clone() };
            let services = cap_and_finalize_services(vec![actual], None);
            let control = Observed::ok(vec![expected.clone()]);
            assert_eq!(services, control);
            let section = finalize_services_section(ServicesInventory { services }).expect("service inventory");
            let absent = finalize_services_section(ServicesInventory { services: control }).expect("absent path");
            assert_eq!(section, absent);
            let text = std::str::from_utf8(&section.canonical_bytes).expect("canonical JSON");
            assert!(!text.contains("executable_path"));
            assert!(!text.contains("sample.exe"));
        }
    }

    #[test]
    fn p1_6d_in_14_software_and_services_enforce_independent_caps_dedup_and_domain_hashes() {
        // Software: > MAX_PACKAGES (4,096) + duplicate entries -> deduplicated, sorted, capped with Partial status.
        let mut pkgs: Vec<SoftwarePackage> = (0..(MAX_PACKAGES + 30))
            .map(|i| SoftwarePackage {
                name: format!("App {i:05}"),
                version: "1.0.0".to_owned(),
                publisher: Some("Vendor".to_owned()),
                install_date_ms: None,
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            })
            .collect();
        // Add an exact duplicate of App 00000.
        pkgs.push(pkgs[0].clone());

        let sw = cap_and_finalize_software(
            pkgs,
            &[],
            UnloadedProfileScanCounts { scanned: 1, ..Default::default() }.into_summary(),
        );
        assert_eq!(sw.packages.status, ObservationStatus::Partial);
        let sw_list = sw.packages.value.as_ref().expect("capped software list");
        assert_eq!(sw_list.len(), MAX_PACKAGES);
        assert_eq!(sw_list[0].name, "App 00000");
        assert_eq!(sw_list[1].name, "App 00001", "exact duplicate must be removed");

        // Services: > MAX_SERVICES (2,048) + duplicate service name -> unique, sorted, capped with Partial status.
        let mut svcs: Vec<ServiceInfo> = (0..(MAX_SERVICES + 25))
            .map(|i| ServiceInfo {
                name: format!("Svc{i:05}"),
                display_name: format!("Service {i:05}"),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: Some("LocalSystem".to_owned()),
                executable_path: Some(r"C:\Windows\System32\svchost.exe".to_owned()),
            })
            .collect();
        svcs.push(svcs[0].clone());

        let capped_svcs = cap_and_finalize_services(svcs, None);
        assert_eq!(capped_svcs.status, ObservationStatus::Partial);
        let svc_list = capped_svcs.value.as_ref().expect("capped service list");
        assert_eq!(svc_list.len(), MAX_SERVICES);
        assert_eq!(svc_list[0].name, "Svc00000");
        assert_eq!(svc_list[1].name, "Svc00001", "duplicate service name must be removed (IN-5)");

        let f_sw1 = finalize_software_section(sw.clone()).expect("finalize software 1");
        let f_sw2 = finalize_software_section(sw).expect("finalize software 2");
        let f_svc1 = finalize_services_section(ServicesInventory { services: capped_svcs.clone() })
            .expect("finalize services 1");
        let f_svc2 =
            finalize_services_section(ServicesInventory { services: capped_svcs }).expect("finalize services 2");

        assert!(f_sw1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
        assert!(f_svc1.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES);
        assert_eq!(f_sw1.section_sha256, f_sw2.section_sha256);
        assert_eq!(f_svc1.section_sha256, f_svc2.section_sha256);
        assert_ne!(f_sw1.section_sha256, f_svc1.section_sha256);
    }

    fn build_single_subkey_many_values_hive(filler_values: usize, include_display_name_last: bool) -> Vec<u8> {
        let mut hbin = vec![0u8; 0x20];
        hbin[0..4].copy_from_slice(b"hbin");

        let alloc_cell = |hbin: &mut Vec<u8>, payload: &[u8]| -> u32 {
            let offset = hbin.len() as u32;
            let raw_total = 4 + payload.len();
            let aligned_total = (raw_total + 7) & !7;
            let neg_size = -(aligned_total as i32);
            hbin.extend_from_slice(&neg_size.to_le_bytes());
            hbin.extend_from_slice(payload);
            hbin.resize(hbin.len() + (aligned_total - raw_total), 0);
            offset
        };

        let alloc_vk_raw =
            |hbin: &mut Vec<u8>, name: &str, data_type: u32, raw_data_size: u32, data_offset: u32| -> u32 {
                let name_bytes = name.as_bytes();
                let mut buf = vec![0u8; 0x14 + name_bytes.len()];
                buf[0..2].copy_from_slice(b"vk");
                buf[2..4].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
                buf[4..8].copy_from_slice(&raw_data_size.to_le_bytes());
                buf[8..12].copy_from_slice(&data_offset.to_le_bytes());
                buf[12..16].copy_from_slice(&data_type.to_le_bytes());
                buf[16..18].copy_from_slice(&VK_FLAG_COMP_NAME.to_le_bytes());
                buf[0x14..].copy_from_slice(name_bytes);
                alloc_cell(hbin, &buf)
            };

        let alloc_vk_sz = |hbin: &mut Vec<u8>, name: &str, value: &str| -> u32 {
            let mut utf16_bytes = Vec::new();
            for u in value.encode_utf16() {
                utf16_bytes.extend_from_slice(&u.to_le_bytes());
            }
            utf16_bytes.extend_from_slice(&0u16.to_le_bytes());
            let data_off = alloc_cell(hbin, &utf16_bytes);
            alloc_vk_raw(hbin, name, REG_SZ_TYPE, utf16_bytes.len() as u32, data_off)
        };

        let alloc_nk = |hbin: &mut Vec<u8>, name: &str, subkeys: &[u32], values: &[u32]| -> u32 {
            let subkeys_off = if subkeys.is_empty() {
                REGF_OFFSET_NONE
            } else {
                let mut buf = vec![0u8; 4 + subkeys.len() * 8];
                buf[0..2].copy_from_slice(b"lh");
                buf[2..4].copy_from_slice(&(subkeys.len() as u16).to_le_bytes());
                for (i, &off) in subkeys.iter().enumerate() {
                    buf[4 + i * 8..8 + i * 8].copy_from_slice(&off.to_le_bytes());
                }
                alloc_cell(hbin, &buf)
            };
            let values_off = if values.is_empty() {
                REGF_OFFSET_NONE
            } else {
                let mut buf = Vec::with_capacity(values.len() * 4);
                for &off in values {
                    buf.extend_from_slice(&off.to_le_bytes());
                }
                alloc_cell(hbin, &buf)
            };
            let name_bytes = name.as_bytes();
            let mut buf = vec![0u8; 0x4C + name_bytes.len()];
            buf[0..2].copy_from_slice(b"nk");
            buf[2..4].copy_from_slice(&NK_FLAG_COMP_NAME.to_le_bytes());
            buf[0x14..0x18].copy_from_slice(&(subkeys.len() as u32).to_le_bytes());
            buf[0x1C..0x20].copy_from_slice(&subkeys_off.to_le_bytes());
            buf[0x24..0x28].copy_from_slice(&(values.len() as u32).to_le_bytes());
            buf[0x28..0x2C].copy_from_slice(&values_off.to_le_bytes());
            buf[0x48..0x4A].copy_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            buf[0x4C..].copy_from_slice(name_bytes);
            alloc_cell(hbin, &buf)
        };

        let mut vks = Vec::with_capacity(filler_values + usize::from(include_display_name_last));
        for i in 0..filler_values {
            let name = format!("Filler{i:04}");
            vks.push(alloc_vk_raw(&mut hbin, &name, REG_DWORD_TYPE, 0x8000_0004, i as u32));
        }
        if include_display_name_last {
            vks.push(alloc_vk_sz(&mut hbin, "DisplayName", "Tail Value App"));
        }

        let app_nk = alloc_nk(&mut hbin, "ManyValuesApp", &[], &vks);
        let uninstall_nk = alloc_nk(&mut hbin, "Uninstall", &[app_nk], &[]);
        let cv_nk = alloc_nk(&mut hbin, "CurrentVersion", &[uninstall_nk], &[]);
        let win_nk = alloc_nk(&mut hbin, "Windows", &[cv_nk], &[]);
        let ms_nk = alloc_nk(&mut hbin, "Microsoft", &[win_nk], &[]);
        let sw_nk = alloc_nk(&mut hbin, "Software", &[ms_nk], &[]);
        let root_nk = alloc_nk(&mut hbin, "Cmi-CreateHive{test}", &[sw_nk], &[]);

        let aligned_bins = (hbin.len() + 4095) & !4095;
        hbin.resize(aligned_bins, 0);
        let bins_size = hbin.len() as u32;
        hbin[8..12].copy_from_slice(&bins_size.to_le_bytes());

        let mut header = [0u8; 4096];
        header[0..4].copy_from_slice(b"regf");
        header[4..8].copy_from_slice(&1u32.to_le_bytes());
        header[8..12].copy_from_slice(&1u32.to_le_bytes());
        header[0x14..0x18].copy_from_slice(&1u32.to_le_bytes());
        header[0x18..0x1C].copy_from_slice(&5u32.to_le_bytes());
        header[0x24..0x28].copy_from_slice(&root_nk.to_le_bytes());
        header[0x28..0x2C].copy_from_slice(&bins_size.to_le_bytes());
        let mut xor: u32 = 0;
        for &chunk in header[..508].as_chunks::<4>().0 {
            xor ^= u32::from_le_bytes(chunk);
        }
        let checksum = match xor {
            0xFFFF_FFFF => 0xFFFF_FFFE,
            0 => 1,
            other => other,
        };
        header[508..512].copy_from_slice(&checksum.to_le_bytes());

        let mut out = Vec::with_capacity(4096 + hbin.len());
        out.extend_from_slice(&header);
        out.extend_from_slice(&hbin);
        out
    }

    #[test]
    fn f120_in_3_offline_hive_subkey_cap_and_overflow() {
        // 1. Exact subkey cap (`4_096`) succeeds cleanly.
        let exact_names: Vec<String> = (0..MAX_UNINSTALL_SUBKEYS_PER_KEY).map(|i| format!("K{i:04}")).collect();
        let exact_entries: Vec<(&str, RawUninstallEntry)> = exact_names
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let entry = if i + 1 == MAX_UNINSTALL_SUBKEYS_PER_KEY {
                    RawUninstallEntry { display_name: Some("Exact Cap App".to_owned()), ..Default::default() }
                } else {
                    RawUninstallEntry { system_component: Some(1), ..Default::default() }
                };
                (k.as_str(), entry)
            })
            .collect();
        let hive_exact = build_test_regf_hive(&exact_entries, &[]);
        let mut slice_exact: &[u8] = &hive_exact;
        let parsed_exact = parse_offline_hive_uninstall_entries(&mut slice_exact, hive_exact.len() as u64)
            .expect("exact MAX_UNINSTALL_SUBKEYS_PER_KEY subkeys must succeed");
        assert_eq!(parsed_exact.len(), MAX_UNINSTALL_SUBKEYS_PER_KEY);

        // 2. Cap + 1 (`4_097`) subkeys including filtered SystemComponent=1 entries MUST report truncation/error.
        let over_names: Vec<String> = (0..=MAX_UNINSTALL_SUBKEYS_PER_KEY).map(|i| format!("K{i:04}")).collect();
        let over_entries: Vec<(&str, RawUninstallEntry)> = over_names
            .iter()
            .enumerate()
            .map(|(i, k)| {
                let entry = if i == MAX_UNINSTALL_SUBKEYS_PER_KEY {
                    RawUninstallEntry { display_name: Some("Hidden 4097th App".to_owned()), ..Default::default() }
                } else {
                    RawUninstallEntry { system_component: Some(1), ..Default::default() }
                };
                (k.as_str(), entry)
            })
            .collect();
        let hive_over = build_test_regf_hive(&over_entries, &[]);
        let mut slice_over: &[u8] = &hive_over;
        let over_result = parse_offline_hive_uninstall_entries(&mut slice_over, hive_over.len() as u64);
        assert_eq!(
            over_result.as_ref().map(Vec::len),
            Err(&HiveError::BudgetExceeded),
            "4097th offline hive subkey must fail with BudgetExceeded instead of silently dropping"
        );
    }

    #[test]
    fn f120_in_3_offline_hive_value_cap_and_overflow() {
        // 1. Exact value cap (`256`) succeeds and extracts the 256th value (`DisplayName`).
        let hive_val_exact = build_single_subkey_many_values_hive(MAX_VALUES_PER_SUBKEY - 1, true);
        let mut slice_val_exact: &[u8] = &hive_val_exact;
        let parsed_val_exact = parse_offline_hive_uninstall_entries(&mut slice_val_exact, hive_val_exact.len() as u64)
            .expect("exact MAX_VALUES_PER_SUBKEY values must succeed");
        assert_eq!(parsed_val_exact.len(), 1);
        assert_eq!(parsed_val_exact[0].1.display_name.as_deref(), Some("Tail Value App"));

        // 2. Value cap + 1 (`257`) MUST report BudgetExceeded instead of silently ignoring value 257.
        let hive_val_over = build_single_subkey_many_values_hive(MAX_VALUES_PER_SUBKEY, true);
        let mut slice_val_over: &[u8] = &hive_val_over;
        let over_result = parse_offline_hive_uninstall_entries(&mut slice_val_over, hive_val_over.len() as u64);
        assert_eq!(
            over_result,
            Err(HiveError::BudgetExceeded),
            "257th value in offline hive subkey must fail with BudgetExceeded instead of silently dropping"
        );
    }

    #[test]
    fn f120_in_3_offline_hive_oversized_metadata_vk_reports_budget_exceeded() {
        // Build a synthetic hive whose `DisplayName` vk declares > MAX_HIVE_VALUE_BYTES (64 KiB + 2).
        let mut hive = build_test_regf_hive(
            &[(
                "OversizedMeta",
                RawUninstallEntry { display_name: Some("Placeholder".to_owned()), ..Default::default() },
            )],
            &[],
        );
        // Locate the `vk` cell for `DisplayName` and overwrite its raw_data_size field to 65_538 bytes.
        let needle = b"DisplayName";
        let pos = hive
            .windows(needle.len())
            .position(|w| w == needle)
            .expect("DisplayName vk name present in synthetic hive");
        let vk_start = pos - 0x14;
        assert_eq!(&hive[vk_start..vk_start + 2], b"vk");
        let oversized_len = (MAX_HIVE_VALUE_BYTES + 2) as u32;
        hive[vk_start + 4..vk_start + 8].copy_from_slice(&oversized_len.to_le_bytes());

        let mut slice: &[u8] = &hive;
        assert_eq!(
            parse_offline_hive_uninstall_entries(&mut slice, hive.len() as u64),
            Err(HiveError::BudgetExceeded),
            "oversized metadata value in offline hive must fail with BudgetExceeded instead of Ok(None)"
        );
    }

    #[test]
    fn in_8_in_14_software_byte_cap_overflow_below_max_packages_reports_partial_within_1mib() {
        let wide_count = 1_500usize;
        assert!(wide_count < MAX_PACKAGES);
        let wide_publisher = "P".repeat(240);
        let wide_version = "1.".to_owned() + &"9".repeat(118);
        let wide_account = r"CORP\".to_owned() + &"u".repeat(115);
        let wide_sid = "S-1-5-21-1234567890-1234567890-1234567890-".to_owned() + &"1".repeat(75);
        let pkgs: Vec<SoftwarePackage> = (0..wide_count)
            .map(|i| SoftwarePackage {
                name: format!("WideApp-{i:04}-{}", "N".repeat(230)),
                version: wide_version.clone(),
                publisher: Some(wide_publisher.clone()),
                install_date_ms: Some(1_765_756_800_000),
                scope: SoftwareScope::User,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::RegistryUninstall,
                account_name: Some(wide_account.clone()),
                account_sid: Some(wide_sid.clone()),
            })
            .collect();

        // Confirm raw input alone exceeds the 1 MiB canonical ceiling despite count < MAX_PACKAGES.
        let uncapped = SoftwareInventory {
            packages: Observed::ok(pkgs.clone()),
            unloaded_profiles: UnloadedProfileScanCounts::default().into_summary(),
        };
        assert!(
            InventorySectionData::Software(Box::new(uncapped)).canonical_bytes().is_err(),
            "uncapped 1,500 wide packages must exceed the 1 MiB section cap"
        );

        let sw = cap_and_finalize_software(pkgs, &[], UnloadedProfileScanCounts::default().into_summary());
        assert_eq!(sw.packages.status, ObservationStatus::Partial);
        assert!(
            sw.packages.detail.as_deref().is_some_and(|d| d.contains("section cap (IN-8)")),
            "unexpected detail: {:?}",
            sw.packages.detail
        );
        let kept = sw.packages.value.as_ref().expect("trimmed packages");
        assert!(!kept.is_empty() && kept.len() < wide_count, "kept={} should be strictly trimmed", kept.len());

        let finalized = finalize_software_section(sw).expect("byte-capped section must validate and finalize cleanly");
        assert!(
            finalized.canonical_bytes.len() <= INVENTORY_MAX_SECTION_BYTES,
            "finalized bytes {} exceeded 1 MiB cap",
            finalized.canonical_bytes.len()
        );
    }
}
