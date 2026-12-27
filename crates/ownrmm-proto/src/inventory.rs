//! Endpoint inventory sections, canonical hashing, bounded chunking and reassembly
//! (`docs/spec/inventory.md`, IN-1 to IN-15; `docs/spec/protocol.md`, PR-163 to PR-167).
//!
//! This module is pure. It reads no clock and touches no I/O: timestamps and timeouts are passed in by the
//! caller, so both peers and the tests run the exact same canonicaliser, hasher, chunker and bounded
//! reassembler.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::channel::{Capability, Timezone};
use crate::encoding::{Arch, Bytes, Id, OsFamily, Sha256Hex, is_name, require, text_within};
use crate::error::{DecodeError, EncodeError};
use crate::json;

/// The optional protocol v1 feature that carries inventory frames (PR-122, PR-163, IN-15).
pub const INVENTORY_FEATURE: &str = "inventory.v1";

/// The extension for live scheduled services readings with unchanged bytes (PR-163, IN-9).
pub const DAILY_SERVICES_FEATURE: &str = "inventory.daily-services.v1";

/// Maximum raw payload bytes in a single `inventory.chunk` frame: 32 KiB (IN-8, PR-163).
pub const INVENTORY_CHUNK_BYTES: usize = 32 * 1024;
/// Maximum assembled canonical JSON size of one inventory section: 1 MiB (IN-8, IN-14).
pub const INVENTORY_MAX_SECTION_BYTES: usize = 1024 * 1024;
/// Maximum number of chunks in one inventory section (IN-8, IN-14).
pub const INVENTORY_MAX_CHUNKS: u16 = 32;
/// Fixed assembly timeout from the first chunk of an incomplete multi-chunk section, in milliseconds (IN-9,
/// PR-165). Not refreshed by subsequent chunks.
pub const INVENTORY_ASSEMBLY_TIMEOUT_MS: u64 = 30_000;
/// Maximum concurrent incomplete multi-chunk assemblies server-wide (IN-9, IN-14, MT-109).
pub const INVENTORY_ASSEMBLIES_IN_FLIGHT: usize = 64;
/// Default number of historical revisions retained per `(device_id, section)` (MT-109, Q-97).
pub const INVENTORY_HISTORY_PER_SECTION: usize = 100;

/// Maximum physical disks in `hardware.disks` (IN-14).
pub const MAX_DISKS: usize = 64;
/// Maximum logical volumes in `hardware.volumes` (IN-14).
pub const MAX_VOLUMES: usize = 64;
/// Maximum network adapters in `network.adapters` (IN-14).
pub const MAX_ADAPTERS: usize = 64;
/// Maximum IPv4 or IPv6 addresses per adapter (IN-14).
pub const MAX_IP_ADDRESSES: usize = 32;
/// Maximum gateways per adapter (IN-14).
pub const MAX_GATEWAYS: usize = 16;
/// Maximum DNS servers per adapter (IN-14).
pub const MAX_DNS_SERVERS: usize = 16;
/// Maximum installed software packages in `software.packages` (IN-14).
pub const MAX_PACKAGES: usize = 4_096;
/// Maximum services in `services.services` (IN-14).
pub const MAX_SERVICES: usize = 2_048;
/// Maximum local administrators in `accounts.local_administrators` (IN-14).
pub const MAX_LOCAL_ADMINS: usize = 256;
/// Maximum signed-in user sessions in `accounts.signed_in_users` (IN-14).
pub const MAX_SIGNED_IN_USERS: usize = 128;

const SECTION_HASH_PREFIX: &[u8] = b"ownrmm.v1.inventory.";

/// Whether a connection carries the `inventory.v1` feature: both peers announced [`INVENTORY_FEATURE`]
/// (PR-122, PR-149, PR-167, IN-15).
#[must_use]
pub fn inventory_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == INVENTORY_FEATURE);
    listed(agent_features) && listed(server_features)
}

/// PR-167 requires both features on both sides, even if a peer listed the extension alone.
#[must_use]
pub fn daily_services_negotiated(agent_features: &[String], server_features: &[String]) -> bool {
    let listed = |features: &[String]| features.iter().any(|name| name == DAILY_SERVICES_FEATURE);
    inventory_negotiated(agent_features, server_features) && listed(agent_features) && listed(server_features)
}

fn plain_text(text: &str, max_bytes: usize) -> Result<(), DecodeError> {
    text_within(text, max_bytes)?;
    require(!text.contains('\0'))
}

fn nonempty_text(text: &str, max_bytes: usize) -> Result<(), DecodeError> {
    require(!text.is_empty())?;
    plain_text(text, max_bytes)
}

fn opt_text(text: Option<&str>, max_bytes: usize) -> Result<(), DecodeError> {
    match text {
        Some(value) => plain_text(value, max_bytes),
        None => Ok(()),
    }
}

fn is_canonical_mac(text: &str) -> bool {
    let bytes = text.as_bytes();
    bytes.len() == 17
        && bytes.iter().enumerate().all(|(index, &byte)| {
            if index % 3 == 2 { byte == b':' } else { byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte) }
        })
}

// ---------------------------------------------------------------------------------------------------------
// Sections, observation states and tri-state facts
// ---------------------------------------------------------------------------------------------------------

/// The seven independent inventory sections (IN-1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum InventorySection {
    /// Physical machine, BIOS, CPU, memory, disks with SMART, volumes with BitLocker, TPM and firmware.
    Hardware,
    /// Hostname, OS detail, activation, directory join, boot time, pending reboot, timezone and capabilities.
    Os,
    /// Network adapters and addresses.
    Network,
    /// Installed software across machine, loaded user profiles and unloaded user profiles.
    Software,
    /// Operating system services.
    Services,
    /// Local administrators, currently signed-in users and last signed-in user.
    Accounts,
    /// Windows 11 hardware readiness, Windows 10 ESU licence year and 2023 Secure Boot certificates.
    Readiness,
}

impl InventorySection {
    /// Every section of `inventory.v1`, in fixed order.
    pub const ALL: [Self; 7] =
        [Self::Hardware, Self::Os, Self::Network, Self::Software, Self::Services, Self::Accounts, Self::Readiness];

    /// The wire and URL name of this section.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Hardware => "hardware",
            Self::Os => "os",
            Self::Network => "network",
            Self::Software => "software",
            Self::Services => "services",
            Self::Accounts => "accounts",
            Self::Readiness => "readiness",
        }
    }

    /// Parses one of IN-1's seven section names.
    #[must_use]
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "hardware" => Some(Self::Hardware),
            "os" => Some(Self::Os),
            "network" => Some(Self::Network),
            "software" => Some(Self::Software),
            "services" => Some(Self::Services),
            "accounts" => Some(Self::Accounts),
            "readiness" => Some(Self::Readiness),
            _ => None,
        }
    }
}

/// Which clock produced an inventory section's `collected_at_ms` (IN-10, PR-53, PR-166).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum InventoryTimeSource {
    /// Computed from the agent's PR-53 monotonic estimate anchored to `welcome`/`heartbeat.ack`.
    ServerEstimate,
    /// Computed from the endpoint's local wall clock because no valid PR-53 estimate was held.
    DeviceWallClock,
}

impl InventoryTimeSource {
    /// The wire and database name of this time source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ServerEstimate => "server_estimate",
            Self::DeviceWallClock => "device_wall_clock",
        }
    }

    /// Parses a wire or stored time source name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "server_estimate" => Some(Self::ServerEstimate),
            "device_wall_clock" => Some(Self::DeviceWallClock),
            _ => None,
        }
    }
}

/// How an inventory collector obtained a field group (IN-3, D-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ObservationStatus {
    /// Collected cleanly from the operating system.
    Ok,
    /// Collected in part; some sub-sources failed or denied access.
    Partial,
    /// Feature or subsystem does not exist on this OS or hardware (never an error, D-9).
    NotApplicable,
    /// Collector lacked OS permission to read the source.
    AccessDenied,
    /// Source was absent, stopped, timed out or returned an unreadable answer.
    Unavailable,
}

fn option_none<T>() -> Option<T> {
    None
}

/// One collected inventory field group with its explicit observation state (IN-3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Observed<T> {
    /// Whether collection succeeded, was partial, did not apply, was denied or was unavailable.
    pub status: ObservationStatus,
    /// Present for `ok` and `partial`; absent for `not_applicable`, `access_denied` and `unavailable`.
    #[serde(default = "option_none", skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub value: Option<T>,
    /// Optional diagnostic explanation (at most 256 bytes, no NUL, never secrets).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

impl<T> Observed<T> {
    /// A cleanly collected value.
    #[must_use]
    pub const fn ok(value: T) -> Self {
        Self { status: ObservationStatus::Ok, value: Some(value), detail: None }
    }

    /// A partially collected value with diagnostic context.
    #[must_use]
    pub const fn partial(value: T, detail: Option<String>) -> Self {
        Self { status: ObservationStatus::Partial, value: Some(value), detail }
    }

    /// A feature that does not apply on this machine (D-9).
    #[must_use]
    pub const fn not_applicable(detail: Option<String>) -> Self {
        Self { status: ObservationStatus::NotApplicable, value: None, detail }
    }

    /// A source that denied read access.
    #[must_use]
    pub const fn access_denied(detail: Option<String>) -> Self {
        Self { status: ObservationStatus::AccessDenied, value: None, detail }
    }

    /// A source that was unavailable, stopped or unreadable.
    #[must_use]
    pub const fn unavailable(detail: Option<String>) -> Self {
        Self { status: ObservationStatus::Unavailable, value: None, detail }
    }

    /// Validates IN-3's status/value coupling, `detail` bounds, and the inner value when present.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when `status` disagrees with `value`, `detail` is out of bounds, or `check`
    /// fails.
    pub fn validate_with(&self, check: impl FnOnce(&T) -> Result<(), DecodeError>) -> Result<(), DecodeError> {
        opt_text(self.detail.as_deref(), 256)?;
        match (self.status, &self.value) {
            (ObservationStatus::Ok | ObservationStatus::Partial, Some(inner)) => check(inner),
            (
                ObservationStatus::NotApplicable | ObservationStatus::AccessDenied | ObservationStatus::Unavailable,
                None,
            ) => Ok(()),
            _ => Err(DecodeError::Invalid),
        }
    }
}

/// A boolean-like endpoint fact that never collapses unknown or inapplicable states into `false` (IN-4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum TriState {
    /// Observed true / present / eligible.
    Yes,
    /// Observed false / absent / ineligible.
    No,
    /// Could not be determined.
    Unknown,
    /// Does not apply on this platform or hardware (D-9).
    NotApplicable,
}

// ---------------------------------------------------------------------------------------------------------
// Section 1: hardware
// ---------------------------------------------------------------------------------------------------------

/// BIOS / UEFI firmware release identification (`hardware.bios`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BiosInfo {
    /// Firmware vendor (at most 128 bytes).
    pub vendor: String,
    /// Firmware version string (at most 128 bytes).
    pub version: String,
    /// UTC midnight of the BIOS release date in Unix milliseconds; omitted when absent or unparseable (PR-15).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub release_date_ms: Option<u64>,
}

/// Processor details (`hardware.cpu`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct CpuInfo {
    /// Processor brand string (at most 256 bytes).
    pub name: String,
    /// Processor vendor string (at most 128 bytes).
    pub manufacturer: String,
    /// Processor architecture.
    pub arch: Arch,
    /// Number of physical cores.
    pub physical_cores: u32,
    /// Number of logical processors.
    pub logical_cores: u32,
    /// Maximum rated clock speed in MHz, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub max_clock_mhz: Option<u32>,
    /// CPUID family identifier, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub family: Option<u32>,
    /// CPUID model identifier, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub model_id: Option<u32>,
    /// CPUID stepping identifier, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub stepping: Option<u32>,
}

/// Physical memory summary (`hardware.memory`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct MemoryInfo {
    /// Installed physical memory in KiB.
    pub total_kib: u64,
    /// Total DIMM slots on the board, when reported by SMBIOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub slots_total: Option<u16>,
    /// Populated DIMM slots, when reported by SMBIOS.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub slots_used: Option<u16>,
}

/// Media type of a physical disk (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum DiskMediaType {
    /// Spinning magnetic drive.
    Hdd,
    /// NVMe solid-state drive.
    Nvme,
    /// Removable media.
    Removable,
    /// Solid-state drive (SATA/SAS).
    Ssd,
    /// Could not be determined.
    Unknown,
    /// Virtual or paravirtual disk.
    Virtual,
}

/// SMART health status of a physical disk (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SmartStatus {
    /// Drive reports a warning or degraded condition.
    Degraded,
    /// Drive predicts failure.
    Failing,
    /// Drive reports healthy SMART status.
    Healthy,
    /// SMART query failed or returned an unreadable status.
    Unknown,
    /// Drive or bus does not expose SMART telemetry (e.g. virtual disk).
    Unsupported,
}

/// One physical storage device with SMART health (`hardware.disks`).
///
/// Continuously fluctuating drive temperature is intentionally excluded so `hardware`'s canonical hash stays
/// stable; `smart_detail` carries stable status/warning text only, never monotonic counters (IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PhysicalDisk {
    /// OS disk index.
    pub disk_index: u32,
    /// OS device identifier (at most 128 bytes).
    pub device_id: String,
    /// Drive model string (at most 128 bytes).
    pub model: String,
    /// Drive serial number (at most 128 bytes), when exposed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub serial_number: Option<String>,
    /// Bus/interface type such as `NVMe`, `SATA`, `SCSI`, `USB` (at most 64 bytes).
    pub interface_type: String,
    /// Drive media type.
    pub media_type: DiskMediaType,
    /// Total disk capacity in KiB.
    pub size_kib: u64,
    /// SMART health classification.
    pub smart_status: SmartStatus,
    /// Optional stable SMART warning/status text (at most 256 bytes; never monotonic counters).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub smart_detail: Option<String>,
    /// SSD/NVMe wear percentage (0..=100), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub wear_percent: Option<u8>,
}

/// BitLocker volume conversion status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BitLockerConversionStatus {
    /// Volume is fully decrypted.
    FullyDecrypted,
    /// Volume is fully encrypted.
    FullyEncrypted,
    /// Encryption is in progress.
    EncryptionInProgress,
    /// Decryption is in progress.
    DecryptionInProgress,
    /// Encryption is paused.
    EncryptionPaused,
    /// Decryption is paused.
    DecryptionPaused,
    /// Unknown conversion state.
    Unknown,
}

/// BitLocker key-protection status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BitLockerProtectionStatus {
    /// Protection is off or suspended.
    Off,
    /// Protection is active.
    On,
    /// Unknown protection state.
    Unknown,
}

/// BitLocker volume lock status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum BitLockerLockStatus {
    /// Volume is unlocked.
    Unlocked,
    /// Volume is locked.
    Locked,
    /// Unknown lock state.
    Unknown,
}

/// BitLocker state for one logical volume (never carries any recovery key or protector, IN-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct BitLockerVolume {
    /// Encryption conversion state.
    pub conversion_status: BitLockerConversionStatus,
    /// Whether key protection is on or suspended.
    pub protection_status: BitLockerProtectionStatus,
    /// Cipher method name such as `XtsAes256` (at most 64 bytes), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub encryption_method: Option<String>,
    /// Percentage encrypted (0..=100), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub encryption_percentage: Option<u8>,
    /// Lock status.
    pub lock_status: BitLockerLockStatus,
}

/// Stable geometry and BitLocker state of one logical volume (`hardware.volumes`).
///
/// Volatile free space is deliberately omitted so `hardware`'s canonical hash stays stable; live free space
/// travels in `heartbeat.disks` (PR-60, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct VolumeInfo {
    /// Mount point such as `C:\` or `/` (1..=128 bytes).
    pub mount: String,
    /// Filesystem name such as `NTFS` or `ReFS` (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub filesystem: Option<String>,
    /// Total volume capacity in KiB.
    pub total_kib: u64,
    /// BitLocker state for this volume, or `not_applicable` / `access_denied` / `unavailable`.
    pub bitlocker: Observed<BitLockerVolume>,
}

/// Trusted Platform Module status (`hardware.tpm`). Never holds any owner secret or key material (IN-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct TpmInfo {
    /// Whether a TPM device is present.
    pub present: bool,
    /// Whether the TPM is enabled.
    pub enabled: TriState,
    /// Whether the TPM is activated.
    pub activated: TriState,
    /// Whether the TPM is owned.
    pub owned: TriState,
    /// Specification version such as `2.0` (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub spec_version: Option<String>,
    /// Manufacturer identifier text (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub manufacturer_id: Option<String>,
    /// Firmware version text (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub firmware_version: Option<String>,
}

/// Boot firmware architecture.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum FirmwareKind {
    /// UEFI firmware.
    Uefi,
    /// Legacy BIOS firmware.
    Bios,
    /// Could not be determined.
    Unknown,
}

/// Boot firmware and Secure Boot state (`hardware.firmware`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct FirmwareInfo {
    /// UEFI or legacy BIOS.
    pub kind: FirmwareKind,
    /// Whether the firmware supports Secure Boot.
    pub secure_boot_capable: TriState,
    /// Whether Secure Boot is currently enabled.
    pub secure_boot_enabled: TriState,
}

/// The `hardware` inventory section (`P1.6d`, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct HardwareInventory {
    /// System manufacturer (at most 128 bytes).
    pub manufacturer: Observed<String>,
    /// System model (at most 128 bytes).
    pub model: Observed<String>,
    /// System serial number (at most 128 bytes).
    pub serial_number: Observed<String>,
    /// BIOS / UEFI release info.
    pub bios: Observed<BiosInfo>,
    /// Processor details.
    pub cpu: Observed<CpuInfo>,
    /// Physical memory summary.
    pub memory: Observed<MemoryInfo>,
    /// Physical disks with SMART health (at most 64, sorted).
    pub disks: Observed<Vec<PhysicalDisk>>,
    /// Logical volumes with BitLocker state (at most 64, sorted).
    pub volumes: Observed<Vec<VolumeInfo>>,
    /// TPM state.
    pub tpm: Observed<TpmInfo>,
    /// Firmware and Secure Boot state.
    pub firmware: Observed<FirmwareInfo>,
}

impl HardwareInventory {
    /// Sorts all lists in canonical deterministic order with full tie-breakers (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(disks) = &mut self.disks.value {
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
        }
        if let Some(volumes) = &mut self.volumes.value {
            volumes.sort_by(|a, b| a.mount.cmp(&b.mount));
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-5, IN-14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.manufacturer.validate_with(|text| plain_text(text, 128))?;
        self.model.validate_with(|text| plain_text(text, 128))?;
        self.serial_number.validate_with(|text| plain_text(text, 128))?;
        self.bios.validate_with(|bios| {
            plain_text(&bios.vendor, 128)?;
            plain_text(&bios.version, 128)
        })?;
        self.cpu.validate_with(|cpu| {
            plain_text(&cpu.name, 256)?;
            plain_text(&cpu.manufacturer, 128)
        })?;
        self.memory.validate_with(|_| Ok(()))?;
        self.disks.validate_with(|disks| {
            require(disks.len() <= MAX_DISKS)?;
            for disk in disks {
                plain_text(&disk.device_id, 128)?;
                plain_text(&disk.model, 128)?;
                opt_text(disk.serial_number.as_deref(), 128)?;
                plain_text(&disk.interface_type, 64)?;
                opt_text(disk.smart_detail.as_deref(), 256)?;
                require(disk.wear_percent.is_none_or(|wear| wear <= 100))?;
            }
            Ok(())
        })?;
        self.volumes.validate_with(|volumes| {
            require(volumes.len() <= MAX_VOLUMES)?;
            let mut seen_mounts = BTreeSet::new();
            for volume in volumes {
                nonempty_text(&volume.mount, 128)?;
                require(seen_mounts.insert(volume.mount.as_str()))?;
                opt_text(volume.filesystem.as_deref(), 64)?;
                volume.bitlocker.validate_with(|bl| {
                    opt_text(bl.encryption_method.as_deref(), 64)?;
                    require(bl.encryption_percentage.is_none_or(|pct| pct <= 100))
                })?;
            }
            Ok(())
        })?;
        self.tpm.validate_with(|tpm| {
            opt_text(tpm.spec_version.as_deref(), 64)?;
            opt_text(tpm.manufacturer_id.as_deref(), 64)?;
            opt_text(tpm.firmware_version.as_deref(), 64)
        })?;
        self.firmware.validate_with(|_| Ok(()))
    }
}

// ---------------------------------------------------------------------------------------------------------
// Section 2: os
// ---------------------------------------------------------------------------------------------------------

/// Operating system product and build identification (`os.os`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OsDetail {
    /// OS family (`windows`, `macos`, `linux`).
    pub family: OsFamily,
    /// Product name (at most 128 bytes).
    pub name: String,
    /// Version string (at most 128 bytes).
    pub version: String,
    /// Feature release display version such as `24H2` or `22H2` (at most 64 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub display_version: Option<String>,
    /// Build number text such as `26100` or `19045` (at most 128 bytes).
    pub build: String,
    /// Update Build Revision (UBR) integer, when reported on Windows.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub ubr: Option<u32>,
    /// Edition name such as `Pro`, `Enterprise`, `IoT Enterprise LTSC` (at most 128 bytes).
    pub edition: String,
    /// Processor architecture.
    pub arch: Arch,
}

/// OS activation state.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ActivationStatus {
    /// Activated / licensed.
    Licensed,
    /// Not licensed.
    Unlicensed,
    /// In grace period.
    Grace,
    /// In notification state.
    Notification,
    /// In extended grace period.
    ExtendedGrace,
    /// Unknown activation state.
    Unknown,
}

/// OS licence distribution channel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum LicenseChannel {
    /// OEM firmware/preinstalled licence.
    Oem,
    /// Retail licence.
    Retail,
    /// Volume KMS activation.
    VolumeKms,
    /// Volume MAK activation.
    VolumeMak,
    /// Subscription / Entra activation.
    Subscription,
    /// Unknown channel.
    Unknown,
}

/// Operating system activation status (`os.activation`). Never carries any product key (IN-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OsActivation {
    /// Activation status.
    pub status: ActivationStatus,
    /// Licensing channel.
    pub license_channel: LicenseChannel,
    /// Non-secret licensing description (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub description: Option<String>,
}

/// How the endpoint is joined to a directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum JoinKind {
    /// Standalone workgroup machine.
    Workgroup,
    /// On-premises Active Directory domain joined.
    ActiveDirectory,
    /// Microsoft Entra ID joined.
    EntraId,
    /// Hybrid Active Directory + Microsoft Entra ID joined.
    HybridEntraId,
    /// Unknown join state.
    Unknown,
}

/// Directory join information (`os.join`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct DirectoryJoin {
    /// Workgroup, Active Directory, Entra ID or hybrid.
    pub kind: JoinKind,
    /// Active Directory DNS domain name (at most 255 bytes), when domain-joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub domain_name: Option<String>,
    /// Microsoft Entra tenant UUID, when Entra-joined.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional, type = "string"))]
    pub entra_tenant_id: Option<Id>,
    /// Workgroup name (at most 128 bytes), when in a workgroup.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub workgroup_name: Option<String>,
}

/// Why Windows or the OS reports a pending reboot (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PendingRebootReason {
    /// Component-Based Servicing (`RebootPending`).
    Cbs,
    /// Pending computer name change.
    ComputerRename,
    /// Pending domain join / unjoin.
    DomainJoin,
    /// Pending file rename operations.
    FileRename,
    /// Another reboot indicator.
    Other,
    /// Windows Update (`RebootRequired`).
    WindowsUpdate,
}

/// Pending reboot state (`os.pending_reboot`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct PendingReboot {
    /// Whether a reboot is pending.
    pub required: bool,
    /// Sorted, deduplicated reasons (empty when `required == false`).
    pub reasons: Vec<PendingRebootReason>,
}

/// The `os` inventory section (`P1.6d`, IN-1, IN-4).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct OsInventory {
    /// Machine hostname (at most 255 bytes; untrusted display data, PR-66).
    pub hostname: String,
    /// Operating system identity and build.
    pub os: OsDetail,
    /// Activation status.
    pub activation: Observed<OsActivation>,
    /// Domain, Entra or workgroup join state.
    pub join: Observed<DirectoryJoin>,
    /// Boot timestamp in Unix milliseconds (constant for the boot session, PR-15).
    pub boot_time_ms: Observed<u64>,
    /// Pending reboot state and reasons.
    pub pending_reboot: Observed<PendingReboot>,
    /// Machine timezone (same shape as `hello.timezone`, PR-65).
    pub timezone: Timezone,
    /// D-9 / PR-67 capability flags (at most 64).
    #[cfg_attr(any(test, feature = "typescript"), ts(type = "Record<string, Capability>"))]
    pub capabilities: BTreeMap<String, Capability>,
}

impl OsInventory {
    /// Sorts and deduplicates pending reboot reasons (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(pending) = &mut self.pending_reboot.value {
            pending.reasons.sort();
            pending.reasons.dedup();
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-4, PR-67).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        plain_text(&self.hostname, 255)?;
        plain_text(&self.os.name, 128)?;
        plain_text(&self.os.version, 128)?;
        opt_text(self.os.display_version.as_deref(), 64)?;
        plain_text(&self.os.build, 128)?;
        plain_text(&self.os.edition, 128)?;
        self.activation.validate_with(|act| opt_text(act.description.as_deref(), 128))?;
        self.join.validate_with(|join| {
            opt_text(join.domain_name.as_deref(), 255)?;
            opt_text(join.workgroup_name.as_deref(), 128)
        })?;
        self.boot_time_ms.validate_with(|_| Ok(()))?;
        self.pending_reboot.validate_with(|pending| {
            require(pending.reasons.len() <= 6)?;
            require(pending.required || pending.reasons.is_empty())?;
            require(pending.reasons.windows(2).all(|pair| matches!(pair, [a, b] if a < b)))
        })?;
        opt_text(self.timezone.iana.as_deref(), 64)?;
        require((-86_400..=86_400).contains(&self.timezone.utc_offset_s))?;
        require(self.capabilities.len() <= 64)?;
        for (name, capability) in &self.capabilities {
            require(is_name(name, 48, |byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'_'))?;
            opt_text(capability.value.as_deref(), 64)?;
            opt_text(capability.detail.as_deref(), 256)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Section 3: network
// ---------------------------------------------------------------------------------------------------------

/// Kind of network interface (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AdapterKind {
    /// Wired Ethernet.
    Ethernet,
    /// Loopback interface.
    Loopback,
    /// Any other interface type.
    Other,
    /// VPN or tunnel interface (e.g. Tailscale, WireGuard).
    Tunnel,
    /// Hypervisor or virtual switch interface.
    Virtual,
    /// Wireless LAN.
    Wifi,
}

/// Operational status of a network interface (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AdapterStatus {
    /// Media disconnected.
    Disconnected,
    /// Administratively or operationally down.
    Down,
    /// Unknown status.
    Unknown,
    /// Link is up.
    Up,
}

/// One network adapter and its addresses (`network.adapters`).
///
/// Volatile wireless link bitrate is omitted so Wi-Fi rate adaptation does not churn `network`'s hash (IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct NetworkAdapter {
    /// Interface name (1..=128 bytes).
    pub name: String,
    /// Adapter description / hardware name (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub description: Option<String>,
    /// Canonical lowercase colon-separated MAC address (`xx:xx:xx:xx:xx:xx`), when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub mac_address: Option<String>,
    /// Interface kind.
    pub kind: AdapterKind,
    /// Link status.
    pub status: AdapterStatus,
    /// Whether DHCP is enabled, when known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub dhcp_enabled: Option<bool>,
    /// Sorted, deduplicated IPv4 addresses or CIDRs (at most 32, each 1..=64 bytes).
    pub ipv4_addresses: Vec<String>,
    /// Sorted, deduplicated IPv6 addresses or CIDRs (at most 32, each 1..=64 bytes).
    pub ipv6_addresses: Vec<String>,
    /// Sorted, deduplicated default gateways (at most 16, each 1..=64 bytes).
    pub gateways: Vec<String>,
    /// Sorted, deduplicated DNS servers (at most 16, each 1..=64 bytes).
    pub dns_servers: Vec<String>,
    /// Whether the network is metered, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub metered: Option<bool>,
}

/// The `network` inventory section (`P1.6d`, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct NetworkInventory {
    /// Network adapters (at most 64, sorted).
    pub adapters: Observed<Vec<NetworkAdapter>>,
}

impl NetworkInventory {
    /// Sorts adapters (with full tie-breakers) and sorts/deduplicates their address lists (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(adapters) = &mut self.adapters.value {
            for adapter in adapters.iter_mut() {
                adapter.ipv4_addresses.sort();
                adapter.ipv4_addresses.dedup();
                adapter.ipv6_addresses.sort();
                adapter.ipv6_addresses.dedup();
                adapter.gateways.sort();
                adapter.gateways.dedup();
                adapter.dns_servers.sort();
                adapter.dns_servers.dedup();
            }
            adapters.sort_by(|a, b| {
                (
                    a.name.as_str(),
                    a.mac_address.as_deref(),
                    a.description.as_deref(),
                    a.kind,
                    a.status,
                    a.dhcp_enabled,
                    a.ipv4_addresses.as_slice(),
                    a.ipv6_addresses.as_slice(),
                    a.gateways.as_slice(),
                    a.dns_servers.as_slice(),
                    a.metered,
                )
                    .cmp(&(
                        b.name.as_str(),
                        b.mac_address.as_deref(),
                        b.description.as_deref(),
                        b.kind,
                        b.status,
                        b.dhcp_enabled,
                        b.ipv4_addresses.as_slice(),
                        b.ipv6_addresses.as_slice(),
                        b.gateways.as_slice(),
                        b.dns_servers.as_slice(),
                        b.metered,
                    ))
            });
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.adapters.validate_with(|adapters| {
            require(adapters.len() <= MAX_ADAPTERS)?;
            for adapter in adapters {
                nonempty_text(&adapter.name, 128)?;
                opt_text(adapter.description.as_deref(), 256)?;
                if let Some(mac) = &adapter.mac_address {
                    require(is_canonical_mac(mac))?;
                }
                check_sorted_texts(&adapter.ipv4_addresses, MAX_IP_ADDRESSES, 64)?;
                check_sorted_texts(&adapter.ipv6_addresses, MAX_IP_ADDRESSES, 64)?;
                check_sorted_texts(&adapter.gateways, MAX_GATEWAYS, 64)?;
                check_sorted_texts(&adapter.dns_servers, MAX_DNS_SERVERS, 64)?;
            }
            Ok(())
        })
    }
}

fn check_sorted_texts(items: &[String], max_items: usize, max_bytes: usize) -> Result<(), DecodeError> {
    require(items.len() <= max_items)?;
    for item in items {
        nonempty_text(item, max_bytes)?;
    }
    require(items.windows(2).all(|pair| matches!(pair, [a, b] if a < b)))
}

// ---------------------------------------------------------------------------------------------------------
// Section 4: software
// ---------------------------------------------------------------------------------------------------------

/// Installation scope of a software package (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SoftwareScope {
    /// Installed machine-wide (HKLM or system package manager).
    Machine,
    /// Scope could not be determined.
    Unknown,
    /// Installed in a user profile (loaded HKCU or unloaded `NTUSER.DAT`).
    User,
}

impl SoftwareScope {
    /// The wire and database name of this installation scope.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Unknown => "unknown",
            Self::User => "user",
        }
    }

    /// Parses a wire or stored software scope name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "machine" => Some(Self::Machine),
            "unknown" => Some(Self::Unknown),
            "user" => Some(Self::User),
            _ => None,
        }
    }
}

/// Target architecture of a software package (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SoftwareArch {
    /// 64-bit ARM.
    Aarch64,
    /// Architecture-neutral package.
    Neutral,
    /// Architecture not reported.
    Unknown,
    /// 32-bit x86 (e.g. `WOW6432Node`).
    X86,
    /// 64-bit x86.
    X86_64,
}

impl SoftwareArch {
    /// The wire and database name of this package architecture.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Aarch64 => "aarch64",
            Self::Neutral => "neutral",
            Self::Unknown => "unknown",
            Self::X86 => "x86",
            Self::X86_64 => "x86_64",
        }
    }

    /// Parses a wire or stored package architecture name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "aarch64" => Some(Self::Aarch64),
            "neutral" => Some(Self::Neutral),
            "unknown" => Some(Self::Unknown),
            "x86" => Some(Self::X86),
            "x86_64" => Some(Self::X86_64),
            _ => None,
        }
    }
}

/// Where the software entry was discovered (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SoftwareSource {
    /// Windows Installer (MSI).
    Msi,
    /// MSIX / AppX package.
    Msix,
    /// Another package source.
    Other,
    /// Windows Uninstall registry key.
    RegistryUninstall,
    /// WinGet package.
    Winget,
}

impl SoftwareSource {
    /// The wire and database name of this software discovery source.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Msi => "msi",
            Self::Msix => "msix",
            Self::Other => "other",
            Self::RegistryUninstall => "registry_uninstall",
            Self::Winget => "winget",
        }
    }

    /// Parses a wire or stored software discovery source name.
    #[must_use]
    pub fn parse(text: &str) -> Option<Self> {
        match text {
            "msi" => Some(Self::Msi),
            "msix" => Some(Self::Msix),
            "other" => Some(Self::Other),
            "registry_uninstall" => Some(Self::RegistryUninstall),
            "winget" => Some(Self::Winget),
            _ => None,
        }
    }
}

/// One installed software entry (`software.packages`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SoftwarePackage {
    /// Product display name (1..=256 bytes).
    pub name: String,
    /// Installed version text (0..=128 bytes; empty when the installer recorded none).
    pub version: String,
    /// Publisher / vendor name (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub publisher: Option<String>,
    /// UTC midnight of install date in Unix milliseconds (PR-15), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub install_date_ms: Option<u64>,
    /// Machine-wide or per-user scope.
    pub scope: SoftwareScope,
    /// Package architecture.
    pub arch: SoftwareArch,
    /// Discovery source.
    pub source: SoftwareSource,
    /// Account name for `scope == user` installs (at most 128 bytes; always absent for `machine`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub account_name: Option<String>,
    /// Account SID for `scope == user` installs (at most 128 bytes; always absent for `machine`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub account_sid: Option<String>,
}

/// Explicit record of unloaded user profile hive inspection (`software.unloaded_profiles`, `P1.6d`, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct UnloadedProfilesSummary {
    /// Whether unloaded user hives were scanned cleanly, partially, denied or unavailable.
    pub status: ObservationStatus,
    /// Number of unloaded user profiles successfully inspected.
    pub scanned_count: u32,
    /// Number of unloaded user profiles that could not be loaded or read.
    pub failed_count: u32,
    /// Diagnostic explanation when partial, denied, unavailable or not applicable (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

/// The `software` inventory section (`P1.6d`, `P1.6b`, `P1.8c`, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SoftwareInventory {
    /// Installed software packages (at most 4,096, sorted).
    pub packages: Observed<Vec<SoftwarePackage>>,
    /// Status of unloaded user profile inspection.
    pub unloaded_profiles: UnloadedProfilesSummary,
}

impl SoftwareInventory {
    /// Sorts installed software packages canonically with full tie-breakers (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(packages) = &mut self.packages.value {
            packages.sort_by(|a, b| {
                (
                    a.name.as_str(),
                    a.version.as_str(),
                    a.scope,
                    a.arch,
                    a.source,
                    a.publisher.as_deref(),
                    a.account_sid.as_deref(),
                    a.account_name.as_deref(),
                    a.install_date_ms,
                )
                    .cmp(&(
                        b.name.as_str(),
                        b.version.as_str(),
                        b.scope,
                        b.arch,
                        b.source,
                        b.publisher.as_deref(),
                        b.account_sid.as_deref(),
                        b.account_name.as_deref(),
                        b.install_date_ms,
                    ))
            });
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.packages.validate_with(|packages| {
            require(packages.len() <= MAX_PACKAGES)?;
            for pkg in packages {
                nonempty_text(&pkg.name, 256)?;
                plain_text(&pkg.version, 128)?;
                opt_text(pkg.publisher.as_deref(), 256)?;
                opt_text(pkg.account_name.as_deref(), 128)?;
                opt_text(pkg.account_sid.as_deref(), 128)?;
                if pkg.scope != SoftwareScope::User {
                    require(pkg.account_name.is_none() && pkg.account_sid.is_none())?;
                }
            }
            Ok(())
        })?;
        opt_text(self.unloaded_profiles.detail.as_deref(), 256)?;
        match self.unloaded_profiles.status {
            ObservationStatus::Ok => require(self.unloaded_profiles.failed_count == 0),
            ObservationStatus::Partial => require(self.unloaded_profiles.failed_count >= 1),
            ObservationStatus::NotApplicable | ObservationStatus::AccessDenied | ObservationStatus::Unavailable => {
                require(self.unloaded_profiles.scanned_count == 0)
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Section 5: services
// ---------------------------------------------------------------------------------------------------------

/// Running state of an OS service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ServiceState {
    /// Service is running.
    Running,
    /// Service is stopped.
    Stopped,
    /// Service is starting.
    StartPending,
    /// Service is stopping.
    StopPending,
    /// Service is paused.
    Paused,
    /// State could not be determined.
    Unknown,
}

/// Start-up configuration of an OS service.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ServiceStartType {
    /// Starts automatically at boot.
    Auto,
    /// Automatic (delayed start).
    AutoDelayed,
    /// Starts on demand.
    Manual,
    /// Disabled.
    Disabled,
    /// Boot-start driver.
    Boot,
    /// System-start driver.
    System,
    /// Unknown start type.
    Unknown,
}

/// One OS service (`services.services`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ServiceInfo {
    /// Internal service name (1..=256 bytes).
    pub name: String,
    /// Human-readable display name (0..=256 bytes).
    pub display_name: String,
    /// Current service state.
    pub state: ServiceState,
    /// Configured start type.
    pub start_type: ServiceStartType,
    /// Service logon account name (at most 128 bytes; never a password, IN-12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub account: Option<String>,
    /// Executable path only, with command-line arguments stripped (at most 512 bytes, IN-12).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub executable_path: Option<String>,
}

/// The `services` inventory section (`P1.6d`, `P1.8c`, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ServicesInventory {
    /// OS services (at most 2,048, sorted by `name`).
    pub services: Observed<Vec<ServiceInfo>>,
}

impl ServicesInventory {
    /// Sorts services by internal service name (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(services) = &mut self.services.value {
            services.sort_by(|a, b| a.name.cmp(&b.name));
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-5, IN-14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.services.validate_with(|services| {
            require(services.len() <= MAX_SERVICES)?;
            let mut seen_names = BTreeSet::new();
            for service in services {
                nonempty_text(&service.name, 256)?;
                require(seen_names.insert(service.name.as_str()))?;
                plain_text(&service.display_name, 256)?;
                opt_text(service.account.as_deref(), 128)?;
                opt_text(service.executable_path.as_deref(), 512)?;
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Section 6: accounts
// ---------------------------------------------------------------------------------------------------------

/// Kind of security principal in the local Administrators group (variants ordered in ascending UTF-8 wire
/// order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum PrincipalType {
    /// Active Directory user account.
    DomainUser,
    /// Microsoft Entra ID user account.
    EntraUser,
    /// Security group.
    Group,
    /// Local user account.
    LocalUser,
    /// Unknown principal type.
    Unknown,
    /// Well-known security principal.
    WellKnown,
}

/// Authority that owns an account principal (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum AccountSource {
    /// Active Directory.
    ActiveDirectory,
    /// Microsoft Entra ID.
    EntraId,
    /// Local SAM database.
    LocalSam,
    /// Unknown source.
    Unknown,
}

/// One member of the local Administrators group (`accounts.local_administrators`, D-20).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct LocalAdmin {
    /// Account name (1..=256 bytes).
    pub name: String,
    /// Security Identifier (at most 128 bytes), when resolved.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub sid: Option<String>,
    /// Principal kind.
    pub principal_type: PrincipalType,
    /// Whether the account is enabled, when applicable and readable.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub enabled: Option<bool>,
    /// Account authority.
    pub source: AccountSource,
}

/// Kind of interactive user session (variants ordered in ascending UTF-8 wire order, IN-5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SessionKind {
    /// Local physical console session.
    Console,
    /// Any other session kind.
    Other,
    /// Remote Desktop (RDP) session.
    Rdp,
}

/// State of a signed-in user session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SessionState {
    /// Active interactive session.
    Active,
    /// Disconnected session still resident on the host.
    Disconnected,
    /// Workstation locked.
    Locked,
    /// Unknown session state.
    Unknown,
}

/// One currently signed-in user session (`accounts.signed_in_users`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SignedInUser {
    /// Username (1..=128 bytes).
    pub username: String,
    /// Domain or machine name (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub domain: Option<String>,
    /// Security Identifier (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub sid: Option<String>,
    /// Console, RDP or other session kind.
    pub session_kind: SessionKind,
    /// Session state.
    pub session_state: SessionState,
    /// Session logon time in Unix milliseconds (PR-15), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub logon_time_ms: Option<u64>,
}

/// The last user to sign in on the endpoint (`accounts.last_signed_in_user`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct LastSignedInUser {
    /// Username (1..=128 bytes).
    pub username: String,
    /// Domain or machine name (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub domain: Option<String>,
    /// Security Identifier (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub sid: Option<String>,
    /// Last logon time in Unix milliseconds (PR-15), when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub last_logon_ms: Option<u64>,
}

/// Wrapper distinguishing "read succeeded and no user has ever signed in" (`user: None`) from collection
/// failure (`Observed::unavailable` / `access_denied`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct LastSignedInRecord {
    /// The last signed-in user, or `null` if no user logon record exists on the machine.
    pub user: Option<LastSignedInUser>,
}

/// The `accounts` inventory section (`P1.6d`, D-20, IN-1).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct AccountsInventory {
    /// Local Administrators group members (at most 256, sorted).
    pub local_administrators: Observed<Vec<LocalAdmin>>,
    /// Currently signed-in sessions (at most 128, sorted).
    pub signed_in_users: Observed<Vec<SignedInUser>>,
    /// Last signed-in user record.
    pub last_signed_in_user: Observed<LastSignedInRecord>,
}

impl AccountsInventory {
    /// Sorts local administrators and signed-in users canonically with full tie-breakers (IN-5).
    pub fn canonicalize(&mut self) {
        if let Some(admins) = &mut self.local_administrators.value {
            admins.sort_by(|a, b| {
                (a.sid.as_deref(), a.name.as_str(), a.principal_type, a.enabled, a.source).cmp(&(
                    b.sid.as_deref(),
                    b.name.as_str(),
                    b.principal_type,
                    b.enabled,
                    b.source,
                ))
            });
        }
        if let Some(users) = &mut self.signed_in_users.value {
            users.sort_by(|a, b| {
                (
                    a.sid.as_deref(),
                    a.username.as_str(),
                    a.domain.as_deref(),
                    a.session_kind,
                    a.session_state,
                    a.logon_time_ms,
                )
                    .cmp(&(
                        b.sid.as_deref(),
                        b.username.as_str(),
                        b.domain.as_deref(),
                        b.session_kind,
                        b.session_state,
                        b.logon_time_ms,
                    ))
            });
        }
    }

    /// Validates every field bound and invariant (IN-1, IN-3, IN-14).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant fails.
    pub fn validate(&self) -> Result<(), DecodeError> {
        self.local_administrators.validate_with(|admins| {
            require(admins.len() <= MAX_LOCAL_ADMINS)?;
            for admin in admins {
                nonempty_text(&admin.name, 256)?;
                opt_text(admin.sid.as_deref(), 128)?;
            }
            Ok(())
        })?;
        self.signed_in_users.validate_with(|users| {
            require(users.len() <= MAX_SIGNED_IN_USERS)?;
            for user in users {
                nonempty_text(&user.username, 128)?;
                opt_text(user.domain.as_deref(), 128)?;
                opt_text(user.sid.as_deref(), 128)?;
            }
            Ok(())
        })?;
        self.last_signed_in_user.validate_with(|record| {
            if let Some(user) = &record.user {
                nonempty_text(&user.username, 128)?;
                opt_text(user.domain.as_deref(), 128)?;
                opt_text(user.sid.as_deref(), 128)?;
            }
            Ok(())
        })
    }
}

// ---------------------------------------------------------------------------------------------------------
// Section 7: readiness (P1.6e, IN-11)
// ---------------------------------------------------------------------------------------------------------

/// Outcome of one Windows 11 hardware requirement check.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum ReadinessCheckStatus {
    /// Requirement met.
    Pass,
    /// Requirement not met.
    Fail,
    /// Could not be determined.
    Unknown,
    /// Check does not apply on this OS.
    NotApplicable,
}

/// One individual hardware requirement check (`readiness.windows_11.checks`, IN-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ReadinessCheck {
    /// Pass, fail, unknown or not applicable.
    pub status: ReadinessCheckStatus,
    /// Concise observed hardware value such as `TPM 2.0` or `16384 MiB` (at most 128 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub observed: Option<String>,
    /// Additional context or failure reason (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

impl ReadinessCheck {
    fn validate(&self) -> Result<(), DecodeError> {
        opt_text(self.observed.as_deref(), 128)?;
        opt_text(self.detail.as_deref(), 256)
    }
}

/// The five Windows 11 hardware checks required by `P1.6e` (IN-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Windows11Checks {
    /// TPM 2.0 present and enabled.
    pub tpm_2_0: ReadinessCheck,
    /// UEFI firmware capable of Secure Boot.
    pub uefi_secure_boot: ReadinessCheck,
    /// Supported 64-bit processor (≥ 1 GHz, ≥ 2 cores, supported model).
    pub cpu_supported: ReadinessCheck,
    /// Physical RAM ≥ 4 GiB.
    pub memory_4gib: ReadinessCheck,
    /// System storage ≥ 64 GB.
    pub storage_64gb: ReadinessCheck,
}

impl Windows11Checks {
    const fn all(&self) -> [&ReadinessCheck; 5] {
        [&self.tpm_2_0, &self.uefi_secure_boot, &self.cpu_supported, &self.memory_4gib, &self.storage_64gb]
    }

    /// Derives the overall `eligible` tri-state when `applicable == true` (IN-11).
    #[must_use]
    pub fn derive_eligible(&self) -> TriState {
        let statuses = self.all().map(|check| check.status);
        if statuses.contains(&ReadinessCheckStatus::Fail) {
            TriState::No
        } else if statuses.iter().all(|&status| status == ReadinessCheckStatus::Pass) {
            TriState::Yes
        } else {
            TriState::Unknown
        }
    }
}

/// Windows 11 hardware eligibility evaluation (`readiness.windows_11`, `P1.6e`, IN-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct Windows11Readiness {
    /// `true` on Windows 10; `false` on Windows 11, Windows Server, macOS and Linux.
    pub applicable: bool,
    /// Overall hardware eligibility (`not_applicable` when `applicable == false`).
    pub eligible: TriState,
    /// Individual check outcomes.
    pub checks: Windows11Checks,
    /// Optional explanation (e.g. `already_windows_11` or `windows_server`; at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

/// Windows 10 Extended Security Updates (ESU) licence state (`readiness.esu`, `P1.6e`, `P3.3`, IN-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum EsuStatus {
    /// An ESU licence for `licensed_year` is activated on the machine.
    Activated,
    /// An ESU licence record exists for `licensed_year` but is expired/unlicensed.
    Expired,
    /// Software Licensing was queried cleanly and no ESU licence is installed.
    Absent,
    /// Software Licensing could not be queried (error or access denied).
    Unknown,
    /// Not a Windows 10 ESU-eligible system.
    NotApplicable,
}

/// Windows 10 ESU licence entitlement record (`readiness.esu`). Never carries any MAK product key (IN-12).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct EsuReadiness {
    /// `true` on Windows 10 editions where ESU applies; `false` elsewhere.
    pub applicable: bool,
    /// Explicit licence status.
    pub status: EsuStatus,
    /// ESU year (`1`, `2` or `3`) when `status` is `activated` or `expired`; absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub licensed_year: Option<u8>,
    /// Observed public Windows Software Licensing Activation ID UUID, when present.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional, type = "string"))]
    pub activation_id: Option<Id>,
    /// Optional diagnostic explanation (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

/// Windows `SecureBoot\Servicing\UEFICA2023Status` state (`P1.6e`, IN-11).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(rename_all = "snake_case")]
pub enum SecureBootServicingStatus {
    /// `NotStarted`.
    NotStarted,
    /// `InProgress`.
    InProgress,
    /// `Updated`.
    Updated,
    /// Could not be read or recognised.
    Unknown,
    /// Not applicable (e.g. legacy BIOS or non-Windows).
    NotApplicable,
}

/// 2023 Secure Boot certificate readiness (`readiness.secure_boot_2023`, `P1.6e`, IN-11).
///
/// Firmware capability and certificate presence are kept as separate facts (`P1.6e`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct SecureBoot2023Readiness {
    /// Whether the machine's UEFI firmware supports Secure Boot / 2023 CA updates.
    pub firmware_capable: TriState,
    /// Whether `Windows UEFI CA 2023` is actually present in the UEFI `db`.
    pub certificates_present: TriState,
    /// Windows Secure Boot servicing status (`UEFICA2023Status`).
    pub servicing_status: SecureBootServicingStatus,
    /// Non-zero `UEFICA2023Error` code, when reported.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub error_code: Option<u32>,
    /// Optional diagnostic detail (at most 256 bytes).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    #[cfg_attr(any(test, feature = "typescript"), ts(optional))]
    pub detail: Option<String>,
}

/// The `readiness` inventory section (`P1.6e`, `P3.3`, IN-11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
pub struct ReadinessInventory {
    /// Windows 11 hardware eligibility.
    pub windows_11: Windows11Readiness,
    /// Windows 10 ESU licence entitlement.
    pub esu: EsuReadiness,
    /// 2023 Secure Boot certificate readiness.
    pub secure_boot_2023: SecureBoot2023Readiness,
}

impl ReadinessInventory {
    /// Validates all readiness invariants of IN-11.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any invariant or text bound is violated.
    pub fn validate(&self) -> Result<(), DecodeError> {
        opt_text(self.windows_11.detail.as_deref(), 256)?;
        for check in self.windows_11.checks.all() {
            check.validate()?;
        }
        if self.windows_11.applicable {
            require(self.windows_11.checks.all().iter().all(|c| c.status != ReadinessCheckStatus::NotApplicable))?;
            require(self.windows_11.eligible == self.windows_11.checks.derive_eligible())?;
        } else {
            require(self.windows_11.eligible == TriState::NotApplicable)?;
            require(self.windows_11.checks.all().iter().all(|c| c.status == ReadinessCheckStatus::NotApplicable))?;
        }

        opt_text(self.esu.detail.as_deref(), 256)?;
        match self.esu.status {
            EsuStatus::Activated | EsuStatus::Expired => {
                require(self.esu.applicable)?;
                require(matches!(self.esu.licensed_year, Some(1..=3)))?;
            }
            EsuStatus::Absent | EsuStatus::Unknown => {
                require(self.esu.applicable)?;
                require(self.esu.licensed_year.is_none() && self.esu.activation_id.is_none())?;
            }
            EsuStatus::NotApplicable => {
                require(!self.esu.applicable)?;
                require(self.esu.licensed_year.is_none() && self.esu.activation_id.is_none())?;
            }
        }

        opt_text(self.secure_boot_2023.detail.as_deref(), 256)?;
        require(self.secure_boot_2023.error_code.is_none_or(|code| code != 0))?;
        if matches!(self.secure_boot_2023.firmware_capable, TriState::No | TriState::NotApplicable) {
            require(self.secure_boot_2023.certificates_present != TriState::Yes)?;
        }
        Ok(())
    }
}

// ---------------------------------------------------------------------------------------------------------
// Tagged section data, canonicalisation and domain-separated hash (IN-5, IN-6, IN-7)
// ---------------------------------------------------------------------------------------------------------

/// Any one of the seven typed inventory section payloads.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[cfg_attr(any(test, feature = "typescript"), derive(ts_rs::TS))]
#[serde(tag = "section", content = "data", rename_all = "snake_case")]
pub enum InventorySectionData {
    /// `hardware`.
    Hardware(Box<HardwareInventory>),
    /// `os`.
    Os(Box<OsInventory>),
    /// `network`.
    Network(Box<NetworkInventory>),
    /// `software`.
    Software(Box<SoftwareInventory>),
    /// `services`.
    Services(Box<ServicesInventory>),
    /// `accounts`.
    Accounts(Box<AccountsInventory>),
    /// `readiness`.
    Readiness(Box<ReadinessInventory>),
}

impl InventorySectionData {
    /// Which section this payload belongs to.
    #[must_use]
    pub const fn section(&self) -> InventorySection {
        match self {
            Self::Hardware(_) => InventorySection::Hardware,
            Self::Os(_) => InventorySection::Os,
            Self::Network(_) => InventorySection::Network,
            Self::Software(_) => InventorySection::Software,
            Self::Services(_) => InventorySection::Services,
            Self::Accounts(_) => InventorySection::Accounts,
            Self::Readiness(_) => InventorySection::Readiness,
        }
    }

    /// Deterministically sorts all lists inside this section (IN-5).
    pub fn canonicalize(&mut self) {
        match self {
            Self::Hardware(hw) => hw.canonicalize(),
            Self::Os(os) => os.canonicalize(),
            Self::Network(net) => net.canonicalize(),
            Self::Software(sw) => sw.canonicalize(),
            Self::Services(svc) => svc.canonicalize(),
            Self::Accounts(acc) => acc.canonicalize(),
            Self::Readiness(_) => {}
        }
    }

    /// Validates all schema bounds and invariants for this section.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] when any bound or invariant is violated.
    pub fn validate(&self) -> Result<(), DecodeError> {
        match self {
            Self::Hardware(hw) => hw.validate(),
            Self::Os(os) => os.validate(),
            Self::Network(net) => net.validate(),
            Self::Software(sw) => sw.validate(),
            Self::Services(svc) => svc.validate(),
            Self::Accounts(acc) => acc.validate(),
            Self::Readiness(r) => r.validate(),
        }
    }

    /// Canonicalises a copy of the section and encodes its inner object into strict canonical JSON bytes
    /// (MT-60, IN-5).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when validation fails or the canonical bytes exceed [`INVENTORY_MAX_SECTION_BYTES`].
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, EncodeError> {
        let mut normalized = self.clone();
        normalized.canonicalize();
        normalized.encode_exact_canonical()
    }

    fn encode_exact_canonical(&self) -> Result<Vec<u8>, EncodeError> {
        self.validate()?;
        let raw = match self {
            Self::Hardware(hw) => serde_json::to_vec(hw),
            Self::Os(os) => serde_json::to_vec(os),
            Self::Network(net) => serde_json::to_vec(net),
            Self::Software(sw) => serde_json::to_vec(sw),
            Self::Services(svc) => serde_json::to_vec(svc),
            Self::Accounts(acc) => serde_json::to_vec(acc),
            Self::Readiness(r) => serde_json::to_vec(r),
        }
        .map_err(|_| EncodeError(DecodeError::Invalid))?;
        let value = json::parse(&raw, INVENTORY_MAX_SECTION_BYTES)?;
        let canonical = json::to_canonical(&value);
        if canonical.is_empty() || canonical.len() > INVENTORY_MAX_SECTION_BYTES {
            return Err(EncodeError(DecodeError::TooLarge));
        }
        Ok(canonical)
    }

    /// Computes the domain-separated canonical hash for this section (IN-6).
    ///
    /// # Errors
    ///
    /// [`EncodeError`] when canonical encoding fails.
    pub fn canonical_hash(&self) -> Result<Sha256Hex, EncodeError> {
        let bytes = self.canonical_bytes()?;
        Ok(section_hash(self.section(), &bytes))
    }
}

/// Computes `SHA-256("ownrmm.v1.inventory." || section || 0x00 || canonical_bytes)` (IN-6).
#[must_use]
pub fn section_hash(section: InventorySection, canonical_bytes: &[u8]) -> Sha256Hex {
    let mut hasher = Sha256::new();
    hasher.update(SECTION_HASH_PREFIX);
    hasher.update(section.as_str().as_bytes());
    hasher.update([0]);
    hasher.update(canonical_bytes);
    Sha256Hex(hasher.finalize().into())
}

/// Parses and validates assembled section bytes and verifies they are already in exact canonical form (IN-7).
///
/// # Errors
///
/// [`DecodeError`] when the bytes are oversized, malformed, fail schema validation or are not canonical.
pub fn decode_canonical_section(section: InventorySection, bytes: &[u8]) -> Result<InventorySectionData, DecodeError> {
    if bytes.is_empty() {
        return Err(DecodeError::Invalid);
    }
    let value = json::parse(bytes, INVENTORY_MAX_SECTION_BYTES)?;
    // Verify canonical JSON encoding of the parsed value first (rejects extra whitespace, non-canonical
    // escapes, unsorted object keys and unknown members dropped by serde).
    if json::to_canonical(&value) != bytes {
        return Err(DecodeError::Invalid);
    }
    let parsed = section_from_value(section, value)?;
    parsed.validate()?;
    // Verify canonical list ordering and no unknown/dropped members by comparing against a freshly
    // canonicalised copy and exact canonical bytes.
    let mut canonicalized = parsed.clone();
    canonicalized.canonicalize();
    if canonicalized != parsed {
        return Err(DecodeError::Invalid);
    }
    let reencoded = canonicalized.encode_exact_canonical().map_err(|err| err.0)?;
    if reencoded != bytes {
        return Err(DecodeError::Invalid);
    }
    Ok(parsed)
}

fn section_from_value(section: InventorySection, value: json::Value) -> Result<InventorySectionData, DecodeError> {
    match section {
        InventorySection::Hardware => Ok(InventorySectionData::Hardware(Box::new(json::from_value(value)?))),
        InventorySection::Os => Ok(InventorySectionData::Os(Box::new(json::from_value(value)?))),
        InventorySection::Network => Ok(InventorySectionData::Network(Box::new(json::from_value(value)?))),
        InventorySection::Software => Ok(InventorySectionData::Software(Box::new(json::from_value(value)?))),
        InventorySection::Services => Ok(InventorySectionData::Services(Box::new(json::from_value(value)?))),
        InventorySection::Accounts => Ok(InventorySectionData::Accounts(Box::new(json::from_value(value)?))),
        InventorySection::Readiness => Ok(InventorySectionData::Readiness(Box::new(json::from_value(value)?))),
    }
}

/// Parses and validates a stored JSON section payload (such as PostgreSQL `jsonb::text`, which inserts
/// whitespace and orders object keys by key length rather than UTF-8 byte order).
///
/// Allows up to `2 * INVENTORY_MAX_SECTION_BYTES` bytes for `jsonb::text` spacing while still enforcing
/// `ownrmm_proto::json`'s strict parser rules and every field bound of IN-1, IN-3 and IN-14.
///
/// # Errors
///
/// [`DecodeError`] when the stored bytes are malformed, oversized or fail schema validation.
pub fn decode_stored_section(section: InventorySection, bytes: &[u8]) -> Result<InventorySectionData, DecodeError> {
    if bytes.is_empty() {
        return Err(DecodeError::Invalid);
    }
    let value = json::parse(bytes, INVENTORY_MAX_SECTION_BYTES.saturating_mul(2))?;
    let parsed = section_from_value(section, value)?;
    parsed.validate()?;
    Ok(parsed)
}

// ---------------------------------------------------------------------------------------------------------
// Wire frames: `inventory.chunk` and `inventory.ack` (PR-163, PR-164)
// ---------------------------------------------------------------------------------------------------------

/// `inventory.chunk`: one bounded chunk of a canonical inventory section (PR-163, IN-8).
///
/// Travels only on connections where both sides announced [`INVENTORY_FEATURE`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryChunk {
    /// Which section this chunk belongs to.
    pub section: InventorySection,
    /// Strictly monotonic per-device, per-section generation counter (`>= 1`).
    pub generation: u64,
    /// Domain-separated SHA-256 of the complete assembled canonical section (IN-6).
    pub section_sha256: Sha256Hex,
    /// Complete assembled canonical section length in bytes (`1..=1,048,576`).
    pub total_bytes: u32,
    /// Total number of chunks for this section (`1..=32`).
    pub chunk_count: u16,
    /// Zero-based index of this chunk (`0..chunk_count`).
    pub chunk_index: u16,
    /// When the collector finished reading this section on the endpoint, in Unix milliseconds (IN-10).
    pub collected_at_ms: u64,
    /// Whether `collected_at_ms` came from the PR-53 server estimate or the device's wall clock (IN-10).
    pub time_source: InventoryTimeSource,
    /// Raw bytes of this chunk (`1..=32,768` bytes, base64url on the wire per PR-13).
    pub data: Bytes,
}

impl InventoryChunk {
    /// Checks every frame-level invariant of PR-163 and IN-8.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`].
    pub fn validate(&self) -> Result<(), DecodeError> {
        require(self.generation >= 1)?;
        let total = usize::try_from(self.total_bytes).map_err(|_| DecodeError::Invalid)?;
        require((1..=INVENTORY_MAX_SECTION_BYTES).contains(&total))?;
        require((1..=INVENTORY_MAX_CHUNKS).contains(&self.chunk_count))?;
        require(self.chunk_index < self.chunk_count)?;
        require((1..=INVENTORY_CHUNK_BYTES).contains(&self.data.0.len()))?;
        if self.chunk_count == 1 {
            require(self.data.0.len() == total)
        } else {
            let count = usize::from(self.chunk_count);
            require(total >= count && total <= count * INVENTORY_CHUNK_BYTES)?;
            // Every remaining chunk carries at least 1 byte (IN-8).
            require(self.data.0.len() <= total - (count - 1))
        }
    }
}

/// A scheduled services reading with the original first chunk and a stable daily pass time (PR-163).
/// This marker is outside the canonical section and never changes its generation or digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryDailyServices {
    /// Chunk zero of the services section. Further chunks use the ordinary frame.
    #[serde(flatten)]
    pub chunk: InventoryChunk,
    /// First live services collection of this pass, including a changed reading (IN-9).
    pub cycle_ms: u64,
}

impl InventoryDailyServices {
    /// Checks the daily marker and the normal chunk bounds (PR-163, IN-8).
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`] for a reading outside the frame contract.
    pub fn validate(&self) -> Result<(), DecodeError> {
        let chunk = &self.chunk;
        chunk.validate()?;
        require(chunk.section == InventorySection::Services && chunk.chunk_index == 0)?;
        require(chunk.time_source == InventoryTimeSource::ServerEstimate && self.cycle_ms <= chunk.collected_at_ms)?;
        let total = usize::try_from(chunk.total_bytes).map_err(|_| DecodeError::Invalid)?;
        require(usize::from(chunk.chunk_count) == total.div_ceil(INVENTORY_CHUNK_BYTES))?;
        require(chunk.data.0.len() == total.min(INVENTORY_CHUNK_BYTES))
    }
}

/// Outcome carried by `inventory.ack` (PR-164, IN-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryAckStatus {
    /// Chunk buffered; more chunks are still needed (`missing_chunks` is non-empty).
    ChunkReceived,
    /// Section assembled, verified and committed as a new state (history appended).
    Accepted,
    /// Section hash matches the server's current state; no duplicate history row written.
    Unchanged,
    /// Chunk belongs to an older generation or conflicts with an already-committed generation.
    Stale,
    /// Assembly or verification failed (`reason` says why).
    Rejected,
}

/// Why an inventory chunk or completed section was rejected (PR-164, IN-9).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum InventoryRejectReason {
    /// Assembled bytes did not hash to `section_sha256`.
    HashMismatch,
    /// Sum of chunk lengths did not equal `total_bytes`.
    SizeMismatch,
    /// Assembled bytes were not valid canonical JSON for the named section.
    InvalidPayload,
    /// Two chunks of the same `(section, generation)` carried conflicting metadata or differing bytes.
    InconsistentChunk,
    /// Connection or server already holds the maximum incomplete multi-chunk assemblies.
    AssemblyBusy,
    /// The device's tenant is archived (read-only, MT-7).
    ArchivedTenant,
}

/// `inventory.ack`: the server's reply to an `inventory.chunk` (PR-164, IN-9).
///
/// Always carries `re` set to the `seq` of the chunk frame it answers.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct InventoryAck {
    /// Which section.
    pub section: InventorySection,
    /// The generation of the chunk being acknowledged.
    pub generation: u64,
    /// The `section_sha256` of the chunk being acknowledged.
    pub section_sha256: Sha256Hex,
    /// Outcome.
    pub status: InventoryAckStatus,
    /// Remaining 0-based chunk indexes for `chunk_received` (non-empty, sorted ascending, unique, `< 32`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub missing_chunks: Vec<u16>,
    /// Generation currently held by the server (present for `accepted`, `unchanged`, and optionally `stale`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_generation: Option<u64>,
    /// Hash currently held by the server (present for `stale` when `accepted_generation` is present).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accepted_sha256: Option<Sha256Hex>,
    /// Failure reason (required for `rejected`, absent otherwise).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reason: Option<InventoryRejectReason>,
}

impl InventoryAck {
    /// Checks every status/member invariant of PR-164.
    ///
    /// # Errors
    ///
    /// [`DecodeError::Invalid`].
    pub(crate) fn validate(&self) -> Result<(), DecodeError> {
        require(self.generation >= 1)?;
        match self.status {
            InventoryAckStatus::ChunkReceived => {
                require(
                    !self.missing_chunks.is_empty() && self.missing_chunks.len() < usize::from(INVENTORY_MAX_CHUNKS),
                )?;
                require(self.missing_chunks.iter().all(|&index| index < INVENTORY_MAX_CHUNKS))?;
                require(self.missing_chunks.windows(2).all(|pair| matches!(pair, [a, b] if a < b)))?;
                require(self.accepted_generation.is_none() && self.accepted_sha256.is_none() && self.reason.is_none())
            }
            InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged => {
                require(self.missing_chunks.is_empty())?;
                require(self.accepted_generation == Some(self.generation))?;
                require(self.accepted_sha256.is_none() && self.reason.is_none())
            }
            InventoryAckStatus::Stale => {
                require(self.missing_chunks.is_empty() && self.reason.is_none())?;
                match (self.accepted_generation, self.accepted_sha256) {
                    (Some(generation), Some(_)) => require(generation >= 1),
                    (None, None) => Ok(()),
                    _ => Err(DecodeError::Invalid),
                }
            }
            InventoryAckStatus::Rejected => {
                require(self.missing_chunks.is_empty())?;
                require(self.accepted_generation.is_none() && self.accepted_sha256.is_none())?;
                require(self.reason.is_some())
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------------
// Pure splitter and bounded reassembler (IN-8, IN-9, PR-165)
// ---------------------------------------------------------------------------------------------------------

/// Splits a validated, canonicalised inventory section into 1..=32 bounded [`InventoryChunk`] frames (IN-8).
///
/// # Errors
///
/// [`EncodeError`] when `generation == 0`, `max_chunk_bytes` is 0 or above [`INVENTORY_CHUNK_BYTES`], the
/// section fails validation, or its canonical bytes require more than [`INVENTORY_MAX_CHUNKS`] chunks.
pub fn split_section(
    section_data: &InventorySectionData,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    max_chunk_bytes: usize,
) -> Result<Vec<InventoryChunk>, EncodeError> {
    if generation == 0 || max_chunk_bytes == 0 || max_chunk_bytes > INVENTORY_CHUNK_BYTES {
        return Err(EncodeError(DecodeError::Invalid));
    }
    let mut normalized = section_data.clone();
    normalized.canonicalize();
    let canonical = normalized.canonical_bytes()?;
    let total_bytes = u32::try_from(canonical.len()).map_err(|_| EncodeError(DecodeError::TooLarge))?;
    let chunk_count_usize = canonical.len().div_ceil(max_chunk_bytes);
    let chunk_count = u16::try_from(chunk_count_usize).map_err(|_| EncodeError(DecodeError::TooLarge))?;
    if chunk_count == 0 || chunk_count > INVENTORY_MAX_CHUNKS {
        return Err(EncodeError(DecodeError::TooLarge));
    }
    let section = normalized.section();
    let digest = section_hash(section, &canonical);
    let mut chunks = Vec::with_capacity(chunk_count_usize);
    for (index, slice) in canonical.chunks(max_chunk_bytes).enumerate() {
        let chunk_index = u16::try_from(index).map_err(|_| EncodeError(DecodeError::TooLarge))?;
        chunks.push(InventoryChunk {
            section,
            generation,
            section_sha256: digest,
            total_bytes,
            chunk_count,
            chunk_index,
            collected_at_ms,
            time_source,
            data: Bytes(slice.to_vec()),
        });
    }
    Ok(chunks)
}

/// The server's currently committed state for one `(device_id, section)`, passed into [`SectionAssembler`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StoredSectionState {
    /// Highest committed generation.
    pub generation: u64,
    /// Hash of the committed canonical bytes.
    pub section_sha256: Sha256Hex,
}

/// A fully assembled, hash-verified and canonically validated section ready to commit (or deduplicate).
///
/// `Debug` omits `canonical_bytes` and `data` so accidental logging never dumps up to 1 MiB of endpoint
/// personal/asset data (IN-13).
#[derive(Clone, PartialEq, Eq)]
pub struct CompletedSection {
    /// Which section.
    pub section: InventorySection,
    /// Generation of the completed upload.
    pub generation: u64,
    /// Verified canonical hash.
    pub section_sha256: Sha256Hex,
    /// Exact canonical JSON bytes (validated to match `data`).
    pub canonical_bytes: Vec<u8>,
    /// Typed, validated section payload.
    pub data: InventorySectionData,
    /// Endpoint source collection time (IN-10).
    pub collected_at_ms: u64,
    /// Source clock classification (IN-10).
    pub time_source: InventoryTimeSource,
    /// `true` when `section_sha256` equals the previously stored hash (update generation and timestamps without
    /// writing a duplicate history row, `P1.6f`).
    pub hash_unchanged: bool,
    /// The `inventory.ack` to send once the database step commits (`accepted` or `unchanged`).
    pub ack: InventoryAck,
}

impl fmt::Debug for CompletedSection {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("CompletedSection")
            .field("section", &self.section)
            .field("generation", &self.generation)
            .field("section_sha256", &self.section_sha256)
            .field("canonical_bytes_len", &self.canonical_bytes.len())
            .field("collected_at_ms", &self.collected_at_ms)
            .field("time_source", &self.time_source)
            .field("hash_unchanged", &self.hash_unchanged)
            .field("ack", &self.ack)
            .finish()
    }
}

/// Result of feeding one [`InventoryChunk`] to [`SectionAssembler::accept_chunk`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AssemblyOutcome {
    /// No section completed: send this `inventory.ack` (`chunk_received`, `unchanged`, `stale`, or `rejected`).
    Ack(InventoryAck),
    /// A full section completed and passed IN-7 verification; commit (or update generation if
    /// `hash_unchanged`) and send `completed.ack`.
    Complete(Box<CompletedSection>),
}

#[derive(Debug)]
struct ActiveAssembly {
    section: InventorySection,
    generation: u64,
    section_sha256: Sha256Hex,
    total_bytes: u32,
    chunk_count: u16,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    started_at_ms: u64,
    chunks: Vec<Option<Vec<u8>>>,
    received_count: u16,
    received_bytes: usize,
}

impl ActiveAssembly {
    fn missing_chunks(&self) -> Vec<u16> {
        self.chunks
            .iter()
            .enumerate()
            .filter_map(|(index, slot)| if slot.is_none() { u16::try_from(index).ok() } else { None })
            .collect()
    }
}

/// Pure, bounded per-connection chunk reassembler enforcing IN-7, IN-9 and PR-165.
///
/// Holds at most **one** incomplete multi-chunk assembly at a time (at most 1 MiB) and expires it `timeout_ms`
/// after the first chunk arrived (fixed assembly deadline, not refreshed by subsequent chunks). Single-chunk
/// sections require no assembly buffer.
#[derive(Debug, Default)]
pub struct SectionAssembler {
    active: Option<ActiveAssembly>,
}

impl SectionAssembler {
    /// Creates an empty reassembler.
    #[must_use]
    pub const fn new() -> Self {
        Self { active: None }
    }

    /// Whether a multi-chunk assembly is currently buffered on this connection.
    #[must_use]
    pub const fn has_in_flight(&self) -> bool {
        self.active.is_some()
    }

    /// Discards any in-flight multi-chunk assembly buffer. Returns `true` if a buffer was present.
    pub fn clear(&mut self) -> bool {
        self.active.take().is_some()
    }

    /// Drops an incomplete assembly if `now_ms` is at or past `started_at_ms + timeout_ms` (or if time moved
    /// backward). Returns `true` if an active assembly was expired and cleared.
    pub fn expire(&mut self, now_ms: u64, timeout_ms: u64) -> bool {
        let expired = self
            .active
            .as_ref()
            .is_some_and(|active| now_ms.checked_sub(active.started_at_ms).is_none_or(|elapsed| elapsed >= timeout_ms));
        if expired {
            self.active = None;
        }
        expired
    }

    /// Feeds one [`InventoryChunk`] against the server's currently committed `stored` state for `chunk.section`
    /// (IN-9, PR-165).
    ///
    /// - `now_ms` is the server's monotonic millisecond clock.
    /// - `timeout_ms` is the fixed assembly deadline from the first chunk (default
    ///   [`INVENTORY_ASSEMBLY_TIMEOUT_MS`]).
    /// - `allow_new_assembly` says whether the server has room below [`INVENTORY_ASSEMBLIES_IN_FLIGHT`] to
    ///   allocate a new multi-chunk buffer when this connection currently holds none; ignored when this
    ///   connection already holds a buffer or when the chunk needs no buffer (`stale`, `unchanged`, single-chunk).
    #[must_use]
    pub fn accept_chunk(
        &mut self,
        chunk: InventoryChunk,
        stored: Option<StoredSectionState>,
        now_ms: u64,
        timeout_ms: u64,
        allow_new_assembly: bool,
    ) -> AssemblyOutcome {
        if chunk.validate().is_err() {
            return AssemblyOutcome::Ack(rejected_ack(&chunk, InventoryRejectReason::InvalidPayload));
        }

        self.expire(now_ms, timeout_ms);

        // 1. Compare with committed server state before buffering anything (IN-9).
        if let Some(current) = stored {
            if chunk.generation < current.generation
                || (chunk.generation == current.generation && chunk.section_sha256 != current.section_sha256)
            {
                return AssemblyOutcome::Ack(stale_ack(&chunk, Some(current)));
            }
            if chunk.generation == current.generation && chunk.section_sha256 == current.section_sha256 {
                return AssemblyOutcome::Ack(InventoryAck {
                    section: chunk.section,
                    generation: chunk.generation,
                    section_sha256: chunk.section_sha256,
                    status: InventoryAckStatus::Unchanged,
                    missing_chunks: Vec::new(),
                    accepted_generation: Some(current.generation),
                    accepted_sha256: None,
                    reason: None,
                });
            }
        }

        // 2. Single-chunk fast path: zero assembly buffer needed, but still respects an active multi-chunk
        //    assembly for the same section (IN-9 step 3).
        if chunk.chunk_count == 1 {
            if let Some(active) = &self.active
                && active.section == chunk.section
            {
                if chunk.generation < active.generation {
                    return AssemblyOutcome::Ack(stale_ack(&chunk, stored));
                }
                if chunk.generation == active.generation {
                    self.active = None;
                    return AssemblyOutcome::Ack(rejected_ack(&chunk, InventoryRejectReason::InconsistentChunk));
                }
                self.active = None;
            }
            return finalize_section(
                chunk.section,
                chunk.generation,
                chunk.section_sha256,
                chunk.total_bytes,
                chunk.collected_at_ms,
                chunk.time_source,
                chunk.data.0,
                stored,
            );
        }

        // 3. Multi-chunk assembly: at most one active multi-chunk section per connection (IN-9).
        let replace = match &self.active {
            None => {
                if !allow_new_assembly {
                    return AssemblyOutcome::Ack(rejected_ack(&chunk, InventoryRejectReason::AssemblyBusy));
                }
                true
            }
            Some(active) if active.section != chunk.section => {
                return AssemblyOutcome::Ack(rejected_ack(&chunk, InventoryRejectReason::AssemblyBusy));
            }
            Some(active) if chunk.generation < active.generation => {
                return AssemblyOutcome::Ack(stale_ack(&chunk, stored));
            }
            Some(active) if chunk.generation > active.generation => true,
            Some(active) => {
                let metadata_matches = active.section_sha256 == chunk.section_sha256
                    && active.total_bytes == chunk.total_bytes
                    && active.chunk_count == chunk.chunk_count
                    && active.collected_at_ms == chunk.collected_at_ms
                    && active.time_source == chunk.time_source;
                if !metadata_matches {
                    self.active = None;
                    return AssemblyOutcome::Ack(rejected_ack(&chunk, InventoryRejectReason::InconsistentChunk));
                }
                false
            }
        };

        if replace {
            let count = usize::from(chunk.chunk_count);
            self.active = Some(ActiveAssembly {
                section: chunk.section,
                generation: chunk.generation,
                section_sha256: chunk.section_sha256,
                total_bytes: chunk.total_bytes,
                chunk_count: chunk.chunk_count,
                collected_at_ms: chunk.collected_at_ms,
                time_source: chunk.time_source,
                started_at_ms: now_ms,
                chunks: vec![None; count],
                received_count: 0,
                received_bytes: 0,
            });
        }

        let chunk_section = chunk.section;
        let chunk_generation = chunk.generation;
        let chunk_sha256 = chunk.section_sha256;
        let Some(active) = self.active.as_mut() else {
            return AssemblyOutcome::Ack(rejected_ack_fields(
                chunk_section,
                chunk_generation,
                chunk_sha256,
                InventoryRejectReason::InvalidPayload,
            ));
        };
        let index = usize::from(chunk.chunk_index);
        let Some(slot) = active.chunks.get_mut(index) else {
            self.active = None;
            return AssemblyOutcome::Ack(rejected_ack_fields(
                chunk_section,
                chunk_generation,
                chunk_sha256,
                InventoryRejectReason::InconsistentChunk,
            ));
        };
        match slot {
            Some(existing) if *existing == chunk.data.0 => {
                // Idempotent duplicate chunk (IN-9).
            }
            Some(_) => {
                self.active = None;
                return AssemblyOutcome::Ack(rejected_ack_fields(
                    chunk_section,
                    chunk_generation,
                    chunk_sha256,
                    InventoryRejectReason::InconsistentChunk,
                ));
            }
            None => {
                let piece_len = chunk.data.0.len();
                *slot = Some(chunk.data.0);
                active.received_count += 1;
                active.received_bytes = active.received_bytes.saturating_add(piece_len);

                // Fail fast if remaining chunks cannot possibly sum to `total_bytes` (IN-9, PR-165).
                let total = usize::try_from(active.total_bytes).unwrap_or(usize::MAX);
                let remaining = usize::from(active.chunk_count - active.received_count);
                let min_possible = active.received_bytes.saturating_add(remaining);
                let max_possible =
                    active.received_bytes.saturating_add(remaining.saturating_mul(INVENTORY_CHUNK_BYTES));
                if total < min_possible || total > max_possible {
                    self.active = None;
                    return AssemblyOutcome::Ack(rejected_ack_fields(
                        chunk_section,
                        chunk_generation,
                        chunk_sha256,
                        InventoryRejectReason::SizeMismatch,
                    ));
                }
            }
        }

        if active.received_count < active.chunk_count {
            let missing_chunks = active.missing_chunks();
            return AssemblyOutcome::Ack(InventoryAck {
                section: active.section,
                generation: active.generation,
                section_sha256: active.section_sha256,
                status: InventoryAckStatus::ChunkReceived,
                missing_chunks,
                accepted_generation: None,
                accepted_sha256: None,
                reason: None,
            });
        }

        // All chunks received: take the buffer, join in index order, verify IN-7.
        let Some(done) = self.active.take() else {
            return AssemblyOutcome::Ack(rejected_ack_fields(
                chunk_section,
                chunk_generation,
                chunk_sha256,
                InventoryRejectReason::InvalidPayload,
            ));
        };
        let expected_len = usize::try_from(done.total_bytes).unwrap_or(0);
        let mut assembled = Vec::with_capacity(expected_len.min(INVENTORY_MAX_SECTION_BYTES));
        for piece in done.chunks {
            let Some(bytes) = piece else {
                return AssemblyOutcome::Ack(InventoryAck {
                    section: done.section,
                    generation: done.generation,
                    section_sha256: done.section_sha256,
                    status: InventoryAckStatus::Rejected,
                    missing_chunks: Vec::new(),
                    accepted_generation: None,
                    accepted_sha256: None,
                    reason: Some(InventoryRejectReason::InconsistentChunk),
                });
            };
            if assembled.len().saturating_add(bytes.len()) > INVENTORY_MAX_SECTION_BYTES {
                return AssemblyOutcome::Ack(InventoryAck {
                    section: done.section,
                    generation: done.generation,
                    section_sha256: done.section_sha256,
                    status: InventoryAckStatus::Rejected,
                    missing_chunks: Vec::new(),
                    accepted_generation: None,
                    accepted_sha256: None,
                    reason: Some(InventoryRejectReason::SizeMismatch),
                });
            }
            assembled.extend_from_slice(&bytes);
        }

        finalize_section(
            done.section,
            done.generation,
            done.section_sha256,
            done.total_bytes,
            done.collected_at_ms,
            done.time_source,
            assembled,
            stored,
        )
    }
}

#[allow(clippy::too_many_arguments)]
fn finalize_section(
    section: InventorySection,
    generation: u64,
    expected_sha256: Sha256Hex,
    total_bytes: u32,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    assembled: Vec<u8>,
    stored: Option<StoredSectionState>,
) -> AssemblyOutcome {
    let reject = |reason: InventoryRejectReason| {
        AssemblyOutcome::Ack(InventoryAck {
            section,
            generation,
            section_sha256: expected_sha256,
            status: InventoryAckStatus::Rejected,
            missing_chunks: Vec::new(),
            accepted_generation: None,
            accepted_sha256: None,
            reason: Some(reason),
        })
    };
    if usize::try_from(total_bytes).ok() != Some(assembled.len()) {
        return reject(InventoryRejectReason::SizeMismatch);
    }
    if section_hash(section, &assembled) != expected_sha256 {
        return reject(InventoryRejectReason::HashMismatch);
    }
    let Ok(data) = decode_canonical_section(section, &assembled) else {
        return reject(InventoryRejectReason::InvalidPayload);
    };
    let hash_unchanged = stored.is_some_and(|current| current.section_sha256 == expected_sha256);
    let status = if hash_unchanged { InventoryAckStatus::Unchanged } else { InventoryAckStatus::Accepted };
    let ack = InventoryAck {
        section,
        generation,
        section_sha256: expected_sha256,
        status,
        missing_chunks: Vec::new(),
        accepted_generation: Some(generation),
        accepted_sha256: None,
        reason: None,
    };
    AssemblyOutcome::Complete(Box::new(CompletedSection {
        section,
        generation,
        section_sha256: expected_sha256,
        canonical_bytes: assembled,
        data,
        collected_at_ms,
        time_source,
        hash_unchanged,
        ack,
    }))
}

fn stale_ack(chunk: &InventoryChunk, stored: Option<StoredSectionState>) -> InventoryAck {
    InventoryAck {
        section: chunk.section,
        generation: chunk.generation,
        section_sha256: chunk.section_sha256,
        status: InventoryAckStatus::Stale,
        missing_chunks: Vec::new(),
        accepted_generation: stored.map(|s| s.generation),
        accepted_sha256: stored.map(|s| s.section_sha256),
        reason: None,
    }
}

fn rejected_ack(chunk: &InventoryChunk, reason: InventoryRejectReason) -> InventoryAck {
    rejected_ack_fields(chunk.section, chunk.generation, chunk.section_sha256, reason)
}

fn rejected_ack_fields(
    section: InventorySection,
    generation: u64,
    section_sha256: Sha256Hex,
    reason: InventoryRejectReason,
) -> InventoryAck {
    InventoryAck {
        section,
        generation,
        section_sha256,
        status: InventoryAckStatus::Rejected,
        missing_chunks: Vec::new(),
        accepted_generation: None,
        accepted_sha256: None,
        reason: Some(reason),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn assert_ord_matches_utf8_wire<T: Copy + Ord + Serialize + fmt::Debug>(variants: &[T]) {
        for (i, a) in variants.iter().enumerate() {
            let wire_a = serde_json::to_string(a).expect("enum serializes");
            for (j, b) in variants.iter().enumerate() {
                let wire_b = serde_json::to_string(b).expect("enum serializes");
                assert_eq!(
                    a.cmp(b),
                    wire_a.cmp(&wire_b),
                    "Ord order of {a:?} ({wire_a}) vs {b:?} ({wire_b}) must match UTF-8 wire order (indices {i}, {j})"
                );
            }
        }
    }

    #[test]
    fn in_5_every_ordered_enum_sorts_in_ascending_utf8_wire_order() {
        assert_ord_matches_utf8_wire(&[
            DiskMediaType::Hdd,
            DiskMediaType::Nvme,
            DiskMediaType::Removable,
            DiskMediaType::Ssd,
            DiskMediaType::Unknown,
            DiskMediaType::Virtual,
        ]);
        assert_ord_matches_utf8_wire(&[
            SmartStatus::Degraded,
            SmartStatus::Failing,
            SmartStatus::Healthy,
            SmartStatus::Unknown,
            SmartStatus::Unsupported,
        ]);
        assert_ord_matches_utf8_wire(&[
            PendingRebootReason::Cbs,
            PendingRebootReason::ComputerRename,
            PendingRebootReason::DomainJoin,
            PendingRebootReason::FileRename,
            PendingRebootReason::Other,
            PendingRebootReason::WindowsUpdate,
        ]);
        assert_ord_matches_utf8_wire(&[
            AdapterKind::Ethernet,
            AdapterKind::Loopback,
            AdapterKind::Other,
            AdapterKind::Tunnel,
            AdapterKind::Virtual,
            AdapterKind::Wifi,
        ]);
        assert_ord_matches_utf8_wire(&[
            AdapterStatus::Disconnected,
            AdapterStatus::Down,
            AdapterStatus::Unknown,
            AdapterStatus::Up,
        ]);
        assert_ord_matches_utf8_wire(&[SoftwareScope::Machine, SoftwareScope::Unknown, SoftwareScope::User]);
        assert_ord_matches_utf8_wire(&[
            SoftwareArch::Aarch64,
            SoftwareArch::Neutral,
            SoftwareArch::Unknown,
            SoftwareArch::X86,
            SoftwareArch::X86_64,
        ]);
        assert_ord_matches_utf8_wire(&[
            SoftwareSource::Msi,
            SoftwareSource::Msix,
            SoftwareSource::Other,
            SoftwareSource::RegistryUninstall,
            SoftwareSource::Winget,
        ]);
        assert_ord_matches_utf8_wire(&[
            PrincipalType::DomainUser,
            PrincipalType::EntraUser,
            PrincipalType::Group,
            PrincipalType::LocalUser,
            PrincipalType::Unknown,
            PrincipalType::WellKnown,
        ]);
        assert_ord_matches_utf8_wire(&[
            AccountSource::ActiveDirectory,
            AccountSource::EntraId,
            AccountSource::LocalSam,
            AccountSource::Unknown,
        ]);
        assert_ord_matches_utf8_wire(&[SessionKind::Console, SessionKind::Other, SessionKind::Rdp]);
        assert_ord_matches_utf8_wire(&[
            SessionState::Active,
            SessionState::Disconnected,
            SessionState::Locked,
            SessionState::Unknown,
        ]);
    }

    #[test]
    fn stored_section_decodes_jsonb_style_whitespace_and_reordered_keys() {
        for ts in [InventoryTimeSource::ServerEstimate, InventoryTimeSource::DeviceWallClock] {
            assert_eq!(InventoryTimeSource::parse(ts.as_str()), Some(ts));
        }
        assert_eq!(InventoryTimeSource::parse("other"), None);
        for scope in [SoftwareScope::Machine, SoftwareScope::Unknown, SoftwareScope::User] {
            assert_eq!(SoftwareScope::parse(scope.as_str()), Some(scope));
        }
        for arch in [
            SoftwareArch::Aarch64,
            SoftwareArch::Neutral,
            SoftwareArch::Unknown,
            SoftwareArch::X86,
            SoftwareArch::X86_64,
        ] {
            assert_eq!(SoftwareArch::parse(arch.as_str()), Some(arch));
        }
        for source in [
            SoftwareSource::Msi,
            SoftwareSource::Msix,
            SoftwareSource::Other,
            SoftwareSource::RegistryUninstall,
            SoftwareSource::Winget,
        ] {
            assert_eq!(SoftwareSource::parse(source.as_str()), Some(source));
        }

        // PostgreSQL `jsonb::text` orders keys by length and inserts spaces after `:` and `,`.
        let jsonb_text = br#"{ "unloaded_profiles" : { "status" : "ok" , "failed_count" : 0 , "scanned_count" : 2 } , "packages" : { "value" : [] , "status" : "ok" } }"#;
        assert!(decode_canonical_section(InventorySection::Software, jsonb_text).is_err());
        let decoded = decode_stored_section(InventorySection::Software, jsonb_text).expect("stored section decodes");
        assert_eq!(decoded.section(), InventorySection::Software);

        // Invalid payload still rejected (failed_count > 0 with status == ok).
        let bad = br#"{"packages": {"status": "ok", "value": []}, "unloaded_profiles": {"status": "ok", "scanned_count": 0, "failed_count": 1}}"#;
        assert!(decode_stored_section(InventorySection::Software, bad).is_err());
    }
}
