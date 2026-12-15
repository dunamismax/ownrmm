//! Portable, zero-`unsafe` evaluation, UEFI `db` / X.509 DER parsing, ESU licensing reduction, and canonical
//! hashing for the `readiness` inventory section (`P1.6e`, `IN-1`, `IN-3` to `IN-8`, `IN-11`, `IN-12`, `IN-14`).
//!
//! Primary Microsoft sources verified 2026-12-15 and cited in `docs/spec/inventory.md` (`IN-11`):
//! - Windows 11 specifications and system requirements, supported Intel/AMD/Qualcomm lists, and
//!   Microsoft's `HardwareReadiness.ps1` (`https://aka.ms/HWReadinessScript`).
//! - Windows 10 Extended Security Updates (ESU) Activation IDs (`enable-extended-security-updates`).
//! - 2023 Secure Boot certificates (`KB5062710` and `SecureBoot\Servicing` registry documentation).

#![cfg_attr(not(windows), allow(dead_code))]

use std::collections::BTreeMap;

use ownrmm_proto::encoding::{Arch, Id};
use ownrmm_proto::inventory::{
    CpuInfo, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, InventorySectionData, MemoryInfo, ObservationStatus,
    Observed, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory, SecureBoot2023Readiness,
    SecureBootServicingStatus, TpmInfo, TriState, Windows11Checks, Windows11Readiness,
};

use super::inventory_parse::{
    FinalizedSection, contains_product_key_pattern, finalize_section, sanitize_opt_text, sanitize_text,
};

/// Minimum installed physical memory required for Windows 11 (`4 GiB` = `4,194,304 KiB`, `IN-11`).
pub const WIN11_MIN_MEMORY_KIB: u64 = 4 * 1024 * 1024;

/// Minimum system storage required for Windows 11 (`64 GiB` = `67,108,864 KiB`, `IN-11`).
pub const WIN11_MIN_STORAGE_KIB: u64 = 64 * 1024 * 1024;

/// Minimum processor clock speed required for Windows 11 (`1,000 MHz` = `1 GHz`, `IN-11`).
pub const WIN11_MIN_CLOCK_MHZ: u32 = 1_000;

/// Minimum logical core count required for Windows 11 (`2`, `IN-11`).
pub const WIN11_MIN_LOGICAL_CORES: u32 = 2;

/// First Windows 11 build number (`22000`, Windows 11 21H2).
pub const WIN11_FIRST_BUILD: u32 = 22_000;

/// Maximum raw UEFI `db` signature database buffer size accepted (`256 KiB`, `IN-11`).
pub const MAX_UEFI_DB_BYTES: usize = 256 * 1024;

/// Maximum number of `EFI_SIGNATURE_LIST` records walked in a single UEFI `db` blob.
const MAX_UEFI_DB_LISTS: usize = 512;

/// Maximum number of `EFI_SIGNATURE_DATA` entries walked within one `EFI_SIGNATURE_LIST`.
const MAX_UEFI_DB_ENTRIES_PER_LIST: usize = 512;

/// Commercial Windows 10 ESU Activation IDs verified against Microsoft Learn on 2026-12-15 (`IN-11`).
pub const ESU_YEAR1_ACTIVATION_ID: &str = "f520e45e-7413-4a34-a497-d2765967d094";
/// Windows 10 Commercial ESU Year 2 Activation ID (`IN-11`).
pub const ESU_YEAR2_ACTIVATION_ID: &str = "1043add5-23b1-4afb-9a0f-64343c8f3f8d";
/// Windows 10 Commercial ESU Year 3 Activation ID (`IN-11`).
pub const ESU_YEAR3_ACTIVATION_ID: &str = "83d49986-add3-41d7-ba33-87c7bfb5c0fb";

/// Ordered table of `(esu_year, canonical_lowercase_uuid)` for Windows 10 Commercial ESU (`IN-11`).
pub const ESU_ACTIVATION_IDS: [(u8, &str); 3] =
    [(1, ESU_YEAR1_ACTIVATION_ID), (2, ESU_YEAR2_ACTIVATION_ID), (3, ESU_YEAR3_ACTIVATION_ID)];

/// Windows Software Licensing reason code `SL_E_PRODUCT_KEY_NOT_FOUND` (`0xC004F014`): dormant SKU
/// template with no product key installed (`IN-11`).
pub const SL_E_PRODUCT_KEY_NOT_FOUND: u32 = 0xC004_F014;

/// Windows Software Licensing reason code `SL_E_DEPENDENT_PROPERTY_NOT_SET` (`0xC004F055`): add-on ESU
/// SKU template whose prerequisite / product key is absent (observed on Windows 10 `10.0.19044` lab VM).
pub const SL_E_DEPENDENT_PROPERTY_NOT_SET: u32 = 0xC004_F055;

/// `EFI_CERT_X509_GUID` (`{a5c059a1-94e4-4aa7-87b5-ab155c2bf072}`) in UEFI little-endian wire layout.
const EFI_CERT_X509_GUID: [u8; 16] =
    [0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a, 0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72];

/// Exact Subject Common Name (`OID 2.5.4.3`) checked in UEFI `db` X.509 certificates (`KB5062710`, `IN-11`).
pub const WINDOWS_UEFI_CA_2023_CN: &str = "Windows UEFI CA 2023";

/// ASN.1 DER encoded OID bytes for `id-at-commonName` (`2.5.4.3`).
const OID_COMMON_NAME: &[u8] = &[0x55, 0x04, 0x03];

// ---------------------------------------------------------------------------------------------------------
// OS classification for readiness applicability
// ---------------------------------------------------------------------------------------------------------

/// Raw Windows identity inputs read from registry / WMI used to decide `windows_11` and `esu` applicability.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct WindowsOsIdentity {
    /// `HKLM\SYSTEM\CurrentControlSet\Control\ProductOptions\ProductType` (`WinNT`, `ServerNT`, `LanmanNT`).
    pub product_type: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\InstallationType` (`Client`, `Server`, `Server Core`).
    pub installation_type: Option<String>,
    /// OS product name (`Win32_OperatingSystem.Caption` or `ProductName`).
    pub product_name: Option<String>,
    /// `HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\EditionID` (`Professional`, `EnterpriseS`, etc.).
    pub edition_id: Option<String>,
    /// Numeric `CurrentBuildNumber` (e.g. `19045`, `26100`, `17763`).
    pub build_number: Option<u32>,
}

/// Readiness applicability classification of a Windows host (`IN-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WindowsOsKind {
    /// Windows Server (any build, e.g. Server 2019, 2022, 2025).
    WindowsServer,
    /// Windows 11 workstation (`ProductType == WinNT`, `build >= 22000`).
    Windows11Client,
    /// Windows 10 Long-Term Servicing Channel / Branch (`EnterpriseS`, `IoTEnterpriseS`, etc.).
    Windows10Ltsc,
    /// Windows 10 General Availability Channel client (Windows 11 upgrade + ESU eligible).
    Windows10Client,
    /// Windows client whose build number could not be parsed cleanly (evaluated conservatively).
    WindowsClientUnknownBuild,
}

/// Returns `true` if `edition_id` or `product_name` identifies a Windows 10 LTSC / LTSB edition (`IN-11`).
#[must_use]
pub fn is_windows_ltsc_edition(edition_id: Option<&str>, product_name: Option<&str>) -> bool {
    if let Some(ed) = edition_id.map(str::trim) {
        let ed_lower = ed.to_ascii_lowercase();
        if matches!(
            ed_lower.as_str(),
            "enterprises"
                | "enterprisesn"
                | "enterpriseseval"
                | "enterprisesneval"
                | "iotenterprises"
                | "iotenterprisesk"
                | "iotenterpriseseval"
        ) {
            return true;
        }
    }
    if let Some(name) = product_name {
        let upper = name.to_ascii_uppercase();
        if upper.contains("LTSC") || upper.contains("LTSB") {
            return true;
        }
    }
    false
}

/// Classifies a Windows machine into [`WindowsOsKind`] for `windows_11` and `esu` applicability (`IN-11`).
#[must_use]
pub fn classify_windows_os(id: &WindowsOsIdentity) -> WindowsOsKind {
    let is_server_product = id
        .product_type
        .as_deref()
        .map(str::trim)
        .is_some_and(|p| p.eq_ignore_ascii_case("ServerNT") || p.eq_ignore_ascii_case("LanmanNT"));
    let is_server_install = id.installation_type.as_deref().is_some_and(|t| t.to_ascii_lowercase().contains("server"));
    let is_server_name = id.product_name.as_deref().is_some_and(|n| n.to_ascii_lowercase().contains("server"));
    if is_server_product || is_server_install || is_server_name {
        return WindowsOsKind::WindowsServer;
    }

    if let Some(build) = id.build_number {
        if build >= WIN11_FIRST_BUILD {
            return WindowsOsKind::Windows11Client;
        }
        if is_windows_ltsc_edition(id.edition_id.as_deref(), id.product_name.as_deref()) {
            return WindowsOsKind::Windows10Ltsc;
        }
        return WindowsOsKind::Windows10Client;
    }

    if id.product_name.as_deref().is_some_and(|n| n.to_ascii_lowercase().contains("windows 11")) {
        return WindowsOsKind::Windows11Client;
    }
    if is_windows_ltsc_edition(id.edition_id.as_deref(), id.product_name.as_deref()) {
        return WindowsOsKind::Windows10Ltsc;
    }
    WindowsOsKind::WindowsClientUnknownBuild
}

// ---------------------------------------------------------------------------------------------------------
// 1. Windows 11 hardware readiness evaluation (IN-11 item 1)
// ---------------------------------------------------------------------------------------------------------

/// Observed system storage backing `%SystemDrive%` (`IN-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SystemStorageProbe {
    /// Physical disk(s) backing `%SystemDrive%` resolved via `IOCTL_VOLUME_GET_VOLUME_DISK_EXTENTS`.
    /// `disk_sizes_kib` maps unique sorted `DiskNumber -> total_kib` for deterministic aggregation (`IN-5`).
    PhysicalDisks {
        /// Unique sorted backing physical disk numbers and their capacities in KiB.
        disk_sizes_kib: BTreeMap<u32, u64>,
    },
    /// Physical disk extent lookup failed; `%SystemDrive%` logical volume total size is known.
    VolumeFallback {
        /// Logical volume total capacity in KiB.
        volume_total_kib: u64,
        /// Reason disk-extent resolution failed (secret-free).
        extent_error: String,
    },
    /// Neither physical disk nor `%SystemDrive%` volume size could be observed.
    Unavailable {
        /// Diagnostic reason.
        detail: String,
    },
}

/// All inputs needed to evaluate `readiness.windows_11` deterministically without OS calls (`IN-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Windows11HardwareInputs {
    /// OS classification deciding applicability.
    pub os_kind: WindowsOsKind,
    /// TPM observation (`hardware.tpm`).
    pub tpm: Observed<TpmInfo>,
    /// Firmware and Secure Boot observation (`hardware.firmware`).
    pub firmware: Observed<FirmwareInfo>,
    /// CPU observation (`hardware.cpu`).
    pub cpu: Observed<CpuInfo>,
    /// Explicit 64-bit indicator (`None` infers `true` from `Arch::X86_64 | Arch::Aarch64`).
    pub cpu_is_64_bit: Option<bool>,
    /// `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\Platform Specific Field 1` (Intel Kaby Lake stepping 9).
    pub intel_platform_id: Option<u32>,
    /// `IsProcessorFeaturePresent(PF_ARM_V81_ATOMIC_INSTRUCTIONS_AVAILABLE)` on ARM64.
    pub arm_v81_atomics_api: Option<bool>,
    /// `REG_QWORD` `HKLM\HARDWARE\DESCRIPTION\System\CentralProcessor\0\CP 4030` (`ID_AA64ISAR0_EL1`) on ARM64.
    pub arm_cp_4030: Option<u64>,
    /// System model (`hardware.model`, used for Microsoft's `i7-7820HQ` Surface Studio 2 / Precision 5520 rule).
    pub system_model: Option<String>,
    /// Physical memory observation (`hardware.memory`).
    pub memory: Observed<MemoryInfo>,
    /// System storage probe backing `%SystemDrive%`.
    pub storage: SystemStorageProbe,
}

fn not_applicable_check(detail: Option<&str>) -> ReadinessCheck {
    ReadinessCheck {
        status: ReadinessCheckStatus::NotApplicable,
        observed: None,
        detail: sanitize_opt_text(detail, 256),
    }
}

/// Evaluates `readiness.windows_11` strictly per `IN-11` item 1.
#[must_use]
pub fn evaluate_windows_11_readiness(inputs: &Windows11HardwareInputs) -> Windows11Readiness {
    match inputs.os_kind {
        WindowsOsKind::Windows11Client => {
            return Windows11Readiness {
                applicable: false,
                eligible: TriState::NotApplicable,
                checks: Windows11Checks {
                    tpm_2_0: not_applicable_check(None),
                    uefi_secure_boot: not_applicable_check(None),
                    cpu_supported: not_applicable_check(None),
                    memory_4gib: not_applicable_check(None),
                    storage_64gb: not_applicable_check(None),
                },
                detail: Some("already_windows_11".to_owned()),
            };
        }
        WindowsOsKind::WindowsServer => {
            return Windows11Readiness {
                applicable: false,
                eligible: TriState::NotApplicable,
                checks: Windows11Checks {
                    tpm_2_0: not_applicable_check(None),
                    uefi_secure_boot: not_applicable_check(None),
                    cpu_supported: not_applicable_check(None),
                    memory_4gib: not_applicable_check(None),
                    storage_64gb: not_applicable_check(None),
                },
                detail: Some("windows_server".to_owned()),
            };
        }
        WindowsOsKind::Windows10Client | WindowsOsKind::Windows10Ltsc | WindowsOsKind::WindowsClientUnknownBuild => {}
    }

    let checks = Windows11Checks {
        tpm_2_0: evaluate_tpm_2_0(&inputs.tpm),
        uefi_secure_boot: evaluate_uefi_secure_boot(&inputs.firmware),
        cpu_supported: evaluate_cpu_supported(inputs),
        memory_4gib: evaluate_memory_4gib(&inputs.memory),
        storage_64gb: evaluate_storage_64gb(&inputs.storage),
    };
    let eligible = checks.derive_eligible();
    let detail = match inputs.os_kind {
        WindowsOsKind::WindowsClientUnknownBuild => {
            Some("Windows build number unreadable; evaluated Windows 11 hardware checks conservatively".to_owned())
        }
        WindowsOsKind::Windows10Ltsc => Some("windows_10_ltsc".to_owned()),
        _ => None,
    };

    Windows11Readiness { applicable: true, eligible, checks, detail }
}

/// Parses the major version number from a TPM `SpecVersion` string such as `"2.0"` or `"1.2"`.
fn parse_tpm_major_version(spec_version: &str) -> Option<u32> {
    let first = spec_version.trim().split(['.', ',', ' ']).next()?;
    first.parse::<u32>().ok()
}

/// Evaluates `windows_11.checks.tpm_2_0` (`IN-11` precedence: `fail` overrides `unknown`).
#[must_use]
pub fn evaluate_tpm_2_0(tpm: &Observed<TpmInfo>) -> ReadinessCheck {
    let Some(info) = tpm.value.as_ref() else {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: None,
            detail: sanitize_opt_text(tpm.detail.as_deref(), 256)
                .or_else(|| Some("TPM state could not be read".to_owned())),
        };
    };

    if !info.present {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed: Some("absent".to_owned()),
            detail: Some("No TPM device detected; Windows 11 requires TPM 2.0".to_owned()),
        };
    }

    let major = info.spec_version.as_deref().and_then(parse_tpm_major_version);
    if let Some(maj) = major
        && maj < 2
    {
        let ver_text = sanitize_opt_text(info.spec_version.as_deref(), 64).unwrap_or_else(|| maj.to_string());
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed: Some(sanitize_text(&format!("TPM {ver_text}"), 128)),
            detail: Some("Windows 11 requires TPM specification version 2.0".to_owned()),
        };
    }

    if info.enabled == TriState::No {
        let obs = match info.spec_version.as_deref() {
            Some(v) => sanitize_text(&format!("TPM {v} (disabled)"), 128),
            None => "TPM (disabled)".to_owned(),
        };
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed: Some(obs),
            detail: Some("TPM is present but disabled; Windows 11 requires TPM 2.0 enabled".to_owned()),
        };
    }

    match (major, info.enabled) {
        (Some(maj), TriState::Yes) if maj >= 2 => {
            let ver_text = sanitize_opt_text(info.spec_version.as_deref(), 64).unwrap_or_else(|| format!("{maj}.0"));
            ReadinessCheck {
                status: ReadinessCheckStatus::Pass,
                observed: Some(sanitize_text(&format!("TPM {ver_text}"), 128)),
                detail: None,
            }
        }
        (Some(maj), _) if maj >= 2 => {
            let ver_text = sanitize_opt_text(info.spec_version.as_deref(), 64).unwrap_or_else(|| format!("{maj}.0"));
            ReadinessCheck {
                status: ReadinessCheckStatus::Unknown,
                observed: Some(sanitize_text(&format!("TPM {ver_text}"), 128)),
                detail: sanitize_opt_text(tpm.detail.as_deref(), 256)
                    .or_else(|| Some("TPM 2.0 detected, but enabled state could not be verified".to_owned())),
            }
        }
        _ => ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: Some("TPM (version unknown)".to_owned()),
            detail: sanitize_opt_text(tpm.detail.as_deref(), 256)
                .or_else(|| Some("TPM present, but specification version could not be determined".to_owned())),
        },
    }
}

/// Evaluates `windows_11.checks.uefi_secure_boot` (`IN-11`: capability only, separate from enabled state).
#[must_use]
pub fn evaluate_uefi_secure_boot(firmware: &Observed<FirmwareInfo>) -> ReadinessCheck {
    let Some(fw) = firmware.value.as_ref() else {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: None,
            detail: sanitize_opt_text(firmware.detail.as_deref(), 256)
                .or_else(|| Some("Firmware and Secure Boot capability could not be read".to_owned())),
        };
    };

    if fw.kind == FirmwareKind::Bios {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed: Some("Legacy BIOS".to_owned()),
            detail: Some("Windows 11 requires UEFI firmware that is Secure Boot capable".to_owned()),
        };
    }

    if matches!(fw.secure_boot_capable, TriState::No | TriState::NotApplicable) {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed: Some(if fw.kind == FirmwareKind::Uefi {
                "UEFI (not Secure Boot capable)".to_owned()
            } else {
                "Not Secure Boot capable".to_owned()
            }),
            detail: Some("Firmware does not report Secure Boot capability".to_owned()),
        };
    }

    if fw.kind == FirmwareKind::Uefi && fw.secure_boot_capable == TriState::Yes {
        let obs = match fw.secure_boot_enabled {
            TriState::Yes => "UEFI, Secure Boot capable (enabled)",
            TriState::No => "UEFI, Secure Boot capable (disabled)",
            TriState::Unknown | TriState::NotApplicable => "UEFI, Secure Boot capable",
        };
        return ReadinessCheck { status: ReadinessCheckStatus::Pass, observed: Some(obs.to_owned()), detail: None };
    }

    ReadinessCheck {
        status: ReadinessCheckStatus::Unknown,
        observed: Some(if fw.kind == FirmwareKind::Uefi {
            "UEFI (Secure Boot capability unknown)".to_owned()
        } else {
            "Unknown firmware".to_owned()
        }),
        detail: sanitize_opt_text(firmware.detail.as_deref(), 256)
            .or_else(|| Some("Could not determine UEFI Secure Boot capability".to_owned())),
    }
}

/// Formats a concise observed processor summary for `cpu_supported.observed` (at most 128 bytes).
fn format_cpu_observed(cpu: &CpuInfo) -> String {
    let base = if !cpu.name.is_empty() {
        cpu.name.as_str()
    } else if !cpu.manufacturer.is_empty() {
        cpu.manufacturer.as_str()
    } else {
        "Unknown CPU"
    };
    let mut parts = vec![base.to_owned()];
    parts.push(format!("{}c", cpu.logical_cores));
    if let Some(mhz) = cpu.max_clock_mhz {
        parts.push(format!("{mhz} MHz"));
    }
    sanitize_text(&parts.join(", "), 128)
}

fn is_supported_i7_7820hq_model(system_model: Option<&str>) -> Option<bool> {
    let model = system_model?.trim();
    if model.is_empty() {
        return None;
    }
    Some(model.eq_ignore_ascii_case("surface studio 2") || model.eq_ignore_ascii_case("precision 5520"))
}

/// Evaluates `windows_11.checks.cpu_supported` per Microsoft's documented Windows 11 processor rules
/// (`HardwareReadiness.ps1` + Learn supported processor lists, verified 2026-12-15, `IN-11`).
///
/// Precedence: definite failures (`!is_64_bit`, `< 2` logical cores, `< 1000 MHz`, unsupported vendor
/// family/model/stepping, or ARM64 lacking ARMv8.1 atomics) always return `Fail` even if auxiliary
/// attributes are missing; unverified/missing metadata returns `Unknown`.
#[must_use]
pub fn evaluate_cpu_supported(inputs: &Windows11HardwareInputs) -> ReadinessCheck {
    let Some(cpu) = inputs.cpu.value.as_ref() else {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: None,
            detail: sanitize_opt_text(inputs.cpu.detail.as_deref(), 256)
                .or_else(|| Some("Processor information could not be read".to_owned())),
        };
    };

    let observed = Some(format_cpu_observed(cpu));

    // Base requirements checked first so definite failures always override missing auxiliary metadata.
    let is_64_bit = inputs.cpu_is_64_bit.unwrap_or(matches!(cpu.arch, Arch::X86_64 | Arch::Aarch64));
    if !is_64_bit {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed,
            detail: Some("Windows 11 requires a 64-bit processor".to_owned()),
        };
    }

    if cpu.logical_cores < WIN11_MIN_LOGICAL_CORES {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed,
            detail: Some(format!(
                "Windows 11 requires at least {WIN11_MIN_LOGICAL_CORES} logical processor cores (observed {})",
                cpu.logical_cores
            )),
        };
    }

    if let Some(mhz) = cpu.max_clock_mhz
        && mhz < WIN11_MIN_CLOCK_MHZ
    {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed,
            detail: Some(format!(
                "Windows 11 requires a processor clock speed of at least {WIN11_MIN_CLOCK_MHZ} MHz (observed {mhz} MHz)"
            )),
        };
    }

    let vendor = cpu.manufacturer.trim();
    if vendor.is_empty() {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed,
            detail: Some("Processor manufacturer is absent; cannot verify Windows 11 CPU support".to_owned()),
        };
    }

    // Evaluate vendor-specific family/model/stepping rules first so definite unsupported CPUs fail
    // even if `max_clock_mhz` was omitted by a hypervisor.
    let vendor_result = match cpu.arch {
        Arch::X86_64 => evaluate_x86_64_vendor_cpu(cpu, vendor, inputs),
        Arch::Aarch64 => evaluate_arm64_vendor_cpu(vendor, inputs),
    };

    match vendor_result {
        ReadinessCheckStatus::Fail => {
            // Re-run detail helper below.
            let detail = describe_vendor_cpu_failure(cpu, vendor, inputs);
            ReadinessCheck { status: ReadinessCheckStatus::Fail, observed, detail: Some(detail) }
        }
        ReadinessCheckStatus::Unknown => {
            let detail = describe_vendor_cpu_unknown(cpu, vendor, inputs);
            ReadinessCheck { status: ReadinessCheckStatus::Unknown, observed, detail: Some(detail) }
        }
        ReadinessCheckStatus::Pass => {
            if cpu.max_clock_mhz.is_none() {
                ReadinessCheck {
                    status: ReadinessCheckStatus::Unknown,
                    observed,
                    detail: Some("Processor clock speed could not be verified (>= 1000 MHz required)".to_owned()),
                }
            } else {
                ReadinessCheck { status: ReadinessCheckStatus::Pass, observed, detail: None }
            }
        }
        ReadinessCheckStatus::NotApplicable => {
            ReadinessCheck { status: ReadinessCheckStatus::Unknown, observed, detail: None }
        }
    }
}

fn evaluate_x86_64_vendor_cpu(cpu: &CpuInfo, vendor: &str, inputs: &Windows11HardwareInputs) -> ReadinessCheckStatus {
    if vendor.eq_ignore_ascii_case("GenuineIntel") {
        let (Some(family), Some(model)) = (cpu.family, cpu.model_id) else {
            return ReadinessCheckStatus::Unknown;
        };
        if family < 6 || (family == 6 && model <= 95 && model != 85) {
            return ReadinessCheckStatus::Fail;
        }
        if family == 6 && (model == 142 || model == 158) {
            match cpu.stepping {
                None => return ReadinessCheckStatus::Unknown,
                Some(9) => {
                    let is_7820hq = cpu.name.to_ascii_lowercase().contains("i7-7820hq");
                    if is_7820hq && is_supported_i7_7820hq_model(inputs.system_model.as_deref()) == Some(true) {
                        return ReadinessCheckStatus::Pass;
                    }
                    match inputs.intel_platform_id {
                        Some(16) if model == 142 => return ReadinessCheckStatus::Pass,
                        Some(8) if model == 158 => return ReadinessCheckStatus::Pass,
                        Some(_) => {
                            // If this is an i7-7820HQ whose system model could not be read, stay unverified
                            // rather than false-failing Surface Studio 2 / Precision 5520.
                            if is_7820hq && is_supported_i7_7820hq_model(inputs.system_model.as_deref()).is_none() {
                                return ReadinessCheckStatus::Unknown;
                            }
                            return ReadinessCheckStatus::Fail;
                        }
                        None => return ReadinessCheckStatus::Unknown,
                    }
                }
                Some(_) => return ReadinessCheckStatus::Pass,
            }
        }
        return ReadinessCheckStatus::Pass;
    }

    if vendor.eq_ignore_ascii_case("AuthenticAMD") {
        let (Some(family), Some(model)) = (cpu.family, cpu.model_id) else {
            return ReadinessCheckStatus::Unknown;
        };
        if family < 23 || (family == 23 && (model == 1 || model == 17)) {
            return ReadinessCheckStatus::Fail;
        }
        return ReadinessCheckStatus::Pass;
    }

    ReadinessCheckStatus::Unknown
}

fn evaluate_arm64_vendor_cpu(vendor: &str, inputs: &Windows11HardwareInputs) -> ReadinessCheckStatus {
    if !vendor.to_ascii_lowercase().contains("qualcomm") {
        return ReadinessCheckStatus::Unknown;
    }
    if inputs.arm_v81_atomics_api == Some(true) {
        return ReadinessCheckStatus::Pass;
    }
    if let Some(cp4030) = inputs.arm_cp_4030 {
        let atomic_field = (cp4030 >> 20) & 0xF;
        if atomic_field >= 2 {
            return ReadinessCheckStatus::Pass;
        }
        if inputs.arm_v81_atomics_api == Some(false) {
            return ReadinessCheckStatus::Fail;
        }
    }
    ReadinessCheckStatus::Unknown
}

fn describe_vendor_cpu_failure(cpu: &CpuInfo, vendor: &str, inputs: &Windows11HardwareInputs) -> String {
    match cpu.arch {
        Arch::X86_64 if vendor.eq_ignore_ascii_case("GenuineIntel") => {
            let fam = cpu.family.unwrap_or(0);
            let model = cpu.model_id.unwrap_or(0);
            if fam == 6 && (model == 142 || model == 158) && cpu.stepping == Some(9) {
                sanitize_text(
                    &format!(
                        "Intel Family {fam} Model {model} Stepping 9 (PlatformId {:?}) is not on Microsoft's Windows 11 supported processor list",
                        inputs.intel_platform_id
                    ),
                    256,
                )
            } else {
                sanitize_text(
                    &format!(
                        "Intel Family {fam} Model {model} is not on Microsoft's Windows 11 supported processor list"
                    ),
                    256,
                )
            }
        }
        Arch::X86_64 if vendor.eq_ignore_ascii_case("AuthenticAMD") => sanitize_text(
            &format!(
                "AMD Family {} Model {} is not on Microsoft's Windows 11 supported processor list",
                cpu.family.unwrap_or(0),
                cpu.model_id.unwrap_or(0)
            ),
            256,
        ),
        Arch::Aarch64 => "Qualcomm ARM64 processor does not implement required ARMv8.1 atomic instructions".to_owned(),
        _ => sanitize_text(&format!("Processor vendor `{vendor}` is not supported for Windows 11"), 256),
    }
}

fn describe_vendor_cpu_unknown(cpu: &CpuInfo, vendor: &str, inputs: &Windows11HardwareInputs) -> String {
    match cpu.arch {
        Arch::X86_64 if vendor.eq_ignore_ascii_case("GenuineIntel") => {
            if cpu.family.is_none() || cpu.model_id.is_none() {
                "Intel processor family/model could not be read".to_owned()
            } else if cpu.family == Some(6) && matches!(cpu.model_id, Some(142 | 158)) && cpu.stepping.is_none() {
                "Intel Family 6 Model 142/158 stepping could not be read".to_owned()
            } else if cpu.family == Some(6) && matches!(cpu.model_id, Some(142 | 158)) && cpu.stepping == Some(9) {
                if inputs.intel_platform_id.is_none() {
                    "Intel Platform Specific Field 1 unavailable for Kaby Lake stepping 9 verification".to_owned()
                } else {
                    "System model unavailable to evaluate i7-7820HQ exception".to_owned()
                }
            } else {
                "Intel processor eligibility could not be verified".to_owned()
            }
        }
        Arch::X86_64 if vendor.eq_ignore_ascii_case("AuthenticAMD") => {
            "AMD processor family/model could not be read".to_owned()
        }
        Arch::Aarch64 if vendor.to_ascii_lowercase().contains("qualcomm") => {
            "ARMv8.1 atomic instruction support could not be verified via OS API or CP 4030".to_owned()
        }
        _ => sanitize_text(
            &format!(
                "Processor vendor `{vendor}` is outside Microsoft's verified Intel/AMD/Qualcomm Windows 11 rule set"
            ),
            256,
        ),
    }
}

/// Evaluates `windows_11.checks.memory_4gib` (`>= 4 GiB` = `4,194,304 KiB`, `IN-11`).
#[must_use]
pub fn evaluate_memory_4gib(memory: &Observed<MemoryInfo>) -> ReadinessCheck {
    let Some(mem) = memory.value.as_ref().filter(|m| m.total_kib > 0) else {
        return ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: None,
            detail: sanitize_opt_text(memory.detail.as_deref(), 256)
                .or_else(|| Some("Physical memory size could not be read".to_owned())),
        };
    };

    let mib = mem.total_kib / 1024;
    let observed = Some(format!("{mib} MiB"));
    if mem.total_kib >= WIN11_MIN_MEMORY_KIB {
        ReadinessCheck { status: ReadinessCheckStatus::Pass, observed, detail: None }
    } else {
        ReadinessCheck {
            status: ReadinessCheckStatus::Fail,
            observed,
            detail: Some("Windows 11 requires at least 4 GiB (4096 MiB) of installed physical RAM".to_owned()),
        }
    }
}

/// Evaluates `windows_11.checks.storage_64gb` (`>= 64 GiB` = `67,108,864 KiB`, `IN-11`).
#[must_use]
pub fn evaluate_storage_64gb(storage: &SystemStorageProbe) -> ReadinessCheck {
    match storage {
        SystemStorageProbe::PhysicalDisks { disk_sizes_kib } => {
            if disk_sizes_kib.is_empty() {
                return ReadinessCheck {
                    status: ReadinessCheckStatus::Unknown,
                    observed: None,
                    detail: Some("No backing physical disk resolved for system drive".to_owned()),
                };
            }
            let total_kib = disk_sizes_kib.values().copied().fold(0u64, u64::saturating_add);
            if total_kib == 0 {
                return ReadinessCheck {
                    status: ReadinessCheckStatus::Unknown,
                    observed: None,
                    detail: Some("Backing physical disk reported zero capacity".to_owned()),
                };
            }
            let gib = total_kib / (1024 * 1024);
            let observed = Some(format!("{gib} GiB"));
            if total_kib >= WIN11_MIN_STORAGE_KIB {
                ReadinessCheck { status: ReadinessCheckStatus::Pass, observed, detail: None }
            } else {
                ReadinessCheck {
                    status: ReadinessCheckStatus::Fail,
                    observed,
                    detail: Some("Windows 11 requires at least 64 GiB of system storage".to_owned()),
                }
            }
        }
        SystemStorageProbe::VolumeFallback { volume_total_kib, extent_error } => {
            if *volume_total_kib == 0 {
                return ReadinessCheck {
                    status: ReadinessCheckStatus::Unknown,
                    observed: None,
                    detail: Some(sanitize_text(extent_error, 256)),
                };
            }
            let gib = volume_total_kib / (1024 * 1024);
            let observed = Some(format!("{gib} GiB (volume)"));
            if *volume_total_kib >= WIN11_MIN_STORAGE_KIB {
                ReadinessCheck { status: ReadinessCheckStatus::Pass, observed, detail: None }
            } else {
                // Physical disk extent lookup failed and volume is below 64 GiB; avoid false-failing an
                // exact 64 GiB drive whose GPT ESP/MSR/WinRE partitions reduce C:\ below 64 GiB.
                ReadinessCheck {
                    status: ReadinessCheckStatus::Unknown,
                    observed,
                    detail: Some(sanitize_text(
                        &format!("Backing physical disk size unavailable ({extent_error}); system volume is {gib} GiB"),
                        256,
                    )),
                }
            }
        }
        SystemStorageProbe::Unavailable { detail } => ReadinessCheck {
            status: ReadinessCheckStatus::Unknown,
            observed: None,
            detail: sanitize_opt_text(Some(detail), 256)
                .or_else(|| Some("System storage capacity could not be read".to_owned())),
        },
    }
}

// ---------------------------------------------------------------------------------------------------------
// 2. Windows 10 Extended Security Updates (ESU) licence evaluation (IN-11 item 2, IN-12)
// ---------------------------------------------------------------------------------------------------------

/// Builds the `IN-12` and `IN-5`-safe WQL query for Windows 10 Commercial ESU licence rows (`P1.6e`).
///
/// Selects ONLY static, non-secret licensing columns (`ID`, `Name`, `Description`, `LicenseStatus`,
/// `LicenseStatusReason`, `ProductKeyChannel`): never selects `PartialProductKey`, `ProductKeyID`,
/// `DigitalProductId` (`IN-12`), or the per-minute ticking `GracePeriodRemaining` (`IN-5`).
#[must_use]
pub fn esu_licensing_wql() -> String {
    format!(
        "SELECT ID, Name, Description, LicenseStatus, LicenseStatusReason, ProductKeyChannel \
         FROM SoftwareLicensingProduct \
         WHERE ID = '{ESU_YEAR1_ACTIVATION_ID}' \
            OR ID = '{ESU_YEAR2_ACTIVATION_ID}' \
            OR ID = '{ESU_YEAR3_ACTIVATION_ID}'"
    )
}

/// Maps a raw `SoftwareLicensingProduct.ID` string (case-insensitive, with or without `{}` braces)
/// to its documented Windows 10 Commercial ESU `(year, canonical_id)` (`IN-11`).
#[must_use]
pub fn match_esu_activation_id(raw_id: &str) -> Option<(u8, Id)> {
    let trimmed = raw_id.trim();
    let stripped = trimmed.strip_prefix('{').and_then(|s| s.strip_suffix('}')).unwrap_or(trimmed).trim();
    let lower = stripped.to_ascii_lowercase();
    for (year, canonical) in ESU_ACTIVATION_IDS {
        if lower == canonical {
            return Id::parse(canonical).ok().map(|id| (year, id));
        }
    }
    None
}

/// Non-secret ESU row read from WMI `SoftwareLicensingProduct` (`IN-12`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RawEsuLicenseRow {
    /// Public Activation ID GUID string (e.g. `f520e45e-7413-4a34-a497-d2765967d094`).
    pub id: String,
    /// Numeric `LicenseStatus` (`0` = Unlicensed, `1` = Licensed, `2..=6` = Grace / Notification).
    pub license_status: Option<u32>,
    /// Numeric `LicenseStatusReason` HRESULT (e.g. `0xC004F014` = `SL_E_PRODUCT_KEY_NOT_FOUND`).
    pub license_status_reason: Option<u32>,
    /// `ProductKeyChannel` (e.g. `"Volume:MAK"` when installed, `None` when dormant template).
    pub product_key_channel: Option<String>,
}

/// Outcome of querying `SoftwareLicensingProduct` for Windows 10 ESU rows.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EsuQueryOutcome {
    /// Query succeeded cleanly; contains zero or more matched ESU rows.
    Rows(Vec<RawEsuLicenseRow>),
    /// WMI denied access (`WBEM_E_ACCESS_DENIED` / `E_ACCESSDENIED`).
    AccessDenied(String),
    /// WMI timed out or returned another error.
    Unavailable(String),
}

fn sanitize_esu_detail(text: &str) -> Option<String> {
    let clean = sanitize_text(text, 256);
    if clean.is_empty() || contains_product_key_pattern(&clean) { None } else { Some(clean) }
}

/// Evaluates `readiness.esu` strictly per `IN-11` item 2 and `IN-12` (order-independent, no wall clock,
/// never inferring update installation from entitlement).
#[must_use]
pub fn evaluate_esu_readiness(os_kind: WindowsOsKind, query: &EsuQueryOutcome) -> EsuReadiness {
    match os_kind {
        WindowsOsKind::Windows11Client => {
            return EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: Some("windows_11".to_owned()),
            };
        }
        WindowsOsKind::WindowsServer => {
            return EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: Some("windows_server".to_owned()),
            };
        }
        WindowsOsKind::Windows10Ltsc => {
            return EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: Some("windows_10_ltsc".to_owned()),
            };
        }
        WindowsOsKind::Windows10Client | WindowsOsKind::WindowsClientUnknownBuild => {}
    }

    let rows = match query {
        EsuQueryOutcome::Rows(rows) => rows,
        EsuQueryOutcome::AccessDenied(msg) => {
            return EsuReadiness {
                applicable: true,
                status: EsuStatus::Unknown,
                licensed_year: None,
                activation_id: None,
                detail: sanitize_esu_detail(msg).or_else(|| Some("SoftwareLicensingProduct: access denied".to_owned())),
            };
        }
        EsuQueryOutcome::Unavailable(msg) => {
            return EsuReadiness {
                applicable: true,
                status: EsuStatus::Unknown,
                licensed_year: None,
                activation_id: None,
                detail: sanitize_esu_detail(msg).or_else(|| Some("SoftwareLicensingProduct: unavailable".to_owned())),
            };
        }
    };

    // Order-independent reduction across years 1..=3 (`IN-5`, `IN-11`):
    // - Track highest activated year (`LicenseStatus == 1`),
    // - Track highest expired/unlicensed-installed year,
    // - Track any matched ESU row with missing or out-of-range `LicenseStatus` (fail closed to `unknown`
    //   unless another ESU year is activated).
    let mut best_activated: Option<(u8, Id)> = None;
    let mut best_expired: Option<(u8, Id, String)> = None;
    let mut unreadable_row_detail: Option<String> = None;

    for row in rows {
        let Some((year, canonical_id)) = match_esu_activation_id(&row.id) else {
            continue;
        };

        match row.license_status {
            Some(1) => {
                if best_activated.as_ref().is_none_or(|(best_yr, _)| year > *best_yr) {
                    best_activated = Some((year, canonical_id));
                }
            }
            Some(status @ 2..=6) => {
                let reason =
                    format!("ESU Year {year} licence record present in non-activated state (LicenseStatus={status})");
                if best_expired.as_ref().is_none_or(|(best_yr, _, _)| year > *best_yr) {
                    best_expired = Some((year, canonical_id, reason));
                }
            }
            Some(0) => {
                // `0xC004F014` (`SL_E_PRODUCT_KEY_NOT_FOUND`) explicitly marks a dormant SKU template
                // with no product key installed; check this BEFORE `ProductKeyChannel` (`IN-11`).
                if row.license_status_reason == Some(SL_E_PRODUCT_KEY_NOT_FOUND) {
                    continue;
                }
                let has_channel = row.product_key_channel.as_deref().is_some_and(|c| !c.trim().is_empty());
                // `0xC004F055` (`SL_E_DEPENDENT_PROPERTY_NOT_SET`) with no `ProductKeyChannel` likewise
                // indicates an uninstalled add-on SKU whose prerequisite is not met (not an expired key).
                if !has_channel && row.license_status_reason == Some(SL_E_DEPENDENT_PROPERTY_NOT_SET) {
                    continue;
                }
                let has_non_absent_reason =
                    row.license_status_reason.is_some_and(|r| r != 0 && r != SL_E_PRODUCT_KEY_NOT_FOUND);
                if has_channel || has_non_absent_reason {
                    let reason = match row.license_status_reason.filter(|&r| r != 0) {
                        Some(code) => {
                            format!("ESU Year {year} licence record is unlicensed/expired (reason 0x{code:08x})")
                        }
                        None => format!("ESU Year {year} licence record is unlicensed/expired (LicenseStatus=0)"),
                    };
                    if best_expired.as_ref().is_none_or(|(best_yr, _, _)| year > *best_yr) {
                        best_expired = Some((year, canonical_id, reason));
                    }
                }
            }
            Some(other) => {
                let msg = format!("ESU Year {year} row reported unrecognized LicenseStatus={other}");
                if unreadable_row_detail.is_none() {
                    unreadable_row_detail = Some(msg);
                }
            }
            None => {
                let msg = format!("ESU Year {year} row omitted LicenseStatus");
                if unreadable_row_detail.is_none() {
                    unreadable_row_detail = Some(msg);
                }
            }
        }
    }

    if let Some((year, id)) = best_activated {
        return EsuReadiness {
            applicable: true,
            status: EsuStatus::Activated,
            licensed_year: Some(year),
            activation_id: Some(id),
            detail: None,
        };
    }

    if let Some(err_detail) = unreadable_row_detail {
        return EsuReadiness {
            applicable: true,
            status: EsuStatus::Unknown,
            licensed_year: None,
            activation_id: None,
            detail: sanitize_esu_detail(&err_detail),
        };
    }

    if let Some((year, id, reason)) = best_expired {
        return EsuReadiness {
            applicable: true,
            status: EsuStatus::Expired,
            licensed_year: Some(year),
            activation_id: Some(id),
            detail: sanitize_esu_detail(&reason),
        };
    }

    EsuReadiness { applicable: true, status: EsuStatus::Absent, licensed_year: None, activation_id: None, detail: None }
}

// ---------------------------------------------------------------------------------------------------------
// 3. 2023 Secure Boot certificate readiness: UEFI `db` parser + KB5062710 registry (IN-11 item 3)
// ---------------------------------------------------------------------------------------------------------

/// Error returned when parsing a raw UEFI `db` signature database or embedded X.509 DER certificate.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UefiDbParseError {
    /// Buffer exceeded [`MAX_UEFI_DB_BYTES`].
    TooLarge,
    /// `EFI_SIGNATURE_LIST` header or entry sizes were malformed or truncated.
    MalformedSignatureList,
    /// An `EFI_CERT_X509_GUID` payload could not be parsed as an X.509 DER certificate.
    MalformedCertificate,
}

/// Parses one ASN.1 DER TLV element, returning `(tag, value_slice, remaining_bytes)`.
fn parse_der_tlv(input: &[u8]) -> Option<(u8, &[u8], &[u8])> {
    let &tag = input.first()?;
    let &len_byte = input.get(1)?;
    let (content_len, header_len) = if len_byte & 0x80 == 0 {
        (usize::from(len_byte), 2usize)
    } else {
        let count = usize::from(len_byte & 0x7f);
        // Reject indefinite length (0) and > 4 length octets.
        if count == 0 || count > 4 {
            return None;
        }
        let len_bytes = input.get(2..2 + count)?;
        // Reject non-minimal DER length encoding (leading zero or length < 128 in long form).
        if len_bytes[0] == 0 {
            return None;
        }
        let mut len: usize = 0;
        for &b in len_bytes {
            len = (len << 8) | usize::from(b);
        }
        if len < 128 {
            return None;
        }
        (len, 2 + count)
    };
    let end = header_len.checked_add(content_len)?;
    let value = input.get(header_len..end)?;
    let rest = input.get(end..)?;
    Some((tag, value, rest))
}

fn decode_der_string(tag: u8, bytes: &[u8]) -> Option<String> {
    match tag {
        // UTF8String (0x0C), PrintableString (0x13), IA5String (0x16), TeletexString (0x14)
        0x0C | 0x13 | 0x16 | 0x14 => std::str::from_utf8(bytes).ok().map(str::to_owned),
        // BMPString (0x1E): big-endian UTF-16
        0x1E => {
            if !bytes.len().is_multiple_of(2) {
                return None;
            }
            let units: Vec<u16> = bytes.as_chunks::<2>().0.iter().map(|&pair| u16::from_be_bytes(pair)).collect();
            String::from_utf16(&units).ok()
        }
        _ => None,
    }
}

/// Parses a DER-encoded X.509 `Certificate → TBSCertificate → subject` and returns `Ok(true)` if any
/// Subject RelativeDistinguishedName carries `OID 2.5.4.3` (`CN`) equal to `target_cn` (`IN-11`).
///
/// Strictly skips `issuer` so certificates *issued by* `target_cn` never false-match, and never inspects
/// wall-clock validity dates (`IN-5`).
pub fn x509_subject_has_cn(der_cert: &[u8], target_cn: &str) -> Result<bool, UefiDbParseError> {
    // Certificate ::= SEQUENCE { tbsCertificate, signatureAlgorithm, signatureValue }
    let (cert_tag, cert_body, _) = parse_der_tlv(der_cert).ok_or(UefiDbParseError::MalformedCertificate)?;
    if cert_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }

    // TBSCertificate ::= SEQUENCE { [0] version OPTIONAL, serialNumber, signature, issuer, validity, subject, ... }
    let (tbs_tag, mut cursor, _) = parse_der_tlv(cert_body).ok_or(UefiDbParseError::MalformedCertificate)?;
    if tbs_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }

    // Optional explicit [0] version tag (`0xA0`).
    let (first_tag, _, rest_after_first) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
    if first_tag == 0xA0 {
        cursor = rest_after_first;
        // serialNumber (INTEGER 0x02)
        let (serial_tag, _, rest) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
        if serial_tag != 0x02 {
            return Err(UefiDbParseError::MalformedCertificate);
        }
        cursor = rest;
    } else if first_tag == 0x02 {
        // v1 certificate without explicit [0] version; first element was serialNumber.
        cursor = rest_after_first;
    } else {
        return Err(UefiDbParseError::MalformedCertificate);
    }

    // signature AlgorithmIdentifier (SEQUENCE 0x30)
    let (sig_alg_tag, _, rest) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
    if sig_alg_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }
    cursor = rest;

    // issuer Name (SEQUENCE 0x30) — explicitly skipped!
    let (issuer_tag, _, rest) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
    if issuer_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }
    cursor = rest;

    // validity (SEQUENCE 0x30) — skipped (no wall-clock validity check, IN-5).
    let (validity_tag, _, rest) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
    if validity_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }
    cursor = rest;

    // subject Name (SEQUENCE OF RelativeDistinguishedName)
    let (subject_tag, mut rdn_cursor, _) = parse_der_tlv(cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
    if subject_tag != 0x30 {
        return Err(UefiDbParseError::MalformedCertificate);
    }

    while !rdn_cursor.is_empty() {
        let (rdn_tag, mut atv_cursor, next_rdn) =
            parse_der_tlv(rdn_cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
        if rdn_tag != 0x31 {
            return Err(UefiDbParseError::MalformedCertificate);
        }
        while !atv_cursor.is_empty() {
            let (atv_tag, atv_body, next_atv) =
                parse_der_tlv(atv_cursor).ok_or(UefiDbParseError::MalformedCertificate)?;
            if atv_tag != 0x30 {
                return Err(UefiDbParseError::MalformedCertificate);
            }
            let (oid_tag, oid_val, val_rest) = parse_der_tlv(atv_body).ok_or(UefiDbParseError::MalformedCertificate)?;
            if oid_tag == 0x06 && oid_val == OID_COMMON_NAME {
                let (str_tag, str_val, _) = parse_der_tlv(val_rest).ok_or(UefiDbParseError::MalformedCertificate)?;
                if let Some(cn) = decode_der_string(str_tag, str_val)
                    && cn == target_cn
                {
                    return Ok(true);
                }
            }
            atv_cursor = next_atv;
        }
        rdn_cursor = next_rdn;
    }

    Ok(false)
}

/// Parses a raw UEFI Secure Boot `db` signature database (`EFI_SIGNATURE_LIST` stream) and reports whether
/// an `EFI_CERT_X509_GUID` certificate carries Subject `CN=Windows UEFI CA 2023` (`IN-11`).
///
/// Fails closed with [`UefiDbParseError`] on malformed, truncated, or oversized data so callers never
/// misclassify unreadable firmware data as `certificates_present = no`.
pub fn parse_uefi_db_has_windows_ca_2023(raw_db: &[u8]) -> Result<bool, UefiDbParseError> {
    if raw_db.len() > MAX_UEFI_DB_BYTES {
        return Err(UefiDbParseError::TooLarge);
    }
    if raw_db.is_empty() {
        return Ok(false);
    }

    let mut offset = 0usize;
    let mut list_count = 0usize;
    let mut found_2023 = false;

    while offset < raw_db.len() {
        list_count += 1;
        if list_count > MAX_UEFI_DB_LISTS {
            return Err(UefiDbParseError::MalformedSignatureList);
        }
        let header = raw_db.get(offset..offset + 28).ok_or(UefiDbParseError::MalformedSignatureList)?;
        let sig_type = &header[0..16];
        let list_size = u32::from_le_bytes([header[16], header[17], header[18], header[19]]) as usize;
        let header_size = u32::from_le_bytes([header[20], header[21], header[22], header[23]]) as usize;
        let sig_size = u32::from_le_bytes([header[24], header[25], header[26], header[27]]) as usize;

        if list_size < 28 {
            return Err(UefiDbParseError::MalformedSignatureList);
        }
        let list_end = offset.checked_add(list_size).ok_or(UefiDbParseError::MalformedSignatureList)?;
        if list_end > raw_db.len() {
            return Err(UefiDbParseError::MalformedSignatureList);
        }
        let payload_start = offset
            .checked_add(28)
            .and_then(|v| v.checked_add(header_size))
            .ok_or(UefiDbParseError::MalformedSignatureList)?;
        if payload_start > list_end {
            return Err(UefiDbParseError::MalformedSignatureList);
        }

        if sig_type == EFI_CERT_X509_GUID {
            let payload_len = list_end - payload_start;
            if sig_size <= 16 || !payload_len.is_multiple_of(sig_size) {
                return Err(UefiDbParseError::MalformedSignatureList);
            }
            let entry_count = payload_len / sig_size;
            if entry_count > MAX_UEFI_DB_ENTRIES_PER_LIST {
                return Err(UefiDbParseError::MalformedSignatureList);
            }
            for i in 0..entry_count {
                let entry_start = payload_start + i * sig_size;
                let entry_end = entry_start + sig_size;
                let der_cert = &raw_db[entry_start + 16..entry_end];
                if x509_subject_has_cn(der_cert, WINDOWS_UEFI_CA_2023_CN)? {
                    found_2023 = true;
                }
            }
        }

        offset = list_end;
    }

    Ok(found_2023)
}

/// Outcome of reading the UEFI `db` firmware variable directly (`IN-11`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UefiDbProbeOutcome {
    /// `db` was read and parsed cleanly; `has_windows_ca_2023` reports whether `Windows UEFI CA 2023`
    /// is present in a Subject CN of an `EFI_CERT_X509_GUID` entry.
    Parsed {
        /// `true` iff `Windows UEFI CA 2023` was found in `db`.
        has_windows_ca_2023: bool,
    },
    /// Firmware reported `ERROR_ENVVAR_NOT_FOUND` (no UEFI `db` variable present).
    NotFound,
    /// `db` could not be read (privilege not held, access denied, Win32 error) or failed strict parsing.
    Unreadable {
        /// Diagnostic note (secret-free).
        detail: String,
    },
    /// Not probed (e.g. Legacy BIOS / non-Secure-Boot firmware).
    Skipped,
}

/// Raw values read from `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing` (`KB5062710`, `IN-11`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SecureBootServicingProbe {
    /// `UEFICA2023Status` (`REG_SZ`: `"NotStarted"`, `"InProgress"`, `"Updated"`).
    pub uefi_ca_2023_status: Option<String>,
    /// `UEFICA2023Error` (`REG_DWORD`: `0` means no error; non-zero is reported in `error_code`).
    pub uefi_ca_2023_error: Option<u32>,
    /// `WindowsUEFICA2023Capable` (`REG_DWORD`: `0` absent, `1` in DB, `2` in DB + 2023 boot manager).
    pub windows_uefi_ca_2023_capable: Option<u32>,
    /// Registry access/read diagnostic when `SecureBoot\Servicing` could not be read cleanly.
    pub read_error: Option<String>,
}

/// Parses `HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\Servicing\UEFICA2023Status` (`KB5062710`).
#[must_use]
pub fn parse_servicing_status(raw: Option<&str>) -> SecureBootServicingStatus {
    let Some(s) = raw.map(str::trim).filter(|s| !s.is_empty()) else {
        return SecureBootServicingStatus::Unknown;
    };
    if s.eq_ignore_ascii_case("NotStarted") {
        SecureBootServicingStatus::NotStarted
    } else if s.eq_ignore_ascii_case("InProgress") {
        SecureBootServicingStatus::InProgress
    } else if s.eq_ignore_ascii_case("Updated") {
        SecureBootServicingStatus::Updated
    } else {
        SecureBootServicingStatus::Unknown
    }
}

/// Evaluates `readiness.secure_boot_2023` keeping `firmware_capable` and `certificates_present` strictly
/// separate facts (`P1.6e`, `IN-11` item 3).
#[must_use]
pub fn evaluate_secure_boot_2023_readiness(
    firmware: &Observed<FirmwareInfo>,
    db_probe: &UefiDbProbeOutcome,
    servicing: &SecureBootServicingProbe,
) -> SecureBoot2023Readiness {
    let firmware_capable = match (firmware.status, firmware.value.as_ref()) {
        (ObservationStatus::Ok | ObservationStatus::Partial, Some(fw)) => match fw.kind {
            FirmwareKind::Bios => TriState::No,
            FirmwareKind::Uefi => match fw.secure_boot_capable {
                TriState::Yes => TriState::Yes,
                TriState::No | TriState::NotApplicable => TriState::No,
                TriState::Unknown => TriState::Unknown,
            },
            FirmwareKind::Unknown => TriState::Unknown,
        },
        (ObservationStatus::NotApplicable, _) => TriState::NotApplicable,
        _ => TriState::Unknown,
    };

    let parsed_servicing = parse_servicing_status(servicing.uefi_ca_2023_status.as_deref());
    let error_code = servicing.uefi_ca_2023_error.filter(|&code| code != 0);

    // Non-UEFI or non-Secure-Boot-capable firmware: `certificates_present` must never be `Yes` (`IN-11`).
    if matches!(firmware_capable, TriState::No | TriState::NotApplicable) {
        let servicing_status = if parsed_servicing == SecureBootServicingStatus::Unknown {
            SecureBootServicingStatus::NotApplicable
        } else {
            parsed_servicing
        };
        let detail = if firmware.value.as_ref().is_some_and(|f| f.kind == FirmwareKind::Bios) {
            Some("Legacy BIOS firmware does not support UEFI Secure Boot".to_owned())
        } else if firmware_capable == TriState::No {
            Some("UEFI firmware is not Secure Boot capable".to_owned())
        } else {
            sanitize_opt_text(firmware.detail.as_deref(), 256)
        };
        return SecureBoot2023Readiness {
            firmware_capable,
            certificates_present: TriState::NotApplicable,
            servicing_status,
            error_code,
            detail,
        };
    }

    // UEFI Secure Boot capable (`Yes`) or firmware capability `Unknown`.
    let mut notes: Vec<String> = Vec::new();
    if let Some(raw) = servicing.uefi_ca_2023_status.as_deref().map(str::trim).filter(|s| !s.is_empty())
        && parsed_servicing == SecureBootServicingStatus::Unknown
    {
        notes.push(format!("unrecognized UEFICA2023Status `{}`", sanitize_text(raw, 48)));
    }
    if let Some(err) = servicing.read_error.as_deref() {
        notes.push(sanitize_text(err, 128));
    }

    let certificates_present = match db_probe {
        UefiDbProbeOutcome::Parsed { has_windows_ca_2023: true } => TriState::Yes,
        UefiDbProbeOutcome::Parsed { has_windows_ca_2023: false } => TriState::No,
        UefiDbProbeOutcome::NotFound => {
            if firmware_capable == TriState::Yes {
                notes.push("UEFI db variable not present".to_owned());
                TriState::No
            } else {
                fallback_certificates_present_from_registry(parsed_servicing, servicing, &mut notes)
            }
        }
        UefiDbProbeOutcome::Unreadable { detail } => {
            notes.push(sanitize_text(detail, 128));
            fallback_certificates_present_from_registry(parsed_servicing, servicing, &mut notes)
        }
        UefiDbProbeOutcome::Skipped => {
            fallback_certificates_present_from_registry(parsed_servicing, servicing, &mut notes)
        }
    };

    if firmware_capable == TriState::Unknown
        && let Some(fw_detail) = firmware.detail.as_deref()
    {
        notes.push(sanitize_text(fw_detail, 128));
    }

    let detail = if notes.is_empty() { None } else { sanitize_opt_text(Some(&notes.join("; ")), 256) };

    SecureBoot2023Readiness {
        firmware_capable,
        certificates_present,
        servicing_status: parsed_servicing,
        error_code,
        detail,
    }
}

fn fallback_certificates_present_from_registry(
    parsed_servicing: SecureBootServicingStatus,
    servicing: &SecureBootServicingProbe,
    notes: &mut Vec<String>,
) -> TriState {
    // Authoritative precedence per `IN-11`: `UEFICA2023Status == Updated` or `WindowsUEFICA2023Capable in {1, 2}`
    // proves presence; else `WindowsUEFICA2023Capable == 0` reports absent; else `Unknown`.
    if parsed_servicing == SecureBootServicingStatus::Updated
        || matches!(servicing.windows_uefi_ca_2023_capable, Some(1 | 2))
    {
        notes.push("2023 certificate presence inferred from SecureBoot\\Servicing registry fallback".to_owned());
        TriState::Yes
    } else if servicing.windows_uefi_ca_2023_capable == Some(0) {
        notes.push("2023 certificate absence inferred from WindowsUEFICA2023Capable=0 fallback".to_owned());
        TriState::No
    } else {
        TriState::Unknown
    }
}

/// Validates, canonicalizes, round-trip checks (`IN-7`), and hashes a `readiness` section (`IN-5`..`IN-8`).
///
/// # Errors
///
/// Returns an error if validation, canonical encoding, or round-trip verification fails.
pub fn finalize_readiness_section(readiness: ReadinessInventory) -> Result<FinalizedSection, String> {
    finalize_section(InventorySectionData::Readiness(Box::new(readiness)))
}

// ---------------------------------------------------------------------------------------------------------
// Portable unit tests (`P1.6e`, `IN-5`, `IN-6`, `IN-7`, `IN-11`, `IN-12`)
// ---------------------------------------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    fn passing_win10_inputs() -> Windows11HardwareInputs {
        let mut disk_sizes_kib = BTreeMap::new();
        disk_sizes_kib.insert(0, 128 * 1024 * 1024); // 128 GiB
        Windows11HardwareInputs {
            os_kind: WindowsOsKind::Windows10Client,
            tpm: Observed::ok(TpmInfo {
                present: true,
                enabled: TriState::Yes,
                activated: TriState::Yes,
                owned: TriState::Yes,
                spec_version: Some("2.0".to_owned()),
                manufacturer_id: Some("MSFT".to_owned()),
                firmware_version: Some("1.0".to_owned()),
            }),
            firmware: Observed::ok(FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::Yes,
            }),
            cpu: Observed::ok(CpuInfo {
                name: "Intel(R) Core(TM) i5-10500 CPU @ 3.10GHz".to_owned(),
                manufacturer: "GenuineIntel".to_owned(),
                arch: Arch::X86_64,
                physical_cores: 6,
                logical_cores: 12,
                max_clock_mhz: Some(3100),
                family: Some(6),
                model_id: Some(165),
                stepping: Some(3),
            }),
            cpu_is_64_bit: Some(true),
            intel_platform_id: None,
            arm_v81_atomics_api: None,
            arm_cp_4030: None,
            system_model: Some("OptiPlex 7080".to_owned()),
            memory: Observed::ok(MemoryInfo { total_kib: 16 * 1024 * 1024, slots_total: Some(4), slots_used: Some(2) }),
            storage: SystemStorageProbe::PhysicalDisks { disk_sizes_kib },
        }
    }

    fn der_tlv(tag: u8, body: &[u8]) -> Vec<u8> {
        let mut out = vec![tag];
        if body.len() < 128 {
            out.push(u8::try_from(body.len()).expect("short len"));
        } else if body.len() <= 0xFF {
            out.push(0x81);
            out.push(u8::try_from(body.len()).expect("u8 len"));
        } else {
            out.push(0x82);
            let len_u16 = u16::try_from(body.len()).expect("u16 len");
            out.extend_from_slice(&len_u16.to_be_bytes());
        }
        out.extend_from_slice(body);
        out
    }

    fn build_synthetic_x509_der(issuer_cn: &str, subject_cn: &str, subject_tag: u8) -> Vec<u8> {
        let make_name = |cn: &str, str_tag: u8| {
            let oid = der_tlv(0x06, OID_COMMON_NAME);
            let val_bytes = if str_tag == 0x1E {
                cn.encode_utf16().flat_map(u16::to_be_bytes).collect::<Vec<u8>>()
            } else {
                cn.as_bytes().to_vec()
            };
            let str_tlv = der_tlv(str_tag, &val_bytes);
            let mut atv_body = oid;
            atv_body.extend_from_slice(&str_tlv);
            let atv = der_tlv(0x30, &atv_body);
            let rdn = der_tlv(0x31, &atv);
            der_tlv(0x30, &rdn)
        };

        let version = der_tlv(0xA0, &der_tlv(0x02, &[0x02])); // v3
        let serial = der_tlv(0x02, &[0x01]);
        let sig_alg = der_tlv(0x30, &der_tlv(0x06, &[0x2a, 0x86, 0x48, 0x86, 0xf7, 0x0d, 0x01, 0x01, 0x0b]));
        let issuer = make_name(issuer_cn, 0x13);
        let validity = der_tlv(0x30, &[]);
        let subject = make_name(subject_cn, subject_tag);

        let mut tbs_body = Vec::new();
        tbs_body.extend_from_slice(&version);
        tbs_body.extend_from_slice(&serial);
        tbs_body.extend_from_slice(&sig_alg);
        tbs_body.extend_from_slice(&issuer);
        tbs_body.extend_from_slice(&validity);
        tbs_body.extend_from_slice(&subject);

        let tbs = der_tlv(0x30, &tbs_body);
        let mut cert_body = tbs;
        cert_body.extend_from_slice(&sig_alg);
        cert_body.extend_from_slice(&der_tlv(0x03, &[0x00, 0xAA]));
        der_tlv(0x30, &cert_body)
    }

    fn build_efi_sig_list(sig_type: [u8; 16], entries: &[Vec<u8>]) -> Vec<u8> {
        assert!(!entries.is_empty());
        let payload_len = entries[0].len();
        assert!(entries.iter().all(|e| e.len() == payload_len));
        let sig_size = 16 + payload_len;
        let list_size = 28 + sig_size * entries.len();
        let mut out = Vec::with_capacity(list_size);
        out.extend_from_slice(&sig_type);
        out.extend_from_slice(&u32::try_from(list_size).expect("list_size").to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // SignatureHeaderSize
        out.extend_from_slice(&u32::try_from(sig_size).expect("sig_size").to_le_bytes());
        for entry in entries {
            out.extend_from_slice(&[0x77u8; 16]); // SignatureOwner GUID
            out.extend_from_slice(entry);
        }
        out
    }

    #[test]
    fn p1_6e_in_11_windows_11_passing_and_individual_check_failures() {
        // 1. All five checks passing on Windows 10 -> eligible = Yes.
        let base = passing_win10_inputs();
        let pass = evaluate_windows_11_readiness(&base);
        assert!(pass.applicable);
        assert_eq!(pass.eligible, TriState::Yes);
        assert_eq!(pass.checks.tpm_2_0.status, ReadinessCheckStatus::Pass);
        assert_eq!(pass.checks.uefi_secure_boot.status, ReadinessCheckStatus::Pass);
        assert_eq!(pass.checks.cpu_supported.status, ReadinessCheckStatus::Pass);
        assert_eq!(pass.checks.memory_4gib.status, ReadinessCheckStatus::Pass);
        assert_eq!(pass.checks.storage_64gb.status, ReadinessCheckStatus::Pass);

        // 2. UEFI Secure Boot capable with Secure Boot currently disabled STILL passes Windows 11 requirement.
        let mut sb_disabled = base.clone();
        sb_disabled.firmware.value.as_mut().expect("fw").secure_boot_enabled = TriState::No;
        let sb_res = evaluate_windows_11_readiness(&sb_disabled);
        assert_eq!(sb_res.checks.uefi_secure_boot.status, ReadinessCheckStatus::Pass);
        assert_eq!(sb_res.eligible, TriState::Yes);

        // 3. Individual failures each flip overall `eligible` to `No` and pinpoint the exact failed check:
        // 3a. TPM 1.2 fails even if `enabled` is Unknown (`fail` overrides `unknown`).
        let mut tpm12 = base.clone();
        tpm12.tpm.value.as_mut().expect("tpm").spec_version = Some("1.2".to_owned());
        tpm12.tpm.value.as_mut().expect("tpm").enabled = TriState::Unknown;
        let r = evaluate_windows_11_readiness(&tpm12);
        assert_eq!(r.eligible, TriState::No);
        assert_eq!(r.checks.tpm_2_0.status, ReadinessCheckStatus::Fail);
        assert_eq!(r.checks.uefi_secure_boot.status, ReadinessCheckStatus::Pass);

        // 3b. TPM absent fails; TPM 2.0 disabled fails; TPM unavailable is Unknown.
        let mut tpm_absent = base.clone();
        tpm_absent.tpm.value.as_mut().expect("tpm").present = false;
        assert_eq!(evaluate_windows_11_readiness(&tpm_absent).checks.tpm_2_0.status, ReadinessCheckStatus::Fail);

        let mut tpm_disabled = base.clone();
        tpm_disabled.tpm.value.as_mut().expect("tpm").enabled = TriState::No;
        assert_eq!(evaluate_windows_11_readiness(&tpm_disabled).checks.tpm_2_0.status, ReadinessCheckStatus::Fail);

        let mut tpm_unknown = base.clone();
        tpm_unknown.tpm = Observed::access_denied(Some("Win32_Tpm denied".to_owned()));
        let r_unk = evaluate_windows_11_readiness(&tpm_unknown);
        assert_eq!(r_unk.checks.tpm_2_0.status, ReadinessCheckStatus::Unknown);
        assert_eq!(r_unk.eligible, TriState::Unknown);

        // 3c. Legacy BIOS fails `uefi_secure_boot`.
        let mut bios = base.clone();
        bios.firmware = Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Bios,
            secure_boot_capable: TriState::No,
            secure_boot_enabled: TriState::NotApplicable,
        });
        let r_bios = evaluate_windows_11_readiness(&bios);
        assert_eq!(r_bios.eligible, TriState::No);
        assert_eq!(r_bios.checks.uefi_secure_boot.status, ReadinessCheckStatus::Fail);

        // 3d. RAM < 4 GiB fails; exact 4 GiB passes.
        let mut low_ram = base.clone();
        low_ram.memory.value.as_mut().expect("mem").total_kib = WIN11_MIN_MEMORY_KIB - 1024;
        let r_ram = evaluate_windows_11_readiness(&low_ram);
        assert_eq!(r_ram.eligible, TriState::No);
        assert_eq!(r_ram.checks.memory_4gib.status, ReadinessCheckStatus::Fail);

        let mut exact_ram = base.clone();
        exact_ram.memory.value.as_mut().expect("mem").total_kib = WIN11_MIN_MEMORY_KIB;
        assert_eq!(evaluate_windows_11_readiness(&exact_ram).checks.memory_4gib.status, ReadinessCheckStatus::Pass);

        // 3e. Storage < 64 GiB fails; exact 64 GiB physical disk passes; volume fallback < 64 GiB returns Unknown.
        let mut small_disk = base.clone();
        let mut m = BTreeMap::new();
        m.insert(0, 60 * 1024 * 1024);
        small_disk.storage = SystemStorageProbe::PhysicalDisks { disk_sizes_kib: m };
        let r_disk = evaluate_windows_11_readiness(&small_disk);
        assert_eq!(r_disk.eligible, TriState::No);
        assert_eq!(r_disk.checks.storage_64gb.status, ReadinessCheckStatus::Fail);

        let mut exact_disk = base.clone();
        let mut m64 = BTreeMap::new();
        m64.insert(0, WIN11_MIN_STORAGE_KIB);
        exact_disk.storage = SystemStorageProbe::PhysicalDisks { disk_sizes_kib: m64 };
        assert_eq!(evaluate_windows_11_readiness(&exact_disk).checks.storage_64gb.status, ReadinessCheckStatus::Pass);

        let mut vol_fallback_small = base.clone();
        vol_fallback_small.storage = SystemStorageProbe::VolumeFallback {
            volume_total_kib: 63 * 1024 * 1024,
            extent_error: "access denied".to_owned(),
        };
        let r_fb = evaluate_windows_11_readiness(&vol_fallback_small);
        assert_eq!(r_fb.checks.storage_64gb.status, ReadinessCheckStatus::Unknown);
        assert_eq!(r_fb.eligible, TriState::Unknown);

        let mut vol_fallback_large = base.clone();
        vol_fallback_large.storage = SystemStorageProbe::VolumeFallback {
            volume_total_kib: 100 * 1024 * 1024,
            extent_error: "access denied".to_owned(),
        };
        assert_eq!(
            evaluate_windows_11_readiness(&vol_fallback_large).checks.storage_64gb.status,
            ReadinessCheckStatus::Pass
        );

        // 4. Windows 11 and Windows Server are strictly `not_applicable` (`IN-11`).
        let mut win11 = base.clone();
        win11.os_kind = WindowsOsKind::Windows11Client;
        let r_w11 = evaluate_windows_11_readiness(&win11);
        assert!(!r_w11.applicable);
        assert_eq!(r_w11.eligible, TriState::NotApplicable);
        assert_eq!(r_w11.detail.as_deref(), Some("already_windows_11"));
        assert_eq!(r_w11.checks.cpu_supported.status, ReadinessCheckStatus::NotApplicable);

        let mut srv = base;
        srv.os_kind = WindowsOsKind::WindowsServer;
        let r_srv = evaluate_windows_11_readiness(&srv);
        assert!(!r_srv.applicable);
        assert_eq!(r_srv.eligible, TriState::NotApplicable);
        assert_eq!(r_srv.detail.as_deref(), Some("windows_server"));
    }

    #[test]
    fn p1_6e_in_11_cpu_supported_intel_amd_qualcomm_and_unverified() {
        let base = passing_win10_inputs();

        // 1. 32-bit, < 2 cores, < 1000 MHz each fail immediately.
        let mut x32 = base.clone();
        x32.cpu_is_64_bit = Some(false);
        assert_eq!(evaluate_cpu_supported(&x32).status, ReadinessCheckStatus::Fail);

        let mut one_core = base.clone();
        one_core.cpu.value.as_mut().expect("cpu").logical_cores = 1;
        assert_eq!(evaluate_cpu_supported(&one_core).status, ReadinessCheckStatus::Fail);

        let mut slow = base.clone();
        slow.cpu.value.as_mut().expect("cpu").max_clock_mhz = Some(900);
        assert_eq!(evaluate_cpu_supported(&slow).status, ReadinessCheckStatus::Fail);

        // 2. Intel Skylake (Model 94) fails even when clock is missing (`fail` overrides `unknown`).
        let mut skylake = base.clone();
        {
            let c = skylake.cpu.value.as_mut().expect("cpu");
            c.model_id = Some(94);
            c.max_clock_mhz = None;
        }
        assert_eq!(evaluate_cpu_supported(&skylake).status, ReadinessCheckStatus::Fail);

        // 3. Intel Skylake-X/SP (Model 85) passes.
        let mut xeon = base.clone();
        xeon.cpu.value.as_mut().expect("cpu").model_id = Some(85);
        assert_eq!(evaluate_cpu_supported(&xeon).status, ReadinessCheckStatus::Pass);

        // 4. Intel Kaby Lake Model 158 Stepping 9:
        // - unknown when Platform Specific Field 1 is missing,
        // - fails on non-matching PlatformId,
        // - passes on PlatformId 8,
        // - passes for i7-7820HQ ONLY on Surface Studio 2 / Precision 5520 (fails on XPS 15 9560).
        let mut kaby = base.clone();
        {
            let c = kaby.cpu.value.as_mut().expect("cpu");
            c.name = "Intel(R) Core(TM) i7-7820HQ CPU @ 2.90GHz".to_owned();
            c.model_id = Some(158);
            c.stepping = Some(9);
        }
        kaby.intel_platform_id = None;
        kaby.system_model = Some("XPS 15 9560".to_owned());
        assert_eq!(evaluate_cpu_supported(&kaby).status, ReadinessCheckStatus::Unknown);

        kaby.intel_platform_id = Some(16);
        assert_eq!(evaluate_cpu_supported(&kaby).status, ReadinessCheckStatus::Fail);

        kaby.system_model = Some("Precision 5520".to_owned());
        assert_eq!(evaluate_cpu_supported(&kaby).status, ReadinessCheckStatus::Pass);

        kaby.system_model = Some("XPS 15 9560".to_owned());
        kaby.intel_platform_id = Some(8);
        assert_eq!(evaluate_cpu_supported(&kaby).status, ReadinessCheckStatus::Pass);

        // Missing stepping on Model 142 -> Unknown (must not fall through to Pass).
        let mut kaby_no_step = base.clone();
        kaby_no_step.cpu.value.as_mut().expect("cpu").model_id = Some(142);
        kaby_no_step.cpu.value.as_mut().expect("cpu").stepping = None;
        assert_eq!(evaluate_cpu_supported(&kaby_no_step).status, ReadinessCheckStatus::Unknown);

        // 5. AMD Zen 1 (Family 23 Model 1) fails; Raven Ridge (Model 17) fails; Zen 2/3/4 (Family 25) passes.
        let mut amd = base.clone();
        {
            let c = amd.cpu.value.as_mut().expect("cpu");
            c.name = "AMD Ryzen 7 1700".to_owned();
            c.manufacturer = "AuthenticAMD".to_owned();
            c.family = Some(23);
            c.model_id = Some(1);
        }
        assert_eq!(evaluate_cpu_supported(&amd).status, ReadinessCheckStatus::Fail);

        amd.cpu.value.as_mut().expect("cpu").model_id = Some(17);
        assert_eq!(evaluate_cpu_supported(&amd).status, ReadinessCheckStatus::Fail);

        amd.cpu.value.as_mut().expect("cpu").family = Some(25);
        amd.cpu.value.as_mut().expect("cpu").model_id = Some(33);
        assert_eq!(evaluate_cpu_supported(&amd).status, ReadinessCheckStatus::Pass);

        // 6. Qualcomm ARM64 (no x86 family/model required): API true -> Pass; CP 4030 bits[23:20]>=2 -> Pass;
        //    API false + CP 4030 bits[23:20]==0 -> Fail; API false + CP 4030 absent -> Unknown.
        let mut qcom = base.clone();
        {
            let c = qcom.cpu.value.as_mut().expect("cpu");
            c.name = "Snapdragon X Elite".to_owned();
            c.manufacturer = "Qualcomm Technologies Inc".to_owned();
            c.arch = Arch::Aarch64;
            c.family = None;
            c.model_id = None;
            c.stepping = None;
        }
        qcom.arm_v81_atomics_api = Some(true);
        assert_eq!(evaluate_cpu_supported(&qcom).status, ReadinessCheckStatus::Pass);

        qcom.arm_v81_atomics_api = Some(false);
        qcom.arm_cp_4030 = Some(0x0020_0000);
        assert_eq!(evaluate_cpu_supported(&qcom).status, ReadinessCheckStatus::Pass);

        qcom.arm_cp_4030 = Some(0x0000_0000);
        assert_eq!(evaluate_cpu_supported(&qcom).status, ReadinessCheckStatus::Fail);

        qcom.arm_cp_4030 = None;
        assert_eq!(evaluate_cpu_supported(&qcom).status, ReadinessCheckStatus::Unknown);

        // 7. Unrecognized vendor -> Unknown (unverified, never guessed Pass or Fail).
        let mut other_vendor = base;
        other_vendor.cpu.value.as_mut().expect("cpu").manufacturer = "CustomHypervisorCPU".to_owned();
        assert_eq!(evaluate_cpu_supported(&other_vendor).status, ReadinessCheckStatus::Unknown);
    }

    #[test]
    fn p1_6e_in_11_in_12_esu_activated_expired_absent_unreadable_and_wql_privacy() {
        // 1. WQL privacy (`IN-12`) & determinism (`IN-5`): never selects product keys, `*`, or GracePeriodRemaining.
        let wql = esu_licensing_wql();
        for forbidden in ["PartialProductKey", "ProductKeyID", "DigitalProductId", "GracePeriodRemaining", "SELECT *"] {
            assert!(!wql.contains(forbidden), "ESU WQL must never contain `{forbidden}`: {wql}");
        }
        assert!(wql.contains(ESU_YEAR1_ACTIVATION_ID));
        assert!(wql.contains(ESU_YEAR2_ACTIVATION_ID));
        assert!(wql.contains(ESU_YEAR3_ACTIVATION_ID));

        // 2. Activated (order-independent: Year 1 expired + Year 2 activated -> Activated Year 2 regardless of order).
        let row_y1_expired = RawEsuLicenseRow {
            id: format!("{{{}}}", ESU_YEAR1_ACTIVATION_ID.to_ascii_uppercase()),
            license_status: Some(5), // Notification
            license_status_reason: Some(0xC004_F009),
            product_key_channel: Some("Volume:MAK".to_owned()),
        };
        let row_y2_active = RawEsuLicenseRow {
            id: ESU_YEAR2_ACTIVATION_ID.to_owned(),
            license_status: Some(1), // Licensed
            license_status_reason: Some(0),
            product_key_channel: Some("Volume:MAK".to_owned()),
        };
        let act_a = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Rows(vec![row_y1_expired.clone(), row_y2_active.clone()]),
        );
        let act_b = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Rows(vec![row_y2_active, row_y1_expired.clone()]),
        );
        assert_eq!(act_a, act_b);
        assert!(act_a.applicable);
        assert_eq!(act_a.status, EsuStatus::Activated);
        assert_eq!(act_a.licensed_year, Some(2));
        assert_eq!(act_a.activation_id, Some(Id::parse(ESU_YEAR2_ACTIVATION_ID).expect("uuid")));

        // 3. Expired (Notification / Grace / Unlicensed with installed MAK channel or non-0xC004F014 reason).
        let exp_notif =
            evaluate_esu_readiness(WindowsOsKind::Windows10Client, &EsuQueryOutcome::Rows(vec![row_y1_expired]));
        assert_eq!(exp_notif.status, EsuStatus::Expired);
        assert_eq!(exp_notif.licensed_year, Some(1));
        assert_eq!(exp_notif.activation_id, Some(Id::parse(ESU_YEAR1_ACTIVATION_ID).expect("uuid")));

        let exp_unlicensed_with_key = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Rows(vec![RawEsuLicenseRow {
                id: ESU_YEAR3_ACTIVATION_ID.to_owned(),
                license_status: Some(0),
                license_status_reason: Some(0xC004_F009),
                product_key_channel: Some("Volume:MAK".to_owned()),
            }]),
        );
        assert_eq!(exp_unlicensed_with_key.status, EsuStatus::Expired);
        assert_eq!(exp_unlicensed_with_key.licensed_year, Some(3));

        // 4. Absent: empty rows OR dormant pre-registered SKU templates with `0xC004F014` (`SL_E_PRODUCT_KEY_NOT_FOUND`),
        //    even if `ProductKeyChannel` were pre-populated on the template.
        let absent_empty = evaluate_esu_readiness(WindowsOsKind::Windows10Client, &EsuQueryOutcome::Rows(Vec::new()));
        assert!(absent_empty.applicable);
        assert_eq!(absent_empty.status, EsuStatus::Absent);
        assert_eq!(absent_empty.licensed_year, None);
        assert_eq!(absent_empty.activation_id, None);

        let absent_dormant = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Rows(vec![
                RawEsuLicenseRow {
                    id: ESU_YEAR1_ACTIVATION_ID.to_owned(),
                    license_status: Some(0),
                    license_status_reason: Some(SL_E_PRODUCT_KEY_NOT_FOUND),
                    product_key_channel: Some("Volume:MAK".to_owned()),
                },
                RawEsuLicenseRow {
                    id: ESU_YEAR2_ACTIVATION_ID.to_owned(),
                    license_status: Some(0),
                    license_status_reason: Some(SL_E_DEPENDENT_PROPERTY_NOT_SET),
                    product_key_channel: None,
                },
            ]),
        );
        assert_eq!(absent_dormant.status, EsuStatus::Absent);
        assert_eq!(absent_dormant.licensed_year, None);
        assert_eq!(absent_dormant.activation_id, None);

        // 5. Unreadable: access denied, unavailable, or matched row with missing/out-of-range `LicenseStatus`.
        let denied = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::AccessDenied("SoftwareLicensingProduct: access denied".to_owned()),
        );
        assert!(denied.applicable);
        assert_eq!(denied.status, EsuStatus::Unknown);
        assert!(denied.detail.as_deref().is_some_and(|d| d.contains("access denied")));

        let unavail = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Unavailable("WMI timed out".to_owned()),
        );
        assert_eq!(unavail.status, EsuStatus::Unknown);

        let bad_status = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Rows(vec![RawEsuLicenseRow {
                id: ESU_YEAR1_ACTIVATION_ID.to_owned(),
                license_status: Some(99),
                license_status_reason: None,
                product_key_channel: None,
            }]),
        );
        assert_eq!(bad_status.status, EsuStatus::Unknown);

        // 6. Not applicable on Windows 11, Windows Server, and Windows 10 LTSC editions.
        for kind in [WindowsOsKind::Windows11Client, WindowsOsKind::WindowsServer, WindowsOsKind::Windows10Ltsc] {
            let na = evaluate_esu_readiness(kind, &EsuQueryOutcome::Rows(Vec::new()));
            assert!(!na.applicable);
            assert_eq!(na.status, EsuStatus::NotApplicable);
            assert_eq!(na.licensed_year, None);
            assert_eq!(na.activation_id, None);
        }

        // LTSC EditionID recognition covers N / Eval / IoT variants.
        for ed in [
            "EnterpriseS",
            "EnterpriseSN",
            "EnterpriseSEval",
            "IoTEnterpriseS",
            "IoTEnterpriseSK",
            "IoTEnterpriseSEval",
        ] {
            assert!(is_windows_ltsc_edition(Some(ed), Some("Windows 10 Enterprise")));
        }
        assert!(!is_windows_ltsc_edition(Some("Professional"), Some("Windows 10 Pro")));

        // IN-12: any 5x5 product key accidentally appearing in an error string is redacted.
        let leaked = evaluate_esu_readiness(
            WindowsOsKind::Windows10Client,
            &EsuQueryOutcome::Unavailable("error with ABCDE-12345-FGHIJ-67890-KLMNO".to_owned()),
        );
        assert!(!leaked.detail.as_deref().unwrap_or("").contains("ABCDE-12345"));
    }

    #[test]
    fn p1_6e_in_11_uefi_db_x509_parser_and_separate_secure_boot_facts() {
        // 1. Certificate with Subject CN=Windows UEFI CA 2023 matches (both PrintableString & BMPString).
        let cert_2023 =
            build_synthetic_x509_der("Microsoft Root Certificate Authority 2010", WINDOWS_UEFI_CA_2023_CN, 0x13);
        let cert_2023_bmp =
            build_synthetic_x509_der("Microsoft Root Certificate Authority 2010", WINDOWS_UEFI_CA_2023_CN, 0x1E);
        // 2. Certificate ISSUED BY Windows UEFI CA 2023 with a DIFFERENT Subject CN must NOT false-match!
        let cert_issuer_only =
            build_synthetic_x509_der(WINDOWS_UEFI_CA_2023_CN, "Microsoft Windows Production PCA 2011", 0x13);
        let cert_2011 = build_synthetic_x509_der(
            "Microsoft Root Certificate Authority 2010",
            "Microsoft Windows Production PCA 2011",
            0x13,
        );

        assert_eq!(x509_subject_has_cn(&cert_2023, WINDOWS_UEFI_CA_2023_CN), Ok(true));
        assert_eq!(x509_subject_has_cn(&cert_2023_bmp, WINDOWS_UEFI_CA_2023_CN), Ok(true));
        assert_eq!(x509_subject_has_cn(&cert_issuer_only, WINDOWS_UEFI_CA_2023_CN), Ok(false));
        assert_eq!(x509_subject_has_cn(&cert_2011, WINDOWS_UEFI_CA_2023_CN), Ok(false));

        // 3. Full EFI_SIGNATURE_LIST with non-X509 list + 2011 cert + 2023 cert.
        let sha256_list = build_efi_sig_list([0x26; 16], &[vec![0xAB; 32]]);
        let x509_2011_list = build_efi_sig_list(EFI_CERT_X509_GUID, std::slice::from_ref(&cert_2011));
        let x509_2023_list = build_efi_sig_list(EFI_CERT_X509_GUID, &[cert_2023]);

        let mut db_without_2023 = sha256_list.clone();
        db_without_2023.extend_from_slice(&x509_2011_list);
        assert_eq!(parse_uefi_db_has_windows_ca_2023(&db_without_2023), Ok(false));

        let mut db_with_2023 = db_without_2023.clone();
        db_with_2023.extend_from_slice(&x509_2023_list);
        assert_eq!(parse_uefi_db_has_windows_ca_2023(&db_with_2023), Ok(true));

        // 4. Malformed / truncated / zero-stride EFI_SIGNATURE_LIST fails closed with Err (never `Ok(false)`).
        assert!(parse_uefi_db_has_windows_ca_2023(&db_with_2023[..db_with_2023.len() - 5]).is_err());
        let bad_stride = [
            EFI_CERT_X509_GUID.as_slice(),
            &44u32.to_le_bytes(),
            &0u32.to_le_bytes(),
            &16u32.to_le_bytes(), // SignatureSize == 16 (no room for cert)
            &[0u8; 16],
        ]
        .concat();
        assert_eq!(parse_uefi_db_has_windows_ca_2023(&bad_stride), Err(UefiDbParseError::MalformedSignatureList));

        // 5. Firmware capability and 2023 certificate presence are strictly separate facts:
        let uefi_capable = Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        });
        // Capable UEFI + 2023 certs NOT in db + NotStarted servicing + non-zero error:
        let sb_no_certs = evaluate_secure_boot_2023_readiness(
            &uefi_capable,
            &UefiDbProbeOutcome::Parsed { has_windows_ca_2023: false },
            &SecureBootServicingProbe {
                uefi_ca_2023_status: Some("NotStarted".to_owned()),
                uefi_ca_2023_error: Some(0x8007_0005),
                windows_uefi_ca_2023_capable: Some(0),
                read_error: None,
            },
        );
        assert_eq!(sb_no_certs.firmware_capable, TriState::Yes);
        assert_eq!(sb_no_certs.certificates_present, TriState::No);
        assert_eq!(sb_no_certs.servicing_status, SecureBootServicingStatus::NotStarted);
        assert_eq!(sb_no_certs.error_code, Some(0x8007_0005));

        // Capable UEFI + 2023 certs PRESENT in db + UEFICA2023Error == 0 (must omit error_code):
        let sb_with_certs = evaluate_secure_boot_2023_readiness(
            &uefi_capable,
            &UefiDbProbeOutcome::Parsed { has_windows_ca_2023: true },
            &SecureBootServicingProbe {
                uefi_ca_2023_status: Some("Updated".to_owned()),
                uefi_ca_2023_error: Some(0),
                windows_uefi_ca_2023_capable: Some(2),
                read_error: None,
            },
        );
        assert_eq!(sb_with_certs.firmware_capable, TriState::Yes);
        assert_eq!(sb_with_certs.certificates_present, TriState::Yes);
        assert_eq!(sb_with_certs.servicing_status, SecureBootServicingStatus::Updated);
        assert_eq!(sb_with_certs.error_code, None);

        // Capable UEFI + `db` unreadable + absent servicing key -> `certificates_present = Unknown`,
        // `servicing_status = Unknown` (never guessed as `NotStarted` or `No`).
        let sb_unreadable = evaluate_secure_boot_2023_readiness(
            &uefi_capable,
            &UefiDbProbeOutcome::Unreadable { detail: "SeSystemEnvironmentPrivilege not held".to_owned() },
            &SecureBootServicingProbe::default(),
        );
        assert_eq!(sb_unreadable.firmware_capable, TriState::Yes);
        assert_eq!(sb_unreadable.certificates_present, TriState::Unknown);
        assert_eq!(sb_unreadable.servicing_status, SecureBootServicingStatus::Unknown);

        // Authoritative registry fallback: `UEFICA2023Status=Updated` overrides `WindowsUEFICA2023Capable=0`.
        let sb_fallback_updated = evaluate_secure_boot_2023_readiness(
            &uefi_capable,
            &UefiDbProbeOutcome::Unreadable { detail: "privilege not held".to_owned() },
            &SecureBootServicingProbe {
                uefi_ca_2023_status: Some("Updated".to_owned()),
                uefi_ca_2023_error: None,
                windows_uefi_ca_2023_capable: Some(0),
                read_error: None,
            },
        );
        assert_eq!(sb_fallback_updated.certificates_present, TriState::Yes);

        // Legacy BIOS: `firmware_capable = No`, `certificates_present = NotApplicable`, `servicing_status = NotApplicable`.
        let bios = Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Bios,
            secure_boot_capable: TriState::No,
            secure_boot_enabled: TriState::NotApplicable,
        });
        let sb_bios = evaluate_secure_boot_2023_readiness(
            &bios,
            &UefiDbProbeOutcome::Skipped,
            &SecureBootServicingProbe::default(),
        );
        assert_eq!(sb_bios.firmware_capable, TriState::No);
        assert_eq!(sb_bios.certificates_present, TriState::NotApplicable);
        assert_eq!(sb_bios.servicing_status, SecureBootServicingStatus::NotApplicable);
    }

    #[test]
    fn p1_6e_in_5_in_6_in_7_readiness_canonical_hash_is_deterministic_and_roundtrips() {
        let inputs = passing_win10_inputs();
        let w11 = evaluate_windows_11_readiness(&inputs);
        let esu = evaluate_esu_readiness(WindowsOsKind::Windows10Client, &EsuQueryOutcome::Rows(Vec::new()));
        let sb = evaluate_secure_boot_2023_readiness(
            &inputs.firmware,
            &UefiDbProbeOutcome::Parsed { has_windows_ca_2023: false },
            &SecureBootServicingProbe::default(),
        );

        let inv = ReadinessInventory { windows_11: w11, esu, secure_boot_2023: sb };
        let fin1 = finalize_readiness_section(inv.clone()).expect("first finalize");
        let fin2 = finalize_readiness_section(inv).expect("second finalize");
        assert_eq!(fin1.canonical_bytes, fin2.canonical_bytes);
        assert_eq!(fin1.section_sha256, fin2.section_sha256);
        assert_eq!(fin1.chunk_count, 1);
    }
}
