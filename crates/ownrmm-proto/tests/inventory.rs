//! Tests for `docs/spec/inventory.md` (`IN-1` to `IN-15`), `docs/spec/protocol.md` (`PR-163` to `PR-167`,
//! `PR-149`), and `docs/spec/multi-tenancy.md` (`MT-107`).

#![expect(
    clippy::expect_used,
    reason = "every function in this file is test code; clippy's own exemption reaches only #[test] functions, not their helpers"
)]

use std::collections::BTreeMap;

use ownrmm_proto::api::{
    DeviceInventory, DeviceInventorySection, InventoryHistoryEntry, InventorySectionSnapshot, InventorySnapshot,
    SoftwareSearchHit,
};
use ownrmm_proto::channel::{
    AgentFrame, Capability, ErrorFrame, FrameError, Framed, Hello, ServerFrame, Timezone, Welcome, decode_agent_frame,
    decode_server_frame,
};
use ownrmm_proto::encoding::{Arch, Bytes, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, ActivationStatus, AdapterKind, AdapterStatus, AssemblyOutcome, BiosInfo,
    BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CpuInfo,
    DAILY_SERVICES_FEATURE, DirectoryJoin, DiskMediaType, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind,
    HardwareInventory, INVENTORY_ASSEMBLY_TIMEOUT_MS, INVENTORY_CHUNK_BYTES, INVENTORY_FEATURE, INVENTORY_MAX_CHUNKS,
    INVENTORY_MAX_SECTION_BYTES, InventoryAck, InventoryAckStatus, InventoryChunk, InventoryDailyServices,
    InventoryRejectReason, InventorySection, InventorySectionData, InventoryTimeSource, JoinKind, LastSignedInRecord,
    LastSignedInUser, LicenseChannel, LocalAdmin, MAX_ADAPTERS, MAX_DISKS, MemoryInfo, NetworkAdapter,
    NetworkInventory, ObservationStatus, Observed, OsActivation, OsDetail, OsInventory, PendingReboot,
    PendingRebootReason, PhysicalDisk, PrincipalType, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory,
    SectionAssembler, SecureBoot2023Readiness, SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState,
    ServicesInventory, SessionKind, SessionState, SignedInUser, SmartStatus, SoftwareArch, SoftwareInventory,
    SoftwarePackage, SoftwareScope, SoftwareSource, StoredSectionState, TpmInfo, TriState, UnloadedProfilesSummary,
    VolumeInfo, Windows11Checks, Windows11Readiness, daily_services_negotiated, decode_canonical_section,
    inventory_negotiated, section_hash, split_section,
};
use ownrmm_proto::job::{START_GRANT_FEATURE, start_grant_negotiated};
use ownrmm_proto::limits::{EffectiveLimits, FRAME_BYTES_TO_SERVER, Limits};

const LIMITS: EffectiveLimits = EffectiveLimits::BUILT_IN;

fn id(byte: u8) -> Id {
    Id::from_bytes([byte; 16])
}

fn sample_hardware() -> HardwareInventory {
    HardwareInventory {
        manufacturer: Observed::ok("Lenovo".to_owned()),
        model: Observed::ok("ThinkPad T14 Gen 4".to_owned()),
        serial_number: Observed::ok("PF4ABCDE".to_owned()),
        bios: Observed::ok(BiosInfo {
            vendor: "LENOVO".to_owned(),
            version: "N3XET52W (1.27 )".to_owned(),
            release_date_ms: Some(1_735_689_600_000),
        }),
        cpu: Observed::ok(CpuInfo {
            name: "Intel(R) Core(TM) i7-1365U".to_owned(),
            manufacturer: "GenuineIntel".to_owned(),
            arch: Arch::X86_64,
            physical_cores: 10,
            logical_cores: 12,
            max_clock_mhz: Some(5200),
            family: Some(6),
            model_id: Some(186),
            stepping: Some(3),
        }),
        memory: Observed::ok(MemoryInfo { total_kib: 16_777_216, slots_total: Some(2), slots_used: Some(1) }),
        disks: Observed::ok(vec![
            PhysicalDisk {
                disk_index: 1,
                device_id: r"\\.\PHYSICALDRIVE1".to_owned(),
                model: "Samsung 990 PRO".to_owned(),
                serial_number: Some("S6Z2NX0T123456".to_owned()),
                interface_type: "NVMe".to_owned(),
                media_type: DiskMediaType::Nvme,
                size_kib: 1_000_204_886,
                smart_status: SmartStatus::Healthy,
                smart_detail: None,
                wear_percent: Some(2),
            },
            PhysicalDisk {
                disk_index: 0,
                device_id: r"\\.\PHYSICALDRIVE0".to_owned(),
                model: "WD PC SN740".to_owned(),
                serial_number: Some("WD-12345".to_owned()),
                interface_type: "NVMe".to_owned(),
                media_type: DiskMediaType::Nvme,
                size_kib: 500_107_862,
                smart_status: SmartStatus::Healthy,
                smart_detail: None,
                wear_percent: Some(5),
            },
        ]),
        volumes: Observed::ok(vec![
            VolumeInfo {
                mount: r"D:\".to_owned(),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 500_000_000,
                bitlocker: Observed::not_applicable(Some("removable_drive".to_owned())),
            },
            VolumeInfo {
                mount: r"C:\".to_owned(),
                filesystem: Some("NTFS".to_owned()),
                total_kib: 499_000_000,
                bitlocker: Observed::ok(BitLockerVolume {
                    conversion_status: BitLockerConversionStatus::FullyEncrypted,
                    protection_status: BitLockerProtectionStatus::On,
                    encryption_method: Some("XtsAes256".to_owned()),
                    encryption_percentage: Some(100),
                    lock_status: BitLockerLockStatus::Unlocked,
                }),
            },
        ]),
        tpm: Observed::ok(TpmInfo {
            present: true,
            enabled: TriState::Yes,
            activated: TriState::Yes,
            owned: TriState::Yes,
            spec_version: Some("2.0".to_owned()),
            manufacturer_id: Some("INTC".to_owned()),
            firmware_version: Some("600.18.0.0".to_owned()),
        }),
        firmware: Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        }),
    }
}

fn sample_os() -> OsInventory {
    let mut capabilities = BTreeMap::new();
    for (name, available, value, detail) in [
        ("conpty", true, None, None),
        ("ps_version", true, Some("5.1.19041.4894"), None),
        ("defender_modern", true, Some("4.18.24080.9"), None),
        ("security_center2", true, None, None),
        ("wua_com", true, None, None),
        ("bitlocker", true, None, None),
        ("tpm", true, Some("2.0"), None),
    ] {
        capabilities.insert(
            name.to_owned(),
            Capability { available, value: value.map(str::to_owned), detail: detail.map(str::to_owned) },
        );
    }
    OsInventory {
        hostname: "CLINIC-WS-01".to_owned(),
        os: OsDetail {
            family: OsFamily::Windows,
            name: "Microsoft Windows 10 Pro".to_owned(),
            version: "10.0.19045".to_owned(),
            display_version: Some("22H2".to_owned()),
            build: "19045".to_owned(),
            ubr: Some(5011),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::ok(OsActivation {
            status: ActivationStatus::Licensed,
            license_channel: LicenseChannel::Oem,
            description: Some("Windows(R) Operating System, OEM_DM channel".to_owned()),
        }),
        join: Observed::ok(DirectoryJoin {
            kind: JoinKind::HybridEntraId,
            domain_name: Some("clinic.local".to_owned()),
            entra_tenant_id: Some(id(0xaa)),
            workgroup_name: None,
        }),
        boot_time_ms: Observed::ok(1_797_100_000_000),
        pending_reboot: Observed::ok(PendingReboot {
            required: true,
            // Deliberately unsorted with duplicate to test canonicalize().
            reasons: vec![
                PendingRebootReason::WindowsUpdate,
                PendingRebootReason::Cbs,
                PendingRebootReason::WindowsUpdate,
            ],
        }),
        timezone: Timezone { iana: Some("America/Chicago".to_owned()), utc_offset_s: -21_600 },
        capabilities,
    }
}

fn sample_network() -> NetworkInventory {
    NetworkInventory {
        adapters: Observed::ok(vec![
            NetworkAdapter {
                name: "Wi-Fi".to_owned(),
                description: Some("Intel(R) Wi-Fi 6E AX211".to_owned()),
                mac_address: Some("aa:bb:cc:dd:ee:02".to_owned()),
                kind: AdapterKind::Wifi,
                status: AdapterStatus::Disconnected,
                dhcp_enabled: Some(true),
                ipv4_addresses: Vec::new(),
                ipv6_addresses: Vec::new(),
                gateways: Vec::new(),
                dns_servers: Vec::new(),
                metered: Some(false),
            },
            NetworkAdapter {
                name: "Ethernet".to_owned(),
                description: Some("Intel(R) I219-LM".to_owned()),
                mac_address: Some("aa:bb:cc:dd:ee:01".to_owned()),
                kind: AdapterKind::Ethernet,
                status: AdapterStatus::Up,
                dhcp_enabled: Some(true),
                ipv4_addresses: vec!["10.0.1.25/24".to_owned(), "10.0.1.25/24".to_owned()],
                ipv6_addresses: vec!["fe80::1/64".to_owned()],
                gateways: vec!["10.0.1.1".to_owned()],
                dns_servers: vec!["10.0.1.53".to_owned(), "10.0.1.52".to_owned()],
                metered: Some(false),
            },
        ]),
    }
}

fn sample_software(extra_count: usize) -> SoftwareInventory {
    let mut packages = vec![
        SoftwarePackage {
            name: "Visual Studio Code (User)".to_owned(),
            version: "1.96.2".to_owned(),
            publisher: Some("Microsoft Corporation".to_owned()),
            install_date_ms: Some(1_733_011_200_000),
            scope: SoftwareScope::User,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::RegistryUninstall,
            account_name: Some("CLINIC\\nurse1".to_owned()),
            account_sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
        },
        SoftwarePackage {
            name: "7-Zip".to_owned(),
            version: "24.09".to_owned(),
            publisher: Some("Igor Pavlov".to_owned()),
            install_date_ms: Some(1_732_924_800_000),
            scope: SoftwareScope::Machine,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::Msi,
            account_name: None,
            account_sid: None,
        },
    ];
    for i in 0..extra_count {
        packages.push(SoftwarePackage {
            name: format!("Synthetic Package {i:04}"),
            version: format!("1.{}.{}", i / 10, i % 10),
            publisher: Some("Example Vendor Corporation Ltd.".to_owned()),
            install_date_ms: Some(1_732_924_800_000),
            scope: SoftwareScope::Machine,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::Msi,
            account_name: None,
            account_sid: None,
        });
    }
    SoftwareInventory {
        packages: Observed::partial(packages, Some("one unloaded user hive locked by another process".to_owned())),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Partial,
            scanned_count: 3,
            failed_count: 1,
            detail: Some("NTUSER.DAT sharing violation for 1 profile".to_owned()),
        },
    }
}

fn sample_services() -> ServicesInventory {
    ServicesInventory {
        services: Observed::ok(vec![
            ServiceInfo {
                name: "wuauserv".to_owned(),
                display_name: "Windows Update".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Manual,
                account: Some("LocalSystem".to_owned()),
                executable_path: Some(r"C:\Windows\system32\svchost.exe".to_owned()),
            },
            ServiceInfo {
                name: "WinDefend".to_owned(),
                display_name: "Microsoft Defender Antivirus Service".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: Some("LocalSystem".to_owned()),
                executable_path: Some(r"C:\ProgramData\Microsoft\Windows Defender\Platform\MsMpEng.exe".to_owned()),
            },
        ]),
    }
}

fn sample_accounts() -> AccountsInventory {
    AccountsInventory {
        local_administrators: Observed::ok(vec![
            LocalAdmin {
                name: "CLINIC\\Domain Admins".to_owned(),
                sid: Some("S-1-5-21-100-200-300-512".to_owned()),
                principal_type: PrincipalType::Group,
                enabled: None,
                source: AccountSource::ActiveDirectory,
            },
            LocalAdmin {
                name: "Administrator".to_owned(),
                sid: Some("S-1-5-21-100-200-300-500".to_owned()),
                principal_type: PrincipalType::LocalUser,
                enabled: Some(false),
                source: AccountSource::LocalSam,
            },
        ]),
        signed_in_users: Observed::ok(vec![SignedInUser {
            username: "nurse1".to_owned(),
            domain: Some("CLINIC".to_owned()),
            sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
            session_kind: SessionKind::Console,
            session_state: SessionState::Active,
            logon_time_ms: Some(1_797_150_000_000),
        }]),
        last_signed_in_user: Observed::ok(LastSignedInRecord {
            user: Some(LastSignedInUser {
                username: "nurse1".to_owned(),
                domain: Some("CLINIC".to_owned()),
                sid: Some("S-1-5-21-100-200-300-1001".to_owned()),
                last_logon_ms: Some(1_797_150_000_000),
            }),
        }),
    }
}

fn check(status: ReadinessCheckStatus, observed: Option<&str>) -> ReadinessCheck {
    ReadinessCheck { status, observed: observed.map(str::to_owned), detail: None }
}

fn sample_readiness() -> ReadinessInventory {
    let checks = Windows11Checks {
        tpm_2_0: check(ReadinessCheckStatus::Pass, Some("TPM 2.0")),
        uefi_secure_boot: check(ReadinessCheckStatus::Pass, Some("UEFI, Secure Boot capable")),
        cpu_supported: check(ReadinessCheckStatus::Fail, Some("Intel Core i5-7500")),
        memory_4gib: check(ReadinessCheckStatus::Pass, Some("16384 MiB")),
        storage_64gb: check(ReadinessCheckStatus::Pass, Some("512 GB")),
    };
    ReadinessInventory {
        windows_11: Windows11Readiness { applicable: true, eligible: checks.derive_eligible(), checks, detail: None },
        esu: EsuReadiness {
            applicable: true,
            status: EsuStatus::Activated,
            licensed_year: Some(2),
            activation_id: Some(Id::parse("1043add5-23b1-4afb-9a0f-64343c8f3f8d").expect("valid UUID")),
            detail: None,
        },
        secure_boot_2023: SecureBoot2023Readiness {
            firmware_capable: TriState::Yes,
            certificates_present: TriState::No,
            servicing_status: SecureBootServicingStatus::NotStarted,
            error_code: None,
            detail: Some("Windows UEFI CA 2023 absent from db".to_owned()),
        },
    }
}

fn all_sample_sections() -> [InventorySectionData; 7] {
    [
        InventorySectionData::Hardware(Box::new(sample_hardware())),
        InventorySectionData::Os(Box::new(sample_os())),
        InventorySectionData::Network(Box::new(sample_network())),
        InventorySectionData::Software(Box::new(sample_software(0))),
        InventorySectionData::Services(Box::new(sample_services())),
        InventorySectionData::Accounts(Box::new(sample_accounts())),
        InventorySectionData::Readiness(Box::new(sample_readiness())),
    ]
}

#[test]
fn in_1_and_in_5_to_in_7_all_seven_sections_canonicalise_hash_and_round_trip() {
    let mut hashes = Vec::new();
    for (index, mut section) in all_sample_sections().into_iter().enumerate() {
        assert_eq!(section.section(), InventorySection::ALL[index]);
        assert_eq!(InventorySection::parse(section.section().as_str()), Some(section.section()));

        // Canonicalise sorts every list deterministically.
        section.canonicalize();
        let bytes = section.canonical_bytes().expect("canonical encodes");
        let digest = section.canonical_hash().expect("hashes");
        assert_eq!(digest, section_hash(section.section(), &bytes));

        // Canonical decode accepts exact canonical bytes and returns the equal section.
        let decoded = decode_canonical_section(section.section(), &bytes).expect("decodes canonical");
        assert_eq!(decoded, section);

        // Extra whitespace or trailing space breaks canonical equality (IN-7).
        let mut padded = bytes.clone();
        padded.push(b' ');
        assert!(decode_canonical_section(section.section(), &padded).is_err());

        // Decoding under any other section name fails.
        for other in InventorySection::ALL {
            if other != section.section() {
                assert!(decode_canonical_section(other, &bytes).is_err());
            }
        }
        hashes.push((section.section(), digest));
    }

    // Domain separation (IN-6): identical bytes hashed under two different sections produce different hashes.
    assert_ne!(section_hash(InventorySection::Hardware, b"{}"), section_hash(InventorySection::Os, b"{}"));
    assert_eq!(InventorySection::parse("disks"), None);
    assert_eq!(hashes.len(), 7);

    // Unsorted list in assembled bytes is refused by decode_canonical_section (IN-7).
    let unsorted_services = ServicesInventory {
        services: Observed::ok(vec![
            ServiceInfo {
                name: "z_svc".to_owned(),
                display_name: "Z".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: None,
                executable_path: None,
            },
            ServiceInfo {
                name: "a_svc".to_owned(),
                display_name: "A".to_owned(),
                state: ServiceState::Stopped,
                start_type: ServiceStartType::Manual,
                account: None,
                executable_path: None,
            },
        ]),
    };
    let raw_unsorted = serde_json::to_vec(&unsorted_services).expect("serializes raw JSON");
    let parsed_unsorted = ownrmm_proto::json::parse(&raw_unsorted, INVENTORY_MAX_SECTION_BYTES).expect("parses JSON");
    let unsorted_bytes = ownrmm_proto::json::to_canonical(&parsed_unsorted);
    assert!(decode_canonical_section(InventorySection::Services, &unsorted_bytes).is_err());

    // Canonical bytes of an uncanonicalised section automatically canonicalise a copy (IN-5).
    let canonical_from_unsorted = InventorySectionData::Services(Box::new(unsorted_services))
        .canonical_bytes()
        .expect("canonical_bytes canonicalises a copy");
    assert!(decode_canonical_section(InventorySection::Services, &canonical_from_unsorted).is_ok());

    // Unknown JSON fields and explicit `null` on omitted optional fields are refused by decode_canonical_section (IN-7).
    assert!(
        decode_canonical_section(InventorySection::Network, br#"{"adapters":{"status":"unavailable"},"extra":1}"#)
            .is_err()
    );
    assert!(
        decode_canonical_section(InventorySection::Network, br#"{"adapters":{"detail":null,"status":"unavailable"}}"#)
            .is_err()
    );
}

#[test]
fn in_3_and_in_4_observation_capability_and_unknown_states() {
    // Valid states: ok, partial, not_applicable, access_denied, unavailable.
    assert!(Observed::ok("v".to_owned()).validate_with(|_| Ok(())).is_ok());
    assert!(Observed::partial("v".to_owned(), Some("1 failed".to_owned())).validate_with(|_| Ok(())).is_ok());
    assert!(Observed::<String>::not_applicable(Some("no_tpm".to_owned())).validate_with(|_| Ok(())).is_ok());
    assert!(Observed::<String>::access_denied(Some("wmi_denied".to_owned())).validate_with(|_| Ok(())).is_ok());
    assert!(Observed::<String>::unavailable(Some("timeout".to_owned())).validate_with(|_| Ok(())).is_ok());

    // Invalid couplings refused (IN-3).
    for bad in [
        Observed::<String> { status: ObservationStatus::Ok, value: None, detail: None },
        Observed::<String> { status: ObservationStatus::Partial, value: None, detail: None },
        Observed { status: ObservationStatus::NotApplicable, value: Some("x".to_owned()), detail: None },
        Observed { status: ObservationStatus::AccessDenied, value: Some("x".to_owned()), detail: None },
        Observed { status: ObservationStatus::Unavailable, value: Some("x".to_owned()), detail: None },
        Observed::<String> { status: ObservationStatus::Unavailable, value: None, detail: Some("a".repeat(257)) },
        Observed::<String> { status: ObservationStatus::Unavailable, value: None, detail: Some("bad\0".to_owned()) },
    ] {
        assert!(bad.validate_with(|_| Ok(())).is_err(), "{bad:?}");
    }

    // LastSignedInRecord distinguishes "cleanly observed no user ever signed in" from access_denied.
    let no_user = AccountsInventory {
        local_administrators: Observed::access_denied(Some("sam_denied".to_owned())),
        signed_in_users: Observed::ok(Vec::new()),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    };
    let mut data = InventorySectionData::Accounts(Box::new(no_user));
    data.canonicalize();
    let bytes = data.canonical_bytes().expect("encodes");
    let back = decode_canonical_section(InventorySection::Accounts, &bytes).expect("round-trips");
    assert_eq!(back, data);
    assert!(
        std::str::from_utf8(&bytes)
            .expect("utf8")
            .contains(r#""last_signed_in_user":{"status":"ok","value":{"user":null}}"#)
    );
}

#[test]
fn in_11_readiness_invariants_windows11_esu_and_secure_boot_2023() {
    // Windows 11: all pass -> yes; any fail -> no; unknown without fail -> unknown; non-Win10 -> not_applicable.
    let all_pass = Windows11Checks {
        tpm_2_0: check(ReadinessCheckStatus::Pass, None),
        uefi_secure_boot: check(ReadinessCheckStatus::Pass, None),
        cpu_supported: check(ReadinessCheckStatus::Pass, None),
        memory_4gib: check(ReadinessCheckStatus::Pass, None),
        storage_64gb: check(ReadinessCheckStatus::Pass, None),
    };
    assert_eq!(all_pass.derive_eligible(), TriState::Yes);

    let mut with_unknown = all_pass.clone();
    with_unknown.cpu_supported.status = ReadinessCheckStatus::Unknown;
    assert_eq!(with_unknown.derive_eligible(), TriState::Unknown);

    let mut unknown_and_fail = with_unknown.clone();
    unknown_and_fail.tpm_2_0.status = ReadinessCheckStatus::Fail;
    assert_eq!(unknown_and_fail.derive_eligible(), TriState::No);

    // Windows 11 machine / Windows Server: both windows_11 and esu are not_applicable, while secure_boot_2023
    // is still reported (P1.6e).
    let na_checks = Windows11Checks {
        tpm_2_0: check(ReadinessCheckStatus::NotApplicable, None),
        uefi_secure_boot: check(ReadinessCheckStatus::NotApplicable, None),
        cpu_supported: check(ReadinessCheckStatus::NotApplicable, None),
        memory_4gib: check(ReadinessCheckStatus::NotApplicable, None),
        storage_64gb: check(ReadinessCheckStatus::NotApplicable, None),
    };
    let win11_machine = ReadinessInventory {
        windows_11: Windows11Readiness {
            applicable: false,
            eligible: TriState::NotApplicable,
            checks: na_checks,
            detail: Some("already_windows_11".to_owned()),
        },
        esu: EsuReadiness {
            applicable: false,
            status: EsuStatus::NotApplicable,
            licensed_year: None,
            activation_id: None,
            detail: Some("already_windows_11".to_owned()),
        },
        secure_boot_2023: SecureBoot2023Readiness {
            firmware_capable: TriState::Yes,
            certificates_present: TriState::Yes,
            servicing_status: SecureBootServicingStatus::Updated,
            error_code: None,
            detail: None,
        },
    };
    assert!(win11_machine.validate().is_ok());

    // ESU states required by P1.6e: activated, expired, absent, unknown, not_applicable.
    for (applicable, status, year, valid) in [
        (true, EsuStatus::Activated, Some(1), true),
        (true, EsuStatus::Activated, Some(3), true),
        (true, EsuStatus::Activated, Some(0), false),
        (true, EsuStatus::Activated, Some(4), false),
        (true, EsuStatus::Activated, None, false),
        (true, EsuStatus::Expired, Some(1), true),
        (true, EsuStatus::Expired, None, false),
        (true, EsuStatus::Absent, None, true),
        (true, EsuStatus::Absent, Some(1), false),
        (true, EsuStatus::Unknown, None, true),
        (true, EsuStatus::Unknown, Some(2), false),
        (false, EsuStatus::NotApplicable, None, true),
        (true, EsuStatus::NotApplicable, None, false),
        (false, EsuStatus::Absent, None, false),
    ] {
        let mut r = sample_readiness();
        r.esu = EsuReadiness { applicable, status, licensed_year: year, activation_id: None, detail: None };
        assert_eq!(r.validate().is_ok(), valid, "({applicable}, {status:?}, {year:?})");
    }

    // Separate facts for 2023 Secure Boot certificates: capable=Yes + present=No/Unknown/Yes all valid;
    // capable=No + present=Yes is contradictory and refused.
    for (capable, present, valid) in [
        (TriState::Yes, TriState::Yes, true),
        (TriState::Yes, TriState::No, true),
        (TriState::Yes, TriState::Unknown, true),
        (TriState::No, TriState::NotApplicable, true),
        (TriState::No, TriState::No, true),
        (TriState::No, TriState::Yes, false),
        (TriState::NotApplicable, TriState::Yes, false),
    ] {
        let mut r = sample_readiness();
        r.secure_boot_2023.firmware_capable = capable;
        r.secure_boot_2023.certificates_present = present;
        assert_eq!(r.validate().is_ok(), valid, "({capable:?}, {present:?})");
    }

    // Mismatched Windows 11 eligible derivation refused.
    let mut bad_w11 = sample_readiness();
    bad_w11.windows_11.eligible = TriState::Yes; // cpu_supported is Fail!
    assert!(bad_w11.validate().is_err());

    // Secure Boot 2023 error_code == Some(0) is refused (IN-11: omit on success).
    let mut zero_err = sample_readiness();
    zero_err.secure_boot_2023.error_code = Some(0);
    assert!(zero_err.validate().is_err());
    zero_err.secure_boot_2023.error_code = Some(1);
    assert!(zero_err.validate().is_ok());
}

#[test]
fn in_8_and_pr_163_to_pr_164_chunking_bounds_and_frame_validation() {
    // Large software section (> 100 KiB canonical JSON) splits into multiple 32 KiB chunks that all fit
    // comfortably inside FRAME_BYTES_TO_SERVER (256 KiB).
    let large_sw = InventorySectionData::Software(Box::new(sample_software(600)));
    let chunks =
        split_section(&large_sw, 1, 1_797_200_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits large software section");
    assert!(chunks.len() >= 3 && chunks.len() <= usize::from(INVENTORY_MAX_CHUNKS), "chunks={}", chunks.len());
    for (idx, chunk) in chunks.iter().enumerate() {
        assert_eq!(usize::from(chunk.chunk_index), idx);
        let framed = Framed { seq: (idx as u64) + 1, re: None, frame: AgentFrame::InventoryChunk(chunk.clone()) };
        let wire = framed.encode(&LIMITS).expect("chunk frame encodes");
        assert!(wire.len() <= FRAME_BYTES_TO_SERVER);
        assert!(wire.len() < 64 * 1024, "32 KiB raw chunk frame stays compact: {} bytes", wire.len());
        assert_eq!(decode_agent_frame(&wire, &LIMITS), Ok(framed));
        // Wrong direction: server never sends inventory.chunk.
        assert_eq!(decode_server_frame(&wire, &LIMITS), Err(FrameError::UnknownType { seq: (idx as u64) + 1 }));
    }

    // Invalid splitter arguments refused.
    assert!(split_section(&large_sw, 0, 1, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES).is_err());
    assert!(split_section(&large_sw, 1, 1, InventoryTimeSource::ServerEstimate, 0).is_err());
    assert!(split_section(&large_sw, 1, 1, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES + 1).is_err());

    // Invalid chunk frames refused on decode.
    let valid_chunk = &chunks[0];
    let bad_chunks = [
        InventoryChunk { generation: 0, ..valid_chunk.clone() },
        InventoryChunk { total_bytes: 0, ..valid_chunk.clone() },
        InventoryChunk { total_bytes: (INVENTORY_MAX_SECTION_BYTES as u32) + 1, ..valid_chunk.clone() },
        InventoryChunk { chunk_count: 0, ..valid_chunk.clone() },
        InventoryChunk { chunk_count: INVENTORY_MAX_CHUNKS + 1, ..valid_chunk.clone() },
        InventoryChunk { chunk_index: valid_chunk.chunk_count, ..valid_chunk.clone() },
        InventoryChunk { data: Bytes(Vec::new()), ..valid_chunk.clone() },
        InventoryChunk { data: Bytes(vec![b'x'; INVENTORY_CHUNK_BYTES + 1]), ..valid_chunk.clone() },
        InventoryChunk {
            chunk_count: 1,
            chunk_index: 0,
            total_bytes: 10,
            data: Bytes(vec![b'x'; 9]),
            ..valid_chunk.clone()
        },
        // Multi-chunk chunk leaving zero bytes for remaining chunk(s) (IN-8: data.len() <= total - (count - 1)).
        InventoryChunk {
            chunk_count: 2,
            chunk_index: 0,
            total_bytes: 10,
            data: Bytes(vec![b'x'; 10]),
            ..valid_chunk.clone()
        },
    ];
    for bad in bad_chunks {
        assert!(Framed { seq: 1, re: None, frame: AgentFrame::InventoryChunk(bad) }.encode(&LIMITS).is_err());
    }

    // InventoryAck requires `re`, refuses wrong direction, and enforces PR-164 status invariants.
    let valid_ack = InventoryAck {
        section: InventorySection::Software,
        generation: 1,
        section_sha256: valid_chunk.section_sha256,
        status: InventoryAckStatus::ChunkReceived,
        missing_chunks: vec![1, 2],
        accepted_generation: None,
        accepted_sha256: None,
        reason: None,
    };
    let framed_ack = Framed { seq: 1, re: Some(1), frame: ServerFrame::InventoryAck(valid_ack.clone()) };
    let ack_wire = framed_ack.encode(&LIMITS).expect("ack encodes");
    assert_eq!(decode_server_frame(&ack_wire, &LIMITS), Ok(framed_ack));
    assert_eq!(decode_agent_frame(&ack_wire, &LIMITS), Err(FrameError::UnknownType { seq: 1 }));
    // Missing `re` on InventoryAck is refused.
    assert!(Framed { seq: 1, re: None, frame: ServerFrame::InventoryAck(valid_ack.clone()) }.encode(&LIMITS).is_err());

    // Invalid InventoryAck combinations refused.
    let bad_acks = [
        // chunk_received with empty missing_chunks
        InventoryAck { missing_chunks: Vec::new(), ..valid_ack.clone() },
        // chunk_received with unsorted missing_chunks
        InventoryAck { missing_chunks: vec![2, 1], ..valid_ack.clone() },
        // chunk_received with duplicate missing_chunks
        InventoryAck { missing_chunks: vec![1, 1], ..valid_ack.clone() },
        // chunk_received with out-of-range chunk index
        InventoryAck { missing_chunks: vec![INVENTORY_MAX_CHUNKS], ..valid_ack.clone() },
        // accepted without accepted_generation
        InventoryAck {
            status: InventoryAckStatus::Accepted,
            missing_chunks: Vec::new(),
            accepted_generation: None,
            ..valid_ack.clone()
        },
        // accepted with accepted_generation != generation (PR-164)
        InventoryAck {
            status: InventoryAckStatus::Accepted,
            missing_chunks: Vec::new(),
            accepted_generation: Some(2),
            ..valid_ack.clone()
        },
        // unchanged with accepted_generation != generation (PR-164)
        InventoryAck {
            status: InventoryAckStatus::Unchanged,
            missing_chunks: Vec::new(),
            accepted_generation: Some(2),
            ..valid_ack.clone()
        },
        // rejected without reason
        InventoryAck {
            status: InventoryAckStatus::Rejected,
            missing_chunks: Vec::new(),
            reason: None,
            ..valid_ack.clone()
        },
        // stale with accepted_generation but missing accepted_sha256
        InventoryAck {
            status: InventoryAckStatus::Stale,
            missing_chunks: Vec::new(),
            accepted_generation: Some(2),
            accepted_sha256: None,
            ..valid_ack
        },
    ];
    for bad in bad_acks {
        assert!(Framed { seq: 1, re: Some(1), frame: ServerFrame::InventoryAck(bad) }.encode(&LIMITS).is_err());
    }
}

#[test]
fn in_9_and_pr_165_replay_missing_out_of_order_duplicate_and_stale_changes() {
    let mut sw_v1 = InventorySectionData::Software(Box::new(sample_software(600)));
    sw_v1.canonicalize();
    let chunks_v1 =
        split_section(&sw_v1, 1, 1_797_200_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits v1");
    assert!(chunks_v1.len() >= 4, "need at least 4 chunks to exercise missing + out-of-order: got {}", chunks_v1.len());
    let h1 = chunks_v1[0].section_sha256;

    let mut assembler = SectionAssembler::new();

    // 1. Out-of-order delivery with a dropped chunk (chunk 1 dropped initially) and an idempotent duplicate.
    // Feed last chunk first, then 2..last-1, then 0, duplicate 0, then finally retransmit missing chunk 1.
    let last = chunks_v1.len() - 1;
    let out = assembler.accept_chunk(chunks_v1[last].clone(), None, 10_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let AssemblyOutcome::Ack(ack) = out else { panic!("expected chunk_received") };
    assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
    assert!(ack.missing_chunks.contains(&0) && ack.missing_chunks.contains(&1));
    assert!(!ack.missing_chunks.contains(&(last as u16)));

    for chunk in &chunks_v1[2..last] {
        let out = assembler.accept_chunk(chunk.clone(), None, 10_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
        let AssemblyOutcome::Ack(ack) = out else { panic!("expected chunk_received") };
        assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
    }

    // Feed chunk 0: only chunk 1 remains missing!
    let out = assembler.accept_chunk(chunks_v1[0].clone(), None, 10_200, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let AssemblyOutcome::Ack(ack) = out else { panic!("expected chunk_received") };
    assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
    assert_eq!(ack.missing_chunks, vec![1]);

    // Retransmitting duplicate chunk 0 with identical bytes is idempotent (even if allow_new_assembly is false).
    let out = assembler.accept_chunk(chunks_v1[0].clone(), None, 10_250, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    let AssemblyOutcome::Ack(ack) = out else { panic!("expected idempotent chunk_received") };
    assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
    assert_eq!(ack.missing_chunks, vec![1]);

    // While multi-chunk software assembly is active, a second multi-chunk section gets AssemblyBusy...
    let mut svc_big = sample_services();
    for i in 0..350 {
        svc_big.services.value.as_mut().expect("services").push(ServiceInfo {
            name: format!("synthetic_svc_{i:04}"),
            display_name: format!("Synthetic Service Number {i:04} With Padding Text"),
            state: ServiceState::Running,
            start_type: ServiceStartType::Manual,
            account: Some("LocalSystem".to_owned()),
            executable_path: Some(r"C:\Program Files\Example\service_host.exe".to_owned()),
        });
    }
    let svc_chunks = split_section(
        &InventorySectionData::Services(Box::new(svc_big)),
        1,
        1_797_200_000_000,
        InventoryTimeSource::ServerEstimate,
        INVENTORY_CHUNK_BYTES,
    )
    .expect("splits services");
    assert!(svc_chunks.len() >= 2);
    let busy = assembler.accept_chunk(svc_chunks[0].clone(), None, 10_300, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        busy,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::AssemblyBusy),
            ..
        })
    ));
    assert!(assembler.has_in_flight(), "busy rejection kept active software assembly intact");

    // ...meanwhile a single-chunk section (`readiness`) completes immediately without disturbing the buffer,
    // even when global allow_new_assembly is false!
    let readiness_chunks = split_section(
        &InventorySectionData::Readiness(Box::new(sample_readiness())),
        1,
        1_797_200_000_000,
        InventoryTimeSource::ServerEstimate,
        INVENTORY_CHUNK_BYTES,
    )
    .expect("splits readiness");
    assert_eq!(readiness_chunks.len(), 1);
    let ready_done =
        assembler.accept_chunk(readiness_chunks[0].clone(), None, 10_350, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    assert!(matches!(ready_done, AssemblyOutcome::Complete(_)));
    assert!(assembler.has_in_flight(), "single-chunk section did not disturb active multi-chunk buffer");

    // Now retransmit dropped chunk 1 (even with allow_new_assembly = false): completes!
    let done = assembler.accept_chunk(chunks_v1[1].clone(), None, 10_400, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    let AssemblyOutcome::Complete(completed) = done else { panic!("expected complete") };
    assert!(!assembler.has_in_flight());
    assert_eq!(completed.section, InventorySection::Software);
    assert_eq!(completed.generation, 1);
    assert_eq!(completed.section_sha256, h1);
    assert!(!completed.hash_unchanged);
    assert_eq!(completed.ack.status, InventoryAckStatus::Accepted);
    assert_eq!(completed.ack.accepted_generation, Some(1));
    assert_eq!(completed.data, sw_v1);
    // CompletedSection custom Debug omits raw bytes and personal data (IN-13).
    let completed_dbg = format!("{completed:?}");
    assert!(!completed_dbg.contains("nurse1"), "CompletedSection Debug must not dump PII: {completed_dbg}");
    assert!(completed_dbg.contains("canonical_bytes_len"), "{completed_dbg}");

    let stored_v1 = StoredSectionState { generation: 1, section_sha256: h1 };

    // 2. Exact duplicate / daily full refresh (gen 1 / H1): short-circuits as Unchanged without buffering
    // even when allow_new_assembly is false.
    let dup =
        assembler.accept_chunk(chunks_v1[0].clone(), Some(stored_v1), 20_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    assert!(matches!(
        dup,
        AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::Unchanged, accepted_generation: Some(1), .. })
    ));
    assert!(!assembler.has_in_flight());

    // 3. Offline double-change A -> B -> A (P1.6f): server holds gen 1 / H1, agent sends gen 3 / H1.
    // Completes with hash_unchanged = true, ack = Unchanged (accepted_generation = 3), no duplicate history.
    let chunks_v3_same =
        split_section(&sw_v1, 3, 1_797_205_000_000, InventoryTimeSource::DeviceWallClock, INVENTORY_CHUNK_BYTES)
            .expect("splits gen 3");
    let mut final_out = None;
    for chunk in chunks_v3_same {
        final_out = Some(assembler.accept_chunk(chunk, Some(stored_v1), 21_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true));
    }
    let Some(AssemblyOutcome::Complete(same_done)) = final_out else { panic!("expected complete") };
    assert!(same_done.hash_unchanged);
    assert_eq!(same_done.generation, 3);
    assert_eq!(same_done.ack.status, InventoryAckStatus::Unchanged);
    assert_eq!(same_done.ack.accepted_generation, Some(3));
    assert_eq!(same_done.time_source, InventoryTimeSource::DeviceWallClock);

    let stored_v3 = StoredSectionState { generation: 3, section_sha256: h1 };

    // 4. Older generation replay (gen 2 arriving after gen 3 committed) -> Stale with server's stored state,
    // even when allow_new_assembly is false.
    let sw_v2 = InventorySectionData::Software(Box::new(sample_software(10)));
    let chunks_v2 =
        split_section(&sw_v2, 2, 1_797_202_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits gen 2");
    let stale =
        assembler.accept_chunk(chunks_v2[0].clone(), Some(stored_v3), 22_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    let AssemblyOutcome::Ack(stale_ack) = stale else { panic!("expected stale") };
    assert_eq!(stale_ack.status, InventoryAckStatus::Stale);
    assert_eq!(stale_ack.accepted_generation, Some(3));
    assert_eq!(stale_ack.accepted_sha256, Some(h1));

    // 5. Same generation (gen 3) with a DIFFERENT hash -> Stale (monotonicity conflict).
    let conflict =
        split_section(&sw_v2, 3, 1_797_206_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits conflicting gen 3");
    let conflict_out =
        assembler.accept_chunk(conflict[0].clone(), Some(stored_v3), 23_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    assert!(matches!(
        conflict_out,
        AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::Stale, accepted_generation: Some(3), .. })
    ));

    // 6. Cache-reset recovery: agent loses cache, sends gen 1 with new content, learns accepted_generation = 3,
    // bumps to gen 4 and succeeds.
    let cache_reset_chunks =
        split_section(&sw_v2, 1, 1_797_207_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits gen 1");
    let reset_reply = assembler.accept_chunk(
        cache_reset_chunks[0].clone(),
        Some(stored_v3),
        24_000,
        INVENTORY_ASSEMBLY_TIMEOUT_MS,
        true,
    );
    let AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::Stale, accepted_generation: Some(3), .. }) =
        reset_reply
    else {
        panic!("expected stale telling agent stored gen is 3");
    };
    let bumped =
        split_section(&sw_v2, 4, 1_797_207_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits gen 4");
    let accepted =
        assembler.accept_chunk(bumped[0].clone(), Some(stored_v3), 24_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        accepted,
        AssemblyOutcome::Complete(done) if !done.hash_unchanged && done.generation == 4 && done.ack.status == InventoryAckStatus::Accepted
    ));
}

#[test]
fn in_9_and_pr_165_inconsistent_corrupt_expired_and_superseded_assemblies() {
    let sw = InventorySectionData::Software(Box::new(sample_software(600)));
    let chunks = split_section(&sw, 1, 1_797_200_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
        .expect("splits");
    assert!(chunks.len() >= 3);

    let mut assembler = SectionAssembler::new();

    // Conflicting duplicate chunk bytes -> InconsistentChunk and buffer cleared.
    let _ = assembler.accept_chunk(chunks[0].clone(), None, 1_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let mut bad_dup = chunks[0].clone();
    bad_dup.data.0[0] ^= 0xff;
    let out = assembler.accept_chunk(bad_dup, None, 1_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::InconsistentChunk),
            ..
        })
    ));
    assert!(!assembler.has_in_flight());

    // Conflicting metadata on second chunk -> InconsistentChunk and buffer cleared.
    let _ = assembler.accept_chunk(chunks[0].clone(), None, 2_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let mut bad_meta = chunks[1].clone();
    bad_meta.collected_at_ms += 1;
    let out = assembler.accept_chunk(bad_meta, None, 2_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::InconsistentChunk),
            ..
        })
    ));
    assert!(!assembler.has_in_flight());

    // Corrupted bytes with mismatched section_sha256 -> HashMismatch.
    for chunk in &chunks[..chunks.len() - 1] {
        let _ = assembler.accept_chunk(chunk.clone(), None, 3_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    }
    let mut corrupted_last = chunks[chunks.len() - 1].clone();
    corrupted_last.data.0[0] ^= 0x01;
    let out = assembler.accept_chunk(corrupted_last, None, 3_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::HashMismatch),
            ..
        })
    ));
    assert!(!assembler.has_in_flight());

    // Valid hash over non-canonical JSON -> InvalidPayload.
    let non_canonical = b"{\"packages\":{\"status\":\"unavailable\"} }".to_vec();
    let fake_chunk = InventoryChunk {
        section: InventorySection::Software,
        generation: 1,
        section_sha256: section_hash(InventorySection::Software, &non_canonical),
        total_bytes: non_canonical.len() as u32,
        chunk_count: 1,
        chunk_index: 0,
        collected_at_ms: 1_797_200_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        data: Bytes(non_canonical),
    };
    let out = assembler.accept_chunk(fake_chunk, None, 4_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::InvalidPayload),
            ..
        })
    ));

    // Newer generation supersedes an incomplete older generation of the same section; older chunk arriving
    // afterwards is answered Stale.
    let _ = assembler.accept_chunk(chunks[0].clone(), None, 5_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let gen2_chunks =
        split_section(&sw, 2, 1_797_201_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits gen 2");
    let out = assembler.accept_chunk(gen2_chunks[0].clone(), None, 5_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::ChunkReceived, generation: 2, .. })
    ));
    let late_gen1 = assembler.accept_chunk(chunks[1].clone(), None, 5_200, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        late_gen1,
        AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::Stale, generation: 1, .. })
    ));

    // Fixed assembly deadline (30,000 ms from first chunk of gen 2 at t=5_100) is NOT refreshed by chunk 1
    // arriving at t=20_000 (IN-9, PR-165).
    let mid = assembler.accept_chunk(gen2_chunks[1].clone(), None, 20_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(mid, AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::ChunkReceived, .. })));
    assert!(assembler.has_in_flight());
    assert!(!assembler.expire(5_100 + INVENTORY_ASSEMBLY_TIMEOUT_MS - 1, INVENTORY_ASSEMBLY_TIMEOUT_MS));
    assert!(assembler.expire(5_100 + INVENTORY_ASSEMBLY_TIMEOUT_MS, INVENTORY_ASSEMBLY_TIMEOUT_MS));
    assert!(!assembler.has_in_flight());

    // Global server cap (`allow_new_assembly == false`) rejects starting a new multi-chunk assembly without
    // allocating a buffer, and `clear()` discards an active buffer cleanly.
    let global_busy = assembler.accept_chunk(chunks[0].clone(), None, 40_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    assert!(matches!(
        global_busy,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::AssemblyBusy),
            ..
        })
    ));
    assert!(!assembler.has_in_flight());
    let _ = assembler.accept_chunk(chunks[0].clone(), None, 40_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(assembler.has_in_flight());
    assert!(assembler.clear());
    assert!(!assembler.has_in_flight());
    assert!(!assembler.clear());

    // Single-chunk vs active multi-chunk assembly for the SAME section (IN-9 step 3):
    // 1) single-chunk with gen < active.gen -> Stale, active buffer kept;
    // 2) single-chunk with gen == active.gen -> InconsistentChunk, active buffer cleared;
    // 3) single-chunk with gen > active.gen -> active buffer cleared, single-chunk commits.
    let small_sw = InventorySectionData::Software(Box::new(sample_software(0)));
    let _ = assembler.accept_chunk(gen2_chunks[0].clone(), None, 50_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(assembler.has_in_flight());

    let single_gen1 =
        split_section(&small_sw, 1, 1_797_200_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits small gen 1");
    assert_eq!(single_gen1.len(), 1);
    let out = assembler.accept_chunk(single_gen1[0].clone(), None, 50_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(out, AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::Stale, generation: 1, .. })));
    assert!(assembler.has_in_flight(), "stale single-chunk must keep active multi-chunk buffer");

    let single_gen2 =
        split_section(&small_sw, 2, 1_797_201_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits small gen 2");
    assert_eq!(single_gen2.len(), 1);
    let out = assembler.accept_chunk(single_gen2[0].clone(), None, 50_200, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::InconsistentChunk),
            ..
        })
    ));
    assert!(!assembler.has_in_flight(), "conflicting same-generation single-chunk must clear active buffer");

    let _ = assembler.accept_chunk(gen2_chunks[0].clone(), None, 50_300, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    let single_gen3 =
        split_section(&small_sw, 3, 1_797_202_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
            .expect("splits small gen 3");
    assert_eq!(single_gen3.len(), 1);
    let out = assembler.accept_chunk(single_gen3[0].clone(), None, 50_400, INVENTORY_ASSEMBLY_TIMEOUT_MS, false);
    assert!(matches!(out, AssemblyOutcome::Complete(done) if done.generation == 3));
    assert!(!assembler.has_in_flight(), "newer single-chunk supersedes and clears active buffer");

    // Fail-fast SizeMismatch on running received_bytes when remaining chunks cannot reach `total_bytes` (IN-9).
    let oversized_second = InventoryChunk {
        section: InventorySection::Software,
        generation: 10,
        section_sha256: Sha256Hex::of(b"dummy"),
        total_bytes: 100,
        chunk_count: 3,
        chunk_index: 0,
        collected_at_ms: 1_797_200_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        data: Bytes(vec![b'a'; 60]),
    };
    let out = assembler.accept_chunk(oversized_second.clone(), None, 60_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(out, AssemblyOutcome::Ack(InventoryAck { status: InventoryAckStatus::ChunkReceived, .. })));
    let second_overflow = InventoryChunk { chunk_index: 1, data: Bytes(vec![b'b'; 40]), ..oversized_second };
    // received_bytes = 100 with 1 chunk still remaining -> min_possible = 101 > 100 -> immediate SizeMismatch!
    let out = assembler.accept_chunk(second_overflow, None, 60_100, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
    assert!(matches!(
        out,
        AssemblyOutcome::Ack(InventoryAck {
            status: InventoryAckStatus::Rejected,
            reason: Some(InventoryRejectReason::SizeMismatch),
            ..
        })
    ));
    assert!(!assembler.has_in_flight());

    // Direct call with unvalidated InventoryChunk is safely rejected as InvalidPayload without allocation.
    for unvalidated in [
        InventoryChunk { generation: 0, ..chunks[0].clone() },
        InventoryChunk { chunk_count: 0, chunk_index: 0, ..chunks[0].clone() },
        InventoryChunk { total_bytes: u32::MAX, chunk_count: u16::MAX, ..chunks[0].clone() },
    ] {
        let out = assembler.accept_chunk(unvalidated, None, 70_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true);
        assert!(matches!(
            out,
            AssemblyOutcome::Ack(InventoryAck {
                status: InventoryAckStatus::Rejected,
                reason: Some(InventoryRejectReason::InvalidPayload),
                ..
            })
        ));
        assert!(!assembler.has_in_flight());
    }
}

#[test]
fn in_10_and_pr_166_source_time_is_outside_canonical_hash() {
    let hw = InventorySectionData::Hardware(Box::new(sample_hardware()));
    let c1 = split_section(&hw, 1, 1_797_000_000_000, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
        .expect("splits 1");
    let c2 = split_section(&hw, 2, 1_797_999_999_999, InventoryTimeSource::DeviceWallClock, INVENTORY_CHUNK_BYTES)
        .expect("splits 2");
    assert_eq!(c1[0].section_sha256, c2[0].section_sha256);
    assert_eq!(c1[0].data, c2[0].data);
    assert_ne!(c1[0].collected_at_ms, c2[0].collected_at_ms);
    assert_ne!(c1[0].time_source, c2[0].time_source);
}

#[test]
fn in_12_and_in_14_privacy_and_bounds_refuse_invalid_data() {
    // Non-User scopes (Machine AND Unknown) must never carry user account_name or account_sid (IN-12).
    for scope in [SoftwareScope::Machine, SoftwareScope::Unknown] {
        let mut bad_sw = sample_software(0);
        {
            let pkg = &mut bad_sw.packages.value.as_mut().expect("packages")[1];
            pkg.scope = scope;
            pkg.account_name = Some("CLINIC\\user".to_owned());
        }
        assert!(bad_sw.validate().is_err(), "{scope:?} with account_name");

        {
            let pkg = &mut bad_sw.packages.value.as_mut().expect("packages")[1];
            pkg.account_name = None;
            pkg.account_sid = Some("S-1-5-21-1-2-3-1001".to_owned());
        }
        assert!(bad_sw.validate().is_err(), "{scope:?} with account_sid");
    }

    // Duplicate volume mount and duplicate service name are refused (IN-1, IN-5).
    let mut dup_vol = sample_hardware();
    dup_vol.canonicalize();
    let v0 = dup_vol.volumes.value.as_ref().expect("volumes")[0].clone();
    dup_vol.volumes.value.as_mut().expect("volumes").push(v0);
    dup_vol.canonicalize();
    assert!(dup_vol.validate().is_err());

    let mut dup_svc = sample_services();
    dup_svc.canonicalize();
    let s0 = dup_svc.services.value.as_ref().expect("services")[0].clone();
    dup_svc.services.value.as_mut().expect("services").push(s0);
    dup_svc.canonicalize();
    assert!(dup_svc.validate().is_err());

    // Duplicate-key tie-breaker determinism (IN-5): software packages differing only by install_date_ms and
    // signed-in sessions differing only by logon_time_ms sort to identical canonical bytes regardless of input order.
    let p_early = SoftwarePackage {
        name: "SameApp".to_owned(),
        version: "1.0".to_owned(),
        publisher: Some("Vendor".to_owned()),
        install_date_ms: Some(1_700_000_000_000),
        scope: SoftwareScope::Machine,
        arch: SoftwareArch::X86_64,
        source: SoftwareSource::Msi,
        account_name: None,
        account_sid: None,
    };
    let p_late = SoftwarePackage { install_date_ms: Some(1_700_100_000_000), ..p_early.clone() };
    let sw_ab = InventorySectionData::Software(Box::new(SoftwareInventory {
        packages: Observed::ok(vec![p_early.clone(), p_late.clone()]),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Ok,
            scanned_count: 0,
            failed_count: 0,
            detail: None,
        },
    }));
    let sw_ba = InventorySectionData::Software(Box::new(SoftwareInventory {
        packages: Observed::ok(vec![p_late, p_early]),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Ok,
            scanned_count: 0,
            failed_count: 0,
            detail: None,
        },
    }));
    assert_eq!(sw_ab.canonical_bytes().expect("ab"), sw_ba.canonical_bytes().expect("ba"));

    let u_early = SignedInUser {
        username: "nurse1".to_owned(),
        domain: Some("CLINIC".to_owned()),
        sid: Some("S-1-5-21-1-2-3-1001".to_owned()),
        session_kind: SessionKind::Rdp,
        session_state: SessionState::Active,
        logon_time_ms: Some(1_700_000_000_000),
    };
    let u_late = SignedInUser { logon_time_ms: Some(1_700_100_000_000), ..u_early.clone() };
    let acc_ab = InventorySectionData::Accounts(Box::new(AccountsInventory {
        local_administrators: Observed::ok(Vec::new()),
        signed_in_users: Observed::ok(vec![u_early.clone(), u_late.clone()]),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    }));
    let acc_ba = InventorySectionData::Accounts(Box::new(AccountsInventory {
        local_administrators: Observed::ok(Vec::new()),
        signed_in_users: Observed::ok(vec![u_late, u_early]),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    }));
    assert_eq!(acc_ab.canonical_bytes().expect("ab"), acc_ba.canonical_bytes().expect("ba"));

    // UnloadedProfilesSummary invariants.
    let mut bad_unloaded = sample_software(0);
    bad_unloaded.unloaded_profiles =
        UnloadedProfilesSummary { status: ObservationStatus::Ok, scanned_count: 2, failed_count: 1, detail: None };
    assert!(bad_unloaded.validate().is_err());

    // MAC address must be canonical lowercase colon-separated.
    for bad_mac in ["AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "aa:bb:cc", "gg:bb:cc:dd:ee:ff"] {
        let mut net = sample_network();
        net.canonicalize();
        net.adapters.value.as_mut().expect("adapters")[0].mac_address = Some(bad_mac.to_owned());
        assert!(net.validate().is_err(), "{bad_mac}");
    }

    // Collection caps enforced (IN-14).
    let mut too_many_disks = sample_hardware();
    let template = too_many_disks.disks.value.as_ref().expect("disks")[0].clone();
    too_many_disks.disks = Observed::ok(vec![template; MAX_DISKS + 1]);
    assert!(too_many_disks.validate().is_err());

    let mut too_many_adapters = sample_network();
    let adapter = too_many_adapters.adapters.value.as_ref().expect("adapters")[0].clone();
    too_many_adapters.adapters = Observed::ok(vec![adapter; MAX_ADAPTERS + 1]);
    assert!(too_many_adapters.validate().is_err());

    // NUL byte in any endpoint string is refused (IN-2).
    let mut nul_os = sample_os();
    nul_os.canonicalize();
    nul_os.hostname = "HOST\0NAME".to_owned();
    assert!(nul_os.validate().is_err());

    // InventoryChunk Debug prints byte count only, not raw bytes.
    let chunks = split_section(
        &InventorySectionData::Accounts(Box::new(sample_accounts())),
        1,
        1_797_200_000_000,
        InventoryTimeSource::ServerEstimate,
        INVENTORY_CHUNK_BYTES,
    )
    .expect("splits");
    let debug = format!("{:?}", chunks[0]);
    assert!(!debug.contains("nurse1"), "chunk Debug must not dump raw section text: {debug}");
}

#[test]
fn pr_149_and_in_15_compatibility_matrix_across_all_peer_pairings() {
    let feature_sets: [(&str, Vec<String>); 6] = [
        ("base-v1", Vec::new()),
        ("start-grant-only", vec![START_GRANT_FEATURE.to_owned()]),
        ("inventory-only", vec![INVENTORY_FEATURE.to_owned()]),
        ("extension-alone", vec![DAILY_SERVICES_FEATURE.to_owned()]),
        ("daily-services", vec![INVENTORY_FEATURE.to_owned(), DAILY_SERVICES_FEATURE.to_owned()]),
        ("both", vec![START_GRANT_FEATURE.to_owned(), INVENTORY_FEATURE.to_owned()]),
    ];

    let sample_chunk = split_section(
        &InventorySectionData::Readiness(Box::new(sample_readiness())),
        1,
        1_797_200_000_000,
        InventoryTimeSource::ServerEstimate,
        INVENTORY_CHUNK_BYTES,
    )
    .expect("splits")
    .remove(0);
    let chunk_frame = AgentFrame::InventoryChunk(sample_chunk.clone());
    let ack_frame = ServerFrame::InventoryAck(InventoryAck {
        section: InventorySection::Readiness,
        generation: 1,
        section_sha256: sample_chunk.section_sha256,
        status: InventoryAckStatus::Accepted,
        missing_chunks: Vec::new(),
        accepted_generation: Some(1),
        accepted_sha256: None,
        reason: None,
    });
    assert_eq!(chunk_frame.feature(), Some(INVENTORY_FEATURE));
    assert_eq!(ack_frame.feature(), Some(INVENTORY_FEATURE));

    // Walk all 36 (agent, server) pairings, including both legacy directions (PR-149, PR-167, IN-15).
    for (agent_label, agent_features) in &feature_sets {
        for (server_label, server_features) in &feature_sets {
            let hello = Hello {
                hostname: "WORKSTATION-01".to_owned(),
                os: ownrmm_proto::channel::OsInfo {
                    family: OsFamily::Windows,
                    name: "Windows 11".to_owned(),
                    version: "10.0".to_owned(),
                    build: "26100".to_owned(),
                    edition: "Pro".to_owned(),
                    arch: Arch::X86_64,
                },
                agent: ownrmm_proto::channel::AgentInfo {
                    version: Version::new(0, 1, 0),
                    target: "x86_64-pc-windows-msvc".to_owned(),
                },
                timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
                boot_time_ms: 1_797_000_000_000,
                policy_sha256: None,
                policy_schemas: BTreeMap::new(),
                journal_id: id(9),
                capabilities: BTreeMap::new(),
                features: agent_features.clone(),
            };
            let hello_wire =
                Framed { seq: 1, re: None, frame: AgentFrame::Hello(Box::new(hello)) }.encode(&LIMITS).expect("hello");
            let AgentFrame::Hello(decoded_hello) = decode_agent_frame(&hello_wire, &LIMITS).expect("decodes").frame
            else {
                panic!("hello");
            };

            let welcome = Welcome {
                session_id: id(3),
                server_time_ms: 1_797_200_000_000,
                heartbeat_interval_s: 60,
                limits: Limits::defaults(),
                features: server_features.clone(),
            };
            let decoded_welcome = Welcome::decode(&welcome.encode().expect("welcome")).expect("decodes");

            let inv_active = inventory_negotiated(&decoded_hello.features, &decoded_welcome.features);
            let grant_active = start_grant_negotiated(&decoded_hello.features, &decoded_welcome.features);

            let expect_inv = agent_features.contains(&INVENTORY_FEATURE.to_owned())
                && server_features.contains(&INVENTORY_FEATURE.to_owned());
            let expect_grant = agent_features.contains(&START_GRANT_FEATURE.to_owned())
                && server_features.contains(&START_GRANT_FEATURE.to_owned());
            assert_eq!(
                daily_services_negotiated(&decoded_hello.features, &decoded_welcome.features),
                *agent_label == "daily-services" && *server_label == "daily-services",
                "{agent_label} <-> {server_label}"
            );
            assert_eq!(inv_active, expect_inv, "{agent_label} <-> {server_label}");
            assert_eq!(grant_active, expect_grant, "{agent_label} <-> {server_label}");

            // When inventory.v1 is NOT negotiated, an unsolicited inventory.chunk is refused with `not_allowed`
            // (PR-122, PR-167), and the channel remains open.
            let chunk_wire = Framed { seq: 2, re: None, frame: chunk_frame.clone() }.encode(&LIMITS).expect("chunk");
            let decoded_chunk = decode_agent_frame(&chunk_wire, &LIMITS).expect("decodes chunk");
            if !inv_active {
                assert_eq!(decoded_chunk.frame.feature(), Some(INVENTORY_FEATURE));
                let refusal = Framed {
                    seq: 1,
                    re: Some(decoded_chunk.seq),
                    frame: ServerFrame::Error(ErrorFrame {
                        code: ErrorFrame::NOT_ALLOWED.to_owned(),
                        message: "feature inventory.v1 not negotiated".to_owned(),
                    }),
                };
                let refusal_wire = refusal.encode(&LIMITS).expect("error encodes");
                assert_eq!(decode_server_frame(&refusal_wire, &LIMITS), Ok(refusal));
            }
        }
    }

    // Exact feature-name comparison (no prefix match).
    assert!(!inventory_negotiated(&["inventory.v10".to_owned()], &[INVENTORY_FEATURE.to_owned()]));
}

#[test]
fn mt_107_api_inventory_types_round_trip_and_export_typescript() {
    // Device still awaiting its first inventory: all 7 sections null (P1.6b, P1.8c).
    let empty = DeviceInventory {
        device_id: id(1),
        site_id: id(2),
        connected: false,
        last_seen_ms: Some(1_797_100_000_000),
        hardware: None,
        os: None,
        network: None,
        software: None,
        services: None,
        accounts: None,
        readiness: None,
    };
    let wire = ownrmm_proto::json::encode(&empty, 16 * 1024).expect("encodes empty inventory");
    let back: DeviceInventory = ownrmm_proto::json::decode(&wire, 16 * 1024).expect("decodes empty inventory");
    assert_eq!(back, empty);

    // Populated section snapshot, history entry and software search hit round-trip cleanly.
    let mut svc = sample_services();
    svc.canonicalize();
    let svc_data = InventorySectionData::Services(Box::new(svc.clone()));
    let digest = svc_data.canonical_hash().expect("hashes");
    let populated = DeviceInventory {
        services: Some(InventorySectionSnapshot {
            generation: 2,
            section_sha256: digest,
            collected_at_ms: 1_797_200_000_000,
            time_source: InventoryTimeSource::ServerEstimate,
            received_at_ms: 1_797_200_000_500,
            data: svc,
        }),
        ..empty
    };
    let wire = ownrmm_proto::json::encode(&populated, 64 * 1024).expect("encodes populated");
    assert_eq!(ownrmm_proto::json::decode::<DeviceInventory>(&wire, 64 * 1024).expect("decodes"), populated);

    let section_resp = DeviceInventorySection {
        device_id: id(1),
        section: InventorySection::Services,
        snapshot: Some(InventorySnapshot {
            generation: 2,
            section_sha256: digest,
            collected_at_ms: 1_797_200_000_000,
            time_source: InventoryTimeSource::ServerEstimate,
            received_at_ms: 1_797_200_000_500,
            payload: svc_data.clone(),
        }),
    };
    let wire = ownrmm_proto::json::encode(&section_resp, 64 * 1024).expect("encodes section resp");
    assert_eq!(ownrmm_proto::json::decode::<DeviceInventorySection>(&wire, 64 * 1024).expect("decodes"), section_resp);

    let history = InventoryHistoryEntry {
        id: id(4),
        section: InventorySection::Services,
        generation: 2,
        section_sha256: digest,
        collected_at_ms: 1_797_200_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        received_at_ms: 1_797_200_000_500,
        payload: svc_data,
    };
    let wire = ownrmm_proto::json::encode(&history, 64 * 1024).expect("encodes history");
    assert_eq!(ownrmm_proto::json::decode::<InventoryHistoryEntry>(&wire, 64 * 1024).expect("decodes"), history);

    let hit = SoftwareSearchHit {
        id: id(5),
        device_id: id(1),
        hostname: Some("CLINIC-WS-01".to_owned()),
        site_id: id(2),
        site_name: "Main Clinic".to_owned(),
        connected: false,
        package: sample_software(0).packages.value.expect("packages").remove(1),
        collected_at_ms: 1_797_200_000_000,
        time_source: InventoryTimeSource::ServerEstimate,
        received_at_ms: 1_797_200_000_500,
    };
    let wire = ownrmm_proto::json::encode(&hit, 16 * 1024).expect("encodes hit");
    assert_eq!(ownrmm_proto::json::decode::<SoftwareSearchHit>(&wire, 16 * 1024).expect("decodes"), hit);
    let _ = Sha256Hex::of(b"");
}

#[test]
fn pr_163_daily_services_preserves_chunk_zero_and_the_cycle() {
    let wire = include_bytes!("../fuzz/seeds/44.json");
    let daily = decode_agent_frame(wire, &LIMITS).expect("valid daily services reading");
    assert_eq!(daily.frame.type_name(), "inventory.daily_services");
    assert_eq!(daily.encode(&LIMITS).expect("encodes"), wire);
    assert_eq!(decode_server_frame(wire, &LIMITS), Err(FrameError::UnknownType { seq: 2 }));
}

#[test]
fn pr_163_pr_165_only_the_marked_first_chunk_has_a_cycle() {
    let section = InventorySectionData::Services(Box::new(ServicesInventory { services: Observed::ok(vec![]) }));
    let chunk = split_section(&section, 1, 200, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
        .expect("splits")
        .remove(0);
    let marked = InventoryDailyServices { chunk: chunk.clone(), cycle_ms: 100 };
    let frame = Framed { seq: 2, re: None, frame: AgentFrame::InventoryDailyServices(marked) };
    assert_eq!(frame.frame.feature(), Some(DAILY_SERVICES_FEATURE));
    assert_eq!(frame.encode(&LIMITS).expect("encodes"), include_bytes!("../fuzz/seeds/44.json"));
    let mut assembler = SectionAssembler::new();
    let AssemblyOutcome::Complete(done) = assembler.accept_chunk(chunk, None, 1, INVENTORY_ASSEMBLY_TIMEOUT_MS, true)
    else {
        panic!("missing pair requires normal assembly")
    };
    assert_eq!(done.data, section);
    assert_eq!(done.collected_at_ms, 200);
    assert_eq!(done.ack.status, InventoryAckStatus::Accepted);

    // Existing inventory frames must keep their bytes in both directions (PR-149).
    let legacy = include_bytes!("../fuzz/seeds/37.json");
    let old = decode_agent_frame(legacy, &LIMITS).expect("legacy chunk");
    assert!(matches!(old.frame, AgentFrame::InventoryChunk(_)));
    assert_eq!(old.encode(&LIMITS).expect("encodes"), legacy);
    let legacy = include_bytes!("../fuzz/seeds/39.json");
    let ack = decode_server_frame(legacy, &LIMITS).expect("legacy receipt");
    assert_eq!(ack.encode(&LIMITS).expect("encodes"), legacy);
}

#[test]
fn pr_163_daily_services_validates_both_directions_and_keeps_the_assembly_cap() {
    let wire = include_str!("../fuzz/seeds/44.json");
    let AgentFrame::InventoryDailyServices(daily) = decode_agent_frame(wire.as_bytes(), &LIMITS).expect("daily").frame
    else {
        panic!("daily frame")
    };
    let frame = |reading| Framed { seq: 2, re: None, frame: AgentFrame::InventoryDailyServices(reading) };
    for (field, wrong) in [
        (r#""cycle_ms":100,"#, ""),
        (r#""cycle_ms":100"#, r#""cycle_ms":201"#),
        (r#""cycle_ms":100"#, r#""cycle_ms":-1"#),
        ("server_estimate", "device_wall_clock"),
        (r#""services""#, r#""software""#),
        (r#""generation":1"#, r#""generation":0"#),
        (r#""chunk_count":1"#, r#""chunk_count":2"#),
    ] {
        let bad = wire.replace(field, wrong);
        assert_ne!(bad, wire);
        assert_eq!(decode_agent_frame(bad.as_bytes(), &LIMITS), Err(FrameError::Invalid { seq: 2 }));
    }
    let chunk = daily.chunk.clone();
    assert!(frame(InventoryDailyServices { cycle_ms: 201, ..daily.clone() }).encode(&LIMITS).is_err());
    for bad in [
        InventoryChunk { time_source: InventoryTimeSource::DeviceWallClock, ..chunk.clone() },
        InventoryChunk { section: InventorySection::Software, ..chunk.clone() },
        InventoryChunk { generation: 0, ..chunk.clone() },
        InventoryChunk { chunk_count: 2, ..chunk.clone() },
    ] {
        assert!(frame(InventoryDailyServices { chunk: bad, ..daily.clone() }).encode(&LIMITS).is_err());
    }

    let mut first = InventoryChunk {
        total_bytes: INVENTORY_MAX_SECTION_BYTES as u32,
        chunk_count: INVENTORY_MAX_CHUNKS,
        data: Bytes(vec![0; INVENTORY_CHUNK_BYTES]),
        ..chunk
    };
    let full = frame(InventoryDailyServices { chunk: first.clone(), cycle_ms: first.collected_at_ms });
    let encoded = full.encode(&LIMITS).expect("exact 32 KiB, 32 chunks, cycle equality");
    assert!(encoded.len() < FRAME_BYTES_TO_SERVER);
    assert_eq!(decode_agent_frame(&encoded, &LIMITS), Ok(full));
    let mut assembler = SectionAssembler::new();
    let pair = StoredSectionState { generation: first.generation, section_sha256: first.section_sha256 };
    let AssemblyOutcome::Ack(ack) =
        assembler.accept_chunk(first.clone(), Some(pair), 1, INVENTORY_ASSEMBLY_TIMEOUT_MS, false)
    else {
        panic!("same pair must skip buffering")
    };
    assert_eq!(ack.status, InventoryAckStatus::Unchanged);
    assert!(!assembler.has_in_flight());
    let AssemblyOutcome::Ack(ack) =
        assembler.accept_chunk(first.clone(), None, 1, INVENTORY_ASSEMBLY_TIMEOUT_MS, false)
    else {
        panic!("no assembly capacity")
    };
    assert_eq!(ack.reason, Some(InventoryRejectReason::AssemblyBusy));
    assert!(!assembler.has_in_flight());

    first.chunk_index = 1;
    assert!(first.validate().is_ok());
    assert!(frame(InventoryDailyServices { chunk: first.clone(), cycle_ms: 100 }).encode(&LIMITS).is_err());
    let later = String::from_utf8(encoded).expect("JSON").replace(r#""chunk_index":0"#, r#""chunk_index":1"#);
    assert_eq!(decode_agent_frame(later.as_bytes(), &LIMITS), Err(FrameError::Invalid { seq: 2 }));
    first.chunk_index = 0;
    first.total_bytes += 1;
    assert!(frame(InventoryDailyServices { chunk: first, cycle_ms: 100 }).encode(&LIMITS).is_err());
}
