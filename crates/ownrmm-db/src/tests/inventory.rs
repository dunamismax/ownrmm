//! Database tests for endpoint inventory storage, bounded history pruning, software search, lock order,
//! and 2,500-device sizing and query plans (`P1.6b`; MT-95, MT-107 to MT-110, IN-1 to IN-15, Q-97).

use std::collections::BTreeMap;

use ownrmm_proto::channel::{Capability, Timezone};
use ownrmm_proto::encoding::{Arch, OsFamily};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, ActivationStatus, AdapterKind, AdapterStatus, BiosInfo,
    BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CompletedSection,
    CpuInfo, DirectoryJoin, DiskMediaType, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, HardwareInventory,
    INVENTORY_ASSEMBLY_TIMEOUT_MS, InventorySection, InventorySectionData, InventoryTimeSource, JoinKind,
    LastSignedInRecord, LastSignedInUser, LicenseChannel, LocalAdmin, MemoryInfo, NetworkAdapter, NetworkInventory,
    ObservationStatus, Observed, OsActivation, OsDetail, OsInventory, PendingReboot, PendingRebootReason, PhysicalDisk,
    PrincipalType, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory, SectionAssembler, SecureBoot2023Readiness,
    SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, SessionKind,
    SessionState, SignedInUser, SmartStatus, SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope,
    SoftwareSource, StoredSectionState, TpmInfo, TriState, UnloadedProfilesSummary, VolumeInfo, Windows11Checks,
    Windows11Readiness, split_section,
};
use sqlx::{Connection, Row};

use super::{T0, count, fixture_id, id, must, new_id, sqlstate, text, two_tenants, web};
use crate::testing::{TestDatabase, run};
use crate::{CommitInventoryInput, CommitInventoryOutcome, Db, ErrorKind, Hold, SoftwareSearchFilter, TenantScope};

fn sample_hardware(serial: &str) -> InventorySectionData {
    InventorySectionData::Hardware(Box::new(HardwareInventory {
        manufacturer: Observed::ok("Contoso".to_owned()),
        model: Observed::ok("Workstation X1".to_owned()),
        serial_number: Observed::ok(serial.to_owned()),
        bios: Observed::ok(BiosInfo {
            vendor: "Contoso Firmware".to_owned(),
            version: "1.4.2".to_owned(),
            release_date_ms: Some(1_700_000_000_000),
        }),
        cpu: Observed::ok(CpuInfo {
            name: "Intel Core i7-13700".to_owned(),
            manufacturer: "GenuineIntel".to_owned(),
            arch: Arch::X86_64,
            physical_cores: 8,
            logical_cores: 16,
            max_clock_mhz: Some(5200),
            family: Some(6),
            model_id: Some(183),
            stepping: Some(1),
        }),
        memory: Observed::ok(MemoryInfo { total_kib: 33_554_432, slots_total: Some(2), slots_used: Some(2) }),
        disks: Observed::ok(vec![PhysicalDisk {
            disk_index: 0,
            device_id: r"\\.\PHYSICALDRIVE0".to_owned(),
            model: "NVMe 1TB".to_owned(),
            serial_number: Some("DISK-001".to_owned()),
            interface_type: "NVMe".to_owned(),
            media_type: DiskMediaType::Nvme,
            size_kib: 1_000_204_886,
            smart_status: SmartStatus::Healthy,
            smart_detail: None,
            wear_percent: Some(3),
        }]),
        volumes: Observed::ok(vec![VolumeInfo {
            mount: r"C:\".to_owned(),
            filesystem: Some("NTFS".to_owned()),
            total_kib: 999_000_000,
            bitlocker: Observed::ok(BitLockerVolume {
                conversion_status: BitLockerConversionStatus::FullyEncrypted,
                protection_status: BitLockerProtectionStatus::On,
                encryption_method: Some("XtsAes256".to_owned()),
                encryption_percentage: Some(100),
                lock_status: BitLockerLockStatus::Unlocked,
            }),
        }]),
        tpm: Observed::ok(TpmInfo {
            present: true,
            enabled: TriState::Yes,
            activated: TriState::Yes,
            owned: TriState::Yes,
            spec_version: Some("2.0".to_owned()),
            manufacturer_id: Some("INTC".to_owned()),
            firmware_version: Some("600.18".to_owned()),
        }),
        firmware: Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        }),
    }))
}

fn sample_os(hostname: &str) -> InventorySectionData {
    InventorySectionData::Os(Box::new(OsInventory {
        hostname: hostname.to_owned(),
        os: OsDetail {
            family: OsFamily::Windows,
            name: "Windows 11 Pro".to_owned(),
            version: "10.0.26100".to_owned(),
            display_version: Some("24H2".to_owned()),
            build: "26100".to_owned(),
            ubr: Some(2033),
            edition: "Professional".to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::ok(OsActivation {
            status: ActivationStatus::Licensed,
            license_channel: LicenseChannel::Oem,
            description: Some("Windows OEM_DM channel".to_owned()),
        }),
        join: Observed::ok(DirectoryJoin {
            kind: JoinKind::Workgroup,
            domain_name: None,
            entra_tenant_id: None,
            workgroup_name: Some("WORKGROUP".to_owned()),
        }),
        boot_time_ms: Observed::ok(T0 - 3_600_000),
        pending_reboot: Observed::ok(PendingReboot {
            required: true,
            reasons: vec![PendingRebootReason::WindowsUpdate],
        }),
        timezone: Timezone { iana: Some("America/New_York".to_owned()), utc_offset_s: -18_000 },
        capabilities: BTreeMap::from([
            ("bitlocker".to_owned(), Capability { available: true, value: None, detail: None }),
            ("conpty".to_owned(), Capability { available: true, value: None, detail: None }),
            ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
            (
                "ps_version".to_owned(),
                Capability { available: true, value: Some("5.1.26100".to_owned()), detail: None },
            ),
            ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
            ("tpm".to_owned(), Capability { available: true, value: Some("2.0".to_owned()), detail: None }),
            ("wua_com".to_owned(), Capability { available: true, value: None, detail: None }),
        ]),
    }))
}

fn sample_network() -> InventorySectionData {
    InventorySectionData::Network(Box::new(NetworkInventory {
        adapters: Observed::ok(vec![NetworkAdapter {
            name: "Ethernet0".to_owned(),
            description: Some("Intel I225-V".to_owned()),
            mac_address: Some("aa:bb:cc:dd:ee:01".to_owned()),
            kind: AdapterKind::Ethernet,
            status: AdapterStatus::Up,
            dhcp_enabled: Some(true),
            ipv4_addresses: vec!["10.0.0.20/24".to_owned()],
            ipv6_addresses: vec!["fe80::1".to_owned()],
            gateways: vec!["10.0.0.1".to_owned()],
            dns_servers: vec!["10.0.0.2".to_owned()],
            metered: Some(false),
        }]),
    }))
}

fn sample_software(pkgs: Vec<SoftwarePackage>) -> InventorySectionData {
    InventorySectionData::Software(Box::new(SoftwareInventory {
        packages: Observed::ok(pkgs),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Ok,
            scanned_count: 1,
            failed_count: 0,
            detail: None,
        },
    }))
}

fn sample_services() -> InventorySectionData {
    InventorySectionData::Services(Box::new(ServicesInventory {
        services: Observed::ok(vec![ServiceInfo {
            name: "Spooler".to_owned(),
            display_name: "Print Spooler".to_owned(),
            state: ServiceState::Running,
            start_type: ServiceStartType::Auto,
            account: Some("LocalSystem".to_owned()),
            executable_path: Some(r"C:\Windows\System32\spoolsv.exe".to_owned()),
        }]),
    }))
}

fn sample_accounts() -> InventorySectionData {
    InventorySectionData::Accounts(Box::new(AccountsInventory {
        local_administrators: Observed::ok(vec![LocalAdmin {
            name: "Administrator".to_owned(),
            sid: Some("S-1-5-21-1-500".to_owned()),
            principal_type: PrincipalType::LocalUser,
            enabled: Some(false),
            source: AccountSource::LocalSam,
        }]),
        signed_in_users: Observed::ok(vec![SignedInUser {
            username: "jdoe".to_owned(),
            domain: Some("WORKSTATION".to_owned()),
            sid: Some("S-1-5-21-1-1001".to_owned()),
            session_kind: SessionKind::Console,
            session_state: SessionState::Active,
            logon_time_ms: Some(T0 - 600_000),
        }]),
        last_signed_in_user: Observed::ok(LastSignedInRecord {
            user: Some(LastSignedInUser {
                username: "jdoe".to_owned(),
                domain: Some("WORKSTATION".to_owned()),
                sid: Some("S-1-5-21-1-1001".to_owned()),
                last_logon_ms: Some(T0 - 600_000),
            }),
        }),
    }))
}

fn sample_readiness() -> InventorySectionData {
    InventorySectionData::Readiness(Box::new(ReadinessInventory {
        windows_11: Windows11Readiness {
            applicable: false,
            eligible: TriState::NotApplicable,
            checks: Windows11Checks {
                tpm_2_0: ReadinessCheck { status: ReadinessCheckStatus::NotApplicable, observed: None, detail: None },
                uefi_secure_boot: ReadinessCheck {
                    status: ReadinessCheckStatus::NotApplicable,
                    observed: None,
                    detail: None,
                },
                cpu_supported: ReadinessCheck {
                    status: ReadinessCheckStatus::NotApplicable,
                    observed: None,
                    detail: None,
                },
                memory_4gib: ReadinessCheck {
                    status: ReadinessCheckStatus::NotApplicable,
                    observed: None,
                    detail: None,
                },
                storage_64gb: ReadinessCheck {
                    status: ReadinessCheckStatus::NotApplicable,
                    observed: None,
                    detail: None,
                },
            },
            detail: None,
        },
        esu: EsuReadiness {
            applicable: false,
            status: EsuStatus::NotApplicable,
            licensed_year: None,
            activation_id: None,
            detail: None,
        },
        secure_boot_2023: SecureBoot2023Readiness {
            firmware_capable: TriState::Yes,
            certificates_present: TriState::Yes,
            servicing_status: SecureBootServicingStatus::Updated,
            error_code: None,
            detail: None,
        },
    }))
}

fn complete_section(
    data: &InventorySectionData,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    stored: Option<StoredSectionState>,
) -> CompletedSection {
    let chunks = split_section(data, generation, collected_at_ms, time_source, 32_768).expect("split");
    let mut assembler = SectionAssembler::new();
    let mut outcome = None;
    for chunk in chunks {
        outcome = Some(assembler.accept_chunk(chunk, stored, 1_000, INVENTORY_ASSEMBLY_TIMEOUT_MS, true));
    }
    match outcome.expect("outcome") {
        ownrmm_proto::inventory::AssemblyOutcome::Complete(done) => *done,
        other => panic!("expected Complete, got {other:?}"),
    }
}

#[test]
fn mt_108_mt_109_commit_dedup_history_pruning_immutability_and_lock_order() {
    run(async {
        let Some((database, mut admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("db");
        let tenant = id(&fixture_id(1, 1));
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("scope");
        assert_eq!(scope.tenant(), &tenant);

        // 1. MT-108: UPDATE on device_inventory_history is refused for the web role (42501).
        let mut web_conn = web(&database).await;
        let denied = super::in_tenant(
            &mut web_conn,
            Some(&fixture_id(1, 1)),
            "UPDATE app.device_inventory_history SET generation = 99",
        )
        .await
        .expect_err("UPDATE on history must be refused");
        assert_eq!(sqlstate(&denied), "42501");

        // 2. MT-95 / MT-109: commit without Tenant lock is refused with LockOrder.
        let hw1 = complete_section(&sample_hardware("SN-001"), 1, T0, InventoryTimeSource::ServerEstimate, None);
        let mut tx = scope.begin(&db).await.expect("tx");
        let err = tx
            .commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(1),
                history_row_id: new_id(2),
                device_id: device.clone(),
                completed: &hw1,
                software_row_ids: &[],
                received_at_ms: T0 + 100,
                history_limit: 3,
            })
            .await
            .expect_err("must require Tenant lock");
        assert_eq!(err.kind(), ErrorKind::LockOrder);
        let _ = tx.rollback().await;

        // 3. Commit generation 1..=5 with distinct hashes and history_limit = 3 -> only 3 newest kept!
        for gen_num in 1u64..=5 {
            let done = complete_section(
                &sample_hardware(&format!("SN-00{gen_num}")),
                gen_num,
                T0 + gen_num * 10_000,
                InventoryTimeSource::ServerEstimate,
                None,
            );
            let mut tx = scope.begin(&db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let base = u32::try_from(gen_num).expect("small") * 10;
            let outcome = tx
                .commit_inventory_section(&CommitInventoryInput {
                    current_row_id: new_id(base),
                    history_row_id: new_id(base + 1),
                    device_id: device.clone(),
                    completed: &done,
                    software_row_ids: &[],
                    received_at_ms: T0 + gen_num * 10_000 + 50,
                    history_limit: 3,
                })
                .await
                .expect("commit");
            assert_eq!(outcome, CommitInventoryOutcome::Accepted);
            tx.commit().await.expect("commit tx");
        }

        // Verify history contains exactly generations 5, 4, 3 in DESC order and pages cleanly with cursor.
        let mut rtx = scope.begin_read(&db).await.expect("read");
        let page1 = rtx
            .device_inventory_history_page(&device, InventorySection::Hardware, None, 2)
            .await
            .expect("page1")
            .expect("device exists");
        assert_eq!(page1.iter().map(|r| r.generation).collect::<Vec<_>>(), vec![5, 4]);
        let cursor = page1.last().expect("last").id.clone();
        let page2 = rtx
            .device_inventory_history_page(&device, InventorySection::Hardware, Some(&cursor), 2)
            .await
            .expect("page2")
            .expect("device exists");
        assert_eq!(page2.iter().map(|r| r.generation).collect::<Vec<_>>(), vec![3]);
        // Unknown cursor UUID -> empty page.
        let empty = rtx
            .device_inventory_history_page(&device, InventorySection::Hardware, Some(&new_id(9999)), 10)
            .await
            .expect("empty")
            .expect("device exists");
        assert!(empty.is_empty());
        let _ = rtx.rollback().await;

        // 4. Stale (gen 4 < 5, and gen 5 with different hash) writes nothing and returns Stale(gen 5).
        let state5 = {
            let mut rtx = scope.begin_read(&db).await.expect("read");
            let check =
                rtx.inventory_section_state(&device, InventorySection::Hardware).await.expect("state").expect("device");
            let _ = rtx.rollback().await;
            check.stored.expect("stored")
        };
        assert_eq!(state5.generation, 5);

        let older =
            complete_section(&sample_hardware("SN-OLD"), 4, T0 + 99_000, InventoryTimeSource::DeviceWallClock, None);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            tx.commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(100),
                history_row_id: new_id(101),
                device_id: device.clone(),
                completed: &older,
                software_row_ids: &[],
                received_at_ms: T0 + 100_000,
                history_limit: 3,
            })
            .await
            .expect("stale"),
            CommitInventoryOutcome::Stale(state5)
        );
        tx.commit().await.expect("commit");

        // 5. Newer generation (gen 6) with IDENTICAL hash as gen 5 (A -> B -> A while offline):
        //    updates generation/collected_at/time_source/received_at on current, appends NO history row!
        let same_hash_gen6 = complete_section(
            &sample_hardware("SN-005"),
            6,
            T0 + 600_000,
            InventoryTimeSource::DeviceWallClock,
            Some(state5),
        );
        assert!(same_hash_gen6.hash_unchanged);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            tx.commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(102),
                history_row_id: new_id(103),
                device_id: device.clone(),
                completed: &same_hash_gen6,
                software_row_ids: &[],
                received_at_ms: T0 + 600_123,
                history_limit: 3,
            })
            .await
            .expect("unchanged"),
            CommitInventoryOutcome::Unchanged
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        let snap = rtx
            .device_inventory_section(&device, InventorySection::Hardware)
            .await
            .expect("section")
            .expect("device")
            .expect("snapshot");
        assert_eq!(snap.generation, 6);
        assert_eq!(snap.collected_at_ms, T0 + 600_000);
        assert_eq!(snap.time_source, InventoryTimeSource::DeviceWallClock);
        assert_eq!(snap.received_at_ms, T0 + 600_123);
        let hist = rtx
            .device_inventory_history_page(&device, InventorySection::Hardware, None, 10)
            .await
            .expect("hist")
            .expect("device");
        // Still only generations 5, 4, 3 — no duplicate history entry for gen 6!
        assert_eq!(hist.iter().map(|r| r.generation).collect::<Vec<_>>(), vec![5, 4, 3]);
        // MT-110: zero audit entries added (still only the 1 fixture row).
        assert_eq!(
            count(
                &mut admin,
                &format!("SELECT count(*) FROM app.audit_events WHERE tenant_id = '{}'", fixture_id(1, 1))
            )
            .await,
            1
        );
        let _ = rtx.rollback().await;

        // 6. Debug redaction (IN-13): snapshot and history Debug output must not contain serial numbers.
        let dbg_snap = format!("{snap:?}");
        assert!(!dbg_snap.contains("SN-005"), "Debug leaked payload: {dbg_snap}");
        let dbg_hist = format!("{:?}", hist.first().expect("first"));
        assert!(!dbg_hist.contains("SN-005"), "Debug leaked payload: {dbg_hist}");

        // 7. Revoked device refuses commit with DeviceRevoked (MT-109), while reads still serve last state.
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let _ = tx.revoke_device(&device, T0 + 700_000).await.expect("revoke");
        tx.commit().await.expect("commit");

        let hw7 =
            complete_section(&sample_hardware("SN-007"), 7, T0 + 800_000, InventoryTimeSource::ServerEstimate, None);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            tx.commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(104),
                history_row_id: new_id(105),
                device_id: device.clone(),
                completed: &hw7,
                software_row_ids: &[],
                received_at_ms: T0 + 800_100,
                history_limit: 3,
            })
            .await
            .expect("revoked"),
            CommitInventoryOutcome::DeviceRevoked
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        let (header, sections) = rtx.device_inventory(&device).await.expect("inv").expect("device");
        assert!(header.revoked);
        assert!(sections.iter().any(|s| s.section == InventorySection::Hardware && s.generation == 6));
        let _ = rtx.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_107_mt_108_software_replacement_search_like_escaping_and_pagination() {
    run(async {
        let Some((database, _admin)) = two_tenants().await else { return };
        let db = Db::connect(&database.web_url(), 4).await.expect("db");
        let device = id(&fixture_id(1, 6));
        let scope = TenantScope::for_device(&db, &device).await.expect("lookup").expect("scope");

        let sw = sample_software(vec![
            SoftwarePackage {
                name: "7-Zip 100%_test\\x".to_owned(),
                version: "24.08".to_owned(),
                publisher: Some("Igor Pavlov".to_owned()),
                install_date_ms: Some(1_700_000_000_000),
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            },
            SoftwarePackage {
                name: "Google Chrome".to_owned(),
                version: "131.0.6778.86".to_owned(),
                publisher: Some("Google LLC".to_owned()),
                install_date_ms: None,
                scope: SoftwareScope::User,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::RegistryUninstall,
                account_name: Some("jdoe".to_owned()),
                account_sid: Some("S-1-5-21-1-1001".to_owned()),
            },
            SoftwarePackage {
                name: "7-Zip 1000XtestYx".to_owned(),
                version: "24.09".to_owned(),
                publisher: None,
                install_date_ms: None,
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            },
        ]);
        let completed = complete_section(&sw, 2, T0 + 5_000, InventoryTimeSource::ServerEstimate, None);
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            tx.commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(200),
                history_row_id: new_id(201),
                device_id: device.clone(),
                completed: &completed,
                software_row_ids: &[new_id(202), new_id(203), new_id(204)],
                received_at_ms: T0 + 5_050,
                history_limit: 100,
            })
            .await
            .expect("commit sw"),
            CommitInventoryOutcome::Accepted
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        // Wildcard characters `%`, `_`, `\` are escaped literally (must match `100%_test\x` and NOT `1000XtestYx`).
        let literal = rtx
            .search_installed_software(&SoftwareSearchFilter {
                name: Some(r"100%_TEST\x".to_owned()),
                version: None,
                site_id: None,
                include_revoked: false,
                after: None,
                limit: 100,
            })
            .await
            .expect("literal search");
        assert_eq!(literal.len(), 1);
        assert_eq!(literal.first().expect("hit").package.name, r"7-Zip 100%_test\x");
        assert_eq!(literal.first().expect("hit").collected_at_ms, T0 + 5_000);
        assert_eq!(literal.first().expect("hit").received_at_ms, T0 + 5_050);
        // Debug redacts endpoint text (IN-13).
        let dbg_row = format!("{:?}", literal.first().expect("hit"));
        assert!(!dbg_row.contains("7-Zip") && !dbg_row.contains("pc-1"), "Debug leaked endpoint text: {dbg_row}");

        // Search by installed version substring.
        let by_ver = rtx
            .search_installed_software(&SoftwareSearchFilter {
                name: None,
                version: Some("6778".to_owned()),
                site_id: None,
                include_revoked: false,
                after: None,
                limit: 100,
            })
            .await
            .expect("version search");
        assert_eq!(by_ver.len(), 1);
        assert_eq!(by_ver.first().expect("hit").package.name, "Google Chrome");
        assert_eq!(by_ver.first().expect("hit").package.account_name.as_deref(), Some("jdoe"));

        // Paginate 2 + 1 across all 3 rows (fixture app was replaced atomically!).
        let p1 = rtx
            .search_installed_software(&SoftwareSearchFilter {
                name: None,
                version: None,
                site_id: None,
                include_revoked: false,
                after: None,
                limit: 2,
            })
            .await
            .expect("p1");
        assert_eq!(p1.len(), 2);
        let p2 = rtx
            .search_installed_software(&SoftwareSearchFilter {
                name: None,
                version: None,
                site_id: None,
                include_revoked: false,
                after: Some(p1.last().expect("last").id.clone()),
                limit: 2,
            })
            .await
            .expect("p2");
        assert_eq!(p2.len(), 1);
        // Pagination returns every row exactly once; both `7-Zip ...` rows precede `Google Chrome` under
        // every collation while relative order between `100%_test\x` and `1000XtestYx` is locale-dependent
        // (glibc `en_US.utf8` ignores `%` on primary weight vs macOS/C collation).
        assert_eq!(p2[0].package.name, "Google Chrome");
        let mut names: Vec<_> = p1.iter().chain(&p2).map(|r| r.package.name.as_str()).collect();
        names.sort_unstable();
        assert_eq!(names, vec!["7-Zip 100%_test\\x", "7-Zip 1000XtestYx", "Google Chrome"]);
        let _ = rtx.rollback().await;

        // Replacing `software` with unavailable packages clears `device_installed_software` atomically,
        // and extreme `collected_at_ms` up to `MAX_INT` round-trips to the exact millisecond.
        let extreme_ms = 9_007_199_254_728_000_u64;
        let cleared_sw = complete_section(
            &InventorySectionData::Software(Box::new(SoftwareInventory {
                packages: Observed {
                    status: ObservationStatus::AccessDenied,
                    value: None,
                    detail: Some("denied".to_owned()),
                },
                unloaded_profiles: UnloadedProfilesSummary {
                    status: ObservationStatus::Ok,
                    scanned_count: 0,
                    failed_count: 0,
                    detail: None,
                },
            })),
            3,
            extreme_ms,
            InventoryTimeSource::DeviceWallClock,
            None,
        );
        let mut tx = scope.begin(&db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        assert_eq!(
            tx.commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(210),
                history_row_id: new_id(211),
                device_id: device.clone(),
                completed: &cleared_sw,
                software_row_ids: &[],
                received_at_ms: 9_007_199_254_740_991_u64,
                history_limit: 100,
            })
            .await
            .expect("clear sw"),
            CommitInventoryOutcome::Accepted
        );
        tx.commit().await.expect("commit");

        let mut rtx = scope.begin_read(&db).await.expect("read");
        let empty = rtx
            .search_installed_software(&SoftwareSearchFilter {
                name: None,
                version: None,
                site_id: None,
                include_revoked: true,
                after: None,
                limit: 10,
            })
            .await
            .expect("empty");
        assert!(empty.is_empty(), "software index must clear when packages become unavailable");
        let snap = rtx
            .device_inventory_section(&device, InventorySection::Software)
            .await
            .expect("section")
            .expect("device")
            .expect("snapshot");
        assert_eq!(snap.collected_at_ms, extreme_ms);
        assert_eq!(snap.received_at_ms, 9_007_199_254_740_991_u64);
        let _ = rtx.rollback().await;

        db.close().await;
        database.destroy().await;
    });
}

#[test]
fn mt_108_mt_109_inventory_2500_devices_sizing_and_query_plans() {
    run(async {
        let Some(database) = TestDatabase::create().await else { return };
        let mut admin = database.connect_as_superuser(true).await;

        // Seed 1 tenant with 2,500 devices, 5 sites, all 7 realistic sections in `device_inventory_current`
        // (17,500 rows), 3 historical revisions per section for 100 devices (2,100 rows to measure exact
        // bytes/row for Q-97 projection at 100 revisions/section), and 100 installed packages per device
        // (250,000 rows in `device_installed_software`). Plus a second small tenant to confirm RLS isolation.
        let t1 = "10000000-0000-4000-8000-000000000001";
        let t2 = "20000000-0000-4000-8000-000000000002";
        let site1 = "10000000-0000-4000-8000-000000000011";
        let dev_target = "10000000-0000-4000-8000-000000001001";

        let hw_json = String::from_utf8(sample_hardware("SN-BENCH-0001").canonical_bytes().expect("hw")).expect("utf8");
        let os_json = String::from_utf8(sample_os("WIN11-BENCH-0001").canonical_bytes().expect("os")).expect("utf8");
        let net_json = String::from_utf8(sample_network().canonical_bytes().expect("net")).expect("utf8");
        let svc_json = String::from_utf8(sample_services().canonical_bytes().expect("svc")).expect("utf8");
        let acc_json = String::from_utf8(sample_accounts().canonical_bytes().expect("acc")).expect("utf8");
        let rdy_json = String::from_utf8(sample_readiness().canonical_bytes().expect("rdy")).expect("utf8");
        let mut sw_pkgs = Vec::with_capacity(100);
        for p in 0..100u32 {
            sw_pkgs.push(SoftwarePackage {
                name: format!("Enterprise App {p:03}"),
                version: format!("{}.{}.{}", 1 + (p % 10), p % 20, p % 100),
                publisher: Some("Contoso Software Inc.".to_owned()),
                install_date_ms: Some(1_700_000_000_000),
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            });
        }
        let sw_json = String::from_utf8(sample_software(sw_pkgs).canonical_bytes().expect("sw")).expect("utf8");

        let esc = |s: &str| s.replace('\'', "''");
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.tenants (id, name, created_at) VALUES ('{t1}', 'bench-1', now()), ('{t2}', 'bench-2', now());
                 INSERT INTO app.tenant_settings (id, tenant_id, updated_at) VALUES ('{t1}', '{t1}', now()), ('{t2}', '{t2}', now());
                 INSERT INTO app.audit_chain_heads (id, tenant_id) VALUES ('{t1}', '{t1}'), ('{t2}', '{t2}');
                 INSERT INTO app.sites (id, tenant_id, name, created_at)
                     SELECT format('10000000-0000-4000-8000-00000000001%s', g)::uuid, '{t1}', format('Site %s', g), now()
                     FROM generate_series(1, 5) AS g;
                 INSERT INTO app.devices (id, tenant_id, site_id, enrolled_at, hostname, connected, presence_epoch)
                     SELECT ('10000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                            '{t1}',
                            format('10000000-0000-4000-8000-00000000001%s', 1 + (g % 5))::uuid,
                            now(),
                            'ws-' || lpad(g::text, 4, '0'),
                            (g % 2 = 0),
                            (SELECT presence_epoch FROM app.platform_state)
                     FROM generate_series(1, 2500) AS g;"
            ),
        )
        .await;

        // Populate all 7 sections for all 2,500 devices (17,500 rows in device_inventory_current).
        for (idx, (section, payload)) in [
            ("hardware", hw_json.as_str()),
            ("os", os_json.as_str()),
            ("network", net_json.as_str()),
            ("software", sw_json.as_str()),
            ("services", svc_json.as_str()),
            ("accounts", acc_json.as_str()),
            ("readiness", rdy_json.as_str()),
        ]
        .iter()
        .enumerate()
        {
            let tag = idx + 1;
            must(
                &mut admin,
                &format!(
                    "INSERT INTO app.device_inventory_current
                         (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                          time_source, received_at)
                     SELECT ('10000000-000{tag}-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                            '{t1}',
                            ('10000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                            '{section}',
                            1,
                            decode(repeat('0{tag}', 32), 'hex'),
                            '{}'::jsonb,
                            now(),
                            'server_estimate',
                            now()
                     FROM generate_series(1, 2500) AS g;",
                    esc(payload)
                ),
            )
            .await;
        }

        // Populate history: 50 revisions for target device's `software` section + 2 revisions across 500
        // devices × 7 sections (7,050 rows total) so we measure real per-row sizes and index plans.
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_inventory_history
                     (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                      time_source, received_at)
                 SELECT ('10000000-0099-4000-8000-' || lpad(to_hex(r), 12, '0'))::uuid,
                        '{t1}',
                        '{dev_target}'::uuid,
                        'software',
                        r,
                        decode(lpad(to_hex(r), 64, '0'), 'hex'),
                        '{}'::jsonb,
                        now() - (51 - r) * interval '1 day',
                        'server_estimate',
                        now() - (51 - r) * interval '1 day'
                 FROM generate_series(1, 50) AS r;
                 INSERT INTO app.device_inventory_history
                     (id, tenant_id, device_id, section, generation, section_sha256, payload, collected_at,
                      time_source, received_at)
                 SELECT ('10000000-00' || lpad((10 + gen)::text, 2, '0') || '-4000-8000-' || lpad(to_hex(4096 + g * 10 + sec_i), 12, '0'))::uuid,
                        '{t1}',
                        ('10000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                        c.section,
                        100 + gen,
                        decode(lpad(to_hex(g * 100 + gen * 10 + sec_i), 64, '0'), 'hex'),
                        c.payload,
                        now(),
                        'server_estimate',
                        now()
                 FROM generate_series(1, 500) AS g
                 CROSS JOIN generate_series(1, 2) AS gen
                 CROSS JOIN LATERAL (
                     SELECT section, payload, row_number() OVER (ORDER BY section) AS sec_i
                     FROM app.device_inventory_current
                     WHERE tenant_id = '{t1}'
                       AND device_id = ('10000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid
                 ) AS c;",
                esc(&sw_json)
            ),
        )
        .await;

        // Populate 250,000 rows in `device_installed_software` (2,500 devices × 100 packages, including a rare
        // package on 15 devices to exercise selective substring search).
        must(
            &mut admin,
            &format!(
                "INSERT INTO app.device_installed_software
                     (id, tenant_id, device_id, name, name_lower, version, version_lower, publisher, install_date_ms,
                      scope, arch, source)
                 SELECT ('20000000-' || lpad(to_hex(p), 4, '0') || '-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                        '{t1}',
                        ('10000000-0000-4000-8000-' || lpad(to_hex(4096 + g), 12, '0'))::uuid,
                        CASE WHEN p = 99 AND g <= 15 THEN 'Rare Vulnerable OpenSSL' ELSE 'Enterprise App ' || lpad(p::text, 3, '0') END,
                        CASE WHEN p = 99 AND g <= 15 THEN 'rare vulnerable openssl' ELSE 'enterprise app ' || lpad(p::text, 3, '0') END,
                        CASE WHEN p = 99 AND g <= 15 THEN '3.0.12-legacy' ELSE format('%s.%s.%s', 1 + (p % 10), p % 20, p % 100) END,
                        CASE WHEN p = 99 AND g <= 15 THEN '3.0.12-legacy' ELSE format('%s.%s.%s', 1 + (p % 10), p % 20, p % 100) END,
                        'Contoso Software Inc.',
                        1700000000000,
                        'machine',
                        'x86_64',
                        'msi'
                 FROM generate_series(1, 2500) AS g
                 CROSS JOIN generate_series(0, 99) AS p;"
            ),
        )
        .await;

        // Vacuum analyze so visibility map is set (realistic steady state for Index Only Scans) and stats are fresh.
        must(&mut admin, "VACUUM ANALYZE app.devices, app.sites, app.device_inventory_current, app.device_inventory_history, app.device_installed_software").await;

        // Measure actual table, index and total sizes.
        for tbl in ["device_inventory_current", "device_inventory_history", "device_installed_software"] {
            let row = sqlx::query(sqlx::AssertSqlSafe(format!(
                "SELECT (SELECT count(*) FROM app.{tbl}),
                        pg_table_size('app.{tbl}'),
                        pg_indexes_size('app.{tbl}'),
                        pg_total_relation_size('app.{tbl}')"
            )))
            .fetch_one(&mut admin)
            .await
            .expect("sizes");
            let n: i64 = row.get(0);
            let table_b: i64 = row.get(1);
            let idx_b: i64 = row.get(2);
            let total_b: i64 = row.get(3);
            eprintln!(
                "SIZING {tbl}: rows={n} table={table_b} indexes={idx_b} total={total_b} per_row={}",
                total_b / n.max(1)
            );
        }

        // Run EXPLAIN (ANALYZE, BUFFERS) as the web role inside a tenant transaction!
        let mut web_conn = web(&database).await;
        let explain_in_tenant = async |conn: &mut sqlx::postgres::PgConnection, label: &str, sql: &str| -> String {
            let mut tx = conn.begin().await.expect("begin");
            sqlx::query("SELECT set_config('app.tenant_id', $1, true)").bind(t1).execute(&mut *tx).await.expect("set");
            let rows = sqlx::query(sqlx::AssertSqlSafe(format!("EXPLAIN (ANALYZE, BUFFERS) {sql}")))
                .fetch_all(&mut *tx)
                .await
                .expect("explain");
            let plan = rows.iter().map(|r| r.get::<String, _>(0)).collect::<Vec<_>>().join("\n");
            tx.rollback().await.expect("rb");
            eprintln!("=== PLAN: {label} ===\n{plan}\n");
            plan
        };

        // 1. Device inventory (all 7 sections)
        let p_all = explain_in_tenant(
            &mut web_conn,
            "device_inventory",
            &format!(
                "SELECT section, generation, section_sha256, payload::text, collected_at, time_source, received_at
                 FROM app.device_inventory_current
                 WHERE tenant_id = '{t1}' AND device_id = '{dev_target}'
                 ORDER BY section ASC"
            ),
        )
        .await;
        assert!(p_all.contains("Index Scan") && !p_all.contains("Seq Scan"), "device_inventory plan:\n{p_all}");

        // 2. Device section history after cursor (generation 25)
        let cursor_hist = "10000000-0099-4000-8000-000000000019";
        let p_hist = explain_in_tenant(
            &mut web_conn,
            "device_inventory_history_after_cursor",
            &format!(
                "SELECT id, generation, section_sha256, payload::text, collected_at, time_source, received_at
                 FROM app.device_inventory_history
                 WHERE tenant_id = '{t1}' AND device_id = '{dev_target}' AND section = 'software'
                   AND (generation, id) < (25, '{cursor_hist}'::uuid)
                 ORDER BY generation DESC, id DESC
                 LIMIT 20"
            ),
        )
        .await;
        assert!(
            p_hist.contains("device_inventory_history_tenant_device_section_gen_desc") && !p_hist.contains("Sort"),
            "history plan:\n{p_hist}"
        );

        // 3. Software search: unfiltered first page of 100
        let p_sw_p1 = explain_in_tenant(
            &mut web_conn,
            "software_unfiltered_page1",
            &format!(
                "WITH matched AS MATERIALIZED (
                     SELECT s.id, s.name_lower AS sort_name, s.version_lower AS sort_version, s.device_id
                     FROM app.device_installed_software s
                     JOIN app.devices d ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                     WHERE s.tenant_id = '{t1}' AND d.revoked_at IS NULL
                     ORDER BY s.name_lower ASC, s.version_lower ASC, s.device_id ASC, s.id ASC
                     LIMIT 100
                 )
                 SELECT s.id, s.name, s.version, d.hostname, site.name, c.received_at
                 FROM matched m
                 JOIN app.device_installed_software s ON s.tenant_id = '{t1}' AND s.id = m.id
                 JOIN app.devices d ON d.tenant_id = '{t1}' AND d.id = s.device_id
                 JOIN app.sites site ON site.tenant_id = '{t1}' AND site.id = d.site_id
                 JOIN app.device_inventory_current c ON c.tenant_id = '{t1}' AND c.device_id = s.device_id AND c.section = 'software'
                 ORDER BY m.sort_name ASC, m.sort_version ASC, m.device_id ASC, m.id ASC"
            ),
        )
        .await;
        assert!(
            p_sw_p1.contains("Index Only Scan using device_installed_software_tenant_order")
                && !p_sw_p1.contains("Seq Scan on device_installed_software"),
            "sw page 1 plan:\n{p_sw_p1}"
        );

        // 4. Software search: cursor after row 125,000 (must jump straight to cursor via Index Cond!)
        let cursor_sw = text(
            &mut admin,
            &format!(
                "SELECT id::text FROM app.device_installed_software
                 WHERE tenant_id = '{t1}' AND name = 'Enterprise App 050'
                 ORDER BY device_id, id LIMIT 1"
            ),
        )
        .await;
        let cursor_dev = text(
            &mut admin,
            &format!("SELECT device_id::text FROM app.device_installed_software WHERE id = '{cursor_sw}'"),
        )
        .await;
        let p_sw_cursor = explain_in_tenant(
            &mut web_conn,
            "software_after_cursor",
            &format!(
                "WITH matched AS MATERIALIZED (
                     SELECT s.id, s.name_lower AS sort_name, s.version_lower AS sort_version, s.device_id
                     FROM app.device_installed_software s
                     JOIN app.devices d ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                     WHERE s.tenant_id = '{t1}' AND d.revoked_at IS NULL
                       AND (s.name_lower, s.version_lower, s.device_id, s.id) > ('enterprise app 050', '1.10.50', '{cursor_dev}'::uuid, '{cursor_sw}'::uuid)
                     ORDER BY s.name_lower ASC, s.version_lower ASC, s.device_id ASC, s.id ASC
                     LIMIT 100
                 )
                 SELECT s.id, s.name, s.version FROM matched m
                 JOIN app.device_installed_software s ON s.tenant_id = '{t1}' AND s.id = m.id
                 ORDER BY m.sort_name ASC, m.sort_version ASC, m.device_id ASC, m.id ASC"
            ),
        )
        .await;
        assert!(
            p_sw_cursor.contains("Index Only Scan using device_installed_software_tenant_order")
                && p_sw_cursor.contains("ROW(name_lower, version_lower, device_id, id) >")
                && !p_sw_cursor.contains("Rows Removed by Filter"),
            "sw cursor plan:\n{p_sw_cursor}"
        );

        // 5. Software search: selective name + version substring filter across 250,000 rows
        let p_sw_filter = explain_in_tenant(
            &mut web_conn,
            "software_name_version_substring_250k",
            &format!(
                "WITH matched AS MATERIALIZED (
                     SELECT s.id, s.name_lower AS sort_name, s.version_lower AS sort_version, s.device_id
                     FROM app.device_installed_software s
                     JOIN app.devices d ON d.tenant_id = s.tenant_id AND d.id = s.device_id
                     WHERE s.tenant_id = '{t1}'
                       AND s.name_lower LIKE lower('%openssl%') ESCAPE '\\'
                       AND s.version_lower LIKE lower('%3.0.12%') ESCAPE '\\'
                       AND d.site_id = '{site1}'
                       AND d.revoked_at IS NULL
                     ORDER BY s.name_lower ASC, s.version_lower ASC, s.device_id ASC, s.id ASC
                     LIMIT 100
                 )
                 SELECT s.id, s.name, s.version FROM matched m
                 JOIN app.device_installed_software s ON s.tenant_id = '{t1}' AND s.id = m.id
                 ORDER BY m.sort_name ASC, m.sort_version ASC, m.device_id ASC, m.id ASC"
            ),
        )
        .await;
        assert!(
            p_sw_filter.contains("Index Only Scan using device_installed_software_tenant_order")
                || p_sw_filter.contains("Parallel Seq Scan on device_installed_software"),
            "sw substring plan:\n{p_sw_filter}"
        );

        database.destroy().await;
    });
}

impl super::rules::Bench {
    pub(super) async fn services_tx(&self) -> crate::TenantTx {
        let mut tx = self.tx().await;
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
        tx
    }

    pub(super) async fn write_services(&self, generation: u32) -> crate::TenantTx {
        let mut tx = self.services_tx().await;
        let at = T0 + u64::from(generation);
        let completed =
            complete_section(&sample_services(), u64::from(generation), at, InventoryTimeSource::ServerEstimate, None);
        let outcome = tx
            .commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id(7000 + generation * 2),
                history_row_id: new_id(7001 + generation * 2),
                device_id: self.device.clone(),
                completed: &completed,
                software_row_ids: &[],
                received_at_ms: at + 10,
                history_limit: 100,
            })
            .await
            .expect("services");
        assert_eq!(
            outcome,
            if generation == 1 { CommitInventoryOutcome::Accepted } else { CommitInventoryOutcome::Unchanged }
        );
        tx
    }
}

#[test]
fn mt_109_daily_services_reads_the_locked_pair_without_locking_the_device() {
    run(async {
        let Some(bench) = super::rules::Bench::new().await else { return };
        let mut tx = bench.tx().await;
        assert_eq!(tx.lock_daily_services(&bench.device).await.expect_err("no guard").kind(), ErrorKind::LockOrder);
        assert!(matches!(tx.rollback().await, crate::RolledBack::Answered));
        let mut tx = bench.services_tx().await;
        let site = id(&fixture_id(1, 2));
        assert_eq!(tx.lock_daily_services(&bench.device).await.expect("empty"), Some((site.clone(), None)));
        assert!(matches!(tx.rollback().await, crate::RolledBack::Answered));
        bench.write_services(1).await.commit().await.expect("first report");
        let mut tx = bench.services_tx().await;
        let original = tx
            .device_inventory_section(&bench.device, InventorySection::Services)
            .await
            .expect("section")
            .expect("device")
            .expect("services");

        // An ordinary upload advanced the pair between the precheck and the lock.
        let writer = bench.write_services(2).await;
        let device = bench.device.clone();
        let reader = tokio::spawn(async move {
            let locked = tx.lock_daily_services(&device).await.expect("lock").expect("active");
            (tx, locked)
        });
        super::rules::until_waiting(&bench.db, 1).await;
        writer.commit().await.expect("commit newer pair");
        let (mut tx, (current_site, snapshot)) = super::rules::daily_result(reader).await;
        let current = snapshot.expect("services");
        assert_eq!(current_site, site);
        assert_eq!(current.generation, 2);
        assert_eq!(current.section_sha256, original.section_sha256);
        assert_eq!(current.collected_at_ms, T0 + 2);
        assert_eq!(current.received_at_ms, T0 + 12);
        assert_eq!(current.payload, sample_services());

        // A different transaction can hold Device while the daily reader still holds Site and inventory.
        let mut other = bench.services_tx().await;
        tokio::time::timeout(
            std::time::Duration::from_secs(5),
            other.lock_devices_for_run(std::slice::from_ref(&bench.device)),
        )
        .await
        .expect("device not blocked")
        .expect("device");
        assert!(matches!(other.rollback().await, crate::RolledBack::Answered));
        assert_eq!(
            tx.lock_devices_for_run(std::slice::from_ref(&bench.device)).await.expect_err("reverse order").kind(),
            ErrorKind::LockOrder
        );
        assert!(matches!(tx.rollback().await, crate::RolledBack::Answered));
        bench.end().await;
    });
}

#[test]
fn mt_131_daily_services_rechecks_device_after_site_cleanup() {
    use ownrmm_proto::uninstall::{AgentUninstallReport, UninstallActorReport, UninstallMechanism, UninstallSource};

    run(async {
        for remove in [false, true] {
            let Some(mut bench) = super::rules::Bench::new().await else { return };
            // The shared fixture already has historical reports, but this device is still active.
            must(
                &mut bench.admin,
                "DELETE FROM app.device_uninstall_history; DELETE FROM app.device_uninstall_requests",
            )
            .await;
            bench.write_services(1).await.commit().await.expect("services");
            let mut cleanup = bench.services_tx().await;
            if remove {
                let outcome = cleanup
                    .confirm_device_uninstall(&crate::ConfirmUninstallInput {
                        history_id: new_id(8800),
                        device_id: bench.device.clone(),
                        report: AgentUninstallReport {
                            report_id: new_id(8801),
                            source: UninstallSource::Local,
                            request_id: None,
                            mechanism: UninstallMechanism::Cli,
                            actor: UninstallActorReport::unknown(),
                            collected_at_ms: T0 + 20,
                            time_source: InventoryTimeSource::ServerEstimate,
                        },
                        now_ms: T0 + 21,
                    })
                    .await
                    .expect("uninstall");
                assert!(matches!(outcome, crate::ConfirmUninstallOutcome::Confirmed { .. }));
            } else {
                assert!(matches!(
                    cleanup.revoke_device(&bench.device, T0 + 21).await.expect("revoke"),
                    crate::RevokedDevice::Revoked { .. }
                ));
            }
            let mut tx = bench.services_tx().await;
            let device = bench.device.clone();
            let reader = tokio::spawn(async move {
                let result = tx.lock_daily_services(&device).await.expect("lock");
                assert!(matches!(tx.rollback().await, crate::RolledBack::Answered));
                result
            });
            super::rules::until_waiting(&bench.db, 1).await;
            cleanup.commit().await.expect("cleanup");
            assert!(super::rules::daily_result(reader).await.is_none());
            bench.end().await;
        }
    });
}
