//! Real-socket end-to-end integration tests for `P1.6b`: agent `inventory.v1` ingestion via
//! `SectionAssembler` (with `PR-165` 64-assembly cap, dropped chunks, duplicates, stale generations,
//! `A -> B -> A` deduplication, assembly timeout) and the four tenant-scoped operator inventory routes
//! (`MT-107` to `MT-110`, `IN-1` to `IN-15`, `PR-163` to `PR-167`).

use std::collections::BTreeMap;
use std::time::Duration;

use ownrmm_db::Role;
use ownrmm_db::maintenance::verify_audit_chains;
use ownrmm_proto::api::{
    ApiError, CreatedEnrollmentToken, DeviceInventory, DeviceInventorySection, InventoryHistoryEntry, Page, SiteInfo,
    SoftwareSearchHit,
};
use ownrmm_proto::channel::{AgentFrame, Capability, ErrorFrame, SUBPROTOCOL_V1, ServerFrame, Timezone, close};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, Version};
use ownrmm_proto::enroll::{EnrollFacts, EnrollResponse, EnrollmentToken, build_enroll_request};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, ActivationStatus, AdapterKind, AdapterStatus, BiosInfo,
    BitLockerConversionStatus, BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CpuInfo, DirectoryJoin,
    DiskMediaType, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, HardwareInventory, INVENTORY_FEATURE,
    InventoryAck, InventoryAckStatus, InventoryChunk, InventoryRejectReason, InventorySection, InventorySectionData,
    InventoryTimeSource, JoinKind, LastSignedInRecord, LastSignedInUser, LicenseChannel, LocalAdmin, MemoryInfo,
    NetworkAdapter, NetworkInventory, ObservationStatus, Observed, OsActivation, OsDetail, OsInventory, PendingReboot,
    PendingRebootReason, PhysicalDisk, PrincipalType, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory,
    SecureBoot2023Readiness, SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory,
    SessionKind, SessionState, SignedInUser, SmartStatus, SoftwareArch, SoftwareInventory, SoftwarePackage,
    SoftwareScope, SoftwareSource, TpmInfo, TriState, UnloadedProfilesSummary, VolumeInfo, Windows11Checks,
    Windows11Readiness, split_section,
};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::sign::{KeyFamily, SigningKey};
use serde_json::json as sjson;

use super::authority::until;
use super::channel::{ClientWsEvent, TestWsClient, sample_hello};
use super::client::{Payload, request};
use super::world::World;
use super::*;

async fn enroll_device(
    world: &World,
    admin_session: &str,
    tenant_id: &Id,
    site_name: &str,
    hostname: &str,
    seed_byte: u8,
) -> (Id, Id, SigningKey) {
    let site_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/sites"),
            Some(admin_session),
            Some(&sjson!({ "name": site_name }).to_string()),
        )
        .await;
    let site_id = if site_reply.status == 201 {
        serde_json::from_slice::<SiteInfo>(&site_reply.body).expect("site info").id
    } else {
        let list = world.call("GET", &format!("/api/v1/tenants/{tenant_id}/sites"), Some(admin_session), None).await;
        let page: Page<SiteInfo> = serde_json::from_slice(&list.body).expect("sites page");
        page.items.into_iter().find(|s| s.name == site_name).expect("existing site").id
    };
    let tok_reply = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant_id}/enrollment-tokens"),
            Some(admin_session),
            Some(&sjson!({ "site_id": site_id.as_str(), "max_uses": 5, "lifetime_s": 3600 }).to_string()),
        )
        .await;
    assert_eq!(tok_reply.status, 201, "create token: {}", tok_reply.text());
    let created: CreatedEnrollmentToken = serde_json::from_slice(&tok_reply.body).expect("token");
    let token = EnrollmentToken::parse(&created.token).expect("token parses");
    let key = SigningKey::from_seed(KeyFamily::Device, &[seed_byte; 32]);
    let facts = EnrollFacts {
        audience: AGENT_ORIGIN.to_owned(),
        hostname: hostname.to_owned(),
        os_family: OsFamily::Windows,
        arch: Arch::X86_64,
        agent_version: Version::parse("0.1.0").expect("version"),
        time_ms: world.now_ms(),
    };
    let req_bytes = build_enroll_request(&key, &token, facts).expect("enroll req");
    let req = request("POST", "/v1/agent/enroll")
        .mark(AGENT_MARK)
        .from(CLIENT)
        .header("content-type", "application/json")
        .payload(Payload::Sized(req_bytes));
    let enroll_reply = world.server.send(Listener::Agent, &req).await;
    assert_eq!(enroll_reply.status, 200, "enroll failed: {}", enroll_reply.text());
    let enrolled: EnrollResponse = serde_json::from_slice(&enroll_reply.body).expect("enroll response");
    (site_id, enrolled.device_id, key)
}

async fn connect_agent(world: &World, device_id: &Id, key: &SigningKey, features: &[&str]) -> (TestWsClient, u64) {
    let addr = world.server.address(Listener::Agent);
    let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&INVENTORY_FEATURE.to_owned()), "server must advertise inventory.v1");
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

async fn send_chunk_and_read_ack(ws: &mut TestWsClient, seq: &mut u64, chunk: InventoryChunk) -> InventoryAck {
    let sent_seq = *seq;
    *seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::InventoryChunk(chunk)).await;
    let framed = ws.recv_server_frame().await;
    assert_eq!(framed.re, Some(sent_seq), "inventory.ack must carry re == chunk seq");
    match framed.frame {
        ServerFrame::InventoryAck(ack) => ack,
        other => panic!("expected InventoryAck, got {other:?}"),
    }
}

fn sample_hardware(serial: &str) -> InventorySectionData {
    InventorySectionData::Hardware(Box::new(HardwareInventory {
        manufacturer: Observed::ok("Contoso".to_owned()),
        model: Observed::ok("DeskPro 900".to_owned()),
        serial_number: Observed::ok(serial.to_owned()),
        bios: Observed::ok(BiosInfo {
            vendor: "Contoso".to_owned(),
            version: "2.1.0".to_owned(),
            release_date_ms: None,
        }),
        cpu: Observed::ok(CpuInfo {
            name: "AMD Ryzen 7".to_owned(),
            manufacturer: "AuthenticAMD".to_owned(),
            arch: Arch::X86_64,
            physical_cores: 8,
            logical_cores: 16,
            max_clock_mhz: Some(4700),
            family: None,
            model_id: None,
            stepping: None,
        }),
        memory: Observed::ok(MemoryInfo { total_kib: 16_777_216, slots_total: Some(2), slots_used: Some(2) }),
        disks: Observed::ok(vec![PhysicalDisk {
            disk_index: 0,
            device_id: r"\\.\PHYSICALDRIVE0".to_owned(),
            model: "SSD 512G".to_owned(),
            serial_number: Some("SSD-1".to_owned()),
            interface_type: "NVMe".to_owned(),
            media_type: DiskMediaType::Nvme,
            size_kib: 500_000_000,
            smart_status: SmartStatus::Healthy,
            smart_detail: None,
            wear_percent: Some(1),
        }]),
        volumes: Observed::ok(vec![VolumeInfo {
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
        }]),
        tpm: Observed::ok(TpmInfo {
            present: true,
            enabled: TriState::Yes,
            activated: TriState::Yes,
            owned: TriState::Yes,
            spec_version: Some("2.0".to_owned()),
            manufacturer_id: None,
            firmware_version: None,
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
            edition: "Pro".to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::ok(OsActivation {
            status: ActivationStatus::Licensed,
            license_channel: LicenseChannel::Oem,
            description: None,
        }),
        join: Observed::ok(DirectoryJoin {
            kind: JoinKind::Workgroup,
            domain_name: None,
            entra_tenant_id: None,
            workgroup_name: Some("WORKGROUP".to_owned()),
        }),
        boot_time_ms: Observed::ok(1_700_000_000_000),
        pending_reboot: Observed::ok(PendingReboot {
            required: true,
            reasons: vec![PendingRebootReason::WindowsUpdate],
        }),
        timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::from([(
            "conpty".to_owned(),
            Capability { available: true, value: None, detail: None },
        )]),
    }))
}

fn sample_network() -> InventorySectionData {
    InventorySectionData::Network(Box::new(NetworkInventory {
        adapters: Observed::ok(vec![NetworkAdapter {
            name: "Ethernet0".to_owned(),
            description: None,
            mac_address: Some("00:11:22:33:44:55".to_owned()),
            kind: AdapterKind::Ethernet,
            status: AdapterStatus::Up,
            dhcp_enabled: Some(true),
            ipv4_addresses: vec!["192.0.2.10/24".to_owned()],
            ipv6_addresses: Vec::new(),
            gateways: vec!["192.0.2.1".to_owned()],
            dns_servers: vec!["192.0.2.2".to_owned()],
            metered: Some(false),
        }]),
    }))
}

fn sample_software(packages: Vec<SoftwarePackage>) -> InventorySectionData {
    InventorySectionData::Software(Box::new(SoftwareInventory {
        packages: Observed::ok(packages),
        unloaded_profiles: UnloadedProfilesSummary {
            status: ObservationStatus::Ok,
            scanned_count: 1,
            failed_count: 0,
            detail: None,
        },
    }))
}

fn sample_services(svc_name: &str) -> InventorySectionData {
    InventorySectionData::Services(Box::new(ServicesInventory {
        services: Observed::ok(vec![ServiceInfo {
            name: svc_name.to_owned(),
            display_name: format!("Display {svc_name}"),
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
            enabled: Some(true),
            source: AccountSource::LocalSam,
        }]),
        signed_in_users: Observed::ok(vec![SignedInUser {
            username: "alice".to_owned(),
            domain: None,
            sid: Some("S-1-5-21-1-1001".to_owned()),
            session_kind: SessionKind::Console,
            session_state: SessionState::Active,
            logon_time_ms: None,
        }]),
        last_signed_in_user: Observed::ok(LastSignedInRecord {
            user: Some(LastSignedInUser {
                username: "alice".to_owned(),
                domain: None,
                sid: Some("S-1-5-21-1-1001".to_owned()),
                last_logon_ms: None,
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
            certificates_present: TriState::No,
            servicing_status: SecureBootServicingStatus::NotStarted,
            error_code: None,
            detail: None,
        },
    }))
}

#[test]
fn p1_6b_device_with_no_inventory_dropped_chunk_duplicates_stale_and_offline_reads() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin_acct = world.operator("inv-admin", true).await;
        let admin = world.session(&admin_acct).await;
        let tenant = world.tenant(&admin, "Acme Corp").await;
        let (_, device_id, key) = enroll_device(world, &admin, &tenant, "HQ", "ws-empty", 0x11).await;

        // 1. Device with NO inventory yet (P1.6b criterion + MT-107).
        let empty_inv = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory"), Some(&admin), None)
            .await;
        assert_eq!(empty_inv.status, 200, "{}", empty_inv.text());
        let inv: DeviceInventory = serde_json::from_slice(&empty_inv.body).expect("DeviceInventory");
        assert_eq!(inv.device_id, device_id);
        assert!(!inv.connected);
        assert!(inv.hardware.is_none() && inv.os.is_none() && inv.network.is_none());
        assert!(inv.software.is_none() && inv.services.is_none() && inv.accounts.is_none() && inv.readiness.is_none());

        let empty_sec = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory/services"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(empty_sec.status, 200);
        let sec: DeviceInventorySection = serde_json::from_slice(&empty_sec.body).expect("section");
        assert_eq!(sec.section, InventorySection::Services);
        assert!(sec.snapshot.is_none());

        // Invalid section name -> 404 not_found (MT-107).
        let bad_sec = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory/bogus"), Some(&admin), None)
            .await;
        assert_eq!(bad_sec.status, 404);

        let empty_hist = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory/hardware/history"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(empty_hist.status, 200);
        let hist_page: Page<InventoryHistoryEntry> = serde_json::from_slice(&empty_hist.body).expect("history page");
        assert!(hist_page.items.is_empty() && hist_page.next_cursor.is_none());

        // 2. Connect agent WITHOUT `inventory.v1`: unsolicited `inventory.chunk` gets `error` `not_allowed`
        //    and connection stays open (PR-167, IN-15).
        let (mut ws_no_inv, seq_no_inv) = connect_agent(world, &device_id, &key, &[START_GRANT_FEATURE]).await;
        let hw1_data = sample_hardware("SN-1");
        let hw1_chunks =
            split_section(&hw1_data, 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 32_768).expect("split");
        ws_no_inv.send_agent_frame(seq_no_inv, None, AgentFrame::InventoryChunk(hw1_chunks[0].clone())).await;
        let err_frame = ws_no_inv.recv_server_frame().await;
        assert_eq!(err_frame.re, Some(seq_no_inv));
        assert!(matches!(err_frame.frame, ServerFrame::Error(ref e) if e.code == ErrorFrame::NOT_ALLOWED));
        drop(ws_no_inv);
        until("ws_no_inv unregistered", || world.state().0.channels.connection_info(&device_id).is_none()).await;

        // 3. Reconnect WITH `inventory.v1`: test dropped chunk, out-of-order reassembly, duplicate chunk!
        let (mut ws, mut seq) = connect_agent(world, &device_id, &key, &[START_GRANT_FEATURE, INVENTORY_FEATURE]).await;
        let mut pkgs = Vec::new();
        for i in 0..30u32 {
            pkgs.push(SoftwarePackage {
                name: format!("Contoso Tool {i:02}"),
                version: format!("1.{i}.0"),
                publisher: Some("Contoso".to_owned()),
                install_date_ms: None,
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            });
        }
        let sw1 = sample_software(pkgs);
        let sw_chunks =
            split_section(&sw1, 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 1_024).expect("split");
        assert!(sw_chunks.len() >= 4, "expected >=4 chunks, got {}", sw_chunks.len());
        let n_chunks = sw_chunks.len();

        // Send chunk 0 -> missing [1..n]
        let ack0 = send_chunk_and_read_ack(&mut ws, &mut seq, sw_chunks[0].clone()).await;
        assert_eq!(ack0.status, InventoryAckStatus::ChunkReceived);
        assert_eq!(ack0.missing_chunks, (1..u16::try_from(n_chunks).expect("u16")).collect::<Vec<_>>());

        // Drop chunk 1 for now; send chunks 2..n out of order, plus a duplicate of chunk 2!
        for chunk in sw_chunks.iter().skip(2) {
            let ack = send_chunk_and_read_ack(&mut ws, &mut seq, chunk.clone()).await;
            assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
            assert!(ack.missing_chunks.contains(&1), "chunk 1 must still be missing");
        }
        // Duplicate chunk 2 is idempotent and still asks only for [1].
        let ack_dup = send_chunk_and_read_ack(&mut ws, &mut seq, sw_chunks[2].clone()).await;
        assert_eq!(ack_dup.status, InventoryAckStatus::ChunkReceived);
        assert_eq!(ack_dup.missing_chunks, vec![1]);

        // Now deliver the dropped chunk 1 -> completes and commits!
        let ack_done = send_chunk_and_read_ack(&mut ws, &mut seq, sw_chunks[1].clone()).await;
        assert_eq!(ack_done.status, InventoryAckStatus::Accepted);
        assert_eq!(ack_done.accepted_generation, Some(1));

        // 4. Duplicate section (same gen 1, same hash) -> `unchanged`, writes nothing!
        let ack_repeat = send_chunk_and_read_ack(&mut ws, &mut seq, sw_chunks[0].clone()).await;
        assert_eq!(ack_repeat.status, InventoryAckStatus::Unchanged);
        assert_eq!(ack_repeat.accepted_generation, Some(1));

        // 5. Commit all remaining 6 sections so every section is populated.
        for data in [
            sample_hardware("SN-1"),
            sample_os("ws-empty"),
            sample_network(),
            sample_services("Spooler"),
            sample_accounts(),
            sample_readiness(),
        ] {
            let chunks =
                split_section(&data, 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 32_768).expect("split");
            let ack = send_chunk_and_read_ack(&mut ws, &mut seq, chunks[0].clone()).await;
            assert_eq!(ack.status, InventoryAckStatus::Accepted);
        }

        // 6. Advance `hardware` to gen 2 (SN-2), then test older generation (gen 1) -> `stale`,
        //    equal gen 2 with different hash -> `stale`, and gen 3 with SAME hash as gen 2 -> `unchanged`
        //    with NO duplicate history entry!
        let hw2 = sample_hardware("SN-2");
        let hw2_chunks =
            split_section(&hw2, 2, world.now_ms() + 1_000, InventoryTimeSource::ServerEstimate, 32_768).expect("split");
        let ack_hw2 = send_chunk_and_read_ack(&mut ws, &mut seq, hw2_chunks[0].clone()).await;
        assert_eq!(ack_hw2.status, InventoryAckStatus::Accepted);
        let hw2_sha = hw2_chunks[0].section_sha256;

        let ack_old = send_chunk_and_read_ack(&mut ws, &mut seq, hw1_chunks[0].clone()).await;
        assert_eq!(ack_old.status, InventoryAckStatus::Stale);
        assert_eq!(ack_old.accepted_generation, Some(2));
        assert_eq!(ack_old.accepted_sha256, Some(hw2_sha));

        let hw2_conflict = split_section(
            &sample_hardware("SN-CONFLICT"),
            2,
            world.now_ms() + 2_000,
            InventoryTimeSource::ServerEstimate,
            32_768,
        )
        .expect("split");
        let ack_conf = send_chunk_and_read_ack(&mut ws, &mut seq, hw2_conflict[0].clone()).await;
        assert_eq!(ack_conf.status, InventoryAckStatus::Stale);
        assert_eq!(ack_conf.accepted_generation, Some(2));
        assert_eq!(ack_conf.accepted_sha256, Some(hw2_sha));

        // Newer generation (gen 3) with SAME hash as gen 2 (A -> B -> A) -> unchanged, updates gen to 3,
        // no new history entry!
        let hw3_same = split_section(&hw2, 3, world.now_ms() + 5_000, InventoryTimeSource::DeviceWallClock, 32_768)
            .expect("split");
        let ack_same = send_chunk_and_read_ack(&mut ws, &mut seq, hw3_same[0].clone()).await;
        assert_eq!(ack_same.status, InventoryAckStatus::Unchanged);
        assert_eq!(ack_same.accepted_generation, Some(3));

        // Corrupt hash on gen 4 -> rejected `hash_mismatch`.
        let mut corrupt = split_section(
            &sample_hardware("SN-4"),
            4,
            world.now_ms() + 6_000,
            InventoryTimeSource::ServerEstimate,
            32_768,
        )
        .expect("split")
        .remove(0);
        corrupt.section_sha256 = Sha256Hex([0xff; 32]);
        let ack_corrupt = send_chunk_and_read_ack(&mut ws, &mut seq, corrupt).await;
        assert_eq!(ack_corrupt.status, InventoryAckStatus::Rejected);
        assert_eq!(ack_corrupt.reason, Some(InventoryRejectReason::HashMismatch));

        // 7. Disconnect the device and flush presence so it is OFFLINE, then verify API STILL serves last
        //    observation across all 7 sections and exact 2-entry history for `hardware`!
        drop(ws);
        until("device disconnected", || world.state().0.channels.connection_info(&device_id).is_none()).await;
        let _ =
            world.state().0.presence.flush_once(&world.db, world.state().0.clock.monotonic_ms()).await.expect("flush");

        let off_inv = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory"), Some(&admin), None)
            .await;
        assert_eq!(off_inv.status, 200);
        let inv: DeviceInventory = serde_json::from_slice(&off_inv.body).expect("offline inventory");
        assert!(!inv.connected, "device must show offline");
        assert_eq!(inv.hardware.as_ref().expect("hw").generation, 3);
        assert_eq!(inv.hardware.as_ref().expect("hw").time_source, InventoryTimeSource::DeviceWallClock);
        assert_eq!(inv.hardware.as_ref().expect("hw").data.serial_number.value.as_deref(), Some("SN-2"));
        assert!(inv.os.is_some() && inv.network.is_some() && inv.software.is_some());
        assert_eq!(inv.services.as_ref().expect("svc").data.services.value.as_ref().expect("v")[0].name, "Spooler");
        assert!(inv.accounts.is_some() && inv.readiness.is_some());

        let hw_hist = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/devices/{device_id}/inventory/hardware/history"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(hw_hist.status, 200);
        let hist: Page<InventoryHistoryEntry> = serde_json::from_slice(&hw_hist.body).expect("hw hist");
        // Only gen 2 and gen 1 (gen 3 had identical hash to gen 2 -> no duplicate history row!).
        assert_eq!(hist.items.iter().map(|e| e.generation).collect::<Vec<_>>(), vec![2, 1]);

        let verified = verify_audit_chains(&world.database.migration_url()).await.expect("verify chains");
        assert!(verified.iter().all(|c| c.problem.is_none()));
        owned.stop().await;
    });
}

#[test]
fn p1_6b_pr_165_global_assembly_cap_and_timeout_release_slots_and_allow_single_chunk() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            inventory_assemblies_in_flight: 2,
            inventory_assembly_timeout: Duration::from_millis(180),
            channel_hello_min_interval: Duration::ZERO,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let admin_acct = world.operator("cap-admin", true).await;
        let admin = world.session(&admin_acct).await;
        let tenant = world.tenant(&admin, "Cap Corp").await;
        let (_, d1, k1) = enroll_device(world, &admin, &tenant, "HQ", "dev-1", 0x21).await;
        let (_, d2, k2) = enroll_device(world, &admin, &tenant, "HQ", "dev-2", 0x22).await;
        let (_, d3, k3) = enroll_device(world, &admin, &tenant, "HQ", "dev-3", 0x23).await;

        let (mut ws1, mut s1) = connect_agent(world, &d1, &k1, &[INVENTORY_FEATURE]).await;
        let (mut ws2, mut s2) = connect_agent(world, &d2, &k2, &[INVENTORY_FEATURE]).await;
        let (mut ws3, mut s3) = connect_agent(world, &d3, &k3, &[INVENTORY_FEATURE]).await;

        let multi =
            split_section(&sample_hardware("SN-MULTI"), 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 256)
                .expect("split");
        assert!(multi.len() >= 2);

        // D1 and D2 each consume 1 of the 2 global assembly slots.
        assert_eq!(
            send_chunk_and_read_ack(&mut ws1, &mut s1, multi[0].clone()).await.status,
            InventoryAckStatus::ChunkReceived
        );
        assert_eq!(
            send_chunk_and_read_ack(&mut ws2, &mut s2, multi[0].clone()).await.status,
            InventoryAckStatus::ChunkReceived
        );

        // D3 multi-chunk is rejected `assembly_busy` because 2/2 slots are full (PR-165).
        let busy = send_chunk_and_read_ack(&mut ws3, &mut s3, multi[0].clone()).await;
        assert_eq!(busy.status, InventoryAckStatus::Rejected);
        assert_eq!(busy.reason, Some(InventoryRejectReason::AssemblyBusy));

        // D3 single-chunk STILL succeeds while all global multi-chunk slots are full (PR-165)!
        let single = split_section(&sample_network(), 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 32_768)
            .expect("split");
        assert_eq!(single.len(), 1);
        let ok_single = send_chunk_and_read_ack(&mut ws3, &mut s3, single[0].clone()).await;
        assert_eq!(ok_single.status, InventoryAckStatus::Accepted);

        // Wait past the 180 ms assembly deadline while D1 and D2 stay silent -> timer automatically releases slots!
        until("assembly slots released after deadline", || {
            world.state().0.inventory_assemblies.available_permits() == 2
        })
        .await;

        // Now D3 acquires a slot and completes its multi-chunk section cleanly.
        for (idx, chunk) in multi.iter().enumerate() {
            let ack = send_chunk_and_read_ack(&mut ws3, &mut s3, chunk.clone()).await;
            if idx + 1 < multi.len() {
                assert_eq!(ack.status, InventoryAckStatus::ChunkReceived);
            } else {
                assert_eq!(ack.status, InventoryAckStatus::Accepted);
            }
        }

        // Subsequent `hello` dropping `inventory.v1` drops any in-flight assembly and releases its permit immediately.
        let multi2 =
            split_section(&sample_hardware("SN-MULTI-2"), 2, world.now_ms(), InventoryTimeSource::ServerEstimate, 256)
                .expect("split");
        assert_eq!(
            send_chunk_and_read_ack(&mut ws1, &mut s1, multi2[0].clone()).await.status,
            InventoryAckStatus::ChunkReceived
        );
        assert_eq!(world.state().0.inventory_assemblies.available_permits(), 1);
        ws1.send_agent_frame(s1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
        s1 += 1;
        until("hello without inventory.v1 released assembly permit", || {
            world.state().0.inventory_assemblies.available_permits() == 2
        })
        .await;
        let rejected_seq = s1;
        ws1.send_agent_frame(rejected_seq, None, AgentFrame::InventoryChunk(multi2[1].clone())).await;
        let err_frame = ws1.recv_server_frame().await;
        assert_eq!(err_frame.re, Some(rejected_seq));
        assert!(
            matches!(err_frame.frame, ServerFrame::Error(ErrorFrame { ref code, .. }) if code == ErrorFrame::NOT_ALLOWED),
            "expected not_allowed after hello dropped inventory.v1, got {:?}",
            err_frame.frame
        );

        drop(ws1);
        drop(ws2);
        drop(ws3);
        owned.stop().await;
    });
}

async fn upload_sw(world: &World, dev: &Id, key: &SigningKey, pkgs: Vec<SoftwarePackage>) -> TestWsClient {
    let (mut ws, mut seq) = connect_agent(world, dev, key, &[INVENTORY_FEATURE]).await;
    let chunks = split_section(&sample_software(pkgs), 1, world.now_ms(), InventoryTimeSource::ServerEstimate, 32_768)
        .expect("split");
    let ack = send_chunk_and_read_ack(&mut ws, &mut seq, chunks[0].clone()).await;
    assert_eq!(ack.status, InventoryAckStatus::Accepted);
    ws
}

#[test]
fn p1_6b_tenant_scoped_history_version_search_revocation_and_archive() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin_acct = world.operator("scope-admin", true).await;
        let admin = world.session(&admin_acct).await;
        let tenant_a = world.tenant(&admin, "Tenant Alpha").await;
        let tenant_b = world.tenant(&admin, "Tenant Beta").await;

        let auditor_a = world.operator("auditor-a", false).await;
        let auditor_b = world.operator("auditor-b", false).await;
        world.give(&tenant_a, &admin_acct, &auditor_a, Role::Auditor).await;
        world.give(&tenant_b, &admin_acct, &auditor_b, Role::Auditor).await;
        let aud_a_sess = world.session(&auditor_a).await;
        let aud_b_sess = world.session(&auditor_b).await;

        // Enroll two devices in Tenant A (across two sites) and one device in Tenant B.
        let (site_a1, dev_a1, key_a1) = enroll_device(world, &admin, &tenant_a, "Branch 1", "alpha-pc-1", 0x31).await;
        let (site_a2, dev_a2, key_a2) = enroll_device(world, &admin, &tenant_a, "Branch 2", "alpha-pc-2", 0x32).await;
        let (_, dev_b1, key_b1) = enroll_device(world, &admin, &tenant_b, "Beta HQ", "beta-pc-1", 0x33).await;

        let pkg = |name: &str, version: &str| SoftwarePackage {
            name: name.to_owned(),
            version: version.to_owned(),
            publisher: Some("Vendor".to_owned()),
            install_date_ms: None,
            scope: SoftwareScope::Machine,
            arch: SoftwareArch::X86_64,
            source: SoftwareSource::Msi,
            account_name: None,
            account_sid: None,
        };
        let mut ws_a1 = upload_sw(
            world,
            &dev_a1,
            &key_a1,
            vec![pkg("Google Chrome", "130.0.1"), pkg("Visual C++ 100%_Runtime", "14.40+rc1")],
        )
        .await;
        let ws_a2 = upload_sw(world, &dev_a2, &key_a2, vec![pkg("Google Chrome", "131.0.2")]).await;
        let ws_b1 = upload_sw(world, &dev_b1, &key_b1, vec![pkg("Google Chrome", "130.0.1")]).await;

        // 1. Tenant isolation: Auditor A sees ONLY Tenant A's Chrome hits (2 rows), never Tenant B's!
        let sw_a = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/inventory/software?name=chrome"), Some(&aud_a_sess), None)
            .await;
        assert_eq!(sw_a.status, 200, "{}", sw_a.text());
        let hits: Page<SoftwareSearchHit> = serde_json::from_slice(&sw_a.body).expect("hits");
        assert_eq!(hits.items.len(), 2);
        assert!(hits.items.iter().all(|h| h.device_id == dev_a1 || h.device_id == dev_a2));
        assert_eq!(hits.items[0].package.version, "130.0.1");
        assert_eq!(hits.items[0].site_name, "Branch 1");
        assert_eq!(hits.items[1].package.version, "131.0.2");
        assert_eq!(hits.items[1].site_name, "Branch 2");

        // Search by installed version (MT-107 + P1.6b criterion): matches ONLY 131.0.2 on dev_a2!
        let by_ver = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/inventory/software?version=131.0"),
                Some(&aud_a_sess),
                None,
            )
            .await;
        assert_eq!(by_ver.status, 200);
        let ver_hits: Page<SoftwareSearchHit> = serde_json::from_slice(&by_ver.body).expect("ver hits");
        assert_eq!(ver_hits.items.len(), 1);
        assert_eq!(ver_hits.items[0].device_id, dev_a2);

        // Search with percent-encoded spaces, `+`, `%`, `_` (MT-107).
        let special = world
            .call(
                "GET",
                &format!(
                    "/api/v1/tenants/{tenant_a}/inventory/software?name=Visual+C%2B%2B+100%25_Runtime&version=14.40%2Brc1&site_id={site_a1}"
                ),
                Some(&aud_a_sess),
                None,
            )
            .await;
        assert_eq!(special.status, 200, "{}", special.text());
        let sp_hits: Page<SoftwareSearchHit> = serde_json::from_slice(&special.body).expect("sp hits");
        assert_eq!(sp_hits.items.len(), 1);
        assert_eq!(sp_hits.items[0].device_id, dev_a1);

        // Site filter for Branch 2 returns only dev_a2.
        let by_site2 = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/inventory/software?site_id={site_a2}"),
                Some(&aud_a_sess),
                None,
            )
            .await;
        assert_eq!(by_site2.status, 200);
        let s2_hits: Page<SoftwareSearchHit> = serde_json::from_slice(&by_site2.body).expect("s2 hits");
        assert_eq!(s2_hits.items.len(), 1);
        assert_eq!(s2_hits.items[0].device_id, dev_a2);

        // Strict query validation: unknown parameter -> 400 bad_request.
        let bad_q = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/inventory/software?bogus=1"), Some(&aud_a_sess), None)
            .await;
        assert_eq!(bad_q.status, 400);

        // 2. Inventory history is strictly scoped to its tenant (404 on foreign tenant or foreign device).
        let foreign_t = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b1}/inventory/software/history"),
                Some(&aud_a_sess),
                None,
            )
            .await;
        assert_eq!(foreign_t.status, 404);
        let foreign_d = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_b1}/inventory/software/history"),
                Some(&aud_a_sess),
                None,
            )
            .await;
        assert_eq!(foreign_d.status, 404);

        // 3. Revoke dev_a1 -> live channel closes 4403, default software search excludes dev_a1,
        //    `include_revoked=true` includes dev_a1, and inventory/history stay readable (MT-109).
        let admin_fresh = world.session(&admin_acct).await;
        let rev = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_a1}/revoke"),
                Some(&admin_fresh),
                Some("{}"),
            )
            .await;
        assert_eq!(rev.status, 200, "{}", rev.text());
        assert_eq!(
            ws_a1.recv().await,
            ClientWsEvent::Closed { code: Some(close::REVOKED), reason: "revoked".to_owned() }
        );

        let active_only = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/inventory/software?name=chrome"), Some(&aud_a_sess), None)
            .await;
        let active_hits: Page<SoftwareSearchHit> = serde_json::from_slice(&active_only.body).expect("active");
        assert_eq!(active_hits.items.len(), 1);
        assert_eq!(active_hits.items[0].device_id, dev_a2);

        let with_revoked = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/inventory/software?name=chrome&include_revoked=true"),
                Some(&aud_a_sess),
                None,
            )
            .await;
        let all_hits: Page<SoftwareSearchHit> = serde_json::from_slice(&with_revoked.body).expect("all");
        assert_eq!(all_hits.items.len(), 2);

        // 4. Archive Tenant B -> super_admin still reads inventory & software (200), tenant role gets 404 (MT-7, MT-107).
        let arch =
            world.call("POST", &format!("/api/v1/tenants/{tenant_b}/archive"), Some(&admin_fresh), Some("{}")).await;
        assert_eq!(arch.status, 200, "{}", arch.text());

        let sa_read = world
            .call("GET", &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b1}/inventory"), Some(&admin), None)
            .await;
        assert_eq!(sa_read.status, 200);
        let sa_sw = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_b}/inventory/software?include_revoked=true"),
                Some(&admin),
                None,
            )
            .await;
        assert_eq!(sa_sw.status, 200);
        assert_eq!(serde_json::from_slice::<Page<SoftwareSearchHit>>(&sa_sw.body).expect("sw").items.len(), 1);

        let tb_denied = world
            .call("GET", &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b1}/inventory"), Some(&aud_b_sess), None)
            .await;
        assert_eq!(tb_denied.status, 404);
        let err: ApiError = serde_json::from_slice(&tb_denied.body).expect("ApiError");
        assert_eq!(err.error, "not_found");

        drop(ws_a2);
        drop(ws_b1);
        owned.stop().await;
    });
}

// PR-163 to PR-167. Missing either feature refuses the marker without losing the connection.
// A server missing the section uses ordinary assembly even when chunk zero bears a marker.
#[test]
fn pr_165_pr_167_daily_services_negotiation_and_assembly() {
    use ownrmm_proto::inventory::{DAILY_SERVICES_FEATURE, INVENTORY_CHUNK_BYTES, InventoryDailyServices};
    ownrmm_db::testing::run(async {
        for old_server in [false, true] {
            let mut bounds = Bounds {
                channel_hello_min_interval: Duration::ZERO,
                inventory_assemblies_in_flight: 1,
                ..roomy_bounds()
            };
            if old_server {
                bounds.channel_features = &[INVENTORY_FEATURE];
            }
            let Some(world) = World::start(bounds).await else { return };
            let admin = world.operator("daily", true).await;
            let cookie = world.session(&admin).await;
            let tenant = world.tenant(&cookie, "Services").await;
            let (_, device, key) = enroll_device(&world, &cookie, &tenant, "HQ", "daily", 0x73).await;
            let (mut ws, mut seq) = connect_agent(&world, &device, &key, &[]).await;
            let now = world.now_ms();
            let mut data = sample_services("Watched");
            let InventorySectionData::Services(services) = &mut data else { panic!() };
            let list = services.services.value.as_mut().expect("list");
            for i in 0..220 {
                let mut service = list[0].clone();
                service.name = format!("Before{i:03}");
                list.push(service);
            }
            let chunks = split_section(&data, 1, now, InventoryTimeSource::ServerEstimate, INVENTORY_CHUNK_BYTES)
                .expect("split");
            assert!(chunks.len() > 1);
            let both = &[INVENTORY_FEATURE, DAILY_SERVICES_FEATURE][..];
            let marker = || {
                AgentFrame::InventoryDailyServices(InventoryDailyServices { chunk: chunks[0].clone(), cycle_ms: now })
            };
            for features in [&[][..], &[DAILY_SERVICES_FEATURE], &[INVENTORY_FEATURE], both] {
                ws.send_agent_frame(seq, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
                seq += 1;
                ws.send_agent_frame(seq, None, marker()).await;
                let reply = ws.recv_server_frame().await;
                assert_eq!(reply.re, Some(seq));
                seq += 1;
                if features == both && !old_server {
                    assert!(matches!(
                        reply.frame,
                        ServerFrame::InventoryAck(InventoryAck { status: InventoryAckStatus::ChunkReceived, .. })
                    ));
                    assert_eq!(world.state().0.inventory_assemblies.available_permits(), 0);
                } else {
                    assert!(
                        matches!(reply.frame,ServerFrame::Error(ErrorFrame{code,..}) if code==ErrorFrame::NOT_ALLOWED)
                    );
                    assert_eq!(world.state().0.inventory_assemblies.available_permits(), 1);
                }
            }
            let mut last = None;
            for chunk in chunks.iter().skip(usize::from(!old_server)) {
                last = Some(send_chunk_and_read_ack(&mut ws, &mut seq, chunk.clone()).await.status);
            }
            assert_eq!(last, Some(InventoryAckStatus::Accepted));
            assert_eq!(world.state().0.inventory_assemblies.available_permits(), 1);
            if !old_server {
                let busy = split_section(&sample_hardware("busy"), 1, now, InventoryTimeSource::ServerEstimate, 256)
                    .expect("multi");
                assert_eq!(
                    send_chunk_and_read_ack(&mut ws, &mut seq, busy[0].clone()).await.status,
                    InventoryAckStatus::ChunkReceived
                );
                assert_eq!(world.state().0.inventory_assemblies.available_permits(), 0);
                ws.send_agent_frame(seq, None, marker()).await;
                let reply = ws.recv_server_frame().await;
                assert_eq!(reply.re, Some(seq));
                assert!(matches!(
                    reply.frame,
                    ServerFrame::InventoryAck(InventoryAck { status: InventoryAckStatus::Unchanged, .. })
                ));
                seq += 1;
                assert_eq!(world.state().0.inventory_assemblies.available_permits(), 0);
                for chunk in &busy[1..] {
                    last = Some(send_chunk_and_read_ack(&mut ws, &mut seq, chunk.clone()).await.status);
                }
                assert_eq!(last, Some(InventoryAckStatus::Accepted));
            }
            drop(ws);
            world.stop().await;
        }
    });
}
