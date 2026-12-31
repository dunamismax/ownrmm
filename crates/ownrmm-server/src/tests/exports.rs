//! Real-socket integration tests for `P3.3c` frozen-scope CSV and PDF 1.4 exports
//! (`docs/spec/multi-tenancy.md`, `MT-298` to `MT-303`; `docs/spec/patching.md`, `WU-101` to `WU-112`,
//! esp. `WU-109`; `docs/spec/defender-baseline.md`, `DF-56`, `DF-65`; `docs/spec/inventory.md`,
//! `IN-1` to `IN-14`; `docs/spec/threat-model.md`, `TM-24`, `TM-34`, `TM-35`, `TM-36`).

use std::collections::BTreeMap;
use std::sync::Arc;

use ownrmm_db::platform::{OperatorChange, PlatformTx};
use ownrmm_db::{
    CommitInventoryInput, CommitPatchReportInput, CommitPatchReportOutcome, CommitPolicyReportInput, Hold, NewDecision,
    NewDevice, NewJob, PolicyTarget, Role, SaveCompiledPolicyInput, TenantScope, UpdateException,
};
use ownrmm_policy::export_csv::{format_utc_iso_ms, parse_strict_csv};
use ownrmm_policy::export_pdf::{FORBIDDEN_PDF_FONT_TOKENS, FORBIDDEN_PDF_TOKENS, verify_and_extract_pdf};
use ownrmm_policy::{CalendarDate, LIFECYCLE_TABLE_VERSION, WINDOWS_10_ESU_YEARS};
use ownrmm_proto::api::{
    ApiError, DefenderComplianceMatrixResponse, DevicePatchHistoryResponse, DeviceRing, Interpreter,
    PatchComplianceDevicesResponse, PatchComplianceSummaryResponse, PatchDeviceState, PatchLatencyTargetsResponse,
    PatchServicingStatus, PendingRebootsResponse,
};
use ownrmm_proto::channel::Timezone;
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex, sha256};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, AdapterKind, AdapterStatus, AssemblyOutcome, BiosInfo, BitLockerConversionStatus,
    BitLockerLockStatus, BitLockerProtectionStatus, BitLockerVolume, CpuInfo, DiskMediaType, EsuReadiness, EsuStatus,
    FirmwareInfo, FirmwareKind, HardwareInventory, INVENTORY_ASSEMBLY_TIMEOUT_MS, InventorySectionData,
    InventoryTimeSource, LastSignedInRecord, LocalAdmin, MemoryInfo, NetworkAdapter, NetworkInventory,
    ObservationStatus, Observed, OsDetail, OsInventory, PendingReboot, PendingRebootReason, PhysicalDisk,
    PrincipalType, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory, SectionAssembler, SecureBoot2023Readiness,
    SecureBootServicingStatus, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, SmartStatus,
    SoftwareArch, SoftwareInventory, SoftwarePackage, SoftwareScope, SoftwareSource, TpmInfo, TriState,
    UnloadedProfilesSummary, VolumeInfo, Windows11Checks, Windows11Readiness, split_section,
};
use ownrmm_proto::json::{self, Value};
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{DEFENDER_FAMILY, SchemaVersion, UpdateDecision, UpdateKey};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, PolicyOwner, PolicyReport, PolicySettingReport,
};
use tokio::sync::Barrier;

use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;
use crate::exports::ExportHook;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

fn eval_now_ms() -> u64 {
    let days = CalendarDate::new(2026, 6, 15).days_since_epoch();
    u64::try_from(days).expect("positive days") * DAY_MS + 12 * HOUR_MS
}

fn srv_moment(at_ms: u64) -> Moment {
    Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate }
}

fn wu_source() -> PatchSource {
    PatchSource { kind: SourceKind::WindowsUpdate, service_id: Some(Id::from_bytes([0x71; 16])) }
}

async fn create_site(world: &World, scope: &TenantScope, name: &str) -> Id {
    let id = new_id().expect("site id");
    let mut tx = scope.begin(&world.db).await.expect("begin site");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    tx.create_site(&id, name, world.now_ms(), 500).await.expect("create_site");
    tx.commit().await.expect("commit site");
    id
}

async fn seed_device(
    world: &World,
    scope: &TenantScope,
    site_id: &Id,
    hostname: &str,
    ring: DeviceRing,
    key_byte: u8,
    enrolled_ms: u64,
) -> Id {
    let id = new_id().expect("device id");
    let mut pk = [0u8; 32];
    pk[0] = key_byte;
    pk[15] = key_byte.wrapping_mul(17).wrapping_add(3);
    let mut tx = scope.begin(&world.db).await.expect("begin dev");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    assert!(
        tx.insert_device(&NewDevice {
            id: id.clone(),
            site: site_id.clone(),
            public_key: pk,
            enrollment_token: None,
            enrolled_ms,
            hostname: Some(hostname.to_owned()),
            os_family: Some(OsFamily::Windows),
            os_version: Some("10.0.26100".to_owned()),
            arch: Some(Arch::X86_64),
            agent_version: Some("0.1.0".to_owned()),
        })
        .await
        .expect("insert_device")
    );
    if ring != DeviceRing::Standard {
        tx.update_device_placement(&id, site_id, ring, &[]).await.expect("set ring");
    }
    tx.commit().await.expect("commit dev");
    id
}

fn make_os_inventory(
    hostname: &str,
    name: &str,
    build: &str,
    display_version: &str,
    edition: &str,
    pending_reboot: bool,
) -> OsInventory {
    OsInventory {
        hostname: hostname.to_owned(),
        os: OsDetail {
            family: OsFamily::Windows,
            name: name.to_owned(),
            version: format!("10.0.{build}"),
            display_version: Some(display_version.to_owned()),
            build: build.to_owned(),
            ubr: Some(5000),
            edition: edition.to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::unavailable(None),
        join: Observed::unavailable(None),
        boot_time_ms: Observed::ok(1_780_000_000_000),
        pending_reboot: Observed::ok(PendingReboot {
            required: pending_reboot,
            reasons: if pending_reboot { vec![PendingRebootReason::WindowsUpdate] } else { Vec::new() },
        }),
        timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::new(),
    }
}

fn make_hardware_inventory(
    manufacturer: &str,
    model: &str,
    serial: &str,
    bitlocker_on: bool,
    tpm_present: bool,
) -> HardwareInventory {
    HardwareInventory {
        manufacturer: Observed::ok(manufacturer.to_owned()),
        model: Observed::ok(model.to_owned()),
        serial_number: Observed::ok(serial.to_owned()),
        bios: Observed::ok(BiosInfo { vendor: "Vendor".to_owned(), version: "1.0".to_owned(), release_date_ms: None }),
        cpu: Observed::ok(CpuInfo {
            name: "Intel Xeon E-2388G".to_owned(),
            manufacturer: "Intel".to_owned(),
            arch: Arch::X86_64,
            physical_cores: 8,
            logical_cores: 16,
            max_clock_mhz: Some(3200),
            family: None,
            model_id: None,
            stepping: None,
        }),
        memory: Observed::ok(MemoryInfo { total_kib: 16 * 1024 * 1024, slots_total: Some(2), slots_used: Some(2) }),
        disks: Observed::ok(vec![PhysicalDisk {
            disk_index: 0,
            device_id: "disk0".to_owned(),
            model: "NVMe-1".to_owned(),
            serial_number: Some("DISK-SER-01".to_owned()),
            interface_type: "NVMe".to_owned(),
            media_type: DiskMediaType::Nvme,
            size_kib: 500_000_000,
            smart_status: SmartStatus::Healthy,
            smart_detail: None,
            wear_percent: Some(2),
        }]),
        volumes: Observed::ok(vec![VolumeInfo {
            mount: "C:\\".to_owned(),
            filesystem: Some("NTFS".to_owned()),
            total_kib: 499_000_000,
            bitlocker: Observed::ok(BitLockerVolume {
                conversion_status: if bitlocker_on {
                    BitLockerConversionStatus::FullyEncrypted
                } else {
                    BitLockerConversionStatus::FullyDecrypted
                },
                protection_status: if bitlocker_on {
                    BitLockerProtectionStatus::On
                } else {
                    BitLockerProtectionStatus::Off
                },
                encryption_method: Some("XtsAes256".to_owned()),
                encryption_percentage: Some(if bitlocker_on { 100 } else { 0 }),
                lock_status: BitLockerLockStatus::Unlocked,
            }),
        }]),
        tpm: Observed::ok(TpmInfo {
            present: tpm_present,
            enabled: if tpm_present { TriState::Yes } else { TriState::No },
            activated: if tpm_present { TriState::Yes } else { TriState::No },
            owned: TriState::Unknown,
            spec_version: if tpm_present { Some("2.0".to_owned()) } else { None },
            manufacturer_id: None,
            firmware_version: None,
        }),
        firmware: Observed::ok(FirmwareInfo {
            kind: FirmwareKind::Uefi,
            secure_boot_capable: TriState::Yes,
            secure_boot_enabled: TriState::Yes,
        }),
    }
}

fn make_readiness_inventory(esu: EsuReadiness) -> ReadinessInventory {
    let na = || ReadinessCheck { status: ReadinessCheckStatus::NotApplicable, observed: None, detail: None };
    ReadinessInventory {
        windows_11: Windows11Readiness {
            applicable: false,
            eligible: TriState::NotApplicable,
            checks: Windows11Checks {
                tpm_2_0: na(),
                uefi_secure_boot: na(),
                cpu_supported: na(),
                memory_4gib: na(),
                storage_64gb: na(),
            },
            detail: None,
        },
        esu,
        secure_boot_2023: SecureBoot2023Readiness {
            firmware_capable: TriState::Yes,
            certificates_present: TriState::No,
            servicing_status: SecureBootServicingStatus::InProgress,
            error_code: None,
            detail: None,
        },
    }
}

async fn store_inventory_section(
    world: &World,
    scope: &TenantScope,
    device_id: &Id,
    data: InventorySectionData,
    at_ms: u64,
) {
    let chunks = split_section(&data, 1, at_ms, InventoryTimeSource::ServerEstimate, 32_768).expect("split");
    let mut assembler = SectionAssembler::new();
    let mut done = None;
    for chunk in chunks {
        done = Some(assembler.accept_chunk(chunk, None, at_ms, INVENTORY_ASSEMBLY_TIMEOUT_MS, true));
    }
    let completed = match done.expect("outcome") {
        AssemblyOutcome::Complete(c) => *c,
        other => panic!("expected Complete, got {other:?}"),
    };
    let software_row_ids: Vec<Id> = match &completed.data {
        InventorySectionData::Software(sw) => sw
            .packages
            .value
            .as_ref()
            .map_or_else(Vec::new, |pkgs| (0..pkgs.len()).map(|_| new_id().expect("id")).collect()),
        _ => Vec::new(),
    };
    let mut tx = scope.begin(&world.db).await.expect("begin inv");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    tx.commit_inventory_section(&CommitInventoryInput {
        current_row_id: new_id().expect("id"),
        history_row_id: new_id().expect("id"),
        device_id: device_id.clone(),
        completed: &completed,
        software_row_ids: &software_row_ids,
        received_at_ms: at_ms,
        history_limit: 100,
    })
    .await
    .expect("commit_inventory_section");
    tx.commit().await.expect("commit inv");
}

async fn store_patch_report(
    world: &World,
    scope: &TenantScope,
    device_id: &Id,
    report: &PatchReport,
    received_ms: u64,
) {
    let row_id = new_id().expect("row id");
    let outcome_row_ids: Vec<Id> = (0..report.outcomes.len()).map(|_| new_id().expect("outcome id")).collect();
    let mut tx = scope.begin(&world.db).await.expect("begin pr");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let out = tx
        .commit_patch_report(&CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_row_ids,
            device_id,
            report,
            received_at_ms: received_ms,
        })
        .await
        .expect("commit_patch_report");
    assert!(matches!(out, CommitPatchReportOutcome::Accepted { .. }), "got {out:?}");
    tx.commit().await.expect("commit pr");
}

fn compiled_defender_doc() -> (Vec<u8>, [u8; 32]) {
    let val = Value::Object(BTreeMap::from([(
        "families".to_owned(),
        Value::Object(BTreeMap::from([(
            DEFENDER_FAMILY.to_owned(),
            Value::Object(BTreeMap::from([
                ("schema_version".to_owned(), Value::Int(1)),
                (
                    "settings".to_owned(),
                    Value::Object(BTreeMap::from([(
                        "drift_interval_minutes".to_owned(),
                        Value::Object(BTreeMap::from([("value".to_owned(), Value::Int(30))])),
                    )])),
                ),
            ])),
        )])),
    )]));
    let bytes = json::to_canonical(&val);
    let hash = sha256(&bytes);
    (bytes, hash)
}

async fn store_defender_report(
    world: &World,
    scope: &TenantScope,
    device_id: &Id,
    compliant: bool,
    at_ms: u64,
    sequence: u64,
) {
    let (doc_bytes, hash) = compiled_defender_doc();
    let mut tx = scope.begin(&world.db).await.expect("begin compiled");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let (global_policy_version, builtin_policy_version) =
        match tx.lock_device_for_recompile(device_id).await.expect("lock device") {
            ownrmm_db::RecompileDeviceCheck::Due { global_policy_version, builtin_policy_version }
            | ownrmm_db::RecompileDeviceCheck::AlreadyCurrent {
                global_policy_version, builtin_policy_version, ..
            } => (global_policy_version, builtin_policy_version),
            ownrmm_db::RecompileDeviceCheck::RevokedOrMissing => {
                panic!("store_defender_report called for revoked or missing device")
            }
        };
    tx.save_compiled_policy(&SaveCompiledPolicyInput {
        row_id: new_id().expect("compiled row id"),
        device_id: device_id.clone(),
        sha256: hash,
        document: &doc_bytes,
        unsupported_families: &[],
        global_policy_version,
        builtin_policy_version,
        compiled_ms: at_ms,
    })
    .await
    .expect("save compiled");
    tx.commit().await.expect("commit compiled");

    let mut settings = BTreeMap::new();
    settings.insert(
        "realtime_protection".to_owned(),
        PolicySettingReport {
            state: if compliant { ComplianceState::Compliant } else { ComplianceState::DefenderOff },
            reason: if compliant { None } else { Some("service_stopped".to_owned()) },
            owner: None,
            desired: Some(Value::Bool(true)),
            actual: Some(Value::Bool(compliant)),
            unmet_dependencies: Vec::new(),
        },
    );
    if !compliant {
        settings.insert(
            "network_protection".to_owned(),
            PolicySettingReport {
                state: ComplianceState::ManagedElsewhere,
                reason: Some("gpo_override".to_owned()),
                owner: Some(PolicyOwner::GroupPolicy),
                desired: Some(Value::Str("block".to_owned())),
                actual: Some(Value::Str("audit".to_owned())),
                unmet_dependencies: Vec::new(),
            },
        );
    }
    let report = PolicyReport {
        report_id: new_id().expect("rep id"),
        family: DEFENDER_FAMILY.to_owned(),
        schema_version: SchemaVersion::new(1, 0),
        policy_sha256: Some(Sha256Hex(hash)),
        sequence,
        collected_at_ms: at_ms,
        time_source: InventoryTimeSource::ServerEstimate,
        collected_offline: false,
        defender: Some(DefenderReportObservation {
            running_mode: if compliant { DefenderRunningMode::Active } else { DefenderRunningMode::Off },
            raw_running_mode: Some("Normal".to_owned()),
            disable_antispyware_gpo: Some(false),
            tamper_protected: Some(compliant),
            tamper_protection_source: Some("ATP".to_owned()),
            signature_age_hours: Some(2),
            signature_never_updated: false,
            signature_version: Some("1.421.100.0".to_owned()),
            product_version: Some("4.18.25010.11".to_owned()),
            engine_version: Some("1.1.25010.7".to_owned()),
            managed_defender_product_type: Some(6),
            controlled_configuration_state: None,
            security_center_available: Some(true),
            registered_antivirus: Vec::new(),
            unmanaged_asr_rules: BTreeMap::new(),
            unlisted_exclusions: BTreeMap::new(),
        }),
        settings,
        raised_settings: Vec::new(),
    };
    let compliance_row_ids: Vec<Id> = (0..report.settings.len()).map(|_| new_id().expect("comp row")).collect();
    let mut tx = scope.begin(&world.db).await.expect("begin def rep");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    tx.commit_policy_report(&CommitPolicyReportInput {
        report_row_id: new_id().expect("row"),
        device_id: device_id.clone(),
        report: &report,
        compliance_row_ids: &compliance_row_ids,
        received_at_ms: at_ms,
    })
    .await
    .expect("commit_policy_report");
    tx.commit().await.expect("commit def rep");
}

fn make_offered_update(
    update_id: Id,
    kb: u32,
    title: &str,
    severity: Option<PatchSeverity>,
    release_ms: u64,
) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(update_id, 1).expect("id"),
        kbs: KbNumbers { numbers: vec![kb], truncated: false },
        title: title.to_owned(),
        classification: Classification::SecurityUpdates,
        severity,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: Some(1_048_576),
        evidence: Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms: release_ms }),
        evidence_changed: false,
        supersedes: Vec::new(),
        decision: PatchDecision::Eligible,
        eligible_at_ms: None,
        attention: None,
    }
}

fn make_snapshot_report(
    seq: u64,
    at_ms: u64,
    updates: Vec<OfferedUpdate>,
    mut outcomes: Vec<PatchOutcome>,
) -> PatchReport {
    outcomes.sort_by(|a, b| a.outcome_id.cmp(&b.outcome_id));
    PatchReport {
        report_id: new_id().expect("rep"),
        sequence: seq,
        collected: srv_moment(at_ms),
        policy_sha256: None,
        control: PatchControl::Enforce,
        manager: UpdateManager::None,
        source: wu_source(),
        automatic_updates: AutomaticUpdates::Held,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: Some(ScanAttempt {
            trigger: ScanTrigger::Schedule,
            started: srv_moment(at_ms.saturating_sub(1_000)),
            finished: srv_moment(at_ms),
            result: ScanResult::Succeeded,
            source: wu_source(),
            hresult: None,
        }),
        snapshot: Some(PatchSnapshot {
            observed: srv_moment(at_ms),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: u32::try_from(updates.len()).unwrap_or(0),
            last_complete: Some(srv_moment(at_ms)),
            updates,
        }),
        outcomes,
        restart: RestartReport::None,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings: Vec::new(),
    }
}

#[test]
fn p3_3c_mt_298_to_mt_303_all_three_export_families_csv_and_pdf_reconcile_and_offline_parse() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("export-admin", true).await;
        let auditor = world.operator("export-auditor", false).await;
        let outsider = world.operator("export-outsider", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant_a = world.tenant(&admin_cookie, "Clinic Alpha").await;
        let tenant_b = world.tenant(&admin_cookie, "Clinic Beta").await;
        world.give(&tenant_a, &admin, &auditor, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider, Role::TenantAdmin).await;
        let auditor_cookie = world.session(&auditor).await;
        let outsider_cookie = world.session(&outsider).await;

        let scope_a = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.unwrap().unwrap();
        let scope_b = TenantScope::for_operator(&world.db, &admin.id, &tenant_b).await.unwrap().unwrap();
        let site_a = create_site(world, &scope_a, "HQ Clinic").await;
        let site_b = create_site(world, &scope_b, "Branch Beta").await;

        // Tenant A devices:
        // 1. dev_current: Win11 24H2, verified update (met target in 3 days), compliant Defender, full inventory.
        let dev_current =
            seed_device(world, &scope_a, &site_a, "WS-ALPHA-01", DeviceRing::Canary, 1, now - 60 * DAY_MS).await;
        let upd_met = Id::from_bytes([0xA1; 16]);
        store_os_and_full_inv(
            world,
            &scope_a,
            &dev_current,
            "WS-ALPHA-01",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-ALPHA-001",
            true,
            true,
            false,
            EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: None,
            },
            now - HOUR_MS,
        )
        .await;
        // First offer, then verify 3 days after release (met 14d critical target).
        let rel_met = now - 10 * DAY_MS;
        let ver_met = rel_met + 3 * DAY_MS;
        store_patch_report(
            world,
            &scope_a,
            &dev_current,
            &make_snapshot_report(
                1,
                rel_met + HOUR_MS,
                vec![make_offered_update(
                    upd_met.clone(),
                    5050001,
                    "Security CU Met",
                    Some(PatchSeverity::Critical),
                    rel_met,
                )],
                Vec::new(),
            ),
            rel_met + HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_a,
            &dev_current,
            &make_snapshot_report(
                2,
                now - HOUR_MS,
                Vec::new(),
                vec![PatchOutcome {
                    outcome_id: new_id().unwrap(),
                    operation: OutcomeOperation::Install,
                    identity: UpdateIdentity::new(upd_met.clone(), 1).unwrap(),
                    state: OutcomeState::Verified,
                    started: srv_moment(ver_met - HOUR_MS),
                    changed: srv_moment(ver_met),
                    licence_accepted: false,
                    hresult: None,
                    policy_sha256: None,
                }],
            ),
            now - HOUR_MS,
        )
        .await;
        store_defender_report(world, &scope_a, &dev_current, true, now - 5 * 60_000, 1).await;

        // 2. dev_behind: Win10 22H2 Pro WITH commercial ESU Year 1 (active on 2026-06-15), missing critical update past 14d target, with exception + hold, failing Defender.
        let dev_behind =
            seed_device(world, &scope_a, &site_a, "WS-ALPHA-02", DeviceRing::Standard, 2, now - 60 * DAY_MS).await;
        let esu_y1 = Id::parse(WINDOWS_10_ESU_YEARS[0].activation_id).unwrap();
        store_os_and_full_inv(
            world,
            &scope_a,
            &dev_behind,
            "WS-ALPHA-02",
            "Windows 10 Pro",
            "19045",
            "22H2",
            "Professional",
            "SN-ALPHA-002",
            false,
            true,
            true,
            EsuReadiness {
                applicable: true,
                status: EsuStatus::Activated,
                licensed_year: Some(1),
                activation_id: Some(esu_y1),
                detail: None,
            },
            now - HOUR_MS,
        )
        .await;
        let upd_missed = Id::from_bytes([0xA2; 16]);
        let rel_missed = now - 20 * DAY_MS;
        store_patch_report(
            world,
            &scope_a,
            &dev_behind,
            &make_snapshot_report(
                1,
                now - HOUR_MS,
                vec![make_offered_update(
                    upd_missed.clone(),
                    5050002,
                    "Critical Missed KB",
                    Some(PatchSeverity::Critical),
                    rel_missed,
                )],
                Vec::new(),
            ),
            now - HOUR_MS,
        )
        .await;
        store_defender_report(world, &scope_a, &dev_behind, false, now - 5 * 60_000, 1).await;

        // Record an explicit exception (MT-291/WU-107) and a tenant hold on upd_missed.
        {
            let mut tx = scope_a.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.unwrap(), Some(false));
            tx.record_update_exception(
                &UpdateException {
                    id: new_id().unwrap(),
                    level: "device".to_owned(),
                    target: Some(dev_behind.clone()),
                    key: UpdateKey::parse("kb:5050002").unwrap(),
                    reason: "Waiting for vendor EHR validation".to_owned(),
                    recorded_by: admin.id.clone(),
                    recorded_ms: now - 2 * DAY_MS,
                    closes_missing: false,
                },
                10_000,
            )
            .await
            .unwrap();
            let hold_id = new_id().unwrap();
            let hold_key = UpdateKey::parse("kb:5050002").unwrap();
            tx.set_update_decision(
                &PolicyTarget::Tenant,
                &NewDecision {
                    id: &hold_id,
                    key: &hold_key,
                    decision: UpdateDecision::Hold,
                    locked: false,
                    reason: "Clinic hold pending testing",
                    by: &admin.id,
                    now_ms: now - 3 * DAY_MS,
                },
                2_000,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // 3. dev_oos: Win10 22H2 Pro WITHOUT commercial ESU -> out_of_servicing + commercial ESU caveat.
        let dev_oos =
            seed_device(world, &scope_a, &site_a, "WS-ALPHA-03", DeviceRing::Critical, 3, now - 60 * DAY_MS).await;
        store_os_and_full_inv(
            world,
            &scope_a,
            &dev_oos,
            "WS-ALPHA-03",
            "Windows 10 Pro",
            "19045",
            "22H2",
            "Professional",
            "SN-ALPHA-003",
            false,
            false,
            false,
            EsuReadiness {
                applicable: true,
                status: EsuStatus::Absent,
                licensed_year: None,
                activation_id: None,
                detail: None,
            },
            now - HOUR_MS,
        )
        .await;
        // Empty clean scan still CANNOT turn out_of_servicing into current (`WU-102`, `WU-104`).
        store_patch_report(
            world,
            &scope_a,
            &dev_oos,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;

        // Seed a job with sensitive script output on dev_current to prove exports NEVER leak script output (`Q-32`, `MT-88`).
        {
            let job_id = new_id().unwrap();
            let mut tx = scope_a.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Shared).await.unwrap(), Some(false));
            tx.enqueue_job(&NewJob {
                id: job_id.clone(),
                device: dev_current.clone(),
                author: admin.id.clone(),
                tenant_script_version: None,
                global_script_version: None,
                interpreter: Interpreter::Powershell,
                body: "Write-Output 'SECRET_SCRIPT_OUTPUT_NEVER_EXPORT'".to_owned(),
                args: Vec::new(),
                env: BTreeMap::new(),
                stdin: None,
                secret_env: Vec::new(),
                secret_env_sealed: None,
                timeout_s: 60,
                output_cap_bytes: 65_536,
                created_ms: now - HOUR_MS,
                expires_ms: now + DAY_MS,
                request_id: None,
                request_fingerprint: None,
            })
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // Tenant B device (must NEVER leak into Tenant A or auditor exports).
        let dev_b =
            seed_device(world, &scope_b, &site_b, "WS-BETA-ONLY", DeviceRing::Standard, 4, now - 60 * DAY_MS).await;
        store_os_and_full_inv(
            world,
            &scope_b,
            &dev_b,
            "WS-BETA-ONLY",
            "Windows 10 Enterprise LTSC 2021",
            "19044",
            "21H2",
            "EnterpriseS",
            "SN-BETA-SECRET",
            true,
            true,
            false,
            EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: None,
            },
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_b,
            &dev_b,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;
        store_defender_report(world, &scope_b, &dev_b, true, now - 5 * 60_000, 1).await;

        // -----------------------------------------------------------------------------------------
        // 1. Compare live dashboard API vs Patch Compliance CSV & PDF (Tenant A, as Auditor!)
        // -----------------------------------------------------------------------------------------
        let dash_sum_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/patch-compliance/summary"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(dash_sum_r.status, 200);
        let dash_sum: PatchComplianceSummaryResponse = serde_json::from_slice(&dash_sum_r.body).unwrap();
        let dash_dev_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/patch-compliance/devices"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(dash_dev_r.status, 200);
        let dash_dev: PatchComplianceDevicesResponse = serde_json::from_slice(&dash_dev_r.body).unwrap();
        assert_eq!(dash_sum.totals.total_devices, 3, "totals={:?}", dash_sum.totals);
        assert_eq!(dash_dev.total_matching, 3);
        assert_eq!(dash_sum.totals.current, 1, "totals={:?}, devices={:?}", dash_sum.totals, dash_dev.devices);
        assert_eq!(dash_sum.totals.behind, 1, "totals={:?}, devices={:?}", dash_sum.totals, dash_dev.devices);
        assert_eq!(dash_sum.totals.out_of_servicing, 1, "totals={:?}, devices={:?}", dash_sum.totals, dash_dev.devices);

        let patch_csv_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/patch-compliance/export?format=csv"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(patch_csv_r.status, 200);
        assert_eq!(patch_csv_r.header("content-type"), Some("text/csv; charset=utf-8"));
        assert_eq!(patch_csv_r.header("x-content-type-options"), Some("nosniff"));
        assert_eq!(patch_csv_r.header("cache-control"), Some("no-store"));
        assert!(
            patch_csv_r
                .header("content-disposition")
                .unwrap()
                .starts_with("attachment; filename=\"ownrmm-patch-compliance-")
        );

        // Byte-for-byte determinism check.
        let patch_csv_r2 = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/patch-compliance/export?format=csv"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(patch_csv_r.body, patch_csv_r2.body, "CSV export must be byte-for-byte deterministic");

        let patch_rows = parse_strict_csv(&patch_csv_r.body).expect("strict RFC 4180 CSV");
        assert_eq!(patch_rows[0].len(), 50);
        let p_summary = patch_rows.iter().find(|r| r[0] == "summary").expect("summary row");
        assert_eq!(p_summary[1], format_utc_iso_ms(dash_sum.evaluated_at_ms));
        assert_eq!(p_summary[5], LIFECYCLE_TABLE_VERSION);
        assert!(p_summary[49].contains("total_devices=3; current=1; waiting=0; restart_pending=0; behind=1; unverified=0; stale=0; never_scanned=0; out_of_servicing=1"));
        assert!(p_summary[49].contains("esu_covered=1"));
        assert!(p_summary[49].contains("consumer_esu_caveat_devices=1"));
        assert_eq!(p_summary[38], dash_sum.latency.overall.met.to_string());
        assert_eq!(p_summary[39], dash_sum.latency.overall.missed.to_string());
        assert_eq!(p_summary[43], dash_sum.latency.overall.missed_with_exception.to_string());

        let p_dev_rows: Vec<_> = patch_rows.iter().filter(|r| r[0] == "device").collect();
        let p_upd_rows: Vec<_> = patch_rows.iter().filter(|r| r[0] == "update_latency").collect();
        let p_exc_rows: Vec<_> = patch_rows.iter().filter(|r| r[0] == "exception").collect();
        assert_eq!(p_dev_rows.len(), 3, "exact device row count matches dashboard");
        assert_eq!(p_upd_rows.len(), 2, "exact in-scope rolling-year update latency rows (met + missed)");
        assert_eq!(p_exc_rows.len(), 2, "exact deduplicated exception + hold rows");
        assert!(
            p_upd_rows
                .iter()
                .any(|r| r[45] == "KB5050001" && r[49].contains("latency_days=3") && r[49].contains("bucket=met"))
        );
        assert!(
            p_upd_rows.iter().any(|r| r[45] == "KB5050002"
                && r[49].contains("bucket=missed")
                && r[49].contains("has_exception=true"))
        );
        assert!(
            p_exc_rows
                .iter()
                .any(|r| r[46] == "Waiting for vendor EHR validation" && r[49].contains("actor_name=export-admin"))
        );
        assert!(p_exc_rows.iter().any(|r| r[46] == "Clinic hold pending testing" && r[47] == "hold"));
        let csv_text = String::from_utf8(patch_csv_r.body.clone()).unwrap();
        assert!(!csv_text.contains("WS-BETA-ONLY"), "Tenant B must never appear in Tenant A export");
        assert!(!csv_text.contains("SECRET_SCRIPT_OUTPUT_NEVER_EXPORT"), "script output must never leak");

        // Patch PDF export + offline structural verification + external qpdf/pdftotext verification.
        let patch_pdf_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/patch-compliance/export?format=pdf"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(patch_pdf_r.status, 200);
        assert_eq!(patch_pdf_r.header("content-type"), Some("application/pdf"));
        let patch_pdf_r2 = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/patch-compliance/export?format=pdf"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(patch_pdf_r.body, patch_pdf_r2.body, "PDF export must be byte-for-byte deterministic");

        let parsed_patch_pdf = verify_and_extract_pdf(&patch_pdf_r.body).expect("valid PDF 1.4");
        let joined_pdf = parsed_patch_pdf.text_lines.join(" ");
        assert!(joined_pdf.contains("SECTION: DEVICES (3)"));
        assert!(joined_pdf.contains("SECTION: UPDATE LATENCY (2)"));
        assert!(joined_pdf.contains("SECTION: EXCEPTIONS AND HOLDS (2)"));
        assert!(joined_pdf.contains("total=3 | current=1 | waiting=0 | restart_pending=0 | behind=1 | unverified=0 | stale=0 | never_scanned=0 | out_of_servicing=1"));
        assert!(joined_pdf.contains("ESU Caveat (WU-102)"));
        assert!(joined_pdf.contains("Waiting for vendor EHR validation"));
        assert!(!joined_pdf.contains("WS-BETA-ONLY"));
        assert!(!joined_pdf.contains("SECRET_SCRIPT_OUTPUT_NEVER_EXPORT"));
        verify_pdf_with_external_tools_if_present(&patch_pdf_r.body, "SECTION: DEVICES (3)", 3);

        // -----------------------------------------------------------------------------------------
        // 2. Compare live Defender API vs Defender Compliance CSV & PDF
        // -----------------------------------------------------------------------------------------
        let def_dash_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/compliance/defender"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(def_dash_r.status, 200);
        let def_dash: DefenderComplianceMatrixResponse = serde_json::from_slice(&def_dash_r.body).unwrap();
        assert_eq!(def_dash.totals.total_devices, 3);
        assert_eq!(def_dash.totals.compliant, 1);
        assert_eq!(def_dash.totals.failing, 1);
        assert_eq!(def_dash.totals.unknown, 1);

        let def_csv_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/compliance/defender/export?format=csv"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(def_csv_r.status, 200);
        let def_rows = parse_strict_csv(&def_csv_r.body).expect("strict defender CSV");
        assert_eq!(def_rows[0].len(), 34);
        let d_sum = def_rows.iter().find(|r| r[0] == "summary").unwrap();
        assert!(
            d_sum[33]
                .contains("total_devices=3; compliant=1; drifting=0; failing=1; not_applicable=0; stale=0; unknown=1")
        );
        let d_devs: Vec<_> = def_rows.iter().filter(|r| r[0] == "device").collect();
        assert_eq!(d_devs.len(), 3);
        assert!(d_devs.iter().any(|r| r[13] == "WS-ALPHA-02"
            && r[18] == "failing"
            && r[32].contains("network_protection=managed_elsewhere(group_policy/gpo_override)")));

        let def_pdf_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/compliance/defender/export?format=pdf"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(def_pdf_r.status, 200);
        let parsed_def_pdf = verify_and_extract_pdf(&def_pdf_r.body).expect("valid defender PDF");
        let def_pdf_text = parsed_def_pdf.text_lines.join(" ");
        assert!(def_pdf_text.contains("SECTION: DEVICES (3)"));
        assert!(def_pdf_text.contains("total_devices=3; compliant=1; drifting=0; failing=1"));
        verify_pdf_with_external_tools_if_present(&def_pdf_r.body, "SECTION: DEVICES (3)", 3);

        // -----------------------------------------------------------------------------------------
        // 3. Inventory CSV & PDF (tenant vs fleet IN-13 serial_number omission + IN-11 SB2023)
        // -----------------------------------------------------------------------------------------
        let inv_csv_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/inventory/export?format=csv"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(inv_csv_r.status, 200);
        let inv_rows = parse_strict_csv(&inv_csv_r.body).expect("strict inventory CSV");
        assert_eq!(inv_rows[0].len(), 52);
        let inv_devs: Vec<_> = inv_rows.iter().filter(|r| r[0] == "device").collect();
        assert_eq!(inv_devs.len(), 3);
        let alpha1 = inv_devs.iter().find(|r| r[13] == "WS-ALPHA-01").unwrap();
        assert_eq!(alpha1[30], "SN-ALPHA-001", "tenant-scoped inventory export includes serial_number");
        assert_eq!(alpha1[35], "protected", "BitLocker protected rollup");
        assert_eq!(alpha1[36], "true", "TPM present");
        assert_eq!(alpha1[39], "yes", "IN-11 secure_boot_2023_firmware_capable");
        assert_eq!(alpha1[40], "no", "IN-11 secure_boot_2023_certs_present");
        assert_eq!(alpha1[45], "1", "software_count");
        assert_eq!(alpha1[46], "1", "service_count");
        assert_eq!(alpha1[47], "1", "local_admin_count");
        assert_eq!(alpha1[48], "1", "adapter_count");
        assert_eq!(alpha1[49], "7", "all 7 sections reported");

        let inv_pdf_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant_a}/inventory/export?format=pdf"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(inv_pdf_r.status, 200);
        let parsed_inv_pdf = verify_and_extract_pdf(&inv_pdf_r.body).expect("valid inventory PDF");
        assert!(parsed_inv_pdf.text_lines.join("\n").contains("SECTION: DEVICES (3)"));
        verify_pdf_with_external_tools_if_present(&inv_pdf_r.body, "SECTION: DEVICES (3)", 3);

        // Fleet inventory export as super_admin sees BOTH tenants (4 devices) AND omits serial_number (IN-13)!
        let fleet_inv_r =
            world.call("GET", "/api/v1/fleet/inventory/export?format=csv", Some(&admin_cookie), None).await;
        assert_eq!(fleet_inv_r.status, 200);
        let fleet_inv_rows = parse_strict_csv(&fleet_inv_r.body).expect("strict fleet inventory CSV");
        let fleet_inv_devs: Vec<_> = fleet_inv_rows.iter().filter(|r| r[0] == "device").collect();
        assert_eq!(fleet_inv_devs.len(), 4);
        assert!(
            fleet_inv_devs.iter().all(|r| r[30].is_empty()),
            "IN-13: fleet inventory export MUST omit serial_number"
        );
        let fleet_inv_text = String::from_utf8(fleet_inv_r.body.clone()).unwrap();
        assert!(!fleet_inv_text.contains("SN-ALPHA-001") && !fleet_inv_text.contains("SN-BETA-SECRET"));
        assert!(!fleet_inv_text.contains("10.0.0.42") && !fleet_inv_text.contains("alice-local-admin"));

        // Fleet inventory export as auditor sees ONLY Tenant A (3 devices), never Tenant B!
        let aud_fleet_inv_r =
            world.call("GET", "/api/v1/fleet/inventory/export?format=csv", Some(&auditor_cookie), None).await;
        assert_eq!(aud_fleet_inv_r.status, 200);
        let aud_fleet_rows = parse_strict_csv(&aud_fleet_inv_r.body).unwrap();
        let aud_fleet_devs: Vec<_> = aud_fleet_rows.iter().filter(|r| r[0] == "device").collect();
        assert_eq!(aud_fleet_devs.len(), 3);
        assert!(aud_fleet_devs.iter().all(|r| r[13] != "WS-BETA-ONLY"));

        // Cross-tenant & foreign ID checks (`MT-65`): outsider gets 404 on Tenant A and foreign IDs.
        for path in [
            format!("/api/v1/tenants/{tenant_a}/patch-compliance/export?format=csv"),
            format!("/api/v1/tenants/{tenant_a}/compliance/defender/export?format=pdf"),
            format!("/api/v1/tenants/{tenant_a}/inventory/export?format=csv"),
            format!("/api/v1/patch-compliance/export?format=csv&tenant_id={tenant_a}"),
            format!("/api/v1/fleet/compliance/defender/export?format=pdf&site_id={site_a}"),
            format!("/api/v1/fleet/inventory/export?format=csv&site_id={site_a}"),
        ] {
            let r = world.call("GET", &path, Some(&outsider_cookie), None).await;
            assert_eq!(r.status, 404, "outsider must get 404 on {path}");
        }

        // Verify super_admin.view audit recorded once for inventory_export (and 0 for refusals).
        let audit_before_refusal = world.platform_audit().await.len();
        let bad_sa = world
            .call(
                "GET",
                &format!("/api/v1/patch-compliance/export?format=csv&site_id={}", Id::from_bytes([0xEE; 16])),
                Some(&admin_cookie),
                None,
            )
            .await;
        assert_eq!(bad_sa.status, 404);
        assert_eq!(world.platform_audit().await.len(), audit_before_refusal, "404 refusal must write 0 audits");
        let p_audit = world.platform_audit().await;
        assert!(
            p_audit
                .iter()
                .any(|e| e.entry.action == "super_admin.view" && detail_of(e, "view") == Some("inventory_export"))
        );

        owned.stop().await;
    });
}

#[allow(clippy::too_many_arguments)]
async fn store_os_and_full_inv(
    world: &World,
    scope: &TenantScope,
    device_id: &Id,
    hostname: &str,
    os_name: &str,
    build: &str,
    display_version: &str,
    edition: &str,
    serial: &str,
    bitlocker_on: bool,
    tpm_present: bool,
    pending_reboot: bool,
    esu: EsuReadiness,
    at_ms: u64,
) {
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Os(Box::new(make_os_inventory(
            hostname,
            os_name,
            build,
            display_version,
            edition,
            pending_reboot,
        ))),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Hardware(Box::new(make_hardware_inventory(
            "Dell Inc.",
            "OptiPlex 7010",
            serial,
            bitlocker_on,
            tpm_present,
        ))),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Readiness(Box::new(make_readiness_inventory(esu))),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Software(Box::new(SoftwareInventory {
            packages: Observed::ok(vec![SoftwarePackage {
                name: "7-Zip".to_owned(),
                version: "24.08".to_owned(),
                publisher: Some("Igor Pavlov".to_owned()),
                install_date_ms: None,
                scope: SoftwareScope::Machine,
                arch: SoftwareArch::X86_64,
                source: SoftwareSource::Msi,
                account_name: None,
                account_sid: None,
            }]),
            unloaded_profiles: UnloadedProfilesSummary {
                status: ObservationStatus::Ok,
                scanned_count: 0,
                failed_count: 0,
                detail: None,
            },
        })),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Services(Box::new(ServicesInventory {
            services: Observed::ok(vec![ServiceInfo {
                name: "WinDefend".to_owned(),
                display_name: "Microsoft Defender".to_owned(),
                state: ServiceState::Running,
                start_type: ServiceStartType::Auto,
                account: Some("LocalSystem".to_owned()),
                executable_path: Some("C:\\ProgramData\\Microsoft\\Windows Defender\\MsMpEng.exe".to_owned()),
            }]),
        })),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Accounts(Box::new(AccountsInventory {
            local_administrators: Observed::ok(vec![LocalAdmin {
                name: "alice-local-admin".to_owned(),
                sid: Some("S-1-5-21-1-2-3-500".to_owned()),
                principal_type: PrincipalType::LocalUser,
                enabled: Some(true),
                source: AccountSource::LocalSam,
            }]),
            signed_in_users: Observed::ok(Vec::new()),
            last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
        })),
        at_ms,
    )
    .await;
    store_inventory_section(
        world,
        scope,
        device_id,
        InventorySectionData::Network(Box::new(NetworkInventory {
            adapters: Observed::ok(vec![NetworkAdapter {
                name: "Ethernet0".to_owned(),
                description: Some("Intel NIC".to_owned()),
                mac_address: Some("aa:bb:cc:dd:ee:ff".to_owned()),
                kind: AdapterKind::Ethernet,
                status: AdapterStatus::Up,
                dhcp_enabled: Some(true),
                ipv4_addresses: vec!["10.0.0.42".to_owned()],
                ipv6_addresses: Vec::new(),
                gateways: vec!["10.0.0.1".to_owned()],
                dns_servers: vec!["10.0.0.1".to_owned()],
                metered: Some(false),
            }]),
        })),
        at_ms,
    )
    .await;
}

fn verify_pdf_with_external_tools_if_present(pdf_bytes: &[u8], expected_banner: &str, expected_device_rows: usize) {
    let dir = std::env::temp_dir().join(format!("ownrmm-pdf-check-{}", new_id().unwrap().as_str()));
    std::fs::create_dir_all(&dir).expect("mkdir");
    let path = dir.join("export.pdf");
    std::fs::write(&path, pdf_bytes).expect("write pdf");

    if let Ok(status) = std::process::Command::new("qpdf").arg("--check").arg(&path).status() {
        assert!(status.success(), "qpdf --check failed on generated PDF");
    }
    if let Ok(out) = std::process::Command::new("pdftotext").arg(&path).arg("-").output()
        && out.status.success()
    {
        let text = String::from_utf8_lossy(&out.stdout);
        assert!(text.contains(expected_banner), "pdftotext output missing {expected_banner:?}");
        for idx in 1..=expected_device_rows {
            assert!(text.contains(&format!("[{idx}] ")), "pdftotext output missing row marker [{idx}]");
        }
    }
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn p3_3c_tm_36_mt_301_mt_302_formula_prefixes_embedded_newlines_and_hostile_pdf_tokens() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("formula-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "=HYPERLINK(\"http://evil.test\")").await;
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "\u{00A0}-2+3 Site").await;

        let hostile_hosts = [
            "  =HYPERLINK(\"http://evil\")",
            "\t+cmd|' /C calc'!A0",
            "\u{00A0}-2+3",
            "\r@SUM(1,1)",
            "host\nline2\r\nline3",
            "PC /URI (https://evil.test) /JavaScript /JS /OpenAction /Launch /EmbeddedFile /RichMedia",
        ];

        for (i, host) in hostile_hosts.iter().enumerate() {
            let dev = seed_device(
                world,
                &scope,
                &site,
                host,
                DeviceRing::Standard,
                u8::try_from(i + 10).unwrap(),
                now - 30 * DAY_MS,
            )
            .await;
            let upd = Id::from_bytes([u8::try_from(0xB0 + i).unwrap(); 16]);
            store_patch_report(
                world,
                &scope,
                &dev,
                &make_snapshot_report(
                    1,
                    now - HOUR_MS,
                    vec![make_offered_update(
                        upd,
                        5051000 + u32::try_from(i).unwrap(),
                        &format!("  =TITLE /URI (http://bad) {i}"),
                        Some(PatchSeverity::Important),
                        now - 40 * DAY_MS,
                    )],
                    Vec::new(),
                ),
                now - HOUR_MS,
            )
            .await;
            store_defender_report(world, &scope, &dev, false, now - 5 * 60_000, 1).await;
        }

        // Add exception with formula prefix after whitespace + hostile PDF token.
        {
            let mut tx = scope.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.unwrap(), Some(false));
            tx.record_update_exception(
                &UpdateException {
                    id: new_id().unwrap(),
                    level: "tenant".to_owned(),
                    target: None,
                    key: UpdateKey::parse("kb:5051000").unwrap(),
                    reason: "\u{200B}@SUM(1,1) /JavaScript /Launch".to_owned(),
                    recorded_by: admin.id.clone(),
                    recorded_ms: now - DAY_MS,
                    closes_missing: false,
                },
                10_000,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        for family in ["patch-compliance", "compliance/defender", "inventory"] {
            let csv_r = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/{family}/export?format=csv"), Some(&admin_cookie), None)
                .await;
            assert_eq!(csv_r.status, 200, "{family} csv");
            let parsed = parse_strict_csv(&csv_r.body).expect("strict RFC 4180 CSV with zero embedded CR/LF");
            let dev_rows: Vec<_> = parsed.iter().filter(|r| r[0] == "device").collect();
            assert_eq!(dev_rows.len(), hostile_hosts.len(), "{family} exact device row count");

            // Every single cell across the entire CSV must be safe against formula triggers after whitespace.
            for row in &parsed {
                for cell in row {
                    assert!(!cell.contains('\r') && !cell.contains('\n'), "embedded newline in {cell:?}");
                    if let Some(first) = cell.chars().find(|c| !c.is_whitespace()) {
                        assert!(
                            !matches!(first, '=' | '+' | '-' | '@'),
                            "unescaped formula prefix in {family} CSV cell: {cell:?}"
                        );
                    }
                }
            }
            // Verify each expected formula host was neutralized with a leading apostrophe.
            assert!(dev_rows.iter().any(|r| r[13].starts_with('\'') && r[13].contains("=HYPERLINK")));
            assert!(dev_rows.iter().any(|r| r[13].starts_with('\'') && r[13].contains("+cmd")));
            assert!(dev_rows.iter().any(|r| r[13].starts_with('\'') && r[13].contains("-2+3")));
            assert!(dev_rows.iter().any(|r| r[13].starts_with('\'') && r[13].contains("@SUM")));
            assert!(dev_rows.iter().any(|r| r[13] == "host line2 line3"));

            let pdf_r = world
                .call("GET", &format!("/api/v1/tenants/{tenant}/{family}/export?format=pdf"), Some(&admin_cookie), None)
                .await;
            assert_eq!(pdf_r.status, 200, "{family} pdf");
            let parsed_pdf = verify_and_extract_pdf(&pdf_r.body).expect("zero forbidden tokens & valid PDF 1.4");
            let raw_body = std::str::from_utf8(&pdf_r.body[15..]).expect("7-bit ASCII PDF body");
            for tok in FORBIDDEN_PDF_TOKENS.iter().chain(FORBIDDEN_PDF_FONT_TOKENS.iter()) {
                assert!(!raw_body.contains(tok), "{family} PDF contained forbidden token {tok:?}");
            }
            assert!(parsed_pdf.text_lines.join("\n").contains("SECTION: DEVICES (6)"));
            verify_pdf_with_external_tools_if_present(&pdf_r.body, "SECTION: DEVICES (6)", 6);
        }

        owned.stop().await;
    });
}

#[test]
fn p3_3c_wu_109_mt_298_concurrent_updates_single_frozen_repeatable_read_snapshot() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("snap-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Frozen Clinic").await;
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "Main Site").await;

        let dev1 = seed_device(world, &scope, &site, "FROZEN-01", DeviceRing::Standard, 31, now - 30 * DAY_MS).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev1,
            "FROZEN-01",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-FROZEN-1",
            true,
            true,
            false,
            EsuReadiness {
                applicable: false,
                status: EsuStatus::NotApplicable,
                licensed_year: None,
                activation_id: None,
                detail: None,
            },
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope,
            &dev1,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;
        store_defender_report(world, &scope, &dev1, true, now - 5 * 60_000, 1).await;

        // Exercise concurrent commits during the open REPEATABLE READ, READ ONLY snapshot on ALL THREE families!
        let cases = [
            ("patch-compliance", "csv", 41u8, "CONCURRENT-PATCH"),
            ("compliance/defender", "pdf", 42u8, "CONCURRENT-DEFENDER"),
            ("inventory", "csv", 43u8, "CONCURRENT-INV"),
        ];

        for (idx, (family, format, key_byte, new_host)) in cases.into_iter().enumerate() {
            let expected_before = idx + 1;
            let entered = Arc::new(Barrier::new(2));
            let proceed = Arc::new(Barrier::new(2));
            *world.state().0.export_hook.lock().unwrap() = Some(ExportHook {
                after_snapshot_start: Some((entered.clone(), proceed.clone())),
                before_presend_check: None,
            });

            let path = format!("/api/v1/tenants/{tenant}/{family}/export?format={format}");
            let cookie = admin_cookie.clone();
            let (reply, ()) = tokio::join!(world.call("GET", &path, Some(&cookie), None), async {
                // Wait until the export's REPEATABLE READ, READ ONLY transaction has executed its first statement.
                entered.wait().await;
                // Commit brand-new device + reports while the export's snapshot is frozen!
                let new_dev = seed_device(world, &scope, &site, new_host, DeviceRing::Standard, key_byte, now).await;
                store_defender_report(world, &scope, &new_dev, false, now - 60_000, 1).await;
                store_patch_report(
                    world,
                    &scope,
                    &new_dev,
                    &make_snapshot_report(1, now - 60_000, Vec::new(), Vec::new()),
                    now - 60_000,
                )
                .await;
                // Now let the export read the rest of its snapshot.
                proceed.wait().await;
            });
            *world.state().0.export_hook.lock().unwrap() = None;

            assert_eq!(reply.status, 200, "{family} frozen export");
            if format == "csv" {
                let rows = parse_strict_csv(&reply.body).unwrap();
                let devs: Vec<_> = rows.iter().filter(|r| r[0] == "device").collect();
                assert_eq!(
                    devs.len(),
                    expected_before,
                    "{family}: concurrent commit leaked into frozen REPEATABLE READ snapshot"
                );
                let sum = rows.iter().find(|r| r[0] == "summary").unwrap();
                let text = sum.join(" ");
                assert!(text.contains(&format!("total_devices={expected_before}")), "{family} summary torn: {text}");
                assert!(devs.iter().all(|r| r[13] != new_host));
            } else {
                let parsed = verify_and_extract_pdf(&reply.body).unwrap();
                let text = parsed.text_lines.join("\n");
                assert!(text.contains(&format!("SECTION: DEVICES ({expected_before})")), "{family} PDF torn: {text}");
                assert!(!text.contains(new_host));
            }

            // Subsequent export MUST observe the newly committed device cleanly.
            let after = world.call("GET", &path, Some(&admin_cookie), None).await;
            assert_eq!(after.status, 200);
            if format == "csv" {
                let rows = parse_strict_csv(&after.body).unwrap();
                assert_eq!(rows.iter().filter(|r| r[0] == "device").count(), expected_before + 1);
            } else {
                let parsed = verify_and_extract_pdf(&after.body).unwrap();
                assert!(parsed.text_lines.join("\n").contains(&format!("SECTION: DEVICES ({})", expected_before + 1)));
            }
        }

        owned.stop().await;
    });
}

#[test]
fn p3_3c_wu_109_mt_298_revoked_role_disabled_operator_and_demoted_super_admin_mid_flight() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("presend-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "PreSend Clinic").await;
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "Site 1").await;
        let _dev = seed_device(world, &scope, &site, "PRESEND-01", DeviceRing::Standard, 51, now - 10 * DAY_MS).await;

        // Case 1: Tenant export — auditor's role revoked mid-flight (between render and pre-send recheck) -> 404, 0 CSV bytes!
        let auditor = world.operator("presend-auditor", false).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        let aud_cookie = world.session(&auditor).await;
        let (e1, p1) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.export_hook.lock().unwrap() =
            Some(ExportHook { after_snapshot_start: None, before_presend_check: Some((e1.clone(), p1.clone())) });
        let path1 = format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=csv");
        let (reply1, ()) = tokio::join!(world.call("GET", &path1, Some(&aud_cookie), None), async {
            e1.wait().await;
            let mut tx = scope.begin(&world.db).await.unwrap();
            tx.lock_tenant(Hold::Exclusive).await.unwrap();
            tx.remove_operator_role(&auditor.id).await.unwrap();
            tx.commit().await.unwrap();
            p1.wait().await;
        });
        *world.state().0.export_hook.lock().unwrap() = None;
        assert_eq!(reply1.status, 404, "mid-flight role revocation must refuse before sending first byte");
        assert_eq!(reply1.header("content-type"), Some("application/json"));
        assert!(!reply1.text().contains("PRESEND-01"));

        // Case 2: Fleet export (non-super_admin) — role revoked mid-flight -> 403 permission_denied, 0 bytes!
        let tech = world.operator("presend-tech", false).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_cookie = world.session(&tech).await;
        let (e2, p2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.export_hook.lock().unwrap() =
            Some(ExportHook { after_snapshot_start: None, before_presend_check: Some((e2.clone(), p2.clone())) });
        let (reply2, ()) = tokio::join!(
            world.call("GET", "/api/v1/fleet/inventory/export?format=pdf", Some(&tech_cookie), None),
            async {
                e2.wait().await;
                let mut tx = scope.begin(&world.db).await.unwrap();
                tx.lock_tenant(Hold::Exclusive).await.unwrap();
                tx.remove_operator_role(&tech.id).await.unwrap();
                tx.commit().await.unwrap();
                p2.wait().await;
            }
        );
        *world.state().0.export_hook.lock().unwrap() = None;
        assert_eq!(reply2.status, 403, "mid-flight fleet role revocation must refuse with 403 before first byte");
        assert_eq!(reply2.header("content-type"), Some("application/json"));

        // Case 3: Tenant export — operator disabled mid-flight -> 401 unauthenticated, 0 bytes!
        let disabled_op = world.operator("presend-disabled", false).await;
        world.give(&tenant, &admin, &disabled_op, Role::Auditor).await;
        let dis_cookie = world.session(&disabled_op).await;
        let (e3, p3) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.export_hook.lock().unwrap() =
            Some(ExportHook { after_snapshot_start: None, before_presend_check: Some((e3.clone(), p3.clone())) });
        let path3 = format!("/api/v1/tenants/{tenant}/compliance/defender/export?format=csv");
        let (reply3, ()) = tokio::join!(world.call("GET", &path3, Some(&dis_cookie), None), async {
            e3.wait().await;
            let mut ptx = PlatformTx::begin(&world.db).await.unwrap();
            ptx.lock_operator(&disabled_op.id).await.unwrap();
            ptx.disable_operator(&disabled_op.id, now).await.unwrap();
            ptx.commit().await.unwrap();
            p3.wait().await;
        });
        *world.state().0.export_hook.lock().unwrap() = None;
        assert_eq!(reply3.status, 401, "mid-flight disabled operator must get 401 before first byte");
        assert_eq!(reply3.header("content-type"), Some("application/json"));

        // Case 4: Fleet export (super_admin) — demoted mid-flight -> 403 permission_denied, 0 bytes, AND 0 super_admin.view audit (MT-94)!
        let sa2 = world.operator("presend-sa2", true).await;
        let sa2_cookie = world.session(&sa2).await;
        let audits_before = world.platform_audit().await.len();
        let (e4, p4) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.export_hook.lock().unwrap() =
            Some(ExportHook { after_snapshot_start: None, before_presend_check: Some((e4.clone(), p4.clone())) });
        let (reply4, ()) = tokio::join!(
            world.call("GET", "/api/v1/patch-compliance/export?format=pdf", Some(&sa2_cookie), None),
            async {
                e4.wait().await;
                let mut ptx = PlatformTx::begin(&world.db).await.unwrap();
                ptx.lock_operator(&sa2.id).await.unwrap();
                ptx.change_operator(
                    &sa2.id,
                    &OperatorChange {
                        email: sa2.email.clone(),
                        display_name: "Demoted SA".to_owned(),
                        is_super_admin: false,
                        disabled: false,
                    },
                    now,
                )
                .await
                .unwrap();
                ptx.commit().await.unwrap();
                p4.wait().await;
            }
        );
        *world.state().0.export_hook.lock().unwrap() = None;
        assert_eq!(reply4.status, 403, "mid-flight demoted super_admin must get 403 before first byte");
        assert_eq!(reply4.header("content-type"), Some("application/json"));
        let audits_after = world.platform_audit().await;
        assert_eq!(
            audits_after.len(),
            audits_before,
            "refused super_admin export must write ZERO super_admin.view audit entries (MT-94)"
        );

        owned.stop().await;
    });
}

#[test]
fn p3_3c_wu_109_mt_299_row_and_byte_limits_refuse_without_truncation_and_zero_sa_audit() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            export_csv_max_rows: 2,
            export_pdf_max_rows: 2,
            export_max_bytes: 64 * 1024 * 1024,
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("limit-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Limit Clinic").await;
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "Site L").await;
        for i in 1..=3u8 {
            seed_device(world, &scope, &site, &format!("LIM-{i:02}"), DeviceRing::Standard, 60 + i, now - DAY_MS).await;
        }

        let audits_before = world.platform_audit().await.len();
        for (path, expected_kind) in [
            (format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=csv"), "CSV"),
            (format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=pdf"), "PDF"),
            ("/api/v1/patch-compliance/export?format=pdf".to_owned(), "PDF"),
            (format!("/api/v1/tenants/{tenant}/compliance/defender/export?format=csv"), "CSV"),
            ("/api/v1/fleet/compliance/defender/export?format=pdf".to_owned(), "PDF"),
            (format!("/api/v1/tenants/{tenant}/inventory/export?format=pdf"), "PDF"),
            ("/api/v1/fleet/inventory/export?format=csv".to_owned(), "CSV"),
        ] {
            let r = world.call("GET", &path, Some(&admin_cookie), None).await;
            assert_eq!(r.status, 409, "{path}: {}", r.text());
            let err: ApiError = serde_json::from_slice(&r.body).expect("ApiError");
            assert_eq!(err.error, "export_too_large", "{path}");
            assert!(
                err.message.contains("3 rows") && err.message.contains("2-row") && err.message.contains(expected_kind),
                "{path} unexpected message: {}",
                err.message
            );
        }
        assert_eq!(
            world.platform_audit().await.len(),
            audits_before,
            "all 409 export_too_large refusals MUST write ZERO super_admin.view audits (MT-94)"
        );

        // Filtering down to 1 device (`q=LIM-01`) succeeds cleanly and writes 1 super_admin.view audit!
        let ok_r =
            world.call("GET", "/api/v1/fleet/inventory/export?format=pdf&q=LIM-01", Some(&admin_cookie), None).await;
        assert_eq!(ok_r.status, 200);
        let parsed = verify_and_extract_pdf(&ok_r.body).unwrap();
        assert!(parsed.text_lines.join("\n").contains("SECTION: DEVICES (1)"));
        let p_after = world.platform_audit().await;
        assert_eq!(actions(&p_after[audits_before..]), ["super_admin.view"]);
        assert_eq!(detail_of(&p_after[audits_before], "view"), Some("inventory_export"));

        owned.stop().await;
    });
}

#[test]
fn p3_3c_mt_298_mt_299_mt_7_byte_cap_archived_tenant_and_empty_scope() {
    ownrmm_db::testing::run(async {
        // Part A: `export_max_bytes` cap refuses without truncation and writes 0 super_admin.view audits.
        {
            let tiny_bytes_bounds = Bounds { export_max_bytes: 512, ..roomy_bounds() };
            let Some(owned) = World::start(tiny_bytes_bounds).await else { return };
            let world = &owned;
            let now = eval_now_ms();
            world.wall().set_ms(now);
            world.wall().stop();

            let admin = world.operator("bytecap-admin", true).await;
            let admin_cookie = world.session(&admin).await;
            let tenant = world.tenant(&admin_cookie, "Byte Cap Clinic").await;
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
            let site = create_site(world, &scope, "Site B").await;
            seed_device(world, &scope, &site, "BYTE-01", DeviceRing::Standard, 71, now - DAY_MS).await;

            let audits_before = world.platform_audit().await.len();
            for path in [
                format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=csv"),
                "/api/v1/patch-compliance/export?format=pdf".to_owned(),
                "/api/v1/fleet/compliance/defender/export?format=csv".to_owned(),
                "/api/v1/fleet/inventory/export?format=pdf".to_owned(),
            ] {
                let r = world.call("GET", &path, Some(&admin_cookie), None).await;
                assert_eq!(r.status, 409, "{path}: {}", r.text());
                let err: ApiError = serde_json::from_slice(&r.body).expect("ApiError");
                assert_eq!(err.error, "export_too_large", "{path}");
                assert!(err.message.contains("size limit"), "{path} message: {}", err.message);
            }
            assert_eq!(
                world.platform_audit().await.len(),
                audits_before,
                "byte-cap 409 refusals must write 0 super_admin.view audits (MT-94)"
            );
            owned.stop().await;
        }

        // Part B: Empty (0-device) scope AND archived tenant rules (`MT-7`).
        {
            let Some(owned) = World::start(roomy_bounds()).await else { return };
            let world = &owned;
            let now = eval_now_ms();
            world.wall().set_ms(now);
            world.wall().stop();

            let admin = world.operator("arch-admin", true).await;
            let admin_cookie = world.session(&admin).await;
            let empty_tenant = world.tenant(&admin_cookie, "Empty Clinic").await;
            let arch_tenant = world.tenant(&admin_cookie, "Archived Clinic").await;
            let aud = world.operator("arch-auditor", false).await;
            world.give(&arch_tenant, &admin, &aud, Role::Auditor).await;
            let aud_cookie = world.session(&aud).await;

            // Empty tenant exports succeed cleanly in CSV & PDF across all 3 families.
            for family in ["patch-compliance", "compliance/defender", "inventory"] {
                let csv_r = world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{empty_tenant}/{family}/export?format=csv"),
                        Some(&admin_cookie),
                        None,
                    )
                    .await;
                assert_eq!(csv_r.status, 200, "empty {family} csv");
                let rows = parse_strict_csv(&csv_r.body).expect("valid empty csv");
                assert_eq!(rows.iter().filter(|r| r[0] == "device").count(), 0);
                assert_eq!(rows.iter().filter(|r| r[0] == "summary").count(), 1);

                let pdf_r = world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{empty_tenant}/{family}/export?format=pdf"),
                        Some(&admin_cookie),
                        None,
                    )
                    .await;
                assert_eq!(pdf_r.status, 200, "empty {family} pdf");
                let parsed = verify_and_extract_pdf(&pdf_r.body).expect("valid empty pdf");
                assert!(parsed.text_lines.join(" ").contains("SECTION: DEVICES (0)"));
                verify_pdf_with_external_tools_if_present(&pdf_r.body, "SECTION: DEVICES (0)", 0);
            }

            // Seed a device in arch_tenant, then archive arch_tenant.
            let scope = TenantScope::for_operator(&world.db, &admin.id, &arch_tenant).await.unwrap().unwrap();
            let site = create_site(world, &scope, "Arch Site").await;
            seed_device(world, &scope, &site, "ARCH-01", DeviceRing::Standard, 72, now - DAY_MS).await;
            {
                let mut tx = scope.begin(&world.db).await.unwrap();
                assert_eq!(tx.lock_tenant(Hold::Exclusive).await.unwrap(), Some(false));
                tx.archive_tenant(&admin.id, now).await.unwrap();
                tx.commit().await.unwrap();
            }

            // Tenant role gets 404 on archived tenant exports (`MT-7`), while super_admin gets 200.
            for family in ["patch-compliance", "compliance/defender", "inventory"] {
                let aud_r = world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{arch_tenant}/{family}/export?format=csv"),
                        Some(&aud_cookie),
                        None,
                    )
                    .await;
                assert_eq!(aud_r.status, 404, "archived {family} must return 404 for tenant auditor");

                let sa_r = world
                    .call(
                        "GET",
                        &format!("/api/v1/tenants/{arch_tenant}/{family}/export?format=csv"),
                        Some(&admin_cookie),
                        None,
                    )
                    .await;
                assert_eq!(sa_r.status, 200, "archived {family} must return 200 for super_admin");
                let rows = parse_strict_csv(&sa_r.body).unwrap();
                assert_eq!(rows.iter().filter(|r| r[0] == "device").count(), 1);
            }

            // Fleet export excludes archived tenant (`ARCH-01` must not appear).
            let fleet_r =
                world.call("GET", "/api/v1/fleet/inventory/export?format=csv", Some(&admin_cookie), None).await;
            assert_eq!(fleet_r.status, 200);
            assert!(!fleet_r.text().contains("ARCH-01"), "archived tenant must be excluded from fleet export");

            owned.stop().await;
        }
    });
}

#[test]
fn p3_3_criteria_1_to_3_dashboard_csv_pdf_reconciliation_win10_esu_and_latency_exception() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("p33-admin", true).await;
        let auditor = world.operator("p33-auditor", false).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Harbour Clinic P33").await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        let auditor_cookie = world.session(&auditor).await;

        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "Primary Clinic").await;
        let enrolled_ms = now - 90 * DAY_MS;

        // Verify built-in tenant targets (`WU-106`, `MT-290`): 14 critical, 30 important.
        let targets_r =
            world.call("GET", &format!("/api/v1/tenants/{tenant}/patch-targets"), Some(&auditor_cookie), None).await;
        assert_eq!(targets_r.status, 200);
        let default_targets: PatchLatencyTargetsResponse = serde_json::from_slice(&targets_r.body).unwrap();
        assert_eq!(default_targets.critical_days, Some(14));
        assert_eq!(default_targets.important_days, Some(30));

        let esu_na = EsuReadiness {
            applicable: false,
            status: EsuStatus::NotApplicable,
            licensed_year: None,
            activation_id: None,
            detail: None,
        };
        let esu_y1 = EsuReadiness {
            applicable: true,
            status: EsuStatus::Activated,
            licensed_year: Some(1),
            activation_id: Some(Id::parse(WINDOWS_10_ESU_YEARS[0].activation_id).unwrap()),
            detail: None,
        };
        let esu_absent = EsuReadiness {
            applicable: true,
            status: EsuStatus::Absent,
            licensed_year: None,
            activation_id: None,
            detail: None,
        };
        let esu_unknown = EsuReadiness {
            applicable: true,
            status: EsuStatus::Unknown,
            licensed_year: None,
            activation_id: None,
            detail: None,
        };

        // 1. Criterion 3 fixture + Criterion 1 verified install:
        //    Windows 11 24H2 with ONE met Important update (4 days <= 30d) AND ONE missed Critical
        //    update (verified late at 20 days > 14d) + ONE recorded exception naming actor & reason.
        let dev_latency =
            seed_device(world, &scope, &site, "P33-LATENCY-01", DeviceRing::Canary, 81, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_latency,
            "P33-LATENCY-01",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-P33-01",
            true,
            true,
            false,
            esu_na.clone(),
            now - HOUR_MS,
        )
        .await;
        let upd_imp_met = Id::from_bytes([0xC1; 16]);
        let upd_crit_missed = Id::from_bytes([0xC2; 16]);
        let rel_imp = now - 10 * DAY_MS;
        let ver_imp = rel_imp + 4 * DAY_MS;
        let rel_crit = now - 25 * DAY_MS;
        let ver_crit = rel_crit + 20 * DAY_MS;
        store_patch_report(
            world,
            &scope,
            &dev_latency,
            &make_snapshot_report(
                1,
                rel_imp + HOUR_MS,
                vec![
                    make_offered_update(
                        upd_imp_met.clone(),
                        5060001,
                        "Important Met KB5060001",
                        Some(PatchSeverity::Important),
                        rel_imp,
                    ),
                    make_offered_update(
                        upd_crit_missed.clone(),
                        5060002,
                        "Critical Late KB5060002",
                        Some(PatchSeverity::Critical),
                        rel_crit,
                    ),
                ],
                Vec::new(),
            ),
            rel_imp + HOUR_MS,
        )
        .await;
        let mut lat_rep = make_snapshot_report(
            2,
            now - HOUR_MS,
            Vec::new(),
            vec![
                PatchOutcome {
                    outcome_id: new_id().unwrap(),
                    operation: OutcomeOperation::Install,
                    identity: UpdateIdentity::new(upd_imp_met.clone(), 1).unwrap(),
                    state: OutcomeState::Verified,
                    started: srv_moment(ver_imp - HOUR_MS),
                    changed: srv_moment(ver_imp),
                    licence_accepted: false,
                    hresult: None,
                    policy_sha256: None,
                },
                PatchOutcome {
                    outcome_id: new_id().unwrap(),
                    operation: OutcomeOperation::Install,
                    identity: UpdateIdentity::new(upd_crit_missed.clone(), 1).unwrap(),
                    state: OutcomeState::Verified,
                    started: srv_moment(ver_crit - HOUR_MS),
                    changed: srv_moment(ver_crit),
                    licence_accepted: false,
                    hresult: None,
                    policy_sha256: None,
                },
            ],
        );
        lat_rep.next_window = Some(PatchWindow { start_ms: now + DAY_MS, end_ms: now + DAY_MS + 4 * HOUR_MS });
        store_patch_report(world, &scope, &dev_latency, &lat_rep, now - HOUR_MS).await;
        {
            let mut tx = scope.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.unwrap(), Some(false));
            tx.record_update_exception(
                &UpdateException {
                    id: new_id().unwrap(),
                    level: "device".to_owned(),
                    target: Some(dev_latency.clone()),
                    key: UpdateKey::Kb(5060002),
                    reason: "Approved deferral for clinical ERP cutover".to_owned(),
                    recorded_by: admin.id.clone(),
                    recorded_ms: now - 3 * DAY_MS,
                    closes_missing: false,
                },
                10_000,
            )
            .await
            .unwrap();
            tx.commit().await.unwrap();
        }

        // 2. Stale laptop with a fresh FAILED scan attempt (cannot turn stale result green!).
        let dev_stale =
            seed_device(world, &scope, &site, "P33-STALE-LAPTOP", DeviceRing::Standard, 82, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_stale,
            "P33-STALE-LAPTOP",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-P33-02",
            true,
            true,
            false,
            esu_na.clone(),
            now - HOUR_MS,
        )
        .await;
        let stale_snap = PatchSnapshot {
            observed: srv_moment(now - 60 * HOUR_MS),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 0,
            last_complete: Some(srv_moment(now - 60 * HOUR_MS)),
            updates: Vec::new(),
        };
        let mut stale_rep1 = make_snapshot_report(1, now - 60 * HOUR_MS, Vec::new(), Vec::new());
        stale_rep1.snapshot = Some(stale_snap.clone());
        store_patch_report(world, &scope, &dev_stale, &stale_rep1, now - 60 * HOUR_MS).await;
        let mut stale_rep2 = make_snapshot_report(2, now - 5 * 60_000, Vec::new(), Vec::new());
        stale_rep2.snapshot = Some(stale_snap);
        stale_rep2.attempt = Some(ScanAttempt {
            trigger: ScanTrigger::Schedule,
            started: srv_moment(now - 6 * 60_000),
            finished: srv_moment(now - 5 * 60_000),
            result: ScanResult::Failed,
            source: wu_source(),
            hresult: Some(0x8007_2EE7),
        });
        store_patch_report(world, &scope, &dev_stale, &stale_rep2, now - 5 * 60_000).await;

        // 3. Never-scanned laptop (no snapshot at all).
        let dev_never =
            seed_device(world, &scope, &site, "P33-NEVER-LAPTOP", DeviceRing::Standard, 83, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_never,
            "P33-NEVER-LAPTOP",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-P33-03",
            true,
            true,
            false,
            esu_na.clone(),
            now - HOUR_MS,
        )
        .await;

        // 4. Pending reboot + missed window + next eligible window (`WU-70`, `WU-104`, `WU-110`).
        let dev_reboot =
            seed_device(world, &scope, &site, "P33-REBOOT-MISSEDWIN", DeviceRing::Critical, 84, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_reboot,
            "P33-REBOOT-MISSEDWIN",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-P33-04",
            true,
            true,
            true,
            esu_na.clone(),
            now - HOUR_MS,
        )
        .await;
        let missed_win_start = now - 2 * DAY_MS;
        let next_win_start = now + 2 * DAY_MS;
        let mut reb_rep = make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new());
        reb_rep.restart = RestartReport::Needed(PatchRestart {
            state: RestartState::Pending,
            cause: RestartCause::Ownrmm,
            since: srv_moment(now - 3 * HOUR_MS),
            until_ms: None,
            snoozes_used: 1,
            problem: Some(RestartProblem::RestartNotObserved),
            people: None,
        });
        reb_rep.missed_window =
            Some(PatchWindow { start_ms: missed_win_start, end_ms: missed_win_start + 4 * HOUR_MS });
        reb_rep.next_window = Some(PatchWindow { start_ms: next_win_start, end_ms: next_win_start + 4 * HOUR_MS });
        store_patch_report(world, &scope, &dev_reboot, &reb_rep, now - HOUR_MS).await;

        // 5. Unverified (WSUS 0-missing — counted separately from verified compliance).
        let dev_wsus =
            seed_device(world, &scope, &site, "P33-WSUS-UNVERIFIED", DeviceRing::Standard, 85, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_wsus,
            "P33-WSUS-UNVERIFIED",
            "Windows 11 Pro",
            "26100",
            "24H2",
            "Professional",
            "SN-P33-05",
            true,
            true,
            false,
            esu_na.clone(),
            now - HOUR_MS,
        )
        .await;
        let wsus_src = PatchSource { kind: SourceKind::Wsus, service_id: Some(Id::from_bytes([0x72; 16])) };
        let mut wsus_rep = make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new());
        wsus_rep.source = wsus_src.clone();
        wsus_rep.snapshot.as_mut().unwrap().source = wsus_src.clone();
        wsus_rep.attempt.as_mut().unwrap().source = wsus_src;
        store_patch_report(world, &scope, &dev_wsus, &wsus_rep, now - HOUR_MS).await;

        // 6-9. ALL FOUR Windows 10 servicing/ESU cases (`P3.3` Criterion 2):
        // 6. Win10 22H2 Pro out-of-service (`EsuStatus::Absent`) + clean 0-offered scan -> `out_of_servicing`
        let dev_w10_oos =
            seed_device(world, &scope, &site, "P33-WIN10-OOS-ABSENT", DeviceRing::Standard, 86, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_w10_oos,
            "P33-WIN10-OOS-ABSENT",
            "Windows 10 Pro",
            "19045",
            "22H2",
            "Professional",
            "SN-P33-06",
            true,
            true,
            false,
            esu_absent,
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope,
            &dev_w10_oos,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;

        // 7. Win10 Enterprise LTSC 2021 still serviced -> `current`, `serviced`
        let dev_w10_ltsc =
            seed_device(world, &scope, &site, "P33-WIN10-LTSC-2021", DeviceRing::Standard, 87, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_w10_ltsc,
            "P33-WIN10-LTSC-2021",
            "Windows 10 Enterprise LTSC 2021",
            "19044",
            "21H2",
            "EnterpriseS",
            "SN-P33-07",
            true,
            true,
            false,
            esu_na,
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope,
            &dev_w10_ltsc,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;

        // 8. Win10 22H2 Pro confirmed ESU Year 1 -> `current`, `esu_covered`
        let dev_w10_esu =
            seed_device(world, &scope, &site, "P33-WIN10-ESU-Y1", DeviceRing::Canary, 88, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_w10_esu,
            "P33-WIN10-ESU-Y1",
            "Windows 10 Pro",
            "19045",
            "22H2",
            "Professional",
            "SN-P33-08",
            true,
            true,
            false,
            esu_y1,
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope,
            &dev_w10_esu,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;

        // 9. Win10 22H2 Pro UNKNOWN ESU coverage + clean 0-offered scan -> MUST be `out_of_servicing` (NEVER `current` or `esu_covered`)!
        let dev_w10_unknown_esu =
            seed_device(world, &scope, &site, "P33-WIN10-ESU-UNKNOWN", DeviceRing::Standard, 89, enrolled_ms).await;
        store_os_and_full_inv(
            world,
            &scope,
            &dev_w10_unknown_esu,
            "P33-WIN10-ESU-UNKNOWN",
            "Windows 10 Pro",
            "19045",
            "22H2",
            "Professional",
            "SN-P33-09",
            true,
            true,
            false,
            esu_unknown,
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope,
            &dev_w10_unknown_esu,
            &make_snapshot_report(1, now - HOUR_MS, Vec::new(), Vec::new()),
            now - HOUR_MS,
        )
        .await;

        // --- Fetch Dashboard summary, devices, pending reboots, device history, CSV export, and PDF export ---
        let sum_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/patch-compliance/summary"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(sum_r.status, 200);
        let summary: PatchComplianceSummaryResponse = serde_json::from_slice(&sum_r.body).unwrap();

        let dev_r = world
            .call("GET", &format!("/api/v1/tenants/{tenant}/patch-compliance/devices"), Some(&auditor_cookie), None)
            .await;
        assert_eq!(dev_r.status, 200);
        let devices: PatchComplianceDevicesResponse = serde_json::from_slice(&dev_r.body).unwrap();

        let reb_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/patch-compliance/pending-reboots"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(reb_r.status, 200);
        let reboots: PendingRebootsResponse = serde_json::from_slice(&reb_r.body).unwrap();

        let hist_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_latency}/patch-history"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(hist_r.status, 200);
        let history: DevicePatchHistoryResponse = serde_json::from_slice(&hist_r.body).unwrap();

        let csv_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=csv"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(csv_r.status, 200);
        let csv_rows = parse_strict_csv(&csv_r.body).expect("strict RFC 4180 CSV");

        let pdf_r = world
            .call(
                "GET",
                &format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=pdf"),
                Some(&auditor_cookie),
                None,
            )
            .await;
        assert_eq!(pdf_r.status, 200);
        let parsed_pdf = verify_and_extract_pdf(&pdf_r.body).expect("valid PDF 1.4");
        let pdf_text = parsed_pdf.text_lines.join(" ").split_whitespace().collect::<Vec<_>>().join(" ");

        // --- Criterion 1 assertions: exact 9-device reconciliation & separate stale/unknown counts ---
        assert_eq!(summary.totals.total_devices, 9);
        assert_eq!(devices.total_matching, 9);
        assert_eq!(summary.totals.current, 3, "only P33-LATENCY-01, P33-WIN10-LTSC-2021, and P33-WIN10-ESU-Y1");
        assert_eq!(summary.totals.stale, 1);
        assert_eq!(summary.totals.never_scanned, 1);
        assert_eq!(summary.totals.restart_pending, 1);
        assert_eq!(summary.totals.unverified, 1);
        assert_eq!(summary.totals.out_of_servicing, 2);
        assert_eq!(summary.totals.behind, 0);
        assert_eq!(summary.totals.waiting, 0);
        assert_eq!(reboots.total_matching, 1);
        assert_eq!(reboots.devices[0].device_id, dev_reboot);

        let csv_devs: Vec<_> = csv_rows.iter().filter(|r| r[0] == "device").collect();
        assert_eq!(csv_devs.len(), 9, "CSV device rows must reconcile 1:1 with dashboard");
        let csv_sum = csv_rows.iter().find(|r| r[0] == "summary").unwrap();
        assert!(csv_sum[49].contains("total_devices=9; current=3; waiting=0; restart_pending=1; behind=0; unverified=1; stale=1; never_scanned=1; out_of_servicing=2"));
        assert!(pdf_text.contains("SECTION: DEVICES (9)"));
        assert!(pdf_text.contains("total=9 | current=3 | waiting=0 | restart_pending=1 | behind=0 | unverified=1 | stale=1 | never_scanned=1 | out_of_servicing=2"));

        // Verify failed scan never turns stale green, missed_window + next_window preserved in API, CSV & PDF.
        let stale_row = devices.devices.iter().find(|d| d.device_id == dev_stale).unwrap();
        assert_eq!(stale_row.state, PatchDeviceState::Stale);
        assert_eq!(stale_row.latest_attempt.as_ref().unwrap().result, ScanResult::Failed);
        assert_eq!(stale_row.latest_attempt.as_ref().unwrap().hresult, Some(0x8007_2EE7));
        let csv_stale = csv_devs.iter().find(|r| r[13] == "P33-STALE-LAPTOP").unwrap();
        assert_eq!(csv_stale[19], "stale");
        assert_eq!(csv_stale[29], "failed");
        assert_eq!(csv_stale[30], "0x80072EE7");

        let csv_reb = csv_devs.iter().find(|r| r[13] == "P33-REBOOT-MISSEDWIN").unwrap();
        assert_eq!(csv_reb[19], "restart_pending");
        assert_eq!(csv_reb[33], format_utc_iso_ms(next_win_start));
        assert_eq!(csv_reb[34], "true");
        assert!(pdf_text.contains(&format!("next_win={}", format_utc_iso_ms(next_win_start))));
        assert!(pdf_text.contains(&format!("missed_win={}", format_utc_iso_ms(missed_win_start))));

        // --- Criterion 2 assertions: ALL FOUR Windows 10 cases preserved in Dashboard, CSV & PDF ---
        assert_eq!(summary.servicing.serviced, 6);
        assert_eq!(summary.servicing.esu_covered, 1);
        assert_eq!(summary.servicing.out_of_servicing, 2);
        assert_eq!(summary.servicing.unknown_servicing, 0);

        let by_host = |h: &str| devices.devices.iter().find(|d| d.hostname.as_deref() == Some(h)).unwrap();
        assert_eq!(by_host("P33-WIN10-OOS-ABSENT").state, PatchDeviceState::OutOfServicing);
        assert_eq!(by_host("P33-WIN10-OOS-ABSENT").servicing.status, PatchServicingStatus::OutOfServicing);
        assert_eq!(by_host("P33-WIN10-LTSC-2021").state, PatchDeviceState::Current);
        assert_eq!(by_host("P33-WIN10-LTSC-2021").servicing.status, PatchServicingStatus::Serviced);
        assert_eq!(by_host("P33-WIN10-ESU-Y1").state, PatchDeviceState::Current);
        assert_eq!(by_host("P33-WIN10-ESU-Y1").servicing.status, PatchServicingStatus::EsuCovered);
        assert_eq!(by_host("P33-WIN10-ESU-Y1").servicing.esu_year, Some(1));
        assert_eq!(by_host("P33-WIN10-ESU-UNKNOWN").state, PatchDeviceState::OutOfServicing);
        assert_eq!(by_host("P33-WIN10-ESU-UNKNOWN").servicing.status, PatchServicingStatus::OutOfServicing);

        let csv_by_host = |h: &str| csv_devs.iter().find(|r| r[13] == h).unwrap();
        assert_eq!(csv_by_host("P33-WIN10-OOS-ABSENT")[19], "out_of_servicing");
        assert!(csv_by_host("P33-WIN10-OOS-ABSENT")[21].contains("esu_absent"));
        assert_eq!(csv_by_host("P33-WIN10-LTSC-2021")[19], "current");
        assert_eq!(csv_by_host("P33-WIN10-LTSC-2021")[20], "serviced");
        assert_eq!(csv_by_host("P33-WIN10-ESU-Y1")[19], "current");
        assert_eq!(csv_by_host("P33-WIN10-ESU-Y1")[21], "esu_covered(year_1)");
        assert_eq!(csv_by_host("P33-WIN10-ESU-UNKNOWN")[19], "out_of_servicing");
        assert!(csv_by_host("P33-WIN10-ESU-UNKNOWN")[21].contains("esu_unknown"));
        assert!(pdf_text.contains("esu_covered(year_1)"));
        assert!(pdf_text.contains("out_of_servicing(esu_absent; commercial_esu_only_caveat)"));
        assert!(pdf_text.contains("out_of_servicing(esu_unknown; commercial_esu_only_caveat)"));

        // --- Criterion 3 assertions: per-device/severity days-to-install, 12-month share, missed target + exception ---
        assert_eq!(summary.latency.overall.met, 1);
        assert_eq!(summary.latency.overall.missed, 1);
        assert_eq!(summary.latency.overall.missed_with_exception, 1);
        assert_eq!(summary.latency.overall.share_basis_points, Some(5_000));
        assert_eq!(summary.latency.critical.missed, 1);
        assert_eq!(summary.latency.critical.share_basis_points, Some(0));
        assert_eq!(summary.latency.important.met, 1);
        assert_eq!(summary.latency.important.share_basis_points, Some(10_000));

        let hist_imp = history.updates.iter().find(|u| u.update_id == upd_imp_met).unwrap();
        assert_eq!(hist_imp.latency_days, Some(4));
        assert_eq!(hist_imp.target_days, Some(30));
        let hist_crit = history.updates.iter().find(|u| u.update_id == upd_crit_missed).unwrap();
        assert_eq!(hist_crit.latency_days, Some(20));
        assert_eq!(hist_crit.target_days, Some(14));
        assert_eq!(hist_crit.exceptions.len(), 1);
        assert_eq!(hist_crit.exceptions[0].actor_display_name.as_deref(), Some("p33-admin"));
        assert_eq!(hist_crit.exceptions[0].reason, "Approved deferral for clinical ERP cutover");

        let csv_upds: Vec<_> = csv_rows.iter().filter(|r| r[0] == "update_latency").collect();
        assert_eq!(csv_upds.len(), 2);
        assert!(csv_upds.iter().any(|r| r[13] == "P33-LATENCY-01"
            && r[45] == "KB5060001"
            && r[48] == "important"
            && r[37] == "30"
            && r[49].contains("bucket=met")
            && r[49].contains("latency_days=4")));
        assert!(csv_upds.iter().any(|r| r[13] == "P33-LATENCY-01"
            && r[45] == "KB5060002"
            && r[48] == "critical"
            && r[37] == "14"
            && r[49].contains("bucket=missed")
            && r[49].contains("latency_days=20")
            && r[49].contains("has_exception=true")));

        let csv_excs: Vec<_> = csv_rows.iter().filter(|r| r[0] == "exception").collect();
        assert_eq!(csv_excs.len(), 1);
        assert_eq!(csv_excs[0][45], "kb:5060002");
        assert_eq!(csv_excs[0][46], "Approved deferral for clinical ERP cutover");
        assert!(csv_excs[0][49].contains("actor_name=p33-admin"));

        assert!(pdf_text.contains("SECTION: UPDATE LATENCY (2)"));
        assert!(pdf_text.contains("KB5060001 | sev=important"));
        assert!(pdf_text.contains("bucket=met | days=4 | target=30d"));
        assert!(pdf_text.contains("KB5060002 | sev=critical"));
        assert!(pdf_text.contains("bucket=missed | days=20 | target=14d"));
        assert!(pdf_text.contains("SECTION: EXCEPTIONS AND HOLDS (1)"));
        assert!(pdf_text.contains("actor=p33-admin"));
        assert!(pdf_text.contains("reason=Approved deferral for clinical ERP cutover"));
        verify_pdf_with_external_tools_if_present(&pdf_r.body, "SECTION: DEVICES (9)", 9);

        owned.stop().await;
    });
}

#[test]
fn tm_57_mt_299_q_300_slow_export_client_holds_export_permit_and_is_cut_off_at_idle_deadline() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpSocket;

    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            export_per_operator: 1,
            export_concurrency: 2,
            export_wait: Duration::from_millis(100),
            export_time: Duration::from_secs(5),
            export_idle: Duration::from_millis(350),
            ..roomy_bounds()
        };
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("slow-exp-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let tenant = world.tenant(&admin_cookie, "Slow Export Clinic").await;
        let auditor = world.operator("slow-exp-auditor", false).await;
        world.give(&tenant, &admin, &auditor, Role::Auditor).await;
        let aud_cookie = world.session(&auditor).await;

        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.unwrap().unwrap();
        let site = create_site(world, &scope, "Primary Clinic Site").await;

        // Seed 32 devices with 120 patch updates each (~3,840 rows -> ~2+ MiB CSV) to saturate loopback send buffers.
        for d in 0..32u8 {
            let dev = seed_device(
                world,
                &scope,
                &site,
                &format!("SLOW-EXP-WORKSTATION-{d:02}"),
                DeviceRing::Standard,
                100 + d,
                now - 30 * DAY_MS,
            )
            .await;
            let mut updates: Vec<OfferedUpdate> = (0..120u32)
                .map(|k| {
                    make_offered_update(
                        new_id().expect("upd id"),
                        5_000_000 + u32::from(d) * 1000 + k,
                        &format!("2026-06 Cumulative Security Update for Windows 11 Version 24H2 ({d:02}-{k:04})"),
                        Some(PatchSeverity::Important),
                        now - 5 * DAY_MS,
                    )
                })
                .collect();
            updates.sort_by(|a, b| a.identity.cmp(&b.identity));
            store_patch_report(
                world,
                &scope,
                &dev,
                &make_snapshot_report(1, now - 60_000, updates, Vec::new()),
                now - 60_000,
            )
            .await;
        }

        let path = format!("/api/v1/tenants/{tenant}/patch-compliance/export?format=csv");
        let addr = world.server.address(Listener::Operator);
        let raw_req = format!(
            "GET {path} HTTP/1.1\r\n\
             host: rmm.example.test\r\n\
             x-ownrmm-proxy: {OPERATOR_MARK}\r\n\
             x-ownrmm-client-address: {CLIENT}\r\n\
             cookie: {aud_cookie}\r\n\r\n"
        );

        // Connection 1: open export, read only 256 bytes (status + headers), then stop reading.
        // Cap the peer receive buffer before connecting so loopback auto-tuning cannot absorb the export.
        let socket = if addr.is_ipv4() { TcpSocket::new_v4() } else { TcpSocket::new_v6() }.expect("socket");
        socket.set_recv_buffer_size(4_096).expect("recv buffer size");
        let mut slow = socket.connect(addr).await.expect("connect slow export");
        slow.write_all(raw_req.as_bytes()).await.expect("write slow export req");
        let mut head_buf = [0u8; 256];
        let n = tokio::time::timeout(Duration::from_secs(5), slow.read(&mut head_buf))
            .await
            .expect("export headers arrive")
            .expect("read export headers");
        assert!(
            n > 0 && std::str::from_utf8(&head_buf[..n]).unwrap_or("").starts_with("HTTP/1.1 200 "),
            "expected 200 on first export"
        );

        // While connection 1 is stalled mid-stream, a second concurrent export by the same auditor MUST
        // observe `export_per_operator = 1` (`429 rate_limited`) because ExportPermit is held by the body stream!
        let second = world.call("GET", &path, Some(&aud_cookie), None).await;
        assert_eq!(
            second.status, 429,
            "TM-57 / MT-299: stalled export must retain ExportPermit until write completes or aborts (got {})",
            second.status
        );

        // Wait past `export_idle = 350 ms` so the server cuts off connection 1 and drops its ExportPermit.
        tokio::time::sleep(Duration::from_millis(750)).await;
        let mut drained = n;
        let mut buf = [0u8; 16_384];
        loop {
            match tokio::time::timeout(Duration::from_secs(2), slow.read(&mut buf)).await {
                Ok(Ok(0)) | Ok(Err(_)) => break,
                Ok(Ok(k)) => drained += k,
                Err(_) => break,
            }
        }
        drop(slow);

        // Once the stalled export is cut off, the auditor's permit is released and a normal export succeeds,
        // and we verify the stalled client received strictly fewer bytes than the full export.
        let third = world.call("GET", &path, Some(&aud_cookie), None).await;
        assert_eq!(third.status, 200, "permit must be released after slow export cutoff");
        assert!(
            third.body.len() > 1_000_000,
            "fixture must exceed 1 MiB to saturate loopback buffers, got {} B",
            third.body.len()
        );
        assert!(
            drained < third.body.len(),
            "stalled export must be cut off before finishing ({drained} vs {} B)",
            third.body.len()
        );

        owned.stop().await;
    });
}
