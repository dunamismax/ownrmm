//! Real-socket integration tests for `P3.3b` patch compliance rollups, device drilldown, fleet
//! pending reboots, and rolling-year device patch history (`docs/spec/multi-tenancy.md`, `MT-293` to
//! `MT-297`; `docs/spec/patching.md`, `WU-21`, `WU-25`, `WU-64`, `WU-70`, `WU-75`, `WU-100` to
//! `WU-112`, `WU-157`; `docs/decisions.md`, `Q-50`, `Q-125`, `Q-268`).

use std::collections::{BTreeMap, BTreeSet};

use ownrmm_db::platform::PlatformTx;
use ownrmm_db::{
    CommitInventoryInput, CommitPatchReportInput, CommitPatchReportOutcome, Hold, NewDecision, NewDevice, PolicyTarget,
    Role, SaveCompiledPolicyInput, TenantScope, UpdateException,
};
use ownrmm_policy::{
    CalendarDate, DefenderBuiltins, DefenderCompileInput, DeviceInput, LIFECYCLE_TABLE_VERSION, PolicyLayer,
    WINDOWS_10_ESU_YEARS, WindowsUpdateInput,
};
use ownrmm_proto::api::{
    DevicePatchHistoryResponse, DeviceRing, PatchComplianceDeviceRow, PatchComplianceDevicesResponse,
    PatchComplianceSummaryResponse, PatchDeviceState, PatchExceptionSource, PatchRestartPolicy, PatchServicingStatus,
    PendingRebootsResponse,
};
use ownrmm_proto::channel::Timezone;
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::{
    AssemblyOutcome, EsuReadiness, EsuStatus, INVENTORY_ASSEMBLY_TIMEOUT_MS, InventorySectionData, InventoryTimeSource,
    Observed, OsDetail, OsInventory, PendingReboot, PendingRebootReason, ReadinessCheck, ReadinessCheckStatus,
    ReadinessInventory, SectionAssembler, SecureBoot2023Readiness, SecureBootServicingStatus, TriState,
    Windows11Checks, Windows11Readiness, split_section,
};
use ownrmm_proto::patch::*;
use ownrmm_proto::policy::{
    DEFENDER_FAMILY, PolicyLevel, ProvenanceSource, UpdateDecision, UpdateKey, WINDOWS_UPDATE_FAMILY,
    WindowsUpdatePolicyDocument,
};

use super::world::{World, actions, detail_of};
use super::*;
use crate::entropy::new_id;

const HOUR_MS: u64 = 3_600_000;
const DAY_MS: u64 = 86_400_000;

/// Fixed evaluation timestamp: `2026-06-15T12:00:00Z` (strictly inside Windows 10 22H2 commercial
/// ESU Year 1 and before Windows 10 Enterprise LTSC 2021 / Windows 11 24H2 end-of-servicing).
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

fn wsus_source() -> PatchSource {
    PatchSource { kind: SourceKind::Wsus, service_id: Some(Id::from_bytes([0x72; 16])) }
}

fn make_os_inventory(
    hostname: &str,
    name: &str,
    build: &str,
    display_version: &str,
    edition: &str,
    pending_reboot: Option<PendingReboot>,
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
        pending_reboot: Observed::ok(pending_reboot.unwrap_or(PendingReboot { required: false, reasons: Vec::new() })),
        timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::new(),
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
            firmware_capable: TriState::NotApplicable,
            certificates_present: TriState::NotApplicable,
            servicing_status: SecureBootServicingStatus::NotApplicable,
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
    let mut tx = scope.begin(&world.db).await.expect("begin inv");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    tx.commit_inventory_section(&CommitInventoryInput {
        current_row_id: new_id().expect("id"),
        history_row_id: new_id().expect("id"),
        device_id: device_id.clone(),
        completed: &completed,
        software_row_ids: &[],
        received_at_ms: at_ms,
        history_limit: 100,
    })
    .await
    .expect("commit_inventory_section");
    tx.commit().await.expect("commit inv");
}

async fn store_os_and_esu(
    world: &World,
    scope: &TenantScope,
    device_id: &Id,
    os: OsInventory,
    esu: Option<EsuReadiness>,
    at_ms: u64,
) {
    store_inventory_section(world, scope, device_id, InventorySectionData::Os(Box::new(os)), at_ms).await;
    if let Some(esu) = esu {
        store_inventory_section(
            world,
            scope,
            device_id,
            InventorySectionData::Readiness(Box::new(make_readiness_inventory(esu))),
            at_ms,
        )
        .await;
    }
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
    enrolled_ms: u64,
    key_byte: u8,
) -> Id {
    let id = new_id().expect("device id");
    let mut tx = scope.begin(&world.db).await.expect("begin device");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
    let mut pk = [0u8; 32];
    pk[0] = key_byte;
    pk[31] = key_byte.wrapping_mul(7).wrapping_add(3);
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
    tx.commit().await.expect("commit device");
    id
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
    let mut tx = scope.begin(&world.db).await.expect("begin patch");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let outcome = tx
        .commit_patch_report(&CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_row_ids,
            device_id,
            report,
            received_at_ms: received_ms,
        })
        .await
        .expect("commit_patch_report");
    assert!(matches!(outcome, CommitPatchReportOutcome::Accepted { .. }), "expected Accepted, got {outcome:?}");
    tx.commit().await.expect("commit patch");
}

fn published(at_ms: u64) -> Option<ReleaseEvidence> {
    Some(ReleaseEvidence { kind: EvidenceKind::Published, at_ms })
}

fn offered_update(
    uid: Id,
    rev: u32,
    kb: u32,
    classification: Classification,
    severity: Option<PatchSeverity>,
    evidence: Option<ReleaseEvidence>,
) -> OfferedUpdate {
    OfferedUpdate {
        identity: UpdateIdentity::new(uid, rev).expect("identity"),
        kbs: KbNumbers { numbers: vec![kb], truncated: false },
        title: format!("Security Update KB{kb} (rev {rev})"),
        classification,
        severity,
        optional: false,
        beta: false,
        hidden: false,
        downloaded: false,
        max_download_bytes: Some(2_000_000),
        evidence,
        evidence_changed: false,
        supersedes: Vec::new(),
        decision: PatchDecision::Eligible,
        eligible_at_ms: None,
        attention: None,
    }
}

async fn save_wu_policy(world: &World, scope: &TenantScope, device_id: &Id, scan_h: u32, restart: &str) -> Sha256Hex {
    let raw = format!(r#"{{"scan_interval_hours":{{"value":{scan_h}}},"restart_policy":{{"value":"{restart}"}}}}"#);
    let doc = WindowsUpdatePolicyDocument::decode(raw.as_bytes()).expect("valid WU policy doc");
    let layer = PolicyLayer {
        source: ProvenanceSource {
            level: PolicyLevel::Tenant,
            tag_priority: None,
            target: Some(scope.tenant().as_str().to_owned()),
            policy_id: Some(new_id().expect("policy id")),
            policy_version: 1,
        },
        document: doc,
    };
    let input = DeviceInput {
        defender: DefenderCompileInput { device_id: device_id.clone(), builtin_version: 1, layers: Vec::new() },
        updates: WindowsUpdateInput { ring: DeviceRing::Standard, layers: vec![layer], decisions: Vec::new() },
    };
    let schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1_u16), (WINDOWS_UPDATE_FAMILY.to_owned(), 1_u16)]);
    let compiled = input.compile(&schemas, &DefenderBuiltins::v1()).expect("compile WU policy");
    let hash = compiled.sha256.0;
    let mut tx = scope.begin(&world.db).await.expect("begin policy");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let (global_policy_version, builtin_policy_version) =
        match tx.lock_device_for_recompile(device_id).await.expect("lock device") {
            ownrmm_db::RecompileDeviceCheck::Due { global_policy_version, builtin_policy_version }
            | ownrmm_db::RecompileDeviceCheck::AlreadyCurrent {
                global_policy_version, builtin_policy_version, ..
            } => (global_policy_version, builtin_policy_version),
            ownrmm_db::RecompileDeviceCheck::RevokedOrMissing => {
                panic!("save_wu_policy called for revoked or missing device")
            }
        };
    tx.save_compiled_policy(&SaveCompiledPolicyInput {
        row_id: new_id().expect("compiled row id"),
        device_id: device_id.clone(),
        document: &compiled.canonical_bytes,
        sha256: hash,
        unsupported_families: &[],
        global_policy_version,
        builtin_policy_version,
        compiled_ms: world.now_ms(),
    })
    .await
    .expect("save_compiled_policy");
    tx.commit().await.expect("commit policy");
    compiled.sha256
}

#[allow(clippy::too_many_arguments)]
fn base_report(
    seq: u64,
    collected_ms: u64,
    source: PatchSource,
    policy_sha256: Option<Sha256Hex>,
    attempt: Option<ScanAttempt>,
    snapshot: Option<PatchSnapshot>,
    outcomes: Vec<PatchOutcome>,
    restart: RestartReport,
) -> PatchReport {
    let mut outcomes = outcomes;
    outcomes.sort_by(|a, b| a.outcome_id.cmp(&b.outcome_id));
    PatchReport {
        report_id: new_id().expect("report id"),
        sequence: seq,
        collected: srv_moment(collected_ms),
        policy_sha256,
        control: PatchControl::Enforce,
        manager: UpdateManager::None,
        source,
        automatic_updates: AutomaticUpdates::Held,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt,
        snapshot,
        outcomes,
        restart,
        next_window: None,
        missed_window: None,
        restarts_left: None,
        last_restart: None,
        raised_settings: Vec::new(),
    }
}

async fn get_json<T: serde::de::DeserializeOwned>(world: &World, path: &str, cookie: &str) -> T {
    let reply = world.call("GET", path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).unwrap_or_else(|err| panic!("parse {path}: {err}: {}", reply.text()))
}

async fn collect_all_devices(
    world: &World,
    base_path: &str,
    cookie: &str,
    limit: u32,
) -> (u64, Vec<PatchComplianceDeviceRow>) {
    let mut all = Vec::new();
    let mut after: Option<String> = None;
    let mut total_matching = None;
    let sep = if base_path.contains('?') { '&' } else { '?' };
    loop {
        let path = match &after {
            Some(c) => format!("{base_path}{sep}limit={limit}&after={c}"),
            None => format!("{base_path}{sep}limit={limit}"),
        };
        let page: PatchComplianceDevicesResponse = get_json(world, &path, cookie).await;
        if let Some(prev) = total_matching {
            assert_eq!(prev, page.total_matching, "total_matching stable across pages");
        } else {
            total_matching = Some(page.total_matching);
        }
        assert!(page.devices.len() <= limit as usize);
        all.extend(page.devices);
        match page.next_cursor {
            Some(c) => after = Some(c),
            None => break,
        }
    }
    let total = total_matching.unwrap_or(0);
    assert_eq!(all.len() as u64, total, "paginated count == total_matching");
    let unique: BTreeSet<&str> = all.iter().map(|d| d.device_id.as_str()).collect();
    assert_eq!(unique.len(), all.len(), "no duplicate devices across pages");
    (total, all)
}

#[test]
fn p3_3b_mt_293_to_mt_297_fixed_two_tenant_dataset_exact_equality_and_roles() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        // Start slightly before `now` so TOTP sign-in advances stay strictly monotonic up to `now`.
        world.wall().set_ms(now - 240_000);

        let admin = world.operator("alice-admin", true).await;
        let multi_op = world.operator("bob-multi", false).await;
        let auditor_a = world.operator("carol-auditor", false).await;
        let tech_a = world.operator("dave-tech", false).await;
        let former_op = world.operator("former-op", false).await;

        let admin_cookie = world.session(&admin).await;

        let tenant_a = world.tenant(&admin_cookie, "Tenant Alpha").await;
        let tenant_b = world.tenant(&admin_cookie, "Tenant Beta").await;

        world.give(&tenant_a, &admin, &multi_op, Role::TenantAdmin).await;
        world.give(&tenant_b, &admin, &multi_op, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor_a, Role::Auditor).await;
        world.give(&tenant_a, &admin, &tech_a, Role::Technician).await;
        world.give(&tenant_a, &admin, &former_op, Role::TenantAdmin).await;

        let scope_a = TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.unwrap().unwrap();
        let scope_b = TenantScope::for_operator(&world.db, &admin.id, &tenant_b).await.unwrap().unwrap();

        let site_a1 = create_site(world, &scope_a, "Alpha-HQ").await;
        let site_a2 = create_site(world, &scope_a, "Alpha-Branch").await;
        let site_b1 = create_site(world, &scope_b, "Beta-Main").await;

        let win11_24h2 =
            |host: &str| make_os_inventory(host, "Microsoft Windows 11 Pro", "26100", "24H2", "Professional", None);
        let win10_22h2 =
            |host: &str| make_os_inventory(host, "Microsoft Windows 10 Pro", "19045", "22H2", "Professional", None);
        let win10_ltsc_2021 = |host: &str| {
            make_os_inventory(host, "Microsoft Windows 10 Enterprise LTSC 2021", "19044", "21H2", "EnterpriseS", None)
        };
        let win10_home =
            |host: &str| make_os_inventory(host, "Microsoft Windows 10 Home", "19045", "22H2", "Core", None);
        let esu_absent = || EsuReadiness {
            applicable: true,
            status: EsuStatus::Absent,
            licensed_year: None,
            activation_id: None,
            detail: None,
        };
        let esu_y1 = || EsuReadiness {
            applicable: true,
            status: EsuStatus::Activated,
            licensed_year: Some(1),
            activation_id: Some(Id::parse(WINDOWS_10_ESU_YEARS[0].activation_id).expect("esu uuid")),
            detail: None,
        };

        // --- Tenant A: 12 active devices covering all 8 WU-104 states + 1 revoked device ---
        let enrolled_ms = now - 60 * DAY_MS;

        // 1. out_of_servicing: Win10 Pro 22H2 without ESU, 0 missing updates (never current!)
        let d_a_oos = seed_device(world, &scope_a, &site_a1, "a-oos-win10", DeviceRing::Standard, enrolled_ms, 1).await;
        store_os_and_esu(world, &scope_a, &d_a_oos, win10_22h2("a-oos-win10"), Some(esu_absent()), now - HOUR_MS).await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_oos,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 2. current (commercial ESU Y1): 2 rolling-year updates (1 met with 2 revisions collapsed, 1 missed) -> share 5000 bps
        let d_a_esu = seed_device(world, &scope_a, &site_a1, "a-cur-esu", DeviceRing::Canary, enrolled_ms, 2).await;
        store_os_and_esu(world, &scope_a, &d_a_esu, win10_22h2("a-cur-esu"), Some(esu_y1()), now - HOUR_MS).await;
        let u_met = Id::from_bytes([0xA1; 16]);
        let u_missed = Id::from_bytes([0xA2; 16]);
        store_patch_report(
            world,
            &scope_a,
            &d_a_esu,
            &base_report(
                1,
                now - 19 * DAY_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - 19 * DAY_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 2,
                    last_complete: Some(srv_moment(now - 19 * DAY_MS)),
                    updates: vec![
                        offered_update(
                            u_met.clone(),
                            100,
                            5031001,
                            Classification::SecurityUpdates,
                            Some(PatchSeverity::Critical),
                            published(now - 20 * DAY_MS),
                        ),
                        offered_update(
                            u_missed.clone(),
                            100,
                            5031002,
                            Classification::SecurityUpdates,
                            Some(PatchSeverity::Critical),
                            published(now - 40 * DAY_MS),
                        ),
                    ],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - 19 * DAY_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_esu,
            &base_report(
                2,
                now - 15 * DAY_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - 15 * DAY_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 2,
                    last_complete: Some(srv_moment(now - 15 * DAY_MS)),
                    updates: vec![
                        offered_update(
                            u_met.clone(),
                            200,
                            5031001,
                            Classification::SecurityUpdates,
                            Some(PatchSeverity::Critical),
                            published(now - 20 * DAY_MS),
                        ),
                        offered_update(
                            u_missed.clone(),
                            100,
                            5031002,
                            Classification::SecurityUpdates,
                            Some(PatchSeverity::Critical),
                            published(now - 40 * DAY_MS),
                        ),
                    ],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - 15 * DAY_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_esu,
            &base_report(
                3,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                vec![
                    PatchOutcome {
                        outcome_id: new_id().unwrap(),
                        operation: OutcomeOperation::Install,
                        identity: UpdateIdentity::new(u_met.clone(), 200).unwrap(),
                        state: OutcomeState::Verified,
                        started: srv_moment(now - 10 * DAY_MS - HOUR_MS),
                        changed: srv_moment(now - 10 * DAY_MS),
                        licence_accepted: false,
                        hresult: None,
                        policy_sha256: None,
                    },
                    PatchOutcome {
                        outcome_id: new_id().unwrap(),
                        operation: OutcomeOperation::Observed,
                        identity: UpdateIdentity::new(u_missed.clone(), 100).unwrap(),
                        state: OutcomeState::Verified,
                        started: srv_moment(now - 20 * DAY_MS - HOUR_MS),
                        changed: srv_moment(now - 20 * DAY_MS),
                        licence_accepted: false,
                        hresult: None,
                        policy_sha256: None,
                    },
                ],
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 3. current (Win10 LTSC 2021): 1 met Important update (5d <= 30d)
        let d_a_ltsc = seed_device(world, &scope_a, &site_a2, "a-cur-ltsc", DeviceRing::Critical, enrolled_ms, 3).await;
        store_os_and_esu(world, &scope_a, &d_a_ltsc, win10_ltsc_2021("a-cur-ltsc"), None, now - HOUR_MS).await;
        let u_imp = Id::from_bytes([0xA3; 16]);
        store_patch_report(
            world,
            &scope_a,
            &d_a_ltsc,
            &base_report(
                1,
                now - 9 * DAY_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - 9 * DAY_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 1,
                    last_complete: Some(srv_moment(now - 9 * DAY_MS)),
                    updates: vec![offered_update(
                        u_imp.clone(),
                        100,
                        5031003,
                        Classification::SecurityUpdates,
                        Some(PatchSeverity::Important),
                        published(now - 10 * DAY_MS),
                    )],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - 9 * DAY_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_ltsc,
            &base_report(
                2,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                vec![PatchOutcome {
                    outcome_id: new_id().unwrap(),
                    operation: OutcomeOperation::Install,
                    identity: UpdateIdentity::new(u_imp.clone(), 100).unwrap(),
                    state: OutcomeState::Verified,
                    started: srv_moment(now - 5 * DAY_MS - HOUR_MS),
                    changed: srv_moment(now - 5 * DAY_MS),
                    licence_accepted: false,
                    hresult: None,
                    policy_sha256: None,
                }],
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 4. never_scanned: failed attempt, snapshot = None
        let d_a_never =
            seed_device(world, &scope_a, &site_a1, "a-never-scanned", DeviceRing::Standard, enrolled_ms, 4).await;
        store_os_and_esu(world, &scope_a, &d_a_never, win11_24h2("a-never-scanned"), None, now - HOUR_MS).await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_never,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                Some(ScanAttempt {
                    trigger: ScanTrigger::Schedule,
                    started: srv_moment(now - HOUR_MS - 5_000),
                    finished: srv_moment(now - HOUR_MS),
                    result: ScanResult::Failed,
                    source: wu_source(),
                    hresult: Some(0x8024_0022),
                }),
                None,
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 5. stale: prior green scan aged 60h (> 48.4h) + fresh FAILED scan attempt (never turns/stays green!)
        let d_a_stale =
            seed_device(world, &scope_a, &site_a2, "a-stale-failed", DeviceRing::Standard, enrolled_ms, 5).await;
        store_os_and_esu(world, &scope_a, &d_a_stale, win11_24h2("a-stale-failed"), None, now - HOUR_MS).await;
        let stale_snap = PatchSnapshot {
            observed: srv_moment(now - 60 * HOUR_MS),
            source: wu_source(),
            incomplete: Vec::new(),
            offered: 0,
            last_complete: Some(srv_moment(now - 60 * HOUR_MS)),
            updates: Vec::new(),
        };
        store_patch_report(
            world,
            &scope_a,
            &d_a_stale,
            &base_report(
                1,
                now - 60 * HOUR_MS,
                wu_source(),
                None,
                None,
                Some(stale_snap.clone()),
                Vec::new(),
                RestartReport::None,
            ),
            now - 60 * HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_stale,
            &base_report(
                2,
                now - 5 * 60_000,
                wu_source(),
                None,
                Some(ScanAttempt {
                    trigger: ScanTrigger::Schedule,
                    started: srv_moment(now - 6 * 60_000),
                    finished: srv_moment(now - 5 * 60_000),
                    result: ScanResult::Failed,
                    source: wu_source(),
                    hresult: Some(0x8007_2EE7),
                }),
                Some(stale_snap),
                Vec::new(),
                RestartReport::None,
            ),
            now - 5 * 60_000,
        )
        .await;

        // 6. unverified (WSUS with 0 missing)
        let d_a_wsus = seed_device(world, &scope_a, &site_a1, "a-unv-wsus", DeviceRing::Critical, enrolled_ms, 6).await;
        store_os_and_esu(world, &scope_a, &d_a_wsus, win11_24h2("a-unv-wsus"), None, now - HOUR_MS).await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_wsus,
            &base_report(
                1,
                now - HOUR_MS,
                wsus_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wsus_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 7. unverified (incomplete snapshot preserving last_complete = now - 10h)
        let d_a_inc =
            seed_device(world, &scope_a, &site_a2, "a-unv-incomplete", DeviceRing::Canary, enrolled_ms, 7).await;
        store_os_and_esu(world, &scope_a, &d_a_inc, win11_24h2("a-unv-incomplete"), None, now - HOUR_MS).await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_inc,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: vec![IncompleteReason::Cut],
                    offered: 0,
                    last_complete: Some(srv_moment(now - 10 * HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 8. unverified (unknown-date missing update -> Outside(NoReleaseDate) yet visible in history!)
        let d_a_nodate =
            seed_device(world, &scope_a, &site_a1, "a-unv-nodate", DeviceRing::Standard, enrolled_ms, 8).await;
        store_os_and_esu(world, &scope_a, &d_a_nodate, win11_24h2("a-unv-nodate"), None, now - HOUR_MS).await;
        let u_nodate = Id::from_bytes([0xA8; 16]);
        store_patch_report(
            world,
            &scope_a,
            &d_a_nodate,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 1,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: vec![offered_update(
                        u_nodate.clone(),
                        100,
                        5038888,
                        Classification::SecurityUpdates,
                        Some(PatchSeverity::Critical),
                        None,
                    )],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // 9. behind: past 14d target + WU-107 exception (by disabled former_op) + overlapping historical hold + matching compiled policy
        let d_a_behind =
            seed_device(world, &scope_a, &site_a1, "a-behind-exc", DeviceRing::Standard, enrolled_ms, 9).await;
        store_os_and_esu(world, &scope_a, &d_a_behind, win11_24h2("a-behind-exc"), None, now - HOUR_MS).await;
        let behind_policy_sha = save_wu_policy(world, &scope_a, &d_a_behind, 22, "notify").await;
        let u_behind = Id::from_bytes([0xA9; 16]);
        store_patch_report(
            world,
            &scope_a,
            &d_a_behind,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                Some(behind_policy_sha),
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 1,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: vec![offered_update(
                        u_behind.clone(),
                        100,
                        5044444,
                        Classification::SecurityUpdates,
                        Some(PatchSeverity::Critical),
                        published(now - 20 * DAY_MS),
                    )],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;
        {
            let mut tx = scope_a.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.unwrap(), Some(false));
            tx.record_update_exception(
                &UpdateException {
                    id: new_id().unwrap(),
                    level: "device".to_owned(),
                    target: Some(d_a_behind.clone()),
                    key: UpdateKey::Kb(5044444),
                    reason: "Vendor EHR patch compatibility hold".to_owned(),
                    recorded_by: former_op.id.clone(),
                    recorded_ms: now - 5 * DAY_MS,
                    closes_missing: false,
                },
                10_000,
            )
            .await
            .unwrap();
            let hold_id = new_id().unwrap();
            let hold_key = UpdateKey::Kb(5044444);
            tx.set_update_decision(
                &PolicyTarget::Tenant,
                &NewDecision {
                    id: &hold_id,
                    key: &hold_key,
                    decision: UpdateDecision::Hold,
                    locked: false,
                    reason: "Temporary staging hold",
                    by: &admin.id,
                    now_ms: now - 18 * DAY_MS,
                },
                2_000,
            )
            .await
            .unwrap();
            tx.withdraw_update_decision(&hold_id, "Hold lifted after QA", &admin.id, now - 12 * DAY_MS).await.unwrap();
            tx.commit().await.unwrap();
        }
        {
            let mut ptx = PlatformTx::begin(&world.db).await.unwrap();
            ptx.disable_operator(&former_op.id, now - DAY_MS).await.unwrap();
            ptx.commit().await.unwrap();
        }

        // 10. restart_pending (with RestartNotObserved, NEWER since = -2h -> MUST sort strictly FIRST!)
        let d_a_reb_prob =
            seed_device(world, &scope_a, &site_a2, "a-reboot-problem", DeviceRing::Canary, enrolled_ms, 10).await;
        store_os_and_esu(world, &scope_a, &d_a_reb_prob, win11_24h2("a-reboot-problem"), None, now - HOUR_MS).await;
        let prob_sha = save_wu_policy(world, &scope_a, &d_a_reb_prob, 22, "notify").await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_reb_prob,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                Some(prob_sha),
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::Needed(PatchRestart {
                    state: RestartState::Snoozed,
                    cause: RestartCause::Ownrmm,
                    since: srv_moment(now - 2 * HOUR_MS),
                    until_ms: Some(now + 4 * HOUR_MS),
                    snoozes_used: 2,
                    problem: Some(RestartProblem::RestartNotObserved),
                    people: None,
                }),
            ),
            now - HOUR_MS,
        )
        .await;

        // 11. restart_pending (normal pending, OLDER since = -12h -> sorts SECOND after RestartNotObserved)
        let d_a_reb_norm =
            seed_device(world, &scope_a, &site_a1, "a-reboot-normal", DeviceRing::Critical, enrolled_ms, 11).await;
        store_os_and_esu(world, &scope_a, &d_a_reb_norm, win11_24h2("a-reboot-normal"), None, now - HOUR_MS).await;
        store_patch_report(
            world,
            &scope_a,
            &d_a_reb_norm,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::Needed(PatchRestart {
                    state: RestartState::Pending,
                    cause: RestartCause::Other,
                    since: srv_moment(now - 12 * HOUR_MS),
                    until_ms: None,
                    snoozes_used: 0,
                    problem: None,
                    people: None,
                }),
            ),
            now - HOUR_MS,
        )
        .await;

        // 12. waiting (missing critical inside 14d target -> not_due) + heartbeat-only pending_reboot (WU-110 vs WU-104!)
        let d_a_wait =
            seed_device(world, &scope_a, &site_a2, "a-waiting-hb-reboot", DeviceRing::Standard, enrolled_ms, 12).await;
        store_os_and_esu(
            world,
            &scope_a,
            &d_a_wait,
            make_os_inventory(
                "a-waiting-hb-reboot",
                "Microsoft Windows 11 Pro",
                "26100",
                "24H2",
                "Professional",
                Some(PendingReboot { required: true, reasons: vec![PendingRebootReason::Cbs] }),
            ),
            None,
            now - HOUR_MS,
        )
        .await;
        let u_wait = Id::from_bytes([0xAC; 16]);
        store_patch_report(
            world,
            &scope_a,
            &d_a_wait,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 1,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: vec![offered_update(
                        u_wait.clone(),
                        100,
                        5049999,
                        Classification::SecurityUpdates,
                        Some(PatchSeverity::Critical),
                        published(now - 5 * DAY_MS),
                    )],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;
        world.database.seed_pending_reboot_monitor(&new_id().unwrap(), &tenant_a, &d_a_wait, now - 6 * HOUR_MS).await;

        // 13. Revoked device in Tenant A (excluded from summary/devices/pending-reboots, readable on patch-history)
        let d_a_revoked =
            seed_device(world, &scope_a, &site_a1, "a-revoked-device", DeviceRing::Standard, enrolled_ms, 13).await;
        store_os_and_esu(world, &scope_a, &d_a_revoked, win11_24h2("a-revoked-device"), None, now - HOUR_MS).await;
        {
            let mut tx = scope_a.begin(&world.db).await.unwrap();
            assert_eq!(tx.lock_tenant(Hold::Shared).await.unwrap(), Some(false));
            tx.revoke_device(&d_a_revoked, now - 10_000).await.unwrap();
            tx.commit().await.unwrap();
        }

        // --- Tenant B: 2 active devices ---
        let d_b_unknown =
            seed_device(world, &scope_b, &site_b1, "b-unknown-os", DeviceRing::Standard, enrolled_ms, 21).await;
        store_patch_report(
            world,
            &scope_b,
            &d_b_unknown,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        let d_b_consumer =
            seed_device(world, &scope_b, &site_b1, "b-consumer-esu", DeviceRing::Critical, enrolled_ms, 22).await;
        store_os_and_esu(
            world,
            &scope_b,
            &d_b_consumer,
            win10_home("b-consumer-esu"),
            Some(esu_absent()),
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope_b,
            &d_b_consumer,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 0,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: Vec::new(),
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;

        // Sign in remaining operators monotonically before pinning the exact evaluation clock `now`.
        let multi_cookie = world.session(&multi_op).await;
        let auditor_cookie = world.session(&auditor_a).await;
        let tech_cookie = world.session(&tech_a).await;
        assert!(world.now_ms() <= now, "sign-in advances stayed strictly before eval_now_ms");
        world.wall().set_ms(now);

        let count_sa_patch_views = || async {
            world
                .platform_audit()
                .await
                .into_iter()
                .filter(|e| e.entry.action == "super_admin.view" && detail_of(e, "view") == Some("patch_compliance"))
                .count()
        };
        assert_eq!(count_sa_patch_views().await, 0);

        // --- 1. Super Admin fleet summary & MT-94 hourly audit check ---
        let fleet_sum: PatchComplianceSummaryResponse =
            get_json(world, "/api/v1/patch-compliance/summary", &admin_cookie).await;
        assert_eq!(count_sa_patch_views().await, 1, "first super_admin fleet call audits once (MT-94)");
        assert_eq!(fleet_sum.evaluated_at_ms, now);
        assert_eq!(fleet_sum.lifecycle_table_version, LIFECYCLE_TABLE_VERSION);
        assert!(!fleet_sum.sites_truncated);

        assert_eq!(fleet_sum.totals.total_devices, 14);
        assert_eq!(fleet_sum.totals.out_of_servicing, 2);
        assert_eq!(fleet_sum.totals.never_scanned, 1);
        assert_eq!(fleet_sum.totals.stale, 1);
        assert_eq!(fleet_sum.totals.unverified, 4);
        assert_eq!(fleet_sum.totals.behind, 1);
        assert_eq!(fleet_sum.totals.restart_pending, 2);
        assert_eq!(fleet_sum.totals.waiting, 1);
        assert_eq!(fleet_sum.totals.current, 2);
        assert_eq!(
            fleet_sum.totals.out_of_servicing
                + fleet_sum.totals.never_scanned
                + fleet_sum.totals.stale
                + fleet_sum.totals.unverified
                + fleet_sum.totals.behind
                + fleet_sum.totals.restart_pending
                + fleet_sum.totals.waiting
                + fleet_sum.totals.current,
            fleet_sum.totals.total_devices
        );

        assert_eq!(fleet_sum.servicing.serviced, 10);
        assert_eq!(fleet_sum.servicing.esu_covered, 1);
        assert_eq!(fleet_sum.servicing.out_of_servicing, 2);
        assert_eq!(fleet_sum.servicing.unknown_servicing, 1);

        assert_eq!(fleet_sum.latency.overall.met, 2);
        assert_eq!(fleet_sum.latency.overall.missed, 2);
        assert_eq!(fleet_sum.latency.overall.missed_with_exception, 1);
        assert_eq!(fleet_sum.latency.overall.not_due, 1);
        assert_eq!(fleet_sum.latency.overall.outside, 1);
        assert_eq!(fleet_sum.latency.overall.share_basis_points, Some(5_000));
        assert_eq!(fleet_sum.latency.critical.met, 1);
        assert_eq!(fleet_sum.latency.critical.missed, 2);
        assert_eq!(fleet_sum.latency.critical.missed_with_exception, 1);
        assert_eq!(fleet_sum.latency.critical.not_due, 1);
        assert_eq!(fleet_sum.latency.critical.outside, 1);
        assert_eq!(fleet_sum.latency.critical.share_basis_points, Some(3_333));
        assert_eq!(fleet_sum.latency.important.met, 1);
        assert_eq!(fleet_sum.latency.important.missed, 0);
        assert_eq!(fleet_sum.latency.important.share_basis_points, Some(10_000));
        assert_eq!(fleet_sum.latency.moderate.share_basis_points, None);

        // Exact reconciliation: sum of per-tenant, per-site, and per-ring rollups == fleet totals!
        assert_eq!(fleet_sum.tenants.len(), 2);
        assert_eq!(fleet_sum.sites.len(), 3);
        assert_eq!(fleet_sum.rings.len(), 3);
        assert_eq!(fleet_sum.tenants.iter().map(|t| t.counts.total_devices).sum::<u64>(), 14);
        assert_eq!(fleet_sum.sites.iter().map(|s| s.counts.total_devices).sum::<u64>(), 14);
        assert_eq!(fleet_sum.rings.iter().map(|r| r.counts.total_devices).sum::<u64>(), 14);

        let tenant_a_sum: PatchComplianceSummaryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/patch-compliance/summary"), &admin_cookie).await;
        let tenant_a_fleet_filtered: PatchComplianceSummaryResponse =
            get_json(world, &format!("/api/v1/patch-compliance/summary?tenant_id={tenant_a}"), &admin_cookie).await;
        assert_eq!(count_sa_patch_views().await, 1, "hourly MT-94 deduplication suppresses second entry");

        assert_eq!(tenant_a_sum.totals, tenant_a_fleet_filtered.totals);
        assert_eq!(tenant_a_sum.servicing, tenant_a_fleet_filtered.servicing);
        assert_eq!(tenant_a_sum.latency, tenant_a_fleet_filtered.latency);
        assert_eq!(tenant_a_sum.sites, tenant_a_fleet_filtered.sites);
        assert_eq!(tenant_a_sum.rings, tenant_a_fleet_filtered.rings);
        assert_eq!(tenant_a_sum.totals.total_devices, 12);
        assert!(tenant_a_sum.policy_revision.is_some());

        let tenant_b_sum: PatchComplianceSummaryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_b}/patch-compliance/summary"), &admin_cookie).await;
        assert_eq!(tenant_b_sum.totals.total_devices, 2);
        assert_eq!(tenant_b_sum.totals.out_of_servicing, 1);
        assert_eq!(tenant_b_sum.totals.unverified, 1);
        assert_eq!(tenant_b_sum.servicing.out_of_servicing, 1);
        assert_eq!(tenant_b_sum.servicing.unknown_servicing, 1);
        assert_eq!(tenant_b_sum.latency.overall.met, 0);
        assert_eq!(tenant_b_sum.latency.overall.missed, 0);
        assert_eq!(tenant_b_sum.latency.overall.share_basis_points, None);

        let bad_uuid = "00000000-0000-4000-8000-000000000000";
        let r_bad_t = world
            .call("GET", &format!("/api/v1/patch-compliance/summary?tenant_id={bad_uuid}"), Some(&admin_cookie), None)
            .await;
        assert_eq!((r_bad_t.status, error_code(&r_bad_t).as_str()), (404, "not_found"));
        let r_mismatch = world
            .call(
                "GET",
                &format!("/api/v1/patch-compliance/summary?tenant_id={tenant_a}&site_id={site_b1}"),
                Some(&admin_cookie),
                None,
            )
            .await;
        assert_eq!((r_mismatch.status, error_code(&r_mismatch).as_str()), (404, "not_found"));
        assert_eq!(count_sa_patch_views().await, 1);

        // --- 2. Paginated device drilldown (limit=3) matches summary row-by-row ---
        let (fleet_dev_total, fleet_devs) =
            collect_all_devices(world, "/api/v1/patch-compliance/devices", &admin_cookie, 3).await;
        assert_eq!(fleet_dev_total, fleet_sum.totals.total_devices);
        assert!(!fleet_devs.iter().any(|d| d.device_id == d_a_revoked), "revoked excluded from /devices");

        let by_id: BTreeMap<&str, &PatchComplianceDeviceRow> =
            fleet_devs.iter().map(|d| (d.device_id.as_str(), d)).collect();
        assert_eq!(by_id[d_a_oos.as_str()].state, PatchDeviceState::OutOfServicing);
        assert!(by_id[d_a_oos.as_str()].servicing.consumer_esu_caveat);
        assert_eq!(by_id[d_a_esu.as_str()].state, PatchDeviceState::Current);
        assert_eq!(by_id[d_a_esu.as_str()].servicing.status, PatchServicingStatus::EsuCovered);
        assert_eq!(by_id[d_a_esu.as_str()].servicing.esu_year, Some(1));
        assert!(!by_id[d_a_esu.as_str()].servicing.consumer_esu_caveat);
        assert_eq!(by_id[d_a_esu.as_str()].latency.share_basis_points, Some(5_000));
        assert_eq!(by_id[d_a_ltsc.as_str()].state, PatchDeviceState::Current);
        assert_eq!(by_id[d_a_ltsc.as_str()].servicing.status, PatchServicingStatus::Serviced);
        assert_eq!(by_id[d_a_never.as_str()].state, PatchDeviceState::NeverScanned);
        assert_eq!(by_id[d_a_never.as_str()].latest_attempt.as_ref().and_then(|a| a.hresult), Some(0x8024_0022));
        assert_eq!(by_id[d_a_stale.as_str()].state, PatchDeviceState::Stale);
        assert_eq!(by_id[d_a_stale.as_str()].last_complete_scan_observed_ms, Some(now - 60 * HOUR_MS));
        assert_eq!(by_id[d_a_wsus.as_str()].state, PatchDeviceState::Unverified);
        assert_eq!(by_id[d_a_inc.as_str()].state, PatchDeviceState::Unverified);
        assert_eq!(by_id[d_a_inc.as_str()].last_complete_scan_observed_ms, Some(now - 10 * HOUR_MS));
        assert_eq!(by_id[d_a_nodate.as_str()].state, PatchDeviceState::Unverified);
        assert_eq!(by_id[d_a_nodate.as_str()].missing_count, 1);
        assert_eq!(by_id[d_a_behind.as_str()].state, PatchDeviceState::Behind);
        assert_eq!(by_id[d_a_behind.as_str()].latency.missed_with_exception, 1);
        assert_eq!(by_id[d_a_behind.as_str()].latency.met, 0);
        assert_eq!(by_id[d_a_reb_prob.as_str()].state, PatchDeviceState::RestartPending);
        assert_eq!(by_id[d_a_reb_prob.as_str()].restart_problem, Some(RestartProblem::RestartNotObserved));
        assert_eq!(by_id[d_a_reb_norm.as_str()].state, PatchDeviceState::RestartPending);
        assert_eq!(by_id[d_a_wait.as_str()].state, PatchDeviceState::Waiting);
        assert_eq!(by_id[d_b_unknown.as_str()].state, PatchDeviceState::Unverified);
        assert_eq!(by_id[d_b_unknown.as_str()].servicing.status, PatchServicingStatus::UnknownServicing);
        assert_eq!(by_id[d_b_unknown.as_str()].latency.share_basis_points, None);
        assert_eq!(by_id[d_b_consumer.as_str()].state, PatchDeviceState::OutOfServicing);
        assert!(by_id[d_b_consumer.as_str()].servicing.consumer_esu_caveat);

        let (unv_total, _) =
            collect_all_devices(world, "/api/v1/patch-compliance/devices?state=unverified", &admin_cookie, 2).await;
        assert_eq!(unv_total, fleet_sum.totals.unverified);
        let (esu_total, esu_devs) =
            collect_all_devices(world, "/api/v1/patch-compliance/devices?servicing=esu_covered", &admin_cookie, 10)
                .await;
        assert_eq!(esu_total, 1);
        assert_eq!(esu_devs[0].device_id, d_a_esu);
        let (q_total, q_devs) =
            collect_all_devices(world, "/api/v1/patch-compliance/devices?q=LTSC", &admin_cookie, 10).await;
        assert_eq!(q_total, 1);
        assert_eq!(q_devs[0].device_id, d_a_ltsc);

        // --- 3. Fleet & tenant pending reboots: RestartNotObserved strictly FIRST + cursor pagination (limit=1) ---
        let mut pr_all = Vec::new();
        let mut pr_after: Option<String> = None;
        loop {
            let path = match &pr_after {
                Some(c) => format!("/api/v1/patch-compliance/pending-reboots?limit=1&after={c}"),
                None => "/api/v1/patch-compliance/pending-reboots?limit=1".to_owned(),
            };
            let page: PendingRebootsResponse = get_json(world, &path, &admin_cookie).await;
            assert_eq!(page.total_matching, 3);
            assert_eq!(page.restart_not_observed_count, 1);
            pr_all.extend(page.devices);
            match page.next_cursor {
                Some(c) => pr_after = Some(c),
                None => break,
            }
        }
        assert_eq!(pr_all.len(), 3);
        assert_eq!(pr_all[0].device_id, d_a_reb_prob, "restart_not_observed MUST sort strictly first (WU-110/WU-157)");
        assert_eq!(pr_all[0].problem, Some(RestartProblem::RestartNotObserved));
        assert_eq!(pr_all[0].restart_policy, Some(PatchRestartPolicy::Notify));
        assert_eq!(pr_all[0].snoozes_used, 2);
        assert_eq!(pr_all[1].device_id, d_a_reb_norm, "older non-problem pending reboot sorts second");
        assert_eq!(pr_all[2].device_id, d_a_wait, "heartbeat-only pending reboot included in WU-110");
        assert!(pr_all[2].reported_by_heartbeat && !pr_all[2].reported_by_patch_report);
        assert_eq!(pr_all[2].reasons, vec![PendingRebootReason::Cbs]);

        let tenant_pr: PendingRebootsResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/patch-compliance/pending-reboots"), &admin_cookie)
                .await;
        assert_eq!(tenant_pr.devices, pr_all);

        // --- 4. Per-device rolling-year patch history matches /devices row + WU-64 + WU-107 + disabled actor ---
        let hist_behind: DevicePatchHistoryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/devices/{d_a_behind}/patch-history"), &admin_cookie)
                .await;
        assert_eq!(hist_behind.device, *by_id[d_a_behind.as_str()]);
        assert_eq!(hist_behind.updates.len(), 1);
        let entry = &hist_behind.updates[0];
        assert_eq!(entry.update_id, u_behind);
        assert!(entry.decision_cause.is_some(), "WU-64 decision_cause populated when policy_sha256 matches");
        assert!(
            entry.exceptions.iter().any(|e| e.source == PatchExceptionSource::Exception
                && e.actor_display_name.as_deref() == Some("former-op")
                && e.reason == "Vendor EHR patch compatibility hold"),
            "WU-107 exception resolves disabled actor display name without email"
        );
        assert!(
            entry
                .exceptions
                .iter()
                .any(|e| e.source == PatchExceptionSource::Hold && !e.active && e.reason == "Temporary staging hold"),
            "WU-107 overlapping withdrawn historical hold included"
        );
        let hist_raw = serde_json::to_string(&hist_behind).unwrap();
        assert!(!hist_raw.contains("former-op@example.test"), "MT-87: actor email must never leak");

        let hist_esu: DevicePatchHistoryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/devices/{d_a_esu}/patch-history"), &admin_cookie)
                .await;
        assert_eq!(hist_esu.device, *by_id[d_a_esu.as_str()]);
        assert_eq!(hist_esu.updates.len(), 2, "two revisions of u_met collapsed into one UpdateID entry");
        let met_entry = hist_esu.updates.iter().find(|u| u.update_id == u_met).unwrap();
        assert_eq!(met_entry.revisions.len(), 2);
        assert_eq!(met_entry.latency_days, Some(10));
        assert_eq!(hist_esu.recent_outcomes.len(), 2);

        let hist_nodate: DevicePatchHistoryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/devices/{d_a_nodate}/patch-history"), &admin_cookie)
                .await;
        assert_eq!(hist_nodate.updates.len(), 1);
        assert_eq!(hist_nodate.updates[0].update_id, u_nodate);

        let hist_revoked: DevicePatchHistoryResponse =
            get_json(world, &format!("/api/v1/tenants/{tenant_a}/devices/{d_a_revoked}/patch-history"), &admin_cookie)
                .await;
        assert_eq!(hist_revoked.device.device_id, d_a_revoked);

        // --- 5. Multi-tenant operator, single-tenant Auditor, and Technician isolation & equality ---
        let multi_sum: PatchComplianceSummaryResponse =
            get_json(world, "/api/v1/patch-compliance/summary", &multi_cookie).await;
        assert_eq!(multi_sum.totals, fleet_sum.totals);
        assert_eq!(multi_sum.servicing, fleet_sum.servicing);
        assert_eq!(multi_sum.latency, fleet_sum.latency);
        assert_eq!(count_sa_patch_views().await, 1, "non-super_admin writes 0 platform audits");

        for (label, cookie) in [("auditor", &auditor_cookie), ("technician", &tech_cookie)] {
            let role_fleet_sum: PatchComplianceSummaryResponse =
                get_json(world, "/api/v1/patch-compliance/summary", cookie).await;
            assert_eq!(role_fleet_sum.totals, tenant_a_sum.totals, "{label} fleet summary == Tenant A");
            assert_eq!(role_fleet_sum.servicing, tenant_a_sum.servicing, "{label} servicing == Tenant A");
            assert_eq!(role_fleet_sum.latency, tenant_a_sum.latency, "{label} latency == Tenant A");
            assert_eq!(role_fleet_sum.tenants.len(), 1);

            let (role_dev_total, _) = collect_all_devices(world, "/api/v1/patch-compliance/devices", cookie, 5).await;
            assert_eq!(role_dev_total, 12, "{label} sees only Tenant A's 12 devices");

            let role_pr: PendingRebootsResponse =
                get_json(world, "/api/v1/patch-compliance/pending-reboots", cookie).await;
            assert_eq!(role_pr.total_matching, 3, "{label} sees Tenant A's 3 pending reboots");

            let role_hist: DevicePatchHistoryResponse =
                get_json(world, &format!("/api/v1/tenants/{tenant_a}/devices/{d_a_esu}/patch-history"), cookie).await;
            assert_eq!(role_hist.device, hist_esu.device);

            for foreign_path in [
                format!("/api/v1/tenants/{tenant_b}/patch-compliance/summary"),
                format!("/api/v1/tenants/{tenant_b}/patch-compliance/devices"),
                format!("/api/v1/tenants/{tenant_b}/patch-compliance/pending-reboots"),
                format!("/api/v1/tenants/{tenant_b}/devices/{d_b_unknown}/patch-history"),
                format!("/api/v1/patch-compliance/summary?tenant_id={tenant_b}"),
                format!("/api/v1/patch-compliance/devices?site_id={site_b1}"),
                format!("/api/v1/patch-compliance/pending-reboots?tenant_id={tenant_b}"),
            ] {
                let r = world.call("GET", &foreign_path, Some(cookie), None).await;
                assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "{label} {foreign_path}");
            }
        }
        assert_eq!(count_sa_patch_views().await, 1);

        owned.stop().await;
    });
}

#[test]
fn mt_294_mt_295_mt_296_validation_archived_tenant_cold_start_unreadable_and_limits() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.patch_compliance_max_tenants = 1;
        bounds.fleet_max_tenants = 1;
        let Some(owned) = World::start(bounds).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now - 240_000);

        let admin = world.operator("lim-admin", true).await;
        let multi = world.operator("lim-multi", false).await;
        let zero_tenant = world.operator("lim-zero", false).await;
        let auditor = world.operator("lim-auditor", false).await;
        let admin_cookie = world.session(&admin).await;

        let t1 = world.tenant(&admin_cookie, "Tenant One").await;
        let t2 = world.tenant(&admin_cookie, "Tenant Two").await;
        world.give(&t1, &admin, &multi, Role::Auditor).await;
        world.give(&t2, &admin, &multi, Role::Auditor).await;
        world.give(&t1, &admin, &auditor, Role::Auditor).await;

        let scope1 = TenantScope::for_operator(&world.db, &admin.id, &t1).await.unwrap().unwrap();
        let site1 = create_site(world, &scope1, "Site One").await;

        let enrolled_ms = now - 60 * DAY_MS;
        let d_cold = seed_device(world, &scope1, &site1, "cold-start-pc", DeviceRing::Standard, enrolled_ms, 31).await;
        store_os_and_esu(
            world,
            &scope1,
            &d_cold,
            make_os_inventory("cold-start-pc", "Microsoft Windows 11 Pro", "26100", "24H2", "Professional", None),
            None,
            now - HOUR_MS,
        )
        .await;
        let u_cold = Id::from_bytes([0xC1; 16]);
        store_patch_report(
            world,
            &scope1,
            &d_cold,
            &base_report(
                1,
                now - HOUR_MS,
                wu_source(),
                None,
                None,
                Some(PatchSnapshot {
                    observed: srv_moment(now - HOUR_MS),
                    source: wu_source(),
                    incomplete: Vec::new(),
                    offered: 1,
                    last_complete: Some(srv_moment(now - HOUR_MS)),
                    updates: vec![offered_update(
                        u_cold.clone(),
                        100,
                        5051111,
                        Classification::SecurityUpdates,
                        Some(PatchSeverity::Critical),
                        published(now - 20 * DAY_MS),
                    )],
                }),
                Vec::new(),
                RestartReport::None,
            ),
            now - HOUR_MS,
        )
        .await;
        world.database.clear_patch_evidence(&d_cold).await;

        let d_corrupt =
            seed_device(world, &scope1, &site1, "corrupt-report-pc", DeviceRing::Standard, enrolled_ms, 32).await;
        store_os_and_esu(
            world,
            &scope1,
            &d_corrupt,
            make_os_inventory("corrupt-report-pc", "Microsoft Windows 11 Pro", "26100", "24H2", "Professional", None),
            None,
            now - HOUR_MS,
        )
        .await;
        store_patch_report(
            world,
            &scope1,
            &d_corrupt,
            &base_report(1, now - HOUR_MS, wu_source(), None, None, None, Vec::new(), RestartReport::None),
            now - HOUR_MS,
        )
        .await;
        world.database.break_patch_report(&d_corrupt).await;

        let multi_cookie = world.session(&multi).await;
        let zero_cookie = world.session(&zero_tenant).await;
        let auditor_cookie = world.session(&auditor).await;
        assert!(world.now_ms() <= now, "sign-in advances stayed strictly before eval_now_ms");
        world.wall().set_ms(now);

        // 1. Strict 400 validation across query params & cursors.
        let too_long_q = "a".repeat(65);
        for bad_path in [
            "/api/v1/patch-compliance/summary?unknown=1".to_owned(),
            "/api/v1/patch-compliance/summary?ring=canary&ring=standard".to_owned(),
            "/api/v1/patch-compliance/summary?ring=invalid".to_owned(),
            "/api/v1/patch-compliance/summary?state=bogus".to_owned(),
            "/api/v1/patch-compliance/summary?servicing=bogus".to_owned(),
            "/api/v1/patch-compliance/summary?tenant_id=not-a-uuid".to_owned(),
            "/api/v1/patch-compliance/devices?limit=0".to_owned(),
            "/api/v1/patch-compliance/devices?limit=201".to_owned(),
            "/api/v1/patch-compliance/devices?limit=01".to_owned(),
            "/api/v1/patch-compliance/devices?q=".to_owned(),
            "/api/v1/patch-compliance/devices?q=%00".to_owned(),
            format!("/api/v1/patch-compliance/devices?q={too_long_q}"),
            "/api/v1/patch-compliance/devices?after=not-a-uuid".to_owned(),
            "/api/v1/patch-compliance/pending-reboots?after=bad-cursor".to_owned(),
            "/api/v1/patch-compliance/pending-reboots?after=3.100.00000000-0000-4000-8000-000000000000".to_owned(),
            format!("/api/v1/tenants/{t1}/patch-compliance/summary?tenant_id={t1}"),
            format!("/api/v1/tenants/{t1}/devices/{d_cold}/patch-history?extra=1"),
        ] {
            let r = world.call("GET", &bad_path, Some(&admin_cookie), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (400, "bad_request"), "GET {bad_path}: {}", r.text());
        }

        // 2. Tenant cap enforcement: 409 conflict with 0 super_admin.view audits, while ?site_id= succeeds O(1)!
        let r_sa_cap = world.call("GET", "/api/v1/patch-compliance/summary", Some(&admin_cookie), None).await;
        assert_eq!((r_sa_cap.status, error_code(&r_sa_cap).as_str()), (409, "conflict"));
        let sa_views_after_cap =
            world.platform_audit().await.into_iter().filter(|e| e.entry.action == "super_admin.view").count();
        assert_eq!(sa_views_after_cap, 0, "409 cap refusal writes 0 super_admin.view audits");

        let r_multi_cap = world.call("GET", "/api/v1/patch-compliance/summary", Some(&multi_cookie), None).await;
        assert_eq!((r_multi_cap.status, error_code(&r_multi_cap).as_str()), (409, "conflict"));

        let by_site: PatchComplianceDevicesResponse =
            get_json(world, &format!("/api/v1/patch-compliance/devices?site_id={site1}"), &admin_cookie).await;
        assert_eq!(by_site.total_matching, 2);
        let cold_row = by_site.devices.iter().find(|d| d.device_id == d_cold).unwrap();
        assert_eq!(cold_row.state, PatchDeviceState::Behind, "cold-start synthesizes missing update");
        assert_eq!(cold_row.missing_count, 1);
        let corrupt_row = by_site.devices.iter().find(|d| d.device_id == d_corrupt).unwrap();
        assert_eq!(corrupt_row.state, PatchDeviceState::Unverified, "unreadable report degrades to unverified");
        assert!(corrupt_row.unreadable_report);

        // 3. 0-tenant non-super_admin gets 200 empty on unscoped fleet routes, 404 on explicit tenant_id/site_id.
        let z_sum: PatchComplianceSummaryResponse =
            get_json(world, "/api/v1/patch-compliance/summary", &zero_cookie).await;
        assert_eq!(z_sum.totals.total_devices, 0);
        let r_z_t = world
            .call("GET", &format!("/api/v1/patch-compliance/summary?tenant_id={t1}"), Some(&zero_cookie), None)
            .await;
        assert_eq!((r_z_t.status, error_code(&r_z_t).as_str()), (404, "not_found"));

        // 4. Archive Tenant 1: super_admin reads /tenants/{t1}/patch-compliance/* & /patch-history (200),
        // gets 404 on fleet ?tenant_id={t1}, while auditor gets 404 everywhere.
        let r_arch =
            world.call("POST", &format!("/api/v1/tenants/{t1}/archive"), Some(&admin_cookie), Some("{}")).await;
        assert_eq!(r_arch.status, 200, "archive t1: {}", r_arch.text());

        let sa_arch_sum: PatchComplianceSummaryResponse =
            get_json(world, &format!("/api/v1/tenants/{t1}/patch-compliance/summary"), &admin_cookie).await;
        assert_eq!(sa_arch_sum.totals.total_devices, 2, "super_admin inspects archived tenant's preserved devices");
        let sa_arch_hist: DevicePatchHistoryResponse =
            get_json(world, &format!("/api/v1/tenants/{t1}/devices/{d_cold}/patch-history"), &admin_cookie).await;
        assert_eq!(sa_arch_hist.device.device_id, d_cold);

        let r_sa_fleet_arch = world
            .call("GET", &format!("/api/v1/patch-compliance/summary?tenant_id={t1}"), Some(&admin_cookie), None)
            .await;
        assert_eq!((r_sa_fleet_arch.status, error_code(&r_sa_fleet_arch).as_str()), (404, "not_found"));

        for path in [
            format!("/api/v1/tenants/{t1}/patch-compliance/summary"),
            format!("/api/v1/tenants/{t1}/devices/{d_cold}/patch-history"),
            format!("/api/v1/patch-compliance/summary?tenant_id={t1}"),
        ] {
            let r = world.call("GET", &path, Some(&auditor_cookie), None).await;
            assert_eq!((r.status, error_code(&r).as_str()), (404, "not_found"), "auditor archived {path}");
        }

        let platform_entries = world.platform_audit().await;
        let platform_acts = actions(&platform_entries);
        assert!(platform_acts.contains(&"tenant.archive"));

        owned.stop().await;
    });
}

#[test]
fn tm_24_tm_51_mt_95_super_admin_patch_and_reboot_loops_do_not_continue_when_disabled_or_demoted() {
    use ownrmm_db::platform::{OperatorChange, PlatformTx};
    use std::sync::Arc;
    use tokio::sync::Barrier;

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let now = eval_now_ms();
        world.wall().set_ms(now);
        world.wall().stop();

        let admin = world.operator("pc-loop-admin", true).await;
        let admin_cookie = world.session(&admin).await;
        let t1 = world.tenant(&admin_cookie, "Patch Loop 1").await;
        let t2 = world.tenant(&admin_cookie, "Patch Loop 2").await;
        for (idx, tid) in [(&t1, 61u8), (&t2, 62u8)] {
            let scope = TenantScope::for_operator(&world.db, &admin.id, idx).await.unwrap().unwrap();
            let site = create_site(world, &scope, "Site").await;
            let dev = seed_device(
                world,
                &scope,
                &site,
                &format!("PC-LOOP-{tid}"),
                DeviceRing::Standard,
                now - 5 * DAY_MS,
                tid,
            )
            .await;
            store_os_and_esu(
                world,
                &scope,
                &dev,
                make_os_inventory(
                    &format!("PC-LOOP-{tid}"),
                    "Microsoft Windows 11 Pro",
                    "26100",
                    "24H2",
                    "Professional",
                    Some(PendingReboot { required: true, reasons: vec![PendingRebootReason::Cbs] }),
                ),
                None,
                now - HOUR_MS,
            )
            .await;
        }

        // Case A: super_admin disabled after Tenant 1 and before Tenant 2 on /patch-compliance/summary -> 401.
        let sa_dis = world.operator("pc-loop-sa-dis", true).await;
        let sa_dis_cookie = world.session(&sa_dis).await;
        let (e1, p1) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.patch_fleet_hook.lock().unwrap() = Some((e1.clone(), p1.clone()));
        let (reply_dis, ()) =
            tokio::join!(world.call("GET", "/api/v1/patch-compliance/summary", Some(&sa_dis_cookie), None), async {
                e1.wait().await;
                let mut ptx = PlatformTx::begin(&world.db).await.unwrap();
                ptx.lock_operator(&sa_dis.id).await.unwrap();
                ptx.disable_operator(&sa_dis.id, now).await.unwrap();
                ptx.commit().await.unwrap();
                p1.wait().await;
            });
        *world.state().0.patch_fleet_hook.lock().unwrap() = None;
        assert_eq!(
            reply_dis.status, 401,
            "TM-24 / MT-95: disabled super_admin must get 401 instead of partial 200 (got {})",
            reply_dis.status
        );

        // Case B: super_admin demoted (with 0 tenant roles) after Tenant 1 and before Tenant 2 on
        // /patch-compliance/pending-reboots -> must discard Tenant 1's super_admin snapshot and return 0!
        let sa_dem = world.operator("pc-loop-sa-dem", true).await;
        let sa_dem_cookie = world.session(&sa_dem).await;
        let (e2, p2) = (Arc::new(Barrier::new(2)), Arc::new(Barrier::new(2)));
        *world.state().0.patch_fleet_hook.lock().unwrap() = Some((e2.clone(), p2.clone()));
        let (reply_dem, ()) = tokio::join!(
            world.call("GET", "/api/v1/patch-compliance/pending-reboots", Some(&sa_dem_cookie), None),
            async {
                e2.wait().await;
                let mut ptx = PlatformTx::begin(&world.db).await.unwrap();
                ptx.lock_operator(&sa_dem.id).await.unwrap();
                ptx.change_operator(
                    &sa_dem.id,
                    &OperatorChange {
                        email: sa_dem.email.clone(),
                        display_name: "Demoted".to_owned(),
                        is_super_admin: false,
                        disabled: false,
                    },
                    now,
                )
                .await
                .unwrap();
                ptx.commit().await.unwrap();
                p2.wait().await;
            }
        );
        *world.state().0.patch_fleet_hook.lock().unwrap() = None;
        assert_eq!(reply_dem.status, 200, "demoted operator falls back to own tenants: {}", reply_dem.text());
        let pr: PendingRebootsResponse = serde_json::from_slice(&reply_dem.body).expect("PendingRebootsResponse");
        assert_eq!(
            pr.total_matching, 0,
            "TM-24 / MT-95: demoted super_admin with 0 roles must not leak Tenant 1's snapshot"
        );

        owned.stop().await;
    });
}
