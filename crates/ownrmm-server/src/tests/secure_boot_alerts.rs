//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 10: `AL-16` `secure_boot_2023_missing`
//! monitor wired into `inventory.chunk` (`readiness` section) ingestion (`docs/spec/alerting.md`, `AL-1` to
//! `AL-9`, `AL-16`, `AL-19`, `AL-20`; `docs/spec/inventory.md`, `IN-1`, `IN-9`, `IN-10`, `IN-11`, `IN-13`;
//! `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`; `Q-50`).

use std::time::{Duration, Instant};

use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_policy::monitor::INVENTORY_STALE_AFTER_MS;
use ownrmm_proto::alert::{
    AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, alert_event_id,
    alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{
    AssemblyOutcome, CompletedSection, EsuReadiness, EsuStatus, FirmwareInfo, FirmwareKind, HardwareInventory,
    INVENTORY_FEATURE, InventoryAck, InventoryAckStatus, InventoryChunk, InventorySectionData, InventoryTimeSource,
    Observed, ReadinessCheck, ReadinessCheckStatus, ReadinessInventory, SectionAssembler, SecureBoot2023Readiness,
    SecureBootServicingStatus, TriState, Windows11Checks, Windows11Readiness, split_section,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;
use crate::monitor_worker::{evaluate_readiness_inventory, run_stale_monitor_sweep_once};

const REOPEN_WINDOW_MS: u64 = 3_600_000;
const FLAP_CLEAR_MS: u64 = 21_600_000;

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn secure_boot_dedup_key(device_id: &Id) -> String {
    format!("secure_boot_2023_missing:{device_id}")
}

fn sb_readiness(
    firmware_capable: TriState,
    certificates_present: TriState,
    servicing_status: SecureBootServicingStatus,
    error_code: Option<u32>,
    detail: Option<&str>,
) -> SecureBoot2023Readiness {
    SecureBoot2023Readiness {
        firmware_capable,
        certificates_present,
        servicing_status,
        error_code,
        detail: detail.map(str::to_owned),
    }
}

fn readiness_inventory(
    secure_boot_2023: SecureBoot2023Readiness,
    w11_detail: Option<&str>,
    esu_detail: Option<&str>,
    sb_check_detail: Option<&str>,
) -> ReadinessInventory {
    let na = ReadinessCheck { status: ReadinessCheckStatus::NotApplicable, observed: None, detail: None };
    let uefi_check = ReadinessCheck {
        status: ReadinessCheckStatus::NotApplicable,
        observed: None,
        detail: sb_check_detail.map(str::to_owned),
    };
    ReadinessInventory {
        windows_11: Windows11Readiness {
            applicable: false,
            eligible: TriState::NotApplicable,
            checks: Windows11Checks {
                tpm_2_0: na.clone(),
                uefi_secure_boot: uefi_check,
                cpu_supported: na.clone(),
                memory_4gib: na.clone(),
                storage_64gb: na,
            },
            detail: w11_detail.map(str::to_owned),
        },
        esu: EsuReadiness {
            applicable: false,
            status: EsuStatus::NotApplicable,
            licensed_year: None,
            activation_id: None,
            detail: esu_detail.map(str::to_owned),
        },
        secure_boot_2023,
    }
}

fn hardware_inventory_with_firmware(firmware: FirmwareInfo) -> HardwareInventory {
    HardwareInventory {
        manufacturer: Observed::ok("OwnRMM Lab".to_owned()),
        model: Observed::ok("Workstation".to_owned()),
        serial_number: Observed::ok("SN-SB-001".to_owned()),
        bios: Observed::not_applicable(None),
        cpu: Observed::not_applicable(None),
        memory: Observed::not_applicable(None),
        disks: Observed::ok(Vec::new()),
        volumes: Observed::ok(Vec::new()),
        tpm: Observed::not_applicable(None),
        firmware: Observed::ok(firmware),
    }
}

async fn connect_inventory_agent(world: &World, device_id: &Id, key: &SigningKey) -> (TestWsClient, u64) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&INVENTORY_FEATURE.to_owned()));
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[INVENTORY_FEATURE])))).await;
    until("inventory agent hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

fn build_completed_section(
    mut data: InventorySectionData,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
    chunk_size: usize,
) -> (Vec<InventoryChunk>, CompletedSection) {
    data.canonicalize();
    let chunks = split_section(&data, generation, collected_at_ms, time_source, chunk_size).expect("split section");
    assert!(!chunks.is_empty());
    let mut assembler = SectionAssembler::new();
    let mut completed = None;
    for chunk in &chunks {
        match assembler.accept_chunk(chunk.clone(), None, 1_000, 30_000, true) {
            AssemblyOutcome::Ack(_) => {}
            AssemblyOutcome::Complete(section) => completed = Some(*section),
        }
    }
    (chunks, completed.expect("section completed"))
}

fn build_completed_readiness_section(
    secure_boot_2023: SecureBoot2023Readiness,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (Vec<InventoryChunk>, CompletedSection) {
    let data = InventorySectionData::Readiness(Box::new(readiness_inventory(secure_boot_2023, None, None, None)));
    build_completed_section(data, generation, collected_at_ms, time_source, 32_768)
}

async fn send_raw_chunks(ws: &mut TestWsClient, ws_seq: &mut u64, chunks: &[InventoryChunk]) -> InventoryAck {
    let mut last_ack = None;
    for chunk in chunks {
        let sent_seq = *ws_seq;
        *ws_seq += 1;
        ws.send_agent_frame(sent_seq, None, AgentFrame::InventoryChunk(chunk.clone())).await;
        loop {
            let framed = ws.recv_server_frame().await;
            match framed.frame {
                ServerFrame::InventoryAck(ack) => {
                    assert_eq!(framed.re, Some(sent_seq));
                    last_ack = Some(ack);
                    break;
                }
                ServerFrame::PolicySet(_) => {}
                other => panic!("expected InventoryAck, got {other:?}"),
            }
        }
    }
    last_ack.expect("inventory ack")
}

async fn send_readiness_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    secure_boot_2023: SecureBoot2023Readiness,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (InventoryAck, CompletedSection) {
    let (chunks, completed) =
        build_completed_readiness_section(secure_boot_2023, generation, collected_at_ms, time_source);
    let ack = send_raw_chunks(ws, ws_seq, &chunks).await;
    (ack, completed)
}

async fn fetch_alerts(world: &World, cookie: &str, tenant: &Id, query: &str) -> AlertListResponse {
    let path = if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/alerts")
    } else {
        format!("/api/v1/tenants/{tenant}/alerts?{query}")
    };
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertListResponse")
}

async fn fetch_fleet_alerts(world: &World, cookie: &str, query: &str) -> AlertListResponse {
    let path =
        if query.is_empty() { "/api/v1/fleet/alerts".to_owned() } else { format!("/api/v1/fleet/alerts?{query}") };
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertListResponse")
}

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let path = format!("/api/v1/tenants/{tenant}/alerts/{alert_id}");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

async fn monitor_state_exists(world: &World, admin_id: &Id, tenant: &Id, dedup_key: &str) -> bool {
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant).await.expect("scope").expect("tenant");
    let mut tx = scope.begin(&world.db).await.expect("begin");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
    let exists = tx.lock_monitor_state_by_key(dedup_key).await.expect("lock monitor state").is_some();
    let _ = tx.rollback().await;
    exists
}

/// Proves `AL-16` classification across legacy BIOS, non-applicable, UEFI Secure Boot enabled/disabled,
/// `Present` / `Missing` / `Unknown` / `NotApplicable` states, zero idle healthy `monitor_states` rows,
/// `Warning`/`High` error-code escalation/de-escalation, HTTP `kind=secure_boot_2023_missing` filter parity,
/// `NoOpinion`/`DeviceWallClock`/stale/future-skew fail-closed guards, recovery via both `(Yes, Yes)` and
/// `(No, NotApplicable)`, and exact ±1 reopen and flap-clear boundaries over real WebSockets and HTTP sockets.
#[test]
fn al_16_p2_6c_secure_boot_2023_classification_severity_reopen_and_flap() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else {
            return;
        };
        let admin = world.operator("sb-admin", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Secure Boot Boundaries Clinic").await;
        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x91).await;
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        world.wall().stop();
        let mut generation = 1u64;
        let dedup_key = secure_boot_dedup_key(&dev_id);

        // 1. Legacy BIOS, non-applicable, UEFI Secure Boot enabled/disabled with 2023 CA present, Unknown/Unavailable
        //    states, and `DeviceWallClock` failing reports -> ZERO alerts and ZERO idle `monitor_states` rows.
        let (hw_bios, _) = build_completed_section(
            InventorySectionData::Hardware(Box::new(hardware_inventory_with_firmware(FirmwareInfo {
                kind: FirmwareKind::Bios,
                secure_boot_capable: TriState::No,
                secure_boot_enabled: TriState::NotApplicable,
            }))),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
            32_768,
        );
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &hw_bios).await.status, InventoryAckStatus::Accepted);

        let untouched_cases = [
            // Legacy BIOS (`firmware_capable = No`, `certificates_present = NotApplicable`)
            (
                sb_readiness(
                    TriState::No,
                    TriState::NotApplicable,
                    SecureBootServicingStatus::NotApplicable,
                    None,
                    None,
                ),
                InventoryTimeSource::ServerEstimate,
            ),
            // Legacy BIOS with `certificates_present = No`
            (
                sb_readiness(TriState::No, TriState::No, SecureBootServicingStatus::NotApplicable, None, None),
                InventoryTimeSource::ServerEstimate,
            ),
            // Non-applicable OS / firmware
            (
                sb_readiness(
                    TriState::NotApplicable,
                    TriState::NotApplicable,
                    SecureBootServicingStatus::NotApplicable,
                    None,
                    None,
                ),
                InventoryTimeSource::ServerEstimate,
            ),
            // UEFI capable + 2023 CA present (healthy)
            (
                sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
                InventoryTimeSource::ServerEstimate,
            ),
            // Unknown firmware capability (`NoOpinion`)
            (
                sb_readiness(TriState::Unknown, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
                InventoryTimeSource::ServerEstimate,
            ),
            // Unknown firmware capability even with `certificates_present = No` (`NoOpinion`)
            (
                sb_readiness(TriState::Unknown, TriState::No, SecureBootServicingStatus::Unknown, None, None),
                InventoryTimeSource::ServerEstimate,
            ),
            // Capable UEFI with unreadable `db` (`certificates_present = Unknown` -> `NoOpinion`)
            (
                sb_readiness(TriState::Yes, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
                InventoryTimeSource::ServerEstimate,
            ),
            // Capable UEFI with `certificates_present = NotApplicable` -> `NoOpinion`
            (
                sb_readiness(
                    TriState::Yes,
                    TriState::NotApplicable,
                    SecureBootServicingStatus::NotApplicable,
                    None,
                    None,
                ),
                InventoryTimeSource::ServerEstimate,
            ),
            // Failing payload with `DeviceWallClock` -> skipped (`IN-10`)
            (
                sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
                InventoryTimeSource::DeviceWallClock,
            ),
        ];

        for (sb, time_source) in untouched_cases {
            world.wall().advance_ms(60_000);
            let (ack, _) =
                send_readiness_inventory(&mut ws, &mut ws_seq, sb, generation, world.now_ms(), time_source).await;
            assert!(
                matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged),
                "unexpected ack status: {ack:?}"
            );
            generation += 1;
        }

        assert!(
            fetch_alerts(&world, &sa, &tenant, "kind=secure_boot_2023_missing").await.alerts.is_empty(),
            "BIOS, non-applicable, healthy, Unknown/NoOpinion, and DeviceWallClock reports must raise 0 alerts"
        );
        assert!(
            !monitor_state_exists(&world, &admin.id, &tenant, &dedup_key).await,
            "untouched healthy / NoOpinion / BIOS device must not allocate an idle monitor_states row"
        );

        // 2. UEFI Secure Boot enabled with missing 2023 CA (`error_code = None`) -> opens immediately (`Warning`).
        world.wall().advance_ms(60_000);
        let (hw_uefi, _) = build_completed_section(
            InventorySectionData::Hardware(Box::new(hardware_inventory_with_firmware(FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::Yes,
            }))),
            2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
            32_768,
        );
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &hw_uefi).await.status, InventoryAckStatus::Accepted);

        let t_open = world.now_ms();
        let (ack, _) = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            t_open,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert!(matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged));
        generation += 1;

        let alert_id_1 = alert_incident_id(&tenant, &dedup_key, 1);
        let list_tenant = fetch_alerts(&world, &sa, &tenant, "kind=secure_boot_2023_missing").await;
        assert_eq!(list_tenant.alerts.len(), 1);
        assert_eq!(list_tenant.totals.open, 1);
        assert_eq!(list_tenant.alerts[0].id, alert_id_1);
        assert_eq!(list_tenant.alerts[0].kind, "secure_boot_2023_missing");

        let list_fleet = fetch_fleet_alerts(&world, &sa, "kind=secure_boot_2023_missing").await;
        assert_eq!(list_fleet.alerts.len(), 1);
        assert_eq!(list_fleet.alerts[0].id, alert_id_1);
        assert_eq!(list_fleet.totals.open, 1);

        let det = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det.alert.state, AlertState::Open);
        assert_eq!(det.alert.severity, AlertSeverity::Warning);
        assert_eq!(det.alert.title, "2023 Secure Boot UEFI CA certificates are missing");
        assert_eq!(det.alert.occurrences, 1);
        assert_eq!(det.alert.last_event_seq, 1);
        assert_eq!(det.events[0].event_kind, AlertEventKind::Opened);
        assert_eq!(det.detail["firmware_capable"], "yes");
        assert_eq!(det.detail["certificates_present"], "no");
        assert_eq!(det.detail["servicing_status"], "not_started");
        assert!(det.detail.get("error_code").is_none());

        // 3. Exact severity escalation & de-escalation boundaries:
        //    `error_code: Some(1)` -> escalates in place to `High`; `0x8007_0005` stays `High`; `None` returns to
        //    `Warning` (same incident, zero duplicate `opened` event).
        world.wall().advance_ms(60_000);
        let (ack, _) = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::InProgress, Some(1), None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_hi1 = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_hi1.alert.severity, AlertSeverity::High);
        assert_eq!(det_hi1.alert.occurrences, 2);
        assert_eq!(det_hi1.alert.last_event_seq, 1, "severity update must not duplicate Opened event");
        assert_eq!(det_hi1.detail["error_code"], 1);
        assert_eq!(det_hi1.detail["servicing_status"], "in_progress");

        world.wall().advance_ms(60_000);
        let (ack, _) = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::InProgress, Some(0x8007_0005), None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_hi2 = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_hi2.alert.severity, AlertSeverity::High);
        assert_eq!(det_hi2.alert.occurrences, 3);
        assert_eq!(det_hi2.detail["error_code"], i64::from(0x8007_0005u32));

        world.wall().advance_ms(60_000);
        let (ack, _) = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::InProgress, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_warn = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_warn.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_warn.alert.occurrences, 4);
        assert!(det_warn.detail.get("error_code").is_none());

        // 4. Fail-closed guards while incident is active: `Unknown`/`NotApplicable`, `DeviceWallClock`, stale
        //    `collected_at_ms`, and `+300_001 ms` future skew NEVER falsely resolve; `+300_000 ms` is accepted.
        let non_resolving_reports = [
            (
                sb_readiness(TriState::Yes, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
                0i64,
                InventoryTimeSource::ServerEstimate,
            ),
            (
                sb_readiness(TriState::Unknown, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
                0i64,
                InventoryTimeSource::ServerEstimate,
            ),
            (
                sb_readiness(
                    TriState::Yes,
                    TriState::NotApplicable,
                    SecureBootServicingStatus::NotApplicable,
                    None,
                    None,
                ),
                0i64,
                InventoryTimeSource::ServerEstimate,
            ),
            (
                sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
                0i64,
                InventoryTimeSource::DeviceWallClock,
            ),
            (
                sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
                -i64::try_from(INVENTORY_STALE_AFTER_MS).expect("stale i64"),
                InventoryTimeSource::ServerEstimate,
            ),
            (
                sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
                300_001i64,
                InventoryTimeSource::ServerEstimate,
            ),
        ];
        for (sb, offset_ms, time_source) in non_resolving_reports {
            world.wall().advance_ms(60_000);
            let now = world.now_ms();
            let obs_ms = if offset_ms >= 0 {
                now.saturating_add(u64::try_from(offset_ms).expect("pos"))
            } else {
                now.saturating_sub(offset_ms.unsigned_abs())
            };
            let _ = send_readiness_inventory(&mut ws, &mut ws_seq, sb, generation, obs_ms, time_source).await;
            generation += 1;
        }

        let det_guarded = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_guarded.alert.state, AlertState::Open, "NoOpinion/stale/skew/DeviceWallClock must not resolve");
        assert_eq!(det_guarded.alert.occurrences, 4);
        assert_eq!(det_guarded.alert.last_event_seq, 1);

        // Exact +300_000 ms future-skew ceiling is accepted.
        world.wall().advance_ms(60_000);
        let t_skew_ok = world.now_ms() + 300_000;
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            t_skew_ok,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await.alert.occurrences, 5);

        // 5. Immediate recovery on `(No, NotApplicable)` (BIOS / not applicable per `AL-16`), exact inclusive
        //    reopen boundary at `3_600_000 ms`, `flap_window_ms` pruning at `86_400_001 ms` with `(Yes, Yes)`
        //    recovery, and new incident epoch at exact `3_600_001 ms` past resolution.
        world.wall().advance_ms(360_000);
        let t_res_1 = world.now_ms();
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::No, TriState::NotApplicable, SecureBootServicingStatus::NotApplicable, None, None),
            generation,
            t_res_1,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        let det_res_1 = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_res_1.alert.state, AlertState::Resolved);
        assert_eq!(det_res_1.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_res_1.alert.last_event_seq, 2);
        assert_eq!(det_res_1.events[0].event_kind, AlertEventKind::Recovered);

        // Exact inclusive reopen boundary (`reopen_window_ms = 3_600_000 ms`): reopens `alert_id_1` in place.
        world.wall().advance_ms(REOPEN_WINDOW_MS);
        let t_reopen = world.now_ms();
        assert_eq!(t_reopen - t_res_1, REOPEN_WINDOW_MS);
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            t_reopen,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        let sa2 = world.session(&admin).await;
        let det_reopen = fetch_alert_detail(&world, &sa2, &tenant, &alert_id_1).await;
        assert_eq!(det_reopen.alert.state, AlertState::Open);
        assert_eq!(det_reopen.alert.reopen_count, 1);
        assert_eq!(det_reopen.alert.last_event_seq, 3);
        assert_eq!(det_reopen.events[0].event_kind, AlertEventKind::Reopened);

        // Advance `flap_window_ms + 1` (`86_400_001 ms`, still well below `INVENTORY_STALE_AFTER_MS = 190_080_000 ms`)
        // so all 3 earlier transitions are pruned (`AL-7.1`), then resolve cleanly via `(Yes, Yes)`.
        world.wall().advance_ms(86_400_001);
        let t_res_2 = world.now_ms();
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            generation,
            t_res_2,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        let sa_res2 = world.session(&admin).await;
        let det_res_2 = fetch_alert_detail(&world, &sa_res2, &tenant, &alert_id_1).await;
        assert_eq!(det_res_2.alert.state, AlertState::Resolved);
        assert!(!det_res_2.alert.flapping, "transitions older than 24 h flap_window_ms must be pruned");
        assert_eq!(det_res_2.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_res_2.alert.last_event_seq, 4);

        // Exact past-reopen boundary (`reopen_window_ms + 1 = 3_600_001 ms`): opens NEW incident epoch 2.
        world.wall().set_ms(t_res_2 + REOPEN_WINDOW_MS + 1);
        let t_new = world.now_ms();
        assert_eq!(t_new - t_res_2, REOPEN_WINDOW_MS + 1);
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            t_new,
            InventoryTimeSource::ServerEstimate,
        )
        .await;

        let sa3 = world.session(&admin).await;
        let alert_id_2 = alert_incident_id(&tenant, &dedup_key, 2);
        assert_ne!(alert_id_2, alert_id_1);
        let det_new = fetch_alert_detail(&world, &sa3, &tenant, &alert_id_2).await;
        assert_eq!(det_new.alert.state, AlertState::Open);
        assert_eq!(det_new.alert.reopen_count, 0);
        assert_eq!(det_new.alert.last_event_seq, 1);
        assert_eq!(det_new.events[0].event_kind, AlertEventKind::Opened);

        // 6. Second device (UEFI Secure Boot disabled, still `firmware_capable = Yes`): proves exact flapping
        //    entry (`4` transitions in `86_400_000 ms`, `3` does not flap) and exact `flap_clear_ms = 21_600_000 ms`
        //    (`-1` stays suppressed; `NoOpinion` does not clear; exact `21_600_000` clears + resolves).
        let (dev2_id, key2) = enroll_device(&world, &sa3, &tenant, "Branch", 0x92).await;
        let (mut ws2, mut ws2_seq) = connect_inventory_agent(&world, &dev2_id, &key2).await;
        let dedup2 = secure_boot_dedup_key(&dev2_id);
        let alert2_id = alert_incident_id(&tenant, &dedup2, 1);

        let (hw_sb_off, _) = build_completed_section(
            InventorySectionData::Hardware(Box::new(hardware_inventory_with_firmware(FirmwareInfo {
                kind: FirmwareKind::Uefi,
                secure_boot_capable: TriState::Yes,
                secure_boot_enabled: TriState::No,
            }))),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
            32_768,
        );
        assert_eq!(send_raw_chunks(&mut ws2, &mut ws2_seq, &hw_sb_off).await.status, InventoryAckStatus::Accepted);

        let mut g2 = 1u64;
        // Transition 1: open (`transitions = 1`)
        world.wall().advance_ms(60_000);
        let t_flap_start = world.now_ms();
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            g2,
            t_flap_start,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        // Transition 2: recover (`transitions = 2`)
        world.wall().advance_ms(60_000);
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            g2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        // Transition 3: reopen (`transitions = 3 == flap_enter_transitions - 1`, NOT flapping yet)
        world.wall().advance_ms(60_000);
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            g2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        let det_pre_flap = fetch_alert_detail(&world, &sa3, &tenant, &alert2_id).await;
        assert_eq!(det_pre_flap.alert.state, AlertState::Open);
        assert!(!det_pre_flap.alert.flapping, "3 transitions must not enter flapping (threshold is 4)");
        assert_eq!(det_pre_flap.alert.effective_status, AlertEffectiveStatus::Open);

        // Transition 4 at exact inclusive `flap_window_ms` (`t_flap_start + 86_400_000 ms`): Transition 1 is
        // retained -> `4 >= 4` enters flapping, suppressing resolution (`Suppressed`).
        world.wall().set_ms(t_flap_start + 86_400_000);
        let t_flap = world.now_ms();
        assert_eq!(t_flap - t_flap_start, 86_400_000);
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            g2,
            t_flap,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        let sa3_flap = world.session(&admin).await;
        let det_flap = fetch_alert_detail(&world, &sa3_flap, &tenant, &alert2_id).await;
        assert_eq!(det_flap.alert.state, AlertState::Open, "entering flapping during recovery must suppress resolve");
        assert!(det_flap.alert.flapping);
        assert_eq!(det_flap.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(det_flap.events[0].event_kind, AlertEventKind::FlappingSuppressed);
        assert!(det_flap.events[0].notify_eligible);

        // Sign in a fresh session 60 s before `flap_clear_ms` so exact `-1 ms` and `+0 ms` checks share it without
        // `World::session` advancing the wall clock across the millisecond boundary.
        world.wall().set_ms(t_flap + FLAP_CLEAR_MS - 60_000);
        let sa4 = world.session(&admin).await;

        // Exact `flap_clear_ms - 1` (`21_599_999 ms`): healthy report stays flapping/suppressed.
        world.wall().set_ms(t_flap + FLAP_CLEAR_MS - 1);
        assert_eq!(world.now_ms() - t_flap, FLAP_CLEAR_MS - 1);
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            g2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        let det_flap_m1 = fetch_alert_detail(&world, &sa4, &tenant, &alert2_id).await;
        assert_eq!(det_flap_m1.alert.state, AlertState::Open);
        assert!(det_flap_m1.alert.flapping, "flap_clear_ms - 1 must remain flapping");

        // Advance +1 ms to exact `flap_clear_ms` (`21_600_000 ms`): first send `NoOpinion` (`(Yes, Unknown)`),
        // confirming it NEVER clears flapping or resolves.
        world.wall().advance_ms(1);
        assert_eq!(world.now_ms() - t_flap, FLAP_CLEAR_MS);
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
            g2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;

        let det_flap_unknown = fetch_alert_detail(&world, &sa4, &tenant, &alert2_id).await;
        assert!(det_flap_unknown.alert.flapping, "Unknown/NoOpinion must not clear flapping");
        assert_eq!(det_flap_unknown.alert.state, AlertState::Open);

        // Fresh healthy report at exact `flap_clear_ms` (`21_600_000 ms`) clears flapping and resolves cleanly.
        let _ = send_readiness_inventory(
            &mut ws2,
            &mut ws2_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            g2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;

        let det_cleared = fetch_alert_detail(&world, &sa4, &tenant, &alert2_id).await;
        assert_eq!(det_cleared.alert.state, AlertState::Resolved);
        assert!(!det_cleared.alert.flapping);
        assert_eq!(det_cleared.alert.effective_status, AlertEffectiveStatus::Resolved);
        assert_eq!(det_cleared.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_cleared.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det_cleared.events[0].notify_eligible);
        assert_eq!(det_cleared.events[1].event_kind, AlertEventKind::FlapCleared);
        assert!(!det_cleared.events[1].notify_eligible);

        drop(ws2);
        drop(ws);
        world.stop().await;
    });
}

/// Proves multi-chunk `readiness` reassembly, `StaleMonitorSweeper` exact `190_080_000 ms` ±1 stale boundary
/// (never falsely resolving on silence or `NoOpinion`/`DeviceWallClock`), duplicate WS & real server
/// restart/crash-mid-commit replay with stable `alert_event_id`s, operator acknowledgement + recovery + live
/// site move, revoked device & archived tenant exclusion, and `AL-2` log hygiene.
#[test]
fn al_2_al_4_al_8_al_9_al_16_p2_6c_secure_boot_2023_multichunk_replay_restart_stale_ack_site_move_and_exclusions() {
    ownrmm_db::testing::run(async {
        let bounds = roomy_bounds();
        let Some(mut world) = World::start(bounds).await else {
            return;
        };
        world.wall().stop();
        // Start slightly further back than `INVENTORY_STALE_AFTER_MS` so PostgreSQL `now()` in
        // `x_due_stale_monitors` considers `stale_due_at` eligible while Rust enforces exact wall boundaries.
        let real_now = world.wall().now_ms();
        world.wall().set_ms(real_now.saturating_sub(INVENTORY_STALE_AFTER_MS + 10_000_000));

        let admin = world.operator("sb-ops", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Secure Boot Lifecycle Clinic").await;

        let tech = world.operator("sb-tech", false).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;

        let site2_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/sites"), Some(&sa), Some(r#"{"name":"Branch"}"#))
            .await;
        assert_eq!(site2_r.status, 201, "create Branch site: {}", site2_r.text());
        let site2: SiteInfo = serde_json::from_slice(&site2_r.body).expect("SiteInfo");

        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x94).await;
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        let mut generation = 1u64;
        let dedup_key = secure_boot_dedup_key(&dev_id);
        let alert_id_1 = alert_incident_id(&tenant, &dedup_key, 1);

        // 1. Multi-chunk `readiness` section (`chunk_size = 256` -> >= 3 chunks) carrying untrusted XSS/markup
        //    strings in diagnostic `detail` fields, proving multi-chunk reassembly and `AL-2` hygiene.
        const XSS_SB_DETAIL: &str = "<script>alert('sb-xss')</script>\tuefi-db-missing-2023";
        const XSS_W11_DETAIL: &str = "<img src=x onerror=alert('w11')>\tW11-XSS-DETAIL";
        const XSS_ESU_DETAIL: &str = "ESU-XSS-DETAIL\t<b>untrusted</b>";
        const XSS_CHECK_DETAIL: &str = "UEFI-CHECK-XSS-DETAIL\t<svg/onload=1>";

        let t_open = world.now_ms();
        let multi_data = InventorySectionData::Readiness(Box::new(readiness_inventory(
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, Some(XSS_SB_DETAIL)),
            Some(XSS_W11_DETAIL),
            Some(XSS_ESU_DETAIL),
            Some(XSS_CHECK_DETAIL),
        )));
        let (multi_chunks, _) =
            build_completed_section(multi_data, generation, t_open, InventoryTimeSource::ServerEstimate, 256);
        assert!(multi_chunks.len() >= 3, "readiness section must span >= 3 chunks at 256 B chunk_size");
        let ack = send_raw_chunks(&mut ws, &mut ws_seq, &multi_chunks).await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_open = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_open.alert.state, AlertState::Open);
        assert_eq!(det_open.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_open.alert.title, "2023 Secure Boot UEFI CA certificates are missing");
        assert_eq!(det_open.detail["firmware_capable"], "yes");
        assert_eq!(det_open.detail["certificates_present"], "no");
        assert_eq!(det_open.detail["servicing_status"], "not_started");
        let detail_json = serde_json::to_string(&det_open.detail).expect("detail json");
        assert!(!detail_json.contains("<script>"), "untrusted readiness detail must not enter alert detail");

        // 2. Exact stale expiry ±1 boundary via `StaleMonitorSweeper` (`INVENTORY_STALE_AFTER_MS = 190_080_000 ms`):
        //    `190_079_999 ms` -> not due; exact `190_080_000 ms` -> marked `observation_stale = true`
        //    (`StaleMarked`, `notify_eligible = false`), NEVER falsely resolved (`Q-50`).
        world.wall().advance_ms(INVENTORY_STALE_AFTER_MS - 1);
        assert_eq!(world.now_ms() - t_open, INVENTORY_STALE_AFTER_MS - 1);
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let before_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep before");
        assert_eq!(before_sweep.expired, 0);
        assert_eq!(before_sweep.not_due, 1);

        world.wall().advance_ms(1);
        assert_eq!(world.now_ms() - t_open, INVENTORY_STALE_AFTER_MS);
        let after_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep after");
        assert_eq!(after_sweep.expired, 1);
        assert_eq!(after_sweep.marked_stale, 1);

        let sa_fresh = world.session(&admin).await;
        let det_stale = fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await;
        assert_eq!(det_stale.alert.state, AlertState::Open, "stale sweep must NEVER resolve an active incident");
        assert!(det_stale.alert.observation_stale);
        assert_eq!(det_stale.events[0].event_kind, AlertEventKind::StaleMarked);
        assert!(!det_stale.events[0].notify_eligible);

        // `NoOpinion` (`(Yes, Unknown)`) and `DeviceWallClock` while stale must NOT clear `observation_stale`.
        world.wall().advance_ms(10_000);
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::Unknown, SecureBootServicingStatus::Unknown, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::InProgress, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        generation += 1;
        assert!(
            fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await.alert.observation_stale,
            "NoOpinion and DeviceWallClock must not clear observation_stale"
        );

        // Fresh `ServerEstimate` failing report clears `observation_stale = false` (`StaleCleared`).
        world.wall().advance_ms(30_000);
        let t_cleared = world.now_ms();
        let (cleared_chunks, cleared_completed) = build_completed_readiness_section(
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::InProgress, None, Some(XSS_SB_DETAIL)),
            generation,
            t_cleared,
            InventoryTimeSource::ServerEstimate,
        );
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &cleared_chunks).await.status, InventoryAckStatus::Accepted);
        let committed_gen = generation;
        generation += 1;

        let det_cleared = fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await;
        assert_eq!(det_cleared.alert.state, AlertState::Open);
        assert!(!det_cleared.alert.observation_stale);
        assert_eq!(det_cleared.events[0].event_kind, AlertEventKind::StaleCleared);
        assert!(!det_cleared.events[0].notify_eligible);
        let stable_event_id = det_cleared.alert.last_event_id.clone().expect("last_event_id");
        let stable_event_seq = det_cleared.alert.last_event_seq;
        let stable_occ = det_cleared.alert.occurrences;
        assert_eq!(stable_event_id, alert_event_id(&tenant, &alert_id_1, stable_event_seq));

        // 3. Duplicate WS replay (`Unchanged`), stale out-of-order generation (`Stale`), direct replay (`applied = 0`),
        //    and crash-mid-commit + real server restart replay (`AL-4.3`) -> stable `alert_event_id`s, zero duplicates.
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &cleared_chunks).await.status, InventoryAckStatus::Unchanged);

        let (stale_chunks, stale_completed) = build_completed_readiness_section(
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            committed_gen - 1,
            t_cleared + 1_000,
            InventoryTimeSource::ServerEstimate,
        );
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &stale_chunks).await.status, InventoryAckStatus::Stale);
        let stale_direct =
            evaluate_readiness_inventory(world.state(), &tenant, &dev_id, &stale_completed, world.now_ms())
                .await
                .expect("stale direct");
        assert!(stale_direct.skipped_stale);

        let replay_direct =
            evaluate_readiness_inventory(world.state(), &tenant, &dev_id, &cleared_completed, world.now_ms())
                .await
                .expect("replay direct");
        assert_eq!(replay_direct.applied, 0);

        // Simulate crash between `evaluate_readiness_inventory` and `commit_inventory_section` for `generation`,
        // restart the real server process, and replay BOTH `cleared_chunks` and `crash_chunks` over a fresh WS.
        world.wall().advance_ms(10_000);
        let t_crash = world.now_ms();
        let (crash_chunks, crash_completed) = build_completed_readiness_section(
            sb_readiness(
                TriState::Yes,
                TriState::No,
                SecureBootServicingStatus::InProgress,
                Some(0x8007_0005),
                Some(XSS_SB_DETAIL),
            ),
            generation,
            t_crash,
            InventoryTimeSource::ServerEstimate,
        );
        let pre_crash_eval = evaluate_readiness_inventory(world.state(), &tenant, &dev_id, &crash_completed, t_crash)
            .await
            .expect("pre-crash eval");
        assert_eq!(pre_crash_eval.applied, 1);
        let occ_after_pre_crash = fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await.alert.occurrences;
        assert_eq!(occ_after_pre_crash, stable_occ + 1);

        let saved_wall_ms = world.now_ms();
        drop(ws);
        world = world.restart_with_builtins(bounds, ownrmm_policy::DefenderBuiltins::default()).await;
        world.wall().stop();
        world.wall().set_ms(saved_wall_ms);
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &cleared_chunks).await.status, InventoryAckStatus::Unchanged);
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &crash_chunks).await.status, InventoryAckStatus::Accepted);
        generation += 1;

        let sa_fresh = world.session(&admin).await;
        let tech_fresh = world.session(&tech).await;
        let det_after_replay = fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await;
        assert_eq!(det_after_replay.alert.last_event_id, Some(stable_event_id));
        assert_eq!(det_after_replay.alert.last_event_seq, stable_event_seq);
        assert_eq!(det_after_replay.alert.occurrences, occ_after_pre_crash);
        assert_eq!(det_after_replay.alert.severity, AlertSeverity::High);
        assert_eq!(det_after_replay.detail["error_code"], i64::from(0x8007_0005u32));

        // 4. Operator acknowledgement (`AL-9`, HTTP API + tenant audit chain) + live site move + recovery preserving
        //    ack + post-reopen-window incident 2 proving live `site_id == Some(site2.id)`.
        let ack_resp = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{alert_id_1}/acknowledge"),
                Some(&tech_fresh),
                Some(r#"{"note":"Scheduling firmware BIOS and KB5062710 servicing update"}"#),
            )
            .await;
        assert_eq!(ack_resp.status, 200, "ack secure_boot_2023_missing: {}", ack_resp.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&ack_resp.body).expect("AcknowledgeAlertResponse");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert_eq!(acked.event.event_kind, AlertEventKind::Acknowledged);
        let ack_seq = acked.event.seq;
        assert!(
            actions(&world.tenant_audit(&tenant, &admin).await).contains(&"alert.acknowledge"),
            "acknowledging secure_boot_2023_missing alert must write alert.acknowledge audit entry"
        );

        let sa_step = world.session(&admin).await;
        let move_body = serde_json::to_string(&sjson!({
            "site_id": site2.id.to_string(),
            "ring": "standard",
            "tag_ids": [],
            "base_tenant_revision": 0,
            "base_global_version": 0,
        }))
        .expect("move body");
        let move_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"),
                Some(&sa_step),
                Some(&move_body),
            )
            .await;
        assert_eq!(move_r.status, 200, "move device to Branch: {}", move_r.text());

        world.wall().advance_ms(30_000);
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::Yes, SecureBootServicingStatus::Updated, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        let det_recovered = fetch_alert_detail(&world, &sa_step, &tenant, &alert_id_1).await;
        assert_eq!(det_recovered.alert.state, AlertState::Resolved);
        assert_eq!(det_recovered.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_recovered.alert.acknowledged_by, Some(tech.id.clone()));
        assert_eq!(
            det_recovered.acknowledged_note.as_deref(),
            Some("Scheduling firmware BIOS and KB5062710 servicing update")
        );
        assert_eq!(det_recovered.alert.last_event_seq, ack_seq + 1);
        assert_eq!(det_recovered.events[0].event_kind, AlertEventKind::Recovered);

        world.wall().advance_ms(REOPEN_WINDOW_MS + 1);
        let _ = send_readiness_inventory(
            &mut ws,
            &mut ws_seq,
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        let sa_post_move = world.session(&admin).await;
        let alert_id_2 = alert_incident_id(&tenant, &dedup_key, 2);
        let det_moved = fetch_alert_detail(&world, &sa_post_move, &tenant, &alert_id_2).await;
        assert_eq!(det_moved.alert.state, AlertState::Open);
        assert_eq!(det_moved.alert.site_id, Some(site2.id.clone()), "live site_id must reflect moved site");

        // 5. Revoked device & archived tenant exclusion (`MT-7`, `MT-131`):
        let rev_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/revoke"), Some(&sa_post_move), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200, "revoke device: {}", rev_r.text());
        let det_rev = fetch_alert_detail(&world, &sa_post_move, &tenant, &alert_id_2).await;
        assert_eq!(det_rev.alert.state, AlertState::Resolved);
        assert_eq!(det_rev.alert.resolved_reason, Some(AlertResolvedReason::DeviceRevoked));

        let (_, rev_completed) = build_completed_readiness_section(
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let rev_eval = evaluate_readiness_inventory(world.state(), &tenant, &dev_id, &rev_completed, world.now_ms())
            .await
            .expect("revoked eval");
        assert!(rev_eval.skipped_inactive, "revoked device must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_post_move, &tenant, &format!("device_id={dev_id}&state=open"))
                .await
                .alerts
                .is_empty()
        );

        let tenant_arch = world.tenant(&sa_post_move, "Secure Boot Archived Clinic").await;
        let (dev_arch, key_arch) = enroll_device(&world, &sa_post_move, &tenant_arch, "HQ", 0x95).await;
        let (ws_arch, _ws_arch_seq) = connect_inventory_agent(&world, &dev_arch, &key_arch).await;
        let sa_step2 = world.session(&admin).await;
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step2), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());

        let (_, arch_completed) = build_completed_readiness_section(
            sb_readiness(TriState::Yes, TriState::No, SecureBootServicingStatus::NotStarted, None, None),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let arch_eval =
            evaluate_readiness_inventory(world.state(), &tenant_arch, &dev_arch, &arch_completed, world.now_ms())
                .await
                .expect("archived eval");
        assert!(arch_eval.skipped_inactive, "archived tenant must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_step2, &tenant_arch, "").await.alerts.is_empty(),
            "archived tenant must get 0 secure_boot_2023_missing alerts"
        );
        until("archived tenant channel closed", || world.state().0.channels.connection_info(&dev_arch).is_none()).await;
        drop(ws_arch);

        // 6. `AL-2` log hygiene: zero untrusted endpoint diagnostic text leaked into captured server logs.
        let log_lines = world.server.log.lines();
        for needle in [
            "<script>",
            XSS_SB_DETAIL,
            XSS_W11_DETAIL,
            XSS_ESU_DETAIL,
            XSS_CHECK_DETAIL,
            "sb-xss",
            "uefi-db-missing-2023",
            "W11-XSS-DETAIL",
            "ESU-XSS-DETAIL",
            "UEFI-CHECK-XSS-DETAIL",
        ] {
            assert!(
                !log_lines.iter().any(|line| line.contains(needle)),
                "untrusted readiness text {needle:?} must never appear in server logs"
            );
        }

        drop(ws);
        world.stop().await;
    });
}
