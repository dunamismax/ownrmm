//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 7: `AL-11` `service_state` monitor
//! wired into `inventory.chunk` (`services` section) ingestion (`docs/spec/alerting.md`, `AL-1` to `AL-9`,
//! `AL-11`, `AL-19`, `AL-20`; `docs/spec/inventory.md`, `IN-1`, `IN-9`, `IN-10`, `IN-13`;
//! `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`; `Q-50`, `Q-109`).

use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_policy::monitor::INVENTORY_STALE_AFTER_MS;
use ownrmm_proto::alert::{
    AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{
    AssemblyOutcome, CompletedSection, DAILY_SERVICES_FEATURE, INVENTORY_FEATURE, InventoryAck, InventoryAckStatus,
    InventoryChunk, InventoryDailyServices, InventorySectionData, InventoryTimeSource, ObservationStatus, Observed,
    SectionAssembler, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, split_section,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::authority::until_waiting_at;
use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::rules::{Bench, by_hand};
use super::world::{World, actions};
use super::*;
use crate::monitor_worker::{StaticServiceWatchRule, evaluate_services_inventory, run_stale_monitor_sweep_once};

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn svc(name: &str, state: ServiceState, start_type: ServiceStartType) -> ServiceInfo {
    ServiceInfo {
        name: name.to_owned(),
        display_name: format!("Display {name}"),
        state,
        start_type,
        account: Some("LocalSystem".to_owned()),
        executable_path: Some(r"C:\Windows\System32\svchost.exe".to_owned()),
    }
}

fn service_dedup_key(device_id: &Id, service_name: &str) -> String {
    format!("service_state:{device_id}:{}", alert_dedup_hash(&service_name.to_ascii_lowercase()))
}

async fn connect_inventory_agent(world: &World, device_id: &Id, key: &SigningKey) -> (TestWsClient, u64) {
    connect_services(world, device_id, key, &[INVENTORY_FEATURE]).await
}

async fn connect_services(world: &World, device_id: &Id, key: &SigningKey, features: &[&str]) -> (TestWsClient, u64) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&INVENTORY_FEATURE.to_owned()));
    if features.contains(&DAILY_SERVICES_FEATURE) {
        assert!(welcome.features.iter().any(|x| x == DAILY_SERVICES_FEATURE));
    }
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("inventory agent hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

fn build_completed_services_section(
    services: Observed<Vec<ServiceInfo>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (Vec<ownrmm_proto::inventory::InventoryChunk>, CompletedSection) {
    let data = InventorySectionData::Services(Box::new(ServicesInventory { services }));
    let chunks = split_section(&data, generation, collected_at_ms, time_source, 32_768).expect("split services");
    assert!(!chunks.is_empty());
    let mut assembler = SectionAssembler::new();
    let mut completed = None;
    for chunk in &chunks {
        match assembler.accept_chunk(chunk.clone(), None, 1_000, 30_000, true) {
            AssemblyOutcome::Ack(_) => {}
            AssemblyOutcome::Complete(section) => completed = Some(*section),
        }
    }
    (chunks, completed.expect("services section completed"))
}

async fn send_services_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    services: Observed<Vec<ServiceInfo>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (InventoryAck, CompletedSection) {
    let (chunks, completed) = build_completed_services_section(services, generation, collected_at_ms, time_source);
    let mut last_ack = None;
    for chunk in chunks {
        let sent_seq = *ws_seq;
        *ws_seq += 1;
        ws.send_agent_frame(sent_seq, None, AgentFrame::InventoryChunk(chunk)).await;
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
    (last_ack.expect("inventory ack"), completed)
}

async fn send_raw_chunks(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    chunks: &[ownrmm_proto::inventory::InventoryChunk],
) -> InventoryAck {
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

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let path = format!("/api/v1/tenants/{tenant}/alerts/{alert_id}");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

/// Proves `AL-11` exact service matching, startup/state classification, non-`Ok` & `DeviceWallClock` skips,
/// exact debounce/recovery/reopen/flap/stale ±1 boundaries, and zero idle healthy `monitor_states` rows over
/// real agent WebSockets and operator HTTP sockets.
#[test]
fn al_11_p2_6c_service_state_exact_matching_states_start_types_debounce_recovery_reopen_and_flap() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else {
            return;
        };
        let admin = world.operator("svc-admin", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Service State Boundaries Clinic").await;
        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x71).await;
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        world.wall().stop();
        let mut generation = 1u64;

        // 1. Untouched healthy default watched services across every `ServiceStartType` + unwatched stopped
        //    service -> ZERO alerts and ZERO idle `monitor_states` rows allocated.
        let t0 = world.now_ms();
        let healthy_services = vec![
            svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
            svc("BFE", ServiceState::Running, ServiceStartType::AutoDelayed),
            svc("CryptSvc", ServiceState::Running, ServiceStartType::Manual),
            svc("Schedule", ServiceState::Running, ServiceStartType::Boot),
            svc("Spooler", ServiceState::Stopped, ServiceStartType::Disabled),
        ];
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(healthy_services.clone()),
            generation,
            t0,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            for name in ["EventLog", "BFE", "CryptSvc", "Schedule", "Spooler"] {
                let key = service_dedup_key(&dev_id, name);
                assert!(
                    tx.lock_monitor_state_by_key(&key).await.expect("lock ms").is_none(),
                    "untouched healthy/unwatched service {name} must not allocate an idle monitor_states row"
                );
            }
            let _ = tx.rollback().await;
        }

        let eventlog_key = service_dedup_key(&dev_id, "EventLog");

        // 2. Debounce exact ±1 boundary (`debounce_samples = 2`, `debounce_ms = 0`), ASCII case-insensitive
        //    matching (`"eventlog"`), non-`Ok` observation status skips, `DeviceWallClock` skip, stale/future
        //    observation boundaries (`190_080_000 ms` / `+300_000 ms`), and healthy cancel of partial debounce.
        world.wall().advance_ms(60_000);
        let t_deb1 = world.now_ms();
        let stopped_eventlog = vec![
            svc("eventlog", ServiceState::Stopped, ServiceStartType::Disabled),
            svc("BFE", ServiceState::Running, ServiceStartType::Auto),
        ];
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            t_deb1,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        // 1 sample (< 2) -> Debouncing, 0 alerts opened.
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let rec = tx.lock_monitor_state_by_key(&eventlog_key).await.expect("lock").expect("debouncing row");
            assert_eq!(rec.phase, MonitorPhase::Debouncing);
            assert_eq!(rec.consecutive_fail, 1);
            let _ = tx.rollback().await;
        }

        // Non-`Ok` observation statuses (`Partial`, `NotApplicable`, `Unavailable`, `AccessDenied`) never
        // advance or reset debounce (`AL-11`).
        for (status, value) in [
            (ObservationStatus::Partial, Some(stopped_eventlog.clone())),
            (ObservationStatus::NotApplicable, None),
            (ObservationStatus::Unavailable, None),
            (ObservationStatus::AccessDenied, None),
        ] {
            world.wall().advance_ms(10_000);
            let now = world.now_ms();
            let (ack, _) = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed { status, value, detail: Some("collector status".to_owned()) },
                generation,
                now,
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            assert!(matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged));
            generation += 1;
            assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());
        }

        // `InventoryTimeSource::DeviceWallClock` commits inventory cleanly (`IN-10`) but never advances
        // debounce (`Q-50`).
        world.wall().advance_ms(10_000);
        let now_dwc = world.now_ms();
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            now_dwc,
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());

        // Exact stale observation boundary (`now_ms - INVENTORY_STALE_AFTER_MS`) and future skew (`+300_001 ms`)
        // are rejected as `IgnoredStale` and never advance debounce (`AL-6.1`, `AL-11`).
        world.wall().advance_ms(10_000);
        let now_skew = world.now_ms();
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            now_skew - INVENTORY_STALE_AFTER_MS,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Unchanged);
        generation += 1;
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());

        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            now_skew + 300_001,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Unchanged);
        generation += 1;
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());

        // Healthy observation while `Debouncing` immediately resets to `Healthy` (0 alerts opened).
        world.wall().advance_ms(10_000);
        let t_cancel = world.now_ms();
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(healthy_services.clone()),
            generation,
            t_cancel,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let rec = tx.lock_monitor_state_by_key(&eventlog_key).await.expect("lock").expect("reset row");
            assert_eq!(rec.phase, MonitorPhase::Healthy);
            assert_eq!(rec.consecutive_fail, 0);
            assert!(rec.stale_due_at_ms.is_none());
            let _ = tx.rollback().await;
        }

        // Exact debounce threshold + exact `stale_after_ms - 1` fresh boundary + exact stale-gap - 1 boundary:
        // Sample 1 at `now_ms - (INVENTORY_STALE_AFTER_MS - 1)` (1 ms inside stale horizon -> accepted as fresh!)
        // followed by sample 2 at `now_ms` (gap = `INVENTORY_STALE_AFTER_MS - 1`, 1 ms inside stale-gap reset,
        // identical payload at newer generation -> `InventoryAckStatus::Unchanged`) opens `service_state` alert!
        world.wall().advance_ms(INVENTORY_STALE_AFTER_MS + 60_000);
        let sa = world.session(&admin).await;
        let t_open_1 = world.now_ms();
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            t_open_1 - (INVENTORY_STALE_AFTER_MS - 1),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());

        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            t_open_1,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        // Identical payload at newer generation returns `Unchanged` AND still evaluates `service_state`!
        assert_eq!(ack.status, InventoryAckStatus::Unchanged);
        generation += 1;

        let expected_id = alert_incident_id(&tenant, &eventlog_key, 1);
        let list = fetch_alerts(&world, &sa, &tenant, "kind=service_state").await;
        assert_eq!(list.alerts.len(), 1);
        assert_eq!(list.alerts[0].id, expected_id);
        assert_eq!(list.alerts[0].severity, AlertSeverity::High);
        assert_eq!(list.alerts[0].state, AlertState::Open);
        assert_eq!(list.alerts[0].title, "Monitored service is not running");
        assert_eq!(list.alerts[0].occurrences, 1);
        assert_eq!(list.alerts[0].last_event_seq, 1);
        assert_eq!(list.alerts[0].last_event_id, Some(alert_event_id(&tenant, &expected_id, 1)));

        let detail = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert_eq!(detail.detail["service_name"], sjson!("eventlog"));
        assert_eq!(detail.detail["state"], sjson!("stopped"));
        assert_eq!(detail.detail["expected_state"], sjson!("running"));
        assert_eq!(detail.events.len(), 1);
        assert_eq!(detail.events[0].event_kind, AlertEventKind::Opened);

        // 3. Every non-`Running` `ServiceState` variant (`Paused`, `StartPending`, `StopPending`, `Unknown`)
        //    across start types (with the first testing exact `+300_000 ms` future-skew acceptance!) +
        //    ASCII-lowercase collision fail-closed (`"EventLog"` Running + `"eventlog"` Stopped -> Failing)
        //    keeps incident open, updates `detail["state"]`, and bumps occurrences.
        let mut expected_occ = 1u32;
        for (idx, (state, start_type, state_str)) in [
            (ServiceState::Paused, ServiceStartType::Manual, "paused"),
            (ServiceState::StartPending, ServiceStartType::AutoDelayed, "start_pending"),
            (ServiceState::StopPending, ServiceStartType::System, "stop_pending"),
            (ServiceState::Unknown, ServiceStartType::Unknown, "unknown"),
        ]
        .into_iter()
        .enumerate()
        {
            world.wall().advance_ms(30_000);
            let now = world.now_ms();
            let collected = if idx == 0 { now + 300_000 } else { now };
            let (ack, _) = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(vec![svc("EventLog", state, start_type)]),
                generation,
                collected,
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            assert_eq!(ack.status, InventoryAckStatus::Accepted);
            generation += 1;
            if idx == 0 {
                world.wall().advance_ms(300_000);
            }
            expected_occ += 1;

            let det = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.occurrences, expected_occ);
            assert_eq!(det.detail["state"], sjson!(state_str));
            assert_eq!(det.events.len(), 1, "deduplicated state updates must not emit extra opened events");
        }

        // ASCII-lowercase collision: `"EventLog"` Running + `"eventlog"` Stopped -> fail-closed (`Stopped`).
        world.wall().advance_ms(30_000);
        let now_col = world.now_ms();
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![
                svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                svc("eventlog", ServiceState::Stopped, ServiceStartType::Auto),
            ]),
            generation,
            now_col,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        expected_occ += 1;
        let det_col = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert_eq!(det_col.alert.state, AlertState::Open);
        assert_eq!(det_col.alert.occurrences, expected_occ);
        assert_eq!(det_col.detail["state"], sjson!("stopped"));

        // 4. Exact recovery ±1 boundary (`recovery_samples = 2`, `recovery_ms = 0`):
        //    1 healthy sample (even with `start_type = Disabled`) -> `Recovering`, still `Open`.
        let running_disabled = vec![svc("EventLog", ServiceState::Running, ServiceStartType::Disabled)];
        world.wall().advance_ms(30_000);
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(running_disabled.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.state, AlertState::Open);

        // Partial & DeviceWallClock while `Recovering` never complete recovery.
        world.wall().advance_ms(10_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed { status: ObservationStatus::Partial, value: Some(running_disabled.clone()), detail: None },
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        world.wall().advance_ms(10_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(running_disabled.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        generation += 1;
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.state, AlertState::Open);

        // Failing sample while `Recovering` cancels partial recovery back to `Open`.
        world.wall().advance_ms(10_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![svc("EventLog", ServiceState::Paused, ServiceStartType::Auto)]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        // 2 consecutive healthy samples (2nd has identical hash -> `Unchanged`) resolve cleanly (`seq = 2`).
        for expected_ack in [InventoryAckStatus::Accepted, InventoryAckStatus::Unchanged] {
            world.wall().advance_ms(30_000);
            let (ack, _) = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(running_disabled.clone()),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            assert_eq!(ack.status, expected_ack);
            generation += 1;
        }
        let det_rec = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert_eq!(det_rec.alert.state, AlertState::Resolved);
        assert_eq!(det_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_rec.alert.last_event_seq, 2);
        assert_eq!(det_rec.alert.last_event_id, Some(alert_event_id(&tenant, &expected_id, 2)));
        assert_eq!(det_rec.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det_rec.events[0].notify_eligible);
        let resolved_at_ms = det_rec.alert.resolved_ms.expect("resolved_ms");

        // 5. Exact reopen boundary (`reopen_window_ms = 1_800_000 ms`):
        //    Sample 1 at `resolved_at + 1_799_999 ms`, sample 2 at exact `resolved_at + 1_800_000 ms` ->
        //    reopens SAME incident in place (`reopen_count = 1`, `seq = 3`, `reopened`)!
        world.wall().advance_ms(1_799_999);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.state, AlertState::Resolved);

        world.wall().advance_ms(1);
        assert_eq!(world.now_ms() - resolved_at_ms, 1_800_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;

        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&sa), None).await.status, 204);
        let det_reopen = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert_eq!(det_reopen.alert.state, AlertState::Open);
        assert_eq!(det_reopen.alert.reopen_count, 1);
        assert!(!det_reopen.alert.flapping, "3 transitions (< 4) must not flap yet");
        assert_eq!(det_reopen.alert.last_event_seq, 3);
        assert_eq!(det_reopen.events[0].event_kind, AlertEventKind::Reopened);

        // 6. Exact flap entry (`flap_enter_transitions = 4` inside `3_600_000 ms`) and exact `flap_clear_ms`
        //    (`1_800_000 ms`) ±1 boundaries:
        //    2 healthy samples trigger the 4th transition -> suppresses resolution (`flapping = true`, `seq = 4`).
        for _ in 0..2 {
            world.wall().advance_ms(30_000);
            let _ = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(running_disabled.clone()),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            generation += 1;
        }
        let det_flap = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert_eq!(det_flap.alert.state, AlertState::Open);
        assert!(det_flap.alert.flapping);
        assert_eq!(det_flap.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(det_flap.alert.last_event_seq, 4);
        assert_eq!(det_flap.events[0].event_kind, AlertEventKind::FlappingSuppressed);
        assert!(det_flap.events[0].notify_eligible);

        // `flap_clear_ms - 1` (`1_799_999 ms`) of stable healthy polarity -> STILL flapping!
        world.wall().advance_ms(1_799_999);
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&sa), None).await.status, 204);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(running_disabled.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        assert!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.flapping);

        // Polarity flip (`Running -> Stopped`) resets `flap_stable_since = now_ms`.
        world.wall().advance_ms(10_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        assert!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.flapping);

        // `1_799_999 ms` of stable failing -> STILL flapping; +1 ms (`1_800_000 ms` exact) -> `flap_cleared`
        // (`seq = 5`, `notify_eligible = true`, stays `Open`)!
        world.wall().advance_ms(1_799_999);
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&sa), None).await.status, 204);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        assert!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.flapping);

        world.wall().advance_ms(1);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        let det_clear = fetch_alert_detail(&world, &sa, &tenant, &expected_id).await;
        assert!(!det_clear.alert.flapping);
        assert_eq!(det_clear.alert.state, AlertState::Open);
        assert_eq!(det_clear.alert.last_event_seq, 5);
        assert_eq!(det_clear.events[0].event_kind, AlertEventKind::FlapCleared);
        assert!(det_clear.events[0].notify_eligible);

        // Recover cleanly (`seq = 6`), then advance `reopen_window_ms + 1` (`1_800_001 ms`) -> opens a
        // BRAND NEW incident (`incident_epoch = 2`, `seq = 1`)!
        for _ in 0..2 {
            world.wall().advance_ms(30_000);
            let _ = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(running_disabled.clone()),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            generation += 1;
        }
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &expected_id).await.alert.state, AlertState::Resolved);

        world.wall().advance_ms(1_800_000);
        assert_eq!(world.call("POST", "/api/v1/session/activity", Some(&sa), None).await.status, 204);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog.clone()),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        world.wall().advance_ms(1);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(stopped_eventlog),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;

        let expected_id_2 = alert_incident_id(&tenant, &eventlog_key, 2);
        assert_ne!(expected_id_2, expected_id);
        let det_new = fetch_alert_detail(&world, &sa, &tenant, &expected_id_2).await;
        assert_eq!(det_new.alert.state, AlertState::Open);
        assert_eq!(det_new.alert.reopen_count, 0);
        assert_eq!(det_new.alert.last_event_seq, 1);
        assert_eq!(det_new.events[0].event_kind, AlertEventKind::Opened);

        drop(ws);
        world.stop().await;
    });
}

/// Proves multi-service independence on one device, `require_present: true` vs `false` disappearing/uninstalled
/// service handling, `AL-2` plain-text untrusted service names with zero log leakage, `AL-4.3` duplicate
/// WebSocket & crash/restart replay stability, `AL-8` exact stale expiry & clearing, `AL-9` operator
/// acknowledgement + recovery preserving ack + live site move `site_id`, and revoked-device / archived-tenant
/// exclusion (`MT-7`, `MT-131`).
#[test]
fn al_2_al_4_al_8_al_9_al_11_p2_6c_service_state_multi_service_disappearance_replay_ack_stale_and_exclusions() {
    const CUSTOM_RULES: &[StaticServiceWatchRule] = &[
        StaticServiceWatchRule { service_name: "EventLog", require_present: false },
        StaticServiceWatchRule { service_name: "BFE", require_present: false },
        StaticServiceWatchRule { service_name: "RequiredSvc", require_present: true },
        StaticServiceWatchRule { service_name: "Svc<script>alert('xss')</script>&\"1\"", require_present: false },
    ];
    const XSS_SVC: &str = "Svc<script>alert('xss')</script>&\"1\"";

    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.service_watch_rules = CUSTOM_RULES;
        let Some(mut world) = World::start(bounds).await else {
            return;
        };
        world.wall().stop();
        // Start wall clock past `INVENTORY_STALE_AFTER_MS` (~55.5 h) in the past (only ever moving forward!) so
        // TOTP steps stay monotonic AND PostgreSQL `now()` naturally claims `stale_due_at <= now()` during
        // `StaleMonitorSweeper` exact ±1 ms verification (`AL-8`, `MT-132.3`).
        let real_now = world.wall().now_ms();
        world.wall().set_ms(real_now.saturating_sub(INVENTORY_STALE_AFTER_MS + 10_000_000));

        let admin = world.operator("svc2-admin", true).await;
        let tech = world.operator("svc2-tech", false).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Service Lifecycle Clinic").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_cookie = world.session(&tech).await;

        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x72).await;
        // Create a second site to verify live `site_id` refresh after device placement move.
        let site2_reply = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/sites"), Some(&sa), Some(r#"{"name":"Branch"}"#))
            .await;
        assert_eq!(site2_reply.status, 201, "create Branch: {}", site2_reply.text());
        let site2: SiteInfo = serde_json::from_slice(&site2_reply.body).expect("SiteInfo");

        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;
        let mut generation = 1u64;

        let eventlog_key = service_dedup_key(&dev_id, "EventLog");
        let bfe_key = service_dedup_key(&dev_id, "BFE");
        let required_key = service_dedup_key(&dev_id, "RequiredSvc");
        let xss_key = service_dedup_key(&dev_id, XSS_SVC);

        // 1. Multi-service independence + `require_present: true` missing service + `AL-2` untrusted name +
        //    multi-chunk (> 32 KiB) section reassembly:
        //    Send 2 reports with EventLog Stopped, BFE Running, RequiredSvc ABSENT, XSS_SVC Paused, and
        //    300 unwatched services (forcing >= 2 chunks so `service_state` runs only once on completion).
        let mut multi_fail = vec![
            svc("EventLog", ServiceState::Stopped, ServiceStartType::Auto),
            svc("BFE", ServiceState::Running, ServiceStartType::Auto),
            svc(XSS_SVC, ServiceState::Paused, ServiceStartType::Auto),
            svc("UnwatchedSvc", ServiceState::Stopped, ServiceStartType::Auto),
        ];
        for i in 0..300u32 {
            multi_fail.push(svc(&format!("UnwatchedFiller{i:04}"), ServiceState::Running, ServiceStartType::Manual));
        }
        for _ in 0..2 {
            world.wall().advance_ms(30_000);
            let (chunks, _) = build_completed_services_section(
                Observed::ok(multi_fail.clone()),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            );
            assert!(chunks.len() >= 2, "expected multi-chunk services section, got {} chunks", chunks.len());
            let ack = send_raw_chunks(&mut ws, &mut ws_seq, &chunks).await;
            assert!(matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged));
            generation += 1;
        }

        let open_list = fetch_alerts(&world, &sa, &tenant, "kind=service_state&state=open").await;
        assert_eq!(open_list.alerts.len(), 3, "exactly 3 independent watched services open");

        let ev_alert_id = alert_incident_id(&tenant, &eventlog_key, 1);
        let req_alert_id = alert_incident_id(&tenant, &required_key, 1);
        let xss_alert_id = alert_incident_id(&tenant, &xss_key, 1);

        let req_det = fetch_alert_detail(&world, &sa, &tenant, &req_alert_id).await;
        assert_eq!(req_det.alert.title, "Required service is missing");
        assert_eq!(req_det.detail["service_name"], sjson!("RequiredSvc"));
        assert_eq!(req_det.detail["state"], sjson!("missing"));

        let xss_det = fetch_alert_detail(&world, &sa, &tenant, &xss_alert_id).await;
        assert_eq!(xss_det.alert.title, "Monitored service is not running");
        assert_eq!(xss_det.detail["service_name"], sjson!(XSS_SVC));
        assert_eq!(xss_det.detail["state"], sjson!("paused"));
        assert!(!xss_key.contains("<script>"), "dedup_key must hash untrusted service names");

        // BFE (Running) and UnwatchedSvc (unwatched) must have ZERO monitor_states rows.
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert!(tx.lock_monitor_state_by_key(&bfe_key).await.expect("lock bfe").is_none());
            assert!(
                tx.lock_monitor_state_by_key(&service_dedup_key(&dev_id, "UnwatchedSvc"))
                    .await
                    .expect("lock unwatched")
                    .is_none()
            );
            let _ = tx.rollback().await;
        }

        // Recover ONLY EventLog (2 healthy reports) while RequiredSvc appears Stopped (updates title/detail)
        // and XSS_SVC stays Paused -> EventLog resolves independently, the other 2 remain open.
        for _ in 0..2 {
            world.wall().advance_ms(30_000);
            let _ = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(vec![
                    svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                    svc("BFE", ServiceState::Running, ServiceStartType::Auto),
                    svc("RequiredSvc", ServiceState::Stopped, ServiceStartType::Auto),
                    svc(XSS_SVC, ServiceState::Paused, ServiceStartType::Auto),
                ]),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            generation += 1;
        }
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &ev_alert_id).await.alert.state, AlertState::Resolved);
        let req_stopped_det = fetch_alert_detail(&world, &sa, &tenant, &req_alert_id).await;
        assert_eq!(req_stopped_det.alert.state, AlertState::Open);
        assert_eq!(req_stopped_det.alert.title, "Monitored service is not running");
        assert_eq!(req_stopped_det.detail["state"], sjson!("stopped"));
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &xss_alert_id).await.alert.state, AlertState::Open);

        // RequiredSvc uninstalled again -> stays open and updates back to "Required service is missing";
        // then reinstalled and Running for 2 samples -> resolves cleanly!
        world.wall().advance_ms(30_000);
        let _ = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![
                svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                svc("BFE", ServiceState::Running, ServiceStartType::Auto),
                svc(XSS_SVC, ServiceState::Paused, ServiceStartType::Auto),
            ]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        let req_missing_again = fetch_alert_detail(&world, &sa, &tenant, &req_alert_id).await;
        assert_eq!(req_missing_again.alert.state, AlertState::Open);
        assert_eq!(req_missing_again.alert.title, "Required service is missing");
        assert_eq!(req_missing_again.detail["state"], sjson!("missing"));

        // Simultaneously push BFE into 1-sample `Debouncing` while RequiredSvc recovers (2 samples) and
        // XSS_SVC stays open, then uninstall BOTH BFE and XSS_SVC!
        for i in 0..2u8 {
            world.wall().advance_ms(30_000);
            let mut list = vec![
                svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                svc("RequiredSvc", ServiceState::Running, ServiceStartType::Auto),
                svc(XSS_SVC, ServiceState::Paused, ServiceStartType::Auto),
            ];
            if i == 1 {
                list.push(svc("BFE", ServiceState::Stopped, ServiceStartType::Auto));
            } else {
                list.push(svc("BFE", ServiceState::Running, ServiceStartType::Auto));
            }
            let _ = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(list),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            generation += 1;
        }
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &req_alert_id).await.alert.state, AlertState::Resolved);
        let xss_before_disappear = fetch_alert_detail(&world, &sa, &tenant, &xss_alert_id).await;
        let xss_occ_before_disappear = xss_before_disappear.alert.occurrences;
        let t_last_seen_xss = world.now_ms();

        // 2. Disappearing/uninstalled optional services (`require_present: false`):
        //    Neither XSS_SVC (Open) nor BFE (Debouncing) is present in this `Ok` report -> `NoOpinion`!
        //    XSS_SVC MUST NOT falsely resolve, and BFE stays Debouncing until `INVENTORY_STALE_AFTER_MS`.
        world.wall().advance_ms(60_000);
        let (ack, _) = send_services_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![
                svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                svc("RequiredSvc", ServiceState::Running, ServiceStartType::Auto),
            ]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let xss_after_disappear = fetch_alert_detail(&world, &sa, &tenant, &xss_alert_id).await;
        assert_eq!(xss_after_disappear.alert.state, AlertState::Open);
        assert!(!xss_after_disappear.alert.observation_stale);
        assert_eq!(xss_after_disappear.alert.occurrences, xss_occ_before_disappear);

        // 3. Exact stale expiry ±1 boundary via `StaleMonitorSweeper` (`INVENTORY_STALE_AFTER_MS = 190_080_000 ms`):
        //    At `t_last_seen_xss + 190_079_999` -> NOT due yet (`not_due == 2`, `expired == 0`); at exact
        //    `190_080_000` -> XSS_SVC marked `observation_stale = true` (`stale_marked`, NOT resolved!) and
        //    BFE partial debounce resets cleanly to Healthy (`expired == 2`, `marked_stale == 1`, `reset_debouncing == 1`)!
        let elapsed_so_far = world.now_ms() - t_last_seen_xss;
        world.wall().advance_ms(INVENTORY_STALE_AFTER_MS - elapsed_so_far - 1);
        assert_eq!(world.now_ms() - t_last_seen_xss, INVENTORY_STALE_AFTER_MS - 1);
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        let before_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep before");
        assert_eq!(before_sweep.expired, 0);
        assert_eq!(before_sweep.not_due, 2);

        world.wall().advance_ms(1);
        assert_eq!(world.now_ms() - t_last_seen_xss, INVENTORY_STALE_AFTER_MS);
        let after_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep after");
        assert_eq!(after_sweep.expired, 2);
        assert_eq!(after_sweep.marked_stale, 1);
        assert_eq!(after_sweep.reset_debouncing, 1);

        // Fresh operator session after advancing > 52 hours of virtual wall time.
        let sa_fresh = world.session(&admin).await;

        let xss_stale = fetch_alert_detail(&world, &sa_fresh, &tenant, &xss_alert_id).await;
        assert_eq!(xss_stale.alert.state, AlertState::Open, "stale sweep must NEVER resolve an active incident");
        assert!(xss_stale.alert.observation_stale);
        assert_eq!(xss_stale.events[0].event_kind, AlertEventKind::StaleMarked);
        assert!(!xss_stale.events[0].notify_eligible);
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let bfe_rec = tx.lock_monitor_state_by_key(&bfe_key).await.expect("lock").expect("bfe row");
            assert_eq!(bfe_rec.phase, MonitorPhase::Healthy);
            assert_eq!(bfe_rec.consecutive_fail, 0);
            assert!(bfe_rec.stale_due_at_ms.is_none());
            let _ = tx.rollback().await;
        }

        // Fresh report with XSS_SVC reappearing `Paused` clears `observation_stale = false` (`stale_cleared`)!
        world.wall().advance_ms(30_000);
        let t_reappear = world.now_ms();
        let reappear_list = vec![
            svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
            svc("RequiredSvc", ServiceState::Running, ServiceStartType::Auto),
            svc(XSS_SVC, ServiceState::Paused, ServiceStartType::Auto),
        ];
        let (reappear_chunks, reappear_completed) = build_completed_services_section(
            Observed::ok(reappear_list),
            generation,
            t_reappear,
            InventoryTimeSource::ServerEstimate,
        );
        let ack_reappear = send_raw_chunks(&mut ws, &mut ws_seq, &reappear_chunks).await;
        assert_eq!(ack_reappear.status, InventoryAckStatus::Accepted);
        let committed_gen = generation;
        generation += 1;

        let xss_cleared = fetch_alert_detail(&world, &sa_fresh, &tenant, &xss_alert_id).await;
        assert_eq!(xss_cleared.alert.state, AlertState::Open);
        assert!(!xss_cleared.alert.observation_stale);
        assert_eq!(xss_cleared.events[0].event_kind, AlertEventKind::StaleCleared);
        assert!(!xss_cleared.events[0].notify_eligible);
        let stable_event_id = xss_cleared.alert.last_event_id.clone().expect("last_event_id");
        let stable_event_seq = xss_cleared.alert.last_event_seq;
        let stable_occ = xss_cleared.alert.occurrences;

        // 4. Duplicate `inventory.chunk` replay over WS + stale out-of-order generation + direct crash/restart
        //    replay (`AL-4.3`): ZERO duplicate events, ZERO occurrences bump, stable `alert_event_id`s!
        let dup_ack = send_raw_chunks(&mut ws, &mut ws_seq, &reappear_chunks).await;
        assert_eq!(dup_ack.status, InventoryAckStatus::Unchanged);

        let (stale_chunks, stale_completed) = build_completed_services_section(
            Observed::ok(vec![svc(XSS_SVC, ServiceState::Stopped, ServiceStartType::Auto)]),
            committed_gen - 1,
            t_reappear + 1_000,
            InventoryTimeSource::ServerEstimate,
        );
        let stale_ack = send_raw_chunks(&mut ws, &mut ws_seq, &stale_chunks).await;
        assert_eq!(stale_ack.status, InventoryAckStatus::Stale);
        let stale_direct =
            evaluate_services_inventory(world.state(), &tenant, &dev_id, &stale_completed, world.now_ms())
                .await
                .expect("stale direct");
        assert!(stale_direct.skipped_stale);

        // Direct replay of exact already-applied `CompletedSection`, PLUS a crash-mid-commit simulation
        // (`evaluate_services_inventory` succeeds for next generation, then server restarts BEFORE
        // `commit_inventory_section`, and the reconnecting agent sends that generation over WebSocket):
        let replay_direct =
            evaluate_services_inventory(world.state(), &tenant, &dev_id, &reappear_completed, world.now_ms())
                .await
                .expect("replay direct");
        assert_eq!(replay_direct.applied, 0);

        // Simulate crash between `evaluate_services_inventory` and `commit_inventory_section` for `generation`,
        // then restart the server process and replay BOTH `reappear_chunks` (already committed) and the
        // pre-evaluated `crash_chunks` (uncommitted inventory) over a fresh WebSocket!
        world.wall().advance_ms(10_000);
        let t_crash = world.now_ms();
        let (crash_chunks, crash_completed) = build_completed_services_section(
            Observed::ok(vec![
                svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                svc("RequiredSvc", ServiceState::Running, ServiceStartType::Auto),
                svc(XSS_SVC, ServiceState::Stopped, ServiceStartType::Auto),
            ]),
            generation,
            t_crash,
            InventoryTimeSource::ServerEstimate,
        );
        let pre_crash_eval = evaluate_services_inventory(world.state(), &tenant, &dev_id, &crash_completed, t_crash)
            .await
            .expect("pre-crash eval");
        assert_eq!(pre_crash_eval.applied, 3);
        let occ_after_pre_crash = fetch_alert_detail(&world, &sa_fresh, &tenant, &xss_alert_id).await.alert.occurrences;
        assert_eq!(occ_after_pre_crash, stable_occ + 1);

        // Restart server process cleanly, preserving stopped wall clock!
        let saved_wall_ms = world.now_ms();
        drop(ws);
        world = world.restart_with_builtins(bounds, ownrmm_policy::DefenderBuiltins::default()).await;
        world.wall().stop();
        world.wall().set_ms(saved_wall_ms);
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        // Post-restart replay of already-committed `reappear_chunks` -> `Unchanged`, zero mutations!
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &reappear_chunks).await.status, InventoryAckStatus::Unchanged);
        // Post-restart replay of `crash_chunks` -> `Accepted` (commits inventory) AND idempotent monitor
        // no-op on `inventory:services:<gen>:<sha256>` (ZERO extra occurrences, stable `last_event_id`)!
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &crash_chunks).await.status, InventoryAckStatus::Accepted);
        generation += 1;

        let sa_fresh = world.session(&admin).await;
        let tech_fresh = world.session(&tech).await;
        let xss_after_replay = fetch_alert_detail(&world, &sa_fresh, &tenant, &xss_alert_id).await;
        assert_eq!(xss_after_replay.alert.last_event_id, Some(stable_event_id));
        assert_eq!(xss_after_replay.alert.last_event_seq, stable_event_seq);
        assert_eq!(xss_after_replay.alert.occurrences, occ_after_pre_crash);

        // 5. Operator acknowledgement through HTTP API (`AL-9`) + recovery preserving ack + site move `site_id`:
        let _ = tech_cookie;
        let ack_resp = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{xss_alert_id}/acknowledge"),
                Some(&tech_fresh),
                Some(r#"{"note":"Investigating paused service"}"#),
            )
            .await;
        assert_eq!(ack_resp.status, 200, "ack service_state alert: {}", ack_resp.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&ack_resp.body).expect("AcknowledgeAlertResponse");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert_eq!(acked.event.event_kind, AlertEventKind::Acknowledged);
        let ack_seq = acked.event.seq;
        assert!(
            actions(&world.tenant_audit(&tenant, &admin).await).contains(&"alert.acknowledge"),
            "acknowledging service_state alert must write alert.acknowledge audit entry"
        );

        // Move device to `Branch` (`site2`) via placement API (`PUT .../devices/{id}/placement`), then open a
        // fresh BFE alert and confirm it records live `site_id == site2.id`, while XSS_SVC recovers preserving ack!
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

        for _ in 0..2 {
            world.wall().advance_ms(30_000);
            let _ = send_services_inventory(
                &mut ws,
                &mut ws_seq,
                Observed::ok(vec![
                    svc("EventLog", ServiceState::Running, ServiceStartType::Auto),
                    svc("RequiredSvc", ServiceState::Running, ServiceStartType::Auto),
                    svc(XSS_SVC, ServiceState::Running, ServiceStartType::Auto),
                    svc("BFE", ServiceState::Stopped, ServiceStartType::Auto),
                ]),
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            generation += 1;
        }

        let xss_final = fetch_alert_detail(&world, &sa_step, &tenant, &xss_alert_id).await;
        assert_eq!(xss_final.alert.state, AlertState::Resolved);
        assert_eq!(xss_final.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(xss_final.alert.acknowledged_by, Some(tech.id.clone()));
        assert_eq!(xss_final.acknowledged_note.as_deref(), Some("Investigating paused service"));
        assert_eq!(xss_final.alert.last_event_seq, ack_seq + 1);
        assert_eq!(xss_final.events[0].event_kind, AlertEventKind::Recovered);

        let bfe_alert_id = alert_incident_id(&tenant, &bfe_key, 1);
        let bfe_det = fetch_alert_detail(&world, &sa_step, &tenant, &bfe_alert_id).await;
        assert_eq!(bfe_det.alert.state, AlertState::Open);
        assert_eq!(bfe_det.alert.site_id, Some(site2.id.clone()), "live site_id must reflect moved site");

        // 6. Revoked device & archived tenant exclusion (`MT-7`, `MT-131`):
        let rev_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/revoke"), Some(&sa_step), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200, "revoke device: {}", rev_r.text());
        let bfe_rev = fetch_alert_detail(&world, &sa_step, &tenant, &bfe_alert_id).await;
        assert_eq!(bfe_rev.alert.state, AlertState::Resolved);
        assert_eq!(bfe_rev.alert.resolved_reason, Some(AlertResolvedReason::DeviceRevoked));

        let (_, rev_completed) = build_completed_services_section(
            Observed::ok(vec![svc("EventLog", ServiceState::Stopped, ServiceStartType::Auto)]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let rev_eval = evaluate_services_inventory(world.state(), &tenant, &dev_id, &rev_completed, world.now_ms())
            .await
            .expect("revoked eval");
        assert!(rev_eval.skipped_inactive, "revoked device must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_step, &tenant, &format!("device_id={dev_id}&state=open")).await.alerts.is_empty()
        );

        let tenant_arch = world.tenant(&sa_step, "Service Archived Clinic").await;
        let (dev_arch, key_arch) = enroll_device(&world, &sa_step, &tenant_arch, "HQ", 0x73).await;
        let (ws_arch, _ws_arch_seq) = connect_inventory_agent(&world, &dev_arch, &key_arch).await;
        let sa_step2 = world.session(&admin).await;
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step2), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());

        let (_, arch_completed) = build_completed_services_section(
            Observed::ok(vec![svc("EventLog", ServiceState::Stopped, ServiceStartType::Auto)]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let arch_eval =
            evaluate_services_inventory(world.state(), &tenant_arch, &dev_arch, &arch_completed, world.now_ms())
                .await
                .expect("archived eval");
        assert!(arch_eval.skipped_inactive, "archived tenant must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_step2, &tenant_arch, "").await.alerts.is_empty(),
            "archived tenant must get 0 service_state alerts"
        );
        until("archived tenant channel closed", || world.state().0.channels.connection_info(&dev_arch).is_none()).await;
        drop(ws_arch);

        // 7. `AL-2` log hygiene: zero untrusted service names leaked into captured server logs.
        let log_lines = world.server.log.lines();
        for needle in ["<script>", XSS_SVC, "UnwatchedSvc", "RequiredSvc"] {
            assert!(
                !log_lines.iter().any(|line| line.contains(needle)),
                "untrusted service name {needle:?} must never appear in server logs"
            );
        }

        drop(ws);
        world.stop().await;
    });
}

const BOTH: &[&str] = &[INVENTORY_FEATURE, DAILY_SERVICES_FEATURE];

async fn send_daily(
    ws: &mut TestWsClient,
    seq: &mut u64,
    chunk: &ownrmm_proto::inventory::InventoryChunk,
    cycle_ms: u64,
) -> InventoryAck {
    let sent = *seq;
    *seq += 1;
    ws.send_agent_frame(
        sent,
        None,
        AgentFrame::InventoryDailyServices(InventoryDailyServices { chunk: chunk.clone(), cycle_ms }),
    )
    .await;
    loop {
        let response = ws.recv_server_frame().await;
        match response.frame {
            ServerFrame::InventoryAck(ack) => {
                assert_eq!(response.re, Some(sent));
                return ack;
            }
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected daily ack, got {other:?}"),
        }
    }
}

#[test]
fn al_11_daily_refresh_opens_and_recovers_with_two_unchanged_days() {
    ownrmm_db::testing::run(daily_service_reports(&[1, 1, 2, 2], true, true));
}

#[test]
fn al_11_daily_refresh_bare_repeats_do_not_count() {
    ownrmm_db::testing::run(async {
        daily_service_reports(&[1, 1], false, false).await;
        daily_service_reports(&[1, 2, 3, 3], true, false).await;
    });
}

#[test]
fn al_11_daily_refresh_opens_after_two_stopped_observations() {
    ownrmm_db::testing::run(daily_service_reports(&[1, 1], false, true));
}

#[test]
fn al_11_daily_refresh_recovers_after_two_running_observations() {
    ownrmm_db::testing::run(daily_service_reports(&[1, 2, 3, 3], true, true));
}

#[test]
fn al_11_daily_refresh_opens_and_recovers_with_other_service_changes() {
    ownrmm_db::testing::run(daily_service_reports(&[1, 2, 3, 4], true, true));
}

// AL-11, IN-9, MT-109. EventLog is stopped for two days, then running for two.
// A change to BFE's start type changes the section hash without changing either verdict.
async fn daily_service_reports(generations: &[u64], multi: bool, marked: bool) {
    use ownrmm_proto::api::{DeviceInventory, InventoryHistoryEntry, Page};
    use ownrmm_proto::json;

    const DAY: u64 = 86_400_000;
    let Some(world) = World::start(roomy_bounds()).await else {
        return;
    };
    let admin = world.operator("daily-admin", true).await;
    let mut cookie = world.session(&admin).await;
    let tenant = world.tenant(&cookie, "Daily Service Observations").await;
    let (device, key) = enroll_device(&world, &cookie, &tenant, "HQ", 0x74).await;
    let (mut ws, mut seq) = connect_services(&world, &device, &key, BOTH).await;
    let path = format!("/api/v1/tenants/{tenant}/devices/{device}/inventory");
    let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("tenant");
    let monitor_key = service_dedup_key(&device, "EventLog");
    world.wall().stop();
    let mut now = world.now_ms();
    let mut last_hash = None;
    let mut stored_at = now;
    let mut actual = Vec::new();
    for (day, &generation) in generations.iter().enumerate() {
        if day > 0 {
            world.wall().set_ms(now + DAY - 30_000);
            cookie = world.session(&admin).await;
            assert_eq!(world.now_ms() - now, DAY);
            now = world.now_ms();
        }
        let state = if day < 2 { ServiceState::Stopped } else { ServiceState::Running };
        let bfe = if generation == 1 || generation == 4 { ServiceStartType::Auto } else { ServiceStartType::Manual };
        let mut services = vec![svc("BFE", ServiceState::Running, bfe), svc("EventLog", state, ServiceStartType::Auto)];
        if multi {
            for i in 0..250 {
                services.push(svc(&format!("Ahead{i:03}"), ServiceState::Running, ServiceStartType::Manual));
            }
        }
        let (chunks, report) = build_completed_services_section(
            Observed::ok(services),
            generation,
            now,
            InventoryTimeSource::ServerEstimate,
        );
        assert_eq!(chunks.len() > 1, multi);
        if multi {
            assert!(!chunks[0].data.0.windows(8).any(|w| w == b"EventLog"));
            assert!(chunks[1..].iter().any(|c| c.data.0.windows(8).any(|w| w == b"EventLog")));
        }
        let unchanged = last_hash == Some(report.section_sha256);
        assert_eq!(unchanged, day > 0 && generations[day - 1] == generation);
        let sent = if unchanged { &chunks[..1] } else { &chunks[..] };
        let ack = if unchanged && marked {
            send_daily(&mut ws, &mut seq, &sent[0], now).await
        } else {
            send_raw_chunks(&mut ws, &mut seq, sent).await
        };
        assert_eq!(ack.accepted_generation, Some(generation));
        assert_eq!(ack.section_sha256, report.section_sha256);
        if unchanged {
            assert_eq!(ack.status, InventoryAckStatus::Unchanged);
            assert_eq!(report.collected_at_ms - stored_at, DAY);
        } else {
            assert_eq!(ack.status, InventoryAckStatus::Accepted);
            stored_at = now;
            last_hash = Some(report.section_sha256);
        }
        // Lost final ack. Repeat the last chunk with the original time, never a second sample.
        if day == 0 || day == 2 {
            world.wall().advance_ms(15_000);
            let retry = send_raw_chunks(&mut ws, &mut seq, &chunks[chunks.len() - 1..]).await;
            assert_eq!(retry.status, InventoryAckStatus::Unchanged);
            assert_eq!(retry.accepted_generation, Some(generation));
        }
        let current = world.call("GET", &path, Some(&cookie), None).await;
        assert_eq!(current.status, 200);
        let inventory: DeviceInventory = json::decode(&current.body, current.body.len()).expect("inventory");
        let snapshot = inventory.services.expect("services");
        assert_eq!(snapshot.generation, generation);
        assert_eq!(snapshot.section_sha256, report.section_sha256);
        assert_eq!(snapshot.collected_at_ms, stored_at);
        assert_eq!(snapshot.received_at_ms, stored_at);
        assert_eq!(snapshot.time_source, InventoryTimeSource::ServerEstimate);
        let history = world.call("GET", &format!("{path}/services/history"), Some(&cookie), None).await;
        assert_eq!(history.status, 200);
        let page: Page<InventoryHistoryEntry> = json::decode(&history.body, history.body.len()).expect("history");
        assert_eq!(page.items.len() as u64, generation);
        assert!(page.next_cursor.is_none());

        let mut tx = scope.begin(&world.db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let rec = tx.lock_monitor_state_by_key(&monitor_key).await.expect("monitor").expect("record");
        let _ = tx.rollback().await;
        let list = fetch_alerts(&world, &cookie, &tenant, "kind=service_state").await;
        assert!(list.alerts.len() <= 1);
        let status = list.alerts.first().map(|a| a.state);
        if let Some(alert) = list.alerts.first() {
            assert_eq!(alert.id, alert_incident_id(&tenant, &monitor_key, 1));
            assert!(!alert.observation_stale);
            assert_eq!(alert.occurrences, 1);
        }
        if day == 0 || day == 2 {
            assert_eq!(rec.last_observed_at_ms, Some(now));
            assert_eq!(rec.stale_due_at_ms, Some(now + INVENTORY_STALE_AFTER_MS));
            if day == 0 {
                assert_eq!((rec.phase, rec.consecutive_fail, status), (MonitorPhase::Debouncing, 1, None));
            } else {
                assert_eq!(
                    (rec.phase, rec.consecutive_ok, status),
                    (MonitorPhase::Recovering, 1, Some(AlertState::Open))
                );
            }
        }
        if unchanged && marked {
            assert_eq!(rec.last_observed_at_ms, Some(now));
            assert_eq!(rec.last_observation_key, Some(format!("sd:{generation}:{}:{now}", report.section_sha256)));
            assert_eq!((rec.consecutive_ok, rec.consecutive_fail), (0, 0));
            assert_eq!(rec.stale_due_at_ms, (day == 1).then_some(now + INVENTORY_STALE_AFTER_MS));
            let alert = list.alerts.first().expect("incident");
            let event = if day == 1 { 1 } else { 2 };
            assert_eq!(alert.last_event_id, Some(alert_event_id(&tenant, &alert.id, event)));
            let retry = send_daily(&mut ws, &mut seq, &sent[0], now).await;
            assert_eq!(retry, ack);
        }
        actual.push((rec.phase, status));
    }
    drop(ws);
    world.stop().await;
    if !marked {
        if generations.len() == 2 {
            assert_eq!(actual[1], (MonitorPhase::Debouncing, None));
        } else {
            assert_eq!(actual[3], (MonitorPhase::Recovering, Some(AlertState::Open)));
        }
        return;
    }
    assert_eq!(actual[1], (MonitorPhase::Open, Some(AlertState::Open)), "second daily stopped sample");
    if generations.len() == 4 {
        assert_eq!(actual[3], (MonitorPhase::Healthy, Some(AlertState::Resolved)), "second daily running sample");
    }
}

fn daily_bounds() -> Bounds {
    // Keep unrelated sweeps out of the write checks, and never dispatch automation.
    let hour = Duration::from_secs(3600);
    Bounds {
        presence_batch_interval: hour,
        site_offline_sweep_interval: hour,
        stale_monitor_sweep_interval: hour,
        policy_recompile_first_wait: hour,
        ..by_hand()
    }
}

struct Daily {
    bench: Bench,
    device: Id,
    key: SigningKey,
    ws: TestWsClient,
    seq: u64,
}

impl Daily {
    async fn new(bounds: Bounds) -> Option<Self> {
        let bench = Bench::new(bounds).await?;
        let world = &bench.world;
        world.wall().stop();
        let (device, key) = enroll_device(world, &bench.admin_s, &bench.tenant, "HQ", 0x52).await;
        let (ws, seq) = connect_services(world, &device, &key, BOTH).await;
        Some(Self { bench, device, key, ws, seq })
    }

    async fn restart(mut self) -> Self {
        let now = self.bench.world.now_ms();
        drop(self.ws);
        self.bench.world =
            self.bench.world.restart_with_builtins(daily_bounds(), ownrmm_policy::DefenderBuiltins::default()).await;
        self.bench.world.wall().stop();
        self.bench.world.wall().set_ms(now);
        (self.ws, self.seq) = connect_services(&self.bench.world, &self.device, &self.key, BOTH).await;
        self
    }

    fn advance(&self, ms: u64) -> u64 {
        self.bench.world.wall().advance_ms(ms);
        self.bench.world.now_ms()
    }

    async fn watch(&self, service: &str) -> Option<ownrmm_db::MonitorStateRecord> {
        let db = &self.bench.world.db;
        let scope = TenantScope::for_operator(db, &self.bench.admin.id, &self.bench.tenant)
            .await
            .expect("scope")
            .expect("tenant");
        let mut tx = scope.begin(db).await.expect("tx");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let row = tx.lock_monitor_state_by_key(&service_dedup_key(&self.device, service)).await.expect("watch");
        let _ = tx.rollback().await;
        row
    }

    async fn ordinary(
        &mut self,
        generation: u64,
        services: Observed<Vec<ServiceInfo>>,
        source: InventoryTimeSource,
    ) -> InventoryChunk {
        let (chunks, _) = build_completed_services_section(services, generation, self.advance(1), source);
        assert_eq!(chunks.len(), 1);
        let ack = send_raw_chunks(&mut self.ws, &mut self.seq, &chunks).await;
        assert_eq!(ack.accepted_generation, Some(generation));
        chunks[0].clone()
    }

    async fn changed(&mut self, generation: u64, state: ServiceState) -> InventoryChunk {
        self.ordinary(
            generation,
            Observed::ok(vec![svc("EventLog", state, ServiceStartType::Auto)]),
            InventoryTimeSource::ServerEstimate,
        )
        .await
    }

    async fn mark(&mut self, chunk: &InventoryChunk, cycle: u64, at: u64) {
        let mut fresh = chunk.clone();
        fresh.time_source = InventoryTimeSource::ServerEstimate;
        fresh.collected_at_ms = at;
        let ack = send_daily(&mut self.ws, &mut self.seq, &fresh, cycle).await;
        assert_eq!(
            (ack.status, ack.accepted_generation, ack.section_sha256),
            (InventoryAckStatus::Unchanged, Some(chunk.generation), chunk.section_sha256)
        );
    }

    async fn next(&mut self, chunk: &InventoryChunk) -> u64 {
        let at = self.advance(1);
        self.mark(chunk, at, at).await;
        at
    }

    async fn stop(self) {
        drop(self.ws);
        self.bench.world.stop().await;
    }
}

#[test]
fn al_11_daily_refresh_eligibility_clock_restart_and_replay() {
    ownrmm_db::testing::run(async {
        let Some(mut d) = Daily::new(daily_bounds()).await else { return };
        let watch = "EventLog";
        let stopped = d.changed(1, ServiceState::Stopped).await;
        let before = d.watch(watch).await.expect("debounce");
        let pending = d.bench.world.state().0.presence.collect_due(u64::MAX);
        let registered = d.bench.world.state().0.channels.connection_info(&d.device).expect("live channel");
        let first = stopped.collected_at_ms;
        let at = d.advance(1);
        for cycle in [first - 1, first] {
            d.mark(&stopped, cycle, at).await;
        }
        d.mark(&stopped, at, at + 300_001).await;
        let mut mismatch = stopped.clone();
        mismatch.data.0[0] ^= 1;
        d.mark(&mismatch, at, at).await;
        assert_eq!(d.watch(watch).await, Some(before));
        let held = d.bench.world.database.hold_device(&d.device).await;
        let observed = at + 300_000;
        tokio::time::timeout(PATIENCE, d.mark(&stopped, at, observed)).await.expect("no Device lock");
        held.give_back().await;
        assert!(
            pending == d.bench.world.state().0.presence.collect_due(u64::MAX),
            "a daily match must not queue a presence change"
        );
        assert!(
            Some(registered) == d.bench.world.state().0.channels.connection_info(&d.device),
            "exact matches preserve the registered presence"
        );
        let opened = d.watch(watch).await.expect("opened");
        assert_eq!(opened.phase, MonitorPhase::Open);
        assert_eq!(opened.last_observed_at_ms, Some(observed));
        // AL-8 caps the stale deadline at the receiving clock plus the horizon.
        assert_eq!(opened.stale_due_at_ms, Some(at + INVENTORY_STALE_AFTER_MS));
        assert_eq!(opened.last_observation_key, Some(format!("sd:1:{}:{at}", stopped.section_sha256)));
        d = d.restart().await;
        let now = d.advance(300_001);
        for cycle in [at - 1, at, observed] {
            d.mark(&stopped, cycle, now).await;
        }
        assert_eq!(d.watch(watch).await, Some(opened.clone()));
        let detail = fetch_alert_detail(
            &d.bench.world,
            &d.bench.admin_s,
            &d.bench.tenant,
            opened.alert_id.as_ref().expect("alert"),
        )
        .await;
        assert_eq!((detail.events.len(), detail.alert.occurrences), (1, 1));

        // AL-6. A stale reading cannot resolve. A gap at equality resets partial recovery.
        let running = d.changed(2, ServiceState::Running).await;
        let first = running.collected_at_ms;
        let recovering = d.watch(watch).await.expect("recovering");
        assert_eq!(recovering.consecutive_ok, 1);
        let now = d.advance(INVENTORY_STALE_AFTER_MS + 1);
        d.mark(&running, first + 1, first + 1).await;
        assert_eq!(d.watch(watch).await, Some(recovering));
        let gap = now - 1;
        d.mark(&running, gap, gap).await;
        let reset = d.watch(watch).await.expect("gap reset");
        assert_eq!((reset.consecutive_ok, reset.last_observed_at_ms), (1, Some(gap)));
        d.mark(&running, now, now).await;
        assert_eq!(d.watch(watch).await.expect("recovered").phase, MonitorPhase::Healthy);
        let mut stale = stopped.clone();
        stale.collected_at_ms = now;
        let ack = send_daily(&mut d.ws, &mut d.seq, &stale, now).await;
        assert_eq!(
            (ack.status, ack.accepted_generation, ack.accepted_sha256),
            (InventoryAckStatus::Stale, Some(2), Some(running.section_sha256))
        );
        let again = d.changed(3, ServiceState::Stopped).await;
        assert_eq!(again.section_sha256, stopped.section_sha256);
        let fresh = again.collected_at_ms + 1;
        d.advance(INVENTORY_STALE_AFTER_MS);
        d.mark(&again, fresh, fresh).await;
        assert_eq!(d.watch(watch).await.expect("one inside").phase, MonitorPhase::Open);
        d.stop().await;
    });
}

#[test]
fn al_11_daily_refresh_empty_partial_ambiguous_and_restored_pair() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds {
            service_watch_rules: &[
                StaticServiceWatchRule { service_name: "EventLog", require_present: true },
                StaticServiceWatchRule { service_name: "eventlog", require_present: false },
                StaticServiceWatchRule { service_name: "Other", require_present: false },
            ],
            ..daily_bounds()
        };
        let Some(mut d) = Daily::new(bounds).await else { return };
        for (i, data) in [
            Observed::partial(vec![], None),
            Observed::unavailable(None),
            Observed::not_applicable(None),
            Observed::access_denied(None),
        ]
        .into_iter()
        .enumerate()
        {
            let chunk =
                d.ordinary(u64::try_from(i).expect("index") + 1, data, InventoryTimeSource::ServerEstimate).await;
            d.next(&chunk).await;
            assert!(d.watch("EventLog").await.is_none());
        }
        let mut empty = d.ordinary(5, Observed::ok(vec![]), InventoryTimeSource::DeviceWallClock).await;
        assert!(d.watch("EventLog").await.is_none());
        // The old wall clock is not a comparable time. A new live reading may use an earlier estimate.
        let now = d.advance(0);
        d.mark(&empty, now - 1, now - 1).await;
        assert_eq!(d.watch("EventLog").await.expect("first missing").consecutive_fail, 1);
        d.next(&empty).await;
        assert_eq!(d.watch("EventLog").await.expect("second missing").phase, MonitorPhase::Open);
        assert!(d.watch("Other").await.is_none());
        empty.generation = 6;
        empty.time_source = InventoryTimeSource::ServerEstimate;
        empty.collected_at_ms = d.advance(1);
        let ack = send_daily(&mut d.ws, &mut d.seq, &empty, empty.collected_at_ms).await;
        assert_eq!((ack.status, ack.accepted_generation), (InventoryAckStatus::Unchanged, Some(6)));
        let after = d.watch("EventLog").await.expect("newer same hash");
        assert_eq!(after.last_observation_key, Some(format!("inventory:services:6:{}", empty.section_sha256)));
        d.mark(&empty, empty.collected_at_ms, d.advance(1)).await;
        assert_eq!(d.watch("EventLog").await, Some(after));
        d.stop().await;

        let Some(mut d) = Daily::new(daily_bounds()).await else { return };
        let now = d.advance(1);
        let (chunks, _) = build_completed_services_section(
            Observed::ok(vec![svc("EventLog", ServiceState::Stopped, ServiceStartType::Auto)]),
            1,
            now,
            InventoryTimeSource::ServerEstimate,
        );
        assert_eq!(send_daily(&mut d.ws, &mut d.seq, &chunks[0], now).await.status, InventoryAckStatus::Accepted);
        let state = &d.bench.world.state().0;
        assert_eq!(state.channels.connection_info(&d.device).expect("active").last_seen_ms, now);
        assert!(state.presence.collect_due(u64::MAX).iter().any(|row| row.device == d.device && row.seen_ms == now));
        let restored = d.watch("EventLog").await.expect("first reading");
        assert_eq!(restored.consecutive_fail, 1);
        d.mark(&chunks[0], now, d.advance(1)).await;
        assert_eq!(d.watch("EventLog").await, Some(restored));
        d.stop().await;
    });
}

fn pause_watch(d: &Daily, watch: &str) -> (Arc<Notify>, Arc<Notify>) {
    let entered = Arc::new(Notify::new());
    let release = Arc::new(Notify::new());
    let held = service_dedup_key(&d.device, watch);
    let (seen, go) = (entered.clone(), release.clone());
    *d.bench.world.state().0.monitor_commit_hook.lock().expect("hook") = Some(Arc::new(move |key| {
        let (seen, go, hold) = (seen.clone(), go.clone(), key == held);
        Box::pin(async move {
            if hold {
                seen.notify_one();
                tokio::time::timeout(PATIENCE, go.notified()).await.expect("watch released");
            }
        })
    }));
    (entered, release)
}

async fn outstanding(d: &mut Daily, chunk: &InventoryChunk, cycle: u64) {
    let mut chunk = chunk.clone();
    chunk.collected_at_ms = cycle;
    d.ws.send_agent_frame(
        d.seq,
        None,
        AgentFrame::InventoryDailyServices(InventoryDailyServices { chunk, cycle_ms: cycle }),
    )
    .await;
    d.seq += 1;
}

async fn answered(d: &mut Daily) -> InventoryAck {
    let reply = d.ws.recv_server_frame().await;
    assert_eq!(reply.re, Some(d.seq - 1));
    let ServerFrame::InventoryAck(ack) = reply.frame else { panic!("inventory reply") };
    ack
}

async fn rule_counts(d: &Daily, rules: &[Id], expected: usize) {
    use ownrmm_proto::api::{Page, RuleRunInfo, RuleRunState, RuleRunTrigger};
    for (index, id) in rules.iter().enumerate() {
        let path = format!("/api/v1/tenants/{}/rules/{id}/runs", d.bench.tenant);
        let reply = d.bench.world.call("GET", &path, Some(&d.bench.admin_s), None).await;
        assert_eq!(reply.status, 200);
        let page: Page<RuleRunInfo> = ownrmm_proto::json::decode(&reply.body, reply.body.len()).expect("runs");
        assert_eq!(page.items.len(), if index < 2 { expected } else { 0 });
        assert!(page.next_cursor.is_none());
        let mut alerts = Vec::new();
        for run in page.items {
            assert_eq!((run.state, run.jobs_made), (RuleRunState::Pending, 0));
            let RuleRunTrigger::Alert { device_id, alert_id } = run.trigger else { panic!("alert trigger") };
            assert_eq!(device_id, d.device);
            alerts.push(alert_id);
        }
        for (number, name) in ["BFE", "EventLog"].iter().enumerate() {
            let incident = alert_incident_id(&d.bench.tenant, &service_dedup_key(&d.device, name), 1);
            let count = alerts.iter().filter(|alert| **alert == incident).count();
            assert_eq!(count, if index < 2 { (expected + 1 - number) / 2 } else { 0 });
        }
    }
}

#[test]
fn mt_109_mt_152_daily_services_rule_failure_restarts_only_the_unfinished_watch() {
    use ownrmm_proto::api::RuleInfo;
    ownrmm_db::testing::run(async {
        let Some(mut d) = Daily::new(daily_bounds()).await else { return };
        let bench = &d.bench;
        let script = bench.script(&bench.tenant, "Fixture", "Write-Output fixture").await;
        let mut rules = Vec::new();
        for (name, kind, enabled) in [
            ("one", "service_state", true),
            ("two", "service_state", true),
            ("off", "service_state", false),
            ("other", "disk_space", true),
        ] {
            let body = sjson!({"name":name,"library":"tenant","script_version_id":script.version.id.as_str(),
                "parameters":{},"trigger":{"kind":"alert","alert_kind":kind},"target":{"level":"tenant"},
                "cooldown_s":3600,"cutoff_runs":5,"late_limit_s":86400,"job_life_s":86400,"enabled":enabled});
            let reply = bench.admin("POST", &format!("/api/v1/tenants/{}/rules", bench.tenant), &body, 201).await;
            let rule: RuleInfo = ownrmm_proto::json::decode(&reply.body, reply.body.len()).expect("rule");
            rules.push(rule.summary.id);
        }
        let both = |state| {
            Observed::ok(vec![
                svc("EventLog", state, ServiceStartType::Auto),
                svc("BFE", state, ServiceStartType::Auto),
            ])
        };
        let stopped = d.ordinary(1, both(ServiceState::Stopped), InventoryTimeSource::ServerEstimate).await;
        let before = d.watch("EventLog").await;
        let cycle = d.advance(1);
        let (entered, release) = pause_watch(&d, "EventLog");
        outstanding(&mut d, &stopped, cycle).await;
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("second watch");
        // MT-152 records only at commit, after the monitor and its incident and events.
        let world = &d.bench.world;
        *world.state().0.monitor_commit_hook.lock().expect("hook") = None;
        world.database.refuse_writes("rule_occurrences", Some("23514")).await;
        release.notify_one();
        d.ws.expect_close(1001).await;
        world.database.refuse_writes("rule_occurrences", None).await;
        let done = d.watch("BFE").await.expect("first watch");
        assert_eq!(done.phase, MonitorPhase::Open);
        assert_eq!(d.watch("EventLog").await, before);
        assert_eq!(fetch_alerts(world, &d.bench.admin_s, &d.bench.tenant, "kind=service_state").await.alerts.len(), 1);
        rule_counts(&d, &rules, 1).await;

        d = d.restart().await;
        d.mark(&stopped, cycle, d.advance(1)).await;
        assert_eq!(d.watch("BFE").await, Some(done));
        assert_eq!(d.watch("EventLog").await.expect("retry").phase, MonitorPhase::Open);
        d.mark(&stopped, cycle, d.advance(1)).await;
        rule_counts(&d, &rules, 2).await;
        let running = d.ordinary(2, both(ServiceState::Running), InventoryTimeSource::ServerEstimate).await;
        d.next(&running).await;
        rule_counts(&d, &rules, 2).await;
        let stopped = d.ordinary(3, both(ServiceState::Stopped), InventoryTimeSource::ServerEstimate).await;
        let guarded = [
            "tenants",
            "sites",
            "devices",
            "device_inventory_current",
            "device_inventory_history",
            "device_installed_software",
            "audit_events",
            "alert_deliveries",
            "rules",
            "jobs",
        ];
        for table in guarded {
            d.bench.world.database.refuse_writes(table, Some("23514")).await;
        }
        let reopened = d.next(&stopped).await;
        d.mark(&stopped, reopened, reopened).await;
        for table in guarded {
            d.bench.world.database.refuse_writes(table, None).await;
        }
        rule_counts(&d, &rules, 4).await;
        for name in ["BFE", "EventLog"] {
            let id = alert_incident_id(&d.bench.tenant, &service_dedup_key(&d.device, name), 1);
            let detail = fetch_alert_detail(&d.bench.world, &d.bench.admin_s, &d.bench.tenant, &id).await;
            assert_eq!((detail.alert.reopen_count, detail.events.len()), (1, 3));
            assert_eq!(detail.events[0].event_kind, AlertEventKind::Reopened);
            assert_eq!(detail.alert.last_event_id, Some(alert_event_id(&d.bench.tenant, &id, 3)));
        }
        d.stop().await;
    });
}

#[test]
fn mt_131_daily_services_acknowledgement_and_reopen_wait() {
    ownrmm_db::testing::run(async {
        let Some(mut d) = Daily::new(daily_bounds()).await else { return };
        let stopped = d.changed(1, ServiceState::Stopped).await;
        d.next(&stopped).await;
        let alert = d.watch("EventLog").await.expect("watch").alert_id.expect("incident");
        let running = d.changed(2, ServiceState::Running).await;
        let world = &d.bench.world;
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        let (seen, go) = (entered.clone(), release.clone());
        *world.state().0.commit_hook.lock().expect("hook") = Some(Arc::new(move || {
            let (seen, go) = (seen.clone(), go.clone());
            Box::pin(async move {
                seen.notify_one();
                tokio::time::timeout(PATIENCE, go.notified()).await.expect("operator released");
            })
        }));
        let addr = world.server.running.operator;
        let request = World::build(
            "POST",
            &format!("/api/v1/tenants/{}/alerts/{alert}/acknowledge", d.bench.tenant),
            Some(&d.bench.admin_s),
            Some(r#"{"note":"Observed"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack = tokio::spawn(async move { super::client::send(addr, &request).await });
        tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ack holds alert");
        *world.state().0.commit_hook.lock().expect("hook") = None;
        let at = d.advance(1);
        outstanding(&mut d, &running, at).await;
        until_waiting_at(&d.bench.world.db, "FROM app.alerts").await;
        release.notify_one();
        assert_eq!(tokio::time::timeout(PATIENCE, ack).await.expect("ack deadline").expect("ack task").status, 200);
        assert_eq!(answered(&mut d).await.status, InventoryAckStatus::Unchanged);
        let detail = fetch_alert_detail(&d.bench.world, &d.bench.admin_s, &d.bench.tenant, &alert).await;
        assert_eq!(detail.alert.state, AlertState::Resolved);
        assert_eq!(detail.alert.last_event_seq, 3);
        assert_eq!(detail.events[1].event_kind, AlertEventKind::Acknowledged);
        assert_eq!(detail.events[0].event_kind, AlertEventKind::Recovered);
        assert_eq!(detail.acknowledged_note.as_deref(), Some("Observed"));

        let stopped = d.changed(3, ServiceState::Stopped).await;
        let hold = d
            .bench
            .world
            .database
            .hold_rows("SELECT id FROM app.alerts WHERE kind='service_state' FOR NO KEY UPDATE")
            .await;
        let boundary = d.advance(1_799_999);
        outstanding(&mut d, &stopped, boundary).await;
        until_waiting_at(&d.bench.world.db, "FROM app.alerts").await;
        d.advance(1);
        hold.give_back().await;
        assert_eq!(answered(&mut d).await.status, InventoryAckStatus::Unchanged);
        let watch = d.watch("EventLog").await.expect("watch");
        assert_eq!(watch.alert_id, Some(alert_incident_id(&d.bench.tenant, &watch.dedup_key, 2)));
        assert_eq!(watch.alert_last_event_seq, 1);
        d.stop().await;
    });
}

#[test]
fn al_11_mt_131_daily_services_two_writers_race_the_first_insert() {
    ownrmm_db::testing::run(async {
        for daily_first in [false, true] {
            let Some(mut d) = Daily::new(daily_bounds()).await else { return };
            // A previous wall-clock section is present but supplies no watch evidence.
            let services = Observed::ok(vec![svc("EventLog", ServiceState::Stopped, ServiceStartType::Auto)]);
            let mut first = d.ordinary(1, services.clone(), InventoryTimeSource::DeviceWallClock).await;
            assert!(d.watch("EventLog").await.is_none());
            first.time_source = InventoryTimeSource::ServerEstimate;
            let at = d.advance(1);
            let (_, second) = build_completed_services_section(services, 2, at, InventoryTimeSource::ServerEstimate);
            let ordinary_key = format!("inventory:services:2:{}", second.section_sha256);
            let (entered, release) = pause_watch(&d, "EventLog");
            let state = d.bench.world.state().clone();
            let tenant = d.bench.tenant.clone();
            let device = d.device.clone();
            let start = move || {
                tokio::spawn(async move {
                    evaluate_services_inventory(&state, &tenant, &device, &second, at).await.expect("ordinary reading")
                })
            };
            let ordinary;
            if daily_first {
                outstanding(&mut d, &first, at).await;
                tokio::time::timeout(PATIENCE, entered.notified()).await.expect("daily insert");
                ordinary = start();
            } else {
                ordinary = start();
                tokio::time::timeout(PATIENCE, entered.notified()).await.expect("ordinary insert");
                outstanding(&mut d, &first, at).await;
            }
            until_waiting_at(&d.bench.world.db, "INSERT INTO app.monitor_states").await;
            *d.bench.world.state().0.monitor_commit_hook.lock().expect("hook") = None;
            release.notify_one();
            assert_eq!(answered(&mut d).await.status, InventoryAckStatus::Unchanged);
            let summary = tokio::time::timeout(PATIENCE, ordinary).await.expect("ordinary deadline").expect("task");
            assert_eq!(summary.applied, 1);
            let monitor = d.watch("EventLog").await.expect("one monitor");
            assert_eq!(monitor.last_observation_key, Some(ordinary_key));
            assert_eq!(monitor.phase, if daily_first { MonitorPhase::Open } else { MonitorPhase::Debouncing });
            // Generation 2 committed its watch, but its inventory commit has not run yet.
            d.next(&first).await;
            assert_eq!(d.watch("EventLog").await, Some(monitor));
            d.stop().await;
        }
    });
}

#[test]
fn pr_165_mt_131_daily_services_advancing_pair_and_waits() {
    use crate::entropy::new_id;
    use ownrmm_db::{CommitInventoryInput, CommitInventoryOutcome};
    ownrmm_db::testing::run(async {
        let Some(mut d) = Daily::new(daily_bounds()).await else { return };
        let stopped = d.changed(1, ServiceState::Stopped).await;
        let before = d.watch("EventLog").await;
        let at = d.advance(1);
        let (chunks, second) = build_completed_services_section(
            Observed::ok(vec![svc("EventLog", ServiceState::Running, ServiceStartType::Auto)]),
            2,
            at,
            InventoryTimeSource::ServerEstimate,
        );
        let db = &d.bench.world.db;
        let scope = TenantScope::for_device(db, &d.device).await.expect("scope").expect("device");
        let mut writer = scope.begin(db).await.expect("tx");
        assert_eq!(writer.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
        let outcome = writer
            .commit_inventory_section(&CommitInventoryInput {
                current_row_id: new_id().expect("id"),
                history_row_id: new_id().expect("id"),
                device_id: d.device.clone(),
                completed: &second,
                software_row_ids: &[],
                received_at_ms: at,
                history_limit: 100,
            })
            .await
            .expect("newer pair");
        assert_eq!(outcome, CommitInventoryOutcome::Accepted);
        outstanding(&mut d, &stopped, at).await;
        until_waiting_at(&d.bench.world.db, "FROM app.device_inventory_current").await;
        writer.commit().await.expect("new pair");
        let ack = answered(&mut d).await;
        assert_eq!(
            (ack.status, ack.accepted_generation, ack.accepted_sha256),
            (InventoryAckStatus::Stale, Some(2), Some(second.section_sha256))
        );
        assert_eq!(d.watch("EventLog").await, before);

        let hold = d.bench.world.database.hold_rows("SELECT id FROM app.sites FOR NO KEY UPDATE").await;
        let fresh = d.advance(1);
        outstanding(&mut d, &chunks[0], fresh).await;
        until_waiting_at(&d.bench.world.db, "FROM app.sites").await;
        d.advance(INVENTORY_STALE_AFTER_MS);
        hold.give_back().await;
        assert_eq!(answered(&mut d).await.status, InventoryAckStatus::Unchanged);
        assert_eq!(d.watch("EventLog").await, before);
        d.stop().await;
    });
}

#[test]
fn mt_131_daily_services_displaced_or_revoked_during_site_wait() {
    ownrmm_db::testing::run(async {
        for displaced in [false, true] {
            let Some(mut d) = Daily::new(daily_bounds()).await else { return };
            let stopped = d.changed(1, ServiceState::Stopped).await;
            let at = d.advance(1);
            let db = &d.bench.world.db;
            let scope = TenantScope::for_device(db, &d.device).await.expect("scope").expect("device");
            let mut hold = scope.begin(db).await.expect("tx");
            assert_eq!(hold.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
            if displaced {
                hold.lock_daily_services(&d.device).await.expect("hold").expect("active");
            } else {
                hold.revoke_device(&d.device, at).await.expect("revocation");
            }
            outstanding(&mut d, &stopped, at).await;
            until_waiting_at(&d.bench.world.db, "FROM app.sites").await;
            if displaced {
                let (mut new_ws, mut seq) =
                    tokio::time::timeout(PATIENCE, connect_services(&d.bench.world, &d.device, &d.key, BOTH))
                        .await
                        .expect("replacement");
                let _ = hold.rollback().await;
                d.ws.expect_close(1001).await;
                assert_eq!(d.watch("EventLog").await.expect("first").consecutive_fail, 1);
                let mut next = stopped.clone();
                next.collected_at_ms = d.advance(1);
                assert_eq!(send_daily(&mut new_ws, &mut seq, &next, at).await.status, InventoryAckStatus::Unchanged);
                assert_eq!(d.watch("EventLog").await.expect("second").phase, MonitorPhase::Open);
            } else {
                hold.commit().await.expect("revoked");
                d.ws.expect_close(4403).await;
                let reset = d.watch("EventLog").await.expect("revocation resets the existing watch");
                assert_eq!(
                    (reset.phase, reset.consecutive_fail, reset.alert_id, reset.stale_due_at_ms),
                    (MonitorPhase::Healthy, 0, None, None)
                );
                assert_eq!(reset.last_observed_at_ms, Some(stopped.collected_at_ms));
            }
            d.stop().await;
        }
    });
}
