//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 7: `AL-11` `service_state` monitor
//! wired into `inventory.chunk` (`services` section) ingestion (`docs/spec/alerting.md`, `AL-1` to `AL-9`,
//! `AL-11`, `AL-19`, `AL-20`; `docs/spec/inventory.md`, `IN-1`, `IN-9`, `IN-10`, `IN-13`;
//! `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`; `Q-50`, `Q-109`).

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
    AssemblyOutcome, CompletedSection, INVENTORY_FEATURE, InventoryAck, InventoryAckStatus, InventorySectionData,
    InventoryTimeSource, ObservationStatus, Observed, SectionAssembler, ServiceInfo, ServiceStartType, ServiceState,
    ServicesInventory, split_section,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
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
