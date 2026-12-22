//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 9: `AL-15` `pending_reboot`
//! monitor wired into `AgentFrame::Heartbeat` (`heartbeat.pending_reboot` canonical single source with
//! optional `inventory.os.pending_reboot.reasons` display metadata) (`docs/spec/alerting.md`, `AL-1` to
//! `AL-9`, `AL-15`, `AL-19`, `AL-20`; `docs/spec/protocol.md`, `PR-59` to `PR-63`, `PR-149`;
//! `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`; `Q-50`, `Q-108`).

use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use std::time::{Duration, Instant};

use ownrmm_db::testing::waiting_for_a_lock;
use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_policy::monitor::{PENDING_REBOOT_STALE_AFTER_MS, PENDING_REBOOT_THRESHOLD_MS_DEFAULT};
use ownrmm_proto::alert::{
    AlertActorKind, AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo};
use ownrmm_proto::channel::{AgentFrame, Disk, Heartbeat, SUBPROTOCOL_V1, ServerFrame, Timezone};
use ownrmm_proto::encoding::{Arch, Id, OsFamily};
use ownrmm_proto::inventory::{
    INVENTORY_FEATURE, InventoryAckStatus, InventorySectionData, InventoryTimeSource, Observed, OsDetail, OsInventory,
    PendingReboot, PendingRebootReason, split_section,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;
use tokio::sync::Notify;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::World;
use super::*;
use crate::serve::start_candidate;

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn pending_reboot_dedup_key(device_id: &Id) -> String {
    format!("pending_reboot:{device_id}")
}

fn make_heartbeat(time_ms: u64, pending_reboot: bool, disks: Vec<Disk>) -> Heartbeat {
    Heartbeat {
        time_ms,
        uptime_s: 3_600,
        cpu_permille: 120,
        mem_total_kib: 16 * 1024 * 1024,
        mem_used_kib: 4 * 1024 * 1024,
        disks,
        policy_sha256: None,
        pending_reboot,
        jobs_running: 0,
    }
}

pub(super) async fn send_heartbeat_and_wait(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    features: &[&str],
    at_ms: u64,
    pending_reboot: bool,
    disks: Vec<Disk>,
) {
    world.wall().set_ms(at_ms);
    let processed_before = world.state().0.heartbeat_monitors.stats().processed;
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.90", SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, at_ms).await;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("pending_reboot heartbeat hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    ws.send_agent_frame(2, None, AgentFrame::Heartbeat(make_heartbeat(at_ms, pending_reboot, disks))).await;
    let ack = ws.recv_server_frame().await;
    assert!(matches!(ack.frame, ServerFrame::HeartbeatAck(a) if a.server_time_ms == at_ms));
    drop(ws);
    until("pending_reboot heartbeat client disconnected cleanly", || {
        world.state().0.channels.connection_info(device_id).is_none()
    })
    .await;
    until("pending_reboot heartbeat processed", || {
        world.state().0.heartbeat_monitors.stats().processed > processed_before
    })
    .await;
}

async fn send_os_inventory(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    at_ms: u64,
    generation: u64,
    pending_reboot: Observed<PendingReboot>,
) {
    world.wall().set_ms(at_ms);
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.91", SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(device_id, key, at_ms).await;
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[INVENTORY_FEATURE])))).await;
    until("os inventory hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    let mut data = InventorySectionData::Os(Box::new(OsInventory {
        hostname: "reboot-lab-01".to_owned(),
        os: OsDetail {
            family: OsFamily::Windows,
            name: "Windows 11".to_owned(),
            version: "10.0".to_owned(),
            display_version: Some("24H2".to_owned()),
            build: "26100".to_owned(),
            ubr: Some(1),
            edition: "Pro".to_owned(),
            arch: Arch::X86_64,
        },
        activation: Observed::not_applicable(None),
        join: Observed::not_applicable(None),
        boot_time_ms: Observed::ok(at_ms.saturating_sub(3_600_000)),
        pending_reboot,
        timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::new(),
    }));
    data.canonicalize();
    let chunks =
        split_section(&data, generation, at_ms, InventoryTimeSource::ServerEstimate, 32_768).expect("split os section");
    for (seq, chunk) in (2u64..).zip(chunks) {
        ws.send_agent_frame(seq, None, AgentFrame::InventoryChunk(chunk)).await;
        loop {
            let framed = ws.recv_server_frame().await;
            match framed.frame {
                ServerFrame::InventoryAck(ack) => {
                    assert_eq!(framed.re, Some(seq));
                    assert!(matches!(
                        ack.status,
                        InventoryAckStatus::Accepted
                            | InventoryAckStatus::Unchanged
                            | InventoryAckStatus::ChunkReceived
                    ));
                    break;
                }
                ServerFrame::PolicySet(_) => {}
                other => panic!("expected InventoryAck, got {other:?}"),
            }
        }
    }
    drop(ws);
    until("os inventory client disconnected", || world.state().0.channels.connection_info(device_id).is_none()).await;
}

async fn create_site(world: &World, sa_cookie: &str, tenant: &Id, name: &str) -> SiteInfo {
    let r = world
        .call(
            "POST",
            &format!("/api/v1/tenants/{tenant}/sites"),
            Some(sa_cookie),
            Some(&sjson!({"name": name}).to_string()),
        )
        .await;
    assert_eq!(r.status, 201, "create site {name}: {}", r.text());
    serde_json::from_slice(&r.body).expect("SiteInfo")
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

/// P2.6c Session 9 (`AL-4`, `AL-6`, `AL-15`, `PR-60`, `PR-149`):
/// Real agent WebSocket + operator HTTP API proof of the `pending_reboot` monitor at pinned production
/// `AL-15` defaults (`pending_reboot_threshold_ms = 259_200_000 ms` = 72 h, `recovery_samples = 2`,
/// `recovery_ms = 60_000 ms`, `stale_after_ms = 86_400_000 ms` = 24 h):
/// - Healthy `pending_reboot = false` heartbeats (with empty `disks: []`) allocate zero idle `monitor_states` rows.
/// - `inventory.os.pending_reboot` alone NEVER opens an alert or creates a `monitor_states` row (`AL-15` canonical
///   single source is `heartbeat.pending_reboot`; `inventory.os.pending_reboot.reasons` is optional display metadata).
/// - Brief `pending_reboot = true` cleared before 72 h resets cleanly to `healthy`; `< 24 h` gap (`86_399_999 ms`)
///   preserves accumulated timer while exact `24 h` gap (`86_400_000 ms`) resets debounce cleanly.
/// - Exact 72 h threshold ±1 ms: `259_199_999 ms` stays `debouncing`, `259_200_000 ms` opens `Warning` incident
///   carrying `inventory.os` `reasons`, `259_200_001 ms` stays open and refreshes `reasons` without duplicate events.
/// - Exact recovery debounce ±1 ms (`59_999 ms` stays open, `60_000 ms` resolves with `recovered`), new epoch after
///   `reopen_window_ms`, and real server restart + exact/older heartbeat replay with stable `alert_id` / `event_id`.
#[test]
fn al_15_p2_6c_pending_reboot_exact_72h_threshold_debounce_reset_reasons_recovery_and_restart_replay() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else {
            return;
        };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("pr-sa", true).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Pending Reboot Clinic").await;
        let (device, key) = enroll_device(world, &sa_s, &tenant, "Main Office", 0x91).await;
        let dedup_key = pending_reboot_dedup_key(&device);
        let expected_e1 = alert_incident_id(&tenant, &dedup_key, 1);
        let expected_e2 = alert_incident_id(&tenant, &dedup_key, 2);
        // Empty features (`PR-149`) and empty `disks: []` prove `pending_reboot` evaluates cleanly on core heartbeats.
        let core_features: &[&str] = &[];

        let mut ts = world.now_ms();

        // 1. Healthy baseline (`pending_reboot = false`, `disks = []`): 0 alerts and 0 idle `monitor_states` rows.
        for _ in 0..3 {
            send_heartbeat_and_wait(world, &device, &key, core_features, ts, false, Vec::new()).await;
            ts += 60_000;
        }
        {
            let list = fetch_alerts(world, &sa_s, &tenant, "kind=pending_reboot").await;
            assert!(list.alerts.is_empty(), "healthy pending_reboot=false must open 0 alerts");
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert!(
                tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").is_none(),
                "untouched healthy device must not allocate an idle pending_reboot monitor_states row"
            );
            let _ = tx.rollback().await;
        }

        // 2. `inventory.os` with `pending_reboot.required = true` ALONE never opens an alert or allocates
        //    `monitor_states` (`AL-15`: canonical source is `heartbeat.pending_reboot`, never a second stream).
        send_os_inventory(
            world,
            &device,
            &key,
            ts,
            1,
            Observed::ok(PendingReboot { required: true, reasons: vec![PendingRebootReason::WindowsUpdate] }),
        )
        .await;
        {
            let list = fetch_alerts(world, &sa_s, &tenant, "kind=pending_reboot").await;
            assert!(list.alerts.is_empty(), "inventory.os alone must never open a pending_reboot alert");
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            assert!(
                tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").is_none(),
                "inventory.os alone must never feed monitor_states"
            );
            let _ = tx.rollback().await;
        }

        // 3. Pending reboot cleared before 72h resets `Debouncing -> Healthy` with zero alert.
        let t0 = ts + 60_000;
        send_heartbeat_and_wait(world, &device, &key, core_features, t0, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &device, &key, core_features, t0 + 43_200_000, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &device, &key, core_features, t0 + 86_400_000, false, Vec::new()).await;
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let rec = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("row exists");
            assert_eq!(rec.phase, MonitorPhase::Healthy);
            assert_eq!(rec.consecutive_fail, 0);
            assert_eq!(rec.first_fail_at_ms, None);
            assert_eq!(rec.stale_due_at_ms, None);
            let _ = tx.rollback().await;
        }

        // 4. Overnight laptop sleep (< 24 h: `86_399_999 ms`) preserves `first_fail_at`, whereas an exact
        //    24 h offline gap (`86_400_000 ms`) resets `Debouncing` and restarts the 72 h timer (`AL-15`, `AL-6.1`).
        let t1 = t0 + 86_400_000 + 60_000;
        send_heartbeat_and_wait(world, &device, &key, core_features, t1, true, Vec::new()).await;
        let t1_sleep = t1 + PENDING_REBOOT_STALE_AFTER_MS - 1;
        send_heartbeat_and_wait(world, &device, &key, core_features, t1_sleep, true, Vec::new()).await;
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let rec = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("row exists");
            assert_eq!(rec.phase, MonitorPhase::Debouncing);
            assert_eq!(rec.first_fail_at_ms, Some(t1), "23h59m59.999s gap must preserve accumulated first_fail_at");
            let _ = tx.rollback().await;
        }
        let t2 = t1_sleep + PENDING_REBOOT_STALE_AFTER_MS;
        send_heartbeat_and_wait(world, &device, &key, core_features, t2, true, Vec::new()).await;
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let rec = tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").expect("row exists");
            assert_eq!(rec.phase, MonitorPhase::Debouncing);
            assert_eq!(rec.first_fail_at_ms, Some(t2), "exact 24h stale gap must reset and restart first_fail_at");
            let _ = tx.rollback().await;
        }

        // 5. Exact 72-hour threshold ±1 ms (`259_199_999` debounces, `259_200_000` opens Warning, `259_200_001` stays open).
        for hours in [18u64, 36, 54, 71] {
            send_heartbeat_and_wait(world, &device, &key, core_features, t2 + hours * 3_600_000, true, Vec::new())
                .await;
        }
        // Take one fresh session at `t2 + 71h30m` (valid across `72h - 1 ms`, `72h`, `72h + 1 ms`, and recovery
        // without ever moving the wall clock backwards across TOTP steps).
        world.wall().set_ms(t2 + 71 * 3_600_000 + 1_800_000);
        let sa_open = world.session(&admin).await;

        // `72h - 1 ms`: STILL debouncing!
        send_heartbeat_and_wait(
            world,
            &device,
            &key,
            core_features,
            t2 + PENDING_REBOOT_THRESHOLD_MS_DEFAULT - 1,
            true,
            Vec::new(),
        )
        .await;
        {
            let list = fetch_alerts(world, &sa_open, &tenant, "kind=pending_reboot").await;
            assert!(list.alerts.is_empty(), "72h - 1 ms (259_199_999 ms) must stay debouncing");
        }

        // Exact `72h` (`259_200_000 ms`): OPENS `Warning` incident epoch 1 carrying `inventory.os` `reasons`!
        let t_open = t2 + PENDING_REBOOT_THRESHOLD_MS_DEFAULT;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_open, true, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_open, &tenant, &expected_e1).await;
            assert_eq!(det.alert.id, expected_e1);
            assert_eq!(det.alert.kind, "pending_reboot");
            assert_eq!(det.alert.severity, AlertSeverity::Warning);
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.effective_status, AlertEffectiveStatus::Open);
            assert_eq!(det.alert.title, "Device has a sustained pending reboot");
            assert_eq!(det.alert.occurrences, 1);
            assert_eq!(det.alert.last_event_seq, 1);
            assert_eq!(det.alert.last_event_id, Some(alert_event_id(&tenant, &expected_e1, 1)));
            assert_eq!(det.events.len(), 1);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Opened);
            assert_eq!(det.events[0].actor_kind, AlertActorKind::Device);
            assert_eq!(det.events[0].actor_id, Some(device.clone()));
            assert!(det.events[0].notify_eligible);
            assert_eq!(det.detail.get("pending_reboot").and_then(serde_json::Value::as_bool), Some(true));
            assert_eq!(det.detail.get("reasons"), Some(&sjson!(["windows_update"])));
        }

        // `72h + 1 ms`: remains `Open`, increments `occurrences`, zero duplicate `opened` events.
        send_heartbeat_and_wait(world, &device, &key, core_features, t_open + 1, true, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_open, &tenant, &expected_e1).await;
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.occurrences, 2);
            assert_eq!(det.events.len(), 1);
        }

        // Updated `inventory.os` reasons refresh `detail.reasons` on the next failing heartbeat without new events.
        send_os_inventory(
            world,
            &device,
            &key,
            t_open + 30_000,
            2,
            Observed::ok(PendingReboot {
                required: true,
                reasons: vec![
                    PendingRebootReason::Cbs,
                    PendingRebootReason::FileRename,
                    PendingRebootReason::WindowsUpdate,
                ],
            }),
        )
        .await;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_open + 60_000, true, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_open, &tenant, &expected_e1).await;
            assert_eq!(det.alert.occurrences, 3);
            assert_eq!(det.events.len(), 1);
            assert_eq!(det.detail.get("reasons"), Some(&sjson!(["cbs", "file_rename", "windows_update"])));
        }

        // 6. Exact recovery debounce (`recovery_samples = 2`, `recovery_ms = 60_000`):
        let t_rec_start = t_open + 120_000;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_rec_start, false, Vec::new()).await;
        // Sample 2 at `recovery_ms - 1` (`59_999 ms`): still recovering (`Open`)!
        send_heartbeat_and_wait(world, &device, &key, core_features, t_rec_start + 59_999, false, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_open, &tenant, &expected_e1).await;
            assert_eq!(det.alert.state, AlertState::Open, "59_999 ms (< 60_000 ms) must stay recovering");
        }
        // Sample 3 at exact `recovery_ms` (`60_000 ms`): resolves!
        let t_resolved = t_rec_start + 60_000;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_resolved, false, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_open, &tenant, &expected_e1).await;
            assert_eq!(det.alert.state, AlertState::Resolved);
            assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(det.alert.last_event_seq, 2);
            assert_eq!(det.events[0].seq, 2);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
            assert_eq!(det.events[0].id, alert_event_id(&tenant, &expected_e1, 2));
            assert!(det.events[0].notify_eligible);
        }

        // 7. New sustained 72 h pending reboot opens epoch 2 (`expected_e2`), then REAL SERVER RESTART +
        //    exact and out-of-order heartbeat replay preserve bit-for-bit stable `alert_id` and `event_id` (`AL-4`).
        let t_e2_start = t_resolved + 60_000;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_e2_start, true, Vec::new()).await;
        for hours in [18u64, 36, 54, 71] {
            send_heartbeat_and_wait(
                world,
                &device,
                &key,
                core_features,
                t_e2_start + hours * 3_600_000,
                true,
                Vec::new(),
            )
            .await;
        }
        let t_e2_open = t_e2_start + PENDING_REBOOT_THRESHOLD_MS_DEFAULT;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_e2_open, true, Vec::new()).await;
        let e2_ev1 = alert_event_id(&tenant, &expected_e2, 1);

        let owned = owned.restart_with_builtins(roomy_bounds(), DefenderBuiltins::v1()).await;
        let world = &owned;
        world.wall().stop();
        world.wall().set_ms(t_e2_open);
        let sa_after = world.session(&admin).await;

        let ignored_before = world.state().0.heartbeat_monitors.stats().ignored;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_e2_open, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &device, &key, core_features, t_e2_open - 1_000, true, Vec::new()).await;
        assert!(
            world.state().0.heartbeat_monitors.stats().ignored >= ignored_before + 2,
            "replayed and out-of-order pending_reboot heartbeats after restart must be ignored idempotently"
        );

        world.wall().set_ms(t_e2_open + 30_000);
        let det_e2 = fetch_alert_detail(world, &sa_after, &tenant, &expected_e2).await;
        assert_eq!(det_e2.alert.id, expected_e2);
        assert_eq!(det_e2.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_e2.alert.occurrences, 1, "replayed heartbeats must not bump occurrences");
        assert_eq!(det_e2.alert.last_event_seq, 1);
        assert_eq!(det_e2.alert.last_event_id, Some(e2_ev1.clone()));
        assert_eq!(det_e2.events.len(), 1);
        assert_eq!(det_e2.events[0].id, e2_ev1);

        owned.stop().await;
    });
}

/// P2.6c Session 9 (`AL-2`, `AL-4`, `AL-6`, `AL-7`, `AL-8`, `AL-9`, `AL-10`, `AL-15`, `MT-7`, `MT-95`,
/// `MT-131`, `MT-132`, `TM-56`, `Q-50`):
/// - Reopen in place (`reopen_window_ms = 3_600_000` ±1 ms), flap suppression (`4` transitions in
///   `flap_window_ms = 7_200_000`), operator acknowledgement preserving flap suppression (plus `auditor` `403` /
///   foreign tenant `404`), polarity flip resetting `flap_stable_since`, exact `flap_clear_ms = 3_600_000` ±1 ms
///   clearing and resolving while preserving acknowledgement.
/// - Concurrent `POST .../acknowledge` vs `pending_reboot` recovery serialized via `Place::Alert` (`AL-9`, `MT-131`).
/// - No-`inventory.os` fallback (`detail == {"pending_reboot": true}` without `"reasons"`), coexisting
///   `disk_space` + `pending_reboot` independence on the same heartbeat, live site move refreshing `site_id`.
/// - Live `StaleMonitorSweeper` (`AL-8`, `Q-50`): silent open `pending_reboot` past `24 h` (`86_400_000 ms`)
///   marked `observation_stale = true` without false resolution and cleared on fresh heartbeat; silent debouncing
///   device reset to `healthy` with 0 alerts.
/// - Archived-tenant & revoked-device exclusion, `AL-2` log hygiene, and `ServerMode::Candidate` isolation.
#[test]
fn al_4_al_6_al_7_al_8_al_9_al_15_p2_6c_pending_reboot_reopen_flap_stale_ack_race_site_move_and_exclusions() {
    ownrmm_db::testing::run(async {
        // Lower `pending_reboot_threshold_ms` to 2 min so `reopen_window_ms` (60 m) and `flap_window_ms` (120 m)
        // are exercised end-to-end over real WebSockets while keeping every other `AL-15` default intact.
        let bounds = Bounds { pending_reboot_threshold_ms: 120_000, ..roomy_bounds() };
        let Some(owned) = World::start(bounds).await else {
            return;
        };
        let world = &owned;
        world.wall().stop();

        // Anchor initial timestamps > 36 h before real PG `now()` so stale-expiry devices' `stale_due_at`
        // (`obs + 24 h`) falls strictly `<= PG now()` once we step forward without sleeping (`AL-8`).
        let real_now = world.now_ms();
        let t_init = real_now.saturating_sub(150_000_000);
        world.wall().set_ms(t_init);

        let admin = world.operator("pr2-sa", true).await;
        let tech_a = world.operator("pr2-tech", false).await;
        let auditor_a = world.operator("pr2-aud", false).await;
        let outsider_b = world.operator("pr2-out", false).await;

        let sa_s = world.session(&admin).await;
        let tenant_a = world.tenant(&sa_s, "Pending Reboot Lifecycle A").await;
        let tenant_b = world.tenant(&sa_s, "Pending Reboot Lifecycle B").await;
        let tenant_arch = world.tenant(&sa_s, "Pending Reboot Archived").await;

        world.give(&tenant_a, &admin, &tech_a, Role::Technician).await;
        world.give(&tenant_a, &admin, &auditor_a, Role::Auditor).await;
        world.give(&tenant_b, &admin, &outsider_b, Role::TenantAdmin).await;

        let (dev_main, key_main) = enroll_device(world, &sa_s, &tenant_a, "Site Main", 0x92).await;
        let (dev_stale_open, key_stale_open) = enroll_device(world, &sa_s, &tenant_a, "Site Stale Open", 0x93).await;
        let (dev_stale_deb, key_stale_deb) = enroll_device(world, &sa_s, &tenant_a, "Site Stale Deb", 0x94).await;
        let (dev_move, key_move) = enroll_device(world, &sa_s, &tenant_a, "Site Move From", 0x95).await;
        let (dev_rev, key_rev) = enroll_device(world, &sa_s, &tenant_a, "Site Revoke", 0x96).await;
        let (dev_arch, key_arch) = enroll_device(world, &sa_s, &tenant_arch, "Arch Site", 0x97).await;
        let site_beta = create_site(world, &sa_s, &tenant_a, "Site Beta").await;

        let dk_main = pending_reboot_dedup_key(&dev_main);
        let main_e1 = alert_incident_id(&tenant_a, &dk_main, 1);
        let main_e2 = alert_incident_id(&tenant_a, &dk_main, 2);
        let stale_open_e1 = alert_incident_id(&tenant_a, &pending_reboot_dedup_key(&dev_stale_open), 1);
        let dk_stale_deb = pending_reboot_dedup_key(&dev_stale_deb);
        let move_e1 = alert_incident_id(&tenant_a, &pending_reboot_dedup_key(&dev_move), 1);

        // 1. Seed `dev_stale_open` (open) and `dev_stale_deb` (debouncing) at `t_init` (> 36 h before PG `now()`).
        let t_seed = world.now_ms();
        send_heartbeat_and_wait(world, &dev_stale_open, &key_stale_open, &[], t_seed, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &dev_stale_open, &key_stale_open, &[], t_seed + 120_000, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &dev_stale_deb, &key_stale_deb, &[], t_seed, true, Vec::new()).await;

        // 2. Open `dev_main` WITHOUT `inventory.os` + WITH a failing disk on the same heartbeat:
        //    proves `detail == {"pending_reboot": true}` (no `"reasons"` key) and complete independence from `disk_space`.
        let low_disk = vec![Disk { mount: "C:\\".to_owned(), total_kib: 100_000, free_kib: 3_000 }];
        let disk_e1 = alert_incident_id(&tenant_a, &format!("disk_space:{dev_main}:{}", alert_dedup_hash("C:\\")), 1);
        let t_open_start = t_seed + 240_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_open_start, true, low_disk.clone()).await;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_open_start + 60_000, true, low_disk.clone()).await;
        let t_open_1 = t_open_start + 120_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_open_1, true, low_disk).await;
        {
            let sa_now = world.session(&admin).await;
            let det = fetch_alert_detail(world, &sa_now, &tenant_a, &main_e1).await;
            assert_eq!(det.alert.kind, "pending_reboot");
            assert_eq!(det.alert.severity, AlertSeverity::Warning);
            assert_eq!(det.detail, sjson!({"pending_reboot": true}));
            assert!(!det.detail.as_object().expect("obj").contains_key("reasons"));
            // Coexisting `disk_space` alert opened independently on the same device!
            let det_disk = fetch_alert_detail(world, &sa_now, &tenant_a, &disk_e1).await;
            assert_eq!(det_disk.alert.kind, "disk_space");
            assert_eq!(det_disk.alert.severity, AlertSeverity::Critical);
        }

        // 3. Recover `dev_main` (Transition #2), then reopen at EXACT `reopen_window_ms` (`3_600_000 ms`, Transition #3)!
        let t_rec1_start = t_open_1 + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_rec1_start, false, Vec::new()).await;
        let t_resolved_1 = t_rec1_start + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_resolved_1, false, Vec::new()).await;

        // Start failing 120_000 ms before `t_resolved_1 + 3_600_000` so reopen lands at exact `3_600_000 ms` boundary!
        let t_reopen_open = t_resolved_1 + 3_600_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_reopen_open - 120_000, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_reopen_open, true, Vec::new()).await;
        {
            let sa_now = world.session(&admin).await;
            let det = fetch_alert_detail(world, &sa_now, &tenant_a, &main_e1).await;
            assert_eq!(det.alert.id, main_e1, "reopen at exact 3_600_000 ms boundary must reopen in place");
            assert_eq!(det.alert.state, AlertState::Open);
            assert_eq!(det.alert.reopen_count, 1);
            assert!(!det.alert.flapping);
            assert_eq!(det.events[0].seq, 3);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Reopened);
            assert_eq!(det.events[0].id, alert_event_id(&tenant_a, &main_e1, 3));
        }

        // 4. Attempt recovery inside `flap_window_ms` (`7_200_000 ms`) -> 4th transition triggers FLAP SUPPRESSION (`AL-7.2`)!
        let t_flap_rec = t_reopen_open + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_flap_rec, false, Vec::new()).await;
        let t_flapping = t_flap_rec + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_flapping, false, Vec::new()).await;
        {
            let sa_now = world.session(&admin).await;
            let det = fetch_alert_detail(world, &sa_now, &tenant_a, &main_e1).await;
            assert_eq!(det.alert.state, AlertState::Open, "4th transition must suppress resolution");
            assert!(det.alert.flapping);
            assert_eq!(det.alert.effective_status, AlertEffectiveStatus::Suppressed);
            assert_eq!(det.events[0].seq, 4);
            assert_eq!(det.events[0].event_kind, AlertEventKind::FlappingSuppressed);
            assert!(det.events[0].notify_eligible);
        }

        // 5. Role-gated operator acknowledgement while flapping (`AL-5`, `AL-9`, `AL-20`):
        {
            let aud_s = world.session(&auditor_a).await;
            let out_s = world.session(&outsider_b).await;
            let tech_s = world.session(&tech_a).await;
            let aud_ack = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/alerts/{main_e1}/acknowledge"),
                    Some(&aud_s),
                    Some("{}"),
                )
                .await;
            assert_eq!(aud_ack.status, 403, "auditor cannot acknowledge");
            let out_ack = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/alerts/{main_e1}/acknowledge"),
                    Some(&out_s),
                    Some("{}"),
                )
                .await;
            assert_eq!(out_ack.status, 404, "foreign tenant gets 404");

            let tech_ack = world
                .call(
                    "POST",
                    &format!("/api/v1/tenants/{tenant_a}/alerts/{main_e1}/acknowledge"),
                    Some(&tech_s),
                    Some(r#"{"note":"Scheduled reboot after clinic hours"}"#),
                )
                .await;
            assert_eq!(tech_ack.status, 200, "technician acknowledges flapping incident: {}", tech_ack.text());
            let ack_body: AcknowledgeAlertResponse = serde_json::from_slice(&tech_ack.body).expect("ack body");
            assert_eq!(ack_body.alert.state, AlertState::Acknowledged);
            assert!(ack_body.alert.flapping, "ack must preserve flap suppression");
            assert_eq!(ack_body.alert.effective_status, AlertEffectiveStatus::Suppressed);
            assert_eq!(ack_body.event.seq, 5);
            assert_eq!(ack_body.event.event_kind, AlertEventKind::Acknowledged);
        }

        // 6. Polarity flip while flapping resets `flap_stable_since`, then steady `pending_reboot = false`
        //    clears flapping at exact `flap_clear_ms` (`3_600_000 ms`) and resolves preserving acknowledgement!
        let t_flip = world.now_ms() + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_flip, true, Vec::new()).await;
        let t_stable = t_flip + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_stable, false, Vec::new()).await;
        // Take one fresh session at `t_stable + 3_000_000` (50 min) so `3_599_999` and `3_600_000` keep wall clock monotonic.
        world.wall().set_ms(t_stable + 3_000_000);
        let sa_flap = world.session(&admin).await;
        // `flap_clear_ms - 1` (`3_599_999 ms`): still flapping!
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_stable + 3_599_999, false, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_flap, &tenant_a, &main_e1).await;
            assert!(det.alert.flapping, "3_599_999 ms (< 3_600_000 ms) must stay flapping");
            assert_eq!(det.alert.state, AlertState::Acknowledged);
        }
        // Exact `flap_clear_ms` (`3_600_000 ms`): clears flapping and resolves preserving ack!
        let t_flap_cleared = t_stable + 3_600_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_flap_cleared, false, Vec::new()).await;
        {
            let det = fetch_alert_detail(world, &sa_flap, &tenant_a, &main_e1).await;
            assert_eq!(det.alert.state, AlertState::Resolved);
            assert!(!det.alert.flapping);
            assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(det.alert.acknowledged_by, Some(tech_a.id.clone()));
            assert_eq!(det.acknowledged_note.as_deref(), Some("Scheduled reboot after clinic hours"));
            assert_eq!(det.events[0].seq, 7);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
            assert!(det.events[0].notify_eligible);
            assert_eq!(det.events[1].seq, 6);
            assert_eq!(det.events[1].event_kind, AlertEventKind::FlapCleared);
            assert!(!det.events[1].notify_eligible);
        }

        // 7. Re-fail so open lands at `reopen_window_ms + 1` (`3_600_001 ms`) -> opens NEW epoch 2 (`main_e2`),
        //    then RACE concurrent `POST .../acknowledge` against recovery using `monitor_commit_hook` (`AL-9`, `MT-131`)!
        let t_e2_open = t_flap_cleared + 3_600_001;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_e2_open - 120_000, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_e2_open, true, Vec::new()).await;
        {
            let sa_now = world.session(&admin).await;
            let det = fetch_alert_detail(world, &sa_now, &tenant_a, &main_e2).await;
            assert_eq!(det.alert.id, main_e2, "reopen_window_ms + 1 must open new incident epoch 2");
            assert_eq!(det.alert.state, AlertState::Open);
        }
        // First recovery sample (enters `Recovering`).
        let t_race_rec1 = t_e2_open + 60_000;
        send_heartbeat_and_wait(world, &dev_main, &key_main, &[], t_race_rec1, false, Vec::new()).await;

        // Arm `monitor_commit_hook` to pause right before `tx.commit()` on the resolving 2nd sample.
        let entered = Arc::new(Notify::new());
        let release = Arc::new(Notify::new());
        {
            let target_key = dk_main.clone();
            let entered_c = Arc::clone(&entered);
            let release_c = Arc::clone(&release);
            let mut slot =
                world.state().0.monitor_commit_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = Some(Arc::new(move |key: &str| {
                let matched = key == target_key;
                let entered_c = Arc::clone(&entered_c);
                let release_c = Arc::clone(&release_c);
                Box::pin(async move {
                    if matched {
                        entered_c.notify_one();
                        release_c.notified().await;
                    }
                })
            }));
        }

        let t_race_rec2 = t_race_rec1 + 60_000;
        let tech_race_s = world.session(&tech_a).await;
        let audits_before_race = world
            .tenant_audit(&tenant_a, &admin)
            .await
            .iter()
            .filter(|e| e.entry.action == "alert.acknowledge")
            .count();
        world.wall().set_ms(t_race_rec2);
        let processed_before_race = world.state().0.heartbeat_monitors.stats().processed;
        {
            let mut ws =
                TestWsClient::connect(world.server.address(Listener::Agent), "198.51.100.92", SUBPROTOCOL_V1).await;
            let _w = ws.authenticate(&dev_main, &key_main, t_race_rec2).await;
            ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
            until("race hello", || {
                world.state().0.channels.connection_info(&dev_main).is_some_and(|i| i.hello_received)
            })
            .await;
            ws.send_agent_frame(2, None, AgentFrame::Heartbeat(make_heartbeat(t_race_rec2, false, Vec::new()))).await;
            assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
            drop(ws);
        }
        // Wait until recovery transaction holds `Place::Alert` right before commit.
        entered.notified().await;

        // Fire concurrent `POST .../acknowledge` (blocks on `Place::Alert`).
        let ack_addr = world.server.address(Listener::Operator);
        let ack_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant_a}/alerts/{main_e2}/acknowledge"),
            Some(&tech_race_s),
            Some(r#"{"note":"Racing ack"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_task = tokio::spawn(async move { client::send(ack_addr, &ack_req).await });
        let lock_deadline = Instant::now() + PATIENCE;
        while waiting_for_a_lock(&world.db).await < 1 {
            assert!(Instant::now() < lock_deadline, "ack never waited on Place::Alert lock");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        // Disarm hook and release recovery commit -> recovery wins, ack sees Resolved -> `409 alert_already_resolved`!
        {
            let mut slot =
                world.state().0.monitor_commit_hook.lock().unwrap_or_else(std::sync::PoisonError::into_inner);
            *slot = None;
        }
        release.notify_one();

        let ack_reply = ack_task.await.expect("ack task finished");
        assert_eq!(ack_reply.status, 409, "ack losing race to recovery must return 409: {}", ack_reply.text());
        assert_eq!(error_code(&ack_reply), "alert_already_resolved");
        until("race recovery drained", || world.state().0.heartbeat_monitors.stats().processed > processed_before_race)
            .await;
        {
            let sa_now = world.session(&admin).await;
            let det = fetch_alert_detail(world, &sa_now, &tenant_a, &main_e2).await;
            assert_eq!(det.alert.state, AlertState::Resolved);
            assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
            assert_eq!(det.alert.last_event_seq, 2);
            assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
            let audits_after_race = world
                .tenant_audit(&tenant_a, &admin)
                .await
                .iter()
                .filter(|e| e.entry.action == "alert.acknowledge")
                .count();
            assert_eq!(audits_after_race, audits_before_race, "refused 409 ack must write 0 audit entries");
        }

        // 8. Live `StaleMonitorSweeper` (`AL-8`, `Q-50`): step wall clock to `real_now` (> 24 h after `t_seed`)
        //    so `dev_stale_open` is marked `observation_stale = true` (NEVER resolved) and `dev_stale_deb` resets!
        world.wall().set_ms(real_now);
        let sweeps_before = world.state().0.stale_monitors.sweeps_completed();
        world.state().0.stale_monitors.request_sweep();
        until("stale sweep processed silent pending_reboot monitors", || {
            world.state().0.stale_monitors.sweeps_completed() > sweeps_before
        })
        .await;

        let sa_real = world.session(&admin).await;
        {
            let det_stale = fetch_alert_detail(world, &sa_real, &tenant_a, &stale_open_e1).await;
            assert_eq!(det_stale.alert.state, AlertState::Open, "stale sweep must NEVER resolve an active alert");
            assert!(det_stale.alert.observation_stale);
            assert_eq!(det_stale.events[0].event_kind, AlertEventKind::StaleMarked);

            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock");
            let deb_rec = tx.lock_monitor_state_by_key(&dk_stale_deb).await.expect("lock deb").expect("deb row");
            assert_eq!(deb_rec.phase, MonitorPhase::Healthy);
            assert_eq!(deb_rec.consecutive_fail, 0);
            assert_eq!(deb_rec.first_fail_at_ms, None);
            assert_eq!(deb_rec.stale_due_at_ms, None);
            let _ = tx.rollback().await;
        }
        // Fresh `pending_reboot = true` heartbeat clears `observation_stale` cleanly (`StaleCleared`)!
        let t_clear_stale = world.now_ms() + 1_000;
        send_heartbeat_and_wait(world, &dev_stale_open, &key_stale_open, &[], t_clear_stale, true, Vec::new()).await;
        {
            let det_cleared = fetch_alert_detail(world, &sa_real, &tenant_a, &stale_open_e1).await;
            assert_eq!(det_cleared.alert.state, AlertState::Open);
            assert!(!det_cleared.alert.observation_stale);
            assert_eq!(det_cleared.events[0].event_kind, AlertEventKind::StaleCleared);
        }

        // 9. Live device site move refreshes `site_id` on newly opened `pending_reboot` alerts (`MT-131.3`):
        let move_r = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/devices/{dev_move}/placement"),
                Some(&sa_real),
                Some(
                    &sjson!({
                        "site_id": site_beta.id.as_str(),
                        "ring": "standard",
                        "tag_ids": [],
                        "base_tenant_revision": null,
                        "base_global_version": null,
                    })
                    .to_string(),
                ),
            )
            .await;
        assert_eq!(move_r.status, 200, "move dev_move to Site Beta: {}", move_r.text());
        let t_mv = world.now_ms() + 1_000;
        send_heartbeat_and_wait(world, &dev_move, &key_move, &[], t_mv, true, Vec::new()).await;
        send_heartbeat_and_wait(world, &dev_move, &key_move, &[], t_mv + 120_000, true, Vec::new()).await;
        {
            let det_mv = fetch_alert_detail(world, &sa_real, &tenant_a, &move_e1).await;
            assert_eq!(det_mv.alert.site_id, Some(site_beta.id.clone()));
        }

        // 10. Archived-tenant & revoked-device exclusion (`MT-7`, `PR-110`, `MT-131`):
        {
            let t_inact = world.now_ms() + 1_000;
            world.wall().set_ms(t_inact);
            let held = world.state().0.heartbeat_monitors.hold_flush_gate_for_test().await;
            let skipped_before = world.state().0.heartbeat_monitors.stats().skipped_inactive;

            for (d, k, ip) in [(&dev_arch, &key_arch, "198.51.100.93"), (&dev_rev, &key_rev, "198.51.100.94")] {
                let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), ip, SUBPROTOCOL_V1).await;
                let _w = ws.authenticate(d, k, t_inact).await;
                ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[])))).await;
                until("inactive device hello", || {
                    world.state().0.channels.connection_info(d).is_some_and(|i| i.hello_received)
                })
                .await;
                ws.send_agent_frame(2, None, AgentFrame::Heartbeat(make_heartbeat(t_inact, true, Vec::new()))).await;
                assert!(matches!(ws.recv_server_frame().await.frame, ServerFrame::HeartbeatAck(_)));
                drop(ws);
                until("inactive device disconnected", || world.state().0.channels.connection_info(d).is_none()).await;
            }

            let sa_step = world.session(&admin).await;
            assert_eq!(
                world
                    .call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step), Some("{}"))
                    .await
                    .status,
                200
            );
            assert_eq!(
                world
                    .call(
                        "POST",
                        &format!("/api/v1/tenants/{tenant_a}/devices/{dev_rev}/revoke"),
                        Some(&sa_step),
                        Some("{}")
                    )
                    .await
                    .status,
                200
            );

            drop(held);
            until("inactive pending_reboot heartbeats drained", || {
                world.state().0.heartbeat_monitors.pending_len() == 0
                    && world.state().0.heartbeat_monitors.stats().skipped_inactive >= skipped_before + 2
            })
            .await;

            assert!(fetch_alerts(world, &sa_step, &tenant_arch, "kind=pending_reboot").await.alerts.is_empty());
            assert!(
                fetch_alerts(world, &sa_step, &tenant_a, &format!("kind=pending_reboot&device_id={dev_rev}"))
                    .await
                    .alerts
                    .is_empty()
            );
        }

        // 11. Candidate mode (`ServerMode::Candidate`, `TM-56`) NEVER evaluates queued `pending_reboot` heartbeats.
        let cand_cfg = config(&world.database.web_url(), 1);
        let (cand_log, _) = Log::captured();
        let cand = start_candidate(&cand_cfg, quick_bounds(), cand_log).await.expect("candidate starts");
        cand.state.0.heartbeat_monitors.enqueue_heartbeat(
            tenant_a.clone(),
            dev_main.clone(),
            world.now_ms(),
            &[],
            true,
            1,
            &cand.state.0.log,
        );
        tokio::time::sleep(Duration::from_millis(60)).await;
        assert_eq!(cand.state.0.heartbeat_monitors.stats().processed, 0, "candidate must not process pending_reboot");
        assert_eq!(cand.state.0.heartbeat_monitors.pending_len(), 1);
        assert!(cand.stop().await);

        // 12. Verify distinct alert IDs across devices and zero endpoint hostnames leaked in server logs (`AL-2`).
        let all_pr = fetch_alerts(world, &sa_real, &tenant_a, "kind=pending_reboot").await;
        let ids: BTreeSet<Id> = all_pr.alerts.iter().map(|a| a.id.clone()).collect();
        assert_eq!(ids, BTreeSet::from([main_e1, main_e2, stale_open_e1, move_e1]));
        let logs = world.server.log.lines();
        assert!(
            !logs.iter().any(|l| l.contains("reboot-lab-01") || l.contains("Scheduled reboot")),
            "server logs must never contain endpoint hostnames or operator notes"
        );

        owned.stop().await;
    });
}
