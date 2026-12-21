//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 8: `AL-13` `unexpected_local_admin`
//! monitor wired into `inventory.chunk` (`accounts` section) ingestion (`docs/spec/alerting.md`, `AL-1` to
//! `AL-9`, `AL-13`, `AL-19`, `AL-20`; `docs/spec/inventory.md`, `IN-1`, `IN-9`, `IN-10`, `IN-13`;
//! `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`; `D-20`, `Q-50`).

use std::time::{Duration, Instant};

use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_policy::monitor::{INVENTORY_STALE_AFTER_MS, UNEXPECTED_ADMIN_DETAIL_MAX};
use ownrmm_proto::alert::{
    AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, alert_event_id,
    alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo};
use ownrmm_proto::channel::{AgentFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, AssemblyOutcome, CompletedSection, INVENTORY_FEATURE, InventoryAck,
    InventoryAckStatus, InventoryChunk, InventorySectionData, InventoryTimeSource, LastSignedInRecord, LocalAdmin,
    ObservationStatus, Observed, PrincipalType, SectionAssembler, split_section,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;
use crate::monitor_worker::{
    StaticAllowedLocalAdminName, StaticLocalAdminAllowlist, evaluate_accounts_inventory, run_stale_monitor_sweep_once,
};

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn admin_entry(name: &str, sid: Option<&str>, principal_type: PrincipalType, source: AccountSource) -> LocalAdmin {
    LocalAdmin { name: name.to_owned(), sid: sid.map(str::to_owned), principal_type, enabled: Some(true), source }
}

fn builtin_administrator() -> LocalAdmin {
    admin_entry("Administrator", Some("S-1-5-21-111-222-333-500"), PrincipalType::LocalUser, AccountSource::LocalSam)
}

fn domain_admins() -> LocalAdmin {
    admin_entry("Domain Admins", Some("S-1-5-21-111-222-333-512"), PrincipalType::Group, AccountSource::ActiveDirectory)
}

fn local_admin_dedup_key(device_id: &Id) -> String {
    format!("unexpected_local_admin:{device_id}")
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

fn build_completed_accounts_section(
    local_administrators: Observed<Vec<LocalAdmin>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (Vec<InventoryChunk>, CompletedSection) {
    let mut data = InventorySectionData::Accounts(Box::new(AccountsInventory {
        local_administrators,
        signed_in_users: Observed::ok(Vec::new()),
        last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
    }));
    data.canonicalize();
    let chunks = split_section(&data, generation, collected_at_ms, time_source, 32_768).expect("split accounts");
    assert!(!chunks.is_empty());
    let mut assembler = SectionAssembler::new();
    let mut completed = None;
    for chunk in &chunks {
        match assembler.accept_chunk(chunk.clone(), None, 1_000, 30_000, true) {
            AssemblyOutcome::Ack(_) => {}
            AssemblyOutcome::Complete(section) => completed = Some(*section),
        }
    }
    (chunks, completed.expect("accounts section completed"))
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

async fn send_accounts_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    local_administrators: Observed<Vec<LocalAdmin>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> (InventoryAck, CompletedSection) {
    let (chunks, completed) =
        build_completed_accounts_section(local_administrators, generation, collected_at_ms, time_source);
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

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let path = format!("/api/v1/tenants/{tenant}/alerts/{alert_id}");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

/// Proves `AL-13` exact SID/allowlist rules, strict domain-RID parsing, exact `0`/`1`/`2`/`70` count & 64-entry
/// cap boundaries, non-`Ok` & `DeviceWallClock` & stale/future skips, zero idle healthy `monitor_states` rows,
/// and exact reopen/flap ±1 boundaries over real agent WebSockets and operator HTTP sockets.
#[test]
fn al_13_p2_6c_unexpected_local_admin_exact_sid_allowlist_thresholds_reopen_and_flap() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else {
            return;
        };
        let admin = world.operator("la-admin", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Local Admin Boundaries Clinic").await;
        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x81).await;
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        world.wall().stop();
        let mut generation = 1u64;
        let dedup_key = local_admin_dedup_key(&dev_id);

        // 1. Untouched healthy reports: canonical `-500`, lowercase canonical `-500`, canonical `-512`, and
        //    empty admin list -> ZERO alerts and ZERO idle `monitor_states` rows allocated.
        let t0 = world.now_ms();
        let healthy_admins = vec![
            builtin_administrator(),
            admin_entry(
                "administrator-renamed",
                Some("s-1-5-21-999-888-777-500"),
                PrincipalType::LocalUser,
                AccountSource::LocalSam,
            ),
            domain_admins(),
            admin_entry(
                "domain-admins-lowercase",
                Some("s-1-5-21-999-888-777-512"),
                PrincipalType::Group,
                AccountSource::ActiveDirectory,
            ),
        ];
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(healthy_admins),
            generation,
            t0,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        world.wall().advance_ms(60_000);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(Vec::new()),
            generation,
            world.now_ms(),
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
            assert!(
                tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").is_none(),
                "untouched healthy accounts section must not allocate an idle monitor_states row"
            );
            let _ = tx.rollback().await;
        }

        // 2. Non-`Ok` observation statuses (`Partial`, `NotApplicable`, `Unavailable`, `AccessDenied`),
        //    `DeviceWallClock`, stale (`now_ms - obs == 190_080_000`), and too-far-future (`obs - now_ms == 300_001`)
        //    carrying an unexpected admin MUST ALL be ignored with 0 alerts and 0 `monitor_states` rows!
        let backdoor = admin_entry(
            "BackdoorAdmin",
            Some("S-1-5-21-111-222-333-1009"),
            PrincipalType::LocalUser,
            AccountSource::LocalSam,
        );
        for non_ok in [
            Observed { status: ObservationStatus::Partial, value: Some(vec![backdoor.clone()]), detail: None },
            Observed { status: ObservationStatus::NotApplicable, value: None, detail: Some("n/a".to_owned()) },
            Observed { status: ObservationStatus::Unavailable, value: None, detail: Some("err".to_owned()) },
            Observed { status: ObservationStatus::AccessDenied, value: None, detail: Some("denied".to_owned()) },
        ] {
            world.wall().advance_ms(10_000);
            let (ack, _) = send_accounts_inventory(
                &mut ws,
                &mut ws_seq,
                non_ok,
                generation,
                world.now_ms(),
                InventoryTimeSource::ServerEstimate,
            )
            .await;
            assert_eq!(ack.status, InventoryAckStatus::Accepted);
            generation += 1;
        }

        world.wall().advance_ms(10_000);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            generation,
            world.now_ms(),
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        // Exact stale threshold (`now_ms - obs == INVENTORY_STALE_AFTER_MS`) -> IgnoredStale.
        let now_stale_check = world.now_ms();
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            generation,
            now_stale_check.saturating_sub(INVENTORY_STALE_AFTER_MS),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert!(matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged));
        generation += 1;

        // Future skew `now_ms + 300_001` (+1 ms over `AL-6.1` limit) -> IgnoredStale.
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            generation,
            now_stale_check.saturating_add(300_001),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert!(matches!(ack.status, InventoryAckStatus::Accepted | InventoryAckStatus::Unchanged));
        generation += 1;

        assert!(fetch_alerts(&world, &sa, &tenant, "").await.alerts.is_empty());
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            assert!(
                tx.lock_monitor_state_by_key(&dedup_key).await.expect("lock ms").is_none(),
                "non-Ok / DeviceWallClock / stale observations must not allocate monitor_states rows"
            );
            let _ = tx.rollback().await;
        }

        // 3. Exact future skew `+300_000 ms` with 1 spoofed `-500` SID (`S-1-5-99-500`) -> ACCEPTED and opens
        //    immediately (`debounce_samples = 1`, `debounce_ms = 0`, `severity = high`)!
        let spoofed_500 =
            admin_entry("FakeBuiltin", Some("S-1-5-99-500"), PrincipalType::LocalUser, AccountSource::LocalSam);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), spoofed_500]),
            generation,
            now_stale_check.saturating_add(300_000),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let list = fetch_alerts(&world, &sa, &tenant, "kind=unexpected_local_admin").await;
        assert_eq!(list.alerts.len(), 1);
        let expected_id_1 = alert_incident_id(&tenant, &dedup_key, 1);
        let alert_1 = &list.alerts[0];
        assert_eq!(alert_1.id, expected_id_1);
        assert_eq!(alert_1.severity, AlertSeverity::High);
        assert_eq!(alert_1.state, AlertState::Open);
        assert_eq!(alert_1.effective_status, AlertEffectiveStatus::Open);
        assert_eq!(alert_1.title, "Unexpected local administrator detected");
        assert_eq!(alert_1.occurrences, 1);
        assert_eq!(alert_1.last_event_seq, 1);
        assert_eq!(alert_1.last_event_id, Some(alert_event_id(&tenant, &expected_id_1, 1)));

        let det_1 = fetch_alert_detail(&world, &sa, &tenant, &expected_id_1).await;
        assert_eq!(det_1.detail["total_unexpected_count"], 1);
        let members_1 = det_1.detail["members"].as_array().expect("members array");
        assert_eq!(members_1.len(), 1);
        assert_eq!(members_1[0]["name"], "FakeBuiltin");
        assert_eq!(members_1[0]["sid"], "S-1-5-99-500");
        assert_eq!(members_1[0]["principal_type"], "local_user");
        assert_eq!(members_1[0]["source"], "local_sam");

        // 4. Advance past the `+300_000 ms` timestamp and test ALL strict domain-RID spoof / ±1 RID edge cases
        //    plus `sid: None` named `"Administrator"` -> STILL 1 active incident, `occurrences` bumps,
        //    `total_unexpected_count == 9`, `members.len() == 9`, zero duplicate `opened` events!
        world.wall().advance_ms(310_000);
        let all_spoofs = vec![
            builtin_administrator(),
            domain_admins(),
            admin_entry("TooFewSubAuth", Some("S-1-5-21-1-500"), PrincipalType::LocalUser, AccountSource::LocalSam),
            admin_entry(
                "TooManySubAuth",
                Some("S-1-5-21-1-2-3-4-500"),
                PrincipalType::LocalUser,
                AccountSource::LocalSam,
            ),
            admin_entry(
                "U32Overflow",
                Some("S-1-5-21-1-2-4294967296-500"),
                PrincipalType::LocalUser,
                AccountSource::LocalSam,
            ),
            admin_entry("PlusSign", Some("S-1-5-21-+1-2-3-500"), PrincipalType::LocalUser, AccountSource::LocalSam),
            admin_entry("Rid499", Some("S-1-5-21-111-222-333-499"), PrincipalType::LocalUser, AccountSource::LocalSam),
            admin_entry("Rid501", Some("S-1-5-21-111-222-333-501"), PrincipalType::LocalUser, AccountSource::LocalSam),
            admin_entry(
                "Rid511",
                Some("S-1-5-21-111-222-333-511"),
                PrincipalType::Group,
                AccountSource::ActiveDirectory,
            ),
            admin_entry(
                "Rid513",
                Some("S-1-5-21-111-222-333-513"),
                PrincipalType::Group,
                AccountSource::ActiveDirectory,
            ),
            admin_entry("Administrator", None, PrincipalType::Unknown, AccountSource::Unknown),
        ];
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(all_spoofs),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_9 = fetch_alert_detail(&world, &sa, &tenant, &expected_id_1).await;
        assert_eq!(det_9.alert.state, AlertState::Open);
        assert_eq!(det_9.alert.occurrences, 2);
        assert_eq!(det_9.alert.last_event_seq, 1, "updating open member list must not emit duplicate opened event");
        assert_eq!(det_9.detail["total_unexpected_count"], 9);
        let members_9 = det_9.detail["members"].as_array().expect("9 members");
        assert_eq!(members_9.len(), 9);
        assert_eq!(members_9[0]["name"], "Administrator");
        assert!(members_9[0].get("sid").is_none(), "missing SID must omit sid key");
        assert_eq!(members_9[0]["principal_type"], "unknown");
        assert_eq!(members_9[0]["source"], "unknown");

        // 5. 70 unexpected admins -> `total_unexpected_count == 70`, `members.len() == 64` (`UNEXPECTED_ADMIN_DETAIL_MAX`).
        world.wall().advance_ms(60_000);
        let mut seventy = vec![builtin_administrator()];
        for idx in 0..70u32 {
            seventy.push(admin_entry(
                &format!("UnexpectedUser{idx:03}"),
                Some(&format!("S-1-5-21-111-222-333-{}", 2000 + idx)),
                PrincipalType::EntraUser,
                AccountSource::EntraId,
            ));
        }
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(seventy),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_70 = fetch_alert_detail(&world, &sa, &tenant, &expected_id_1).await;
        assert_eq!(det_70.alert.occurrences, 3);
        assert_eq!(det_70.detail["total_unexpected_count"], 70);
        let members_70 = det_70.detail["members"].as_array().expect("64 members");
        assert_eq!(members_70.len(), UNEXPECTED_ADMIN_DETAIL_MAX);
        assert_eq!(members_70[0]["principal_type"], "entra_user");
        assert_eq!(members_70[0]["source"], "entra_id");

        // Non-`Ok` (`Partial`) and `DeviceWallClock` healthy reports while open MUST NOT resolve!
        world.wall().advance_ms(10_000);
        let _ = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed { status: ObservationStatus::Partial, value: Some(vec![builtin_administrator()]), detail: None },
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        generation += 1;
        world.wall().advance_ms(10_000);
        let _ = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator()]),
            generation,
            world.now_ms(),
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        generation += 1;
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &expected_id_1).await.alert.state, AlertState::Open);

        // 6. Removal of all unexpected admins -> immediate recovery (`recovery_samples = 1`, `recovery_ms = 0`).
        world.wall().advance_ms(30_000);
        let t_resolved_1 = world.now_ms();
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), domain_admins()]),
            generation,
            t_resolved_1,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_res = fetch_alert_detail(&world, &sa, &tenant, &expected_id_1).await;
        assert_eq!(det_res.alert.state, AlertState::Resolved);
        assert_eq!(det_res.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det_res.alert.last_event_seq, 2);
        assert_eq!(det_res.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det_res.events[0].notify_eligible);

        // 7. Exact reopen window ±1 boundary (`reopen_window_ms = 1_800_000 ms` = 30 min):
        //    Exact `1_800_000 ms` reopens incident 1 in place (`reopen_count = 1`, `seq = 3`);
        //    `1_800_001 ms` after the next recovery opens NEW incident 2 (`incident_epoch = 2`, `seq = 1`).
        world.wall().advance_ms(1_800_000);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let sa2 = world.session(&admin).await;
        let det_reopened = fetch_alert_detail(&world, &sa2, &tenant, &expected_id_1).await;
        assert_eq!(det_reopened.alert.state, AlertState::Open);
        assert_eq!(det_reopened.alert.reopen_count, 1);
        assert_eq!(det_reopened.alert.last_event_seq, 3);
        assert_eq!(det_reopened.events[0].event_kind, AlertEventKind::Reopened);

        // Wait past flap_window (60 min) before recovering so incident 1 closes cleanly without flapping.
        world.wall().advance_ms(3_700_000);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator()]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;
        let sa3 = world.session(&admin).await;
        assert_eq!(fetch_alert_detail(&world, &sa3, &tenant, &expected_id_1).await.alert.state, AlertState::Resolved);

        // Advance `1_800_001 ms` (+1 ms past reopen window) -> NEW incident (`incident_epoch = 2`).
        world.wall().advance_ms(1_800_001);
        let (ack, _) = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);

        let sa4 = world.session(&admin).await;
        let expected_id_2 = alert_incident_id(&tenant, &dedup_key, 2);
        let det_new = fetch_alert_detail(&world, &sa4, &tenant, &expected_id_2).await;
        assert_eq!(det_new.alert.state, AlertState::Open);
        assert_eq!(det_new.alert.reopen_count, 0);
        assert_eq!(det_new.alert.last_event_seq, 1);
        assert_eq!(det_new.events[0].event_kind, AlertEventKind::Opened);

        // 8. Exact flap suppression & clear boundaries (`flap_enter_transitions = 4` in `3_600_000 ms`,
        //    `flap_clear_ms = 1_800_000 ms`) on a fresh device:
        let (flap_dev, flap_key) = enroll_device(&world, &sa4, &tenant, "FlapSite", 0x82).await;
        let (mut ws_f, mut ws_f_seq) = connect_inventory_agent(&world, &flap_dev, &flap_key).await;
        let flap_dedup = local_admin_dedup_key(&flap_dev);
        let flap_alert_id = alert_incident_id(&tenant, &flap_dedup, 1);
        let mut f_gen = 1u64;

        // T1: fail -> Opened (1 transition)
        world.wall().advance_ms(60_000);
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            f_gen,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        f_gen += 1;

        // T2: healthy -> Recovered (2 transitions)
        world.wall().advance_ms(60_000);
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator()]),
            f_gen,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        f_gen += 1;

        // T3: fail -> Reopened (3 transitions < 4 -> NOT flapping yet)
        world.wall().advance_ms(60_000);
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator(), backdoor.clone()]),
            f_gen,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        f_gen += 1;
        let f_before = fetch_alert_detail(&world, &sa4, &tenant, &flap_alert_id).await;
        assert_eq!(f_before.alert.state, AlertState::Open);
        assert!(!f_before.alert.flapping, "3 transitions (< 4) must not enter flapping");

        // T4: healthy -> 4th transition within 60 min -> enters flapping & suppresses resolution!
        world.wall().advance_ms(60_000);
        let t_flap_start = world.now_ms();
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator()]),
            f_gen,
            t_flap_start,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        f_gen += 1;
        let f_suppressed = fetch_alert_detail(&world, &sa4, &tenant, &flap_alert_id).await;
        assert_eq!(f_suppressed.alert.state, AlertState::Open);
        assert!(f_suppressed.alert.flapping);
        assert_eq!(f_suppressed.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(f_suppressed.events[0].event_kind, AlertEventKind::FlappingSuppressed);
        assert!(f_suppressed.events[0].notify_eligible);

        // `flap_clear_ms - 1` (`1_799_999 ms`) stable healthy -> STILL flapping!
        world.wall().advance_ms(1_799_999);
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator()]),
            f_gen,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        f_gen += 1;
        let sa5 = world.session(&admin).await;
        let f_still = fetch_alert_detail(&world, &sa5, &tenant, &flap_alert_id).await;
        assert!(f_still.alert.flapping, "1 ms before flap_clear_ms must stay flapping");
        assert_eq!(f_still.alert.state, AlertState::Open);

        // Exact `flap_clear_ms` (`+1 ms` -> `1_800_000 ms`) stable healthy -> clears flapping & resolves!
        world.wall().advance_ms(1);
        let _ = send_accounts_inventory(
            &mut ws_f,
            &mut ws_f_seq,
            Observed::ok(vec![builtin_administrator()]),
            f_gen,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        let f_cleared = fetch_alert_detail(&world, &sa5, &tenant, &flap_alert_id).await;
        assert_eq!(f_cleared.alert.state, AlertState::Resolved);
        assert!(!f_cleared.alert.flapping);
        assert_eq!(f_cleared.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(f_cleared.events[0].event_kind, AlertEventKind::Recovered);
        assert!(f_cleared.events[0].notify_eligible);
        assert_eq!(f_cleared.events[1].event_kind, AlertEventKind::FlapCleared);
        assert!(!f_cleared.events[1].notify_eligible);

        drop(ws);
        drop(ws_f);
        world.stop().await;

        // 9. Custom allowlist (`allow_builtin_administrator = false`, `allow_domain_admins = false`, explicit
        //    `allowed_sids` and `(source, name)` allowlist proving ASCII case-insensitivity and strict source matching).
        const CUSTOM_SIDS: &[&str] = &["S-1-5-21-111-222-333-1050"];
        const CUSTOM_NAMES: &[StaticAllowedLocalAdminName] =
            &[StaticAllowedLocalAdminName { source: AccountSource::ActiveDirectory, name: "IT-Workstation-Admins" }];
        let mut custom_bounds = roomy_bounds();
        custom_bounds.local_admin_allowlist = StaticLocalAdminAllowlist {
            allow_builtin_administrator: false,
            allow_domain_admins: false,
            allowed_sids: CUSTOM_SIDS,
            allowed_names: CUSTOM_NAMES,
        };
        let Some(world2) = World::start(custom_bounds).await else {
            return;
        };
        let admin2 = world2.operator("la-custom", true).await;
        let sa_c = world2.session(&admin2).await;
        let tenant2 = world2.tenant(&sa_c, "Custom Allowlist Clinic").await;
        let (dev2, key2) = enroll_device(&world2, &sa_c, &tenant2, "HQ", 0x83).await;
        let (mut ws2, mut ws2_seq) = connect_inventory_agent(&world2, &dev2, &key2).await;
        world2.wall().stop();
        let mut g2 = 1u64;
        let key2_dedup = local_admin_dedup_key(&dev2);

        // Allowlisted SID (lowercase!) + allowlisted (ActiveDirectory, lowercase name) -> Healthy (0 alerts, 0 rows).
        let _ = send_accounts_inventory(
            &mut ws2,
            &mut ws2_seq,
            Observed::ok(vec![
                admin_entry(
                    "LAPS-Svc",
                    Some("s-1-5-21-111-222-333-1050"),
                    PrincipalType::LocalUser,
                    AccountSource::LocalSam,
                ),
                admin_entry(
                    "it-workstation-admins",
                    Some("S-1-5-21-555-666-777-2000"),
                    PrincipalType::Group,
                    AccountSource::ActiveDirectory,
                ),
            ]),
            g2,
            world2.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        g2 += 1;
        assert!(fetch_alerts(&world2, &sa_c, &tenant2, "").await.alerts.is_empty());

        // Built-in `-500`, Domain Admins `-512`, adjacent SID `-1051`, and same allowlisted name under WRONG
        // `AccountSource::LocalSam` -> ALL 4 flagged fail-closed!
        world2.wall().advance_ms(60_000);
        let _ = send_accounts_inventory(
            &mut ws2,
            &mut ws2_seq,
            Observed::ok(vec![
                builtin_administrator(),
                domain_admins(),
                admin_entry(
                    "AdjacentSid",
                    Some("S-1-5-21-111-222-333-1051"),
                    PrincipalType::LocalUser,
                    AccountSource::LocalSam,
                ),
                admin_entry("IT-Workstation-Admins", None, PrincipalType::Group, AccountSource::LocalSam),
            ]),
            g2,
            world2.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;

        let custom_alert_id = alert_incident_id(&tenant2, &key2_dedup, 1);
        let custom_det = fetch_alert_detail(&world2, &sa_c, &tenant2, &custom_alert_id).await;
        assert_eq!(custom_det.alert.state, AlertState::Open);
        assert_eq!(custom_det.alert.severity, AlertSeverity::High);
        assert_eq!(custom_det.detail["total_unexpected_count"], 4);

        drop(ws2);
        world2.stop().await;
    });
}

/// Proves `AL-2` plain-text hygiene, multi-chunk `accounts` reassembly (> 32 KiB), exact stale expiry ±1
/// (`190_080_000 ms`) without false resolution, duplicate WS & real server restart/crash-mid-commit replay with
/// stable `alert_event_id`s, operator acknowledgement + recovery + live site move, and archived/revoked exclusion.
#[test]
fn al_2_al_4_al_8_al_9_al_13_p2_6c_unexpected_local_admin_replay_restart_stale_ack_site_move_and_exclusions() {
    ownrmm_db::testing::run(async {
        let bounds = roomy_bounds();
        let Some(mut world) = World::start(bounds).await else {
            return;
        };
        world.wall().stop();
        // Start wall clock past `INVENTORY_STALE_AFTER_MS` (~55.5 h) in the past (only ever moving forward!) so
        // TOTP steps stay monotonic AND PostgreSQL `now()` naturally claims `stale_due_at <= now()` during
        // `StaleMonitorSweeper` exact ±1 ms verification (`AL-8`, `MT-132.3`).
        let real_now = world.wall().now_ms();
        world.wall().set_ms(real_now.saturating_sub(INVENTORY_STALE_AFTER_MS + 10_000_000));

        let admin = world.operator("la-ops", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Local Admin Lifecycle Clinic").await;

        let tech = world.operator("la-tech", false).await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;

        let site2_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/sites"), Some(&sa), Some(r#"{"name":"Branch"}"#))
            .await;
        assert_eq!(site2_r.status, 201, "create Branch site: {}", site2_r.text());
        let site2: SiteInfo = serde_json::from_slice(&site2_r.body).expect("SiteInfo");

        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x84).await;
        let (mut ws, mut ws_seq) = connect_inventory_agent(&world, &dev_id, &key).await;

        let mut generation = 1u64;
        let dedup_key = local_admin_dedup_key(&dev_id);
        let alert_id_1 = alert_incident_id(&tenant, &dedup_key, 1);

        // 1. Multi-chunk `accounts` section (> 32 KiB: 220 unexpected local admins including XSS/markup text)
        //    proving multi-chunk reassembly, `UNEXPECTED_ADMIN_DETAIL_MAX = 64` cap, and `AL-2` plain-text storage.
        const XSS_NAME: &str = "<script>alert('xss')</script>\tbackdoor-admin";
        const XSS_SID: &str = "S-1-5-21-111-222-333-1000";
        let mut big_list = vec![
            builtin_administrator(),
            admin_entry(XSS_NAME, Some(XSS_SID), PrincipalType::LocalUser, AccountSource::LocalSam),
        ];
        for idx in 0..219u32 {
            big_list.push(admin_entry(
                &format!("BulkUnexpectedAdmin_{idx:03}_{}", "x".repeat(80)),
                Some(&format!("S-1-5-21-111-222-333-{}", 3000 + idx)),
                PrincipalType::DomainUser,
                AccountSource::ActiveDirectory,
            ));
        }
        let t_open = world.now_ms();
        let (big_chunks, _) = build_completed_accounts_section(
            Observed::ok(big_list),
            generation,
            t_open,
            InventoryTimeSource::ServerEstimate,
        );
        assert!(big_chunks.len() >= 2, "220-admin accounts section must span >= 2 chunks");
        let ack = send_raw_chunks(&mut ws, &mut ws_seq, &big_chunks).await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        generation += 1;

        let det_big = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_big.alert.state, AlertState::Open);
        assert_eq!(det_big.alert.severity, AlertSeverity::High);
        assert_eq!(det_big.alert.title, "Unexpected local administrator detected");
        assert_eq!(det_big.detail["total_unexpected_count"], 220);
        let members = det_big.detail["members"].as_array().expect("members");
        assert_eq!(members.len(), UNEXPECTED_ADMIN_DETAIL_MAX);
        assert_eq!(members[0]["name"], XSS_NAME);
        assert_eq!(members[0]["sid"], XSS_SID);
        assert_eq!(members[0]["principal_type"], "local_user");
        assert_eq!(members[0]["source"], "local_sam");

        // 2. Exact stale expiry ±1 boundary via `StaleMonitorSweeper` (`INVENTORY_STALE_AFTER_MS = 190_080_000 ms`):
        //    `190_079_999 ms` -> not due (`expired == 0`, `not_due == 1`); exact `190_080_000 ms` -> marked
        //    `observation_stale = true` (`StaleMarked`, `notify_eligible = false`), NEVER falsely resolved (`Q-50`)!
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

        // Fresh `Ok` `ServerEstimate` report clears `observation_stale = false` (`StaleCleared`, `notify_eligible = false`).
        world.wall().advance_ms(30_000);
        let t_cleared = world.now_ms();
        let (cleared_chunks, cleared_completed) = build_completed_accounts_section(
            Observed::ok(vec![
                builtin_administrator(),
                admin_entry(XSS_NAME, Some(XSS_SID), PrincipalType::LocalUser, AccountSource::LocalSam),
            ]),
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
        //    and crash-mid-commit + real server restart replay (`AL-4.3`) -> stable `alert_event_id`s, zero duplicates!
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &cleared_chunks).await.status, InventoryAckStatus::Unchanged);

        let (stale_chunks, stale_completed) = build_completed_accounts_section(
            Observed::ok(vec![builtin_administrator()]),
            committed_gen - 1,
            t_cleared + 1_000,
            InventoryTimeSource::ServerEstimate,
        );
        assert_eq!(send_raw_chunks(&mut ws, &mut ws_seq, &stale_chunks).await.status, InventoryAckStatus::Stale);
        let stale_direct =
            evaluate_accounts_inventory(world.state(), &tenant, &dev_id, &stale_completed, world.now_ms())
                .await
                .expect("stale direct");
        assert!(stale_direct.skipped_stale);

        let replay_direct =
            evaluate_accounts_inventory(world.state(), &tenant, &dev_id, &cleared_completed, world.now_ms())
                .await
                .expect("replay direct");
        assert_eq!(replay_direct.applied, 0);

        // Simulate crash between `evaluate_accounts_inventory` and `commit_inventory_section` for `generation`,
        // restart the server process, and replay BOTH `cleared_chunks` and `crash_chunks` over a fresh WebSocket.
        world.wall().advance_ms(10_000);
        let t_crash = world.now_ms();
        let (crash_chunks, crash_completed) = build_completed_accounts_section(
            Observed::ok(vec![
                builtin_administrator(),
                admin_entry(XSS_NAME, Some(XSS_SID), PrincipalType::LocalUser, AccountSource::LocalSam),
                admin_entry(
                    "SecondUnexpected",
                    Some("S-1-5-21-111-222-333-1099"),
                    PrincipalType::LocalUser,
                    AccountSource::LocalSam,
                ),
            ]),
            generation,
            t_crash,
            InventoryTimeSource::ServerEstimate,
        );
        let pre_crash_eval = evaluate_accounts_inventory(world.state(), &tenant, &dev_id, &crash_completed, t_crash)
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
        assert_eq!(det_after_replay.detail["total_unexpected_count"], 2);

        // 4. Operator acknowledgement (`AL-9`, HTTP API + tenant audit chain) + recovery preserving ack + live site move:
        let ack_resp = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{alert_id_1}/acknowledge"),
                Some(&tech_fresh),
                Some(r#"{"note":"Removing unauthorized local admin account"}"#),
            )
            .await;
        assert_eq!(ack_resp.status, 200, "ack unexpected_local_admin: {}", ack_resp.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&ack_resp.body).expect("AcknowledgeAlertResponse");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert_eq!(acked.event.event_kind, AlertEventKind::Acknowledged);
        let ack_seq = acked.event.seq;
        assert!(
            actions(&world.tenant_audit(&tenant, &admin).await).contains(&"alert.acknowledge"),
            "acknowledging unexpected_local_admin alert must write alert.acknowledge audit entry"
        );

        // Move device to `Branch` (`site2`), recover alert 1 preserving ack, then wait past reopen window and open
        // incident 2 confirming live `site_id == Some(site2.id)`.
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
        let _ = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![builtin_administrator(), domain_admins()]),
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
        assert_eq!(det_recovered.acknowledged_note.as_deref(), Some("Removing unauthorized local admin account"));
        assert_eq!(det_recovered.alert.last_event_seq, ack_seq + 1);
        assert_eq!(det_recovered.events[0].event_kind, AlertEventKind::Recovered);

        world.wall().advance_ms(1_800_001);
        let _ = send_accounts_inventory(
            &mut ws,
            &mut ws_seq,
            Observed::ok(vec![
                builtin_administrator(),
                admin_entry(
                    "PostMoveAdmin",
                    Some("S-1-5-21-111-222-333-1111"),
                    PrincipalType::LocalUser,
                    AccountSource::LocalSam,
                ),
            ]),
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

        let (_, rev_completed) = build_completed_accounts_section(
            Observed::ok(vec![admin_entry(
                "AfterRevokeAdmin",
                Some("S-1-5-21-111-222-333-1222"),
                PrincipalType::LocalUser,
                AccountSource::LocalSam,
            )]),
            generation,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let rev_eval = evaluate_accounts_inventory(world.state(), &tenant, &dev_id, &rev_completed, world.now_ms())
            .await
            .expect("revoked eval");
        assert!(rev_eval.skipped_inactive, "revoked device must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_post_move, &tenant, &format!("device_id={dev_id}&state=open"))
                .await
                .alerts
                .is_empty()
        );

        let tenant_arch = world.tenant(&sa_post_move, "Local Admin Archived Clinic").await;
        let (dev_arch, key_arch) = enroll_device(&world, &sa_post_move, &tenant_arch, "HQ", 0x85).await;
        let (ws_arch, _ws_arch_seq) = connect_inventory_agent(&world, &dev_arch, &key_arch).await;
        let sa_step2 = world.session(&admin).await;
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step2), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());

        let (_, arch_completed) = build_completed_accounts_section(
            Observed::ok(vec![admin_entry(
                "ArchivedTenantAdmin",
                Some("S-1-5-21-111-222-333-1333"),
                PrincipalType::LocalUser,
                AccountSource::LocalSam,
            )]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        );
        let arch_eval =
            evaluate_accounts_inventory(world.state(), &tenant_arch, &dev_arch, &arch_completed, world.now_ms())
                .await
                .expect("archived eval");
        assert!(arch_eval.skipped_inactive, "archived tenant must return skipped_inactive");
        assert!(
            fetch_alerts(&world, &sa_step2, &tenant_arch, "").await.alerts.is_empty(),
            "archived tenant must get 0 unexpected_local_admin alerts"
        );
        until("archived tenant channel closed", || world.state().0.channels.connection_info(&dev_arch).is_none()).await;
        drop(ws_arch);

        // 6. `AL-2` log hygiene: zero untrusted account names or SIDs leaked into captured server logs.
        let log_lines = world.server.log.lines();
        for needle in ["<script>", XSS_NAME, XSS_SID, "BulkUnexpectedAdmin_", "PostMoveAdmin", "SecondUnexpected"] {
            assert!(
                !log_lines.iter().any(|line| line.contains(needle)),
                "untrusted account text {needle:?} must never appear in server logs"
            );
        }

        drop(ws);
        world.stop().await;
    });
}
