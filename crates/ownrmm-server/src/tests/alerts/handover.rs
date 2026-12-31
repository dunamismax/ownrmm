//! Q-257, AL-17.2, AL-29, AL-30, AL-36, MT-135.5, MT-136.3, TM-56.
//! Carry an opening receipt and then a recovery retry across separate active servers.

use super::*;
use crate::delivery::{run_delivery_sweep_once, run_fanout_pass};
use ownrmm_db::{AlertDeliveryTransition, CommitAlertDeliveryInput, CommitAlertDeliveryOutcome};
use ownrmm_proto::alert::{AlertDeliveryStatus, alert_delivery_id};
use ownrmm_proto::api::AlertDeliveryListResponse;

fn bounds() -> Bounds {
    // Install the loopback transport before explicitly waking any worker.
    Bounds { delivery_sweep_interval: Duration::from_secs(3600), health_timeout: PATIENCE, ..roomy_bounds() }
}

async fn check_candidate(world: &World) {
    let cfg = config(&world.database.web_url(), 1);
    let (log, _) = Log::captured();
    let candidate = start_candidate(&cfg, bounds(), log).await.expect("candidate beside incumbent");
    candidate.state.0.delivery.set_outbound(world.state().0.delivery.outbound());
    candidate.state.0.delivery.request_fanout();
    candidate.state.0.delivery.request_dispatch();
    let health = client::send(candidate.operator, &get("/healthz").mark(OPERATOR_MARK).from(CLIENT)).await;
    assert_eq!(health.status, 200);
    assert_eq!(candidate.state.0.presence.epoch(), None);
    assert_eq!(world.database.listener_backend_count().await, 1);
    let state = candidate.state.clone();
    assert!(candidate.stop().await);
    assert_eq!(state.0.delivery.sweeps_completed(), 0);
}

async fn restart(world: World, hold: Option<ownrmm_db::TenantTx>) -> World {
    let epoch = world.state().0.presence.epoch().expect("active server");
    let outbound = world.state().0.delivery.outbound();
    let now = world.now_ms();
    let mut stopping = world.state().0.turns.subscribe_stop();
    let World { database, server, db } = world;
    let drain = tokio::spawn(server.stop());
    if let Some(hold) = hold {
        // Running::stop signals operator turns after it tells the scheduler to stop.
        tokio::time::timeout(PATIENCE, stopping.changed()).await.expect("shutdown starts").expect("stop signal");
        assert!(*stopping.borrow());
        assert_eq!(database.listener_backend_count().await, 1, "incumbent still holds the fence connection");
        assert!(!drain.is_finished());
        let _ = hold.rollback().await;
    }
    assert!(tokio::time::timeout(PATIENCE, drain).await.expect("drain").expect("join"));
    let server = TestServer::start_with(bounds(), &database.web_url(), Vec::new()).await;
    let world = World { database, server, db };
    world.state().0.delivery.set_paused(true);
    world.state().0.delivery.set_outbound(outbound);
    world.wall().set_ms(now);
    assert_eq!(world.state().0.presence.epoch(), Some(epoch + 1));
    world
}

async fn handover(edit: bool) {
    let Some(world) = World::start(bounds()).await else { return };
    let receiver = alert_webhooks::MonitorReceiver::start(&world).await;
    let (_stop, rx) = tokio::sync::watch::channel(false);
    world.wall().set_ms(u64::try_from(world.database.clock_ms().await).expect("clock") - 100_000);
    let admin = world.operator("handover", true).await;
    let cookie = world.session(&admin).await;
    let tenant = world.tenant(&cookie, "Handover").await;
    let legacy = monitor_route(&world, &cookie, &tenant, "legacy", "high", true).await;
    let route = monitor_route(&world, &cookie, &tenant, "current", "high", true).await;
    let incident = grouped_opening_due(&world, &cookie, &tenant, &admin.id).await;
    let opening = alert_event_id(&tenant, &incident, 1);
    let recovery = alert_event_id(&tenant, &incident, 2);
    let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("tenant").expect("scope");
    check_candidate(&world).await;
    assert!(receiver.take().is_empty());
    assert_eq!(run_fanout_pass(&world.state().0, &rx).await, (1, 2, 0));

    // Reproduce the delivered row with NULL revision left by migration 0038.
    let mut tx = scope.begin(&world.db).await.expect("legacy writer");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("tenant"), Some(false));
    let input = CommitAlertDeliveryInput {
        delivery_id: alert_delivery_id(&tenant, &opening, &legacy),
        alert_id: incident.clone(),
        alert_route_id: legacy,
        expected_attempt_count: 0,
        expected_rate_limit_deferrals: 0,
        now_ms: world.now_ms(),
        transition: AlertDeliveryTransition::Delivered { http_status: Some(200), opening: None },
    };
    assert_eq!(
        tx.commit_alert_delivery_outcome(&input).await.expect("record legacy delivery"),
        CommitAlertDeliveryOutcome::Applied { attempt_count: 1 }
    );
    tx.commit().await.expect("legacy success");

    // The active worker has the only pending opening. Stop after its HTTP response
    // but before its Stage 3 commit, with the fence still held.
    let mut hold = scope.begin(&world.db).await.expect("hold");
    assert_eq!(hold.lock_tenant(Hold::Exclusive).await.expect("tenant"), Some(false));
    world.state().0.delivery.set_paused(false);
    world.state().0.delivery.request_dispatch();
    authority::until_waiting_behind(&world.db, &mut hold, "FROM app.tenants WHERE id = $1 FOR SHARE").await;
    let opened = receiver.take();
    assert_eq!(opened.len(), 1);
    assert_eq!(opened[0].0, "/current");
    assert_eq!(opened[0].1["event_id"], opening.as_str());
    receiver.assert_single_ticket(&tenant, &incident, "open", 1);
    let world = restart(world, Some(hold)).await;

    // Only the opening the incumbent committed with a revision qualifies below High.
    resolve_seeded_alert(&world, &admin.id, &tenant, &incident, world.now_ms()).await;
    receiver.reject_once("/current", 429);
    let first = run_delivery_sweep_once(world.state(), &rx).await;
    assert_eq!((first.deliveries_queued, first.attempts_claimed, first.retried), (1, 1, 1));
    let refused = receiver.take();
    assert_eq!(refused.len(), 1);
    assert_eq!(refused[0].0, "/current");
    assert_eq!(refused[0].1["event_id"], recovery.as_str());
    assert_eq!(refused[0].1["severity"], "warning");
    if edit {
        let url = format!("/api/v1/tenants/{tenant}/alert-routes/{route}");
        for path in ["changed", "current"] {
            let body = sjson!({"config":{"channel":"webhook","url":format!("https://tickets.example.com/{path}")}});
            assert_eq!(world.call("PATCH", &url, Some(&cookie), Some(&body.to_string())).await.status, 200);
        }
    }
    world.database.make_alert_retry_due().await;
    check_candidate(&world).await;
    assert!(receiver.take().is_empty());
    let world = restart(world, None).await;
    let retry_id = alert_delivery_id(&tenant, &recovery, &route);
    let mut tx = scope.begin_read(&world.db).await.expect("read retry");
    let saved = tx.load_alert_delivery_snapshot(&retry_id).await.expect("snapshot").expect("retry survives restart");
    assert_eq!((saved.status, saved.attempt_count), (AlertDeliveryStatus::Retrying, 1));
    assert_eq!(saved.required_route_revision, Some(1));
    assert_eq!(saved.route_revision, if edit { 3 } else { 1 });
    let _ = tx.rollback().await;
    let retry = run_delivery_sweep_once(world.state(), &rx).await;
    assert_eq!((retry.deliveries_queued, retry.attempts_claimed), (0, 1));
    let (status, attempts) = if edit {
        assert_eq!(retry.cancelled, 1);
        assert!(receiver.take().is_empty());
        receiver.assert_single_ticket(&tenant, &incident, "open", 1);
        (AlertDeliveryStatus::Cancelled, 1)
    } else {
        assert_eq!(retry.delivered, 1);
        assert_eq!(receiver.take(), refused);
        receiver.assert_single_ticket(&tenant, &incident, "closed", 2);
        (AlertDeliveryStatus::Delivered, 2)
    };
    let url = format!("/api/v1/tenants/{tenant}/alerts/{incident}/deliveries");
    let reply = world.call("GET", &url, Some(&cookie), None).await;
    assert_eq!(reply.status, 200);
    let page: AlertDeliveryListResponse = ownrmm_proto::json::decode(&reply.body, 1024 * 1024).expect("deliveries");
    assert!(!page.truncated);
    assert_eq!(page.deliveries.len(), 3);
    for (id, expected, count) in [
        (input.delivery_id, AlertDeliveryStatus::Delivered, 1),
        (alert_delivery_id(&tenant, &opening, &route), AlertDeliveryStatus::Delivered, 1),
        (retry_id, status, attempts),
    ] {
        let row = page.deliveries.iter().find(|d| d.id == id).expect("same delivery");
        assert_eq!((row.status, row.attempt_count), (expected, count));
    }
    world.stop().await;
}

#[test]
fn q_257_al_29_tm_56_drain_preserves_only_proven_receipts_and_retry_identity() {
    ownrmm_db::testing::run(handover(false));
}

#[test]
fn q_257_al_29_tm_56_restoring_an_edited_destination_cancels_the_retry_after_restart() {
    ownrmm_db::testing::run(handover(true));
}
