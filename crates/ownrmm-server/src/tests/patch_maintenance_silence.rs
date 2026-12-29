//! End-to-end PostgreSQL 18 + real WebSocket + real HTTP API + real TLS webhook receiver tests for
//! `P3.2` criterion 1: Planned patch maintenance alert silencing (`docs/spec/patching.md`, `WU-99`;
//! `docs/spec/alerting.md`, `AL-21.1` to `AL-21.6`, `AL-17.2`, `AL-29.2`; `docs/spec/multi-tenancy.md`,
//! `MT-130.1`, `MT-131.3`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_db::cross_tenant::{self, Presence};
use ownrmm_db::{CommitPatchReportInput, Hold, TenantScope};
use ownrmm_proto::alert::{AlertEventKind, AlertState, alert_incident_id};
use ownrmm_proto::api::{
    AlertDetailResponse, AlertRouteInfo, JobInfo, JobState, JobSummary, PolicyInfo, RestartDeviceResponse, SiteInfo,
};
use ownrmm_proto::channel::{AgentFrame, PolicyAck, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::{FixedBytes, Id, Sha256Hex};
use ownrmm_proto::inventory::{
    AccountSource, AccountsInventory, INVENTORY_FEATURE, InventorySectionData, InventoryTimeSource, LastSignedInRecord,
    LocalAdmin, Observed, PrincipalType, split_section,
};
use ownrmm_proto::job::{AgentJobState, JobAck, JobOffer, JobStatus, START_GRANT_FEATURE, StartNonce, StartRequest};
use ownrmm_proto::patch::{
    AutomaticUpdates, Moment, OutcomeOperation, OutcomeState, PATCH_FEATURE, PatchControl, PatchOutcome, PatchReport,
    PatchRestart, PatchSource, PatchWindow, RestartCause, RestartReport, RestartState, SourceKind, UpdateIdentity,
    UpdateManager,
};
use ownrmm_proto::policy::{WINDOWS_UPDATE_FAMILY, WINDOWS_UPDATE_SCHEMA_V1_0};
use ownrmm_proto::restart::RESTART_FEATURE;
use ownrmm_proto::sign::SigningKey;
use serde_json::{Value as Json, json};

use super::alert_webhooks::MonitorReceiver;
use super::channel::{TestWsClient, sample_hello};
use super::client::PATIENCE;
use super::policy_authoring::enroll_via_api;
use super::world::World;
use super::*;
use crate::delivery::run_delivery_sweep_once;
use crate::entropy::new_id;

const TWO_HOURS_MS: u64 = 2 * 3_600_000;
const RESTARTING_GRACE_MS: u64 = 1_800_000;

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

async fn create_site(world: &World, cookie: &str, tenant: &Id, name: &str) -> SiteInfo {
    let body = json!({ "name": name }).to_string();
    let r = world.call("POST", &format!("/api/v1/tenants/{tenant}/sites"), Some(cookie), Some(&body)).await;
    assert_eq!(r.status, 201, "create site: {}", r.text());
    serde_json::from_slice(&r.body).expect("site info")
}

async fn create_webhook_route(world: &World, cookie: &str, tenant: &Id, name: &str, min_severity: &str) -> Id {
    let body = json!({
        "name": name,
        "min_severity": min_severity,
        "enabled": true,
        "config": { "channel": "webhook", "url": "https://tickets.example.com/wu99" }
    })
    .to_string();
    let r = world.call("POST", &format!("/api/v1/tenants/{tenant}/alert-routes"), Some(cookie), Some(&body)).await;
    assert_eq!(r.status, 201, "create webhook route: {}", r.text());
    serde_json::from_slice::<AlertRouteInfo>(&r.body).expect("route info").id
}

struct WuPolicySpec<'a> {
    name: &'a str,
    enforcement_mode: &'a str,
    restart_policy: &'a str,
    window_lengths_min: &'a [u16],
}

async fn assign_windows_update_policy(world: &World, cookie: &str, tenant: &Id, site: &Id, spec: WuPolicySpec<'_>) {
    let windows: Vec<Json> = spec
        .window_lengths_min
        .iter()
        .enumerate()
        .map(|(i, &len)| json!({ "days": ["sunday"], "start_minute": i * 60, "length_minutes": len }))
        .collect();
    let create_body = json!({
        "name": spec.name,
        "family": WINDOWS_UPDATE_FAMILY,
        "document": {
            "enforcement_mode": { "value": spec.enforcement_mode, "locked": false },
            "restart_policy": { "value": spec.restart_policy, "locked": false },
            "maintenance_windows": { "value": windows, "locked": false }
        }
    })
    .to_string();
    let r_create =
        world.call("POST", &format!("/api/v1/tenants/{tenant}/policies"), Some(cookie), Some(&create_body)).await;
    assert_eq!(r_create.status, 201, "create wu policy: {}", r_create.text());
    let created: PolicyInfo = serde_json::from_slice(&r_create.body).expect("policy info");

    let assign_body = json!({
        "policy_id": created.id.as_str(),
        "target": { "level": "site", "site_id": site.as_str() },
        "base_policy_version": created.version,
        "base_tenant_revision": null,
        "base_global_version": null
    })
    .to_string();
    let r_assign = world
        .call("PUT", &format!("/api/v1/tenants/{tenant}/policy-assignments"), Some(cookie), Some(&assign_body))
        .await;
    assert!((200..300).contains(&r_assign.status), "assign wu policy: {} {}", r_assign.status, r_assign.text());
}

async fn enroll_and_confirm_policy(
    world: &World,
    admin_id: &Id,
    cookie: &str,
    tenant: &Id,
    site: &Id,
    hostname: &str,
    seed: u8,
) -> (Id, SigningKey, Sha256Hex) {
    let (device_id, key) = enroll_via_api(world, cookie, tenant, site, hostname, seed).await;

    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let _welcome = ws.authenticate(&device_id, &key, world.now_ms()).await;
    let mut hello = sample_hello(&[INVENTORY_FEATURE, PATCH_FEATURE, START_GRANT_FEATURE, RESTART_FEATURE]);
    hello.policy_schemas = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major)]);
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;

    let policy_set = loop {
        match ws.recv_server_frame().await.frame {
            ServerFrame::PolicySet(set) => break set,
            ServerFrame::HeartbeatAck(_) => {}
            other => panic!("expected PolicySet after hello, got {other:?}"),
        }
    };
    let sha = policy_set.sha256;
    ws.send_agent_frame(2, None, AgentFrame::PolicyAck(PolicyAck::accepted(sha))).await;

    // Wait until DB shows `reported_policy_sha256 == Some(sha.0)` via TenantScope.
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant).await.expect("lookup").expect("scope");
    let deadline = Instant::now() + PATIENCE;
    loop {
        let mut tx = scope.begin_read(&world.db).await.expect("begin_read");
        let st = tx.device_policy_delivery_state(&device_id).await.expect("state").expect("device");
        tx.commit().await.expect("commit read");
        if st.reported_policy_sha256 == Some(sha.0) {
            break;
        }
        assert!(Instant::now() < deadline, "timed out waiting for policy.ack commit");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    drop(ws);
    until("channel unregistered after enroll_and_confirm_policy", || {
        world.state().0.channels.connection_info(&device_id).is_none()
    })
    .await;
    (device_id, key, sha)
}

async fn store_patch_report(
    world: &World,
    admin_id: &Id,
    tenant: &Id,
    device: &Id,
    report: &PatchReport,
    received_at_ms: u64,
) {
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant).await.expect("lookup").expect("scope");
    let mut tx = scope.begin(&world.db).await.expect("begin");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let row_id = new_id().expect("row id");
    let outcome_row_ids: Vec<Id> = (0..report.outcomes.len()).map(|_| new_id().expect("oid")).collect();
    let res = tx
        .commit_patch_report(&CommitPatchReportInput {
            row_id: &row_id,
            outcome_row_ids: &outcome_row_ids,
            device_id: device,
            report,
            received_at_ms,
        })
        .await
        .expect("commit_patch_report");
    assert!(matches!(res, ownrmm_db::CommitPatchReportOutcome::Accepted { .. }), "{res:?}");
    tx.commit().await.expect("commit patch report");
}

fn make_patch_report(
    seq: u64,
    at_ms: u64,
    policy_sha: Option<Sha256Hex>,
    restart: RestartReport,
    next_window: Option<PatchWindow>,
    outcomes: Vec<PatchOutcome>,
) -> PatchReport {
    PatchReport {
        report_id: new_id().expect("report id"),
        sequence: seq,
        collected: Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate },
        policy_sha256: policy_sha,
        control: PatchControl::Enforce,
        manager: UpdateManager::None,
        source: PatchSource { kind: SourceKind::WindowsUpdate, service_id: None },
        automatic_updates: AutomaticUpdates::Held,
        hold: None,
        blocked: None,
        unknown_settings: Vec::new(),
        attempt: None,
        snapshot: None,
        outcomes,
        restart,
        next_window,
        missed_window: None,
        restarts_left: Some(4),
        last_restart: None,
        raised_settings: Vec::new(),
    }
}

fn install_outcome(outcome_id: Id, state: OutcomeState, at_ms: u64, policy_sha: Option<Sha256Hex>) -> PatchOutcome {
    PatchOutcome {
        outcome_id,
        operation: OutcomeOperation::Install,
        identity: UpdateIdentity::new(Id::from_bytes([0xaa; 16]), 200).expect("identity"),
        state,
        started: Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate },
        changed: Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate },
        licence_accepted: true,
        hresult: Some(0),
        policy_sha256: policy_sha,
    }
}

fn restart_needed(state: RestartState, cause: RestartCause, at_ms: u64) -> RestartReport {
    RestartReport::Needed(PatchRestart {
        state,
        cause,
        since: Moment { at_ms, time_source: InventoryTimeSource::ServerEstimate },
        until_ms: None,
        snoozes_used: 0,
        problem: None,
        people: None,
    })
}

async fn flush_presence(world: &World, rows: &[Presence]) {
    let deadline = Instant::now() + PATIENCE;
    let epoch = loop {
        if let Some(epoch) = world.state().0.presence.epoch() {
            break epoch;
        }
        assert!(Instant::now() < deadline, "presence epoch not initialized");
        tokio::time::sleep(Duration::from_millis(10)).await;
    };
    cross_tenant::presence_flush(&world.db, epoch, rows).await.expect("presence_flush");
}

async fn trigger_site_offline_sweep(world: &World) {
    let before = world.state().0.site_offline.sweeps_completed();
    world.state().0.site_offline.request_sweep();
    until("site offline sweep completed", || world.state().0.site_offline.sweeps_completed() > before).await;
}

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let r = world.call("GET", &format!("/api/v1/tenants/{tenant}/alerts/{alert_id}"), Some(cookie), None).await;
    assert_eq!(r.status, 200, "get alert detail: {}", r.text());
    serde_json::from_slice(&r.body).expect("alert detail")
}

#[test]
fn wu_99_al_21_planned_window_silences_offline_keeps_history_delivers_security_alert_and_alerts_after_window() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.site_offline_sweep_interval = Duration::from_secs(3_600);
        bounds.delivery_sweep_interval = Duration::from_secs(3_600);
        let Some(world) = World::start(bounds).await else { return };
        world.wall().stop();
        let receiver = MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);

        let t_pg = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        let t_win_start = t_pg - TWO_HOURS_MS - 600_000;
        let t_win_end = t_win_start + TWO_HOURS_MS;
        let t_drop = t_win_start + 600_000;

        world.wall().set_ms(t_win_start - 120_000);
        let admin = world.operator("wu99-c1-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "WU99 Clinic").await;
        let _route = create_webhook_route(&world, &cookie, &tenant, "ops", "warning").await;
        let site = create_site(&world, &cookie, &tenant, "Main").await;

        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site.id,
            WuPolicySpec {
                name: "Patching",
                enforcement_mode: "enforce",
                restart_policy: "window_only",
                window_lengths_min: &[120],
            },
        )
        .await;

        world.wall().set_ms(t_win_start);
        let (dev_id, dev_key, policy_sha) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site.id, "pc-maint-01", 0x11).await;

        // Device installs an update -> `restart_pending` + valid 2h maintenance window `[t_win_start, t_win_end)`.
        let outcome_id = new_id().expect("outcome id");
        let report = make_patch_report(
            1,
            t_win_start + 60_000,
            Some(policy_sha),
            restart_needed(RestartState::Pending, RestartCause::Ownrmm, t_win_start + 60_000),
            Some(PatchWindow { start_ms: t_win_start, end_ms: t_win_end }),
            vec![install_outcome(outcome_id, OutcomeState::RestartPending, t_win_start + 60_000, Some(policy_sha))],
        );
        store_patch_report(&world, &admin.id, &tenant, &dev_id, &report, t_win_start + 60_000).await;

        // Device goes offline during the maintenance window.
        world.wall().set_ms(t_drop);
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_id.clone(), seen_ms: t_drop - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // Event history is recorded verbatim (`AL-21.4`, `WU-99`).
        let offline_inc = alert_incident_id(&tenant, &format!("device_offline:site:{}", site.id), 1);
        let det = fetch_alert_detail(&world, &cookie, &tenant, &offline_inc).await;
        assert_eq!(det.alert.state, AlertState::Open);
        assert_eq!(det.events.len(), 1);
        assert_eq!(det.events[0].event_kind, AlertEventKind::Opened);

        // Inside the window (well past the 60s coalesce floor): ZERO `device_offline` notifications delivered!
        world.wall().set_ms(t_drop + 300_000);
        let sweep_mid = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(sweep_mid.delivered, 0, "device_offline must remain silenced during maintenance window");
        assert!(receiver.take().is_empty());

        // Unrelated security alert (`unexpected_local_admin`) on the EXACT SAME device during the SAME window
        // MUST deliver IMMEDIATELY (`WU-99`, `AL-21.1`)!
        let t_sec = t_drop + 360_000;
        world.wall().set_ms(t_sec);
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _w = ws.authenticate(&dev_id, &dev_key, t_sec).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[INVENTORY_FEATURE])))).await;
        let mut accounts = InventorySectionData::Accounts(Box::new(AccountsInventory {
            local_administrators: Observed::ok(vec![
                LocalAdmin {
                    name: "Administrator".to_owned(),
                    sid: Some("S-1-5-21-111-222-333-500".to_owned()),
                    principal_type: PrincipalType::LocalUser,
                    enabled: Some(true),
                    source: AccountSource::LocalSam,
                },
                LocalAdmin {
                    name: "rogue-admin".to_owned(),
                    sid: Some("S-1-5-21-111-222-333-1099".to_owned()),
                    principal_type: PrincipalType::LocalUser,
                    enabled: Some(true),
                    source: AccountSource::LocalSam,
                },
            ]),
            signed_in_users: Observed::ok(Vec::new()),
            last_signed_in_user: Observed::ok(LastSignedInRecord { user: None }),
        }));
        accounts.canonicalize();
        let chunks = split_section(&accounts, 1, t_sec, InventoryTimeSource::ServerEstimate, 32_768).expect("chunks");
        for (ws_seq, chunk) in (2u64..).zip(chunks) {
            ws.send_agent_frame(ws_seq, None, AgentFrame::InventoryChunk(chunk)).await;
            loop {
                match ws.recv_server_frame().await.frame {
                    ServerFrame::InventoryAck(_) => break,
                    ServerFrame::PolicySet(_) | ServerFrame::HeartbeatAck(_) => {}
                    other => panic!("unexpected frame during inventory: {other:?}"),
                }
            }
        }
        drop(ws);
        until("channel unregistered after security inventory", || {
            world.state().0.channels.connection_info(&dev_id).is_none()
        })
        .await;

        let sweep_sec = run_delivery_sweep_once(world.state(), &rx).await;
        let sec_notices = receiver.take();
        assert_eq!(sweep_sec.delivered, 1, "unrelated security alert must deliver immediately during window");
        assert_eq!(sec_notices.len(), 1);
        assert_eq!(sec_notices[0].1["kind"], "unexpected_local_admin");
        assert_eq!(sec_notices[0].1["event_kind"], "opened");

        // Keep device offline through the rest of the window: 1 ms before `t_win_end` -> still silenced!
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_id.clone(), seen_ms: t_drop - 180_000, connected: false }],
        )
        .await;
        world.wall().set_ms(t_win_end - 1);
        let sweep_before_end = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(sweep_before_end.delivered, 0, "still silenced 1 ms before window end");
        assert!(receiver.take().is_empty());

        // At exact `t_win_end` (window ended, device still unavailable!): alerts AT ONCE (`WU-99`)!
        world.wall().set_ms(t_win_end);
        let sweep_after_end = run_delivery_sweep_once(world.state(), &rx).await;
        let offline_notices = receiver.take();
        assert_eq!(sweep_after_end.delivered, 1, "still-offline device must alert immediately at window end");
        assert_eq!(offline_notices.len(), 1);
        assert_eq!(offline_notices[0].1["kind"], "device_offline");
        assert_eq!(offline_notices[0].1["incident_id"], offline_inc.as_str());
        assert_eq!(offline_notices[0].1["event_kind"], "opened");

        // Device finally recovers after the window -> recovery notification delivers cleanly!
        world.wall().set_ms(t_win_end + 60_000);
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_id.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        let sweep_rec = run_delivery_sweep_once(world.state(), &rx).await;
        let rec_notices = receiver.take();
        assert_eq!(sweep_rec.delivered, 1);
        assert_eq!(rec_notices[0].1["kind"], "device_offline");
        assert_eq!(rec_notices[0].1["event_kind"], "recovered");

        world.stop().await;
    });
}

#[test]
fn wu_99_al_21_recovery_before_window_end_keeps_full_history_without_paging_even_after_fresh_patch_report() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.site_offline_sweep_interval = Duration::from_secs(3_600);
        bounds.delivery_sweep_interval = Duration::from_secs(3_600);
        let Some(world) = World::start(bounds).await else { return };
        world.wall().stop();
        let receiver = MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);

        let t_pg = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        let t_win_start = t_pg - TWO_HOURS_MS - 600_000;
        let t_win_end = t_win_start + TWO_HOURS_MS;
        let t_drop = t_win_start + 600_000;

        world.wall().set_ms(t_win_start - 120_000);
        let admin = world.operator("wu99-c2-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "WU99 Recovery Clinic").await;
        let _route = create_webhook_route(&world, &cookie, &tenant, "ops", "warning").await;
        let site = create_site(&world, &cookie, &tenant, "Branch").await;

        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site.id,
            WuPolicySpec {
                name: "Patching",
                enforcement_mode: "enforce",
                restart_policy: "window_only",
                window_lengths_min: &[120],
            },
        )
        .await;

        world.wall().set_ms(t_win_start);
        let (dev_id, _dev_key, policy_sha) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site.id, "pc-maint-02", 0x22).await;

        let outcome_id = new_id().expect("outcome id");
        let report_before = make_patch_report(
            1,
            t_win_start + 60_000,
            Some(policy_sha),
            restart_needed(RestartState::Restarting, RestartCause::Ownrmm, t_win_start + 60_000),
            Some(PatchWindow { start_ms: t_win_start, end_ms: t_win_end }),
            vec![install_outcome(
                outcome_id.clone(),
                OutcomeState::RestartPending,
                t_win_start + 60_000,
                Some(policy_sha),
            )],
        );
        store_patch_report(&world, &admin.id, &tenant, &dev_id, &report_before, t_win_start + 60_000).await;

        // Device drops inside the maintenance window -> incident opens, silenced until `t_win_end`.
        world.wall().set_ms(t_drop);
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_id.clone(), seen_ms: t_drop - 180_000, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // Device finishes reboot cleanly 10 minutes later (BEFORE `t_win_end`), reconnects, AND immediately
        // sends a fresh post-boot `patch.report` (`restart = None`, `outcome = installed_unverified`) BEFORE
        // `SiteOfflineSweeper` runs (`WU-83`, `AL-21.4`)!
        let t_back = t_drop + 600_000;
        world.wall().set_ms(t_back);
        let report_after = make_patch_report(
            2,
            t_back,
            Some(policy_sha),
            RestartReport::None,
            Some(PatchWindow { start_ms: t_win_start, end_ms: t_win_end }),
            vec![install_outcome(outcome_id, OutcomeState::InstalledUnverified, t_back, Some(policy_sha))],
        );
        store_patch_report(&world, &admin.id, &tenant, &dev_id, &report_after, t_back).await;
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_id.clone(), seen_ms: t_pg, connected: true }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // Event history keeps BOTH `opened` and `recovered` (`suppressed = true, notify_eligible = false`).
        let inc = alert_incident_id(&tenant, &format!("device_offline:site:{}", site.id), 1);
        let det = fetch_alert_detail(&world, &cookie, &tenant, &inc).await;
        assert_eq!(det.alert.state, AlertState::Resolved);
        assert_eq!(det.events.len(), 2);
        assert_eq!(det.events[0].event_kind, AlertEventKind::Recovered);
        assert!(det.events[0].suppressed && !det.events[0].notify_eligible);
        assert_eq!(det.events[1].event_kind, AlertEventKind::Opened);

        // Zero notifications delivered both before and after `t_win_end`!
        let sweep1 = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(sweep1.delivered, 0);
        world.wall().set_ms(t_win_end + 60_000);
        let sweep2 = run_delivery_sweep_once(world.state(), &rx).await;
        assert_eq!(sweep2.delivered, 0);
        assert!(receiver.take().is_empty());

        world.stop().await;
    });
}

#[test]
fn wu_99_al_21_forged_windows_suppress_and_observe_are_never_silenced() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.site_offline_sweep_interval = Duration::from_secs(3_600);
        bounds.delivery_sweep_interval = Duration::from_secs(3_600);
        let Some(world) = World::start(bounds).await else { return };
        world.wall().stop();
        let receiver = MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);

        let t_pg = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        let t_start = t_pg - TWO_HOURS_MS - 600_000;
        let t_drop = t_start + 600_000;

        world.wall().set_ms(t_start - 120_000);
        let admin = world.operator("wu99-c3-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "WU99 Forged Clinic").await;
        let _route = create_webhook_route(&world, &cookie, &tenant, "ops", "warning").await;

        let site_year = create_site(&world, &cookie, &tenant, "Forged Year").await;
        let site_mismatch = create_site(&world, &cookie, &tenant, "Mismatched 3h").await;
        let site_suppress = create_site(&world, &cookie, &tenant, "Suppress").await;
        let site_observe = create_site(&world, &cookie, &tenant, "Observe").await;

        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site_year.id,
            WuPolicySpec {
                name: "P1",
                enforcement_mode: "enforce",
                restart_policy: "window_only",
                window_lengths_min: &[120],
            },
        )
        .await;
        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site_mismatch.id,
            WuPolicySpec {
                name: "P2",
                enforcement_mode: "enforce",
                restart_policy: "window_only",
                window_lengths_min: &[120],
            },
        )
        .await;
        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site_suppress.id,
            WuPolicySpec {
                name: "P3",
                enforcement_mode: "enforce",
                restart_policy: "suppress",
                window_lengths_min: &[120],
            },
        )
        .await;
        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site_observe.id,
            WuPolicySpec {
                name: "P4",
                enforcement_mode: "observe",
                restart_policy: "notify",
                window_lengths_min: &[120],
            },
        )
        .await;

        world.wall().set_ms(t_start);
        let (dev_year, _, sha_year) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site_year.id, "pc-year", 0x31).await;
        let (dev_mis, _, sha_mis) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site_mismatch.id, "pc-mis", 0x32).await;
        let (dev_sup, _, sha_sup) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site_suppress.id, "pc-sup", 0x33).await;
        let (dev_obs, _, sha_obs) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site_observe.id, "pc-obs", 0x34).await;

        // 1. Compromised device reports forged 1-year window (`restart_pending`) -> refused!
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_year,
            &make_patch_report(
                1,
                t_start + 10_000,
                Some(sha_year),
                restart_needed(RestartState::Pending, RestartCause::Ownrmm, t_start + 10_000),
                Some(PatchWindow { start_ms: t_start, end_ms: t_start + 365 * 86_400_000 }),
                vec![install_outcome(
                    new_id().expect("oid"),
                    OutcomeState::RestartPending,
                    t_start + 10_000,
                    Some(sha_year),
                )],
            ),
            t_start + 10_000,
        )
        .await;

        // 2. Compromised device reports mismatched 3-hour window when policy only has 2-hour window -> refused!
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_mis,
            &make_patch_report(
                1,
                t_start + 10_000,
                Some(sha_mis),
                restart_needed(RestartState::Pending, RestartCause::Ownrmm, t_start + 10_000),
                Some(PatchWindow { start_ms: t_start, end_ms: t_start + 3 * 3_600_000 }),
                vec![install_outcome(
                    new_id().expect("oid"),
                    OutcomeState::RestartPending,
                    t_start + 10_000,
                    Some(sha_mis),
                )],
            ),
            t_start + 10_000,
        )
        .await;

        // 3. `suppress` policy with valid 2-hour window and `restart_pending` (no operator restart) -> refused!
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_sup,
            &make_patch_report(
                1,
                t_start + 10_000,
                Some(sha_sup),
                restart_needed(RestartState::Pending, RestartCause::Ownrmm, t_start + 10_000),
                Some(PatchWindow { start_ms: t_start, end_ms: t_start + TWO_HOURS_MS }),
                vec![install_outcome(
                    new_id().expect("oid"),
                    OutcomeState::RestartPending,
                    t_start + 10_000,
                    Some(sha_sup),
                )],
            ),
            t_start + 10_000,
        )
        .await;

        // 4. `observe` policy with `restarting` and valid 2-hour window (no operator restart) -> refused!
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_obs,
            &make_patch_report(
                1,
                t_start + 10_000,
                Some(sha_obs),
                restart_needed(RestartState::Restarting, RestartCause::Ownrmm, t_start + 10_000),
                Some(PatchWindow { start_ms: t_start, end_ms: t_start + TWO_HOURS_MS }),
                vec![install_outcome(
                    new_id().expect("oid"),
                    OutcomeState::RestartPending,
                    t_start + 10_000,
                    Some(sha_obs),
                )],
            ),
            t_start + 10_000,
        )
        .await;

        // Drop all 4 devices at `t_drop`, then advance only 60 seconds (normal AL-17.2 coalesce):
        // ALL 4 MUST deliver immediately with ZERO maintenance silencing!
        world.wall().set_ms(t_drop);
        flush_presence(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_year, seen_ms: t_drop - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_mis, seen_ms: t_drop - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_sup, seen_ms: t_drop - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_obs, seen_ms: t_drop - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        world.wall().set_ms(t_drop + 60_000);
        let sweep = run_delivery_sweep_once(world.state(), &rx).await;
        let notices = receiver.take();
        assert_eq!(sweep.delivered, 4, "all 4 forged/suppress/observe sites must notify immediately after 60s");
        assert_eq!(notices.len(), 4);

        world.stop().await;
    });
}

#[test]
fn wu_99_al_21_operator_restart_30m_grace_and_unplanned_sibling_unsilences_site() {
    ownrmm_db::testing::run(async {
        let mut bounds = roomy_bounds();
        bounds.site_offline_sweep_interval = Duration::from_secs(3_600);
        bounds.delivery_sweep_interval = Duration::from_secs(3_600);
        let Some(world) = World::start(bounds).await else { return };
        world.wall().stop();
        let receiver = MonitorReceiver::start(&world).await;
        let (_stop, rx) = tokio::sync::watch::channel(false);

        let t_pg = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        let t_base = t_pg - TWO_HOURS_MS - 600_000;

        world.wall().set_ms(t_base - 120_000);
        let admin = world.operator("wu99-c4-op", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "WU99 Ops Clinic").await;
        let _route = create_webhook_route(&world, &cookie, &tenant, "ops", "warning").await;

        // --- Part A: Operator restart under `suppress` silences strictly for 30 minutes from `restarting` receipt ---
        let site_op = create_site(&world, &cookie, &tenant, "Op Restart Site").await;
        assign_windows_update_policy(
            &world,
            &cookie,
            &tenant,
            &site_op.id,
            WuPolicySpec {
                name: "Suppress",
                enforcement_mode: "enforce",
                restart_policy: "suppress",
                window_lengths_min: &[120],
            },
        )
        .await;

        world.wall().set_ms(t_base);
        let (dev_op, key_op, sha_op) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie, &tenant, &site_op.id, "pc-op-restart", 0x41).await;

        // Initial report advertising `control = enforce` and `restarts_left = 4` so operator restart is allowed.
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_op,
            &make_patch_report(1, t_base, Some(sha_op), RestartReport::None, None, Vec::new()),
            t_base,
        )
        .await;

        // Queue an operator restart job via the real API.
        let restart_body = json!({ "request_id": Id::from_bytes([0x77; 16]) }).to_string();
        let req_r = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/devices/{dev_op}/restart"),
                Some(&cookie),
                Some(&restart_body),
            )
            .await;
        assert_eq!(req_r.status, 201, "create restart job: {}", req_r.text());
        let job: JobSummary = serde_json::from_slice::<RestartDeviceResponse>(&req_r.body).expect("job").job;

        // Connect agent, receive offer, ack, request start grant, report running.
        let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _welcome = ws.authenticate(&dev_op, &key_op, world.now_ms()).await;
        let mut hello = sample_hello(&[PATCH_FEATURE, START_GRANT_FEATURE, RESTART_FEATURE]);
        hello.policy_schemas = BTreeMap::from([(WINDOWS_UPDATE_FAMILY.to_owned(), WINDOWS_UPDATE_SCHEMA_V1_0.major)]);
        hello.policy_sha256 = Some(sha_op);
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        let offer = loop {
            match ws.recv_server_frame().await.frame {
                ServerFrame::JobOffer(JobOffer::Restart(o)) => break o,
                ServerFrame::PolicySet(_) | ServerFrame::HeartbeatAck(_) => {}
                other => panic!("expected restart offer, got {other:?}"),
            }
        };
        assert_eq!(offer.job_id, job.id);
        ws.send_agent_frame(2, None, AgentFrame::JobAck(JobAck::Accepted { job_id: job.id.clone() })).await;
        ws.send_agent_frame(
            3,
            None,
            AgentFrame::JobStartRequest(StartRequest {
                job_id: job.id.clone(),
                nonce: StartNonce(FixedBytes([0x55; 32])),
            }),
        )
        .await;
        loop {
            match ws.recv_server_frame().await.frame {
                ServerFrame::JobStartGrant(_) => break,
                ServerFrame::HeartbeatAck(_) => {}
                other => panic!("expected JobStartGrant, got {other:?}"),
            }
        }
        ws.send_agent_frame(
            4,
            None,
            AgentFrame::JobStatus(JobStatus {
                job_id: job.id.clone(),
                state: AgentJobState::Running,
                started_ms: t_base + 5_000,
            }),
        )
        .await;
        // Wait until `GET /jobs/{id}` shows `state == Running`.
        let deadline = Instant::now() + PATIENCE;
        loop {
            let jr = world.call("GET", &format!("/api/v1/tenants/{tenant}/jobs/{}", job.id), Some(&cookie), None).await;
            assert_eq!(jr.status, 200, "get job: {}", jr.text());
            let detail: JobInfo = serde_json::from_slice(&jr.body).expect("job info");
            if detail.summary.state == JobState::Running {
                break;
            }
            assert!(Instant::now() < deadline, "timed out waiting for running restart job");
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        drop(ws);
        until("channel unregistered after operator restart job running", || {
            world.state().0.channels.connection_info(&dev_op).is_none()
        })
        .await;

        // Device sends `patch.report` with `restart = Restarting(Operator)` at `t_rep` and drops offline.
        let t_rep = t_base + 30_000;
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_op,
            &make_patch_report(
                2,
                t_rep,
                Some(sha_op),
                restart_needed(RestartState::Restarting, RestartCause::Operator, t_rep),
                None,
                Vec::new(),
            ),
            t_rep,
        )
        .await;

        let t_drop_op = t_rep + 180_000;
        world.wall().set_ms(t_drop_op);
        flush_presence(
            &world,
            &[Presence { tenant: tenant.clone(), device: dev_op, seen_ms: t_rep, connected: false }],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        // 10 minutes after `restarting` receipt -> still silenced!
        world.wall().set_ms(t_rep + 600_000);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.delivered, 0);
        assert!(receiver.take().is_empty());

        // At exact 30 minutes after `restarting` receipt -> notifies IMMEDIATELY!
        world.wall().set_ms(t_rep + RESTARTING_GRACE_MS);
        let sweep_op = run_delivery_sweep_once(world.state(), &rx).await;
        let op_notices = receiver.take();
        assert_eq!(sweep_op.delivered, 1, "operator restart silence must end at exactly 30 minutes");
        assert_eq!(op_notices[0].1["kind"], "device_offline");

        // --- Part B: Unplanned sibling dropping at the same site immediately unsilences the site (`AL-21.3`) ---
        let cookie_b = world.session(&admin).await;
        let site_mix = create_site(&world, &cookie_b, &tenant, "Mixed Site").await;
        assign_windows_update_policy(
            &world,
            &cookie_b,
            &tenant,
            &site_mix.id,
            WuPolicySpec {
                name: "Win",
                enforcement_mode: "enforce",
                restart_policy: "window_only",
                window_lengths_min: &[120],
            },
        )
        .await;

        let t_mix_start = world.now_ms() + 60_000;
        let t_mix_end = t_mix_start + TWO_HOURS_MS;
        world.wall().set_ms(t_mix_start);
        let (dev_a, _, sha_a) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie_b, &tenant, &site_mix.id, "pc-mix-a", 0x42).await;
        let (dev_b, _, _sha_b) =
            enroll_and_confirm_policy(&world, &admin.id, &cookie_b, &tenant, &site_mix.id, "pc-mix-b", 0x43).await;

        // Only dev_a has a planned maintenance reboot (`restart_pending` + valid 2h window).
        store_patch_report(
            &world,
            &admin.id,
            &tenant,
            &dev_a,
            &make_patch_report(
                1,
                t_mix_start + 10_000,
                Some(sha_a),
                restart_needed(RestartState::Pending, RestartCause::Ownrmm, t_mix_start + 10_000),
                Some(PatchWindow { start_ms: t_mix_start, end_ms: t_mix_end }),
                vec![install_outcome(
                    new_id().expect("oid"),
                    OutcomeState::RestartPending,
                    t_mix_start + 10_000,
                    Some(sha_a),
                )],
            ),
            t_mix_start + 10_000,
        )
        .await;

        // dev_a drops at `t_mix_drop` (dev_b stays online) -> site is silenced until `t_mix_end`.
        let t_mix_drop = t_mix_start + 240_000;
        world.wall().set_ms(t_mix_drop);
        flush_presence(
            &world,
            &[
                Presence {
                    tenant: tenant.clone(),
                    device: dev_a.clone(),
                    seen_ms: t_mix_drop - 180_000,
                    connected: false,
                },
                Presence { tenant: tenant.clone(), device: dev_b.clone(), seen_ms: t_pg, connected: true },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;
        world.wall().set_ms(t_mix_drop + 120_000);
        assert_eq!(run_delivery_sweep_once(world.state(), &rx).await.delivered, 0, "dev_a alone must stay silenced");

        // 5 minutes later, unplanned dev_b drops at the SAME site -> MUST unsilence and deliver immediately!
        let t_b_drop = t_mix_drop + 300_000;
        world.wall().set_ms(t_b_drop);
        flush_presence(
            &world,
            &[
                Presence { tenant: tenant.clone(), device: dev_a, seen_ms: t_mix_drop - 180_000, connected: false },
                Presence { tenant: tenant.clone(), device: dev_b, seen_ms: t_b_drop - 180_000, connected: false },
            ],
        )
        .await;
        trigger_site_offline_sweep(&world).await;

        let sweep_mix = run_delivery_sweep_once(world.state(), &rx).await;
        let mix_notices = receiver.take();
        assert_eq!(sweep_mix.delivered, 1, "unplanned sibling drop must immediately unsilence site alert");
        assert_eq!(mix_notices.len(), 1);
        assert_eq!(mix_notices[0].1["kind"], "device_offline");
        assert_eq!(mix_notices[0].1["detail"]["offline_device_count"], 2);

        world.stop().await;
    });
}
