//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 11: `AL-12` `event_log_match`
//! monitor wired into `event-log.v1` (`event_log.report` / `event_log.report_ack`) ingestion
//! (`docs/spec/alerting.md`, `AL-1` to `AL-9`, `AL-12`, `AL-19`, `AL-20`; `docs/spec/protocol.md`,
//! `PR-149`, `PR-178` to `PR-181`; `docs/spec/multi-tenancy.md`, `MT-7`, `MT-95`, `MT-131`, `MT-132`;
//! `Q-50`, `Q-110`).

use std::time::{Duration, Instant};

use ownrmm_db::{Hold, Role, TenantScope};
use ownrmm_proto::alert::{
    AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorKind,
    alert_dedup_hash, alert_event_id, alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse, SiteInfo};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::event_log::{
    EVENT_LOG_FEATURE, EventLogMinLevel, EventLogReport, EventLogReportAck, EventLogReportAckStatus,
    EventLogRuleObservation, StaticEventLogWatchSpec,
};
use ownrmm_proto::inventory::{INVENTORY_FEATURE, InventoryTimeSource, ObservationStatus};
use ownrmm_proto::job::START_GRANT_FEATURE;
use ownrmm_proto::policy_report::POLICY_REPORT_FEATURE;
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_heartbeat, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;
use crate::monitor_worker::{
    EventLogReportEvalOutcome, evaluate_event_log_report, evaluate_event_log_report_with_rules,
    run_stale_monitor_sweep_once,
};

const REOPEN_WINDOW_MS: u64 = 1_800_000;
const FLAP_CLEAR_MS: u64 = 1_800_000;
const STALE_AFTER_MS: u64 = 660_000;
const CLOCK_SKEW_MAX_MS: u64 = 300_000;

const CUSTOM_EVENT_LOG_RULES: &[StaticEventLogWatchSpec] = &[
    StaticEventLogWatchSpec {
        rule_key: "system_disk_burst",
        channel: "System",
        event_ids: &[7, 55],
        providers: &["disk", "Ntfs"],
        min_level: EventLogMinLevel::Error,
        match_window_ms: 900_000,
        quiet_recovery_ms: 900_000,
        min_matches: 3,
        severity: AlertSeverity::High,
    },
    StaticEventLogWatchSpec {
        rule_key: "system_flap_probe",
        channel: "System",
        event_ids: &[41],
        providers: &["Microsoft-Windows-Kernel-Power"],
        min_level: EventLogMinLevel::Critical,
        match_window_ms: 900_000,
        quiet_recovery_ms: 300_000,
        min_matches: 2,
        severity: AlertSeverity::Warning,
    },
];

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn event_log_dedup_key(device_id: &Id, rule_key: &str) -> String {
    format!("event_log_match:{device_id}:{}", alert_dedup_hash(rule_key))
}

fn report_id_for(seed: u128) -> Id {
    Id::from_bytes(seed.to_be_bytes())
}

#[expect(clippy::too_many_arguments, reason = "test helper constructs complete EventLogRuleObservation fixtures")]
fn ok_obs(
    rule_key: &str,
    channel: &str,
    window_ms: u64,
    match_count: u32,
    truncated: bool,
    matched_event_ids: Vec<u32>,
    latest_event_ms: Option<u64>,
    latest_record_id: Option<u64>,
    sample_providers: Vec<&str>,
) -> EventLogRuleObservation {
    EventLogRuleObservation {
        rule_key: rule_key.to_owned(),
        channel: channel.to_owned(),
        status: ObservationStatus::Ok,
        window_ms,
        match_count,
        truncated,
        matched_event_ids,
        latest_event_ms,
        latest_record_id,
        sample_providers: sample_providers.into_iter().map(str::to_owned).collect(),
    }
}

async fn connect_event_log_agent(world: &World, device_id: &Id, key: &SigningKey) -> (TestWsClient, u64) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&EVENT_LOG_FEATURE.to_owned()));
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(&[EVENT_LOG_FEATURE])))).await;
    until("event_log agent hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

async fn send_event_log_report(ws: &mut TestWsClient, ws_seq: &mut u64, report: EventLogReport) -> EventLogReportAck {
    let seq = *ws_seq;
    *ws_seq += 1;
    ws.send_agent_frame(seq, None, AgentFrame::EventLogReport(Box::new(report))).await;
    loop {
        let reply = ws.recv_server_frame().await;
        match reply.frame {
            ServerFrame::EventLogReportAck(ack) => {
                assert_eq!(reply.re, Some(seq), "event_log.report_ack must carry matching re={seq}");
                return ack;
            }
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected EventLogReportAck, got {other:?}"),
        }
    }
}

async fn fetch_alerts(world: &World, session: &str, tenant: &Id, query: &str) -> AlertListResponse {
    let path = if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/alerts")
    } else {
        format!("/api/v1/tenants/{tenant}/alerts?{query}")
    };
    let reply = world.call("GET", &path, Some(session), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertListResponse")
}

async fn fetch_alert_detail(world: &World, session: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let path = format!("/api/v1/tenants/{tenant}/alerts/{alert_id}");
    let reply = world.call("GET", &path, Some(session), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

async fn monitor_state_exists(world: &World, tenant: &Id, dedup_key: &str) -> bool {
    let scope =
        TenantScope::for_claimed(&ownrmm_db::cross_tenant::Claimed { tenant: tenant.clone(), id: tenant.clone() })
            .expect("scope");
    let mut tx = scope.begin(&world.state().0.db).await.expect("tx");
    assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
    let exists = tx.lock_monitor_state_by_key(dedup_key).await.expect("lock state").is_some();
    let _ = tx.rollback().await;
    exists
}

#[test]
fn al_12_pr_178_pr_179_p2_6c_event_log_match_exact_thresholds_subthreshold_quiet_recovery_reopen_and_flap() {
    ownrmm_db::testing::run(async {
        let bounds = Bounds { event_log_rules: CUSTOM_EVENT_LOG_RULES, ..roomy_bounds() };
        let Some(world) = World::start(bounds).await else {
            return;
        };
        world.wall().stop();
        let admin = world.operator("el-admin", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Event Log Threshold Clinic").await;
        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x71).await;
        let (mut ws, mut ws_seq) = connect_event_log_agent(&world, &dev_id, &key).await;

        let burst_key = event_log_dedup_key(&dev_id, "system_disk_burst");
        let flap_key = event_log_dedup_key(&dev_id, "system_flap_probe");
        let mut seq_num: u64 = 1;
        let mut rid_seed: u128 = 0x1000;

        // 1. Healthy (`0`) and SubThreshold (`1`, `2 = min_matches - 1`) allocate ZERO idle monitor_states rows
        //    and open ZERO alerts (`AL-12`).
        for count in [0u32, 1, 2] {
            world.wall().advance_ms(60_000);
            let t = world.now_ms();
            rid_seed += 1;
            let report = EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "System",
                    900_000,
                    count,
                    false,
                    if count > 0 { vec![7] } else { Vec::new() },
                    if count > 0 { Some(t - 1_000) } else { None },
                    if count > 0 { Some(100 + u64::from(count)) } else { None },
                    if count > 0 { vec!["disk"] } else { Vec::new() },
                )],
            };
            seq_num += 1;
            let ack = send_event_log_report(&mut ws, &mut ws_seq, report).await;
            assert_eq!(ack.status, EventLogReportAckStatus::Accepted);
            assert!(
                !monitor_state_exists(&world, &tenant, &burst_key).await,
                "count={count} below min_matches=3 must not allocate idle monitor_states row"
            );
            assert!(fetch_alerts(&world, &sa, &tenant, "kind=event_log_match").await.alerts.is_empty());
        }

        // 2. Exact threshold (`match_count == 3 == min_matches`): opens immediately at High (`AL-12`).
        world.wall().advance_ms(60_000);
        let t_open = world.now_ms();
        rid_seed += 1;
        let ack_open = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_open,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "SYSTEM", // ASCII case-insensitive channel match
                    900_000,
                    3,
                    false,
                    vec![7, 55],
                    Some(t_open - 500),
                    Some(501),
                    vec!["Ntfs", "disk"],
                )],
            },
        )
        .await;
        seq_num += 1;
        assert_eq!(ack_open.status, EventLogReportAckStatus::Accepted);

        let list = fetch_alerts(&world, &sa, &tenant, "kind=event_log_match").await;
        assert_eq!(list.alerts.len(), 1);
        let alert_id_1 = alert_incident_id(&tenant, &burst_key, 1);
        assert_eq!(list.alerts[0].id, alert_id_1);
        assert_eq!(list.alerts[0].kind, MonitorKind::EventLogMatch.as_str());
        assert_eq!(list.alerts[0].severity, AlertSeverity::High);
        assert_eq!(list.alerts[0].state, AlertState::Open);
        assert_eq!(list.alerts[0].occurrences, 1);

        let det = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det.detail["rule_key"], "system_disk_burst");
        assert_eq!(det.detail["channel"], "System");
        assert_eq!(det.detail["match_count"], 3);
        assert_eq!(det.detail["min_matches"], 3);
        assert_eq!(det.detail["match_window_ms"], 900_000);
        assert_eq!(det.detail["truncated"], false);
        assert_eq!(det.detail["matched_event_ids"], sjson!([7, 55]));
        assert_eq!(det.detail["latest_event_ms"], t_open - 500);
        assert_eq!(det.detail["latest_record_id"], 501);
        assert_eq!(det.detail["sample_providers"], sjson!(["Ntfs", "disk"]));
        assert!(det.detail.get("message").is_none(), "AL-2: zero raw event message text");

        // 3. `min_matches + 1` (`4`) updates active incident in place (`occurrences == 2`).
        world.wall().advance_ms(300_000);
        let t_bump = world.now_ms();
        rid_seed += 1;
        let ack_bump = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_bump,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "System",
                    900_000,
                    4,
                    false,
                    vec![7, 55],
                    Some(t_bump - 100),
                    Some(509),
                    vec!["disk"],
                )],
            },
        )
        .await;
        seq_num += 1;
        assert_eq!(ack_bump.status, EventLogReportAckStatus::Accepted);
        let det_bump = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_bump.alert.occurrences, 2);
        assert_eq!(det_bump.detail["match_count"], 4);

        // 4. Quiet-window recovery interrupted by SubThreshold (`match_count = 2`), then exact `899_999` ms
        //    (still open) vs `900_000` ms (resolves with `EventKind::Resolved` + `StaleQuietWindow`, `AL-12`).
        for (step_ms, count) in [(300_000u64, 0u32), (300_000, 0), (300_000, 2)] {
            world.wall().advance_ms(step_ms);
            let t = world.now_ms();
            rid_seed += 1;
            let ack = send_event_log_report(
                &mut ws,
                &mut ws_seq,
                EventLogReport {
                    report_id: report_id_for(rid_seed),
                    sequence: seq_num,
                    collected_at_ms: t,
                    time_source: InventoryTimeSource::ServerEstimate,
                    observations: vec![ok_obs(
                        "system_disk_burst",
                        "System",
                        900_000,
                        count,
                        false,
                        vec![],
                        None,
                        None,
                        vec![],
                    )],
                },
            )
            .await;
            seq_num += 1;
            assert_eq!(ack.status, EventLogReportAckStatus::Accepted);
        }
        // SubThreshold canceled partial quiet recovery — alert MUST remain Open!
        assert_eq!(fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await.alert.state, AlertState::Open);

        // Now drive a clean quiet window: first zero at T_q0, fresh zeros at +300s, +600s, +899_999ms (still open),
        // then +900_000ms (resolves!).
        world.wall().advance_ms(60_000);
        let t_q0 = world.now_ms();
        for &offset_ms in &[0u64, 300_000, 600_000, 899_999] {
            world.wall().set_ms(t_q0 + offset_ms);
            rid_seed += 1;
            let ack = send_event_log_report(
                &mut ws,
                &mut ws_seq,
                EventLogReport {
                    report_id: report_id_for(rid_seed),
                    sequence: seq_num,
                    collected_at_ms: t_q0 + offset_ms,
                    time_source: InventoryTimeSource::ServerEstimate,
                    observations: vec![ok_obs(
                        "system_disk_burst",
                        "System",
                        900_000,
                        0,
                        false,
                        vec![],
                        None,
                        None,
                        vec![],
                    )],
                },
            )
            .await;
            seq_num += 1;
            assert_eq!(ack.status, EventLogReportAckStatus::Accepted);
            assert_eq!(
                fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await.alert.state,
                AlertState::Open,
                "offset {offset_ms} < 900_000 ms must stay Open"
            );
        }

        let t_resolved_1 = t_q0 + 900_000;
        world.wall().set_ms(t_resolved_1);
        rid_seed += 1;
        let ack_res = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_resolved_1,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "System",
                    900_000,
                    0,
                    false,
                    vec![],
                    None,
                    None,
                    vec![],
                )],
            },
        )
        .await;
        seq_num += 1;
        assert_eq!(ack_res.status, EventLogReportAckStatus::Accepted);

        let det_res = fetch_alert_detail(&world, &sa, &tenant, &alert_id_1).await;
        assert_eq!(det_res.alert.state, AlertState::Resolved);
        assert_eq!(det_res.alert.resolved_reason, Some(AlertResolvedReason::StaleQuietWindow));
        assert_eq!(det_res.events[0].event_kind, AlertEventKind::Resolved);
        assert!(det_res.events[0].notify_eligible, "AL-12 quiet-window resolution is notify-eligible");

        // 5. Reopen boundary: exact `resolved_at + 1_800_000` reopens `alert_id_1`; `resolved_at + 1_800_001`
        //    opens brand-new `alert_id_2`.
        let t_reopen = t_resolved_1 + REOPEN_WINDOW_MS;
        world.wall().set_ms(t_reopen);
        rid_seed += 1;
        let _ = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_reopen,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "System",
                    900_000,
                    3,
                    false,
                    vec![7],
                    Some(t_reopen),
                    Some(600),
                    vec!["disk"],
                )],
            },
        )
        .await;
        seq_num += 1;
        let sa_fresh = world.session(&admin).await;
        let det_reopen = fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await;
        assert_eq!(det_reopen.alert.state, AlertState::Open);
        assert_eq!(det_reopen.events[0].event_kind, AlertEventKind::Reopened);

        // Resolve again, then trip 1 ms AFTER `REOPEN_WINDOW_MS`.
        let t_q2 = t_reopen + 60_000;
        for &offset_ms in &[0u64, 300_000, 600_000, 900_000] {
            world.wall().set_ms(t_q2 + offset_ms);
            rid_seed += 1;
            let _ = send_event_log_report(
                &mut ws,
                &mut ws_seq,
                EventLogReport {
                    report_id: report_id_for(rid_seed),
                    sequence: seq_num,
                    collected_at_ms: t_q2 + offset_ms,
                    time_source: InventoryTimeSource::ServerEstimate,
                    observations: vec![ok_obs(
                        "system_disk_burst",
                        "System",
                        900_000,
                        0,
                        false,
                        vec![],
                        None,
                        None,
                        vec![],
                    )],
                },
            )
            .await;
            seq_num += 1;
        }
        let t_resolved_2 = t_q2 + 900_000;
        assert_eq!(fetch_alert_detail(&world, &sa_fresh, &tenant, &alert_id_1).await.alert.state, AlertState::Resolved);

        let t_new_inc = t_resolved_2 + REOPEN_WINDOW_MS + 1;
        world.wall().set_ms(t_new_inc);
        rid_seed += 1;
        let _ = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_new_inc,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_burst",
                    "System",
                    900_000,
                    3,
                    false,
                    vec![7],
                    Some(t_new_inc),
                    Some(700),
                    vec!["disk"],
                )],
            },
        )
        .await;
        seq_num += 1;
        let sa_fresh2 = world.session(&admin).await;
        let alert_id_2 = alert_incident_id(&tenant, &burst_key, 2);
        let det_2 = fetch_alert_detail(&world, &sa_fresh2, &tenant, &alert_id_2).await;
        assert_eq!(det_2.alert.state, AlertState::Open);
        assert_eq!(det_2.events[0].event_kind, AlertEventKind::Opened);

        // 6. Flap suppression (`4` transitions in `60 m`, `SubThreshold` breaks stability, `30 m` clear +/- 1 ms)
        //    on `system_flap_probe` (`quiet_recovery_ms = 300_000`, `min_matches = 2`).
        let mut t_flap = t_new_inc + 60_000;
        let flap_alert_id = alert_incident_id(&tenant, &flap_key, 1);
        let send_flap = |count: u32, ts: u64, seq_n: u64, r_seed: u128| EventLogReport {
            report_id: report_id_for(r_seed),
            sequence: seq_n,
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            observations: vec![ok_obs(
                "system_flap_probe",
                "System",
                900_000,
                count,
                false,
                vec![],
                None,
                None,
                vec![],
            )],
        };

        // Fail -> Healthy(start) -> Healthy(+300s resolves, 2 transitions) -> Fail(reopen, 3) -> Healthy(start) ->
        // Healthy(+300s resolves, 4 -> flapping!) -> Fail(reopen while flapping, suppressed!)
        let flap_steps: &[(u64, u32)] = &[
            (0, 2),       // t+0s: Open (transition 1)
            (60_000, 0),  // t+60s: Healthy (start quiet recovery)
            (300_000, 0), // t+360s: Healthy (+300s quiet -> Resolved, transition 2)
            (60_000, 2),  // t+420s: Failing (Reopened, transition 3)
            (60_000, 0),  // t+480s: Healthy (start quiet recovery)
            (300_000, 0), // t+780s: Healthy (+300s quiet -> transition 4 -> FLAPPING! Held open until stable)
        ];
        for &(dt, count) in flap_steps {
            t_flap += dt;
            world.wall().set_ms(t_flap);
            rid_seed += 1;
            let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(count, t_flap, seq_num, rid_seed)).await;
            seq_num += 1;
        }
        let det_flapping = fetch_alert_detail(&world, &sa_fresh2, &tenant, &flap_alert_id).await;
        assert!(det_flapping.alert.flapping, "4 transitions inside 60 min must enter flapping");
        assert_eq!(det_flapping.alert.state, AlertState::Open, "flapping holds alert open until stable");
        assert_eq!(det_flapping.events[0].event_kind, AlertEventKind::FlappingSuppressed);

        // Advance 10 min of Healthy, then inject `SubThreshold` (`count = 1`) -> MUST break stability!
        for _ in 0..2 {
            t_flap += 300_000;
            world.wall().set_ms(t_flap);
            rid_seed += 1;
            let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(0, t_flap, seq_num, rid_seed)).await;
            seq_num += 1;
        }
        t_flap += 300_000;
        world.wall().set_ms(t_flap);
        rid_seed += 1;
        let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(1, t_flap, seq_num, rid_seed)).await;
        seq_num += 1;

        // First Healthy sample after SubThreshold starts the 30-min continuous healthy stability clock (`t_healthy_base`).
        t_flap += 300_000;
        let t_healthy_base = t_flap;
        world.wall().set_ms(t_healthy_base);
        rid_seed += 1;
        let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(0, t_healthy_base, seq_num, rid_seed)).await;
        seq_num += 1;
        // Sign in a fresh session here so it stays well within the 60-minute idle limit at both +/- 1 ms checks.
        let sa_flap = world.session(&admin).await;

        // Feed fresh Healthy samples every 300 s up to `t_healthy_base + 1_799_999` (1 ms short of 30 m):
        // must STILL be flapping (proving SubThreshold broke the prior stability run)!
        for &offset in &[300_000u64, 600_000, 900_000, 1_200_000, 1_500_000, FLAP_CLEAR_MS - 1] {
            t_flap = t_healthy_base + offset;
            world.wall().set_ms(t_flap);
            rid_seed += 1;
            let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(0, t_flap, seq_num, rid_seed)).await;
            seq_num += 1;
        }
        let det_before_clear = fetch_alert_detail(&world, &sa_flap, &tenant, &flap_alert_id).await;
        assert!(det_before_clear.alert.flapping, "1 ms before 30 min stability must remain flapping");
        assert_eq!(det_before_clear.alert.state, AlertState::Open);

        // Exact `t_healthy_base + 1_800_000`: clears flapping AND resolves with `StaleQuietWindow`!
        t_flap = t_healthy_base + FLAP_CLEAR_MS;
        world.wall().set_ms(t_flap);
        rid_seed += 1;
        let _ = send_event_log_report(&mut ws, &mut ws_seq, send_flap(0, t_flap, seq_num, rid_seed)).await;

        let det_cleared = fetch_alert_detail(&world, &sa_flap, &tenant, &flap_alert_id).await;
        assert!(!det_cleared.alert.flapping, "exact 30 min healthy stability must clear flapping");
        assert_eq!(det_cleared.alert.state, AlertState::Resolved);
        assert_eq!(det_cleared.alert.resolved_reason, Some(AlertResolvedReason::StaleQuietWindow));
        assert!(det_cleared.events.iter().any(|e| e.event_kind == AlertEventKind::FlapCleared));

        drop(ws);
        world.stop().await;
    });
}

#[test]
fn al_2_al_4_al_8_al_9_al_12_pr_179_p2_6c_event_log_replay_restart_stale_ack_site_move_and_fail_closed() {
    ownrmm_db::testing::run(async {
        let bounds = roomy_bounds();
        let Some(mut world) = World::start(bounds).await else {
            return;
        };
        world.wall().stop();
        // Anchor test wall clock 1 hour behind PostgreSQL `now()` so `app.x_due_stale_monitors` (`stale_due_at <= now()`)
        // claims monitor rows deterministically at exact Rust wall-clock boundaries (`AL-8`).
        let base_ms = world.now_ms().saturating_sub(3_600_000);
        world.wall().set_ms(base_ms);
        let admin = world.operator("el-admin-2", true).await;
        let tech = world.operator("el-tech-2", false).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Event Log Replay Clinic").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_sess = world.session(&tech).await;

        let site2_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/sites"), Some(&sa), Some(r#"{"name":"Branch"}"#))
            .await;
        assert_eq!(site2_r.status, 201);
        let site2: SiteInfo = serde_json::from_slice(&site2_r.body).expect("SiteInfo");

        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x72).await;
        let (mut ws, mut ws_seq) = connect_event_log_agent(&world, &dev_id, &key).await;

        let disk_key = event_log_dedup_key(&dev_id, "system_disk_errors");
        let bugcheck_key = event_log_dedup_key(&dev_id, "system_bugcheck");
        let shutdown_key = event_log_dedup_key(&dev_id, "system_unexpected_shutdown");
        let mut seq_num: u64 = 1;
        let mut rid_seed: u128 = 0x2000;

        // 1. Fail-closed skips: `DeviceWallClock`, non-`Ok` statuses, mismatched channel, mismatched window_ms
        //    (`899_999` and `900_001`), unknown `rule_key`, and future clock skew (`+300_001` ms):
        //    ALL accepted with ZERO `monitor_states` rows and ZERO alerts!
        let t0 = world.now_ms();
        let fail_closed_reports = vec![
            // DeviceWallClock
            EventLogReport {
                report_id: report_id_for(rid_seed + 1),
                sequence: seq_num,
                collected_at_ms: t0,
                time_source: InventoryTimeSource::DeviceWallClock,
                observations: vec![ok_obs(
                    "system_disk_errors",
                    "System",
                    900_000,
                    5,
                    false,
                    vec![7],
                    Some(t0),
                    Some(1),
                    vec!["disk"],
                )],
            },
            // Non-Ok statuses + mismatched channel + mismatched window_ms + unknown rule_key
            EventLogReport {
                report_id: report_id_for(rid_seed + 2),
                sequence: seq_num + 1,
                collected_at_ms: t0,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![
                    EventLogRuleObservation {
                        rule_key: "system_disk_errors".to_owned(),
                        channel: "System".to_owned(),
                        status: ObservationStatus::Partial,
                        window_ms: 900_000,
                        match_count: 0,
                        truncated: false,
                        matched_event_ids: vec![],
                        latest_event_ms: None,
                        latest_record_id: None,
                        sample_providers: vec![],
                    },
                    ok_obs(
                        "system_bugcheck",
                        "Application",
                        900_000,
                        5,
                        false,
                        vec![1001],
                        Some(t0),
                        Some(2),
                        vec!["BugCheck"],
                    ),
                    ok_obs(
                        "system_unexpected_shutdown",
                        "System",
                        899_999,
                        5,
                        false,
                        vec![41],
                        Some(t0),
                        Some(3),
                        vec!["Kernel"],
                    ),
                    ok_obs(
                        "unconfigured_rule_key",
                        "System",
                        900_000,
                        5,
                        false,
                        vec![99],
                        Some(t0),
                        Some(4),
                        vec!["Evil<script>"],
                    ),
                ],
            },
            // Window_ms = 900_001
            EventLogReport {
                report_id: report_id_for(rid_seed + 3),
                sequence: seq_num + 2,
                collected_at_ms: t0,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_errors",
                    "System",
                    900_001,
                    5,
                    false,
                    vec![7],
                    Some(t0),
                    Some(5),
                    vec!["disk"],
                )],
            },
            // Clock skew +300_001 ms (1 ms past allowed skew) -> IgnoredStale
            EventLogReport {
                report_id: report_id_for(rid_seed + 4),
                sequence: seq_num + 3,
                collected_at_ms: t0 + CLOCK_SKEW_MAX_MS + 1,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_errors",
                    "System",
                    900_000,
                    5,
                    false,
                    vec![7],
                    Some(t0),
                    Some(6),
                    vec!["disk"],
                )],
            },
        ];
        seq_num += fail_closed_reports.len() as u64;
        rid_seed += 10;
        for rep in fail_closed_reports {
            let ack = send_event_log_report(&mut ws, &mut ws_seq, rep).await;
            assert_eq!(ack.status, EventLogReportAckStatus::Accepted);
        }
        assert!(fetch_alerts(&world, &sa, &tenant, "kind=event_log_match").await.alerts.is_empty());
        assert!(!monitor_state_exists(&world, &tenant, &disk_key).await);
        assert!(!monitor_state_exists(&world, &tenant, &bugcheck_key).await);
        assert!(!monitor_state_exists(&world, &tenant, &shutdown_key).await);

        // 2. Exact `+300_000 ms` clock skew + storm truncation (`truncated = true` with `match_count >= min_matches`)
        //    + sibling unallocated healthy rule (`system_bugcheck` = 0):
        //    First send -> `Accepted`; exact replay -> `Duplicate` (even with unallocated healthy sibling rule!).
        rid_seed += 1;
        let storm_report = EventLogReport {
            report_id: report_id_for(rid_seed),
            sequence: seq_num,
            collected_at_ms: t0 + CLOCK_SKEW_MAX_MS,
            time_source: InventoryTimeSource::ServerEstimate,
            observations: vec![
                ok_obs(
                    "system_disk_errors",
                    "System",
                    900_000,
                    1_000,
                    true,
                    vec![7, 55],
                    Some(t0),
                    Some(999),
                    vec!["<script>alert(1)</script>", "disk"],
                ),
                ok_obs("system_bugcheck", "System", 900_000, 0, false, vec![], None, None, vec![]),
            ],
        };
        seq_num += 1;
        let ack_storm = send_event_log_report(&mut ws, &mut ws_seq, storm_report.clone()).await;
        assert_eq!(ack_storm.status, EventLogReportAckStatus::Accepted);

        let disk_alert_id = alert_incident_id(&tenant, &disk_key, 1);
        let det_storm = fetch_alert_detail(&world, &sa, &tenant, &disk_alert_id).await;
        assert_eq!(det_storm.alert.state, AlertState::Open);
        assert_eq!(det_storm.alert.severity, AlertSeverity::High);
        assert_eq!(det_storm.alert.occurrences, 1);
        assert_eq!(det_storm.detail["truncated"], true);
        let stable_event_id = det_storm.alert.last_event_id.clone().expect("event id");
        assert_eq!(stable_event_id, alert_event_id(&tenant, &disk_alert_id, 1));
        assert!(!monitor_state_exists(&world, &tenant, &bugcheck_key).await, "healthy sibling stays unallocated");

        // Exact replay over WS -> MUST return `Duplicate`, zero extra occurrences, identical `alert_event_id`!
        let ack_dup = send_event_log_report(&mut ws, &mut ws_seq, storm_report.clone()).await;
        assert_eq!(
            ack_dup.status,
            EventLogReportAckStatus::Duplicate,
            "multi-rule replay with healthy sibling must return Duplicate"
        );
        let det_after_dup = fetch_alert_detail(&world, &sa, &tenant, &disk_alert_id).await;
        assert_eq!(det_after_dup.alert.occurrences, 1);
        assert_eq!(det_after_dup.alert.last_event_id, Some(stable_event_id.clone()));

        // 3. Simulated mid-loop crash + real server restart replay (`AL-4.3`):
        //    Commit Rule A (`system_disk_errors`) only, restart server, then replay full report containing BOTH
        //    Rule A and Rule B (`system_bugcheck` failing) -> Rule A hits duplicate, Rule B writes (`Accepted`),
        //    then replaying once more returns `Duplicate` with bit-for-bit stable `alert_event_id`s!
        let t_crash = t0 + CLOCK_SKEW_MAX_MS + 60_000;
        world.wall().set_ms(t_crash);
        rid_seed += 1;
        let crash_report = EventLogReport {
            report_id: report_id_for(rid_seed),
            sequence: seq_num,
            collected_at_ms: t_crash,
            time_source: InventoryTimeSource::ServerEstimate,
            observations: vec![
                ok_obs(
                    "system_disk_errors",
                    "System",
                    900_000,
                    2,
                    false,
                    vec![7],
                    Some(t_crash),
                    Some(1001),
                    vec!["disk"],
                ),
                ok_obs(
                    "system_bugcheck",
                    "System",
                    900_000,
                    1,
                    false,
                    vec![1001],
                    Some(t_crash),
                    Some(1002),
                    vec!["BugCheck"],
                ),
            ],
        };
        seq_num += 1;
        let only_disk_rule = vec![ownrmm_proto::event_log::DEFAULT_EVENT_LOG_WATCH_SPECS[0].to_owned_spec()];
        let pre_crash = evaluate_event_log_report_with_rules(
            world.state(),
            &tenant,
            &dev_id,
            &crash_report,
            &only_disk_rule,
            t_crash,
        )
        .await
        .expect("pre-crash partial commit");
        assert!(matches!(pre_crash, EventLogReportEvalOutcome::Evaluated { wrote: 1, .. }));

        // Restart real server!
        drop(ws);
        world = world.restart_with_builtins(bounds, ownrmm_policy::DefenderBuiltins::default()).await;
        world.wall().stop();
        world.wall().set_ms(t_crash);
        let (mut ws, mut ws_seq) = connect_event_log_agent(&world, &dev_id, &key).await;

        let ack_catchup = send_event_log_report(&mut ws, &mut ws_seq, crash_report.clone()).await;
        assert_eq!(
            ack_catchup.status,
            EventLogReportAckStatus::Accepted,
            "mid-loop crash catch-up writes Rule B -> Accepted"
        );
        let ack_post_restart_dup = send_event_log_report(&mut ws, &mut ws_seq, crash_report).await;
        assert_eq!(
            ack_post_restart_dup.status,
            EventLogReportAckStatus::Duplicate,
            "second replay after catch-up -> Duplicate"
        );

        let sa2 = world.session(&admin).await;
        let tech2 = world.session(&tech).await;
        let bugcheck_alert_id = alert_incident_id(&tenant, &bugcheck_key, 1);
        let det_disk_post = fetch_alert_detail(&world, &sa2, &tenant, &disk_alert_id).await;
        assert_eq!(det_disk_post.alert.occurrences, 2, "Rule A must not double-count on catch-up");
        let det_bug_post = fetch_alert_detail(&world, &sa2, &tenant, &bugcheck_alert_id).await;
        assert_eq!(det_bug_post.alert.occurrences, 1);
        assert_eq!(det_bug_post.alert.last_event_id, Some(alert_event_id(&tenant, &bugcheck_alert_id, 1)));

        // 4. Exact `stale_after_ms` (`660_000` ms) via `StaleMonitorSweeper` (`AL-8`, `Q-50`):
        //    659_999 ms -> still fresh; 660_000 ms -> `observation_stale = true` without falsely resolving!
        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);
        world.wall().set_ms(t_crash + STALE_AFTER_MS - 1);
        let before_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep before");
        assert_eq!(before_sweep.expired, 0);
        let det_before_stale = fetch_alert_detail(&world, &sa2, &tenant, &disk_alert_id).await;
        assert!(!det_before_stale.alert.observation_stale, "659_999 ms must not be stale yet");

        let t_stale = t_crash + STALE_AFTER_MS;
        world.wall().set_ms(t_stale);
        let after_sweep = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("sweep after");
        assert!(after_sweep.marked_stale >= 2, "both open event_log_match monitors must be swept stale at 660_000 ms");
        let det_stale = fetch_alert_detail(&world, &sa2, &tenant, &disk_alert_id).await;
        assert!(det_stale.alert.observation_stale, "exact 660_000 ms must mark observation_stale = true");
        assert_eq!(det_stale.alert.state, AlertState::Open, "Q-50: silence must NEVER falsely resolve");
        assert_eq!(det_stale.alert.effective_status, AlertEffectiveStatus::Open);
        assert_eq!(det_stale.events[0].event_kind, AlertEventKind::StaleMarked);

        // Fresh checkpoint clears `observation_stale` (`StaleCleared`).
        let t_fresh = t_stale + 10_000;
        world.wall().set_ms(t_fresh);
        rid_seed += 1;
        let _ = send_event_log_report(
            &mut ws,
            &mut ws_seq,
            EventLogReport {
                report_id: report_id_for(rid_seed),
                sequence: seq_num,
                collected_at_ms: t_fresh,
                time_source: InventoryTimeSource::ServerEstimate,
                observations: vec![ok_obs(
                    "system_disk_errors",
                    "System",
                    900_000,
                    1,
                    false,
                    vec![7],
                    Some(t_fresh),
                    Some(1050),
                    vec!["disk"],
                )],
            },
        )
        .await;
        seq_num += 1;
        let det_fresh = fetch_alert_detail(&world, &sa2, &tenant, &disk_alert_id).await;
        assert!(!det_fresh.alert.observation_stale);
        assert_eq!(det_fresh.events[0].event_kind, AlertEventKind::StaleCleared);

        // 5. Operator acknowledgement (`AL-9`, tenant audit) + quiet-window recovery preserving ack +
        //    live site move updating `site_id` on new incident!
        let ack_http = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{disk_alert_id}/acknowledge"),
                Some(&tech2),
                Some(r#"{"note":"Inspecting failing NVMe controller"}"#),
            )
            .await;
        assert_eq!(ack_http.status, 200, "acknowledge event_log_match: {}", ack_http.text());
        let acked: AcknowledgeAlertResponse = serde_json::from_slice(&ack_http.body).expect("AcknowledgeAlertResponse");
        assert_eq!(acked.alert.state, AlertState::Acknowledged);
        assert!(actions(&world.tenant_audit(&tenant, &admin).await).contains(&"alert.acknowledge"));

        // Move device to Branch site.
        let sa3 = world.session(&admin).await;
        let move_body = serde_json::to_string(&sjson!({
            "site_id": site2.id.to_string(),
            "ring": "standard",
            "tag_ids": [],
            "base_tenant_revision": 0,
            "base_global_version": 0,
        }))
        .expect("move body");
        let move_r = world
            .call("PUT", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/placement"), Some(&sa3), Some(&move_body))
            .await;
        assert_eq!(move_r.status, 200, "move device: {}", move_r.text());

        // Quiet-window recovery resolves acknowledged `disk_alert_id` while preserving ack metadata, AND new
        // `system_unexpected_shutdown` incident carries live `site_id == Some(site2.id)`!
        let t_q_start = t_fresh + 60_000;
        for &offset in &[0u64, 300_000, 600_000, 900_000] {
            world.wall().set_ms(t_q_start + offset);
            rid_seed += 1;
            let _ = send_event_log_report(
                &mut ws,
                &mut ws_seq,
                EventLogReport {
                    report_id: report_id_for(rid_seed),
                    sequence: seq_num,
                    collected_at_ms: t_q_start + offset,
                    time_source: InventoryTimeSource::ServerEstimate,
                    observations: vec![
                        ok_obs("system_disk_errors", "System", 900_000, 0, false, vec![], None, None, vec![]),
                        ok_obs(
                            "system_unexpected_shutdown",
                            "System",
                            900_000,
                            if offset == 900_000 { 1 } else { 0 },
                            false,
                            if offset == 900_000 { vec![41] } else { vec![] },
                            if offset == 900_000 { Some(t_q_start + offset) } else { None },
                            if offset == 900_000 { Some(2001) } else { None },
                            if offset == 900_000 { vec!["Microsoft-Windows-Kernel-Power"] } else { vec![] },
                        ),
                    ],
                },
            )
            .await;
            seq_num += 1;
        }

        let det_disk_res = fetch_alert_detail(&world, &sa3, &tenant, &disk_alert_id).await;
        assert_eq!(det_disk_res.alert.state, AlertState::Resolved);
        assert_eq!(det_disk_res.alert.resolved_reason, Some(AlertResolvedReason::StaleQuietWindow));
        assert_eq!(det_disk_res.alert.acknowledged_by, Some(tech.id.clone()));
        assert_eq!(det_disk_res.acknowledged_note.as_deref(), Some("Inspecting failing NVMe controller"));

        let shutdown_alert_id = alert_incident_id(&tenant, &shutdown_key, 1);
        let det_shutdown = fetch_alert_detail(&world, &sa3, &tenant, &shutdown_alert_id).await;
        assert_eq!(det_shutdown.alert.site_id, Some(site2.id.clone()), "live site_id must reflect moved site");

        // 6. `AL-2` log hygiene: zero untrusted endpoint strings in server logs.
        let log_lines = world.server.log.lines();
        for needle in ["<script>", "Evil<script>", "unconfigured_rule_key"] {
            assert!(
                !log_lines.iter().any(|line| line.contains(needle)),
                "untrusted event-log text {needle:?} must never appear in server logs"
            );
        }

        drop(tech_sess);
        drop(ws);
        world.stop().await;
    });
}

#[test]
fn pr_149_pr_179_pr_181_al_12_p2_6c_event_log_peer_compatibility_archived_tenant_and_revoked_device() {
    ownrmm_db::testing::run(async {
        // Direction 1: Old agent (omits `event-log.v1`) + New server (announces `event-log.v1`).
        let Some(world) = World::start(roomy_bounds()).await else {
            return;
        };
        world.wall().stop();
        let admin = world.operator("el-compat-admin", true).await;
        let sa = world.session(&admin).await;
        let tenant = world.tenant(&sa, "Event Log Compat Clinic").await;
        let (dev_id, key) = enroll_device(&world, &sa, &tenant, "HQ", 0x73).await;

        let mut ws_old_agent =
            TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let welcome = ws_old_agent.authenticate(&dev_id, &key, world.now_ms()).await;
        assert!(welcome.features.contains(&EVENT_LOG_FEATURE.to_owned()));
        // Old agent omits `event-log.v1` from `hello.features`.
        ws_old_agent
            .send_agent_frame(
                1,
                None,
                AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE, INVENTORY_FEATURE]))),
            )
            .await;
        until("old agent hello registered", || {
            world.state().0.channels.connection_info(&dev_id).is_some_and(|i| i.hello_received)
        })
        .await;

        // Unsolicited `event_log.report` -> `error(not_allowed)`, connection stays open, heartbeat still works!
        let report = EventLogReport {
            report_id: report_id_for(0x3001),
            sequence: 1,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            observations: vec![ok_obs(
                "system_disk_errors",
                "System",
                900_000,
                5,
                false,
                vec![7],
                Some(world.now_ms()),
                Some(1),
                vec!["disk"],
            )],
        };
        ws_old_agent.send_agent_frame(2, None, AgentFrame::EventLogReport(Box::new(report.clone()))).await;
        let err_reply = loop {
            let f = ws_old_agent.recv_server_frame().await;
            if matches!(f.frame, ServerFrame::PolicySet(_)) {
                continue;
            }
            break f;
        };
        assert_eq!(err_reply.re, Some(2));
        match err_reply.frame {
            ServerFrame::Error(e) => assert_eq!(e.code, ErrorFrame::NOT_ALLOWED),
            other => panic!("expected Error(not_allowed), got {other:?}"),
        }
        ws_old_agent.send_agent_frame(3, None, AgentFrame::Heartbeat(sample_heartbeat(world.now_ms()))).await;
        let hb_reply = loop {
            let f = ws_old_agent.recv_server_frame().await;
            if matches!(f.frame, ServerFrame::PolicySet(_)) {
                continue;
            }
            break f;
        };
        assert_eq!(hb_reply.re, Some(3));
        assert!(matches!(hb_reply.frame, ServerFrame::HeartbeatAck(_)));
        assert!(fetch_alerts(&world, &sa, &tenant, "kind=event_log_match").await.alerts.is_empty());
        drop(ws_old_agent);

        // Revoked device exclusion (even for `DeviceWallClock` or unknown-rule reports per Q-87!).
        let rev_r = world
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_id}/revoke"), Some(&sa), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200);
        let wall_clock_report = EventLogReport {
            report_id: report_id_for(0x3002),
            sequence: 2,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::DeviceWallClock,
            observations: vec![ok_obs("unknown_rule", "System", 900_000, 1, false, vec![], None, None, vec![])],
        };
        let rev_out = evaluate_event_log_report(world.state(), &tenant, &dev_id, &wall_clock_report, world.now_ms())
            .await
            .expect("revoked eval");
        assert_eq!(rev_out, EventLogReportEvalOutcome::DeviceRevoked);

        // Archived tenant exclusion (even for `DeviceWallClock` or unknown-rule reports per Q-87!).
        let tenant_arch = world.tenant(&sa, "Event Log Archived Clinic").await;
        let (dev_arch, key_arch) = enroll_device(&world, &sa, &tenant_arch, "HQ", 0x74).await;
        let (ws_arch, _seq_arch) = connect_event_log_agent(&world, &dev_arch, &key_arch).await;
        let sa_step = world.session(&admin).await;
        let arch_r =
            world.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step), Some("{}")).await;
        assert_eq!(arch_r.status, 200);
        until("archived tenant channel closed", || world.state().0.channels.connection_info(&dev_arch).is_none()).await;
        drop(ws_arch);

        let arch_out =
            evaluate_event_log_report(world.state(), &tenant_arch, &dev_arch, &wall_clock_report, world.now_ms())
                .await
                .expect("archived eval");
        assert_eq!(arch_out, EventLogReportEvalOutcome::TenantArchived);
        assert!(fetch_alerts(&world, &sa_step, &tenant_arch, "").await.alerts.is_empty());
        world.stop().await;

        // Direction 2: New agent (announces `event-log.v1`) + Old server (omits `event-log.v1`).
        let old_bounds = Bounds {
            channel_features: &[START_GRANT_FEATURE, INVENTORY_FEATURE, POLICY_REPORT_FEATURE],
            ..roomy_bounds()
        };
        let Some(old_world) = World::start(old_bounds).await else {
            return;
        };
        old_world.wall().stop();
        let old_admin = old_world.operator("el-old-admin", true).await;
        let old_sa = old_world.session(&old_admin).await;
        let old_tenant = old_world.tenant(&old_sa, "Old Server Clinic").await;
        let (old_dev, old_key) = enroll_device(&old_world, &old_sa, &old_tenant, "HQ", 0x75).await;

        let mut ws_new_agent =
            TestWsClient::connect(old_world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let old_welcome = ws_new_agent.authenticate(&old_dev, &old_key, old_world.now_ms()).await;
        assert!(!old_welcome.features.contains(&EVENT_LOG_FEATURE.to_owned()));
        ws_new_agent
            .send_agent_frame(
                1,
                None,
                AgentFrame::Hello(Box::new(sample_hello(&[START_GRANT_FEATURE, EVENT_LOG_FEATURE]))),
            )
            .await;
        until("new agent hello registered on old server", || {
            old_world.state().0.channels.connection_info(&old_dev).is_some_and(|i| i.hello_received)
        })
        .await;
        let info = old_world.state().0.channels.connection_info(&old_dev).expect("info");
        assert!(!info.negotiated_features.contains(EVENT_LOG_FEATURE));

        // Sending `event_log.report` to an old server is refused with `error(not_allowed)` while heartbeat works.
        ws_new_agent.send_agent_frame(2, None, AgentFrame::EventLogReport(Box::new(report))).await;
        let err2 = loop {
            let f = ws_new_agent.recv_server_frame().await;
            if matches!(f.frame, ServerFrame::PolicySet(_)) {
                continue;
            }
            break f;
        };
        assert_eq!(err2.re, Some(2));
        match err2.frame {
            ServerFrame::Error(e) => assert_eq!(e.code, ErrorFrame::NOT_ALLOWED),
            other => panic!("expected Error(not_allowed), got {other:?}"),
        }

        drop(ws_new_agent);
        old_world.stop().await;
    });
}
