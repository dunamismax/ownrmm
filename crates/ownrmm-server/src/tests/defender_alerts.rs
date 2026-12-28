//! Real-socket + agent WebSocket integration tests for `P2.6c` Session 6 and `Q-267`: all six `AL-14` Defender
//! findings monitors (`defender_signature_age`, `defender_unauthorized_exclusion`, `defender_managed_elsewhere`
//! `DF-41`, `defender_off` `DF-49`, `defender_tamper_protection` `DF-43`, and `defender_server_undeclared` `DF-60`)
//! wired into `policy.report` ingestion (`docs/spec/alerting.md`, `AL-1` to `AL-9`, `AL-14`, `AL-19`, `AL-20`;
//! `docs/spec/defender-baseline.md`, `DF-14`, `DF-15`, `DF-34`, `DF-36`, `DF-39`, `DF-41`, `DF-43`, `DF-46`,
//! `DF-48`, `DF-49`, `DF-55`, `DF-56`, `DF-59`, `DF-60`, `DF-62`, `DF-64`, `DF-65`; `docs/spec/multi-tenancy.md`,
//! `MT-7`, `MT-95`, `MT-131`, `MT-132`).

use std::collections::BTreeMap;
use std::time::{Duration, Instant};

use ownrmm_db::{CommitPolicyReportInput, Hold, PolicyTarget, Role, TenantScope};
use ownrmm_policy::DefenderBuiltins;
use ownrmm_proto::alert::{
    AlertEffectiveStatus, AlertEventKind, AlertResolvedReason, AlertSeverity, AlertState, MonitorPhase, alert_event_id,
    alert_incident_id,
};
use ownrmm_proto::api::{AcknowledgeAlertResponse, AlertDetailResponse, AlertListResponse};
use ownrmm_proto::channel::{AgentFrame, Capability, OsInfo, SUBPROTOCOL_V1, ServerFrame, Timezone};
use ownrmm_proto::encoding::{Arch, Id, OsFamily, Sha256Hex};
use ownrmm_proto::inventory::{
    ActivationStatus, DirectoryJoin, INVENTORY_FEATURE, InventoryAckStatus, InventorySectionData, InventoryTimeSource,
    JoinKind, LicenseChannel, Observed, OsActivation, OsDetail, OsInventory, PendingReboot, split_section,
};
use ownrmm_proto::policy::{
    CompiledPolicyDocument, DEFENDER_FAMILY, DefenderPolicyDocument, ExclusionKind, PolicyLevel, ScalarOverride,
    SchemaVersion, Toggle, WINDOWS_UPDATE_FAMILY,
};
use ownrmm_proto::policy_report::{
    ComplianceState, DefenderReportObservation, DefenderRunningMode, POLICY_REPORT_FEATURE, PolicyOwner, PolicyReport,
    PolicyReportAck, PolicyReportAckStatus, PolicySettingReport, UnlistedExclusionBucket, UnlistedExclusionEntry,
};
use ownrmm_proto::sign::SigningKey;
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;
use crate::entropy::new_id;
use crate::monitor_worker::{evaluate_defender_policy_report, run_stale_monitor_sweep_once};

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn defender_hello(os: OsInfo, boot_time_ms: u64) -> ownrmm_proto::channel::Hello {
    let mut hello = sample_hello(&[INVENTORY_FEATURE, POLICY_REPORT_FEATURE]);
    hello.os = os;
    hello.boot_time_ms = boot_time_ms;
    hello.policy_schemas = BTreeMap::from([(DEFENDER_FAMILY.to_owned(), 1u16)]);
    hello.capabilities = BTreeMap::from([
        ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
        ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
    ]);
    hello
}

fn win11_os() -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Windows 11 Pro".to_owned(),
        version: "10.0.26100".to_owned(),
        build: "26100".to_owned(),
        edition: "Pro".to_owned(),
        arch: Arch::X86_64,
    }
}

fn win10_os(build: &str) -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: "Windows 10 Pro".to_owned(),
        version: format!("10.0.{build}"),
        build: build.to_owned(),
        edition: "Pro".to_owned(),
        arch: Arch::X86_64,
    }
}

fn win_server_os(name: &str, build: &str) -> OsInfo {
    OsInfo {
        family: OsFamily::Windows,
        name: name.to_owned(),
        version: format!("10.0.{build}"),
        build: build.to_owned(),
        edition: "ServerStandard".to_owned(),
        arch: Arch::X86_64,
    }
}

fn clean_defender_obs() -> DefenderReportObservation {
    DefenderReportObservation {
        running_mode: DefenderRunningMode::Active,
        raw_running_mode: Some("Normal".to_owned()),
        disable_antispyware_gpo: Some(false),
        tamper_protected: Some(true),
        tamper_protection_source: Some("UI".to_owned()),
        signature_age_hours: Some(2),
        signature_never_updated: false,
        signature_version: Some("1.421.100.0".to_owned()),
        product_version: Some("4.18.25010.11".to_owned()),
        engine_version: Some("1.1.25010.7".to_owned()),
        managed_defender_product_type: None,
        controlled_configuration_state: None,
        security_center_available: Some(true),
        registered_antivirus: Vec::new(),
        unmanaged_asr_rules: BTreeMap::new(),
        unlisted_exclusions: BTreeMap::new(),
    }
}

fn setting_row(state: ComplianceState, owner: Option<PolicyOwner>, reason: Option<&str>) -> PolicySettingReport {
    PolicySettingReport {
        state,
        reason: reason.map(str::to_owned),
        owner,
        desired: None,
        actual: None,
        unmet_dependencies: Vec::new(),
    }
}

fn clean_settings() -> BTreeMap<String, PolicySettingReport> {
    BTreeMap::from([
        ("realtime_protection".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("network_protection".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("exclusion_paths".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("exclusion_extensions".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("exclusion_processes".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("exclusion_ip_addresses".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
        ("asr_exclusions".to_owned(), setting_row(ComplianceState::Compliant, None, None)),
    ])
}

async fn connect_defender_agent(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    hello: ownrmm_proto::channel::Hello,
) -> (TestWsClient, u64, Sha256Hex) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&POLICY_REPORT_FEATURE.to_owned()));
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
    until("defender agent hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    let set_frame = ws.recv_server_frame().await;
    let policy_sha = match set_frame.frame {
        ServerFrame::PolicySet(set) => set.sha256,
        other => panic!("expected initial PolicySet after hello, got {other:?}"),
    };
    (ws, 2, policy_sha)
}

async fn send_policy_report(ws: &mut TestWsClient, ws_seq: &mut u64, report: PolicyReport) -> PolicyReportAck {
    let sent_seq = *ws_seq;
    *ws_seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::PolicyReport(Box::new(report))).await;
    loop {
        let framed = ws.recv_server_frame().await;
        match framed.frame {
            ServerFrame::PolicyReportAck(ack) => {
                assert_eq!(framed.re, Some(sent_seq));
                return ack;
            }
            ServerFrame::PolicySet(_) => {
                // Unsolicited recompiled policy delivery may interleave before the ack; drain it.
            }
            other => panic!("expected PolicyReportAck, got {other:?}"),
        }
    }
}

async fn send_os_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    now_ms: u64,
    os: &OsInfo,
    boot_time_ms: Observed<u64>,
    generation: u64,
) {
    let data = InventorySectionData::Os(Box::new(OsInventory {
        hostname: "lab-defender-01".to_owned(),
        os: OsDetail {
            family: os.family,
            name: os.name.clone(),
            version: os.version.clone(),
            display_version: Some(os.version.clone()),
            build: os.build.clone(),
            ubr: Some(1),
            edition: os.edition.clone(),
            arch: os.arch,
        },
        activation: Observed::ok(OsActivation {
            status: ActivationStatus::Licensed,
            license_channel: LicenseChannel::Oem,
            description: None,
        }),
        join: Observed::ok(DirectoryJoin {
            kind: JoinKind::Workgroup,
            domain_name: None,
            entra_tenant_id: None,
            workgroup_name: Some("WORKGROUP".to_owned()),
        }),
        boot_time_ms,
        pending_reboot: Observed::ok(PendingReboot { required: false, reasons: Vec::new() }),
        timezone: Timezone { iana: Some("UTC".to_owned()), utc_offset_s: 0 },
        capabilities: BTreeMap::from([
            ("defender_modern".to_owned(), Capability { available: true, value: None, detail: None }),
            ("security_center2".to_owned(), Capability { available: true, value: None, detail: None }),
        ]),
    }));
    let chunks = split_section(&data, generation, now_ms, InventoryTimeSource::ServerEstimate, 32_768).expect("split");
    assert!(!chunks.is_empty());
    let mut last_status = None;
    for chunk in chunks {
        let sent_seq = *ws_seq;
        *ws_seq += 1;
        ws.send_agent_frame(sent_seq, None, AgentFrame::InventoryChunk(chunk)).await;
        loop {
            let framed = ws.recv_server_frame().await;
            match framed.frame {
                ServerFrame::InventoryAck(ack) => {
                    assert_eq!(framed.re, Some(sent_seq));
                    last_status = Some(ack.status);
                    break;
                }
                ServerFrame::PolicySet(_) => {}
                other => panic!("expected InventoryAck, got {other:?}"),
            }
        }
    }
    assert_eq!(last_status, Some(InventoryAckStatus::Accepted));
}

async fn assign_tenant_defender_policy(
    world: &World,
    admin_id: &Id,
    tenant_id: &Id,
    name: &str,
    doc: &DefenderPolicyDocument,
) {
    let scope = TenantScope::for_operator(&world.db, admin_id, tenant_id).await.expect("scope").expect("tenant");
    let policy_id = new_id().expect("policy id");
    let doc_json = String::from_utf8(doc.encode_canonical().expect("encode")).expect("utf8");
    let mut tx = scope.begin(&world.db).await.expect("tx");
    assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("tenant lock"), Some(false));
    tx.create_policy(&policy_id, DEFENDER_FAMILY, name, &doc_json, admin_id, world.now_ms())
        .await
        .expect("create policy");
    tx.commit().await.expect("commit create");

    crate::policy::assign_policy_and_compile(
        &world.state().0,
        &scope,
        &policy_id,
        DEFENDER_FAMILY,
        &PolicyTarget::Tenant,
        admin_id,
    )
    .await
    .expect("assign and compile");
}

async fn fetch_alerts(world: &World, cookie: &str, tenant: &Id, query: &str) -> AlertListResponse {
    let url = if query.is_empty() {
        format!("/api/v1/tenants/{tenant}/alerts")
    } else {
        format!("/api/v1/tenants/{tenant}/alerts?{query}")
    };
    let reply = world.call("GET", &url, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {url}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertListResponse")
}

async fn fetch_alert_detail(world: &World, cookie: &str, tenant: &Id, alert_id: &Id) -> AlertDetailResponse {
    let url = format!("/api/v1/tenants/{tenant}/alerts/{alert_id}");
    let reply = world.call("GET", &url, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {url}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("AlertDetailResponse")
}

/// P2.6c Session 6 (`AL-14.1`, `AL-14.5`, `DF-14`, `DF-15`, `DF-43`):
/// Proves exact threshold ±1 boundaries for `defender_signature_age` (4h grace ±1 ms, 48h threshold ±1 h,
/// never-updated, unknown `NoOpinion`, passive mode, `Off -> Active` fresh grace reset, custom policy
/// `signature_max_age_hours`, Windows Server WU note) and `defender_tamper_protection` (`None -> NoOpinion`,
/// Win11 alert + recovery, Win10 1809 / `18361` vs `18362` exact threshold, Server 2019 builtin exempt vs
/// explicit tenant override, tenant `Off` override).
#[test]
fn al_14_df_14_df_43_p2_6c_defender_signature_age_and_tamper_protection_exact_boundaries() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("def-sig-sa", true).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Defender Signature Clinic").await;

        let (dev_win11, key_win11) = enroll_device(world, &sa_s, &tenant, "HQ", 0x61).await;
        let t0 = world.now_ms();
        // Exact 4h - 1 ms boot time in `inventory.os` (`14_400_000 - 1 = 14_399_999`).
        let boot_t0 = t0 - 14_399_999;

        let (mut ws, mut ws_seq, policy_sha) =
            connect_defender_agent(world, &dev_win11, &key_win11, defender_hello(win11_os(), boot_t0)).await;
        send_os_inventory(&mut ws, &mut ws_seq, t0, &win11_os(), Observed::ok(boot_t0), 1).await;

        let sig_key = format!("defender_signature_age:{dev_win11}");
        let expected_sig_e1 = alert_incident_id(&tenant, &sig_key, 1);
        let expected_sig_e2 = alert_incident_id(&tenant, &sig_key, 2);
        let tp_key = format!("defender_tamper_protection:{dev_win11}");
        let expected_tp_e1 = alert_incident_id(&tenant, &tp_key, 1);

        let mut rep_seq = 1u64;
        let mut send_obs = |at_ms: u64, obs: DefenderReportObservation| {
            let seq_n = rep_seq;
            rep_seq += 1;
            PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: seq_n,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(policy_sha),
                collected_at_ms: at_ms,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(obs),
                raised_settings: Vec::new(),
            }
        };

        // 1. Exact 4h - 1 ms grace boundary: `signature_age_hours = 49` stays healthy (0 alerts).
        let mut obs1 = clean_defender_obs();
        obs1.signature_age_hours = Some(49);
        let ack = send_policy_report(&mut ws, &mut ws_seq, send_obs(t0, obs1)).await;
        assert_eq!(ack.status, PolicyReportAckStatus::Accepted);
        assert!(
            fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age").await.alerts.is_empty(),
            "1 ms before 4h grace must not open defender_signature_age"
        );

        // 2. Exact 4h boundary (`t0 + 1`): 47h and 48h stay healthy; 49h opens High alert!
        let mut obs_47 = clean_defender_obs();
        obs_47.signature_age_hours = Some(47);
        world.wall().set_ms(t0 + 1);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 1, obs_47)).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert!(fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age").await.alerts.is_empty());

        let mut obs_48 = clean_defender_obs();
        obs_48.signature_age_hours = Some(48);
        world.wall().set_ms(t0 + 60_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 60_000, obs_48)).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert!(
            fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age").await.alerts.is_empty(),
            "exact 48h boundary must remain healthy"
        );

        let mut obs_49 = clean_defender_obs();
        obs_49.signature_age_hours = Some(49);
        world.wall().set_ms(t0 + 120_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 120_000, obs_49)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let list = fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age").await;
        assert_eq!(list.alerts.len(), 1);
        assert_eq!(list.alerts[0].id, expected_sig_e1);
        assert_eq!(list.alerts[0].severity, AlertSeverity::High);
        assert_eq!(list.alerts[0].state, AlertState::Open);
        assert_eq!(list.alerts[0].last_event_id, Some(alert_event_id(&tenant, &expected_sig_e1, 1)));

        // 3. Unknown signature age (`None`, `!never_updated`) yields `NoOpinion` and NEVER falsely resolves!
        let mut obs_unknown = clean_defender_obs();
        obs_unknown.signature_age_hours = None;
        obs_unknown.signature_never_updated = false;
        world.wall().set_ms(t0 + 180_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 180_000, obs_unknown)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det = fetch_alert_detail(world, &sa_s, &tenant, &expected_sig_e1).await;
        assert_eq!(det.alert.state, AlertState::Open, "unknown signature age must never falsely resolve");
        assert_eq!(det.events.len(), 1);

        // 4. Recovery back at exact 48h boundary -> Resolved (`Recovered`).
        let mut obs_rec = clean_defender_obs();
        obs_rec.signature_age_hours = Some(48);
        world.wall().set_ms(t0 + 240_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 240_000, obs_rec)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det = fetch_alert_detail(world, &sa_s, &tenant, &expected_sig_e1).await;
        assert_eq!(det.alert.state, AlertState::Resolved);
        assert_eq!(det.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert_eq!(det.events.len(), 2);

        // 5. Passive mode (`DF-15`) + `signature_never_updated = true` reopens inside 1h reopen window!
        let mut obs_passive = clean_defender_obs();
        obs_passive.running_mode = DefenderRunningMode::Passive;
        obs_passive.signature_age_hours = None;
        obs_passive.signature_never_updated = true;
        world.wall().set_ms(t0 + 300_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + 300_000, obs_passive)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det = fetch_alert_detail(world, &sa_s, &tenant, &expected_sig_e1).await;
        assert_eq!(det.alert.state, AlertState::Open);
        assert_eq!(det.alert.reopen_count, 1);
        assert_eq!(det.detail.get("signature_never_updated"), Some(&serde_json::Value::Bool(true)));

        // 6. Advance past `flap_window_ms` (`7_200_000 ms` since transition #1 at `t0 + 120_000`) with fresh
        //    keep-alives so transition #1 prunes, then Defender `Off` resolves signature age cleanly (`DF-15`)
        //    and marks `defender_was_off`!
        let mut obs_keep = clean_defender_obs();
        obs_keep.running_mode = DefenderRunningMode::Passive;
        obs_keep.signature_age_hours = None;
        obs_keep.signature_never_updated = true;
        for step in [3_300_000u64, 6_300_000] {
            world.wall().set_ms(t0 + step);
            assert_eq!(
                send_policy_report(&mut ws, &mut ws_seq, send_obs(t0 + step, obs_keep.clone())).await.status,
                PolicyReportAckStatus::Accepted
            );
        }
        let t_off = t0 + 120_000 + 7_200_001;
        let mut obs_off = clean_defender_obs();
        obs_off.running_mode = DefenderRunningMode::Off;
        obs_off.signature_age_hours = Some(99);
        world.wall().set_ms(t_off);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_off, obs_off)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let sa_s = world.session(&admin).await;
        let det = fetch_alert_detail(world, &sa_s, &tenant, &expected_sig_e1).await;
        assert_eq!(det.alert.state, AlertState::Resolved);

        // 7. `Off -> Active` transition WITHOUT reboot (boot_time_ms is still >4h old!) starts fresh 4h grace!
        let t_active = world.now_ms() + 60_000;
        let mut obs_back = clean_defender_obs();
        obs_back.signature_age_hours = Some(72);
        world.wall().set_ms(t_active);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_active, obs_back.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        let list = fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age&state=open").await;
        assert!(list.alerts.is_empty(), "Off -> Active must start fresh 4h grace from observed_at_ms");

        // 1 ms before 4h grace ends -> still healthy; at exact 4h -> opens epoch 2 (> 1h reopen window)!
        let t_grace_minus_1 = t_active + 14_399_999;
        world.wall().set_ms(t_grace_minus_1);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_minus_1, obs_back.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        // Check open alerts directly via DB/API without shifting `wall` past `t_grace_exact` yet.
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let open_sig = tx
                .list_alerts(&ownrmm_db::TenantAlertFilter {
                    state: Some(AlertState::Open),
                    kind: Some("defender_signature_age"),
                    ..ownrmm_db::TenantAlertFilter::default()
                })
                .await
                .expect("list alerts");
            assert!(open_sig.alerts.is_empty(), "Off -> Active grace at 14_399_999 ms must stay healthy");
            let _ = tx.rollback().await;
        }

        let t_grace_exact = t_active + 14_400_000;
        world.wall().set_ms(t_grace_exact);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_exact, obs_back)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let sa_s = world.session(&admin).await;
        let t_grace_exact = world.now_ms();
        let list = fetch_alerts(world, &sa_s, &tenant, "kind=defender_signature_age&state=open").await;
        assert_eq!(list.alerts.len(), 1);
        assert_eq!(list.alerts[0].id, expected_sig_e2, "exact 4h after Off -> Active must open epoch 2");
        assert_eq!(list.alerts[0].severity, AlertSeverity::High);

        // 8. `defender_tamper_protection` (`DF-43`) on Win11: None -> NoOpinion, Some(false) -> Warning,
        //    None while open -> stays Open (fail closed), Some(true) -> Recovered!
        let mut tp_none = clean_defender_obs();
        tp_none.tamper_protected = None;
        world.wall().set_ms(t_grace_exact + 60_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_exact + 60_000, tp_none.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert!(fetch_alerts(world, &sa_s, &tenant, "kind=defender_tamper_protection").await.alerts.is_empty());

        let mut tp_off = clean_defender_obs();
        tp_off.tamper_protected = Some(false);
        tp_off.tamper_protection_source = Some("UI".to_owned());
        world.wall().set_ms(t_grace_exact + 120_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_exact + 120_000, tp_off)).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det_tp = fetch_alert_detail(world, &sa_s, &tenant, &expected_tp_e1).await;
        assert_eq!(det_tp.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_tp.alert.state, AlertState::Open);
        assert_eq!(det_tp.detail.get("tamper_protected"), Some(&serde_json::Value::Bool(false)));
        assert_eq!(det_tp.detail.get("tamper_protection_source"), Some(&serde_json::Value::String("UI".to_owned())));

        // Unknown (`None`) while open must NEVER falsely resolve.
        world.wall().set_ms(t_grace_exact + 180_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_exact + 180_000, tp_none)).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &expected_tp_e1).await.alert.state, AlertState::Open);

        // `Some(true)` resolves cleanly.
        let mut tp_on = clean_defender_obs();
        tp_on.tamper_protected = Some(true);
        world.wall().set_ms(t_grace_exact + 240_000);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, send_obs(t_grace_exact + 240_000, tp_on)).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &expected_tp_e1).await.alert.state, AlertState::Resolved);
        drop(ws);

        // 9. Exact `DF-43` OS build/role thresholds:
        //    - Win10 build `18361` (18362 - 1): builtin exempt (0 alerts).
        //    - Win10 build `18362` (exact 1903 floor): builtin alerts (`Warning`).
        //    - Windows Server 2019 (`17763`): builtin exempt, then explicit tenant `On` alerts (`Warning`),
        //      and custom `signature_max_age_hours = 24` alerts at `25` (healthy at `24`) with `windows_server_note` (`DF-14`)!
        let t_os = t_grace_exact + 300_000;
        world.wall().set_ms(t_os);
        let sa_s = world.session(&admin).await;
        let t_os = world.now_ms();
        let (dev_18361, key_18361) = enroll_device(world, &sa_s, &tenant, "Win10-18361", 0x62).await;
        let (dev_18362, key_18362) = enroll_device(world, &sa_s, &tenant, "Win10-18362", 0x63).await;
        let (dev_srv2019, key_srv2019) = enroll_device(world, &sa_s, &tenant, "Server-2019", 0x64).await;

        let old_boot = t_os - 20_000_000;

        let mut tp_false_obs = clean_defender_obs();
        tp_false_obs.tamper_protected = Some(false);

        // Build 18361 -> 0 alerts under builtin.
        {
            let os_18361 = win10_os("18361");
            let (mut ws1, mut s1, sha1) =
                connect_defender_agent(world, &dev_18361, &key_18361, defender_hello(os_18361.clone(), old_boot)).await;
            send_os_inventory(&mut ws1, &mut s1, t_os, &os_18361, Observed::ok(old_boot), 1).await;
            let rep = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 1,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha1),
                collected_at_ms: t_os,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(tp_false_obs.clone()),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws1, &mut s1, rep).await.status, PolicyReportAckStatus::Accepted);
            assert!(
                fetch_alerts(world, &sa_s, &tenant, &format!("kind=defender_tamper_protection&device_id={dev_18361}"))
                    .await
                    .alerts
                    .is_empty(),
                "Win10 build 18361 (< 18362) must be exempt under builtin DF-43"
            );
        }

        // Build 18362 -> opens Warning alert under builtin.
        {
            let os_18362 = win10_os("18362");
            let (mut ws2, mut s2, sha2) =
                connect_defender_agent(world, &dev_18362, &key_18362, defender_hello(os_18362.clone(), old_boot)).await;
            send_os_inventory(&mut ws2, &mut s2, t_os, &os_18362, Observed::ok(old_boot), 1).await;
            let rep = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 1,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha2),
                collected_at_ms: t_os,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(tp_false_obs.clone()),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws2, &mut s2, rep).await.status, PolicyReportAckStatus::Accepted);
            let alerts =
                fetch_alerts(world, &sa_s, &tenant, &format!("kind=defender_tamper_protection&device_id={dev_18362}"))
                    .await
                    .alerts;
            assert_eq!(alerts.len(), 1, "Win10 build 18362 must alert under builtin DF-43");
            assert_eq!(alerts[0].severity, AlertSeverity::Warning);
        }

        // Server 2019 (17763): exempt under builtin, then alerts under explicit tenant override + custom 24h sig age!
        {
            let srv_os = win_server_os("Windows Server 2019 Standard", "17763");
            let (mut ws3, mut s3, sha3) =
                connect_defender_agent(world, &dev_srv2019, &key_srv2019, defender_hello(srv_os.clone(), old_boot))
                    .await;
            send_os_inventory(&mut ws3, &mut s3, t_os, &srv_os, Observed::ok(old_boot), 1).await;
            let rep1 = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 1,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha3),
                collected_at_ms: t_os,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(tp_false_obs.clone()),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws3, &mut s3, rep1).await.status, PolicyReportAckStatus::Accepted);
            assert!(
                fetch_alerts(
                    world,
                    &sa_s,
                    &tenant,
                    &format!("kind=defender_tamper_protection&device_id={dev_srv2019}")
                )
                .await
                .alerts
                .is_empty(),
                "Server 2019 must be exempt under builtin DF-43"
            );

            // Tenant explicitly sets `expect_tamper_protection = On` and `signature_max_age_hours = 24`.
            let tenant_doc = DefenderPolicyDocument {
                expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
                signature_max_age_hours: Some(ScalarOverride::unlocked(24)),
                ..DefenderPolicyDocument::default()
            };
            assign_tenant_defender_policy(world, &admin.id, &tenant, "Strict Tenant Defender", &tenant_doc).await;

            // 24h is healthy; Tamper Protection off now alerts because tenant set `On` explicitly (`DF-43`)!
            let mut obs_srv_24 = tp_false_obs.clone();
            obs_srv_24.signature_age_hours = Some(24);
            world.wall().set_ms(t_os + 60_000);
            let rep2 = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 2,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha3),
                collected_at_ms: t_os + 60_000,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(obs_srv_24),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws3, &mut s3, rep2).await.status, PolicyReportAckStatus::Accepted);
            let tp_alerts = fetch_alerts(
                world,
                &sa_s,
                &tenant,
                &format!("kind=defender_tamper_protection&device_id={dev_srv2019}"),
            )
            .await
            .alerts;
            assert_eq!(tp_alerts.len(), 1, "explicit tenant expect_tamper_protection=On must alert on Server 2019");
            assert_eq!(tp_alerts[0].severity, AlertSeverity::Warning);
            assert!(
                fetch_alerts(world, &sa_s, &tenant, &format!("kind=defender_signature_age&device_id={dev_srv2019}"))
                    .await
                    .alerts
                    .is_empty(),
                "custom 24h signature_max_age_hours must be healthy at 24h"
            );

            // 25h triggers High alert with Windows Server WU note (`DF-14`).
            let mut obs_srv_25 = tp_false_obs.clone();
            obs_srv_25.signature_age_hours = Some(25);
            world.wall().set_ms(t_os + 120_000);
            let rep3 = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 3,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha3),
                collected_at_ms: t_os + 120_000,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(obs_srv_25),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws3, &mut s3, rep3).await.status, PolicyReportAckStatus::Accepted);
            let sig_alerts =
                fetch_alerts(world, &sa_s, &tenant, &format!("kind=defender_signature_age&device_id={dev_srv2019}"))
                    .await
                    .alerts;
            assert_eq!(sig_alerts.len(), 1);
            let srv_sig_det = fetch_alert_detail(world, &sa_s, &tenant, &sig_alerts[0].id).await;
            assert!(
                srv_sig_det
                    .detail
                    .get("windows_server_note")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|s| s.contains("Windows Update")),
                "DF-14 Windows Server signature-age alert must include Windows Update guidance"
            );

            // Tenant sets `expect_tamper_protection = Off` -> Server 2019 Tamper Protection alert resolves!
            let relax_doc = DefenderPolicyDocument {
                expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::Off)),
                ..DefenderPolicyDocument::default()
            };
            assign_tenant_defender_policy(world, &admin.id, &tenant, "Relax TP", &relax_doc).await;
            world.wall().set_ms(t_os + 180_000);
            let rep4 = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: 4,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha3),
                collected_at_ms: t_os + 180_000,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(tp_false_obs),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws3, &mut s3, rep4).await.status, PolicyReportAckStatus::Accepted);
            let tp_after = fetch_alert_detail(world, &sa_s, &tenant, &tp_alerts[0].id).await;
            assert_eq!(tp_after.alert.state, AlertState::Resolved);
        }

        owned.stop().await;
    });
}

/// AL-14, DF-14, DF-43, DF-65, MT-186. Adding Windows Update to the same document must leave Defender alerts alone.
#[test]
fn al_14_defender_alerts_follow_the_tenant_policy_with_both_families() {
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        world.wall().stop();
        // PostgreSQL must also see the stale deadline as due when the test clock reaches it.
        world.wall().set_ms(world.now_ms() - 7_200_000);
        let admin = world.operator("def-families", true).await;
        let cookie = world.session(&admin).await;
        let defaults = world.tenant(&cookie, "Default settings").await;
        let strict = world.tenant(&cookie, "Strict settings").await;
        let policy = DefenderPolicyDocument {
            signature_max_age_hours: Some(ScalarOverride::unlocked(24)),
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        };
        assign_tenant_defender_policy(&world, &admin.id, &strict, "Strict", &policy).await;
        let os = win_server_os("Windows Server 2019 Standard", "17763");

        for (site, seed, tenant, both, level) in [
            ("Built-in", 1, &defaults, true, PolicyLevel::Builtin),
            ("Defender only", 2, &strict, false, PolicyLevel::Tenant),
            ("Both families", 3, &strict, true, PolicyLevel::Tenant),
        ] {
            let (device, key) = enroll_device(&world, &cookie, tenant, site, seed).await;
            let start = world.now_ms();
            let boot = start - 14_399_999;
            let mut hello = defender_hello(os.clone(), boot);
            if both {
                hello.policy_schemas.insert(WINDOWS_UPDATE_FAMILY.to_owned(), 1);
            }
            let schemas = hello.policy_schemas.clone();
            let (mut ws, mut seq, sha) = connect_defender_agent(&world, &device, &key, hello).await;
            send_os_inventory(&mut ws, &mut seq, start, &os, Observed::ok(boot), 1).await;

            let report = |sequence, age, protected| PolicyReport {
                report_id: new_id().expect("report"),
                sequence,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha),
                collected_at_ms: world.now_ms(),
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(DefenderReportObservation {
                    signature_age_hours: Some(age),
                    tamper_protected: Some(protected),
                    ..clean_defender_obs()
                }),
                raised_settings: Vec::new(),
            };
            // One millisecond before four hours, then exactly at the age limit when the grace period ends.
            let sig_query = format!("kind=defender_signature_age&device_id={device}");
            for (offset, age) in [(0, 25), (1, 24)] {
                world.wall().set_ms(start + offset);
                let sample = report(offset + 1, age, false);
                let ack = send_policy_report(&mut ws, &mut seq, sample.clone()).await;
                assert_eq!(ack.status, PolicyReportAckStatus::Accepted);
                assert_eq!(ack.accepted_report_id, Some(sample.report_id));
                assert!(fetch_alerts(&world, &cookie, tenant, &sig_query).await.alerts.is_empty());
            }
            world.wall().set_ms(start + 2);
            let sample = report(3, 25, false);
            let ack = send_policy_report(&mut ws, &mut seq, sample.clone()).await;
            assert_eq!(ack.status, PolicyReportAckStatus::Accepted);
            assert_eq!(ack.accepted_report_id.as_ref(), Some(&sample.report_id));

            let scope = TenantScope::for_operator(&world.db, &admin.id, tenant).await.expect("scope").expect("tenant");
            let mut tx = scope.begin_read(&world.db).await.expect("read");
            let delivery = tx.device_policy_delivery_state(&device).await.expect("delivery").expect("device");
            let saved = delivery.compiled.expect("compiled");
            let accepted = tx.device_policy_report(&device, DEFENDER_FAMILY).await.expect("report").expect("saved");
            let _ = tx.rollback().await;
            assert_eq!(accepted.report_id, sample.report_id);
            assert_eq!(accepted.device_id, device);
            assert_eq!(accepted.policy_sha256, Some(saved.sha256));
            let doc = CompiledPolicyDocument::decode_canonical_bytes(&saved.document, &sha, &device, &schemas)
                .expect("the delivered hash and the device match the compiled policy");
            assert_eq!(doc.families.contains_key(WINDOWS_UPDATE_FAMILY), both);
            let (_, settings) = doc.families[DEFENDER_FAMILY].as_defender().expect("Defender");
            let explicit = level == PolicyLevel::Tenant;
            let (max_age, drift) = if explicit { (24, 15) } else { (48, 30) };
            assert_eq!(settings.signature_max_age_hours.value.as_known(), Some(&max_age));
            assert_eq!(settings.drift_interval_minutes.value.as_known(), Some(&drift));
            assert_eq!(settings.expect_tamper_protection.value.as_known(), Some(&Toggle::On));
            assert_eq!(settings.signature_max_age_hours.source.level, level);
            assert_eq!(settings.expect_tamper_protection.source.level, level);
            assert_eq!(settings.drift_interval_minutes.source.level, level);

            let sig = fetch_alerts(&world, &cookie, tenant, &sig_query).await.alerts;
            let tamper_query = format!("kind=defender_tamper_protection&device_id={device}");
            let tamper = fetch_alerts(&world, &cookie, tenant, &tamper_query).await.alerts;
            let expected = usize::from(explicit);
            assert_eq!((sig.len(), tamper.len()), (expected, expected), "{site}: signature and tamper alerts");
            if !explicit {
                continue;
            }
            assert_eq!(sig[0].severity, AlertSeverity::High);
            assert_eq!(tamper[0].severity, AlertSeverity::Warning);
            let detail = fetch_alert_detail(&world, &cookie, tenant, &sig[0].id).await;
            assert_eq!(detail.detail["max_age_hours"], 24);
            if both {
                // At exactly 33 minutes the alert goes stale but stays open until a fresh observation.
                world.wall().set_ms(sample.collected_at_ms + 1_980_000);
                let (_stop, rx) = tokio::sync::watch::channel(false);
                run_stale_monitor_sweep_once(&world.state().0, &rx).await.expect("sweep");
                let detail = fetch_alert_detail(&world, &cookie, tenant, &sig[0].id).await;
                assert_eq!(detail.alert.state, AlertState::Open);
                assert!(detail.alert.observation_stale);
                assert_eq!(detail.events[0].detail["stale_after_ms"], 1_980_000);
            }
            world.wall().advance_ms(1);
            let ack = send_policy_report(&mut ws, &mut seq, report(4, 24, true)).await;
            assert_eq!(ack.status, PolicyReportAckStatus::Accepted);
            for alert in [&sig[0], &tamper[0]] {
                let detail = fetch_alert_detail(&world, &cookie, tenant, &alert.id).await;
                assert_eq!(detail.alert.state, AlertState::Resolved);
                assert_eq!(detail.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
                assert!(!detail.alert.observation_stale);
            }
        }
        world.stop().await;
    });
}

/// P2.6c Session 6 (`AL-2`, `AL-14.2`, `AL-14.3`, `AL-14.4`, `TM-21`, `DF-34`, `DF-36`, `DF-41`, `DF-46`,
/// `DF-49`, `DF-55`, `DF-59`, `DF-62`):
/// Proves unauthorized exclusions (per-kind dedup, 5,000-entry collapse, untrusted text hygiene, fail-closed
/// `NotAuditable`/`Passive`/`DF-55` guards, independent recovery), `DF-41` managed-elsewhere authority transitions
/// (once-not-in-a-loop, `AuthorityChanged` on owner flip and added setting, `DF-55` guard, recovery), and `DF-49`
/// `defender_off` (third-party AV + `DF-55` never alert, 1-cycle debounce reset by healthy or stale gap, 2-cycle
/// High alert, third-party AV recovery).
#[test]
fn al_2_al_14_df_34_df_41_df_49_p2_6c_defender_exclusions_authority_and_off_findings() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        world.wall().stop();

        let admin = world.operator("def-find-sa", true).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "Defender Findings Clinic").await;

        let (dev, key) = enroll_device(world, &sa_s, &tenant, "HQ", 0x65).await;
        let mut t = world.now_ms();
        let (mut ws, mut ws_seq, policy_sha) =
            connect_defender_agent(world, &dev, &key, defender_hello(win11_os(), t - 20_000_000)).await;
        let mut rep_seq = 1u64;

        let mut make_rep = |at_ms: u64,
                            sha: Option<Sha256Hex>,
                            settings: BTreeMap<String, PolicySettingReport>,
                            obs: DefenderReportObservation| {
            let seq_n = rep_seq;
            rep_seq += 1;
            PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: seq_n,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: sha,
                collected_at_ms: at_ms,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings,
                defender: Some(obs),
                raised_settings: Vec::new(),
            }
        };

        // -----------------------------------------------------------------
        // 1. Unauthorized exclusions (`AL-14.2`, `TM-21`, `DF-34`, `DF-59`, `DF-62`, `AL-2`)
        // -----------------------------------------------------------------
        let evil_path = r"C:\Temp\<script>alert('xss')</script>\secret-excl";
        let mut obs_excl = clean_defender_obs();
        obs_excl.unlisted_exclusions.insert(
            ExclusionKind::Path,
            UnlistedExclusionBucket {
                total_count: 1,
                entries: vec![UnlistedExclusionEntry {
                    value: evil_path.to_owned(),
                    owner: Some(PolicyOwner::GroupPolicy),
                }],
            },
        );
        obs_excl.unlisted_exclusions.insert(
            ExclusionKind::Process,
            UnlistedExclusionBucket {
                total_count: 5_000,
                entries: vec![
                    UnlistedExclusionEntry { value: "evil1.exe".to_owned(), owner: Some(PolicyOwner::Unknown) },
                    UnlistedExclusionEntry { value: "evil2.exe".to_owned(), owner: None },
                ],
            },
        );
        let mut s_excl = clean_settings();
        // `observation_only` must still be auditable (`AL-14.2`, `DF-64`).
        s_excl.insert(
            "exclusion_processes".to_owned(),
            setting_row(ComplianceState::NotEnforced, None, Some("observation_only")),
        );
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_excl, obs_excl)).await.status,
            PolicyReportAckStatus::Accepted
        );

        let excl_alerts = fetch_alerts(world, &sa_s, &tenant, "kind=defender_unauthorized_exclusion").await.alerts;
        assert_eq!(excl_alerts.len(), 2, "path and process must open 2 independent High alerts");
        let path_id = alert_incident_id(
            &tenant,
            &format!("defender_unauthorized_exclusion:{dev}:{}", ExclusionKind::Path.as_str()),
            1,
        );
        let proc_id = alert_incident_id(
            &tenant,
            &format!("defender_unauthorized_exclusion:{dev}:{}", ExclusionKind::Process.as_str()),
            1,
        );
        let det_path = fetch_alert_detail(world, &sa_s, &tenant, &path_id).await;
        assert_eq!(det_path.alert.severity, AlertSeverity::High);
        assert!(!det_path.alert.title.contains("<script>"), "title must never echo untrusted endpoint text");
        assert_eq!(det_path.detail["total_count"], 1);
        assert_eq!(det_path.detail["entries"][0]["value"], evil_path);
        assert_eq!(det_path.detail["entries"][0]["owner"], "group_policy");

        let det_proc = fetch_alert_detail(world, &sa_s, &tenant, &proc_id).await;
        assert_eq!(det_proc.alert.severity, AlertSeverity::High);
        assert_eq!(det_proc.detail["total_count"], 5_000, "DF-62 collapses 5,000 entries into 1 alert");

        // Fail-closed guards: hidden (`NotAuditable`), `Passive`, and `DF-55` empty report MUST NOT resolve `path_id`!
        t += 60_000;
        world.wall().set_ms(t);
        let mut s_hidden = clean_settings();
        s_hidden.insert("exclusion_paths".to_owned(), setting_row(ComplianceState::NotAuditable, None, Some("hidden")));
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_hidden, clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(
            fetch_alert_detail(world, &sa_s, &tenant, &path_id).await.alert.state,
            AlertState::Open,
            "DF-36 hidden exclusions must yield NoOpinion and keep alert open"
        );

        t += 60_000;
        world.wall().set_ms(t);
        let mut obs_passive = clean_defender_obs();
        obs_passive.running_mode = DefenderRunningMode::Passive;
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), clean_settings(), obs_passive))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(
            fetch_alert_detail(world, &sa_s, &tenant, &path_id).await.alert.state,
            AlertState::Open,
            "Passive Defender must yield NoOpinion and keep exclusion alert open"
        );

        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, None, BTreeMap::new(), clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(
            fetch_alert_detail(world, &sa_s, &tenant, &path_id).await.alert.state,
            AlertState::Open,
            "DF-55 empty report must yield NoOpinion and keep exclusion alert open"
        );

        // Remove path exclusion while keeping process exclusion -> `path_id` resolves, `proc_id` stays Open!
        t += 60_000;
        world.wall().set_ms(t);
        let mut obs_partial_rec = clean_defender_obs();
        obs_partial_rec.unlisted_exclusions.insert(
            ExclusionKind::Process,
            UnlistedExclusionBucket {
                total_count: 1,
                entries: vec![UnlistedExclusionEntry { value: "evil1.exe".to_owned(), owner: None }],
            },
        );
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), clean_settings(), obs_partial_rec))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &path_id).await.alert.state, AlertState::Resolved);
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &proc_id).await.alert.state, AlertState::Open);

        // -----------------------------------------------------------------
        // 2. Managed elsewhere (`AL-14.3`, `DF-41`, `DF-39`)
        // -----------------------------------------------------------------
        let me_id = alert_incident_id(&tenant, &format!("defender_managed_elsewhere:{dev}"), 1);

        t += 60_000;
        world.wall().set_ms(t);
        let mut s_gpo = clean_settings();
        s_gpo.insert(
            "network_protection".to_owned(),
            setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::GroupPolicy), None),
        );
        assert_eq!(
            send_policy_report(
                &mut ws,
                &mut ws_seq,
                make_rep(t, Some(policy_sha), s_gpo.clone(), clean_defender_obs())
            )
            .await
            .status,
            PolicyReportAckStatus::Accepted
        );
        let det_me1 = fetch_alert_detail(world, &sa_s, &tenant, &me_id).await;
        assert_eq!(det_me1.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_me1.alert.occurrences, 1);
        assert_eq!(det_me1.alert.version, 1);
        assert_eq!(det_me1.events.len(), 1);
        assert_eq!(det_me1.events[0].event_kind, AlertEventKind::Opened);

        // Identical owner on next cycle -> occurrences++ with ZERO extra events (`DF-41`: once, not in a loop).
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_gpo, clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        let det_me2 = fetch_alert_detail(world, &sa_s, &tenant, &me_id).await;
        assert_eq!(det_me2.alert.occurrences, 2);
        assert_eq!(det_me2.alert.version, 1);
        assert_eq!(det_me2.events.len(), 1, "identical DF-41 authority must emit 0 duplicate events");

        // Owner changes `group_policy -> tamper_protection` -> emits ONE `AuthorityChanged` event!
        t += 60_000;
        world.wall().set_ms(t);
        let mut s_tp_owner = clean_settings();
        s_tp_owner.insert(
            "network_protection".to_owned(),
            setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::TamperProtection), None),
        );
        assert_eq!(
            send_policy_report(
                &mut ws,
                &mut ws_seq,
                make_rep(t, Some(policy_sha), s_tp_owner.clone(), clean_defender_obs())
            )
            .await
            .status,
            PolicyReportAckStatus::Accepted
        );
        let det_me3 = fetch_alert_detail(world, &sa_s, &tenant, &me_id).await;
        assert_eq!(det_me3.alert.occurrences, 3);
        assert_eq!(det_me3.alert.version, 2);
        assert_eq!(det_me3.events.len(), 2);
        assert_eq!(det_me3.events[0].event_kind, AlertEventKind::AuthorityChanged);
        assert!(det_me3.events[0].notify_eligible);

        // Repeat with same `tamper_protection` owner -> ZERO new events!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_tp_owner, clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &me_id).await.events.len(), 2);

        // `DF-55` empty report does NOT falsely resolve `defender_managed_elsewhere`.
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, None, BTreeMap::new(), clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &me_id).await.alert.state, AlertState::Open);

        // All settings compliant -> resolves cleanly!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(
                &mut ws,
                &mut ws_seq,
                make_rep(t, Some(policy_sha), clean_settings(), clean_defender_obs())
            )
            .await
            .status,
            PolicyReportAckStatus::Accepted
        );
        let det_me_rec = fetch_alert_detail(world, &sa_s, &tenant, &me_id).await;
        assert_eq!(det_me_rec.alert.state, AlertState::Resolved);
        assert_eq!(det_me_rec.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // -----------------------------------------------------------------
        // 3. Defender off (`AL-14.4`, `DF-49`, `DF-46`)
        // -----------------------------------------------------------------
        let off_id = alert_incident_id(&tenant, &format!("defender_off:{dev}"), 1);

        // Third-party AV (`ManagedElsewhere(OtherAntivirus)`) with Defender `Off` -> ZERO `defender_off` alert!
        t += 60_000;
        world.wall().set_ms(t);
        let mut s_third_party = clean_settings();
        s_third_party.insert(
            "realtime_protection".to_owned(),
            setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::OtherAntivirus), None),
        );
        let mut obs_def_off = clean_defender_obs();
        obs_def_off.running_mode = DefenderRunningMode::Off;
        obs_def_off.disable_antispyware_gpo = Some(true);
        assert_eq!(
            send_policy_report(
                &mut ws,
                &mut ws_seq,
                make_rep(t, Some(policy_sha), s_third_party.clone(), obs_def_off.clone())
            )
            .await
            .status,
            PolicyReportAckStatus::Accepted
        );
        assert!(
            fetch_alerts(world, &sa_s, &tenant, "kind=defender_off").await.alerts.is_empty(),
            "third-party AV must never open defender_off"
        );

        // `DF-55` empty report with Defender `Off` -> `NoOpinion`, ZERO `defender_off` alert!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, None, BTreeMap::new(), obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert!(fetch_alerts(world, &sa_s, &tenant, "kind=defender_off").await.alerts.is_empty());

        // Single `DefenderOff` cycle -> `Debouncing` (0 alerts); healthy report cancels debounce!
        let mut s_off = clean_settings();
        s_off.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));

        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_off.clone(), obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert!(
            fetch_alerts(world, &sa_s, &tenant, "kind=defender_off").await.alerts.is_empty(),
            "1st DefenderOff cycle must stay debouncing (DF-49 requires 2 consecutive cycles)"
        );

        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(
                &mut ws,
                &mut ws_seq,
                make_rep(t, Some(policy_sha), clean_settings(), clean_defender_obs())
            )
            .await
            .status,
            PolicyReportAckStatus::Accepted
        );
        assert!(fetch_alerts(world, &sa_s, &tenant, "kind=defender_off").await.alerts.is_empty());

        // Two isolated `DefenderOff` cycles separated by exact `stale_after_ms` (`3_960_000 ms` for 30m drift)
        // must NOT combine (`AL-6.1`): 1st debounces, gap resets debounce, 2nd starts fresh debounce!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_off.clone(), obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        t += 3_960_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_off.clone(), obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        // Refresh session after > 1h wall-clock jump (`Q-45`).
        let sa_s = world.session(&admin).await;
        t = world.now_ms();
        assert!(
            fetch_alerts(world, &sa_s, &tenant, "kind=defender_off").await.alerts.is_empty(),
            "two DefenderOff cycles separated by >= stale_after_ms must not combine to trip debounce"
        );

        // Consecutive cycle within `stale_after_ms` -> opens High `defender_off` alert (`DF-49`)!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_off, obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        let det_off = fetch_alert_detail(world, &sa_s, &tenant, &off_id).await;
        assert_eq!(det_off.alert.severity, AlertSeverity::High);
        assert_eq!(det_off.alert.state, AlertState::Open);
        assert_eq!(det_off.detail["disable_antispyware_gpo"], true);

        // `DF-55` empty report while open must NOT resolve `defender_off`.
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, None, BTreeMap::new(), obs_def_off.clone()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &off_id).await.alert.state, AlertState::Open);

        // Third-party AV takes over -> resolves `defender_off` cleanly!
        t += 60_000;
        world.wall().set_ms(t);
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, make_rep(t, Some(policy_sha), s_third_party, obs_def_off))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &sa_s, &tenant, &off_id).await.alert.state, AlertState::Resolved);

        // AL-2: verify zero untrusted endpoint exclusion text ever appeared in server logs.
        let logs = world.server.log.lines();
        assert!(
            !logs.iter().any(|l| l.contains("secret-excl") || l.contains("<script>") || l.contains("evil1.exe")),
            "server logs must never leak endpoint exclusion values"
        );

        drop(ws);
        owned.stop().await;
    });
}

/// P2.6c Session 6 (`AL-4`, `AL-6`, `AL-7`, `AL-8`, `AL-9`, `AL-14`, `DF-65`, `MT-7`, `MT-131`, `MT-132`):
/// Proves stale/ambiguous `policy.report` rejection (`DeviceWallClock`, exact `drift_interval_minutes * 132_000`
/// stale boundary, `+300_001 ms` future skew), `StaleMonitorSweeper` marking active incidents stale and resetting
/// stale partial `defender_off` debounces, duplicate `policy.report` replay (live, after server restart, and
/// mid-report crash catch-up with stable `alert_event_id`s), reopen + flap suppression + operator acknowledgement
/// + flap clearing at exact boundaries, and revoked-device / archived-tenant exclusion.
#[test]
fn al_4_al_6_al_7_al_8_al_9_al_14_p2_6c_defender_lifecycle_replay_stale_ack_flap_and_exclusions() {
    ownrmm_db::testing::run(async {
        let Some(mut owned) = World::start(roomy_bounds()).await else { return };
        owned.wall().stop();
        // Start wall clock 7 hours in the past (only ever moving forward!) so TOTP steps stay monotonic AND
        // PostgreSQL `now()` naturally claims `stale_due_at <= now()` during `StaleMonitorSweeper` verification.
        let real_now = owned.wall().now_ms();
        owned.wall().set_ms(real_now.saturating_sub(25_200_000));

        let admin = owned.operator("def-life-sa", true).await;
        let tech = owned.operator("def-life-tech", false).await;
        let sa_s = owned.session(&admin).await;
        let tenant = owned.tenant(&sa_s, "Defender Lifecycle Clinic").await;
        owned.give(&tenant, &admin, &tech, Role::Technician).await;
        let tech_s = owned.session(&tech).await;

        // Configure `drift_interval_minutes = 15` -> exact stale threshold `15 * 132_000 = 1_980_000 ms` (33 m).
        let drift15_doc = DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        };
        assign_tenant_defender_policy(&owned, &admin.id, &tenant, "15m Drift", &drift15_doc).await;

        let (dev, key) = enroll_device(&owned, &sa_s, &tenant, "HQ", 0x66).await;
        let mut t = owned.now_ms();
        let (mut ws, mut ws_seq, policy_sha) =
            connect_defender_agent(&owned, &dev, &key, defender_hello(win11_os(), t - 20_000_000)).await;

        let tp_key = format!("defender_tamper_protection:{dev}");
        let tp_e1 = alert_incident_id(&tenant, &tp_key, 1);
        let tp_e2 = alert_incident_id(&tenant, &tp_key, 2);

        let mut tp_off_obs = clean_defender_obs();
        tp_off_obs.tamper_protected = Some(false);

        let mut s_off = clean_settings();
        s_off.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));

        // 1. Open `defender_tamper_protection` + start 1-cycle `defender_off` debounce on report seq 1.
        let r1 = PolicyReport {
            report_id: new_id().expect("rid1"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(policy_sha),
            collected_at_ms: t,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: s_off,
            defender: Some(tp_off_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws, &mut ws_seq, r1.clone()).await.status, PolicyReportAckStatus::Accepted);

        let det1 = fetch_alert_detail(&owned, &sa_s, &tenant, &tp_e1).await;
        assert_eq!(det1.alert.state, AlertState::Open);
        assert_eq!(det1.alert.occurrences, 1);
        assert_eq!(det1.alert.last_event_id, Some(alert_event_id(&tenant, &tp_e1, 1)));

        // 2. Live duplicate replay of exact `r1`: `PolicyReportAckStatus::Duplicate`, zero duplicate events,
        //    zero occurrences bump, stable `alert_event_id` (`AL-4.3`).
        let ack_dup_live = send_policy_report(&mut ws, &mut ws_seq, r1.clone()).await;
        assert_eq!(ack_dup_live.status, PolicyReportAckStatus::Duplicate);
        let det1_dup = fetch_alert_detail(&owned, &sa_s, &tenant, &tp_e1).await;
        assert_eq!(det1_dup.alert.occurrences, 1);
        assert_eq!(det1_dup.events.len(), 1);
        assert_eq!(det1_dup.alert.last_event_id, Some(alert_event_id(&tenant, &tp_e1, 1)));

        // 3. Server restart + duplicate replay of `r1` (`AL-4.3`): still idempotent with stable IDs!
        drop(ws);
        let restarted_wall = t + 30_000;
        owned = owned.restart_with_builtins(roomy_bounds(), DefenderBuiltins::v1()).await;
        owned.wall().stop();
        owned.wall().set_ms(restarted_wall);
        t = restarted_wall;

        let mut ws = TestWsClient::connect(owned.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let _w = ws.authenticate(&dev, &key, t).await;
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(defender_hello(win11_os(), t - 20_000_000)))).await;
        until("post-restart hello", || {
            owned.state().0.channels.connection_info(&dev).is_some_and(|i| i.hello_received)
        })
        .await;
        let mut ws_seq = 2u64;
        let ack_dup_restart = send_policy_report(&mut ws, &mut ws_seq, r1).await;
        assert_eq!(ack_dup_restart.status, PolicyReportAckStatus::Duplicate);
        let det1_restart = fetch_alert_detail(&owned, &sa_s, &tenant, &tp_e1).await;
        assert_eq!(det1_restart.alert.occurrences, 1);
        assert_eq!(det1_restart.events.len(), 1);
        assert_eq!(det1_restart.alert.last_event_id, Some(alert_event_id(&tenant, &tp_e1, 1)));

        // 4. Ambiguous `DeviceWallClock`, stale observation (`now - 1_980_000`), and future skew (`now + 300_001`)
        //    NEVER resolve an open Defender alert (`DF-65.2`, `AL-6.1`, `Q-50`).
        for (rep_seq, (collected_ms, time_src)) in (2u64..).zip([
            (t, InventoryTimeSource::DeviceWallClock),
            (t - 1_980_000, InventoryTimeSource::ServerEstimate),
            (t + 300_001, InventoryTimeSource::ServerEstimate),
        ]) {
            let rep = PolicyReport {
                report_id: new_id().expect("rid"),
                sequence: rep_seq,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(policy_sha),
                collected_at_ms: collected_ms,
                time_source: time_src,
                collected_offline: false,
                settings: clean_settings(),
                defender: Some(clean_defender_obs()),
                raised_settings: Vec::new(),
            };
            assert_eq!(send_policy_report(&mut ws, &mut ws_seq, rep).await.status, PolicyReportAckStatus::Accepted);
            let det_still = fetch_alert_detail(&owned, &sa_s, &tenant, &tp_e1).await;
            assert_eq!(
                det_still.alert.state,
                AlertState::Open,
                "stale/ambiguous report ({time_src:?}, {collected_ms}) must never falsely resolve open alert"
            );
        }

        // 5. Full stale-expiry + `stale_cleared` + reopen + flap + operator ack + flap-clear + epoch-2 lifecycle
        //    (wall clock continues moving strictly forward while still <= PostgreSQL `now()`!).
        drop(ws);
        let mut ts = owned.now_ms() + 60_000;
        owned.wall().set_ms(ts);
        let sa_past = owned.session(&admin).await;
        ts = owned.now_ms();

        let (dev2, key2) = enroll_device(&owned, &sa_past, &tenant, "HQ-Stale", 0x67).await;
        let (mut ws2, mut ws2_seq, sha2) =
            connect_defender_agent(&owned, &dev2, &key2, defender_hello(win11_os(), ts - 20_000_000)).await;
        let mut r2_seq = 1u64;
        let mut send_r2 =
            |at_ms: u64, settings: BTreeMap<String, PolicySettingReport>, obs: DefenderReportObservation| {
                let seq_n = r2_seq;
                r2_seq += 1;
                PolicyReport {
                    report_id: new_id().expect("rid"),
                    sequence: seq_n,
                    family: DEFENDER_FAMILY.to_owned(),
                    schema_version: SchemaVersion::new(1, 0),
                    policy_sha256: Some(sha2),
                    collected_at_ms: at_ms,
                    time_source: InventoryTimeSource::ServerEstimate,
                    collected_offline: false,
                    settings,
                    defender: Some(obs),
                    raised_settings: Vec::new(),
                }
            };

        let tp2_key = format!("defender_tamper_protection:{dev2}");
        let tp2_e1 = alert_incident_id(&tenant, &tp2_key, 1);
        let tp2_e2 = alert_incident_id(&tenant, &tp2_key, 2);
        let mut s_off2 = clean_settings();
        s_off2.insert("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None));

        // Open `tp2_e1` + start 1-cycle `defender_off` debounce at `ts`.
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, s_off2, tp_off_obs.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        // Advance wall by exact `1_980_000 ms` (still <= PG `now()`) and run `StaleMonitorSweeper`.
        ts += 1_980_000;
        owned.wall().set_ms(ts);
        let (_stx, srx) = tokio::sync::watch::channel(false);
        let sweep = run_stale_monitor_sweep_once(&owned.state().0, &srx).await.expect("stale sweep");
        assert!(sweep.marked_stale >= 1, "expected defender_tamper_protection marked stale: {sweep:?}");
        assert!(sweep.reset_debouncing >= 1, "expected 1-cycle defender_off debounce reset: {sweep:?}");

        let det_stale = fetch_alert_detail(&owned, &sa_past, &tenant, &tp2_e1).await;
        assert_eq!(det_stale.alert.state, AlertState::Open);
        assert!(det_stale.alert.observation_stale, "active Defender alert must be marked observation_stale");
        assert_eq!(det_stale.events[0].event_kind, AlertEventKind::StaleMarked);
        assert_eq!(
            det_stale.events[0].detail["stale_after_ms"], 1_980_000,
            "stale_marked detail must use device's 15m drift threshold (1_980_000 ms)"
        );

        // Verify `defender_off` monitor_state reset to `healthy`!
        {
            let scope = TenantScope::for_operator(&owned.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&owned.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let rec =
                tx.lock_monitor_state_by_key(&format!("defender_off:{dev2}")).await.expect("lock ms").expect("row");
            assert_eq!(rec.phase, MonitorPhase::Healthy);
            assert_eq!(rec.consecutive_fail, 0);
            let _ = tx.rollback().await;
        }

        // Fresh report (`collected_at_ms = ts - 1_979_999`, 1 ms inside 33m freshness) clears `observation_stale`
        // and recovers `tp2_e1` (transition #2 in flap window)!
        ts += 1_000;
        owned.wall().set_ms(ts);
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts - 1_979_999, clean_settings(), clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        let det_rec = fetch_alert_detail(&owned, &sa_past, &tenant, &tp2_e1).await;
        assert_eq!(det_rec.alert.state, AlertState::Resolved);
        assert!(!det_rec.alert.observation_stale);
        assert!(det_rec.events.iter().any(|e| e.event_kind == AlertEventKind::StaleCleared));

        // Reopen at exact `reopen_window_ms` (`3_600_000 ms`, transition #3 -> same `tp2_e1`, `reopen_count = 1`).
        ts += 3_600_000;
        owned.wall().set_ms(ts);
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, clean_settings(), tp_off_obs.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        let sa_past2 = owned.session(&admin).await;
        let det_reopen = fetch_alert_detail(&owned, &sa_past2, &tenant, &tp2_e1).await;
        assert_eq!(det_reopen.alert.state, AlertState::Open);
        assert_eq!(det_reopen.alert.reopen_count, 1);

        // Healthy report inside `flap_window_ms` (`7_200_000 ms`, transition #4 -> enters `flapping = true`!).
        ts = owned.now_ms() + 60_000;
        owned.wall().set_ms(ts);
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, clean_settings(), clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        let det_flap = fetch_alert_detail(&owned, &sa_past2, &tenant, &tp2_e1).await;
        assert_eq!(det_flap.alert.state, AlertState::Open);
        assert!(det_flap.alert.flapping);
        assert_eq!(det_flap.alert.effective_status, AlertEffectiveStatus::Suppressed);
        assert_eq!(det_flap.events[0].event_kind, AlertEventKind::FlappingSuppressed);

        // Operator (`technician`) acknowledges the flapping incident (`AL-9`, preserving `flapping = true`).
        // Sign in first (advancing wall by 30 s) then use the live wall clock so the session is valid.
        let tech_s_now = owned.session(&tech).await;
        let ack_r = owned
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{tp2_e1}/acknowledge"),
                Some(&tech_s_now),
                Some(&sjson!({ "note": "Investigating Tamper Protection toggle" }).to_string()),
            )
            .await;
        assert_eq!(ack_r.status, 200, "acknowledge flapping defender alert: {}", ack_r.text());
        let ack_resp: AcknowledgeAlertResponse = serde_json::from_slice(&ack_r.body).expect("ack resp");
        assert_eq!(ack_resp.alert.state, AlertState::Acknowledged);
        assert!(ack_resp.alert.flapping);
        assert_eq!(ack_resp.alert.effective_status, AlertEffectiveStatus::Suppressed);
        let tenant_entries = owned.tenant_audit(&tenant, &admin).await;
        let tenant_audit = actions(&tenant_entries);
        assert!(tenant_audit.contains(&"alert.acknowledge"));

        // Keep healthy observations arriving inside `stale_after_ms` (every 20 min = 1_200_000 ms) up to
        // `flap_clear_ms - 1` (`3_599_999 ms`) -> MUST stay flapping; then exact `3_600_000 ms` -> clears & resolves!
        let flap_started = det_flap.alert.flapping_since_ms.expect("flapping_since");
        for step_ms in [1_200_000u64, 2_400_000, 3_599_999] {
            ts = flap_started + step_ms;
            owned.wall().set_ms(ts);
            assert_eq!(
                send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, clean_settings(), clean_defender_obs()))
                    .await
                    .status,
                PolicyReportAckStatus::Accepted
            );
            let d = fetch_alert_detail(&owned, &tech_s_now, &tenant, &tp2_e1).await;
            assert!(d.alert.flapping, "must stay flapping at +{step_ms} ms (< 3_600_000 ms)");
            assert_eq!(d.alert.state, AlertState::Acknowledged);
        }

        // Exact `flap_clear_ms` (`3_600_000 ms`): FlapCleared + Recovered, preserving ack metadata!
        ts = flap_started + 3_600_000;
        owned.wall().set_ms(ts);
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, clean_settings(), clean_defender_obs()))
                .await
                .status,
            PolicyReportAckStatus::Accepted
        );
        let tech_s_after = owned.session(&tech).await;
        let det_cleared = fetch_alert_detail(&owned, &tech_s_after, &tenant, &tp2_e1).await;
        assert_eq!(det_cleared.alert.state, AlertState::Resolved);
        assert!(!det_cleared.alert.flapping);
        assert_eq!(det_cleared.alert.acknowledged_by, Some(tech.id.clone()));
        assert_eq!(det_cleared.acknowledged_note.as_deref(), Some("Investigating Tamper Protection toggle"));
        assert_eq!(det_cleared.events[0].event_kind, AlertEventKind::Recovered);
        assert_eq!(det_cleared.events[1].event_kind, AlertEventKind::FlapCleared);

        // Next failure at `reopen_window_ms + 1` (`3_600_001 ms`) opens NEW epoch 2 (`tp2_e2`)!
        ts = flap_started + 3_600_000 + 3_600_001;
        owned.wall().set_ms(ts);
        assert_eq!(
            send_policy_report(&mut ws2, &mut ws2_seq, send_r2(ts, clean_settings(), tp_off_obs.clone())).await.status,
            PolicyReportAckStatus::Accepted
        );
        let tech_s_e2 = owned.session(&tech).await;
        let det_e2 = fetch_alert_detail(&owned, &tech_s_e2, &tenant, &tp2_e2).await;
        assert_eq!(det_e2.alert.state, AlertState::Open);
        assert_eq!(det_e2.alert.reopen_count, 0);
        drop(ws2);

        // 7. Mid-report crash catch-up proof: commit `policy.report` directly to DB (simulating a crash right
        //    after `commit_policy_report` before monitors ran), then replay that exact report over WebSocket ->
        //    `Duplicate` ack AND missed Defender alert opens cleanly, and a 2nd replay is an idempotent no-op!
        let ts_catchup = real_now.max(owned.now_ms() + 60_000);
        owned.wall().set_ms(ts_catchup);
        let sa_fresh = owned.session(&admin).await;
        let ts_catchup = owned.now_ms();
        let (dev_crash, key_crash) = enroll_device(&owned, &sa_fresh, &tenant, "HQ-Crash", 0x68).await;
        let (mut ws_c, mut ws_c_seq, sha_c) =
            connect_defender_agent(&owned, &dev_crash, &key_crash, defender_hello(win11_os(), ts_catchup - 20_000_000))
                .await;
        let crash_rep = PolicyReport {
            report_id: new_id().expect("crash_rid"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_c),
            collected_at_ms: ts_catchup,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(tp_off_obs.clone()),
            raised_settings: Vec::new(),
        };
        {
            let scope = TenantScope::for_operator(&owned.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&owned.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let row_ids: Vec<Id> = (0..crash_rep.settings.len()).map(|_| new_id().expect("id")).collect();
            tx.commit_policy_report(&CommitPolicyReportInput {
                report_row_id: new_id().expect("id"),
                device_id: dev_crash.clone(),
                report: &crash_rep,
                compliance_row_ids: &row_ids,
                received_at_ms: ts_catchup,
            })
            .await
            .expect("seed committed report");
            tx.commit().await.expect("commit");
        }
        // Replay #1 over WS -> Duplicate ack AND catches up the missed Tamper Protection alert!
        assert_eq!(
            send_policy_report(&mut ws_c, &mut ws_c_seq, crash_rep.clone()).await.status,
            PolicyReportAckStatus::Duplicate
        );
        let crash_tp_id = alert_incident_id(&tenant, &format!("defender_tamper_protection:{dev_crash}"), 1);
        let det_c1 = fetch_alert_detail(&owned, &sa_fresh, &tenant, &crash_tp_id).await;
        assert_eq!(det_c1.alert.state, AlertState::Open);
        assert_eq!(det_c1.events.len(), 1);
        // Replay #2 over WS -> pure no-op!
        assert_eq!(
            send_policy_report(&mut ws_c, &mut ws_c_seq, crash_rep).await.status,
            PolicyReportAckStatus::Duplicate
        );
        let det_c2 = fetch_alert_detail(&owned, &sa_fresh, &tenant, &crash_tp_id).await;
        assert_eq!(det_c2.alert.occurrences, 1);
        assert_eq!(det_c2.events.len(), 1);
        assert_eq!(det_c2.alert.last_event_id, det_c1.alert.last_event_id);
        drop(ws_c);

        // 8. Revoked device & archived tenant exclusion (`MT-7`, `MT-131.3`, `PR-110`):
        let sa_step = owned.session(&admin).await;
        let rev_r = owned
            .call("POST", &format!("/api/v1/tenants/{tenant}/devices/{dev_crash}/revoke"), Some(&sa_step), Some("{}"))
            .await;
        assert_eq!(rev_r.status, 200, "revoke dev_crash: {}", rev_r.text());
        assert_eq!(
            fetch_alert_detail(&owned, &sa_step, &tenant, &crash_tp_id).await.alert.resolved_reason,
            Some(AlertResolvedReason::DeviceRevoked)
        );
        let rev_rep = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_c),
            collected_at_ms: owned.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(tp_off_obs.clone()),
            raised_settings: Vec::new(),
        };
        let rev_eval =
            evaluate_defender_policy_report(owned.state(), &tenant, &dev_crash, &rev_rep, None, owned.now_ms())
                .await
                .expect("revoked eval");
        assert!(rev_eval.skipped_inactive, "revoked device must return skipped_inactive");
        assert_eq!(
            fetch_alerts(&owned, &sa_step, &tenant, &format!("device_id={dev_crash}&state=open")).await.alerts.len(),
            0
        );

        let tenant_arch = owned.tenant(&sa_step, "Defender Archived Clinic").await;
        let (dev_arch, _key_arch) = enroll_device(&owned, &sa_step, &tenant_arch, "HQ", 0x69).await;
        let sa_step2 = owned.session(&admin).await;
        let arch_r =
            owned.call("POST", &format!("/api/v1/tenants/{tenant_arch}/archive"), Some(&sa_step2), Some("{}")).await;
        assert_eq!(arch_r.status, 200, "archive tenant_arch: {}", arch_r.text());
        let arch_eval =
            evaluate_defender_policy_report(owned.state(), &tenant_arch, &dev_arch, &rev_rep, None, owned.now_ms())
                .await
                .expect("archived eval");
        assert!(arch_eval.skipped_inactive, "archived tenant must return skipped_inactive");
        assert!(
            fetch_alerts(&owned, &sa_step2, &tenant_arch, "").await.alerts.is_empty(),
            "archived tenant must get 0 Defender alerts"
        );

        let _ = (tech_s, tp_e2);
        owned.stop().await;
    });
}

#[test]
fn al_14_q_264_offline_buffered_defender_report_ignored_until_connected_refresh() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        owned.wall().stop();
        let base_t = owned.now_ms().saturating_sub(40 * 60 * 1_000);
        owned.wall().set_ms(base_t);
        let admin = owned.operator("admin-q264-al14", true).await;
        let cookie = owned.session(&admin).await;
        let tenant = owned.tenant(&cookie, "Q264 AL-14 Clinic").await;
        let (device_id, key) = enroll_device(&owned, &cookie, &tenant, "Main", 0x71).await;
        let scope = TenantScope::for_device(&owned.db, &device_id).await.expect("scope").expect("some");

        // Assign a 15-minute Defender policy expecting Tamper Protection on (`stale_after_ms = 33 min`).
        let policy_id = new_id().expect("policy id");
        let doc = DefenderPolicyDocument {
            realtime_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        };
        let doc_json = String::from_utf8(doc.encode_canonical().expect("encode")).expect("utf8");
        {
            let mut tx = scope.begin(&owned.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Exclusive).await.expect("lock"), Some(false));
            tx.create_policy(&policy_id, DEFENDER_FAMILY, "Q264 AL-14", &doc_json, &admin.id, owned.now_ms())
                .await
                .expect("create");
            tx.commit().await.expect("commit");
        }
        crate::policy::assign_policy_and_compile(
            &owned.state().0,
            &scope,
            &policy_id,
            DEFENDER_FAMILY,
            &PolicyTarget::Tenant,
            &admin.id,
        )
        .await
        .expect("assign");

        let addr = owned.server.address(Listener::Agent);
        let mut ws = TestWsClient::connect(addr, CLIENT, SUBPROTOCOL_V1).await;
        ws.authenticate(&device_id, &key, owned.now_ms()).await;
        let hello = defender_hello(win11_os(), owned.now_ms().saturating_sub(20_000_000));
        ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(hello))).await;
        let compiled_sha = match ws.recv_server_frame().await.frame {
            ServerFrame::PolicySet(set) => set.sha256,
            other => panic!("expected PolicySet, got {other:?}"),
        };
        ws.send_agent_frame(2, None, AgentFrame::PolicyAck(ownrmm_proto::channel::PolicyAck::accepted(compiled_sha)))
            .await;

        let mut ws_seq = 3u64;
        // 1. Open an AL-14.5 Tamper Protection off alert via a fresh connected report.
        let mut tp_off = clean_defender_obs();
        tp_off.tamper_protected = Some(false);
        let open_rep = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(compiled_sha),
            collected_at_ms: owned.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(tp_off),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws, &mut ws_seq, open_rep).await.status, PolicyReportAckStatus::Accepted);

        let open_alerts = fetch_alerts(&owned, &cookie, &tenant, &format!("device_id={device_id}&state=open")).await;
        assert_eq!(open_alerts.alerts.len(), 1);
        let alert_id = open_alerts.alerts[0].id.clone();
        assert_eq!(open_alerts.alerts[0].kind, "defender_tamper_protection");

        // Advance past `stale_after_ms` (33m, still <= PG `now()`) and run stale monitor sweep so `observation_stale = true`.
        owned.wall().advance_ms(34 * 60 * 1_000);
        let (_stx, srx) = tokio::sync::watch::channel(false);
        let stale_swept = run_stale_monitor_sweep_once(&owned.state().0, &srx).await.expect("sweep stale");
        assert!(stale_swept.marked_stale >= 1, "expected monitor to transition to observation_stale: {stale_swept:?}");
        let stale_det = fetch_alert_detail(&owned, &cookie, &tenant, &alert_id).await;
        assert_eq!(stale_det.alert.state, AlertState::Open);
        assert!(stale_det.alert.observation_stale, "alert must be observation_stale before offline report");

        // 2. Submit a fresh-aged synchronized healthy report with `collected_offline = true` (age = 10s < 33m).
        //    Direct evaluator returns `ignored_offline_buffered = true`; over WS it is accepted and stored for
        //    compliance inspection (`stale/offline_buffered`) while the active alert stays open and stale!
        let offline_healthy = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(compiled_sha),
            collected_at_ms: owned.now_ms() - 10_000,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: true,
            settings: clean_settings(),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        let eval_offline =
            evaluate_defender_policy_report(owned.state(), &tenant, &device_id, &offline_healthy, None, owned.now_ms())
                .await
                .expect("eval offline");
        assert!(eval_offline.ignored_offline_buffered, "AL-14 must flag ignored_offline_buffered");
        assert_eq!(eval_offline.applied, 0, "AL-14 must apply zero monitor updates for offline report");

        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, offline_healthy).await.status,
            PolicyReportAckStatus::Accepted
        );
        let after_offline = fetch_alert_detail(&owned, &cookie, &tenant, &alert_id).await;
        assert_eq!(after_offline.alert.state, AlertState::Open, "offline report must NOT resolve active alert");
        assert!(after_offline.alert.observation_stale, "offline report must NOT clear observation_stale");
        assert_eq!(after_offline.events.len(), stale_det.events.len(), "offline report must append zero alert events");

        // 3. Immediately following connected refresh report (`collected_offline = false`, sequence 3)
        //    clears `observation_stale` and resolves the active alert cleanly!
        let online_healthy = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(compiled_sha),
            collected_at_ms: owned.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws, &mut ws_seq, online_healthy).await.status,
            PolicyReportAckStatus::Accepted
        );
        let after_online = fetch_alert_detail(&owned, &cookie, &tenant, &alert_id).await;
        assert_eq!(after_online.alert.state, AlertState::Resolved, "connected refresh must resolve active alert");
        assert!(!after_online.alert.observation_stale, "connected refresh must clear observation_stale");

        drop(ws);
        owned.stop().await;
    });
}

/// `DF-24`, `DF-43`, `AL-14.5`: built-in `expect_tamper_protection = on` does not alert on Windows Server 2022 (`20348`),
/// while an explicit tenant `expect_tamper_protection = on` override raises a `Warning` alert.
#[test]
fn df_43_al_14_5_server_2022_builtin_tamper_protection_exempt_until_explicit_override() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let t0 = 1_820_500_000_000_u64;
        world.wall().set_ms(t0);

        let admin = world.operator("srv2022-tp-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Server 2022 TP Tenant").await;

        let (dev_srv2022, key_srv2022) = enroll_device(world, &cookie, &tenant, "Server-2022", 0x71).await;
        let old_boot = t0 - 20_000_000;
        let srv2022_os = win_server_os("Windows Server 2022 Standard", "20348");
        let (mut ws, mut seq, sha) =
            connect_defender_agent(world, &dev_srv2022, &key_srv2022, defender_hello(srv2022_os.clone(), old_boot))
                .await;
        send_os_inventory(&mut ws, &mut seq, t0, &srv2022_os, Observed::ok(old_boot), 1).await;

        let mut tp_false_obs = clean_defender_obs();
        tp_false_obs.tamper_protected = Some(false);

        let rep1 = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha),
            collected_at_ms: t0,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(tp_false_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws, &mut seq, rep1).await.status, PolicyReportAckStatus::Accepted);
        assert!(
            fetch_alerts(world, &cookie, &tenant, &format!("kind=defender_tamper_protection&device_id={dev_srv2022}"))
                .await
                .alerts
                .is_empty(),
            "Server 2022 (20348) must be exempt under builtin DF-43"
        );

        let tenant_doc = DefenderPolicyDocument {
            expect_tamper_protection: Some(ScalarOverride::unlocked(Toggle::On)),
            ..DefenderPolicyDocument::default()
        };
        assign_tenant_defender_policy(world, &admin.id, &tenant, "Explicit Server TP", &tenant_doc).await;

        world.wall().set_ms(t0 + 60_000);
        let rep2 = PolicyReport {
            report_id: new_id().expect("rid"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha),
            collected_at_ms: t0 + 60_000,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(tp_false_obs),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws, &mut seq, rep2).await.status, PolicyReportAckStatus::Accepted);
        let alerts =
            fetch_alerts(world, &cookie, &tenant, &format!("kind=defender_tamper_protection&device_id={dev_srv2022}"))
                .await
                .alerts;
        assert_eq!(alerts.len(), 1, "explicit tenant expect_tamper_protection=On must alert on Server 2022");
        assert_eq!(alerts[0].severity, AlertSeverity::Warning);

        drop(ws);
        owned.stop().await;
    });
}

/// `AL-14.6`, `AL-9`, `AL-42.1`, `DF-48`, `DF-60`, `DF-64`, `DF-65`, `Q-264`, `Q-267`:
/// End-to-end lifecycle for `defender_server_undeclared` over real agent WebSockets + PostgreSQL 18 + operator API:
/// - Windows Server undeclared opens `warning` alert with expected detail, deduplicates repeats, and replays
///   idempotently on duplicate `report_id`;
/// - `DF-55` empty, `status_read_error`, `DefenderOff` while undeclared, `device_wall_clock`, and
///   `collected_offline = true` (`Q-264`) all leave the open alert untouched;
/// - declaring `defender` or `third_party`, or switching to `observe` (`DF-64`), resolves cleanly;
/// - healthy Windows 11 client opens zero alerts and creates zero `monitor_states` rows;
/// - client with `security_center_available = Some(false)` opens `warning` with client `action_required` and
///   recovers even while Defender is `DefenderOff` once WSC recovers (`DF-48`);
/// - `StaleMonitorSweeper` marks stale at custom `15 min -> 33 min` (`1_980_000 ms`) drift interval (`DF-65`);
/// - `/api/v1/fleet/alerts?kind=defender_server_undeclared`, `/api/v1/tenants/{t}/alerts?kind=...`,
///   operator acknowledgement (`AL-9`), and `is_safe_alert_kind("defender_server_undeclared")`.
#[test]
fn al_14_6_df_60_q_267_defender_server_undeclared_lifecycle() {
    assert!(crate::delivery::is_safe_alert_kind("defender_server_undeclared"));

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        // Start 45 minutes in the past so advancing +33 min for `StaleMonitorSweeper` stays <= PG `now()`.
        let mut ts = world.now_ms().saturating_sub(45 * 60 * 1_000);
        world.wall().set_ms(ts);

        let admin = world.operator("q267-admin", true).await;
        let cookie = world.session(&admin).await;
        ts = world.now_ms();
        let tenant = world.tenant(&cookie, "Q-267 Server Undeclared Tenant").await;

        // Configure 15-minute drift interval on the tenant so `DF-65` stale_after_ms = 1_980_000 ms (33 min).
        let drift_doc = DefenderPolicyDocument {
            drift_interval_minutes: Some(ScalarOverride::unlocked(15)),
            ..DefenderPolicyDocument::default()
        };
        assign_tenant_defender_policy(world, &admin.id, &tenant, "15m Drift Baseline", &drift_doc).await;

        // Enroll all five lab devices while the initial session's step-up proof is fresh (`D-14`).
        let (dev_srv, key_srv) = enroll_device(world, &cookie, &tenant, "Server-Undeclared", 0x61).await;
        let (dev_obs, key_obs) = enroll_device(world, &cookie, &tenant, "Server-Observe", 0x62).await;
        let (dev_win11, key_win11) = enroll_device(world, &cookie, &tenant, "Client-Healthy-11", 0x63).await;
        let (dev_wsc, key_wsc) = enroll_device(world, &cookie, &tenant, "Client-WSC-Down", 0x64).await;
        let (dev_3p, key_3p) = enroll_device(world, &cookie, &tenant, "Server-ThirdParty", 0x65).await;

        let setting_desired = |state: ComplianceState, reason: Option<&str>, desired: &str| PolicySettingReport {
            state,
            reason: reason.map(str::to_owned),
            owner: None,
            desired: Some(ownrmm_proto::json::Value::Str(desired.to_owned())),
            actual: None,
            unmet_dependencies: Vec::new(),
        };

        let server_undeclared_settings = || {
            BTreeMap::from([
                (
                    "realtime_protection".to_owned(),
                    setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
                ),
                (
                    "behavior_monitoring".to_owned(),
                    setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
                ),
                (
                    "server_primary_antivirus".to_owned(),
                    setting_desired(ComplianceState::Compliant, None, "undeclared"),
                ),
            ])
        };

        // --- 1. Windows Server 2022 undeclared + enforce + Active ---
        let srv_os = win_server_os("Windows Server 2022 Standard", "20348");
        let (mut ws_srv, mut seq_srv, sha_srv) =
            connect_defender_agent(world, &dev_srv, &key_srv, defender_hello(srv_os.clone(), ts - 20_000_000)).await;
        send_os_inventory(&mut ws_srv, &mut seq_srv, ts, &srv_os, Observed::ok(ts - 20_000_000), 1).await;

        let mut srv_obs = clean_defender_obs();
        srv_obs.security_center_available = None;

        let rep1_id = new_id().expect("rid1");
        let rep1 = PolicyReport {
            report_id: rep1_id.clone(),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: server_undeclared_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep1.clone()).await.status,
            PolicyReportAckStatus::Accepted
        );

        let srv_dedup = format!("defender_server_undeclared:{dev_srv}");
        let srv_alert_id = alert_incident_id(&tenant, &srv_dedup, 1);

        // Verify both `/api/v1/fleet/alerts?kind=defender_server_undeclared` and `/api/v1/tenants/{t}/alerts?kind=...`.
        let fleet_reply =
            world.call("GET", "/api/v1/fleet/alerts?kind=defender_server_undeclared", Some(&cookie), None).await;
        assert_eq!(fleet_reply.status, 200, "fleet alerts: {}", fleet_reply.text());
        let fleet_alerts: AlertListResponse = serde_json::from_slice(&fleet_reply.body).expect("fleet list");
        assert_eq!(fleet_alerts.alerts.len(), 1);
        assert_eq!(fleet_alerts.alerts[0].id, srv_alert_id);
        assert_eq!(fleet_alerts.alerts[0].kind, "defender_server_undeclared");
        assert_eq!(fleet_alerts.alerts[0].severity, AlertSeverity::Warning);

        let tenant_alerts = fetch_alerts(world, &cookie, &tenant, "kind=defender_server_undeclared").await;
        assert_eq!(tenant_alerts.alerts.len(), 1);
        assert_eq!(tenant_alerts.alerts[0].id, srv_alert_id);

        let det1 = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert_eq!(det1.alert.state, AlertState::Open);
        assert_eq!(det1.alert.severity, AlertSeverity::Warning);
        assert_eq!(det1.alert.title, "Primary antivirus is undeclared; Defender is not enforced");
        assert_eq!(det1.alert.occurrences, 1);
        assert_eq!(det1.detail["reason"], "server_antivirus_undeclared");
        assert_eq!(det1.detail["undeclared_settings"], 2);
        assert_eq!(det1.detail["server_primary_antivirus"], "undeclared");
        assert_eq!(det1.detail["windows_role"], "server");
        assert!(det1.detail.get("security_center_available").is_none());
        assert_eq!(
            det1.detail["action_required"],
            "Declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site."
        );

        // Duplicate `report_id` replay is idempotent (no occurrence bump, no duplicate event).
        assert_eq!(send_policy_report(&mut ws_srv, &mut seq_srv, rep1).await.status, PolicyReportAckStatus::Duplicate);
        let det_dup = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert_eq!(det_dup.alert.occurrences, 1);
        assert_eq!(det_dup.events.len(), 1);

        // Fresh repeat report deduplicates (occurrences -> 2, still 1 event).
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep2 = PolicyReport {
            report_id: new_id().expect("rid2"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: server_undeclared_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws_srv, &mut seq_srv, rep2).await.status, PolicyReportAckStatus::Accepted);
        let det2 = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert_eq!(det2.alert.occurrences, 2);
        assert_eq!(det2.events.len(), 1);

        // Operator acknowledges (`AL-9`) before negative-hold checks.
        let ack_reply = world
            .call(
                "POST",
                &format!("/api/v1/tenants/{tenant}/alerts/{srv_alert_id}/acknowledge"),
                Some(&cookie),
                Some(&sjson!({ "note": "Reviewing server primary AV policy" }).to_string()),
            )
            .await;
        assert_eq!(ack_reply.status, 200, "acknowledge AL-14.6 alert: {}", ack_reply.text());
        let ack_resp: AcknowledgeAlertResponse = serde_json::from_slice(&ack_reply.body).expect("ack resp");
        assert_eq!(ack_resp.alert.state, AlertState::Acknowledged);
        let ack_event_count = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await.events.len();
        assert_eq!(ack_event_count, 2);

        // --- 2. Non-clearing / ignored reports must leave open/acknowledged alert untouched ---
        let mut r_seq = 3u64;
        // 2a. `DF-55` empty settings
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_empty = PolicyReport {
            report_id: new_id().expect("rid_empty"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: None,
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::new(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_empty).await.status,
            PolicyReportAckStatus::Accepted
        );

        // 2b. `status_read_error` (`DF-10`)
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_err = PolicyReport {
            report_id: new_id().expect("rid_err"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::Error, None, Some("status_read_error")),
            )]),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_err).await.status,
            PolicyReportAckStatus::Accepted
        );

        // 2c. `DefenderOff` while `server_primary_antivirus = undeclared`
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_off = PolicyReport {
            report_id: new_id().expect("rid_off"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([
                ("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None)),
                (
                    "server_primary_antivirus".to_owned(),
                    setting_desired(ComplianceState::Compliant, None, "undeclared"),
                ),
            ]),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_off).await.status,
            PolicyReportAckStatus::Accepted
        );

        // 2d. `device_wall_clock` (`Q-50`) claiming healthy
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_clock = PolicyReport {
            report_id: new_id().expect("rid_clock"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::DeviceWallClock,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_clock).await.status,
            PolicyReportAckStatus::Accepted
        );

        // 2e. `collected_offline = true` (`Q-264`) claiming healthy
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_offline = PolicyReport {
            report_id: new_id().expect("rid_offline"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: true,
            settings: clean_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_offline).await.status,
            PolicyReportAckStatus::Accepted
        );

        let det_after_holds = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert_eq!(det_after_holds.alert.state, AlertState::Acknowledged);
        assert_eq!(det_after_holds.events.len(), ack_event_count, "none of the held/ignored reports may resolve");

        // --- 3. `StaleMonitorSweeper` marks stale at exact `15m -> 33m` (`1_980_000 ms`) drift interval (`DF-65`) ---
        // Last accepted observation was rep2 (at `ts - 5 * 60_000`), so advance to `rep2_ts + 1_980_000`.
        ts += 28 * 60 * 1_000;
        world.wall().set_ms(ts);
        let (_stx, srx) = tokio::sync::watch::channel(false);
        let sweep = run_stale_monitor_sweep_once(&world.state().0, &srx).await.expect("stale sweep");
        assert!(sweep.marked_stale >= 1, "expected defender_server_undeclared marked stale: {sweep:?}");
        let det_stale = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert!(det_stale.alert.observation_stale, "defender_server_undeclared must be observation_stale");
        assert_eq!(det_stale.events[0].event_kind, AlertEventKind::StaleMarked);
        assert_eq!(
            det_stale.events[0].detail["stale_after_ms"], 1_980_000,
            "StaleMonitorSweeper must use 15m drift threshold (1_980_000 ms)"
        );

        // --- 4. Declaring `defender` clears `observation_stale` and resolves cleanly ---
        let mut s_declared_defender = clean_settings();
        s_declared_defender.insert(
            "server_primary_antivirus".to_owned(),
            setting_desired(ComplianceState::Compliant, None, "defender"),
        );
        let rep_resolve_def = PolicyReport {
            report_id: new_id().expect("rid_res_def"),
            sequence: r_seq,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_srv),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: s_declared_defender,
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        r_seq += 1;
        assert_eq!(
            send_policy_report(&mut ws_srv, &mut seq_srv, rep_resolve_def).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det_resolved = fetch_alert_detail(world, &cookie, &tenant, &srv_alert_id).await;
        assert_eq!(det_resolved.alert.state, AlertState::Resolved);
        assert_eq!(det_resolved.alert.resolved_reason, Some(AlertResolvedReason::Recovered));
        assert!(!det_resolved.alert.observation_stale);

        // Separate server device opens undeclared and resolves via `third_party` (`ManagedElsewhere(OtherAntivirus)`).
        let (mut ws_3p, mut seq_3p, sha_3p) =
            connect_defender_agent(world, &dev_3p, &key_3p, defender_hello(srv_os.clone(), ts - 20_000_000)).await;
        send_os_inventory(&mut ws_3p, &mut seq_3p, ts, &srv_os, Observed::ok(ts - 20_000_000), 1).await;

        let rep_3p_open = PolicyReport {
            report_id: new_id().expect("rid_3p_open"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_3p),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: server_undeclared_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_3p, &mut seq_3p, rep_3p_open).await.status,
            PolicyReportAckStatus::Accepted
        );
        let srv_3p_alert_id = alert_incident_id(&tenant, &format!("defender_server_undeclared:{dev_3p}"), 1);
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &srv_3p_alert_id).await.alert.state, AlertState::Open);

        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_third_party = PolicyReport {
            report_id: new_id().expect("rid_3p"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_3p),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([
                (
                    "realtime_protection".to_owned(),
                    setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::OtherAntivirus), None),
                ),
                (
                    "server_primary_antivirus".to_owned(),
                    setting_desired(ComplianceState::Compliant, None, "third_party"),
                ),
            ]),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_3p, &mut seq_3p, rep_third_party).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(
            fetch_alert_detail(world, &cookie, &tenant, &srv_3p_alert_id).await.alert.state,
            AlertState::Resolved
        );
        drop(ws_3p);

        // --- 5. `observe` mode (`DF-64`): opens zero alerts initially, and switching to `observe` resolves ---
        let (mut ws_obs, mut seq_obs, sha_obs) =
            connect_defender_agent(world, &dev_obs, &key_obs, defender_hello(srv_os.clone(), ts - 20_000_000)).await;
        send_os_inventory(&mut ws_obs, &mut seq_obs, ts, &srv_os, Observed::ok(ts - 20_000_000), 1).await;

        let observe_settings = BTreeMap::from([
            (
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::NotEnforced, None, Some("observation_only")),
            ),
            ("server_primary_antivirus".to_owned(), setting_desired(ComplianceState::Compliant, None, "undeclared")),
        ]);
        let rep_obs_1 = PolicyReport {
            report_id: new_id().expect("rid_obs1"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_obs),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: observe_settings.clone(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_obs, &mut seq_obs, rep_obs_1).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert!(
            fetch_alerts(world, &cookie, &tenant, &format!("kind=defender_server_undeclared&device_id={dev_obs}"))
                .await
                .alerts
                .is_empty(),
            "observe mode must open zero defender_server_undeclared alerts"
        );

        // Switch to undeclared enforce -> opens; switch back to observe -> resolves!
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_obs_2 = PolicyReport {
            report_id: new_id().expect("rid_obs2"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_obs),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: server_undeclared_settings(),
            defender: Some(srv_obs.clone()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_obs, &mut seq_obs, rep_obs_2).await.status,
            PolicyReportAckStatus::Accepted
        );
        let obs_alert_id = alert_incident_id(&tenant, &format!("defender_server_undeclared:{dev_obs}"), 1);
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &obs_alert_id).await.alert.state, AlertState::Open);

        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_obs_3 = PolicyReport {
            report_id: new_id().expect("rid_obs3"),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_obs),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: observe_settings,
            defender: Some(srv_obs),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_obs, &mut seq_obs, rep_obs_3).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &obs_alert_id).await.alert.state, AlertState::Resolved);

        // --- 6. Healthy Windows 11 client opens zero alerts and creates zero `monitor_states` rows ---
        let client_os = win11_os();
        let (mut ws_c1, mut seq_c1, sha_c1) =
            connect_defender_agent(world, &dev_win11, &key_win11, defender_hello(client_os.clone(), ts - 20_000_000))
                .await;
        send_os_inventory(&mut ws_c1, &mut seq_c1, ts, &client_os, Observed::ok(ts - 20_000_000), 1).await;

        let rep_c1 = PolicyReport {
            report_id: new_id().expect("rid_c1"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_c1),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: clean_settings(),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws_c1, &mut seq_c1, rep_c1).await.status, PolicyReportAckStatus::Accepted);
        assert!(
            fetch_alerts(world, &cookie, &tenant, &format!("kind=defender_server_undeclared&device_id={dev_win11}"))
                .await
                .alerts
                .is_empty()
        );
        {
            let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope").expect("t");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock"), Some(false));
            let row = tx
                .lock_monitor_state_by_key(&format!("defender_server_undeclared:{dev_win11}"))
                .await
                .expect("lock ms");
            assert!(row.is_none(), "healthy Windows client must create zero idle monitor_states rows");
            tx.rollback().await;
        }

        // --- 7. `DF-48` Windows client with WSC unavailable opens warning with client `action_required`,
        //        and recovers even while Defender is `DefenderOff` once WSC recovers ---
        let (mut ws_wsc, mut seq_wsc, sha_wsc) =
            connect_defender_agent(world, &dev_wsc, &key_wsc, defender_hello(client_os.clone(), ts - 20_000_000)).await;
        send_os_inventory(&mut ws_wsc, &mut seq_wsc, ts, &client_os, Observed::ok(ts - 20_000_000), 1).await;

        let mut obs_wsc_down = clean_defender_obs();
        obs_wsc_down.security_center_available = Some(false);
        let rep_wsc_1 = PolicyReport {
            report_id: new_id().expect("rid_wsc1"),
            sequence: 1,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_wsc),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::NotEnforced, None, Some("server_antivirus_undeclared")),
            )]),
            defender: Some(obs_wsc_down),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_wsc_1).await.status,
            PolicyReportAckStatus::Accepted
        );
        let wsc_alert_id = alert_incident_id(&tenant, &format!("defender_server_undeclared:{dev_wsc}"), 1);
        let det_wsc_open = fetch_alert_detail(world, &cookie, &tenant, &wsc_alert_id).await;
        assert_eq!(det_wsc_open.alert.state, AlertState::Open);
        assert_eq!(det_wsc_open.alert.severity, AlertSeverity::Warning);
        assert_eq!(det_wsc_open.detail["security_center_available"], false);
        assert_eq!(det_wsc_open.detail["windows_role"], "client");
        assert_eq!(
            det_wsc_open.detail["action_required"],
            "Restore the Windows Security Center service on this client, or declare server_primary_antivirus as defender or third_party in a Defender policy targeting this device, tag, or site."
        );

        // WSC recovers (`security_center_available = Some(true)` + `server_primary_antivirus = NotApplicable(server_only)`)
        // while Defender is `DefenderOff` -> resolves `defender_server_undeclared` cleanly!
        ts += 60_000;
        world.wall().set_ms(ts);
        let mut obs_wsc_ok = clean_defender_obs();
        obs_wsc_ok.security_center_available = Some(true);
        let rep_wsc_2 = PolicyReport {
            report_id: new_id().expect("rid_wsc2"),
            sequence: 2,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_wsc),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([
                ("realtime_protection".to_owned(), setting_row(ComplianceState::DefenderOff, None, None)),
                (
                    "server_primary_antivirus".to_owned(),
                    setting_desired(ComplianceState::NotApplicable, Some("server_only"), "undeclared"),
                ),
            ]),
            defender: Some(obs_wsc_ok),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_wsc_2).await.status,
            PolicyReportAckStatus::Accepted
        );
        let det_wsc_res = fetch_alert_detail(world, &cookie, &tenant, &wsc_alert_id).await;
        assert_eq!(det_wsc_res.alert.state, AlertState::Resolved);
        assert_eq!(det_wsc_res.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // --- 8. `H03-04` (`AL-14.3`, `AL-14.4`, `AL-14.6`): `security_center_read_error` and `status_read_error`
        //        yield `NoOpinion` so open `defender_off` / `defender_managed_elsewhere` / `defender_server_undeclared`
        //        incidents stay open and never falsely resolve ---
        // Open `defender_off` on `dev_wsc` (2 consecutive `DefenderOff` reports: seq 2 already debounced 1, send seq 3).
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_off_2 = PolicyReport {
            report_id: new_id().expect("rid_off2"),
            sequence: 3,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_wsc),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::DefenderOff, None, None),
            )]),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_off_2).await.status,
            PolicyReportAckStatus::Accepted
        );
        let off_alert_id = alert_incident_id(&tenant, &format!("defender_off:{dev_wsc}"), 1);
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &off_alert_id).await.alert.state, AlertState::Open);

        // Send `security_center_read_error` (seq 4) and `status_read_error` (seq 5): `defender_off` MUST stay Open!
        for (seq_num, reason) in [(4u64, "security_center_read_error"), (5u64, "status_read_error")] {
            ts += 60_000;
            world.wall().set_ms(ts);
            let rep_err = PolicyReport {
                report_id: new_id().expect("rid_err"),
                sequence: seq_num,
                family: DEFENDER_FAMILY.to_owned(),
                schema_version: SchemaVersion::new(1, 0),
                policy_sha256: Some(sha_wsc),
                collected_at_ms: ts,
                time_source: InventoryTimeSource::ServerEstimate,
                collected_offline: false,
                settings: BTreeMap::from([(
                    "realtime_protection".to_owned(),
                    setting_row(ComplianceState::Error, None, Some(reason)),
                )]),
                defender: Some(clean_defender_obs()),
                raised_settings: Vec::new(),
            };
            assert_eq!(
                send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_err).await.status,
                PolicyReportAckStatus::Accepted
            );
            assert_eq!(
                fetch_alert_detail(world, &cookie, &tenant, &off_alert_id).await.alert.state,
                AlertState::Open,
                "H03-04: {reason} must yield NoOpinion and keep open defender_off alert open"
            );
        }

        // Open `defender_managed_elsewhere` on `dev_wsc` (seq 6), then verify `security_center_read_error` (seq 7) keeps it Open.
        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_me = PolicyReport {
            report_id: new_id().expect("rid_me"),
            sequence: 6,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_wsc),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::ManagedElsewhere, Some(PolicyOwner::OtherAntivirus), None),
            )]),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        assert_eq!(send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_me).await.status, PolicyReportAckStatus::Accepted);
        let me_alert_id = alert_incident_id(&tenant, &format!("defender_managed_elsewhere:{dev_wsc}"), 1);
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &me_alert_id).await.alert.state, AlertState::Open);

        ts += 60_000;
        world.wall().set_ms(ts);
        let rep_me_err = PolicyReport {
            report_id: new_id().expect("rid_me_err"),
            sequence: 7,
            family: DEFENDER_FAMILY.to_owned(),
            schema_version: SchemaVersion::new(1, 0),
            policy_sha256: Some(sha_wsc),
            collected_at_ms: ts,
            time_source: InventoryTimeSource::ServerEstimate,
            collected_offline: false,
            settings: BTreeMap::from([(
                "realtime_protection".to_owned(),
                setting_row(ComplianceState::Error, None, Some("security_center_read_error")),
            )]),
            defender: Some(clean_defender_obs()),
            raised_settings: Vec::new(),
        };
        assert_eq!(
            send_policy_report(&mut ws_wsc, &mut seq_wsc, rep_me_err).await.status,
            PolicyReportAckStatus::Accepted
        );
        assert_eq!(
            fetch_alert_detail(world, &cookie, &tenant, &me_alert_id).await.alert.state,
            AlertState::Open,
            "H03-04: security_center_read_error must yield NoOpinion and keep open defender_managed_elsewhere alert open"
        );

        drop(ws_wsc);
        drop(ws_c1);
        drop(ws_obs);
        drop(ws_srv);
        let _ = r_seq;
        owned.stop().await;
    });
}
