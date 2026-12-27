//! Real-socket + agent WebSocket + PostgreSQL 18 integration tests for `P2.6` Session 2:
//! tenant remote-access policy routes (`MT-143` to `MT-145`), `remote-access.v1` frame handling
//! (`PR-187` to `PR-190`), 3-source `unapproved_remote_access` monitoring (`AL-43`), reusable
//! `D-19` RustDesk relay identity verification (`AL-44`), multi-tenant isolation, active-device
//! guards, and `PR-149` old-agent compatibility.

use std::time::{Duration, Instant};

use ownrmm_db::{ArchiveOutcome, Hold, Role, TenantScope};
use ownrmm_proto::alert::{AlertResolvedReason, AlertSeverity, AlertState};
use ownrmm_proto::api::{AlertDetailResponse, AlertListResponse, DeviceInfo, TenantRemoteAccessPolicyResponse};
use ownrmm_proto::channel::{AgentFrame, ErrorFrame, SUBPROTOCOL_V1, ServerFrame};
use ownrmm_proto::encoding::Id;
use ownrmm_proto::inventory::{
    INVENTORY_FEATURE, InventoryAck, InventoryAckStatus, InventorySectionData, InventoryTimeSource, ObservationStatus,
    Observed, ServiceInfo, ServiceStartType, ServiceState, ServicesInventory, SoftwareArch, SoftwareInventory,
    SoftwarePackage, SoftwareScope, SoftwareSource, UnloadedProfilesSummary, split_section,
};
use ownrmm_proto::json::{self as proto_json, Value as ProtoValue};
use ownrmm_proto::remote_access::{
    ObservedProcesses, ObservedRustDeskState, REMOTE_ACCESS_FEATURE, RUSTDESK_RELAY_STALE_AFTER_MS, RemoteAccessReport,
    RemoteAccessReportAck, RemoteAccessReportAckStatus, RemoteAccessReportRejectReason, RustDeskConfigSource,
    RustDeskIdProblem, RustDeskObservationStatus, RustDeskRelayVerdictCode, RustDeskServiceState,
};
use ownrmm_proto::sign::SigningKey;
use ownrmm_proto::uninstall::{
    AgentUninstallReport, UNINSTALL_FEATURE, UninstallActorKind, UninstallActorReport, UninstallMechanism,
    UninstallSource,
};
use serde_json::json as sjson;

use super::channel::{TestWsClient, enroll_device, sample_hello};
use super::client::PATIENCE;
use super::world::{World, actions};
use super::*;

async fn until(what: &str, mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + PATIENCE;
    while !predicate() {
        assert!(Instant::now() < deadline, "timed out waiting for: {what}");
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

fn pkg(name: &str) -> SoftwarePackage {
    SoftwarePackage {
        name: name.to_owned(),
        version: "1.0.0".to_owned(),
        publisher: Some("Vendor".to_owned()),
        install_date_ms: None,
        scope: SoftwareScope::Machine,
        arch: SoftwareArch::X86_64,
        source: SoftwareSource::RegistryUninstall,
        account_name: None,
        account_sid: None,
    }
}

fn svc(name: &str, display_name: &str, state: ServiceState, exe: Option<&str>) -> ServiceInfo {
    ServiceInfo {
        name: name.to_owned(),
        display_name: display_name.to_owned(),
        state,
        start_type: ServiceStartType::Auto,
        account: Some("LocalSystem".to_owned()),
        executable_path: exe.map(str::to_owned),
    }
}

async fn connect_agent_with_features(
    world: &World,
    device_id: &Id,
    key: &SigningKey,
    features: &[&str],
) -> (TestWsClient, u64) {
    let mut ws = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
    let welcome = ws.authenticate(device_id, key, world.now_ms()).await;
    assert!(welcome.features.contains(&REMOTE_ACCESS_FEATURE.to_owned()));
    ws.send_agent_frame(1, None, AgentFrame::Hello(Box::new(sample_hello(features)))).await;
    until("agent hello registered", || {
        world.state().0.channels.connection_info(device_id).is_some_and(|info| info.hello_received)
    })
    .await;
    (ws, 2)
}

async fn send_software_inventory_with_unloaded(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    packages: Observed<Vec<SoftwarePackage>>,
    unloaded_profiles: UnloadedProfilesSummary,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> InventoryAck {
    let data = InventorySectionData::Software(Box::new(SoftwareInventory { packages, unloaded_profiles }));
    let chunks = split_section(&data, generation, collected_at_ms, time_source, 32_768).expect("split software");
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
    last_ack.expect("software inventory ack")
}

async fn send_software_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    packages: Observed<Vec<SoftwarePackage>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> InventoryAck {
    send_software_inventory_with_unloaded(
        ws,
        ws_seq,
        packages,
        UnloadedProfilesSummary { status: ObservationStatus::Ok, scanned_count: 0, failed_count: 0, detail: None },
        generation,
        collected_at_ms,
        time_source,
    )
    .await
}

async fn send_services_inventory(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    services: Observed<Vec<ServiceInfo>>,
    generation: u64,
    collected_at_ms: u64,
    time_source: InventoryTimeSource,
) -> InventoryAck {
    let data = InventorySectionData::Services(Box::new(ServicesInventory { services }));
    let chunks = split_section(&data, generation, collected_at_ms, time_source, 32_768).expect("split services");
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
    last_ack.expect("services inventory ack")
}

async fn send_remote_access_report(
    ws: &mut TestWsClient,
    ws_seq: &mut u64,
    report: RemoteAccessReport,
) -> RemoteAccessReportAck {
    let sent_seq = *ws_seq;
    *ws_seq += 1;
    ws.send_agent_frame(sent_seq, None, AgentFrame::RemoteAccessReport(Box::new(report))).await;
    loop {
        let framed = ws.recv_server_frame().await;
        match framed.frame {
            ServerFrame::RemoteAccessReportAck(ack) => {
                assert_eq!(framed.re, Some(sent_seq));
                return ack;
            }
            ServerFrame::PolicySet(_) => {}
            other => panic!("expected RemoteAccessReportAck, got {other:?}"),
        }
    }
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

async fn fetch_device(world: &World, cookie: &str, tenant: &Id, device_id: &Id) -> DeviceInfo {
    let path = format!("/api/v1/tenants/{tenant}/devices/{device_id}");
    let reply = world.call("GET", &path, Some(cookie), None).await;
    assert_eq!(reply.status, 200, "GET {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("DeviceInfo")
}

async fn put_remote_access_policy(
    world: &World,
    cookie: &str,
    tenant: &Id,
    body: serde_json::Value,
) -> TenantRemoteAccessPolicyResponse {
    let path = format!("/api/v1/tenants/{tenant}/remote-access-policy");
    let reply = world.call("PUT", &path, Some(cookie), Some(&body.to_string())).await;
    assert_eq!(reply.status, 200, "PUT {path}: {}", reply.text());
    serde_json::from_slice(&reply.body).expect("TenantRemoteAccessPolicyResponse")
}

async fn wait_for_reeval_pass(world: &World, previous_passes: u64) {
    until("remote-access policy re-evaluation pass completed", || {
        let reeval = &world.state().0.remote_access_reeval;
        reeval.passes_completed() > previous_passes && reeval.is_idle()
    })
    .await;
}

/// Proves `P2.6` criterion 1 & 2 (`AL-43`, `PR-187` to `PR-189`, `MT-144`, `MT-145.3`):
/// each of the three independent evidence sources (`installed_software`, `services`, `running_processes`)
/// independently raises a `high`-severity `unapproved_remote_access` alert and recovers cleanly when removed,
/// enforces sticky `tracked_sources` across degraded observations, keeps `alerts.title` static ASCII with
/// zero untrusted endpoint text, populates `DeviceInfo.remote_access`, and handles duplicate `report_id`.
#[test]
fn al_43_each_evidence_source_independently_alerts_and_recovers() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ra-src-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Sources").await;

        let (dev_sw, key_sw) = enroll_device(world, &cookie, &tenant, "Site-SW", 101).await;
        let (dev_svc, key_svc) = enroll_device(world, &cookie, &tenant, "Site-SVC", 102).await;
        let (dev_proc, key_proc) = enroll_device(world, &cookie, &tenant, "Site-PROC", 103).await;

        let all_features = &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE];
        let (mut ws_sw, mut seq_sw) = connect_agent_with_features(world, &dev_sw, &key_sw, all_features).await;
        let (mut ws_svc, mut seq_svc) = connect_agent_with_features(world, &dev_svc, &key_svc, all_features).await;
        let (mut ws_proc, mut seq_proc) = connect_agent_with_features(world, &dev_proc, &key_proc, all_features).await;

        // --- 1. Source A: `installed_software` on its own ---
        let ack = send_software_inventory(
            &mut ws_sw,
            &mut seq_sw,
            Observed::ok(vec![pkg("Mozilla Firefox"), pkg("7-Zip")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        assert!(fetch_alerts(world, &cookie, &tenant, "kind=unapproved_remote_access").await.alerts.is_empty());

        // Trigger with untrusted markup inside package name and `DeviceWallClock` (AL-43.1 evaluates both time sources).
        let ack = send_software_inventory(
            &mut ws_sw,
            &mut seq_sw,
            Observed::ok(vec![pkg("AnyDesk <script>alert(1)</script>")]),
            2,
            world.now_ms(),
            InventoryTimeSource::DeviceWallClock,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let sw_alerts =
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_sw}&kind=unapproved_remote_access")).await;
        assert_eq!(sw_alerts.alerts.len(), 1);
        let sw_alert = &sw_alerts.alerts[0];
        assert_eq!(sw_alert.severity, AlertSeverity::High);
        assert_eq!(sw_alert.state, AlertState::Open);
        assert_eq!(sw_alert.title, "Unapproved remote-access product detected");
        assert!(!sw_alert.title.contains("script"));
        let sw_detail = fetch_alert_detail(world, &cookie, &tenant, &sw_alert.id).await;
        assert_eq!(sw_detail.detail["evidence_sources"], sjson!(["installed_software"]));
        assert_eq!(sw_detail.detail["tracked_sources"], sjson!(["installed_software"]));
        assert_eq!(sw_detail.detail["products"][0]["product_id"], sjson!("anydesk"));

        // Remove software -> recovers cleanly.
        let ack = send_software_inventory(
            &mut ws_sw,
            &mut seq_sw,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            3,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let sw_after = fetch_alert_detail(world, &cookie, &tenant, &sw_alert.id).await;
        assert_eq!(sw_after.alert.state, AlertState::Resolved);
        assert_eq!(sw_after.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // --- 2. Source B: `services` on its own ---
        let ack = send_services_inventory(
            &mut ws_svc,
            &mut seq_svc,
            Observed::ok(vec![svc("EventLog", "Windows Event Log", ServiceState::Running, None)]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        assert!(
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_svc}&kind=unapproved_remote_access"))
                .await
                .alerts
                .is_empty()
        );

        // Stopped unauthorized RMM service still alerts (`AL-43.1`).
        let ack = send_services_inventory(
            &mut ws_svc,
            &mut seq_svc,
            Observed::ok(vec![svc(
                "TeamViewer",
                "TeamViewer Remote Control",
                ServiceState::Stopped,
                Some(r"C:\Program Files\TeamViewer\TeamViewer_Service.exe"),
            )]),
            2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let svc_alerts =
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_svc}&kind=unapproved_remote_access")).await;
        assert_eq!(svc_alerts.alerts.len(), 1);
        assert_eq!(svc_alerts.alerts[0].severity, AlertSeverity::High);
        assert_eq!(svc_alerts.alerts[0].state, AlertState::Open);
        assert_eq!(svc_alerts.alerts[0].title, "Unapproved remote-access product detected");
        let svc_detail = fetch_alert_detail(world, &cookie, &tenant, &svc_alerts.alerts[0].id).await;
        assert_eq!(svc_detail.detail["evidence_sources"], sjson!(["services"]));
        assert_eq!(svc_detail.detail["products"][0]["product_id"], sjson!("teamviewer"));

        // Remove service -> recovers cleanly.
        let ack = send_services_inventory(
            &mut ws_svc,
            &mut seq_svc,
            Observed::ok(vec![svc("EventLog", "Windows Event Log", ServiceState::Running, None)]),
            3,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let svc_after = fetch_alert_detail(world, &cookie, &tenant, &svc_alerts.alerts[0].id).await;
        assert_eq!(svc_after.alert.state, AlertState::Resolved);
        assert_eq!(svc_after.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // --- 3. Source C: `running_processes` on its own + duplicate ack + sticky `tracked_sources` ---
        let r1_id = Id::from_bytes([0x11; 16]);
        let r1 = RemoteAccessReport {
            report_id: r1_id.clone(),
            sequence: 1,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses { status: ObservationStatus::Ok, executables: vec!["svchost.exe".to_owned()] },
            rustdesk: ObservedRustDeskState::not_installed(),
        };
        let ack = send_remote_access_report(&mut ws_proc, &mut seq_proc, r1.clone()).await;
        assert_eq!(ack.status, RemoteAccessReportAckStatus::Accepted);
        assert_eq!(ack.report_id, r1_id);
        assert_eq!(ack.reason, None);

        // Duplicate `report_id` returns `duplicate` with zero mutation (`PR-189.4`).
        let dup = send_remote_access_report(&mut ws_proc, &mut seq_proc, r1).await;
        assert_eq!(dup.status, RemoteAccessReportAckStatus::Duplicate);

        // `DeviceInfo.remote_access` populated (`MT-145.3`).
        let dev_info = fetch_device(world, &cookie, &tenant, &dev_proc).await;
        let summary = dev_info.remote_access.expect("DeviceInfo.remote_access populated");
        assert_eq!(summary.processes_status, ObservationStatus::Ok);
        assert_eq!(summary.running_process_count, 1);
        assert_eq!(summary.rustdesk_status, RustDeskObservationStatus::NotInstalled);
        assert_eq!(summary.rustdesk_relay_verdict, RustDeskRelayVerdictCode::NoTenantRelayConfigured);

        // Detect unapproved process (`screenconnect.clientservice.exe`).
        let r2 = RemoteAccessReport {
            report_id: Id::from_bytes([0x12; 16]),
            sequence: 2,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses {
                status: ObservationStatus::Ok,
                executables: vec!["screenconnect.clientservice.exe".to_owned(), "svchost.exe".to_owned()],
            },
            rustdesk: ObservedRustDeskState::not_installed(),
        };
        let ack = send_remote_access_report(&mut ws_proc, &mut seq_proc, r2).await;
        assert_eq!(ack.status, RemoteAccessReportAckStatus::Accepted);
        let proc_alerts =
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_proc}&kind=unapproved_remote_access")).await;
        assert_eq!(proc_alerts.alerts.len(), 1);
        assert_eq!(proc_alerts.alerts[0].severity, AlertSeverity::High);
        assert_eq!(proc_alerts.alerts[0].state, AlertState::Open);
        let proc_detail = fetch_alert_detail(world, &cookie, &tenant, &proc_alerts.alerts[0].id).await;
        assert_eq!(proc_detail.detail["evidence_sources"], sjson!(["running_processes"]));
        assert_eq!(proc_detail.detail["tracked_sources"], sjson!(["running_processes"]));
        assert_eq!(proc_detail.detail["products"][0]["product_id"], sjson!("screenconnect"));

        // Sticky `tracked_sources` (`AL-43.3`): degraded `AccessDenied` process report + clean software inventory
        // must NOT falsely resolve the open alert.
        let r3 = RemoteAccessReport {
            report_id: Id::from_bytes([0x13; 16]),
            sequence: 3,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses { status: ObservationStatus::AccessDenied, executables: Vec::new() },
            rustdesk: ObservedRustDeskState::not_installed(),
        };
        assert_eq!(
            send_remote_access_report(&mut ws_proc, &mut seq_proc, r3).await.status,
            RemoteAccessReportAckStatus::Accepted
        );
        let ack = send_software_inventory(
            &mut ws_proc,
            &mut seq_proc,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let still_open = fetch_alert_detail(world, &cookie, &tenant, &proc_alerts.alerts[0].id).await;
        assert_eq!(still_open.alert.state, AlertState::Open, "degraded source must not falsely clear alert");

        // Fresh `Ok` running_processes without ScreenConnect resolves cleanly.
        let r4 = RemoteAccessReport {
            report_id: Id::from_bytes([0x14; 16]),
            sequence: 4,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses { status: ObservationStatus::Ok, executables: vec!["svchost.exe".to_owned()] },
            rustdesk: ObservedRustDeskState::not_installed(),
        };
        assert_eq!(
            send_remote_access_report(&mut ws_proc, &mut seq_proc, r4).await.status,
            RemoteAccessReportAckStatus::Accepted
        );
        let resolved = fetch_alert_detail(world, &cookie, &tenant, &proc_alerts.alerts[0].id).await;
        assert_eq!(resolved.alert.state, AlertState::Resolved);
        assert_eq!(resolved.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        drop(ws_sw);
        drop(ws_svc);
        drop(ws_proc);
        owned.stop().await;
    });
}

/// Proves `MT-145.2` & `AL-43`: tenant allowlist updates suppress/recover allowlisted products via the
/// bounded background re-evaluation worker, skip audit & wake on no-op (`MT-72`), handle same-millisecond
/// policy flips without `AL-6.1` key collision (`ra:policy:<updated_ms>:<policy_sha16>`), and re-alert when
/// a product is removed from the allowlist.
#[test]
fn mt_145_al_43_tenant_allowlist_suppresses_recovers_and_realerts_via_reevaluator() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ra-allow-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Allowlist").await;

        let (dev_id, dev_key) = enroll_device(world, &cookie, &tenant, "Branch", 201).await;
        let (mut ws, mut seq) =
            connect_agent_with_features(world, &dev_id, &dev_key, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;

        // Stop the wall clock to also prove same-ms policy updates never collide on `AL-6.1` (`AL-43.5`).
        world.wall().stop();

        // Trigger two products across two sources -> single consolidated incident.
        send_software_inventory(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("AnyDesk 8.0")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        send_services_inventory(
            &mut ws,
            &mut seq,
            Observed::ok(vec![svc("TeamViewer", "TeamViewer", ServiceState::Running, None)]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;

        let open = fetch_alerts(world, &cookie, &tenant, "kind=unapproved_remote_access").await;
        assert_eq!(open.alerts.len(), 1);
        let alert_id = open.alerts[0].id.clone();
        assert_eq!(open.alerts[0].title, "2 unapproved remote-access products detected");
        assert_eq!(open.alerts[0].severity, AlertSeverity::High);

        // Allowlist `anydesk` only -> background re-evaluation updates open incident to 1 product (`teamviewer`).
        let passes_before = world.state().0.remote_access_reeval.passes_completed();
        let audit_before = world.tenant_audit(&tenant, &admin).await.len();
        let resp = put_remote_access_policy(
            world,
            &cookie,
            &tenant,
            sjson!({ "allowed_products": ["anydesk"], "rustdesk_relay": null }),
        )
        .await;
        assert_eq!(resp.allowed_products, vec!["anydesk"]);
        wait_for_reeval_pass(world, passes_before).await;

        let audit_after = world.tenant_audit(&tenant, &admin).await;
        assert_eq!(audit_after.len(), audit_before + 1);
        let last_audit = audit_after.last().expect("audit");
        assert_eq!(last_audit.entry.action, "tenant.remote_access_policy_update");
        assert_eq!(
            last_audit.entry.detail.get("changed_fields"),
            Some(&ProtoValue::Array(vec![ProtoValue::Str("allowed_products".to_owned())]))
        );

        let after_one = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(after_one.alert.state, AlertState::Open);
        assert_eq!(after_one.alert.title, "Unapproved remote-access product detected");
        assert_eq!(after_one.detail["unapproved_product_count"], sjson!(1));
        assert_eq!(after_one.detail["products"][0]["product_id"], sjson!("teamviewer"));

        // Allowlist both `teamviewer` and `anydesk` (unsorted input -> canonical sorted output) -> resolves cleanly!
        let passes_before = world.state().0.remote_access_reeval.passes_completed();
        let resp = put_remote_access_policy(
            world,
            &cookie,
            &tenant,
            sjson!({ "allowed_products": ["teamviewer", "anydesk"], "rustdesk_relay": null }),
        )
        .await;
        assert_eq!(resp.allowed_products, vec!["anydesk", "teamviewer"]);
        wait_for_reeval_pass(world, passes_before).await;

        let resolved = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(resolved.alert.state, AlertState::Resolved);
        assert_eq!(resolved.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        // Pure no-op PUT writes 0 audit entries and triggers 0 re-evaluation passes (`MT-72`).
        let audit_noop_before = world.tenant_audit(&tenant, &admin).await.len();
        let passes_noop_before = world.state().0.remote_access_reeval.passes_completed();
        let noop = put_remote_access_policy(
            world,
            &cookie,
            &tenant,
            sjson!({ "allowed_products": ["anydesk", "teamviewer"], "rustdesk_relay": null }),
        )
        .await;
        assert_eq!(noop.allowed_products, vec!["anydesk", "teamviewer"]);
        assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), audit_noop_before);
        assert_eq!(world.state().0.remote_access_reeval.passes_completed(), passes_noop_before);

        // Remove `anydesk` from allowlist at the EXACT same stopped wall-clock ms -> re-alerts!
        let passes_before = world.state().0.remote_access_reeval.passes_completed();
        put_remote_access_policy(
            world,
            &cookie,
            &tenant,
            sjson!({ "allowed_products": ["teamviewer"], "rustdesk_relay": null }),
        )
        .await;
        wait_for_reeval_pass(world, passes_before).await;

        let reopened = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(reopened.alert.state, AlertState::Open);
        assert_eq!(reopened.alert.severity, AlertSeverity::High);
        assert_eq!(reopened.detail["products"][0]["product_id"], sjson!("anydesk"));

        drop(ws);
        owned.stop().await;
    });
}

/// Proves `D-19` & `AL-44`: RustDesk pointed at the tenant's own configured relay (exact host, port,
/// optional explicit `relay_host`, and public key) is allowed by default with `allowed_products: []`,
/// whereas missing tenant config, missing observation, stale observation, unknown/unconfigured/ambiguous/
/// unreadable/parse_error/unavailable status, or any mismatch in host, explicit relay host, port, or key
/// NEVER inherits the trusted exception and raises a `high`-severity alert.
#[test]
fn al_44_d_19_rustdesk_trusted_relay_allowed_and_unknown_or_mismatched_always_alerts() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ra-rd-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic RustDesk").await;

        let (dev_id, dev_key) = enroll_device(world, &cookie, &tenant, "Clinic-Main", 131).await;
        let (mut ws, mut seq) =
            connect_agent_with_features(world, &dev_id, &dev_key, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;

        let matching_rustdesk = || ObservedRustDeskState {
            status: RustDeskObservationStatus::Configured,
            server_host: Some("rustdesk.clinic.example".to_owned()),
            server_port: Some(21116),
            relay_host: Some("rustdesk.clinic.example".to_owned()),
            public_key: Some("ClinicPubKey1234567890==".to_owned()),
            config_source: Some(RustDeskConfigSource::LocalService),
            client_id: Some("123456789".to_owned()),
            service_version: Some("1.3.2".to_owned()),
            service_state: None,
            client_id_problem: None,
        };

        let mut report_seq = 1u64;
        let mut next_report = |rustdesk: ObservedRustDeskState, now_ms: u64| {
            let s = report_seq;
            report_seq += 1;
            let mut bytes = [0x30u8; 16];
            bytes[15] = u8::try_from(s).expect("u8");
            RemoteAccessReport {
                report_id: Id::from_bytes(bytes),
                sequence: s,
                collected_at_ms: now_ms,
                time_source: InventoryTimeSource::ServerEstimate,
                processes: ObservedProcesses {
                    status: ObservationStatus::Ok,
                    executables: vec!["rustdesk.exe".to_owned()],
                },
                rustdesk,
            }
        };

        // Case A: No tenant relay configured -> alerts with `no_tenant_relay_configured`.
        send_remote_access_report(&mut ws, &mut seq, next_report(matching_rustdesk(), world.now_ms())).await;
        let alerts = fetch_alerts(world, &cookie, &tenant, "kind=unapproved_remote_access").await;
        assert_eq!(alerts.alerts.len(), 1);
        let alert_id = alerts.alerts[0].id.clone();
        assert_eq!(alerts.alerts[0].severity, AlertSeverity::High);
        let detail = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(detail.detail["products"][0]["rustdesk_relay_verdict"], sjson!("no_tenant_relay_configured"));
        assert_eq!(
            fetch_device(world, &cookie, &tenant, &dev_id).await.remote_access.expect("ra").rustdesk_relay_verdict,
            RustDeskRelayVerdictCode::NoTenantRelayConfigured
        );

        // Case B: Configure matching tenant relay (with empty allowlist!) -> D-19 default exception resolves alert.
        let passes = world.state().0.remote_access_reeval.passes_completed();
        put_remote_access_policy(
            world,
            &cookie,
            &tenant,
            sjson!({
                "allowed_products": [],
                "rustdesk_relay": {
                    "host": "RUSTDESK.CLINIC.EXAMPLE.",
                    "port": 21116,
                    "public_key": "ClinicPubKey1234567890=="
                }
            }),
        )
        .await;
        wait_for_reeval_pass(world, passes).await;
        let resolved = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(resolved.alert.state, AlertState::Resolved);
        let dev_summary = fetch_device(world, &cookie, &tenant, &dev_id).await.remote_access.expect("ra");
        assert_eq!(dev_summary.rustdesk_relay_verdict, RustDeskRelayVerdictCode::TrustedMatch);
        assert_eq!(dev_summary.rustdesk_client_id.as_deref(), Some("123456789"));
        assert_eq!(dev_summary.rustdesk_service_version.as_deref(), Some("1.3.2"));

        // Verify audit entry recorded changed_fields without leaking raw public key string.
        let audit_entries = world.tenant_audit(&tenant, &admin).await;
        let policy_entry = audit_entries.last().expect("policy audit");
        assert_eq!(policy_entry.entry.action, "tenant.remote_access_policy_update");
        assert_eq!(
            policy_entry.entry.detail.get("changed_fields"),
            Some(&ProtoValue::Array(vec![
                ProtoValue::Str("rustdesk_relay_host".to_owned()),
                ProtoValue::Str("rustdesk_relay_port".to_owned()),
                ProtoValue::Str("rustdesk_relay_public_key".to_owned()),
            ]))
        );
        let canonical_detail =
            String::from_utf8(proto_json::to_canonical(&ProtoValue::Object(policy_entry.entry.detail.clone())))
                .expect("utf8");
        assert!(!canonical_detail.contains("ClinicPubKey1234567890=="));

        // Cases C–G: Every mismatched or unknown relay fails closed as `high` alert.
        let bad_cases: Vec<(&str, ObservedRustDeskState, &str, RustDeskRelayVerdictCode)> = vec![
            (
                "wrong host",
                ObservedRustDeskState { server_host: Some("evil.relay.example".to_owned()), ..matching_rustdesk() },
                "host_mismatch",
                RustDeskRelayVerdictCode::HostMismatch,
            ),
            (
                "wrong explicit relay_host",
                ObservedRustDeskState { relay_host: Some("evil-hbbr.example".to_owned()), ..matching_rustdesk() },
                "host_mismatch",
                RustDeskRelayVerdictCode::HostMismatch,
            ),
            (
                "wrong port",
                ObservedRustDeskState { server_port: Some(21118), ..matching_rustdesk() },
                "port_mismatch",
                RustDeskRelayVerdictCode::PortMismatch,
            ),
            (
                "wrong key",
                ObservedRustDeskState { public_key: Some("WrongKey99999999==".to_owned()), ..matching_rustdesk() },
                "key_mismatch",
                RustDeskRelayVerdictCode::KeyMismatch,
            ),
            (
                "unconfigured",
                ObservedRustDeskState {
                    status: RustDeskObservationStatus::Unconfigured,
                    server_host: None,
                    server_port: None,
                    relay_host: None,
                    public_key: None,
                    config_source: Some(RustDeskConfigSource::LocalService),
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                },
                "relay_unknown",
                RustDeskRelayVerdictCode::RelayUnknown,
            ),
            (
                "ambiguous",
                ObservedRustDeskState {
                    status: RustDeskObservationStatus::Ambiguous,
                    server_host: None,
                    server_port: None,
                    relay_host: None,
                    public_key: None,
                    config_source: Some(RustDeskConfigSource::Unknown),
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                },
                "relay_unknown",
                RustDeskRelayVerdictCode::RelayUnknown,
            ),
            (
                "unreadable",
                ObservedRustDeskState {
                    status: RustDeskObservationStatus::Unreadable,
                    server_host: None,
                    server_port: None,
                    relay_host: None,
                    public_key: None,
                    config_source: Some(RustDeskConfigSource::LocalService),
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                },
                "relay_unknown",
                RustDeskRelayVerdictCode::RelayUnknown,
            ),
            (
                "parse_error",
                ObservedRustDeskState {
                    status: RustDeskObservationStatus::ParseError,
                    server_host: None,
                    server_port: None,
                    relay_host: None,
                    public_key: None,
                    config_source: Some(RustDeskConfigSource::LocalService),
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                },
                "relay_unknown",
                RustDeskRelayVerdictCode::RelayUnknown,
            ),
            (
                "unavailable",
                ObservedRustDeskState {
                    status: RustDeskObservationStatus::Unavailable,
                    server_host: None,
                    server_port: None,
                    relay_host: None,
                    public_key: None,
                    config_source: None,
                    client_id: None,
                    service_version: None,
                    service_state: None,
                    client_id_problem: None,
                },
                "relay_unknown",
                RustDeskRelayVerdictCode::RelayUnknown,
            ),
        ];

        for (label, obs_state, expected_code, expected_enum) in bad_cases {
            world.wall().advance_ms(1_000);
            let ack = send_remote_access_report(&mut ws, &mut seq, next_report(obs_state, world.now_ms())).await;
            assert_eq!(ack.status, RemoteAccessReportAckStatus::Accepted, "{label}");
            let cur = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
            assert_eq!(cur.alert.state, AlertState::Open, "{label} must open/keep alert");
            assert_eq!(cur.alert.severity, AlertSeverity::High, "{label}");
            assert_eq!(cur.detail["products"][0]["rustdesk_relay_verdict"], sjson!(expected_code), "{label}");
            assert_eq!(
                fetch_device(world, &cookie, &tenant, &dev_id).await.remote_access.expect("ra").rustdesk_relay_verdict,
                expected_enum,
                "{label}"
            );
        }

        // Case H: Restore matching relay -> transition #4 within 60 min enters AL-7 flapping (holding incident Open),
        // then after `flap_clear_ms` (30 min) a fresh matching report clears flapping and resolves cleanly.
        // Then advance past RUSTDESK_RELAY_STALE_AFTER_MS -> stale observation NEVER inherits trusted exception
        // when fresh software inventory shows RustDesk!
        world.wall().advance_ms(1_000);
        send_remote_access_report(&mut ws, &mut seq, next_report(matching_rustdesk(), world.now_ms())).await;
        let flapping_detail = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(flapping_detail.alert.state, AlertState::Open);
        assert!(flapping_detail.alert.flapping, "4th transition within 60 min should enter AL-7 flapping");

        world.wall().advance_ms(1_800_000);
        send_remote_access_report(&mut ws, &mut seq, next_report(matching_rustdesk(), world.now_ms())).await;
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &alert_id).await.alert.state, AlertState::Resolved);

        world.wall().advance_ms(RUSTDESK_RELAY_STALE_AFTER_MS);
        send_software_inventory(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("RustDesk 1.3.2")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        let stale_alert = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(stale_alert.alert.state, AlertState::Open, "stale relay observation must never inherit trust");
        assert_eq!(stale_alert.detail["products"][0]["rustdesk_relay_verdict"], sjson!("observation_stale"));

        // Case I: Separate device with NO remote_access.report (e.g. old agent) reporting RustDesk in software
        // inventory NEVER inherits the trusted exception (`observation_missing`).
        let fresh_cookie = world.session(&admin).await;
        let (dev_old, key_old) = enroll_device(world, &fresh_cookie, &tenant, "Clinic-Old", 132).await;
        let (mut ws_old, mut seq_old) =
            connect_agent_with_features(world, &dev_old, &key_old, &[INVENTORY_FEATURE]).await;
        send_software_inventory(
            &mut ws_old,
            &mut seq_old,
            Observed::ok(vec![pkg("RustDesk")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        let old_alerts =
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_old}&kind=unapproved_remote_access")).await;
        assert_eq!(old_alerts.alerts.len(), 1);
        let old_detail = fetch_alert_detail(world, &cookie, &tenant, &old_alerts.alerts[0].id).await;
        assert_eq!(old_detail.detail["products"][0]["rustdesk_relay_verdict"], sjson!("observation_missing"));

        // Case J: the list of allowed products does not excuse a relay that nobody has seen for a while, or never, as long as the
        // tenant has named its own (`AL-46`; until `P4.1a` it did). Without one the list decides alone.
        let relay = sjson!({
            "host": "rustdesk.clinic.example",
            "port": 21116,
            "public_key": "ClinicPubKey1234567890=="
        });
        for (relay, state) in [(relay, AlertState::Open), (sjson!(null), AlertState::Resolved)] {
            let passes = world.state().0.remote_access_reeval.passes_completed();
            let policy = sjson!({ "allowed_products": ["rustdesk"], "rustdesk_relay": relay });
            put_remote_access_policy(world, &cookie, &tenant, policy).await;
            wait_for_reeval_pass(world, passes).await;
            for alert in [&alert_id, &old_alerts.alerts[0].id] {
                assert_eq!(fetch_alert_detail(world, &cookie, &tenant, alert).await.alert.state, state);
            }
        }

        drop(ws);
        drop(ws_old);
        owned.stop().await;
    });
}

/// Proves multi-tenant isolation, `PR-58` pre-`hello` & `PR-122` unnegotiated `remote-access.v1` refusal,
/// `PR-149` old-agent compatibility, archived tenant refusal (`MT-7`, `PR-189.1`, `MT-145`), revoked-device
/// guard (`PR-110`), and confirmed `agent_removed` restriction (`PR-186.3`, `PR-187.2`, `PR-189.3`).
#[test]
fn pr_149_pr_187_pr_189_mt_144_isolation_guards_and_compatibility() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ra-guard-admin", true).await;
        let cookie_admin = world.session(&admin).await;
        let tenant_a = world.tenant(&cookie_admin, "Clinic Alpha").await;
        let tenant_b = world.tenant(&cookie_admin, "Clinic Beta").await;

        let admin_a = world.operator("ra-admin-a", false).await;
        world.give(&tenant_a, &admin, &admin_a, Role::TenantAdmin).await;
        let cookie_a = world.session(&admin_a).await;

        // Foreign tenant GET/PUT return 404 (`MT-65`, `MT-145`).
        let foreign_get =
            world.call("GET", &format!("/api/v1/tenants/{tenant_b}/remote-access-policy"), Some(&cookie_a), None).await;
        assert_eq!((foreign_get.status, error_code(&foreign_get).as_str()), (404, "not_found"));
        let foreign_put = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_b}/remote-access-policy"),
                Some(&cookie_a),
                Some(r#"{"allowed_products":["anydesk"],"rustdesk_relay":null}"#),
            )
            .await;
        assert_eq!((foreign_put.status, error_code(&foreign_put).as_str()), (404, "not_found"));

        let (dev_a, key_a) = enroll_device(world, &cookie_admin, &tenant_a, "Site-A", 141).await;
        let (dev_b, key_b) = enroll_device(world, &cookie_admin, &tenant_b, "Site-B1", 142).await;
        let (dev_rem, key_rem) = enroll_device(world, &cookie_admin, &tenant_b, "Site-B2", 143).await;

        // 1. Pre-`hello` (`PR-58`) and unnegotiated (`PR-122`, `PR-187.2`) refusal + `PR-149` old-agent compatibility.
        let mut ws_b = TestWsClient::connect(world.server.address(Listener::Agent), CLIENT, SUBPROTOCOL_V1).await;
        let welcome_b = ws_b.authenticate(&dev_b, &key_b, world.now_ms()).await;
        assert!(welcome_b.features.contains(&REMOTE_ACCESS_FEATURE.to_owned()));

        let sample_report = |byte: u8| RemoteAccessReport {
            report_id: Id::from_bytes([byte; 16]),
            sequence: u64::from(byte),
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses { status: ObservationStatus::Ok, executables: vec!["anydesk.exe".to_owned()] },
            rustdesk: ObservedRustDeskState::not_installed(),
        };

        // Before `hello` -> `error(not_allowed)`, connection stays open.
        ws_b.send_agent_frame(1, None, AgentFrame::RemoteAccessReport(Box::new(sample_report(1)))).await;
        let err1 = ws_b.recv_server_frame().await;
        assert_eq!(err1.re, Some(1));
        assert!(matches!(err1.frame, ServerFrame::Error(ref e) if e.code == ErrorFrame::NOT_ALLOWED));

        // Send `hello` WITHOUT `remote-access.v1` (old agent, `PR-149`).
        ws_b.send_agent_frame(2, None, AgentFrame::Hello(Box::new(sample_hello(&[INVENTORY_FEATURE])))).await;
        until("old agent B hello", || {
            world.state().0.channels.connection_info(&dev_b).is_some_and(|i| i.hello_received)
        })
        .await;

        // Unnegotiated `remote_access.report` -> `error(not_allowed)`, connection stays open.
        ws_b.send_agent_frame(3, None, AgentFrame::RemoteAccessReport(Box::new(sample_report(2)))).await;
        let err2 = loop {
            let f = ws_b.recv_server_frame().await;
            if !matches!(f.frame, ServerFrame::PolicySet(_)) {
                break f;
            }
        };
        assert_eq!(err2.re, Some(3));
        assert!(matches!(err2.frame, ServerFrame::Error(ref e) if e.code == ErrorFrame::NOT_ALLOWED));

        // Old agent's `inventory.software` STILL evaluates `unapproved_remote_access` (`PR-187.3`).
        let mut seq_b = 4;
        send_software_inventory(
            &mut ws_b,
            &mut seq_b,
            Observed::ok(vec![pkg("AnyDesk")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(
            fetch_alerts(world, &cookie_admin, &tenant_b, "kind=unapproved_remote_access").await.alerts.len(),
            1
        );

        // Tenant A allowlists `anydesk`: Tenant B's alert MUST remain untouched (multi-tenant isolation).
        let passes = world.state().0.remote_access_reeval.passes_completed();
        put_remote_access_policy(
            world,
            &cookie_a,
            &tenant_a,
            sjson!({ "allowed_products": ["anydesk"], "rustdesk_relay": null }),
        )
        .await;
        wait_for_reeval_pass(world, passes).await;
        let b_alerts = fetch_alerts(world, &cookie_admin, &tenant_b, "kind=unapproved_remote_access").await;
        assert_eq!(b_alerts.alerts.len(), 1);
        assert_eq!(b_alerts.alerts[0].state, AlertState::Open);

        // 2. Confirmed `agent_removed` refuses `remote_access.report` with `error(not_allowed)` (`PR-186.3`, `PR-187.2`).
        let (mut ws_rem, seq_rem) =
            connect_agent_with_features(world, &dev_rem, &key_rem, &[REMOTE_ACCESS_FEATURE, UNINSTALL_FEATURE]).await;
        ws_rem
            .send_agent_frame(
                seq_rem,
                None,
                AgentFrame::AgentUninstallReport(Box::new(AgentUninstallReport {
                    report_id: Id::from_bytes([0x77; 16]),
                    source: UninstallSource::Local,
                    request_id: None,
                    mechanism: UninstallMechanism::Cli,
                    actor: UninstallActorReport {
                        kind: UninstallActorKind::WindowsAccount,
                        name: Some("CORP\\alice".to_owned()),
                        sid: None,
                    },
                    collected_at_ms: world.now_ms(),
                    time_source: InventoryTimeSource::ServerEstimate,
                })),
            )
            .await;
        loop {
            let f = ws_rem.recv_server_frame().await;
            if matches!(f.frame, ServerFrame::AgentUninstallAck(_)) {
                break;
            }
        }
        ws_rem.send_close(1000, "done").await;

        // Reconnect removed device (allowed for lost-ack retries) and send `remote_access.report` -> `not_allowed`.
        let (mut ws_rem2, seq_rem2) =
            connect_agent_with_features(world, &dev_rem, &key_rem, &[REMOTE_ACCESS_FEATURE, UNINSTALL_FEATURE]).await;
        ws_rem2.send_agent_frame(seq_rem2, None, AgentFrame::RemoteAccessReport(Box::new(sample_report(9)))).await;
        let rem_err = loop {
            let f = ws_rem2.recv_server_frame().await;
            if !matches!(f.frame, ServerFrame::PolicySet(_)) {
                break f;
            }
        };
        assert_eq!(rem_err.re, Some(seq_rem2));
        assert!(matches!(rem_err.frame, ServerFrame::Error(ref e) if e.code == ErrorFrame::NOT_ALLOWED));
        assert!(fetch_device(world, &cookie_admin, &tenant_b, &dev_rem).await.remote_access.is_none());

        // 3. Revoking `dev_b` resolves its open alert, and a subsequent policy re-evaluation does not reopen it.
        let fresh_admin = world.session(&admin).await;
        let rev = world
            .call("POST", &format!("/api/v1/tenants/{tenant_b}/devices/{dev_b}/revoke"), Some(&fresh_admin), Some("{}"))
            .await;
        assert_eq!(rev.status, 200);
        let b_after_rev = fetch_alert_detail(world, &fresh_admin, &tenant_b, &b_alerts.alerts[0].id).await;
        assert_eq!(b_after_rev.alert.state, AlertState::Resolved);
        assert_eq!(b_after_rev.alert.resolved_reason, Some(AlertResolvedReason::DeviceRevoked));

        let passes = world.state().0.remote_access_reeval.passes_completed();
        put_remote_access_policy(
            world,
            &fresh_admin,
            &tenant_b,
            sjson!({ "allowed_products": ["teamviewer"], "rustdesk_relay": null }),
        )
        .await;
        wait_for_reeval_pass(world, passes).await;
        let b_still_rev = fetch_alert_detail(world, &fresh_admin, &tenant_b, &b_alerts.alerts[0].id).await;
        assert_eq!(b_still_rev.alert.state, AlertState::Resolved, "revoked device must not reopen alert");

        // 4. Archived tenant (`MT-7`, `PR-189.1`, `MT-145`): archive tenant A directly via `ownrmm-db` without firing
        // `channels.revoke_tenant` so the live socket exercises the in-flight `ArchivedTenant` race and receives
        // `rejected(archived_tenant)`, while operator API returns `200`/`409` for super_admin and `404`/`404` for tenant_admin.
        let (mut ws_a, mut seq_a) = connect_agent_with_features(world, &dev_a, &key_a, &[REMOTE_ACCESS_FEATURE]).await;
        let fresh_admin2 = world.session(&admin).await;
        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant_a).await.expect("lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("tx");
            tx.lock_tenant(Hold::Exclusive).await.expect("lock tenant");
            let outcome = tx.archive_tenant(&admin.id, world.now_ms()).await.expect("archive");
            assert!(matches!(outcome, ArchiveOutcome::Archived { .. }));
            tx.commit().await.expect("commit archive");
        }

        // Tenant A's agent sends a fresh report on an archived tenant -> `rejected(archived_tenant)`.
        let arch_ack = send_remote_access_report(&mut ws_a, &mut seq_a, sample_report(15)).await;
        assert_eq!(arch_ack.status, RemoteAccessReportAckStatus::Rejected);
        assert_eq!(arch_ack.reason, Some(RemoteAccessReportRejectReason::ArchivedTenant));

        // Super admin GET 200 / PUT 409; tenant_admin GET 404 / PUT 404.
        let sa_get = world
            .call("GET", &format!("/api/v1/tenants/{tenant_a}/remote-access-policy"), Some(&fresh_admin2), None)
            .await;
        assert_eq!(sa_get.status, 200);
        let sa_put = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/remote-access-policy"),
                Some(&fresh_admin2),
                Some(r#"{"allowed_products":[],"rustdesk_relay":null}"#),
            )
            .await;
        assert_eq!((sa_put.status, error_code(&sa_put).as_str()), (409, "conflict"));

        let ta_get =
            world.call("GET", &format!("/api/v1/tenants/{tenant_a}/remote-access-policy"), Some(&cookie_a), None).await;
        assert_eq!((ta_get.status, error_code(&ta_get).as_str()), (404, "not_found"));
        let ta_put = world
            .call(
                "PUT",
                &format!("/api/v1/tenants/{tenant_a}/remote-access-policy"),
                Some(&cookie_a),
                Some(r#"{"allowed_products":[],"rustdesk_relay":null}"#),
            )
            .await;
        assert_eq!((ta_put.status, error_code(&ta_put).as_str()), (404, "not_found"));

        assert!(actions(&world.tenant_audit(&tenant_a, &admin).await).contains(&"tenant.remote_access_policy_update"));

        drop(ws_a);
        drop(ws_b);
        drop(ws_rem2);
        owned.stop().await;
    });
}

#[test]
fn mt_271_mt_95_the_device_summary_uses_the_role_on_the_read_snapshot() {
    use crate::authz::{Action, Facts};
    use ownrmm_db::{RecordRemoteAccessObservationInput, RecordRemoteAccessObservationOutcome};

    const ID: &str = "918273645";
    ownrmm_db::testing::run(async {
        let Some(world) = World::start(roomy_bounds()).await else { return };
        let admin = world.operator("summary-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Summary").await;
        let (device, _) = enroll_device(&world, &cookie, &tenant, "Summary site", 133).await;
        let report = RemoteAccessReport {
            report_id: Id::from_bytes([1; 16]),
            sequence: 1,
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses { status: ObservationStatus::Ok, executables: vec![] },
            rustdesk: ObservedRustDeskState {
                client_id: Some(ID.to_owned()),
                service_state: Some(RustDeskServiceState::Unknown),
                ..ObservedRustDeskState::unavailable()
            },
        };
        let scope = TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("lookup").expect("scope");
        let mut tx = scope.begin(&world.db).await.expect("transaction");
        assert_eq!(tx.lock_tenant(Hold::Shared).await.expect("lock tenant"), Some(false));
        let stored = tx
            .record_device_remote_access_observation(&RecordRemoteAccessObservationInput {
                row_id: &Id::from_bytes([2; 16]),
                device_id: &device,
                report: &report,
                now_ms: world.now_ms(),
            })
            .await
            .expect("observation");
        assert!(matches!(stored, RecordRemoteAccessObservationOutcome::Stored(_)));
        tx.commit().await.expect("commit");

        let reader = world.operator("summary-reader", false).await;
        world.give(&tenant, &admin, &reader, Role::Technician).await;
        let mut headers = axum::http::HeaderMap::new();
        headers.insert("cookie", world.session(&reader).await.parse().expect("a header value"));
        let state = world.state();
        // Both roles can see the device. Finish the role change between the gate and the read, in the same session.
        for (before, after, visible) in
            [(Role::Technician, Role::Auditor, false), (Role::Auditor, Role::Technician, true)]
        {
            let signed = crate::session::authenticate(&state.0, &headers).await.expect("live session");
            let granted = crate::access::authorize(state, signed, Action::SeeDevices, Some(tenant.as_str()))
                .await
                .expect("device gate");
            let cleared = granted.confirm(Facts::none()).expect("device view");
            assert_eq!(cleared.role, before);
            world.give(&tenant, &admin, &reader, after).await;
            let entries = world.tenant_audit(&tenant, &admin).await.len();
            let info = crate::devices::read_device(&state.0, &cleared, &device).await.expect("device read");
            let summary = info.remote_access.as_ref().expect("summary");
            assert_eq!(summary.rustdesk_service_state, Some(RustDeskServiceState::Unknown));
            assert_eq!(summary.rustdesk_client_id.is_some(), visible, "{after:?}");
            assert_eq!(summary.rustdesk_client_id.as_deref(), visible.then_some(ID));
            assert_eq!(summary.rustdesk_client_id_withheld, !visible);
            assert_eq!(sjson!(info).to_string().contains(&format!(r#""{ID}""#)), visible);
            assert_eq!(world.tenant_audit(&tenant, &admin).await.len(), entries);
        }

        world.database.mark_agent_removed(&device).await;
        let removed = fetch_device(&world, &cookie, &tenant, &device).await.remote_access.expect("summary");
        assert_eq!((removed.rustdesk_client_id, removed.rustdesk_client_id_withheld), (None, true));
        world.stop().await;
    });
}

/// The ID of a PC is for whoever may start a session, on the view of that one PC and nowhere else (`MT-271`). A PC on the list
/// of allowed products that uses another relay than the tenant's opens the alert (`AL-46`).
#[test]
fn mt_271_al_46_who_sees_an_id_and_that_an_allowed_rustdesk_is_held_to_the_tenants_relay() {
    const ID: &str = "918273645";
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("rd-id-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic IDs").await;
        let mut readers = Vec::new();
        for (name, role) in
            [("rd-id-tenant", Role::TenantAdmin), ("rd-id-tech", Role::Technician), ("rd-id-auditor", Role::Auditor)]
        {
            let account = world.operator(name, false).await;
            world.give(&tenant, &admin, &account, role).await;
            readers.push((role, world.session(&account).await));
        }
        let (device, key) = enroll_device(world, &cookie, &tenant, "Clinic-Main", 132).await;
        let (mut ws, mut seq) =
            connect_agent_with_features(world, &device, &key, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;
        let relay = sjson!({ "host": "relay.clinic.example", "port": 21116, "public_key": "ClinicPubKey1234567890==" });
        let policy = sjson!({ "allowed_products": ["rustdesk"], "rustdesk_relay": relay });
        put_remote_access_policy(world, &cookie, &tenant, policy).await;

        let report = |n: u8, rustdesk: ObservedRustDeskState| RemoteAccessReport {
            report_id: Id::from_bytes([n; 16]),
            sequence: u64::from(n),
            collected_at_ms: world.now_ms(),
            time_source: InventoryTimeSource::ServerEstimate,
            processes: ObservedProcesses {
                status: ObservationStatus::Ok,
                executables: vec!["rustdesk.exe".to_owned()],
            },
            rustdesk,
        };
        let right = ObservedRustDeskState {
            server_host: Some("relay.clinic.example".to_owned()),
            server_port: Some(21116),
            public_key: Some("ClinicPubKey1234567890==".to_owned()),
            client_id: Some(ID.to_owned()),
            service_version: Some("1.5.5.0".to_owned()),
            service_state: Some(RustDeskServiceState::Stopped),
            ..ObservedRustDeskState::bare(
                RustDeskObservationStatus::Configured,
                Some(RustDeskConfigSource::LocalService),
            )
        };
        send_remote_access_report(&mut ws, &mut seq, report(0x41, right.clone())).await;
        assert_eq!(fetch_alerts(world, &cookie, &tenant, "").await.alerts.len(), 0, "allowed, and on the right relay");

        readers.push((Role::SuperAdmin, cookie.clone()));
        for (role, session) in &readers {
            let seen = fetch_device(world, session, &tenant, &device).await.remote_access.expect("a summary");
            let may = *role != Role::Auditor;
            assert_eq!(seen.rustdesk_client_id.as_deref(), may.then_some(ID), "{role:?}");
            assert_eq!(seen.rustdesk_client_id_withheld, !may, "{role:?}");
            assert_eq!(seen.rustdesk_service_state, Some(RustDeskServiceState::Stopped));
            assert_eq!(seen.rustdesk_service_version.as_deref(), Some("1.5.5.0"));
        }

        // Another relay: the list of allowed products does not excuse it.
        let wrong = ObservedRustDeskState { relay_host: Some("other.example".to_owned()), ..right.clone() };
        send_remote_access_report(&mut ws, &mut seq, report(0x42, wrong)).await;
        let open = fetch_alerts(world, &cookie, &tenant, "kind=unapproved_remote_access").await.alerts;
        assert_eq!(open.len(), 1);
        assert_eq!(
            (open[0].title.as_str(), open[0].severity),
            ("RustDesk does not use the tenant's relay", AlertSeverity::High)
        );
        let detail = fetch_alert_detail(world, &cookie, &tenant, &open[0].id).await;
        assert_eq!(detail.detail["products"][0]["reason"], sjson!("wrong_relay"));
        assert_eq!(detail.detail["products"][0]["rustdesk_relay_verdict"], sjson!("host_mismatch"));

        // Nothing but the view of this PC has the ID.
        let base = format!("/api/v1/tenants/{tenant}");
        for path in [
            format!("{base}/devices"),
            format!("{base}/alerts"),
            format!("{base}/alerts/{}", open[0].id),
            format!("{base}/audit"),
            format!("{base}/remote-access-policy"),
            format!("{base}/devices/{device}/inventory"),
        ] {
            let reply = world.call("GET", &path, Some(&cookie), None).await;
            assert_eq!(reply.status, 200, "{path}");
            assert!(!reply.text().contains(ID), "{path}");
        }

        // A RustDesk that cannot say its ID any more takes it along.
        let without = ObservedRustDeskState {
            client_id: None,
            client_id_problem: Some(RustDeskIdProblem::NotTrusted),
            ..right.clone()
        };
        send_remote_access_report(&mut ws, &mut seq, report(0x43, without)).await;
        let seen = fetch_device(world, &cookie, &tenant, &device).await.remote_access.expect("a summary");
        assert_eq!((seen.rustdesk_client_id, seen.rustdesk_client_id_withheld), (None, false));
        assert_eq!(seen.rustdesk_client_id_problem, Some(RustDeskIdProblem::NotTrusted));
        assert_eq!(fetch_alert_detail(world, &cookie, &tenant, &open[0].id).await.alert.state, AlertState::Resolved);

        // Nobody connects to a PC that was revoked.
        send_remote_access_report(&mut ws, &mut seq, report(0x44, right)).await;
        let path = format!("{base}/devices/{device}/revoke");
        assert_eq!(world.call("POST", &path, Some(&cookie), Some("{}")).await.status, 200);
        let seen = fetch_device(world, &cookie, &tenant, &device).await.remote_access.expect("a summary");
        assert_eq!((seen.rustdesk_client_id, seen.rustdesk_client_id_withheld), (None, true));

        drop(ws);
        owned.stop().await;
    });
}

#[test]
fn al_1_al_4_al_9_al_43_mt_131_concurrent_ack_vs_remote_access_update_and_resolve() {
    use std::sync::Arc;

    use ownrmm_policy::monitor::{EvalOutcome, INVENTORY_STALE_AFTER_MS};
    use ownrmm_proto::alert::{AlertEventKind, alert_event_id};
    use tokio::sync::{Notify, oneshot};

    use super::authority::until_waiting_at;
    use crate::monitor_worker::{MonitorCommitResult, run_stale_monitor_sweep_once};
    use crate::remote_access::{RemoteAccessEvalTrigger, evaluate_unapproved_remote_access_in_tx};

    ownrmm_db::testing::run(async {
        let Some(owned) = World::start_with_pool(roomy_bounds(), 6).await else { return };
        let world = &owned;
        // Start wall clock past `INVENTORY_STALE_AFTER_MS` in the past (moving only forward) so
        // `stale_due_at <= PG now()` cleanly triggers `run_stale_monitor_sweep_once`.
        let real_now = u64::try_from(world.database.clock_ms().await).expect("pg clock");
        world.wall().set_ms(real_now.saturating_sub(INVENTORY_STALE_AFTER_MS + 10_000_000));

        let admin = world.operator("ra-ack-sa", true).await;
        let tech = world.operator("ra-ack-tech", false).await;
        let sa_s = world.session(&admin).await;
        let tenant = world.tenant(&sa_s, "RA Ack Tenant").await;
        world.give(&tenant, &admin, &tech, Role::Technician).await;
        let (device_a, key_a) = enroll_device(world, &sa_s, &tenant, "RA Site A", 0x71).await;
        let (device_b, key_b) = enroll_device(world, &sa_s, &tenant, "RA Site B", 0x72).await;
        let site_a = fetch_device(world, &sa_s, &tenant, &device_a).await.site_id;
        let site_b = fetch_device(world, &sa_s, &tenant, &device_b).await.site_id;

        let (_stop_tx, stop_rx) = tokio::sync::watch::channel(false);

        // Device A: open alert at `past_ms`, advance past `INVENTORY_STALE_AFTER_MS`, mark stale via sweep,
        // then race concurrent ACK (seq=3) vs `evaluate_unapproved_remote_access_in_tx` (`stale_cleared` -> seq=4).
        let (mut ws_a, mut seq_a) =
            connect_agent_with_features(world, &device_a, &key_a, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;
        let past_ms = world.now_ms();
        send_software_inventory(
            &mut ws_a,
            &mut seq_a,
            Observed::ok(vec![pkg("TeamViewer 15")]),
            1,
            past_ms,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        let alerts_a = fetch_alerts(world, &sa_s, &tenant, "kind=unapproved_remote_access").await.alerts;
        assert_eq!(alerts_a.len(), 1);
        let alert_a = alerts_a[0].id.clone();

        world.wall().advance_ms(INVENTORY_STALE_AFTER_MS + 60_000);
        let sa_s = world.session(&admin).await;
        let tech_s = world.session(&tech).await;
        let now_ms = world.now_ms();
        let sw = run_stale_monitor_sweep_once(&world.state().0, &stop_rx).await.expect("mark RA stale");
        assert_eq!((sw.errors, sw.marked_stale), (0, 1));

        let entered_a = Arc::new(Notify::new());
        let (release_a_tx, release_a_rx) = oneshot::channel::<()>();
        let release_a_rx = Arc::new(tokio::sync::Mutex::new(Some(release_a_rx)));
        {
            let entered_c = entered_a.clone();
            let release_c = release_a_rx.clone();
            *world.state().0.commit_hook.lock().expect("hook lock") = Some(Arc::new(move || {
                let entered_c = entered_c.clone();
                let release_c = release_c.clone();
                Box::pin(async move {
                    entered_c.notify_one();
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                })
            }));
        }

        let op_addr = world.server.running.operator;
        let ack_a_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_a}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack RA before stale_cleared"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_a_task = tokio::spawn(async move { client::send(op_addr, &ack_a_req).await });
        tokio::time::timeout(PATIENCE, entered_a.notified()).await.expect("ack A entered commit hook");

        let db_a = world.db.clone();
        let tenant_a = tenant.clone();
        let dev_a = device_a.clone();
        let admin_a = admin.id.clone();
        let ra_update_task = tokio::spawn(async move {
            let scope =
                TenantScope::for_operator(&db_a, &admin_a, &tenant_a).await.expect("scope lookup").expect("scope");
            let mut tx = scope.begin(&db_a).await.expect("begin ra update");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let obs = ownrmm_db::DeviceRemoteAccessObservation {
                id: crate::entropy::new_id().expect("obs id"),
                device_id: dev_a.clone(),
                report_id: crate::entropy::new_id().expect("report id"),
                sequence: 2,
                processes: ObservedProcesses {
                    status: ObservationStatus::Ok,
                    executables: vec!["teamviewer.exe".to_owned()],
                },
                rustdesk: ObservedRustDeskState::not_installed(),
                collected_at_ms: now_ms,
                time_source: InventoryTimeSource::ServerEstimate,
                received_at_ms: now_ms,
            };
            let (res, wrote) = evaluate_unapproved_remote_access_in_tx(
                &mut tx,
                &tenant_a,
                &dev_a,
                Some(site_a),
                now_ms,
                RemoteAccessEvalTrigger::Observation(&obs),
            )
            .await
            .expect("ra update after ack must succeed");
            assert!(wrote);
            tx.commit().await.expect("commit ra update");
            res
        });

        until_waiting_at(&world.db, "app.alerts").await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_a_tx.send(());

        let ack_a_reply = ack_a_task.await.expect("ack A join");
        let ra_update_res = ra_update_task.await.expect("ra update join");
        assert_eq!(ack_a_reply.status, 200, "ack A: {}", ack_a_reply.text());
        let expected_a_ev4 = alert_event_id(&tenant, &alert_a, 4);
        match ra_update_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, event_ids, .. } => {
                assert_eq!(event_ids, vec![expected_a_ev4.clone()]);
            }
            other => panic!("expected Applied with renumbered event_ids, got {other:?}"),
        }
        let det_a = fetch_alert_detail(world, &sa_s, &tenant, &alert_a).await;
        assert_eq!(det_a.alert.state, AlertState::Acknowledged);
        assert!(!det_a.alert.observation_stale);
        assert_eq!(det_a.alert.last_event_seq, 4);
        assert_eq!(det_a.events[0].seq, 4);
        assert_eq!(det_a.events[0].id, expected_a_ev4);
        assert_eq!(det_a.events[0].event_kind, AlertEventKind::StaleCleared);
        assert_eq!(det_a.events[0].state_after, AlertState::Acknowledged);

        // Device B: open alert (seq=1), allow AnyDesk in DB directly, then race concurrent ACK (seq=2)
        // vs `evaluate_unapproved_remote_access_in_tx` (`Resolve` -> seq=3) and verify returned `event_ids`.
        let (mut ws_b, mut seq_b) =
            connect_agent_with_features(world, &device_b, &key_b, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;
        send_software_inventory(
            &mut ws_b,
            &mut seq_b,
            Observed::ok(vec![pkg("AnyDesk 8")]),
            1,
            now_ms,
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        let alerts_b = fetch_alerts(world, &sa_s, &tenant, "kind=unapproved_remote_access&state=open").await.alerts;
        assert_eq!(alerts_b.len(), 1);
        let alert_b = alerts_b[0].id.clone();

        {
            let scope =
                TenantScope::for_operator(&world.db, &admin.id, &tenant).await.expect("scope lookup").expect("scope");
            let mut tx = scope.begin(&world.db).await.expect("set policy tx");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            tx.update_tenant_remote_access_policy(&["anydesk".to_owned()], None, now_ms + 1_000)
                .await
                .expect("allow anydesk");
            tx.commit().await.expect("commit policy");
        }

        let entered_b = Arc::new(Notify::new());
        let (release_b_tx, release_b_rx) = oneshot::channel::<()>();
        let release_b_rx = Arc::new(tokio::sync::Mutex::new(Some(release_b_rx)));
        {
            let entered_c = entered_b.clone();
            let release_c = release_b_rx.clone();
            *world.state().0.commit_hook.lock().expect("hook lock") = Some(Arc::new(move || {
                let entered_c = entered_c.clone();
                let release_c = release_c.clone();
                Box::pin(async move {
                    entered_c.notify_one();
                    if let Some(rx) = release_c.lock().await.take() {
                        let _ = rx.await;
                    }
                })
            }));
        }

        let ack_b_req = World::build(
            "POST",
            &format!("/api/v1/tenants/{tenant}/alerts/{alert_b}/acknowledge"),
            Some(&tech_s),
            Some(r#"{"note":"Ack RA before resolve"}"#),
        )
        .mark(OPERATOR_MARK)
        .from(CLIENT);
        let ack_b_task = tokio::spawn(async move { client::send(op_addr, &ack_b_req).await });
        tokio::time::timeout(PATIENCE, entered_b.notified()).await.expect("ack B entered commit hook");

        let db_b = world.db.clone();
        let tenant_b = tenant.clone();
        let dev_b = device_b.clone();
        let admin_b = admin.id.clone();
        let ra_resolve_task = tokio::spawn(async move {
            let scope =
                TenantScope::for_operator(&db_b, &admin_b, &tenant_b).await.expect("scope lookup").expect("scope");
            let mut tx = scope.begin(&db_b).await.expect("begin ra resolve");
            tx.lock_tenant(Hold::Shared).await.expect("lock tenant");
            let (res, wrote) = evaluate_unapproved_remote_access_in_tx(
                &mut tx,
                &tenant_b,
                &dev_b,
                Some(site_b),
                now_ms + 2_000,
                RemoteAccessEvalTrigger::PolicyUpdate,
            )
            .await
            .expect("ra resolve ok");
            assert!(wrote);
            tx.commit().await.expect("commit ra resolve");
            res
        });

        until_waiting_at(&world.db, "app.alerts").await;
        *world.state().0.commit_hook.lock().expect("hook lock") = None;
        let _ = release_b_tx.send(());

        let ack_b_reply = ack_b_task.await.expect("ack B join");
        let ra_resolve_res = ra_resolve_task.await.expect("ra resolve join");
        assert_eq!(ack_b_reply.status, 200, "ack B: {}", ack_b_reply.text());
        let expected_b_ev3 = alert_event_id(&tenant, &alert_b, 3);
        match ra_resolve_res {
            MonitorCommitResult::Evaluated { outcome: EvalOutcome::Applied, event_ids, .. } => {
                assert_eq!(
                    event_ids,
                    vec![expected_b_ev3.clone()],
                    "remote_access Resolve must return persisted renumbered event_ids (seq=3, not stale seq=2)"
                );
            }
            other => panic!("expected Applied with persisted event_ids, got {other:?}"),
        }
        let det_b = fetch_alert_detail(world, &sa_s, &tenant, &alert_b).await;
        assert_eq!(det_b.alert.state, AlertState::Resolved);
        assert_eq!(det_b.alert.last_event_seq, 3);
        assert_eq!(det_b.events[0].id, expected_b_ev3);

        drop(ws_a);
        drop(ws_b);
        owned.stop().await;
    });
}

/// Proves `AL-43.3` / `IN-3`: an `unapproved_remote_access` alert opened from `installed_software` alone
/// MUST remain `Open` on a `Partial` software observation OR an `Ok`-packages + degraded `unloaded_profiles`
/// (`Partial` / `Unavailable` / `AccessDenied`) observation without the product, and resolve `Recovered` only
/// when both `packages` and `unloaded_profiles` are fresh and complete (`Ok` or `NotApplicable`).
#[test]
fn al_43_incomplete_software_and_unloaded_profiles_never_falsely_resolve_alert() {
    ownrmm_db::testing::run(async {
        let Some(owned) = World::start(roomy_bounds()).await else { return };
        let world = &owned;
        let admin = world.operator("ra-incomp-admin", true).await;
        let cookie = world.session(&admin).await;
        let tenant = world.tenant(&cookie, "Clinic Incomplete Software").await;

        let (dev_sw, key_sw) = enroll_device(world, &cookie, &tenant, "Site-Incomplete", 211).await;
        let (mut ws, mut seq) =
            connect_agent_with_features(world, &dev_sw, &key_sw, &[INVENTORY_FEATURE, REMOTE_ACCESS_FEATURE]).await;

        // 1. Open `unapproved_remote_access` from `installed_software` alone.
        let ack = send_software_inventory(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("AnyDesk 8.0.10")]),
            1,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);

        let open =
            fetch_alerts(world, &cookie, &tenant, &format!("device_id={dev_sw}&kind=unapproved_remote_access")).await;
        assert_eq!(open.alerts.len(), 1);
        let alert_id = open.alerts[0].id.clone();
        assert_eq!(open.alerts[0].state, AlertState::Open);

        // 2. Partial software inventory without AnyDesk -> alert MUST stay Open.
        let ack = send_software_inventory(
            &mut ws,
            &mut seq,
            Observed::partial(vec![pkg("Mozilla Firefox")], Some("1 Uninstall subkey access denied".to_owned())),
            2,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let after_partial = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(after_partial.alert.state, AlertState::Open, "Partial software observation must keep alert Open");

        // 3. `packages.status = Ok` + `unloaded_profiles.status = Partial` without AnyDesk -> MUST stay Open.
        let ack = send_software_inventory_with_unloaded(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            UnloadedProfilesSummary {
                status: ObservationStatus::Partial,
                scanned_count: 1,
                failed_count: 1,
                detail: Some("unloaded user profiles: 1 unavailable or unreadable".to_owned()),
            },
            3,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let after_unloaded_partial = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(
            after_unloaded_partial.alert.state,
            AlertState::Open,
            "Ok packages with Partial unloaded_profiles must NOT falsely resolve alert"
        );

        // 4. `packages.status = Ok` + `unloaded_profiles.status = Unavailable` -> MUST stay Open.
        let ack = send_software_inventory_with_unloaded(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            UnloadedProfilesSummary {
                status: ObservationStatus::Unavailable,
                scanned_count: 0,
                failed_count: 1,
                detail: Some("unloaded user profiles: 1 unavailable or unreadable".to_owned()),
            },
            4,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let after_unloaded_unavail = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(
            after_unloaded_unavail.alert.state,
            AlertState::Open,
            "Ok packages with Unavailable unloaded_profiles must NOT falsely resolve alert"
        );

        // 5. `packages.status = Ok` + `unloaded_profiles.status = AccessDenied` -> MUST stay Open.
        let ack = send_software_inventory_with_unloaded(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            UnloadedProfilesSummary {
                status: ObservationStatus::AccessDenied,
                scanned_count: 0,
                failed_count: 1,
                detail: Some("unloaded user profiles: 1 access denied".to_owned()),
            },
            5,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let after_unloaded_denied = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(
            after_unloaded_denied.alert.state,
            AlertState::Open,
            "Ok packages with AccessDenied unloaded_profiles must NOT falsely resolve alert"
        );

        // 5b. `packages.status = Ok` + `unloaded_profiles.status = Partial` WITH a readable unapproved hit
        // (`TeamViewer 15`) MUST still report the readable hit while keeping the alert Open.
        let ack = send_software_inventory_with_unloaded(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("Mozilla Firefox"), pkg("TeamViewer 15")]),
            UnloadedProfilesSummary {
                status: ObservationStatus::Partial,
                scanned_count: 1,
                failed_count: 1,
                detail: Some("unloaded user profiles: 1 unavailable or unreadable".to_owned()),
            },
            6,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let after_partial_hit = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(after_partial_hit.alert.state, AlertState::Open);
        assert_eq!(after_partial_hit.detail["products"][0]["product_id"], sjson!("teamviewer"));

        // 6. Clean `Ok`-packages + `Ok`-unloaded_profiles without AnyDesk/TeamViewer -> resolves Recovered!
        let ack = send_software_inventory_with_unloaded(
            &mut ws,
            &mut seq,
            Observed::ok(vec![pkg("Mozilla Firefox")]),
            UnloadedProfilesSummary { status: ObservationStatus::Ok, scanned_count: 2, failed_count: 0, detail: None },
            7,
            world.now_ms(),
            InventoryTimeSource::ServerEstimate,
        )
        .await;
        assert_eq!(ack.status, InventoryAckStatus::Accepted);
        let resolved = fetch_alert_detail(world, &cookie, &tenant, &alert_id).await;
        assert_eq!(resolved.alert.state, AlertState::Resolved);
        assert_eq!(resolved.alert.resolved_reason, Some(AlertResolvedReason::Recovered));

        drop(ws);
        owned.stop().await;
    });
}
